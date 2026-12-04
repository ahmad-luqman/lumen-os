//! Terminal windows (#155, #652; ARCHITECTURE sections 8 and 11):
//!
//! - **Kernel-shell windows** (`terminal`): the M2 terminal and a kernel shell
//!   (`term-shell`) in a desktop window, 80×24 with 100 lines of scrollback.
//! - **PTY windows** (`terminal linux [cmd args...]`): a real `/dev/pts/N`
//!   PTY pair running a Linux session leader (default `/bin/sh -l`) with the
//!   slave as fds 0/1/2 and controlling terminal, non-blocking master I/O,
//!   DSR/DA replies, DECCKM application cursor-key encoding, and live resize
//!   (`term size <window> <cols> <rows>` and `ui invoke <node> resize`).
//! - **Automation:** both window kinds publish one child node (role
//!   `terminal`, name `text`, value the visible grid rows joined by `\n`,
//!   at most 64 KiB) supporting `type`, `key`, `resize` (PTY only), and
//!   `focus`.
//! - **Locks:** `Shared::term`, `Shared::keys`, `Shared::resize_req`, and
//!   `OPEN` stay leaf locks (nothing taken or allocated under them). The PTY
//!   owner reads and writes the master with no termwin lock held, keeping
//!   `Tty::lock` (9a) disjoint from termwin locks.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use lumen_gfx::{Damage, Rect, Surface};
use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
use lumen_shell::Key;
use lumen_term::encode::{EncodeOpts, MAX_KEY_BYTES, TermKey, encode_key, encode_key_event, parse_key_name};
use lumen_term::render::{CursorLook, Renderer};
use lumen_term::{Cell, Terminal};
use lumen_ui::{Action, AutomationNode, InvokeError, NodeId, Role, Served};
use lumen_vfs::{PollDefer, PollMask, PollWaker};

use crate::desktop::{self, Animating, Wait, Waker, WindowEvent, WindowHandle};
use crate::fb;
use crate::linux::errno;
use crate::sched::{self, WaitQueue};
use crate::sync::SpinLock;
use crate::term::{self, CELL_H, Cells, Ink, Pixels, Place, ViewText};
use crate::tty::Tty;
use crate::ui::{Answer, Request};
use crate::user::{SpawnedElf, UserExit};

/// A terminal window's initial grid.
pub const COLS: usize = 80;
pub const ROWS: usize = 24;
/// Lines kept above its screen.
pub const SCROLLBACK: usize = 100;
/// Keys waiting for a kernel-shell window's shell, at most.
pub const KEYS_MAX: usize = 128;
/// Pending master-input bytes buffered by a PTY window before dropping input.
pub const PTY_PENDING_MAX: usize = 4096;
/// Maximum byte length of a `terminal` automation node's text value (64 KiB).
const MAX_AUTOMATION_TEXT: usize = 64 * 1024;
/// Pixels between the client area's edge and the grid.
const PAD: usize = 4;
/// How long the focused window's cursor stays on, then off.
const BLINK_NS: u64 = 500_000_000;
/// Grace period after master close (`SIGHUP`) before sending `SIGKILL` to the
/// PTY session.
const PTY_CLOSE_GRACE_NS: u64 = 2_000_000_000;
/// Timeout waiting for an owner thread to apply `term size`.
const RESIZE_TIMEOUT_NS: u64 = 5_000_000_000;
/// Where the first terminal window's frame goes; the next ones alternate
/// left and right, a step lower each pair.
const FIRST_AT: (i32, i32) = (24, 56);
const STEP: (i32, i32) = (640, 32);

/// Pack `(cols, rows)` into one `AtomicU32` so readers can pre-allocate cell
/// buffers without taking `Shared::term`.
fn pack_size(cols: usize, rows: usize) -> u32 {
    ((cols as u32) << 16) | (rows as u32 & 0xffff)
}

fn unpack_size(packed: u32) -> (usize, usize) {
    (((packed >> 16) & 0xffff) as usize, (packed & 0xffff) as usize)
}

/// The keys waiting for a kernel-shell window's shell.
struct Keys {
    queue: VecDeque<Key>,
    /// Keys dropped because the queue was full.
    dropped: u64,
}

type ResizeReply = Arc<(SpinLock<Option<Result<(), String>>>, WaitQueue)>;

/// A pending `term size <window> <cols> <rows>` request from a shell command.
struct ResizeReq {
    cols: usize,
    rows: usize,
    reply: ResizeReply,
}

/// What a window's owner and its shell (or shell commands) share.
struct Shared {
    /// The window's id (`windows`, `term text <window>`, `term size`).
    id: u32,
    /// Whether this is a PTY window (resizeable) rather than a kernel-shell window.
    is_pty: bool,
    /// Current grid dimensions, packed `(cols << 16) | rows`.
    size: AtomicU32,
    /// The grid, fed by output and drawn by the owner (leaf lock: no alloc).
    term: SpinLock<Terminal>,
    /// Keys for the kernel shell, oldest first (leaf lock).
    keys: SpinLock<Keys>,
    /// The kernel shell waits here for a key (or the close).
    key_wait: WaitQueue,
    /// Pending shell-initiated resize request (leaf lock).
    resize_req: SpinLock<Option<ResizeReq>>,
    /// The window closed: the shell ends and lookups ignore it.
    closed: AtomicBool,
    /// Output since the owner last drew (shows the cursor solid at once).
    output: AtomicBool,
    /// Wakes the owner for output/resizes, and marks the window busy.
    owner: Waker,
}

impl Shared {
    /// A new kernel-shell window's shared state: busy until its shell first
    /// waits for a key with none queued.
    fn new(id: u32, owner: Waker) -> Arc<Shared> {
        owner.set_busy(true);
        Self::new_inner(id, owner, false)
    }

    /// A new PTY window's shared state (starts not busy; unfocused idle PTY
    /// windows settle).
    fn new_pty(id: u32, owner: Waker) -> Arc<Shared> {
        Self::new_inner(id, owner, true)
    }

    fn new_inner(id: u32, owner: Waker, is_pty: bool) -> Arc<Shared> {
        Arc::new(Shared {
            id,
            is_pty,
            size: AtomicU32::new(pack_size(COLS, ROWS)),
            term: SpinLock::new(Terminal::new(COLS, ROWS, SCROLLBACK)),
            keys: SpinLock::new(Keys { queue: VecDeque::with_capacity(KEYS_MAX), dropped: 0 }),
            key_wait: WaitQueue::new(),
            resize_req: SpinLock::new(None),
            closed: AtomicBool::new(false),
            output: AtomicBool::new(false),
            owner,
        })
    }

    fn size(&self) -> (usize, usize) {
        unpack_size(self.size.load(Ordering::Acquire))
    }

    fn set_size(&self, cols: usize, rows: usize) {
        self.size.store(pack_size(cols, rows), Ordering::Release);
    }

    /// Close the window's console (stored, then waiters woken).
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.key_wait.wake_all();
        let pending = self.resize_req.lock().take();
        if let Some(req) = pending {
            let err = Err(String::from("window closed"));
            let prev = req.reply.0.lock().replace(err);
            drop(prev);
            req.reply.1.wake_all();
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Queue `key` for the kernel shell and wake it; a key past [`KEYS_MAX`] is
    /// dropped and counted, the window's first drop warned about.
    fn give(&self, key: Key) {
        let live = self.owner.live();
        let first_drop = {
            let mut k = self.keys.lock();
            let first_drop = if k.queue.len() < KEYS_MAX {
                k.queue.push_back(key);
                false
            } else {
                k.dropped += 1;
                k.dropped == 1
            };
            if let Some(w) = &live {
                w.set_busy(true);
            }
            first_drop
        };
        drop(live);
        self.key_wait.wake_all();
        if first_drop {
            log::warn!(target: "termwin", "terminal window {}: its shell isn't reading: dropping keys", self.id);
        }
    }

    /// The view as text, its cells copied out under the grid's lock into a
    /// vector allocated before it (the lock stays a leaf).
    fn view_text(&self) -> ViewText {
        let mut cap = {
            let (c, r) = self.size();
            c * r
        };
        loop {
            let mut cells: Vec<Cell> = Vec::with_capacity(cap);
            let res = {
                let t = self.term.lock();
                let need = t.cols() * t.rows();
                if need > cells.capacity() {
                    Err(need)
                } else {
                    let cols = t.cols();
                    cells.extend(t.view_cells());
                    Ok((cols, term::view_cursor(&t)))
                }
            };
            match res {
                Ok((cols, cursor)) => return term::view_text_from(cols, &cells, cursor),
                Err(need) => cap = need,
            }
        }
    }

    /// Visible rows joined by `\n` (trailing spaces already trimmed), capped
    /// at [`MAX_AUTOMATION_TEXT`] on a UTF-8 char boundary.
    fn automation_text(&self) -> String {
        let view = self.view_text();
        let total = view.rows.iter().map(String::len).sum::<usize>() + view.rows.len().saturating_sub(1);
        let mut out = String::with_capacity(total.min(MAX_AUTOMATION_TEXT));
        for (i, row) in view.rows.iter().enumerate() {
            if i > 0 {
                if out.len() >= MAX_AUTOMATION_TEXT {
                    break;
                }
                out.push('\n');
            }
            let rem = MAX_AUTOMATION_TEXT.saturating_sub(out.len());
            if row.len() <= rem {
                out.push_str(row);
            } else {
                let mut cut = rem;
                while cut > 0 && !row.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.push_str(&row[..cut]);
                break;
            }
        }
        out
    }
}

/// The terminal windows open, for `term text <window>` and `term size`
/// (weak: an entry whose window closed names nothing, and is dropped when the
/// next opens).
static OPEN: SpinLock<Vec<Weak<Shared>>> = SpinLock::new(Vec::new());
/// Terminal windows opened in this boot (their titles' numbers).
static OPENED: AtomicU32 = AtomicU32::new(0);

/// A terminal window's client size in pixels for a `cols` × `rows` grid.
fn client_size_for(cols: usize, rows: usize) -> (u32, u32) {
    ((cols * term::cell_width() + 2 * PAD) as u32, (rows * CELL_H + 2 * PAD) as u32)
}

/// The default 80×24 client size in pixels.
fn client_size() -> (u32, u32) {
    client_size_for(COLS, ROWS)
}

/// The `n`th (from 1) terminal window's frame corner.
fn corner(n: u32) -> (i32, i32) {
    let k = (n.saturating_sub(1) % 16) as i32;
    (FIRST_AT.0 + (k % 2) * STEP.0, FIRST_AT.1 + (k / 2) * STEP.1)
}

fn open_window_slot() -> Result<(WindowHandle, u32), String> {
    if let Some(why) = desktop::refused_while_paused() {
        return Err(String::from(why));
    }
    let n = OPENED.fetch_add(1, Ordering::Relaxed) + 1;
    let title = format!("Terminal-{n}");
    let (w, h) = client_size();
    let (x, y) = corner(n);
    match desktop::open_window_at(&title, w, h, x, y) {
        Ok(handle) => Ok((handle, n)),
        Err(e) => {
            let _ = OPENED.compare_exchange(n, n - 1, Ordering::Relaxed, Ordering::Relaxed);
            Err(match e {
                desktop::OpenError::NoDesktop => String::from("no desktop (`desktop` starts it)"),
                desktop::OpenError::TooBig => format!("the screen is smaller than a terminal window ({w}x{h})"),
                e => format!("no window: {e}"),
            })
        }
    }
}

fn register_open(shared: &Arc<Shared>) {
    let mut open = OPEN.lock();
    open.retain(|w| w.strong_count() > 0);
    open.push(Arc::downgrade(shared));
}

/// `terminal`: open a kernel-shell terminal window titled `Terminal-<n>`.
pub fn open() -> Result<u32, String> {
    let (handle, _) = open_window_slot()?;
    let id = handle.id();
    let shared = Shared::new(id, handle.waker());
    register_open(&shared);
    // The shell first (its prompt waits in the grid for the owner's first
    // drawing); a failure drops the handle, which closes the window.
    let console = WindowConsole { shared: shared.clone() };
    let shell = sched::spawn("term-shell", move || crate::shell::run_in_window(console, COLS))
        .map_err(|e| format!("no thread for its shell: {e}"))?;
    let for_owner = shared.clone();
    if let Err(e) = sched::spawn("terminal", move || owner(handle, for_owner, shell)) {
        shared.close();
        return Err(format!("no thread for its owner: {e}"));
    }
    Ok(id)
}

/// RAII owner of a PTY master end: guarantees `Tty::close(true)` runs once on
/// close or any error path.
struct MasterGuard {
    tty: Arc<Tty>,
    closed: bool,
}

impl MasterGuard {
    fn new(tty: Arc<Tty>) -> Self {
        Self { tty, closed: false }
    }

    fn tty(&self) -> &Arc<Tty> {
        &self.tty
    }

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.tty.close(true);
        }
    }
}

impl Drop for MasterGuard {
    fn drop(&mut self) {
        self.close();
    }
}

/// `terminal linux [cmd args...]`: open a PTY terminal window running `cmd`
/// (default `/bin/sh -l`) over a real `/dev/pts/N` pair.
pub fn open_pty(cmd: &[String]) -> Result<u32, String> {
    if let Some(why) = desktop::refused_while_paused() {
        return Err(String::from(why));
    }
    let prepared = crate::linux::PreparedPty::prepare(cmd)?;
    let (_master_inode, tty) =
        crate::vfs::devpts::allocate_master().map_err(|e| format!("cannot allocate PTY (errno {e})"))?;
    let master = MasterGuard::new(tty);
    master.tty().unlock_slave();
    let _ = master.tty().set_winsize(lumen_tty::Winsize {
        ws_row: ROWS as u16,
        ws_col: COLS as u16,
        ws_xpixel: 0,
        ws_ypixel: 0,
    });

    let (handle, _) = open_window_slot()?;
    let id = handle.id();
    let waker = handle.waker();
    let (child, comm) = prepared.launch(Arc::clone(master.tty()), Some(waker.clone()))?;
    let pid = child.pid();
    let pts = master.tty().number;
    log::info!(target: "termwin", "pty window {id} runs pid {pid} ({comm}) on /dev/pts/{pts}");

    let shared = Shared::new_pty(id, waker);
    register_open(&shared);
    let for_owner = shared.clone();
    if let Err(e) = sched::spawn("terminal", move || pty_owner(handle, for_owner, master, child)) {
        // `handle` and `master` dropped with the closure (closing the window
        // and hanging up the PTY); SIGKILL the session so no orphan survives.
        shared.close();
        crate::linux::process::signal_session(pid, lumen_signal::Signal::KILL);
        return Err(format!("no thread for its owner: {e}"));
    }
    Ok(id)
}

/// Wakes a PTY window's owner thread whenever the tty's readiness changes.
struct PtyPollWaker(Waker);

impl PollWaker for PtyPollWaker {
    fn wake(&self, _ready: PollMask, _defer: &mut PollDefer) {
        self.0.wake();
    }
}

/// Non-blocking master input queue (capped at [`PTY_PENDING_MAX`]).
struct PendingInput {
    buf: VecDeque<u8>,
    dropped: u64,
}

impl PendingInput {
    fn new() -> Self {
        Self { buf: VecDeque::with_capacity(256), dropped: 0 }
    }

    fn push(&mut self, id: u32, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let room = PTY_PENDING_MAX.saturating_sub(self.buf.len());
        let take = bytes.len().min(room);
        self.buf.extend(&bytes[..take]);
        let drop_n = bytes.len() - take;
        if drop_n > 0 {
            let first = self.dropped == 0;
            self.dropped += drop_n as u64;
            if first {
                log::warn!(target: "termwin", "terminal window {id}: pty master full: dropping input");
            }
        }
    }

    /// Flush as many bytes as the master accepts without blocking.
    /// Must be called with NO termwin lock held.
    fn flush(&mut self, tty: &Tty) {
        while !self.buf.is_empty() {
            let mut chunk = [0u8; 512];
            let n = self.buf.len().min(chunk.len());
            for (dst, &b) in chunk[..n].iter_mut().zip(self.buf.iter()) {
                *dst = b;
            }
            match tty.write_master_nonblock(&chunk[..n]) {
                Ok(written) if written > 0 => {
                    self.buf.drain(..written);
                }
                Ok(_) | Err(errno::EAGAIN) => break,
                Err(_) => {
                    // Master hung up or errored; stop retrying stale bytes.
                    self.buf.clear();
                    break;
                }
            }
        }
    }
}

/// What a terminal window's owner keeps between events.
struct View {
    renderer: Renderer,
    cell_w: usize,
    node_id: NodeId,
    focused: bool,
    blink_on: bool,
    next_blink: u64,
    tree_dirty: bool,
}

impl View {
    fn new(cols: usize, rows: usize) -> Self {
        Self {
            renderer: Renderer::new(cols, rows),
            cell_w: term::cell_width(),
            node_id: NodeId::fresh(),
            focused: false,
            blink_on: true,
            next_blink: 0,
            tree_dirty: true,
        }
    }

    /// Publish the single `terminal` automation child node.
    fn publish(&mut self, h: &mut WindowHandle, shared: &Shared) {
        let text = shared.automation_text();
        let bounds = h.surface_mut().bounds();
        let node = AutomationNode::terminal(self.node_id, "text", &text, bounds, self.focused);
        h.publish(alloc::vec![self.node_id], alloc::vec![(1, node)]);
        self.tree_dirty = false;
    }

    /// Build a snapshot of the `terminal` node for answering `ui invoke`.
    fn node_snapshot(&self, h: &mut WindowHandle, shared: &Shared) -> AutomationNode {
        let text = shared.automation_text();
        let bounds = h.surface_mut().bounds();
        AutomationNode::terminal(self.node_id, "text", &text, bounds, self.focused)
    }

    /// Take one event for a kernel-shell window; returns whether to close.
    fn take_shell(&mut self, h: &mut WindowHandle, shared: &Shared, e: WindowEvent) -> bool {
        match e {
            WindowEvent::Close => return true,
            WindowEvent::Key(k) => {
                if take_shell_key(shared, k) {
                    self.tree_dirty = true;
                }
            }
            WindowEvent::FocusGained => {
                (self.focused, self.blink_on, self.next_blink) = (true, true, crate::time::now_ns() + BLINK_NS);
                self.tree_dirty = true;
            }
            WindowEvent::FocusLost => {
                self.focused = false;
                self.tree_dirty = true;
            }
            // The terminal keeps the console's palette whatever the theme.
            WindowEvent::Theme(_) | WindowEvent::Lost => {}
            WindowEvent::PointerDown { .. } | WindowEvent::PointerMove { .. } | WindowEvent::PointerUp { .. } => {}
            WindowEvent::Request(req) => self.handle_shell_request(h, shared, req),
        }
        false
    }

    fn handle_shell_request(&mut self, h: &mut WindowHandle, shared: &Shared, req: Request) {
        let Ok(started) = req.start() else { return };
        if started.node() != self.node_id.get() {
            started.finish(Answer::Ran(Served::Error(InvokeError::NoNode)));
            return;
        }
        let served = match started.action() {
            Action::Type(text) => {
                let _ = shared.term.lock().reset_view();
                for c in text.chars() {
                    if let Some(key) = Key::from_press(Some(c), None, Mods::NONE) {
                        shared.give(key);
                    }
                }
                self.publish(h, shared);
                Served::Row { depth: 1, node: self.node_snapshot(h, shared) }
            }
            Action::Key(name) => match parse_key_name(name) {
                None => Served::Error(InvokeError::Arguments),
                Some(tk) => match term_key_to_shell(tk) {
                    Some(key) => {
                        let _ = shared.term.lock().reset_view();
                        shared.give(key);
                        self.publish(h, shared);
                        Served::Row { depth: 1, node: self.node_snapshot(h, shared) }
                    }
                    None => Served::Failed(format!("unsupported key for shell window: {name}")),
                },
            },
            Action::Resize { .. } => Served::Failed(String::from("only PTY terminal windows can be resized")),
            Action::Focus => {
                let _ = desktop::focus_window(shared.id);
                (self.focused, self.blink_on, self.next_blink) = (true, true, crate::time::now_ns() + BLINK_NS);
                self.publish(h, shared);
                Served::Row { depth: 1, node: self.node_snapshot(h, shared) }
            }
            other => Served::Error(InvokeError::NotAllowed(Role::Terminal, other.kind())),
        };
        started.finish(Answer::Ran(served));
    }

    /// Take one event for a PTY window; returns whether to close.
    fn take_pty(
        &mut self,
        h: &mut WindowHandle,
        shared: &Shared,
        tty: &Tty,
        pending: &mut PendingInput,
        e: WindowEvent,
    ) -> bool {
        match e {
            WindowEvent::Close => return true,
            WindowEvent::Key(k) => {
                if take_pty_key(shared, tty, pending, k) {
                    self.tree_dirty = true;
                }
            }
            WindowEvent::FocusGained => {
                (self.focused, self.blink_on, self.next_blink) = (true, true, crate::time::now_ns() + BLINK_NS);
                self.tree_dirty = true;
            }
            WindowEvent::FocusLost => {
                self.focused = false;
                self.tree_dirty = true;
            }
            WindowEvent::Theme(_) | WindowEvent::Lost => {}
            WindowEvent::PointerDown { .. } | WindowEvent::PointerMove { .. } | WindowEvent::PointerUp { .. } => {}
            WindowEvent::Request(req) => self.handle_pty_request(h, shared, tty, pending, req),
        }
        false
    }

    fn handle_pty_request(
        &mut self,
        h: &mut WindowHandle,
        shared: &Shared,
        tty: &Tty,
        pending: &mut PendingInput,
        req: Request,
    ) {
        let Ok(started) = req.start() else { return };
        if started.node() != self.node_id.get() {
            started.finish(Answer::Ran(Served::Error(InvokeError::NoNode)));
            return;
        }
        let served = match started.action() {
            Action::Type(text) => {
                let _ = shared.term.lock().reset_view();
                pending.push(shared.id, text.as_bytes());
                pending.flush(tty);
                self.publish(h, shared);
                Served::Row { depth: 1, node: self.node_snapshot(h, shared) }
            }
            Action::Key(name) => match parse_key_name(name) {
                None => Served::Error(InvokeError::Arguments),
                Some(tk) => {
                    let app_cursor = {
                        let mut t = shared.term.lock();
                        let _ = t.reset_view();
                        t.application_cursor()
                    };
                    let mut buf = [0u8; MAX_KEY_BYTES];
                    let n = encode_key(tk, EncodeOpts::tty(app_cursor), &mut buf);
                    if n > 0 {
                        pending.push(shared.id, &buf[..n]);
                        pending.flush(tty);
                    }
                    self.publish(h, shared);
                    Served::Row { depth: 1, node: self.node_snapshot(h, shared) }
                }
            },
            Action::Resize { cols, rows } => {
                match apply_pty_resize(h, shared, self, tty, *cols as usize, *rows as usize) {
                    Ok(()) => {
                        self.publish(h, shared);
                        Served::Row { depth: 1, node: self.node_snapshot(h, shared) }
                    }
                    Err(why) => Served::Failed(why),
                }
            }
            Action::Focus => {
                let _ = desktop::focus_window(shared.id);
                (self.focused, self.blink_on, self.next_blink) = (true, true, crate::time::now_ns() + BLINK_NS);
                self.publish(h, shared);
                Served::Row { depth: 1, node: self.node_snapshot(h, shared) }
            }
            other => Served::Error(InvokeError::NotAllowed(Role::Terminal, other.kind())),
        };
        started.finish(Answer::Ran(served));
    }

    /// How the cursor shows now (moving the blink on); returns whether output
    /// arrived since the last check.
    fn look(&mut self, shared: &Shared) -> (Option<CursorLook>, bool) {
        let now = crate::time::now_ns();
        let had_output = shared.output.swap(false, Ordering::AcqRel);
        if had_output {
            (self.blink_on, self.next_blink) = (true, now + BLINK_NS);
            self.tree_dirty = true;
        } else if self.focused && now >= self.next_blink {
            (self.blink_on, self.next_blink) = (!self.blink_on, now + BLINK_NS);
        }
        let look = if self.focused { self.blink_on.then_some(CursorLook::Solid) } else { Some(CursorLook::Hollow) };
        (look, had_output)
    }
}

/// Convert a parsed [`TermKey`] to a kernel-shell [`lumen_shell::Key`].
fn term_key_to_shell(tk: TermKey) -> Option<Key> {
    match tk {
        TermKey::Enter { .. } => Some(Key::Enter),
        TermKey::Backspace { .. } => Some(Key::Backspace),
        TermKey::Char { ch, mods } => {
            if mods.is_ctrl() && ch.is_ascii_alphabetic() {
                Some(Key::Ctrl(ch.to_ascii_lowercase()))
            } else {
                Key::from_press(Some(ch), None, mods)
            }
        }
        TermKey::Raw { code, mods } => match code {
            KeyCode::Tab => Some(Key::Tab),
            KeyCode::Delete => Some(Key::Delete),
            _ => Key::from_press(None, Some(code), mods),
        },
    }
}

/// Apply a PTY window resize in section 8's required order:
/// 1. resize the desktop window's client area (`WindowHandle::resize`),
/// 2. resize the terminal grid and renderer and redraw,
/// 3. issue `TIOCSWINSZ` on the master (which sends `SIGWINCH` iff changed).
///
/// Must be called with no termwin spinlock held: step 1 allocates surfaces and
/// takes desktop locks, step 2 allocates grid buffers before briefly taking
/// `Shared::term`, and step 3 takes `Tty::lock` (a `SleepMutex`, lock 9a).
fn apply_pty_resize(
    h: &mut WindowHandle,
    shared: &Shared,
    view: &mut View,
    tty: &Tty,
    cols: usize,
    rows: usize,
) -> Result<(), String> {
    if cols == 0 || rows == 0 || cols > u16::MAX as usize || rows > u16::MAX as usize {
        return Err(format!("invalid terminal size {cols}x{rows}"));
    }
    let (w, h_px) = client_size_for(cols, rows);
    // Step 1: resize the window's client area.
    h.resize(w, h_px).map_err(|e| match e {
        desktop::OpenError::TooBig => format!("terminal size {cols}x{rows} ({w}x{h_px} px) does not fit the screen"),
        desktop::OpenError::OutOfMemory => String::from("out of memory resizing terminal window"),
        e => format!("resize failed: {e}"),
    })?;
    // Step 2: resize the grid (allocating outside `Shared::term`) and redraw.
    if shared.size() != (cols, rows) {
        let bufs = Terminal::prepare_resize(cols, rows, SCROLLBACK);
        let old = {
            let mut t = shared.term.lock();
            t.apply_resize(bufs)
        };
        drop(old);
        shared.set_size(cols, rows);
        view.renderer.resize(cols, rows);
        let bounds = h.surface_mut().bounds();
        h.surface_mut().fill(fb::BG);
        {
            let mut t = shared.term.lock();
            view.renderer.forget(&mut t);
            let look = if view.focused { view.blink_on.then_some(CursorLook::Solid) } else { Some(CursorLook::Hollow) };
            let _ = render_on(h.surface_mut(), &mut view.renderer, &mut t, view.cell_w, look);
        }
        h.commit(&[bounds]);
        view.tree_dirty = true;
    }
    // Step 3: TIOCSWINSZ on the master (sends SIGWINCH iff size changed).
    // All termwin and desktop spinlocks are dropped before taking `Tty::lock`.
    let _ =
        tty.set_winsize(lumen_tty::Winsize { ws_row: rows as u16, ws_col: cols as u16, ws_xpixel: 0, ws_ypixel: 0 });
    Ok(())
}

/// Drain up to 64 KiB of non-blocking output from the PTY master into the
/// terminal grid, queueing any DSR/DA replies for non-blocking write back.
/// Holds NO termwin lock across `Tty::read_master_nonblock`.
fn drain_pty_master(shared: &Shared, tty: &Tty, pending: &mut PendingInput) -> bool {
    let mut buf = [0u8; 4096];
    let mut reply_buf = [0u8; 256];
    let mut got_any = false;
    for _ in 0..16 {
        match tty.read_master_nonblock(&mut buf) {
            Ok(0) | Err(errno::EAGAIN) | Err(errno::EIO) => break,
            Ok(n) => {
                got_any = true;
                let reply_len = {
                    let mut t = shared.term.lock();
                    t.write(&buf[..n]);
                    t.take_replies(&mut reply_buf)
                };
                if reply_len > 0 {
                    pending.push(shared.id, &reply_buf[..reply_len]);
                }
            }
            Err(_) => break,
        }
    }
    if got_any {
        shared.output.store(true, Ordering::Release);
    }
    pending.flush(tty);
    got_any
}

fn exit_status_code(exit: UserExit) -> i32 {
    match exit {
        UserExit::Exited(code) => code,
        _ => 128 + exit.signal().map_or(0, |sig| sig.number()) as i32,
    }
}

/// A kernel-shell terminal window's owner: draw the grid, publish its
/// `terminal` node, hand keys to the shell, blink the cursor while focused,
/// until closed; then end the shell and free the window.
fn owner(mut h: WindowHandle, shared: Arc<Shared>, shell: sched::JoinHandle) {
    let mut view = View::new(COLS, ROWS);
    {
        let bounds = h.surface_mut().bounds();
        h.surface_mut().fill(fb::BG);
        let mut t = shared.term.lock();
        view.renderer.forget(&mut t);
        let _ = render_on(h.surface_mut(), &mut view.renderer, &mut t, view.cell_w, None);
        drop(t);
        h.commit(&[bounds]);
    }
    view.publish(&mut h, &shared);
    'events: loop {
        let (deadline, animating) =
            if view.focused { (Some(view.next_blink), Animating::Yes) } else { (None, Animating::No) };
        if let Wait::Event(e) = h.wait_event_until(deadline, animating)
            && view.take_shell(&mut h, &shared, e)
        {
            break;
        }
        while let Some(e) = h.next_event() {
            if view.take_shell(&mut h, &shared, e) {
                break 'events;
            }
        }
        let (look, _) = view.look(&shared);
        draw(&mut h, &shared, &mut view, look);
        if view.tree_dirty {
            view.publish(&mut h, &shared);
        }
    }
    shared.close();
    drop(h);
    shell.join();
    let (id, dropped) = (shared.id, shared.keys.lock().dropped);
    drop(shared);
    if dropped > 0 {
        log::warn!(target: "termwin", "terminal window {id} closed, its shell joined; {dropped} keys typed in it were dropped");
    } else {
        log::debug!(target: "termwin", "terminal window {id} closed, its shell joined");
    }
}

/// A PTY terminal window's owner: subscribes to the tty's `PollHead` before
/// its non-blocking master reads, renders output, queues DSR/DA replies and
/// keyboard/automation input without blocking, handles resizes, reports child
/// exit while staying open, and hangs up / kills the session on close.
fn pty_owner(mut h: WindowHandle, shared: Arc<Shared>, mut master: MasterGuard, mut child: SpawnedElf) {
    let mut view = View::new(COLS, ROWS);
    let mut pending = PendingInput::new();
    let mut child_exited = false;
    let pid = child.pid();

    // Subscribe to the tty's PollHead BEFORE the first non-blocking drain so
    // no wakeup can be missed between an empty read and `wait_event_until`.
    let poll_guard = master.tty().subscribe_poll(Arc::new(PtyPollWaker(h.waker())));

    {
        let bounds = h.surface_mut().bounds();
        h.surface_mut().fill(fb::BG);
        let mut t = shared.term.lock();
        view.renderer.forget(&mut t);
        let _ = render_on(h.surface_mut(), &mut view.renderer, &mut t, view.cell_w, None);
        drop(t);
        h.commit(&[bounds]);
    }
    let _ = drain_pty_master(&shared, master.tty(), &mut pending);
    let (look, _) = view.look(&shared);
    draw(&mut h, &shared, &mut view, look);
    view.publish(&mut h, &shared);

    'events: loop {
        // Drain any shell-initiated `term size` request. Bind outside `if let`
        // so `Shared::resize_req` is dropped before `apply_pty_resize` (which
        // allocates, takes desktop/`Shared::term` locks, and acquires
        // `Tty::lock` (`SleepMutex`)).
        let pending_resize = shared.resize_req.lock().take();
        if let Some(req) = pending_resize {
            let res = apply_pty_resize(&mut h, &shared, &mut view, master.tty(), req.cols, req.rows);
            if res.is_ok() {
                view.publish(&mut h, &shared);
            }
            let prev = req.reply.0.lock().replace(res);
            drop(prev);
            req.reply.1.wake_all();
        }

        // Drain master output and flush pending input before parking.
        if drain_pty_master(&shared, master.tty(), &mut pending) {
            view.tree_dirty = true;
        }

        // Check if the session leader exited on its own.
        if !child_exited && let Some(exit) = child.try_exit() {
            // One last drain so no output written just before `_exit` is lost.
            let _ = drain_pty_master(&shared, master.tty(), &mut pending);
            child_exited = true;
            let _ = child.join();
            let status = exit_status_code(exit);
            log::info!(target: "termwin", "pty window {}: pid {pid} exited with status {status}", shared.id);
            let msg = format!("[process exited with status {status}]\r\n");
            {
                let mut t = shared.term.lock();
                if t.cursor().col != 0 {
                    t.write(b"\r\n");
                }
                t.write(msg.as_bytes());
            }
            shared.output.store(true, Ordering::Release);
            view.tree_dirty = true;
        }

        let (look, _) = view.look(&shared);
        draw(&mut h, &shared, &mut view, look);
        if view.tree_dirty {
            view.publish(&mut h, &shared);
        }

        let (deadline, animating) =
            if view.focused { (Some(view.next_blink), Animating::Yes) } else { (None, Animating::No) };
        if let Wait::Event(e) = h.wait_event_until(deadline, animating)
            && view.take_pty(&mut h, &shared, master.tty(), &mut pending, e)
        {
            break;
        }
        while let Some(e) = h.next_event() {
            if view.take_pty(&mut h, &shared, master.tty(), &mut pending, e) {
                break 'events;
            }
        }
    }

    // Close path (ARCHITECTURE section 8, M11 T):
    // 1. Unsubscribe poll guard and close master (sends SIGHUP + SIGCONT).
    drop(poll_guard);
    master.close();
    // 2. Drop the window handle so the window leaves the desktop immediately.
    drop(h);
    // 3. If the session leader is still running, wait up to 2 s, then SIGKILL
    //    the session and join.
    if !child_exited {
        let deadline = crate::time::now_ns().saturating_add(PTY_CLOSE_GRACE_NS);
        if !child.wait_exit_until(deadline) {
            crate::linux::process::signal_session(pid, lumen_signal::Signal::KILL);
        }
        if let Some(exit) = child.join() {
            let status = exit_status_code(exit);
            log::info!(target: "termwin", "pty window {}: pid {pid} exited with status {status}", shared.id);
        }
    }
    shared.close();
    let id = shared.id;
    let dropped = pending.dropped;
    drop(shared);
    if dropped > 0 {
        log::warn!(target: "termwin", "pty window {id} closed; {dropped} input bytes were dropped");
    } else {
        log::debug!(target: "termwin", "pty window {id} closed");
    }
}

/// A key press from a kernel-shell window: Shift+PageUp/PageDown scroll its
/// view, any other key the line editor takes goes to the shell. Returns
/// whether the view offset changed.
fn take_shell_key(shared: &Shared, k: KeyEvent) -> bool {
    let KeyEvent { code, action: KeyAction::Press { text }, mods, .. } = k else { return false };
    match code {
        KeyCode::PageUp | KeyCode::PageDown if mods.is_shifted() => {
            let pages = if code == KeyCode::PageUp { 1 } else { -1 };
            term::scroll_half_pages_of(&mut shared.term.lock(), pages)
        }
        _ => {
            let Some(key) = Key::from_press(text, Some(code), mods) else { return false };
            let moved = shared.term.lock().reset_view();
            shared.give(key);
            moved
        }
    }
}

/// A key press from a PTY window: Shift+PageUp/PageDown scroll its view;
/// any other key is encoded with `lumen_term::encode` (honouring DECCKM) and
/// queued non-blocking onto the master. Returns whether the view offset moved.
fn take_pty_key(shared: &Shared, tty: &Tty, pending: &mut PendingInput, k: KeyEvent) -> bool {
    let KeyEvent { code, action: KeyAction::Press { text }, mods, .. } = k else { return false };
    match code {
        KeyCode::PageUp | KeyCode::PageDown if mods.is_shifted() => {
            let pages = if code == KeyCode::PageUp { 1 } else { -1 };
            term::scroll_half_pages_of(&mut shared.term.lock(), pages)
        }
        _ => {
            let (app_cursor, moved) = {
                let mut t = shared.term.lock();
                (t.application_cursor(), t.reset_view())
            };
            let mut buf = [0u8; MAX_KEY_BYTES];
            let n = encode_key_event(code, text, mods, EncodeOpts::tty(app_cursor), &mut buf);
            if n > 0 {
                pending.push(shared.id, &buf[..n]);
                pending.flush(tty);
            }
            moved
        }
    }
}

/// Draw what changed in `t` onto `s` (the grid [`PAD`] in), the cursor as
/// `look`; what it drew.
fn render_on(
    s: &mut Surface,
    r: &mut Renderer,
    t: &mut Terminal,
    cell_w: usize,
    look: Option<CursorLook>,
) -> Damage<16> {
    let mut px = OnSurface { s, damage: Damage::new() };
    r.render(t, &mut Cells { px: &mut px, x0: PAD, y0: PAD, cell_w }, look);
    px.damage
}

/// Draw what changed in the grid onto the window's surface, then commit it.
fn draw(h: &mut WindowHandle, shared: &Shared, view: &mut View, look: Option<CursorLook>) {
    let damage = render_on(h.surface_mut(), &mut view.renderer, &mut shared.term.lock(), view.cell_w, look);
    if !damage.is_empty() {
        h.commit(damage.rects());
    }
}

/// A window's surface as `term::Pixels`, noting what is drawn.
struct OnSurface<'a> {
    s: &'a mut Surface,
    damage: Damage<16>,
}

impl OnSurface<'_> {
    fn touched(&mut self, x: usize, y: usize, w: usize, h: usize) {
        self.damage.add(Rect::new(x as i32, y as i32, w as u32, h as u32));
    }
}

impl Pixels for OnSurface<'_> {
    fn width(&self) -> usize {
        self.s.width() as usize
    }

    fn uncover(&mut self, _: usize, _: usize, _: usize, _: usize) {}

    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
        self.s.fill_rect(Rect::new(x as i32, y as i32, w as u32, h as u32), rgb);
        self.touched(x, y, w, h);
    }

    fn glyph(&mut self, x: usize, y: usize, c: char, ink: Ink, max_w: usize) -> usize {
        let s = &mut *self.s;
        let (w, h) = fb::glyph_pixels(c, ink.style(), max_w, |dx, dy, rgb| {
            s.set_pixel((x + dx) as i32, (y + dy) as i32, rgb);
        });
        self.touched(x, y, w, h);
        w
    }

    fn move_pixel_rows(&mut self, from: usize, to: usize, len: usize) {
        self.s.move_rows(from as u32, to as u32, len as u32);
        let w = self.width();
        self.touched(0, to, w, len);
    }
}

/// A kernel-shell terminal window as the shell's console.
pub struct WindowConsole {
    shared: Arc<Shared>,
}

impl fmt::Write for WindowConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        term::write_text(&mut self.shared.term.lock(), s);
        self.shared.output.store(true, Ordering::Release);
        self.shared.owner.wake();
        Ok(())
    }
}

impl crate::shell::Console for WindowConsole {
    fn read_key(&mut self) -> Key {
        loop {
            if let Some(key) = self.try_key() {
                return key;
            }
            let s = &self.shared;
            let live = s.owner.live();
            {
                let k = s.keys.lock();
                if k.queue.is_empty()
                    && !s.is_closed()
                    && let Some(w) = &live
                {
                    w.set_busy(false);
                }
            }
            drop(live);
            s.key_wait.wait_until(|| s.is_closed() || !s.keys.lock().queue.is_empty());
        }
    }

    fn try_key(&mut self) -> Option<Key> {
        if self.closed() {
            return Some(Key::Closed);
        }
        self.shared.keys.lock().queue.pop_front()
    }

    fn name(&self) -> &'static str {
        "a terminal window"
    }

    fn place(&self) -> Place {
        Place::Window(self.shared.id)
    }

    fn closed(&self) -> bool {
        self.shared.is_closed()
    }
}

fn find_open(id: u32) -> Result<Arc<Shared>, String> {
    let found = OPEN.lock().iter().filter_map(Weak::upgrade).find(|s| s.id == id && !s.is_closed());
    found.ok_or_else(|| format!("no terminal window {id}"))
}

/// Terminal window `id`'s view as text (`term text <window>`).
pub fn view_text(id: u32) -> Result<ViewText, String> {
    Ok(find_open(id)?.view_text())
}

/// Submit a resize request to `shared`'s owner thread and wait for its reply.
fn resize_shared(shared: &Shared, cols: usize, rows: usize) -> Result<(), String> {
    if cols == 0 || rows == 0 || cols > u16::MAX as usize || rows > u16::MAX as usize {
        return Err(format!("invalid terminal size {cols}x{rows}"));
    }
    if !shared.is_pty {
        return Err(String::from("only PTY terminal windows can be resized"));
    }
    let reply = Arc::new((SpinLock::new(None), WaitQueue::new()));
    let queued = {
        let mut slot = shared.resize_req.lock();
        if slot.is_some() {
            false
        } else {
            *slot = Some(ResizeReq { cols, rows, reply: Arc::clone(&reply) });
            true
        }
    };
    if !queued {
        return Err(String::from("resize already in progress"));
    }
    shared.owner.wake();
    let deadline = crate::time::now_ns().saturating_add(RESIZE_TIMEOUT_NS);
    let _ = reply.1.wait_until_or_deadline(deadline, || reply.0.lock().is_some() || shared.is_closed());
    let result = reply.0.lock().take();
    match result {
        Some(res) => res,
        None if shared.is_closed() => Err(String::from("window closed")),
        None => Err(String::from("timed out waiting for terminal window to resize")),
    }
}

/// Resize PTY terminal window `id` to `cols` × `rows` (`term size`).
pub fn resize(id: u32, cols: usize, rows: usize) -> Result<(), String> {
    if cols == 0 || rows == 0 || cols > u16::MAX as usize || rows > u16::MAX as usize {
        return Err(format!("invalid terminal size {cols}x{rows}"));
    }
    let shared = find_open(id)?;
    resize_shared(&shared, cols, rows)
}

// -- ktests --------------------------------------------------------------------

/// Closes its console when dropped: a ktest that starts a window's shell
/// keeps one, so failing half-way leaves no shell blocked for good.
#[cfg(feature = "ktest")]
struct CloseAfter(Arc<Shared>);

#[cfg(feature = "ktest")]
impl Drop for CloseAfter {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// A window and its console's shared part on a desktop with no screen, its
/// focus gain (from the opening) and theme read, for the ktests.
#[cfg(feature = "ktest")]
fn test_shared(d: &desktop::Desktop) -> Result<(Arc<Shared>, WindowHandle), &'static str> {
    let mut h = d.open_window("t", 64, 64).map_err(|_| "a window")?;
    while h.next_event().is_some() {}
    let shared = Shared::new(h.id(), h.waker());
    Ok((shared, h))
}

/// Start a shell on `shared`'s console (see [`CloseAfter`]).
#[cfg(feature = "ktest")]
fn test_shell(shared: &Arc<Shared>) -> Result<sched::JoinHandle, &'static str> {
    let console = WindowConsole { shared: shared.clone() };
    sched::spawn("ktest-term-sh", move || crate::shell::run_in_window(console, COLS)).map_err(|_| "spawn failed")
}

/// Hand the shell `text`'s keys, as the owner does.
#[cfg(feature = "ktest")]
fn type_text(shared: &Shared, text: &str) -> Result<(), &'static str> {
    for c in text.chars() {
        shared.give(Key::from_press(Some(c), None, lumen_input::Mods::NONE).ok_or("a key")?);
    }
    Ok(())
}

/// Wait (polling, at most 10 s) until `done` holds.
#[cfg(feature = "ktest")]
fn wait_until(what: &'static str, done: impl Fn() -> bool) -> Result<(), &'static str> {
    let deadline = crate::time::now_ns() + 10_000_000_000;
    while !done() {
        if crate::time::now_ns() >= deadline {
            return Err(what);
        }
        let _ = sched::sleep(5_000_000);
    }
    Ok(())
}

/// Wait until `shared`'s shell waits at its prompt with no key queued (its
/// window not busy).
#[cfg(feature = "ktest")]
fn wait_prompt(shared: &Shared, h: &WindowHandle) -> Result<(), &'static str> {
    wait_until("the shell never waited at its prompt", || {
        !h.is_busy() && shared.view_text().rows.iter().any(|r| r == "lumen>")
    })
}

/// Spawn a tiny ring-3 process running `code` on `tty`.
#[cfg(feature = "ktest")]
fn spawn_pty_program_for_test(
    name: &'static str,
    code: &[u8],
    tty: Arc<Tty>,
    wake: Option<Waker>,
) -> Result<SpawnedElf, &'static str> {
    use crate::mm::user_vm::AddressSpace;
    use lumen_mm::FRAME_SIZE;
    use lumen_vm::Prot;

    const CODE_VA: u64 = 0x0000_0000_0040_0000;
    const STACK_VA: u64 = 0x0000_0000_0050_0000;
    const DATA_VA: u64 = 0x0000_0000_0060_0000;

    let space = Arc::new(AddressSpace::new().map_err(|_| "no AddressSpace")?);
    space.map_eager_with_bytes(CODE_VA, FRAME_SIZE, Prot::READ | Prot::EXEC, code).map_err(|_| "map code")?;
    space.map_eager_with_bytes(STACK_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[]).map_err(|_| "map stack")?;
    space.map_eager_with_bytes(DATA_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, &[]).map_err(|_| "map data")?;

    crate::user::spawn_elf_process(
        name,
        space,
        CODE_VA,
        STACK_VA + FRAME_SIZE,
        crate::linux::process::ConsoleIo::Pty(tty),
        None,
        wake,
    )
}

/// Spawn a tiny ring-3 process on `tty` that blocks in `read(0, buf, 1)` and
/// exits 0 once it receives EOF or 1 byte (or is killed by SIGHUP/SIGKILL).
#[cfg(feature = "ktest")]
fn spawn_pty_reader_for_test(tty: Arc<Tty>, wake: Option<Waker>) -> Result<SpawnedElf, &'static str> {
    const DATA_VA: u64 = 0x0000_0000_0060_0000;

    // x86-64 machine code:
    //   xor eax, eax          ; __NR_read = 0
    //   xor edi, edi          ; fd = 0
    //   mov esi, DATA_VA      ; buf = DATA_VA
    //   mov edx, 1            ; count = 1
    //   syscall
    //   mov eax, 231          ; __NR_exit_group = 231
    //   xor edi, edi          ; status = 0
    //   syscall
    let mut code = Vec::new();
    code.extend_from_slice(&[0x31, 0xc0]); // xor eax, eax
    code.extend_from_slice(&[0x31, 0xff]); // xor edi, edi
    code.push(0xbe);
    code.extend_from_slice(&(DATA_VA as u32).to_le_bytes()); // mov esi, DATA_VA
    code.push(0xba);
    code.extend_from_slice(&1u32.to_le_bytes()); // mov edx, 1
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.push(0xb8);
    code.extend_from_slice(&crate::linux::general::__NR_exit_group.to_le_bytes()); // mov eax, __NR_exit_group
    code.extend_from_slice(&[0x31, 0xff]); // xor edi, edi
    code.extend_from_slice(&[0x0f, 0x05]); // syscall

    spawn_pty_program_for_test("ktest-pty-rd", &code, tty, wake)
}

/// Spawn a tiny ring-3 process on `tty` that blocks in `pause()` and never
/// reads stdin, exiting only on `SIGHUP`/`SIGKILL` when the master hangs up.
#[cfg(feature = "ktest")]
fn spawn_pty_pauser_for_test(tty: Arc<Tty>, wake: Option<Waker>) -> Result<SpawnedElf, &'static str> {
    // x86-64 machine code:
    //   mov eax, __NR_pause      ; 34
    //   syscall
    //   mov eax, __NR_exit_group ; 231
    //   xor edi, edi             ; status = 0
    //   syscall
    let mut code = Vec::new();
    code.push(0xb8);
    code.extend_from_slice(&crate::linux::general::__NR_pause.to_le_bytes()); // mov eax, __NR_pause
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.push(0xb8);
    code.extend_from_slice(&crate::linux::general::__NR_exit_group.to_le_bytes()); // mov eax, __NR_exit_group
    code.extend_from_slice(&[0x31, 0xff]); // xor edi, edi
    code.extend_from_slice(&[0x0f, 0x05]); // syscall

    spawn_pty_program_for_test("ktest-pty-ps", &code, tty, wake)
}

crate::ktest!(
    fn a_window_shell_runs_a_line_and_ends_when_closed() {
        use crate::{kassert, kassert_eq};
        let d = desktop::Desktop::without_screen();
        let (shared, mut h) = test_shared(&d)?;
        let _close = CloseAfter(shared.clone());
        let shell = test_shell(&shared)?;
        type_text(&shared, "echo from-the-window\n")?;
        let deadline = crate::time::now_ns() + 5_000_000_000;
        let ran = |s: &Shared| s.view_text().rows.iter().any(|r| r == "from-the-window");
        while !ran(&shared) {
            kassert!(matches!(h.wait_event_until(Some(deadline), Animating::No), Wait::Woken));
            kassert!(crate::time::now_ns() < deadline);
        }
        kassert!(shared.output.load(Ordering::Acquire));
        shared.close();
        sched::join_bounded(shell)?;
        let mut console = WindowConsole { shared: shared.clone() };
        use crate::shell::Console;
        kassert!(console.closed());
        kassert_eq!(console.try_key(), Some(Key::Closed));
        kassert_eq!(console.read_key(), Key::Closed);
        kassert_eq!(console.place(), Place::Window(h.id()));
        Ok(())
    }
);

crate::ktest!(
    fn a_key_given_to_the_shell_makes_its_window_busy_at_once() {
        use crate::kassert;
        let d = desktop::Desktop::without_screen();
        let (shared, h) = test_shared(&d)?;
        kassert!(h.is_busy());
        let _close = CloseAfter(shared.clone());
        let shell = test_shell(&shared)?;
        wait_prompt(&shared, &h)?;
        shared.give(Key::Char('x'));
        kassert!(h.is_busy());
        shared.close();
        sched::join_bounded(shell)?;
        Ok(())
    }
);

crate::ktest!(
    fn closing_a_window_ends_what_its_shell_runs() {
        let d = desktop::Desktop::without_screen();
        let cases = [
            ("rhai", "rhai>", false),
            ("top", "top:", true),
            ("rhai -e 'let n=0; loop { n+=1; if n==2000 || n==4000 { print(n) } }'", "4000", true),
        ];
        for (command, started, busy) in cases {
            let (shared, h) = test_shared(&d)?;
            let _close = CloseAfter(shared.clone());
            let shell = test_shell(&shared)?;
            wait_prompt(&shared, &h)?;
            type_text(&shared, command)?;
            type_text(&shared, "\n")?;
            let rows = || shared.view_text().rows;
            if let Err(e) = wait_until("the command never started", || rows().iter().any(|r| r.starts_with(started))) {
                crate::ktest::diag(format_args!("{command}: the screen: {:?}", rows()));
                return Err(e);
            }
            crate::kassert!(shared.keys.lock().queue.is_empty());
            if busy {
                crate::kassert!(h.is_busy());
            } else {
                wait_until("the window stayed busy with the REPL waiting", || !h.is_busy())?;
            }
            shared.close();
            sched::join_bounded(shell)?;
            if command.starts_with("rhai -e") {
                let ended = rows().into_iter().filter(|r| r.starts_with("rhai: ") && r != "rhai: stopped (Ctrl-C)");
                crate::kassert_eq!(ended.collect::<Vec<_>>(), Vec::<String>::new());
            }
            drop(h);
        }
        Ok(())
    }
);

crate::ktest!(
    fn a_window_s_owner_joins_its_shell_before_it_ends() {
        use crate::kassert;
        let d = desktop::Desktop::without_screen();
        let (shared, h) = test_shared(&d)?;
        let _close = CloseAfter(shared.clone());
        let release = Arc::new((WaitQueue::new(), AtomicBool::new(false)));
        let r = release.clone();
        let shell = sched::spawn("ktest-busy-sh", move || r.0.wait_until(|| r.1.load(Ordering::Acquire)))
            .map_err(|_| "spawn failed")?;
        let id = h.id();
        let o = shared.clone();
        let owner_thread = sched::spawn("ktest-owner", move || owner(h, o, shell)).map_err(|_| "spawn failed")?;
        let _ = sched::sleep(20_000_000);
        d.request_close(id)?;
        wait_until("the owner never closed the shell's console", || shared.is_closed())?;
        kassert!(owner_thread.thread().state() != sched::State::Dead);
        release.1.store(true, Ordering::Release);
        release.0.wake_all();
        sched::join_bounded(owner_thread)?;
        Ok(())
    }
);

crate::ktest!(
    fn keys_past_the_queue_s_room_are_dropped_and_counted() {
        use crate::kassert_eq;
        const SAID: &str = "its shell isn't reading: dropping keys";
        let d = desktop::Desktop::without_screen();
        let (shared, _h) = test_shared(&d)?;
        let before = desktop::logged(SAID)?;
        for _ in 0..KEYS_MAX + 3 {
            shared.give(Key::Char('x'));
        }
        {
            let k = shared.keys.lock();
            kassert_eq!(k.queue.len(), KEYS_MAX);
            kassert_eq!(k.dropped, 3);
        }
        kassert_eq!(desktop::logged(SAID)? - before, 1);
        Ok(())
    }
);

crate::ktest!(
    fn a_request_to_a_terminal_window_is_answered_no_node() {
        // A request naming an id that is not the terminal node is answered
        // "no node", never dropped.
        use crate::kassert;
        let d = desktop::Desktop::without_screen();
        let (shared, mut h) = test_shared(&d)?;
        let (req, cell) = crate::ui::Request::new(1, lumen_ui::Action::Press);
        kassert!(d.push_request(h.id(), req).is_ok());
        let mut view = View::new(COLS, ROWS);
        let e = h.next_event().ok_or("no request queued")?;
        kassert!(!view.take_shell(&mut h, &shared, e));
        let served = cell.take();
        kassert!(matches!(
            served,
            Some(crate::ui::Answer::Ran(lumen_ui::Served::Error(lumen_ui::InvokeError::NoNode)))
        ));
        Ok(())
    }
);

crate::ktest!(
    fn a_terminal_window_s_cells_look_as_the_console_s() {
        use crate::kassert;
        let cell_w = term::cell_width();
        let mut s = Surface::new((4 * cell_w + 2 * PAD) as u32, (CELL_H + 2 * PAD) as u32);
        s.fill(fb::BG);
        let mut t = Terminal::new(4, 1, 0);
        t.write(b"\x1b[1;31mA\x1b[0m");
        let mut r = Renderer::new(4, 1);
        let damage = render_on(&mut s, &mut r, &mut t, cell_w, Some(CursorLook::Hollow));
        kassert!(!damage.is_empty());
        let red = lumen_term::palette::rgb(1);
        let ink = Ink { weight: noto_sans_mono_bitmap::FontWeight::Bold, fg: red, bg: fb::BG };
        let mut same = true;
        let _ = fb::glyph_pixels('A', ink.style(), cell_w, |dx, dy, rgb| {
            same &= s.pixel((PAD + dx) as i32, (PAD + dy) as i32) == Some(rgb);
        });
        kassert!(same);
        let (x, y, mid) = ((PAD + cell_w) as i32, PAD as i32, (PAD + CELL_H / 2) as i32);
        kassert!(s.pixel(x, y) == Some(fb::TEXT));
        kassert!(s.pixel(x + cell_w as i32 - 1, mid) == Some(fb::TEXT));
        kassert!(s.pixel(x + 2, mid) == Some(fb::BG));
        Ok(())
    }
);

crate::ktest!(
    fn a_window_s_scrolled_pixels_match_a_full_repaint() {
        use crate::kassert;
        let cell_w = term::cell_width();
        let (w, h) = client_size();
        let mut stepped = Surface::new(w, h);
        stepped.fill(fb::BG);
        let mut t = Terminal::new(COLS, ROWS, SCROLLBACK);
        let mut r = Renderer::new(COLS, ROWS);
        for i in 0..ROWS + 7 {
            term::write_text(&mut t, &format!("\x1b[4{}mline {i}: {}\x1b[0m", i % 8, "#".repeat(i % 20)));
            let _ = render_on(&mut stepped, &mut r, &mut t, cell_w, Some(CursorLook::Solid));
            term::write_text(&mut t, "\n");
            let _ = render_on(&mut stepped, &mut r, &mut t, cell_w, Some(CursorLook::Solid));
        }
        let mut whole = Surface::new(w, h);
        whole.fill(fb::BG);
        let mut fresh = Renderer::new(COLS, ROWS);
        fresh.forget(&mut t);
        let _ = render_on(&mut whole, &mut fresh, &mut t, cell_w, Some(CursorLook::Solid));
        kassert!((0..h).all(|y| stepped.row(y) == whole.row(y)));
        Ok(())
    }
);

crate::ktest!(
    fn pty_spawn_sets_stdio_session_and_ctty() {
        // Spawning a Linux process on `ConsoleIo::Pty` sets fds 0, 1 and 2 to
        // `/dev/pts/N` slave descriptions, makes the process a session leader,
        // attaches the slave as its controlling terminal, and preserves the
        // initial 80x24 winsize set before spawn.
        use crate::{kassert, kassert_eq};
        let (_master_inode, tty) = crate::vfs::devpts::allocate_master().map_err(|_| "allocate_master")?;
        let mut master = MasterGuard::new(tty);
        master.tty().unlock_slave();
        let _ = master.tty().set_winsize(lumen_tty::Winsize {
            ws_row: ROWS as u16,
            ws_col: COLS as u16,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        let mut child = spawn_pty_reader_for_test(Arc::clone(master.tty()), None)?;
        let pid = child.pid();

        let proc = crate::linux::process::lookup(pid).ok_or("spawned process missing")?;
        let (sid, pgid) = crate::linux::process::with_tty_processes(|tree, _| (tree.sid(pid), tree.pgid(pid)));
        kassert_eq!(sid, Some(pid));
        kassert_eq!(pgid, Some(pid));
        let ctty = proc.controlling_tty().ok_or("no controlling tty")?;
        kassert!(Arc::ptr_eq(&ctty, master.tty()));

        let expected_path = format!("/dev/pts/{}", master.tty().number);
        for fd in [0, 1, 2] {
            let file = proc.fd_file(fd).ok_or("missing stdio fd")?;
            kassert_eq!(file.path.as_ref(), expected_path.as_bytes());
            kassert!(file.inode().is_tty());
        }
        let ws = master.tty().winsize();
        kassert_eq!((ws.ws_row, ws.ws_col), (ROWS as u16, COLS as u16));

        // Feed one line so the reader exits cleanly.
        let _ = master.tty().write_master_nonblock(b"x\n");
        let exit = child.join();
        kassert_eq!(exit, Some(UserExit::Exited(0)));
        master.close();
        Ok(())
    }
);

crate::ktest!(
    fn pty_spawn_shares_stdio_description_and_releases_refs_on_exit() {
        // Fds 0, 1 and 2 of a PTY process share a single `/dev/pts/N` slave
        // open file description counted once per descriptor (`fd_ref_count == 3`),
        // and exiting releases all three references back to 0 without underflow.
        use crate::{kassert, kassert_eq};
        let (_master_inode, tty) = crate::vfs::devpts::allocate_master().map_err(|_| "allocate_master")?;
        let mut master = MasterGuard::new(tty);
        master.tty().unlock_slave();
        let mut child = spawn_pty_reader_for_test(Arc::clone(master.tty()), None)?;
        let pid = child.pid();

        let proc = crate::linux::process::lookup(pid).ok_or("spawned process missing")?;
        let fd0 = proc.fd_file(0).ok_or("missing fd 0")?;
        let fd1 = proc.fd_file(1).ok_or("missing fd 1")?;
        let fd2 = proc.fd_file(2).ok_or("missing fd 2")?;
        kassert!(Arc::ptr_eq(&fd0, &fd1));
        kassert!(Arc::ptr_eq(&fd0, &fd2));
        kassert_eq!(fd0.fd_ref_count(), 3);
        drop((fd1, fd2, proc));

        let _ = master.tty().write_master_nonblock(b"x\n");
        let exit = child.join();
        kassert_eq!(exit, Some(UserExit::Exited(0)));
        kassert_eq!(fd0.fd_ref_count(), 0);
        kassert_eq!(fd0.end_refs(), 0);
        master.close();
        Ok(())
    }
);

crate::ktest!(
    fn pty_resize_sends_one_sigwinch_on_change_only() {
        // Drive resizes through the live `pty_owner` thread (both the
        // `Shared::resize_req` / `term size` path and the automation
        // `Action::Resize` path) so every lock transition matches real runs:
        // a resize to a new size sends one SIGWINCH to the foreground group
        // (counted in `Tty::winch_sent`), and a resize to the same size sends
        // none.
        use crate::{kassert, kassert_eq};
        let d = desktop::Desktop::without_screen();
        let (w, h_px) = client_size();
        let h = d.open_window("pty-resize", w, h_px).map_err(|_| "open window")?;
        let id = h.id();
        let shared = Shared::new_pty(id, h.waker());

        let (_master_inode, tty) = crate::vfs::devpts::allocate_master().map_err(|_| "allocate_master")?;
        let master = MasterGuard::new(Arc::clone(&tty));
        tty.unlock_slave();
        let _ = tty.set_winsize(lumen_tty::Winsize {
            ws_row: ROWS as u16,
            ws_col: COLS as u16,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        let child = spawn_pty_reader_for_test(Arc::clone(&tty), Some(h.waker()))?;
        let o = shared.clone();
        let owner_thread =
            sched::spawn("ktest-pty-rsz", move || pty_owner(h, o, master, child)).map_err(|_| "spawn owner")?;

        let check = (|| -> crate::ktest::TestResult {
            wait_until("terminal node published", || {
                d.tree_rows(Some(id))
                    .is_ok_and(|rows| rows.iter().any(|r| r.node.role() == Role::Terminal && r.node.name() == "text"))
            })?;
            let rows = d.tree_rows(Some(id)).map_err(|_| "tree_rows")?;
            let term_node =
                rows.iter().find(|r| r.node.role() == Role::Terminal).ok_or("missing terminal node")?.node.id().get();
            let before = tty.winch_sent();

            // First resize (80x24 -> 100x30) via `Shared::resize_req` -> `pty_owner`
            // -> `apply_pty_resize`: exactly one SIGWINCH, updated grid, tty winsize,
            // and window client bounds.
            resize_shared(&shared, 100, 30).map_err(|_| "resize 100x30")?;
            kassert_eq!(tty.winch_sent() - before, 1);
            kassert_eq!(shared.size(), (100, 30));
            kassert_eq!((tty.winsize().ws_row, tty.winsize().ws_col), (30, 100));
            let rows = d.tree_rows(Some(id)).map_err(|_| "tree_rows 100x30")?;
            let bounds =
                rows.iter().find(|r| r.node.role() == Role::Terminal).ok_or("missing terminal node")?.node.bounds();
            kassert_eq!((bounds.w(), bounds.h()), client_size_for(100, 30));

            // Second resize to unchanged 100x30 via `Shared::resize_req`: zero
            // additional SIGWINCH.
            resize_shared(&shared, 100, 30).map_err(|_| "resize unchanged")?;
            kassert_eq!(tty.winch_sent() - before, 1);

            // Automation `Action::Resize` to unchanged 100x30: zero additional SIGWINCH.
            let (req, cell) = Request::new(term_node, Action::Resize { cols: 100, rows: 30 });
            kassert!(d.push_request(id, req).is_ok());
            wait_until("automation resize unchanged answered", || cell.phase() == lumen_ui::Phase::Done)?;
            kassert!(matches!(cell.take(), Some(Answer::Ran(Served::Row { depth: 1, .. }))));
            kassert_eq!(tty.winch_sent() - before, 1);

            // Automation `Action::Resize` back to 80x24: one additional SIGWINCH.
            let (req, cell) = Request::new(term_node, Action::Resize { cols: 80, rows: 24 });
            kassert!(d.push_request(id, req).is_ok());
            wait_until("automation resize 80x24 answered", || cell.phase() == lumen_ui::Phase::Done)?;
            kassert!(matches!(cell.take(), Some(Answer::Ran(Served::Row { depth: 1, .. }))));
            kassert_eq!(tty.winch_sent() - before, 2);
            kassert_eq!(shared.size(), (80, 24));
            kassert_eq!((tty.winsize().ws_row, tty.winsize().ws_col), (24, 80));
            let rows = d.tree_rows(Some(id)).map_err(|_| "tree_rows 80x24")?;
            let bounds =
                rows.iter().find(|r| r.node.role() == Role::Terminal).ok_or("missing terminal node")?.node.bounds();
            kassert_eq!((bounds.w(), bounds.h()), client_size_for(80, 24));
            Ok(())
        })();

        if check.is_err() {
            tty.close(true);
        }
        let close_res = d.request_close(id);
        let join_res = sched::join_bounded(owner_thread);
        check?;
        close_res?;
        join_res?;
        Ok(())
    }
);

crate::ktest!(
    fn ui_tree_answers_while_pty_master_is_full() {
        // With the PTY master input buffer completely full (EAGAIN) and the
        // child not reading, `ui tree` still returns the terminal node and a
        // `ui invoke` `type` request is answered promptly without hanging the
        // owner thread.
        use crate::{kassert, kassert_eq};
        let d = desktop::Desktop::without_screen();
        let (w, h_px) = client_size();
        let h = d.open_window("pty-full", w, h_px).map_err(|_| "open window")?;
        let id = h.id();
        let shared = Shared::new_pty(id, h.waker());

        let (_master_inode, tty) = crate::vfs::devpts::allocate_master().map_err(|_| "allocate_master")?;
        let master = MasterGuard::new(Arc::clone(&tty));
        tty.unlock_slave();
        let _ = tty.set_winsize(lumen_tty::Winsize {
            ws_row: ROWS as u16,
            ws_col: COLS as u16,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        // Spawn a child blocked in `pause()` that never reads stdin so the
        // master input buffer stays full until the window closes and hangs up
        // the session.
        let mut child = spawn_pty_pauser_for_test(Arc::clone(&tty), Some(h.waker()))?;

        // Fill the canonical input buffer with completed lines (`\n`) so
        // `records > 0` and `LineDiscipline::accepts` returns false once the
        // 4096-byte buffer is full (without `\n`, canonical overflow replaces
        // the last byte instead of returning `EAGAIN`). Bound iterations so a
        // regression fails instead of hanging.
        let fill = (|| -> crate::ktest::TestResult {
            let mut chunk = [b'a'; 256];
            chunk[255] = b'\n';
            for _ in 0..64 {
                match tty.write_master_nonblock(&chunk) {
                    Ok(_) => {}
                    Err(errno::EAGAIN) => {
                        kassert_eq!(tty.write_master_nonblock(b"x"), Err(errno::EAGAIN));
                        return Ok(());
                    }
                    Err(_) => return Err("unexpected error filling master"),
                }
            }
            Err("pty master never returned EAGAIN while filling")
        })();
        if let Err(e) = fill {
            drop(master);
            if child.wait_exit_until(crate::time::now_ns().saturating_add(5_000_000_000)) {
                let _ = child.join();
            }
            return Err(e);
        }

        let o = shared.clone();
        let owner_thread =
            sched::spawn("ktest-pty-own", move || pty_owner(h, o, master, child)).map_err(|_| "spawn owner")?;

        let check = (|| -> crate::ktest::TestResult {
            // `ui tree` answers immediately with the root and the `terminal` node
            // while the master input buffer remains full.
            wait_until("terminal node published", || {
                d.tree_rows(Some(id))
                    .is_ok_and(|rows| rows.iter().any(|r| r.node.role() == Role::Terminal && r.node.name() == "text"))
            })?;
            kassert_eq!(tty.write_master_nonblock(b"x"), Err(errno::EAGAIN));
            let rows = d.tree_rows(Some(id)).map_err(|_| "tree_rows")?;
            let term_node =
                rows.iter().find(|r| r.node.role() == Role::Terminal).ok_or("missing terminal node")?.node.id().get();

            // Even with master full, `ui invoke <node> type` is answered without blocking.
            let (req, cell) = Request::new(term_node, Action::Type(String::from("queued-while-full")));
            kassert!(d.push_request(id, req).is_ok());
            wait_until("type request answered while master full", || cell.phase() == lumen_ui::Phase::Done)?;
            kassert!(matches!(cell.take(), Some(Answer::Ran(Served::Row { depth: 1, .. }))));

            // The master stayed full and `ui tree` still answers with the terminal node.
            kassert_eq!(tty.write_master_nonblock(b"x"), Err(errno::EAGAIN));
            let rows = d.tree_rows(Some(id)).map_err(|_| "tree_rows after type")?;
            kassert!(rows.iter().any(|r| r.node.role() == Role::Terminal && r.node.name() == "text"));
            Ok(())
        })();

        // Closing the window hangs up the master, ends the child and owner.
        // If `check` failed (e.g. an owner regression blocked on a master
        // write), also hang up `tty` so the owner wakes and joins cleanly.
        if check.is_err() {
            tty.close(true);
        }
        let close_res = d.request_close(id);
        let join_res = sched::join_bounded(owner_thread);
        check?;
        close_res?;
        join_res?;
        Ok(())
    }
);
