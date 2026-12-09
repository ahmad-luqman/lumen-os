//! Terminal windows (#155, #652; ARCHITECTURE sections 8 and 11):
//!
//! - **Kernel-shell windows** (`terminal`): two threads (`terminal` owner +
//!   `term-shell`), the M2 terminal 80×24 with 100 lines of scrollback,
//!   Shift+PageUp/PageDown scrolling, blinking cursor while focused vs hollow
//!   steady cursor when unfocused, busy tracked under `Shared::keys`, no
//!   canvas (`Place::Window`), and close via `Key::Closed` (`Key::interrupts`);
//!   full kernel-shell details live in ARCHITECTURE section 11.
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
use core::num::NonZeroU16;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use lumen_gfx::{Damage, Rect, Surface};
use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
use lumen_shell::Key;
use lumen_term::encode::{EncodeOpts, KeyMode, MAX_KEY_BYTES, TermKey, encode_key, encode_key_event, parse_key_name};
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
use crate::user::SpawnedElf;
#[cfg(feature = "ktest")]
use crate::user::UserExit;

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
/// Refusal text returned when `term size` or `ui invoke resize` targets a
/// kernel-shell terminal window (matched by scenarios).
const ONLY_PTY_RESIZE_ERR: &str = "only PTY terminal windows can be resized";
/// Grace period after master close (`SIGHUP`) before sending `SIGKILL` to the
/// PTY session.
const PTY_CLOSE_GRACE_NS: u64 = 2_000_000_000;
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

/// Validate a terminal grid size once into nonzero `u16`s.
fn validate_size(cols: usize, rows: usize) -> Result<(NonZeroU16, NonZeroU16), String> {
    let c = u16::try_from(cols).ok().and_then(NonZeroU16::new);
    let r = u16::try_from(rows).ok().and_then(NonZeroU16::new);
    match (c, r) {
        (Some(c), Some(r)) => Ok((c, r)),
        _ => Err(format!("invalid terminal size {cols}x{rows}")),
    }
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
    cols: NonZeroU16,
    rows: NonZeroU16,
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
    /// dropped and counted, the window's first drop warned about. Returns
    /// `true` if queued, `false` if dropped. The window is marked busy under
    /// the keys' lock with the key queued, so "a key queued or the shell
    /// running" and "busy" agree at every instant (the window held first, so
    /// its last reference never goes under that lock).
    fn give(&self, key: Key) -> bool {
        let live = self.owner.live();
        let (queued, first_drop) = {
            let mut k = self.keys.lock();
            let (queued, first_drop) = if k.queue.len() < KEYS_MAX {
                k.queue.push_back(key);
                (true, false)
            } else {
                k.dropped += 1;
                (false, k.dropped == 1)
            };
            if let Some(w) = &live {
                w.set_busy(true);
            }
            (queued, first_drop)
        };
        drop(live);
        self.key_wait.wake_all();
        if first_drop {
            log::warn!(target: "termwin", "terminal window {}: its shell isn't reading: dropping keys", self.id);
        }
        queued
    }

    /// Queue every character in `text` for the kernel shell (shared by
    /// `Action::Type` and ktests), returning `(dropped, total)` keys attempted.
    fn give_text(&self, text: &str) -> (usize, usize) {
        let (mut dropped, mut total) = (0usize, 0usize);
        for c in text.chars() {
            if let Some(key) = Key::from_press(Some(c), None, Mods::NONE) {
                total += 1;
                if !self.give(key) {
                    dropped += 1;
                }
            }
        }
        (dropped, total)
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
        lumen_term::join_rows_capped(&view.rows, MAX_AUTOMATION_TEXT)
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

/// Roll back `OPENED` after a failed open so a failed window doesn't burn its
/// number (unless another window opened meanwhile).
fn rollback_opened(n: u32) {
    let _ = OPENED.compare_exchange(n, n - 1, Ordering::Relaxed, Ordering::Relaxed);
}

fn open_window_slot() -> Result<(WindowHandle, u32), String> {
    if let Some(why) = desktop::refused_while_paused() {
        return Err(String::from(why));
    }
    let n = OPENED.fetch_add(1, Ordering::Relaxed) + 1;
    let title = format!("Terminal-{n}");
    let (w, h) = client_size();
    let (x, y) = corner(n);
    match desktop::open_window_at(&title, w, h, x, y, crate::desktop::Focus::Take) {
        Ok(handle) => Ok((handle, n)),
        Err(e) => {
            rollback_opened(n);
            Err(match e {
                desktop::OpenError::NoDesktop => String::from("no desktop (`desktop` starts it)"),
                desktop::OpenError::TooBig => format!("the screen is smaller than a terminal window ({w}x{h})"),
                e => format!("no window: {e}"),
            })
        }
    }
}

fn register_open(shared: &Arc<Shared>) {
    let mut entry = Some(Arc::downgrade(shared));
    loop {
        let need = {
            let mut open = OPEN.lock();
            if open.len() < open.capacity() {
                open.push(entry.take().expect("entry present"));
                return;
            }
            let live = open.iter().filter(|w| w.strong_count() > 0).count();
            live.saturating_mul(2).max(4)
        };
        // Allocate the replacement backing outside `OPEN` so the heap is never
        // entered under a leaf lock; dead `Weak` entries drop with `old` after
        // the lock is released.
        let mut grown = Vec::with_capacity(need);
        let old = {
            let mut open = OPEN.lock();
            let live = open.iter().filter(|w| w.strong_count() > 0).count();
            if live < grown.capacity() {
                for w in open.iter() {
                    if w.strong_count() > 0 {
                        grown.push(w.clone());
                    }
                }
                grown.push(entry.take().expect("entry present"));
                Some(core::mem::replace(&mut *open, grown))
            } else {
                None
            }
        };
        if old.is_some() {
            return;
        }
    }
}

/// `terminal`: open a kernel-shell terminal window titled `Terminal-<n>`.
pub fn open() -> Result<u32, String> {
    let (handle, slot_n) = open_window_slot()?;
    let id = handle.id();
    let shared = Shared::new(id, handle.waker());
    register_open(&shared);
    // The shell first (its prompt waits in the grid for the owner's first
    // drawing); a failure drops the handle, which closes the window.
    let console = WindowConsole { shared: shared.clone() };
    let shell = match sched::spawn("term-shell", move || crate::shell::run_in_window(console, COLS)) {
        Ok(shell) => shell,
        Err(e) => {
            rollback_opened(slot_n);
            return Err(format!("no thread for its shell: {e}"));
        }
    };
    let for_owner = shared.clone();
    if let Err(e) = sched::spawn("terminal", move || owner(handle, for_owner, shell)) {
        // The window is gone with the closure; end the shell (detached
        // with it), which then frees what it holds.
        shared.close();
        rollback_opened(slot_n);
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

    /// Borrow the underlying [`Tty`]. The guard closes the master end once via
    /// [`Self::close`] or `Drop`; callers should not call `tty.close(true)`
    /// directly (a second close is idempotent, but ownership stays here).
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
    let tty = crate::vfs::devpts::allocate_pty().map_err(|e| format!("cannot allocate PTY (errno {e})"))?;
    let master = MasterGuard::new(tty);
    // Keep the slave locked until the spawned session leader has acquired it
    // (`user::spawn_ring3_with_hooks`), so no racing process can steal ctty.
    let _ = master.tty().set_size(COLS as u16, ROWS as u16);

    let (handle, slot_n) = open_window_slot()?;
    let id = handle.id();
    let waker = handle.waker();
    let (child, comm) = match prepared.launch(Arc::clone(master.tty()), Some(waker.clone())) {
        Ok(ok) => ok,
        Err(e) => {
            rollback_opened(slot_n);
            return Err(e);
        }
    };
    let pid = child.pid();
    let sid_ref = child.pid_ref();
    let pts = master.tty().number;
    log::info!(target: "termwin", "pty window {id} runs pid {pid} ({comm}) on /dev/pts/{pts}");

    let shared = Shared::new_pty(id, waker);
    register_open(&shared);
    let for_owner = shared.clone();
    if let Err(e) = sched::spawn("terminal", move || pty_owner(handle, for_owner, master, child)) {
        // `handle` and `master` dropped with the closure (closing the window
        // and hanging up the PTY); SIGKILL the pinned session so no orphan
        // survives.
        shared.close();
        rollback_opened(slot_n);
        kill_session(sid_ref.number());
        drop(sid_ref);
        return Err(format!("no thread for its owner: {e}"));
    }
    drop(sid_ref);
    Ok(id)
}

/// Send `SIGKILL` once to every live member of session `sid` and wait for the
/// session to empty (`link_child` refuses `clone`/`fork` while a fatal signal
/// is pending under `PROCS`, so one pass suffices).
fn kill_session(sid: u32) {
    if crate::linux::process::signal_session(sid, lumen_signal::Signal::KILL) == 0 {
        return;
    }
    while crate::linux::process::session_has_live_members(sid) {
        let _ = sched::sleep(10_000_000);
    }
}

/// Log a PTY session leader's exit (interface matched by scenarios and ktests).
fn log_exit(id: u32, pid: u32, status: i32) {
    log::info!(target: "termwin", "pty window {id}: pid {pid} exited with status {status}");
}

/// Wakes a PTY window's owner thread whenever the tty's readiness changes.
struct PtyPollWaker(Waker);

impl PollWaker for PtyPollWaker {
    fn wake(&self, _ready: PollMask, _defer: &mut PollDefer) {
        self.0.wake();
    }
}

/// Non-blocking master input queue (capped at [`PTY_PENDING_MAX`]).
/// Each key or reply is queued whole or dropped whole (never a partial escape
/// sequence); `type` text is cut only on a UTF-8 char boundary.
struct PendingInput {
    buf: VecDeque<u8>,
    /// Key/`type` bytes dropped (buffer full, hangup, or master write error).
    dropped_keys: u64,
    /// DSR/DA reply bytes dropped because the pending buffer was full.
    dropped_replies: u64,
    drop_warned: bool,
    io_warned: bool,
    hung_up: bool,
}

impl PendingInput {
    fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(256),
            dropped_keys: 0,
            dropped_replies: 0,
            drop_warned: false,
            io_warned: false,
            hung_up: false,
        }
    }

    fn record_full_drop(&mut self, id: u32, drop_n: usize, is_reply: bool) {
        if is_reply {
            self.dropped_replies += drop_n as u64;
        } else {
            self.dropped_keys += drop_n as u64;
        }
        if !self.drop_warned {
            self.drop_warned = true;
            log::warn!(target: "termwin", "pty window {id}: pty master full: dropping input");
        }
    }

    fn warn_io_error(&mut self, id: u32, op: &str, err: u32) {
        if !self.io_warned {
            self.io_warned = true;
            log::warn!(target: "termwin", "pty window {id}: master {op} failed (errno {err})");
        }
    }

    /// Push `bytes` whole (an encoded key) or drop the entire slice so a
    /// partial escape sequence is never queued. Returns bytes dropped.
    fn push_whole(&mut self, id: u32, bytes: &[u8]) -> usize {
        self.push_whole_inner(id, bytes, false)
    }

    /// Push a DSR/DA reply whole or drop the entire slice, counting dropped
    /// reply bytes separately from key bytes.
    fn push_reply(&mut self, id: u32, bytes: &[u8]) -> usize {
        self.push_whole_inner(id, bytes, true)
    }

    fn push_whole_inner(&mut self, id: u32, bytes: &[u8], is_reply: bool) -> usize {
        if bytes.is_empty() {
            return 0;
        }
        let room = PTY_PENDING_MAX.saturating_sub(self.buf.len());
        if bytes.len() <= room {
            self.buf.extend(bytes);
            0
        } else {
            self.record_full_drop(id, bytes.len(), is_reply);
            bytes.len()
        }
    }

    /// Push as much of `text` as fits up to [`PTY_PENDING_MAX`], cutting only
    /// on a UTF-8 char boundary. Returns the number of bytes dropped.
    fn push_text(&mut self, id: u32, text: &str) -> usize {
        if text.is_empty() {
            return 0;
        }
        let room = PTY_PENDING_MAX.saturating_sub(self.buf.len());
        let mut cut = text.len().min(room);
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut > 0 {
            self.buf.extend(&text.as_bytes()[..cut]);
        }
        let drop_n = text.len() - cut;
        if drop_n > 0 {
            self.record_full_drop(id, drop_n, false);
        }
        drop_n
    }

    /// Flush as many bytes as the master accepts without blocking.
    /// Must be called with NO termwin lock held.
    fn flush(&mut self, id: u32, tty: &Tty) {
        while !self.buf.is_empty() {
            let slice = self.buf.as_slices().0;
            let n = slice.len().min(512);
            match tty.write_master_nonblock(&slice[..n]) {
                Ok(written) if written > 0 => {
                    self.buf.drain(..written);
                }
                Ok(_) | Err(errno::EAGAIN) => break,
                Err(errno::EIO) => {
                    // Master hung up; count and discard remaining queued bytes.
                    self.hung_up = true;
                    self.dropped_keys += self.buf.len() as u64;
                    self.buf.clear();
                    break;
                }
                Err(err) => {
                    self.warn_io_error(id, "write", err);
                    self.dropped_keys += self.buf.len() as u64;
                    self.buf.clear();
                    break;
                }
            }
        }
    }
}

/// Dispatches input and automation actions for either a kernel-shell window or
/// a PTY window through one shared event/request path.
enum Input<'a> {
    Shell,
    Pty { tty: &'a Tty, pending: &'a mut PendingInput },
}

impl Input<'_> {
    fn send_text(&mut self, shared: &Shared, text: &str) -> Result<(), String> {
        let _ = shared.term.lock().reset_view();
        match self {
            Input::Shell => {
                let (dropped, total) = shared.give_text(text);
                if dropped > 0 {
                    Err(format!("terminal key queue full: {dropped} of {total} keys dropped"))
                } else {
                    Ok(())
                }
            }
            Input::Pty { tty, pending } => {
                if pending.hung_up {
                    pending.dropped_keys += text.len() as u64;
                    return Err(String::from("pty hung up"));
                }
                let dropped = pending.push_text(shared.id, text);
                pending.flush(shared.id, tty);
                if pending.hung_up {
                    return Err(String::from("pty hung up"));
                }
                if dropped > 0 {
                    let sent = text.len() - dropped;
                    Err(format!(
                        "pty input full: {dropped} of {} bytes dropped (first {sent} queued; text may be cut inside an escape sequence)",
                        text.len()
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn send_key(&mut self, shared: &Shared, name: &str, tk: TermKey) -> Result<(), String> {
        match self {
            Input::Shell => match Key::from_term_key(tk) {
                Some(key) => {
                    let _ = shared.term.lock().reset_view();
                    if shared.give(key) {
                        Ok(())
                    } else {
                        Err(String::from("terminal key queue full: 1 of 1 keys dropped"))
                    }
                }
                None => Err(format!("unsupported key for shell window: {name}")),
            },
            Input::Pty { tty, pending } => {
                let app_cursor = {
                    let mut t = shared.term.lock();
                    let _ = t.reset_view();
                    t.application_cursor()
                };
                let mut buf = [0u8; MAX_KEY_BYTES];
                let n = encode_key(tk, EncodeOpts::tty(app_cursor), &mut buf);
                if n > 0 {
                    if pending.hung_up {
                        pending.dropped_keys += n as u64;
                        return Err(String::from("pty hung up"));
                    }
                    let dropped = pending.push_whole(shared.id, &buf[..n]);
                    pending.flush(shared.id, tty);
                    if pending.hung_up {
                        return Err(String::from("pty hung up"));
                    }
                    if dropped > 0 {
                        return Err(format!("pty input full: {dropped} of {n} bytes dropped"));
                    }
                }
                Ok(())
            }
        }
    }

    fn resize(
        &mut self,
        h: &mut WindowHandle,
        shared: &Shared,
        view: &mut View,
        cols: NonZeroU16,
        rows: NonZeroU16,
    ) -> Result<(), String> {
        match self {
            Input::Shell => Err(String::from(ONLY_PTY_RESIZE_ERR)),
            Input::Pty { tty, .. } => apply_pty_resize(h, shared, view, tty, cols, rows),
        }
    }

    /// Take a physical key press; returns whether the view offset moved.
    fn take_key(&mut self, shared: &Shared, k: KeyEvent) -> bool {
        let KeyEvent { code, action: KeyAction::Press { text }, mods, altgr_composed, .. } = k else { return false };
        match code {
            KeyCode::PageUp | KeyCode::PageDown if mods.is_shifted() => {
                let pages = if code == KeyCode::PageUp { 1 } else { -1 };
                term::scroll_half_pages_of(&mut shared.term.lock(), pages)
            }
            _ => match self {
                Input::Shell => {
                    let Some(key) = Key::from_press(text, Some(code), mods) else { return false };
                    let moved = shared.term.lock().reset_view();
                    let _ = shared.give(key);
                    moved
                }
                Input::Pty { tty, pending } => {
                    let (app_cursor, moved) = {
                        let mut t = shared.term.lock();
                        (t.application_cursor(), t.reset_view())
                    };
                    let mut buf = [0u8; MAX_KEY_BYTES];
                    let n = encode_key_event(
                        code,
                        text,
                        mods,
                        crate::keyboard::key_opts(KeyMode::Tty, app_cursor).with_altgr_composed(altgr_composed),
                        &mut buf,
                    );
                    if n > 0 {
                        let _ = pending.push_whole(shared.id, &buf[..n]);
                        pending.flush(shared.id, tty);
                    }
                    moved
                }
            },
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

    fn focus_gained(&mut self) {
        (self.focused, self.blink_on, self.next_blink) = (true, true, crate::time::now_ns() + BLINK_NS);
        self.tree_dirty = true;
    }

    fn cursor_look(&self) -> Option<CursorLook> {
        if self.focused { self.blink_on.then_some(CursorLook::Solid) } else { Some(CursorLook::Hollow) }
    }

    /// Clear the surface and repaint the whole grid in one commit.
    fn repaint(&mut self, h: &mut WindowHandle, shared: &Shared, look: Option<CursorLook>) {
        // The background, then every cell that isn't blank: one commit.
        let bounds = h.surface_mut().bounds();
        h.surface_mut().fill(fb::BG);
        {
            let mut t = shared.term.lock();
            self.renderer.forget(&mut t);
            let _ = render_on(h.surface_mut(), &mut self.renderer, &mut t, self.cell_w, look);
        }
        h.commit(&[bounds]);
    }

    /// Publish the single `terminal` automation child node and return it so
    /// callers answering `ui invoke` reuse the snapshot without rebuilding the
    /// 64 KiB text twice.
    fn publish(&mut self, h: &mut WindowHandle, shared: &Shared) -> AutomationNode {
        let text = shared.automation_text();
        let bounds = h.surface_mut().bounds();
        let node = AutomationNode::terminal(self.node_id, "text", &text, bounds, self.focused);
        h.publish(alloc::vec![self.node_id], alloc::vec![(1, node.clone())]);
        self.tree_dirty = false;
        node
    }

    fn served_row(&mut self, h: &mut WindowHandle, shared: &Shared) -> Served {
        Served::Row { depth: 1, node: self.publish(h, shared) }
    }

    /// Take one window event; returns whether to close.
    fn take(&mut self, h: &mut WindowHandle, shared: &Shared, input: &mut Input<'_>, e: WindowEvent) -> bool {
        match e {
            WindowEvent::Close => return true,
            WindowEvent::Key(k) => {
                if input.take_key(shared, k) {
                    self.tree_dirty = true;
                }
            }
            WindowEvent::FocusGained { .. } => self.focus_gained(),
            WindowEvent::FocusLost => {
                self.focused = false;
                self.tree_dirty = true;
            }
            // The terminal keeps the console's palette whatever the theme
            // (section 11): the frame is the compositor's to repaint, the
            // client area stays as drawn.
            WindowEvent::Theme(_) => {}
            // No key or button is held here: each press is taken whole.
            WindowEvent::Lost => {}
            // No mouse in a terminal yet.
            WindowEvent::PointerEnter { .. }
            | WindowEvent::PointerLeave
            | WindowEvent::PointerDown { .. }
            | WindowEvent::PointerMove { .. }
            | WindowEvent::PointerUp { .. } => {}
            WindowEvent::Request(req) => self.handle_request(h, shared, input, req),
        }
        false
    }

    fn handle_request(&mut self, h: &mut WindowHandle, shared: &Shared, input: &mut Input<'_>, req: Request) {
        let Ok(started) = req.start() else { return };
        if started.node() != self.node_id.get() {
            started.finish(Answer::Ran(Served::Error(InvokeError::NoNode)));
            return;
        }
        let served = match started.action() {
            Action::Type(text) => match input.send_text(shared, text) {
                Ok(()) => self.served_row(h, shared),
                Err(why) => {
                    let _ = self.publish(h, shared);
                    Served::Failed(why)
                }
            },
            Action::Key(name) => match parse_key_name(name) {
                None => Served::Error(InvokeError::Arguments),
                Some(tk) => match input.send_key(shared, name, tk) {
                    Ok(()) => self.served_row(h, shared),
                    Err(why) => {
                        let _ = self.publish(h, shared);
                        Served::Failed(why)
                    }
                },
            },
            Action::Resize { cols, rows } => match (NonZeroU16::new(*cols), NonZeroU16::new(*rows)) {
                (Some(c), Some(r)) => match input.resize(h, shared, self, c, r) {
                    Ok(()) => self.served_row(h, shared),
                    Err(why) => Served::Failed(why),
                },
                _ => Served::Error(InvokeError::Arguments),
            },
            Action::Focus => {
                if desktop::focus_window(shared.id).is_none() {
                    Served::Error(InvokeError::NoNode)
                } else {
                    self.focus_gained();
                    self.served_row(h, shared)
                }
            }
            other => Served::Error(InvokeError::NotAllowed(Role::Terminal, other.kind())),
        };
        started.finish(Answer::Ran(served));
    }

    /// How the cursor shows now (moving the blink on).
    fn look(&mut self, shared: &Shared) -> Option<CursorLook> {
        let now = crate::time::now_ns();
        if shared.output.swap(false, Ordering::AcqRel) {
            (self.blink_on, self.next_blink) = (true, now + BLINK_NS);
            self.tree_dirty = true;
        } else if self.focused && now >= self.next_blink {
            (self.blink_on, self.next_blink) = (!self.blink_on, now + BLINK_NS);
        }
        self.cursor_look()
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
    cols: NonZeroU16,
    rows: NonZeroU16,
) -> Result<(), String> {
    let (cols_u, rows_u) = (cols.get() as usize, rows.get() as usize);
    let (w, h_px) = client_size_for(cols_u, rows_u);
    // Step 1: resize the window's client area.
    h.resize(w, h_px).map_err(|e| match e {
        desktop::OpenError::TooBig => format!("terminal size {cols}x{rows} ({w}x{h_px} px) does not fit the screen"),
        desktop::OpenError::OutOfMemory => String::from("out of memory resizing terminal window"),
        e => format!("resize failed: {e}"),
    })?;
    // Step 2: resize the grid (allocating outside `Shared::term`) and redraw.
    if shared.size() != (cols_u, rows_u) {
        let bufs = Terminal::prepare_resize(cols_u, rows_u, SCROLLBACK);
        let old = {
            let mut t = shared.term.lock();
            t.apply_resize(bufs)
        };
        drop(old);
        shared.set_size(cols_u, rows_u);
        view.renderer.resize(cols_u, rows_u);
        view.repaint(h, shared, view.cursor_look());
        view.tree_dirty = true;
    }
    // Step 3: TIOCSWINSZ on the master (sends SIGWINCH iff size changed).
    // All termwin and desktop spinlocks are dropped before taking `Tty::lock`.
    let _ = tty.set_size(cols.get(), rows.get());
    Ok(())
}

/// Drain up to 64 KiB of non-blocking output from the PTY master into the
/// terminal grid, queueing any DSR/DA replies for non-blocking write back.
/// Holds NO termwin lock across `Tty::read_master_nonblock`.
fn drain_pty_master(shared: &Shared, tty: &Tty, pending: &mut PendingInput) -> bool {
    let mut buf = [0u8; 4096];
    let mut reply_buf = [0u8; lumen_term::REPLY_CAP];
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
                    let _ = pending.push_reply(shared.id, &reply_buf[..reply_len]);
                }
            }
            Err(err) => {
                pending.warn_io_error(shared.id, "read", err);
                break;
            }
        }
    }
    if got_any {
        shared.output.store(true, Ordering::Release);
    }
    pending.flush(shared.id, tty);
    got_any
}

/// A kernel-shell terminal window's owner: draw the grid, publish its
/// `terminal` node, hand keys to the shell, blink the cursor while focused,
/// until closed; then end the shell and free the window.
fn owner(mut h: WindowHandle, shared: Arc<Shared>, shell: sched::JoinHandle) {
    let mut view = View::new(COLS, ROWS);
    let mut input = Input::Shell;
    view.repaint(&mut h, &shared, None);
    let _ = view.publish(&mut h, &shared);
    'events: loop {
        let (deadline, animating) =
            if view.focused { (Some(view.next_blink), Animating::Yes) } else { (None, Animating::No) };
        if let Wait::Event(e) = h.wait_event_until(deadline, animating) {
            if e.is_hover() {
                continue;
            }
            if view.take(&mut h, &shared, &mut input, e) {
                break;
            }
        }
        // Everything pending, then one drawing.
        while let Some(e) = h.next_event() {
            if e.is_hover() {
                continue;
            }
            if view.take(&mut h, &shared, &mut input, e) {
                break 'events;
            }
        }
        let look = view.look(&shared);
        draw(&mut h, &shared, &mut view, look);
        if view.tree_dirty {
            let _ = view.publish(&mut h, &shared);
        }
    }
    shared.close();
    // The window goes now (its surfaces with it); the shell may still
    // finish a command.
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

    view.repaint(&mut h, &shared, None);
    let _ = drain_pty_master(&shared, master.tty(), &mut pending);
    let look = view.look(&shared);
    draw(&mut h, &shared, &mut view, look);
    let _ = view.publish(&mut h, &shared);

    'events: loop {
        // Drain any shell-initiated `term size` request. Bind outside `if let`
        // so `Shared::resize_req` is dropped before `apply_pty_resize` (which
        // allocates, takes desktop/`Shared::term` locks, and acquires
        // `Tty::lock` (`SleepMutex`)).
        let pending_resize = shared.resize_req.lock().take();
        if let Some(req) = pending_resize {
            let res = apply_pty_resize(&mut h, &shared, &mut view, master.tty(), req.cols, req.rows);
            if res.is_ok() {
                let _ = view.publish(&mut h, &shared);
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
            let status = exit.status();
            log_exit(shared.id, pid, status);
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

        let look = view.look(&shared);
        draw(&mut h, &shared, &mut view, look);
        if view.tree_dirty {
            let _ = view.publish(&mut h, &shared);
        }

        let (deadline, animating) =
            if view.focused { (Some(view.next_blink), Animating::Yes) } else { (None, Animating::No) };
        let mut input = Input::Pty { tty: master.tty(), pending: &mut pending };
        if let Wait::Event(e) = h.wait_event_until(deadline, animating) {
            if e.is_hover() {
                continue;
            }
            if view.take(&mut h, &shared, &mut input, e) {
                break;
            }
        }
        while let Some(e) = h.next_event() {
            if e.is_hover() {
                continue;
            }
            if view.take(&mut h, &shared, &mut input, e) {
                break 'events;
            }
        }
    }

    // Close path (ARCHITECTURE section 8, M11 T):
    // 1. Mark the window closed immediately so `term text`/`term size` stop
    //    finding it and any pending resize waiter wakes with "window closed".
    shared.close();
    // 2. Unsubscribe poll guard, close master (sends SIGHUP + SIGCONT to the
    //    leader and saves `tty_old_pgrp`), and drop the window handle so the
    //    window leaves the desktop immediately.
    drop(poll_guard);
    master.close();
    drop(h);
    // 3. Wait up to 2 s for the session to empty (skipped immediately if
    //    already empty), then SIGKILL any remaining session members regardless
    //    of whether the leader has already exited, while `child` still pins `pid`.
    let deadline = crate::time::now_ns().saturating_add(PTY_CLOSE_GRACE_NS);
    while crate::linux::process::session_has_live_members(pid) && crate::time::now_ns() < deadline {
        let _ = sched::sleep(10_000_000);
    }
    kill_session(pid);
    if !child_exited && let Some(exit) = child.join() {
        log_exit(shared.id, pid, exit.status());
    }
    drop(child);
    let id = shared.id;
    let dropped_keys = pending.dropped_keys;
    let dropped_reply_bytes = pending.dropped_replies;
    let replies_dropped = shared.term.lock().replies_dropped();
    drop(shared);
    if dropped_keys > 0 || dropped_reply_bytes > 0 {
        log::warn!(
            target: "termwin",
            "pty window {id} closed; {dropped_keys} key bytes and {dropped_reply_bytes} reply bytes were dropped"
        );
    }
    if replies_dropped > 0 {
        log::warn!(target: "termwin", "pty window {id} closed; {replies_dropped} replies were dropped");
    }
    if dropped_keys == 0 && dropped_reply_bytes == 0 && replies_dropped == 0 {
        log::debug!(target: "termwin", "pty window {id} closed");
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
        // `fb::glyph_pixels`: the console's own glyph drawing.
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
    /// The next key, blocking for one; the window counts as not busy only
    /// while this blocks with none queued.
    fn read_key(&mut self) -> Key {
        loop {
            if let Some(key) = self.try_key() {
                return key;
            }
            let s = &self.shared;
            let live = s.owner.live();
            // Not busy from here: cleared under the keys' lock, only if the
            // queue is still empty (`give` sets it there with a key) and the
            // console open.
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

/// Submit a validated resize request to `shared`'s owner thread and wait until
/// the owner answers or the window closes (no timeout ceiling, per busy-host rule).
fn resize_shared(shared: &Shared, cols: NonZeroU16, rows: NonZeroU16) -> Result<(), String> {
    if !shared.is_pty {
        return Err(String::from(ONLY_PTY_RESIZE_ERR));
    }
    enum QueueOutcome {
        Queued,
        Closed,
        Busy,
    }
    let reply = Arc::new((SpinLock::new(None), WaitQueue::new()));
    let outcome = {
        let mut slot = shared.resize_req.lock();
        if shared.is_closed() {
            QueueOutcome::Closed
        } else if slot.is_some() {
            QueueOutcome::Busy
        } else {
            *slot = Some(ResizeReq { cols, rows, reply: Arc::clone(&reply) });
            QueueOutcome::Queued
        }
    };
    match outcome {
        QueueOutcome::Queued => {}
        QueueOutcome::Closed => return Err(String::from("window closed")),
        QueueOutcome::Busy => return Err(String::from("resize already in progress")),
    }
    shared.owner.wake();
    reply.1.wait_until(|| reply.0.lock().is_some() || shared.is_closed());
    let result = reply.0.lock().take();
    match result {
        Some(res) => res,
        None => Err(String::from("window closed")),
    }
}

/// Resize PTY terminal window `id` to `cols` × `rows` (`term size`).
pub fn resize(id: u32, cols: usize, rows: usize) -> Result<(), String> {
    let (cols, rows) = validate_size(cols, rows)?;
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
    let mut h = d.open_window("t", 64, 64, crate::desktop::Focus::Take).map_err(|_| "a window")?;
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

#[cfg(feature = "ktest")]
struct StartedPty {
    id: u32,
    shared: Arc<Shared>,
    tty: Arc<Tty>,
    pid: u32,
    owner: sched::JoinHandle,
}

/// Allocate a test PTY, open a window on `d`, spawn the child via
/// `spawn_child`, and start `pty_owner` for it.
#[cfg(feature = "ktest")]
fn start_pty_test(
    d: &desktop::Desktop,
    name: &str,
    spawn_child: impl FnOnce(Arc<Tty>, Waker) -> Result<SpawnedElf, &'static str>,
) -> Result<StartedPty, &'static str> {
    let (w, h_px) = client_size();
    let h = d.open_window(name, w, h_px, crate::desktop::Focus::Take).map_err(|_| "open window")?;
    let id = h.id();
    let shared = Shared::new_pty(id, h.waker());
    let (tty, master) = test_pty()?;
    let child = spawn_child(Arc::clone(&tty), h.waker())?;
    let pid = child.pid();
    let o = shared.clone();
    let owner = sched::spawn("ktest-pty-own", move || pty_owner(h, o, master, child)).map_err(|_| "spawn owner")?;
    Ok(StartedPty { id, shared, tty, pid, owner })
}

/// Allocate a fresh locked PTY with initial `COLS` × `ROWS` size for ktests.
#[cfg(feature = "ktest")]
fn test_pty() -> Result<(Arc<Tty>, MasterGuard), &'static str> {
    let tty = crate::vfs::devpts::allocate_pty().map_err(|_| "allocate_pty")?;
    let master = MasterGuard::new(Arc::clone(&tty));
    let _ = tty.set_size(COLS as u16, ROWS as u16);
    Ok((tty, master))
}

/// Wait until window `id` publishes its `terminal` node and return its id and bounds.
#[cfg(feature = "ktest")]
fn terminal_node(d: &desktop::Desktop, id: u32) -> Result<(u64, Rect), &'static str> {
    wait_until("terminal node published", || {
        d.tree_rows(Some(id))
            .is_ok_and(|rows| rows.iter().any(|r| r.node.role() == Role::Terminal && r.node.name() == "text"))
    })?;
    let rows = d.tree_rows(Some(id)).map_err(|_| "tree_rows")?;
    let node = rows.iter().find(|r| r.node.role() == Role::Terminal).ok_or("missing terminal node")?;
    Ok((node.node.id().get(), node.node.bounds()))
}

/// Close PTY test window `id` and join its owner thread, hanging up `tty` first
/// if `check` failed so a stalled owner still exits cleanly.
#[cfg(feature = "ktest")]
fn finish_pty_test(
    d: &desktop::Desktop,
    id: u32,
    tty: &Tty,
    owner_thread: sched::JoinHandle,
    check: crate::ktest::TestResult,
) -> crate::ktest::TestResult {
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

/// Spawn a tiny ring-3 process running `code` (with `data` mapped at `DATA_VA`) on `tty`.
#[cfg(feature = "ktest")]
fn spawn_pty_program_for_test(
    name: &'static str,
    code: &[u8],
    data: &[u8],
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
    space.map_eager_with_bytes(DATA_VA, FRAME_SIZE, Prot::READ | Prot::WRITE, data).map_err(|_| "map data")?;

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
    let mut c = crate::user::CodeBuf::new();
    c.mov_eax(crate::linux::general::__NR_read);
    c.mov_edi(0);
    c.mov_esi(DATA_VA as u32);
    c.mov_edx(1);
    c.syscall();
    c.exit_group_imm(0);
    spawn_pty_program_for_test("ktest-pty-rd", &c.into_vec(), &[], tty, wake)
}

/// Spawn a tiny ring-3 process on `tty` that blocks in `pause()` and never
/// reads stdin, exiting only on `SIGHUP`/`SIGKILL` when the master hangs up.
#[cfg(feature = "ktest")]
fn spawn_pty_pauser_for_test(tty: Arc<Tty>, wake: Option<Waker>) -> Result<SpawnedElf, &'static str> {
    let mut c = crate::user::CodeBuf::new();
    c.mov_eax(crate::linux::general::__NR_pause);
    c.syscall();
    c.exit_group_imm(0);
    spawn_pty_program_for_test("ktest-pty-ps", &c.into_vec(), &[], tty, wake)
}

/// Emit `rt_sigaction(SIGHUP, DATA_VA, NULL, 8)` where `DATA_VA` holds `SIG_IGN`.
#[cfg(feature = "ktest")]
fn emit_ignore_sighup(c: &mut crate::user::CodeBuf, data_va: u32) {
    c.mov_eax(crate::linux::general::__NR_rt_sigaction);
    c.mov_edi(1); // SIGHUP
    c.mov_esi(data_va);
    c.mov_edx(0);
    c.mov_r10d(8);
    c.syscall();
}

/// Emit `write(1, buf, len)`.
#[cfg(feature = "ktest")]
fn emit_write_stdout(c: &mut crate::user::CodeBuf, buf_va: u32, len: u32) {
    c.mov_eax(crate::linux::general::__NR_write);
    c.mov_edi(1);
    c.mov_esi(buf_va);
    c.mov_edx(len);
    c.syscall();
}

/// Emit an infinite `pause()` loop (only broken by a fatal signal like `SIGKILL`).
#[cfg(feature = "ktest")]
fn emit_pause_loop(c: &mut crate::user::CodeBuf) {
    c.mov_eax(crate::linux::general::__NR_pause);
    c.syscall();
    c.bytes(&[0xeb, 0xf7]); // jmp -9 (back to mov eax, __NR_pause)
}

/// Spawn a ring-3 leader that ignores `SIGHUP`, writes `'R'` to stdout, and pauses.
#[cfg(feature = "ktest")]
fn spawn_pty_hup_ignorer_for_test(tty: Arc<Tty>, wake: Option<Waker>) -> Result<SpawnedElf, &'static str> {
    const DATA_VA: u32 = 0x0060_0000;
    let mut data = [0u8; 65];
    data[0..8].copy_from_slice(&1u64.to_le_bytes()); // sa_handler = SIG_IGN
    data[64] = b'R';

    let mut c = crate::user::CodeBuf::new();
    emit_ignore_sighup(&mut c, DATA_VA);
    emit_write_stdout(&mut c, DATA_VA + 64, 1);
    emit_pause_loop(&mut c);
    spawn_pty_program_for_test("ktest-pty-ig", &c.into_vec(), &data, tty, wake)
}

/// Spawn a ring-3 leader that forks a `SIGHUP`-ignoring child (which writes
/// `'C'` and pauses). If `leader_exits_first` is true, the leader ignores
/// `SIGHUP` before forking (so the child inherits `SIG_IGN`) and exits 0 right
/// away; otherwise the leader keeps default `SIGHUP` and pauses to die on HUP.
#[cfg(feature = "ktest")]
fn spawn_pty_forking_child_for_test(
    tty: Arc<Tty>,
    wake: Option<Waker>,
    leader_exits_first: bool,
) -> Result<SpawnedElf, &'static str> {
    const DATA_VA: u32 = 0x0060_0000;
    let mut data = [0u8; 65];
    data[0..8].copy_from_slice(&1u64.to_le_bytes()); // sa_handler = SIG_IGN
    data[64] = b'C';

    let mut c = crate::user::CodeBuf::new();
    if leader_exits_first {
        emit_ignore_sighup(&mut c, DATA_VA);
    }
    c.mov_eax(crate::linux::general::__NR_fork);
    c.syscall();
    c.bytes(&[0x48, 0x85, 0xc0]); // test rax, rax
    let mut parent = crate::user::CodeBuf::new();
    if leader_exits_first {
        parent.exit_group_imm(0);
    } else {
        parent.mov_eax(crate::linux::general::__NR_pause);
        parent.syscall();
        parent.exit_group_imm(0);
    }
    let parent_bytes = parent.into_vec();
    c.bytes(&[0x74, parent_bytes.len() as u8]); // jz child
    c.bytes(&parent_bytes);
    // Child path:
    if !leader_exits_first {
        emit_ignore_sighup(&mut c, DATA_VA);
    }
    emit_write_stdout(&mut c, DATA_VA + 64, 1);
    emit_pause_loop(&mut c);
    spawn_pty_program_for_test("ktest-pty-fk", &c.into_vec(), &data, tty, wake)
}

crate::ktest!(
    fn a_window_shell_runs_a_line_and_ends_when_closed() {
        // A terminal window's shell on a desktop with no screen: keys handed
        // to it (as the owner hands them) run `echo`, whose output lands in
        // the grid and wakes the owner's wait promptly; once the window
        // closes, the shell ends (joined, bounded) and its console gives
        // `Key::Closed` for every key asked.
        use crate::{kassert, kassert_eq};
        let d = desktop::Desktop::without_screen();
        let (shared, mut h) = test_shared(&d)?;
        let _close = CloseAfter(shared.clone());
        let shell = test_shell(&shared)?;
        let _ = shared.give_text("echo from-the-window\n");
        let deadline = crate::time::now_ns() + 5_000_000_000;
        let ran = |s: &Shared| s.view_text().rows.iter().any(|r| r == "from-the-window");
        while !ran(&shared) {
            // The shell's output pokes the owner: its wait ends, long before
            // the deadline.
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
        // "A key queued or the shell running" and "busy" agree at every
        // instant: a new window is busy until its shell waits at its prompt,
        // and a key handed to it marks the window busy before the shell has
        // run at all (no yield between).
        use crate::kassert;
        let d = desktop::Desktop::without_screen();
        let (shared, h) = test_shared(&d)?;
        kassert!(h.is_busy());
        let _close = CloseAfter(shared.clone());
        let shell = test_shell(&shared)?;
        wait_prompt(&shared, &h)?;
        let _ = shared.give(Key::Char('x'));
        kassert!(h.is_busy());
        shared.close();
        sched::join_bounded(shell)?;
        Ok(())
    }
);

crate::ktest!(
    fn closing_a_window_ends_what_its_shell_runs() {
        // Each command waiting in a terminal window when the window closes
        // ends on its console's `Key::Closed` (where Ctrl-C would only
        // restart `rhai`'s prompt), then the shell, so the owner's join
        // returns (bounded here): `rhai`'s REPL waiting for a line, `top`
        // polling for q between frames, a script in a loop (its Ctrl-C
        // check). The window is busy while a command runs (checked once the
        // command showed it runs: `top`'s header, the script's second count,
        // which a script that returned after its first wouldn't print; it
        // prints just the two, so they stay on the screen), not while the
        // shell (or the REPL) waits for a key. Closing, not the script
        // itself, ended the script: no `rhai:` line from it but the stop.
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
            let _ = shared.give_text(command);
            let _ = shared.give_text("\n");
            let rows = || shared.view_text().rows;
            if let Err(e) = wait_until("the command never started", || rows().iter().any(|r| r.starts_with(started))) {
                crate::ktest::diag(format_args!("{command}: the screen: {:?}", rows()));
                return Err(e);
            }
            crate::kassert!(shared.keys.lock().queue.is_empty());
            if busy {
                // It runs until closed, so busy now and from here on.
                crate::kassert!(h.is_busy());
            } else {
                // The REPL waiting for a key: not busy.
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
        // The owner, told its window closed, closes the shell's console and
        // drops the window at once, but ends only once the shell has ended:
        // a shell busy in a command (here a thread standing in for it,
        // blocked until let go) keeps the owner alive.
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
        // A shell that doesn't read (a long `sleep`) while keys come: the
        // queue keeps `KEYS_MAX`, drops the rest and counts them, and the
        // first drop is warned about once.
        use crate::kassert_eq;
        const SAID: &str = "its shell isn't reading: dropping keys";
        let d = desktop::Desktop::without_screen();
        let (shared, _h) = test_shared(&d)?;
        let before = desktop::logged(SAID)?;
        for _ in 0..KEYS_MAX + 3 {
            let _ = shared.give(Key::Char('x'));
        }
        {
            let k = shared.keys.lock();
            kassert_eq!(k.queue.len(), KEYS_MAX);
            kassert_eq!(k.dropped, 3);
        }
        kassert_eq!(desktop::logged(SAID)? - before, 1);
        // `Action::Type` into a full kernel-shell queue reports the dropped count.
        let err = Input::Shell.send_text(&shared, "abc").unwrap_err();
        kassert_eq!(err.as_str(), "terminal key queue full: 3 of 3 keys dropped");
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
        kassert!(!view.take(&mut h, &shared, &mut Input::Shell, e));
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
        // The window's pixels (`OnSurface`) against the console's own
        // drawing of the same glyph (`fb::glyph_pixels`, which
        // `Framebuffer::glyph_clipped` draws with): a bold `A` in a red
        // foreground; a hollow cursor's outline around a blank cell.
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
        // The cursor at column 1: its outline in the default foreground,
        // its middle the background.
        let (x, y, mid) = ((PAD + cell_w) as i32, PAD as i32, (PAD + CELL_H / 2) as i32);
        kassert!(s.pixel(x, y) == Some(fb::TEXT));
        kassert!(s.pixel(x + cell_w as i32 - 1, mid) == Some(fb::TEXT));
        kassert!(s.pixel(x + 2, mid) == Some(fb::BG));
        Ok(())
    }
);

crate::ktest!(
    fn a_window_s_scrolled_pixels_match_a_full_repaint() {
        // More lines than the grid's rows, each drawn twice: once its text
        // (on a coloured background, up to the last pixel row of its
        // cells), then again after its line feed (at the bottom, the
        // surface's rows moved); then the same terminal drawn whole on a
        // fresh surface: every pixel equal.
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
        let (tty, mut master) = test_pty()?;
        let mut child = spawn_pty_reader_for_test(tty, None)?;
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
    fn pty_spawn_inherits_credentials_and_can_reopen_slave() {
        use crate::{
            kassert, kassert_eq,
            linux::{general, process},
        };
        process::in_test_process(|_| -> crate::ktest::TestResult {
            let caller = process::current_process();
            let creds = lumen_cred::Creds::sandbox(1001, 1002, 0).map_err(|_| "sandbox creds")?;
            caller.update_creds(|_| Ok((creds.clone(), ()))).map_err(|_| "set creds")?;
            caller.no_new_privs.store(true, Ordering::Release);
            let (tty, mut master) = test_pty()?;
            let path = format!("/dev/pts/{}\0", tty.number);
            const DATA: u32 = 0x0060_0000;
            let mut c = crate::user::CodeBuf::new();
            c.mov_eax(general::__NR_openat);
            c.mov_edi((-100i32) as u32);
            c.mov_esi(DATA);
            c.mov_edx(general::O_RDWR | general::O_NOCTTY);
            c.mov_r10d(0);
            c.syscall();
            c.bytes(&[0x48, 0x85, 0xc0, 0x79, 0x0c]); // test rax, rax; jns past exit
            c.exit_group_imm(1);
            c.bytes(&[0x89, 0xc7]); // mov edi, eax: close the reopened slave
            c.mov_eax(general::__NR_close);
            c.syscall();
            c.mov_eax(general::__NR_read);
            c.mov_edi(0);
            c.mov_esi(DATA + 128);
            c.mov_edx(1);
            c.syscall();
            c.exit_group_imm(0);
            let mut child = spawn_pty_program_for_test("ktest-pty-cred", &c.into_vec(), path.as_bytes(), tty, None)?;
            let check = (|| -> crate::ktest::TestResult {
                let child_proc = process::lookup(child.pid()).ok_or("child missing")?;
                kassert_eq!(*child_proc.creds(), creds);
                kassert!(child_proc.no_new_privs.load(Ordering::Acquire));
                let fd = child_proc.fd_file(0).ok_or("stdin missing")?;
                let meta = fd.inode().stat().map_err(|_| "slave stat")?;
                kassert_eq!(meta.uid, creds.uids().fs);
                kassert_eq!(meta.gid, 5);
                Ok(())
            })();
            let _ = master.tty().write_master_nonblock(b"x\n");
            let exit = child.join();
            master.close();
            check?;
            kassert_eq!(exit, Some(UserExit::Exited(0)));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn pty_spawn_shares_stdio_description_and_releases_refs_on_exit() {
        // Fds 0, 1 and 2 of a PTY process share a single `/dev/pts/N` slave
        // open file description counted once per descriptor (`fd_ref_count == 3`),
        // and exiting releases all three references back to 0 without underflow.
        use crate::{kassert, kassert_eq};
        let (tty, mut master) = test_pty()?;
        let mut child = spawn_pty_reader_for_test(tty, None)?;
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
        let StartedPty { id, shared, tty, owner: owner_thread, .. } =
            start_pty_test(&d, "pty-resize", |tty, waker| spawn_pty_reader_for_test(tty, Some(waker)))?;

        let check = (|| -> crate::ktest::TestResult {
            let (term_node, _) = terminal_node(&d, id)?;
            let before = tty.winch_sent();

            // First resize (80x24 -> 100x30) via `Shared::resize_req` -> `pty_owner`
            // -> `apply_pty_resize`: exactly one SIGWINCH, updated grid, tty winsize,
            // and window client bounds.
            let c100 = NonZeroU16::new(100).unwrap();
            let r30 = NonZeroU16::new(30).unwrap();
            resize_shared(&shared, c100, r30).map_err(|_| "resize 100x30")?;
            kassert_eq!(tty.winch_sent() - before, 1);
            kassert_eq!(shared.size(), (100, 30));
            kassert_eq!((tty.winsize().ws_row, tty.winsize().ws_col), (30, 100));
            let (_, bounds) = terminal_node(&d, id)?;
            kassert_eq!((bounds.w(), bounds.h()), client_size_for(100, 30));

            // Second resize to unchanged 100x30 via `Shared::resize_req`: zero
            // additional SIGWINCH.
            resize_shared(&shared, c100, r30).map_err(|_| "resize unchanged")?;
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
            let (_, bounds) = terminal_node(&d, id)?;
            kassert_eq!((bounds.w(), bounds.h()), client_size_for(80, 24));
            Ok(())
        })();

        finish_pty_test(&d, id, &tty, owner_thread, check)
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
        let StartedPty { id, tty, owner: owner_thread, .. } = start_pty_test(&d, "pty-full", |tty, waker| {
            // Spawn a child blocked in `pause()` that never reads stdin so the
            // master input buffer stays full until the window closes and hangs up
            // the session.
            let mut child = spawn_pty_pauser_for_test(Arc::clone(&tty), Some(waker))?;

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
                tty.close(true);
                if child.wait_exit_until(crate::time::now_ns().saturating_add(5_000_000_000)) {
                    let _ = child.join();
                }
                return Err(e);
            }
            Ok(child)
        })?;

        let check = (|| -> crate::ktest::TestResult {
            // `ui tree` answers immediately with the root and the `terminal` node
            // while the master input buffer remains full.
            let (term_node, _) = terminal_node(&d, id)?;
            kassert_eq!(tty.write_master_nonblock(b"x"), Err(errno::EAGAIN));

            // Even with master full, `ui invoke <node> type` is answered without blocking.
            const QUEUED_PREFIX: &str = "queued-while-full\n";
            let (req, cell) = Request::new(term_node, Action::Type(String::from(QUEUED_PREFIX)));
            kassert!(d.push_request(id, req).is_ok());
            wait_until("type request answered while master full", || cell.phase() == lumen_ui::Phase::Done)?;
            kassert!(matches!(cell.take(), Some(Answer::Ran(Served::Row { depth: 1, .. }))));

            // Overflowing the pending buffer answers `Failed` naming the dropped
            // count (kills replacing `send_text`'s `if dropped > 0` with `Ok(())`).
            const OVERFLOW_LEN: usize = 5000;
            let expected_dropped = OVERFLOW_LEN - (PTY_PENDING_MAX - QUEUED_PREFIX.len());
            let (req, cell) = Request::new(term_node, Action::Type("a".repeat(OVERFLOW_LEN)));
            kassert!(d.push_request(id, req).is_ok());
            wait_until("overflow type answered while master full", || cell.phase() == lumen_ui::Phase::Done)?;
            let want_prefix = format!(
                "pty input full: {expected_dropped} of {OVERFLOW_LEN} bytes dropped (first {} queued;",
                OVERFLOW_LEN - expected_dropped
            );
            match cell.take() {
                Some(Answer::Ran(Served::Failed(msg))) => {
                    kassert!(msg.starts_with(&want_prefix));
                    kassert!(msg.contains("escape sequence"));
                }
                _ => return Err("expected Served::Failed on overflowing type"),
            }

            // With the pending buffer full, a key request also answers `Failed`
            // (kills replacing `send_key`'s `if dropped > 0` with `Ok(())`).
            let (req, cell) = Request::new(term_node, Action::Key(String::from("F5")));
            kassert!(d.push_request(id, req).is_ok());
            wait_until("key F5 answered while pending full", || cell.phase() == lumen_ui::Phase::Done)?;
            match cell.take() {
                Some(Answer::Ran(Served::Failed(msg))) => kassert!(msg.contains("pty input full:")),
                _ => return Err("expected Served::Failed on Key F5 while pending full"),
            }

            // The master stayed full and `ui tree` still answers with the terminal node.
            kassert_eq!(tty.write_master_nonblock(b"x"), Err(errno::EAGAIN));
            let _ = terminal_node(&d, id)?;

            // Item 8 (pending delivery): drain the slave so the master becomes
            // writable and `pty_owner`'s `pending.flush` delivers the queued
            // bytes (kills deleting `pending.flush`).
            let drain_tty = Arc::clone(&tty);
            crate::linux::process::in_test_process(move |_| -> crate::ktest::TestResult {
                let base = crate::linux::process::KTEST_USER_VA;
                let mut seen = Vec::new();
                let mut chunk = [0u8; 512];
                let deadline = crate::time::now_ns().saturating_add(10_000_000_000);
                loop {
                    match drain_tty.read(false, base, chunk.len() as u64, true) {
                        Ok(n) if n > 0 => {
                            let n = n as usize;
                            crate::user::copy_from_user(&mut chunk[..n], base).map_err(|_| "copy slave")?;
                            seen.extend_from_slice(&chunk[..n]);
                            if seen.windows(b"queued-while-full".len()).any(|w| w == b"queued-while-full") {
                                return Ok(());
                            }
                        }
                        Ok(_) | Err(errno::EAGAIN) => {
                            if crate::time::now_ns() >= deadline {
                                return Err("queued-while-full never arrived after slave drained");
                            }
                            let _ = sched::sleep(5_000_000);
                        }
                        Err(_) => return Err("unexpected slave read error"),
                    }
                }
            })??;
            Ok(())
        })();

        finish_pty_test(&d, id, &tty, owner_thread, check)
    }
);

crate::ktest!(
    fn pty_close_kills_sighup_ignoring_leader_after_grace() {
        // Item 1 (ktest A): a leader that ignores SIGHUP survives master close
        // for at least the 2 s grace floor and is then killed with SIGKILL
        // (status 137). Kills: delete `signal_session(.., KILL)` and
        // `PTY_CLOSE_GRACE_NS = 0`.
        use crate::{kassert, kassert_eq};
        let d = desktop::Desktop::without_screen();
        let StartedPty { id, shared, tty, pid, owner: owner_thread } =
            start_pty_test(&d, "pty-ig", |tty, waker| spawn_pty_hup_ignorer_for_test(tty, Some(waker)))?;

        let check = (|| -> crate::ktest::TestResult {
            wait_until("leader installed SIG_IGN", || shared.view_text().rows.iter().any(|r| r.contains('R')))?;
            Ok(())
        })();
        if check.is_err() {
            return finish_pty_test(&d, id, &tty, owner_thread, check);
        }

        let kill_msg = format!("pty window {id}: pid {pid} exited with status 137");
        let before_log = desktop::logged(&kill_msg)?;
        let before_ns = crate::time::now_ns();
        d.request_close(id)?;
        sched::join_bounded(owner_thread)?;
        let elapsed_ns = crate::time::now_ns().saturating_sub(before_ns);

        // Floor only (busy-host rule); literal 2 s so mutating PTY_CLOSE_GRACE_NS = 0 fails.
        kassert!(elapsed_ns >= 2_000_000_000);
        kassert_eq!(desktop::logged(&kill_msg)? - before_log, 1);
        kassert!(!crate::linux::process::session_has_live_members(pid));
        kassert!(shared.is_closed());
        Ok(())
    }
);

crate::ktest!(
    fn pty_close_kills_session_member_after_leader_exits_on_hup() {
        // Item 1 (ktest B): covers both Codex 1 cases — (1) leader dies on
        // SIGHUP (status 129, killing delete `master.close()`) while its
        // SIGHUP-ignoring child lives on; (2) leader exited 0 before close
        // (`child_exited == true`) while its SIGHUP-ignoring child lives on.
        // In both cases the child is gone when `pty_owner` joins.
        use crate::{kassert, kassert_eq};
        for leader_exits_first in [false, true] {
            let d = desktop::Desktop::without_screen();
            let StartedPty { id, shared, tty, pid, owner: owner_thread } =
                start_pty_test(&d, "pty-fk", |tty, waker| {
                    spawn_pty_forking_child_for_test(tty, Some(waker), leader_exits_first)
                })?;

            let check = (|| -> crate::ktest::TestResult {
                wait_until("child forked and ignored SIGHUP", || {
                    shared.view_text().rows.iter().any(|r| r.contains('C'))
                })?;
                if leader_exits_first {
                    wait_until("leader exited before close", || {
                        shared.view_text().rows.iter().any(|r| r.contains("[process exited with status 0]"))
                    })?;
                }
                kassert!(crate::linux::process::session_has_live_members(pid));
                Ok(())
            })();
            if check.is_err() {
                return finish_pty_test(&d, id, &tty, owner_thread, check);
            }

            let hup_msg = format!("pty window {id}: pid {pid} exited with status 129");
            let before_hup = desktop::logged(&hup_msg)?;
            d.request_close(id)?;
            sched::join_bounded(owner_thread)?;

            if !leader_exits_first {
                // Leader must have died of SIGHUP (129), not SIGKILL (137):
                // kills deleting `master.close()`.
                kassert_eq!(desktop::logged(&hup_msg)? - before_hup, 1);
            }
            kassert!(!crate::linux::process::session_has_live_members(pid));
        }
        Ok(())
    }
);

crate::ktest!(
    fn pty_spawn_failed_acquire_returns_error_and_wakes_spawner() {
        // Item 3: the slave stays locked until the leader acquires it (blocking
        // user-space opens), and a failed `acquire_leader` returns an error and
        // wakes `spawn_elf_process` instead of panicking or hanging.
        use crate::{kassert, kassert_eq};
        let (tty, mut master) = test_pty()?;
        // Slave starts locked: a user-space open fails with EIO.
        kassert_eq!(tty.open_slave(true), Err(errno::EIO));

        // First leader uses the kernel opener, acquires ctty, and unlocks slave.
        let mut first = spawn_pty_reader_for_test(Arc::clone(&tty), None)?;
        // After spawn, the slave is unlocked (non-acquiring open succeeds).
        kassert_eq!(tty.open_slave(false), Ok(()));
        tty.close(false);
        let baseline_opens = tty.slave_opens();
        kassert_eq!(baseline_opens, 1);

        // Second spawn on the same already-owned PTY must fail `acquire_leader`
        // cleanly with an error instead of panicking or hanging `spawn_elf_process`,
        // and its teardown (`take_current`) must release its slave stdio fds.
        let second = spawn_pty_reader_for_test(Arc::clone(&tty), None);
        kassert!(second.is_err());
        kassert_eq!(tty.slave_opens(), baseline_opens);

        let _ = tty.write_master_nonblock(b"x\n");
        kassert_eq!(first.join(), Some(UserExit::Exited(0)));
        master.close();
        Ok(())
    }
);

crate::ktest!(
    fn pending_input_caps_utf8_and_drops_whole_keys() {
        // Item 5: 5000 bytes -> 4096 queued, 904 dropped, one WARN; a key that
        // doesn't fit is dropped whole (never queuing a partial escape sequence),
        // and a multibyte char straddling the cap is not split.
        use crate::{kassert, kassert_eq};
        const SAID: &str = "pty master full: dropping input";
        let before = desktop::logged(SAID)?;
        let mut p = PendingInput::new();
        let big = "a".repeat(5000);
        kassert_eq!(p.push_text(99, &big), 904);
        kassert_eq!(p.buf.len(), PTY_PENDING_MAX);
        kassert_eq!(p.dropped_keys, 904);
        kassert_eq!(p.dropped_replies, 0);
        kassert_eq!(desktop::logged(SAID)? - before, 1);

        // Drain 3 bytes so only 3 bytes of room remain; a 5-byte F5 sequence
        // must be dropped whole (0 bytes queued, 5 dropped) and no second WARN.
        p.buf.drain(..3);
        kassert_eq!(p.buf.len(), PTY_PENDING_MAX - 3);
        kassert_eq!(p.push_whole(99, b"\x1b[15~"), 5);
        kassert_eq!(p.buf.len(), PTY_PENDING_MAX - 3);
        kassert_eq!(p.dropped_keys, 909);
        kassert_eq!(desktop::logged(SAID)? - before, 1);

        // Reply drops are counted separately from key drops.
        kassert_eq!(p.push_reply(99, b"\x1b[1;1R"), 6);
        kassert_eq!(p.dropped_replies, 6);
        kassert_eq!(p.dropped_keys, 909);

        // Multibyte UTF-8 ("a€" = 4 bytes) with 3 bytes room: keeps "a" (1 byte)
        // and drops "€" (3 bytes) on a char boundary.
        kassert_eq!(p.push_text(99, "a\u{20ac}"), 3);
        kassert_eq!(p.buf.len(), PTY_PENDING_MAX - 2);
        kassert_eq!(p.dropped_keys, 912);

        // Flushing onto a hung-up master counts cleared bytes and marks hung_up;
        // subsequent `type` answers `Err("pty hung up")`.
        let (tty, mut master) = test_pty()?;
        master.close();
        let queued = p.buf.len() as u64;
        p.flush(99, &tty);
        kassert_eq!(p.buf.len(), 0);
        kassert_eq!(p.dropped_keys, 912 + queued);
        kassert!(p.hung_up);
        let d = desktop::Desktop::without_screen();
        let (shared, _h) = test_shared(&d)?;
        let mut input = Input::Pty { tty: &tty, pending: &mut p };
        kassert_eq!(input.send_text(&shared, "hi").unwrap_err().as_str(), "pty hung up");
        Ok(())
    }
);

crate::ktest!(
    fn pty_dsr_cpr_reply_reaches_slave() {
        // Item 8: writing `ESC[6n` through the slave and running `drain_pty_master`
        // queues `ESC[1;1R` back onto the master so the slave reads it (kills
        // deleting the reply `pending.push_whole`).
        use crate::kassert_eq;
        let d = desktop::Desktop::without_screen();
        let (w, h_px) = client_size();
        let h = d.open_window("pty-dsr", w, h_px, crate::desktop::Focus::Take).map_err(|_| "open window")?;
        let shared = Shared::new_pty(h.id(), h.waker());
        let (tty, mut master) = test_pty()?;
        tty.unlock_slave();

        let res = crate::linux::process::in_test_process(move |_| -> crate::ktest::TestResult {
            tty.open_slave(false).map_err(|_| "open slave")?;
            let base = crate::linux::process::KTEST_USER_VA;
            // Put the slave in raw mode (non-canonical, no echo) so `ESC[1;1R`
            // is readable immediately without waiting for a newline.
            let mut raw = [0u8; 36];
            raw[17 + crate::linux::general::VMIN as usize] = 1;
            crate::user::copy_to_user(base, &raw).map_err(|_| "copy termios")?;
            tty.ioctl(false, crate::linux::ioctl::TCSETS, base, true).map_err(|_| "TCSETS")?;

            let req = b"\x1b[6n";
            crate::user::copy_to_user(base + 64, req).map_err(|_| "copy dsr")?;
            kassert_eq!(tty.write(false, base + 64, req.len() as u64, true), Ok(req.len() as u64));

            let mut pending = PendingInput::new();
            let _ = drain_pty_master(&shared, &tty, &mut pending);

            let got = tty.read(false, base + 128, 16, true).map_err(|_| "read cpr")?;
            kassert_eq!(got, b"\x1b[1;1R".len() as u64);
            let mut out = [0u8; 6];
            crate::user::copy_from_user(&mut out, base + 128).map_err(|_| "copy cpr")?;
            kassert_eq!(&out, b"\x1b[1;1R");
            tty.close(false);
            Ok(())
        })?;
        master.close();
        drop(h);
        res
    }
);

crate::ktest!(
    fn pty_unfocused_owner_wakes_on_output_and_exit() {
        // Item 8 (lost wakeups): an unfocused PTY window has `deadline = None`
        // (no 500 ms blink wakeup). Output written after the owner parks still
        // appears via `subscribe_poll`, and child exit is noticed via
        // `wake_on_exit` while unfocused.
        use crate::kassert;
        let d = desktop::Desktop::without_screen();
        let mut other = None;
        let StartedPty { id, shared, tty, owner: owner_thread, .. } = start_pty_test(&d, "pty-unfoc", |tty, waker| {
            // Open a second window before starting the owner so `pty-unfoc`
            // immediately loses focus.
            other = Some(d.open_window("other", 64, 64, crate::desktop::Focus::Take).map_err(|_| "open other window")?);
            // Child: sleeps 150 ms so the unfocused owner parks with `deadline = None`,
            // writes "late\n" (wakes owner solely via `subscribe_poll`), closes all
            // three slave fds so no tty event occurs at exit, sleeps another 150 ms
            // so the owner re-parks, then exits 7 (wakes owner solely via
            // `wake_on_exit`).
            const DATA_VA: u32 = 0x0060_0000;
            let mut data = [0u8; 32];
            // struct timespec { tv_sec: 0, tv_nsec: 150_000_000 } at DATA_VA..DATA_VA+16
            data[8..16].copy_from_slice(&150_000_000u64.to_le_bytes());
            data[16..21].copy_from_slice(b"late\n");
            let mut c = crate::user::CodeBuf::new();
            // nanosleep(&ts, NULL)
            c.mov_eax(crate::linux::general::__NR_nanosleep);
            c.mov_edi(DATA_VA);
            c.mov_esi(0);
            c.syscall();
            // write(1, DATA_VA + 16, 5) -> "late\n"
            emit_write_stdout(&mut c, DATA_VA + 16, 5);
            // close(0), close(1), close(2) so exit_group(7) touches no tty.
            for fd in 0..3u32 {
                c.mov_eax(crate::linux::general::__NR_close);
                c.mov_edi(fd);
                c.syscall();
            }
            // nanosleep(&ts, NULL)
            c.mov_eax(crate::linux::general::__NR_nanosleep);
            c.mov_edi(DATA_VA);
            c.mov_esi(0);
            c.syscall();
            c.exit_group_imm(7);

            spawn_pty_program_for_test("ktest-pty-uf", &c.into_vec(), &data, tty, Some(waker))
        })?;

        let check = (|| -> crate::ktest::TestResult {
            let _ = terminal_node(&d, id)?;
            // Confirm unfocused in the published tree.
            wait_until("pty window is unfocused", || {
                d.tree_rows(Some(id)).is_ok_and(|rows| {
                    rows.iter().any(|r| {
                        r.node.role() == Role::Terminal && !r.node.state().contains(lumen_ui::StateFlags::FOCUSED)
                    })
                })
            })?;

            // Output arrives while unfocused (woken solely by `subscribe_poll`).
            wait_until("unfocused pty woke for late output", || {
                shared.view_text().rows.iter().any(|r| r.contains("late"))
            })?;

            // Exit 7 arrives while unfocused with slave already closed (woken
            // solely by `wake_on_exit`).
            wait_until("unfocused pty woke for exit 7", || {
                shared.view_text().rows.iter().any(|r| r.contains("[process exited with status 7]"))
            })?;
            kassert!(d.tree_rows(Some(id)).is_ok_and(|rows| {
                rows.iter()
                    .any(|r| r.node.role() == Role::Terminal && !r.node.state().contains(lumen_ui::StateFlags::FOCUSED))
            }));
            Ok(())
        })();

        drop(other);
        finish_pty_test(&d, id, &tty, owner_thread, check)
    }
);

crate::ktest!(
    fn hover_crossing_does_not_queue_or_wake_termwin() {
        // Mutant: remove the !seat hover filter in State::apply.
        let d = desktop::Desktop::without_screen();
        d.resume_for_test();
        let (shared, mut h) = test_shared(&d)?;
        let _close = CloseAfter(shared);
        while h.next_event().is_some() {}
        d.check_m4_hover_for_test(&h)?;
        Ok(())
    }
);
