//! The shell: one per console, each with its own line and history.
//!
//! - The serial shell reads serial and answers on serial, in plain text
//!   (appends and `BS space BS` erases only, never an escape code: the test
//!   harness reads serial line by line) unless the command line has
//!   `lumen.ansi`, which gives it the screen shell's editing. It runs on the
//!   boot CPU's `main` thread (kmain's context), blocked until COM1's
//!   interrupt brings a byte ([`serial_in`], #120; it polls, yielding,
//!   without that interrupt).
//! - The screen shells, one per virtual terminal (`term::VTS`), read the
//!   PS/2 keyboard while their terminal is shown (Alt+F1 to Alt+F4 switch:
//!   `crate::vt`) and answer on it, with ANSI line editing. Each runs in its
//!   own thread (`shell-vt1` to `shell-vt4`, on the boot CPU), blocked until
//!   a key arrives; they start only with a keyboard and a terminal wide
//!   enough for a 16-column line. The serial shell's first prompt waits
//!   until every screen shell that started is blocked waiting for its
//!   first key, checked in one pass with interrupts off (#119; see
//!   `wait_for_screen_shells`: a key typed on the screen during boot can
//!   hold it until they all wait again). Shift+PageUp and
//!   Shift+PageDown scroll the shell's own terminal back and forward by
//!   half a screen; any key the line editor takes shows its screen again.
//!
//! Log lines go to serial and the first virtual terminal, between the
//! shells' output. The line
//! editor, the word splitting and completion are `lumen-shell`'s (tested on
//! the host); the commands are in [`commands`], and pipelines (`cpus |
//! count`) in [`pipe`].

#![cfg_attr(feature = "ktest", allow(dead_code))] // the test kernel runs no shell

mod audit;
mod commands;
mod crash;
mod pipe;
pub(crate) mod snap;
pub(crate) mod sysinfo;
mod xray;

use crate::keyboard::{self, KeyCode};
use crate::serial_in;
use crate::term;
use alloc::string::String;
use core::fmt::{self, Write};
use lumen_shell::input::Decoder;
use lumen_shell::{Editor, Event, History, Key, Mode};

const PROMPT: &str = "lumen> ";
/// The widest line, in columns (less on a console too narrow for it).
const MAX_LINE: usize = 160;
/// The narrowest line a screen shell is started with.
const MIN_LINE: usize = 16;
/// Lines each shell keeps in its history.
const HISTORY: usize = 100;
/// How wide a serial terminal is taken to be with `lumen.ansi` (lines stay
/// shorter than it: the editor doesn't wrap).
const SERIAL_COLUMNS: usize = 80;

/// What a command can use: its console (output, and keys through
/// [`Ctx::poll_key`]/[`Ctx::wait_key`]), the screen's pixels
/// ([`Ctx::canvas`]) and the shell's history.
pub struct Ctx<'a> {
    /// The console. A `write!` reaches it whole (on a virtual terminal it
    /// is formatted first, then drawn under one lock; on serial it is
    /// formatted under the log's line lock, so a `Display` that logs would
    /// take that lock again, a re-lock crash report: make such text before
    /// the call; in a terminal window, #155, it reaches the window's grid in
    /// pieces, so its owner may draw half of it before the rest). While a
    /// command holds the canvas
    /// (`term::status().paused`), output to the terminals reaches them but
    /// isn't drawn.
    pub out: &'a mut dyn Console,
    /// Whether the console takes escape codes.
    pub ansi: bool,
    pub history: &'a History,
    /// Who holds a canvas this command takes: a new owner for each command
    /// (`commands::run_command`), so the shell takes back only its own.
    owner: term::Owner,
}

impl<'a> Ctx<'a> {
    /// A context for running commands on `out`: each run gets its own
    /// canvas owner, on `out`'s virtual terminal if it is one (its canvas
    /// brings that terminal to the front), or in its terminal window (no
    /// canvas then: `term::CanvasError::InWindow`).
    pub fn new(out: &'a mut dyn Console, ansi: bool, history: &'a History) -> Ctx<'a> {
        let owner = term::Owner::at(out.place());
        Ctx { out, ansi, history, owner }
    }

    /// Take the screen's pixels for this command (see `term::Canvas`; drop
    /// it before returning: the shell takes back one left behind).
    #[allow(dead_code, reason = "the first users are the demos and scripts (#67, #68)")]
    pub fn canvas(&self) -> Result<term::Canvas, term::CanvasError> {
        term::canvas(self.owner)
    }

    /// Who holds a canvas this command takes, for code taking it away from
    /// the `Ctx` (a script's thread): `term::canvas(ctx.owner())`.
    pub fn owner(&self) -> term::Owner {
        self.owner
    }

    /// The next key typed on this console, if one is waiting (never
    /// blocks): for a command that runs until a key (`q`, Ctrl-C) stops it.
    /// `Key::Closed` means the console is gone (a terminal window closed):
    /// stop as for Ctrl-C (it comes for every key asked from then on).
    /// On a virtual terminal, the keyboard's keys routed to it (routed while
    /// it was shown: `crate::vt`); Shift+PageUp/PageDown still scroll it and
    /// aren't returned, and keys the line editor doesn't take (Esc, F1) are
    /// dropped. Keys typed ahead for the next line are taken too. While a
    /// command holds the canvas, Shift+PageUp/PageDown do nothing (the view
    /// stays where it was).
    pub fn poll_key(&mut self) -> Option<Key> {
        self.out.try_key()
    }

    /// Wait for the next key typed on this console (see [`Self::poll_key`]):
    /// on a virtual terminal the thread sleeps until IRQ 1 (or another
    /// shell routing it a key); on serial until IRQ 4 brings a byte
    /// (`serial_in`; it polls, yielding, without that interrupt); in a
    /// terminal window (#155) until its owner hands it one, or at once with
    /// `Key::Closed` once the window closed.
    #[allow(dead_code, reason = "the first users are the demos and scripts (#67, #68)")]
    pub fn wait_key(&mut self) -> Key {
        self.out.read_key()
    }

    /// Where this console's keys are typed ("serial", "the keyboard").
    pub fn console_name(&self) -> &'static str {
        self.out.name()
    }

    /// Whether this command's output goes to the next command in a
    /// pipeline (`top 3 | count`) rather than to the console. Its keys
    /// still come from the console.
    pub fn piped(&self) -> bool {
        self.out.piped()
    }

    /// Say why the command failed or won't run (`line`: a usage line, an
    /// error; without its newline, though it may hold several lines): on
    /// the console, even in a pipeline, which it then ends. Made into a
    /// `String` first (see [`Ctx::out`]), so it allocates: not under a lock
    /// that forbids the heap.
    pub fn fail(&mut self, line: impl fmt::Display) {
        self.out.fail(&alloc::format!("{line}"));
    }
}

/// A console a shell runs on.
pub trait Console: Write + Send {
    /// Wait for the next key.
    fn read_key(&mut self) -> Key;
    /// The next key, if one is waiting (never blocks).
    fn try_key(&mut self) -> Option<Key>;
    /// Where its keys are typed, for a prompt shown elsewhere ("press a key
    /// on serial").
    fn name(&self) -> &'static str;
    /// Where it is: anywhere (serial), on a virtual terminal (a canvas its
    /// command takes brings it to the front) or in a terminal window (#155:
    /// its commands get no canvas). No default: a console wrapping another
    /// (a pipeline's capture) says the one it wraps.
    fn place(&self) -> term::Place;
    /// Whether it has gone (its window closed): from then on it gives
    /// `Key::Closed` for every key asked (`read_key` and `try_key`), which
    /// every reader stops on, and the shell on it ends after the key or
    /// command under way. No default: a console wrapping another says the
    /// one it wraps.
    fn closed(&self) -> bool;
    /// Whether what is written goes to the next command in a pipeline.
    /// (A console overrides both this and [`Console::fail`], or neither.)
    fn piped(&self) -> bool {
        false
    }
    /// Write `line` and a newline, in one write: why a command failed or
    /// won't run. In a pipeline it goes to the console, and the pipeline
    /// stops.
    fn fail(&mut self, line: &str) {
        let mut text = String::with_capacity(line.len() + 1);
        text.push_str(line);
        text.push('\n');
        let _ = self.write_str(&text);
    }
}

/// About how many bytes [`write_in_chunks`] writes at a time: a serial
/// write holds the log's line lock, with interrupts off, while the UART
/// sends it (512 bytes take 44 ms at 115200 baud).
const CHUNK: usize = 512;

/// Write `text` to `out` in pieces of whole lines (`lumen_shell::pipe::
/// chunks`: each at least [`CHUNK`] bytes but the last, and less than that
/// plus one line), so a long output doesn't hold the log's line lock for
/// long (a log line may land between pieces, never inside a line).
pub fn write_in_chunks(out: &mut dyn Console, text: &str) {
    for piece in lumen_shell::pipe::chunks(text, CHUNK) {
        let _ = out.write_str(piece);
    }
}

/// The screen shells' threads, one per virtual terminal.
const SCREEN_THREADS: [&str; term::VTS] = ["shell-vt1", "shell-vt2", "shell-vt3", "shell-vt4"];

/// Start the screen shells (if there is a terminal and a keyboard), then
/// run the serial shell here.
pub fn run() -> ! {
    match screen_line_width() {
        // Logged before the screen's shells start, so the first's prompt
        // comes after this line on the screen.
        Ok(max) => {
            log::info!(target: "shell", "shells on serial and the screen; type 'help'");
            // Kept (no allocation) until the serial prompt's wait; dropped
            // after it, as each runs for good.
            let mut shells: [Option<crate::sched::JoinHandle>; term::VTS] = Default::default();
            for (vt, name) in SCREEN_THREADS.into_iter().enumerate() {
                let editor = Editor::new(PROMPT, Mode::Ansi, max, HISTORY);
                // Before it runs: keys typed on it from then on are its own.
                crate::vt::attach(vt);
                match crate::sched::spawn(name, move || run_on(Screen { vt }, editor)) {
                    Ok(handle) => shells[vt] = Some(handle),
                    Err(e) => {
                        crate::vt::detach(vt);
                        log::error!(target: "shell", "no shell on terminal {} after all: no thread for it: {e}", vt + 1);
                        // Not a blank screen: say so where its prompt would be
                        // (formatted under the screen's lock, without
                        // allocating: memory may be what ran out).
                        crate::term::write_fmt_to(
                            vt,
                            format_args!("no shell on this terminal: no thread for it: {e}\n"),
                        );
                    }
                }
            }
            wait_for_screen_shells(&shells, SHELLS_WARN_AFTER_NS);
        }
        Err(why) => log::info!(target: "shell", "shell on serial (none on the screen: {why}); type 'help'"),
    }
    // `lumen.desktop`: after the screen shells (keys typed before it went
    // to them), before the serial prompt.
    crate::desktop::start_at_boot();
    // The serial shell's keys by interrupt from here on (it blocks for
    // them instead of polling).
    serial_in::init();
    let mode = if crate::cmdline::has_flag("lumen.ansi") { Mode::Ansi } else { Mode::Plain };
    let max = if mode == Mode::Ansi { max_line(SERIAL_COLUMNS) } else { MAX_LINE };
    run_on(Serial { decoder: Decoder::new() }, Editor::new(PROMPT, mode, max, HISTORY))
}

/// How long the serial prompt waits for the screen shells before it says
/// so (it goes on waiting).
const SHELLS_WARN_AFTER_NS: u64 = 5_000_000_000;

/// What the serial prompt's warning, when screen shells keep it waiting,
/// starts with (after the level and target): the ktest waits for it, and
/// test_ktest, test_shell and ARCHITECTURE.md quote the whole line.
const HELD: &str = "serial prompt held: ";

/// Wait until every screen shell that started is blocked waiting for its
/// first key (`sched::yield_until_blocked`: by thread, not by counting the
/// keyboard's waiters, so another waiter there can't stand in for one),
/// yielding this CPU to them: they run here, and until they block they
/// allocate (their first prompt, their place on the keyboard's wait
/// queue). Any `Blocked` counts: this relies on a screen shell's first wait
/// being the keyboard's (nothing on its way to its first key waits). The
/// serial shell's first prompt comes after this, so the first line typed on
/// serial runs while the screen shells are parked: a deliberate crash on
/// another CPU then finds none of them in the middle of an allocation with
/// the heap's lock held (#119). Each check is one pass over them with
/// interrupts off; a key typed on the screen during boot wakes them all,
/// and holds the serial prompt until they all wait again. No time bound:
/// after `warn_after_ns` a warning names the shells not yet waiting, with
/// their states, and the wait goes on (unbounded: the warning needs this
/// CPU to still schedule); when it then ends, that is logged at info with
/// how long it held. Logged at debug level when it starts and when it ends
/// (`N of N`: the count that last pass found blocked, which the scenarios
/// check before the prompt). The count of screen shells waited for.
fn wait_for_screen_shells(shells: &[Option<crate::sched::JoinHandle>], warn_after_ns: u64) -> usize {
    use crate::sched;
    let started = || shells.iter().flatten();
    let count = started().count();
    let plural = if count == 1 { "" } else { "s" };
    log::debug!(target: "shell", "serial prompt waits for {count} screen shell{plural} to wait for keys");
    let start = crate::time::now_ns();
    if !sched::yield_until_blocked(started(), Some(start + warn_after_ns)) {
        log::warn!(target: "shell", "{HELD}{} not yet waiting for keys (still waiting)", NotBlocked(shells));
        sched::yield_until_blocked(started(), None);
        let held_ms = (crate::time::now_ns() - start) / 1_000_000;
        log::info!(target: "shell", "serial prompt released after {held_ms} ms: every screen shell waits for keys");
    }
    // `yield_until_blocked` returned true, so its last pass found all of
    // them blocked: no second read (it could disagree).
    log::debug!(target: "shell", "screen shells waiting for keys: {count} of {count}");
    count
}

/// The started screen shells not blocked now, each with its state
/// (`shell-vt2 (ready), shell-vt4 (dead)`), or `(none now)` if they all
/// blocked since the wait looked; formatted as the warning is written,
/// without allocating.
struct NotBlocked<'a>(&'a [Option<crate::sched::JoinHandle>]);

impl fmt::Display for NotBlocked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::sched::State;
        let started = self.0.iter().flatten().map(|h| h.thread());
        let mut named = 0;
        for t in started {
            let state = t.state();
            if state != State::Blocked {
                write!(f, "{}{} ({})", if named == 0 { "" } else { ", " }, t.name(), state.name())?;
                named += 1;
            }
        }
        if named == 0 {
            f.write_str("(none now)")?;
        }
        Ok(())
    }
}

crate::ktest!(
    fn the_serial_prompt_waits_on_past_its_warning() {
        // `wait_for_screen_shells` with a 1 ms warning, on two threads on
        // this CPU standing in for shells (in two of the four slots): one
        // blocks at once, the other only once the warning is in the log
        // (test_ktest checks its text). So the warning fires while the
        // second isn't waiting, whatever a host stalls, and the wait goes
        // on: it returns only once both are blocked. Then they are woken and
        // joined. (Not a fixed sleep: a stall before the wait's first look
        // would let the second block first, with no warning.)
        use crate::sched::{self, JoinHandle, State, WaitQueue};
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, Ordering};
        /// Whether `needle` is among the log bytes written since `mark` (a
        /// `klog::copy_recent` total) that `recent` holds.
        fn logged_since(mark: u64, needle: &[u8], recent: &mut [u8]) -> bool {
            let (n, written) = crate::klog::copy_recent(recent);
            let new = usize::try_from(written.saturating_sub(mark)).unwrap_or(usize::MAX).min(n);
            recent[n - new..n].windows(needle.len()).any(|w| w == needle)
        }
        let warning = alloc::format!("WARN  shell: {HELD}");
        let s = Arc::new((WaitQueue::new(), AtomicBool::new(false)));
        let park = |s: &Arc<(WaitQueue, AtomicBool)>| {
            let t = s.clone();
            move || t.0.wait_until(|| t.1.load(Ordering::Acquire))
        };
        let saw_warning = Arc::new(AtomicBool::new(false));
        let (_, mark) = crate::klog::copy_recent(&mut []);
        let (park_late, saw) = (park(&s), saw_warning.clone());
        let mut shells: [Option<JoinHandle>; term::VTS] = Default::default();
        shells[0] = Some(sched::spawn("waits-early", park(&s)).map_err(|_| "spawn failed")?);
        shells[2] = Some(
            sched::spawn("waits-late", move || {
                // Until the warning is logged after `mark` (up to 5 s, then
                // one more look).
                let deadline = crate::time::now_ns() + 5_000_000_000;
                let mut recent = [0u8; 1024];
                let seen = loop {
                    let last_look = crate::time::now_ns() >= deadline;
                    if logged_since(mark, warning.as_bytes(), &mut recent) {
                        break true;
                    }
                    if last_look {
                        break false;
                    }
                    assert!(sched::sleep(1_000_000), "a test thread couldn't sleep");
                };
                saw.store(seen, Ordering::Release);
                park_late();
            })
            .map_err(|_| "spawn failed")?,
        );
        let count = wait_for_screen_shells(&shells, 1_000_000);
        let blocked = shells.iter().flatten().all(|h| h.thread().state() == State::Blocked);
        if !blocked {
            for h in shells.iter().flatten() {
                crate::ktest::diag(format_args!("{}: {}", h.thread().name(), h.thread().state().name()));
            }
        }
        kassert!(blocked);
        kassert_eq!(count, 2);
        kassert!(saw_warning.load(Ordering::Acquire));
        // Both already waiting: the wait returns with no warning.
        let (_, mark) = crate::klog::copy_recent(&mut []);
        kassert_eq!(wait_for_screen_shells(&shells, 1_000_000), 2);
        kassert!(!logged_since(mark, alloc::format!("WARN  shell: {HELD}").as_bytes(), &mut [0u8; 1024]));
        s.1.store(true, Ordering::Release);
        s.0.wake_all();
        // Bounded: a thread that never finishes fails the test by name
        // (the wait under test above is unbounded by design).
        for h in shells.into_iter().flatten() {
            sched::join_bounded(h)?;
        }
        Ok(())
    }
);

/// The screen shells' widest line, if there is a terminal and a keyboard.
pub(super) fn screen_line_width() -> Result<usize, &'static str> {
    let cols = crate::term::status().ok_or("no terminal")?.cols;
    if keyboard::stats().result != Some(Ok(())) {
        return Err("no keyboard");
    }
    let max = max_line(cols);
    if max < MIN_LINE {
        return Err("terminal too narrow");
    }
    Ok(max)
}

/// The widest line on a console `cols` wide: the prompt, the line and the
/// `^C` Ctrl-C writes after it leave the last column free (the editor
/// doesn't wrap).
fn max_line(cols: usize) -> usize {
    MAX_LINE.min(cols.saturating_sub(PROMPT.len() + 3))
}

/// A shell's loop on a console that never closes (serial, a virtual
/// terminal).
fn run_on(console: impl Console, editor: Editor) -> ! {
    run_lines(console, editor);
    unreachable!("a console that never closes closed");
}

/// A shell in a terminal window (#155) `cols` columns wide, with the
/// screen shells' editing, until its console closes ([`Console::closed`]).
pub fn run_in_window(console: impl Console, cols: usize) {
    run_lines(console, Editor::new(PROMPT, Mode::Ansi, max_line(cols), HISTORY));
}

/// A shell's loop: a line, its command, again, until the console closes.
/// What the editor writes for a key goes to the console in one write (on
/// the screen: drawn whole, without a log line in the middle of a redraw).
fn run_lines(mut console: impl Console, mut editor: Editor) {
    let ansi = editor.mode() == Mode::Ansi;
    let mut shown = String::new();
    while !console.closed() {
        let _ = editor.start(&mut shown);
        flush(&mut console, &mut shown);
        let line = loop {
            let key = console.read_key();
            // A console that closed gives `Key::Closed`, which ends the line
            // below too; this check stops before the editor sees any key
            // read at the close (and the loop's own check, before a prompt
            // nobody would see).
            if console.closed() {
                return;
            }
            let event = editor.key(key, &commands::COMMANDS, &mut shown);
            flush(&mut console, &mut shown);
            match event {
                Ok(Some(Event::Line(line))) => break Some(line),
                Ok(Some(Event::Cancelled)) => break None,
                Ok(Some(Event::Closed)) => return,
                _ => {}
            }
        };
        if let Some(line) = line {
            commands::run(&line, &mut Ctx::new(&mut console, ansi, editor.history()));
        }
    }
}

/// Write what the line editor left in `shown` to `console` (one write), and
/// empty it.
pub fn flush(console: &mut (impl Console + ?Sized), shown: &mut String) {
    if !shown.is_empty() {
        let _ = console.write_str(shown);
        shown.clear();
    }
}

/// Serial, in and out. Each write (a whole `write!`) goes through
/// `klog::LockedSerial`, holding the log's line lock, so another CPU's log
/// line can't land in the middle of it (the harness reads `term text`'s
/// rows whole).
struct Serial {
    decoder: Decoder,
}

impl Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        crate::klog::LockedSerial.write_str(s)
    }

    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result {
        crate::klog::LockedSerial.write_fmt(args)
    }
}

impl Console for Serial {
    fn place(&self) -> term::Place {
        term::Place::Anywhere
    }

    fn closed(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "serial"
    }

    fn read_key(&mut self) -> Key {
        loop {
            if let Some(key) = self.try_key() {
                return key;
            }
            // `serial_in::wait`: block until IRQ 4 brings a byte (at most
            // 100 ms; the CPU halts meanwhile), block for good without a
            // UART, or yield once where the thread can't block or no
            // interrupt brings the bytes.
            serial_in::wait();
        }
    }

    fn try_key(&mut self) -> Option<Key> {
        while let Some(byte) = serial_in::read_byte() {
            if let Some(key) = self.decoder.feed(byte) {
                return Some(key);
            }
        }
        None
    }
}

/// A virtual terminal as a console: in, the keyboard's keys routed to it
/// (routed while it is shown); out, its terminal. Each `write!` reaches the
/// terminal whole (one lock), not in pieces another CPU's log line could
/// land between. It is formatted
/// before taking the screen's lock: formatting may allocate (a script
/// value's `Debug` does), which the heap refuses under that lock.
struct Screen {
    vt: usize,
}

impl Write for Screen {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        crate::term::write_str_to(self.vt, s);
        Ok(())
    }

    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result {
        match args.as_str() {
            Some(s) => crate::term::write_str_to(self.vt, s),
            None => crate::term::write_str_to(self.vt, &alloc::fmt::format(args)),
        };
        Ok(())
    }
}

impl Screen {
    /// A key typed on this terminal: Shift+PageUp/PageDown scroll it and
    /// give `None`, as does a key the line editor doesn't take; any other
    /// brings its view back to the bottom and is the editor's key.
    fn take(&self, key: keyboard::Key) -> Option<Key> {
        match key {
            keyboard::Key::Raw { code: KeyCode::PageUp, mods } if mods.is_shifted() => {
                crate::term::scroll_half_pages(self.vt, 1);
                None
            }
            keyboard::Key::Raw { code: KeyCode::PageDown, mods } if mods.is_shifted() => {
                crate::term::scroll_half_pages(self.vt, -1);
                None
            }
            _ => {
                let key = screen_key(key)?;
                crate::term::reset_view(self.vt);
                Some(key)
            }
        }
    }
}

impl Console for Screen {
    fn name(&self) -> &'static str {
        "the keyboard"
    }

    fn place(&self) -> term::Place {
        term::Place::Vt(self.vt)
    }

    fn closed(&self) -> bool {
        false
    }

    fn read_key(&mut self) -> Key {
        loop {
            if let Some(key) = self.take(crate::vt::wait_key(self.vt)) {
                return key;
            }
        }
    }

    fn try_key(&mut self) -> Option<Key> {
        while let Some(key) = crate::vt::read_key(self.vt) {
            if let Some(key) = self.take(key) {
                return Some(key);
            }
        }
        None
    }
}

/// A console for the tests: what is written to it, and keys typed on it.
/// With none left, `read_key` is Ctrl-C, and so is `try_key` after
/// [`Captured::DRY_POLLS`] polls in a row found none (a command polling for
/// a key ends instead of spinning); both set `ran_dry`, which a test that
/// meant its own keys to stop a command checks stayed false.
#[cfg(feature = "ktest")]
#[derive(Default)]
pub struct Captured {
    pub text: String,
    pub keys: alloc::collections::VecDeque<Key>,
    pub ran_dry: bool,
    /// How many polls in a row may find no key before one gives Ctrl-C
    /// ([`Captured::DRY_POLLS`] if `None`): a test expecting its own key to
    /// stop a command at once sets a few, so a regression fails by name
    /// rather than spinning through the default.
    pub dry_polls: Option<u32>,
    /// Polls in a row that found no key.
    empty_polls: u32,
}

#[cfg(feature = "ktest")]
impl Captured {
    pub const DRY_POLLS: u32 = 100_000;

    /// Ctrl-C, noting the keys ran out.
    fn dry(&mut self) -> Key {
        self.ran_dry = true;
        Key::Ctrl('c')
    }
}

#[cfg(feature = "ktest")]
impl Write for Captured {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.text.push_str(s);
        Ok(())
    }
}

#[cfg(feature = "ktest")]
impl Console for Captured {
    fn place(&self) -> term::Place {
        term::Place::Anywhere
    }

    fn closed(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "the test console"
    }

    fn read_key(&mut self) -> Key {
        self.keys.pop_front().unwrap_or_else(|| self.dry())
    }

    fn try_key(&mut self) -> Option<Key> {
        let key = self.keys.pop_front();
        self.empty_polls = if key.is_some() { 0 } else { self.empty_polls + 1 };
        if self.empty_polls >= self.dry_polls.unwrap_or(Self::DRY_POLLS) {
            self.empty_polls = 0;
            return Some(self.dry());
        }
        key
    }
}

/// The line editor's key for a key from the keyboard, if it takes one:
/// `lumen_shell::Key::from_press`, the mapping terminal windows (with
/// #155) share (ARCHITECTURE section 7), a character as its text and any
/// other key as its code with its modifiers.
fn screen_key(key: keyboard::Key) -> Option<Key> {
    use keyboard::Key as K;
    match key {
        K::Enter => Some(Key::Enter),
        K::Backspace => Some(Key::Backspace),
        K::Char(c) => Key::from_press(Some(c), None, lumen_input::Mods::NONE),
        K::Raw { code, mods } => Key::from_press(None, Some(code), mods),
    }
}

crate::ktest!(
    fn keyboard_keys_reach_the_line_editor() {
        use crate::kassert_eq;
        use keyboard::Key as K;
        let raw = |code| K::Raw { code, mods: lumen_input::Mods::NONE };
        let cases = [
            (K::Enter, Some(Key::Enter)),
            (K::Backspace, Some(Key::Backspace)),
            (K::Char('a'), Some(Key::Char('a'))),
            (K::Char('é'), Some(Key::Char('é'))),
            (K::Char('\n'), Some(Key::Enter)),
            (K::Char('\u{8}'), Some(Key::Backspace)),
            (K::Char('\u{7f}'), Some(Key::Delete)),
            (K::Char('\t'), Some(Key::Tab)),
            (K::Char('\u{1}'), Some(Key::Ctrl('a'))),
            (K::Char('\u{17}'), Some(Key::Ctrl('w'))),
            (K::Char('\u{1b}'), None),
            (raw(KeyCode::ArrowLeft), Some(Key::Left)),
            (raw(KeyCode::ArrowRight), Some(Key::Right)),
            (raw(KeyCode::ArrowUp), Some(Key::Up)),
            (raw(KeyCode::ArrowDown), Some(Key::Down)),
            (raw(KeyCode::Home), Some(Key::Home)),
            (raw(KeyCode::End), Some(Key::End)),
            (raw(KeyCode::PageUp), None),
            (raw(KeyCode::LShift), None),
        ];
        for (key, want) in cases {
            kassert_eq!(screen_key(key), want);
        }
        Ok(())
    }
);

crate::ktest!(
    fn the_screen_console_formats_then_draws_each_write_whole() {
        // A whole `write!` is formatted before taking the screen's lock (an
        // argument that allocates there would be refused by the heap), then
        // drawn as one piece.
        use crate::kassert;
        use crate::term::LockProbe;
        use core::sync::atomic::{AtomicBool, Ordering};
        /// Allocates while formatting (as a script value's `Debug` does).
        struct Allocating;
        impl fmt::Display for Allocating {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let text = core::hint::black_box(alloc::format!("allocated while formatting {}", 42));
                f.write_str(&text)
            }
        }
        let held = AtomicBool::new(false);
        let _ = writeln!(Screen { vt: 0 }, "{}{}", LockProbe(&held), Allocating);
        kassert!(!held.load(Ordering::Relaxed));
        let view = crate::term::view_text().ok_or("no terminal")?;
        kassert!(view.rows.iter().any(|r| r.contains("allocated while formatting 42")));
        Ok(())
    }
);

crate::ktest!(
    fn a_terminal_s_scroll_keys_scroll_it_even_when_hidden() {
        // The second terminal's console, given Shift+PageUp while the first
        // is shown (a key routed to it before a switch), scrolls the second
        // back and leaves the first alone; a key the editor takes brings the
        // second back to its screen.
        use crate::{kassert, kassert_eq, term};
        kassert_eq!(term::shown(), 0);
        /// Brings both views back when dropped.
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                term::reset_view(0);
                term::reset_view(1);
            }
        }
        let _reset = Reset;
        for i in 0..60 {
            kassert!(term::write_str_to(1, &alloc::format!("second {i}\n")));
        }
        let second = Screen { vt: 1 };
        kassert_eq!(second.place(), term::Place::Vt(1));
        let page_up = keyboard::Key::Raw { code: KeyCode::PageUp, mods: lumen_input::Mods::NONE.with_shift() };
        kassert_eq!(second.take(page_up), None);
        let views = || term::view_offset(0).zip(term::view_offset(1)).ok_or("no terminal");
        let (first, scrolled) = views()?;
        kassert!(first == 0 && scrolled > 0);
        kassert_eq!(second.take(keyboard::Key::Char('x')), Some(Key::Char('x')));
        kassert_eq!(views()?, (0, 0));
        Ok(())
    }
);
