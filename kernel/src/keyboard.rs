//! The PS/2 keyboard: the 8042 controller's first port, through the I/O
//! APIC (ISA IRQ 1).
//!
//! [`init`] (once, from `kmain`: boot CPU, interrupts on, after the
//! scheduler) routes IRQ 1 first (its handler registered, the input left
//! masked; without an I/O APIC there is nothing to set up), then sets the
//! controller up with its IRQs off, polling every reply with a deadline:
//! both ports disabled (which stops their clocks), the output buffer
//! flushed, the configuration byte rewritten (both IRQs off, translation to
//! scancode set 1 on, both clocks still off; the system flag as firmware
//! left it), the controller's self-test, the configuration written again (a
//! self-test may reset it) and the buffer flushed again, port 1's interface
//! test, port 1 enabled (its clock on), scanning disabled, the keyboard
//! reset and scanning disabled again (a reset turns it back on), scancode
//! set 2 selected (the 8042 translates it to set 1) and scanning enabled.
//! The controller's own replies come while port 1's clock is off; while
//! waiting for the keyboard's, a byte that isn't the awaited reply (a key
//! pressed during boot) is skipped and counted, up to [`STRAYS`] per reply,
//! as is one from port 2; a byte the controller flags with a parity or
//! timeout error ends init (no device answering). Last, port 1's IRQ bit is
//! set, the input unmasked and the output buffer drained once: a byte that
//! was already waiting raised IRQ 1's edge while the input was masked, and
//! the I/O APIC doesn't keep a masked edge. If init fails after port 1 was
//! enabled, port 1 is disabled again (best effort).
//!
//! The queue's producer is always the boot CPU with interrupts off (every
//! I/O APIC interrupt goes there; the handler, or the drain at unmask): it
//! moves bytes from the controller into a lock-free single-producer,
//! single-consumer queue (`lumen_queue::ByteQueue`), discarding bytes from
//! the second port (a mouse) and counting and discarding those flagged with
//! a parity or timeout error, then wakes the threads waiting for a key
//! ([`wait_for_bytes_or`]). It also counts the keys pressed among port 1's
//! bytes, queued or dropped (`lumen_input::Presses`: one per key, whatever
//! its prefix), as they arrive, before any reader decodes them, under one
//! lock with the push (a ktest checks a dropped byte's press counts),
//! and the keys held now: `kbd`'s `presses` and `held`, by which the
//! harness confirms each key it typed reached IRQ 1, released (#149). Readers ([`read_key`]: the virtual terminals'
//! router, `crate::vt`) decode them with the `pc-keyboard` crate under a
//! lock, in the layout `lumen.keymap=` names (`us` without one, or for a
//! name it doesn't know, with a warning), into characters (Ctrl and a
//! letter making a control character: Ctrl-A is U+0001) and other keys
//! (with the modifiers after them); every key event decoded on the way,
//! releases and bare modifiers included, also goes to the desktop's key
//! ring (`crate::input::KEYS`, #151).
//! The shell's `kbd` shows how it went ([`stats`]).

use core::fmt;
use core::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};

use log::{debug, info, warn};
use lumen_input::{AfterDrop, KeyDecoder, LayoutInfo, Mods, Presses};
use lumen_queue::ByteQueue;
use pc_keyboard::layouts::{
    AnyLayout, Azerty, Colemak, De105Key, Dvorak104Key, FiSe105Key, Jis109Key, No105Key, Uk105Key, Us104Key,
};
use pc_keyboard::{DecodedKey, HandleControl};

use crate::arch::i8042;
use crate::interrupts::{self, Route};
use crate::sched::WaitQueue;
use crate::sync::SpinLock;
use crate::{arch, cmdline, time};

/// A layout's metadata from `lumen_input::LAYOUTS` paired with its
/// `pc-keyboard` constructor.
#[derive(Clone, Copy)]
struct NamedLayout {
    info: LayoutInfo,
    make: fn() -> AnyLayout,
}

impl NamedLayout {
    const fn name(self) -> &'static str {
        self.info.name
    }

    const fn has_altgr(self) -> bool {
        self.info.has_altgr
    }
}

/// The layouts `lumen.keymap=` can name; the first is the default.
/// Each entry pairs its decoder constructor with `lumen_input::LAYOUTS` by name
/// (checked at compile time).
const LAYOUTS: [NamedLayout; lumen_input::LAYOUTS.len()] = [
    NamedLayout { info: lumen_input::layout_by_name_const("us"), make: || AnyLayout::Us104Key(Us104Key) },
    NamedLayout { info: lumen_input::layout_by_name_const("uk"), make: || AnyLayout::Uk105Key(Uk105Key) },
    NamedLayout { info: lumen_input::layout_by_name_const("de"), make: || AnyLayout::De105Key(De105Key) },
    NamedLayout { info: lumen_input::layout_by_name_const("fr"), make: || AnyLayout::Azerty(Azerty) },
    NamedLayout { info: lumen_input::layout_by_name_const("no"), make: || AnyLayout::No105Key(No105Key) },
    NamedLayout { info: lumen_input::layout_by_name_const("se"), make: || AnyLayout::FiSe105Key(FiSe105Key) },
    NamedLayout { info: lumen_input::layout_by_name_const("jp"), make: || AnyLayout::Jis109Key(Jis109Key) },
    NamedLayout { info: lumen_input::layout_by_name_const("dvorak"), make: || AnyLayout::Dvorak104Key(Dvorak104Key) },
    NamedLayout { info: lumen_input::layout_by_name_const("colemak"), make: || AnyLayout::Colemak(Colemak) },
];

const _: () = {
    let mut i = 0;
    while i < LAYOUTS.len() {
        let a = LAYOUTS[i].info.name.as_bytes();
        let b = lumen_input::LAYOUTS[i].name.as_bytes();
        assert!(a.len() == b.len(), "LAYOUTS order mismatch");
        let mut j = 0;
        while j < a.len() {
            assert!(a[j] == b[j], "LAYOUTS order mismatch");
            j += 1;
        }
        i += 1;
    }
};

/// Active index into [`LAYOUTS`] (published once in [`init`]).
static LAYOUT_INDEX: AtomicUsize = AtomicUsize::new(0);

/// Lock-free snapshot of the keyboard's live modifiers plus held logo keys:
/// low 8 bits are `Mods::bits()`, bit 8 is `LWin`, bit 9 is `RWin`.
static LIVE_MODS: AtomicU16 = AtomicU16::new(0);

const LOGO_L: u8 = 1 << 0;
const LOGO_R: u8 = 1 << 1;

pub(crate) fn pack_live_mods(mods: Mods, logo_bits: u8) -> u16 {
    u16::from(mods.bits()) | (u16::from(logo_bits & (LOGO_L | LOGO_R)) << 8)
}

pub(crate) fn unpack_live_mods(raw: u16) -> (Mods, u8) {
    (Mods::from_bits(raw as u8), ((raw >> 8) as u8) & (LOGO_L | LOGO_R))
}

/// Update an atomic live-modifiers slot from a decoded key event.
pub(crate) fn update_live_mods_atomic(slot: &AtomicU16, event: &lumen_input::KeyEvent) {
    let (_, mut logo) = unpack_live_mods(slot.load(Ordering::Relaxed));
    if event.after_drop {
        logo = 0;
    }
    let pressed = matches!(event.action, lumen_input::KeyAction::Press { .. });
    match event.code {
        KeyCode::LWin if pressed => logo |= LOGO_L,
        KeyCode::LWin => logo &= !LOGO_L,
        KeyCode::RWin if pressed => logo |= LOGO_R,
        KeyCode::RWin => logo &= !LOGO_R,
        _ => {}
    }
    slot.store(pack_live_mods(event.mods, logo), Ordering::Relaxed);
}

/// Lock-free snapshot of the keyboard's current `(Mods, logo_bits)` (bit 0 = LWin, bit 1 = RWin).
pub fn live_mods() -> (Mods, u8) {
    unpack_live_mods(LIVE_MODS.load(Ordering::Relaxed))
}

/// The active keyboard layout's `lumen.keymap=` name (lock-free).
pub fn layout_name() -> &'static str {
    LAYOUTS[LAYOUT_INDEX.load(Ordering::Relaxed)].name()
}

/// Whether the active keyboard layout uses Right Alt as AltGr.
pub fn layout_has_altgr() -> bool {
    LAYOUTS[LAYOUT_INDEX.load(Ordering::Relaxed)].has_altgr()
}

/// Terminal key encoding options for `mode` and `app_cursor`, carrying the
/// active keyboard layout's AltGr flag.
pub fn key_opts(mode: lumen_term::encode::KeyMode, app_cursor: bool) -> lumen_term::encode::EncodeOpts {
    lumen_term::encode::EncodeOpts { mode, app_cursor, has_altgr: layout_has_altgr(), altgr_composed: false }
}

/// `pc-keyboard`'s set 1 decoder, with the key events for the desktop's
/// ring (`lumen_input::KeyDecoder`, #151).
type Decoder = KeyDecoder<AnyLayout>;

/// The decoder, the name of its layout, and the queue's drop count the
/// last key event saw (its next event after a drop says so).
struct Keyboard {
    decoder: Decoder,
    layout: &'static str,
    drops: AfterDrop,
}

/// How [`init`] went.
#[derive(Clone, Copy)]
struct Status {
    /// IRQ 1's route, if it was routed (it stays routed, masked, when a
    /// later step fails).
    route: Option<Route>,
    result: Result<(), InitError>,
}

/// Bytes from the keyboard, waiting to be decoded.
static QUEUE: ByteQueue<256> = ByteQueue::new();
/// Threads waiting for the queue to have bytes, or for keys routed to
/// them ([`wait_for_bytes_or`]: the screen shells).
static WAITING: WaitQueue = WaitQueue::new();
/// The decoder: the queue's consumer side is used only under this lock
/// (outside the ktests). `None` before [`init`].
static KEYBOARD: SpinLock<Option<Keyboard>> = SpinLock::new(None);
/// `None` before [`init`].
static STATUS: SpinLock<Option<Status>> = SpinLock::new(None);
/// Keyboard interrupts taken.
static IRQS: AtomicU64 = AtomicU64::new(0);
/// What the queue's producer ([`take`]) counted of port 1's bytes, under
/// one lock with each byte's push, so [`stats`] never shows a press without
/// its byte queued or dropped.
static ARRIVED: SpinLock<Arrived> = SpinLock::new(Arrived { presses: Presses::new(), bytes: 0 });

struct Arrived {
    /// Keys pressed among the bytes, queued or dropped (and the prefix
    /// seen so far).
    presses: Presses,
    /// Bytes put on the queue.
    bytes: u64,
}
/// Bytes the controller flagged with a parity or timeout error (discarded).
static LINE_ERRORS: AtomicU64 = AtomicU64::new(0);
/// Bytes the decoder refused (the keyboard's own overrun code 0xff among
/// them: keys it lost).
static UNDECODED: AtomicU64 = AtomicU64::new(0);
/// Bytes skipped during init: not the awaited reply, from port 2, or
/// flushed.
static SKIPPED: AtomicU64 = AtomicU64::new(0);
/// Bytes the decoder finished (each counted after its key event, if any,
/// was pushed): `desktop status`'s `settled` compares it with
/// [`ARRIVED`]'s bytes queued.
static DECODED: AtomicU64 = AtomicU64::new(0);

// Controller commands (port 0x64).
const READ_CONFIG: u8 = 0x20;
const WRITE_CONFIG: u8 = 0x60;
const DISABLE_PORT2: u8 = 0xa7;
const SELF_TEST: u8 = 0xaa;
const TEST_PORT1: u8 = 0xab;
const DISABLE_PORT1: u8 = 0xad;
const ENABLE_PORT1: u8 = 0xae;
/// Put the next data byte in the output buffer as if from port 1 (ktests).
#[cfg(feature = "ktest")]
const WRITE_PORT1_OUTPUT: u8 = 0xd2;
/// The same, as if from port 2 (ktests).
#[cfg(feature = "ktest")]
const WRITE_PORT2_OUTPUT: u8 = 0xd3;
// Configuration byte bits.
const PORT1_IRQ: u8 = 1 << 0;
const PORT2_IRQ: u8 = 1 << 1;
const PORT1_CLOCK_OFF: u8 = 1 << 4;
const TRANSLATE: u8 = 1 << 6;
// Replies.
const SELF_TEST_PASSED: u8 = 0x55;
const PORT_TEST_PASSED: u8 = 0x00;
// Keyboard commands (port 0x60) and its replies.
const KBD_RESET: u8 = 0xff;
const KBD_SCANCODE_SET: u8 = 0xf0;
const KBD_ENABLE_SCANNING: u8 = 0xf4;
const KBD_DISABLE_SCANNING: u8 = 0xf5;
const KBD_ACK: u8 = 0xfa;
const KBD_RESEND: u8 = 0xfe;
const KBD_RESET_PASSED: u8 = 0xaa;

/// How long the controller may take to take a byte, or to answer.
const REPLY_NS: u64 = 100_000_000;
/// How long a keyboard may take to reset (its self-test).
const RESET_NS: u64 = 1_000_000_000;
/// Bytes that aren't the awaited reply (scancodes of keys pressed during
/// boot) skipped while waiting for one reply, at most.
const STRAYS: usize = 32;
/// Most bytes a flush reads.
const FLUSH: usize = 64;
/// Most bytes one interrupt moves (the controller holds one at a time; this
/// only bounds a misbehaving one).
const BYTES_PER_IRQ: usize = 16;

/// Why the keyboard isn't usable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    /// IRQ 1 couldn't be routed (no I/O APIC, say).
    Route(interrupts::RouteError),
    /// The controller didn't take `command` (or its argument), or nothing
    /// answered it, in time (no controller, or no keyboard): what was being
    /// waited for.
    Timeout {
        command: u8,
        waiting_for: &'static str,
    },
    /// The controller flagged its answer to `command` with a timeout or
    /// parity error (`status`): no device answered.
    LineError {
        command: u8,
        status: u8,
    },
    /// Only bytes that weren't the reply to `command` came (more than
    /// [`STRAYS`]); `last` is the last one.
    NoReply {
        command: u8,
        last: u8,
    },
    SelfTest(u8),
    PortTest(u8),
    /// The keyboard asked for `command` again more than twice.
    Resends {
        command: u8,
    },
    Reset(u8),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            InitError::Route(e) => write!(f, "IRQ 1 can't be routed: {e}"),
            InitError::Timeout { command, waiting_for } => {
                write!(f, "no reply in time (command {command:#04x}: {waiting_for})")
            }
            InitError::LineError { command, status } => {
                write!(f, "command {command:#04x} answered with a line error (status {status:#04x}): no device")
            }
            InitError::NoReply { command, last } => {
                write!(f, "command {command:#04x} got only stray bytes (the last {last:#04x})")
            }
            InitError::SelfTest(r) => write!(f, "controller self-test failed ({r:#04x})"),
            InitError::PortTest(r) => write!(f, "port 1 interface test failed ({r:#04x})"),
            InitError::Resends { command } => write!(f, "command {command:#04x} resent too often"),
            InitError::Reset(r) => write!(f, "keyboard reset failed ({r:#04x})"),
        }
    }
}

/// The layout `value` names (`lumen.keymap=`'s), its index in [`LAYOUTS`],
/// and whether it was one we know; `us` (index 0) for no value or an unknown one.
fn choose_layout(value: Option<&str>) -> (usize, NamedLayout, bool) {
    let want = value.unwrap_or("us");
    match LAYOUTS.iter().position(|layout| layout.name() == want) {
        Some(idx) => (idx, LAYOUTS[idx], true),
        None => (0, LAYOUTS[0], false),
    }
}

fn new_decoder(layout: NamedLayout) -> Decoder {
    Decoder::new_with_probe((layout.make)(), (layout.make)(), HandleControl::MapLettersToUnicode)
}

/// Set up the decoder in the layout `lumen.keymap=` names, then IRQ 1 and
/// the controller and keyboard (see the module docs). A missing or broken
/// keyboard is a warning, not a failure: the kernel runs without one. Once.
pub fn init() {
    assert!(STATUS.lock().is_none(), "keyboard::init runs once");
    let asked = cmdline::value("lumen.keymap");
    let (index, layout, known) = choose_layout(asked);
    LAYOUT_INDEX.store(index, Ordering::Relaxed);
    if let (false, Some(asked)) = (known, asked) {
        let names: alloc::vec::Vec<&str> = LAYOUTS.iter().map(|l| l.name()).collect();
        warn!(target: "kbd", "unknown keymap '{asked}' (known: {}); using us", names.join(" "));
    }
    let name = layout.name();
    let decoder = new_decoder(layout);
    LIVE_MODS.store(pack_live_mods(Mods::from(decoder.modifiers()), 0), Ordering::Relaxed);
    *KEYBOARD.lock() = Some(Keyboard { decoder, layout: name, drops: AfterDrop::new(QUEUE.dropped()) });
    let status = start();
    match (status.route, status.result) {
        (Some(route), Ok(())) => info!(
            target: "kbd",
            "PS/2 keyboard on ISA IRQ {} (GSI {}, vector {:#x}), layout {name}",
            route.irq(),
            route.gsi(),
            route.vector()
        ),
        (_, Err(e)) => warn!(target: "kbd", "no PS/2 keyboard: {e}"),
        (None, Ok(())) => unreachable!("a keyboard set up without a route"),
    }
    let skipped = SKIPPED.load(Ordering::Relaxed);
    if skipped > 0 {
        info!(target: "kbd", "skipped {skipped} stray byte(s) while setting the keyboard up");
    }
    *STATUS.lock() = Some(status);
}

fn start() -> Status {
    // Routed first: without an I/O APIC there is no point resetting the
    // keyboard. (If a later step fails, IRQ 1 stays routed, masked.)
    let route = match interrupts::route_isa_irq(1, on_irq) {
        Ok(route) => route,
        Err(e) => return Status { route: None, result: Err(InitError::Route(e)) },
    };
    let result = set_up_controller().and_then(|config| {
        // Port 1's clock bit clear (ENABLE_PORT1 cleared it), its IRQ on.
        controller_command_with(WRITE_CONFIG, (config & !PORT1_CLOCK_OFF) | PORT1_IRQ)?;
        enable(route);
        Ok(())
    });
    if result.is_err() {
        // Best effort: no scanning keyboard left on a port nothing reads.
        let _ = send_command(DISABLE_PORT1);
    }
    Status { route: Some(route), result }
}

/// Unmask IRQ 1's input, then drain the output buffer: a byte that arrived
/// before the input was unmasked raised IRQ 1's edge while it was masked,
/// and is still waiting (and holds the line high: no new edge would come).
fn enable(route: Route) {
    interrupts::set_masked(route, false);
    let _off = arch::irq::push_off();
    drain();
}

/// IRQ 1's route, once [`init`] has set the keyboard up.
#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first users: ktests
pub fn route() -> Option<Route> {
    STATUS.lock().filter(|s| s.result.is_ok()).and_then(|s| s.route)
}

/// Wait until `ready(status)` or `ns` pass; whether it did (looked at once
/// more after the deadline: a thread preempted in between isn't failed for
/// it).
fn wait(ns: u64, ready: impl Fn(u8) -> bool) -> bool {
    let deadline = time::now_ns() + ns;
    while time::now_ns() <= deadline {
        if ready(i8042::status()) {
            return true;
        }
        core::hint::spin_loop();
    }
    ready(i8042::status())
}

/// [`wait`], or a timeout naming `command` and what was waited for.
fn wait_for(command: u8, ns: u64, waiting_for: &'static str, ready: impl Fn(u8) -> bool) -> Result<(), InitError> {
    if wait(ns, ready) { Ok(()) } else { Err(InitError::Timeout { command, waiting_for }) }
}

fn send_command(command: u8) -> Result<(), InitError> {
    wait_for(command, REPLY_NS, "the controller to take it", |s| s & i8042::INPUT_FULL == 0)?;
    i8042::write_command(command);
    Ok(())
}

/// Write `byte` to the data port (for the keyboard, or `command`'s argument).
fn send_data(command: u8, byte: u8) -> Result<(), InitError> {
    wait_for(command, REPLY_NS, "the controller to take a byte", |s| s & i8042::INPUT_FULL == 0)?;
    i8042::write_data(byte);
    Ok(())
}

fn controller_command_with(command: u8, arg: u8) -> Result<(), InitError> {
    send_command(command)?;
    send_data(command, arg)
}

/// The next byte from port 1 within `ns` (bytes from port 2 are skipped and
/// counted); one the controller flags with a line error ends init.
fn receive(command: u8, ns: u64, waiting_for: &'static str) -> Result<u8, InitError> {
    let deadline = time::now_ns() + ns;
    loop {
        let left = deadline.saturating_sub(time::now_ns());
        wait_for(command, left, waiting_for, |s| s & i8042::OUTPUT_FULL != 0)?;
        let status = i8042::status();
        let byte = i8042::read_data();
        if status & i8042::LINE_ERROR != 0 {
            return Err(InitError::LineError { command, status });
        }
        if status & i8042::FROM_PORT2 == 0 {
            return Ok(byte);
        }
        SKIPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Wait (`ns` in all) for the first byte `is_reply` accepts, skipping and
/// counting up to [`STRAYS`] others (scancodes of keys pressed during boot).
fn await_reply(
    command: u8,
    ns: u64,
    waiting_for: &'static str,
    is_reply: impl Fn(u8) -> bool,
) -> Result<u8, InitError> {
    let deadline = time::now_ns() + ns;
    let mut last = 0;
    for _ in 0..=STRAYS {
        let byte = receive(command, deadline.saturating_sub(time::now_ns()), waiting_for)?;
        if is_reply(byte) {
            return Ok(byte);
        }
        SKIPPED.fetch_add(1, Ordering::Relaxed);
        debug!(target: "kbd", "skipped {byte:#04x} waiting for {waiting_for}");
        last = byte;
    }
    Err(InitError::NoReply { command, last })
}

/// Discard what waits in the output buffer ([`FLUSH`] bytes at most),
/// counting it as skipped; warn if it doesn't empty.
fn flush_output() {
    for _ in 0..FLUSH {
        if i8042::status() & i8042::OUTPUT_FULL == 0 {
            return;
        }
        let _ = i8042::read_data();
        SKIPPED.fetch_add(1, Ordering::Relaxed);
    }
    if i8042::status() & i8042::OUTPUT_FULL != 0 {
        warn!(target: "kbd", "the 8042's output buffer didn't empty in {FLUSH} reads");
    }
}

/// Run controller command `command` and check its reply is `passed`, else
/// fail with `failed(reply)`. (Port 1's clock is off, so no scancode can
/// come.)
fn controller_test(command: u8, passed: u8, failed: fn(u8) -> InitError) -> Result<(), InitError> {
    send_command(command)?;
    let reply = receive(command, REPLY_NS, "the test's result")?;
    if reply == passed { Ok(()) } else { Err(failed(reply)) }
}

/// Send the keyboard `command`, then each of `args`, each waiting for its
/// ACK (resending a byte, at most twice, when the keyboard asks).
fn keyboard_command(command: u8, args: &[u8]) -> Result<(), InitError> {
    for byte in core::iter::once(command).chain(args.iter().copied()) {
        send_acked(command, byte)?;
    }
    Ok(())
}

fn send_acked(command: u8, byte: u8) -> Result<(), InitError> {
    for _ in 0..3 {
        send_data(command, byte)?;
        let reply = await_reply(command, REPLY_NS, "the keyboard's ACK", |b| matches!(b, KBD_ACK | KBD_RESEND))?;
        if reply == KBD_ACK {
            return Ok(());
        }
    }
    Err(InitError::Resends { command })
}

/// Reset the keyboard: an ACK and its self-test's result, in either order,
/// within [`RESET_NS`] (not resent).
fn reset_keyboard() -> Result<(), InitError> {
    send_data(KBD_RESET, KBD_RESET)?;
    let deadline = time::now_ns() + RESET_NS;
    let (mut acked, mut passed) = (false, false);
    while !(acked && passed) {
        let left = deadline.saturating_sub(time::now_ns());
        let waiting_for = if acked { "the keyboard's self-test" } else { "the keyboard to acknowledge the reset" };
        match await_reply(KBD_RESET, left, waiting_for, |b| matches!(b, KBD_ACK | KBD_RESET_PASSED | 0xfc..=0xfd))? {
            KBD_ACK => acked = true,
            KBD_RESET_PASSED => passed = true,
            r => return Err(InitError::Reset(r)), // 0xfc, 0xfd: its self-test failed
        }
    }
    Ok(())
}

/// The controller and keyboard, polled with their IRQs off (see the module
/// docs); the configuration byte as last written (its port-1-clock-off bit
/// still set; ENABLE_PORT1 has since turned the clock on).
fn set_up_controller() -> Result<u8, InitError> {
    send_command(DISABLE_PORT1)?;
    send_command(DISABLE_PORT2)?;
    // Taken (and so in effect) before the flush, so nothing more can come.
    wait_for(DISABLE_PORT2, REPLY_NS, "the controller to take it", |s| s & i8042::INPUT_FULL == 0)?;
    flush_output();
    send_command(READ_CONFIG)?;
    let firmware = receive(READ_CONFIG, REPLY_NS, "the configuration byte")?;
    // Both IRQs off, port 1's clock off (as DISABLE_PORT1 left it, and
    // port 2's as DISABLE_PORT2 did), translation to set 1 on; the system
    // flag as firmware left it.
    let config = (firmware | TRANSLATE | PORT1_CLOCK_OFF) & !(PORT1_IRQ | PORT2_IRQ);
    controller_command_with(WRITE_CONFIG, config)?;
    controller_test(SELF_TEST, SELF_TEST_PASSED, InitError::SelfTest)?;
    // Some controllers reset their configuration in the self-test (port 1's
    // clock on meanwhile: flush what it let in).
    controller_command_with(WRITE_CONFIG, config)?;
    flush_output();
    controller_test(TEST_PORT1, PORT_TEST_PASSED, InitError::PortTest)?;
    send_command(ENABLE_PORT1)?;
    keyboard_command(KBD_DISABLE_SCANNING, &[])?;
    reset_keyboard()?;
    keyboard_command(KBD_DISABLE_SCANNING, &[])?;
    keyboard_command(KBD_SCANCODE_SET, &[2])?;
    keyboard_command(KBD_ENABLE_SCANNING, &[])?;
    Ok(config)
}

/// IRQ 1 (interrupts off, the boot CPU).
fn on_irq() {
    IRQS.fetch_add(1, Ordering::Relaxed);
    drain();
}

/// Move up to [`BYTES_PER_IRQ`] waiting bytes from the controller into the
/// queue ([`take`]: counting the keys pressed, discarding the second port's
/// bytes and those with a line error), then wake the threads waiting for a
/// key if any byte was queued. With interrupts off, on the boot CPU: the
/// queue's only producer.
fn drain() {
    debug_assert!(!arch::irq::enabled() && arch::cpu_index() == 0, "the keyboard queue's producer is the boot CPU");
    let mut queued = false;
    for _ in 0..BYTES_PER_IRQ {
        let status = i8042::status();
        if status & i8042::OUTPUT_FULL == 0 {
            break;
        }
        queued |= take(status, i8042::read_data());
    }
    if queued {
        WAITING.wake_all();
        // The compositor decodes the keyboard's bytes itself (#153).
        crate::desktop::wake();
    }
}

/// The producer's step for one byte read from the controller with its
/// `status`: a line error is counted and discarded, a byte from port 2
/// discarded; any other is fed to the press count and pushed onto the
/// queue (a full queue drops it and counts that: `dropped`), both under
/// [`ARRIVED`]'s lock. True if it was queued. (The producer: boot CPU,
/// interrupts off.)
fn take(status: u8, byte: u8) -> bool {
    if status & i8042::LINE_ERROR != 0 {
        LINE_ERRORS.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if status & i8042::FROM_PORT2 != 0 {
        return false;
    }
    let mut arrived = ARRIVED.lock();
    arrived.presses.feed(byte);
    let queued = QUEUE.push(byte);
    arrived.bytes += u64::from(queued);
    queued
}

pub use pc_keyboard::KeyCode;

/// A key read from the keyboard. (Ctrl and a letter make a control
/// character; Alt is reported only with keys that make none.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// Physical Enter (main or keypad), distinct from Ctrl-J's character.
    Enter,
    /// Physical Backspace, distinct from Ctrl-H's character.
    Backspace,
    /// A key making a character, in the layout.
    Char(char),
    /// Any other key pressed (an arrow, PageUp, F1, a modifier), with the
    /// modifiers after it (the same state its key event in the desktop's
    /// ring carries).
    Raw { code: KeyCode, mods: Mods },
}

/// The next key pressed, if one is waiting (releases are consumed and
/// skipped). Never blocks. Every key event decoded on the way, presses and
/// releases, bare modifiers included, goes to the desktop's key ring
/// (`crate::input::KEYS`, #151) first, the first decoded from bytes queued
/// after the queue dropped one marked `after_drop`.
/// (A byte the queue dropped can leave the decoder out of step, e.g. shift
/// still held, until the key is pressed again; `kbd` counts drops.)
pub fn read_key() -> Option<Key> {
    let mut keyboard = KEYBOARD.lock();
    let Keyboard { decoder, drops, .. } = keyboard.as_mut()?;
    decode(
        decoder,
        || QUEUE.pop(),
        drops,
        |event| {
            update_live_mods_atomic(&LIVE_MODS, &event);
            crate::input::KEYS.push(event);
        },
    )
}

/// Queue `bytes` as if IRQ 1 had (for the tests: nothing else produces
/// in the test kernel while it runs, with interrupts off on the boot CPU,
/// where IRQ 1 goes). False if the queue filled.
#[cfg(feature = "ktest")]
pub fn queue_for_test(bytes: &[u8]) -> bool {
    debug_assert!(arch::cpu_index() == 0, "the keyboard queue's producer is the boot CPU");
    let _off = arch::irq::push_off();
    bytes.iter().all(|&b| QUEUE.push(b))
}

/// Whether bytes are queued, waiting to be decoded (an atomic look, no
/// lock: the compositor's wake-up check, #153).
pub fn bytes_pending() -> bool {
    !QUEUE.is_empty()
}

/// Whether every byte the keyboard queued has been decoded, its key event
/// pushed: the bytes queued ([`ARRIVED`]'s count, read first under its
/// lock) are no more than the bytes the decoder finished. (`desktop
/// status`'s `settled`. The ktests' `queue_for_test` bytes are decoded
/// without being counted as queued, and other ktests decode bytes of
/// their own through the same decoder, so this compares with `<=`.)
pub fn all_decoded() -> bool {
    let queued = ARRIVED.lock().bytes;
    queued <= DECODED.load(Ordering::Relaxed)
}

/// Block the calling thread until bytes are queued or `ready()` holds.
/// Both are checked under the wait queue's lock with interrupts off, so
/// `ready` must not block or allocate, and a byte queued after the caller
/// last emptied the queue with [`read_key`] either makes this return at
/// once or wakes the thread (IRQ 1 wakes it whenever it queues bytes).
/// Only where a thread can block (see `sched::WaitQueue::wait_until`).
/// For readers that keep keys of their own (the virtual terminals'
/// router, `crate::vt`): whoever makes `ready` true calls
/// [`wake_readers`] afterwards.
pub fn wait_for_bytes_or(ready: impl Fn() -> bool) {
    WAITING.wait_until(|| !QUEUE.is_empty() || ready());
}

/// Wake every thread waiting in [`wait_for_bytes_or`].
pub fn wake_readers() {
    WAITING.wake_all();
}

/// Feed `next()`'s bytes to `decoder` until one completes a key press;
/// each key event decoded goes to `push`, the first decoded from bytes
/// queued after the queue dropped one marked `after_drop` (`drops`: may
/// be late, never early); bytes it refuses are counted.
fn decode(
    decoder: &mut Decoder,
    mut next: impl FnMut() -> Option<u8>,
    drops: &mut AfterDrop,
    mut push: impl FnMut(lumen_input::KeyEvent),
) -> Option<Key> {
    loop {
        // The queue's drop count and length before the byte is taken: the
        // bytes queued when a drop is seen all came before the gap.
        let (dropped, queued) = (QUEUE.dropped(), QUEUE.len());
        let Some(byte) = next() else { break };
        drops.pop(dropped, queued);
        let mut physical = None;
        let marked = |mut event: lumen_input::KeyEvent| {
            if matches!(event.action, lumen_input::KeyAction::Press { .. }) {
                physical = Some(event.code);
            }
            event.after_drop = drops.mark();
            push(event);
        };
        let decoded = decoder.add_byte(byte, marked);
        // Counted once the byte's key event is in the ring (`all_decoded`:
        // nothing is mid-decode then).
        DECODED.fetch_add(1, Ordering::Relaxed);
        match decoded {
            Ok(Some(DecodedKey::Unicode(c))) => {
                return Some(match physical {
                    Some(KeyCode::Return | KeyCode::NumpadEnter) => Key::Enter,
                    Some(KeyCode::Backspace) => Key::Backspace,
                    _ => Key::Char(c),
                });
            }
            Ok(Some(DecodedKey::RawKey(code))) => {
                return Some(Key::Raw { code, mods: Mods::from(decoder.modifiers()) });
            }
            Ok(None) => {}
            Err(_) => {
                UNDECODED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    None
}

/// What the shell's `kbd` shows.
pub struct Stats {
    /// The layout's name (`none` before [`init`]).
    pub layout: &'static str,
    /// IRQ 1's route, if it was routed (also when init failed later).
    pub route: Option<Route>,
    /// How [`init`] went (`None` before it).
    pub result: Option<Result<(), InitError>>,
    pub irqs: u64,
    /// Bytes put on the queue.
    pub bytes: u64,
    /// Keys pressed among the bytes that arrived (queued or dropped), as
    /// the producer's step ([`take`]) counts them (`lumen_input::Presses`).
    pub presses: u64,
    /// Keys held now among those: pressed, not yet released.
    pub held: u32,
    /// Bytes dropped because the queue was full.
    pub dropped: u64,
    pub undecoded: u64,
    pub line_errors: u64,
    /// Bytes skipped while setting the keyboard up.
    pub skipped: u64,
}

pub fn stats() -> Stats {
    let status = *STATUS.lock();
    // Under the producer's lock: a press, its byte and its drop together.
    let (presses, held, bytes, dropped) = {
        let arrived = ARRIVED.lock();
        (arrived.presses.count(), arrived.presses.held(), arrived.bytes, QUEUE.dropped())
    };
    Stats {
        layout: KEYBOARD.lock().as_ref().map_or("none", |k| k.layout),
        route: status.and_then(|s| s.route),
        result: status.map(|s| s.result),
        irqs: IRQS.load(Ordering::Relaxed),
        bytes,
        presses,
        held,
        dropped,
        undecoded: UNDECODED.load(Ordering::Relaxed),
        line_errors: LINE_ERRORS.load(Ordering::Relaxed),
        skipped: SKIPPED.load(Ordering::Relaxed),
    }
}

crate::ktest!(
    fn a_key_counts_as_it_arrives_even_when_dropped() {
        // The producer's step counts a press as its byte arrives, before
        // any reader decodes it, and also when the queue has no room for
        // it (dropped), and holds the key until its release arrives; a
        // release is queued but no press; a byte with a line error, or
        // from port 2, is neither (a line error is counted as one). (The
        // queue's producer runs with interrupts off on the boot CPU, as
        // here; nothing reads the queue in the test kernel meanwhile.)
        use crate::{kassert, kassert_eq};
        /// Empties the queue however the test ends.
        struct Drained;
        impl Drop for Drained {
            fn drop(&mut self) {
                while QUEUE.pop().is_some() {}
            }
        }
        let _off = arch::irq::push_off();
        let _drained = Drained;
        while queue_for_test(&[0x9e]) {}
        let before = stats();
        kassert!(!take(0, 0x1e)); // (no room)
        let full = stats();
        kassert_eq!(
            (full.presses, full.held, full.bytes, full.dropped),
            (before.presses + 1, before.held + 1, before.bytes, before.dropped + 1)
        );
        while QUEUE.pop().is_some() {}
        kassert!(take(0, 0x9e) && take(0, 0x30));
        let unread = stats();
        kassert_eq!(
            (unread.presses, unread.held, unread.bytes, unread.dropped),
            (full.presses + 1, before.held + 1, full.bytes + 2, full.dropped)
        );
        kassert!(take(0, 0xb0));
        kassert_eq!(stats().held, before.held);
        kassert!(!take(i8042::LINE_ERROR, 0x1e) && !take(i8042::FROM_PORT2, 0x1e));
        let after = stats();
        kassert_eq!(
            (after.presses, after.held, after.bytes, after.line_errors),
            (unread.presses, before.held, unread.bytes + 1, unread.line_errors + 1)
        );
        Ok(())
    }
);

crate::ktest!(
    fn a_key_event_after_dropped_bytes_says_so() {
        // Through `read_key` itself (the keyboard's own decoder and marks):
        // an A press, B presses until the queue drops one, then (room made)
        // a B release and a C tap. Every event decoded from a byte queued
        // before the drop is unmarked, the first after the gap (the B
        // release) marked, and the C after it in the same call not. (The
        // queue's producer runs with interrupts off on the boot CPU, as
        // here; nothing else reads the queue in the test kernel.)
        use crate::{kassert, kassert_eq};
        use lumen_input::{KeyAction, KeyCode};
        struct Drained;
        impl Drop for Drained {
            fn drop(&mut self) {
                while read_key().is_some() {}
                while QUEUE.pop().is_some() {}
            }
        }
        let _off = arch::irq::push_off();
        let _drained = Drained;
        while read_key().is_some() {}
        kassert!(QUEUE.is_empty());
        let start = crate::input::KEYS.newest();
        kassert!(queue_for_test(&[0x1e, 0x9e]));
        let dropped = QUEUE.dropped();
        while queue_for_test(&[0x30]) {}
        kassert_eq!(QUEUE.dropped(), dropped + 1);
        // Room for the bytes after the gap: two B presses read.
        kassert_eq!(read_key(), Some(Key::Char('a')));
        kassert_eq!(read_key(), Some(Key::Char('b')));
        kassert!(queue_for_test(&[0xb0, 0x2e, 0xae]));
        while read_key().is_some() {}
        let events: alloc::vec::Vec<_> =
            crate::input::KEYS.recent(usize::MAX).into_iter().filter(|(seq, _)| *seq > start).map(|(_, e)| e).collect();
        let marked: alloc::vec::Vec<usize> = (0..events.len()).filter(|&i| events[i].after_drop).collect();
        kassert_eq!(marked.len(), 1);
        let first = marked[0];
        kassert_eq!((events[first].code, events[first].action), (KeyCode::B, KeyAction::Release));
        kassert!(events[..first].iter().all(|e| e.code != KeyCode::C));
        kassert!(events[first + 1..].iter().any(|e| e.code == KeyCode::C && !e.after_drop));
        Ok(())
    }
);

/// Every character set-1 scancodes `bytes` make in layout `name`.
#[cfg(feature = "ktest")]
fn decode_all(name: &str, bytes: &[u8]) -> alloc::string::String {
    let mut decoder = new_decoder(choose_layout(Some(name)).1);
    let mut it = bytes.iter().copied();
    core::iter::from_fn(|| decode(&mut decoder, || it.next(), &mut AfterDrop::new(QUEUE.dropped()), |_| {}))
        .filter_map(|k| match k {
            Key::Enter => Some('\n'),
            Key::Backspace => Some('\x08'),
            Key::Char(c) => Some(c),
            Key::Raw { .. } => None,
        })
        .collect()
}

crate::ktest!(
    fn scancodes_decode_per_layout() {
        // Set 1: the Y key is 0x15, Z 0x2c, A 0x1e, 3 0x04, Enter 0x1c,
        // Backspace 0x0e, left shift 0x2a; a release adds 0x80. An overrun
        // (0xff) makes nothing and is counted.
        use crate::kassert_eq;
        let yz = [0x15, 0x95, 0x2c, 0xac];
        kassert_eq!(decode_all("us", &yz).as_str(), "yz");
        kassert_eq!(decode_all("de", &yz).as_str(), "zy");
        let shift_a_3 = [0x2a, 0x1e, 0x9e, 0x04, 0x84, 0xaa];
        kassert_eq!(decode_all("us", &shift_a_3).as_str(), "A#");
        kassert_eq!(decode_all("uk", &shift_a_3).as_str(), "A£");
        kassert_eq!(decode_all("us", &[0x1c, 0x9c, 0x0e, 0x8e]).as_str(), "\n\u{8}");
        // Left ctrl is 0x1d: with A, then W, Ctrl-A and Ctrl-W (in every
        // layout: on a German keyboard too, where Y and Z trade places).
        let ctrl_a_w = [0x1d, 0x1e, 0x9e, 0x11, 0x91, 0x9d, 0x1e, 0x9e];
        kassert_eq!(decode_all("us", &ctrl_a_w).as_str(), "\u{1}\u{17}a");
        kassert_eq!(decode_all("de", &[0x1d, 0x15, 0x95, 0x9d]).as_str(), "\u{1a}");
        // Pair-check distinct layouts via set-1 0x10 0x11 0x12 (Q/W/E physical keys)
        // and distinguishing keys for no/se/jp so layout names and decoders cannot drift.
        let qwe = [0x10, 0x90, 0x11, 0x91, 0x12, 0x92];
        kassert_eq!(decode_all("us", &qwe).as_str(), "qwe");
        kassert_eq!(decode_all("uk", &qwe).as_str(), "qwe");
        kassert_eq!(decode_all("de", &qwe).as_str(), "qwe");
        kassert_eq!(decode_all("fr", &qwe).as_str(), "aze");
        kassert_eq!(decode_all("dvorak", &qwe).as_str(), "',.");
        kassert_eq!(decode_all("colemak", &qwe).as_str(), "qwf");
        let nordic = [0x1a, 0x9a, 0x27, 0xa7, 0x28, 0xa8];
        kassert_eq!(decode_all("no", &nordic).as_str(), "åøæ");
        kassert_eq!(decode_all("se", &nordic).as_str(), "åöä");
        kassert_eq!(decode_all("jp", &[0x0d, 0x8d, 0x1a, 0x9a]).as_str(), "^@");
        let before = UNDECODED.load(Ordering::Relaxed);
        kassert_eq!(decode_all("us", &[0xff, 0x15, 0x95]).as_str(), "y");
        kassert_eq!(UNDECODED.load(Ordering::Relaxed), before + 1);
        Ok(())
    }
);

crate::ktest!(
    fn other_keys_come_with_the_shift_and_alt_state() {
        // Set 1: PageUp is 0xe0 0x49 (released 0xe0 0xc9), PageDown 0xe0 0x51;
        // left shift 0x2a (released 0xaa), left Alt 0x38 (0xb8), F2 0x3c
        // (0xbc).
        use crate::kassert_eq;
        let mut decoder = new_decoder(choose_layout(Some("us")).1);
        let bytes = [
            0x2a, 0xe0, 0x49, 0xe0, 0xc9, 0xaa, 0xe0, 0x51, 0xe0, 0xd1, 0x1e, 0x9e, 0x38, 0x3c, 0xbc, 0xb8, 0x3c, 0xbc,
        ];
        let mut it = bytes.iter().copied();
        let keys: alloc::vec::Vec<Key> =
            core::iter::from_fn(|| decode(&mut decoder, || it.next(), &mut AfterDrop::new(QUEUE.dropped()), |_| {}))
                .collect();
        // (pc-keyboard starts with Num Lock on.)
        let raw = |code, shift: bool, alt: bool| {
            let mods = Mods::NONE.with_numlock();
            let mods = if shift { mods.with_shift() } else { mods };
            Key::Raw { code, mods: if alt { mods.with_alt() } else { mods } }
        };
        kassert_eq!(
            keys,
            alloc::vec![
                raw(KeyCode::LShift, true, false),
                raw(KeyCode::PageUp, true, false),
                raw(KeyCode::PageDown, false, false),
                Key::Char('a'),
                raw(KeyCode::LAlt, false, true),
                raw(KeyCode::F2, false, true),
                raw(KeyCode::F2, false, false),
            ]
        );
        Ok(())
    }
);

crate::ktest!(
    fn keymap_names_choose_a_layout() {
        // Every listed name is known; none, or an unknown name, is `us`.
        use crate::{kassert, kassert_eq};
        for expected in LAYOUTS {
            let (_, chosen, known) = choose_layout(Some(expected.name()));
            kassert!(known && chosen.name() == expected.name() && chosen.has_altgr() == expected.has_altgr());
        }
        let (_, chosen, known) = choose_layout(None);
        kassert_eq!((chosen.name(), chosen.has_altgr(), known), ("us", false, true));
        let (_, chosen, known) = choose_layout(Some("klingon"));
        kassert_eq!((chosen.name(), chosen.has_altgr(), known), ("us", false, false));
        // Ktests boot on the default `us` layout, which has no AltGr layer.
        kassert_eq!(layout_name(), "us");
        kassert!(!layout_has_altgr());
        Ok(())
    }
);

crate::ktest!(
    fn key_opts_reflects_layout_altgr_flag() {
        // `layout_name`, `layout_has_altgr` and `key_opts` follow `LAYOUT_INDEX`
        // for both `Tty` and `Console` modes (restoring the boot index on drop).
        use lumen_term::encode::KeyMode;

        use crate::kassert_eq;

        struct Restore(usize);
        impl Drop for Restore {
            fn drop(&mut self) {
                LAYOUT_INDEX.store(self.0, Ordering::Relaxed);
            }
        }
        let _restore = Restore(LAYOUT_INDEX.load(Ordering::Relaxed));

        for (name, has_altgr) in [("us", false), ("de", true), ("colemak", false)] {
            let (idx, _, known) = choose_layout(Some(name));
            crate::kassert!(known);
            LAYOUT_INDEX.store(idx, Ordering::Relaxed);
            kassert_eq!(layout_name(), name);
            kassert_eq!(layout_has_altgr(), has_altgr);

            let tty_opts = key_opts(KeyMode::Tty, true);
            kassert_eq!(tty_opts.mode, KeyMode::Tty);
            kassert_eq!(tty_opts.app_cursor, true);
            kassert_eq!(tty_opts.has_altgr, has_altgr);

            let console_opts = key_opts(KeyMode::Console, false);
            kassert_eq!(console_opts.mode, KeyMode::Console);
            kassert_eq!(console_opts.app_cursor, false);
            kassert_eq!(console_opts.has_altgr, has_altgr);
        }
        Ok(())
    }
);

crate::ktest!(
    fn the_keyboard_is_routed_and_unmasked() {
        // On QEMU's q35 the 8042 and its keyboard are there: init succeeded,
        // IRQ 1 is routed (so routing it again is refused) and its input
        // unmasked.
        use crate::kassert;
        kassert!(route().is_some());
        kassert!(matches!(interrupts::route_isa_irq(1, on_irq), Err(interrupts::RouteError::Taken(_))));
        kassert!(interrupts::is_unmasked_isa(1));
        Ok(())
    }
);

crate::ktest!(
    fn a_byte_waiting_at_unmask_is_drained_and_port2_bytes_dropped() {
        // The 8042 puts a byte of our choosing in its output buffer, as if
        // from port 1 (command 0xd2) or port 2 (0xd3). One waiting while
        // IRQ 1's input is masked raised no edge we kept: `enable` drains
        // it, after which the next byte raises IRQ 1 (the line went low
        // again). A byte from port 2 is read and dropped. Whatever happens,
        // the input is unmasked and the buffer and queue emptied after.
        use crate::{kassert, kassert_eq};
        struct Restore(Route);
        impl Drop for Restore {
            fn drop(&mut self) {
                enable(self.0);
                while QUEUE.pop().is_some() {}
            }
        }
        let route = route().ok_or("no keyboard")?;
        let _restore = Restore(route);
        while QUEUE.pop().is_some() {} // (nothing else reads it in the ktests)
        interrupts::set_masked(route, true);
        controller_command_with(WRITE_PORT1_OUTPUT, 0x1e).map_err(|_| "writing the output buffer")?;
        kassert!(wait(REPLY_NS, |s| s & i8042::OUTPUT_FULL != 0));
        kassert_eq!(i8042::status() & i8042::FROM_PORT2, 0);
        enable(route);
        kassert_eq!(QUEUE.pop(), Some(0x1e));
        let before = IRQS.load(Ordering::Relaxed);
        controller_command_with(WRITE_PORT1_OUTPUT, 0x9e).map_err(|_| "writing the output buffer")?;
        let deadline = time::now_ns() + 10 * REPLY_NS;
        while IRQS.load(Ordering::Relaxed) == before && time::now_ns() < deadline {
            core::hint::spin_loop();
        }
        kassert!(IRQS.load(Ordering::Relaxed) > before);
        kassert_eq!(QUEUE.pop(), Some(0x9e));
        {
            let _off = arch::irq::push_off();
            controller_command_with(WRITE_PORT2_OUTPUT, 0x42).map_err(|_| "writing the second port's buffer")?;
            kassert!(wait(REPLY_NS, |s| s & i8042::OUTPUT_FULL != 0));
            kassert!(i8042::status() & i8042::FROM_PORT2 != 0);
            drain();
            kassert_eq!(i8042::status() & i8042::OUTPUT_FULL, 0);
        }
        kassert_eq!(QUEUE.pop(), None);
        Ok(())
    }
);

crate::ktest!(
    fn a_stray_byte_before_the_ack_is_skipped() {
        // A byte waiting before the keyboard's ACK (as a key pressed during
        // init would leave; QEMU never puts one there by itself, so the 8042
        // is told to with 0xd2) is skipped and counted, and the command
        // still succeeds, leaving nothing behind.
        use crate::{kassert, kassert_eq};
        let route = route().ok_or("no keyboard")?;
        while QUEUE.pop().is_some() {} // (nothing else reads it in the ktests)
        interrupts::set_masked(route, true);
        let skipped = SKIPPED.load(Ordering::Relaxed);
        let (planted, full, result) = {
            let _off = arch::irq::push_off();
            let planted = controller_command_with(WRITE_PORT1_OUTPUT, 0x1e);
            let full = wait(REPLY_NS, |s| s & i8042::OUTPUT_FULL != 0);
            (planted.is_ok(), full, keyboard_command(KBD_ENABLE_SCANNING, &[]))
        };
        enable(route);
        kassert!(planted && full);
        kassert_eq!(result, Ok(()));
        kassert_eq!(SKIPPED.load(Ordering::Relaxed), skipped + 1);
        kassert_eq!(QUEUE.pop(), None);
        Ok(())
    }
);
