//! Desktop events (#151; ARCHITECTURE section 7): the tablet's frames and
//! the keyboard's key events as the rings hold them, and the decoder that
//! turns scancode set 1 bytes into key events.
//!
//! [`KeyDecoder`] wraps `pc-keyboard`'s set 1 decoder: each byte fed to it
//! may finish a key event, which goes to the key ring ([`KeyEvent`]:
//! presses and releases, bare modifiers included, with the modifier state
//! after it), and a press also comes back as `pc-keyboard`'s
//! `DecodedKey` for the terminals, as before #151. `pc-keyboard`'s
//! pseudo-keys are handled so that one key is one press, as `kbd`'s
//! `presses` ([`crate::Presses`]) counts it, wherever `pc-keyboard`
//! refuses no byte (except for a Pause cut off after its `E1 1D`):
//!
//! - `RAlt2`, the fake shift QEMU sends around Print Screen (`E0 2A`, `E0
//!   AA`), is not pushed;
//! - Pause (`E1 1D 45 E1 9D C5`, nothing when let go) is pushed as one
//!   press of `KeyCode::PauseBreak` and its release right after, so no
//!   reader thinks it held: its pieces (`RControl2`, the `NumpadLock` press
//!   with it held, and both releases) are not pushed;
//! - Ctrl+Pause sends `E0 46` (`E0 C6` released), which `pc-keyboard`
//!   0.9.0 doesn't map: its refusal of the `46` after an `E0` is taken as
//!   Pause instead (a press and a release; its own release, `E0 C6`,
//!   swallowed), so neither counts as undecoded;
//! - a `KeyState::SingleShot` key would be pushed as a press then a
//!   release (unreachable with set 1, which makes none).
//!
//! Typematic repeat shows as repeated presses with no release between. The
//! kernel marks the first key event decoded from bytes queued after its
//! byte queue dropped one ([`KeyEvent::after_drop`], [`AfterDrop`]: may be
//! late, never early).

pub use pc_keyboard::KeyCode;
use pc_keyboard::{DecodedKey, HandleControl, KeyState, KeyboardLayout, Modifiers, PS2Keyboard, ScancodeSet1};

use crate::PointerState;

/// A keyboard layout Lumen supports (`lumen.keymap=`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LayoutInfo {
    pub name: &'static str,
    /// Whether Right Alt acts as AltGr (ISO Level 3 / XKB Mod5) rather than Mod1.
    pub has_altgr: bool,
}

/// The layouts `lumen.keymap=` can name; the first (`us`) is the default.
pub const LAYOUTS: [LayoutInfo; 9] = [
    LayoutInfo { name: "us", has_altgr: false },
    LayoutInfo { name: "uk", has_altgr: true },
    LayoutInfo { name: "de", has_altgr: true },
    LayoutInfo { name: "fr", has_altgr: true },
    LayoutInfo { name: "no", has_altgr: true },
    LayoutInfo { name: "se", has_altgr: true },
    LayoutInfo { name: "jp", has_altgr: false },
    LayoutInfo { name: "dvorak", has_altgr: false },
    LayoutInfo { name: "colemak", has_altgr: false },
];

/// Look up a supported keyboard layout by its `lumen.keymap=` name.
pub fn layout_by_name(name: &str) -> Option<LayoutInfo> {
    LAYOUTS.iter().copied().find(|l| l.name == name)
}

/// Compile-time lookup of a supported layout by name; panics if absent.
pub const fn layout_by_name_const(name: &str) -> LayoutInfo {
    let mut i = 0;
    while i < LAYOUTS.len() {
        if const_str_eq(LAYOUTS[i].name, name) {
            return LAYOUTS[i];
        }
        i += 1;
    }
    panic!("unknown layout name in lumen_input::LAYOUTS")
}

const fn const_str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Parsed automation `key <name>` target (shared by `lumen-term` and `lumen-wayland`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyName {
    /// A named key (`Enter`, `Backspace`, `Space`, `Escape`, `Tab`, arrows, nav, F1–F12).
    Named(KeyCode),
    /// A single Unicode character.
    Char(char),
}

/// Modifiers parsed from a key name prefix (`Ctrl+`/`C-`, `Alt+`/`M-`, `Shift+`/`S-`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyNameMods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

impl KeyNameMods {
    pub const NONE: Self = Self { shift: false, ctrl: false, alt: false };

    /// Convert to [`Mods`] using left modifier keys.
    pub const fn to_mods(self) -> Mods {
        let mut m = Mods::NONE;
        if self.shift {
            m = m.with_shift();
        }
        if self.ctrl {
            m = m.with_ctrl();
        }
        if self.alt {
            m = m.with_alt();
        }
        m
    }
}

type KeyNameModApply = fn(&mut KeyNameMods);

const KEY_NAME_MOD_PREFIXES: &[(&str, KeyNameModApply)] = &[
    ("ctrl+", |m| m.ctrl = true),
    ("c-", |m| m.ctrl = true),
    ("alt+", |m| m.alt = true),
    ("m-", |m| m.alt = true),
    ("shift+", |m| m.shift = true),
    ("s-", |m| m.shift = true),
];

/// Every named key accepted by `ui invoke <node> key <name>` (case-insensitive).
pub const NAMED_KEYS: &[(&str, KeyCode)] = &[
    ("enter", KeyCode::Return),
    ("return", KeyCode::Return),
    ("backspace", KeyCode::Backspace),
    ("bs", KeyCode::Backspace),
    ("space", KeyCode::Spacebar),
    ("spc", KeyCode::Spacebar),
    ("escape", KeyCode::Escape),
    ("esc", KeyCode::Escape),
    ("tab", KeyCode::Tab),
    ("up", KeyCode::ArrowUp),
    ("arrowup", KeyCode::ArrowUp),
    ("down", KeyCode::ArrowDown),
    ("arrowdown", KeyCode::ArrowDown),
    ("left", KeyCode::ArrowLeft),
    ("arrowleft", KeyCode::ArrowLeft),
    ("right", KeyCode::ArrowRight),
    ("arrowright", KeyCode::ArrowRight),
    ("home", KeyCode::Home),
    ("end", KeyCode::End),
    ("insert", KeyCode::Insert),
    ("ins", KeyCode::Insert),
    ("delete", KeyCode::Delete),
    ("del", KeyCode::Delete),
    ("pageup", KeyCode::PageUp),
    ("pgup", KeyCode::PageUp),
    ("pagedown", KeyCode::PageDown),
    ("pgdn", KeyCode::PageDown),
    ("f1", KeyCode::F1),
    ("f2", KeyCode::F2),
    ("f3", KeyCode::F3),
    ("f4", KeyCode::F4),
    ("f5", KeyCode::F5),
    ("f6", KeyCode::F6),
    ("f7", KeyCode::F7),
    ("f8", KeyCode::F8),
    ("f9", KeyCode::F9),
    ("f10", KeyCode::F10),
    ("f11", KeyCode::F11),
    ("f12", KeyCode::F12),
];

/// Parse an automation `key <name>` argument (`Enter`, `Escape`, `Up`, `F5`,
/// `Ctrl+c`, `Alt+x`, `Shift+Tab`, or a single character) into its target and
/// modifier prefixes.
pub fn parse_key_name(name: &str) -> Option<(KeyName, KeyNameMods)> {
    if name.is_empty() {
        return None;
    }
    let mut rest = name;
    let mut mods = KeyNameMods::NONE;
    'mods: loop {
        for &(prefix, apply) in KEY_NAME_MOD_PREFIXES {
            if let Some(after) = strip_prefix_ci(rest, prefix) {
                if after.is_empty() {
                    break 'mods;
                }
                apply(&mut mods);
                rest = after;
                continue 'mods;
            }
        }
        break;
    }
    if let Some(&(_, code)) = NAMED_KEYS.iter().find(|&&(key, _)| rest.eq_ignore_ascii_case(key)) {
        return Some((KeyName::Named(code), mods));
    }
    let mut chars = rest.chars();
    let ch = chars.next()?;
    if chars.next().is_none() {
        return Some((KeyName::Char(ch), mods));
    }
    None
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// A tablet frame, and whether frames may have been lost at the device
/// before it ([`crate::AfterOverrun`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerEvent {
    pub state: PointerState,
    pub after_overrun: bool,
}

/// A key pressed or released, with the modifiers after it: Shift+a is
/// press `LShift` (shifted), press `A` (shifted, text `A`), release `A`
/// (shifted), release `LShift` (not shifted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    /// The physical key.
    pub code: KeyCode,
    pub action: KeyAction,
    /// The modifier state after this event.
    pub mods: Mods,
    /// Whether the AltGr layer produced `action`'s character (decoding the
    /// same key without Alt/AltGr yields a different result).
    pub altgr_composed: bool,
    /// Bytes were dropped before this event (the keyboard's queue was full:
    /// [`AfterDrop`]; the first event decoded from bytes queued after the
    /// gap, possibly a little late): a release may be missing, so a reader
    /// treats it as a gap (the desktop interrupts with `KeyGap`).
    pub after_drop: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAction {
    /// `text`: `pc-keyboard`'s `DecodedKey::Unicode` for this press, if it
    /// made one (control characters included: Enter is '\n', Ctrl+C
    /// U+0003).
    Press {
        text: Option<char>,
    },
    Release,
}

/// The modifier state (`pc_keyboard::Modifiers` isn't `Copy` in 0.9.0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mods(u8);

impl Mods {
    const LSHIFT: u8 = 1 << 0;
    const RSHIFT: u8 = 1 << 1;
    const LCTRL: u8 = 1 << 2;
    const RCTRL: u8 = 1 << 3;
    const LALT: u8 = 1 << 4;
    const RALT: u8 = 1 << 5;
    const CAPSLOCK: u8 = 1 << 6;
    const NUMLOCK: u8 = 1 << 7;

    /// No modifier held, no lock on.
    pub const NONE: Mods = Mods(0);

    const fn has(self, bits: u8) -> bool {
        self.0 & bits != 0
    }

    /// Either Shift held.
    pub const fn is_shifted(self) -> bool {
        self.has(Self::LSHIFT | Self::RSHIFT)
    }

    /// Either Ctrl held.
    pub const fn is_ctrl(self) -> bool {
        self.has(Self::LCTRL | Self::RCTRL)
    }

    /// Left Alt held.
    pub const fn is_lalt(self) -> bool {
        self.has(Self::LALT)
    }

    /// Right Alt (AltGr on ISO layouts) held.
    pub const fn is_ralt(self) -> bool {
        self.has(Self::RALT)
    }

    /// Either Alt held.
    pub const fn is_alt(self) -> bool {
        self.has(Self::LALT | Self::RALT)
    }

    /// Right Alt, or Ctrl with left Alt (as `pc-keyboard` says).
    pub const fn is_altgr(self) -> bool {
        self.has(Self::RALT) || (self.has(Self::LALT) && self.is_ctrl())
    }

    pub const fn capslock(self) -> bool {
        self.has(Self::CAPSLOCK)
    }

    pub const fn numlock(self) -> bool {
        self.has(Self::NUMLOCK)
    }

    /// These modifiers with left Shift held too (for tests and other
    /// crates building a state without `pc-keyboard`).
    pub const fn with_shift(self) -> Mods {
        Mods(self.0 | Self::LSHIFT)
    }

    /// With left Ctrl held too.
    pub const fn with_ctrl(self) -> Mods {
        Mods(self.0 | Self::LCTRL)
    }

    /// With left Alt held too.
    pub const fn with_alt(self) -> Mods {
        Mods(self.0 | Self::LALT)
    }

    /// With right Alt (AltGr) held too.
    pub const fn with_ralt(self) -> Mods {
        Mods(self.0 | Self::RALT)
    }

    /// With Caps Lock on too.
    pub const fn with_capslock(self) -> Mods {
        Mods(self.0 | Self::CAPSLOCK)
    }

    /// With Num Lock on too.
    pub const fn with_numlock(self) -> Mods {
        Mods(self.0 | Self::NUMLOCK)
    }

    /// Its bits: left and right Shift, Ctrl and Alt (bits 0 to 5, left
    /// first), Caps Lock (6), Num Lock (7). The WASM app interface's `mods`
    /// byte (`lumen-app-api`, which pins it).
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Reconstruct from the raw [`Mods::bits`] representation.
    pub const fn from_bits(bits: u8) -> Mods {
        Mods(bits)
    }
}

impl From<&Modifiers> for Mods {
    fn from(m: &Modifiers) -> Mods {
        let bits = [
            (m.lshift, Mods::LSHIFT),
            (m.rshift, Mods::RSHIFT),
            (m.lctrl, Mods::LCTRL),
            (m.rctrl, Mods::RCTRL),
            (m.lalt, Mods::LALT),
            (m.ralt, Mods::RALT),
            (m.capslock, Mods::CAPSLOCK),
            (m.numlock, Mods::NUMLOCK),
        ];
        Mods(bits.iter().filter(|(on, _)| *on).fold(0, |acc, (_, bit)| acc | bit))
    }
}

/// The compositor's merge of both rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputEvent {
    Key(KeyEvent),
    Pointer(PointerEvent),
}

/// Marks the first key event decoded from bytes queued after the
/// keyboard's byte queue dropped one ([`KeyEvent::after_drop`]): may be
/// late, never early.
///
/// A full queue drops the byte coming in, so every byte still queued when
/// the drop count moves came before the gap: the consumer calls
/// [`AfterDrop::pop`] before each byte it takes, with the drop count and
/// the bytes queued then, and the gap is passed once that many bytes have
/// been taken (bytes queued after the drop but counted here only make the
/// mark later). [`AfterDrop::mark`] then marks the next event finished. A
/// late mark is the safe direction: a reader may see a stray release,
/// never a key it thinks held whose release was dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AfterDrop {
    /// The drop count last seen.
    seen: u64,
    /// Bytes still to take before the gap is passed.
    ahead: usize,
    /// A drop seen, its mark not given yet.
    pending: bool,
    /// The byte just taken came after the gap.
    after_gap: bool,
}

impl AfterDrop {
    /// Starting from the queue's drop count now (drops before don't mark).
    pub const fn new(dropped: u64) -> Self {
        Self { seen: dropped, ahead: 0, pending: false, after_gap: false }
    }

    /// Before taking a byte from the queue: its drop count and the bytes it
    /// holds now (the one about to be taken included).
    pub fn pop(&mut self, dropped: u64, queued: usize) {
        if dropped != self.seen {
            self.seen = dropped;
            self.ahead = self.ahead.max(queued);
            self.pending = true;
        }
        self.after_gap = self.pending && self.ahead == 0;
        self.ahead = self.ahead.saturating_sub(1);
    }

    /// Whether the key event just finished (by the last byte taken) is the
    /// first after a gap.
    pub fn mark(&mut self) -> bool {
        let first = self.pending && self.after_gap;
        if first {
            self.pending = false;
        }
        first
    }
}

/// Whether an event says events may have been lost just before it, other
/// than as a gap in its ring's numbers: a tablet frame after an overrun
/// ([`PointerEvent::after_overrun`]), a key event after the keyboard's
/// queue dropped bytes ([`KeyEvent::after_drop`]).
pub trait MarksLoss {
    fn follows_loss(&self) -> bool;
}

impl MarksLoss for PointerEvent {
    fn follows_loss(&self) -> bool {
        self.after_overrun
    }
}

impl MarksLoss for KeyEvent {
    fn follows_loss(&self) -> bool {
        self.after_drop
    }
}

/// The extended-key prefix in set 1.
const E0: u8 = 0xE0;
/// Ctrl+Pause's code after `E0` (`0xC6` released).
const CTRL_PAUSE: u8 = 0x46;

/// Scancode set 1 bytes into key events (see the module doc).
pub struct KeyDecoder<L: KeyboardLayout> {
    keyboard: PS2Keyboard<L, ScancodeSet1>,
    /// Optional second layout instance used to compare an AltGr decode against
    /// the decode made without Alt/AltGr (sets [`KeyEvent::altgr_composed`]).
    probe_layout: Option<L>,
    handle_ctrl: HandleControl,
    /// The last byte was an `E0` that started an extended key (so a refused
    /// `46` or `C6` next is Ctrl+Pause's).
    after_e0: bool,
    /// A Pause press was pushed: its `NumpadLock` release, which comes
    /// after `RControl2`'s, isn't.
    pause_release_due: bool,
}

impl<L: KeyboardLayout> KeyDecoder<L> {
    pub const fn new(layout: L, handle_ctrl: HandleControl) -> Self {
        Self {
            keyboard: PS2Keyboard::new(ScancodeSet1::new(), layout, handle_ctrl),
            probe_layout: None,
            handle_ctrl,
            after_e0: false,
            pause_release_due: false,
        }
    }

    /// Construct a decoder with a second instance of `layout` used to detect
    /// whether the AltGr layer actually produced each character
    /// ([`KeyEvent::altgr_composed`]).
    pub const fn new_with_probe(layout: L, probe_layout: L, handle_ctrl: HandleControl) -> Self {
        Self {
            keyboard: PS2Keyboard::new(ScancodeSet1::new(), layout, handle_ctrl),
            probe_layout: Some(probe_layout),
            handle_ctrl,
            after_e0: false,
            pause_release_due: false,
        }
    }

    /// The modifier state now.
    pub fn modifiers(&self) -> &Modifiers {
        self.keyboard.get_modifiers()
    }

    /// Feed one byte: `push` gets each key event it finishes (none, one, or
    /// two: Pause's press and release), each with `after_drop` clear; a
    /// press also comes back as `pc-keyboard`'s decoding of it (a
    /// character, or a raw key code), as the terminals take keys. An error
    /// is a byte `pc-keyboard` refused.
    pub fn add_byte(
        &mut self,
        byte: u8,
        mut push: impl FnMut(KeyEvent),
    ) -> Result<Option<DecodedKey>, pc_keyboard::Error> {
        let after_e0 = core::mem::replace(&mut self.after_e0, false);
        let raw = match self.keyboard.add_byte(byte) {
            Ok(Some(raw)) => raw,
            Ok(None) => {
                // (`pc-keyboard` returns to its start before it looks up an
                // extended code, so an `E0` that returned nothing started
                // one.)
                self.after_e0 = byte == E0;
                return Ok(None);
            }
            // Ctrl+Pause: `pc-keyboard` 0.9.0 has no code for `E0 46`.
            Err(_) if after_e0 && byte == CTRL_PAUSE => {
                self.pause_release_due = false;
                self.push_pause(&mut push);
                return Ok(Some(DecodedKey::RawKey(KeyCode::PauseBreak)));
            }
            Err(_) if after_e0 && byte == CTRL_PAUSE | 0x80 => return Ok(None),
            Err(e) => return Err(e),
        };
        // Pause: `NumpadLock` pressed with `RControl2` held.
        let pause = raw.code == KeyCode::NumpadLock && raw.state == KeyState::Down && self.modifiers().rctrl2;
        let decoded = self.keyboard.process_keyevent(raw.clone());
        let altgr_composed = if let Some(probe) = &self.probe_layout
            && matches!(raw.state, KeyState::Down | KeyState::SingleShot)
            && Mods::from(self.modifiers()).is_altgr()
            && matches!(decoded, Some(DecodedKey::Unicode(_)))
        {
            let m = self.modifiers();
            let no_altgr = Modifiers {
                lshift: m.lshift,
                rshift: m.rshift,
                lctrl: m.lctrl,
                rctrl: m.rctrl,
                numlock: m.numlock,
                capslock: m.capslock,
                lalt: false,
                ralt: false,
                rctrl2: m.rctrl2,
            };
            decoded != Some(probe.map_keycode(raw.code, &no_altgr, self.handle_ctrl))
        } else {
            false
        };
        let releasing_pause = self.pause_release_due;
        self.pause_release_due = false;
        match (raw.code, raw.state) {
            (KeyCode::RAlt2, _) => {}
            (KeyCode::RControl2, KeyState::Up) => self.pause_release_due = releasing_pause,
            (KeyCode::RControl2, _) => {}
            (KeyCode::NumpadLock, KeyState::Up) if releasing_pause => {}
            (_, KeyState::Down) if pause => {
                self.pause_release_due = true;
                self.push_pause(&mut push);
            }
            (code, KeyState::Down) => {
                push(self.event(code, KeyAction::Press { text: text_of(decoded) }, altgr_composed));
            }
            (code, KeyState::Up) => push(self.event(code, KeyAction::Release, false)),
            // (Unreachable with set 1, which makes no single-shot key.)
            (code, KeyState::SingleShot) => {
                push(self.event(code, KeyAction::Press { text: text_of(decoded) }, altgr_composed));
                push(self.event(code, KeyAction::Release, false));
            }
        }
        Ok(match raw.state {
            KeyState::Up => None,
            _ => decoded,
        })
    }

    fn event(&self, code: KeyCode, action: KeyAction, altgr_composed: bool) -> KeyEvent {
        KeyEvent { code, action, mods: Mods::from(self.modifiers()), altgr_composed, after_drop: false }
    }

    /// Pause: a press and, at once, its release (the keyboard sends none).
    fn push_pause(&self, push: &mut impl FnMut(KeyEvent)) {
        push(self.event(KeyCode::PauseBreak, KeyAction::Press { text: None }, false));
        push(self.event(KeyCode::PauseBreak, KeyAction::Release, false));
    }
}

fn text_of(decoded: Option<DecodedKey>) -> Option<char> {
    match decoded {
        Some(DecodedKey::Unicode(c)) => Some(c),
        _ => None,
    }
}

/// Logo bits after one routed event (bit 0 = LWin, bit 1 = RWin).
pub fn logo_after(mut bits: u8, event: &crate::KeyEvent) -> u8 {
    if event.after_drop {
        bits = 0;
    }
    let mask = match event.code {
        KeyCode::LWin => 1,
        KeyCode::RWin => 2,
        _ => 0,
    };
    if matches!(event.action, crate::KeyAction::Press { .. }) { bits | mask } else { bits & !mask }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use pc_keyboard::layouts::{De105Key, Us104Key};

    use super::*;
    use crate::Presses;

    fn us() -> KeyDecoder<Us104Key> {
        KeyDecoder::new(Us104Key, HandleControl::MapLettersToUnicode)
    }

    /// The key events `bytes` make, and how many bytes were refused.
    fn events(bytes: &[u8]) -> (Vec<KeyEvent>, usize) {
        let mut d = us();
        let (mut out, mut refused) = (Vec::new(), 0);
        for &b in bytes {
            if d.add_byte(b, |e| out.push(e)).is_err() {
                refused += 1;
            }
        }
        (out, refused)
    }

    fn press(code: KeyCode, text: Option<char>, mods: Mods) -> KeyEvent {
        KeyEvent { code, action: KeyAction::Press { text }, mods, altgr_composed: false, after_drop: false }
    }

    fn release(code: KeyCode, mods: Mods) -> KeyEvent {
        KeyEvent { code, action: KeyAction::Release, mods, altgr_composed: false, after_drop: false }
    }

    fn mods(m: Modifiers) -> Mods {
        Mods::from(&m)
    }

    /// Nothing held: pc-keyboard starts with Num Lock on.
    const BASE: Mods = Mods(Mods::NUMLOCK);
    const SHIFT: Mods = Mods(Mods::NUMLOCK | Mods::LSHIFT);

    #[test]
    fn shift_a_is_two_presses_and_two_releases_with_the_state_after_each() {
        // Set 1: left Shift 0x2A (0xAA released), A 0x1E (0x9E).
        let (got, refused) = events(&[0x2A, 0x1E, 0x9E, 0xAA]);
        assert_eq!(refused, 0);
        assert_eq!(
            got,
            [
                press(KeyCode::LShift, None, SHIFT),
                press(KeyCode::A, Some('A'), SHIFT),
                release(KeyCode::A, SHIFT),
                release(KeyCode::LShift, BASE),
            ]
        );
    }

    #[test]
    fn a_press_comes_back_for_the_terminals_and_a_release_doesnt() {
        let mut d = us();
        assert_eq!(d.add_byte(0x1E, |_| {}), Ok(Some(DecodedKey::Unicode('a'))));
        assert_eq!(d.add_byte(0x9E, |_| {}), Ok(None));
        // Ctrl with a letter makes a control character, in the text too.
        let (got, _) = events(&[0x1D, 0x2E, 0xAE, 0x9D]);
        assert_eq!(got[1].action, KeyAction::Press { text: Some('\u{3}') });
        assert!(got[1].mods.is_ctrl());
        // An extended key: an arrow (E0 4B) is a raw code, no text.
        assert_eq!(d.add_byte(0xE0, |_| {}), Ok(None));
        assert_eq!(d.add_byte(0x4B, |_| {}), Ok(Some(DecodedKey::RawKey(KeyCode::ArrowLeft))));
        let (got, _) = events(&[0xE0, 0x4B, 0xE0, 0xCB]);
        assert_eq!(got, [press(KeyCode::ArrowLeft, None, BASE), release(KeyCode::ArrowLeft, BASE)]);
    }

    #[test]
    fn pause_is_one_press_and_its_release() {
        let (got, refused) = events(&[0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5]);
        assert_eq!(refused, 0);
        let pause = [press(KeyCode::PauseBreak, None, BASE), release(KeyCode::PauseBreak, BASE)];
        assert_eq!(got, pause);
        // The terminals get it as a raw key, as before.
        let mut d = us();
        let returned: Vec<_> = [0xE1, 0x1D, 0x45].iter().map(|&b| d.add_byte(b, |_| {})).collect();
        assert_eq!(returned[2], Ok(Some(DecodedKey::RawKey(KeyCode::PauseBreak))));
        // Num Lock is untouched, and a later Num Lock press and release
        // are both pushed.
        let (got, _) = events(&[0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5, 0x45, 0xC5]);
        // (pc-keyboard starts with Num Lock on: a real press turns it off.)
        assert_eq!(
            got,
            [
                press(KeyCode::PauseBreak, None, BASE),
                release(KeyCode::PauseBreak, BASE),
                press(KeyCode::NumpadLock, None, Mods::NONE),
                release(KeyCode::NumpadLock, Mods::NONE),
            ]
        );
    }

    #[test]
    fn ctrl_pause_is_one_press_and_its_release() {
        // Ctrl held, then Pause: E0 46 (E0 C6 released), which pc-keyboard
        // refuses on its own.
        let (got, refused) = events(&[0x1D, 0xE0, 0x46, 0xE0, 0xC6, 0x9D]);
        assert_eq!(refused, 0);
        let ctrl = BASE.with_ctrl();
        assert_eq!(
            got,
            [
                press(KeyCode::LControl, None, ctrl),
                press(KeyCode::PauseBreak, None, ctrl),
                release(KeyCode::PauseBreak, ctrl),
                release(KeyCode::LControl, BASE),
            ]
        );
        // The terminals get a raw PauseBreak for the 46, nothing for C6.
        let mut d = us();
        assert_eq!(d.add_byte(0xE0, |_| {}), Ok(None));
        assert_eq!(d.add_byte(0x46, |_| {}), Ok(Some(DecodedKey::RawKey(KeyCode::PauseBreak))));
        assert_eq!(d.add_byte(0xE0, |_| {}), Ok(None));
        assert_eq!(d.add_byte(0xC6, |_| {}), Ok(None));
        // A 46 without the E0 is Num Lock's neighbour, the Scroll Lock key.
        assert_eq!(events(&[0x46]).0, [press(KeyCode::ScrollLock, None, BASE)]);
    }

    /// What bare `pc-keyboard` makes of `bytes`: each event's code and
    /// whether it is a press, and how many bytes it refused.
    fn bare(bytes: &[u8]) -> (Vec<(KeyCode, bool)>, usize) {
        let mut kb = PS2Keyboard::new(ScancodeSet1::new(), Us104Key, HandleControl::MapLettersToUnicode);
        let (mut out, mut refused) = (Vec::new(), 0);
        for &b in bytes {
            match kb.add_byte(b) {
                Ok(Some(e)) => out.push((e.code, e.state == KeyState::Down)),
                Ok(None) => {}
                Err(_) => refused += 1,
            }
        }
        (out, refused)
    }

    #[test]
    fn an_e0_after_a_stray_e1_loses_no_key() {
        // pc-keyboard refuses an E0 met in the middle of an E1 sequence and
        // is back at its start: the bytes after it decode exactly as bare
        // pc-keyboard decodes them, every press with its release (holding
        // the E0 back once swallowed the next byte here).
        // Likewise a 46 or C6 after an E1 (not Ctrl+Pause: only after E0).
        let cases: [&[u8]; 6] = [
            &[0xE1, 0xE0, 0x1E, 0x9E],
            &[0xE1, 0xE0, 0x4B, 0xE0, 0xCB],
            &[0xE1, 0xE0, 0xE0, 0x1D],
            &[0xE1, 0x46],
            &[0xE1, 0xC6],
            &[0xE0, 0x4B, 0xE1, 0x46],
        ];
        for bytes in cases {
            let (got, refused) = events(bytes);
            let ours: Vec<(KeyCode, bool)> =
                got.iter().map(|e| (e.code, matches!(e.action, KeyAction::Press { .. }))).collect();
            assert_eq!((ours, refused), bare(bytes), "{bytes:02x?}");
        }
        let a = [press(KeyCode::A, Some('a'), BASE), release(KeyCode::A, BASE)];
        assert_eq!(events(&[0xE1, 0xE0, 0x1E, 0x9E]), (a.to_vec(), 1));
    }

    /// A model of the keyboard's queue (`capacity` bytes, dropping the one
    /// coming in when full) and its consumer with an [`AfterDrop`]: `ops`
    /// push (`true`, a byte numbered in order) or take (`false`, one byte,
    /// each taken byte one event). The events marked, by the number of
    /// the byte that made them, and the bytes dropped.
    fn model(capacity: usize, ops: &[bool]) -> (Vec<u64>, Vec<u64>) {
        let mut queue = std::collections::VecDeque::new();
        let (mut next, mut dropped, mut marks) = (0u64, Vec::new(), Vec::new());
        let mut drops = AfterDrop::new(0);
        for &push in ops {
            if push {
                if queue.len() == capacity {
                    dropped.push(next);
                } else {
                    queue.push_back(next);
                }
                next += 1;
            } else if let Some(&byte) = queue.front() {
                drops.pop(dropped.len() as u64, queue.len());
                queue.pop_front();
                if drops.mark() {
                    marks.push(byte);
                }
            }
        }
        (marks, dropped)
    }

    #[test]
    fn after_drop_marks_an_event_from_after_the_gap_never_before() {
        // Fill a 4-byte queue (0..3), drop 4, push 5 once there's room:
        // 0 to 3 came before the gap, 5 is the first after it.
        let (t, f) = (true, false);
        let (marks, dropped) = model(4, &[t, t, t, t, t, f, t, f, f, f, f, f]);
        assert_eq!((marks, dropped), (vec![5], vec![4]));
        // Two drops before the first is reached (2, then 4): one mark,
        // after both (3, pushed between them, counts as before the gap: a
        // little late, never early).
        let (marks, dropped) = model(2, &[t, t, t, f, t, t, f, f, t, f, f]);
        assert_eq!(dropped, vec![2, 4]);
        assert_eq!(marks, vec![5]);
        // No drop, no mark.
        assert_eq!(model(4, &[t, f, t, f]).0, Vec::<u64>::new());
        // Randomly, on queues of 1 to 6 bytes: a mark is never early (the
        // marked byte was pushed after a drop no earlier mark answered),
        // and never missing (more bytes taken after the last drop than
        // the queue holds means that drop got a mark after it).
        let mut seed = 0x2545_f491u32;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for round in 0..3000 {
            let capacity = 1 + round % 6;
            let ops: Vec<bool> = (0..60).map(|_| random() % 3 != 0).collect();
            let (marks, dropped) = model(capacity, &ops);
            let mut answered = None;
            for &m in &marks {
                assert!(
                    dropped.iter().any(|&d| d < m && answered.is_none_or(|a| d > a)),
                    "mark {m} with no new drop before it: {ops:?}"
                );
                answered = Some(m);
            }
            if let Some(&last) = dropped.last() {
                // Bytes taken after the last drop (pushed after it).
                let taken_after = taken_after_last_drop(capacity, &ops);
                if taken_after > capacity {
                    assert!(marks.last().is_some_and(|&m| m > last), "drop {last} never marked: {ops:?}");
                }
            }
        }
    }

    /// How many bytes the model's consumer took after the last drop.
    fn taken_after_last_drop(capacity: usize, ops: &[bool]) -> usize {
        let (mut len, mut taken) = (0usize, 0usize);
        for &push in ops {
            if push {
                if len == capacity {
                    taken = 0;
                } else {
                    len += 1;
                }
            } else if len > 0 {
                len -= 1;
                taken += 1;
            }
        }
        taken
    }

    #[test]
    fn mods_builders_set_their_own_state() {
        let n = Mods::NONE;
        assert!(n.with_shift().is_shifted() && !n.with_shift().is_ctrl());
        assert!(n.with_ctrl().is_ctrl() && !n.with_ctrl().is_alt());
        assert!(n.with_alt().is_alt() && n.with_alt().is_lalt() && !n.with_alt().is_ralt() && !n.with_alt().is_altgr());
        assert!(
            n.with_ralt().is_alt() && !n.with_ralt().is_lalt() && n.with_ralt().is_ralt() && n.with_ralt().is_altgr()
        );
        assert!(n.with_capslock().capslock() && !n.with_capslock().numlock());
        assert!(n.with_numlock().numlock() && !n.with_numlock().is_shifted());
        assert_eq!(Mods::from_bits(n.with_shift().with_capslock().bits()), n.with_shift().with_capslock());
        // The same bits as pc-keyboard's left keys.
        let m = Modifiers { lshift: true, lctrl: true, numlock: true, ..Default::default() };
        assert_eq!(Mods::from(&m), n.with_shift().with_ctrl().with_numlock());
    }

    #[test]
    fn ralt2_is_dropped() {
        // QEMU's Print Screen: E0 2A E0 37, released E0 B7 E0 AA.
        let (got, refused) = events(&[0xE0, 0x2A, 0xE0, 0x37, 0xE0, 0xB7, 0xE0, 0xAA]);
        assert_eq!(refused, 0);
        assert_eq!(got, [press(KeyCode::PrintScreen, None, BASE), release(KeyCode::PrintScreen, BASE)]);
        // The other fake shift doesn't decode at all, as before.
        assert_eq!(events(&[0xE0, 0x36]), (Vec::new(), 1));
    }

    #[test]
    fn typematic_repeat_is_presses_with_no_release_between() {
        let (got, _) = events(&[0x1E, 0x1E, 0x1E, 0x9E]);
        let a = press(KeyCode::A, Some('a'), BASE);
        assert_eq!(got, [a, a, a, release(KeyCode::A, BASE)]);
    }

    #[test]
    fn mods_convert_every_field() {
        let m = |f: fn(&mut Modifiers)| {
            let mut x = Modifiers::default();
            f(&mut x);
            mods(x)
        };
        assert_eq!(mods(Modifiers::default()), Mods::NONE);
        assert!(m(|x| x.lshift = true).is_shifted() && m(|x| x.rshift = true).is_shifted());
        assert!(m(|x| x.lctrl = true).is_ctrl() && m(|x| x.rctrl = true).is_ctrl());
        assert!(m(|x| x.lalt = true).is_alt() && m(|x| x.ralt = true).is_alt());
        assert!(m(|x| x.ralt = true).is_altgr());
        assert!(!m(|x| x.lalt = true).is_altgr());
        assert!(
            m(|x| {
                x.lalt = true;
                x.lctrl = true
            })
            .is_altgr()
        );
        assert!(m(|x| x.capslock = true).capslock() && m(|x| x.numlock = true).numlock());
        // Each field is its own bit, and the hidden rctrl2 none.
        let fields: [fn(&mut Modifiers); 8] = [
            |x| x.lshift = true,
            |x| x.rshift = true,
            |x| x.lctrl = true,
            |x| x.rctrl = true,
            |x| x.lalt = true,
            |x| x.ralt = true,
            |x| x.capslock = true,
            |x| x.numlock = true,
        ];
        let bits: Vec<u8> = fields.iter().map(|f| m(*f).0).collect();
        assert_eq!(bits, [1, 2, 4, 8, 16, 32, 64, 128]);
        assert_eq!(m(|x| x.rctrl2 = true), Mods::NONE);
        // None of the predicates holds for nothing held.
        let n = Mods::NONE;
        assert!(!(n.is_shifted() || n.is_ctrl() || n.is_alt() || n.is_altgr() || n.capslock() || n.numlock()));
    }

    #[test]
    fn the_layout_decides_the_text_not_the_code() {
        // The key at Y's place (0x15) is Z on a German layout.
        let mut de = KeyDecoder::new(De105Key, HandleControl::MapLettersToUnicode);
        let mut got = Vec::new();
        de.add_byte(0x15, |e| got.push(e)).unwrap();
        assert_eq!(got, [press(KeyCode::Y, Some('z'), BASE)]);
    }

    #[test]
    fn altgr_composed_tracks_whether_altgr_layer_produced_the_char() {
        // Set 1: LCtrl=0x1d, LAlt=0x38, RAlt=0xe0 0x38, Q=0x10, 5=0x06,
        // 7=0x08, 8=0x09, C=0x2e, Space=0x39 (release = make | 0x80).
        let feed = |bytes: &[u8]| -> Vec<KeyEvent> {
            let mut de = KeyDecoder::new_with_probe(De105Key, De105Key, HandleControl::MapLettersToUnicode);
            let mut got = Vec::new();
            for &b in bytes {
                de.add_byte(b, |e| got.push(e)).unwrap();
            }
            got
        };
        // Ctrl+LAlt+7 / 8 on `de` compose '{' / '[' via AltGr -> altgr_composed = true.
        let k7 = feed(&[0x1d, 0x38, 0x08, 0x88, 0xb8, 0x9d]);
        assert_eq!(k7[2].action, KeyAction::Press { text: Some('{') });
        assert!(k7[2].altgr_composed);
        let k8 = feed(&[0x1d, 0x38, 0x09, 0x89, 0xb8, 0x9d]);
        assert_eq!(k8[2].action, KeyAction::Press { text: Some('[') });
        assert!(k8[2].altgr_composed);
        // Ctrl+LAlt+Space on `de` falls through to ' ' -> altgr_composed = false.
        let spc = feed(&[0x1d, 0x38, 0x39, 0xb9, 0xb8, 0x9d]);
        assert_eq!(spc[2].action, KeyAction::Press { text: Some(' ') });
        assert!(!spc[2].altgr_composed);
        // Ctrl+LAlt+5 on `de` falls through to '5' -> altgr_composed = false.
        let k5 = feed(&[0x1d, 0x38, 0x06, 0x86, 0xb8, 0x9d]);
        assert_eq!(k5[2].action, KeyAction::Press { text: Some('5') });
        assert!(!k5[2].altgr_composed);
        // Ctrl+LAlt+C on `de` produces Ctrl-C (\x03) -> altgr_composed = false.
        let c = feed(&[0x1d, 0x38, 0x2e, 0xae, 0xb8, 0x9d]);
        assert_eq!(c[2].action, KeyAction::Press { text: Some('\u{3}') });
        assert!(!c[2].altgr_composed);
        // RAlt+Q on `de` composes '@' via AltGr -> altgr_composed = true.
        let ralt_q = feed(&[0xe0, 0x38, 0x10, 0x90, 0xe0, 0xb8]);
        assert_eq!(ralt_q[1].action, KeyAction::Press { text: Some('@') });
        assert!(ralt_q[1].altgr_composed);
    }

    /// Presses counted by `kbd`'s [`Presses`] and pushed by the decoder for
    /// `bytes`, and whether the decoder refused any byte.
    fn both(bytes: &[u8]) -> (u64, u64, bool) {
        let mut p = Presses::new();
        let mut d = us();
        let (mut pushed, mut refused) = (0, false);
        for &b in bytes {
            p.feed(b);
            let r = d.add_byte(b, |e| pushed += u64::from(matches!(e.action, KeyAction::Press { .. })));
            refused |= r.is_err();
        }
        (p.count(), pushed, refused)
    }

    #[test]
    fn presses_and_the_decoder_agree_unless_the_decoder_refuses_a_byte() {
        // One corpus, both counters: every 1-byte make with its break,
        // every E0 make with its break, Print Screen, Pause, Ctrl+Pause,
        // typematic repeat. Where the decoder refuses nothing, the counts
        // agree, but for the exceptions listed below.
        let mut corpus: Vec<Vec<u8>> = Vec::new();
        for code in 0x01..0x80u8 {
            corpus.push(vec![code, code | 0x80]);
            corpus.push(vec![E0, code, E0, code | 0x80]);
        }
        corpus.push(vec![0xE0, 0x2A, 0xE0, 0x37, 0xE0, 0xB7, 0xE0, 0xAA]); // Print Screen
        corpus.push(vec![0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5]); // Pause
        corpus.push(vec![0x1D, 0xE0, 0x46, 0xE0, 0xC6, 0x9D]); // Ctrl+Pause
        corpus.push(vec![0x1E, 0x1E, 0x1E, 0x9E]); // typematic repeat
        corpus.push(vec![0x2A, 0x1E, 0x9E, 0xAA]); // Shift+a
        // The known exceptions, where both decode without error but count
        // differently: Pause cut off after its first byte past E1 (Presses
        // counts at 0x1D, the decoder at 0x45, where pc-keyboard tells
        // Pause).
        let exceptions: [&[u8]; 1] = [&[0xE1, 0x1D]];
        let (mut agreed, mut refused) = (0, 0);
        for bytes in &corpus {
            let (presses, pushed, refused_any) = both(bytes);
            if refused_any {
                refused += 1;
                continue;
            }
            assert_eq!(presses, pushed, "{bytes:02x?}");
            agreed += 1;
        }
        for bytes in exceptions {
            let (presses, pushed, refused_any) = both(bytes);
            assert!(!refused_any && presses != pushed, "{bytes:02x?}: {presses} vs {pushed}");
        }
        // Most of the corpus decodes (the unmapped codes are refused).
        assert!(agreed > 100 && refused > 0, "{agreed} agreed, {refused} refused");
    }

    #[test]
    fn layouts_are_unique_and_lookup_matches_altgr() {
        let expected = [
            ("us", false),
            ("uk", true),
            ("de", true),
            ("fr", true),
            ("no", true),
            ("se", true),
            ("jp", false),
            ("dvorak", false),
            ("colemak", false),
        ];
        assert_eq!(LAYOUTS.len(), expected.len());
        assert_eq!(LAYOUTS[0], LayoutInfo { name: "us", has_altgr: false });
        for (i, &(name, has_altgr)) in expected.iter().enumerate() {
            let want = LayoutInfo { name, has_altgr };
            assert_eq!(LAYOUTS[i], want);
            assert_eq!(layout_by_name(name), Some(want));
            assert_eq!(layout_by_name_const(name), want);
            assert!(!LAYOUTS[..i].iter().any(|prev| prev.name == name));
        }
        assert_eq!(layout_by_name("klingon"), None);
    }
}

#[cfg(test)]
mod named_key_contract {
    use super::*;
    #[test]
    fn all_39_aliases_have_independent_expected_codes() {
        // Mutant: ("pgdn", PageDown) -> ("pgdn", PageUp), or delete any alias.
        use KeyCode::*;
        let expected = [
            ("Enter", Return),
            ("return", Return),
            ("backspace", Backspace),
            ("bs", Backspace),
            ("space", Spacebar),
            ("spc", Spacebar),
            ("escape", Escape),
            ("esc", Escape),
            ("tab", Tab),
            ("up", ArrowUp),
            ("arrowup", ArrowUp),
            ("down", ArrowDown),
            ("arrowdown", ArrowDown),
            ("left", ArrowLeft),
            ("arrowleft", ArrowLeft),
            ("right", ArrowRight),
            ("arrowright", ArrowRight),
            ("home", Home),
            ("end", End),
            ("insert", Insert),
            ("ins", Insert),
            ("delete", Delete),
            ("del", Delete),
            ("pageup", PageUp),
            ("pgup", PageUp),
            ("pagedown", PageDown),
            ("PgDn", PageDown),
            ("f1", F1),
            ("f2", F2),
            ("f3", F3),
            ("f4", F4),
            ("f5", F5),
            ("f6", F6),
            ("f7", F7),
            ("f8", F8),
            ("f9", F9),
            ("F10", F10),
            ("f11", F11),
            ("f12", F12),
        ];
        assert_eq!(NAMED_KEYS.len(), 39);
        for (alias, code) in expected {
            assert_eq!(parse_key_name(alias), Some((KeyName::Named(code), KeyNameMods::NONE)), "{alias}");
        }
    }
}
