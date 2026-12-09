//! Wayland `wl_keyboard` keymaps, evdev keycodes, XKB modifiers and typing tables (M12 W3, #697).
//!
//! Maps Lumen's physical `lumen_input::KeyCode`s to Linux evdev keycodes, embeds the
//! compiled XKB keymaps for every layout in `lumen_input::LAYOUTS`, computes XKB
//! modifier masks, and resolves automation `type`/`key` inputs into physical keystrokes.

use lumen_input::{KeyCode, Mods};

use crate::char_tables;

/// XKB standard modifier indices (ARCHITECTURE §11 W3).
pub const MOD_SHIFT: u32 = 1 << 0;
pub const MOD_LOCK: u32 = 1 << 1;
pub const MOD_CTRL: u32 = 1 << 2;
pub const MOD_MOD1: u32 = 1 << 3;
pub const MOD_MOD2: u32 = 1 << 4;
pub const MOD_MOD4: u32 = 1 << 6;
pub const MOD_MOD5: u32 = 1 << 7;

/// Modifiers held around a synthesized keystroke (`ui invoke <surface> type|key`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyMods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub altgr: bool,
}

impl KeyMods {
    pub const NONE: Self = Self { shift: false, ctrl: false, alt: false, altgr: false };

    /// Depressed XKB modifier bitmask for these modifiers.
    pub const fn xkb_depressed(self, has_altgr: bool) -> u32 {
        let mut mask = 0;
        if self.shift {
            mask |= MOD_SHIFT;
        }
        if self.ctrl {
            mask |= MOD_CTRL;
        }
        if self.alt || (self.altgr && !has_altgr) {
            mask |= MOD_MOD1;
        }
        if self.altgr && has_altgr {
            mask |= MOD_MOD5;
        }
        mask
    }

    /// Physical modifier keys to press (and release in reverse) for this set.
    pub const fn keys(self) -> [Option<KeyCode>; 4] {
        [
            if self.ctrl { Some(KeyCode::LControl) } else { None },
            if self.alt { Some(KeyCode::LAlt) } else { None },
            if self.shift { Some(KeyCode::LShift) } else { None },
            if self.altgr { Some(KeyCode::RAltGr) } else { None },
        ]
    }
}

/// One physical key press plus the modifiers required to produce a character or named key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyStroke {
    pub code: KeyCode,
    pub mods: KeyMods,
}

/// Convert Lumen's modifier state (plus tracked logo/Super state) into XKB
/// `(mods_depressed, mods_locked)`.
///
/// Right Alt maps to Mod5 only on layouts with an AltGr layer (`has_altgr`);
/// on layouts without one (`us`, `jp`, `dvorak`, `colemak`), Right Alt maps to Mod1.
pub const fn xkb_modifiers(mods: Mods, logo: bool, has_altgr: bool) -> (u32, u32) {
    let mut depressed = 0;
    if mods.is_shifted() {
        depressed |= MOD_SHIFT;
    }
    if mods.is_ctrl() {
        depressed |= MOD_CTRL;
    }
    if mods.is_lalt() || (mods.is_ralt() && !has_altgr) {
        depressed |= MOD_MOD1;
    }
    if logo {
        depressed |= MOD_MOD4;
    }
    if mods.is_ralt() && has_altgr {
        depressed |= MOD_MOD5;
    }
    let mut locked = 0;
    if mods.capslock() {
        locked |= MOD_LOCK;
    }
    if mods.numlock() {
        locked |= MOD_MOD2;
    }
    (depressed, locked)
}

/// Map a physical `lumen_input::KeyCode` to its Linux evdev keycode (`input-event-codes.h`).
///
/// Returns `None` for non-key / internal pseudo-codes.
pub const fn evdev(code: KeyCode) -> Option<u32> {
    let ev = match code {
        KeyCode::Escape => 1,
        KeyCode::Key1 => 2,
        KeyCode::Key2 => 3,
        KeyCode::Key3 => 4,
        KeyCode::Key4 => 5,
        KeyCode::Key5 => 6,
        KeyCode::Key6 => 7,
        KeyCode::Key7 => 8,
        KeyCode::Key8 => 9,
        KeyCode::Key9 => 10,
        KeyCode::Key0 => 11,
        KeyCode::OemMinus => 12,
        KeyCode::OemPlus => 13,
        KeyCode::Backspace => 14,
        KeyCode::Tab => 15,
        KeyCode::Q => 16,
        KeyCode::W => 17,
        KeyCode::E => 18,
        KeyCode::R => 19,
        KeyCode::T => 20,
        KeyCode::Y => 21,
        KeyCode::U => 22,
        KeyCode::I => 23,
        KeyCode::O => 24,
        KeyCode::P => 25,
        KeyCode::Oem4 => 26,
        KeyCode::Oem6 => 27,
        KeyCode::Return => 28,
        KeyCode::LControl => 29,
        KeyCode::A => 30,
        KeyCode::S => 31,
        KeyCode::D => 32,
        KeyCode::F => 33,
        KeyCode::G => 34,
        KeyCode::H => 35,
        KeyCode::J => 36,
        KeyCode::K => 37,
        KeyCode::L => 38,
        KeyCode::Oem1 => 39,
        KeyCode::Oem3 => 40,
        KeyCode::Oem8 => 41,
        KeyCode::LShift => 42,
        KeyCode::Oem7 => 43,
        KeyCode::Z => 44,
        KeyCode::X => 45,
        KeyCode::C => 46,
        KeyCode::V => 47,
        KeyCode::B => 48,
        KeyCode::N => 49,
        KeyCode::M => 50,
        KeyCode::OemComma => 51,
        KeyCode::OemPeriod => 52,
        KeyCode::Oem2 => 53,
        KeyCode::RShift => 54,
        KeyCode::NumpadMultiply => 55,
        KeyCode::LAlt => 56,
        KeyCode::Spacebar => 57,
        KeyCode::CapsLock => 58,
        KeyCode::F1 => 59,
        KeyCode::F2 => 60,
        KeyCode::F3 => 61,
        KeyCode::F4 => 62,
        KeyCode::F5 => 63,
        KeyCode::F6 => 64,
        KeyCode::F7 => 65,
        KeyCode::F8 => 66,
        KeyCode::F9 => 67,
        KeyCode::F10 => 68,
        KeyCode::NumpadLock => 69,
        KeyCode::ScrollLock => 70,
        KeyCode::Numpad7 => 71,
        KeyCode::Numpad8 => 72,
        KeyCode::Numpad9 => 73,
        KeyCode::NumpadSubtract => 74,
        KeyCode::Numpad4 => 75,
        KeyCode::Numpad5 => 76,
        KeyCode::Numpad6 => 77,
        KeyCode::NumpadAdd => 78,
        KeyCode::Numpad1 => 79,
        KeyCode::Numpad2 => 80,
        KeyCode::Numpad3 => 81,
        KeyCode::Numpad0 => 82,
        KeyCode::NumpadPeriod => 83,
        KeyCode::Oem5 => 86,
        KeyCode::F11 => 87,
        KeyCode::F12 => 88,
        KeyCode::Oem12 => 89,
        KeyCode::Oem10 => 92,
        KeyCode::Oem11 => 93,
        KeyCode::Oem9 => 94,
        KeyCode::NumpadEnter => 96,
        KeyCode::RControl => 97,
        KeyCode::NumpadDivide => 98,
        KeyCode::PrintScreen | KeyCode::SysRq => 99,
        KeyCode::RAltGr => 100,
        KeyCode::Home => 102,
        KeyCode::ArrowUp => 103,
        KeyCode::PageUp => 104,
        KeyCode::ArrowLeft => 105,
        KeyCode::ArrowRight => 106,
        KeyCode::End => 107,
        KeyCode::ArrowDown => 108,
        KeyCode::PageDown => 109,
        KeyCode::Insert => 110,
        KeyCode::Delete => 111,
        KeyCode::Mute => 113,
        KeyCode::VolumeDown => 114,
        KeyCode::VolumeUp => 115,
        KeyCode::PauseBreak => 119,
        KeyCode::Oem13 => 124,
        KeyCode::LWin => 125,
        KeyCode::RWin => 126,
        KeyCode::Apps => 127,
        KeyCode::Calculator => 140,
        KeyCode::NextTrack => 163,
        KeyCode::Play => 164,
        KeyCode::PrevTrack => 165,
        KeyCode::Stop => 166,
        KeyCode::WWWHome => 172,
        KeyCode::PowerOnTestOk | KeyCode::TooManyKeys | KeyCode::RControl2 | KeyCode::RAlt2 | KeyCode::Unknown => {
            return None;
        }
    };
    Some(ev)
}

/// The compiled XKB keymap text for `layout` (one per `lumen_input::LAYOUTS` entry).
/// Does not include the trailing NUL that `wl_keyboard.keymap` appends.
pub fn keymap_text(layout: &str) -> Option<&'static str> {
    match layout {
        "us" => Some(include_str!("../../../kernel/assets/xkb/us.xkb")),
        "uk" => Some(include_str!("../../../kernel/assets/xkb/uk.xkb")),
        "de" => Some(include_str!("../../../kernel/assets/xkb/de.xkb")),
        "fr" => Some(include_str!("../../../kernel/assets/xkb/fr.xkb")),
        "no" => Some(include_str!("../../../kernel/assets/xkb/no.xkb")),
        "se" => Some(include_str!("../../../kernel/assets/xkb/se.xkb")),
        "jp" => Some(include_str!("../../../kernel/assets/xkb/jp.xkb")),
        "dvorak" => Some(include_str!("../../../kernel/assets/xkb/dvorak.xkb")),
        "colemak" => Some(include_str!("../../../kernel/assets/xkb/colemak.xkb")),
        _ => None,
    }
}

/// Look up the keystroke that types `ch` under `layout`, from its committed XKB keymap.
pub fn char_stroke(layout: &str, ch: char) -> Option<KeyStroke> {
    let table = char_tables::for_layout(layout)?;
    let idx = table.binary_search_by_key(&ch, |&(c, _, _, _)| c).ok()?;
    let (_, code, shift, altgr) = table[idx];
    Some(KeyStroke { code, mods: KeyMods { shift, ctrl: false, alt: false, altgr } })
}

type ModApply = fn(&mut KeyMods);

const MOD_PREFIXES: &[(&str, ModApply)] = &[
    ("ctrl+", |m| m.ctrl = true),
    ("c-", |m| m.ctrl = true),
    ("alt+", |m| m.alt = true),
    ("m-", |m| m.alt = true),
    ("shift+", |m| m.shift = true),
    ("s-", |m| m.shift = true),
];

const NAMED_KEYS: &[(&str, KeyCode)] = &[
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

/// Parse a `terminal`-role named key (`Enter`, `Escape`, `Up`, `F5`, `Ctrl+c`, `Alt+x`,
/// `Shift+Tab`, or a single character) into a physical keystroke under `layout`.
pub fn named_key(layout: &str, name: &str) -> Option<KeyStroke> {
    if name.is_empty() {
        return None;
    }
    let mut rest = name;
    let mut mods = KeyMods::NONE;
    'mods: loop {
        for &(prefix, apply) in MOD_PREFIXES {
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
        return Some(KeyStroke { code, mods });
    }
    let mut chars = rest.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    let ch = if mods.shift && ch.is_ascii_lowercase() { ch.to_ascii_uppercase() } else { ch };
    let stroke = char_stroke(layout, ch)?;
    Some(KeyStroke {
        code: stroke.code,
        mods: KeyMods {
            shift: mods.shift || stroke.mods.shift,
            ctrl: mods.ctrl,
            alt: mods.alt,
            altgr: stroke.mods.altgr,
        },
    })
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::{BTreeMap, BTreeSet};
    use std::string::String;
    use std::vec::Vec;

    use super::*;
    use lumen_input::LAYOUTS;

    const LOCK_FILE: &str = include_str!("../../../tools/xkb-keymaps.lock");

    /// Exhaustive list of every `pc_keyboard::KeyCode` variant; the match in
    /// `assert_exhaustive` fails to compile if a variant is added or missed.
    const ALL_KEY_CODES: &[KeyCode] = &[
        KeyCode::Escape,
        KeyCode::F1,
        KeyCode::F2,
        KeyCode::F3,
        KeyCode::F4,
        KeyCode::F5,
        KeyCode::F6,
        KeyCode::F7,
        KeyCode::F8,
        KeyCode::F9,
        KeyCode::F10,
        KeyCode::F11,
        KeyCode::F12,
        KeyCode::PrintScreen,
        KeyCode::SysRq,
        KeyCode::ScrollLock,
        KeyCode::PauseBreak,
        KeyCode::Oem8,
        KeyCode::Key1,
        KeyCode::Key2,
        KeyCode::Key3,
        KeyCode::Key4,
        KeyCode::Key5,
        KeyCode::Key6,
        KeyCode::Key7,
        KeyCode::Key8,
        KeyCode::Key9,
        KeyCode::Key0,
        KeyCode::OemMinus,
        KeyCode::OemPlus,
        KeyCode::Backspace,
        KeyCode::Insert,
        KeyCode::Home,
        KeyCode::PageUp,
        KeyCode::NumpadLock,
        KeyCode::NumpadDivide,
        KeyCode::NumpadMultiply,
        KeyCode::NumpadSubtract,
        KeyCode::Tab,
        KeyCode::Q,
        KeyCode::W,
        KeyCode::E,
        KeyCode::R,
        KeyCode::T,
        KeyCode::Y,
        KeyCode::U,
        KeyCode::I,
        KeyCode::O,
        KeyCode::P,
        KeyCode::Oem4,
        KeyCode::Oem6,
        KeyCode::Oem5,
        KeyCode::Oem7,
        KeyCode::Delete,
        KeyCode::End,
        KeyCode::PageDown,
        KeyCode::Numpad7,
        KeyCode::Numpad8,
        KeyCode::Numpad9,
        KeyCode::NumpadAdd,
        KeyCode::CapsLock,
        KeyCode::A,
        KeyCode::S,
        KeyCode::D,
        KeyCode::F,
        KeyCode::G,
        KeyCode::H,
        KeyCode::J,
        KeyCode::K,
        KeyCode::L,
        KeyCode::Oem1,
        KeyCode::Oem3,
        KeyCode::Return,
        KeyCode::Numpad4,
        KeyCode::Numpad5,
        KeyCode::Numpad6,
        KeyCode::LShift,
        KeyCode::Z,
        KeyCode::X,
        KeyCode::C,
        KeyCode::V,
        KeyCode::B,
        KeyCode::N,
        KeyCode::M,
        KeyCode::OemComma,
        KeyCode::OemPeriod,
        KeyCode::Oem2,
        KeyCode::RShift,
        KeyCode::ArrowUp,
        KeyCode::Numpad1,
        KeyCode::Numpad2,
        KeyCode::Numpad3,
        KeyCode::NumpadEnter,
        KeyCode::LControl,
        KeyCode::LWin,
        KeyCode::LAlt,
        KeyCode::Spacebar,
        KeyCode::RAltGr,
        KeyCode::RWin,
        KeyCode::Apps,
        KeyCode::RControl,
        KeyCode::ArrowLeft,
        KeyCode::ArrowDown,
        KeyCode::ArrowRight,
        KeyCode::Numpad0,
        KeyCode::NumpadPeriod,
        KeyCode::Oem9,
        KeyCode::Oem10,
        KeyCode::Oem11,
        KeyCode::Oem12,
        KeyCode::Oem13,
        KeyCode::PrevTrack,
        KeyCode::NextTrack,
        KeyCode::Mute,
        KeyCode::Calculator,
        KeyCode::Play,
        KeyCode::Stop,
        KeyCode::VolumeDown,
        KeyCode::VolumeUp,
        KeyCode::WWWHome,
        KeyCode::PowerOnTestOk,
        KeyCode::TooManyKeys,
        KeyCode::RControl2,
        KeyCode::RAlt2,
        KeyCode::Unknown,
    ];

    fn parse_xkb_keycodes(text: &str) -> BTreeMap<u32, Vec<String>> {
        let start = text.find("xkb_keycodes").expect("xkb_keycodes section");
        let end = text[start..].find("xkb_types").expect("xkb_types section") + start;
        let mut by_code: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for line in text[start..end].lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix('<')
                && let Some((name, after)) = rest.split_once('>')
                && let Some(val) = after.trim().strip_prefix('=')
                && let Some(num) = val.trim().strip_suffix(';')
                && let Ok(code) = num.trim().parse::<u32>()
            {
                by_code.entry(code).or_default().push(String::from(name));
            }
        }
        by_code
    }

    /// Parse `xkb_symbols` key entries into `name -> (optional type, level keysyms)`.
    fn parse_xkb_symbols(text: &str) -> BTreeMap<String, (Option<String>, Vec<String>)> {
        let start = text.find("xkb_symbols").expect("xkb_symbols section");
        let sec = &text[start..];
        let mut out = BTreeMap::new();
        let mut rest = sec;
        while let Some(pos) = rest.find("key <") {
            let after_key = &rest[pos + 5..];
            let Some((name, after_name)) = after_key.split_once('>') else { break };
            let Some(open) = after_name.find('{') else { break };
            let after_open = &after_name[open + 1..];
            let Some(close) = after_open.find("};") else { break };
            let body = &after_open[..close];
            let key_type = body.find("type=").and_then(|ti| {
                let b = &body[ti + 5..];
                let q1 = b.find('"')?;
                let b2 = &b[q1 + 1..];
                let q2 = b2.find('"')?;
                Some(String::from(&b2[..q2]))
            });
            let syms_slice = if let Some(si) = body.find("symbols[Group1]") { &body[si + 15..] } else { body };
            if let Some(lb) = syms_slice.find('[')
                && let Some(rb) = syms_slice[lb + 1..].find(']')
            {
                let syms = syms_slice[lb + 1..lb + 1 + rb]
                    .split(',')
                    .map(|s| String::from(s.trim()))
                    .filter(|s| !s.is_empty())
                    .collect();
                out.insert(String::from(name), (key_type, syms));
            }
            rest = &after_open[close + 2..];
        }
        out
    }

    fn keysym_to_char(sym: &str) -> Option<char> {
        if sym.len() == 1 {
            let b = sym.as_bytes()[0];
            if b.is_ascii_alphanumeric() {
                return Some(b as char);
            }
        }
        if let Some(hex) = sym.strip_prefix('U')
            && (4..=8).contains(&hex.len())
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
        }
        Some(match sym {
            "space" => ' ',
            "exclam" => '!',
            "quotedbl" => '"',
            "numbersign" => '#',
            "dollar" => '$',
            "percent" => '%',
            "ampersand" => '&',
            "apostrophe" => '\'',
            "parenleft" => '(',
            "parenright" => ')',
            "asterisk" => '*',
            "plus" => '+',
            "comma" => ',',
            "minus" => '-',
            "period" => '.',
            "slash" => '/',
            "colon" => ':',
            "semicolon" => ';',
            "less" => '<',
            "equal" => '=',
            "greater" => '>',
            "question" => '?',
            "at" => '@',
            "bracketleft" => '[',
            "backslash" => '\\',
            "bracketright" => ']',
            "asciicircum" => '^',
            "underscore" => '_',
            "grave" => '`',
            "braceleft" => '{',
            "bar" => '|',
            "braceright" => '}',
            "asciitilde" => '~',
            "nobreakspace" => '\u{00a0}',
            "exclamdown" => '\u{00a1}',
            "cent" => '\u{00a2}',
            "sterling" => '\u{00a3}',
            "currency" => '\u{00a4}',
            "yen" => '\u{00a5}',
            "brokenbar" => '\u{00a6}',
            "section" => '\u{00a7}',
            "copyright" => '\u{00a9}',
            "ordfeminine" => '\u{00aa}',
            "guillemotleft" => '\u{00ab}',
            "notsign" => '\u{00ac}',
            "registered" => '\u{00ae}',
            "macron" => '\u{00af}',
            "degree" => '\u{00b0}',
            "plusminus" => '\u{00b1}',
            "twosuperior" => '\u{00b2}',
            "threesuperior" => '\u{00b3}',
            "acute" => '\u{00b4}',
            "mu" => '\u{00b5}',
            "paragraph" => '\u{00b6}',
            "periodcentered" => '\u{00b7}',
            "onesuperior" => '\u{00b9}',
            "masculine" => '\u{00ba}',
            "guillemotright" => '\u{00bb}',
            "onequarter" => '\u{00bc}',
            "onehalf" => '\u{00bd}',
            "threequarters" => '\u{00be}',
            "questiondown" => '\u{00bf}',
            "Aacute" => '\u{00c1}',
            "Atilde" => '\u{00c3}',
            "Adiaeresis" => '\u{00c4}',
            "Aring" => '\u{00c5}',
            "AE" => '\u{00c6}',
            "Ccedilla" => '\u{00c7}',
            "Eacute" => '\u{00c9}',
            "Iacute" => '\u{00cd}',
            "ETH" => '\u{00d0}',
            "Ntilde" => '\u{00d1}',
            "Oacute" => '\u{00d3}',
            "Otilde" => '\u{00d5}',
            "Odiaeresis" => '\u{00d6}',
            "multiply" => '\u{00d7}',
            "Oslash" => '\u{00d8}',
            "Uacute" => '\u{00da}',
            "Udiaeresis" => '\u{00dc}',
            "THORN" => '\u{00de}',
            "ssharp" => '\u{00df}',
            "agrave" => '\u{00e0}',
            "aacute" => '\u{00e1}',
            "atilde" => '\u{00e3}',
            "adiaeresis" => '\u{00e4}',
            "aring" => '\u{00e5}',
            "ae" => '\u{00e6}',
            "ccedilla" => '\u{00e7}',
            "egrave" => '\u{00e8}',
            "eacute" => '\u{00e9}',
            "iacute" => '\u{00ed}',
            "eth" => '\u{00f0}',
            "ntilde" => '\u{00f1}',
            "oacute" => '\u{00f3}',
            "otilde" => '\u{00f5}',
            "odiaeresis" => '\u{00f6}',
            "division" => '\u{00f7}',
            "oslash" => '\u{00f8}',
            "ugrave" => '\u{00f9}',
            "uacute" => '\u{00fa}',
            "udiaeresis" => '\u{00fc}',
            "thorn" => '\u{00fe}',
            "Dstroke" => '\u{0110}',
            "dstroke" => '\u{0111}',
            "Hstroke" => '\u{0126}',
            "hstroke" => '\u{0127}',
            "idotless" => '\u{0131}',
            "kra" => '\u{0138}',
            "Lstroke" => '\u{0141}',
            "lstroke" => '\u{0142}',
            "ENG" => '\u{014a}',
            "eng" => '\u{014b}',
            "OE" => '\u{0152}',
            "oe" => '\u{0153}',
            "Tslash" => '\u{0166}',
            "tslash" => '\u{0167}',
            "Greek_PI" => '\u{03a0}',
            "Greek_SIGMA" => '\u{03a3}',
            "Greek_OMEGA" => '\u{03a9}',
            "Greek_pi" => '\u{03c0}',
            "Greek_sigma" => '\u{03c3}',
            "Greek_omega" => '\u{03c9}',
            "endash" => '\u{2013}',
            "emdash" => '\u{2014}',
            "leftsinglequotemark" => '\u{2018}',
            "rightsinglequotemark" => '\u{2019}',
            "singlelowquotemark" => '\u{201a}',
            "leftdoublequotemark" => '\u{201c}',
            "rightdoublequotemark" => '\u{201d}',
            "doublelowquotemark" => '\u{201e}',
            "dagger" => '\u{2020}',
            "ellipsis" => '\u{2026}',
            "permille" => '\u{2030}',
            "EuroSign" => '\u{20ac}',
            "trademark" => '\u{2122}',
            "oneeighth" => '\u{215b}',
            "threeeighths" => '\u{215c}',
            "fiveeighths" => '\u{215d}',
            "seveneighths" => '\u{215e}',
            "leftarrow" => '\u{2190}',
            "uparrow" => '\u{2191}',
            "rightarrow" => '\u{2192}',
            "downarrow" => '\u{2193}',
            "radical" => '\u{221a}',
            _ => return None,
        })
    }

    fn lock_version(kind: &str, name: &str) -> &'static str {
        LOCK_FILE
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let k = parts.next()?;
                let n = parts.next()?;
                let v = parts.next()?;
                (k == kind && n == name).then_some(v)
            })
            .next()
            .expect("pinned version in tools/xkb-keymaps.lock")
    }

    #[test]
    fn every_layout_has_a_keymap_with_pinned_header() {
        let xkbcommon = lock_version("apk", "libxkbcommon");
        let xkbconfig = lock_version("apk", "xkeyboard-config");
        assert!(keymap_text("klingon").is_none());
        for layout in LAYOUTS {
            let text = keymap_text(layout.name).unwrap_or_else(|| panic!("missing keymap for {}", layout.name));
            let mut lines = text.lines();
            let line1 = lines.next().expect("header line 1");
            let line2 = lines.next().expect("header line 2");
            assert!(
                line1.starts_with("// Generated by tools/gen-xkb-keymaps.sh: xkbcli compile-keymap --rules evdev"),
                "{}: bad header line 1: {line1}",
                layout.name
            );
            assert!(
                line2.contains(&std::format!("libxkbcommon {xkbcommon}"))
                    && line2.contains(&std::format!("xkeyboard-config {xkbconfig}")),
                "{}: header line 2 missing pinned versions ({xkbcommon}, {xkbconfig}): {line2}",
                layout.name
            );
            assert!(text.contains("xkb_keymap {"), "{}: missing xkb_keymap", layout.name);
        }
    }

    #[test]
    fn every_evdev_code_plus_eight_is_in_every_keymap() {
        assert_eq!(evdev(KeyCode::Escape), Some(1));
        assert_eq!(evdev(KeyCode::A), Some(30));
        assert_eq!(evdev(KeyCode::Return), Some(28));
        assert_eq!(evdev(KeyCode::Spacebar), Some(57));
        assert_eq!(evdev(KeyCode::LShift), Some(42));
        assert_eq!(evdev(KeyCode::RAltGr), Some(100));
        assert_eq!(evdev(KeyCode::LWin), Some(125));
        assert_eq!(evdev(KeyCode::Oem5), Some(86));
        assert_eq!(evdev(KeyCode::Oem7), Some(43));
        assert_eq!(evdev(KeyCode::Unknown), None);
        assert_eq!(evdev(KeyCode::RAlt2), None);
        assert_eq!(evdev(KeyCode::RControl2), None);
        assert_eq!(evdev(KeyCode::TooManyKeys), None);
        assert_eq!(evdev(KeyCode::PowerOnTestOk), None);

        let mapped: Vec<(KeyCode, u32)> = ALL_KEY_CODES.iter().filter_map(|&k| evdev(k).map(|e| (k, e))).collect();
        assert!(mapped.len() >= 100);
        for layout in LAYOUTS {
            let text = keymap_text(layout.name).unwrap();
            let keycodes = parse_xkb_keycodes(text);
            for &(kc, ev) in &mapped {
                let xkb = ev + 8;
                assert!(
                    keycodes.contains_key(&xkb),
                    "layout {}: key {:?} evdev {ev} (+8 = {xkb}) missing from xkb_keycodes",
                    layout.name,
                    kc
                );
            }
        }
    }

    #[test]
    fn every_character_table_entry_matches_its_keymap() {
        for layout in LAYOUTS {
            let text = keymap_text(layout.name).unwrap();
            let keycodes = parse_xkb_keycodes(text);
            let symbols = parse_xkb_symbols(text);
            let table = char_tables::for_layout(layout.name).unwrap();
            assert!(!table.is_empty(), "{}: empty char table", layout.name);

            let mut prev = None;
            let mut in_table = BTreeSet::new();
            for &(ch, code, shift, altgr) in table {
                if let Some(p) = prev {
                    assert!(p < ch, "{}: table not strictly sorted at {p:?} >= {ch:?}", layout.name);
                }
                prev = Some(ch);
                in_table.insert(ch);
                assert!(!altgr || layout.has_altgr, "{}: altgr entry for {ch:?} on non-AltGr layout", layout.name);

                let ev = evdev(code).unwrap_or_else(|| panic!("{}: unmapped code {code:?}", layout.name));
                let xkb = ev + 8;
                let names = keycodes
                    .get(&xkb)
                    .unwrap_or_else(|| panic!("{}: xkb code {xkb} for {code:?} missing", layout.name));
                let level = usize::from(shift) | (usize::from(altgr) << 1);
                let matched = names.iter().any(|name| {
                    let Some((key_type, syms)) = symbols.get(name) else { return false };
                    if key_type.as_deref() == Some("PC_ALT_LEVEL2") {
                        return false;
                    }
                    syms.get(level).and_then(|s| keysym_to_char(s)) == Some(ch)
                });
                assert!(
                    matched,
                    "{}: char {ch:?} -> {code:?} (xkb={xkb}, names={names:?}, level={level}) does not match keymap",
                    layout.name
                );

                // Lookup API must return the exact same entry.
                let got = char_stroke(layout.name, ch).expect("char_stroke lookup");
                assert_eq!(got.code, code);
                assert_eq!((got.mods.shift, got.mods.altgr), (shift, altgr));
            }

            // Completeness: every printable char on standard typing keys in the keymap's reachable levels
            // must be in the table.
            let max_lvl = if layout.has_altgr { 4 } else { 2 };
            let typing_prefixes = ["AE", "AD", "AC", "AB", "TLDE", "BKSL", "LSGT", "SPCE"];
            for (name, (key_type, syms)) in &symbols {
                if !typing_prefixes.iter().any(|p| name.starts_with(p)) {
                    continue;
                }
                if key_type.as_deref() == Some("PC_ALT_LEVEL2") {
                    continue;
                }
                for sym in syms.iter().take(max_lvl) {
                    if let Some(ch) = keysym_to_char(sym) {
                        assert!(
                            in_table.contains(&ch),
                            "{}: keymap char {ch:?} (from <{name}> {sym}) missing from char table",
                            layout.name
                        );
                    }
                }
            }

            assert!(char_stroke(layout.name, '\u{2603}').is_none());
        }
        assert!(char_stroke("klingon", 'a').is_none());
    }

    #[test]
    fn named_keys_and_modifiers_map_terminal_names() {
        assert_eq!(named_key("us", "Enter"), Some(KeyStroke { code: KeyCode::Return, mods: KeyMods::NONE }));
        assert_eq!(named_key("us", "return"), Some(KeyStroke { code: KeyCode::Return, mods: KeyMods::NONE }));
        assert_eq!(named_key("us", "BS"), Some(KeyStroke { code: KeyCode::Backspace, mods: KeyMods::NONE }));
        assert_eq!(named_key("us", "Space"), Some(KeyStroke { code: KeyCode::Spacebar, mods: KeyMods::NONE }));
        assert_eq!(named_key("us", "Esc"), Some(KeyStroke { code: KeyCode::Escape, mods: KeyMods::NONE }));
        assert_eq!(named_key("us", "F12"), Some(KeyStroke { code: KeyCode::F12, mods: KeyMods::NONE }));
        assert_eq!(
            named_key("us", "Shift+Tab"),
            Some(KeyStroke { code: KeyCode::Tab, mods: KeyMods { shift: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "Ctrl+c"),
            Some(KeyStroke { code: KeyCode::C, mods: KeyMods { ctrl: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "m-x"),
            Some(KeyStroke { code: KeyCode::X, mods: KeyMods { alt: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "c-s-up"),
            Some(KeyStroke { code: KeyCode::ArrowUp, mods: KeyMods { ctrl: true, shift: true, ..KeyMods::NONE } })
        );
        // Layout-aware single characters: 'z' on German is physical Y; 'a' on French is physical Q.
        assert_eq!(named_key("de", "z"), Some(KeyStroke { code: KeyCode::Y, mods: KeyMods::NONE }));
        assert_eq!(named_key("fr", "a"), Some(KeyStroke { code: KeyCode::Q, mods: KeyMods::NONE }));
        assert_eq!(named_key("us", ""), None);
        assert_eq!(named_key("us", "Ctrl+"), None);
        assert_eq!(named_key("us", "NotAKey"), None);
    }

    #[test]
    fn xkb_modifiers_match_keymap_indices() {
        assert_eq!(xkb_modifiers(Mods::NONE, false, false), (0, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_shift(), false, false), (MOD_SHIFT, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_ctrl(), false, false), (MOD_CTRL, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_alt(), false, false), (MOD_MOD1, 0));
        assert_eq!(xkb_modifiers(Mods::NONE, true, false), (MOD_MOD4, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_numlock(), false, false), (0, MOD_MOD2));
        // Right Alt: Mod1 on non-AltGr layouts, Mod5 on AltGr layouts.
        assert_eq!(xkb_modifiers(Mods::NONE.with_ralt(), false, false), (MOD_MOD1, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_ralt(), false, true), (MOD_MOD5, 0));
    }
}
