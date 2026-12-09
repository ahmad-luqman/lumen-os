//! Wayland `wl_keyboard` keymaps, evdev keycodes, XKB modifiers and typing tables (M12 W3, #697).
//!
//! Maps Lumen's physical `lumen_input::KeyCode`s to Linux evdev keycodes, embeds the
//! compiled XKB keymaps for every layout in `lumen_input::LAYOUTS`, computes XKB
//! modifier masks, and resolves automation `type`/`key` inputs into physical keystrokes.

use lumen_input::{KeyCode, Mods};

use crate::char_tables;

/// XKB standard modifier bitmasks (`1 << index`, ARCHITECTURE §11 W3).
/// Shift (index 0).
pub const MOD_SHIFT: u32 = 1 << 0;
/// Caps Lock (index 1).
pub const MOD_LOCK: u32 = 1 << 1;
/// Control (index 2).
pub const MOD_CTRL: u32 = 1 << 2;
/// Mod1 / Alt (index 3).
pub const MOD_MOD1: u32 = 1 << 3;
/// Mod2 / Num Lock (index 4).
pub const MOD_MOD2: u32 = 1 << 4;
/// Mod4 / Super / Logo (index 6).
pub const MOD_MOD4: u32 = 1 << 6;
/// Mod5 / ISO Level 3 Shift / AltGr (index 7).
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
    ///
    /// `altgr` is only produced by layouts with an AltGr layer (verified by host tests),
    /// so it always maps to Mod5 (`MOD_MOD5`).
    pub const fn xkb_depressed(self) -> u32 {
        let mut mask = 0;
        if self.shift {
            mask |= MOD_SHIFT;
        }
        if self.ctrl {
            mask |= MOD_CTRL;
        }
        if self.alt {
            mask |= MOD_MOD1;
        }
        if self.altgr {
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

/// Look up the keystroke that types `ch` under `layout`, from `char_tables`
/// (generated from and checked against the committed XKB keymaps).
/// Dead keys (`^` and `` ` `` on `de`; `^`, `` ` `` and `~` on `no` and `se`) return `None`.
pub fn char_stroke(layout: &str, ch: char) -> Option<KeyStroke> {
    let table = char_tables::for_layout(layout)?;
    let idx = table.binary_search_by_key(&ch, |&(c, _, _, _)| c).ok()?;
    let (_, code, shift, altgr) = table[idx];
    Some(KeyStroke { code, mods: KeyMods { shift, ctrl: false, alt: false, altgr } })
}

/// Parse a `terminal`-role named key (`Enter`, `Escape`, `Up`, `F5`, `Ctrl+c`, `Alt+x`,
/// `Shift+Tab`, or a single character) into a physical keystroke under `layout`.
///
/// Shares the prefix and key-name table with `lumen_term::encode::parse_key_name`
/// via `lumen_input::parse_key_name`. Uppercase ASCII letters under `Ctrl` or `Alt`
/// without `Shift+` (e.g. `Ctrl+C`) lowercase to match the terminal role.
pub fn named_key(layout: &str, name: &str) -> Option<KeyStroke> {
    let (target, km) = lumen_input::parse_key_name(name)?;
    let mods = KeyMods { shift: km.shift, ctrl: km.ctrl, alt: km.alt, altgr: false };
    match target {
        lumen_input::KeyName::Named(code) => Some(KeyStroke { code, mods }),
        lumen_input::KeyName::Char(ch) => {
            let ch = if (mods.ctrl || mods.alt) && !mods.shift && ch.is_ascii_uppercase() {
                ch.to_ascii_lowercase()
            } else {
                ch
            };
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

    /// Exhaustive compile-time mapping from every `pc_keyboard::KeyCode` variant
    /// to its expected XKB key name in `xkb_keycodes` (`None` for non-key pseudo-codes).
    /// No wildcard arm: adding a `KeyCode` variant fails to compile here and in `assert_exhaustive`.
    const fn expected_xkb_name(code: KeyCode) -> Option<&'static str> {
        match code {
            KeyCode::Escape => Some("ESC"),
            KeyCode::Key1 => Some("AE01"),
            KeyCode::Key2 => Some("AE02"),
            KeyCode::Key3 => Some("AE03"),
            KeyCode::Key4 => Some("AE04"),
            KeyCode::Key5 => Some("AE05"),
            KeyCode::Key6 => Some("AE06"),
            KeyCode::Key7 => Some("AE07"),
            KeyCode::Key8 => Some("AE08"),
            KeyCode::Key9 => Some("AE09"),
            KeyCode::Key0 => Some("AE10"),
            KeyCode::OemMinus => Some("AE11"),
            KeyCode::OemPlus => Some("AE12"),
            KeyCode::Backspace => Some("BKSP"),
            KeyCode::Tab => Some("TAB"),
            KeyCode::Q => Some("AD01"),
            KeyCode::W => Some("AD02"),
            KeyCode::E => Some("AD03"),
            KeyCode::R => Some("AD04"),
            KeyCode::T => Some("AD05"),
            KeyCode::Y => Some("AD06"),
            KeyCode::U => Some("AD07"),
            KeyCode::I => Some("AD08"),
            KeyCode::O => Some("AD09"),
            KeyCode::P => Some("AD10"),
            KeyCode::Oem4 => Some("AD11"),
            KeyCode::Oem6 => Some("AD12"),
            KeyCode::Return => Some("RTRN"),
            KeyCode::LControl => Some("LCTL"),
            KeyCode::A => Some("AC01"),
            KeyCode::S => Some("AC02"),
            KeyCode::D => Some("AC03"),
            KeyCode::F => Some("AC04"),
            KeyCode::G => Some("AC05"),
            KeyCode::H => Some("AC06"),
            KeyCode::J => Some("AC07"),
            KeyCode::K => Some("AC08"),
            KeyCode::L => Some("AC09"),
            KeyCode::Oem1 => Some("AC10"),
            KeyCode::Oem3 => Some("AC11"),
            KeyCode::Oem8 => Some("TLDE"),
            KeyCode::LShift => Some("LFSH"),
            KeyCode::Oem7 => Some("BKSL"),
            KeyCode::Z => Some("AB01"),
            KeyCode::X => Some("AB02"),
            KeyCode::C => Some("AB03"),
            KeyCode::V => Some("AB04"),
            KeyCode::B => Some("AB05"),
            KeyCode::N => Some("AB06"),
            KeyCode::M => Some("AB07"),
            KeyCode::OemComma => Some("AB08"),
            KeyCode::OemPeriod => Some("AB09"),
            KeyCode::Oem2 => Some("AB10"),
            KeyCode::RShift => Some("RTSH"),
            KeyCode::NumpadMultiply => Some("KPMU"),
            KeyCode::LAlt => Some("LALT"),
            KeyCode::Spacebar => Some("SPCE"),
            KeyCode::CapsLock => Some("CAPS"),
            KeyCode::F1 => Some("FK01"),
            KeyCode::F2 => Some("FK02"),
            KeyCode::F3 => Some("FK03"),
            KeyCode::F4 => Some("FK04"),
            KeyCode::F5 => Some("FK05"),
            KeyCode::F6 => Some("FK06"),
            KeyCode::F7 => Some("FK07"),
            KeyCode::F8 => Some("FK08"),
            KeyCode::F9 => Some("FK09"),
            KeyCode::F10 => Some("FK10"),
            KeyCode::NumpadLock => Some("NMLK"),
            KeyCode::ScrollLock => Some("SCLK"),
            KeyCode::Numpad7 => Some("KP7"),
            KeyCode::Numpad8 => Some("KP8"),
            KeyCode::Numpad9 => Some("KP9"),
            KeyCode::NumpadSubtract => Some("KPSU"),
            KeyCode::Numpad4 => Some("KP4"),
            KeyCode::Numpad5 => Some("KP5"),
            KeyCode::Numpad6 => Some("KP6"),
            KeyCode::NumpadAdd => Some("KPAD"),
            KeyCode::Numpad1 => Some("KP1"),
            KeyCode::Numpad2 => Some("KP2"),
            KeyCode::Numpad3 => Some("KP3"),
            KeyCode::Numpad0 => Some("KP0"),
            KeyCode::NumpadPeriod => Some("KPDL"),
            KeyCode::Oem5 => Some("LSGT"),
            KeyCode::F11 => Some("FK11"),
            KeyCode::F12 => Some("FK12"),
            KeyCode::Oem12 => Some("AB11"),
            KeyCode::Oem10 => Some("HENK"),
            KeyCode::Oem11 => Some("HKTG"),
            KeyCode::Oem9 => Some("MUHE"),
            KeyCode::NumpadEnter => Some("KPEN"),
            KeyCode::RControl => Some("RCTL"),
            KeyCode::NumpadDivide => Some("KPDV"),
            KeyCode::PrintScreen | KeyCode::SysRq => Some("PRSC"),
            KeyCode::RAltGr => Some("RALT"),
            KeyCode::Home => Some("HOME"),
            KeyCode::ArrowUp => Some("UP"),
            KeyCode::PageUp => Some("PGUP"),
            KeyCode::ArrowLeft => Some("LEFT"),
            KeyCode::ArrowRight => Some("RGHT"),
            KeyCode::End => Some("END"),
            KeyCode::ArrowDown => Some("DOWN"),
            KeyCode::PageDown => Some("PGDN"),
            KeyCode::Insert => Some("INS"),
            KeyCode::Delete => Some("DELE"),
            KeyCode::Mute => Some("MUTE"),
            KeyCode::VolumeDown => Some("VOL-"),
            KeyCode::VolumeUp => Some("VOL+"),
            KeyCode::PauseBreak => Some("PAUS"),
            KeyCode::Oem13 => Some("AE13"),
            KeyCode::LWin => Some("LWIN"),
            KeyCode::RWin => Some("RWIN"),
            KeyCode::Apps => Some("COMP"),
            KeyCode::Calculator => Some("I148"),
            KeyCode::NextTrack => Some("I171"),
            KeyCode::Play => Some("I172"),
            KeyCode::PrevTrack => Some("I173"),
            KeyCode::Stop => Some("I174"),
            KeyCode::WWWHome => Some("I180"),
            KeyCode::PowerOnTestOk | KeyCode::TooManyKeys | KeyCode::RControl2 | KeyCode::RAlt2 | KeyCode::Unknown => {
                None
            }
        }
    }

    /// Compile-time exhaustive match over `KeyCode` (no `_` arm) paired with
    /// `ALL_KEY_CODES` index verification so `ALL_KEY_CODES` cannot go stale.
    const fn assert_exhaustive(code: KeyCode) -> usize {
        match code {
            KeyCode::Escape => 0,
            KeyCode::F1 => 1,
            KeyCode::F2 => 2,
            KeyCode::F3 => 3,
            KeyCode::F4 => 4,
            KeyCode::F5 => 5,
            KeyCode::F6 => 6,
            KeyCode::F7 => 7,
            KeyCode::F8 => 8,
            KeyCode::F9 => 9,
            KeyCode::F10 => 10,
            KeyCode::F11 => 11,
            KeyCode::F12 => 12,
            KeyCode::PrintScreen => 13,
            KeyCode::SysRq => 14,
            KeyCode::ScrollLock => 15,
            KeyCode::PauseBreak => 16,
            KeyCode::Oem8 => 17,
            KeyCode::Key1 => 18,
            KeyCode::Key2 => 19,
            KeyCode::Key3 => 20,
            KeyCode::Key4 => 21,
            KeyCode::Key5 => 22,
            KeyCode::Key6 => 23,
            KeyCode::Key7 => 24,
            KeyCode::Key8 => 25,
            KeyCode::Key9 => 26,
            KeyCode::Key0 => 27,
            KeyCode::OemMinus => 28,
            KeyCode::OemPlus => 29,
            KeyCode::Backspace => 30,
            KeyCode::Insert => 31,
            KeyCode::Home => 32,
            KeyCode::PageUp => 33,
            KeyCode::NumpadLock => 34,
            KeyCode::NumpadDivide => 35,
            KeyCode::NumpadMultiply => 36,
            KeyCode::NumpadSubtract => 37,
            KeyCode::Tab => 38,
            KeyCode::Q => 39,
            KeyCode::W => 40,
            KeyCode::E => 41,
            KeyCode::R => 42,
            KeyCode::T => 43,
            KeyCode::Y => 44,
            KeyCode::U => 45,
            KeyCode::I => 46,
            KeyCode::O => 47,
            KeyCode::P => 48,
            KeyCode::Oem4 => 49,
            KeyCode::Oem6 => 50,
            KeyCode::Oem5 => 51,
            KeyCode::Oem7 => 52,
            KeyCode::Delete => 53,
            KeyCode::End => 54,
            KeyCode::PageDown => 55,
            KeyCode::Numpad7 => 56,
            KeyCode::Numpad8 => 57,
            KeyCode::Numpad9 => 58,
            KeyCode::NumpadAdd => 59,
            KeyCode::CapsLock => 60,
            KeyCode::A => 61,
            KeyCode::S => 62,
            KeyCode::D => 63,
            KeyCode::F => 64,
            KeyCode::G => 65,
            KeyCode::H => 66,
            KeyCode::J => 67,
            KeyCode::K => 68,
            KeyCode::L => 69,
            KeyCode::Oem1 => 70,
            KeyCode::Oem3 => 71,
            KeyCode::Return => 72,
            KeyCode::Numpad4 => 73,
            KeyCode::Numpad5 => 74,
            KeyCode::Numpad6 => 75,
            KeyCode::LShift => 76,
            KeyCode::Z => 77,
            KeyCode::X => 78,
            KeyCode::C => 79,
            KeyCode::V => 80,
            KeyCode::B => 81,
            KeyCode::N => 82,
            KeyCode::M => 83,
            KeyCode::OemComma => 84,
            KeyCode::OemPeriod => 85,
            KeyCode::Oem2 => 86,
            KeyCode::RShift => 87,
            KeyCode::ArrowUp => 88,
            KeyCode::Numpad1 => 89,
            KeyCode::Numpad2 => 90,
            KeyCode::Numpad3 => 91,
            KeyCode::NumpadEnter => 92,
            KeyCode::LControl => 93,
            KeyCode::LWin => 94,
            KeyCode::LAlt => 95,
            KeyCode::Spacebar => 96,
            KeyCode::RAltGr => 97,
            KeyCode::RWin => 98,
            KeyCode::Apps => 99,
            KeyCode::RControl => 100,
            KeyCode::ArrowLeft => 101,
            KeyCode::ArrowDown => 102,
            KeyCode::ArrowRight => 103,
            KeyCode::Numpad0 => 104,
            KeyCode::NumpadPeriod => 105,
            KeyCode::Oem9 => 106,
            KeyCode::Oem10 => 107,
            KeyCode::Oem11 => 108,
            KeyCode::Oem12 => 109,
            KeyCode::Oem13 => 110,
            KeyCode::PrevTrack => 111,
            KeyCode::NextTrack => 112,
            KeyCode::Mute => 113,
            KeyCode::Calculator => 114,
            KeyCode::Play => 115,
            KeyCode::Stop => 116,
            KeyCode::VolumeDown => 117,
            KeyCode::VolumeUp => 118,
            KeyCode::WWWHome => 119,
            KeyCode::PowerOnTestOk => 120,
            KeyCode::TooManyKeys => 121,
            KeyCode::RControl2 => 122,
            KeyCode::RAlt2 => 123,
            KeyCode::Unknown => 124,
        }
    }

    const _: () = {
        let mut i = 0;
        while i < ALL_KEY_CODES.len() {
            assert!(assert_exhaustive(ALL_KEY_CODES[i]) == i, "ALL_KEY_CODES out of sync with assert_exhaustive");
            i += 1;
        }
        assert!(ALL_KEY_CODES.len() == 125, "ALL_KEY_CODES length mismatch");
    };

    /// Exhaustive list of every `pc_keyboard::KeyCode` variant; verified at compile
    /// time against `assert_exhaustive`.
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

    /// Parse `modifier_map <Mod> { <K1>, <K2>, ... };` lines in `xkb_symbols`.
    fn parse_modifier_map(text: &str) -> BTreeMap<String, Vec<String>> {
        let start = text.find("xkb_symbols").expect("xkb_symbols section");
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in text[start..].lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("modifier_map ")
                && let Some((mod_name, after)) = rest.split_once('{')
                && let Some((keys_str, _)) = after.split_once('}')
            {
                let entry = out.entry(String::from(mod_name.trim())).or_default();
                for item in keys_str.split(',') {
                    let k = item.trim().trim_start_matches('<').trim_end_matches('>');
                    if !k.is_empty() {
                        entry.push(String::from(k));
                    }
                }
            }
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
    fn every_evdev_code_plus_eight_matches_its_xkb_key_name_and_is_injective() {
        // Verify injectivity of evdev() apart from PrintScreen/SysRq (both 99).
        let mut seen: BTreeMap<u32, KeyCode> = BTreeMap::new();
        let mut mapped: Vec<(KeyCode, u32, &'static str)> = Vec::new();
        for &kc in ALL_KEY_CODES {
            let ev = evdev(kc);
            let name = expected_xkb_name(kc);
            assert_eq!(ev.is_some(), name.is_some(), "evdev/expected_xkb_name mismatch for {kc:?}");
            if let (Some(ev), Some(name)) = (ev, name) {
                if let Some(&prev) = seen.get(&ev) {
                    assert!(
                        matches!(
                            (prev, kc),
                            (KeyCode::PrintScreen, KeyCode::SysRq) | (KeyCode::SysRq, KeyCode::PrintScreen)
                        ),
                        "duplicate evdev {ev} for {prev:?} and {kc:?}"
                    );
                } else {
                    seen.insert(ev, kc);
                }
                mapped.push((kc, ev, name));
            }
        }
        assert!(mapped.len() >= 100);
        for layout in LAYOUTS {
            let text = keymap_text(layout.name).unwrap();
            let keycodes = parse_xkb_keycodes(text);
            for &(kc, ev, want_name) in &mapped {
                let xkb = ev + 8;
                let names = keycodes.get(&xkb).unwrap_or_else(|| {
                    panic!("layout {}: key {kc:?} evdev {ev} (+8 = {xkb}) missing from xkb_keycodes", layout.name)
                });
                assert!(
                    names.iter().any(|n| n == want_name),
                    "layout {}: key {kc:?} evdev {ev} (+8 = {xkb}) expected <{want_name}>, got {names:?}",
                    layout.name
                );
            }
        }
    }

    #[test]
    fn every_keymap_modifier_keys_match_has_altgr_and_mods() {
        for layout in LAYOUTS {
            let text = keymap_text(layout.name).unwrap();
            let symbols = parse_xkb_symbols(text);
            let modmap = parse_modifier_map(text);

            // <RALT>: ISO_Level3_Shift iff has_altgr, else Alt_R in Mod1.
            let ralt_syms = &symbols.get("RALT").unwrap_or_else(|| panic!("{}: missing <RALT>", layout.name)).1;
            let mod1 = modmap.get("Mod1").unwrap_or_else(|| panic!("{}: missing Mod1", layout.name));
            if layout.has_altgr {
                assert_eq!(
                    ralt_syms.first().map(String::as_str),
                    Some("ISO_Level3_Shift"),
                    "{}: AltGr layout must map <RALT> to ISO_Level3_Shift",
                    layout.name
                );
                assert!(
                    !mod1.iter().any(|k| k == "RALT"),
                    "{}: AltGr layout must not map <RALT> into Mod1",
                    layout.name
                );
            } else {
                assert_eq!(
                    ralt_syms.first().map(String::as_str),
                    Some("Alt_R"),
                    "{}: non-AltGr layout must map <RALT> to Alt_R",
                    layout.name
                );
                assert!(
                    mod1.iter().any(|k| k == "RALT"),
                    "{}: non-AltGr layout must map <RALT> into Mod1",
                    layout.name
                );
            }

            // <CAPS>: Caps_Lock in Lock (note: jp's <CAPS> is [Eisu_toggle, Caps_Lock],
            // while Lumen reports Lock on a plain press).
            let caps_syms = &symbols.get("CAPS").unwrap_or_else(|| panic!("{}: missing <CAPS>", layout.name)).1;
            let lock = modmap.get("Lock").unwrap_or_else(|| panic!("{}: missing Lock", layout.name));
            assert!(lock.iter().any(|k| k == "CAPS"), "{}: <CAPS> not in modifier_map Lock", layout.name);
            if layout.name == "jp" {
                assert_eq!(caps_syms, &["Eisu_toggle", "Caps_Lock"]);
            } else {
                assert_eq!(
                    caps_syms.first().map(String::as_str),
                    Some("Caps_Lock"),
                    "{}: <CAPS> must map to Caps_Lock",
                    layout.name
                );
            }

            // <NMLK> in Mod2, <LWIN>/<RWIN> in Mod4.
            let mod2 = modmap.get("Mod2").unwrap_or_else(|| panic!("{}: missing Mod2", layout.name));
            assert!(mod2.iter().any(|k| k == "NMLK"), "{}: <NMLK> not in Mod2", layout.name);
            let mod4 = modmap.get("Mod4").unwrap_or_else(|| panic!("{}: missing Mod4", layout.name));
            assert!(
                mod4.iter().any(|k| k == "LWIN") && mod4.iter().any(|k| k == "RWIN"),
                "{}: <LWIN>/<RWIN> not in Mod4: {mod4:?}",
                layout.name
            );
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
            // must be in the table, and any unknown non-dead/NoSymbol/ISO_* keysym fails.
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
                    } else {
                        assert!(
                            sym.starts_with("dead_") || sym == "NoSymbol" || sym.starts_with("ISO_"),
                            "{}: unknown keysym '{sym}' on <{name}> (add to keysym_to_char or allowlist)",
                            layout.name
                        );
                    }
                }
            }

            assert!(char_stroke(layout.name, '\u{2603}').is_none());
        }
        // Dead keys are not typable by `ui invoke <surface> type`.
        assert!(char_stroke("se", '~').is_none());
        assert!(char_stroke("de", '^').is_none());
        assert!(char_stroke("no", '`').is_none());
        assert!(char_stroke("klingon", 'a').is_none());
    }

    #[test]
    fn non_iso_layouts_prefer_their_own_typing_keys() {
        // Mutant: CHARS_US's less-than key becomes Oem5. Generator equality also kills iso=false.
        for layout in ["us", "dvorak", "colemak", "jp"] {
            assert_ne!(char_stroke(layout, '<').unwrap().code, KeyCode::Oem5);
        }
        assert_eq!(
            char_stroke("us", '<').unwrap(),
            KeyStroke { code: KeyCode::OemComma, mods: KeyMods { shift: true, ..KeyMods::NONE } }
        );
    }

    #[test]
    fn named_keys_and_modifiers_map_terminal_names() {
        // Mutants: omit the character's Shift; map AltGr to LAlt in keys().
        assert_eq!(
            named_key("us", "!"),
            Some(KeyStroke { code: KeyCode::Key1, mods: KeyMods { shift: true, ..KeyMods::NONE } })
        );
        let at = named_key("de", "Ctrl+@").unwrap();
        assert_eq!(at, KeyStroke { code: KeyCode::Q, mods: KeyMods { ctrl: true, altgr: true, ..KeyMods::NONE } });
        assert_eq!(at.mods.keys().into_iter().flatten().collect::<Vec<_>>(), [KeyCode::LControl, KeyCode::RAltGr]);
        // Every row in the shared NAMED_KEYS table resolves to its exact KeyCode.
        for &(name, code) in lumen_input::NAMED_KEYS {
            assert_eq!(named_key("us", name), Some(KeyStroke { code, mods: KeyMods::NONE }), "named key {name}");
        }
        // Modifier prefixes (both long and Emacs-style).
        assert_eq!(
            named_key("us", "Shift+Tab"),
            Some(KeyStroke { code: KeyCode::Tab, mods: KeyMods { shift: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "s-a"),
            Some(KeyStroke { code: KeyCode::A, mods: KeyMods { shift: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "Shift+a"),
            Some(KeyStroke { code: KeyCode::A, mods: KeyMods { shift: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "Ctrl+c"),
            Some(KeyStroke { code: KeyCode::C, mods: KeyMods { ctrl: true, ..KeyMods::NONE } })
        );
        // Ctrl/Alt with uppercase ASCII letter without Shift+ matches terminal role (no Shift).
        assert_eq!(
            named_key("us", "Ctrl+C"),
            Some(KeyStroke { code: KeyCode::C, mods: KeyMods { ctrl: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "Alt+X"),
            Some(KeyStroke { code: KeyCode::X, mods: KeyMods { alt: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "Ctrl+Shift+C"),
            Some(KeyStroke { code: KeyCode::C, mods: KeyMods { ctrl: true, shift: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "alt+x"),
            Some(KeyStroke { code: KeyCode::X, mods: KeyMods { alt: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "m-x"),
            Some(KeyStroke { code: KeyCode::X, mods: KeyMods { alt: true, ..KeyMods::NONE } })
        );
        assert_eq!(
            named_key("us", "c-s-up"),
            Some(KeyStroke { code: KeyCode::ArrowUp, mods: KeyMods { ctrl: true, shift: true, ..KeyMods::NONE } })
        );
        // Layout-aware single characters, including AltGr ('@' on de = RAltGr + Q).
        assert_eq!(named_key("de", "z"), Some(KeyStroke { code: KeyCode::Y, mods: KeyMods::NONE }));
        assert_eq!(
            named_key("de", "@"),
            Some(KeyStroke { code: KeyCode::Q, mods: KeyMods { altgr: true, ..KeyMods::NONE } })
        );
        assert_eq!(named_key("fr", "a"), Some(KeyStroke { code: KeyCode::Q, mods: KeyMods::NONE }));
        assert_eq!(named_key("us", ""), None);
        assert_eq!(named_key("us", "Ctrl+"), None);
        assert_eq!(named_key("us", "NotAKey"), None);
    }

    #[test]
    fn xkb_modifiers_and_depressed_match_numeric_masks() {
        // Numeric bitmasks pinned against XKB standard modifier indices.
        assert_eq!((MOD_SHIFT, MOD_LOCK, MOD_CTRL, MOD_MOD1, MOD_MOD2, MOD_MOD4, MOD_MOD5), (1, 2, 4, 8, 16, 64, 128));
        assert_eq!(xkb_modifiers(Mods::NONE, false, false), (0, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_shift(), false, false), (1, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_capslock(), false, false), (0, 2));
        assert_eq!(xkb_modifiers(Mods::NONE.with_ctrl(), false, false), (4, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_alt(), false, false), (8, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_numlock(), false, false), (0, 16));
        assert_eq!(xkb_modifiers(Mods::NONE.with_capslock().with_numlock(), false, false), (0, 18));
        assert_eq!(xkb_modifiers(Mods::NONE, true, false), (64, 0));
        // Shift (1) + Ctrl (4) + LAlt (8) + Logo (64) = 77.
        assert_eq!(xkb_modifiers(Mods::NONE.with_shift().with_ctrl().with_alt(), true, false), (77, 0));
        // Right Alt: Mod1 (8) on non-AltGr layouts, Mod5 (128) on AltGr layouts.
        assert_eq!(xkb_modifiers(Mods::NONE.with_ralt(), false, false), (8, 0));
        assert_eq!(xkb_modifiers(Mods::NONE.with_ralt(), false, true), (128, 0));

        // KeyMods::xkb_depressed numeric masks.
        assert_eq!(KeyMods::NONE.xkb_depressed(), 0);
        assert_eq!(KeyMods { shift: true, ..KeyMods::NONE }.xkb_depressed(), 1);
        assert_eq!(KeyMods { ctrl: true, ..KeyMods::NONE }.xkb_depressed(), 4);
        assert_eq!(KeyMods { alt: true, ..KeyMods::NONE }.xkb_depressed(), 8);
        assert_eq!(KeyMods { altgr: true, ..KeyMods::NONE }.xkb_depressed(), 128);
        assert_eq!(KeyMods { shift: true, ctrl: true, alt: true, altgr: true }.xkb_depressed(), 141);
    }

    /// Generate `crates/lumen-wayland/src/char_tables.rs` from the committed XKB keymaps.
    fn render_char_tables() -> String {
        use core::fmt::Write as _;
        let typing_prefixes = ["AE", "AD", "AC", "AB", "TLDE", "BKSL", "LSGT", "SPCE"];
        let mut out = String::new();
        out.push_str(
            "//! Per-layout character-to-key tables generated from `kernel/assets/xkb/*.xkb`.\n\
             //!\n\
             //! Regenerate with:\n\
             //!   `cargo test -p lumen-wayland keymap::tests::regenerate_char_tables -- --ignored`\n\
             //!\n\
             //! Each table is sorted by character. Host tests in `keymap::tests` parse every\n\
             //! committed XKB keymap and verify every entry (and completeness) against it.\n\
             \n\
             use lumen_input::KeyCode;\n\
             \n\
             /// One character entry: `(char, physical key, shift, altgr)`.\n\
             pub(crate) type CharEntry = (char, KeyCode, bool, bool);\n",
        );
        for layout in LAYOUTS {
            let text = keymap_text(layout.name).expect("committed keymap");
            let keycodes = parse_xkb_keycodes(text);
            let symbols = parse_xkb_symbols(text);
            let max_lvl = if layout.has_altgr { 4 } else { 2 };
            // Map XKB key name -> (evdev, KeyCode) for standard typing keys.
            let mut by_name: BTreeMap<&str, (u32, KeyCode)> = BTreeMap::new();
            for &kc in ALL_KEY_CODES {
                if let (Some(ev), Some(want)) = (evdev(kc), expected_xkb_name(kc))
                    && typing_prefixes.iter().any(|p| want.starts_with(p))
                    && let Some(names) = keycodes.get(&(ev + 8))
                    && names.iter().any(|n| n == want)
                {
                    by_name.entry(want).or_insert((ev, kc));
                }
            }
            // Prefer non-ISO keys on non-ISO layouts, then lowest (altgr, shift, evdev).
            let mut best: BTreeMap<char, (bool, bool, bool, u32, KeyCode)> = BTreeMap::new();
            for (&name, &(ev, kc)) in &by_name {
                let Some((key_type, syms)) = symbols.get(name) else { continue };
                if key_type.as_deref() == Some("PC_ALT_LEVEL2") {
                    continue;
                }
                for (level, sym) in syms.iter().take(max_lvl).enumerate() {
                    if let Some(ch) = keysym_to_char(sym) {
                        let shift = (level & 1) != 0;
                        let altgr = (level & 2) != 0;
                        let iso = name == "LSGT" && matches!(layout.name, "us" | "dvorak" | "colemak" | "jp");
                        let cand = (iso, altgr, shift, ev, kc);
                        match best.get(&ch) {
                            Some(&cur) if (cur.0, cur.1, cur.2, cur.3) <= (cand.0, cand.1, cand.2, cand.3) => {}
                            _ => {
                                best.insert(ch, cand);
                            }
                        }
                    }
                }
            }
            let const_name = layout.name.to_ascii_uppercase();
            let _ = writeln!(out, "\npub(crate) const CHARS_{const_name}: &[CharEntry] = &[");
            for (ch, (_, altgr, shift, _, kc)) in best {
                let _ = writeln!(out, "    ({ch:?}, KeyCode::{kc:?}, {shift}, {altgr}),");
            }
            out.push_str("];\n");
        }
        out.push_str(
            "\npub(crate) fn for_layout(layout: &str) -> Option<&'static [CharEntry]> {\n    match layout {\n",
        );
        for layout in LAYOUTS {
            let const_name = layout.name.to_ascii_uppercase();
            let _ = writeln!(out, "        {:?} => Some(CHARS_{const_name}),", layout.name);
        }
        out.push_str("        _ => None,\n    }\n}\n");
        out
    }

    #[test]
    #[ignore = "regenerates crates/lumen-wayland/src/char_tables.rs from kernel/assets/xkb/*.xkb"]
    fn regenerate_char_tables() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/char_tables.rs");
        std::fs::write(&path, render_char_tables()).expect("write char_tables.rs");
    }

    #[test]
    fn committed_char_tables_match_generator() {
        let committed = include_str!("char_tables.rs");
        assert_eq!(committed, render_char_tables());
    }
}
