//! Terminal key encoding: keyboard events and named keys into VT100/xterm
//! input bytes (normal and DECCKM application cursor modes, Ctrl/Alt/Shift
//! modifiers, and F1–F12).
//!
//! Shared by the virtual consoles (`tty.rs`, `process.rs`) and PTY terminal
//! windows (`termwin.rs`), host-tested without allocation.

use lumen_input::{KeyCode, Mods};

/// Maximum bytes any single encoded key produces (fits `ESC[15;5~`, 7 bytes).
pub const MAX_KEY_BYTES: usize = 8;

/// How Enter and Backspace are encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMode {
    /// Raw Linux tty/PTY input before termios applies ICRNL/VERASE:
    /// Enter -> CR (`\r`), Backspace -> DEL (`0x7f`).
    Tty,
    /// Direct console input with no line discipline:
    /// Enter -> LF (`\n`), Backspace -> BS (`0x08`), `\r` -> `\n`.
    Console,
}

/// Terminal input encoding options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeOpts {
    pub mode: KeyMode,
    /// DECCKM (`ESC[?1h` / `ESC[?1l`): application cursor keys (`ESC O A`).
    pub app_cursor: bool,
    /// Whether the active keyboard layout has an AltGr (ISO Level 3) layer.
    /// When `true`, Right Alt is AltGr rather than Meta (`ESC`), and
    /// Ctrl+Left Alt compositions (`altgr_composed == true`) are sent
    /// literally instead of `ESC`+ctrl.
    /// When `false` (e.g. `us`), Right Alt acts as Meta just like Left Alt.
    pub has_altgr: bool,
    /// Whether the decoder confirmed that the AltGr layer produced this
    /// character (comparing against the decode without Alt/AltGr). Prevents
    /// uncomposed Ctrl+Left Alt combinations (such as Ctrl+LAlt+Space or
    /// Ctrl+LAlt+5) from being swallowed as AltGr compositions.
    pub altgr_composed: bool,
}

impl EncodeOpts {
    pub const fn tty(app_cursor: bool) -> Self {
        Self { mode: KeyMode::Tty, app_cursor, has_altgr: false, altgr_composed: false }
    }

    pub const fn console(app_cursor: bool) -> Self {
        Self { mode: KeyMode::Console, app_cursor, has_altgr: false, altgr_composed: false }
    }

    pub const fn with_altgr(mut self, has_altgr: bool) -> Self {
        self.has_altgr = has_altgr;
        self
    }

    pub const fn with_altgr_composed(mut self, composed: bool) -> Self {
        self.altgr_composed = composed;
        self
    }
}

/// A terminal input key, independent of kernel keyboard/window types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermKey {
    /// Physical Enter (main or keypad), distinct from Ctrl-J.
    Enter { mods: Mods },
    /// Physical Backspace, distinct from Ctrl-H.
    Backspace { mods: Mods },
    /// A character key with its modifiers.
    Char { ch: char, mods: Mods },
    /// A non-character key (arrow, function, navigation, Escape, Tab).
    Raw { code: KeyCode, mods: Mods },
}

/// Convert a desktop `KeyEvent`'s press fields into a [`TermKey`].
fn from_key_event(code: KeyCode, text: Option<char>, mods: Mods) -> TermKey {
    match code {
        KeyCode::Return | KeyCode::NumpadEnter => TermKey::Enter { mods },
        KeyCode::Backspace => TermKey::Backspace { mods },
        // Physical Delete/Escape/Tab take precedence over pc-keyboard's text
        // (pc-keyboard emits U+007F for Delete, which would otherwise look
        // like Backspace on a tty).
        KeyCode::Delete | KeyCode::Escape | KeyCode::Tab => TermKey::Raw { code, mods },
        _ => match text {
            Some(ch) => TermKey::Char { ch, mods },
            None => TermKey::Raw { code, mods },
        },
    }
}

/// Encode a desktop key press directly into terminal input bytes.
pub fn encode_key_event(
    code: KeyCode,
    text: Option<char>,
    mods: Mods,
    opts: EncodeOpts,
    out: &mut [u8; MAX_KEY_BYTES],
) -> usize {
    encode_key(from_key_event(code, text, mods), opts, out)
}

/// Whether Alt acts as Meta (`ESC` prefix / xterm modifier +2): Left Alt is
/// always Meta; Right Alt is Meta only on layouts without an AltGr layer.
fn is_meta_alt(mods: Mods, has_altgr: bool) -> bool {
    mods.is_lalt() || (mods.is_ralt() && !has_altgr)
}

/// Encode `key` into `out`, returning the number of bytes written (`0` for
/// keys that emit no terminal bytes, such as bare modifiers).
pub fn encode_key(key: TermKey, opts: EncodeOpts, out: &mut [u8; MAX_KEY_BYTES]) -> usize {
    match key {
        TermKey::Enter { mods } => {
            let b = match opts.mode {
                KeyMode::Tty => b'\r',
                KeyMode::Console => b'\n',
            };
            put_with_alt(out, is_meta_alt(mods, opts.has_altgr), b)
        }
        TermKey::Backspace { mods } => {
            let b = match opts.mode {
                KeyMode::Tty => 0x7f,
                KeyMode::Console => 0x08,
            };
            put_with_alt(out, is_meta_alt(mods, opts.has_altgr), b)
        }
        TermKey::Char { ch, mods } => encode_char(ch, mods, opts, out),
        TermKey::Raw { code, mods } => encode_raw(code, mods, opts, out),
    }
}

fn put_with_alt(out: &mut [u8; MAX_KEY_BYTES], alt: bool, byte: u8) -> usize {
    if alt {
        out[0] = 0x1b;
        out[1] = byte;
        2
    } else {
        out[0] = byte;
        1
    }
}

fn encode_char(ch: char, mods: Mods, opts: EncodeOpts, out: &mut [u8; MAX_KEY_BYTES]) -> usize {
    // On layouts with AltGr, Right Alt (without Ctrl) composes both ASCII
    // (`@ { [ \ | ~`) and non-ASCII (`é €`) characters with no ESC prefix.
    // Ctrl+Left Alt also acts as AltGr in pc-keyboard, but only when the
    // AltGr layer actually produced the character (`opts.altgr_composed`);
    // uncomposed keys like Ctrl+LAlt+Space or Ctrl+LAlt+5 stay Meta+Ctrl.
    let altgr_ctrl_composed = opts.has_altgr && mods.is_altgr() && mods.is_ctrl() && opts.altgr_composed;
    if altgr_ctrl_composed {
        let mut tmp = [0u8; 4];
        let bytes = ch.encode_utf8(&mut tmp).as_bytes();
        out[..bytes.len()].copy_from_slice(bytes);
        return bytes.len();
    }

    let alt = is_meta_alt(mods, opts.has_altgr);
    if mods.is_ctrl() {
        let ctrl = if (ch as u32) < 0x20 || ch == '\u{7f}' { Some(ch as u8) } else { ctrl_byte(ch) };
        if let Some(b) = ctrl {
            return put_with_alt(out, alt, b);
        }
    }
    let mapped = if opts.mode == KeyMode::Console && ch == '\r' { '\n' } else { ch };
    let mut tmp = [0u8; 4];
    let bytes = mapped.encode_utf8(&mut tmp).as_bytes();
    if alt {
        out[0] = 0x1b;
        out[1..1 + bytes.len()].copy_from_slice(bytes);
        1 + bytes.len()
    } else {
        out[..bytes.len()].copy_from_slice(bytes);
        bytes.len()
    }
}

fn ctrl_byte(ch: char) -> Option<u8> {
    match ch {
        'a'..='z' => Some(ch as u8 - b'a' + 1),
        'A'..='Z' => Some(ch as u8 - b'A' + 1),
        '@' | ' ' | '2' | '`' => Some(0x00),
        '[' | '3' => Some(0x1b),
        '\\' | '4' => Some(0x1c),
        ']' | '5' => Some(0x1d),
        '^' | '6' => Some(0x1e),
        '_' | '/' | '7' => Some(0x1f),
        '?' | '8' => Some(0x7f),
        _ => None,
    }
}

/// Xterm modifier parameter (`1 + shift + 2*alt + 4*ctrl`), `1` if unmodified.
fn xterm_mod(mods: Mods, has_altgr: bool) -> u8 {
    1 + u8::from(mods.is_shifted()) + 2 * u8::from(is_meta_alt(mods, has_altgr)) + 4 * u8::from(mods.is_ctrl())
}

fn write_csi_final(out: &mut [u8; MAX_KEY_BYTES], prefix: u8, param: u8, final_byte: u8) -> usize {
    if param == 1 {
        out[0] = 0x1b;
        out[1] = prefix;
        out[2] = final_byte;
        3
    } else {
        out[0] = 0x1b;
        out[1] = b'[';
        out[2] = b'1';
        out[3] = b';';
        out[4] = b'0' + param;
        out[5] = final_byte;
        6
    }
}

fn write_csi_tilde(out: &mut [u8; MAX_KEY_BYTES], code: &[u8], param: u8) -> usize {
    out[0] = 0x1b;
    out[1] = b'[';
    let mut n = 2;
    out[n..n + code.len()].copy_from_slice(code);
    n += code.len();
    if param > 1 {
        out[n] = b';';
        out[n + 1] = b'0' + param;
        n += 2;
    }
    out[n] = b'~';
    n + 1
}

fn encode_raw(code: KeyCode, mods: Mods, opts: EncodeOpts, out: &mut [u8; MAX_KEY_BYTES]) -> usize {
    let param = xterm_mod(mods, opts.has_altgr);
    let cursor_prefix = if opts.app_cursor { b'O' } else { b'[' };
    let meta = is_meta_alt(mods, opts.has_altgr);
    match code {
        KeyCode::ArrowUp => write_csi_final(out, cursor_prefix, param, b'A'),
        KeyCode::ArrowDown => write_csi_final(out, cursor_prefix, param, b'B'),
        KeyCode::ArrowRight => write_csi_final(out, cursor_prefix, param, b'C'),
        KeyCode::ArrowLeft => write_csi_final(out, cursor_prefix, param, b'D'),
        KeyCode::Home => write_csi_final(out, cursor_prefix, param, b'H'),
        KeyCode::End => write_csi_final(out, cursor_prefix, param, b'F'),
        KeyCode::Insert => write_csi_tilde(out, b"2", param),
        KeyCode::Delete => write_csi_tilde(out, b"3", param),
        KeyCode::PageUp => write_csi_tilde(out, b"5", param),
        KeyCode::PageDown => write_csi_tilde(out, b"6", param),
        KeyCode::F1 => write_csi_final(out, b'O', param, b'P'),
        KeyCode::F2 => write_csi_final(out, b'O', param, b'Q'),
        KeyCode::F3 => write_csi_final(out, b'O', param, b'R'),
        KeyCode::F4 => write_csi_final(out, b'O', param, b'S'),
        KeyCode::F5 => write_csi_tilde(out, b"15", param),
        KeyCode::F6 => write_csi_tilde(out, b"17", param),
        KeyCode::F7 => write_csi_tilde(out, b"18", param),
        KeyCode::F8 => write_csi_tilde(out, b"19", param),
        KeyCode::F9 => write_csi_tilde(out, b"20", param),
        KeyCode::F10 => write_csi_tilde(out, b"21", param),
        KeyCode::F11 => write_csi_tilde(out, b"23", param),
        KeyCode::F12 => write_csi_tilde(out, b"24", param),
        KeyCode::Escape => put_with_alt(out, meta, 0x1b),
        KeyCode::Tab => {
            if mods.is_shifted() && !meta && !mods.is_ctrl() {
                out[..3].copy_from_slice(b"\x1b[Z");
                3
            } else {
                put_with_alt(out, meta, b'\t')
            }
        }
        _ => 0,
    }
}

type ModApply = fn(Mods) -> Mods;

const MOD_PREFIXES: &[(&str, ModApply)] = &[
    ("ctrl+", Mods::with_ctrl),
    ("c-", Mods::with_ctrl),
    ("alt+", Mods::with_alt),
    ("m-", Mods::with_alt),
    ("shift+", Mods::with_shift),
    ("s-", Mods::with_shift),
];

const RAW_KEY_NAMES: &[(&str, KeyCode)] = &[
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

/// Parse an automation `key <name>` argument (such as `Enter`, `Escape`,
/// `Up`, `F5`, `Ctrl+c`, `Alt+x`, `Shift+Tab`) into a [`TermKey`].
pub fn parse_key_name(name: &str) -> Option<TermKey> {
    if name.is_empty() {
        return None;
    }
    let mut rest = name;
    let mut mods = Mods::NONE;
    'mods: loop {
        for &(prefix, apply) in MOD_PREFIXES {
            if let Some(after) = strip_prefix_ci(rest, prefix) {
                if after.is_empty() {
                    break 'mods;
                }
                mods = apply(mods);
                rest = after;
                continue 'mods;
            }
        }
        break;
    }

    if eq_ci(rest, "enter") || eq_ci(rest, "return") {
        return Some(TermKey::Enter { mods });
    }
    if eq_ci(rest, "backspace") || eq_ci(rest, "bs") {
        return Some(TermKey::Backspace { mods });
    }
    if eq_ci(rest, "space") || eq_ci(rest, "spc") {
        return Some(TermKey::Char { ch: ' ', mods });
    }

    if let Some(&(_, code)) = RAW_KEY_NAMES.iter().find(|&&(key, _)| eq_ci(rest, key)) {
        return Some(TermKey::Raw { code, mods });
    }

    let mut chars = rest.chars();
    let ch = chars.next()?;
    if chars.next().is_none() {
        let ch = if mods.is_shifted() && ch.is_ascii_lowercase() { ch.to_ascii_uppercase() } else { ch };
        return Some(TermKey::Char { ch, mods });
    }
    None
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}
