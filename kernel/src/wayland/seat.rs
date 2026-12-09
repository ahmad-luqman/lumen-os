//! Wayland `wl_seat`: shared sealed keymap, keyboard, pointer, hover and automation typing (M12 W3, #697).

use alloc::{format, string::String, vec, vec::Vec};
use lumen_input::{Button, KeyAction, KeyCode, KeyEvent};
use lumen_ui::{InvokeError, Served};
use lumen_wayland::{
    Argument as A, Message, WireError,
    keymap::{self, KeyStroke},
    tables as t,
};

use super::client::{Client, Received, Result, State, Surface, error, memory, string};
use crate::{
    net::sock::InFlightFile,
    vfs::tmpfs::{self, MemfdSealing, Seals},
};

/// Maximum `wl_keyboard` and `wl_pointer` objects each per client (ARCHITECTURE §11 limits).
const MAX_SEAT_OBJECTS: usize = 4;
/// Maximum `wl_keyboard.keymap` fd sends per connection (ARCHITECTURE §11 limits).
const MAX_KEYMAP_SENDS: usize = 16;
/// Maximum characters accepted by one `ui invoke <surface> type <text>` (ARCHITECTURE §11 limits).
const MAX_TYPE_CHARS: usize = 256;
const REPEAT_RATE: i32 = 25;
const REPEAT_DELAY: i32 = 600;

/// Wire size of `wl_keyboard.key` (header 8 + 4 × u32 = 24 bytes).
const KEY_EVENT_BYTES: usize = 24;
/// Wire size of `wl_keyboard.modifiers` (header 8 + 5 × u32 = 28 bytes).
const MODIFIERS_EVENT_BYTES: usize = 28;
/// Wire size of `wl_keyboard.enter` with an empty keys array (header 8 + 3 × u32 = 20 bytes).
const EMPTY_ENTER_EVENT_BYTES: usize = 20;

const KEYMAP_SEALS: Seals = Seals::SEAL.union(Seals::SHRINK).union(Seals::GROW).union(Seals::WRITE);

/// One sealed XKB keymap memfd created at `wayland start` and shared by every client.
pub(super) struct SharedKeymap {
    pub(super) layout: &'static str,
    pub(super) has_altgr: bool,
    pub(super) file: InFlightFile,
    pub(super) size: u32,
}

impl SharedKeymap {
    /// Build and seal a memfd holding `layout`'s compiled XKB keymap plus trailing NUL.
    pub(super) fn for_layout(layout: &'static str) -> core::result::Result<Self, String> {
        let text = keymap::keymap_text(layout).ok_or_else(|| format!("no XKB keymap for layout '{layout}'"))?;
        let has_altgr = lumen_input::layout_by_name(layout).is_some_and(|l| l.has_altgr);
        let bytes = text.as_bytes();
        let total = bytes.len().checked_add(1).ok_or_else(|| String::from("keymap size overflow"))?;
        let size = u32::try_from(total).map_err(|_| String::from("keymap exceeds u32"))?;

        let inode = tmpfs::new_memfd(b"wayland-keymap", MemfdSealing::AllowSealing)
            .map_err(|e| format!("keymap memfd: errno {}", e.to_errno()))?;
        inode.truncate(total as u64).map_err(|e| format!("keymap truncate: errno {}", e.to_errno()))?;
        let written = inode.write_at(0, bytes).map_err(|e| format!("keymap write: errno {}", e.to_errno()))?;
        if written != bytes.len() {
            return Err(String::from("keymap short write"));
        }
        let nul =
            inode.write_at(bytes.len() as u64, &[0]).map_err(|e| format!("keymap nul: errno {}", e.to_errno()))?;
        if nul != 1 {
            return Err(String::from("keymap short nul write"));
        }
        tmpfs::add_seals(&*inode, KEYMAP_SEALS).map_err(|e| format!("keymap seal: errno {}", e.to_errno()))?;

        let kfile =
            crate::linux::process::KernelFile::new_memfd(inode).map_err(|e| format!("keymap file: errno {e}"))?;
        Ok(Self { layout, has_altgr, file: InFlightFile::from_kernel(kfile), size })
    }
}

/// Per-client seat state owned solely by that client's thread.
#[derive(Default)]
pub(super) struct Seat {
    /// Live `wl_keyboard` object ids bound by this client.
    keyboards: Vec<u32>,
    /// Live `wl_pointer` object ids bound by this client.
    pointers: Vec<u32>,
    /// Total `wl_keyboard.keymap` fds sent on this connection (capped at [`MAX_KEYMAP_SENDS`]).
    keymap_sends: usize,
    /// Surface id currently holding `wl_keyboard` focus, if any.
    keyboard_focus: Option<u32>,
    /// Surface id currently holding `wl_pointer` focus, plus last surface-local `(x, y)`.
    pointer_focus: Option<(u32, i32, i32)>,
    /// Serial of the most recent `wl_pointer.enter` sent to this client, for `set_cursor` validation.
    pointer_enter_serial: Option<u32>,
    /// Physical keys delivered as pressed to this client and not yet released.
    pressed_keys: Vec<KeyCode>,
    /// Held logo-key bits (bit 0 = `LWin`, bit 1 = `RWin`) for computing `Mod4`.
    logo_held: u8,
    /// `(depressed, locked)` XKB modifier bitmasks last sent to this client's keyboards.
    last_mods: (u32, u32),
}

impl Seat {
    pub(super) fn pointer_surface(&self) -> Option<u32> {
        self.pointer_focus.map(|(sid, _, _)| sid)
    }
}

fn to_fixed(v: i32) -> i32 {
    v.saturating_mul(256)
}

/// Current monotonic timestamp in milliseconds (wrapping 32-bit, as Wayland events expect).
pub(super) fn now_ms() -> u32 {
    (crate::time::now_ns() / 1_000_000) as u32
}

fn button_code(b: Button) -> u32 {
    match b {
        Button::Left => 0x110,
        Button::Right => 0x111,
        Button::Middle => 0x112,
        Button::Side => 0x113,
        Button::Extra => 0x114,
    }
}

/// Whether `code` is a numpad key whose XKB symbol changes under Num Lock (`Mod2`).
const fn is_numpad_char_key(code: KeyCode) -> bool {
    matches!(
        code,
        KeyCode::Numpad0
            | KeyCode::Numpad1
            | KeyCode::Numpad2
            | KeyCode::Numpad3
            | KeyCode::Numpad4
            | KeyCode::Numpad5
            | KeyCode::Numpad6
            | KeyCode::Numpad7
            | KeyCode::Numpad8
            | KeyCode::Numpad9
            | KeyCode::NumpadPeriod
    )
}

impl Client {
    /// Emit initial `wl_seat` events right after a `wl_registry.bind`.
    pub(super) fn on_bind_seat(&mut self, id: u32, version: u32) -> Result<()> {
        let caps = (t::WlSeatCapability::Pointer as u32) | (t::WlSeatCapability::Keyboard as u32);
        self.event(id, 0, vec![A::Uint(caps)])?;
        if version >= 2 {
            self.event(id, 1, vec![string("seat0")])?;
        }
        Ok(())
    }

    fn live_xkb_mods(&self) -> ((u32, u32), u8) {
        let (mods, logo_bits) = self.hub.desktop.live_mods();
        (keymap::xkb_modifiers(mods, logo_bits != 0, self.hub.keymap.has_altgr), logo_bits)
    }

    /// Send `modifiers` to the focused client when the live modifiers differ
    /// from what it was last told. Covers modifier changes whose key events
    /// never reach this client (a release whose press went to another window).
    pub(super) fn seat_sync_modifiers(&mut self) -> Result<()> {
        if self.seat.keyboard_focus.is_none() {
            return Ok(());
        }
        let (mods, logo_bits) = self.live_xkb_mods();
        if mods == self.seat.last_mods {
            return Ok(());
        }
        self.seat.last_mods = mods;
        self.seat.logo_held = logo_bits;
        let keyboards = self.seat.keyboards.clone();
        if keyboards.is_empty() {
            return Ok(());
        }
        let serial = self.serial.next_serial();
        self.send_modifiers(&keyboards, serial, mods.0, mods.1)
    }

    fn send_key(&mut self, keyboards: &[u32], serial: u32, time: u32, ev: u32, state: u32) -> Result<()> {
        for &kbd in keyboards {
            self.event(kbd, 3, vec![A::Uint(serial), A::Uint(time), A::Uint(ev), A::Uint(state)])?;
        }
        Ok(())
    }

    fn send_modifiers(&mut self, keyboards: &[u32], serial: u32, depressed: u32, locked: u32) -> Result<()> {
        for &kbd in keyboards {
            self.event(kbd, 4, vec![A::Uint(serial), A::Uint(depressed), A::Uint(0), A::Uint(locked), A::Uint(0)])?;
        }
        Ok(())
    }

    fn send_enter_and_modifiers(&mut self, keyboards: &[u32], sid: u32) -> Result<()> {
        let (mods, logo_bits) = self.live_xkb_mods();
        self.seat.logo_held = logo_bits;
        self.seat.last_mods = mods;
        if keyboards.is_empty() || self.decoder.objects().get(sid).is_none() {
            return Ok(());
        }
        let enter_serial = self.serial.next_serial();
        let mod_serial = self.serial.next_serial();
        for &kbd in keyboards {
            self.event(kbd, 1, vec![A::Uint(enter_serial), A::Object(sid), A::Array(Vec::new())])?;
            self.event(kbd, 4, vec![A::Uint(mod_serial), A::Uint(mods.0), A::Uint(0), A::Uint(mods.1), A::Uint(0)])?;
        }
        Ok(())
    }

    /// Dispatch a request on `wl_seat`, `wl_keyboard` or `wl_pointer`.
    pub(super) fn seat_request(&mut self, m: &Message<alloc::rc::Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        match (m.object.interface.name, m.spec.name) {
            ("wl_seat", "get_pointer") => {
                if self.seat.pointers.len() >= MAX_SEAT_OBJECTS {
                    return Err(memory("too many Wayland pointers"));
                }
                let ptr = m.new_id(0)?;
                self.child(ptr, &t::WL_POINTER, id, State::Other)?;
                self.seat.pointers.push(ptr);
                if let Some((sid, x, y)) = self.seat.pointer_focus
                    && self.decoder.objects().get(sid).is_some()
                {
                    let serial = self.serial.next_serial();
                    self.seat.pointer_enter_serial = Some(serial);
                    self.event(
                        ptr,
                        0,
                        vec![A::Uint(serial), A::Object(sid), A::Fixed(to_fixed(x)), A::Fixed(to_fixed(y))],
                    )?;
                    self.pointer_frame(ptr)?;
                }
            }
            ("wl_seat", "get_keyboard") => {
                if self.seat.keyboards.len() >= MAX_SEAT_OBJECTS {
                    return Err(memory("too many Wayland keyboards"));
                }
                if self.seat.keymap_sends >= MAX_KEYMAP_SENDS {
                    return Err(memory("too many Wayland keymaps"));
                }
                let kbd = m.new_id(0)?;
                self.child(kbd, &t::WL_KEYBOARD, id, State::Other)?;
                self.seat.keyboards.push(kbd);
                let size = self.hub.keymap.size;
                let hub = self.hub.clone();
                self.event_fd(kbd, 0, || {
                    let fd = hub.keymap.file.kernel_clone().map_err(|e| memory(format!("keymap clone: errno {e}")))?;
                    Ok(vec![A::Uint(t::WlKeyboardKeymapFormat::XkbV1 as u32), A::Fd(fd), A::Uint(size)])
                })?;
                self.seat.keymap_sends += 1;
                if self.decoder.objects().get(kbd).is_some_and(|o| o.version >= 4) {
                    self.event(kbd, 5, vec![A::Int(REPEAT_RATE), A::Int(REPEAT_DELAY)])?;
                }
                if let Some(sid) = self.seat.keyboard_focus {
                    self.send_enter_and_modifiers(&[kbd], sid)?;
                }
            }
            ("wl_seat", "get_touch") => {
                return Err(error(
                    "wl_seat",
                    id,
                    t::WlSeatError::MissingCapability as u32,
                    "seat does not have touch capability",
                ));
            }
            ("wl_seat", "release") => {
                self.delete(id)?;
            }
            ("wl_keyboard", "release") => {
                self.seat.keyboards.retain(|&k| k != id);
                self.delete(id)?;
            }
            ("wl_pointer", "set_cursor") => {
                let serial = m.uint(0)?;
                let surface = m.object(1)?;
                let (_hx, _hy) = (m.int(2)?, m.int(3)?);
                if self.seat.pointer_focus.is_none() || self.seat.pointer_enter_serial != Some(serial) {
                    return Ok(());
                }
                if let Some(sid) = surface {
                    self.with_surface(sid, |_c, s| {
                        if s.xdg.is_some() {
                            return Err(error(
                                "wl_pointer",
                                id,
                                t::WlPointerError::Role as u32,
                                "surface already has a role",
                            ));
                        }
                        s.cursor = true;
                        Ok(())
                    })?;
                }
            }
            ("wl_pointer", "release") => {
                self.seat.pointers.retain(|&p| p != id);
                self.delete(id)?;
            }
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }

    fn pointer_frame(&mut self, ptr: u32) -> Result<()> {
        if self.decoder.objects().get(ptr).is_some_and(|o| o.version >= 5) {
            self.event(ptr, 5, vec![])?;
        }
        Ok(())
    }

    pub(super) fn seat_keyboard_enter(&mut self, sid: u32) -> Result<()> {
        if self.seat.keyboard_focus == Some(sid) {
            return Ok(());
        }
        if let Some(old) = self.seat.keyboard_focus {
            self.seat_keyboard_leave(old)?;
        }
        self.seat.keyboard_focus = Some(sid);
        self.seat.pressed_keys.clear();
        let keyboards = self.seat.keyboards.clone();
        self.send_enter_and_modifiers(&keyboards, sid)
    }

    pub(super) fn seat_keyboard_leave(&mut self, sid: u32) -> Result<()> {
        if self.seat.keyboard_focus != Some(sid) {
            return Ok(());
        }
        self.seat.keyboard_focus = None;
        self.seat.pressed_keys.clear();
        self.seat.logo_held = 0;
        self.seat.last_mods = (0, 0);
        let keyboards = self.seat.keyboards.clone();
        if keyboards.is_empty() || self.decoder.objects().get(sid).is_none() {
            return Ok(());
        }
        let serial = self.serial.next_serial();
        for kbd in keyboards {
            self.event(kbd, 2, vec![A::Uint(serial), A::Object(sid)])?;
        }
        Ok(())
    }

    pub(super) fn seat_key(&mut self, sid: u32, focused: bool, ke: KeyEvent) -> Result<()> {
        if !focused {
            return Ok(());
        }
        if ke.after_drop && self.seat.keyboard_focus == Some(sid) {
            self.seat_keyboard_leave(sid)?;
        }
        if self.seat.keyboard_focus != Some(sid) {
            self.seat_keyboard_enter(sid)?;
        }
        // Track logo keys even when the key event itself is dropped (e.g. a release
        // whose press happened before focus arrived).
        let pressed = matches!(ke.action, KeyAction::Press { .. });
        match ke.code {
            KeyCode::LWin if pressed => self.seat.logo_held |= 1 << 0,
            KeyCode::LWin => self.seat.logo_held &= !(1 << 0),
            KeyCode::RWin if pressed => self.seat.logo_held |= 1 << 1,
            KeyCode::RWin => self.seat.logo_held &= !(1 << 1),
            _ => {}
        }
        let keyboards = self.seat.keyboards.clone();
        if let Some(ev) = keymap::evdev(ke.code) {
            let state = match ke.action {
                KeyAction::Press { .. } => {
                    // Drop hardware typematic repeats; clients repeat from repeat_info.
                    if self.seat.pressed_keys.contains(&ke.code) {
                        None
                    } else {
                        self.seat.pressed_keys.push(ke.code);
                        Some(t::WlKeyboardKeyState::Pressed as u32)
                    }
                }
                KeyAction::Release => {
                    if let Some(at) = self.seat.pressed_keys.iter().position(|&c| c == ke.code) {
                        self.seat.pressed_keys.swap_remove(at);
                        Some(t::WlKeyboardKeyState::Released as u32)
                    } else {
                        None
                    }
                }
            };
            if let Some(state) = state
                && !keyboards.is_empty()
            {
                let serial = self.serial.next_serial();
                self.send_key(&keyboards, serial, now_ms(), ev, state)?;
            }
        }
        let mods = keymap::xkb_modifiers(ke.mods, self.seat.logo_held != 0, self.hub.keymap.has_altgr);
        if mods != self.seat.last_mods {
            self.seat.last_mods = mods;
            if !keyboards.is_empty() {
                let mod_serial = self.serial.next_serial();
                self.send_modifiers(&keyboards, mod_serial, mods.0, mods.1)?;
            }
        }
        Ok(())
    }

    pub(super) fn seat_pointer_enter(&mut self, sid: u32, x: i32, y: i32) -> Result<()> {
        if let Some(old) = self.seat.pointer_surface() {
            if old == sid {
                self.seat.pointer_focus = Some((sid, x, y));
                return Ok(());
            }
            self.seat_pointer_leave(old)?;
        }
        self.seat.pointer_focus = Some((sid, x, y));
        let pointers = self.seat.pointers.clone();
        if pointers.is_empty() || self.decoder.objects().get(sid).is_none() {
            return Ok(());
        }
        let serial = self.serial.next_serial();
        self.seat.pointer_enter_serial = Some(serial);
        let (fx, fy) = (to_fixed(x), to_fixed(y));
        for ptr in pointers {
            self.event(ptr, 0, vec![A::Uint(serial), A::Object(sid), A::Fixed(fx), A::Fixed(fy)])?;
            self.pointer_frame(ptr)?;
        }
        Ok(())
    }

    pub(super) fn seat_pointer_leave(&mut self, sid: u32) -> Result<()> {
        if self.seat.pointer_surface() != Some(sid) {
            return Ok(());
        }
        self.seat.pointer_focus = None;
        self.seat.pointer_enter_serial = None;
        let pointers = self.seat.pointers.clone();
        if pointers.is_empty() || self.decoder.objects().get(sid).is_none() {
            return Ok(());
        }
        let serial = self.serial.next_serial();
        for ptr in pointers {
            self.event(ptr, 1, vec![A::Uint(serial), A::Object(sid)])?;
            self.pointer_frame(ptr)?;
        }
        Ok(())
    }

    pub(super) fn seat_pointer_motion(&mut self, sid: u32, x: i32, y: i32) -> Result<()> {
        self.seat_pointer_enter(sid, x, y)?;
        let pointers = self.seat.pointers.clone();
        if pointers.is_empty() {
            return Ok(());
        }
        let time = now_ms();
        let (fx, fy) = (to_fixed(x), to_fixed(y));
        for ptr in pointers {
            self.event(ptr, 2, vec![A::Uint(time), A::Fixed(fx), A::Fixed(fy)])?;
            self.pointer_frame(ptr)?;
        }
        Ok(())
    }

    pub(super) fn seat_pointer_button(
        &mut self,
        sid: u32,
        x: i32,
        y: i32,
        button: Button,
        pressed: bool,
    ) -> Result<()> {
        self.seat_pointer_enter(sid, x, y)?;
        let pointers = self.seat.pointers.clone();
        if pointers.is_empty() {
            return Ok(());
        }
        let serial = self.serial.next_serial();
        let time = now_ms();
        let code = button_code(button);
        let state =
            if pressed { t::WlPointerButtonState::Pressed as u32 } else { t::WlPointerButtonState::Released as u32 };
        for ptr in pointers {
            self.event(ptr, 3, vec![A::Uint(serial), A::Uint(time), A::Uint(code), A::Uint(state)])?;
            self.pointer_frame(ptr)?;
        }
        Ok(())
    }

    /// Inject one keystroke (modifier presses + modifiers, key press + release,
    /// modifier releases + modifiers) queued together and flushed once.
    ///
    /// Returns `Ok(true)` if the stroke was queued (or skipped because the key is
    /// physically held), or `Ok(false)` if the encoder lacks room for the whole
    /// stroke even after flushing (nothing of this stroke is sent).
    fn inject_stroke(&mut self, sid: u32, stroke: KeyStroke) -> Result<bool> {
        let Some(ev) = keymap::evdev(stroke.code) else {
            return Ok(true);
        };
        let keyboards = self.seat.keyboards.clone();
        if keyboards.is_empty() {
            return Ok(true);
        }
        // Never re-press or release a key the user is physically holding.
        if self.seat.pressed_keys.contains(&stroke.code) {
            return Ok(true);
        }
        let need_enter = self.seat.keyboard_focus != Some(sid);
        let ((base_depressed, base_locked), _) = self.live_xkb_mods();
        let want_depressed = stroke.mods.xkb_depressed();
        let clear_locked = keymap::MOD_LOCK | if is_numpad_char_key(stroke.code) { keymap::MOD_MOD2 } else { 0 };
        let want_locked = base_locked & !clear_locked;
        let change_mods = (want_depressed, want_locked) != (base_depressed, base_locked);

        // Only press/release modifier keys not currently held by the user.
        let mut mod_evdevs = [None; 4];
        let mut mod_count = 0usize;
        for code in stroke.mods.keys().into_iter().flatten() {
            if !self.seat.pressed_keys.contains(&code)
                && let Some(mev) = keymap::evdev(code)
            {
                mod_evdevs[mod_count] = Some(mev);
                mod_count += 1;
            }
        }

        // Verify the encoder has room for the entire stroke before sending any of it.
        let per_kbd = (mod_count + 1) * (2 * KEY_EVENT_BYTES)
            + if change_mods { 2 * MODIFIERS_EVENT_BYTES } else { 0 }
            + if need_enter { EMPTY_ENTER_EVENT_BYTES + MODIFIERS_EVENT_BYTES } else { 0 };
        let need_bytes = keyboards.len() * per_kbd;
        if self.encoder.available_bytes() < need_bytes {
            self.flush()?;
            if self.encoder.available_bytes() < need_bytes {
                return Ok(false);
            }
        }

        if need_enter {
            self.seat_keyboard_enter(sid)?;
        }

        let time = now_ms();
        let pressed = t::WlKeyboardKeyState::Pressed as u32;
        let released = t::WlKeyboardKeyState::Released as u32;

        for mev in mod_evdevs[..mod_count].iter().copied().flatten() {
            let serial = self.serial.next_serial();
            self.send_key(&keyboards, serial, time, mev, pressed)?;
        }
        if change_mods {
            let mod_serial = self.serial.next_serial();
            self.send_modifiers(&keyboards, mod_serial, want_depressed, want_locked)?;
        }

        let press_serial = self.serial.next_serial();
        let release_serial = self.serial.next_serial();
        for &kbd in &keyboards {
            self.event(kbd, 3, vec![A::Uint(press_serial), A::Uint(time), A::Uint(ev), A::Uint(pressed)])?;
            self.event(kbd, 3, vec![A::Uint(release_serial), A::Uint(time), A::Uint(ev), A::Uint(released)])?;
        }

        for mev in mod_evdevs[..mod_count].iter().rev().copied().flatten() {
            let serial = self.serial.next_serial();
            self.send_key(&keyboards, serial, time, mev, released)?;
        }
        if change_mods {
            let mod_serial = self.serial.next_serial();
            self.send_modifiers(&keyboards, mod_serial, base_depressed, base_locked)?;
        }
        self.seat.last_mods = (base_depressed, base_locked);
        self.flush()?;
        Ok(true)
    }

    /// Handle `ui invoke <surface> type <text>`.
    pub(super) fn surface_type(&mut self, sid: u32, s: &Surface, text: &str) -> Result<Served> {
        if !s.focused {
            return Ok(Served::Failed(String::from("not focused")));
        }
        if self.seat.keyboards.is_empty() {
            return Ok(Served::Failed(String::from("no keyboard")));
        }
        let count = text.chars().count();
        if count > MAX_TYPE_CHARS {
            return Ok(Served::Failed(format!("text exceeds {MAX_TYPE_CHARS} characters")));
        }
        let layout = self.hub.keymap.layout;
        let mut strokes = Vec::with_capacity(count);
        for ch in text.chars() {
            let Some(stroke) = keymap::char_stroke(layout, ch) else {
                return Ok(Served::Failed(format!("cannot type '{ch}' in layout {layout}")));
            };
            strokes.push(stroke);
        }
        for stroke in strokes {
            if !self.inject_stroke(sid, stroke)? {
                return Ok(Served::Failed(String::from("client buffer full")));
            }
        }
        Ok(surface_row(s))
    }

    /// Handle `ui invoke <surface> key <name>`.
    pub(super) fn surface_key(&mut self, sid: u32, s: &Surface, name: &str) -> Result<Served> {
        if !s.focused {
            return Ok(Served::Failed(String::from("not focused")));
        }
        if self.seat.keyboards.is_empty() {
            return Ok(Served::Failed(String::from("no keyboard")));
        }
        let Some(stroke) = keymap::named_key(self.hub.keymap.layout, name) else {
            return Ok(Served::Error(InvokeError::Arguments));
        };
        if !self.inject_stroke(sid, stroke)? {
            return Ok(Served::Failed(String::from("client buffer full")));
        }
        Ok(surface_row(s))
    }
}

fn surface_row(s: &Surface) -> Served {
    match s.mapped.as_ref().and_then(|m| m.handle.published_node(s.node.get())) {
        Some((depth, node)) => Served::Row { depth, node },
        None => Served::Error(InvokeError::NoNode),
    }
}
