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
const REPEAT_RATE: i32 = 25;
const REPEAT_DELAY: i32 = 600;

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
        let seals =
            Seals::from_bits(Seals::SEAL.bits() | Seals::SHRINK.bits() | Seals::GROW.bits() | Seals::WRITE.bits())
                .ok_or_else(|| String::from("keymap seals"))?;
        tmpfs::add_seals(&*inode, seals).map_err(|e| format!("keymap seal: errno {}", e.to_errno()))?;

        let kfile =
            crate::linux::process::KernelFile::new_memfd(inode).map_err(|e| format!("keymap file: errno {e}"))?;
        Ok(Self { layout, has_altgr, file: InFlightFile::from_kernel(kfile), size })
    }
}

/// Per-client seat state owned solely by that client's thread.
#[derive(Default)]
pub(super) struct Seat {
    keyboards: Vec<u32>,
    pointers: Vec<u32>,
    keyboard_focus: Option<u32>,
    pointer_focus: Option<(u32, i32, i32)>,
    pressed_keys: Vec<KeyCode>,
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

fn now_ms() -> u32 {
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

impl Client {
    /// Emit initial `wl_seat` events right after a `wl_registry.bind`.
    pub(super) fn on_bind_seat(&mut self, id: u32, version: u32) -> Result<()> {
        // capabilities = pointer (1) | keyboard (2)
        self.event(id, 0, vec![A::Uint(1 | 2)])?;
        if version >= 2 {
            self.event(id, 1, vec![string("seat0")])?;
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
                let kbd = m.new_id(0)?;
                self.child(kbd, &t::WL_KEYBOARD, id, State::Other)?;
                self.seat.keyboards.push(kbd);
                let size = self.hub.keymap.size;
                let hub = self.hub.clone();
                self.event_fd(kbd, 0, || {
                    let fd = hub.keymap.file.kernel_clone().map_err(|e| memory(format!("keymap clone: errno {e}")))?;
                    Ok(vec![A::Uint(t::WlKeyboardKeymapFormat::XkbV1 as u32), A::Fd(fd), A::Uint(size)])
                })?;
                if self.decoder.objects().get(kbd).is_some_and(|o| o.version >= 4) {
                    self.event(kbd, 5, vec![A::Int(REPEAT_RATE), A::Int(REPEAT_DELAY)])?;
                }
                if let Some(sid) = self.seat.keyboard_focus
                    && self.decoder.objects().get(sid).is_some()
                {
                    let enter_serial = self.serial.next_serial();
                    self.event(kbd, 1, vec![A::Uint(enter_serial), A::Object(sid), A::Array(Vec::new())])?;
                    let mod_serial = self.serial.next_serial();
                    let (depressed, locked) = self.seat.last_mods;
                    self.event(
                        kbd,
                        4,
                        vec![A::Uint(mod_serial), A::Uint(depressed), A::Uint(0), A::Uint(locked), A::Uint(0)],
                    )?;
                }
            }
            ("wl_seat", "get_touch") => {
                return Err(error(
                    "wl_seat",
                    id,
                    0, // wl_seat.error.missing_capability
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
                let _serial = m.uint(0)?;
                let surface = m.object(1)?;
                let (_hx, _hy) = (m.int(2)?, m.int(3)?);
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
        if keyboards.is_empty() || self.decoder.objects().get(sid).is_none() {
            return Ok(());
        }
        let enter_serial = self.serial.next_serial();
        let mod_serial = self.serial.next_serial();
        let (depressed, locked) = self.seat.last_mods;
        for kbd in keyboards {
            self.event(kbd, 1, vec![A::Uint(enter_serial), A::Object(sid), A::Array(Vec::new())])?;
            self.event(kbd, 4, vec![A::Uint(mod_serial), A::Uint(depressed), A::Uint(0), A::Uint(locked), A::Uint(0)])?;
        }
        Ok(())
    }

    pub(super) fn seat_keyboard_leave(&mut self, sid: u32) -> Result<()> {
        if self.seat.keyboard_focus != Some(sid) {
            return Ok(());
        }
        self.seat.keyboard_focus = None;
        self.seat.pressed_keys.clear();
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
        if self.seat.keyboard_focus != Some(sid) {
            self.seat_keyboard_enter(sid)?;
        }
        let Some(ev) = keymap::evdev(ke.code) else {
            return Ok(());
        };
        let state = match ke.action {
            KeyAction::Press { .. } => {
                // Drop hardware typematic repeats; clients repeat from repeat_info.
                if self.seat.pressed_keys.contains(&ke.code) {
                    return Ok(());
                }
                self.seat.pressed_keys.push(ke.code);
                t::WlKeyboardKeyState::Pressed as u32
            }
            KeyAction::Release => {
                if let Some(at) = self.seat.pressed_keys.iter().position(|&c| c == ke.code) {
                    self.seat.pressed_keys.swap_remove(at);
                } else {
                    return Ok(());
                }
                t::WlKeyboardKeyState::Released as u32
            }
        };
        let keyboards = self.seat.keyboards.clone();
        let time = now_ms();
        if !keyboards.is_empty() {
            let serial = self.serial.next_serial();
            for &kbd in &keyboards {
                self.event(kbd, 3, vec![A::Uint(serial), A::Uint(time), A::Uint(ev), A::Uint(state)])?;
            }
        }
        let logo = self.seat.pressed_keys.contains(&KeyCode::LWin) || self.seat.pressed_keys.contains(&KeyCode::RWin);
        let mods = keymap::xkb_modifiers(ke.mods, logo, self.hub.keymap.has_altgr);
        if mods != self.seat.last_mods {
            self.seat.last_mods = mods;
            if !keyboards.is_empty() {
                let mod_serial = self.serial.next_serial();
                for kbd in keyboards {
                    self.event(
                        kbd,
                        4,
                        vec![A::Uint(mod_serial), A::Uint(mods.0), A::Uint(0), A::Uint(mods.1), A::Uint(0)],
                    )?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn seat_pointer_enter(&mut self, sid: u32, x: i32, y: i32) -> Result<()> {
        if let Some((old, _, _)) = self.seat.pointer_focus {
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
        let (fx, fy) = (to_fixed(x), to_fixed(y));
        for ptr in pointers {
            self.event(ptr, 0, vec![A::Uint(serial), A::Object(sid), A::Fixed(fx), A::Fixed(fy)])?;
            self.pointer_frame(ptr)?;
        }
        Ok(())
    }

    pub(super) fn seat_pointer_leave(&mut self, sid: u32) -> Result<()> {
        if self.seat.pointer_focus.map(|(s, _, _)| s) != Some(sid) {
            return Ok(());
        }
        self.seat.pointer_focus = None;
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
        if self.seat.pointer_focus.map(|(s, _, _)| s) != Some(sid) {
            self.seat_pointer_enter(sid, x, y)?;
        } else {
            self.seat.pointer_focus = Some((sid, x, y));
        }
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
        if self.seat.pointer_focus.map(|(s, _, _)| s) != Some(sid) {
            self.seat_pointer_enter(sid, x, y)?;
        } else {
            self.seat.pointer_focus = Some((sid, x, y));
        }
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
    fn inject_stroke(&mut self, sid: u32, stroke: KeyStroke) -> Result<()> {
        if self.seat.keyboard_focus != Some(sid) {
            self.seat_keyboard_enter(sid)?;
        }
        let Some(ev) = keymap::evdev(stroke.code) else {
            return Ok(());
        };
        let keyboards = self.seat.keyboards.clone();
        if keyboards.is_empty() {
            return Ok(());
        }
        let time = now_ms();
        let (base_depressed, locked) = self.seat.last_mods;
        let want_depressed = base_depressed | stroke.mods.xkb_depressed(self.hub.keymap.has_altgr);
        let mod_keys = stroke.mods.keys();

        for code in mod_keys.into_iter().flatten() {
            if let Some(mev) = keymap::evdev(code) {
                let serial = self.serial.next_serial();
                for &kbd in &keyboards {
                    self.event(
                        kbd,
                        3,
                        vec![
                            A::Uint(serial),
                            A::Uint(time),
                            A::Uint(mev),
                            A::Uint(t::WlKeyboardKeyState::Pressed as u32),
                        ],
                    )?;
                }
            }
        }
        if want_depressed != base_depressed {
            let mod_serial = self.serial.next_serial();
            for &kbd in &keyboards {
                self.event(
                    kbd,
                    4,
                    vec![A::Uint(mod_serial), A::Uint(want_depressed), A::Uint(0), A::Uint(locked), A::Uint(0)],
                )?;
            }
        }

        let press_serial = self.serial.next_serial();
        let release_serial = self.serial.next_serial();
        for &kbd in &keyboards {
            self.event(
                kbd,
                3,
                vec![A::Uint(press_serial), A::Uint(time), A::Uint(ev), A::Uint(t::WlKeyboardKeyState::Pressed as u32)],
            )?;
            self.event(
                kbd,
                3,
                vec![
                    A::Uint(release_serial),
                    A::Uint(time),
                    A::Uint(ev),
                    A::Uint(t::WlKeyboardKeyState::Released as u32),
                ],
            )?;
        }

        for code in mod_keys.into_iter().rev().flatten() {
            if let Some(mev) = keymap::evdev(code) {
                let serial = self.serial.next_serial();
                for &kbd in &keyboards {
                    self.event(
                        kbd,
                        3,
                        vec![
                            A::Uint(serial),
                            A::Uint(time),
                            A::Uint(mev),
                            A::Uint(t::WlKeyboardKeyState::Released as u32),
                        ],
                    )?;
                }
            }
        }
        if want_depressed != base_depressed {
            let mod_serial = self.serial.next_serial();
            for &kbd in &keyboards {
                self.event(
                    kbd,
                    4,
                    vec![A::Uint(mod_serial), A::Uint(base_depressed), A::Uint(0), A::Uint(locked), A::Uint(0)],
                )?;
            }
        }
        self.flush()
    }

    /// Handle `ui invoke <surface> type <text>`.
    pub(super) fn surface_type(&mut self, sid: u32, s: &Surface, text: &str) -> Result<Served> {
        if !s.focused {
            return Ok(Served::Failed(String::from("not focused")));
        }
        let layout = self.hub.keymap.layout;
        let mut strokes = Vec::with_capacity(text.chars().count());
        for ch in text.chars() {
            let Some(stroke) = keymap::char_stroke(layout, ch) else {
                return Ok(Served::Failed(format!("cannot type '{ch}' in layout {layout}")));
            };
            strokes.push(stroke);
        }
        for stroke in strokes {
            self.inject_stroke(sid, stroke)?;
        }
        Ok(surface_row(s))
    }

    /// Handle `ui invoke <surface> key <name>`.
    pub(super) fn surface_key(&mut self, sid: u32, s: &Surface, name: &str) -> Result<Served> {
        if !s.focused {
            return Ok(Served::Failed(String::from("not focused")));
        }
        let Some(stroke) = keymap::named_key(self.hub.keymap.layout, name) else {
            return Ok(Served::Error(InvokeError::Arguments));
        };
        self.inject_stroke(sid, stroke)?;
        Ok(surface_row(s))
    }
}

fn surface_row(s: &Surface) -> Served {
    match s.mapped.as_ref().and_then(|m| m.handle.published_node(s.node.get())) {
        Some((depth, node)) => Served::Row { depth, node },
        None => Served::Error(InvokeError::NoNode),
    }
}
