//! Bounded Wayland framing, object lifetimes and surface arithmetic.
//!
//! No kernel types or I/O live here. Descriptor tokens are owned and generic;
//! dropping a decoder, message or encoder drops every token it still owns.
//! Callers must dispatch each decoded message before decoding the next one,
//! bind its reserved IDs, and release client IDs through Encoder::delete_id.
//! Server IDs are freed immediately through ObjectMap::destroy.
//! Codec storage is about 200 KiB per client (roughly 228 KiB including frame
//! metadata, plus descriptor tokens and transient message arguments).
//! All large buffers are heap allocated; protocol limits are checked before growth.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod composition;
pub mod damage;
pub mod error;
pub mod keymap;
pub mod object;
pub mod protocol;
pub mod shm;
#[rustfmt::skip]
pub mod tables;
pub mod transform;
mod wire;
#[rustfmt::skip]
mod char_tables;

pub use error::{EncodeError, ProtocolError, WireError};
pub use object::{MapError, Object, ObjectMap, SLOT_TABLE_BYTES};
pub use wire::{Argument, Decoder, Encoder, Message};

/// Maximum frame bytes: libwayland's WL_BUFFER_DEFAULT_MAX_SIZE.
pub const MAX_MESSAGE: usize = 4096;
/// Occupied slots per client, including reserved and retired IDs (W1).
// Lumen departs (ARCHITECTURE §11 W1): 4096 slots instead of WL_MAP_MAX_OBJECTS.
pub const MAX_OBJECTS: usize = 4096;
/// Rights per receive/send batch: libwayland MAX_FDS_OUT; excess receive closes without an event.
pub const MAX_RECEIVE_FDS: usize = 28;
/// Decoder queue cap (NoMemory) and unsent encoder fd cap (Backlog).
/// Already-sent rights do not count: as in libwayland, a slow reader can hold
/// more while frames remain incomplete. W2 separately enforces its held-fd budget.
pub const MAX_FDS: usize = 64;
/// Unsent byte budget per client (64 KiB), from ARCHITECTURE §11 W1.
pub const MAX_OUTGOING: usize = 64 * 1024;
/// Sanitised title/app-id byte cap, from ARCHITECTURE §11 W1.
pub const MAX_TEXT: usize = 256;

/// A per-client sequence. Wraparound, including zero, is intentional.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Serial(u32);
impl Serial {
    /// Start after last: new(5).next_serial() returns 6.
    pub const fn new(last: u32) -> Self {
        Self(last)
    }
    pub const fn last(self) -> u32 {
        self.0
    }
    pub fn next_serial(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidText;

/// Validate the whole string, replace controls, bidi controls and zero-width
/// characters, then cut to 256 UTF-8 bytes without splitting a character.
/// Applies to titles and application IDs.
pub fn sanitize_text(bytes: &[u8]) -> Result<alloc::string::String, InvalidText> {
    // Lumen departs (ARCHITECTURE §11 W1): UTF-8, text replacement and a 256-byte cap.
    let text = core::str::from_utf8(bytes).map_err(|_| InvalidText)?;
    let mut result = alloc::string::String::with_capacity(MAX_TEXT);
    for c in text.chars() {
        let c = if is_unsafe_text_char(c) { '\u{fffd}' } else { c };
        if result.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        result.push(c);
    }
    Ok(result)
}

/// Characters unsafe in a single displayed title, app id or log field.
pub fn is_unsafe_text_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}
