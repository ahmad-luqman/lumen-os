//! Bounded Wayland framing, object lifetimes and surface arithmetic.
//!
//! No kernel types or I/O live here. Descriptor tokens are owned and generic;
//! dropping a decoder, message or encoder drops every token it still owns.
//! Callers must dispatch each decoded message before decoding the next one,
//! bind its reserved IDs, and acknowledge destruction only after delete_id is sent.
//! All large buffers are heap allocated; protocol limits are checked before growth.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod damage;
pub mod error;
pub mod object;
pub mod protocol;
pub mod shm;
pub mod tables;
pub mod transform;
mod wire;

pub use error::{ProtocolError, WireError};
pub use object::{MapError, Object, ObjectMap};
pub use wire::{Argument, Decoder, Encoder, Message};

pub const MAX_MESSAGE: usize = 4096;
pub const MAX_OBJECTS: usize = 4096;
pub const MAX_RECEIVE_FDS: usize = 28;
pub const MAX_FDS: usize = 64;
pub const MAX_OUTGOING: usize = 64 * 1024;
pub const MAX_TEXT: usize = 256;

/// A per-client sequence. Wraparound, including zero, is intentional.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Serial(u32);
impl Serial {
    pub const fn new(last: u32) -> Self {
        Self(last)
    }
    pub fn next_serial(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidText;

/// Validate the whole string, replace controls, then cut the result to 256 UTF-8
/// bytes without splitting a character. Applies to titles and application IDs.
pub fn sanitize_text(bytes: &[u8]) -> Result<alloc::string::String, InvalidText> {
    let text = core::str::from_utf8(bytes).map_err(|_| InvalidText)?;
    let mut result = alloc::string::String::with_capacity(MAX_TEXT);
    for c in text.chars() {
        let c = if c.is_control() { '\u{fffd}' } else { c };
        if result.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        result.push(c);
    }
    Ok(result)
}
