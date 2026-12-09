//! Wire failures and their wl_display.error payloads.

use crate::{object::Object, protocol::MessageSpec};
use alloc::{format, string::String};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    InvalidObject(u32),
    InvalidMethod {
        object: Object,
        opcode: u16,
    },
    Version {
        object: Object,
        opcode: u16,
        since: u32,
    },
    InvalidArguments {
        object: Object,
        request: &'static str,
    },
    NoMemory,
    Shm {
        pool_id: u32,
        error: crate::shm::LayoutError,
    },
    Surface {
        surface_id: u32,
        error: crate::transform::TransformError,
    },
    OversizedMessage,
    TooManyDescriptors,
    Backlog,
    /// EOF in a partial frame, or with unconsumed descriptors.
    Truncated,
}

/// Payload of wl_display.error, including the interface of its object argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    pub interface: &'static str,
    pub object_id: u32,
    pub code: u32,
    pub message: String,
}

impl WireError {
    pub(crate) fn arguments(object: Object, spec: &MessageSpec) -> Self {
        Self::InvalidArguments { object, request: spec.name }
    }

    /// None means close without an error event. A Version from an attempted
    /// outgoing event is a server programming error; do not post it to a client.
    pub fn protocol_error(&self) -> Option<ProtocolError> {
        let (code, message) = match self {
            Self::Shm { pool_id, error } => return Some(error.protocol_error(*pool_id)),
            Self::Surface { surface_id, error } => return Some(error.protocol_error(*surface_id)),
            Self::InvalidObject(id) => (0, format!("invalid object {id}")),
            Self::InvalidMethod { object, opcode } => {
                (1, format!("invalid method {opcode}, object {}#{}", object.interface.name, object.id))
            }
            Self::Version { object, opcode, since } => (
                1,
                format!(
                    "invalid method {opcode} (since {} < {since}), object {}#{}",
                    object.version, object.interface.name, object.id
                ),
            ),
            Self::InvalidArguments { object, request } => {
                (1, format!("invalid arguments for {}#{}.{request}", object.interface.name, object.id))
            }
            Self::NoMemory => (2, String::from("no memory")),
            Self::OversizedMessage | Self::TooManyDescriptors | Self::Backlog | Self::Truncated => return None,
        };
        Some(ProtocolError { interface: "wl_display", object_id: 1, code, message })
    }
}
