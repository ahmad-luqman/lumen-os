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
    /// A caller's object-map operation failed without message context.
    Map(crate::MapError),
    OversizedMessage,
    TooManyDescriptors,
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

    pub fn close_reason(&self) -> Option<&'static str> {
        match self {
            Self::OversizedMessage => Some("oversized message"),
            Self::TooManyDescriptors => Some("too many descriptors"),
            Self::Truncated => Some("truncated message or unconsumed descriptors"),
            Self::Map(_) => Some("invalid object-map operation"),
            _ => None,
        }
    }

    /// None means close without an error event; close_reason gives the log reason.
    pub fn protocol_error(&self) -> Option<ProtocolError> {
        let (code, message) = match self {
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
            Self::OversizedMessage | Self::TooManyDescriptors | Self::Map(_) | Self::Truncated => return None,
        };
        Some(ProtocolError { interface: "wl_display", object_id: 1, code, message })
    }
}

/// Encoding failures are local: log a Bug and close the client, never post it
/// as a protocol error. Backlog means the client is not reading fast enough.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodeError {
    Backlog,
    Bug(WireError),
}
impl EncodeError {
    pub fn close_reason(&self) -> &'static str {
        match self {
            Self::Backlog => "not reading",
            Self::Bug(_) => "encoder bug",
        }
    }
}
impl From<WireError> for EncodeError {
    fn from(error: WireError) -> Self {
        Self::Bug(error)
    }
}
impl From<crate::MapError> for WireError {
    fn from(error: crate::MapError) -> Self {
        match error {
            crate::MapError::NoMemory => Self::NoMemory,
            _ => Self::Map(error),
        }
    }
}
