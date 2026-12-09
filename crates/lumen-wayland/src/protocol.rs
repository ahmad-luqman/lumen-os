//! Static protocol descriptions, including the expanded wire arguments of bind.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgType {
    Int,
    Uint,
    Fixed,
    String,
    Object,
    NewId,
    Array,
    Fd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgSpec {
    pub name: &'static str,
    pub kind: ArgType,
    pub nullable: bool,
    pub interface: Option<&'static str>,
    /// Qualified as interface.enum, including references within this interface.
    pub enumeration: Option<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MessageSpec {
    pub name: &'static str,
    /// libwayland signature: optional since prefix, then nullable flags and types.
    pub signature: &'static str,
    pub since: u32,
    /// Events are forbidden at or above this version. Intentionally event-only:
    /// the pinned XML has no deprecated requests; the generator rejects them.
    pub deprecated_since: Option<u32>,
    pub destructor: bool,
    pub args: &'static [ArgSpec],
}

#[derive(Debug, PartialEq, Eq)]
pub struct EnumEntry {
    pub name: &'static str,
    pub value: u32,
    /// Defaults to the containing enum's since version.
    pub since: u32,
}
#[derive(Debug, PartialEq, Eq)]
pub struct EnumSpec {
    pub name: &'static str,
    pub since: u32,
    pub bitfield: bool,
    pub entries: &'static [EnumEntry],
}
#[derive(Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: &'static str,
    pub version: u32,
    pub requests: &'static [MessageSpec],
    pub events: &'static [MessageSpec],
    pub enums: &'static [EnumSpec],
}

pub fn interface(name: &str) -> Option<&'static Interface> {
    crate::tables::INTERFACES.iter().copied().find(|interface| interface.name == name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Request,
    Event,
}

impl Interface {
    pub fn messages(&self, direction: Direction) -> &'static [MessageSpec] {
        match direction {
            Direction::Request => self.requests,
            Direction::Event => self.events,
        }
    }
}
