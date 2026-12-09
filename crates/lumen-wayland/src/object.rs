//! Sparse, bounded object storage. Client-chosen IDs need not be dense in memory.

use crate::{
    MAX_OBJECTS, WireError,
    protocol::{ArgSpec, Direction, Interface, MessageSpec},
    tables,
};
use alloc::vec::Vec;

pub(crate) const DISPLAY_ID: u32 = 1;

/// First server-created object ID, from the Wayland wire ID partition.
pub const SERVER_ID_START: u32 = 0xff00_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    pub id: u32,
    pub interface: &'static Interface,
    pub version: u32,
}

impl Object {
    /// This is also the encoder's version gate: it runs before encoding arguments.
    pub fn message(self, direction: Direction, opcode: u16) -> Result<&'static MessageSpec, WireError> {
        let spec = self
            .interface
            .messages(direction)
            .get(usize::from(opcode))
            .ok_or(WireError::InvalidMethod { object: self, opcode })?;
        if spec.since > self.version {
            return Err(WireError::Version { object: self, opcode, since: spec.since });
        }
        // Deliberately event-only: neither pinned XML has deprecated requests,
        // and the generator rejects them rather than silently extending this gate.
        if direction == Direction::Event && spec.deprecated_since.is_some_and(|v| self.version >= v) {
            return Err(WireError::InvalidMethod { object: self, opcode });
        }
        Ok(spec)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    InvalidId,
    InvalidVersion,
    NoMemory,
}

#[derive(Clone, Copy, Debug)]
enum State {
    Reserved(Option<&'static str>),
    Live(Object),
    Retired,
}
#[derive(Clone, Copy, Debug)]
struct Slot {
    id: u32,
    state: State,
}

/// Bytes preallocated for the bounded slot table, independent of its occupancy.
pub const SLOT_TABLE_BYTES: usize = MAX_OBJECTS * core::mem::size_of::<Slot>();

/// Includes ID 1 (wl_display v1). Unbound reserved slots are held until disconnect;
/// retired client IDs occupy slots until Encoder::delete_id queues their release.
/// Any free client ID up to high_water + 1 is accepted, including the client's
/// usual LIFO reuse. The server does not dictate which free ID a client chooses.
#[derive(Debug)]
pub struct ObjectMap {
    slots: Vec<Slot>,
    client_high: u32,
    server_high: u32,
}

impl Default for ObjectMap {
    fn default() -> Self {
        Self::new()
    }
}
impl ObjectMap {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_OBJECTS);
        slots.push(Slot {
            id: DISPLAY_ID,
            state: State::Live(Object { id: DISPLAY_ID, interface: &tables::WL_DISPLAY, version: 1 }),
        });
        Self { slots, client_high: DISPLAY_ID, server_high: SERVER_ID_START - 1 }
    }
    /// Counts display, live, reserved and retired slots.
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    /// Always false: the display slot cannot be destroyed.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
    pub fn high_water(&self) -> u32 {
        self.client_high
    }
    pub fn get(&self, id: u32) -> Option<Object> {
        let index = self.index(id).ok()?;
        match self.slots[index].state {
            State::Live(object) => Some(object),
            _ => None,
        }
    }
    fn index(&self, id: u32) -> Result<usize, usize> {
        self.slots.binary_search_by_key(&id, |slot| slot.id)
    }
    pub(crate) fn check_object_arg(&self, id: u32, arg: &ArgSpec) -> bool {
        if id == 0 {
            return arg.nullable;
        }
        self.get(id).is_some_and(|object| arg.interface.is_none_or(|name| name == object.interface.name))
    }
    /// Validate a fresh ID without reserving it: the direction selects the client
    /// or server range, the ID must be free and at most high_water + 1, and a slot
    /// must remain. Reserved and retired IDs are occupied and cannot pass.
    pub fn check_new_id(&self, id: u32, direction: Direction) -> Result<(), MapError> {
        let high = match direction {
            Direction::Request if (DISPLAY_ID..SERVER_ID_START).contains(&id) => self.client_high,
            Direction::Event if id >= SERVER_ID_START => self.server_high,
            _ => return Err(MapError::InvalidId),
        };
        if id > high.saturating_add(1) || self.index(id).is_ok() {
            return Err(MapError::InvalidId);
        }
        if self.slots.len() == MAX_OBJECTS {
            return Err(MapError::NoMemory);
        }
        Ok(())
    }
    pub(crate) fn reserve(
        &mut self,
        id: u32,
        direction: Direction,
        interface: Option<&'static str>,
    ) -> Result<usize, MapError> {
        self.check_new_id(id, direction)?;
        let index = self.index(id).unwrap_err();
        self.slots.insert(index, Slot { id, state: State::Reserved(interface) });
        if id < SERVER_ID_START {
            self.client_high = self.client_high.max(id);
        } else {
            self.server_high = self.server_high.max(id);
        }
        Ok(index)
    }
    /// Bind a reserved new_id, or validate and insert a fresh ID in its ID range.
    /// Typed reservations require the same interface; untyped registry binds may
    /// select any interface. Live and retired IDs cannot be rebound. Version zero
    /// and versions above the interface maximum fail without changing the map.
    pub fn insert(&mut self, id: u32, interface: &'static Interface, version: u32) -> Result<(), MapError> {
        if version == 0 || version > interface.version {
            return Err(MapError::InvalidVersion);
        }
        let index = match self.index(id) {
            Ok(index) => {
                match self.slots[index].state {
                    State::Reserved(expected) if expected.is_none_or(|name| name == interface.name) => {}
                    _ => return Err(MapError::InvalidId),
                }
                index
            }
            Err(_) => {
                let direction = if id < SERVER_ID_START { Direction::Request } else { Direction::Event };
                self.reserve(id, direction, Some(interface.name))?
            }
        };
        self.slots[index].state = State::Live(Object { id, interface, version });
        Ok(())
    }
    /// Allocate and bind the lowest free server ID, or advance its high-water mark.
    pub fn new_server_id(&mut self, interface: &'static Interface, version: u32) -> Result<u32, MapError> {
        let mut id = SERVER_ID_START;
        let start = self.slots.partition_point(|slot| slot.id < SERVER_ID_START);
        for slot in &self.slots[start..] {
            if slot.id != id {
                break;
            }
            id = id.checked_add(1).ok_or(MapError::NoMemory)?;
        }
        self.insert(id, interface, version)?;
        Ok(id)
    }
    /// Child versions inherit the binding, capped by the child's own interface.
    /// Dynamic registry binds must instead use insert with the requested version.
    pub fn insert_child(&mut self, id: u32, interface: &'static Interface, parent: u32) -> Result<(), MapError> {
        let parent = self.get(parent).ok_or(MapError::InvalidId)?;
        self.insert(id, interface, parent.version.min(interface.version))
    }
    /// Retire a client object pending delete_id, or free a server ID immediately.
    /// Encoder::delete_id can also retire a live client object atomically.
    pub fn destroy(&mut self, id: u32) -> Result<(), MapError> {
        if id == DISPLAY_ID {
            return Err(MapError::InvalidId);
        }
        let index = self.index(id).map_err(|_| MapError::InvalidId)?;
        if !matches!(self.slots[index].state, State::Live(_)) {
            return Err(MapError::InvalidId);
        }
        if id >= SERVER_ID_START {
            self.slots.remove(index);
        } else {
            self.slots[index].state = State::Retired;
        }
        Ok(())
    }
    pub(crate) fn deletable(&self, id: u32) -> Result<(), MapError> {
        let index = self.index(id).map_err(|_| MapError::InvalidId)?;
        if !(DISPLAY_ID + 1..SERVER_ID_START).contains(&id) || matches!(self.slots[index].state, State::Reserved(_)) {
            return Err(MapError::InvalidId);
        }
        Ok(())
    }
    pub(crate) fn release(&mut self, id: u32) {
        // The encoder validated this slot before queuing delete_id.
        if let Ok(index) = self.index(id) {
            self.slots.remove(index);
        }
    }
}
