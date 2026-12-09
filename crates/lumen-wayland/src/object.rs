//! Sparse, bounded object storage. Client-chosen IDs need not be dense in memory.

use crate::{
    MAX_OBJECTS, WireError,
    protocol::{Direction, Interface, MessageSpec},
    tables,
};
use alloc::vec::Vec;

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
    Reserved,
    Live(Object),
    Retired,
}
#[derive(Clone, Copy, Debug)]
struct Slot {
    id: u32,
    state: State,
}

/// Includes ID 1 (wl_display v1). Reserved and retired IDs occupy slots until
/// bound or acknowledged, so delaying delete_id cannot grow memory indefinitely.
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
        slots.push(Slot { id: 1, state: State::Live(Object { id: 1, interface: &tables::WL_DISPLAY, version: 1 }) });
        Self { slots, client_high: 1, server_high: SERVER_ID_START - 1 }
    }
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
    pub fn high_water(&self) -> u32 {
        self.client_high
    }
    pub fn get(&self, id: u32) -> Option<Object> {
        self.slots.iter().find_map(|slot| match slot.state {
            State::Live(object) if slot.id == id => Some(object),
            _ => None,
        })
    }
    pub fn check_new_id(&self, id: u32, direction: Direction) -> Result<(), MapError> {
        let high = match direction {
            Direction::Request if (1..SERVER_ID_START).contains(&id) => self.client_high,
            Direction::Event if id >= SERVER_ID_START => self.server_high,
            _ => return Err(MapError::InvalidId),
        };
        if id > high.saturating_add(1) || self.slots.iter().any(|slot| slot.id == id) {
            return Err(MapError::InvalidId);
        }
        if self.slots.len() == MAX_OBJECTS {
            return Err(MapError::NoMemory);
        }
        Ok(())
    }
    pub(crate) fn reserve(&mut self, id: u32, direction: Direction) -> Result<(), MapError> {
        self.check_new_id(id, direction)?;
        self.slots.push(Slot { id, state: State::Reserved });
        if id < SERVER_ID_START {
            self.client_high = self.client_high.max(id);
        } else {
            self.server_high = self.server_high.max(id);
        }
        Ok(())
    }
    /// Bind a reserved new_id, or insert a valid fresh ID. Version zero and
    /// versions above the protocol's maximum are refused without changing state.
    pub fn insert(&mut self, id: u32, interface: &'static Interface, version: u32) -> Result<(), MapError> {
        if version == 0 || version > interface.version {
            return Err(MapError::InvalidVersion);
        }
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.id == id) {
            if !matches!(slot.state, State::Reserved) {
                return Err(MapError::InvalidId);
            }
            slot.state = State::Live(Object { id, interface, version });
            return Ok(());
        }
        let direction = if id < SERVER_ID_START { Direction::Request } else { Direction::Event };
        self.reserve(id, direction)?;
        // reserve just appended this slot.
        if let Some(slot) = self.slots.last_mut() {
            slot.state = State::Live(Object { id, interface, version });
        }
        Ok(())
    }
    /// Child versions inherit the binding, capped by the child's own interface.
    /// Dynamic registry binds must instead use insert with the requested version.
    pub fn insert_child(&mut self, id: u32, interface: &'static Interface, parent: u32) -> Result<(), MapError> {
        let parent = self.get(parent).ok_or(MapError::InvalidId)?;
        self.insert(id, interface, parent.version.min(interface.version))
    }
    /// Retire after a destructor or callback done; this does not yet permit reuse.
    pub fn destroy(&mut self, id: u32) -> Result<(), MapError> {
        if id == 1 {
            return Err(MapError::InvalidId);
        }
        let slot = self.slots.iter_mut().find(|s| s.id == id).ok_or(MapError::InvalidId)?;
        if !matches!(slot.state, State::Live(_)) {
            return Err(MapError::InvalidId);
        }
        slot.state = State::Retired;
        Ok(())
    }
    /// Call only after delete_id has been sent for this client ID. Server-created
    /// IDs have no delete_id event; release their retired slot at destruction.
    pub fn delete_id_sent(&mut self, id: u32) -> Result<(), MapError> {
        let index = self
            .slots
            .iter()
            .position(|s| s.id == id && matches!(s.state, State::Retired))
            .ok_or(MapError::InvalidId)?;
        self.slots.swap_remove(index);
        Ok(())
    }
}
