use crate::{
    MAX_FDS, MAX_MESSAGE, MAX_OUTGOING, MAX_RECEIVE_FDS, MapError, Object, ObjectMap, WireError,
    protocol::{ArgType, Direction},
    sanitize_text,
};
use alloc::{collections::VecDeque, vec::Vec};

/// Fixed is the signed 24.8 wire representation, without floating point.
/// Strings exclude the terminating NUL; None is the nullable wire value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Argument<F = u32> {
    Int(i32),
    Uint(u32),
    Fixed(i32),
    String(Option<Vec<u8>>),
    Object(u32),
    NewId(u32),
    Array(Vec<u8>),
    Fd(F),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message<F = u32> {
    pub object: Object,
    pub opcode: u16,
    pub args: Vec<Argument<F>>,
}

/// One bounded partial frame and a FIFO of owned descriptor tokens. next takes
/// *fresh* bytes through a cursor, advances it, and drains a single receive's
/// descriptor queue. Remaining cursor bytes must be passed again (with an empty
/// receive queue). Dispatch/bind the returned message before calling next again.
/// A complete frame lacking an fd is an error, not a request to wait for an fd.
/// After any error this decoder is terminal and releases queued descriptors.
#[derive(Debug)]
pub struct Decoder<F = u32> {
    objects: ObjectMap,
    direction: Direction,
    bytes: Vec<u8>,
    fds: VecDeque<F>,
    failure: Option<WireError>,
}
impl<F> Default for Decoder<F> {
    fn default() -> Self {
        Self::new()
    }
}
impl<F> Decoder<F> {
    pub fn new() -> Self {
        Self::with_direction(Direction::Request)
    }
    /// Event decoding is useful for host clients and protocol round trips.
    pub fn with_direction(direction: Direction) -> Self {
        Self {
            objects: ObjectMap::new(),
            direction,
            bytes: Vec::with_capacity(MAX_MESSAGE),
            fds: VecDeque::with_capacity(MAX_FDS),
            failure: None,
        }
    }
    pub fn objects(&self) -> &ObjectMap {
        &self.objects
    }
    pub fn objects_mut(&mut self) -> &mut ObjectMap {
        &mut self.objects
    }
    pub fn buffered_bytes(&self) -> usize {
        self.bytes.len()
    }
    pub fn queued_fds(&self) -> usize {
        self.fds.len()
    }

    pub fn next(&mut self, bytes: &mut &[u8], fds: &mut VecDeque<F>) -> Result<Option<Message<F>>, WireError> {
        let result = self.receive(bytes, fds);
        if let Err(error) = &result {
            self.failure = Some(error.clone());
            self.bytes.clear();
            self.fds.clear();
            fds.clear();
        }
        result
    }

    fn receive(&mut self, bytes: &mut &[u8], fds: &mut VecDeque<F>) -> Result<Option<Message<F>>, WireError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        if fds.len() > MAX_RECEIVE_FDS {
            return Err(WireError::TooManyDescriptors);
        }
        if fds.len() > MAX_FDS - self.fds.len() {
            return Err(WireError::NoMemory);
        }
        self.fds.extend(fds.drain(..));
        self.fill(bytes, 8);
        if self.bytes.len() < 8 {
            return Ok(None);
        }
        let id = word(&self.bytes[..4]);
        let header = word(&self.bytes[4..8]);
        let size = (header >> 16) as usize;
        let opcode = header as u16;
        if size > MAX_MESSAGE {
            return Err(WireError::OversizedMessage);
        }
        self.fill(bytes, size.max(8));
        if self.bytes.len() < size {
            return Ok(None);
        }
        // libwayland: object, opcode, since, then demarshalling arguments.
        let object = self.objects.get(id).ok_or(WireError::InvalidObject(id))?;
        let spec = object.message(self.direction, opcode)?;
        let invalid = || WireError::arguments(object, spec);
        if size < 8 || !size.is_multiple_of(4) {
            return Err(invalid());
        }
        let mut input = &self.bytes[8..size];
        let mut args = Vec::with_capacity(spec.args.len());
        for arg in spec.args {
            let value = match arg.kind {
                ArgType::Fd => Argument::Fd(self.fds.pop_front().ok_or_else(invalid)?),
                ArgType::Int => Argument::Int(take_word(&mut input).ok_or_else(invalid)? as i32),
                ArgType::Uint => Argument::Uint(take_word(&mut input).ok_or_else(invalid)?),
                ArgType::Fixed => Argument::Fixed(take_word(&mut input).ok_or_else(invalid)? as i32),
                ArgType::String | ArgType::Array => {
                    let len = take_word(&mut input).ok_or_else(invalid)? as usize;
                    let padded = len.checked_add(3).ok_or_else(invalid)? & !3;
                    let data = input.get(..len).ok_or_else(invalid)?;
                    input = input.get(padded..).ok_or_else(invalid)?;
                    if arg.kind == ArgType::Array {
                        Argument::Array(data.to_vec())
                    } else if len == 0 {
                        if !arg.nullable {
                            return Err(invalid());
                        }
                        Argument::String(None)
                    } else {
                        if data.last() != Some(&0) {
                            return Err(invalid());
                        }
                        // libwayland exposes C strings: bytes after an embedded NUL are ignored.
                        let text = &data[..data.iter().position(|b| *b == 0).ok_or_else(invalid)?];
                        let text = if object.interface.name == "xdg_toplevel"
                            && matches!(spec.name, "set_title" | "set_app_id")
                        {
                            sanitize_text(text).map_err(|_| invalid())?.into_bytes()
                        } else {
                            text.to_vec()
                        };
                        Argument::String(Some(text))
                    }
                }
                ArgType::Object => {
                    let id = take_word(&mut input).ok_or_else(invalid)?;
                    if id == 0 {
                        if !arg.nullable {
                            return Err(invalid());
                        }
                    } else {
                        let target = self.objects.get(id).ok_or_else(invalid)?;
                        if arg.interface.is_some_and(|name| name != target.interface.name) {
                            return Err(invalid());
                        }
                    }
                    Argument::Object(id)
                }
                ArgType::NewId => {
                    let id = take_word(&mut input).ok_or_else(invalid)?;
                    self.objects.reserve(id, self.direction).map_err(|error| match error {
                        MapError::NoMemory => WireError::NoMemory,
                        _ => invalid(),
                    })?;
                    Argument::NewId(id)
                }
            };
            args.push(value);
        }
        // As libwayland does, consume the whole advertised frame, including any
        // trailing words. Strings/arrays need not have zero-filled padding.
        self.bytes.clear();
        Ok(Some(Message { object, opcode, args }))
    }

    fn fill(&mut self, input: &mut &[u8], target: usize) {
        let count = target.saturating_sub(self.bytes.len()).min(input.len());
        self.bytes.extend_from_slice(&input[..count]);
        *input = &input[count..];
    }

    /// Signal EOF explicitly; a partial stream cannot remain pending forever.
    pub fn finish(&mut self) -> Result<(), WireError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        if self.bytes.is_empty() && self.fds.is_empty() {
            return Ok(());
        }
        self.bytes.clear();
        self.fds.clear();
        self.failure = Some(WireError::Truncated);
        Err(WireError::Truncated)
    }
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
fn take_word(bytes: &mut &[u8]) -> Option<u32> {
    let value = word(bytes.get(..4)?);
    *bytes = &bytes[4..];
    Some(value)
}

/// A bounded, transactional event queue. An unsuccessful encode leaves queued
/// bytes/fds unchanged and drops the supplied arguments. Events pass the version
/// gate before any bytes are queued. Use bytes()/fds() for a nonblocking send,
/// then consume_sent only for the bytes and rights actually accepted by it.
#[derive(Debug)]
pub struct Encoder<F = u32> {
    bytes: Vec<u8>,
    fds: VecDeque<F>,
}
impl<F> Default for Encoder<F> {
    fn default() -> Self {
        Self::new()
    }
}
impl<F> Encoder<F> {
    pub fn new() -> Self {
        Self { bytes: Vec::with_capacity(MAX_OUTGOING), fds: VecDeque::with_capacity(MAX_FDS) }
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Only the first MAX_RECEIVE_FDS may be attached to a single send.
    pub fn fds(&self) -> &VecDeque<F> {
        &self.fds
    }
    pub fn event(
        &mut self,
        objects: &ObjectMap,
        id: u32,
        opcode: u16,
        args: Vec<Argument<F>>,
    ) -> Result<(), WireError> {
        self.encode(objects, Direction::Event, id, opcode, args)
    }
    /// Host clients can encode requests with the same framing and type checks.
    pub fn request(
        &mut self,
        objects: &ObjectMap,
        id: u32,
        opcode: u16,
        args: Vec<Argument<F>>,
    ) -> Result<(), WireError> {
        self.encode(objects, Direction::Request, id, opcode, args)
    }
    fn encode(
        &mut self,
        objects: &ObjectMap,
        direction: Direction,
        id: u32,
        opcode: u16,
        args: Vec<Argument<F>>,
    ) -> Result<(), WireError> {
        let object = objects.get(id).ok_or(WireError::InvalidObject(id))?;
        let spec = object.message(direction, opcode)?;
        let invalid = || WireError::arguments(object, spec);
        if args.len() != spec.args.len() {
            return Err(invalid());
        }
        let mut size = 8usize;
        let mut fd_count = 0;
        for (arg, ty) in args.iter().zip(spec.args) {
            let len = match (arg, ty.kind) {
                (Argument::Int(_), ArgType::Int)
                | (Argument::Uint(_), ArgType::Uint)
                | (Argument::Fixed(_), ArgType::Fixed) => 4,
                (Argument::Object(id), ArgType::Object) => {
                    if *id == 0 {
                        if !ty.nullable {
                            return Err(invalid());
                        }
                    } else {
                        let target = objects.get(*id).ok_or_else(invalid)?;
                        if ty.interface.is_some_and(|name| name != target.interface.name) {
                            return Err(invalid());
                        }
                    }
                    4
                }
                (Argument::NewId(id), ArgType::NewId) => {
                    if *id == 0 {
                        return Err(invalid());
                    }
                    4
                }
                (Argument::String(None), ArgType::String) if ty.nullable => 4,
                (Argument::String(Some(text)), ArgType::String) => {
                    if text.contains(&0) {
                        return Err(invalid());
                    }
                    padded_length(text.len(), 1)?
                }
                (Argument::Array(data), ArgType::Array) => padded_length(data.len(), 0)?,
                (Argument::Fd(_), ArgType::Fd) => {
                    fd_count += 1;
                    0
                }
                _ => return Err(invalid()),
            };
            size = size.checked_add(len).ok_or(WireError::OversizedMessage)?;
            if size > MAX_MESSAGE {
                return Err(WireError::OversizedMessage);
            }
        }
        if size > MAX_OUTGOING - self.bytes.len() || fd_count > MAX_FDS - self.fds.len() {
            return Err(WireError::Backlog);
        }
        self.put(id);
        self.put(((size as u32) << 16) | u32::from(opcode));
        for arg in args {
            match arg {
                Argument::Int(n) | Argument::Fixed(n) => self.put(n as u32),
                Argument::Uint(n) | Argument::Object(n) | Argument::NewId(n) => self.put(n),
                Argument::String(None) => self.put(0),
                Argument::String(Some(text)) => {
                    self.put((text.len() + 1) as u32);
                    self.bytes.extend_from_slice(&text);
                    self.bytes.push(0);
                    self.pad(text.len() + 1);
                }
                Argument::Array(data) => {
                    self.put(data.len() as u32);
                    self.bytes.extend_from_slice(&data);
                    self.pad(data.len());
                }
                Argument::Fd(fd) => self.fds.push_back(fd),
            }
        }
        Ok(())
    }
    fn put(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }
    fn pad(&mut self, length: usize) {
        // A prior partial send can leave an unaligned queue head. Padding is
        // relative to this argument, never to the current queue length.
        for _ in 0..((4 - length % 4) % 4) {
            self.bytes.push(0);
        }
    }
    /// Invalid acknowledgements leave both queues unchanged. Partial byte sends
    /// can deliver all attached fds: do not attach those fds again on retry.
    pub fn consume_sent(&mut self, bytes: usize, fds: usize) -> bool {
        if bytes > self.bytes.len() || fds > self.fds.len() || fds > MAX_RECEIVE_FDS || (bytes == 0 && fds != 0) {
            return false;
        }
        self.bytes.drain(..bytes);
        self.fds.drain(..fds);
        true
    }
}

fn padded_length(len: usize, terminator: usize) -> Result<usize, WireError> {
    // Includes the four-byte length word; cap before allocation or integer casts.
    if len > MAX_MESSAGE {
        return Err(WireError::OversizedMessage);
    }
    Ok(4 + ((len + terminator + 3) & !3))
}
