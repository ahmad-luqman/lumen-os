use crate::{
    EncodeError, MAX_FDS, MAX_MESSAGE, MAX_OUTGOING, MAX_RECEIVE_FDS, MapError, Object, ObjectMap, WireError,
    object::DISPLAY_ID,
    protocol::{ArgType, Direction, MessageSpec},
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
    /// Placeholder left by Message::take_fd; cannot be encoded.
    TakenFd,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message<F = u32> {
    pub object: Object,
    pub opcode: u16,
    pub args: Vec<Argument<F>>,
    pub spec: &'static MessageSpec,
}

impl<F> Message<F> {
    fn invalid(&self) -> WireError {
        WireError::arguments(self.object, self.spec)
    }
    pub fn uint(&self, i: usize) -> Result<u32, WireError> {
        match self.args.get(i) {
            Some(Argument::Uint(n)) => Ok(*n),
            _ => Err(self.invalid()),
        }
    }
    pub fn int(&self, i: usize) -> Result<i32, WireError> {
        match self.args.get(i) {
            Some(Argument::Int(n)) => Ok(*n),
            _ => Err(self.invalid()),
        }
    }
    pub fn fixed(&self, i: usize) -> Result<i32, WireError> {
        match self.args.get(i) {
            Some(Argument::Fixed(n)) => Ok(*n),
            _ => Err(self.invalid()),
        }
    }
    pub fn object(&self, i: usize) -> Result<Option<u32>, WireError> {
        match self.args.get(i) {
            Some(Argument::Object(n)) => Ok(if *n == 0 { None } else { Some(*n) }),
            _ => Err(self.invalid()),
        }
    }
    pub fn new_id(&self, i: usize) -> Result<u32, WireError> {
        match self.args.get(i) {
            Some(Argument::NewId(n)) => Ok(*n),
            _ => Err(self.invalid()),
        }
    }
    pub fn string(&self, i: usize) -> Result<Option<&[u8]>, WireError> {
        match self.args.get(i) {
            Some(Argument::String(s)) => Ok(s.as_deref()),
            _ => Err(self.invalid()),
        }
    }
    pub fn array(&self, i: usize) -> Result<&[u8], WireError> {
        match self.args.get(i) {
            Some(Argument::Array(a)) => Ok(a),
            _ => Err(self.invalid()),
        }
    }
    /// Move out a descriptor without shifting subsequent argument indices.
    pub fn take_fd(&mut self, i: usize) -> Result<F, WireError> {
        if !matches!(self.args.get(i), Some(Argument::Fd(_))) {
            return Err(self.invalid());
        }
        match core::mem::replace(&mut self.args[i], Argument::TakenFd) {
            Argument::Fd(fd) => Ok(fd),
            _ => unreachable!("variant checked above"),
        }
    }
}

/// One bounded partial frame and a FIFO of owned descriptor tokens. next takes
/// *fresh* bytes through a cursor, advances it, and drains a single receive's
/// descriptor queue. Remaining cursor bytes must be passed again (with an empty
/// receive queue).
/// Ok(None) means the input cursor is used up. Titles and app IDs are already
/// sanitised. Dispatch each message before decoding the next: it may create an
/// object needed by that next message. Destructors do not change the map: the
/// caller destroys objects and queues delete_id with Encoder::delete_id.
/// On error, fd drops run Drop inside next (including the caller's queue): hold
/// no lock while calling it. The caller enforces the client-wide 64-fd budget,
/// including pools/buffers/attaches; this decoder counts only its own queue.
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
        // Lumen departs (ARCHITECTURE §11 W1): oversized frames close instead of stalling.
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
        // Lumen departs (ARCHITECTURE §11 W1): reject sizes not divisible by four.
        if size < 8 || !size.is_multiple_of(4) {
            return Err(invalid());
        }
        let mut input = &self.bytes[8..size];
        let mut args = Vec::with_capacity(spec.args.len());
        let text_arg = object.interface.name == "xdg_toplevel" && matches!(spec.name, "set_title" | "set_app_id");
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
                        let text = &data[..data.iter().position(|b| *b == 0).unwrap_or(len - 1)];
                        // Lumen departs (ARCHITECTURE §11 W1): only titles/app IDs use text rules.
                        let text = if text_arg {
                            sanitize_text(text).map_err(|_| invalid())?.into_bytes()
                        } else {
                            text.to_vec()
                        };
                        Argument::String(Some(text))
                    }
                }
                ArgType::Object => {
                    let id = take_word(&mut input).ok_or_else(invalid)?;
                    if !self.objects.check_object_arg(id, arg) {
                        return Err(invalid());
                    }
                    Argument::Object(id)
                }
                ArgType::NewId => {
                    let id = take_word(&mut input).ok_or_else(invalid)?;
                    self.objects.reserve(id, self.direction, arg.interface).map_err(|error| match error {
                        MapError::NoMemory => error.into(),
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
        Ok(Some(Message { object, opcode, args, spec }))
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

const FD_BITS: u32 = 7;
const DELETE_ID_EVENT: u16 = 1; // wl_display.delete_id

fn frame_end(frame: u32) -> usize {
    (frame >> FD_BITS) as usize
}
fn frame_fds(frame: u32) -> usize {
    (frame & ((1 << FD_BITS) - 1)) as usize
}

/// A bounded, transactional event queue. An unsuccessful encode leaves queued
/// bytes/fds unchanged and drops the supplied arguments. Events pass the version
/// gate before any bytes are queued. Use batch() for a nonblocking send,
/// then acknowledge it with consume_sent. Only unsent fds count toward MAX_FDS;
/// rights sent with a partial frame no longer count. As in libwayland, a slow
/// reader can hold more than MAX_FDS rights while their frames remain incomplete.
#[derive(Debug)]
pub struct Encoder<F = u32> {
    bytes: Vec<u8>,
    head: usize,
    fds: Vec<F>,
    // Packed absolute frame end (upper bits) and unsent fd count (FD_BITS low bits).
    // Ends are > head; compact rebases them. Their maximum is MAX_OUTGOING,
    // which fits above FD_BITS in u32. Counts are <= MAX_RECEIVE_FDS < 1 << FD_BITS,
    // checked before packing, and sum to fds.len(). Completed frames are removed.
    // At most ceil(unsent bytes / 8) frames (only the first may be partial),
    // bounded by MAX_OUTGOING / 8; each entry costs four bytes.
    frames: VecDeque<u32>,
}
impl<F> Default for Encoder<F> {
    fn default() -> Self {
        Self::new()
    }
}
impl<F> Encoder<F> {
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(MAX_OUTGOING),
            head: 0,
            fds: Vec::with_capacity(MAX_FDS),
            frames: VecDeque::with_capacity(MAX_OUTGOING / 8),
        }
    }
    /// Free bytes remaining before the outgoing backlog cap (`MAX_OUTGOING`).
    pub fn available_bytes(&self) -> usize {
        MAX_OUTGOING - (self.bytes.len() - self.head)
    }
    /// Longest prefix ending at a frame boundary with at most 28 unsent fds.
    /// A partially sent first frame contributes its remaining bytes and rights.
    pub fn batch(&self) -> (&[u8], &[F]) {
        // Lumen departs (ARCHITECTURE §11 W1): queue 64 fds but send frame-aligned
        // batches of at most 28, instead of libwayland's flush while marshalling.
        if self.fds.len() <= MAX_RECEIVE_FDS {
            return (&self.bytes[self.head..], &self.fds);
        }
        let mut end = self.head;
        let mut count = 0;
        for frame in &self.frames {
            let next = count + frame_fds(*frame);
            if next > MAX_RECEIVE_FDS {
                break;
            }
            end = frame_end(*frame);
            count = next;
        }
        (&self.bytes[self.head..end], &self.fds[..count])
    }
    /// Queue wl_display.delete_id and free a live or retired client ID atomically.
    /// Failure leaves both the map and queue unchanged. Server IDs use destroy.
    pub fn delete_id(&mut self, objects: &mut ObjectMap, id: u32) -> Result<(), EncodeError> {
        objects.deletable(id).map_err(WireError::from)?;
        self.event(objects, DISPLAY_ID, DELETE_ID_EVENT, alloc::vec![Argument::Uint(id)])?;
        objects.release(id);
        Ok(())
    }
    pub fn event(
        &mut self,
        objects: &ObjectMap,
        id: u32,
        opcode: u16,
        args: Vec<Argument<F>>,
    ) -> Result<(), EncodeError> {
        self.encode(objects, Direction::Event, id, opcode, args)
    }
    /// Host-client request framing and argument validation. New IDs must already
    /// be live in the sender's map; this does not reserve them in a receiver map.
    /// Text is encoded raw; the request decoder sanitises titles and app IDs.
    pub fn request(
        &mut self,
        objects: &ObjectMap,
        id: u32,
        opcode: u16,
        args: Vec<Argument<F>>,
    ) -> Result<(), EncodeError> {
        self.encode(objects, Direction::Request, id, opcode, args)
    }
    fn encode(
        &mut self,
        objects: &ObjectMap,
        direction: Direction,
        id: u32,
        opcode: u16,
        args: Vec<Argument<F>>,
    ) -> Result<(), EncodeError> {
        let object = objects.get(id).ok_or(WireError::InvalidObject(id))?;
        let spec = object.message(direction, opcode)?;
        let invalid = || EncodeError::Bug(WireError::arguments(object, spec));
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
                    if !objects.check_object_arg(*id, ty) {
                        return Err(invalid());
                    }
                    4
                }
                (Argument::NewId(id), ArgType::NewId) => {
                    if !objects.check_object_arg(*id, ty)
                        || (direction == Direction::Event && *id < crate::object::SERVER_ID_START)
                    {
                        return Err(invalid());
                    }
                    4
                }
                (Argument::String(None), ArgType::String) if ty.nullable => 4,
                (Argument::String(Some(text)), ArgType::String) => {
                    if text.contains(&0) {
                        return Err(invalid());
                    }
                    padded_length(text.len(), 1)
                }
                (Argument::Array(data), ArgType::Array) => padded_length(data.len(), 0),
                (Argument::Fd(_), ArgType::Fd) => {
                    fd_count += 1;
                    0
                }
                _ => return Err(invalid()),
            };
            size += len;
            if size > MAX_MESSAGE {
                return Err(WireError::OversizedMessage.into());
            }
        }
        if fd_count > MAX_RECEIVE_FDS {
            return Err(invalid());
        }
        if size > MAX_OUTGOING - (self.bytes.len() - self.head) || fd_count > MAX_FDS - self.fds.len() {
            return Err(EncodeError::Backlog);
        }
        if self.bytes.len() + size > MAX_OUTGOING {
            self.compact();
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
                Argument::Fd(fd) => self.fds.push(fd),
                Argument::TakenFd => unreachable!("validated before encoding"),
            }
        }
        debug_assert!(fd_count < (1 << FD_BITS));
        debug_assert!(self.bytes.len() <= (u32::MAX >> FD_BITS) as usize);
        self.frames.push_back(((self.bytes.len() as u32) << FD_BITS) | fd_count as u32);
        Ok(())
    }
    fn put(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }
    fn pad(&mut self, length: usize) {
        // A prior partial send can leave an unaligned queue head. Padding is
        // relative to this argument, never to the current queue length.
        self.bytes.resize(self.bytes.len() + (4 - length % 4) % 4, 0);
    }
    fn compact(&mut self) {
        self.bytes.copy_within(self.head.., 0);
        self.bytes.truncate(self.bytes.len() - self.head);
        for frame in &mut self.frames {
            debug_assert!(frame_end(*frame) > self.head);
            *frame -= (self.head as u32) << FD_BITS;
        }
        self.head = 0;
    }
    /// Acknowledge a send of batch(). Whenever bytes > 0, fds must equal
    /// batch().1.len(): Linux attaches all of a sendmsg's rights to its first byte,
    /// including rights for later frames. Never attach those rights again.
    /// With zero bytes, fds must be zero. Invalid acknowledgements return false
    /// and leave all queues unchanged; callers must handle that failure.
    #[must_use]
    pub fn consume_sent(&mut self, bytes: usize, fds: usize) -> bool {
        let (batch_bytes, batch_fds) = self.batch();
        if bytes > batch_bytes.len()
            || fds > batch_fds.len()
            || (bytes == 0 && fds != 0)
            || (bytes > 0 && fds != batch_fds.len())
        {
            return false;
        }
        let end = self.head + bytes;
        let needed: usize =
            self.frames.iter().take_while(|frame| frame_end(**frame) <= end).map(|frame| frame_fds(*frame)).sum();
        if fds < needed {
            return false;
        }
        let mut remaining = fds;
        for frame in &mut self.frames {
            if remaining == 0 {
                break;
            }
            let sent = remaining.min(frame_fds(*frame));
            *frame -= sent as u32;
            remaining -= sent;
        }
        self.fds.drain(..fds);
        self.head = end;
        while self.frames.front().is_some_and(|frame| frame_end(*frame) <= end) {
            self.frames.pop_front();
        }
        if self.head > self.bytes.len() / 2 {
            self.compact();
        }
        true
    }
}

fn padded_length(len: usize, terminator: usize) -> usize {
    // Vec lengths are at most isize::MAX; these additions cannot overflow usize.
    // Includes the length word. The caller bounds the frame before writing it.
    4 + ((len + terminator + 3) & !3)
}
