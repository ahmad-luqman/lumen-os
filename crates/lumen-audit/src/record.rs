//! Canonical sector framing and chain verification, without allocation.

use crate::sha256;

pub const SECTOR_SIZE: usize = 512;
pub const MAX_PAYLOAD: usize = 400;
pub const MAX_BODY: usize = MAX_PAYLOAD - 8;

/// Number of usable sector slots, capped by the audit format limit.
pub const fn capacity(region_sectors: u64) -> u64 {
    if region_sectors < CAPACITY { region_sectors } else { CAPACITY }
}
pub const CAPACITY: u64 = 32_768;
pub type Hash = [u8; 32];
pub type Sector = [u8; SECTOR_SIZE];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Kind {
    SessionStart = 1,
    Step = 2,
    GrantRequest = 3,
    Grant = 4,
    Deny = 5,
    DeniedConnect = 6,
    Undo = 7,
    SessionEnd = 8,
}

impl Kind {
    pub const ALL: [Self; 8] = [
        Self::SessionStart,
        Self::Step,
        Self::GrantRequest,
        Self::Grant,
        Self::Deny,
        Self::DeniedConnect,
        Self::Undo,
        Self::SessionEnd,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "session_start",
            Self::Step => "step",
            Self::GrantRequest => "grant_request",
            Self::Grant => "grant",
            Self::Deny => "deny",
            Self::DeniedConnect => "denied_connect",
            Self::Undo => "undo",
            Self::SessionEnd => "session_end",
        }
    }
}

impl TryFrom<u16> for Kind {
    type Error = Error;
    fn try_from(code: u16) -> Result<Self, Error> {
        match code {
            1 => Ok(Self::SessionStart),
            2 => Ok(Self::Step),
            3 => Ok(Self::GrantRequest),
            4 => Ok(Self::Grant),
            5 => Ok(Self::Deny),
            6 => Ok(Self::DeniedConnect),
            7 => Ok(Self::Undo),
            8 => Ok(Self::SessionEnd),
            _ => Err(Error::InvalidRecord),
        }
    }
}

/// Kinds whose producers must wait for a durable append.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncKind {
    SessionStart,
    Step,
    GrantRequest,
    Grant,
    Deny,
    Undo,
    SessionEnd,
}
impl SyncKind {
    pub const ALL: [Self; 7] =
        [Self::SessionStart, Self::Step, Self::GrantRequest, Self::Grant, Self::Deny, Self::Undo, Self::SessionEnd];
}
impl From<SyncKind> for Kind {
    fn from(kind: SyncKind) -> Self {
        match kind {
            SyncKind::SessionStart => Self::SessionStart,
            SyncKind::Step => Self::Step,
            SyncKind::GrantRequest => Self::GrantRequest,
            SyncKind::Grant => Self::Grant,
            SyncKind::Deny => Self::Deny,
            SyncKind::Undo => Self::Undo,
            SyncKind::SessionEnd => Self::SessionEnd,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    PayloadTooLong,
    InvalidRecord,
    Corrupt { seq: u64 },
    AnchorMismatch,
    Full,
}

/// A validated record. Unused sector bytes are zero and are checked on decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    seq: u64,
    time: u64,
    agent: u32,
    kind: Kind,
    len: u16,
    payload: [u8; MAX_PAYLOAD],
    prev: Hash,
    hash: Hash,
}

impl Record {
    pub fn new(seq: u64, time: u64, agent: u32, kind: Kind, payload: &[u8], prev: Hash) -> Result<Self, Error> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLong);
        }
        if payload.len() < 8 {
            return Err(Error::InvalidRecord);
        }
        let mut record =
            Self { seq, time, agent, kind, len: payload.len() as u16, payload: [0; MAX_PAYLOAD], prev, hash: [0; 32] };
        record.payload[..payload.len()].copy_from_slice(payload);
        record.hash = record.digest();
        Ok(record)
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload[..usize::from(self.len)]
    }

    pub const fn seq(&self) -> u64 {
        self.seq
    }
    pub const fn time(&self) -> u64 {
        self.time
    }
    pub const fn agent(&self) -> u32 {
        self.agent
    }
    pub const fn kind(&self) -> Kind {
        self.kind
    }
    pub const fn prev(&self) -> Hash {
        self.prev
    }
    pub const fn hash(&self) -> Hash {
        self.hash
    }

    /// Authenticated number of queue losses preceding this enqueue.
    pub fn dropped(&self) -> u64 {
        u64::from_le_bytes(self.payload[..8].try_into().unwrap())
    }

    /// Producer bytes, excluding the authenticated drop-count envelope.
    pub fn body(&self) -> &[u8] {
        &self.payload()[8..]
    }

    fn header(&self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(&self.seq.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.time.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.agent.to_le_bytes());
        bytes[20..22].copy_from_slice(&(self.kind as u16).to_le_bytes());
        bytes[22..24].copy_from_slice(&self.len.to_le_bytes());
        bytes
    }

    fn digest(&self) -> Hash {
        let mut bytes = [0; 32 + 24 + MAX_PAYLOAD];
        bytes[..32].copy_from_slice(&self.prev);
        bytes[32..56].copy_from_slice(&self.header());
        bytes[56..56 + usize::from(self.len)].copy_from_slice(self.payload());
        sha256(&bytes[..56 + usize::from(self.len)])
    }

    pub fn encode(&self) -> Sector {
        let mut bytes = [0; SECTOR_SIZE];
        bytes[..24].copy_from_slice(&self.header());
        let end = 24 + usize::from(self.len);
        bytes[24..end].copy_from_slice(self.payload());
        bytes[end..end + 32].copy_from_slice(&self.prev);
        bytes[end + 32..end + 64].copy_from_slice(&self.hash);
        bytes
    }

    /// Zero slots are unused; every nonzero slot must have canonical framing and a valid hash.
    pub fn decode(bytes: &Sector) -> Result<Option<Self>, Error> {
        if bytes.iter().all(|b| *b == 0) {
            return Ok(None);
        }
        let len = u16::from_le_bytes(bytes[22..24].try_into().unwrap()) as usize;
        if !(8..=MAX_PAYLOAD).contains(&len) {
            return Err(Error::InvalidRecord);
        }
        let kind = u16::from_le_bytes(bytes[20..22].try_into().unwrap());
        let kind = Kind::try_from(kind)?;
        let end = 24 + len;
        if bytes[end + 64..].iter().any(|b| *b != 0) {
            return Err(Error::InvalidRecord);
        }
        let record = Self::new(
            u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            kind,
            &bytes[24..end],
            bytes[end..end + 32].try_into().unwrap(),
        )?;
        if record.hash != bytes[end + 32..end + 64] {
            return Err(Error::InvalidRecord);
        }
        Ok(Some(record))
    }
}

/// Durable chain head; sequence numbers begin at one, with an all-zero genesis hash.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub hash: Hash,
}

impl Head {
    pub fn build(&self, time: u64, agent: u32, kind: Kind, payload: &[u8]) -> Result<Record, Error> {
        self.build_within(CAPACITY, time, agent, kind, payload)
    }

    pub fn build_within(
        &self,
        region_sectors: u64,
        time: u64,
        agent: u32,
        kind: Kind,
        payload: &[u8],
    ) -> Result<Record, Error> {
        if self.seq >= capacity(region_sectors) {
            return Err(Error::Full);
        }
        Record::new(self.seq + 1, time, agent, kind, payload, self.hash)
    }

    pub fn accept(&mut self, record: &Record) -> Result<(), Error> {
        if record.seq != self.seq + 1 || record.prev != self.hash {
            return Err(Error::Corrupt { seq: self.seq + 1 });
        }
        *self = Self { seq: record.seq, hash: record.hash };
        Ok(())
    }
}

/// Streaming scan of the complete region, including slots after the first zero.
/// A lone invalid last slot is an uncommitted torn append. Later data or an
/// authenticated record with invalid chain links makes the prefix corrupt.
#[derive(Default)]
pub struct Scan {
    pub head: Head,
    first_bad: Option<u64>,
    torn: Option<u64>,
    ended: bool,
}

impl Scan {
    pub fn push(&mut self, sector: &Sector) {
        if self.ended {
            if sector.iter().any(|b| *b != 0) {
                self.first_bad.get_or_insert(self.head.seq + 1);
                self.torn = None;
            }
            return;
        }
        match Record::decode(sector) {
            Ok(Some(record)) => {
                if self.head.accept(&record).is_err() {
                    self.first_bad = Some(self.head.seq + 1);
                    self.ended = true;
                }
            }
            Ok(None) => self.ended = true,
            Err(_) => {
                self.torn = Some(self.head.seq + 1);
                self.ended = true;
            }
        }
    }

    pub fn verify(&self, anchor: Option<Hash>) -> Result<Head, Error> {
        if let Some(seq) = self.first_bad {
            return Err(Error::Corrupt { seq });
        }
        if anchor.is_some_and(|hash| hash != self.head.hash) {
            return Err(Error::AnchorMismatch);
        }
        Ok(self.head)
    }

    /// Sequence of a lone torn final slot, available for reuse after recovery.
    pub fn torn_sequence(&self) -> Option<u64> {
        self.torn
    }
}

/// Verify a full region or an explicitly bounded prefix against an optional trusted head.
pub fn verify(sectors: impl IntoIterator<Item = Sector>, anchor: Option<Hash>) -> Result<Head, Error> {
    let mut scan = Scan::default();
    for sector in sectors {
        scan.push(&sector);
    }
    scan.verify(anchor)
}

/// Lowercase hexadecimal formatting without allocating.
pub struct Hex(pub Hash);
impl core::fmt::Display for Hex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

pub fn parse_hash(text: &str) -> Option<Hash> {
    if text.len() != 64 {
        return None;
    }
    let mut hash = [0; 32];
    for (dst, pair) in hash.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        *dst = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Some(hash)
}
