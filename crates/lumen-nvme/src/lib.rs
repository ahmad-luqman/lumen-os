//! Bounded NVMe wire formats and policy, without hardware access.
#![no_std]

use core::sync::atomic::{AtomicU8, Ordering};

const FAILED: u8 = 1;
const SUBMITTING: u8 = 2;

/// Serializes queue publication with terminal failure without taking the request lock.
#[derive(Default)]
pub struct Gate(AtomicU8);
impl Gate {
    /// Returns true only if the doorbell callback ran. Failure during fill
    /// cancels publication without reopening the gate.
    pub fn submit(&self, fill: impl FnOnce(), ring: impl FnOnce()) -> bool {
        if !self.begin() {
            return false;
        }
        fill();
        let publish = !self.failed();
        if publish {
            ring();
        }
        self.finish();
        publish
    }

    /// The first caller closes admission and waits for the current submitter.
    /// Some(true) means drained, Some(false) means the wait expired.
    pub fn shut(&self, mut expired: impl FnMut() -> bool) -> Option<bool> {
        if !self.fail() {
            return None;
        }
        while self.submitting() {
            if expired() {
                return Some(false);
            }
            core::hint::spin_loop();
        }
        Some(true)
    }

    fn begin(&self) -> bool {
        self.0.compare_exchange(0, SUBMITTING, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }
    fn finish(&self) {
        self.0.fetch_and(!SUBMITTING, Ordering::Release);
    }
    /// Only the winner may disable the controller or send the shutdown notice.
    pub fn fail(&self) -> bool {
        self.0.fetch_or(FAILED, Ordering::AcqRel) & FAILED == 0
    }
    pub fn failed(&self) -> bool {
        self.0.load(Ordering::Acquire) & FAILED != 0
    }
    fn submitting(&self) -> bool {
        self.0.load(Ordering::Acquire) & SUBMITTING != 0
    }
}

pub struct Cap {
    pub timeout_ns: u64,
    pub stride: u8,
    pub supported: bool,
}
impl Cap {
    /// The disable deadline applies even to controllers we cannot enable.
    pub fn parse(raw: u64) -> Self {
        Self {
            timeout_ns: (((raw >> 24) & 255) + 1) * 500_000_000,
            stride: ((raw >> 32) & 15) as u8,
            supported: raw & (1 << 37) != 0 && (raw >> 48) & 15 == 0 && raw as u16 >= DEPTH - 1,
        }
    }
}

pub fn next_cid(cid: u16) -> u16 {
    if cid >= u16::MAX - 1 { 0 } else { cid + 1 }
}

pub const PAGE: usize = 4096;
pub const BOUNCE: usize = 128 * 1024;
pub const DEPTH: u16 = 64;
pub const ENABLE: u32 = 1 | (6 << 16) | (4 << 20);

/// MDTS uses CAP.MPSMIN's units; this driver requires MPSMIN = 0.
pub fn transfer_limit(mdts: u8) -> usize {
    if mdts == 0 || mdts >= 5 { BOUNCE } else { PAGE << mdts }
}
pub fn supported_version(vs: u32) -> bool {
    vs >= 0x10000
}
pub fn active_list_supported(vs: u32) -> bool {
    vs >= 0x10100
}
pub fn fallback_namespaces(nn: u32) -> core::ops::RangeInclusive<u32> {
    1..=nn.min(4)
}
pub fn doorbell(qid: u16, completion: bool, stride: u8) -> usize {
    0x1000 + (2 * usize::from(qid) + usize::from(completion)) * (4usize << (stride & 15))
}
pub fn shutdown_ns(rtd3e: u32) -> u64 {
    (u64::from(rtd3e) * 1000).clamp(5_000_000_000, 10_000_000_000)
}
pub fn trim_field(field: &[u8]) -> &[u8] {
    let end = field.iter().rposition(|b| *b != b' ' && *b != 0).map_or(0, |i| i + 1);
    &field[..end]
}
/// Exact, case-sensitive authorization; absent/empty serials never authorize.
pub fn writable(value: Option<&str>, serial: &[u8]) -> bool {
    let serial = trim_field(serial);
    !serial.is_empty() && value.is_some_and(|v| v.split(',').any(|s| s.as_bytes() == serial))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ring {
    pub tail: u16,
    pub head: u16,
    pub phase: bool,
}
impl Default for Ring {
    fn default() -> Self {
        Self { tail: 0, head: 0, phase: true }
    }
}
impl Ring {
    pub fn submitted(&mut self) {
        self.tail = (self.tail + 1) % DEPTH;
    }
    pub fn completed(&mut self) {
        self.head += 1;
        if self.head == DEPTH {
            self.head = 0;
            self.phase = !self.phase;
        }
    }
    /// A stale phase is pending, while an unexpected CID is a protocol failure.
    pub fn completion(&self, word: u32, cid: u16) -> Result<Option<(u8, u8)>, BadCompletion> {
        if (word & (1 << 16) != 0) != self.phase {
            return Ok(None);
        }
        if word as u16 != cid {
            return Err(BadCompletion);
        }
        Ok(Some((((word >> 25) & 7) as u8, ((word >> 17) & 255) as u8)))
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct BadCompletion;

#[derive(Clone, Copy, Debug)]
pub enum Identify {
    Namespace(u32),
    Controller,
    ActiveList,
}
/// The complete command allowlist. Queue creation always uses contiguous pages.
#[derive(Clone, Copy, Debug)]
pub enum Command {
    Identify(Identify),
    NumberOfQueues,
    CreateCq { vector: u16 },
    CreateSq,
    Read { nsid: u32, lba: u64, blocks: u16 },
    Write { nsid: u32, lba: u64, blocks: u16 },
    Flush { nsid: u32 },
}
impl Command {
    pub fn name(self) -> &'static str {
        match self {
            Self::Identify(_) => "IDENTIFY",
            Self::NumberOfQueues => "SET FEATURES",
            Self::CreateCq { .. } => "CREATE IO CQ",
            Self::CreateSq => "CREATE IO SQ",
            Self::Read { .. } => "READ",
            Self::Write { .. } => "WRITE",
            Self::Flush { .. } => "FLUSH",
        }
    }
    pub fn admin(self) -> bool {
        !matches!(self, Self::Read { .. } | Self::Write { .. } | Self::Flush { .. })
    }
    /// Encode one 64-byte little-endian SQ entry; blocks are nonzero and zero-based on wire.
    pub fn encode(self, cid: u16, prp1: u64, prp2: u64) -> [u32; 16] {
        let mut w = [0u32; 16];
        let opcode = match self {
            Self::Identify(kind) => {
                w[10] = match kind {
                    Identify::Namespace(n) => {
                        w[1] = n;
                        0
                    }
                    Identify::Controller => 1,
                    Identify::ActiveList => 2,
                };
                6
            }
            Self::NumberOfQueues => {
                w[10] = 7;
                9
            }
            Self::CreateCq { vector } => {
                w[10] = 1 | (63 << 16);
                w[11] = 3 | (u32::from(vector) << 16);
                5
            }
            Self::CreateSq => {
                w[10] = 1 | (63 << 16);
                w[11] = 1 | (1 << 16);
                1
            }
            Self::Read { nsid, lba, blocks } | Self::Write { nsid, lba, blocks } => {
                assert!(blocks > 0);
                w[1] = nsid;
                w[10] = lba as u32;
                w[11] = (lba >> 32) as u32;
                w[12] = u32::from(blocks - 1);
                if matches!(self, Self::Read { .. }) { 2 } else { 1 }
            }
            Self::Flush { nsid } => {
                w[1] = nsid;
                0
            }
        };
        w[0] = opcode | (u32::from(cid) << 16);
        w[6] = prp1 as u32;
        w[7] = (prp1 >> 32) as u32;
        w[8] = prp2 as u32;
        w[9] = (prp2 >> 32) as u32;
        w.map(u32::to_le)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Prps {
    pub first: u64,
    pub second: u64,
    pub list: [u64; 32],
    pub entries: usize,
}
/// Map only a checked subrange of a page-aligned 128 KiB bounce run.
pub fn prps(base: u64, offset: usize, len: usize, list: u64) -> Option<Prps> {
    if !base.is_multiple_of(PAGE as u64)
        || !list.is_multiple_of(PAGE as u64)
        || !offset.is_multiple_of(4)
        || len == 0
        || offset.checked_add(len)? > BOUNCE
    {
        return None;
    }
    base.checked_add(BOUNCE as u64)?;
    let first = base + offset as u64;
    let first_len = PAGE - offset % PAGE;
    let pages = len.saturating_sub(first_len).div_ceil(PAGE);
    let next = (first & !(PAGE as u64 - 1)) + PAGE as u64;
    let mut p = Prps { first, second: 0, list: [0; 32], entries: 0 };
    if pages == 1 {
        p.second = next;
    }
    if pages > 1 {
        p.second = list;
        p.entries = pages;
        for i in 0..pages {
            p.list[i] = (next + (i * PAGE) as u64).to_le();
        }
    }
    Some(p)
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
#[derive(Debug, PartialEq, Eq)]
pub struct Controller<'a> {
    pub serial: &'a [u8],
    pub model: &'a [u8],
    pub firmware: &'a [u8],
    pub mdts: u8,
    pub namespaces: u32,
    pub volatile_cache: bool,
    pub rtd3e: u32,
}
pub fn controller(b: &[u8]) -> Option<Controller<'_>> {
    if b.len() < PAGE {
        return None;
    }
    Some(Controller {
        serial: trim_field(&b[4..24]),
        model: trim_field(&b[24..64]),
        firmware: trim_field(&b[64..72]),
        mdts: b[77],
        namespaces: u32_at(b, 516),
        volatile_cache: b[525] & 1 != 0,
        rtd3e: u32_at(b, 88),
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespace {
    pub sectors: u64,
    pub bytes: u32,
    pub metadata: u16,
}
impl Namespace {
    pub fn supported(self) -> bool {
        self.sectors != 0 && matches!(self.bytes, 512 | 4096) && self.metadata == 0
    }
}
pub fn namespace(b: &[u8]) -> Option<Namespace> {
    if b.len() < PAGE {
        return None;
    }
    // M12 supports the original sixteen formats, never silently aliases extended FLBAS bits.
    if b[26] & 0x60 != 0 {
        return None;
    }
    let format = usize::from(b[26] & 15);
    if format > usize::from(b[25]) {
        return None;
    }
    let at = 128 + format * 4;
    Some(Namespace {
        sectors: u64::from_le_bytes(b[..8].try_into().unwrap()),
        bytes: 1u32.checked_shl(u32::from(b[at + 2])).unwrap_or(0),
        metadata: u16::from_le_bytes([b[at], b[at + 1]]),
    })
}
/// Retain the first four active NSIDs and count the rest in the Identify list.
pub fn active_namespaces(b: &[u8]) -> Option<([u32; 4], usize, usize)> {
    if b.len() < PAGE {
        return None;
    }
    let mut ids = [0; 4];
    let mut n = 0;
    for i in 0..1024 {
        let id = u32_at(b, i * 4);
        if id == 0 {
            break;
        }
        if n < 4 {
            ids[n] = id;
        }
        n += 1;
    }
    Some((ids, n.min(4), n.saturating_sub(4)))
}

/// The only disks eligible for destructive NVMe kernel tests.
#[derive(Clone, Copy, Debug)]
pub enum KtestDisk {
    Writable,
    ReadOnly,
    Failure,
}
impl KtestDisk {
    pub fn matches(self, vendor: u16, device: u16, serial: &str) -> bool {
        let expected = match self {
            Self::Writable => "lumen-ktest",
            Self::Failure => "lumen-ktest-fail",
            Self::ReadOnly => "lumen-ktest-ro",
        };
        vendor == 0x1b36 && device == 0x0010 && serial == expected
    }
}

#[cfg(test)]
mod tests;
