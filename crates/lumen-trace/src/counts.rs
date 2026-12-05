//! Wire format and shared per-process counter record for `trace_linux_counts`
//! (M11, X; ARCHITECTURE section 10, "Fixed layouts").
//!
//! Shared between the kernel, `lumen-app-api`, `lumen-xray`, and `apps/xray` so
//! counters and filter modes need only one type and one codec.

use alloc::vec::Vec;

use crate::kind::FaultOutcome;
use crate::syscall::MAX_SYSCALL_NR;

/// Mode argument to `trace_linux(h, mode, pid)` and the `mode` field of
/// [`LinuxCountsHeader`] (M11, X).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum LinuxTraceMode {
    /// Disable Linux workload tracing (`pid` must be 0).
    Off = 0,
    /// Trace all Linux processes (`pid` must be 0).
    All = 1,
    /// Trace a single Linux thread group (`pid > 0`).
    Pid = 2,
}

impl LinuxTraceMode {
    /// Every variant, in wire number order.
    pub const ALL: [LinuxTraceMode; 3] = [LinuxTraceMode::Off, LinuxTraceMode::All, LinuxTraceMode::Pid];

    /// Decode from an ABI `i32` argument (`trace_linux`).
    pub const fn from_number(n: i32) -> Option<Self> {
        match n {
            0 => Some(Self::Off),
            1 => Some(Self::All),
            2 => Some(Self::Pid),
            _ => None,
        }
    }

    /// Canonical variant name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::All => "All",
            Self::Pid => "Pid",
        }
    }
}

impl TryFrom<u32> for LinuxTraceMode {
    type Error = u32;

    fn try_from(raw: u32) -> Result<Self, u32> {
        match raw {
            0 => Ok(Self::Off),
            1 => Ok(Self::All),
            2 => Ok(Self::Pid),
            other => Err(other),
        }
    }
}

/// Byte offsets of the fixed header: `count: u32`, `needed: u32`, `mode: u32`,
/// `pid: u32`, `tsc_hz: u64`.
const HDR_COUNT_OFF: usize = 0;
const HDR_NEEDED_OFF: usize = HDR_COUNT_OFF + 4;
const HDR_MODE_OFF: usize = HDR_NEEDED_OFF + 4;
const HDR_PID_OFF: usize = HDR_MODE_OFF + 4;
const HDR_TSC_HZ_OFF: usize = HDR_PID_OFF + 4;
/// Fixed header size of `trace_linux_counts` (24 bytes).
pub const LINUX_COUNTS_HEADER_SIZE: usize = HDR_TSC_HZ_OFF + 8;

/// Byte offsets of one fixed per-process record header:
/// `pid: u32`, `n_syscalls: u32`, `syscalls_total: u64`,
/// `faults: [u64; FaultOutcome::COUNT]`, `futex_waits: u64`,
/// `futex_wait_ticks: u64`.
const PROC_PID_OFF: usize = 0;
const PROC_NSYS_OFF: usize = PROC_PID_OFF + 4;
const PROC_TOTAL_OFF: usize = PROC_NSYS_OFF + 4;
const PROC_FAULTS_OFF: usize = PROC_TOTAL_OFF + 8;
const PROC_FUTEX_WAITS_OFF: usize = PROC_FAULTS_OFF + 8 * FaultOutcome::COUNT;
const PROC_FUTEX_TICKS_OFF: usize = PROC_FUTEX_WAITS_OFF + 8;
/// Fixed per-process header size in `trace_linux_counts` (96 bytes).
pub const LINUX_PROC_HEADER_SIZE: usize = PROC_FUTEX_TICKS_OFF + 8;

/// One non-zero syscall entry in `trace_linux_counts`: `nr: u32`, `count: u32`.
pub const LINUX_SYSCALL_ENTRY_SIZE: usize = 8;

const _: () = {
    assert!(LINUX_COUNTS_HEADER_SIZE == 24);
    assert!(PROC_FAULTS_OFF == 16);
    assert!(PROC_FUTEX_WAITS_OFF == 16 + 8 * FaultOutcome::COUNT);
    assert!(PROC_FUTEX_TICKS_OFF == 24 + 8 * FaultOutcome::COUNT);
    assert!(LINUX_PROC_HEADER_SIZE == 32 + 8 * FaultOutcome::COUNT);
    assert!(LINUX_PROC_HEADER_SIZE == 96);
    assert!(LINUX_SYSCALL_ENTRY_SIZE == 8);
};

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4 bytes"))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8 bytes"))
}

/// Fixed 24-byte header of a `trace_linux_counts` reply.
///
/// When a caller supplies at least [`LINUX_COUNTS_HEADER_SIZE`] bytes but less
/// than `needed`, the kernel writes only this header (carrying the full `count`
/// and `needed` byte length with no records following) and returns
/// `BufferTooSmall`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxCountsHeader {
    /// Total process records in the full reply (a header-only `BufferTooSmall`
    /// reply still carries the full count with no records following).
    pub count: u32,
    /// Total byte length required for the full reply (header + all records).
    pub needed: u32,
    /// Active global Linux trace filter mode (`LinuxTraceMode`: 0 = Off, 1 = All, 2 = Pid).
    pub mode: u32,
    /// Active filter target PID (`0` for Off/All, target tgid for Pid).
    pub pid: u32,
    /// Calibrated TSC frequency in Hz (`0` if uncalibrated).
    pub tsc_hz: u64,
}

impl LinuxCountsHeader {
    /// Decoded [`LinuxTraceMode`], or `None` if `mode` is unknown.
    pub fn trace_mode(&self) -> Option<LinuxTraceMode> {
        LinuxTraceMode::try_from(self.mode).ok()
    }
}

/// One live Linux process's exact trace counters as transferred by
/// `trace_linux_counts` and consumed by `lumen-xray`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxProcCounts {
    pub pid: u32,
    pub syscalls_total: u64,
    /// Non-zero `(syscall_nr, count)` pairs for `nr < MAX_SYSCALL_NR`.
    pub syscalls: Vec<(u32, u32)>,
    /// Exact fault counts indexed by `FaultOutcome::index()`.
    pub faults: [u64; FaultOutcome::COUNT],
    pub futex_waits: u64,
    pub futex_wait_ticks: u64,
}

impl LinuxProcCounts {
    /// Exact total events counted by the kernel for this process.
    pub fn total_events(&self) -> u64 {
        let faults: u64 = self.faults.iter().copied().fold(0u64, u64::saturating_add);
        self.syscalls_total.saturating_add(faults).saturating_add(self.futex_waits)
    }

    /// True when every counter for this process is zero.
    pub fn is_zero(&self) -> bool {
        self.syscalls_total == 0
            && self.syscalls.is_empty()
            && self.faults.iter().all(|&f| f == 0)
            && self.futex_waits == 0
            && self.futex_wait_ticks == 0
    }
}

/// Total wire byte size of a `trace_linux_counts` reply carrying `procs`.
pub(crate) fn linux_counts_size(procs: &[LinuxProcCounts]) -> usize {
    LINUX_COUNTS_HEADER_SIZE
        + procs.iter().map(|p| LINUX_PROC_HEADER_SIZE + p.syscalls.len() * LINUX_SYSCALL_ENTRY_SIZE).sum::<usize>()
}

/// Encode a 24-byte `trace_linux_counts` header.
pub(crate) fn encode_linux_counts_header(hdr: &LinuxCountsHeader) -> [u8; LINUX_COUNTS_HEADER_SIZE] {
    let mut out = [0u8; LINUX_COUNTS_HEADER_SIZE];
    out[HDR_COUNT_OFF..HDR_COUNT_OFF + 4].copy_from_slice(&hdr.count.to_le_bytes());
    out[HDR_NEEDED_OFF..HDR_NEEDED_OFF + 4].copy_from_slice(&hdr.needed.to_le_bytes());
    out[HDR_MODE_OFF..HDR_MODE_OFF + 4].copy_from_slice(&hdr.mode.to_le_bytes());
    out[HDR_PID_OFF..HDR_PID_OFF + 4].copy_from_slice(&hdr.pid.to_le_bytes());
    out[HDR_TSC_HZ_OFF..HDR_TSC_HZ_OFF + 8].copy_from_slice(&hdr.tsc_hz.to_le_bytes());
    out
}

/// Decode a 24-byte `trace_linux_counts` header from the front of `bytes`.
pub fn decode_linux_counts_header(bytes: &[u8]) -> Option<LinuxCountsHeader> {
    if bytes.len() < LINUX_COUNTS_HEADER_SIZE {
        return None;
    }
    Some(LinuxCountsHeader {
        count: u32_at(bytes, HDR_COUNT_OFF),
        needed: u32_at(bytes, HDR_NEEDED_OFF),
        mode: u32_at(bytes, HDR_MODE_OFF),
        pid: u32_at(bytes, HDR_PID_OFF),
        tsc_hz: u64_at(bytes, HDR_TSC_HZ_OFF),
    })
}

/// Encode `trace_linux_counts`'s reply if it fits within `max_len`; otherwise
/// return `Err` carrying only the 24-byte header (with `needed` set) without
/// allocating or encoding the process records.
pub fn encode_linux_counts_bounded(
    mode: LinuxTraceMode,
    pid: u32,
    tsc_hz: u64,
    procs: &[LinuxProcCounts],
    max_len: usize,
) -> Result<Vec<u8>, [u8; LINUX_COUNTS_HEADER_SIZE]> {
    let total = linux_counts_size(procs);
    let hdr = LinuxCountsHeader {
        count: procs.len() as u32,
        needed: u32::try_from(total).unwrap_or(u32::MAX),
        mode: mode as u32,
        pid,
        tsc_hz,
    };
    let hdr_bytes = encode_linux_counts_header(&hdr);
    if total > max_len {
        return Err(hdr_bytes);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&hdr_bytes);
    for p in procs {
        out.extend_from_slice(&p.pid.to_le_bytes());
        out.extend_from_slice(&(p.syscalls.len() as u32).to_le_bytes());
        out.extend_from_slice(&p.syscalls_total.to_le_bytes());
        for &f in &p.faults {
            out.extend_from_slice(&f.to_le_bytes());
        }
        out.extend_from_slice(&p.futex_waits.to_le_bytes());
        out.extend_from_slice(&p.futex_wait_ticks.to_le_bytes());
        for &(nr, count) in &p.syscalls {
            out.extend_from_slice(&nr.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
        }
    }
    Ok(out)
}

/// Encode the header and `procs` into `trace_linux_counts`'s little-endian wire format.
pub fn encode_linux_counts(mode: LinuxTraceMode, pid: u32, tsc_hz: u64, procs: &[LinuxProcCounts]) -> Vec<u8> {
    encode_linux_counts_bounded(mode, pid, tsc_hz, procs, usize::MAX).expect("unbounded encode fits")
}

/// Decode `trace_linux_counts`'s wire format back into `(header, procs)`.
///
/// Returns `None` if truncated, has trailing bytes, claims more than
/// [`MAX_SYSCALL_NR`] entries for a process, or contains a syscall number
/// `>= MAX_SYSCALL_NR`.
pub fn decode_linux_counts(bytes: &[u8]) -> Option<(LinuxCountsHeader, Vec<LinuxProcCounts>)> {
    let hdr = decode_linux_counts_header(bytes)?;
    let count = hdr.count as usize;
    let mut pos = LINUX_COUNTS_HEADER_SIZE;
    let mut procs = Vec::new();
    for _ in 0..count {
        let head_end = pos.checked_add(LINUX_PROC_HEADER_SIZE)?;
        if head_end > bytes.len() {
            return None;
        }
        let h = &bytes[pos..head_end];
        let pid = u32_at(h, PROC_PID_OFF);
        let n_syscalls = u32_at(h, PROC_NSYS_OFF) as usize;
        if n_syscalls > MAX_SYSCALL_NR {
            return None;
        }
        let syscalls_total = u64_at(h, PROC_TOTAL_OFF);
        let mut faults = [0u64; FaultOutcome::COUNT];
        for (i, slot) in faults.iter_mut().enumerate() {
            *slot = u64_at(h, PROC_FAULTS_OFF + 8 * i);
        }
        let futex_waits = u64_at(h, PROC_FUTEX_WAITS_OFF);
        let futex_wait_ticks = u64_at(h, PROC_FUTEX_TICKS_OFF);
        let entries_bytes = n_syscalls.checked_mul(LINUX_SYSCALL_ENTRY_SIZE)?;
        let entries_end = head_end.checked_add(entries_bytes)?;
        if entries_end > bytes.len() {
            return None;
        }
        let mut syscalls = Vec::with_capacity(n_syscalls);
        for chunk in bytes[head_end..entries_end].as_chunks::<LINUX_SYSCALL_ENTRY_SIZE>().0 {
            let nr = u32_at(chunk, 0);
            if nr as usize >= MAX_SYSCALL_NR {
                return None;
            }
            syscalls.push((nr, u32_at(chunk, 4)));
        }
        procs.push(LinuxProcCounts { pid, syscalls_total, syscalls, faults, futex_waits, futex_wait_ticks });
        pos = entries_end;
    }
    if pos != bytes.len() {
        return None;
    }
    Some((hdr, procs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn linux_counts_round_trips_and_pins_header() {
        assert_eq!(LinuxTraceMode::ALL, [LinuxTraceMode::Off, LinuxTraceMode::All, LinuxTraceMode::Pid]);
        assert_eq!(LinuxTraceMode::ALL.map(|m| m as u32), [0, 1, 2]);
        assert_eq!(LinuxTraceMode::try_from(0), Ok(LinuxTraceMode::Off));
        assert_eq!(LinuxTraceMode::try_from(1), Ok(LinuxTraceMode::All));
        assert_eq!(LinuxTraceMode::try_from(2), Ok(LinuxTraceMode::Pid));
        assert_eq!(LinuxTraceMode::try_from(3), Err(3));

        let procs = vec![
            LinuxProcCounts {
                pid: 4,
                syscalls_total: 1005,
                syscalls: vec![(1, 5), (110, 1000)],
                faults: [64, 3, 2, 1, 0, 0, 0, 1u64 << 33],
                futex_waits: 1u64 << 33,
                futex_wait_ticks: 98_765,
            },
            LinuxProcCounts {
                pid: 5,
                syscalls_total: 12,
                syscalls: vec![],
                faults: [0, 0, 32, 0, 0, 0, 0, 0],
                futex_waits: 0,
                futex_wait_ticks: 0,
            },
        ];
        let raw = encode_linux_counts(LinuxTraceMode::Pid, 4, 2_500_000_000, &procs);
        let expected_len = LINUX_COUNTS_HEADER_SIZE + 2 * LINUX_PROC_HEADER_SIZE + 2 * LINUX_SYSCALL_ENTRY_SIZE;
        assert_eq!(raw.len(), expected_len);
        assert_eq!(linux_counts_size(&procs), expected_len);

        let hdr = decode_linux_counts_header(&raw).expect("header");
        assert_eq!(
            hdr,
            LinuxCountsHeader { count: 2, needed: expected_len as u32, mode: 2, pid: 4, tsc_hz: 2_500_000_000 }
        );
        assert_eq!(hdr.trace_mode(), Some(LinuxTraceMode::Pid));
        assert_eq!(decode_linux_counts(&raw), Some((hdr, procs.clone())));

        // Bounded encode below `expected_len` returns only the 24-byte header with `needed`.
        let small = encode_linux_counts_bounded(LinuxTraceMode::Pid, 4, 2_500_000_000, &procs, expected_len - 1)
            .expect_err("must return header when too small");
        assert_eq!(decode_linux_counts_header(&small), Some(hdr));
    }

    #[test]
    fn linux_counts_decoder_checks_boundaries_truncation_and_trailing_bytes() {
        // Exact MAX_SYSCALL_NR (512) entries accepted, 513 rejected.
        let full = LinuxProcCounts {
            pid: 9,
            syscalls_total: 512,
            syscalls: (0..MAX_SYSCALL_NR as u32).map(|nr| (nr, 1)).collect(),
            faults: [0; FaultOutcome::COUNT],
            futex_waits: 0,
            futex_wait_ticks: 0,
        };
        let mut raw = encode_linux_counts(LinuxTraceMode::All, 0, 1_000_000_000, core::slice::from_ref(&full));
        let (hdr, decoded) = decode_linux_counts(&raw).expect("512 syscalls must decode");
        assert_eq!(hdr.count, 1);
        assert_eq!(decoded, vec![full]);

        // Trailing byte rejected.
        let mut trailing = raw.clone();
        trailing.push(0);
        assert_eq!(decode_linux_counts(&trailing), None);

        // Truncated header / payload rejected.
        assert_eq!(decode_linux_counts_header(&raw[..LINUX_COUNTS_HEADER_SIZE - 1]), None);
        assert_eq!(decode_linux_counts(&raw[..raw.len() - 1]), None);

        // Syscall number == MAX_SYSCALL_NR (512) rejected.
        let mut bad_nr = raw.clone();
        let last_entry = bad_nr.len() - LINUX_SYSCALL_ENTRY_SIZE;
        bad_nr[last_entry..last_entry + 4].copy_from_slice(&(MAX_SYSCALL_NR as u32).to_le_bytes());
        assert_eq!(decode_linux_counts(&bad_nr), None);

        // n_syscalls == MAX_SYSCALL_NR + 1 (513) rejected even if payload bytes exist.
        raw[LINUX_COUNTS_HEADER_SIZE + PROC_NSYS_OFF..LINUX_COUNTS_HEADER_SIZE + PROC_NSYS_OFF + 4]
            .copy_from_slice(&((MAX_SYSCALL_NR + 1) as u32).to_le_bytes());
        raw.extend_from_slice(&[0u8; LINUX_SYSCALL_ENTRY_SIZE]);
        assert_eq!(decode_linux_counts(&raw), None);
    }
}
