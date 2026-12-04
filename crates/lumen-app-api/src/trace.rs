//! `trace_read`'s output: a [`HEADER_SIZE`]-byte header (`next`, `missed`),
//! then trace events of [`EVENT_SIZE`] bytes each (`seq`, `tsc`, `cpu`,
//! `kind`, `pid`, `args`), all little-endian with no alignment needed
//! (ARCHITECTURE section 8, "Fixed layouts"). Encoded by the kernel, decoded
//! by an app (X-ray, #208); the bytes are pinned by a test.

use crate::Error;
use crate::limits::TRACE_EVENTS_PER_READ;
use alloc::vec::Vec;
use lumen_trace::Event;
use lumen_trace::kind::FaultOutcome;
use lumen_trace::syscall::MAX_SYSCALL_NR;

/// Mode argument to `trace_linux(h, mode, pid)` (M11, X).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum LinuxTraceMode {
    /// Disable Linux workload tracing (`pid` must be 0).
    Off = 0,
    /// Trace all Linux processes (`pid` must be 0).
    All = 1,
    /// Trace a single Linux thread group (`pid > 0`).
    Pid = 2,
}

impl LinuxTraceMode {
    pub fn from_number(raw: i32) -> Option<Self> {
        match raw {
            0 => Some(Self::Off),
            1 => Some(Self::All),
            2 => Some(Self::Pid),
            _ => None,
        }
    }
}

/// Fixed header of `trace_linux_counts`: `count: u32`, `reserved: u32`, `tsc_hz: u64`.
pub const LINUX_COUNTS_HEADER_SIZE: usize = 16;
/// Fixed per-process header in `trace_linux_counts`:
/// `pid: u32`, `n_syscalls: u32`, `syscalls_total: u64`, `faults: [u32; 8]`,
/// `futex_waits: u32`, `reserved: u32`, `futex_wait_ticks: u64`.
pub const LINUX_PROC_HEADER_SIZE: usize = 64;
/// One non-zero syscall entry in `trace_linux_counts`: `nr: u32`, `count: u32`.
pub const LINUX_SYSCALL_ENTRY_SIZE: usize = 8;

/// One live Linux process's exact trace counters as transferred by
/// `trace_linux_counts`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxProcCounts {
    pub pid: u32,
    pub syscalls_total: u64,
    /// Non-zero `(syscall_nr, count)` pairs for `nr < MAX_SYSCALL_NR`.
    pub syscalls: Vec<(u32, u32)>,
    /// Exact fault counts indexed by `FaultOutcome::index()`.
    pub faults: [u32; FaultOutcome::COUNT],
    pub futex_waits: u32,
    pub futex_wait_ticks: u64,
}

/// Encode `tsc_hz` and `procs` into `trace_linux_counts`'s little-endian wire format.
pub fn encode_linux_counts(tsc_hz: u64, procs: &[LinuxProcCounts]) -> Vec<u8> {
    let total = LINUX_COUNTS_HEADER_SIZE
        + procs.iter().map(|p| LINUX_PROC_HEADER_SIZE + p.syscalls.len() * LINUX_SYSCALL_ENTRY_SIZE).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(procs.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&tsc_hz.to_le_bytes());
    for p in procs {
        out.extend_from_slice(&p.pid.to_le_bytes());
        out.extend_from_slice(&(p.syscalls.len() as u32).to_le_bytes());
        out.extend_from_slice(&p.syscalls_total.to_le_bytes());
        for &f in &p.faults {
            out.extend_from_slice(&f.to_le_bytes());
        }
        out.extend_from_slice(&p.futex_waits.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&p.futex_wait_ticks.to_le_bytes());
        for &(nr, count) in &p.syscalls {
            out.extend_from_slice(&nr.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
        }
    }
    out
}

/// Decode `trace_linux_counts`'s wire format back into `(tsc_hz, procs)`.
/// Returns `None` if truncated, has trailing bytes, or claims more than
/// `MAX_SYSCALL_NR` entries for a process.
pub fn decode_linux_counts(bytes: &[u8]) -> Option<(u64, Vec<LinuxProcCounts>)> {
    if bytes.len() < LINUX_COUNTS_HEADER_SIZE {
        return None;
    }
    let u32_at = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"));
    let u64_at = |b: &[u8], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"));
    let count = u32_at(bytes, 0) as usize;
    let tsc_hz = u64_at(bytes, 8);
    let mut pos = LINUX_COUNTS_HEADER_SIZE;
    let mut procs = Vec::new();
    for _ in 0..count {
        let head_end = pos.checked_add(LINUX_PROC_HEADER_SIZE)?;
        if head_end > bytes.len() {
            return None;
        }
        let h = &bytes[pos..head_end];
        let pid = u32_at(h, 0);
        let n_syscalls = u32_at(h, 4) as usize;
        if n_syscalls > MAX_SYSCALL_NR {
            return None;
        }
        let syscalls_total = u64_at(h, 8);
        let mut faults = [0u32; FaultOutcome::COUNT];
        for (i, slot) in faults.iter_mut().enumerate() {
            *slot = u32_at(h, 16 + 4 * i);
        }
        let futex_waits = u32_at(h, 48);
        let futex_wait_ticks = u64_at(h, 56);
        let entries_bytes = n_syscalls.checked_mul(LINUX_SYSCALL_ENTRY_SIZE)?;
        let entries_end = head_end.checked_add(entries_bytes)?;
        if entries_end > bytes.len() {
            return None;
        }
        let mut syscalls = Vec::with_capacity(n_syscalls);
        for chunk in bytes[head_end..entries_end].as_chunks::<LINUX_SYSCALL_ENTRY_SIZE>().0 {
            syscalls.push((u32_at(chunk, 0), u32_at(chunk, 4)));
        }
        procs.push(LinuxProcCounts { pid, syscalls_total, syscalls, faults, futex_waits, futex_wait_ticks });
        pos = entries_end;
    }
    if pos != bytes.len() {
        return None;
    }
    Some((tsc_hz, procs))
}

/// The header's bytes.
pub const HEADER_SIZE: usize = 16;
/// One event's bytes.
pub const EVENT_SIZE: usize = 56;

/// How many events a `trace_read` into a buffer of `len` bytes copies at
/// most: [`Error::BufferTooSmall`] below a header and one event, else what
/// fits, at most [`TRACE_EVENTS_PER_READ`].
pub fn events_that_fit(len: usize) -> Result<usize, Error> {
    if len < HEADER_SIZE + EVENT_SIZE {
        return Err(Error::BufferTooSmall);
    }
    Ok(((len - HEADER_SIZE) / EVENT_SIZE).min(TRACE_EVENTS_PER_READ))
}

/// The header: the next `since`, and the numbers counted missed.
pub fn header(next: u64, missed: u64) -> [u8; HEADER_SIZE] {
    let mut out = [0; HEADER_SIZE];
    out[..8].copy_from_slice(&next.to_le_bytes());
    out[8..].copy_from_slice(&missed.to_le_bytes());
    out
}

/// A header's (next, missed).
pub fn decode_header(bytes: &[u8; HEADER_SIZE]) -> (u64, u64) {
    let word = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().expect("8 bytes"));
    (word(0), word(8))
}

/// One event's bytes.
pub fn event(e: &Event) -> [u8; EVENT_SIZE] {
    // Every field named: one added to `Event` must be placed here.
    let Event { seq, tsc, cpu, kind, pid, args } = *e;
    let mut out = [0; EVENT_SIZE];
    out[0..8].copy_from_slice(&seq.to_le_bytes());
    out[8..16].copy_from_slice(&tsc.to_le_bytes());
    out[16..18].copy_from_slice(&cpu.to_le_bytes());
    out[18..20].copy_from_slice(&kind.to_le_bytes());
    out[20..24].copy_from_slice(&pid.to_le_bytes());
    for (i, a) in args.iter().enumerate() {
        out[24 + 8 * i..32 + 8 * i].copy_from_slice(&a.to_le_bytes());
    }
    out
}

/// An event back from its bytes.
pub fn decode_event(bytes: &[u8; EVENT_SIZE]) -> Event {
    let u64_at = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().expect("8 bytes"));
    let u16_at = |i: usize| u16::from_le_bytes(bytes[i..i + 2].try_into().expect("2 bytes"));
    Event {
        seq: u64_at(0),
        tsc: u64_at(8),
        cpu: u16_at(16),
        kind: u16_at(18),
        pid: u32::from_le_bytes(bytes[20..24].try_into().expect("4 bytes")),
        args: [u64_at(24), u64_at(32), u64_at(40), u64_at(48)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layouts_are_pinned() {
        assert_eq!(header(0x0102, 3), [0x02, 0x01, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_header(&header(u64::MAX, 7)), (u64::MAX, 7));
        let e = Event { seq: 1, tsc: 2, cpu: 3, kind: 0x0506, pid: 7, args: [8, 9, 10, u64::MAX] };
        let bytes = event(&e);
        #[rustfmt::skip]
        let want: [u8; EVENT_SIZE] = [
            1, 0, 0, 0, 0, 0, 0, 0,
            2, 0, 0, 0, 0, 0, 0, 0,
            3, 0, 0x06, 0x05, 7, 0, 0, 0,
            8, 0, 0, 0, 0, 0, 0, 0,
            9, 0, 0, 0, 0, 0, 0, 0,
            10, 0, 0, 0, 0, 0, 0, 0,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert_eq!(bytes, want);
        assert_eq!(decode_event(&bytes), e);
    }

    #[test]
    fn what_a_buffer_holds() {
        assert_eq!(events_that_fit(0), Err(Error::BufferTooSmall));
        assert_eq!(events_that_fit(HEADER_SIZE + EVENT_SIZE - 1), Err(Error::BufferTooSmall));
        assert_eq!(events_that_fit(HEADER_SIZE + EVENT_SIZE), Ok(1));
        assert_eq!(events_that_fit(HEADER_SIZE + 3 * EVENT_SIZE + 55), Ok(3));
        assert_eq!(events_that_fit(usize::MAX), Ok(TRACE_EVENTS_PER_READ));
    }

    #[test]
    fn linux_counts_layout_round_trips() {
        assert_eq!(LinuxTraceMode::from_number(0), Some(LinuxTraceMode::Off));
        assert_eq!(LinuxTraceMode::from_number(1), Some(LinuxTraceMode::All));
        assert_eq!(LinuxTraceMode::from_number(2), Some(LinuxTraceMode::Pid));
        assert_eq!(LinuxTraceMode::from_number(3), None);
        assert_eq!(LinuxTraceMode::from_number(-1), None);

        let procs = alloc::vec![
            LinuxProcCounts {
                pid: 4,
                syscalls_total: 1005,
                syscalls: alloc::vec![(1, 5), (110, 1000)],
                faults: [64, 3, 2, 1, 0, 0, 0, 0],
                futex_waits: 2,
                futex_wait_ticks: 98_765,
            },
            LinuxProcCounts {
                pid: 5,
                syscalls_total: 12,
                syscalls: alloc::vec![],
                faults: [0, 0, 32, 0, 0, 0, 0, 0],
                futex_waits: 0,
                futex_wait_ticks: 0,
            },
        ];
        let encoded = encode_linux_counts(2_000_000_000, &procs);
        assert_eq!(encoded.len(), LINUX_COUNTS_HEADER_SIZE + 2 * LINUX_PROC_HEADER_SIZE + 2 * LINUX_SYSCALL_ENTRY_SIZE);
        assert_eq!(decode_linux_counts(&encoded), Some((2_000_000_000, procs)));
        assert_eq!(decode_linux_counts(&encoded[..encoded.len() - 1]), None);
        assert_eq!(decode_linux_counts(&encoded[..15]), None);
    }
}
