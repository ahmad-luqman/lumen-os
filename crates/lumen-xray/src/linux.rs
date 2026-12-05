//! X-ray's Linux workload aggregation (`LinuxView`, M11 X): combines exact
//! per-process counters (`trace_linux_counts`) with the lossy `Stream::Linux`
//! event rings (`SYSCALL`, `PAGE_FAULT`, `FUTEX_WAIT`). Host-tested, `no_std`
//! with `alloc`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use lumen_trace::Event;
use lumen_trace::counts::{LinuxCountsHeader, LinuxProcCounts, LinuxTraceMode};
use lumen_trace::kind::{self, FaultOutcome, FutexWait, PageFault, Stream, Syscall};
use lumen_trace::syscall_name;

/// Top syscalls retained per process in [`LinuxProc::top_syscalls`] and
/// exposed in [`LinuxView::table_text`].
pub const TOP_SYSCALLS: usize = 5;
/// Top syscalls painted per row in X-ray's on-screen Linux table so cells
/// fit the default window width without clipping.
pub const TABLE_TOP_SYSCALLS: usize = 3;
/// Maximum recent Linux events retained for the scrolling list.
pub const RECENT_EVENTS: usize = 32;
/// Maximum byte length of [`LinuxView::table_text`] (matches
/// `lumen_app_api::limits::TABLE_TEXT_BYTES`).
pub const TABLE_TEXT_BYTES: usize = 4096;

/// Decoded payload of a `Stream::Linux` event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxEventKind {
    Syscall(Syscall),
    PageFault(PageFault),
    FutexWait(FutexWait),
}

/// One decoded recent `Stream::Linux` event, ordered by `tsc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxEvent {
    pub seq: u64,
    pub tsc: u64,
    pub pid: u32,
    pub kind: LinuxEventKind,
}

impl LinuxEvent {
    /// Human-readable single-line summary for X-ray's recent-events list.
    pub fn format_line(&self, tsc_hz: u64) -> String {
        match self.kind {
            LinuxEventKind::Syscall(sc) => {
                let dur = format_duration(sc.ticks, tsc_hz);
                match syscall_name(sc.nr) {
                    Some(name) => format!("p{} t{} {name}()={} ({dur})", self.pid, sc.tid, sc.ret),
                    None => format!("p{} t{} #{}()={} ({dur})", self.pid, sc.tid, sc.nr, sc.ret),
                }
            }
            LinuxEventKind::PageFault(pf) => {
                format!("p{} pf {} {:#x} err={:#x}", self.pid, pf.outcome.name(), pf.cr2, pf.err)
            }
            LinuxEventKind::FutexWait(fw) => {
                let dur = format_duration(fw.ticks, tsc_hz);
                format!("p{} futex {:#x} ret={} ({dur})", self.pid, fw.uaddr, fw.result)
            }
        }
    }
}

/// Aggregated Linux workload view for one live process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxProc {
    pub pid: u32,
    pub syscalls_total: u64,
    pub syscalls_per_sec: u64,
    /// Top [`TOP_SYSCALLS`] syscalls by count descending, ties broken by nr ascending.
    pub top_syscalls: Vec<(u32, u32)>,
    pub faults: [u64; FaultOutcome::COUNT],
    pub futex_waits: u64,
    pub futex_wait_ticks: u64,
}

impl LinuxProc {
    /// Exact total events counted by the kernel for this process.
    pub fn total_events(&self) -> u64 {
        let faults: u64 = self.faults.iter().copied().fold(0u64, u64::saturating_add);
        self.syscalls_total.saturating_add(faults).saturating_add(self.futex_waits)
    }

    /// Fault count for `outcome`.
    pub fn fault_count(&self, outcome: FaultOutcome) -> u64 {
        self.faults[outcome.index()]
    }

    /// Format at most `max` top syscalls (e.g. `getppid=1000,write=4` or `-`).
    pub fn format_top_syscalls(&self, max: usize) -> String {
        if self.top_syscalls.is_empty() || max == 0 {
            return String::from("-");
        }
        let mut out = String::new();
        for (i, &(nr, count)) in self.top_syscalls.iter().take(max).enumerate() {
            if i > 0 {
                out.push(',');
            }
            match syscall_name(u64::from(nr)) {
                Some(name) => {
                    let _ = write!(out, "{name}={count}");
                }
                None => {
                    let _ = write!(out, "#{nr}={count}");
                }
            }
        }
        out
    }

    /// Format non-zero fault outcomes cell (e.g. `Anon=64,Cow=32` or `-`).
    pub fn format_faults(&self) -> String {
        let mut out = String::new();
        for outcome in FaultOutcome::ALL {
            let n = self.fault_count(outcome);
            if n == 0 {
                continue;
            }
            if !out.is_empty() {
                out.push(',');
            }
            let _ = write!(out, "{}={n}", outcome.name());
        }
        if out.is_empty() { String::from("-") } else { out }
    }

    /// Format futex waits and total wait time cell (e.g. `1 (420us)` or `0`).
    pub fn format_futex(&self, tsc_hz: u64) -> String {
        if self.futex_waits == 0 {
            String::from("0")
        } else {
            format!("{} ({})", self.futex_waits, format_duration(self.futex_wait_ticks, tsc_hz))
        }
    }
}

/// Format TSC `ticks` using `tsc_hz` (ns/us/ms/s), or raw ticks if uncalibrated.
pub fn format_duration(ticks: u64, tsc_hz: u64) -> String {
    if tsc_hz == 0 {
        return format!("{ticks}t");
    }
    let ns = ((u128::from(ticks) * 1_000_000_000) / u128::from(tsc_hz)) as u64;
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{}us", ns / 1_000)
    } else if ns < 1_000_000_000 {
        format!("{}ms", ns / 1_000_000)
    } else {
        format!("{}.{}s", ns / 1_000_000_000, (ns % 1_000_000_000) / 100_000_000)
    }
}

/// Aggregation of `Stream::Linux` events and exact per-process counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxView {
    since: Vec<u64>,
    events_read: BTreeMap<u32, u64>,
    ring_missed: u64,
    odd: u64,
    recent: Vec<LinuxEvent>,
    procs: Vec<LinuxProc>,
    prev_syscalls: BTreeMap<u32, u64>,
    prev_ns: Option<u64>,
    tsc_hz: u64,
    filter_mode: LinuxTraceMode,
    filter_pid: u32,
}

impl LinuxView {
    /// Create a fresh view for `cpus` CPUs, starting each ring read from 0.
    pub fn new(cpus: usize) -> Self {
        Self {
            since: alloc::vec![0; cpus],
            events_read: BTreeMap::new(),
            ring_missed: 0,
            odd: 0,
            recent: Vec::with_capacity(RECENT_EVENTS),
            procs: Vec::new(),
            prev_syscalls: BTreeMap::new(),
            prev_ns: None,
            tsc_hz: 0,
            filter_mode: LinuxTraceMode::Off,
            filter_pid: 0,
        }
    }

    pub fn cpus(&self) -> usize {
        self.since.len()
    }

    /// Sequence number where CPU `cpu`'s next `Stream::Linux` read starts.
    pub fn since(&self, cpu: usize) -> u64 {
        self.since[cpu]
    }

    /// Consume one `trace_read` batch from CPU `cpu`'s `Stream::Linux` ring,
    /// merging decoded events into the 32-entry recent list in ascending `tsc`
    /// order. Malformed `Stream::Linux` events are counted both as `odd` and
    /// as read for `e.pid` so they do not inflate [`Self::lost`].
    pub fn read(&mut self, cpu: usize, next: u64, missed: u64, events: &[Event]) {
        self.since[cpu] = next;
        self.ring_missed = self.ring_missed.saturating_add(missed);
        let mut added = false;
        for e in events {
            let decoded = match e.kind {
                kind::SYSCALL => Syscall::decode(e).map(LinuxEventKind::Syscall),
                kind::PAGE_FAULT => PageFault::decode(e).map(LinuxEventKind::PageFault),
                kind::FUTEX_WAIT => FutexWait::decode(e).map(LinuxEventKind::FutexWait),
                _ => None,
            };
            if kind::stream_of(e.kind) == Stream::Linux && e.pid != 0 {
                let count = self.events_read.entry(e.pid).or_insert(0);
                *count = count.saturating_add(1);
            }
            let Some(kind) = decoded else {
                self.odd = self.odd.saturating_add(1);
                continue;
            };
            self.recent.push(LinuxEvent { seq: e.seq, tsc: e.tsc, pid: e.pid, kind });
            added = true;
        }
        if added {
            self.recent.sort_by_key(|ev| (ev.tsc, ev.seq, ev.pid));
            if self.recent.len() > RECENT_EVENTS {
                let drop_n = self.recent.len() - RECENT_EVENTS;
                self.recent.drain(..drop_n);
            }
        }
    }

    /// Apply a live per-process exact counter snapshot at timestamp `now_ns`.
    ///
    /// Idle processes are already omitted by the kernel (`process::linux_trace_counts`).
    /// Processes are sorted by `syscalls_per_sec` descending, breaking ties by
    /// `pid` ascending. Pids absent from `snapshots` are pruned from
    /// `events_read` so a later reused pid does not under-count [`Self::lost`].
    pub fn update_counts(&mut self, now_ns: u64, header: &LinuxCountsHeader, snapshots: &[LinuxProcCounts]) {
        self.update_header(header);
        let dt_ns = self.prev_ns.and_then(|prev| now_ns.checked_sub(prev)).filter(|&d| d > 0);
        let mut next_prev = BTreeMap::new();
        let mut procs = Vec::with_capacity(snapshots.len());
        for s in snapshots {
            let prev = self.prev_syscalls.get(&s.pid).copied().unwrap_or(0);
            let syscalls_per_sec = match dt_ns {
                Some(dt) => {
                    let delta = s.syscalls_total.saturating_sub(prev);
                    ((u128::from(delta) * 1_000_000_000) / u128::from(dt)) as u64
                }
                None => 0,
            };
            next_prev.insert(s.pid, s.syscalls_total);
            let mut top = s.syscalls.clone();
            top.retain(|&(_, count)| count > 0);
            top.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            top.truncate(TOP_SYSCALLS);
            procs.push(LinuxProc {
                pid: s.pid,
                syscalls_total: s.syscalls_total,
                syscalls_per_sec,
                top_syscalls: top,
                faults: s.faults,
                futex_waits: s.futex_waits,
                futex_wait_ticks: s.futex_wait_ticks,
            });
        }
        procs.sort_unstable_by(|a, b| b.syscalls_per_sec.cmp(&a.syscalls_per_sec).then_with(|| a.pid.cmp(&b.pid)));
        self.events_read.retain(|pid, _| next_prev.contains_key(pid));
        self.prev_syscalls = next_prev;
        self.prev_ns = Some(now_ns);
        self.procs = procs;
    }

    /// Update the tracked kernel filter state from a decoded header's `(mode, pid)`.
    pub fn set_filter(&mut self, mode: LinuxTraceMode, pid: u32) {
        self.filter_mode = mode;
        self.filter_pid = pid;
    }

    /// Update the tracked kernel filter state and TSC frequency from a
    /// header-only reply (e.g. after `BufferTooSmall` wrote only the 24-byte
    /// header).
    pub fn update_header(&mut self, header: &LinuxCountsHeader) {
        self.tsc_hz = header.tsc_hz;
        self.set_filter(header.trace_mode().unwrap_or(LinuxTraceMode::Off), header.pid);
    }

    /// Whether the kernel's global Linux trace filter is currently enabled.
    pub fn is_tracing(&self) -> bool {
        self.filter_mode != LinuxTraceMode::Off
    }

    /// Display string for the `LinuxTrace` label from the kernel's filter.
    pub fn filter_label(&self) -> String {
        match self.filter_mode {
            LinuxTraceMode::Off => String::from("off"),
            LinuxTraceMode::All => String::from("all"),
            LinuxTraceMode::Pid => format!("pid {}", self.filter_pid),
        }
    }

    pub fn procs(&self) -> &[LinuxProc] {
        &self.procs
    }

    pub fn recent(&self) -> &[LinuxEvent] {
        &self.recent
    }

    pub fn tsc_hz(&self) -> u64 {
        self.tsc_hz
    }

    pub fn odd(&self) -> u64 {
        self.odd
    }

    pub fn ring_missed(&self) -> u64 {
        self.ring_missed
    }

    /// Counters minus events read, an upper bound at the snapshot (events
    /// recorded between the ring read and the counter snapshot may appear as
    /// lost until the next refresh reads them).
    pub fn lost(&self) -> u64 {
        self.procs
            .iter()
            .map(|p| {
                let read = self.events_read.get(&p.pid).copied().unwrap_or(0);
                p.total_events().saturating_sub(read)
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Automation `table` value (ARCHITECTURE section 11): whole rows joined by
    /// `\n`, 5 tab-separated cells per row (`pid`, `syscalls/s`, `top`,
    /// `faults`, `futex`), capped to [`TABLE_TEXT_BYTES`]. When processes do
    /// not all fit, emits a final `+N more\t\t\t\t` row.
    pub fn table_text(&self) -> String {
        let mut out = String::from("pid\tsyscalls/s\ttop\tfaults\tfutex");
        let total = self.procs.len();
        let mut row = String::new();
        for (i, p) in self.procs.iter().enumerate() {
            row.clear();
            let _ = write!(
                row,
                "\n{}\t{}/s\t{}\t{}\t{}",
                p.pid,
                p.syscalls_per_sec,
                p.format_top_syscalls(TOP_SYSCALLS),
                p.format_faults(),
                p.format_futex(self.tsc_hz)
            );
            let remaining_after = total - i - 1;
            let reserve = if remaining_after == 0 { 0 } else { more_row_len(remaining_after) };
            if out.len() + row.len() + reserve <= TABLE_TEXT_BYTES {
                out.push_str(&row);
            } else {
                let omitted = total - i;
                let footer = format!("\n+{omitted} more\t\t\t\t");
                debug_assert_eq!(footer.len(), more_row_len(omitted));
                if out.len() + footer.len() <= TABLE_TEXT_BYTES {
                    out.push_str(&footer);
                }
                break;
            }
        }
        out
    }
}

/// Byte length of `"\n+{n} more\t\t\t\t"` without allocating.
fn more_row_len(n: usize) -> usize {
    let mut digits = 1usize;
    let mut x = n / 10;
    while x > 0 {
        digits += 1;
        x /= 10;
    }
    // "\n+" (2) + digits + " more\t\t\t\t" (9)
    11 + digits
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn hdr(tsc_hz: u64) -> LinuxCountsHeader {
        LinuxCountsHeader { count: 0, needed: 0, mode: 1, pid: 0, tsc_hz }
    }

    fn sc_ev(seq: u64, tsc: u64, pid: u32, nr: u64, ret: i64, ticks: u64, tid: u32) -> Event {
        Event { seq, tsc, cpu: 0, kind: kind::SYSCALL, pid, args: Syscall { nr, ret, ticks, tid }.args() }
    }

    fn pf_ev(seq: u64, tsc: u64, pid: u32, cr2: u64, outcome: FaultOutcome) -> Event {
        Event {
            seq,
            tsc,
            cpu: 0,
            kind: kind::PAGE_FAULT,
            pid,
            args: PageFault { cr2, err: 0x6, outcome, rip: 0x40_1000, ticks: 50 }.args(),
        }
    }

    fn fx_ev(seq: u64, tsc: u64, pid: u32, uaddr: u64, ticks: u64, result: i64) -> Event {
        Event {
            seq,
            tsc,
            cpu: 0,
            kind: kind::FUTEX_WAIT,
            pid,
            args: FutexWait { uaddr, ticks, result, op: 0x80 }.args(),
        }
    }

    #[test]
    fn aggregates_top_five_syscalls_rates_faults_and_futex() {
        let mut v = LinuxView::new(2);
        let snap1 = LinuxProcCounts {
            pid: 10,
            syscalls_total: 100,
            // 6 non-zero + 1 zero entry: tests top-5 truncation and tie-breaking.
            syscalls: vec![(0, 10), (1, 20), (3, 0), (9, 5), (110, 50), (202, 5), (257, 10)],
            faults: [64, 3, 0, 2, 1, 0, 0, 0],
            futex_waits: 1,
            futex_wait_ticks: 2_000_000, // 1 ms at 2 GHz
        };
        // <= 5 entries including a 0-count entry: the zero entry would remain
        // visible after truncate(5) if zero-filtering were removed.
        let snap_few = LinuxProcCounts {
            pid: 12,
            syscalls_total: 30,
            syscalls: vec![(1, 20), (3, 0), (0, 10)],
            ..Default::default()
        };
        // First snapshot establishes baseline (dt = None -> rate 0).
        v.update_counts(1_000_000_000, &hdr(2_000_000_000), &[snap1.clone(), snap_few]);
        assert_eq!(v.procs().len(), 2);
        let p = &v.procs()[0];
        assert_eq!(p.pid, 10);
        assert_eq!(p.syscalls_per_sec, 0);
        // Top 5 sorted by count desc, then nr asc: 110(50), 1(20), 0(10), 257(10), 9(5).
        assert_eq!(p.top_syscalls, vec![(110, 50), (1, 20), (0, 10), (257, 10), (9, 5)]);
        assert_eq!(p.format_top_syscalls(TOP_SYSCALLS), "getppid=50,write=20,read=10,openat=10,mmap=5");
        assert_eq!(p.format_top_syscalls(TABLE_TOP_SYSCALLS), "getppid=50,write=20,read=10");
        assert_eq!(p.format_top_syscalls(0), "-");
        assert_eq!(p.format_faults(), "Anon=64,File=3,Stack=2,Spurious=1");
        assert_eq!(p.format_futex(2_000_000_000), "1 (1ms)");
        // Zero-count entry was dropped even with fewer than TOP_SYSCALLS entries.
        assert_eq!(v.procs()[1].pid, 12);
        assert_eq!(v.procs()[1].top_syscalls, vec![(1, 20), (0, 10)]);

        // Same timestamp twice (dt == 0) must not divide by zero and yields rate 0.
        v.update_counts(1_000_000_000, &hdr(2_000_000_000), core::slice::from_ref(&snap1));
        assert_eq!(v.procs()[0].syscalls_per_sec, 0);

        // Half a second later with +500 syscalls -> 1000/s.
        let mut snap2 = snap1;
        snap2.syscalls_total = 600;
        snap2.syscalls[4].1 = 550;
        v.update_counts(1_500_000_000, &hdr(2_000_000_000), &[snap2]);
        assert_eq!(v.procs()[0].syscalls_per_sec, 1000);
    }

    #[test]
    fn lost_is_upper_bound_counters_minus_events_read_per_live_process() {
        let mut v = LinuxView::new(1);
        // Read 3 valid events + 1 malformed Stream::Linux event for pid 4,
        // and 2 events for pid 99 (which will exit and later be reused).
        v.read(
            0,
            6,
            10,
            &[
                sc_ev(0, 100, 4, 110, 3, 20, 4),
                pf_ev(1, 200, 4, 0x1000, FaultOutcome::Anon),
                fx_ev(2, 300, 4, 0x2000, 500, 0),
                Event { seq: 3, tsc: 350, cpu: 0, kind: kind::PAGE_FAULT, pid: 4, args: [0x3000, 0, 0, 0] },
                sc_ev(4, 400, 99, 1, 5, 10, 99),
                sc_ev(5, 500, 99, 3, 0, 10, 99),
            ],
        );
        assert_eq!(v.since(0), 6);
        assert_eq!(v.ring_missed(), 10);
        assert_eq!(v.odd(), 1);
        // Exact counters say pid 4 had 10 syscalls + 2 faults + 1 futex = 13 events
        // (4 read including the malformed one -> 9 lost), pid 5 had 32 CoW faults
        // (0 read -> 32 lost). pid 99 has exited and is pruned from events_read.
        let p4 = LinuxProcCounts {
            pid: 4,
            syscalls_total: 10,
            syscalls: vec![(110, 10)],
            faults: [2, 0, 0, 0, 0, 0, 0, 0],
            futex_waits: 1,
            futex_wait_ticks: 500,
        };
        let p5 = LinuxProcCounts {
            pid: 5,
            syscalls_total: 0,
            syscalls: vec![],
            faults: [0, 0, 32, 0, 0, 0, 0, 0],
            futex_waits: 0,
            futex_wait_ticks: 0,
        };
        v.update_counts(500_000_000, &hdr(1_000_000_000), &[p5.clone(), p4.clone()]);
        assert_eq!(v.procs().iter().map(|p| p.pid).collect::<Vec<_>>(), vec![4, 5]);
        assert_eq!(v.lost(), 9 + 32);

        // Pid 99 is reused later with 2 new syscalls and 0 new ring events:
        // because old pid 99's events_read was pruned, lost includes both (2).
        let p99 = LinuxProcCounts { pid: 99, syscalls_total: 2, syscalls: vec![(1, 2)], ..Default::default() };
        v.update_counts(1_000_000_000, &hdr(1_000_000_000), &[p4, p5, p99]);
        assert_eq!(v.lost(), 9 + 32 + 2);
    }

    #[test]
    fn recent_events_are_merged_by_tsc_and_bounded() {
        let mut v = LinuxView::new(2);
        // CPU 0 reports tsc 300, 500; CPU 1 reports earlier tsc 200, 400.
        v.read(0, 2, 0, &[sc_ev(0, 300, 4, 110, 1, 10, 4), sc_ev(1, 500, 4, 1, 2, 10, 4)]);
        v.read(1, 2, 0, &[sc_ev(0, 200, 5, 0, 3, 10, 5), sc_ev(1, 400, 5, 3, 0, 10, 5)]);
        let tscs: Vec<u64> = v.recent().iter().map(|e| e.tsc).collect();
        assert_eq!(tscs, vec![200, 300, 400, 500]);

        // Malformed / wrong-stream events increment odd and don't enter recent.
        let bad = [
            Event { seq: 2, tsc: 600, kind: kind::IRQ, args: [0x54, 0, 0, 0], ..Event::default() },
            Event { seq: 3, tsc: 601, kind: kind::PAGE_FAULT, pid: 4, args: [0x1000, 0, 0, 0], ..Event::default() },
            Event { seq: 4, tsc: 602, kind: kind::SYSCALL, pid: 4, args: [0, 0, 0, 1 << 32], ..Event::default() },
            Event { seq: 5, tsc: 603, kind: kind::FUTEX_WAIT, pid: 4, args: [0, 0, 0, 1 << 32], ..Event::default() },
        ];
        v.read(0, 6, 0, &bad);
        assert_eq!(v.odd(), 4);
        assert_eq!(v.recent().len(), 4);

        // Adding 40 newer events keeps only the latest RECENT_EVENTS (32) by tsc.
        let many: Vec<Event> = (0..40u64).map(|i| sc_ev(10 + i, 1000 + i * 10, 7, 110, 1, 10, 7)).collect();
        v.read(0, 50, 0, &many);
        assert_eq!(v.recent().len(), RECENT_EVENTS);
        assert_eq!(v.recent().first().unwrap().tsc, 1000 + 8 * 10);
        assert_eq!(v.recent().last().unwrap().tsc, 1000 + 39 * 10);
    }

    #[test]
    fn table_text_sorts_by_rate_and_caps_100_processes_with_more_row() {
        let mut v = LinuxView::new(1);
        let h = hdr(1_000_000_000);
        // Baseline at t = 1s with 100 processes (pids 10..110).
        let base: Vec<LinuxProcCounts> = (10..110u32)
            .map(|pid| LinuxProcCounts {
                pid,
                syscalls_total: 100,
                syscalls: vec![(110, 50), (1, 30), (0, 20)],
                faults: [10, 2, 1, 0, 0, 0, 0, 0],
                futex_waits: 1,
                futex_wait_ticks: 100_000,
            })
            .collect();
        v.update_counts(1_000_000_000, &h, &base);

        // At t = 2s, give higher pids higher rates, with a tie between pid 109 and pid 50.
        let next: Vec<LinuxProcCounts> = (10..110u32)
            .map(|pid| {
                let delta = if pid == 50 || pid == 109 { 5000 } else { u64::from(pid) * 10 };
                LinuxProcCounts {
                    pid,
                    syscalls_total: 100 + delta,
                    syscalls: vec![(110, 50 + delta as u32), (1, 30), (0, 20), (9, 5), (257, 3)],
                    faults: [64, 8, 32, 2, 0, 0, 0, 0],
                    futex_waits: 2,
                    futex_wait_ticks: 420_000,
                }
            })
            .collect();
        v.update_counts(2_000_000_000, &h, &next);

        assert_eq!(v.procs().len(), 100);
        // Tie at 5000/s broken by pid ascending (50 before 109), then 108, 107, ...
        assert_eq!(v.procs()[0].pid, 50);
        assert_eq!(v.procs()[0].syscalls_per_sec, 5000);
        assert_eq!(v.procs()[1].pid, 109);
        assert_eq!(v.procs()[1].syscalls_per_sec, 5000);
        assert_eq!(v.procs()[2].pid, 108);

        assert_eq!(TABLE_TEXT_BYTES, 4096);
        let text = v.table_text();
        assert!(text.len() <= TABLE_TEXT_BYTES, "len {} > {}", text.len(), TABLE_TEXT_BYTES);
        let lines: Vec<&str> = text.split('\n').collect();
        assert_eq!(lines[0], "pid\tsyscalls/s\ttop\tfaults\tfutex");
        // Every row has 5 tab-separated cells (never cut mid-row).
        for line in &lines {
            assert_eq!(line.split('\t').count(), 5, "row must have 5 cells: {line:?}");
        }
        // First two data rows match rate-desc, pid-asc order.
        assert!(lines[1].starts_with("50\t5000/s\t"));
        assert!(lines[2].starts_with("109\t5000/s\t"));
        // Final row is `+N more\t\t\t\t` where shown + N == 100.
        let shown_procs = lines.len() - 2; // minus header and `+N more`
        assert!(shown_procs > 0 && shown_procs < 100);
        let expected_more = format!("+{} more\t\t\t\t", 100 - shown_procs);
        assert_eq!(*lines.last().unwrap(), expected_more);
        // One more row plus the updated footer would exceed TABLE_TEXT_BYTES.
        let next_p = &v.procs()[shown_procs];
        let next_row = format!(
            "\n{}\t{}/s\t{}\t{}\t{}",
            next_p.pid,
            next_p.syscalls_per_sec,
            next_p.format_top_syscalls(TOP_SYSCALLS),
            next_p.format_faults(),
            next_p.format_futex(v.tsc_hz())
        );
        let without_footer = text.len() - (expected_more.len() + 1);
        let next_footer_len = more_row_len(100 - shown_procs - 1);
        assert!(without_footer + next_row.len() + next_footer_len > TABLE_TEXT_BYTES);
    }

    #[test]
    fn table_text_reserves_room_for_more_footer() {
        // Construct a table whose penultimate row fits alone inside TABLE_TEXT_BYTES
        // with fewer bytes remaining than `"\n+1 more\t\t\t\t"` needs (12 bytes),
        // followed by one final row. The penultimate row must be omitted so
        // `+2 more\t\t\t\t` fits cleanly within TABLE_TEXT_BYTES.
        let mut v = LinuxView::new(1);
        let h = hdr(1_000_000_000);
        // Header is 31 bytes ("pid\tsyscalls/s\ttop\tfaults\tfutex").
        // Each row with 4-digit pid, "0/s", 5 syscalls, faults, "0": measure exact length.
        let make_proc = |pid: u32, extra_fault: u64| LinuxProcCounts {
            pid,
            syscalls_total: 100,
            syscalls: vec![(110, 50), (257, 20), (9, 10), (1, 10), (0, 10)],
            faults: [64, 8, 32, extra_fault, 0, 0, 0, 0],
            futex_waits: 0,
            futex_wait_ticks: 0,
        };
        let mut snaps = Vec::new();
        let mut cur_len = "pid\tsyscalls/s\ttop\tfaults\tfutex".len();
        let mut pid = 1000u32;
        // Pack rows until adding one more standard row leaves < 12 bytes (and >= 0 bytes).
        let sample_row_len = {
            let mut tmp = LinuxView::new(1);
            tmp.update_counts(1_000_000_000, &h, &[make_proc(1000, 0)]);
            tmp.table_text().len() - cur_len
        };
        while cur_len + sample_row_len <= TABLE_TEXT_BYTES - sample_row_len {
            snaps.push(make_proc(pid, 0));
            cur_len += sample_row_len;
            pid += 1;
        }
        // Now `rem = TABLE_TEXT_BYTES - cur_len` is in `[sample_row_len, 2 * sample_row_len)`.
        // Craft a single penultimate row whose length leaves 1..=11 bytes (< 12 = more_row_len(1)).
        let rem = TABLE_TEXT_BYTES - cur_len;
        let target_penult_len = rem - 5; // leaves exactly 5 bytes (< 12)
        // Build a proc whose formatted row length matches `target_penult_len` by adjusting
        // fault count digits / syscall count digits.
        let mut penult = LinuxProcCounts {
            pid,
            syscalls_total: 100,
            syscalls: vec![(110, 50), (257, 20), (9, 10), (1, 10), (0, 10)],
            faults: [1, 1, 1, 1, 1, 1, 1, 1],
            futex_waits: 0,
            futex_wait_ticks: 0,
        };
        // Trim non-zero faults or add digits until exact length matches.
        let row_len_of = |p: &LinuxProcCounts| {
            let mut tmp = LinuxView::new(1);
            tmp.update_counts(1_000_000_000, &h, core::slice::from_ref(p));
            tmp.table_text().len() - "pid\tsyscalls/s\ttop\tfaults\tfutex".len()
        };
        let mut f_idx = FaultOutcome::COUNT;
        while row_len_of(&penult) > target_penult_len && f_idx > 0 {
            f_idx -= 1;
            penult.faults[f_idx] = 0;
        }
        // Pad digits in faults[0] (each *10 adds 1 byte) until within target_penult_len.
        while row_len_of(&penult) < target_penult_len {
            penult.faults[0] = penult.faults[0].saturating_mul(10).max(1);
        }
        let penult_len = row_len_of(&penult);
        assert!(cur_len + penult_len <= TABLE_TEXT_BYTES, "penultimate row must fit alone");
        assert!(
            cur_len + penult_len + more_row_len(1) > TABLE_TEXT_BYTES,
            "penultimate row must leave less than footer room"
        );
        let shown_before = snaps.len();
        snaps.push(penult);
        snaps.push(make_proc(pid + 1, 0));

        v.update_counts(1_000_000_000, &h, &snaps);
        let text = v.table_text();
        assert!(text.len() <= TABLE_TEXT_BYTES);
        let lines: Vec<&str> = text.split('\n').collect();
        // Header + `shown_before` rows + `+2 more` (penultimate omitted to keep footer room).
        assert_eq!(lines.len(), 1 + shown_before + 1);
        assert_eq!(*lines.last().unwrap(), "+2 more\t\t\t\t");
    }

    #[test]
    fn table_text_uses_tabs_and_newlines_with_five_columns() {
        let mut v = LinuxView::new(1);
        let snap = LinuxProcCounts {
            pid: 4,
            syscalls_total: 1000,
            syscalls: vec![(110, 1000)],
            faults: [64, 0, 32, 0, 0, 0, 0, 0],
            futex_waits: 1,
            futex_wait_ticks: 420_000,
        };
        v.update_counts(1_000_000_000, &hdr(1_000_000_000), &[snap]);
        let text = v.table_text();
        let rows: Vec<&str> = text.split('\n').collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], "pid\tsyscalls/s\ttop\tfaults\tfutex");
        let cols: Vec<&str> = rows[1].split('\t').collect();
        assert_eq!(cols, vec!["4", "0/s", "getppid=1000", "Anon=64,Cow=32", "1 (420us)"]);
        assert!(v.is_tracing());
        assert_eq!(v.filter_label(), "all");
        v.update_header(&LinuxCountsHeader { mode: 2, pid: 42, ..hdr(1_000_000_000) });
        assert!(v.is_tracing());
        assert_eq!(v.filter_label(), "pid 42");
        v.update_header(&LinuxCountsHeader { mode: 0, pid: 0, ..hdr(1_000_000_000) });
        assert!(!v.is_tracing());
        assert_eq!(v.filter_label(), "off");
    }

    #[test]
    fn format_duration_handles_uncalibrated_and_scales() {
        assert_eq!(format_duration(123, 0), "123t");
        assert_eq!(format_duration(500, 1_000_000_000), "500ns");
        assert_eq!(format_duration(1_000, 1_000_000_000), "1us");
        assert_eq!(format_duration(420_000, 1_000_000_000), "420us");
        assert_eq!(format_duration(12_000_000, 1_000_000_000), "12ms");
        assert_eq!(format_duration(1_500_000_000, 1_000_000_000), "1.5s");
    }
}
