//! X-ray's Linux workload aggregation (`LinuxView`, M11 X): combines exact
//! per-process counters (`trace_linux_counts`) with the lossy `Stream::Linux`
//! event rings (`SYSCALL`, `PAGE_FAULT`, `FUTEX_WAIT`). Host-tested, `no_std`
//! with `alloc`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use lumen_trace::Event;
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

/// One live process's exact counters from `trace_linux_counts` (or replay).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcCountsSnapshot {
    pub pid: u32,
    pub syscalls_total: u64,
    pub syscalls: Vec<(u32, u32)>,
    pub faults: [u32; FaultOutcome::COUNT],
    pub futex_waits: u32,
    pub futex_wait_ticks: u64,
}

/// Decoded payload of a `Stream::Linux` event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxEventKind {
    Syscall(Syscall),
    PageFault(PageFault),
    FutexWait(FutexWait),
}

/// One decoded recent `Stream::Linux` event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxEvent {
    pub seq: u64,
    pub tsc: u64,
    pub cpu: u16,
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
    pub faults: [u32; FaultOutcome::COUNT],
    pub futex_waits: u32,
    pub futex_wait_ticks: u64,
}

impl LinuxProc {
    /// Exact total events counted by the kernel for this process.
    pub fn total_events(&self) -> u64 {
        let faults: u64 = self.faults.iter().map(|&n| u64::from(n)).sum();
        self.syscalls_total.saturating_add(faults).saturating_add(u64::from(self.futex_waits))
    }

    /// Fault count for `outcome`.
    pub fn fault_count(&self, outcome: FaultOutcome) -> u32 {
        self.faults[outcome.index()]
    }

    /// Format top syscalls cell (e.g. `getppid=1000,write=4` or `-`), up to
    /// [`TOP_SYSCALLS`] entries.
    pub fn format_top_syscalls(&self) -> String {
        self.format_top_syscalls_n(TOP_SYSCALLS)
    }

    /// Format at most `max` top syscalls (e.g. `getppid=1000,write=4` or `-`).
    pub fn format_top_syscalls_n(&self, max: usize) -> String {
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
    recent: VecDeque<LinuxEvent>,
    procs: Vec<LinuxProc>,
    prev_syscalls: BTreeMap<u32, u64>,
    prev_ns: Option<u64>,
    tsc_hz: u64,
}

impl LinuxView {
    /// Create a fresh view for `cpus` CPUs, starting each ring read from 0.
    pub fn new(cpus: usize) -> Self {
        Self {
            since: alloc::vec![0; cpus],
            events_read: BTreeMap::new(),
            ring_missed: 0,
            odd: 0,
            recent: VecDeque::with_capacity(RECENT_EVENTS),
            procs: Vec::new(),
            prev_syscalls: BTreeMap::new(),
            prev_ns: None,
            tsc_hz: 0,
        }
    }

    pub fn cpus(&self) -> usize {
        self.since.len()
    }

    /// Sequence number where CPU `cpu`'s next `Stream::Linux` read starts.
    pub fn since(&self, cpu: usize) -> u64 {
        self.since[cpu]
    }

    /// Consume one `trace_read` batch from CPU `cpu`'s `Stream::Linux` ring.
    pub fn read(&mut self, cpu: usize, next: u64, missed: u64, events: &[Event]) {
        self.since[cpu] = next;
        self.ring_missed = self.ring_missed.saturating_add(missed);
        for e in events {
            let decoded = match e.kind {
                kind::SYSCALL => Syscall::decode(e).map(LinuxEventKind::Syscall),
                kind::PAGE_FAULT => PageFault::decode(e).map(LinuxEventKind::PageFault),
                kind::FUTEX_WAIT => FutexWait::decode(e).map(LinuxEventKind::FutexWait),
                k if kind::stream_of(k) != Stream::Linux => None,
                _ => None,
            };
            let Some(kind) = decoded else {
                self.odd = self.odd.saturating_add(1);
                continue;
            };
            let count = self.events_read.entry(e.pid).or_insert(0);
            *count = count.saturating_add(1);
            if self.recent.len() == RECENT_EVENTS {
                self.recent.pop_front();
            }
            self.recent.push_back(LinuxEvent { seq: e.seq, tsc: e.tsc, cpu: e.cpu, pid: e.pid, kind });
        }
    }

    /// Apply a live per-process exact counter snapshot at timestamp `now_ns`.
    pub fn update_counts(&mut self, now_ns: u64, tsc_hz: u64, snapshots: &[ProcCountsSnapshot]) {
        self.tsc_hz = tsc_hz;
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
        procs.sort_unstable_by_key(|p| p.pid);
        // Prune exited processes from `events_read` so dead pids don't accumulate.
        self.events_read.retain(|pid, _| next_prev.contains_key(pid));
        self.prev_syscalls = next_prev;
        self.prev_ns = Some(now_ns);
        self.procs = procs;
    }

    pub fn procs(&self) -> &[LinuxProc] {
        &self.procs
    }

    pub fn recent(&self) -> &VecDeque<LinuxEvent> {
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

    /// Exact events lost from the lossy ring across live processes:
    /// exact counters minus decoded `Stream::Linux` events read.
    pub fn lost(&self) -> u64 {
        self.procs
            .iter()
            .map(|p| {
                let read = self.events_read.get(&p.pid).copied().unwrap_or(0);
                p.total_events().saturating_sub(read)
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Automation `table` value (ARCHITECTURE section 11): rows joined by `\n`,
    /// 5 tab-separated cells per row (`pid`, `syscalls/s`, `top`, `faults`, `futex`).
    pub fn table_text(&self) -> String {
        let mut out = String::from("pid\tsyscalls/s\ttop\tfaults\tfutex");
        for p in &self.procs {
            let _ = write!(
                out,
                "\n{}\t{}/s\t{}\t{}\t{}",
                p.pid,
                p.syscalls_per_sec,
                p.format_top_syscalls(),
                p.format_faults(),
                p.format_futex(self.tsc_hz)
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sc_ev(seq: u64, pid: u32, nr: u64, ret: i64, ticks: u64, tid: u32) -> Event {
        Event { seq, tsc: seq * 100, cpu: 0, kind: kind::SYSCALL, pid, args: Syscall { nr, ret, ticks, tid }.args() }
    }

    fn pf_ev(seq: u64, pid: u32, cr2: u64, outcome: FaultOutcome) -> Event {
        Event {
            seq,
            tsc: seq * 100,
            cpu: 0,
            kind: kind::PAGE_FAULT,
            pid,
            args: PageFault { cr2, err: 0x6, outcome, rip: 0x40_1000, ticks: 50 }.args(),
        }
    }

    fn fx_ev(seq: u64, pid: u32, uaddr: u64, ticks: u64, result: i64) -> Event {
        Event {
            seq,
            tsc: seq * 100,
            cpu: 0,
            kind: kind::FUTEX_WAIT,
            pid,
            args: FutexWait { uaddr, ticks, result, op: 0x80 }.args(),
        }
    }

    #[test]
    fn aggregates_top_five_syscalls_rates_faults_and_futex() {
        let mut v = LinuxView::new(2);
        let snap1 = ProcCountsSnapshot {
            pid: 10,
            syscalls_total: 100,
            syscalls: vec![(0, 10), (1, 20), (9, 5), (110, 50), (202, 5), (257, 10)],
            faults: [64, 3, 0, 2, 1, 0, 0, 0],
            futex_waits: 1,
            futex_wait_ticks: 2_000_000, // 1 ms at 2 GHz
        };
        // First snapshot establishes baseline (dt = None -> rate 0).
        v.update_counts(1_000_000_000, 2_000_000_000, core::slice::from_ref(&snap1));
        assert_eq!(v.procs().len(), 1);
        let p = &v.procs()[0];
        assert_eq!(p.syscalls_per_sec, 0);
        // Top 5 sorted by count desc, then nr asc: 110(50), 1(20), 0(10), 257(10), 9(5).
        assert_eq!(p.top_syscalls, vec![(110, 50), (1, 20), (0, 10), (257, 10), (9, 5)]);
        assert_eq!(p.format_top_syscalls(), "getppid=50,write=20,read=10,openat=10,mmap=5");
        assert_eq!(p.format_top_syscalls_n(TABLE_TOP_SYSCALLS), "getppid=50,write=20,read=10");
        assert_eq!(p.format_top_syscalls_n(0), "-");
        assert_eq!(p.format_faults(), "Anon=64,File=3,Stack=2,Spurious=1");
        assert_eq!(p.format_futex(2_000_000_000), "1 (1ms)");

        // Half a second later with +500 syscalls -> 1000/s.
        let mut snap2 = snap1.clone();
        snap2.syscalls_total = 600;
        snap2.syscalls[3].1 = 550;
        v.update_counts(1_500_000_000, 2_000_000_000, &[snap2]);
        assert_eq!(v.procs()[0].syscalls_per_sec, 1000);
    }

    #[test]
    fn lost_is_exact_counters_minus_events_read_per_live_process() {
        let mut v = LinuxView::new(1);
        // Read 3 events for pid 4 and 2 events for pid 99 (which will exit).
        v.read(
            0,
            5,
            10,
            &[
                sc_ev(0, 4, 110, 3, 20, 4),
                pf_ev(1, 4, 0x1000, FaultOutcome::Anon),
                fx_ev(2, 4, 0x2000, 500, 0),
                sc_ev(3, 99, 1, 5, 10, 99),
                sc_ev(4, 99, 3, 0, 10, 99),
            ],
        );
        assert_eq!(v.since(0), 5);
        assert_eq!(v.ring_missed(), 10);
        // Exact counters say pid 4 had 10 syscalls + 2 faults + 1 futex = 13 events,
        // and pid 5 had 32 CoW faults (0 read from ring). pid 99 has exited.
        let p4 = ProcCountsSnapshot {
            pid: 4,
            syscalls_total: 10,
            syscalls: vec![(110, 10)],
            faults: [2, 0, 0, 0, 0, 0, 0, 0],
            futex_waits: 1,
            futex_wait_ticks: 500,
        };
        let p5 = ProcCountsSnapshot {
            pid: 5,
            syscalls_total: 0,
            syscalls: vec![],
            faults: [0, 0, 32, 0, 0, 0, 0, 0],
            futex_waits: 0,
            futex_wait_ticks: 0,
        };
        v.update_counts(500_000_000, 1_000_000_000, &[p5, p4]);
        // Sorted by pid.
        assert_eq!(v.procs().iter().map(|p| p.pid).collect::<Vec<_>>(), vec![4, 5]);
        // pid 4 lost 13 - 3 = 10; pid 5 lost 32 - 0 = 32; dead pid 99 is pruned -> 42 lost.
        assert_eq!(v.lost(), 42);
    }

    #[test]
    fn malformed_and_wrong_stream_events_are_counted_odd_and_recent_is_bounded() {
        let mut v = LinuxView::new(1);
        let bad = [
            Event { seq: 0, kind: kind::IRQ, args: [0x54, 0, 0, 0], ..Event::default() },
            Event { seq: 1, kind: kind::PAGE_FAULT, args: [0x1000, 0, 0, 0], ..Event::default() }, // outcome 0
            Event { seq: 2, kind: kind::SYSCALL, args: [0, 0, 0, 1 << 32], ..Event::default() },   // bad tid
            Event { seq: 3, kind: kind::FUTEX_WAIT, args: [0, 0, 0, 1 << 32], ..Event::default() }, // bad op
        ];
        v.read(0, 4, 0, &bad);
        assert_eq!(v.odd(), 4);
        assert!(v.recent().is_empty());

        let many: Vec<Event> = (0..(RECENT_EVENTS as u64 + 10)).map(|i| sc_ev(4 + i, 7, 110, 1, 10, 7)).collect();
        v.read(0, 4 + many.len() as u64, 0, &many);
        assert_eq!(v.recent().len(), RECENT_EVENTS);
        assert_eq!(v.recent().front().unwrap().seq, 14);
        assert_eq!(v.recent().back().unwrap().seq, 4 + many.len() as u64 - 1);
    }

    #[test]
    fn table_text_uses_tabs_and_newlines_with_five_columns() {
        let mut v = LinuxView::new(1);
        let snap = ProcCountsSnapshot {
            pid: 4,
            syscalls_total: 1000,
            syscalls: vec![(110, 1000)],
            faults: [64, 0, 32, 0, 0, 0, 0, 0],
            futex_waits: 1,
            futex_wait_ticks: 420_000,
        };
        v.update_counts(1_000_000_000, 1_000_000_000, &[snap]);
        let text = v.table_text();
        let rows: Vec<Vec<&str>> = text.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], vec!["pid", "syscalls/s", "top", "faults", "futex"]);
        assert_eq!(rows[1], vec!["4", "0/s", "getppid=1000", "Anon=64,Cow=32", "1 (420us)"]);
    }

    #[test]
    fn format_duration_handles_uncalibrated_and_scales() {
        assert_eq!(format_duration(77, 0), "77t");
        assert_eq!(format_duration(500, 1_000_000_000), "500ns");
        assert_eq!(format_duration(42_000, 1_000_000_000), "42us");
        assert_eq!(format_duration(5_000_000, 1_000_000_000), "5ms");
        assert_eq!(format_duration(1_500_000_000, 1_000_000_000), "1.5s");
    }
}
