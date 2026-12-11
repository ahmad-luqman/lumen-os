//! The kernel trace ring: always-on, fixed-size binary events behind the boot
//! timeline ([`Timeline`]) and X-ray mode (M5). The lock-free ring itself is the
//! host-tested `lumen-trace` crate; this module owns the kernel's ring, the
//! event kinds and [`ktrace!`](crate::ktrace!).
//!
//! Timestamps are raw TSC ticks (the boot timeline converts its phases with
//! the frequency `time` calibrates; the shell's `trace` shows them raw). Each CPU
//! records into its own ring ([`ring_for`] selects by index), and each event
//! carries the CPU's index; the boot timeline reads the boot CPU's.
//!
//! X-ray's scheduler/IRQ/lock events go into a second set of rings, one per CPU
//! ([`xray_ring`]; [`record_run_queue`], [`record_irq`], [`record_lock_wait`]),
//! and Linux workload events (`SYSCALL`, `PAGE_FAULT`, `FUTEX_WAIT`, M11 X) go
//! into a third set of rings (`LINUX_RINGS`, off by default behind the global
//! Linux trace filter), so neither stream pushes the boot's events or the crash
//! report's last events out of the main rings. [`read`] reads any of the three
//! rings (`Stream::Main`, `Stream::Xray`, `Stream::Linux`) of any online CPU:
//! events since a sequence number, with the gap counted, as the `Trace`
//! capability (section 8) hands them to apps. Kind numbers, event layouts and
//! which ring each kind goes to are `lumen_trace::kind`'s.

use alloc::alloc::{Layout, alloc_zeroed};
use alloc::boxed::Box;
use core::fmt;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use lumen_trace::counts::LinuxTraceMode;
use lumen_trace::kind::{self, FutexWait, Irq, LockWait, PageFault, RunQueue, RunQueueOp, Switch, Syscall};
use lumen_trace::{Event, Missing, Since, Stream, TraceRing};

use crate::arch;

/// Events a ring holds (a power of two). 4096 × 56 bytes = 224 KiB a CPU.
pub const EVENTS: usize = 4096;

/// The boot ring exists before the heap; AP rings are published once and never freed.
struct Rings<const N: usize> {
    boot: TraceRing<N>,
    aps: [AtomicPtr<TraceRing<N>>; arch::MAX_CPUS - 1],
}

impl<const N: usize> Rings<N> {
    const fn new() -> Self {
        Self { boot: TraceRing::new(), aps: [const { AtomicPtr::new(core::ptr::null_mut()) }; arch::MAX_CPUS - 1] }
    }

    fn get(&self, cpu: usize) -> Option<&TraceRing<N>> {
        if cpu == 0 {
            return Some(&self.boot);
        }
        let ptr = self.aps.get(cpu - 1)?.load(Ordering::Acquire);
        // SAFETY: publish leaks an initialized Box, published with Release,
        // and no pointer is ever replaced or freed. Null means no buffer.
        unsafe { ptr.as_ref() }
    }

    fn publish(&self, cpu: usize, ring: Box<TraceRing<N>>) {
        let slot = &self.aps[cpu.checked_sub(1).expect("AP index")];
        let ptr = Box::into_raw(ring);
        assert!(
            slot.compare_exchange(core::ptr::null_mut(), ptr, Ordering::Release, Ordering::Relaxed).is_ok(),
            "AP trace ring already published"
        );
    }
}

static RINGS: Rings<EVENTS> = Rings::new();

/// Allocate an empty AP ring without constructing it on the boot stack.
fn allocate_ring() -> Option<Box<TraceRing<EVENTS>>> {
    // SAFETY: nonzero layout with the ring's alignment. TraceRing consists
    // only of AtomicU64 words; all zero is exactly its empty initial state.
    let ptr = unsafe { alloc_zeroed(Layout::new::<TraceRing<EVENTS>>()) }.cast::<TraceRing<EVENTS>>();
    if ptr.is_null() {
        None
    } else {
        // SAFETY: unique initialized allocation with Box's layout and allocator.
        Some(unsafe { Box::from_raw(ptr) })
    }
}

/// Unpublished AP rings; dropping them returns all their memory on failure.
pub(crate) struct ApRings([Box<TraceRing<EVENTS>>; 3]);

impl ApRings {
    pub(crate) fn allocate() -> Option<Self> {
        Some(Self([allocate_ring()?, allocate_ring()?, allocate_ring()?]))
    }

    /// Publish once before the AP is given its entry point.
    pub(crate) fn publish(self, cpu: usize) {
        let [main, xray, linux] = self.0;
        RINGS.publish(cpu, main);
        XRAY_RINGS.publish(cpu, xray);
        LINUX_RINGS.publish(cpu, linux);
    }
}

/// Events an X-ray ring holds (a power of two): 224 KiB a CPU, as the main
/// ring. Estimates, not tested: an idle AP records about none, the boot CPU
/// a few dozen a second (each wake of a thread queues and dequeues it; a
/// `yield_now` that picks the same thread again records nothing), a busy
/// CPU a few hundred (a switch every 10 ms slice queues one thread and
/// dequeues another; a thread polling by yielding while another is ready,
/// two per yield), plus one per device interrupt and one per lock that
/// waited.
/// The main ring's size, so [`read`] serves all three streams (main, X-ray,
/// Linux) with one type.
pub const XRAY_EVENTS: usize = EVENTS;

static XRAY_RINGS: Rings<XRAY_EVENTS> = Rings::new();

/// Events a Linux workload trace ring holds (a power of two): 224 KiB a CPU.
pub const LINUX_EVENTS: usize = EVENTS;

static LINUX_RINGS: Rings<LINUX_EVENTS> = Rings::new();

const LINUX_OFF: u64 = 0;
const LINUX_ALL: u64 = 1;
const LINUX_PID_TAG: u64 = 1 << 32;

/// Global Linux workload trace filter (M11, X): off by default (`0`),
/// all processes (`1`), or a single thread group (`(1 << 32) | pid`).
/// When off, each trace point pays one relaxed load and a branch.
static LINUX: AtomicU64 = AtomicU64::new(LINUX_OFF);

/// Monotonic generation bumped on every [`LINUX`] filter change so a deferred
/// syscall restart entry captured under an earlier filter is dropped rather
/// than credited after an Off→On or target change.
static LINUX_GEN: AtomicU64 = AtomicU64::new(1);

/// Control-path leaf lock serializing [`LINUX`] filter updates, [`LINUX_GEN`]
/// bumps, the owner app instance id (`AppState::id`, >= 1, or `0` for
/// shell/kernel/off), and the `trace:` interface log lines so log lines always
/// appear in filter-change order. Never taken on the hot trace path.
static LINUX_CONTROL: crate::sync::SleepMutex<u64> = crate::sync::SleepMutex::new(0);

/// Decoded state of [`LINUX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxFilter {
    Off,
    All,
    Pid(u32),
}

impl LinuxFilter {
    const fn encode(self) -> u64 {
        match self {
            LinuxFilter::Off => LINUX_OFF,
            LinuxFilter::All => LINUX_ALL,
            LinuxFilter::Pid(pid) => LINUX_PID_TAG | (pid as u64),
        }
    }

    const fn decode(raw: u64) -> Self {
        if raw == LINUX_OFF {
            LinuxFilter::Off
        } else if raw == LINUX_ALL {
            LinuxFilter::All
        } else {
            LinuxFilter::Pid(raw as u32)
        }
    }

    /// Encode as `(mode, pid)` for `trace_linux_counts`'s 24-byte header.
    pub const fn wire(self) -> (LinuxTraceMode, u32) {
        match self {
            LinuxFilter::Off => (LinuxTraceMode::Off, 0),
            LinuxFilter::All => (LinuxTraceMode::All, 0),
            LinuxFilter::Pid(pid) => (LinuxTraceMode::Pid, pid),
        }
    }

    /// Decode `(mode, pid)` from the `trace_linux` host call.
    pub fn from_wire(mode: i32, pid: i32) -> Option<Self> {
        match LinuxTraceMode::from_number(mode)? {
            LinuxTraceMode::Off if pid == 0 => Some(LinuxFilter::Off),
            LinuxTraceMode::All if pid == 0 => Some(LinuxFilter::All),
            LinuxTraceMode::Pid if pid > 0 => Some(LinuxFilter::Pid(pid as u32)),
            _ => None,
        }
    }
}

/// Current Linux workload trace filter.
pub fn linux_filter() -> LinuxFilter {
    LinuxFilter::decode(LINUX.load(Ordering::Relaxed))
}

/// Fast check at trace-point entry: one relaxed load and a branch when off.
#[inline]
pub fn linux_enabled() -> bool {
    LINUX.load(Ordering::Relaxed) != LINUX_OFF
}

/// Capture the entry TSC when Linux tracing is enabled, or `None` when off.
/// Costs one relaxed load and a branch when off.
#[inline]
pub fn linux_start() -> Option<u64> {
    linux_enabled().then(arch::rdtsc)
}

/// Whether the current Linux trace filter accepts events for thread group `pid`.
#[inline]
pub fn linux_accepts(pid: u32) -> bool {
    let raw = LINUX.load(Ordering::Relaxed);
    raw == LINUX_ALL || raw == (LINUX_PID_TAG | u64::from(pid))
}

/// If `start` was captured and the current thread's process matches the active
/// Linux trace filter, return `(thread, elapsed_ticks)`.
#[inline]
pub fn linux_accepted(start: Option<u64>) -> Option<(alloc::sync::Arc<crate::linux::process::UserThread>, u64)> {
    let start = start?;
    let thread = crate::linux::process::try_current_thread()?;
    if !linux_accepts(thread.process().pid()) {
        return None;
    }
    Some((thread, arch::rdtsc().saturating_sub(start)))
}

/// Set the global Linux workload trace filter (shell / kernel caller, owner 0)
/// and emit the interface log line.
pub fn set_linux_filter(filter: LinuxFilter) {
    set_linux_filter_by(filter, 0);
}

/// Set the global Linux workload trace filter on behalf of `owner` (`0` for
/// shell/kernel, or `AppState::id` for an app instance) and emit the interface
/// log line under [`LINUX_CONTROL`] so log lines stay in filter-change order.
pub fn set_linux_filter_by(filter: LinuxFilter, owner: u64) {
    let mut locked_owner = LINUX_CONTROL.lock();
    LINUX_GEN.fetch_add(1, Ordering::Relaxed);
    LINUX.store(filter.encode(), Ordering::Relaxed);
    *locked_owner = if filter == LinuxFilter::Off { 0 } else { owner };
    match filter {
        LinuxFilter::All => log::info!(target: "trace", "linux tracing on (all)"),
        LinuxFilter::Pid(pid) => log::info!(target: "trace", "linux tracing on (pid {pid})"),
        LinuxFilter::Off => log::info!(target: "trace", "linux tracing off"),
    }
}

/// Called when app instance `app_id` ends: reset the global filter to `Off`
/// (logging the off line under [`LINUX_CONTROL`]) if `app_id` was the last
/// caller to enable it.
pub fn release_linux_filter(app_id: u64) {
    if app_id == 0 {
        return;
    }
    let mut locked_owner = LINUX_CONTROL.lock();
    if *locked_owner == app_id {
        *locked_owner = 0;
        LINUX_GEN.fetch_add(1, Ordering::Relaxed);
        if LINUX.swap(LINUX_OFF, Ordering::Relaxed) != LINUX_OFF {
            log::info!(target: "trace", "linux tracing off");
        }
    }
}

/// What an event records. Stored as the event's `kind`; the numbers are
/// `lumen_trace::kind`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Kind {
    /// `args[0]`: a [`BootPhase`].
    BootPhase = kind::BOOT_PHASE,
    /// `args`: vector, rip, error code (0 if the vector pushes none).
    /// Recorded for every CPU exception and for device interrupts nothing
    /// handles; not for the timer, spurious interrupts or local APIC errors
    /// (counted instead: at 1 kHz the timer would flood the ring).
    Exception = kind::EXCEPTION,
    /// `args[0]`: level (1 = error .. 5 = trace); `args[1]`: the subsystem
    /// tag's first 8 bytes, little-endian (longer tags are cut). Only lines
    /// that pass the log-level filter are recorded.
    Log = kind::LOG,
    /// A panic is being reported; `args[0]`: the source line, if known.
    Panic = kind::PANIC,
    /// The scheduler switched threads on this CPU. `args`: the previous
    /// thread's id, the next thread's id, the previous thread's state
    /// (`sched::State`: ready when preempted or yielding (also the idle
    /// thread, and a thread another CPU woke before it switched out), or
    /// sleeping, blocked, dead).
    Switch = kind::SWITCH,
    /// X-ray ring: a CPU's run queue changed ([`RunQueue`]), recorded into
    /// that CPU's X-ray ring under the queue's lock ([`record_run_queue`]).
    RunQueue = kind::RUN_QUEUE,
    /// X-ray ring: a device interrupt a handler took ([`Irq`]: an I/O APIC
    /// input or an MSI vector; not the timer, whose ticks are counted).
    Irq = kind::IRQ,
    /// X-ray ring: a `SpinLock` had to wait ([`LockWait`]).
    LockWait = kind::LOCK_WAIT,
    /// Linux ring: a Linux syscall completed ([`Syscall`]).
    Syscall = kind::SYSCALL,
    /// Linux ring: a ring-3 page fault was handled ([`PageFault`]).
    PageFault = kind::PAGE_FAULT,
    /// Linux ring: a futex wait returned ([`FutexWait`]).
    FutexWait = kind::FUTEX_WAIT,
    /// Recorded by in-kernel tests.
    Test = kind::TEST,
}

impl Kind {
    /// Whether it goes to the main rings (`lumen_trace::kind::stream_of`):
    /// X-ray and Linux kinds have typed recorders, and `ktrace!` refuses them
    /// at compile time.
    pub const fn is_main(self) -> bool {
        matches!(kind::stream_of(self as u16), Stream::Main)
    }
}

impl Kind {
    // Keep in step with the enum: a kind missing here prints as a raw number.
    const ALL: [Kind; 12] = [
        Kind::BootPhase,
        Kind::Exception,
        Kind::Log,
        Kind::Panic,
        Kind::Switch,
        Kind::RunQueue,
        Kind::Irq,
        Kind::LockWait,
        Kind::Syscall,
        Kind::PageFault,
        Kind::FutexWait,
        Kind::Test,
    ];

    fn from_raw(raw: u16) -> Option<Kind> {
        Self::ALL.into_iter().find(|&k| k as u16 == raw)
    }

    fn name(self) -> &'static str {
        match self {
            Kind::BootPhase => "boot-phase",
            Kind::Exception => "exception",
            Kind::Log => "log",
            Kind::Panic => "panic",
            Kind::Switch => "switch",
            Kind::RunQueue => "runq",
            Kind::Irq => "irq",
            Kind::LockWait => "lock",
            Kind::Syscall => "syscall",
            Kind::PageFault => "page-fault",
            Kind::FutexWait => "futex-wait",
            Kind::Test => "test",
        }
    }
}

/// Boot phases, in order. `Entry` is the start of the timeline (the TSC as
/// `kmain` began); every other phase is recorded when it ends, whether or
/// not it succeeded (e.g. `Framebuffer` with no framebuffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPhase {
    Entry = 1,
    /// GDT, IDT and serial are up.
    ArchInit = 2,
    Logger = 3,
    Symbols = 4,
    /// The memory-map summary, then `mm::init`: frame allocator, page tables,
    /// heap, stack window.
    Memory = 5,
    /// Allocated kernel and IST stacks.
    Stacks = 6,
    Acpi = 7,
    /// PCI enumeration over ECAM (`pci::init`).
    Pci = 8,
    /// Interrupt controllers, then the other CPUs started (`smp::start_all`).
    Interrupts = 9,
    /// TSC and timer calibration, interrupts on, the first-tick check (10 ms,
    /// up to 100 ms while no tick has come).
    Time = 10,
    /// The wait until the other CPUs are online (`smp::wait_online`), then
    /// the scheduler started on every CPU (`sched::init`).
    Smp = 11,
    Framebuffer = 12,
    Complete = 13,
}

impl BootPhase {
    pub const ALL: [BootPhase; 13] = [
        BootPhase::Entry,
        BootPhase::ArchInit,
        BootPhase::Logger,
        BootPhase::Symbols,
        BootPhase::Memory,
        BootPhase::Stacks,
        BootPhase::Acpi,
        BootPhase::Pci,
        BootPhase::Interrupts,
        BootPhase::Time,
        BootPhase::Smp,
        BootPhase::Framebuffer,
        BootPhase::Complete,
    ];

    fn from_raw(raw: u64) -> Option<BootPhase> {
        let i = usize::try_from(raw).ok()?.checked_sub(1)?;
        Self::ALL.get(i).copied()
    }

    /// Its position in [`ALL`](Self::ALL), which is its number less one
    /// (checked below).
    const fn index(self) -> usize {
        self as usize - 1
    }

    fn name(self) -> &'static str {
        match self {
            BootPhase::Entry => "entry",
            BootPhase::ArchInit => "arch-init",
            BootPhase::Logger => "logger",
            BootPhase::Symbols => "symbols",
            BootPhase::Memory => "memory",
            BootPhase::Stacks => "stacks",
            BootPhase::Acpi => "acpi",
            BootPhase::Pci => "pci",
            BootPhase::Interrupts => "interrupts",
            BootPhase::Time => "time",
            BootPhase::Smp => "smp",
            BootPhase::Framebuffer => "framebuffer",
            BootPhase::Complete => "complete",
        }
    }
}

// `ALL` is numbered 1, 2, ... in boot order, entry first and complete last
// (checked here): `from_raw`, `index` and the timeline rely on it. A new
// phase must be added to `ALL` by hand (`name`'s match is the reminder).
const _: () = {
    let mut i = 0;
    while i < BootPhase::ALL.len() {
        assert!(BootPhase::ALL[i].index() == i);
        i += 1;
    }
    assert!(matches!(BootPhase::ALL[0], BootPhase::Entry));
    assert!(matches!(BootPhase::ALL[BootPhase::ALL.len() - 1], BootPhase::Complete));
};

/// Whether all three rings are published for this CPU before its entry point is set.
pub(crate) fn ap_rings_published(cpu: usize) -> bool {
    RINGS.get(cpu).is_some() && XRAY_RINGS.get(cpu).is_some() && LINUX_RINGS.get(cpu).is_some()
}

/// Assert that no stream was published for an empty AP slot.
pub(crate) fn assert_no_ap_rings(cpu: usize) {
    assert!(RINGS.get(cpu).is_none(), "empty CPU {cpu} has a main ring");
    assert!(XRAY_RINGS.get(cpu).is_none(), "empty CPU {cpu} has an X-ray ring");
    assert!(LINUX_RINGS.get(cpu).is_none(), "empty CPU {cpu} has a Linux ring");
}

/// CPU `cpu`'s main ring, if allocated; safe to use while reporting a crash.
pub(crate) fn ring_for(cpu: usize) -> Option<&'static TraceRing<EVENTS>> {
    RINGS.get(cpu)
}

/// The current CPU's ring, required by scheduler and trace ktests.
#[cfg(feature = "ktest")]
pub fn ring() -> &'static TraceRing<EVENTS> {
    RINGS.get(arch::cpu_index()).expect("running CPU has trace rings")
}

/// The boot CPU's ring (boot phases are recorded there).
pub fn boot_ring() -> &'static TraceRing<EVENTS> {
    &RINGS.boot
}

/// CPU `cpu`'s X-ray ring (`None` if absent or past the supported CPUs).
pub fn xray_ring(cpu: usize) -> Option<&'static TraceRing<XRAY_EVENTS>> {
    XRAY_RINGS.get(cpu)
}

/// Record a Linux syscall counter and event in this CPU's Linux ring.
/// The ring write is lock-free; the first syscall traced for `process` may
/// lazily allocate its 512-entry counter array (never call under a spinlock
/// or page-table/frame lock).
pub fn record_linux_syscall(process: &crate::linux::process::Process, sc: Syscall) {
    process.trace_counters().record_syscall(sc.nr);
    record_linux(process.pid(), Kind::Syscall, sc.args());
}

/// Record a ring-3 page fault counter and event in this CPU's Linux ring.
/// Lock-free, never allocates.
pub fn record_linux_page_fault(process: &crate::linux::process::Process, pf: PageFault) {
    process.trace_counters().record_fault(pf.outcome);
    record_linux(process.pid(), Kind::PageFault, pf.args());
}

/// Record a completed futex wait counter and event in this CPU's Linux ring.
/// Lock-free, never allocates.
pub fn record_linux_futex_wait(process: &crate::linux::process::Process, fw: FutexWait) {
    process.trace_counters().record_futex_wait(fw.ticks);
    record_linux(process.pid(), Kind::FutexWait, fw.args());
}

/// Per-syscall trace state carried from [`syscall_entry`] to [`syscall_exit`].
pub struct SyscallTrace {
    raw_nr: u64,
    nr: u64,
    start: u64,
    rip: u64,
    rsp: u64,
    generation: u64,
}

/// Entry half of the `SYSCALL` trace point.
///
/// When Linux tracing is off, returns `None` after one relaxed atomic load and
/// a branch (no `try_current_thread()` / `Arc` traffic). When on, resumes a
/// restart-deferred syscall's `(nr, start)` if `(rip, rsp, generation)` and
/// `raw_nr` (original or `restart_syscall`) match.
#[inline]
pub fn syscall_entry(raw_nr: u64, rip: u64, rsp: u64) -> Option<SyscallTrace> {
    let now = linux_start()?;
    Some(syscall_entry_slow(raw_nr, rip, rsp, now))
}

#[cold]
#[inline(never)]
fn syscall_entry_slow(raw_nr: u64, rip: u64, rsp: u64, now: u64) -> SyscallTrace {
    let generation = LINUX_GEN.load(Ordering::Relaxed);
    let (nr, start) = if let Some(thread) = crate::linux::process::try_current_thread()
        && let Some((orig_nr, orig_start)) = thread.take_pending_trace_syscall_for(raw_nr, rip, rsp, generation)
    {
        (orig_nr, orig_start)
    } else {
        (raw_nr, now)
    };
    SyscallTrace { raw_nr, nr, start, rip, rsp, generation }
}

/// Exit half of the `SYSCALL` trace point.
///
/// Defers recording when `rax` is a kernel-internal restart code (`-ERESTART*`),
/// saving `(nr, start, rip, rsp, generation)` on the thread so `exit_to_user`
/// or the resumed syscall records one user-visible event with the full
/// duration. `rt_sigreturn` (whose `Iret` frame holds the restored user `rax`)
/// and `execve`/`execveat` are never treated as restart codes.
pub fn syscall_exit(ctx: SyscallTrace, rax: u64, mode: crate::arch::syscall::SyscallReturn) {
    use crate::arch::syscall::SyscallReturn;
    use crate::linux::general::{__NR_execve, __NR_execveat, __NR_rt_sigreturn};

    let is_sigreturn = ctx.raw_nr == u64::from(__NR_rt_sigreturn);
    let is_exec = ctx.raw_nr == u64::from(__NR_execve) || ctx.raw_nr == u64::from(__NR_execveat);
    if !is_sigreturn && !is_exec && lumen_signal::restart::RestartCode::from_kernel_result(rax as i64).is_some() {
        if let Some(thread) = crate::linux::process::try_current_thread()
            && linux_accepts(thread.process().pid())
            && LINUX_GEN.load(Ordering::Relaxed) == ctx.generation
        {
            thread.set_pending_trace_syscall(crate::linux::process::PendingTraceSyscall {
                nr: ctx.nr,
                start: ctx.start,
                rip: ctx.rip,
                rsp: ctx.rsp,
                generation: ctx.generation,
            });
        }
        return;
    }
    if let Some((thread, ticks)) = linux_accepted(Some(ctx.start)) {
        let ret = if is_sigreturn && mode == SyscallReturn::Iret { 0 } else { rax as i64 };
        record_linux_syscall(thread.process(), Syscall { nr: ctx.nr, ret, ticks, tid: thread.tid() });
    }
}

/// Record a deferred syscall that `exit_to_user` resolved to `-EINTR`.
pub fn finish_pending_trace_syscall_eintr() {
    if !linux_enabled() {
        return;
    }
    let generation = LINUX_GEN.load(Ordering::Relaxed);
    let Some(thread) = crate::linux::process::try_current_thread() else {
        return;
    };
    let Some(pending) = thread.take_pending_trace_syscall() else {
        return;
    };
    if pending.generation != generation {
        return;
    }
    if let Some((thread, ticks)) = linux_accepted(Some(pending.start)) {
        record_linux_syscall(
            thread.process(),
            Syscall { nr: pending.nr, ret: -(crate::linux::errno::EINTR as i64), ticks, tid: thread.tid() },
        );
    }
}

/// Current Linux filter generation (ktest helper).
#[cfg(feature = "ktest")]
pub(crate) fn linux_generation() -> u64 {
    LINUX_GEN.load(Ordering::Relaxed)
}

/// Ring-3 `#PF` trace point: called from `arch::x86_64::idt` (and ktests)
/// with the entry TSC from [`linux_start`] and the `FaultResult` from
/// `AddressSpace::handle_page_fault_with` (`None` outside user range -> `Segv`).
pub fn user_fault(start: Option<u64>, cr2: u64, err: u32, rip: u64, fault: Option<crate::mm::user_vm::FaultResult>) {
    if let Some((thread, ticks)) = linux_accepted(start) {
        let outcome = fault.map_or(lumen_trace::kind::FaultOutcome::Segv, crate::mm::user_vm::FaultResult::outcome);
        record_linux_page_fault(thread.process(), PageFault { cr2, err, outcome, rip, ticks });
    }
}

fn record_linux(pid: u32, kind: Kind, args: [u64; 4]) {
    let cpu = arch::cpu_index();
    if let Some(ring) = LINUX_RINGS.get(cpu) {
        let _ = ring.record(arch::rdtsc(), cpu as u16, kind as u16, pid, args);
    }
}

/// Record a run-queue change in the X-ray ring of the queue's CPU
/// (`rq.cpu`), stamped with this CPU's index (another CPU's when a wake
/// from here queues there). The scheduler calls it under that queue's
/// lock, so the ring holds the queue's changes in order. Lock-free, never
/// allocates.
pub fn record_run_queue(rq: RunQueue) {
    debug_assert!(usize::from(rq.cpu) < arch::MAX_CPUS, "a run queue past MAX_CPUS: {rq:?}");
    if let Some(ring) = XRAY_RINGS.get(usize::from(rq.cpu)) {
        record_xray(ring, Kind::RunQueue, rq.args());
    }
}

/// Record a device interrupt a handler took in this CPU's X-ray ring.
/// Lock-free, never allocates: interrupt handlers call it.
pub fn record_irq(irq: Irq) {
    if let Some(ring) = xray_ring(arch::cpu_index()) {
        record_xray(ring, Kind::Irq, irq.args());
    }
}

/// Record a lock that waited in this CPU's X-ray ring. Lock-free, never
/// allocates, never logs: `SpinLock::lock` calls it holding the lock.
pub fn record_lock_wait(w: LockWait) {
    if let Some(ring) = xray_ring(arch::cpu_index()) {
        record_xray(ring, Kind::LockWait, w.args());
    }
}

/// The typed recorders' one path into an X-ray ring (the main ring's,
/// [`record_at`], refuses X-ray kinds).
fn record_xray(ring: &TraceRing<XRAY_EVENTS>, kind: Kind, args: [u64; 4]) {
    let _ = ring.record(arch::rdtsc(), arch::cpu_index() as u16, kind as u16, 0, args);
}

/// Record a switch in this CPU's main ring.
pub fn record_switch(sw: Switch) {
    if let Some(ring) = ring_for(arch::cpu_index()) {
        record_in(ring, Kind::Switch, sw.args());
    }
}

/// One past the highest online CPU's index: the CPUs [`read`] may accept
/// are below it (an index below it may still be offline: indices can have
/// holes, e.g. an AP that didn't come online). The `Trace` capability's
/// `trace_cpus`.
pub fn cpus() -> usize {
    (0..arch::MAX_CPUS).rev().find(|&c| crate::smp::online_lapic_id(c).is_some()).map_or(0, |c| c + 1)
}

/// Why [`read`] refused (the `Trace` capability answers both
/// `BadArgument`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The CPU isn't online (or is past the CPUs Lumen supports).
    NoSuchCpu,
    /// `since` is past the ring's next sequence number, `next` (as read when
    /// refusing): numbers no event has had yet, which a reader passing back
    /// the last `next` never asks for.
    SinceAhead { next: u64 },
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::NoSuchCpu => f.write_str("no such cpu online"),
            ReadError::SinceAhead { next } => write!(f, "since is past the ring's next sequence number, {next}"),
        }
    }
}

/// Copy CPU `cpu`'s events in `stream` from sequence number `since` on
/// into `out` (`TraceRing::read_since`: each number from `since` to the
/// result's `next` copied or counted missed, once; pass `next` back as the
/// next `since`; `since` 0 reads from the oldest event the ring holds,
/// counting the numbers before it missed). Refuses a CPU that isn't online
/// and a `since` past the ring's next sequence number. Lock-free.
pub fn read(stream: Stream, cpu: usize, since: u64, out: &mut [Event]) -> Result<Since, ReadError> {
    if crate::smp::online_lapic_id(cpu).is_none() {
        return Err(ReadError::NoSuchCpu);
    }
    let ring: &TraceRing<EVENTS> = match stream {
        Stream::Main => RINGS.get(cpu),
        Stream::Xray => XRAY_RINGS.get(cpu),
        Stream::Linux => LINUX_RINGS.get(cpu),
    }
    .ok_or(ReadError::NoSuchCpu)?;
    let next = ring.written();
    if since > next {
        return Err(ReadError::SinceAhead { next });
    }
    Ok(ring.read_since(since, out))
}

/// Snapshot the current write head (`written()`) of every CPU's Linux trace
/// ring (ktest helper paired with [`linux_events_since`]).
#[cfg(feature = "ktest")]
pub(crate) fn linux_heads() -> [u64; arch::MAX_CPUS] {
    core::array::from_fn(|c| LINUX_RINGS.get(c).map_or(0, |r| r.written()))
}

/// Drain every online CPU's Linux trace ring from `heads` onward and return
/// all events matching `pid`.
#[cfg(feature = "ktest")]
pub(crate) fn linux_events_since(heads: &[u64; arch::MAX_CPUS], pid: u32) -> Result<alloc::vec::Vec<Event>, ReadError> {
    let mut events = alloc::vec::Vec::new();
    let mut batch = [Event::default(); 32];
    for (c, &head) in heads.iter().enumerate().take(cpus()) {
        if crate::smp::online_lapic_id(c).is_none() {
            continue;
        }
        let mut since = head;
        loop {
            let r = read(Stream::Linux, c, since, &mut batch)?;
            for &e in &batch[..r.copied] {
                if e.pid == pid {
                    events.push(e);
                }
            }
            since = r.next;
            if r.copied == 0 {
                break;
            }
        }
    }
    Ok(events)
}

/// The newest readable run-queue event in CPU `cpu`'s X-ray ring, and its
/// sequence number: `None` if the ring holds none (none recorded yet, or
/// all overwritten since). The queue's length while its lock is held
/// (`sched::run_queue` reads it there), since a change records under it.
pub fn newest_run_queue(cpu: usize) -> Option<(RunQueue, u64)> {
    let ring = xray_ring(cpu)?;
    let head = ring.written();
    // Only this CPU's queue records here (`record_run_queue` routes by it).
    (head.saturating_sub(XRAY_EVENTS as u64)..head)
        .rev()
        .filter_map(|seq| ring.read(seq))
        .find_map(|e| RunQueue::decode(&e).map(|rq| (rq, e.seq)))
}

/// Record an event in `ring` now. Use [`ktrace!`](crate::ktrace!) instead.
pub fn record_in<const N: usize>(ring: &TraceRing<N>, kind: Kind, args: [u64; 4]) {
    record_at(ring, arch::rdtsc(), kind, args);
}

/// Record an event in `ring` stamped `tsc`, read earlier (`record_in` passes
/// the current TSC; ktests pass chosen stamps). Boot uses it for
/// `BootPhase::Entry`: its TSC is read before `arch::init_early` (only a bare
/// `rdtsc` may run before GDT/IDT setup, hard rule 6), and the event is
/// recorded after (it stamps this CPU's index, read through GS, which
/// `arch::init_early` sets).
pub fn record_at<const N: usize>(ring: &TraceRing<N>, tsc: u64, kind: Kind, args: [u64; 4]) {
    debug_assert!(kind.is_main(), "{kind:?} goes to a typed stream ring, through its typed recorder");
    // Main-ring events are kernel-global (pid 0); Linux workload events carry
    // the process's tgid in `LINUX_RINGS`. A dropped event is counted in the
    // ring's `dropped()`; recording never fails loudly.
    let _ = ring.record(tsc, arch::cpu_index() as u16, kind as u16, 0, args);
}

/// The boot timeline, read once from a ring's boot-phase events, as one line:
/// `entry +0.000 ms, arch-init +0.012 ms, ..., complete +340.000 ms (total
/// 340.000 ms)`, times since `Entry` with `clock`. Each phase is its first
/// event; one with none is named as missing (with the ring's dropped count,
/// if any), one stamped before entry or before an earlier phase says so, and
/// the total is `complete`'s (unknown without it). Without a clock, an entry
/// event, or once the ring has wrapped past the boot's events, it says it is
/// unavailable and why. [`is_complete`](Self::is_complete) is true exactly
/// when the line names no such problem.
pub struct Timeline {
    clock: Option<lumen_time::Clock>,
    /// Each phase's TSC; or, once the ring has wrapped past the boot's
    /// events, how many were written and how many it holds.
    phases: Result<[Option<u64>; BootPhase::ALL.len()], (u64, usize)>,
    dropped: u64,
}

/// How one phase reads on the timeline.
#[derive(Clone, Copy)]
enum Mark {
    /// Ticks since entry.
    At(u64),
    /// Ticks since entry, but earlier than a phase before it.
    OutOfOrder(u64),
    BeforeEntry,
    Missing,
}

impl Timeline {
    /// The boot's timeline: the boot CPU's ring and the calibrated TSC.
    pub fn boot() -> Self {
        Self::new(boot_ring(), crate::time::tsc())
    }

    pub fn new<const N: usize>(ring: &TraceRing<N>, clock: Option<lumen_time::Clock>) -> Self {
        let written = ring.written();
        let phases = if written > ring.capacity() as u64 {
            Err((written, ring.capacity()))
        } else {
            let mut at = [None; BootPhase::ALL.len()];
            for e in (0..written).filter_map(|seq| ring.read(seq)) {
                if e.kind == Kind::BootPhase as u16
                    && let Some(p) = BootPhase::from_raw(e.args[0])
                {
                    at[p.index()].get_or_insert(e.tsc);
                }
            }
            Ok(at)
        };
        Timeline { clock, phases, dropped: ring.dropped() }
    }

    /// The clock, the phases' marks, and complete's ticks since entry, if
    /// the timeline is available.
    fn marks(&self) -> Option<(lumen_time::Clock, [Mark; BootPhase::ALL.len()], Option<u64>)> {
        let at = self.phases.as_ref().ok()?;
        let (entry, clock) = self.origin()?;
        let mut latest = entry;
        let marks = at.map(|tsc| match tsc {
            None => Mark::Missing,
            Some(t) if t < entry => Mark::BeforeEntry,
            Some(t) if t < latest => Mark::OutOfOrder(t - entry),
            Some(t) => {
                latest = t;
                Mark::At(t - entry)
            }
        });
        let total = at[BootPhase::Complete.index()].and_then(|t| t.checked_sub(entry));
        Some((clock, marks, total))
    }

    /// The origin (the entry event's TSC) and the clock the phases are
    /// converted with; `None` while the timeline is unavailable (its
    /// `Display` says why: no clock, the ring wrapped past the boot's events,
    /// or no entry event).
    fn origin(&self) -> Option<(u64, lumen_time::Clock)> {
        let at = self.phases.as_ref().ok()?;
        Some((at[BootPhase::Entry.index()]?, self.clock?))
    }

    /// A TSC reading as the timeline converts a phase stamped with it:
    /// nanoseconds since its origin, with its clock. `None` while the
    /// timeline is unavailable, or for a reading before the origin.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first user: a ktest
    fn since_origin_ns(&self, tsc: u64) -> Option<u64> {
        let (entry, clock) = self.origin()?;
        Some(clock.ns(tsc.checked_sub(entry)?))
    }

    /// Every phase is there, in order from entry, and can be converted.
    pub fn is_complete(&self) -> bool {
        self.marks().is_some_and(|(_, marks, _)| marks.iter().all(|m| matches!(m, Mark::At(_))))
    }
}

impl fmt::Display for Timeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(clock) = self.clock else {
            return f.write_str("unavailable (the TSC isn't calibrated)");
        };
        if let Err((written, holds)) = self.phases {
            return write!(f, "unavailable ({written} events since boot; the ring holds {holds})");
        }
        let Some((_, marks, total)) = self.marks() else {
            return match self.dropped {
                0 => f.write_str("unavailable (no entry event)"),
                n => write!(f, "unavailable (no entry event; {n} events dropped)"),
            };
        };
        let ms = |ticks| lumen_time::Millis(clock.ns(ticks));
        for (i, (phase, mark)) in BootPhase::ALL.iter().zip(marks).enumerate() {
            let sep = if i == 0 { "" } else { ", " };
            write!(f, "{sep}{} ", phase.name())?;
            match mark {
                Mark::At(ticks) => write!(f, "{:+}", ms(ticks))?,
                Mark::OutOfOrder(ticks) => write!(f, "{:+} (out of order)", ms(ticks))?,
                Mark::BeforeEntry => f.write_str("before entry")?,
                Mark::Missing if self.dropped > 0 => write!(f, "missing ({} events dropped)", self.dropped)?,
                Mark::Missing => f.write_str("missing")?,
            }
        }
        match total {
            Some(ticks) => write!(f, " (total {})", ms(ticks)),
            None => f.write_str(" (total unknown)"),
        }
    }
}

/// Pad up to four arguments to the event's four slots (more fail to compile).
pub const fn args<const M: usize>(given: [u64; M]) -> [u64; 4] {
    const { assert!(M <= 4, "a trace event has at most 4 arguments") };
    let mut out = [0; 4];
    out.split_at_mut(M).0.copy_from_slice(&given);
    out
}

/// Record a trace event in the current CPU's ring:
/// `ktrace!(Kind::Exception, vector, rip, error_code)`.
///
/// Named `ktrace!` rather than `trace!` so it can't be confused with (or
/// shadow) `log::trace!`. Never blocks and never allocates, so it is safe in
/// exception handlers. Arguments are converted with `as u64`: pass unsigned
/// integers or fieldless enums.
#[macro_export]
macro_rules! ktrace {
    ($kind:expr $(, $arg:expr)* $(,)?) => {{
        const { assert!($kind.is_main(), "not a main-ring kind: use its typed recorder") };
        if let Some(ring) = $crate::trace::ring_for($crate::arch::cpu_index()) {
            $crate::trace::record_in(ring, $kind, $crate::trace::args([$($arg as u64),*]));
        }
    }};
}

/// The first 8 bytes of a tag, packed little-endian (zero-padded), so a log
/// event says which subsystem logged without storing a pointer.
pub fn pack_tag(tag: &str) -> u64 {
    let mut b = [0u8; 8];
    let n = tag.len().min(8);
    b[..n].copy_from_slice(&tag.as_bytes()[..n]);
    u64::from_le_bytes(b)
}

/// One event as a line of text: `#seq tsc=<ticks> kind details`. Values it
/// doesn't recognise are printed raw rather than hidden, and a non-zero cpu
/// or pid is shown.
pub struct Describe<'a>(pub &'a Event);

impl fmt::Display for Describe<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = self.0;
        write!(f, "#{:<6} tsc={:<14} ", e.seq, e.tsc)?;
        if e.cpu != 0 || e.pid != 0 {
            write!(f, "cpu={} pid={} ", e.cpu, e.pid)?;
        }
        let a = e.args;
        let Some(kind) = Kind::from_raw(e.kind) else {
            return write!(f, "kind={:#06x} args=[{:#x}, {:#x}, {:#x}, {:#x}]", e.kind, a[0], a[1], a[2], a[3]);
        };
        write!(f, "{:<10}", kind.name())?;
        match kind {
            Kind::BootPhase => match BootPhase::from_raw(a[0]) {
                Some(p) => write!(f, " {}", p.name()),
                None => write!(f, " phase={}", a[0]),
            },
            Kind::Exception => write!(f, " vector={} rip={:#x} error={:#x}", a[0], a[1], a[2]),
            Kind::Log => {
                match log::Level::iter().find(|&l| l as u64 == a[0]) {
                    Some(level) => write!(f, " {level}")?,
                    None => write!(f, " level={}", a[0])?,
                }
                let tag = a[1].to_le_bytes();
                match core::str::from_utf8(&tag) {
                    Ok(t) => write!(f, " {}", t.trim_end_matches('\0')),
                    Err(_) => write!(f, " tag={:#x}", a[1]),
                }
            }
            Kind::Panic => write!(f, " line={}", a[0]),
            Kind::Switch => match Switch::decode(e) {
                Some(sw) => {
                    write!(f, " from={} to={} ({})", sw.from, sw.to, crate::sched::State::from(sw.state).name())
                }
                None => write!(f, " from={} to={} state={}", a[0], a[1], a[2]),
            },
            Kind::RunQueue => match RunQueue::decode(e) {
                Some(rq) => {
                    let op = if rq.op == RunQueueOp::Enqueue { "enqueue" } else { "dequeue" };
                    write!(f, " queue={} {op} thread={} len={}", rq.cpu, rq.thread, rq.len)
                }
                None => raw_args(f, a),
            },
            Kind::Irq => match Irq::decode(e) {
                Some(irq) => write!(f, " vector={:#x} rip={:#x}", irq.vector, irq.rip),
                None => raw_args(f, a),
            },
            Kind::LockWait => match LockWait::decode(e) {
                Some(w) => write!(f, " lock={:#x} spins={} waited={} line={}", w.lock, w.spins, w.waited, w.line),
                None => raw_args(f, a),
            },
            Kind::Syscall => match Syscall::decode(e) {
                Some(sc) => match lumen_trace::syscall_name(sc.nr) {
                    Some(name) => write!(f, " {name}({}) ret={} ticks={} tid={}", sc.nr, sc.ret, sc.ticks, sc.tid),
                    None => write!(f, " nr={} ret={} ticks={} tid={}", sc.nr, sc.ret, sc.ticks, sc.tid),
                },
                None => raw_args(f, a),
            },
            Kind::PageFault => match PageFault::decode(e) {
                Some(pf) => write!(
                    f,
                    " cr2={:#x} err={:#x} {} rip={:#x} ticks={}",
                    pf.cr2,
                    pf.err,
                    pf.outcome.name(),
                    pf.rip,
                    pf.ticks
                ),
                None => raw_args(f, a),
            },
            Kind::FutexWait => match FutexWait::decode(e) {
                Some(fw) => write!(f, " uaddr={:#x} ticks={} ret={} op={:#x}", fw.uaddr, fw.ticks, fw.result, fw.op),
                None => raw_args(f, a),
            },
            Kind::Test => raw_args(f, a),
        }
    }
}

/// ` args=[0x1, 0x2, 0x3, 0x4]`: an event's arguments, raw.
fn raw_args(f: &mut fmt::Formatter<'_>, a: [u64; 4]) -> fmt::Result {
    write!(f, " args=[{:#x}, {:#x}, {:#x}, {:#x}]", a[0], a[1], a[2], a[3])
}

/// Print the newest `n` events of the current CPU's ring, oldest first, one
/// per line with `indent`; a gap says why that event is missing. Lock-free
/// and allocation-free.
pub fn write_recent(w: &mut dyn fmt::Write, n: u64, indent: &str) -> fmt::Result {
    let cpu = arch::cpu_index();
    let Some(ring) = ring_for(cpu) else {
        return writeln!(w, "{indent}cpu {cpu} has no ring");
    };
    write_recent_until(w, ring, n, indent, ring.written())
}

/// Print a capacity note first if `n` exceeds the ring's capacity, then the
/// newest `n` events as of that snapshot with `indent`, then the count line.
/// The snapshot is captured before any output: `written` and `dropped` are read back
/// to back, not atomically. Later claims cannot extend the printed range or
/// the summary; overwritten or unfinished slots still produce gap lines.
/// Lock-free and allocation-free, including on the crash path.
pub fn write_report<const N: usize>(w: &mut dyn fmt::Write, ring: &TraceRing<N>, n: u64, indent: &str) -> fmt::Result {
    let (written, dropped) = (ring.written(), ring.dropped());
    let cap = ring.capacity() as u64;
    if n > cap {
        writeln!(w, "(the ring holds {cap} events; showing those)")?;
    }
    write_recent_until(w, ring, n, indent, written)?;
    writeln!(w, "trace: {written} events claimed, {dropped} dropped")
}

/// Print sequence numbers `head - min(n, capacity) .. head` of `ring`
/// (the start saturates at zero), oldest first, one per line with `indent`;
/// a gap line says why an event is missing.
fn write_recent_until<const N: usize>(
    w: &mut dyn fmt::Write,
    ring: &TraceRing<N>,
    n: u64,
    indent: &str,
    head: u64,
) -> fmt::Result {
    for seq in head.saturating_sub(n.min(ring.capacity() as u64))..head {
        let why = match ring.try_read(seq) {
            Ok(e) => {
                writeln!(w, "{indent}{}", Describe(&e))?;
                continue;
            }
            Err(Missing::Overwritten) => "overwritten",
            Err(Missing::BeingWritten) => "being written",
            Err(Missing::NotRecorded) => "dropped or not yet written",
            Err(Missing::NotClaimed) => "not claimed",
        };
        writeln!(w, "{indent}#{seq:<6} ({why})")?;
    }
    Ok(())
}

crate::ktest!(
    fn trace_claimed_count_matches_printed_events() {
        use crate::{kassert, kassert_eq};
        use alloc::string::String;
        use alloc::vec::Vec;

        struct RecordingSink<'a> {
            ring: &'a TraceRing<16>,
            text: String,
            recorded: bool,
        }
        impl fmt::Write for RecordingSink<'_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                // Deterministically record during output, including before
                // the event list when the capacity note is printed first.
                if !self.recorded {
                    self.recorded = true;
                    record_at(self.ring, 99, Kind::Test, args([99]));
                }
                self.text.push_str(text);
                Ok(())
            }
        }

        for (n, indent) in [(0, ""), (2, ""), (16, ""), (17, ""), (16, "  ")] {
            let ring = TraceRing::<16>::new();
            for i in 0..3 {
                record_at(&ring, i, Kind::Test, args([i]));
            }
            let mut sink = RecordingSink { ring: &ring, text: String::new(), recorded: false };
            write_report(&mut sink, &ring, n, indent).map_err(|_| "trace report failed")?;
            kassert!(sink.recorded);
            kassert_eq!(ring.written(), 4);
            let mut lines = sink.text.lines();
            let summary = lines.next_back().ok_or("no trace summary")?;
            let (claimed, dropped) = summary
                .strip_prefix("trace: ")
                .and_then(|s| s.strip_suffix(" dropped"))
                .and_then(|s| s.split_once(" events claimed, "))
                .ok_or("bad trace summary")?;
            let claimed = claimed.parse::<u64>().map_err(|_| "bad claimed count")?;
            let dropped = dropped.parse::<u64>().map_err(|_| "bad dropped count")?;
            kassert_eq!((claimed, dropped), (3, 0));
            let mut seqs = Vec::new();
            for line in lines.filter(|line| !line.starts_with("(the ring holds ")) {
                let line = line.strip_prefix(indent).ok_or("missing event indent")?;
                kassert!(line.starts_with('#'));
                kassert!(line.contains(" tsc=")); // no gap lines, as in test_trace.py
                let seq = line[1..].split_whitespace().next().ok_or("no sequence")?;
                seqs.push(seq.parse::<u64>().map_err(|_| "bad sequence")?);
            }
            kassert_eq!(seqs, (3u64.saturating_sub(n)..3).collect::<Vec<_>>());
            kassert_eq!(sink.text.starts_with("(the ring holds 16 events; showing those)\n"), n > 16);
        }
        Ok(())
    }
);

/// How an event is printed (for tests).
#[cfg(feature = "ktest")]
fn describe(e: &Event) -> crate::ktest::Buf {
    let mut line = crate::ktest::Buf::new();
    let _ = fmt::Write::write_fmt(&mut line, format_args!("{}", Describe(e)));
    line
}

crate::ktest!(
    fn events_recorded_in_order() {
        use crate::{kassert, kassert_eq};
        let ring = ring();
        let (start, dropped) = (ring.written(), ring.dropped());
        for i in 0..3u64 {
            crate::ktrace!(Kind::Test, 0x7e57, i, i * 2);
        }
        let mut prev_tsc = 0;
        let mut found = 0;
        // Preemption can add other events between our three records.
        for e in (start..ring.written())
            .filter_map(|seq| ring.read(seq))
            .filter(|e| e.kind == Kind::Test as u16 && e.args[0] == 0x7e57)
        {
            let i = found;
            kassert_eq!(e.args, [0x7e57, i, i * 2, 0]);
            kassert!(e.tsc >= prev_tsc);
            prev_tsc = e.tsc;
            found += 1;
        }
        kassert_eq!(found, 3);
        kassert_eq!(ring.dropped(), dropped);
        Ok(())
    }
);

crate::ktest!(
    fn boot_phases_recorded_in_order() {
        // Boot events are the oldest; this relies on the ring not having
        // wrapped since boot (`ktest::FIRST` runs this before any other
        // ktest). Every phase, once, in order, with non-decreasing
        // timestamps from the boot's origin.
        use crate::{kassert, kassert_eq};
        let ring = ring();
        kassert!(ring.written() <= EVENTS as u64);
        let mut phases = [0u64; BootPhase::ALL.len()];
        let mut tscs = [0u64; BootPhase::ALL.len()];
        let mut found = 0;
        let mut prev_tsc = 0;
        for seq in 0..ring.written() {
            let Some(e) = ring.read(seq) else { continue };
            if e.kind == Kind::BootPhase as u16 {
                if found == phases.len() {
                    return Err("more boot-phase events than phases");
                }
                kassert!(e.tsc >= prev_tsc);
                prev_tsc = e.tsc;
                phases[found] = e.args[0];
                tscs[found] = e.tsc;
                found += 1;
            }
        }
        kassert_eq!(phases, BootPhase::ALL.map(|p| p as u64));
        // So `tscs` is in `ALL`'s order. Entry is the origin, at or before
        // arch-init (above), and at least Limine's post-handoff wait after
        // its handoff tick (`lumen_time::handoff::BeforeKmain::check`, which
        // also checks the tick's units, and that Limine's frequency is at
        // least half of ours). None of it is a time bound, so it holds
        // however long the boot took (#55).
        // That bounds the origin between Limine's handoff and arch-init; an
        // origin read later than `kmain`'s first instruction, before
        // arch-init, isn't caught.
        let (entry, arch_init) = (tscs[BootPhase::Entry.index()], tscs[BootPhase::ArchInit.index()]);
        kassert_eq!(Some(entry), crate::time::boot_tsc());
        let before = match crate::boot::before_kmain() {
            Ok(before) => before,
            Err(why) => {
                crate::ktest::diag(format_args!("before kmain: unknown ({why})"));
                return Err("Limine's times or the origin are unknown");
            }
        };
        kassert_eq!(before.entry(), entry);
        // Limine's frequency is the one Limine reported, not ours.
        kassert_eq!(Some(before.limine().hz()), crate::boot::limine_tsc_frequency());
        let (clock, limine_hz) = (before.clock(), before.limine().hz());
        crate::ktest::diag(format_args!(
            "arch-init {} after entry; {before}; Limine's TSC {limine_hz} Hz, ours {} Hz",
            lumen_time::Millis(clock.ns(arch_init - entry)),
            clock.hz()
        ));
        if let Err(disorder) = before.check() {
            crate::ktest::diag(format_args!("out of order: {disorder}"));
            return Err("the origin is out of order with Limine's handoff");
        }
        Ok(())
    }
);

crate::ktest!(
    fn log_stamps_count_from_the_timelines_origin() {
        // `time::since_boot_ns` (the logger's clock), read between two TSC
        // reads that the timeline converts as it converts a phase
        // (`Timeline::since_origin_ns`). The origin comes from the
        // timeline's entry event, not `boot_tsc()`, so the expected values
        // don't reuse the code under test; the clock is shared by design.
        // Interrupts off keeps the three reads on one CPU and close together,
        // and `cpuid` fences the stamp's read from the TSC reads on either
        // side. Order only: it can't fail on a correct kernel unless the boot
        // ring has wrapped (then it fails, saying so), and it catches a log
        // origin or unit error larger than its window (microseconds here,
        // wider if the host stalls between the reads). It covers
        // `since_boot_ns` and `mark_boot` only: that klog's printed stamps
        // agree with the timeline is test_boot_timeline_printed's to check
        // (#125).
        let timeline = Timeline::boot();
        let Some((entry, clock)) = timeline.origin() else {
            crate::ktest::diag(format_args!("timeline: {timeline}"));
            return Err("the timeline has no origin (the boot ring wrapped, no entry event, or no clock)");
        };
        let (earlier, stamp, later) = {
            let _off = arch::irq::push_off();
            let earlier = arch::rdtsc();
            arch::serialize();
            let stamp = crate::time::since_boot_ns();
            arch::serialize();
            (earlier, stamp, arch::rdtsc())
        };
        let stamp = stamp.ok_or("no log stamp (since_boot_ns is None)")?;
        let (Some(low), Some(high)) = (timeline.since_origin_ns(earlier), timeline.since_origin_ns(later)) else {
            return Err("a TSC read precedes the timeline's entry event");
        };
        if !(low..=high).contains(&stamp) {
            crate::ktest::diag(format_args!(
                "log stamp {stamp} ns; the timeline's reads around it {low} ns and {high} ns; \
                 entry tick {entry}, boot_tsc {:?}, {} Hz",
                crate::time::boot_tsc(),
                clock.hz()
            ));
            return Err("the log's stamp isn't between the timeline's reads around it");
        }
        Ok(())
    }
);

crate::ktest!(
    fn the_timeline_says_what_it_lacks() {
        // On rings of our own, with a clock of 1 kHz (a tick is 1 ms).
        use core::fmt::Write;

        use crate::{kassert, kassert_eq};
        let clock = lumen_time::Clock::new(1000);
        let text = |t: &Timeline| {
            let mut b = crate::ktest::Buf::new();
            let _ = write!(b, "{t}");
            b
        };
        let ring = TraceRing::<16>::new();
        let phase = |tsc, p: BootPhase| record_at(&ring, tsc, Kind::BootPhase, args([p as u64]));
        kassert_eq!(text(&Timeline::new(&ring, clock)).as_str(), "unavailable (no entry event)");
        phase(10, BootPhase::Entry);
        for (tsc, p) in [(11, BootPhase::ArchInit), (12, BootPhase::Logger), (99, BootPhase::Logger)] {
            phase(tsc, p); // the second logger event is ignored: the first wins
        }
        for (tsc, p) in [(5, BootPhase::Symbols), (14, BootPhase::Memory), (16, BootPhase::Acpi)] {
            phase(tsc, p); // symbols before entry; no stacks
        }
        // Only boot-phase events count (a log event's args[0] is its level).
        record_at(&ring, 15, Kind::Log, args([BootPhase::Stacks as u64]));
        for (tsc, p) in [(17, BootPhase::Interrupts), (18, BootPhase::Time), (19, BootPhase::Framebuffer)] {
            phase(tsc, p); // no smp, no complete: the total isn't framebuffer's
        }
        let t = Timeline::new(&ring, clock);
        kassert_eq!(
            text(&t).as_str(),
            "entry +0.000 ms, arch-init +1.000 ms, logger +2.000 ms, symbols before entry, memory +4.000 ms, \
             stacks missing, acpi +6.000 ms, pci missing, interrupts +7.000 ms, time +8.000 ms, smp missing, \
             framebuffer +9.000 ms, complete missing (total unknown)"
        );
        kassert!(!t.is_complete());
        kassert_eq!(text(&Timeline::new(&ring, None)).as_str(), "unavailable (the TSC isn't calibrated)");

        // Every phase, in order: complete, with the total; but not without a clock.
        let full = TraceRing::<16>::new();
        for (i, p) in BootPhase::ALL.into_iter().enumerate() {
            record_at(&full, 100 + 2 * i as u64, Kind::BootPhase, args([p as u64]));
        }
        let t = Timeline::new(&full, clock);
        kassert!(t.is_complete());
        kassert!(text(&t).as_str().ends_with("complete +24.000 ms (total 24.000 ms)"));
        kassert!(!Timeline::new(&full, None).is_complete());

        // Every phase after entry, but memory before symbols: it says so.
        let swapped = TraceRing::<16>::new();
        for (i, p) in BootPhase::ALL.into_iter().enumerate() {
            let tsc = match p {
                BootPhase::Memory => 105,
                _ => 100 + 2 * i as u64,
            };
            record_at(&swapped, tsc, Kind::BootPhase, args([p as u64]));
        }
        let t = Timeline::new(&swapped, clock);
        kassert!(!t.is_complete());
        kassert!(text(&t).as_str().contains("symbols +6.000 ms, memory +5.000 ms (out of order), stacks +10.000 ms"));

        // In order, but no complete.
        let unfinished = TraceRing::<16>::new();
        for (i, p) in BootPhase::ALL.into_iter().enumerate().take(BootPhase::ALL.len() - 1) {
            record_at(&unfinished, 100 + 2 * i as u64, Kind::BootPhase, args([p as u64]));
        }
        let t = Timeline::new(&unfinished, clock);
        kassert!(!t.is_complete());
        kassert!(text(&t).as_str().ends_with("framebuffer +22.000 ms, complete missing (total unknown)"));

        // Every phase but entry.
        let headless = TraceRing::<16>::new();
        for (i, p) in BootPhase::ALL.into_iter().enumerate().skip(1) {
            record_at(&headless, 100 + 2 * i as u64, Kind::BootPhase, args([p as u64]));
        }
        let t = Timeline::new(&headless, clock);
        kassert!(!t.is_complete());
        kassert_eq!(text(&t).as_str(), "unavailable (no entry event)");

        // A ring exactly full still holds the boot; one more event and it doesn't.
        let small = TraceRing::<4>::new();
        for p in &BootPhase::ALL[..4] {
            record_at(&small, *p as u64, Kind::BootPhase, args([*p as u64]));
        }
        kassert!(text(&Timeline::new(&small, clock)).as_str().starts_with("entry +0.000 ms, arch-init +1.000 ms"));
        record_at(&small, 5, Kind::BootPhase, args([BootPhase::Memory as u64]));
        let t = Timeline::new(&small, clock);
        kassert!(!t.is_complete());
        kassert_eq!(text(&t).as_str(), "unavailable (5 events since boot; the ring holds 4)");
        Ok(())
    }
);

crate::ktest!(
    fn exceptions_and_logs_are_traced() {
        use crate::{kassert, kassert_eq};
        let ring = ring();
        let start = ring.written();
        // SAFETY: #BP is handled and returns (see idt::lumen_exception_dispatch).
        unsafe { core::arch::asm!("int3") };
        log::info!(target: "tracetst", "a log line for the trace test");
        let mut events = (start..ring.written()).filter_map(|seq| ring.read(seq));
        let exception =
            events.clone().find(|e| e.kind == Kind::Exception as u16 && e.args[0] == 3).ok_or("no exception event")?;
        let log = events.find(|e| e.kind == Kind::Log as u16 && e.args[1] == u64::from_le_bytes(*b"tracetst"));
        let log = log.ok_or("no log event")?;
        kassert_eq!(log.args[0], log::Level::Info as u64);
        kassert!(log.seq > exception.seq);
        Ok(())
    }
);

crate::ktest!(
    fn trace_overhead_is_small() {
        // The cost per event, in TSC ticks, printed for the record: the
        // fastest of BATCHES batches of N events, 1 ms apart, so a host
        // stalling the vCPU must slow every batch to move it. Uses its own
        // ring so the kernel's ring keeps its boot events.
        static BENCH: TraceRing<EVENTS> = TraceRing::new();
        const N: u64 = 1_000;
        const BATCHES: u64 = 20;
        let (mut per_event, mut slowest) = (u64::MAX, 0);
        for b in 0..BATCHES {
            if b > 0 {
                crate::time::spin(1_000_000);
            }
            let t0 = arch::rdtsc();
            for i in 0..N {
                record_in(&BENCH, Kind::Test, [b * N + i, 0, 0, 0]);
            }
            let this = (arch::rdtsc() - t0) / N;
            (per_event, slowest) = (per_event.min(this), slowest.max(this));
        }
        crate::ktest::diag(format_args!(
            "trace: {per_event} TSC ticks per event (the fastest of {BATCHES} batches of {N}; the slowest {slowest})"
        ));
        // Loose bounds: catches gross regressions such as waiting or doing
        // I/O (e.g. serial output) on every event, and a TSC that doesn't
        // move; not a cost paid less often than once per N events (some
        // batch has none, and the fastest is taken), nor an added
        // uncontended lock. Under TCG the TSC follows
        // a host clock, not guest cycles. At risk on a host slowing the vCPU
        // through every batch.
        crate::kassert!(per_event > 0 && per_event < 5_000);
        crate::kassert_eq!(BENCH.dropped(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn describe_prints_unknown_values_raw() {
        use crate::kassert;
        let base = Event { seq: 7, tsc: 99, ..Event::default() };
        let cases: [(Event, &str); 13] = [
            (Event { kind: 0x99, args: [1, 2, 3, 4], ..base }, "kind=0x0099 args=[0x1, 0x2, 0x3, 0x4]"),
            (Event { kind: Kind::BootPhase as u16, args: [42, 0, 0, 0], ..base }, "boot-phase phase=42"),
            (Event { kind: Kind::Log as u16, args: [9, pack_tag("mem"), 0, 0], ..base }, "log        level=9 mem"),
            (Event { kind: Kind::Log as u16, args: [1, 0xff, 0, 0], ..base }, "log        ERROR tag=0xff"),
            (
                Event { kind: Kind::Test as u16, args: [0x7e57, 1, 2, 0], ..base },
                "test       args=[0x7e57, 0x1, 0x2, 0x0]",
            ),
            (Event { cpu: 2, pid: 5, kind: Kind::Panic as u16, args: [12, 0, 0, 0], ..base }, "cpu=2 pid=5 panic"),
            (Event { kind: Kind::Switch as u16, args: [1, 2, 3, 0], ..base }, "switch     from=1 to=2 (blocked)"),
            (Event { kind: Kind::Switch as u16, args: [1, 2, 9, 0], ..base }, "switch     from=1 to=2 state=9"),
            (
                Event { kind: Kind::RunQueue as u16, args: [1, 3, 5, 1], ..base },
                "runq       queue=1 enqueue thread=5 len=3",
            ),
            (
                Event { kind: Kind::RunQueue as u16, args: [1, 2, 5, 2], ..base },
                "runq       queue=1 dequeue thread=5 len=2",
            ),
            (Event { kind: Kind::RunQueue as u16, args: [1, 2, 5, 9], ..base }, "runq       args=[0x1, 0x2, 0x5, 0x9]"),
            (Event { kind: Kind::Irq as u16, args: [0x54, 0x10, 0, 0], ..base }, "irq        vector=0x54 rip=0x10"),
            (
                Event { kind: Kind::LockWait as u16, args: [0x10, 3, 40, 7], ..base },
                "lock       lock=0x10 spins=3 waited=40 line=7",
            ),
        ];
        for (e, want) in cases {
            let line = describe(&e);
            if !line.as_str().contains(want) || line.as_str().contains('\n') {
                crate::ktest::diag(format_args!("got {:?}, want it to contain {want:?}", line.as_str()));
                return Err("an event was described wrongly");
            }
        }
        kassert!(
            describe(&Event { kind: Kind::Panic as u16, args: [12, 0, 0, 0], ..base }).as_str().ends_with("line=12")
        );
        // Tags longer than 8 bytes are cut, not mangled.
        crate::kassert_eq!(pack_tag("framebuffer"), u64::from_le_bytes(*b"framebuf"));
        crate::kassert_eq!(pack_tag(""), 0);
        Ok(())
    }
);

/// Ktests: a buffer for one read of a whole ring, reused by each test.
#[cfg(feature = "ktest")]
fn ring_buffer() -> alloc::vec::Vec<Event> {
    alloc::vec![Event::default(); XRAY_EVENTS]
}

/// Ktests: CPU `cpu`'s X-ray events from `since` on, in one read of the
/// whole ring into `out`, and the numbers missed; a refusal is a diag line.
#[cfg(feature = "ktest")]
fn xray_since(cpu: usize, since: u64, out: &mut [Event]) -> Result<(&[Event], u64), &'static str> {
    match read(Stream::Xray, cpu, since, out) {
        Ok(r) => Ok((&out[..r.copied], r.missed)),
        Err(e) => {
            crate::ktest::diag(format_args!("reading cpu {cpu}'s X-ray ring from #{since}: {e}"));
            Err("the X-ray ring refused the read")
        }
    }
}

/// Ktests: whether `kind` is one of X-ray's.
#[cfg(feature = "ktest")]
fn is_xray_kind(kind: u16) -> bool {
    kind::stream_of(kind) == Stream::Xray
}

/// Ktests: how long CPU 1 holds the lock in [`a_lock_wait`] after observing
/// this CPU enter `SpinLock::lock`'s spin loop. It sets the floor
/// `a_contended_lock_is_traced` asserts (half of it, in TSC ticks), and
/// covers the TSC's granularity under TCG and the few-cycle window from an
/// unordered `rdtsc` at `waits_started`.
#[cfg(feature = "ktest")]
const LOCK_WAIT_HOLD_NS: u64 = 1_000_000;

/// Ktests: make CPU 1 hold a lock until this CPU has read its wait's start TSC
/// and entered `SpinLock::lock`'s spin loop (`waits_started`), then keep
/// holding it for [`LOCK_WAIT_HOLD_NS`] before releasing it so the waiter's
/// span covers the hold (both TSCs run at one rate). Fails if CPU 1 never
/// takes the lock, never finishes, or times out after `sched::TEST_DEADLINE_NS`
/// without observing `waits_started` advance. Returns the decoded `lock`
/// event (`LockWait`) recorded in this CPU's X-ray ring and the line of the
/// `lock` call; also
/// checks that the uncontended holder recorded no wait for the lock and that
/// neither ring missed events.
///
/// The ktest thread stays on its CPU (`since` and both ring reads rely on
/// `arch::cpu_index()` staying unchanged across the call).
#[cfg(feature = "ktest")]
fn a_lock_wait(out: &mut [Event]) -> Result<(LockWait, u32), &'static str> {
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    static HOT: crate::sync::SpinLock<u64> = crate::sync::SpinLock::new(0);
    static HELD: AtomicBool = AtomicBool::new(false);
    static BEFORE_WAIT: AtomicU32 = AtomicU32::new(0);
    static SAW_WAITER: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);

    fn on_cpu_1() {
        let mut g = HOT.lock();
        *g += 1;
        let before = HOT.waits_started();
        BEFORE_WAIT.store(before, Ordering::Relaxed);
        HELD.store(true, Ordering::Release);
        let saw = crate::smp::spin_until(crate::time::now_ns() + crate::sched::TEST_DEADLINE_NS, || {
            HOT.waits_started() != before
        });
        SAW_WAITER.store(saw, Ordering::Relaxed);
        if saw {
            crate::time::spin(LOCK_WAIT_HOLD_NS);
        }
        drop(g);
        DONE.store(true, Ordering::Release);
    }

    HELD.store(false, Ordering::Relaxed);
    SAW_WAITER.store(false, Ordering::Relaxed);
    DONE.store(false, Ordering::Relaxed);

    let me = arch::cpu_index();
    let addr = core::ptr::from_ref(&HOT).addr() as u64;
    let since = xray_ring(me).ok_or("no X-ray ring for this cpu")?.written();
    let holder_since = xray_ring(1).ok_or("no X-ray ring for cpu 1")?.written();

    crate::smp::run_on_test(1, on_cpu_1)?;
    if !crate::smp::job_reached(1, || HELD.load(Ordering::Acquire)) {
        return Err("cpu 1 never took the lock");
    }
    let (g, line) = (HOT.lock(), line!());
    drop(g);
    if !crate::smp::job_reached(1, || DONE.load(Ordering::Acquire)) {
        return Err("cpu 1 didn't finish holding the lock");
    }
    if !SAW_WAITER.load(Ordering::Relaxed) {
        crate::ktest::diag(format_args!(
            "cpu 1 timed out waiting for waits_started: before={}, now={} (now above before: this cpu's wait came after cpu 1 gave up)",
            BEFORE_WAIT.load(Ordering::Relaxed),
            HOT.waits_started(),
        ));
        return Err("cpu 1 timed out before this cpu entered the lock's spin loop");
    }

    let ours = |e: &Event| LockWait::decode(e).filter(|w| w.lock == addr).map(|w| (*e, w));
    let (events, missed) = xray_since(me, since, out)?;
    if missed > 0 {
        crate::ktest::diag(format_args!("cpu {me}'s X-ray ring missed {missed} events"));
        return Err("this cpu's X-ray ring missed events");
    }
    let (e, w) = events.iter().find_map(ours).ok_or("no lock event recorded for the contended lock")?;
    if usize::from(e.cpu) != me {
        crate::ktest::diag(format_args!("cpu {me}'s ring: {}", Describe(&e)));
        return Err("a lock event stamped with another CPU");
    }
    let (holder_events, holder_missed) = xray_since(1, holder_since, out)?;
    if holder_missed > 0 {
        crate::ktest::diag(format_args!("cpu 1's X-ray ring missed {holder_missed} events"));
        return Err("cpu 1's X-ray ring missed events");
    }
    if let Some((he, _)) = holder_events.iter().find_map(ours) {
        crate::ktest::diag(format_args!("cpu 1's ring unexpectedly recorded: {}", Describe(&he)));
        return Err("the uncontended holder recorded a lock wait");
    }
    Ok((w, line))
}

/// Ktests: claim an MSI vector (once a boot: vectors are never freed), send
/// it to CPU 1 from CPU 1, and wait until its handler ran there; the vector,
/// or why not. A real device interrupt, through `idt::handled`, on a CPU
/// other than this one (so a recorder that ignored the CPU would show).
#[cfg(feature = "ktest")]
fn a_msi_on_cpu_1() -> Result<u8, &'static str> {
    use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    static VECTOR: AtomicU8 = AtomicU8::new(0);
    /// The CPU the handler last ran on, plus one (0: not yet).
    static RAN_ON: AtomicUsize = AtomicUsize::new(0);
    static SENT: AtomicBool = AtomicBool::new(false);
    fn handler() {
        RAN_ON.store(arch::cpu_index() + 1, Ordering::Release);
    }
    fn on_cpu_1() {
        let v = VECTOR.load(Ordering::Relaxed);
        SENT.store(arch::apic::send_ipi(arch::apic::lapic_id(), v), Ordering::Release);
    }
    let vector = match VECTOR.load(Ordering::Relaxed) {
        0 => {
            let v = arch::idt::claim_msi_vector(handler).map_err(|_| "no MSI vector free")?;
            VECTOR.store(v, Ordering::Relaxed);
            v
        }
        v => v,
    };
    RAN_ON.store(0, Ordering::Relaxed);
    SENT.store(false, Ordering::Relaxed);
    crate::smp::run_on_test(1, on_cpu_1)?;
    if !crate::smp::job_reached(1, || RAN_ON.load(Ordering::Acquire) != 0) {
        crate::ktest::diag(format_args!("the self-IPI was sent: {}", SENT.load(Ordering::Acquire)));
        return Err("the MSI vector's handler never ran");
    }
    crate::kassert_eq!(RAN_ON.load(Ordering::Acquire), 2);
    Ok(vector)
}

crate::ktest!(
    fn run_queue_changes_are_traced_in_order() {
        // A thread spawned on CPU 1 is queued there (by this CPU) and taken
        // off to run (by CPU 1): both are in CPU 1's X-ray ring, naming it,
        // in that order. Every runq event in that ring is about CPU 1's
        // queue, and each steps the length by one (up for a queue, down
        // for a dequeue), so no change went unrecorded or out of order; and
        // the newest says the queue's length, read under its lock.
        use crate::{kassert, kassert_eq};
        let mut out = ring_buffer();
        let since = xray_ring(1).ok_or("no X-ray ring for cpu 1")?.written();
        let h = crate::sched::spawn_on(1, "xray-runq", || {}).map_err(|_| "spawn on cpu 1 failed")?;
        let id = h.thread().id();
        crate::sched::join_bounded(h)?;
        let (events, missed) = xray_since(1, since, &mut out)?;
        kassert_eq!(missed, 0);
        let queue: alloc::vec::Vec<(RunQueue, u16)> =
            events.iter().filter_map(|e| RunQueue::decode(e).map(|rq| (rq, e.cpu))).collect();
        kassert!(queue.iter().all(|(rq, _)| rq.cpu == 1));
        let at = |op| queue.iter().position(|(rq, _)| rq.thread == id && rq.op == op);
        let (queued, taken) = (at(RunQueueOp::Enqueue), at(RunQueueOp::Dequeue));
        let (Some(q), Some(t)) = (queued, taken) else {
            crate::ktest::diag(format_args!("thread {id}: queued at {queued:?}, taken at {taken:?}"));
            return Err("the thread's queueing and dequeueing aren't both traced");
        };
        kassert!(q < t);
        kassert_eq!(queue[q].1, arch::cpu_index() as u16);
        kassert_eq!(queue[t].1, 1);
        for pair in queue.windows(2) {
            let (prev, next) = (pair[0].0, pair[1].0);
            let step = match next.op {
                RunQueueOp::Enqueue => prev.len + 1,
                RunQueueOp::Dequeue => prev.len.wrapping_sub(1),
            };
            if next.len != step {
                crate::ktest::diag(format_args!("{prev:?} then {next:?}"));
                return Err("a run-queue change is missing from the trace");
            }
        }
        let view = crate::sched::run_queue(1).ok_or("no cpu 1")?;
        kassert_eq!(view.traced.map(|t| t.len), Some(view.len as u64));
        Ok(())
    }
);

crate::ktest!(
    fn yielding_alone_records_no_run_queue_change() {
        // A thread alone on its CPU that yields keeps running: nothing is
        // queued or taken off, so its X-ray ring gets no runq event from
        // it (a thread polling by yielding would fill the ring otherwise).
        // On CPU 2 (or 1), in a thread that yields 1000 times; each other
        // thread that ran there meanwhile (a dequeue of its own) may make
        // one queue-and-dequeue pair of this one's.
        use core::sync::atomic::{AtomicU64, Ordering};
        static ID: AtomicU64 = AtomicU64::new(0);
        let mut out = ring_buffer();
        let cpu = if crate::sched::running_on(2) { 2 } else { 1 };
        let since = xray_ring(cpu).ok_or("no X-ray ring")?.written();
        let h = crate::sched::spawn_on(cpu, "xray-yield", || {
            ID.store(crate::sched::current().map_or(0, |t| t.id()), Ordering::Relaxed);
            for _ in 0..1000 {
                crate::sched::yield_now();
            }
        })
        .map_err(|_| "spawn failed")?;
        let id = h.thread().id();
        crate::sched::join_bounded(h)?;
        crate::kassert_eq!(ID.load(Ordering::Relaxed), id);
        let (events, missed) = xray_since(cpu, since, &mut out)?;
        crate::kassert_eq!(missed, 0);
        let changes: alloc::vec::Vec<RunQueue> = events.iter().filter_map(RunQueue::decode).collect();
        let mine = changes.iter().filter(|rq| rq.thread == id).count();
        let others = changes.iter().filter(|rq| rq.thread != id && rq.op == RunQueueOp::Dequeue).count();
        if mine > 2 + 2 * others {
            crate::ktest::diag(format_args!("{mine} runq events for it; {others} other threads ran"));
            return Err("yielding with nothing else ready recorded run-queue changes");
        }
        Ok(())
    }
);

crate::ktest!(
    fn a_contended_lock_is_traced() {
        // CPU 1 holds a lock until this CPU has started spinning on it and
        // keeps holding it for `LOCK_WAIT_HOLD_NS` before releasing it; this
        // CPU (the ktest thread stays on its CPU) records the wait in its own
        // X-ray ring: the lock's address, how often it looked (at least once),
        // how long it waited (at least `LOCK_WAIT_HOLD_NS / 2` in TSC ticks,
        // half the hold: the hold and the floor are ticks of one clock, so
        // calibration cancels, and the half is slack for the unordered rdtsc
        // and the two CPUs' TSC rates; and at most
        // the whole call's TSC span on this same CPU), and the line of the
        // `lock` call (through `#[track_caller]`).
        use crate::{kassert, kassert_eq};
        let mut out = ring_buffer();
        // The ktest thread stays on its CPU; `a_lock_wait`'s `since` and both
        // reads depend on it.
        let cpu = arch::cpu_index();
        let floor = crate::time::tsc().ok_or("no calibrated TSC")?.ticks(LOCK_WAIT_HOLD_NS / 2);
        kassert!(floor > 0);
        let t0 = arch::rdtsc();
        let (w, line) = a_lock_wait(&mut out)?;
        let t1 = arch::rdtsc();
        crate::ktest::diag(format_args!("cpu {cpu} waited: {w:?} (floor {floor} ticks)"));
        kassert!(w.spins > 0);
        kassert!(w.waited >= floor && w.waited <= t1 - t0);
        kassert!(line > 0);
        kassert_eq!(w.line, line);
        Ok(())
    }
);

crate::ktest!(
    fn xray_events_leave_the_main_ring_alone() {
        // With X-ray's kinds recorded for real in the window (a thread
        // queued and run on CPU 1, a device interrupt through an MSI
        // vector on CPU 1, a lock that waited), and this CPU's X-ray ring
        // then filled two laps over, the main rings get none of them (nor
        // an `exception` for the MSI vector: it was handled): each main
        // ring's new events are of the old kinds, none dropped; the boot
        // timeline reads the same text as before (if it was complete: once
        // the main ring has wrapped since boot it is unavailable either
        // way, and only that is compared); and the script's view of
        // this CPU's ring (`write_recent`) still reaches back to a marker
        // recorded before the load.
        use core::fmt::Write;

        use crate::{kassert, kassert_eq};
        const MARK: u64 = 0x5a7a;
        const SLACK: u64 = 64;
        let mut out = ring_buffer();
        let text_of = |t: &Timeline| {
            let mut b = alloc::string::String::new();
            let _ = write!(b, "{t}");
            b
        };
        let before = Timeline::boot();
        let main_before: [u64; arch::MAX_CPUS] = core::array::from_fn(|c| RINGS.get(c).map_or(0, |r| r.written()));
        let dropped_before: [u64; arch::MAX_CPUS] = core::array::from_fn(|c| RINGS.get(c).map_or(0, |r| r.dropped()));
        let me = arch::cpu_index();
        let mark =
            ring().record(arch::rdtsc(), me as u16, Kind::Test as u16, 0, args([MARK])).ok_or("marker dropped")?;
        let xray_before = [me, 1].map(|c| xray_ring(c).map_or(0, |r| r.written()));
        let h = crate::sched::spawn_on(1, "xray-load", || {}).map_err(|_| "spawn on cpu 1 failed")?;
        crate::sched::join_bounded(h)?;
        let vector = a_msi_on_cpu_1()?;
        let (events, _) = xray_since(1, xray_before[1], &mut out)?;
        kassert!(events.iter().filter_map(RunQueue::decode).any(|rq| rq.cpu == 1));
        let irq = events.iter().find(|e| Irq::decode(e).is_some_and(|irq| irq.vector == vector));
        kassert_eq!(irq.map(|e| e.cpu), Some(1));
        let _ = a_lock_wait(&mut out)?;
        // The ktest thread stays on `me`; `a_lock_wait` waited on `me`.
        crate::ktest::diag(format_args!("msi vector {vector:#x} on cpu 1; cpu {me} waited for the lock"));
        for _ in 0..2 * XRAY_EVENTS {
            record_irq(Irq { vector: 0, rip: 0 });
        }
        kassert!(xray_ring(me).map_or(0, |r| r.written()) - xray_before[0] >= 2 * XRAY_EVENTS as u64);
        for c in 0..arch::MAX_CPUS {
            let Some(ring) = RINGS.get(c) else { continue };
            for seq in main_before[c]..ring.written() {
                if let Some(e) = ring.read(seq)
                    && (is_xray_kind(e.kind) || (e.kind == Kind::Exception as u16 && e.args[0] == u64::from(vector)))
                {
                    crate::ktest::diag(format_args!("cpu {c}'s main ring: {}", Describe(&e)));
                    return Err("an X-ray event (or the handled MSI as an exception) in a main ring");
                }
            }
            kassert_eq!(ring.dropped(), dropped_before[c]);
        }
        let after = Timeline::boot();
        if before.is_complete() {
            kassert_eq!(text_of(&after), text_of(&before));
        } else {
            crate::ktest::diag(format_args!("the boot timeline was already unavailable: {before}"));
            kassert!(!after.is_complete());
        }
        // Leave room for preemption between measuring the window and
        // write_recent taking its own snapshot. Older lines must be events,
        // not gaps; using an X-ray ring or another CPU's ring loses the marker.
        let head = RINGS.get(me).ok_or("no main ring")?.written();
        let since_mark = head - mark;
        kassert!(since_mark + SLACK < EVENTS as u64);
        let mut text = alloc::string::String::new();
        write_recent(&mut text, since_mark + SLACK, "").map_err(|_| "write_recent failed")?;
        let mut want = alloc::string::String::new();
        let _ = write!(want, "#{mark:<6}");
        let mut found = false;
        for line in text.lines() {
            kassert!(line.contains(" tsc="));
            if line.starts_with(want.as_str()) && line.contains("test") && line.contains("0x5a7a") {
                found = true;
                break;
            }
            let seq = line.strip_prefix('#').and_then(|s| s.split_whitespace().next()).ok_or("no sequence")?;
            let seq = seq.parse::<u64>().map_err(|_| "bad sequence")?;
            kassert!(seq < mark);
        }
        kassert!(found);

        // Pin the newest event too: the old marker alone cannot detect a
        // head one event behind. Interrupts off keep this CPU's head fixed;
        // Buf formats one event without allocation or blocking.
        let (newest, last) = {
            let _off = arch::irq::push_off();
            let newest = RINGS.get(me).ok_or("no main ring")?.written() - 1;
            let mut last = crate::ktest::Buf::new();
            write_recent(&mut last, 1, "").map_err(|_| "write_recent failed")?;
            (newest, last)
        };
        let mut want = crate::ktest::Buf::new();
        let _ = write!(want, "#{newest:<6} tsc=");
        kassert!(last.as_str().starts_with(want.as_str()));
        Ok(())
    }
);

crate::ktest!(
    fn read_gives_each_stream_its_own_ring() {
        // A test event recorded in this CPU's main ring is read back from
        // `Stream::Main` and not from `Stream::Xray`; an X-ray event the
        // other way round.
        use crate::kassert;
        let mut out = ring_buffer();
        let me = arch::cpu_index();
        let since =
            [RINGS.get(me).ok_or("no main ring")?.written(), XRAY_RINGS.get(me).ok_or("no X-ray ring")?.written()];
        let mark = ring().record(arch::rdtsc(), me as u16, Kind::Test as u16, 0, args([0x5717])).ok_or("dropped")?;
        record_irq(Irq { vector: 0xee, rip: 0x5717 });
        let has_mark = |out: &[Event]| out.iter().any(|e| e.seq == mark && e.kind == Kind::Test as u16);
        let has_irq = |out: &[Event]| out.iter().any(|e| Irq::decode(e).is_some_and(|i| i.rip == 0x5717));
        let main = read(Stream::Main, me, since[0], &mut out).map_err(|_| "main refused")?;
        kassert!(has_mark(&out[..main.copied]) && !has_irq(&out[..main.copied]));
        let xray = read(Stream::Xray, me, since[1], &mut out).map_err(|_| "x-ray refused")?;
        kassert!(has_irq(&out[..xray.copied]) && !has_mark(&out[..xray.copied]));
        Ok(())
    }
);

crate::ktest!(
    fn read_refuses_an_offline_cpu_and_a_since_ahead() {
        // A CPU that isn't online (or past MAX_CPUS) and a `since` past the
        // ring's next number are refused, the latter naming that number
        // exactly (read with interrupts off: nothing on this CPU records
        // meanwhile; only another CPU's wake can add to the X-ray ring, so
        // that number is bracketed by the heads read around it); since ==
        // next reads from there.
        use crate::{kassert, kassert_eq};
        let mut out = [Event::default(); 4];
        let me = arch::cpu_index();
        for (stream, ring) in [
            (Stream::Main, RINGS.get(me).ok_or("no main ring")?),
            (Stream::Xray, XRAY_RINGS.get(me).ok_or("no X-ray ring")?),
        ] {
            let (low, said, high) = {
                let _off = arch::irq::push_off();
                let low = ring.written();
                let r = read(stream, me, low + 1, &mut out);
                (low, r, ring.written())
            };
            let Err(ReadError::SinceAhead { next }) = said else {
                return Err("a since one past the head wasn't refused");
            };
            kassert!(low <= next && next <= high);
            if stream == Stream::Main {
                kassert_eq!(next, low); // only this CPU writes its main ring
            }
            kassert_eq!(read(stream, arch::MAX_CPUS, 0, &mut out), Err(ReadError::NoSuchCpu));
            let next = ring.written();
            let r = read(stream, me, next, &mut out).map_err(|_| "since == next was refused")?;
            kassert!(r.next >= next && r.next - next == r.copied as u64 + r.missed);
        }
        let offline = (0..arch::MAX_CPUS).find(|&c| crate::smp::online_lapic_id(c).is_none());
        if let Some(c) = offline {
            kassert_eq!(read(Stream::Xray, c, 0, &mut out), Err(ReadError::NoSuchCpu));
        }
        Ok(())
    }
);

crate::ktest!(
    fn cpus_is_one_past_the_highest_online_cpu() {
        // Every online CPU is below it, and the one just below it is online.
        use crate::kassert;
        let n = cpus();
        kassert!((1..=arch::MAX_CPUS).contains(&n));
        kassert!(crate::smp::online_lapic_id(n - 1).is_some());
        kassert!((n..arch::MAX_CPUS).all(|c| crate::smp::online_lapic_id(c).is_none()));
        Ok(())
    }
);

#[cfg(feature = "ktest")]
pub(crate) struct LinuxFilterGuard(LinuxFilter);

#[cfg(feature = "ktest")]
impl LinuxFilterGuard {
    pub(crate) fn set(filter: LinuxFilter) -> Self {
        let prev = linux_filter();
        set_linux_filter(filter);
        Self(prev)
    }
}

#[cfg(feature = "ktest")]
impl Drop for LinuxFilterGuard {
    fn drop(&mut self) {
        set_linux_filter(self.0);
    }
}

crate::ktest!(
    fn linux_trace_off_records_no_events_and_keeps_counters_zero() {
        use crate::arch::syscall::SyscallFrame;
        use crate::linux::process::{current_process, in_test_process};
        use crate::{kassert, kassert_eq};
        in_test_process(|_| {
            let _guard = LinuxFilterGuard::set(LinuxFilter::Off);
            let proc = current_process();
            let pid = proc.pid();
            let before_heads = linux_heads();
            // Burst of real syscalls through dispatch_syscall, plus a direct
            // anon fault via AddressSpace::handle_page_fault (the IDT #PF trace
            // point is tested in user_fault_trace_helper_respects_filter_and_maps_none_to_segv).
            for _ in 0..64 {
                let mut frame = SyscallFrame { rax: 110, ..Default::default() }; // getppid
                let _ = crate::user::dispatch_syscall(&mut frame);
            }
            if let Some(space) = proc.address_space() {
                let va = space
                    .map_anon_at(
                        lumen_vm::MapPlace::Hint(None),
                        lumen_vm::PAGE_SIZE,
                        lumen_vm::Prot::READ | lumen_vm::Prot::WRITE,
                        crate::mm::user_vm::Sharing::Private,
                        crate::mm::user_vm::MapLock::UNLIMITED,
                    )
                    .map_err(|_| "map_anon_at")?;
                kassert!(space.handle_page_fault(va, 1 << 1).is_resolved());
            }
            // Off: zero events written to any CPU's Linux ring, and counters untouched.
            for (c, &before) in before_heads.iter().enumerate() {
                kassert_eq!(LINUX_RINGS.get(c).map_or(0, |r| r.written()), before);
            }
            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.syscalls_total, 0);
            kassert!(snap.syscalls.is_empty());
            kassert_eq!(snap.faults, [0; lumen_trace::kind::FaultOutcome::COUNT]);
            kassert_eq!((snap.futex_waits, snap.futex_wait_ticks), (0, 0));

            // Turn filter All on: 10 getppid calls count exactly 10 and land in Stream::Linux.
            set_linux_filter(LinuxFilter::All);
            let after_on_heads = linux_heads();
            for _ in 0..10 {
                let mut frame = SyscallFrame { rax: 110, ..Default::default() };
                let _ = crate::user::dispatch_syscall(&mut frame);
            }
            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.syscalls_total, 10);
            kassert_eq!(snap.syscalls.as_slice(), &[(110, 10)]);
            let events = linux_events_since(&after_on_heads, pid).map_err(|_| "linux_events_since")?;
            kassert_eq!(events.len(), 10);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn linux_trace_pid_filter_excludes_other_pids() {
        use crate::arch::syscall::SyscallFrame;
        use crate::linux::process::{current_process, in_test_process};
        use crate::{kassert, kassert_eq};
        in_test_process(|_| {
            let proc = current_process();
            let pid = proc.pid();
            let other_pid = pid.wrapping_add(1000).max(2);
            let _guard = LinuxFilterGuard::set(LinuxFilter::Pid(other_pid));
            let before_heads = linux_heads();
            for _ in 0..16 {
                let mut frame = SyscallFrame { rax: 110, ..Default::default() }; // getppid
                let _ = crate::user::dispatch_syscall(&mut frame);
            }
            kassert!(linux_events_since(&before_heads, pid).map_err(|_| "linux_events_since")?.is_empty());
            kassert_eq!(proc.trace_counters().snapshot(pid).syscalls_total, 0);

            // Switch filter to this exact pid: events now record with e.pid == pid.
            set_linux_filter(LinuxFilter::Pid(pid));
            let since = linux_heads();
            for _ in 0..5 {
                let mut frame = SyscallFrame { rax: 110, ..Default::default() };
                let _ = crate::user::dispatch_syscall(&mut frame);
            }
            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.syscalls_total, 5);
            kassert_eq!(snap.syscalls.as_slice(), &[(110, 5)]);
            let events = linux_events_since(&since, pid).map_err(|_| "linux_events_since")?;
            let matched = events.iter().filter(|e| Syscall::decode(e).is_some_and(|sc| sc.nr == 110)).count();
            kassert_eq!(matched, 5);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn linux_trace_event_args_layouts() {
        use crate::linux::process::{current_process, in_test_process};
        use crate::{kassert, kassert_eq};
        use lumen_trace::kind::FaultOutcome;
        in_test_process(|pid| {
            let proc = current_process();
            let me = arch::cpu_index();
            let main_before = RINGS.get(me).ok_or("no main ring")?.written();
            let xray_before = XRAY_RINGS.get(me).ok_or("no X-ray ring")?.written();
            let linux_since = linux_heads();

            let sc = Syscall { nr: 110, ret: -11, ticks: 4321, tid: 88 };
            let pf = PageFault { cr2: 0x7f00_1234, err: 0x7, outcome: FaultOutcome::Cow, rip: 0x40_1000, ticks: 999 };
            let fw = FutexWait { uaddr: 0x7fff_4000, ticks: 5555, result: -110, op: 0x80 };
            record_linux_syscall(&proc, sc);
            record_linux_page_fault(&proc, pf);
            record_linux_futex_wait(&proc, fw);

            let events = linux_events_since(&linux_since, pid).map_err(|_| "linux_events_since")?;
            kassert_eq!(events.len(), 3);
            let e_sc = events.iter().find(|e| e.kind == kind::SYSCALL).ok_or("missing SYSCALL")?;
            let e_pf = events.iter().find(|e| e.kind == kind::PAGE_FAULT).ok_or("missing PAGE_FAULT")?;
            let e_fw = events.iter().find(|e| e.kind == kind::FUTEX_WAIT).ok_or("missing FUTEX_WAIT")?;

            kassert_eq!(e_sc.args, [110, (-11i64) as u64, 4321, 88]);
            kassert_eq!(Syscall::decode(e_sc), Some(sc));
            kassert_eq!(e_pf.args, [0x7f00_1234, 0x7 | (3 << 32), 0x40_1000, 999]);
            kassert_eq!(PageFault::decode(e_pf), Some(pf));
            kassert_eq!(e_fw.args, [0x7fff_4000, 5555, (-110i64) as u64, 0x80]);
            kassert_eq!(FutexWait::decode(e_fw), Some(fw));

            // Exact counters updated alongside the ring events.
            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.syscalls_total, 1);
            kassert_eq!(snap.syscalls.as_slice(), &[(110, 1)]);
            kassert_eq!(snap.faults[FaultOutcome::Cow.index()], 1);
            kassert_eq!((snap.futex_waits, snap.futex_wait_ticks), (1, 5555));

            // Describe formats each Linux event kind readably.
            kassert!(describe(e_sc).as_str().contains("getppid(110)"));
            kassert!(describe(e_pf).as_str().contains("Cow"));
            kassert!(describe(e_fw).as_str().contains("futex-wait"));

            // Linux events never enter the main or X-ray rings.
            let mut other = [Event::default(); 32];
            let mr = read(Stream::Main, me, main_before, &mut other).map_err(|_| "main read")?;
            kassert!(!other[..mr.copied].iter().any(|e| e.pid == pid));
            let xr = read(Stream::Xray, me, xray_before, &mut other).map_err(|_| "xray read")?;
            kassert!(!other[..xr.copied].iter().any(|e| e.pid == pid));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn user_fault_trace_helper_respects_filter_and_maps_none_to_segv() {
        use crate::linux::process::{current_process, in_test_process};
        use crate::mm::user_vm::{FaultResult, Resolution};
        use crate::{kassert, kassert_eq};
        use lumen_trace::kind::FaultOutcome;

        in_test_process(|pid| {
            let proc = current_process();
            let other = pid.wrapping_add(1000).max(2);
            let _guard = LinuxFilterGuard::set(LinuxFilter::Off);

            // Off: linux_start() is None and user_fault records nothing.
            let before = linux_heads();
            let start = linux_start();
            kassert!(start.is_none());
            user_fault(start, 0x1000, 0x7, 0x40_1000, Some(FaultResult::Resolved(Resolution::Cow)));
            kassert!(linux_events_since(&before, pid).map_err(|_| "linux_events_since")?.is_empty());
            kassert_eq!(proc.trace_counters().snapshot(pid).faults, [0; FaultOutcome::COUNT]);

            // Pid(other): linux_start() is Some, but user_fault filters out `pid`.
            set_linux_filter(LinuxFilter::Pid(other));
            let before = linux_heads();
            let start = linux_start();
            kassert!(start.is_some());
            user_fault(start, 0x2000, 0x6, 0x40_2000, Some(FaultResult::Resolved(Resolution::Anon)));
            kassert!(linux_events_since(&before, pid).map_err(|_| "linux_events_since")?.is_empty());
            kassert_eq!(proc.trace_counters().snapshot(pid).faults, [0; FaultOutcome::COUNT]);

            // Pid(me): records real FaultResult AND maps None (outside user range) to Segv.
            set_linux_filter(LinuxFilter::Pid(pid));
            let since = linux_heads();
            let s1 = linux_start();
            user_fault(s1, 0x7f00_1000, 0x7, 0x40_3000, Some(FaultResult::Resolved(Resolution::Cow)));
            let s2 = linux_start();
            user_fault(s2, 0xffff_8000_0000_0000, 0x4, 0x40_4000, None);
            let s3 = linux_start();
            user_fault(s3, 0x7f00_2000, 0x6, 0x40_5000, Some(FaultResult::BusError));

            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.faults[FaultOutcome::Cow.index()], 1);
            kassert_eq!(snap.faults[FaultOutcome::Segv.index()], 1);
            kassert_eq!(snap.faults[FaultOutcome::Bus.index()], 1);

            let events = linux_events_since(&since, pid).map_err(|_| "linux_events_since")?;
            let pfs: alloc::vec::Vec<PageFault> = events.iter().filter_map(PageFault::decode).collect();
            kassert_eq!(pfs.len(), 3);
            kassert_eq!(
                (pfs[0].cr2, pfs[0].err, pfs[0].outcome, pfs[0].rip),
                (0x7f00_1000, 0x7, FaultOutcome::Cow, 0x40_3000)
            );
            kassert_eq!(
                (pfs[1].cr2, pfs[1].err, pfs[1].outcome, pfs[1].rip),
                (0xffff_8000_0000_0000, 0x4, FaultOutcome::Segv, 0x40_4000)
            );
            kassert_eq!(
                (pfs[2].cr2, pfs[2].err, pfs[2].outcome, pfs[2].rip),
                (0x7f00_2000, 0x6, FaultOutcome::Bus, 0x40_5000)
            );
            Ok(())
        })?
    }
);

crate::ktest!(
    fn linux_syscall_table_matches_milestone_names() {
        use crate::linux::{
            M6_SYSCALLS, M7_SYSCALLS, M8_SYSCALLS, M9_SYSCALLS, M10_SYSCALLS, M11_SYSCALLS, POST_M10_SYSCALLS,
        };
        for &(nr, name) in M6_SYSCALLS
            .iter()
            .chain(M7_SYSCALLS)
            .chain(M8_SYSCALLS)
            .chain(M9_SYSCALLS)
            .chain(M10_SYSCALLS)
            .chain(POST_M10_SYSCALLS)
            .chain(M11_SYSCALLS)
        {
            crate::kassert_eq!(lumen_trace::syscall_name(u64::from(nr)), Some(name));
        }
        Ok(())
    }
);

crate::ktest!(
    fn ap_rings_are_zeroed_and_independent() {
        use crate::{kassert, kassert_eq};
        let layout = Layout::new::<TraceRing<EVENTS>>();
        // SAFETY: the nonzero layout is valid; the block is uniquely owned,
        // filled only within its bounds, then freed with the same layout.
        let dirty_start = unsafe {
            let dirty = alloc::alloc::alloc(layout);
            if dirty.is_null() {
                return Err("allocating dirty block");
            }
            core::ptr::write_bytes(dirty, 0xff, layout.size());
            core::hint::black_box(core::slice::from_raw_parts(dirty, layout.size()));
            let start = dirty as usize;
            alloc::alloc::dealloc(dirty, layout);
            start
        };
        let rings = ApRings::allocate().ok_or("allocating AP rings")?;
        let fresh_start = core::ptr::from_ref(rings.0[0].as_ref()) as usize;
        kassert!(fresh_start < dirty_start + layout.size() && dirty_start < fresh_start + layout.size());
        for (i, ring) in rings.0.iter().enumerate() {
            kassert_eq!(ring.written(), 0);
            kassert_eq!(ring.dropped(), 0);
            kassert!(ring.read(0).is_none());
            kassert_eq!(ring.capacity(), EVENTS);
            for other in rings.0.iter().skip(i + 1) {
                kassert!(!core::ptr::eq(ring.as_ref(), other.as_ref()));
            }
            kassert_eq!(ring.record(724, i as u16, Kind::Test as u16, 0, [i as u64; 4]), Some(0));
            let event = ring.read(0).ok_or("zeroed ring did not record")?;
            kassert_eq!((event.tsc, event.cpu, event.args), (724, i as u16, [i as u64; 4]));
        }
        Ok(())
    }
);

crate::ktest!(
    fn ap_rings_record_on_every_online_cpu() {
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::AtomicBool;
        static DONE: AtomicBool = AtomicBool::new(false);
        const MARK: u64 = 0x724a_b001;
        fn record() {
            crate::ktrace!(Kind::Test, MARK);
            record_irq(Irq { vector: 0xee, rip: MARK });
            record_linux(724, Kind::Syscall, [MARK, 0, 0, 0]);
            DONE.store(true, Ordering::Release);
        }
        let sets = [&RINGS, &XRAY_RINGS, &LINUX_RINGS];
        let streams = [Stream::Main, Stream::Xray, Stream::Linux];
        let kinds = [Kind::Test, Kind::Irq, Kind::Syscall];
        let mut out = ring_buffer();
        let mut pointers = alloc::vec::Vec::new();
        for cpu in (0..arch::MAX_CPUS).filter(|&c| crate::smp::online_lapic_id(c).is_some()) {
            let mut heads = [0; 3];
            for (i, set) in sets.iter().enumerate() {
                let ring = set.get(cpu).ok_or("online CPU has no ring")?;
                let ptr = core::ptr::from_ref(ring);
                kassert!(!pointers.contains(&ptr));
                pointers.push(ptr);
                if cpu != 0 {
                    kassert!(!core::ptr::eq(ring, &set.boot));
                }
                heads[i] = ring.written();
            }
            DONE.store(false, Ordering::Relaxed);
            if cpu == arch::cpu_index() {
                record();
            } else {
                crate::smp::run_on_test(cpu, record)?;
                kassert!(crate::smp::job_reached(cpu, || DONE.load(Ordering::Acquire)));
            }
            for i in 0..3 {
                let deadline = crate::time::now_ns() + 10_000_000_000;
                loop {
                    let r = read(streams[i], cpu, heads[i], &mut out).map_err(|_| "reading AP ring")?;
                    kassert_eq!(r.missed, 0);
                    heads[i] = r.next;
                    if let Some(marker) = out[..r.copied]
                        .iter()
                        .find(|e| e.kind == kinds[i] as u16 && e.args[if i == 1 { 1 } else { 0 }] == MARK)
                    {
                        kassert_eq!(usize::from(marker.cpu), cpu);
                        kassert_eq!(marker.pid, if i == 2 { 724 } else { 0 });
                        break;
                    }
                    kassert!(crate::time::now_ns() < deadline);
                    crate::sched::yield_now();
                }
            }
        }
        kassert_eq!(
            pointers.len(),
            (0..arch::MAX_CPUS).filter(|&c| crate::smp::online_lapic_id(c).is_some()).count() * 3
        );
        Ok(())
    }
);

crate::ktest!(
    fn ap_rings_skip_absent_cpus() {
        use crate::{kassert, kassert_eq};
        let mut out = [Event::default(); 1];
        for cpu in 1..arch::MAX_CPUS {
            if RINGS.get(cpu).is_some() {
                continue;
            }
            kassert!(ring_for(cpu).is_none());
            kassert!(xray_ring(cpu).is_none());
            kassert!(LINUX_RINGS.get(cpu).is_none());
            let before = xray_ring(0).ok_or("no boot X-ray ring")?.written();
            // No fallback to CPU 0, and no allocation, even for a cross-CPU writer.
            record_run_queue(RunQueue { cpu: cpu as u16, len: 1, thread: 724, op: RunQueueOp::Enqueue });
            kassert!(newest_run_queue(cpu).is_none());
            for stream in [Stream::Main, Stream::Xray, Stream::Linux] {
                kassert_eq!(read(stream, cpu, 0, &mut out), Err(ReadError::NoSuchCpu));
            }
            let boot = xray_ring(0).ok_or("no boot X-ray ring")?;
            kassert!(
                !(before..boot.written())
                    .filter_map(|seq| boot.read(seq))
                    .any(|e| { RunQueue::decode(&e).is_some_and(|rq| rq.cpu as usize == cpu && rq.thread == 724) })
            );
        }
        kassert!(ring_for(arch::MAX_CPUS).is_none());
        kassert!(core::ptr::eq(ring_for(0).ok_or("no boot ring")?, boot_ring()));
        kassert!(RINGS.get(arch::MAX_CPUS).is_none());
        kassert!(xray_ring(arch::MAX_CPUS).is_none());
        Ok(())
    }
);
