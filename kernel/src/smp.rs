//! Bringing up the other CPUs (application processors, APs).
//!
//! Limine starts every CPU and parks the APs, each spinning on its
//! `goto_address` with Limine's page tables, GDT and a 64 KiB (or requested)
//! stack. [`start_all`], on the boot CPU right after the interrupt
//! controllers are set up, starts them all:
//!
//! 1. it allocates all five guarded stacks (main, #DF, NMI, #DB, #MC),
//!    three trace rings and the perf buffer as one fallible step. A failure
//!    drops them all and halts the AP on its Limine stack. On success it
//!    publishes the buffers and puts the IST stacks in the AP's TSS;
//! 2. it hands the AP its CPU index and jumps it to [`ap_entry`], which loads
//!    the AP's own GDT/TSS, per-CPU record and the IDT first (hard rule 6),
//!    turns on NX and WP, then switches to the kernel's page tables and its
//!    allocated stack in one step. Nothing in that stretch can fault (its
//!    only checks are bounds checks `start`'s indices always pass): there an
//!    NMI, #DF or #MC would find the AP's IST stacks unmapped (they are in the
//!    kernel's tables only), a triple fault, and any other exception would
//!    lose its report to a fault on the crash reporter's local APIC write;
//! 3. on its own stack the AP enables its local APIC, checks NX, the PAT and
//!    its APIC id (a failure is reported normally), logs
//!    `cpu N online (lapic id X)` and becomes its idle thread
//!    (`sched::run_ap_idle`): with interrupts on, it starts its own timer
//!    and scheduler once the boot CPU has calibrated the timer, runs the
//!    threads spawned on it, and whatever [`run_on`] hands it (the shell's
//!    `crash <kind> [cpu]`; a job can't block);
//! 4. after calibrating the clocks, the boot CPU waits (bounded, 2 s in all)
//!    for every AP to be online ([`wait_online`]).
//!
//! Starting them before the calibration matters: until an AP is started it
//! spins in Limine's park loop, taking host time from every guest
//! calibrating alongside under emulation (docs/ARCHITECTURE.md, "Other
//! CPUs", has the measurements). Once started, an AP halts.
//!
//! CPUs past `lumen.max_cpus=` (default [`MAX_CPUS`](crate::arch::MAX_CPUS))
//! and APs whose resources cannot be allocated are halted for good, with a
//! warning (left in Limine, each would spin on its `goto_address` forever).
//! An AP never handles I/O APIC interrupts (every input targets the boot
//! CPU); its local APIC timer drives its scheduler.

use core::mem::size_of;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use limine::mp::Cpu;
use log::{info, warn};
use lumen_mm::stacks::StackKind;

use crate::arch::{self, MAX_CPUS};
use crate::mm::stack::{KernelStack, MAIN_STACK_SIZE, STACK_SIZE};
use crate::{boot, mm, time};

/// How long the boot CPU waits, in all, for every AP to come online and
/// every CPU past the cap to halt.
const START_TIMEOUT_NS: u64 = 2_000_000_000;

// Five stacks a CPU (main, #DF, NMI, #DB, #MC), and room left for others.
const _: () = assert!(5 * MAX_CPUS < lumen_mm::stacks::MAX_STACKS);

/// Where a CPU's slot is in its life. It only moves forward (Empty,
/// Starting, Online; the boot CPU straight to Online), which the lock-free
/// readers rely on: once online, a CPU stays online.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum State {
    /// No CPU has this index.
    Empty = 0,
    /// Started (stacks set, about to jump to `ap_entry`), not online yet.
    Starting = 1,
    /// Running the kernel on its own stack with its local APIC enabled
    /// (and, so, its own IDT and TSS: an NMI is safe to send). The boot CPU
    /// is online from [`start_all`] on.
    Online = 2,
}

/// A job an AP's idle loop runs: a `fn()` kept as a usize, 0 if none (a
/// function pointer is never null).
struct Mailbox(AtomicUsize);

const _: () = assert!(size_of::<fn()>() == size_of::<usize>());

impl Mailbox {
    const fn new() -> Mailbox {
        Mailbox(AtomicUsize::new(0))
    }

    /// Put `job` in, unless one is already waiting.
    #[must_use]
    fn offer(&self, job: fn()) -> bool {
        self.0.compare_exchange(0, job as usize, Ordering::Release, Ordering::Relaxed).is_ok()
    }

    fn is_full(&self) -> bool {
        self.0.load(Ordering::Relaxed) != 0
    }

    #[must_use]
    fn take(&self) -> Option<fn()> {
        match self.0.swap(0, Ordering::Acquire) {
            0 => None,
            // SAFETY: `offer` is the only store of a non-zero value, and it
            // stores a `fn()`.
            raw => Some(unsafe { core::mem::transmute::<usize, fn()>(raw) }),
        }
    }
}

/// One per CPU index.
struct Slot {
    /// The top of its allocated main stack (APs).
    main_top: AtomicU64,
    /// Its local APIC id: from Limine (the MADT's) for an AP, read from its
    /// own local APIC for the boot CPU. Valid unless the state is `Empty`.
    lapic_id: AtomicU32,
    state: AtomicU8,
    job: Mailbox,
}

impl Slot {
    fn state(&self) -> State {
        match self.state.load(Ordering::Acquire) {
            1 => State::Starting,
            2 => State::Online,
            _ => State::Empty,
        }
    }

    fn set(&self, state: State) {
        let old = self.state.swap(state as u8, Ordering::AcqRel);
        debug_assert!(old < state as u8, "a CPU's state only moves forward");
    }
}

static SLOTS: [Slot; MAX_CPUS] = [const {
    Slot {
        main_top: AtomicU64::new(0),
        lapic_id: AtomicU32::new(0),
        state: AtomicU8::new(State::Empty as u8),
        job: Mailbox::new(),
    }
}; MAX_CPUS];

/// How many CPUs past the configured cap have reached [`park`].
static HALTED: AtomicUsize = AtomicUsize::new(0);
/// APs halted because their stacks or observability buffers could not be allocated.
static NO_MEMORY_HALTED: AtomicUsize = AtomicUsize::new(0);
/// The kernel's page-table root, for the APs (read lock-free); nonzero once
/// [`start_all`] has run.
static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);

/// Whether this slot may ever run threads, including an AP still starting.
/// After start_all returns this set is fixed: empty slots stay empty, and
/// there is no CPU hotplug. The scheduler snapshots it for queue reservations.
pub(crate) fn may_run(index: usize) -> bool {
    SLOTS.get(index).is_some_and(|slot| slot.state() != State::Empty)
}

/// CPU `index`'s local APIC id, if it is online (it can take IPIs).
/// Lock-free (the crash reporter stops exactly these CPUs).
pub fn online_lapic_id(index: usize) -> Option<u32> {
    let slot = SLOTS.get(index)?;
    (slot.state() == State::Online).then(|| slot.lapic_id.load(Ordering::Relaxed))
}

/// How many CPUs past the configured cap have halted for good (on their Limine
/// stack); the shell's `cpus` and `top` say so.
pub fn halted_past_cap() -> usize {
    HALTED.load(Ordering::Acquire)
}

/// APs that reached the halt loop after a resource allocation failure.
pub fn halted_no_memory() -> usize {
    NO_MEMORY_HALTED.load(Ordering::Acquire)
}

/// Has CPU `index` been started but isn't online yet? (The crash reporter
/// can't stop such a CPU, and says so.)
pub fn is_starting(index: usize) -> bool {
    SLOTS.get(index).is_some_and(|s| s.state() == State::Starting)
}

/// How many CPUs are online (the boot CPU included).
fn online() -> usize {
    SLOTS.iter().filter(|s| s.state() == State::Online).count()
}

/// Why [`run_on`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunError {
    /// That CPU isn't an online AP (it doesn't exist, didn't start, or is the
    /// boot CPU, which runs the serial shell itself).
    NotAnOnlineAp,
    /// It hasn't taken the last job yet.
    Busy,
    /// Its wakeup IPI couldn't be sent (this CPU's local APIC stayed busy);
    /// the job was taken back.
    IpiNotSent,
}

/// How the shell finishes `crash: cpu N ...` (a test interface).
impl core::fmt::Display for RunError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            RunError::NotAnOnlineAp => "isn't online",
            RunError::Busy => "hasn't taken its last job yet",
            RunError::IpiNotSent => "couldn't be woken (its IPI wasn't sent)",
        })
    }
}

/// Have AP `index` run `job` from its idle thread (on its main stack, with
/// interrupts on; once its scheduler runs, the job waits for the threads
/// ready there and can be preempted by them), and wake it. Returns once the
/// job is handed over, not when it has run. The job runs only while no
/// thread is ready there, and can't block: on the idle thread `time::sleep`
/// busy-waits, and waiting on a queue (or a join) panics.
pub fn run_on(index: usize, job: fn()) -> Result<(), RunError> {
    let Some(lapic) = online_lapic_id(index).filter(|_| index != 0) else {
        return Err(RunError::NotAnOnlineAp);
    };
    let slot = &SLOTS[index];
    if !slot.job.offer(job) {
        return Err(RunError::Busy);
    }
    // A late IPI may still wake it: if it has taken the job, it runs it.
    if !arch::apic::send_ipi(lapic, arch::idt::WAKEUP) && slot.job.take().is_some() {
        return Err(RunError::IpiNotSent);
    }
    Ok(())
}

/// Take back the job [`run_on`] gave AP `index`, if it hasn't taken it
/// yet; whether there was one to take back.
pub fn withdraw(index: usize) -> bool {
    SLOTS.get(index).is_some_and(|slot| slot.job.take().is_some())
}

/// [`run_on`] for the ktests: a failure is a diag line and a test failure.
#[cfg(feature = "ktest")]
pub(crate) fn run_on_test(index: usize, job: fn()) -> crate::ktest::TestResult {
    run_on(index, job).map_err(|e| {
        crate::ktest::diag(format_args!("run_on cpu {index}: {e}"));
        "run_on failed"
    })
}

/// For the ktests: yield until `done()` (the job given to AP `index` got
/// that far) or the test deadline. On a timeout, take the job back if the
/// AP hasn't taken it, so it can't run later or block the next `run_on`
/// there, and say which it was.
#[cfg(feature = "ktest")]
pub(crate) fn job_reached(index: usize, done: impl Fn() -> bool) -> bool {
    if crate::sched::yield_until(done) {
        return true;
    }
    let taken_back = withdraw(index);
    crate::ktest::diag(format_args!(
        "cpu {index}: {}",
        if taken_back { "never took its job (taken back)" } else { "took its job but didn't get far enough" }
    ));
    false
}

/// Wake CPU `index` if it is online and isn't this one: send it the
/// `WAKEUP` IPI, which ends its idle loop's halt (the scheduler, after
/// queueing a thread there, or to start its timer) and has it catch up
/// retired TLB generations (`mm::tlb::sync`). False only if an IPI
/// was due and couldn't be sent (this CPU's local APIC stayed busy); true
/// if there was nothing to do (this CPU, or one that isn't online).
#[must_use = "an IPI that wasn't sent woke nothing"]
pub fn wake(index: usize) -> bool {
    match online_lapic_id(index) {
        Some(lapic) if index != arch::cpu_index() => arch::apic::send_ipi(lapic, arch::idt::WAKEUP),
        _ => true,
    }
}

/// What [`start_all`] did, for [`wait_online`].
#[must_use = "wait_online needs it"]
pub struct Started {
    /// APs successfully started. Allocation failures leave empty CPU slots
    /// that still count toward the cap; later APs do not reuse their indices.
    aps: usize,
    /// CPUs past the cap sent to `park`.
    parked: usize,
    /// APs sent to `park_no_memory`, with no published allocations.
    no_memory: usize,
    /// Total CPU limit, including the boot CPU.
    cap: usize,
}

/// Parse the CPU cap: absent means the hardware limit; only ASCII digits in range are valid.
fn parse_cap(value: Option<&str>) -> Result<usize, ()> {
    let Some(value) = value else { return Ok(MAX_CPUS) };
    match value.parse::<usize>() {
        Ok(n) if value.bytes().all(|b| b.is_ascii_digit()) && (1..=MAX_CPUS).contains(&n) => Ok(n),
        _ => Err(()),
    }
}

/// The configured CPU cap; invalid values leave the default in effect.
fn cpu_cap() -> usize {
    let value = crate::cmdline::value("lumen.max_cpus");
    parse_cap(value).unwrap_or_else(|()| {
        let value = value.unwrap_or("");
        warn!(target: "smp", "lumen.max_cpus={value}: not a number from 1 to {MAX_CPUS}; ignored");
        MAX_CPUS
    })
}

/// Parse a failure-injection AP index below the effective cap.
fn parse_ap_nomem(value: &str, cap: usize) -> Option<usize> {
    value.parse::<usize>().ok().filter(|&n| value.bytes().all(|b| b.is_ascii_digit()) && (1..cap).contains(&n))
}

/// Allocate all AP resources before publishing any. Failure drops every allocation.
fn prepare(index: usize, no_memory: Option<usize>) -> Option<[KernelStack; 5]> {
    let rings = crate::trace::ApRings::allocate()?;
    let perf = crate::perf::allocate_ap()?;
    let stacks = [
        KernelStack::new(STACK_SIZE, StackKind::DoubleFault).ok()?,
        KernelStack::new(STACK_SIZE, StackKind::Nmi).ok()?,
        KernelStack::new(STACK_SIZE, StackKind::Debug).ok()?,
        KernelStack::new(STACK_SIZE, StackKind::MachineCheck).ok()?,
        KernelStack::new(MAIN_STACK_SIZE, StackKind::Main).ok()?,
    ];
    // Exercise rollback with all resources still owned and none published.
    if no_memory == Some(index) {
        info!(target: "smp", "lumen.test_ap_nomem={index} injected: dropped five stacks, three trace rings and the perf buffer");
        return None;
    }
    rings.publish(index);
    crate::perf::publish_ap(index, perf);
    Some(stacks)
}

/// Start every other CPU Limine reports, up to the configured cap in all (the rest
/// are halted), without waiting for them. Once, on the boot CPU, once the
/// local APIC is mapped (`interrupts::init`), before `time::init`.
pub fn start_all() -> Started {
    let root = mm::paging::kernel_root().as_u64();
    assert!(KERNEL_ROOT.swap(root, Ordering::AcqRel) == 0, "smp::start_all called twice");
    let bsp = arch::apic::lapic_id();
    SLOTS[0].lapic_id.store(bsp, Ordering::Relaxed);
    SLOTS[0].set(State::Online);
    let mut started = Started { aps: 0, parked: 0, no_memory: 0, cap: cpu_cap() };
    let no_memory = crate::cmdline::value("lumen.test_ap_nomem").and_then(|value| {
        let index = parse_ap_nomem(value, started.cap);
        if index.is_none() {
            warn!(target: "smp", "lumen.test_ap_nomem={value}: not a CPU index; ignored");
        }
        index
    });
    let Some(resp) = boot::MP.get_response() else {
        warn!(target: "smp", "no MP response from the bootloader: only the boot CPU runs");
        return started;
    };
    boot::log_mp_mode(resp);
    assert_eq!(resp.bsp_lapic_id(), bsp, "Limine and the local APIC disagree on the boot CPU's APIC id");
    for (offset, cpu) in resp.cpus().iter().filter(|c| c.lapic_id != bsp).enumerate() {
        let index = offset + 1;
        if index >= started.cap {
            cpu.goto_address.write(park);
            started.parked += 1;
        } else if let Some(stacks) = prepare(index, no_memory) {
            started.aps += 1;
            start(cpu, index, stacks);
        } else {
            warn!(target: "smp", "cpu {index} not started: no memory for its stacks or trace buffers");
            cpu.goto_address.write(park_no_memory);
            started.no_memory += 1;
        }
    }
    started
}

/// Spin until `done()` or the deadline (`time::now_ns`); whether `done()`.
pub(crate) fn spin_until(deadline: u64, done: impl Fn() -> bool) -> bool {
    while !done() {
        if time::now_ns() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Wait (bounded) until every AP [`start_all`] started is online and every
/// CPU past the cap has halted, and say how many CPUs are online. Once, on
/// the boot CPU, after `time::init` (it times the wait). An AP that doesn't
/// make it is warned about; it keeps its index and stacks (it may still be
/// on its way).
pub fn wait_online(started: Started) {
    for (index, slot) in SLOTS.iter().enumerate().take(started.cap).skip(1) {
        if slot.state() == State::Empty {
            crate::trace::assert_no_ap_rings(index);
            assert!(crate::perf::buffer(index).is_none(), "empty CPU {index} has a perf buffer");
        }
    }
    let deadline = time::now_ns() + START_TIMEOUT_NS;
    for (index, slot) in SLOTS.iter().enumerate().skip(1).filter(|(_, slot)| slot.state() != State::Empty) {
        if !spin_until(deadline, || slot.state() == State::Online) {
            let lapic = slot.lapic_id.load(Ordering::Relaxed);
            warn!(target: "smp", "cpu {index} (lapic id {lapic}) didn't come online");
        }
    }
    let cap = started.cap;
    if started.parked > 0 {
        let parked = started.parked;
        if spin_until(deadline, || HALTED.load(Ordering::Acquire) >= parked) {
            warn!(target: "smp", "{parked} CPU(s) past the limit halted: the kernel runs on at most {cap}");
        } else {
            let halted = HALTED.load(Ordering::Acquire);
            warn!(target: "smp", "only {halted} of {parked} CPU(s) past the limit halted (the kernel runs on at most {cap})");
        }
    }
    if started.no_memory > 0 {
        let expected = started.no_memory;
        let _ = spin_until(deadline, || NO_MEMORY_HALTED.load(Ordering::Acquire) >= expected);
        let halted = NO_MEMORY_HALTED.load(Ordering::Acquire);
        warn!(target: "smp", "{halted} of {expected} CPU(s) halted for lack of memory");
    }
    let (n, expected) = (online(), started.aps + 1);
    if n == expected {
        info!(target: "smp", "{n} CPU{} online", if n == 1 { "" } else { "s" });
    } else {
        warn!(target: "smp", "{n} of {expected} CPUs online");
    }
}

/// Start `cpu` as CPU `index`, with every resource already allocated.
fn start(cpu: &Cpu, index: usize, stacks: [KernelStack; 5]) {
    let [df, nmi, db, mc, main] = stacks.map(KernelStack::leak);
    // SAFETY: leaked, mapped stacks nothing else uses; the AP is parked in
    // Limine and runs no kernel code until `goto_address` is written below.
    unsafe { arch::set_ap_ist_stacks(index, df.top, nmi.top, mc.top, db.top) };
    info!(
        target: "smp",
        "cpu {index} stacks: main {:#x}..{:#x}, IST {:#x} {:#x} {:#x} {:#x} (guard page below each)",
        main.bottom,
        main.top,
        df.bottom,
        nmi.bottom,
        mc.bottom,
        db.bottom
    );
    let slot = &SLOTS[index];
    slot.main_top.store(main.top, Ordering::Relaxed);
    slot.lapic_id.store(cpu.lapic_id, Ordering::Relaxed);
    slot.set(State::Starting);
    cpu.extra.store(index as u64, Ordering::Relaxed);
    assert!(crate::trace::ap_rings_published(index), "AP trace rings not published");
    assert!(crate::perf::buffer(index).is_some(), "AP perf buffer not published");
    // A SeqCst store: everything above is visible to the AP before it jumps.
    cpu.goto_address.write(ap_entry);
}

/// Where a CPU past the configured cap goes: count itself and halt (interrupts off)
/// on Limine's tables and stack, touching nothing else of the kernel's.
/// Nothing sends it an IPI (it isn't online). (The count shows it got here,
/// right before the halt.)
unsafe extern "C" fn park(_cpu: &Cpu) -> ! {
    HALTED.fetch_add(1, Ordering::Release);
    arch::halt_forever()
}

/// Count allocation failures separately from CPUs past the cap. This AP
/// never enters the kernel's tables or touches per-CPU state.
unsafe extern "C" fn park_no_memory(_cpu: &Cpu) -> ! {
    NO_MEMORY_HALTED.fetch_add(1, Ordering::Release);
    arch::halt_forever()
}

/// Where an AP starts: on Limine's page tables and stack, interrupts off.
/// Nothing here may fault (see the module docs): no check that can fail
/// (the index `start` passed is below `MAX_CPUS`), only loads, stores and
/// register writes, then the switch.
unsafe extern "C" fn ap_entry(cpu: &Cpu) -> ! {
    let index = cpu.extra.load(Ordering::Relaxed) as usize;
    // SAFETY: `start` gave this CPU its own index and filled its IST slots
    // before jumping it here; Limine starts APs with interrupts off.
    unsafe { arch::init_ap(index) };
    // The kernel's entries use NX, reserved without EFER.NXE.
    // SAFETY: the boot CPU checked NX support (`mm::paging::init`), and every
    // CPU of the machine is the same model; `ap_main` checks again.
    unsafe { arch::paging::turn_on_nx_and_wp() };
    let root = KERNEL_ROOT.load(Ordering::Acquire);
    let top = SLOTS[index].main_top.load(Ordering::Relaxed);
    // SAFETY: `root` is the boot CPU's live root, which maps the whole kernel
    // (and this AP's allocated stack); NXE is on (just above); the stack is
    // this AP's alone, leaked, and page-aligned (so 16-byte aligned).
    unsafe { arch::enter_kernel_space(root, top, ap_main) }
}

/// An AP's life on the kernel's tables and its own stack.
extern "C" fn ap_main() -> ! {
    // First on the kernel's tables and this AP's own stack: `mm::tlb`
    // counts this CPU from here (interrupts are off).
    crate::mm::tlb::join();
    let index = arch::cpu_index();
    let slot = &SLOTS[index];
    arch::apic::enable_local();
    // The checks `ap_entry` couldn't afford: a failure here is reported.
    arch::paging::enforce_nx_and_wp();
    arch::paging::check_pat();
    arch::fpu::init_cpu();
    arch::syscall::init_cpu();
    time::init_tsc_aux();
    let lapic = arch::apic::lapic_id();
    assert_eq!(
        lapic,
        slot.lapic_id.load(Ordering::Relaxed),
        "cpu {index}'s local APIC id isn't the one Limine reported"
    );
    info!(target: "smp", "cpu {index} online (lapic id {lapic})");
    slot.set(State::Online);
    // From here this context is the CPU's idle thread: it starts the CPU's
    // timer and scheduler, and runs `run_on`'s jobs (checked with interrupts
    // off, so a wakeup can't be lost).
    crate::sched::run_ap_idle(
        || slot.job.is_full(),
        || {
            if let Some(job) = slot.job.take() {
                job();
            }
        },
    )
}

crate::ktest!(
    fn cap_parse_accepts_only_digits_in_range() {
        use crate::kassert_eq;
        kassert_eq!(parse_cap(None), Ok(MAX_CPUS));
        for n in 1..=MAX_CPUS {
            kassert_eq!(parse_cap(Some(&alloc::format!("{n}"))), Ok(n));
            kassert_eq!(parse_cap(Some(&alloc::format!("00{n}"))), Ok(n));
        }
        for value in ["0", "00", "x", "33", "-1", "+5", "", "18446744073709551616", " 1", "1 ", "1x", "１"] {
            kassert_eq!(parse_cap(Some(value)), Err(()));
        }
        Ok(())
    }
);

crate::ktest!(
    fn ap_nomem_parse_accepts_only_ap_indices_below_cap() {
        use crate::kassert_eq;
        for cap in 1..=MAX_CPUS {
            for n in 1..cap {
                kassert_eq!(parse_ap_nomem(&alloc::format!("{n}"), cap), Some(n));
                kassert_eq!(parse_ap_nomem(&alloc::format!("00{n}"), cap), Some(n));
            }
            kassert_eq!(parse_ap_nomem(&alloc::format!("{cap}"), cap), None);
            kassert_eq!(parse_ap_nomem(&alloc::format!("{}", cap + 1), cap), None);
            for value in ["0", "00", "x", "33", "-1", "+2", "", "18446744073709551616", " 1", "1 ", "1x", "１"] {
                kassert_eq!(parse_ap_nomem(value, cap), None);
            }
        }
        Ok(())
    }
);
