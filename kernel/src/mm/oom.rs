//! Scoped OOM victim selection and teardown-driven, killable fault recovery.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "ktest")]
use lumen_proc::oom::Candidate;

use super::user_vm::{AddressSpace, FaultResult, StackGrowth};
use crate::{linux::process, sched};

const NONE: u8 = 0;
const VICTIM: u8 = 1;
const REAPED: u8 = 2;
const BUDGET_VICTIM: u8 = 3;

/// An empty frame allocator is global; budget refusals can kill only members.
#[derive(Clone)]
pub(crate) enum Scope {
    Global,
    Budget(Arc<lumen_proc::budget::MemBudget>),
}

impl Scope {
    pub(crate) fn covers(&self, space: &AddressSpace) -> bool {
        match self {
            Self::Global => true,
            Self::Budget(b) => space.budget().is_some_and(|other| Arc::ptr_eq(b, other)),
        }
    }
    fn pending(&self) -> bool {
        match self {
            Self::Global => OOM_PENDING.load(Ordering::SeqCst) != 0,
            Self::Budget(b) => b.pending(),
        }
    }
}
static OOM_PENDING: AtomicUsize = AtomicUsize::new(0);
static OOM_GEN: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "ktest")]
static OOM_POLLS: AtomicUsize = AtomicUsize::new(0);
static OOM_WAIT: sched::WaitQueue<true> = sched::WaitQueue::new_retained();

/// Per-space victim identity; a reaped space can never be marked again.
pub(crate) struct Record(AtomicU8);

impl Record {
    pub(super) const fn new() -> Self {
        Self(AtomicU8::new(NONE))
    }

    pub(crate) fn is_victim(&self) -> bool {
        matches!(self.0.load(Ordering::SeqCst), VICTIM | BUDGET_VICTIM)
    }

    /// Called by selection under PROCS (and by ktests). Publish the count before the flag
    /// so a racing teardown cannot decrement an uncounted victim.
    fn mark(&self, scope: &Scope, budget: Option<&lumen_proc::budget::MemBudget>) -> bool {
        let state = match scope {
            Scope::Budget(b) => {
                if !b.begin_oom() {
                    return false;
                }
                BUDGET_VICTIM
            }
            Scope::Global => {
                if let Some(b) = budget {
                    b.begin_retiring();
                }
                VICTIM
            }
        };
        // Global selection waits for every victim, even after mm detaches.
        OOM_PENDING.fetch_add(1, Ordering::SeqCst);
        if self.0.compare_exchange(NONE, state, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            OOM_PENDING.fetch_sub(1, Ordering::SeqCst);
            match scope {
                Scope::Budget(b) => b.end_oom(),
                Scope::Global => {
                    if let Some(b) = budget {
                        b.end_retiring();
                    }
                }
            }
            return false;
        }
        true
    }

    /// Called after teardown releases all user leaves, lower-half tables and Lock 1, never
    /// from Drop: a final Arc may be dropped under a scheduler queue lock.
    pub(super) fn reaped(&self, budget: Option<&lumen_proc::budget::MemBudget>) {
        let old = self.0.swap(REAPED, Ordering::SeqCst);
        // Publish freed memory before pending can reach zero.
        OOM_GEN.fetch_add(1, Ordering::SeqCst);
        if matches!(old, VICTIM | BUDGET_VICTIM) {
            let count = OOM_PENDING.fetch_sub(1, Ordering::SeqCst);
            debug_assert!(count > 0);
            if old == BUDGET_VICTIM {
                budget.expect("budget victim retains its budget").end_oom();
            } else if let Some(b) = budget {
                b.end_retiring();
            }
        }
        // A waiter that sampled the first bump while pending was set must
        // observe another change after pending clears, rather than sleep forever.
        OOM_GEN.fetch_add(1, Ordering::SeqCst);
        OOM_WAIT.wake_all();
    }
}

/// Values copied under PROCS and logged only after releasing it.
pub(crate) struct KillReport {
    pub pid: u32,
    pub rss_pages: u64,
    pub comm: lumen_trace::ThreadName,
    pub killed: bool,
    pub sharers_killed: u32,
    // Pins the allocation for sharer identity; its last drop must be outside PROCS.
    pub space: Arc<AddressSpace>,
    // Dropped outside PROCS: it may be the last scheduler Thread reference.
    pub held: Option<Arc<sched::Thread>>,
}

#[must_use]
pub(crate) enum Decision {
    /// Retry the last chance, a generation change after pending read zero,
    /// a failed mark, or a winner whose mm (or entry) vanished.
    Retry,
    /// Another victim is pending; wait for a generation different from this one.
    Wait(u64),
    /// Selection marked a space and killed its live, non-exiting sharers.
    Victim(Victim),
    /// No eligible candidate has a nonzero footprint.
    Fallback,
}

/// Permission to mark a candidate after the generation and pending checks.
/// Production callers keep PROCS held from this check through mark and kill.
#[must_use]
pub(crate) struct Selection<'a> {
    seen: u64,
    scope: &'a Scope,
}

/// One successful mark; consuming it completes exactly one victim decision.
#[must_use]
pub(crate) struct Marked {
    seen: u64,
}

/// A marked victim with the generation captured before selection.
pub(crate) struct Victim {
    seen: u64,
    report: KillReport,
}

impl Selection<'_> {
    /// Existing victims may still release pages when this scope has no fresh candidate.
    pub(crate) fn wait(self) -> Decision {
        Decision::Wait(self.seen)
    }

    /// Consume the token so one selection cannot mark multiple spaces.
    pub(crate) fn mark(self, space: &AddressSpace) -> Result<Marked, Decision> {
        if space.oom.mark(self.scope, space.budget().map(Arc::as_ref)) {
            Ok(Marked { seen: self.seen })
        } else {
            Err(Decision::Retry)
        }
    }
}

impl Marked {
    pub(crate) fn victim(self, report: KillReport) -> Decision {
        Decision::Victim(Victim { seen: self.seen, report })
    }
}

/// Last chance first: consume it and Retry if generation moved since began.
/// Otherwise capture generation before pending and recheck after observing zero:
/// a teardown completing between these loads earns Retry instead of another kill.
pub(crate) fn before_selection<'a>(
    began: u64,
    last_chance: &mut bool,
    scope: &'a Scope,
) -> Result<Selection<'a>, Decision> {
    let seen = OOM_GEN.load(Ordering::SeqCst);
    if seen != began && !*last_chance {
        *last_chance = true;
        Err(Decision::Retry)
    } else if scope.pending() {
        Err(Decision::Wait(seen))
    } else if OOM_GEN.load(Ordering::SeqCst) != seen {
        Err(Decision::Retry)
    } else {
        Ok(Selection { seen, scope })
    }
}

/// A retry's permanent fault, translated by each caller's ordinary fault path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultFailure {
    /// The address is missing or does not permit the access.
    Invalid,
    /// The backing object cannot supply the page.
    Bus,
}

/// Fault recovery leaves signal delivery to the caller's normal return path.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovered {
    /// The caller can repeat its access.
    Resolved,
    /// The retry found a permanent fault.
    Failed(FaultFailure),
    /// The current space is a victim, or the current thread or process is exiting.
    Dying,
    /// No candidate remains; the caller applies its existing OOM fallback.
    Fallback,
}

fn dying(space: &AddressSpace) -> bool {
    space.oom.is_victim()
        || sched::current_fatal_pending()
        || process::try_current_thread().is_some_and(|t| t.is_exiting() || t.process().oom_exiting())
}

/// User-copy failures return EFAULT without recovery. Budget refusals carry
/// the sandbox's identity and share a per-budget one-second suppression count.
pub(crate) fn warn_copy_failure(fault: FaultResult, addr: u64) {
    if fault == FaultResult::BudgetExceeded {
        if let Some(space) = sched::current_address_space()
            && let Some(budget) = space.budget()
            && let Some(suppressed) = budget.admit_warning(crate::time::now_ns())
        {
            let kb = budget.limit_kb();
            log::warn!(target: "mm", "out of memory in sandbox {} (limit {kb} kB) resolving a kernel user copy's fault at cr2 {addr:#x}; returning EFAULT (suppressed {suppressed})", budget.id);
        }
    } else {
        static WARNINGS: lumen_proc::budget::RateLimit = lumen_proc::budget::RateLimit::new();
        if let Some(suppressed) = WARNINGS.admit(crate::time::now_ns()) {
            log::warn!(target: "mm", "out of memory resolving a kernel user copy's fault at cr2 {addr:#x}; returning EFAULT (suppressed {suppressed})");
        }
    }
}

fn failure_scope(space: &AddressSpace, fault: FaultResult, free: usize) -> Scope {
    if fault == FaultResult::BudgetExceeded && free != 0 {
        Scope::Budget(space.budget().cloned().expect("budget refusal"))
    } else {
        Scope::Global
    }
}

fn retry(space: &AddressSpace, addr: u64, error_code: u64, growth: StackGrowth) -> Result<Recovered, Scope> {
    // Separate from `handle_page_fault_retrying` because OOM retry checks
    // `dying(space)` (victim/exiting state too, not only `current_fatal_pending`).
    loop {
        match space.handle_page_fault_with(addr, error_code, growth) {
            FaultResult::Resolved(_) => return Ok(Recovered::Resolved),
            FaultResult::Retry => {
                if dying(space) {
                    return Ok(Recovered::Dying);
                }
            }
            FaultResult::Invalid => return Ok(Recovered::Failed(FaultFailure::Invalid)),
            FaultResult::BusError => return Ok(Recovered::Failed(FaultFailure::Bus)),
            failure @ (FaultResult::OutOfMemory | FaultResult::BudgetExceeded) => {
                return Err(failure_scope(space, failure, super::frame::free_frames()));
            }
        }
    }
}

/// Recover a fault in the current thread's space, with no lock held and IRQs
/// enabled, or turned off for good by another CPU's crash report or reboot
/// (this CPU then halts in crash::halt_if_stopping_elsewhere).
/// An exiting thread returns Dying before retrying, selecting or waiting, even
/// before its group starts exit. Otherwise retry once before deciding; then loop
/// through last chance, pending teardown,
/// or selection/kill/teardown and retry. A completed wait uses the last chance.
/// Reservation failure polls without allocation. No timeout and no waiting for
/// the faulter's own victim space; callers deliver Dying/Fallback on return.
/// Each retry uses `growth`, the caller's stack-growth policy (#611).
pub fn recover(space: &AddressSpace, addr: u64, error_code: u64, growth: StackGrowth) -> Recovered {
    crate::crash::halt_if_stopping_elsewhere();
    debug_assert!(
        (crate::arch::irq::enabled() || crate::arch::irq::disabled_for_good()) && crate::arch::irq::depth() == 0
    );
    debug_assert!(
        sched::current_address_space().is_none_or(|current| core::ptr::eq(&*current, space)),
        "recover requires the current thread's address space"
    );
    let began = OOM_GEN.load(Ordering::SeqCst);
    let mut last_chance = false;
    if dying(space) {
        return Recovered::Dying;
    }
    // Memory may have been freed between the caller's failed fault and began.
    let mut scope = match retry(space, addr, error_code, growth) {
        Ok(result) => return result,
        Err(scope) => scope,
    };
    loop {
        if dying(space) {
            return Recovered::Dying;
        }
        let wait = match process::oom_decide(began, &mut last_chance, &scope) {
            Decision::Retry => None,
            Decision::Wait(seen) => Some(seen),
            Decision::Victim(Victim { seen, report }) => {
                let KillReport { pid, rss_pages, comm, killed, sharers_killed, space: pinned, held } = report;
                drop((held, pinned));
                let faulter = process::try_current_pid().unwrap_or(0);
                if killed {
                    let kb = rss_pages * (lumen_vm::PAGE_SIZE / 1024);
                    match &scope {
                        Scope::Global => {
                            log::warn!(target: "mm", "out of memory: killed pid {pid} ({comm}) rss {kb} kB, faulting pid {faulter}")
                        }
                        Scope::Budget(b) => {
                            log::warn!(target: "mm", "out of memory in sandbox {} (limit {} kB): killed pid {pid} ({comm}) rss {kb} kB, faulting pid {faulter}", b.id, b.limit_kb())
                        }
                    }
                } else {
                    log::info!(target: "mm", "out of memory: waiting for exiting pid {pid} ({comm}), faulting pid {faulter}, killed {sharers_killed} sharing processes");
                }
                Some(seen)
            }
            Decision::Fallback => return if dying(space) { Recovered::Dying } else { Recovered::Fallback },
        };
        if let Some(seen) = wait {
            if dying(space) {
                return Recovered::Dying;
            }
            match OOM_WAIT.wait_killable_reserving(|| OOM_GEN.load(Ordering::SeqCst) != seen) {
                Ok(sched::KillableWake::Killed) => return Recovered::Dying,
                Ok(sched::KillableWake::Woken) => {}
                Err(_) => {
                    let faulter = process::try_current_pid().unwrap_or(0);
                    log::info!(target: "mm", "out of memory: no room to queue pid {faulter}'s wait; polling for teardown");
                    while OOM_GEN.load(Ordering::SeqCst) == seen {
                        if dying(space) {
                            return Recovered::Dying;
                        }
                        #[cfg(feature = "ktest")]
                        OOM_POLLS.fetch_add(1, Ordering::SeqCst);
                        sched::yield_now();
                    }
                }
            }
            if dying(space) {
                return Recovered::Dying;
            }
            last_chance = true;
        }
        scope = match retry(space, addr, error_code, growth) {
            Ok(result) => return result,
            Err(scope) => scope,
        };
    }
}

#[cfg(feature = "ktest")]
static CANDIDATES: crate::sync::SpinLock<Option<[Option<Candidate>; 8]>> = crate::sync::SpinLock::new(None);

/// Only the candidate source changes in tests; mark, kill, wait and retry
/// still use real process entries and the production protocol.
#[cfg(feature = "ktest")]
pub(crate) fn test_choice() -> Option<Option<u32>> {
    CANDIDATES.lock().as_ref().map(|views| lumen_proc::oom::choose_victim(views.iter().flatten().copied()))
}

#[cfg(feature = "ktest")]
#[must_use]
pub(crate) fn test_candidates(views: &[Candidate]) -> impl Drop + use<> {
    struct Restore(Option<[Option<Candidate>; 8]>);
    impl Drop for Restore {
        fn drop(&mut self) {
            *CANDIDATES.lock() = self.0;
        }
    }
    assert!(views.len() <= 8);
    let mut source = [None; 8];
    for (slot, view) in source.iter_mut().zip(views) {
        *slot = Some(*view);
    }
    Restore(CANDIDATES.lock().replace(source))
}

#[cfg(feature = "ktest")]
fn view(pid: u32, order: u64, rss: u64, tables: u64) -> Candidate {
    Candidate { pid, order, rss, tables, init: pid == lumen_proc::INIT_PID, zombie: false, vfork_sharing: false }
}

crate::ktest!(
    fn oom_choose_victim_over_made_up_scores() {
        use crate::{kassert, kassert_eq};
        let a = view(30000, 4, 10, 2);
        let b = view(2, 5, 9, 3);
        let cases = [
            view(1, 100, 1000, 1),
            Candidate { zombie: true, ..view(3, 101, 2000, 1) },
            Candidate { vfork_sharing: true, ..view(5, 103, 4000, 1) },
            a,
            b,
        ];
        let choose = |views: &[Candidate]| lumen_proc::oom::choose_victim(views.iter().copied());
        kassert_eq!(choose(&cases), Some(2));
        kassert_eq!(choose(&[b, a]), Some(2));
        kassert_eq!(choose(&[b, view(6, 0, 1, 12)]), Some(6));
        // A vfork child with its parent gone is eligible again.
        kassert_eq!(choose(&[b, Candidate { vfork_sharing: false, ..cases[2] }]), Some(5));
        kassert_eq!(choose(&cases[..3]), None);
        kassert_eq!(choose(&[view(6, 8, 0, 0)]), None);
        let began = OOM_GEN.load(Ordering::SeqCst);
        let mut last = false;
        kassert!(before_selection(began, &mut last, &Scope::Global).is_ok());
        kassert!(!last); // Plentiful frames alone never skip selection.
        let space = AddressSpace::new().map_err(|_| "space")?;
        let first_mark = space.oom.mark(&Scope::Global, None);
        let duplicate_mark = space.oom.mark(&Scope::Global, None); // Failed exchanges undo their increment.
        let decision = before_selection(began, &mut last, &Scope::Global);
        space.teardown();
        kassert!(first_mark && !duplicate_mark);
        kassert!(matches!(decision, Err(Decision::Wait(seen)) if seen == began));
        kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), 0);
        kassert_eq!(OOM_GEN.load(Ordering::SeqCst), began + 2);
        let reaped_mark = space.oom.mark(&Scope::Global, None);
        space.teardown();
        kassert!(!reaped_mark); // Reaped cannot become a fresh victim.
        kassert!(matches!(before_selection(began, &mut last, &Scope::Global), Err(Decision::Retry)));
        kassert!(before_selection(began, &mut last, &Scope::Global).is_ok()); // last chance only once
        space.teardown();
        kassert_eq!(OOM_GEN.load(Ordering::SeqCst), began + 2);
        // Fail only this queue reservation; the error must restore IRQs and
        // return without blocking or affecting other heap users.
        let queue = sched::WaitQueue::new_retained();
        let failure = sched::fail_wait_reservation();
        let reserved = queue.wait_killable_reserving(|| false);
        drop(failure);
        kassert!(reserved.is_err());
        kassert!(crate::arch::irq::enabled());
        Ok(())
    }
);

#[cfg(feature = "ktest")]
const TEST_ADDR: u64 = 0x6500_0000;
#[cfg(feature = "ktest")]
const USER_WRITE: u64 = (1 << 2) | (1 << 1); // FAULT_USER | FAULT_WRITE

#[cfg(feature = "ktest")]
fn recover_now(space: &AddressSpace, addr: u64) -> Recovered {
    recover(space, addr, USER_WRITE, process::current_stack_growth())
}

#[cfg(feature = "ktest")]
fn test_space() -> Result<Arc<AddressSpace>, &'static str> {
    let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
    space
        .map_eager_with_bytes(TEST_ADDR, 4096, lumen_vm::Prot::READ | lumen_vm::Prot::WRITE, &[])
        .map_err(|_| "test leaf")?;
    Ok(space)
}

#[cfg(feature = "ktest")]
fn lazy_page(space: &Arc<AddressSpace>) -> Result<u64, &'static str> {
    space
        .mmap_anon(
            0,
            4096,
            lumen_vm::Prot::READ | lumen_vm::Prot::WRITE,
            u64::from(crate::linux::general::MAP_PRIVATE | crate::linux::general::MAP_ANONYMOUS),
            super::user_vm::MapLock::UNLIMITED,
        )
        .map_err(|_| "lazy page")
}

#[cfg(feature = "ktest")]
#[derive(Default)]
struct TestGate {
    open: core::sync::atomic::AtomicBool,
    wait: sched::WaitQueue,
}

#[cfg(feature = "ktest")]
impl TestGate {
    fn wait(&self) {
        self.wait.wait_until(|| self.open.load(Ordering::SeqCst));
    }
    fn release(&self) {
        self.open.store(true, Ordering::SeqCst);
        self.wait.wake_all();
    }
}

#[cfg(feature = "ktest")]
struct GatedVictim {
    space: Arc<AddressSpace>,
    gate: Arc<TestGate>,
    pid: u32,
    handle: sched::JoinHandle,
}

#[cfg(feature = "ktest")]
fn gated_victim() -> Result<GatedVictim, &'static str> {
    let space = test_space()?;
    let gate = Arc::new(TestGate::default());
    let release = Arc::clone(&gate);
    let (pid, handle) = process::oom_test_child(Arc::clone(&space), move || release.wait())?;
    space.drop_user();
    Ok(GatedVictim { space, gate, pid, handle })
}

#[cfg(feature = "ktest")]
fn blocked_on_oom(thread: &sched::Thread) -> bool {
    // The suite's outer watchdog diagnoses a wedged wait; no timing assertion.
    loop {
        if OOM_WAIT.has_blocked_waiter(thread) {
            return true;
        }
        if thread.state() == sched::State::Dead {
            return false;
        }
        sched::yield_now();
    }
}

crate::ktest!(
    fn oom_kills_sharers_and_waits_for_teardown() {
        use super::user_vm::inject_fault_failures;
        use crate::linux::general;
        use crate::{kassert, kassert_eq};
        use lumen_signal::{
            Signal,
            pending::{SenderClass, SigInfo},
        };
        process::in_test_process(|_| {
            let victim = test_space()?;
            let gates = [Arc::new(TestGate::default()), Arc::new(TestGate::default())];
            let first_gate = Arc::clone(&gates[0]);
            let (first, first_handle) = process::oom_test_child(Arc::clone(&victim), move || first_gate.wait())?;
            let second_gate = Arc::clone(&gates[1]);
            let (second, second_handle) = process::oom_test_child(Arc::clone(&victim), move || second_gate.wait())?;
            victim.drop_user(); // Only the two actual processes now own users.
            let _source = test_candidates(&[view(first, 1, 100, 3)]);
            let seen = OOM_GEN.load(Ordering::SeqCst);
            let faulter = sched::current_address_space().ok_or("faulter space")?;
            let addr = lazy_page(&faulter)?;
            let failure = inject_fault_failures(faulter.root().as_u64(), 2);
            let target = Arc::clone(&faulter);
            let waiter = process::spawn_test_thread(move |_| recover_now(&target, addr))?;
            let blocked = blocked_on_oom(waiter.thread());
            drop(failure);
            let both_killed = process::oom_test_has_kernel_kill(first) && process::oom_test_has_kernel_kill(second);
            let second_addr = lazy_page(&faulter)?;
            let failure = inject_fault_failures(faulter.root().as_u64(), 2);
            let target = Arc::clone(&faulter);
            let second_waiter = process::spawn_test_thread(move |_| recover_now(&target, second_addr))?;
            let second_blocked = blocked_on_oom(second_waiter.thread());
            drop(failure);

            // A third faulter is a separate group so killing it doesn't kill
            // the fixture or the two waiters whose wakeup we are checking.
            let third_space = test_space()?;
            let third_addr = lazy_page(&third_space)?;
            let failure = inject_fault_failures(third_space.root().as_u64(), 2);
            let target = Arc::clone(&third_space);
            let result = Arc::new(crate::sync::SpinLock::new(None));
            let out = Arc::clone(&result);
            let (third, third_handle) = process::oom_test_child(Arc::clone(&third_space), move || {
                *out.lock() = Some(recover_now(&target, third_addr));
            })?;
            third_space.drop_user();
            let third_blocked = blocked_on_oom(third_handle.thread());
            drop(failure);
            process::send_process_checked(
                third as i32,
                Ok(Some(SigInfo::new(Signal::KILL, general::SI_KERNEL as i32))),
                SenderClass::Other,
            )
            .map_err(|_| "kill third faulter")?;
            let third_status = process::ktest_reap(third, third_handle)?;
            // S3 wakes every scope on any teardown. The injected shortage is
            // gone, so both retries succeed even while the victim is gated.
            let recovered = waiter.join()?;
            let second_recovered = second_waiter.join()?;
            gates[0].release();
            let first_status = process::ktest_reap(first, first_handle)?;
            let still_pending = OOM_PENDING.load(Ordering::SeqCst);
            let still_seen = OOM_GEN.load(Ordering::SeqCst);
            gates[1].release();
            let second_status = process::ktest_reap(second, second_handle)?;
            kassert!(blocked && second_blocked && third_blocked && both_killed);
            kassert_eq!(third_status, 9);
            kassert_eq!(*result.lock(), Some(Recovered::Dying));
            kassert_eq!((first_status, second_status), (9, 9));
            kassert_eq!(still_pending, 1);
            kassert_eq!(still_seen, seen + 2);
            kassert_eq!(recovered, Recovered::Resolved);
            kassert_eq!(second_recovered, Recovered::Resolved);
            kassert_eq!(OOM_GEN.load(Ordering::SeqCst), seen + 4);
            kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), 0);
            kassert_eq!(victim.rss_pages(), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_recover_retries_and_falls_back() {
        use super::user_vm::inject_fault_failures;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let faulter = sched::current_address_space().ok_or("faulter")?;
            for unmap in [false, true] {
                let addr = lazy_page(&faulter)?;
                let GatedVictim { space: victim, gate, pid, handle } = gated_victim()?;
                let sharer = if unmap {
                    let release = Arc::clone(&gate);
                    Some(process::oom_test_child(Arc::clone(&victim), move || release.wait())?)
                } else {
                    None
                };
                if unmap {
                    // An exiting winner is marked and waited for, but gets
                    // no additional kill (so no kill WARN).
                    process::lookup(pid).ok_or("victim")?.record_exit(crate::user::UserExit::Exited(0));
                }
                let _source = test_candidates(&[view(pid, 1, 100, 3)]);
                let failures = inject_fault_failures(faulter.root().as_u64(), 4);
                kassert_eq!(faulter.handle_page_fault(addr, USER_WRITE), FaultResult::OutOfMemory);
                let target = Arc::clone(&faulter);
                let waiter = process::spawn_test_thread(move |_| recover_now(&target, addr))?;
                let blocked = blocked_on_oom(waiter.thread());
                let sent = process::oom_test_has_kernel_kill(pid);
                let sharer_killed = sharer.as_ref().is_some_and(|(pid, _)| process::oom_test_has_kernel_kill(*pid));
                if unmap {
                    faulter.munmap(addr, 4096).map_err(|_| "unmap during wait")?;
                }
                gate.release();
                let status = process::ktest_reap(pid, handle)?;
                let sharer_status = sharer.map(|(pid, handle)| process::ktest_reap(pid, handle)).transpose()?;
                let result = waiter.join()?;
                drop(failures);
                kassert!(blocked);
                kassert_eq!(sent, !unmap);
                kassert_eq!(sharer_killed, unmap);
                kassert_eq!(sharer_status, if unmap { Some(9) } else { None });
                kassert_eq!(status, if unmap { 0 } else { 9 });
                kassert_eq!(result, if unmap { Recovered::Failed(FaultFailure::Invalid) } else { Recovered::Resolved });
                kassert_eq!(victim.rss_pages(), 0);
                if !unmap {
                    faulter.munmap(addr, 4096).map_err(|_| "unmap after retry")?;
                }
            }
            // Each handle_page_fault consumes two failures. Six cover the
            // caller's fault, recovery's initial retry and the first wake's
            // retry. The second wake must retry successfully, not kill again.
            let addr = lazy_page(&faulter)?;
            let GatedVictim { space: _, gate: first_gate, pid: first, handle: first_handle } = gated_victim()?;
            let GatedVictim { space: _, gate: second_gate, pid: second, handle: second_handle } = gated_victim()?;
            let GatedVictim { space: _, gate: third_gate, pid: third, handle: third_handle } = gated_victim()?;
            let first_source = test_candidates(&[view(first, 1, 100, 3)]);
            let failures = inject_fault_failures(faulter.root().as_u64(), 6);
            kassert_eq!(faulter.handle_page_fault(addr, USER_WRITE), FaultResult::OutOfMemory);
            let target = Arc::clone(&faulter);
            let waiter = process::spawn_test_thread(move |_| recover_now(&target, addr))?;
            let first_blocked = blocked_on_oom(waiter.thread());
            let second_source = test_candidates(&[view(second, 2, 100, 3)]);
            first_gate.release();
            let first_status = process::ktest_reap(first, first_handle)?;
            let second_blocked = blocked_on_oom(waiter.thread());
            let second_killed = process::oom_test_has_kernel_kill(second);
            let third_source = test_candidates(&[view(third, 3, 100, 3)]);
            second_gate.release();
            let second_status = process::ktest_reap(second, second_handle)?;
            let result = waiter.join()?;
            drop(failures);
            let third_killed = process::oom_test_has_kernel_kill(third);
            third_gate.release();
            let third_status = process::ktest_reap(third, third_handle)?;
            drop(third_source);
            drop(second_source);
            drop(first_source);
            kassert!(!third_killed);
            kassert_eq!(third_status, 0);
            kassert!(first_blocked && second_blocked && second_killed);
            kassert_eq!((first_status, second_status), (9, 9));
            kassert_eq!(result, Recovered::Resolved);
            faulter.munmap(addr, 4096).map_err(|_| "second-victim unmap")?;

            let _source = test_candidates(&[]);
            // The ring-3 Resolved arm returns without queuing any signal.
            let trap =
                crate::arch::idt::TrapFrame { vector: 14, error_code: USER_WRITE, rip: 0x400000, ..Default::default() };
            let resolved_addr = lazy_page(&faulter)?;
            crate::linux::signal::exception(&trap, resolved_addr, false, true);
            kassert!(!sched::current_sigpending());
            let addr = lazy_page(&faulter)?;
            let _failure = inject_fault_failures(faulter.root().as_u64(), 4);
            kassert_eq!(recover_now(&faulter, addr), Recovered::Fallback);
            // The real ring-3 fallback arm retries, then queues SI_KERNEL SIGKILL.
            crate::linux::signal::exception(&trap, addr, false, true);
            kassert!(process::oom_test_has_kernel_kill(process::current_process().pid()));
            kassert_eq!(recover_now(&faulter, addr), Recovered::Dying);
            let _dying_failure = inject_fault_failures(faulter.root().as_u64(), 2);
            // Exact fallback counts require Dying to return silently here.
            crate::linux::signal::exception(&trap, addr, false, true);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_retry_keeps_stack_growth_policy() {
        use super::user_vm::{file_vm_leaf, inject_fault_failures};
        use crate::{kassert, kassert_eq};
        use lumen_vm::PAGE_SIZE;
        process::in_test_process(|_| {
            let space = sched::current_address_space().ok_or("faulter")?;
            let (_, committed) = space.install_test_stack(8, 2)?;
            let base = space.statm().size;
            let growth = StackGrowth::Allow { rlimit_as: u64::MAX };
            let _source = test_candidates(&[]);
            for (index, below) in [committed - PAGE_SIZE, committed - 2 * PAGE_SIZE].into_iter().enumerate() {
                let before = space.stack_committed_for_test();
                let failure = inject_fault_failures(space.root().as_u64(), 2);
                kassert_eq!(space.handle_page_fault_with(below, USER_WRITE, growth), FaultResult::OutOfMemory);
                kassert_eq!(space.stack_committed_for_test(), before);
                kassert!(file_vm_leaf(&space, below).is_none());
                drop(failure);
                // Frames are available before recovery's first retry. Exercise
                // both the explicit caller policy and the real ring-3 OOM arm.
                if index == 0 {
                    kassert_eq!(recover(&space, below, USER_WRITE, growth), Recovered::Resolved);
                } else {
                    let trap = crate::arch::idt::TrapFrame {
                        vector: 14,
                        error_code: USER_WRITE,
                        rip: 0x400000,
                        ..Default::default()
                    };
                    crate::linux::signal::exception(&trap, below, false, true);
                }
                kassert!(file_vm_leaf(&space, below).is_some());
                kassert_eq!(space.stack_committed_for_test(), below);
                kassert_eq!(space.statm().size, base + index as u64 + 1);
                kassert!(!sched::current_sigpending());
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_initial_retry_avoids_another_victim() {
        use super::user_vm::inject_fault_failures;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let faulter = sched::current_address_space().ok_or("faulter")?;
            let addr = lazy_page(&faulter)?;
            let GatedVictim { space: _, gate, pid, handle } = gated_victim()?;
            let _source = test_candidates(&[view(pid, 1, 100, 3)]);
            let failure = inject_fault_failures(faulter.root().as_u64(), 2);
            kassert_eq!(faulter.handle_page_fault(addr, USER_WRITE), FaultResult::OutOfMemory);
            drop(failure);
            // The caller failed, but frames are available before recover enters.
            let result = recover_now(&faulter, addr);
            let killed = process::oom_test_has_kernel_kill(pid);
            gate.release();
            let status = process::ktest_reap(pid, handle)?;
            kassert_eq!(result, Recovered::Resolved);
            kassert!(!killed);
            kassert_eq!(status, 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_exit_cleanup_does_not_wait_for_itself() {
        use super::user_vm::inject_fault_failures;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let space = test_space()?;
            let addr = lazy_page(&space)?;
            let other = gated_victim()?;
            other
                .space
                .map_eager_with_bytes(TEST_ADDR + 4096, 4096, lumen_vm::Prot::READ | lumen_vm::Prot::WRITE, &[])
                .map_err(|_| "larger candidate leaf")?;
            let larger = other.space.rss_pages() > space.rss_pages();
            let gate = Arc::new(TestGate::default());
            let release = Arc::clone(&gate);
            let result = Arc::new(crate::sync::SpinLock::new(None));
            let out = Arc::clone(&result);
            let target = Arc::clone(&space);
            let (pid, handle) = process::oom_test_child(Arc::clone(&space), move || {
                release.wait();
                // SYS_exit starts thread exit before cleanup, independently of
                // group exit. Neither a group kill nor fatal_pending may mask it.
                process::oom_test_mark_exiting();
                let me = process::current_thread();
                let state = (
                    me.is_exiting(),
                    me.process().oom_exiting(),
                    sched::with_current(|t| t.fatal_pending()).unwrap_or(false),
                );
                let _failure = inject_fault_failures(target.root().as_u64(), 4);
                let recovered = recover_now(&target, addr);
                let writable = crate::user::fault_in_writable(addr);
                *out.lock() = Some((state, recovered, writable));
            })?;
            space.drop_user();
            let _source = test_candidates(&[
                view(pid, 1, space.rss_pages(), space.table_pages()),
                view(other.pid, 2, other.space.rss_pages(), other.space.table_pages()),
            ]);
            gate.release();
            // A broken recovery can block on the larger victim. Detect that,
            // release the gate for cleanup, then fail instead of hanging.
            let blocked = blocked_on_oom(handle.thread());
            let killed = process::oom_test_has_kernel_kill(other.pid);
            let pending = OOM_PENDING.load(Ordering::SeqCst);
            other.gate.release();
            let other_status = process::ktest_reap(other.pid, other.handle)?;
            let status = process::ktest_reap(pid, handle)?;
            kassert!(larger);
            kassert!(!blocked && !killed);
            kassert_eq!(pending, 0);
            kassert_eq!((status, other_status), (0, 0));
            kassert_eq!(
                *result.lock(),
                Some(((true, false, false), Recovered::Dying, Err(crate::user::FaultIn::OutOfMemory)))
            );
            kassert!(!space.oom.is_victim());
            kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_writable_fault_results() {
        use super::user_vm::inject_fault_failures;
        use crate::user::{FaultIn, fault_in_writable};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let faulter = sched::current_address_space().ok_or("faulter")?;
            for unmap in [false, true] {
                let addr = lazy_page(&faulter)?;
                let GatedVictim { space: _, gate, pid, handle } = gated_victim()?;
                if unmap {
                    process::lookup(pid).ok_or("victim")?.record_exit(crate::user::UserExit::Exited(0));
                }
                let _source = test_candidates(&[view(pid, 1, 100, 3)]);
                // Caller and recovery's initial retry each consume two failures.
                let _failure = inject_fault_failures(faulter.root().as_u64(), 4);
                let waiter = process::spawn_test_thread(move |_| fault_in_writable(addr))?;
                let blocked = blocked_on_oom(waiter.thread());
                if unmap {
                    faulter.munmap(addr, 4096).map_err(|_| "unmap during wait")?;
                }
                gate.release();
                let status = process::ktest_reap(pid, handle)?;
                let result = waiter.join()?;
                kassert!(blocked);
                kassert_eq!(status, if unmap { 0 } else { 9 });
                kassert_eq!(result, if unmap { Err(FaultIn::Fault) } else { Ok(()) });
            }
            let _source = test_candidates(&[]);
            let addr = lazy_page(&faulter)?;
            let _failure = inject_fault_failures(faulter.root().as_u64(), 4);
            kassert_eq!(fault_in_writable(addr), Err(FaultIn::OutOfMemory));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_reservation_failure_polls_for_teardown() {
        use super::user_vm::inject_fault_failures;
        use crate::linux::general;
        use crate::{kassert, kassert_eq};
        use lumen_signal::{
            Signal,
            pending::{SenderClass, SigInfo},
        };
        process::in_test_process(|_| {
            for kill_poller in [false, true] {
                let victim = gated_victim()?;
                let faulter = test_space()?;
                let addr = lazy_page(&faulter)?;
                let resident_before = faulter.statm().resident;
                let _source = test_candidates(&[view(victim.pid, 1, 100, 3)]);
                let _failure = inject_fault_failures(faulter.root().as_u64(), 2);
                let reservation = sched::fail_wait_reservation();
                let polls = OOM_POLLS.load(Ordering::SeqCst);
                let result = Arc::new(crate::sync::SpinLock::new(None));
                let out = Arc::clone(&result);
                let target = Arc::clone(&faulter);
                let (pid, handle) = process::oom_test_child(Arc::clone(&faulter), move || {
                    let recovered = recover_now(&target, addr);
                    *out.lock() = Some((recovered, target.statm().resident));
                })?;
                faulter.drop_user();
                while OOM_POLLS.load(Ordering::SeqCst) == polls
                    && result.lock().is_none()
                    && handle.thread().state() != sched::State::Dead
                {
                    sched::yield_now();
                }
                // The seam proves entry into the poll while the victim stays gated.
                // A premature return breaks the loop too; cleanup precedes assertions.
                let polled = OOM_POLLS.load(Ordering::SeqCst) != polls;
                let before_teardown = *result.lock();
                let pending = OOM_PENDING.load(Ordering::SeqCst);
                let killed = process::oom_test_has_kernel_kill(victim.pid);
                let (status, pending_after_kill, victim_status) = if kill_poller {
                    process::send_process_checked(
                        pid as i32,
                        Ok(Some(SigInfo::new(Signal::KILL, general::SI_KERNEL as i32))),
                        SenderClass::Other,
                    )
                    .map_err(|_| "kill polling faulter")?;
                    let status = process::ktest_reap(pid, handle)?;
                    let pending = OOM_PENDING.load(Ordering::SeqCst);
                    victim.gate.release();
                    (status, pending, process::ktest_reap(victim.pid, victim.handle)?)
                } else {
                    victim.gate.release();
                    let victim_status = process::ktest_reap(victim.pid, victim.handle)?;
                    (process::ktest_reap(pid, handle)?, 1, victim_status)
                };
                drop(reservation);
                kassert!(polled);
                kassert_eq!(before_teardown, None);
                kassert_eq!(pending, 1);
                kassert_eq!(pending_after_kill, 1);
                kassert!(killed);
                kassert_eq!(victim_status, 9);
                kassert_eq!(status, if kill_poller { 9 } else { 0 });
                kassert_eq!(
                    *result.lock(),
                    Some(if kill_poller {
                        (Recovered::Dying, resident_before)
                    } else {
                        (Recovered::Resolved, resident_before + 1)
                    })
                );
                kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), 0);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_kill_resumes_stopped_victim() {
        use super::user_vm::inject_fault_failures;
        use crate::linux::general;
        use crate::{kassert, kassert_eq};
        use lumen_signal::{
            Signal,
            pending::{SenderClass, SigInfo},
        };
        process::in_test_process(|_| {
            let faulter = sched::current_address_space().ok_or("faulter")?;
            let addr = lazy_page(&faulter)?;
            let victim = test_space()?;
            let gate = Arc::new(TestGate::default());
            let release = Arc::clone(&gate);
            let resumed = Arc::new(core::sync::atomic::AtomicBool::new(false));
            let out = Arc::clone(&resumed);
            let (pid, handle) = process::oom_test_child(Arc::clone(&victim), move || {
                release.wait();
                let me = process::current_thread();
                assert!(matches!(me.process().next_signal(me.tid()), process::Delivery::Stop(Signal::STOP)));
                me.process().park_stopped(me.tid());
                out.store(!process::oom_test_is_stopped(me.process().pid()), Ordering::SeqCst);
            })?;
            victim.drop_user();
            process::send_process_checked(pid as i32, Ok(Some(SigInfo::new(Signal::STOP, 0))), SenderClass::Other)
                .map_err(|_| "stop victim")?;
            gate.release();
            let stopped = process::wait_child(
                process::wait4_request(pid as i32, general::WUNTRACED).map_err(|_| "stop request")?,
            )
            .map_err(|_| "wait stop")?
            .ok_or("missing stop")?;
            kassert_eq!(stopped.status(), lumen_proc::WaitStatus::Stopped(Signal::STOP));
            let _source = test_candidates(&[view(pid, 1, 100, 3)]);
            let _failure = inject_fault_failures(faulter.root().as_u64(), 2);
            let result = recover_now(&faulter, addr);
            let status = process::ktest_reap(pid, handle)?;
            kassert_eq!(result, Recovered::Resolved);
            kassert_eq!(status, 9);
            kassert!(resumed.load(Ordering::SeqCst));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn sandbox_budget_pending_is_independent_and_teardown_wakes() {
        use crate::{kassert, kassert_eq};
        let first = Arc::new(lumen_proc::budget::MemBudget::new(661, 4));
        let second = Arc::new(lumen_proc::budget::MemBudget::new(662, 4));
        let first_scope = Scope::Budget(first.clone());
        let second_scope = Scope::Budget(second.clone());
        let a = Record::new();
        let b = Record::new();
        let other = Record::new();
        let global_before = OOM_PENDING.load(Ordering::SeqCst);
        kassert!(a.mark(&first_scope, Some(&first)));
        kassert!(!other.mark(&first_scope, Some(&first)));
        kassert!(first_scope.pending());
        kassert!(!second_scope.pending());
        kassert!(b.mark(&second_scope, Some(&second)));
        kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), global_before + 2);
        let generation = OOM_GEN.load(Ordering::SeqCst);
        a.reaped(Some(&first));
        kassert!(!first_scope.pending());
        kassert!(second_scope.pending());
        kassert!(OOM_GEN.load(Ordering::SeqCst) != generation);
        b.reaped(Some(&second));
        kassert!(!second_scope.pending());
        kassert!(!a.mark(&first_scope, Some(&first)));
        kassert!(!first_scope.pending());
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_selection_waits_for_another_scopes_pending_victim() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            for global_first in [true, false] {
                let budget = Arc::new(lumen_proc::budget::MemBudget::new(663, 64));
                let first = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
                let second = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
                for (space, pages) in [(&first, 2), (&second, 1)] {
                    space
                        .map_eager_with_bytes(
                            TEST_ADDR,
                            pages * 4096,
                            lumen_vm::Prot::READ | lumen_vm::Prot::WRITE,
                            &[],
                        )
                        .map_err(|_| "map")?;
                }
                let a = Arc::new(TestGate::default());
                let b = Arc::new(TestGate::default());
                let ga = a.clone();
                let gb = b.clone();
                let (first_pid, first_handle) = process::oom_test_child(first.clone(), move || ga.wait())?;
                let (second_pid, second_handle) = process::oom_test_child(second.clone(), move || gb.wait())?;
                first.drop_user();
                second.drop_user();
                let mark_scope = if global_first { Scope::Global } else { Scope::Budget(budget.clone()) };
                let marked = first.oom.mark(&mark_scope, Some(&budget));
                let detached = process::oom_test_detach_mm(first_pid).ok_or("detach victim mm")?;
                let scope = if global_first { Scope::Budget(budget.clone()) } else { Scope::Global };
                let decision = process::oom_decide(OOM_GEN.load(Ordering::SeqCst), &mut false, &scope);
                let waits = matches!(decision, Decision::Wait(_));
                let second_untouched = !second.oom.is_victim();
                // Cleanup precedes assertions so a regression cannot strand a pending mark.
                a.release();
                b.release();
                let _ = process::ktest_reap(first_pid, first_handle)?;
                detached.drop_user();
                let _ = process::ktest_reap(second_pid, second_handle)?;
                kassert!(marked);
                kassert!(waits && second_untouched);
                kassert_eq!(budget.charged(), 0);
                kassert!(!budget.pending());
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn sandbox_budget_empty_allocator_is_global_and_scope_uses_identity() {
        use crate::kassert;
        let budget = Arc::new(lumen_proc::budget::MemBudget::new(671, 1));
        let same_id = Arc::new(lumen_proc::budget::MemBudget::new(671, 1));
        let space = AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?;
        kassert!(matches!(failure_scope(&space, FaultResult::BudgetExceeded, 0), Scope::Global));
        kassert!(matches!(failure_scope(&space, FaultResult::OutOfMemory, 1), Scope::Global));
        kassert!(
            matches!(failure_scope(&space, FaultResult::BudgetExceeded, 1), Scope::Budget(b) if Arc::ptr_eq(&b, &budget))
        );
        kassert!(Scope::Budget(budget).covers(&space));
        kassert!(!Scope::Budget(same_id).covers(&space));
        Ok(())
    }
);

crate::ktest!(
    fn oom_shortage_waits_until_victim_teardown() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let victim = gated_victim()?;
            let _source = test_candidates(&[view(victim.pid, 1, 100, 3)]);
            let space = sched::current_address_space().ok_or("space")?;
            let address = lazy_page(&space)?;
            let failure = super::user_vm::inject_fault_failures(space.root().as_u64(), usize::MAX);
            let target = space.clone();
            let waiter = process::spawn_test_thread(move |_| recover_now(&target, address))?;
            let blocked = blocked_on_oom(waiter.thread());
            let killed = process::oom_test_has_kernel_kill(victim.pid);
            // An unrelated teardown wakes the faulter, but the persistent
            // shortage and retiring victim must send it back to OOM_WAIT.
            let unrelated = test_space()?;
            let failures = super::user_vm::remaining_fault_failures();
            unrelated.teardown();
            while super::user_vm::remaining_fault_failures() == failures
                && waiter.thread().state() != sched::State::Dead
            {
                sched::yield_now();
            }
            let still_waiting = blocked_on_oom(waiter.thread());
            drop(failure);
            victim.gate.release();
            let status = process::ktest_reap(victim.pid, victim.handle)?;
            let result = waiter.join()?;
            kassert!(blocked && still_waiting && killed);
            kassert_eq!(status, 9);
            kassert_eq!(result, Recovered::Resolved);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn sandbox_budget_selection_excludes_larger_outsiders() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let budget = Arc::new(lumen_proc::budget::MemBudget::new(657, 64));
            let member = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "member")?);
            let outside = Arc::new(AddressSpace::new().map_err(|_| "outsider")?);
            for (space, pages) in [(&member, 1), (&outside, 8)] {
                space
                    .map_eager_with_bytes(TEST_ADDR, pages * 4096, lumen_vm::Prot::READ | lumen_vm::Prot::WRITE, &[])
                    .map_err(|_| "map")?;
            }
            let a = Arc::new(TestGate::default());
            let b = Arc::new(TestGate::default());
            let ga = a.clone();
            let gb = b.clone();
            let (pid, handle) = process::oom_test_child(member.clone(), move || ga.wait())?;
            let (other, other_handle) = process::oom_test_child(outside.clone(), move || gb.wait())?;
            member.drop_user();
            outside.drop_user();
            let decision =
                process::oom_decide(OOM_GEN.load(Ordering::SeqCst), &mut false, &Scope::Budget(budget.clone()));
            let chosen = match decision {
                Decision::Victim(v) => Some(v.report.pid),
                _ => None,
            };
            let untouched = !outside.oom.is_victim();
            a.release();
            b.release();
            let _ = process::ktest_reap(pid, handle)?;
            let _ = process::ktest_reap(other, other_handle)?;
            kassert_eq!(chosen, Some(pid));
            kassert!(untouched);
            kassert_eq!(budget.charged(), 0);
            Ok(())
        })?
    }
);
