//! Global OOM victim selection and teardown-driven, killable fault recovery.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use lumen_proc::oom::Candidate;

use super::user_vm::{AddressSpace, FaultResult};
use crate::{linux::process, sched};

const NONE: u8 = 0;
const VICTIM: u8 = 1;
const REAPED: u8 = 2;
static OOM_PENDING: AtomicUsize = AtomicUsize::new(0);
static OOM_GEN: AtomicU64 = AtomicU64::new(0);
static OOM_WAIT: sched::WaitQueue<true> = sched::WaitQueue::new_retained();

/// Per-space victim identity; a reaped space can never be marked again.
pub(crate) struct Record(AtomicU8);

impl Record {
    pub(super) const fn new() -> Self {
        Self(AtomicU8::new(NONE))
    }

    pub(crate) fn is_victim(&self) -> bool {
        self.0.load(Ordering::SeqCst) == VICTIM
    }

    /// Called only by selection under PROCS. Publish the count before the flag
    /// so a racing teardown cannot decrement an uncounted victim.
    pub(crate) fn mark(&self) -> bool {
        OOM_PENDING.fetch_add(1, Ordering::SeqCst);
        if self.0.compare_exchange(NONE, VICTIM, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            OOM_PENDING.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// Called after teardown releases all leaves, tables and Lock 1, never
    /// from Drop: a final Arc may be dropped under a scheduler queue lock.
    pub(super) fn reaped(&self) {
        if self.0.swap(REAPED, Ordering::SeqCst) == VICTIM {
            let old = OOM_PENDING.fetch_sub(1, Ordering::SeqCst);
            debug_assert!(old > 0);
            OOM_GEN.fetch_add(1, Ordering::SeqCst);
            OOM_WAIT.wake_all();
        }
    }
}

/// Eligibility snapshot, built without Lock 1 or allocation under PROCS.
#[derive(Clone, Copy)]
pub(crate) struct CandidateView {
    pub candidate: Candidate,
    pub zombie: bool,
    pub has_mm: bool,
    pub vfork_sharing: bool,
}

pub(crate) fn candidate_of(view: CandidateView) -> Option<Candidate> {
    (view.candidate.pid != lumen_proc::INIT_PID && !view.zombie && view.has_mm && !view.vfork_sharing)
        .then_some(view.candidate)
}

/// Values copied while PROCS pins the winning identity; printed after unlock.
pub(crate) struct KillReport {
    pub pid: u32,
    pub rss: u64,
    pub comm: lumen_trace::ThreadName,
}

pub(crate) enum Decision {
    Retry,
    Wait(u64),
    Victim {
        seen: u64,
        space: Arc<AddressSpace>,
        report: Option<KillReport>,
        // A name reader must not drop the last scheduler Thread under PROCS.
        held: Option<Arc<sched::Thread>>,
    },
    Fallback,
}

/// First operation of a PROCS decision: capture generation before checking
/// pending. A teardown between these loads cannot be missed by the waiter.
pub(crate) fn before_selection(began: u64, last_chance: &mut bool) -> (u64, Option<Decision>) {
    let seen = OOM_GEN.load(Ordering::SeqCst);
    let decision = if seen != began && !*last_chance {
        *last_chance = true;
        Some(Decision::Retry)
    } else if OOM_PENDING.load(Ordering::SeqCst) != 0 {
        Some(Decision::Wait(seen))
    } else {
        None
    };
    (seen, decision)
}

/// Fault recovery leaves signal delivery to the caller's normal return path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovered {
    Resolved,
    Failed(FaultResult),
    Dying,
    Fallback,
}

fn dying(space: &AddressSpace) -> bool {
    process::try_current_thread().is_some_and(|t| space.oom.is_victim() || t.process().oom_exiting())
}

fn fallback(space: &AddressSpace) -> Recovered {
    if dying(space) { Recovered::Dying } else { Recovered::Fallback }
}

/// Recover an exhausted writable or ring-3 fault with interrupts enabled and
/// no lock held. Each victim's teardown precedes retry; a failed retry selects
/// again. No timeout and no sleep while the faulter owns the victim space.
pub fn recover(space: &AddressSpace, addr: u64, error_code: u64) -> Recovered {
    debug_assert!(crate::arch::irq::enabled() && crate::arch::irq::depth() == 0);
    let began = OOM_GEN.load(Ordering::SeqCst);
    let mut last_chance = false;
    loop {
        if dying(space) {
            return Recovered::Dying;
        }
        let wait = match process::oom_decide(began, &mut last_chance) {
            Decision::Retry => None,
            Decision::Wait(seen) => Some(seen),
            Decision::Victim { seen, space: victim, report, held } => {
                drop(held);
                if let Some(KillReport { pid, rss, comm }) = report {
                    let kb = rss * 4;
                    let faulter = process::try_current_pid().unwrap_or(0);
                    log::warn!(target: "mm", "out of memory: killed pid {pid} ({comm}) rss {kb} kB, faulting pid {faulter}");
                }
                drop(victim);
                if dying(space) {
                    return Recovered::Dying;
                }
                Some(seen)
            }
            Decision::Fallback => return fallback(space),
        };
        if let Some(seen) = wait {
            if dying(space) {
                return Recovered::Dying;
            }
            match OOM_WAIT.wait_killable_reserving(|| OOM_GEN.load(Ordering::SeqCst) != seen) {
                Ok(sched::Wake::Interrupted) => return Recovered::Dying,
                Ok(sched::Wake::Woken) => {}
                Ok(sched::Wake::TimedOut) => unreachable!("OOM wait has no deadline"),
                Err(_) => return fallback(space),
            }
            if dying(space) {
                return Recovered::Dying;
            }
        }
        match space.handle_page_fault(addr, error_code) {
            FaultResult::Resolved => return Recovered::Resolved,
            result @ (FaultResult::Invalid | FaultResult::BusError) => return Recovered::Failed(result),
            FaultResult::OutOfMemory => {}
        }
    }
}

#[cfg(feature = "ktest")]
static CANDIDATES: crate::sync::SpinLock<Option<[Option<CandidateView>; 8]>> = crate::sync::SpinLock::new(None);

/// Only the candidate source changes in tests; mark, kill, wait and retry
/// still use real process entries and the production protocol.
#[cfg(feature = "ktest")]
pub(crate) fn test_choice() -> Option<Option<u32>> {
    CANDIDATES
        .lock()
        .as_ref()
        .map(|views| lumen_proc::oom::choose_victim(views.iter().flatten().copied().filter_map(candidate_of)))
}

#[cfg(feature = "ktest")]
pub(crate) fn test_candidates(views: &[CandidateView]) -> impl Drop + use<> {
    struct Restore(Option<[Option<CandidateView>; 8]>);
    impl Drop for Restore {
        fn drop(&mut self) {
            *CANDIDATES.lock() = self.0;
        }
    }
    let mut source = [None; 8];
    for (slot, view) in source.iter_mut().zip(views) {
        *slot = Some(*view);
    }
    assert!(views.len() <= source.len());
    Restore(CANDIDATES.lock().replace(source))
}

#[cfg(feature = "ktest")]
fn view(pid: u32, order: u64, rss: u64, tables: u64) -> CandidateView {
    CandidateView {
        candidate: Candidate { pid, order, rss, tables },
        zombie: false,
        has_mm: true,
        vfork_sharing: false,
    }
}

crate::ktest!(
    fn oom_choose_victim_over_made_up_scores() {
        use crate::{kassert, kassert_eq};
        let a = view(30000, 4, 10, 2);
        let b = view(2, 5, 9, 3);
        let cases = [
            view(1, 100, 1000, 1),
            CandidateView { zombie: true, ..view(3, 101, 2000, 1) },
            CandidateView { has_mm: false, ..view(4, 102, 3000, 1) },
            CandidateView { vfork_sharing: true, ..view(5, 103, 4000, 1) },
            a,
            b,
        ];
        let choose =
            |views: &[CandidateView]| lumen_proc::oom::choose_victim(views.iter().copied().filter_map(candidate_of));
        kassert_eq!(choose(&cases), Some(2));
        kassert_eq!(choose(&[b, a]), Some(2));
        kassert_eq!(choose(&[b, view(6, 0, 1, 12)]), Some(6));
        // A vfork child with its parent gone is eligible again.
        kassert_eq!(choose(&[b, CandidateView { vfork_sharing: false, ..cases[3] }]), Some(5));
        kassert_eq!(choose(&cases[..4]), None);
        kassert_eq!(choose(&[view(6, 8, 0, 0)]), None);
        let began = OOM_GEN.load(Ordering::SeqCst);
        let mut last = false;
        kassert!(before_selection(began, &mut last).1.is_none());
        kassert!(!last); // Plentiful frames alone never skip selection.
        let space = AddressSpace::new().map_err(|_| "space")?;
        kassert!(space.oom.mark());
        kassert!(!space.oom.mark()); // Failed exchanges undo their pending increment.
        let decision = before_selection(began, &mut last).1;
        space.teardown();
        kassert!(matches!(decision, Some(Decision::Wait(seen)) if seen == began));
        kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), 0);
        kassert_eq!(OOM_GEN.load(Ordering::SeqCst), began + 1);
        kassert!(!space.oom.mark()); // Reaped cannot become a fresh victim.
        kassert!(matches!(before_selection(began, &mut last).1, Some(Decision::Retry)));
        kassert!(before_selection(began, &mut last).1.is_none()); // last chance only once
        space.teardown();
        kassert_eq!(OOM_GEN.load(Ordering::SeqCst), began + 1);
        // Empty local queue guarantees a real allocation attempt. The fallible
        // entry must return an error without blocking or leaving IRQs disabled.
        let queue = sched::WaitQueue::new_retained();
        crate::mm::heap::refuse_from(0);
        let reserved = queue.wait_killable_reserving(|| false);
        crate::mm::heap::refuse_from(usize::MAX);
        kassert!(reserved.is_err());
        kassert!(crate::arch::irq::enabled());
        Ok(())
    }
);

#[cfg(feature = "ktest")]
const TEST_ADDR: u64 = 0x6500_0000;

#[cfg(feature = "ktest")]
fn test_space() -> Result<Arc<AddressSpace>, &'static str> {
    let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
    space
        .map_eager_with_bytes(TEST_ADDR, 4096, lumen_vm::Prot::READ | lumen_vm::Prot::WRITE, &[])
        .map_err(|_| "test leaf")?;
    Ok(space)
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
            let target = Arc::clone(&faulter);
            let waiter = process::spawn_test_thread(move |_| recover(&target, process::KTEST_USER_VA, 6))?;
            let blocked = blocked_on_oom(waiter.thread());
            let both_killed = process::oom_test_has_kernel_kill(first) && process::oom_test_has_kernel_kill(second);
            let target = Arc::clone(&faulter);
            let second_waiter = process::spawn_test_thread(move |_| recover(&target, process::KTEST_USER_VA, 6))?;
            let second_blocked = blocked_on_oom(second_waiter.thread());

            // A third faulter is a separate group so killing it doesn't kill
            // the fixture or the two waiters whose wakeup we are checking.
            let third_space = test_space()?;
            let target = Arc::clone(&third_space);
            let result = Arc::new(crate::sync::SpinLock::new(None));
            let out = Arc::clone(&result);
            let (third, third_handle) = process::oom_test_child(Arc::clone(&third_space), move || {
                *out.lock() = Some(recover(&target, TEST_ADDR, 6));
            })?;
            third_space.drop_user();
            let third_blocked = blocked_on_oom(third_handle.thread());
            process::send_process_checked(
                third as i32,
                Ok(Some(SigInfo::new(Signal::KILL, general::SI_KERNEL as i32))),
                SenderClass::Other,
            )
            .map_err(|_| "kill third faulter")?;
            let third_status = process::oom_test_reap(third, third_handle)?;
            gates[0].release();
            let first_status = process::oom_test_reap(first, first_handle)?;
            let still_pending = OOM_PENDING.load(Ordering::SeqCst);
            let still_seen = OOM_GEN.load(Ordering::SeqCst);
            let still_waiting =
                OOM_WAIT.has_blocked_waiter(waiter.thread()) && OOM_WAIT.has_blocked_waiter(second_waiter.thread());
            gates[1].release();
            let second_status = process::oom_test_reap(second, second_handle)?;
            let recovered = waiter.join()?;
            let second_recovered = second_waiter.join()?;
            kassert!(blocked && second_blocked && third_blocked && both_killed);
            kassert_eq!(third_status, 9);
            kassert_eq!(*result.lock(), Some(Recovered::Dying));
            kassert_eq!((first_status, second_status), (9, 9));
            kassert_eq!(still_pending, 1);
            kassert_eq!(still_seen, seen);
            kassert!(still_waiting);
            kassert_eq!(recovered, Recovered::Resolved);
            kassert_eq!(second_recovered, Recovered::Resolved);
            kassert_eq!(OOM_GEN.load(Ordering::SeqCst), seen + 1);
            kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), 0);
            kassert_eq!(victim.rss_pages(), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_recover_retries_and_falls_back() {
        use super::user_vm::{MapLock, inject_fault_failures};
        use crate::linux::general;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let faulter = sched::current_address_space().ok_or("faulter")?;
            for unmap in [false, true] {
                let addr = faulter
                    .mmap_anon(
                        0,
                        4096,
                        lumen_vm::Prot::READ | lumen_vm::Prot::WRITE,
                        u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                        MapLock::UNLIMITED,
                    )
                    .map_err(|_| "lazy page")?;
                let victim = test_space()?;
                let gate = Arc::new(TestGate::default());
                let release = Arc::clone(&gate);
                let (pid, handle) = process::oom_test_child(Arc::clone(&victim), move || release.wait())?;
                victim.drop_user();
                // An exiting winner still gets marked, so its teardown is
                // waited for; it must not receive another kill or WARN.
                if unmap {
                    process::lookup(pid).ok_or("victim")?.record_exit(crate::user::UserExit::Exited(0));
                }
                let _source = test_candidates(&[view(pid, 1, 100, 3)]);
                let failures = inject_fault_failures(faulter.root().as_u64(), 4);
                kassert_eq!(faulter.handle_page_fault(addr, 6), FaultResult::OutOfMemory);
                let target = Arc::clone(&faulter);
                let waiter = process::spawn_test_thread(move |_| recover(&target, addr, 6))?;
                let blocked = blocked_on_oom(waiter.thread());
                let sent = process::oom_test_has_kernel_kill(pid);
                if unmap {
                    faulter.munmap(addr, 4096).map_err(|_| "unmap during wait")?;
                }
                gate.release();
                let status = process::oom_test_reap(pid, handle)?;
                let result = waiter.join()?;
                drop(failures);
                kassert!(blocked);
                kassert_eq!(sent, !unmap);
                kassert_eq!(status, if unmap { 0 } else { 9 });
                kassert_eq!(result, if unmap { Recovered::Failed(FaultResult::Invalid) } else { Recovered::Resolved });
                kassert_eq!(victim.rss_pages(), 0);
                if !unmap {
                    faulter.munmap(addr, 4096).map_err(|_| "unmap after retry")?;
                }
            }
            // Six injected failures consume the initial two attempts, the
            // first post-teardown retry, and the single last chance. Recovery
            // must select a SECOND victim before it can resolve the fault.
            let addr = faulter
                .mmap_anon(
                    0,
                    4096,
                    lumen_vm::Prot::READ | lumen_vm::Prot::WRITE,
                    u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "second-victim page")?;
            let first_space = test_space()?;
            let second_space = test_space()?;
            let first_gate = Arc::new(TestGate::default());
            let second_gate = Arc::new(TestGate::default());
            let release = Arc::clone(&first_gate);
            let (first, first_handle) = process::oom_test_child(Arc::clone(&first_space), move || release.wait())?;
            let release = Arc::clone(&second_gate);
            let (second, second_handle) = process::oom_test_child(Arc::clone(&second_space), move || release.wait())?;
            first_space.drop_user();
            second_space.drop_user();
            let first_source = test_candidates(&[view(first, 1, 100, 3)]);
            let failures = inject_fault_failures(faulter.root().as_u64(), 6);
            kassert_eq!(faulter.handle_page_fault(addr, 6), FaultResult::OutOfMemory);
            let target = Arc::clone(&faulter);
            let waiter = process::spawn_test_thread(move |_| recover(&target, addr, 6))?;
            let first_blocked = blocked_on_oom(waiter.thread());
            let second_source = test_candidates(&[view(second, 2, 100, 3)]);
            first_gate.release();
            let first_status = process::oom_test_reap(first, first_handle)?;
            let second_blocked = blocked_on_oom(waiter.thread());
            let second_killed = process::oom_test_has_kernel_kill(second);
            second_gate.release();
            let second_status = process::oom_test_reap(second, second_handle)?;
            let result = waiter.join()?;
            drop(failures);
            drop(second_source);
            drop(first_source);
            kassert!(first_blocked && second_blocked && second_killed);
            kassert_eq!((first_status, second_status), (9, 9));
            kassert_eq!(result, Recovered::Resolved);
            faulter.munmap(addr, 4096).map_err(|_| "second-victim unmap")?;

            let _source = test_candidates(&[]);
            kassert_eq!(recover(&faulter, process::KTEST_USER_VA, 6), Recovered::Fallback);
            // Exercise the real ring-3 fallback arm and its SI_KERNEL SIGKILL.
            let trap = crate::arch::idt::TrapFrame { vector: 14, error_code: 6, rip: 0x400000, ..Default::default() };
            crate::linux::signal::exception(&trap, TEST_ADDR, false, true);
            kassert!(process::oom_test_has_kernel_kill(process::current_process().pid()));
            kassert_eq!(recover(&faulter, TEST_ADDR, 6), Recovered::Dying);
            Ok(())
        })?
    }
);
