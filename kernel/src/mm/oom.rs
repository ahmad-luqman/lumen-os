//! Global OOM victim selection and teardown-driven, killable fault recovery.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
#[cfg(feature = "ktest")]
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

    /// Called by selection under PROCS (and by ktests). Publish the count before the flag
    /// so a racing teardown cannot decrement an uncounted victim.
    fn mark(&self) -> bool {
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

/// Values copied under PROCS and logged only after releasing it.
pub(crate) struct KillReport {
    pub pid: u32,
    pub rss_pages: u64,
    pub comm: lumen_trace::ThreadName,
    pub killed: bool,
    // Dropped outside PROCS: it may be the last scheduler Thread reference.
    pub held: Option<Arc<sched::Thread>>,
}

pub(crate) enum Decision {
    /// Retry after a generation change, a failed mark, or a detached mm.
    Retry,
    /// Another victim is pending; wait for a generation different from this one.
    Wait(u64),
    /// Selection marked a space and killed its live, non-exiting sharers.
    Victim { seen: u64, report: KillReport },
    /// No eligible candidate has a nonzero footprint.
    Fallback,
}

/// Permission to mark a candidate after the generation and pending checks.
/// Production callers keep PROCS held from this check through mark and kill.
pub(crate) struct Selection {
    seen: u64,
}

impl Selection {
    pub(crate) fn mark(&self, record: &Record) -> bool {
        record.mark()
    }

    pub(crate) fn victim(self, report: KillReport) -> Decision {
        Decision::Victim { seen: self.seen, report }
    }
}

/// Capture generation before pending, then recheck after observing zero.
/// A completed teardown between the loads earns a retry instead of another kill.
pub(crate) fn before_selection(began: u64, last_chance: &mut bool) -> Result<Selection, Decision> {
    let seen = OOM_GEN.load(Ordering::SeqCst);
    if seen != began && !*last_chance {
        *last_chance = true;
        Err(Decision::Retry)
    } else if OOM_PENDING.load(Ordering::SeqCst) != 0 {
        Err(Decision::Wait(seen))
    } else if OOM_GEN.load(Ordering::SeqCst) != seen {
        Err(Decision::Retry)
    } else {
        Ok(Selection { seen })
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
    /// The current space is a victim or the current process is exiting.
    Dying,
    /// No candidate remains; the caller applies its existing OOM fallback.
    Fallback,
}

fn dying(space: &AddressSpace) -> bool {
    space.oom.is_victim() || process::try_current_thread().is_some_and(|t| t.process().oom_exiting())
}

fn retry(space: &AddressSpace, addr: u64, error_code: u64) -> Option<Recovered> {
    match space.handle_page_fault(addr, error_code) {
        FaultResult::Resolved => Some(Recovered::Resolved),
        FaultResult::Invalid => Some(Recovered::Failed(FaultFailure::Invalid)),
        FaultResult::BusError => Some(Recovered::Failed(FaultFailure::Bus)),
        FaultResult::OutOfMemory => None,
    }
}

/// Recover a fault in the current thread's space, with no lock held and IRQs
/// enabled (or disabled for good during shutdown, which halts this CPU first).
/// Retry once before deciding; then loop through last chance, pending teardown,
/// or selection/kill/teardown and retry. A completed wait uses the last chance.
/// Reservation failure polls without allocation. No timeout and no waiting for
/// the faulter's own victim space; callers deliver Dying/Fallback on return.
pub fn recover(space: &AddressSpace, addr: u64, error_code: u64) -> Recovered {
    crate::crash::halt_if_stopping_elsewhere();
    debug_assert!(
        (crate::arch::irq::enabled() || crate::arch::irq::disabled_for_good()) && crate::arch::irq::depth() == 0
    );
    let began = OOM_GEN.load(Ordering::SeqCst);
    let mut last_chance = false;
    if dying(space) {
        return Recovered::Dying;
    }
    // Memory may have been freed between the caller's failed fault and began.
    if let Some(result) = retry(space, addr, error_code) {
        return result;
    }
    loop {
        if dying(space) {
            return Recovered::Dying;
        }
        let wait = match process::oom_decide(began, &mut last_chance) {
            Decision::Retry => None,
            Decision::Wait(seen) => Some(seen),
            Decision::Victim { seen, report } => {
                let KillReport { pid, rss_pages, comm, killed, held } = report;
                drop(held);
                let faulter = process::try_current_pid().unwrap_or(0);
                if killed {
                    let kb = rss_pages * (lumen_vm::PAGE_SIZE / 1024);
                    log::warn!(target: "mm", "out of memory: killed pid {pid} ({comm}) rss {kb} kB, faulting pid {faulter}");
                } else {
                    log::info!(target: "mm", "out of memory: waiting for exiting pid {pid} ({comm}), faulting pid {faulter}");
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
                    while OOM_GEN.load(Ordering::SeqCst) == seen {
                        if dying(space) || sched::with_current(|t| t.fatal_pending()).unwrap_or(false) {
                            return Recovered::Dying;
                        }
                        sched::yield_now();
                    }
                }
            }
            if dying(space) {
                return Recovered::Dying;
            }
            last_chance = true;
        }
        if let Some(result) = retry(space, addr, error_code) {
            return result;
        }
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
        kassert!(before_selection(began, &mut last).is_ok());
        kassert!(!last); // Plentiful frames alone never skip selection.
        let space = AddressSpace::new().map_err(|_| "space")?;
        kassert!(space.oom.mark());
        kassert!(!space.oom.mark()); // Failed exchanges undo their pending increment.
        let decision = before_selection(began, &mut last);
        space.teardown();
        kassert!(matches!(decision, Err(Decision::Wait(seen)) if seen == began));
        kassert_eq!(OOM_PENDING.load(Ordering::SeqCst), 0);
        kassert_eq!(OOM_GEN.load(Ordering::SeqCst), began + 1);
        kassert!(!space.oom.mark()); // Reaped cannot become a fresh victim.
        kassert!(matches!(before_selection(began, &mut last), Err(Decision::Retry)));
        kassert!(before_selection(began, &mut last).is_ok()); // last chance only once
        space.teardown();
        kassert_eq!(OOM_GEN.load(Ordering::SeqCst), began + 1);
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
            let waiter = process::spawn_test_thread(move |_| recover(&target, addr, 6))?;
            let blocked = blocked_on_oom(waiter.thread());
            drop(failure);
            let both_killed = process::oom_test_has_kernel_kill(first) && process::oom_test_has_kernel_kill(second);
            let second_addr = lazy_page(&faulter)?;
            let failure = inject_fault_failures(faulter.root().as_u64(), 2);
            let target = Arc::clone(&faulter);
            let second_waiter = process::spawn_test_thread(move |_| recover(&target, second_addr, 6))?;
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
                *out.lock() = Some(recover(&target, third_addr, 6));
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
            gates[0].release();
            let first_status = process::ktest_reap(first, first_handle)?;
            let still_pending = OOM_PENDING.load(Ordering::SeqCst);
            let still_seen = OOM_GEN.load(Ordering::SeqCst);
            let still_waiting =
                OOM_WAIT.has_blocked_waiter(waiter.thread()) && OOM_WAIT.has_blocked_waiter(second_waiter.thread());
            gates[1].release();
            let second_status = process::ktest_reap(second, second_handle)?;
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
        use super::user_vm::inject_fault_failures;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let faulter = sched::current_address_space().ok_or("faulter")?;
            let lazy_page = || lazy_page(&faulter);
            for unmap in [false, true] {
                let addr = lazy_page()?;
                let victim = test_space()?;
                let gate = Arc::new(TestGate::default());
                let release = Arc::clone(&gate);
                let (pid, handle) = process::oom_test_child(Arc::clone(&victim), move || release.wait())?;
                victim.drop_user();
                if unmap {
                    // An exiting winner is marked and waited for, but gets
                    // no additional kill (so no kill WARN).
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
                let status = process::ktest_reap(pid, handle)?;
                let result = waiter.join()?;
                drop(failures);
                kassert!(blocked);
                kassert_eq!(sent, !unmap);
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
            let addr = lazy_page()?;
            let first_space = test_space()?;
            let second_space = test_space()?;
            let third_space = test_space()?;
            let third_gate = Arc::new(TestGate::default());
            let release = Arc::clone(&third_gate);
            let (third, third_handle) = process::oom_test_child(Arc::clone(&third_space), move || release.wait())?;
            third_space.drop_user();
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
            let addr = lazy_page()?;
            let _failure = inject_fault_failures(faulter.root().as_u64(), 4);
            kassert_eq!(recover(&faulter, addr, 6), Recovered::Fallback);
            // The real ring-3 fallback arm retries, then queues SI_KERNEL SIGKILL.
            let trap = crate::arch::idt::TrapFrame { vector: 14, error_code: 6, rip: 0x400000, ..Default::default() };
            crate::linux::signal::exception(&trap, addr, false, true);
            kassert!(process::oom_test_has_kernel_kill(process::current_process().pid()));
            kassert_eq!(recover(&faulter, addr, 6), Recovered::Dying);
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
            let victim = test_space()?;
            let gate = Arc::new(TestGate::default());
            let release = Arc::clone(&gate);
            let (pid, handle) = process::oom_test_child(Arc::clone(&victim), move || release.wait())?;
            victim.drop_user();
            let _source = test_candidates(&[view(pid, 1, 100, 3)]);
            let failure = inject_fault_failures(faulter.root().as_u64(), 2);
            kassert_eq!(faulter.handle_page_fault(addr, 6), FaultResult::OutOfMemory);
            drop(failure);
            // The caller failed, but frames are available before recover enters.
            let result = recover(&faulter, addr, 6);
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
            let gate = Arc::new(TestGate::default());
            let release = Arc::clone(&gate);
            let result = Arc::new(crate::sync::SpinLock::new(None));
            let out = Arc::clone(&result);
            let target = Arc::clone(&space);
            let (pid, handle) = process::oom_test_child(Arc::clone(&space), move || {
                release.wait();
                // The last thread is in robust-list cleanup, before group exit.
                process::current_thread().mark_exiting();
                let _failure = inject_fault_failures(target.root().as_u64(), 4);
                let recovered = recover(&target, addr, 6);
                let writable = crate::user::fault_in_writable(addr);
                *out.lock() =
                    Some((recovered, writable, process::oom_test_has_kernel_kill(process::current_process().pid())));
            })?;
            space.drop_user();
            let _source = test_candidates(&[view(pid, 1, 100, 3)]);
            gate.release();
            let status = process::ktest_reap(pid, handle)?;
            kassert_eq!(status, 0);
            kassert_eq!(*result.lock(), Some((Recovered::Dying, Err(crate::user::FaultIn::OutOfMemory), false)));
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
            let lazy_page = || lazy_page(&faulter);
            for unmap in [false, true] {
                let addr = lazy_page()?;
                let victim = test_space()?;
                let gate = Arc::new(TestGate::default());
                let release = Arc::clone(&gate);
                let (pid, handle) = process::oom_test_child(Arc::clone(&victim), move || release.wait())?;
                victim.drop_user();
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
            let addr = lazy_page()?;
            let _failure = inject_fault_failures(faulter.root().as_u64(), 4);
            kassert_eq!(fault_in_writable(addr), Err(FaultIn::OutOfMemory));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn oom_reservation_failure_polls_for_teardown() {
        use super::user_vm::inject_fault_failures;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let faulter = sched::current_address_space().ok_or("faulter")?;
            let addr = lazy_page(&faulter)?;
            let victim = test_space()?;
            let gate = Arc::new(TestGate::default());
            let release = Arc::clone(&gate);
            let (pid, handle) = process::oom_test_child(Arc::clone(&victim), move || release.wait())?;
            victim.drop_user();
            let _source = test_candidates(&[view(pid, 1, 100, 3)]);
            let _failure = inject_fault_failures(faulter.root().as_u64(), 2);
            let resident_before = faulter.statm().resident;
            let reservation = sched::fail_wait_reservation();
            let seen = sched::wait_reservation_failures();
            let result = Arc::new(crate::sync::SpinLock::new(None));
            let out = Arc::clone(&result);
            let target = Arc::clone(&faulter);
            let waiter = process::spawn_test_thread(move |_| {
                let recovered = recover(&target, addr, 6);
                *out.lock() = Some(recovered);
                recovered
            })?;
            while sched::wait_reservation_failures() == seen {
                sched::yield_now();
            }
            // Let an erroneous immediate return become visible before freeing
            // the victim. No timing assertion: pending and completion are state.
            sched::yield_now();
            let before_teardown = *result.lock();
            let pending = OOM_PENDING.load(Ordering::SeqCst);
            let killed = process::oom_test_has_kernel_kill(pid);
            gate.release();
            let status = process::ktest_reap(pid, handle)?;
            let recovered = waiter.join()?;
            drop(reservation);
            kassert_eq!(before_teardown, None);
            kassert_eq!(pending, 1);
            kassert!(killed);
            kassert_eq!(status, 9);
            kassert_eq!(recovered, Recovered::Resolved);
            // Resolved must mean the retry installed the formerly absent leaf.
            kassert_eq!(faulter.statm().resident, resident_before + 1);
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
            let result = recover(&faulter, addr, 6);
            let status = process::ktest_reap(pid, handle)?;
            kassert_eq!(result, Recovered::Resolved);
            kassert_eq!(status, 9);
            kassert!(resumed.load(Ordering::SeqCst));
            Ok(())
        })?
    }
);
