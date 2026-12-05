//! Per-volume snapshot admission gate (`ARCHITECTURE.md` section 8, N1; #655).
//!
//! Outside section 9's lock order: entered at the top of ext4 VFS entry points
//! and in `execve` before `follow_scripts` (or `linux::exec::Image::parse`)
//! with at most Lock 0 held (never Locks 1–10); the fault path calls [`SnapGate::try_enter`]
//! under Lock 1 and, when closed, drops Lock 1, calls [`SnapGate::wait_open`]
//! with no lock held, and returns `FaultResult::Retry`.
//!
//! Closer threads take turns through a per-volume sleeping closer lock
//! (`AtomicBool` + `WaitQueue`), wait killably with no lock held for active
//! operations to drain to zero (giving up with `EBUSY` after 10 s), and hold a
//! non-`Clone` [`GateClosed`] token whose drop reopens the gate.

use alloc::sync::Arc;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use lumen_vfs::VfsError;

use crate::sched::{self, WaitQueue, Wake};
use crate::sync::SpinLock;
use crate::time;

/// Default drain deadline when closing a volume's snap gate (10 s).
pub const DEFAULT_CLOSE_TIMEOUT_NS: u64 = 10_000_000_000;

static NEXT_GATE_ID: AtomicU64 = AtomicU64::new(1);

struct GateState {
    closed: bool,
    active: usize,
}

/// Per-volume admission gate controlling in-flight ext4 operations.
pub struct SnapGate {
    id: u64,
    closer_held: AtomicBool,
    closer_wait: WaitQueue,
    inner: SpinLock<GateState>,
    // Mirrored atomics updated under `inner` so wait predicates can check
    // gate state without taking the SpinLock.
    closed: AtomicBool,
    active: AtomicUsize,
    open_wait: WaitQueue,
    drain_wait: WaitQueue,
    #[cfg(feature = "ktest")]
    open_waiters: AtomicUsize,
    #[cfg(feature = "ktest")]
    open_waiters_total: AtomicUsize,
    #[cfg(feature = "ktest")]
    closer_waiters: AtomicUsize,
    #[cfg(feature = "ktest")]
    drain_waiters: AtomicUsize,
}

fn wait_killable_or_intr(queue: &WaitQueue, ready: impl Fn() -> bool) -> Result<(), VfsError> {
    match queue.wait_killable(None, ready) {
        Wake::Woken | Wake::TimedOut => Ok(()),
        Wake::Interrupted => Err(VfsError::Intr),
    }
}

impl SnapGate {
    /// Create an open snap gate with a unique per-volume id.
    pub fn new() -> Arc<Self> {
        let id = NEXT_GATE_ID.fetch_add(1, Ordering::Relaxed);
        assert!(id != 0 && id < (1u64 << 48), "snap gate id overflow");
        Arc::new(Self {
            id,
            closer_held: AtomicBool::new(false),
            closer_wait: WaitQueue::new(),
            inner: SpinLock::new(GateState { closed: false, active: 0 }),
            closed: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            open_wait: WaitQueue::new(),
            drain_wait: WaitQueue::new(),
            #[cfg(feature = "ktest")]
            open_waiters: AtomicUsize::new(0),
            #[cfg(feature = "ktest")]
            open_waiters_total: AtomicUsize::new(0),
            #[cfg(feature = "ktest")]
            closer_waiters: AtomicUsize::new(0),
            #[cfg(feature = "ktest")]
            drain_waiters: AtomicUsize::new(0),
        })
    }

    /// Enter the gate at the top of an ext4 operation.
    ///
    /// Nested entries (depth > 0 on this thread, including the closer thread's
    /// own `sync` and copies) pass immediately without waiting. A depth-0 entry
    /// waits killably (`SIGKILL` only) while the gate is closed, returning
    /// `Err(VfsError::Intr)` if killed.
    pub fn enter(self: &Arc<Self>) -> Result<GateGuard, VfsError> {
        loop {
            if let Some(guard) = self.try_enter() {
                return Ok(guard);
            }
            self.wait_open()?;
        }
    }

    /// Non-blocking gate entry for the page-fault path (under Lock 1) and
    /// dirty page-cache reclaim (`reclaim_dirty_pages`).
    ///
    /// Returns `Some(GateGuard)` if this thread is already inside the gate
    /// (nested) or the gate is open; `None` if the gate is closed and this
    /// thread is at depth 0.
    pub fn try_enter(self: &Arc<Self>) -> Option<GateGuard> {
        if sched::snap_gate_depth(self.id) > 0 {
            sched::inc_snap_gate_depth(self.id, false);
            return Some(GateGuard::new(Arc::clone(self)));
        }
        let mut s = self.inner.lock();
        if !s.closed {
            s.active += 1;
            self.active.store(s.active, Ordering::SeqCst);
            drop(s);
            sched::inc_snap_gate_depth(self.id, true);
            Some(GateGuard::new(Arc::clone(self)))
        } else {
            None
        }
    }

    /// Wait killably with no lock held until the gate opens (used by the fault
    /// path after dropping Lock 1 before returning `FaultResult::Retry`).
    pub fn wait_open(&self) -> Result<(), VfsError> {
        if sched::snap_gate_depth(self.id) > 0 {
            return Ok(());
        }
        loop {
            if !self.closed.load(Ordering::SeqCst) {
                return Ok(());
            }
            #[cfg(feature = "ktest")]
            {
                self.open_waiters.fetch_add(1, Ordering::SeqCst);
                self.open_waiters_total.fetch_add(1, Ordering::SeqCst);
            }
            let res = wait_killable_or_intr(&self.open_wait, || !self.closed.load(Ordering::SeqCst));
            #[cfg(feature = "ktest")]
            self.open_waiters.fetch_sub(1, Ordering::SeqCst);
            res?;
        }
    }

    /// Close the gate with the default 10 s drain deadline.
    pub fn close(self: &Arc<Self>) -> Result<GateClosed, VfsError> {
        self.close_with_timeout(DEFAULT_CLOSE_TIMEOUT_NS)
    }

    /// Close the gate and wait killably up to `timeout_ns` for all in-flight
    /// operations to drain to zero.
    ///
    /// Serializes concurrent closers through the per-volume closer lock.
    /// While the returned [`GateClosed`] token is alive, this thread holds
    /// depth 1 so its own `sync`, remount, and copies pass while all other
    /// depth-0 entrants wait. On timeout, reopens the gate and returns
    /// `Err(VfsError::Busy)`.
    pub fn close_with_timeout(self: &Arc<Self>, timeout_ns: u64) -> Result<GateClosed, VfsError> {
        assert_eq!(sched::snap_gate_depth(self.id), 0, "snap gate closed by a thread already inside the gate");
        self.acquire_closer()?;

        {
            let mut s = self.inner.lock();
            s.closed = true;
            self.closed.store(true, Ordering::SeqCst);
        }
        // Closer holds a depth-1 token (uncounted in `active`) so its own
        // `sync` and copies pass while `active` drains to 0.
        sched::inc_snap_gate_depth(self.id, false);

        let deadline = time::now_ns().saturating_add(timeout_ns);
        loop {
            if self.active.load(Ordering::SeqCst) == 0 {
                return Ok(GateClosed { gate: Arc::clone(self) });
            }
            #[cfg(feature = "ktest")]
            self.drain_waiters.fetch_add(1, Ordering::SeqCst);
            let wake = self.drain_wait.wait_killable(Some(deadline), || self.active.load(Ordering::SeqCst) == 0);
            #[cfg(feature = "ktest")]
            self.drain_waiters.fetch_sub(1, Ordering::SeqCst);
            match wake {
                Wake::Woken => {}
                Wake::TimedOut => {
                    self.reopen_and_release_closer();
                    return Err(VfsError::Busy);
                }
                Wake::Interrupted => {
                    self.reopen_and_release_closer();
                    return Err(VfsError::Intr);
                }
            }
        }
    }

    /// Whether the gate is currently closed.
    #[cfg(feature = "ktest")]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Current count of active non-closer operations inside the gate.
    #[cfg(feature = "ktest")]
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Current thread's nesting depth on this gate (`0` when not inside).
    #[cfg(feature = "ktest")]
    pub fn current_thread_depth(&self) -> u32 {
        sched::snap_gate_depth(self.id)
    }

    /// Number of threads currently blocked in [`Self::wait_open`].
    #[cfg(feature = "ktest")]
    pub fn open_waiters(&self) -> usize {
        self.open_waiters.load(Ordering::SeqCst)
    }

    /// Cumulative count of [`Self::wait_open`] waits entered on this gate.
    #[cfg(feature = "ktest")]
    pub fn open_waiters_total(&self) -> usize {
        self.open_waiters_total.load(Ordering::SeqCst)
    }

    /// Number of threads currently blocked waiting to become the closer.
    #[cfg(feature = "ktest")]
    pub fn closer_waiters(&self) -> usize {
        self.closer_waiters.load(Ordering::SeqCst)
    }

    /// Number of threads currently blocked draining active operations.
    #[cfg(feature = "ktest")]
    pub fn drain_waiters(&self) -> usize {
        self.drain_waiters.load(Ordering::SeqCst)
    }

    fn acquire_closer(&self) -> Result<(), VfsError> {
        loop {
            if self.closer_held.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return Ok(());
            }
            #[cfg(feature = "ktest")]
            self.closer_waiters.fetch_add(1, Ordering::SeqCst);
            let res = wait_killable_or_intr(&self.closer_wait, || !self.closer_held.load(Ordering::SeqCst));
            #[cfg(feature = "ktest")]
            self.closer_waiters.fetch_sub(1, Ordering::SeqCst);
            res?;
        }
    }

    fn reopen_and_release_closer(&self) {
        let (rem, counted) = sched::dec_snap_gate_depth(self.id);
        assert_eq!(rem, 0, "closer dropped GateClosed with nested depth {rem}");
        assert!(!counted, "closer slot unexpectedly marked counted");
        {
            let mut s = self.inner.lock();
            s.closed = false;
            self.closed.store(false, Ordering::SeqCst);
        }
        self.open_wait.wake_all();
        self.closer_held.store(false, Ordering::SeqCst);
        self.closer_wait.wake_one();
    }
}

/// RAII guard for one active operation inside a [`SnapGate`].
///
/// Thread-affine (`!Send`): must be dropped on the thread that acquired it.
/// Guards held by the same thread on one gate may be dropped in any order:
/// the thread's gate slot records whether its `0 -> 1` entry incremented
/// `active`, and `active` is decremented when that thread's depth returns to
/// `0` and its slot was counted.
pub struct GateGuard {
    gate: Arc<SnapGate>,
    creator_tid: u64,
    _not_send: PhantomData<*const ()>,
}

impl GateGuard {
    fn new(gate: Arc<SnapGate>) -> Self {
        Self { gate, creator_tid: sched::current_thread_id(), _not_send: PhantomData }
    }
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        assert_eq!(
            sched::current_thread_id(),
            self.creator_tid,
            "GateGuard dropped on a different thread than creator"
        );
        let (rem, counted) = sched::dec_snap_gate_depth(self.gate.id);
        if rem == 0 && counted {
            let wake_closer = {
                let mut s = self.gate.inner.lock();
                s.active -= 1;
                self.gate.active.store(s.active, Ordering::SeqCst);
                s.active == 0 && s.closed
            };
            if wake_closer {
                self.gate.drain_wait.wake_all();
            }
        }
    }
}

/// Non-`Clone` token proving the volume's [`SnapGate`] is closed and drained.
///
/// Dropping this token reopens the gate, wakes waiting entrants, and releases
/// the per-volume closer lock.
pub struct GateClosed {
    gate: Arc<SnapGate>,
}

impl Drop for GateClosed {
    fn drop(&mut self) {
        self.gate.reopen_and_release_closer();
    }
}

/// Safety cap (30 s) for ktest effect waits so a broken wait fails the ktest
/// instead of hanging the kernel or reopening early on a busy host.
#[cfg(feature = "ktest")]
pub const KTEST_SAFETY_CAP_NS: u64 = 30_000_000_000;

/// Handle for a background closer thread spawned by [`close_on_thread`].
#[cfg(feature = "ktest")]
pub(crate) struct CloserHandle {
    handle: sched::JoinHandle,
    timed_out: Arc<AtomicBool>,
}

#[cfg(feature = "ktest")]
impl CloserHandle {
    /// Join the closer thread and fail the ktest if it hit the safety cap.
    pub fn finish(self) -> Result<(), &'static str> {
        self.handle.join();
        if self.timed_out.load(Ordering::Acquire) {
            return Err("snap_gate closer hit safety cap before release condition");
        }
        Ok(())
    }
}

/// Spawn a ktest thread that closes `gate` and holds `GateClosed` until
/// `release()` becomes true (failing the ktest via [`CloserHandle::finish`] if
/// `KTEST_SAFETY_CAP_NS` elapses first, never panicking or reopening early).
#[cfg(feature = "ktest")]
pub(crate) fn close_on_thread(
    gate: &Arc<SnapGate>,
    name: &'static str,
    release: impl Fn() -> bool + Send + 'static,
) -> Result<CloserHandle, &'static str> {
    // 0 = pending, 1 = closed ok, 2 = close failed.
    let state = Arc::new(AtomicUsize::new(0));
    let timed_out = Arc::new(AtomicBool::new(false));
    let g = Arc::clone(gate);
    let st = Arc::clone(&state);
    let to = Arc::clone(&timed_out);
    let handle = sched::spawn(name, move || {
        let Ok(tok) = g.close_with_timeout(KTEST_SAFETY_CAP_NS) else {
            st.store(2, Ordering::Release);
            return;
        };
        st.store(1, Ordering::Release);
        let cap = time::now_ns().saturating_add(KTEST_SAFETY_CAP_NS);
        while !release() {
            if time::now_ns() >= cap {
                to.store(true, Ordering::Release);
                break;
            }
            sched::yield_now();
        }
        drop(tok);
    })
    .map_err(|_| "spawn closer")?;
    if !crate::smp::spin_until(time::now_ns() + KTEST_SAFETY_CAP_NS, || state.load(Ordering::Acquire) != 0)
        || state.load(Ordering::Acquire) != 1
    {
        handle.join();
        return Err("closer did not close gate");
    }
    Ok(CloserHandle { handle, timed_out })
}

/// Convenience wrapper around [`close_on_thread`] that releases the gate when
/// the returned flag is set true.
#[cfg(feature = "ktest")]
pub(crate) fn close_until_flag(
    gate: &Arc<SnapGate>,
    name: &'static str,
) -> Result<(CloserHandle, Arc<AtomicBool>), &'static str> {
    let release = Arc::new(AtomicBool::new(false));
    let rel = Arc::clone(&release);
    let closer = close_on_thread(gate, name, move || rel.load(Ordering::Acquire))?;
    Ok((closer, release))
}

#[cfg(feature = "ktest")]
mod tests {
    use super::*;
    use crate::{kassert, kassert_eq};

    const WAIT_NS: u64 = KTEST_SAFETY_CAP_NS;

    /// Spawn a thread that runs `op` (returning `Result<_, VfsError>`), wait
    /// until `wait_ready()` holds, deliver SIGKILL (`set_fatal_pending` + `kick`),
    /// join, and assert `op` returned `Err(VfsError::Intr)`.
    fn spawn_waiter_and_kill<T>(
        name: &'static str,
        op: impl FnOnce() -> Result<T, VfsError> + Send + 'static,
        wait_ready: impl Fn() -> bool,
    ) -> Result<(), &'static str> {
        let target: Arc<SpinLock<Option<Arc<sched::Thread>>>> = Arc::new(SpinLock::new(None));
        let result_code = Arc::new(AtomicUsize::new(0));
        let tt = Arc::clone(&target);
        let rc = Arc::clone(&result_code);
        let handle = sched::spawn(name, move || {
            *tt.lock() = sched::current();
            let code = match op() {
                Err(VfsError::Intr) => 1,
                Ok(_) => 2,
                Err(_) => 3,
            };
            rc.store(code, Ordering::Release);
        })
        .map_err(|_| "spawn killable waiter")?;

        kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || { wait_ready() && target.lock().is_some() }));
        let t = target.lock().clone().ok_or("missing thread")?;
        t.set_fatal_pending();
        sched::kick(&t);
        handle.join();
        kassert_eq!(result_code.load(Ordering::Acquire), 1);
        Ok(())
    }

    crate::ktest!(
        fn snap_gate_nested_entry_passes_while_closed() {
            let gate = SnapGate::new();
            let outer = gate.enter().map_err(|_| "outer enter")?;
            kassert_eq!(gate.active_count(), 1);

            let closing = Arc::new(AtomicBool::new(false));
            let closed_ok = Arc::new(AtomicBool::new(false));
            let release_closer = Arc::new(AtomicBool::new(false));

            let g = Arc::clone(&gate);
            let c_flag = Arc::clone(&closing);
            let ok_flag = Arc::clone(&closed_ok);
            let rel_flag = Arc::clone(&release_closer);
            let handle = sched::spawn("gate-closer", move || {
                c_flag.store(true, Ordering::Release);
                if let Ok(tok) = g.close_with_timeout(WAIT_NS) {
                    let nested = g.enter();
                    assert!(nested.is_ok(), "closer nested enter failed");
                    drop(nested);
                    ok_flag.store(true, Ordering::Release);
                    while !rel_flag.load(Ordering::Acquire) {
                        sched::yield_now();
                    }
                    drop(tok);
                }
            })
            .map_err(|_| "spawn closer")?;

            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || gate.is_closed()));
            kassert!(closing.load(Ordering::Acquire));
            kassert!(!closed_ok.load(Ordering::Acquire));

            // Nested enter and try_enter on this thread (already at depth 1) must pass.
            let inner1 = gate.enter().map_err(|_| "nested enter while closed")?;
            let inner2 = gate.try_enter().ok_or("nested try_enter while closed")?;
            kassert_eq!(gate.active_count(), 1);
            drop(inner2);
            drop(inner1);
            kassert_eq!(gate.active_count(), 1);

            // Releasing outer lets the closer finish draining.
            drop(outer);
            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || closed_ok.load(Ordering::Acquire)));
            kassert!(gate.try_enter().is_none());

            release_closer.store(true, Ordering::Release);
            handle.join();
            kassert!(!gate.is_closed());
            kassert!(gate.try_enter().is_some());
            Ok(())
        }
    );

    crate::ktest!(
        fn snap_gate_depth_zero_blocks_while_closed_and_resumes() {
            let gate = SnapGate::new();
            let closed = gate.close_with_timeout(WAIT_NS).map_err(|_| "close")?;

            let entered = Arc::new(AtomicBool::new(false));
            let g = Arc::clone(&gate);
            let e = Arc::clone(&entered);
            let waiter = sched::spawn("gate-waiter", move || {
                if let Ok(_guard) = g.enter() {
                    e.store(true, Ordering::Release);
                }
            })
            .map_err(|_| "spawn waiter")?;

            // Wait deterministically until the depth-0 entrant blocks in wait_open.
            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || gate.open_waiters() == 1));
            kassert!(!entered.load(Ordering::Acquire));

            drop(closed);
            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || entered.load(Ordering::Acquire)));
            waiter.join();
            kassert_eq!(gate.active_count(), 0);
            Ok(())
        }
    );

    crate::ktest!(
        fn snap_gate_killable_waits_return_eintr() {
            let gate = SnapGate::new();
            let closed = gate.close_with_timeout(WAIT_NS).map_err(|_| "close")?;

            // 1. SIGKILL a depth-0 entrant waiting in enter() -> VfsError::Intr.
            let g1 = Arc::clone(&gate);
            spawn_waiter_and_kill("gate-kill-ent", move || g1.enter(), || gate.open_waiters() == 1)?;

            // 2. SIGKILL a second closer waiting in acquire_closer -> VfsError::Intr.
            let g2 = Arc::clone(&gate);
            spawn_waiter_and_kill(
                "gate-kill-cls",
                move || g2.close_with_timeout(WAIT_NS),
                || gate.closer_waiters() == 1,
            )?;

            drop(closed);
            kassert!(!gate.is_closed());
            Ok(())
        }
    );

    crate::ktest!(
        fn snap_gate_closer_killed_while_draining_reopens_gate() {
            let gate = SnapGate::new();
            let holder = gate.enter().map_err(|_| "holder enter")?;
            kassert_eq!(gate.active_count(), 1);

            // Spawn a closer that blocks draining `holder`, then SIGKILL it.
            let g = Arc::clone(&gate);
            spawn_waiter_and_kill(
                "gate-kill-drn",
                move || g.close_with_timeout(WAIT_NS),
                || gate.is_closed() && gate.drain_waiters() == 1,
            )?;

            // Gate must have reopened and released the closer lock (kills dropping
            // `reopen_and_release_closer()` in the `Wake::Interrupted` arm).
            kassert!(!gate.is_closed());
            drop(holder);
            kassert_eq!(gate.active_count(), 0);
            let fresh = gate.close_with_timeout(WAIT_NS).map_err(|_| "fresh close after killed drain")?;
            kassert!(gate.is_closed());
            drop(fresh);
            kassert!(!gate.is_closed());
            Ok(())
        }
    );

    crate::ktest!(
        fn snap_gate_two_closers_take_turns() {
            let gate = SnapGate::new();
            let first = gate.close_with_timeout(WAIT_NS).map_err(|_| "first close")?;

            let second_got = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));

            let g = Arc::clone(&gate);
            let got = Arc::clone(&second_got);
            let rel = Arc::clone(&release);
            let h = sched::spawn("gate-closer-2", move || {
                if let Ok(tok) = g.close_with_timeout(WAIT_NS) {
                    got.store(true, Ordering::Release);
                    while !rel.load(Ordering::Acquire) {
                        sched::yield_now();
                    }
                    drop(tok);
                }
            })
            .map_err(|_| "spawn closer 2")?;

            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || gate.closer_waiters() == 1));
            kassert!(!second_got.load(Ordering::Acquire));

            drop(first);
            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || second_got.load(Ordering::Acquire)));
            release.store(true, Ordering::Release);
            h.join();
            kassert!(!gate.is_closed());
            Ok(())
        }
    );

    crate::ktest!(
        fn snap_gate_closer_ebusy_timeout_reopens_gate() {
            let gate = SnapGate::new();
            let entered = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));

            let g = Arc::clone(&gate);
            let e = Arc::clone(&entered);
            let rel = Arc::clone(&release);
            let holder = sched::spawn("gate-holder", move || {
                let _guard = g.enter().expect("holder enter");
                e.store(true, Ordering::Release);
                while !rel.load(Ordering::Acquire) {
                    sched::yield_now();
                }
            })
            .map_err(|_| "spawn holder")?;

            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || entered.load(Ordering::Acquire)));

            // Short injected deadline (20 ms) must return EBUSY and reopen the gate.
            kassert_eq!(gate.close_with_timeout(20_000_000).err(), Some(VfsError::Busy));
            kassert!(!gate.is_closed());
            kassert!(gate.try_enter().is_some());

            release.store(true, Ordering::Release);
            holder.join();
            kassert_eq!(gate.active_count(), 0);
            Ok(())
        }
    );

    crate::ktest!(
        fn snap_gate_out_of_order_guard_drop_keeps_thread_active_until_last() {
            let gate = SnapGate::new();
            let first = gate.enter().map_err(|_| "first enter")?;
            kassert_eq!(gate.active_count(), 1);
            kassert_eq!(gate.current_thread_depth(), 1);

            let second = gate.enter().map_err(|_| "second enter")?;
            kassert_eq!(gate.active_count(), 1);
            kassert_eq!(gate.current_thread_depth(), 2);

            let closed_ok = Arc::new(AtomicBool::new(false));
            let g = Arc::clone(&gate);
            let ok_flag = Arc::clone(&closed_ok);
            let closer = sched::spawn("gate-ooo-cls", move || {
                if let Ok(tok) = g.close_with_timeout(WAIT_NS) {
                    // Closer's nested guards g and h dropped in BOTH orders
                    // (FIFO: g then h; LIFO: h then g) before GateClosed must
                    // leave active == 0 and depth == 1 until GateClosed drops.
                    let c1 = g.enter().expect("closer nested g1");
                    let c2 = g.enter().expect("closer nested h1");
                    assert_eq!(g.active_count(), 0);
                    assert_eq!(g.current_thread_depth(), 3);
                    drop(c1);
                    drop(c2);
                    assert_eq!(g.active_count(), 0);
                    assert_eq!(g.current_thread_depth(), 1);

                    let c3 = g.enter().expect("closer nested g2");
                    let c4 = g.enter().expect("closer nested h2");
                    drop(c4);
                    drop(c3);
                    assert_eq!(g.active_count(), 0);
                    assert_eq!(g.current_thread_depth(), 1);
                    drop(tok);
                    assert_eq!(g.current_thread_depth(), 0);

                    // After GateClosed drops, the same thread taking g and h
                    // is now counted in `active` and drains cleanly in both orders.
                    let g1 = g.enter().expect("post-close g1");
                    let h1 = g.enter().expect("post-close h1");
                    assert_eq!(g.active_count(), 1);
                    drop(g1);
                    assert_eq!(g.active_count(), 1);
                    drop(h1);
                    assert_eq!(g.active_count(), 0);

                    let g2 = g.enter().expect("post-close g2");
                    let h2 = g.enter().expect("post-close h2");
                    assert_eq!(g.active_count(), 1);
                    drop(h2);
                    assert_eq!(g.active_count(), 1);
                    drop(g2);
                    assert_eq!(g.active_count(), 0);
                    assert_eq!(g.current_thread_depth(), 0);

                    ok_flag.store(true, Ordering::Release);
                }
            })
            .map_err(|_| "spawn closer")?;

            // Wait deterministically until the closer is draining this thread.
            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || {
                gate.is_closed() && gate.drain_waiters() == 1
            }));
            kassert!(!closed_ok.load(Ordering::Acquire));

            // Dropping the first-acquired guard before the nested guard must
            // neither panic nor decrement `active` while depth > 0.
            drop(first);
            kassert_eq!(gate.active_count(), 1);
            kassert_eq!(gate.current_thread_depth(), 1);
            kassert!(!closed_ok.load(Ordering::Acquire));

            // Nested re-entry still passes while closed; drop `second` before `third`.
            let third = gate.try_enter().ok_or("nested try_enter while closed")?;
            kassert_eq!(gate.active_count(), 1);
            kassert_eq!(gate.current_thread_depth(), 2);
            drop(second);
            kassert_eq!(gate.active_count(), 1);
            kassert_eq!(gate.current_thread_depth(), 1);
            kassert!(!closed_ok.load(Ordering::Acquire));

            // Dropping the last guard drains the thread and unblocks the closer.
            drop(third);
            closer.join();
            kassert!(closed_ok.load(Ordering::Acquire));
            kassert_eq!(gate.active_count(), 0);
            kassert_eq!(gate.current_thread_depth(), 0);
            kassert!(!gate.is_closed());
            Ok(())
        }
    );
}
