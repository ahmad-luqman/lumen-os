//! Per-volume snapshot admission gate (`ARCHITECTURE.md` section 8, N1; #655).
//!
//! Outside section 9's lock order (Lock 0a): entered at the top of ext4 VFS
//! entry points with at most Lock 0 held (never Locks 1–10, except the ELF
//! loader's documented Lock-1 read of a fresh unshared space); the fault path
//! calls [`SnapGate::try_enter`] under Lock 1 and, when closed, drops Lock 1,
//! calls [`SnapGate::wait_open`] with no lock held, and returns
//! `FaultResult::Retry`.
//!
//! Closer threads take turns through a per-volume sleeping closer lock
//! (`AtomicBool` + `WaitQueue`), wait killably with no lock held for active
//! operations to drain to zero (giving up with `EBUSY` after 10 s), and hold a
//! non-`Clone` [`GateClosed`] token whose drop reopens the gate.

use alloc::sync::Arc;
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
            sched::inc_snap_gate_depth(self.id);
            return Some(GateGuard { gate: Arc::clone(self), counted: false });
        }
        let mut s = self.inner.lock();
        if !s.closed {
            s.active += 1;
            self.active.store(s.active, Ordering::SeqCst);
            drop(s);
            sched::inc_snap_gate_depth(self.id);
            Some(GateGuard { gate: Arc::clone(self), counted: true })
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
        debug_assert_eq!(sched::snap_gate_depth(self.id), 0, "snap gate closed by a thread already inside the gate");
        self.acquire_closer()?;

        {
            let mut s = self.inner.lock();
            s.closed = true;
            self.closed.store(true, Ordering::SeqCst);
        }
        // Closer holds a depth-1 token (uncounted in `active`) so its own
        // `sync` and copies pass while `active` drains to 0.
        sched::inc_snap_gate_depth(self.id);

        let deadline = time::now_ns().saturating_add(timeout_ns);
        loop {
            if self.active.load(Ordering::SeqCst) == 0 {
                return Ok(GateClosed { gate: Arc::clone(self) });
            }
            match self.drain_wait.wait_killable(Some(deadline), || self.active.load(Ordering::SeqCst) == 0) {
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
        let rem = sched::dec_snap_gate_depth(self.id);
        debug_assert_eq!(rem, 0, "closer dropped GateClosed with nested depth {rem}");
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
pub struct GateGuard {
    gate: Arc<SnapGate>,
    counted: bool,
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        let rem = sched::dec_snap_gate_depth(self.gate.id);
        if self.counted {
            debug_assert_eq!(rem, 0, "counted GateGuard dropped with remaining depth {rem}");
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

/// Spawn a ktest thread that closes `gate`, waits until the gate is closed and
/// drained, and holds `GateClosed` until the returned release flag is set true.
#[cfg(feature = "ktest")]
pub(crate) fn close_on_thread(
    gate: &Arc<SnapGate>,
    name: &'static str,
) -> Result<(sched::JoinHandle, Arc<AtomicBool>), &'static str> {
    let closed_ready = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let g = Arc::clone(gate);
    let ready = Arc::clone(&closed_ready);
    let rel = Arc::clone(&release);
    let handle = sched::spawn(name, move || {
        if let Ok(tok) = g.close_with_timeout(2_000_000_000) {
            ready.store(true, Ordering::Release);
            while !rel.load(Ordering::Acquire) {
                sched::yield_now();
            }
            drop(tok);
        }
    })
    .map_err(|_| "spawn closer")?;
    if !crate::smp::spin_until(time::now_ns() + 2_000_000_000, || closed_ready.load(Ordering::Acquire)) {
        release.store(true, Ordering::Release);
        handle.join();
        return Err("closer did not close gate");
    }
    Ok((handle, release))
}

#[cfg(feature = "ktest")]
mod tests {
    use super::*;
    use crate::{kassert, kassert_eq};

    const WAIT_NS: u64 = 2_000_000_000;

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
            let target_thread: Arc<SpinLock<Option<Arc<sched::Thread>>>> = Arc::new(SpinLock::new(None));
            let result_code = Arc::new(AtomicUsize::new(0));
            let g = Arc::clone(&gate);
            let tt = Arc::clone(&target_thread);
            let rc = Arc::clone(&result_code);
            let h1 = sched::spawn("gate-kill-ent", move || {
                *tt.lock() = sched::current();
                let code = match g.enter() {
                    Err(VfsError::Intr) => 1,
                    Ok(_) => 2,
                    Err(_) => 3,
                };
                rc.store(code, Ordering::Release);
            })
            .map_err(|_| "spawn entrant")?;

            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || {
                gate.open_waiters() == 1 && target_thread.lock().is_some()
            }));
            let t1 = target_thread.lock().clone().ok_or("missing thread")?;
            t1.set_fatal_pending();
            sched::kick(&t1);
            h1.join();
            kassert_eq!(result_code.load(Ordering::Acquire), 1);

            // 2. SIGKILL a second closer waiting in acquire_closer -> VfsError::Intr.
            let closer_thread: Arc<SpinLock<Option<Arc<sched::Thread>>>> = Arc::new(SpinLock::new(None));
            let closer_code = Arc::new(AtomicUsize::new(0));
            let g2 = Arc::clone(&gate);
            let ct = Arc::clone(&closer_thread);
            let cc = Arc::clone(&closer_code);
            let h2 = sched::spawn("gate-kill-cls", move || {
                *ct.lock() = sched::current();
                let code = match g2.close_with_timeout(WAIT_NS) {
                    Err(VfsError::Intr) => 1,
                    Ok(_) => 2,
                    Err(_) => 3,
                };
                cc.store(code, Ordering::Release);
            })
            .map_err(|_| "spawn closer")?;

            kassert!(crate::smp::spin_until(time::now_ns() + WAIT_NS, || {
                gate.closer_waiters() == 1 && closer_thread.lock().is_some()
            }));
            let t2 = closer_thread.lock().clone().ok_or("missing closer thread")?;
            t2.set_fatal_pending();
            sched::kick(&t2);
            h2.join();
            kassert_eq!(closer_code.load(Ordering::Acquire), 1);

            drop(closed);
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
}
