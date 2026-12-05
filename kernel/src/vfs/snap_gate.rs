//! Per-volume snapshot admission gate (`ARCHITECTURE.md` section 8, N1; #655).
//!
//! Outside section 9's lock order: entered at the top of ext4 VFS entry points
//! with at most Lock 0 held (never Locks 1–10); the fault path calls
//! [`SnapGate::try_enter`] under Lock 1 and, when closed, drops Lock 1, calls
//! [`SnapGate::wait_open`] with no lock held, and returns `FaultResult::Retry`.
//!
//! Closer threads take turns through the per-volume closer lock, wait killably
//! with no lock held for active operations to drain to zero (giving up with
//! `EBUSY` after 10 s), and hold a non-`Clone` [`GateClosed`] token whose drop
//! reopens the gate.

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
    closer_held: SpinLock<bool>,
    closer_atomic: AtomicBool,
    closer_wait: WaitQueue,
    inner: SpinLock<GateState>,
    closed: AtomicBool,
    active: AtomicUsize,
    open_wait: WaitQueue,
    drain_wait: WaitQueue,
}

impl SnapGate {
    /// Create an open snap gate with a unique per-volume id.
    pub fn new() -> Arc<Self> {
        let id = NEXT_GATE_ID.fetch_add(1, Ordering::Relaxed);
        assert!(id != 0 && id < (1u64 << 48), "snap gate id overflow");
        Arc::new(Self {
            id,
            closer_held: SpinLock::new(false),
            closer_atomic: AtomicBool::new(false),
            closer_wait: WaitQueue::new(),
            inner: SpinLock::new(GateState { closed: false, active: 0 }),
            closed: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            open_wait: WaitQueue::new(),
            drain_wait: WaitQueue::new(),
        })
    }

    /// Enter the gate at the top of an ext4 operation.
    ///
    /// Nested entries (depth > 0 on this thread, including the closer thread's
    /// own `sync` and copies) pass immediately without waiting. A depth-0 entry
    /// waits killably (`SIGKILL` only) while the gate is closed, returning
    /// `Err(VfsError::Intr)` if killed.
    pub fn enter(self: &Arc<Self>) -> Result<GateGuard, VfsError> {
        if sched::snap_gate_depth(self.id) > 0 {
            sched::inc_snap_gate_depth(self.id);
            return Ok(GateGuard { gate: Arc::clone(self), counted: false });
        }
        loop {
            {
                let mut s = self.inner.lock();
                if !s.closed {
                    s.active += 1;
                    self.active.store(s.active, Ordering::SeqCst);
                    drop(s);
                    sched::inc_snap_gate_depth(self.id);
                    return Ok(GateGuard { gate: Arc::clone(self), counted: true });
                }
            }
            match self.open_wait.wait_killable(None, || !self.closed.load(Ordering::SeqCst)) {
                Wake::Woken | Wake::TimedOut => {}
                Wake::Interrupted => return Err(VfsError::Intr),
            }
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
            match self.open_wait.wait_killable(None, || !self.closed.load(Ordering::SeqCst)) {
                Wake::Woken | Wake::TimedOut => {}
                Wake::Interrupted => return Err(VfsError::Intr),
            }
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

    fn acquire_closer(&self) -> Result<(), VfsError> {
        loop {
            {
                let mut held = self.closer_held.lock();
                if !*held {
                    *held = true;
                    self.closer_atomic.store(true, Ordering::SeqCst);
                    return Ok(());
                }
            }
            match self.closer_wait.wait_killable(None, || !self.closer_atomic.load(Ordering::SeqCst)) {
                Wake::Woken | Wake::TimedOut => {}
                Wake::Interrupted => return Err(VfsError::Intr),
            }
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
        {
            let mut held = self.closer_held.lock();
            *held = false;
            self.closer_atomic.store(false, Ordering::SeqCst);
        }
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

#[cfg(feature = "ktest")]
mod tests {
    use super::*;
    use crate::{kassert, kassert_eq};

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
                if let Ok(tok) = g.close_with_timeout(2_000_000_000) {
                    // Closer's own nested enter must pass while holding GateClosed.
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

            // Wait until closer has marked the gate closed and is draining.
            let wait_deadline = time::now_ns() + 2_000_000_000;
            while !gate.is_closed() && time::now_ns() < wait_deadline {
                sched::yield_now();
            }
            kassert!(closing.load(Ordering::Acquire));
            kassert!(gate.is_closed());
            kassert!(!closed_ok.load(Ordering::Acquire));

            // Nested enter and try_enter on this thread (already at depth 1) must pass!
            let inner1 = gate.enter().map_err(|_| "nested enter while closed")?;
            let inner2 = gate.try_enter().ok_or("nested try_enter while closed")?;
            kassert_eq!(gate.active_count(), 1);
            drop(inner2);
            drop(inner1);
            kassert_eq!(gate.active_count(), 1);

            // Releasing outer lets the closer finish draining.
            drop(outer);
            let drain_deadline = time::now_ns() + 2_000_000_000;
            while !closed_ok.load(Ordering::Acquire) && time::now_ns() < drain_deadline {
                sched::yield_now();
            }
            kassert!(closed_ok.load(Ordering::Acquire));
            // Now at depth 0 while closed, try_enter must return None.
            kassert!(gate.try_enter().is_none());

            release_closer.store(true, Ordering::Release);
            handle.join();
            kassert!(!gate.is_closed());
            kassert!(gate.try_enter().is_some());
            Ok(())
        }
    );

    crate::ktest!(
        fn snap_gate_two_closers_take_turns() {
            let gate = SnapGate::new();
            let first = gate.close_with_timeout(2_000_000_000).map_err(|_| "first close")?;

            let started = Arc::new(AtomicBool::new(false));
            let second_got = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));

            let g = Arc::clone(&gate);
            let s = Arc::clone(&started);
            let got = Arc::clone(&second_got);
            let rel = Arc::clone(&release);
            let h = sched::spawn("gate-closer-2", move || {
                s.store(true, Ordering::Release);
                if let Ok(tok) = g.close_with_timeout(2_000_000_000) {
                    got.store(true, Ordering::Release);
                    while !rel.load(Ordering::Acquire) {
                        sched::yield_now();
                    }
                    drop(tok);
                }
            })
            .map_err(|_| "spawn closer 2")?;

            let start_deadline = time::now_ns() + 1_000_000_000;
            while !started.load(Ordering::Acquire) && time::now_ns() < start_deadline {
                sched::yield_now();
            }
            time::sleep(20_000_000);
            // Closer 2 must wait while Closer 1 holds GateClosed.
            kassert!(!second_got.load(Ordering::Acquire));

            drop(first);
            let turn_deadline = time::now_ns() + 2_000_000_000;
            while !second_got.load(Ordering::Acquire) && time::now_ns() < turn_deadline {
                sched::yield_now();
            }
            kassert!(second_got.load(Ordering::Acquire));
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

            let deadline = time::now_ns() + 1_000_000_000;
            while !entered.load(Ordering::Acquire) && time::now_ns() < deadline {
                sched::yield_now();
            }
            kassert!(entered.load(Ordering::Acquire));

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
