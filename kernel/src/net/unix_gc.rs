//! `AF_UNIX` `SCM_RIGHTS` in-flight registry, cap, deferred release, and
//! cycle collector (M9 C2, #479; ARCHITECTURE sections 8, 9, and 10).
//!
//! Tracks every [`InFlightFile`] queued inside an `AF_UNIX` socket:
//! - **In-flight cap (`too_many_unix_fds`, Linux v6.12 `net/unix/af_unix.c:1836-1843`,
//!   `unix_attach_fds` `net/unix/af_unix.c:1845-1856`):**
//!   `TOTAL_INFLIGHT` counts every queued descriptor (of any file kind).
//!   The limit counts the sender's real uid across sockets, with
//!   `CAP_SYS_ADMIN`/`CAP_SYS_RESOURCE` exemptions,
//!   checked in `sendmsg` before socket locks, running one synchronous
//!   collection before refusing with `-ETOOMANYREFS` if the user's count still
//!   exceeds soft `RLIMIT_NOFILE`.
//! - **Non-recursive deferred release:** closing or purging an `AF_UNIX` socket
//!   moves drained `InFlightFile`s onto the current thread's [`DeferredRelease`]
//!   list (`sched::Thread::deferred_release`). Only the outermost release drops
//!   entries one at a time outside every lock; inner releases only append, so
//!   deep chains unwind iteratively on a 64 KiB kernel stack.
//! - **Cycle collector (`UNIX_GC`, level 00c):** mark-and-sweep with Linux's
//!   `unix_vertex_dead` rule (`KernelFile::end_refs() == inflight_count`).
//!   Takes one Lock 0 queue lock at a time, never allocates under the level-10c
//!   `UNIX_INFLIGHT` spinlock, re-checks `gc_seq` before purging (preventing
//!   CVE-2021-0920) with a bounded restart cap and an exclusive final walk
//!   through the writer-preferring queue gate (#514), and drops
//!   purged rights through the deferred-release list after releasing `UNIX_GC`.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use crate::linux::errno;
use crate::linux::process::{self, KernelFile};
use crate::net::sock::InFlightFile;
use crate::net::unix::{PurgeBatch, UnixSocket};
use crate::sched;
use crate::sync::{SleepMutex, SleepMutexGuard, SpinLock};

/// Per-real-uid counters; the weak registry never retains an inactive user's counter.
/// This sleeping leaf is acquired only before socket locks and UNIX_INFLIGHT.
static USER_INFLIGHT: SleepMutex<Vec<(u32, Weak<AtomicUsize>)>> = SleepMutex::new(Vec::new());
pub(super) fn user_counter(uid: u32) -> Arc<AtomicUsize> {
    let mut users = USER_INFLIGHT.lock();
    users.retain(|(_, count)| count.strong_count() != 0);
    if let Some(count) = users.iter().find(|(id, _)| *id == uid).and_then(|(_, count)| count.upgrade()) {
        return count;
    }
    let count = Arc::new(AtomicUsize::new(0));
    users.push((uid, Arc::downgrade(&count)));
    count
}

/// Writer-preferring admission gate above every AF_UNIX Lock 0. Only the
/// collector (serialized by UNIX_GC) closes admission. Existing operations
/// drain, and subsequent operations sleep without holding a queue lock.
static UNIX_GC_GATE: AtomicUsize = AtomicUsize::new(0);
static GATE_WAITERS: sched::WaitQueue = sched::WaitQueue::new();
const GATE_CLOSED: usize = 1 << (usize::BITS - 1);

pub(crate) fn assert_no_admission() {
    if let Some(thread) = sched::current() {
        assert!(
            thread.unix_admitted.load(Ordering::Relaxed) == 0,
            "nested unix admission, collection or socket wait under admission"
        );
    }
}

struct QueueAdmission(Arc<sched::Thread>, bool);

/// Admission held before a splice takes its pipe lock. Queue operations borrow
/// it one at a time; readiness waits still assert that all admission is gone.
pub(crate) struct SpliceAdmission(QueueAdmission);

impl SpliceAdmission {
    pub(crate) fn enter() -> Self {
        assert_no_admission();
        let admission = QueueAdmission::enter();
        admission.0.unix_admitted.store(2, Ordering::Relaxed);
        Self(admission)
    }
}

impl Drop for SpliceAdmission {
    fn drop(&mut self) {
        assert_eq!(self.0.0.unix_admitted.load(Ordering::Relaxed), 2);
    }
}

impl QueueAdmission {
    fn try_enter() -> Option<Self> {
        let thread = sched::current().expect("unix admission requires a thread");
        let state = thread.unix_admitted.load(Ordering::Relaxed);
        assert!(state == 0 || state == 2, "nested unix queue admission");
        if state == 2 {
            thread.unix_admitted.store(3, Ordering::Relaxed);
            return Some(Self(thread, true));
        }
        assert!(!thread.unix_frozen_collector.load(Ordering::Relaxed), "frozen unix collector cannot take admission");
        UNIX_GC_GATE
            .try_update(Ordering::Acquire, Ordering::Relaxed, |n| {
                if n & GATE_CLOSED != 0 {
                    None
                } else {
                    assert!(n < GATE_CLOSED - 1, "unix queue admission overflow");
                    Some(n + 1)
                }
            })
            .ok()?;
        thread.unix_admitted.store(1, Ordering::Relaxed);
        Some(Self(thread, false))
    }

    fn enter() -> Self {
        assert_eq!(crate::arch::irq::depth(), 0, "unix gate acquired under SpinLock");
        loop {
            if let Some(guard) = Self::try_enter() {
                return guard;
            }
            GATE_WAITERS.wait_until(|| UNIX_GC_GATE.load(Ordering::Acquire) & GATE_CLOSED == 0);
        }
    }
}

impl Drop for QueueAdmission {
    fn drop(&mut self) {
        if self.1 {
            assert_eq!(self.0.unix_admitted.swap(2, Ordering::Relaxed), 3);
            return;
        }
        self.0.unix_admitted.store(0, Ordering::Relaxed);
        if UNIX_GC_GATE.fetch_sub(1, Ordering::Release) == GATE_CLOSED + 1 {
            GATE_WAITERS.wake_all();
        }
    }
}

/// Proof that the collector mutex remains held. Only this module constructs it.
pub(super) struct GcHeld<'a> {
    _guard: SleepMutexGuard<'a, ()>,
}

impl GcHeld<'static> {
    fn lock() -> Self {
        Self { _guard: UNIX_GC.lock() }
    }
}

struct FrozenQueues<'a>(PhantomData<&'a GcHeld<'a>>);

impl<'a> FrozenQueues<'a> {
    /// Caller holds UNIX_GC, with no queue lock or shared admission held.
    fn acquire(_held: &'a GcHeld<'a>) -> Self {
        assert_no_admission();
        let thread = sched::current().expect("unix freeze requires a thread");
        assert!(!thread.unix_frozen_collector.swap(true, Ordering::Relaxed), "nested unix freeze");
        let previous = UNIX_GC_GATE.fetch_or(GATE_CLOSED, Ordering::AcqRel);
        assert_eq!(previous & GATE_CLOSED, 0, "collectors must serialize on UNIX_GC");
        // Fast path skips the wait-queue lock when no readers need draining.
        if previous != 0 {
            GATE_WAITERS.wait_until(|| UNIX_GC_GATE.load(Ordering::Acquire) == GATE_CLOSED);
        }
        #[cfg(feature = "ktest")]
        gc_hook::fire_after_freeze();
        Self(PhantomData)
    }
}

impl Drop for FrozenQueues<'_> {
    fn drop(&mut self) {
        sched::current().expect("unix freeze requires a thread").unix_frozen_collector.store(false, Ordering::Relaxed);
        assert_eq!(UNIX_GC_GATE.swap(0, Ordering::Release), GATE_CLOSED);
        GATE_WAITERS.wake_all();
    }
}

/// AF_UNIX queue mutex whose ordinary acquisitions participate in the GC
/// admission gate. The shared gate is released after the queue lock, before
/// the caller can wait for readiness, notify, or release detached rights.
pub(super) struct GcQueue<T>(SleepMutex<T>);

impl<T> GcQueue<T> {
    pub(super) const fn new(value: T) -> Self {
        Self(SleepMutex::new(value))
    }

    pub(super) fn lock(&self) -> GcQueueGuard<'_, T> {
        let admission = QueueAdmission::enter();
        GcQueueGuard { inner: self.0.lock(), _admission: admission }
    }

    /// Collector-only queue access: UNIX_GC serializes these walks, and the
    /// final walk already owns the gate exclusively. Never use for I/O.
    pub(super) fn gc_lock<'a>(&'a self, _held: &'a GcHeld<'_>) -> SleepMutexGuard<'a, T> {
        self.0.lock()
    }

    pub(super) fn get_mut(&mut self) -> &mut T {
        self.0.get_mut()
    }

    /// Probes Lock 0 directly without taking gate admission; for ktest probes only.
    #[cfg(feature = "ktest")]
    pub(super) fn lock0_is_free(&self) -> bool {
        self.0.try_lock().is_some()
    }

    /// Returns None under a closed GC gate even when Lock 0 itself is free.
    #[cfg(feature = "ktest")]
    pub(super) fn try_lock(&self) -> Option<GcQueueGuard<'_, T>> {
        let admission = QueueAdmission::try_enter()?;
        Some(GcQueueGuard { inner: self.0.try_lock()?, _admission: admission })
    }
}

pub(super) struct GcQueueGuard<'a, T> {
    // Fields drop in declaration order: release Lock 0 before admission.
    inner: SleepMutexGuard<'a, T>,
    _admission: QueueAdmission,
}

impl<T> core::ops::Deref for GcQueueGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> core::ops::DerefMut for GcQueueGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

/// Sentinel slot value when an `AF_UNIX` socket has no descriptors in flight.
const NO_SLOT: usize = usize::MAX;

/// Optimistic restart budget per pass; exhaustion forces an exclusive walk.
const MAX_GC_RESTARTS: usize = 4;
/// Independent outer rerun budget per caller, bounding total completed passes.
const MAX_GC_RERUNS: usize = 4;

/// Opaque `UNIX_INFLIGHT` registry slot index stored on [`UnixSocket`].
/// Only `unix_gc` can read or write it, and only while holding [`UNIX_INFLIGHT`].
pub(super) struct GcSlot(AtomicUsize);

impl GcSlot {
    /// Construct an unregistered slot (`NO_SLOT`).
    pub(super) const fn new() -> Self {
        Self(AtomicUsize::new(NO_SLOT))
    }

    fn load(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    fn store(&self, slot: usize) {
        self.0.store(slot, Ordering::Relaxed);
    }
}

/// Total `InFlightFile`s currently queued across all `AF_UNIX` sockets (every
/// file kind: pipes, regular files, sockets, anonymous inodes). Checked by
/// [`check_inflight_cap`] against soft `RLIMIT_NOFILE`.
static TOTAL_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Total `AF_UNIX`-socket `InFlightFile`s currently queued (sum of active
/// entries' `count` in [`UNIX_INFLIGHT`]). Fast-path check for whether a GC
/// cycle can exist.
static UNIX_INFLIGHT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Number of distinct `AF_UNIX` sockets currently registered in [`UNIX_INFLIGHT`].
static ACTIVE_UNIX_SOCKETS: AtomicUsize = AtomicUsize::new(0);

/// Global collector mutex (ARCHITECTURE section 9, level 00c). Never held with
/// `EPOLL_LOOPS` (00a) or `Epoll::mtx` (00b), and released before dropping any
/// purged `InFlightFile`.
static UNIX_GC: SleepMutex<()> = SleepMutex::new(());

/// Non-blocking collection state machine:
/// - `GC_IDLE`: no collection running and no deferred work pending.
/// - `GC_PENDING`: no collection running, but an earlier deferred rerun or
///   concurrent request left pending work for the next trigger.
/// - `GC_RUNNING`: a collection run owns the loop.
/// - `GC_RERUN`: another request arrived mid-run; the owner will loop again
///   (or preserve it as `GC_PENDING` if outer reruns are exhausted).
const GC_IDLE: u8 = 0;
const GC_PENDING: u8 = 1;
const GC_RUNNING: u8 = 2;
const GC_RERUN: u8 = 3;

static GC_STATE: AtomicU8 = AtomicU8::new(GC_IDLE);

struct InFlightEntry {
    file_id: u64,
    file: Weak<KernelFile>,
    count: u32,
}

struct InFlightRegistry {
    slots: Vec<Option<InFlightEntry>>,
    free: Vec<usize>,
    total_fds: usize,
    unix_fds: usize,
    active_unix: usize,
    gc_seq: u64,
}

impl InFlightRegistry {
    const fn new() -> Self {
        Self { slots: Vec::new(), free: Vec::new(), total_fds: 0, unix_fds: 0, active_unix: 0, gc_seq: 0 }
    }

    fn bump_seq(&mut self) {
        self.gc_seq = self.gc_seq.wrapping_add(1);
    }

    fn free_slot_capacity(&self) -> usize {
        self.free.len() + (self.slots.capacity() - self.slots.len())
    }

    fn publish_counts(&self) {
        TOTAL_INFLIGHT.store(self.total_fds, Ordering::Release);
        UNIX_INFLIGHT_COUNT.store(self.unix_fds, Ordering::Release);
        ACTIVE_UNIX_SOCKETS.store(self.active_unix, Ordering::Release);
    }

    fn register_one(&mut self, file: &InFlightFile) -> bool {
        file.queued_for_user(true);
        self.total_fds += 1;
        let kf = file.file();
        let Some(unix) = kf.sock().and_then(|s| s.as_unix()) else {
            return false;
        };
        self.unix_fds += 1;
        let slot = unix.gc_slot().load();
        if slot != NO_SLOT {
            let entry = self.slots[slot].as_mut().expect("registered gc_slot present");
            assert_eq!(entry.file_id, kf.id(), "UNIX_INFLIGHT register slot file_id mismatch");
            entry.count += 1;
            return true;
        }
        let idx = if let Some(idx) = self.free.pop() {
            debug_assert!(self.slots[idx].is_none());
            self.slots[idx] = Some(InFlightEntry { file_id: kf.id(), file: file.downgrade(), count: 1 });
            idx
        } else {
            debug_assert!(self.slots.len() < self.slots.capacity());
            let idx = self.slots.len();
            self.slots.push(Some(InFlightEntry { file_id: kf.id(), file: file.downgrade(), count: 1 }));
            idx
        };
        unix.gc_slot().store(idx);
        self.active_unix += 1;
        true
    }

    fn unregister_one(&mut self, file: &InFlightFile) -> bool {
        file.queued_for_user(false);
        debug_assert!(self.total_fds > 0, "UNIX_INFLIGHT total_fds underflow");
        self.total_fds -= 1;
        let kf = file.file();
        let Some(unix) = kf.sock().and_then(|s| s.as_unix()) else {
            return false;
        };
        debug_assert!(self.unix_fds > 0, "UNIX_INFLIGHT unix_fds underflow");
        self.unix_fds -= 1;
        let slot = unix.gc_slot().load();
        assert_ne!(slot, NO_SLOT, "unregistering uncounted unix socket");
        let entry = self.slots[slot].as_mut().expect("registered gc_slot present");
        assert_eq!(entry.file_id, kf.id(), "UNIX_INFLIGHT unregister slot file_id mismatch");
        debug_assert!(entry.count > 0);
        entry.count -= 1;
        if entry.count == 0 {
            unix.gc_slot().store(NO_SLOT);
            // `file` still owns a strong `Arc<KernelFile>`, so dropping the
            // entry's `Weak<KernelFile>` only decrements the weak count and
            // cannot deallocate under the spinlock.
            let _removed = self.slots[slot].take();
            debug_assert!(self.free.len() < self.free.capacity());
            self.free.push(slot);
            self.active_unix -= 1;
        }
        true
    }

    fn shrink_if_empty(&mut self) -> Option<OldRegistryStorage> {
        if self.active_unix == 0 && (self.slots.capacity() > 0 || self.free.capacity() > 0) {
            Some(OldRegistryStorage {
                _slots: core::mem::take(&mut self.slots),
                _free: core::mem::take(&mut self.free),
            })
        } else {
            None
        }
    }
}

/// Level-10c leaf spinlock guarding the in-flight unix socket counts and
/// `gc_seq` (ARCHITECTURE sections 9 and 10). Never allocates under this lock.
static UNIX_INFLIGHT: SpinLock<InFlightRegistry> = SpinLock::new(InFlightRegistry::new());

/// Detached registry buffers returned to be dropped outside [`UNIX_INFLIGHT`]
/// so no deallocation occurs under the spinlock.
#[must_use]
pub(super) struct OldRegistryStorage {
    _slots: Vec<Option<InFlightEntry>>,
    _free: Vec<usize>,
}

/// Per-thread deferred `SCM_RIGHTS` release list stored on [`sched::Thread`].
///
/// Always empty with 0 heap capacity when idle.
pub(crate) struct DeferredRelease {
    files: Vec<InFlightFile>,
    draining: bool,
    gc_requested: bool,
}

impl DeferredRelease {
    /// Construct an empty, non-allocating deferred-release state.
    pub const fn new() -> Self {
        Self { files: Vec::new(), draining: false, gc_requested: false }
    }
}

/// Current total queued `SCM_RIGHTS` descriptors across all `AF_UNIX` sockets.
#[cfg(feature = "ktest")]
pub fn total_inflight() -> usize {
    TOTAL_INFLIGHT.load(Ordering::Acquire)
}

/// Current queued `AF_UNIX`-socket `SCM_RIGHTS` descriptors.
#[cfg(feature = "ktest")]
pub fn unix_inflight() -> usize {
    UNIX_INFLIGHT_COUNT.load(Ordering::Acquire)
}

/// Fast-path check: `true` if at least one `AF_UNIX` socket descriptor is
/// currently queued in flight.
pub fn has_inflight_unix() -> bool {
    UNIX_INFLIGHT_COUNT.load(Ordering::Acquire) > 0
}

/// Fast-path check for sticky GC work deferred to the next trigger.
pub fn has_pending_gc() -> bool {
    GC_STATE.load(Ordering::Acquire) == GC_PENDING
}

/// Count how many `InFlightFile`s in `files` wrap an `AF_UNIX` socket.
pub(super) fn count_unix_files(files: &[InFlightFile]) -> usize {
    files.iter().filter(|f| f.file().sock().is_some_and(|s| s.as_unix().is_some())).count()
}

/// Ensure [`UNIX_INFLIGHT`] has capacity for at least `additional_unix` new
/// unix socket entries without allocating under the spinlock. Call outside
/// Lock 0 and outside `UNIX_INFLIGHT`.
pub(super) fn reserve_inflight(additional_unix: usize) {
    if additional_unix == 0 {
        return;
    }
    let need = {
        let reg = UNIX_INFLIGHT.lock();
        if reg.free_slot_capacity() >= additional_unix && reg.free.capacity() >= reg.slots.capacity() {
            return;
        }
        reg.slots.len().saturating_add(additional_unix).next_power_of_two().max(16)
    };
    grow_inflight(need);
}

/// Grow [`UNIX_INFLIGHT`]'s backing vectors to at least `min_cap`, allocating
/// and freeing strictly outside the spinlock.
pub(super) fn grow_inflight(min_cap: usize) {
    let cap = min_cap.next_power_of_two().max(16);
    let mut new_slots: Vec<Option<InFlightEntry>> = Vec::with_capacity(cap);
    let mut new_free: Vec<usize> = Vec::with_capacity(cap);
    let old = {
        let mut reg = UNIX_INFLIGHT.lock();
        if reg.slots.capacity() >= cap && reg.free.capacity() >= cap {
            OldRegistryStorage { _slots: new_slots, _free: new_free }
        } else {
            new_slots.append(&mut reg.slots);
            new_free.append(&mut reg.free);
            let old_slots = core::mem::replace(&mut reg.slots, new_slots);
            let old_free = core::mem::replace(&mut reg.free, new_free);
            OldRegistryStorage { _slots: old_slots, _free: old_free }
        }
    };
    drop(old);
}

/// Register `files` as newly queued in an `AF_UNIX` receive queue under
/// [`UNIX_INFLIGHT`], bumping `gc_seq` only when at least one `AF_UNIX` socket
/// enters the graph. Performs zero heap allocations under the spinlock;
/// returns `Err(needed_cap)` if capacity must be grown outside Lock 0 first.
pub(super) fn try_register_inflight(files: &[InFlightFile]) -> Result<(), usize> {
    if files.is_empty() {
        return Ok(());
    }
    let n_unix = count_unix_files(files);
    let mut reg = UNIX_INFLIGHT.lock();
    if n_unix > 0 && (reg.free_slot_capacity() < n_unix || reg.free.capacity() < reg.slots.capacity()) {
        let need = reg.slots.len().saturating_add(n_unix).next_power_of_two().max(16);
        return Err(need);
    }
    let mut unix_changed = false;
    for f in files {
        unix_changed |= reg.register_one(f);
    }
    if unix_changed {
        reg.bump_seq();
    }
    reg.publish_counts();
    Ok(())
}

/// Unregister `files` leaving an `AF_UNIX` receive queue under [`UNIX_INFLIGHT`],
/// bumping `gc_seq` only when an `AF_UNIX` socket leaves the graph. Performs
/// zero allocations under the spinlock; drop any returned [`OldRegistryStorage`]
/// outside `UNIX_INFLIGHT`.
pub(super) fn unregister_inflight(files: &[InFlightFile]) -> Option<OldRegistryStorage> {
    if files.is_empty() {
        return None;
    }
    let mut reg = UNIX_INFLIGHT.lock();
    let mut unix_changed = false;
    for f in files {
        unix_changed |= reg.unregister_one(f);
    }
    if unix_changed {
        reg.bump_seq();
    }
    reg.publish_counts();
    reg.shrink_if_empty()
}

/// Unregister a batch of `InFlightFile`s supplied by `visit` (e.g.
/// `for_each_queued_fd`) under one hold of [`UNIX_INFLIGHT`], bumping `gc_seq`
/// only when an `AF_UNIX` socket leaves the graph. Drop any returned
/// [`OldRegistryStorage`] outside `UNIX_INFLIGHT`.
pub(super) fn unregister_inflight_with(
    visit: impl FnOnce(&mut dyn FnMut(&InFlightFile)),
) -> Option<OldRegistryStorage> {
    let mut reg = UNIX_INFLIGHT.lock();
    let mut removed_any = false;
    let mut unix_changed = false;
    visit(&mut |f| {
        unix_changed |= reg.unregister_one(f);
        removed_any = true;
    });
    if unix_changed {
        reg.bump_seq();
    }
    if removed_any {
        reg.publish_counts();
    }
    reg.shrink_if_empty()
}

/// Clone `SCM_RIGHTS` descriptors for `MSG_PEEK` and, if any cloned file is an
/// `AF_UNIX` socket, bump `gc_seq` under [`UNIX_INFLIGHT`] after raising
/// `end_refs` (CVE-2021-0920 guard).
pub(super) fn peek_clone(files: &[InFlightFile]) -> Result<Vec<InFlightFile>, u32> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let mut cloned = Vec::new();
    cloned.try_reserve_exact(files.len()).map_err(|_| errno::ENOMEM)?;
    let mut has_unix = false;
    for f in files {
        if f.file().sock().is_some_and(|s| s.as_unix().is_some()) {
            has_unix = true;
        }
        cloned.push(f.clone_for_peek());
    }
    if has_unix {
        UNIX_INFLIGHT.lock().bump_seq();
    }
    Ok(cloned)
}

#[cfg(feature = "ktest")]
fn bump_gc_seq() {
    UNIX_INFLIGHT.lock().bump_seq();
}

/// Enforce the in-flight descriptor cap (modeled on Linux v6.12
/// `too_many_unix_fds`, `net/unix/af_unix.c:1836-1843`, called from
/// `unix_attach_fds`, `net/unix/af_unix.c:1845-1856`) before taking any socket
/// lock in `sendmsg`.
///
/// Lumen choices (ARCHITECTURE sections 8 and 10): checked before peer/socket
/// state checks; counts queued rights per sender's real uid;
/// honours `CAP_SYS_ADMIN`/`CAP_SYS_RESOURCE` exemptions;
/// runs any sticky `GC_PENDING` work first; and when the user's count exceeds
/// soft `RLIMIT_NOFILE`, completes a synchronous collection (with an exclusive
/// final walk if traffic exhausts `MAX_GC_RESTARTS`) before refusing with
/// `-ETOOMANYREFS` if the count still exceeds the limit.
pub fn check_inflight_cap() -> Result<(), u32> {
    let c = crate::vfs::cred::current();
    let exempt = c.resource_exempt();
    let count = user_counter(c.uids().real);
    let limit = process::current_process().nofile_soft();
    if !exempt && count.load(Ordering::Acquire) > limit {
        collect_sync();
        return if count.load(Ordering::Acquire) > process::current_process().nofile_soft() {
            Err(errno::ETOOMANYREFS)
        } else {
            Ok(())
        };
    }
    if has_pending_gc() {
        request_or_collect();
    }
    Ok(())
}

/// Trigger GC from `KernelFile::dec_io_ref` if sticky `GC_PENDING` work is
/// waiting, or if `unix` is currently in flight and its remaining `end_refs`
/// now equals its in-flight count.
pub fn maybe_collect_if_candidate(unix: &UnixSocket, remaining_end_refs: u32) {
    if has_pending_gc() {
        request_or_collect();
        return;
    }
    let is_candidate = {
        let reg = UNIX_INFLIGHT.lock();
        let slot = unix.gc_slot().load();
        slot != NO_SLOT && reg.slots[slot].as_ref().is_some_and(|e| e.count == remaining_end_refs)
    };
    if is_candidate {
        request_or_collect();
    }
}

/// Append `files` to the current thread's [`DeferredRelease`] list and, if this
/// is the outermost release on the thread, drop every entry one at a time
/// outside every lock.
///
/// When `allow_gc` is `true` and an inner release requested GC, runs
/// [`request_or_collect`] after the drain completes. Returns `true` if GC was
/// requested while draining with `allow_gc == false`.
///
/// If called during early boot before the scheduler starts on this CPU
/// (`sched::current() == None`), falls back to direct `drop(files)`, which may
/// recurse on deep chains.
pub(super) fn defer_and_drain(mut files: Vec<InFlightFile>, allow_gc: bool) -> bool {
    if files.is_empty() {
        return false;
    }
    let Some(thread) = sched::current() else {
        // Early boot only (pre-scheduler); direct drop may recurse.
        debug_assert!(
            !sched::running_on(crate::arch::cpu_index()),
            "defer_and_drain without current thread while scheduler is running"
        );
        drop(files);
        return false;
    };
    let slot = thread.deferred_release();
    let is_outer = {
        let mut dr = slot.lock();
        dr.files.append(&mut files);
        if dr.draining {
            false
        } else {
            dr.draining = true;
            true
        }
    };
    drop(files);
    if !is_outer {
        return false;
    }
    let gc_req = drain_deferred_slot(slot);
    if (gc_req || has_pending_gc()) && allow_gc && has_inflight_unix() {
        request_or_collect();
        return false;
    }
    gc_req
}

fn drain_deferred_slot(slot: &SleepMutex<DeferredRelease>) -> bool {
    loop {
        let next = slot.lock().files.pop();
        match next {
            Some(file) => drop(file),
            None => {
                let (old_vec, gc_req) = {
                    let mut dr = slot.lock();
                    if !dr.files.is_empty() {
                        continue;
                    }
                    dr.draining = false;
                    let req = core::mem::take(&mut dr.gc_requested);
                    (core::mem::take(&mut dr.files), req)
                };
                drop(old_vec);
                return gc_req;
            }
        }
    }
}

fn mark_gc_pending() {
    let mut cur = GC_STATE.load(Ordering::Acquire);
    loop {
        let next = match cur {
            GC_IDLE => GC_PENDING,
            GC_RUNNING => GC_RERUN,
            GC_PENDING | GC_RERUN => return,
            _ => GC_PENDING,
        };
        match GC_STATE.compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

/// Drop `rights` (iteratively) and `file` on a failing `sendmsg` that just ran
/// [`check_inflight_cap`], without starting redundant GC passes during the same
/// syscall unwind. If dropping them triggers a GC request (e.g. a concurrent
/// close made a socket in `rights` a candidate), preserves it as sticky
/// `GC_PENDING` for the next trigger.
pub fn defer_drop_without_gc(mut rights: Vec<InFlightFile>, file: process::IoFile) {
    let Some(thread) = sched::current() else {
        drop(rights);
        drop(file);
        return;
    };
    let slot = thread.deferred_release();
    let entered = {
        let mut dr = slot.lock();
        dr.files.append(&mut rights);
        if dr.draining {
            false
        } else {
            dr.draining = true;
            true
        }
    };
    drop(rights);
    drop(file);
    let gc_req = if entered { drain_deferred_slot(slot) } else { false };
    if gc_req && has_inflight_unix() {
        mark_gc_pending();
    }
}

fn defer_exhausted_run(reason: &str) {
    // Preserve both this deferred rerun and any concurrent `GC_RERUN` as sticky
    // `GC_PENDING` so the next trigger retries before anything else instead of
    // losing the request.
    let prev = GC_STATE.swap(GC_PENDING, Ordering::AcqRel);
    debug_assert!(prev == GC_RUNNING || prev == GC_RERUN);
    log::warn!(
        target: "unix_gc",
        "cycle collection deferred rerun after {MAX_GC_RERUNS} outer retries ({reason}, prev_state={prev})"
    );
}

/// Request a garbage-collection run when an `AF_UNIX` descriptor is closed
/// while `UNIX_INFLIGHT_COUNT > 0` (or when sticky `GC_PENDING` work waits).
///
/// - Inside a deferred-release drain loop on this thread: records a pending GC
///   request for the outermost drain loop without recursing.
/// - While another thread is running a collection: sets `GC_RERUN` so the
///   running collector loops again (or preserves it as `GC_PENDING` on outer
///   rerun exhaustion).
/// - Otherwise: runs the collector loop synchronously on this thread with
///   separate budgets: each pass gets fresh optimistic retries, and at most
///   `MAX_GC_RERUNS` outer reruns follow. Only outer exhaustion warns and
///   preserves pending work.
pub fn request_or_collect() {
    assert_no_admission();
    if !has_inflight_unix() {
        let _ = GC_STATE.compare_exchange(GC_PENDING, GC_IDLE, Ordering::AcqRel, Ordering::Acquire);
        return;
    }
    if let Some(thread) = sched::current() {
        let mut dr = thread.deferred_release().lock();
        if dr.draining {
            dr.gc_requested = true;
            return;
        }
    }
    let mut cur = GC_STATE.load(Ordering::Acquire);
    loop {
        match cur {
            GC_IDLE | GC_PENDING => {
                match GC_STATE.compare_exchange(cur, GC_RUNNING, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            GC_RUNNING => match GC_STATE.compare_exchange(GC_RUNNING, GC_RERUN, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            },
            GC_RERUN => return,
            _ => cur = GC_STATE.load(Ordering::Acquire),
        }
    }
    let mut reruns = MAX_GC_RERUNS;
    loop {
        let outcome = if has_inflight_unix() { run_one_gc_pass() } else { GcOutcome::Done };
        match outcome {
            GcOutcome::RerunDeferred => {
                if reruns == 0 {
                    defer_exhausted_run("deferred rerun");
                    return;
                }
                reruns -= 1;
            }
            GcOutcome::Done => {
                match GC_STATE.compare_exchange(GC_RUNNING, GC_IDLE, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return,
                    Err(GC_RERUN) => {
                        if reruns == 0 {
                            defer_exhausted_run("outer rerun");
                            return;
                        }
                        reruns -= 1;
                        GC_STATE.store(GC_RUNNING, Ordering::Release);
                    }
                    Err(_) => return,
                }
            }
        }
    }
}

/// Complete a collection synchronously under [`UNIX_GC`]. Traffic that
/// exhausts the optimistic walk budget is excluded for a final walk. Deferred
/// reruns have their own bounded budget and may leave sticky `GC_PENDING`
/// after a completed pass. Used by [`check_inflight_cap`] before `-ETOOMANYREFS`.
pub fn collect_sync() {
    assert_no_admission();
    let mut reruns = MAX_GC_RERUNS;
    while has_inflight_unix() {
        // Consume only requests predating this pass; late requests stay sticky.
        let _ = GC_STATE.compare_exchange(GC_PENDING, GC_IDLE, Ordering::AcqRel, Ordering::Acquire);
        match run_one_gc_pass() {
            GcOutcome::RerunDeferred => {
                if reruns == 0 {
                    mark_gc_pending();
                    log::warn!(
                        target: "unix_gc",
                        "cycle collection deferred rerun after {MAX_GC_RERUNS} outer reruns in sendmsg"
                    );
                    break;
                }
                reruns -= 1;
            }
            GcOutcome::Done => break,
        }
    }
}

enum GcOutcome {
    Done,
    RerunDeferred,
}

struct Candidate {
    file_id: u64,
    file: Arc<KernelFile>,
    remaining: i64,
    reachable: bool,
}

#[cfg(feature = "ktest")]
mod gc_hook {
    use super::GcHeld;
    use crate::sync::SpinLock;
    use alloc::sync::Arc;

    type Slot<F> = SpinLock<Option<Arc<F>>>;
    type BeforeSeqCheck = dyn Fn(&GcHeld<'_>) + Send + Sync;
    type Hook = dyn Fn() + Send + Sync;
    static BEFORE_SEQ_CHECK: Slot<BeforeSeqCheck> = SpinLock::new(None);
    static AFTER_FREEZE: Slot<Hook> = SpinLock::new(None);
    static AFTER_GC_PASS: Slot<Hook> = SpinLock::new(None);

    pub struct HookGuard<F: ?Sized + 'static>(&'static Slot<F>);

    fn arm<F: ?Sized>(slot: &'static Slot<F>, f: Arc<F>) -> HookGuard<F> {
        *slot.lock() = Some(f);
        HookGuard(slot)
    }

    fn fire(slot: &Slot<Hook>) {
        let hook = slot.lock().clone();
        if let Some(f) = hook {
            f();
        }
    }

    pub fn arm_before_seq_check(f: impl Fn(&GcHeld<'_>) + Send + Sync + 'static) -> HookGuard<BeforeSeqCheck> {
        arm(&BEFORE_SEQ_CHECK, Arc::new(f))
    }
    pub fn arm_after_freeze(f: impl Fn() + Send + Sync + 'static) -> HookGuard<Hook> {
        arm(&AFTER_FREEZE, Arc::new(f))
    }
    pub fn arm_after_gc_pass(f: impl Fn() + Send + Sync + 'static) -> HookGuard<Hook> {
        arm(&AFTER_GC_PASS, Arc::new(f))
    }
    pub fn fire_before_seq_check(held: &GcHeld<'_>) {
        let hook = BEFORE_SEQ_CHECK.lock().clone();
        if let Some(f) = hook {
            f(held);
        }
    }
    pub fn fire_after_freeze() {
        fire(&AFTER_FREEZE);
    }
    pub fn fire_after_gc_pass() {
        fire(&AFTER_GC_PASS);
    }

    impl<F: ?Sized> Drop for HookGuard<F> {
        fn drop(&mut self) {
            *self.0.lock() = None;
        }
    }
}

fn snapshot_candidates(candidates: &mut Vec<Candidate>) -> u64 {
    loop {
        candidates.clear();
        let approx = ACTIVE_UNIX_SOCKETS.load(Ordering::Acquire);
        if approx == 0 {
            return UNIX_INFLIGHT.lock().gc_seq;
        }
        if candidates.capacity() < approx {
            candidates.reserve(approx);
        }
        let need = {
            let reg = UNIX_INFLIGHT.lock();
            if reg.active_unix > candidates.capacity() {
                Some(reg.active_unix)
            } else {
                for entry in reg.slots.iter().flatten() {
                    if entry.count == 0 {
                        continue;
                    }
                    if let Some(file) = entry.file.upgrade() {
                        if file.end_refs() == entry.count {
                            debug_assert!(candidates.len() < candidates.capacity());
                            candidates.push(Candidate {
                                file_id: entry.file_id,
                                file,
                                remaining: i64::from(entry.count),
                                reachable: false,
                            });
                        } else {
                            // `entry.count > 0` guarantees at least one queued `InFlightFile`
                            // retains a strong reference, so this drop cannot free under lock.
                            debug_assert!(Arc::strong_count(&file) >= 2);
                            drop(file);
                        }
                    }
                }
                return reg.gc_seq;
            }
        };
        if let Some(n) = need {
            candidates.reserve(n);
        }
    }
}

fn current_gc_seq() -> u64 {
    UNIX_INFLIGHT.lock().gc_seq
}

/// Run one mark-and-sweep pass under [`UNIX_GC`], release [`UNIX_GC`] and all
/// temporary `Arc<KernelFile>`s, drop purged rights through [`defer_and_drain`]
/// (closing unreachable sockets before waking peers, matching Linux v6.12
/// `unix_destruct_scm` `net/unix/af_unix.c:1872-1885`), and then run sender
/// refunds and readiness wakes.
fn run_one_gc_pass() -> GcOutcome {
    let mut batch = PurgeBatch::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut worklist: Vec<usize> = Vec::new();
    {
        let gc = GcHeld::lock();
        collect_locked(&gc, &mut candidates, &mut worklist, &mut batch);
    }
    // Drop snapshot references outside `UNIX_GC` before draining purged rights.
    drop(worklist);
    drop(candidates);
    let rights = batch.take_rights();
    let rerun_deferred = defer_and_drain(rights, false);
    batch.finish_notifications();
    #[cfg(feature = "ktest")]
    gc_hook::fire_after_gc_pass();
    if rerun_deferred { GcOutcome::RerunDeferred } else { GcOutcome::Done }
}

/// Complete a walk, excluding queue operations for one final attempt when
/// concurrent traffic exhausts the optimistic restart budget.
fn collect_locked(
    held: &GcHeld<'_>,
    candidates: &mut Vec<Candidate>,
    worklist: &mut Vec<usize>,
    batch: &mut PurgeBatch,
) {
    let mut retries = MAX_GC_RESTARTS;
    let mut frozen = None;
    loop {
        candidates.clear();
        worklist.clear();

        let start_seq = snapshot_candidates(candidates);
        if candidates.is_empty() {
            return;
        }
        candidates.sort_unstable_by_key(|c| c.file_id);

        // Phase 1: walk every candidate's queue(s), one Lock 0 at a time,
        // subtracting 1 for each internal in-flight reference to a candidate.
        for i in 0..candidates.len() {
            let file = Arc::clone(&candidates[i].file);
            if let Some(u) = file.sock().and_then(|s| s.as_unix()) {
                u.gc_for_each_queued_fd(held, |inflight| {
                    if inflight.file().sock().is_some_and(|s| s.as_unix().is_some()) {
                        let id = inflight.file().id();
                        if let Ok(j) = candidates.binary_search_by_key(&id, |c| c.file_id) {
                            candidates[j].remaining -= 1;
                        }
                    }
                });
            }
        }

        // Phase 2: any candidate with remaining > 0 is reachable from outside
        // (held by a non-candidate queue); propagate reachability transitively.
        for (i, c) in candidates.iter_mut().enumerate() {
            if c.remaining > 0 {
                c.reachable = true;
                worklist.push(i);
            }
        }
        while let Some(i) = worklist.pop() {
            let file = Arc::clone(&candidates[i].file);
            if let Some(u) = file.sock().and_then(|s| s.as_unix()) {
                u.gc_for_each_queued_fd(held, |inflight| {
                    if inflight.file().sock().is_some_and(|s| s.as_unix().is_some()) {
                        let id = inflight.file().id();
                        if let Ok(j) = candidates.binary_search_by_key(&id, |c| c.file_id)
                            && !candidates[j].reachable
                        {
                            candidates[j].reachable = true;
                            worklist.push(j);
                        }
                    }
                });
            }
        }

        if candidates.iter().all(|c| c.reachable) {
            return;
        }

        // Traffic hooks cannot run while their admission is frozen.
        #[cfg(feature = "ktest")]
        if frozen.is_none() {
            gc_hook::fire_before_seq_check(held);
        }

        // Phase 3: re-read `gc_seq` before purging; if any send/recv/peek/close
        // changed the unix in-flight graph during our walk, consume from the
        // pass's retry budget. Once exhausted, close admission before a
        // fresh snapshot; no new reader can barge ahead of this final walk.
        if current_gc_seq() != start_seq {
            assert!(frozen.is_none(), "unix in-flight graph changed under exclusive gate");
            if retries == 0 {
                frozen = Some(FrozenQueues::acquire(held));
            } else {
                retries -= 1;
            }
            continue;
        }

        for c in candidates.iter() {
            if !c.reachable
                && let Some(u) = c.file.sock().and_then(|s| s.as_unix())
            {
                u.gc_purge(held, batch);
            }
        }
        return;
    }
}

crate::ktest!(
    fn exclusive_walk_resnapshots_after_peek_rescue() {
        ktests::exclusive_walk_resnapshots_after_peek_rescue()
    }
);

crate::ktest!(
    fn gc_gate_drains_readers_and_blocks_new_admission() {
        ktests::gc_gate_drains_readers_and_blocks_new_admission()
    }
);

crate::ktest!(
    fn sustained_scm_rights_cannot_starve_collection() {
        ktests::sustained_scm_rights_cannot_starve_collection()
    }
);

crate::ktest!(
    fn collects_an_unreachable_in_flight_cycle() {
        ktests::collects_an_unreachable_in_flight_cycle()
    }
);
crate::ktest!(
    fn in_flight_cap_gives_etoomanyrefs() {
        ktests::in_flight_cap_gives_etoomanyrefs()
    }
);
crate::ktest!(
    fn closing_a_long_in_flight_chain_doesnt_recurse() {
        ktests::closing_a_long_in_flight_chain_doesnt_recurse()
    }
);
crate::ktest!(
    fn scm_rights_keeps_epoll_interest_and_peek_clones() {
        ktests::scm_rights_keeps_epoll_interest_and_peek_clones()
    }
);
crate::ktest!(
    fn scm_credentials_passcred_split_and_autobind() {
        ktests::scm_credentials_passcred_split_and_autobind()
    }
);
crate::ktest!(
    fn listener_pending_cycle_and_gc_seq_restart() {
        ktests::listener_pending_cycle_and_gc_seq_restart()
    }
);
crate::ktest!(
    fn purge_wakes_a_blocked_writer() {
        ktests::purge_wakes_a_blocked_writer()
    }
);
crate::ktest!(
    fn restart_cap_forces_exclusive_walk_and_non_unix_doesnt_bump_seq() {
        ktests::restart_cap_forces_exclusive_walk_and_non_unix_doesnt_bump_seq()
    }
);
crate::ktest!(
    fn snapshot_grows_vec_past_small_capacity() {
        ktests::snapshot_grows_vec_past_small_capacity()
    }
);
crate::ktest!(
    fn outer_rerun_budget_prevents_close_hang() {
        ktests::outer_rerun_budget_prevents_close_hang()
    }
);

#[cfg(feature = "ktest")]
mod ktests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use lumen_sockabi::abi::Msghdr;
    use lumen_sockabi::{
        CmsgIter, CmsgWriter, MSG_CMSG_CLOEXEC, MSG_CTRUNC, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK, SCM_CREDENTIALS,
        SCM_RIGHTS, SOL_SOCKET, SockAddr, Ucred, UnixName,
    };

    use crate::linux::process::{Rlimit, RlimitKind};
    use crate::linux::{errno, general, net};
    use crate::mm::heap;
    use crate::net::sock::ktest_support::{get_msghdr, neg, put_msghdr, syscall};
    use crate::user::{copy_from_user, copy_to_user};
    use crate::{kassert, kassert_eq};

    fn make_socketpair_flags(sv_va: u64, ty: u32, flags: u32) -> Result<[u64; 2], &'static str> {
        let rc = syscall(general::__NR_socketpair, [u64::from(net::AF_UNIX), u64::from(ty | flags), 0, sv_va, 0, 0]);
        if rc != 0 {
            return Err("socketpair");
        }
        let mut raw = [0u8; 8];
        copy_from_user(&mut raw, sv_va).map_err(|_| "read sv")?;
        Ok([
            i32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64,
            i32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64,
        ])
    }

    fn make_socketpair(sv_va: u64, ty: u32) -> Result<[u64; 2], &'static str> {
        make_socketpair_flags(sv_va, ty, general::O_NONBLOCK)
    }

    fn make_pipe(p_va: u64) -> Result<[u64; 2], &'static str> {
        let rc = syscall(general::__NR_pipe2, [p_va, u64::from(general::O_NONBLOCK), 0, 0, 0, 0]);
        if rc != 0 {
            return Err("pipe2");
        }
        let mut raw = [0u8; 8];
        copy_from_user(&mut raw, p_va).map_err(|_| "read pipe")?;
        Ok([
            i32::from_le_bytes(raw[0..4].try_into().unwrap()) as u64,
            i32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64,
        ])
    }

    fn send_bytes_and_fds(sock_fd: u64, data: &[u8], fds: &[i32], flags: u64, base: u64) -> u64 {
        let buf_va = base + 64;
        let iov_va = base + 128;
        let msg_va = base + 256;
        let ctl_va = base + 512;
        copy_to_user(buf_va, data).expect("copy data");
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&buf_va.to_le_bytes());
        iov[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
        copy_to_user(iov_va, &iov).expect("copy iov");

        let mut cbuf = [0u8; 128];
        let mut cw = CmsgWriter::new(&mut cbuf);
        let written = cw.push_rights(fds, fds.len());
        assert_eq!(written, fds.len());
        let (clen, _) = cw.finish();
        copy_to_user(ctl_va, &cbuf[..clen]).expect("copy ctl");
        put_msghdr(
            msg_va,
            &Msghdr {
                msg_iov: iov_va,
                msg_iovlen: 1,
                msg_control: ctl_va,
                msg_controllen: clen as u64,
                ..Default::default()
            },
        )
        .expect("put msghdr");
        syscall(general::__NR_sendmsg, [sock_fd, msg_va, flags, 0, 0, 0])
    }

    fn send_fds(sock_fd: u64, fds: &[i32], base: u64) -> u64 {
        send_bytes_and_fds(sock_fd, b"x", fds, 0, base)
    }

    struct RecvMsgOut {
        rc: u64,
        hdr: Msghdr,
        data: Vec<u8>,
        ctl: Vec<u8>,
    }

    fn recv_with_cmsg(
        sock_fd: u64,
        data_len: usize,
        ctl_cap: usize,
        flags: u64,
        base: u64,
    ) -> Result<RecvMsgOut, &'static str> {
        let buf_va = base + 1024;
        let iov_va = base + 1280;
        let msg_va = base + 1536;
        let ctl_va = base + 1792;
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&buf_va.to_le_bytes());
        iov[8..16].copy_from_slice(&(data_len as u64).to_le_bytes());
        copy_to_user(iov_va, &iov).map_err(|_| "copy iov")?;
        put_msghdr(
            msg_va,
            &Msghdr {
                msg_iov: iov_va,
                msg_iovlen: 1,
                msg_control: if ctl_cap > 0 { ctl_va } else { 0 },
                msg_controllen: ctl_cap as u64,
                ..Default::default()
            },
        )?;
        let rc = syscall(general::__NR_recvmsg, [sock_fd, msg_va, flags, 0, 0, 0]);
        let hdr = get_msghdr(msg_va)?;
        let mut data = Vec::new();
        if (rc as i64) > 0 {
            let n = (rc as usize).min(data_len);
            data.resize(n, 0);
            copy_from_user(&mut data, buf_va).map_err(|_| "read data")?;
        }
        let mut ctl = Vec::new();
        if hdr.msg_controllen > 0 {
            ctl.resize(hdr.msg_controllen as usize, 0);
            copy_from_user(&mut ctl, ctl_va).map_err(|_| "read ctl")?;
        }
        Ok(RecvMsgOut { rc, hdr, data, ctl })
    }

    struct RestoreGcState(u8);
    impl RestoreGcState {
        fn running() -> Self {
            Self(GC_STATE.swap(GC_RUNNING, Ordering::AcqRel))
        }
    }
    impl Drop for RestoreGcState {
        fn drop(&mut self) {
            GC_STATE.store(self.0, Ordering::Release);
        }
    }

    // Keep a yield-count bound: sched::yield_until uses a wall-clock deadline.
    fn yield_until(mut ready: impl FnMut() -> bool) -> bool {
        for _ in 0..100_000 {
            if ready() {
                return true;
            }
            sched::yield_now();
        }
        ready()
    }

    pub(super) fn gc_gate_drains_readers_and_blocks_new_admission() -> crate::ktest::TestResult {
        use core::sync::atomic::AtomicBool;

        process::in_test_process(|_| {
            let queue = Arc::new(GcQueue::new(0));
            let admitted = queue.lock();
            let entered = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));
            let writer_queue = queue.clone();
            let writer_entered = entered.clone();
            let writer_release = release.clone();
            let writer = process::spawn_test_thread(move |_| {
                let gc = GcHeld::lock();
                let _frozen = FrozenQueues::acquire(&gc);
                // Publish before taking Lock 0 so its own exclusion cannot
                // hide a gate that failed to drain existing admissions.
                writer_entered.store(true, Ordering::Release);
                *writer_queue.gc_lock(&gc) = 514;
                yield_until(|| writer_release.load(Ordering::Acquire))
            })?;
            let writer_blocked = yield_until(|| writer.blocked());
            let drained_first = !entered.load(Ordering::Acquire);
            let reader_queue = queue.clone();
            let reader = process::spawn_test_thread(move |_| *reader_queue.lock())?;
            let reader_settled = yield_until(|| reader.blocked() || reader.finished());
            let excluded = reader.blocked();
            let draining_admissions = UNIX_GC_GATE.load(Ordering::Acquire);
            drop(admitted);
            let writer_entered = yield_until(|| entered.load(Ordering::Acquire));
            let no_barging = QueueAdmission::try_enter().is_none();
            release.store(true, Ordering::Release);
            let released = writer.join()?;
            let value = reader.join()?;
            kassert!(writer_blocked && writer_entered && reader_settled && released);
            kassert!(drained_first);
            kassert_eq!(draining_admissions, GATE_CLOSED + 1);
            kassert!(no_barging);
            kassert!(excluded);
            kassert_eq!(value, 514);
            kassert_eq!(UNIX_GC_GATE.load(Ordering::Acquire), 0);
            Ok(())
        })?
    }

    pub(super) fn sustained_scm_rights_cannot_starve_collection() -> crate::ktest::TestResult {
        use core::sync::atomic::AtomicBool;

        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let baseline = total_inflight();
            let a = make_socketpair(base, net::SOCK_STREAM)?;
            let b = make_socketpair(base, net::SOCK_STREAM)?;
            let p = make_pipe(base + 16)?;
            let traffic = make_socketpair(base, net::SOCK_DGRAM)?;
            let passed = make_socketpair(base, net::SOCK_DGRAM)?;
            kassert_eq!(send_fds(a[0], &[b[1] as i32, p[1] as i32], base), 1);
            kassert_eq!(send_fds(b[0], &[a[1] as i32], base), 1);
            // Defer automatic close-triggered GC until the traffic thread and
            // deterministic walk hooks are installed.
            let state_guard = RestoreGcState::running();
            for fd in [a[0], b[0], p[1], a[1], b[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(total_inflight(), baseline + 3);
            kassert_eq!(syscall(general::__NR_read, [p[0], base + 32, 1, 0, 0, 0]), neg(errno::EAGAIN));

            let stop = Arc::new(AtomicBool::new(false));
            let rounds = Arc::new(AtomicUsize::new(0));
            let failures = Arc::new(AtomicUsize::new(0));
            let worker_failures = failures.clone();
            let worker_stop = stop.clone();
            let worker_rounds = rounds.clone();
            let worker = Arc::new(process::spawn_test_thread(move |_| {
                for _ in 0..100_000 {
                    if worker_stop.load(Ordering::Acquire) {
                        return;
                    }
                    if send_fds(traffic[0], &[passed[1] as i32], base + 4096) != 1 {
                        worker_failures.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    // recvfrom discards the rights outside the queue lock.
                    if syscall(general::__NR_recvfrom, [traffic[1], base + 8192, 1, 0, 0, 0]) != 1 {
                        worker_failures.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    worker_rounds.fetch_add(1, Ordering::Release);
                    sched::yield_now();
                }
                worker_failures.fetch_add(1, Ordering::Relaxed);
            })?);
            let walks = Arc::new(AtomicUsize::new(0));
            let hook_walks = walks.clone();
            let hook_rounds = rounds.clone();
            let hook_failures = failures.clone();
            let hook = gc_hook::arm_before_seq_check(move |_| {
                hook_walks.fetch_add(1, Ordering::Relaxed);
                let before = hook_rounds.load(Ordering::Acquire);
                // Force real SCM_RIGHTS traffic during every optimistic walk;
                // no artificial gc_seq bump or elapsed-time assertion.
                if !yield_until(|| hook_rounds.load(Ordering::Acquire) != before) {
                    hook_failures.fetch_add(1, Ordering::Relaxed);
                }
            });
            let freezes = Arc::new(AtomicUsize::new(0));
            let hook_freezes = freezes.clone();
            let hook_worker = worker.clone();
            let freeze_failures = failures.clone();
            let frozen_hook = gc_hook::arm_after_freeze(move || {
                hook_freezes.fetch_add(1, Ordering::Relaxed);
                // The sender is still looping; admission must block it before
                // Lock 0, while the collector remains able to walk the queues.
                if !yield_until(|| hook_worker.blocked() || hook_worker.finished())
                    || !hook_worker.blocked()
                    || UNIX_GC_GATE.load(Ordering::Acquire) != GATE_CLOSED
                {
                    freeze_failures.fetch_add(1, Ordering::Relaxed);
                }
            });
            let passes = Arc::new(AtomicUsize::new(0));
            let hook_passes = passes.clone();
            let pass_hook = gc_hook::arm_after_gc_pass(move || {
                hook_passes.fetch_add(1, Ordering::Relaxed);
            });
            run_one_gc_pass();
            drop(hook);
            drop(frozen_hook);
            drop(pass_hook);
            let eof_before_stopping = syscall(general::__NR_read, [p[0], base + 32, 1, 0, 0, 0]);
            // Stop and join even if the observable collection assertions fail.
            stop.store(true, Ordering::Release);
            Arc::try_unwrap(worker).map_err(|_| "worker hook retained")?.join()?;
            drop(state_guard);
            // Finish any real rerun only after removing hooks and joining traffic.
            request_or_collect();
            kassert_eq!(GC_STATE.load(Ordering::Acquire), GC_IDLE);
            kassert!(!has_pending_gc());
            kassert_eq!(failures.load(Ordering::Acquire), 0);
            kassert_eq!(passes.load(Ordering::Acquire), 1);
            kassert_eq!(walks.load(Ordering::Acquire), MAX_GC_RESTARTS + 1);
            kassert_eq!(freezes.load(Ordering::Acquire), 1);
            kassert_eq!(eof_before_stopping, 0);
            kassert!(rounds.load(Ordering::Acquire) > MAX_GC_RESTARTS);
            kassert_eq!(syscall(general::__NR_read, [p[0], base + 32, 1, 0, 0, 0]), 0);
            kassert_eq!(total_inflight(), baseline);
            for fd in [p[0], traffic[0], traffic[1], passed[0], passed[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(total_inflight(), baseline);
            Ok(())
        })?
    }

    pub(super) fn exclusive_walk_resnapshots_after_peek_rescue() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let baseline = total_inflight();
            let unix_baseline = unix_inflight();
            let a = make_socketpair(base, net::SOCK_STREAM)?;
            let b = make_socketpair(base, net::SOCK_STREAM)?;
            let p = make_pipe(base + 16)?;
            kassert_eq!(send_fds(a[0], &[b[1] as i32, p[1] as i32], base), 1);
            kassert_eq!(send_fds(b[0], &[a[1] as i32], base), 1);
            let file = process::current_file(b[1] as i32).ok_or("rescue socket")?;
            let weak = Arc::downgrade(&file);
            drop(file);
            let state_guard = RestoreGcState::running();
            for fd in [a[0], b[0], p[1], a[1], b[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            let rescued = Arc::new(SpinLock::new(Vec::new()));
            let hook_rescued = rescued.clone();
            let walks = Arc::new(AtomicUsize::new(0));
            let hook_walks = walks.clone();
            let hook = gc_hook::arm_before_seq_check(move |held| {
                let n = hook_walks.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= MAX_GC_RESTARTS {
                    bump_gc_seq();
                } else if n == MAX_GC_RESTARTS + 1
                    && let Some(file) = weak.upgrade()
                    && let Some(unix) = file.sock().and_then(|s| s.as_unix())
                {
                    let mut cloned = Vec::new();
                    unix.gc_for_each_queued_fd(held, |right| {
                        if let Ok(files) = peek_clone(core::slice::from_ref(right)) {
                            cloned.extend(files);
                        }
                    });
                    *hook_rescued.lock() = cloned;
                }
            });
            let freezes = Arc::new(AtomicUsize::new(0));
            let hook_freezes = freezes.clone();
            let frozen_hook = gc_hook::arm_after_freeze(move || {
                hook_freezes.fetch_add(1, Ordering::Relaxed);
            });
            run_one_gc_pass();
            drop(hook);
            drop(frozen_hook);
            drop(state_guard);
            // Extract before assertions, so even a failed test drops outside locks.
            let rescued = core::mem::take(&mut *rescued.lock());
            kassert_eq!(walks.load(Ordering::Acquire), MAX_GC_RESTARTS + 1);
            kassert_eq!(freezes.load(Ordering::Acquire), 1);
            kassert_eq!(rescued.len(), 1);
            kassert_eq!(total_inflight(), baseline + 3);
            kassert_eq!(syscall(general::__NR_read, [p[0], base + 32, 1, 0, 0, 0]), neg(errno::EAGAIN));
            drop(rescued);
            request_or_collect();
            kassert_eq!(syscall(general::__NR_read, [p[0], base + 32, 1, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [p[0], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(total_inflight(), baseline);
            kassert_eq!(unix_inflight(), unix_baseline);
            kassert_eq!(GC_STATE.load(Ordering::Acquire), GC_IDLE);
            Ok(())
        })?
    }

    pub(super) fn collects_an_unreachable_in_flight_cycle() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;
            let rbuf_va = base + 32;

            // Positive control: keep one socket descriptor open -> cycle is
            // reachable, pipe write end stays open, reader sees EAGAIN (no EOF).
            for ty in [net::SOCK_STREAM, net::SOCK_DGRAM, net::SOCK_SEQPACKET] {
                let a = make_socketpair(sv_va, ty)?;
                let b = make_socketpair(sv_va, ty)?;
                let p = make_pipe(pipe_va)?;
                // Send b[1] + p[1] into a[1] (via a[0]), and a[1] into b[1] (via b[0]).
                // Assert per-descriptor counting (2 fds in the first message: 1 unix + 1 pipe).
                kassert_eq!(send_fds(a[0], &[b[1] as i32, p[1] as i32], base), 1);
                kassert_eq!(total_inflight(), 2);
                kassert_eq!(unix_inflight(), 1);
                kassert_eq!(send_fds(b[0], &[a[1] as i32], base), 1);
                kassert_eq!(total_inflight(), 3);
                kassert_eq!(unix_inflight(), 2);
                // Close sender ends and pipe write end, plus a[1], keeping b[1] open.
                for fd in [a[0], b[0], p[1], a[1]] {
                    kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
                }
                // b[1] is still open -> a[1] is reachable through b[1] -> p[1] stays open.
                kassert_eq!(syscall(general::__NR_read, [p[0], rbuf_va, 4, 0, 0, 0]), neg(errno::EAGAIN));
                // Closing b[1] makes the cycle unreachable -> collector breaks it -> pipe sees EOF.
                kassert_eq!(syscall(general::__NR_close, [b[1], 0, 0, 0, 0, 0]), 0);
                kassert_eq!(syscall(general::__NR_read, [p[0], rbuf_va, 4, 0, 0, 0]), 0);
                kassert_eq!(syscall(general::__NR_close, [p[0], 0, 0, 0, 0, 0]), 0);
            }

            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);

            // Heap leak check across two identical rounds (section 15's leak rule;
            // exact match against `heap_before` too).
            let mut heap_after_round = [0usize; 2];
            let heap_before = heap::stats().used;
            for slot in &mut heap_after_round {
                let a = make_socketpair(sv_va, net::SOCK_STREAM)?;
                let b = make_socketpair(sv_va, net::SOCK_STREAM)?;
                let p = make_pipe(pipe_va)?;
                kassert_eq!(send_fds(a[0], &[b[1] as i32, p[1] as i32], base), 1);
                kassert_eq!(send_fds(b[0], &[a[1] as i32], base), 1);
                for fd in [a[0], b[0], p[1], a[1], b[1]] {
                    kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
                }
                kassert_eq!(syscall(general::__NR_read, [p[0], rbuf_va, 4, 0, 0, 0]), 0);
                kassert_eq!(syscall(general::__NR_close, [p[0], 0, 0, 0, 0, 0]), 0);
                kassert_eq!(total_inflight(), 0);
                kassert_eq!(unix_inflight(), 0);
                *slot = heap::stats().used;
            }
            kassert_eq!(heap_after_round[0], heap_before);
            kassert_eq!(heap_after_round[1], heap_after_round[0]);
            Ok(())
        })?
    }

    pub(super) fn in_flight_cap_gives_etoomanyrefs() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;

            let sv = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            let p = make_pipe(pipe_va)?;
            let proc = process::current_process();
            let orig = proc
                .rlimit(RlimitKind::Nofile, Some(Rlimit::new(8, 1024).ok_or("rlimit 8")?))
                .map_err(|_| "set rlimit 8")?;

            proc.update_creds(|c| c.setresuid(19004, 0, 0).map(|c| (c, ())).map_err(|_| errno::EPERM))
                .map_err(|_| "distinct real and effective uid")?;
            proc.update_creds(|c| {
                let bits = (1 << lumen_cred::CAP_SYS_RESOURCE) | (1 << lumen_cred::CAP_SYS_ADMIN);
                c.capset(c.caps().effective & !bits, c.caps().permitted, c.caps().inheritable)
                    .map(|c| (c, ()))
                    .map_err(|_| errno::EPERM)
            })
            .map_err(|_| "drop inflight exemptions")?;
            // With RLIMIT_NOFILE = 8 and one descriptor a message:
            // sends 1..=9 succeed (count before 9th is 8, not > 8), 10th is -ETOOMANYREFS.
            for i in 1..=9 {
                kassert_eq!(send_fds(sv[0], &[p[1] as i32], base), 1);
                kassert_eq!(total_inflight(), i);
                kassert_eq!(user_counter(19004).load(Ordering::Acquire), i);
                kassert_eq!(user_counter(0).load(Ordering::Acquire), 0);
            }
            kassert_eq!(send_fds(sv[0], &[p[1] as i32], base), neg(errno::ETOOMANYREFS));
            kassert_eq!(total_inflight(), 9);

            // Other real uids are not charged for these nine queued rights;
            // each capability independently exempts the original sender.
            let original_creds = proc.creds();
            proc.update_creds(|_| Ok((lumen_cred::Creds::sandbox(1001, 1001, 0).unwrap(), ())))
                .map_err(|_| "other uid")?;
            kassert_eq!(check_inflight_cap(), Ok(()));
            for cap in [lumen_cred::CAP_SYS_RESOURCE, lumen_cred::CAP_SYS_ADMIN] {
                let mut effective = original_creds.caps().effective;
                effective |= 1 << cap;
                let privileged = original_creds.capset(effective, original_creds.caps().permitted, 0).unwrap();
                proc.update_creds(|_| Ok((privileged.clone(), ()))).map_err(|_| "exemption")?;
                kassert_eq!(check_inflight_cap(), Ok(()));
            }
            proc.update_creds(|_| Ok(((*original_creds).clone(), ()))).map_err(|_| "restore sender")?;
            kassert_eq!(check_inflight_cap(), Err(errno::ETOOMANYREFS));

            // Regular send without SCM_RIGHTS still succeeds past the in-flight cap.
            copy_to_user(base + 64, b"ok").map_err(|_| "copy ok")?;
            kassert_eq!(syscall(general::__NR_sendto, [sv[0], base + 64, 2, 0, 0, 0]), 2);

            // Closing the receiver purges its queued messages, freeing the in-flight count
            // and allowing sends again.
            kassert_eq!(syscall(general::__NR_close, [sv[1], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(total_inflight(), 0);
            kassert_eq!(syscall(general::__NR_close, [sv[0], 0, 0, 0, 0, 0]), 0);

            // Also verify that sendmsg about to fail with -ETOOMANYREFS runs GC
            // once and succeeds if an unreachable cycle was holding the excess fds.
            let _ = proc.rlimit(RlimitKind::Nofile, Some(orig));
            let c1 = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let c2 = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let live = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            // Put 8 copies of p[1] + c2[1] into c1[1] and c1[1] into c2[1] (10 in flight total).
            kassert_eq!(send_fds(c1[0], &[c2[1] as i32], base), 1);
            kassert_eq!(send_fds(c2[0], &[c1[1] as i32], base), 1);
            for _ in 0..8 {
                kassert_eq!(send_fds(c1[0], &[p[1] as i32], base), 1);
            }
            kassert_eq!(total_inflight(), 10);
            let _ = proc
                .rlimit(RlimitKind::Nofile, Some(Rlimit::new(8, 1024).ok_or("rlimit 8")?))
                .map_err(|_| "set rlimit 8");
            // While c1[1] is open, cycle is reachable -> -ETOOMANYREFS.
            kassert_eq!(send_fds(live[0], &[p[1] as i32], base), neg(errno::ETOOMANYREFS));
            // Simulate a concurrent GC owner during close so the cycle stays
            // uncollected until sendmsg's own `check_inflight_cap` runs `collect_sync`.
            let state_guard = RestoreGcState::running();
            for fd in [c1[0], c2[0], c1[1], c2[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(GC_STATE.load(Ordering::SeqCst), GC_RERUN);
            drop(state_guard);
            kassert_eq!(total_inflight(), 10);
            // Exhaust every optimistic walk. The exclusive fallback must collect
            // the cycle in this sendmsg, allowing it to pass the cap immediately.
            let cap_calls = Arc::new(AtomicUsize::new(0));
            let cap_calls_hook = Arc::clone(&cap_calls);
            let cap_guard = gc_hook::arm_before_seq_check(move |_| {
                cap_calls_hook.fetch_add(1, Ordering::SeqCst);
                bump_gc_seq();
            });
            kassert_eq!(send_fds(live[0], &[p[1] as i32], base), 1);
            drop(cap_guard);
            kassert_eq!(cap_calls.load(Ordering::SeqCst), MAX_GC_RESTARTS + 1);
            kassert_eq!(GC_STATE.load(Ordering::Acquire), GC_IDLE);
            kassert_eq!(total_inflight(), 1);

            let _ = proc.rlimit(RlimitKind::Nofile, Some(orig));
            for fd in [live[0], live[1], p[0], p[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);
            Ok(())
        })?
    }

    pub(super) fn closing_a_long_in_flight_chain_doesnt_recurse() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            const CHAIN_LEN: usize = 1000;
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;
            let rbuf_va = base + 32;

            // Warm up once with a tiny chain (including pipe and test thread)
            // so any one-time table growth is settled before measuring heap_before.
            {
                let wp = make_pipe(pipe_va)?;
                let a = make_socketpair(sv_va, net::SOCK_DGRAM)?;
                let b = make_socketpair(sv_va, net::SOCK_DGRAM)?;
                kassert_eq!(send_fds(a[0], &[b[1] as i32], base), 1);
                kassert_eq!(send_fds(b[0], &[wp[1] as i32], base), 1);
                for fd in [a[0], b[0], b[1], wp[1]] {
                    kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
                }
                let head = a[1];
                let wcloser = process::spawn_test_thread(move |_| syscall(general::__NR_close, [head, 0, 0, 0, 0, 0]))?;
                kassert_eq!(wcloser.join()?, 0);
                kassert_eq!(syscall(general::__NR_close, [wp[0], 0, 0, 0, 0, 0]), 0);
            }
            let heap_before = heap::stats().used;

            // Build a 1000-socket chain: head -> link_1 -> ... -> link_999 -> pipe write end.
            // Close each link's fd immediately after sending it into the previous socket
            // so we keep at most ~6 descriptors open at once.
            let p = make_pipe(pipe_va)?;
            let first = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            let head_rx = first[1];
            let mut prev_tx = first[0];

            for _ in 1..CHAIN_LEN {
                let next = make_socketpair(sv_va, net::SOCK_DGRAM)?;
                kassert_eq!(send_fds(prev_tx, &[next[1] as i32], base), 1);
                kassert_eq!(syscall(general::__NR_close, [prev_tx, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(syscall(general::__NR_close, [next[1], 0, 0, 0, 0, 0]), 0);
                prev_tx = next[0];
            }
            // Place the pipe write end inside the tail socket and close both.
            kassert_eq!(send_fds(prev_tx, &[p[1] as i32], base), 1);
            kassert_eq!(syscall(general::__NR_close, [prev_tx, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [p[1], 0, 0, 0, 0, 0]), 0);

            kassert_eq!(unix_inflight(), CHAIN_LEN - 1);
            kassert_eq!(total_inflight(), CHAIN_LEN);
            kassert_eq!(syscall(general::__NR_read, [p[0], rbuf_va, 4, 0, 0, 0]), neg(errno::EAGAIN));

            // Close the head on a spawned thread with a genuine 64 KiB kernel stack
            // (`mm::stack::STACK_SIZE`), not kmain's 128 KiB stack, and assert the
            // entire chain is drained (pipe EOF) before `close` returns.
            let p_rd = p[0];
            let closer_buf_va = base + 3072;
            let closer = process::spawn_test_thread(move |_| {
                let close_rc = syscall(general::__NR_close, [head_rx, 0, 0, 0, 0, 0]);
                let eof_rc = syscall(general::__NR_read, [p_rd, closer_buf_va, 4, 0, 0, 0]);
                (close_rc, eof_rc)
            })?;
            let (close_rc, eof_rc) = closer.join()?;
            kassert_eq!(close_rc, 0);
            kassert_eq!(eof_rc, 0);

            // Tail pipe write end must now be closed (EOF) and every in-flight entry gone.
            kassert_eq!(syscall(general::__NR_read, [p[0], rbuf_va, 4, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [p[0], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);
            kassert_eq!(heap::stats().used, heap_before);
            Ok(())
        })?
    }

    pub(super) fn scm_rights_keeps_epoll_interest_and_peek_clones() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;
            let ev_va = base + 32;
            let out_ev_va = base + 48;

            // 1. A descriptor in flight in SCM_RIGHTS keeps its epoll interest alive
            //    even after the sender closes its fd, and delivers events when ready.
            let sv = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let p = make_pipe(pipe_va)?;
            let ep = syscall(general::__NR_epoll_create1, [0; 6]);
            kassert!((ep as i64) >= 0);

            // epoll_event: u32 events + u64 data (packed, 12 bytes on x86-64).
            let mut ev = [0u8; 12];
            ev[0..4].copy_from_slice(&1u32.to_le_bytes()); // EPOLLIN
            ev[4..12].copy_from_slice(&0xCAFEu64.to_le_bytes());
            copy_to_user(ev_va, &ev).map_err(|_| "copy ev")?;
            kassert_eq!(syscall(general::__NR_epoll_ctl, [ep, 1 /* ADD */, p[0], ev_va, 0, 0]), 0);

            // Pass p[0] over sv[0] and close sender's copy of p[0].
            kassert_eq!(send_fds(sv[0], &[p[0] as i32], base), 1);
            kassert_eq!(syscall(general::__NR_close, [p[0], 0, 0, 0, 0, 0]), 0);

            // Write to p[1]: epoll must still report the interest on p[0]!
            copy_to_user(base + 64, b"z").map_err(|_| "copy z")?;
            kassert_eq!(syscall(general::__NR_write, [p[1], base + 64, 1, 0, 0, 0]), 1);
            kassert_eq!(syscall(general::__NR_epoll_wait, [ep, out_ev_va, 4, 0, 0, 0]), 1);
            let mut got_ev = [0u8; 12];
            copy_from_user(&mut got_ev, out_ev_va).map_err(|_| "read ev")?;
            kassert_eq!(u64::from_le_bytes(got_ev[4..12].try_into().unwrap()), 0xCAFE);

            // 2. MSG_PEEK clones the rights (new fd with MSG_CMSG_CLOEXEC), leaving the
            //    original in-flight descriptor queued for the consuming receive.
            let peek_out = recv_with_cmsg(sv[1], 16, 64, u64::from(MSG_PEEK | MSG_CMSG_CLOEXEC), base)?;
            kassert_eq!(peek_out.rc, 1);
            kassert_eq!(peek_out.data.as_slice(), b"x");
            kassert_eq!(peek_out.hdr.msg_flags & MSG_CTRUNC, 0);
            kassert_eq!(total_inflight(), 1);
            let peek_cmsg = CmsgIter::new(&peek_out.ctl).next().ok_or("peek cmsg")?.map_err(|_| "bad peek cmsg")?;
            kassert_eq!(peek_cmsg.cmsg_type, SCM_RIGHTS);
            let peek_fd = peek_cmsg.rights_fds().map_err(|_| "peek fds")?.next().ok_or("peek fd")? as u64;
            kassert_eq!(
                syscall(general::__NR_fcntl, [peek_fd, u64::from(general::F_GETFD), 0, 0, 0, 0]),
                u64::from(general::FD_CLOEXEC)
            );

            // Now consuming recv takes the fd out of flight.
            let cons_out = recv_with_cmsg(sv[1], 16, 64, 0, base)?;
            kassert_eq!(cons_out.rc, 1);
            kassert_eq!(cons_out.data.as_slice(), b"x");
            kassert_eq!(cons_out.hdr.msg_flags & MSG_CTRUNC, 0);
            kassert_eq!(total_inflight(), 0);
            let cons_cmsg = CmsgIter::new(&cons_out.ctl).next().ok_or("cons cmsg")?.map_err(|_| "bad cons cmsg")?;
            let cons_fd = cons_cmsg.rights_fds().map_err(|_| "cons fds")?.next().ok_or("cons fd")? as u64;
            kassert_eq!(syscall(general::__NR_fcntl, [cons_fd, u64::from(general::F_GETFD), 0, 0, 0, 0]), 0);

            // Read the byte 'z' through peek_fd, close both received fds -> epoll interest goes away.
            kassert_eq!(syscall(general::__NR_read, [peek_fd, base + 64, 1, 0, 0, 0]), 1);
            let mut b = [0u8; 1];
            copy_from_user(&mut b, base + 64).map_err(|_| "read b")?;
            kassert_eq!(b[0], b'z');
            kassert_eq!(syscall(general::__NR_close, [peek_fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [cons_fd, 0, 0, 0, 0, 0]), 0);
            // Interest removed when last end reference closed: writing to p[1] gives EPIPE.
            kassert_eq!(syscall(general::__NR_write, [p[1], base + 64, 1, 0, 0, 0]), neg(errno::EPIPE));
            kassert_eq!(syscall(general::__NR_epoll_wait, [ep, out_ev_va, 4, 0, 0, 0]), 0);

            // 3. Real `AF_UNIX` send, `MSG_PEEK`, and consuming receive each bump
            //    `gc_seq` (CVE-2021-0920 guard), while plain pipe traffic does not.
            let u = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            let seq_before_send = current_gc_seq();
            kassert_eq!(send_fds(sv[0], &[u[1] as i32], base), 1);
            kassert!(current_gc_seq() > seq_before_send);
            let seq_before_peek = current_gc_seq();
            let u_peek = recv_with_cmsg(sv[1], 16, 64, u64::from(MSG_PEEK | MSG_CMSG_CLOEXEC), base)?;
            kassert_eq!(u_peek.rc, 1);
            kassert!(current_gc_seq() > seq_before_peek);
            let u_peek_fd = CmsgIter::new(&u_peek.ctl)
                .next()
                .ok_or("u_peek cmsg")?
                .map_err(|_| "bad u_peek cmsg")?
                .rights_fds()
                .map_err(|_| "u_peek fds")?
                .next()
                .ok_or("u_peek fd")? as u64;
            let seq_before_cons = current_gc_seq();
            let u_cons = recv_with_cmsg(sv[1], 16, 64, 0, base)?;
            kassert_eq!(u_cons.rc, 1);
            kassert!(current_gc_seq() > seq_before_cons);
            let u_cons_fd = CmsgIter::new(&u_cons.ctl)
                .next()
                .ok_or("u_cons cmsg")?
                .map_err(|_| "bad u_cons cmsg")?
                .rights_fds()
                .map_err(|_| "u_cons fds")?
                .next()
                .ok_or("u_cons fd")? as u64;
            for fd in [u_peek_fd, u_cons_fd, u[0], u[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }

            // 4. Stream read stops at a rights boundary: "aa" with a descriptor, then
            //    plain "bb"; a 4-byte `recvmsg` returns 2 ("aa") with the rights, and
            //    the next read returns 2 ("bb") with no control data.
            let p2 = make_pipe(pipe_va)?;
            kassert_eq!(send_bytes_and_fds(sv[0], b"aa", &[p2[0] as i32], 0, base), 2);
            copy_to_user(base + 64, b"bb").map_err(|_| "copy bb")?;
            kassert_eq!(syscall(general::__NR_write, [sv[0], base + 64, 2, 0, 0, 0]), 2);
            let r1 = recv_with_cmsg(sv[1], 4, 64, 0, base)?;
            kassert_eq!(r1.rc, 2);
            kassert_eq!(r1.data.as_slice(), b"aa");
            let r1_fd = CmsgIter::new(&r1.ctl)
                .next()
                .ok_or("r1 cmsg")?
                .map_err(|_| "bad r1 cmsg")?
                .rights_fds()
                .map_err(|_| "r1 fds")?
                .next()
                .ok_or("r1 fd")? as u64;
            let r2 = recv_with_cmsg(sv[1], 4, 64, 0, base)?;
            kassert_eq!(r2.rc, 2);
            kassert_eq!(r2.data.as_slice(), b"bb");
            kassert_eq!(r2.hdr.msg_controllen, 0);
            for fd in [r1_fd, p2[0], p2[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }

            for fd in [ep, p[1], sv[0], sv[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            Ok(())
        })?
    }

    pub(super) fn scm_credentials_passcred_split_and_autobind() -> crate::ktest::TestResult {
        process::in_test_process(|pid| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let opt_va = base + 16;
            let len_va = base + 24;
            let buf_va = base + 64;
            let iov_va = base + 128;
            let msg_va = base + 256;
            let ctl_va = base + 512;

            // 1. SO_PASSCRED get/set round-trip and stream split on writer change.
            let sv = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let mut opt_val = [0u8; 4];
            let mut opt_len = 4i32.to_le_bytes();
            copy_to_user(len_va, &opt_len).map_err(|_| "copy len")?;
            kassert_eq!(
                syscall(
                    general::__NR_getsockopt,
                    [sv[1], u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, len_va, 0]
                ),
                0
            );
            copy_from_user(&mut opt_val, opt_va).map_err(|_| "read opt")?;
            kassert_eq!(i32::from_le_bytes(opt_val), 0);

            copy_to_user(opt_va, &1i32.to_le_bytes()).map_err(|_| "copy 1")?;
            kassert_eq!(
                syscall(
                    general::__NR_setsockopt,
                    [sv[1], u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, 4, 0]
                ),
                0
            );
            copy_to_user(len_va, &4i32.to_le_bytes()).map_err(|_| "copy len")?;
            kassert_eq!(
                syscall(
                    general::__NR_getsockopt,
                    [sv[1], u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, len_va, 0]
                ),
                0
            );
            copy_from_user(&mut opt_val, opt_va).map_err(|_| "read opt")?;
            kassert_eq!(i32::from_le_bytes(opt_val), 1);

            // Send "aaa" with default writer creds, then "bbb" with explicit SCM_CREDENTIALS
            // (uid=42, gid=99, pid=current), then "ccc" with default creds again.
            copy_to_user(buf_va, b"aaa").map_err(|_| "copy aaa")?;
            kassert_eq!(syscall(general::__NR_write, [sv[0], buf_va, 3, 0, 0, 0]), 3);

            copy_to_user(buf_va, b"bbb").map_err(|_| "copy bbb")?;
            let mut iov = [0u8; 16];
            iov[0..8].copy_from_slice(&buf_va.to_le_bytes());
            iov[8..16].copy_from_slice(&3u64.to_le_bytes());
            copy_to_user(iov_va, &iov).map_err(|_| "copy iov")?;
            let mut cbuf = [0u8; 64];
            let mut cw = CmsgWriter::new(&mut cbuf);
            kassert!(cw.push_creds(Ucred { pid: pid as i32, uid: 42, gid: 99 }));
            let (clen, _) = cw.finish();
            copy_to_user(ctl_va, &cbuf[..clen]).map_err(|_| "copy cred ctl")?;
            put_msghdr(
                msg_va,
                &Msghdr {
                    msg_iov: iov_va,
                    msg_iovlen: 1,
                    msg_control: ctl_va,
                    msg_controllen: clen as u64,
                    ..Default::default()
                },
            )?;
            kassert_eq!(syscall(general::__NR_sendmsg, [sv[0], msg_va, 0, 0, 0, 0]), 3);

            copy_to_user(buf_va, b"ccc").map_err(|_| "copy ccc")?;
            kassert_eq!(syscall(general::__NR_write, [sv[0], buf_va, 3, 0, 0, 0]), 3);

            // With SO_PASSCRED enabled, recvmsg(16) splits at each writer change!
            for (want_data, want_uid, want_gid) in [(b"aaa", 0u32, 0u32), (b"bbb", 42, 99), (b"ccc", 0, 0)] {
                let out = recv_with_cmsg(sv[1], 16, 64, 0, base)?;
                kassert_eq!(out.rc, 3);
                kassert_eq!(out.data.as_slice(), want_data);
                let cmsg = CmsgIter::new(&out.ctl).next().ok_or("cred cmsg")?.map_err(|_| "bad cred cmsg")?;
                kassert_eq!(cmsg.level, SOL_SOCKET);
                kassert_eq!(cmsg.cmsg_type, SCM_CREDENTIALS);
                let ucred = cmsg.decode_creds().map_err(|_| "decode creds")?;
                kassert_eq!(ucred, Ucred { pid: pid as i32, uid: want_uid, gid: want_gid });
            }

            // Positive control: with SO_PASSCRED disabled, writes with different creds
            // coalesce across a single read and attach no cmsg.
            copy_to_user(opt_va, &0i32.to_le_bytes()).map_err(|_| "copy 0")?;
            kassert_eq!(
                syscall(
                    general::__NR_setsockopt,
                    [sv[1], u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, 4, 0]
                ),
                0
            );
            copy_to_user(buf_va, b"xx").map_err(|_| "copy xx")?;
            kassert_eq!(syscall(general::__NR_write, [sv[0], buf_va, 2, 0, 0, 0]), 2);
            iov[8..16].copy_from_slice(&2u64.to_le_bytes());
            copy_to_user(iov_va, &iov).map_err(|_| "copy iov2")?;
            copy_to_user(buf_va, b"yy").map_err(|_| "copy yy")?;
            kassert_eq!(syscall(general::__NR_sendmsg, [sv[0], msg_va, 0, 0, 0, 0]), 2);
            let out = recv_with_cmsg(sv[1], 16, 64, 0, base)?;
            kassert_eq!(out.rc, 4);
            kassert_eq!(out.data.as_slice(), b"xxyy");
            kassert_eq!(out.hdr.msg_controllen, 0);
            kassert!(out.ctl.is_empty());

            // 2. Autobind on connect (stream) and send (dgram) with SO_PASSCRED.
            let srv = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            kassert!((srv as i64) >= 0);
            let mut enc = [0u8; 128];
            let sname = SockAddr::Unix(UnixName::abstract_name(b"ktest-passcred-srv").unwrap());
            let slen = sname.encode(&mut enc);
            copy_to_user(buf_va, &enc[..slen]).map_err(|_| "copy sname")?;
            kassert_eq!(syscall(general::__NR_bind, [srv, buf_va, slen as u64, 0, 0, 0]), 0);
            copy_to_user(opt_va, &1i32.to_le_bytes()).map_err(|_| "copy 1")?;
            kassert_eq!(
                syscall(
                    general::__NR_setsockopt,
                    [srv, u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, 4, 0]
                ),
                0
            );
            kassert_eq!(syscall(general::__NR_listen, [srv, 4, 0, 0, 0, 0]), 0);

            let cli = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            kassert!((cli as i64) >= 0);
            copy_to_user(opt_va, &1i32.to_le_bytes()).map_err(|_| "copy 1")?;
            kassert_eq!(
                syscall(
                    general::__NR_setsockopt,
                    [cli, u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, 4, 0]
                ),
                0
            );
            kassert_eq!(syscall(general::__NR_connect, [cli, buf_va, slen as u64, 0, 0, 0]), 0);
            // cli must now be autobound to a 5-hex-digit abstract name (len == 8).
            copy_to_user(len_va, &128i32.to_le_bytes()).map_err(|_| "copy 128")?;
            kassert_eq!(syscall(general::__NR_getsockname, [cli, ctl_va, len_va, 0, 0, 0]), 0);
            copy_from_user(&mut opt_len, len_va).map_err(|_| "read addrlen")?;
            kassert_eq!(i32::from_le_bytes(opt_len), 8);

            // Linux v6.12 `unix_accept` (af_unix.c:1782) calls
            // `unix_sock_inherit_flags` (af_unix.c:1735-1744), inheriting
            // `SO_PASSCRED` from the listener: accepted socket reports 1 and
            // delivers `SCM_CREDENTIALS` without re-enabling.
            copy_to_user(ctl_va, b"pre").map_err(|_| "copy pre")?;
            kassert_eq!(syscall(general::__NR_sendto, [cli, ctl_va, 3, 0, 0, 0]), 3);
            let acc = syscall(general::__NR_accept4, [srv, 0, 0, u64::from(general::O_NONBLOCK), 0, 0]);
            kassert!((acc as i64) >= 0);
            copy_to_user(len_va, &4i32.to_le_bytes()).map_err(|_| "copy 4")?;
            kassert_eq!(
                syscall(
                    general::__NR_getsockopt,
                    [acc, u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, len_va, 0]
                ),
                0
            );
            copy_from_user(&mut opt_val, opt_va).map_err(|_| "read acc passcred")?;
            kassert_eq!(i32::from_le_bytes(opt_val), 1);
            let pre_out = recv_with_cmsg(acc, 16, 64, 0, base)?;
            kassert_eq!(pre_out.rc, 3);
            kassert_eq!(pre_out.data.as_slice(), b"pre");
            let pre_cmsg = CmsgIter::new(&pre_out.ctl)
                .next()
                .ok_or("missing inherited cred")?
                .map_err(|_| "bad inherited cred")?;
            kassert_eq!(pre_cmsg.level, SOL_SOCKET);
            kassert_eq!(pre_cmsg.cmsg_type, SCM_CREDENTIALS);
            let pre_cred = pre_cmsg.decode_creds().map_err(|_| "decode inherited cred")?;
            kassert_eq!(pre_cred, Ucred { pid: pid as i32, uid: 0, gid: 0 });

            // Negative control: disabling SO_PASSCRED on the listener gives an
            // accepted socket with SO_PASSCRED == 0 and no SCM_CREDENTIALS.
            copy_to_user(opt_va, &0i32.to_le_bytes()).map_err(|_| "copy 0")?;
            kassert_eq!(
                syscall(
                    general::__NR_setsockopt,
                    [srv, u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, 4, 0]
                ),
                0
            );
            let cli2 = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            kassert!((cli2 as i64) >= 0);
            copy_to_user(buf_va, &enc[..slen]).map_err(|_| "copy sname2")?;
            kassert_eq!(syscall(general::__NR_connect, [cli2, buf_va, slen as u64, 0, 0, 0]), 0);
            copy_to_user(ctl_va, b"nop").map_err(|_| "copy nop")?;
            kassert_eq!(syscall(general::__NR_sendto, [cli2, ctl_va, 3, 0, 0, 0]), 3);
            let acc2 = syscall(general::__NR_accept4, [srv, 0, 0, u64::from(general::O_NONBLOCK), 0, 0]);
            kassert!((acc2 as i64) >= 0);
            copy_to_user(len_va, &4i32.to_le_bytes()).map_err(|_| "copy 4")?;
            kassert_eq!(
                syscall(
                    general::__NR_getsockopt,
                    [acc2, u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, len_va, 0]
                ),
                0
            );
            copy_from_user(&mut opt_val, opt_va).map_err(|_| "read acc2 passcred")?;
            kassert_eq!(i32::from_le_bytes(opt_val), 0);
            let nop_out = recv_with_cmsg(acc2, 16, 64, 0, base)?;
            kassert_eq!(nop_out.rc, 3);
            kassert_eq!(nop_out.data.as_slice(), b"nop");
            kassert_eq!(nop_out.hdr.msg_controllen, 0);
            kassert!(nop_out.ctl.is_empty());

            // Datagram send with SO_PASSCRED autobinds the unbound sender.
            let dsrv = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_DGRAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let dcli = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_DGRAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let dname = SockAddr::Unix(UnixName::abstract_name(b"ktest-passcred-dgram").unwrap());
            let dlen = dname.encode(&mut enc);
            copy_to_user(buf_va, &enc[..dlen]).map_err(|_| "copy dname")?;
            kassert_eq!(syscall(general::__NR_bind, [dsrv, buf_va, dlen as u64, 0, 0, 0]), 0);
            copy_to_user(opt_va, &1i32.to_le_bytes()).map_err(|_| "copy 1")?;
            kassert_eq!(
                syscall(
                    general::__NR_setsockopt,
                    [dcli, u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), opt_va, 4, 0]
                ),
                0
            );
            copy_to_user(ctl_va, b"hi").map_err(|_| "copy hi")?;
            kassert_eq!(syscall(general::__NR_sendto, [dcli, ctl_va, 2, 0, buf_va, dlen as u64]), 2);
            copy_to_user(len_va, &128i32.to_le_bytes()).map_err(|_| "copy 128")?;
            kassert_eq!(syscall(general::__NR_getsockname, [dcli, ctl_va, len_va, 0, 0, 0]), 0);
            copy_from_user(&mut opt_len, len_va).map_err(|_| "read dlen")?;
            kassert_eq!(i32::from_le_bytes(opt_len), 8);

            for fd in [dsrv, dcli, acc2, cli2, acc, cli, srv, sv[0], sv[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            Ok(())
        })?
    }

    pub(super) fn listener_pending_cycle_and_gc_seq_restart() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let pipe_va = base + 16;
            let rbuf_va = base + 32;
            let addr_va = base + 64;

            // 1. Listener holding a pending connection whose End::B receive queue
            //    holds the listener itself + a pipe write end.
            let srv = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let cli = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let p = make_pipe(pipe_va)?;
            let mut enc = [0u8; 128];
            let sname = SockAddr::Unix(UnixName::abstract_name(b"ktest-gc-listener").unwrap());
            let slen = sname.encode(&mut enc);
            copy_to_user(addr_va, &enc[..slen]).map_err(|_| "copy sname")?;
            kassert_eq!(syscall(general::__NR_bind, [srv, addr_va, slen as u64, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_listen, [srv, 4, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_connect, [cli, addr_va, slen as u64, 0, 0, 0]), 0);

            // Send srv + p[1] from cli into the unaccepted pending connection!
            kassert_eq!(send_fds(cli, &[srv as i32, p[1] as i32], base + 256), 1);
            kassert_eq!(syscall(general::__NR_close, [p[1], 0, 0, 0, 0, 0]), 0);
            // While srv is open, pipe write end stays alive.
            kassert_eq!(syscall(general::__NR_read, [p[0], rbuf_va, 4, 0, 0, 0]), neg(errno::EAGAIN));

            // Test gc_seq restart: bump only on the first call and count every
            // Phase-3 check so deleting the `gc_seq` re-check fails (`calls == 1`).
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_hook = Arc::clone(&calls);
            let guard = gc_hook::arm_before_seq_check(move |_| {
                if calls_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                    bump_gc_seq();
                }
            });
            // Close srv: even though cli is still open, nobody holds srv, so srv
            // and its pending connection's End::B are unreachable garbage!
            kassert_eq!(syscall(general::__NR_close, [srv, 0, 0, 0, 0, 0]), 0);
            drop(guard);
            kassert_eq!(calls.load(Ordering::SeqCst), 2);
            kassert_eq!(syscall(general::__NR_read, [p[0], rbuf_va, 4, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [cli, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [p[0], 0, 0, 0, 0, 0]), 0);

            // 2. Real rescue during the walk (CVE-2021-0920): on pass 1, the hook
            //    clones a cycle member's queued `InFlightFile` through `peek_clone`
            //    (raising `end_refs` and bumping `gc_seq`). Pass 2 must see the
            //    rescued socket as reachable and leave the pipe open until the
            //    rescued `InFlightFile` is dropped.
            let ra = make_socketpair(base, net::SOCK_STREAM)?;
            let rb = make_socketpair(base, net::SOCK_STREAM)?;
            let rp = make_pipe(pipe_va)?;
            kassert_eq!(send_fds(ra[0], &[rb[1] as i32, rp[1] as i32], base + 256), 1);
            kassert_eq!(send_fds(rb[0], &[ra[1] as i32], base + 256), 1);
            let rb_file = process::current_file(rb[1] as i32).ok_or("rb file")?;
            let rb_weak = Arc::downgrade(&rb_file);
            drop(rb_file);
            let rescued: Arc<SpinLock<Vec<InFlightFile>>> = Arc::new(SpinLock::new(Vec::new()));
            let rescued_hook = Arc::clone(&rescued);
            let rescue_calls = Arc::new(AtomicUsize::new(0));
            let rescue_calls_hook = Arc::clone(&rescue_calls);
            let rescue_guard = gc_hook::arm_before_seq_check(move |held| {
                if rescue_calls_hook.fetch_add(1, Ordering::SeqCst) == 0
                    && let Some(bf) = rb_weak.upgrade()
                    && let Some(bu) = bf.sock().and_then(|s| s.as_unix())
                {
                    let mut cloned = Vec::new();
                    bu.gc_for_each_queued_fd(held, |inflight| {
                        if let Ok(v) = peek_clone(core::slice::from_ref(inflight)) {
                            cloned.extend(v);
                        }
                    });
                    rescued_hook.lock().extend(cloned);
                }
            });
            for fd in [ra[0], rb[0], rp[1], ra[1], rb[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            drop(rescue_guard);
            kassert_eq!(rescue_calls.load(Ordering::SeqCst), 1);
            // Rescued socket kept the whole cycle alive: pipe is still open!
            kassert_eq!(syscall(general::__NR_read, [rp[0], rbuf_va, 4, 0, 0, 0]), neg(errno::EAGAIN));
            // Dropping the rescued reference outside locks triggers GC and frees the cycle.
            let to_drop = core::mem::take(&mut *rescued.lock());
            kassert_eq!(to_drop.len(), 1);
            drop(to_drop);
            kassert_eq!(syscall(general::__NR_read, [rp[0], rbuf_va, 4, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [rp[0], 0, 0, 0, 0, 0]), 0);

            // 3. Positive control: a client sent into a LIVE listener's pending
            //    connection is NOT collected while the listener stays open.
            let srv2 = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let cli2 = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let p2 = make_pipe(pipe_va)?;
            let sname2 = SockAddr::Unix(UnixName::abstract_name(b"ktest-gc-listener-live").unwrap());
            let slen2 = sname2.encode(&mut enc);
            copy_to_user(addr_va, &enc[..slen2]).map_err(|_| "copy sname2")?;
            kassert_eq!(syscall(general::__NR_bind, [srv2, addr_va, slen2 as u64, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_listen, [srv2, 4, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_connect, [cli2, addr_va, slen2 as u64, 0, 0, 0]), 0);
            kassert_eq!(send_fds(cli2, &[cli2 as i32, p2[1] as i32], base + 256), 1);
            kassert_eq!(syscall(general::__NR_close, [p2[1], 0, 0, 0, 0, 0]), 0);
            // Close cli2: cli2 is now only in flight in srv2's pending connection,
            // which is reachable through srv2! Must NOT be collected.
            kassert_eq!(syscall(general::__NR_close, [cli2, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_read, [p2[0], rbuf_va, 4, 0, 0, 0]), neg(errno::EAGAIN));
            // Accepting and receiving recovers both fds; closing srv2 frees them.
            let acc = syscall(general::__NR_accept4, [srv2, 0, 0, u64::from(general::O_NONBLOCK), 0, 0]);
            kassert!((acc as i64) >= 0);
            kassert_eq!(syscall(general::__NR_close, [acc, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_read, [p2[0], rbuf_va, 4, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [srv2, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [p2[0], 0, 0, 0, 0, 0]), 0);

            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);
            Ok(())
        })?
    }

    pub(super) fn purge_wakes_a_blocked_writer() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let opt_va = base + 16;
            let fill_va = base + 1024;
            let writer_va = base + 3072;
            let fill_chunk = [0x5Au8; 1024];
            copy_to_user(fill_va, &fill_chunk).map_err(|_| "copy fill")?;
            copy_to_user(writer_va, b"wake").map_err(|_| "copy wake")?;
            copy_to_user(opt_va, &4608i32.to_le_bytes()).map_err(|_| "copy sndbuf")?;

            // Part A: dead cycle (stream and seqpacket). `a[0]` is a live writer
            // blocked on `a[1]`'s full receive queue while `a[1]` <-> `b[1]` forms
            // an unreachable cycle. Closing the last external fd runs GC, which
            // purges and closes `a[1]` and wakes `a[0]` with `-EPIPE` (matching
            // Linux v6.12 `unix_destruct_scm` `net/unix/af_unix.c:1872-1885`).
            for ty in [net::SOCK_STREAM, net::SOCK_SEQPACKET] {
                let a = make_socketpair_flags(sv_va, ty, 0)?;
                let b = make_socketpair_flags(sv_va, ty, 0)?;
                kassert_eq!(
                    syscall(
                        general::__NR_setsockopt,
                        [a[0], u64::from(net::SOL_SOCKET), u64::from(net::SO_SNDBUF), opt_va, 4, 0]
                    ),
                    0
                );
                // Put b[1] into a[1] and a[1] into b[1] before filling a[0] -> a[1].
                kassert_eq!(send_bytes_and_fds(a[0], b"x", &[b[1] as i32], u64::from(MSG_DONTWAIT), base), 1);
                kassert_eq!(send_bytes_and_fds(b[0], b"x", &[a[1] as i32], u64::from(MSG_DONTWAIT), base), 1);
                // Fill a[0]'s send buffer until MSG_DONTWAIT returns -EAGAIN.
                let mut filled = false;
                for _ in 0..64 {
                    let rc = syscall(
                        general::__NR_sendto,
                        [a[0], fill_va, fill_chunk.len() as u64, u64::from(MSG_DONTWAIT | MSG_NOSIGNAL), 0, 0],
                    );
                    if rc == neg(errno::EAGAIN) {
                        filled = true;
                        break;
                    }
                    kassert!((rc as i64) > 0);
                }
                kassert!(filled);

                // Spawn a blocking writer on a[0] and confirm it is blocked.
                let tx = a[0];
                let writer = process::spawn_test_thread(move |_| {
                    syscall(general::__NR_sendto, [tx, writer_va, 4, u64::from(MSG_NOSIGNAL), 0, 0])
                })?;
                kassert!(writer.settle());

                // Close every external fd to the cycle -> GC collects it and wakes writer.
                for fd in [b[0], a[1], b[1]] {
                    kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
                }
                kassert_eq!(writer.join()?, neg(errno::EPIPE));
                kassert_eq!(syscall(general::__NR_close, [a[0], 0, 0, 0, 0, 0]), 0);
                kassert_eq!(total_inflight(), 0);
                kassert_eq!(unix_inflight(), 0);
            }

            // Part B: direct `gc_purge` wake verification (stream, seqpacket, and
            // listener pending connection). Confirms `gc_purge_pair` itself records
            // and delivers `POLLOUT | POLLWRNORM` wakes without closing the socket.
            for ty in [net::SOCK_STREAM, net::SOCK_SEQPACKET] {
                let a = make_socketpair_flags(sv_va, ty, 0)?;
                kassert_eq!(
                    syscall(
                        general::__NR_setsockopt,
                        [a[0], u64::from(net::SOL_SOCKET), u64::from(net::SO_SNDBUF), opt_va, 4, 0]
                    ),
                    0
                );
                let mut filled = false;
                for _ in 0..64 {
                    let rc = syscall(
                        general::__NR_sendto,
                        [a[0], fill_va, fill_chunk.len() as u64, u64::from(MSG_DONTWAIT | MSG_NOSIGNAL), 0, 0],
                    );
                    if rc == neg(errno::EAGAIN) {
                        filled = true;
                        break;
                    }
                    kassert!((rc as i64) > 0);
                }
                kassert!(filled);

                let tx = a[0];
                let writer = process::spawn_test_thread(move |_| {
                    syscall(general::__NR_sendto, [tx, writer_va, 4, u64::from(MSG_NOSIGNAL), 0, 0])
                })?;
                kassert!(writer.settle());

                let mut batch = PurgeBatch::new();
                {
                    let rx_file = process::current_file(a[1] as i32).ok_or("rx file")?;
                    let rx_unix = rx_file.sock().and_then(|s| s.as_unix()).ok_or("rx unix")?;
                    rx_unix.gc_purge(&GcHeld::lock(), &mut batch);
                }
                kassert!(batch.wake_count() >= 1);
                let rights = batch.take_rights();
                kassert!(rights.is_empty());
                batch.finish_notifications();
                kassert_eq!(writer.join()?, 4);
                kassert_eq!(syscall(general::__NR_close, [a[0], 0, 0, 0, 0, 0]), 0);
                kassert_eq!(syscall(general::__NR_close, [a[1], 0, 0, 0, 0, 0]), 0);
            }

            // Listener pending connection: `gc_purge` on the listener wakes a client
            // blocked writing into the unaccepted connection's full receive queue.
            let srv = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let cli = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!((srv as i64) >= 0 && (cli as i64) >= 0);
            let mut enc = [0u8; 128];
            let sname = SockAddr::Unix(UnixName::abstract_name(b"ktest-gc-purge-listener-wake").unwrap());
            let slen = sname.encode(&mut enc);
            copy_to_user(base + 64, &enc[..slen]).map_err(|_| "copy sname")?;
            kassert_eq!(syscall(general::__NR_bind, [srv, base + 64, slen as u64, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_listen, [srv, 4, 0, 0, 0, 0]), 0);
            kassert_eq!(
                syscall(
                    general::__NR_setsockopt,
                    [cli, u64::from(net::SOL_SOCKET), u64::from(net::SO_SNDBUF), opt_va, 4, 0]
                ),
                0
            );
            kassert_eq!(syscall(general::__NR_connect, [cli, base + 64, slen as u64, 0, 0, 0]), 0);
            let mut filled = false;
            for _ in 0..64 {
                let rc = syscall(
                    general::__NR_sendto,
                    [cli, fill_va, fill_chunk.len() as u64, u64::from(MSG_DONTWAIT | MSG_NOSIGNAL), 0, 0],
                );
                if rc == neg(errno::EAGAIN) {
                    filled = true;
                    break;
                }
                kassert!((rc as i64) > 0);
            }
            kassert!(filled);

            let writer = process::spawn_test_thread(move |_| {
                syscall(general::__NR_sendto, [cli, writer_va, 4, u64::from(MSG_NOSIGNAL), 0, 0])
            })?;
            kassert!(writer.settle());

            let mut batch = PurgeBatch::new();
            {
                let srv_file = process::current_file(srv as i32).ok_or("srv file")?;
                let srv_unix = srv_file.sock().and_then(|s| s.as_unix()).ok_or("srv unix")?;
                srv_unix.gc_purge(&GcHeld::lock(), &mut batch);
            }
            kassert!(batch.wake_count() >= 1);
            batch.finish_notifications();
            kassert_eq!(writer.join()?, 4);
            kassert_eq!(syscall(general::__NR_close, [cli, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [srv, 0, 0, 0, 0, 0]), 0);

            // Datagram non-mutual queue: `gc_purge` on the receiver wakes a sender
            // blocked on `max_dgram_qlen` (sender's own SendBudget is not full,
            // so only `ep.write_waiter` in `batch.wakes` can wake it).
            let drx = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_DGRAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            let dtx = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_DGRAM), 0, 0, 0, 0]);
            kassert!((drx as i64) >= 0 && (dtx as i64) >= 0);
            let dname = SockAddr::Unix(UnixName::abstract_name(b"ktest-gc-purge-dgram-wake").unwrap());
            let dlen = dname.encode(&mut enc);
            copy_to_user(base + 64, &enc[..dlen]).map_err(|_| "copy dname")?;
            kassert_eq!(syscall(general::__NR_bind, [drx, base + 64, dlen as u64, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_connect, [dtx, base + 64, dlen as u64, 0, 0, 0]), 0);
            let mut dfilled = false;
            for _ in 0..32 {
                let rc = syscall(general::__NR_sendto, [dtx, fill_va, 1, u64::from(MSG_DONTWAIT | MSG_NOSIGNAL), 0, 0]);
                if rc == neg(errno::EAGAIN) {
                    dfilled = true;
                    break;
                }
                kassert_eq!(rc, 1);
            }
            kassert!(dfilled);

            let dwriter = process::spawn_test_thread(move |_| {
                syscall(general::__NR_sendto, [dtx, writer_va, 4, u64::from(MSG_NOSIGNAL), 0, 0])
            })?;
            kassert!(dwriter.settle());

            let mut dbatch = PurgeBatch::new();
            {
                let drx_file = process::current_file(drx as i32).ok_or("drx file")?;
                let drx_unix = drx_file.sock().and_then(|s| s.as_unix()).ok_or("drx unix")?;
                drx_unix.gc_purge(&GcHeld::lock(), &mut dbatch);
            }
            kassert!(dbatch.wake_count() >= 1);
            dbatch.finish_notifications();
            kassert_eq!(dwriter.join()?, 4);
            kassert_eq!(syscall(general::__NR_close, [dtx, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [drx, 0, 0, 0, 0, 0]), 0);

            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);
            Ok(())
        })?
    }

    pub(super) fn restart_cap_forces_exclusive_walk_and_non_unix_doesnt_bump_seq() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let _state_guard = RestoreGcState(GC_STATE.load(Ordering::Acquire));
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;
            let rbuf_va = base + 32;

            // 1. Sending, MSG_PEEK-ing, and receiving a non-unix descriptor (pipe)
            //    must NOT bump `gc_seq`, so plain SCM_RIGHTS traffic cannot restart GC.
            let sv = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            let p = make_pipe(pipe_va)?;
            let seq0 = current_gc_seq();
            kassert_eq!(send_fds(sv[0], &[p[1] as i32], base), 1);
            kassert_eq!(current_gc_seq(), seq0);
            let peek_out = recv_with_cmsg(sv[1], 16, 64, u64::from(MSG_PEEK | MSG_CMSG_CLOEXEC), base)?;
            kassert_eq!(peek_out.rc, 1);
            kassert_eq!(current_gc_seq(), seq0);
            let peek_fd = CmsgIter::new(&peek_out.ctl)
                .next()
                .ok_or("pipe peek cmsg")?
                .map_err(|_| "bad pipe peek cmsg")?
                .rights_fds()
                .map_err(|_| "pipe peek fds")?
                .next()
                .ok_or("pipe peek fd")? as u64;
            let cons_out = recv_with_cmsg(sv[1], 16, 64, 0, base)?;
            kassert_eq!(cons_out.rc, 1);
            kassert_eq!(current_gc_seq(), seq0);
            let cons_fd = CmsgIter::new(&cons_out.ctl)
                .next()
                .ok_or("pipe cons cmsg")?
                .map_err(|_| "bad pipe cons cmsg")?
                .rights_fds()
                .map_err(|_| "pipe cons fds")?
                .next()
                .ok_or("pipe cons fd")? as u64;
            for fd in [peek_fd, cons_fd, p[0], p[1], sv[0], sv[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }

            // 2. Persistent invalidation exhausts the optimistic restart cap,
            // then one exclusive walk collects without waiting for traffic to stop.
            // A freeze must not spend the separate outer rerun budget.
            let a = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let b = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let holder = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            let live = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            kassert_eq!(send_fds(holder[0], &[live[1] as i32], base), 1);
            let trigger_pipe = make_pipe(pipe_va)?;
            let cp = make_pipe(pipe_va)?;
            kassert_eq!(send_fds(a[0], &[b[1] as i32, cp[1] as i32], base), 1);
            kassert_eq!(send_fds(b[0], &[a[1] as i32], base), 1);
            for fd in [a[0], b[0], cp[1], a[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }

            let calls = Arc::new(AtomicUsize::new(0));
            let calls_hook = Arc::clone(&calls);
            let guard = gc_hook::arm_before_seq_check(move |_| {
                if calls_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                    // Simulate a concurrent request during an optimistic walk.
                    let _ = GC_STATE.compare_exchange(GC_RUNNING, GC_RERUN, Ordering::AcqRel, Ordering::Acquire);
                }
                bump_gc_seq();
            });
            // Closing b[1] runs GC; hook perturbs every optimistic attempt.
            kassert_eq!(syscall(general::__NR_close, [b[1], 0, 0, 0, 0, 0]), 0);
            drop(guard);
            kassert_eq!(calls.load(Ordering::SeqCst), MAX_GC_RESTARTS + 1);
            kassert_eq!(GC_STATE.load(Ordering::Acquire), GC_IDLE);
            kassert!(!has_pending_gc());
            // The final walk purged the cycle despite persistent invalidation.
            kassert_eq!(unix_inflight(), 1);
            kassert_eq!(syscall(general::__NR_read, [cp[0], rbuf_va, 4, 0, 0, 0]), 0);

            // The completed rerun leaves no pending work for the next cap check.
            check_inflight_cap().map_err(|_| "pending cap check")?;
            kassert_eq!(GC_STATE.load(Ordering::Acquire), GC_IDLE);
            kassert_eq!(syscall(general::__NR_close, [trigger_pipe[0], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_read, [cp[0], rbuf_va, 4, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [trigger_pipe[1], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [cp[0], 0, 0, 0, 0, 0]), 0);
            for fd in [holder[0], holder[1], live[0], live[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);
            Ok(())
        })?
    }

    pub(super) fn snapshot_grows_vec_past_small_capacity() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let addr_va = base + 64;

            // 1. `snapshot_candidates` with a pre-sized `Vec::with_capacity(4)` when
            //    6 distinct `AF_UNIX` sockets are in flight (all with `end_refs == 1`):
            //    `reserve(n - cap)` would be a no-op (`4 >= 6 - 4`) and spin forever;
            //    `reserve(n)` must grow and return all 6 candidates.
            let holder = make_socketpair(sv_va, net::SOCK_DGRAM)?;
            let mut victims = Vec::new();
            for _ in 0..6 {
                let v = make_socketpair(sv_va, net::SOCK_DGRAM)?;
                kassert_eq!(send_fds(holder[0], &[v[1] as i32], base + 256), 1);
                kassert_eq!(syscall(general::__NR_close, [v[1], 0, 0, 0, 0, 0]), 0);
                victims.push(v[0]);
            }
            kassert_eq!(unix_inflight(), 6);
            let mut candidates = Vec::with_capacity(4);
            let _seq = snapshot_candidates(&mut candidates);
            kassert_eq!(candidates.len(), 6);
            kassert!(candidates.capacity() >= 6);
            drop(candidates);
            for fd in victims {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            for fd in [holder[0], holder[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);

            // 2. `snapshot_listener_conns_into` with initial capacity 4 and 6 pending
            //    connections must grow past 4 and return all 6 without spinning.
            let srv = syscall(
                general::__NR_socket,
                [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
            );
            kassert!((srv as i64) >= 0);
            let mut enc = [0u8; 128];
            let sname = SockAddr::Unix(UnixName::abstract_name(b"ktest-gc-snap-listener").unwrap());
            let slen = sname.encode(&mut enc);
            copy_to_user(addr_va, &enc[..slen]).map_err(|_| "copy sname")?;
            kassert_eq!(syscall(general::__NR_bind, [srv, addr_va, slen as u64, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_listen, [srv, 8, 0, 0, 0, 0]), 0);
            let mut clients = Vec::new();
            for _ in 0..6 {
                let cli = syscall(
                    general::__NR_socket,
                    [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM | general::O_NONBLOCK), 0, 0, 0, 0],
                );
                kassert!((cli as i64) >= 0);
                kassert_eq!(syscall(general::__NR_connect, [cli, addr_va, slen as u64, 0, 0, 0]), 0);
                clients.push(cli);
            }
            let snap = {
                let srv_file = process::current_file(srv as i32).ok_or("srv file")?;
                let srv_unix = srv_file.sock().and_then(|s| s.as_unix()).ok_or("srv unix")?;
                srv_unix.ktest_snapshot_listener_with_cap(&GcHeld::lock(), 4)
            };
            let (len, cap) = snap.ok_or("listener snapshot")?;
            kassert_eq!(len, 6);
            kassert!(cap >= 6);
            for cli in clients {
                kassert_eq!(syscall(general::__NR_close, [cli, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(syscall(general::__NR_close, [srv, 0, 0, 0, 0, 0]), 0);
            Ok(())
        })?
    }

    pub(super) fn outer_rerun_budget_prevents_close_hang() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;
            let rbuf_va = base + 32;

            // Keep `a[1]` and `b[1]` open while queued in each other so every
            // pass finishes normally (`candidates.is_empty()`, 0 inner `gc_seq`
            // restarts). Sustained concurrent `request_or_collect` calls still
            // transition `GC_RUNNING -> GC_RERUN`, so the outer retry budget
            // must bound the caller and leave sticky `GC_PENDING`.
            let a = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let b = make_socketpair(sv_va, net::SOCK_STREAM)?;
            let cp = make_pipe(pipe_va)?;
            let trigger_pipe = make_pipe(pipe_va)?;
            kassert_eq!(send_fds(a[0], &[b[1] as i32, cp[1] as i32], base), 1);
            kassert_eq!(send_fds(b[0], &[a[1] as i32], base), 1);
            for fd in [a[0], b[0], cp[1]] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }

            let passes = Arc::new(AtomicUsize::new(0));
            let passes_hook = Arc::clone(&passes);
            let a1 = a[1];
            let b1 = b[1];
            let guard = gc_hook::arm_after_gc_pass(move || {
                let n = passes_hook.fetch_add(1, Ordering::SeqCst) + 1;
                if n == MAX_GC_RERUNS + 1 {
                    // Drop the last external refs on the final pass; `release_fd`
                    // calls `request_or_collect`, which observes `GC_RUNNING`,
                    // transitions to `GC_RERUN`, and returns without collecting.
                    let _ = syscall(general::__NR_close, [a1, 0, 0, 0, 0, 0]);
                    let _ = syscall(general::__NR_close, [b1, 0, 0, 0, 0, 0]);
                } else if n <= MAX_GC_RERUNS + 8 {
                    // Simulate another thread closing AF_UNIX sockets while
                    // this caller is running.
                    request_or_collect();
                }
            });

            request_or_collect();
            drop(guard);

            // Caller stopped after exhausting the outer rerun budget, left
            // sticky `GC_PENDING`, and did not collect the cycle created on the
            // last pass yet.
            kassert_eq!(passes.load(Ordering::SeqCst), MAX_GC_RERUNS + 1);
            kassert_eq!(GC_STATE.load(Ordering::Acquire), GC_PENDING);
            kassert!(has_pending_gc());
            kassert_eq!(unix_inflight(), 2);
            kassert_eq!(syscall(general::__NR_read, [cp[0], rbuf_va, 4, 0, 0, 0]), neg(errno::EAGAIN));

            // A later trigger (even closing a plain pipe fd) observes
            // `GC_PENDING` and collects the dead cycle cleanly.
            kassert_eq!(syscall(general::__NR_close, [trigger_pipe[0], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(GC_STATE.load(Ordering::Acquire), GC_IDLE);
            kassert_eq!(syscall(general::__NR_read, [cp[0], rbuf_va, 4, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [trigger_pipe[1], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [cp[0], 0, 0, 0, 0, 0]), 0);
            kassert_eq!(total_inflight(), 0);
            kassert_eq!(unix_inflight(), 0);
            Ok(())
        })?
    }
}

/// Exercise splice admission while the collector excludes queue operations.
#[cfg(feature = "ktest")]
pub(crate) fn with_frozen_queues_for_test<T>(f: impl FnOnce() -> T) -> T {
    let held = GcHeld::lock();
    let _frozen = FrozenQueues::acquire(&held);
    f()
}
