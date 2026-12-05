//! Robust lists, backing identities and allocation-free locked futex queues. User faults,
//! scheduler notifications and node destruction happen outside bucket locks.

use alloc::{boxed::Box, sync::Arc};
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicBool, Ordering};
use lumen_futex::{BucketIndex, CancelOutcome, FutexNode, FutexTable, Woken};

use super::{errno, general, process::UserThread};
use crate::{sched, sync::SpinLock, time, user};

/// A private operation never matches a shared operation, even at the same
/// virtual address. Shared keys identify the backing observed under Lock 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FutexKey {
    /// A private operation, scoped to one address space and virtual word.
    Private { space: u64, uaddr: u64 },
    /// A shared operation on process-private memory, scoped to its address space.
    Anon { space: u64, uaddr: u64 },
    /// A page-cache word identified by file identity and byte offset.
    File { file_id: u64, offset: u64 },
    /// A shared anonymous word at an object byte offset, stable across REMOVE
    /// and fork. The never-reused object ID holds no reference to the object.
    SharedAnon { object_id: u64, offset: u64 },
}

/// Resolution may require breaking a writable private file mapping's CoW.
pub(crate) enum KeyResolution {
    Key(FutexKey),
    NeedsWriteFault,
}

const BUCKETS: usize = 256;
const _: () = assert!(BUCKETS.is_power_of_two());

impl FutexKey {
    fn bucket(self) -> usize {
        let (tag, a, b) = match self {
            Self::Private { space, uaddr } => (0, space, uaddr),
            Self::Anon { space, uaddr } => (1, space, uaddr),
            Self::File { file_id, offset } => (2, file_id, offset),
            Self::SharedAnon { object_id, offset } => (3, object_id, offset),
        };
        let mut h = a.rotate_left(17) ^ b ^ tag;
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (h ^ (h >> 31)) as usize & (BUCKETS - 1)
    }
}

struct FutexWaiter {
    bucket: BucketIndex,
    woken: AtomicBool,
    queue: sched::WaitQueue,
}

impl FutexWaiter {
    fn new(bucket: usize) -> Self {
        Self { bucket: BucketIndex::new(bucket), woken: AtomicBool::new(false), queue: sched::WaitQueue::new() }
    }
}

fn cancel(waiter: &Arc<FutexWaiter>) -> CancelOutcome<FutexKey, Arc<FutexWaiter>> {
    waiter.bucket.cancel_in(|b| FUTEX_BUCKETS[b].lock(), |w| Arc::ptr_eq(w, waiter))
}

type Table = FutexTable<FutexKey, Arc<FutexWaiter>>;
static FUTEX_BUCKETS: [SpinLock<Table>; BUCKETS] = [const { SpinLock::new(FutexTable::new()) }; BUCKETS];

fn validate_address(addr: u64) -> Result<(), u32> {
    if !addr.is_multiple_of(4) {
        return Err(errno::EINVAL);
    }
    if !(lumen_vm::USER_MIN..lumen_vm::USER_MAX).contains(&addr) {
        return Err(errno::EFAULT);
    }
    Ok(())
}

pub(super) fn read_word(addr: u64) -> Result<u32, u32> {
    let mut word = [0; 4];
    user::copy_from_user(&mut word, addr).map_err(|_| errno::EFAULT)?;
    Ok(u32::from_ne_bytes(word))
}

fn fault_write(addr: u64) -> Result<(), u32> {
    user::fault_in_writable(addr).map_err(|e| match e {
        user::FaultIn::Fault => errno::EFAULT,
        user::FaultIn::OutOfMemory => errno::ENOMEM,
    })
}

fn key(addr: u64, private: bool) -> Result<FutexKey, u32> {
    validate_address(addr)?;
    let space = sched::current_address_space().ok_or(errno::EFAULT)?;
    if private {
        return Ok(FutexKey::Private { space: space.root().as_u64(), uaddr: addr });
    }
    loop {
        read_word(addr)?;
        if let KeyResolution::Key(key) = space.futex_key(addr)? {
            return Ok(key);
        }
        // A writable private file mapping must be keyed by its private copy
        // even before userspace's first store. Never fault under a bucket.
        fault_write(addr)?;
    }
}

fn notify(woken: Woken<FutexKey, Arc<FutexWaiter>>) -> u64 {
    let count = woken.len() as u64;
    for node in woken {
        let waiter = node.waiter();
        waiter.woken.store(true, Ordering::Release);
        waiter.queue.wake_one();
    }
    count
}

/// Wake matching waiters, notifying and freeing them only after unlocking.
pub fn wake(addr: u64, private: bool, count: i32, bits: NonZeroU32) -> Result<u64, u32> {
    let key = key(addr, private)?;
    let woken = FUTEX_BUCKETS[key.bucket()].lock().wake(key, count, bits);
    Ok(notify(woken))
}

/// Check and enqueue atomically with respect to wakes. A wake that claimed
/// the node wins over a racing timeout or signal, including after requeue.
///
/// `op` carries the caller's raw `futex(2)` operation word (its
/// `FUTEX_PRIVATE_FLAG` bit selects private vs. shared keying, and the full
/// word is recorded in `FUTEX_WAIT` trace events). When Linux tracing accepts
/// the process and the thread entered the wait queue, one `FUTEX_WAIT` event
/// is recorded on exit with total wait duration from entry (`-ERESTARTSYS` is
/// recorded as `-EINTR`).
pub(super) fn wait(addr: u64, op: u32, expected: u32, bits: NonZeroU32, deadline: Option<u64>) -> Result<u64, u32> {
    let private = op & general::FUTEX_PRIVATE_FLAG != 0;
    validate_address(addr)?;
    let waiter = Arc::new(FutexWaiter::new(0));
    let mut node = Box::new(FutexNode::new(waiter.clone(), bits));
    let trace_start = crate::trace::linux_start();
    let mut waited = false;
    let result = loop {
        let key = match key(addr, private) {
            Ok(k) => k,
            Err(e) => break Err(e),
        };
        let mut bucket = FUTEX_BUCKETS[key.bucket()].lock();
        let value = user::read_u32_nofault(addr);
        match value {
            Err(_) => {
                drop(bucket);
                if let Err(e) = read_word(addr) {
                    break Err(e);
                }
                continue;
            }
            Ok(value) if value != expected => break Err(errno::EAGAIN),
            Ok(_) => {}
        }
        waiter.bucket.set(key.bucket());
        bucket.enqueue(key, node);
        drop(bucket);
        let reason = waiter.queue.wait_interruptible(deadline, || waiter.woken.load(Ordering::Acquire));
        waited = true;
        #[cfg(feature = "ktest")]
        cancel_window::pause(addr);
        match cancel(&waiter) {
            CancelOutcome::AlreadyWoken => break Ok(0),
            CancelOutcome::Cancelled(cancelled) => node = cancelled,
        }
        if reason == sched::Wake::TimedOut || deadline.is_some_and(|d| time::now_ns() >= d) {
            break Err(errno::ETIMEDOUT);
        }
        if reason == sched::Wake::Interrupted {
            break Err(super::signal::ERESTARTSYS);
        }
    };
    if waited && let Some((thread, ticks)) = crate::trace::linux_accepted(trace_start) {
        let res = match result {
            Ok(v) => v as i64,
            Err(super::signal::ERESTARTSYS) => -(errno::EINTR as i64),
            Err(e) => -(e as i64),
        };
        crate::trace::record_linux_futex_wait(
            thread.process(),
            lumen_trace::kind::FutexWait { uaddr: addr, ticks, result: res, op },
        );
    }
    result
}

/// Requeue under ascending bucket locks; a comparison fault releases both
/// before paging in and recomputing both keys.
pub(super) fn requeue(
    addr: u64,
    private: bool,
    count: i32,
    dest: u64,
    nr_requeue: i32,
    expected: Option<u32>,
) -> Result<u64, u32> {
    lumen_futex::check_requeue_counts(count, nr_requeue).map_err(|_| errno::EINVAL)?;
    loop {
        let from = key(addr, private)?;
        let to = key(dest, private)?;
        let (b1, b2) = (from.bucket(), to.bucket());
        let mut first = FUTEX_BUCKETS[b1.min(b2)].lock();
        let mut second = (b1 != b2).then(|| FUTEX_BUCKETS[b1.max(b2)].lock());
        if let Some(expected) = expected {
            match user::read_u32_nofault(addr) {
                Err(_) => {
                    drop(second);
                    drop(first);
                    read_word(addr)?;
                    continue;
                }
                Ok(value) if value != expected => return Err(errno::EAGAIN),
                Ok(_) => {}
            }
        }
        let mark = |waiter: &Arc<FutexWaiter>, _| waiter.bucket.set(b2);
        let result = if let Some(second) = second.as_mut() {
            let (src, dst) = if b1 < b2 { (&mut first, second) } else { (second, &mut first) };
            src.requeue_into(from, dst, to, count, nr_requeue, mark)
        } else {
            first.requeue(from, to, count, nr_requeue, mark)
        };
        drop(second);
        drop(first);
        let (woken, moved) = result.map_err(|_| errno::EINVAL)?;
        return Ok(notify(woken) + moved as u64);
    }
}

fn read_u64(addr: u64) -> Result<u64, u32> {
    let mut word = [0; 8];
    user::copy_from_user(&mut word, addr).map_err(|_| errno::EFAULT)?;
    Ok(u64::from_ne_bytes(word))
}

fn owner_died(addr: u64, tid: u32, pending: bool, pi: bool) -> Result<(), u32> {
    validate_address(addr)?;
    loop {
        let word = read_word(addr)?;
        if word & general::FUTEX_TID_MASK != tid {
            if pending && !pi && word & general::FUTEX_TID_MASK == 0 {
                let _ = wake(addr, false, 1, lumen_futex::FUTEX_BITSET_MATCH_ANY);
            }
            return Ok(());
        }
        let new = (word & general::FUTEX_WAITERS) | general::FUTEX_OWNER_DIED;
        match user::cmpxchg_u32(addr, word, new) {
            Err(_) => fault_write(addr)?,
            Ok(found) if found != word => continue,
            Ok(_) => {
                if !pi && word & general::FUTEX_WAITERS != 0 {
                    let _ = wake(addr, false, 1, lumen_futex::FUTEX_BITSET_MATCH_ANY);
                }
                return Ok(());
            }
        }
    }
}

fn walk_robust(head: u64, tid: u32) -> Result<(), u32> {
    let mut bytes = [0; size_of::<general::robust_list_head>()];
    user::copy_from_user(&mut bytes, head).map_err(|_| errno::EFAULT)?;
    // SAFETY: the x86-64 UAPI POD consists of two raw pointers and a long;
    // every bit pattern is valid, all bytes were copied, and no pointer is dereferenced here.
    let header = unsafe { bytes.as_ptr().cast::<general::robust_list_head>().read_unaligned() };
    let mut entry = header.list.next as u64;
    let offset = header.futex_offset as u64;
    let pending = header.list_op_pending as u64;
    for _ in 0..general::ROBUST_LIST_LIMIT {
        let address = entry & !1;
        if address == head {
            break;
        }
        let next = read_u64(address);
        // Lumen has no PI futexes. Still mark a PI owner's death, but leave
        // its wake to PI machinery (Linux's exit_pi_state), never futex_wake.
        if address != pending & !1 {
            owner_died(address.wrapping_add(offset), tid, false, entry & 1 != 0)?;
        }
        // Even an unreadable next pointer must not prevent handling this owner.
        entry = next?;
    }
    if pending & !1 != 0 {
        owner_died((pending & !1).wrapping_add(offset), tid, true, pending & 1 != 0)?;
    }
    Ok(())
}

/// Release a thread's robust list on its old address space, before clearing
/// its child tid. A malformed list aborts cleanup, never the thread's exit.
fn exit_robust_list(thread: &UserThread) {
    let head = thread.take_robust_list();
    if head != 0
        && let Err(error) = walk_robust(head, thread.tid())
    {
        log::debug!(target: "futex", "robust cleanup abandoned: tid={} head={head:#x} errno={error}", thread.tid());
    }
}

/// Release robust locks on the old mm, then clear and wake the child-tid
/// word when another mm user can be waiting. User faults do not prevent exit or exec.
pub fn release_user_sync(thread: &UserThread, mm_shared: bool) {
    exit_robust_list(thread);
    let clear = thread.clear_child_tid();
    if clear != 0 && mm_shared {
        let _ = user::copy_to_user(clear, &0u32.to_ne_bytes());
        let _ = wake(clear, false, 1, lumen_futex::FUTEX_BITSET_MATCH_ANY);
    }
    thread.set_clear_child_tid(0);
}

/// A one-shot test pause after a wait returns and before it cancels its node.
#[cfg(feature = "ktest")]
mod cancel_window {
    use super::*;
    pub(super) struct Pause {
        pub addr: u64,
        pub entered: AtomicBool,
        pub release: AtomicBool,
    }
    pub(super) static ACTIVE: SpinLock<Option<Arc<Pause>>> = SpinLock::new(None);
    pub(super) fn pause(addr: u64) {
        let pause = ACTIVE.lock().as_ref().filter(|p| p.addr == addr).cloned();
        if let Some(pause) = pause {
            pause.entered.store(true, Ordering::Release);
            while !pause.release.load(Ordering::Acquire) {
                time::sleep(1_000_000);
            }
        }
    }
}

crate::ktest!(
    fn futex_cancel_follows_requeue_and_wake_wins() {
        use super::process::{KTEST_USER_VA as A, in_test_process, spawn_test_thread};
        use crate::{kassert, kassert_eq};
        use lumen_futex::FUTEX_BITSET_MATCH_ANY as ANY;
        in_test_process(|_| {
            // Exercise both the one-lock and the ordered two-lock paths.
            for same_bucket in [true, false] {
                let mut seen = [0; FUTEX_BUCKETS.len()];
                let mut pair = None;
                let first_bucket = key(A, true).map_err(|_| "source key")?.bucket();
                // Any 257 distinct words contain a collision in 256 buckets;
                // a collision with one fixed source is not guaranteed.
                for addr in (A..=A + 4 * FUTEX_BUCKETS.len() as u64).step_by(4) {
                    let bucket = key(addr, true).map_err(|_| "candidate key")?.bucket();
                    if same_bucket && seen[bucket] != 0 {
                        pair = Some((seen[bucket], addr));
                        break;
                    }
                    if !same_bucket && bucket != first_bucket {
                        pair = Some((A, addr));
                        break;
                    }
                    seen[bucket] = addr;
                }
                let (source, dest) = pair.ok_or("no destination bucket")?;
                let destination = key(dest, true).map_err(|_| "destination key")?;
                let source_key = key(source, true).map_err(|_| "source key")?;
                kassert_eq!(source_key.bucket() == destination.bucket(), same_bucket);
                // Exercise requeue's notification before any scheduler race:
                // woken is the condition its real blocked thread must observe.
                let waiters: [Arc<FutexWaiter>; 2] =
                    core::array::from_fn(|_| Arc::new(FutexWaiter::new(source_key.bucket())));
                for waiter in &waiters {
                    let node = Box::new(FutexNode::new(waiter.clone(), ANY));
                    FUTEX_BUCKETS[source_key.bucket()].lock().enqueue(source_key, node);
                }
                let requeued = requeue(source, true, 1, dest, 1, Some(0));
                let first_notified = waiters[0].woken.load(Ordering::Acquire);
                let second_notified = waiters[1].woken.load(Ordering::Acquire);
                let wake_rest = wake(dest, true, 2, ANY);
                for waiter in &waiters {
                    drop(cancel(waiter));
                }
                kassert_eq!(requeued, Ok(2));
                kassert!(first_notified);
                kassert!(!second_notified);
                kassert_eq!(wake_rest, Ok(1));
                kassert!(waiters[1].woken.load(Ordering::Acquire));
                let child = spawn_test_thread(move |_| {
                    let result = wait(source, general::FUTEX_WAIT | general::FUTEX_PRIVATE_FLAG, 0, ANY, None);
                    sched::clear_current_sigpending();
                    result
                })?;
                kassert!(child.settle());
                kassert_eq!(requeue(source, true, 0, dest, 1, Some(0)), Ok(1));
                super::signal::raise_for_test(child.thread(), lumen_signal::Signal::USR1);
                kassert_eq!(child.join()?, Err(super::signal::ERESTARTSYS));
                kassert_eq!(FUTEX_BUCKETS[destination.bucket()].lock().count_for_key(destination), 0);
            }
            // Force a signal return, then let a wake claim the node before
            // cancellation. Returning ERESTARTSYS without checking AlreadyWoken fails.
            let pause = Arc::new(cancel_window::Pause {
                addr: A,
                entered: AtomicBool::new(false),
                release: AtomicBool::new(false),
            });
            *cancel_window::ACTIVE.lock() = Some(pause.clone());
            let child = spawn_test_thread(move |_| {
                let result = wait(A, general::FUTEX_WAIT | general::FUTEX_PRIVATE_FLAG, 0, ANY, None);
                sched::clear_current_sigpending();
                result
            })?;
            let blocked = child.settle();
            super::signal::raise_for_test(child.thread(), lumen_signal::Signal::USR1);
            while !pause.entered.load(Ordering::Acquire) && !child.finished() {
                time::sleep(1_000_000);
            }
            let woke = wake(A, true, 1, ANY);
            pause.release.store(true, Ordering::Release);
            let result = child.join()?;
            *cancel_window::ACTIVE.lock() = None;
            kassert!(blocked);
            kassert_eq!(woke, Ok(1));
            kassert_eq!(result, Ok(0));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn robust_walk_checks_owners_pending_and_faults() {
        use super::process::{KTEST_USER_VA as A, current_thread, in_test_process};
        use crate::{kassert, kassert_eq};
        use lumen_futex::FUTEX_BITSET_MATCH_ANY as ANY;
        in_test_process(|tid| {
            let put64 = |addr, word: u64| user::copy_to_user(addr, &word.to_ne_bytes()).map_err(|_| "put64");
            let put32 = |addr, word: u32| user::copy_to_user(addr, &word.to_ne_bytes()).map_err(|_| "put32");
            let head = A;
            let entry = A + 32;
            let pending = A + 64;
            put64(head, entry)?;
            put64(head + 8, 8)?;
            put64(head + 16, pending)?;
            put64(entry, head)?;
            put32(entry + 8, tid | general::FUTEX_WAITERS)?;
            put32(pending + 8, tid)?;
            current_thread().set_robust_list(head);
            exit_robust_list(&current_thread());
            kassert_eq!(current_thread().robust_list(), 0);
            kassert_eq!(read_word(entry + 8), Ok(general::FUTEX_WAITERS | general::FUTEX_OWNER_DIED));
            kassert_eq!(read_word(pending + 8), Ok(general::FUTEX_OWNER_DIED));

            // Pending cleanup may wake a waiter without owning the word;
            // a non-pending entry may not. Check all branches with real nodes.
            for (word, pending, pi, should_wake) in [
                (0, true, false, true),
                (general::FUTEX_WAITERS, true, false, true),
                (tid + 1, true, false, false),
                ((tid + 1) | general::FUTEX_WAITERS, true, false, false),
                (0, false, false, false),
                (0, true, true, false),
            ] {
                put32(entry + 8, word)?;
                let key = key(entry + 8, false).map_err(|_| "key")?;
                let waiter = Arc::new(FutexWaiter::new(key.bucket()));
                let node = Box::new(FutexNode::new(waiter.clone(), ANY));
                FUTEX_BUCKETS[key.bucket()].lock().enqueue(key, node);
                let handled = owner_died(entry + 8, tid, pending, pi);
                let cancelled = cancel(&waiter);
                kassert_eq!(handled, Ok(()));
                kassert_eq!(read_word(entry + 8), Ok(word));
                kassert_eq!(waiter.woken.load(Ordering::Acquire), should_wake);
                kassert_eq!(matches!(cancelled, CancelOutcome::AlreadyWoken), should_wake);
            }
            // PI owners are marked dead, but never get an ordinary wake.
            // A pending entry also linked in the list is processed just once.
            for pi in [false, true] {
                for is_pending in [false, true] {
                    let tagged = entry | u64::from(pi);
                    put64(head, tagged)?;
                    put64(head + 16, if is_pending { tagged } else { 0 })?;
                    put64(entry, head)?;
                    put32(entry + 8, tid | general::FUTEX_WAITERS)?;
                    let key = key(entry + 8, false).map_err(|_| "PI key")?;
                    let waiters: [Arc<FutexWaiter>; 2] =
                        core::array::from_fn(|_| Arc::new(FutexWaiter::new(key.bucket())));
                    for waiter in &waiters {
                        let node = Box::new(FutexNode::new(waiter.clone(), ANY));
                        FUTEX_BUCKETS[key.bucket()].lock().enqueue(key, node);
                    }
                    let result = walk_robust(head, tid);
                    for waiter in &waiters {
                        drop(cancel(waiter));
                    }
                    kassert_eq!(result, Ok(()));
                    kassert_eq!(read_word(entry + 8), Ok(general::FUTEX_WAITERS | general::FUTEX_OWNER_DIED));
                    kassert_eq!(waiters.iter().filter(|w| w.woken.load(Ordering::Acquire)).count(), usize::from(!pi));
                }
            }
            // The next pointer is unreadable but the current futex lies just
            // before it on a mapped page. Handle this owner, then abandon pending.
            let hole = A + super::process::KTEST_USER_LEN;
            put64(head, hole)?;
            put64(head + 8, (-4i64) as u64)?;
            put64(head + 16, pending)?;
            put32(hole - 4, tid)?;
            put32(pending - 4, tid)?;
            kassert_eq!(walk_robust(head, tid), Err(errno::EFAULT));
            kassert_eq!(read_word(hole - 4), Ok(general::FUTEX_OWNER_DIED));
            kassert_eq!(read_word(pending - 4), Ok(tid));
            put64(head, entry)?;
            put64(head + 8, (-4i64) as u64)?;
            put64(head + 16, 0)?;
            put64(entry, head)?;
            put32(entry - 4, tid)?;
            kassert_eq!(walk_robust(head, tid), Ok(()));
            kassert_eq!(read_word(entry - 4), Ok(general::FUTEX_OWNER_DIED));
            // A cyclic userspace list is bounded even when no owner matches.
            put64(entry, entry)?;
            kassert!(walk_robust(head, tid).is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn futex_file_keys_and_private_cow_before_wait() {
        use super::process::{in_test_process, spawn_test_thread};
        use crate::mm::user_vm::{Sharing, file_vm_open};
        use crate::vfs::page_cache::ktest_files::{self, TmpfsVolume};
        use crate::{kassert, kassert_eq};
        use lumen_futex::FUTEX_BITSET_MATCH_ANY as ANY;
        use lumen_vm::{MapPlace, PAGE_SIZE, Prot};
        in_test_process(|_| {
            let volume = TmpfsVolume::new(383, 8 * PAGE_SIZE as usize);
            let file = ktest_files::file(&volume.root, "futex", &[0; 8192])?;
            let other = ktest_files::file(&volume.root, "other", &[0; 4096])?;
            let space = sched::current_address_space().ok_or("space")?;
            let map = |file, offset, prot, sharing| {
                space
                    .mmap_file(
                        MapPlace::Hint(None),
                        PAGE_SIZE,
                        prot,
                        file_vm_open(file)?,
                        offset,
                        sharing,
                        crate::mm::user_vm::MapLock::UNLIMITED,
                    )
                    .map_err(|_| "file mmap")
            };
            let rw = Prot::READ | Prot::WRITE;
            let first = map(&file, 0, rw, Sharing::Shared)?;
            let alias = map(&file, 0, Prot::READ, Sharing::Private)?;
            let next = map(&file, PAGE_SIZE, rw, Sharing::Shared)?;
            let other = map(&other, 0, rw, Sharing::Shared)?;
            kassert_eq!(key(first, false), key(alias, false));
            kassert!(key(first, false).is_ok_and(|k| matches!(k, FutexKey::File { .. })));
            kassert!(key(first, false) != key(first + 4, false));
            kassert!(key(first, false) != key(next, false));
            kassert!(key(first, false) != key(other, false));
            kassert!(key(first, true) != key(alias, true));
            kassert!(key(first, true) != key(first, false));

            // The parent does not resolve this key until WAIT is blocked:
            // probing with requeue beforehand could itself break CoW and hide
            // a missing fault_in_writable in the waiter's key resolution.
            let private = map(&file, 0, rw, Sharing::Private)?;
            let child = spawn_test_thread(move |_| wait(private, general::FUTEX_WAIT, 0, ANY, None))?;
            let blocked = child.settle();
            let stored = user::copy_to_user(private, &1u32.to_ne_bytes());
            let woke = wake(private, false, 1, ANY);
            // On failure, still release the child so the ktest reports rather
            // than hangs. The injected signal cannot turn a missing wake into 0.
            super::signal::raise_for_test(child.thread(), lumen_signal::Signal::USR1);
            let result = child.join()?;
            kassert!(blocked);
            kassert_eq!(stored, Ok(()));
            kassert_eq!(woke, Ok(1));
            kassert_eq!(result, Ok(0));
            kassert_eq!(read_word(first), Ok(0));
            kassert!(key(private, false).is_ok_and(|k| matches!(k, FutexKey::Anon { .. })));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn futex_shared_anon_wakes_after_remove_and_refault() {
        use super::process::{in_test_process, spawn_test_thread};
        use crate::mm::user_vm::{MapLock, Sharing, ktest_any_leaf};
        use crate::sched::UserSpaceGuard;
        use crate::{kassert, kassert_eq};
        use lumen_futex::FUTEX_BITSET_MATCH_ANY as ANY;
        use lumen_vm::{MapPlace, PAGE_SIZE, Prot};
        in_test_process(|_| {
            let space = sched::current_address_space().ok_or("space")?;
            let base = space
                .map_anon_at(
                    MapPlace::Hint(None),
                    2 * PAGE_SIZE,
                    Prot::READ | Prot::WRITE,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "shared mmap")?;
            let addr = base + PAGE_SIZE + 12;
            user::copy_to_user(addr, &7u32.to_ne_bytes()).map_err(|_| "store")?;
            let before = key(addr, false).map_err(|_| "key")?;
            kassert!(matches!(before, FutexKey::SharedAnon { offset, .. } if offset == PAGE_SIZE + 12));
            kassert!(key(addr + 4, false) != Ok(before));
            kassert!(key(addr, true) != Ok(before));
            // Keep the discarded frame alive so refault MUST choose another.
            let old = space.pin_shared_anon_for_test(addr)?;
            let forked = space.fork_copy().map_err(|_| "fork")?;
            let waiter = spawn_test_thread(move |_| {
                let result = wait(addr, general::FUTEX_WAIT, 7, ANY, None);
                sched::clear_current_sigpending();
                result
            })?;
            let blocked = waiter.settle();
            // Collect errors before asserting, and always release the untimed
            // waiter: a regression must fail the test, not hang the suite.
            let checked = Arc::new(SpinLock::new(Err("waker did not run")));
            let output = checked.clone();
            let waker = sched::spawn("futex-waker", move || {
                let result = (|| {
                    let _active = UserSpaceGuard::enter(forked.clone());
                    kassert_eq!(key(addr, false), Ok(before));
                    kassert_eq!(
                        forked.madvise(base + PAGE_SIZE, base + 2 * PAGE_SIZE, general::MADV_REMOVE as i32),
                        Ok(())
                    );
                    kassert_eq!(read_word(addr), Ok(0));
                    kassert!(ktest_any_leaf(&forked, addr)?.phys != old.frame());
                    kassert_eq!(key(addr, false), Ok(before));
                    kassert_eq!(wake(addr, false, 1, ANY), Ok(1));
                    Ok(())
                })();
                *output.lock() = result;
            });
            if let Ok(waker) = waker {
                waker.join();
            }
            super::signal::raise_for_test(waiter.thread(), lumen_signal::Signal::USR1);
            let result = waiter.join()?;
            (*checked.lock())?;
            kassert!(blocked);
            kassert_eq!(result, Ok(0));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn futex_wait_trace_point_respects_filter_and_records_args() {
        use super::process::{KTEST_USER_VA as A, current_process, in_test_process, spawn_test_thread};
        use crate::trace::{LinuxFilter, LinuxFilterGuard};
        use crate::{kassert, kassert_eq};
        use lumen_futex::FUTEX_BITSET_MATCH_ANY as ANY;
        use lumen_trace::kind::FutexWait;
        use lumen_trace::{Event, Stream};

        in_test_process(|pid| {
            let proc = current_process();
            let other = pid.wrapping_add(1000).max(2);
            let op_priv = general::FUTEX_WAIT | general::FUTEX_PRIVATE_FLAG;
            let op_bitset = general::FUTEX_WAIT_BITSET | general::FUTEX_PRIVATE_FLAG;
            let _guard = LinuxFilterGuard::set(LinuxFilter::Off);

            let read_all_futex = |since: &[u64; crate::arch::MAX_CPUS]| -> alloc::vec::Vec<FutexWait> {
                let mut found = alloc::vec::Vec::new();
                let mut out = [Event::default(); 32];
                for (c, &start) in since.iter().enumerate().take(crate::trace::cpus()) {
                    let mut s = start;
                    while let Ok(r) = crate::trace::read(Stream::Linux, c, s, &mut out) {
                        for e in &out[..r.copied] {
                            if e.pid == pid
                                && let Some(fw) = FutexWait::decode(e)
                            {
                                found.push(fw);
                            }
                        }
                        s = r.next;
                        if r.copied == 0 {
                            break;
                        }
                    }
                }
                found
            };
            let snapshot_heads =
                || -> [u64; crate::arch::MAX_CPUS] { core::array::from_fn(|c| crate::trace::head(Stream::Linux, c)) };

            // 1. Off: timed-out wait records nothing and keeps counters at 0.
            let since = snapshot_heads();
            let d = time::now_ns().saturating_add(2_000_000);
            kassert_eq!(wait(A, op_priv, 0, ANY, Some(d)), Err(errno::ETIMEDOUT));
            kassert!(read_all_futex(&since).is_empty());
            kassert_eq!(proc.trace_counters().snapshot(pid).futex_waits, 0);

            // 2. Pid(other): timed-out wait for `pid` is filtered out.
            crate::trace::set_linux_filter(LinuxFilter::Pid(other));
            let since = snapshot_heads();
            let d = time::now_ns().saturating_add(2_000_000);
            kassert_eq!(wait(A, op_priv, 0, ANY, Some(d)), Err(errno::ETIMEDOUT));
            kassert!(read_all_futex(&since).is_empty());
            kassert_eq!(proc.trace_counters().snapshot(pid).futex_waits, 0);

            // 3. Pid(me): timed out -> -ETIMEDOUT, woken -> 0, interrupted -> -EINTR.
            crate::trace::set_linux_filter(LinuxFilter::Pid(pid));
            let since = snapshot_heads();
            let d = time::now_ns().saturating_add(5_000_000);
            kassert_eq!(wait(A, op_priv, 0, ANY, Some(d)), Err(errno::ETIMEDOUT));
            let evs = read_all_futex(&since);
            kassert_eq!(evs.len(), 1);
            kassert_eq!((evs[0].uaddr, evs[0].result, evs[0].op), (A, -(errno::ETIMEDOUT as i64), op_priv));
            kassert!(evs[0].ticks > 0);
            let snap = proc.trace_counters().snapshot(pid);
            kassert_eq!(snap.futex_waits, 1);
            kassert!(snap.futex_wait_ticks >= evs[0].ticks);

            // Woken wait on A + 4 with FUTEX_WAIT_BITSET | PRIVATE.
            let since = snapshot_heads();
            let child = spawn_test_thread(move |_| wait(A + 4, op_bitset, 0, ANY, None))?;
            kassert!(child.settle());
            kassert_eq!(wake(A + 4, true, 1, ANY), Ok(1));
            kassert_eq!(child.join()?, Ok(0));
            let evs = read_all_futex(&since);
            kassert_eq!(evs.len(), 1);
            kassert_eq!((evs[0].uaddr, evs[0].result, evs[0].op), (A + 4, 0, op_bitset));
            kassert!(evs[0].ticks > 0);
            kassert_eq!(proc.trace_counters().snapshot(pid).futex_waits, 2);

            // Interrupted wait on A + 8 returns ERESTARTSYS to caller, but records -EINTR.
            let since = snapshot_heads();
            let child = spawn_test_thread(move |_| {
                let r = wait(A + 8, op_priv, 0, ANY, None);
                sched::clear_current_sigpending();
                r
            })?;
            kassert!(child.settle());
            super::signal::raise_for_test(child.thread(), lumen_signal::Signal::USR1);
            kassert_eq!(child.join()?, Err(super::signal::ERESTARTSYS));
            let evs = read_all_futex(&since);
            kassert_eq!(evs.len(), 1);
            kassert_eq!((evs[0].uaddr, evs[0].result, evs[0].op), (A + 8, -(errno::EINTR as i64), op_priv));
            kassert!(evs[0].ticks > 0);
            kassert_eq!(proc.trace_counters().snapshot(pid).futex_waits, 3);
            Ok(())
        })?
    }
);
