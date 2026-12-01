//! Linux inotify watch and queue logic, without VFS hooks or syscalls (#584).
//!
//! [`User`] shares watch/instance accounting across its instances. The kernel
//! must serialize access to each instance; shared per-user accounting is atomic.
//! Watch keys identify inodes, not paths. Path resolution (`IN_ONLYDIR`,
//! `IN_DONT_FOLLOW`) and unlinked-child filtering (`IN_EXCL_UNLINK`) belong to
//! the adapter; their bits are retained as data in [`Watch::mask`].
//! Mask validation rejects unknown bits, masks with no known bits, and
//! `IN_MASK_ADD | IN_MASK_CREATE` before creating or modifying a watch.
//! Control-only masks such as `IN_ONESHOT` and `IN_ONLYDIR` are accepted.
//!
//! Instances initially reserve one event slot for overflow; the queue grows
//! fallibly during delivery and removal. Read, fionread, readable and the
//! overflow-marker path never allocate. Dropping event names frees heap memory,
//! so none of these operations belongs under page-table/frame-allocator locks
//! or in PollWaker callbacks. Account `Arc` allocation follows alloc's OOM policy.
//! The adapter subscribes before checking [`Inotify::readable`] and wakes
//! readers/subscribers after delivery while serializing queue access.
//! Reads target kernel byte slices and dequeue before the adapter copies out;
//! events are lost on EFAULT, as on Linux. Blocking is the adapter's job.
//! No filesystem or user-memory access occurs here.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};
use linux_raw_sys::errno;

pub use linux_raw_sys::general::{
    IN_ACCESS, IN_ALL_EVENTS, IN_ATTRIB, IN_CLOEXEC, IN_CLOSE, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE,
    IN_DELETE_SELF, IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_IGNORED, IN_ISDIR, IN_MASK_ADD, IN_MASK_CREATE, IN_MODIFY,
    IN_MOVE, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_NONBLOCK, IN_ONESHOT, IN_ONLYDIR, IN_OPEN, IN_Q_OVERFLOW,
    IN_UNMOUNT,
};

const ALL_INOTIFY_BITS: u32 = IN_ALL_EVENTS
    | IN_UNMOUNT
    | IN_Q_OVERFLOW
    | IN_IGNORED
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ISDIR
    | IN_ONESHOT;
const STORED_BITS: u32 = IN_ALL_EVENTS | IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_ONESHOT;

/// Validate before path lookup, as Linux v6.12 does, returning the mask unchanged.
/// Reject unknown bits, masks with no known bits, and IN_MASK_ADD|IN_MASK_CREATE.
/// Control-only masks such as IN_ONESHOT and IN_ONLYDIR are accepted.
pub fn check_mask(mask: u32) -> Result<u32, Errno> {
    if mask & !ALL_INOTIFY_BITS != 0
        || mask & ALL_INOTIFY_BITS == 0
        || mask & (IN_MASK_ADD | IN_MASK_CREATE) == IN_MASK_ADD | IN_MASK_CREATE
    {
        return Err(Errno::Inval);
    }
    Ok(mask)
}

/// Linux's default maximum number of ordinary queued events.
pub const MAX_QUEUED_EVENTS: usize = 16384;
/// Size and name alignment of Linux's `struct inotify_event`.
pub const EVENT_SIZE: usize = 16;

/// Errors returned to the syscall adapter; [`Self::to_errno`] is positive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Errno {
    /// Linux `EINVAL`.
    Inval,
    /// Linux `EEXIST`.
    Exist,
    /// Linux `ENOSPC`.
    NoSpace,
    /// Linux `EMFILE`.
    TooManyFiles,
    /// Linux `ENOMEM`.
    NoMem,
    /// Linux `EAGAIN`.
    WouldBlock,
}
impl Errno {
    pub const fn to_errno(self) -> u32 {
        match self {
            Self::Inval => errno::EINVAL,
            Self::Exist => errno::EEXIST,
            Self::NoSpace => errno::ENOSPC,
            Self::TooManyFiles => errno::EMFILE,
            Self::NoMem => errno::ENOMEM,
            Self::WouldBlock => errno::EAGAIN,
        }
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inval => "EINVAL",
            Self::Exist => "EEXIST",
            Self::NoSpace => "ENOSPC",
            Self::TooManyFiles => "EMFILE",
            Self::NoMem => "ENOMEM",
            Self::WouldBlock => "EAGAIN",
        })
    }
}
impl core::error::Error for Errno {}

/// Per-user quotas and per-instance queue capacity. Watch/instance defaults
/// are policy supplied by the kernel, not hard-coded host-memory heuristics.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_user_watches: usize,
    pub max_user_instances: usize,
    pub max_queued_events: usize,
}
impl Limits {
    /// User quotas with Linux's default per-instance queue capacity.
    pub const fn new(max_user_watches: usize, max_user_instances: usize) -> Self {
        Self { max_user_watches, max_user_instances, max_queued_events: MAX_QUEUED_EVENTS }
    }
}
#[derive(Debug)]
struct Account {
    limits: Limits,
    watches: AtomicUsize,
    instances: AtomicUsize,
}
fn charge(counter: &AtomicUsize, limit: usize) -> bool {
    counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| if n < limit { Some(n + 1) } else { None }).is_ok()
}
/// A single user's shared account. Clones refer to the same quota.
#[derive(Clone, Debug)]
pub struct User(Arc<Account>);
impl User {
    pub fn new(limits: Limits) -> Self {
        Self(Arc::new(Account { limits, watches: AtomicUsize::new(0), instances: AtomicUsize::new(0) }))
    }
    /// Current `(instances, watches)` including all live instances. Each count
    /// is atomic; the pair is not a snapshot against concurrent changes.
    pub fn usage(&self) -> (usize, usize) {
        let a = &self.0;
        (a.instances.load(Ordering::Relaxed), a.watches.load(Ordering::Relaxed))
    }
    /// Create an instance with one reserved event slot (plus inline state and
    /// an account Arc reference), independent of the configured queue limit.
    /// Subsequent events and watches grow storage fallibly as needed.
    pub fn create<K: Eq>(&self) -> Result<Inotify<K>, Errno> {
        let a = &self.0;
        if !charge(&a.instances, a.limits.max_user_instances) {
            return Err(Errno::TooManyFiles);
        }
        let mut queue = VecDeque::new();
        if queue.try_reserve_exact(1).is_err() {
            a.instances.fetch_sub(1, Ordering::Relaxed);
            return Err(Errno::NoMem);
        }
        Ok(Inotify { user: self.clone(), watches: Vec::new(), last_wd: 0, queue, overflow: false })
    }
}

/// Watch on an adapter-defined inode identity. Descriptors are positive.
#[derive(Debug)]
pub struct Watch<K> {
    pub key: K,
    pub wd: i32,
    /// Event and persistent control bits (ADD/CREATE are operations, not stored).
    pub mask: u32,
}

/// Prepared event. Names are raw filename bytes, without a NUL terminator.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: Vec<u8>,
}
// Ensure padded name length and header fit even on 32-bit hosts.
fn valid_name_len(len: usize) -> bool {
    len <= (u32::MAX as usize) - 2 * EVENT_SIZE
}
impl Event {
    /// On NoMem the adapter must call [`Inotify::queue_overflow`].
    /// Only ALL_EVENTS, UNMOUNT and ISDIR bits are accepted; IGNORED and
    /// Q_OVERFLOW are reserved for this core.
    pub fn new(wd: i32, mask: u32, cookie: u32, name: &[u8]) -> Result<Self, Errno> {
        // VFS component names have no embedded NUL; bound wire-length arithmetic.
        if name.contains(&0) || !valid_name_len(name.len()) || mask & !(IN_ALL_EVENTS | IN_UNMOUNT | IN_ISDIR) != 0 {
            return Err(Errno::Inval);
        }
        let mut owned = Vec::new();
        owned.try_reserve_exact(name.len()).map_err(|_| Errno::NoMem)?;
        owned.extend_from_slice(name);
        let mask = if mask & (IN_DELETE_SELF | IN_MOVE_SELF) != 0 { mask & !IN_ISDIR } else { mask };
        Ok(Self { wd, mask, cookie, name: owned })
    }
    fn special(wd: i32, mask: u32) -> Self {
        Self { wd, mask, cookie: 0, name: Vec::new() }
    }
    fn name_size(&self) -> usize {
        if self.name.is_empty() { 0 } else { (self.name.len() + 1).next_multiple_of(EVENT_SIZE) }
    }
    pub fn encoded_len(&self) -> usize {
        EVENT_SIZE + self.name_size()
    }
    /// Native-endian UAPI header; names are padded with NULs to a multiple
    /// of 16 bytes. Nameless events have len 0.
    /// Like `copy_event_to_user`, bytes beyond this event are untouched.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let size = self.encoded_len();
        if out.len() < size {
            return Err(Errno::Inval);
        }
        out[..4].copy_from_slice(&self.wd.to_ne_bytes());
        out[4..8].copy_from_slice(&self.mask.to_ne_bytes());
        out[8..12].copy_from_slice(&self.cookie.to_ne_bytes());
        out[12..EVENT_SIZE].copy_from_slice(&(self.name_size() as u32).to_ne_bytes());
        out[EVENT_SIZE..size].fill(0);
        out[EVENT_SIZE..EVENT_SIZE + self.name.len()].copy_from_slice(&self.name);
        Ok(size)
    }
    fn merges(&self, other: &Self) -> bool {
        // inotify_merge / event_compare: cookie is deliberately NOT compared;
        // IN_IGNORED is a lifetime boundary and must never be merged.
        self.mask & IN_IGNORED == 0 && self.wd == other.wd && self.mask == other.mask && self.name == other.name
    }
}

/// Outcome of delivering an event; all except Filtered imply readable state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Queued,
    Merged,
    Overflow,
    Filtered,
}

/// Delivery status and explicit one-shot removal notification for adapter indices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Delivered {
    pub delivery: Delivery,
    /// Removed descriptor and the outcome of queuing its IN_IGNORED event.
    pub removed: Option<(i32, Delivery)>,
}

/// One inotify description. Watch lookup is linear in the number of watches.
/// On instance drop the adapter must drop its index entries.
/// Queued events survive watch removal and descriptor reuse, as on Linux.
#[derive(Debug)]
pub struct Inotify<K> {
    user: User,
    watches: Vec<Watch<K>>,
    last_wd: i32,
    queue: VecDeque<Event>,
    overflow: bool,
}
fn next_wd(wd: i32) -> i32 {
    if wd == i32::MAX { 1 } else { wd + 1 }
}
impl<K: Eq> Inotify<K> {
    pub fn watch(&self, wd: i32) -> Option<&Watch<K>> {
        self.watches.iter().find(|w| w.wd == wd)
    }
    /// Look up a descriptor by inode identity for adapter index maintenance.
    pub fn wd_of(&self, key: &K) -> Option<i32> {
        self.watches.iter().find(|w| &w.key == key).map(|w| w.wd)
    }
    /// Replace unless MASK_ADD; fail MASK_CREATE on an existing inode.
    /// Reject unknown bits, masks with no known bits, and MASK_ADD|MASK_CREATE
    /// before creating or modifying a watch. Control-only masks are accepted.
    /// The adapter calls [`check_mask`] before resolving the path.
    pub fn add_watch(&mut self, key: K, mask: u32) -> Result<i32, Errno> {
        let mask = check_mask(mask)?;
        let stored = mask & STORED_BITS;
        if let Some(w) = self.watches.iter_mut().find(|w| w.key == key) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(Errno::Exist);
            }
            w.mask = if mask & IN_MASK_ADD != 0 { w.mask | stored } else { stored };
            return Ok(w.wd);
        }
        let a = &self.user.0;
        self.watches.try_reserve(1).map_err(|_| Errno::NoMem)?;
        // inotify_idr_add uses cyclic allocation, beginning at 1. Freed holes
        // are not reused until wrap; pending events do not reserve descriptors.
        let mut wd = self.last_wd;
        let start = next_wd(wd);
        loop {
            wd = next_wd(wd);
            if !self.watches.iter().any(|w| w.wd == wd) {
                break;
            }
            if next_wd(wd) == start {
                return Err(Errno::NoSpace);
            }
        }
        if !charge(&a.watches, a.limits.max_user_watches) {
            return Err(Errno::NoSpace);
        }
        self.watches.push(Watch { key, wd, mask: stored });
        self.last_wd = wd;
        Ok(wd)
    }
    /// Remove a watch and enqueue IN_IGNORED (`inotify_ignored_and_remove_idr`).
    /// Queue overflow may replace that notification, but removal still occurs.
    /// The adapter reads [`Self::watch`] with `wd` first if it needs the key.
    pub fn remove_watch(&mut self, wd: i32) -> Result<Delivery, Errno> {
        let i = self.watches.iter().position(|w| w.wd == wd).ok_or(Errno::Inval)?;
        Ok(self.remove_at(i))
    }
    fn remove_at(&mut self, i: usize) -> Delivery {
        let wd = self.watches.swap_remove(i).wd;
        self.user.0.watches.fetch_sub(1, Ordering::Relaxed);
        self.enqueue(Event::special(wd, IN_IGNORED))
    }
    /// Filters against the watch mask (plus IN_UNMOUNT), then queues.
    /// The adapter supplies the same cookie to both rename halves, even across
    /// instances. ISDIR is metadata, not a matching bit. One-shot watches are
    /// removed after a matching event, including merged or overflowed events
    /// (`inotify_handle_inode_event`). EXCL_UNLINK filtering is the VFS's job.
    /// For inode deletion/unmount, the VFS delivers DELETE_SELF/UNMOUNT then
    /// calls remove_watch to emit IGNORED unless `removed` reports that the
    /// one-shot watch was already removed. Remove that descriptor from the index.
    pub fn deliver(&mut self, event: Event) -> Delivered {
        let Some(i) = self.watches.iter().position(|w| w.wd == event.wd) else {
            return Delivered { delivery: Delivery::Filtered, removed: None };
        };
        let w = &self.watches[i];
        if event.mask & (w.mask & IN_ALL_EVENTS | IN_UNMOUNT) == 0 {
            return Delivered { delivery: Delivery::Filtered, removed: None };
        }
        let remove = w.mask & IN_ONESHOT != 0;
        let wd = event.wd;
        let result = self.enqueue(event);
        let removed = if remove { Some((wd, self.remove_at(i))) } else { None };
        Delivered { delivery: result, removed }
    }
    /// Report an adapter event-allocation failure. Leaves one-shot watches
    /// intact, as Linux does when event allocation fails before delivery.
    /// Never allocates; repeated overflow shares the pending marker.
    pub fn queue_overflow(&mut self) -> Delivery {
        if !self.overflow {
            self.queue.push_back(Event::special(-1, IN_Q_OVERFLOW));
            self.overflow = true;
        }
        Delivery::Overflow
    }
    fn enqueue(&mut self, event: Event) -> Delivery {
        // fsnotify_add_event checks capacity BEFORE calling inotify_merge.
        if self.queue.len() >= self.user.0.limits.max_queued_events {
            return self.queue_overflow();
        }
        if self.queue.back().is_some_and(|last| last.merges(&event)) {
            return Delivery::Merged;
        }
        // Preserve one spare slot until the overflow marker occupies it.
        // Reserve for this event plus that spare, not the configured limit.
        if self.queue.try_reserve(if self.overflow { 1 } else { 2 }).is_err() {
            return self.queue_overflow();
        }
        self.queue.push_back(event);
        Delivery::Queued
    }
    /// Queue non-empty: the kernel maps this to POLLIN | POLLRDNORM.
    pub fn readable(&self) -> bool {
        !self.queue.is_empty()
    }
    /// FIONREAD: total encoded bytes including name padding and overflow.
    pub fn fionread(&self) -> usize {
        self.queue.iter().map(Event::encoded_len).sum()
    }
    /// Read whole records only (`inotify_read` / `get_one_event`). A first
    /// record that does not fit yields EINVAL without dequeue; after progress
    /// it yields a short successful read. An empty queue yields EAGAIN (the
    /// adapter can wait), including a zero-length buffer, as Linux does.
    /// Records are dequeued before the adapter copies out to userspace; an
    /// EFAULT during that copy loses those events, as on Linux.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if !self.readable() {
            return Err(Errno::WouldBlock);
        }
        let mut used = 0;
        while let Some(event) = self.queue.front() {
            match event.encode(&mut out[used..]) {
                Ok(size) => used += size,
                Err(error) if used == 0 => return Err(error),
                Err(_) => break,
            }
            // Event::new rejects Q_OVERFLOW, so only our marker has this bit.
            if event.mask & IN_Q_OVERFLOW != 0 {
                self.overflow = false;
            }
            self.queue.pop_front();
        }
        Ok(used)
    }
}
impl<K> Drop for Inotify<K> {
    fn drop(&mut self) {
        let a = &self.user.0;
        a.instances.fetch_sub(1, Ordering::Relaxed);
        a.watches.fetch_sub(self.watches.len(), Ordering::Relaxed);
    }
}

/// Global rename-cookie sequence (`fsnotify_get_cookie`), shared by the
/// adapter across all instances. Unlike Linux, zero is skipped.
#[derive(Debug, Default)]
pub struct Cookies(AtomicU32);
impl Cookies {
    pub fn next_cookie(&self) -> u32 {
        let previous = self.0.update(Ordering::Relaxed, Ordering::Relaxed, |n| n.wrapping_add(1).max(1));
        previous.wrapping_add(1).max(1)
    }
}

#[cfg(test)]
mod tests;
