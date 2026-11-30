//! Linux inotify watch and queue logic, without VFS hooks or syscalls (#584).
//!
//! [`User`] shares watch/instance accounting across its instances. The kernel
//! must serialize access to each instance; shared per-user accounting is atomic.
//! Watch keys identify inodes, not paths. Path resolution (`IN_ONLYDIR`,
//! `IN_DONT_FOLLOW`) and unlinked-child filtering (`IN_EXCL_UNLINK`) belong to
//! the adapter; their bits are retained as data in [`Watch::mask`].
//!
//! Queue storage is reserved on instance creation, including one overflow slot.
//! Names and watch storage use fallible reservation; account `Arc` allocation
//! follows alloc's OOM policy. Creating instances, adding watches and building
//! events may allocate: never call them under a frame/page-table lock or a
//! PollWaker callback. Read, poll, removal and enqueue of a prepared event do
//! not allocate internally (adapter-owned keys may have destructors). The adapter subscribes before checking [`Inotify::readable`]
//! and wakes readers/subscribers after delivery while serializing queue access.
//! Reads here target kernel byte slices; user-copy faults and blocking are the
//! adapter's responsibility. No filesystem or user-memory access occurs here.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

/// Linux `include/uapi/linux/inotify.h` event and control bits.
pub mod mask {
    pub const IN_ACCESS: u32 = 0x0000_0001;
    pub const IN_MODIFY: u32 = 0x0000_0002;
    pub const IN_ATTRIB: u32 = 0x0000_0004;
    pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
    pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
    pub const IN_OPEN: u32 = 0x0000_0020;
    pub const IN_MOVED_FROM: u32 = 0x0000_0040;
    pub const IN_MOVED_TO: u32 = 0x0000_0080;
    pub const IN_CREATE: u32 = 0x0000_0100;
    pub const IN_DELETE: u32 = 0x0000_0200;
    pub const IN_DELETE_SELF: u32 = 0x0000_0400;
    pub const IN_MOVE_SELF: u32 = 0x0000_0800;
    pub const IN_UNMOUNT: u32 = 0x0000_2000;
    pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
    pub const IN_IGNORED: u32 = 0x0000_8000;
    pub const IN_ONLYDIR: u32 = 0x0100_0000;
    pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
    pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
    pub const IN_MASK_CREATE: u32 = 0x1000_0000;
    pub const IN_MASK_ADD: u32 = 0x2000_0000;
    pub const IN_ISDIR: u32 = 0x4000_0000;
    pub const IN_ONESHOT: u32 = 0x8000_0000;
    pub const IN_CLOSE: u32 = IN_CLOSE_WRITE | IN_CLOSE_NOWRITE;
    pub const IN_MOVE: u32 = IN_MOVED_FROM | IN_MOVED_TO;
    pub const IN_ALL_EVENTS: u32 = 0x0000_0fff;
}
pub use mask::*;

/// Linux's default maximum number of ordinary queued events.
pub const MAX_QUEUED_EVENTS: usize = 16384;
/// Size and name alignment of Linux's `struct inotify_event`.
pub const EVENT_SIZE: usize = 16;

/// Errors returned to the syscall adapter; [`Self::to_errno`] is positive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Errno {
    Inval,
    Exist,
    NoSpace,
    TooManyFiles,
    NoMem,
    WouldBlock,
}
impl Errno {
    pub const fn to_errno(self) -> u32 {
        match self {
            Self::Inval => 22,
            Self::Exist => 17,
            Self::NoSpace => 28,
            Self::TooManyFiles => 24,
            Self::NoMem => 12,
            Self::WouldBlock => 11,
        }
    }
}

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
fn charge(counter: &AtomicUsize, limit: usize) -> Result<(), ()> {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| if n < limit { Some(n + 1) } else { None })
        .map(|_| ())
        .map_err(|_| ())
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
    pub fn create<K: Eq>(&self) -> Result<Inotify<K>, Errno> {
        let a = &self.0;
        if a.instances.load(Ordering::Relaxed) >= a.limits.max_user_instances {
            return Err(Errno::TooManyFiles);
        }
        let limit = a.limits.max_queued_events;
        let mut queue = VecDeque::new();
        queue.try_reserve_exact(limit.checked_add(1).ok_or(Errno::NoMem)?).map_err(|_| Errno::NoMem)?;
        charge(&a.instances, a.limits.max_user_instances).map_err(|_| Errno::TooManyFiles)?;
        Ok(Inotify { user: self.clone(), watches: Vec::new(), last_wd: 0, queue, limit, overflow: false })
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
impl Event {
    pub fn new(wd: i32, mask: u32, cookie: u32, name: &[u8]) -> Result<Self, Errno> {
        // VFS component names have no embedded NUL; bound wire-length arithmetic.
        if name.contains(&0) || name.len() > (u32::MAX as usize).saturating_sub(EVENT_SIZE) {
            return Err(Errno::Inval);
        }
        let mut owned = Vec::new();
        owned.try_reserve_exact(name.len()).map_err(|_| Errno::NoMem)?;
        owned.extend_from_slice(name);
        Ok(Self { wd, mask, cookie, name: owned })
    }
    fn special(wd: i32, mask: u32) -> Self {
        Self { wd, mask, cookie: 0, name: Vec::new() }
    }
    fn name_size(&self) -> usize {
        if self.name.is_empty() { 0 } else { (self.name.len() + EVENT_SIZE) & !(EVENT_SIZE - 1) }
    }
    pub fn encoded_len(&self) -> usize {
        EVENT_SIZE + self.name_size()
    }
    /// Native-endian UAPI header, NUL-terminated name padded to 16 bytes.
    /// Like `copy_event_to_user`, bytes beyond this event are untouched.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let size = self.encoded_len();
        if out.len() < size {
            return Err(Errno::Inval);
        }
        out[..4].copy_from_slice(&self.wd.to_ne_bytes());
        out[4..8].copy_from_slice(&self.mask.to_ne_bytes());
        out[8..12].copy_from_slice(&self.cookie.to_ne_bytes());
        out[12..16].copy_from_slice(&(self.name_size() as u32).to_ne_bytes());
        out[16..size].fill(0);
        out[16..16 + self.name.len()].copy_from_slice(&self.name);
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

/// One inotify description. Watch lookup is linear in the number of watches.
/// Queued events survive watch removal and descriptor reuse, as on Linux.
#[derive(Debug)]
pub struct Inotify<K> {
    user: User,
    watches: Vec<Watch<K>>,
    last_wd: i32,
    queue: VecDeque<Event>,
    limit: usize,
    overflow: bool,
}
impl<K: Eq> Inotify<K> {
    pub fn watch(&self, wd: i32) -> Option<&Watch<K>> {
        self.watches.iter().find(|w| w.wd == wd)
    }
    /// `inotify_update_watch`: replace unless MASK_ADD, fail MASK_CREATE on
    /// an existing inode. `inotify_add_watch` rejects empty event masks and
    /// MASK_ADD|MASK_CREATE, even when the inode already has a watch.
    pub fn add_watch(&mut self, key: K, mask: u32) -> Result<i32, Errno> {
        let allowed = IN_ALL_EVENTS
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
        if mask & IN_ALL_EVENTS == 0
            || mask & !allowed != 0
            || mask & (IN_MASK_ADD | IN_MASK_CREATE) == IN_MASK_ADD | IN_MASK_CREATE
        {
            return Err(Errno::Inval);
        }
        let stored = mask & (IN_ALL_EVENTS | IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_ONESHOT);
        if let Some(w) = self.watches.iter_mut().find(|w| w.key == key) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(Errno::Exist);
            }
            w.mask = if mask & IN_MASK_ADD != 0 { w.mask | stored } else { stored };
            return Ok(w.wd);
        }
        let a = &self.user.0;
        if a.watches.load(Ordering::Relaxed) >= a.limits.max_user_watches {
            return Err(Errno::NoSpace);
        }
        self.watches.try_reserve(1).map_err(|_| Errno::NoMem)?;
        // inotify_idr_add uses cyclic allocation, beginning at 1. Freed holes
        // are not reused until wrap; pending events do not reserve descriptors.
        let mut wd = self.last_wd;
        loop {
            wd = if wd == i32::MAX { 1 } else { wd + 1 };
            if !self.watches.iter().any(|w| w.wd == wd) {
                break;
            }
            if wd == self.last_wd {
                return Err(Errno::NoSpace);
            }
        }
        charge(&a.watches, a.limits.max_user_watches).map_err(|_| Errno::NoSpace)?;
        self.watches.push(Watch { key, wd, mask: stored });
        self.last_wd = wd;
        Ok(wd)
    }
    /// Remove a watch and enqueue IN_IGNORED (`inotify_ignored_and_remove_idr`).
    /// Queue overflow may replace that notification, but removal still occurs.
    pub fn remove_watch(&mut self, wd: i32) -> Result<Delivery, Errno> {
        let i = self.watches.iter().position(|w| w.wd == wd).ok_or(Errno::Inval)?;
        self.watches.swap_remove(i);
        self.user.0.watches.fetch_sub(1, Ordering::Relaxed);
        Ok(self.enqueue(Event::special(wd, IN_IGNORED)))
    }
    /// Deliver an already prepared VFS event after watch-mask filtering.
    /// The adapter supplies the same cookie to both rename halves, even across
    /// instances. ISDIR is metadata, not a matching bit. One-shot watches are
    /// removed after a matching event, including merged or overflowed events
    /// (`inotify_handle_inode_event`). EXCL_UNLINK filtering is the VFS's job.
    /// For inode deletion/unmount, the VFS delivers DELETE_SELF/UNMOUNT then
    /// calls remove_watch to destroy the mark and emit IGNORED.
    pub fn deliver(&mut self, event: Event) -> Delivery {
        let Some(w) = self.watch(event.wd) else {
            return Delivery::Filtered;
        };
        if event.mask & (w.mask & IN_ALL_EVENTS | IN_UNMOUNT) == 0 {
            return Delivery::Filtered;
        }
        let remove = w.mask & IN_ONESHOT != 0;
        let wd = event.wd;
        let result = self.enqueue(event);
        if remove {
            let _ = self.remove_watch(wd);
        }
        result
    }
    fn enqueue(&mut self, event: Event) -> Delivery {
        // fsnotify_add_event checks capacity BEFORE calling inotify_merge.
        if self.queue.len() >= self.limit {
            if !self.overflow {
                self.queue.push_back(Event::special(-1, IN_Q_OVERFLOW));
                self.overflow = true;
            }
            return Delivery::Overflow;
        }
        if self.queue.back().is_some_and(|last| last.merges(&event)) {
            return Delivery::Merged;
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
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, Errno> {
        if !self.readable() {
            return Err(Errno::WouldBlock);
        }
        let mut used = 0;
        while let Some(event) = self.queue.front() {
            if event.encoded_len() > out.len() - used {
                if used == 0 {
                    return Err(Errno::Inval);
                }
                break;
            }
            used += event.encode(&mut out[used..])?;
            if event.mask == IN_Q_OVERFLOW {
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
/// adapter across all instances. Zero is reserved for non-rename events.
#[derive(Debug, Default)]
pub struct Cookies(u32);
impl Cookies {
    pub fn next_cookie(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(1);
        if self.0 == 0 {
            self.0 = 1;
        }
        self.0
    }
}

#[cfg(test)]
mod tests;
