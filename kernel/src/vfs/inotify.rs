//! Kernel inotify adapter over `lumen-inotify` (M10 C1, #601; ARCHITECTURE
//! sections 8, 9 and 10).
//!
//! # Lock ordering (ARCHITECTURE section 9)
//! - [`InotifyInstance::watch_lock`] is a **Lock 0** `SleepMutex`: held across
//!   `inotify_add_watch`, `inotify_rm_watch`, and `close` (path lookup included),
//!   never nested with another Lock 0.
//! - [`INOTIFY_WATCHES`] and [`OPEN_RENAMES`] are **Lock 9c** (`SleepMutex`):
//!   taken only with no Lock 1–9b held (Lock 0 and level 00 may be), never held
//!   together or with 9d, never held across a user copy, and never dropping a
//!   pinned `Arc<dyn VfsInode>` (or `Weak`) while held.
//! - [`InotifyInstance::inner`] is **Lock 9d** (`SleepMutex`): one instance at
//!   a time, with no Lock 1–9c held, never held across a user copy or blocking
//!   wait; [`InotifyInstance::poll`] (10e) and [`InotifyInstance::readers`]
//!   (10f) are woken only after 9d is released.
//!
//! # Lock-free fast path
//! `TOTAL_WATCHES` makes unwatched operations a single atomic load without
//! upgrading `watch_parent` or consulting any lock. When watches exist,
//! `ext4` and `tmpfs` inodes expose a per-inode `AtomicU32` watch counter via
//! `VfsInode::watch_counter`, and `DIR_WATCHES` skips parent upgrades when no
//! directory watch is active.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use lumen_inotify::{
    Cookies, Delivery, Errno, Event, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_ONLYDIR, IN_UNMOUNT, Inotify,
    Limits, MAX_QUEUED_EVENTS, User, Watch, check_mask,
};
use lumen_vfs::procfs::InotifyLimit;
use lumen_vfs::{
    AccessMode, DevId, FsEvent, InodeType, OpenGuard, PollGuard, PollMask, PollWaker, Pollable, ResolveFlags,
    ResolvedPath, VfsCacheOps, VfsError, VfsInode, WatchParent,
};

use crate::linux::errno;
use crate::linux::process::KernelFile;
use crate::linux::signal::ERESTARTSYS;
use crate::sched::{self, WaitQueue};
use crate::sync::{SleepMutex, SpinLock};
use crate::user::copy_to_user;
use crate::vfs::KernelPollHead;

// Tie `lumen_vfs::fsnotify` event bits to `lumen_inotify`'s UAPI constants.
const _: () = {
    use lumen_vfs::fsnotify;
    assert!(fsnotify::ACCESS == lumen_inotify::IN_ACCESS);
    assert!(fsnotify::MODIFY == lumen_inotify::IN_MODIFY);
    assert!(fsnotify::ATTRIB == lumen_inotify::IN_ATTRIB);
    assert!(fsnotify::CLOSE_WRITE == lumen_inotify::IN_CLOSE_WRITE);
    assert!(fsnotify::CLOSE_NOWRITE == lumen_inotify::IN_CLOSE_NOWRITE);
    assert!(fsnotify::OPEN == lumen_inotify::IN_OPEN);
    assert!(fsnotify::MOVED_FROM == lumen_inotify::IN_MOVED_FROM);
    assert!(fsnotify::MOVED_TO == lumen_inotify::IN_MOVED_TO);
    assert!(fsnotify::CREATE == lumen_inotify::IN_CREATE);
    assert!(fsnotify::DELETE == lumen_inotify::IN_DELETE);
    assert!(fsnotify::DELETE_SELF == lumen_inotify::IN_DELETE_SELF);
    assert!(fsnotify::MOVE_SELF == lumen_inotify::IN_MOVE_SELF);
    assert!(fsnotify::ISDIR == lumen_inotify::IN_ISDIR);
};

/// Stable inode identity key for inotify watches (`VfsInode::lock_id()`).
/// `ino` is unsafe as a key because detached unlinks renumber it and freed
/// ext4 inode numbers are reused.
pub type WatchKey = u64;

/// Linux default `/proc/sys/fs/inotify/max_user_instances`.
pub const DEFAULT_MAX_USER_INSTANCES: usize = 128;
/// Minimum RAM-scaled `/proc/sys/fs/inotify/max_user_watches`.
pub const MIN_MAX_USER_WATCHES: usize = 8192;
/// Maximum RAM-scaled `/proc/sys/fs/inotify/max_user_watches`.
pub const MAX_MAX_USER_WATCHES: usize = 1_048_576;
/// Approximate per-watch memory cost used for RAM scaling, matching Linux v6.12's
/// `INOTIFY_WATCH_COST = sizeof(struct inotify_inode_mark) + sizeof(struct inode)` (~1.3 KiB).
const INOTIFY_WATCH_COST: usize = 1300;

/// Stack staging buffer for decoding one event before `copy_to_user`
/// (covers all filenames up to `PATH_MAX` without heap allocation).
const READ_STACK_BUF: usize = 4096;

/// RAM-scaled default for `/proc/sys/fs/inotify/max_user_watches`:
/// 1% of physical RAM divided by [`INOTIFY_WATCH_COST`] (~1.3 KiB, mirroring
/// Linux v6.12 `inotify_user_setup`), clamped to `8192..=1_048_576`.
pub const fn default_max_user_watches(total_frames: usize) -> usize {
    let bytes = (total_frames as u128) * 4096;
    let scaled = (bytes / 100 / (INOTIFY_WATCH_COST as u128)) as usize;
    if scaled < MIN_MAX_USER_WATCHES {
        MIN_MAX_USER_WATCHES
    } else if scaled > MAX_MAX_USER_WATCHES {
        MAX_MAX_USER_WATCHES
    } else {
        scaled
    }
}

struct Watcher {
    inst_id: u64,
    inst: Weak<InotifyInstance>,
    wd: i32,
}

struct WatchEntry {
    inode: Arc<dyn VfsInode>,
    watchers: Vec<Watcher>,
}

/// Live rename override for an open description whose inode was moved after
/// open (`rename_at2` / `RENAME_EXCHANGE`). Matches only open descriptions
/// whose `open_epoch` falls in `[start_epoch, end_epoch)`, so a later `open`
/// through a hard link recreated at the old name keeps its own name.
///
/// Open directory descriptors (`O_DIRECTORY`) and `Cwd` also hold an
/// `OpenGuard`, so an open directory fd continues reporting `getdents64`/
/// `close` events under its renamed parent; unopened directories have
/// `open_count == 0` and never record entries here.
struct RenameLink {
    orig_parent: WatchKey,
    orig_name: Arc<[u8]>,
    start_epoch: u64,
    end_epoch: u64,
    cur_parent_key: WatchKey,
    cur_parent: Weak<dyn VfsInode>,
    cur_name: Arc<[u8]>,
}

/// Global watch registry (Lock 9c).
static INOTIFY_WATCHES: SleepMutex<BTreeMap<WatchKey, WatchEntry>> = SleepMutex::new(BTreeMap::new());

/// Live rename table for open inodes (Lock 9c, never held with `INOTIFY_WATCHES` or 9d).
static OPEN_RENAMES: SleepMutex<BTreeMap<WatchKey, Vec<RenameLink>>> = SleepMutex::new(BTreeMap::new());

/// Global rename-cookie sequence shared across all instances.
static COOKIES: Cookies = Cookies::new();

/// Monotonic per-instance identifier so registry removals match `(inst_id, wd)`.
static NEXT_INST_ID: AtomicU64 = AtomicU64::new(1);

/// Total active watches across all inodes (single-load fast path when 0).
static TOTAL_WATCHES: AtomicU32 = AtomicU32::new(0);

/// Active watches on directories (skips `watch_parent` upgrade when 0).
static DIR_WATCHES: AtomicU32 = AtomicU32::new(0);

/// Count of live watches on inodes without a per-inode atomic watch counter
/// (`VfsInode::watch_counter() == None`, e.g. devfs/procfs).
static UNTRACKED_WATCHES: AtomicU32 = AtomicU32::new(0);

/// Number of inodes currently tracked in [`OPEN_RENAMES`] (fast path when 0).
static OPEN_RENAMES_COUNT: AtomicU32 = AtomicU32::new(0);

/// Shared per-user (root, uid 0) accounting and sysctl limits.
static DEFAULT_USER: SpinLock<Option<User>> = SpinLock::new(None);

fn default_user() -> User {
    if let Some(u) = DEFAULT_USER.lock().clone() {
        return u;
    }
    let total_frames = crate::mm::frame::counts().owned;
    let fresh = User::new(Limits {
        max_user_watches: default_max_user_watches(total_frames),
        max_user_instances: DEFAULT_MAX_USER_INSTANCES,
        max_queued_events: MAX_QUEUED_EVENTS,
    });
    let (chosen, unused) = {
        let mut slot = DEFAULT_USER.lock();
        if let Some(existing) = slot.as_ref() {
            (existing.clone(), Some(fresh))
        } else {
            *slot = Some(fresh.clone());
            (fresh, None)
        }
    };
    drop(unused);
    chosen
}

/// Read one `/proc/sys/fs/inotify/*` limit.
pub fn get_limit(limit: InotifyLimit) -> usize {
    let l = default_user().limits();
    match limit {
        InotifyLimit::MaxUserInstances => l.max_user_instances,
        InotifyLimit::MaxQueuedEvents => l.max_queued_events,
        InotifyLimit::MaxUserWatches => l.max_user_watches,
    }
}

/// Update one `/proc/sys/fs/inotify/*` limit (`max_queued_events` applies to
/// newly created instances, matching Linux v6.12 `inotify_new_group`).
pub fn set_limit(limit: InotifyLimit, val: usize) {
    let u = default_user();
    match limit {
        InotifyLimit::MaxUserInstances => u.set_max_user_instances(val),
        InotifyLimit::MaxQueuedEvents => u.set_max_queued_events(val),
        InotifyLimit::MaxUserWatches => u.set_max_user_watches(val),
    }
}

/// Allocate the next nonzero rename cookie for `VfsTables` hooks.
pub fn next_cookie() -> u32 {
    COOKIES.next_cookie()
}

/// True if `dev` can belong to a mounted filesystem (as opposed to the
/// never-mounted internal pipefs, sockfs, anon_inodefs, nsfs, and memfd tmpfs).
fn is_mountable_dev(dev: DevId) -> bool {
    !matches!(dev, DevId::PIPEFS | DevId::NSFS | DevId::MEMFD | super::anon::ANON_DEV | crate::net::sock::SOCK_DEV)
}

/// Lock-free fast-path check: true if `inode` might have an inotify watch.
/// For `ext4` and `tmpfs` inodes this is a single atomic load.
#[inline]
pub fn is_watched(inode: &dyn VfsInode) -> bool {
    match inode.watch_counter() {
        Some(c) => c.load(Ordering::Acquire) != 0,
        None => UNTRACKED_WATCHES.load(Ordering::Acquire) != 0,
    }
}

fn adjust_atomic(counter: &AtomicU32, delta: i32, name: &'static str) {
    if delta > 0 {
        counter.fetch_add(delta as u32, Ordering::AcqRel);
    } else if delta < 0 {
        let prev = counter.fetch_sub((-delta) as u32, Ordering::AcqRel);
        debug_assert!(prev >= (-delta) as u32, "{name} underflow");
    }
}

fn adjust_count(inode: &dyn VfsInode, delta: i32) {
    let counter = inode.watch_counter().unwrap_or(&UNTRACKED_WATCHES);
    adjust_atomic(counter, delta, "watch_count");
    adjust_atomic(&TOTAL_WATCHES, delta, "TOTAL_WATCHES");
    if inode.inode_type() == InodeType::Dir {
        adjust_atomic(&DIR_WATCHES, delta, "DIR_WATCHES");
    }
}

/// Insert `(inst_id, inst, wd)` into `INOTIFY_WATCHES` (Lock 9c), pinning
/// `inode` and incrementing its watch count. Drops any redundant `Arc` after
/// releasing 9c.
fn registry_insert(key: WatchKey, inode: Arc<dyn VfsInode>, inst_id: u64, inst: Weak<InotifyInstance>, wd: i32) {
    let mut unused_inode = None;
    {
        let mut reg = INOTIFY_WATCHES.lock();
        let entry = match reg.entry(key) {
            alloc::collections::btree_map::Entry::Occupied(o) => {
                unused_inode = Some(inode);
                o.into_mut()
            }
            alloc::collections::btree_map::Entry::Vacant(v) => v.insert(WatchEntry { inode, watchers: Vec::new() }),
        };
        entry.watchers.push(Watcher { inst_id, inst, wd });
        adjust_count(&*entry.inode, 1);
    }
    drop(unused_inode);
}

/// Remove one matching `(inst_id, wd)` from `reg[key]` under Lock 9c, returning
/// the unpinned inode `Arc` if `key`'s watcher list became empty.
fn take_watcher(
    reg: &mut BTreeMap<WatchKey, WatchEntry>,
    key: WatchKey,
    inst_id: u64,
    wd: i32,
) -> Option<Arc<dyn VfsInode>> {
    let entry = reg.get_mut(&key)?;
    let pos = entry.watchers.iter().position(|w| w.inst_id == inst_id && w.wd == wd)?;
    entry.watchers.swap_remove(pos);
    adjust_count(&*entry.inode, -1);
    if entry.watchers.is_empty() { reg.remove(&key).map(|removed| removed.inode) } else { None }
}

/// Remove `(inst_id, wd)` for `key` from `INOTIFY_WATCHES` (Lock 9c), dropping
/// any unpinned `Arc<dyn VfsInode>` after releasing 9c.
fn registry_remove(key: WatchKey, inst_id: u64, wd: i32) {
    let dropped_inode = {
        let mut reg = INOTIFY_WATCHES.lock();
        take_watcher(&mut reg, key, inst_id, wd)
    };
    drop(dropped_inode);
}

/// Remove a batch of watches belonging to `inst_id` from `INOTIFY_WATCHES`
/// (Lock 9c) on instance close, dropping emptied inode `Arc`s after releasing 9c.
fn registry_remove_batch(inst_id: u64, watches: &[Watch<WatchKey>]) {
    if watches.is_empty() {
        return;
    }
    let mut dropped = Vec::new();
    {
        let mut reg = INOTIFY_WATCHES.lock();
        for w in watches {
            if let Some(inode) = take_watcher(&mut reg, w.key, inst_id, w.wd) {
                dropped.push(inode);
            }
        }
    }
    drop(dropped);
}

/// Record that an open `inode` moved from `(old_parent, old_name)` to
/// `(new_parent, new_name)` at `epoch` so open descriptions opened before
/// `epoch` continue delivering parent-directory events to the current directory
/// and name. Re-checks `open_count()` under `OPEN_RENAMES` after a `SeqCst`
/// count update so a racing last close and rename cannot both miss cleanup.
fn on_open_renamed(
    inode: &Arc<dyn VfsInode>,
    old_parent: &Arc<dyn VfsInode>,
    old_name: &[u8],
    new_parent: &Arc<dyn VfsInode>,
    new_name: &[u8],
    epoch: u64,
) {
    let key = inode.lock_id();
    let old_pkey = old_parent.lock_id();
    let new_pkey = new_parent.lock_id();
    let new_weak = Arc::downgrade(new_parent);
    let new_arc: Arc<[u8]> = Arc::from(new_name);
    let mut dropped_weaks: Vec<Weak<dyn VfsInode>> = Vec::new();
    let mut dropped_links: Option<Vec<RenameLink>> = None;
    {
        let mut map = OPEN_RENAMES.lock();
        let was_present = map.contains_key(&key);
        let links = map.entry(key).or_default();
        let mut prev_end = 0u64;
        for link in links.iter_mut() {
            if link.orig_parent == old_pkey && &*link.orig_name == old_name {
                prev_end = prev_end.max(link.end_epoch);
            }
            if link.cur_parent_key == old_pkey && &*link.cur_name == old_name {
                link.cur_parent_key = new_pkey;
                let prev = core::mem::replace(&mut link.cur_parent, Weak::clone(&new_weak));
                dropped_weaks.push(prev);
                link.cur_name = Arc::clone(&new_arc);
            }
        }
        if prev_end < epoch {
            links.push(RenameLink {
                orig_parent: old_pkey,
                orig_name: Arc::from(old_name),
                start_epoch: prev_end,
                end_epoch: epoch,
                cur_parent_key: new_pkey,
                cur_parent: new_weak,
                cur_name: new_arc,
            });
        }
        // Drop any entries that moved back to their opening `(parent, name)`.
        let mut i = 0;
        while i < links.len() {
            if links[i].orig_parent == links[i].cur_parent_key && links[i].orig_name == links[i].cur_name {
                let removed = links.swap_remove(i);
                dropped_weaks.push(removed.cur_parent);
            } else {
                i += 1;
            }
        }
        if links.is_empty() {
            map.remove(&key);
            if was_present {
                OPEN_RENAMES_COUNT.fetch_sub(1, Ordering::SeqCst);
            }
        } else {
            if !was_present {
                OPEN_RENAMES_COUNT.fetch_add(1, Ordering::SeqCst);
            } else {
                core::sync::atomic::fence(Ordering::SeqCst);
            }
            // Dekker re-check against `clear_open_renames`: if the last open
            // reference closed before we observed `open_count() == 0`, drop
            // the entry now so it cannot leak.
            if inode.open_count() == 0 {
                dropped_links = map.remove(&key);
                OPEN_RENAMES_COUNT.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
    drop(dropped_weaks);
    drop(dropped_links);
}

fn clear_open_renames(key: WatchKey) {
    // Pairs with the `SeqCst` update/fence in `on_open_renamed` so a racing
    // last close and rename cannot both skip cleanup.
    core::sync::atomic::fence(Ordering::SeqCst);
    if OPEN_RENAMES_COUNT.load(Ordering::SeqCst) == 0 {
        return;
    }
    let removed = {
        let mut map = OPEN_RENAMES.lock();
        let removed = map.remove(&key);
        if removed.is_some() {
            OPEN_RENAMES_COUNT.fetch_sub(1, Ordering::SeqCst);
        }
        removed
    };
    drop(removed);
}

type LiveParent = (Arc<dyn VfsInode>, Arc<[u8]>);

/// Resolve an open description's current `(parent, name)`, following any
/// renames recorded in [`OPEN_RENAMES`] for its `open_epoch` and returning
/// `None` immediately when no directory watches exist.
fn resolve_current_parent(inode_key: WatchKey, raw_parent: Option<&WatchParent>) -> Option<LiveParent> {
    if DIR_WATCHES.load(Ordering::Acquire) == 0 {
        return None;
    }
    let wp = raw_parent?;
    if OPEN_RENAMES_COUNT.load(Ordering::Acquire) != 0 {
        let renamed = {
            let map = OPEN_RENAMES.lock();
            map.get(&inode_key).and_then(|links| {
                links
                    .iter()
                    .find(|l| {
                        l.orig_parent == wp.parent_key
                            && l.orig_name == wp.name
                            && wp.open_epoch >= l.start_epoch
                            && wp.open_epoch < l.end_epoch
                    })
                    .map(|l| (Weak::clone(&l.cur_parent), Arc::clone(&l.cur_name)))
            })
        };
        if let Some((weak, name)) = renamed {
            return Some((weak.upgrade()?, name));
        }
    }
    Some((wp.parent.upgrade()?, Arc::clone(&wp.name)))
}

/// Kernel object backing an `anon_inode:inotify` file description.
pub struct InotifyInstance {
    id: u64,
    /// Lock 0: serializes `add_watch`, `rm_watch`, and `close` on this instance.
    watch_lock: SleepMutex<()>,
    /// Lock 9d: protects the `lumen-inotify` state and event queue.
    inner: SleepMutex<Inotify<WatchKey>>,
    /// Sequence counter bumped under 9d whenever events are queued or overflowed.
    read_seq: AtomicU64,
    /// Readers blocked in `read(2)` waiting for events.
    readers: WaitQueue,
    /// Poll/epoll readiness head (level 10e).
    poll: KernelPollHead,
}

impl InotifyInstance {
    /// Allocate a new inotify instance charged against the default user account.
    pub fn new() -> Result<Arc<Self>, u32> {
        Self::new_for_user(&default_user())
    }

    fn new_for_user(user: &User) -> Result<Arc<Self>, u32> {
        let inotify = user.create::<WatchKey>().map_err(Errno::to_errno)?;
        let id = NEXT_INST_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(Self {
            id,
            watch_lock: SleepMutex::new(()),
            inner: SleepMutex::new(inotify),
            read_seq: AtomicU64::new(0),
            readers: WaitQueue::new(),
            poll: KernelPollHead::new(),
        }))
    }

    fn note_queued(&self, wake: bool) {
        if wake {
            self.read_seq.fetch_add(1, Ordering::Release);
        }
    }

    fn wake_waiters(&self) {
        self.readers.wake_all();
        self.poll.notify(PollMask::IN | PollMask::RDNORM);
    }

    /// Add or modify a watch (`inotify_add_watch`).
    ///
    /// Validates `mask` before path resolution, serializes under Lock 0
    /// (`watch_lock`), then updates 9d and (only for a newly allocated `wd`)
    /// 9c in two separate phases. After releasing Lock 0, re-checks both
    /// filesystem mount liveness and deletion so a racing `umount` or `unlink`
    /// never leaves an inode pinned permanently.
    pub fn add_watch(
        self: &Arc<Self>,
        mask: u32,
        resolve: impl FnOnce(ResolveFlags) -> Result<Arc<dyn VfsInode>, u32>,
    ) -> Result<i32, u32> {
        let mask = check_mask(mask).map_err(Errno::to_errno)?;
        let flags = ResolveFlags {
            follow_final: mask & IN_DONT_FOLLOW == 0,
            empty_path: false,
            require_dir: mask & IN_ONLYDIR != 0,
        };
        let (wd, is_new, inode) = {
            let _watch_guard = self.watch_lock.lock();
            let inode = resolve(flags)?;
            let key = inode.lock_id();
            // Phase 1 (Lock 9d only).
            let (wd, is_new) = {
                let mut guard = self.inner.lock();
                let existed = guard.wd_of(&key).is_some();
                let wd = guard.add_watch(key, mask).map_err(Errno::to_errno)?;
                (wd, !existed)
            };
            // Phase 2 (Lock 9c only, only if a new wd was allocated).
            if is_new {
                registry_insert(key, Arc::clone(&inode), self.id, Arc::downgrade(self), wd);
            }
            (wd, is_new, inode)
        };
        if is_new {
            let dev = inode.dev_id();
            if is_mountable_dev(dev) && crate::vfs::tables().fs_by_dev(dev).is_none() {
                on_unmount(dev);
            } else {
                check_delete(&inode);
            }
        }
        Ok(wd)
    }

    /// Remove a watch descriptor (`inotify_rm_watch`).
    ///
    /// Serialized under Lock 0 (`watch_lock`); updates 9d (queuing `IN_IGNORED`),
    /// wakes readers after 9d drops, then removes `(self.id, wd)` from 9c.
    pub fn rm_watch(&self, wd: i32) -> Result<(), u32> {
        let _watch_guard = self.watch_lock.lock();
        // Phase 1 (Lock 9d only).
        let (key, wake) = {
            let mut guard = self.inner.lock();
            let Some(key) = guard.watch(wd).map(|w| w.key) else {
                return Err(errno::EINVAL);
            };
            let delivery = guard.remove_watch(wd).map_err(Errno::to_errno)?;
            let wake = delivery != Delivery::Filtered;
            self.note_queued(wake);
            (key, wake)
        };
        if wake {
            self.wake_waiters();
        }
        // Phase 2 (Lock 9c only).
        registry_remove(key, self.id, wd);
        Ok(())
    }

    /// Queued encoded bytes (`ioctl(FIONREAD)`).
    pub fn fionread(&self) -> usize {
        self.inner.lock().fionread()
    }

    /// Read whole encoded `inotify_event` records into user memory at `user_buf`.
    ///
    /// Never copies to user memory under 9d: pops one event at a time via
    /// [`Inotify::read_one`], drops 9d, and copies out, so a faulting copy
    /// loses at most that single event and returns `-EFAULT` even after earlier
    /// events were copied (matching Linux v6.12 `inotify_read`). Returns
    /// `-EINVAL` without popping if the first queued event does not fit in
    /// `count`; returns `-EAGAIN` when empty and `nonblock`, else blocks
    /// interruptibly (`-ERESTARTSYS`).
    pub fn read(&self, user_buf: u64, count: u64, nonblock: bool) -> Result<u64, u32> {
        let mut stack_buf = [0u8; READ_STACK_BUF];
        let mut heap_buf = Vec::new();
        let mut copied = 0usize;
        let total_cap = count as usize;

        enum Pop {
            Event(usize),
            Done,
            Wait(u64),
        }

        loop {
            let remaining = total_cap - copied;
            let pop = {
                let mut guard = self.inner.lock();
                match guard.peek_len() {
                    None if copied > 0 => Pop::Done,
                    None if nonblock => return Err(errno::EAGAIN),
                    None => Pop::Wait(self.read_seq.load(Ordering::Acquire)),
                    Some(next_len) if next_len > remaining => {
                        if copied > 0 {
                            Pop::Done
                        } else {
                            return Err(errno::EINVAL);
                        }
                    }
                    Some(next_len) => {
                        let stage: &mut [u8] = if next_len <= READ_STACK_BUF {
                            &mut stack_buf[..next_len]
                        } else {
                            if heap_buf.len() < next_len {
                                heap_buf.try_reserve_exact(next_len - heap_buf.len()).map_err(|_| errno::ENOMEM)?;
                                heap_buf.resize(next_len, 0);
                            }
                            &mut heap_buf[..next_len]
                        };
                        Pop::Event(guard.read_one(stage).map_err(Errno::to_errno)?)
                    }
                }
            };
            match pop {
                Pop::Done => return Ok(copied as u64),
                Pop::Event(n) => {
                    let src = if n <= READ_STACK_BUF { &stack_buf[..n] } else { &heap_buf[..n] };
                    let Some(dst) = user_buf.checked_add(copied as u64) else {
                        return Err(errno::EFAULT);
                    };
                    if copy_to_user(dst, src).is_err() {
                        return Err(errno::EFAULT);
                    }
                    copied += n;
                }
                Pop::Wait(seen) => {
                    if self.readers.wait_interruptible(None, || self.read_seq.load(Ordering::Acquire) != seen)
                        == sched::Wake::Interrupted
                    {
                        return Err(ERESTARTSYS);
                    }
                }
            }
        }
    }

    /// Idempotent teardown called when the last reference to the inotify open
    /// file description closes (`AnonObj::release`). Removes every watch of
    /// this instance from `INOTIFY_WATCHES` and drops their pinned inode `Arc`s
    /// outside 9c and 9d.
    pub fn close(&self) {
        let _watch_guard = self.watch_lock.lock();
        let watches = self.inner.lock().clear_watches();
        registry_remove_batch(self.id, &watches);
    }
}

impl Pollable for InotifyInstance {
    fn poll(&self, _mode: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        // Subscribe BEFORE checking readable under 9d so no wake is lost.
        let guard = waker.map(|w| self.poll.subscribe(Arc::clone(w)));
        let readable = self.inner.lock().readable();
        let mask = if readable { PollMask::IN | PollMask::RDNORM } else { PollMask::EMPTY };
        (mask, guard)
    }
}

/// Snapshot `(inst, wd)` watchers for `key` under Lock 9c and release 9c.
fn snapshot_watchers(key: WatchKey) -> Vec<(Weak<InotifyInstance>, i32)> {
    let reg = INOTIFY_WATCHES.lock();
    let Some(entry) = reg.get(&key) else {
        return Vec::new();
    };
    entry.watchers.iter().map(|w| (Weak::clone(&w.inst), w.wd)).collect()
}

/// Deliver one event under Lock 9d, returning `(should_wake, oneshot_removed_wd)`.
fn deliver_locked(guard: &mut Inotify<WatchKey>, wd: i32, mask: u32, cookie: u32, name: &[u8]) -> (bool, Option<i32>) {
    match Event::new(wd, mask, cookie, name) {
        Ok(ev) => {
            let delivered = guard.deliver(ev);
            let wake = delivered.delivery != Delivery::Filtered || delivered.removed.is_some();
            (wake, delivered.removed.map(|(w, _)| w))
        }
        Err(Errno::NoMem) => {
            let _ = guard.queue_overflow();
            (true, None)
        }
        Err(_) => (false, None),
    }
}

fn deliver_to_instance(
    inst: &InotifyInstance,
    key: WatchKey,
    wd: i32,
    mask: u32,
    cookie: u32,
    name: &[u8],
    unlinked: bool,
) {
    let (wake, oneshot_wd) = {
        let mut guard = inst.inner.lock();
        let Some(watch) = guard.watch(wd) else {
            return;
        };
        if unlinked && (watch.mask & IN_EXCL_UNLINK != 0) {
            return;
        }
        let (wake, oneshot_wd) = deliver_locked(&mut guard, wd, mask, cookie, name);
        inst.note_queued(wake);
        (wake, oneshot_wd)
    };
    if wake {
        inst.wake_waiters();
    }
    if let Some(removed_wd) = oneshot_wd {
        registry_remove(key, inst.id, removed_wd);
    }
}

/// Deliver an event to all watchers of `target` (no Lock 1–9b held).
pub fn deliver_to_inode(target: &Arc<dyn VfsInode>, mask: u32, cookie: u32, name: &[u8], unlinked: bool) {
    if !is_watched(&**target) {
        return;
    }
    let key = target.lock_id();
    let watchers = snapshot_watchers(key);
    for (weak_inst, wd) in watchers {
        if let Some(inst) = weak_inst.upgrade() {
            deliver_to_instance(&inst, key, wd, mask, cookie, name, unlinked);
        }
    }
}

fn deliver_parent_and_child(
    inode: &Arc<dyn VfsInode>,
    parent: Option<(&Arc<dyn VfsInode>, &[u8])>,
    mask: u32,
    excl_unlink: bool,
) {
    let inode_watched = is_watched(&**inode);
    let watched_parent = parent.filter(|(p, _)| is_watched(&***p));
    if !inode_watched && watched_parent.is_none() {
        return;
    }
    // Linux v6.12 applies `IN_EXCL_UNLINK` only to path events
    // (`FSNOTIFY_EVENT_PATH`: open, read/write data, close), never to dentry
    // attribute/truncate/utimes changes (`FSNOTIFY_EVENT_DENTRY`). Compute
    // unlinked state from the inode outside 9c/9d.
    let unlinked = excl_unlink && is_unlinked_inode(&**inode);
    let full_mask = mask | lumen_vfs::fsnotify::isdir_bit(&**inode);
    // Linux order: within one instance, the parent directory's event precedes
    // the child inode's own event.
    if let Some((parent_inode, name)) = watched_parent {
        deliver_to_inode(parent_inode, full_mask, 0, name, unlinked);
    }
    if inode_watched {
        deliver_to_inode(inode, full_mask, 0, b"", unlinked);
    }
}

/// Deliver a dentry attribute/truncate/utimes change (`fsnotify_change`) for a
/// path-resolved [`ResolvedPath`] with no Lock 1–9b held (single atomic load
/// when no watches exist; not filtered by `IN_EXCL_UNLINK`).
pub fn notify_resolved(resolved: &ResolvedPath, mask: u32) {
    if TOTAL_WATCHES.load(Ordering::Acquire) == 0 {
        return;
    }
    let parent_ref = resolved.parent.as_ref().map(|(p, n)| (p, n.as_slice()));
    deliver_parent_and_child(resolved.inode(), parent_ref, mask, false);
}

/// Deliver a file/attribute/data event for an open `inode` and its raw
/// [`WatchParent`] (used by [`notify_fd`], [`notify_fd_change`], `ExecGuard`,
/// and `finish_gone_files`), following renames and paying one atomic load when
/// no watches exist. Pass `excl_unlink = true` for path events (open, data
/// read/write, close) and `false` for dentry changes (fchmod, fchown,
/// ftruncate, futimens).
pub fn notify_open_inode(inode: &Arc<dyn VfsInode>, raw_parent: Option<&WatchParent>, mask: u32, excl_unlink: bool) {
    if TOTAL_WATCHES.load(Ordering::Acquire) == 0 {
        return;
    }
    let resolved = resolve_current_parent(inode.lock_id(), raw_parent);
    let parent_ref = resolved.as_ref().map(|(p, n)| (p, &**n));
    deliver_parent_and_child(inode, parent_ref, mask, excl_unlink);
}

/// Deliver a path event (open, data access/modify, close) on an open
/// [`KernelFile`] with no Lock 1–9b held (`IN_EXCL_UNLINK` applies).
#[inline]
pub fn notify_fd(file: &KernelFile, mask: u32) {
    notify_open_inode(file.inode(), file.watch_parent_raw(), mask, true);
}

/// Deliver a dentry change (`fchmod`, `fchown`, `ftruncate`, `futimens`) on an
/// open [`KernelFile`] with no Lock 1–9b held (`IN_EXCL_UNLINK` does not apply).
#[inline]
pub fn notify_fd_change(file: &KernelFile, mask: u32) {
    notify_open_inode(file.inode(), file.watch_parent_raw(), mask, false);
}

fn deliver_terminal_and_remove(inst: &InotifyInstance, wd: i32, terminal_mask: u32) {
    let wake = {
        let mut guard = inst.inner.lock();
        if guard.watch(wd).is_none() {
            return;
        }
        let (mut wake, removed_by_oneshot) = deliver_locked(&mut guard, wd, terminal_mask, 0, b"");
        if removed_by_oneshot.is_none()
            && let Ok(delivery) = guard.remove_watch(wd)
            && delivery != Delivery::Filtered
        {
            wake = true;
        }
        inst.note_queued(wake);
        wake
    };
    if wake {
        inst.wake_waiters();
    }
}

fn detach_entries(entries: Vec<WatchEntry>, terminal_mask: u32) {
    for entry in &entries {
        // Linux `fsnotify_inode` sets `IN_ISDIR` on `IN_UNMOUNT` for directory
        // watches and strips it only from `IN_DELETE_SELF` / `IN_MOVE_SELF`.
        let mask = if terminal_mask == IN_UNMOUNT {
            terminal_mask | lumen_vfs::fsnotify::isdir_bit(&*entry.inode)
        } else {
            terminal_mask
        };
        for watcher in &entry.watchers {
            if let Some(inst) = watcher.inst.upgrade() {
                deliver_terminal_and_remove(&inst, watcher.wd, mask);
            }
        }
    }
    // Drop pinned inode `Arc`s after 9c and 9d are released.
    drop(entries);
}

fn is_unlinked_inode(inode: &dyn VfsInode) -> bool {
    inode.is_detached()
        || match inode.stat() {
            Ok(meta) => meta.nlink == 0,
            Err(VfsError::NoEnt) => true,
            Err(_) => false,
        }
}

/// Cleanup when an inode's `open_count` reaches 0 (last close, uninstalled
/// `KernelFile` drop, `ExecGuard` drop, unmap, or `cwd` drop): unconditionally
/// clears any open-rename entries and runs [`check_delete`].
pub fn on_last_open_closed(inode: &Arc<dyn VfsInode>) {
    clear_open_renames(inode.lock_id());
    check_delete(inode);
}

/// Release `guard` early and, if `open_count` dropped to 0, run
/// [`on_last_open_closed`] (no Lock 1–9b held).
#[inline]
pub fn release_open(guard: &OpenGuard) {
    if guard.release_early() == Some(0) {
        on_last_open_closed(guard.inode());
    }
}

/// After dropping an `OpenGuard` holder (`Cwd`, `Mapped`, or VFS check), run
/// [`on_last_open_closed`] whenever `inode.open_count() == 0` (no Lock 1–9b
/// held; never gated on `is_watched` so `OPEN_RENAMES` cannot leak).
#[inline]
pub fn recheck_after_drop(inode: &Arc<dyn VfsInode>) {
    if inode.open_count() == 0 {
        on_last_open_closed(inode);
    }
}

/// Check the deletion condition (`nlink == 0 && open_count == 0 && Mappers empty`)
/// on `inode` with no Lock 1–9b held.
///
/// Called at every deletion checkpoint: after `unlink_at`/`rmdir`, after
/// `rename_at2` overwrites a victim, at last close / uninstalled `KernelFile`
/// or `ExecGuard` drop, after unmap TLB shootdown, after `add_watch` inserts
/// a new watch, and after `cwd` drop / process exit.
///
/// When it holds, removes `inode`'s entries from `INOTIFY_WATCHES` (9c),
/// delivers `IN_DELETE_SELF` then `IN_IGNORED` to each watcher (9d), wakes
/// readers after 9d drops, and drops the watches' pinned `Arc`s so the inode
/// can be freed.
pub fn check_delete(inode: &Arc<dyn VfsInode>) {
    if !is_watched(&**inode) {
        return;
    }
    // Fast bail-out before `stat()` when still open or mapped.
    if inode.open_count() != 0 || !crate::vfs::page_cache::mappers_empty(&**inode) {
        return;
    }
    if !is_unlinked_inode(&**inode) {
        return;
    }
    // Re-check after observing `nlink == 0`: a concurrent `open` + `unlink`
    // could have raised `open_count` between the fast bail-out and `stat()`.
    if inode.open_count() != 0 || !crate::vfs::page_cache::mappers_empty(&**inode) {
        return;
    }

    let key = inode.lock_id();
    let removed = {
        let mut reg = INOTIFY_WATCHES.lock();
        if let Some(entry) = reg.remove(&key) {
            adjust_count(&*entry.inode, -(entry.watchers.len() as i32));
            Some(entry)
        } else {
            None
        }
    };
    if let Some(entry) = removed {
        detach_entries(alloc::vec![entry], IN_DELETE_SELF);
    }
}

/// Unmount hook: deliver `IN_UNMOUNT` (with `IN_ISDIR` on directories) then
/// `IN_IGNORED` to every watch on filesystem `dev`, detach all its registry
/// entries (9c), and drop the pinned inode `Arc`s outside 9c and 9d.
pub fn on_unmount(dev: DevId) {
    let removed: Vec<WatchEntry> = {
        let mut reg = INOTIFY_WATCHES.lock();
        reg.extract_if(.., |_, e| e.inode.dev_id() == dev)
            .map(|(_, entry)| {
                adjust_count(&*entry.inode, -(entry.watchers.len() as i32));
                entry
            })
            .collect()
    };
    detach_entries(removed, IN_UNMOUNT);
}

/// Callback installed on `vfs::TABLES` (`FsNotifyHooks::emit`) for post-lock
/// VFS namespace and unmount notifications.
pub fn emit_from_vfs(event: FsEvent<'_>) {
    match event {
        FsEvent::Watch { target, mask, cookie, name } => {
            deliver_to_inode(target, mask, cookie, name.unwrap_or(b""), false);
        }
        FsEvent::Renamed { inode, old_parent, old_name, new_parent, new_name, epoch } => {
            on_open_renamed(inode, old_parent, old_name, new_parent, new_name, epoch);
        }
        FsEvent::CheckDelete { inode } => recheck_after_drop(inode),
        FsEvent::Unmount { dev } => on_unmount(dev),
    }
}

/// Number of entries currently in `INOTIFY_WATCHES` (for ktests).
#[cfg(feature = "ktest")]
pub(crate) fn registry_watch_count(key: WatchKey) -> usize {
    INOTIFY_WATCHES.lock().get(&key).map_or(0, |e| e.watchers.len())
}

#[cfg(feature = "ktest")]
mod tests {
    use alloc::format;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use lumen_inotify::{
        EVENT_SIZE, IN_ACCESS, IN_ALL_EVENTS, IN_ATTRIB, IN_CLOEXEC, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE,
        IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_IGNORED, IN_ISDIR, IN_MASK_ADD, IN_MASK_CREATE,
        IN_MODIFY, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_NONBLOCK, IN_ONESHOT, IN_ONLYDIR, IN_OPEN,
        IN_Q_OVERFLOW, IN_UNMOUNT,
    };
    use lumen_vfs::{FileSystem, OpenFlags, PollMask, SetTime};
    use lumen_vm::{MapPlace, Prot};

    use super::*;
    use crate::arch::syscall::SyscallFrame;
    use crate::linux::{errno, general, ioctl, process};
    use crate::mm::user_vm::{MappedFile, Sharing};
    use crate::user::{copy_from_user, copy_to_user};
    use crate::{kassert, kassert_eq};

    #[derive(Debug, PartialEq, Eq)]
    struct Decoded {
        wd: i32,
        mask: u32,
        cookie: u32,
        name: Vec<u8>,
    }

    fn wc(inode: &dyn VfsInode) -> Option<u32> {
        inode.watch_counter().map(|c| c.load(Ordering::Acquire))
    }

    fn call(nr: u32, a: [u64; 6]) -> u64 {
        let mut frame = SyscallFrame {
            rax: u64::from(nr),
            rdi: a[0],
            rsi: a[1],
            rdx: a[2],
            r10: a[3],
            r8: a[4],
            r9: a[5],
            ..SyscallFrame::default()
        };
        let _ = crate::linux::syscall::dispatch(&mut frame);
        frame.rax
    }

    fn neg(e: u32) -> u64 {
        -(e as i64) as u64
    }

    fn put_cstr(va: u64, s: &[u8]) -> Result<u64, &'static str> {
        let mut buf = s.to_vec();
        buf.push(0);
        copy_to_user(va, &buf).map_err(|_| "copy_to_user cstr")?;
        Ok(va)
    }

    fn put_times(va: u64, times: [(i64, i64); 2]) -> Result<u64, &'static str> {
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&times[0].0.to_ne_bytes());
        raw[8..16].copy_from_slice(&times[0].1.to_ne_bytes());
        raw[16..24].copy_from_slice(&times[1].0.to_ne_bytes());
        raw[24..32].copy_from_slice(&times[1].1.to_ne_bytes());
        copy_to_user(va, &raw).map_err(|_| "copy_to_user times")?;
        Ok(va)
    }

    fn decode_events(raw: &[u8]) -> Result<Vec<Decoded>, &'static str> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < raw.len() {
            if off + EVENT_SIZE > raw.len() {
                return Err("truncated inotify header");
            }
            let wd = i32::from_ne_bytes(raw[off..off + 4].try_into().map_err(|_| "wd")?);
            let mask = u32::from_ne_bytes(raw[off + 4..off + 8].try_into().map_err(|_| "mask")?);
            let cookie = u32::from_ne_bytes(raw[off + 8..off + 12].try_into().map_err(|_| "cookie")?);
            let len = u32::from_ne_bytes(raw[off + 12..off + 16].try_into().map_err(|_| "len")?) as usize;
            if !len.is_multiple_of(EVENT_SIZE) || off + EVENT_SIZE + len > raw.len() {
                return Err("bad inotify name len");
            }
            let name_bytes = &raw[off + EVENT_SIZE..off + EVENT_SIZE + len];
            let end = name_bytes.iter().position(|&b| b == 0).unwrap_or(len);
            out.push(Decoded { wd, mask, cookie, name: name_bytes[..end].to_vec() });
            off += EVENT_SIZE + len;
        }
        Ok(out)
    }

    fn read_events(fd: u64, buf_va: u64) -> Result<Vec<Decoded>, &'static str> {
        let n = call(general::__NR_read, [fd, buf_va, 4096, 0, 0, 0]);
        if n == neg(errno::EAGAIN) {
            return Ok(Vec::new());
        }
        if (n as i64) < 0 {
            crate::ktest::diag(format_args!("inotify read failed: {}", n as i64));
            return Err("inotify read failed");
        }
        let mut raw = alloc::vec![0u8; n as usize];
        copy_from_user(&mut raw, buf_va).map_err(|_| "copy_from_user events")?;
        decode_events(&raw)
    }

    fn add_watch(fd: u64, path_va: u64, path: &[u8], mask: u32) -> Result<i32, &'static str> {
        put_cstr(path_va, path)?;
        let ret = call(general::__NR_inotify_add_watch, [fd, path_va, u64::from(mask), 0, 0, 0]);
        if (ret as i64) < 0 {
            crate::ktest::diag(format_args!("add_watch {:?} mask {mask:#x} failed: {}", path, ret as i64));
            return Err("inotify_add_watch failed");
        }
        Ok(ret as i32)
    }

    fn ev_summary(evs: &[Decoded]) -> Vec<(i32, u32, &[u8])> {
        evs.iter().map(|e| (e.wd, e.mask, e.name.as_slice())).collect()
    }

    crate::ktest!(
        fn inotify_memfd_inode_access_and_modify() {
            process::in_test_process(|_| {
                let path = process::KTEST_USER_VA;
                let buf = path + 4096;
                put_cstr(path, b"inotify-memfd")?;
                let fd = call(general::__NR_memfd_create, [path, 0, 0, 0, 0, 0]);
                kassert!((fd as i64) >= 0);
                let ifd = call(general::__NR_inotify_init1, [u64::from(IN_NONBLOCK), 0, 0, 0, 0, 0]);
                kassert!((ifd as i64) >= 0);
                let fd_path = alloc::format!("/proc/self/fd/{fd}");
                let wd = add_watch(ifd, path, fd_path.as_bytes(), IN_ACCESS | IN_MODIFY)?;
                // The internal memfd device has no mount-table entry; the watch
                // must survive add_watch's mount-liveness and deletion checks.
                kassert!(read_events(ifd, buf)?.is_empty());
                copy_to_user(buf, b"x").map_err(|_| "memfd data")?;
                kassert_eq!(call(general::__NR_write, [fd, buf, 1, 0, 0, 0]), 1);
                kassert_eq!(call(general::__NR_pread64, [fd, buf, 1, 0, 0, 0]), 1);
                let events = read_events(ifd, buf)?;
                kassert_eq!(
                    ev_summary(&events),
                    alloc::vec![(wd, IN_MODIFY, b"".as_slice()), (wd, IN_ACCESS, b"".as_slice()),]
                );
                kassert_eq!(call(general::__NR_close, [ifd, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn inotify_c2_transfers_vectors_and_fallocate() {
            process::in_test_process(|_| {
                let path = process::KTEST_USER_VA;
                let buf = path + 4096;
                let scratch = path + 8192;
                put_cstr(path, b"inotify-c2")?;
                let src = call(general::__NR_memfd_create, [path, 0, 0, 0, 0, 0]);
                let dst = call(general::__NR_memfd_create, [path, 0, 0, 0, 0, 0]);
                kassert!((src as i64) >= 0 && (dst as i64) >= 0);
                copy_to_user(buf, b"abcd").map_err(|_| "payload")?;
                kassert_eq!(call(general::__NR_pwrite64, [src, buf, 4, 0, 0, 0]), 4);
                let ifd = call(general::__NR_inotify_init1, [u64::from(IN_NONBLOCK), 0, 0, 0, 0, 0]);
                kassert!((ifd as i64) >= 0);
                let sw = add_watch(ifd, path, alloc::format!("/proc/self/fd/{src}").as_bytes(), IN_ACCESS | IN_MODIFY)?;
                let dw = add_watch(ifd, path, alloc::format!("/proc/self/fd/{dst}").as_bytes(), IN_ACCESS | IN_MODIFY)?;
                let expect = |want: &[(i32, u32)]| -> Result<(), &'static str> {
                    let events = read_events(ifd, buf)?;
                    let actual: Vec<_> = events.iter().map(|e| (e.wd, e.mask)).collect();
                    kassert_eq!(actual.as_slice(), want);
                    Ok(())
                };
                kassert_eq!(call(general::__NR_pipe2, [scratch, 0, 0, 0, 0, 0]), 0);
                let mut pair = [0; 8];
                copy_from_user(&mut pair, scratch).map_err(|_| "pipe fds")?;
                let rd = i32::from_ne_bytes(pair[..4].try_into().unwrap()) as u64;
                let wr = i32::from_ne_bytes(pair[4..].try_into().unwrap()) as u64;
                kassert_eq!(call(general::__NR_splice, [src, 0, wr, 0, 4, 0]), 4);
                expect(&[(sw, IN_ACCESS)])?;
                kassert_eq!(call(general::__NR_splice, [rd, 0, dst, 0, 4, 0]), 4);
                expect(&[(dw, IN_MODIFY)])?;
                // EOF and zero-length transfers produce no data events.
                kassert_eq!(call(general::__NR_splice, [src, 0, wr, 0, 4, 0]), 0);
                expect(&[])?;
                for fd in [src, dst] {
                    kassert_eq!(call(general::__NR_lseek, [fd, 0, 0, 0, 0, 0]), 0);
                }
                kassert_eq!(call(general::__NR_copy_file_range, [src, 0, dst, 0, 4, 0]), 4);
                expect(&[(sw, IN_ACCESS), (dw, IN_MODIFY)])?;
                kassert_eq!(call(general::__NR_copy_file_range, [src, 0, dst, 0, 4, 0]), 0);
                expect(&[])?;
                kassert_eq!(call(general::__NR_lseek, [src, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_sendfile, [dst, src, 0, 4, 0, 0]), 4);
                expect(&[(sw, IN_ACCESS), (dw, IN_MODIFY)])?;
                // Explicit vectors keep f_pos and notify in both directions.
                let mut iov = [0; 16];
                iov[..8].copy_from_slice(&scratch.to_ne_bytes());
                iov[8..].copy_from_slice(&1u64.to_ne_bytes());
                copy_to_user(path, &iov).map_err(|_| "iovec")?;
                kassert_eq!(call(general::__NR_preadv, [src, path, 1, 0, 0, 0]), 1);
                expect(&[(sw, IN_ACCESS)])?;
                kassert_eq!(call(general::__NR_pwritev, [dst, path, 1, 0, 0, 0]), 1);
                expect(&[(dw, IN_MODIFY)])?;
                // Drain separately: repeated identical events otherwise coalesce.
                for len in [8192, 1, 1] {
                    kassert_eq!(call(general::__NR_fallocate, [dst, 0, 0, len, 0, 0]), 0);
                    expect(&[(dw, IN_MODIFY)])?;
                }
                kassert_eq!(call(general::__NR_fallocate, [dst, 0, 0, 0, 0, 0]), neg(errno::EINVAL));
                expect(&[])?;
                // Named FIFO endpoints must notify too, including tee and both
                // vmsplice directions (anonymous pipe endpoints are unwatched).
                let fifo_path = b"/tmp/inotify-c2-fifo";
                put_cstr(path, fifo_path)?;
                kassert_eq!(call(general::__NR_mknodat, [general::AT_FDCWD as u64, path, 0o010_600, 0, 0, 0]), 0);
                let fw = add_watch(ifd, path, fifo_path, IN_ACCESS | IN_MODIFY)?;
                let reader = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, path, u64::from(OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK), 0, 0, 0],
                );
                let writer = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, path, u64::from(OpenFlags::O_WRONLY | OpenFlags::O_NONBLOCK), 0, 0, 0],
                );
                kassert!((reader as i64) >= 0 && (writer as i64) >= 0);
                copy_to_user(path, &iov).map_err(|_| "FIFO iovec")?;
                kassert_eq!(call(general::__NR_vmsplice, [writer, path, 1, 0, 0, 0]), 1);
                expect(&[(fw, IN_MODIFY)])?;
                kassert_eq!(call(general::__NR_tee, [reader, wr, 1, 0, 0, 0]), 1);
                expect(&[(fw, IN_ACCESS)])?;
                kassert_eq!(call(general::__NR_vmsplice, [reader, path, 1, 0, 0, 0]), 1);
                expect(&[(fw, IN_ACCESS)])?;
                kassert_eq!(call(general::__NR_splice, [rd, 0, writer, 0, 1, 0]), 1);
                expect(&[(fw, IN_MODIFY)])?;
                kassert_eq!(call(general::__NR_splice, [reader, 0, dst, 0, 1, 0]), 1);
                expect(&[(fw, IN_ACCESS), (dw, IN_MODIFY)])?;
                kassert_eq!(call(general::__NR_lseek, [src, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_sendfile, [writer, src, 0, 1, 0, 0]), 1);
                expect(&[(sw, IN_ACCESS), (fw, IN_MODIFY)])?;
                for fd in [ifd, src, dst, rd, wr, reader, writer] {
                    kassert_eq!(call(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
                }
                put_cstr(path, fifo_path)?;
                kassert_eq!(call(general::__NR_unlinkat, [general::AT_FDCWD as u64, path, 0, 0, 0, 0]), 0);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn inotify_watch_counts_and_lifecycle_on_tmpfs_and_ext4() {
            // Test per-inode watch_counter, registry tracking, Arc pin cleanup,
            // normal unmount teardown, and the add_watch-vs-umount race across
            // tmpfs and ext4 mounts.
            let mnt_path = "/tmp/ino-ktest-ext4-mnt";
            let mnt2_path = "/tmp/ino-ktest-ext4-race";
            let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, mnt_path.as_bytes(), true);
            let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, mnt2_path.as_bytes(), true);
            let mp = lumen_vfs::mkdir_at(crate::vfs::tables(), None, mnt_path.as_bytes(), 0o755, 0)
                .map_err(|_| "mkdir ext4 mp")?;
            let ext4_mnt = crate::vfs::page_cache::ktest_files::fault_ext4(601)?;
            crate::vfs::tables()
                .mount(Arc::clone(&mp), mnt_path, Arc::clone(&ext4_mnt.fs) as Arc<dyn FileSystem>)
                .map_err(|_| "mount ext4")?;

            let mp2 = lumen_vfs::mkdir_at(crate::vfs::tables(), None, mnt2_path.as_bytes(), 0o755, 0)
                .map_err(|_| "mkdir ext4 mp2")?;
            let ext4_mnt2 = crate::vfs::page_cache::ktest_files::fault_ext4(602)?;
            crate::vfs::tables()
                .mount(Arc::clone(&mp2), mnt2_path, Arc::clone(&ext4_mnt2.fs) as Arc<dyn FileSystem>)
                .map_err(|_| "mount ext4 2")?;

            let mp_dev = mp.dev_id();
            let mp_ino = mp.ino();
            let mp2_dev = mp2.dev_id();
            let mp2_ino = mp2.ino();
            let res = process::in_test_process(move |_| {
                let p_va = process::KTEST_USER_VA;
                let buf_va = process::KTEST_USER_VA + 4096;

                let tmp_file_path = b"/tmp/ino-ktest-wc-tmp";
                let del_race_path = b"/tmp/ino-ktest-del-race";
                let ext4_file_path = b"/tmp/ino-ktest-ext4-mnt/wc-ext4";
                let ext4_dir_path = b"/tmp/ino-ktest-ext4-mnt/wc-dir";
                let race_file_path = b"/tmp/ino-ktest-ext4-race/race-ext4";
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, tmp_file_path, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, del_race_path, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, ext4_file_path, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, ext4_dir_path, true);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, race_file_path, false);

                let flags = OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC);
                let (tmp_inode, _) = lumen_vfs::open_inode(crate::vfs::tables(), None, tmp_file_path, flags, 0o644, 0)
                    .map_err(|_| "create tmp")?;
                let (del_race_inode, _) =
                    lumen_vfs::open_inode(crate::vfs::tables(), None, del_race_path, flags, 0o644, 0)
                        .map_err(|_| "create del race")?;
                let (ext4_inode, _) =
                    lumen_vfs::open_inode(crate::vfs::tables(), None, ext4_file_path, flags, 0o644, 0)
                        .map_err(|_| "create ext4")?;
                let ext4_dir_inode = lumen_vfs::mkdir_at(crate::vfs::tables(), None, ext4_dir_path, 0o755, 0)
                    .map_err(|_| "mkdir ext4 dir")?;
                let (race_inode, _) =
                    lumen_vfs::open_inode(crate::vfs::tables(), None, race_file_path, flags, 0o644, 0)
                        .map_err(|_| "create ext4 race")?;

                for (inode, path) in [(&tmp_inode, tmp_file_path.as_slice()), (&ext4_inode, ext4_file_path.as_slice())]
                {
                    let key = inode.lock_id();
                    kassert_eq!(wc(&**inode), Some(0));
                    kassert!(!is_watched(&**inode));
                    kassert_eq!(registry_watch_count(key), 0);

                    let ifd1 = call(general::__NR_inotify_init1, [u64::from(IN_NONBLOCK | IN_CLOEXEC), 0, 0, 0, 0, 0]);
                    kassert!((ifd1 as i64) >= 0);
                    let ifd2 = call(general::__NR_inotify_init1, [u64::from(IN_NONBLOCK), 0, 0, 0, 0, 0]);
                    kassert!((ifd2 as i64) >= 0);

                    let wd1 = add_watch(ifd1, p_va, path, IN_MODIFY)?;
                    kassert_eq!(wc(&**inode), Some(1));
                    kassert_eq!(registry_watch_count(key), 1);

                    // Updating the mask on the same inode reuses wd and keeps count at 1.
                    let wd1_again = add_watch(ifd1, p_va, path, IN_MODIFY | IN_ATTRIB)?;
                    kassert_eq!(wd1_again, wd1);
                    kassert_eq!(wc(&**inode), Some(1));
                    kassert_eq!(registry_watch_count(key), 1);

                    // Second instance watching the same inode raises count to 2.
                    let wd2 = add_watch(ifd2, p_va, path, IN_ATTRIB)?;
                    kassert_eq!(wc(&**inode), Some(2));
                    kassert_eq!(registry_watch_count(key), 2);

                    // rm_watch on first instance lowers count to 1 and queues IN_IGNORED.
                    kassert_eq!(call(general::__NR_inotify_rm_watch, [ifd1, wd1 as u64, 0, 0, 0, 0]), 0);
                    kassert_eq!(wc(&**inode), Some(1));
                    kassert_eq!(registry_watch_count(key), 1);
                    let evs = read_events(ifd1, buf_va)?;
                    kassert_eq!(evs, alloc::vec![Decoded { wd: wd1, mask: IN_IGNORED, cookie: 0, name: Vec::new() }]);

                    // Closing second instance detaches its watch and returns count to 0.
                    let _ = wd2;
                    kassert_eq!(call(general::__NR_close, [ifd2, 0, 0, 0, 0, 0]), 0);
                    kassert_eq!(wc(&**inode), Some(0));
                    kassert_eq!(registry_watch_count(key), 0);
                    kassert_eq!(call(general::__NR_close, [ifd1, 0, 0, 0, 0, 0]), 0);
                }

                // Normal unmount delivers IN_UNMOUNT (with IN_ISDIR on directories)
                // + IN_IGNORED and drops the watches' Arcs.
                let ifd = call(general::__NR_inotify_init1, [u64::from(IN_NONBLOCK), 0, 0, 0, 0, 0]);
                kassert!((ifd as i64) >= 0);
                let wd_file = add_watch(ifd, p_va, ext4_file_path, IN_ALL_EVENTS)?;
                let wd_dir = add_watch(ifd, p_va, ext4_dir_path, IN_ALL_EVENTS)?;
                kassert_eq!(wc(&*ext4_inode), Some(1));
                kassert_eq!(wc(&*ext4_dir_inode), Some(1));
                let _ = crate::vfs::tables().umount(mp_dev, mp_ino).map_err(|_| "umount ext4")?;
                kassert_eq!(wc(&*ext4_inode), Some(0));
                kassert_eq!(wc(&*ext4_dir_inode), Some(0));
                kassert_eq!(registry_watch_count(ext4_inode.lock_id()), 0);
                kassert_eq!(registry_watch_count(ext4_dir_inode.lock_id()), 0);
                let evs = read_events(ifd, buf_va)?;
                let file_evs: Vec<u32> = evs.iter().filter(|e| e.wd == wd_file).map(|e| e.mask).collect();
                let dir_evs: Vec<u32> = evs.iter().filter(|e| e.wd == wd_dir).map(|e| e.mask).collect();
                kassert_eq!(file_evs, alloc::vec![IN_UNMOUNT, IN_IGNORED]);
                kassert_eq!(dir_evs, alloc::vec![IN_UNMOUNT | IN_ISDIR, IN_IGNORED]);
                kassert_eq!(call(general::__NR_close, [ifd, 0, 0, 0, 0, 0]), 0);

                // add_watch vs umount race: if umount runs between path resolution
                // and registry_insert, add_watch's post-insert mount re-check tears
                // the watch down with IN_UNMOUNT + IN_IGNORED so the unmounted inode
                // is never left pinned.
                let race_inst = InotifyInstance::new().map_err(|_| "race inst")?;
                let race_inode_c = Arc::clone(&race_inode);
                let race_wd = race_inst
                    .add_watch(IN_ALL_EVENTS, |_| {
                        let _ = crate::vfs::tables().umount(mp2_dev, mp2_ino).map_err(|_| errno::EIO)?;
                        Ok(race_inode_c)
                    })
                    .map_err(|_| "race add_watch")?;
                kassert_eq!(wc(&*race_inode), Some(0));
                kassert_eq!(registry_watch_count(race_inode.lock_id()), 0);
                let mut raw = [0u8; 64];
                let n = race_inst.inner.lock().read(&mut raw).map_err(|_| "read race umount")?;
                kassert_eq!(
                    decode_events(&raw[..n])?,
                    alloc::vec![
                        Decoded { wd: race_wd, mask: IN_UNMOUNT, cookie: 0, name: Vec::new() },
                        Decoded { wd: race_wd, mask: IN_IGNORED, cookie: 0, name: Vec::new() },
                    ]
                );
                race_inst.close();
                drop(race_inst);

                // add_watch vs unlink deletion re-check: if the unopened file is
                // unlinked between path resolution and registry_insert, add_watch's
                // post-insert check_delete tears the watch down with IN_DELETE_SELF
                // + IN_IGNORED so the unlinked inode is never left pinned.
                let del_inst = InotifyInstance::new().map_err(|_| "del race inst")?;
                let del_inode_c = Arc::clone(&del_race_inode);
                let del_wd = del_inst
                    .add_watch(IN_ALL_EVENTS, |_| {
                        lumen_vfs::unlink_at(crate::vfs::tables(), None, del_race_path, false)
                            .map_err(|_| errno::EIO)?;
                        Ok(del_inode_c)
                    })
                    .map_err(|_| "del race add_watch")?;
                kassert_eq!(wc(&*del_race_inode), Some(0));
                kassert_eq!(registry_watch_count(del_race_inode.lock_id()), 0);
                let mut raw = [0u8; 64];
                let n = del_inst.inner.lock().read(&mut raw).map_err(|_| "read del race")?;
                kassert_eq!(
                    decode_events(&raw[..n])?,
                    alloc::vec![
                        Decoded { wd: del_wd, mask: IN_DELETE_SELF, cookie: 0, name: Vec::new() },
                        Decoded { wd: del_wd, mask: IN_IGNORED, cookie: 0, name: Vec::new() },
                    ]
                );
                del_inst.close();
                drop(del_inst);

                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, tmp_file_path, false);
                Ok(())
            });

            let _ = crate::vfs::tables().umount(mp_dev, mp_ino);
            let _ = crate::vfs::tables().umount(mp2_dev, mp2_ino);
            let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, mnt_path.as_bytes(), true);
            let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, mnt2_path.as_bytes(), true);
            res??;
            Ok(())
        }
    );

    crate::ktest!(
        fn inotify_all_vfs_events_and_deletion_checkpoints() {
            process::in_test_process(|_| {
                let p1 = process::KTEST_USER_VA;
                let p2 = process::KTEST_USER_VA + 256;
                let data_va = process::KTEST_USER_VA + 512;
                let times_va = process::KTEST_USER_VA + 768;
                let buf_va = process::KTEST_USER_VA + 4096;

                let d1 = b"/tmp/ino-ktest-d1";
                let d2 = b"/tmp/ino-ktest-d2";
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/f", false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/g", false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/p", false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/uninst", false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/ex", false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/sub", true);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/ds", true);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/dv", true);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d2/f2", false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d2/g2", false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/tmp_old", true);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, d1, true);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, d2, true);
                lumen_vfs::mkdir_at(crate::vfs::tables(), None, d1, 0o755, 0).map_err(|_| "mkdir d1")?;
                lumen_vfs::mkdir_at(crate::vfs::tables(), None, d2, 0o755, 0).map_err(|_| "mkdir d2")?;

                let ifd = call(general::__NR_inotify_init1, [u64::from(IN_NONBLOCK | IN_CLOEXEC), 0, 0, 0, 0, 0]);
                kassert!((ifd as i64) >= 0);
                let wd1 = add_watch(ifd, p1, d1, IN_ALL_EVENTS)?;
                let wd2 = add_watch(ifd, p1, d2, IN_ALL_EVENTS)?;

                // 1. Create file, then verify Linux open(O_TRUNC), append-write,
                // chown(-1, -1), utimensat, kernel-internal open, and failed devpts open.
                put_cstr(p1, b"/tmp/ino-ktest-d1/f")?;
                let fd = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR | OpenFlags::O_CREAT), 0o644, 0, 0],
                );
                kassert!((fd as i64) >= 0);
                copy_to_user(data_va, b"hello").map_err(|_| "copy data")?;
                kassert_eq!(call(general::__NR_write, [fd, data_va, 5, 0, 0, 0]), 5);
                kassert_eq!(call(general::__NR_pread64, [fd, data_va, 5, 0, 0, 0]), 5);
                kassert_eq!(call(general::__NR_fchmod, [fd, 0o600, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_ftruncate, [fd, 2, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);

                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_CREATE, b"f".as_slice()),
                        (wd1, IN_OPEN, b"f".as_slice()),
                        (wd1, IN_MODIFY, b"f".as_slice()),
                        (wd1, IN_ACCESS, b"f".as_slice()),
                        (wd1, IN_ATTRIB, b"f".as_slice()),
                        (wd1, IN_MODIFY, b"f".as_slice()),
                        (wd1, IN_CLOSE_WRITE, b"f".as_slice()),
                    ]
                );

                // open(f, O_WRONLY|O_TRUNC); close (watch dir and file):
                // parent before child for OPEN, then MODIFY, then CLOSE_WRITE.
                let wd_f = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/f", IN_ALL_EVENTS)?;
                put_cstr(p1, b"/tmp/ino-ktest-d1/f")?;
                let tfd = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_WRONLY | OpenFlags::O_TRUNC), 0, 0, 0],
                );
                kassert!((tfd as i64) >= 0);
                kassert_eq!(call(general::__NR_close, [tfd, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_OPEN, b"f".as_slice()),
                        (wd_f, IN_OPEN, b"".as_slice()),
                        (wd1, IN_MODIFY, b"f".as_slice()),
                        (wd_f, IN_MODIFY, b"".as_slice()),
                        (wd1, IN_CLOSE_WRITE, b"f".as_slice()),
                        (wd_f, IN_CLOSE_WRITE, b"".as_slice()),
                    ]
                );

                // Append-write to f: parent before child for OPEN, MODIFY, CLOSE_WRITE.
                let afd = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_WRONLY | OpenFlags::O_APPEND), 0, 0, 0],
                );
                kassert!((afd as i64) >= 0);
                kassert_eq!(call(general::__NR_write, [afd, data_va, 2, 0, 0, 0]), 2);
                kassert_eq!(call(general::__NR_close, [afd, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_OPEN, b"f".as_slice()),
                        (wd_f, IN_OPEN, b"".as_slice()),
                        (wd1, IN_MODIFY, b"f".as_slice()),
                        (wd_f, IN_MODIFY, b"".as_slice()),
                        (wd1, IN_CLOSE_WRITE, b"f".as_slice()),
                        (wd_f, IN_CLOSE_WRITE, b"".as_slice()),
                    ]
                );

                // chown(f, -1, -1) emits no event.
                kassert_eq!(call(general::__NR_chown, [p1, u64::from(u32::MAX), u64::from(u32::MAX), 0, 0, 0]), 0);
                kassert!(read_events(ifd, buf_va)?.is_empty());

                // utimensat: atime-only -> IN_ACCESS, mtime-only -> IN_MODIFY, both -> IN_ATTRIB.
                put_times(times_va, [(1_700_000_001, 0), (0, SetTime::UTIME_OMIT)])?;
                kassert_eq!(call(general::__NR_utimensat, [general::AT_FDCWD as u64, p1, times_va, 0, 0, 0]), 0);
                put_times(times_va, [(0, SetTime::UTIME_OMIT), (1_700_000_002, 0)])?;
                kassert_eq!(call(general::__NR_utimensat, [general::AT_FDCWD as u64, p1, times_va, 0, 0, 0]), 0);
                put_times(times_va, [(1_700_000_003, 0), (1_700_000_004, 0)])?;
                kassert_eq!(call(general::__NR_utimensat, [general::AT_FDCWD as u64, p1, times_va, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_ACCESS, b"f".as_slice()),
                        (wd_f, IN_ACCESS, b"".as_slice()),
                        (wd1, IN_MODIFY, b"f".as_slice()),
                        (wd_f, IN_MODIFY, b"".as_slice()),
                        (wd1, IN_ATTRIB, b"f".as_slice()),
                        (wd_f, IN_ATTRIB, b"".as_slice()),
                    ]
                );

                // Kernel-internal open_inode emits no unpaired IN_OPEN.
                let _ = lumen_vfs::open_inode(
                    crate::vfs::tables(),
                    None,
                    b"/tmp/ino-ktest-d1/f",
                    OpenFlags::from_bits(OpenFlags::O_RDONLY),
                    0,
                    0,
                )
                .map_err(|_| "kernel open_inode")?;
                kassert!(read_events(ifd, buf_va)?.is_empty());

                // Failed devpts open (/dev/tty without ctty -> -ENXIO) emits no IN_OPEN.
                let wd_tty = add_watch(ifd, p2, b"/dev/tty", IN_ALL_EVENTS)?;
                put_cstr(p2, b"/dev/tty")?;
                kassert_eq!(
                    call(general::__NR_openat, [general::AT_FDCWD as u64, p2, u64::from(OpenFlags::O_RDWR), 0, 0, 0]),
                    neg(errno::ENXIO)
                );
                kassert!(read_events(ifd, buf_va)?.is_empty());
                kassert_eq!(call(general::__NR_inotify_rm_watch, [ifd, wd_tty as u64, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;

                // 2. Rename src over existing vic: MOVED_FROM, MOVED_TO, vic:ATTRIB,
                // src:MOVE_SELF, vic:DELETE_SELF, vic:IGNORED.
                put_cstr(p1, b"/tmp/ino-ktest-d2/f2")?;
                let fd_victim = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR | OpenFlags::O_CREAT), 0o644, 0, 0],
                );
                kassert_eq!(call(general::__NR_close, [fd_victim, 0, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;

                let wd_src = wd_f;
                let wd_victim = add_watch(ifd, p1, b"/tmp/ino-ktest-d2/f2", IN_ALL_EVENTS)?;
                put_cstr(p1, b"/tmp/ino-ktest-d1/f")?;
                put_cstr(p2, b"/tmp/ino-ktest-d2/f2")?;
                kassert_eq!(call(general::__NR_rename, [p1, p2, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(evs.len(), 6);
                kassert!(evs[0].cookie != 0);
                kassert_eq!(evs[1].cookie, evs[0].cookie);
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_MOVED_FROM, b"f".as_slice()),
                        (wd2, IN_MOVED_TO, b"f2".as_slice()),
                        (wd_victim, IN_ATTRIB, b"".as_slice()),
                        (wd_src, IN_MOVE_SELF, b"".as_slice()),
                        (wd_victim, IN_DELETE_SELF, b"".as_slice()),
                        (wd_victim, IN_IGNORED, b"".as_slice()),
                    ]
                );

                // 3. Rename while open: events on an open fd follow its current
                // parent and name (even after original parent is rmdir'd), while
                // a new fd opened later through a hard link at the old name gets
                // its own name rather than inheriting the earlier fd's rename.
                put_cstr(p1, b"/tmp/ino-ktest-d1/tmp_old")?;
                kassert_eq!(call(general::__NR_mkdir, [p1, 0o755, 0, 0, 0, 0]), 0);
                let wd_old = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/tmp_old", IN_ALL_EVENTS)?;
                put_cstr(p1, b"/tmp/ino-ktest-d1/tmp_old/f")?;
                let rfd = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_WRONLY | OpenFlags::O_CREAT), 0o644, 0, 0],
                );
                kassert!((rfd as i64) >= 0);
                let _ = read_events(ifd, buf_va)?;
                put_cstr(p2, b"/tmp/ino-ktest-d2/g2")?;
                kassert_eq!(call(general::__NR_rename, [p1, p2, 0, 0, 0, 0]), 0);
                // Re-link at the old name and open a second fd after the rename:
                // writes on `rfd2` must report under `wd_old/f`, not `wd2/g2`.
                kassert_eq!(call(general::__NR_link, [p2, p1, 0, 0, 0, 0]), 0);
                let rfd2 =
                    call(general::__NR_openat, [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_WRONLY), 0, 0, 0]);
                kassert!((rfd2 as i64) >= 0);
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(call(general::__NR_write, [rfd2, data_va, 2, 0, 0, 0]), 2);
                kassert_eq!(call(general::__NR_close, [rfd2, 0, 0, 0, 0, 0]), 0);
                let hl_evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&hl_evs),
                    alloc::vec![(wd_old, IN_MODIFY, b"f".as_slice()), (wd_old, IN_CLOSE_WRITE, b"f".as_slice())]
                );
                kassert_eq!(call(general::__NR_unlink, [p1, 0, 0, 0, 0, 0]), 0);
                // Remove old parent before writing to rfd to confirm OPEN_RENAMES
                // works without upgrading the old parent Weak.
                put_cstr(p1, b"/tmp/ino-ktest-d1/tmp_old")?;
                kassert_eq!(call(general::__NR_rmdir, [p1, 0, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(call(general::__NR_write, [rfd, data_va, 2, 0, 0, 0]), 2);
                kassert_eq!(call(general::__NR_close, [rfd, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![(wd2, IN_MODIFY, b"g2".as_slice()), (wd2, IN_CLOSE_WRITE, b"g2".as_slice())]
                );
                kassert_eq!(OPEN_RENAMES_COUNT.load(Ordering::SeqCst), 0);

                // Unwatched open file renamed and closed clears OPEN_RENAMES unconditionally.
                let uw_a = b"/tmp/ino-ktest-unwatched-a";
                let uw_b = b"/tmp/ino-ktest-unwatched-b";
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, uw_a, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, uw_b, false);
                put_cstr(p1, uw_a)?;
                put_cstr(p2, uw_b)?;
                let uw_fd = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR | OpenFlags::O_CREAT), 0o644, 0, 0],
                );
                kassert!((uw_fd as i64) >= 0);
                kassert_eq!(call(general::__NR_rename, [p1, p2, 0, 0, 0, 0]), 0);
                kassert_eq!(OPEN_RENAMES_COUNT.load(Ordering::SeqCst), 1);
                kassert_eq!(call(general::__NR_close, [uw_fd, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(OPEN_RENAMES_COUNT.load(Ordering::SeqCst), 0);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, uw_b, false);

                // Unlink unopened file: g2:ATTRIB, g2:DELETE_SELF, g2:IGNORED, d2:DELETE(g2).
                let wd_g2 = add_watch(ifd, p2, b"/tmp/ino-ktest-d2/g2", IN_ALL_EVENTS)?;
                put_cstr(p2, b"/tmp/ino-ktest-d2/g2")?;
                kassert_eq!(call(general::__NR_unlink, [p2, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd_g2, IN_ATTRIB, b"".as_slice()),
                        (wd_g2, IN_DELETE_SELF, b"".as_slice()),
                        (wd_g2, IN_IGNORED, b"".as_slice()),
                        (wd2, IN_DELETE, b"g2".as_slice()),
                    ]
                );

                // 4. Open-but-unlinked file keeps watch until last close (checkpoint #3).
                put_cstr(p1, b"/tmp/ino-ktest-d2/f2")?;
                let fd_open =
                    call(general::__NR_openat, [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR), 0, 0, 0]);
                kassert!((fd_open as i64) >= 0);
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(call(general::__NR_unlink, [p1, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![(wd_src, IN_ATTRIB, b"".as_slice()), (wd2, IN_DELETE, b"f2".as_slice())]
                );
                kassert_eq!(call(general::__NR_write, [fd_open, data_va, 2, 0, 0, 0]), 2);
                kassert_eq!(call(general::__NR_close, [fd_open, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd2, IN_MODIFY, b"f2".as_slice()),
                        (wd_src, IN_MODIFY, b"".as_slice()),
                        (wd2, IN_CLOSE_WRITE, b"f2".as_slice()),
                        (wd_src, IN_CLOSE_WRITE, b"".as_slice()),
                        (wd_src, IN_DELETE_SELF, b"".as_slice()),
                        (wd_src, IN_IGNORED, b"".as_slice()),
                    ]
                );

                // 5. Mapped-and-unlinked file defers BOTH IN_CLOSE_WRITE and
                // IN_DELETE_SELF+IN_IGNORED past close(fd) until munmap.
                put_cstr(p1, b"/tmp/ino-ktest-d1/g")?;
                let fd_map = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR | OpenFlags::O_CREAT), 0o644, 0, 0],
                );
                kassert!((fd_map as i64) >= 0);
                kassert_eq!(call(general::__NR_write, [fd_map, data_va, 5, 0, 0, 0]), 5);
                let g_inode = crate::vfs::resolve_path_from_root("/tmp/ino-ktest-d1/g").map_err(|_| "resolve g")?;
                let wd_g = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/g", IN_ALL_EVENTS)?;
                let space = crate::sched::current_address_space().ok_or("space")?;
                let kfile = process::current_io_file(fd_map as i32).ok_or("kfile")?;
                let mf = MappedFile::of(&kfile, true);
                drop(kfile);
                let va = space
                    .mmap_file(
                        MapPlace::Hint(None),
                        4096,
                        Prot::READ | Prot::WRITE,
                        mf,
                        0,
                        Sharing::Shared,
                        crate::mm::user_vm::MapLock::UNLIMITED,
                    )
                    .map_err(|_| "mmap g")?;
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(call(general::__NR_close, [fd_map, 0, 0, 0, 0, 0]), 0);
                // Mapping still holds the open description -> no IN_CLOSE_WRITE yet.
                kassert!(read_events(ifd, buf_va)?.is_empty());
                kassert_eq!(call(general::__NR_unlink, [p1, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert!(!evs.iter().any(|e| e.wd == wd_g && e.mask & (IN_DELETE_SELF | IN_IGNORED) != 0));
                kassert_eq!(wc(&*g_inode), Some(1));
                space.munmap(va, 4096).map_err(|_| "munmap g")?;
                kassert_eq!(wc(&*g_inode), Some(0));
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_CLOSE_WRITE, b"g".as_slice()),
                        (wd_g, IN_CLOSE_WRITE, b"".as_slice()),
                        (wd_g, IN_DELETE_SELF, b"".as_slice()),
                        (wd_g, IN_IGNORED, b"".as_slice()),
                    ]
                );

                // 6. rmdir on closed watched subdir: sub:DELETE_SELF, sub:IGNORED,
                // then d1:DELETE|ISDIR(sub) (no IN_ISDIR on self events).
                put_cstr(p1, b"/tmp/ino-ktest-d1/sub")?;
                kassert_eq!(call(general::__NR_mkdir, [p1, 0o755, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;
                let wd_sub = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/sub", IN_ALL_EVENTS)?;
                kassert_eq!(call(general::__NR_rmdir, [p1, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd_sub, IN_DELETE_SELF, b"".as_slice()),
                        (wd_sub, IN_IGNORED, b"".as_slice()),
                        (wd1, IN_DELETE | IN_ISDIR, b"sub".as_slice()),
                    ]
                );

                // 7. Rename dir ds over empty dir dv: MOVED_FROM|ISDIR, MOVED_TO|ISDIR,
                // victim ATTRIB|ISDIR, source MOVE_SELF (no ISDIR), victim DELETE_SELF, IGNORED.
                put_cstr(p1, b"/tmp/ino-ktest-d1/ds")?;
                put_cstr(p2, b"/tmp/ino-ktest-d1/dv")?;
                kassert_eq!(call(general::__NR_mkdir, [p1, 0o755, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_mkdir, [p2, 0o755, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;
                let wd_ds = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/ds", IN_ALL_EVENTS)?;
                let wd_dv = add_watch(ifd, p2, b"/tmp/ino-ktest-d1/dv", IN_ALL_EVENTS)?;
                put_cstr(p1, b"/tmp/ino-ktest-d1/ds")?;
                put_cstr(p2, b"/tmp/ino-ktest-d1/dv")?;
                kassert_eq!(call(general::__NR_rename, [p1, p2, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(evs.len(), 6);
                kassert!(evs[0].cookie != 0 && evs[0].cookie == evs[1].cookie);
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_MOVED_FROM | IN_ISDIR, b"ds".as_slice()),
                        (wd1, IN_MOVED_TO | IN_ISDIR, b"dv".as_slice()),
                        (wd_dv, IN_ATTRIB | IN_ISDIR, b"".as_slice()),
                        (wd_ds, IN_MOVE_SELF, b"".as_slice()),
                        (wd_dv, IN_DELETE_SELF, b"".as_slice()),
                        (wd_dv, IN_IGNORED, b"".as_slice()),
                    ]
                );
                kassert_eq!(call(general::__NR_rmdir, [p2, 0, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;

                // 8. Named FIFO read/write emit IN_ACCESS/IN_MODIFY (parent before child).
                put_cstr(p1, b"/tmp/ino-ktest-d1/p")?;
                kassert_eq!(
                    call(general::__NR_mknodat, [general::AT_FDCWD as u64, p1, u64::from(0o010_644u32), 0, 0, 0]),
                    0
                );
                let wd_fifo = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/p", IN_ALL_EVENTS)?;
                let _ = read_events(ifd, buf_va)?;
                let fr = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK), 0, 0, 0],
                );
                kassert!((fr as i64) >= 0);
                let fw = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_WRONLY | OpenFlags::O_NONBLOCK), 0, 0, 0],
                );
                kassert!((fw as i64) >= 0);
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(call(general::__NR_write, [fw, data_va, 3, 0, 0, 0]), 3);
                kassert_eq!(call(general::__NR_read, [fr, data_va, 3, 0, 0, 0]), 3);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_MODIFY, b"p".as_slice()),
                        (wd_fifo, IN_MODIFY, b"".as_slice()),
                        (wd1, IN_ACCESS, b"p".as_slice()),
                        (wd_fifo, IN_ACCESS, b"".as_slice()),
                    ]
                );
                kassert_eq!(call(general::__NR_close, [fw, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_close, [fr, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_unlink, [p1, 0, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;

                // 9. Uninstalled KernelFile drop runs check_delete when it drops the last open ref.
                let opened = lumen_vfs::open_inode_guarded(
                    crate::vfs::tables(),
                    None,
                    b"/tmp/ino-ktest-d1/uninst",
                    OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_CREAT),
                    0o644,
                    0,
                )
                .map_err(|_| "open uninst")?;
                let uninst_inode = Arc::clone(opened.inode());
                let wd_uninst = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/uninst", IN_ALL_EVENTS)?;
                let kf = process::KernelFile::from_opened(opened).map_err(|_| "kfile from_opened")?;
                let _ = read_events(ifd, buf_va)?;
                lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/uninst", false)
                    .map_err(|_| "unlink uninst")?;
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(wc(&*uninst_inode), Some(1));
                drop(kf);
                kassert_eq!(wc(&*uninst_inode), Some(0));
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![(wd_uninst, IN_DELETE_SELF, b"".as_slice()), (wd_uninst, IN_IGNORED, b"".as_slice()),]
                );

                // 10. Exec close timing: loading an ELF via Exec::from_path emits
                // IN_OPEN + IN_ACCESS and holds ExecGuard inside the loaded
                // AddressSpace until teardown (process exit / next exec), when
                // IN_CLOSE_NOWRITE + check_delete fire.
                let elf_bytes = crate::user::build_elf_with_phdrs(
                    lumen_elf::loader::ET_EXEC,
                    0x40_1000,
                    &[(
                        lumen_elf::loader::PT_LOAD,
                        lumen_elf::loader::PF_R | lumen_elf::loader::PF_X,
                        0,
                        0x40_1000,
                        0x1000,
                        0x1000,
                    )],
                    0x1000,
                    &[],
                );
                let (ex_inode, _) = lumen_vfs::open_inode(
                    crate::vfs::tables(),
                    None,
                    b"/tmp/ino-ktest-d1/ex",
                    OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_CREAT),
                    0o755,
                    0,
                )
                .map_err(|_| "create ex")?;
                ex_inode.write_at(0, &elf_bytes).map_err(|_| "write ex")?;
                let wd_ex = add_watch(ifd, p1, b"/tmp/ino-ktest-d1/ex", IN_ALL_EVENTS)?;
                let _ = read_events(ifd, buf_va)?;
                let exec = crate::linux::exec::Exec::from_path("/tmp/ino-ktest-d1/ex").map_err(|_| "exec parse")?;
                let (ex_space, _) =
                    exec.load(&[b"/tmp/ino-ktest-d1/ex"], &[], b"/tmp/ino-ktest-d1/ex").map_err(|_| "exec load")?;
                drop(exec);
                // While ex_space is live, only OPEN + ACCESS arrived (no CLOSE_NOWRITE yet).
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_OPEN, b"ex".as_slice()),
                        (wd_ex, IN_OPEN, b"".as_slice()),
                        (wd1, IN_ACCESS, b"ex".as_slice()),
                        (wd_ex, IN_ACCESS, b"".as_slice()),
                    ]
                );
                lumen_vfs::unlink_at(crate::vfs::tables(), None, b"/tmp/ino-ktest-d1/ex", false)
                    .map_err(|_| "unlink ex")?;
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(wc(&*ex_inode), Some(1));
                ex_space.teardown();
                kassert_eq!(wc(&*ex_inode), Some(0));
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd1, IN_CLOSE_NOWRITE, b"ex".as_slice()),
                        (wd_ex, IN_CLOSE_NOWRITE, b"".as_slice()),
                        (wd_ex, IN_DELETE_SELF, b"".as_slice()),
                        (wd_ex, IN_IGNORED, b"".as_slice()),
                    ]
                );

                kassert_eq!(call(general::__NR_close, [ifd, 0, 0, 0, 0, 0]), 0);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, d1, true);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, d2, true);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn inotify_flags_excl_unlink_oneshot_fionread_and_poll() {
            process::in_test_process(|pid| {
                let p1 = process::KTEST_USER_VA;
                let data_va = process::KTEST_USER_VA + 512;
                let times_va = process::KTEST_USER_VA + 768;
                let iov_va = process::KTEST_USER_VA + 1024;
                let buf_va = process::KTEST_USER_VA + 4096;
                let reader_buf_va = process::KTEST_USER_VA + 8192;

                let dir = b"/tmp/ino-ktest-flags";
                let file_p = b"/tmp/ino-ktest-flags/a";
                let file_b = b"/tmp/ino-ktest-flags/b";
                let file_c = b"/tmp/ino-ktest-flags/c";
                let link_p = b"/tmp/ino-ktest-flags/ln";
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, file_p, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, file_b, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, file_c, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, link_p, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, dir, true);
                lumen_vfs::mkdir_at(crate::vfs::tables(), None, dir, 0o755, 0).map_err(|_| "mkdir")?;
                for fp in [file_p.as_slice(), file_b.as_slice(), file_c.as_slice()] {
                    let _ = lumen_vfs::open_inode(
                        crate::vfs::tables(),
                        None,
                        fp,
                        OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_CREAT),
                        0o644,
                        0,
                    )
                    .map_err(|_| "create flag file")?;
                }
                lumen_vfs::symlink_at(crate::vfs::tables(), b"a", None, link_p).map_err(|_| "symlink")?;

                // Invalid init1 flags -> EINVAL; inotify_add_watch validates mask (EINVAL) BEFORE fd (EBADF).
                kassert_eq!(call(general::__NR_inotify_init1, [1, 0, 0, 0, 0, 0]), neg(errno::EINVAL));
                put_cstr(p1, file_p)?;
                kassert_eq!(call(general::__NR_inotify_add_watch, [u64::MAX, p1, 0, 0, 0, 0]), neg(errno::EINVAL));
                kassert_eq!(
                    call(general::__NR_inotify_add_watch, [u64::MAX, p1, u64::from(IN_OPEN), 0, 0, 0]),
                    neg(errno::EBADF)
                );

                let ifd = call(general::__NR_inotify_init1, [u64::from(IN_NONBLOCK | IN_CLOEXEC), 0, 0, 0, 0, 0]);
                kassert!((ifd as i64) >= 0);

                // /proc/<pid>/fd/<ifd> reports "anon_inode:inotify"; write -> EBADF
                let target = process::process_fd_target(pid, ifd as i32).ok_or("fd target")?;
                kassert_eq!(target.1.as_slice(), b"anon_inode:inotify");
                kassert_eq!(call(general::__NR_write, [ifd, data_va, 8, 0, 0, 0]), neg(errno::EBADF));
                kassert_eq!(call(general::__NR_read, [ifd, buf_va, 4096, 0, 0, 0]), neg(errno::EAGAIN));

                // IN_ONLYDIR rejects regular file and symlink-with-IN_DONT_FOLLOW with ENOTDIR
                put_cstr(p1, file_p)?;
                kassert_eq!(
                    call(general::__NR_inotify_add_watch, [ifd, p1, u64::from(IN_OPEN | IN_ONLYDIR), 0, 0, 0]),
                    neg(errno::ENOTDIR)
                );
                put_cstr(p1, link_p)?;
                kassert_eq!(
                    call(
                        general::__NR_inotify_add_watch,
                        [ifd, p1, u64::from(IN_OPEN | IN_ONLYDIR | IN_DONT_FOLLOW), 0, 0, 0],
                    ),
                    neg(errno::ENOTDIR)
                );
                // IN_DONT_FOLLOW watches the symlink itself (distinct inode from target `a`)
                let wd_ln = add_watch(ifd, p1, link_p, IN_ATTRIB | IN_DONT_FOLLOW)?;
                let wd_a = add_watch(ifd, p1, file_p, IN_MODIFY | IN_CLOSE_WRITE)?;
                kassert!(wd_ln != wd_a);
                // IN_MASK_CREATE fails EEXIST on existing watch; IN_MASK_ADD unions bits.
                put_cstr(p1, file_p)?;
                kassert_eq!(
                    call(general::__NR_inotify_add_watch, [ifd, p1, u64::from(IN_OPEN | IN_MASK_CREATE), 0, 0, 0]),
                    neg(errno::EEXIST)
                );
                let wd_a2 = add_watch(ifd, p1, file_p, IN_OPEN | IN_MASK_ADD)?;
                kassert_eq!(wd_a2, wd_a);

                // IN_EXCL_UNLINK on directory watch filters post-unlink events on child while plain file watch still sees them.
                let wd_dir = add_watch(ifd, p1, dir, IN_ALL_EVENTS | IN_EXCL_UNLINK)?;
                put_cstr(p1, file_p)?;
                let ffd =
                    call(general::__NR_openat, [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR), 0, 0, 0]);
                kassert!((ffd as i64) >= 0);
                let _ = read_events(ifd, buf_va)?;
                kassert_eq!(call(general::__NR_unlink, [p1, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert!(evs.iter().any(|e| e.wd == wd_dir && e.mask == IN_DELETE && e.name == b"a"));

                copy_to_user(data_va, b"xyz").map_err(|_| "copy xyz")?;
                kassert_eq!(call(general::__NR_write, [ffd, data_va, 3, 0, 0, 0]), 3);
                kassert_eq!(call(general::__NR_close, [ffd, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert!(!evs.iter().any(|e| e.wd == wd_dir));
                kassert!(evs.iter().any(|e| e.wd == wd_a && e.mask == IN_MODIFY));
                kassert!(evs.iter().any(|e| e.wd == wd_a && e.mask == IN_CLOSE_WRITE));
                kassert!(evs.iter().any(|e| e.wd == wd_a && e.mask == IN_IGNORED));

                // IN_EXCL_UNLINK on both directory and file watches filters ONLY path
                // events (write MODIFY, close CLOSE_WRITE), NOT dentry changes
                // (fchmod ATTRIB, ftruncate MODIFY, futimens ATTRIB), matching Linux v6.12.
                let wd_b = add_watch(ifd, p1, file_b, IN_ALL_EVENTS | IN_EXCL_UNLINK)?;
                put_cstr(p1, file_b)?;
                let bfd_f =
                    call(general::__NR_openat, [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR), 0, 0, 0]);
                kassert!((bfd_f as i64) >= 0);
                kassert_eq!(call(general::__NR_unlink, [p1, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_write, [bfd_f, data_va, 3, 0, 0, 0]), 3);
                kassert_eq!(call(general::__NR_fchmod, [bfd_f, 0o600, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_ftruncate, [bfd_f, 0, 0, 0, 0, 0]), 0);
                put_times(times_va, [(1_700_000_010, 0), (1_700_000_011, 0)])?;
                kassert_eq!(call(general::__NR_utimensat, [bfd_f, 0, times_va, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_read, [bfd_f, data_va, 1, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_close, [bfd_f, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd_dir, IN_OPEN, b"b".as_slice()),
                        (wd_b, IN_OPEN, b"".as_slice()),
                        (wd_b, IN_ATTRIB, b"".as_slice()),
                        (wd_dir, IN_DELETE, b"b".as_slice()),
                        (wd_dir, IN_ATTRIB, b"b".as_slice()),
                        (wd_b, IN_ATTRIB, b"".as_slice()),
                        (wd_dir, IN_MODIFY, b"b".as_slice()),
                        (wd_b, IN_MODIFY, b"".as_slice()),
                        (wd_dir, IN_ATTRIB, b"b".as_slice()),
                        (wd_b, IN_ATTRIB, b"".as_slice()),
                        (wd_b, IN_DELETE_SELF, b"".as_slice()),
                        (wd_b, IN_IGNORED, b"".as_slice()),
                    ]
                );

                // Without IN_EXCL_UNLINK on either dir or file, write MODIFY and
                // CLOSE_WRITE continue to arrive with the old child name "c".
                let wd_dir_plain = add_watch(ifd, p1, dir, IN_ALL_EVENTS)?;
                kassert_eq!(wd_dir_plain, wd_dir);
                let wd_c = add_watch(ifd, p1, file_c, IN_ALL_EVENTS)?;
                put_cstr(p1, file_c)?;
                let cfd =
                    call(general::__NR_openat, [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDWR), 0, 0, 0]);
                kassert!((cfd as i64) >= 0);
                kassert_eq!(call(general::__NR_unlink, [p1, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_write, [cfd, data_va, 3, 0, 0, 0]), 3);
                kassert_eq!(call(general::__NR_fchmod, [cfd, 0o600, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_ftruncate, [cfd, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_utimensat, [cfd, 0, times_va, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_read, [cfd, data_va, 1, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_close, [cfd, 0, 0, 0, 0, 0]), 0);
                let evs = read_events(ifd, buf_va)?;
                kassert_eq!(
                    ev_summary(&evs),
                    alloc::vec![
                        (wd_dir, IN_OPEN, b"c".as_slice()),
                        (wd_c, IN_OPEN, b"".as_slice()),
                        (wd_c, IN_ATTRIB, b"".as_slice()),
                        (wd_dir, IN_DELETE, b"c".as_slice()),
                        (wd_dir, IN_MODIFY, b"c".as_slice()),
                        (wd_c, IN_MODIFY, b"".as_slice()),
                        (wd_dir, IN_ATTRIB, b"c".as_slice()),
                        (wd_c, IN_ATTRIB, b"".as_slice()),
                        (wd_dir, IN_MODIFY, b"c".as_slice()),
                        (wd_c, IN_MODIFY, b"".as_slice()),
                        (wd_dir, IN_ATTRIB, b"c".as_slice()),
                        (wd_c, IN_ATTRIB, b"".as_slice()),
                        (wd_dir, IN_CLOSE_WRITE, b"c".as_slice()),
                        (wd_c, IN_CLOSE_WRITE, b"".as_slice()),
                        (wd_c, IN_DELETE_SELF, b"".as_slice()),
                        (wd_c, IN_IGNORED, b"".as_slice()),
                    ]
                );

                // IN_ONESHOT removes watch + decrements watch_counter after first matching event.
                let dir_inode = crate::vfs::resolve_path_from_root("/tmp/ino-ktest-flags").map_err(|_| "dir")?;
                kassert_eq!(call(general::__NR_inotify_rm_watch, [ifd, wd_dir as u64, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;
                let wd_once = add_watch(ifd, p1, dir, IN_OPEN | IN_ONESHOT)?;
                kassert_eq!(wc(&*dir_inode), Some(1));
                put_cstr(p1, dir)?;
                let dfd = call(
                    general::__NR_openat,
                    [general::AT_FDCWD as u64, p1, u64::from(OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY), 0, 0, 0],
                );
                kassert!((dfd as i64) >= 0);
                kassert_eq!(call(general::__NR_close, [dfd, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(wc(&*dir_inode), Some(0));

                // FIONREAD + short-buffer EINVAL (without popping) + Pollable readiness + readv short-read rule.
                kassert_eq!(call(general::__NR_ioctl, [ifd, u64::from(ioctl::FIONREAD), data_va, 0, 0, 0]), 0);
                let mut raw4 = [0u8; 4];
                copy_from_user(&mut raw4, data_va).map_err(|_| "copy fionread")?;
                let fion = i32::from_ne_bytes(raw4);
                kassert_eq!(fion as usize, 2 * EVENT_SIZE);

                let ifile = process::current_io_file(ifd as i32).ok_or("ifile")?;
                let pollable = ifile.pollable().ok_or("pollable")?;
                kassert_eq!(pollable.poll(ifile.access_mode(), None).0, PollMask::IN | PollMask::RDNORM);

                // Short buffer (< EVENT_SIZE) returns EINVAL and leaves queue intact!
                kassert_eq!(
                    call(general::__NR_read, [ifd, buf_va, (EVENT_SIZE - 1) as u64, 0, 0, 0]),
                    neg(errno::EINVAL)
                );

                // readv short-read rule (Linux `do_loop_readv_writev`): iovecs
                // [EVENT_SIZE + 8, EVENT_SIZE] with two events queued stop after
                // the short first iovec, returning EVENT_SIZE and leaving the
                // second event queued.
                let iov1_buf = buf_va;
                let iov2_buf = buf_va + 64;
                let mut iov_raw = [0u8; 32];
                iov_raw[0..8].copy_from_slice(&iov1_buf.to_ne_bytes());
                iov_raw[8..16].copy_from_slice(&((EVENT_SIZE + 8) as u64).to_ne_bytes());
                iov_raw[16..24].copy_from_slice(&iov2_buf.to_ne_bytes());
                iov_raw[24..32].copy_from_slice(&(EVENT_SIZE as u64).to_ne_bytes());
                copy_to_user(iov_va, &iov_raw).map_err(|_| "copy iov short")?;
                kassert_eq!(call(general::__NR_readv, [ifd, iov_va, 2, 0, 0, 0]), EVENT_SIZE as u64);
                let mut raw_a = [0u8; EVENT_SIZE];
                copy_from_user(&mut raw_a, iov1_buf).map_err(|_| "copy iov1")?;
                kassert_eq!(
                    decode_events(&raw_a)?,
                    alloc::vec![Decoded { wd: wd_once, mask: IN_OPEN | IN_ISDIR, cookie: 0, name: Vec::new() }]
                );
                // Second event stayed queued.
                kassert_eq!(
                    read_events(ifd, buf_va)?,
                    alloc::vec![Decoded { wd: wd_once, mask: IN_IGNORED, cookie: 0, name: Vec::new() }]
                );
                kassert_eq!(pollable.poll(ifile.access_mode(), None).0, PollMask::EMPTY);
                drop(ifile);

                // Faulting read loses at most the one faulting event and returns
                // -EFAULT even when an earlier event was copied into user memory.
                let wd_flt = add_watch(ifd, p1, dir, IN_OPEN | IN_ATTRIB | IN_MODIFY)?;
                deliver_to_inode(&dir_inode, IN_OPEN | IN_ISDIR, 0, b"", false);
                deliver_to_inode(&dir_inode, IN_ATTRIB | IN_ISDIR, 0, b"", false);
                deliver_to_inode(&dir_inode, IN_MODIFY | IN_ISDIR, 0, b"", false);
                let edge_va = process::KTEST_USER_VA + process::KTEST_USER_LEN - EVENT_SIZE as u64;
                kassert_eq!(call(general::__NR_read, [ifd, edge_va, 4096, 0, 0, 0]), neg(errno::EFAULT));
                // Event 1 copied, event 2 faulted and was lost, event 3 stayed queued.
                kassert_eq!(
                    read_events(ifd, buf_va)?,
                    alloc::vec![Decoded { wd: wd_flt, mask: IN_MODIFY | IN_ISDIR, cookie: 0, name: Vec::new() }]
                );
                kassert_eq!(call(general::__NR_inotify_rm_watch, [ifd, wd_flt as u64, 0, 0, 0, 0]), 0);
                let _ = read_events(ifd, buf_va)?;

                // Blocking read: spawn a reader thread, wait deterministically via
                // `sched::yield_until_blocked` until it is blocked, then deliver.
                let bfd = call(general::__NR_inotify_init, [0, 0, 0, 0, 0, 0]);
                kassert!((bfd as i64) >= 0);
                let bwd = add_watch(bfd, p1, dir, IN_OPEN)?;
                let bfile = process::current_io_file(bfd as i32).ok_or("bfile")?;
                let binst = match bfile.anon() {
                    Some(process::AnonObj::Inotify(i)) => Arc::clone(i),
                    _ => return Err("not inotify"),
                };
                drop(bfile);
                let reader = process::spawn_test_thread(move |_| binst.read(reader_buf_va, 4096, false))?;
                kassert!(sched::yield_until_blocked(core::iter::once(reader.handle()), None));
                deliver_to_inode(&dir_inode, IN_OPEN | IN_ISDIR, 0, b"", false);
                let n = reader.join()?.map_err(|_| "blocking read")?;
                kassert_eq!(n as usize, EVENT_SIZE);
                let mut raw = alloc::vec![0u8; n as usize];
                copy_from_user(&mut raw, reader_buf_va).map_err(|_| "copy woke")?;
                kassert_eq!(
                    decode_events(&raw)?,
                    alloc::vec![Decoded { wd: bwd, mask: IN_OPEN | IN_ISDIR, cookie: 0, name: Vec::new() }]
                );

                kassert_eq!(call(general::__NR_close, [bfd, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_close, [ifd, 0, 0, 0, 0, 0]), 0);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, link_p, false);
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), None, dir, true);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn inotify_proc_sys_limits_and_ram_scaling() {
            // Check RAM-scaling formula against Linux's clamp(1% RAM / 1300, 8192, 1048576).
            kassert_eq!(default_max_user_watches(65_536), 8192); // 256 MiB -> floor
            kassert_eq!(default_max_user_watches(524_288), 16_519); // 2 GiB
            kassert_eq!(default_max_user_watches(1_048_576), 33_038); // 4 GiB
            kassert_eq!(default_max_user_watches(33_554_432), 1_048_576); // 128 GiB -> ceiling

            // Check `/proc/sys/fs/inotify/*` read/write and enforcement, restoring originals.
            let orig_inst = get_limit(InotifyLimit::MaxUserInstances);
            let orig_ev = get_limit(InotifyLimit::MaxQueuedEvents);
            let orig_w = get_limit(InotifyLimit::MaxUserWatches);

            let read_sysctl = |path: &str| -> Result<alloc::string::String, &'static str> {
                let inode = crate::vfs::resolve_path_from_root(path).map_err(|_| "resolve sysctl")?;
                let mut buf = [0u8; 64];
                let n = inode.read_at(0, &mut buf).map_err(|_| "read sysctl")?;
                core::str::from_utf8(&buf[..n]).map(alloc::string::String::from).map_err(|_| "utf8")
            };
            let write_sysctl = |path: &str, text: &[u8]| -> Result<(), VfsError> {
                let inode = crate::vfs::resolve_path_from_root(path)?;
                let _ = inode.write_at(0, text)?;
                Ok(())
            };

            let res: crate::ktest::TestResult = (|| {
                kassert_eq!(read_sysctl("/proc/sys/fs/inotify/max_user_instances")?, format!("{orig_inst}\n"));
                kassert_eq!(read_sysctl("/proc/sys/fs/inotify/max_queued_events")?, format!("{orig_ev}\n"));
                kassert_eq!(read_sysctl("/proc/sys/fs/inotify/max_user_watches")?, format!("{orig_w}\n"));
                kassert!((MIN_MAX_USER_WATCHES..=MAX_MAX_USER_WATCHES).contains(&orig_w));

                // Invalid writes are rejected with EINVAL.
                kassert_eq!(write_sysctl("/proc/sys/fs/inotify/max_user_instances", b"-1\n"), Err(VfsError::Inval));
                kassert_eq!(write_sysctl("/proc/sys/fs/inotify/max_queued_events", b"bogus\n"), Err(VfsError::Inval));

                // Update limits via procfs and verify enforcement.
                write_sysctl("/proc/sys/fs/inotify/max_user_instances", b"1\n").map_err(|_| "set inst")?;
                write_sysctl("/proc/sys/fs/inotify/max_user_watches", b"1\n").map_err(|_| "set watches")?;
                write_sysctl("/proc/sys/fs/inotify/max_queued_events", b"1\n").map_err(|_| "set events")?;
                kassert_eq!(read_sysctl("/proc/sys/fs/inotify/max_user_instances")?, "1\n");
                kassert_eq!(read_sysctl("/proc/sys/fs/inotify/max_user_watches")?, "1\n");
                kassert_eq!(read_sysctl("/proc/sys/fs/inotify/max_queued_events")?, "1\n");

                let a = InotifyInstance::new().map_err(|_| "first instance")?;
                kassert_eq!(InotifyInstance::new().err(), Some(errno::EMFILE));

                let tmp = crate::vfs::resolve_path_from_root("/tmp").map_err(|_| "resolve /tmp")?;
                let root = crate::vfs::resolve_path_from_root("/").map_err(|_| "resolve /")?;
                let wd = a.add_watch(IN_OPEN, |_| Ok(Arc::clone(&tmp))).map_err(|_| "first watch")?;
                kassert_eq!(a.add_watch(IN_OPEN, |_| Ok(Arc::clone(&root))), Err(errno::ENOSPC));

                // Queue limit 1 -> second distinct event triggers IN_Q_OVERFLOW.
                deliver_to_inode(&tmp, IN_OPEN, 0, b"a", false);
                deliver_to_inode(&tmp, IN_OPEN, 0, b"b", false);
                kassert_eq!(a.fionread(), EVENT_SIZE + 16 + EVENT_SIZE);
                let mut raw = [0u8; 64];
                let n = a.inner.lock().read(&mut raw).map_err(|_| "read overflow")?;
                let decoded = decode_events(&raw[..n])?;
                kassert_eq!(
                    decoded,
                    alloc::vec![
                        Decoded { wd, mask: IN_OPEN, cookie: 0, name: b"a".to_vec() },
                        Decoded { wd: -1, mask: IN_Q_OVERFLOW, cookie: 0, name: Vec::new() },
                    ]
                );
                a.close();
                drop(a);
                Ok(())
            })();

            set_limit(InotifyLimit::MaxUserInstances, orig_inst);
            set_limit(InotifyLimit::MaxQueuedEvents, orig_ev);
            set_limit(InotifyLimit::MaxUserWatches, orig_w);
            res
        }
    );
}
