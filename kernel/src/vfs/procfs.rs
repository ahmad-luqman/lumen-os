//! Dynamic `/proc` virtual filesystem (`procfs`, `dev = 0:4`), plus the
//! per-network-namespace nsfs inode on unmounted `nsfs` (`DevId::NSFS`,
//! `dev = 0:10`).
//!
//! Virtual regular files report `st_size == 0`. Seq-file content is generated
//! on the first non-empty read per open file description; reads continuing at
//! the preceding read's end reuse it only for nonzero offsets. Zero always
//! regenerates it, even after empty content. EOF releases content and charge,
//! remembering its position for further zero-result continuations. Empty reads leave it alone. dup/fork/SCM_RIGHTS share the
//! open description. Last close frees its snapshot. Fallible generation returns
//! ENOMEM; retained allocation capacity is budgeted to min(RAM/64, 16 MiB),
//! with warned/counted per-call generation on budget overflow (reads may tear).
//! Lumen keeps the whole file, stricter than Linux's per-buffer records.
//! Lock 0a spans read/readv and copy-out; EFAULT rewinds read_pos with f_pos
//! for a nonzero retry. Offset zero still resets. Positional vectors and
//! transfers lock per chunk; a concurrent pread can regenerate mid-transfer. Direct inode and sysctl reads
//! generate per call. The root-writable `0644`
//! `/proc/sys/net/ipv4/ip_local_port_range` controls the stack's runtime range.
//! `/proc/filesystems` (`0444`) lists Lumen's mounted filesystem types.
//! `/proc/<pid>/comm` (`0644`, single-shot write via `WriteShape::SingleShot`
//! in `fd.rs`, `pwrite64`/`pwritev` `-ESPIPE`, `sendfile`/`splice` `-EINVAL`)
//! reads and updates the leader's 15-byte comm; `/proc/<pid>/limits` (`0444`)
//! formats the process's `RLIMIT_*` table. Each mount caches per-pid inodes
//! weakly in `ProcfsShared::pid_cache`, binding them to `Weak<Process>` so
//! `lock_id` and inotify watches stay stable while a process lives and split
//! cleanly on PID reuse: bound per-pid regular-file reads/writes (`comm`,
//! `limits`, `maps`, `statm`, `status`) read through the pinned `Arc<Process>`
//! without aliasing and return `-ESRCH` once reaped, while already-opened
//! `/proc/<pid>/{mounts,uid_map,gid_map}` stay readable after reap (matching
//! Linux's pinned mount/user namespaces). Per-pid directory `lookup`/`readdir`
//! still resolve by numeric pid (open-at through a held stale directory fd can
//! see a reused pid), while directory `stat`/setattr liveness follows the
//! `Weak<Process>` binding. `/proc/<pid>/{comm,uid_map,gid_map}`
//! report mode `0644` and permit write opens, `truncate`/`ftruncate`, `chown`,
//! and `utimensat` (`chmod` returns `-EPERM`, matching Linux `proc_setattr`);
//! `uid_map`/`gid_map` writes always return `-EPERM` regardless of offset,
//! size, or task reap (`WriteShape::NoSplice` refuses `sendfile`/`splice` with
//! `-EINVAL`, matching Linux's `.write`-only fops)
//! (Linux `proc_uid_map_write`/`proc_gid_map_write` check `!ns->parent` before
//! `map_write`, and Lumen has only the initial user namespace). Magic symlinks
//! (`/proc/<pid>/fd/*` and `/proc/<pid>/ns/net`) implement `resolve_magic_link()`
//! while keeping `readlink()` textual; `/proc/<pid>/ns/net` resolves to one
//! kernel-wide shared immutable `DevId::NSFS` inode (`0444`, `-EINVAL` on
//! read/`pread64`, `-ESPIPE` on `lseek`, `-EPERM` on write/truncate open,
//! `net:[4026531840]` in `/proc/<pid>/fd/*`, `NSFS_MAGIC` on `statfs`/`fstatfs`).
//! Exe, cwd and root links traverse their held Path after ptrace checks; names
//! are relative to the reader's root, falling back to the Path's namespace root.
//! Only synthetic exe identities without a held Path expand stored text in
//! the caller's bounded symlink walk, without resetting its depth counter.

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use lumen_vfs::procfs::format_namespace_mounts;

use lumen_vfs::pseudo::fill_readdir;
use lumen_vfs::{
    AdvisoryLocks, DevId, DirEntry, FileSystem, Ino, InodeType, Metadata, SetTime, Timespec, VfsError, VfsInode,
    WritePolicy, WriteShape, next_lock_id,
};

use crate::arch;
use crate::linux::{self, process};
use crate::mm::frame;
use crate::smp;
use crate::sync::{SleepMutex, SleepMutexGuard};
use crate::time;

use super::page_cache;

// The node kinds, their inode numbers and numeric names are host-tested in
// `lumen_vfs::procfs`; what needs the live processes stays here.
use log::warn;
#[cfg(feature = "ktest")]
use lumen_vfs::procfs::INO_INIT_NET_NS;
use lumen_vfs::procfs::{INIT_NET_NS_NAME, InotifyLimit, ProcFd, ProcKind, parse_canonical_u32};

/// Linux's initial user-namespace `uid_map` / `gid_map` contents (`%10u %10u %10u\n`,
/// matching `kernel/user_namespace.c::uid_m_show`). Lumen has one user namespace.
const INIT_ID_MAP: &[u8] = b"         0          0 4294967295\n";

/// `/proc`'s `readdir` cursor for pid 0: a process's directory is keyed
/// by this plus its pid, past the fixed entries' 0 to 9.
const PROC_PID_CURSOR: u64 = 0x100;

/// `/proc/<pid>/fd`'s `readdir` cursor for fd 0, past `.` and `..`.
const PROC_FD_CURSOR: u64 = 2;

/// A listed entry: its inode number, type and name.
type Listed = (u64, InodeType, Vec<u8>);

/// A `readdir` entry for `kind`, named `name`.
fn dir_entry(kind: ProcKind, name: impl Into<Vec<u8>>) -> Listed {
    (kind.ino(), kind.inode_type(), name.into())
}

/// Fixed entries under `/proc/<pid>` (excluding `.` and `..`), shared by
/// `lookup` and `readdir`.
type PidDirEntry = (&'static [u8], fn(u32) -> ProcKind);

const PID_DIR_ENTRIES: &[PidDirEntry] = &[
    (b"comm", ProcKind::PidComm),
    (b"exe", ProcKind::PidExe),
    (b"cwd", ProcKind::PidCwd),
    (b"root", ProcKind::PidRoot),
    (b"fd", ProcKind::PidFdDir),
    (b"gid_map", ProcKind::PidGidMap),
    (b"limits", ProcKind::PidLimits),
    (b"maps", ProcKind::PidMaps),
    (b"mounts", ProcKind::PidMounts),
    (b"mountinfo", ProcKind::PidMountinfo),
    (b"ns", ProcKind::PidNsDir),
    (b"statm", ProcKind::PidStatm),
    (b"uid_map", ProcKind::PidUidMap),
    (b"setgroups", ProcKind::PidSetgroups),
    (b"status", ProcKind::PidStatus),
];

/// Fixed mount-scoped singleton kinds in [`ProcfsShared::fixed`] index order.
const FIXED_KINDS: [ProcKind; 19] = [
    ProcKind::Root,
    ProcKind::Sys,
    ProcKind::SysNet,
    ProcKind::SysIpv4,
    ProcKind::LocalPortRange,
    ProcKind::SysFs,
    ProcKind::SysInotify,
    ProcKind::InotifyLimit(InotifyLimit::MaxUserInstances),
    ProcKind::InotifyLimit(InotifyLimit::MaxQueuedEvents),
    ProcKind::InotifyLimit(InotifyLimit::MaxUserWatches),
    ProcKind::Cpuinfo,
    ProcKind::Meminfo,
    ProcKind::Mounts,
    ProcKind::Filesystems,
    ProcKind::Version,
    ProcKind::SelfLink,
    ProcKind::Lumen,
    ProcKind::Passthrough,
    ProcKind::LumenNet,
];

/// Index of a fixed singleton kind in [`FIXED_KINDS`], matched exhaustively.
const fn fixed_index(kind: ProcKind) -> Option<usize> {
    match kind {
        ProcKind::Root => Some(0),
        ProcKind::Sys => Some(1),
        ProcKind::SysNet => Some(2),
        ProcKind::SysIpv4 => Some(3),
        ProcKind::LocalPortRange => Some(4),
        ProcKind::SysFs => Some(5),
        ProcKind::SysInotify => Some(6),
        ProcKind::InotifyLimit(InotifyLimit::MaxUserInstances) => Some(7),
        ProcKind::InotifyLimit(InotifyLimit::MaxQueuedEvents) => Some(8),
        ProcKind::InotifyLimit(InotifyLimit::MaxUserWatches) => Some(9),
        ProcKind::Cpuinfo => Some(10),
        ProcKind::Meminfo => Some(11),
        ProcKind::Mounts => Some(12),
        ProcKind::Filesystems => Some(13),
        ProcKind::Version => Some(14),
        ProcKind::SelfLink => Some(15),
        ProcKind::Lumen => Some(16),
        ProcKind::Passthrough => Some(17),
        ProcKind::LumenNet => Some(18),
        ProcKind::NetNs(_)
        | ProcKind::InitMntNs
        | ProcKind::MntNs(_)
        | ProcKind::UserNs(_)
        | ProcKind::PidDir(_)
        | ProcKind::PidExe(_)
        | ProcKind::PidCwd(_)
        | ProcKind::PidRoot(_)
        | ProcKind::PidMaps(_)
        | ProcKind::PidStatus(_)
        | ProcKind::PidComm(_)
        | ProcKind::PidLimits(_)
        | ProcKind::PidFdDir(_)
        | ProcKind::PidMounts(_)
        | ProcKind::PidMountinfo(_)
        | ProcKind::PidUidMap(_)
        | ProcKind::PidGidMap(_)
        | ProcKind::PidSetgroups(_)
        | ProcKind::PidNsDir(_)
        | ProcKind::PidNsNet(_)
        | ProcKind::PidNsUser(_)
        | ProcKind::PidNsMnt(_)
        | ProcKind::PidStatm(_)
        | ProcKind::PidFdLink(_, _) => None,
    }
}

const _: () = {
    let mut i = 0;
    while i < FIXED_KINDS.len() {
        assert!(matches!(fixed_index(FIXED_KINDS[i]), Some(idx) if idx == i));
        i += 1;
    }
};

/// nsfs descriptors pin their network namespace, as Linux v6.12 fs/nsfs.c
/// ns_get_path does. Weak caching preserves identity without pinning teardown.
fn net_ns_inode(namespace: Arc<crate::net::namespace::NetNs>) -> Arc<ProcfsInode> {
    type Entry = (u64, Weak<ProcfsInode>);
    static INODES: SleepMutex<Vec<Entry>> = SleepMutex::new(Vec::new());
    let mut inodes = INODES.lock();
    if let Some(inode) = inodes.iter().find(|(id, _)| *id == namespace.id()).and_then(|(_, inode)| inode.upgrade()) {
        return inode;
    }
    let id = namespace.id();
    let inode = Arc::new(ProcfsInode {
        lock_id: next_lock_id(),
        dev: DevId::NSFS,
        kind: ProcKind::NetNs(id),
        namespace: Some(Namespace::Net(namespace)),
        ctime: time::realtime_timespec(),
        fs: Weak::new(),
        process: Weak::new(),
        open_count: AtomicU32::new(0),
        locks: SleepMutex::new(AdvisoryLocks::new()),
    });
    inodes.retain(|(_, inode)| inode.strong_count() != 0);
    inodes.push((id, Arc::downgrade(&inode)));
    inode
}

pub(crate) fn net_namespace(inode: &dyn VfsInode) -> Option<Arc<crate::net::namespace::NetNs>> {
    match &inode.as_any()?.downcast_ref::<ProcfsInode>()?.namespace {
        Some(Namespace::Net(ns)) => Some(ns.clone()),
        _ => None,
    }
}

fn net_ns_ino(namespace: &crate::net::namespace::NetNs) -> u64 {
    ProcKind::NetNs(namespace.id()).ino()
}

fn mnt_ns_inode(namespace: Arc<super::namespace::MntNamespace>) -> Arc<ProcfsInode> {
    type Entry = (Weak<super::namespace::MntNamespace>, Weak<ProcfsInode>);
    static INODES: SleepMutex<Vec<Entry>> = SleepMutex::new(Vec::new());
    let mut inodes = INODES.lock();
    if let Some(inode) = inodes
        .iter()
        .find(|(owner, _)| core::ptr::eq(owner.as_ptr(), Arc::as_ptr(&namespace)))
        .and_then(|(_, inode)| inode.upgrade())
    {
        return inode;
    }
    let owner = Arc::downgrade(&namespace);
    let inode = Arc::new(ProcfsInode {
        lock_id: next_lock_id(),
        dev: DevId::NSFS,
        kind: ProcKind::MntNs(namespace.id()),
        namespace: Some(Namespace::Mount(namespace)),
        ctime: time::realtime_timespec(),
        fs: Weak::new(),
        process: Weak::new(),
        open_count: AtomicU32::new(0),
        locks: SleepMutex::new(AdvisoryLocks::new()),
    });
    inodes.retain(|(_, inode)| inode.strong_count() != 0);
    inodes.push((owner, Arc::downgrade(&inode)));
    inode
}

pub(crate) fn mount_namespace(inode: &dyn VfsInode) -> Option<Arc<super::namespace::MntNamespace>> {
    let proc = inode.as_any()?.downcast_ref::<ProcfsInode>()?;
    match &proc.namespace {
        Some(Namespace::Mount(ns)) => Some(ns.clone()),
        _ => None,
    }
}

/// Per-mount shared state: fixed strong singletons and a weak inode cache
/// keyed by [`ProcKind`] for per-pid nodes so `lock_id` and inotify watches
/// stay stable while a node lives and split cleanly on PID reuse.
struct ProcfsShared {
    dev: DevId,
    ctime: Timespec,
    fixed: [Arc<ProcfsInode>; FIXED_KINDS.len()],
    /// Section-9 sleep-mutex leaf beside the `net_ns_inode` registry: `try_reserve`/`retain`
    /// and `Arc::new` may allocate under it, and a PID-reuse collision may
    /// query `process::is_active_process` (`PROCS`, level 10a); no other VFS
    /// lock is taken under it, and displaced `Arc`s drop only after release.
    pid_cache: SleepMutex<Vec<(ProcKind, Weak<ProcfsInode>)>>,
}

impl ProcfsShared {
    fn root(&self) -> &Arc<ProcfsInode> {
        &self.fixed[fixed_index(ProcKind::Root).expect("root in FIXED_KINDS")]
    }

    fn fixed_inode(&self, kind: ProcKind) -> Option<Arc<ProcfsInode>> {
        fixed_index(kind).map(|idx| Arc::clone(&self.fixed[idx]))
    }

    fn new_inode(self: &Arc<Self>, kind: ProcKind, process: Weak<process::Process>) -> Arc<ProcfsInode> {
        debug_assert!(!matches!(kind, ProcKind::NetNs(_)), "NetNs must come from net_ns_inode()");
        ProcfsInode::new(self.dev, kind, self.ctime, Arc::downgrade(self), process)
    }

    /// Return the live cached per-pid inode for `(kind, target)` or insert a
    /// fresh one bound to `Weak<Process>`. On a PID-reuse collision, replaces
    /// the cached entry only when the cached node's own process is gone; if the
    /// cached node is still live, returns an uncached node bound to the stale
    /// `target`. Fails with `-ENOMEM` if the cache cannot reserve a slot.
    fn get_or_insert_pid(
        self: &Arc<Self>,
        kind: ProcKind,
        target: &Arc<process::Process>,
    ) -> Result<Arc<ProcfsInode>, VfsError> {
        debug_assert!(!matches!(kind, ProcKind::NetNs(_) | ProcKind::PidFdLink(_, _)));
        // Declared before the lock guard so any deferred `Arc` (either a
        // replaced stale node or a kept live node checked during a collision)
        // drops only after `pid_cache` is released.
        let mut deferred_node: Option<Arc<ProcfsInode>> = None;
        let mut deferred_proc: Option<Arc<process::Process>> = None;
        let res = {
            let mut cache = self.pid_cache.lock();
            match cache.binary_search_by_key(&kind, |&(k, _)| k) {
                Ok(idx) => {
                    let mut existing_live = false;
                    if let Some(existing) = cache[idx].1.upgrade() {
                        if existing.same_process(target) {
                            return Ok(existing);
                        }
                        existing_live = existing.process.upgrade().is_some_and(|p| {
                            let live = process::is_active_process(&p);
                            deferred_proc = Some(p);
                            live
                        });
                        deferred_node = Some(existing);
                    }
                    let candidate = self.new_inode(kind, Arc::downgrade(target));
                    if !existing_live {
                        cache[idx].1 = Arc::downgrade(&candidate);
                    }
                    Ok(candidate)
                }
                Err(_) => {
                    cache.retain(|(_, w)| w.strong_count() > 0);
                    let pos = cache.binary_search_by_key(&kind, |&(k, _)| k).unwrap_err();
                    if cache.try_reserve(1).is_err() {
                        Err(VfsError::NoMem)
                    } else {
                        let candidate = self.new_inode(kind, Arc::downgrade(target));
                        cache.insert(pos, (kind, Arc::downgrade(&candidate)));
                        Ok(candidate)
                    }
                }
            }
        };
        drop((deferred_node, deferred_proc));
        res
    }
}

/// Pseudo-filesystem mounted at `/proc` (`0:4`).
pub struct Procfs {
    shared: Arc<ProcfsShared>,
}

impl Procfs {
    pub fn new(dev: DevId) -> Arc<Self> {
        let now = time::realtime_timespec();
        let shared = Arc::new_cyclic(|fs_weak| ProcfsShared {
            dev,
            ctime: now,
            fixed: FIXED_KINDS.map(|kind| ProcfsInode::new(dev, kind, now, Weak::clone(fs_weak), Weak::new())),
            pid_cache: SleepMutex::new(Vec::new()),
        });
        Arc::new(Self { shared })
    }
}

impl FileSystem for Procfs {
    fn statfs(&self) -> Result<lumen_vfs::fs::StatFs, VfsError> {
        Ok(lumen_vfs::fs::StatFs { magic: lumen_vfs::fs::StatFs::PROC, ..Default::default() })
    }

    fn dev_id(&self) -> DevId {
        self.shared.dev
    }

    fn name(&self) -> &'static str {
        "procfs"
    }

    fn root_inode(&self) -> Arc<dyn VfsInode> {
        Arc::clone(self.shared.root()) as Arc<dyn VfsInode>
    }

    fn sync(&self) -> Result<(), VfsError> {
        Ok(())
    }

    fn read_only(&self) -> bool {
        true
    }
}

pub enum Namespace {
    Net(Arc<crate::net::namespace::NetNs>),
    Mount(Arc<super::namespace::MntNamespace>),
}

struct ProcfsInode {
    lock_id: u64,
    dev: DevId,
    kind: ProcKind,
    namespace: Option<Namespace>,
    ctime: Timespec,
    fs: Weak<ProcfsShared>,
    process: Weak<process::Process>,
    open_count: AtomicU32,
    locks: SleepMutex<AdvisoryLocks>,
}

/// Global maximum retained snapshot bytes, further limited to RAM / 64.
const PROC_SNAPSHOT_MAX_BYTES: usize = 16 * 1024 * 1024;
static SNAPSHOT_BYTES: AtomicUsize = AtomicUsize::new(0);
static SNAPSHOT_FALLBACKS: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn is_procfs(inode: &dyn VfsInode) -> bool {
    inode.dev_id() == DevId::PROCFS || inode.as_any().is_some_and(|i| i.is::<ProcfsInode>())
}

pub(crate) fn read_sequence_for(inode: &dyn VfsInode) -> Option<ReadSequence> {
    let proc = inode.as_any()?.downcast_ref::<ProcfsInode>()?;
    let (generate, mode) = proc.generate_content()?;
    matches!(mode, ReadMode::Snapshot).then(|| ReadSequence {
        state: SleepMutex::new(None),
        generate,
        kind: proc.kind,
        process: Weak::clone(&proc.process),
        namespace: proc.mount_view(),
    })
}

struct Charge(usize);
impl Charge {
    fn try_new(bytes: usize, budget: usize) -> Option<Self> {
        SNAPSHOT_BYTES
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| used.checked_add(bytes).filter(|&n| n <= budget))
            .ok()
            .map(|_| Self(bytes))
    }
}
impl Drop for Charge {
    fn drop(&mut self) {
        SNAPSHOT_BYTES.fetch_sub(self.0, Ordering::Relaxed);
    }
}

struct Snapshot {
    // None remembers EOF without retaining an allocation or charge.
    content: Option<(Vec<u8>, Charge)>,
    read_pos: u64,
}
static SNAPSHOT_WARNED: AtomicBool = AtomicBool::new(false);

/// Per open file description: dup/fork/SCM_RIGHTS share this mutex and content.
/// Lock 0a follows pos (or a pipe's Lock 0), precedes Lock 1, and must never
/// be acquired under Lock 2 or a SpinLock. Positional reads take it without pos.
pub(crate) struct ReadSequence {
    state: SleepMutex<Option<Snapshot>>,
    generate: ContentGenerator,
    kind: ProcKind,
    process: Weak<process::Process>,
    namespace: Option<MountView>,
}
pub(crate) struct SequenceRead<'a> {
    state: SleepMutexGuard<'a, Option<Snapshot>>,
    sequence: &'a ReadSequence,
}
impl ReadSequence {
    pub(crate) fn lock(&self) -> SequenceRead<'_> {
        SequenceRead { state: self.state.lock(), sequence: self }
    }
    pub(crate) fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.lock().read(offset, buf)
    }
    pub(crate) fn clear(&self) {
        *self.state.lock() = None;
    }
}
impl SequenceRead<'_> {
    pub(crate) fn read(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        if matches!(self.sequence.kind, ProcKind::PidMaps(_)) {
            let target = bound(&self.sequence.process)?;
            debug_assert!(
                process::try_current_thread().is_some() || crate::sched::current_address_space().is_none(),
                "user mm without Linux thread"
            );
            if let Some(caller) = process::try_current_thread()
                && !caller.process().ptrace_may_access(&target, lumen_cred::PtraceMode::Fs)
            {
                return Err(VfsError::Acces);
            }
        }
        self.read_budget(
            offset,
            buf,
            || (frame::counts().owned.saturating_mul(page_cache::PAGE_SIZE) / 64).min(PROC_SNAPSHOT_MAX_BYTES),
            true,
        )
    }
    fn read_budget(
        &mut self,
        offset: u64,
        buf: &mut [u8],
        budget: impl FnOnce() -> usize,
        warn: bool,
    ) -> Result<usize, VfsError> {
        if buf.is_empty() {
            return Ok(0);
        }
        if offset == 0 || self.state.as_ref().is_some_and(|s| s.read_pos != offset) {
            *self.state = None;
        }
        let snapshot = match &mut *self.state {
            Some(snapshot) => snapshot,
            slot @ None => {
                let content = (self.sequence.generate)(
                    self.sequence.kind,
                    &self.sequence.process,
                    self.sequence.namespace.as_ref(),
                )?;
                let bytes = content.capacity();
                let budget = budget();
                let Some(charge) = Charge::try_new(bytes, budget) else {
                    SNAPSHOT_FALLBACKS.fetch_add(1, Ordering::Relaxed);
                    // Tests inject tiny budgets without triggering the production warning.
                    if warn && !SNAPSHOT_WARNED.swap(true, Ordering::Relaxed) {
                        log::warn!(target: "procfs", "snapshot budget exhausted ({bytes} bytes requested, {budget} byte budget); reads may tear");
                    }
                    return Ok(slice_read(&content, offset, buf));
                };
                slot.insert(Snapshot { content: Some((content, charge)), read_pos: offset })
            }
        };
        let Some((content, _)) = &snapshot.content else {
            return Ok(0);
        };
        let n = slice_read(content, offset, buf);
        if n == 0 && offset == content.len() as u64 {
            snapshot.content = None;
        }
        snapshot.read_pos = offset.saturating_add(n as u64);
        Ok(n)
    }
    /// Undo a failed copy-out while retaining the bytes for a nonzero retry.
    pub(crate) fn rewind(&mut self, pos: u64) {
        if let Some(snapshot) = self.state.as_mut() {
            snapshot.read_pos = pos;
        }
    }
}

/// Sticky allocation failure lets formatting finish without infallible growth.
#[derive(Default)]
struct FallibleText {
    text: String,
    failed: bool,
}
impl core::fmt::Write for FallibleText {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        self.reserve(text.len())?;
        self.text.push_str(text);
        Ok(())
    }
}
impl FallibleText {
    fn reserve(&mut self, additional: usize) -> core::fmt::Result {
        if self.failed || self.text.try_reserve(additional).is_err() {
            self.failed = true;
            return Err(core::fmt::Error);
        }
        Ok(())
    }
    fn finish(self) -> Result<String, VfsError> {
        if self.failed { Err(VfsError::NoMem) } else { Ok(self.text) }
    }
}
fn try_format(args: core::fmt::Arguments<'_>) -> Result<Vec<u8>, VfsError> {
    let mut out = FallibleText::default();
    let _ = out.write_fmt(args);
    Ok(out.finish()?.into_bytes())
}

enum ReadMode {
    Snapshot,
    PerRead,
}

fn try_bytes(bytes: &[u8]) -> Result<Vec<u8>, VfsError> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len()).map_err(|_| VfsError::NoMem)?;
    out.extend_from_slice(bytes);
    Ok(out)
}

type MountView = (Arc<super::namespace::MntNamespace>, lumen_vfs::Path);
type ContentGenerator = fn(ProcKind, &Weak<process::Process>, Option<&MountView>) -> Result<Vec<u8>, VfsError>;

/// Upgrade a bound per-pid inode's `Weak<Process>` and verify it is still
/// registered in `PROCS`, returning [`VfsError::Srch`] once reaped (matching
/// Linux's `proc_single_show` / `m_start` `-ESRCH`).
fn bound(proc_weak: &Weak<process::Process>) -> Result<Arc<process::Process>, VfsError> {
    proc_weak.upgrade().filter(process::is_active_process).ok_or(VfsError::Srch)
}

impl ProcfsInode {
    /// Select the target's root/cwd after the caller has passed ptrace access.
    fn fs_location(&self, target: &process::Process) -> Result<lumen_vfs::Path, VfsError> {
        let (root, cwd) = target.fs_paths().ok_or(VfsError::NoEnt)?;
        match self.kind {
            ProcKind::PidRoot(_) => Ok(root),
            ProcKind::PidCwd(_) => Ok(cwd),
            _ => Err(VfsError::Inval),
        }
    }

    fn magic_inode(&self) -> Option<Result<Arc<dyn VfsInode>, VfsError>> {
        let target = match self.check_ptrace() {
            Ok(target) => target,
            Err(error) => return Some(Err(error)),
        };
        match self.kind {
            ProcKind::PidNsUser(_) => Some(namespace_for(target.as_ref().expect("checked namespace"))),
            ProcKind::PidNsMnt(_) => Some(
                target
                    .as_ref()
                    .filter(|p| process::has_namespaces(p))
                    .and_then(|p| p.try_mount_namespace())
                    .map(|ns| mnt_ns_inode(ns) as Arc<dyn VfsInode>)
                    .ok_or(VfsError::NoEnt),
            ),
            ProcKind::PidCwd(_) | ProcKind::PidRoot(_) => {
                self.resolve_magic_path().map(|path| path.map(|p| p.inode().clone()))
            }
            // Mount-aware resolution returns exe_location directly. The legacy
            // fixture resolver uses readlink and its existing symlink budget.
            ProcKind::PidExe(_) => None,
            ProcKind::PidFdLink(_, fd) => Some(
                target.as_ref().and_then(|p| p.fd_target(fd.get())).and_then(|(inode, _)| inode).ok_or(VfsError::NoEnt),
            ),
            ProcKind::PidNsNet(_) => {
                // The checked process is pinned; a zombie has no namespaces.
                // Never fall back to text readlink or look up this pid again.
                if !process::has_namespaces(target.as_ref().expect("checked namespace")) {
                    Some(Err(VfsError::NoEnt))
                } else {
                    Some(Ok(
                        net_ns_inode(target.as_ref().expect("checked namespace").net_namespace()) as Arc<dyn VfsInode>
                    ))
                }
            }
            _ => None,
        }
    }

    fn new(
        dev: DevId,
        kind: ProcKind,
        ctime: Timespec,
        fs: Weak<ProcfsShared>,
        process: Weak<process::Process>,
    ) -> Arc<Self> {
        Arc::new(Self {
            lock_id: next_lock_id(),
            dev,
            kind,
            namespace: None,
            ctime,
            fs,
            process,
            open_count: AtomicU32::new(0),
            locks: SleepMutex::new(AdvisoryLocks::new()),
        })
    }

    fn check_ptrace(&self) -> Result<Option<Arc<process::Process>>, VfsError> {
        match self.kind {
            ProcKind::PidExe(_)
            | ProcKind::PidCwd(_)
            | ProcKind::PidRoot(_)
            | ProcKind::PidMaps(_)
            | ProcKind::PidMounts(_)
            | ProcKind::PidMountinfo(_)
            | ProcKind::PidNsUser(_)
            | ProcKind::PidNsMnt(_)
            | ProcKind::PidNsNet(_)
            | ProcKind::PidFdLink(_, _) => {}
            _ => return Ok(None),
        }
        let target = bound(&self.process)
            .map_err(|e| if matches!(self.kind, ProcKind::PidMaps(_)) { e } else { VfsError::Acces })?;
        debug_assert!(
            process::try_current_thread().is_some() || crate::sched::current_address_space().is_none(),
            "user mm without Linux thread"
        );
        if let Some(caller) = process::try_current_thread() {
            let same_mount_namespace = matches!(self.kind, ProcKind::PidMounts(_) | ProcKind::PidMountinfo(_))
                && caller
                    .process()
                    .try_mount_namespace()
                    .zip(target.try_mount_namespace())
                    .is_some_and(|(a, b)| Arc::ptr_eq(&a, &b));
            if !same_mount_namespace && !caller.process().ptrace_may_access(&target, lumen_cred::PtraceMode::Fs) {
                return Err(VfsError::Acces);
            }
        }
        Ok(Some(target))
    }

    fn same_process(&self, target: &Arc<process::Process>) -> bool {
        self.process.strong_count() > 0 && core::ptr::eq(self.process.as_ptr(), Arc::as_ptr(target))
    }

    fn is_live_node(&self) -> bool {
        match self.kind {
            ProcKind::PidDir(_)
            | ProcKind::PidExe(_)
            | ProcKind::PidCwd(_)
            | ProcKind::PidRoot(_)
            | ProcKind::PidComm(_)
            | ProcKind::PidLimits(_)
            | ProcKind::PidMaps(_)
            | ProcKind::PidStatus(_)
            | ProcKind::PidFdDir(_)
            | ProcKind::PidMounts(_)
            | ProcKind::PidMountinfo(_)
            | ProcKind::PidUidMap(_)
            | ProcKind::PidGidMap(_)
            | ProcKind::PidSetgroups(_)
            | ProcKind::PidNsDir(_)
            | ProcKind::PidNsNet(_)
            | ProcKind::PidNsUser(_)
            | ProcKind::PidNsMnt(_)
            | ProcKind::PidStatm(_) => bound(&self.process).is_ok(),
            ProcKind::PidFdLink(_, fd) => bound(&self.process).ok().is_some_and(|p| p.fd_target(fd.get()).is_some()),
            ProcKind::Root
            | ProcKind::Sys
            | ProcKind::SysNet
            | ProcKind::SysIpv4
            | ProcKind::LocalPortRange
            | ProcKind::SysFs
            | ProcKind::SysInotify
            | ProcKind::InotifyLimit(_)
            | ProcKind::Cpuinfo
            | ProcKind::Meminfo
            | ProcKind::Mounts
            | ProcKind::Filesystems
            | ProcKind::Lumen
            | ProcKind::Passthrough
            | ProcKind::LumenNet
            | ProcKind::Version
            | ProcKind::SelfLink
            | ProcKind::NetNs(_)
            | ProcKind::InitMntNs
            | ProcKind::MntNs(_)
            | ProcKind::UserNs(_) => true,
        }
    }

    /// The single dispatch table for generated kinds; selecting it does not allocate.
    fn mount_view(&self) -> Option<MountView> {
        let initial = || {
            let namespace = super::namespace::initial().ok()?;
            let root = namespace.root().ok()?;
            Some((namespace, root))
        };
        match self.kind {
            ProcKind::PidMounts(_) | ProcKind::PidMountinfo(_) => self.process.upgrade().and_then(|p| p.mount_view()),
            ProcKind::Mounts => process::try_current_thread().and_then(|t| t.process().mount_view()).or_else(initial),
            _ => None,
        }
    }

    fn generate_content(&self) -> Option<(ContentGenerator, ReadMode)> {
        use ReadMode::{PerRead, Snapshot};
        Some(match self.kind {
            ProcKind::LocalPortRange => (
                |_, _, _| {
                    let (min, max) = crate::net::namespace::current().stack().local_port_range();
                    try_format(format_args!("{min}\t{max}\n"))
                },
                PerRead,
            ),
            ProcKind::InotifyLimit(_) => (
                |kind, _, _| {
                    let ProcKind::InotifyLimit(limit) = kind else { unreachable!() };
                    try_format(format_args!("{}\n", super::inotify::get_limit(limit)))
                },
                PerRead,
            ),
            ProcKind::Cpuinfo => (|_, _, _| Ok(format_cpuinfo()?.into_bytes()), Snapshot),
            ProcKind::Meminfo => (|_, _, _| Ok(format_meminfo()?.into_bytes()), Snapshot),
            ProcKind::Mounts => (|_, _, ns| format_mount_view(ns.ok_or(VfsError::NoEnt)?, false), Snapshot),
            ProcKind::Filesystems => (|_, _, _| try_bytes(lumen_vfs::procfs::FILESYSTEMS_TEXT.as_bytes()), Snapshot),
            ProcKind::Version => (|_, _, _| format_version(), Snapshot),
            ProcKind::LumenNet => (
                |_, _, _| {
                    let mut text = FallibleText::default();
                    let _ = crate::net::stack::tap::report(&mut text);
                    Ok(text.finish()?.into_bytes())
                },
                Snapshot,
            ),
            ProcKind::Passthrough => (
                |_, _, _| {
                    let mut text = FallibleText::default();
                    let _ = crate::pci::passthrough::report(&mut text);
                    Ok(text.finish()?.into_bytes())
                },
                Snapshot,
            ),
            // Linux pins the mount namespace at open, so an already-opened
            // `/proc/<pid>/mounts` stays readable after the process is reaped
            // (lookup still requires an active process).
            ProcKind::PidMounts(_) | ProcKind::PidMountinfo(_) => (
                |kind, _, ns| format_mount_view(ns.ok_or(VfsError::NoEnt)?, matches!(kind, ProcKind::PidMountinfo(_))),
                Snapshot,
            ),
            ProcKind::PidComm(_) => (|_, proc_weak, _| process::try_process_comm(&bound(proc_weak)?), Snapshot),
            ProcKind::PidLimits(_) => (
                |_, proc_weak, _| {
                    let limits = process::process_rlimits(&bound(proc_weak)?);
                    let mut text = FallibleText::default();
                    let _ = lumen_vfs::procfs::write_pid_limits(&mut text, &limits);
                    Ok(text.finish()?.into_bytes())
                },
                Snapshot,
            ),
            ProcKind::PidMaps(_) => (|_, proc_weak, _| process::try_process_maps(&bound(proc_weak)?), Snapshot),
            ProcKind::PidStatm(_) => (
                |_, proc_weak, _| {
                    let statm = process::process_statm(&bound(proc_weak)?);
                    try_format(format_args!("{statm}"))
                },
                Snapshot,
            ),
            ProcKind::PidStatus(_) => (
                |_, proc_weak, _| {
                    let proc = bound(proc_weak)?;
                    let mut text = FallibleText::default();
                    let _ = writeln!(text, "Pid:\t{}", proc.pid());
                    let creds = proc.creds();
                    let viewer = process::try_current_thread()
                        .map(|t| t.process().creds())
                        .unwrap_or_else(process::initial_creds);
                    for (name, ids) in [("Uid", creds.uids()), ("Gid", creds.gids())] {
                        let _ = writeln!(
                            text,
                            "{name}:\t{}\t{}\t{}\t{}",
                            viewer.visible_id(ids.real),
                            viewer.visible_id(ids.effective),
                            viewer.visible_id(ids.saved),
                            viewer.visible_id(ids.fs)
                        );
                    }
                    let _ = write!(text, "Groups:\t");
                    for gid in creds.groups().iter() {
                        let _ = write!(text, "{} ", viewer.visible_id(*gid));
                    }
                    let _ = writeln!(text);
                    let caps = creds.caps();
                    for (name, bits) in [
                        ("CapInh", caps.inheritable),
                        ("CapPrm", caps.permitted),
                        ("CapEff", caps.effective),
                        ("CapBnd", caps.bounding),
                        ("CapAmb", caps.ambient),
                    ] {
                        let _ = writeln!(text, "{name}:\t{bits:016x}");
                    }
                    let _ = writeln!(text, "NoNewPrivs:\t{}", u8::from(proc.no_new_privs.load(Ordering::Acquire)));
                    if let Some(space) = proc.address_space() {
                        let status = space.vm_status();
                        let _ = writeln!(text, "VmLck:\t{} kB", status.locked_bytes / 1024);
                        let _ = writeln!(text, "VmPTE:\t{} kB", status.page_table_bytes / 1024);
                    }
                    Ok(text.finish()?.into_bytes())
                },
                Snapshot,
            ),
            // proc_id_map_open pins the current namespace at open. Inode creation
            // does not snapshot it: a later open after unshare sees the new one.
            ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) => {
                match self.process.upgrade().map(|p| p.creds().user_ns()) {
                    Some(lumen_cred::UserNs::Initial) => (|_, _, _| try_bytes(INIT_ID_MAP), Snapshot),
                    Some(_) => (|_, _, _| Ok(Vec::new()), Snapshot),
                    None => (|_, _, _| Err(VfsError::Srch), Snapshot),
                }
            }
            ProcKind::PidSetgroups(_) => (|_, _, _| try_bytes(b"allow\n"), Snapshot),
            _ => return None,
        })
    }
    /// Error for mutating operations that are always refused on this inode:
    /// `-EPERM` for immutable `nsfs` inodes (`S_IMMUTABLE`), `-EROFS` for
    /// read-only `procfs` nodes.
    fn readonly_err(&self) -> VfsError {
        if self.kind.write_policy() == WritePolicy::Immutable { VfsError::Perm } else { VfsError::RoFs }
    }

    /// Whether `/proc/<pid>` exists: only for a registered Linux process
    /// (none is invented for the shell's kernel threads).
    fn pid_exists(pid: u32) -> bool {
        process::has_pid(pid)
    }
}

fn cstr_i8(buf: &[i8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let bytes: &[u8] = zerocopy::IntoBytes::as_bytes(&buf[..len]);
    core::str::from_utf8(bytes).unwrap_or("")
}

fn format_cpuinfo() -> Result<String, VfsError> {
    let mut out = FallibleText::default();
    let (max_leaf, b0, c0, d0) = arch::cpuid(0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&b0.to_le_bytes());
    vendor[4..8].copy_from_slice(&d0.to_le_bytes());
    vendor[8..12].copy_from_slice(&c0.to_le_bytes());
    let vendor_str = core::str::from_utf8(&vendor).unwrap_or("Unknown");

    let (eax1, _, ecx1, edx1) = if max_leaf >= 1 { arch::cpuid(1) } else { (0, 0, 0, 0) };
    let stepping = eax1 & 0xf;
    let base_model = (eax1 >> 4) & 0xf;
    let base_family = (eax1 >> 8) & 0xf;
    let ext_model = (eax1 >> 16) & 0xf;
    let ext_family = (eax1 >> 20) & 0xff;
    let family = if base_family == 0xf { base_family + ext_family } else { base_family };
    let model = if base_family == 6 || base_family == 0xf { (ext_model << 4) | base_model } else { base_model };

    let (max_ext, _, _, _) = arch::cpuid(0x8000_0000);
    let mut brand = [0u8; 48];
    let brand_str = if max_ext >= 0x8000_0004 {
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let (a, b, c, d) = arch::cpuid(leaf);
            let off = i * 16;
            brand[off..off + 4].copy_from_slice(&a.to_le_bytes());
            brand[off + 4..off + 8].copy_from_slice(&b.to_le_bytes());
            brand[off + 8..off + 12].copy_from_slice(&c.to_le_bytes());
            brand[off + 12..off + 16].copy_from_slice(&d.to_le_bytes());
        }
        let end = brand.iter().position(|&b| b == 0).unwrap_or(brand.len());
        core::str::from_utf8(&brand[..end]).unwrap_or("Lumen x86_64").trim()
    } else {
        "Lumen x86_64"
    };
    let (_, _, _, edx_ext) = if max_ext >= 0x8000_0001 { arch::cpuid(0x8000_0001) } else { (0, 0, 0, 0) };

    let mut flags = FallibleText::default();
    let std_edx = [
        (0, "fpu"),
        (3, "pse"),
        (4, "tsc"),
        (5, "msr"),
        (6, "pae"),
        (8, "cx8"),
        (9, "apic"),
        (15, "cmov"),
        (16, "pat"),
        (23, "mmx"),
        (24, "fxsr"),
        (25, "sse"),
        (26, "sse2"),
    ];
    for (bit, name) in std_edx {
        if (edx1 & (1 << bit)) != 0 {
            if !flags.text.is_empty() {
                let _ = flags.write_str(" ");
            }
            let _ = flags.write_str(name);
        }
    }
    if (ecx1 & (1 << 0)) != 0 {
        let _ = flags.write_str(" sse3");
    }
    if (ecx1 & (1 << 31)) != 0 {
        let _ = flags.write_str(" hypervisor");
    }
    if (edx_ext & (1 << 20)) != 0 {
        let _ = flags.write_str(" nx");
    }
    if (edx_ext & (1 << 29)) != 0 {
        let _ = flags.write_str(" lm");
    }

    let flags = flags.finish()?;
    let mhz = time::tsc().map_or(0, |c| c.hz() / 1_000_000);
    for cpu_idx in 0..arch::MAX_CPUS {
        let Some(lapic) = smp::online_lapic_id(cpu_idx) else {
            continue;
        };
        let _ = writeln!(out, "processor\t: {cpu_idx}");
        let _ = writeln!(out, "vendor_id\t: {vendor_str}");
        let _ = writeln!(out, "cpu family\t: {family}");
        let _ = writeln!(out, "model\t\t: {model}");
        let _ = writeln!(out, "model name\t: {brand_str}");
        let _ = writeln!(out, "stepping\t: {stepping}");
        let _ = writeln!(out, "cpu MHz\t\t: {mhz}.000");
        let _ = writeln!(out, "apicid\t\t: {lapic}");
        let _ = writeln!(out, "flags\t\t: {flags}");
        let _ = out.write_str("\n");
    }
    out.finish()
}

fn format_meminfo() -> Result<String, VfsError> {
    let counts = frame::counts();
    let total_kb = counts.owned.saturating_mul(4);
    let free_kb = counts.free.saturating_mul(4);
    let cached_kb =
        page_cache::total_cached_pages().saturating_add(crate::mm::user_vm::shared_anon_pages()).saturating_mul(4);
    let reclaimable_kb = page_cache::reclaimable_pages().saturating_mul(4);
    let avail_kb = free_kb.saturating_add(reclaimable_kb).min(total_kb);
    let mut out = FallibleText::default();
    let _ = writeln!(out, "MemTotal:       {total_kb:8} kB");
    let _ = writeln!(out, "MemFree:        {free_kb:8} kB");
    let _ = writeln!(out, "MemAvailable:   {avail_kb:8} kB");
    let _ = writeln!(out, "Buffers:               0 kB");
    let _ = writeln!(out, "Cached:         {cached_kb:8} kB");
    let page_cache::MemoryCounters { dirty, writeback, shmem } = page_cache::memory_counters();
    let _ = writeln!(out, "Dirty:          {:8} kB", dirty.saturating_mul(4));
    let _ = writeln!(out, "Writeback:      {:8} kB", writeback.saturating_mul(4));
    let _ = writeln!(out, "Shmem:          {:8} kB", shmem.saturating_mul(4));
    // Lumen extensions: monotonically increasing event/page counts, not kB.
    let _ = writeln!(out, "LumenProcSnapshotFallbacks: {}", SNAPSHOT_FALLBACKS.load(Ordering::Relaxed));
    let _ = writeln!(out, "LumenLowMemSets: {}", crate::mm::frame::LOW_MEM_SETS.load(Ordering::Relaxed));
    let _ = writeln!(out, "LumenReclaimPasses: {}", page_cache::RECLAIM_PASSES.load(Ordering::Relaxed));
    let _ = writeln!(out, "LumenReclaimFreed: {}", page_cache::RECLAIM_FREED.load(Ordering::Relaxed));
    let _ = writeln!(out, "LumenFaultRetries: {}", page_cache::FAULT_RETRIES.load(Ordering::Relaxed));
    out.finish()
}

fn format_version() -> Result<Vec<u8>, VfsError> {
    let uts = linux::default_utsname();
    try_format(format_args!(
        "{} version {} (lumen@lumen-os) (rustc) {}\n",
        cstr_i8(&uts.sysname),
        cstr_i8(&uts.release),
        cstr_i8(&uts.version),
    ))
}

fn slice_read(data: &[u8], offset: u64, dst: &mut [u8]) -> usize {
    let Ok(off) = usize::try_from(offset) else {
        return 0;
    };
    if off >= data.len() || dst.is_empty() {
        return 0;
    }
    let n = (data.len() - off).min(dst.len());
    dst[..n].copy_from_slice(&data[off..off + n]);
    n
}

impl VfsInode for ProcfsInode {
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn lock_id(&self) -> u64 {
        self.lock_id
    }

    fn dev_id(&self) -> DevId {
        self.dev
    }

    fn ino(&self) -> Ino {
        self.kind.ino()
    }

    fn inode_type(&self) -> InodeType {
        self.kind.inode_type()
    }

    fn open_count(&self) -> u32 {
        self.open_count.load(Ordering::Acquire)
    }

    fn inc_open_count(&self) {
        self.open_count.fetch_add(1, Ordering::AcqRel);
    }

    fn dec_open_count(&self) -> u32 {
        self.open_count.fetch_sub(1, Ordering::AcqRel) - 1
    }

    fn cacheable(&self) -> bool {
        self.kind.cacheable()
    }

    fn resolve_magic_path(&self) -> Option<Result<lumen_vfs::Path, VfsError>> {
        #[cfg(feature = "ktest")]
        ASKED_MAGIC.fetch_add(1, Ordering::Relaxed);
        let target = match self.check_ptrace() {
            Ok(target) => target,
            Err(error) => return Some(Err(error)),
        };
        match self.kind {
            ProcKind::PidExe(_) => target.and_then(|p| p.exe_location()).map(Ok),
            ProcKind::PidCwd(_) | ProcKind::PidRoot(_) => {
                Some(target.ok_or(VfsError::NoEnt).and_then(|p| self.fs_location(&p)))
            }
            ProcKind::PidFdLink(_, fd) => Some(target.and_then(|p| p.fd_location(fd.get())).ok_or(VfsError::NoEnt)),
            ProcKind::PidNsNet(_) | ProcKind::PidNsMnt(_) | ProcKind::PidNsUser(_) => {
                self.magic_inode().map(|result| result.and_then(super::namespace::anonymous_path))
            }
            _ => None,
        }
    }

    fn resolve_magic_link(&self) -> Option<Result<Arc<dyn VfsInode>, VfsError>> {
        #[cfg(feature = "ktest")]
        ASKED_MAGIC.fetch_add(1, Ordering::Relaxed);
        self.magic_inode()
    }

    fn write_policy(&self) -> WritePolicy {
        self.kind.write_policy()
    }

    fn write_shape(&self) -> WriteShape {
        self.kind.write_shape()
    }

    fn pseudo_path(&self) -> Option<&'static [u8]> {
        matches!(self.kind, ProcKind::NetNs(0)).then_some(INIT_NET_NS_NAME)
    }

    fn stat(&self) -> Result<Metadata, VfsError> {
        // The VFS never caches a per-process node (`cacheable`, #263), but
        // one already resolved can still be held (an open fd, a cwd): once
        // its process or fd is gone, `stat` says so.
        if !self.is_live_node() {
            return Err(VfsError::NoEnt);
        }
        let itype = self.inode_type();
        let owner = self.process.upgrade().and_then(|p| {
            let creds = p.creds();
            (p.dumpable.load(Ordering::Acquire) == 1).then_some(creds)
        });
        Ok(Metadata {
            dev: self.dev,
            ino: self.ino(),
            inode_type: itype,
            mode: self.kind.mode(),
            nlink: if itype == InodeType::Dir { 2 } else { 1 },
            uid: owner.as_ref().map_or(0, |c| c.uids().effective),
            gid: owner.as_ref().map_or(0, |c| c.gids().effective),
            rdev: DevId::default(),
            size: 0,
            blksize: 4096,
            blocks: 0,
            atime: self.ctime,
            mtime: self.ctime,
            ctime: self.ctime,
        })
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
        #[cfg(feature = "ktest")]
        ASKED_LOOKUPS.fetch_add(1, Ordering::Relaxed);
        if self.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        let fs = self.fs.upgrade().ok_or(VfsError::NoEnt)?;
        match self.kind {
            ProcKind::Root => match name {
                b"." | b".." => Ok(Arc::clone(fs.root()) as Arc<dyn VfsInode>),
                b"lumen" => Ok(fs.fixed_inode(ProcKind::Lumen).expect("lumen") as Arc<dyn VfsInode>),
                b"sys" => Ok(fs.fixed_inode(ProcKind::Sys).expect("sys") as Arc<dyn VfsInode>),
                b"cpuinfo" => Ok(fs.fixed_inode(ProcKind::Cpuinfo).expect("cpuinfo") as Arc<dyn VfsInode>),
                b"meminfo" => Ok(fs.fixed_inode(ProcKind::Meminfo).expect("meminfo") as Arc<dyn VfsInode>),
                b"mounts" => Ok(fs.fixed_inode(ProcKind::Mounts).expect("mounts") as Arc<dyn VfsInode>),
                b"filesystems" => Ok(fs.fixed_inode(ProcKind::Filesystems).expect("filesystems") as Arc<dyn VfsInode>),
                b"version" => Ok(fs.fixed_inode(ProcKind::Version).expect("version") as Arc<dyn VfsInode>),
                b"self" => Ok(fs.fixed_inode(ProcKind::SelfLink).expect("self") as Arc<dyn VfsInode>),
                other => {
                    let pid: u32 = parse_canonical_u32(other).ok_or(VfsError::NoEnt)?;
                    if pid == 0 {
                        return Err(VfsError::NoEnt);
                    }
                    let proc = process::active(pid).ok_or(VfsError::NoEnt)?;
                    Ok(fs.get_or_insert_pid(ProcKind::PidDir(pid), &proc)? as Arc<dyn VfsInode>)
                }
            },
            ProcKind::Lumen
            | ProcKind::Sys
            | ProcKind::SysNet
            | ProcKind::SysIpv4
            | ProcKind::SysFs
            | ProcKind::SysInotify => {
                let (parent, children) = self.kind.sys_children();
                let proc_kind = match name {
                    b"." => self.kind,
                    b".." => parent,
                    other => children.iter().find_map(|&(n, k)| (n == other).then_some(k)).ok_or(VfsError::NoEnt)?,
                };
                Ok(fs.fixed_inode(proc_kind).expect("fixed proc entry") as Arc<dyn VfsInode>)
            }
            ProcKind::PidDir(pid) => {
                let proc = process::active(pid).ok_or(VfsError::NoEnt)?;
                match name {
                    b"." => Ok(fs.get_or_insert_pid(ProcKind::PidDir(pid), &proc)? as Arc<dyn VfsInode>),
                    b".." => Ok(Arc::clone(fs.root()) as Arc<dyn VfsInode>),
                    other => {
                        let make = PID_DIR_ENTRIES
                            .iter()
                            .find_map(|&(entry, f)| (entry == other).then_some(f))
                            .ok_or(VfsError::NoEnt)?;
                        Ok(fs.get_or_insert_pid(make(pid), &proc)? as Arc<dyn VfsInode>)
                    }
                }
            }
            ProcKind::PidNsDir(pid) => {
                let proc = process::active(pid).ok_or(VfsError::NoEnt)?;
                // Linux v6.12 `proc_ns_dir_lookup` checks only that the task
                // exists, so `lookup`/`lstat` on a zombie's `ns/net` succeed;
                // `readlink` and `resolve_magic_link` check `has_namespaces`.
                match name {
                    b"." => Ok(fs.get_or_insert_pid(ProcKind::PidNsDir(pid), &proc)? as Arc<dyn VfsInode>),
                    b".." => Ok(fs.get_or_insert_pid(ProcKind::PidDir(pid), &proc)? as Arc<dyn VfsInode>),
                    b"user" => Ok(fs.get_or_insert_pid(ProcKind::PidNsUser(pid), &proc)? as Arc<dyn VfsInode>),
                    b"mnt" => Ok(fs.get_or_insert_pid(ProcKind::PidNsMnt(pid), &proc)? as Arc<dyn VfsInode>),
                    b"net" => Ok(fs.get_or_insert_pid(ProcKind::PidNsNet(pid), &proc)? as Arc<dyn VfsInode>),
                    _ => Err(VfsError::NoEnt),
                }
            }
            ProcKind::PidFdDir(pid) => {
                let proc = process::active(pid).ok_or(VfsError::NoEnt)?;
                match name {
                    b"." => Ok(fs.get_or_insert_pid(ProcKind::PidFdDir(pid), &proc)? as Arc<dyn VfsInode>),
                    b".." => Ok(fs.get_or_insert_pid(ProcKind::PidDir(pid), &proc)? as Arc<dyn VfsInode>),
                    other => {
                        let fd = ProcFd::parse(other).ok_or(VfsError::NoEnt)?;
                        if proc.fd_target(fd.get()).is_none() {
                            return Err(VfsError::NoEnt);
                        }
                        Ok(fs.new_inode(ProcKind::PidFdLink(pid, fd), Arc::downgrade(&proc)) as Arc<dyn VfsInode>)
                    }
                }
            }
            _ => Err(VfsError::NotDir),
        }
    }

    lumen_vfs::fixed_namespace_ops!();

    fn readlink(&self) -> Result<Vec<u8>, VfsError> {
        let target = self.check_ptrace()?;
        match self.kind {
            ProcKind::PidNsUser(_) => {
                Ok(format!("user:[{}]", namespace_for(target.as_ref().expect("checked namespace"))?.ino()).into_bytes())
            }
            ProcKind::PidNsMnt(_) => {
                let p = target.as_ref().filter(|p| process::has_namespaces(p)).ok_or(VfsError::NoEnt)?;
                Ok(format!("mnt:[{}]", ProcKind::MntNs(p.try_mount_namespace().ok_or(VfsError::NoEnt)?.id()).ino())
                    .into_bytes())
            }
            ProcKind::PidCwd(_) | ProcKind::PidRoot(_) => {
                let p = target.ok_or(VfsError::NoEnt)?;
                let path = self.fs_location(&p)?;
                proc_path_name(&path)
            }
            // A kernel thread (the shell) has no pid: `/proc/self` dangles.
            ProcKind::SelfLink => Ok(format!("{}", process::try_current_pid().ok_or(VfsError::NoEnt)?).into_bytes()),
            // Held VFS locations name the live inode; synthetic identities
            // fall back to stored text, and an absent identity answers ENOENT.
            ProcKind::PidExe(_) => {
                let process = target.ok_or(VfsError::NoEnt)?;
                let Some(path) = process.exe_location() else {
                    // Kernel-created synthetic identities (including the cycle
                    // fixture) retain the ordinary symlink-budget fallback.
                    return process.exe_path().map(|name| name.to_vec()).ok_or(VfsError::NoEnt);
                };
                proc_path_name(&path)
            }
            ProcKind::PidFdLink(_, fd) => {
                target.as_ref().and_then(|p| p.fd_target(fd.get())).map(|(_, path)| path).ok_or(VfsError::NoEnt)
            }
            ProcKind::PidNsNet(_) => {
                if !process::has_namespaces(target.as_ref().expect("checked namespace")) {
                    Err(VfsError::NoEnt)
                } else {
                    Ok(format!("net:[{}]", net_ns_ino(&target.as_ref().expect("checked namespace").net_namespace()))
                        .into_bytes())
                }
            }
            _ => Err(VfsError::Inval),
        }
    }

    /// Each entry's cursor is a key, not its index in today's listing, so
    /// a listing resumed after processes came and went (`/proc`) or fds were
    /// opened and closed (`/proc/<pid>/fd`) lists every entry that stayed
    /// exactly once (`VfsInode::readdir`'s contract), as Linux's procfs:
    /// `/proc`'s fixed entries 0 to 9, then [`PROC_PID_CURSOR`] plus the pid
    /// (`active_pids` is sorted); `/proc/<pid>/fd`'s `.` and `..` 0 and 1,
    /// then 2 plus the fd (`process_open_fds` ascends); a `/proc/<pid>`'s
    /// fixed entries their index. An entry's `next_cursor` is its key plus 1.
    fn readdir(&self, cursor: u64, out: &mut Vec<DirEntry>, max_entries: usize) -> Result<(), VfsError> {
        if self.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        if max_entries == 0 {
            return Ok(());
        }
        // (key, (ino, type, name)), keys ascending.
        let mut entries: Vec<(u64, Listed)> = Vec::new();
        match self.kind {
            ProcKind::Root => {
                let fixed = [
                    dir_entry(ProcKind::Root, "."),
                    dir_entry(ProcKind::Root, ".."),
                    dir_entry(ProcKind::Cpuinfo, "cpuinfo"),
                    dir_entry(ProcKind::Meminfo, "meminfo"),
                    dir_entry(ProcKind::Mounts, "mounts"),
                    dir_entry(ProcKind::SelfLink, "self"),
                    dir_entry(ProcKind::Version, "version"),
                    dir_entry(ProcKind::Sys, "sys"),
                    dir_entry(ProcKind::Filesystems, "filesystems"),
                    dir_entry(ProcKind::Lumen, "lumen"),
                ];
                debug_assert!(fixed.len() as u64 <= PROC_PID_CURSOR);
                entries.extend((0u64..).zip(fixed));
                for pid in process::active_pids() {
                    entries
                        .push((PROC_PID_CURSOR + u64::from(pid), dir_entry(ProcKind::PidDir(pid), format!("{pid}"))));
                }
            }
            ProcKind::Lumen
            | ProcKind::Sys
            | ProcKind::SysNet
            | ProcKind::SysIpv4
            | ProcKind::SysFs
            | ProcKind::SysInotify => {
                let (parent, children) = self.kind.sys_children();
                entries.push((0, dir_entry(self.kind, ".")));
                entries.push((1, dir_entry(parent, "..")));
                for (i, &(child_name, child_kind)) in children.iter().enumerate() {
                    entries.push((2 + i as u64, dir_entry(child_kind, child_name)));
                }
            }
            ProcKind::PidDir(pid) => {
                if !Self::pid_exists(pid) {
                    return Err(VfsError::NoEnt);
                }
                entries.push((0, dir_entry(ProcKind::PidDir(pid), ".")));
                entries.push((1, dir_entry(ProcKind::Root, "..")));
                for (i, &(name, make)) in PID_DIR_ENTRIES.iter().enumerate() {
                    entries.push((2 + i as u64, dir_entry(make(pid), name)));
                }
            }
            ProcKind::PidNsDir(pid) => {
                if !Self::pid_exists(pid) {
                    return Err(VfsError::NoEnt);
                }
                // Linux v6.12 `proc_ns_dir_readdir` lists `net` as long as the
                // task exists (including unreaped zombies).
                entries.push((0, dir_entry(ProcKind::PidNsDir(pid), ".")));
                entries.push((1, dir_entry(ProcKind::PidDir(pid), "..")));
                entries.push((2, dir_entry(ProcKind::PidNsNet(pid), "net")));
                entries.push((3, dir_entry(ProcKind::PidNsUser(pid), "user")));
                entries.push((4, dir_entry(ProcKind::PidNsMnt(pid), "mnt")));
            }
            ProcKind::PidFdDir(pid) => {
                if !Self::pid_exists(pid) {
                    return Err(VfsError::NoEnt);
                }
                entries.push((0, dir_entry(ProcKind::PidFdDir(pid), ".")));
                entries.push((1, dir_entry(ProcKind::PidDir(pid), "..")));
                for fd in process::process_open_fds(pid) {
                    // The fd table keeps fds in `0..MAX_FDS`; one outside it
                    // couldn't be looked up either, so it isn't listed.
                    let Ok(proc_fd) = ProcFd::try_from(fd) else {
                        debug_assert!(false, "pid {pid} holds fd {fd}, outside 0..MAX_FDS");
                        warn!(target: "procfs", "pid {pid} holds fd {fd}, outside 0..MAX_FDS: not listed");
                        continue;
                    };
                    // `try_from` accepted it: `0..MAX_FDS`, not negative.
                    let key = PROC_FD_CURSOR + fd as u64;
                    entries.push((key, dir_entry(ProcKind::PidFdLink(pid, proc_fd), format!("{fd}"))));
                }
            }
            _ => return Err(VfsError::NotDir),
        }
        fill_readdir(out, cursor, max_entries, entries);
        Ok(())
    }

    fn truncate(&self, _size: u64) -> Result<(), VfsError> {
        match self.kind {
            ProcKind::LocalPortRange | ProcKind::InotifyLimit(_) => Ok(()),
            ProcKind::PidComm(_) | ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) | ProcKind::PidSetgroups(_) => {
                if !self.is_live_node() {
                    return Err(VfsError::NoEnt);
                }
                // Linux `proc_setattr` accepts `ATTR_SIZE` on writable per-pid
                // files as a no-op so `O_WRONLY | O_TRUNC` opens succeed.
                Ok(())
            }
            _ if self.inode_type() == InodeType::Dir => Err(VfsError::IsDir),
            _ => Err(self.readonly_err()),
        }
    }

    fn set_mode(&self, _mode: u16) -> Result<(), VfsError> {
        match self.kind {
            // Linux v6.12 `fs/proc/base.c::proc_setattr`: `ATTR_MODE` fails `-EPERM`.
            ProcKind::PidComm(_) | ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) | ProcKind::PidSetgroups(_) => {
                if !self.is_live_node() {
                    return Err(VfsError::NoEnt);
                }
                Err(VfsError::Perm)
            }
            _ => Err(self.readonly_err()),
        }
    }

    fn set_owner(&self, _uid: Option<u32>, _gid: Option<u32>) -> Result<(), VfsError> {
        match self.kind {
            // Linux v6.12 `fs/proc/base.c::proc_setattr`: root `chown` succeeds as a no-op.
            ProcKind::PidComm(_) | ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) | ProcKind::PidSetgroups(_) => {
                if !self.is_live_node() {
                    return Err(VfsError::NoEnt);
                }
                Ok(())
            }
            _ => Err(self.readonly_err()),
        }
    }

    fn set_times(&self, _atime: SetTime, _mtime: SetTime) -> Result<(), VfsError> {
        match self.kind {
            // Linux v6.12 `fs/proc/base.c::proc_setattr`: root `utimes` succeeds as a no-op.
            ProcKind::PidComm(_) | ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) | ProcKind::PidSetgroups(_) => {
                if !self.is_live_node() {
                    return Err(VfsError::NoEnt);
                }
                Ok(())
            }
            _ => Err(self.readonly_err()),
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.check_ptrace()?;
        if self.inode_type() == InodeType::Dir {
            return Err(VfsError::IsDir);
        }
        if self.inode_type() != InodeType::File {
            return Err(VfsError::Inval);
        }
        // Linux v6.12 fs/nsfs.c: ns_file_operations has no read op.
        let (generate, _) = self.generate_content().ok_or(VfsError::Inval)?;
        if buf.is_empty() {
            return Ok(0);
        }
        let content = generate(self.kind, &self.process, self.mount_view().as_ref())?;
        Ok(slice_read(&content, offset, buf))
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        match self.kind {
            ProcKind::LocalPortRange => {
                let ([min, max], consumed) = lumen_vfs::procfs::parse_local_port_range(buf, offset)?;
                if min.is_none() && max.is_none() {
                    return Ok(consumed);
                }
                let (old_min, old_max) = crate::net::namespace::current().stack().local_port_range();
                let (min, max) = (min.unwrap_or(old_min), max.unwrap_or(old_max));
                crate::net::namespace::current().stack().set_local_port_range(min, max).map_err(|_| VfsError::Inval)?;
                Ok(consumed)
            }
            ProcKind::InotifyLimit(limit) => {
                let (val, consumed) = lumen_vfs::procfs::parse_proc_sysctl_int(buf, offset)?;
                if let Some(val) = val {
                    super::inotify::set_limit(limit, val);
                }
                Ok(consumed)
            }
            ProcKind::PidComm(_) => process::write_process_comm(&bound(&self.process)?, buf),
            // Linux v6.12 `kernel/user_namespace.c::proc_uid_map_write` /
            // `proc_gid_map_write`: pins the user namespace at open and
            // returns `-EPERM` when `!ns->parent` before calling `map_write`
            // (where `*ppos != 0 || count >= PAGE_SIZE` -> `-EINVAL` lives).
            // Lumen has only the initial user namespace, so every write fails
            // `-EPERM`, whatever its offset, size, or task reap state.
            ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) | ProcKind::PidSetgroups(_) => Err(VfsError::Perm),
            _ => Err(self.readonly_err()),
        }
    }

    fn append(&self, buf: &[u8]) -> Result<(u64, usize), VfsError> {
        match self.kind {
            ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) | ProcKind::PidSetgroups(_) => Err(VfsError::Perm),
            _ if self.kind.write_policy() == WritePolicy::Immutable => Err(self.readonly_err()),
            _ => lumen_vfs::fs::append_without_end(self, buf),
        }
    }

    fn read_page(&self, _page_index: u64, _buf: &mut [u8; 4096]) -> Result<usize, VfsError> {
        Err(VfsError::Inval)
    }

    fn write_page(&self, _page_index: u64, _buf: &[u8]) -> Result<(), VfsError> {
        Err(VfsError::RoFs)
    }

    /// Nothing on procfs has an `fsync` (Linux's has none): `EINVAL`.
    fn sync(&self, _data_only: bool) -> Result<(), VfsError> {
        Err(VfsError::Inval)
    }

    fn with_locks_mut(&self, f: &mut dyn FnMut(&mut AdvisoryLocks)) -> Result<(), VfsError> {
        let mut locks = self.locks.lock();
        f(&mut locks);
        Ok(())
    }
}

/// Whether `ino` is one of the nodes [`ProcKind::cacheable`] keeps out of
/// the VFS caches: `self`, or a per-process node (every one numbered from
/// `/proc/0`'s up, above all the fixed nodes).
#[cfg(feature = "ktest")]
fn uncacheable_ino(ino: Ino) -> bool {
    ino == ProcKind::SelfLink.ino() || ino == ProcKind::NetNs(0).ino() || ino >= ProcKind::PidDir(0).ino()
}

/// Every `lookup` procfs answered (the ktest: one per uncached step).
#[cfg(feature = "ktest")]
static ASKED_LOOKUPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Every `resolve_magic_link` procfs answered.
#[cfg(feature = "ktest")]
static ASKED_MAGIC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// How often the VFS has asked procfs: `(lookups, magic link resolutions)`.
#[cfg(feature = "ktest")]
fn asked() -> (u64, u64) {
    (ASKED_LOOKUPS.load(Ordering::Relaxed), ASKED_MAGIC.load(Ordering::Relaxed))
}

/// `procfs` inodes in the VFS's `InodeCache`: all of them, and the ones
/// [`uncacheable_ino`] says must never be there.
#[cfg(feature = "ktest")]
fn cached_procfs_inodes() -> (usize, usize) {
    let cached = super::snapshot_cached_inodes();
    let procfs = cached.iter().filter(|i| i.dev_id() == DevId::PROCFS);
    let all = procfs.clone().count();
    (all, procfs.filter(|i| uncacheable_ino(i.ino())).count())
}

/// One short Linux process on a user thread (as `run_dev_tmp_proc_checks`
/// spawns one). It opens fd 3 on `/dev/null`, resolves its `/proc` nodes (a
/// plain lookup, `..` out of `fd`, `self`, the fd's magic link), resolves
/// them again asking procfs exactly once per uncached step, and hands
/// `/proc/<pid>` to the tables' other insert paths, checks that neither
/// cache kept any of them, then closes fd 3 and checks that `fd/3` is gone
/// while `/proc/<pid>` is not. Returns its pid.
#[cfg(feature = "ktest")]
fn short_process_resolving_its_proc_nodes() -> Result<u32, String> {
    use lumen_vfs::{ResolveFlags, VfsCacheOps, resolve_inode_path};

    use crate::linux::process;
    use crate::mm::user_vm::AddressSpace;
    use crate::sched;

    let space = Arc::new(AddressSpace::new().map_err(|e| format!("AddressSpace::new: {e}"))?);
    let stdio = process::Stdio::open().map_err(|e| format!("open the process's stdio: {e:?}"))?;
    let result: Arc<SleepMutex<Option<Result<u32, String>>>> = Arc::new(SleepMutex::new(None));
    let res_clone = Arc::clone(&result);

    let handle = sched::spawn_user_on(0, "procfs-uncached", Arc::clone(&space), move || {
        let registered = process::RegisteredProcess::register(stdio);
        let pid = registered.pid();
        let checks = (|| -> Result<(), String> {
            let tables = super::tables();
            let name = format!("{pid}");
            let nofollow = ResolveFlags { follow_final: false, empty_path: false, require_dir: false };
            let follow = ResolveFlags { follow_final: true, ..nofollow };
            let resolve =
                |path: &str, flags| resolve_inode_path(tables, None, path.as_bytes(), flags).map(|r| r.inode().clone());
            let fd3 = format!("/proc/{pid}/fd/3");

            let null_file = process::open_kernel_file(b"/dev/null", lumen_vfs::OpenFlags::O_RDWR, 0)
                .map_err(|e| format!("open /dev/null: {e:?}"))?;
            process::insert_current_fd(3, null_file).map_err(|e| format!("install fd 3: {e:?}"))?;
            for (path, flags) in [
                (format!("/proc/{pid}"), nofollow),
                (format!("/proc/{pid}/fd"), nofollow),
                (format!("/proc/{pid}/fd/.."), nofollow),
                (fd3.clone(), nofollow),
                (fd3.clone(), follow),
                (format!("/proc/{pid}/comm"), nofollow),
                (format!("/proc/{pid}/exe"), nofollow),
                (format!("/proc/{pid}/limits"), nofollow),
                (format!("/proc/{pid}/maps"), nofollow),
                (format!("/proc/{pid}/mounts"), nofollow),
                (format!("/proc/{pid}/statm"), nofollow),
                (format!("/proc/{pid}/uid_map"), nofollow),
                (format!("/proc/{pid}/gid_map"), nofollow),
                (format!("/proc/{pid}/ns"), nofollow),
                (format!("/proc/{pid}/ns/.."), nofollow),
                (format!("/proc/{pid}/ns/net"), nofollow),
                (format!("/proc/{pid}/ns/net"), follow),
                (String::from("/proc/self"), nofollow),
                (String::from("/proc/self/comm"), nofollow),
                (String::from("/proc/self/fd"), nofollow),
                (String::from("/proc/self/limits"), nofollow),
                (String::from("/proc/self/statm"), nofollow),
                (String::from("/proc/self/uid_map"), nofollow),
                (String::from("/proc/self/gid_map"), nofollow),
                (String::from("/proc/self/ns/net"), follow),
            ] {
                resolve(&path, flags).map_err(|e| format!("resolve {path} while pid {pid} lives: {e:?}"))?;
            }
            // Again: procfs is asked exactly once per uncached step (a step
            // the tables refused as stale, `Err`, would be retried). `self`
            // is followed through `resolve_magic_link` (none) and `readlink`.
            for (path, flags, want) in [
                (format!("/proc/{pid}"), nofollow, (1, 0)),
                (format!("/proc/{pid}/fd"), nofollow, (2, 0)),
                (format!("/proc/{pid}/fd/.."), nofollow, (3, 0)),
                (fd3.clone(), nofollow, (3, 0)),
                (fd3.clone(), follow, (3, 1)),
                (format!("/proc/{pid}/ns/net"), nofollow, (3, 0)),
                (format!("/proc/{pid}/ns/net"), follow, (3, 1)),
                (String::from("/proc/self/fd"), nofollow, (3, 1)),
            ] {
                let (lookups, magic) = asked();
                resolve(&path, flags).map_err(|e| format!("resolve {path} again: {e:?}"))?;
                let (lookups_after, magic_after) = asked();
                let got = (lookups_after - lookups, magic_after - magic);
                if got != want {
                    return Err(format!("resolving {path} asked procfs {got:?} (lookups, magic links), not {want:?}"));
                }
            }

            // The tables' other insert paths hand `/proc/<pid>` back uncached.
            let proc_root = resolve("/proc", follow).map_err(|e| format!("/proc: {e:?}"))?;
            let pid_dir = proc_root.lookup(name.as_bytes()).map_err(|e| format!("lookup {pid}: {e:?}"))?;
            let (dentry_gen, inode_gen) = tables.cache_gens();
            let created = tables.publish_created_inode(
                DevId::PROCFS,
                ProcKind::Root.ino(),
                name.as_bytes(),
                Arc::clone(&pid_dir),
                dentry_gen,
                inode_gen,
            );
            let mp = tables.parent_mount(DevId::PROCFS).ok_or_else(|| String::from("/proc's mountpoint"))?;
            let (_, mount_id) =
                tables.mount_at_with_id(mp.dev_id(), mp.ino()).ok_or_else(|| String::from("/proc's mount id"))?;
            let mounted = tables.inode_get_or_insert_if_mounted(mp.dev_id(), mp.ino(), mount_id, Arc::clone(&pid_dir));
            let inserted = tables.inode_get_or_insert(Arc::clone(&pid_dir));
            if !created.is_ok_and(|c| Arc::ptr_eq(&c, &pid_dir))
                || !mounted.is_some_and(|m| Arc::ptr_eq(&m, &pid_dir))
                || !Arc::ptr_eq(&inserted, &pid_dir)
            {
                return Err(format!("/proc/{pid} was unified with a cached inode"));
            }

            if let Some(target) = tables.dentry_get(DevId::PROCFS, ProcKind::Root.ino(), name.as_bytes()) {
                return Err(format!("/proc/{pid} is in the dentry cache: {target:?}"));
            }
            let (_, uncacheable) = cached_procfs_inodes();
            if uncacheable != 0 {
                return Err(format!("{uncacheable} per-process procfs inodes in the inode cache"));
            }

            // fd 3 closes while the process lives: only `fd/3` goes.
            process::close_current_fd(3).map_err(|e| format!("close fd 3: {e:?}"))?;
            for flags in [nofollow, follow] {
                let res = resolve(&fd3, flags);
                if !matches!(res, Err(VfsError::NoEnt)) {
                    return Err(format!("/proc/{pid}/fd/3 after fd 3 closed: {res:?}"));
                }
            }
            for path in [format!("/proc/{pid}"), format!("/proc/{pid}/fd")] {
                resolve(&path, nofollow).map_err(|e| format!("resolve {path} after fd 3 closed: {e:?}"))?;
            }
            Ok(())
        })();
        // Ended, a failed check included: its takedown takes this thread off
        // the space and tears it down.
        drop(registered);
        *res_clone.lock() = Some(checks.map(|()| pid));
    })
    .map_err(|e| format!("spawn_user_on: {e:?}"))?;

    handle.join();
    drop(space);
    result.lock().take().ok_or_else(|| String::from("missing thread result"))?
}

crate::ktest!(
    fn procfs_per_process_nodes_are_never_cached() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{DentryCache, ResolveFlags, VfsCacheOps, resolve_inode_path};

        let tables = super::tables();
        let nofollow = ResolveFlags { follow_final: false, empty_path: false, require_dir: false };
        let run = || {
            short_process_resolving_its_proc_nodes().map_err(|err| {
                log::error!(target: "vfs", "procfs short process: {err}");
                "a short process's /proc checks failed (its reason is logged above)"
            })
        };
        // The first process caches the fixed names it passes (`/proc`,
        // `/dev/null`); every later one must leave both caches as it found
        // them.
        run()?;
        // Every fixed node is still cached: the root (by the mount), and each
        // file by name and inode.
        kassert!(tables.inode_get(DevId::PROCFS, ProcKind::Root.ino()).is_some());
        for (name, kind) in [
            ("cpuinfo", ProcKind::Cpuinfo),
            ("meminfo", ProcKind::Meminfo),
            ("mounts", ProcKind::Mounts),
            ("filesystems", ProcKind::Filesystems),
            ("version", ProcKind::Version),
        ] {
            let path = format!("/proc/{name}");
            let inode = resolve_inode_path(tables, None, path.as_bytes(), nofollow)
                .map_err(|_| "resolve a fixed node")?
                .inode()
                .clone();
            kassert!(
                tables
                    .dentry_get(DevId::PROCFS, ProcKind::Root.ino(), name.as_bytes())
                    .is_some_and(|t| t.ino == kind.ino())
            );
            kassert!(tables.inode_get(DevId::PROCFS, kind.ino()).is_some_and(|i| Arc::ptr_eq(&i, &inode)));
        }

        let (inodes_before, _) = cached_procfs_inodes();
        let dentries_before = tables.dentry_count();
        // A full `DentryCache` evicts as it inserts, keeping its size flat
        // whatever goes in: the check below needs room.
        kassert!(dentries_before < DentryCache::DEFAULT_CAPACITY);
        for _ in 0..32 {
            let pid = run()?;
            // Gone with its process: the resolve itself says so, not just
            // the node's `stat`.
            for path in [
                format!("/proc/{pid}"),
                format!("/proc/{pid}/comm"),
                format!("/proc/{pid}/fd"),
                format!("/proc/{pid}/fd/3"),
                format!("/proc/{pid}/limits"),
                format!("/proc/{pid}/uid_map"),
                format!("/proc/{pid}/gid_map"),
                format!("/proc/{pid}/ns"),
                format!("/proc/{pid}/ns/net"),
            ] {
                let res = resolve_inode_path(tables, None, path.as_bytes(), nofollow);
                if !matches!(res, Err(VfsError::NoEnt)) {
                    log::error!(target: "vfs", "{path} after its process ended: {:?}", res.map(|r| r.inode().clone()));
                    return Err("a /proc/<pid> path resolved after its process ended");
                }
            }
        }
        let (inodes_after, uncacheable) = cached_procfs_inodes();
        kassert_eq!(uncacheable, 0);
        kassert_eq!(inodes_after, inodes_before);
        kassert_eq!(tables.dentry_count(), dentries_before);
        kassert!(tables.inode_get(DevId::NSFS, INO_INIT_NET_NS).is_none());
        Ok(())
    }
);

crate::ktest!(
    fn procfs_root_listing_keeps_its_inodes_and_agrees_with_lookup() {
        // `readdir` builds its entries from `ProcKind` (#265): `/proc`'s fixed
        // entries keep their numbers, types and order, and each agrees with
        // what looking the name up and `stat`ing it says.
        use crate::kassert_eq;
        let fs = Procfs::new(DevId::makedev(0, 140));
        let root = fs.root_inode();
        let mut entries = Vec::new();
        root.readdir(0, &mut entries, 64).map_err(|_| "readdir /proc")?;
        let fixed: Vec<(u64, InodeType, &str)> = entries
            .iter()
            .take(10)
            .map(|e| (e.ino, e.inode_type, core::str::from_utf8(&e.name).unwrap_or("?")))
            .collect();
        kassert_eq!(
            fixed,
            [
                (1, InodeType::Dir, "."),
                (1, InodeType::Dir, ".."),
                (2, InodeType::File, "cpuinfo"),
                (3, InodeType::File, "meminfo"),
                (4, InodeType::File, "mounts"),
                (6, InodeType::Symlink, "self"),
                (5, InodeType::File, "version"),
                (7, InodeType::Dir, "sys"),
                (16, InodeType::File, "filesystems"),
                (17, InodeType::Dir, "lumen"),
            ]
        );
        let lumen = root.lookup(b"lumen").map_err(|_| "lookup lumen")?;
        assert_listing(
            &*lumen,
            &[
                (17, InodeType::Dir, "."),
                (1, InodeType::Dir, ".."),
                (18, InodeType::File, "passthrough"),
                (19, InodeType::File, "net"),
            ],
        )?;
        kassert_eq!(lumen.lookup(b"net").map_err(|_| "lookup net")?.ino(), 19);
        let status = lumen.lookup(b"passthrough").map_err(|_| "lookup passthrough")?;
        kassert_eq!(status.read_at(0, &mut [0; 1]), Ok(0));
        kassert_eq!(status.write_at(0, b"1"), Err(VfsError::RoFs));
        for (ino, itype, name) in fixed {
            let st =
                root.lookup(name.as_bytes()).and_then(|n| n.stat()).map_err(|_| "lookup and stat a fixed entry")?;
            kassert_eq!((st.ino, st.inode_type), (ino, itype));
        }
        Ok(())
    }
);

crate::ktest!(
    fn procfs_fd_listing_and_targets_follow_the_fd_table() {
        // `/proc/<pid>/fd` lists the process's FD table (#254): the console
        // fds a process starts with, a file installed, a slot closed; each
        // link's target is the open file's path, its inode the file's.
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenFlags, readlink_at, unlink_at};

        const PATH: &[u8] = b"/tmp/procfs-ktest-fd";
        let tables = super::tables();
        process::in_test_process(move |pid| {
            let listed = || -> Result<Vec<String>, &'static str> {
                let dir = super::resolve_path_from_root(&format!("/proc/{pid}/fd")).map_err(|_| "resolve fd dir")?;
                let mut entries = Vec::new();
                dir.readdir(0, &mut entries, 64).map_err(|_| "readdir fd dir")?;
                Ok(entries
                    .into_iter()
                    .filter(|e| e.name != b"." && e.name != b"..")
                    .map(|e| String::from_utf8_lossy(&e.name).into_owned())
                    .collect())
            };
            let link = |fd: i32| readlink_at(tables, None, format!("/proc/{pid}/fd/{fd}").as_bytes());
            kassert_eq!(listed()?, ["0", "1", "2"]);
            kassert_eq!(process::process_open_fds(pid), [0, 1, 2]);
            for fd in 0..3 {
                kassert_eq!(link(fd), Ok(b"/dev/console".to_vec()));
            }
            let console = super::resolve_path_from_root("/dev/console").map_err(|_| "resolve /dev/console")?;
            let fd0 = super::resolve_path_from_root(&format!("/proc/{pid}/fd/0")).map_err(|_| "resolve fd/0")?;
            kassert!(Arc::ptr_eq(&fd0, &console));

            let file = process::open_kernel_file(PATH, OpenFlags::O_RDWR | OpenFlags::O_CREAT, 0o644)
                .map_err(|_| "open the file")?;
            let inode = Arc::clone(file.inode());
            kassert_eq!(process::install_current_fd(file, false), Ok(3));
            process::close_current_fd(1).map_err(|_| "close fd 1")?;
            kassert_eq!(listed()?, ["0", "2", "3"]);
            kassert_eq!(link(1), Err(VfsError::NoEnt));
            kassert_eq!(link(3), Ok(PATH.to_vec()));
            let fd3 = super::resolve_path_from_root(&format!("/proc/{pid}/fd/3")).map_err(|_| "resolve fd/3")?;
            kassert!(Arc::ptr_eq(&fd3, &inode));
            kassert!(unlink_at(tables, None, PATH, false).is_ok());
            kassert_eq!(link(3), Ok(b"/tmp/procfs-ktest-fd (deleted)".to_vec()));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn procfs_exe_cycles_share_the_symlink_limit() {
        use crate::kassert_eq;
        process::in_test_process(|pid| {
            let target = format!("/proc/{pid}/exe");
            process::set_exe_path(Some(Arc::from(target.as_bytes())));
            kassert_eq!(super::resolve_path_from_root("/proc/self/exe").err(), Some(VfsError::Loop));
            // An ordinary symlink in the recorded identity must share the budget too.
            let tmp = super::resolve_path_from_root("/tmp").map_err(|_| "tmp")?;
            tmp.symlink(b"exe-cycle", b"/proc/self/exe", lumen_vfs::NewInode::root(0o777)).map_err(|_| "symlink")?;
            process::set_exe_path(Some(Arc::from(b"/tmp/exe-cycle".as_slice())));
            let error = super::resolve_path_from_root("/proc/self/exe").err();
            lumen_vfs::unlink_at(super::tables(), None, b"/tmp/exe-cycle", false).map_err(|_| "unlink")?;
            kassert_eq!(error, Some(VfsError::Loop));
            // A normal target still resolves after the cycle was refused.
            process::set_exe_path(Some(Arc::from(b"/dev/null".as_slice())));
            let inode = super::resolve_path_from_root("/proc/self/exe").map_err(|_| "noncyclic exe")?;
            kassert_eq!(inode.inode_type(), InodeType::CharDevice);
            Ok(())
        })?
    }
);

#[cfg(feature = "ktest")]
fn assert_listing(dir: &dyn VfsInode, want: &[(u64, InodeType, &str)]) -> crate::ktest::TestResult {
    use crate::kassert_eq;
    let mut entries = Vec::new();
    dir.readdir(0, &mut entries, 64).map_err(|_| "readdir dir")?;
    let listed: Vec<(u64, InodeType, &str)> =
        entries.iter().map(|e| (e.ino, e.inode_type, core::str::from_utf8(&e.name).unwrap_or("?"))).collect();
    kassert_eq!(listed, want);
    for &(ino, itype, name) in want {
        let st = dir.lookup(name.as_bytes()).and_then(|n| n.stat()).map_err(|_| "lookup and stat entry")?;
        kassert_eq!((st.ino, st.inode_type), (ino, itype));
    }
    Ok(())
}

crate::ktest!(
    fn procfs_uid_gid_map_and_net_ns() {
        use crate::arch::syscall::SyscallFrame;
        use crate::linux::syscall::dispatch;
        use crate::linux::{errno, general};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::fs::StatFs;
        use lumen_vfs::{OpenFlags, ResolveFlags, readlink_at, resolve_inode_path};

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
            let _ = dispatch(&mut frame);
            frame.rax
        }

        let tables = super::tables();
        let nofollow = ResolveFlags { follow_final: false, empty_path: false, require_dir: false };
        let neg = |e: u32| -(e as i64) as u64;
        process::in_test_process(move |pid| {
            // /proc/<pid> lists every expected entry and each entry's (ino, type)
            // agrees with lookup + stat (like `procfs_root_listing_keeps_its_inodes_and_agrees_with_lookup`).
            let pid_dir = super::resolve_path_from_root(&format!("/proc/{pid}")).map_err(|_| "resolve pid dir")?;
            assert_listing(
                &*pid_dir,
                &[
                    (ProcKind::PidDir(pid).ino(), InodeType::Dir, "."),
                    (ProcKind::Root.ino(), InodeType::Dir, ".."),
                    (ProcKind::PidComm(pid).ino(), InodeType::File, "comm"),
                    (ProcKind::PidExe(pid).ino(), InodeType::Symlink, "exe"),
                    (ProcKind::PidCwd(pid).ino(), InodeType::Symlink, "cwd"),
                    (ProcKind::PidRoot(pid).ino(), InodeType::Symlink, "root"),
                    (ProcKind::PidFdDir(pid).ino(), InodeType::Dir, "fd"),
                    (ProcKind::PidGidMap(pid).ino(), InodeType::File, "gid_map"),
                    (ProcKind::PidLimits(pid).ino(), InodeType::File, "limits"),
                    (ProcKind::PidMaps(pid).ino(), InodeType::File, "maps"),
                    (ProcKind::PidMounts(pid).ino(), InodeType::File, "mounts"),
                    (ProcKind::PidMountinfo(pid).ino(), InodeType::File, "mountinfo"),
                    (ProcKind::PidNsDir(pid).ino(), InodeType::Dir, "ns"),
                    (ProcKind::PidStatm(pid).ino(), InodeType::File, "statm"),
                    (ProcKind::PidUidMap(pid).ino(), InodeType::File, "uid_map"),
                    (ProcKind::PidSetgroups(pid).ino(), InodeType::File, "setgroups"),
                    (ProcKind::PidStatus(pid).ino(), InodeType::File, "status"),
                ],
            )?;

            // /proc/self/{uid_map,gid_map} and /proc/<pid>/{uid_map,gid_map}:
            // mode 0644, root can open O_WRONLY / O_RDWR / O_TRUNC; every write
            // returns `-EPERM` (Linux `proc_uid_map_write` checks `!ns->parent`
            // before `map_write`, whatever the offset or size).
            let page_buf = alloc::vec![b' '; page_cache::PAGE_SIZE];
            for path in [
                String::from("/proc/self/uid_map"),
                String::from("/proc/self/gid_map"),
                format!("/proc/{pid}/uid_map"),
                format!("/proc/{pid}/gid_map"),
            ] {
                let inode = super::resolve_path_from_root(&path).map_err(|_| "resolve id_map")?;
                let st = inode.stat().map_err(|_| "stat id_map")?;
                kassert_eq!(st.inode_type, InodeType::File);
                kassert_eq!(st.mode, 0o644);
                kassert_eq!(st.size, 0);
                let mut buf = [0u8; 64];
                let n = inode.read_at(0, &mut buf).map_err(|_| "read id_map")?;
                kassert_eq!(&buf[..n], INIT_ID_MAP);
                // Partial offset read and EOF.
                let mut tail = [0u8; 16];
                let tn = inode.read_at(22, &mut tail).map_err(|_| "read id_map tail")?;
                kassert_eq!(&tail[..tn], b"4294967295\n");
                kassert_eq!(inode.read_at(INIT_ID_MAP.len() as u64, &mut tail), Ok(0));
                // Linux `proc_uid_map_write` checks `!ns->parent` -> `-EPERM` before `map_write`
                // (offset != 0 and count >= PAGE_SIZE both return `-EPERM`, not `-EINVAL`).
                kassert_eq!(inode.write_at(1, b"0 0 1\n"), Err(VfsError::Perm));
                kassert_eq!(inode.write_at(0, &page_buf), Err(VfsError::Perm));
                kassert_eq!(inode.write_at(0, b"0 0 1\n"), Err(VfsError::Perm));
                kassert_eq!(inode.append(&page_buf), Err(VfsError::Perm));
                kassert_eq!(inode.append(b"0 0 1\n"), Err(VfsError::Perm));
                for flags in [OpenFlags::O_WRONLY, OpenFlags::O_RDWR, OpenFlags::O_WRONLY | OpenFlags::O_TRUNC] {
                    let writable =
                        process::open_kernel_file(path.as_bytes(), flags, 0).map_err(|_| "open id_map writable")?;
                    kassert_eq!(writable.inode().write_at(1, b"0 0 1\n"), Err(VfsError::Perm));
                    kassert_eq!(writable.inode().write_at(0, &page_buf), Err(VfsError::Perm));
                    kassert_eq!(writable.inode().write_at(0, b"0 0 1\n"), Err(VfsError::Perm));
                }
            }

            // /proc/self/ns listing agrees with lookup + stat.
            let ns_dir = super::resolve_path_from_root("/proc/self/ns").map_err(|_| "resolve ns dir")?;
            let ns_st = ns_dir.stat().map_err(|_| "stat ns dir")?;
            kassert_eq!(ns_st.inode_type, InodeType::Dir);
            kassert_eq!(ns_st.mode, 0o555);
            assert_listing(
                &*ns_dir,
                &[
                    (ProcKind::PidNsDir(pid).ino(), InodeType::Dir, "."),
                    (ProcKind::PidDir(pid).ino(), InodeType::Dir, ".."),
                    (ProcKind::PidNsNet(pid).ino(), InodeType::Symlink, "net"),
                    (ProcKind::PidNsUser(pid).ino(), InodeType::Symlink, "user"),
                    (ProcKind::PidNsMnt(pid).ino(), InodeType::Symlink, "mnt"),
                ],
            )?;
            kassert_eq!(ns_dir.lookup(b"user").map_err(|_| "user ns")?.inode_type(), InodeType::Symlink);

            // /proc/self/ns/net and /proc/<pid>/ns/net: magic symlink + shared DevId::NSFS inode.
            let mut first_inode: Option<Arc<dyn VfsInode>> = None;
            for path in [String::from("/proc/self/ns/net"), format!("/proc/{pid}/ns/net")] {
                let link_inode = resolve_inode_path(tables, None, path.as_bytes(), nofollow)
                    .map_err(|_| "lstat ns/net")?
                    .inode()
                    .clone();
                let lst = link_inode.stat().map_err(|_| "stat ns/net link")?;
                kassert_eq!(lst.inode_type, InodeType::Symlink);
                kassert_eq!(lst.mode, 0o777);
                kassert_eq!(readlink_at(tables, None, path.as_bytes()), Ok(INIT_NET_NS_NAME.to_vec()));

                let opened = process::open_kernel_file(path.as_bytes(), OpenFlags::O_RDONLY, 0)
                    .map_err(|_| "open ns/net O_RDONLY")?;
                let st = opened.inode().stat().map_err(|_| "fstat ns/net")?;
                kassert_eq!(st.inode_type, InodeType::File);
                kassert_eq!(st.mode, 0o444);
                kassert_eq!(st.dev, DevId::NSFS);
                kassert!(st.dev != DevId::PROCFS);
                kassert_eq!(st.ino, INO_INIT_NET_NS);
                let mut buf = [0u8; 16];
                kassert_eq!(opened.inode().read_at(0, &mut buf), Err(VfsError::Inval));
                kassert_eq!(opened.inode().lookup(b"x").err(), Some(VfsError::NotDir));
                for bad_flags in [OpenFlags::O_WRONLY, OpenFlags::O_RDWR, OpenFlags::O_RDONLY | OpenFlags::O_TRUNC] {
                    kassert_eq!(process::open_kernel_file(path.as_bytes(), bad_flags, 0).err(), Some(VfsError::Perm));
                }
                if let Some(prev) = &first_inode {
                    kassert!(Arc::ptr_eq(prev, opened.inode()));
                } else {
                    first_inode = Some(Arc::clone(opened.inode()));
                }
            }

            // Syscall-level checks on open ns/net and uid_map fds:
            // - /proc/self/fd/N shows `net:[4026531840]` (both absolute and dirfd-relative open, and O_PATH);
            // - O_PATH | O_NOFOLLOW on `/proc/<pid>/ns/net` keeps the symlink path;
            // - read/readv/pread64 -> -EINVAL, pwrite64 -> -EBADF, lseek -> -ESPIPE;
            // - statfs/fstatfs return NSFS_MAGIC (0x6e736673) without ST_RDONLY;
            // - two opens share the same inode identity so flock conflicts across them;
            // - uid_map: pwrite64 (offset 1 and 0) and write(PAGE_SIZE) -> -EPERM;
            //   truncate/ftruncate, chown/fchown, utimensat/futimens -> 0; chmod/fchmod -> -EPERM.
            let va = process::KTEST_USER_VA;
            let pid_ns_path = format!("/proc/{pid}/ns/net");
            let mut pid_ns_cstr = pid_ns_path.as_bytes().to_vec();
            pid_ns_cstr.push(0);
            copy_to_user(va, b"/proc/self/ns/net\0").map_err(|_| "copy ns/net path")?;
            copy_to_user(va + 64, b"/proc/self/ns\0").map_err(|_| "copy ns dir path")?;
            copy_to_user(va + 128, b"net\0").map_err(|_| "copy net rel path")?;
            copy_to_user(va + 192, b"/proc/self/uid_map\0").map_err(|_| "copy uid_map path")?;
            copy_to_user(va + 256, b"0 0 1\n").map_err(|_| "copy uid_map payload")?;
            copy_to_user(va + 320, &pid_ns_cstr).map_err(|_| "copy pid ns/net path")?;

            let uid_fd =
                call(general::__NR_openat, [general::AT_FDCWD as u64, va + 192, u64::from(general::O_WRONLY), 0, 0, 0]);
            kassert!((uid_fd as i64) >= 0);
            let mut zero_iov = [0u8; 16];
            zero_iov[0..8].copy_from_slice(&(va + 256).to_ne_bytes());
            copy_to_user(va + 384, &zero_iov).map_err(|_| "copy zero iovec")?;
            kassert_eq!(call(general::__NR_write, [uid_fd, va + 256, 0, 0, 0, 0]), neg(errno::EPERM));
            kassert_eq!(call(general::__NR_pwrite64, [uid_fd, va + 256, 0, 0, 0, 0]), neg(errno::EPERM));
            kassert_eq!(call(general::__NR_writev, [uid_fd, 0, 0, 0, 0, 0]), neg(errno::EPERM));
            kassert_eq!(call(general::__NR_writev, [uid_fd, va + 384, 1, 0, 0, 0]), neg(errno::EPERM));
            kassert_eq!(call(general::__NR_pwrite64, [uid_fd, va + 256, 6, 1, 0, 0]), neg(errno::EPERM));
            kassert_eq!(call(general::__NR_pwrite64, [uid_fd, va + 256, 6, 0, 0, 0]), neg(errno::EPERM));
            kassert_eq!(
                call(general::__NR_write, [uid_fd, va, page_cache::PAGE_SIZE as u64, 0, 0, 0]),
                neg(errno::EPERM)
            );
            kassert_eq!(call(general::__NR_truncate, [va + 192, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_ftruncate, [uid_fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_chmod, [va + 192, 0o600, 0, 0, 0, 0]), neg(errno::EPERM));
            kassert_eq!(call(general::__NR_fchmod, [uid_fd, 0o600, 0, 0, 0, 0]), neg(errno::EPERM));
            kassert_eq!(call(general::__NR_chown, [va + 192, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_fchown, [uid_fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_utimensat, [general::AT_FDCWD as u64, va + 192, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_utimensat, [uid_fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_close, [uid_fd, 0, 0, 0, 0, 0]), 0);

            // Regression: zero-length write/pwrite64/writev to a regular tmpfs file still return 0.
            copy_to_user(va + 416, b"/tmp/procfs-zero-write\0").map_err(|_| "copy tmp zero-write path")?;
            let tmp_fd = call(
                general::__NR_openat,
                [
                    general::AT_FDCWD as u64,
                    va + 416,
                    u64::from(general::O_WRONLY | general::O_CREAT | general::O_TRUNC),
                    0o644,
                    0,
                    0,
                ],
            );
            kassert!((tmp_fd as i64) >= 0);
            kassert_eq!(call(general::__NR_write, [tmp_fd, va + 256, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_pwrite64, [tmp_fd, va + 256, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_writev, [tmp_fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_writev, [tmp_fd, va + 384, 1, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_close, [tmp_fd, 0, 0, 0, 0, 0]), 0);
            lumen_vfs::unlink_at(tables, None, b"/tmp/procfs-zero-write", false).map_err(|_| "unlink zero-write")?;

            let fd1 = call(general::__NR_openat, [general::AT_FDCWD as u64, va, u64::from(general::O_RDONLY), 0, 0, 0]);
            kassert!((fd1 as i64) >= 0);
            let ns_dir_fd = call(
                general::__NR_openat,
                [general::AT_FDCWD as u64, va + 64, u64::from(general::O_RDONLY | general::O_DIRECTORY), 0, 0, 0],
            );
            kassert!((ns_dir_fd as i64) >= 0);
            let fd2 = call(general::__NR_openat, [ns_dir_fd, va + 128, u64::from(general::O_RDONLY), 0, 0, 0]);
            kassert!((fd2 as i64) >= 0);
            let path_fd =
                call(general::__NR_openat, [general::AT_FDCWD as u64, va, u64::from(general::O_PATH), 0, 0, 0]);
            kassert!((path_fd as i64) >= 0);
            let link_path_fd = call(
                general::__NR_openat,
                [general::AT_FDCWD as u64, va + 320, u64::from(general::O_PATH | general::O_NOFOLLOW), 0, 0, 0],
            );
            kassert!((link_path_fd as i64) >= 0);

            for fd in [fd1, fd2, path_fd] {
                kassert_eq!(
                    readlink_at(tables, None, format!("/proc/{pid}/fd/{fd}").as_bytes()),
                    Ok(INIT_NET_NS_NAME.to_vec())
                );
            }
            kassert_eq!(
                readlink_at(tables, None, format!("/proc/{pid}/fd/{link_path_fd}").as_bytes()),
                Ok(pid_ns_path.into_bytes())
            );
            // read (0 and non-empty), readv (0 iovs), pread64 (0 and non-empty) -> -EINVAL;
            // pwrite64 on O_RDONLY ns fd -> -EBADF; lseek -> -ESPIPE.
            kassert_eq!(call(general::__NR_read, [fd1, va + 256, 0, 0, 0, 0]), neg(errno::EINVAL));
            kassert_eq!(call(general::__NR_read, [fd1, va + 256, 16, 0, 0, 0]), neg(errno::EINVAL));
            kassert_eq!(call(general::__NR_readv, [fd1, 1, 0, 0, 0, 0]), neg(errno::EINVAL));
            kassert_eq!(call(general::__NR_pread64, [fd1, va + 256, 0, 0, 0, 0]), neg(errno::EINVAL));
            kassert_eq!(call(general::__NR_pread64, [fd1, va + 256, 8, 0, 0, 0]), neg(errno::EINVAL));
            kassert_eq!(call(general::__NR_pwrite64, [fd1, va + 256, 8, 0, 0, 0]), neg(errno::EBADF));
            kassert_eq!(call(general::__NR_lseek, [fd1, 0, u64::from(general::SEEK_CUR), 0, 0, 0]), neg(errno::ESPIPE));

            // statfs("/proc/self/ns/net") and fstatfs(fd1) return NSFS_MAGIC.
            for ret in [
                call(general::__NR_fstatfs, [fd1, va + 512, 0, 0, 0, 0]),
                call(general::__NR_statfs, [va, va + 512, 0, 0, 0, 0]),
            ] {
                kassert_eq!(ret, 0);
                let mut words = [0u64; 15];
                for (i, w) in words.iter_mut().enumerate() {
                    let mut raw = [0u8; 8];
                    copy_from_user(&mut raw, va + 512 + (i as u64) * 8).map_err(|_| "copy statfs word")?;
                    *w = u64::from_ne_bytes(raw);
                }
                kassert_eq!(words[0], StatFs::NSFS);
                kassert_eq!(words[10], 0x20);
            }

            // Shared inode identity: flock on fd1 conflicts with flock on fd2.
            kassert_eq!(call(general::__NR_flock, [fd1, u64::from(general::LOCK_EX), 0, 0, 0, 0]), 0);
            kassert_eq!(
                call(general::__NR_flock, [fd2, u64::from(general::LOCK_EX | general::LOCK_NB), 0, 0, 0, 0]),
                neg(errno::EAGAIN)
            );
            kassert_eq!(call(general::__NR_flock, [fd1, u64::from(general::LOCK_UN), 0, 0, 0, 0]), 0);
            kassert_eq!(
                call(general::__NR_flock, [fd2, u64::from(general::LOCK_EX | general::LOCK_NB), 0, 0, 0, 0]),
                0
            );
            for fd in [link_path_fd, path_fd, fd2, ns_dir_fd, fd1] {
                kassert_eq!(call(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }

            // A second Procfs mount shares the exact same boot `ProcKind::NetNs(0)` inode.
            let want_inode = first_inode.ok_or("outer net ns inode")?;
            let other_proc = Procfs::new(DevId::makedev(0, 141));
            let other_link = other_proc
                .root_inode()
                .lookup(format!("{pid}").as_bytes())
                .and_then(|d| d.lookup(b"ns"))
                .and_then(|ns| ns.lookup(b"net"))
                .map_err(|_| "second procfs ns/net lookup")?;
            let other_target = other_link
                .resolve_magic_link()
                .ok_or("second procfs magic link missing")?
                .map_err(|_| "second procfs magic link error")?;
            kassert!(Arc::ptr_eq(&other_target, &want_inode));

            // A distinct process resolves /proc/self/ns/net to the exact same shared inode Arc.
            process::in_test_process(move |_| {
                let opened = process::open_kernel_file(b"/proc/self/ns/net", OpenFlags::O_RDONLY, 0)
                    .map_err(|_| "inner open ns/net")?;
                kassert!(Arc::ptr_eq(opened.inode(), &want_inode));
                let st = opened.inode().stat().map_err(|_| "inner fstat ns/net")?;
                kassert_eq!((st.dev, st.ino), (DevId::NSFS, INO_INIT_NET_NS));
                Ok(())
            })??;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn procfs_held_nodes_expire_across_zombie_and_reap() {
        // #549: nodes held across a process's exit into an unreaped zombie and
        // subsequent reap must match Linux v6.12:
        // - while unreaped zombie: `uid_map`/`gid_map`/`ns` stay readable, and
        //   `ns/net` lookup, readdir (`net`) and `lstat` still succeed, while
        //   `readlink` and following `ns/net` (`resolve_magic_link`, `open`,
        //   `stat`) give `-ENOENT` (`exit_task_namespaces`);
        // - after reap: per-pid nodes give `-ENOENT` on `stat`, `lookup`,
        //   `readdir`, `truncate`, while a held `uid_map`/`gid_map` still
        //   serves `INIT_ID_MAP` on `read_at` and gives `-EPERM` on `write_at`
        //   (Linux pins the user namespace at open) and a held `ns/net` gives
        //   `-EACCES` on `readlink` and `resolve_magic_link` (`get_proc_task` fails);
        // - the shared `ProcKind::NetNs(0)` inode stays live throughout.
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenFlags, ResolveFlags, readlink_at, resolve_inode_path};

        let tables = super::tables();
        let nofollow = ResolveFlags { follow_final: false, empty_path: false, require_dir: false };
        let follow = ResolveFlags { follow_final: true, ..nofollow };

        struct HeldNodes {
            pid_dir: Arc<dyn VfsInode>,
            uid_map: Arc<dyn VfsInode>,
            gid_map: Arc<dyn VfsInode>,
            ns_dir: Arc<dyn VfsInode>,
            ns_net: Arc<dyn VfsInode>,
            init_ns: Arc<dyn VfsInode>,
            maps: [ReadSequence; 2],
        }

        process::in_test_process(move |_| {
            process::with_test_child_lifecycle(
                |child_pid| {
                    let held = |suffix: &str, flags: ResolveFlags| -> Result<Arc<dyn VfsInode>, &'static str> {
                        let path = format!("/proc/{child_pid}{suffix}");
                        resolve_inode_path(tables, None, path.as_bytes(), flags)
                            .map(|r| r.inode().clone())
                            .map_err(|_| "resolve held")
                    };
                    let pid_dir = held("", nofollow)?;
                    let uid_map = held("/uid_map", nofollow)?;
                    let gid_map = held("/gid_map", nofollow)?;
                    let ns_dir = held("/ns", nofollow)?;
                    let ns_net = held("/ns/net", nofollow)?;
                    let init_ns = held("/ns/net", follow)?;
                    kassert!(matches!(ns_net.resolve_magic_link(), Some(Ok(n)) if Arc::ptr_eq(&n, &init_ns)));
                    kassert_eq!(ns_net.readlink(), Ok(INIT_NET_NS_NAME.to_vec()));
                    let maps = [
                        read_sequence_for(&*uid_map).ok_or("uid sequence")?,
                        read_sequence_for(&*gid_map).ok_or("gid sequence")?,
                    ];
                    Ok(HeldNodes { pid_dir, uid_map, gid_map, ns_dir, ns_net, init_ns, maps })
                },
                |child_pid, held| {
                    // Unreaped zombie: process is still in `/proc`; `uid_map`/`gid_map`/`ns`
                    // stay live, and `ns/net` lookup/readdir/`lstat` still succeed, while
                    // `readlink` and following `ns/net` give `-ENOENT`.
                    kassert!(held.pid_dir.stat().is_ok());
                    kassert!(held.ns_dir.stat().is_ok());
                    let mut buf = [0u8; 64];
                    for (map, seq) in [&held.uid_map, &held.gid_map].into_iter().zip(&held.maps) {
                        kassert!(map.stat().is_ok());
                        let n = seq.read(0, &mut buf).map_err(|_| "zombie read id_map")?;
                        kassert_eq!(&buf[..n], INIT_ID_MAP);
                        kassert_eq!(map.write_at(0, b"0 0 1\n"), Err(VfsError::Perm));
                    }
                    let lst = held.ns_net.stat().map_err(|_| "zombie lstat held ns/net")?;
                    kassert_eq!((lst.inode_type, lst.mode), (InodeType::Symlink, 0o777));
                    kassert_eq!(held.ns_net.readlink().err(), Some(VfsError::NoEnt));
                    kassert!(matches!(held.ns_net.resolve_magic_link(), Some(Err(VfsError::NoEnt))));
                    assert_listing(
                        &*held.ns_dir,
                        &[
                            (ProcKind::PidNsDir(child_pid).ino(), InodeType::Dir, "."),
                            (ProcKind::PidDir(child_pid).ino(), InodeType::Dir, ".."),
                            (ProcKind::PidNsNet(child_pid).ino(), InodeType::Symlink, "net"),
                            (ProcKind::PidNsUser(child_pid).ino(), InodeType::Symlink, "user"),
                            (ProcKind::PidNsMnt(child_pid).ino(), InodeType::Symlink, "mnt"),
                        ],
                    )?;
                    let ns_path = format!("/proc/{child_pid}/ns/net");
                    let z_link = resolve_inode_path(tables, None, ns_path.as_bytes(), nofollow)
                        .map_err(|_| "zombie lstat ns/net")?;
                    kassert_eq!(z_link.inode().inode_type(), InodeType::Symlink);
                    kassert_eq!(
                        resolve_inode_path(tables, None, ns_path.as_bytes(), follow).err(),
                        Some(VfsError::NoEnt)
                    );
                    kassert_eq!(readlink_at(tables, None, ns_path.as_bytes()).err(), Some(VfsError::NoEnt));
                    kassert_eq!(
                        process::open_kernel_file(ns_path.as_bytes(), OpenFlags::O_RDONLY, 0).err(),
                        Some(VfsError::NoEnt)
                    );
                    // Held `ProcKind::NetNs(0)` target remains valid.
                    kassert_eq!(held.init_ns.stat().map(|st| (st.dev, st.ino)), Ok((DevId::NSFS, INO_INIT_NET_NS)));
                    kassert_eq!(held.init_ns.read_at(0, &mut buf), Err(VfsError::Inval));
                    Ok(())
                },
                |_child_pid, held| {
                    // Reaped: per-pid nodes give `NoEnt`, while held `ns/net` gives `Acces`
                    // on `readlink` and `resolve_magic_link` (Linux `get_proc_task` failure).
                    let mut buf = [0u8; 64];
                    let mut entries = Vec::new();
                    kassert_eq!(held.pid_dir.stat().err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.pid_dir.lookup(b"uid_map").err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.pid_dir.readdir(0, &mut entries, 16).err(), Some(VfsError::NoEnt));
                    for (map, seq) in [&held.uid_map, &held.gid_map].into_iter().zip(&held.maps) {
                        kassert_eq!(map.stat().err(), Some(VfsError::NoEnt));
                        // Linux pins the user namespace at open (`proc_id_map_open`),
                        // so reads and writes on a held uid_map/gid_map past reap
                        // still return `INIT_ID_MAP` and `-EPERM` respectively.
                        let n = seq.read(0, &mut buf).map_err(|_| "reaped read id_map")?;
                        kassert_eq!(&buf[..n], INIT_ID_MAP);
                        kassert_eq!(map.write_at(0, b"0 0 1\n").err(), Some(VfsError::Perm));
                        kassert_eq!(map.truncate(0).err(), Some(VfsError::NoEnt));
                    }
                    kassert_eq!(held.ns_dir.stat().err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.ns_dir.lookup(b".").err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.ns_dir.lookup(b"net").err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.ns_dir.readdir(0, &mut entries, 16).err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.ns_net.stat().err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.ns_net.readlink().err(), Some(VfsError::Acces));
                    kassert!(matches!(held.ns_net.resolve_magic_link(), Some(Err(VfsError::Acces))));
                    // Shared `ProcKind::NetNs(0)` target stays live after reap too.
                    kassert_eq!(held.init_ns.stat().map(|st| (st.dev, st.ino)), Ok((DevId::NSFS, INO_INIT_NET_NS)));
                    Ok(())
                },
            )
        })?
    }
);

crate::ktest!(
    fn procfs_local_port_range_read_write_and_einval() {
        use crate::kassert_eq;
        let fs = Procfs::new(DevId::PROCFS);
        let file = fs
            .root_inode()
            .lookup(b"sys")
            .map_err(|_| "lookup sys")?
            .lookup(b"net")
            .map_err(|_| "lookup net")?
            .lookup(b"ipv4")
            .map_err(|_| "lookup ipv4")?
            .lookup(b"ip_local_port_range")
            .map_err(|_| "lookup port range")?;
        let mut original = [0; 32];
        let n = file.read_at(0, &mut original).map_err(|_| "read original range")?;
        let result = (|| {
            kassert_eq!(file.stat().map_err(|_| "stat range")?.mode, 0o644);
            kassert_eq!(file.write_at(0, b"40000 40050"), Ok(11));
            let mut buf = [0; 32];
            let n = file.read_at(0, &mut buf).map_err(|_| "read range")?;
            kassert_eq!(&buf[..n], b"40000\t40050\n");
            kassert_eq!(file.write_at(11, b"45000 45050"), Ok(11));
            kassert_eq!(file.write_at(1, b"invalid"), Ok(7));
            kassert_eq!(file.write_at(0, b"1023 40050"), Err(VfsError::Inval));
            kassert_eq!(file.write_at(0, b"+40000"), Err(VfsError::Inval));
            kassert_eq!(file.write_at(0, b"50000"), Err(VfsError::Inval));
            kassert_eq!(file.write_at(0, b"50000 40000"), Err(VfsError::Inval));
            kassert_eq!(file.read_at(0, &mut buf).map_err(|_| "read range")?, n);
            kassert_eq!(&buf[..n], b"40000\t40050\n");
            kassert_eq!(file.write_at(0, b"40001"), Ok(5));
            kassert_eq!(file.read_at(0, &mut buf).map_err(|_| "read single")?, n);
            kassert_eq!(&buf[..n], b"40001\t40050\n");
            kassert_eq!(file.write_at(0, b"40002 40052 extra"), Ok(12));
            kassert_eq!(file.read_at(0, &mut buf).map_err(|_| "read short")?, n);
            kassert_eq!(&buf[..n], b"40002\t40052\n");
            // Lumen has no non-root process credentials yet (linux/syscall/stat.rs
            // ROOT_ID). Host VFS tests exercise non-root EACCES through check_access.
            Ok(())
        })();
        file.write_at(0, &original[..n]).map_err(|_| "restore range")?;
        result
    }
);

crate::ktest!(
    fn procfs_statm_reports_pages_across_mappings_and_zombie() {
        use crate::mm::user_vm::Sharing;
        use crate::user::copy_to_user;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::OpenFlags;
        use lumen_vm::{MapPlace, PAGE_SIZE, Prot};

        fn parse_statm(inode: &dyn VfsInode) -> Result<[u64; 7], &'static str> {
            let mut buf = [0u8; 128];
            let n = inode.read_at(0, &mut buf).map_err(|_| "read statm")?;
            let text = core::str::from_utf8(&buf[..n]).map_err(|_| "utf8")?;
            kassert!(text.ends_with('\n'));
            let parts: Vec<u64> = text
                .trim_end()
                .split(' ')
                .map(|s| s.parse::<u64>().map_err(|_| "parse field"))
                .collect::<Result<Vec<_>, _>>()?;
            kassert_eq!(parts.len(), 7);
            Ok(parts.try_into().unwrap())
        }

        process::in_test_process(|pid| {
            let statm = super::resolve_path_from_root(&format!("/proc/{pid}/statm")).map_err(|_| "resolve statm")?;
            let st = statm.stat().map_err(|_| "stat statm")?;
            kassert_eq!((st.inode_type, st.mode), (InodeType::File, 0o444));
            kassert_eq!(statm.write_at(0, b"1"), Err(VfsError::RoFs));

            let self_statm = super::resolve_path_from_root("/proc/self/statm").map_err(|_| "resolve self statm")?;
            let base = parse_statm(&*statm)?;
            kassert_eq!(parse_statm(&*self_statm)?, base);
            kassert_eq!((base[4], base[6]), (0, 0));
            kassert!(base[2] <= base[1] && base[1] <= base[0]);

            // Map 4 private writable anonymous pages, touch 2, then mprotect(PROT_NONE):
            // resident must stay +2 across PROT_NONE (SettingProtNoneDoesntFreeMemory).
            let space = crate::sched::current_address_space().ok_or("space")?;
            let rw = Prot::READ | Prot::WRITE;
            let anon_va = space
                .map_anon_at(
                    MapPlace::Hint(None),
                    4 * PAGE_SIZE,
                    rw,
                    Sharing::Private,
                    crate::mm::user_vm::MapLock::UNLIMITED,
                )
                .map_err(|_| "mmap anon")?;
            let after_map = parse_statm(&*statm)?;
            kassert_eq!(after_map[0], base[0] + 4);
            kassert_eq!(after_map[1], base[1]);
            kassert_eq!(after_map[5], base[5] + 4);

            copy_to_user(anon_va, &[1u8; 4]).map_err(|_| "touch page 0")?;
            copy_to_user(anon_va + PAGE_SIZE, &[2u8; 4]).map_err(|_| "touch page 1")?;
            let after_touch = parse_statm(&*statm)?;
            kassert_eq!(after_touch[1], base[1] + 2);
            kassert_eq!(after_touch[2], base[2]);

            space.mprotect(anon_va, 2 * PAGE_SIZE, Prot::NONE).map_err(|_| "mprotect none")?;
            let after_none = parse_statm(&*statm)?;
            kassert_eq!(after_none[1], after_touch[1]);
            kassert_eq!(after_none[5], base[5] + 2);

            // Map 2 shared anonymous pages and touch 1: resident +1, shared +1, data_stack unchanged.
            let sh_va = space
                .map_anon_at(
                    MapPlace::Hint(None),
                    2 * PAGE_SIZE,
                    rw,
                    Sharing::Shared,
                    crate::mm::user_vm::MapLock::UNLIMITED,
                )
                .map_err(|_| "mmap shared")?;
            copy_to_user(sh_va, &[3u8; 4]).map_err(|_| "touch shared")?;
            let after_sh = parse_statm(&*statm)?;
            kassert_eq!(after_sh[0], after_none[0] + 2);
            kassert_eq!(after_sh[1], after_none[1] + 1);
            kassert_eq!(after_sh[2], after_none[2] + 1);
            kassert_eq!(after_sh[5], after_none[5]);

            // Map 2 shared file pages and touch 1: resident +1, shared +1, data_stack unchanged.
            let tmp = process::open_kernel_file(
                b"/tmp/procfs-statm-test",
                OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC,
                0o644,
            )
            .map_err(|_| "open tmp")?;
            tmp.inode().write_at(0, &[0x5au8; 8192]).map_err(|_| "write tmp")?;
            let mapped = crate::mm::user_vm::MappedFile::of(&tmp, true);
            let f_va = space
                .mmap_file(
                    MapPlace::Hint(None),
                    2 * PAGE_SIZE,
                    Prot::READ,
                    mapped,
                    0,
                    Sharing::Shared,
                    crate::mm::user_vm::MapLock::UNLIMITED,
                )
                .map_err(|_| "mmap file")?;
            let mut byte = [0u8; 1];
            crate::user::copy_from_user(&mut byte, f_va).map_err(|_| "read file page")?;
            kassert_eq!(byte[0], 0x5a);
            let after_file = parse_statm(&*statm)?;
            kassert_eq!(after_file[0], after_sh[0] + 2);
            kassert_eq!(after_file[1], after_sh[1] + 1);
            kassert_eq!(after_file[2], after_sh[2] + 1);
            kassert_eq!(after_file[5], after_sh[5]);

            space.munmap(f_va, 2 * PAGE_SIZE).map_err(|_| "unmap file")?;
            space.munmap(sh_va, 2 * PAGE_SIZE).map_err(|_| "unmap shared")?;
            space.munmap(anon_va, 4 * PAGE_SIZE).map_err(|_| "unmap anon")?;
            drop(tmp);
            let _ = lumen_vfs::unlink_at(super::tables(), None, b"/tmp/procfs-statm-test", false);

            // Exact `statm.text` and committed-stack accounting on a loaded ELF:
            // PF_X segment has filesz = 1 page (0x1000) and memsz = 3 pages (0x3000),
            // plus a 1-page RO segment. `text` must equal 1 (filesz, not memsz or +1),
            // and `size` must charge only the committed stack pages (not the 8 MiB reservation).
            {
                use lumen_elf::loader::{ET_EXEC, PF_R, PF_X, PT_LOAD};
                let elf = crate::user::build_elf_with_phdrs(
                    ET_EXEC,
                    0x40_1000,
                    &[
                        (PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 0x1000, 0x3000),
                        (PT_LOAD, PF_R, 0x2000, 0x40_5000, 0x800, 0x800),
                    ],
                    0x3000,
                    &[(0x1000, &[0x90, 0x90, 0x90, 0xc3]), (0x2000, b"RO")],
                );
                let plan = lumen_elf::loader::LoadedElf::parse(&elf).map_err(|_| "parse statm elf")?;
                let img = crate::mm::user_vm::ElfImage {
                    plan: &plan,
                    source: &crate::mm::user_vm::ImageSource::Bytes(alloc::borrow::Cow::Borrowed(&elf)),
                    file: None,
                };
                let (loaded, _) = crate::mm::user_vm::AddressSpace::from_images(img, None, &[b"t"], &[], b"t", [0; 16])
                    .map_err(|_| "load statm elf")?;
                let st = loaded.statm();
                loaded.teardown();
                kassert_eq!(st.text, 1);
                // 3 pages (code memsz) + 1 page (ro) + initial 128 KiB (32 pages) + eager stack
                // (far smaller than the 2048-page 8 MiB stack reservation).
                kassert!(st.size >= 36 && st.size < 64);
                kassert!(st.data_stack >= 32 && st.data_stack < 64);
            }

            // Zombie returns "0 0 0 0 0 0 0\n"; reaped returns Srch on read_at.
            process::with_test_child_lifecycle(
                |child_pid| {
                    super::resolve_path_from_root(&format!("/proc/{child_pid}/statm"))
                        .map_err(|_| "resolve child statm")
                },
                |_child_pid, held| {
                    kassert_eq!(parse_statm(&**held)?, [0, 0, 0, 0, 0, 0, 0]);
                    Ok(())
                },
                |_child_pid, held| {
                    let mut buf = [0u8; 32];
                    kassert_eq!(held.stat().err(), Some(VfsError::NoEnt));
                    kassert_eq!(held.read_at(0, &mut buf).err(), Some(VfsError::Srch));
                    Ok(())
                },
            )
        })?
    }
);

crate::ktest!(
    fn pressure_meminfo_excludes_dirty_and_pinned_pages_from_available() {
        use crate::{kassert_eq, vfs::page_cache::ktest_files};
        use lumen_vfs::FileSystem;
        fn field(text: &str, name: &str) -> Result<usize, &'static str> {
            text.lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    (key == name).then(|| value.split_whitespace().next()?.parse().ok()).flatten()
                })
                .ok_or("meminfo field")
        }
        fn available_cache(text: &str) -> Result<usize, &'static str> {
            Ok(field(text, "MemAvailable")? - field(text, "MemFree")?)
        }
        let mnt = ktest_files::fault_ext4(243)?;
        super::EXT4_FILESYSTEMS.lock().push(Arc::clone(&mnt.fs));
        let result = (|| {
            let baseline = format_meminfo().map_err(|_| "meminfo")?;
            let base_available = available_cache(&baseline)?;
            let data = ktest_files::pattern(3 * page_cache::PAGE_SIZE, 21);
            let file = ktest_files::file(&mnt.root, "meminfo", &data)?;
            let pinned = page_cache::mmap_page(&file, 0).map_err(|_| "pin")?;
            let dirty = format_meminfo().map_err(|_| "meminfo")?;
            kassert_eq!(field(&dirty, "MemTotal")?, frame::counts().owned * 4);
            kassert_eq!(available_cache(&dirty)?, base_available);
            kassert_eq!(field(&dirty, "Dirty")?, field(&baseline, "Dirty")? + 12);
            file.sync(false).map_err(|_| "sync")?;
            let clean = format_meminfo().map_err(|_| "meminfo")?;
            kassert_eq!(available_cache(&clean)?, base_available + 8); // two clean, one pinned
            kassert_eq!(field(&clean, "Dirty")?, field(&baseline, "Dirty")?);
            kassert_eq!(field(&clean, "Writeback")?, 0);
            drop(pinned);
            kassert_eq!(available_cache(&format_meminfo().map_err(|_| "meminfo")?)?, base_available + 12);
            Ok(())
        })();
        super::EXT4_FILESYSTEMS.lock().retain(|fs| fs.dev_id() != mnt.fs.dev_id());
        result
    }
);

crate::ktest!(
    fn procfs_meminfo_read_sequence_is_consistent() {
        use crate::linux::general;
        use crate::net::sock::ktest_support::syscall;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::OpenFlags;

        // Ktests have no kreclaimd. Restore the diagnostic even on assertion failure.
        struct Restore(usize);
        impl Drop for Restore {
            fn drop(&mut self) {
                page_cache::RECLAIM_PASSES.store(self.0, Ordering::Relaxed);
            }
        }
        let _restore = Restore(page_cache::RECLAIM_PASSES.swap(9, Ordering::Relaxed));
        process::in_test_process(|_| {
            let file =
                process::open_kernel_file(b"/proc/meminfo", OpenFlags::O_RDONLY, 0).map_err(|_| "open meminfo")?;
            let fd = process::install_current_fd(file, false).map_err(|_| "install meminfo")? as u64;
            let held = process::current_file(fd as i32).ok_or("held meminfo")?;
            let va = process::KTEST_USER_VA;
            let mut chunk = [0; 7];
            kassert_eq!(syscall(general::__NR_read, [fd, va, 7, 0, 0, 0]), 7);
            copy_from_user(&mut chunk, va).map_err(|_| "first chunk")?;
            let mut tail = [0; 2048];
            let mut got = chunk.to_vec();
            // dup shares both position and snapshot, while independent opens don't.
            let dup = syscall(general::__NR_dup, [fd, 0, 0, 0, 0, 0]);
            kassert!((dup as i64) >= 0);
            for i in 0..512 {
                page_cache::RECLAIM_PASSES.store(10_000 + i, Ordering::Relaxed);
                if i == 3 {
                    kassert_eq!(syscall(general::__NR_close, [dup, 0, 0, 0, 0, 0]), 0);
                }
                let reader = if i < 3 && i % 2 != 0 { dup } else { fd };
                let n = syscall(general::__NR_read, [reader, va, 7, 0, 0, 0]);
                kassert!(n <= 7);
                if n == 0 {
                    break;
                }
                copy_from_user(&mut chunk[..n as usize], va).map_err(|_| "chunk")?;
                got.extend_from_slice(&chunk[..n as usize]);
            }
            kassert!(core::str::from_utf8(&got).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 9\n"));
            let expected = got;
            kassert_eq!(syscall(general::__NR_read, [fd, va, 7, 0, 0, 0]), 0);
            page_cache::RECLAIM_PASSES.store(123_456, Ordering::Relaxed);
            let other =
                process::open_kernel_file(b"/proc/meminfo", OpenFlags::O_RDONLY, 0).map_err(|_| "independent open")?;
            // A first read at a nonzero offset must initialize its own snapshot.
            let n = other.read_at(1, &mut tail).map_err(|_| "nonzero first read")?;
            kassert!(core::str::from_utf8(&tail[..n]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 123456\n"));
            // Empty reads do not disturb the EOF continuation, even at zero.
            kassert_eq!(held.read_at(0, &mut []), Ok(0));
            kassert_eq!(syscall(general::__NR_pread64, [fd, va, 2048, expected.len() as u64, 0, 0]), 0);
            // A non-continuation offset after EOF regenerates, including nonzero.
            let n = syscall(general::__NR_pread64, [fd, va, 2048, 1, 0, 0]);
            kassert!(n > 0 && n <= 2048);
            copy_from_user(&mut tail[..n as usize], va).map_err(|_| "fresh tail")?;
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 123456\n")
            );
            // Positional reads at zero regenerate but do not move f_pos.
            let n = syscall(general::__NR_pread64, [fd, va, 2048, 0, 0, 0]);
            kassert!(n > 0 && n <= 2048);
            copy_from_user(&mut tail[..n as usize], va).map_err(|_| "pread result")?;
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 123456\n")
            );
            kassert_eq!(
                syscall(general::__NR_lseek, [fd, 0, general::SEEK_CUR.into(), 0, 0, 0]),
                expected.len() as u64
            );
            page_cache::RECLAIM_PASSES.store(42, Ordering::Relaxed);
            kassert_eq!(syscall(general::__NR_lseek, [fd, 0, general::SEEK_SET.into(), 0, 0, 0]), 0);
            let n = syscall(general::__NR_read, [fd, va, 2048, 0, 0, 0]);
            kassert!(n > 0 && n <= 2048);
            copy_from_user(&mut tail[..n as usize], va).map_err(|_| "rewound result")?;
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 42\n")
            );
            // Positional transfer continues the same sequence without changing f_pos.
            kassert_eq!(held.read_at(0, &mut chunk), Ok(7));
            page_cache::RECLAIM_PASSES.store(999_999, Ordering::Relaxed);
            let out = process::open_kernel_file(
                b"/tmp/proc-seq-transfer",
                OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC,
                0o600,
            )
            .map_err(|_| "transfer output")?;
            let outfd = process::install_current_fd(out, false).map_err(|_| "install output")? as u64;
            let output = process::current_file(outfd as i32).ok_or("output file")?;
            let offva = va + 4096;
            copy_to_user(offva, &7u64.to_ne_bytes()).map_err(|_| "offset")?;
            let n = syscall(general::__NR_sendfile, [outfd, fd, offva, 2048, 0, 0]);
            kassert!(n > 0 && n <= 2048);
            kassert_eq!(output.read_at(0, &mut tail), Ok(n as usize));
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 42\n")
            );
            let mut off = [0; 8];
            copy_from_user(&mut off, offva).map_err(|_| "offset result")?;
            kassert_eq!(u64::from_ne_bytes(off), n + 7);
            kassert_eq!(syscall(general::__NR_close, [outfd, 0, 0, 0, 0, 0]), 0);
            // A forward jump, unlike a continuation, must observe a new generation.
            kassert_eq!(held.read_at(0, &mut chunk), Ok(7));
            page_cache::RECLAIM_PASSES.store(314_159, Ordering::Relaxed);
            let n = syscall(general::__NR_pread64, [fd, va, 2048, 100, 0, 0]);
            kassert!(n > 0 && n <= 2048);
            copy_from_user(&mut tail[..n as usize], va).map_err(|_| "forward jump")?;
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 314159\n")
            );

            // Failed copy-out at a nonzero offset preserves the generated bytes.
            kassert_eq!(syscall(general::__NR_lseek, [fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_read, [fd, va, 7, 0, 0, 0]), 7);
            kassert_eq!(
                syscall(general::__NR_read, [fd, 0, 2048, 0, 0, 0]) as i64,
                -(crate::linux::errno::EFAULT as i64)
            );
            page_cache::RECLAIM_PASSES.store(271_828, Ordering::Relaxed);
            let n = syscall(general::__NR_read, [fd, va, 2048, 0, 0, 0]);
            kassert!(n > 0 && n <= 2048);
            copy_from_user(&mut tail[..n as usize], va).map_err(|_| "retry bytes")?;
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 314159\n")
            );

            // Pipe splice uses the same description's continuation.
            kassert_eq!(held.read_at(0, &mut chunk), Ok(7));
            page_cache::RECLAIM_PASSES.store(161_803, Ordering::Relaxed);
            kassert_eq!(syscall(general::__NR_pipe2, [offva, 0, 0, 0, 0, 0]), 0);
            let mut pipefds = [0; 8];
            copy_from_user(&mut pipefds, offva).map_err(|_| "pipe fds")?;
            let rd = u32::from_ne_bytes(pipefds[..4].try_into().unwrap()) as u64;
            let wr = u32::from_ne_bytes(pipefds[4..].try_into().unwrap()) as u64;
            copy_to_user(offva, &7u64.to_ne_bytes()).map_err(|_| "splice offset")?;
            let n = syscall(general::__NR_splice, [fd, offva, wr, 0, 2048, 0]);
            kassert!(n > 0 && n <= 2048);
            kassert_eq!(syscall(general::__NR_read, [rd, va, n, 0, 0, 0]), n);
            copy_from_user(&mut tail[..n as usize], va).map_err(|_| "splice bytes")?;
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 271828\n")
            );
            for end in [rd, wr] {
                kassert_eq!(syscall(general::__NR_close, [end, 0, 0, 0, 0, 0]), 0);
            }

            // Positional vectors continue the sequence too.
            kassert_eq!(held.read_at(0, &mut chunk), Ok(7));
            page_cache::RECLAIM_PASSES.store(141_421, Ordering::Relaxed);
            copy_to_user(offva, &va.to_ne_bytes()).map_err(|_| "iov base")?;
            copy_to_user(offva + 8, &2048u64.to_ne_bytes()).map_err(|_| "iov len")?;
            let n = syscall(general::__NR_preadv, [fd, offva, 1, 7, 0, 0]);
            kassert!(n > 0 && n <= 2048);
            copy_from_user(&mut tail[..n as usize], va).map_err(|_| "preadv bytes")?;
            kassert!(
                core::str::from_utf8(&tail[..n as usize]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 161803\n")
            );
            // Keep only the Arc, not an I/O/end reference: last close frees content.
            kassert_eq!(held.read_at(0, &mut chunk), Ok(7));
            let charged = SNAPSHOT_BYTES.load(Ordering::Relaxed);
            kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            kassert!(SNAPSHOT_BYTES.load(Ordering::Relaxed) < charged);
            page_cache::RECLAIM_PASSES.store(777_777, Ordering::Relaxed);
            let n = held.read_at(7, &mut tail).map_err(|_| "after close continuation")?;
            kassert!(core::str::from_utf8(&tail[..n]).map_err(|_| "utf8")?.contains("LumenReclaimPasses: 777777\n"));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn procfs_snapshot_budget_and_allocation_failure() {
        use crate::{kassert, kassert_eq};
        let inode = super::resolve_path_from_root("/proc/version").map_err(|_| "version")?;
        let seq = read_sequence_for(&*inode).ok_or("sequence")?;
        let baseline = SNAPSHOT_BYTES.load(Ordering::Relaxed);
        let fallbacks = SNAPSHOT_FALLBACKS.load(Ordering::Relaxed);
        let mut buf = [0; 8];
        kassert_eq!(seq.lock().read_budget(3, &mut buf, || 1, false), Ok(8));
        let expected = format_version().map_err(|_| "version bytes")?;
        kassert_eq!(&buf, &expected[3..11]);
        kassert_eq!(SNAPSHOT_FALLBACKS.load(Ordering::Relaxed), fallbacks + 1);
        kassert!(
            format_meminfo()
                .map_err(|_| "meminfo")?
                .contains(&format!("LumenProcSnapshotFallbacks: {}\n", fallbacks + 1))
        );
        kassert_eq!(SNAPSHOT_BYTES.load(Ordering::Relaxed), baseline);
        kassert!(seq.state.lock().is_none());
        kassert_eq!(seq.read(0, &mut buf), Ok(8));
        kassert!(SNAPSHOT_BYTES.load(Ordering::Relaxed) > baseline);
        seq.clear();
        kassert_eq!(SNAPSHOT_BYTES.load(Ordering::Relaxed), baseline);
        kassert_eq!(seq.read(0, &mut buf), Ok(8));
        drop(seq);
        kassert_eq!(SNAPSHOT_BYTES.load(Ordering::Relaxed), baseline);
        let mut text = FallibleText::default();
        kassert!(text.reserve(usize::MAX).is_err());
        kassert_eq!(text.finish(), Err(VfsError::NoMem));
        Ok(())
    }
);

crate::ktest!(
    fn procfs_sysctl_reads_are_not_snapshots() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::OpenFlags;
        for path in [
            "/proc/sys/net/ipv4/ip_local_port_range",
            "/proc/sys/fs/inotify/max_user_instances",
            "/proc/sys/fs/inotify/max_queued_events",
            "/proc/sys/fs/inotify/max_user_watches",
        ] {
            let inode = super::resolve_path_from_root(path).map_err(|_| "sysctl inode")?;
            kassert!(read_sequence_for(&*inode).is_none());
        }
        let file = process::open_kernel_file(b"/proc/sys/fs/inotify/max_user_instances", OpenFlags::O_RDONLY, 0)
            .map_err(|_| "sysctl")?;
        kassert!(read_sequence_for(&**file.inode()).is_none());
        let mut original = [0; 32];
        let n = file.read_at(0, &mut original).map_err(|_| "original limit")?;
        struct Restore(Arc<dyn VfsInode>, Vec<u8>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = self.0.write_at(0, &self.1);
            }
        }
        let _restore = Restore(Arc::clone(file.inode()), original[..n].to_vec());
        file.inode().write_at(0, b"12345\n").map_err(|_| "set limit")?;
        let mut buf = [0; 32];
        kassert_eq!(file.read_at(0, &mut buf[..1]), Ok(1));
        file.inode().write_at(0, b"16789\n").map_err(|_| "change limit")?;
        kassert_eq!(file.read_at(1, &mut buf), Ok(5));
        kassert_eq!(&buf[..5], b"6789\n");
        Ok(())
    }
);

crate::ktest!(
    fn procfs_empty_reset_and_eof_refund() {
        use crate::{kassert, kassert_eq};
        static GENERATIONS: AtomicUsize = AtomicUsize::new(0);
        GENERATIONS.store(0, Ordering::Relaxed);
        let seq = ReadSequence {
            state: SleepMutex::new(None),
            kind: ProcKind::Version,
            process: Weak::new(),
            namespace: None,
            generate: |_, _, _| {
                if GENERATIONS.fetch_add(1, Ordering::Relaxed) == 0 { Ok(Vec::new()) } else { try_bytes(b"abcdef") }
            },
        };
        let baseline = SNAPSHOT_BYTES.load(Ordering::Relaxed);
        let mut buf = [0; 8];
        kassert_eq!(seq.read(0, &mut buf), Ok(0));
        kassert_eq!(seq.read(0, &mut buf), Ok(6));
        kassert_eq!(&buf[..6], b"abcdef");
        kassert!(SNAPSHOT_BYTES.load(Ordering::Relaxed) > baseline);
        // Continuations must not even compute the budget again.
        kassert_eq!(seq.lock().read_budget(6, &mut buf, || panic!("budget on continuation"), false), Ok(0));
        kassert_eq!(SNAPSHOT_BYTES.load(Ordering::Relaxed), baseline);
        kassert_eq!(seq.read(6, &mut buf), Ok(0));
        kassert_eq!(GENERATIONS.load(Ordering::Relaxed), 2);
        kassert!(seq.state.lock().as_ref().is_some_and(|s| s.content.is_none() && s.read_pos == 6));
        Ok(())
    }
);

crate::ktest!(
    fn procfs_exited_status_does_not_charge() {
        use crate::{kassert, kassert_eq};
        let file = process::in_test_process(|_| {
            process::open_kernel_file(b"/proc/self/status", lumen_vfs::OpenFlags::O_RDONLY, 0)
                .map_err(|_| "open status")
        })??;
        let baseline = SNAPSHOT_BYTES.load(Ordering::Relaxed);
        kassert_eq!(file.read_at(0, &mut [0; 64]), Err(VfsError::Srch));
        kassert!(file.read_sequence().ok_or("status sequence")?.state.is_none());
        kassert_eq!(SNAPSHOT_BYTES.load(Ordering::Relaxed), baseline);
        Ok(())
    }
);

crate::ktest!(
    fn procfs_pid_reuse_replaces_cached_inode_and_expires_old_weak() {
        use crate::{kassert, kassert_eq};

        fn resolve_stable(path: &str) -> Result<Arc<dyn VfsInode>, &'static str> {
            let a = super::resolve_path_from_root(path).map_err(|_| "resolve 1")?;
            let b = super::resolve_path_from_root(path).map_err(|_| "resolve 2")?;
            kassert!(Arc::ptr_eq(&a, &b));
            kassert_eq!(a.lock_id(), b.lock_id());
            Ok(a)
        }

        struct Child1Held {
            comm: Arc<dyn VfsInode>,
            limits: Arc<dyn VfsInode>,
            status: Arc<dyn VfsInode>,
            maps: Arc<dyn VfsInode>,
            statm: Arc<dyn VfsInode>,
            mounts: ReadSequence,
            uid_map: Arc<dyn VfsInode>,
            proc_ref: Arc<process::Process>,
        }

        process::in_test_process(|_| {
            // Fixed singleton identity: repeated lookups return the same Arc and lock_id.
            let fs1 = resolve_stable("/proc/filesystems")?;
            let mut fs_buf = [0u8; 128];
            let fs_n = fs1.read_at(0, &mut fs_buf).map_err(|_| "read filesystems")?;
            kassert_eq!(&fs_buf[..fs_n], lumen_vfs::procfs::FILESYSTEMS_TEXT.as_bytes());

            // Child 1: hold comm, limits, status, maps, statm, mounts, and uid_map across live -> zombie -> reap.
            let mut reused_pid = 0u32;
            let mut old_held: Option<Child1Held> = None;
            process::with_test_child_lifecycle(
                |child_pid| {
                    reused_pid = child_pid;
                    let proc_ref = process::active(child_pid).ok_or("child1 active")?;
                    let comm = resolve_stable(&format!("/proc/{child_pid}/comm"))?;
                    let limits = resolve_stable(&format!("/proc/{child_pid}/limits"))?;
                    let status = resolve_stable(&format!("/proc/{child_pid}/status"))?;
                    let maps = resolve_stable(&format!("/proc/{child_pid}/maps"))?;
                    let statm = resolve_stable(&format!("/proc/{child_pid}/statm"))?;
                    let mounts = resolve_stable(&format!("/proc/{child_pid}/mounts"))?;
                    let mounts = read_sequence_for(&*mounts).ok_or("open mounts sequence")?;
                    let uid_map = resolve_stable(&format!("/proc/{child_pid}/uid_map"))?;
                    Ok(Child1Held { comm, limits, status, maps, statm, mounts, uid_map, proc_ref })
                },
                |_child_pid, held| {
                    // Zombie still serves exact kept leader comm and last limits.
                    let mut buf = [0u8; 128];
                    let cn = held.comm.read_at(0, &mut buf).map_err(|_| "zombie read comm")?;
                    kassert_eq!(&buf[..cn], b"signal-child\n");
                    let mut lbuf = [0u8; 256];
                    let ln = held.limits.read_at(0, &mut lbuf).map_err(|_| "zombie read limits")?;
                    kassert!(core::str::from_utf8(&lbuf[..ln]).is_ok_and(|s| s.starts_with("Limit")));
                    Ok(())
                },
                |_child_pid, held| {
                    // Reaped: bound regular files return -ESRCH (even while `proc_ref`
                    // keeps the old `Arc<Process>` alive in memory), while `mounts`
                    // and `uid_map` stay readable (Linux pins mount/user namespaces at open).
                    let mut buf = [0u8; 256];
                    kassert_eq!(held.comm.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(held.comm.write_at(0, b"dead"), Err(VfsError::Srch));
                    kassert_eq!(held.limits.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(held.status.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(held.maps.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(held.statm.read_at(0, &mut buf), Err(VfsError::Srch));
                    let mn = held.mounts.read(0, &mut buf).map_err(|_| "reaped mounts read")?;
                    kassert!(mn > 0);
                    let un = held.uid_map.read_at(0, &mut buf).map_err(|_| "reaped uid_map read")?;
                    kassert_eq!(&buf[..un], INIT_ID_MAP);
                    old_held = Some(held);
                    Ok(())
                },
            )?;

            let old = old_held.ok_or("old held")?;
            let stale_proc = old.proc_ref;

            // Force deterministic PID reuse of `reused_pid` for child 2 while
            // child 1's inodes are still held (simulating held fds/watches).
            let saved_cursor = process::set_last_pid_for_test(reused_pid - 1);
            let reuse_res = process::with_test_child_lifecycle(
                |child2_pid| {
                    kassert_eq!(child2_pid, reused_pid);
                    let new_comm = resolve_stable(&format!("/proc/{child2_pid}/comm"))?;
                    let new_limits = resolve_stable(&format!("/proc/{child2_pid}/limits"))?;
                    let new_status = resolve_stable(&format!("/proc/{child2_pid}/status"))?;
                    let new_maps = resolve_stable(&format!("/proc/{child2_pid}/maps"))?;
                    let new_statm = resolve_stable(&format!("/proc/{child2_pid}/statm"))?;
                    kassert!(new_comm.lock_id() != old.comm.lock_id());
                    kassert!(new_limits.lock_id() != old.limits.lock_id());
                    kassert!(new_status.lock_id() != old.status.lock_id());
                    kassert!(new_maps.lock_id() != old.maps.lock_id());
                    kassert!(new_statm.lock_id() != old.statm.lock_id());
                    kassert!(!Arc::ptr_eq(&new_comm, &old.comm));

                    // Stale-target lookup for reaped child 1 must NOT evict child 2's live cached node.
                    let new_comm_node =
                        new_comm.as_any().and_then(|a| a.downcast_ref::<ProcfsInode>()).ok_or("new comm inode")?;
                    let shared = new_comm_node.fs.upgrade().ok_or("procfs shared")?;
                    let stale_node =
                        shared.get_or_insert_pid(ProcKind::PidComm(child2_pid), &stale_proc).map_err(|_| "stale")?;
                    kassert!(!Arc::ptr_eq(&(stale_node.clone() as Arc<dyn VfsInode>), &new_comm));
                    let mut buf = [0u8; 256];
                    kassert_eq!(stale_node.read_at(0, &mut buf), Err(VfsError::Srch));
                    let after_stale = super::resolve_path_from_root(&format!("/proc/{child2_pid}/comm"))
                        .map_err(|_| "resolve after stale")?;
                    kassert!(Arc::ptr_eq(&after_stale, &new_comm));

                    // Old held nodes stay dead and never alias the reused pid; mounts & uid_map still read.
                    kassert_eq!(old.comm.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(old.limits.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(old.status.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(old.maps.read_at(0, &mut buf), Err(VfsError::Srch));
                    kassert_eq!(old.statm.read_at(0, &mut buf), Err(VfsError::Srch));
                    let mn = old.mounts.read(0, &mut buf).map_err(|_| "reused old mounts read")?;
                    kassert!(mn > 0);
                    let un = old.uid_map.read_at(0, &mut buf).map_err(|_| "reused old uid_map read")?;
                    kassert_eq!(&buf[..un], INIT_ID_MAP);
                    // New nodes read child 2's live data.
                    let cn = new_comm.read_at(0, &mut buf).map_err(|_| "new comm read")?;
                    kassert_eq!(&buf[..cn], b"signal-child\n");
                    let ln = new_limits.read_at(0, &mut buf).map_err(|_| "new limits read")?;
                    kassert!(ln > 0);
                    Ok(())
                },
                |_pid, ()| Ok(()),
                |_pid, ()| Ok(()),
            );
            let _ = process::set_last_pid_for_test(saved_cursor);
            drop(stale_proc);
            // Once child 1's last strong `Arc<Process>` is gone, `Weak::upgrade` is None.
            let old_comm_node =
                old.comm.as_any().and_then(|a| a.downcast_ref::<ProcfsInode>()).ok_or("old comm inode")?;
            kassert!(old_comm_node.process.upgrade().is_none());
            reuse_res
        })?
    }
);

/// Linux nsfs user namespace identity; separate from cosmetic capability sets.
pub(crate) fn user_namespace_id(inode: &dyn VfsInode) -> Option<u64> {
    let inode = inode.as_any()?.downcast_ref::<ProcfsInode>()?;
    if let ProcKind::UserNs(id) = inode.kind { Some(id) } else { None }
}
fn namespace_for(p: &process::Process) -> Result<Arc<dyn VfsInode>, VfsError> {
    let id = p.creds().user_ns().id();
    static NAMESPACES: SleepMutex<alloc::collections::BTreeMap<u64, Weak<ProcfsInode>>> =
        SleepMutex::new(alloc::collections::BTreeMap::new());
    let mut namespaces = NAMESPACES.lock();
    if let Some(inode) = namespaces.get(&id).and_then(Weak::upgrade) {
        return Ok(inode);
    }
    let inode =
        ProcfsInode::new(DevId::NSFS, ProcKind::UserNs(id), time::realtime_timespec(), Weak::new(), Weak::new());
    namespaces.retain(|_, inode| inode.strong_count() != 0);
    namespaces.insert(id, Arc::downgrade(&inode));
    Ok(inode)
}

pub(crate) fn namespace_flag(inode: &dyn VfsInode) -> Option<u32> {
    let inode = inode.as_any()?.downcast_ref::<ProcfsInode>()?;
    match inode.kind {
        ProcKind::InitMntNs | ProcKind::MntNs(_) => Some(crate::linux::general::CLONE_NEWNS),
        ProcKind::NetNs(_) => Some(crate::linux::general::CLONE_NEWNET),
        ProcKind::UserNs(_) => Some(crate::linux::general::CLONE_NEWUSER),
        _ => None,
    }
}

/// Ptrace gates apply at open and again when reading generated snapshots.
pub(crate) fn check_access(inode: &dyn VfsInode) -> Result<(), VfsError> {
    if let Some(inode) = inode.as_any().and_then(|i| i.downcast_ref::<ProcfsInode>()) {
        inode.check_ptrace()?;
    }
    Ok(())
}

crate::ktest!(
    fn credentials_procfs_bound_ptrace_maps_fd_and_live_namespace() {
        use crate::{kassert, kassert_eq};
        use lumen_cred::*;
        fn resolve_stable(path: &str) -> Result<Arc<dyn VfsInode>, &'static str> {
            lumen_vfs::resolve_inode_path(
                super::tables(),
                None,
                path.as_bytes(),
                lumen_vfs::ResolveFlags { follow_final: false, empty_path: false, require_dir: false },
            )
            .map(|p| p.inode().clone())
            .map_err(|_| "proc path")
        }
        process::in_test_process(|pid| {
            let target = process::current_process();
            let fd = resolve_stable(&format!("/proc/{pid}/fd/0"))?;
            let maps = resolve_stable(&format!("/proc/{pid}/maps"))?;
            let sequence = read_sequence_for(&*maps).ok_or("maps sequence")?;
            let uidmap = resolve_stable(&format!("/proc/{pid}/uid_map"))?;
            let fddir = resolve_stable(&format!("/proc/{pid}/fd"))?;
            let setgroups = resolve_stable(&format!("/proc/{pid}/setgroups"))?;
            let mut groups = [0; 6];
            kassert_eq!(setgroups.read_at(0, &mut groups), Ok(6));
            kassert_eq!(&groups, b"allow\n");
            kassert_eq!(fddir.stat().map_err(|_| "fd mode")?.mode, 0o500);
            target.dumpable.store(0, Ordering::Release);
            process::in_test_child(move |_| {
                let p = process::current_process();
                p.update_creds(|c| c.capset(0, 0, 0).map(|c| (c, ())).map_err(|_| crate::linux::errno::EPERM))
                    .map_err(|_| "drop caps")?;
                let mut buf = [0; 64];
                kassert_eq!(fd.readlink().err(), Some(VfsError::Acces));
                kassert!(matches!(fd.resolve_magic_link(), Some(Err(VfsError::Acces))));
                kassert_eq!(check_access(&*maps), Err(VfsError::Acces));
                kassert_eq!(maps.read_at(0, &mut buf), Err(VfsError::Acces));
                kassert_eq!(sequence.read(0, &mut buf), Err(VfsError::Acces));
                Ok(())
            })?;
            let mut buf = [0; 64];
            kassert!(uidmap.read_at(0, &mut buf).map_err(|_| "initial map")? > 0);
            target
                .update_creds(|c| c.new_user_namespace(9999).map(|c| (c, ())).map_err(|_| crate::linux::errno::EPERM))
                .map_err(|_| "namespace")?;
            kassert_eq!(uidmap.read_at(0, &mut buf), Ok(0));
            kassert_eq!(setgroups.read_at(0, &mut groups), Ok(6));
            kassert_eq!(&groups, b"allow\n");
            let c = Creds::sandbox(1000, 1000, 0).unwrap();
            target.update_creds(|_| Ok((c.clone(), ()))).map_err(|_| "user")?;
            kassert_eq!(uidmap.stat().map_err(|_| "owner")?.uid, 0);
            target.dumpable.store(1, Ordering::Release);
            kassert_eq!(uidmap.stat().map_err(|_| "owner")?.uid, 1000);
            Ok(())
        })?
    }
);

/// Linux proc_fd_permission permits the bound process after a failed DAC check.
pub(crate) fn own_fd(inode: &dyn VfsInode) -> bool {
    let Some(inode) = inode.as_any().and_then(|i| i.downcast_ref::<ProcfsInode>()) else { return false };
    matches!(inode.kind, ProcKind::PidFdDir(_) | ProcKind::PidFdLink(_, _))
        && process::try_current_thread().is_some_and(|t| inode.same_process(t.process()))
}

crate::ktest!(
    fn credentials_procfd_self_nondumpable() {
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let file = process::open_kernel_file(b"/tmp/cred-procfd-self", lumen_vfs::OpenFlags::O_CREAT, 0o644)
                .map_err(|_| "file")?;
            file.inode().set_owner(Some(1000), Some(1000)).map_err(|_| "owner")?;
            process::close_current_fd(0).map_err(|_| "close console")?;
            kassert_eq!(process::install_current_fd(file, false).map_err(|_| "install fd zero")?, 0);
            let p = process::current_process();
            p.update_creds(|_| Ok((lumen_cred::Creds::sandbox(1000, 1000, 0).unwrap(), ()))).map_err(|_| "uid")?;
            kassert_eq!(p.dumpable.load(Ordering::Acquire), 0);
            let dir = process::open_kernel_file(b"/proc/self/fd", lumen_vfs::OpenFlags::O_RDONLY, 0)
                .map_err(|_| "fd directory")?;
            dir.inode().readdir(0, &mut Vec::new(), 32).map_err(|_| "list fds")?;
            process::open_kernel_file(b"/proc/self/fd/0", lumen_vfs::OpenFlags::O_RDONLY, 0).map_err(|_| "own fd")?;
            lumen_vfs::ops::unlink_at(super::tables(), None, b"/tmp/cred-procfd-self", false).map_err(|_| "unlink")?;
            Ok(())
        })?
    }
);

/// Linux fs/d_path.c: name relative to the reader's root, falling back to
/// the root of the path's namespace when the reader cannot reach it.
fn proc_path_name(path: &lumen_vfs::Path) -> Result<Vec<u8>, VfsError> {
    let lookup = crate::vfs::lookup();
    let root = super::namespace::current_root()?;
    lumen_vfs::namespace::resolve::compute_path_name(&lookup, &root, path)
}

fn format_mount_view((namespace, root): &MountView, info: bool) -> Result<Vec<u8>, VfsError> {
    format_namespace_mounts(&crate::vfs::lookup(), namespace, root, info)
}

crate::ktest!(
    fn procfs_mountinfo_uses_target_namespace() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let parent = process::current_process();
            let before = format_namespace_mounts(
                &crate::vfs::lookup(),
                &parent.mount_namespace(),
                &parent.fs_paths().ok_or("parent root")?.0,
                true,
            )
            .map_err(|_| "before")?;
            let pid = parent.pid();
            process::in_test_child_with(linux::general::CLONE_NEWNS | linux::general::SIGCHLD, move |_| {
                let child = process::current_process();
                let own = format_namespace_mounts(
                    &crate::vfs::lookup(),
                    &child.mount_namespace(),
                    &child.fs_paths().ok_or("child root")?.0,
                    true,
                )
                .map_err(|_| "own")?;
                kassert!(own != before);
                let (root, cwd) = process::current_fs_paths();
                let start = lumen_vfs::resolve::LookupStart::Path { root: &root, start: &cwd };
                for (name, expected) in [
                    (alloc::format!("/proc/{pid}/mountinfo"), &before),
                    (alloc::string::String::from("/proc/self/mountinfo"), &own),
                ] {
                    let inode = lumen_vfs::resolve_inode_path(
                        super::tables(),
                        start,
                        name.as_bytes(),
                        lumen_vfs::ResolveFlags { follow_final: true, ..Default::default() },
                    )
                    .map_err(|_| "proc lookup")?
                    .inode()
                    .clone();
                    let mut data = alloc::vec![0; expected.len() + 1];
                    let n = inode.read_at(0, &mut data).map_err(|_| "proc read")?;
                    kassert_eq!(&data[..n], expected.as_slice());
                }
                kassert_eq!(
                    format_namespace_mounts(
                        &crate::vfs::lookup(),
                        &parent.mount_namespace(),
                        &parent.fs_paths().ok_or("parent root")?.0,
                        true
                    )
                    .map_err(|_| "after")?,
                    before
                );
                let bytes = b"/tmp/s2-mount-\xff space\\name";
                lumen_vfs::mkdir_at(super::tables(), start, bytes, 0o755, 0).map_err(|_| "byte mountpoint")?;
                let lookup = crate::vfs::lookup();
                let target = lumen_vfs::namespace::resolve::resolve_path(
                    &lookup,
                    &root,
                    &cwd,
                    bytes,
                    lumen_vfs::ResolveFlags::default(),
                )
                .map_err(|_| "byte path")?;
                let namespace = child.mount_namespace();
                let bound = namespace.bind(&target, &target, false, &lookup).map_err(|_| "byte bind")?;
                let listing = format_namespace_mounts(
                    &crate::vfs::lookup(),
                    &namespace,
                    &namespace.root().map_err(|_| "namespace root")?,
                    true,
                )
                .map_err(|_| "byte listing")?;
                let expected = b" /tmp/s2-mount-\xff\\040space\\134name ";
                kassert!(listing.windows(expected.len()).any(|part| part == expected));
                namespace.umount(&bound, 2).map_err(|_| "detach byte bind")?;
                lumen_vfs::unlink_at(super::tables(), start, bytes, true).map_err(|_| "byte cleanup")?;
                Ok(())
            })?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_proc_lists_target_root_in_mount_id_order() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{ResolveFlags, resolve::LookupStart};
        process::in_test_process(|_| {
            let process = process::current_process();
            let (namespace, fs) = process.prepare_mount_namespace().map_err(|_| "namespace copy")?;
            process.install_mount_namespace(namespace.clone(), fs);
            let (root, cwd) = process::current_fs_paths();
            let start = LookupStart::Path { root: &root, start: &cwd };
            let full =
                format_namespace_mounts(&crate::vfs::lookup(), &namespace, &root, true).map_err(|_| "full listing")?;
            let full = core::str::from_utf8(&full).map_err(|_| "listing utf8")?;
            kassert!(full.find(" /dev ").ok_or("dev row")? < full.find(" /dev/pts ").ok_or("pts row")?);
            for name in [b"/tmp/s2-list-root".as_slice(), b"/tmp/s2-list-root/inside"] {
                lumen_vfs::mkdir_at(super::tables(), start, name, 0o755, 0).map_err(|_| "mkdir")?;
            }
            let lookup = crate::vfs::lookup();
            let walk = |name| {
                lumen_vfs::namespace::resolve::resolve_path(&lookup, &root, &root, name, ResolveFlags::default())
            };
            let jail = walk(b"/tmp/s2-list-root").map_err(|_| "jail")?;
            let target = walk(b"/tmp/s2-list-root/inside").map_err(|_| "inside")?;
            let mounted = namespace
                .mount(&target, super::tmpfs::Tmpfs::new(DevId::makedev(0, 65530), 64 * 4096), 0)
                .map_err(|_| "mount inside")?;
            let proc = walk(b"/proc/self/mountinfo").map_err(|_| "proc inode")?;
            process.change_root(jail).map_err(|_| "chroot")?;
            let mut buf = [0; 1024];
            let count = proc.inode().read_at(0, &mut buf).map_err(|_| "target listing")?;
            let listing = core::str::from_utf8(&buf[..count]).map_err(|_| "listing utf8")?;
            kassert_eq!(listing.lines().count(), 1);
            kassert!(listing.contains(" /inside "));
            kassert!(!listing.contains("s2-list-root"));
            process.change_root(root.clone()).map_err(|_| "restore root")?;
            namespace.umount(&mounted, 2).map_err(|_| "detach")?;
            for name in [b"/tmp/s2-list-root/inside".as_slice(), b"/tmp/s2-list-root"] {
                lumen_vfs::unlink_at(super::tables(), start, name, true).map_err(|_| "cleanup")?;
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_proc_exe_names_live_rename_and_unlink() {
        use crate::kassert_eq;
        use lumen_vfs::{OpenFlags, RenameFlags, resolve::LookupStart};
        process::in_test_process(|_| {
            let (root, cwd) = process::current_fs_paths();
            let start = LookupStart::Path { root: &root, start: &cwd };
            let before = b"/tmp/s2-live-exe";
            let after = b"/tmp/s2-renamed-exe";
            let file =
                process::open_kernel_file(before, OpenFlags::O_CREAT | OpenFlags::O_RDWR, 0o700).map_err(|_| "file")?;
            process::set_exe_path(Some(Arc::from(before.as_slice())));
            process::set_exe_location(file.open_guard().path());
            lumen_vfs::rename_at2(super::tables(), start, before, start, after, RenameFlags::default())
                .map_err(|_| "rename")?;
            kassert_eq!(
                lumen_vfs::readlink_at(super::tables(), start, b"/proc/self/exe").map_err(|_| "live exe")?,
                after
            );
            // The recorded exec string is deliberately wrong: even an unlink
            // after this rename must be named from the held location.
            process::set_exe_path(Some(Arc::from(b"/not-the-executable".as_slice())));
            lumen_vfs::unlink_at(super::tables(), start, after, false).map_err(|_| "unlink")?;
            kassert_eq!(
                lumen_vfs::readlink_at(super::tables(), start, b"/proc/self/exe").map_err(|_| "deleted exe")?,
                b"/tmp/s2-renamed-exe (deleted)"
            );
            let reopened =
                process::open_kernel_file(b"/proc/self/exe", OpenFlags::O_RDONLY, 0).map_err(|_| "open deleted exe")?;
            kassert_eq!(reopened.inode().ino(), file.inode().ino());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_nsfs_reuses_identity_without_pinning_retired_namespace() {
        use crate::{kassert, kassert_eq};
        let fs = super::tmpfs::Tmpfs::new(DevId::makedev(0, 65519), 64 * 4096);
        let ns = super::namespace::MntNamespace::new(fs, 0).map_err(|_| "namespace")?;
        let weak = Arc::downgrade(&ns);
        let first = mnt_ns_inode(ns.clone());
        let second = mnt_ns_inode(ns.clone());
        kassert!(Arc::ptr_eq(&first, &second));
        kassert_eq!(first.kind, ProcKind::MntNs(ns.id()));
        drop(ns);
        kassert!(weak.upgrade().is_some());
        drop((first, second));
        kassert!(weak.upgrade().is_none());
        Ok(())
    }
);

crate::ktest!(
    fn procfs_magic_names_use_reader_root_then_path_namespace() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenFlags, resolve::LookupStart};
        process::in_test_process(|_| {
            let parent = process::current_process();
            let original = parent.mount_namespace();
            let (root, cwd) = process::current_fs_paths();
            let start = LookupStart::Path { root: &root, start: &cwd };
            let dir = b"/tmp/s2-name-root";
            let name = b"/tmp/s2-name-root/program";
            lumen_vfs::mkdir_at(super::tables(), start, dir, 0o755, 0).map_err(|_| "mkdir")?;
            let jail =
                lumen_vfs::namespace::resolve::resolve_path(&super::lookup(), &root, &cwd, dir, Default::default())
                    .map_err(|_| "jail")?;
            let jail_inode = Arc::downgrade(jail.inode());
            let file =
                process::open_kernel_file(name, OpenFlags::O_CREAT | OpenFlags::O_RDWR, 0o700).map_err(|_| "exe")?;
            let exe_inode = Arc::downgrade(file.inode());
            process::set_exe_location(file.open_guard().path());
            let (pid, parked) = process::ktest_fork_child(|| {
                process::record_exit(crate::user::UserExit::Exited(0));
                let _ = process::take_current();
            })?;
            let child = process::active(pid).ok_or("child")?;
            let checked = (|| {
                child.change_root(jail).map_err(|_| "child chroot")?;
                let read = |part: &str| {
                    lumen_vfs::readlink_at(super::tables(), start, format!("/proc/{pid}/{part}").as_bytes())
                };
                kassert_eq!(read("exe").map_err(|_| "parent reads child exe")?, name);
                kassert_eq!(read("root").map_err(|_| "parent reads child root")?, dir);
                let (ns, fs) = parent.prepare_mount_namespace().map_err(|_| "copy")?;
                parent.install_mount_namespace(ns, fs);
                let (reader_root, reader_cwd) = process::current_fs_paths();
                let reader_jail = lumen_vfs::namespace::resolve::resolve_path(
                    &super::lookup(),
                    &reader_root,
                    &reader_cwd,
                    dir,
                    Default::default(),
                )
                .map_err(|_| "reader jail")?;
                parent.change_root(reader_jail).map_err(|_| "reader chroot")?;
                kassert_eq!(read("exe").map_err(|_| "foreign exe")?, name);
                kassert_eq!(read("root").map_err(|_| "foreign root")?, dir);
                kassert_eq!(read("cwd").map_err(|_| "foreign cwd")?, b"/");
                Ok(())
            })();
            kassert_eq!(process::ktest_reap(pid, parked.start())?, 0);
            parent.join_mount_namespace(original).map_err(|_| "restore")?;
            // Close every executable reference before unlinking: an open removed
            // name pins its parent until a later removal prunes the inode cache.
            // Cleanup must release our tmpfs charges before another test runs.
            process::set_exe_location(None);
            drop(file);
            drop(child);
            lumen_vfs::unlink_at(super::tables(), start, name, false).map_err(|_| "unlink")?;
            lumen_vfs::unlink_at(super::tables(), start, dir, true).map_err(|_| "rmdir")?;
            kassert!(exe_inode.upgrade().is_none());
            kassert!(jail_inode.upgrade().is_none());
            checked
        })?
    }
);

crate::ktest!(
    fn procfs_mount_lists_gate_foreign_namespaces_but_keep_same_namespace_open() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|pid| {
            let target = process::current_process();
            target.dumpable.store(0, Ordering::Release);
            process::in_test_child(move |_| {
                let reader = process::current_process();
                let (namespace, fs) = reader.prepare_mount_namespace().map_err(|_| "copy namespace")?;
                reader
                    .update_creds(|_| Ok((lumen_cred::Creds::sandbox(1656, 1656, 0).unwrap(), ())))
                    .map_err(|_| "drop credentials")?;
                let names = [format!("/proc/{pid}/mounts"), format!("/proc/{pid}/mountinfo")];
                for name in &names {
                    let file = process::open_kernel_file(name.as_bytes(), 0, 0).map_err(|_| "same namespace open")?;
                    let mut bytes = [0; 256];
                    kassert!(file.inode().read_at(0, &mut bytes).map_err(|_| "same namespace read")? > 0);
                }
                reader.install_mount_namespace(namespace, fs);
                for name in &names {
                    kassert_eq!(process::open_kernel_file(name.as_bytes(), 0, 0).err(), Some(VfsError::Acces));
                }
                Ok(())
            })?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn network_namespace_port_range_sysctl_is_private() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let p = process::current_process();
            let boot = p.net_namespace();
            let original = boot.stack().local_port_range();
            let inode = ProcfsInode::new(
                DevId::NSFS,
                ProcKind::LocalPortRange,
                time::realtime_timespec(),
                Weak::new(),
                Weak::new(),
            );
            let private = crate::net::namespace::NetNs::new(0, Some(Arc::new("10.0.2.100:7".parse().unwrap())))
                .map_err(|_| "namespace")?;
            p.install_net_namespace(private.clone());
            kassert_eq!(inode.write_at(0, b"42000 42005"), Ok(11));
            kassert_eq!(private.stack().local_port_range(), (42000, 42005));
            kassert_eq!(boot.stack().local_port_range(), original);
            let mut out = [0; 32];
            let n = inode.read_at(0, &mut out).map_err(|_| "read")?;
            kassert!(&out[..n] == b"42000\t42005\n");
            p.install_net_namespace(boot);
            Ok(())
        })?
    }
);
