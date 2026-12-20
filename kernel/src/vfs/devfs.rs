//! The `/dev` namespace (`devfs`, `dev = 0:3`) with devices and directory mountpoints.
//!
//! A writable mount, as Linux's devtmpfs (`FileSystem::read_only` is
//! false, #301), whose names never change: lumen-vfs's own checks answer
//! first, as on any writable mount, and a namespace operation that reaches
//! devfs (create, unlink, mkdir, rename, ...) returns `-EROFS`
//! (`lumen_vfs::fixed_namespace_ops!`; a divergence: devtmpfs takes these
//! from root, and Linux never answers `-EROFS` on an `rw` mount), and so
//! does a metadata change on `/dev` or its mountpoint directories (a
//! divergence too: devtmpfs takes those). Unlike Linux devtmpfs, VFIO nodes
//! and TAP (`/dev/net/tun`) reject metadata changes with `-EROFS` and keep
//! their root-only permissions. Other character nodes take `chmod`,
//! `chown` and `utimensat` and keep the new mode, owner and times in
//! memory until reboot, as devtmpfs does, on any instance's node (#293).
//! `random` and `urandom` read from `crate::rng` and return `-EAGAIN` while
//! its pool has never been seeded (no RDRAND and no virtio-rng answer).

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use lumen_vfs::pseudo::fill_readdir;
use lumen_vfs::{
    AccessMode, AdvisoryLocks, DevId, DirEntry, FileSystem, Ino, InodeType, Metadata, PollGuard, PollMask, PollWaker,
    Pollable, SetTime, Timespec, VfsError, VfsInode, next_lock_id,
};

use crate::klog;
use crate::linux::process;
use crate::rng;
use crate::sync::{SleepMutex, SleepMutexGuard};
use crate::time;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DevKind {
    Root,
    Null,
    Zero,
    Full,
    Random,
    Urandom,
    Tty,
    Console,
    Ptmx,
    MountDir,
    Tun,
    Vfio(Option<usize>),
}

impl DevKind {
    const fn is_dir(self) -> bool {
        matches!(self, Self::Root | Self::MountDir)
    }

    const fn rdev(self) -> DevId {
        match self {
            Self::Root | Self::MountDir => DevId::makedev(0, 0),
            Self::Null => DevId::makedev(1, 3),
            Self::Zero => DevId::makedev(1, 5),
            Self::Full => DevId::makedev(1, 7),
            Self::Random => DevId::makedev(1, 8),
            Self::Urandom => DevId::makedev(1, 9),
            Self::Tty => DevId::makedev(5, 0),
            Self::Console => DevId::makedev(5, 1),
            Self::Ptmx => DevId::makedev(5, 2),
            Self::Tun => DevId::makedev(10, 200),
            Self::Vfio(None) => DevId::makedev(10, 196),
            Self::Vfio(Some(i)) => DevId::makedev(241, i as u32),
        }
    }

    const fn mode(self) -> u16 {
        match self {
            Self::Root | Self::MountDir => 0o755,
            Self::Console => 0o620,
            Self::Tun | Self::Vfio(_) => 0o600,
            Self::Full | Self::Null | Self::Zero | Self::Random | Self::Urandom | Self::Tty | Self::Ptmx => 0o666,
        }
    }
}

/// Pseudo-filesystem mounted at `/dev` (`0:3`).
pub struct Devfs {
    dev: DevId,
    root: Arc<DevfsInode>,
}

impl Devfs {
    pub fn new(dev: DevId) -> Arc<Self> {
        Self::selected(dev, None, false)
    }

    /// A new device view exposing only the names explicitly listed in nodes=.
    pub fn with_nodes(dev: DevId, data: &[u8]) -> Result<Arc<Self>, VfsError> {
        if data.is_empty() {
            return Ok(Self::new(dev));
        }
        let nodes = data.strip_prefix(b"nodes=").ok_or(VfsError::Inval)?;
        for node in nodes.split(|b| *b == b',') {
            if ![
                b"null".as_slice(),
                b"zero",
                b"full",
                b"random",
                b"urandom",
                b"tty",
                b"ptmx",
                b"pts",
                b"shm",
                b"console",
            ]
            .contains(&node)
            {
                return Err(VfsError::Inval);
            }
        }
        Ok(Self::selected(dev, Some(nodes), false))
    }

    pub(super) fn for_boot(has_bootfs: bool) -> Arc<Self> {
        Self::selected(DevId::DEVFS, None, has_bootfs)
    }

    fn selected(dev: DevId, selected: Option<&[u8]>, has_bootfs: bool) -> Arc<Self> {
        let now = time::realtime_timespec();
        let root = Arc::new_cyclic(|root_weak| {
            let make = |parent: &Weak<DevfsInode>, ino: u64, kind: DevKind| -> Arc<DevfsInode> {
                Arc::new_cyclic(|w| DevfsInode {
                    lock_id: next_lock_id(),
                    dev,
                    ino,
                    kind,
                    meta: SleepMutex::new(DevfsMeta::new(kind, now)),
                    self_weak: Weak::clone(w),
                    parent: Weak::clone(parent),
                    open_count: AtomicU32::new(0),
                    nodes: Vec::new(),
                    locks: SleepMutex::new(AdvisoryLocks::new()),
                })
            };
            let mk_dev = |ino, kind| make(root_weak, ino, kind);
            let mut entries = alloc::vec![
                ("console", mk_dev(7, DevKind::Console)),
                ("null", mk_dev(2, DevKind::Null)),
                ("full", mk_dev(11, DevKind::Full)),
                ("ptmx", mk_dev(8, DevKind::Ptmx)),
                ("pts", mk_dev(9, DevKind::MountDir)),
                ("random", mk_dev(4, DevKind::Random)),
                ("shm", mk_dev(10, DevKind::MountDir)),
                ("tty", mk_dev(6, DevKind::Tty)),
                ("urandom", mk_dev(5, DevKind::Urandom)),
                ("zero", mk_dev(3, DevKind::Zero)),
            ];
            entries.retain(|(name, _)| {
                selected.map_or(*name != "full", |list| list.split(|b| *b == b',').any(|n| n == name.as_bytes()))
            });
            if has_bootfs {
                entries.push(("boot", mk_dev(20, DevKind::MountDir)));
            }
            let groups = crate::pci::passthrough::groups();
            if selected.is_none()
                && groups.contains(&true)
                && !process::try_current_thread()
                    .is_some_and(|thread| thread.process().sandboxed.load(Ordering::Acquire))
            {
                let dir = Arc::new_cyclic(|weak| {
                    let mut nodes = Vec::new();
                    let names = ["noiommu-0", "noiommu-1", "noiommu-2", "noiommu-3"];
                    for (i, present) in groups.into_iter().enumerate() {
                        if present {
                            nodes.push((names[i], make(weak, 14 + i as u64, DevKind::Vfio(Some(i)))));
                        }
                    }
                    nodes.push(("vfio", make(weak, 13, DevKind::Vfio(None))));
                    DevfsInode {
                        lock_id: next_lock_id(),
                        dev,
                        ino: 12,
                        kind: DevKind::MountDir,
                        meta: SleepMutex::new(DevfsMeta::new(DevKind::MountDir, now)),
                        self_weak: weak.clone(),
                        parent: root_weak.clone(),
                        open_count: AtomicU32::new(0),
                        nodes,
                        locks: SleepMutex::new(AdvisoryLocks::new()),
                    }
                });
                entries.push(("vfio", dir));
            }
            if selected.is_none()
                && !process::try_current_thread().is_some_and(|t| t.process().sandboxed.load(Ordering::Acquire))
            {
                let dir = Arc::new_cyclic(|weak| DevfsInode {
                    lock_id: next_lock_id(),
                    dev,
                    ino: 18,
                    kind: DevKind::MountDir,
                    meta: SleepMutex::new(DevfsMeta::new(DevKind::MountDir, now)),
                    self_weak: weak.clone(),
                    parent: root_weak.clone(),
                    open_count: AtomicU32::new(0),
                    nodes: alloc::vec![("tun", make(weak, 19, DevKind::Tun))],
                    locks: SleepMutex::new(AdvisoryLocks::new()),
                });
                entries.push(("net", dir));
            }
            entries.sort_by_key(|(name, _)| *name);
            DevfsInode {
                lock_id: next_lock_id(),
                dev,
                ino: 1,
                kind: DevKind::Root,
                meta: SleepMutex::new(DevfsMeta::new(DevKind::Root, now)),
                self_weak: Weak::clone(root_weak),
                parent: Weak::clone(root_weak),
                open_count: AtomicU32::new(0),
                nodes: entries,
                locks: SleepMutex::new(AdvisoryLocks::new()),
            }
        });
        Arc::new(Self { dev, root })
    }
}

impl FileSystem for Devfs {
    fn statfs(&self) -> Result<lumen_vfs::fs::StatFs, VfsError> {
        Ok(lumen_vfs::fs::StatFs { magic: lumen_vfs::fs::StatFs::TMPFS, ..Default::default() })
    }

    fn dev_id(&self) -> DevId {
        self.dev
    }

    fn name(&self) -> &'static str {
        "devfs"
    }

    fn root_inode(&self) -> Arc<dyn VfsInode> {
        Arc::clone(&self.root) as Arc<dyn VfsInode>
    }

    fn sync(&self) -> Result<(), VfsError> {
        Ok(())
    }

    /// A writable mount, as every devtmpfs mount on Linux (#301): its nodes'
    /// setters decide what changes, and its names never do.
    fn read_only(&self) -> bool {
        false
    }
}

/// A node's mode, owner and times: fixed at boot, changed only by a
/// character node's setters (Lock 4, the inode's metadata lock, as
/// tmpfs's), kept in memory only.
struct DevfsMeta {
    mode: u16,
    uid: u32,
    gid: u32,
    atime: Timespec,
    mtime: Timespec,
    ctime: Timespec,
}

impl DevfsMeta {
    const fn new(kind: DevKind, now: Timespec) -> Self {
        Self { mode: kind.mode(), uid: 0, gid: 0, atime: now, mtime: now, ctime: now }
    }
}

pub struct DevfsInode {
    lock_id: u64,
    dev: DevId,
    ino: Ino,
    kind: DevKind,
    meta: SleepMutex<DevfsMeta>,
    self_weak: Weak<DevfsInode>,
    parent: Weak<DevfsInode>,
    open_count: AtomicU32,
    nodes: Vec<(&'static str, Arc<DevfsInode>)>,
    locks: SleepMutex<AdvisoryLocks>,
}

impl DevfsInode {
    /// The writable mount permits metadata changes to ordinary character
    /// devices. Directories, VFIO nodes and TAP stay fixed.
    fn changeable_meta(&self) -> Result<SleepMutexGuard<'_, DevfsMeta>, VfsError> {
        if self.kind.is_dir() || matches!(self.kind, DevKind::Tun | DevKind::Vfio(_)) {
            return Err(VfsError::RoFs);
        }
        Ok(self.meta.lock())
    }
}

pub(crate) fn tun_node(inode: &dyn VfsInode) -> bool {
    inode.as_any().and_then(|a| a.downcast_ref::<DevfsInode>()).is_some_and(|i| matches!(i.kind, DevKind::Tun))
}
pub(crate) fn vfio_node(inode: &dyn VfsInode) -> Option<Option<usize>> {
    match inode.as_any()?.downcast_ref::<DevfsInode>()?.kind {
        DevKind::Vfio(index) => Some(index),
        _ => None,
    }
}

pub(crate) enum TerminalOpen {
    Ptmx,
    Alias,
    Console,
}

pub(crate) fn terminal_open(inode: &dyn VfsInode) -> Option<TerminalOpen> {
    match inode.as_any()?.downcast_ref::<DevfsInode>()?.kind {
        DevKind::Ptmx => Some(TerminalOpen::Ptmx),
        DevKind::Tty => Some(TerminalOpen::Alias),
        DevKind::Console => Some(TerminalOpen::Console),
        _ => None,
    }
}

impl VfsInode for DevfsInode {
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
        self.ino
    }

    fn inode_type(&self) -> InodeType {
        if self.kind.is_dir() { InodeType::Dir } else { InodeType::CharDevice }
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

    fn is_tty(&self) -> bool {
        // A ptmx description keeps this inode and its opened mount; terminal
        // I/O must use the attached master endpoint, never read_at/write_at.
        matches!(self.kind, DevKind::Tty | DevKind::Console | DevKind::Ptmx)
    }

    fn stat(&self) -> Result<Metadata, VfsError> {
        let meta = self.meta.lock();
        Ok(Metadata {
            dev: self.dev,
            ino: self.ino,
            inode_type: self.inode_type(),
            mode: meta.mode,
            nlink: if self.kind.is_dir() { 2 } else { 1 },
            uid: meta.uid,
            gid: meta.gid,
            rdev: self.kind.rdev(),
            size: 0,
            blksize: 4096,
            blocks: 0,
            atime: meta.atime,
            mtime: meta.mtime,
            ctime: meta.ctime,
        })
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
        if !self.kind.is_dir() {
            return Err(VfsError::NotDir);
        }
        if name == b"." || name == b".." {
            let link = if name == b".." { &self.parent } else { &self.self_weak };
            return link.upgrade().map(|a| a as Arc<dyn VfsInode>).ok_or(VfsError::NoEnt);
        }
        self.nodes
            .iter()
            .find(|&&(n, _)| n.as_bytes() == name)
            .map(|(_, inode)| Arc::clone(inode) as Arc<dyn VfsInode>)
            .ok_or(VfsError::NoEnt)
    }

    lumen_vfs::fixed_namespace_ops!();

    fn readlink(&self) -> Result<Vec<u8>, VfsError> {
        Err(VfsError::Inval)
    }

    fn readdir(&self, cursor: u64, out: &mut Vec<DirEntry>, max_entries: usize) -> Result<(), VfsError> {
        if !self.kind.is_dir() {
            return Err(VfsError::NotDir);
        }
        // Each entry's key is its index: the names never change.
        let entries = [(self.ino, InodeType::Dir, "."), (1, InodeType::Dir, "..")]
            .into_iter()
            .chain(self.nodes.iter().map(|&(name, ref node)| (node.ino, node.inode_type(), name)));
        fill_readdir(out, cursor, max_entries, (0u64..).zip(entries));
        Ok(())
    }

    fn truncate(&self, _size: u64) -> Result<(), VfsError> {
        if self.kind.is_dir() { Err(VfsError::IsDir) } else { Err(VfsError::Inval) }
    }

    fn set_mode(&self, mode: u16) -> Result<(), VfsError> {
        let mut meta = self.changeable_meta()?;
        meta.mode = mode & 0o7777;
        meta.ctime = time::realtime_timespec();
        Ok(())
    }

    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), VfsError> {
        let creds = crate::vfs::cred::current();
        let mut meta = self.changeable_meta()?;
        let mode = creds.mode_after_chown(lumen_cred::File {
            uid: meta.uid,
            gid: meta.gid,
            mode: meta.mode,
            directory: self.inode_type() == InodeType::Dir,
        });
        if let Some(u) = uid {
            meta.uid = u;
        }
        if let Some(g) = gid {
            meta.gid = g;
        }
        // In the same hold (`VfsInode::set_owner`'s contract).
        meta.mode = mode;
        meta.ctime = time::realtime_timespec();
        Ok(())
    }

    fn set_times(&self, atime: SetTime, mtime: SetTime) -> Result<(), VfsError> {
        let mut meta = self.changeable_meta()?;
        let now = time::realtime_timespec();
        meta.atime = atime.resolve(meta.atime, now);
        meta.mtime = mtime.resolve(meta.mtime, now);
        meta.ctime = now;
        Ok(())
    }

    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        match self.kind {
            DevKind::Root | DevKind::MountDir => Err(VfsError::IsDir),
            DevKind::Tun | DevKind::Vfio(_) => Err(VfsError::Inval),
            DevKind::Ptmx => Err(VfsError::Io),
            DevKind::Null => Ok(0),
            DevKind::Full | DevKind::Zero => {
                buf.fill(0);
                Ok(buf.len())
            }
            DevKind::Random | DevKind::Urandom => {
                if buf.is_empty() {
                    return Ok(0);
                }
                match rng::fill(buf) {
                    Ok(()) => Ok(buf.len()),
                    Err(_) => Err(VfsError::Again),
                }
            }
            DevKind::Tty => match process::try_current_io() {
                Some(io) => process::read_console(&io, buf).map_err(|_| VfsError::Io),
                None => Err(VfsError::NoDev),
            },
            DevKind::Console => match process::try_current_io() {
                Some(io) => process::read_console(&io, buf).map_err(|_| VfsError::Io),
                None => Ok(0),
            },
        }
    }

    fn write_at(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        match self.kind {
            DevKind::Root | DevKind::MountDir => Err(VfsError::IsDir),
            DevKind::Tun | DevKind::Vfio(_) => Err(VfsError::Inval),
            DevKind::Ptmx => Err(VfsError::Io),
            DevKind::Null | DevKind::Zero | DevKind::Random | DevKind::Urandom => Ok(buf.len()),
            DevKind::Full => Err(VfsError::NoSpc),
            DevKind::Tty => match process::try_current_io() {
                Some(io) => {
                    process::write_console(&io, buf).map_err(|_| VfsError::Io)?;
                    Ok(buf.len())
                }
                None => Err(VfsError::NoDev),
            },
            DevKind::Console => match process::try_current_io() {
                Some(io) => {
                    process::write_console(&io, buf).map_err(|_| VfsError::Io)?;
                    Ok(buf.len())
                }
                None => {
                    klog::with_line_lock(|| {
                        let _ = klog::burst_held(buf);
                    });
                    Ok(buf.len())
                }
            },
        }
    }

    fn read_page(&self, _page_index: u64, _buf: &mut [u8; 4096]) -> Result<usize, VfsError> {
        Err(VfsError::Inval)
    }

    fn write_page(&self, _page_index: u64, _buf: &[u8]) -> Result<(), VfsError> {
        Err(VfsError::Inval)
    }

    fn sync(&self, _data_only: bool) -> Result<(), VfsError> {
        Ok(())
    }

    fn with_locks_mut(&self, f: &mut dyn FnMut(&mut AdvisoryLocks)) -> Result<(), VfsError> {
        let mut locks = self.locks.lock();
        f(&mut locks);
        Ok(())
    }

    fn pollable(&self) -> Option<&dyn Pollable> {
        match self.kind {
            DevKind::Console | DevKind::Tty | DevKind::Random => Some(self),
            _ => None,
        }
    }
}

fn random_poll_mask(seeded: bool) -> PollMask {
    if seeded { PollMask::IN | PollMask::RDNORM } else { PollMask::OUT | PollMask::WRNORM }
}

crate::ktest!(
    fn random_poll_masks_before_and_after_seeding() {
        crate::kassert_eq!(random_poll_mask(false), PollMask::OUT | PollMask::WRNORM);
        crate::kassert_eq!(random_poll_mask(true), PollMask::IN | PollMask::RDNORM);
        Ok(())
    }
);

impl Pollable for DevfsInode {
    fn poll(&self, mode: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        // Match `read_at`/`write_at` when called outside a registered Linux
        // process: `/dev/console` falls back to non-blocking EOF / `klog`
        // (same readiness as `Capture`), while `/dev/tty` has no controlling
        // console (`ENODEV`) and reports `POLLERR`.
        let io = match self.kind {
            DevKind::Random => {
                // Linux random_poll: independent of open mode. Subscribe to
                // the seeding wait queue before checking; the pool never drains.
                let (seeded, guard) = rng::poll_seeded(waker);
                return (random_poll_mask(seeded), guard);
            }
            DevKind::Console => process::try_current_io().unwrap_or(process::ConsoleIo::Capture),
            DevKind::Tty => match process::try_current_io() {
                Some(io) => io,
                None => return (PollMask::ERR, None),
            },
            _ => return (PollMask::ALWAYS_READY, None),
        };
        let readable = mode.can_read();
        let writable = mode.can_write();
        // Subscribe before reading readiness so an IRQ 4 arrival between
        // reading `stdin_ready` and the caller's wait still wakes the caller.
        let guard = if readable && matches!(io, process::ConsoleIo::Serial) {
            waker.map(|w| crate::serial_in::subscribe_poll(Arc::clone(w)))
        } else {
            None
        };
        let mut mask = PollMask::EMPTY;
        if writable {
            mask |= PollMask::OUT | PollMask::WRNORM;
        }
        if readable && process::stdin_ready(&io) {
            mask |= PollMask::IN | PollMask::RDNORM;
        }
        (mask, guard)
    }
}

crate::ktest!(
    fn watch_open_random_device() {
        use crate::linux::epoll::{EPOLL_EVENT_SIZE, decode_event, encode_event};
        use crate::linux::general;
        use crate::net::sock::ktest_support::syscall as call;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use lumen_epoll::{EPOLL_CTL_ADD, EPOLLIN, EPOLLOUT};
        use lumen_vfs::OpenFlags;

        // The ktest guest has virtio-rng; do not seed the real pool with
        // synthetic bytes merely to make a readiness test pass.
        kassert!(rng::is_seeded());
        let fs = Devfs::new(DevId::makedev(0, 547));
        let node = fs.root_inode().lookup(b"random").map_err(|_| "random")?;
        let pollable = node.pollable().ok_or("random must support epoll")?;
        for mode in [AccessMode::ReadOnly, AccessMode::WriteOnly, AccessMode::ReadWrite] {
            let (mask, _) = pollable.poll(mode, None);
            kassert_eq!(mask, PollMask::IN | PollMask::RDNORM);
        }
        kassert!(fs.root_inode().lookup(b"urandom").map_err(|_| "urandom")?.pollable().is_none());

        process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let file = process::open_kernel_file(b"/dev/random", OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK, 0)
                .map_err(|_| "open random")?;
            let fd = process::install_current_fd(file, false).map_err(|_| "install random")? as u64;
            let epfd = call(general::__NR_epoll_create1, [0; 6]);
            kassert!((epfd as i64) >= 0);
            let data = 0x547_abcd_1234_5678u64;
            let mut event: [u8; EPOLL_EVENT_SIZE] = encode_event(EPOLLIN | EPOLLOUT, data);
            copy_to_user(base, &event).map_err(|_| "write event")?;
            kassert_eq!(call(general::__NR_epoll_ctl, [epfd, u64::from(EPOLL_CTL_ADD), fd, base, 0, 0]), 0);
            // Level triggering persists after a read, and a seeded random
            // device does not report EPOLLOUT even when it was requested.
            for _ in 0..2 {
                kassert_eq!(call(general::__NR_epoll_wait, [epfd, base, 1, 0, 0, 0]), 1);
                copy_from_user(&mut event, base).map_err(|_| "read event")?;
                kassert_eq!(decode_event(&event), (EPOLLIN, data));
                kassert_eq!(call(general::__NR_read, [fd, base + 64, 32, 0, 0, 0]), 32);
            }
            kassert_eq!(call(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_epoll_wait, [epfd, base, 1, 0, 0, 0]), 0);
            kassert_eq!(call(general::__NR_close, [epfd, 0, 0, 0, 0, 0]), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn random_blocking_poll_and_select() {
        use crate::linux::general;
        use crate::net::sock::ktest_support::syscall as call;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::OpenFlags;

        kassert!(rng::is_seeded());
        process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let file = process::open_kernel_file(b"/dev/random", OpenFlags::O_RDONLY, 0).map_err(|_| "open random")?;
            let fd = process::install_current_fd(file, false).map_err(|_| "install random")? as u64;
            let readable = (PollMask::IN | PollMask::RDNORM).bits();
            let mut pollfd = [0u8; 8];
            pollfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
            pollfd[4..6].copy_from_slice(&readable.to_ne_bytes());
            // Nonzero/infinite waits force wait_ready's subscribing first pass.
            for (nr, timeout) in [(general::__NR_poll, 60_000), (general::__NR_ppoll, 0)] {
                copy_to_user(base, &pollfd).map_err(|_| "write pollfd")?;
                kassert_eq!(call(nr, [base, 1, timeout, 0, 0, 0]), 1);
                copy_from_user(&mut pollfd, base).map_err(|_| "read pollfd")?;
                kassert_eq!(u16::from_ne_bytes([pollfd[6], pollfd[7]]), readable);
            }
            kassert!(fd < 64);
            let bit = 1u64 << fd;
            for nr in [general::__NR_select, general::__NR_pselect6] {
                copy_to_user(base, &bit.to_ne_bytes()).map_err(|_| "write fdset")?;
                kassert_eq!(call(nr, [fd + 1, base, 0, 0, 0, 0]), 1);
                let mut set = [0u8; 8];
                copy_from_user(&mut set, base).map_err(|_| "read fdset")?;
                kassert_eq!(u64::from_ne_bytes(set), bit);
            }
            pollfd[4..6].copy_from_slice(&PollMask::OUT.bits().to_ne_bytes());
            pollfd[6..].fill(0);
            copy_to_user(base, &pollfd).map_err(|_| "write output pollfd")?;
            kassert_eq!(call(general::__NR_poll, [base, 1, 1, 0, 0, 0]), 0);
            copy_from_user(&mut pollfd, base).map_err(|_| "read output pollfd")?;
            kassert_eq!(u16::from_ne_bytes([pollfd[6], pollfd[7]]), 0);
            kassert_eq!(call(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn devfs_directory_mountpoints_are_fixed() {
        use crate::{kassert, kassert_eq};
        let fs = Devfs::new(DevId::makedev(0, 433));
        let root = fs.root_inode();
        let mut entries = Vec::new();
        root.readdir(0, &mut entries, 32).map_err(|_| "list /dev")?;
        let pts = root.lookup(b"pts").map_err(|_| "pts")?;
        let shm = root.lookup(b"shm").map_err(|_| "shm")?;
        kassert!(pts.ino() != shm.ino());
        for (name, node) in [(b"pts", pts), (b"shm", shm)] {
            let st = node.stat().map_err(|_| "stat mountpoint")?;
            kassert_eq!(st.nlink, 2);
            kassert_eq!((st.inode_type, st.mode, st.rdev), (InodeType::Dir, 0o755, DevId::makedev(0, 0)));
            kassert!(entries.iter().any(|e| e.name == name && e.ino == node.ino() && e.inode_type == InodeType::Dir));
            kassert_eq!(node.lookup(b"missing").err(), Some(VfsError::NoEnt));
            kassert_eq!(node.create(b"file", lumen_vfs::NewInode::root(0o600)).err(), Some(VfsError::RoFs));
            kassert_eq!(node.set_mode(0o777), Err(VfsError::RoFs));
            kassert_eq!(node.read_at(0, &mut [0]), Err(VfsError::IsDir));
            kassert_eq!(node.write_at(0, &[0]), Err(VfsError::IsDir));
            kassert_eq!(node.truncate(0), Err(VfsError::IsDir));
            let mut children = Vec::new();
            node.readdir(0, &mut children, 32).map_err(|_| "list mountpoint")?;
            kassert_eq!(children.len(), 2);
            kassert_eq!(children[0].name.as_slice(), b".");
            kassert_eq!(children[0].ino, node.ino());
            kassert_eq!(children[1].ino, root.ino());
            kassert!(Arc::ptr_eq(&node.lookup(b".").map_err(|_| "self")?, &node));
            kassert!(Arc::ptr_eq(&node.lookup(b"..").map_err(|_| "parent")?, &root));
            kassert_eq!(children[1].name.as_slice(), b"..");
        }
        Ok(())
    }
);

crate::ktest!(
    fn devfs_nodes_start_with_their_boot_metadata() {
        // A fresh instance (not `/dev`'s, whose nodes a `chmod` may have
        // changed): each node's Linux mode, number and type, owned by root.
        use crate::kassert_eq;
        let fs = Devfs::new(DevId::makedev(0, 134));
        let root = fs.root_inode();
        let st = root.stat().map_err(|_| "stat /")?;
        kassert_eq!((st.inode_type, st.mode, st.uid, st.gid), (InodeType::Dir, 0o755, 0, 0));
        for (name, maj, min, mode) in [
            ("null", 1, 3, 0o666),
            ("zero", 1, 5, 0o666),
            ("random", 1, 8, 0o666),
            ("urandom", 1, 9, 0o666),
            ("tty", 5, 0, 0o666),
            ("console", 5, 1, 0o620),
            ("ptmx", 5, 2, 0o666),
        ] {
            let node = root.lookup(name.as_bytes()).map_err(|_| "lookup")?.stat().map_err(|_| "stat")?;
            kassert_eq!(node.inode_type, InodeType::CharDevice);
            kassert_eq!((node.rdev, node.mode, node.uid, node.gid), (DevId::makedev(maj, min), mode, 0, 0));
        }
        // The root refuses a metadata change itself, whatever the caller
        // (`vfstest chmod` calls the setter without the syscalls' mount
        // check), and keeps its metadata.
        kassert_eq!(root.set_mode(0o700), Err(VfsError::RoFs));
        kassert_eq!(root.set_owner(Some(1), Some(1)), Err(VfsError::RoFs));
        kassert_eq!(root.set_times(SetTime::Now, SetTime::Now), Err(VfsError::RoFs));
        let after = root.stat().map_err(|_| "stat / after")?;
        kassert_eq!((after.mode, after.uid, after.gid), (0o755, 0, 0));
        kassert_eq!((after.mtime, after.ctime), (st.mtime, st.ctime));
        Ok(())
    }
);

crate::ktest!(
    fn mount_namespace_devfs_subset_and_full_device() {
        use crate::{kassert, kassert_eq};
        let fs = Devfs::with_nodes(DevId::makedev(0, 200000), b"nodes=null,zero,full,pts,ptmx").map_err(|_| "devfs")?;
        let root = fs.root_inode();
        kassert!(root.lookup(b"random").is_err());
        let full = root.lookup(b"full").map_err(|_| "full")?;
        kassert_eq!(full.stat().map_err(|_| "stat")?.rdev, DevId::makedev(1, 7));
        kassert_eq!(full.write_at(0, b"x"), Err(VfsError::NoSpc));
        let mut bytes = [1; 4];
        kassert_eq!(full.read_at(0, &mut bytes), Ok(4));
        kassert_eq!(bytes, [0; 4]);
        kassert_eq!(root.lookup(b"pts").map_err(|_| "pts")?.lookup(b"..").map_err(|_| "parent")?.ino(), root.ino());
        kassert!(Devfs::with_nodes(DevId::makedev(0, 200001), b"nodes=bogus").is_err());
        Ok(())
    }
);
