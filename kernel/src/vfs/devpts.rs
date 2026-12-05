//! The live PTY slave namespace, mounted at `/dev/pts` (device 0:5).
//!
//! Registry entries retain slaves until master close. Lookups bypass the VFS
//! caches, and old inode references never resolve to a newly allocated pair.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use lumen_vfs::{
    AccessMode, AdvisoryLocks, DevId, DirEntry, FileSystem, InodeType, Metadata, OpenFlags, PollGuard, PollMask,
    PollWaker, Pollable, SetTime, VfsError, VfsInode, next_lock_id,
};

use crate::linux::errno;
use crate::linux::process::{self, KernelFile};
use crate::sync::{SleepMutex, SpinLock};
use crate::tty::Tty;

pub const PTY_MAX: usize = 256;
static SLAVES: SpinLock<[Option<Arc<PtyInode>>; PTY_MAX]> = SpinLock::new([const { None }; PTY_MAX]);
static NEXT_INO: AtomicU64 = AtomicU64::new(2);

pub struct Devpts {
    root: Arc<PtyInode>,
}

impl Devpts {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { root: PtyInode::new(None, 1) })
    }
}

impl FileSystem for Devpts {
    fn dev_id(&self) -> DevId {
        DevId::DEVPTS
    }
    fn name(&self) -> &'static str {
        "devpts"
    }
    fn root_inode(&self) -> Arc<dyn VfsInode> {
        self.root.clone()
    }
    fn read_only(&self) -> bool {
        false
    }
    fn sync(&self) -> Result<(), VfsError> {
        Ok(())
    }
    fn statfs(&self) -> Result<lumen_vfs::fs::StatFs, VfsError> {
        Ok(lumen_vfs::fs::StatFs { magic: 0x1cd1, ..Default::default() })
    }
}

/// An endpoint's single open-description lifetime (dup and fork share it).
pub struct TtyEnd {
    pub(crate) tty: Arc<Tty>,
    pub(crate) master: bool,
    live: AtomicBool,
}

impl TtyEnd {
    fn new(tty: Arc<Tty>, master: bool) -> Self {
        Self { tty, master, live: AtomicBool::new(true) }
    }
    /// Release after the last descriptor and in-flight I/O reference, in thread context.
    pub(crate) fn release(&self) {
        if self.live.swap(false, Ordering::AcqRel) {
            self.tty.close(self.master);
        }
    }
    pub(crate) fn read(&self, addr: u64, count: u64, nonblock: bool) -> Result<u64, u32> {
        self.tty.read(self.master, addr, count, nonblock)
    }
    pub(crate) fn write_kernel(&self, bytes: &[u8], nonblock: bool) -> Result<u64, u32> {
        self.tty.write_kernel(self.master, bytes, nonblock)
    }

    pub(crate) fn write(&self, addr: u64, count: u64, nonblock: bool) -> Result<u64, u32> {
        self.tty.write(self.master, addr, count, nonblock)
    }
    pub(crate) fn ioctl(&self, cmd: u32, arg: u64, readable: bool) -> Result<u64, u32> {
        self.tty.ioctl(self.master, cmd, arg, readable)
    }
}

impl Drop for TtyEnd {
    fn drop(&mut self) {
        self.release();
    }
}

/// Perform terminal-specific open work after ordinary VFS and flag checks.
pub(crate) fn open(mut file: KernelFile, flags: OpenFlags) -> Result<KernelFile, u32> {
    if flags.is_path() {
        return Ok(file);
    }
    let kind = super::devfs::terminal_open(file.inode().as_ref());
    let (tty, master) = match kind {
        Some(super::devfs::TerminalOpen::Ptmx) => (allocate_master()?, true),
        Some(super::devfs::TerminalOpen::Alias) => {
            let tty = process::current_process().controlling_tty().ok_or(errno::ENXIO)?;
            if tty.is_console() {
                return console_file(file, tty);
            }
            slave_present(&tty)?;
            (tty, false)
        }
        Some(super::devfs::TerminalOpen::Console) => {
            let Some(io) = process::try_current_io() else {
                return Ok(file);
            };
            // A PTY session has no physical console; reject `/dev/console`
            // with ENXIO instead of silently dropping writes or returning EOF.
            if matches!(io, process::ConsoleIo::Pty(_)) {
                return Err(errno::ENXIO);
            }
            let Some(tty) = crate::tty::console(&io) else {
                return Ok(file);
            };
            return console_file(file, tty);
        }
        None => {
            let Some(node) = file.inode().as_any().and_then(|any| any.downcast_ref::<PtyInode>()) else {
                return Ok(file);
            };
            let Some(tty) = node.tty.as_ref() else { return Ok(file) };
            (Arc::clone(tty), false)
        }
    };
    if !master {
        tty.open_slave(flags.bits() & crate::linux::general::O_NOCTTY == 0 && file.access_mode().can_read())?;
    }
    let end = TtyEnd::new(tty, master);
    file.attach_tty_end(end);
    Ok(file)
}

/// Bind a console description to its terminal without acquiring a controlling tty.
pub(crate) fn console_file(mut file: KernelFile, tty: Arc<Tty>) -> Result<KernelFile, u32> {
    tty.open_slave(false)?;
    file.attach_tty_end(TtyEnd::new(tty, false));
    Ok(file)
}

/// Refuse a controlling-terminal alias whose PTY registry entry has gone.
fn slave_present(tty: &Arc<Tty>) -> Result<(), u32> {
    if SLAVES.lock()[tty.number as usize]
        .as_ref()
        .is_some_and(|node| node.tty.as_ref().is_some_and(|held| Arc::ptr_eq(held, tty)))
    {
        Ok(())
    } else {
        Err(errno::ENXIO)
    }
}

/// Open one ordinary `TtyEnd` slave description for `tty` (path `/dev/pts/<n>`)
/// on behalf of a kernel-spawned PTY session leader, before the slave is
/// unlocked and without acquiring a controlling tty (the leader acquires it
/// explicitly via `Tty::acquire_leader` and then unlocks the slave).
pub(crate) fn pty_slave_file(tty: &Arc<Tty>, flags: OpenFlags) -> Result<KernelFile, u32> {
    tty.open_slave_kernel()?;
    let path: Arc<[u8]> = alloc::format!("/dev/pts/{}", tty.number).into_bytes().into();
    let end = TtyEnd::new(Arc::clone(tty), false);
    let root = super::namespace::initial().and_then(|ns| ns.root()).map_err(VfsError::to_errno)?;
    let mut file = process::open_kernel_file_at(&root, &path, flags.bits(), 0).map_err(VfsError::to_errno)?;
    if !file
        .inode()
        .as_any()
        .and_then(|any| any.downcast_ref::<PtyInode>())
        .and_then(|node| node.tty.as_ref())
        .is_some_and(|actual| Arc::ptr_eq(actual, tty))
    {
        return Err(errno::EIO);
    }
    file.attach_tty_end(end);
    Ok(file)
}

/// Allocate a fresh locked PTY pair and register its slave under `/dev/pts/<n>`,
/// returning only the shared [`Tty`] for kernel-owned masters (e.g. PTY windows).
pub(crate) fn allocate_pty() -> Result<Arc<Tty>, u32> {
    allocate_master()
}

fn allocate_master() -> Result<Arc<Tty>, u32> {
    let owner = super::cred::current().uids().fs;
    let mut slots = SLAVES.lock();
    let number = slots.iter().position(Option::is_none).ok_or(errno::ENOSPC)?;
    let tty = Tty::new(number as u32)?;
    let ino = NEXT_INO.fetch_add(1, Ordering::Relaxed);
    let slave = PtyInode::new_owned(Some(Arc::clone(&tty)), ino, owner, 5);
    slots[number] = Some(slave.clone());
    drop(slots);
    Ok(tty)
}

pub(crate) fn remove(tty: &Tty) {
    let removed = {
        let mut slots = SLAVES.lock();
        let slot = &mut slots[tty.number as usize];
        if slot.as_ref().is_some_and(|node| node.tty.as_ref().is_some_and(|held| core::ptr::eq(held.as_ref(), tty))) {
            slot.take()
        } else {
            None
        }
    };
    drop(removed);
}

struct PtyInode {
    tty: Option<Arc<Tty>>,
    ino: u64,
    lock_id: u64,
    opens: AtomicU32,
    meta: SleepMutex<Metadata>,
    locks: SleepMutex<AdvisoryLocks>,
    myself: Weak<Self>,
}

impl PtyInode {
    fn new(tty: Option<Arc<Tty>>, ino: u64) -> Arc<Self> {
        Self::new_owned(tty, ino, 0, 0)
    }
    fn new_owned(tty: Option<Arc<Tty>>, ino: u64, uid: u32, gid: u32) -> Arc<Self> {
        let dir = tty.is_none();
        let now = crate::time::realtime_timespec();
        let rdev = tty.as_ref().map_or(DevId::makedev(0, 0), |tty| DevId::makedev(136, tty.number));
        Arc::new_cyclic(|myself| Self {
            tty,
            ino,
            lock_id: next_lock_id(),
            opens: AtomicU32::new(0),
            myself: myself.clone(),
            locks: SleepMutex::new(AdvisoryLocks::new()),
            meta: SleepMutex::new(Metadata {
                dev: DevId::DEVPTS,
                ino,
                inode_type: if dir { InodeType::Dir } else { InodeType::CharDevice },
                mode: if dir { 0o755 } else { 0o620 },
                nlink: if dir { 2 } else { 1 },
                uid,
                gid,
                rdev,
                size: 0,
                blksize: 4096,
                blocks: 0,
                atime: now,
                mtime: now,
                ctime: now,
            }),
        })
    }
}

impl VfsInode for PtyInode {
    fn lock_id(&self) -> u64 {
        self.lock_id
    }
    fn dev_id(&self) -> DevId {
        DevId::DEVPTS
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_type(&self) -> InodeType {
        if self.tty.is_none() { InodeType::Dir } else { InodeType::CharDevice }
    }
    fn open_count(&self) -> u32 {
        self.opens.load(Ordering::Acquire)
    }
    fn inc_open_count(&self) {
        self.opens.fetch_add(1, Ordering::AcqRel);
    }
    fn dec_open_count(&self) -> u32 {
        self.opens.fetch_sub(1, Ordering::AcqRel) - 1
    }
    fn cacheable(&self) -> bool {
        false
    }
    fn is_tty(&self) -> bool {
        self.tty.is_some()
    }
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
    fn stat(&self) -> Result<Metadata, VfsError> {
        Ok(*self.meta.lock())
    }
    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
        if self.tty.is_some() {
            return Err(VfsError::NotDir);
        }
        if name == b"." || name == b".." {
            return self.myself.upgrade().map(|node| node as Arc<dyn VfsInode>).ok_or(VfsError::NoEnt);
        }
        let number = lumen_vfs::procfs::parse_canonical_u32(name)
            .filter(|&number| number < PTY_MAX as u32)
            .ok_or(VfsError::NoEnt)? as usize;
        SLAVES.lock()[number].as_ref().map(|node| Arc::clone(node) as Arc<dyn VfsInode>).ok_or(VfsError::NoEnt)
    }
    lumen_vfs::fixed_namespace_ops!();
    fn readlink(&self) -> Result<Vec<u8>, VfsError> {
        Err(VfsError::Inval)
    }
    fn readdir(&self, cursor: u64, out: &mut Vec<DirEntry>, max_entries: usize) -> Result<(), VfsError> {
        if self.tty.is_some() {
            return Err(VfsError::NotDir);
        }
        let mut entries = alloc::vec![
            (0, (1, InodeType::Dir, alloc::string::String::from("."))),
            (1, (1, InodeType::Dir, alloc::string::String::from("..")))
        ];
        {
            let slots = SLAVES.lock();
            for (number, slot) in slots.iter().enumerate() {
                if let Some(node) = slot {
                    entries.push((number as u64 + 2, (node.ino, InodeType::CharDevice, alloc::format!("{number}"))));
                }
            }
        }
        lumen_vfs::pseudo::fill_readdir(
            out,
            cursor,
            max_entries,
            entries.iter().map(|(key, (ino, kind, name))| (*key, (*ino, *kind, name.as_str()))),
        );
        Ok(())
    }
    fn truncate(&self, _: u64) -> Result<(), VfsError> {
        Err(VfsError::Inval)
    }
    fn set_mode(&self, mode: u16) -> Result<(), VfsError> {
        let mut meta = self.meta.lock();
        meta.mode = mode & 0o7777;
        meta.ctime = crate::time::realtime_timespec();
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), VfsError> {
        let creds = crate::vfs::cred::current();
        let mut meta = self.meta.lock();
        let mode = creds.mode_after_chown(lumen_cred::File {
            uid: meta.uid,
            gid: meta.gid,
            mode: meta.mode,
            directory: meta.inode_type == InodeType::Dir,
        });
        if let Some(uid) = uid {
            meta.uid = uid;
        }
        if let Some(gid) = gid {
            meta.gid = gid;
        }
        meta.mode = mode;
        meta.ctime = crate::time::realtime_timespec();
        Ok(())
    }
    fn set_times(&self, atime: SetTime, mtime: SetTime) -> Result<(), VfsError> {
        let mut meta = self.meta.lock();
        let now = crate::time::realtime_timespec();
        meta.atime = atime.resolve(meta.atime, now);
        meta.mtime = mtime.resolve(meta.mtime, now);
        meta.ctime = now;
        Ok(())
    }
    fn read_at(&self, _: u64, _: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::Io)
    }
    fn write_at(&self, _: u64, _: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::Io)
    }
    fn read_page(&self, _: u64, _: &mut [u8; 4096]) -> Result<usize, VfsError> {
        Err(VfsError::Inval)
    }
    fn write_page(&self, _: u64, _: &[u8]) -> Result<(), VfsError> {
        Err(VfsError::Inval)
    }
    fn sync(&self, _: bool) -> Result<(), VfsError> {
        Ok(())
    }
    fn with_locks_mut(&self, f: &mut dyn FnMut(&mut AdvisoryLocks)) -> Result<(), VfsError> {
        f(&mut self.locks.lock());
        Ok(())
    }
    fn pollable(&self) -> Option<&dyn Pollable> {
        self.tty.as_ref().map(|_| self as &dyn Pollable)
    }
}

impl Pollable for PtyInode {
    fn poll(&self, mode: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        self.tty.as_ref().expect("terminal inode").poll(false, mode, waker)
    }
}

#[cfg(feature = "ktest")]
fn test_open(path: &[u8], flags: u32) -> Result<KernelFile, u32> {
    let file = process::open_kernel_file(path, flags, 0).map_err(|e| e.to_errno())?;
    open(file, OpenFlags::from_bits(flags))
}

crate::ktest!(
    fn devpts_numbers_and_end_lifetimes() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| -> crate::ktest::TestResult {
            let flags = OpenFlags::O_RDWR | crate::linux::general::O_NOCTTY;
            let mut masters = Vec::new();
            for number in 0..PTY_MAX {
                let master = test_open(b"/dev/ptmx", flags).map_err(|_| "allocate master")?;
                kassert_eq!(master.tty().ok_or("master endpoint")?.tty.number, number as u32);
                masters.push(Some(master));
            }
            kassert_eq!(test_open(b"/dev/ptmx", flags).err(), Some(errno::ENOSPC));
            let root = Devpts::new().root_inode();
            for name in [b"".as_slice(), b"00", b"037", b"+37", b"-1", b"256", b"4294967296", b"\xff"] {
                kassert_eq!(root.lookup(name).err(), Some(VfsError::NoEnt));
            }
            kassert!(root.lookup(b"0").is_ok());
            kassert!(root.lookup(b"255").is_ok());
            let old = root.lookup(b"37").map_err(|_| "old slave")?;
            let old_ino = old.ino();
            drop(masters[37].take());
            kassert_eq!(root.lookup(b"37").err(), Some(VfsError::NoEnt));
            let replacement = test_open(b"/dev/ptmx", flags).map_err(|_| "reuse number")?;
            kassert_eq!(replacement.tty().ok_or("replacement endpoint")?.tty.number, 37);
            kassert!(root.lookup(b"37").map_err(|_| "new slave")?.ino() != old_ino);
            drop(replacement);
            drop(masters);

            let master = test_open(b"/dev/ptmx", flags).map_err(|_| "master")?;
            let reopened = KernelFile::new_unchecked_flags(
                master.inode().clone(),
                master.path.clone(),
                OpenFlags::from_bits(flags),
            )
            .map_err(|_| "reopen inode")?;
            let reopened = open(reopened, OpenFlags::from_bits(flags)).map_err(|_| "reopen master")?;
            kassert_eq!(reopened.tty().ok_or("reopened endpoint")?.tty.number, 1);
            drop(reopened);
            let base = process::KTEST_USER_VA;
            crate::user::copy_to_user(base, &0i32.to_ne_bytes()).map_err(|_| "unlock arg")?;
            master
                .tty()
                .ok_or("master endpoint")?
                .ioctl(crate::linux::ioctl::TIOCSPTLCK, base, true)
                .map_err(|_| "unlock")?;
            let slave = test_open(b"/dev/pts/0", flags).map_err(|_| "slave")?;
            let tty = slave.tty().ok_or("slave endpoint")?.tty.clone();
            process::insert_current_fd(3, master).map_err(|_| "install master")?;
            process::insert_current_fd(4, slave).map_err(|_| "install slave")?;
            let observer = process::current_file(3).ok_or("observer")?;
            let active_io = process::current_io_file(3).ok_or("io reference")?;
            process::close_current_fd(3).map_err(|_| "close master fd")?;
            kassert!(!tty.poll(false, AccessMode::ReadOnly, None).0.intersects(PollMask::HUP));
            kassert!(root.lookup(b"0").is_ok());
            drop(active_io);
            // A procfs-style Arc observer must not defer the last close.
            kassert!(tty.poll(false, AccessMode::ReadOnly, None).0.intersects(PollMask::HUP));
            kassert_eq!(root.lookup(b"0").err(), Some(VfsError::NoEnt));
            drop(observer);
            process::close_current_fd(4).map_err(|_| "close slave")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ptmx_mounted_description_routes_read_and_readv_to_master() {
        use crate::linux::{general, ioctl};
        use crate::net::sock::ktest_support::{neg, syscall as call};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};

        process::in_test_process(|_| -> crate::ktest::TestResult {
            let flags = general::O_RDWR | general::O_NOCTTY | general::O_NONBLOCK;
            let file = process::open_kernel_file(b"/dev/ptmx", flags, 0).map_err(|_| "ptmx path")?;
            let location = file.open_guard().path().ok_or("ptmx mount")?;
            let master = open(file, OpenFlags::from_bits(flags)).map_err(|_| "ptmx open")?;
            kassert_eq!(master.open_guard().path(), Some(location));
            let tty = master.tty().ok_or("master endpoint")?.tty.clone();
            let slave_path = alloc::format!("/dev/pts/{}", tty.number);
            let master = process::install_current_fd(master, false).map_err(|_| "master fd")? as u64;
            let base = process::KTEST_USER_VA;
            kassert_eq!(test_open(slave_path.as_bytes(), flags).err(), Some(errno::EIO));
            kassert_eq!(tty.slave_opens(), 0);
            kassert_eq!(call(general::__NR_read, [master, base, 1, 0, 0, 0]), neg(errno::EAGAIN));
            kassert!(!tty.poll(true, AccessMode::ReadWrite, None).0.intersects(PollMask::IN | PollMask::HUP));
            kassert_eq!(call(general::__NR_lseek, [master, 0, 0, 0, 0, 0]), neg(errno::ESPIPE));
            kassert_eq!(call(general::__NR_pread64, [master, base, 1, 0, 0, 0]), neg(errno::ESPIPE));

            copy_to_user(base, &0i32.to_ne_bytes()).map_err(|_| "unlock arg")?;
            kassert_eq!(call(general::__NR_ioctl, [master, u64::from(ioctl::TIOCSPTLCK), base, 0, 0, 0]), 0);
            let slave = test_open(slave_path.as_bytes(), flags).map_err(|_| "slave open")?;
            let slave = process::install_current_fd(slave, false).map_err(|_| "slave fd")? as u64;
            kassert_eq!(tty.slave_opens(), 1);
            copy_to_user(base, b"abcdefgh").map_err(|_| "payload")?;
            kassert_eq!(call(general::__NR_write, [slave, base, 8, 0, 0, 0]), 8);
            let iovs = [base, 4, base + 4, 4].map(u64::to_ne_bytes).concat();
            copy_to_user(base + 64, &iovs).map_err(|_| "iovecs")?;
            copy_to_user(base, &[0; 8]).map_err(|_| "clear output")?;
            // TTY readv consumes the first nonempty span, not every span as a file would.
            kassert_eq!(call(general::__NR_readv, [master, base + 64, 2, 0, 0, 0]), 4);
            kassert_eq!(call(general::__NR_read, [master, base + 4, 4, 0, 0, 0]), 4);
            let mut received = [0; 8];
            copy_from_user(&mut received, base).map_err(|_| "read output")?;
            kassert_eq!(&received, b"abcdefgh");
            kassert_eq!(call(general::__NR_close, [slave, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(tty.slave_opens(), 0);
            kassert!(tty.poll(true, AccessMode::ReadWrite, None).0.intersects(PollMask::HUP));
            kassert_eq!(call(general::__NR_read, [master, base, 1, 0, 0, 0]), neg(errno::EIO));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ptmx_master_reads_sendfile_payload_from_slave() {
        use crate::kassert_eq;
        use crate::linux::{general, ioctl};
        use crate::net::sock::ktest_support::syscall as call;
        use crate::user::{copy_from_user, copy_to_user};

        process::in_test_process(|_| -> crate::ktest::TestResult {
            let flags = general::O_RDWR | general::O_NOCTTY | general::O_NONBLOCK;
            let master = test_open(b"/dev/ptmx", flags).map_err(|_| "master open")?;
            let slave_path = alloc::format!("/dev/pts/{}", master.tty().ok_or("master endpoint")?.tty.number);
            let master = process::install_current_fd(master, false).map_err(|_| "master fd")? as u64;
            let base = process::KTEST_USER_VA;
            copy_to_user(base, &0i32.to_ne_bytes()).map_err(|_| "unlock arg")?;
            kassert_eq!(call(general::__NR_ioctl, [master, u64::from(ioctl::TIOCSPTLCK), base, 0, 0, 0]), 0);
            let slave = test_open(slave_path.as_bytes(), flags).map_err(|_| "slave open")?;
            let slave = process::install_current_fd(slave, false).map_err(|_| "slave fd")? as u64;
            copy_to_user(base, b"ptmx-sendfile\0").map_err(|_| "memfd name")?;
            let input = call(general::__NR_memfd_create, [base, 0, 0, 0, 0, 0]);
            crate::kassert!((input as i64) >= 0);
            copy_to_user(base, b"abcdefghij").map_err(|_| "payload")?;
            kassert_eq!(call(general::__NR_write, [input, base, 10, 0, 0, 0]), 10);
            copy_to_user(base + 64, &0u64.to_ne_bytes()).map_err(|_| "source offset")?;
            kassert_eq!(call(general::__NR_sendfile, [slave, input, base + 64, 10, 0, 0]), 10);
            copy_to_user(base, &[0; 10]).map_err(|_| "clear output")?;
            kassert_eq!(call(general::__NR_read, [master, base, 10, 0, 0, 0]), 10);
            let mut received = [0; 10];
            copy_from_user(&mut received, base).map_err(|_| "read output")?;
            kassert_eq!(&received, b"abcdefghij");
            let mut offset = [0; 8];
            copy_from_user(&mut offset, base + 64).map_err(|_| "read offset")?;
            kassert_eq!(u64::from_ne_bytes(offset), 10);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn pty_kernel_slave_uses_initial_root_and_checks_reused_number() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let flags = OpenFlags::from_bits(OpenFlags::O_RDWR | crate::linux::general::O_NOCTTY);
            let master = test_open(b"/dev/ptmx", flags.bits()).map_err(|_| "master")?;
            let tty = master.tty().ok_or("master tty")?.tty.clone();
            let process = process::current_process();
            let root = process.fs_paths().ok_or("root")?.0;
            let tmp = lumen_vfs::namespace::resolve::resolve_path(
                &super::lookup(),
                &root,
                &root,
                b"/tmp",
                Default::default(),
            )
            .map_err(|_| "tmp")?;
            process.change_root(tmp).map_err(|_| "chroot")?;
            let slave = pty_slave_file(&tty, flags);
            process.change_root(root).map_err(|_| "restore root")?;
            let slave = slave.map_err(|_| "initial-root slave")?;
            kassert!(Arc::ptr_eq(&slave.tty().ok_or("slave tty")?.tty, &tty));
            drop(slave);
            remove(&tty);
            let replacement = test_open(b"/dev/ptmx", flags.bits()).map_err(|_| "replacement")?;
            kassert_eq!(replacement.tty().ok_or("replacement tty")?.tty.number, tty.number);
            kassert_eq!(pty_slave_file(&tty, flags).err(), Some(errno::EIO));
            kassert_eq!(tty.slave_opens(), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn dev_tty_alias_refuses_removed_slave_registry_entry() {
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let flags = OpenFlags::O_RDWR | crate::linux::general::O_NOCTTY;
            let master = test_open(b"/dev/ptmx", flags).map_err(|_| "master")?;
            let tty = master.tty().ok_or("endpoint")?.tty.clone();
            let base = process::KTEST_USER_VA;
            crate::user::copy_to_user(base, &0i32.to_ne_bytes()).map_err(|_| "unlock arg")?;
            tty.ioctl(true, crate::linux::ioctl::TIOCSPTLCK, base, true).map_err(|_| "unlock")?;
            tty.ioctl(false, crate::linux::ioctl::TIOCSCTTY, 0, true).map_err(|_| "controlling tty")?;
            let alias = test_open(b"/dev/tty", flags).map_err(|_| "live alias")?;
            drop(alias);
            // Model registry removal before the controlling-tty reference is cleared.
            remove(&tty);
            kassert_eq!(test_open(b"/dev/tty", flags).err(), Some(errno::ENXIO));
            Ok(())
        })?
    }
);
