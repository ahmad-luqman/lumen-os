//! Memory: `mmap` (anonymous, M6; of a file descriptor, #255), `mprotect`,
//! `munmap`, `brk` (M6), `msync` (#255), and M10 remapping, advice and locks.
//!
//! **`mmap` of a descriptor** checks what Linux's `ksys_mmap_pgoff` and
//! `do_mmap` check, mostly in their order (placement apart, below): the
//! offset page-aligned (`EINVAL`), the descriptor open and not `O_PATH`
//! (`EBADF`), no `MAP_HUGETLB` (`EINVAL`: no file is on hugetlbfs), a
//! non-zero length (`EINVAL`) whose page rounding fits (`ENOMEM`), an end
//! in the file the inode can have (`EOVERFLOW`: at most `i64::MAX`, the
//! largest `loff_t`, for a regular file, below 2^64 otherwise, Linux's
//! `ULONG_MAX` for a character device: `file_mmap_ok`), then
//! the type in `flags & MAP_TYPE`:
//! - `MAP_SHARED`: flags Linux doesn't know are ignored;
//!   `MAP_SHARED_VALIDATE` refuses them (`EOPNOTSUPP`), and `MAP_SYNC` and
//!   `MAP_FIXED_NOREPLACE` with them (Linux's `LEGACY_MAP_MASK` holds
//!   neither; no file here is on DAX). Either way `PROT_WRITE` needs the
//!   descriptor open for writing (`EACCES`), which is also what lets a
//!   later `mprotect` add it (`VM_MAYWRITE`: `O_RDWR`, recorded from the
//!   description itself by `user_vm::MappedFile::of`), on a volume still
//!   writable (an `ext4` one errored read-only since the open, #349:
//!   `EROFS` for `PROT_WRITE`, and no `VM_MAYWRITE`);
//! - `MAP_PRIVATE`: copy-on-write, writable whatever the descriptor's mode;
//! - anything else: `EINVAL`.
//!
//! Then the descriptor must be open for reading (`EACCES`), the file must
//! have pages to map (`ENODEV`), and `MAP_GROWSDOWN` is `EINVAL`. What maps:
//! a regular `ext4` or `tmpfs` file, or `/dev/zero` (any character device
//! numbered 1:5, as Linux's `mmap_zero` is that device's; its `stat` error,
//! if any, returned), which maps anonymous memory as `MAP_ANONYMOUS` would,
//! shared or private as asked. Directories, the console, `/dev/null` and
//! the rest are `ENODEV`. The advisory flags (`MAP_DENYWRITE`,
//! `MAP_EXECUTABLE`, `MAP_NORESERVE`, `MAP_POPULATE`, `MAP_NONBLOCK`,
//! `MAP_STACK`, `MAP_UNINITIALIZED`) are taken and ignored.
//! Placement (`MAP_FIXED`, `MAP_FIXED_NOREPLACE`, a hint) is the anonymous
//! path's (`user_vm::map_place`). The mapping holds its own open reference
//! on the file, so it outlives the descriptor's `close` and the name's
//! `unlink`.
//!
//! `MAP_LOCKED` and MCL_FUTURE mark ordinary new VMAs LOCKED. CAP_IPC_LOCK
//! bypasses the memlock limit. Otherwise mlock checks the requested range
//! less existing locks and MCL_CURRENT checks total VM, including device
//! pages. The lock operations then skip device VMAs, which never add to VmLck.
//! MS_INVALIDATE returns EBUSY for a LOCKED VMA.
//!
//! Device advice follows VM_IO | VM_PFNMAP. DONTFORK and DONTDUMP are
//! allowed. DOFORK, DODUMP, COLD, PAGEOUT, POPULATE_READ, POPULATE_WRITE
//! and discarding advice (including DONTNEED_LOCKED) return EINVAL.
//! Advice 18/19 is rejected below.
//!
//! **Not as Linux:**
//! - Eager device mmap prepares page tables before replacing a fixed
//!   target. Table ENOMEM preserves that target where Linux can lose it.
//! - mprotect validates the full range in VMA order before changing it.
//!   Linux can change earlier VMAs before a later failure.
//! - Device `mremap` returns `EINVAL` even at the same size, which Linux accepts.
//! - Shared BAR futexes use the device object ID and byte offset. Linux
//!   rejects shared futexes on VFIO's `VM_PFNMAP` BAR mappings.
//! - MADV_DONTNEED/DONTNEED_LOCKED preserve pages in executable/interpreter
//!   image ranges, as does the advisory MADV_FREE. ELF loading copies file
//!   bytes into anonymous pages without refaultable backing: discarding them
//!   would zero text/data. Dirtied .data is therefore not reverted to the file
//!   contents; the partial .bss tail on an image page is preserved too.
//! - MREMAP_DONTUNMAP and MADV_WIPEONFORK/KEEPONFORK return EINVAL;
//!   WIPEONFORK needs a distinct inherited zero-page policy, deferred here.
//! - MLOCK_ONFAULT skips population checks; MCL_ONFAULT is accepted. Locks are VMA
//!   accounting only: mlock does not populate; PROT_NONE remains locked
//!   but returns ENOMEM unless MLOCK_ONFAULT was requested. There is no swap/reclaim policy yet.
//! - MADV_REMOVE on ext4 returns EOPNOTSUPP; tmpfs/shmem hole punching works.
//! - Placement's errors (`MAP_FIXED_NOREPLACE`'s `EEXIST`, no room's
//!   `ENOMEM`) come after every check above; Linux finds the address (in
//!   `get_unmapped_area`) before `EOVERFLOW`, the map type and every check
//!   after it.
//! - `MAP_32BIT` and `MAP_ABOVE4G` are taken and ignored: the mapping is
//!   placed as without them.
//! - A shared `/dev/zero` mapping uses an unnamed shared-anonymous object:
//!   its maps line is an unnamed `s` one (Linux names it `/dev/zero (deleted)`),
//!   and one made through a read-only descriptor can later be made
//!   writable with `mprotect` (Linux refuses, `EACCES`): anonymous VMAs
//!   carry no `may_write`. This is no longer harmless: `fork_copy` shares
//!   the anonymous pages, so the upgrade allows writes visible to the child.
//! - `/proc/<pid>/maps`' file columns differ in a few ways, each listed
//!   on `user_vm::KeptFile` (a file mapping's: the descriptor's path, not
//!   normalised nor following a rename; the first mapping's for every
//!   mapping of a file; ` (deleted)` only once the file's last link is
//!   gone, then with the synthetic inode number a detached ext4 inode gets)
//!   and `user_vm::ImageFile` (an executable's: the path it was run by, a
//!   symlink in it unresolved; never ` (deleted)`; the inode number from
//!   load time).

use lumen_vfs::{AccessMode, DevId, InodeType};
use lumen_vm::PAGE_SIZE;

use super::at::{Fd, UserPtr, reg};
use super::neg_errno;
use crate::linux::process::{self, KernelFile, current_process};
use crate::linux::{errno, general};
use crate::mm::user_vm::{MapLock, MappedFile, Sharing, map_place, prot_from_linux};
use crate::sched;
use crate::user::{CopyError, copy_cstr_from_user};
use crate::vfs::{page_cache, tmpfs};

/// `/dev/zero`'s device number (Linux's `mem` major, minor 5).
const DEV_ZERO: DevId = DevId::makedev(1, 5);

/// The flags `MAP_SHARED_VALIDATE` takes: Linux's `LEGACY_MAP_MASK`.
/// `MAP_SYNC` is not among them (Linux takes it only for a file on DAX),
/// nor `MAP_FIXED_NOREPLACE`.
const VALIDATED_FLAGS: u32 = general::MAP_SHARED
    | general::MAP_PRIVATE
    | general::MAP_FIXED
    | general::MAP_ANONYMOUS
    | general::MAP_DENYWRITE
    | general::MAP_EXECUTABLE
    | general::MAP_UNINITIALIZED
    | general::MAP_GROWSDOWN
    | general::MAP_LOCKED
    | general::MAP_NORESERVE
    | general::MAP_POPULATE
    | general::MAP_NONBLOCK
    | general::MAP_STACK
    | general::MAP_HUGETLB
    | general::MAP_32BIT
    | general::MAP_ABOVE4G
    | general::MAP_HUGE_2MB
    | general::MAP_HUGE_1GB;

fn validate_shared(flags: u64) -> Result<(), u32> {
    match (flags & u64::from(general::MAP_TYPE)) as u32 {
        general::MAP_SHARED => Ok(()),
        general::MAP_SHARED_VALIDATE if flags & !u64::from(VALIDATED_FLAGS) == 0 => Ok(()),
        general::MAP_SHARED_VALIDATE => Err(errno::EOPNOTSUPP),
        _ => Err(errno::EINVAL),
    }
}

/// The DMA block has its own exact flags contract. Only BARs take the
/// shared-file flag checks and Linux's memlock admission rules.
pub(crate) fn bar_map_lock(flags: u64) -> Result<MapLock, u32> {
    validate_shared(flags)?;
    Ok(MapLock::new(flags, effective_memlock_limit()))
}

/// `mmap(addr, len, prot, flags, fd, off)`: anonymous with `MAP_ANONYMOUS`
/// (`fd` and `off` ignored, as in M6), else of descriptor `fd` from byte
/// `off` (the module's notes).
pub(super) fn sys_mmap(addr: u64, len: u64, prot_raw: u64, flags: u64, fd: u64, off: u64) -> u64 {
    let fd: Fd = reg(fd);
    let Some(prot) = prot_from_linux(prot_raw) else {
        return neg_errno(errno::EINVAL);
    };
    if flags & u64::from(general::MAP_ANONYMOUS) == 0 {
        return match mmap_fd(addr, len, prot, flags, fd, off) {
            Ok(va) => va,
            Err(e) => neg_errno(e),
        };
    }
    let Some(space) = sched::current_address_space() else {
        return neg_errno(errno::ENOMEM);
    };
    let limits = current_process().vm_limits();
    match space.mmap_anon_with_limits(addr, len, prot, flags, limits, MapLock::new(flags, effective_memlock_limit())) {
        Ok(va) => va,
        Err(e) => neg_errno(e.to_errno()),
    }
}

/// `mmap` of descriptor `fd`: the mapping's address, or the errno.
fn mmap_fd(addr: u64, len: u64, prot: lumen_vm::Prot, flags: u64, fd: Fd, off: u64) -> Result<u64, u32> {
    let file = fd.file();
    if let Ok(file) = &file
        && let Some(vfio) = file.vfio()
    {
        return vfio.mmap(addr, len, prot, flags, off, file.access_mode());
    }
    if !off.is_multiple_of(PAGE_SIZE) {
        return Err(errno::EINVAL);
    }
    let file = file?;
    if file.is_path() {
        return Err(errno::EBADF);
    }
    if flags & u64::from(general::MAP_HUGETLB) != 0 || len == 0 {
        return Err(errno::EINVAL);
    }
    let aligned_len = lumen_vm::align_up_page(len).ok_or(errno::ENOMEM)?;
    let inode = file.inode();
    let max_end = if inode.inode_type() == InodeType::File { i64::MAX as u64 } else { u64::MAX };
    if off.checked_add(aligned_len).is_none_or(|end| end > max_end) {
        return Err(errno::EOVERFLOW);
    }
    let mode = file.access_mode();
    let sharing = match (flags & u64::from(general::MAP_TYPE)) as u32 {
        general::MAP_SHARED | general::MAP_SHARED_VALIDATE => {
            validate_shared(flags)?;
            if prot.write() && mode == AccessMode::ReadOnly {
                return Err(errno::EACCES);
            }
            Sharing::Shared
        }
        general::MAP_PRIVATE => Sharing::Private,
        _ => return Err(errno::EINVAL),
    };
    if mode == AccessMode::WriteOnly {
        return Err(errno::EACCES);
    }
    let dev_zero =
        inode.inode_type() == InodeType::CharDevice && inode.stat().map_err(|e| e.to_errno())?.rdev == DEV_ZERO;
    if !dev_zero && !page_cache::mappable(&**inode) {
        return Err(errno::ENODEV);
    }
    // An `ext4` volume gone read-only since the descriptor was opened
    // (`errors=remount-ro`, #349) takes no new shared writable mapping, nor
    // one `mprotect` could make writable later.
    let mount_writable = dev_zero || !page_cache::mapped_read_only(&**inode);
    if sharing == Sharing::Shared && prot.write() {
        if !dev_zero
            && file.open_guard().path().is_some_and(|p| p.mount().flags() & lumen_vfs::mount::MountPolicy::RDONLY != 0)
        {
            return Err(errno::EACCES);
        }
        if !mount_writable {
            return Err(errno::EROFS);
        }
    }
    if flags & u64::from(general::MAP_GROWSDOWN) != 0 {
        return Err(errno::EINVAL); // Linux's `vma_flags_can_grow`
    }
    let space = sched::current_address_space().ok_or(errno::ENOMEM)?;
    let place = map_place(addr, flags);
    let limits = current_process().vm_limits();
    if dev_zero {
        // Anonymous memory, with the requested placement and sharing.
        return space
            .mmap_zero_with_limits(
                place,
                len,
                prot,
                sharing,
                limits,
                MapLock::new(flags, effective_memlock_limit()),
                file.open_guard().path().is_some_and(|p| p.mount().noexec()),
            )
            .map_err(|e| e.to_errno());
    }
    space
        .mmap_file_with_limits(
            place,
            len,
            prot,
            MappedFile::of(&file, mount_writable),
            off,
            sharing,
            limits,
            MapLock::new(flags, effective_memlock_limit()),
        )
        .map_err(|e| e.to_errno())
}

pub(super) fn sys_mprotect(addr: u64, len: u64, prot_raw: u64) -> u64 {
    let Some(prot) = prot_from_linux(prot_raw) else {
        return neg_errno(errno::EINVAL);
    };
    let Some(space) = sched::current_address_space() else {
        return neg_errno(errno::ENOMEM);
    };
    let limits = current_process().vm_limits();
    match space.mprotect_with_limits(addr, len, prot, limits) {
        Ok(()) => 0,
        Err(e) => neg_errno(e.to_mprotect_errno()),
    }
}

pub(super) fn sys_munmap(addr: u64, len: u64) -> u64 {
    let Some(space) = sched::current_address_space() else {
        return neg_errno(errno::EINVAL);
    };
    match space.munmap(addr, len) {
        Ok(()) => 0,
        Err(e) => neg_errno(e.to_errno()),
    }
}

pub(super) fn sys_brk(addr: u64) -> u64 {
    let Some(space) = sched::current_address_space() else {
        return 0;
    };
    let limits = current_process().vm_limits();
    space.brk_with_limits(addr, limits, effective_memlock_limit())
}

/// `msync(addr, length, flags)` (26), as Linux's:
/// - `EINVAL` for a flag other than `MS_ASYNC`, `MS_INVALIDATE` and
///   `MS_SYNC`, `addr` not page-aligned, or `MS_ASYNC` with `MS_SYNC`;
///   `ENOMEM` if `addr + length` rounded up to a page overflows; 0 for an
///   empty range (no mapping needed), or a `length` within a page of 2^64
///   (Linux's rounding wraps it to 0).
/// - `MS_SYNC` writes back every file a `MAP_SHARED` VMA in the range maps
///   and waits (`VfsInode::sync` with `data_only`, Linux's
///   `vfs_fsync_range(.., 1)`, over the whole file rather than the range;
///   its error (such as `EIO`) returned, before any `ENOMEM`). The files are found under the address
///   space's lock and written back after it is released
///   (`AddressSpace::msync_files`). A writable shared page is dirty for as
///   long as it is mapped writable, so stores made through the mapping
///   reach the disk without the PTEs' dirty bits being read.
/// - `MS_ASYNC` writes nothing: Linux's has done nothing since 2.6.19 (no
///   I/O since 2.5.67)
///   either; the pages are already dirty in the page cache, which a
///   writeback (`fsync`, `sync`, reclaim) writes. `MS_INVALIDATE` is
///   rejected with EBUSY when any overlapping VMA is LOCKED. Otherwise it
///   does nothing: a `MAP_SHARED` mapping is the page cache's own pages.
/// - Private and anonymous ranges have nothing to write, nor a shared one
///   made through a read-only descriptor (Linux's `do_mmap` clears its
///   `VM_SHARED`): another writer's dirty pages in that file are left to
///   its own writeback, so its error can't fail this `msync`.
/// - Part of the range mapped by no VMA is `ENOMEM` (with `MS_SYNC`, after
///   the mapped parts are written back).
pub(super) fn sys_msync(addr: u64, length: u64, flags: i32) -> u64 {
    match msync(addr, length, flags) {
        Ok(()) => 0,
        Err(e) => neg_errno(e),
    }
}

fn msync(addr: u64, length: u64, flags: i32) -> Result<(), u32> {
    let known = (general::MS_ASYNC | general::MS_INVALIDATE | general::MS_SYNC) as i32;
    let both = (general::MS_ASYNC | general::MS_SYNC) as i32;
    if flags & !known != 0 || !addr.is_multiple_of(PAGE_SIZE) || flags & both == both {
        return Err(errno::EINVAL);
    }
    // Linux's `(len + ~PAGE_MASK) & PAGE_MASK`, wrapping.
    let len = length.wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let end = addr.checked_add(len).ok_or(errno::ENOMEM)?;
    if end == addr {
        return Ok(());
    }
    let space = sched::current_address_space().ok_or(errno::ENOMEM)?;
    if flags & general::MS_INVALIDATE as i32 != 0 && space.has_locked_vma(addr, end) {
        return Err(errno::EBUSY);
    }
    let found = space.msync_files(addr, end);
    if flags & general::MS_SYNC as i32 != 0 {
        for file in &found.shared {
            file.inode().sync(true).map_err(|e| e.to_errno())?;
        }
    }
    if found.hole { Err(errno::ENOMEM) } else { Ok(()) }
}

/// `madvise(addr, len, advice)` (28): apply advice to the caller's VMAs.
pub(super) fn sys_madvise(addr: u64, len: u64, advice: i32) -> u64 {
    super::finish(madvise(addr, len, advice).map(|()| 0))
}

fn madvise(addr: u64, len_in: u64, advice: i32) -> Result<(), u32> {
    if !addr.is_multiple_of(PAGE_SIZE) {
        return Err(errno::EINVAL);
    }
    let len = lumen_vm::align_up_page(len_in).ok_or(errno::EINVAL)?;
    let end = addr.checked_add(len).ok_or(errno::EINVAL)?;
    let space = sched::current_address_space().ok_or(errno::ENOMEM)?;
    space.madvise(addr, end, advice)
}

#[cfg(feature = "ktest")]
mod tests;

/// `mremap(old, old_len, new_len, flags, target)` (25): resize or move one VMA.
pub(super) fn sys_mremap(old: u64, old_len: u64, new_len: u64, flags: u64, target: u64) -> u64 {
    with_space(|s| {
        s.mremap(old, old_len, new_len, flags, target, effective_memlock_limit(), current_process().vm_limits())
    })
}

/// The caller's stored soft limit, independently of capabilities.
fn memlock_limit() -> u64 {
    current_process().memlock_soft()
}

/// Like Linux v6.12 can_do_mlock
/// and mlock_future_ok, capability bypasses both zero-limit EPERM and the
/// byte limit for current/future locks; the stored limit remains unchanged.
fn effective_memlock_limit() -> u64 {
    let soft = memlock_limit();
    let capable_ipc_lock = crate::vfs::cred::current().capable(lumen_cred::CAP_IPC_LOCK);
    if capable_ipc_lock { u64::MAX } else { soft }
}

/// `mlock(start, len)` (149): mark the rounded range locked.
pub(super) fn sys_mlock(start: u64, len: u64) -> u64 {
    sys_mlock2(start, len, 0)
}

/// `mlock2(start, len, flags)` (325): accept MLOCK_ONFAULT, skipping population checks.
pub(super) fn sys_mlock2(start: u64, len: u64, flags: u32) -> u64 {
    if flags & !general::MLOCK_ONFAULT != 0 {
        return neg_errno(errno::EINVAL);
    }
    with_space(|s| {
        s.mlock_onfault(start, len, true, flags & general::MLOCK_ONFAULT != 0, effective_memlock_limit()).map(|()| 0)
    })
}

/// `munlock(start, len)` (150): clear the rounded range lock.
pub(super) fn sys_munlock(start: u64, len: u64) -> u64 {
    lock_range(start, len, false)
}

fn lock_range(start: u64, len: u64, locked: bool) -> u64 {
    with_space(|s| s.mlock(start, len, locked, effective_memlock_limit()).map(|()| 0))
}

/// `mlockall(flags)` (151): lock current and/or future mappings.
pub(super) fn sys_mlockall(flags: u32) -> u64 {
    if flags & !(general::MCL_CURRENT | general::MCL_FUTURE | general::MCL_ONFAULT) != 0
        || flags & (general::MCL_CURRENT | general::MCL_FUTURE) == 0
    {
        return neg_errno(errno::EINVAL);
    }
    with_space(|s| {
        s.mlockall(flags & general::MCL_CURRENT != 0, flags & general::MCL_FUTURE != 0, effective_memlock_limit())
            .map(|()| 0)
    })
}

/// `munlockall()` (152): clear all locks and MCL_FUTURE.
pub(super) fn sys_munlockall() -> u64 {
    with_space(|s| {
        s.munlockall();
        Ok(0)
    })
}

fn with_space(f: impl FnOnce(&alloc::sync::Arc<crate::mm::user_vm::AddressSpace>) -> Result<u64, u32>) -> u64 {
    match sched::current_address_space().ok_or(errno::ENOMEM).and_then(|s| f(&s)) {
        Ok(value) => value,
        Err(e) => neg_errno(e),
    }
}

/// Maximum `memfd_create` name length in bytes (`NAME_MAX` 255 minus `"memfd:"` 6).
const MFD_NAME_MAX_LEN: usize = lumen_vfs::NAME_MAX - 6;

/// Supported `memfd_create` flags (`MFD_HUGETLB` and all other flags are `-EINVAL`).
const MFD_SUPPORTED_FLAGS: u32 =
    general::MFD_CLOEXEC | general::MFD_ALLOW_SEALING | general::MFD_NOEXEC_SEAL | general::MFD_EXEC;

/// `memfd_create(name, flags)` (319): create an anonymous regular file on the
/// kernel-internal `memfd` tmpfs (`DevId::MEMFD`).
pub(super) fn sys_memfd_create(name: UserPtr, flags: u32) -> u64 {
    match memfd_create(name, flags) {
        Ok(fd) => fd,
        Err(e) => neg_errno(e),
    }
}

fn memfd_create(name: UserPtr, flags: u32) -> Result<u64, u32> {
    if flags & !MFD_SUPPORTED_FLAGS != 0 {
        return Err(errno::EINVAL);
    }
    let noexec = flags & general::MFD_NOEXEC_SEAL != 0;
    let exec = flags & general::MFD_EXEC != 0;
    if noexec && exec {
        return Err(errno::EINVAL);
    }
    let name = copy_cstr_from_user(name.addr(), MFD_NAME_MAX_LEN).map_err(|e| match e {
        CopyError::Fault => errno::EFAULT,
        CopyError::TooLong => errno::EINVAL,
    })?;
    let slot = process::reserve_current_fd().map_err(|e| e.to_errno())?;
    let sealing = if noexec {
        tmpfs::MemfdSealing::NoExecSeal
    } else if flags & general::MFD_ALLOW_SEALING != 0 {
        tmpfs::MemfdSealing::AllowSealing
    } else {
        tmpfs::MemfdSealing::Sealed
    };
    let cloexec = flags & general::MFD_CLOEXEC != 0;
    let inode = tmpfs::new_memfd(&name, sealing).map_err(|e| e.to_errno())?;
    let file = KernelFile::new_memfd(inode).map_err(|e| e.to_errno())?;
    let fd = slot.install(file, cloexec);
    Ok(fd as u64)
}

/// Private expedited barriers are registered per address space, shared by CLONE_VM.
pub(super) fn sys_membarrier(cmd: i32, flags: u32, _cpu_id: i32) -> u64 {
    use general::membarrier_cmd::*;
    if flags != 0 {
        return neg_errno(errno::EINVAL);
    }
    match cmd {
        cmd if cmd == MEMBARRIER_CMD_QUERY as i32 => {
            (MEMBARRIER_CMD_PRIVATE_EXPEDITED as u64) | (MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED as u64)
        }
        cmd if cmd == MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED as i32 => with_space(|s| {
            s.register_membarrier();
            Ok(0)
        }),
        cmd if cmd == MEMBARRIER_CMD_PRIVATE_EXPEDITED as i32 => with_space(|s| {
            if !s.membarrier_registered() {
                return Err(errno::EPERM);
            }
            crate::mm::membarrier::private_expedited(s);
            Ok(0)
        }),
        _ => neg_errno(errno::EINVAL),
    }
}
