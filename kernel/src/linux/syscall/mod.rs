//! Linux x86-64 syscall dispatcher (`docs/ARCHITECTURE.md` §8).
//!
//! `dispatch` maps each syscall number to its handler, each number in one
//! `match` arm (its constant as the pattern, so the compiler refuses one
//! routed twice), passing the registers of the syscall's Linux signature
//! (an M7 or M8 handler's, and since #254 the M6 descriptor
//! handlers' and `getcwd`'s, decoded by `at::reg` into its parameter types;
//! `poll` and the rest of M6 still take raw registers, and `task`'s M6
//! handlers the whole frame). A handler that returns through the frame
//! (`execve`, `rt_sigreturn`, `restart_syscall`) or reads it (`clone`,
//! `fork`, `vfork`: the child's registers are made from it; `sigaltstack`:
//! the caller's `rsp`) is passed it after its arguments.
//! The handlers live in one module per cluster, so the PRs that implement
//! M7 (#254, #255) each change only their own module, not `dispatch`:
//!
//! - `fd`: descriptor I/O (`read`, `write`, `close`, `fstat`, `ioctl`,
//!   `readv`, `writev`; M7: `open`, `openat`, `lseek`), over the process's
//!   FD table (#254).
//! - `stat`: `stat`, `lstat`, `newfstatat`, `statx`, `access`, `faccessat`,
//!   `faccessat2` (M7).
//! - `ns`: namespace changes (`mkdir*`, `rmdir`, `unlink*`, `link*`,
//!   `symlink*`, `readlink*`, `rename*`; M7).
//! - `dir`: `getcwd` (M6); `getdents64`, `chdir`, `fchdir` (M7).
//! - `meta`: `chmod*`, `chown*`, `umask`, `utimensat`, `truncate`,
//!   `ftruncate` (M7).
//! - `io`: `pread64`, `pwrite64`, `fsync`, `fdatasync`, `sync` (M7).
//! - `lock`: `fcntl`, `flock` (M7).
//! - `mem`: `mmap`, `mprotect`, `munmap`, `brk` (M6); `mmap` of a file and
//!   `msync` (M7).
//! - `proc`: `arch_prctl`, `prlimit64`, `uname`, `clock_gettime`,
//!   `getrandom` (M6).
//!
//! M8's clusters (ARCHITECTURE section 8, "B0's stubs"), M6's handlers
//! moved into them unchanged (#371). Each M8 number began as a stub
//! answering `-ENOSYS`; the issue its doc names replaced it, the last
//! ones in C8 and C13:
//!
//! - `task`: `exit`, `exit_group`, `getpid`, `gettid`, `getppid`,
//!   `set_tid_address` (M6); `clone`, `fork`, `vfork`, `execve`, `wait4`,
//!   `waitid`, the session and group calls (M6's `getpgrp` still an arm in
//!   `dispatch`).
//! - `signal`: `rt_sigaction`, `rt_sigprocmask` (M6); `rt_sigreturn`, the
//!   other `rt_sig*` calls, `sigaltstack`, `kill`, `tkill`, `tgkill`,
//!   `pause`, `restart_syscall`.
//! - `futex`: `futex`, the robust-list calls, `nanosleep`,
//!   `clock_nanosleep`.
//! - `poll`: `poll` (M6); `select`, `pselect6`, `ppoll`.
//! - `pipe`: `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `mknod`, `mknodat`.
//! - `timer`: `alarm`, `getitimer`, `setitimer`, the `timer_*` calls.
//! - `sys`: `sched_yield`, the affinity and priority calls, `getrusage`,
//!   `sysinfo`, `prctl`, `statfs`, `fstatfs`, `clock_getres`, `getcpu`,
//!   `setfsuid`, `setfsgid`.
//!
//! Each M10 number began as a stub answering `-ENOSYS` in its owner's module;
//! the issue its doc names replaces it (#595):
//! - `mem`: `mremap`, `mlock*`, `munlock*`, `memfd_create`.
//! - `proc`: `getrlimit`, `setrlimit`, `getgroups`, `setgroups`.
//! - `io`: `preadv*`, `pwritev*`, `fallocate`.
//! - `pipe`: `splice`, `tee`, `vmsplice`.
//! - `fd`: `inotify_init*`, `inotify_add_watch`, `inotify_rm_watch`.
//!
//! `at` holds what the M7 file syscalls share: their register decoders
//! (`reg`, `FromReg`: `Fd`, `Dirfd`, `Mode`, the VFS's flag types,
//! `UserPtr`, `u32`/`i32`/`u64`/`i64`/`usize`), `UserPath` (a path argument copied in),
//! `start_dir` (the directory a path starts from, a `Dirfd` resolved),
//! `lookup` (the inode a path names, as a `*at` syscall's flags say),
//! `stat_from_metadata`/`statx_from_metadata` and `write_stat`/`write_statx`
//! (those structs written to user memory).
//!
//! All user pointers are copied via `.lumen_fixup`-protected `copy_from_user`,
//! `copy_to_user` or `copy_cstr_from_user`, with interrupts enabled and no
//! `SpinLock` held. Unknown
//! syscalls return `-ENOSYS` and log once per syscall number per boot at
//! `debug` level.

mod at;
pub(crate) mod cred;
mod dir;
mod epoll;
mod evfd;
mod fd;
mod futex;
mod io;
mod lock;
mod mem;
mod meta;
pub(crate) mod mount;
mod ns;
mod pipe;
pub(crate) mod poll;
mod proc;
mod signal;
mod socket;
mod stat;
mod sys;
mod task;
mod time;
mod timer;

use alloc::vec;
use core::mem::{MaybeUninit, size_of};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::syscall::{SyscallFrame, SyscallReturn};
use crate::linux::process::{ConsoleIo, KernelSigaction, current_process};
use crate::linux::{Utsname, errno, general};
use crate::user::{CopyError, copy_from_user, copy_to_user, user_range_valid};
use at::reg;
pub(crate) use mem::bar_map_lock;

/// Maximum `iovec` count accepted by `readv`/`writev` (POSIX `UIO_MAXIOV`).
const UIO_MAXIOV: isize = 1024;

/// Maximum bytes transferred in one `write`/`getrandom` loop chunk (matches `shell::CHUNK`).
const IO_CHUNK: usize = 512;

/// Cap total bytes processed in a single read-family call (`read`, `readv`,
/// `pread64`) and non-regular-file write-family call (`write`, `writev`,
/// `pwrite64`) so one syscall cannot monopolize a CPU indefinitely.
/// Regular-file writes use `MAX_RW_COUNT` (`fd::write_cap`) with per-chunk
/// fatal-signal checks.
pub(crate) const MAX_SINGLE_IO: usize = 1024 * 1024;

/// True when the current thread has a pending fatal signal (such as `SIGKILL`),
/// used by multi-chunk I/O loops to stop promptly like Linux's
/// `fatal_signal_pending(current)`.
pub(super) fn fatal_signal_pending() -> bool {
    crate::sched::current_fatal_pending()
}

/// Raw Linux x86-64 `struct iovec` layout (16 bytes, zero padding).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawIovec {
    base: u64,
    len: u64,
}

// Compile-time zero-padding verification for every POD ABI struct copied to/from user space.
const _: () = {
    assert!(size_of::<RawIovec>() == size_of::<general::iovec>() && size_of::<RawIovec>() == 16);
    assert!(size_of::<general::stat>() == 144);
    assert!(size_of::<general::termios>() == 36);
    assert!(size_of::<general::winsize>() == 8);
    assert!(size_of::<general::timespec>() == 16);
    assert!(size_of::<general::rlimit64>() == 16);
    assert!(size_of::<Utsname>() == 390);
    assert!(size_of::<KernelSigaction>() == 32);
};

#[inline]
const fn neg_errno(code: u32) -> u64 {
    -(code as i64) as u64
}

/// Whether `RLIMIT_FSIZE` applies to `inode`: regular files outside `procfs`
/// (matching Linux v6.12 `generic_write_check_limits` and `inode_newsize_ok`,
/// which apply to regular files on storage/tmpfs filesystems and never to
/// pipes, sockets, terminals, devices or procfs control nodes).
pub(super) fn is_fsize_limited(inode: &dyn lumen_vfs::VfsInode) -> bool {
    inode.inode_type() == lumen_vfs::InodeType::File && inode.dev_id() != lumen_vfs::DevId::PROCFS
}

/// Current finite soft `RLIMIT_FSIZE` for `inode`, or `None` when exempt
/// (non-regular, procfs) or unlimited.
fn fsize_limit(inode: &dyn lumen_vfs::VfsInode) -> Option<u64> {
    if !is_fsize_limited(inode) {
        return None;
    }
    let limit = current_process().fsize_soft();
    (limit != u64::MAX).then_some(limit)
}

/// Queue process-directed `SIGXFSZ` and return `EFBIG`.
fn xfsz() -> u32 {
    crate::linux::process::send_current_process_signal(lumen_signal::Signal::XFSZ);
    errno::EFBIG
}

/// Enforce `RLIMIT_FSIZE` at `(pos, count)` (Linux v6.12
/// `generic_write_check_limits`, without a zero-count bypass so callers like
/// `copy_file_range` still fail with `SIGXFSZ` + `-EFBIG` when `len == 0` and
/// `pos >= limit`).
pub(super) fn fsize_check_limits(inode: &dyn lumen_vfs::VfsInode, pos: u64, count: u64) -> Result<u64, u32> {
    let Some(limit) = fsize_limit(inode) else {
        return Ok(count);
    };
    if pos >= limit {
        return Err(xfsz());
    }
    Ok(count.min(limit - pos))
}

/// Enforce `RLIMIT_FSIZE` for a write of `count` bytes to `inode` (Linux v6.12
/// `generic_write_checks` -> `generic_write_check_limits`):
/// - zero-length writes, non-regular/procfs inodes, and unlimited `RLIMIT_FSIZE`
///   return early without invoking `pos`;
/// - `pos()? >= limit` queues process-directed `SIGXFSZ` and returns `Err(EFBIG)`;
/// - a write crossing `limit` is truncated to `limit - pos` without `SIGXFSZ`.
pub(super) fn fsize_write_budget(
    inode: &dyn lumen_vfs::VfsInode,
    count: u64,
    pos: impl FnOnce() -> Result<u64, u32>,
) -> Result<u64, u32> {
    if count == 0 {
        return Ok(0);
    }
    let Some(limit) = fsize_limit(inode) else {
        return Ok(count);
    };
    let pos = pos()?;
    if pos >= limit {
        return Err(xfsz());
    }
    Ok(count.min(limit - pos))
}

/// Enforce `RLIMIT_FSIZE` for a size change to `new_size` (`truncate`,
/// `ftruncate`, size-extending `fallocate`; Linux v6.12 `inode_newsize_ok`):
/// only growing past `inode`'s current size and strictly past `RLIMIT_FSIZE`
/// queues process-directed `SIGXFSZ` and returns `Err(EFBIG)`. Shrinking or
/// staying at/below the limit succeeds without signalling.
pub(super) fn check_fsize_newsize(inode: &dyn lumen_vfs::VfsInode, new_size: u64) -> Result<(), u32> {
    let Some(limit) = fsize_limit(inode) else {
        return Ok(());
    };
    if new_size <= limit {
        return Ok(());
    }
    let cur_size = inode.stat().map_err(lumen_vfs::VfsError::to_errno)?.size;
    if new_size > cur_size {
        return Err(xfsz());
    }
    Ok(())
}

/// Linux `FALLOC_FL_KEEP_SIZE` (`include/uapi/linux/falloc.h`), exempt from
/// `RLIMIT_FSIZE` size-extension checks (`inode_newsize_ok`).
pub(super) const FALLOC_FL_KEEP_SIZE: u32 = 0x01;

/// Enforce `RLIMIT_FSIZE` and range checks for `fallocate(fd, mode, offset, len)`
/// (helper for C2 #602, matching Linux v6.12 `vfs_fallocate` + `inode_newsize_ok`):
/// - `offset < 0 || len <= 0` returns `Err(EINVAL)` first;
/// - `offset + len` overflow / `> i64::MAX` returns `Err(EFBIG)` with no signal;
/// - `FALLOC_FL_KEEP_SIZE` is exempt from `RLIMIT_FSIZE`;
/// - otherwise size-extending calls past `RLIMIT_FSIZE` queue process-directed
///   `SIGXFSZ` and return `Err(EFBIG)`.
pub(super) fn check_fsize_fallocate(
    inode: &dyn lumen_vfs::VfsInode,
    mode: u32,
    offset: i64,
    len: i64,
) -> Result<(), u32> {
    if offset < 0 || len <= 0 {
        return Err(errno::EINVAL);
    }
    let end = offset.checked_add(len).ok_or(errno::EFBIG)? as u64;
    if (mode & FALLOC_FL_KEEP_SIZE) != 0 {
        return Ok(());
    }
    check_fsize_newsize(inode, end)
}

/// Unmap every address space's pages of `inode` past `size` once a shrink of
/// it (`truncate`, `ftruncate`, `openat(O_TRUNC)`) has returned (Lock 4
/// released before each space's `invalidate_file_from` takes Lock 1: the
/// syscall never holds both), shooting down stale translations on every CPU
/// that has a mapping space loaded (ARCHITECTURE section 5, B7).
fn unmap_past(inode: &dyn lumen_vfs::VfsInode, size: u64) {
    crate::mm::user_vm::invalidate_file_mappings(inode, size);
}

/// A handler's result as `rax`: the value, or its positive errno negated
/// (once, here: ARCHITECTURE section 8's rule 3).
#[inline]
fn finish(result: Result<u64, u32>) -> u64 {
    result.unwrap_or_else(neg_errno)
}

/// Copy a zero-padding POD ABI struct `T` to `user_dst`.
///
/// # Safety
/// `T` must have no uninitialized padding bytes so viewing `&T` as `[u8; size_of::<T>()]`
/// is sound.
unsafe fn copy_pod_to_user<T: Copy>(user_dst: u64, val: &T) -> Result<(), CopyError> {
    // SAFETY: caller guarantees `T` has no padding bytes and `val` is initialized.
    let bytes = unsafe { core::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) };
    copy_to_user(user_dst, bytes)
}

/// Copy a zero-padding POD ABI struct `T` from `user_src`.
///
/// # Safety
/// Every bit pattern of length `size_of::<T>()` must be a valid value of `T`.
unsafe fn copy_pod_from_user<T: Copy>(user_src: u64) -> Result<T, CopyError> {
    let mut raw = MaybeUninit::<T>::zeroed();
    // SAFETY: `raw` is writable stack storage of `size_of::<T>()` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(raw.as_mut_ptr().cast::<u8>(), size_of::<T>()) };
    copy_from_user(dst, user_src)?;
    // SAFETY: `copy_from_user` initialized all `size_of::<T>()` bytes and caller
    // guarantees any bit pattern is valid for `T`.
    Ok(unsafe { raw.assume_init() })
}

// Lock-free deduplication for unimplemented syscall debug logs (once per syscall number per boot).
static UNKNOWN_LOW_BITS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16]; // syscall numbers 0..1024
static UNKNOWN_HIGH_SLOTS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8]; // up to 8 distinct numbers >= 1024

/// Where syscall `nr`'s record is in `UNKNOWN_LOW_BITS` (word, bit), if it
/// is below 1024.
fn low_bit(nr: u64) -> Option<(usize, u64)> {
    (nr < 1024).then(|| ((nr / 64) as usize, 1u64 << (nr % 64)))
}

/// Whether this is the first time this boot that syscall `nr` is reported
/// as unimplemented (and so worth a log line); records it either way.
fn first_report(nr: u64) -> bool {
    if let Some((idx, bit)) = low_bit(nr) {
        return (UNKNOWN_LOW_BITS[idx].fetch_or(bit, Ordering::Relaxed) & bit) == 0;
    }
    for slot in &UNKNOWN_HIGH_SLOTS {
        let cur = slot.load(Ordering::Acquire);
        if cur == nr {
            return false;
        }
        if cur == 0 {
            match slot.compare_exchange(0, nr, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) if actual == nr => return false,
                Err(_) => continue,
            }
        }
    }
    false
}

/// Whether an unimplemented number has already been recorded for logging.
#[cfg(feature = "ktest")]
fn unknown_logged(nr: u64) -> bool {
    if let Some((idx, bit)) = low_bit(nr) {
        return UNKNOWN_LOW_BITS[idx].load(Ordering::Relaxed) & bit != 0;
    }
    UNKNOWN_HIGH_SLOTS.iter().any(|slot| slot.load(Ordering::Acquire) == nr)
}

/// Log an unimplemented syscall (a number with no dispatch arm, or a stub) once per boot,
/// with its name when `syscall_name` knows it.
fn log_unknown_once(nr: u64) {
    if first_report(nr) {
        match u32::try_from(nr).ok().and_then(crate::linux::syscall_name) {
            Some(name) => log::debug!(target: "linux", "unimplemented syscall #{nr} ({name})"),
            None => log::debug!(target: "linux", "unimplemented syscall #{nr}"),
        }
    }
}

/// Dispatch one Linux x86-64 syscall (`rax` = nr, `rdi`/`rsi`/`rdx`/`r10`/`r8`/`r9` = args).
pub fn dispatch(frame: &mut SyscallFrame) -> SyscallReturn {
    let nr = frame.rax;
    // A number past `u32::MAX` falls through to the last arm, `-ENOSYS`, as it
    // always has here. Recent Linux reads only `eax` (its low 32 bits); Lumen
    // keeps refusing the whole value (`test_syscall_bad_pointers_return_efault`).
    match u32::try_from(nr) {
        // M6.
        Ok(general::__NR_read) => {
            frame.rax = fd::sys_read(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_write) => {
            frame.rax = fd::sys_write(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_close) => {
            frame.rax = fd::sys_close(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fstat) => {
            frame.rax = fd::sys_fstat(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_poll) => {
            frame.rax = poll::sys_poll(frame.rdi, frame.rsi, frame.rdx);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mmap) => {
            frame.rax = mem::sys_mmap(frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mprotect) => {
            frame.rax = mem::sys_mprotect(frame.rdi, frame.rsi, frame.rdx);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_munmap) => {
            frame.rax = mem::sys_munmap(frame.rdi, frame.rsi);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_brk) => {
            frame.rax = mem::sys_brk(frame.rdi);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rt_sigaction) => {
            frame.rax = signal::sys_rt_sigaction(frame.rdi, frame.rsi, frame.rdx, frame.r10);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rt_sigprocmask) => {
            frame.rax = signal::sys_rt_sigprocmask(frame.rdi, frame.rsi, frame.rdx, frame.r10);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_ioctl) => {
            frame.rax = fd::sys_ioctl(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_readv) => {
            frame.rax = fd::sys_readv(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_writev) => {
            frame.rax = fd::sys_writev(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getpid) => task::sys_getpid(frame),
        Ok(general::__NR_exit | general::__NR_exit_group) => task::sys_exit(frame),
        Ok(general::__NR_uname) => {
            frame.rax = proc::sys_uname(frame.rdi);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getcwd) => {
            frame.rax = dir::sys_getcwd(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getuid) => {
            frame.rax = cred::sys_getuid();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getgid) => {
            frame.rax = cred::sys_getgid();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_geteuid) => {
            frame.rax = cred::sys_geteuid();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getegid) => {
            frame.rax = cred::sys_getegid();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getppid) => task::sys_getppid(frame),
        Ok(general::__NR_getpgrp) => {
            frame.rax = task::sys_getpgrp();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_arch_prctl) => {
            frame.rax = proc::sys_arch_prctl(frame.rdi, frame.rsi);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_gettid) => task::sys_gettid(frame),
        Ok(general::__NR_set_tid_address) => task::sys_set_tid_address(frame),
        Ok(general::__NR_clock_gettime) => {
            frame.rax = proc::sys_clock_gettime(frame.rdi, frame.rsi);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_prlimit64) => {
            frame.rax = proc::sys_prlimit64(frame.rdi, frame.rsi, frame.rdx, frame.r10);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getrandom) => {
            frame.rax = proc::sys_getrandom(frame.rdi, frame.rsi, frame.rdx);
            SyscallReturn::Sysret
        }

        // M7 (`crate::linux::M7_SYSCALLS`): each arm passes the arguments of
        // the syscall's Linux x86-64 signature, and no more (`faccessat` and
        // `fchmodat` take 3, never `r10`), each decoded by `reg` into the
        // handler's parameter type (`at.rs`).
        Ok(general::__NR_open) => {
            frame.rax = fd::sys_open(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_openat) => {
            frame.rax = fd::sys_openat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_lseek) => {
            frame.rax = fd::sys_lseek(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_stat) => {
            frame.rax = stat::sys_stat(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_lstat) => {
            frame.rax = stat::sys_lstat(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_newfstatat) => {
            frame.rax = stat::sys_newfstatat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_statx) => {
            frame.rax = stat::sys_statx(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_access) => {
            frame.rax = stat::sys_access(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_faccessat) => {
            frame.rax = stat::sys_faccessat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_faccessat2) => {
            frame.rax = stat::sys_faccessat2(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mkdir) => {
            frame.rax = ns::sys_mkdir(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mkdirat) => {
            frame.rax = ns::sys_mkdirat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rmdir) => {
            frame.rax = ns::sys_rmdir(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_unlink) => {
            frame.rax = ns::sys_unlink(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_unlinkat) => {
            frame.rax = ns::sys_unlinkat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_link) => {
            frame.rax = ns::sys_link(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_linkat) => {
            frame.rax = ns::sys_linkat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_symlink) => {
            frame.rax = ns::sys_symlink(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_symlinkat) => {
            frame.rax = ns::sys_symlinkat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_readlink) => {
            frame.rax = ns::sys_readlink(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_readlinkat) => {
            frame.rax = ns::sys_readlinkat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rename) => {
            frame.rax = ns::sys_rename(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_renameat) => {
            frame.rax = ns::sys_renameat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_renameat2) => {
            frame.rax =
                ns::sys_renameat2(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getdents64) => {
            frame.rax = dir::sys_getdents64(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_chdir) => {
            frame.rax = dir::sys_chdir(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fchdir) => {
            frame.rax = dir::sys_fchdir(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_chmod) => {
            frame.rax = meta::sys_chmod(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fchmod) => {
            frame.rax = meta::sys_fchmod(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fchmodat) => {
            frame.rax = meta::sys_fchmodat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fchmodat2) => {
            frame.rax = meta::sys_fchmodat2(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_chown) => {
            frame.rax = meta::sys_chown(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fchown) => {
            frame.rax = meta::sys_fchown(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_lchown) => {
            frame.rax = meta::sys_lchown(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fchownat) => {
            frame.rax =
                meta::sys_fchownat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_umask) => {
            frame.rax = meta::sys_umask(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_utimensat) => {
            frame.rax = meta::sys_utimensat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_truncate) => {
            frame.rax = meta::sys_truncate(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_ftruncate) => {
            frame.rax = meta::sys_ftruncate(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pread64) => {
            frame.rax = io::sys_pread64(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pwrite64) => {
            frame.rax = io::sys_pwrite64(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fsync) => {
            frame.rax = io::sys_fsync(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fdatasync) => {
            frame.rax = io::sys_fdatasync(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sync) => {
            frame.rax = io::sys_sync();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_msync) => {
            frame.rax = mem::sys_msync(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fcntl) => {
            frame.rax = lock::sys_fcntl(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_flock) => {
            frame.rax = lock::sys_flock(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }

        // M8 (`crate::linux::M8_SYSCALLS`, but `poll`, M6's, above), by
        // cluster. Each arm passes the arguments of the
        // syscall's Linux x86-64 signature, decoded by `reg` (`at.rs`).
        Ok(general::__NR_clone) => {
            frame.rax =
                task::sys_clone(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8), frame);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fork) => {
            frame.rax = task::sys_fork(frame);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_vfork) => {
            frame.rax = task::sys_vfork(frame);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_execve) => task::sys_execve(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), frame),
        Ok(general::__NR_wait4) => {
            frame.rax = task::sys_wait4(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_waitid) => {
            frame.rax = task::sys_waitid(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setpgid) => {
            frame.rax = task::sys_setpgid(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setsid) => {
            frame.rax = task::sys_setsid();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getpgid) => {
            frame.rax = task::sys_getpgid(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getsid) => {
            frame.rax = task::sys_getsid(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rt_sigreturn) => signal::sys_rt_sigreturn(frame),
        Ok(general::__NR_rt_sigpending) => {
            frame.rax = signal::sys_rt_sigpending(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rt_sigtimedwait) => {
            frame.rax = signal::sys_rt_sigtimedwait(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rt_sigqueueinfo) => {
            frame.rax = signal::sys_rt_sigqueueinfo(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rt_tgsigqueueinfo) => {
            frame.rax = signal::sys_rt_tgsigqueueinfo(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_rt_sigsuspend) => {
            frame.rax = signal::sys_rt_sigsuspend(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sigaltstack) => {
            frame.rax = signal::sys_sigaltstack(reg(frame.rdi), reg(frame.rsi), frame);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_kill) => {
            frame.rax = signal::sys_kill(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_tkill) => {
            frame.rax = signal::sys_tkill(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_tgkill) => {
            frame.rax = signal::sys_tgkill(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pause) => {
            frame.rax = signal::sys_pause();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_restart_syscall) => signal::sys_restart_syscall(frame),
        Ok(general::__NR_futex) => {
            frame.rax = futex::sys_futex(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_set_robust_list) => {
            frame.rax = futex::sys_set_robust_list(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_get_robust_list) => {
            frame.rax = futex::sys_get_robust_list(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_nanosleep) => {
            frame.rax = futex::sys_nanosleep(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_clock_nanosleep) => {
            frame.rax = futex::sys_clock_nanosleep(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_select) => {
            frame.rax = poll::sys_select(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pselect6) => {
            frame.rax = poll::sys_pselect6(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_ppoll) => {
            frame.rax = poll::sys_ppoll(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pipe) => {
            frame.rax = pipe::sys_pipe(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pipe2) => {
            frame.rax = pipe::sys_pipe2(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_dup) => {
            frame.rax = pipe::sys_dup(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_dup2) => {
            frame.rax = pipe::sys_dup2(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_dup3) => {
            frame.rax = pipe::sys_dup3(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mknod) => {
            frame.rax = pipe::sys_mknod(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mknodat) => {
            frame.rax = pipe::sys_mknodat(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_alarm) => {
            frame.rax = timer::sys_alarm(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getitimer) => {
            frame.rax = timer::sys_getitimer(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setitimer) => {
            frame.rax = timer::sys_setitimer(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timer_create) => {
            frame.rax = timer::sys_timer_create(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timer_settime) => {
            frame.rax = timer::sys_timer_settime(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timer_gettime) => {
            frame.rax = timer::sys_timer_gettime(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timer_getoverrun) => {
            frame.rax = timer::sys_timer_getoverrun(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timer_delete) => {
            frame.rax = timer::sys_timer_delete(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_yield) => {
            frame.rax = sys::sys_sched_yield();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_setaffinity) => {
            frame.rax = sys::sys_sched_setaffinity(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_getaffinity) => {
            frame.rax = sys::sys_sched_getaffinity(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getpriority) => {
            frame.rax = sys::sys_getpriority(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setpriority) => {
            frame.rax = sys::sys_setpriority(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getrusage) => {
            frame.rax = sys::sys_getrusage(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sysinfo) => {
            frame.rax = sys::sys_sysinfo(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_prctl) => {
            frame.rax = sys::sys_prctl(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_statfs) => {
            frame.rax = sys::sys_statfs(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fstatfs) => {
            frame.rax = sys::sys_fstatfs(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_clock_getres) => {
            frame.rax = sys::sys_clock_getres(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getcpu) => {
            frame.rax = sys::sys_getcpu(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mount) => {
            frame.rax = mount::sys_mount(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), frame.r10, reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_umount2) => {
            frame.rax = mount::sys_umount2(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pivot_root) => {
            frame.rax = mount::sys_pivot_root(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_chroot) => {
            frame.rax = mount::sys_chroot(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_unshare) => {
            frame.rax = cred::sys_unshare(frame.rdi as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setns) => {
            frame.rax = cred::sys_setns(reg(frame.rdi), frame.rsi as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setuid) => {
            frame.rax = cred::sys_setuid(frame.rdi as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setgid) => {
            frame.rax = cred::sys_setgid(frame.rdi as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setreuid) => {
            frame.rax = cred::sys_setreuid(frame.rdi as u32, frame.rsi as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setregid) => {
            frame.rax = cred::sys_setregid(frame.rdi as u32, frame.rsi as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setresuid) => {
            frame.rax = cred::sys_setresuid(frame.rdi as u32, frame.rsi as u32, frame.rdx as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setresgid) => {
            frame.rax = cred::sys_setresgid(frame.rdi as u32, frame.rsi as u32, frame.rdx as u32);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setfsuid) => {
            frame.rax = sys::sys_setfsuid(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setfsgid) => {
            frame.rax = sys::sys_setfsgid(reg(frame.rdi));
            SyscallReturn::Sysret
        }

        // M9 (`crate::linux::M9_SYSCALLS`), by cluster: B0's typed `-ENOSYS`
        // stubs replaced by B1, B5, B6 and C7, plus #537 (`capget`/`capset`).
        Ok(general::__NR_socket) => {
            frame.rax = socket::sys_socket(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_connect) => {
            frame.rax = socket::sys_connect(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_accept) => {
            frame.rax = socket::sys_accept(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sendto) => {
            frame.rax = socket::sys_sendto(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_recvfrom) => {
            frame.rax = socket::sys_recvfrom(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sendmsg) => {
            frame.rax = socket::sys_sendmsg(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_recvmsg) => {
            frame.rax = socket::sys_recvmsg(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_shutdown) => {
            frame.rax = socket::sys_shutdown(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_bind) => {
            frame.rax = socket::sys_bind(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_listen) => {
            frame.rax = socket::sys_listen(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getsockname) => {
            frame.rax = socket::sys_getsockname(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getpeername) => {
            frame.rax = socket::sys_getpeername(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_socketpair) => {
            frame.rax = socket::sys_socketpair(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setsockopt) => {
            frame.rax =
                socket::sys_setsockopt(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getsockopt) => {
            frame.rax =
                socket::sys_getsockopt(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_accept4) => {
            frame.rax = socket::sys_accept4(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_recvmmsg) => {
            frame.rax =
                socket::sys_recvmmsg(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sendmmsg) => {
            frame.rax = socket::sys_sendmmsg(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_epoll_create) => {
            frame.rax = epoll::sys_epoll_create(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_epoll_wait) => {
            frame.rax = epoll::sys_epoll_wait(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_epoll_ctl) => {
            frame.rax = epoll::sys_epoll_ctl(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_epoll_pwait) => {
            frame.rax = epoll::sys_epoll_pwait(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_epoll_create1) => {
            frame.rax = epoll::sys_epoll_create1(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_epoll_pwait2) => {
            frame.rax = epoll::sys_epoll_pwait2(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timerfd_create) => {
            frame.rax = evfd::sys_timerfd_create(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_eventfd) => {
            frame.rax = evfd::sys_eventfd(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timerfd_settime) => {
            frame.rax = evfd::sys_timerfd_settime(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_timerfd_gettime) => {
            frame.rax = evfd::sys_timerfd_gettime(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_eventfd2) => {
            frame.rax = evfd::sys_eventfd2(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_madvise) => {
            frame.rax = mem::sys_madvise(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sendfile) => {
            frame.rax = io::sys_sendfile(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_copy_file_range) => {
            frame.rax = io::sys_copy_file_range(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getresuid) => {
            frame.rax = sys::sys_getresuid(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getresgid) => {
            frame.rax = sys::sys_getresgid(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_capget) => {
            frame.rax = sys::sys_capget(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_capset) => {
            frame.rax = sys::sys_capset(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }

        // M10 (`crate::linux::M10_SYSCALLS`), by cluster: B0's typed `-ENOSYS`
        // stubs, replaced by B1, B2, B3, C1 and C2.
        Ok(general::__NR_mremap) => {
            frame.rax = mem::sys_mremap(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mlock) => {
            frame.rax = mem::sys_mlock(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_munlock) => {
            frame.rax = mem::sys_munlock(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mlockall) => {
            frame.rax = mem::sys_mlockall(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_munlockall) => {
            frame.rax = mem::sys_munlockall();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_memfd_create) => {
            frame.rax = mem::sys_memfd_create(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_mlock2) => {
            frame.rax = mem::sys_mlock2(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }

        Ok(general::__NR_getrlimit) => {
            frame.rax = proc::sys_getrlimit(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_getgroups) => {
            frame.rax = proc::sys_getgroups(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setgroups) => {
            frame.rax = proc::sys_setgroups(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_setrlimit) => {
            frame.rax = proc::sys_setrlimit(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }

        Ok(general::__NR_fallocate) => {
            frame.rax = io::sys_fallocate(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_preadv) => {
            frame.rax = io::sys_preadv(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pwritev) => {
            frame.rax = io::sys_pwritev(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_preadv2) => {
            frame.rax = io::sys_preadv2(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_pwritev2) => {
            frame.rax = io::sys_pwritev2(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }

        Ok(general::__NR_splice) => {
            frame.rax = pipe::sys_splice(
                reg(frame.rdi),
                reg(frame.rsi),
                reg(frame.rdx),
                reg(frame.r10),
                reg(frame.r8),
                reg(frame.r9),
            );
            SyscallReturn::Sysret
        }
        Ok(general::__NR_tee) => {
            frame.rax = pipe::sys_tee(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_vmsplice) => {
            frame.rax = pipe::sys_vmsplice(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }

        Ok(general::__NR_inotify_init) => {
            frame.rax = fd::sys_inotify_init();
            SyscallReturn::Sysret
        }
        Ok(general::__NR_inotify_add_watch) => {
            frame.rax = fd::sys_inotify_add_watch(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_inotify_rm_watch) => {
            frame.rax = fd::sys_inotify_rm_watch(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_inotify_init1) => {
            frame.rax = fd::sys_inotify_init1(reg(frame.rdi));
            SyscallReturn::Sysret
        }

        // Post-M10 Wave A (#640).
        Ok(general::__NR_gettimeofday) => {
            frame.rax = proc::sys_gettimeofday(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_time) => {
            frame.rax = proc::sys_time(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_times) => {
            frame.rax = sys::sys_times(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_setparam) => {
            frame.rax = sys::sys_sched_setparam(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_getparam) => {
            frame.rax = sys::sys_sched_getparam(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_setscheduler) => {
            frame.rax = sys::sys_sched_setscheduler(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_getscheduler) => {
            frame.rax = sys::sys_sched_getscheduler(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_get_priority_max) => {
            frame.rax = sys::sys_sched_get_priority_max(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_get_priority_min) => {
            frame.rax = sys::sys_sched_get_priority_min(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_sched_rr_get_interval) => {
            frame.rax = sys::sys_sched_rr_get_interval(reg(frame.rdi), reg(frame.rsi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_readahead) => {
            frame.rax = io::sys_readahead(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_fadvise64) => {
            frame.rax = io::sys_fadvise64(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_syncfs) => {
            frame.rax = io::sys_syncfs(reg(frame.rdi));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_membarrier) => {
            frame.rax = mem::sys_membarrier(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_close_range) => {
            frame.rax = fd::sys_close_range(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }

        _ => {
            if current_process().allow_test_syscalls()
                && let Some(ret) = crate::user::dispatch_test_syscall(frame)
            {
                return ret;
            }
            log_unknown_once(nr);
            frame.rax = neg_errno(errno::ENOSYS);
            SyscallReturn::Sysret
        }
    }
}

fn read_into_user(io: &ConsoleIo, user_buf: u64, count: u64) -> Result<usize, u32> {
    if count == 0 {
        return Ok(0);
    }
    let want = count.min(IO_CHUNK as u64) as usize;
    // Validate the target chunk range before blocking on stdin.
    if !user_range_valid(user_buf, want) {
        return Err(errno::EFAULT);
    }
    let mut kbuf = [0u8; IO_CHUNK];
    let n = crate::linux::process::read_console_interruptible(io, &mut kbuf[..want])?;
    if n == 0 {
        return Ok(0);
    }
    copy_to_user(user_buf, &kbuf[..n]).map_err(CopyError::to_errno)?;
    Ok(n)
}

fn write_from_user(io: &ConsoleIo, user_buf: u64, count: u64) -> Result<usize, u32> {
    if count == 0 {
        return Ok(0);
    }
    let limit = count.min(MAX_SINGLE_IO as u64) as usize;
    let mut kbuf = [0u8; IO_CHUNK];
    let mut written = 0usize;
    while written < limit {
        let chunk = (limit - written).min(IO_CHUNK);
        let addr = match user_buf.checked_add(written as u64) {
            Some(a) => a,
            None => return if written == 0 { Err(errno::EFAULT) } else { Ok(written) },
        };
        if copy_from_user(&mut kbuf[..chunk], addr).is_err() {
            return if written == 0 { Err(errno::EFAULT) } else { Ok(written) };
        }
        crate::linux::process::write_console(io, &kbuf[..chunk])?;
        written += chunk;
    }
    Ok(written)
}

fn copy_iovecs(user_iov: u64, iovcnt: u64) -> Result<alloc::vec::Vec<RawIovec>, u32> {
    let cnt = iovcnt as isize;
    if !(0..=UIO_MAXIOV).contains(&cnt) {
        return Err(errno::EINVAL);
    }
    let cnt = cnt as usize;
    if cnt == 0 {
        return Ok(alloc::vec::Vec::new());
    }
    let byte_len = cnt * size_of::<RawIovec>();
    let mut raw = vec![0u8; byte_len];
    copy_from_user(&mut raw, user_iov).map_err(CopyError::to_errno)?;
    let mut iovs = alloc::vec::Vec::with_capacity(cnt);
    let mut total_len = 0usize;
    for chunk in raw.as_chunks::<16>().0 {
        let base = u64::from_le_bytes(chunk[0..8].try_into().expect("8 bytes"));
        let len = u64::from_le_bytes(chunk[8..16].try_into().expect("8 bytes"));
        if (len as isize) < 0 {
            return Err(errno::EINVAL);
        }
        total_len = total_len.checked_add(len as usize).filter(|&t| t <= isize::MAX as usize).ok_or(errno::EINVAL)?;
        iovs.push(RawIovec { base, len });
    }
    Ok(iovs)
}

crate::ktest!(
    fn restart_with_no_handler_restarts_or_resumes() {
        // In a test process, with a signal raised on its thread through
        // `raise_for_test` and nothing delivered (an ignored signal), the
        // syscall-exit hook turns each restart code into what Linux's
        // no-handler path gives: `-ERESTARTSYS`, `-ERESTARTNOINTR` and
        // `-ERESTARTNOHAND` a restart (`rax` the syscall's number, `rip`
        // back over the `syscall`, the arguments as they were);
        // `-ERESTART_RESTARTBLOCK` `restart_syscall` (219), the restart
        // block kept with its deadline unchanged, which `restart_syscall`
        // then resumes (taking it); with no block, `restart_syscall` is
        // `-EINTR`. Each pass clears `sigpending`. A restart-looking `rax`
        // with no syscall context, or an ordinary result, is left alone.
        use crate::linux::process::{self, KernelSigaction, set_current_action};
        use crate::linux::signal::{RestartBlock, exit_to_user, interrupted_with, raise_for_test, restart_result};
        use crate::sched;
        use crate::{kassert, kassert_eq};
        use lumen_signal::Signal;
        use lumen_signal::restart::{RESTART_SYSCALL, RestartCode, SyscallExit};

        /// What the test's resume saw: its block's deadline and first argument.
        static RESUMED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
        fn resume(block: &RestartBlock) -> u64 {
            RESUMED[0].store(block.deadline.unwrap_or(0), Ordering::SeqCst);
            RESUMED[1].store(block.args[0], Ordering::SeqCst);
            block.args[0] + 100
        }
        const RIP: u64 = 0x40_1002;
        // `fcntl` and `nanosleep` (as numbers: `general::__NR_` names belong
        // to `dispatch`'s arms, which the syscall census reads).
        const NR: u64 = 72;
        const NANOSLEEP: u64 = 35;
        let eintr = neg_errno(errno::EINTR);
        process::in_test_process(move |_| -> crate::ktest::TestResult {
            let me = sched::current().ok_or("a thread")?;
            // SIGUSR1 ignored: raising it discards the pending signal.
            set_current_action(Signal::USR1, KernelSigaction { handler: 1, ..KernelSigaction::default() });
            let frame_of =
                |rax: u64| SyscallFrame { rax, rip: RIP, rdi: 3, rsi: 7, rdx: 0x1234, ..SyscallFrame::default() };
            for code in [RestartCode::Sys, RestartCode::NoIntr, RestartCode::NoHand] {
                raise_for_test(&me, Signal::USR1);
                kassert!(me.sigpending());
                let mut frame = frame_of(restart_result(code));
                exit_to_user(&mut frame, SyscallExit::new(NR));
                kassert_eq!((frame.rax, frame.rip), (NR, RIP - 2));
                kassert_eq!((frame.rdi, frame.rsi, frame.rdx), (3, 7, 0x1234));
                kassert!(!me.sigpending());
            }

            // -ERESTART_RESTARTBLOCK with a block: 219, the block kept.
            let deadline = crate::time::now_ns() + 3_000_000_000;
            let block = RestartBlock { resume, deadline: Some(deadline), args: [5, 6, 7, 8] };
            let mut frame = frame_of(finish(Err(interrupted_with(block))));
            kassert_eq!(frame.rax, restart_result(RestartCode::RestartBlock));
            raise_for_test(&me, Signal::USR1);
            exit_to_user(&mut frame, SyscallExit::new(NANOSLEEP));
            kassert_eq!((frame.rax, frame.rip), (RESTART_SYSCALL, RIP - 2));
            kassert!(!me.sigpending());
            kassert_eq!(sched::restart_block().and_then(|b| b.deadline), Some(deadline));
            // The restarted `restart_syscall` resumes it, taking it.
            let mut restarted = frame_of(RESTART_SYSCALL);
            let _ = dispatch(&mut restarted);
            kassert_eq!(restarted.rax, 105);
            kassert_eq!(RESUMED[0].load(Ordering::SeqCst), deadline);
            kassert_eq!(RESUMED[1].load(Ordering::SeqCst), 5);
            kassert!(sched::restart_block().is_none());
            // Its own exit: an ordinary result, left alone.
            exit_to_user(&mut restarted, SyscallExit::new(RESTART_SYSCALL));
            kassert_eq!((restarted.rax, restarted.rip), (105, RIP));

            // No block: `restart_syscall` is -EINTR, also when the hook
            // made the call one.
            raise_for_test(&me, Signal::USR1);
            let mut frame = frame_of(restart_result(RestartCode::RestartBlock));
            exit_to_user(&mut frame, SyscallExit::new(NANOSLEEP));
            kassert_eq!(frame.rax, RESTART_SYSCALL);
            let _ = dispatch(&mut frame);
            kassert_eq!(frame.rax, eintr);

            // A corrupt return address cannot rewind: EINTR, rip intact,
            // and a restart block is reset rather than left for a later call.
            for code in [RestartCode::NoIntr, RestartCode::RestartBlock] {
                let mut frame = frame_of(if code == RestartCode::RestartBlock {
                    finish(Err(interrupted_with(block)))
                } else {
                    restart_result(code)
                });
                frame.rip = 1;
                exit_to_user(&mut frame, SyscallExit::new(NANOSLEEP));
                kassert_eq!((frame.rax, frame.rip), (eintr, 1));
                kassert!(sched::restart_block().is_none());
            }
            // No restart context must also discard a RestartBlock result's
            // stored block, without interpreting user registers as a syscall.
            let mut frame = frame_of(finish(Err(interrupted_with(block))));
            exit_to_user(&mut frame, None);
            kassert_eq!((frame.rax, frame.rip), (restart_result(RestartCode::RestartBlock), RIP));
            kassert!(sched::restart_block().is_none());

            // No syscall context (an interrupt's return): nothing changes,
            // whatever `rax` holds; the flag is still cleared.
            raise_for_test(&me, Signal::USR1);
            let mut frame = frame_of(restart_result(RestartCode::Sys));
            exit_to_user(&mut frame, None);
            kassert_eq!((frame.rax, frame.rip), (restart_result(RestartCode::Sys), RIP));
            kassert!(!me.sigpending());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn m10_stubs_return_enosys() {
        use crate::linux::M10_SYSCALLS;
        // `setgroups` moved to M11_SYSCALLS (#653). This pins the remaining M10 rows. `stubbed` lists the numbers
        // still answered by a stub; each B/C issue removes its numbers from
        // `stubbed` only.
        let table = [
            25, 97, 115, 149, 150, 151, 152, 160, 253, 254, 255, 275, 276, 278, 285, 294, 295, 296, 319, 325, 327, 328,
        ];
        crate::kassert!(M10_SYSCALLS.iter().map(|&(nr, _)| nr).eq(table));
        let stubbed: [u32; 0] = [];
        crate::linux::process::in_test_process(move |_| -> crate::ktest::TestResult {
            // Probe all by-decision calls as well (no explicit arm).
            for nr in stubbed.into_iter().chain(crate::linux::ENOSYS_BY_DECISION_NAMES.iter().map(|&(nr, _)| nr)) {
                crate::kassert!(crate::linux::syscall_name(nr).is_some());
                for arg in [0, u64::MAX] {
                    let mut frame = SyscallFrame {
                        rax: u64::from(nr),
                        rdi: arg,
                        rsi: arg,
                        rdx: arg,
                        r10: arg,
                        r8: arg,
                        r9: arg,
                        r15: arg,
                        r14: arg,
                        r13: arg,
                        r12: arg,
                        r11: arg,
                        rbp: arg,
                        rcx: arg,
                        rbx: arg,
                        rip: arg,
                        cs: arg,
                        rflags: arg,
                        rsp: arg,
                        ss: arg,
                    };
                    let before = frame.clone();
                    crate::kassert!(matches!(dispatch(&mut frame), SyscallReturn::Sysret));
                    crate::kassert_eq!(frame.rax, neg_errno(errno::ENOSYS));
                    crate::kassert!(unknown_logged(u64::from(nr)));
                    frame.rax = before.rax;
                    crate::kassert_eq!(frame, before);
                }
            }
            Ok(())
        })?
    }
);
