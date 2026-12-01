//! Pipes, `dup*` and `mknod*` (M8 C7, ARCHITECTURE sections 8 and 10):
//! `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `mknod`, `mknodat`.

use super::at::{self, Dirfd, Fd, Mode, UserPath, UserPtr};
use super::fd::vfs;
use super::not_implemented;
use super::{copy_pod_to_user, finish};
use crate::linux::{errno, general, pipe, process};
use crate::user::CopyError;
use lumen_vfs::{DevId, InodeType, OpenFlags};

/// `pipe(fds)` (22): `pipe2(fds, 0)`.
pub(super) fn sys_pipe(fds: UserPtr) -> u64 {
    finish(pipe2(fds, OpenFlags::from_bits(0)))
}

/// `pipe2(fds, flags)` (293): create an anonymous pipe (`O_CLOEXEC` and
/// `O_NONBLOCK` accepted; `O_DIRECT` and any other flag `-EINVAL`).
/// Deviation: Linux supports O_DIRECT packet-mode pipes; Lumen does not.
pub(super) fn sys_pipe2(fds: UserPtr, flags: OpenFlags) -> u64 {
    finish(pipe2(fds, flags))
}

fn pipe2(fds: UserPtr, flags: OpenFlags) -> Result<u64, u32> {
    let allowed = OpenFlags::O_CLOEXEC | OpenFlags::O_NONBLOCK;
    if flags.0 & !allowed != 0 {
        return Err(errno::EINVAL);
    }
    let r_slot = process::reserve_current_fd().map_err(vfs)?;
    let w_slot = process::reserve_current_fd().map_err(vfs)?;
    let (read_file, write_file) = pipe::new_pipe(flags.has_nonblock())?;
    let pair = [r_slot.fd(), w_slot.fd()];
    // Copy the pair to user space before installing either descriptor so a
    // faulting pointer leaves no descriptor visible in the table.
    // SAFETY: `[i32; 2]` is 8 bytes with no padding.
    unsafe { copy_pod_to_user(fds.addr(), &pair) }.map_err(CopyError::to_errno)?;
    let cloexec = flags.has_cloexec();
    let _ = r_slot.install(read_file, cloexec);
    let _ = w_slot.install(write_file, cloexec);
    Ok(0)
}

/// `dup(oldfd)` (32): lowest free descriptor, `FD_CLOEXEC` clear.
pub(super) fn sys_dup(oldfd: Fd) -> u64 {
    finish(process::dup_current_fd_lowest(oldfd.raw()).map(|new| new as u64).map_err(vfs))
}

/// `dup2(oldfd, newfd)` (33): duplicate onto `newfd` (`FD_CLOEXEC` clear;
/// `oldfd == newfd` is a no-op if open; reserved `newfd` is `-EBUSY`).
pub(super) fn sys_dup2(oldfd: Fd, newfd: Fd) -> u64 {
    finish(process::dup_current_fd(oldfd.raw(), newfd.raw(), false).map(|new| new as u64).map_err(vfs))
}

/// `dup3(oldfd, newfd, flags)` (292): `dup2` with `O_CLOEXEC` from `flags`,
/// rejecting unknown flags or `oldfd == newfd` with `-EINVAL`.
pub(super) fn sys_dup3(oldfd: Fd, newfd: Fd, flags: OpenFlags) -> u64 {
    finish(dup3(oldfd, newfd, flags))
}

fn dup3(oldfd: Fd, newfd: Fd, flags: OpenFlags) -> Result<u64, u32> {
    if flags.0 & !OpenFlags::O_CLOEXEC != 0 {
        return Err(errno::EINVAL);
    }
    if oldfd.raw() == newfd.raw() {
        return Err(errno::EINVAL);
    }
    process::dup_current_fd(oldfd.raw(), newfd.raw(), flags.has_cloexec()).map(|new| new as u64).map_err(vfs)
}

/// `mknod(path, mode, dev)` (133): `mknodat(AT_FDCWD, path, mode, dev)`.
pub(super) fn sys_mknod(path: UserPtr, mode: Mode, dev: u32) -> u64 {
    finish(mknodat(Dirfd::Cwd, path, mode, dev))
}

/// `mknodat(dirfd, path, mode, dev)` (259): create a FIFO (`S_IFIFO`), Unix
/// domain socket node (`S_IFSOCK`), or regular file (`S_IFREG` or 0), checking
/// the file type before path lookup.
/// Deviation: S_IFCHR/S_IFBLK return EPERM even for root.
pub(super) fn sys_mknodat(dirfd: Dirfd, path: UserPtr, mode: Mode, dev: u32) -> u64 {
    finish(mknodat(dirfd, path, mode, dev))
}

fn mknodat(dirfd: Dirfd, path: UserPtr, mode: Mode, dev: u32) -> Result<u64, u32> {
    let path = UserPath::copy_in(path, false)?;
    // Type checked before lookup (Linux's `may_mknod`, ARCHITECTURE §8).
    let inode_type = match mode.bits() & general::S_IFMT {
        0 | general::S_IFREG => InodeType::File,
        general::S_IFIFO => InodeType::Fifo,
        general::S_IFSOCK => InodeType::Socket,
        general::S_IFDIR | general::S_IFCHR | general::S_IFBLK => return Err(errno::EPERM),
        _ => return Err(errno::EINVAL),
    };
    let start = at::start_dir(dirfd, &path)?;
    start.mknod(&path, inode_type, mode, DevId(u64::from(dev)))?;
    Ok(0)
}

/// `splice(fd_in, off_in, fd_out, off_out, len, flags)`: M10 stub, replaced by C2 (#602).
/// Returns ENOSYS without accessing user memory or changing process state.
pub(super) fn sys_splice(
    _fd_in: Fd,
    _off_in: UserPtr,
    _fd_out: Fd,
    _off_out: UserPtr,
    _len: usize,
    _flags: u32,
) -> u64 {
    not_implemented(general::__NR_splice)
}

/// `tee(fd_in, fd_out, len, flags)`: M10 stub, replaced by C2 (#602).
/// Returns ENOSYS without accessing user memory or changing process state.
pub(super) fn sys_tee(_fd_in: Fd, _fd_out: Fd, _len: usize, _flags: u32) -> u64 {
    not_implemented(general::__NR_tee)
}

/// `vmsplice(fd, iov, nr_segs, flags)`: M10 stub, replaced by C2 (#602).
/// Returns ENOSYS without accessing user memory or changing process state.
pub(super) fn sys_vmsplice(_fd: Fd, _iov: UserPtr, _nr_segs: usize, _flags: u32) -> u64 {
    not_implemented(general::__NR_vmsplice)
}
