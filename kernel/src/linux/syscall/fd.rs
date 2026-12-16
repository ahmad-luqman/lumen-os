//! Descriptor I/O: `read`, `write`, `close`, `fstat`, `ioctl`, `readv`,
//! `writev` (M6, through the process's FD table since #254), and M7's
//! `open`, `openat`, `lseek`; M6's `poll` is in `poll` since #371.
//!
//! Every descriptor is an open file description in the process's
//! `FdTable`. A terminal's (`VfsInode::is_tty`: `/dev/console`, which fds 0,
//! 1 and 2 start on, and `/dev/tty`) reads and writes the process's console
//! as M6 did (`read_into_user`, `write_from_user`), takes the tty `ioctl`s
//! and polls on the console's readiness; any other goes to its inode at the
//! file's offset, through a bounce buffer on the stack. Lock 0 (`pos`)
//! spans each position-based call and its user copies when the file has
//! one (a regular file, procfs file or directory); Lock 2 never spans a
//! user copy.

#[cfg(feature = "ktest")]
use alloc::vec::Vec;

use super::at::{self, Dirfd, Fd, Mode, UserPath, UserPtr};
#[cfg(feature = "ktest")]
use super::neg_errno;
use super::{
    MAX_SINGLE_IO, copy_iovecs, copy_pod_from_user, copy_pod_to_user, finish, read_into_user, write_from_user,
};
#[cfg(feature = "ktest")]
use crate::linux::process::FileRef;
use crate::linux::process::{self, AnonObj, ConsoleIo, KernelFile, with_current_console};
use crate::linux::{errno, general, ioctl};
use crate::user::{CopyError, copy_from_user, copy_to_user, user_range_valid};
#[cfg(feature = "ktest")]
use lumen_vfs::DevId;
use lumen_vfs::{InodeType, OpenFlags, SeekFrom, VfsError, VfsInode, VfsLock, WriteShape};

/// Bytes moved per step between a file and user memory: the bounce buffer,
/// on the stack (no heap, so a run's frame count is unchanged).
pub(super) const FILE_CHUNK: usize = 4096;

/// A VFS error as the positive errno a handler returns.
pub(super) fn vfs(e: VfsError) -> u32 {
    e.to_errno()
}

pub(super) fn current_io() -> ConsoleIo {
    with_current_console(|c| c.io.clone())
}

/// `n` bytes moved before an error: the count if any, else the error.
pub(super) fn partial(done: usize, err: u32) -> Result<u64, u32> {
    if done > 0 { Ok(done as u64) } else { Err(err) }
}

/// Whether a read of `inode` may hold its file's offset lock (Lock 2)
/// across `read_at`. Not on procfs: `/proc/<pid>/maps` takes the address
/// space's Lock 1 in `read_at`, and Lock 1 comes before Lock 2.
fn offset_lock_across_read(inode: &dyn VfsInode) -> bool {
    // Same predicate as open-time sequence selection, including non-default proc mounts.
    !crate::vfs::procfs::is_procfs(inode)
}

/// `n`, the bytes a filesystem says it moved of a `want`-byte chunk,
/// checked: more than it was given is a filesystem bug, logged and taken as
/// `EIO` (never passed on to the caller, nor a panic: the kernel's builds
/// keep debug assertions on, and a user's read or write must not bring it
/// down). Every chunk loop's (`read`'s, `write`'s, `pread64`'s,
/// `pwrite64`'s), before it moves an offset or a count by `n`.
pub(super) fn checked_len(n: usize, want: usize) -> Result<usize, VfsError> {
    if n > want {
        log::error!(target: "linux", "a filesystem reported {n} bytes moved of a {want}-byte chunk (a bug)");
        return Err(VfsError::Io);
    }
    Ok(n)
}

/// Read one chunk into `kbuf` at `file`'s offset and move the offset past
/// it: `(where it began, where it ended)`. Under the offset's lock across
/// the `read_at` where [`offset_lock_across_read`] allows; else from a
/// snapshot of the offset, moved after only if nothing moved it meanwhile.
fn read_chunk(
    file: &KernelFile,
    kbuf: &mut [u8],
    sequence: &mut Option<crate::vfs::procfs::SequenceRead<'_>>,
) -> Result<(u64, u64), VfsError> {
    if offset_lock_across_read(&**file.inode()) {
        let mut off = file.offset.lock();
        let pos = *off;
        let end = pos.saturating_add(checked_len(file.read_at(pos, kbuf)?, kbuf.len())? as u64);
        *off = end;
        return Ok((pos, end));
    }
    let pos = *file.offset.lock();
    #[cfg(feature = "ktest")]
    process::position_window::hold(file, process::position_window::Point::Snapshot);
    let n = match sequence {
        Some(seq) => seq.read(pos, kbuf)?,
        None => file.read_at(pos, kbuf)?,
    };
    let end = pos.saturating_add(checked_len(n, kbuf.len())? as u64);
    let mut off = file.offset.lock();
    // Defensive under Lock 0: no other position-based call can move it.
    debug_assert_eq!(*off, pos, "procfs offset changed under Lock 0");
    if *off == pos {
        *off = end;
    }
    Ok((pos, end))
}

/// Read up to `count` bytes (at most `MAX_SINGLE_IO`) from `file` at its
/// offset into user memory at `user_buf`, a chunk at a time until EOF or a
/// short read. The caller holds `pos` across the whole call when the file
/// has one (a regular file, procfs file or directory). A chunk the copy
/// refuses is given back; the equality guard remains necessary for devices,
/// whose offset another call can move without Lock 0.
fn read_file(
    file: &KernelFile,
    user_buf: u64,
    count: u64,
    sequence: &mut Option<crate::vfs::procfs::SequenceRead<'_>>,
) -> Result<u64, u32> {
    if file.inode().inode_type() == InodeType::Dir {
        return Err(errno::EISDIR);
    }
    // Linux v6.12 `fs/nsfs.c`: `ns_file_operations` has no read op, so
    // `vfs_read` rejects even 0-byte reads via `!FMODE_CAN_READ` (`-EINVAL`).
    if file.is_nsfs() {
        return Err(errno::EINVAL);
    }
    let limit = count.min(MAX_SINGLE_IO as u64) as usize;
    let mut kbuf = [0u8; FILE_CHUNK];
    let mut done = 0usize;
    while done < limit {
        let want = (limit - done).min(FILE_CHUNK);
        let Some(addr) = user_buf.checked_add(done as u64) else {
            return partial(done, errno::EFAULT);
        };
        let (pos, end) = match read_chunk(file, &mut kbuf[..want], sequence) {
            Ok(range) => range,
            Err(e) => return partial(done, vfs(e)),
        };
        let n = (end - pos) as usize;
        if n == 0 {
            break;
        }
        #[cfg(feature = "ktest")]
        process::position_window::hold(file, process::position_window::Point::ReadCopy);
        if copy_to_user(addr, &kbuf[..n]).is_err() {
            let mut off = file.offset.lock();
            if *off == end {
                *off = pos;
                if let Some(seq) = sequence {
                    seq.rewind(pos);
                }
            }
            return partial(done, errno::EFAULT);
        }
        done += n;
        if n < want {
            break;
        }
    }
    Ok(done as u64)
}

/// Per-call byte cap for `write`/`writev`/`pwrite64`: `MAX_RW_COUNT` on
/// regular files (matching Linux `rw_verify_area`, `sendfile`, and
/// `copy_file_range`), and `MAX_SINGLE_IO` on special files.
pub(super) fn write_cap(inode: &dyn VfsInode) -> usize {
    if inode.inode_type() == InodeType::File { crate::net::sock::MAX_RW_COUNT } else { MAX_SINGLE_IO }
}

/// Write one chunk (already in kernel memory) to `file` under its offset's
/// lock: at the offset, or with `O_APPEND` at the end through
/// `tmpfs::append_with_remaining` / `VfsInode::append` (the end found and
/// written in one hold of the inode's lock). `request_remaining` is the full
/// remaining byte count of the surrounding syscall (or current splice round;
/// at least `chunk.len()`) so `F_SEAL_GROW` evaluates each 2 MiB folio span
/// accurately. The offset moves past what was written; returns where it began
/// and how much.
pub(super) fn write_chunk(file: &KernelFile, chunk: &[u8], request_remaining: usize) -> Result<(u64, usize), VfsError> {
    let mut off = file.offset.lock();
    let (pos, n) = if file.status_flags() & OpenFlags::O_APPEND != 0 {
        crate::vfs::tmpfs::append_with_remaining(&**file.inode(), chunk, request_remaining)?
    } else {
        (*off, crate::vfs::tmpfs::write_at_with_remaining(&**file.inode(), *off, chunk, request_remaining)?)
    };
    let n = checked_len(n, chunk.len())?;
    *off = pos.saturating_add(n as u64);
    Ok((pos, n))
}

/// Compute the byte budget for a `write`/`writev` of `count` bytes to `file`
/// (caller holds `file.lock_pos()`), enforcing `RLIMIT_FSIZE` once across the
/// whole call so a multi-iovec short write at the limit never sends a spurious
/// `SIGXFSZ`. Regular files use `MAX_RW_COUNT` (`write_cap`); special files
/// keep `MAX_SINGLE_IO`.
fn write_file_budget(file: &KernelFile, count: u64) -> Result<usize, u32> {
    let capped = count.min(write_cap(&**file.inode()) as u64);
    super::fsize_write_budget(&**file.inode(), capped, || {
        if file.status_flags() & OpenFlags::O_APPEND != 0 {
            Ok(file.inode().stat().map_err(vfs)?.size)
        } else {
            Ok(*file.offset.lock())
        }
    })
    .map(|n| n as usize)
}

/// Write up to `limit` bytes (already checked against the per-call cap and
/// `RLIMIT_FSIZE`) from user memory at `user_buf` to `file` at its offset,
/// reporting `request_remaining` bytes left in the full syscall (which may
/// exceed `limit` across `writev` iovecs).
fn write_file_checked(file: &KernelFile, user_buf: u64, limit: usize, request_remaining: usize) -> Result<u64, u32> {
    // Linux v6.12 `vfs_write` still calls `->write` for `count == 0`, so
    // `WritePolicy::SkipRoMount` virtual control files (`uid_map`/`gid_map`)
    // enforce `-EPERM` even on a zero-length write.
    if limit == 0 && file.inode().write_policy() == lumen_vfs::WritePolicy::SkipRoMount {
        return write_chunk(file, &[], 0).map(|(_, n)| n as u64).map_err(vfs);
    }
    write_chunks_from_user(user_buf, limit, |done, chunk| {
        write_chunk(file, chunk, request_remaining - done).map(|(_, n)| n)
    })
}

/// Write up to `count` bytes (capped by `write_cap` and `RLIMIT_FSIZE`) from
/// user memory at `user_buf` to `file` at its offset, a chunk at a time: each
/// copied in first, then written under the offset's lock. With `O_APPEND` each
/// chunk goes through `tmpfs::append_with_remaining` (delegating to
/// `VfsInode::append` on non-tmpfs), which finds the end and writes there in
/// one hold of the inode's lock, so appenders on other open files can't write
/// over it; a write longer than one chunk (4 KiB) can have another appender's
/// data land between its chunks.
pub(super) fn write_file(file: &KernelFile, user_buf: u64, count: u64) -> Result<u64, u32> {
    let limit = write_file_budget(file, count)?;
    write_file_checked(file, user_buf, limit, limit)
}

/// The write side's chunk loop (`write`'s and `pwrite64`'s): copy up to
/// `limit` bytes in from user memory at `user_buf`, a chunk (up to 4 KiB) at a
/// time into a bounce buffer on the stack, and hand each to `write(done,
/// chunk)` (`done`: the bytes written before it), which says how many it
/// wrote. Checks for a pending fatal signal before each chunk (matching Linux
/// `generic_perform_write`'s per-folio `fatal_signal_pending` check), stopping
/// with the bytes written so far or `-EINTR` if none. Until all of it, a short
/// write, a copy that faults or an error: the bytes written by then if any,
/// else the errno. No lock is held across a copy in except the caller's
/// position lock, when applicable.
pub(super) fn write_chunks_from_user(
    user_buf: u64,
    limit: usize,
    mut write: impl FnMut(usize, &[u8]) -> Result<usize, VfsError>,
) -> Result<u64, u32> {
    let mut kbuf = [0u8; FILE_CHUNK];
    let mut done = 0usize;
    while done < limit {
        if super::fatal_signal_pending() {
            return partial(done, errno::EINTR);
        }
        let want = (limit - done).min(FILE_CHUNK);
        let Some(addr) = user_buf.checked_add(done as u64) else {
            return partial(done, errno::EFAULT);
        };
        if copy_from_user(&mut kbuf[..want], addr).is_err() {
            return partial(done, errno::EFAULT);
        }
        let n = match write(done, &kbuf[..want]).and_then(|n| checked_len(n, want)) {
            Ok(n) => n,
            Err(e) => return partial(done, vfs(e)),
        };
        done += n;
        if n < want {
            break;
        }
    }
    Ok(done as u64)
}

pub(super) fn sys_read(fd: Fd, buf: UserPtr, count: u64) -> u64 {
    finish(read(fd, buf, count))
}

/// PTY reads use their line discipline's canonical lines and VMIN/VTIME rules.
/// The console fallback blocks for its first byte, then reads what is queued;
/// with `O_NONBLOCK` (`FIONBIO`), empty console input returns `-EAGAIN`.
fn read_tty(file: &KernelFile, user_buf: u64, count: u64) -> Result<u64, u32> {
    if let Some(tty) = file.tty() {
        return tty.read(user_buf, count, file.is_nonblock());
    }
    let io = current_io();
    if count != 0 && file.is_nonblock() && !process::stdin_ready(&io) {
        return Err(errno::EAGAIN);
    }
    read_into_user(&io, user_buf, count).map(|n| n as u64)
}

/// Read one 8-byte `u64` from an `eventfd` or `timerfd` into `user_buf`.
///
/// Buffers shorter than 8 bytes return `-EINVAL`. After consuming the counter
/// value:
/// - `eventfd` (Linux v6.12 `fs/eventfd.c:242` `eventfd_read`): any short copy
///   returns `-EFAULT` with the value consumed.
/// - `timerfd` (Linux v6.12 `fs/timerfd.c:292` `timerfd_read_iter`): a partial
///   copy returns the bytes copied; only 0 bytes copied returns `-EFAULT`
///   (either way with ticks consumed).
fn read_to_user(anon: &AnonObj, user_buf: u64, count: u64, nonblock: bool) -> Result<u64, u32> {
    if let AnonObj::Inotify(ino) = anon {
        return ino.read(user_buf, count, nonblock);
    }
    if count < lumen_eventfd::IO_SIZE as u64 {
        return Err(errno::EINVAL);
    }
    let bytes = anon.read_u64(nonblock)?.to_ne_bytes();
    match anon {
        AnonObj::Epoll(_) | AnonObj::Inotify(_) => Err(errno::EINVAL),
        AnonObj::EventFd(_) => {
            copy_to_user(user_buf, &bytes).map_err(|_| errno::EFAULT)?;
            Ok(lumen_eventfd::IO_SIZE as u64)
        }
        AnonObj::TimerFd(_) => {
            let copied = crate::user::copy_to_user_partial(user_buf, &bytes);
            partial(copied, errno::EFAULT)
        }
    }
}

fn read(fd: Fd, buf: UserPtr, count: u64) -> Result<u64, u32> {
    let file = fd.file()?;
    if let Some(tun) = file.tun() {
        file.require_readable().map_err(vfs)?;
        return tun.transfer(buf.addr(), count, false, false, file.is_nonblock(), 0);
    }
    let _pos = file.lock_pos();
    file.require_readable().map_err(vfs)?;
    if let Some(pipe) = file.pipe() {
        let nonblock = file.is_nonblock();
        let n = pipe.read(buf.addr(), count, nonblock)?;
        drop(_pos);
        if n > 0 {
            crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_ACCESS);
        }
        return Ok(n);
    }
    if let Some(sock) = file.sock() {
        return super::socket::read_sock(&**sock, buf, count, file.is_nonblock());
    }
    if let Some(anon) = file.anon() {
        return read_to_user(anon, buf.addr(), count, file.is_nonblock());
    }
    if file.inode().is_tty() {
        return read_tty(&file, buf.addr(), count);
    }
    let mut sequence = file.read_sequence();
    let n = read_file(&file, buf.addr(), count, &mut sequence)?;
    drop(sequence);
    drop(_pos);
    if n > 0 {
        crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_ACCESS);
    }
    Ok(n)
}

/// Single-shot write (`WriteShape::SingleShot`, e.g. `/proc/<pid>/comm`):
/// checks `user_range_valid` (matching Linux's `access_ok`), copies at most
/// `min(count, max)` bytes, calls `write_at(0, ...)` once, leaves `f_pos`
/// unchanged, handles `O_APPEND` identically, and returns `count` (capped at
/// `write_cap`).
fn write_single_shot(file: &KernelFile, user_buf: u64, count: u64, max: usize) -> Result<u64, u32> {
    let len = usize::try_from(count).unwrap_or(usize::MAX);
    if !user_range_valid(user_buf, len) {
        return Err(errno::EFAULT);
    }
    let ret = count.min(write_cap(&**file.inode()) as u64);
    let take = (ret as usize).min(max);
    let mut kbuf = [0u8; 64];
    debug_assert!(take <= kbuf.len());
    if take > 0 {
        copy_from_user(&mut kbuf[..take], user_buf).map_err(|_| errno::EFAULT)?;
    }
    file.inode().write_at(0, &kbuf[..take]).map_err(vfs)?;
    Ok(ret)
}

pub(super) fn sys_write(fd: Fd, buf: UserPtr, count: u64) -> u64 {
    finish(write(fd, buf, count))
}

fn write(fd: Fd, buf: UserPtr, count: u64) -> Result<u64, u32> {
    let file = fd.file()?;
    if let Some(tun) = file.tun() {
        file.require_writable().map_err(vfs)?;
        return tun.transfer(buf.addr(), count, false, true, file.is_nonblock(), 0);
    }
    let _pos = file.lock_pos();
    file.require_writable().map_err(vfs)?;
    if let Some(pipe) = file.pipe() {
        let nonblock = file.is_nonblock();
        let n = pipe.write(buf.addr(), count, nonblock)?;
        drop(_pos);
        if n > 0 {
            crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_MODIFY);
        }
        return Ok(n);
    }
    if let Some(sock) = file.sock() {
        return super::socket::write_sock(&**sock, buf, count, file.is_nonblock());
    }
    if let Some(anon) = file.anon() {
        return match anon {
            AnonObj::EventFd(ev) => ev.write(buf.addr(), count, file.is_nonblock()),
            // Linux v6.12: eventpoll, timerfd and inotify have no write handler.
            AnonObj::Epoll(_) | AnonObj::TimerFd(_) | AnonObj::Inotify(_) => Err(errno::EINVAL),
        };
    }
    if let Some(tty) = file.tty() {
        return tty.write(buf.addr(), count, file.is_nonblock());
    }
    if file.inode().is_tty() {
        return write_from_user(&current_io(), buf.addr(), count).map(|n| n as u64);
    }
    if let WriteShape::SingleShot { max } = file.inode().write_shape() {
        let n = write_single_shot(&file, buf.addr(), count, max)?;
        drop(_pos);
        if n > 0 {
            crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_MODIFY);
        }
        return Ok(n);
    }
    let n = write_file(&file, buf.addr(), count)?;
    drop(_pos);
    if n > 0 {
        crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_MODIFY);
    }
    Ok(n)
}

pub(super) fn sys_close(fd: Fd) -> u64 {
    finish(process::close_current_fd(fd.raw()).map(|()| 0).map_err(vfs))
}

pub(super) fn sys_fstat(fd: Fd, statbuf: UserPtr) -> u64 {
    finish(fstat(fd, statbuf))
}

fn fstat(fd: Fd, statbuf: UserPtr) -> Result<u64, u32> {
    let file = fd.file()?;
    let m = file.inode().stat().map_err(vfs)?;
    drop(file);
    at::write_stat(statbuf, &m)?;
    Ok(0)
}

pub(super) fn sys_ioctl(fd: Fd, req: u32, arg: u64) -> u64 {
    finish(ioctl(fd, req, arg))
}

fn ioctl(fd: Fd, cmd: u32, arg: u64) -> Result<u64, u32> {
    let file = fd.file()?;
    file.require_non_path().map_err(vfs)?;
    if let Some(tun) = file.tun() {
        crate::vfs::tun::check()?;
        if !matches!(cmd, ioctl::FIOCLEX | ioctl::FIONCLEX | ioctl::FIONBIO) {
            return tun.ioctl(cmd, arg);
        }
    }
    if let Some(vfio) = file.vfio() {
        if !matches!(cmd, ioctl::FIOCLEX | ioctl::FIONCLEX | ioctl::FIONBIO) {
            return vfio.ioctl(cmd, arg);
        }
        crate::vfs::vfio::check()?;
    }
    match cmd {
        ioctl::FIOCLEX | ioctl::FIONCLEX => {
            let cloexec = cmd == ioctl::FIOCLEX;
            process::set_current_cloexec(fd.raw(), cloexec).map_err(vfs)?;
            Ok(0)
        }
        ioctl::FIONBIO => {
            // SAFETY: an `int`: every bit pattern is a valid `i32`.
            let on = unsafe { copy_pod_from_user::<i32>(arg) }.map_err(CopyError::to_errno)?;
            file.set_nonblock(on != 0).map_err(vfs)?;
            Ok(0)
        }
        _ if file.tty().is_some() => file.tty().unwrap().ioctl(cmd, arg, file.is_readable()),
        ioctl::FIONREAD => {
            let n = if let Some(pipe) = file.pipe() {
                pipe.fionread()
            } else if let Some(sock) = file.sock() {
                sock.fionread()?
            } else if let Some(AnonObj::Inotify(ino)) = file.anon() {
                ino.fionread()
            } else {
                return Err(errno::ENOTTY);
            };
            let n = i32::try_from(n).unwrap_or(i32::MAX);
            // SAFETY: `i32` is 4 bytes with no padding.
            unsafe { copy_pod_to_user(arg, &n) }.map_err(CopyError::to_errno)?;
            Ok(0)
        }
        ioctl::TIOCOUTQ => {
            let Some(sock) = file.sock() else {
                return Err(errno::ENOTTY);
            };
            let n = sock.tiocoutq()?;
            let n = i32::try_from(n).unwrap_or(i32::MAX);
            // SAFETY: `i32` is 4 bytes with no padding.
            unsafe { copy_pod_to_user(arg, &n) }.map_err(CopyError::to_errno)?;
            Ok(0)
        }
        ioctl::SIOCGIFNAME
        | ioctl::SIOCGIFCONF
        | ioctl::SIOCGIFFLAGS
        | ioctl::SIOCGIFADDR
        | ioctl::SIOCGIFNETMASK
        | ioctl::SIOCGIFMTU
        | ioctl::SIOCGIFHWADDR
        | ioctl::SIOCGIFINDEX
            if file.sock().is_some() =>
        {
            let sock = file.sock().unwrap();
            crate::net::stack::netdev_ioctl(cmd, sock.family(), arg, &sock.net_namespace())
        }
        _ if file.inode().is_tty() => tty_ioctl(cmd, arg),
        _ => Err(errno::ENOTTY),
    }
}

/// A terminal's `ioctl`s (M6's): `TCGETS`, `TCSETS*`, `TIOCGWINSZ`.
fn tty_ioctl(cmd: u32, arg: u64) -> Result<u64, u32> {
    if cmd == ioctl::TCGETS {
        let t = with_current_console(|c| c.termios);
        // SAFETY: `general::termios` is 36 bytes with zero implicit padding.
        unsafe { copy_pod_to_user(arg, &t) }.map_err(CopyError::to_errno)?;
        return Ok(0);
    }
    if cmd == ioctl::TCSETS || cmd == ioctl::TCSETSW || cmd == ioctl::TCSETSF {
        // SAFETY: `general::termios` is 36 integer bytes; all bit patterns are valid.
        let t = unsafe { copy_pod_from_user::<general::termios>(arg) }.map_err(CopyError::to_errno)?;
        with_current_console(|c| c.termios = t);
        return Ok(0);
    }
    if cmd == ioctl::TIOCGWINSZ {
        let (ws_row, ws_col) = match current_io() {
            ConsoleIo::Vt(_) => crate::term::status()
                .map(|t| {
                    let rows = u16::try_from(t.rows).ok().filter(|&n| n > 0).unwrap_or(25);
                    let cols = u16::try_from(t.cols).ok().filter(|&n| n > 0).unwrap_or(80);
                    (rows, cols)
                })
                .unwrap_or((25, 80)),
            ConsoleIo::Serial | ConsoleIo::Capture => (25, 80),
            ConsoleIo::Pty(tty) => {
                let ws = tty.winsize();
                (ws.ws_row, ws.ws_col)
            }
        };
        let ws = general::winsize { ws_row, ws_col, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: `general::winsize` is 4 `u16`s (8 bytes) with zero padding.
        unsafe { copy_pod_to_user(arg, &ws) }.map_err(CopyError::to_errno)?;
        return Ok(0);
    }
    Err(errno::ENOTTY)
}

pub(super) fn sys_readv(fd: Fd, iov: UserPtr, iovcnt: u64) -> u64 {
    finish(readv(fd, iov, iovcnt))
}

fn readv(fd: Fd, iov: UserPtr, iovcnt: u64) -> Result<u64, u32> {
    let file = fd.file()?;
    if let Some(tun) = file.tun() {
        file.require_readable().map_err(vfs)?;
        return tun.transfer(iov.addr(), iovcnt, true, false, file.is_nonblock(), 0);
    }
    let _pos = file.lock_pos();
    file.require_readable().map_err(vfs)?;
    // Like Linux v6.12 vfs_readv's FMODE_CAN_READ check, reject epoll and nsfs
    // before importing iovecs, including empty or faulting vectors.
    if matches!(file.anon(), Some(AnonObj::Epoll(_))) || file.is_nsfs() {
        return Err(errno::EINVAL);
    }
    let iovs = copy_iovecs(iov.addr(), iovcnt)?;
    if let Some(sock) = file.sock() {
        return super::socket::readv_sock(&**sock, &iovs, file.is_nonblock());
    }
    if let Some(anon) = file.anon() {
        if let AnonObj::Inotify(ino) = anon {
            // Linux v6.12 `inotify_fops` implements `.read` (not `.read_iter`),
            // so `do_loop_readv_writev` invokes `inotify_read` per iovec with
            // the fd's own `O_NONBLOCK` flag, stopping on any short read or error.
            if iovs.iter().all(|span| span.len == 0) {
                return Ok(0);
            }
            let mut total = 0usize;
            for (idx, span) in iovs.iter().enumerate() {
                if idx > 0 && span.len == 0 {
                    continue;
                }
                match ino.read(span.base, span.len, file.is_nonblock()) {
                    Ok(n) => {
                        total += n as usize;
                        if n < span.len {
                            break;
                        }
                    }
                    Err(e) => return partial(total, e),
                }
            }
            return Ok(total as u64);
        }
        // Linux v6.12 `fs/read_write.c` `vfs_readv`: 0 total bytes returns 0;
        // otherwise `eventfd_read` (`fs/eventfd.c:242`, short copy -> `-EFAULT`)
        // and `timerfd_read_iter` (`fs/timerfd.c:292`, partial copy returns
        // bytes copied, 0 -> `-EFAULT`) require >= 8 bytes and scatter the
        // 8-byte u64 across the iovecs (`copy_to_iter`).
        let planned: usize = iovs.iter().map(|span| span.len as usize).sum();
        if planned == 0 {
            return Ok(0);
        }
        if planned < lumen_eventfd::IO_SIZE {
            return Err(errno::EINVAL);
        }
        let bytes = anon.read_u64(file.is_nonblock())?.to_ne_bytes();
        let mut rem = &bytes[..];
        let mut copied = 0usize;
        for span in &iovs {
            if rem.is_empty() {
                break;
            }
            let (chunk, rest) = rem.split_at(rem.len().min(span.len as usize));
            if !chunk.is_empty() {
                let n = crate::user::copy_to_user_partial(span.base, chunk);
                copied += n;
                if n < chunk.len() {
                    break;
                }
            }
            rem = rest;
        }
        return match anon {
            AnonObj::EventFd(_) => {
                if copied == lumen_eventfd::IO_SIZE {
                    Ok(lumen_eventfd::IO_SIZE as u64)
                } else {
                    Err(errno::EFAULT)
                }
            }
            AnonObj::TimerFd(_) => partial(copied, errno::EFAULT),
            AnonObj::Epoll(_) | AnonObj::Inotify(_) => Err(errno::EINVAL),
        };
    }
    if let Some(pipe) = file.pipe() {
        // copy_iovecs already checked that the sum fits isize::MAX.
        let planned = iovs.iter().map(|span| span.len as usize).sum();
        let n = pipe.read_with(planned, file.is_nonblock(), |mut offset, mut buf| {
            let mut copied = 0;
            for span in &iovs {
                if offset >= span.len as usize {
                    offset -= span.len as usize;
                    continue;
                }
                let n = buf.len().min(span.len as usize - offset);
                let Some(addr) = span.base.checked_add(offset as u64) else { return copied };
                let moved = crate::user::copy_to_user_partial(addr, &buf[..n]);
                copied += moved;
                if moved < n {
                    return copied;
                }
                buf = &buf[n..];
                if buf.is_empty() {
                    return copied;
                }
                offset = 0;
            }
            debug_assert!(false, "pipe read requested bytes beyond the checked iovec total");
            copied
        })?;
        drop(_pos);
        if n > 0 {
            crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_ACCESS);
        }
        return Ok(n);
    }
    if file.inode().is_tty() {
        // Standard tty short-read semantics: return as soon as the first
        // non-empty span receives data (or EOF/error) so musl
        // `__stdio_read` never hangs trying to fill trailing iovecs.
        return match iovs.iter().find(|span| span.len != 0) {
            Some(span) => read_tty(&file, span.base, span.len),
            None => Ok(0),
        };
    }
    let mut sequence = file.read_sequence();
    // Any other file: every span in turn, stopping at a short span: EOF,
    // or an error past a page boundary, which the next call returns if it
    // happens again (the page cache's short count, #321).
    let mut total = 0usize;
    let mut err = None;
    for span in iovs {
        if span.len == 0 {
            continue;
        }
        let room = MAX_SINGLE_IO - total;
        if room == 0 {
            break;
        }
        let want = span.len.min(room as u64);
        match read_file(&file, span.base, want, &mut sequence) {
            Ok(n) => {
                total += n as usize;
                if n < want {
                    break;
                }
            }
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    drop(sequence);
    drop(_pos);
    if total > 0 {
        crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_ACCESS);
    }
    match err {
        Some(e) => partial(total, e),
        None => Ok(total as u64),
    }
}

pub(super) fn sys_writev(fd: Fd, iov: UserPtr, iovcnt: u64) -> u64 {
    finish(writev(fd, iov, iovcnt))
}

fn writev(fd: Fd, iov: UserPtr, iovcnt: u64) -> Result<u64, u32> {
    let file = fd.file()?;
    writev_file(&file, iov, iovcnt)
}

/// Write through the retained description, including current-position updates.
pub(super) fn writev_file(file: &process::IoFile, iov: UserPtr, iovcnt: u64) -> Result<u64, u32> {
    if let Some(tun) = file.tun() {
        file.require_writable().map_err(vfs)?;
        return tun.transfer(iov.addr(), iovcnt, true, true, file.is_nonblock(), 0);
    }
    let _pos = file.lock_pos();
    file.require_writable().map_err(vfs)?;
    // Linux v6.12 `fs/read_write.c` `vfs_writev` checks `FMODE_CAN_WRITE`
    // (`-EINVAL`) before `import_iovec`, so a non-writable anon file such as
    // epoll or timerfd (no write handler) returns `-EINVAL` even
    // for a faulting `iov` pointer.
    if file.anon().is_some_and(|anon| !anon.can_write()) {
        return Err(errno::EINVAL);
    }
    let iovs = copy_iovecs(iov.addr(), iovcnt)?;
    if let Some(sock) = file.sock() {
        return super::socket::writev_sock(&**sock, &iovs, file.is_nonblock());
    }
    if let Some(anon) = file.anon() {
        return match anon {
            AnonObj::EventFd(ev) => {
                // Linux v6.12 `fs/read_write.c` `vfs_writev` +
                // `do_loop_readv_writev`: total length 0 returns 0; otherwise
                // `eventfd_fops` defines `.write` (not `.write_iter`), so
                // `iov_iter_init` passes a leading zero-length segment as is
                // (`eventfd_write` len=0 -> `-EINVAL`), while
                // `iov_iter_advance` skips zero-length segments only after a
                // write.
                if iovs.iter().all(|s| s.len == 0) {
                    return Ok(0);
                }
                let mut total = 0usize;
                for (idx, span) in iovs.iter().enumerate() {
                    if idx > 0 && span.len == 0 {
                        continue;
                    }
                    match ev.write(span.base, span.len, file.is_nonblock()) {
                        Ok(n) => {
                            total += n as usize;
                            if n < span.len {
                                break;
                            }
                        }
                        Err(e) => return partial(total, e),
                    }
                }
                Ok(total as u64)
            }
            AnonObj::Epoll(_) | AnonObj::TimerFd(_) | AnonObj::Inotify(_) => Err(errno::EINVAL),
        };
    }
    if let Some(pipe) = file.pipe() {
        let nonblock = file.is_nonblock();
        // copy_iovecs already checked that the sum fits isize::MAX.
        let planned = iovs.iter().map(|span| span.len as usize).sum();
        let n = pipe.write_with(planned, nonblock, |mut offset, mut buf| {
            for span in &iovs {
                if offset >= span.len as usize {
                    offset -= span.len as usize;
                    continue;
                }
                let n = buf.len().min(span.len as usize - offset);
                let addr = span.base.checked_add(offset as u64).ok_or(errno::EFAULT)?;
                copy_from_user(&mut buf[..n], addr).map_err(|_| errno::EFAULT)?;
                buf = &mut buf[n..];
                if buf.is_empty() {
                    return Ok(());
                }
                offset = 0;
            }
            debug_assert!(false, "pipe write requested bytes beyond the checked iovec total");
            Err(errno::EFAULT)
        })?;
        drop(_pos);
        if n > 0 {
            crate::vfs::inotify::notify_fd(file, lumen_inotify::IN_MODIFY);
        }
        return Ok(n);
    }
    let tty = file.inode().is_tty().then(current_io);
    if let WriteShape::SingleShot { max } = file.inode().write_shape() {
        // Linux v6.12 `vfs_writev` + `do_loop_readv_writev`: total length 0
        // returns 0 without invoking `.write`; otherwise each non-empty segment
        // runs `.write` in turn (last segment wins), stopping on a fault with
        // the bytes written so far, and emitting `IN_MODIFY` once if > 0.
        let cap = write_cap(&**file.inode()) as u64;
        let mut total = 0u64;
        let mut err = None;
        for span in &iovs {
            if span.len == 0 {
                continue;
            }
            let room = cap - total;
            if room == 0 {
                break;
            }
            let want = span.len.min(room);
            match write_single_shot(file, span.base, want, max) {
                Ok(n) => {
                    total += n;
                    if n < want {
                        break;
                    }
                }
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        drop(_pos);
        if total > 0 {
            crate::vfs::inotify::notify_fd(file, lumen_inotify::IN_MODIFY);
        }
        return match err {
            Some(e) => partial(total as usize, e),
            None => Ok(total),
        };
    }
    if tty.is_none()
        && file.tty().is_none()
        && file.inode().write_policy() == lumen_vfs::WritePolicy::SkipRoMount
        && iovs.iter().all(|s| s.len == 0)
    {
        return write_chunk(file, &[], 0).map(|(_, n)| n as u64).map_err(vfs);
    }
    let total_planned: u64 = iovs.iter().map(|s| s.len).sum();
    let budget = write_file_budget(file, total_planned)?;
    let mut total = 0usize;
    let mut err = None;
    for span in iovs {
        if span.len == 0 {
            continue;
        }
        let room = budget - total;
        if room == 0 {
            break;
        }
        let want = span.len.min(room as u64);
        let wrote = match tty {
            _ if file.tty().is_some() => file.tty().unwrap().write(span.base, want, file.is_nonblock()),
            Some(ref io) => write_from_user(io, span.base, want).map(|n| n as u64),
            None => write_file_checked(file, span.base, want as usize, room),
        };
        match wrote {
            Ok(n) => {
                total += n as usize;
                if n < want {
                    break;
                }
            }
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    drop(_pos);
    if total > 0 && tty.is_none() && file.tty().is_none() {
        crate::vfs::inotify::notify_fd(file, lumen_inotify::IN_MODIFY);
    }
    match err {
        Some(e) => partial(total, e),
        None => Ok(total as u64),
    }
}

/// `open(path, flags, mode)` (2): `openat(AT_FDCWD, ...)`.
pub(super) fn sys_open(path: UserPtr, flags: OpenFlags, mode: Mode) -> u64 {
    finish(openat(Dirfd::Cwd, path, flags, mode))
}

/// `openat(dirfd, path, flags, mode)` (257).
pub(super) fn sys_openat(dirfd: Dirfd, path: UserPtr, flags: OpenFlags, mode: Mode) -> u64 {
    finish(openat(dirfd, path, flags, mode))
}

fn openat(dirfd: Dirfd, path: UserPtr, flags: OpenFlags, mode: Mode) -> Result<u64, u32> {
    let path = UserPath::copy_in(path, false)?;
    // Linux takes the slot right after copying the path in: a full table
    // refuses before the dirfd is looked at or anything is opened or created.
    let slot = process::reserve_current_fd().map_err(vfs)?;
    let start = at::start_dir(dirfd, &path)?;
    // `O_TRUNC` without `O_PATH` truncates a regular file (`O_PATH` opens
    // without truncating).
    let truncating = flags.has_trunc() && !flags.is_path();
    let opened = start.open(&path, flags, mode)?;
    let mut file = KernelFile::from_opened(opened).map_err(vfs)?;
    if truncating && file.inode().inode_type() == InodeType::File {
        // `open_inode_guarded_with_truncate_error` truncated it to 0:
        // unmap every address space's pages, as `truncate` does.
        super::unmap_past(&**file.inode(), 0);
    }
    if let Some(memfd_path) = crate::vfs::tmpfs::memfd_path(&**file.inode()) {
        file.path = memfd_path;
    } else if file.inode().pseudo_path().is_none()
        && let Some(full) = start.display_path(&file.path)
    {
        file.path = full;
    }
    if !flags.is_path() && matches!(file.inode().inode_type(), InodeType::Anon | InodeType::Socket) {
        // Anonymous inodes (`alloc_anon_inode`, Linux v6.12 `fs/inode.c`) and
        // sockets (`inode_init_always` leaves `i_fop = &no_open_fops` via
        // `sock_alloc`, Linux v6.12 `fs/inode.c` / `net/socket.c`) — as well
        // as on-disk `S_IFSOCK` nodes (C1) — refuse open with `-ENXIO` unless
        // `O_PATH` is set.
        return Err(errno::ENXIO);
    }
    if !flags.is_path() && file.inode().inode_type() == InodeType::Fifo {
        let end = crate::linux::pipe::open_fifo(file.inode(), file.access_mode(), flags.has_nonblock())?;
        file.attach_pipe_end(end);
    }
    let file = crate::vfs::devpts::open(file, flags)?;
    // Fifo and CharDevice defer IN_OPEN until after `open_fifo` and
    // `devpts::open` succeed so failed opens never emit an unpaired IN_OPEN.
    if !flags.is_path() && matches!(file.inode().inode_type(), InodeType::Fifo | InodeType::CharDevice) {
        crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_OPEN);
    }
    #[cfg(feature = "ktest")]
    process::open_install_window();
    let fd = slot.install(file, flags.has_cloexec());
    Ok(fd as u64)
}

/// The offset `whence` and `delta` name from `cur` (and the file's `size`,
/// asked only for `SEEK_END`): `EINVAL` if it is negative or past
/// `i64::MAX` (an `loff_t`), or `whence` is none of the three.
fn seek_target(whence: u32, delta: i64, cur: u64, size: impl FnOnce() -> Result<u64, u32>) -> Result<u64, u32> {
    let whence = i32::try_from(whence).map_err(|_| errno::EINVAL)?;
    let base = match SeekFrom::from_raw(whence, delta).map_err(vfs)? {
        SeekFrom::Start(_) => 0,
        SeekFrom::Current(_) => cur,
        SeekFrom::End(_) => size()?,
    };
    let base = i64::try_from(base).map_err(|_| errno::EINVAL)?;
    match base.checked_add(delta) {
        Some(new) if new >= 0 => Ok(new as u64),
        _ => Err(errno::EINVAL),
    }
}

/// `lseek(fd, offset, whence)` (8).
pub(super) fn sys_lseek(fd: Fd, offset: u64, whence: u32) -> u64 {
    finish(lseek(fd, offset as i64, whence))
}

fn lseek(fd: Fd, delta: i64, whence: u32) -> Result<u64, u32> {
    let file = fd.file()?;
    let _pos = file.lock_pos();
    file.require_non_path().map_err(vfs)?;
    if file.inode().is_tty() || file.is_nsfs() || file.tun().is_some() {
        return Err(errno::ESPIPE);
    }
    match file.inode().inode_type() {
        // A directory's position is its cursor (`rewinddir`, `seekdir`);
        // its end means nothing.
        InodeType::Dir => {
            let mut cursor = file.dir_cursor.lock();
            let new = seek_target(whence, delta, *cursor, || Err(errno::EINVAL))?;
            *cursor = new;
            Ok(new)
        }
        // `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`: always
        // at 0, whatever is asked (Linux's `null_lseek`; their offset is
        // never read).
        InodeType::CharDevice => Ok(0),
        // Anonymous inodes (`anon_inodefs`): Linux's `noop_llseek` leaves
        // `f_pos` unchanged and returns it.
        InodeType::Anon => Ok(*file.offset.lock()),
        InodeType::Fifo | InodeType::Socket => Err(errno::ESPIPE),
        _ => {
            let mut off = file.offset.lock();
            let new = seek_target(whence, delta, *off, || file.inode().stat().map(|m| m.size).map_err(vfs))?;
            *off = new;
            Ok(new)
        }
    }
}

/// Copy `path` and a NUL into the test process's user memory, in slot
/// `slot`, for a handler's path argument: 16 slots of 256 bytes, slot `n`
/// at `KTEST_USER_VA + n * 256`, filling the first page (so a test's own
/// bytes there are overwritten). A path that wouldn't fit its slot with
/// its NUL, or a slot past 15, is refused. A raw buffer a test keeps in
/// the first page shares it with the slots (`+ 1024`, `+ 2048` and
/// `+ 3072` are slots 4, 8 and 12): such a test keeps its paths clear of
/// its buffers.
#[cfg(feature = "ktest")]
pub(super) fn ktest_user_path(slot: u64, path: &[u8]) -> Result<UserPtr, &'static str> {
    if slot >= KTEST_PATH_SLOTS {
        return Err("a ktest path slot past the first page");
    }
    if path.len() >= KTEST_PATH_SLOT_LEN as usize {
        return Err("a ktest path longer than its slot");
    }
    let addr = process::KTEST_USER_VA + slot * KTEST_PATH_SLOT_LEN;
    let mut bytes = path.to_vec();
    bytes.push(0);
    copy_to_user(addr, &bytes).map_err(|_| "copy a path into user memory")?;
    Ok(at::reg(addr))
}

/// [`ktest_user_path`]'s slots: how many, and the bytes in each.
#[cfg(feature = "ktest")]
const KTEST_PATH_SLOTS: u64 = 16;
#[cfg(feature = "ktest")]
const KTEST_PATH_SLOT_LEN: u64 = 256;

#[cfg(feature = "ktest")]
fn ktest_flags(bits: u32) -> OpenFlags {
    OpenFlags::from_bits(bits)
}

/// A handler's return value as the fd it opened.
#[cfg(feature = "ktest")]
pub(super) fn ktest_fd(ret: u64) -> Result<Fd, &'static str> {
    if ret < lumen_vfs::MAX_FDS as u64 { Ok(at::reg(ret)) } else { Err("the open failed") }
}

/// [`ktest_fd`] for `call` on `path` (`open`, say, or `fcntl(F_DUPFD)`):
/// when `ret` isn't a descriptor, a `ktest::diag` line names the call, the
/// path and what the handler returned.
#[cfg(feature = "ktest")]
pub(super) fn ktest_fd_of(ret: u64, call: &str, path: &[u8]) -> Result<Fd, &'static str> {
    ktest_fd(ret).inspect_err(|why| {
        crate::ktest::diag(format_args!("{why}: {call} {} gave {}", lumen_vfs::Escaped(path), ret as i64));
    })
}

/// `open(path, flags, 0o644)` through the handler, `path` copied into path
/// slot `slot` of the test process's user memory: the descriptor. A file
/// `O_CREAT` makes is `0o644` less the umask (the mode means nothing
/// without it); a test of another mode calls `sys_open` itself. A failed
/// open's `ktest::diag` line names the path and what the handler returned
/// ([`ktest_fd_of`]).
#[cfg(feature = "ktest")]
pub(super) fn ktest_open(slot: u64, path: &[u8], flags: u32) -> Result<Fd, &'static str> {
    let user = ktest_user_path(slot, path)
        .inspect_err(|why| crate::ktest::diag(format_args!("{why}: {}", lumen_vfs::Escaped(path))))?;
    ktest_fd_of(sys_open(user, ktest_flags(flags), at::reg(0o644)), "open", path)
}

/// A new descriptor of the current process on `inode` with `flags`, with
/// no lookup (`OpenFile::new_unchecked_flags`): how ktests reach a volume
/// no mount holds. `path` is the open file's path, as `/proc/<pid>/maps`
/// and `/proc/<pid>/fd` show it, and a failure's `ktest::diag` line.
#[cfg(feature = "ktest")]
pub(super) fn ktest_install(
    inode: &alloc::sync::Arc<dyn VfsInode>,
    path: &[u8],
    flags: u32,
) -> Result<Fd, &'static str> {
    let file = if inode.inode_type() == InodeType::Dir {
        // A syscall dirfd must carry a Path even for a standalone test volume.
        // Give an unmounted fixture its own detached view; real mounts use
        // the unique boot Path instead of guessing a bind's policy.
        let location = lumen_vfs::VfsCacheOps::inode_path(crate::vfs::tables(), inode)
            .and_then(|path| path.map_or_else(|| crate::vfs::namespace::anonymous_path(inode.clone()), Ok))
            .map_err(|e| ktest_failed_at("fixture directory path", path, e))?;
        let opened = lumen_vfs::open_inode_guarded(
            crate::vfs::tables(),
            lumen_vfs::resolve::LookupStart::Path { root: &location, start: &location },
            b".",
            ktest_flags(flags),
            0,
            0,
        )
        .map_err(|e| ktest_failed_at("open fixture directory", path, e))?;
        KernelFile::from_opened(opened)
    } else {
        KernelFile::new_unchecked_flags(
            alloc::sync::Arc::clone(inode),
            alloc::sync::Arc::from(path),
            ktest_flags(flags),
        )
    }
    .map_err(|e| ktest_failed_at("open the inode", path, e))?;
    ktest_install_file(file)
}

/// `file` (opened however a ktest likes, in any process) as a new
/// descriptor of the current process, without close-on-exec.
#[cfg(feature = "ktest")]
pub(super) fn ktest_install_file(file: KernelFile) -> Result<Fd, &'static str> {
    let path = alloc::sync::Arc::clone(&file.path);
    let raw = process::install_current_fd(file, false).map_err(|e| ktest_failed_at("install the fd", &path, e))?;
    Ok(at::reg(u64::from(raw as u32)))
}

/// `why`, after a `ktest::diag` line naming `path` and the error: which of
/// a ktest's opens (or removals) failed, and how.
#[cfg(feature = "ktest")]
pub(super) fn ktest_failed_at(why: &'static str, path: &[u8], e: VfsError) -> &'static str {
    crate::ktest::diag(format_args!("{why} at {}: {e:?}", lumen_vfs::Escaped(path)));
    why
}

/// A file at `path` (in `/tmp`) holding `data`, open `O_RDWR` as `fd`
/// (through [`ktest_open`] in path slot 3, overwriting what a caller kept
/// there): its name removed again when dropped, so a failing check, which
/// returns early, leaves no file behind for the next run, nor does a
/// failing `new`. Dropping it doesn't close `fd`, which stays open until
/// the test process ends; it can't leave that process (it isn't `Send`,
/// so `in_test_process` can't return it). Its fields are private, so the
/// path `Drop` removes is the one `new` checked.
#[cfg(feature = "ktest")]
pub(super) struct KtestTmpFile {
    path: &'static [u8],
    fd: Fd,
    inode: alloc::sync::Arc<dyn VfsInode>,
    _in_its_process: core::marker::PhantomData<*const ()>,
}

#[cfg(feature = "ktest")]
impl KtestTmpFile {
    pub(super) fn new(path: &'static [u8], data: &[u8]) -> Result<Self, &'static str> {
        // Absolute, so that `Drop` (which unlinks from `/`) removes the
        // file `open` (which starts at the cwd) made.
        if !path.starts_with(b"/tmp/") {
            return Err("a KtestTmpFile's path starts with /tmp/");
        }
        let _ = ktest_unlink(path); // an earlier run's, if it crashed
        // A step of the open after its create (making the open file, or
        // installing it) can fail, and so can the lookup: either way, no
        // file is left behind.
        let (fd, inode) = ktest_open(3, path, OpenFlags::O_RDWR | OpenFlags::O_CREAT)
            .and_then(|fd| {
                let file = fd.file().map_err(|e| {
                    crate::ktest::diag(format_args!("look up the fd of {}: {e}", lumen_vfs::Escaped(path)));
                    "look up the new fd"
                })?;
                Ok((fd, alloc::sync::Arc::clone(file.inode())))
            })
            .inspect_err(|_| {
                let _ = ktest_unlink(path);
            })?;
        // From here on an early return drops `tmp`, which unlinks it.
        let tmp = Self { path, fd, inode, _in_its_process: core::marker::PhantomData };
        let wrote = tmp.inode.write_at(0, data);
        if wrote != Ok(data.len()) {
            crate::ktest::diag(format_args!("write {} bytes at {}: {wrote:?}", data.len(), lumen_vfs::Escaped(path)));
            return Err("write");
        }
        Ok(tmp)
    }

    /// The file's path, under `/tmp/`.
    pub(super) fn path(&self) -> &'static [u8] {
        self.path
    }

    /// The descriptor `new` opened, `O_RDWR`.
    pub(super) fn fd(&self) -> Fd {
        self.fd
    }

    /// The file's inode.
    pub(super) fn inode(&self) -> &alloc::sync::Arc<dyn VfsInode> {
        &self.inode
    }
}

#[cfg(feature = "ktest")]
impl Drop for KtestTmpFile {
    fn drop(&mut self) {
        // Gone already where a test unlinks it; any other failure (which
        // a drop can't fail the test with) gets a `ktest::diag` line.
        if let Err(e) = ktest_unlink(self.path)
            && e != VfsError::NoEnt
        {
            ktest_failed_at("remove the KtestTmpFile", self.path, e);
        }
    }
}

/// Remove the file `path` (from `/`), handing back the error: a caller
/// that wants a test error maps it through [`ktest_failed_at`], which
/// names the path; a cleanup that may find it gone already looks for
/// `NoEnt`.
#[cfg(feature = "ktest")]
pub(super) fn ktest_unlink(path: &[u8]) -> Result<(), VfsError> {
    lumen_vfs::unlink_at(crate::vfs::tables(), None, path, false)
}

crate::ktest!(
    fn fd_openat_takes_the_lowest_free_slot_and_refuses_past_1024() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let null = ktest_user_path(0, b"/dev/null")?;
            let rd = ktest_flags(OpenFlags::O_RDONLY);
            let mode: Mode = at::reg(0);
            kassert_eq!(sys_openat(Dirfd::Cwd, null, rd, mode), 3);
            kassert_eq!(sys_open(null, rd, mode), 4);
            kassert_eq!(sys_close(at::reg(3)), 0);
            kassert_eq!(sys_openat(Dirfd::Cwd, null, rd, mode), 3);
            // A console fd's slot is as free as any once closed.
            kassert_eq!(sys_close(at::reg(1)), 0);
            kassert_eq!(sys_open(null, rd, mode), 1);
            for want in 5..lumen_vfs::MAX_FDS as u64 {
                let got = sys_open(null, rd, mode);
                if got != want {
                    crate::ktest::diag(format_args!("open #{want} gave {got:#x}"));
                    return Err("an open didn't take the lowest free slot");
                }
            }
            // Full: `-EMFILE`, and a full table creates nothing.
            kassert_eq!(sys_open(null, rd, mode), neg_errno(errno::EMFILE));
            let new = ktest_user_path(1, b"/tmp/fd-ktest-emfile")?;
            let creat = ktest_flags(OpenFlags::O_WRONLY | OpenFlags::O_CREAT);
            kassert_eq!(sys_open(new, creat, at::reg(0o644)), neg_errno(errno::EMFILE));
            kassert!(matches!(crate::vfs::resolve_path_from_root("/tmp/fd-ktest-emfile"), Err(VfsError::NoEnt)));
            // ... before the dirfd is looked at (a bad one is `-EMFILE` too).
            let rel = ktest_user_path(2, b"null")?;
            kassert_eq!(sys_openat(Dirfd::Fd(at::reg(999)), rel, rd, mode), neg_errno(errno::EMFILE));
            // A slot closed in the middle is the next one taken.
            kassert_eq!(sys_close(at::reg(700)), 0);
            kassert_eq!(sys_open(null, rd, mode), 700);
            // Closing what isn't open: `-EBADF`.
            kassert_eq!(sys_close(at::reg(700)), 0);
            kassert_eq!(sys_close(at::reg(700)), neg_errno(errno::EBADF));
            kassert_eq!(sys_close(at::reg(u64::MAX)), neg_errno(errno::EBADF));
            kassert_eq!(sys_close(at::reg(lumen_vfs::MAX_FDS as u64)), neg_errno(errno::EBADF));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn fd_cloexec_follows_o_cloexec_and_fioclex() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let cloexec = |fd: Fd| process::current_cloexec(fd.raw());
            let a = ktest_open(0, b"/dev/null", OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC)?;
            let b = ktest_open(0, b"/dev/null", OpenFlags::O_RDONLY)?;
            kassert_eq!(cloexec(a), Ok(true));
            kassert_eq!(cloexec(b), Ok(false));
            kassert_eq!(sys_ioctl(b, ioctl::FIOCLEX, 0), 0);
            kassert_eq!(sys_ioctl(a, ioctl::FIONCLEX, 0), 0);
            kassert_eq!(cloexec(a), Ok(false));
            kassert_eq!(cloexec(b), Ok(true));
            // `FIONBIO` sets and clears `O_NONBLOCK` from the `int` it points at.
            let int_at = process::KTEST_USER_VA + 1024;
            let nonblock = |fd: Fd| current_file_flags(fd).map(|f| f & OpenFlags::O_NONBLOCK != 0);
            copy_to_user(int_at, &1i32.to_le_bytes()).map_err(|_| "copy the int")?;
            kassert_eq!(sys_ioctl(a, ioctl::FIONBIO, int_at), 0);
            kassert_eq!(nonblock(a), Some(true));
            copy_to_user(int_at, &0i32.to_le_bytes()).map_err(|_| "copy the int")?;
            kassert_eq!(sys_ioctl(a, ioctl::FIONBIO, int_at), 0);
            kassert_eq!(nonblock(a), Some(false));
            kassert_eq!(sys_ioctl(a, ioctl::FIONBIO, 0), neg_errno(errno::EFAULT));
            // On the console (serial here, with no input waiting), a read
            // with `O_NONBLOCK` is `-EAGAIN`, not a wait.
            let io = with_current_console(|c| c.io.clone());
            with_current_console(|c| c.io = ConsoleIo::Serial);
            copy_to_user(int_at, &1i32.to_le_bytes()).map_err(|_| "copy the int")?;
            let set = sys_ioctl(at::reg(0), ioctl::FIONBIO, int_at);
            let pending = process::stdin_ready(&ConsoleIo::Serial);
            let read = sys_read(at::reg(0), at::reg(process::KTEST_USER_VA + 2048), 4);
            with_current_console(|c| c.io = io);
            kassert_eq!(set, 0);
            if !pending {
                kassert_eq!(read, neg_errno(errno::EAGAIN));
            }
            // Not open, or `O_PATH`: `-EBADF`.
            kassert_eq!(sys_ioctl(at::reg(77), ioctl::FIOCLEX, 0), neg_errno(errno::EBADF));
            let path_fd = ktest_open(1, b"/tmp", OpenFlags::O_PATH)?;
            kassert_eq!(sys_ioctl(path_fd, ioctl::FIOCLEX, 0), neg_errno(errno::EBADF));
            kassert_eq!(cloexec(path_fd), Ok(false));
            // The tty requests: only on a terminal (fd 0, `/dev/tty`).
            let out = process::KTEST_USER_VA + 2048;
            kassert_eq!(sys_ioctl(a, ioctl::TCGETS, out), neg_errno(errno::ENOTTY));
            kassert_eq!(sys_ioctl(a, ioctl::TIOCGWINSZ, out), neg_errno(errno::ENOTTY));
            kassert_eq!(sys_ioctl(at::reg(0), ioctl::TCGETS, out), 0);
            let tty_fd = ktest_open(2, b"/dev/console", OpenFlags::O_RDWR)?;
            kassert_eq!(sys_ioctl(tty_fd, ioctl::TIOCGWINSZ, out), 0);
            kassert!(current_file(tty_fd).is_some_and(|f| f.inode().is_tty()));
            Ok(())
        })?
    }
);

/// The status flags of the current process's file on `fd` (ktests).
#[cfg(feature = "ktest")]
fn current_file_flags(fd: Fd) -> Option<u32> {
    fd.file().ok().map(|f| f.status_flags())
}

#[cfg(feature = "ktest")]
fn current_file(fd: Fd) -> Option<FileRef> {
    process::current_file(fd.raw())
}

/// Write `spans` as a `struct iovec` array at `at` in user memory (ktests).
#[cfg(feature = "ktest")]
fn ktest_iovs(at: u64, spans: &[(u64, u64)]) -> Result<UserPtr, &'static str> {
    let mut raw = Vec::new();
    for (base, len) in spans {
        raw.extend_from_slice(&base.to_le_bytes());
        raw.extend_from_slice(&len.to_le_bytes());
    }
    copy_to_user(at, &raw).map_err(|_| "copy the iovecs")?;
    Ok(at::reg(at))
}

/// The `struct stat` at `at` in user memory: `(st_mode, st_rdev, st_size)`.
#[cfg(feature = "ktest")]
fn ktest_stat(at: u64) -> Result<(u32, u64, u64), &'static str> {
    let mut st = [0u8; 144];
    copy_from_user(&mut st, at).map_err(|_| "copy the stat")?;
    let u64_at = |o: usize| u64::from_le_bytes(st[o..o + 8].try_into().expect("8 bytes"));
    Ok((u32::from_le_bytes(st[24..28].try_into().expect("4 bytes")), u64_at(40), u64_at(48)))
}

crate::ktest!(
    fn fd_read_write_readv_writev_and_fstat_on_a_file() {
        use crate::user::copy_from_user;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let data = base + 1024;
            let iov = base + 2048;
            let out = base + 3072;
            // Raw, created `0o666`: the fstat below checks that the umask
            // takes `0o022` off (through `ktest_open`, `0o644`, it would
            // pass with no umask at all).
            let path = ktest_user_path(0, b"/tmp/fd-ktest-rw")?;
            let rdwr = ktest_flags(OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC);
            let fd = ktest_fd_of(sys_open(path, rdwr, at::reg(0o666)), "open", b"/tmp/fd-ktest-rw")?;
            copy_to_user(data, b"hello world").map_err(|_| "copy data")?;
            kassert_eq!(sys_write(fd, at::reg(data), 11), 11);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_read(fd, at::reg(out), 5), 5);
            let mut got = [0u8; 11];
            copy_from_user(&mut got[..5], out).map_err(|_| "copy out")?;
            kassert_eq!(&got[..5], b"hello");
            // A copy out that faults reads nothing: `-EFAULT`, the offset
            // where it was.
            kassert_eq!(sys_read(fd, at::reg(0xffff_8000_0000_0000), 3), neg_errno(errno::EFAULT));
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 5);
            // `readv` fills each span in turn, stopping at EOF.
            kassert_eq!(sys_readv(fd, ktest_iovs(iov, &[(out, 2), (out + 2, 100)])?, 2), 6);
            copy_from_user(&mut got[..6], out).map_err(|_| "copy out")?;
            kassert_eq!(&got[..6], b" world");
            kassert_eq!(sys_read(fd, at::reg(out), 5), 0);
            // `writev` writes every span: "hello world" then "AB" + "CDE".
            copy_to_user(data, b"ABCDE").map_err(|_| "copy data")?;
            kassert_eq!(sys_writev(fd, ktest_iovs(iov, &[(data, 2), (data + 2, 3)])?, 2), 5);
            // `fstat`: a regular file of 16 bytes, its mode less the umask.
            kassert_eq!(sys_fstat(fd, at::reg(out)), 0);
            let (st_mode, _, st_size) = ktest_stat(out)?;
            kassert_eq!(st_mode, general::S_IFREG | 0o644);
            kassert_eq!(st_size, 16);
            // A bad buffer, or one running off the end of user memory: `-EFAULT`.
            kassert_eq!(sys_fstat(fd, at::reg(0)), neg_errno(errno::EFAULT));
            let edge = process::KTEST_USER_VA + process::KTEST_USER_LEN - 8;
            kassert_eq!(sys_fstat(fd, at::reg(edge)), neg_errno(errno::EFAULT));
            // `O_APPEND` writes at the end on every write, wherever the
            // offset was put: twice, an `lseek` to 0 between.
            let app = ktest_open(0, b"/tmp/fd-ktest-rw", OpenFlags::O_WRONLY | OpenFlags::O_APPEND)?;
            kassert_eq!(sys_write(app, at::reg(data), 1), 1);
            kassert_eq!(sys_lseek(app, 0, general::SEEK_CUR), 17);
            kassert_eq!(sys_lseek(app, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_write(app, at::reg(data + 1), 1), 1);
            kassert_eq!(sys_lseek(app, 0, general::SEEK_CUR), 18);
            // Wrong direction: `-EBADF`; a directory: `-EISDIR`.
            let rd = ktest_open(0, b"/tmp/fd-ktest-rw", OpenFlags::O_RDONLY)?;
            kassert_eq!(sys_write(rd, at::reg(data), 1), neg_errno(errno::EBADF));
            kassert_eq!(sys_read(app, at::reg(out), 1), neg_errno(errno::EBADF));
            kassert_eq!(sys_read(rd, at::reg(out), 32), 18);
            let mut all = [0u8; 18];
            copy_from_user(&mut all, out).map_err(|_| "copy out")?;
            kassert_eq!(&all, b"hello worldABCDEAB");
            // A later span that faults: the spans before it count, and the
            // offset moved by them alone.
            let bad = 0xffff_8000_0000_0000u64;
            kassert_eq!(sys_lseek(rd, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_readv(rd, ktest_iovs(iov, &[(out, 3), (bad, 4)])?, 2), 3);
            kassert_eq!(sys_lseek(rd, 0, general::SEEK_CUR), 3);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_writev(fd, ktest_iovs(iov, &[(data, 2), (bad, 4)])?, 2), 2);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 2);
            // A faulting first span: `-EFAULT`.
            kassert_eq!(sys_readv(rd, ktest_iovs(iov, &[(bad, 4), (out, 3)])?, 2), neg_errno(errno::EFAULT));
            kassert_eq!(sys_writev(fd, ktest_iovs(iov, &[(bad, 4), (data, 2)])?, 2), neg_errno(errno::EFAULT));
            let dir_fd = ktest_open(1, b"/tmp", OpenFlags::O_RDONLY)?;
            kassert_eq!(sys_read(dir_fd, at::reg(out), 1), neg_errno(errno::EISDIR));
            kassert_eq!(sys_read(dir_fd, at::reg(out), 0), neg_errno(errno::EISDIR));
            // A console fd's `fstat`: the console's character device.
            kassert_eq!(sys_fstat(at::reg(1), at::reg(out)), 0);
            let (st_mode, st_rdev, _) = ktest_stat(out)?;
            kassert_eq!(st_mode, general::S_IFCHR | 0o620);
            kassert_eq!(st_rdev, (5 << 8) | 1);
            // `/proc/self/maps` reads through `read` (its `read_at` takes the
            // address space's lock, so not under the offset's).
            let maps_fd = ktest_open(2, b"/proc/self/maps", OpenFlags::O_RDONLY)?;
            let n = sys_read(maps_fd, at::reg(out), 1000);
            kassert!(n > 0 && n <= 1000);
            kassert_eq!(sys_lseek(maps_fd, 0, general::SEEK_CUR), n);
            kassert!(ktest_unlink(b"/tmp/fd-ktest-rw").is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn fd_transfers_span_chunks_and_stop_at_a_fault() {
        // More than one bounce-buffer chunk (4 KiB) each way: 10 KiB of
        // patterned bytes written and read back whole, then a transfer whose
        // second chunk faults returning the first chunk's 4096.
        use crate::kassert_eq;
        use crate::user::copy_from_user;
        const LEN: usize = 10 * 1024;
        process::in_test_process(|_| {
            let buf = process::KTEST_USER_VA;
            let last_page = buf + process::KTEST_USER_LEN - 4096;
            let pattern: Vec<u8> = (0..LEN).map(|i| (i * 7 % 251) as u8).collect();
            let fd = ktest_open(3, b"/tmp/fd-ktest-big", OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            copy_to_user(buf, &pattern).map_err(|_| "copy the pattern")?;
            kassert_eq!(sys_write(fd, at::reg(buf), LEN as u64), LEN as u64);
            copy_to_user(buf, &[0u8; LEN]).map_err(|_| "zero the buffer")?;
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_read(fd, at::reg(buf), LEN as u64), LEN as u64);
            let mut back = alloc::vec![0u8; LEN];
            copy_from_user(&mut back, buf).map_err(|_| "copy back")?;
            crate::kassert!(back == pattern);
            // The last mapped page, then nothing: the first chunk reaches it,
            // the second faults.
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_read(fd, at::reg(last_page), 8192), 4096);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 4096);
            let mut page = alloc::vec![0u8; 4096];
            copy_from_user(&mut page, last_page).map_err(|_| "copy the page")?;
            crate::kassert!(page[..] == pattern[..4096]);
            kassert_eq!(sys_write(fd, at::reg(last_page), 8192), 4096);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 8192);
            crate::kassert!(ktest_unlink(b"/tmp/fd-ktest-big").is_ok());
            Ok(())
        })?
    }
);

/// Append 8-byte records to `inode` from every online CPU at once, through
/// two `O_APPEND` open files on it (alternate CPUs on each) and the syscall
/// path's `write_chunk`, then check every record landed whole, once.
#[cfg(feature = "ktest")]
fn ktest_append_from_every_cpu(inode: &alloc::sync::Arc<dyn VfsInode>) -> crate::ktest::TestResult {
    use crate::{kassert, kassert_eq};
    use core::sync::atomic::{AtomicU32, Ordering};
    const RECORD: usize = 8;
    const PER_CPU: usize = 256;

    let flags = ktest_flags(OpenFlags::O_WRONLY | OpenFlags::O_APPEND);
    let open =
        || KernelFile::new_unchecked_flags(alloc::sync::Arc::clone(inode), alloc::sync::Arc::from(*b"/append"), flags);
    let files = [open().map_err(|_| "open A")?, open().map_err(|_| "open B")?];
    let cpus: Vec<usize> = (0..crate::arch::MAX_CPUS).filter(|&c| crate::smp::online_lapic_id(c).is_some()).collect();
    let refused = AtomicU32::new(0);
    let (files, refused_ref) = (&files, &refused);
    let spawned = crate::sched::scope(|scope| {
        for (n, &cpu) in cpus.iter().enumerate() {
            scope.spawn_on(cpu, "append-ktest", move || {
                for i in 0..PER_CPU {
                    let rec = alloc::format!("{n:02}:{i:04}\n");
                    if write_chunk(&files[n % 2], rec.as_bytes(), RECORD).map(|(_, w)| w) != Ok(RECORD) {
                        refused_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })?;
        }
        Ok::<(), crate::sched::SpawnError>(())
    });
    spawned.map_err(|_| "spawn")?.map_err(|_| "spawn an appender")?;
    kassert_eq!(refused.load(Ordering::Relaxed), 0);
    let size = inode.stat().map_err(|_| "stat")?.size as usize;
    kassert_eq!(size, cpus.len() * PER_CPU * RECORD);
    let mut all = alloc::vec![0u8; size];
    kassert_eq!(inode.read_at(0, &mut all), Ok(size));
    let mut seen = alloc::vec![0u32; cpus.len() * PER_CPU];
    for rec in all.chunks(RECORD) {
        let text = core::str::from_utf8(rec).map_err(|_| "a torn record")?;
        let (n, i) = text.trim_end().split_once(':').ok_or("a torn record")?;
        let n: usize = n.parse().map_err(|_| "a torn record")?;
        let i: usize = i.parse().map_err(|_| "a torn record")?;
        kassert!(n < cpus.len() && i < PER_CPU && rec[RECORD - 1] == b'\n');
        seen[n * PER_CPU + i] += 1;
    }
    kassert!(seen.iter().all(|&c| c == 1));
    // Each file's offset is past its own last record: an end of the file.
    for f in files {
        let off = *f.offset.lock();
        kassert!(off >= RECORD as u64 && off <= size as u64 && off % RECORD as u64 == 0);
    }
    Ok(())
}

crate::ktest!(
    fn fd_o_append_from_every_cpu_through_two_open_files() {
        // `O_APPEND` on the syscall path (`write_chunk`): every CPU at once,
        // two open file descriptions on one inode, on tmpfs and on ext4.
        use lumen_vfs::FileSystem;
        let tfs = crate::vfs::tmpfs::Tmpfs::new(DevId::makedev(0, 124), 64 * 4096);
        let t = tfs.root_inode().create(b"append", lumen_vfs::NewInode::root(0o644)).map_err(|_| "tmpfs create")?;
        ktest_append_from_every_cpu(&t)?;
        let efs = crate::vfs::ktest_ext4(142)?;
        let e = efs.root_inode().create(b"append", lumen_vfs::NewInode::root(0o644)).map_err(|_| "ext4 create")?;
        ktest_append_from_every_cpu(&e)
    }
);

crate::ktest!(
    fn fd_offset_lock_is_held_across_reads_but_not_on_procfs() {
        // procfs's `maps` takes Lock 1 in `read_at`: no Lock 2 across it.
        use crate::kassert;
        let proc_version = crate::vfs::resolve_path_from_root("/proc/version").map_err(|_| "/proc/version")?;
        let tmp = crate::vfs::resolve_path_from_root("/tmp").map_err(|_| "/tmp")?;
        let null = crate::vfs::resolve_path_from_root("/dev/null").map_err(|_| "/dev/null")?;
        kassert!(!offset_lock_across_read(&*proc_version));
        kassert!(offset_lock_across_read(&*tmp));
        kassert!(offset_lock_across_read(&*null));
        Ok(())
    }
);

crate::ktest!(
    fn fd_open_relative_to_a_cwd_other_than_root() {
        // `open` of a relative path with the cwd moved off `/`: found from
        // the cwd (where from `/` it names nothing), created there by
        // `O_CREAT`, and shown in `/proc/<pid>/fd` by its full path.
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenGuard, mkdir_at, unlink_at};
        let tables = crate::vfs::tables();
        process::in_test_process(move |pid| {
            let dir = mkdir_at(tables, None, b"/tmp/fd-ktest-cwd", 0o755, 0).map_err(|_| "mkdir")?;
            let guard = OpenGuard::try_new(dir).map_err(|_| "guard")?;
            process::set_current_cwd(process::Cwd::new(guard, b"/tmp/fd-ktest-cwd").map_err(|_| "cwd")?);
            let rel = ktest_user_path(0, b"made-here")?;
            let creat = ktest_flags(OpenFlags::O_WRONLY | OpenFlags::O_CREAT);
            let fd = ktest_fd_of(sys_open(rel, creat, at::reg(0o600)), "open", b"made-here")?;
            kassert!(crate::vfs::resolve_path_from_root("/tmp/fd-ktest-cwd/made-here").is_ok());
            kassert!(crate::vfs::resolve_path_from_root("/made-here").is_err());
            let link = lumen_vfs::readlink_at(tables, None, alloc::format!("/proc/{pid}/fd/{}", fd.raw()).as_bytes());
            kassert_eq!(link, Ok(b"/tmp/fd-ktest-cwd/made-here".to_vec()));
            // Again without `O_CREAT`: the same file, through `openat` too.
            let rd = ktest_flags(OpenFlags::O_RDONLY);
            let again = ktest_fd_of(sys_openat(Dirfd::Cwd, rel, rd, at::reg(0)), "openat", b"made-here")?;
            let same = current_file(again)
                .zip(current_file(fd))
                .is_some_and(|(a, b)| alloc::sync::Arc::ptr_eq(a.inode(), b.inode()));
            kassert!(same);
            kassert_eq!(sys_close(fd), 0);
            kassert_eq!(sys_close(again), 0);
            kassert!(ktest_unlink(b"/tmp/fd-ktest-cwd/made-here").is_ok());
            kassert!(unlink_at(tables, None, b"/tmp/fd-ktest-cwd", true).is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn fd_poll_reports_files_ready_terminals_by_direction_and_the_rest_invalid() {
        use super::poll::sys_poll;
        use crate::kassert_eq;
        use crate::user::copy_from_user;
        process::in_test_process(|_| {
            let null_fd = ktest_open(0, b"/dev/null", OpenFlags::O_RDONLY)?;
            let dir_fd = ktest_open(1, b"/tmp", OpenFlags::O_RDONLY)?;
            let path_fd = ktest_open(1, b"/tmp", OpenFlags::O_PATH)?;
            let both = (general::POLLIN | general::POLLOUT) as i16;
            // (fd, events) -> the revents wanted: a file and a directory
            // ready both ways (only what was asked); the console's fd 0
            // readable (capture input never blocks) but not writable, fd 1
            // writable but not readable; closed and `O_PATH` fds invalid; a
            // negative fd ignored.
            let cases: [(i32, i16, i16); 8] = [
                (null_fd.raw(), both, both),
                (dir_fd.raw(), general::POLLIN as i16, general::POLLIN as i16),
                (0, both, general::POLLIN as i16),
                (1, both, general::POLLOUT as i16),
                (path_fd.raw(), both, general::POLLNVAL as i16),
                (99, both, general::POLLNVAL as i16),
                (lumen_vfs::MAX_FDS as i32, both, general::POLLNVAL as i16),
                (-1, both, 0),
            ];
            let fds = process::KTEST_USER_VA + 1024;
            let mut raw = Vec::new();
            for (fd, events, _) in cases {
                raw.extend_from_slice(&fd.to_le_bytes());
                raw.extend_from_slice(&events.to_le_bytes());
                raw.extend_from_slice(&0x5a5ai16.to_le_bytes());
            }
            copy_to_user(fds, &raw).map_err(|_| "copy the pollfds")?;
            kassert_eq!(sys_poll(fds, cases.len() as u64, 0), 7);
            copy_from_user(&mut raw, fds).map_err(|_| "copy the pollfds back")?;
            for (i, (_, _, want)) in cases.iter().enumerate() {
                let got = i16::from_le_bytes(raw[8 * i + 6..8 * i + 8].try_into().expect("2 bytes"));
                kassert_eq!((i, got), (i, *want));
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn fd_lseek_edges() {
        use crate::kassert_eq;
        // The arithmetic alone: each whence, past the end, a negative or
        // overflowing result, an unknown whence.
        let size = || Ok(10);
        kassert_eq!(seek_target(general::SEEK_SET, 3, 5, size), Ok(3));
        kassert_eq!(seek_target(general::SEEK_CUR, 2, 5, size), Ok(7));
        kassert_eq!(seek_target(general::SEEK_CUR, -5, 5, size), Ok(0));
        kassert_eq!(seek_target(general::SEEK_CUR, -6, 5, size), Err(errno::EINVAL));
        kassert_eq!(seek_target(general::SEEK_END, 0, 5, size), Ok(10));
        kassert_eq!(seek_target(general::SEEK_END, 5, 5, size), Ok(15));
        kassert_eq!(seek_target(general::SEEK_END, -11, 5, size), Err(errno::EINVAL));
        kassert_eq!(seek_target(general::SEEK_SET, -1, 5, size), Err(errno::EINVAL));
        kassert_eq!(seek_target(general::SEEK_SET, i64::MAX, 5, size), Ok(i64::MAX as u64));
        kassert_eq!(seek_target(general::SEEK_CUR, 1, i64::MAX as u64, size), Err(errno::EINVAL));
        kassert_eq!(seek_target(general::SEEK_CUR, i64::MIN, 5, size), Err(errno::EINVAL));
        kassert_eq!(seek_target(general::SEEK_END, i64::MAX, 5, size), Err(errno::EINVAL));
        kassert_eq!(seek_target(general::SEEK_END, 0, 5, || Ok(u64::MAX)), Err(errno::EINVAL));
        kassert_eq!(seek_target(3, 0, 5, size), Err(errno::EINVAL));
        kassert_eq!(seek_target(u32::MAX, 0, 5, size), Err(errno::EINVAL));
        // `SEEK_END`'s size is asked for only by `SEEK_END`.
        kassert_eq!(seek_target(general::SEEK_SET, 4, 5, || Err(errno::EIO)), Ok(4));
        kassert_eq!(seek_target(general::SEEK_END, 4, 5, || Err(errno::EIO)), Err(errno::EIO));

        // Through `lseek`, on each kind of descriptor.
        process::in_test_process(|_| {
            let data = process::KTEST_USER_VA + 1024;
            const PATH: &[u8] = b"/tmp/fd-ktest-lseek";
            let fd = ktest_open(0, PATH, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            copy_to_user(data, b"0123456789").map_err(|_| "copy data")?;
            kassert_eq!(sys_write(fd, at::reg(data), 10), 10);
            kassert_eq!(sys_lseek(fd, 3, general::SEEK_SET), 3);
            kassert_eq!(sys_lseek(fd, 2, general::SEEK_CUR), 5);
            // A refused seek leaves the offset where it was.
            kassert_eq!(sys_lseek(fd, -6i64 as u64, general::SEEK_CUR), neg_errno(errno::EINVAL));
            kassert_eq!(sys_lseek(fd, 0, 7), neg_errno(errno::EINVAL));
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 5);
            kassert_eq!(sys_lseek(fd, -10i64 as u64, general::SEEK_END), 0);
            kassert_eq!(sys_lseek(fd, 5, general::SEEK_END), 15);
            kassert_eq!(sys_lseek(fd, i64::MAX as u64, general::SEEK_SET), i64::MAX as u64);
            kassert_eq!(sys_lseek(fd, 1, general::SEEK_CUR), neg_errno(errno::EINVAL));
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), i64::MAX as u64);
            // `read` starts where `lseek` put the offset.
            kassert_eq!(sys_lseek(fd, 7, general::SEEK_SET), 7);
            kassert_eq!(sys_read(fd, at::reg(data), 10), 3);
            let mut got = [0u8; 3];
            copy_from_user(&mut got, data).map_err(|_| "copy out")?;
            kassert_eq!(&got, b"789");
            // A terminal can't seek; nor can what isn't open, or `O_PATH`.
            kassert_eq!(sys_lseek(at::reg(0), 0, general::SEEK_SET), neg_errno(errno::ESPIPE));
            kassert_eq!(sys_lseek(at::reg(1), 0, general::SEEK_CUR), neg_errno(errno::ESPIPE));
            kassert_eq!(sys_lseek(at::reg(99), 0, general::SEEK_SET), neg_errno(errno::EBADF));
            let opath = ktest_open(0, PATH, OpenFlags::O_PATH)?;
            kassert_eq!(sys_lseek(opath, 0, general::SEEK_SET), neg_errno(errno::EBADF));
            // `/dev/null` is always at 0.
            let null_fd = ktest_open(1, b"/dev/null", OpenFlags::O_RDWR)?;
            kassert_eq!(sys_lseek(null_fd, 100, general::SEEK_SET), 0);
            kassert_eq!(sys_lseek(null_fd, 5, general::SEEK_END), 0);
            // A directory seeks its cursor; it has no end.
            let dir_fd = ktest_open(2, b"/tmp", OpenFlags::O_RDONLY)?;
            kassert_eq!(sys_lseek(dir_fd, 2, general::SEEK_SET), 2);
            kassert_eq!(sys_lseek(dir_fd, 1, general::SEEK_CUR), 3);
            kassert_eq!(current_file(dir_fd).map(|f| *f.dir_cursor.lock()), Some(3));
            kassert_eq!(sys_lseek(dir_fd, 0, general::SEEK_END), neg_errno(errno::EINVAL));
            kassert_eq!(sys_lseek(dir_fd, 0, general::SEEK_SET), 0);
            crate::kassert!(ktest_unlink(PATH).is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn fd_handlers_take_their_registers_in_order() {
        // Through `dispatch`, each argument in its own register with
        // distinct values (garbage above an `int`'s 32 bits too), so an arm
        // passing them out of order can't pass.
        use crate::arch::syscall::SyscallFrame;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let call = |nr: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64| {
                let mut frame = SyscallFrame { rax: u64::from(nr), rdi, rsi, rdx, r10, ..SyscallFrame::default() };
                let _ = super::dispatch(&mut frame);
                frame.rax
            };
            let high = 0xdead_beef_0000_0000u64;
            let tmp = ktest_user_path(0, b"/tmp")?;
            let dirfd = call(general::__NR_open, tmp.addr(), high | u64::from(OpenFlags::O_DIRECTORY), 0, 0);
            kassert_eq!(dirfd, 3);
            // openat(dirfd, "fd-ktest-reg", O_RDWR | O_CREAT, 0o666): relative
            // to fd 3, the mode less the umask (0o022).
            let rel = ktest_user_path(1, b"fd-ktest-reg")?;
            let flags = u64::from(OpenFlags::O_RDWR | OpenFlags::O_CREAT);
            let fd = call(general::__NR_openat, high | dirfd, rel.addr(), high | flags, high | 0o666);
            kassert_eq!(fd, 4);
            let st = crate::vfs::resolve_path_from_root("/tmp/fd-ktest-reg").and_then(|i| i.stat());
            kassert_eq!(st.map(|m| m.mode), Ok(0o644));
            // Its path for `/proc/<pid>/fd`: the dirfd's joined to it.
            kassert_eq!(current_file(at::reg(4)).map(|f| f.path.clone()).as_deref(), Some(&b"/tmp/fd-ktest-reg"[..]));
            // lseek(fd, 7, SEEK_CUR) twice: 7, then 14 (swapped, either is
            // `-EINVAL` or `-EBADF`).
            kassert_eq!(call(general::__NR_lseek, high | fd, 7, high | u64::from(general::SEEK_CUR), 0), 7);
            kassert_eq!(call(general::__NR_lseek, fd, 7, u64::from(general::SEEK_CUR), 0), 14);
            // open(path, O_RDONLY, mode) by its absolute path: fd 5.
            let abs = ktest_user_path(2, b"/tmp/fd-ktest-reg")?;
            kassert_eq!(call(general::__NR_open, abs.addr(), high, high | 0o777, 0), 5);
            kassert_eq!(call(general::__NR_close, high | 5, 0, 0, 0), 0);
            kassert_eq!(call(general::__NR_close, 5, 0, 0, 0), neg_errno(errno::EBADF));
            kassert!(ktest_unlink(b"/tmp/fd-ktest-reg").is_ok());
            Ok(())
        })?
    }
);

#[cfg(feature = "ktest")]
use super::poll::ktest_pollable::wait_for;
#[cfg(feature = "ktest")]
use alloc::sync::Arc;

#[cfg(feature = "ktest")]
fn ktest_pipe() -> Result<(Fd, Fd, Arc<crate::linux::pipe::PipeObject>), &'static str> {
    let pair_va = process::KTEST_USER_VA + 512;
    crate::kassert_eq!(super::pipe::sys_pipe(at::reg(pair_va)), 0);
    // SAFETY: `[i32; 2]` has no padding and all bit patterns are valid.
    let pair = unsafe { copy_pod_from_user::<[i32; 2]>(pair_va) }.map_err(|_| "pipe fds")?;
    let pipe = process::current_file(pair[0]).and_then(|f| f.pipe().cloned()).ok_or("pipe")?;
    Ok((at::reg(pair[0] as u64), at::reg(pair[1] as u64), pipe))
}

crate::ktest!(
    fn pipe_readv_keeps_spans_in_one_read() {
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let (r, w, pipe) = ktest_pipe()?;
            let base = process::KTEST_USER_VA;
            let data = base + 1024;
            let iov = base + 2048;
            let out = base + 3072;
            copy_to_user(data, b"ABCD").map_err(|_| "copy data")?;
            kassert_eq!(sys_write(w, at::reg(data), 4), 4);
            let spans = ktest_iovs(iov, &[(out, 1), (0, 0), (out + 16, 1)])?;
            let before = pipe.read_lock_acquisitions();
            kassert_eq!(sys_readv(r, spans, 3), 2);
            // Structural seam: splitting the spans into separate pipe reads
            // reacquires Lock 0 and permits another reader between A and B.
            // This assertion fails deterministically even without that race.
            kassert_eq!(pipe.read_lock_acquisitions() - before, 1);
            let mut got = [0; 2];
            copy_from_user(&mut got[..1], out).map_err(|_| "first span")?;
            copy_from_user(&mut got[1..], out + 16).map_err(|_| "second span")?;
            kassert_eq!(&got, b"AB");
            kassert_eq!(pipe.fionread(), 2);
            kassert_eq!(sys_read(r, at::reg(out), 2), 2);
            copy_from_user(&mut got, out).map_err(|_| "remaining bytes")?;
            kassert_eq!(&got, b"CD");

            // Empty nonblocking and EOF, and a short read with a writer still
            // open: filling one span must not wait for the next span's bytes.
            kassert_eq!(
                super::lock::sys_fcntl(r, lumen_vfs::locks::fcntl_const::F_SETFL as u32, OpenFlags::O_NONBLOCK as u64),
                0
            );
            kassert_eq!(sys_readv(r, spans, 3), super::neg_errno(errno::EAGAIN));
            kassert_eq!(sys_readv(r, ktest_iovs(iov, &[(0, 0)])?, 1), 0);
            kassert_eq!(super::lock::sys_fcntl(r, lumen_vfs::locks::fcntl_const::F_SETFL as u32, 0), 0);
            let spans = ktest_iovs(iov, &[(out, 1), (out + 16, 1)])?;
            let reader = process::spawn_test_thread(move |_| sys_readv(r, spans, 2))?;
            wait_for(|| pipe.waiting_readers() == 1 && reader.blocked())?;
            kassert_eq!(sys_write(w, at::reg(data), 1), 1);
            kassert_eq!(reader.join()?, 1);
            kassert_eq!(sys_close(w), 0);
            kassert_eq!(sys_readv(r, spans, 2), 0);
            kassert_eq!(sys_close(r), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn pipe_readv_fault_commits_only_the_copied_prefix() {
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let (r, w, pipe) = ktest_pipe()?;
            let base = process::KTEST_USER_VA;
            let data = base + 1024;
            let iov = base + 2048;
            let out = base + 3072;
            let edge = base + process::KTEST_USER_LEN - 1;
            for spans in [
                [(0, 1), (out, 2)],    // first byte faults: consume nothing
                [(out, 1), (0, 2)],    // fault at the next span
                [(out, 1), (edge, 2)], // fault inside a span, across a page
            ] {
                copy_to_user(data, b"ABCD").map_err(|_| "copy data")?;
                kassert_eq!(sys_write(w, at::reg(data), 4), 4);
                let copied = if spans[0].0 == 0 {
                    0
                } else if spans[1].0 == 0 {
                    1
                } else {
                    2
                };
                let expected = if copied == 0 { super::neg_errno(errno::EFAULT) } else { copied };
                kassert_eq!(sys_readv(r, ktest_iovs(iov, &spans)?, 2), expected);
                kassert_eq!(pipe.fionread(), 4 - copied as usize);
                let mut got = [0; 4];
                if copied > 0 {
                    copy_from_user(&mut got[..1], out).map_err(|_| "first copied byte")?;
                    kassert_eq!(got[0], b'A');
                }
                if copied == 2 {
                    copy_from_user(&mut got[..1], edge).map_err(|_| "last mapped byte")?;
                    kassert_eq!(got[0], b'B');
                }
                kassert_eq!(sys_read(r, at::reg(out), 4), 4 - copied);
                copy_from_user(&mut got[..4 - copied as usize], out).map_err(|_| "remaining data")?;
                kassert_eq!(&got[..4 - copied as usize], &b"ABCD"[copied as usize..]);
            }
            kassert_eq!(sys_close(r), 0);
            kassert_eq!(sys_close(w), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn pipe_end_outlives_its_close_while_a_write_is_in_flight() {
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;

        process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let pair_va = base + 512;
            let fill_va = base + 4096;
            let payload_va = base + 2 * 4096;
            let drain_va = base + 3 * 4096;

            kassert_eq!(super::pipe::sys_pipe(at::reg(pair_va)), 0);
            // SAFETY: `[i32; 2]` is 8 bytes with no padding.
            let pair = unsafe { copy_pod_from_user::<[i32; 2]>(pair_va) }.map_err(|_| "read pipe pair")?;
            let (r_fd, w_fd): (Fd, Fd) = (at::reg(pair[0] as u64), at::reg(pair[1] as u64));

            // Shrink to one page (4096 bytes) and fill completely so the next write blocks.
            kassert_eq!(super::lock::sys_fcntl(w_fd, general::F_SETPIPE_SZ, 4096), 4096);
            let filler = alloc::vec![0xAAu8; 4096];
            copy_to_user(fill_va, &filler).map_err(|_| "copy filler")?;
            kassert_eq!(sys_write(w_fd, at::reg(fill_va), 4096), 4096);

            let w_file = current_file(w_fd).ok_or("write end file")?;
            let pipe = Arc::clone(w_file.pipe().ok_or("pipe object")?);

            const PAYLOAD: &[u8] = b"in-flight-write-payload";
            copy_to_user(payload_va, PAYLOAD).map_err(|_| "copy payload")?;
            let writer =
                process::spawn_test_thread(move |_| sys_write(w_fd, at::reg(payload_va), PAYLOAD.len() as u64))?;

            // Confirm the writer is blocked in the pipe write wait with an active io_ref.
            wait_for(|| pipe.waiting_writers() == 1 && writer.blocked())?;
            kassert!(w_file.io_refs() >= 1);

            // Close the last write descriptor while the write is blocked in flight.
            kassert_eq!(sys_close(w_fd), 0);
            kassert_eq!(w_file.fd_ref_count(), 0);
            kassert!(w_file.io_refs() >= 1);
            let poll_va = base + 544;
            super::poll::ktest_pollable::write_pollfds(poll_va, &[(r_fd.raw(), lumen_vfs::PollMask::IN.bits())])?;
            kassert_eq!(super::poll::sys_poll(poll_va, 1, 0), 1);
            kassert_eq!(super::poll::ktest_pollable::read_revents(poll_va, 1)?[0], lumen_vfs::PollMask::IN.bits());

            // Drain the filler: wakes the blocked writer, whose end stayed open.
            kassert_eq!(sys_read(r_fd, at::reg(drain_va), 4096), 4096);
            kassert_eq!(writer.join()?, PAYLOAD.len() as u64);

            // The reader receives every byte the in-flight writer wrote, and
            // observes EOF only after that write completes.
            kassert_eq!(sys_read(r_fd, at::reg(drain_va), 64), PAYLOAD.len() as u64);
            let mut got = [0u8; PAYLOAD.len()];
            copy_from_user(&mut got, drain_va).map_err(|_| "copy out payload")?;
            kassert_eq!(&got, PAYLOAD);

            kassert_eq!(sys_read(r_fd, at::reg(drain_va), 64), 0);
            kassert_eq!(w_file.io_refs(), 0);
            kassert_eq!(sys_close(r_fd), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn fifo_reopen_during_a_blocked_read_reaches_that_reader() {
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;

        const FIFO_PATH: &[u8] = b"/tmp/ktest-fifo-reopen";
        let _ = ktest_unlink(FIFO_PATH);

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let read_va = base + 4096;
            let write_va = base + 2 * 4096;

            let path_ptr = ktest_user_path(0, FIFO_PATH)?;
            kassert_eq!(
                super::pipe::sys_mknodat(Dirfd::Cwd, path_ptr, at::reg(u64::from(general::S_IFIFO | 0o666)), 0,),
                0
            );

            let rw_fd = ktest_open(1, FIFO_PATH, OpenFlags::O_RDWR)?;
            let rw_file = current_file(rw_fd).ok_or("fifo O_RDWR file")?;
            let pipe = Arc::clone(rw_file.pipe().ok_or("fifo pipe object")?);
            let inode = Arc::clone(rw_file.inode());

            let reader = process::spawn_test_thread(move |_| sys_read(rw_fd, at::reg(read_va), 64))?;

            // Confirm the reader is blocked on the empty FIFO before closing.
            wait_for(|| pipe.waiting_readers() == 1 && reader.blocked())?;
            kassert!(rw_file.io_refs() >= 1);

            // Close the last open descriptor on the FIFO while the read is blocked.
            kassert_eq!(sys_close(rw_fd), 0);
            kassert_eq!(rw_file.fd_ref_count(), 0);
            kassert_eq!(pipe.waiting_readers(), 1);

            // Reopen the same FIFO O_WRONLY: must join the same PipeObject
            // without blocking (the blocked reader kept the slot attached).
            let w_fd = ktest_open(2, FIFO_PATH, OpenFlags::O_WRONLY)?;
            let w_file = current_file(w_fd).ok_or("fifo O_WRONLY file")?;
            kassert!(Arc::ptr_eq(w_file.pipe().ok_or("reopened fifo pipe")?, &pipe));

            const MSG: &[u8] = b"reopened-fifo";
            copy_to_user(write_va, MSG).map_err(|_| "copy fifo msg")?;
            kassert_eq!(sys_write(w_fd, at::reg(write_va), MSG.len() as u64), MSG.len() as u64);

            // The blocked reader wakes and receives the bytes written by the reopen.
            kassert_eq!(reader.join()?, MSG.len() as u64);
            let mut got = [0u8; MSG.len()];
            copy_from_user(&mut got, read_va).map_err(|_| "copy read msg")?;
            kassert_eq!(&got, MSG);

            kassert_eq!(rw_file.io_refs(), 0);
            kassert_eq!(sys_close(w_fd), 0);
            // With all opens and in-flight I/Os finished, the FIFO slot detaches.
            let slot = crate::linux::pipe::fifo_slot_of(&*inode).ok_or("fifo slot")?;
            kassert!(slot.pipe().is_none());
            Ok(())
        });

        let _ = ktest_unlink(FIFO_PATH);
        res?
    }
);

crate::ktest!(
    fn pipe_atomic_writer_waits_for_the_entire_record() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| -> crate::ktest::TestResult {
            let (r, w, pipe) = ktest_pipe()?;
            let buf = process::KTEST_USER_VA + 4096;
            copy_to_user(buf, &[0x6a; 4000]).map_err(|_| "payload")?;
            kassert_eq!(pipe.set_capacity(4096), Ok(4096));
            kassert_eq!(sys_write(w, at::reg(buf), 100), 100);
            let writer = process::spawn_test_thread(move |_| sys_write(w, at::reg(buf), 4000))?;
            wait_for(|| pipe.waiting_writers() == 1 && writer.blocked())?;
            kassert_eq!(pipe.fionread(), 100);
            kassert_eq!(sys_read(r, at::reg(buf + 4096), 100), 100);
            kassert_eq!(writer.join()?, 4000);
            kassert_eq!(pipe.fionread(), 4000);
            kassert_eq!(sys_read(r, at::reg(buf + 4096), 4000), 4000);
            let mut got = [0; 4000];
            copy_from_user(&mut got, buf + 4096).map_err(|_| "read payload")?;
            kassert!(got.iter().all(|&b| b == 0x6a));
            kassert_eq!(sys_close(r), 0);
            kassert_eq!(sys_close(w), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn pipe_blocked_writer_gets_epipe_when_reader_closes() {
        use crate::kassert_eq;
        process::in_test_process(|_| -> crate::ktest::TestResult {
            let (r, w, pipe) = ktest_pipe()?;
            let buf = process::KTEST_USER_VA + 4096;
            copy_to_user(buf, &[0x31; 4096]).map_err(|_| "payload")?;
            kassert_eq!(pipe.set_capacity(4096), Ok(4096));
            kassert_eq!(sys_write(w, at::reg(buf), 4096), 4096);
            let mask_at = buf + 4096;
            copy_to_user(mask_at, &lumen_signal::Signal::PIPE.bit().to_le_bytes()).map_err(|_| "signal mask")?;
            let writer = process::spawn_test_thread(move |_| -> Result<_, &'static str> {
                kassert_eq!(super::signal::sys_rt_sigprocmask(u64::from(general::SIG_BLOCK), mask_at, 0, 8), 0);
                Ok((sys_write(w, at::reg(buf), 1), process::current_pending()))
            })?;
            wait_for(|| pipe.waiting_writers() == 1 && writer.blocked())?;
            kassert_eq!(sys_close(r), 0);
            let (written, pending) = writer.join()??;
            kassert_eq!(written, super::neg_errno(errno::EPIPE));
            kassert_eq!(pending.0 & lumen_signal::Signal::PIPE.bit(), lumen_signal::Signal::PIPE.bit());
            kassert_eq!(sys_close(w), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn fifo_blocking_opens_wait_for_peers_and_interrupt_detaches() {
        use crate::linux::pipe::{fifo_slot_of, open_fifo};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::AccessMode;
        const PATH: &[u8] = b"/tmp/ktest-fifo-handshake";
        let _ = ktest_unlink(PATH);
        let result = process::in_test_process(|_| -> crate::ktest::TestResult {
            let path = ktest_user_path(0, PATH)?;
            kassert_eq!(super::pipe::sys_mknodat(Dirfd::Cwd, path, at::reg(u64::from(general::S_IFIFO | 0o600)), 0), 0);
            let pathfd = ktest_open(1, PATH, OpenFlags::O_PATH)?;
            let inode = Arc::clone(current_file(pathfd).ok_or("fifo")?.inode());
            kassert_eq!(sys_close(pathfd), 0);
            let slot = fifo_slot_of(&*inode).ok_or("slot")?;
            for (mode, peer) in
                [(AccessMode::ReadOnly, AccessMode::WriteOnly), (AccessMode::WriteOnly, AccessMode::ReadOnly)]
            {
                let child_inode = Arc::clone(&inode);
                let opener = process::spawn_test_thread(move |_| open_fifo(&child_inode, mode, false))?;
                wait_for(|| opener.blocked() && slot.pipe().is_some())?;
                let end = open_fifo(&inode, peer, false).map_err(|_| "peer open")?;
                let opened = opener.join()?.map_err(|_| "blocked open")?;
                opened.release();
                end.release();
                kassert!(slot.pipe().is_none());
            }
            for mode in [AccessMode::ReadOnly, AccessMode::WriteOnly] {
                // Keep a same-side description alive so a leaked end count
                // cannot disappear when the interrupted open detaches its slot.
                let bootstrap = open_fifo(&inode, AccessMode::ReadWrite, false).map_err(|_| "bootstrap")?;
                let keeper = open_fifo(&inode, mode, true).map_err(|_| "keeper")?;
                bootstrap.release();
                let pipe = slot.pipe().ok_or("kept pipe")?;
                let counts = if mode == AccessMode::ReadOnly { (1, 0) } else { (0, 1) };
                kassert_eq!(pipe.end_counts(), counts);
                let child_inode = Arc::clone(&inode);
                let opener = process::spawn_test_thread(move |_| {
                    let result = open_fifo(&child_inode, mode, false);
                    crate::sched::clear_current_sigpending();
                    result
                })?;
                wait_for(|| opener.blocked() && slot.pipe().is_some())?;
                crate::linux::signal::raise_for_test(opener.thread(), lumen_signal::Signal::USR1);
                kassert_eq!(opener.join()?.err(), Some(crate::linux::signal::ERESTARTSYS));
                kassert_eq!(pipe.end_counts(), counts);
                kassert!(Arc::ptr_eq(&slot.pipe().ok_or("keeper detached")?, &pipe));
                keeper.release();
                kassert!(slot.pipe().is_none());
            }
            Ok(())
        });
        let _ = ktest_unlink(PATH);
        result?
    }
);

crate::ktest!(
    fn open_trunc_error_unmaps_only_pages_past_the_remaining_size() {
        use crate::mm::user_vm::{AddressSpace, FaultResult, Sharing, file_vm_leaf, file_vm_open};
        use crate::vfs::ext4::ktest_util::{build_1k_blockmap_image, disk_inode_size, image, mount, own_result};
        use crate::vfs::page_cache::ktest_files::fault_ext4;
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;
        use core::sync::atomic::Ordering;
        use lumen_vm::{MapPlace, Prot};

        let _held = crate::klog::hold_repeats("vfs");
        for use_ftruncate in [false, true] {
            let mut shrank = 0;
            let mut kept = 0;
            // The vendored ext4plus's truncate order: bitmap frees, descriptor
            // checksum/count, superblock count, then the inode. The first
            // extent bitmap write (1) fails
            // once and is retried block-by-block; truncate shrinks in memory,
            // then #349's WriteOp::end returns EIO. The final inode write
            // (measured on a clean clone) fails without changing the size.
            // Block maps do not retry a failed free: their first bitmap write
            // fails before the shrink, so that leg must keep its mapped frames.
            for case in 0..3 {
                let changed = process::in_test_process(move |_| {
                    let minor = 414 + case + 10 * u32::from(use_ftruncate);
                    let m = if case == 2 { mount(build_1k_blockmap_image(256), minor)? } else { fault_ext4(minor)? };
                    let f = m.root.create(b"mapped", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create")?;
                    kassert_eq!(f.write_at(0, &[0x5a; 8192]), Ok(8192));
                    f.sync(false).map_err(|_| "sync")?;
                    let ino = u32::try_from(f.ino()).map_err(|_| "ino")?;
                    let old_size = f.stat().map_err(|_| "stat before")?.size;
                    kassert_eq!(old_size, disk_inode_size(&m.fs, ino)?);
                    kassert_eq!(old_size, 8192);
                    let fail_at = if case == 1 {
                        let clean = mount(image(&m)?, minor + 100)?;
                        let clean_file = clean.root.lookup(b"mapped").map_err(|_| "clean lookup")?;
                        clean.cache.arm_write(0);
                        clean_file.truncate(0).map_err(|_| "clean truncate")?;
                        kassert_eq!(disk_inode_size(&clean.fs, ino)?, 0);
                        clean.cache.writes.load(Ordering::Acquire)
                    } else {
                        1
                    };
                    let fd = if use_ftruncate {
                        ktest_install(&f, b"/mapped", OpenFlags::O_RDWR)?
                    } else {
                        ktest_install(&m.root, b"/", OpenFlags::O_RDONLY)?
                    };
                    let path = ktest_user_path(0, b"mapped")?;
                    let other = Arc::new(AddressSpace::new().map_err(|_| "other space")?);
                    let current = crate::sched::current_address_space().ok_or("current space")?;
                    let mut mapped = Vec::new();
                    for space in [&current, &other] {
                        for sharing in [Sharing::Shared, Sharing::Private] {
                            let va = space
                                .mmap_file(
                                    MapPlace::Hint(None),
                                    8192,
                                    Prot::READ | Prot::WRITE,
                                    file_vm_open(&f)?,
                                    0,
                                    sharing,
                                    crate::mm::user_vm::MapLock::UNLIMITED,
                                )
                                .map_err(|_| "map file")?;
                            // A write fault makes a real private copy as well as
                            // a writable shared leaf, both past the future EOF.
                            kassert!(space.handle_page_fault(va + 4096, 1 << 1).is_resolved());
                            let phys = file_vm_leaf(space, va + 4096).ok_or("mapped leaf")?.phys;
                            mapped.push((Arc::clone(space), va, phys));
                        }
                    }
                    m.cache.arm_write(fail_at);
                    let flags = OpenFlags::from_bits(OpenFlags::O_RDWR | OpenFlags::O_TRUNC);
                    let result = if use_ftruncate {
                        super::meta::sys_ftruncate(fd, 0)
                    } else {
                        sys_openat(Dirfd::Fd(fd), path, flags, at::reg(0))
                    };
                    kassert_eq!(result, neg_errno(errno::EIO));
                    let completed = own_result(&m.fs, Err(VfsError::Io)).is_ok();
                    kassert!(m.cache.faulted());
                    kassert!(crate::vfs::ext4::ktest_util::went_read_only(&m));
                    let size = f.stat().map_err(|_| "stat after")?.size;
                    let disk_size = disk_inode_size(&m.fs, ino)?;
                    let layout = if case == 2 { "block-map" } else { "extents" };
                    let write = if case == 1 { "final inode" } else { "first data bitmap free" };
                    let call = if use_ftruncate { "ftruncate" } else { "O_TRUNC" };
                    crate::ktest::diag(format_args!(
                        "{call} {layout}: failed write {fail_at} ({write}), before={old_size}, \
                         stat={size}, cached disk inode={disk_size}, truncate completed={completed}, returned EIO"
                    ));
                    kassert_eq!(size, disk_size);
                    kassert_eq!(completed, size == 0);
                    kassert!(size == 0 || size == old_size);
                    for (space, va, phys) in mapped {
                        if size == 0 {
                            kassert!(file_vm_leaf(&space, va + 4096).is_none());
                            kassert_eq!(space.handle_page_fault(va + 4096, 0), FaultResult::BusError);
                        } else {
                            kassert_eq!(file_vm_leaf(&space, va + 4096).map(|leaf| leaf.phys), Some(phys));
                        }
                        space.munmap(va, 8192).map_err(|_| "unmap")?;
                    }
                    other.teardown();
                    kassert_eq!(sys_close(fd), 0);
                    Ok(size < old_size)
                })??;
                kassert_eq!(changed, case == 0);
                if changed {
                    shrank += 1;
                } else {
                    kept += 1;
                }
            }
            // Reach guards: observing only unchanged failures must not turn
            // the regression test into a pass with no failed-shrink coverage.
            kassert_eq!(shrank, 1);
            kassert_eq!(kept, 2);
        }
        Ok(())
    }
);

/// `inotify_init()` (253): `inotify_init1(0)` (M10 C1, #601).
pub(super) fn sys_inotify_init() -> u64 {
    finish(inotify_init1(0))
}

/// `inotify_init1(flags)` (294): create an inotify fd (`IN_NONBLOCK | IN_CLOEXEC`).
pub(super) fn sys_inotify_init1(flags: u32) -> u64 {
    finish(inotify_init1(flags))
}

fn inotify_init1(flags: u32) -> Result<u64, u32> {
    if flags & !(lumen_inotify::IN_NONBLOCK | lumen_inotify::IN_CLOEXEC) != 0 {
        return Err(errno::EINVAL);
    }
    let nonblock = flags & lumen_inotify::IN_NONBLOCK != 0;
    let cloexec = flags & lumen_inotify::IN_CLOEXEC != 0;
    let slot = process::reserve_current_fd().map_err(vfs)?;
    let inst = crate::vfs::inotify::InotifyInstance::new()?;
    let open_flags = OpenFlags::from_bits(OpenFlags::O_RDONLY | if nonblock { OpenFlags::O_NONBLOCK } else { 0 });
    let file = KernelFile::new_anon(open_flags, AnonObj::Inotify(inst)).map_err(vfs)?;
    Ok(slot.install(file, cloexec) as u64)
}

/// `inotify_add_watch(fd, pathname, mask)` (254).
pub(super) fn sys_inotify_add_watch(fd: Fd, pathname: UserPtr, mask: u32) -> u64 {
    finish(inotify_add_watch(fd, pathname, mask))
}

fn inotify_add_watch(fd: Fd, pathname: UserPtr, mask: u32) -> Result<u64, u32> {
    // Linux v6.12 `inotify_add_watch` validates `mask` (-EINVAL) before `fdget` (-EBADF).
    let _ = lumen_inotify::check_mask(mask).map_err(lumen_inotify::Errno::to_errno)?;
    let file = fd.file()?;
    file.require_non_path().map_err(vfs)?;
    let Some(AnonObj::Inotify(inst)) = file.anon() else {
        return Err(errno::EINVAL);
    };
    let path = UserPath::copy_in(pathname, false)?;
    let start = at::start_dir(Dirfd::Cwd, &path)?;
    let wd = inst.add_watch(mask, |flags| {
        let inode = start.resolve(&path, flags)?.inode().clone();
        crate::vfs::cred::access(&*inode, lumen_cred::Access::READ).map_err(vfs)?;
        Ok(inode)
    })?;
    Ok(wd as u64)
}

/// `inotify_rm_watch(fd, wd)` (255).
pub(super) fn sys_inotify_rm_watch(fd: Fd, wd: i32) -> u64 {
    finish(inotify_rm_watch(fd, wd))
}

fn inotify_rm_watch(fd: Fd, wd: i32) -> Result<u64, u32> {
    let file = fd.file()?;
    file.require_non_path().map_err(vfs)?;
    let Some(AnonObj::Inotify(inst)) = file.anon() else {
        return Err(errno::EINVAL);
    };
    inst.rm_watch(wd)?;
    Ok(0)
}

/// Close or mark an inclusive descriptor range after Linux's raw argument checks.
pub(super) fn sys_close_range(first: u32, last: u32, flags: u32) -> u64 {
    finish((|| {
        let flags = process::CloseRangeFlags::from_bits(flags)?;
        if first > last {
            return Err(errno::EINVAL);
        }
        process::close_range(first, last, flags)?;
        Ok(0)
    })())
}
