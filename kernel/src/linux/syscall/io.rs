//! Positional I/O, syncing and file transfers: `pread64`, `pwrite64`,
//! `fsync`, `fdatasync`, `sync` (#254), and M10 C2 positional vectors,
//! cached `fallocate`, `sendfile` and `copy_file_range` (#602).
//! (`msync` is `mem`'s, with file-backed `mmap`.)
//!
//! `pread64` and `pwrite64` go to the inode at the position they're given,
//! a chunk at a time through a bounce buffer on the stack as `fd.rs`'s
//! `read`/`write` do (the write side through its `write_chunks_from_user`),
//! and never read or move the open file's offset, so they take no offset
//! lock (Lock 2) nor `pos` (Lock 0); no VFS lock is held across a copy to
//! or from user memory.
//! `fsync` and `fdatasync` are the inode's own `VfsInode::sync` (ext4: its
//! dirty pages and metadata, then the block cache and the device's flush);
//! `sync` is `vfs::sync_all`.

use alloc::vec::Vec;

use super::at::{Fd, UserPtr};
use super::fd::{FILE_CHUNK, checked_len, partial, vfs, write_cap, write_chunk, write_chunks_from_user};
use super::{MAX_SINGLE_IO, copy_pod_from_user, copy_pod_to_user, finish};
use crate::linux::process::{IoFile, KernelFile};
use crate::linux::{errno, general};
use crate::net::sock::{MAX_RW_COUNT, SendIo, SockKind, UserIovec};
use crate::user::{CopyError, copy_to_user, user_range_valid};
use lumen_vfs::{InodeType, OpenFlags, VfsCacheOps, VfsInode, VfsLock, WriteShape};

// A positional transfer's checks come in Linux's order (`ksys_pread64`,
// `vfs_read`; `pwrite64` the same, without the last):
// 1. a negative offset: `EINVAL`, except that VFIO checks authority first;
// 2. the fd not open, or `O_PATH`: `EBADF`;
// 3. no position (a terminal, FIFO or socket): `ESPIPE`;
// 4. the wrong access mode: `EBADF`;
// 5. the buffer leaving user space: `EFAULT`;
// 6. the end past `i64::MAX`: `EINVAL`;
// 7. a directory (`pread64`): `EISDIR`, even for 0 bytes.

/// `EINVAL` for an offset negative as an `loff_t`.
fn nonnegative(offset: u64) -> Result<u64, u32> {
    if offset > i64::MAX as u64 { Err(errno::EINVAL) } else { Ok(offset) }
}

/// The open file on `fd` for a positional transfer: `EBADF` if it isn't
/// open or is `O_PATH`, `ESPIPE` if it has no position (a terminal, pipe,
/// FIFO, socket, or anonymous inode other than a VFIO device).
/// This check precedes the access mode check, so
/// a `pread64` on the write-only fd 1 is `ESPIPE`, not `EBADF`.
fn positional_file(fd: Fd) -> Result<IoFile, u32> {
    let file = fd.file()?;
    file.require_non_path().map_err(vfs)?;
    // Linux 6.18 fs/open.c:do_dentry_open clears only FMODE_LSEEK
    // for missing llseek. drivers/net/tun.c:tun_chr_open and tun_fops
    // retain FMODE_PREAD/PWRITE. Both iterators ignore the input offset.
    if file.inode().is_tty()
        || matches!(file.inode().inode_type(), InodeType::Fifo | InodeType::Socket)
        || (file.inode().inode_type() == InodeType::Anon && !file.is_vfio())
    {
        return Err(errno::ESPIPE);
    }
    Ok(file)
}

/// How much of `count` bytes at `buf`, from `pos`, to move.
///
/// `EFAULT` if the buffer isn't wholly inside user space (`user_range_valid`:
/// like Linux's `access_ok`, but it also refuses addresses below `USER_MIN`). Inside
/// it, a chunk (4 KiB of the transfer) whose copy faults ends the transfer
/// there, the chunks before it counted. `EINVAL` if the transfer would end
/// past `i64::MAX` (`rw_verify_area`, on the whole count). Then `count`
/// capped at `cap` (`MAX_SINGLE_IO` for reads and non-regular writes;
/// `MAX_RW_COUNT` for regular-file `pwrite64`).
fn transfer_len(buf: UserPtr, pos: u64, count: u64, cap: usize) -> Result<usize, u32> {
    if !user_range_valid(buf.addr(), usize::try_from(count).unwrap_or(usize::MAX)) {
        return Err(errno::EFAULT);
    }
    if pos.checked_add(count).is_none_or(|end| end > i64::MAX as u64) {
        return Err(errno::EINVAL);
    }
    Ok(count.min(cap as u64) as usize)
}

/// `pread64(fd, buf, count, offset)` (17).
pub(super) fn sys_pread64(fd: Fd, buf: UserPtr, count: u64, offset: u64) -> u64 {
    finish(pread64(fd, buf, count, offset))
}

fn pread64(fd: Fd, buf: UserPtr, count: u64, offset: u64) -> Result<u64, u32> {
    let file = positional_file(fd);
    if let Ok(file) = &file
        && let Some(vfio) = file.vfio()
    {
        let n = vfio.transfer(offset, buf.addr(), count, false)?;
        crate::vfs::inotify::notify_fd(file, lumen_inotify::IN_ACCESS);
        return Ok(n);
    }
    let pos = nonnegative(offset)?;
    let file = file?;
    file.require_readable().map_err(vfs)?;
    if let Some(tun) = file.tun() {
        return tun.transfer(buf.addr(), count, false, false, file.is_nonblock(), pos);
    }
    // Linux v6.12 `fs/nsfs.c`: `nsfs` has no `llseek`, so `do_dentry_open`
    // clears only `FMODE_LSEEK` and keeps `FMODE_PREAD`; `vfs_read` then
    // rejects `nsfs` via `!FMODE_CAN_READ` (`-EINVAL`) rather than `-ESPIPE`.
    if file.is_nsfs() {
        return Err(errno::EINVAL);
    }
    let limit = transfer_len(buf, pos, count, MAX_SINGLE_IO)?;
    if file.inode().inode_type() == InodeType::Dir {
        return Err(errno::EISDIR);
    }
    let n = read_at_into_user(&file, pos, buf.addr(), limit)?;
    if n > 0 {
        crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_ACCESS);
    }
    Ok(n)
}

/// The read side's chunk loop: up to `limit` bytes of `inode` from `pos`
/// into user memory at `user_buf`, a chunk at a time until EOF or a short
/// read. A read error or a copy out that faults ends it: the bytes moved
/// by then if any, else the errno.
fn read_at_into_user(file: &KernelFile, pos: u64, user_buf: u64, limit: usize) -> Result<u64, u32> {
    let mut kbuf = [0u8; FILE_CHUNK];
    let mut done = 0usize;
    while done < limit {
        let want = (limit - done).min(FILE_CHUNK);
        let Some(addr) = user_buf.checked_add(done as u64) else {
            return partial(done, errno::EFAULT);
        };
        let n = match file.read_at(pos + done as u64, &mut kbuf[..want]).and_then(|n| checked_len(n, want)) {
            Ok(n) => n,
            Err(e) => return partial(done, vfs(e)),
        };
        if n == 0 {
            break;
        }
        if copy_to_user(addr, &kbuf[..n]).is_err() {
            return partial(done, errno::EFAULT);
        }
        done += n;
        if n < want {
            break;
        }
    }
    Ok(done as u64)
}

/// `pwrite64(fd, buf, count, offset)` (18).
///
/// On an `O_APPEND` file every chunk goes to the end through
/// `VfsInode::append` and `offset` is ignored, as Linux does (`pwrite(2)`,
/// BUGS); the open file's offset stays where it was either way.
pub(super) fn sys_pwrite64(fd: Fd, buf: UserPtr, count: u64, offset: u64) -> u64 {
    finish(pwrite64(fd, buf, count, offset))
}

fn pwrite64(fd: Fd, buf: UserPtr, count: u64, offset: u64) -> Result<u64, u32> {
    let file = positional_file(fd);
    if let Ok(file) = &file
        && let Some(vfio) = file.vfio()
    {
        let n = vfio.transfer(offset, buf.addr(), count, true)?;
        crate::vfs::inotify::notify_fd(file, lumen_inotify::IN_MODIFY);
        return Ok(n);
    }
    let pos = nonnegative(offset)?;
    let file = file?;
    // Linux v6.12 `fs/proc/base.c::comm_open` (`seq_open`) clears `FMODE_PWRITE`,
    // so positional writes to single-shot control files return `-ESPIPE`.
    if matches!(file.inode().write_shape(), WriteShape::SingleShot { .. }) {
        return Err(errno::ESPIPE);
    }
    file.require_writable().map_err(vfs)?;
    if let Some(tun) = file.tun() {
        return tun.transfer(buf.addr(), count, false, true, file.is_nonblock(), pos);
    }
    let limit = transfer_len(buf, pos, count, write_cap(&**file.inode()))?;
    let append = file.status_flags() & OpenFlags::O_APPEND != 0;
    if limit == 0 && file.inode().write_policy() == lumen_vfs::WritePolicy::SkipRoMount {
        let res = if append { file.inode().append(&[]).map(|(_, n)| n) } else { file.inode().write_at(pos, &[]) };
        return res.map(|n| n as u64).map_err(vfs);
    }
    let limit = super::fsize_write_budget(&**file.inode(), limit as u64, || {
        if append { Ok(file.inode().stat().map_err(vfs)?.size) } else { Ok(pos) }
    })? as usize;
    let n = write_chunks_from_user(buf.addr(), limit, |done, chunk| {
        let remaining = limit - done;
        if append {
            crate::vfs::tmpfs::append_with_remaining(&**file.inode(), chunk, remaining).map(|(_, n)| n)
        } else {
            crate::vfs::tmpfs::write_at_with_remaining(&**file.inode(), pos + done as u64, chunk, remaining)
        }
    })?;
    if n > 0 {
        crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_MODIFY);
    }
    Ok(n)
}

/// Whether `fsync` can sync `inode`: a regular file or directory. A
/// terminal, a character-device node, a FIFO, a socket or a block-device
/// node is `EINVAL`, whatever its filesystem's `VfsInode::sync` would say
/// (devfs's says `Ok`). Linux has no `fsync` for the first four; a block
/// device's syncs the device there (`blkdev_fsync`), which M7 can't open.
/// Anything on procfs is refused by procfs's own `sync`.
fn syncable(inode: &dyn VfsInode) -> bool {
    !inode.is_tty() && matches!(inode.inode_type(), InodeType::File | InodeType::Dir)
}

/// `fsync(fd)` and `fdatasync(fd)`: the inode's `VfsInode::sync`, its data
/// alone (and the metadata needed to read it back) if `data_only`; ext4
/// still writes all of an inode's dirty metadata either way. Any open file
/// but `O_PATH` (`EBADF`), whatever its access mode.
///
/// A failure comes back as the filesystem gave it (`EIO` for a device
/// error). On ext4 a failed device write makes the volume read-only
/// (`errors=remount-ro`, #349): the pages and blocks not yet written stay
/// dirty in memory, never written, and every later `fsync` there is `EIO`.
fn fsync(fd: Fd, data_only: bool) -> Result<u64, u32> {
    let file = fd.file()?;
    file.require_non_path().map_err(vfs)?;
    if !syncable(&**file.inode()) {
        return Err(errno::EINVAL);
    }
    file.inode().sync(data_only).map_err(vfs)?;
    Ok(0)
}

/// `fsync(fd)` (74).
pub(super) fn sys_fsync(fd: Fd) -> u64 {
    finish(fsync(fd, false))
}

/// `fdatasync(fd)` (75).
pub(super) fn sys_fdatasync(fd: Fd) -> u64 {
    finish(fsync(fd, true))
}

/// `sync()` (162): every mounted filesystem flushed (`vfs::sync_all`).
/// Always 0, as Linux's: `sync_all` keeps going past a failure, and each
/// filesystem logs its own (`FileSystem::sync`).
pub(super) fn sys_sync() -> u64 {
    let _ = crate::vfs::sync_all();
    0
}

/// Flush the descriptor's filesystem, including dirty pages and the block cache.
/// A descriptor whose device matches no mount answers 0.
pub(super) fn sys_syncfs(fd: Fd) -> u64 {
    finish((|| {
        let file = fd.file()?;
        file.require_non_path().map_err(vfs)?;
        if let Some(fs) = crate::vfs::tables().fs_by_dev(file.inode().dev_id()) {
            fs.sync().map_err(vfs)?;
        }
        Ok(0)
    })())
}

/// Accept Linux's six advisory hints after descriptor, pipe and length checks.
pub(super) fn sys_fadvise64(fd: Fd, _offset: i64, len: i64, advice: i32) -> u64 {
    finish((|| {
        let file = fd.file()?;
        file.require_non_path().map_err(vfs)?;
        if file.inode().inode_type() == InodeType::Fifo {
            return Err(errno::ESPIPE);
        }
        if len < 0 || !(general::POSIX_FADV_NORMAL as i32..=general::POSIX_FADV_NOREUSE as i32).contains(&advice) {
            return Err(errno::EINVAL);
        }
        Ok(0)
    })())
}

/// Accept readahead on readable regular files and block devices.
pub(super) fn sys_readahead(fd: Fd, _offset: i64, count: u64) -> u64 {
    finish((|| {
        let file = fd.file()?;
        file.require_readable().map_err(vfs)?;
        if !matches!(file.inode().inode_type(), InodeType::File | InodeType::BlockDevice) || count > i64::MAX as u64 {
            return Err(errno::EINVAL);
        }
        Ok(0)
    })())
}

/// Copy a user `loff_t` offset in when `ptr` is non-null, returning `None`
/// when `ptr` is null (meaning use the open file's own offset).
pub(super) fn start_pos(ptr: UserPtr) -> Result<Option<i64>, u32> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: `i64` is 8 bytes with no padding; every bit pattern is valid.
    unsafe { copy_pod_from_user::<i64>(ptr.addr()) }.map(Some).map_err(CopyError::to_errno)
}

/// Snapshot the description position under Lock 0.
pub(super) fn file_pos(file: &KernelFile) -> i64 {
    let _guard = file.lock_pos();
    *file.offset.lock() as i64
}

pub(super) enum PosDst<'a> {
    User(UserPtr),
    File(&'a KernelFile),
}

impl<'a> PosDst<'a> {
    fn new(file: &'a KernelFile, ptr: UserPtr) -> Self {
        if ptr.is_null() { Self::File(file) } else { Self::User(ptr) }
    }
}

/// Store an absolute position, never an increment of a concurrently changed one.
pub(super) fn store_pos(dst: PosDst<'_>, pos: i64) -> Result<(), u32> {
    match dst {
        PosDst::User(ptr) => {
            // SAFETY: `i64` is eight initialized bytes with no padding.
            unsafe { copy_pod_to_user(ptr.addr(), &pos) }.map_err(CopyError::to_errno)
        }
        PosDst::File(file) => {
            let _guard = file.lock_pos();
            *file.offset.lock() = pos as u64;
            Ok(())
        }
    }
}

/// Linux v6.12 `do_splice_direct` -> `splice_direct_to_actor` internal pipe
/// batch size (`PIPE_DEF_BUFFERS * PAGE_SIZE` = 16 * 4 KiB = 64 KiB): both
/// `sendfile` and `copy_file_range` read at most one 64 KiB round (clamped to
/// source EOF) before calling `vfs_iter_write`, so `F_SEAL_GROW` sees at most
/// the bytes remaining in the current round. Its first round holds
/// SPLICE_ROUND - start bytes, where start is the call's initial
/// source layout offset; copied sources use zero. Later rounds are full.
const SPLICE_ROUND: usize = 16 * lumen_pipe::PAGE_SIZE;

/// Remaining bytes in a 16-slot round. `start` is the layout offset of the
/// call's initial source position (zero for copied sources), never its current
/// position. First round: SPLICE_ROUND - start; later rounds are full.
fn splice_round_remaining(total: usize, start: usize) -> usize {
    debug_assert!(start < lumen_pipe::PAGE_SIZE);
    SPLICE_ROUND - ((total + start) % SPLICE_ROUND)
}

/// Shared socket adapter; only splice callbacks run under a pipe lock.
pub(super) fn send_kernel_chunk(out_file: &KernelFile, chunk: &[u8], under_pipe_lock: bool) -> Result<usize, u32> {
    let sock = out_file.sock().ok_or(errno::ENOTSOCK)?;
    let flags = if sock.kind() == SockKind::Seqpacket { lumen_sockabi::MSG_EOR } else { 0 };
    let mut io = SendIo {
        under_pipe_lock,
        iov: UserIovec::from_kernel(chunk),
        to: None,
        named: false,
        rights: Vec::new(),
        creds: None,
        flags,
        nonblock: under_pipe_lock || out_file.is_nonblock(),
    };
    sock.send(&mut io)
}

/// Write one non-pipe sendfile chunk. Socket waits occur without any input
/// file position or pipe lock held; regular writes commit their own position.
fn write_sendfile_chunk(out_file: &KernelFile, chunk: &[u8], request_remaining: usize) -> Result<usize, u32> {
    if out_file.sock().is_some() {
        return send_kernel_chunk(out_file, chunk, false);
    }
    if let Some(tty) = out_file.tty() {
        return tty.write_kernel(chunk, out_file.is_nonblock()).map(|n| n as usize);
    }
    if out_file.inode().is_tty() {
        return out_file.inode().write_at(0, chunk).map_err(vfs);
    }
    let _out_pos = out_file.lock_pos();
    let pos = *out_file.offset.lock();
    if pos >= i64::MAX as u64 {
        return Err(errno::EFBIG);
    }
    let max_file = (i64::MAX as u64 - pos).min(usize::MAX as u64) as usize;
    let cap = chunk.len().min(max_file);
    let rem = request_remaining.min(max_file);
    write_chunk(out_file, &chunk[..cap], rem).map(|(_, w)| w).map_err(vfs)
}

/// `sendfile(out_fd, in_fd, offset, count)` (40), matching Linux v6.12
/// `SYSCALL_DEFINE4(sendfile64)` (`fs/read_write.c`) and `do_sendfile`
/// (`fs/read_write.c:1315-1420`).
pub(super) fn sys_sendfile(out_fd: Fd, in_fd: Fd, offset: UserPtr, count: u64) -> u64 {
    finish(sendfile(out_fd, in_fd, offset, count))
}

fn sendfile(out_fd: Fd, in_fd: Fd, offset: UserPtr, count: u64) -> Result<u64, u32> {
    let mut ppos = start_pos(offset)?;
    let res = do_sendfile(out_fd, in_fd, ppos.as_mut(), count);
    if let Some(pos) = ppos {
        // Linux v6.12 `SYSCALL_DEFINE4(sendfile64)` (`fs/read_write.c:1450`):
        // write `pos` back unconditionally.
        store_pos(PosDst::User(offset), pos)?;
    }
    res
}

fn do_sendfile(out_fd: Fd, in_fd: Fd, mut ppos: Option<&mut i64>, count: u64) -> Result<u64, u32> {
    // Linux v6.12 `do_sendfile` (`fs/read_write.c:1315-1420`): look up `in_fd`
    // and require read access (`-EBADF`), then check `FMODE_PREAD` when an
    // explicit offset is supplied (non-seekable pipe/socket/tty/anon -> `-ESPIPE`).
    let in_file = in_fd.file()?;
    in_file.require_readable().map_err(vfs)?;

    let in_non_positional = in_file.inode().is_tty()
        || matches!(in_file.inode().inode_type(), InodeType::Fifo | InodeType::Socket | InodeType::Anon);
    if ppos.is_some() && in_non_positional {
        return Err(errno::ESPIPE);
    }

    // Linux v6.12 `do_sendfile` (`fs/read_write.c:1315-1420`) -> `rw_verify_area`
    // (`fs/read_write.c:447-470`): `count > i64::MAX`, negative `pos`, or
    // `pos + count > i64::MAX` returns `-EINVAL` (not clamped). When
    // `pos == i64::MAX` and `count == 0`, `pos + 0 <= max` passes and returns 0.
    let check_pos = match ppos {
        Some(ref pos) => **pos,
        None => file_pos(&in_file),
    };
    if count > i64::MAX as u64
        || check_pos < 0
        || (check_pos as u64).checked_add(count).is_none_or(|end| end > i64::MAX as u64)
    {
        return Err(errno::EINVAL);
    }
    // Cap at `MAX_RW_COUNT` after `rw_verify_area` (`do_sendfile`, `fs/read_write.c:1315-1420`).
    let mut limit = count.min(MAX_RW_COUNT as u64) as usize;

    // Look up `out_fd`, require write access (`-EBADF`), and require regular `in_fd` (`-EINVAL`).
    let out_file = out_fd.file()?;
    out_file.require_writable().map_err(vfs)?;

    if in_non_positional || in_file.inode().inode_type() != InodeType::File {
        return Err(errno::EINVAL);
    }
    // Linux v6.12 `do_splice_direct_actor` (`fs/splice.c:1185-1210`, check at `:1204`):
    // `O_APPEND` is `-EINVAL` on non-pipe `out_fd` only; pipes take
    // `splice_file_to_pipe` (`fs/splice.c:1285-1300`), which allows `O_APPEND`.
    let out_pipe = out_file.pipe();
    if out_pipe.is_none() && out_file.status_flags() & OpenFlags::O_APPEND != 0 {
        return Err(errno::EINVAL);
    }
    if out_file.anon().is_some()
        || out_file.inode().inode_type() == InodeType::Dir
        || !out_file.inode().write_shape().allows_splice_write()
    {
        return Err(errno::EINVAL);
    }
    // rw_verify_area(WRITE) precedes all copying, using the capped count.
    if out_file.inode().inode_type() == InodeType::File && !out_file.inode().is_tty() {
        let pos = file_pos(&out_file);
        if pos < 0 || (pos as u64).checked_add(limit as u64).is_none_or(|end| end > i64::MAX as u64) {
            return Err(errno::EINVAL);
        }
    }
    if limit == 0 {
        return Ok(0);
    }

    let round_start = crate::linux::pipe::SpliceSource::file(&in_file, check_pos as u64).offset();
    let same_desc = in_file.id() == out_file.id();
    let mut total = 0usize;
    let mut buffer = [0; FILE_CHUNK];
    let mut err = None;
    while total < limit {
        if super::fatal_signal_pending() {
            err = Some(errno::EINTR);
            break;
        }
        let mut read_count = 0;
        // Linux do_sendfile snapshots the implicit position before the wait.
        // Keep that behavior here; splice separately preserves main's pos serialization.
        let read_pos = ppos.as_ref().map_or_else(|| file_pos(&in_file) as u64, |p| **p as u64);
        let layout = crate::linux::pipe::SpliceSource::file(&in_file, read_pos);
        let mut want = (limit - total).min(FILE_CHUNK).min(splice_round_remaining(total, round_start));
        if out_pipe.is_some() {
            want = want.min(lumen_pipe::PAGE_SIZE - layout.offset());
        }
        let mut read = |buf: &mut [u8]| {
            let _in_pos = ppos.is_none().then(|| in_file.lock_pos());
            let cap = buf.len().min((i64::MAX as u64).saturating_sub(read_pos) as usize);
            read_count = in_file.read_at(read_pos, &mut buf[..cap]).and_then(|n| checked_len(n, cap)).map_err(vfs)?;
            if out_pipe.is_some() {
                advance_pos(&in_file, ppos.as_deref_mut(), read_pos, read_count);
            }
            Ok(read_count)
        };
        let n = if let Some(pipe) = out_pipe {
            crate::linux::pipe::splice_core_with_read(
                None,
                Some(pipe),
                &mut buffer[..want],
                crate::linux::pipe::SpliceFlags {
                    len: want,
                    nonblock: out_file.is_nonblock() || total > 0,
                    duplicate: false,
                    unix: false,
                },
                |request| read(request.buffer(layout)),
                |_| unreachable!(),
            )
        } else {
            read(&mut buffer[..want]).and_then(|n| {
                if n == 0 {
                    return Ok(0);
                }
                if total == 0 {
                    limit = super::fsize_write_budget(&**out_file.inode(), limit as u64, || {
                        let _out_pos = out_file.lock_pos();
                        Ok(*out_file.offset.lock())
                    })? as usize;
                }
                let size = in_file.inode().stat().map_err(vfs)?.size;
                let write_len = n.min(limit - total);
                let in_rem =
                    if n < want { n } else { size.saturating_sub(read_pos).min((limit - total) as u64) as usize };
                let remaining =
                    splice_round_remaining(total, round_start).min(in_rem).min(limit - total).max(write_len);
                write_sendfile_chunk(&out_file, &buffer[..write_len], remaining)
            })
        };
        let n = match n {
            Ok(n) => n,
            Err(e) => {
                err = Some(e);
                break;
            }
        };
        if out_pipe.is_none() && n != 0 && (ppos.is_some() || !same_desc) {
            let _in_pos = ppos.is_none().then(|| in_file.lock_pos());
            advance_pos(&in_file, ppos.as_deref_mut(), read_pos, n);
        }
        total += n;
        if n < read_count || n == 0 {
            break;
        }
    }

    if total > 0 {
        crate::vfs::inotify::notify_fd(&in_file, lumen_inotify::IN_ACCESS);
        crate::vfs::inotify::notify_fd(&out_file, lumen_inotify::IN_MODIFY);
    }
    match err {
        Some(e) => partial(total, e),
        None => Ok(total as u64),
    }
}

/// Publish a committed prefix; caller holds the file position lock when needed.
pub(super) fn advance_pos(file: &IoFile, explicit: Option<&mut i64>, start: u64, n: usize) {
    if let Some(pos) = explicit {
        *pos = (start + n as u64) as i64;
    } else {
        *file.offset.lock() = start + n as u64;
    }
}

/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)` (326),
/// matching Linux v6.12 `SYSCALL_DEFINE6(copy_file_range)`
/// (`fs/read_write.c:1668`, write-back `:1704-1722`),
/// `generic_file_rw_checks` (`fs/read_write.c:1814-1831`), and
/// `generic_copy_file_checks` (`fs/read_write.c:1505-1569`).
pub(super) fn sys_copy_file_range(
    fd_in: Fd,
    off_in: UserPtr,
    fd_out: Fd,
    off_out: UserPtr,
    len: u64,
    flags: u32,
) -> u64 {
    finish(copy_file_range(fd_in, off_in, fd_out, off_out, len, flags))
}

fn copy_file_range(fd_in: Fd, off_in: UserPtr, fd_out: Fd, off_out: UserPtr, len: u64, flags: u32) -> Result<u64, u32> {
    // 1. Linux v6.12 `SYSCALL_DEFINE6(copy_file_range)` (`fs/read_write.c:1668`):
    //    bad fds (`-EBADF`), then offset copy-in (`-EFAULT`), then `flags` (`-EINVAL`).
    let in_file = fd_in.file()?;
    in_file.require_non_path().map_err(vfs)?;
    let out_file = fd_out.file()?;
    out_file.require_non_path().map_err(vfs)?;

    let user_pos_in = start_pos(off_in)?;
    let user_pos_out = start_pos(off_out)?;
    if flags != 0 {
        return Err(errno::EINVAL);
    }

    // 2. Linux v6.12 `generic_file_rw_checks` (`fs/read_write.c:1814-1831`):
    //    directories (`-EISDIR`), then non-regular (`-EINVAL`), then access mode
    //    and `O_APPEND` on `out` (`-EBADF`, `fs/read_write.c:1827`).
    let in_ty = in_file.inode().inode_type();
    let out_ty = out_file.inode().inode_type();
    if in_ty == InodeType::Dir || out_ty == InodeType::Dir {
        return Err(errno::EISDIR);
    }
    if in_ty != InodeType::File || out_ty != InodeType::File || in_file.inode().is_tty() || out_file.inode().is_tty() {
        return Err(errno::EINVAL);
    }
    in_file.require_readable().map_err(vfs)?;
    out_file.require_writable().map_err(vfs)?;
    if out_file.status_flags() & OpenFlags::O_APPEND != 0 {
        return Err(errno::EBADF);
    }

    // 3. Linux v6.12 `generic_copy_file_checks` (`fs/read_write.c:1505-1569`):
    //    cross-superblock `-EXDEV` (`:1530-1536`) right after `generic_file_rw_checks`,
    //    before unsigned `pos + len` wrap `-EOVERFLOW` (`:1547`), EOF shortening,
    //    `generic_write_check_limits` `-EFBIG`, same-inode overlap (`:1561-1565`),
    //    and `rw_verify_area` negative-offset `-EINVAL` (`fs/read_write.c:447-470`).
    if in_file.inode().dev_id() != out_file.inode().dev_id() {
        return Err(errno::EXDEV);
    }

    let raw_in = match user_pos_in {
        Some(p) => p,
        None => file_pos(&in_file),
    };
    let raw_out = match user_pos_out {
        Some(p) => p,
        None => file_pos(&out_file),
    };
    if (raw_in as u64).checked_add(len).is_none() || (raw_out as u64).checked_add(len).is_none() {
        return Err(errno::EOVERFLOW);
    }
    // `generic_write_check_limits`: signed `pos_out >= i64::MAX` is `-EFBIG` even when `len == 0`.
    if raw_out == i64::MAX {
        return Err(errno::EFBIG);
    }
    if raw_in < 0 || raw_out < 0 {
        return Err(errno::EINVAL);
    }
    let pos_in = raw_in as u64;
    let pos_out = raw_out as u64;

    let size_in = in_file.inode().stat().map_err(vfs)?.size;
    let mut count = if pos_in >= size_in { 0 } else { len.min(size_in - pos_in) };
    count = count.min(i64::MAX as u64 - pos_out).min(MAX_RW_COUNT as u64);
    count = super::fsize_check_limits(&**out_file.inode(), pos_out, count)?;

    // Linux v6.12 `fs/read_write.c:1561-1565`: reject overlapping ranges on the
    // same inode (checked after shortening `count` to EOF).
    let same_inode = in_file.inode().ino() == out_file.inode().ino();
    if same_inode && count > 0 && pos_out + count > pos_in && pos_out < pos_in + count {
        return Err(errno::EINVAL);
    }
    if count == 0 {
        return Ok(0);
    }

    let round_start = crate::linux::pipe::SpliceSource::file(&in_file, pos_in).offset();
    let limit = count as usize;
    let mut total = 0usize;
    let mut buffer = [0; FILE_CHUNK];
    while total < limit {
        if super::fatal_signal_pending() {
            if total == 0 {
                return Err(errno::EINTR);
            }
            break;
        }
        let want = (limit - total).min(FILE_CHUNK).min(splice_round_remaining(total, round_start));
        let rpos = pos_in + total as u64;
        let n = match in_file.read_at(rpos, &mut buffer[..want]).and_then(|n| checked_len(n, want)) {
            Ok(n) => n,
            Err(e) => {
                if total == 0 {
                    return Err(vfs(e));
                }
                break;
            }
        };
        if n == 0 {
            break;
        }
        let size = in_file.inode().stat().map_err(vfs)?.size;
        let in_rem = if n < want { n } else { size.saturating_sub(rpos).min((limit - total) as u64) as usize };
        let remaining = splice_round_remaining(total, round_start).min(in_rem).min(limit - total).max(n);
        let w = match crate::vfs::tmpfs::write_at_with_remaining(
            &**out_file.inode(),
            pos_out + total as u64,
            &buffer[..n],
            remaining,
        )
        .and_then(|w| checked_len(w, n))
        {
            Ok(w) => w,
            Err(e) => {
                if total == 0 {
                    return Err(vfs(e));
                }
                break;
            }
        };
        total += w;
        if w < n || n < want {
            break;
        }
    }

    // Linux v6.12 `SYSCALL_DEFINE6(copy_file_range)` (`fs/read_write.c:1704-1722`):
    // update both sides when `total > 0`, even if writing `off_in` back faults (`-EFAULT`).
    if total > 0 {
        crate::vfs::inotify::notify_fd(&in_file, lumen_inotify::IN_ACCESS);
        crate::vfs::inotify::notify_fd(&out_file, lumen_inotify::IN_MODIFY);
        let r_in = store_pos(PosDst::new(&in_file, off_in), (pos_in + total as u64) as i64);
        let r_out = store_pos(PosDst::new(&out_file, off_out), (pos_out + total as u64) as i64);
        r_in?;
        r_out?;
    }

    Ok(total as u64)
}

#[cfg(feature = "ktest")]
use super::at;
#[cfg(feature = "ktest")]
use super::fd::{ktest_install, ktest_open, ktest_unlink, sys_close, sys_lseek, sys_write};
#[cfg(feature = "ktest")]
use super::neg_errno;
#[cfg(feature = "ktest")]
use crate::linux::process;
#[cfg(feature = "ktest")]
use crate::user::copy_from_user;

/// `len` bytes of user memory at `addr` (ktests).
#[cfg(feature = "ktest")]
fn ktest_user_bytes(addr: u64, len: usize) -> Result<alloc::vec::Vec<u8>, &'static str> {
    let mut out = alloc::vec![0u8; len];
    copy_from_user(&mut out, addr).map_err(|_| "copy out of user memory")?;
    Ok(out)
}

/// Read one `i64` offset from user memory (ktests).
#[cfg(feature = "ktest")]
pub(super) fn ktest_user_i64(addr: u64) -> Result<i64, &'static str> {
    let raw = ktest_user_bytes(addr, 8)?;
    Ok(i64::from_ne_bytes(raw.try_into().unwrap()))
}

/// Read a pair of `i32` file descriptors written by `pipe2` or `socketpair` (ktests).
#[cfg(feature = "ktest")]
fn ktest_fd_pair(addr: u64) -> Result<(Fd, Fd), &'static str> {
    let raw = ktest_user_bytes(addr, 8)?;
    let a = i32::from_ne_bytes(raw[0..4].try_into().unwrap());
    let b = i32::from_ne_bytes(raw[4..8].try_into().unwrap());
    Ok((at::reg(u64::from(a as u32)), at::reg(u64::from(b as u32))))
}

/// A recognisable `len`-byte pattern, never zero (so a hole can't pass for it).
#[cfg(feature = "ktest")]
fn ktest_pattern(len: usize, seed: u8) -> alloc::vec::Vec<u8> {
    (0..len).map(|i| ((i * 7 + usize::from(seed)) % 251) as u8 | 1).collect()
}

/// The path that the io ktests' descriptors on volumes no mount holds
/// ([`ktest_install`]) show in `/proc/<pid>/fd`.
#[cfg(feature = "ktest")]
const KTEST_VOLUME_FILE: &[u8] = b"/io-ktest-volume/file";

/// The file `name` at the root of a read-only mount of `vol`'s device bytes
/// (`Ext4Volume::mount_device_copy_ro` on device `0:minor`): `None` if the
/// device doesn't hold it yet (ktests).
#[cfg(feature = "ktest")]
fn ktest_on_device(
    vol: &crate::vfs::page_cache::ktest_files::Ext4Volume,
    minor: u32,
    name: &str,
) -> Result<Option<alloc::vec::Vec<u8>>, &'static str> {
    let root = vol.mount_device_copy_ro(minor)?;
    let f = match root.lookup(name.as_bytes()) {
        Ok(f) => f,
        Err(lumen_vfs::VfsError::NoEnt) => return Ok(None),
        Err(_) => return Err("lookup on the device copy"),
    };
    let size = f.stat().map_err(|_| "stat on the device copy")?.size as usize;
    let mut data = alloc::vec![0u8; size];
    crate::kassert_eq!(f.read_at(0, &mut data), Ok(size));
    Ok(Some(data))
}

/// Mount `vol` at `path` (a new directory) in the global tables for `f`,
/// then unmount it and remove the directory, whatever `f` returned
/// (ktests). A cleanup that fails is reported after `f`'s own failure.
#[cfg(feature = "ktest")]
fn ktest_with_mounted(
    vol: &crate::vfs::page_cache::ktest_files::Ext4Volume,
    path: &str,
    f: impl FnOnce() -> crate::ktest::TestResult,
) -> crate::ktest::TestResult {
    use lumen_vfs::{mkdir_at, unlink_at};
    let tables = crate::vfs::tables();
    let mp = mkdir_at(tables, None, path.as_bytes(), 0o755, 0).map_err(|_| "mkdir the mountpoint")?;
    let (mp_dev, mp_ino) = (mp.dev_id(), mp.ino());
    if let Err(e) = tables.mount(mp, path, vol.fs()) {
        crate::ktest::diag(format_args!("mount at {path}: {e:?}"));
        if let Err(e) = unlink_at(tables, None, path.as_bytes(), true) {
            crate::ktest::diag(format_args!("rmdir {path} after the failed mount: {e:?}"));
        }
        return Err("mount the volume");
    }
    let result = f();
    let unmounted = tables.umount(mp_dev, mp_ino).map(drop).map_err(|_| "unmount the volume");
    let removed = unlink_at(tables, None, path.as_bytes(), true).map_err(|_| "rmdir the mountpoint");
    result.and(unmounted).and(removed)
}

crate::ktest!(
    fn io_pread_pwrite_at_offsets_leave_the_offset_alone() {
        // Transfers starting mid-page and over 4 KiB (crossing a page and a
        // bounce chunk), a hole past EOF reading as zeros, the fd's offset
        // unchanged throughout, `EINVAL` offsets and a fault mid-transfer.
        use crate::{kassert, kassert_eq};
        const LEN: usize = 6000;
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let back = base + 8192;
            let last_page = base + process::KTEST_USER_LEN - 4096;
            let fd = ktest_open(0, b"/tmp/io-ktest-rw", OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            copy_to_user(base, b"0123456789").map_err(|_| "copy data")?;
            kassert_eq!(sys_write(fd, at::reg(base), 10), 10);
            // 6000 bytes at 4000: past EOF (10), across the page at 4096
            // and the next chunk's edge at 8096.
            let pattern = ktest_pattern(LEN, 3);
            copy_to_user(base, &pattern).map_err(|_| "copy the pattern")?;
            kassert_eq!(sys_pwrite64(fd, at::reg(base), LEN as u64, 4000), LEN as u64);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 10);
            let size = || crate::vfs::resolve_path_from_root("/tmp/io-ktest-rw").and_then(|i| i.stat()).map(|m| m.size);
            kassert_eq!(size(), Ok(10_000));
            // Read back whole, and the hole between 10 and 4000 is zeros.
            copy_to_user(back, &[0xaau8; LEN]).map_err(|_| "fill the buffer")?;
            kassert_eq!(sys_pread64(fd, at::reg(back), LEN as u64, 4000), LEN as u64);
            kassert!(ktest_user_bytes(back, LEN)? == pattern);
            kassert_eq!(sys_pread64(fd, at::reg(back), 4000, 0), 4000);
            let head = ktest_user_bytes(back, 4000)?;
            kassert_eq!(&head[..10], b"0123456789");
            kassert!(head[10..].iter().all(|&b| b == 0));
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 10);
            // A write far past EOF: the file grows to it, a hole before it.
            copy_to_user(base, b"XYZ").map_err(|_| "copy data")?;
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 3, 20_000), 3);
            kassert_eq!(size(), Ok(20_003));
            kassert_eq!(sys_pread64(fd, at::reg(back), 5000, 15_003), 5000);
            let tail = ktest_user_bytes(back, 5000)?;
            kassert!(tail[..4997].iter().all(|&b| b == 0));
            kassert_eq!(&tail[4997..], b"XYZ");
            // At or past EOF: 0; a count of 0: 0.
            kassert_eq!(sys_pread64(fd, at::reg(back), 10, 20_003), 0);
            kassert_eq!(sys_pread64(fd, at::reg(back), 10, 1 << 40), 0);
            kassert_eq!(sys_pread64(fd, at::reg(back), 0, 4000), 0);
            // The offset never moved: `read` starts at 10.
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 10);
            kassert_eq!(super::fd::sys_read(fd, at::reg(back), 3), 3);
            kassert_eq!(ktest_user_bytes(back, 3)?, b"\0\0\0");
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 13);
            // A negative offset: `EINVAL`, even on a closed fd (checked
            // first, as Linux).
            let neg = -1i64 as u64;
            let max = i64::MAX as u64;
            let kernel_half = 0xffff_8000_0000_0000u64;
            kassert_eq!(sys_pread64(fd, at::reg(back), 1, neg), neg_errno(errno::EINVAL));
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 1, neg), neg_errno(errno::EINVAL));
            kassert_eq!(sys_pread64(at::reg(99), at::reg(back), 1, neg), neg_errno(errno::EINVAL));
            // An end past `i64::MAX`: `EINVAL`, but after the fd's checks
            // and the buffer's range (a closed fd `EBADF`, a buffer out of
            // user space `EFAULT`); 0 bytes at `i64::MAX` are fine.
            kassert_eq!(sys_pread64(fd, at::reg(back), 1, max), neg_errno(errno::EINVAL));
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 1, max), neg_errno(errno::EINVAL));
            kassert_eq!(sys_pread64(at::reg(99), at::reg(back), 1, max), neg_errno(errno::EBADF));
            kassert_eq!(sys_pread64(fd, at::reg(kernel_half), 1, max), neg_errno(errno::EFAULT));
            kassert_eq!(sys_pread64(fd, at::reg(back), 1 << 62, 1 << 62), neg_errno(errno::EFAULT));
            kassert_eq!(sys_pread64(fd, at::reg(back), 0, max), 0);
            kassert_eq!(size(), Ok(20_003));
            // The last mapped page, then nothing: the first chunk moves, the
            // second faults; the offset stays put.
            kassert_eq!(sys_pread64(fd, at::reg(last_page), 8192, 4000), 4096);
            kassert!(ktest_user_bytes(last_page, 4096)?[..] == pattern[..4096]);
            kassert_eq!(sys_pwrite64(fd, at::reg(last_page), 8192, 30_000), 4096);
            kassert_eq!(size(), Ok(34_096));
            kassert_eq!(sys_pread64(fd, at::reg(back), 4096, 30_000), 4096);
            kassert!(ktest_user_bytes(back, 4096)?[..] == pattern[..4096]);
            // `EFAULT`, nothing moved: a first chunk whose copy faults (an
            // unmapped page in user space), or a buffer not wholly in user
            // space (in the kernel half, or below `USER_MIN`).
            let unmapped = last_page + 4096;
            for bad in [unmapped, kernel_half, 0] {
                kassert_eq!(sys_pread64(fd, at::reg(bad), 4, 4000), neg_errno(errno::EFAULT));
                kassert_eq!(sys_pwrite64(fd, at::reg(bad), 4, 40_000), neg_errno(errno::EFAULT));
            }
            kassert_eq!(size(), Ok(34_096));
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 13);
            kassert_eq!(sys_close(fd), 0);
            kassert!(ktest_unlink(b"/tmp/io-ktest-rw").is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_pwrite_appends_on_o_append_and_positional_errnos() {
        // `O_APPEND`: the given offset ignored, every write at the end, the
        // fd's offset unchanged. Then each refusal, in Linux's order.
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA + 2048;
            let out = process::KTEST_USER_VA + 8192;
            let kernel_half = 0xffff_8000_0000_0000u64;
            let max = i64::MAX as u64;
            const PATH: &[u8] = b"/tmp/io-ktest-append";
            let w = ktest_open(0, PATH, OpenFlags::O_WRONLY | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            copy_to_user(base, b"hello").map_err(|_| "copy data")?;
            kassert_eq!(sys_write(w, at::reg(base), 5), 5);
            let app = ktest_open(0, PATH, OpenFlags::O_RDWR | OpenFlags::O_APPEND)?;
            copy_to_user(base, b"AB").map_err(|_| "copy data")?;
            kassert_eq!(sys_pwrite64(app, at::reg(base), 2, 0), 2);
            kassert_eq!(sys_lseek(app, 0, general::SEEK_CUR), 0);
            kassert_eq!(sys_pwrite64(app, at::reg(base + 1), 1, 1), 1);
            kassert_eq!(sys_lseek(app, 0, general::SEEK_CUR), 0);
            kassert_eq!(sys_pread64(app, at::reg(out), 16, 0), 8);
            kassert_eq!(ktest_user_bytes(out, 8)?, b"helloABB");
            // A terminal has no position: `ESPIPE`, before the access mode
            // (fd 0 is read-only, 1 write-only), on `/dev/tty` too.
            for fd in [0u64, 1] {
                kassert_eq!(sys_pread64(at::reg(fd), at::reg(out), 1, 0), neg_errno(errno::ESPIPE));
                kassert_eq!(sys_pwrite64(at::reg(fd), at::reg(base), 1, 0), neg_errno(errno::ESPIPE));
            }
            let tty_fd = ktest_open(1, b"/dev/console", OpenFlags::O_RDWR)?;
            kassert_eq!(sys_pread64(tty_fd, at::reg(out), 1, 0), neg_errno(errno::ESPIPE));
            kassert_eq!(sys_pwrite64(tty_fd, at::reg(base), 1, 0), neg_errno(errno::ESPIPE));
            // The wrong direction, `O_PATH`, or not open: `EBADF`.
            let rd = ktest_open(0, PATH, OpenFlags::O_RDONLY)?;
            let opath = ktest_open(0, PATH, OpenFlags::O_PATH)?;
            kassert_eq!(sys_pwrite64(rd, at::reg(base), 1, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_pread64(w, at::reg(out), 1, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_pread64(opath, at::reg(out), 1, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_pwrite64(opath, at::reg(base), 1, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_pread64(at::reg(99), at::reg(out), 1, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_pwrite64(at::reg(99), at::reg(base), 1, 0), neg_errno(errno::EBADF));
            // ... before the buffer's range and the end past `i64::MAX`.
            kassert_eq!(sys_pwrite64(rd, at::reg(kernel_half), 1, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_pread64(w, at::reg(out), 1, max), neg_errno(errno::EBADF));
            kassert_eq!(sys_pread64(rd, at::reg(out), 16, 5), 3);
            kassert_eq!(ktest_user_bytes(out, 3)?, b"ABB");
            // A directory: `EISDIR`, even for 0 bytes, but after the
            // buffer's range (`EFAULT`) and the end (`EINVAL`).
            let dir = ktest_open(2, b"/tmp", OpenFlags::O_RDONLY)?;
            kassert_eq!(sys_pread64(dir, at::reg(out), 1, 0), neg_errno(errno::EISDIR));
            kassert_eq!(sys_pread64(dir, at::reg(out), 0, 0), neg_errno(errno::EISDIR));
            kassert_eq!(sys_pread64(dir, at::reg(kernel_half), 1, 0), neg_errno(errno::EFAULT));
            kassert_eq!(sys_pread64(dir, at::reg(out), 1, max), neg_errno(errno::EINVAL));
            // Through `dispatch`, each argument from its own register (the
            // offset from r10, the fd from rdi).
            let call = |nr: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64| {
                let mut frame = crate::arch::syscall::SyscallFrame {
                    rax: u64::from(nr),
                    rdi,
                    rsi,
                    rdx,
                    r10,
                    r8: 0x5a5a,
                    r9: 0x5a5a,
                    ..Default::default()
                };
                let _ = super::dispatch(&mut frame);
                frame.rax
            };
            let raw = |fd: Fd| u64::from(fd.raw() as u32);
            kassert_eq!(call(general::__NR_pread64, raw(rd), out, 2, 6), 2);
            kassert_eq!(ktest_user_bytes(out, 2)?, b"BB");
            copy_to_user(base, b"Q").map_err(|_| "copy data")?;
            kassert_eq!(call(general::__NR_pwrite64, raw(w), base, 1, 7), 1);
            copy_to_user(base, b"C").map_err(|_| "copy data")?;
            kassert_eq!(call(general::__NR_pwrite64, raw(app), base, 1, 3), 1);
            kassert_eq!(call(general::__NR_fsync, raw(app), 0, 0, 0), 0);
            kassert_eq!(call(general::__NR_fsync, 99, 0, 0, 0), neg_errno(errno::EBADF));
            kassert_eq!(call(general::__NR_fdatasync, raw(w), 0, 0, 0), 0);
            kassert_eq!(call(general::__NR_fdatasync, 99, 0, 0, 0), neg_errno(errno::EBADF));
            kassert_eq!(call(general::__NR_sync, 0, 0, 0, 0), 0);
            kassert_eq!(sys_pread64(rd, at::reg(out), 16, 0), 9);
            kassert_eq!(ktest_user_bytes(out, 9)?, b"helloABQC");
            // An append longer than a chunk: every chunk at the end, in
            // order, read back from the old end.
            let big = ktest_pattern(6000, 5);
            copy_to_user(base, &big).map_err(|_| "copy the pattern")?;
            kassert_eq!(sys_pwrite64(app, at::reg(base), 6000, 0), 6000);
            kassert_eq!(sys_lseek(app, 0, general::SEEK_CUR), 0);
            kassert_eq!(sys_pread64(rd, at::reg(out), 8000, 9), 6000);
            kassert!(ktest_user_bytes(out, 6000)? == big);
            kassert_eq!(sys_pread64(rd, at::reg(out), 9, 0), 9);
            kassert_eq!(ktest_user_bytes(out, 9)?, b"helloABQC");
            kassert!(ktest_unlink(PATH).is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_pread_pwrite_report_filesystem_errors() {
        // A disk read failing: `EIO`, not a 0 that reads as EOF. A tmpfs out
        // of room: the bytes written before it, then `ENOSPC`.
        use crate::vfs::page_cache::ktest_files::{Ext4Volume, TmpfsVolume};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let vol = Ext4Volume::new(193)?;
            let inode = vol.root.create(b"f", lumen_vfs::NewInode::root(0o644)).map_err(|_| "ext4 create")?;
            let pattern = ktest_pattern(8192, 1);
            kassert_eq!(inode.write_at(0, &pattern), Ok(8192));
            inode.sync(false).map_err(|_| "sync the ext4 file")?;
            // Read through a fresh read-only mount, so the pages come from
            // the disk: page 1 (offset 4096) with every disk read failing.
            let ro = vol.remount_ro(194)?.lookup(b"f").map_err(|_| "lookup on the read-only mount")?;
            let fd = ktest_install(&ro, KTEST_VOLUME_FILE, OpenFlags::O_RDONLY)?;
            vol.fail_reads(true);
            let failed = sys_pread64(fd, at::reg(base), 4, 4096);
            vol.fail_reads(false);
            kassert_eq!(failed, neg_errno(errno::EIO));
            kassert_eq!(sys_pread64(fd, at::reg(base), 4, 4096), 4);
            kassert!(ktest_user_bytes(base, 4)?[..] == pattern[4096..4100]);
            kassert_eq!(sys_close(fd), 0);
            // A tmpfs of two pages: 12000 bytes write the first 8192 (two
            // whole chunks), then nothing fits.
            let tmpfs = TmpfsVolume::new(195, 2 * 4096);
            let small = tmpfs.root.create(b"f", lumen_vfs::NewInode::root(0o644)).map_err(|_| "tmpfs create")?;
            let fd = ktest_install(&small, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            let big = ktest_pattern(12_000, 2);
            copy_to_user(base, &big).map_err(|_| "copy the pattern")?;
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 12_000, 0), 8192);
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 100, 8192), neg_errno(errno::ENOSPC));
            kassert_eq!(small.stat().map(|m| m.size), Ok(8192));
            kassert_eq!(sys_pread64(fd, at::reg(base + 12_288), 4096, 4096), 4096);
            kassert!(ktest_user_bytes(base + 12_288, 4096)?[..] == big[4096..8192]);
            kassert_eq!(sys_close(fd), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_fsync_writes_an_ext4_file_back_and_reports_eio() {
        // On a fresh ext4 volume: what a write left in the page cache is not
        // on the device until `fsync`, and is after it (read back through a
        // read-only mount of a copy of the device's bytes, under the block
        // cache). An open file unlinked since: `fsync` is 0 (nothing to
        // write). Writes into the block cache failing, or (on a second
        // volume) its sync alone: `EIO`, the device unchanged, and the volume
        // read-only from then on (`errors=remount-ro`, #349): the next sync
        // writes nothing (`EIO`) and a write is `EROFS`.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use crate::vfs::page_cache::ktest_files::Ext4Volume;
        use crate::{kassert, kassert_eq};
        const LEN: usize = 6000;
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let vol = Ext4Volume::new(186)?;
            let inode = vol.root.create(b"f", lumen_vfs::NewInode::root(0o644)).map_err(|_| "ext4 create")?;
            let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            let on_device = |minor: u32| ktest_on_device(&vol, minor, "f");
            let pattern = ktest_pattern(LEN, 9);
            copy_to_user(base, &pattern).map_err(|_| "copy the pattern")?;
            kassert_eq!(sys_pwrite64(fd, at::reg(base), LEN as u64, 0), LEN as u64);
            kassert!(on_device(187)?.is_none_or(|d| d.is_empty()));
            kassert_eq!(sys_fsync(fd), 0);
            kassert_eq!(on_device(188)?, Some(pattern.clone()));
            // Open, written, then unlinked: detached, so `fsync` has nothing
            // to write and is 0 (ARCHITECTURE section 8, `fsync`).
            let gone = vol.root.create(b"g", lumen_vfs::NewInode::root(0o644)).map_err(|_| "ext4 create g")?;
            let gone_fd = ktest_install(&gone, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            kassert_eq!(sys_pwrite64(gone_fd, at::reg(base), 100, 0), 100);
            vol.root.unlink(b"g").map_err(|_| "unlink g")?;
            kassert_eq!(sys_fsync(gone_fd), 0);
            kassert_eq!(sys_fdatasync(gone_fd), 0);
            kassert_eq!(sys_close(gone_fd), 0);
            // Overwrite the start with writes failing: `EIO` from both, the
            // device unchanged; once they work, the volume is read-only, so
            // `fdatasync` still writes nothing and a write is `EROFS`.
            copy_to_user(base, b"ZZZZ").map_err(|_| "copy data")?;
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 4, 0), 4);
            vol.fail_writes(true);
            let failed = (sys_fsync(fd), sys_fdatasync(fd));
            vol.fail_writes(false);
            kassert_eq!(failed, (neg_errno(errno::EIO), neg_errno(errno::EIO)));
            kassert_eq!(on_device(189)?, Some(pattern.clone()));
            kassert_eq!(sys_fdatasync(fd), neg_errno(errno::EIO));
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 4, 0), neg_errno(errno::EROFS));
            kassert_eq!(on_device(190)?, Some(pattern.clone()));
            kassert_eq!(sys_close(fd), 0);
            // Again, on a second volume, with only the block cache's sync
            // failing: the page goes into the cache, which keeps it; the
            // volume is read-only after it all the same.
            let vol = Ext4Volume::new(352)?;
            let on_device = |minor: u32| ktest_on_device(&vol, minor, "f");
            let inode = vol.root.create(b"f", lumen_vfs::NewInode::root(0o644)).map_err(|_| "ext4 create")?;
            let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            copy_to_user(base, &pattern).map_err(|_| "copy the pattern")?;
            kassert_eq!(sys_pwrite64(fd, at::reg(base), LEN as u64, 0), LEN as u64);
            kassert_eq!(sys_fsync(fd), 0);
            copy_to_user(base, b"YY").map_err(|_| "copy data")?;
            kassert_eq!(sys_pwrite64(fd, at::reg(base), 2, 4096), 2);
            // Twice: one warning (test_ktest pins the count), since the
            // first sync's failure made the volume read-only and the second
            // writes nothing (#349).
            vol.fail_syncs(true);
            let failed = (sys_fsync(fd), sys_fdatasync(fd));
            vol.fail_syncs(false);
            kassert_eq!(failed, (neg_errno(errno::EIO), neg_errno(errno::EIO)));
            kassert_eq!(on_device(353)?, Some(pattern.clone()));
            kassert_eq!(sys_fsync(fd), neg_errno(errno::EIO));
            kassert_eq!(on_device(354)?, Some(pattern.clone()));
            kassert_eq!(sys_close(fd), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_fsync_refuses_terminals_devices_and_procfs() {
        // A file or directory on tmpfs syncs (`0`, on a read-only fd too); a
        // terminal, a device node, a procfs file and a procfs directory are
        // `EINVAL`; `O_PATH` and a closed fd `EBADF`.
        use crate::kassert_eq;
        process::in_test_process(|_| {
            const PATH: &[u8] = b"/tmp/io-ktest-fsync";
            let rd = OpenFlags::O_RDONLY;
            let w = ktest_open(0, PATH, OpenFlags::O_WRONLY | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let r = ktest_open(0, PATH, rd)?;
            let opath = ktest_open(0, PATH, OpenFlags::O_PATH)?;
            let dir = ktest_open(1, b"/tmp", rd)?;
            let null_fd = ktest_open(2, b"/dev/null", OpenFlags::O_RDWR)?;
            let proc_fd = ktest_open(3, b"/proc/version", rd)?;
            let proc_dir_fd = ktest_open(4, b"/proc", rd)?;
            for fd in [w, r, dir] {
                kassert_eq!(sys_fsync(fd), 0);
                kassert_eq!(sys_fdatasync(fd), 0);
            }
            for fd in [at::reg(0), at::reg(1), null_fd, proc_fd, proc_dir_fd] {
                kassert_eq!(sys_fsync(fd), neg_errno(errno::EINVAL));
                kassert_eq!(sys_fdatasync(fd), neg_errno(errno::EINVAL));
            }
            for fd in [opath, at::reg(99)] {
                kassert_eq!(sys_fsync(fd), neg_errno(errno::EBADF));
                kassert_eq!(sys_fdatasync(fd), neg_errno(errno::EBADF));
            }
            crate::kassert!(ktest_unlink(PATH).is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_sync_flushes_every_mounted_filesystem() {
        // Two ext4 volumes mounted in the global tables, a file written on
        // each without `fsync`: `sync` is 0 though the failing volume's block
        // cache can't sync (its data stays off its device), and still puts
        // the good volume's on its device. The failing one must be synced
        // first (`snapshot_filesystems` goes by mountpoint inode, so it is
        // mounted first, outermost) or a sync that stopped at a failure would
        // pass too.
        use crate::vfs::page_cache::ktest_files::Ext4Volume;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA + 2048;
            let bad = Ext4Volume::new(197)?;
            let good = Ext4Volume::new(196)?;
            ktest_with_mounted(&bad, "/tmp/io-sync-bad", || {
                ktest_with_mounted(&good, "/tmp/io-sync-good", || {
                    let creat = OpenFlags::O_RDWR | OpenFlags::O_CREAT;
                    let pattern = ktest_pattern(5000, 4);
                    copy_to_user(base, &pattern).map_err(|_| "copy the pattern")?;
                    let mut fds = alloc::vec::Vec::new();
                    for path in [&b"/tmp/io-sync-bad/f"[..], b"/tmp/io-sync-good/f"] {
                        let fd = ktest_open(0, path, creat)?;
                        kassert_eq!(sys_pwrite64(fd, at::reg(base), 5000, 0), 5000);
                        fds.push(fd);
                    }
                    kassert!(ktest_on_device(&good, 198, "f")?.is_none_or(|d| d.is_empty()));
                    bad.fail_syncs(true);
                    let synced = sys_sync();
                    bad.fail_syncs(false);
                    kassert_eq!(synced, 0);
                    kassert_eq!(ktest_on_device(&good, 199, "f")?, Some(pattern));
                    kassert!(ktest_on_device(&bad, 200, "f")?.is_none_or(|d| d.is_empty()));
                    for fd in fds {
                        kassert_eq!(sys_close(fd), 0);
                    }
                    Ok(())
                })
            })
        })?
    }
);

crate::ktest!(
    fn io_a_filesystem_reporting_more_than_its_chunk_is_eio() {
        // `checked_len`, every chunk loop's check on what a filesystem says
        // it moved: up to the chunk passes, more is `EIO` (logged as a bug),
        // never a larger count nor a panic.
        use crate::kassert_eq;
        kassert_eq!(checked_len(0, 4096), Ok(0));
        kassert_eq!(checked_len(4096, 4096), Ok(4096));
        kassert_eq!(checked_len(4097, 4096), Err(lumen_vfs::VfsError::Io));
        kassert_eq!(checked_len(1, 0), Err(lumen_vfs::VfsError::Io));
        Ok(())
    }
);

crate::ktest!(
    fn io_sendfile_pipes_unix_files_and_errnos() {
        use super::{epoll, fd, lock, pipe, socket};
        use crate::linux::net;
        use crate::linux::process::{KernelSigaction, set_current_action};
        use crate::linux::signal::{ERESTARTSYS, raise_for_test};
        use crate::vfs::page_cache::ktest_files::TmpfsVolume;
        use crate::{kassert, kassert_eq, sched};
        use lumen_signal::Signal;

        const LEN: usize = 6000;
        const PIPE_CAP: usize = 65536;
        const BIG_LEN: usize = PIPE_CAP + 4464; // 70_000 bytes (> 64 KiB)
        process::in_test_process(|_| {
            // Ignore SIGPIPE so EPIPE checks don't kill the test process.
            set_current_action(Signal::PIPE, KernelSigaction { handler: 1, ..KernelSigaction::default() });
            let base = process::KTEST_USER_VA + 2048;
            let off_va = base;
            let pair_va = base + 16;
            let buf_va = base + 4096;
            const SRC: &[u8] = b"/tmp/io-ktest-sf-src";
            const BIG_SRC: &[u8] = b"/tmp/io-ktest-sf-big";
            const DST: &[u8] = b"/tmp/io-ktest-sf-dst";
            let pattern = ktest_pattern(LEN, 17);

            let src_rw = ktest_open(0, SRC, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            copy_to_user(buf_va, &pattern).map_err(|_| "write src")?;
            kassert_eq!(sys_pwrite64(src_rw, at::reg(buf_va), LEN as u64, 0), LEN as u64);
            let src = ktest_open(0, SRC, OpenFlags::O_RDONLY)?;

            // 1. File -> pipe with offset == NULL (moves in_fd offset) and offset != NULL.
            kassert_eq!(pipe::sys_pipe2(at::reg(pair_va), OpenFlags::from_bits(OpenFlags::O_NONBLOCK)), 0);
            let (p_rd, p_wr) = ktest_fd_pair(pair_va)?;
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(0), LEN as u64), LEN as u64);
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(fd::sys_read(p_rd, at::reg(buf_va), LEN as u64), LEN as u64);
            kassert!(ktest_user_bytes(buf_va, LEN)? == pattern);
            // At EOF: returns 0.
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(0), 100), 0);

            // Explicit offset: leaves in_fd offset at LEN, updates *offset.
            copy_to_user(off_va, &1000i64.to_ne_bytes()).map_err(|_| "write off")?;
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(off_va), 2500), 2500);
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(ktest_user_i64(off_va)?, 3500);
            kassert_eq!(fd::sys_read(p_rd, at::reg(buf_va), 2500), 2500);
            kassert!(ktest_user_bytes(buf_va, 2500)? == pattern[1000..3500]);

            // Non-blocking full pipe: fill to 64 KiB, then next sendfile gives -EAGAIN and leaves offset alone.
            let big = ktest_pattern(4096, 29);
            copy_to_user(buf_va, &big).map_err(|_| "write big")?;
            for _ in 0..16 {
                kassert_eq!(sys_write(p_wr, at::reg(buf_va), 4096), 4096);
            }
            copy_to_user(off_va, &123i64.to_ne_bytes()).map_err(|_| "write off2")?;
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(off_va), 500), neg_errno(errno::EAGAIN));
            kassert_eq!(ktest_user_i64(off_va)?, 123);
            kassert_eq!(sys_lseek(src, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(0), 500), neg_errno(errno::EAGAIN));
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), 0);
            // One free slot at source offset 100 takes only 3996 bytes.
            kassert_eq!(fd::sys_read(p_rd, at::reg(buf_va), 4096), 4096);
            copy_to_user(off_va, &100i64.to_ne_bytes()).map_err(|_| "write off partial")?;
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(off_va), LEN as u64), 3996);
            kassert_eq!(ktest_user_i64(off_va)?, 4096);
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(off_va), 1000), neg_errno(errno::EAGAIN));
            kassert_eq!(ktest_user_i64(off_va)?, 4096);
            kassert_eq!(sys_close(p_rd), 0);
            kassert_eq!(sys_sendfile(p_wr, src, at::reg(0), 10), neg_errno(errno::EPIPE));
            kassert_eq!(sys_close(p_wr), 0);

            // Blocking pipe with NO reader: sending > 64 KiB fills exact pipe capacity
            // (65536) and returns without hanging (Linux `splice_file_to_pipe`).
            let big_pat = ktest_pattern(BIG_LEN, 53);
            let big_rw = ktest_open(3, BIG_SRC, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let mut pos = 0usize;
            while pos < BIG_LEN {
                let n = (BIG_LEN - pos).min(4096);
                copy_to_user(buf_va, &big_pat[pos..pos + n]).map_err(|_| "write big_src")?;
                kassert_eq!(sys_pwrite64(big_rw, at::reg(buf_va), n as u64, pos as u64), n as u64);
                pos += n;
            }
            let big_src = ktest_open(3, BIG_SRC, OpenFlags::O_RDONLY)?;
            kassert_eq!(pipe::sys_pipe2(at::reg(pair_va), OpenFlags::from_bits(0)), 0);
            let (b_rd, b_wr) = ktest_fd_pair(pair_va)?;
            kassert_eq!(sys_sendfile(b_wr, big_src, at::reg(0), BIG_LEN as u64), PIPE_CAP as u64);
            kassert_eq!(sys_lseek(big_src, 0, general::SEEK_CUR), PIPE_CAP as u64);
            let mut read_pos = 0usize;
            while read_pos < PIPE_CAP {
                let n = (PIPE_CAP - read_pos).min(4096);
                kassert_eq!(fd::sys_read(b_rd, at::reg(buf_va), n as u64), n as u64);
                kassert!(ktest_user_bytes(buf_va, n)? == big_pat[read_pos..read_pos + n]);
                read_pos += n;
            }
            // A pipe holding 100 bytes has 15 free slots: sendfile takes 61440 bytes.
            let prefix = [0xabu8; 100];
            copy_to_user(buf_va, &prefix).map_err(|_| "pipe 100 prefix")?;
            kassert_eq!(sys_write(b_wr, at::reg(buf_va), 100), 100);
            kassert_eq!(sys_lseek(big_src, 0, general::SEEK_SET), 0);
            let expect_more = PIPE_CAP - 4096;
            kassert_eq!(sys_sendfile(b_wr, big_src, at::reg(0), BIG_LEN as u64), expect_more as u64);
            kassert_eq!(sys_lseek(big_src, 0, general::SEEK_CUR), expect_more as u64);
            kassert_eq!(fd::sys_read(b_rd, at::reg(buf_va), 100), 100);
            kassert_eq!(ktest_user_bytes(buf_va, 100)?, prefix);
            let mut read_pos = 0usize;
            while read_pos < expect_more {
                let n = (expect_more - read_pos).min(4096);
                kassert_eq!(fd::sys_read(b_rd, at::reg(buf_va), n as u64), n as u64);
                kassert!(ktest_user_bytes(buf_va, n)? == big_pat[read_pos..read_pos + n]);
                read_pos += n;
            }
            // `O_APPEND` on a pipe `out_fd` is allowed (Linux `fs/splice.c:1204` is non-pipe only).
            kassert_eq!(lock::sys_fcntl(b_wr, general::F_SETFL, u64::from(OpenFlags::O_APPEND)), 0);
            copy_to_user(off_va, &0i64.to_ne_bytes()).map_err(|_| "pipe append off")?;
            kassert_eq!(sys_sendfile(b_wr, src, at::reg(off_va), 256), 256);
            kassert_eq!(ktest_user_i64(off_va)?, 256);
            kassert_eq!(fd::sys_read(b_rd, at::reg(buf_va), 256), 256);
            kassert!(ktest_user_bytes(buf_va, 256)? == pattern[..256]);
            kassert_eq!(lock::sys_fcntl(b_wr, general::F_SETFL, 0), 0);

            // Interrupted blocking sendfile on full pipe: 0 bytes moved -> -ERESTARTSYS, *offset unchanged.
            let me = sched::current().ok_or("current thread")?;
            set_current_action(Signal::USR1, KernelSigaction { handler: 0x40_1000, ..KernelSigaction::default() });
            copy_to_user(buf_va, &big).map_err(|_| "fill blk")?;
            for _ in 0..16 {
                kassert_eq!(sys_write(b_wr, at::reg(buf_va), 4096), 4096);
            }
            copy_to_user(off_va, &50i64.to_ne_bytes()).map_err(|_| "blk off")?;
            raise_for_test(&me, Signal::USR1);
            kassert_eq!(sys_sendfile(b_wr, src, at::reg(off_va), LEN as u64), neg_errno(ERESTARTSYS));
            kassert_eq!(ktest_user_i64(off_va)?, 50);
            kassert_eq!(fd::sys_read(b_rd, at::reg(buf_va), 4096), 4096);
            kassert_eq!(sys_sendfile(b_wr, src, at::reg(off_va), LEN as u64), 4046);
            kassert_eq!(ktest_user_i64(off_va)?, 4096);
            kassert_eq!(sys_close(b_rd), 0);
            kassert_eq!(sys_close(b_wr), 0);
            kassert_eq!(sys_close(big_src), 0);
            kassert_eq!(sys_close(big_rw), 0);

            // 2. File -> AF_UNIX stream socketpair (with and without offset; peer close -> EPIPE).
            let sock_ty = (net::SOCK_STREAM | general::O_NONBLOCK) as i32;
            kassert_eq!(socket::sys_socketpair(net::AF_UNIX as i32, sock_ty, 0, at::reg(pair_va)), 0);
            let (sv0, sv1) = ktest_fd_pair(pair_va)?;
            kassert_eq!(sys_sendfile(sv0, src, at::reg(0), LEN as u64), LEN as u64);
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(fd::sys_read(sv1, at::reg(buf_va), LEN as u64), LEN as u64);
            kassert!(ktest_user_bytes(buf_va, LEN)? == pattern);
            copy_to_user(off_va, &500i64.to_ne_bytes()).map_err(|_| "write off3")?;
            kassert_eq!(sys_sendfile(sv0, src, at::reg(off_va), 4500), 4500);
            kassert_eq!(ktest_user_i64(off_va)?, 5000);
            kassert_eq!(fd::sys_read(sv1, at::reg(buf_va), 4500), 4500);
            kassert!(ktest_user_bytes(buf_va, 4500)? == pattern[500..5000]);
            // Fill unix stream buffer, drain 3000 bytes: non-blocking sendfile returns partial + updates *offset, then -EAGAIN.
            copy_to_user(buf_va, &big).map_err(|_| "fill unix")?;
            loop {
                let r = sys_write(sv0, at::reg(buf_va), 4096);
                if r == neg_errno(errno::EAGAIN) {
                    break;
                }
                kassert!(r > 0 && r <= 4096);
            }
            kassert_eq!(fd::sys_read(sv1, at::reg(buf_va), 3000), 3000);
            copy_to_user(off_va, &200i64.to_ne_bytes()).map_err(|_| "unix part off")?;
            let moved = sys_sendfile(sv0, src, at::reg(off_va), LEN as u64);
            kassert!(moved > 0 && moved < LEN as u64);
            let got_off = ktest_user_i64(off_va)?;
            kassert_eq!(got_off, 200 + moved as i64);
            kassert_eq!(sys_sendfile(sv0, src, at::reg(off_va), 1000), neg_errno(errno::EAGAIN));
            kassert_eq!(ktest_user_i64(off_va)?, got_off);
            // Switch sv0 to blocking, drain 4096 bytes with USR1 pending: chunk 0 writes 4096,
            // chunk 1 blocks (non-pipe `do_splice_direct`) and returns partial 4096 on ERESTARTSYS.
            kassert_eq!(lock::sys_fcntl(sv0, general::F_SETFL, 0), 0);
            kassert_eq!(fd::sys_read(sv1, at::reg(buf_va), 4096), 4096);
            copy_to_user(off_va, &0i64.to_ne_bytes()).map_err(|_| "unix blk off")?;
            raise_for_test(&me, Signal::USR1);
            kassert_eq!(sys_sendfile(sv0, src, at::reg(off_va), LEN as u64), 4096);
            kassert_eq!(ktest_user_i64(off_va)?, 4096);
            set_current_action(Signal::USR1, KernelSigaction { handler: 0, ..KernelSigaction::default() });
            kassert_eq!(sys_close(sv1), 0);
            kassert_eq!(sys_sendfile(sv0, src, at::reg(off_va), 10), neg_errno(errno::EPIPE));

            // 3. File -> regular file, same-descriptor, and partial ENOSPC in one call.
            let dst = ktest_open(1, DST, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            kassert_eq!(sys_lseek(src, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_sendfile(dst, src, at::reg(0), LEN as u64), LEN as u64);
            kassert_eq!(sys_lseek(dst, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(sys_pread64(dst, at::reg(buf_va), LEN as u64, 0), LEN as u64);
            kassert!(ktest_user_bytes(buf_va, LEN)? == pattern);
            kassert_eq!(sys_lseek(src_rw, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_sendfile(src_rw, src_rw, at::reg(0), 100), 100);
            kassert_eq!(sys_lseek(src_rw, 0, general::SEEK_CUR), 100);

            // Real partial sendfile hitting ENOSPC midway in one call: 1 free page -> returns 4096,
            // advances *offset to 4096; next call returns -ENOSPC leaving *offset untouched.
            let tiny_sf = TmpfsVolume::new(201, 4096);
            let sf_dst = tiny_sf.root.create(b"out", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create sf_dst")?;
            let sf_out = ktest_install(&sf_dst, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            copy_to_user(off_va, &0i64.to_ne_bytes()).map_err(|_| "sf enospc off")?;
            kassert_eq!(sys_sendfile(sf_out, src, at::reg(off_va), LEN as u64), 4096);
            kassert_eq!(ktest_user_i64(off_va)?, 4096);
            kassert_eq!(sys_sendfile(sf_out, src, at::reg(off_va), LEN as u64), neg_errno(errno::ENOSPC));
            kassert_eq!(ktest_user_i64(off_va)?, 4096);
            kassert_eq!(sys_close(sf_out), 0);

            // 4. Error cases (including Linux `rw_verify_area` and `FMODE_PREAD` `-ESPIPE` edges).
            let app = ktest_open(1, DST, OpenFlags::O_WRONLY | OpenFlags::O_APPEND)?;
            let dir = ktest_open(2, b"/tmp", OpenFlags::O_RDONLY)?;
            let opath = ktest_open(0, SRC, OpenFlags::O_PATH)?;
            let ep = at::reg(epoll::sys_epoll_create1(0));
            kassert_eq!(pipe::sys_pipe2(at::reg(pair_va), OpenFlags::from_bits(0)), 0);
            let (ep_rd, ep_wr) = ktest_fd_pair(pair_va)?;
            kassert_eq!(sys_sendfile(dst, at::reg(99), at::reg(0), 10), neg_errno(errno::EBADF));
            kassert_eq!(sys_sendfile(at::reg(99), src, at::reg(0), 10), neg_errno(errno::EBADF));
            kassert_eq!(sys_sendfile(dst, opath, at::reg(0), 10), neg_errno(errno::EBADF));
            kassert_eq!(sys_sendfile(opath, src, at::reg(0), 10), neg_errno(errno::EBADF));
            kassert_eq!(sys_sendfile(src, src, at::reg(0), 10), neg_errno(errno::EBADF));
            kassert_eq!(sys_sendfile(dst, app, at::reg(0), 10), neg_errno(errno::EBADF));
            kassert_eq!(sys_sendfile(app, src, at::reg(0), 10), neg_errno(errno::EINVAL));
            kassert_eq!(sys_sendfile(dst, dir, at::reg(0), 10), neg_errno(errno::EINVAL));
            kassert_eq!(sys_sendfile(dst, sv0, at::reg(0), 10), neg_errno(errno::EINVAL));
            kassert_eq!(sys_sendfile(dst, ep_rd, at::reg(0), 10), neg_errno(errno::EINVAL));
            copy_to_user(off_va, &0i64.to_ne_bytes()).map_err(|_| "espipe off")?;
            kassert_eq!(sys_sendfile(dst, ep_rd, at::reg(off_va), 10), neg_errno(errno::ESPIPE));
            kassert_eq!(sys_sendfile(ep, src, at::reg(0), 10), neg_errno(errno::EINVAL));
            copy_to_user(off_va, &(-1i64).to_ne_bytes()).map_err(|_| "neg off")?;
            kassert_eq!(sys_sendfile(dst, src, at::reg(off_va), 10), neg_errno(errno::EINVAL));
            // `rw_verify_area`: `count > i64::MAX`, `*offset + count > i64::MAX`, and `*offset == i64::MAX`.
            kassert_eq!(sys_sendfile(dst, src, at::reg(0), (i64::MAX as u64) + 1), neg_errno(errno::EINVAL));
            copy_to_user(off_va, &100i64.to_ne_bytes()).map_err(|_| "ovf off")?;
            kassert_eq!(sys_sendfile(dst, src, at::reg(off_va), i64::MAX as u64), neg_errno(errno::EINVAL));
            copy_to_user(off_va, &i64::MAX.to_ne_bytes()).map_err(|_| "max off")?;
            kassert_eq!(sys_sendfile(dst, src, at::reg(off_va), 1), neg_errno(errno::EINVAL));
            kassert_eq!(sys_sendfile(dst, src, at::reg(off_va), 0), 0);
            kassert_eq!(sys_sendfile(dst, src, at::reg(1), 10), neg_errno(errno::EFAULT));
            kassert_eq!(sys_sendfile(dst, src, at::reg(0), 0), 0);

            for f in [sv0, src, src_rw, dst, app, dir, opath, ep, ep_rd, ep_wr] {
                kassert_eq!(sys_close(f), 0);
            }
            kassert!(ktest_unlink(SRC).is_ok());
            kassert!(ktest_unlink(BIG_SRC).is_ok());
            kassert!(ktest_unlink(DST).is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_copy_file_range_same_cross_and_errnos() {
        use super::{mem, pipe};
        use crate::vfs::page_cache::ktest_files::TmpfsVolume;
        use crate::{kassert, kassert_eq};

        const LEN: usize = 5500;
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA + 2048;
            let off_in_va = base;
            let off_out_va = base + 8;
            let pair_va = base + 16;
            let buf_va = base + 4096;
            const SRC: &[u8] = b"/tmp/io-ktest-cfr-src";
            const DST: &[u8] = b"/tmp/io-ktest-cfr-dst";
            const SHM: &[u8] = b"/dev/shm/io-ktest-cfr-shm";
            let pattern = ktest_pattern(LEN, 41);

            let src = ktest_open(0, SRC, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let dst = ktest_open(1, DST, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let shm = ktest_open(2, SHM, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            copy_to_user(buf_va, &pattern).map_err(|_| "write pattern")?;
            kassert_eq!(sys_pwrite64(src, at::reg(buf_va), LEN as u64, 0), LEN as u64);

            // 1. Cross-file with NULL offsets (advances both file offsets).
            kassert_eq!(sys_copy_file_range(src, at::reg(0), dst, at::reg(0), LEN as u64, 0), LEN as u64);
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(sys_lseek(dst, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(sys_pread64(dst, at::reg(buf_va), LEN as u64, 0), LEN as u64);
            kassert!(ktest_user_bytes(buf_va, LEN)? == pattern);

            // 2. Explicit offsets leave file offsets alone and update user pointers.
            copy_to_user(off_in_va, &500i64.to_ne_bytes()).map_err(|_| "off_in")?;
            copy_to_user(off_out_va, &100i64.to_ne_bytes()).map_err(|_| "off_out")?;
            kassert_eq!(sys_copy_file_range(src, at::reg(off_in_va), dst, at::reg(off_out_va), 4500, 0), 4500);
            kassert_eq!(ktest_user_i64(off_in_va)?, 5000);
            kassert_eq!(ktest_user_i64(off_out_va)?, 4600);
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(sys_lseek(dst, 0, general::SEEK_CUR), LEN as u64);
            kassert_eq!(sys_pread64(dst, at::reg(buf_va), 4500, 100), 4500);
            kassert!(ktest_user_bytes(buf_va, 4500)? == pattern[500..5000]);

            // Write-back finishes both sides even when `off_in` faults (`SYSCALL_DEFINE6(copy_file_range)`).
            let ro_page = mem::sys_mmap(
                0,
                4096,
                u64::from(general::PROT_READ | general::PROT_WRITE),
                u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                u64::MAX,
                0,
            );
            kassert!(ro_page < (1u64 << 47));
            copy_to_user(ro_page, &0i64.to_ne_bytes()).map_err(|_| "ro off_in")?;
            kassert_eq!(mem::sys_mprotect(ro_page, 4096, u64::from(general::PROT_READ)), 0);
            copy_to_user(off_out_va, &10i64.to_ne_bytes()).map_err(|_| "wb off_out")?;
            kassert_eq!(
                sys_copy_file_range(src, at::reg(ro_page), dst, at::reg(off_out_va), 100, 0),
                neg_errno(errno::EFAULT)
            );
            kassert_eq!(ktest_user_i64(off_out_va)?, 110);
            kassert_eq!(sys_lseek(dst, 20, general::SEEK_SET), 20);
            kassert_eq!(sys_copy_file_range(src, at::reg(ro_page), dst, at::reg(0), 100, 0), neg_errno(errno::EFAULT));
            kassert_eq!(sys_lseek(dst, 0, general::SEEK_CUR), 120);
            kassert_eq!(mem::sys_munmap(ro_page, 4096), 0);

            // 3. Same-file non-overlapping (forward, boundary past EOF, backward) and overlapping -> EINVAL.
            // Boundary-touching with len > size_in: shortened to LEN, [0, LEN) -> [LEN, 2*LEN) does NOT overlap.
            copy_to_user(off_in_va, &0i64.to_ne_bytes()).map_err(|_| "same in")?;
            copy_to_user(off_out_va, &(LEN as i64).to_ne_bytes()).map_err(|_| "same out")?;
            kassert_eq!(
                sys_copy_file_range(src, at::reg(off_in_va), src, at::reg(off_out_va), (LEN * 3) as u64, 0),
                LEN as u64
            );
            kassert_eq!(sys_pread64(src, at::reg(buf_va), LEN as u64, LEN as u64), LEN as u64);
            kassert!(ktest_user_bytes(buf_va, LEN)? == pattern);
            // Backward non-overlapping: [LEN, 2*LEN) -> [0, LEN).
            copy_to_user(off_in_va, &(LEN as i64).to_ne_bytes()).map_err(|_| "back in")?;
            copy_to_user(off_out_va, &0i64.to_ne_bytes()).map_err(|_| "back out")?;
            kassert_eq!(
                sys_copy_file_range(src, at::reg(off_in_va), src, at::reg(off_out_va), LEN as u64, 0),
                LEN as u64
            );
            // Overlapping ranges on same inode -> EINVAL.
            copy_to_user(off_in_va, &0i64.to_ne_bytes()).map_err(|_| "ov in")?;
            copy_to_user(off_out_va, &100i64.to_ne_bytes()).map_err(|_| "ov out")?;
            kassert_eq!(
                sys_copy_file_range(src, at::reg(off_in_va), src, at::reg(off_out_va), 200, 0),
                neg_errno(errno::EINVAL)
            );
            kassert_eq!(
                sys_copy_file_range(src, at::reg(off_out_va), src, at::reg(off_in_va), 200, 0),
                neg_errno(errno::EINVAL)
            );
            // Same fd, both NULL offsets at 0 -> overlaps -> EINVAL.
            kassert_eq!(sys_lseek(src, 0, general::SEEK_SET), 0);
            kassert_eq!(sys_copy_file_range(src, at::reg(0), src, at::reg(0), 10, 0), neg_errno(errno::EINVAL));

            // 4. Cross-superblock (/tmp vs /dev/shm) -> EXDEV.
            kassert_eq!(sys_copy_file_range(src, at::reg(0), shm, at::reg(0), 100, 0), neg_errno(errno::EXDEV));
            kassert_eq!(sys_copy_file_range(shm, at::reg(0), src, at::reg(0), 0, 0), neg_errno(errno::EXDEV));

            // 5. Real partial transfer on a quota-limited tmpfs in ONE call: 3 pages total,
            // 2 used by t_src (8192 bytes), 1 free (4096 bytes) -> len=8192 returns 4096 and
            // moves both offsets by 4096; next call returns -ENOSPC leaving offsets untouched.
            let tiny = TmpfsVolume::new(199, 3 * 4096);
            let t_src = tiny.root.create(b"a", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create a")?;
            let t_dst = tiny.root.create(b"b", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create b")?;
            let two_pages = ktest_pattern(8192, 7);
            kassert_eq!(t_src.write_at(0, &two_pages), Ok(8192));
            let t_in = ktest_install(&t_src, KTEST_VOLUME_FILE, OpenFlags::O_RDONLY)?;
            let t_out = ktest_install(&t_dst, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            copy_to_user(off_in_va, &0i64.to_ne_bytes()).map_err(|_| "tiny in")?;
            copy_to_user(off_out_va, &0i64.to_ne_bytes()).map_err(|_| "tiny out")?;
            kassert_eq!(sys_copy_file_range(t_in, at::reg(off_in_va), t_out, at::reg(off_out_va), 8192, 0), 4096);
            kassert_eq!(ktest_user_i64(off_in_va)?, 4096);
            kassert_eq!(ktest_user_i64(off_out_va)?, 4096);
            kassert_eq!(
                sys_copy_file_range(t_in, at::reg(off_in_va), t_out, at::reg(off_out_va), 4096, 0),
                neg_errno(errno::ENOSPC)
            );
            kassert_eq!(ktest_user_i64(off_in_va)?, 4096);
            kassert_eq!(ktest_user_i64(off_out_va)?, 4096);
            kassert_eq!(sys_close(t_in), 0);
            kassert_eq!(sys_close(t_out), 0);

            // 6. Error cases and Linux v6.12 errno order.
            let app = ktest_open(1, DST, OpenFlags::O_WRONLY | OpenFlags::O_APPEND)?;
            let wo = ktest_open(0, SRC, OpenFlags::O_WRONLY)?;
            let dir = ktest_open(3, b"/tmp", OpenFlags::O_RDONLY)?;
            let ro = ktest_open(0, SRC, OpenFlags::O_RDONLY)?;
            let opath = ktest_open(0, SRC, OpenFlags::O_PATH)?;
            kassert_eq!(pipe::sys_pipe2(at::reg(pair_va), OpenFlags::from_bits(0)), 0);
            let (p_rd, p_wr) = ktest_fd_pair(pair_va)?;

            // Order: bad fd (-EBADF) -> bad offset (-EFAULT) -> flags != 0 (-EINVAL).
            kassert_eq!(sys_copy_file_range(at::reg(99), at::reg(1), dst, at::reg(0), 10, 1), neg_errno(errno::EBADF));
            kassert_eq!(sys_copy_file_range(src, at::reg(1), dst, at::reg(0), 10, 1), neg_errno(errno::EFAULT));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), dst, at::reg(0), 10, 1), neg_errno(errno::EINVAL));
            kassert_eq!(sys_copy_file_range(at::reg(99), at::reg(0), dst, at::reg(0), 10, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), at::reg(99), at::reg(0), 10, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_copy_file_range(opath, at::reg(0), dst, at::reg(0), 10, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), opath, at::reg(0), 10, 0), neg_errno(errno::EBADF));
            // `generic_file_rw_checks`: EISDIR -> non-regular EINVAL -> access/O_APPEND EBADF.
            kassert_eq!(sys_copy_file_range(wo, at::reg(0), dir, at::reg(0), 10, 0), neg_errno(errno::EISDIR));
            kassert_eq!(sys_copy_file_range(p_rd, at::reg(0), app, at::reg(0), 10, 0), neg_errno(errno::EINVAL));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), ro, at::reg(0), 10, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), app, at::reg(0), 10, 0), neg_errno(errno::EBADF));
            kassert_eq!(sys_copy_file_range(dir, at::reg(0), dst, at::reg(0), 10, 0), neg_errno(errno::EISDIR));
            kassert_eq!(sys_copy_file_range(p_rd, at::reg(0), dst, at::reg(0), 10, 0), neg_errno(errno::EINVAL));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), p_wr, at::reg(0), 10, 0), neg_errno(errno::EINVAL));
            kassert_eq!(sys_copy_file_range(src, at::reg(1), dst, at::reg(0), 10, 0), neg_errno(errno::EFAULT));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), dst, at::reg(1), 10, 0), neg_errno(errno::EFAULT));
            // `generic_copy_file_checks` (`fs/read_write.c:1505-1569`): cross-superblock
            // `-EXDEV` (`:1530-1536`) comes right after `generic_file_rw_checks`, before
            // unsigned wrap `-EOVERFLOW` (`:1547`), `-EFBIG`, overlap (`:1561-1565`),
            // and `rw_verify_area`'s negative-offset `-EINVAL`.
            copy_to_user(off_in_va, &(-1i64).to_ne_bytes()).map_err(|_| "neg")?;
            kassert_eq!(sys_copy_file_range(shm, at::reg(off_in_va), src, at::reg(0), 10, 0), neg_errno(errno::EXDEV));
            kassert_eq!(sys_copy_file_range(shm, at::reg(off_in_va), src, at::reg(0), 0, 0), neg_errno(errno::EXDEV));
            kassert_eq!(
                sys_copy_file_range(src, at::reg(off_in_va), dst, at::reg(0), 10, 0),
                neg_errno(errno::EOVERFLOW)
            );
            kassert_eq!(sys_copy_file_range(src, at::reg(off_in_va), dst, at::reg(0), 0, 0), neg_errno(errno::EINVAL));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), dst, at::reg(off_in_va), 0, 0), neg_errno(errno::EINVAL));
            // `generic_write_check_limits`: `off_out >= i64::MAX` is `-EFBIG` even with `len == 0`
            // (same-sb), while cross-sb returns `-EXDEV` first.
            copy_to_user(off_out_va, &(i64::MAX).to_ne_bytes()).map_err(|_| "max out")?;
            kassert_eq!(sys_copy_file_range(shm, at::reg(0), src, at::reg(off_out_va), 0, 0), neg_errno(errno::EXDEV));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), dst, at::reg(off_out_va), 0, 0), neg_errno(errno::EFBIG));
            kassert_eq!(sys_copy_file_range(src, at::reg(0), dst, at::reg(off_out_va), 10, 0), neg_errno(errno::EFBIG));
            copy_to_user(off_in_va, &(i64::MAX).to_ne_bytes()).map_err(|_| "max")?;
            kassert_eq!(
                sys_copy_file_range(src, at::reg(off_in_va), dst, at::reg(0), u64::MAX, 0),
                neg_errno(errno::EOVERFLOW)
            );
            kassert_eq!(sys_copy_file_range(src, at::reg(0), dst, at::reg(0), 0, 0), 0);

            for f in [src, dst, shm, app, wo, dir, ro, opath, p_rd, p_wr] {
                kassert_eq!(sys_close(f), 0);
            }
            kassert!(ktest_unlink(SRC).is_ok());
            kassert!(ktest_unlink(DST).is_ok());
            kassert!(ktest_unlink(SHM).is_ok());
            Ok(())
        })?
    }
);

/// Positional vectored reads preserve the open description's offset.
/// On x86-64 `pos_l` is already a native unsigned long; Linux ignores `pos_h`.
pub(super) fn sys_preadv(fd: Fd, iov: UserPtr, iovcnt: u64, pos_l: u64, _pos_h: u64) -> u64 {
    finish(positional_vector(fd, iov, iovcnt, pos_l, false))
}

/// Positional vectored writes use one size-limit budget across every span.
pub(super) fn sys_pwritev(fd: Fd, iov: UserPtr, iovcnt: u64, pos_l: u64, _pos_h: u64) -> u64 {
    finish(positional_vector(fd, iov, iovcnt, pos_l, true))
}

const RWF_HIPRI: u32 = 1;
const RWF_DSYNC: u32 = 2;
const RWF_SYNC: u32 = 4;
const RWF_SUPPORTED: u32 = RWF_HIPRI | RWF_DSYNC | RWF_SYNC;

/// Offset -1 uses ordinary vectored I/O and advances the shared position.
pub(super) fn sys_preadv2(fd: Fd, iov: UserPtr, iovcnt: u64, pos_l: u64, pos_h: u64, flags: u32) -> u64 {
    if flags & !RWF_SUPPORTED != 0 {
        return super::neg_errno(errno::EOPNOTSUPP);
    }
    if pos_l == u64::MAX { super::fd::sys_readv(fd, iov, iovcnt) } else { sys_preadv(fd, iov, iovcnt, pos_l, pos_h) }
}

/// Offset -1 uses ordinary vectored I/O and advances the shared position.
pub(super) fn sys_pwritev2(fd: Fd, iov: UserPtr, iovcnt: u64, pos_l: u64, _pos_h: u64, flags: u32) -> u64 {
    finish(pwritev2(fd, iov, iovcnt, pos_l, flags, || {}))
}

/// HIPRI is a hint. DSYNC/SYNC sync the same IoFile the write used, as
/// generic_write_sync does; a sync error replaces the count. `before_sync` is
/// the #620 ktest seam for dup2 plus fail_writes between write and writeback.
fn pwritev2(
    fd: Fd,
    iov: UserPtr,
    iovcnt: u64,
    offset: u64,
    flags: u32,
    before_sync: impl FnOnce(),
) -> Result<u64, u32> {
    if flags & !RWF_SUPPORTED != 0 {
        return Err(errno::EOPNOTSUPP);
    }
    let (file, n) = if offset == u64::MAX {
        let file = fd.file()?;
        let n = super::fd::writev_file(&file, iov, iovcnt)?;
        (file, n)
    } else {
        let pos = nonnegative(offset)?;
        let file = positional_file(fd)?;
        let n = positional_vector_file(&file, iov, iovcnt, pos, true)?;
        (file, n)
    };
    if n > 0 && flags & (RWF_DSYNC | RWF_SYNC) != 0 && syncable(&**file.inode()) {
        before_sync();
        file.inode().sync(flags & RWF_SYNC == 0).map_err(vfs)?;
    }
    Ok(n)
}

fn positional_vector(fd: Fd, iov: UserPtr, iovcnt: u64, offset: u64, write: bool) -> Result<u64, u32> {
    let pos = nonnegative(offset)?;
    let file = positional_file(fd)?;
    positional_vector_file(&file, iov, iovcnt, pos, write)
}

fn positional_vector_file(file: &IoFile, iov: UserPtr, iovcnt: u64, pos: u64, write: bool) -> Result<u64, u32> {
    if write && matches!(file.inode().write_shape(), WriteShape::SingleShot { .. }) {
        return Err(errno::ESPIPE);
    }
    if write {
        file.require_writable().map_err(vfs)?;
    } else {
        file.require_readable().map_err(vfs)?;
    }
    if file.is_nsfs() {
        return Err(errno::EINVAL);
    }
    if let Some(tun) = file.tun() {
        return tun.transfer(iov.addr(), iovcnt, true, write, file.is_nonblock(), pos);
    }
    let spans = super::copy_iovecs(iov.addr(), iovcnt)?;
    let planned: u64 = spans.iter().map(|span| span.len).sum();
    let cap = if write { write_cap(&**file.inode()) } else { MAX_SINGLE_IO };
    let mut budget = planned.min(cap as u64);
    for span in &spans {
        if span.len != 0 && !user_range_valid(span.base, span.len as usize) {
            return Err(errno::EFAULT);
        }
    }
    if pos.checked_add(budget).is_none_or(|end| end > i64::MAX as u64) {
        return Err(errno::EINVAL);
    }
    if !write && file.inode().inode_type() == InodeType::Dir {
        return Err(errno::EISDIR);
    }
    // Linux pwritev retains the pwrite O_APPEND quirk: append even with an explicit position.
    let append = file.status_flags() & OpenFlags::O_APPEND != 0;
    if write {
        budget = super::fsize_write_budget(&**file.inode(), budget, || {
            if append { Ok(file.inode().stat().map_err(vfs)?.size) } else { Ok(pos) }
        })?;
    }
    let mut done = 0usize;
    for span in spans {
        let want = span.len.min(budget - done as u64) as usize;
        if want == 0 {
            continue;
        }
        let result = if write {
            write_chunks_from_user(span.base, want, |within, chunk| {
                let remaining = budget as usize - done - within;
                if append {
                    crate::vfs::tmpfs::append_with_remaining(&**file.inode(), chunk, remaining).map(|(_, n)| n)
                } else {
                    crate::vfs::tmpfs::write_at_with_remaining(
                        &**file.inode(),
                        pos + done as u64 + within as u64,
                        chunk,
                        remaining,
                    )
                }
            })
        } else {
            read_at_into_user(file, pos + done as u64, span.base, want)
        };
        match result {
            Ok(n) => {
                done += n as usize;
                if n < want as u64 {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    if done > 0 {
        crate::vfs::inotify::notify_fd(file, if write { lumen_inotify::IN_MODIFY } else { lumen_inotify::IN_ACCESS });
    }
    Ok(done as u64)
}

/// Mode zero extends through cached zero writes without altering existing data
/// or the open description's position. Other allocation modes are unsupported.
pub(super) fn sys_fallocate(fd: Fd, mode: u32, offset: i64, len: i64) -> u64 {
    finish(fallocate(fd, mode, offset, len))
}

fn fallocate(fd: Fd, mode: u32, offset: i64, len: i64) -> Result<u64, u32> {
    if offset < 0 || len <= 0 {
        return Err(errno::EINVAL);
    }
    let file = fd.file()?;
    file.require_writable().map_err(vfs)?;
    if mode != 0 {
        return Err(errno::EOPNOTSUPP);
    }
    match file.inode().inode_type() {
        InodeType::Fifo => return Err(errno::ESPIPE),
        InodeType::Dir => return Err(errno::EISDIR),
        InodeType::File if !file.inode().is_tty() => {}
        _ => return Err(errno::ENODEV),
    }
    super::check_fsize_fallocate(&**file.inode(), mode, offset, len)?;
    let end = offset.checked_add(len).ok_or(errno::EFBIG)? as u64;
    let any = file.inode().as_any().ok_or(errno::EOPNOTSUPP)?;
    if let Some(inode) = any.downcast_ref::<crate::vfs::tmpfs::TmpfsInode>() {
        inode.fallocate(offset as u64, end)?;
    } else if let Some(inode) = any.downcast_ref::<crate::vfs::ext4::Ext4Inode>() {
        let extend = || {
            if super::fatal_signal_pending() {
                return Err(errno::EINTR);
            }
            inode.extend_zeroed_chunk(offset as u64, end).map_err(vfs)
        };
        while extend()? < end {}
    } else {
        return Err(errno::EOPNOTSUPP);
    }
    // Successful allocations notify even when i_size is unchanged.
    crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_MODIFY);
    Ok(0)
}

crate::ktest!(
    fn io_positional_vectors_and_fallocate_preserve_data_and_offsets() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            const PATH: &[u8] = b"/tmp/c2-vectors";
            let fd = ktest_open(0, PATH, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let base = process::KTEST_USER_VA;
            let iov = base + 4096;
            copy_to_user(base, b"abcdef").map_err(|_| "data")?;
            let mut raw = Vec::new();
            for (addr, len) in [(base, 2u64), (base + 2, 4)] {
                raw.extend_from_slice(&addr.to_ne_bytes());
                raw.extend_from_slice(&len.to_ne_bytes());
            }
            copy_to_user(iov, &raw).map_err(|_| "iovecs")?;
            kassert_eq!(sys_pwritev(fd, at::reg(iov), 2, 5, u64::MAX), 6);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 0);
            kassert_eq!(sys_preadv(fd, at::reg(iov), 2, 5, 0), 6);
            kassert_eq!(ktest_user_bytes(base, 6)?, b"abcdef");
            kassert_eq!(sys_pwritev2(fd, at::reg(iov), 2, u64::MAX, 0, 0), 6);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 6);
            kassert_eq!(sys_preadv2(fd, at::reg(iov), 2, 0, 0, 1), 6);
            for flag in [2, 4, 7] {
                kassert_eq!(sys_pwritev2(fd, at::reg(iov), 2, 0, 0, flag), 6);
            }
            for flag in [8, 0x8000_0000] {
                kassert_eq!(sys_preadv2(fd, at::reg(iov), 2, 0, 0, flag), neg_errno(errno::EOPNOTSUPP));
                kassert_eq!(sys_pwritev2(fd, at::reg(iov), 2, 0, 0, flag), neg_errno(errno::EOPNOTSUPP));
            }
            kassert_eq!(sys_preadv(fd, at::reg(iov), 2, u64::MAX, 0), neg_errno(errno::EINVAL));
            kassert_eq!(sys_fallocate(fd, 0, 0, 9000), 0);
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 6);
            kassert_eq!(sys_pread64(fd, at::reg(base), 6, 0), 6);
            kassert_eq!(ktest_user_bytes(base, 6)?, b"abcdef");
            kassert_eq!(sys_pread64(fd, at::reg(base), 4096, 11), 4096);
            kassert!(ktest_user_bytes(base, 4096)?.iter().all(|&b| b == 0));
            kassert_eq!(sys_fallocate(fd, 0, 0, 2), 0);
            kassert_eq!(fd.file().map_err(|_| "fd")?.inode().stat().map_err(|_| "stat")?.size, 9000);
            kassert_eq!(sys_fallocate(fd, 1, 0, 1), neg_errno(errno::EOPNOTSUPP));
            kassert_eq!(sys_fallocate(fd, 0, -1, 1), neg_errno(errno::EINVAL));
            kassert_eq!(sys_fallocate(fd, 0, i64::MAX, 1), neg_errno(errno::EFBIG));
            kassert_eq!(sys_close(fd), 0);
            kassert!(ktest_unlink(PATH).is_ok());
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_fallocate_uses_cached_pages_and_reports_quota_errors() {
        use crate::vfs::page_cache::ktest_files::{Ext4Volume, TmpfsVolume};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let volume = Ext4Volume::new(602)?;
            let inode = volume.root.create(b"allocation", lumen_vfs::NewInode::root(0o600)).map_err(|_| "create")?;
            let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            kassert_eq!(inode.write_at(0, b"kept"), Ok(4));
            kassert_eq!(sys_fallocate(fd, 0, 0, 8193), 0);
            let mut bytes = alloc::vec![255; 8193];
            kassert_eq!(inode.read_at(0, &mut bytes), Ok(8193));
            kassert_eq!(&bytes[..4], b"kept");
            kassert!(bytes[4..].iter().all(|&b| b == 0));
            kassert_eq!(sys_fsync(fd), 0);
            kassert_eq!(ktest_on_device(&volume, 603, "allocation")?, Some(bytes.clone()));
            let base = process::KTEST_USER_VA;
            let iov = [base, 4u64];
            // SAFETY: initialized u64 pair has no padding.
            unsafe { copy_pod_to_user(base + 16, &iov) }.map_err(|_| "sync iov")?;
            for (flag, data) in [(RWF_DSYNC, *b"data"), (RWF_SYNC, *b"sync")] {
                copy_to_user(base, &data).map_err(|_| "sync data")?;
                kassert_eq!(sys_pwritev2(fd, at::reg(base + 16), 1, 0, 0, flag), 4);
                bytes[..4].copy_from_slice(&data);
                // No explicit fsync: a fresh mount must see the flagged write.
                kassert_eq!(ktest_on_device(&volume, 606 + flag, "allocation")?, Some(bytes.clone()));
            }
            kassert_eq!(sys_close(fd), 0);
            let tiny = TmpfsVolume::new(604, 4096);
            let inode = tiny.root.create(b"allocation", lumen_vfs::NewInode::root(0o600)).map_err(|_| "create tiny")?;
            let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            kassert_eq!(sys_fallocate(fd, 0, 0, 8192), neg_errno(errno::ENOSPC));
            kassert_eq!(inode.stat().map_err(|_| "stat")?.size, 0);
            kassert_eq!(sys_close(fd), 0);
            // Only the requested range needs a frame; the preceding gap is a
            // zero-reading hole, so a one-page quota can extend to a distant EOF.
            let sparse = TmpfsVolume::new(605, 4096);
            let inode = sparse.root.create(b"hole", lumen_vfs::NewInode::root(0o600)).map_err(|_| "create sparse")?;
            let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            kassert_eq!(sys_fallocate(fd, 0, 65536, 4096), 0);
            let mut gap = [255; 8];
            kassert_eq!(inode.read_at(4096, &mut gap), Ok(8));
            kassert_eq!(gap, [0; 8]);
            kassert_eq!(inode.stat().map_err(|_| "stat")?.size, 69632);
            // A pending signal interrupts even an allocation of existing pages.
            use crate::linux::{process::KernelSigaction, signal::raise_for_test};
            use lumen_signal::Signal;
            process::set_current_action(
                Signal::USR1,
                KernelSigaction { handler: 0x40_1000, ..KernelSigaction::default() },
            );
            let me = crate::sched::current().ok_or("thread")?;
            raise_for_test(&me, Signal::USR1);
            kassert_eq!(sys_fallocate(fd, 0, 65536, 4096), neg_errno(errno::EINTR));
            kassert_eq!(inode.stat().map_err(|_| "stat")?.size, 69632);
            let ext_inode = volume.root.lookup(b"allocation").map_err(|_| "ext4 lookup")?;
            let ext = ktest_install(&ext_inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            kassert_eq!(sys_fallocate(ext, 0, 0, 12288), 0);
            me.set_fatal_pending();
            kassert_eq!(sys_fallocate(ext, 0, 0, 16384), neg_errno(errno::EINTR));
            kassert_eq!(ext_inode.stat().map_err(|_| "ext4 stat")?.size, 12288);
            kassert_eq!(sys_close(ext), 0);
            kassert_eq!(sys_close(fd), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn sendfile_wait_captures_position_but_reads_after_pipe_space() {
        use super::poll::ktest_pollable::wait_for;
        use super::{fd, lock, pipe};
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let src = ktest_open(0, b"/tmp/sf-wait-pos", OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let file = src.file().map_err(|_| "file")?;
            kassert_eq!(file.inode().write_at(0, b"oldNEW"), Ok(6));
            kassert_eq!(pipe::sys_pipe(at::reg(base)), 0);
            let (r, w) = ktest_fd_pair(base)?;
            kassert_eq!(lock::sys_fcntl(w, general::F_SETPIPE_SZ, 4096), 4096);
            copy_to_user(base + 4096, &[7; 4096]).map_err(|_| "fill")?;
            kassert_eq!(sys_write(w, at::reg(base + 4096), 4096), 4096);
            let worker = process::spawn_test_thread(move |_| sys_sendfile(w, src, at::reg(0), 3))?;
            wait_for(|| worker.blocked())?;
            kassert_eq!(sys_lseek(src, 3, general::SEEK_SET), 3);
            // A pre-wait read would send "old"; reloading f_pos would send
            // "NEW". Linux captures pos=0 but reads the updated data "now".
            kassert_eq!(file.inode().write_at(0, b"now"), Ok(3));
            kassert_eq!(fd::sys_read(r, at::reg(base + 4096), 4096), 4096);
            kassert_eq!(worker.join()?, 3);
            kassert_eq!(fd::sys_read(r, at::reg(base + 4096), 3), 3);
            kassert_eq!(ktest_user_bytes(base + 4096, 3)?, b"now");
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), 3);
            for fd in [src, r, w] {
                kassert_eq!(sys_close(fd), 0);
            }
            ktest_unlink(b"/tmp/sf-wait-pos").map_err(|_| "unlink")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn sendfile_socket_wait_stores_absolute_input_position() {
        use super::poll::ktest_pollable::wait_for;
        use super::{fd, socket};
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let src =
                ktest_open(0, b"/tmp/sf-socket-pos", OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let file = src.file().map_err(|_| "source")?;
            kassert_eq!(file.inode().write_at(0, b"abcNEW"), Ok(6));
            kassert_eq!(socket::sys_socketpair(1, 1, 0, at::reg(base)), 0);
            let (a, b) = ktest_fd_pair(base)?;
            let socket = a.file().map_err(|_| "socket")?;
            let mut fill = SendIo::kernel(&[7; 4096], true);
            while socket.sock().ok_or("socket")?.send(&mut fill).is_ok() {}
            let worker = process::spawn_test_thread(move |_| sys_sendfile(a, src, at::reg(0), 3))?;
            wait_for(|| worker.blocked())?;
            kassert_eq!(sys_lseek(src, 5, general::SEEK_SET), 5);
            kassert_eq!(fd::sys_read(b, at::reg(base + 4096), 4096), 4096);
            kassert_eq!(worker.join()?, 3);
            kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), 3);
            for fd in [src, a, b] {
                kassert_eq!(sys_close(fd), 0);
            }
            ktest_unlink(b"/tmp/sf-socket-pos").map_err(|_| "unlink")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn sendfile_fatal_signal_stops_self_copy() {
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let fd = ktest_open(0, b"/tmp/sf-fatal", OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            kassert_eq!(fd.file().map_err(|_| "fd")?.inode().write_at(0, b"x"), Ok(1));
            // Keep input one byte behind output so every pass reads one byte.
            kassert_eq!(sys_lseek(fd, 1, general::SEEK_SET), 1);
            let file = fd.file().map_err(|_| "file")?;
            let worker = process::spawn_test_thread(move |_| {
                let mut offset = 0;
                finish(do_sendfile(fd, fd, Some(&mut offset), 0x7ffff000))
            })?;
            super::poll::ktest_pollable::wait_for(|| *file.offset.lock() > 1)?;
            worker.thread().set_fatal_pending();
            let moved = worker.join()?;
            crate::kassert!(moved > 0 && moved < 0x7ffff000);
            let me = crate::sched::current().ok_or("thread")?;
            me.set_fatal_pending();
            let mut offset = 0;
            kassert_eq!(do_sendfile(fd, fd, Some(&mut offset), 0x7ffff000), Err(errno::EINTR));
            kassert_eq!(offset, 0);
            kassert_eq!(sys_close(fd), 0);
            ktest_unlink(b"/tmp/sf-fatal").map_err(|_| "unlink")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_c2_memfd_seals_cover_allocation_vectors_and_splice() {
        use crate::kassert_eq;
        use crate::vfs::tmpfs::{MemfdSealing, Seals, add_seals, new_memfd};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let iov = base + 12288;
            copy_to_user(base, &[0x55; 8192]).map_err(|_| "payload")?;
            let spans = [base, 4096u64, base + 4096, 4096];
            // SAFETY: initialized u64 array has no padding.
            unsafe { copy_pod_to_user(iov, &spans) }.map_err(|_| "iov")?;
            let inode = new_memfd(b"c2-grow", MemfdSealing::AllowSealing).map_err(|_| "memfd")?;
            kassert_eq!(inode.truncate(4196), Ok(()));
            kassert_eq!(add_seals(&*inode, Seals::GROW), Ok(()));
            let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            kassert_eq!(sys_fallocate(fd, 0, 0, 4197), neg_errno(errno::EPERM));
            kassert_eq!(sys_fallocate(fd, 0, 0, 4196), 0);
            // The second iovec crosses EOF in the same folio: neither writes.
            kassert_eq!(sys_pwritev(fd, at::reg(iov), 2, 0, 0), neg_errno(errno::EPERM));
            kassert_eq!(sys_write(fd, at::reg(base), 8192), neg_errno(errno::EPERM));
            kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 0);
            kassert_eq!(sys_close(fd), 0);

            let inode = new_memfd(b"c2-partial", MemfdSealing::AllowSealing).map_err(|_| "memfd")?;
            let folio = 2 * 1024 * 1024;
            kassert_eq!(inode.truncate(folio + 100), Ok(()));
            kassert_eq!(add_seals(&*inode, Seals::GROW), Ok(()));
            let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
            kassert_eq!(sys_pwritev(fd, at::reg(iov), 2, folio - 4096, 0), 4096);
            kassert_eq!(sys_lseek(fd, folio - 4096, general::SEEK_SET), folio - 4096);
            kassert_eq!(sys_write(fd, at::reg(base), 8192), 4096);
            kassert_eq!(sys_close(fd), 0);

            for seal in [Seals::WRITE, Seals::FUTURE_WRITE, Seals::GROW] {
                let inode = new_memfd(b"c2-splice", MemfdSealing::AllowSealing).map_err(|_| "memfd")?;
                kassert_eq!(inode.truncate(4196), Ok(()));
                kassert_eq!(add_seals(&*inode, seal), Ok(()));
                let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
                // WRITE/FUTURE_WRITE alone must not prohibit allocation.
                kassert_eq!(sys_fallocate(fd, 0, 0, 4196), 0);
                if seal != Seals::GROW {
                    kassert_eq!(sys_fallocate(fd, 0, 0, 8192), 0);
                }
                kassert_eq!(super::pipe::sys_pipe(at::reg(base + 8192)), 0);
                // SAFETY: two i32 values have no invalid bit patterns or padding.
                let pair = unsafe { copy_pod_from_user::<[i32; 2]>(base + 8192) }.map_err(|_| "pipe fds")?;
                let rd = at::reg(pair[0] as u64);
                let wr = at::reg(pair[1] as u64);
                kassert_eq!(super::pipe::sys_vmsplice(wr, at::reg(iov), 2, 0), 8192);
                kassert_eq!(super::pipe::sys_splice(rd, at::reg(0), fd, at::reg(0), 8192, 0), neg_errno(errno::EPERM));
                kassert_eq!(sys_lseek(fd, 0, general::SEEK_CUR), 0);
                kassert_eq!(super::fd::sys_read(rd, at::reg(base), 8192), 8192);
                for f in [rd, wr, fd] {
                    kassert_eq!(sys_close(f), 0);
                }
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn syncfs_flushes_mount_and_reports_eio() {
        use crate::vfs::page_cache::ktest_files::Ext4Volume;
        use crate::{kassert, kassert_eq};
        let _held = crate::klog::hold_repeats("vfs");
        process::in_test_process(|_| {
            let vol = Ext4Volume::new(640)?;
            ktest_with_mounted(&vol, "/tmp/syncfs-640", || {
                let fd = ktest_open(0, b"/tmp/syncfs-640/f", OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
                let other = ktest_open(0, b"/tmp/syncfs-640/g", OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
                let va = process::KTEST_USER_VA;
                copy_to_user(va, b"mount flush").map_err(|_| "copy")?;
                kassert_eq!(sys_pwrite64(other, at::reg(va), 11, 0), 11);
                kassert!(ktest_on_device(&vol, 641, "g")?.is_none_or(|bytes| bytes.is_empty()));
                let second = Ext4Volume::new(643)?;
                ktest_with_mounted(&second, "/tmp/syncfs-second-640", || {
                    let other_mount =
                        ktest_open(0, b"/tmp/syncfs-second-640/f", OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
                    kassert_eq!(sys_pwrite64(other_mount, at::reg(va), 11, 0), 11);
                    kassert_eq!(sys_syncfs(fd), 0);
                    kassert!(ktest_on_device(&second, 645, "f")?.is_none_or(|bytes| bytes.is_empty()));
                    second.fail_writes(true);
                    let result = sys_syncfs(fd);
                    second.fail_writes(false);
                    kassert_eq!(result, 0);
                    // Syncing every mount would either fail or persist this unrelated data.
                    kassert!(ktest_on_device(&second, 644, "f")?.is_none_or(|bytes| bytes.is_empty()));
                    kassert_eq!(sys_syncfs(other_mount), 0);
                    kassert_eq!(sys_close(other_mount), 0);
                    Ok(())
                })?;
                kassert_eq!(ktest_on_device(&vol, 642, "g")?, Some(b"mount flush".to_vec()));
                kassert_eq!(sys_pwrite64(other, at::reg(va), 11, 0), 11);
                vol.fail_writes(true);
                let result = sys_syncfs(fd);
                vol.fail_writes(false);
                kassert_eq!(result, super::neg_errno(errno::EIO));
                kassert_eq!(sys_syncfs(fd), super::neg_errno(errno::EIO));
                kassert_eq!(sys_close(other), 0);
                kassert_eq!(sys_close(fd), 0);
                Ok(())
            })
        })?
    }
);

crate::ktest!(
    fn io_seal_grow_splice_rounds_follow_source_alignment() {
        use crate::vfs::tmpfs::Seals;
        use crate::vfs::tmpfs::{MemfdSealing, add_seals, new_memfd};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            // (source offset, destination length): each first round has 16 slots.
            for (start, length) in [(0u64, 65536usize), (1, 65535), (4095, 61441), (4097, 65535)] {
                let src = new_memfd(b"round-src", MemfdSealing::AllowSealing).map_err(|_| "src")?;
                let dst = new_memfd(b"round-dst", MemfdSealing::AllowSealing).map_err(|_| "dst")?;
                let bytes = ktest_pattern(131072 + start as usize, 31);
                kassert_eq!(src.write_at(0, &bytes), Ok(bytes.len()));
                kassert_eq!(dst.truncate(length as u64), Ok(()));
                kassert_eq!(add_seals(&*dst, Seals::GROW), Ok(()));
                let input = ktest_install(&src, KTEST_VOLUME_FILE, OpenFlags::O_RDONLY)?;
                let output = ktest_install(&dst, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
                for explicit in [false, true] {
                    for copy_range in [false, true] {
                        kassert_eq!(sys_lseek(input, start, general::SEEK_SET), start);
                        kassert_eq!(sys_lseek(output, 0, general::SEEK_SET), 0);
                        copy_to_user(base, &(start as i64).to_ne_bytes()).map_err(|_| "input offset")?;
                        copy_to_user(base + 8, &0i64.to_ne_bytes()).map_err(|_| "output offset")?;
                        let in_ptr = at::reg(if explicit { base } else { 0 });
                        let out_ptr = at::reg(if explicit { base + 8 } else { 0 });
                        let transfer = || {
                            if copy_range {
                                sys_copy_file_range(input, in_ptr, output, out_ptr, 131072, 0)
                            } else {
                                sys_sendfile(output, input, in_ptr, 131072)
                            }
                        };
                        kassert_eq!(transfer(), length as u64);
                        kassert_eq!(transfer(), neg_errno(errno::EPERM));
                        let got_in = if explicit {
                            ktest_user_i64(base)? as u64
                        } else {
                            file_pos(&*input.file().map_err(|_| "input")?) as u64
                        };
                        kassert_eq!(got_in, start + length as u64);
                        let got_out = if explicit && copy_range {
                            ktest_user_i64(base + 8)? as u64
                        } else {
                            file_pos(&*output.file().map_err(|_| "output")?) as u64
                        };
                        kassert_eq!(got_out, length as u64);
                        let mut readback = alloc::vec![0; length];
                        kassert_eq!(dst.read_at(0, &mut readback), Ok(length));
                        kassert!(readback == bytes[start as usize..start as usize + length]);
                        kassert_eq!(dst.stat().map_err(|_| "size")?.size, length as u64);
                    }
                }
                kassert_eq!(sys_close(input), 0);
                kassert_eq!(sys_close(output), 0);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_pwritev2_sync_keeps_written_file_across_dup2() {
        use crate::vfs::page_cache::ktest_files::{Ext4Volume, TmpfsVolume};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            copy_to_user(base, b"kept").map_err(|_| "data")?;
            let iov = [base, 4u64];
            // SAFETY: an initialized u64 array has no padding.
            unsafe { copy_pod_to_user(base + 16, &iov) }.map_err(|_| "iov")?;
            for (index, (offset, flags)) in
                [(0, RWF_DSYNC), (0, RWF_SYNC), (u64::MAX, RWF_DSYNC), (u64::MAX, RWF_SYNC)].into_iter().enumerate()
            {
                let volume = Ext4Volume::new(670 + index as u32)?;
                let inode = volume.root.create(b"written", lumen_vfs::NewInode::root(0o600)).map_err(|_| "ext4")?;
                let fd = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
                let tmp = TmpfsVolume::new(680 + index as u32, 4096);
                let replacement =
                    tmp.root.create(b"replacement", lumen_vfs::NewInode::root(0o600)).map_err(|_| "tmpfs")?;
                let other = ktest_install(&replacement, KTEST_VOLUME_FILE, OpenFlags::O_RDWR)?;
                let mut swapped = u64::MAX;
                let result = pwritev2(fd, at::reg(base + 16), 1, offset, flags, || {
                    volume.fail_writes(true);
                    swapped = super::pipe::sys_dup2(other, fd);
                });
                volume.fail_writes(false);
                kassert_eq!(swapped, fd.raw() as u64);
                kassert_eq!(result, Err(errno::EIO));
                let mut bytes = [0; 4];
                kassert_eq!(inode.read_at(0, &mut bytes), Ok(4));
                kassert_eq!(bytes, *b"kept");
                kassert_eq!(replacement.stat().map_err(|_| "replacement stat")?.size, 0);
                kassert!(fd.file().map_err(|_| "fd")?.inode().lock_id() == replacement.lock_id());
                kassert_eq!(sys_fsync(fd), 0);
                kassert_eq!(sys_close(fd), 0);
                kassert_eq!(sys_close(other), 0);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn io_sendfile_page_sources_fill_multiple_and_single_slots() {
        use crate::vfs::page_cache::ktest_files::Ext4Volume;
        use crate::vfs::tmpfs::{MemfdSealing, new_memfd};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let vol = Ext4Volume::new(703)?;
            let ext4 = vol.root.create(b"source", lumen_vfs::NewInode::root(0o600)).map_err(|_| "ext4")?;
            let memfd = new_memfd(b"source", MemfdSealing::AllowSealing).map_err(|_| "memfd")?;
            let data = ktest_pattern(70000, 17);
            for (inode, capacity, expected) in [(ext4, 4096, 3996usize), (memfd, 8192, 8092)] {
                kassert_eq!(inode.write_at(0, &data), Ok(data.len()));
                let src = ktest_install(&inode, KTEST_VOLUME_FILE, OpenFlags::O_RDONLY)?;
                let (r, w, obj) = super::pipe::ktest_sized_pipe(capacity)?;
                copy_to_user(base, &100i64.to_ne_bytes()).map_err(|_| "offset")?;
                copy_to_user(base + 16, b"X").map_err(|_| "byte")?;
                kassert_eq!(sys_sendfile(w, src, at::reg(base), 65536), expected as u64);
                kassert_eq!(ktest_user_i64(base)?, 100 + expected as i64);
                kassert_eq!(obj.fionread(), expected);
                kassert_eq!(obj.free_slots(), 0);
                kassert_eq!(sys_write(w, at::reg(base + 16), 1), neg_errno(errno::EAGAIN));
                let got = super::pipe::ktest_drain(&obj, expected)?;
                kassert!(got == data[100..100 + expected]);
                for fd in [src, r, w] {
                    kassert_eq!(sys_close(fd), 0);
                }
            }
            Ok(())
        })?
    }
);
