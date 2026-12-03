//! Pipes, `dup*` and `mknod*` (M8 C7, ARCHITECTURE sections 8 and 10):
//! `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `mknod`, `mknodat`; M10 C2
//! adds `splice`, `tee` and copied `vmsplice` (#602).

use super::at::{self, Dirfd, Fd, Mode, UserPath, UserPtr};
use super::fd::vfs;
use super::{copy_pod_to_user, finish};
use crate::linux::{errno, general, pipe, process};
use crate::net::sock::{RecvIo, UserIovec};
use crate::user::CopyError;
use lumen_vfs::{DevId, InodeType, OpenFlags, VfsLock};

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

const SPLICE_NONBLOCK: u32 = 2;
const SPLICE_F_ALL: u32 = 15;

/// Transfer a bounded prefix with at least one pipe endpoint.
pub(super) fn sys_splice(fd_in: Fd, off_in: UserPtr, fd_out: Fd, off_out: UserPtr, len: u64, flags: u32) -> u64 {
    finish(splice(fd_in, off_in, fd_out, off_out, len, flags))
}

fn splice_endpoint_ok(file: &process::IoFile) -> bool {
    !file.inode().is_tty()
        && (file.pipe().is_some()
            || file.sock().is_some()
            || matches!(file.inode().inode_type(), InodeType::File | InodeType::CharDevice))
}

fn splice(fd_in: Fd, off_in: UserPtr, fd_out: Fd, off_out: UserPtr, len: u64, flags: u32) -> Result<u64, u32> {
    if len == 0 {
        return Ok(0);
    }
    if flags & !SPLICE_F_ALL != 0 {
        return Err(errno::EINVAL);
    }
    let input = fd_in.file()?;
    let output = fd_out.file()?;
    input.require_readable().map_err(vfs)?;
    output.require_writable().map_err(vfs)?;
    let src = input.pipe();
    let dst = output.pipe();
    let input_sock = input.sock();
    let output_sock = output.sock();
    if src.is_none() && dst.is_none() {
        return Err(errno::EINVAL);
    }
    if (src.is_some() && !off_in.is_null()) || (dst.is_some() && !off_out.is_null()) {
        return Err(errno::ESPIPE);
    }
    if !splice_endpoint_ok(&input) || !splice_endpoint_ok(&output) {
        return Err(errno::EINVAL);
    }
    // Linux v6.12 `do_splice`: files with `.write` only (no `.splice_write`,
    // e.g. `/proc/<pid>/{comm,uid_map,gid_map}`) cannot be splice outputs.
    if !output.inode().write_shape().allows_splice_write() {
        return Err(errno::EINVAL);
    }
    if dst.is_none() && output.status_flags() & OpenFlags::O_APPEND != 0 {
        return Err(errno::EINVAL);
    }
    if (input_sock.is_some() && !off_in.is_null()) || (output_sock.is_some() && !off_out.is_null()) {
        return Err(errno::EINVAL);
    }
    let unix = input_sock.is_some_and(|s| s.as_unix().is_some()) || output_sock.is_some_and(|s| s.as_unix().is_some());
    let packet_input = input_sock.is_some_and(|s| s.kind() != crate::net::sock::SockKind::Stream);
    let mut pos_in = super::io::start_pos(off_in)?;
    let mut pos_out = super::io::start_pos(off_out)?;
    if pos_in.is_some_and(|p| p < 0) || pos_out.is_some_and(|p| p < 0) {
        return Err(errno::EINVAL);
    }
    let nonblock = flags & SPLICE_NONBLOCK != 0
        || (src.is_some() && input.is_nonblock())
        || (dst.is_some() && output.is_nonblock());
    let socket_nonblock = input_sock.is_some() && input.is_nonblock()
        || output_sock.is_some() && output.is_nonblock()
        || (nonblock && input_sock.is_some_and(|s| s.as_unix().is_some()));
    let mut total = 0;
    let limit = len.min(crate::net::sock::MAX_RW_COUNT as u64) as usize;
    for (file, explicit) in [(&input, pos_in), (&output, pos_out)] {
        if file.pipe().is_none() && file.sock().is_none() {
            let _guard = file.lock_pos();
            let pos = explicit.map_or_else(|| *file.offset.lock(), |p| p as u64);
            if pos.checked_add(len).is_none_or(|end| end > i64::MAX as u64) {
                return Err(errno::EINVAL);
            }
        }
    }
    let socket_deadline = if let Some(sock) = input_sock.or(output_sock) {
        use lumen_sockabi::opt::{OptVal, SockOpt};
        let option = if input_sock.is_some() { SockOpt::RcvTimeo } else { SockOpt::SndTimeo };
        match sock.get_opt(option)? {
            OptVal::Timeout(timeout) => crate::net::inet::deadline(timeout),
            _ => return Err(errno::EIO),
        }
    } else {
        None
    };
    let mut buffer = pipe::splice_buffer(limit)?;
    let mut write_budget = None;
    let result = loop {
        if super::fatal_signal_pending() {
            break super::fd::partial(total, errno::EINTR);
        }
        let want = (limit - total).min(pipe::SPLICE_CHUNK);
        // Capture once before waiting, as Linux's splice loff_t does. The
        // same position determines page pieces and the eventual read.
        let read_pos = if src.is_none() && input_sock.is_none() {
            pos_in.map_or_else(|| super::io::file_pos(&input) as u64, |p| p as u64)
        } else {
            0
        };
        let layout = pipe::SpliceSource::file(&input, read_pos);
        let mut received = None;
        let socket_blocked = core::cell::Cell::new(false);
        let mut attempt = |retry: bool| {
            socket_blocked.set(false);
            pipe::splice_core(
                src.map(|p| &**p),
                dst.map(|p| &**p),
                &mut buffer[..want],
                pipe::SpliceFlags { source: layout, nonblock: nonblock || total > 0 || retry, duplicate: false, unix },
                |buf| {
                    if let Some(sock) = input_sock {
                        let mut io = RecvIo { iov: UserIovec::from_kernel_output(buf), flags: 0, nonblock: true };
                        match sock.recv(&mut io) {
                            Ok(done) => {
                                let n = done.bytes;
                                received = Some(done);
                                return Ok(n);
                            }
                            Err(e) => {
                                socket_blocked.set(e == errno::EAGAIN);
                                return Err(e);
                            }
                        }
                    }
                    let _guard = input.lock_pos();
                    let pos = read_pos;
                    if pos.checked_add(buf.len() as u64).is_none_or(|end| end > i64::MAX as u64) {
                        return Err(errno::EINVAL);
                    }
                    let n = input.read_at(pos, buf).and_then(|n| super::fd::checked_len(n, buf.len())).map_err(vfs)?;
                    // The destination pipe is locked and has room for this entire
                    // read, so its commit cannot reject this prefix.
                    super::io::advance_pos(&input, pos_in.as_mut(), pos, n);
                    Ok(n)
                },
                |buf| {
                    if output_sock.is_some() {
                        let result = super::io::send_kernel_chunk(&output, buf, true);
                        socket_blocked.set(result == Err(errno::EAGAIN));
                        return result;
                    }
                    let _guard = output.lock_pos();
                    let pos = pos_out.map_or_else(|| *output.offset.lock(), |p| p as u64);
                    let budget = match write_budget {
                        Some(n) => n,
                        None => {
                            let n = super::fsize_write_budget(&**output.inode(), limit as u64, || Ok(pos))? as usize;
                            write_budget = Some(n);
                            n
                        }
                    };
                    let count = buf.len().min(budget.saturating_sub(total));
                    if count == 0 {
                        return Ok(0);
                    }
                    let count = count.min((i64::MAX as u64).saturating_sub(pos) as usize);
                    if count == 0 {
                        return Err(errno::EFBIG);
                    }
                    // The locked pipe supplies one complete splice round. Seal
                    // checks cover that span before any pipe bytes are consumed.
                    let n = crate::vfs::tmpfs::write_at_with_remaining(&**output.inode(), pos, &buf[..count], count)
                        .and_then(|n| super::fd::checked_len(n, count))
                        .map_err(vfs)?;
                    super::io::advance_pos(&output, pos_out.as_mut(), pos, n);
                    Ok(n)
                },
            )
        };
        let mut moved = attempt(false);
        if socket_blocked.get() && !socket_nonblock && (output_sock.is_some() || total == 0) {
            let sock = input_sock.or(output_sock).unwrap();
            // Poll's low-watermark can stay false after enough space for a
            // short splice appears. Retry the actual nonblocking transfer on
            // each wake, rather than using POLLOUT as the progress predicate.
            if let Err(e) = crate::net::sock::block_on(&**sock, socket_deadline, || {
                moved = attempt(true);
                moved != Err(errno::EAGAIN) || !socket_blocked.get()
            }) {
                break super::fd::partial(total, e);
            }
            if moved == Err(errno::EAGAIN) && !socket_blocked.get() {
                continue;
            }
        }
        // SCM_RIGHTS may release other pipe/socket ends: only after Lock 0
        // and AF_UNIX admission are gone.
        drop(received);
        match moved {
            Ok(n) => {
                total += n;
                if n == 0 || total == limit || (n < want && output_sock.is_none()) || packet_input {
                    break Ok(total as u64);
                }
            }
            Err(e) => break super::fd::partial(total, e),
        }
    };
    let n = result?;
    if n > 0 {
        crate::vfs::inotify::notify_fd(&input, lumen_inotify::IN_ACCESS);
        crate::vfs::inotify::notify_fd(&output, lumen_inotify::IN_MODIFY);
    }
    let a = pos_in.map_or(Ok(()), |p| super::io::store_pos(super::io::PosDst::User(off_in), p));
    let b = pos_out.map_or(Ok(()), |p| super::io::store_pos(super::io::PosDst::User(off_out), p));
    a?;
    b?;
    Ok(n)
}

/// Copy pipe data without consuming the input pipe.
pub(super) fn sys_tee(fd_in: Fd, fd_out: Fd, len: u64, flags: u32) -> u64 {
    finish(tee(fd_in, fd_out, len, flags))
}

fn tee(fd_in: Fd, fd_out: Fd, len: u64, flags: u32) -> Result<u64, u32> {
    if flags & !SPLICE_F_ALL != 0 {
        return Err(errno::EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    let input = fd_in.file()?;
    let output = fd_out.file()?;
    input.require_readable().map_err(vfs)?;
    output.require_writable().map_err(vfs)?;
    let src = input.pipe().ok_or(errno::EINVAL)?;
    let dst = output.pipe().ok_or(errno::EINVAL)?;
    let mut buffer = pipe::splice_buffer(len.min(pipe::SPLICE_CHUNK as u64) as usize)?;
    let n = pipe::splice_core(
        Some(src),
        Some(dst),
        &mut buffer,
        pipe::SpliceFlags {
            source: pipe::SpliceSource::Copied,
            nonblock: flags & SPLICE_NONBLOCK != 0 || input.is_nonblock() || output.is_nonblock(),
            duplicate: true,
            unix: false,
        },
        |_| unreachable!(),
        |_| unreachable!(),
    )?;
    if n > 0 {
        crate::vfs::inotify::notify_fd(&input, lumen_inotify::IN_ACCESS);
        crate::vfs::inotify::notify_fd(&output, lumen_inotify::IN_MODIFY);
    }
    Ok(n as u64)
}

/// Copied vmsplice in either direction; GIFT does not transfer page ownership.
pub(super) fn sys_vmsplice(fd: Fd, iov: UserPtr, nr_segs: u64, flags: u32) -> u64 {
    finish(vmsplice(fd, iov, nr_segs, flags))
}

fn vmsplice(fd: Fd, iov: UserPtr, nr_segs: u64, flags: u32) -> Result<u64, u32> {
    if flags & !SPLICE_F_ALL != 0 {
        return Err(errno::EINVAL);
    }
    let file = fd.file()?;
    file.require_non_path().map_err(vfs)?;
    let pipe = file.pipe().ok_or(errno::EBADF)?;
    let writing = file.access_mode().can_write();
    let spans = super::copy_iovecs(iov.addr(), nr_segs)?;
    let count = spans.iter().map(|s| s.len).sum::<u64>().min(pipe::SPLICE_CHUNK as u64) as usize;
    if writing {
        let mut buffer = [0; 4096];
        let mut total = 0;
        for span in &spans {
            let mut within = 0;
            while within < span.len as usize && total < count {
                let addr = span.base.checked_add(within as u64).ok_or(errno::EFAULT)?;
                let offset = addr as usize % 4096;
                let want = (span.len as usize - within).min(count - total).min(4096 - offset);
                let result = pipe::splice_core(
                    None,
                    Some(pipe),
                    &mut buffer[..want],
                    pipe::SpliceFlags {
                        source: pipe::SpliceSource::Page { offset },
                        nonblock: flags & SPLICE_NONBLOCK != 0 || total > 0,
                        duplicate: false,
                        unix: false,
                    },
                    |buf| {
                        crate::user::copy_from_user(buf, addr).map_err(|_| errno::EFAULT)?;
                        Ok(buf.len())
                    },
                    |_| unreachable!(),
                );
                match result {
                    Ok(n) => {
                        total += n;
                        within += n;
                    }
                    Err(e) => {
                        if total > 0 {
                            crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_MODIFY);
                        }
                        return super::fd::partial(total, e);
                    }
                }
            }
        }
        if total > 0 {
            crate::vfs::inotify::notify_fd(&file, lumen_inotify::IN_MODIFY);
        }
        return Ok(total as u64);
    }
    let walk = |len: usize, copy: &mut dyn FnMut(usize, u64, usize) -> Result<(), CopyError>| {
        let mut done = 0;
        let result = (|| {
            for span in &spans {
                let n = (span.len as usize).min(len - done);
                let mut copied = 0;
                while copied < n {
                    let addr = span.base.checked_add(copied as u64).ok_or(errno::EFAULT)?;
                    let chunk = (n - copied).min(4096 - (addr as usize & 4095));
                    copy(done, addr, chunk).map_err(|_| errno::EFAULT)?;
                    done += chunk;
                    copied += chunk;
                }
                if done == len {
                    break;
                }
            }
            Ok(())
        })();
        match result {
            Err(e) if done == 0 => Err(e),
            _ => Ok(done),
        }
    };
    let mut buffer = pipe::splice_buffer(count)?;
    let n = pipe::splice_core(
        (!writing).then_some(&**pipe),
        writing.then_some(&**pipe),
        &mut buffer,
        pipe::SpliceFlags {
            source: pipe::SpliceSource::Copied,
            nonblock: flags & SPLICE_NONBLOCK != 0,
            duplicate: false,
            unix: false,
        },
        |buf| walk(buf.len(), &mut |done, addr, n| crate::user::copy_from_user(&mut buf[done..done + n], addr)),
        |buf| walk(buf.len(), &mut |done, addr, n| crate::user::copy_to_user(addr, &buf[done..done + n])),
    )?;
    if n > 0 {
        crate::vfs::inotify::notify_fd(
            &file,
            if writing { lumen_inotify::IN_MODIFY } else { lumen_inotify::IN_ACCESS },
        );
    }
    Ok(n as u64)
}

crate::ktest!(
    fn splice_blocked_waits_release_both_pipes_and_wake() {
        use super::at;
        use super::fd::{sys_read, sys_write};
        use super::poll::ktest_pollable::wait_for;
        use crate::{kassert_eq, user::copy_to_user};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let pair = |addr| -> Result<(Fd, Fd), &'static str> {
                if sys_pipe(at::reg(addr)) != 0 {
                    return Err("pipe");
                }
                // SAFETY: two i32 values have no padding or invalid bit patterns.
                let fds = unsafe { super::copy_pod_from_user::<[i32; 2]>(addr) }.map_err(|_| "fds")?;
                Ok((at::reg(fds[0] as u64), at::reg(fds[1] as u64)))
            };
            let (a, aw) = pair(base)?;
            let (b, bw) = pair(base + 16)?;
            let reader = process::spawn_test_thread(move |_| sys_splice(a, at::reg(0), bw, at::reg(0), 1, 0))?;
            wait_for(|| reader.blocked())?;
            copy_to_user(base + 4096, b"xyz").map_err(|_| "payload")?;
            kassert_eq!(sys_write(aw, at::reg(base + 4096), 3), 3);
            kassert_eq!(reader.join()?, 1);
            kassert_eq!(sys_read(b, at::reg(base + 4096), 1), 1);
            let filler = alloc::vec![17; 4096];
            kassert_eq!(super::lock::sys_fcntl(bw, general::F_SETPIPE_SZ, 4096), 4096);
            copy_to_user(base + 4096, &filler).map_err(|_| "fill")?;
            kassert_eq!(sys_write(bw, at::reg(base + 4096), 4096), 4096);
            let writer = process::spawn_test_thread(move |_| sys_splice(a, at::reg(0), bw, at::reg(0), 2, 0))?;
            wait_for(|| writer.blocked())?;
            kassert_eq!(sys_read(b, at::reg(base + 4096), 4096), 4096);
            kassert_eq!(writer.join()?, 2);
            kassert_eq!(a.file().map_err(|_| "source fd")?.pipe().ok_or("source pipe")?.fionread(), 0);
            for fd in [a, aw, b, bw] {
                kassert_eq!(super::fd::sys_close(fd), 0);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn splice_gc_gate_wait_does_not_hold_pipe() {
        use super::poll::ktest_pollable::wait_for;
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;
        process::in_test_process(|_| {
            let dst = pipe::PipeObject::new_pipe().map_err(|_| "pipe")?;
            let worker_dst = Arc::clone(&dst);
            let worker = crate::net::unix_gc::with_frozen_queues_for_test(|| {
                let worker = process::spawn_test_thread(move |_| {
                    pipe::splice_core(
                        None,
                        Some(&worker_dst),
                        &mut [0; 1],
                        pipe::SpliceFlags {
                            source: pipe::SpliceSource::Copied,
                            nonblock: true,
                            duplicate: false,
                            unix: true,
                        },
                        |buf| {
                            buf[0] = 42;
                            Ok(1)
                        },
                        |_| unreachable!(),
                    )
                    .unwrap_or(0) as u64
                })?;
                wait_for(|| worker.blocked())?;
                // If admission moved below the pipe lock this write deadlocks:
                // the worker cannot acquire admission until this scope ends.
                kassert_eq!(dst.write_partial_bytes(&[17], true), Ok(1));
                Ok::<_, &'static str>(worker)
            })?;
            kassert_eq!(worker.join()?, 1);
            let mut bytes = alloc::vec::Vec::new();
            kassert_eq!(
                dst.read_with(2, true, |_, b| {
                    bytes.extend_from_slice(b);
                    b.len()
                }),
                Ok(2)
            );
            kassert!(bytes == [17, 42]);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn vmsplice_fault_commits_only_readable_pages() {
        use super::at;
        use crate::{kassert_eq, user::copy_to_user};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let edge = base + process::KTEST_USER_LEN - 1;
            kassert_eq!(sys_pipe(at::reg(base)), 0);
            // SAFETY: two i32 values have no padding or invalid bit patterns.
            let fds = unsafe { super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "fds")?;
            let (read, write): (Fd, Fd) = (at::reg(fds[0] as u64), at::reg(fds[1] as u64));
            copy_to_user(edge, b"X").map_err(|_| "edge")?;
            let mut iov = [0; 16];
            iov[..8].copy_from_slice(&edge.to_ne_bytes());
            iov[8..].copy_from_slice(&2u64.to_ne_bytes());
            copy_to_user(base + 16, &iov).map_err(|_| "iov")?;
            kassert_eq!(sys_vmsplice(write, at::reg(base + 16), 1, SPLICE_NONBLOCK), 1);
            kassert_eq!(super::fd::sys_read(read, at::reg(base + 64), 1), 1);
            let mut data = [0];
            crate::user::copy_from_user(&mut data, base + 64).map_err(|_| "result")?;
            kassert_eq!(data, *b"X");
            iov[..8].copy_from_slice(&(edge + 1).to_ne_bytes());
            copy_to_user(base + 16, &iov).map_err(|_| "invalid iov")?;
            kassert_eq!(sys_vmsplice(write, at::reg(base + 16), 1, SPLICE_NONBLOCK), super::neg_errno(errno::EFAULT));
            kassert_eq!(read.file().map_err(|_| "fd")?.pipe().ok_or("pipe")?.fionread(), 0);
            kassert_eq!(super::fd::sys_close(read), 0);
            kassert_eq!(super::fd::sys_close(write), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn splice_syscall_unix_admission_receive_wait_and_rights_release() {
        use super::fd::{sys_close, sys_read, sys_write};
        use super::poll::ktest_pollable::wait_for;
        use crate::net::sock::{InFlightFile, SendIo};
        use crate::{kassert_eq, user::copy_to_user};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            kassert_eq!(sys_pipe(at::reg(base)), 0);
            // SAFETY: initialized i32 pair, all bit patterns valid, no padding.
            let p = unsafe { super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "pipe fds")?;
            let (r, w): (Fd, Fd) = (at::reg(p[0] as u64), at::reg(p[1] as u64));
            kassert_eq!(super::socket::sys_socketpair(1, 1, 0, at::reg(base)), 0);
            // SAFETY: initialized i32 pair, all bit patterns valid, no padding.
            let s = unsafe { super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "socket fds")?;
            let (a, b): (Fd, Fd) = (at::reg(s[0] as u64), at::reg(s[1] as u64));
            copy_to_user(base + 64, b"x").map_err(|_| "payload")?;
            let worker = crate::net::unix_gc::with_frozen_queues_for_test(|| {
                let worker = process::spawn_test_thread(move |_| sys_splice(r, at::reg(0), a, at::reg(0), 1, 0))?;
                wait_for(|| worker.blocked())?;
                kassert_eq!(sys_write(w, at::reg(base + 64), 1), 1);
                Ok::<_, &'static str>(worker)
            })?;
            kassert_eq!(worker.join()?, 1);
            kassert_eq!(sys_read(b, at::reg(base + 64), 1), 1);
            let receiver = process::spawn_test_thread(move |_| sys_splice(a, at::reg(0), w, at::reg(0), 1, 0))?;
            wait_for(|| receiver.blocked())?;
            // Carry the destination's read end. Releasing it under the pipe
            // lock or AF_UNIX admission would violate the descriptor-drop rule.
            let rights = alloc::vec![InFlightFile::from_fd(r.raw()).map_err(|_| "right")?];
            let file = b.file().map_err(|_| "socket")?;
            let mut io = SendIo { rights, ..SendIo::kernel(b"R", false) };
            kassert_eq!(file.sock().ok_or("socket")?.send(&mut io), Ok(1));
            kassert_eq!(receiver.join()?, 1);
            kassert_eq!(sys_read(r, at::reg(base + 64), 1), 1);
            // O_NONBLOCK on the socket must not make the input pipe wait nonblocking.
            kassert_eq!(super::lock::sys_fcntl(a, general::F_SETFL, OpenFlags::O_NONBLOCK as u64), 0);
            let worker = process::spawn_test_thread(move |_| sys_splice(r, at::reg(0), a, at::reg(0), 1, 0))?;
            wait_for(|| worker.blocked())?;
            kassert_eq!(sys_write(w, at::reg(base + 64), 1), 1);
            kassert_eq!(worker.join()?, 1);
            kassert_eq!(sys_read(b, at::reg(base + 64), 1), 1);
            // After a successful partial send, blocking output must wait and
            // finish the queued prefix rather than returning that partial count.
            let sender = a.file().map_err(|_| "sender")?;
            let payload = [7; 4096];
            let mut fill = SendIo::kernel(&payload, true);
            while sender.sock().ok_or("sender")?.send(&mut fill).is_ok() {}
            kassert_eq!(sys_read(b, at::reg(base + 4096), 4096), 4096);
            kassert_eq!(super::lock::sys_fcntl(a, general::F_SETFL, 0), 0);
            copy_to_user(base + 4096, &payload).map_err(|_| "payload")?;
            for _ in 0..2 {
                kassert_eq!(sys_write(w, at::reg(base + 4096), 4096), 4096);
            }
            let worker = process::spawn_test_thread(move |_| sys_splice(r, at::reg(0), a, at::reg(0), 8192, 0))?;
            wait_for(|| worker.blocked())?;
            kassert_eq!(sys_read(b, at::reg(base + 4096), 4096), 4096);
            kassert_eq!(worker.join()?, 8192);
            for fd in [r, w, a, b] {
                kassert_eq!(sys_close(fd), 0);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn vmsplice_nonblock_fd_still_waits_and_read_end_copies() {
        use super::poll::ktest_pollable::wait_for;
        use crate::{kassert_eq, user::copy_to_user};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            kassert_eq!(sys_pipe2(at::reg(base), OpenFlags::from_bits(OpenFlags::O_NONBLOCK)), 0);
            // SAFETY: initialized i32 pair with no padding or invalid bit patterns.
            let pair = unsafe { super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "fds")?;
            let (r, w): (Fd, Fd) = (at::reg(pair[0] as u64), at::reg(pair[1] as u64));
            kassert_eq!(super::lock::sys_fcntl(w, general::F_SETPIPE_SZ, 4096), 4096);
            copy_to_user(base + 4096, &[7; 4096]).map_err(|_| "fill")?;
            kassert_eq!(super::fd::sys_write(w, at::reg(base + 4096), 4096), 4096);
            let iov = [base + 4096, 1];
            // SAFETY: two initialized u64 values have no padding.
            unsafe { super::copy_pod_to_user(base + 16, &iov) }.map_err(|_| "iov")?;
            let worker = process::spawn_test_thread(move |_| sys_vmsplice(w, at::reg(base + 16), 1, 0))?;
            wait_for(|| worker.blocked())?;
            kassert_eq!(super::fd::sys_read(r, at::reg(base + 8192), 4096), 4096);
            kassert_eq!(worker.join()?, 1);
            copy_to_user(base + 4096, &[0]).map_err(|_| "clear")?;
            kassert_eq!(sys_vmsplice(r, at::reg(base + 16), 1, SPLICE_NONBLOCK), 1);
            let mut got = [0];
            crate::user::copy_from_user(&mut got, base + 4096).map_err(|_| "got")?;
            kassert_eq!(got, [7]);
            kassert_eq!(sys_splice(at::reg(999), at::reg(1), at::reg(999), at::reg(1), 0, u32::MAX), 0);
            for fd in [r, w] {
                kassert_eq!(super::fd::sys_close(fd), 0);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn splice_nearly_full_pipe_eintr_preserves_source_and_offset() {
        use super::fd::{ktest_open, ktest_unlink, sys_close, sys_lseek, sys_read, sys_write};
        use super::poll::ktest_pollable::wait_for;
        use crate::linux::signal;
        use crate::{kassert, kassert_eq, user::copy_to_user};
        use lumen_signal::{Signal, restart::SyscallExit};
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let src = ktest_open(0, b"/tmp/b3-splice", OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
            let file = src.file().map_err(|_| "file")?;
            kassert_eq!(file.inode().write_at(0, b"source"), Ok(6));
            process::set_current_action(
                Signal::USR1,
                process::KernelSigaction {
                    handler: 0x400100,
                    restorer: 0x400200,
                    flags: u64::from(general::SA_RESTORER),
                    mask: 0,
                },
            );
            for explicit in [false, true] {
                kassert_eq!(sys_pipe(at::reg(base)), 0);
                // SAFETY: two initialized i32 values have no padding or invalid bit patterns.
                let pair = unsafe { super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "fds")?;
                let (r, w): (Fd, Fd) = (at::reg(pair[0] as u64), at::reg(pair[1] as u64));
                kassert_eq!(super::lock::sys_fcntl(w, general::F_SETPIPE_SZ, 4096), 4096);
                copy_to_user(base + 4096, &[7; 3968]).map_err(|_| "fill")?;
                kassert_eq!(sys_write(w, at::reg(base + 4096), 3968), 3968);
                kassert_eq!(sys_lseek(src, 1, general::SEEK_SET), 1);
                copy_to_user(base + 16, &1i64.to_ne_bytes()).map_err(|_| "offset")?;
                let tid = alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(0));
                let worker_tid = alloc::sync::Arc::clone(&tid);
                let worker = process::spawn_test_thread(move |id| -> Result<u64, &'static str> {
                    worker_tid.store(id, core::sync::atomic::Ordering::Release);
                    let result = sys_splice(src, at::reg(if explicit { base + 16 } else { 0 }), w, at::reg(0), 5, 0);
                    let mut frame = crate::arch::syscall::SyscallFrame {
                        rax: result,
                        rip: 0x400002,
                        rsp: base + process::KTEST_USER_LEN,
                        cs: 0x23,
                        ss: 0x1b,
                        rflags: 0x202,
                        ..Default::default()
                    };
                    kassert!(signal::exit_to_user(&mut frame, SyscallExit::new(u64::from(general::__NR_splice))));
                    kassert_eq!(frame.rip, 0x400100);
                    frame.rsp += 8;
                    frame.r11 = 0x202;
                    signal::frame::restore(&mut frame).map_err(|_| "sigreturn")?;
                    Ok(frame.rax)
                })?;
                wait_for(|| worker.blocked() || worker.finished())?;
                let blocked = worker.blocked();
                if blocked {
                    process::send_thread(
                        None,
                        tid.load(core::sync::atomic::Ordering::Acquire),
                        Some(lumen_signal::pending::SigInfo::new(Signal::USR1, 0)),
                        lumen_signal::pending::SenderClass::SiUser,
                    )
                    .map_err(|_| "send signal")?;
                }
                let result = worker.join()?;
                kassert!(blocked);
                kassert_eq!(result?, super::neg_errno(errno::EINTR));
                kassert_eq!(sys_lseek(src, 0, general::SEEK_CUR), 1);
                // SAFETY: every i64 bit pattern is valid.
                let offset = unsafe { super::copy_pod_from_user::<i64>(base + 16) }.map_err(|_| "offset")?;
                kassert_eq!(offset, 1);
                kassert_eq!(r.file().map_err(|_| "read fd")?.pipe().ok_or("pipe")?.fionread(), 3968);
                kassert_eq!(sys_read(r, at::reg(base + 4096), 4096), 3968);
                let mut got = [0; 3968];
                crate::user::copy_from_user(&mut got, base + 4096).map_err(|_| "bytes")?;
                kassert!(got.iter().all(|b| *b == 7));
                let mut source = [0; 6];
                kassert_eq!(file.inode().read_at(0, &mut source), Ok(6));
                kassert_eq!(source, *b"source");
                kassert_eq!(sys_close(r), 0);
                kassert_eq!(sys_close(w), 0);
            }
            kassert_eq!(sys_close(src), 0);
            ktest_unlink(b"/tmp/b3-splice").map_err(|_| "unlink")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn vmsplice_iovecs_keep_page_slots_and_poll_backpressure() {
        use crate::{kassert, kassert_eq, user::copy_to_user};
        use lumen_vfs::PollMask;
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            kassert_eq!(sys_pipe(at::reg(base)), 0);
            // SAFETY: two initialized i32 values have no padding or invalid bit patterns.
            let pair = unsafe { super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "fds")?;
            let (r, w): (Fd, Fd) = (at::reg(pair[0] as u64), at::reg(pair[1] as u64));
            kassert_eq!(super::lock::sys_fcntl(w, general::F_SETPIPE_SZ, 8192), 8192);
            copy_to_user(base + 4095, b"ABC").map_err(|_| "data")?;
            let iov = [base + 4095, 2u64, base + 4097, 1];
            // SAFETY: an initialized u64 array has no padding.
            unsafe { copy_pod_to_user(base + 16, &iov) }.map_err(|_| "iov")?;
            // The first iovec uses both slots; the next cannot reuse its tail.
            kassert_eq!(sys_vmsplice(w, at::reg(base + 16), 2, SPLICE_NONBLOCK), 2);
            let file = w.file().map_err(|_| "write fd")?;
            let pipe = file.pipe().ok_or("pipe")?;
            let (mask, _) = pipe.poll_open(lumen_vfs::AccessMode::WriteOnly, 0, None);
            kassert!(!mask.intersects(PollMask::OUT));
            kassert_eq!(super::lock::sys_fcntl(w, general::F_SETPIPE_SZ, 4096), super::neg_errno(errno::EBUSY));
            kassert_eq!(super::lock::sys_fcntl(w, general::F_SETFL, u64::from(OpenFlags::O_NONBLOCK)), 0);
            kassert_eq!(super::fd::sys_write(w, at::reg(base + 4097), 1), super::neg_errno(errno::EAGAIN));
            kassert_eq!(super::fd::sys_read(r, at::reg(base + 8192), 2), 2);
            // Distinct short iovecs on the same page also get distinct slots.
            let iov = [base + 4096, 1u64, base + 4097, 1];
            // SAFETY: an initialized u64 array has no padding.
            unsafe { copy_pod_to_user(base + 16, &iov) }.map_err(|_| "iov")?;
            kassert_eq!(sys_vmsplice(w, at::reg(base + 16), 2, SPLICE_NONBLOCK), 2);
            kassert_eq!(super::lock::sys_fcntl(w, general::F_SETPIPE_SZ, 4096), super::neg_errno(errno::EBUSY));
            kassert_eq!(super::fd::sys_read(r, at::reg(base + 8192), 2), 2);
            let mut got = [0; 2];
            crate::user::copy_from_user(&mut got, base + 8192).map_err(|_| "readback")?;
            kassert_eq!(got, *b"BC");
            for fd in [r, w] {
                kassert_eq!(super::fd::sys_close(fd), 0);
            }
            Ok(())
        })?
    }
);
