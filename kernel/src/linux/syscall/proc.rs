//! Process and system calls: `uname`, `arch_prctl`, `clock_gettime`,
//! `prlimit64`, `getrandom` (M6); `getrlimit`, `setrlimit`, `getgroups`,
//! `setgroups` (M10 B3, #598). M6's `rt_sigaction` and `rt_sigprocmask`
//! are in `signal` since #371.

use alloc::vec::Vec;

use zerocopy::IntoBytes;

use super::at::UserPtr;
use super::{IO_CHUNK, copy_pod_from_user, copy_pod_to_user, finish, neg_errno};
use crate::arch;
use crate::linux::process::{Process, Rlimit, RlimitKind, current_process, lookup_task_process};
use crate::linux::{ARCH_GET_FS, ARCH_SET_FS, default_utsname, errno, general};
use crate::sched;
use crate::user::{CopyError, USER_MAX, copy_from_user, copy_to_user, user_range_valid};

/// Linux `NGROUPS_MAX` (`include/uapi/linux/limits.h`).
const NGROUPS_MAX: usize = lumen_cred::NGROUPS_MAX;

const _: () = {
    assert!(core::mem::size_of::<general::rlimit>() == core::mem::size_of::<general::rlimit64>());
    assert!(core::mem::size_of::<general::rlimit64>() == 16);
};

/// Cap bytes returned by a single `getrandom(2)` call to avoid issuing
/// thousands of synchronous `virtio-rng` requests in one syscall.
const MAX_GETRANDOM: usize = 4096;

pub(super) fn sys_uname(buf: u64) -> u64 {
    let uts = default_utsname();
    // SAFETY: `Utsname` (`system::new_utsname`) is 6 x `[c_char; 65]` (390 bytes), zero padding.
    match unsafe { copy_pod_to_user(buf, &uts) } {
        Ok(()) => 0,
        Err(e) => neg_errno(e.to_errno()),
    }
}

pub(super) fn sys_arch_prctl(code: u64, addr: u64) -> u64 {
    if code == u64::from(ARCH_SET_FS) {
        if addr >= USER_MAX {
            neg_errno(errno::EINVAL)
        } else {
            sched::set_current_fs_base(addr);
            0
        }
    } else if code == u64::from(ARCH_GET_FS) {
        let fs = sched::current_fs_base();
        match copy_to_user(addr, &fs.to_le_bytes()) {
            Ok(()) => 0,
            Err(e) => neg_errno(e.to_errno()),
        }
    } else {
        neg_errno(errno::EINVAL)
    }
}

pub(super) fn sys_clock_gettime(clockid: u64, tp: u64) -> u64 {
    let (sec, nsec) =
        if clockid == u64::from(general::CLOCK_REALTIME) || clockid == u64::from(general::CLOCK_REALTIME_COARSE) {
            crate::time::realtime_sec_nsec()
        } else if clockid == u64::from(general::CLOCK_MONOTONIC)
            || clockid == u64::from(general::CLOCK_MONOTONIC_RAW)
            || clockid == u64::from(general::CLOCK_MONOTONIC_COARSE)
            || clockid == u64::from(general::CLOCK_BOOTTIME)
        {
            let ns = crate::time::now_ns();
            (ns / 1_000_000_000, ns % 1_000_000_000)
        } else if let Some(pair) = u32::try_from(clockid).ok().and_then(super::time::cpu_clock_sec_nsec) {
            pair
        } else {
            return neg_errno(errno::EINVAL);
        };

    let ts = general::timespec { tv_sec: sec as i64, tv_nsec: nsec as i64 };
    // SAFETY: `general::timespec` is two `i64`s (16 bytes) with zero padding.
    match unsafe { copy_pod_to_user(tp, &ts) } {
        Ok(()) => 0,
        Err(e) => neg_errno(e.to_errno()),
    }
}

/// Write realtime in microseconds before the optional UTC timezone.
pub(super) fn sys_gettimeofday(tv: UserPtr, tz: UserPtr) -> u64 {
    finish((|| {
        if !tv.is_null() {
            let (sec, nsec) = crate::time::realtime_sec_nsec();
            super::sys::write_words(tv, [sec, nsec / 1000])?;
        }
        if !tz.is_null() {
            copy_to_user(tz.addr(), &[0; 8]).map_err(CopyError::to_errno)?;
        }
        Ok(0)
    })())
}

/// Return realtime seconds, optionally also storing them at `tloc`.
pub(super) fn sys_time(tloc: UserPtr) -> u64 {
    finish((|| {
        let (sec, _) = crate::time::realtime_sec_nsec();
        if !tloc.is_null() {
            copy_to_user(tloc.addr(), &sec.to_ne_bytes()).map_err(CopyError::to_errno)?;
        }
        Ok(sec)
    })())
}

fn do_prlimit(
    target: &Process,
    resource: u64,
    new_raw: Option<general::rlimit64>,
    can_raise_limit: bool,
) -> Result<Rlimit, u32> {
    let kind = u32::try_from(resource).ok().and_then(RlimitKind::from_raw).ok_or(errno::EINVAL)?;
    let new = match new_raw {
        Some(r) => Some(Rlimit::new(r.rlim_cur, r.rlim_max).ok_or(errno::EINVAL)?),
        None => None,
    };
    target.rlimit_checked(kind, new, can_raise_limit)
}

fn put_rlimit(addr: u64, rlim: Rlimit) -> Result<(), u32> {
    let raw = general::rlimit64 { rlim_cur: rlim.soft(), rlim_max: rlim.hard() };
    // SAFETY: `rlimit64` is two `u64`s with no padding.
    unsafe { copy_pod_to_user(addr, &raw) }.map_err(CopyError::to_errno)
}

fn prlimit64(pid: u64, resource: u64, new_limit: u64, old_limit: u64, can_raise_limit: bool) -> Result<u64, u32> {
    let new_raw = if new_limit != 0 {
        // SAFETY: `rlimit64` is two `u64`s with no padding; every bit pattern is valid.
        Some(unsafe { copy_pod_from_user::<general::rlimit64>(new_limit) }.map_err(CopyError::to_errno)?)
    } else {
        None
    };
    let target = if pid == 0 {
        current_process()
    } else {
        let id = u32::try_from(pid).ok().filter(|&p| p <= i32::MAX as u32).ok_or(errno::ESRCH)?;
        lookup_task_process(id).ok_or(errno::ESRCH)?
    };
    let caller = current_process();
    if caller.pid() != target.pid() && !crate::vfs::cred::current().may_prlimit(&target.creds()) {
        return Err(errno::EPERM);
    }
    let old = do_prlimit(&target, resource, new_raw, can_raise_limit)?;
    if old_limit != 0 {
        put_rlimit(old_limit, old)?;
    }
    Ok(0)
}

pub(super) fn sys_prlimit64(pid: u64, resource: u64, new_limit: u64, old_limit: u64) -> u64 {
    finish(prlimit64(
        pid,
        resource,
        new_limit,
        old_limit,
        crate::vfs::cred::current().capable(lumen_cred::CAP_SYS_RESOURCE),
    ))
}

fn fill_insecure_fallback(state: &mut u64, dst: &mut [u8]) {
    for chunk in dst.chunks_mut(8) {
        // SplitMix64 mixing step (non-cryptographic fallback only when GRND_INSECURE
        // is requested on a machine without hardware/virtio RNG).
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

pub(super) fn sys_getrandom(buf: u64, buflen: u64, flags: u64) -> u64 {
    let allowed = u64::from(general::GRND_NONBLOCK | general::GRND_RANDOM | general::GRND_INSECURE);
    let incompatible = u64::from(general::GRND_RANDOM | general::GRND_INSECURE);
    if (flags & !allowed) != 0 || (flags & incompatible) == incompatible {
        return neg_errno(errno::EINVAL);
    }
    if buflen == 0 {
        return 0;
    }
    let total = buflen.min(MAX_GETRANDOM as u64) as usize;
    if !user_range_valid(buf, 1) {
        return neg_errno(errno::EFAULT);
    }
    let mut kbuf = [0u8; IO_CHUNK];
    let mut fallback_state = crate::time::now_ns() ^ arch::rdtsc().rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
    let mut written = 0usize;
    let res = loop {
        if written >= total {
            break written as u64;
        }
        let chunk = (total - written).min(IO_CHUNK);
        let addr = match buf.checked_add(written as u64) {
            Some(a) => a,
            None => break if written == 0 { neg_errno(errno::EFAULT) } else { written as u64 },
        };
        if crate::rng::fill(&mut kbuf[..chunk]).is_err() {
            if (flags & u64::from(general::GRND_INSECURE)) != 0 {
                fill_insecure_fallback(&mut fallback_state, &mut kbuf[..chunk]);
            } else {
                break if written == 0 { neg_errno(errno::EAGAIN) } else { written as u64 };
            }
        }
        if copy_to_user(addr, &kbuf[..chunk]).is_err() {
            break if written == 0 { neg_errno(errno::EFAULT) } else { written as u64 };
        }
        written += chunk;
    };
    lumen_rand::clear(&mut kbuf);
    res
}

/// `getrlimit(resource, rlim)` (97): `prlimit64` read on the caller (`rlimit64`
/// layout on x86-64; validates `resource` before copying to `rlim`, and
/// refuses a NULL `rlim` with `-EFAULT`).
pub(super) fn sys_getrlimit(resource: u32, rlim: UserPtr) -> u64 {
    finish(getrlimit(resource, rlim))
}

fn getrlimit(resource: u32, rlim: UserPtr) -> Result<u64, u32> {
    let old = do_prlimit(&current_process(), u64::from(resource), None, true)?;
    put_rlimit(rlim.addr(), old)?;
    Ok(0)
}

/// `setrlimit(resource, rlim)` (160): `prlimit64` write on the caller (`rlimit64`
/// layout on x86-64; copies `rlim` first, refusing NULL with `-EFAULT`).
pub(super) fn sys_setrlimit(resource: u32, rlim: UserPtr) -> u64 {
    finish(setrlimit(resource, rlim, crate::vfs::cred::current().capable(lumen_cred::CAP_SYS_RESOURCE)))
}

fn setrlimit(resource: u32, rlim: UserPtr, can_raise_limit: bool) -> Result<u64, u32> {
    // SAFETY: `rlimit64` is two `u64`s with no padding; every bit pattern is valid.
    let raw = unsafe { copy_pod_from_user::<general::rlimit64>(rlim.addr()) }.map_err(CopyError::to_errno)?;
    do_prlimit(&current_process(), u64::from(resource), Some(raw), can_raise_limit)?;
    Ok(0)
}

/// `getgroups(size, list)` (115): return the caller's supplementary group IDs
/// (`size == 0` queries the count without touching `list`; `size < 0` or
/// `0 < size < count` returns `-EINVAL`).
pub(super) fn sys_getgroups(size: i32, list: UserPtr) -> u64 {
    finish(getgroups(size, list))
}

fn getgroups(size: i32, list: UserPtr) -> Result<u64, u32> {
    if size < 0 {
        return Err(errno::EINVAL);
    }
    let groups = current_process().groups();
    let count = groups.len();
    if size == 0 {
        return Ok(count as u64);
    }
    if (size as usize) < count {
        return Err(errno::EINVAL);
    }
    if count > 0 {
        let creds = crate::vfs::cred::current();
        for (i, gid) in groups.iter().enumerate() {
            copy_to_user(list.addr() + (i * 4) as u64, &creds.visible_id(*gid).to_ne_bytes())
                .map_err(CopyError::to_errno)?;
        }
    }
    Ok(count as u64)
}

/// `setgroups(size, list)` (116): replace the caller's supplementary group IDs
/// (`-EPERM` without CAP_SETGID; `-EINVAL` if `size < 0`, `size > NGROUPS_MAX`, or
/// any gid is `(gid_t)-1`). Stored sorted ascending and used by DAC checks.
pub(super) fn sys_setgroups(size: i32, list: UserPtr) -> u64 {
    finish(setgroups(size, list))
}

fn setgroups(size: i32, list: UserPtr) -> Result<u64, u32> {
    crate::vfs::cred::current().may_setgroups().map_err(super::cred::error)?;
    if size < 0 || (size as usize) > NGROUPS_MAX {
        return Err(errno::EINVAL);
    }
    let count = size as usize;
    if count == 0 {
        current_process().update_creds(|c| c.setgroups(Vec::new()).map(|c| (c, ())).map_err(super::cred::error))?;
        return Ok(0);
    }
    let mut groups = Vec::new();
    groups.try_reserve_exact(count).map_err(|_| errno::ENOMEM)?;
    groups.resize(count, 0u32);
    copy_from_user(groups.as_mut_slice().as_mut_bytes(), list.addr()).map_err(CopyError::to_errno)?;
    current_process().update_creds(|c| c.setgroups(groups.clone()).map(|c| (c, ())).map_err(super::cred::error))?;
    Ok(0)
}

#[cfg(feature = "ktest")]
mod tests {
    use super::super::at;
    use super::super::fd::{ktest_open, ktest_unlink, ktest_user_path, sys_close, sys_lseek, sys_write, sys_writev};
    use super::super::io::{sys_copy_file_range, sys_pwrite64, sys_sendfile};
    use super::super::mem::{sys_brk, sys_mmap, sys_mprotect, sys_munmap};
    use super::super::meta::{sys_ftruncate, sys_truncate};
    use super::super::{FALLOC_FL_KEEP_SIZE, check_fsize_fallocate, dispatch, neg_errno};
    use super::*;
    use crate::arch::syscall::SyscallFrame;
    use crate::linux::process::{
        self, KTEST_USER_VA, KernelSigaction, Rlimit, RlimitKind, current_pending, current_process, set_current_action,
        set_current_blocked,
    };
    use crate::user::{copy_from_user, copy_to_user};
    use crate::{kassert, kassert_eq};
    use lumen_signal::{Blocked, SigSet, Signal};
    use lumen_vfs::OpenFlags;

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

    fn write_rlim(va: u64, soft: u64, hard: u64) -> Result<(), &'static str> {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&soft.to_le_bytes());
        raw[8..16].copy_from_slice(&hard.to_le_bytes());
        copy_to_user(va, &raw).map_err(|_| "write rlimit64")
    }

    fn read_rlim(va: u64) -> Result<(u64, u64), &'static str> {
        let mut raw = [0u8; 16];
        copy_from_user(&mut raw, va).map_err(|_| "read rlimit64")?;
        Ok((u64::from_le_bytes(raw[0..8].try_into().unwrap()), u64::from_le_bytes(raw[8..16].try_into().unwrap())))
    }

    fn set_rlim_sys(res: u32, soft: u64, hard: u64) -> Result<u64, &'static str> {
        let va = KTEST_USER_VA + 3072;
        write_rlim(va, soft, hard)?;
        Ok(call(general::__NR_setrlimit, [u64::from(res), va, 0, 0, 0, 0]))
    }

    fn drain_xfsz() {
        // Re-assert SIG_IGN briefly to drop any queued SIGXFSZ, then restore default.
        set_current_action(Signal::XFSZ, KernelSigaction { handler: 1, ..KernelSigaction::default() });
        set_current_action(Signal::XFSZ, KernelSigaction::default());
    }

    crate::ktest!(
        fn rlimit_all_resources_get_set_prlimit_and_privilege() {
            process::in_test_process(|pid| {
                let in_va = KTEST_USER_VA;
                let out_va = KTEST_USER_VA + 16;

                // 1. Defaults for all 16 resources via getrlimit.
                for res in 0..general::RLIM_NLIMITS {
                    kassert_eq!(call(general::__NR_getrlimit, [u64::from(res), out_va, 0, 0, 0, 0]), 0);
                    let expected = match res {
                        general::RLIMIT_STACK => (Rlimit::DEFAULT_STACK.soft(), Rlimit::DEFAULT_STACK.hard()),
                        general::RLIMIT_NOFILE => (Rlimit::DEFAULT_NOFILE.soft(), Rlimit::DEFAULT_NOFILE.hard()),
                        _ => (u64::MAX, u64::MAX),
                    };
                    kassert_eq!(read_rlim(out_va)?, expected);
                }

                // 2. Write distinct values to every resource (keep NOFILE <= MAX_FDS) and read back.
                for res in 0..general::RLIM_NLIMITS {
                    let (soft, hard) = if res == general::RLIMIT_NOFILE {
                        (64, 128)
                    } else {
                        (1000 + u64::from(res) * 10, 2000 + u64::from(res) * 10)
                    };
                    write_rlim(in_va, soft, hard)?;
                    kassert_eq!(call(general::__NR_setrlimit, [u64::from(res), in_va, 0, 0, 0, 0]), 0);
                    kassert_eq!(call(general::__NR_getrlimit, [u64::from(res), out_va, 0, 0, 0, 0]), 0);
                    kassert_eq!(read_rlim(out_va)?, (soft, hard));
                    // prlimit64 atomic swap returns old value.
                    let (soft2, hard2) = (soft + 1, hard + 1);
                    write_rlim(in_va, soft2, hard2)?;
                    kassert_eq!(
                        call(general::__NR_prlimit64, [u64::from(pid), u64::from(res), in_va, out_va, 0, 0]),
                        0
                    );
                    kassert_eq!(read_rlim(out_va)?, (soft, hard));
                    kassert_eq!(call(general::__NR_prlimit64, [0, u64::from(res), 0, out_va, 0, 0]), 0);
                    kassert_eq!(read_rlim(out_va)?, (soft2, hard2));
                }

                // 3. Error cases and precedence for getrlimit, setrlimit, prlimit64.
                kassert_eq!(
                    call(general::__NR_getrlimit, [u64::from(general::RLIM_NLIMITS), 0, 0, 0, 0, 0]),
                    neg_errno(errno::EINVAL)
                );
                kassert_eq!(
                    call(general::__NR_getrlimit, [u64::from(general::RLIMIT_AS), 0, 0, 0, 0, 0]),
                    neg_errno(errno::EFAULT)
                );
                kassert_eq!(
                    call(general::__NR_setrlimit, [u64::from(general::RLIM_NLIMITS), 0, 0, 0, 0, 0]),
                    neg_errno(errno::EFAULT)
                );
                kassert_eq!(
                    call(general::__NR_setrlimit, [u64::from(general::RLIMIT_AS), 0, 0, 0, 0, 0]),
                    neg_errno(errno::EFAULT)
                );
                write_rlim(in_va, 500, 400)?;
                kassert_eq!(
                    call(general::__NR_setrlimit, [u64::from(general::RLIMIT_AS), in_va, 0, 0, 0, 0]),
                    neg_errno(errno::EINVAL)
                );
                kassert_eq!(
                    call(
                        general::__NR_prlimit64,
                        [(-1i32) as u32 as u64, u64::from(general::RLIMIT_AS), 0, out_va, 0, 0]
                    ),
                    neg_errno(errno::ESRCH)
                );

                // 4. Unprivileged hard-limit raise returns -EPERM; lowering or raising soft <= hard succeeds.
                write_rlim(in_va, 100, 200)?;
                kassert_eq!(setrlimit(general::RLIMIT_CORE, at::reg(in_va), true), Ok(0));
                write_rlim(in_va, 100, 201)?;
                kassert_eq!(setrlimit(general::RLIMIT_CORE, at::reg(in_va), false), Err(errno::EPERM));
                kassert_eq!(prlimit64(0, u64::from(general::RLIMIT_CORE), in_va, 0, false), Err(errno::EPERM));
                write_rlim(in_va, 200, 200)?;
                kassert_eq!(setrlimit(general::RLIMIT_CORE, at::reg(in_va), false), Ok(0));
                write_rlim(in_va, 50, 100)?;
                kassert_eq!(setrlimit(general::RLIMIT_CORE, at::reg(in_va), false), Ok(0));

                // 5. Cross-process prlimit64(child_pid) updates child without changing parent;
                //    after reap, prlimit64(child_pid) returns -ESRCH.
                let parent_core = current_process().rlimit(RlimitKind::Core, None).unwrap();
                process::with_test_child_lifecycle(
                    |child_pid| {
                        write_rlim(in_va, 11, 22)?;
                        kassert_eq!(
                            call(
                                general::__NR_prlimit64,
                                [u64::from(child_pid), u64::from(general::RLIMIT_CORE), in_va, out_va, 0, 0]
                            ),
                            0
                        );
                        kassert_eq!(read_rlim(out_va)?, (parent_core.soft(), parent_core.hard()));
                        kassert_eq!(
                            call(
                                general::__NR_prlimit64,
                                [u64::from(child_pid), u64::from(general::RLIMIT_CORE), 0, out_va, 0, 0]
                            ),
                            0
                        );
                        kassert_eq!(read_rlim(out_va)?, (11, 22));
                        kassert_eq!(current_process().rlimit(RlimitKind::Core, None), Ok(parent_core));
                        Ok(())
                    },
                    |_child_pid, ()| Ok(()),
                    |child_pid, ()| {
                        kassert_eq!(
                            call(
                                general::__NR_prlimit64,
                                [u64::from(child_pid), u64::from(general::RLIMIT_CORE), 0, out_va, 0, 0]
                            ),
                            neg_errno(errno::ESRCH)
                        );
                        Ok(())
                    },
                )?;

                // 6. prlimit64 with a non-leader thread id reaches the owning process.
                let sibling = process::add_ktest_thread(&current_process())?;
                let sibling_tid = sibling.tid();
                kassert!(sibling_tid != current_process().pid());
                write_rlim(in_va, 33, 44)?;
                let res = call(
                    general::__NR_prlimit64,
                    [u64::from(sibling_tid), u64::from(general::RLIMIT_CORE), in_va, out_va, 0, 0],
                );
                process::remove_ktest_thread(&sibling);
                kassert_eq!(res, 0);
                kassert_eq!(read_rlim(out_va)?, (parent_core.soft(), parent_core.hard()));
                kassert_eq!(current_process().rlimit(RlimitKind::Core, None), Ok(Rlimit::new(33, 44).unwrap()));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn groups_get_set_sort_validation_and_inheritance() {
            process::in_test_process(|_| {
                let va = KTEST_USER_VA;
                let out_va = KTEST_USER_VA + 256;

                // 1. Default empty list; size=0 and size>0 don't fault on NULL when empty.
                kassert_eq!(call(general::__NR_getgroups, [0, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_getgroups, [4, 0, 0, 0, 0, 0]), 0);

                // 2. setgroups stores sorted ascending; getgroups queries and copies out.
                let input: [u32; 4] = [42, 7, 100, 7];
                let mut raw = [0u8; 16];
                for (i, g) in input.iter().enumerate() {
                    raw[i * 4..i * 4 + 4].copy_from_slice(&g.to_le_bytes());
                }
                copy_to_user(va, &raw).map_err(|_| "copy groups")?;
                kassert_eq!(call(general::__NR_setgroups, [4, va, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_getgroups, [0, 0, 0, 0, 0, 0]), 4);
                kassert_eq!(call(general::__NR_getgroups, [3, out_va, 0, 0, 0, 0]), neg_errno(errno::EINVAL));
                kassert_eq!(call(general::__NR_getgroups, [4, 0, 0, 0, 0, 0]), neg_errno(errno::EFAULT));
                kassert_eq!(call(general::__NR_getgroups, [6, out_va, 0, 0, 0, 0]), 4);
                let mut got = [0u8; 16];
                copy_from_user(&mut got, out_va).map_err(|_| "read groups")?;
                let decoded: [u32; 4] =
                    core::array::from_fn(|i| u32::from_le_bytes(got[i * 4..i * 4 + 4].try_into().unwrap()));
                kassert_eq!(decoded, [7, 7, 42, 100]);

                // 3. Validation errors and non-root EPERM.
                kassert_eq!(
                    call(general::__NR_getgroups, [(-1i32) as u32 as u64, out_va, 0, 0, 0, 0]),
                    neg_errno(errno::EINVAL)
                );
                kassert_eq!(
                    call(general::__NR_setgroups, [(-1i32) as u32 as u64, va, 0, 0, 0, 0]),
                    neg_errno(errno::EINVAL)
                );
                kassert_eq!(
                    call(general::__NR_setgroups, [(NGROUPS_MAX + 1) as u64, va, 0, 0, 0, 0]),
                    neg_errno(errno::EINVAL)
                );
                kassert_eq!(call(general::__NR_setgroups, [1, 0, 0, 0, 0, 0]), neg_errno(errno::EFAULT));
                copy_to_user(va, &u32::MAX.to_le_bytes()).map_err(|_| "copy invalid gid")?;
                kassert_eq!(call(general::__NR_setgroups, [1, va, 0, 0, 0, 0]), neg_errno(errno::EINVAL));
                let old = crate::vfs::cred::current();
                current_process()
                    .update_creds(|c| {
                        c.capset(c.caps().effective & !(1 << lumen_cred::CAP_SETGID), c.caps().permitted, 0)
                            .map(|c| (c, ()))
                            .map_err(super::super::cred::error)
                    })
                    .map_err(|_| "drop setgid")?;
                kassert_eq!(setgroups(0, at::reg(0)), Err(errno::EPERM));
                current_process().update_creds(|_| Ok(((*old).clone(), ()))).map_err(|_| "restore")?;
                // Previous valid list stays intact after all failures.
                kassert_eq!(&*current_process().groups(), &[7, 7, 42, 100]);

                // 4. Fork inherits groups (sharing Arc); mutating child leaves parent untouched.
                process::in_test_child(|_| {
                    let me = current_process();
                    kassert_eq!(&*me.groups(), &[7, 7, 42, 100]);
                    me.update_creds(|c| {
                        c.setgroups(alloc::vec![999]).map(|c| (c, ())).map_err(super::super::cred::error)
                    })
                    .map_err(|_| "setgroups")?;
                    kassert_eq!(&*me.groups(), &[999]);
                    Ok(())
                })?;
                kassert_eq!(&*current_process().groups(), &[7, 7, 42, 100]);

                // 5. Round-trip 2000 unsorted gids (exercises multi-page user copy and sorting).
                const N: usize = 2000;
                let buf_len = (N * 4).next_multiple_of(4096) as u64;
                let flags_priv = u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS);
                let prot_rw = u64::from(general::PROT_READ | general::PROT_WRITE);
                let big_in = sys_mmap(0, buf_len, prot_rw, flags_priv, u64::MAX, 0);
                let big_out = sys_mmap(0, buf_len, prot_rw, flags_priv, u64::MAX, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&big_in));
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&big_out));
                let mut unsorted: Vec<u32> = (0..N as u32).map(|i| (N as u32 - 1 - i) * 3 + 10).collect();
                copy_to_user(big_in, unsorted.as_slice().as_bytes()).map_err(|_| "copy 2000 gids")?;
                kassert_eq!(call(general::__NR_setgroups, [N as u64, big_in, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_getgroups, [0, 0, 0, 0, 0, 0]), N as u64);
                kassert_eq!(call(general::__NR_getgroups, [N as u64, big_out, 0, 0, 0, 0]), N as u64);
                let mut roundtrip = alloc::vec![0u32; N];
                copy_from_user(roundtrip.as_mut_slice().as_mut_bytes(), big_out).map_err(|_| "read 2000 gids")?;
                unsorted.sort_unstable();
                kassert_eq!(roundtrip, unsorted);
                kassert_eq!(sys_munmap(big_in, buf_len), 0);
                kassert_eq!(sys_munmap(big_out, buf_len), 0);

                // 6. setgroups(0, NULL) clears list.
                kassert_eq!(call(general::__NR_setgroups, [0, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(call(general::__NR_getgroups, [0, 0, 0, 0, 0, 0]), 0);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn rlimit_as_data_and_fsize_enforced_in_kernel() {
            use crate::mm::user_vm::StackGrowth;
            const P: u64 = 4096;
            process::in_test_process(|_| {
                let space = sched::current_address_space().ok_or("space")?;
                let base_statm = space.statm();
                let base_as = base_statm.size * P;
                let base_data = base_statm.data_stack * P;

                // 1. RLIMIT_AS enforced on mmap (anon + MAP_FIXED) and brk.
                kassert_eq!(set_rlim_sys(general::RLIMIT_AS, base_as + 2 * P, u64::MAX)?, 0);
                let flags_priv = u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS);
                let prot_rw = u64::from(general::PROT_READ | general::PROT_WRITE);
                let prot_r = u64::from(general::PROT_READ);
                let m1 = sys_mmap(0, 2 * P, prot_rw, flags_priv, u64::MAX, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&m1));
                kassert_eq!(sys_mmap(0, P, prot_r, flags_priv, u64::MAX, 0), neg_errno(errno::ENOMEM));
                // brk fails to grow past RLIMIT_AS (returns unchanged break).
                let brk0 = sys_brk(0);
                kassert_eq!(sys_brk(brk0 + P), brk0);
                // MAP_FIXED replacing m1 stays within RLIMIT_AS.
                let m1_fixed = sys_mmap(m1, 2 * P, prot_r, flags_priv | u64::from(general::MAP_FIXED), u64::MAX, 0);
                kassert_eq!(m1_fixed, m1);
                kassert_eq!(sys_munmap(m1, 2 * P), 0);
                // mmap of /dev/zero enforces RLIMIT_AS too.
                let zero_fd = ktest_open(0, b"/dev/zero", OpenFlags::O_RDONLY)?;
                kassert_eq!(
                    sys_mmap(0, 3 * P, prot_r, u64::from(general::MAP_PRIVATE), zero_fd.raw() as u64, 0),
                    neg_errno(errno::ENOMEM)
                );
                let mz = sys_mmap(0, 2 * P, prot_r, u64::from(general::MAP_PRIVATE), zero_fd.raw() as u64, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&mz));
                kassert_eq!(sys_munmap(mz, 2 * P), 0);
                kassert_eq!(sys_close(zero_fd), 0);
                kassert_eq!(set_rlim_sys(general::RLIMIT_AS, u64::MAX, u64::MAX)?, 0);
                // Control: brk succeeds once RLIMIT_AS is restored.
                kassert_eq!(sys_brk(brk0 + P), brk0 + P);
                kassert_eq!(sys_brk(brk0), brk0);

                // 1b. execve enforces RLIMIT_AS (fails -ENOMEM and leaves caller space intact),
                //     while a 256 MiB unlimited RLIMIT_STACK reservation charges only committed pages.
                let _exec_img = crate::linux::exec::ExecFixture::new(
                    "/tmp/b3-exec-as",
                    &crate::mm::user_vm::build_relro_test_elf(),
                )?;
                let exec_path = ktest_user_path(0, b"/tmp/b3-exec-as")?;
                kassert_eq!(set_rlim_sys(general::RLIMIT_AS, 2 * P, u64::MAX)?, 0);
                let free_before = crate::mm::frame::free_frames();
                let exec_rc = call(general::__NR_execve, [exec_path.addr(), 0, 0, 0, 0, 0]);
                kassert_eq!(exec_rc, neg_errno(errno::ENOMEM));
                kassert!(alloc::sync::Arc::ptr_eq(&space, &sched::current_address_space().unwrap()));
                kassert_eq!(crate::mm::frame::free_frames(), free_before);
                let planned = crate::linux::exec::Exec::from_path("/tmp/b3-exec-as").map_err(|_| "plan exec")?;
                let big_stack = lumen_vm::StackSize::from_rlimit(u64::MAX);
                let (loaded, _) = planned
                    .load_with_stack(&[b"b3"], &[], b"/tmp/b3-exec-as", big_stack, 64 * P, None)
                    .map_err(|_| "exec with 256 MiB stack reservation under 64P RLIMIT_AS")?;
                let loaded = alloc::sync::Arc::new(loaded);
                // MAP_FIXED 1 page deep inside the uncommitted stack reservation does NOT lower
                // `stack_committed` or subtract uncommitted pages in `overlap_bytes`:
                // 0-page AS headroom refuses (-ENOMEM), 2-page headroom accepts (+1 statm size)
                // and leaves room for a further 1-page mmap.
                let s0 = loaded.statm().size;
                let deep = lumen_vm::USER_STACK_TOP - 4 * 1024 * 1024;
                let tight0 = lumen_vm::VmLimits { rlimit_as: s0 * P, ..lumen_vm::VmLimits::UNLIMITED };
                kassert!(
                    loaded
                        .mmap_anon_with_limits(
                            deep,
                            P,
                            lumen_vm::Prot::READ | lumen_vm::Prot::WRITE,
                            flags_priv | u64::from(general::MAP_FIXED),
                            tight0,
                            crate::mm::user_vm::MapLock::UNLIMITED
                        )
                        .is_err()
                );
                let tight2 = lumen_vm::VmLimits { rlimit_as: (s0 + 2) * P, ..lumen_vm::VmLimits::UNLIMITED };
                kassert_eq!(
                    loaded.mmap_anon_with_limits(
                        deep,
                        P,
                        lumen_vm::Prot::READ | lumen_vm::Prot::WRITE,
                        flags_priv | u64::from(general::MAP_FIXED),
                        tight2,
                        crate::mm::user_vm::MapLock::UNLIMITED
                    ),
                    Ok(deep)
                );
                kassert_eq!(loaded.statm().size, s0 + 1);
                let extra = loaded
                    .mmap_anon_with_limits(
                        0,
                        P,
                        lumen_vm::Prot::READ,
                        flags_priv,
                        tight2,
                        crate::mm::user_vm::MapLock::UNLIMITED,
                    )
                    .map_err(|_| "extra 1-page mmap after MAP_FIXED in stack")?;
                kassert_eq!(loaded.statm().size, s0 + 2);
                loaded.munmap(extra, P).map_err(|_| "unmap extra")?;
                loaded.munmap(deep, P).map_err(|_| "unmap deep")?;

                // Demand stack growth below `stack_committed` grows `statm.size` by >= 64 pages,
                // is preserved across `fork_copy`, and fails (`FaultResult::Invalid` -> SIGSEGV)
                // when growth would exceed `RLIMIT_AS`.
                let s_before_grow = loaded.statm().size;
                let grow_target = lumen_vm::USER_STACK_TOP - (32 + 4 + 64) * P;
                kassert!(
                    loaded
                        .handle_page_fault_with(
                            grow_target,
                            (1 << 1) | (1 << 2),
                            StackGrowth::Allow { rlimit_as: u64::MAX },
                        )
                        .is_resolved()
                );
                let s_grown = loaded.statm().size;
                kassert!(s_grown >= s_before_grow + 64);
                let forked = loaded.fork_copy().map_err(|_| "fork_copy stack_committed")?;
                kassert_eq!(forked.statm().size, s_grown);
                forked.teardown();
                kassert_eq!(
                    loaded.handle_page_fault_with(
                        grow_target - P,
                        (1 << 1) | (1 << 2),
                        StackGrowth::Allow { rlimit_as: s_grown * P },
                    ),
                    crate::mm::user_vm::FaultResult::Invalid
                );
                kassert_eq!(loaded.statm().size, s_grown);
                loaded.teardown();

                // 1c. Two-RW-segment ELF `elf_data_len` matches Linux `load_elf_binary`
                //     (`max(p_vaddr + p_filesz) - max(p_vaddr)` = 0x300, not min-to-max 0x7300).
                {
                    use lumen_elf::loader::{ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD};
                    let two_rw = crate::user::build_elf_with_phdrs(
                        ET_EXEC,
                        0x40_1000,
                        &[
                            (PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 0x100, 0x100),
                            (PT_LOAD, PF_R | PF_W, 0x2000, 0x40_2000, 0x200, 0x200),
                            (PT_LOAD, PF_R | PF_W, 0x3000, 0x40_9000, 0x300, 0x300),
                        ],
                        0x4000,
                        &[(0x1000, &[0x90, 0xc3]), (0x2000, b"D1"), (0x3000, b"D2")],
                    );
                    let plan = lumen_elf::loader::LoadedElf::parse(&two_rw).map_err(|_| "parse two_rw")?;
                    let img = crate::mm::user_vm::ElfImage {
                        plan: &plan,
                        source: &crate::mm::user_vm::ImageSource::Bytes(alloc::borrow::Cow::Borrowed(&two_rw)),
                        file: None,
                    };
                    let (rw_space, prog) =
                        crate::mm::user_vm::AddressSpace::from_images(img, None, &[b"t"], &[], b"t", [0; 16])
                            .map_err(|_| "load two_rw")?;
                    let init_brk = prog.initial_brk;
                    // Map 1 heap page first so sub-page `brk` moves test `check_data_rlimit` directly.
                    kassert_eq!(
                        rw_space.brk_with_limits(init_brk + P, lumen_vm::VmLimits::UNLIMITED, u64::MAX),
                        init_brk + P
                    );
                    let lim_800 =
                        lumen_vm::VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: 0x800, rlimit_data_max: 0x800 };
                    kassert_eq!(rw_space.brk_with_limits(init_brk + 0x500, lim_800, u64::MAX), init_brk + 0x500);
                    kassert_eq!(rw_space.brk_with_limits(init_brk + 0x501, lim_800, u64::MAX), init_brk + 0x500);
                    rw_space.teardown();
                }
                kassert_eq!(set_rlim_sys(general::RLIMIT_AS, u64::MAX, u64::MAX)?, 0);

                // 2. RLIMIT_DATA enforced on private writable anon & file-backed mmap, brk, and mremap;
                //    shared writable and private read-only are exempt.
                let fpath = b"/tmp/b3-ktest-data";
                let data_fd = ktest_open(0, fpath, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
                copy_to_user(KTEST_USER_VA + 2048, b"abcd").map_err(|_| "copy")?;
                kassert_eq!(sys_write(data_fd, at::reg(KTEST_USER_VA + 2048), 4), 4);
                kassert_eq!(set_rlim_sys(general::RLIMIT_DATA, base_data + 2 * P, u64::MAX)?, 0);
                let mf = sys_mmap(0, 2 * P, prot_rw, u64::from(general::MAP_PRIVATE), data_fd.raw() as u64, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&mf));
                // Private writable anon past limit -> ENOMEM.
                kassert_eq!(sys_mmap(0, P, prot_rw, flags_priv, u64::MAX, 0), neg_errno(errno::ENOMEM));
                // Shared writable and private read-only still succeed.
                let msh =
                    sys_mmap(0, 2 * P, prot_rw, u64::from(general::MAP_SHARED | general::MAP_ANONYMOUS), u64::MAX, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&msh));
                let mro = sys_mmap(0, 2 * P, prot_r, u64::from(general::MAP_PRIVATE), data_fd.raw() as u64, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&mro));
                // Actual mremap refuses private DATA growth but permits shared growth.
                let maymove = u64::from(general::MREMAP_MAYMOVE);
                kassert_eq!(super::super::mem::sys_mremap(mf, 2 * P, 3 * P, maymove, 0), neg_errno(errno::ENOMEM));
                let msh = super::super::mem::sys_mremap(msh, 2 * P, 3 * P, maymove, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&msh));
                // brk fails to grow past RLIMIT_DATA.
                kassert_eq!(sys_brk(brk0 + P), brk0);
                kassert_eq!(sys_munmap(mf, 2 * P), 0);
                kassert_eq!(sys_munmap(msh, 3 * P), 0);
                kassert_eq!(sys_munmap(mro, 2 * P), 0);
                kassert_eq!(sys_close(data_fd), 0);
                let _ = ktest_unlink(fpath);

                // mprotect enforces RLIMIT_DATA: 64 MiB PROT_NONE private anon under 1 MiB DATA
                // fails with -ENOMEM on mprotect(RW), succeeds under unlimited DATA.
                let mib = 1024 * 1024;
                kassert_eq!(set_rlim_sys(general::RLIMIT_DATA, base_data + mib, u64::MAX)?, 0);
                let big = sys_mmap(0, 64 * mib, u64::from(general::PROT_NONE), flags_priv, u64::MAX, 0);
                kassert!((lumen_vm::USER_MIN..USER_MAX).contains(&big));
                kassert_eq!(sys_mprotect(big, 64 * mib, prot_rw), neg_errno(errno::ENOMEM));
                kassert_eq!(set_rlim_sys(general::RLIMIT_DATA, u64::MAX, u64::MAX)?, 0);
                kassert_eq!(sys_mprotect(big, 64 * mib, prot_rw), 0);
                kassert_eq!(sys_munmap(big, 64 * mib), 0);

                // 3. RLIMIT_FSIZE enforced on write, writev, pwrite64, O_APPEND, sendfile,
                //    copy_file_range, truncate, ftruncate, and fallocate helper.
                set_current_blocked(Blocked::new(SigSet::of(&[Signal::XFSZ])));
                drain_xfsz();
                let xfsz_bit = Signal::XFSZ.bit();
                let fsize_path = b"/tmp/b3-ktest-fsize";
                let src_path = b"/tmp/b3-ktest-fsize-src";
                let fd = ktest_open(1, fsize_path, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
                let buf_va = KTEST_USER_VA + 2048;
                copy_to_user(buf_va, &[b'A'; 64]).map_err(|_| "copy pattern")?;
                kassert_eq!(set_rlim_sys(general::RLIMIT_FSIZE, 20, u64::MAX)?, 0);

                // write crossing limit -> short write at 20, no SIGXFSZ.
                kassert_eq!(sys_write(fd, at::reg(buf_va), 12), 12);
                kassert_eq!(sys_write(fd, at::reg(buf_va), 20), 8);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                // 0-byte write at limit -> 0, no SIGXFSZ.
                kassert_eq!(sys_write(fd, at::reg(buf_va), 0), 0);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                // write at limit -> -EFBIG + SIGXFSZ.
                kassert_eq!(sys_write(fd, at::reg(buf_va), 1), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();

                // writev across two iovecs hitting exact boundary: [10, 8] from pos 10 with limit 20 -> 10, NO SIGXFSZ!
                kassert_eq!(sys_lseek(fd, 10, general::SEEK_SET), 10);
                let iov_va = KTEST_USER_VA + 2560;
                let mut iov_raw = [0u8; 32];
                iov_raw[0..8].copy_from_slice(&buf_va.to_le_bytes());
                iov_raw[8..16].copy_from_slice(&10u64.to_le_bytes());
                iov_raw[16..24].copy_from_slice(&buf_va.to_le_bytes());
                iov_raw[24..32].copy_from_slice(&8u64.to_le_bytes());
                copy_to_user(iov_va, &iov_raw).map_err(|_| "copy iov")?;
                kassert_eq!(sys_writev(fd, at::reg(iov_va), 2), 10);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                // Next writev starts at 20 -> -EFBIG + SIGXFSZ.
                kassert_eq!(sys_writev(fd, at::reg(iov_va), 2), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();

                // pwrite64 crossing and at limit.
                kassert_eq!(sys_pwrite64(fd, at::reg(buf_va), 10, 15), 5);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(sys_pwrite64(fd, at::reg(buf_va), 10, 20), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();

                // O_APPEND write and pwrite64 (ignoring offset 0) at limit -> -EFBIG + SIGXFSZ.
                let app_fd = ktest_open(1, fsize_path, OpenFlags::O_WRONLY | OpenFlags::O_APPEND)?;
                kassert_eq!(sys_write(app_fd, at::reg(buf_va), 4), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();
                kassert_eq!(sys_pwrite64(app_fd, at::reg(buf_va), 4, 0), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();
                kassert_eq!(sys_close(app_fd), 0);

                // SIGXFSZ is process-directed with `SEND_SIG_NOINFO` (`SI_USER`, `si_pid` = tgid):
                // blocked on caller, queued to the process's shared queue so an unblocked sibling
                // sees it pending, and dequeuing on caller yields `SI_USER` + caller's pid.
                set_current_action(Signal::XFSZ, KernelSigaction { handler: 0x1000, ..Default::default() });
                let sibling = process::add_ktest_thread(&current_process())?;
                let sibling_tid = sibling.tid();
                let before_sibling = current_process().thread_pending_signals(sibling_tid);
                let write_res = sys_write(fd, at::reg(buf_va), 1);
                let after_sibling = current_process().thread_pending_signals(sibling_tid);
                process::remove_ktest_thread(&sibling);
                set_current_blocked(Blocked::EMPTY);
                let deliv = current_process().next_signal(process::current_thread().tid());
                set_current_blocked(Blocked::new(SigSet::of(&[Signal::XFSZ])));
                set_current_action(Signal::XFSZ, KernelSigaction::default());
                drain_xfsz();
                kassert_eq!(write_res, neg_errno(errno::EFBIG));
                kassert_eq!(before_sibling.0 & xfsz_bit, 0);
                kassert_eq!(after_sibling.0 & xfsz_bit, xfsz_bit);
                let process::Delivery::Handler(h) = deliv else {
                    return Err("expected SIGXFSZ handler delivery");
                };
                kassert_eq!(h.info.signal(), Signal::XFSZ);
                let raw = h.info.bytes();
                let si_code = i32::from_le_bytes(raw[8..12].try_into().unwrap());
                let si_pid = u32::from_le_bytes(raw[16..20].try_into().unwrap());
                let si_uid = u32::from_le_bytes(raw[20..24].try_into().unwrap());
                kassert_eq!(si_code, general::SI_USER as i32);
                kassert_eq!(si_pid, current_process().pid());
                kassert_eq!(si_uid, crate::vfs::cred::current().visible_id(crate::vfs::cred::current().uids().real));

                // truncate / ftruncate: exact limit OK, past limit -EFBIG + SIGXFSZ, shrink and
                // same-size truncate from above limit OK without SIGXFSZ.
                kassert_eq!(sys_ftruncate(fd, 20), 0);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(sys_ftruncate(fd, 21), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();
                let fsize_uptr = ktest_user_path(1, fsize_path)?;
                kassert_eq!(sys_truncate(fsize_uptr, 25), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();
                // Lower limit below current file size (20) -> shrinking to 15 and keeping 15 both succeed;
                // growing to 16 fails with -EFBIG + SIGXFSZ.
                kassert_eq!(set_rlim_sys(general::RLIMIT_FSIZE, 10, u64::MAX)?, 0);
                kassert_eq!(sys_ftruncate(fd, 15), 0);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(sys_ftruncate(fd, 15), 0);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(sys_ftruncate(fd, 16), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();

                // fallocate helper: negative/zero -> -EINVAL, overflow -> -EFBIG with NO SIGXFSZ,
                // mode 0 past limit -> -EFBIG + SIGXFSZ, FALLOC_FL_KEEP_SIZE exempt.
                let inode = crate::vfs::resolve_path_from_root("/tmp/b3-ktest-fsize").map_err(|_| "inode")?;
                kassert_eq!(check_fsize_fallocate(&*inode, 0, -1, 10), Err(errno::EINVAL));
                kassert_eq!(check_fsize_fallocate(&*inode, 0, 0, 0), Err(errno::EINVAL));
                kassert_eq!(check_fsize_fallocate(&*inode, 0, 0, -5), Err(errno::EINVAL));
                kassert_eq!(check_fsize_fallocate(&*inode, 0, i64::MAX, 1), Err(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(check_fsize_fallocate(&*inode, 0, 0, 30), Err(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();
                kassert_eq!(check_fsize_fallocate(&*inode, FALLOC_FL_KEEP_SIZE, 0, 30), Ok(()));
                kassert_eq!(current_pending().0 & xfsz_bit, 0);

                // sendfile and copy_file_range enforce RLIMIT_FSIZE too.
                kassert_eq!(set_rlim_sys(general::RLIMIT_FSIZE, u64::MAX, u64::MAX)?, 0);
                let sfd = ktest_open(2, src_path, OpenFlags::O_RDWR | OpenFlags::O_CREAT | OpenFlags::O_TRUNC)?;
                kassert_eq!(sys_write(sfd, at::reg(buf_va), 32), 32);
                kassert_eq!(sys_lseek(sfd, 0, general::SEEK_SET), 0);
                kassert_eq!(sys_lseek(fd, 6, general::SEEK_SET), 6);
                kassert_eq!(set_rlim_sys(general::RLIMIT_FSIZE, 10, u64::MAX)?, 0);
                kassert_eq!(sys_sendfile(fd, sfd, at::reg(0), 20), 4);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(sys_sendfile(fd, sfd, at::reg(0), 20), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();
                // sendfile with in_fd at EOF and out offset >= limit returns 0 with NO SIGXFSZ.
                kassert_eq!(sys_lseek(sfd, 32, general::SEEK_SET), 32);
                kassert_eq!(sys_sendfile(fd, sfd, at::reg(0), 20), 0);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);

                kassert_eq!(sys_lseek(sfd, 0, general::SEEK_SET), 0);
                kassert_eq!(sys_lseek(fd, 7, general::SEEK_SET), 7);
                // copy_file_range with len == 0 below limit returns 0 and no SIGXFSZ.
                kassert_eq!(sys_copy_file_range(sfd, at::reg(0), fd, at::reg(0), 0, 0), 0);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(sys_copy_file_range(sfd, at::reg(0), fd, at::reg(0), 20, 0), 3);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                // copy_file_range with len == 0 at/past limit returns -EFBIG + SIGXFSZ.
                kassert_eq!(sys_copy_file_range(sfd, at::reg(0), fd, at::reg(0), 0, 0), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();
                kassert_eq!(sys_copy_file_range(sfd, at::reg(0), fd, at::reg(0), 20, 0), neg_errno(errno::EFBIG));
                kassert_eq!(current_pending().0 & xfsz_bit, xfsz_bit);
                drain_xfsz();

                // /dev/null is exempt from RLIMIT_FSIZE.
                let null_fd = ktest_open(3, b"/dev/null", OpenFlags::O_WRONLY)?;
                kassert_eq!(sys_write(null_fd, at::reg(buf_va), 32), 32);
                kassert_eq!(current_pending().0 & xfsz_bit, 0);
                kassert_eq!(sys_close(null_fd), 0);

                kassert_eq!(sys_close(sfd), 0);
                kassert_eq!(sys_close(fd), 0);
                let _ = ktest_unlink(src_path);
                let _ = ktest_unlink(fsize_path);
                kassert_eq!(set_rlim_sys(general::RLIMIT_FSIZE, u64::MAX, u64::MAX)?, 0);
                Ok(())
            })?
        }
    );
}
