//! Scheduling, accounting, filesystem capacity and system information.

use super::at::{Dirfd, Fd, UserPath, UserPtr};
use super::{finish, neg_errno};
use crate::linux::{errno, general, prctl, process};
use crate::time::TICK_HZ;
use crate::{sched, user};

use alloc::sync::Arc;
use lumen_signal::Signal;
use lumen_vfs::{AtFlags, VfsCacheOps, VfsError};

const USER_HZ: u64 = 100;
const _: () = assert!(TICK_HZ >= USER_HZ && TICK_HZ.is_multiple_of(USER_HZ));

pub(super) fn sys_sched_yield() -> u64 {
    sched::yield_now();
    0
}

fn thread(tid: i32) -> Result<Arc<sched::Thread>, u32> {
    let user = if tid == 0 { Some(process::current_thread()) } else { process::lookup_thread(tid as u32) };
    user.and_then(|t| t.scheduler_thread()).ok_or(errno::ESRCH)
}

pub(super) fn sys_sched_setaffinity(tid: i32, len: u32, mask: UserPtr) -> u64 {
    finish((|| {
        let mut bytes = [0; 8];
        // Linux's get_user_cpu_mask precedes the task lookup, including len == 0.
        if len != 0 {
            user::copy_from_user(&mut bytes[..(len as usize).min(8)], mask.addr()).map_err(|_| errno::EFAULT)?;
        }
        let caller = process::current_process();
        let target =
            if tid == 0 { caller.clone() } else { process::lookup_task_process(tid as u32).ok_or(errno::ESRCH)? };
        let c = crate::vfs::cred::current();
        let t = target.creds();
        if !c.may_renice(&t) {
            return Err(errno::EPERM);
        }
        thread(tid)?.set_affinity(u64::from_ne_bytes(bytes)).map_err(|_| errno::EINVAL)?;
        Ok(0)
    })())
}

pub(super) fn sys_sched_getaffinity(tid: i32, len: u32, mask: UserPtr) -> u64 {
    finish((|| {
        if len < 8 || !len.is_multiple_of(8) {
            return Err(errno::EINVAL);
        }
        let mask_bits = thread(tid)?.affinity() & sched::online_mask();
        user::copy_to_user(mask.addr(), &mask_bits.to_ne_bytes()).map_err(|_| errno::EFAULT)?;
        Ok(8)
    })())
}

/// Validate a live policy target; negative Linux pid_t values are EINVAL.
fn policy_thread(pid: i32) -> Result<Arc<sched::Thread>, u32> {
    if pid < 0 {
        return Err(errno::EINVAL);
    }
    thread(pid)
}

fn set_policy(pid: i32, policy: i32, param: UserPtr) -> Result<u64, u32> {
    if policy < 0 || pid < 0 || param.is_null() {
        return Err(errno::EINVAL);
    }
    let mut bytes = [0; 4];
    user::copy_from_user(&mut bytes, param.addr()).map_err(|_| errno::EFAULT)?;
    let _target = thread(pid)?; // Negative pid was checked before copying param.
    let policy = policy as u32 & !general::SCHED_RESET_ON_FORK; // Accepted and ignored.
    let priority = i32::from_ne_bytes(bytes);
    if !matches!(policy, general::SCHED_NORMAL | general::SCHED_FIFO | general::SCHED_RR)
        || !(0..=99).contains(&priority)
        || (policy == general::SCHED_NORMAL && priority != 0)
        || (policy != general::SCHED_NORMAL && priority == 0)
    {
        return Err(errno::EINVAL);
    }
    let target = if pid == 0 {
        process::current_process()
    } else {
        process::lookup_task_process(pid as u32).ok_or(errno::ESRCH)?
    };
    if !crate::vfs::cred::current().may_renice(&target.creds()) {
        return Err(errno::EPERM);
    }
    if policy != general::SCHED_NORMAL {
        return Err(errno::EPERM);
    }
    Ok(0)
}

/// Accept SCHED_OTHER at priority zero without changing the target's nice value.
pub(super) fn sys_sched_setscheduler(pid: i32, policy: i32, param: UserPtr) -> u64 {
    finish(set_policy(pid, policy, param))
}

pub(super) fn sys_sched_setparam(pid: i32, param: UserPtr) -> u64 {
    // SCHED_NORMAL stands for Linux's SETPARAM_POLICY: every target is SCHED_OTHER.
    finish(set_policy(pid, general::SCHED_NORMAL as i32, param))
}

pub(super) fn sys_sched_getparam(pid: i32, param: UserPtr) -> u64 {
    finish((|| {
        if param.is_null() {
            return Err(errno::EINVAL);
        }
        let _target = policy_thread(pid)?;
        user::copy_to_user(param.addr(), &0i32.to_ne_bytes()).map_err(|_| errno::EFAULT)?;
        Ok(0)
    })())
}

pub(super) fn sys_sched_getscheduler(pid: i32) -> u64 {
    finish(policy_thread(pid).map(|_| u64::from(general::SCHED_NORMAL)))
}

fn policy_priority(policy: i32, realtime: u64) -> u64 {
    match policy as u32 {
        general::SCHED_FIFO | general::SCHED_RR => realtime,
        general::SCHED_NORMAL
        | general::SCHED_BATCH
        | general::SCHED_IDLE
        | general::SCHED_DEADLINE
        | general::SCHED_EXT => 0,
        _ => neg_errno(errno::EINVAL),
    }
}
pub(super) fn sys_sched_get_priority_max(policy: i32) -> u64 {
    policy_priority(policy, 99)
}
pub(super) fn sys_sched_get_priority_min(policy: i32) -> u64 {
    policy_priority(policy, 1)
}

pub(super) fn sys_sched_rr_get_interval(pid: i32, interval: UserPtr) -> u64 {
    finish((|| {
        let _target = policy_thread(pid)?;
        let ns = u64::from(sched::SLICE_TICKS) * 1_000_000_000 / TICK_HZ;
        super::time::write_timespec(interval.addr(), ns)?;
        Ok(0)
    })())
}

/// Write CPU accounting and return ticks since boot in AT_CLKTCK units
/// (USER_HZ = 100), rounded down.
pub(super) fn sys_times(buf: UserPtr) -> u64 {
    finish((|| {
        if !buf.is_null() {
            let process = process::current_process();
            let own = process::process_time(process.pid());
            let children = process.children_time();
            let clock_ticks = |ticks: u64| ticks / (TICK_HZ / USER_HZ);
            write_words(
                buf,
                [clock_ticks(own[0]), clock_ticks(own[1]), clock_ticks(children[0]), clock_ticks(children[1])],
            )?;
        }
        Ok(crate::time::now_ns() / (1_000_000_000 / USER_HZ))
    })())
}

pub(super) fn sys_getpriority(which: i32, who: i32) -> u64 {
    finish(process::priority(which, who, None))
}

pub(super) fn sys_setpriority(which: i32, who: i32, prio: i32) -> u64 {
    finish(process::priority(which, who, Some(prio)).map(|_| 0))
}

pub(super) fn write_words<const N: usize>(ptr: UserPtr, words: [u64; N]) -> Result<(), u32> {
    // Integer serialization avoids exposing padding in Linux's ABI structures.
    for (i, word) in words.into_iter().enumerate() {
        let addr = ptr.addr().checked_add((i * 8) as u64).ok_or(errno::EFAULT)?;
        user::copy_to_user(addr, &word.to_ne_bytes()).map_err(|_| errno::EFAULT)?;
    }
    Ok(())
}

/// Write only measured CPU times; all other rusage fields are zero.
pub(super) fn write_usage(ptr: UserPtr, ticks: [u64; 2]) -> Result<(), u32> {
    let mut words = [0; 18];
    for (i, ticks) in ticks.into_iter().enumerate() {
        words[i * 2] = ticks / 1000;
        words[i * 2 + 1] = (ticks % 1000) * 1000;
    }
    write_words(ptr, words)
}

pub(super) fn sys_getrusage(who: i32, usage: UserPtr) -> u64 {
    finish((|| {
        let ticks = match who {
            0 => process::process_time(process::current_process().pid()),
            -1 => process::current_process().children_time(),
            1 => thread(0)?.cpu_time(),
            _ => return Err(errno::EINVAL),
        };
        write_usage(usage, ticks)?;
        Ok(0)
    })())
}

fn uptime_seconds(ns: u64) -> u64 {
    ns.div_ceil(1_000_000_000)
}

pub(super) fn sys_sysinfo(info: UserPtr) -> u64 {
    let frames = crate::mm::frame::counts();
    let mut words = [0; 14];
    words[0] = uptime_seconds(crate::time::now_ns());
    words[4] = frames.owned as u64 * 4096;
    words[5] = frames.free as u64 * 4096;
    words[7] = crate::vfs::page_cache::total_cached_pages() as u64 * 4096;
    words[10] = process::live_process_count().min(u16::MAX as usize) as u64;
    words[13] = 1; // mem_unit, with its tail padding zero.
    finish(write_words(info, words).map(|_| 0))
}

pub(super) fn sys_prctl(option: i32, arg2: u64, _arg3: u64, _arg4: u64, _arg5: u64) -> u64 {
    if let Some(result) = super::cred::prctl(option as u32, arg2, _arg3, _arg4, _arg5) {
        return result;
    }
    finish((|| {
        match option as u32 {
            prctl::PR_SET_PDEATHSIG => {
                let sig = if arg2 == 0 {
                    None
                } else {
                    Some(u32::try_from(arg2).ok().and_then(Signal::new).ok_or(errno::EINVAL)?)
                };
                process::current_thread().set_pdeath_signal(sig);
            }
            prctl::PR_GET_PDEATHSIG => {
                let sig = process::current_thread().pdeath_signal().map_or(0, Signal::number) as i32;
                user::copy_to_user(arg2, &sig.to_ne_bytes()).map_err(|_| errno::EFAULT)?;
            }
            prctl::PR_SET_NAME => {
                let mut bytes = [0; 16];
                for (i, byte) in bytes[..15].iter_mut().enumerate() {
                    let addr = arg2.checked_add(i as u64).ok_or(errno::EFAULT)?;
                    user::copy_from_user(core::slice::from_mut(byte), addr).map_err(|_| errno::EFAULT)?;
                    if *byte == 0 {
                        break;
                    }
                }
                bytes[15] = 0;
                sched::set_current_comm(bytes);
            }
            prctl::PR_GET_NAME => user::copy_to_user(arg2, &thread(0)?.comm()).map_err(|_| errno::EFAULT)?,
            _ => return Err(errno::EINVAL),
        }
        Ok(0)
    })())
}

fn statfs(dev: lumen_vfs::DevId, location: Option<&lumen_vfs::Path>, buf: UserPtr) -> Result<u64, u32> {
    if dev == lumen_vfs::DevId::NSFS {
        // Linux v6.12 `fs/nsfs.c` (`nsfs_ops.statfs = simple_statfs`): `nsfs`
        // is an unmounted kernel-internal pseudo-filesystem (`SB_NOUSER`, not
        // `SB_RDONLY`), so `statfs`/`fstatfs` return `NSFS_MAGIC` (`0x6e736673`).
        let stats = lumen_vfs::fs::StatFs { magic: lumen_vfs::fs::StatFs::NSFS, ..Default::default() };
        write_words(buf, stats.words(dev, false))?;
        return Ok(0);
    }
    if dev == lumen_vfs::DevId::MEMFD {
        // Linux v6.12 `mm/shmem.c`: `memfd` inodes live on the unmounted
        // kernel-internal `tmpfs` (`shm_mnt`), so `fstatfs` reports
        // `TMPFS_MAGIC` (`0x01021994`) with its quota numbers.
        let stats = crate::vfs::tmpfs::memfd_statfs();
        write_words(buf, stats.words(dev, false))?;
        return Ok(0);
    }
    let fs = location
        .map(|p| p.mount().filesystem().clone())
        .or_else(|| crate::vfs::tables().fs_by_dev(dev))
        .ok_or(errno::ENODEV)?;
    let stats = fs.statfs().map_err(VfsError::to_errno)?;
    let mut words = stats.words(dev, location.map_or_else(|| fs.read_only(), |p| p.mount().readonly()));
    if let Some(path) = location {
        use lumen_vfs::mount::MountPolicy as P;
        let flags = path.mount().flags();
        for (policy, linux) in [(P::NOSUID, 2), (P::NODEV, 4), (P::NOEXEC, 8), (P::NOATIME, 1024)] {
            if flags & policy != 0 {
                words[10] |= linux;
            }
        }
    }
    write_words(buf, words)?;
    Ok(0)
}

pub(super) fn sys_statfs(path: UserPtr, buf: UserPtr) -> u64 {
    finish((|| {
        let path = UserPath::copy_in(path, false)?;
        let resolved = super::at::lookup_resolved(Dirfd::Cwd, &path, AtFlags(0))?;
        statfs(resolved.inode.dev_id(), resolved.location.as_ref(), buf)
    })())
}

pub(super) fn sys_fstatfs(fd: Fd, buf: UserPtr) -> u64 {
    finish(fd.file().and_then(|file| statfs(file.inode().dev_id(), file.open_guard().path().as_ref(), buf)))
}

pub(super) fn sys_clock_getres(clockid: i32, res: UserPtr) -> u64 {
    match clockid as u32 {
        general::CLOCK_REALTIME
        | general::CLOCK_REALTIME_COARSE
        | general::CLOCK_MONOTONIC
        | general::CLOCK_MONOTONIC_RAW
        | general::CLOCK_MONOTONIC_COARSE
        | general::CLOCK_BOOTTIME
        | general::CLOCK_PROCESS_CPUTIME_ID
        | general::CLOCK_THREAD_CPUTIME_ID => {
            if res.is_null() {
                0
            } else {
                finish(write_words(res, [0, 1]).map(|_| 0))
            }
        }
        _ => neg_errno(errno::EINVAL),
    }
}

pub(super) fn sys_getcpu(cpu: UserPtr, node: UserPtr, _cache: UserPtr) -> u64 {
    finish((|| {
        let index = crate::arch::cpu_index() as u32;
        if !cpu.is_null() {
            user::copy_to_user(cpu.addr(), &index.to_ne_bytes()).map_err(|_| errno::EFAULT)?;
        }
        if !node.is_null() {
            user::copy_to_user(node.addr(), &0u32.to_ne_bytes()).map_err(|_| errno::EFAULT)?;
        }
        Ok(0)
    })())
}

pub(super) fn sys_setfsuid(uid: u32) -> u64 {
    finish(process::current_process().update_creds(|c| {
        let (old, new) = c.setfsuid(uid);
        Ok((new, u64::from(old)))
    }))
}
pub(super) fn sys_setfsgid(gid: u32) -> u64 {
    finish(process::current_process().update_creds(|c| {
        let (old, new) = c.setfsgid(gid);
        Ok((new, u64::from(old)))
    }))
}

fn write_res_ids(r: UserPtr, e: UserPtr, s: UserPtr, uid: bool) -> Result<u64, u32> {
    let creds = crate::vfs::cred::current();
    let ids = if uid { creds.uids() } else { creds.gids() };
    for (ptr, id) in [r, e, s].into_iter().zip([ids.real, ids.effective, ids.saved]) {
        user::copy_to_user(ptr.addr(), &creds.visible_id(id).to_ne_bytes()).map_err(|_| errno::EFAULT)?;
    }
    Ok(0)
}

pub(super) fn sys_getresuid(r: UserPtr, e: UserPtr, s: UserPtr) -> u64 {
    finish(write_res_ids(r, e, s, true))
}
pub(super) fn sys_getresgid(r: UserPtr, e: UserPtr, s: UserPtr) -> u64 {
    finish(write_res_ids(r, e, s, false))
}

/// Full capability mask for Linux v6.12 (`CAP_FULL_SET`: bits `0..=CAP_LAST_CAP`).
const CAP_FULL_SET: u64 = lumen_cred::CAP_FULL_SET;

/// Validated Linux capability header version (`cap_validate_magic`).
#[derive(Clone, Copy)]
enum CapVersion {
    V1,
    V2OrV3,
    /// Unrecognized version; `_LINUX_CAPABILITY_VERSION_3` has already been
    /// written back to `header->version`.
    Unknown,
}

impl CapVersion {
    /// Number of `__user_cap_data_struct` entries (`1` for v1, `2` for v2/v3),
    /// or `None` for an unrecognized version.
    const fn data_count(self) -> Option<usize> {
        match self {
            Self::V1 => Some(general::_LINUX_CAPABILITY_U32S_1 as usize),
            Self::V2OrV3 => Some(general::_LINUX_CAPABILITY_U32S_3 as usize),
            Self::Unknown => None,
        }
    }
}

/// Validate `header->version` per Linux v6.12 `kernel/capability.c::cap_validate_magic`.
///
/// For an unrecognized version, writes `_LINUX_CAPABILITY_VERSION_3` back to
/// `header->version` (`-EFAULT` if unwritable) and returns `Ok(CapVersion::Unknown)`.
fn cap_validate_magic(header: UserPtr) -> Result<CapVersion, u32> {
    let ver_addr = header
        .addr()
        .checked_add(core::mem::offset_of!(general::__user_cap_header_struct, version) as u64)
        .ok_or(errno::EFAULT)?;
    // SAFETY: `u32` has no padding bytes and every bit pattern is valid.
    let ver: u32 = unsafe { super::copy_pod_from_user(ver_addr) }.map_err(|_| errno::EFAULT)?;
    match ver {
        general::_LINUX_CAPABILITY_VERSION_1 => Ok(CapVersion::V1),
        general::_LINUX_CAPABILITY_VERSION_2 | general::_LINUX_CAPABILITY_VERSION_3 => Ok(CapVersion::V2OrV3),
        _ => {
            // SAFETY: `u32` has no padding bytes.
            unsafe { super::copy_pod_to_user(ver_addr, &general::_LINUX_CAPABILITY_VERSION_3) }
                .map_err(|_| errno::EFAULT)?;
            Ok(CapVersion::Unknown)
        }
    }
}

/// Read `header->pid` from `__user_cap_header_struct`.
fn read_cap_pid(header: UserPtr) -> Result<i32, u32> {
    let pid_addr = header
        .addr()
        .checked_add(core::mem::offset_of!(general::__user_cap_header_struct, pid) as u64)
        .ok_or(errno::EFAULT)?;
    // SAFETY: `i32` has no padding bytes and every bit pattern is valid.
    unsafe { super::copy_pod_from_user(pid_addr) }.map_err(|_| errno::EFAULT)
}

/// Byte length of `count` `__user_cap_data_struct` entries (`1` for v1, `2` for v2/v3).
const fn cap_bytes(count: usize) -> usize {
    count * core::mem::size_of::<general::__user_cap_data_struct>()
}

/// `capget(hdrp, datap)` (125): Linux v6.12 `kernel/capability.c::capget`.
///
/// Reads the target process snapshot, including cosmetic child namespace sets.
pub(super) fn sys_capget(header: UserPtr, dataptr: UserPtr) -> u64 {
    finish((|| {
        let ver = cap_validate_magic(header)?;
        if dataptr.is_null() {
            return Ok(0);
        }
        let Some(tocopy) = ver.data_count() else {
            return Err(errno::EINVAL);
        };
        let pid = read_cap_pid(header)?;
        if pid < 0 {
            return Err(errno::EINVAL);
        }
        let target = if pid == 0 {
            process::current_process()
        } else {
            process::lookup_task_process(pid as u32).ok_or(errno::ESRCH)?
        };
        let caps = target.creds().caps();
        let data: [general::__user_cap_data_struct; 2] = core::array::from_fn(|i| general::__user_cap_data_struct {
            effective: (caps.effective >> (i * 32)) as u32,
            permitted: (caps.permitted >> (i * 32)) as u32,
            inheritable: (caps.inheritable >> (i * 32)) as u32,
        });
        // SAFETY: two initialized structures of three u32s, no padding; tocopy <= 2.
        let bytes = unsafe { core::slice::from_raw_parts(data.as_ptr().cast::<u8>(), cap_bytes(tocopy)) };
        user::copy_to_user(dataptr.addr(), bytes).map_err(|_| errno::EFAULT)?;
        Ok(0)
    })())
}

/// `capset(hdrp, datap)` (126): Linux v6.12 `kernel/capability.c::capset`.
///
/// Applies checked subset rules to the caller's shared process credentials.
pub(super) fn sys_capset(header: UserPtr, dataptr: UserPtr) -> u64 {
    finish((|| {
        let Some(tocopy) = cap_validate_magic(header)?.data_count() else {
            return Err(errno::EINVAL);
        };
        let pid = read_cap_pid(header)?;
        if pid != 0 && u32::try_from(pid).ok() != Some(process::current_thread().tid()) {
            return Err(errno::EPERM);
        }
        let mut data = [general::__user_cap_data_struct { effective: 0, permitted: 0, inheritable: 0 }; 2];
        // SAFETY: `__user_cap_data_struct` is three `u32` fields with no
        // padding, every bit pattern is valid, and `tocopy <= data.len()`
        // (`data.len() == 2`, asserted at compile time below).
        let bytes = unsafe { core::slice::from_raw_parts_mut(data.as_mut_ptr().cast::<u8>(), cap_bytes(tocopy)) };
        user::copy_from_user(bytes, dataptr.addr()).map_err(|_| errno::EFAULT)?;
        let join = |lo: u32, hi: u32| (u64::from(lo) | (u64::from(hi) << 32)) & CAP_FULL_SET;
        let effective = join(data[0].effective, data[1].effective);
        let permitted = join(data[0].permitted, data[1].permitted);
        let inheritable = join(data[0].inheritable, data[1].inheritable);
        process::current_process().update_creds(|old| {
            old.capset(effective, permitted, inheritable).map(|new| (new, 0)).map_err(super::cred::error)
        })
    })())
}

const _: () = {
    assert!(core::mem::size_of::<general::rusage>() == 18 * 8);
    assert!(core::mem::size_of::<general::statfs>() == 15 * 8);
    assert!(core::mem::size_of::<crate::linux::system::sysinfo>() == 14 * 8);
    assert!(core::mem::size_of::<general::__user_cap_data_struct>() == 3 * 4);
    assert!(general::_LINUX_CAPABILITY_U32S_1 as usize <= 2);
    assert!(general::_LINUX_CAPABILITY_U32S_3 as usize <= 2);
    assert!(CAP_FULL_SET == 0x0000_01ff_ffff_ffff);
};

#[cfg(feature = "ktest")]
mod tests {
    use super::super::at::reg;
    use super::*;
    use crate::{kassert, kassert_eq};
    use process::{KTEST_USER_VA, in_test_process};

    crate::ktest!(
        fn sysinfo_uptime_rounds_up() {
            for (ns, seconds) in
                [(0, 0), (1, 1), (999_999_999, 1), (1_000_000_000, 1), (1_000_000_001, 2), (u64::MAX, 18_446_744_074)]
            {
                kassert_eq!(uptime_seconds(ns), seconds);
            }
            Ok(())
        }
    );

    crate::ktest!(
        fn sysinfo_reports_free_frames_and_live_processes() {
            in_test_process(|_| {
                let ptr = reg(KTEST_USER_VA);
                kassert_eq!(sys_sysinfo(ptr), 0);
                // Only init and this test process exist; APs are idle and
                // the runner is blocked. The output pages are eager-mapped.
                kassert_eq!(words::<14>()?[10], 2);
                let free = crate::mm::frame::counts().free as u64 * 4096;
                kassert_eq!(sys_sysinfo(ptr), 0);
                kassert_eq!(words::<14>()?[5], free);
                let frame = crate::mm::frame::alloc_owned().ok_or("sysinfo test frame")?;
                kassert_eq!(sys_sysinfo(ptr), 0);
                kassert_eq!(words::<14>()?[5], free - 4096);
                drop(frame);
                kassert_eq!(sys_sysinfo(ptr), 0);
                kassert_eq!(words::<14>()?[5], free);
                in_test_process(|_| {
                    kassert_eq!(sys_sysinfo(reg(KTEST_USER_VA)), 0);
                    kassert_eq!(words::<14>()?[10], 3);
                    Ok(())
                })??;
                kassert_eq!(sys_sysinfo(ptr), 0);
                kassert_eq!(words::<14>()?[10], 2);
                Ok(())
            })?
        }
    );

    fn words<const N: usize>() -> Result<[u64; N], &'static str> {
        let mut out = [0; N];
        for (i, word) in out.iter_mut().enumerate() {
            let mut bytes = [0; 8];
            user::copy_from_user(&mut bytes, KTEST_USER_VA + i as u64 * 8).map_err(|_| "copy words")?;
            *word = u64::from_ne_bytes(bytes);
        }
        Ok(out)
    }

    crate::ktest!(
        fn small_syscalls_copyout_and_errors() {
            in_test_process(|pid| {
                let ptr = reg(KTEST_USER_VA);
                kassert_eq!(sys_sched_yield(), 0);
                kassert_eq!(sys_getpriority(0, 0), 20);
                kassert_eq!(sys_setpriority(0, pid as i32, -50), 0);
                kassert_eq!(sys_getpriority(0, 0), 40);
                kassert_eq!(sys_setpriority(0, 0, 99), 0);
                kassert_eq!(sys_getpriority(0, pid as i32), 1);
                kassert_eq!(sys_getpriority(3, 0), neg_errno(errno::EINVAL));
                kassert_eq!(sys_setpriority(2, 123, 0), neg_errno(errno::ESRCH));
                kassert_eq!(sys_getpriority(0, -1), neg_errno(errno::ESRCH));
                kassert_eq!(sys_sched_getaffinity(0, 7, ptr), neg_errno(errno::EINVAL));
                kassert_eq!(sys_sched_getaffinity(0, 9, ptr), neg_errno(errno::EINVAL));
                kassert_eq!(sys_sched_getaffinity(-1, 8, ptr), neg_errno(errno::ESRCH));
                kassert_eq!(sys_sched_getaffinity(0, 8, reg(1)), neg_errno(errno::EFAULT));
                kassert_eq!(sys_sched_getaffinity(0, 16, ptr), 8);
                kassert_eq!(words::<1>()?[0], thread(0).map_err(|_| "thread")?.affinity() & sched::online_mask());
                // The test thread is permanently pinned: even its existing mask is refused.
                kassert_eq!(sys_sched_setaffinity(0, 8, ptr), neg_errno(errno::EINVAL));
                kassert_eq!(sys_sched_setaffinity(0, 8, reg(1)), neg_errno(errno::EFAULT));
                for id in [0, 1, 2, 3, 4, 5, 6, 7] {
                    kassert_eq!(sys_clock_getres(id, reg(0)), 0);
                    kassert_eq!(sys_clock_getres(id, ptr), 0);
                    kassert_eq!(words::<2>()?, [0, 1]);
                }
                kassert_eq!(sys_clock_getres(general::CLOCK_TAI as i32, ptr), neg_errno(errno::EINVAL));
                kassert_eq!(sys_clock_getres(0, reg(1)), neg_errno(errno::EFAULT));
                kassert_eq!(sys_clock_getres(2, reg(1)), neg_errno(errno::EFAULT));
                kassert_eq!(sys_clock_getres(3, reg(1)), neg_errno(errno::EFAULT));
                // getresuid / getresgid: write 0 to each u32 pointer; EFAULT on bad/null.
                let (p0, p1, p2) = (reg(KTEST_USER_VA), reg(KTEST_USER_VA + 4), reg(KTEST_USER_VA + 8));
                let sentinel = [0xffu8; 12];
                for f in [sys_getresuid, sys_getresgid] {
                    user::copy_to_user(KTEST_USER_VA, &sentinel).map_err(|_| "fill sentinel")?;
                    kassert_eq!(f(p0, p1, p2), 0);
                    let mut out = [0u8; 12];
                    user::copy_from_user(&mut out, KTEST_USER_VA).map_err(|_| "read res ids")?;
                    kassert_eq!(out, [0u8; 12]);
                    kassert_eq!(f(reg(0), p1, p2), neg_errno(errno::EFAULT));
                    kassert_eq!(f(p0, reg(1), p2), neg_errno(errno::EFAULT));
                    kassert_eq!(f(p0, p1, reg(1)), neg_errno(errno::EFAULT));
                }
                kassert_eq!(sys_getcpu(reg(0), reg(0), reg(1)), 0);
                kassert_eq!(sys_getcpu(reg(1), reg(0), reg(0)), neg_errno(errno::EFAULT));
                kassert_eq!(sys_getcpu(reg(0), reg(1), reg(0)), neg_errno(errno::EFAULT));
                kassert_eq!(sys_getrusage(2, ptr), neg_errno(errno::EINVAL));
                kassert_eq!(sys_getrusage(0, reg(1)), neg_errno(errno::EFAULT));
                write_usage(ptr, [1234, 5678]).map_err(|_| "usage copy")?;
                let usage = words::<18>()?;
                kassert_eq!(&usage[..4], &[1, 234000, 5, 678000]);
                kassert!(usage[4..].iter().all(|&v| v == 0));
                kassert_eq!(sys_sysinfo(reg(1)), neg_errno(errno::EFAULT));
                let uptime = crate::time::now_ns() / 1_000_000_000;
                kassert_eq!(sys_sysinfo(ptr), 0);
                let info = words::<14>()?;
                kassert!(info[0] >= uptime);
                kassert_eq!(info[4], crate::mm::frame::counts().owned as u64 * 4096);
                kassert!(info[5] <= info[4]);
                kassert!(info[10] >= 2);
                kassert_eq!(info[13], 1);
                for i in [1, 2, 3, 6, 8, 9, 11, 12] {
                    kassert_eq!(info[i], 0);
                }
                kassert_eq!(sys_setfsuid(u32::MAX), 0);
                kassert_eq!(sys_setfsgid(u32::MAX), 0);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn small_syscalls_names_and_stack_limits() {
            in_test_process(|_| {
                let ptr = reg(KTEST_USER_VA);
                let bytes =
                    [b'a', 0xff, b'\n', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n'];
                user::copy_to_user(KTEST_USER_VA, &bytes).map_err(|_| "name")?;
                kassert_eq!(sys_prctl(15, KTEST_USER_VA, 0, 0, 0), 0);
                kassert_eq!(sys_prctl(16, KTEST_USER_VA, 0, 0, 0), 0);
                let mut got = [0; 16];
                user::copy_from_user(&mut got, KTEST_USER_VA).map_err(|_| "name read")?;
                kassert_eq!(&got[..15], &bytes[..15]);
                kassert_eq!(got[15], 0);
                kassert_eq!(sys_prctl(15, 1, 0, 0, 0), neg_errno(errno::EFAULT));
                kassert_eq!(sys_prctl(16, 1, 0, 0, 0), neg_errno(errno::EFAULT));
                kassert_eq!(sys_prctl(-1, 0, 0, 0, 0), neg_errno(errno::EINVAL));
                // Exec's setter updates the same comm owner.
                sched::set_current_name(sched::TaskName::from_comm(b"after-exec"));
                kassert_eq!(sys_prctl(16, KTEST_USER_VA, 0, 0, 0), 0);
                user::copy_from_user(&mut got, KTEST_USER_VA).map_err(|_| "exec name")?;
                kassert_eq!(&got, b"after-exec\0\0\0\0\0\0");
                let limits = [16 * 1024 * 1024, 64 * 1024 * 1024];
                write_words(ptr, limits).map_err(|_| "limits")?;
                kassert_eq!(super::super::proc::sys_prlimit64(0, 3, KTEST_USER_VA, KTEST_USER_VA + 16), 0);
                kassert_eq!(
                    process::current_process().rlimit(process::RlimitKind::Stack, None),
                    Ok(process::Rlimit::new(limits[0], limits[1]).unwrap())
                );
                kassert_eq!(super::super::proc::sys_prlimit64(0, 3, 0, KTEST_USER_VA), 0);
                kassert_eq!(words::<2>()?, limits);
                write_words(ptr, [2, 1]).map_err(|_| "bad limits")?;
                kassert_eq!(super::super::proc::sys_prlimit64(0, 3, KTEST_USER_VA, 0), neg_errno(errno::EINVAL));
                kassert_eq!(
                    process::current_process().rlimit(process::RlimitKind::Stack, None),
                    Ok(process::Rlimit::new(limits[0], limits[1]).unwrap())
                );
                kassert_eq!(super::super::proc::sys_prlimit64(0, 3, 1, 0), neg_errno(errno::EFAULT));
                kassert_eq!(super::super::proc::sys_prlimit64(u32::MAX as u64, 3, 0, 0), neg_errno(errno::ESRCH));
                kassert_eq!(super::super::proc::sys_prlimit64(0, 16, 0, 0), neg_errno(errno::EINVAL));
                Ok(())
            })?
        }
    );
    crate::ktest!(
        fn priority_and_usage_include_nonleader_threads() {
            use core::sync::atomic::{AtomicBool, Ordering};
            in_test_process(|pid| {
                let other = process::add_ktest_thread(&process::current_process())?;
                let bound = Arc::clone(&other);
                let done = Arc::new(AtomicBool::new(false));
                let queue = Arc::new(sched::WaitQueue::new());
                let (end, wait) = (Arc::clone(&done), Arc::clone(&queue));
                let handle = match sched::spawn("nice-target", move || {
                    bound.bind_kernel_thread(&sched::current().unwrap());
                    while sched::current().unwrap().cpu_time()[1] == 0 {
                        core::hint::spin_loop();
                    }
                    wait.wait_until(|| end.load(Ordering::Acquire));
                }) {
                    Ok(handle) => handle,
                    Err(_) => {
                        process::remove_ktest_thread(&other);
                        return Err("spawn priority target");
                    }
                };
                let result = (|| {
                    kassert!(sched::yield_until_blocked(
                        core::iter::once(&handle),
                        Some(crate::time::now_ns() + 10_000_000_000)
                    ));
                    kassert_eq!(sys_setpriority(0, other.tid() as i32, -7), 0);
                    kassert_eq!(sys_getpriority(0, other.tid() as i32), 27);
                    kassert_eq!(sys_getpriority(0, pid as i32), 20);
                    kassert_eq!(sys_getpriority(1, 0), 27);
                    kassert_eq!(sys_getpriority(2, 0), 27);
                    kassert_eq!(sys_setpriority(1, 0, 4), 0);
                    kassert_eq!(handle.thread().nice(), 4);
                    kassert_eq!(sys_getpriority(0, 0), 16);
                    kassert_eq!(sys_setpriority(2, 0, 9), 0);
                    kassert_eq!(handle.thread().nice(), 9);
                    kassert_eq!(sys_getpriority(0, 0), 11);
                    {
                        let _irq = crate::arch::irq::push_off();
                        let me = sched::current().unwrap().cpu_time();
                        let extra = handle.thread().cpu_time();
                        kassert!(extra[1] > 0);
                        kassert_eq!(process::process_time(pid), [me[0] + extra[0], me[1] + extra[1]]);
                    }
                    Ok(())
                })();
                // The worker remains blocked while its charges move to dead-thread totals.
                let transfer = {
                    let _irq = crate::arch::irq::push_off();
                    let before = process::process_time(pid);
                    process::remove_ktest_thread(&other);
                    process::process_time(pid) == before
                };
                done.store(true, Ordering::Release);
                queue.wake_all();
                handle.join();
                result?;
                kassert!(transfer);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn statfs_tmpfs_tracks_quota_consumption() {
            use lumen_vfs::FileSystem;
            let fs = crate::vfs::tmpfs::Tmpfs::new(lumen_vfs::DevId::makedev(0, 391), 64 * 1024);
            let before = fs.statfs().map_err(|_| "statfs")?;
            let root = fs.root_inode();
            let file = root.create(b"statfs", 0o600).map_err(|_| "create")?;
            file.write_at(0, &[0; 4096]).map_err(|_| "write")?;
            let written = fs.statfs().map_err(|_| "statfs after write")?;
            kassert_eq!(written.blocks, before.blocks);
            kassert!(written.free_blocks < before.free_blocks);
            kassert!(written.free_files < before.free_files);
            root.unlink(b"statfs").map_err(|_| "unlink")?;
            drop(file);
            kassert_eq!(fs.statfs().map_err(|_| "statfs after unlink")?, before);
            Ok(())
        }
    );
    crate::ktest!(
        fn sysinfo_reports_populated_page_cache() {
            use lumen_vfs::FileSystem;
            in_test_process(|_| {
                let ptr = reg(KTEST_USER_VA);
                kassert_eq!(sys_sysinfo(ptr), 0);
                let before = words::<14>()?[7];
                let fs = crate::vfs::tmpfs::Tmpfs::new(lumen_vfs::DevId::makedev(0, 392), 64 * 1024);
                let root = fs.root_inode();
                let file = root.create(b"cached", 0o600).map_err(|_| "create cache file")?;
                for index in 0..3 {
                    kassert_eq!(file.write_at(index * 4096, &[0x5a; 4096]).map_err(|_| "populate cache")?, 4096);
                }
                kassert_eq!(sys_sysinfo(ptr), 0);
                kassert_eq!(words::<14>()?[7], before + 3 * 4096);
                drop((file, root, fs));
                kassert_eq!(sys_sysinfo(ptr), 0);
                kassert_eq!(words::<14>()?[7], before);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn prlimit_nofile_enforces_each_allocation_path() {
            use super::super::{at, fd, lock, pipe, poll, proc};
            use lumen_vfs::OpenFlags;
            in_test_process(|_| {
                let ptr = reg(KTEST_USER_VA + 2048);
                let out_va = KTEST_USER_VA + 2048 + 16;
                let pipe_va = KTEST_USER_VA + 2048 + 32;
                let read_pair = |va: u64| -> Result<[u64; 2], &'static str> {
                    let mut out = [0u64; 2];
                    for (i, word) in out.iter_mut().enumerate() {
                        let mut bytes = [0u8; 8];
                        user::copy_from_user(&mut bytes, va + i as u64 * 8).map_err(|_| "read rlimit")?;
                        *word = u64::from_ne_bytes(bytes);
                    }
                    Ok(out)
                };
                let max_fds = lumen_vfs::MAX_FDS as u64;

                // Default RLIMIT_NOFILE is [MAX_FDS, MAX_FDS].
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), 0, out_va), 0);
                kassert_eq!(read_pair(out_va)?, [max_fds, max_fds]);

                // soft > hard -> EINVAL (precedes EPERM even above MAX_FDS); > MAX_FDS -> EPERM.
                write_words(ptr, [max_fds + 2, max_fds + 1]).map_err(|_| "write bad")?;
                kassert_eq!(
                    proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), ptr.addr(), 0),
                    neg_errno(errno::EINVAL)
                );
                write_words(ptr, [max_fds, max_fds + 1]).map_err(|_| "write high")?;
                kassert_eq!(
                    proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), ptr.addr(), 0),
                    neg_errno(errno::EPERM)
                );
                write_words(ptr, [u64::MAX, u64::MAX]).map_err(|_| "write inf")?;
                kassert_eq!(
                    proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), ptr.addr(), 0),
                    neg_errno(errno::EPERM)
                );
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), 0, out_va), 0);
                kassert_eq!(read_pair(out_va)?, [max_fds, max_fds]);

                // Lower soft limit to 5, hard to 10; old_limit returns previous [1024, 1024].
                write_words(ptr, [5, 10]).map_err(|_| "write [5, 10]")?;
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), ptr.addr(), out_va), 0);
                kassert_eq!(read_pair(out_va)?, [max_fds, max_fds]);
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), 0, out_va), 0);
                kassert_eq!(read_pair(out_va)?, [5, 10]);

                // Stdio occupies 0, 1, 2: open gets 3, openat gets 4, next fails EMFILE without creating a file.
                let null = fd::ktest_user_path(0, b"/dev/null")?;
                let creat_path = fd::ktest_user_path(1, b"/tmp/nofile-ktest-emfile")?;
                let rd = OpenFlags::from_bits(OpenFlags::O_RDONLY);
                let creat = OpenFlags::from_bits(OpenFlags::O_WRONLY | OpenFlags::O_CREAT);
                kassert_eq!(fd::sys_open(null, rd, at::reg(0)), 3);
                kassert_eq!(fd::sys_openat(Dirfd::Cwd, null, rd, at::reg(0)), 4);
                kassert_eq!(fd::sys_open(null, rd, at::reg(0)), neg_errno(errno::EMFILE));
                kassert_eq!(fd::sys_openat(Dirfd::Cwd, null, rd, at::reg(0)), neg_errno(errno::EMFILE));
                kassert_eq!(fd::sys_open(creat_path, creat, at::reg(0o644)), neg_errno(errno::EMFILE));
                kassert!(matches!(
                    crate::vfs::resolve_path_from_root("/tmp/nofile-ktest-emfile"),
                    Err(VfsError::NoEnt)
                ));

                // dup, fcntl(F_DUPFD*), dup2, dup3 at limit 5.
                kassert_eq!(pipe::sys_dup(at::reg(1)), neg_errno(errno::EMFILE));
                kassert_eq!(lock::sys_fcntl(at::reg(1), general::F_DUPFD, 0), neg_errno(errno::EMFILE));
                kassert_eq!(lock::sys_fcntl(at::reg(1), general::F_DUPFD_CLOEXEC, 3), neg_errno(errno::EMFILE));
                kassert_eq!(lock::sys_fcntl(at::reg(1), general::F_DUPFD, 5), neg_errno(errno::EINVAL));
                kassert_eq!(lock::sys_fcntl(at::reg(1), general::F_DUPFD_CLOEXEC, 5), neg_errno(errno::EINVAL));
                kassert_eq!(pipe::sys_dup2(at::reg(1), at::reg(5)), neg_errno(errno::EBADF));
                kassert_eq!(
                    pipe::sys_dup3(at::reg(1), at::reg(5), OpenFlags::from_bits(OpenFlags::O_CLOEXEC)),
                    neg_errno(errno::EBADF)
                );
                // dup2 displacing an existing slot below limit still succeeds when full.
                kassert_eq!(pipe::sys_dup2(at::reg(1), at::reg(4)), 4);
                // poll checks nfds against the live soft RLIMIT_NOFILE.
                kassert_eq!(poll::sys_poll(ptr.addr(), 6, 0), neg_errno(errno::EINVAL));

                // pipe / pipe2 require 2 free slots; with 1 free slot (fd 4) they return EMFILE without leaking it.
                kassert_eq!(fd::sys_close(at::reg(4)), 0);
                kassert_eq!(pipe::sys_pipe(reg(pipe_va)), neg_errno(errno::EMFILE));
                kassert_eq!(
                    pipe::sys_pipe2(reg(pipe_va), OpenFlags::from_bits(OpenFlags::O_CLOEXEC)),
                    neg_errno(errno::EMFILE)
                );
                kassert_eq!(fd::sys_open(null, rd, at::reg(0)), 4);

                // With 2 free slots (3, 4), pipe2 succeeds and next pipe returns EMFILE.
                kassert_eq!(fd::sys_close(at::reg(3)), 0);
                kassert_eq!(fd::sys_close(at::reg(4)), 0);
                kassert_eq!(pipe::sys_pipe2(reg(pipe_va), OpenFlags::from_bits(OpenFlags::O_CLOEXEC)), 0);
                let mut pair = [0u8; 8];
                user::copy_from_user(&mut pair, pipe_va).map_err(|_| "pipe fds")?;
                kassert_eq!(
                    [
                        i32::from_ne_bytes(pair[0..4].try_into().unwrap()),
                        i32::from_ne_bytes(pair[4..8].try_into().unwrap())
                    ],
                    [3, 4]
                );
                kassert_eq!(pipe::sys_pipe(reg(pipe_va)), neg_errno(errno::EMFILE));

                // Lowering soft limit below open fds keeps them usable (including dup2(fd, fd))
                // while refusing new allocations.
                write_words(ptr, [3, 10]).map_err(|_| "write [3, 10]")?;
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), ptr.addr(), 0), 0);
                kassert_eq!(lock::sys_fcntl(at::reg(4), general::F_GETFD, 0), u64::from(general::FD_CLOEXEC));
                kassert_eq!(pipe::sys_dup2(at::reg(4), at::reg(4)), 4);
                kassert_eq!(pipe::sys_dup3(at::reg(4), at::reg(4), OpenFlags::from_bits(0)), neg_errno(errno::EINVAL));
                kassert_eq!(pipe::sys_dup(at::reg(4)), neg_errno(errno::EMFILE));
                kassert_eq!(fd::sys_close(at::reg(4)), 0);
                kassert_eq!(fd::sys_close(at::reg(3)), 0);

                // Soft limit 0: open/pipe/dup return EMFILE; fcntl(F_DUPFD, 0) returns EINVAL;
                // dup2(0, 1)/dup3(0, 1, 0) return EBADF; dup2(0, 0) still returns 0.
                write_words(ptr, [0, 10]).map_err(|_| "write [0, 10]")?;
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), ptr.addr(), 0), 0);
                kassert_eq!(fd::sys_open(null, rd, at::reg(0)), neg_errno(errno::EMFILE));
                kassert_eq!(fd::sys_openat(Dirfd::Cwd, null, rd, at::reg(0)), neg_errno(errno::EMFILE));
                kassert_eq!(pipe::sys_pipe(reg(pipe_va)), neg_errno(errno::EMFILE));
                kassert_eq!(pipe::sys_pipe2(reg(pipe_va), OpenFlags::from_bits(0)), neg_errno(errno::EMFILE));
                kassert_eq!(pipe::sys_dup(at::reg(0)), neg_errno(errno::EMFILE));
                kassert_eq!(lock::sys_fcntl(at::reg(0), general::F_DUPFD, 0), neg_errno(errno::EINVAL));
                kassert_eq!(lock::sys_fcntl(at::reg(0), general::F_DUPFD_CLOEXEC, 0), neg_errno(errno::EINVAL));
                kassert_eq!(pipe::sys_dup2(at::reg(0), at::reg(1)), neg_errno(errno::EBADF));
                kassert_eq!(pipe::sys_dup3(at::reg(0), at::reg(1), OpenFlags::from_bits(0)), neg_errno(errno::EBADF));
                kassert_eq!(pipe::sys_dup2(at::reg(0), at::reg(0)), 0);
                kassert_eq!(poll::sys_poll(ptr.addr(), 1, 0), neg_errno(errno::EINVAL));
                kassert_eq!(poll::sys_poll(0, 0, 0), 0);

                // Raising back to MAX_FDS succeeds and allows allocation again.
                write_words(ptr, [max_fds, max_fds]).map_err(|_| "write max")?;
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NOFILE), ptr.addr(), 0), 0);
                kassert_eq!(fd::sys_open(null, rd, at::reg(0)), 3);
                kassert_eq!(fd::sys_close(at::reg(3)), 0);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn prlimit_nproc_read_write_and_validation() {
            use super::super::proc;
            in_test_process(|_| {
                let ptr = reg(KTEST_USER_VA);
                let out_va = KTEST_USER_VA + 16;
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NPROC), 0, KTEST_USER_VA), 0);
                kassert_eq!(words::<2>()?, [u64::MAX, u64::MAX]);

                write_words(ptr, [5, 4]).map_err(|_| "bad nproc")?;
                kassert_eq!(
                    proc::sys_prlimit64(0, u64::from(general::RLIMIT_NPROC), KTEST_USER_VA, 0),
                    neg_errno(errno::EINVAL)
                );
                kassert_eq!(
                    process::current_process().rlimit(process::RlimitKind::Nproc, None),
                    Ok(process::Rlimit::INFINITY)
                );

                write_words(ptr, [0, 3]).map_err(|_| "set nproc")?;
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NPROC), KTEST_USER_VA, out_va), 0);
                kassert_eq!(
                    process::current_process().rlimit(process::RlimitKind::Nproc, None),
                    Ok(process::Rlimit::new(0, 3).unwrap())
                );
                kassert_eq!(proc::sys_prlimit64(0, u64::from(general::RLIMIT_NPROC), 0, KTEST_USER_VA), 0);
                kassert_eq!(words::<2>()?, [0, 3]);
                Ok(())
            })?
        }
    );

    fn write_cap_hdr(va: u64, version: u32, pid: i32) -> Result<(), &'static str> {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&version.to_ne_bytes());
        buf[4..8].copy_from_slice(&pid.to_ne_bytes());
        user::copy_to_user(va, &buf).map_err(|_| "write cap header")
    }

    fn read_cap_hdr(va: u64) -> Result<(u32, i32), &'static str> {
        let mut buf = [0u8; 8];
        user::copy_from_user(&mut buf, va).map_err(|_| "read cap header")?;
        Ok((u32::from_ne_bytes(buf[0..4].try_into().unwrap()), i32::from_ne_bytes(buf[4..8].try_into().unwrap())))
    }

    fn write_cap_data(va: u64, data: &[[u32; 3]; 2]) -> Result<(), &'static str> {
        let mut buf = [0u8; 24];
        for (i, entry) in data.iter().enumerate() {
            for (j, word) in entry.iter().enumerate() {
                let off = i * 12 + j * 4;
                buf[off..off + 4].copy_from_slice(&word.to_ne_bytes());
            }
        }
        user::copy_to_user(va, &buf).map_err(|_| "write cap data")
    }

    fn read_cap_data(va: u64) -> Result<[[u32; 3]; 2], &'static str> {
        let mut buf = [0u8; 24];
        user::copy_from_user(&mut buf, va).map_err(|_| "read cap data")?;
        let mut out = [[0u32; 3]; 2];
        for (i, entry) in out.iter_mut().enumerate() {
            for (j, word) in entry.iter_mut().enumerate() {
                let off = i * 12 + j * 4;
                *word = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
            }
        }
        Ok(out)
    }

    const FULL_LO: u32 = 0xffff_ffff;
    const FULL_HI: u32 = 0x0000_01ff;
    const ROOT_DATA: [[u32; 3]; 2] = [[FULL_LO, FULL_LO, 0], [FULL_HI, FULL_HI, 0]];

    crate::ktest!(
        fn capget_versions_probe_pids_and_errors() {
            in_test_process(|pid| {
                let hdr_va = KTEST_USER_VA;
                let data_va = KTEST_USER_VA + 16;
                let hdr = reg(hdr_va);
                let data = reg(data_va);

                // Version 1 writes only 12 bytes (1 __user_cap_data_struct), leaving bytes 12..24 untouched.
                user::copy_to_user(data_va, &[0xa5u8; 24]).map_err(|_| "fill v1 sentinel")?;
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_1, 0)?;
                kassert_eq!(sys_capget(hdr, data), 0);
                kassert_eq!(read_cap_hdr(hdr_va)?, (general::_LINUX_CAPABILITY_VERSION_1, 0));
                kassert_eq!(read_cap_data(data_va)?, [[FULL_LO, FULL_LO, 0], [0xa5a5_a5a5; 3]]);

                // Version 2 and version 3 both write 24 bytes (64-bit root sets).
                for ver in [general::_LINUX_CAPABILITY_VERSION_2, general::_LINUX_CAPABILITY_VERSION_3] {
                    user::copy_to_user(data_va, &[0xa5u8; 24]).map_err(|_| "fill v2/v3 sentinel")?;
                    write_cap_hdr(hdr_va, ver, 0)?;
                    kassert_eq!(sys_capget(hdr, data), 0);
                    kassert_eq!(read_cap_hdr(hdr_va)?, (ver, 0));
                    kassert_eq!(read_cap_data(data_va)?, ROOT_DATA);
                }

                // Unknown version with non-NULL data writes VERSION_3 back and returns -EINVAL without touching data.
                let mut raw = [0u8; 24];
                for bad_ver in [0u32, 0xdead_beef] {
                    user::copy_to_user(data_va, &[0x5au8; 24]).map_err(|_| "fill bad-ver sentinel")?;
                    write_cap_hdr(hdr_va, bad_ver, 7)?;
                    kassert_eq!(sys_capget(hdr, data), neg_errno(errno::EINVAL));
                    kassert_eq!(read_cap_hdr(hdr_va)?, (general::_LINUX_CAPABILITY_VERSION_3, 7));
                    user::copy_from_user(&mut raw, data_va).map_err(|_| "read bad-ver data")?;
                    kassert_eq!(raw, [0x5au8; 24]);
                }

                // NULL data probe: unknown version writes VERSION_3 and returns 0 (ignoring pid);
                // valid version keeps header.version unchanged and returns 0.
                write_cap_hdr(hdr_va, 0, -123)?;
                kassert_eq!(sys_capget(hdr, reg(0)), 0);
                kassert_eq!(read_cap_hdr(hdr_va)?, (general::_LINUX_CAPABILITY_VERSION_3, -123));

                for ver in [general::_LINUX_CAPABILITY_VERSION_1, general::_LINUX_CAPABILITY_VERSION_3] {
                    write_cap_hdr(hdr_va, ver, -123)?;
                    kassert_eq!(sys_capget(hdr, reg(0)), 0);
                    kassert_eq!(read_cap_hdr(hdr_va)?, (ver, -123));
                }

                // pid variants: self, init (pid 1), another live process, sibling thread, negative, missing.
                for target in [0i32, pid as i32, 1] {
                    user::copy_to_user(data_va, &[0u8; 24]).map_err(|_| "zero data")?;
                    write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, target)?;
                    kassert_eq!(sys_capget(hdr, data), 0);
                    kassert_eq!(read_cap_data(data_va)?, ROOT_DATA);
                }

                // Another live process (nested test process querying outer pid).
                let outer_pid = pid as i32;
                in_test_process(move |_| {
                    let inner_hdr = KTEST_USER_VA;
                    let inner_data = KTEST_USER_VA + 16;
                    write_cap_hdr(inner_hdr, general::_LINUX_CAPABILITY_VERSION_3, outer_pid)?;
                    kassert_eq!(sys_capget(reg(inner_hdr), reg(inner_data)), 0);
                    kassert_eq!(read_cap_data(inner_data)?, ROOT_DATA);
                    Ok(())
                })??;

                // Sibling non-leader thread: found while live, -ESRCH once removed.
                let sibling = process::add_ktest_thread(&process::current_process())?;
                let sibling_tid = sibling.tid() as i32;
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, sibling_tid)?;
                let live_ret = sys_capget(hdr, data);
                process::remove_ktest_thread(&sibling);
                kassert_eq!(live_ret, 0);
                kassert_eq!(read_cap_data(data_va)?, ROOT_DATA);
                user::copy_to_user(data_va, &[0x3cu8; 24]).map_err(|_| "fill dead-tid sentinel")?;
                kassert_eq!(sys_capget(hdr, data), neg_errno(errno::ESRCH));
                user::copy_from_user(&mut raw, data_va).map_err(|_| "read dead-tid data")?;
                kassert_eq!(raw, [0x3cu8; 24]);

                // Negative pid -> -EINVAL (Linux v6.12 `if (pid < 0) return -EINVAL;`).
                for neg in [-1i32, i32::MIN] {
                    write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, neg)?;
                    kassert_eq!(sys_capget(hdr, data), neg_errno(errno::EINVAL));
                }

                // Nonexistent positive pid -> -ESRCH.
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, 999_999)?;
                kassert_eq!(sys_capget(hdr, data), neg_errno(errno::ESRCH));

                // Faulting pointers -> -EFAULT.
                kassert_eq!(sys_capget(reg(0), reg(0)), neg_errno(errno::EFAULT));
                kassert_eq!(sys_capget(reg(1), data), neg_errno(errno::EFAULT));
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, 0)?;
                kassert_eq!(sys_capget(hdr, reg(1)), neg_errno(errno::EFAULT));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn capset_same_set_drop_and_errors() {
            in_test_process(|pid| {
                let hdr_va = KTEST_USER_VA;
                let data_va = KTEST_USER_VA + 16;
                let hdr = reg(hdr_va);
                let data = reg(data_va);

                // Same set accepted for v2/v3 with pid 0 and self tid.
                write_cap_data(data_va, &ROOT_DATA)?;
                for ver in [general::_LINUX_CAPABILITY_VERSION_2, general::_LINUX_CAPABILITY_VERSION_3] {
                    for target in [0i32, pid as i32] {
                        write_cap_hdr(hdr_va, ver, target)?;
                        kassert_eq!(sys_capset(hdr, data), 0);
                    }
                }

                // Unused bits above CAP_LAST_CAP (bits 41..=63) are masked off as in Linux.
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, 0)?;
                write_cap_data(data_va, &[[FULL_LO, FULL_LO, 0], [0xffff_ffff, 0xffff_ffff, 0xffff_fe00]])?;
                kassert_eq!(sys_capset(hdr, data), 0);

                // Capability drops and bounded inheritable additions succeed; effective must remain a subset.
                let drops: [[[u32; 3]; 2]; 5] = [
                    [[FULL_LO & !(1 << general::CAP_NET_RAW), FULL_LO, 0], [FULL_HI, FULL_HI, 0]],
                    [[FULL_LO, FULL_LO, 0], [FULL_HI & !(1 << (general::CAP_CHECKPOINT_RESTORE - 32)), FULL_HI, 0]],
                    [[FULL_LO, FULL_LO & !1, 0], [FULL_HI, FULL_HI, 0]],
                    [[FULL_LO, FULL_LO, 1], [FULL_HI, FULL_HI, 0]],
                    [[FULL_LO, FULL_LO, 0], [FULL_HI, FULL_HI, 1 << (general::CAP_CHECKPOINT_RESTORE - 32)]],
                ];
                for (index, dropped) in drops.iter().enumerate() {
                    process::current_process()
                        .update_creds(|_| Ok((lumen_cred::Creds::root(), ())))
                        .map_err(|_| "reset fixture")?;
                    write_cap_data(data_va, dropped)?;
                    kassert_eq!(sys_capset(hdr, data), if index == 2 { neg_errno(errno::EPERM) } else { 0 });
                }
                process::current_process()
                    .update_creds(|_| Ok((lumen_cred::Creds::root(), ())))
                    .map_err(|_| "reset fixture")?;

                // Version 1 implicitly drops caps 32..=40.
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_1, 0)?;
                write_cap_data(data_va, &ROOT_DATA)?;
                kassert_eq!(sys_capset(hdr, data), 0);
                process::current_process()
                    .update_creds(|_| Ok((lumen_cred::Creds::root(), ())))
                    .map_err(|_| "reset fixture")?;

                // Targeting any pid other than 0 or self tid -> -EPERM (checked before data copy).
                for other in [1i32, -1, 999_999] {
                    write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, other)?;
                    kassert_eq!(sys_capset(hdr, reg(0)), neg_errno(errno::EPERM));
                }
                let sibling = process::add_ktest_thread(&process::current_process())?;
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, sibling.tid() as i32)?;
                let sib_ret = sys_capset(hdr, data);
                process::remove_ktest_thread(&sibling);
                kassert_eq!(sib_ret, neg_errno(errno::EPERM));

                // Non-leader thread: capset compares thread id, so own tid succeeds
                // while passing its process tgid returns -EPERM.
                let tgid = pid as i32;
                let worker = process::spawn_test_thread(move |tid| -> Result<(), &'static str> {
                    let tid = tid as i32;
                    kassert!(tid != tgid);
                    let thdr_va = KTEST_USER_VA + 64;
                    let tdata_va = KTEST_USER_VA + 80;
                    write_cap_data(tdata_va, &ROOT_DATA)?;
                    write_cap_hdr(thdr_va, general::_LINUX_CAPABILITY_VERSION_3, tid)?;
                    kassert_eq!(sys_capset(reg(thdr_va), reg(tdata_va)), 0);
                    write_cap_hdr(thdr_va, general::_LINUX_CAPABILITY_VERSION_3, tgid)?;
                    kassert_eq!(sys_capset(reg(thdr_va), reg(tdata_va)), neg_errno(errno::EPERM));
                    Ok(())
                })?;
                worker.join()??;

                // Bad header version writes VERSION_3 back and returns -EINVAL (even with NULL data).
                for datap in [data, reg(0)] {
                    write_cap_hdr(hdr_va, 0x1234_5678, 0)?;
                    kassert_eq!(sys_capset(hdr, datap), neg_errno(errno::EINVAL));
                    kassert_eq!(read_cap_hdr(hdr_va)?, (general::_LINUX_CAPABILITY_VERSION_3, 0));
                }

                // Faulting header or data pointers -> -EFAULT.
                kassert_eq!(sys_capset(reg(0), data), neg_errno(errno::EFAULT));
                kassert_eq!(sys_capset(reg(1), data), neg_errno(errno::EFAULT));
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_3, 0)?;
                kassert_eq!(sys_capset(hdr, reg(0)), neg_errno(errno::EFAULT));
                kassert_eq!(sys_capset(hdr, reg(1)), neg_errno(errno::EFAULT));
                write_cap_hdr(hdr_va, general::_LINUX_CAPABILITY_VERSION_1, 0)?;
                kassert_eq!(sys_capset(hdr, reg(0)), neg_errno(errno::EFAULT));
                Ok(())
            })?
        }
    );
}
