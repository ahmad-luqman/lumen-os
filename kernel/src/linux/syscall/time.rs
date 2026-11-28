//! Shared Linux timespec copies and restart constants for blocking syscalls.

use super::{copy_pod_from_user, copy_pod_to_user};
use crate::linux::{errno, general, process};
use crate::sched;
use crate::user::CopyError;

/// Positive restart errno for calls that restart only without a handler.
pub(super) const ERESTARTNOHAND: u32 = lumen_signal::restart::RestartCode::NoHand as u32;
/// Nanoseconds per second.
pub(super) const NS_PER_SEC: u64 = 1_000_000_000;

/// Linux x86-64 timespec, with every bit initialized and no padding.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct RawTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

const _: () = {
    assert!(size_of::<RawTimespec>() == size_of::<general::timespec>());
    assert!(core::mem::offset_of!(RawTimespec, tv_sec) == core::mem::offset_of!(general::timespec, tv_sec));
    assert!(core::mem::offset_of!(RawTimespec, tv_nsec) == core::mem::offset_of!(general::timespec, tv_nsec));
};

/// Copy and validate a non-null timespec, saturating nanosecond overflow.
pub(super) fn read_timespec(addr: u64) -> Result<u64, u32> {
    // SAFETY: RawTimespec is two i64s; every bit pattern is valid.
    let ts = unsafe { copy_pod_from_user::<RawTimespec>(addr) }.map_err(CopyError::to_errno)?;
    if ts.tv_sec < 0 || !(0..NS_PER_SEC as i64).contains(&ts.tv_nsec) {
        return Err(errno::EINVAL);
    }
    Ok((ts.tv_sec as u64).saturating_mul(NS_PER_SEC).saturating_add(ts.tv_nsec as u64))
}

/// Write a normalized timespec containing exactly the supplied nanoseconds.
pub(super) fn write_timespec(addr: u64, ns: u64) -> Result<(), u32> {
    let ts = RawTimespec { tv_sec: (ns / NS_PER_SEC) as i64, tv_nsec: (ns % NS_PER_SEC) as i64 };
    // SAFETY: RawTimespec is initialized and has no padding.
    unsafe { copy_pod_to_user(addr, &ts) }.map_err(CopyError::to_errno)
}

/// Convert `[user_ticks, sys_ticks]` (at [`crate::time::TICK_HZ`] = 1000 Hz)
/// into `(tv_sec, tv_nsec)`.
pub(super) fn ticks_to_sec_nsec(ticks: [u64; 2]) -> (u64, u64) {
    const _: () = assert!(crate::time::TICK_HZ == 1_000);
    let total = ticks[0].saturating_add(ticks[1]);
    (total / crate::time::TICK_HZ, (total % crate::time::TICK_HZ) * (NS_PER_SEC / crate::time::TICK_HZ))
}

/// Read the clock IDs of Linux v6.12 `kernel/time/posix-cpu-timers.c`
/// (`CLOCK_PROCESS_CPUTIME_ID` and `CLOCK_THREAD_CPUTIME_ID`), at tick
/// granularity (`crate::time::TICK_HZ`).
pub(super) fn cpu_clock_sec_nsec(clockid: u32) -> Option<(u64, u64)> {
    let ticks = match clockid {
        general::CLOCK_PROCESS_CPUTIME_ID => process::process_time(process::current_process().pid()),
        general::CLOCK_THREAD_CPUTIME_ID => sched::current().map(|t| t.cpu_time()).unwrap_or([0, 0]),
        _ => return None,
    };
    Some(ticks_to_sec_nsec(ticks))
}

#[cfg(feature = "ktest")]
crate::ktest!(
    fn cpu_clock_ticks_arithmetic_and_syscalls() {
        use super::{neg_errno, proc};
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, Ordering};

        // Exact arithmetic over made-up tick counts (`TICK_HZ` = 1000 -> 1 ms per tick).
        kassert_eq!(ticks_to_sec_nsec([0, 0]), (0, 0));
        kassert_eq!(ticks_to_sec_nsec([1, 0]), (0, 1_000_000));
        kassert_eq!(ticks_to_sec_nsec([0, 999]), (0, 999_000_000));
        kassert_eq!(ticks_to_sec_nsec([500, 500]), (1, 0));
        kassert_eq!(ticks_to_sec_nsec([1234, 5678]), (6, 912_000_000));
        kassert_eq!(ticks_to_sec_nsec([u64::MAX, 10]), (u64::MAX / 1_000, (u64::MAX % 1_000) * 1_000_000));

        process::in_test_process(|_| {
            let va = process::KTEST_USER_VA;
            let read_clk = |clk: u32| -> Result<u64, &'static str> {
                kassert_eq!(proc::sys_clock_gettime(u64::from(clk), va), 0);
                // SAFETY: RawTimespec is two i64s; every bit pattern is valid.
                let ts = unsafe { copy_pod_from_user::<RawTimespec>(va) }.map_err(|_| "read timespec")?;
                kassert!(ts.tv_sec >= 0);
                kassert!((0..NS_PER_SEC as i64).contains(&ts.tv_nsec));
                kassert_eq!(ts.tv_nsec % 1_000_000, 0);
                Ok((ts.tv_sec as u64) * NS_PER_SEC + (ts.tv_nsec as u64))
            };
            for clk in [general::CLOCK_PROCESS_CPUTIME_ID, general::CLOCK_THREAD_CPUTIME_ID] {
                let _ = read_clk(clk)?;
                kassert_eq!(proc::sys_clock_gettime(u64::from(clk), 1), neg_errno(errno::EFAULT));
            }
            // Unknown clockid still fails EINVAL before touching tp.
            kassert_eq!(proc::sys_clock_gettime(u64::from(general::CLOCK_TAI), 1), neg_errno(errno::EINVAL));

            // Run a second thread until it accrues >= 1 CPU tick, retire it into the
            // process's exited-thread total, and verify CLOCK_PROCESS_CPUTIME_ID >=
            // CLOCK_THREAD_CPUTIME_ID + exited_ticks (kills returning thread clock for
            // process and dropping exited threads' ticks).
            let other = process::add_ktest_thread(&process::current_process())?;
            let bound = Arc::clone(&other);
            let done = Arc::new(AtomicBool::new(false));
            let queue = Arc::new(sched::WaitQueue::new());
            let (end, wait) = (Arc::clone(&done), Arc::clone(&queue));
            let handle = match sched::spawn("cputime-worker", move || {
                bound.bind_kernel_thread(&sched::current().unwrap());
                while sched::current().unwrap().cpu_time()[1] == 0 {
                    core::hint::spin_loop();
                }
                wait.wait_until(|| end.load(Ordering::Acquire));
            }) {
                Ok(handle) => handle,
                Err(_) => {
                    process::remove_ktest_thread(&other);
                    return Err("spawn cputime worker");
                }
            };
            let waited =
                sched::yield_until_blocked(core::iter::once(&handle), Some(crate::time::now_ns() + 10_000_000_000));
            let exited_ticks = {
                let _irq = crate::arch::irq::push_off();
                let t = handle.thread().cpu_time();
                process::remove_ktest_thread(&other);
                t[0].saturating_add(t[1])
            };
            done.store(true, Ordering::Release);
            queue.wake_all();
            handle.join();
            kassert!(waited);
            kassert!(exited_ticks > 0);
            let exited_ns = exited_ticks * (NS_PER_SEC / crate::time::TICK_HZ);
            // Read thread clock BEFORE process clock so any tick landing between calls
            // can only increase `proc_ns`, never cause a false failure on a busy host.
            let thr_ns = read_clk(general::CLOCK_THREAD_CPUTIME_ID)?;
            let proc_ns = read_clk(general::CLOCK_PROCESS_CPUTIME_ID)?;
            kassert!(proc_ns >= thr_ns + exited_ns);
            // Under interrupts off, verify exact inclusion with no concurrent tick skew.
            {
                let _irq = crate::arch::irq::push_off();
                let (ps, pn) = cpu_clock_sec_nsec(general::CLOCK_PROCESS_CPUTIME_ID).ok_or("proc clock")?;
                let (ts, tn) = cpu_clock_sec_nsec(general::CLOCK_THREAD_CPUTIME_ID).ok_or("thr clock")?;
                kassert!(ps * NS_PER_SEC + pn >= ts * NS_PER_SEC + tn + exited_ns);
            }
            Ok(())
        })?
    }
);
