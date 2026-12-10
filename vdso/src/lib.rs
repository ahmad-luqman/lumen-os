//! Linux x86-64 vDSO exports. Unsupported operations retain the syscall ABI.
#![no_std]

use core::arch::{asm, global_asm};
use lumen_time::vvar::{CLOCK_OK, GETCPU_RDPID, GETCPU_RDTSCP, realtime};
use lumen_time::{Clock, VvarData};

global_asm!(
    ".weak clock_gettime",
    ".set clock_gettime, __vdso_clock_gettime",
    ".weak gettimeofday",
    ".set gettimeofday, __vdso_gettimeofday",
    ".weak time",
    ".set time, __vdso_time",
    ".weak getcpu",
    ".set getcpu, __vdso_getcpu",
    ".weak clock_getres",
    ".set clock_getres, __vdso_clock_getres",
);

#[repr(C)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}
#[repr(C)]
pub struct Timeval {
    pub sec: i64,
    pub usec: i64,
}

#[inline(always)]
fn vvar() -> &'static VvarData {
    let ptr: *const VvarData;
    // SAFETY: the linker resolves __vvar to the kernel's permanent read-only
    // data page, immediately below this image; it contains initialized atomics.
    unsafe {
        asm!("lea {}, [rip + __vvar]", out(reg) ptr, options(pure, nomem, nostack));
        &*ptr
    }
}

#[inline(always)]
fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: RDTSC is enabled for user mode. LFENCE orders the sample after
    // the seqlock loads; omitting nomem preserves compiler ordering too.
    unsafe {
        asm!("lfence", "rdtsc", out("eax") lo, out("edx") hi, options(nostack));
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

#[inline(always)]
fn syscall(nr: u64, a: u64, b: u64, c: u64) -> i64 {
    let result: i64;
    // SAFETY: arguments are forwarded unchanged using the Linux syscall ABI;
    // the kernel validates them. RCX and R11 are clobbered by SYSCALL.
    unsafe {
        asm!("syscall", inlateout("rax") nr => result, in("rdi") a,
             in("rsi") b, in("rdx") c, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}

#[inline(always)]
fn clock(realtime_clock: bool) -> Option<(u64, u64)> {
    let (value, ticks) = vvar().read(rdtsc);
    if value.flags & CLOCK_OK == 0 {
        return None;
    }
    let ns = Clock::new(value.tsc_hz)?.ns(ticks);
    Some(if realtime_clock {
        realtime(ns, value.realtime_sec, value.realtime_mono_ns)
    } else {
        (ns / 1_000_000_000, ns % 1_000_000_000)
    })
}

#[inline(always)]
fn served(id: i32) -> bool {
    matches!(id, 0 | 1 | 4 | 5 | 6 | 7)
}

/// Read a supported clock, or forward the same arguments to Linux.
/// # Safety
/// `out` must be writable for a timespec; a bad user pointer faults.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vdso_clock_gettime(id: i32, out: *mut Timespec) -> i32 {
    if served(id)
        && let Some((sec, nsec)) = clock(matches!(id, 0 | 5))
    {
        // SAFETY: the caller supplies writable user storage, as required by the ABI.
        unsafe {
            out.write(Timespec { sec: sec as i64, nsec: nsec as i64 });
        }
        return 0;
    }
    syscall(228, id as u64, out as u64, 0) as i32
}

/// Read realtime to microsecond precision, forwarding timezone requests.
/// # Safety
/// Non-null `out` must be writable for a timeval.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vdso_gettimeofday(out: *mut Timeval, tz: *mut u8) -> i32 {
    if tz.is_null()
        && let Some((sec, nsec)) = clock(true)
    {
        if !out.is_null() {
            // SAFETY: a non-null output is writable by the caller's ABI contract.
            unsafe {
                out.write(Timeval { sec: sec as i64, usec: (nsec / 1000) as i64 });
            }
        }
        return 0;
    }
    syscall(96, out as u64, tz as u64, 0) as i32
}

/// Return realtime seconds, optionally storing the same value.
/// # Safety
/// Non-null `out` must be writable for an i64.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vdso_time(out: *mut i64) -> i64 {
    if let Some((sec, _)) = clock(true) {
        if !out.is_null() {
            // SAFETY: a non-null output is writable by the caller's ABI contract.
            unsafe {
                out.write(sec as i64);
            }
        }
        return sec as i64;
    }
    syscall(201, out as u64, 0, 0)
}

/// Return the supported clocks' nanosecond resolution.
/// # Safety
/// Non-null `out` must be writable for a timespec.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vdso_clock_getres(id: i32, out: *mut Timespec) -> i32 {
    if served(id) && clock(false).is_some() {
        if !out.is_null() {
            // SAFETY: a non-null output is writable by the caller's ABI contract.
            unsafe {
                out.write(Timespec { sec: 0, nsec: 1 });
            }
        }
        return 0;
    }
    syscall(229, id as u64, out as u64, 0) as i32
}

/// Return this CPU's TSC_AUX index and NUMA node zero.
/// # Safety
/// Each non-null output must be writable for a u32.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vdso_getcpu(cpu: *mut u32, node: *mut u32, cache: *mut u8) -> i32 {
    let (value, _) = vvar().read(|| 0);
    let index: u32;
    if value.flags & GETCPU_RDPID != 0 {
        let aux: u64;
        // SAFETY: the kernel publishes RDPID only if all CPUs support it.
        unsafe {
            asm!("rdpid {}", out(reg) aux, options(nostack));
        }
        index = aux as u32;
    } else if value.flags & GETCPU_RDTSCP != 0 {
        // SAFETY: the kernel publishes RDTSCP only if all CPUs support it.
        unsafe {
            asm!("lfence", "rdtscp", out("eax") _, out("edx") _, out("ecx") index, options(nostack));
        }
    } else {
        return syscall(309, cpu as u64, node as u64, cache as u64) as i32;
    }
    // SAFETY: each non-null output is writable by the caller's ABI contract.
    unsafe {
        if !cpu.is_null() {
            cpu.write(index);
        }
        if !node.is_null() {
            node.write(0);
        }
    }
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // No reachable path panics; the link and image audit reject calls out.
    loop {
        core::hint::spin_loop();
    }
}
