//! Wave A (#640): raw syscall ABI checks, with no wall-clock ceilings.
use crate::common::*;

const BAD: u64 = 1;
const MISSING: u64 = 0x7fff_ffff;
const SELF: &[u8] = b"/usr/local/bin/m8_post_m10\0";

const F_GETFD: u64 = 1;
const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
const SCHED_RESET_ON_FORK: u64 = 0x4000_0000;
const MEMBARRIER_CMD_QUERY: u64 = 0;
const MEMBARRIER_CMD_GLOBAL: u64 = 1;
const MEMBARRIER_CMD_GLOBAL_EXPEDITED: u64 = 2;
const MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED: u64 = 4;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED: u64 = 8;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: u64 = 16;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 32;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 64;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ: u64 = 128;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ: u64 = 256;
const MEMBARRIER_CMD_GET_REGISTRATIONS: u64 = 512;

fn call(nr: u64, a: u64, b: u64, c: u64) -> i64 {
    sys(nr, [a, b, c, 0, 0, 0])
}
fn ptr<T>(value: &mut T) -> u64 {
    value as *mut T as u64
}
fn getfd(fd: i32) -> i64 {
    call(SYS_FCNTL, fd as u64, F_GETFD, 0)
}
fn open(path: &[u8], flags: u64) -> Result<i32, Fail> {
    ok("open", call(SYS_OPEN, path.as_ptr() as u64, flags, 0o600)).map(|fd| fd as i32)
}
fn range(first: u64, last: u64, flags: u64) -> i64 {
    call(SYS_CLOSE_RANGE, first, last, flags)
}
fn clock(id: u64) -> Result<u64, Fail> {
    let mut ts = [0u64; 2];
    eq("clock", call(SYS_CLOCK_GETTIME, id, ts.as_mut_ptr() as u64, 0), 0)?;
    Ok(ts[0] * 1_000_000_000 + ts[1])
}
fn wall_time() -> R {
    let mut tv = [u64::MAX; 2];
    let mut tz = [i32::MAX; 2];
    let before = clock(0)?;
    eq("gettimeofday", call(SYS_GETTIMEOFDAY, tv.as_mut_ptr() as u64, tz.as_mut_ptr() as u64, 0), 0)?;
    let after = clock(0)?;
    let micros = tv[0] * 1_000_000 + tv[1];
    ensure("realtime bracket", before / 1000 <= micros && micros <= after / 1000, micros as i64)?;
    ensure("UTC timezone", tz == [0, 0], tz[0] as i64)?;
    eq("gettimeofday null", call(SYS_GETTIMEOFDAY, 0, 0, 0), 0)?;
    eq("timezone only", call(SYS_GETTIMEOFDAY, 0, tz.as_mut_ptr() as u64, 0), 0)?;
    eq("timeval only", call(SYS_GETTIMEOFDAY, tv.as_mut_ptr() as u64, 0, 0), 0)?;
    eq("bad tv", call(SYS_GETTIMEOFDAY, BAD, 0, 0), EFAULT)?;
    tv = [u64::MAX; 2];
    eq("bad tz after tv", call(SYS_GETTIMEOFDAY, tv.as_mut_ptr() as u64, BAD, 0), EFAULT)?;
    ensure("tv written before tz fault", tv[0] != u64::MAX && tv[1] < 1_000_000, tv[1] as i64)?;
    let mut seconds = u64::MAX;
    let before = clock(0)? / 1_000_000_000;
    let value = ok("time", call(SYS_TIME, ptr(&mut seconds), 0, 0))?;
    eq("time copy", seconds as i64, value)?;
    let null = ok("time null", call(SYS_TIME, 0, 0, 0))?;
    let after = clock(0)? / 1_000_000_000;
    ensure("time bracket", before <= seconds && seconds <= null as u64 && null as u64 <= after, value)?;
    eq("bad time pointer", call(SYS_TIME, BAD, 0, 0), EFAULT)
}
fn usage(who: u64) -> Result<[u64; 2], Fail> {
    let mut raw = [0u64; 18];
    eq("rusage", call(SYS_GETRUSAGE, who, raw.as_mut_ptr() as u64, 0), 0)?;
    Ok([raw[0] * 100 + raw[1] / 10_000, raw[2] * 100 + raw[3] / 10_000])
}
fn burn_cpu() -> R {
    let start = clock(2)?;
    while clock(2)? - start < 30_000_000 {
        for i in 0..100_000 {
            core::hint::black_box(i);
        }
    }
    Ok(())
}
fn times() -> R {
    burn_cpu()?;
    let mut previous = [0; 4];
    let mut previous_ret = 0;
    // Bracket all four values, including reaped child charges, in the same units.
    let child = ok("fork accounting", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        child_end(burn_cpu());
    }
    wait(child)?;
    for _ in 0..3 {
        let own = usage(0)?;
        let children = usage(u64::MAX)?;
        let boot = clock(1)? / 10_000_000;
        let mut tms = [u64::MAX; 4];
        let ret = ok("times", call(SYS_TIMES, tms.as_mut_ptr() as u64, 0, 0))? as u64;
        let boot_after = clock(1)? / 10_000_000;
        let own_after = usage(0)?;
        let child_after = usage(u64::MAX)?;
        for i in 0..2 {
            ensure("times own floor", own[i] <= tms[i] && tms[i] <= own_after[i], tms[i] as i64)?;
            ensure("times child counts", children[i] <= tms[i + 2] && tms[i + 2] <= child_after[i], tms[i + 2] as i64)?;
        }
        ensure("own CPU charged", tms[0] + tms[1] >= 2, tms[0] as i64)?;
        ensure("child CPU charged", tms[2] + tms[3] >= 2, tms[2] as i64)?;
        ensure("times boot bracket", boot <= ret && ret <= boot_after && ret >= previous_ret, ret as i64)?;
        ensure("times monotonic", tms.iter().zip(previous).all(|(n, p)| *n >= p), ret as i64)?;
        previous = tms;
        previous_ret = ret;
    }
    ensure("times null", call(SYS_TIMES, 0, 0, 0) >= previous_ret as i64, 0)?;
    eq("times bad pointer", call(SYS_TIMES, BAD, 0, 0), EFAULT)
}
fn scheduler() -> R {
    let mut priority = 0i32;
    let p = ptr(&mut priority);
    let self_pid = ok("getpid", sys(SYS_GETPID, [0; 6]))? as u64;
    eq("set nice", call(SYS_SETPRIORITY, 0, 0, 7), 0)?;
    for pid in [0, self_pid, 1u64 << 32 | self_pid] {
        eq("setscheduler OTHER", call(SYS_SCHED_SETSCHEDULER, pid, 0, p), 0)?;
        eq("setparam", call(SYS_SCHED_SETPARAM, pid, p, 0), 0)?;
        eq("getscheduler", call(SYS_SCHED_GETSCHEDULER, pid, 0, 0), 0)?;
        let mut value = -99i32;
        eq("getparam", call(SYS_SCHED_GETPARAM, pid, ptr(&mut value), 0), 0)?;
        eq("priority zero", value as i64, 0)?;
        let mut ts = [u64::MAX; 2];
        eq("rr interval", call(SYS_SCHED_RR_GET_INTERVAL, pid, ts.as_mut_ptr() as u64, 0), 0)?;
        ensure("ten ms slice", ts == [0, 10_000_000], ts[1] as i64)?;
    }
    eq("nice unchanged", call(SYS_GETPRIORITY, 0, 0, 0), 13)?;
    eq("reset on fork ignored", call(SYS_SCHED_SETSCHEDULER, 0, SCHED_RESET_ON_FORK, p), 0)?;
    eq("reset not reported", call(SYS_SCHED_GETSCHEDULER, 0, 0, 0), 0)?;
    eq("low policy bits", call(SYS_SCHED_SETSCHEDULER, 0, 1 << 32, p), 0)?;
    for policy in [0u64, 1, 2, 3, 5, 6, 7, 99, u64::MAX, SCHED_RESET_ON_FORK] {
        let rt = policy == 1 || policy == 2;
        let known = matches!(policy, 0 | 1 | 2 | 3 | 5 | 6 | 7);
        for (nr, realtime) in [(SYS_SCHED_GET_PRIORITY_MAX, 99), (SYS_SCHED_GET_PRIORITY_MIN, 1)] {
            let expected = if rt {
                realtime
            } else if known {
                0
            } else {
                EINVAL
            };
            eq("priority range", call(nr, policy, 0, 0), expected)?;
        }
    }
    for policy in [0, 1, 2, 3, 5, 6, 7, 99] {
        for pri in [-1i32, 0, 1, 99, 100] {
            priority = pri;
            let expected = if policy == 0 && pri == 0 {
                0
            } else if matches!(policy, 1 | 2) && (1..=99).contains(&pri) {
                EPERM
            } else {
                EINVAL
            };
            eq("policy priority validation", call(SYS_SCHED_SETSCHEDULER, 0, policy, ptr(&mut priority)), expected)?;
            eq(
                "setparam priority validation",
                call(SYS_SCHED_SETPARAM, 0, ptr(&mut priority), 0),
                if pri == 0 { 0 } else { EINVAL },
            )?;
        }
    }
    priority = 0;
    let p = ptr(&mut priority);
    eq("negative policy first", call(SYS_SCHED_SETSCHEDULER, MISSING, u64::MAX, BAD), EINVAL)?;
    eq("setscheduler null", call(SYS_SCHED_SETSCHEDULER, MISSING, 99, 0), EINVAL)?;
    eq("setscheduler negative pid", call(SYS_SCHED_SETSCHEDULER, u64::MAX, 0, BAD), EINVAL)?;
    eq("setscheduler copy before lookup", call(SYS_SCHED_SETSCHEDULER, MISSING, 0, BAD), EFAULT)?;
    eq("setscheduler lookup before policy", call(SYS_SCHED_SETSCHEDULER, MISSING, 99, p), ESRCH)?;
    eq("setscheduler bad pointer", call(SYS_SCHED_SETSCHEDULER, 0, 0, BAD), EFAULT)?;
    for nr in [SYS_SCHED_SETPARAM, SYS_SCHED_GETPARAM] {
        eq("param null before lookup", call(nr, MISSING, 0, 0), EINVAL)?;
        eq("param negative pid", call(nr, u64::MAX, BAD, 0), EINVAL)?;
        eq("param bad pointer", call(nr, 0, BAD, 0), EFAULT)?;
        eq("param missing", call(nr, MISSING, p, 0), ESRCH)?;
        eq("param order", call(nr, MISSING, BAD, 0), if nr == SYS_SCHED_SETPARAM { EFAULT } else { ESRCH })?;
    }
    eq("getscheduler negative", call(SYS_SCHED_GETSCHEDULER, u64::MAX, 0, 0), EINVAL)?;
    eq("getscheduler missing", call(SYS_SCHED_GETSCHEDULER, MISSING, 0, 0), ESRCH)?;
    eq("interval negative", call(SYS_SCHED_RR_GET_INTERVAL, u64::MAX, BAD, 0), EINVAL)?;
    eq("interval lookup before copy", call(SYS_SCHED_RR_GET_INTERVAL, MISSING, BAD, 0), ESRCH)?;
    eq("interval missing null", call(SYS_SCHED_RR_GET_INTERVAL, MISSING, 0, 0), ESRCH)?;
    for out in [0, BAD] {
        eq("interval fault", call(SYS_SCHED_RR_GET_INTERVAL, 0, out, 0), EFAULT)?;
    }
    let child = ok("fork zombie", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        exit_group(0);
    }
    let mut info = [0u64; 16];
    eq("waitid WNOWAIT", sys(SYS_WAITID, [P_PID, child as u64, info.as_mut_ptr() as u64, WEXITED | WNOWAIT, 0, 0]), 0)?;
    let zombie_result = call(SYS_SCHED_GETSCHEDULER, child as u64, 0, 0);
    wait(child)?;
    eq("zombie ESRCH", zombie_result, ESRCH)?;
    eq("restore nice", call(SYS_SETPRIORITY, 0, 0, 0), 0)
}
fn advice_sync() -> R {
    let [r, w] = pipe(0)?;
    for fd in [r, w] {
        eq("pipe advice before advice/length", sys(SYS_FADVISE64, [fd as u64, 0, u64::MAX, 99, 0, 0]), ESPIPE)?;
        eq("pipe syncfs", call(SYS_SYNCFS, fd as u64, 0, 0), 0)?;
    }
    eq("pipe readahead read end", call(SYS_READAHEAD, r as u64, 0, 1), EINVAL)?;
    eq("pipe readahead write before type", call(SYS_READAHEAD, w as u64, 0, 1), EBADF)?;
    close(r)?;
    close(w)?;
    for (path, flags, readable_file) in [
        (b"/tmp/post-m10\0".as_slice(), 0x42, true),
        (b"/proc/self/status\0", 0, true),
        (b"/tmp\0", 0, false),
        (b"/dev/pts\0", 0, false),
        (b"/dev/null\0", 0, false),
        (b"/dev/tty\0", 0, false),
        (b"/\0", 0, false),
        (b"/proc/self/ns/net\0", 0, true),
    ] {
        let fd = open(path, flags)?;
        for advice in 0..6 {
            eq("accepted advice", sys(SYS_FADVISE64, [fd as u64, u64::MAX, 0, advice, 0, 0]), 0)?;
            eq("advice low words", sys(SYS_FADVISE64, [fd as u64 | (1 << 32), 0, 0, advice | (1 << 32), 0, 0]), 0)?;
        }
        eq("bad advice", sys(SYS_FADVISE64, [fd as u64, 0, 0, 99, 0, 0]), EINVAL)?;
        eq("negative len", sys(SYS_FADVISE64, [fd as u64, 0, u64::MAX, 0, 0, 0]), EINVAL)?;
        eq("readahead type", call(SYS_READAHEAD, fd as u64, u64::MAX, 0), if readable_file { 0 } else { EINVAL })?;
        eq(
            "readahead fd low word",
            call(SYS_READAHEAD, fd as u64 | (1 << 32), 0, 0),
            if readable_file { 0 } else { EINVAL },
        )?;
        eq("readahead huge count", call(SYS_READAHEAD, fd as u64, 0, 1u64 << 63), EINVAL)?;
        eq("syncfs mounted or anonymous", call(SYS_SYNCFS, fd as u64, 0, 0), 0)?;
        close(fd)?;
    }
    // Current devfs has no block nodes; exercise virtio-blk when one is exposed.
    match open(b"/dev/vda\0", 0) {
        Ok(fd) => {
            eq("block readahead", call(SYS_READAHEAD, fd as u64, 0, 4096), 0)?;
            close(fd)?;
        }
        Err(f) if f.got == ENOENT => {}
        Err(f) => return Err(f),
    }
    let anon = ok("eventfd", call(SYS_EVENTFD2, 0, 0, 0))? as i32;
    let memfd = ok("memfd", call(SYS_MEMFD_CREATE, c"wave-a".as_ptr() as u64, 0, 0))? as i32;
    let socket = ok("socket", call(SYS_SOCKET, 1, 1, 0))? as i32;
    for fd in [anon, memfd, socket] {
        eq("anonymous advice", sys(SYS_FADVISE64, [fd as u64, 0, 0, 4, 0, 0]), 0)?;
        eq("anonymous syncfs", call(SYS_SYNCFS, fd as u64, 0, 0), 0)?;
        eq("anonymous readahead", call(SYS_READAHEAD, fd as u64, 0, 0), if fd == memfd { 0 } else { EINVAL })?;
        close(fd)?;
    }
    let path = open(b"/tmp/post-m10\0", 0x200000)?;
    for fd in [path, -1] {
        eq("bad or O_PATH advice first", sys(SYS_FADVISE64, [fd as u64, 0, u64::MAX, 99, 0, 0]), EBADF)?;
        eq("bad or O_PATH readahead", call(SYS_READAHEAD, fd as u64, 0, 1u64 << 63), EBADF)?;
        eq("bad or O_PATH syncfs", call(SYS_SYNCFS, fd as u64, 0, 0), EBADF)?;
    }
    close(path)?;
    let write = open(b"/tmp/post-m10\0", 1)?;
    eq("write-only readahead", call(SYS_READAHEAD, write as u64, 0, 0), EBADF)?;
    eq("write-only advice", sys(SYS_FADVISE64, [write as u64, 0, 0, 0, 0, 0]), 0)?;
    close(write)
}
fn membarrier() -> R {
    eq("query", call(SYS_MEMBARRIER, MEMBARRIER_CMD_QUERY, 0, u64::MAX), 0x18)?;
    eq("unregistered", call(SYS_MEMBARRIER, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0), EPERM)?;
    for cmd in [
        MEMBARRIER_CMD_QUERY,
        MEMBARRIER_CMD_PRIVATE_EXPEDITED,
        MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
        MEMBARRIER_CMD_GLOBAL,
    ] {
        eq("flags first", call(SYS_MEMBARRIER, cmd, 1, 0), EINVAL)?;
    }
    for cmd in [
        MEMBARRIER_CMD_GLOBAL,
        MEMBARRIER_CMD_GLOBAL_EXPEDITED,
        MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED,
        MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
        MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
        MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ,
        MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ,
        MEMBARRIER_CMD_GET_REGISTRATIONS,
        MEMBARRIER_CMD_PRIVATE_EXPEDITED | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
        u64::MAX,
    ] {
        eq("unsupported command", call(SYS_MEMBARRIER, cmd, 0, 0), EINVAL)?;
    }
    eq(
        "register low words",
        call(SYS_MEMBARRIER, (1 << 32) | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 1 << 32, u64::MAX),
        0,
    )?;
    eq("register idempotent", call(SYS_MEMBARRIER, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0), 0)?;
    eq("private expedited", call(SYS_MEMBARRIER, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0), 0)?;
    let child = ok("fork registered", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        child_end(eq("fork inherits registration", call(SYS_MEMBARRIER, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0), 0));
    }
    wait(child)
}
fn boundaries() -> R {
    eq("bad flags", range(0, u32::MAX as u64, 1), EINVAL)?;
    eq("inverted range", range(8, 7, 0), EINVAL)?;
    eq("raw comparison before clamp", range(u32::MAX as u64, u32::MAX as u64 - 1, 0), EINVAL)?;
    eq("past table", range(u32::MAX as u64, u32::MAX as u64, 0), 0)?;
    let fd = open(b"/dev/null\0", 0)?;
    for target in 100..104 {
        eq("dup boundary", call(SYS_DUP2, fd as u64, target, 0), target as i64)?;
    }
    eq("inclusive low words", range((1 << 32) | 101, (1 << 32) | 102, 1 << 32), 0)?;
    eq("first minus one", getfd(100), 0)?;
    eq("first closed", getfd(101), EBADF)?;
    eq("last closed", getfd(102), EBADF)?;
    eq("last plus one", getfd(103), 0)?;
    close(100)?;
    close(103)?;
    close(fd)?;
    let [r, w] = pipe(0)?;
    eq("close write end", range(w as u64, w as u64, 0), 0)?;
    let mut byte = 0u8;
    eq("pipe EOF", call(SYS_READ, r as u64, ptr(&mut byte), 1), 0)?;
    close(r)?;
    let child = ok("fork closefrom", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        child_end((|| {
            let extra = open(b"/dev/null\0", 0)?;
            eq("closefrom", range(3, u32::MAX as u64, 0), 0)?;
            eq("closefrom removed", getfd(extra), EBADF)?;
            for fd in 0..3 {
                eq("stdio retained", getfd(fd), 0)?;
            }
            Ok(())
        })());
    }
    wait(child)
}
fn exec_reset() -> R {
    let child = ok("fork exec", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        child_end((|| {
            eq("register before exec", call(SYS_MEMBARRIER, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0), 0)?;
            let fd = open(b"/dev/null\0", 0)?;
            for target in [100, 101, 102] {
                eq("dup exec", call(SYS_DUP2, fd as u64, target, 0), target as i64)?;
            }
            eq("CLOEXEC unshared", range(101, 101, 6), 0)?;
            eq("marked still open", getfd(101), 1)?;
            eq("outside still clear", getfd(100), 0)?;
            eq("after range clear", getfd(102), 0)?;
            let args = [SELF.as_ptr(), c"post-m10-image".as_ptr().cast(), core::ptr::null()];
            let env = [core::ptr::null::<u8>()];
            eq("exec image", call(SYS_EXECVE, SELF.as_ptr() as u64, args.as_ptr() as u64, env.as_ptr() as u64), 0)
        })());
    }
    wait(child)
}
pub fn image() -> i32 {
    run_checks(&[("exec-clears-registration-and-cloexec", &|| {
        eq("exec clears registration", call(SYS_MEMBARRIER, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0), EPERM)?;
        eq("exec closes marked", getfd(101), EBADF)?;
        eq("exec keeps lower", getfd(100), 0)?;
        eq("exec keeps upper", getfd(102), 0)
    })])
}

/// # Safety
/// `stack` ends a disjoint writable stack kept alive through wait4. The child
/// callback exits without returning. CLONE_VM shares the whole address space:
/// the parent retains the stack and does not access it until wait4 completes;
/// the child only accesses its own stack, immutable program data and kernel FDs.
#[unsafe(naked)]
unsafe extern "C" fn clone_files(stack: u64, fd: u64, flags: u64) -> i64 {
    core::arch::naked_asm!(
        "and rdi, -16", "sub rdi, 16", "mov [rdi], rsi", "mov [rdi+8], rdx",
        "mov rsi, rdi", "mov edi, 0x511", // CLONE_VM | CLONE_FILES | SIGCHLD
        "xor edx, edx", "xor r10d, r10d", "xor r8d, r8d", "mov eax, 56", "syscall",
        "test rax, rax", "jnz 2f", "mov rdi, [rsp]", "mov rsi, [rsp+8]",
        "call {child}", "ud2", "2: ret", child = sym files_child,
    );
}
extern "C" fn files_child(fd: u64, flags: u64) -> ! {
    child_end((|| {
        eq("CLONE_VM shares registration", call(SYS_MEMBARRIER, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0), 0)?;
        eq("shared UNSHARE", range(fd, fd, flags), 0)?;
        eq("child range effect", getfd(fd as i32), if flags & 4 != 0 { 1 } else { EBADF })?;
        eq("child neighbor retained", getfd(fd as i32 + 1), 0)
    })())
}
fn unshare() -> R {
    eq("register before CLONE_VM", call(SYS_MEMBARRIER, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0), 0)?;
    for flags in [2, 6] {
        let [r, w] = pipe(0)?;
        let fd = open(b"/dev/null\0", 0)?;
        eq("neighbor", call(SYS_DUP2, fd as u64, w as u64 + 1, 0), w as i64 + 1)?;
        let mut stack = [0u8; 32 * 1024];
        // SAFETY: the child has a disjoint stack and wait4 retains it through exit.
        let child = ok("clone shared files", unsafe {
            clone_files(stack.as_mut_ptr() as u64 + stack.len() as u64, w as u64, flags)
        })?;
        wait(child)?;
        eq("parent fd untouched", getfd(w), 0)?;
        let mut byte = 0x5au8;
        eq("parent write end alive", call(SYS_WRITE, w as u64, ptr(&mut byte), 1), 1)?;
        byte = 0;
        eq("parent pipe data", call(SYS_READ, r as u64, ptr(&mut byte), 1), 1)?;
        eq("parent pipe byte", byte as i64, 0x5a)?;
        close(r)?;
        close(w)?;
        close(fd)?;
    }
    Ok(())
}
pub fn run() -> i32 {
    run_checks(&[
        ("wall-time", &wall_time),
        ("times", &times),
        ("scheduler-policy", &scheduler),
        ("advice-syncfs", &advice_sync),
        ("membarrier", &membarrier),
        ("close-range-boundaries", &boundaries),
        ("close-range-unshare", &unshare),
        ("exec-reset", &exec_reset),
    ])
}
