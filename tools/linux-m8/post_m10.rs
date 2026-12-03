//! Wave A (#640): raw syscall ABI checks, with no wall-clock ceilings.
use crate::common::{self, R, ensure, eq, ok, sys};

const BAD: u64 = 1;
const MISSING: u64 = 0x7fff_ffff;
const SELF: &[u8] = b"/usr/local/bin/m8_post_m10\0";

fn call(nr: u64, a: u64, b: u64, c: u64) -> i64 {
    sys(nr, [a, b, c, 0, 0, 0])
}
fn ptr<T>(value: &mut T) -> u64 {
    value as *mut T as u64
}
fn getfd(fd: i64) -> i64 {
    call(72, fd as u64, 1, 0)
}
fn close(fd: i64) -> R {
    eq("close", call(3, fd as u64, 0, 0), 0)
}
fn open(path: &[u8], flags: u64) -> Result<i64, common::Fail> {
    ok("open", call(2, path.as_ptr() as u64, flags, 0o600))
}
fn range(first: u64, last: u64, flags: u64) -> i64 {
    call(436, first, last, flags)
}
fn wait(pid: i64) -> R {
    let mut status = -1i32;
    eq("wait", call(61, pid as u64, ptr(&mut status), 0), pid)?;
    eq("child status", status as i64, 0)
}
fn child_end(result: R) -> ! {
    if let Err(f) = result {
        say!("FAIL child: {} (got {})", f.what, f.got);
        common::exit_group(1);
    }
    common::exit_group(0)
}
fn clock(id: u64) -> Result<u64, common::Fail> {
    let mut ts = [0u64; 2];
    eq("clock", call(228, id, ts.as_mut_ptr() as u64, 0), 0)?;
    Ok(ts[0] * 1_000_000_000 + ts[1])
}
fn wall_time() -> R {
    let mut tv = [u64::MAX; 2];
    let mut tz = [i32::MAX; 2];
    let before = clock(0)?;
    eq("gettimeofday", call(96, tv.as_mut_ptr() as u64, tz.as_mut_ptr() as u64, 0), 0)?;
    let after = clock(0)?;
    let micros = tv[0] * 1_000_000 + tv[1];
    ensure("realtime bracket", before / 1000 <= micros && micros <= after / 1000, micros as i64)?;
    ensure("UTC timezone", tz == [0, 0], tz[0] as i64)?;
    eq("gettimeofday null", call(96, 0, 0, 0), 0)?;
    eq("timezone only", call(96, 0, tz.as_mut_ptr() as u64, 0), 0)?;
    eq("timeval only", call(96, tv.as_mut_ptr() as u64, 0, 0), 0)?;
    eq("bad tv", call(96, BAD, 0, 0), -14)?;
    tv = [u64::MAX; 2];
    eq("bad tz after tv", call(96, tv.as_mut_ptr() as u64, BAD, 0), -14)?;
    ensure("tv written before tz fault", tv[0] != u64::MAX && tv[1] < 1_000_000, tv[1] as i64)?;
    let mut seconds = u64::MAX;
    let before = clock(0)? / 1_000_000_000;
    let value = ok("time", call(201, ptr(&mut seconds), 0, 0))?;
    eq("time copy", seconds as i64, value)?;
    let null = ok("time null", call(201, 0, 0, 0))?;
    let after = clock(0)? / 1_000_000_000;
    ensure("time bracket", before <= seconds && seconds <= null as u64 && null as u64 <= after, value)?;
    eq("bad time pointer", call(201, BAD, 0, 0), -14)
}
fn usage(who: u64) -> Result<[u64; 2], common::Fail> {
    let mut raw = [0u64; 18];
    eq("rusage", call(98, who, raw.as_mut_ptr() as u64, 0), 0)?;
    Ok([raw[0] * 100 + raw[1] / 10_000, raw[2] * 100 + raw[3] / 10_000])
}
fn times() -> R {
    let start = clock(2)?;
    while clock(2)? - start < 30_000_000 {
        for i in 0..100_000 {
            core::hint::black_box(i);
        }
    }
    let mut previous = [0; 4];
    let mut previous_ret = 0;
    // Bracket all four values, including reaped child charges, in the same units.
    let child = ok("fork accounting", sys(57, [0; 6]))?;
    if child == 0 {
        let result = (|| {
            let start = clock(2)?;
            while clock(2)? - start < 30_000_000 {
                for i in 0..100_000 {
                    core::hint::black_box(i);
                }
            }
            Ok(())
        })();
        child_end(result);
    }
    wait(child)?;
    for _ in 0..3 {
        let own = usage(0)?;
        let children = usage(u64::MAX)?;
        let boot = clock(1)? / 10_000_000;
        let mut tms = [u64::MAX; 4];
        let ret = ok("times", call(100, tms.as_mut_ptr() as u64, 0, 0))? as u64;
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
    ensure("times null", call(100, 0, 0, 0) >= previous_ret as i64, 0)?;
    eq("times bad pointer", call(100, BAD, 0, 0), -14)
}
fn scheduler() -> R {
    let mut priority = 0i32;
    let p = ptr(&mut priority);
    let self_pid = ok("getpid", sys(39, [0; 6]))? as u64;
    eq("set nice", call(141, 0, 0, 7), 0)?;
    for pid in [0, self_pid, 1u64 << 32 | self_pid] {
        eq("setscheduler OTHER", call(144, pid, 0, p), 0)?;
        eq("setparam", call(142, pid, p, 0), 0)?;
        eq("getscheduler", call(145, pid, 0, 0), 0)?;
        let mut value = -99i32;
        eq("getparam", call(143, pid, ptr(&mut value), 0), 0)?;
        eq("priority zero", value as i64, 0)?;
        let mut ts = [u64::MAX; 2];
        eq("rr interval", call(148, pid, ts.as_mut_ptr() as u64, 0), 0)?;
        ensure("ten ms slice", ts == [0, 10_000_000], ts[1] as i64)?;
    }
    eq("nice unchanged", call(140, 0, 0, 0), 13)?;
    eq("reset on fork ignored", call(144, 0, 0x4000_0000, p), 0)?;
    eq("reset not reported", call(145, 0, 0, 0), 0)?;
    eq("low policy bits", call(144, 0, 1 << 32, p), 0)?;
    for policy in [0u64, 1, 2, 3, 5, 6, 7, 99, u64::MAX, 0x4000_0000] {
        let rt = policy == 1 || policy == 2;
        let known = matches!(policy, 0 | 1 | 2 | 3 | 5 | 6 | 7);
        eq(
            "priority max",
            call(146, policy, 0, 0),
            if rt {
                99
            } else if known {
                0
            } else {
                -22
            },
        )?;
        eq(
            "priority min",
            call(147, policy, 0, 0),
            if rt {
                1
            } else if known {
                0
            } else {
                -22
            },
        )?;
    }
    for policy in [0, 1, 2, 3, 5, 6, 7, 99] {
        for pri in [-1i32, 0, 1, 99, 100] {
            priority = pri;
            let expected = if policy == 0 && pri == 0 {
                0
            } else if matches!(policy, 1 | 2) && (1..=99).contains(&pri) {
                -1
            } else {
                -22
            };
            eq("policy priority validation", call(144, 0, policy, ptr(&mut priority)), expected)?;
            eq("setparam priority validation", call(142, 0, ptr(&mut priority), 0), if pri == 0 { 0 } else { -22 })?;
        }
    }
    priority = 0;
    let p = ptr(&mut priority);
    eq("negative policy first", call(144, MISSING, u64::MAX, BAD), -22)?;
    eq("setscheduler null", call(144, MISSING, 99, 0), -22)?;
    eq("setscheduler negative pid", call(144, u64::MAX, 0, BAD), -22)?;
    eq("setscheduler copy before lookup", call(144, MISSING, 0, BAD), -14)?;
    eq("setscheduler lookup before policy", call(144, MISSING, 99, p), -3)?;
    eq("setscheduler bad pointer", call(144, 0, 0, BAD), -14)?;
    for nr in [142, 143] {
        eq("param null before lookup", call(nr, MISSING, 0, 0), -22)?;
        eq("param negative pid", call(nr, u64::MAX, BAD, 0), -22)?;
        eq("param bad pointer", call(nr, 0, BAD, 0), -14)?;
        eq("param missing", call(nr, MISSING, p, 0), -3)?;
        eq("param order", call(nr, MISSING, BAD, 0), if nr == 142 { -14 } else { -3 })?;
    }
    eq("getscheduler negative", call(145, u64::MAX, 0, 0), -22)?;
    eq("getscheduler missing", call(145, MISSING, 0, 0), -3)?;
    eq("interval negative", call(148, u64::MAX, BAD, 0), -22)?;
    eq("interval lookup before copy", call(148, MISSING, BAD, 0), -3)?;
    eq("interval missing null", call(148, MISSING, 0, 0), -3)?;
    for out in [0, BAD] {
        eq("interval fault", call(148, 0, out, 0), -14)?;
    }
    let child = ok("fork zombie", sys(57, [0; 6]))?;
    if child == 0 {
        common::exit_group(0);
    }
    let mut info = [0u64; 16];
    eq("waitid WNOWAIT", sys(247, [1, child as u64, info.as_mut_ptr() as u64, 4 | 0x1000000, 0, 0]), 0)?;
    let zombie_result = call(145, child as u64, 0, 0);
    wait(child)?;
    eq("zombie ESRCH", zombie_result, -3)?;
    eq("restore nice", call(141, 0, 0, 0), 0)
}
fn advice_sync() -> R {
    let [r, w] = common::pipe(0)?;
    for fd in [r, w] {
        eq("pipe advice before advice/length", sys(221, [fd as u64, 0, u64::MAX, 99, 0, 0]), -29)?;
        eq("pipe syncfs", call(306, fd as u64, 0, 0), 0)?;
    }
    eq("pipe readahead read end", call(187, r as u64, 0, 1), -22)?;
    eq("pipe readahead write before type", call(187, w as u64, 0, 1), -9)?;
    close(r as i64)?;
    close(w as i64)?;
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
            eq("accepted advice", sys(221, [fd as u64, u64::MAX, 0, advice, 0, 0]), 0)?;
        }
        eq("bad advice", sys(221, [fd as u64, 0, 0, 99, 0, 0]), -22)?;
        eq("negative len", sys(221, [fd as u64, 0, u64::MAX, 0, 0, 0]), -22)?;
        eq("readahead type", call(187, fd as u64, u64::MAX, 0), if readable_file { 0 } else { -22 })?;
        eq("readahead huge count", call(187, fd as u64, 0, 1u64 << 63), -22)?;
        eq("syncfs mounted or anonymous", call(306, fd as u64, 0, 0), 0)?;
        close(fd)?;
    }
    let anon = ok("eventfd", call(290, 0, 0, 0))?;
    let memfd = ok("memfd", call(319, c"wave-a".as_ptr() as u64, 0, 0))?;
    let socket = ok("socket", call(41, 1, 1, 0))?;
    for fd in [anon, memfd, socket] {
        eq("anonymous advice", sys(221, [fd as u64, 0, 0, 4, 0, 0]), 0)?;
        eq("anonymous syncfs", call(306, fd as u64, 0, 0), 0)?;
        eq("anonymous readahead", call(187, fd as u64, 0, 0), if fd == memfd { 0 } else { -22 })?;
        close(fd)?;
    }
    let path = open(b"/tmp/post-m10\0", 0x200000)?;
    for fd in [path, -1] {
        eq("bad or O_PATH advice first", sys(221, [fd as u64, 0, u64::MAX, 99, 0, 0]), -9)?;
        eq("bad or O_PATH readahead", call(187, fd as u64, 0, 1u64 << 63), -9)?;
        eq("bad or O_PATH syncfs", call(306, fd as u64, 0, 0), -9)?;
    }
    close(path)?;
    let write = open(b"/tmp/post-m10\0", 1)?;
    eq("write-only readahead", call(187, write as u64, 0, 0), -9)?;
    eq("write-only advice", sys(221, [write as u64, 0, 0, 0, 0, 0]), 0)?;
    close(write)
}
fn membarrier() -> R {
    eq("query", call(324, 0, 0, u64::MAX), 0x18)?;
    eq("unregistered", call(324, 8, 0, 0), -1)?;
    for cmd in [0, 8, 16, 1] {
        eq("flags first", call(324, cmd, 1, 0), -22)?;
    }
    for cmd in [1, 2, 4, 32, 64, 128, 256, 512, 24, u64::MAX] {
        eq("unsupported command", call(324, cmd, 0, 0), -22)?;
    }
    eq("register low words", call(324, (1 << 32) | 16, 1 << 32, u64::MAX), 0)?;
    eq("register idempotent", call(324, 16, 0, 0), 0)?;
    eq("private expedited", call(324, 8, 0, 0), 0)?;
    let child = ok("fork registered", sys(57, [0; 6]))?;
    if child == 0 {
        child_end(eq("fork inherits registration", call(324, 8, 0, 0), 0));
    }
    wait(child)
}
fn boundaries() -> R {
    eq("bad flags", range(0, u32::MAX as u64, 1), -22)?;
    eq("inverted range", range(8, 7, 0), -22)?;
    eq("raw comparison before clamp", range(u32::MAX as u64, u32::MAX as u64 - 1, 0), -22)?;
    eq("past table", range(u32::MAX as u64, u32::MAX as u64, 0), 0)?;
    let fd = open(b"/dev/null\0", 0)?;
    for target in 100..104 {
        eq("dup boundary", call(33, fd as u64, target, 0), target as i64)?;
    }
    eq("inclusive low words", range((1 << 32) | 101, (1 << 32) | 102, 1 << 32), 0)?;
    eq("first minus one", getfd(100), 0)?;
    eq("first closed", getfd(101), -9)?;
    eq("last closed", getfd(102), -9)?;
    eq("last plus one", getfd(103), 0)?;
    close(100)?;
    close(103)?;
    close(fd)?;
    let [r, w] = common::pipe(0)?;
    eq("close write end", range(w as u64, w as u64, 0), 0)?;
    let mut byte = 0u8;
    eq("pipe EOF", call(0, r as u64, ptr(&mut byte), 1), 0)?;
    close(r as i64)?;
    let child = ok("fork closefrom", sys(57, [0; 6]))?;
    if child == 0 {
        child_end((|| {
            let extra = open(b"/dev/null\0", 0)?;
            eq("closefrom", range(3, u32::MAX as u64, 0), 0)?;
            eq("closefrom removed", getfd(extra), -9)?;
            for fd in 0..3 {
                eq("stdio retained", getfd(fd), 0)?;
            }
            Ok(())
        })());
    }
    wait(child)
}
fn exec_reset() -> R {
    let child = ok("fork exec", sys(57, [0; 6]))?;
    if child == 0 {
        child_end((|| {
            let fd = open(b"/dev/null\0", 0)?;
            for target in [100, 101, 102] {
                eq("dup exec", call(33, fd as u64, target, 0), target as i64)?;
            }
            eq("CLOEXEC unshared", range(101, 101, 6), 0)?;
            eq("marked still open", getfd(101), 1)?;
            eq("outside still clear", getfd(100), 0)?;
            eq("after range clear", getfd(102), 0)?;
            let args = [SELF.as_ptr(), c"post-m10-image".as_ptr().cast(), core::ptr::null()];
            let env = [core::ptr::null::<u8>()];
            eq("exec image", call(59, SELF.as_ptr() as u64, args.as_ptr() as u64, env.as_ptr() as u64), 0)
        })());
    }
    wait(child)
}
pub fn image() -> i32 {
    common::run_checks(&[("exec-clears-registration-and-cloexec", &|| {
        eq("exec clears registration", call(324, 8, 0, 0), -1)?;
        eq("exec closes marked", getfd(101), -9)?;
        eq("exec keeps lower", getfd(100), 0)?;
        eq("exec keeps upper", getfd(102), 0)
    })])
}

/// # Safety
/// `stack` ends a disjoint writable stack kept alive through wait4. The child
/// callback exits without returning and shares only descriptor numbers.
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
        eq("CLONE_VM shares registration", call(324, 8, 0, 0), 0)?;
        eq("shared UNSHARE", range(fd, fd, flags), 0)?;
        eq("child range effect", getfd(fd as i64), if flags & 4 != 0 { 1 } else { -9 })?;
        eq("child neighbor retained", getfd(fd as i64 + 1), 0)
    })())
}
fn unshare() -> R {
    for flags in [2, 6] {
        let [r, w] = common::pipe(0)?;
        let fd = open(b"/dev/null\0", 0)?;
        eq("neighbor", call(33, fd as u64, w as u64 + 1, 0), w as i64 + 1)?;
        let mut stack = [0u8; 32 * 1024];
        // SAFETY: the child has a disjoint stack and wait4 retains it through exit.
        let child = ok("clone shared files", unsafe {
            clone_files(stack.as_mut_ptr() as u64 + stack.len() as u64, w as u64, flags)
        })?;
        wait(child)?;
        eq("parent fd untouched", getfd(w as i64), 0)?;
        let mut byte = 0x5au8;
        eq("parent write end alive", call(1, w as u64, ptr(&mut byte), 1), 1)?;
        byte = 0;
        eq("parent pipe data", call(0, r as u64, ptr(&mut byte), 1), 1)?;
        eq("parent pipe byte", byte as i64, 0x5a)?;
        close(r as i64)?;
        close(w as i64)?;
        close(fd)?;
    }
    Ok(())
}
pub fn run() -> i32 {
    common::run_checks(&[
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
