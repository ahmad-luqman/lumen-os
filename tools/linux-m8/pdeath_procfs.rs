//! Wave A (#628, #629, #632): `prctl(PR_SET_PDEATHSIG/PR_GET_PDEATHSIG)`,
//! deterministic multi-hop parent-death delivery, `/proc/filesystems`,
//! `/proc/<pid>/comm`, `/proc/<pid>/limits`, and stable procfs inotify identity.

use crate::common::{
    self, EROFS, ESPIPE, Fail, R, SYS_PWRITE64, SYS_WRITEV, clone_raw_thread, close, ensure, eq, format_proc_path, nap,
    ok, pipe, run_checks, sys,
};
use crate::*;
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering::SeqCst};

const SYS_SENDFILE: u64 = 40;
const SYS_PRCTL: u64 = 157;
const SYS_RT_SIGTIMEDWAIT: u64 = 128;
const SYS_PRLIMIT64: u64 = 302;
const SYS_INOTIFY_INIT1: u64 = 294;
const SYS_INOTIFY_ADD_WATCH: u64 = 254;
const SYS_INOTIFY_RM_WATCH: u64 = 255;
const SYS_PWRITEV: u64 = 296;

const PR_SET_PDEATHSIG: u64 = 1;
const PR_GET_PDEATHSIG: u64 = 2;
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;

const RLIMIT_FSIZE: u64 = 1;
const RLIMIT_NOFILE: u64 = 7;
const RLIMIT_NICE: u64 = 13;

const IN_NONBLOCK: u64 = 0x800;
const IN_ACCESS: u32 = 0x0000_0001;
const IN_MODIFY: u32 = 0x0000_0002;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
const IN_OPEN: u32 = 0x0000_0020;
const IN_IGNORED: u32 = 0x8000;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
const AT_FDCWD: u64 = (-100i64) as u64;

const PROT_NONE: u64 = 0;
const PROT_RW: u64 = PROT_READ | PROT_WRITE;
const MAP_PRIVATE_ANON: u64 = MAP_PRIVATE | MAP_ANONYMOUS;

const NEG_ESRCH: i64 = -ESRCH;
const SI_USER: i32 = 0;

/// Deadlock guard for blocking `rt_sigtimedwait` calls so a dropped-hop
/// regression fails cleanly instead of timing out the entire scenario.
const WAIT_GUARD_SECS: i64 = 40;

const THREAD_FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

const PDEATH_SIG: u64 = 35;
const CHILD_SIG_A: u64 = 36;
const CHILD_SIG_B: u64 = 37;
const EXEC_PDEATH_SIG: u64 = 38;

fn exit_thread(code: u64) -> ! {
    sys(SYS_EXIT, [code, 0, 0, 0, 0, 0]);
    common::exit_group(code)
}

fn read_all(fd: i32, out: &mut [u8]) -> Result<usize, Fail> {
    let mut len = 0;
    while len < out.len() {
        let n =
            ok("read", sys(SYS_READ, [fd as u64, out[len..].as_mut_ptr() as u64, (out.len() - len) as u64, 0, 0, 0]))?
                as usize;
        if n == 0 {
            break;
        }
        len += n;
    }
    Ok(len)
}

fn read_path(path: &[u8], out: &mut [u8]) -> Result<usize, Fail> {
    let fd = ok("openat", sys(SYS_OPENAT, [AT_FDCWD, path.as_ptr() as u64, O_RDONLY, 0, 0, 0]))? as i32;
    let res = read_all(fd, out);
    close(fd)?;
    res
}

fn wait_thread_gone(tgid: i64, tid: i64) {
    while sys(SYS_TGKILL, [tgid as u64, tid as u64, 0, 0, 0, 0]) != NEG_ESRCH {
        nap();
    }
}

fn sig_bit(sig: u64) -> u64 {
    1u64 << (sig - 1)
}

fn si_code(si: &[u8; 128]) -> i32 {
    i32::from_ne_bytes(si[8..12].try_into().unwrap())
}

fn si_pid(si: &[u8; 128]) -> i32 {
    i32::from_ne_bytes(si[16..20].try_into().unwrap())
}

fn sigtimedwait_guarded(mask: u64, si: &mut [u8; 128]) -> i64 {
    let ts = [WAIT_GUARD_SECS, 0i64];
    sys(SYS_RT_SIGTIMEDWAIT, [&mask as *const _ as u64, si.as_mut_ptr() as u64, ts.as_ptr() as u64, 8, 0, 0])
}

fn sigtimedwait_poll(mask: u64, si: &mut [u8; 128]) -> i64 {
    let zero = [0i64; 2];
    sys(SYS_RT_SIGTIMEDWAIT, [&mask as *const _ as u64, si.as_mut_ptr() as u64, zero.as_ptr() as u64, 8, 0, 0])
}

fn write_byte(fd: i32, byte: u8) -> bool {
    sys(SYS_WRITE, [fd as u64, &byte as *const _ as u64, 1, 0, 0, 0]) == 1
}

fn read_byte(fd: i32) -> Option<u8> {
    let mut b = [0u8; 1];
    if sys(SYS_READ, [fd as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0]) == 1 { Some(b[0]) } else { None }
}

/// Fork a child that runs `f(result_wr)` and exits; wait for it and check that
/// it exited 0 and wrote a single `0u8` status byte to the result pipe.
fn fork_report(name: &'static str, f: impl FnOnce(i32)) -> R {
    let result_pipe = pipe(0)?;
    let pid = ok(name, sys(SYS_FORK, [0; 6]))?;
    if pid == 0 {
        let _ = close(result_pipe[0]);
        f(result_pipe[1]);
        common::exit_group(0);
    }
    close(result_pipe[1])?;
    let mut status = 0i32;
    eq(name, sys(SYS_WAIT4, [pid as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]), pid)?;
    eq("sub-parent exit status", status as i64, 0)?;
    let mut out = [0u8; 4];
    let n = read_all(result_pipe[0], &mut out)?;
    close(result_pipe[0])?;
    eq("result byte count", n as i64, 1)?;
    eq(name, out[0] as i64, 0)
}

// ---- Check 1: deterministic multi-hop pdeathsig (T2->T1->L, T1->T2->L, exit_group) ----

struct ThreeExitState {
    parent_pid: i64,
    t1_first: bool,
    t1_tid: AtomicI64,
    t2_tid: AtomicU32,
    t1_ctid: AtomicU32,
    t1_go_fork: AtomicU32,
    t1_forked: AtomicU32,
    t2_exit: AtomicU32,
    t1_exit: AtomicU32,
    ready_rd: i32,
    ready_wr: i32,
    step_rd: i32,
    step_wr: i32,
    t2_done_rd: i32,
    t2_done_wr: i32,
    result_wr: i32,
}

extern "C" fn t2_worker(arg: *mut c_void) -> ! {
    // SAFETY: `ThreeExitState` lives on the sub-parent leader's stack, and the
    // leader waits for `wait_thread_gone` on T2 before returning or exiting.
    let st = unsafe { &*(arg as *const ThreeExitState) };
    while st.t2_exit.load(SeqCst) == 0 {
        nap();
    }
    exit_thread(0)
}

extern "C" fn t1_worker(arg: *mut c_void) -> ! {
    // SAFETY: `ThreeExitState` lives on the sub-parent leader's stack, and the
    // leader waits for `wait_thread_gone` on T1 before returning or exiting.
    let st = unsafe { &*(arg as *const ThreeExitState) };
    let my_tid = sys(SYS_GETTID, [0; 6]);
    st.t1_tid.store(my_tid, SeqCst);
    while st.t1_go_fork.load(SeqCst) == 0 {
        nap();
    }
    let child = sys(SYS_FORK, [0; 6]);
    if child == 0 {
        let _ = close(st.ready_rd);
        let _ = close(st.step_rd);
        let _ = close(st.t2_done_wr);
        let code = grandchild_run(st.parent_pid, st.t1_first, st.ready_wr, st.step_wr, st.t2_done_rd);
        let _ = write_byte(st.result_wr, code);
        let _ = close(st.result_wr);
        common::exit_group(0)
    }
    if child < 0 || read_byte(st.ready_rd) != Some(b'R') {
        st.t1_forked.store(2, SeqCst);
        exit_thread(1)
    }
    st.t1_forked.store(1, SeqCst);
    while st.t1_exit.load(SeqCst) == 0 {
        nap();
    }
    exit_thread(0)
}

fn grandchild_run(parent_pid: i64, t1_first: bool, ready_wr: i32, step_wr: i32, t2_done_rd: i32) -> u8 {
    let mask = sig_bit(PDEATH_SIG);
    if sys(SYS_RT_SIGPROCMASK, [SIG_BLOCK, &mask as *const _ as u64, 0, 8, 0, 0]) != 0 {
        return 1;
    }
    if sys(SYS_PRCTL, [PR_SET_PDEATHSIG, PDEATH_SIG, 0, 0, 0, 0]) != 0 {
        return 2;
    }
    let mut got_sig: i32 = -1;
    if sys(SYS_PRCTL, [PR_GET_PDEATHSIG, &mut got_sig as *mut _ as u64, 0, 0, 0, 0]) != 0
        || got_sig != PDEATH_SIG as i32
    {
        return 3;
    }
    if !write_byte(ready_wr, b'R') {
        return 4;
    }
    let _ = close(ready_wr);

    // Signal #1: T1 exit hops creator to oldest live sibling L.
    let mut si1 = [0u8; 128];
    let r1 = sigtimedwait_guarded(mask, &mut si1);
    if r1 != PDEATH_SIG as i64 || si_code(&si1) != SI_USER || si_pid(&si1) as i64 != parent_pid {
        return 5;
    }
    if t1_first {
        // Tell L we received T1's signal, wait for T2 to exit, and confirm T2
        // produced 0 signals (proving T1 hopped to oldest sibling L, not T2).
        if !write_byte(step_wr, b'1') || read_byte(t2_done_rd) != Some(b'2') {
            return 8;
        }
        let mut si_mid = [0u8; 128];
        if sigtimedwait_poll(mask, &mut si_mid) != common::EAGAIN {
            return 9;
        }
        if !write_byte(step_wr, b'3') {
            return 10;
        }
    }
    let _ = close(step_wr);
    let _ = close(t2_done_rd);

    // Signal #2: L exit reparents to init.
    let mut si2 = [0u8; 128];
    let r2 = sigtimedwait_guarded(mask, &mut si2);
    if r2 != PDEATH_SIG as i64 || si_code(&si2) != SI_USER || si_pid(&si2) as i64 != parent_pid {
        return 6;
    }
    while sys(SYS_GETPPID, [0; 6]) != 1 {
        nap();
    }
    // Zero-timeout sigtimedwait must find no 3rd signal.
    let mut si3 = [0u8; 128];
    if sigtimedwait_poll(mask, &mut si3) != common::EAGAIN {
        return 7;
    }
    0
}

fn run_three_exits(name: &'static str, t1_first: bool) -> R {
    fork_report(name, |result_wr| {
        let Ok(ready_pipe) = pipe(0) else { common::exit_group(10) };
        let Ok(step_pipe) = pipe(0) else { common::exit_group(10) };
        let Ok(t2_done_pipe) = pipe(0) else { common::exit_group(10) };
        let parent_pid = sys(SYS_GETPID, [0; 6]);
        let s1 = sys(SYS_MMAP, [0, 65536, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]);
        let s2 = sys(SYS_MMAP, [0, 65536, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]);
        if s1 < 0 || s2 < 0 {
            common::exit_group(11);
        }
        let st = ThreeExitState {
            parent_pid,
            t1_first,
            t1_tid: AtomicI64::new(0),
            t2_tid: AtomicU32::new(0),
            t1_ctid: AtomicU32::new(0),
            t1_go_fork: AtomicU32::new(0),
            t1_forked: AtomicU32::new(0),
            t2_exit: AtomicU32::new(0),
            t1_exit: AtomicU32::new(0),
            ready_rd: ready_pipe[0],
            ready_wr: ready_pipe[1],
            step_rd: step_pipe[0],
            step_wr: step_pipe[1],
            t2_done_rd: t2_done_pipe[0],
            t2_done_wr: t2_done_pipe[1],
            result_wr,
        };
        let flags = THREAD_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
        // SAFETY: `s1` and `s2` are disjoint 64 KiB writable stacks and `st`
        // stays on this stack frame until both workers are confirmed gone.
        let t1 = unsafe {
            clone_raw_thread(
                s1 as u64 + 65536,
                flags,
                t1_worker,
                &st as *const _ as *mut c_void,
                &st.t1_ctid as *const _ as *mut u32,
            )
        };
        // SAFETY: same as above.
        let t2 = unsafe {
            clone_raw_thread(
                s2 as u64 + 65536,
                flags,
                t2_worker,
                &st as *const _ as *mut c_void,
                &st.t2_tid as *const _ as *mut u32,
            )
        };
        if t1 <= 0 || t2 <= 0 || t1 == parent_pid || t2 == parent_pid {
            common::exit_group(12);
        }
        st.t1_go_fork.store(1, SeqCst);
        while st.t1_forked.load(SeqCst) == 0 {
            nap();
        }
        if st.t1_forked.load(SeqCst) != 1 || st.t1_tid.load(SeqCst) != t1 {
            common::exit_group(13);
        }
        // Close unused pipe ends before exiting so main observes EOF once grandchild finishes.
        let _ = close(ready_pipe[0]);
        let _ = close(ready_pipe[1]);
        let _ = close(step_pipe[1]);
        let _ = close(t2_done_pipe[0]);
        let _ = close(result_wr);

        if t1_first {
            // 1. T1 exits while L and T2 both live -> hops to oldest live sibling L (1 signal).
            st.t1_exit.store(1, SeqCst);
            wait_thread_gone(parent_pid, t1);
            if read_byte(step_pipe[0]) != Some(b'1') {
                common::exit_group(14);
            }
            // 2. T2 exits -> 0 signals.
            st.t2_exit.store(1, SeqCst);
            wait_thread_gone(parent_pid, t2);
            if !write_byte(t2_done_pipe[1], b'2') || read_byte(step_pipe[0]) != Some(b'3') {
                common::exit_group(15);
            }
        } else {
            // 1. T2 exits -> 0 signals.
            st.t2_exit.store(1, SeqCst);
            wait_thread_gone(parent_pid, t2);
            // 2. T1 exits -> hops to L (1 signal).
            st.t1_exit.store(1, SeqCst);
            wait_thread_gone(parent_pid, t1);
        }
        let _ = close(step_pipe[0]);
        let _ = close(t2_done_pipe[1]);
        // 3. Leader L exits via SYS_exit (not exit_group) -> hops to init (1 signal).
        exit_thread(0);
    })
}

struct ExitGroupState {
    sib_ctid: AtomicU32,
    sib_ready: AtomicU32,
}

extern "C" fn exit_group_sib(arg: *mut c_void) -> ! {
    // SAFETY: `ExitGroupState` lives on the sub-parent's stack until `exit_group`
    // terminates all threads of the process together.
    let st = unsafe { &*(arg as *const ExitGroupState) };
    st.sib_ready.store(1, SeqCst);
    loop {
        nap();
    }
}

fn check_pdeath_exit_group() -> R {
    fork_report("pdeath exit_group mt parent", |result_wr| {
        let Ok(ready_pipe) = pipe(0) else { common::exit_group(20) };
        let parent_pid = sys(SYS_GETPID, [0; 6]);
        let stk = sys(SYS_MMAP, [0, 65536, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]);
        if stk < 0 {
            common::exit_group(21);
        }
        let st = ExitGroupState { sib_ctid: AtomicU32::new(0), sib_ready: AtomicU32::new(0) };
        let flags = THREAD_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
        // SAFETY: `stk` is a 64 KiB writable mapping and `st` stays live on this
        // stack frame until `common::exit_group(0)` ends every thread.
        let sib = unsafe {
            clone_raw_thread(
                stk as u64 + 65536,
                flags,
                exit_group_sib,
                &st as *const _ as *mut c_void,
                &st.sib_ctid as *const _ as *mut u32,
            )
        };
        if sib <= 0 {
            common::exit_group(22);
        }
        while st.sib_ready.load(SeqCst) == 0 {
            nap();
        }
        let child = sys(SYS_FORK, [0; 6]);
        if child == 0 {
            let _ = close(ready_pipe[0]);
            let mask = sig_bit(PDEATH_SIG);
            let mut code = 0u8;
            if sys(SYS_RT_SIGPROCMASK, [SIG_BLOCK, &mask as *const _ as u64, 0, 8, 0, 0]) != 0
                || sys(SYS_PRCTL, [PR_SET_PDEATHSIG, PDEATH_SIG, 0, 0, 0, 0]) != 0
                || !write_byte(ready_pipe[1], b'R')
            {
                code = 1;
            }
            let _ = close(ready_pipe[1]);
            if code == 0 {
                let mut si = [0u8; 128];
                let r = sigtimedwait_guarded(mask, &mut si);
                if r != PDEATH_SIG as i64 || si_code(&si) != SI_USER || si_pid(&si) as i64 != parent_pid {
                    code = 2;
                } else {
                    while sys(SYS_GETPPID, [0; 6]) != 1 {
                        nap();
                    }
                }
            }
            let _ = write_byte(result_wr, code);
            let _ = close(result_wr);
            common::exit_group(0);
        }
        let _ = close(ready_pipe[1]);
        let _ = close(result_wr);
        if child < 0 || read_byte(ready_pipe[0]) != Some(b'R') {
            common::exit_group(23);
        }
        let _ = close(ready_pipe[0]);
        common::exit_group(0);
    })
}

fn check_pdeath_three_exits() -> R {
    run_three_exits("pdeath T2->T1->L", false)?;
    run_three_exits("pdeath oldest-sibling T1->T2->L", true)?;
    check_pdeath_exit_group()
}

// ---- Check 2: argument checks, inheritance, exec preservation, two-thread child ----

struct TwoThreadChildState {
    sib_ctid: AtomicU32,
    sib_ready: AtomicU32,
    sib_exit: AtomicU32,
}

extern "C" fn child_sib_worker(arg: *mut c_void) -> ! {
    // SAFETY: `TwoThreadChildState` lives on the child leader's stack until
    // the leader confirms this sibling has exited via `wait_thread_gone`.
    let st = unsafe { &*(arg as *const TwoThreadChildState) };
    if sys(SYS_PRCTL, [PR_SET_PDEATHSIG, CHILD_SIG_B, 0, 0, 0, 0]) != 0 {
        st.sib_ready.store(2, SeqCst);
        exit_thread(1);
    }
    st.sib_ready.store(1, SeqCst);
    while st.sib_exit.load(SeqCst) == 0 {
        nap();
    }
    exit_thread(0)
}

pub fn exec_child() -> c_int {
    let mut sig: i32 = -1;
    if sys(SYS_PRCTL, [PR_GET_PDEATHSIG, &mut sig as *mut _ as u64, 0, 0, 0, 0]) != 0 {
        say!("FAIL pdeath-exec-child: PR_GET_PDEATHSIG failed");
        return 1;
    }
    if sig != EXEC_PDEATH_SIG as i32 {
        say!("FAIL pdeath-exec-child: expected {EXEC_PDEATH_SIG}, got {sig}");
        return 2;
    }
    0
}

fn check_pdeath_args_and_inheritance() -> R {
    // PR_SET_PDEATHSIG rejects > 64 (including nonzero upper 32 bits) with -EINVAL;
    // PR_GET_PDEATHSIG rejects bad user pointers with -EFAULT; 0..=64 succeeds.
    eq("pdeath 65 einval", sys(SYS_PRCTL, [PR_SET_PDEATHSIG, 65, 0, 0, 0, 0]), common::EINVAL)?;
    eq("pdeath high bits einval", sys(SYS_PRCTL, [PR_SET_PDEATHSIG, (1u64 << 32) | 9, 0, 0, 0, 0]), common::EINVAL)?;
    eq("pdeath bad ptr efault", sys(SYS_PRCTL, [PR_GET_PDEATHSIG, 0, 0, 0, 0, 0]), common::EFAULT)?;
    eq("pdeath set 64", sys(SYS_PRCTL, [PR_SET_PDEATHSIG, 64, 0, 0, 0, 0]), 0)?;
    let mut got: i32 = -1;
    eq("pdeath get 64", sys(SYS_PRCTL, [PR_GET_PDEATHSIG, &mut got as *mut _ as u64, 0, 0, 0, 0]), 0)?;
    eq("pdeath value 64", got as i64, 64)?;

    // Fork clears pdeathsig to 0; execve preserves it.
    let pid = ok("fork inherit", sys(SYS_FORK, [0; 6]))?;
    if pid == 0 {
        let mut s: i32 = -1;
        if sys(SYS_PRCTL, [PR_GET_PDEATHSIG, &mut s as *mut _ as u64, 0, 0, 0, 0]) != 0 || s != 0 {
            common::exit_group(10);
        }
        if sys(SYS_PRCTL, [PR_SET_PDEATHSIG, EXEC_PDEATH_SIG, 0, 0, 0, 0]) != 0 {
            common::exit_group(11);
        }
        let prog = b"/usr/local/bin/m8_proc\0";
        let arg1 = b"pdeath-exec-child\0";
        let argv = [prog.as_ptr(), arg1.as_ptr(), core::ptr::null()];
        let envp = [core::ptr::null::<u8>()];
        sys(SYS_EXECVE, [prog.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64, 0, 0, 0]);
        common::exit_group(12);
    }
    let mut status = 0i32;
    eq("wait exec child", sys(SYS_WAIT4, [pid as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]), pid)?;
    eq("exec child exit status", status as i64, 0)?;

    // Clear on parent back to 0.
    eq("pdeath clear", sys(SYS_PRCTL, [PR_SET_PDEATHSIG, 0, 0, 0, 0, 0]), 0)?;
    eq("pdeath get 0", sys(SYS_PRCTL, [PR_GET_PDEATHSIG, &mut got as *mut _ as u64, 0, 0, 0, 0]), 0)?;
    eq("pdeath value 0", got as i64, 0)?;

    // Two-thread child: leader sets CHILD_SIG_A, sibling sets CHILD_SIG_B -> receives both on parent exit.
    fork_report("two-thread child received both", |result_wr| {
        let Ok(ready_pipe) = pipe(0) else { common::exit_group(20) };
        let child = sys(SYS_FORK, [0; 6]);
        if child == 0 {
            let _ = close(ready_pipe[0]);
            let mask = sig_bit(CHILD_SIG_A) | sig_bit(CHILD_SIG_B);
            if sys(SYS_RT_SIGPROCMASK, [SIG_BLOCK, &mask as *const _ as u64, 0, 8, 0, 0]) != 0 {
                let _ = write_byte(result_wr, 1);
                common::exit_group(0);
            }
            if sys(SYS_PRCTL, [PR_SET_PDEATHSIG, CHILD_SIG_A, 0, 0, 0, 0]) != 0 {
                let _ = write_byte(result_wr, 2);
                common::exit_group(0);
            }
            let stk = sys(SYS_MMAP, [0, 65536, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]);
            if stk < 0 {
                let _ = write_byte(result_wr, 3);
                common::exit_group(0);
            }
            let st = TwoThreadChildState {
                sib_ctid: AtomicU32::new(0),
                sib_ready: AtomicU32::new(0),
                sib_exit: AtomicU32::new(0),
            };
            let flags = THREAD_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
            // SAFETY: `stk` and `st` stay live until sibling exits via `wait_thread_gone`.
            let sib = unsafe {
                clone_raw_thread(
                    stk as u64 + 65536,
                    flags,
                    child_sib_worker,
                    &st as *const _ as *mut c_void,
                    &st.sib_ctid as *const _ as *mut u32,
                )
            };
            while st.sib_ready.load(SeqCst) == 0 {
                nap();
            }
            if sib <= 0 || st.sib_ready.load(SeqCst) != 1 {
                let _ = write_byte(result_wr, 4);
                common::exit_group(0);
            }
            let _ = write_byte(ready_pipe[1], b'G');
            let _ = close(ready_pipe[1]);
            let mut si = [0u8; 128];
            let s1 = sigtimedwait_guarded(mask, &mut si);
            let s2 = sigtimedwait_guarded(mask, &mut si);
            let s3 = sigtimedwait_poll(mask, &mut si);
            let me = sys(SYS_GETPID, [0; 6]);
            st.sib_exit.store(1, SeqCst);
            wait_thread_gone(me, sib);
            let got_both = (s1 == CHILD_SIG_A as i64 && s2 == CHILD_SIG_B as i64)
                || (s1 == CHILD_SIG_B as i64 && s2 == CHILD_SIG_A as i64);
            let res = if got_both && s3 == common::EAGAIN { 0u8 } else { 5u8 };
            let _ = write_byte(result_wr, res);
            let _ = close(result_wr);
            common::exit_group(0);
        }
        let _ = close(ready_pipe[1]);
        let _ = close(result_wr);
        if child < 0 || read_byte(ready_pipe[0]) != Some(b'G') {
            common::exit_group(21);
        }
        let _ = close(ready_pipe[0]);
        exit_thread(0);
    })
}

// ---- Check 3: /proc/filesystems, /proc/self/limits, and stable inotify identity ----

fn drain_inotify_masks(ifd: i32, want_wd: i32) -> Result<u32, Fail> {
    let mut buf = [0u8; 512];
    let mut seen = 0u32;
    loop {
        let n = sys(SYS_READ, [ifd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]);
        if n == common::EAGAIN || n == 0 {
            break;
        }
        let n = ok("inotify read", n)? as usize;
        let mut off = 0;
        while off + 16 <= n {
            let wd = i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
            let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
            let name_len = u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
            // The previous file's inotify_rm_watch queues IN_IGNORED for its wd.
            if mask & IN_IGNORED != 0 {
                off += 16 + name_len;
                continue;
            }
            eq("inotify wd matches", wd as i64, want_wd as i64)?;
            seen |= mask;
            off += 16 + name_len;
        }
    }
    Ok(seen)
}

fn check_procfs_files_and_inotify() -> R {
    // /proc/filesystems: mode 0444, exact text, write open -> -EROFS.
    let fs_fd =
        ok("open filesystems", sys(SYS_OPENAT, [AT_FDCWD, b"/proc/filesystems\0".as_ptr() as u64, O_RDONLY, 0, 0, 0]))?
            as i32;
    eq("filesystems mode", (common::fstat_mode(fs_fd)? & 0o777) as i64, 0o444)?;
    let mut buf = [0u8; 256];
    let n = read_all(fs_fd, &mut buf)?;
    close(fs_fd)?;
    let want_fs = b"\text4\nnodev\ttmpfs\nnodev\tprocfs\nnodev\tdevpts\nnodev\tdevfs\n";
    ensure("filesystems exact text", &buf[..n] == want_fs, n as i64)?;
    eq(
        "filesystems write erofs",
        sys(SYS_OPENAT, [AT_FDCWD, b"/proc/filesystems\0".as_ptr() as u64, O_WRONLY, 0, 0, 0]),
        EROFS,
    )?;

    // /proc/self/limits: mode 0444, reflects live prlimit64 updates (including unitless RLIMIT_NICE).
    let lim_fd =
        ok("open limits", sys(SYS_OPENAT, [AT_FDCWD, b"/proc/self/limits\0".as_ptr() as u64, O_RDONLY, 0, 0, 0]))?
            as i32;
    eq("limits mode", (common::fstat_mode(lim_fd)? & 0o777) as i64, 0o444)?;
    close(lim_fd)?;
    let child = ok("fork limits child", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        let new_fsize = [4096u64, 8192u64];
        if sys(SYS_PRLIMIT64, [0, RLIMIT_FSIZE, new_fsize.as_ptr() as u64, 0, 0, 0]) != 0 {
            common::exit_group(1);
        }
        let new_nofile = [128u64, 256u64];
        if sys(SYS_PRLIMIT64, [0, RLIMIT_NOFILE, new_nofile.as_ptr() as u64, 0, 0, 0]) != 0 {
            common::exit_group(2);
        }
        let new_nice = [0u64, 20u64];
        if sys(SYS_PRLIMIT64, [0, RLIMIT_NICE, new_nice.as_ptr() as u64, 0, 0, 0]) != 0 {
            common::exit_group(7);
        }
        let mut lbuf = [0u8; 2048];
        let Ok(n) = read_path(b"/proc/self/limits\0", &mut lbuf) else { common::exit_group(3) };
        let Ok(text) = core::str::from_utf8(&lbuf[..n]) else { common::exit_group(4) };
        let mut lines = text.lines();
        if lines.next() != Some("Limit                     Soft Limit           Hard Limit           Units     ") {
            common::exit_group(5);
        }
        let mut saw_fsize = false;
        let mut saw_nofile = false;
        let mut saw_nice = false;
        let mut count = 0usize;
        for line in lines {
            count += 1;
            if line == "Max file size             4096                 8192                 bytes     " {
                saw_fsize = true;
            }
            if line == "Max open files            128                  256                  files     " {
                saw_nofile = true;
            }
            if line == "Max nice priority         0                    20                   " {
                saw_nice = true;
            }
        }
        if count != 16 || !saw_fsize || !saw_nofile || !saw_nice {
            common::exit_group(6);
        }
        common::exit_group(0);
    }
    let mut status = 0i32;
    eq("wait limits child", sys(SYS_WAIT4, [child as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]), child)?;
    eq("limits child exit status", status as i64, 0)?;

    // Inotify identity + IN_OPEN / IN_ACCESS / IN_CLOSE_NOWRITE on all three procfs files.
    let ifd = ok("inotify_init1", sys(SYS_INOTIFY_INIT1, [IN_NONBLOCK, 0, 0, 0, 0, 0]))? as i32;
    let watch_mask = (IN_OPEN | IN_ACCESS | IN_CLOSE_NOWRITE | IN_MODIFY | IN_CLOSE_WRITE) as u64;
    for path in [b"/proc/filesystems\0".as_slice(), b"/proc/self/comm\0".as_slice(), b"/proc/self/limits\0".as_slice()]
    {
        let wd1 = ok(
            "inotify_add_watch 1",
            sys(SYS_INOTIFY_ADD_WATCH, [ifd as u64, path.as_ptr() as u64, watch_mask, 0, 0, 0]),
        )? as i32;
        let wd2 = ok(
            "inotify_add_watch 2",
            sys(SYS_INOTIFY_ADD_WATCH, [ifd as u64, path.as_ptr() as u64, watch_mask, 0, 0, 0]),
        )? as i32;
        eq("repeated watch returns same wd", wd2 as i64, wd1 as i64)?;
        let mut rbuf = [0u8; 256];
        let rfd =
            ok("open watched proc file", sys(SYS_OPENAT, [AT_FDCWD, path.as_ptr() as u64, O_RDONLY, 0, 0, 0]))? as i32;
        let rn = ok(
            "read watched proc file",
            sys(SYS_READ, [rfd as u64, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0, 0, 0]),
        )?;
        ensure("watched proc file non-empty", rn > 0, rn)?;
        close(rfd)?;
        let seen = drain_inotify_masks(ifd, wd1)?;
        let want = IN_OPEN | IN_ACCESS | IN_CLOSE_NOWRITE;
        eq("inotify open/access/close_nowrite", (seen & want) as i64, want as i64)?;
        eq("inotify_rm_watch", sys(SYS_INOTIFY_RM_WATCH, [ifd as u64, wd1 as u64, 0, 0, 0, 0]), 0)?;
    }

    // /proc/self/comm write emits IN_MODIFY (nonzero) and nothing on 0-byte write.
    let wd = ok(
        "watch comm modify",
        sys(SYS_INOTIFY_ADD_WATCH, [ifd as u64, b"/proc/self/comm\0".as_ptr() as u64, IN_MODIFY as u64, 0, 0, 0]),
    )? as i32;
    let mut orig_comm = [0u8; 16];
    eq("save orig comm", sys(SYS_PRCTL, [PR_GET_NAME, orig_comm.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    let wfd = ok("open comm rw", sys(SYS_OPENAT, [AT_FDCWD, b"/proc/self/comm\0".as_ptr() as u64, O_WRONLY, 0, 0, 0]))?
        as i32;
    eq("comm write 0 bytes", sys(SYS_WRITE, [wfd as u64, b"x".as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("0-byte comm write emits no IN_MODIFY", drain_inotify_masks(ifd, wd)? as i64, 0)?;
    eq("comm write nonzero", sys(SYS_WRITE, [wfd as u64, b"watched".as_ptr() as u64, 7, 0, 0, 0]), 7)?;
    eq("nonzero comm write emits IN_MODIFY", drain_inotify_masks(ifd, wd)? as i64, IN_MODIFY as i64)?;
    close(wfd)?;
    eq("restore orig comm", sys(SYS_PRCTL, [PR_SET_NAME, orig_comm.as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    close(ifd)
}

// ---- Check 4: /proc/<pid>/comm single-shot writes, cross-process, live/exited leader, ESRCH ----

struct LiveSiblingCommState {
    sib_ctid: AtomicU32,
    done: AtomicU32,
}

extern "C" fn live_leader_sib(arg: *mut c_void) -> ! {
    // SAFETY: `LiveSiblingCommState` lives on the leader's stack until the
    // leader observes `wait_thread_gone` on this sibling.
    let st = unsafe { &*(arg as *const LiveSiblingCommState) };
    let fd = sys(SYS_OPENAT, [AT_FDCWD, b"/proc/self/comm\0".as_ptr() as u64, O_WRONLY, 0, 0, 0]);
    if fd < 0 {
        st.done.store(2, SeqCst);
        exit_thread(1);
    }
    let n = sys(SYS_WRITE, [fd as u64, b"live_sib_comm".as_ptr() as u64, 13, 0, 0, 0]);
    let _ = close(fd as i32);
    st.done.store(if n == 13 { 1 } else { 3 }, SeqCst);
    exit_thread(0)
}

struct ExitedLeaderCommState {
    leader_tid: i64,
    sib_ctid: AtomicU32,
    sib_ready: AtomicU32,
    result_wr: i32,
}

extern "C" fn exited_leader_sib(arg: *mut c_void) -> ! {
    // SAFETY: `ExitedLeaderCommState` lives in the `mmap`'d region created by
    // the leader, which stays mapped until this last thread exits the process.
    let st = unsafe { &*(arg as *const ExitedLeaderCommState) };
    st.sib_ready.store(1, SeqCst);
    wait_thread_gone(st.leader_tid, st.leader_tid);
    let mut code = 0u8;
    let mut buf = [0u8; 32];
    match read_path(b"/proc/self/comm\0", &mut buf) {
        Ok(n) if &buf[..n] == b"leader0\n" => {}
        _ => code = 1,
    }
    if code == 0 {
        let wfd = sys(SYS_OPENAT, [AT_FDCWD, b"/proc/self/comm\0".as_ptr() as u64, O_WRONLY | O_TRUNC, 0, 0, 0]);
        if wfd < 0 {
            code = 2;
        } else {
            let n = sys(SYS_WRITE, [wfd as u64, b"from_sibling".as_ptr() as u64, 12, 0, 0, 0]);
            let _ = close(wfd as i32);
            if n != 12 {
                code = 3;
            }
        }
    }
    if code == 0 {
        match read_path(b"/proc/self/comm\0", &mut buf) {
            Ok(n) if &buf[..n] == b"from_sibling\n" => {}
            _ => code = 4,
        }
    }
    let _ = write_byte(st.result_wr, code);
    let _ = close(st.result_wr);
    exit_thread(0)
}

fn check_procfs_comm_writes() -> R {
    let mut orig = [0u8; 16];
    eq("save comm", sys(SYS_PRCTL, [PR_GET_NAME, orig.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;

    let fd = ok(
        "open self comm",
        sys(SYS_OPENAT, [AT_FDCWD, b"/proc/self/comm\0".as_ptr() as u64, O_RDWR | O_TRUNC, 0, 0, 0]),
    )? as i32;
    eq("comm mode", (common::fstat_mode(fd)? & 0o777) as i64, 0o644)?;

    // 15 bytes with newline kept, full count returned.
    let payload = b"0123456789abcd\nEXTRA";
    eq(
        "comm write 20 returns 20",
        sys(SYS_WRITE, [fd as u64, payload.as_ptr() as u64, payload.len() as u64, 0, 0, 0]),
        20,
    )?;
    let mut buf = [0u8; 32];
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm keeps 15 bytes incl newline", &buf[..n] == b"0123456789abcd\n\n", n as i64)?;
    let mut pr_name = [0u8; 16];
    eq("PR_GET_NAME agrees", sys(SYS_PRCTL, [PR_GET_NAME, pr_name.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    ensure("PR_GET_NAME bytes", &pr_name == b"0123456789abcd\n\0", 0)?;

    // 5000-byte single-shot write: returns 5000, sets name once from bytes 0..15 (never buf[4096..]).
    let mut big = [b'B'; 5000];
    big[..15].copy_from_slice(b"FIRST_FIFTEEN_X");
    eq(
        "comm write 5000 returns 5000",
        sys(SYS_WRITE, [fd as u64, big.as_ptr() as u64, big.len() as u64, 0, 0, 0]),
        5000,
    )?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm 5000-byte keeps first 15", &buf[..n] == b"FIRST_FIFTEEN_X\n", n as i64)?;

    // Embedded NUL stops name; full count returned; f_pos stays 0 so read on the same fd sees "abc\n".
    eq("comm write embedded nul", sys(SYS_WRITE, [fd as u64, b"abc\0def".as_ptr() as u64, 7, 0, 0, 0]), 7)?;
    let n = read_all(fd, &mut buf)?;
    ensure("comm read-after-write on same fd", &buf[..n] == b"abc\n", n as i64)?;

    // Buffer with only 15 mapped bytes before a PROT_NONE guard page: count=20 copies only 15 and returns 20.
    let guard_map = ok("mmap guard pages", sys(SYS_MMAP, [0, 8192, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]))? as u64;
    eq("mprotect guard page", sys(SYS_MPROTECT, [guard_map + 4096, 4096, PROT_NONE, 0, 0, 0]), 0)?;
    let edge_ptr = (guard_map + 4096 - 15) as *mut u8;
    // SAFETY: `guard_map..guard_map + 4096` is a freshly mmapped writable page,
    // so the 15 bytes ending at `guard_map + 4096` are wholly mapped and writable.
    unsafe {
        core::ptr::copy_nonoverlapping(b"guarded_15bytes".as_ptr(), edge_ptr, 15);
    }
    eq("comm write 15-mapped count 20", sys(SYS_WRITE, [fd as u64, edge_ptr as u64, 20, 0, 0, 0]), 20)?;
    eq("munmap guard pages", sys(SYS_MUNMAP, [guard_map, 8192, 0, 0, 0, 0]), 0)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm 15-mapped result", &buf[..n] == b"guarded_15bytes\n", n as i64)?;

    // O_APPEND write succeeds through the same single-shot path.
    let app_fd = ok(
        "open comm O_APPEND",
        sys(SYS_OPENAT, [AT_FDCWD, b"/proc/self/comm\0".as_ptr() as u64, O_WRONLY | O_APPEND, 0, 0, 0]),
    )? as i32;
    eq("comm O_APPEND write", sys(SYS_WRITE, [app_fd as u64, b"appended_comm".as_ptr() as u64, 13, 0, 0, 0]), 13)?;
    close(app_fd)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm O_APPEND result", &buf[..n] == b"appended_comm\n", n as i64)?;

    // pwrite64 and pwritev on comm return -ESPIPE (Linux seq_open clears FMODE_PWRITE).
    eq("comm pwrite64 espipe", sys(SYS_PWRITE64, [fd as u64, b"nope".as_ptr() as u64, 4, 0, 0, 0]), ESPIPE)?;
    let pwiov: [[u64; 2]; 1] = [[b"nope".as_ptr() as u64, 4]];
    eq("comm pwritev espipe", sys(SYS_PWRITEV, [fd as u64, pwiov.as_ptr() as u64, 1, 0, 0, 0]), ESPIPE)?;

    // Out-of-range count fails access_ok (-EFAULT) before comm_write truncates to 15.
    eq(
        "comm huge count efault",
        sys(SYS_WRITE, [fd as u64, b"abc".as_ptr() as u64, 1u64 << 62, 0, 0, 0]),
        common::EFAULT,
    )?;

    // writev on comm runs comm_write per non-empty segment (last wins); zero total leaves name unchanged.
    let segs: [[u64; 2]; 2] = [[b"abc".as_ptr() as u64, 3], [b"def".as_ptr() as u64, 3]];
    eq("comm writev two segments", sys(SYS_WRITEV, [fd as u64, segs.as_ptr() as u64, 2, 0, 0, 0]), 6)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm writev last segment wins", &buf[..n] == b"def\n", n as i64)?;
    eq("comm writev iovcnt 0", sys(SYS_WRITEV, [fd as u64, segs.as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    let empty_segs: [[u64; 2]; 2] = [[b"x".as_ptr() as u64, 0], [b"y".as_ptr() as u64, 0]];
    eq("comm writev all-empty", sys(SYS_WRITEV, [fd as u64, empty_segs.as_ptr() as u64, 2, 0, 0, 0]), 0)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm writev empty leaves name unchanged", &buf[..n] == b"def\n", n as i64)?;
    let partial_segs: [[u64; 2]; 2] = [[b"seg1".as_ptr() as u64, 4], [0, 4]];
    eq(
        "comm writev partial fault returns first len",
        sys(SYS_WRITEV, [fd as u64, partial_segs.as_ptr() as u64, 2, 0, 0, 0]),
        4,
    )?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm writev partial fault keeps first segment", &buf[..n] == b"seg1\n", n as i64)?;

    // sendfile into comm returns -EINVAL (no .splice_write on .write-only procfs files).
    let sf_in = ok(
        "open version for sendfile",
        sys(SYS_OPENAT, [AT_FDCWD, b"/proc/version\0".as_ptr() as u64, O_RDONLY, 0, 0, 0]),
    )? as i32;
    eq("sendfile into comm einval", sys(SYS_SENDFILE, [fd as u64, sf_in as u64, 0, 8, 0, 0]), common::EINVAL)?;
    close(sf_in)?;

    // 0-byte write clears name to empty.
    eq("comm write 0 bytes", sys(SYS_WRITE, [fd as u64, b"x".as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm empty after 0-byte write", &buf[..n] == b"\n", n as i64)?;
    close(fd)?;
    eq("restore comm", sys(SYS_PRCTL, [PR_SET_NAME, orig.as_ptr() as u64, 0, 0, 0, 0]), 0)?;

    // Cross-process comm read + write checks + reaped -ESRCH:
    // Child sets PR_SET_NAME("target"), parent reads /proc/<child>/comm == "target\n",
    // checks cross-group write (-EINVAL / -EFAULT) and post-reap -ESRCH on held comm & limits.
    let ready = pipe(0)?;
    let gate = pipe(0)?;
    let child = ok("fork comm target", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        let _ = close(ready[0]);
        let _ = close(gate[1]);
        let _ = sys(SYS_PRCTL, [PR_SET_NAME, b"target\0".as_ptr() as u64, 0, 0, 0, 0]);
        let _ = write_byte(ready[1], b'R');
        let _ = close(ready[1]);
        let _ = read_byte(gate[0]);
        common::exit_group(0);
    }
    close(ready[1])?;
    close(gate[0])?;
    ensure("comm target ready", read_byte(ready[0]) == Some(b'R'), 0)?;
    close(ready[0])?;
    let mut pbuf = [0u8; 64];
    let comm_path = format_proc_path(&mut pbuf, child as u32, b"/comm");
    let cn = read_path(comm_path, &mut buf)?;
    ensure("cross-process comm reads target", &buf[..cn] == b"target\n", cn as i64)?;
    let cfd = ok("open child comm", sys(SYS_OPENAT, [AT_FDCWD, comm_path.as_ptr() as u64, O_RDWR, 0, 0, 0]))? as i32;
    let mut lbuf = [0u8; 64];
    let lim_path = format_proc_path(&mut lbuf, child as u32, b"/limits");
    let lfd = ok("open child limits", sys(SYS_OPENAT, [AT_FDCWD, lim_path.as_ptr() as u64, O_RDONLY, 0, 0, 0]))? as i32;
    eq(
        "other group comm valid buf -> EINVAL",
        sys(SYS_WRITE, [cfd as u64, b"nope".as_ptr() as u64, 4, 0, 0, 0]),
        common::EINVAL,
    )?;
    eq("other group comm bad buf -> EFAULT", sys(SYS_WRITE, [cfd as u64, 0, 4, 0, 0, 0]), common::EFAULT)?;
    // Let child exit and reap it.
    close(gate[1])?;
    let mut status = 0i32;
    eq("wait comm child", sys(SYS_WAIT4, [child as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]), child)?;
    eq(
        "reaped comm read -> ESRCH",
        sys(SYS_READ, [cfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]),
        NEG_ESRCH,
    )?;
    eq(
        "reaped comm write valid -> ESRCH",
        sys(SYS_WRITE, [cfd as u64, b"dead".as_ptr() as u64, 4, 0, 0, 0]),
        NEG_ESRCH,
    )?;
    eq("reaped comm write bad buf -> EFAULT", sys(SYS_WRITE, [cfd as u64, 0, 4, 0, 0, 0]), common::EFAULT)?;
    eq(
        "reaped limits read -> ESRCH",
        sys(SYS_READ, [lfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]),
        NEG_ESRCH,
    )?;
    close(cfd)?;
    close(lfd)?;

    // Non-leader sibling writes /proc/self/comm while leader is alive -> leader's PR_GET_NAME updates.
    fork_report("live sibling updates leader comm", |result_wr| {
        let stk = sys(SYS_MMAP, [0, 65536, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]);
        if stk < 0 {
            let _ = write_byte(result_wr, 1);
            common::exit_group(0);
        }
        let st = LiveSiblingCommState { sib_ctid: AtomicU32::new(0), done: AtomicU32::new(0) };
        let flags = THREAD_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
        // SAFETY: `stk` and `st` stay live until `wait_thread_gone` confirms the sibling exited.
        let sib = unsafe {
            clone_raw_thread(
                stk as u64 + 65536,
                flags,
                live_leader_sib,
                &st as *const _ as *mut c_void,
                &st.sib_ctid as *const _ as *mut u32,
            )
        };
        if sib <= 0 {
            let _ = write_byte(result_wr, 2);
            common::exit_group(0);
        }
        let me = sys(SYS_GETPID, [0; 6]);
        wait_thread_gone(me, sib);
        let mut got = [0u8; 16];
        let ok_pr = sys(SYS_PRCTL, [PR_GET_NAME, got.as_mut_ptr() as u64, 0, 0, 0, 0]) == 0;
        let code = if st.done.load(SeqCst) == 1 && ok_pr && &got == b"live_sib_comm\0\0\0" { 0 } else { 3 };
        let _ = write_byte(result_wr, code);
        let _ = close(result_wr);
        common::exit_group(0);
    })?;

    // Exited leader keeps comm while sibling lives, and sibling's write updates it.
    fork_report("exited-leader comm check", |result_wr| {
        let _ = sys(SYS_PRCTL, [PR_SET_NAME, b"leader0\0".as_ptr() as u64, 0, 0, 0, 0]);
        let mem = sys(SYS_MMAP, [0, 65536 + 4096, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]);
        if mem < 0 {
            common::exit_group(1);
        }
        let st_ptr = mem as *mut ExitedLeaderCommState;
        let leader_tid = sys(SYS_GETPID, [0; 6]);
        // SAFETY: `mem` is a freshly mmapped page-aligned writable region of
        // 4096 + 65536 bytes: the first page holds `ExitedLeaderCommState`
        // (aligned and well under 4096 bytes) and the remaining 64 KiB is the
        // non-overlapping stack for `exited_leader_sib`, staying mapped until
        // the sibling exits the process.
        unsafe {
            st_ptr.write(ExitedLeaderCommState {
                leader_tid,
                sib_ctid: AtomicU32::new(0),
                sib_ready: AtomicU32::new(0),
                result_wr,
            });
            let st = &*st_ptr;
            let flags = THREAD_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
            let sib = clone_raw_thread(
                mem as u64 + 4096 + 65536,
                flags,
                exited_leader_sib,
                st_ptr as *mut c_void,
                &st.sib_ctid as *const _ as *mut u32,
            );
            if sib <= 0 {
                common::exit_group(2);
            }
            while st.sib_ready.load(SeqCst) == 0 {
                nap();
            }
        }
        exit_thread(0);
    })
}

pub fn run() -> c_int {
    run_checks(&[
        ("pdeath-three-exits", &check_pdeath_three_exits),
        ("pdeath-args-and-inheritance", &check_pdeath_args_and_inheritance),
        ("procfs-files-and-inotify", &check_procfs_files_and_inotify),
        ("procfs-comm-writes", &check_procfs_comm_writes),
    ])
}
