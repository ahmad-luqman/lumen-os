//! Wave A (#628, #629, #632): `prctl(PR_SET_PDEATHSIG/PR_GET_PDEATHSIG)`,
//! deterministic multi-hop parent-death delivery, `/proc/filesystems`,
//! `/proc/<pid>/comm`, `/proc/<pid>/limits`, and stable procfs inotify identity.

use crate::common::{
    self, EAGAIN, EFAULT, EINVAL, EROFS, Fail, R, SYS_PWRITE64, close, ensure, eq, ok, pipe, run_checks, sys,
};
use crate::*;
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering::SeqCst};

const SYS_PRCTL: u64 = 157;
const SYS_GETPPID: u64 = 110;
const SYS_RT_SIGTIMEDWAIT: u64 = 128;
const SYS_TGKILL: u64 = 234;
const SYS_PRLIMIT64: u64 = 302;
const SYS_INOTIFY_INIT1: u64 = 294;
const SYS_INOTIFY_ADD_WATCH: u64 = 254;
const SYS_INOTIFY_RM_WATCH: u64 = 255;

const PR_SET_PDEATHSIG: u64 = 1;
const PR_GET_PDEATHSIG: u64 = 2;
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;

const RLIMIT_FSIZE: u64 = 1;
const RLIMIT_NOFILE: u64 = 7;

const IN_NONBLOCK: u64 = 0x800;
const IN_ACCESS: u32 = 0x0000_0001;
const IN_MODIFY: u32 = 0x0000_0002;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
const IN_OPEN: u32 = 0x0000_0020;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_TRUNC: u64 = 0o1000;
const AT_FDCWD: u64 = (-100i64) as u64;

const ESRCH: i64 = -3;
const SI_USER: i32 = 0;

const THREAD_FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

fn nap() {
    sys(SYS_POLL, [0, 0, 1, 0, 0, 0]);
}

fn exit_thread(code: u64) -> ! {
    sys(SYS_EXIT, [code, 0, 0, 0, 0, 0]);
    common::exit_group(code)
}

/// Raw `clone(2)` spawning a thread onto `stack` that calls `entry(arg)` and
/// never returns.
///
/// # Safety
/// `stack` must point to the top of a valid writable mapping that outlives the
/// thread, `arg` must stay valid while `entry` uses it, and `tid` must stay
/// valid until `CLONE_CHILD_CLEARTID` finishes.
#[unsafe(naked)]
unsafe extern "C" fn clone_raw_thread(
    stack: u64,
    flags: u64,
    entry: extern "C" fn(*mut c_void) -> !,
    arg: *mut c_void,
    tid: *mut u32,
) -> i64 {
    core::arch::naked_asm!(
        "and rdi, -16",
        "sub rdi, 16",
        "mov [rdi], rdx",
        "mov [rdi + 8], rcx",
        "mov rdx, r8",
        "mov r10, r8",
        "xchg rdi, rsi",
        "xor r8d, r8d",
        "mov eax, 56",
        "syscall",
        "test rax, rax",
        "jnz 2f",
        "mov rax, [rsp]",
        "mov rdi, [rsp + 8]",
        "add rsp, 16",
        "call rax",
        "ud2",
        "2: ret",
    );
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

fn format_proc_path<'a>(buf: &'a mut [u8; 64], pid: i64, suffix: &[u8]) -> &'a [u8] {
    let mut pos = 0;
    let prefix = b"/proc/";
    buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    let mut tmp = [0u8; 20];
    let mut n = 0;
    let mut v = pid as u64;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    for i in (0..n).rev() {
        buf[pos] = tmp[i];
        pos += 1;
    }
    buf[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();
    buf[pos] = 0;
    &buf[..=pos]
}

fn wait_thread_gone(tgid: i64, tid: i64) {
    while sys(SYS_TGKILL, [tgid as u64, tid as u64, 0, 0, 0, 0]) != ESRCH {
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

// ---- Check 1: deterministic L / T1 / T2 three-exit pdeathsig test ----

struct ThreeExitState {
    parent_pid: i64,
    t1_tid: AtomicI64,
    t2_tid: AtomicU32,
    t1_ctid: AtomicU32,
    t1_go_fork: AtomicU32,
    t1_forked: AtomicU32,
    t2_exit: AtomicU32,
    t1_exit: AtomicU32,
    ready_rd: i32,
    ready_wr: i32,
    result_wr: i32,
}

const PDEATH_SIG: u64 = 35;

extern "C" fn t2_worker(arg: *mut c_void) -> ! {
    // SAFETY: `ThreeExitState` lives in the sub-parent's static/stack until all threads exit.
    let st = unsafe { &*(arg as *const ThreeExitState) };
    while st.t2_exit.load(SeqCst) == 0 {
        nap();
    }
    exit_thread(0)
}

extern "C" fn t1_worker(arg: *mut c_void) -> ! {
    // SAFETY: `ThreeExitState` lives until L exits after T1 is confirmed gone.
    let st = unsafe { &*(arg as *const ThreeExitState) };
    let my_tid = sys(SYS_GETTID, [0; 6]);
    st.t1_tid.store(my_tid, SeqCst);
    while st.t1_go_fork.load(SeqCst) == 0 {
        nap();
    }
    let child = sys(SYS_FORK, [0; 6]);
    if child == 0 {
        // Grandchild: block PDEATH_SIG, arm PR_SET_PDEATHSIG, notify T1.
        let _ = sys(SYS_CLOSE, [st.ready_rd as u64, 0, 0, 0, 0, 0]);
        let code = grandchild_run(st.parent_pid, st.ready_wr);
        let b = [code];
        let _ = sys(SYS_WRITE, [st.result_wr as u64, b.as_ptr() as u64, 1, 0, 0, 0]);
        let _ = sys(SYS_CLOSE, [st.result_wr as u64, 0, 0, 0, 0, 0]);
        common::exit_group(0)
    }
    // Wait for child to finish setting PR_SET_PDEATHSIG before letting T2 exit.
    let mut ready = [0u8; 1];
    let n = sys(SYS_READ, [st.ready_rd as u64, ready.as_mut_ptr() as u64, 1, 0, 0, 0]);
    if child < 0 || n != 1 || ready[0] != b'R' {
        st.t1_forked.store(2, SeqCst);
        exit_thread(1)
    }
    st.t1_forked.store(1, SeqCst);
    while st.t1_exit.load(SeqCst) == 0 {
        nap();
    }
    exit_thread(0)
}

fn grandchild_run(parent_pid: i64, ready_wr: i32) -> u8 {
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
    let b = [b'R'];
    if sys(SYS_WRITE, [ready_wr as u64, b.as_ptr() as u64, 1, 0, 0, 0]) != 1 {
        return 4;
    }
    let _ = sys(SYS_CLOSE, [ready_wr as u64, 0, 0, 0, 0, 0]);

    // Expect signal #1 (T1 exit -> reparented to L) and signal #2 (L exit -> reparented to init).
    let mut si1 = [0u8; 128];
    let r1 = sys(SYS_RT_SIGTIMEDWAIT, [&mask as *const _ as u64, si1.as_mut_ptr() as u64, 0, 8, 0, 0]);
    if r1 != PDEATH_SIG as i64 || si_code(&si1) != SI_USER || si_pid(&si1) as i64 != parent_pid {
        return 5;
    }
    let mut si2 = [0u8; 128];
    let r2 = sys(SYS_RT_SIGTIMEDWAIT, [&mask as *const _ as u64, si2.as_mut_ptr() as u64, 0, 8, 0, 0]);
    if r2 != PDEATH_SIG as i64 || si_code(&si2) != SI_USER || si_pid(&si2) as i64 != parent_pid {
        return 6;
    }
    while sys(SYS_GETPPID, [0; 6]) != 1 {
        nap();
    }
    // Zero-timeout sigtimedwait must find no 3rd signal.
    let zero = [0i64; 2];
    let mut si3 = [0u8; 128];
    let r3 =
        sys(SYS_RT_SIGTIMEDWAIT, [&mask as *const _ as u64, si3.as_mut_ptr() as u64, zero.as_ptr() as u64, 8, 0, 0]);
    if r3 != EAGAIN {
        return 7;
    }
    0
}

fn check_pdeath_three_exits() -> R {
    let result_pipe = pipe(0)?;
    let sub = ok("fork sub-parent", sys(SYS_FORK, [0; 6]))?;
    if sub == 0 {
        let _ = sys(SYS_CLOSE, [result_pipe[0] as u64, 0, 0, 0, 0, 0]);
        let Ok(ready_pipe) = pipe(0) else { common::exit_group(10) };
        let parent_pid = sys(SYS_GETPID, [0; 6]);
        let s1 = sys(SYS_MMAP, [0, 65536, 3, 0x22, u64::MAX, 0]);
        let s2 = sys(SYS_MMAP, [0, 65536, 3, 0x22, u64::MAX, 0]);
        if s1 < 0 || s2 < 0 {
            common::exit_group(11);
        }
        let st = ThreeExitState {
            parent_pid,
            t1_tid: AtomicI64::new(0),
            t2_tid: AtomicU32::new(0),
            t1_ctid: AtomicU32::new(0),
            t1_go_fork: AtomicU32::new(0),
            t1_forked: AtomicU32::new(0),
            t2_exit: AtomicU32::new(0),
            t1_exit: AtomicU32::new(0),
            ready_rd: ready_pipe[0],
            ready_wr: ready_pipe[1],
            result_wr: result_pipe[1],
        };
        let flags = THREAD_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
        // SAFETY: `s1`, `s2`, and `st` stay live until both threads are confirmed exited via `tgkill`.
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
        if st.t1_forked.load(SeqCst) != 1 || st.t1_tid.load(SeqCst) != t1 || t1 == parent_pid {
            common::exit_group(13);
        }
        // Close our copies of pipes before exiting so main observes EOF once grandchild finishes.
        let _ = sys(SYS_CLOSE, [ready_pipe[0] as u64, 0, 0, 0, 0, 0]);
        let _ = sys(SYS_CLOSE, [ready_pipe[1] as u64, 0, 0, 0, 0, 0]);
        let _ = sys(SYS_CLOSE, [result_pipe[1] as u64, 0, 0, 0, 0, 0]);

        // 1. T2 exits via SYS_exit, confirmed gone via tgkill == -ESRCH.
        st.t2_exit.store(1, SeqCst);
        wait_thread_gone(parent_pid, t2);
        // 2. T1 exits via SYS_exit, confirmed gone via tgkill == -ESRCH.
        st.t1_exit.store(1, SeqCst);
        wait_thread_gone(parent_pid, t1);
        // 3. Leader L exits via SYS_exit (not exit_group).
        exit_thread(0);
    }
    close(result_pipe[1])?;
    let mut status = 0i32;
    eq("wait sub-parent", sys(SYS_WAIT4, [sub as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]), sub)?;
    eq("sub-parent exit status", status as i64, 0)?;

    let mut out = [0u8; 4];
    let n = read_all(result_pipe[0], &mut out)?;
    close(result_pipe[0])?;
    eq("grandchild result byte count", n as i64, 1)?;
    eq("grandchild check result", out[0] as i64, 0)
}

// ---- Check 2: argument checks, inheritance, exec preservation, two-thread child ----

struct TwoThreadChildState {
    sib_ctid: AtomicU32,
    sib_ready: AtomicU32,
    sib_exit: AtomicU32,
}

const CHILD_SIG_A: u64 = 36;
const CHILD_SIG_B: u64 = 37;

extern "C" fn child_sib_worker(arg: *mut c_void) -> ! {
    // SAFETY: `TwoThreadChildState` outlives this sibling thread.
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
    if sig != 38 {
        say!("FAIL pdeath-exec-child: expected 38, got {sig}");
        return 2;
    }
    0
}

fn check_pdeath_args_and_inheritance() -> R {
    // Validation: 65 and upper-32-bit-nonzero values are -EINVAL; bad ptr is -EFAULT; 0..=64 ok.
    eq("pdeath 65 einval", sys(SYS_PRCTL, [PR_SET_PDEATHSIG, 65, 0, 0, 0, 0]), EINVAL)?;
    eq("pdeath high bits einval", sys(SYS_PRCTL, [PR_SET_PDEATHSIG, (1u64 << 32) | 9, 0, 0, 0, 0]), EINVAL)?;
    eq("pdeath bad ptr efault", sys(SYS_PRCTL, [PR_GET_PDEATHSIG, 0, 0, 0, 0, 0]), EFAULT)?;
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
        if sys(SYS_PRCTL, [PR_SET_PDEATHSIG, 38, 0, 0, 0, 0]) != 0 {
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
    let result_pipe = pipe(0)?;
    let sub = ok("fork two-thread sub-parent", sys(SYS_FORK, [0; 6]))?;
    if sub == 0 {
        let _ = sys(SYS_CLOSE, [result_pipe[0] as u64, 0, 0, 0, 0, 0]);
        let Ok(ready_pipe) = pipe(0) else { common::exit_group(20) };
        let child = sys(SYS_FORK, [0; 6]);
        if child == 0 {
            let _ = sys(SYS_CLOSE, [ready_pipe[0] as u64, 0, 0, 0, 0, 0]);
            let mask = sig_bit(CHILD_SIG_A) | sig_bit(CHILD_SIG_B);
            if sys(SYS_RT_SIGPROCMASK, [SIG_BLOCK, &mask as *const _ as u64, 0, 8, 0, 0]) != 0 {
                let _ = sys(SYS_WRITE, [result_pipe[1] as u64, b"\x01".as_ptr() as u64, 1, 0, 0, 0]);
                common::exit_group(0);
            }
            if sys(SYS_PRCTL, [PR_SET_PDEATHSIG, CHILD_SIG_A, 0, 0, 0, 0]) != 0 {
                let _ = sys(SYS_WRITE, [result_pipe[1] as u64, b"\x02".as_ptr() as u64, 1, 0, 0, 0]);
                common::exit_group(0);
            }
            let stk = sys(SYS_MMAP, [0, 65536, 3, 0x22, u64::MAX, 0]);
            if stk < 0 {
                let _ = sys(SYS_WRITE, [result_pipe[1] as u64, b"\x03".as_ptr() as u64, 1, 0, 0, 0]);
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
                let _ = sys(SYS_WRITE, [result_pipe[1] as u64, b"\x04".as_ptr() as u64, 1, 0, 0, 0]);
                common::exit_group(0);
            }
            let _ = sys(SYS_WRITE, [ready_pipe[1] as u64, b"G".as_ptr() as u64, 1, 0, 0, 0]);
            let _ = sys(SYS_CLOSE, [ready_pipe[1] as u64, 0, 0, 0, 0, 0]);
            let mut si = [0u8; 128];
            let s1 = sys(SYS_RT_SIGTIMEDWAIT, [&mask as *const _ as u64, si.as_mut_ptr() as u64, 0, 8, 0, 0]);
            let s2 = sys(SYS_RT_SIGTIMEDWAIT, [&mask as *const _ as u64, si.as_mut_ptr() as u64, 0, 8, 0, 0]);
            let zero = [0i64; 2];
            let s3 = sys(
                SYS_RT_SIGTIMEDWAIT,
                [&mask as *const _ as u64, si.as_mut_ptr() as u64, zero.as_ptr() as u64, 8, 0, 0],
            );
            let me = sys(SYS_GETPID, [0; 6]);
            st.sib_exit.store(1, SeqCst);
            wait_thread_gone(me, sib);
            let got_both = (s1 == CHILD_SIG_A as i64 && s2 == CHILD_SIG_B as i64)
                || (s1 == CHILD_SIG_B as i64 && s2 == CHILD_SIG_A as i64);
            let res = if got_both && s3 == EAGAIN { 0u8 } else { 5u8 };
            let _ = sys(SYS_WRITE, [result_pipe[1] as u64, &res as *const _ as u64, 1, 0, 0, 0]);
            let _ = sys(SYS_CLOSE, [result_pipe[1] as u64, 0, 0, 0, 0, 0]);
            common::exit_group(0);
        }
        let _ = sys(SYS_CLOSE, [ready_pipe[1] as u64, 0, 0, 0, 0, 0]);
        let _ = sys(SYS_CLOSE, [result_pipe[1] as u64, 0, 0, 0, 0, 0]);
        let mut ready = [0u8; 1];
        if child < 0 || sys(SYS_READ, [ready_pipe[0] as u64, ready.as_mut_ptr() as u64, 1, 0, 0, 0]) != 1 {
            common::exit_group(21);
        }
        let _ = sys(SYS_CLOSE, [ready_pipe[0] as u64, 0, 0, 0, 0, 0]);
        exit_thread(0);
    }
    close(result_pipe[1])?;
    eq("wait two-thread sub-parent", sys(SYS_WAIT4, [sub as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]), sub)?;
    eq("two-thread sub-parent status", status as i64, 0)?;
    let mut out = [0u8; 4];
    let n = read_all(result_pipe[0], &mut out)?;
    close(result_pipe[0])?;
    eq("two-thread child result count", n as i64, 1)?;
    eq("two-thread child received both", out[0] as i64, 0)
}

// ---- Check 3: /proc/filesystems, /proc/self/limits, and stable inotify identity ----

const IN_IGNORED: u32 = 0x8000;

fn drain_inotify_masks(ifd: i32, want_wd: i32) -> Result<u32, Fail> {
    let mut buf = [0u8; 512];
    let mut seen = 0u32;
    loop {
        let n = sys(SYS_READ, [ifd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]);
        if n == EAGAIN || n == 0 {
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

    // /proc/self/limits: mode 0444, reflects live prlimit64 updates.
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
            if line == "Max nice priority         unlimited            unlimited            " {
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

// ---- Check 4: /proc/<pid>/comm writes, exited leader, other thread group, reaped ESRCH ----

struct ExitedLeaderCommState {
    leader_tid: i64,
    sib_ctid: AtomicU32,
    sib_ready: AtomicU32,
    result_wr: i32,
}

extern "C" fn exited_leader_sib(arg: *mut c_void) -> ! {
    // SAFETY: `ExitedLeaderCommState` lives on the heap mapping for the process's life.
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
            let _ = sys(SYS_CLOSE, [wfd as u64, 0, 0, 0, 0, 0]);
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
    let _ = sys(SYS_WRITE, [st.result_wr as u64, &code as *const _ as u64, 1, 0, 0, 0]);
    let _ = sys(SYS_CLOSE, [st.result_wr as u64, 0, 0, 0, 0, 0]);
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

    // Embedded NUL stops name; full count still returned.
    eq("comm write embedded nul", sys(SYS_WRITE, [fd as u64, b"abc\0def".as_ptr() as u64, 7, 0, 0, 0]), 7)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm embedded nul", &buf[..n] == b"abc\n", n as i64)?;

    // Offset ignored via pwrite64.
    eq("comm pwrite64 nonzero offset", sys(SYS_PWRITE64, [fd as u64, b"pwrite_ok".as_ptr() as u64, 9, 10, 0, 0]), 9)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm pwrite64 result", &buf[..n] == b"pwrite_ok\n", n as i64)?;

    // 0-byte write clears name to empty.
    eq("comm write 0 bytes", sys(SYS_WRITE, [fd as u64, b"x".as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    let n = read_path(b"/proc/self/comm\0", &mut buf)?;
    ensure("comm empty after 0-byte write", &buf[..n] == b"\n", n as i64)?;
    close(fd)?;
    eq("restore comm", sys(SYS_PRCTL, [PR_SET_NAME, orig.as_ptr() as u64, 0, 0, 0, 0]), 0)?;

    // Cross-thread-group write: valid buf -> -EINVAL; bad buf -> -EFAULT (before -EINVAL).
    // Also hold child's comm & limits fds across reap -> -ESRCH (and -EFAULT precedes -ESRCH).
    let gate = pipe(0)?;
    let child = ok("fork comm target", sys(SYS_FORK, [0; 6]))?;
    if child == 0 {
        let _ = sys(SYS_CLOSE, [gate[1] as u64, 0, 0, 0, 0, 0]);
        let mut b = [0u8; 1];
        let _ = sys(SYS_READ, [gate[0] as u64, b.as_mut_ptr() as u64, 1, 0, 0, 0]);
        common::exit_group(0);
    }
    close(gate[0])?;
    let mut pbuf = [0u8; 64];
    let comm_path = format_proc_path(&mut pbuf, child, b"/comm");
    let cfd = ok("open child comm", sys(SYS_OPENAT, [AT_FDCWD, comm_path.as_ptr() as u64, O_RDWR, 0, 0, 0]))? as i32;
    let mut lbuf = [0u8; 64];
    let lim_path = format_proc_path(&mut lbuf, child, b"/limits");
    let lfd = ok("open child limits", sys(SYS_OPENAT, [AT_FDCWD, lim_path.as_ptr() as u64, O_RDONLY, 0, 0, 0]))? as i32;
    eq(
        "other group comm valid buf -> EINVAL",
        sys(SYS_WRITE, [cfd as u64, b"nope".as_ptr() as u64, 4, 0, 0, 0]),
        EINVAL,
    )?;
    eq("other group comm bad buf -> EFAULT", sys(SYS_WRITE, [cfd as u64, 0, 4, 0, 0, 0]), EFAULT)?;
    // Let child exit and reap it.
    close(gate[1])?;
    let mut status = 0i32;
    eq("wait comm child", sys(SYS_WAIT4, [child as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]), child)?;
    eq(
        "reaped comm read -> ESRCH",
        sys(SYS_READ, [cfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]),
        ESRCH,
    )?;
    eq("reaped comm write valid -> ESRCH", sys(SYS_WRITE, [cfd as u64, b"dead".as_ptr() as u64, 4, 0, 0, 0]), ESRCH)?;
    eq("reaped comm write bad buf -> EFAULT", sys(SYS_WRITE, [cfd as u64, 0, 4, 0, 0, 0]), EFAULT)?;
    eq(
        "reaped limits read -> ESRCH",
        sys(SYS_READ, [lfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0]),
        ESRCH,
    )?;
    close(cfd)?;
    close(lfd)?;

    // Exited leader keeps comm while sibling lives, and sibling's write updates it.
    let res_pipe = pipe(0)?;
    let proc_pid = ok("fork exited-leader comm", sys(SYS_FORK, [0; 6]))?;
    if proc_pid == 0 {
        let _ = sys(SYS_CLOSE, [res_pipe[0] as u64, 0, 0, 0, 0, 0]);
        let _ = sys(SYS_PRCTL, [PR_SET_NAME, b"leader0\0".as_ptr() as u64, 0, 0, 0, 0]);
        let mem = sys(SYS_MMAP, [0, 65536 + 4096, 3, 0x22, u64::MAX, 0]);
        if mem < 0 {
            common::exit_group(1);
        }
        let st_ptr = mem as *mut ExitedLeaderCommState;
        let leader_tid = sys(SYS_GETPID, [0; 6]);
        // SAFETY: `mem` is a freshly mmapped page-aligned writable region.
        unsafe {
            st_ptr.write(ExitedLeaderCommState {
                leader_tid,
                sib_ctid: AtomicU32::new(0),
                sib_ready: AtomicU32::new(0),
                result_wr: res_pipe[1],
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
    }
    close(res_pipe[1])?;
    eq(
        "wait exited-leader proc",
        sys(SYS_WAIT4, [proc_pid as u64, &mut status as *mut _ as u64, 0, 0, 0, 0]),
        proc_pid,
    )?;
    let mut out = [0u8; 4];
    let n = read_all(res_pipe[0], &mut out)?;
    close(res_pipe[0])?;
    eq("exited-leader comm result count", n as i64, 1)?;
    eq("exited-leader comm check", out[0] as i64, 0)
}

pub fn run() -> c_int {
    run_checks(&[
        ("pdeath-three-exits", &check_pdeath_three_exits),
        ("pdeath-args-and-inheritance", &check_pdeath_args_and_inheritance),
        ("procfs-files-and-inotify", &check_procfs_files_and_inotify),
        ("procfs-comm-writes", &check_procfs_comm_writes),
    ])
}
