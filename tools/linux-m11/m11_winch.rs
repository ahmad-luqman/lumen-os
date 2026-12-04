//! `m11_winch`: M11 T (#652) foreground SIGWINCH probe for PTY terminal resize
//! verification (ARCHITECTURE section 8, "T: terminal windows on real PTYs").
//!
//! Installs a `SIGWINCH` handler (without `SA_RESTART`), prints
//! `m11_winch: ready`, and on each `SIGWINCH` reads `TIOCGWINSZ` and prints
//! `W <n> <rows> <cols>`. Exits cleanly with status 0 on `q`, EOF (Ctrl-D in
//! canonical mode), or `POLLHUP`; `SIGINT`/`SIGHUP` use default signal
//! termination.
//! SIGWINCH stays blocked while checking and reporting the counter; `ppoll`
//! atomically unblocks it while waiting so a resize between the counter check
//! and the wait cannot leave the probe asleep with an unreported signal.
//!
//! Cross-compiled with `$(MUSL_EXE)` into `build/linux/m11_winch` and staged at
//! `/usr/local/bin/m11_winch` in both `alpine-rootfs.ext4` and `alpine-dev.ext4`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use core::arch::{asm, global_asm};
use core::ffi::c_int;
use core::sync::atomic::{AtomicUsize, Ordering};

global_asm!(".global m11_winch_sigreturn", "m11_winch_sigreturn:", "mov eax, 15", "syscall", "ud2");

// SAFETY: `m11_winch_sigreturn` is defined in the `global_asm!` block above.
unsafe extern "C" {
    fn m11_winch_sigreturn();
}

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_IOCTL: u64 = 16;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_PPOLL: u64 = 271;

const SIGWINCH: u64 = 28;
const SIG_BLOCK: u64 = 0;
const SA_RESTORER: u64 = 0x0400_0000;
const TIOCGWINSZ: u64 = 0x5413;

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const EINTR: i64 = -4;

#[repr(C)]
struct KernelSigaction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

#[repr(C)]
#[derive(Default)]
struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

static WINCH_COUNT: AtomicUsize = AtomicUsize::new(0);

extern "C" fn on_winch(_sig: c_int) {
    WINCH_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    exit(127)
}

#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

fn syscall3(nr: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    // SAFETY: Linux x86-64 syscall ABI; callers validate pointers and lengths.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as i64 => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

fn syscall4(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    // SAFETY: Linux x86-64 syscall ABI; callers validate pointers and lengths.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as i64 => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

fn syscall5(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    // SAFETY: Linux x86-64 syscall ABI; callers validate pointers and lengths.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr as i64 => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

fn exit(code: i32) -> ! {
    // SAFETY: `exit_group` terminates all threads and never returns.
    unsafe {
        asm!(
            "syscall",
            in("rax") SYS_EXIT_GROUP,
            in("rdi") code as u64,
            options(noreturn, nostack),
        );
    }
}

fn write_all(fd: u64, msg: &[u8]) {
    let mut off = 0;
    while off < msg.len() {
        let rc = syscall3(SYS_WRITE, fd, msg.as_ptr().wrapping_add(off) as u64, (msg.len() - off) as u64);
        if rc == EINTR {
            continue;
        }
        if rc <= 0 {
            break;
        }
        off += rc as usize;
    }
}

fn push_usize(buf: &mut [u8], pos: &mut usize, mut n: usize) {
    let mut tmp = [0u8; 20];
    let mut len = 0;
    loop {
        tmp[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in (0..len).rev() {
        if *pos < buf.len() {
            buf[*pos] = tmp[i];
            *pos += 1;
        }
    }
}

fn report_winch(n: usize) {
    let mut ws = Winsize::default();
    let mut rc = syscall3(SYS_IOCTL, 0, TIOCGWINSZ, (&mut ws as *mut Winsize) as u64);
    if rc < 0 {
        rc = syscall3(SYS_IOCTL, 1, TIOCGWINSZ, (&mut ws as *mut Winsize) as u64);
    }
    if rc < 0 {
        ws = Winsize::default();
    }
    let mut line = [0u8; 64];
    let mut pos = 0;
    line[pos] = b'W';
    pos += 1;
    line[pos] = b' ';
    pos += 1;
    push_usize(&mut line, &mut pos, n);
    line[pos] = b' ';
    pos += 1;
    push_usize(&mut line, &mut pos, ws.ws_row as usize);
    line[pos] = b' ';
    pos += 1;
    push_usize(&mut line, &mut pos, ws.ws_col as usize);
    line[pos] = b'\n';
    pos += 1;
    write_all(1, &line[..pos]);
}

#[unsafe(no_mangle)]
pub extern "C" fn main(_argc: c_int, _argv: *const *const u8) -> c_int {
    let sa = KernelSigaction {
        handler: on_winch as *const () as usize as u64,
        flags: SA_RESTORER,
        restorer: m11_winch_sigreturn as *const () as usize as u64,
        mask: 0,
    };
    if syscall4(SYS_RT_SIGACTION, SIGWINCH, (&sa as *const KernelSigaction) as u64, 0, 8) < 0 {
        write_all(2, b"m11_winch: rt_sigaction failed\n");
        return 1;
    }

    let winch_mask: u64 = 1 << (SIGWINCH - 1);
    if syscall4(SYS_RT_SIGPROCMASK, SIG_BLOCK, (&winch_mask as *const u64) as u64, 0, 8) < 0 {
        write_all(2, b"m11_winch: rt_sigprocmask failed\n");
        return 1;
    }
    let empty_mask: u64 = 0;

    write_all(1, b"m11_winch: ready\n");

    let mut seen = 0usize;
    loop {
        let cur = WINCH_COUNT.load(Ordering::Relaxed);
        while seen < cur {
            seen += 1;
            report_winch(seen);
        }

        let mut pfd = PollFd { fd: 0, events: POLLIN, revents: 0 };
        let rc = syscall5(SYS_PPOLL, (&mut pfd as *mut PollFd) as u64, 1, 0, (&empty_mask as *const u64) as u64, 8);
        if rc == EINTR {
            continue;
        }
        if rc < 0 {
            return 2;
        }
        if pfd.revents & (POLLHUP | POLLERR | POLLNVAL) != 0 {
            return 0;
        }
        if pfd.revents & POLLIN != 0 {
            let mut ch = [0u8; 16];
            let n = syscall3(SYS_READ, 0, ch.as_mut_ptr() as u64, ch.len() as u64);
            if n == EINTR {
                continue;
            }
            if n <= 0 {
                return 0;
            }
            for &b in &ch[..n as usize] {
                if b == b'q' || b == 0x04 {
                    return 0;
                }
            }
        }
    }
}
