//! What M9's test programs share (`mod common;` in each; ARCHITECTURE
//! section 15, "M9's tests"): the raw `syscall`, a line written in one
//! `write`, the panic handler, argument bytes, the checks' runner, and M9
//! syscall numbers and errno constants (declared up front by B0 so parallel C
//! lanes do not collide editing `common.rs`).
//!
//! A mode runs its checks through [`run_checks`]: one `ok <check>` line per
//! check passed; the first failed check prints `FAIL <check>: <what> (got
//! <value>)` and the program exits with the check's number (from 1), as
//! `m8_*` and `m7_vfs` do. Multi-process checks using [`Children`] also print
//! `FAIL <check> (round N): ...` (omitting `(round N)` when unnumbered),
//! child failure lines (`FAIL <role>[_<idx>] (round N): ...` and decoded
//! `exit=N`/`signal=N` statuses), and [`pin_and_confirm`] prints `pin: cpu=N`
//! before confirming CPU placement. A mode has fewer than 64 checks, so that
//! number is never [`USAGE_EXIT`] (or 127, a panic's). A check about a syscall
//! calls it by number ([`sys`], the raw `-errno`); a check about libc's use of
//! the kernel calls musl.

#![allow(dead_code)]

use core::arch::asm;
use core::ffi::c_int;
use core::fmt;

// SAFETY: musl C ABI symbols resolved at runtime by `/lib/ld-musl-x86_64.so.1`
// via `libc.musl-x86_64.so.1`.
unsafe extern "C" {
    pub fn _exit(status: c_int) -> !;
}

/// libcore is built to unwind, so its objects name this symbol; with
/// `panic=abort` nothing ever calls it.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

/// The exit code for arguments no mode takes (`EX_USAGE`).
pub const USAGE_EXIT: c_int = 64;

/// A raw `syscall` with up to six arguments: the kernel's return value
/// (`-errno` on failure).
pub fn sys(n: u64, a: [u64; 6]) -> i64 {
    let ret: i64;
    // SAFETY: the Linux x86-64 syscall convention: the number in rax, the
    // arguments in rdi, rsi, rdx, r10, r8, r9; rcx and r11 clobbered. The
    // callers' duty: every pointer passed points at memory this program owns
    // for the call, and every count fits the buffer behind its pointer.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n as i64 => ret,
            in("rdi") a[0],
            in("rsi") a[1],
            in("rdx") a[2],
            in("r10") a[3],
            in("r8") a[4],
            in("r9") a[5],
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

/// A line built in a fixed buffer, then written to stdout in one `write`.
/// One longer than the buffer is cut, and still ends in its newline.
pub struct Line {
    buf: [u8; 512],
    len: usize,
}

impl Line {
    pub fn new() -> Self {
        Self { buf: [0; 512], len: 0 }
    }

    pub fn send(&mut self) {
        if self.len == self.buf.len() {
            self.buf[self.len - 1] = b'\n';
        }
        let mut off = 0;
        while off < self.len {
            let rest = &self.buf[off..self.len];
            let n = sys(SYS_WRITE, [1, rest.as_ptr() as u64, rest.len() as u64, 0, 0, 0]);
            if n <= 0 {
                break;
            }
            off += n as usize;
        }
        self.len = 0;
    }
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.buf.len() - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// `println!` for these programs: one line, one `write`.
macro_rules! say {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let mut line = $crate::common::Line::new();
        let _ = writeln!(line, $($arg)*);
        line.send();
    }};
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    say!("PANIC {}", info);
    // SAFETY: `_exit` terminates the process immediately without unwinding.
    unsafe { _exit(127) }
}

/// A failed expectation: what was expected, and what came instead.
pub struct Fail {
    pub what: &'static str,
    pub got: i64,
}

pub type R = Result<(), Fail>;

/// `got == want`, or a [`Fail`] saying `what`.
pub fn eq(what: &'static str, got: i64, want: i64) -> R {
    if got == want { Ok(()) } else { Err(Fail { what, got }) }
}

/// `cond`, or a [`Fail`] saying `what` with `got`.
pub fn ensure(what: &'static str, cond: bool, got: i64) -> R {
    if cond { Ok(()) } else { Err(Fail { what, got }) }
}

/// A syscall that returns a descriptor or a count: its value, or a [`Fail`].
pub fn ok(what: &'static str, ret: i64) -> Result<i64, Fail> {
    if ret >= 0 { Ok(ret) } else { Err(Fail { what, got: ret }) }
}

/// Run a mode's checks in order, printing `ok <name>` for each that passes;
/// the first that fails prints why and is the program's exit code, its
/// number. 0 when all pass.
pub fn run_checks(checks: &[(&str, &dyn Fn() -> R)]) -> c_int {
    assert!(checks.len() < USAGE_EXIT as usize, "a mode has fewer than 64 checks");
    for (i, (name, check)) in checks.iter().enumerate() {
        match check() {
            Ok(()) => say!("ok {name}"),
            Err(Fail { what, got }) => {
                say!("FAIL {name}: {what} (got {got})");
                return (i + 1) as c_int;
            }
        }
    }
    0
}

/// The NUL-terminated C string at `p` as bytes.
///
/// # Safety
/// `p` points at a NUL-terminated string that outlives the program.
pub unsafe fn arg(p: *const u8) -> &'static [u8] {
    let mut n = 0;
    // SAFETY: the caller's contract: readable up to and including its NUL.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: the `n` bytes before the NUL are readable for the program's life.
    unsafe { core::slice::from_raw_parts(p, n) }
}

/// `main`'s arguments as bytes, at most 16 of them: more is a usage error,
/// printed, and the program exits [`USAGE_EXIT`].
///
/// # Safety
/// `argv` holds `argc` pointers to NUL-terminated strings that outlive the
/// program (the kernel's initial stack).
pub unsafe fn args(argc: c_int, argv: *const *const u8) -> ([&'static [u8]; 16], usize) {
    let mut out: [&[u8]; 16] = [b""; 16];
    let n = argc.max(0) as usize;
    if n > out.len() {
        say!("too many arguments ({n}, at most {})", out.len());
        // SAFETY: `_exit` terminates the process immediately without unwinding.
        unsafe { _exit(USAGE_EXIT) }
    }
    for (i, slot) in out[..n].iter_mut().enumerate() {
        // SAFETY: the caller's contract: `argv[i]` for `i < argc` is valid.
        *slot = unsafe { arg(*argv.add(i)) };
    }
    (out, n)
}

// Linux x86-64 syscall numbers.
pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_FSTAT: u64 = 5;
pub const SYS_POLL: u64 = 7;
pub const SYS_MMAP: u64 = 9;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_IOCTL: u64 = 16;
pub const SYS_MADVISE: u64 = 28;
pub const SYS_NANOSLEEP: u64 = 35;
pub const SYS_SENDFILE: u64 = 40;
pub const SYS_SOCKET: u64 = 41;
pub const SYS_CONNECT: u64 = 42;
pub const SYS_ACCEPT: u64 = 43;
pub const SYS_SENDTO: u64 = 44;
pub const SYS_RECVFROM: u64 = 45;
pub const SYS_SENDMSG: u64 = 46;
pub const SYS_RECVMSG: u64 = 47;
pub const SYS_SHUTDOWN: u64 = 48;
pub const SYS_BIND: u64 = 49;
pub const SYS_LISTEN: u64 = 50;
pub const SYS_GETSOCKNAME: u64 = 51;
pub const SYS_GETPEERNAME: u64 = 52;
pub const SYS_SOCKETPAIR: u64 = 53;
pub const SYS_SETSOCKOPT: u64 = 54;
pub const SYS_GETSOCKOPT: u64 = 55;
pub const SYS_FCNTL: u64 = 72;
pub const SYS_GETRESUID: u64 = 118;
pub const SYS_GETRESGID: u64 = 120;
pub const SYS_EPOLL_CREATE: u64 = 213;
pub const SYS_CLOCK_GETTIME: u64 = 228;
pub const SYS_EXIT_GROUP: u64 = 231;
pub const SYS_EPOLL_WAIT: u64 = 232;
pub const SYS_EPOLL_CTL: u64 = 233;
pub const SYS_EPOLL_PWAIT: u64 = 281;
pub const SYS_TIMERFD_CREATE: u64 = 283;
pub const SYS_EVENTFD: u64 = 284;
pub const SYS_TIMERFD_SETTIME: u64 = 286;
pub const SYS_TIMERFD_GETTIME: u64 = 287;
pub const SYS_ACCEPT4: u64 = 288;
pub const SYS_EVENTFD2: u64 = 290;
pub const SYS_EPOLL_CREATE1: u64 = 291;
pub const SYS_PIPE2: u64 = 293;
pub const SYS_MEMBARRIER: u64 = 324;
pub const SYS_COPY_FILE_RANGE: u64 = 326;
pub const SYS_EPOLL_PWAIT2: u64 = 441;

pub const EPERM: i64 = -1;
pub const EINTR: i64 = -4;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EFAULT: i64 = -14;
pub const EXDEV: i64 = -18;
pub const EINVAL: i64 = -22;
pub const EPIPE: i64 = -32;
pub const EDOM: i64 = -33;
pub const ENOSYS: i64 = -38;
pub const ELOOP: i64 = -40;
pub const EDESTADDRREQ: i64 = -89;
pub const EMSGSIZE: i64 = -90;
pub const ENOPROTOOPT: i64 = -92;
pub const EPROTONOSUPPORT: i64 = -93;
pub const EOPNOTSUPP: i64 = -95;
pub const EAFNOSUPPORT: i64 = -97;
pub const EADDRINUSE: i64 = -98;
pub const ECONNRESET: i64 = -104;
pub const EISCONN: i64 = -106;
pub const ENOTCONN: i64 = -107;
pub const ETOOMANYREFS: i64 = -109;
pub const ECONNREFUSED: i64 = -111;
pub const EALREADY: i64 = -114;
pub const EINPROGRESS: i64 = -115;

// Linux x86-64 socket domain, type, protocol, option, flag and ioctl constants.
pub const AF_UNSPEC: u64 = 0;
pub const AF_UNIX: u64 = 1;
pub const AF_INET: u64 = 2;
pub const AF_INET6: u64 = 10;

pub const SOCK_STREAM: u64 = 1;
pub const SOCK_DGRAM: u64 = 2;
pub const SOCK_RAW: u64 = 3;
pub const SOCK_NONBLOCK: u64 = 0o4000;
pub const SOCK_CLOEXEC: u64 = 0o2_000_000;

pub const IPPROTO_IP: u64 = 0;
pub const IPPROTO_ICMP: u64 = 1;
pub const IPPROTO_TCP: u64 = 6;
pub const IPPROTO_UDP: u64 = 17;
pub const IPPROTO_IPV6: u64 = 41;
pub const IPPROTO_ICMPV6: u64 = 58;

pub const SOL_SOCKET: u64 = 1;
pub const SOL_RAW: u64 = 255;

pub const SO_DEBUG: u64 = 1;
pub const SO_REUSEADDR: u64 = 2;
pub const SO_TYPE: u64 = 3;
pub const SO_ERROR: u64 = 4;
pub const SO_DONTROUTE: u64 = 5;
pub const SO_BROADCAST: u64 = 6;
pub const SO_SNDBUF: u64 = 7;
pub const SO_RCVBUF: u64 = 8;
pub const SO_KEEPALIVE: u64 = 9;
pub const SO_OOBINLINE: u64 = 10;
pub const SO_LINGER: u64 = 13;
pub const SO_REUSEPORT: u64 = 15;
pub const SO_PASSCRED: u64 = 16;
pub const SO_PEERCRED: u64 = 17;
pub const SO_RCVLOWAT: u64 = 18;
pub const SO_SNDLOWAT: u64 = 19;
pub const SO_RCVTIMEO_OLD: u64 = 20;
pub const SO_SNDTIMEO_OLD: u64 = 21;
pub const SO_ACCEPTCONN: u64 = 30;
pub const SO_SNDBUFFORCE: u64 = 32;
pub const SO_RCVBUFFORCE: u64 = 33;
pub const SO_PROTOCOL: u64 = 38;
pub const SO_DOMAIN: u64 = 39;
pub const SO_RCVTIMEO_NEW: u64 = 66;
pub const SO_SNDTIMEO_NEW: u64 = 67;

pub const TCP_NODELAY: u64 = 1;
pub const TCP_MAXSEG: u64 = 2;
pub const TCP_CORK: u64 = 3;
pub const TCP_KEEPIDLE: u64 = 4;
pub const TCP_KEEPINTVL: u64 = 5;
pub const TCP_KEEPCNT: u64 = 6;
pub const TCP_QUICKACK: u64 = 12;
pub const TCP_USER_TIMEOUT: u64 = 18;

pub const PROT_READ: u64 = 1;
pub const PROT_WRITE: u64 = 2;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_ANONYMOUS: u64 = 0x20;

pub const IP_TOS: u64 = 1;
pub const IP_TTL: u64 = 2;
pub const IP_RECVERR: u64 = 11;
pub const ICMPV6_FILTER: u64 = 1;
pub const IPV6_CHECKSUM: u64 = 7;
pub const IPV6_UNICAST_HOPS: u64 = 16;
pub const IPV6_RECVERR: u64 = 25;
pub const IPV6_V6ONLY: u64 = 26;
pub const IPV6_RECVHOPLIMIT: u64 = 51;
pub const IPV6_HOPLIMIT: u64 = 52;

pub const SHUT_RD: u64 = 0;
pub const SHUT_WR: u64 = 1;
pub const SHUT_RDWR: u64 = 2;

pub const MSG_PEEK: u64 = 0x0002;
pub const MSG_CTRUNC: u64 = 0x0008;
pub const MSG_TRUNC: u64 = 0x0020;
pub const MSG_DONTWAIT: u64 = 0x0040;
pub const MSG_WAITALL: u64 = 0x0100;
pub const MSG_NOSIGNAL: u64 = 0x4000;
pub const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
pub const SCM_RIGHTS: i32 = 1;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLRDNORM: i16 = 0x0040;
pub const POLLWRNORM: i16 = 0x0100;
pub const POLLRDHUP: i16 = 0x2000;

pub const SIGUSR1: u64 = 10;
pub const SIGPIPE: u64 = 13;
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_RESTART: u64 = 0x1000_0000;

pub const F_GETFD: u64 = 1;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const FD_CLOEXEC: u64 = 1;
pub const O_NONBLOCK: u64 = 0o4000;
pub const FIONREAD: u64 = 0x541b;
pub const FIONBIO: u64 = 0x5421;

/// A `sockaddr_in`, `sockaddr_in6`, or `AF_UNSPEC` socket address as raw bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sa {
    pub buf: [u8; 28],
    pub len: usize,
}

impl Sa {
    pub fn unspec() -> Self {
        Self { buf: [0; 28], len: 16 }
    }
    pub fn v4(addr: [u8; 4], port: u16) -> Self {
        let mut buf = [0; 28];
        buf[..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[4..8].copy_from_slice(&addr);
        Self { buf, len: 16 }
    }
    pub fn v6(addr: [u8; 16], port: u16) -> Self {
        let mut buf = [0; 28];
        buf[..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&port.to_be_bytes());
        buf[8..24].copy_from_slice(&addr);
        Self { buf, len: 28 }
    }
    pub fn family(&self) -> u64 {
        u64::from(u16::from_le_bytes([self.buf[0], self.buf[1]]))
    }
    pub fn port(&self) -> u16 {
        u16::from_be_bytes([self.buf[2], self.buf[3]])
    }
    pub fn with_port(mut self, port: u16) -> Self {
        self.buf[2..4].copy_from_slice(&port.to_be_bytes());
        self
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
    pub fn ptr(&self) -> u64 {
        self.buf.as_ptr() as u64
    }
}

#[repr(C)]
pub struct Iovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

impl Iovec {
    pub fn of(buf: &[u8]) -> Self {
        Self { iov_base: buf.as_ptr() as u64, iov_len: buf.len() as u64 }
    }

    pub fn of_mut(buf: &mut [u8]) -> Self {
        Self { iov_base: buf.as_mut_ptr() as u64, iov_len: buf.len() as u64 }
    }
}

#[repr(C)]
pub struct Msghdr {
    pub msg_name: u64,
    pub msg_namelen: u32,
    pub _pad0: u32,
    pub msg_iov: u64,
    pub msg_iovlen: u64,
    pub msg_control: u64,
    pub msg_controllen: u64,
    pub msg_flags: u32,
    pub _pad1: u32,
}

impl Msghdr {
    pub fn new(iov: &[Iovec]) -> Self {
        Self {
            msg_name: 0,
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: iov.as_ptr() as u64,
            msg_iovlen: iov.len() as u64,
            msg_control: 0,
            msg_controllen: 0,
            msg_flags: 0,
            _pad1: 0,
        }
    }

    pub fn with_name(mut self, ptr: u64, len: u32) -> Self {
        self.msg_name = ptr;
        self.msg_namelen = len;
        self
    }

    pub fn with_control(mut self, ptr: u64, len: u64) -> Self {
        self.msg_control = ptr;
        self.msg_controllen = len;
        self
    }
}

/// Owned socket file descriptor closed on drop.
pub struct Socket(i32);

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = close(self.0);
    }
}

impl Socket {
    pub fn open(domain: u64, ty: u64, proto: u64) -> Result<Self, Fail> {
        let fd = ok("socket", sys(SYS_SOCKET, [domain, ty, proto, 0, 0, 0]))?;
        Ok(Self(fd as i32))
    }

    pub fn from_raw(fd: i32) -> Self {
        Self(fd)
    }

    pub fn fd(&self) -> i32 {
        self.0
    }

    pub fn listen(&self, backlog: u64) -> R {
        eq("listen", self.call(SYS_LISTEN, [backlog, 0, 0, 0, 0]), 0)
    }

    pub fn accept4(&self, flags: u64) -> Result<(Self, Sa), Fail> {
        let mut sa = Sa { buf: [0; 28], len: 28 };
        let mut len: u32 = 28;
        let raw = ok("accept4", self.call(SYS_ACCEPT4, [sa.ptr(), &mut len as *mut u32 as u64, flags, 0, 0]))?;
        sa.len = len as usize;
        Ok((Self(raw as i32), sa))
    }

    pub fn shutdown(&self, how: u64) -> R {
        eq("shutdown", self.call(SYS_SHUTDOWN, [how, 0, 0, 0, 0]), 0)
    }

    /// `poll` on this socket: the syscall result and returned `revents`.
    pub fn poll(&self, events: i16, timeout: i32) -> (i64, i16) {
        let mut pfd = [0u8; 8];
        pfd[..4].copy_from_slice(&self.0.to_le_bytes());
        pfd[4..6].copy_from_slice(&events.to_le_bytes());
        let ret = sys(SYS_POLL, [pfd.as_mut_ptr() as u64, 1, timeout as i64 as u64, 0, 0, 0]);
        (ret, i16::from_le_bytes([pfd[6], pfd[7]]))
    }

    pub fn call(&self, nr: u64, args: [u64; 5]) -> i64 {
        sys(nr, [self.0 as u64, args[0], args[1], args[2], args[3], args[4]])
    }

    pub fn set_opt(&self, level: u64, name: u64, bytes: &[u8]) -> R {
        eq("setsockopt", self.set_opt_raw(level, name, bytes), 0)
    }

    pub fn set_opt_raw(&self, level: u64, name: u64, bytes: &[u8]) -> i64 {
        self.call(SYS_SETSOCKOPT, [level, name, bytes.as_ptr() as u64, bytes.len() as u64, 0])
    }

    pub fn get_opt(&self, level: u64, name: u64, bytes: &mut [u8]) -> Result<usize, Fail> {
        let (ret, len) = self.get_opt_raw(level, name, bytes);
        eq("getsockopt", ret, 0)?;
        Ok(len as usize)
    }

    pub fn get_opt_raw(&self, level: u64, name: u64, bytes: &mut [u8]) -> (i64, u32) {
        let mut len = bytes.len() as u32;
        let ret = self.call(SYS_GETSOCKOPT, [level, name, bytes.as_mut_ptr() as u64, &mut len as *mut u32 as u64, 0]);
        (ret, len)
    }

    pub fn set_int_opt(&self, level: u64, name: u64, val: i32) -> R {
        self.set_opt(level, name, &val.to_le_bytes())
    }

    pub fn set_int_opt_raw(&self, level: u64, name: u64, val: i32) -> i64 {
        self.set_opt_raw(level, name, &val.to_le_bytes())
    }

    pub fn get_int_opt(&self, level: u64, name: u64) -> Result<i64, Fail> {
        let mut bytes = [0u8; 4];
        eq("int opt len", self.get_opt(level, name, &mut bytes)? as i64, 4)?;
        Ok(i64::from(i32::from_le_bytes(bytes)))
    }

    pub fn set_linger(&self, onoff: i32, linger: i32) -> R {
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&onoff.to_le_bytes());
        bytes[4..8].copy_from_slice(&linger.to_le_bytes());
        self.set_opt(SOL_SOCKET, SO_LINGER, &bytes)
    }

    pub fn get_linger(&self) -> Result<(i32, i32), Fail> {
        let mut bytes = [0u8; 8];
        eq("SO_LINGER len", self.get_opt(SOL_SOCKET, SO_LINGER, &mut bytes)? as i64, 8)?;
        let onoff = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let linger = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Ok((onoff, linger))
    }

    pub fn fionread(&self) -> Result<i32, Fail> {
        let mut n: i32 = -1;
        eq("ioctl(FIONREAD)", self.call(SYS_IOCTL, [FIONREAD, &mut n as *mut i32 as u64, 0, 0, 0]), 0)?;
        Ok(n)
    }

    pub fn bind_raw(&self, addr: &[u8]) -> R {
        eq("bind", self.call(SYS_BIND, [addr.as_ptr() as u64, addr.len() as u64, 0, 0, 0]), 0)
    }

    pub fn connect_raw(&self, addr: &[u8]) -> i64 {
        self.call(SYS_CONNECT, [addr.as_ptr() as u64, addr.len() as u64, 0, 0, 0])
    }

    pub fn getsockname(&self, addr: &mut [u8]) -> Result<usize, Fail> {
        let (ret, len) = self.getsockname_raw(addr);
        eq("getsockname", ret, 0)?;
        Ok(len as usize)
    }

    pub fn getsockname_raw(&self, addr: &mut [u8]) -> (i64, u32) {
        let mut len = addr.len() as u32;
        let ret = self.call(SYS_GETSOCKNAME, [addr.as_mut_ptr() as u64, &mut len as *mut u32 as u64, 0, 0, 0]);
        (ret, len)
    }

    /// Bound local port (or ping identifier) read from `getsockname`.
    pub fn local_port(&self) -> Result<u16, Fail> {
        let mut addr = [0u8; 28];
        let _ = self.getsockname(&mut addr)?;
        Ok(u16::from_be_bytes([addr[2], addr[3]]))
    }

    pub fn getpeername_raw(&self, addr: &mut [u8]) -> (i64, u32) {
        let mut len = addr.len() as u32;
        let ret = self.call(SYS_GETPEERNAME, [addr.as_mut_ptr() as u64, &mut len as *mut u32 as u64, 0, 0, 0]);
        (ret, len)
    }

    pub fn sendto(&self, bytes: &[u8], flags: u64, addr: Option<&[u8]>) -> i64 {
        let (ptr, len) = addr.map_or((0, 0), |a| (a.as_ptr() as u64, a.len() as u64));
        self.call(SYS_SENDTO, [bytes.as_ptr() as u64, bytes.len() as u64, flags, ptr, len])
    }

    pub fn recvfrom(&self, bytes: &mut [u8], flags: u64) -> i64 {
        self.call(SYS_RECVFROM, [bytes.as_mut_ptr() as u64, bytes.len() as u64, flags, 0, 0])
    }

    pub fn recvfrom_addr(&self, bytes: &mut [u8], flags: u64, from: &mut [u8; 28]) -> (i64, u32) {
        let mut from_len = from.len() as u32;
        let ret = self.call(
            SYS_RECVFROM,
            [
                bytes.as_mut_ptr() as u64,
                bytes.len() as u64,
                flags,
                from.as_mut_ptr() as u64,
                &mut from_len as *mut u32 as u64,
            ],
        );
        (ret, from_len)
    }

    fn recvmsg_inner(&self, bytes: &mut [u8], flags: u64, from: Option<&mut [u8; 28]>) -> (i64, u32, u32) {
        let iov = [Iovec::of_mut(bytes)];
        let mut hdr = Msghdr::new(&iov);
        if let Some(buf) = from {
            hdr = hdr.with_name(buf.as_mut_ptr() as u64, buf.len() as u32);
        }
        let ret = self.call(SYS_RECVMSG, [&mut hdr as *mut Msghdr as u64, flags, 0, 0, 0]);
        (ret, hdr.msg_flags, hdr.msg_namelen)
    }

    pub fn recvmsg(&self, bytes: &mut [u8], flags: u64) -> (i64, u32) {
        let (ret, msg_flags, _) = self.recvmsg_inner(bytes, flags, None);
        (ret, msg_flags)
    }

    pub fn recvmsg_addr(&self, bytes: &mut [u8], flags: u64, from: &mut [u8; 28]) -> (i64, u32, u32) {
        self.recvmsg_inner(bytes, flags, Some(from))
    }
}

/// Encode `127.0.0.1:port` (`v6 == false`) or `[::1]:port` (`v6 == true`) as a
/// Linux `sockaddr_in` / `sockaddr_in6`. Shared with C3/C4.
pub fn loopback(v6: bool, port: u16) -> ([u8; 28], usize) {
    let mut addr = [0u8; 28];
    addr[0] = if v6 { AF_INET6 as u8 } else { AF_INET as u8 };
    addr[2..4].copy_from_slice(&port.to_be_bytes());
    if v6 {
        addr[23] = 1;
    } else {
        addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
    }
    (addr, if v6 { 28 } else { 16 })
}

/// RFC 1071 one's-complement internet checksum. Shared with C3/C4.
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes.chunks(2).map(|b| u32::from(u16::from_be_bytes([b[0], *b.get(1).unwrap_or(&0)]))).sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}

/// Close a descriptor, checking the syscall result.
pub fn close(fd: i32) -> R {
    eq("close", sys(SYS_CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0)
}

/// Owned file descriptor closed on drop unless explicitly closed via [`Self::close`].
pub struct OwnedFd(i32);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            let _ = close(self.0);
        }
    }
}

impl OwnedFd {
    /// Wrap a descriptor-returning syscall result, failing on negative `-errno`.
    pub fn new(what: &'static str, ret: i64) -> Result<Self, Fail> {
        Ok(Self(ok(what, ret)? as i32))
    }

    pub fn from_raw(fd: i32) -> Self {
        Self(fd)
    }

    pub fn fd(&self) -> i32 {
        self.0
    }

    /// Close the descriptor now and check the `close` syscall return value.
    pub fn close(mut self) -> R {
        let fd = self.0;
        self.0 = -1;
        close(fd)
    }
}

/// Terminate every thread of the process immediately.
pub fn exit_group(code: u64) -> ! {
    sys(SYS_EXIT_GROUP, [code, 0, 0, 0, 0, 0]);
    // SAFETY: fallback termination if exit_group ever returned.
    unsafe { _exit(code as c_int) }
}

/// Role label for a forked child (`<who>` or `<who>_<index>`).
#[derive(Clone, Copy)]
pub struct ChildRole {
    pub who: &'static str,
    pub index: Option<usize>,
}

impl ChildRole {
    const EMPTY: Self = Self { who: "", index: None };
}

impl fmt::Display for ChildRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.index {
            Some(i) => write!(f, "{}_{i}", self.who),
            None => f.write_str(self.who),
        }
    }
}

/// Optional ` (round N)` suffix for check and child failure lines.
#[derive(Clone, Copy)]
struct RoundTag(Option<u32>);

impl fmt::Display for RoundTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(r) => write!(f, " (round {r})"),
            None => Ok(()),
        }
    }
}

/// Decoded `wait4` status formatted once as `exit=N` or `signal=N`.
#[derive(Clone, Copy)]
struct WaitStatus(i32);

impl fmt::Display for WaitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sig = self.0 & 0x7f;
        if sig == 0 { write!(f, "exit={}", (self.0 >> 8) & 0xff) } else { write!(f, "signal={sig}") }
    }
}

/// Print `FAIL <role>[ (round N)]: ...` on `Err` and terminate the child
/// process (0 on `Ok`, 1 on `Err`).
pub fn child_exit(role: ChildRole, round: Option<u32>, r: R) -> ! {
    match r {
        Ok(()) => exit_group(0),
        Err(Fail { what, got }) => {
            say!("FAIL {role}{}: {what} (got {got})", RoundTag(round));
            exit_group(1);
        }
    }
}

pub const SYS_RT_SIGACTION: u64 = 13;
pub const SYS_GETPID: u64 = 39;
pub const SYS_FORK: u64 = 57;
pub const SYS_WAIT4: u64 = 61;
pub const SYS_KILL: u64 = 62;
pub const SYS_MKNODAT: u64 = 259;
pub const SYS_NEWFSTATAT: u64 = 262;
pub const SYS_UNLINKAT: u64 = 263;
pub const SYS_OPENAT: u64 = 257;
pub const SYS_LINKAT: u64 = 265;

pub const SIGKILL: u64 = 9;
pub const WNOHANG: u64 = 1;

pub const CLOCK_REALTIME: u64 = 0;
pub const CLOCK_MONOTONIC: u64 = 1;
pub const NS_PER_MS: u64 = 1_000_000;
pub const NS_PER_SEC: u64 = 1_000_000_000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl Timespec {
    pub const fn from_ns(ns: u64) -> Self {
        Self { tv_sec: (ns / NS_PER_SEC) as i64, tv_nsec: (ns % NS_PER_SEC) as i64 }
    }

    pub fn ns(self) -> u64 {
        (self.tv_sec as u64).saturating_mul(NS_PER_SEC).saturating_add(self.tv_nsec as u64)
    }
}

/// Read `clock` via `clock_gettime`, returned as nanoseconds.
pub fn clock_ns(clock: u64) -> Result<u64, Fail> {
    let mut ts = Timespec::default();
    eq("clock_gettime", sys(SYS_CLOCK_GETTIME, [clock, &mut ts as *mut Timespec as u64, 0, 0, 0, 0]), 0)?;
    Ok(ts.ns())
}

/// Send all of `buf` on `fd` with `MSG_NOSIGNAL`, waiting on `POLLOUT` on
/// `EAGAIN` for non-blocking sockets so peer close yields `-EPIPE` instead of
/// terminating the caller with `SIGPIPE`.
pub fn send_all(fd: &Socket, mut buf: &[u8]) -> R {
    while !buf.is_empty() {
        let ret = fd.sendto(buf, MSG_NOSIGNAL, None);
        if ret == EAGAIN {
            eq("poll(POLLOUT)", fd.poll(POLLOUT, -1).0, 1)?;
            continue;
        }
        let n = ok("send", ret)? as usize;
        ensure("send made progress", n > 0, 0)?;
        buf = &buf[n..];
    }
    Ok(())
}

/// Receive exactly `buf.len()` bytes from `fd`, waiting on `POLLIN` on `EAGAIN` for non-blocking sockets.
pub fn recv_exact(fd: &Socket, mut buf: &mut [u8]) -> R {
    while !buf.is_empty() {
        let ret = fd.recvfrom(buf, 0);
        if ret == EAGAIN {
            eq("poll(POLLIN)", fd.poll(POLLIN, -1).0, 1)?;
            continue;
        }
        let n = ok("recv", ret)? as usize;
        ensure("recv before EOF", n > 0, 0)?;
        buf = &mut buf[n..];
    }
    Ok(())
}

/// Read and clear `SO_ERROR`, returned as negative `-errno` (0 when clear).
pub fn so_error(fd: &Socket) -> Result<i64, Fail> {
    let mut bytes = [0u8; 4];
    eq("SO_ERROR len", fd.get_opt(SOL_SOCKET, SO_ERROR, &mut bytes)? as i64, 4)?;
    Ok(-i64::from(i32::from_le_bytes(bytes)))
}

/// Wait for `pid` to exit with status 0, retrying on `EINTR`.
pub fn wait_child(pid: i64) -> R {
    let mut status: i32 = -1;
    loop {
        let ret = sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]);
        if ret == EINTR {
            continue;
        }
        eq("wait4", ret, pid)?;
        return eq("child exit status", i64::from(status), 0);
    }
}

/// Guard over forked child processes for one check.
///
/// Tracks up to 8 children created with [`Self::spawn`]. [`Self::wait_all`]
/// reaps children via `wait4(-1)` and, on the first non-zero status, logs the
/// decoded `exit=N`/`signal=N` status with the child's role, `SIGKILL`s and
/// reaps the remaining children, and returns a [`Fail`]. [`Self::finish`] and
/// [`Drop`] similarly log and kill/reap any remaining children so a parent
/// failure cannot orphan or hang them.
pub struct Children {
    check: &'static str,
    round: Option<u32>,
    entries: [(i64, ChildRole); 8],
    len: usize,
}

impl Drop for Children {
    fn drop(&mut self) {
        if self.len > 0 {
            say!(
                "FAIL {}{}: aborted with {} live child(ren); killing remaining",
                self.check,
                RoundTag(self.round),
                self.len
            );
            self.kill_and_reap();
        }
    }
}

impl Children {
    pub fn new(check: &'static str, round: Option<u32>) -> Self {
        Self { check, round, entries: [(0, ChildRole::EMPTY); 8], len: 0 }
    }

    /// Fork a child running `f` under `who` (with optional worker `index`),
    /// disarming the inherited guard in the child and terminating via
    /// [`child_exit`]. Returns a [`Fail`] without panicking if the guard is
    /// full or `fork` fails.
    pub fn spawn(&mut self, who: &'static str, index: Option<usize>, f: impl FnOnce() -> R) -> R {
        if self.len >= self.entries.len() {
            return Err(Fail { what: "Children capacity exceeded", got: self.len as i64 });
        }
        let role = ChildRole { who, index };
        let pid = ok("fork", sys(SYS_FORK, [0; 6]))?;
        if pid == 0 {
            self.disarm();
            let round = self.round;
            child_exit(role, round, f());
        }
        self.push(pid, role);
        Ok(())
    }

    fn push(&mut self, pid: i64, role: ChildRole) {
        self.entries[self.len] = (pid, role);
        self.len += 1;
    }

    fn disarm(&mut self) {
        self.len = 0;
    }

    fn remove(&mut self, pid: i64) -> Option<ChildRole> {
        for i in 0..self.len {
            if self.entries[i].0 == pid {
                let role = self.entries[i].1;
                self.len -= 1;
                self.entries[i] = self.entries[self.len];
                self.entries[self.len] = (0, ChildRole::EMPTY);
                return Some(role);
            }
        }
        None
    }

    fn log_nonzero(&self, role: ChildRole, pid: i64, status: i32) {
        if status != 0 {
            say!("FAIL {}{}: child {role} (pid={pid}) {}", self.check, RoundTag(self.round), WaitStatus(status));
        }
    }

    /// `SIGKILL` every still-tracked child, reap each one, and log every
    /// non-zero status with its role.
    pub fn kill_and_reap(&mut self) {
        for i in 0..self.len {
            let pid = self.entries[i].0;
            if pid > 0 {
                let _ = sys(SYS_KILL, [pid as u64, SIGKILL, 0, 0, 0, 0]);
            }
        }
        for i in 0..self.len {
            let (pid, role) = self.entries[i];
            if pid > 0 {
                let mut status: i32 = 0;
                loop {
                    let ret = sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]);
                    if ret == EINTR {
                        continue;
                    }
                    if ret == pid {
                        self.log_nonzero(role, pid, status);
                    }
                    break;
                }
            }
        }
        self.len = 0;
    }

    /// Reap all tracked children with `wait4(-1)`. On the first non-zero
    /// status, log it with check name, round and role, `SIGKILL` and reap all
    /// remaining children, and return a [`Fail`].
    pub fn wait_all(&mut self) -> R {
        while self.len > 0 {
            let mut status: i32 = 0;
            let ret = sys(SYS_WAIT4, [(-1i64) as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]);
            if ret == EINTR {
                continue;
            }
            if ret < 0 {
                say!("FAIL {}{}: wait4(-1) failed (got {ret})", self.check, RoundTag(self.round));
                self.kill_and_reap();
                return Err(Fail { what: "wait4(-1)", got: ret });
            }
            let Some(role) = self.remove(ret) else {
                continue;
            };
            if status != 0 {
                self.log_nonzero(role, ret, status);
                self.kill_and_reap();
                return Err(Fail { what: "child exit status", got: i64::from(status) });
            }
        }
        Ok(())
    }

    /// Complete a check from the parent's `parent_res`. On `Ok(())`, reaps all
    /// children via [`Self::wait_all`]. On `Err(e)`, reaps any already-exited
    /// children (`WNOHANG`) logging non-zero statuses, logs `e` with the check
    /// name and round, kills and reaps any remaining children, and returns `e`.
    pub fn finish(&mut self, parent_res: R) -> R {
        match parent_res {
            Ok(()) => self.wait_all(),
            Err(e) => {
                loop {
                    let mut status: i32 = 0;
                    let ret = sys(SYS_WAIT4, [(-1i64) as u64, &mut status as *mut i32 as u64, WNOHANG, 0, 0, 0]);
                    if ret <= 0 {
                        break;
                    }
                    if let Some(role) = self.remove(ret) {
                        self.log_nonzero(role, ret, status);
                    }
                }
                say!("FAIL {}{}: {} (got {})", self.check, RoundTag(self.round), e.what, e.got);
                self.kill_and_reap();
                Err(e)
            }
        }
    }
}

/// Wait for `expected` participants to arrive at `arrived`, yielding until all
/// arrive or `abort` becomes non-zero.
pub fn barrier(arrived: &core::sync::atomic::AtomicU32, expected: u32, abort: &core::sync::atomic::AtomicU32) -> R {
    use core::sync::atomic::Ordering::SeqCst;
    arrived.fetch_add(1, SeqCst);
    while arrived.load(SeqCst) < expected && abort.load(SeqCst) == 0 {
        let _ = sys(SYS_SCHED_YIELD, [0; 6]);
    }
    ensure("peer worker aborted at barrier", abort.load(SeqCst) == 0, 1)
}

/// Parse an unsigned decimal integer from ASCII bytes.
pub fn parse_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

core::arch::global_asm!(".global m9_sigreturn", "m9_sigreturn:", "mov eax, 15", "syscall", "ud2");

// SAFETY: `m9_sigreturn` is defined in the `global_asm!` block above and
// implements the Linux x86-64 `rt_sigreturn` trampoline ABI.
unsafe extern "C" {
    pub fn m9_sigreturn();
}

/// Install a signal handler with `SA_RESTORER` (`m9_sigreturn`) and `flags`.
pub fn install_handler(sig: u64, handler: extern "C" fn(c_int), flags: u64) -> R {
    let act = [handler as *const () as u64, SA_RESTORER | flags, m9_sigreturn as *const () as u64, 0];
    eq("rt_sigaction(install)", sys(SYS_RT_SIGACTION, [sig, act.as_ptr() as u64, 0, 8, 0, 0]), 0)
}

/// Ignore `sig` (`SIG_IGN`).
pub fn ignore_sig(sig: u64) -> R {
    let ign = [SIG_IGN, 0, 0, 0];
    eq("rt_sigaction(SIG_IGN)", sys(SYS_RT_SIGACTION, [sig, ign.as_ptr() as u64, 0, 8, 0, 0]), 0)
}

/// Restore the default disposition (`SIG_DFL`) for `sig`.
pub fn restore_default(sig: u64) -> R {
    let dfl = [SIG_DFL, 0, 0, 0];
    eq("rt_sigaction(SIG_DFL)", sys(SYS_RT_SIGACTION, [sig, dfl.as_ptr() as u64, 0, 8, 0, 0]), 0)
}

pub const SYS_SCHED_YIELD: u64 = 24;
pub const SYS_SCHED_SETAFFINITY: u64 = 203;
pub const SYS_SCHED_GETAFFINITY: u64 = 204;
pub const SYS_GETCPU: u64 = 309;

/// Non-empty set of up to 64 CPUs (bits 0..64) returned by [`online_cpus`].
#[derive(Clone, Copy)]
pub struct CpuSet(u64);

impl CpuSet {
    /// Number of CPUs in this set (always >= 1).
    pub fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// Pick the `idx`-th set CPU bit, wrapping modulo `self.count()`.
    pub fn nth(self, idx: u32) -> u32 {
        let target = idx % self.count();
        let mut seen = 0u32;
        for cpu in 0..64u32 {
            if (self.0 & (1u64 << cpu)) != 0 {
                if seen == target {
                    return cpu;
                }
                seen += 1;
            }
        }
        unreachable!("CpuSet is constructed non-empty")
    }
}

/// Caller's CPU affinity mask from `sched_getaffinity(0)` (the online CPUs
/// while unpinned, first 64 only).
pub fn online_cpus() -> Result<CpuSet, Fail> {
    let mut mask = 0u64;
    let n = ok("sched_getaffinity", sys(SYS_SCHED_GETAFFINITY, [0, 8, &mut mask as *mut u64 as u64, 0, 0, 0]))?;
    ensure("sched_getaffinity returned bytes", n >= 8, n)?;
    ensure("at least one online CPU", mask != 0, 0)?;
    Ok(CpuSet(mask))
}

/// Restore the caller's CPU affinity mask to `cpus`.
pub fn set_affinity(cpus: CpuSet) -> R {
    let mask = cpus.0;
    eq("sched_setaffinity", sys(SYS_SCHED_SETAFFINITY, [0, 8, &mask as *const u64 as u64, 0, 0, 0]), 0)
}

/// Pin the current thread to `cpu` and yield until `getcpu` confirms placement.
/// Prints `pin: cpu=<cpu>` before the confirmation loop so a stuck migration
/// names the CPU without asserting a timing or yield ceiling.
pub fn pin_and_confirm(cpu: u32) -> R {
    let mask = 1u64 << cpu;
    eq("sched_setaffinity", sys(SYS_SCHED_SETAFFINITY, [0, 8, &mask as *const u64 as u64, 0, 0, 0]), 0)?;
    say!("pin: cpu={cpu}");
    loop {
        eq("sched_yield", sys(SYS_SCHED_YIELD, [0; 6]), 0)?;
        let mut here = u32::MAX;
        let mut node = u32::MAX;
        eq("getcpu", sys(SYS_GETCPU, [&mut here as *mut u32 as u64, &mut node as *mut u32 as u64, 0, 0, 0, 0]), 0)?;
        eq("getcpu node zero", i64::from(node), 0)?;
        if here == cpu {
            return Ok(());
        }
    }
}
