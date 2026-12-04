//! `m9_unix`: M9's ring-3 checks of `AF_UNIX`, `SCM_RIGHTS` and
//! `SCM_CREDENTIALS` (`tests/scenarios/test_net.py`; ARCHITECTURE section 15,
//! "M9's tests").
//!
//! C1 (#478) supplies `c1` and `c1-blocked` (stream, datagram and seqpacket
//! over `socketpair`, path and abstract names; `/tmp` and ext4 root sockets;
//! `unlink` while bound; autobind; `SO_PEERCRED`; `ECONNREFUSED` for stale
//! nodes; shutdown/EOF/SIGPIPE; `FIONREAD`; and a `ps`-confirmed blocked
//! `connect` woken by `accept`). C2 adds its `SCM_RIGHTS`/`SCM_CREDENTIALS`
//! checks.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[macro_use]
mod common;

use core::ffi::c_int;
use core::sync::atomic::{AtomicU64, Ordering};

use common::*;

const USAGE: &str = "usage: m9_unix <c1|c1-blocked|c2|c2-cycle>";

const SYS_FCNTL: u64 = 72;
const SYS_PRLIMIT64: u64 = 302;
const F_GETFD: u64 = 1;
const FD_CLOEXEC: i64 = 1;
const RLIMIT_NOFILE: u64 = 7;

const AT_FDCWD: u64 = (-100i64) as u64;
const O_RDONLY: u64 = 0;
const O_NONBLOCK: u64 = 0o4000;
const O_PATH: u64 = 0o1000_0000;
const S_IFMT: u32 = 0o170_000;
const S_IFSOCK: u32 = 0o140_000;

const AF_UNSPEC: u16 = 0;
const AF_UNIX: u16 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_SEQPACKET: u64 = 5;
const SOCK_NONBLOCK: u64 = 0o4000;

const SOL_SOCKET: u64 = 1;
const SO_ERROR: u64 = 4;
const SO_SNDBUF: u64 = 7;
const SO_PASSCRED: u64 = 16;
const SO_PEERCRED: u64 = 17;

const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;

const SHUT_RD: u64 = 0;
const SHUT_WR: u64 = 1;

const MSG_PEEK: u64 = 0x02;
const MSG_CTRUNC: u32 = 0x08;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;

const FIONREAD: u64 = 0x541B;

const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const ENXIO: i64 = -6;
const EADDRINUSE: i64 = -98;

const SIGPIPE: u64 = 13;
const SA_RESTORER: u64 = 0x0400_0000;

static SIGPIPE_HITS: AtomicU64 = AtomicU64::new(0);

extern "C" fn sigpipe_handler(_sig: c_int) {
    SIGPIPE_HITS.fetch_add(1, Ordering::SeqCst);
}

#[repr(C)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

impl SockaddrUn {
    fn unnamed() -> Self {
        Self { sun_family: AF_UNIX, sun_path: [0; 108] }
    }

    fn path(p: &[u8]) -> (Self, u64) {
        let mut sa = Self::unnamed();
        sa.sun_path[..p.len()].copy_from_slice(p);
        (sa, (2 + p.len() + 1) as u64)
    }

    fn abstract_name(name: &[u8]) -> (Self, u64) {
        let mut sa = Self::unnamed();
        sa.sun_path[0] = 0;
        sa.sun_path[1..1 + name.len()].copy_from_slice(name);
        (sa, (2 + 1 + name.len()) as u64)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    base: u64,
    len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Msghdr {
    msg_name: u64,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: u64,
    msg_iovlen: u64,
    msg_control: u64,
    msg_controllen: u64,
    msg_flags: u32,
    _pad1: u32,
}

fn install_sigpipe_handler() -> R {
    let act = SigAction {
        handler: sigpipe_handler as *const () as u64,
        flags: SA_RESTORER,
        restorer: m9_sigreturn as *const () as u64,
        mask: 0,
    };
    eq("rt_sigaction SIGPIPE", sys(SYS_RT_SIGACTION, [SIGPIPE, &act as *const SigAction as u64, 0, 8, 0, 0]), 0)
}

fn getpid() -> i32 {
    sys(SYS_GETPID, [0; 6]) as i32
}

// Synchronous checks never wait for an effect that should already be visible.
// Missing data/EOF/backlog entries produce FAIL with EAGAIN instead of hanging.
fn socket(ty: u64) -> Result<i32, Fail> {
    Ok(ok("socket", sys(SYS_SOCKET, [u64::from(AF_UNIX), ty | SOCK_NONBLOCK, 0, 0, 0, 0]))? as i32)
}

fn socketpair(ty: u64) -> Result<[i32; 2], Fail> {
    let mut sv = [-1i32; 2];
    eq(
        "socketpair",
        sys(SYS_SOCKETPAIR, [u64::from(AF_UNIX), ty | SOCK_NONBLOCK, 0, sv.as_mut_ptr() as u64, 0, 0]),
        0,
    )?;
    Ok(sv)
}

fn bind(fd: i32, addr: &SockaddrUn, len: u64) -> i64 {
    sys(SYS_BIND, [fd as u64, addr as *const SockaddrUn as u64, len, 0, 0, 0])
}

fn connect(fd: i32, addr: &SockaddrUn, len: u64) -> i64 {
    sys(SYS_CONNECT, [fd as u64, addr as *const SockaddrUn as u64, len, 0, 0, 0])
}

fn listen(fd: i32, backlog: u64) -> i64 {
    sys(SYS_LISTEN, [fd as u64, backlog, 0, 0, 0, 0])
}

fn accept(what: &'static str, fd: i32) -> Result<i32, Fail> {
    Ok(ok(what, sys(SYS_ACCEPT4, [fd as u64, 0, 0, SOCK_NONBLOCK, 0, 0]))? as i32)
}

fn fionread(fd: i32) -> Result<i32, Fail> {
    let mut val = -1i32;
    eq("ioctl FIONREAD", sys(SYS_IOCTL, [fd as u64, FIONREAD, &mut val as *mut i32 as u64, 0, 0, 0]), 0)?;
    Ok(val)
}

fn get_peercred(fd: i32) -> Result<Ucred, Fail> {
    let mut cred = Ucred { pid: -1, uid: 99, gid: 99 };
    let mut len = core::mem::size_of::<Ucred>() as i32;
    eq(
        "getsockopt SO_PEERCRED",
        sys(
            SYS_GETSOCKOPT,
            [fd as u64, SOL_SOCKET, SO_PEERCRED, &mut cred as *mut Ucred as u64, &mut len as *mut i32 as u64, 0],
        ),
        0,
    )?;
    eq("SO_PEERCRED len", i64::from(len), 12)?;
    Ok(cred)
}

fn get_sndbuf(fd: i32) -> Result<i32, Fail> {
    let mut val = 0i32;
    let mut len = 4i32;
    eq(
        "getsockopt SO_SNDBUF",
        sys(
            SYS_GETSOCKOPT,
            [fd as u64, SOL_SOCKET, SO_SNDBUF, &mut val as *mut i32 as u64, &mut len as *mut i32 as u64, 0],
        ),
        0,
    )?;
    Ok(val)
}

fn set_sndbuf(fd: i32, val: i32) -> R {
    eq(
        "setsockopt SO_SNDBUF",
        sys(SYS_SETSOCKOPT, [fd as u64, SOL_SOCKET, SO_SNDBUF, &val as *const i32 as u64, 4, 0]),
        0,
    )
}

fn stat_mode(c_path: &[u8]) -> Result<u32, Fail> {
    let mut st = [0u8; 144];
    eq("newfstatat", sys(SYS_NEWFSTATAT, [AT_FDCWD, c_path.as_ptr() as u64, st.as_mut_ptr() as u64, 0, 0, 0]), 0)?;
    // x86-64 `struct stat`: `st_mode` is a `u32` at offset 24.
    Ok(u32::from_le_bytes([st[24], st[25], st[26], st[27]]))
}

fn unlink_ignore(c_path: &[u8]) {
    let _ = sys(SYS_UNLINKAT, [AT_FDCWD, c_path.as_ptr() as u64, 0, 0, 0, 0]);
}

/// C1: stream, datagram and seqpacket over `socketpair`, `FIONREAD`,
/// `SO_PEERCRED`, `SO_SNDBUF`, `MSG_PEEK`/`MSG_TRUNC`, and `PeerClosed`
/// `SIGPIPE` distinction (stream raises `SIGPIPE`, seqpacket does not).
fn check_socketpair_stream_dgram_seqpacket() -> R {
    install_sigpipe_handler()?;
    let my_pid = getpid();

    // 1. Stream socketpair
    let sv = socketpair(SOCK_STREAM)?;
    let cred = get_peercred(sv[0])?;
    eq("stream peercred pid", i64::from(cred.pid), i64::from(my_pid))?;
    eq("stream peercred uid", i64::from(cred.uid), 0)?;
    eq("stream peercred gid", i64::from(cred.gid), 0)?;

    // SO_SNDBUF default 212992, floor 4608, doubled as inet's.
    eq("SO_SNDBUF default", i64::from(get_sndbuf(sv[0])?), 212_992)?;
    set_sndbuf(sv[0], 1000)?;
    eq("SO_SNDBUF floor", i64::from(get_sndbuf(sv[0])?), 4_608)?;
    set_sndbuf(sv[0], 16_384)?;
    eq("SO_SNDBUF doubled", i64::from(get_sndbuf(sv[0])?), 32_768)?;

    eq("stream FIONREAD empty", i64::from(fionread(sv[1])?), 0)?;
    eq("stream write", sys(SYS_WRITE, [sv[0] as u64, b"hello-stream".as_ptr() as u64, 12, 0, 0, 0]), 12)?;
    eq("stream FIONREAD 12", i64::from(fionread(sv[1])?), 12)?;
    let mut buf = [0u8; 32];
    eq("stream read", sys(SYS_READ, [sv[1] as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 12)?;
    ensure("stream bytes", &buf[..12] == b"hello-stream", 0)?;
    eq("stream FIONREAD after read", i64::from(fionread(sv[1])?), 0)?;

    // Positive control for SIGPIPE: stream write after peer close raises SIGPIPE + EPIPE.
    close(sv[1])?;
    let hits_before = SIGPIPE_HITS.load(Ordering::SeqCst);
    eq("stream send closed -> EPIPE", sys(SYS_SENDTO, [sv[0] as u64, b"x".as_ptr() as u64, 1, 0, 0, 0]), EPIPE)?;
    eq("stream send raised SIGPIPE", (SIGPIPE_HITS.load(Ordering::SeqCst) - hits_before) as i64, 1)?;
    eq(
        "stream send MSG_NOSIGNAL -> EPIPE",
        sys(SYS_SENDTO, [sv[0] as u64, b"x".as_ptr() as u64, 1, MSG_NOSIGNAL, 0, 0]),
        EPIPE,
    )?;
    eq("stream MSG_NOSIGNAL no SIGPIPE", (SIGPIPE_HITS.load(Ordering::SeqCst) - hits_before) as i64, 1)?;
    close(sv[0])?;

    // 2. Datagram socketpair
    let dv = socketpair(SOCK_DGRAM)?;
    let dcred = get_peercred(dv[0])?;
    eq("dgram peercred pid", i64::from(dcred.pid), i64::from(my_pid))?;
    eq("dgram send 1", sys(SYS_SENDTO, [dv[0] as u64, b"first".as_ptr() as u64, 5, 0, 0, 0]), 5)?;
    eq("dgram send 0-len", sys(SYS_SENDTO, [dv[0] as u64, b"".as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("dgram send 2", sys(SYS_SENDTO, [dv[0] as u64, b"second-msg".as_ptr() as u64, 10, 0, 0, 0]), 10)?;
    eq("dgram FIONREAD head=5", i64::from(fionread(dv[1])?), 5)?;
    // MSG_PEEK preserves head datagram.
    eq("dgram peek", sys(SYS_RECVFROM, [dv[1] as u64, buf.as_mut_ptr() as u64, 3, MSG_PEEK | MSG_TRUNC, 0, 0]), 5)?;
    ensure("dgram peek bytes", &buf[..3] == b"fir", 0)?;
    eq("dgram recv 1", sys(SYS_RECVFROM, [dv[1] as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 5)?;
    ensure("dgram recv 1 bytes", &buf[..5] == b"first", 0)?;
    eq("dgram FIONREAD 0-len", i64::from(fionread(dv[1])?), 0)?;
    eq("dgram recv 0-len", sys(SYS_RECVFROM, [dv[1] as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 0)?;
    eq("dgram FIONREAD head=10", i64::from(fionread(dv[1])?), 10)?;
    eq("dgram recv 2 trunc", sys(SYS_RECVFROM, [dv[1] as u64, buf.as_mut_ptr() as u64, 4, MSG_TRUNC, 0, 0]), 10)?;
    ensure("dgram recv 2 prefix", &buf[..4] == b"seco", 0)?;
    eq("dgram FIONREAD empty", i64::from(fionread(dv[1])?), 0)?;
    close(dv[0])?;
    close(dv[1])?;

    // 3. Seqpacket socketpair
    let qv = socketpair(SOCK_SEQPACKET)?;
    let qcred = get_peercred(qv[0])?;
    eq("seqpacket peercred pid", i64::from(qcred.pid), i64::from(my_pid))?;
    eq("seq write 1", sys(SYS_WRITE, [qv[0] as u64, b"alpha-rec".as_ptr() as u64, 9, 0, 0, 0]), 9)?;
    eq("seq send 0-len", sys(SYS_SENDTO, [qv[0] as u64, b"".as_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("seq write 2", sys(SYS_WRITE, [qv[0] as u64, b"beta".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
    // Linux v6.12 net/unix/af_unix.c:3088-3096 sums seqpacket records.
    eq("seq FIONREAD sum=13", i64::from(fionread(qv[1])?), 13)?;

    // Truncated recvmsg reports MSG_TRUNC in msg_flags and full length with MSG_TRUNC flag.
    let mut iov = Iovec { base: buf.as_mut_ptr() as u64, len: 5 };
    let mut hdr = Msghdr {
        msg_name: 0,
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov as *mut Iovec as u64,
        msg_iovlen: 1,
        msg_control: 0,
        msg_controllen: 0,
        msg_flags: 0,
        _pad1: 0,
    };
    eq("seq recvmsg trunc", sys(SYS_RECVMSG, [qv[1] as u64, &mut hdr as *mut Msghdr as u64, MSG_TRUNC, 0, 0, 0]), 9)?;
    ensure("seq recvmsg prefix", &buf[..5] == b"alpha", 0)?;
    eq("seq recvmsg MSG_TRUNC flag", i64::from(hdr.msg_flags & MSG_TRUNC as u32), MSG_TRUNC as i64)?;
    eq("seq FIONREAD past zero record", i64::from(fionread(qv[1])?), 4)?;
    eq("seq recv 0-len", sys(SYS_RECVFROM, [qv[1] as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 0)?;
    eq("seq recv 2", sys(SYS_RECVFROM, [qv[1] as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 4)?;
    ensure("seq recv 2 bytes", &buf[..4] == b"beta", 0)?;
    eq("seq FIONREAD empty", i64::from(fionread(qv[1])?), 0)?;

    // Peer close gives EOF (0) even non-blocking, then send returns -EPIPE with NO SIGPIPE.
    close(qv[1])?;
    eq("seq recv EOF nonblock", sys(SYS_RECVFROM, [qv[0] as u64, buf.as_mut_ptr() as u64, 16, MSG_DONTWAIT, 0, 0]), 0)?;
    let hits_seq = SIGPIPE_HITS.load(Ordering::SeqCst);
    eq("seq send closed -> EPIPE", sys(SYS_SENDTO, [qv[0] as u64, b"z".as_ptr() as u64, 1, 0, 0, 0]), EPIPE)?;
    eq("seq send no SIGPIPE", (SIGPIPE_HITS.load(Ordering::SeqCst) - hits_seq) as i64, 0)?;
    close(qv[0])?;

    Ok(())
}

/// C1: path sockets on `/tmp` and ext4 root (`S_IFSOCK`, `EADDRINUSE`,
/// `open` `-ENXIO`, hard-link connect, stream/dgram/seqpacket, and stale node
/// `-ECONNREFUSED`). Leaves `/m9-unix-ext4-keep.sock` on disk for `e2fsck -fn`.
fn check_path_tmp_ext4_and_stale() -> R {
    let tmp_stream = b"/tmp/m9-unix-stream.sock\0";
    let tmp_hl = b"/tmp/m9-unix-stream-hl.sock\0";
    let tmp_seq = b"/tmp/m9-unix-seq.sock\0";
    let tmp_dgram_srv = b"/tmp/m9-unix-dgram-s.sock\0";
    let tmp_dgram_cli = b"/tmp/m9-unix-dgram-c.sock\0";
    let ext4_keep = b"/m9-unix-ext4-keep.sock\0";
    let ext4_del = b"/m9-unix-ext4-del.sock\0";
    let stale_path = b"/tmp/m9-unix-stale.sock\0";

    for p in [
        tmp_stream.as_slice(),
        tmp_hl.as_slice(),
        tmp_seq.as_slice(),
        tmp_dgram_srv.as_slice(),
        tmp_dgram_cli.as_slice(),
        ext4_keep.as_slice(),
        ext4_del.as_slice(),
        stale_path.as_slice(),
    ] {
        unlink_ignore(p);
    }

    // 1. Stream on /tmp: bind, stat S_IFSOCK, EADDRINUSE, open -ENXIO, hard link connect.
    let (sa, sa_len) = SockaddrUn::path(&tmp_stream[..tmp_stream.len() - 1]);
    let srv = socket(SOCK_STREAM)?;
    eq("bind /tmp stream", bind(srv, &sa, sa_len), 0)?;
    eq("listen /tmp stream", listen(srv, 4), 0)?;
    eq("stat /tmp S_IFSOCK", i64::from(stat_mode(tmp_stream)? & S_IFMT), i64::from(S_IFSOCK))?;

    let dup = socket(SOCK_STREAM)?;
    eq("bind duplicate EADDRINUSE", bind(dup, &sa, sa_len), EADDRINUSE)?;
    close(dup)?;

    eq("open socket ENXIO", sys(SYS_OPENAT, [AT_FDCWD, tmp_stream.as_ptr() as u64, O_RDONLY, 0, 0, 0]), ENXIO)?;
    let opath =
        ok("open socket O_PATH", sys(SYS_OPENAT, [AT_FDCWD, tmp_stream.as_ptr() as u64, O_PATH, 0, 0, 0]))? as i32;
    close(opath)?;

    eq(
        "linkat socket",
        sys(SYS_LINKAT, [AT_FDCWD, tmp_stream.as_ptr() as u64, AT_FDCWD, tmp_hl.as_ptr() as u64, 0, 0]),
        0,
    )?;
    let (hl_sa, hl_len) = SockaddrUn::path(&tmp_hl[..tmp_hl.len() - 1]);
    let cli = socket(SOCK_STREAM)?;
    eq("connect via hard link", connect(cli, &hl_sa, hl_len), 0)?;
    let acc = accept("accept /tmp stream", srv)?;
    eq("write /tmp stream", sys(SYS_WRITE, [cli as u64, b"tmp-ok".as_ptr() as u64, 6, 0, 0, 0]), 6)?;
    let mut buf = [0u8; 32];
    eq("read /tmp stream", sys(SYS_READ, [acc as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 6)?;
    ensure("bytes /tmp stream", &buf[..6] == b"tmp-ok", 0)?;
    close(acc)?;
    close(cli)?;
    close(srv)?;

    // 2. Seqpacket over path on /tmp.
    let (qsa, qsa_len) = SockaddrUn::path(&tmp_seq[..tmp_seq.len() - 1]);
    let qsrv = socket(SOCK_SEQPACKET)?;
    eq("bind /tmp seq", bind(qsrv, &qsa, qsa_len), 0)?;
    eq("listen /tmp seq", listen(qsrv, 4), 0)?;
    let qcli = socket(SOCK_SEQPACKET)?;
    eq("connect /tmp seq", connect(qcli, &qsa, qsa_len), 0)?;
    let qacc = accept("accept /tmp seq", qsrv)?;
    eq("send /tmp seq 1", sys(SYS_SENDTO, [qcli as u64, b"rec1".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
    eq("send /tmp seq 2", sys(SYS_SENDTO, [qcli as u64, b"rec22".as_ptr() as u64, 5, 0, 0, 0]), 5)?;
    eq("recv /tmp seq 1", sys(SYS_RECVFROM, [qacc as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 4)?;
    ensure("seq path rec1", &buf[..4] == b"rec1", 0)?;
    eq("recv /tmp seq 2", sys(SYS_RECVFROM, [qacc as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 5)?;
    ensure("seq path rec22", &buf[..5] == b"rec22", 0)?;
    close(qacc)?;
    close(qcli)?;
    close(qsrv)?;

    // 3. Datagram over path on /tmp (recvfrom gets sender's bound path).
    let (dsa, dsa_len) = SockaddrUn::path(&tmp_dgram_srv[..tmp_dgram_srv.len() - 1]);
    let (csa, csa_len) = SockaddrUn::path(&tmp_dgram_cli[..tmp_dgram_cli.len() - 1]);
    let dsrv = socket(SOCK_DGRAM)?;
    let dcli = socket(SOCK_DGRAM)?;
    eq("bind dgram srv", bind(dsrv, &dsa, dsa_len), 0)?;
    eq("bind dgram cli", bind(dcli, &csa, csa_len), 0)?;
    eq(
        "sendto dgram path",
        sys(SYS_SENDTO, [dcli as u64, b"dgram-hi".as_ptr() as u64, 8, 0, &dsa as *const SockaddrUn as u64, dsa_len]),
        8,
    )?;
    let mut from = SockaddrUn::unnamed();
    let mut from_len = core::mem::size_of::<SockaddrUn>() as i32;
    eq(
        "recvfrom dgram path",
        sys(
            SYS_RECVFROM,
            [
                dsrv as u64,
                buf.as_mut_ptr() as u64,
                32,
                0,
                &mut from as *mut SockaddrUn as u64,
                &mut from_len as *mut i32 as u64,
            ],
        ),
        8,
    )?;
    ensure("dgram path bytes", &buf[..8] == b"dgram-hi", 0)?;
    eq("dgram from family", i64::from(from.sun_family), i64::from(AF_UNIX))?;
    eq("dgram from len", i64::from(from_len), csa_len as i64)?;
    ensure(
        "dgram from path",
        &from.sun_path[..tmp_dgram_cli.len() - 1] == &tmp_dgram_cli[..tmp_dgram_cli.len() - 1],
        0,
    )?;
    close(dcli)?;
    close(dsrv)?;

    // 4. Path socket on ext4 root: keep one on disk, unlink a second, verify S_IFSOCK + I/O + stale ECONNREFUSED.
    let (esa, esa_len) = SockaddrUn::path(&ext4_keep[..ext4_keep.len() - 1]);
    let esrv = socket(SOCK_STREAM)?;
    eq("bind ext4 keep", bind(esrv, &esa, esa_len), 0)?;
    eq("listen ext4 keep", listen(esrv, 4), 0)?;
    eq("stat ext4 S_IFSOCK", i64::from(stat_mode(ext4_keep)? & S_IFMT), i64::from(S_IFSOCK))?;
    eq("open ext4 socket ENXIO", sys(SYS_OPENAT, [AT_FDCWD, ext4_keep.as_ptr() as u64, O_RDONLY, 0, 0, 0]), ENXIO)?;
    // Positive control: live ext4 socket accepts connect.
    let ecli = socket(SOCK_STREAM)?;
    eq("connect ext4 live", connect(ecli, &esa, esa_len), 0)?;
    let eacc = accept("accept ext4 live", esrv)?;
    eq("write ext4", sys(SYS_WRITE, [ecli as u64, b"ext4-ok".as_ptr() as u64, 7, 0, 0, 0]), 7)?;
    eq("read ext4", sys(SYS_READ, [eacc as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 7)?;
    ensure("bytes ext4", &buf[..7] == b"ext4-ok", 0)?;
    close(eacc)?;
    close(ecli)?;
    close(esrv)?;

    // Now ext4_keep is a stale on-disk socket node -> connect must return ECONNREFUSED.
    let stale_cli = socket(SOCK_STREAM)?;
    eq("connect stale ext4 ECONNREFUSED", connect(stale_cli, &esa, esa_len), ECONNREFUSED)?;
    close(stale_cli)?;

    // Also test a fresh mknodat(S_IFSOCK) stale node -> ECONNREFUSED.
    eq(
        "mknodat S_IFSOCK",
        sys(SYS_MKNODAT, [AT_FDCWD, stale_path.as_ptr() as u64, u64::from(S_IFSOCK | 0o600), 0, 0, 0]),
        0,
    )?;
    let (ssa, ssa_len) = SockaddrUn::path(&stale_path[..stale_path.len() - 1]);
    let scli = socket(SOCK_STREAM)?;
    eq("connect mknodat stale ECONNREFUSED", connect(scli, &ssa, ssa_len), ECONNREFUSED)?;
    close(scli)?;

    // Create and unlink a second ext4 socket so e2fsck checks both live and unlinked socket inodes.
    let (edsa, edsa_len) = SockaddrUn::path(&ext4_del[..ext4_del.len() - 1]);
    let edsrv = socket(SOCK_DGRAM)?;
    eq("bind ext4 del", bind(edsrv, &edsa, edsa_len), 0)?;
    close(edsrv)?;
    eq("unlink ext4 del", sys(SYS_UNLINKAT, [AT_FDCWD, ext4_del.as_ptr() as u64, 0, 0, 0, 0]), 0)?;

    for p in [
        tmp_stream.as_slice(),
        tmp_hl.as_slice(),
        tmp_seq.as_slice(),
        tmp_dgram_srv.as_slice(),
        tmp_dgram_cli.as_slice(),
        stale_path.as_slice(),
    ] {
        unlink_ignore(p);
    }
    Ok(())
}

/// C1: abstract namespace (stream, datagram, seqpacket, embedded NUL,
/// `EADDRINUSE`) and 5-hex-digit autobind (`bind` with `addrlen == 2`).
fn check_abstract_and_autobind() -> R {
    let mut buf = [0u8; 32];

    // 1. Abstract stream with embedded NUL byte.
    let (asa, asa_len) = SockaddrUn::abstract_name(b"m9\0stream");
    let srv = socket(SOCK_STREAM)?;
    eq("bind abstract stream", bind(srv, &asa, asa_len), 0)?;
    eq("listen abstract stream", listen(srv, 4), 0)?;
    let dup = socket(SOCK_STREAM)?;
    eq("bind abstract EADDRINUSE", bind(dup, &asa, asa_len), EADDRINUSE)?;
    close(dup)?;
    let cli = socket(SOCK_STREAM)?;
    eq("connect abstract stream", connect(cli, &asa, asa_len), 0)?;
    let acc = accept("accept abstract stream", srv)?;
    eq("write abstract stream", sys(SYS_WRITE, [cli as u64, b"abs-s".as_ptr() as u64, 5, 0, 0, 0]), 5)?;
    eq("read abstract stream", sys(SYS_READ, [acc as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 5)?;
    ensure("bytes abstract stream", &buf[..5] == b"abs-s", 0)?;
    close(acc)?;
    close(cli)?;
    close(srv)?;

    // 2. Abstract seqpacket.
    let (qsa, qsa_len) = SockaddrUn::abstract_name(b"m9-abs-seq");
    let qsrv = socket(SOCK_SEQPACKET)?;
    eq("bind abstract seq", bind(qsrv, &qsa, qsa_len), 0)?;
    eq("listen abstract seq", listen(qsrv, 4), 0)?;
    let qcli = socket(SOCK_SEQPACKET)?;
    eq("connect abstract seq", connect(qcli, &qsa, qsa_len), 0)?;
    let qacc = accept("accept abstract seq", qsrv)?;
    eq("send abstract seq", sys(SYS_SENDTO, [qcli as u64, b"abs-q".as_ptr() as u64, 5, 0, 0, 0]), 5)?;
    eq("recv abstract seq", sys(SYS_RECVFROM, [qacc as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 5)?;
    ensure("bytes abstract seq", &buf[..5] == b"abs-q", 0)?;
    close(qacc)?;
    close(qcli)?;
    close(qsrv)?;

    // 3. Abstract datagram + autobind (`bind` with `addrlen == 2`).
    let auto_srv = socket(SOCK_DGRAM)?;
    let empty_sa = SockaddrUn::unnamed();
    eq("autobind dgram", bind(auto_srv, &empty_sa, 2), 0)?;

    let mut got_sa = SockaddrUn::unnamed();
    let mut got_len = core::mem::size_of::<SockaddrUn>() as i32;
    eq(
        "getsockname autobind",
        sys(
            SYS_GETSOCKNAME,
            [auto_srv as u64, &mut got_sa as *mut SockaddrUn as u64, &mut got_len as *mut i32 as u64, 0, 0, 0],
        ),
        0,
    )?;
    eq("autobind family", i64::from(got_sa.sun_family), i64::from(AF_UNIX))?;
    // 2 (sun_family) + 1 (leading NUL) + 5 (hex digits) = 8.
    eq("autobind len", i64::from(got_len), 8)?;
    eq("autobind leading NUL", i64::from(got_sa.sun_path[0]), 0)?;
    for &b in &got_sa.sun_path[1..6] {
        ensure("autobind hex digit", b.is_ascii_digit() || (b'a'..=b'f').contains(&b), i64::from(b))?;
    }

    // Send a datagram to the autobound abstract address.
    let dcli = socket(SOCK_DGRAM)?;
    eq(
        "sendto autobind",
        sys(
            SYS_SENDTO,
            [dcli as u64, b"auto-ok".as_ptr() as u64, 7, 0, &got_sa as *const SockaddrUn as u64, got_len as u64],
        ),
        7,
    )?;
    eq("recvfrom autobind", sys(SYS_RECVFROM, [auto_srv as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 7)?;
    ensure("bytes autobind", &buf[..7] == b"auto-ok", 0)?;
    close(dcli)?;
    close(auto_srv)?;
    Ok(())
}

/// C1: `unlink` while bound keeps the existing socket working and frees the
/// path for a new `bind`.
fn check_unlink_while_bound() -> R {
    let path = b"/tmp/m9-unix-unlink.sock\0";
    unlink_ignore(path);
    let (sa, sa_len) = SockaddrUn::path(&path[..path.len() - 1]);

    let s1 = socket(SOCK_STREAM)?;
    eq("bind s1", bind(s1, &sa, sa_len), 0)?;
    eq("listen s1", listen(s1, 4), 0)?;
    let c1 = socket(SOCK_STREAM)?;
    eq("connect c1", connect(c1, &sa, sa_len), 0)?;
    let a1 = accept("accept a1", s1)?;

    eq("unlink bound", sys(SYS_UNLINKAT, [AT_FDCWD, path.as_ptr() as u64, 0, 0, 0, 0]), 0)?;

    // Old connection stays alive.
    let mut buf = [0u8; 32];
    eq("write c1 after unlink", sys(SYS_WRITE, [c1 as u64, b"old-ok".as_ptr() as u64, 6, 0, 0, 0]), 6)?;
    eq("read a1 after unlink", sys(SYS_READ, [a1 as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 6)?;
    ensure("old-ok", &buf[..6] == b"old-ok", 0)?;

    // Path is free for a new listener.
    let s2 = socket(SOCK_STREAM)?;
    eq("rebind s2", bind(s2, &sa, sa_len), 0)?;
    eq("listen s2", listen(s2, 4), 0)?;
    let c2 = socket(SOCK_STREAM)?;
    eq("connect c2", connect(c2, &sa, sa_len), 0)?;
    let a2 = accept("accept a2", s2)?;
    eq("write c2", sys(SYS_WRITE, [c2 as u64, b"new-ok".as_ptr() as u64, 6, 0, 0, 0]), 6)?;
    eq("read a2", sys(SYS_READ, [a2 as u64, buf.as_mut_ptr() as u64, 32, 0, 0, 0]), 6)?;
    ensure("new-ok", &buf[..6] == b"new-ok", 0)?;

    for fd in [a2, c2, s2, a1, c1, s1] {
        close(fd)?;
    }
    unlink_ignore(path);
    Ok(())
}

/// C1: `shutdown` + EOF, connected datagram `PeerClosed -> ECONNREFUSED`,
/// `AF_UNSPEC` disconnect, `may_accept_from -> EPERM`, and `SO_PEERCRED`
/// across `fork`.
fn check_shutdown_eof_dgram_errors_and_fork_peercred() -> R {
    // 1. Stream shutdown(SHUT_WR) -> peer drains then gets EOF, can still reply.
    let sv = socketpair(SOCK_STREAM)?;
    eq("write before shut_wr", sys(SYS_WRITE, [sv[0] as u64, b"bye".as_ptr() as u64, 3, 0, 0, 0]), 3)?;
    eq("shutdown SHUT_WR", sys(SYS_SHUTDOWN, [sv[0] as u64, SHUT_WR, 0, 0, 0, 0]), 0)?;
    let mut buf = [0u8; 16];
    eq("drain before EOF", sys(SYS_READ, [sv[1] as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 3)?;
    ensure("bye bytes", &buf[..3] == b"bye", 0)?;
    eq("EOF after SHUT_WR", sys(SYS_READ, [sv[1] as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 0)?;
    eq("reply after peer SHUT_WR", sys(SYS_WRITE, [sv[1] as u64, b"ack".as_ptr() as u64, 3, 0, 0, 0]), 3)?;
    eq("read reply", sys(SYS_READ, [sv[0] as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 3)?;
    ensure("ack bytes", &buf[..3] == b"ack", 0)?;
    close(sv[0])?;
    close(sv[1])?;

    // 2. Connected datagram: positive control before peer close, then ECONNREFUSED after close.
    let dv = socketpair(SOCK_DGRAM)?;
    eq("dgram live send", sys(SYS_SENDTO, [dv[0] as u64, b"ok".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
    eq("dgram live recv", sys(SYS_RECVFROM, [dv[1] as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 2)?;
    close(dv[1])?;
    eq(
        "dgram peer closed ECONNREFUSED",
        sys(SYS_SENDTO, [dv[0] as u64, b"no".as_ptr() as u64, 2, 0, 0, 0]),
        ECONNREFUSED,
    )?;
    close(dv[0])?;

    // 3. Datagram disconnect via AF_UNSPEC + may_accept_from EPERM.
    let (sa_a, len_a) = SockaddrUn::abstract_name(b"m9-dgram-perm-a");
    let (sa_b, len_b) = SockaddrUn::abstract_name(b"m9-dgram-perm-b");
    let a = socket(SOCK_DGRAM)?;
    let b = socket(SOCK_DGRAM)?;
    let c = socket(SOCK_DGRAM)?;
    eq("bind a", bind(a, &sa_a, len_a), 0)?;
    eq("bind b", bind(b, &sa_b, len_b), 0)?;
    // Connect a -> b so a only accepts from b; c sending to a gets -EPERM.
    eq("connect a->b", connect(a, &sa_b, len_b), 0)?;
    eq(
        "c->a EPERM",
        sys(SYS_SENDTO, [c as u64, b"x".as_ptr() as u64, 1, 0, &sa_a as *const SockaddrUn as u64, len_a]),
        EPERM,
    )?;
    // Positive control: b->a succeeds.
    eq(
        "b->a ok",
        sys(SYS_SENDTO, [b as u64, b"y".as_ptr() as u64, 1, 0, &sa_a as *const SockaddrUn as u64, len_a]),
        1,
    )?;
    eq("a recv y", sys(SYS_RECVFROM, [a as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 1)?;
    // Disconnect a via AF_UNSPEC: now a->send without dest is ENOTCONN, and c->a succeeds.
    let unspec = SockaddrUn { sun_family: AF_UNSPEC, sun_path: [0; 108] };
    eq("disconnect a", connect(a, &unspec, 2), 0)?;
    eq("a send ENOTCONN", sys(SYS_SENDTO, [a as u64, b"z".as_ptr() as u64, 1, 0, 0, 0]), ENOTCONN)?;
    eq(
        "c->a after disconnect",
        sys(SYS_SENDTO, [c as u64, b"z".as_ptr() as u64, 1, 0, &sa_a as *const SockaddrUn as u64, len_a]),
        1,
    )?;
    close(c)?;
    close(b)?;
    close(a)?;

    // 4. SO_PEERCRED across fork: server sees child's pid, child sees parent's pid.
    let (fsa, fsa_len) = SockaddrUn::abstract_name(b"m9-fork-peercred");
    let parent_pid = getpid();
    let srv = socket(SOCK_STREAM)?;
    eq("bind fork srv", bind(srv, &fsa, fsa_len), 0)?;
    eq("listen fork srv", listen(srv, 4), 0)?;

    let pid = ok("fork peercred", sys(SYS_FORK, [0; 6]))? as i32;
    if pid == 0 {
        let _ = close(srv);
        let cli = match socket(SOCK_STREAM) {
            Ok(fd) => fd,
            Err(_) => exit_group(2),
        };
        if connect(cli, &fsa, fsa_len) != 0 {
            exit_group(3);
        }
        let Ok(c) = get_peercred(cli) else {
            exit_group(4);
        };
        if c.pid != parent_pid || c.uid != 0 || c.gid != 0 {
            exit_group(5);
        }
        if sys(SYS_WRITE, [cli as u64, b"P".as_ptr() as u64, 1, 0, 0, 0]) != 1 {
            exit_group(6);
        }
        let _ = close(cli);
        exit_group(0);
    }

    // connect and the one-byte write fit the empty backlog/buffer without
    // accept. Reap first so a failed child reports its status, never strands
    // the parent in accept/read. Blocking accept is covered by kernel tests.
    let mut status = 0i32;
    eq("wait4 child", sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), i64::from(pid))?;
    eq("child exit 0", i64::from(status), 0)?;
    let acc = accept("accept fork cli", srv)?;
    let scred = get_peercred(acc)?;
    eq("server SO_PEERCRED child pid", i64::from(scred.pid), i64::from(pid))?;
    eq("server SO_PEERCRED uid", i64::from(scred.uid), 0)?;
    eq("server SO_PEERCRED gid", i64::from(scred.gid), 0)?;
    eq("read child byte", sys(SYS_READ, [acc as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 1)?;
    ensure("child byte P", buf[0] == b'P', i64::from(buf[0]))?;
    close(acc)?;
    close(srv)?;
    Ok(())
}

/// C1 receive error ordering and destination selection (Linux v6.12
/// net/unix/af_unix.c:1980-2003, 2442-2450, 2819-2828).
fn check_zero_length_reset_and_explicit_destination() -> R {
    let mut buf = [0u8; 8];
    let sv = socketpair(SOCK_STREAM)?;
    eq("empty zero read", sys(SYS_READ, [sv[0] as u64, buf.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("empty zero recv", sys(SYS_RECVFROM, [sv[0] as u64, buf.as_mut_ptr() as u64, 0, 0, 0, 0]), EAGAIN)?;
    eq("queue before zero recv", sys(SYS_WRITE, [sv[1] as u64, b"live".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
    eq("nonempty zero recv", sys(SYS_RECVFROM, [sv[0] as u64, buf.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq("zero recv preserves bytes", i64::from(fionread(sv[0])?), 4)?;
    eq("queue unread at peer", sys(SYS_WRITE, [sv[0] as u64, b"reset".as_ptr() as u64, 5, 0, 0, 0]), 5)?;
    close(sv[1])?;
    eq("drain before reset", sys(SYS_READ, [sv[0] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), 4)?;
    ensure("queued bytes before reset", &buf[..4] == b"live", 0)?;
    eq("zero read preserves reset", sys(SYS_READ, [sv[0] as u64, buf.as_mut_ptr() as u64, 0, 0, 0, 0]), 0)?;
    eq(
        "zero peek takes reset",
        sys(SYS_RECVFROM, [sv[0] as u64, buf.as_mut_ptr() as u64, 0, MSG_PEEK, 0, 0]),
        ECONNRESET,
    )?;
    eq(
        "reset delivered once then EOF",
        sys(SYS_RECVFROM, [sv[0] as u64, buf.as_mut_ptr() as u64, 8, MSG_PEEK, 0, 0]),
        0,
    )?;
    close(sv[0])?;

    let dv = socketpair(SOCK_DGRAM)?;
    let other = socket(SOCK_DGRAM)?;
    let (addr, len) = SockaddrUn::abstract_name(b"m9-explicit-destination");
    eq("bind explicit target", bind(other, &addr, len), 0)?;
    eq(
        "connected send uses explicit target",
        sys(SYS_SENDTO, [dv[0] as u64, b"other".as_ptr() as u64, 5, 0, &addr as *const SockaddrUn as u64, len]),
        5,
    )?;
    eq("explicit target receives", sys(SYS_RECVFROM, [other as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), 5)?;
    ensure("explicit target bytes", &buf[..5] == b"other", 0)?;
    eq("connected peer stayed empty", sys(SYS_RECVFROM, [dv[1] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), EAGAIN)?;
    eq("default peer still connected", sys(SYS_SENDTO, [dv[0] as u64, b"peer".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
    close(dv[1])?; // Linux v6.12 net/unix/af_unix.c:702-709: no datagram reset on close.
    eq(
        "datagram peer close leaves receive empty",
        sys(SYS_RECVFROM, [dv[0] as u64, buf.as_mut_ptr() as u64, 8, MSG_PEEK, 0, 0]),
        EAGAIN,
    )?;
    eq(
        "datagram connected send discovers dead peer",
        sys(SYS_SENDTO, [dv[0] as u64, b"x".as_ptr() as u64, 1, MSG_NOSIGNAL, 0, 0]),
        ECONNREFUSED,
    )?;
    close(dv[0])?;
    close(other)?;
    Ok(())
}

/// Linux v6.12 net/unix/af_unix.c:2268-2277 checks the peer before SHUT_WR.
fn check_unconnected_stream_shutdown_has_no_sigpipe() -> R {
    install_sigpipe_handler()?;
    for listening in [false, true] {
        let fd = socket(SOCK_STREAM)?;
        if listening {
            let (addr, len) = SockaddrUn::abstract_name(b"m9-idle-listener");
            eq("bind idle listener", bind(fd, &addr, len), 0)?;
            eq("listen idle listener", listen(fd, 1), 0)?;
        }
        eq("shutdown unconnected stream", sys(SYS_SHUTDOWN, [fd as u64, SHUT_WR, 0, 0, 0, 0]), 0)?;
        let before = SIGPIPE_HITS.load(Ordering::SeqCst);
        eq("unconnected send after SHUT_WR", sys(SYS_SENDTO, [fd as u64, b"x".as_ptr() as u64, 1, 0, 0, 0]), ENOTCONN)?;
        eq("unconnected send has no SIGPIPE", SIGPIPE_HITS.load(Ordering::SeqCst) as i64, before as i64)?;
        close(fd)?;
    }
    Ok(())
}

/// C1 round-2: `shutdown(SHUT_WR)` before `connect` sets only the client's
/// `sk_shutdown` (`Linux v6.12 net/unix/af_unix.c` `unix_shutdown` with no peer
/// and `unix_stream_connect` not copying it onto `newsk`): after connect, the
/// client's send returns `EPIPE` (plus `SIGPIPE` for stream), while the
/// server's nonblocking recv sees `EAGAIN` (no EOF until the client closes).
/// Also checks that datagram `sendto` checks `EMSGSIZE`/`SEND_SHUTDOWN` before
/// named lookup (`af_unix.c:2015,2047`).
fn check_pre_connect_shutdown_and_dgram_send_order() -> R {
    install_sigpipe_handler()?;

    // 1. SHUT_WR before connect -> client send gives EPIPE after connect, while
    //    the accepted server end sees no EOF (EAGAIN) until close (stream + seqpacket).
    for (ty, name, expect_sigpipe) in
        [(SOCK_STREAM, b"m9-pre-shut-stream".as_slice(), true), (SOCK_SEQPACKET, b"m9-pre-shut-seq".as_slice(), false)]
    {
        let (sa, sa_len) = SockaddrUn::abstract_name(name);
        let srv = socket(ty)?;
        eq("bind pre-shut srv", bind(srv, &sa, sa_len), 0)?;
        eq("listen pre-shut srv", listen(srv, 2), 0)?;
        let cli = socket(ty)?;
        eq("SHUT_WR before connect", sys(SYS_SHUTDOWN, [cli as u64, SHUT_WR, 0, 0, 0, 0]), 0)?;
        eq("connect after SHUT_WR", connect(cli, &sa, sa_len), 0)?;
        let acc = accept("accept pre-shut cli", srv)?;
        let hits_before = SIGPIPE_HITS.load(Ordering::SeqCst);
        eq(
            "send after pre-connect SHUT_WR -> EPIPE",
            sys(SYS_SENDTO, [cli as u64, b"x".as_ptr() as u64, 1, 0, 0, 0]),
            EPIPE,
        )?;
        eq(
            "pre-connect SHUT_WR SIGPIPE",
            (SIGPIPE_HITS.load(Ordering::SeqCst) - hits_before) as i64,
            i64::from(expect_sigpipe),
        )?;
        let mut buf = [0u8; 8];
        eq(
            "peer sees no EOF from pre-connect SHUT_WR (client-only)",
            sys(SYS_RECVFROM, [acc as u64, buf.as_mut_ptr() as u64, 8, MSG_DONTWAIT, 0, 0]),
            EAGAIN,
        )?;
        close(acc)?;
        close(cli)?;
        close(srv)?;
    }

    // 2. Datagram sendto checks EMSGSIZE and SEND_SHUTDOWN before named lookup.
    let d = socket(SOCK_DGRAM)?;
    set_sndbuf(d, 2304)?; // doubled to 4608, max_msg_len = 4576
    let big = [0u8; 4577];
    let (missing_path, mp_len) = SockaddrUn::path(b"/tmp/m9-unix-no-such-dgram.sock");
    let (missing_abs, ma_len) = SockaddrUn::abstract_name(b"m9-unix-no-such-dgram-abs");
    eq(
        "oversize sendto missing path -> EMSGSIZE",
        sys(
            SYS_SENDTO,
            [d as u64, big.as_ptr() as u64, big.len() as u64, 0, &missing_path as *const SockaddrUn as u64, mp_len],
        ),
        EMSGSIZE,
    )?;
    eq(
        "oversize sendto missing abs -> EMSGSIZE",
        sys(
            SYS_SENDTO,
            [d as u64, big.as_ptr() as u64, big.len() as u64, 0, &missing_abs as *const SockaddrUn as u64, ma_len],
        ),
        EMSGSIZE,
    )?;
    // Positive controls: normal size reaches named lookup.
    eq(
        "small sendto missing path -> ENOENT",
        sys(SYS_SENDTO, [d as u64, b"x".as_ptr() as u64, 1, 0, &missing_path as *const SockaddrUn as u64, mp_len]),
        ENOENT,
    )?;
    eq(
        "small sendto missing abs -> ECONNREFUSED",
        sys(SYS_SENDTO, [d as u64, b"x".as_ptr() as u64, 1, 0, &missing_abs as *const SockaddrUn as u64, ma_len]),
        ECONNREFUSED,
    )?;
    eq("dgram SHUT_WR", sys(SYS_SHUTDOWN, [d as u64, SHUT_WR, 0, 0, 0, 0]), 0)?;
    eq(
        "oversize post-SHUT_WR missing path -> EMSGSIZE",
        sys(
            SYS_SENDTO,
            [d as u64, big.as_ptr() as u64, big.len() as u64, 0, &missing_path as *const SockaddrUn as u64, mp_len],
        ),
        EMSGSIZE,
    )?;
    eq(
        "post-SHUT_WR missing path -> EPIPE",
        sys(SYS_SENDTO, [d as u64, b"x".as_ptr() as u64, 1, 0, &missing_path as *const SockaddrUn as u64, mp_len]),
        EPIPE,
    )?;
    eq(
        "post-SHUT_WR missing abs -> EPIPE",
        sys(SYS_SENDTO, [d as u64, b"x".as_ptr() as u64, 1, 0, &missing_abs as *const SockaddrUn as u64, ma_len]),
        EPIPE,
    )?;
    close(d)?;
    Ok(())
}

/// C1 Class B: pending datagram `ECONNRESET` is consumed by `sendto` before
/// admission (`af_unix.c:2021`), and `getpeername` reflects a late `bind` on
/// socketpair or connected endpoints (`af_unix.c:1787-1820`).
fn check_dgram_reset_on_send_and_late_peer_bind() -> R {
    // 1. Pending datagram ECONNRESET consumed on send.
    let dv = socketpair(SOCK_DGRAM)?;
    eq("dgram queue unread", sys(SYS_SENDTO, [dv[1] as u64, b"drop".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
    let unspec = SockaddrUn { sun_family: AF_UNSPEC, sun_path: [0; 108] };
    eq("dgram disconnect purges and resets peer", connect(dv[0], &unspec, 2), 0)?;
    eq(
        "dgram send consumes ECONNRESET",
        sys(SYS_SENDTO, [dv[1] as u64, b"x".as_ptr() as u64, 1, 0, 0, 0]),
        ECONNRESET,
    )?;
    let mut err = -1i32;
    let mut err_len = 4i32;
    eq(
        "SO_ERROR cleared after send",
        sys(
            SYS_GETSOCKOPT,
            [dv[1] as u64, SOL_SOCKET, SO_ERROR, &mut err as *mut i32 as u64, &mut err_len as *mut i32 as u64, 0],
        ),
        0,
    )?;
    eq("SO_ERROR == 0", i64::from(err), 0)?;
    let mut buf = [0u8; 8];
    eq(
        "recv after consumed reset -> EAGAIN",
        sys(SYS_RECVFROM, [dv[1] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]),
        EAGAIN,
    )?;
    eq("subsequent dgram send succeeds", sys(SYS_SENDTO, [dv[1] as u64, b"y".as_ptr() as u64, 1, 0, 0, 0]), 1)?;
    close(dv[0])?;
    close(dv[1])?;

    // 2. Late bind on socketpair reflects in peer's getpeername.
    for (ty, name) in [
        (SOCK_STREAM, b"m9-late-sp-stream".as_slice()),
        (SOCK_SEQPACKET, b"m9-late-sp-seq".as_slice()),
        (SOCK_DGRAM, b"m9-late-sp-dgram".as_slice()),
    ] {
        let sv = socketpair(ty)?;
        let mut peer = SockaddrUn::unnamed();
        let mut peer_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "getpeername initially unnamed",
            sys(
                SYS_GETPEERNAME,
                [sv[1] as u64, &mut peer as *mut SockaddrUn as u64, &mut peer_len as *mut i32 as u64, 0, 0, 0],
            ),
            0,
        )?;
        eq("unnamed peer len", i64::from(peer_len), 2)?;
        let (late, late_len) = SockaddrUn::abstract_name(name);
        eq("late bind sv[0]", bind(sv[0], &late, late_len), 0)?;
        peer = SockaddrUn::unnamed();
        peer_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "getpeername after late bind",
            sys(
                SYS_GETPEERNAME,
                [sv[1] as u64, &mut peer as *mut SockaddrUn as u64, &mut peer_len as *mut i32 as u64, 0, 0, 0],
            ),
            0,
        )?;
        eq("late peer len", i64::from(peer_len), late_len as i64)?;
        eq("late peer leading NUL", i64::from(peer.sun_path[0]), 0)?;
        ensure("late peer bytes", &peer.sun_path[1..1 + name.len()] == name, 0)?;
        close(sv[0])?;
        close(sv[1])?;
    }

    // 3. Unbound stream client binds after connect -> accepted peer's getpeername updates.
    let (srv_sa, srv_len) = SockaddrUn::abstract_name(b"m9-late-cli-srv");
    let (cli_sa, cli_len) = SockaddrUn::abstract_name(b"m9-late-cli-name");
    let srv = socket(SOCK_STREAM)?;
    eq("bind late srv", bind(srv, &srv_sa, srv_len), 0)?;
    eq("listen late srv", listen(srv, 2), 0)?;
    let cli = socket(SOCK_STREAM)?;
    eq("connect unbound cli", connect(cli, &srv_sa, srv_len), 0)?;
    let acc = accept("accept unbound cli", srv)?;
    eq("late bind connected cli", bind(cli, &cli_sa, cli_len), 0)?;
    let mut peer = SockaddrUn::unnamed();
    let mut peer_len = core::mem::size_of::<SockaddrUn>() as i32;
    eq(
        "getpeername accepted after cli late bind",
        sys(
            SYS_GETPEERNAME,
            [acc as u64, &mut peer as *mut SockaddrUn as u64, &mut peer_len as *mut i32 as u64, 0, 0, 0],
        ),
        0,
    )?;
    eq("cli late peer len", i64::from(peer_len), cli_len as i64)?;
    ensure("cli late peer bytes", &peer.sun_path[1..1 + b"m9-late-cli-name".len()] == b"m9-late-cli-name", 0)?;
    close(acc)?;
    close(cli)?;
    close(srv)?;
    Ok(())
}

/// C1: connected stream and seqpacket `recvfrom`/`recvmsg` (and datagram) report
/// the sender's live bound address via `unix_copy_addr`, or length 0 for an
/// unbound sender or EOF (`net/unix/af_unix.c:2402-2410,2555-2580,2855-2860`).
fn check_connected_recv_source_address() -> R {
    let mut buf = [0u8; 32];

    // 1. Stream and seqpacket socketpairs: unbound reports addrlen == 0 on both
    //    `recvfrom` and `recvmsg`; late bind reports the bound abstract name.
    for (ty, tag) in [(SOCK_STREAM, b"m9-src-sp-s" as &[u8]), (SOCK_SEQPACKET, b"m9-src-sp-q" as &[u8])] {
        let sv = socketpair(ty)?;
        eq("sp write unbound", sys(SYS_WRITE, [sv[0] as u64, b"hi".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
        let mut from = SockaddrUn::unnamed();
        let mut from_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "sp recvfrom unbound",
            sys(
                SYS_RECVFROM,
                [
                    sv[1] as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    0,
                    &mut from as *mut SockaddrUn as u64,
                    &mut from_len as *mut i32 as u64,
                ],
            ),
            2,
        )?;
        eq("sp unbound addrlen=0", i64::from(from_len), 0)?;

        // Also check recvmsg clears msg_namelen to 0 for an unbound sender.
        eq("sp write unbound 2", sys(SYS_WRITE, [sv[0] as u64, b"ok".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
        let mut iov = Iovec { base: buf.as_mut_ptr() as u64, len: buf.len() as u64 };
        let mut hdr = Msghdr {
            msg_name: &mut from as *mut SockaddrUn as u64,
            msg_namelen: core::mem::size_of::<SockaddrUn>() as u32,
            _pad0: 0,
            msg_iov: &mut iov as *mut Iovec as u64,
            msg_iovlen: 1,
            msg_control: 0,
            msg_controllen: 0,
            msg_flags: 0,
            _pad1: 0,
        };
        eq("sp recvmsg unbound", sys(SYS_RECVMSG, [sv[1] as u64, &mut hdr as *mut Msghdr as u64, 0, 0, 0, 0]), 2)?;
        eq("sp unbound msg_namelen=0", i64::from(hdr.msg_namelen), 0)?;

        // Late bind sv[0] -> recvfrom & recvmsg report its abstract name.
        let (late, late_len) = SockaddrUn::abstract_name(tag);
        eq("sp late bind", bind(sv[0], &late, late_len), 0)?;
        eq("sp write bound", sys(SYS_WRITE, [sv[0] as u64, b"ab".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
        from = SockaddrUn::unnamed();
        from_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "sp recvfrom bound",
            sys(
                SYS_RECVFROM,
                [
                    sv[1] as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    0,
                    &mut from as *mut SockaddrUn as u64,
                    &mut from_len as *mut i32 as u64,
                ],
            ),
            2,
        )?;
        eq("sp bound addrlen", i64::from(from_len), late_len as i64)?;
        eq("sp bound family", i64::from(from.sun_family), i64::from(AF_UNIX))?;
        eq("sp bound nul", i64::from(from.sun_path[0]), 0)?;
        ensure("sp bound bytes", &from.sun_path[1..1 + tag.len()] == tag, 0)?;

        eq("sp write bound 2", sys(SYS_WRITE, [sv[0] as u64, b"cd".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
        from = SockaddrUn::unnamed();
        hdr.msg_namelen = core::mem::size_of::<SockaddrUn>() as u32;
        eq("sp recvmsg bound", sys(SYS_RECVMSG, [sv[1] as u64, &mut hdr as *mut Msghdr as u64, 0, 0, 0, 0]), 2)?;
        eq("sp bound msg_namelen", i64::from(hdr.msg_namelen), late_len as i64)?;
        ensure("sp bound recvmsg bytes", &from.sun_path[1..1 + tag.len()] == tag, 0)?;

        close(sv[0])?;
        close(sv[1])?;
    }

    // 2. Accepted stream and seqpacket connections from a bound abstract client
    //    and from a bound /tmp path client (plus server->client and EOF).
    for (ty, srv_tag, cli_tag, srv_path, cli_path) in [
        (
            SOCK_STREAM,
            b"m9-src-acc-srv-s" as &[u8],
            b"m9-src-acc-cli-s" as &[u8],
            b"/tmp/m9-src-srv-s.sock\0" as &[u8],
            b"/tmp/m9-src-cli-s.sock\0" as &[u8],
        ),
        (
            SOCK_SEQPACKET,
            b"m9-src-acc-srv-q" as &[u8],
            b"m9-src-acc-cli-q" as &[u8],
            b"/tmp/m9-src-srv-q.sock\0" as &[u8],
            b"/tmp/m9-src-cli-q.sock\0" as &[u8],
        ),
    ] {
        // Abstract endpoints
        let (srv_sa, srv_len) = SockaddrUn::abstract_name(srv_tag);
        let (cli_sa, cli_len) = SockaddrUn::abstract_name(cli_tag);
        let srv = socket(ty)?;
        eq("bind acc srv", bind(srv, &srv_sa, srv_len), 0)?;
        eq("listen acc srv", listen(srv, 4), 0)?;
        let cli = socket(ty)?;
        eq("bind acc cli", bind(cli, &cli_sa, cli_len), 0)?;
        eq("connect acc cli", connect(cli, &srv_sa, srv_len), 0)?;
        let acc = accept("accept bound cli", srv)?;

        eq("cli write abs", sys(SYS_WRITE, [cli as u64, b"ping".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
        let mut from = SockaddrUn::unnamed();
        let mut from_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "acc recvfrom abs",
            sys(
                SYS_RECVFROM,
                [
                    acc as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    0,
                    &mut from as *mut SockaddrUn as u64,
                    &mut from_len as *mut i32 as u64,
                ],
            ),
            4,
        )?;
        eq("acc abs addrlen", i64::from(from_len), cli_len as i64)?;
        eq("acc abs family", i64::from(from.sun_family), i64::from(AF_UNIX))?;
        eq("acc abs nul", i64::from(from.sun_path[0]), 0)?;
        ensure("acc abs bytes", &from.sun_path[1..1 + cli_tag.len()] == cli_tag, 0)?;

        eq("acc write abs", sys(SYS_WRITE, [acc as u64, b"pong".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
        from = SockaddrUn::unnamed();
        from_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "cli recvfrom abs",
            sys(
                SYS_RECVFROM,
                [
                    cli as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    0,
                    &mut from as *mut SockaddrUn as u64,
                    &mut from_len as *mut i32 as u64,
                ],
            ),
            4,
        )?;
        eq("cli abs addrlen", i64::from(from_len), srv_len as i64)?;
        ensure("cli abs bytes", &from.sun_path[1..1 + srv_tag.len()] == srv_tag, 0)?;

        close(cli)?;
        // EOF reports addrlen == 0.
        from = SockaddrUn::unnamed();
        from_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "acc recvfrom eof",
            sys(
                SYS_RECVFROM,
                [
                    acc as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    0,
                    &mut from as *mut SockaddrUn as u64,
                    &mut from_len as *mut i32 as u64,
                ],
            ),
            0,
        )?;
        eq("acc eof addrlen=0", i64::from(from_len), 0)?;
        close(acc)?;
        close(srv)?;

        // Path endpoints on /tmp
        unlink_ignore(srv_path);
        unlink_ignore(cli_path);
        let srv_p = &srv_path[..srv_path.len() - 1];
        let cli_p = &cli_path[..cli_path.len() - 1];
        let (psrv_sa, psrv_len) = SockaddrUn::path(srv_p);
        let (pcli_sa, pcli_len) = SockaddrUn::path(cli_p);
        let psrv = socket(ty)?;
        eq("bind path srv", bind(psrv, &psrv_sa, psrv_len), 0)?;
        eq("listen path srv", listen(psrv, 4), 0)?;
        let pcli = socket(ty)?;
        eq("bind path cli", bind(pcli, &pcli_sa, pcli_len), 0)?;
        eq("connect path cli", connect(pcli, &psrv_sa, psrv_len), 0)?;
        let pacc = accept("accept path cli", psrv)?;
        eq("cli write path", sys(SYS_WRITE, [pcli as u64, b"path".as_ptr() as u64, 4, 0, 0, 0]), 4)?;
        from = SockaddrUn::unnamed();
        from_len = core::mem::size_of::<SockaddrUn>() as i32;
        eq(
            "acc recvfrom path",
            sys(
                SYS_RECVFROM,
                [
                    pacc as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    0,
                    &mut from as *mut SockaddrUn as u64,
                    &mut from_len as *mut i32 as u64,
                ],
            ),
            4,
        )?;
        eq("acc path addrlen", i64::from(from_len), pcli_len as i64)?;
        eq("acc path family", i64::from(from.sun_family), i64::from(AF_UNIX))?;
        ensure("acc path bytes", &from.sun_path[..cli_p.len()] == cli_p && from.sun_path[cli_p.len()] == 0, 0)?;
        close(pcli)?;
        close(pacc)?;
        close(psrv)?;
        unlink_ignore(srv_path);
        unlink_ignore(cli_path);
    }

    // 3. Datagram socketpair: unbound -> addrlen == 0; late bind -> abstract name.
    let dv = socketpair(SOCK_DGRAM)?;
    eq("dg write unbound", sys(SYS_WRITE, [dv[0] as u64, b"dg".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
    let mut from = SockaddrUn::unnamed();
    let mut from_len = core::mem::size_of::<SockaddrUn>() as i32;
    eq(
        "dg recvfrom unbound",
        sys(
            SYS_RECVFROM,
            [
                dv[1] as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                0,
                &mut from as *mut SockaddrUn as u64,
                &mut from_len as *mut i32 as u64,
            ],
        ),
        2,
    )?;
    eq("dg unbound addrlen=0", i64::from(from_len), 0)?;
    let dg_tag = b"m9-src-dg-late";
    let (dg_sa, dg_len) = SockaddrUn::abstract_name(dg_tag);
    eq("dg write before bind", sys(SYS_WRITE, [dv[0] as u64, b"lb".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
    eq("dg late bind", bind(dv[0], &dg_sa, dg_len), 0)?;
    from = SockaddrUn::unnamed();
    from_len = core::mem::size_of::<SockaddrUn>() as i32;
    eq(
        "dg recvfrom late bind",
        sys(
            SYS_RECVFROM,
            [
                dv[1] as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                0,
                &mut from as *mut SockaddrUn as u64,
                &mut from_len as *mut i32 as u64,
            ],
        ),
        2,
    )?;
    eq("dg late addrlen", i64::from(from_len), dg_len as i64)?;
    ensure("dg late bytes", from.sun_path[0] == 0 && &from.sun_path[1..1 + dg_tag.len()] == dg_tag, 0)?;
    close(dv[0])?;
    close(dv[1])?;
    Ok(())
}

/// C1 busy-host blocked-peer check: fills a `listen(srv, 0)` backlog (1 slot),
/// creates `c2` before `fork` so parent and child share the socket description,
/// forks a child that prints `unix-blocked: pid=<pid> ready` and blocks in
/// `connect(c2)`, waits on stdin for the harness to confirm `ps` shows `<pid>`
/// blocked and type `go\n`, calls `shutdown(c2, SHUT_RD)` while `c2` is in
/// `Connecting`, then calls `accept` and verifies the blocked child completes,
/// observes `recv` EOF from the `Connecting`-time `SHUT_RD`, and echoes.
fn run_c1_blocked() -> c_int {
    let checks: &[(&str, &dyn Fn() -> R)] = &[("blocked_connect_wakes_on_accept", &|| {
        let (sa, sa_len) = SockaddrUn::abstract_name(b"m9-blocked-connect");
        let srv = socket(SOCK_STREAM)?;
        eq("bind blocked srv", bind(srv, &sa, sa_len), 0)?;
        // backlog 0 accepts 1 pending connection before the 2nd blocks.
        eq("listen backlog 0", listen(srv, 0), 0)?;

        // Fill the single pending slot.
        let c1 = socket(SOCK_STREAM)?;
        eq("connect c1 fills backlog", connect(c1, &sa, sa_len), 0)?;

        // Non-blocking positive control: a 2nd non-blocking connect returns -EAGAIN immediately.
        let c_nb = socket(SOCK_STREAM | SOCK_NONBLOCK)?;
        eq("nonblock connect full -> EAGAIN", connect(c_nb, &sa, sa_len), EAGAIN)?;
        close(c_nb)?;

        // Create c2 before fork so parent can SHUT_RD it while child is blocked in Connecting.
        let c2 = ok("blocking socket", sys(SYS_SOCKET, [u64::from(AF_UNIX), SOCK_STREAM, 0, 0, 0, 0]))? as i32;
        let pid = ok("fork blocked connecter", sys(SYS_FORK, [0; 6]))? as i32;
        if pid == 0 {
            let _ = close(srv);
            let _ = close(c1);
            say!("unix-blocked: pid={} ready", getpid());
            if connect(c2, &sa, sa_len) != 0 {
                exit_group(3);
            }
            // Parent called SHUT_RD on c2 while this connect was in Connecting:
            // recv must see EOF (0), not EAGAIN.
            let mut tmp = [0u8; 4];
            if sys(SYS_RECVFROM, [c2 as u64, tmp.as_mut_ptr() as u64, 4, MSG_DONTWAIT, 0, 0]) != 0 {
                exit_group(5);
            }
            if sys(SYS_WRITE, [c2 as u64, b"woken".as_ptr() as u64, 5, 0, 0, 0]) != 5 {
                exit_group(4);
            }
            let _ = close(c2);
            exit_group(0);
        }

        // Wait for the scenario harness to confirm `ps` shows `pid` blocked and send `go\n`.
        let mut go = [0u8; 8];
        let _ = ok("read go", sys(SYS_READ, [0, go.as_mut_ptr() as u64, go.len() as u64, 0, 0, 0]))?;

        // Child is confirmed blocked in Connecting: SHUT_RD must survive the connect.
        eq("shutdown SHUT_RD while connecting", sys(SYS_SHUTDOWN, [c2 as u64, SHUT_RD, 0, 0, 0, 0]), 0)?;
        close(c2)?;

        // Accept c1 to free the backlog slot and wake c2.
        let a1 = accept("accept c1", srv)?;
        // Child completion confirms its connection, EOF, and payload.
        let mut status = 0i32;
        eq("wait4 child", sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), i64::from(pid))?;
        eq("child exit 0", i64::from(status), 0)?;
        let a2 = accept("accept c2", srv)?;
        let mut buf = [0u8; 16];
        eq("read from woken c2", sys(SYS_READ, [a2 as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 5)?;
        ensure("woken bytes", &buf[..5] == b"woken", 0)?;

        for fd in [a2, a1, c1, srv] {
            close(fd)?;
        }
        Ok(())
    })];
    run_checks(checks)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rlimit64 {
    rlim_cur: u64,
    rlim_max: u64,
}

fn pipe_nb() -> Result<[i32; 2], Fail> {
    let mut fds = [-1i32; 2];
    eq("pipe2", sys(SYS_PIPE2, [fds.as_mut_ptr() as u64, O_NONBLOCK, 0, 0, 0, 0]), 0)?;
    Ok(fds)
}

fn cmsg_align(n: usize) -> usize {
    (n + 7) & !7
}

fn cmsg_space(data_len: usize) -> usize {
    16 + cmsg_align(data_len)
}

fn write_cmsg_hdr(buf: &mut [u8], cmsg_len: usize, level: i32, ty: i32) {
    buf[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
    buf[8..12].copy_from_slice(&level.to_le_bytes());
    buf[12..16].copy_from_slice(&ty.to_le_bytes());
}

fn send_rights(sock_fd: i32, data: &[u8], fds: &[i32]) -> i64 {
    let mut ctl = [0u8; 128];
    let data_len = fds.len() * 4;
    let clen = 16 + data_len;
    let cspace = cmsg_space(data_len);
    write_cmsg_hdr(&mut ctl, clen, SOL_SOCKET as i32, SCM_RIGHTS);
    for (i, &fd) in fds.iter().enumerate() {
        ctl[16 + i * 4..16 + (i + 1) * 4].copy_from_slice(&fd.to_le_bytes());
    }
    let iov = Iovec { base: data.as_ptr() as u64, len: data.len() as u64 };
    let hdr = Msghdr {
        msg_name: 0,
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &iov as *const Iovec as u64,
        msg_iovlen: 1,
        msg_control: ctl.as_ptr() as u64,
        msg_controllen: cspace as u64,
        msg_flags: 0,
        _pad1: 0,
    };
    sys(SYS_SENDMSG, [sock_fd as u64, &hdr as *const Msghdr as u64, 0, 0, 0, 0])
}

fn send_creds(sock_fd: i32, data: &[u8], cred: Ucred) -> i64 {
    let mut ctl = [0u8; 64];
    let clen = 16 + 12;
    let cspace = cmsg_space(12);
    write_cmsg_hdr(&mut ctl, clen, SOL_SOCKET as i32, SCM_CREDENTIALS);
    ctl[16..20].copy_from_slice(&cred.pid.to_le_bytes());
    ctl[20..24].copy_from_slice(&cred.uid.to_le_bytes());
    ctl[24..28].copy_from_slice(&cred.gid.to_le_bytes());
    let iov = Iovec { base: data.as_ptr() as u64, len: data.len() as u64 };
    let hdr = Msghdr {
        msg_name: 0,
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &iov as *const Iovec as u64,
        msg_iovlen: 1,
        msg_control: ctl.as_ptr() as u64,
        msg_controllen: cspace as u64,
        msg_flags: 0,
        _pad1: 0,
    };
    sys(SYS_SENDMSG, [sock_fd as u64, &hdr as *const Msghdr as u64, 0, 0, 0, 0])
}

fn recv_msg(sock_fd: i32, buf: &mut [u8], ctl: &mut [u8], flags: u64) -> (i64, Msghdr) {
    let mut iov = Iovec { base: buf.as_mut_ptr() as u64, len: buf.len() as u64 };
    let mut hdr = Msghdr {
        msg_name: 0,
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov as *mut Iovec as u64,
        msg_iovlen: 1,
        msg_control: if ctl.is_empty() { 0 } else { ctl.as_mut_ptr() as u64 },
        msg_controllen: ctl.len() as u64,
        msg_flags: 0,
        _pad1: 0,
    };
    let rc = sys(SYS_RECVMSG, [sock_fd as u64, &mut hdr as *mut Msghdr as u64, flags, 0, 0, 0]);
    (rc, hdr)
}

fn set_passcred(fd: i32, on: i32) -> R {
    eq(
        "setsockopt SO_PASSCRED",
        sys(SYS_SETSOCKOPT, [fd as u64, SOL_SOCKET, SO_PASSCRED, &on as *const i32 as u64, 4, 0]),
        0,
    )
}

fn get_passcred(fd: i32) -> Result<i32, Fail> {
    let mut val = -1i32;
    let mut len = 4i32;
    eq(
        "getsockopt SO_PASSCRED",
        sys(
            SYS_GETSOCKOPT,
            [fd as u64, SOL_SOCKET, SO_PASSCRED, &mut val as *mut i32 as u64, &mut len as *mut i32 as u64, 0],
        ),
        0,
    )?;
    Ok(val)
}

/// C2: pass a pipe end and a unix socket across `fork`ed processes via
/// `SCM_RIGHTS` and read through the received descriptors.
fn check_c2_rights_across_fork() -> R {
    let sv = socketpair(SOCK_STREAM)?;
    let pid = ok("fork rights", sys(SYS_FORK, [0; 6]))? as i32;
    if pid == 0 {
        let _ = close(sv[0]);
        let Ok(p) = pipe_nb() else {
            exit_group(2);
        };
        if sys(SYS_WRITE, [p[1] as u64, b"pipe-msg".as_ptr() as u64, 8, 0, 0, 0]) != 8 {
            exit_group(3);
        }
        let Ok(ds) = socketpair(SOCK_DGRAM) else {
            exit_group(4);
        };
        if sys(SYS_SENDTO, [ds[0] as u64, b"sock-msg".as_ptr() as u64, 8, 0, 0, 0]) != 8 {
            exit_group(5);
        }
        if send_rights(sv[1], b"F", &[p[0], ds[1]]) != 1 {
            exit_group(6);
        }
        let _ = close(p[0]);
        let _ = close(p[1]);
        let _ = close(ds[0]);
        let _ = close(ds[1]);
        let _ = close(sv[1]);
        exit_group(0);
    }

    let _ = close(sv[1]);
    let mut status = 0i32;
    eq("wait4 rights child", sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), i64::from(pid))?;
    eq("rights child exit 0", i64::from(status), 0)?;

    let mut data = [0u8; 8];
    let mut ctl = [0u8; 64];
    let (rc, hdr) = recv_msg(sv[0], &mut data, &mut ctl, 0);
    eq("recvmsg rights across fork", rc, 1)?;
    ensure("rights payload F", data[0] == b'F', i64::from(data[0]))?;
    eq("rights no MSG_CTRUNC", i64::from(hdr.msg_flags & MSG_CTRUNC), 0)?;
    eq("rights controllen", hdr.msg_controllen as i64, cmsg_space(8) as i64)?;
    let cmsg_len = u64::from_le_bytes(ctl[0..8].try_into().unwrap());
    let cmsg_level = i32::from_le_bytes(ctl[8..12].try_into().unwrap());
    let cmsg_type = i32::from_le_bytes(ctl[12..16].try_into().unwrap());
    eq("cmsg_len 24", cmsg_len as i64, 24)?;
    eq("cmsg_level SOL_SOCKET", i64::from(cmsg_level), SOL_SOCKET as i64)?;
    eq("cmsg_type SCM_RIGHTS", i64::from(cmsg_type), i64::from(SCM_RIGHTS))?;
    let rx_pipe = i32::from_le_bytes(ctl[16..20].try_into().unwrap());
    let rx_sock = i32::from_le_bytes(ctl[20..24].try_into().unwrap());

    let mut buf = [0u8; 16];
    eq("read received pipe", sys(SYS_READ, [rx_pipe as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 8)?;
    ensure("received pipe bytes", &buf[..8] == b"pipe-msg", 0)?;
    // Child closed p[1], so next read sees EOF.
    eq("received pipe EOF", sys(SYS_READ, [rx_pipe as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 0)?;

    eq("recv received sock", sys(SYS_RECVFROM, [rx_sock as u64, buf.as_mut_ptr() as u64, 16, 0, 0, 0]), 8)?;
    ensure("received sock bytes", &buf[..8] == b"sock-msg", 0)?;

    for fd in [rx_pipe, rx_sock, sv[0]] {
        close(fd)?;
    }
    Ok(())
}

/// C2: `MSG_CMSG_CLOEXEC` sets `FD_CLOEXEC` on received descriptors (and
/// omitting it leaves `FD_CLOEXEC` clear); a short control buffer sets
/// `MSG_CTRUNC` and closes the extra descriptor (confirming pipe EOF).
fn check_c2_cloexec_and_truncation() -> R {
    let sv = socketpair(SOCK_SEQPACKET)?;
    let p = pipe_nb()?;

    // 1. MSG_CMSG_CLOEXEC vs plain recvmsg.
    eq("send cloexec fd", send_rights(sv[0], b"A", &[p[0]]), 1)?;
    eq("send plain fd", send_rights(sv[0], b"B", &[p[0]]), 1)?;

    let mut data = [0u8; 8];
    let mut ctl = [0u8; 64];
    let (rc1, hdr1) = recv_msg(sv[1], &mut data, &mut ctl, MSG_CMSG_CLOEXEC);
    eq("recv cloexec", rc1, 1)?;
    eq("MSG_CMSG_CLOEXEC echoed", i64::from(hdr1.msg_flags & MSG_CMSG_CLOEXEC as u32), MSG_CMSG_CLOEXEC as i64)?;
    let fd_clo = i32::from_le_bytes(ctl[16..20].try_into().unwrap());
    eq("F_GETFD == FD_CLOEXEC", sys(SYS_FCNTL, [fd_clo as u64, F_GETFD, 0, 0, 0, 0]), FD_CLOEXEC)?;

    let (rc2, hdr2) = recv_msg(sv[1], &mut data, &mut ctl, 0);
    eq("recv plain", rc2, 1)?;
    eq("no MSG_CMSG_CLOEXEC", i64::from(hdr2.msg_flags & MSG_CMSG_CLOEXEC as u32), 0)?;
    let fd_plain = i32::from_le_bytes(ctl[16..20].try_into().unwrap());
    eq("F_GETFD == 0", sys(SYS_FCNTL, [fd_plain as u64, F_GETFD, 0, 0, 0, 0]), 0)?;
    for fd in [fd_clo, fd_plain, p[0], p[1]] {
        close(fd)?;
    }

    // 2. Short control buffer: send [q[1], r[1]] into 20-byte ctl buffer (fits 1 fd + 16-byte header).
    //    q[1] is delivered; r[1] is truncated and closed -> r[0] sees EOF once sender closes r[1].
    let q = pipe_nb()?;
    let r = pipe_nb()?;
    eq("send 2 fds for trunc", send_rights(sv[0], b"T", &[q[1], r[1]]), 1)?;
    close(q[1])?;
    close(r[1])?;
    // Before recvmsg, r[1] is still in flight -> r[0] sees EAGAIN (positive control).
    let mut buf = [0u8; 8];
    eq("r[0] alive while in flight", sys(SYS_READ, [r[0] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), EAGAIN)?;

    let mut short_ctl = [0u8; 20];
    let (rc3, hdr3) = recv_msg(sv[1], &mut data, &mut short_ctl, 0);
    eq("recvmsg short ctl", rc3, 1)?;
    eq("short ctl sets MSG_CTRUNC", i64::from(hdr3.msg_flags & MSG_CTRUNC), i64::from(MSG_CTRUNC))?;
    eq("short ctl len == 20", hdr3.msg_controllen as i64, 20)?;
    let rx_q1 = i32::from_le_bytes(short_ctl[16..20].try_into().unwrap());
    // Delivered descriptor q[1] works:
    eq("write delivered q[1]", sys(SYS_WRITE, [rx_q1 as u64, b"ok".as_ptr() as u64, 2, 0, 0, 0]), 2)?;
    eq("read q[0]", sys(SYS_READ, [q[0] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), 2)?;
    ensure("q bytes", &buf[..2] == b"ok", 0)?;
    // Truncated extra descriptor r[1] was closed -> r[0] now sees EOF!
    eq("truncated r[1] closed -> EOF", sys(SYS_READ, [r[0] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), 0)?;

    for fd in [rx_q1, q[0], r[0], sv[0], sv[1]] {
        close(fd)?;
    }
    Ok(())
}

/// C2: `SCM_CREDENTIALS` with `SO_PASSCRED` (stream split on writer change,
/// explicit override, `-ESRCH` for nonexistent pid, and autobind on `connect`/
/// `send` with `SO_PASSCRED`).
fn check_c2_credentials_passcred_and_autobind() -> R {
    let my_pid = getpid();
    let sv = socketpair(SOCK_STREAM)?;
    eq("SO_PASSCRED default 0", i64::from(get_passcred(sv[1])?), 0)?;
    set_passcred(sv[1], 1)?;
    eq("SO_PASSCRED set 1", i64::from(get_passcred(sv[1])?), 1)?;

    // Nonexistent pid in SCM_CREDENTIALS returns -ESRCH.
    eq("bad pid -> ESRCH", send_creds(sv[0], b"no", Ucred { pid: 999_999, uid: 0, gid: 0 }), ESRCH)?;

    // Queue three writes with changing credentials: default, explicit, default.
    eq("write default 1", sys(SYS_WRITE, [sv[0] as u64, b"one".as_ptr() as u64, 3, 0, 0, 0]), 3)?;
    eq("send explicit creds", send_creds(sv[0], b"two", Ucred { pid: my_pid, uid: 7, gid: 13 }), 3)?;
    eq("write default 2", sys(SYS_WRITE, [sv[0] as u64, b"thr".as_ptr() as u64, 3, 0, 0, 0]), 3)?;

    let mut data = [0u8; 16];
    let mut ctl = [0u8; 64];
    for (want_bytes, want_uid, want_gid) in [(b"one", 0u32, 0u32), (b"two", 7, 13), (b"thr", 0, 0)] {
        let (rc, hdr) = recv_msg(sv[1], &mut data, &mut ctl, 0);
        eq("passcred split read len", rc, 3)?;
        ensure("passcred split bytes", &data[..3] == want_bytes, 0)?;
        eq("passcred no MSG_CTRUNC", i64::from(hdr.msg_flags & MSG_CTRUNC), 0)?;
        let cmsg_type = i32::from_le_bytes(ctl[12..16].try_into().unwrap());
        eq("cmsg SCM_CREDENTIALS", i64::from(cmsg_type), i64::from(SCM_CREDENTIALS))?;
        let pid = i32::from_le_bytes(ctl[16..20].try_into().unwrap());
        let uid = u32::from_le_bytes(ctl[20..24].try_into().unwrap());
        let gid = u32::from_le_bytes(ctl[24..28].try_into().unwrap());
        eq("cred pid", i64::from(pid), i64::from(my_pid))?;
        eq("cred uid", i64::from(uid), i64::from(want_uid))?;
        eq("cred gid", i64::from(gid), i64::from(want_gid))?;
    }
    close(sv[0])?;
    close(sv[1])?;

    // Autobind on connect (stream) and sendto (dgram) with SO_PASSCRED.
    let (sa, sa_len) = SockaddrUn::abstract_name(b"m9-c2-passcred-srv");
    let srv = socket(SOCK_STREAM)?;
    eq("bind passcred srv", bind(srv, &sa, sa_len), 0)?;
    eq("listen passcred srv", listen(srv, 4), 0)?;
    let cli = socket(SOCK_STREAM)?;
    set_passcred(cli, 1)?;
    eq("connect passcred cli", connect(cli, &sa, sa_len), 0)?;
    let mut got_sa = SockaddrUn::unnamed();
    let mut got_len = core::mem::size_of::<SockaddrUn>() as i32;
    eq(
        "getsockname passcred cli",
        sys(
            SYS_GETSOCKNAME,
            [cli as u64, &mut got_sa as *mut SockaddrUn as u64, &mut got_len as *mut i32 as u64, 0, 0, 0],
        ),
        0,
    )?;
    eq("passcred connect autobind len 8", i64::from(got_len), 8)?;
    eq("passcred connect leading NUL", i64::from(got_sa.sun_path[0]), 0)?;
    close(cli)?;
    close(srv)?;

    let (dsa, dsa_len) = SockaddrUn::abstract_name(b"m9-c2-passcred-dg");
    let dsrv = socket(SOCK_DGRAM)?;
    eq("bind passcred dsrv", bind(dsrv, &dsa, dsa_len), 0)?;
    let dcli = socket(SOCK_DGRAM)?;
    set_passcred(dcli, 1)?;
    eq(
        "sendto passcred dcli",
        sys(SYS_SENDTO, [dcli as u64, b"hi".as_ptr() as u64, 2, 0, &dsa as *const SockaddrUn as u64, dsa_len]),
        2,
    )?;
    got_sa = SockaddrUn::unnamed();
    got_len = core::mem::size_of::<SockaddrUn>() as i32;
    eq(
        "getsockname passcred dcli",
        sys(
            SYS_GETSOCKNAME,
            [dcli as u64, &mut got_sa as *mut SockaddrUn as u64, &mut got_len as *mut i32 as u64, 0, 0, 0],
        ),
        0,
    )?;
    eq("passcred dgram autobind len 8", i64::from(got_len), 8)?;
    close(dcli)?;
    close(dsrv)?;
    Ok(())
}

/// C2: with `RLIMIT_NOFILE` lowered to 8 and one descriptor per message,
/// root's tenth send succeeds via the capability exemption. After closing
/// those queued rights, a forked child at the same real uid drops
/// `CAP_SYS_RESOURCE` and `CAP_SYS_ADMIN` from effective and permitted sets:
/// sends 1..=9 succeed and the tenth returns `-ETOOMANYREFS`.
fn check_c2_inflight_cap_etoomanyrefs() -> R {
    check_inflight_sends(1)?;

    // The root control closed its sockets before fork, releasing all queued
    // rights charged to uid 0 so the child starts with no in-flight fds.
    let pid = ok("fork inflight cap", sys(SYS_FORK, [0; 6]))? as i32;
    if pid == 0 {
        let res = (|| -> R {
            const SYS_CAPGET: u64 = 125;
            const SYS_CAPSET: u64 = 126;
            const CAP_SYS_ADMIN: u32 = 21;
            const CAP_SYS_RESOURCE: u32 = 24;
            #[repr(C)]
            struct CapHeader {
                version: u32,
                pid: i32,
            }
            #[repr(C)]
            #[derive(Clone, Copy, Default)]
            struct CapData {
                effective: u32,
                permitted: u32,
                inheritable: u32,
            }
            let mut header = CapHeader { version: 0x2008_0522, pid: 0 };
            let mut data = [CapData::default(); 2];
            eq(
                "capget inflight child",
                sys(SYS_CAPGET, [&mut header as *mut CapHeader as u64, data.as_mut_ptr() as u64, 0, 0, 0, 0]),
                0,
            )?;
            let exemptions = (1 << CAP_SYS_RESOURCE) | (1 << CAP_SYS_ADMIN);
            data[0].effective &= !exemptions;
            data[0].permitted &= !exemptions;
            eq(
                "capset drop inflight exemptions",
                sys(SYS_CAPSET, [&header as *const CapHeader as u64, data.as_ptr() as u64, 0, 0, 0, 0]),
                0,
            )?;
            check_inflight_sends(ETOOMANYREFS)
        })();
        if let Err(Fail { what, got }) = res {
            say!("FAIL scm_rights_inflight_cap_etoomanyrefs child: {what} (got {got})");
            exit_group(1);
        }
        exit_group(0);
    }
    let mut status = 0i32;
    eq(
        "wait4 inflight child",
        sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]),
        i64::from(pid),
    )?;
    eq("inflight child exit 0", i64::from(status), 0)
}

fn check_inflight_sends(tenth_result: i64) -> R {
    let mut orig = Rlimit64 { rlim_cur: 0, rlim_max: 0 };
    eq("prlimit64 get NOFILE", sys(SYS_PRLIMIT64, [0, RLIMIT_NOFILE, 0, &mut orig as *mut Rlimit64 as u64, 0, 0]), 0)?;
    let sv = socketpair(SOCK_DGRAM)?;
    let p = pipe_nb()?;

    let low = Rlimit64 { rlim_cur: 8, rlim_max: orig.rlim_max };
    eq("prlimit64 set NOFILE=8", sys(SYS_PRLIMIT64, [0, RLIMIT_NOFILE, &low as *const Rlimit64 as u64, 0, 0, 0]), 0)?;

    let res = (|| -> R {
        for _ in 0..9 {
            eq("send under/at cap (1..=9)", send_rights(sv[0], b"x", &[p[1]]), 1)?;
        }
        let what = if tenth_result == 1 { "root 10th send succeeds" } else { "10th send -> ETOOMANYREFS" };
        eq(what, send_rights(sv[0], b"x", &[p[1]]), tenth_result)?;
        Ok(())
    })();

    let restored = sys(SYS_PRLIMIT64, [0, RLIMIT_NOFILE, &orig as *const Rlimit64 as u64, 0, 0, 0]);
    for fd in [sv[1], sv[0], p[0], p[1]] {
        close(fd)?;
    }
    res?;
    eq("prlimit64 restore NOFILE", restored, 0)
}

/// C2: unreachable in-flight cycle holding a pipe's write end is collected
/// (positive control keeps one socket open -> EAGAIN; closing it collects the
/// cycle -> EOF). Run in two rounds by `test_net.py` under section 15's leak rule.
fn check_c2_unreachable_cycle() -> R {
    let a = socketpair(SOCK_STREAM)?;
    let b = socketpair(SOCK_STREAM)?;
    let p = pipe_nb()?;

    eq("send b[1]+p[1] into a[1]", send_rights(a[0], b"1", &[b[1], p[1]]), 1)?;
    eq("send a[1] into b[1]", send_rights(b[0], b"2", &[a[1]]), 1)?;

    for fd in [a[0], b[0], p[1], a[1]] {
        close(fd)?;
    }
    let mut buf = [0u8; 8];
    // Positive control: b[1] is still open -> cycle is reachable -> no EOF.
    eq("reachable cycle -> EAGAIN", sys(SYS_READ, [p[0] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), EAGAIN)?;
    // Closing b[1] makes the cycle unreachable -> collector breaks it -> pipe sees EOF.
    close(b[1])?;
    eq("collected cycle -> EOF", sys(SYS_READ, [p[0] as u64, buf.as_mut_ptr() as u64, 8, 0, 0, 0]), 0)?;
    close(p[0])?;
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: c_int, argv: *const *const u8) -> c_int {
    // SAFETY: `argc`/`argv` come from the musl startup entry point.
    let (args, n) = unsafe { common::args(argc, argv) };
    if n < 2 {
        say!("{USAGE}");
        return USAGE_EXIT;
    }
    match args[1] {
        b"c1" => run_checks(&[
            ("socketpair_stream_dgram_seqpacket", &check_socketpair_stream_dgram_seqpacket),
            ("path_tmp_ext4_and_stale", &check_path_tmp_ext4_and_stale),
            ("abstract_and_autobind", &check_abstract_and_autobind),
            ("unlink_while_bound", &check_unlink_while_bound),
            ("shutdown_eof_dgram_errors_and_fork_peercred", &check_shutdown_eof_dgram_errors_and_fork_peercred),
            ("zero_length_reset_and_explicit_destination", &check_zero_length_reset_and_explicit_destination),
            ("unconnected_stream_shutdown_has_no_sigpipe", &check_unconnected_stream_shutdown_has_no_sigpipe),
            ("pre_connect_shutdown_and_dgram_send_order", &check_pre_connect_shutdown_and_dgram_send_order),
            ("dgram_reset_on_send_and_late_peer_bind", &check_dgram_reset_on_send_and_late_peer_bind),
            ("connected_recv_source_address", &check_connected_recv_source_address),
        ]),
        b"c1-blocked" => run_c1_blocked(),
        b"c2" => run_checks(&[
            ("scm_rights_across_fork", &check_c2_rights_across_fork),
            ("scm_rights_cloexec_and_truncation", &check_c2_cloexec_and_truncation),
            ("scm_credentials_passcred_and_autobind", &check_c2_credentials_passcred_and_autobind),
            ("scm_rights_inflight_cap_etoomanyrefs", &check_c2_inflight_cap_etoomanyrefs),
        ]),
        b"c2-cycle" => run_checks(&[("scm_rights_unreachable_cycle", &check_c2_unreachable_cycle)]),
        _ => {
            say!("{USAGE}");
            USAGE_EXIT
        }
    }
}
