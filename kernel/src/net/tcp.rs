//! TCP over IPv4 and IPv6 (M9 C4, #481): `Proto::Tcp`'s socket calls
//! through lumen-net (ARCHITECTURE section 7, "TCP over smoltcp", and
//! section 8, "Signals and sockets").
//!
//! lumen-net owns every connection's state (the smoltcp socket, the LISTEN
//! pool, pending errors, shutdown flags, orphans and TIME-WAIT); this module
//! turns socket calls into its operations and supplies what a stack cannot:
//! buffer preparation outside `NetStack::inner`, user copies through a stack
//! chunk of at most [`CHUNK`] bytes under the socket's Lock 0 I/O lock, the
//! blocking waits (`block_on`, with no socket lock held), errno mapping and
//! `SIGPIPE`.

use super::inet::{InetSocket, Proto, address, deadline, endpoint, net_errno, prepared};
use super::sock::{RecvDone, RecvIo, SendIo, ShutdownHow, SockOps, block_on};
use super::stack::{NetStack, now};
use crate::linux::errno;
use crate::sync::SpinLock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use lumen_net::{
    BindReq, ConnectPrep, Duration, IpEndpoint, NetError, NetOpt, OptQuery, PrepFor, Preps, Readiness, TcpCongestion,
    clamp_backlog, prepare_tcp,
};
use lumen_sockabi::{
    Family, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, OptVal, SockAddr, SockOpt, normalize_tcp_linger2,
    normalize_tcp_window_clamp,
};

/// Largest stream chunk copied per stack-lock hold (section 7: "a kernel
/// buffer of at most 4 KiB on the caller's stack, a chunk per hold").
pub const CHUNK: usize = 4096;

/// TCP-only options stored outside `InetOpts` so non-TCP sockets do not
/// carry TCP fields (`TCP_QUICKACK` defaults to `true` per Linux,
/// `TCP_USER_TIMEOUT` and `TCP_WINDOW_CLAMP` default to `0`;
/// `TCP_CONGESTION` defaults to `none`, matching smoltcp NoControl).
/// A set congestion name is stored and reported only, not enforced.
/// TCP_LINGER2 lives in the stack so orphan cleanup retains the policy.
#[derive(Clone, Copy)]
struct TcpOpts {
    quickack: bool,
    user_timeout: u32,
    window_clamp: u32,
    congestion: TcpCongestion,
}

/// Per-TCP-socket state owned by `Proto::Tcp`.
pub struct TcpState {
    opts: SpinLock<TcpOpts>,
}

impl TcpState {
    pub const fn new() -> Self {
        Self {
            opts: SpinLock::new(TcpOpts {
                quickack: true,
                user_timeout: 0,
                window_clamp: 0,
                congestion: TcpCongestion::NoControl,
            }),
        }
    }

    pub(super) fn clone_state(&self) -> Self {
        Self { opts: SpinLock::new(*self.opts.lock()) }
    }
}

/// `socket(AF_INET or AF_INET6, SOCK_STREAM, 0 or IPPROTO_TCP)`: only
/// Lumen's state is made; the smoltcp socket comes at `connect` or `listen`.
pub fn create(family: Family) -> Result<Arc<dyn SockOps>, u32> {
    let socket: Arc<dyn SockOps> = InetSocket::new(family, Proto::tcp())?;
    Ok(socket)
}

fn readiness(socket: &InetSocket) -> Readiness {
    socket.query(|s, id| s.readiness(id))
}

fn wait_ready(socket: &InetSocket, deadline: Option<u64>, mut ready: impl FnMut(Readiness) -> bool) -> Result<(), u32> {
    block_on(socket, deadline, || ready(readiness(socket)))
}

/// `SIGPIPE` to the calling thread (Linux `sk_stream_error`'s
/// `send_sig(SIGPIPE, current, 0)`), when the caller is a Linux thread.
fn raise_sigpipe() {
    if crate::linux::process::try_current_thread().is_some() {
        crate::linux::pipe::deliver_sigpipe();
    }
}

pub(super) fn bind(socket: &InetSocket, addr: &SockAddr) -> Result<(), u32> {
    let ep = endpoint(socket.family(), addr)?;
    let (reuse_addr, reuse_port) = {
        let opts = socket.opts().lock();
        (opts.reuse_addr, opts.reuse_port)
    };
    let req = BindReq { addr: Some(ep.addr), port: ep.port, reuse_addr, reuse_port };
    socket.with(|s, id| s.bind(id, req, Preps::None, now())).map_err(net_errno)
}

/// `listen`: the backlog clamped as `__sys_listen`, the LISTEN pool on
/// every covered set prepared outside the stack lock and installed
/// before this returns. A relisten prepares with the sizes the first
/// listen fixed (`listener_sizes`).
pub(super) fn listen(socket: &InetSocket, backlog: i32) -> Result<(), u32> {
    let backlog = clamp_backlog(backlog);
    let budget = NetStack::get().budget();
    let wanted = socket.buffer_sizes();
    prepared(
        socket,
        |s, id| {
            if s.remote_endpoint(id).is_some() {
                return Err(NetError::Inval);
            }
            let sizes = s.listener_sizes(id).unwrap_or(wanted);
            Ok((s.preps_needed(id, PrepFor::Listen(backlog)), sizes))
        },
        |&sizes| prepare_tcp(budget, sizes),
        |s, id, _, &sizes, preps| s.listen(id, backlog, sizes, preps, now()),
    )
    .map_err(net_errno)
}

/// `accept`: the oldest queued connection as a new socket of the
/// listener's family and inherited `InetOpts`, with its peer's name; an
/// empty queue is `-EAGAIN` or a wait that ends when one is queued or the
/// socket stops listening (`-EINVAL`, as `inet_csk_wait_for_connect`).
pub(super) fn accept(
    socket: &InetSocket,
    state: &TcpState,
    nonblock: bool,
) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
    let (child, peer) = accept_inet(socket, state, nonblock)?;
    let child: Arc<dyn SockOps> = child;
    Ok((child, Some(peer)))
}

/// `connect`: starts the handshake with a buffer prepared outside the
/// lock; a non-blocking call returns `-EINPROGRESS` (or `-EALREADY`
/// while one is in progress), a blocking one waits for the outcome.
/// Once completed, the first call returns 0 and later ones `-EISCONN`
/// (lumen-net's `__inet_stream_connect` states). An interrupted wait
/// returns and leaves the handshake running.
pub(super) fn connect(socket: &InetSocket, addr: &SockAddr, nonblock: bool) -> Result<(), u32> {
    let remote = endpoint(socket.family(), addr)?;
    match start_connect(socket, remote) {
        Ok(()) => Ok(()),
        Err(e @ (NetError::InProgress | NetError::Already)) if nonblock => Err(net_errno(e)),
        Err(NetError::InProgress | NetError::Already) => wait_connected(socket, remote),
        Err(e) => Err(net_errno(e)),
    }
}

/// `connect(AF_UNSPEC)` as Linux's `tcp_disconnect` (`net/ipv4/tcp.c:3270-3404`):
/// a listener stops listening and aborts queued children while keeping its bind;
/// an active socket in `tcp_need_reset` (or with unsent data) sends a RST via a
/// preallocated `RstOrphan` and sets `ECONNRESET`; `SYN_SENT` sets `ECONNRESET`
/// without a RST; `TIME_WAIT`, `CLOSE`, and clean `CLOSING`/`LAST_ACK` send no
/// RST and keep any pending error. Holds `recv_lock` then `send_lock` (as Linux
/// holds `lock_sock`, `net/ipv4/af_inet.c:628-643`) so a concurrent `recv`
/// cannot sit between peek and `consume` when the TCP slot is retired.
pub(super) fn disconnect(socket: &InetSocket, state: &TcpState) -> Result<(), u32> {
    let _recv = socket.recv_lock.lock();
    let _send = socket.send_lock.lock();
    socket.with(|s, id| s.disconnect(id, now())).map_err(net_errno)?;
    state.opts.lock().window_clamp = 0;
    Ok(())
}

/// Stream send: chunks copied from user memory under `send_lock` and
/// queued one stack-lock hold each. A blocking send waits for space
/// (with `send_lock` released) until every byte is queued; bytes
/// already queued are returned instead of a later error or signal.
/// `-EPIPE` raises `SIGPIPE` once after releasing locks unless `MSG_NOSIGNAL`.
pub(super) fn send(socket: &InetSocket, io: &mut SendIo<'_>) -> Result<usize, u32> {
    let total = io.iov.total_len();
    let dl = deadline(socket.opts().lock().sndtimeo);
    let mut chunk = [0u8; CHUNK];
    let mut sent = 0;
    let mut guard = Some(socket.send_lock.lock());
    let outcome = loop {
        let want = (total - sent).min(CHUNK);
        let got = match io.iov.copy_from_user(sent, &mut chunk[..want]) {
            Ok(n) => n,
            Err(e) => {
                // Linux tcp_sendmsg_locked reports pending sk_err or
                // EPIPE + SIGPIPE before a user-copy EFAULT.
                if sent == 0 {
                    match socket.with(|s, id| s.send(id, &[], None, Preps::None, now())) {
                        Err(NetError::Pipe) => break Err(errno::EPIPE),
                        Err(err) if err != NetError::WouldBlock => break Err(net_errno(err)),
                        _ => {}
                    }
                }
                break Err(e);
            }
        };
        let partial = sent > 0;
        let queued = socket.with(|s, id| {
            // After bytes were queued, a pending error stays for the
            // next call (tcp_sendmsg_locked returns what it copied).
            if partial && s.readiness(id).error {
                return None;
            }
            Some(s.send(id, &chunk[..got], None, Preps::None, now()))
        });
        let Some(queued) = queued else {
            break Ok(());
        };
        match queued {
            Ok(n) => {
                sent += n;
                if sent >= total {
                    break Ok(());
                }
            }
            Err(NetError::WouldBlock) if io.nonblock => break Err(errno::EAGAIN),
            Err(NetError::WouldBlock) => {
                drop(guard.take());
                // Writable (a third of the buffer free, as Linux's
                // sk_stream_write_space wakes), closed, write-shut,
                // hangup, or a pending error: each lets send progress.
                let waited = wait_ready(socket, dl, |r| r.writable || r.error || r.hup);
                guard = Some(socket.send_lock.lock());
                if let Err(e) = waited {
                    break Err(e);
                }
            }
            Err(NetError::Pipe) => break Err(errno::EPIPE),
            Err(e) => break Err(net_errno(e)),
        }
    };
    drop(guard);
    if sent > 0 {
        return Ok(sent);
    }
    match outcome {
        Ok(()) => Ok(0),
        Err(errno::EPIPE) => {
            if io.flags & MSG_NOSIGNAL == 0 {
                raise_sigpipe();
            }
            Err(errno::EPIPE)
        }
        Err(e) => Err(e),
    }
}

/// Stream receive: peeks a chunk under the stack lock, copies it out
/// under `recv_lock` only, and consumes what was copied. Reads on while
/// data is queued (`MSG_WAITALL`: until the caller's buffer is filled);
/// `MSG_PEEK` returns at most one chunk; `MSG_TRUNC` discards instead of
/// copying. Queued data comes before a pending error, which a call that
/// already copied bytes leaves for the next one (`tcp_recvmsg_locked`).
pub(super) fn recv(socket: &InetSocket, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
    let total = io.iov.total_len();
    let dl = deadline(socket.opts().lock().rcvtimeo);
    let peek = io.flags & MSG_PEEK != 0;
    let waitall = io.flags & MSG_WAITALL != 0 && !peek;
    let discard = io.flags & MSG_TRUNC != 0;
    let mut chunk = [0u8; CHUNK];
    let mut copied = 0;
    let mut guard = Some(socket.recv_lock.lock());
    let outcome = loop {
        if copied > 0 && copied == total {
            break Ok(());
        }
        let want = (total - copied).min(CHUNK);
        let partial = copied > 0;
        let got = socket.with(|s, id| {
            // Linux v6.12 net/ipv4/tcp.c:2626-2669 (tcp_recvmsg_locked)
            // drains queued bytes before reporting a pending sk_err; leave
            // the error for the next call only once the receive queue is empty.
            if partial && s.tcp_recv_queue(id) == 0 && s.readiness(id).error {
                return None;
            }
            Some(s.recv(id, &mut chunk[..want], true))
        });
        let Some(got) = got else {
            break Ok(());
        };
        match got {
            Ok(r) if r.copied == 0 => break Ok(()),
            Ok(r) => {
                let moved = if discard { r.copied } else { io.iov.copy_to_user_partial(copied, &chunk[..r.copied]) };
                #[cfg(feature = "ktest")]
                ktest_support::maybe_pause_before_consume();
                if !peek && moved > 0 {
                    // `recv_lock` serializes readers and `disconnect` on this
                    // socket, so the peeked ticket cannot go stale; failure
                    // would deliver already-copied bytes a second time.
                    let consumed = socket.with(|s, id| s.consume(id, r.ticket.prefix(moved)));
                    debug_assert!(consumed.is_ok(), "TCP consume failed under recv_lock: {consumed:?}");
                }
                copied += moved;
                if moved < r.copied {
                    break if copied == 0 { Err(errno::EFAULT) } else { Ok(()) };
                }
                if peek {
                    break Ok(());
                }
            }
            Err(NetError::WouldBlock) if partial && !waitall => break Ok(()),
            Err(NetError::WouldBlock) if io.nonblock => break Err(errno::EAGAIN),
            Err(NetError::WouldBlock) => {
                drop(guard.take());
                // Exactly the states in which the retried receive stops
                // blocking: data, the peer's FIN, read shutdown or Closed
                // (readable), a pending error, or no connection (hup).
                let waited = wait_ready(socket, dl, |r| r.readable || r.error || r.hup);
                guard = Some(socket.recv_lock.lock());
                if let Err(e) = waited {
                    break Err(e);
                }
            }
            Err(e) => break Err(net_errno(e)),
        }
    };
    drop(guard);
    let bytes = match outcome {
        _ if copied > 0 => copied,
        Ok(()) => 0,
        Err(e) => return Err(e),
    };
    Ok(RecvDone { datagram: None, bytes, msg_flags: 0, from: None, rights: Vec::new(), creds: None })
}

pub(super) fn shutdown(socket: &InetSocket, state: &TcpState, how: ShutdownHow) -> Result<(), u32> {
    let disconnected = socket.with(|s, id| s.shutdown(id, super::inet::shut(how), now())).map_err(net_errno)?;
    if disconnected {
        // inet_shutdown calls tcp_disconnect for LISTEN + read shutdown and
        // SYN-SENT: reset window_clamp, but preserve linger2 and other options.
        state.opts.lock().window_clamp = 0;
    }
    Ok(())
}

/// The bound or connected local name, read live; an unbound socket is
/// the family's unspecified address, port 0 (`inet_getname`).
pub(super) fn local_name(socket: &InetSocket) -> Result<SockAddr, u32> {
    super::inet::local_name(socket)
}

/// The peer's name, read live; none is `-ENOTCONN`.
pub(super) fn peer_name(socket: &InetSocket) -> Result<SockAddr, u32> {
    super::inet::peer_name(socket)
}

fn in_range(value: i32, range: core::ops::RangeInclusive<i32>) -> Result<i32, u32> {
    range.contains(&value).then_some(value).ok_or(errno::EINVAL)
}

/// TCP socket options: `IPPROTO_TCP` options per Linux v6.12 `net/ipv4/tcp.c`
/// (`do_tcp_setsockopt`): `TCP_NODELAY`, `TCP_CORK`, `TCP_MAXSEG` (0 or
/// 88..=32767), `TCP_KEEPIDLE`/`TCP_KEEPINTVL` (1..=32767), `TCP_KEEPCNT`
/// (1..=127), `TCP_LINGER2` (`< 0` -> `-1`, `0` -> 60 s default, clamped to
/// 120 s), `TCP_WINDOW_CLAMP` (`0` only when closed, else `>= 1152`),
/// `TCP_QUICKACK`, `TCP_USER_TIMEOUT` (`>= 0`), and stored `TCP_CONGESTION`,
/// plus shared inet options (including TCP-capped `SO_RCVLOWAT` per `tcp_set_rcvlowat`, `SO_LINGER`,
/// and `SO_KEEPALIVE`) via `set_common_opt`.
pub(super) fn set_opt(socket: &InetSocket, state: &TcpState, opt: SockOpt, val: &OptVal) -> Result<(), u32> {
    let int = || val.as_int().ok_or(errno::EINVAL);
    let net_opt = match opt {
        SockOpt::TcpCongestion => {
            let OptVal::TcpCongestion(selection) = val else { return Err(errno::EINVAL) };
            state.opts.lock().congestion = *selection;
            return Ok(());
        }
        SockOpt::TcpNoDelay => NetOpt::NoDelay(int()? != 0),
        SockOpt::TcpCork => NetOpt::Cork(int()? != 0),
        // Linux v6.12 net/ipv4/tcp.c (`do_tcp_setsockopt`, `TCP_MAXSEG`):
        // 0 removes the user clamp; otherwise 88..=32767, else -EINVAL.
        SockOpt::TcpMaxSeg => {
            let value = int()?;
            let seg = if value == 0 { 0 } else { in_range(value, 88..=32767)? };
            NetOpt::MaxSeg(u16::try_from(seg).map_err(|_| errno::EINVAL)?)
        }
        // Linux v6.12 net/ipv4/tcp.c (`do_tcp_setsockopt`, keepalive ranges).
        SockOpt::TcpKeepIdle => NetOpt::KeepIdle(Duration::from_secs(in_range(int()?, 1..=32767)? as u64)),
        SockOpt::TcpKeepIntvl => NetOpt::KeepIntvl(Duration::from_secs(in_range(int()?, 1..=32767)? as u64)),
        SockOpt::TcpKeepCnt => NetOpt::KeepCnt(in_range(int()?, 1..=127)? as u32),
        // Linux v6.12 net/ipv4/tcp.c (`do_tcp_setsockopt`, `TCP_LINGER2`):
        // <0 -> -1, >120 clamps to 120, 0 selects fin_timeout (60 s).
        SockOpt::TcpLinger2 => NetOpt::Linger2(normalize_tcp_linger2(int()?)),
        // Linux v6.12 net/ipv4/tcp.c (`tcp_set_window_clamp`): 0 requires
        // TCP_CLOSE; non-zero clamps up to SOCK_MIN_RCVBUF / 2 (1152). Stored;
        // no effect on smoltcp's advertised receive window.
        SockOpt::TcpWindowClamp => {
            let value = int()?;
            // The closed check and store take different locks; harmless while the clamp is stored only.
            let is_closed = socket.query(|s, id| s.tcp_is_closed(id));
            let clamped = normalize_tcp_window_clamp(value, is_closed).map_err(|e| e.to_errno())?;
            state.opts.lock().window_clamp = clamped;
            return Ok(());
        }
        // Linux v6.12 net/ipv4/tcp.c (`do_tcp_setsockopt`, `TCP_QUICKACK`): stored; no effect.
        SockOpt::TcpQuickAck => {
            state.opts.lock().quickack = int()? != 0;
            return Ok(());
        }
        // Linux v6.12 net/ipv4/tcp.c (`do_tcp_setsockopt`, `TCP_USER_TIMEOUT`): `< 0` -> -EINVAL.
        SockOpt::TcpUserTimeout => {
            let value = u32::try_from(int()?).map_err(|_| errno::EINVAL)?;
            state.opts.lock().user_timeout = value;
            return Ok(());
        }
        _ => return socket.set_common_opt(opt, val).unwrap_or(Err(errno::ENOPROTOOPT)),
    };
    socket.with(|s, id| s.set_opt(id, net_opt, now())).map_err(net_errno)
}

/// TCP socket options: `IPPROTO_TCP` options (`TCP_NODELAY`, `TCP_CORK`,
/// `TCP_MAXSEG`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `TCP_LINGER2`,
/// `TCP_WINDOW_CLAMP`, `TCP_QUICKACK`, `TCP_USER_TIMEOUT`, `TCP_CONGESTION`),
/// `SO_ACCEPTCONN` (1 while listening), and shared inet options (including `SO_LINGER`,
/// `SO_KEEPALIVE`, `SO_ERROR`, `SO_REUSEADDR`, `SO_REUSEPORT`,
/// `SO_SNDBUF`/`SO_RCVBUF`, timeouts) via `get_common_opt`.
pub(super) fn get_opt(socket: &InetSocket, state: &TcpState, opt: SockOpt) -> Result<OptVal, u32> {
    let query = match opt {
        SockOpt::TcpCongestion => return Ok(OptVal::TcpCongestion(state.opts.lock().congestion)),
        SockOpt::TcpInfo => {
            return socket
                .query(|s, id| s.tcp_info(id))
                .map(|info| OptVal::TcpInfo(lumen_sockabi::encode_tcp_info(info)))
                .map_err(net_errno);
        }
        SockOpt::AcceptConn => return Ok(OptVal::Int(i32::from(socket.query(|s, id| s.listener_sizes(id).is_some())))),
        SockOpt::TcpNoDelay => Some(OptQuery::NoDelay),
        SockOpt::TcpCork => Some(OptQuery::Cork),
        SockOpt::TcpMaxSeg => Some(OptQuery::MaxSeg),
        SockOpt::TcpKeepIdle => Some(OptQuery::KeepIdle),
        SockOpt::TcpKeepIntvl => Some(OptQuery::KeepIntvl),
        SockOpt::TcpKeepCnt => Some(OptQuery::KeepCnt),
        SockOpt::TcpLinger2 => Some(OptQuery::Linger2),
        SockOpt::TcpWindowClamp => return Ok(OptVal::Int(state.opts.lock().window_clamp as i32)),
        SockOpt::TcpQuickAck => return Ok(OptVal::Int(i32::from(state.opts.lock().quickack))),
        SockOpt::TcpUserTimeout => return Ok(OptVal::Int(state.opts.lock().user_timeout as i32)),
        _ => None,
    };
    if let Some(query) = query {
        return socket.query(|s, id| s.get_opt(id, query)).map_err(net_errno).and_then(|v| match v {
            NetOpt::NoDelay(b) | NetOpt::Cork(b) => Ok(OptVal::Int(i32::from(b))),
            NetOpt::MaxSeg(m) => Ok(OptVal::Int(i32::from(m))),
            NetOpt::KeepIdle(d) | NetOpt::KeepIntvl(d) => Ok(OptVal::Int(d.secs() as i32)),
            NetOpt::KeepCnt(c) => Ok(OptVal::Int(c as i32)),
            NetOpt::Linger2(v) => Ok(OptVal::Int(v)),
            _ => {
                log::error!(target: "net", "unexpected NetOpt for {query:?}: {v:?}");
                debug_assert!(false, "unexpected NetOpt for {query:?}: {v:?}");
                Err(errno::EIO)
            }
        });
    }
    socket.get_common_opt(opt).unwrap_or(Err(errno::ENOPROTOOPT))
}

/// Queued unread receive bytes (`SIOCINQ` / `FIONREAD`, Linux v6.12
/// `net/ipv4/tcp.c` `tcp_ioctl`): a listening socket returns `-EINVAL`, and
/// any other TCP socket returns its queued receive bytes (`0` when empty or
/// unconnected).
///
/// Read shutdown preserves the unread byte count until drained or closed.
pub(super) fn fionread(socket: &InetSocket) -> Result<usize, u32> {
    socket.query(|s, id| if s.listener_sizes(id).is_some() { Err(errno::EINVAL) } else { Ok(s.tcp_recv_queue(id)) })
}

/// One connect attempt: prepares the transport outside the stack lock when
/// one is needed, and re-checks the need in the hold that connects.
fn start_connect(socket: &InetSocket, remote: IpEndpoint) -> Result<(), NetError> {
    let budget = NetStack::get().budget();
    let sizes = socket.buffer_sizes();
    prepared(
        socket,
        |s, id| {
            if s.listener_sizes(id).is_some() {
                return Err(NetError::IsConn);
            }
            Ok((s.preps_needed(id, PrepFor::Connect(remote)), ()))
        },
        |()| prepare_tcp(budget, sizes),
        |s, id, needed, (), preps| {
            let prep = (needed > 0).then(|| preps.next().map(ConnectPrep::Tcp)).flatten();
            s.connect(id, remote, prep, now())
        },
    )
}

/// A blocking connect's wait. The predicate is the retried connect itself
/// (lumen-net answers `Already` while the handshake runs), taken without
/// notifying inside the wait; the change is notified after it.
fn wait_connected(socket: &InetSocket, remote: IpEndpoint) -> Result<(), u32> {
    let net = NetStack::get();
    let id = socket.id();
    let dl = deadline(socket.opts().lock().sndtimeo);
    let mut outcome = None;
    let waited = block_on(socket, dl, || {
        match net.with(|s| match s.connect(id, remote, None, now()) {
            // Another caller disconnected the socket (e.g. AF_UNSPEC) or took
            // a failure, leaving no transport: consume any pending error first
            // (Linux v6.12 net/ipv4/af_inet.c:690-706, `__inet_stream_connect`
            // -> `sock_error(sk)` or `-ECONNABORTED`).
            Err(NetError::NoBufs) => Err(s.take_error(id).unwrap_or(NetError::ConnAborted)),
            other => other,
        }) {
            Err(NetError::Already) => false,
            other => {
                outcome = Some(other);
                true
            }
        }
    });
    if outcome.is_some() {
        socket.notify();
        net.kick();
    }
    if let Err(e) = waited {
        // Linux v6.12 net/ipv4/af_inet.c:690-706 (__inet_stream_connect):
        // SO_SNDTIMEO expiry returns -EINPROGRESS while the handshake runs on.
        return Err(if e == errno::EAGAIN { errno::EINPROGRESS } else { e });
    }
    match outcome {
        None | Some(Ok(())) => Ok(()),
        // Another waiter on this socket saw the completion first; Linux
        // returns 0 to every thread waiting in SS_CONNECTING.
        Some(Err(NetError::IsConn)) => Ok(()),
        Some(Err(e)) => Err(net_errno(e)),
    }
}

/// `accept`'s work, returning the child as an `InetSocket`.
fn accept_inet(socket: &InetSocket, state: &TcpState, nonblock: bool) -> Result<(Arc<InetSocket>, SockAddr), u32> {
    let family = socket.family();
    let dl = deadline(socket.opts().lock().rcvtimeo);
    loop {
        let taken = socket.with(|s, id| s.accept(id).map(|(child, peer)| (child, peer, s.listener_sizes(id))));
        match taken {
            Ok((child, peer, sizes)) => {
                // Copy all of the listener's InetOpts and TcpState fields (including
                // window_clamp, quickack, user_timeout and TCP_CONGESTION) after accept
                // returns, not before a blocking wait. Deviation: Linux copies at the
                // handshake (`sk_clone_lock` -> `sock_copy`; `rsk_window_clamp` for the
                // clamp), so listener changes between handshake and accept reach the
                // child here. `SO_PASSCRED` lives on `struct socket` (`SOCK_PASSCRED`,
                // sock.c:1212), so `do_accept`/`inet_accept` makes a fresh socket
                // without inheriting it (unlike `unix_accept`); `SO_NO_CHECK` lives on
                // `struct sock` and stays inherited via `opts.echoed`.
                let mut opts = *socket.opts().lock();
                opts.passcred = false;
                if let Some(fixed) = sizes {
                    opts.sizes = fixed;
                }
                let tcp_state = state.clone_state();
                // Registered outside the stack lock, as from_id_with_opts requires.
                let child = InetSocket::from_id_with_opts(child, family, Proto::Tcp(tcp_state), opts);
                return Ok((child, address(family, peer)));
            }
            // accept succeeds when a listener has a queued child (`readable`)
            // and fails once a former listener stops listening (shutdown,
            // disconnect, or close sets `hup` on a non-listener).
            Err(NetError::WouldBlock) if !nonblock => wait_ready(socket, dl, |r| r.readable || r.hup)?,
            Err(e) => return Err(net_errno(e)),
        }
    }
}

/// Ktest helpers over real loopback connections (also `syscall::poll`'s
/// TCP rows). User buffers come from the calling test process.
#[cfg(feature = "ktest")]
pub(crate) mod ktest_support {
    use super::*;
    use crate::linux::process::KtestThread;
    use crate::net::sock::{UserIovec, UserSpan};
    use crate::user::{copy_from_user, copy_to_user};
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
    use core::sync::atomic::{AtomicBool, Ordering};

    static PEEK_ARMED: AtomicBool = AtomicBool::new(false);
    static PEEK_PAUSED: AtomicBool = AtomicBool::new(false);
    static PEEK_RESUME: AtomicBool = AtomicBool::new(false);

    pub(super) fn maybe_pause_before_consume() {
        if PEEK_ARMED.swap(false, Ordering::AcqRel) {
            PEEK_PAUSED.store(true, Ordering::Release);
            while !PEEK_RESUME.load(Ordering::Acquire) {
                crate::time::sleep(1_000_000);
            }
        }
    }

    pub fn arm_peek_pause() {
        PEEK_PAUSED.store(false, Ordering::Release);
        PEEK_RESUME.store(false, Ordering::Release);
        PEEK_ARMED.store(true, Ordering::Release);
    }

    pub fn wait_peek_paused() {
        while !PEEK_PAUSED.load(Ordering::Acquire) {
            crate::time::sleep(1_000_000);
        }
    }

    pub fn release_peek_pause() {
        PEEK_RESUME.store(true, Ordering::Release);
    }

    pub fn tcp(v6: bool) -> Result<Arc<InetSocket>, &'static str> {
        let family = if v6 { Family::Inet6 } else { Family::Inet };
        InetSocket::new(family, Proto::tcp()).map_err(|_| "open a TCP socket")
    }
    pub fn loopback(v6: bool, port: u16) -> SockAddr {
        if v6 {
            SockAddr::Inet6 { addr: Ipv6Addr::LOCALHOST, port, flowinfo: 0, scope_id: 0 }
        } else {
            SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        }
    }
    pub fn port_of(addr: &SockAddr) -> u16 {
        match addr {
            SockAddr::Inet(a) => a.port(),
            SockAddr::Inet6 { port, .. } => *port,
            SockAddr::Unix(_) => 0,
        }
    }
    /// A listener on the loopback address, an ephemeral port, and its name.
    pub fn listener(v6: bool, backlog: i32) -> Result<(Arc<InetSocket>, SockAddr), &'static str> {
        let sock = tcp(v6)?;
        sock.bind(&loopback(v6, 0)).map_err(|_| "bind the listener")?;
        sock.listen(backlog).map_err(|_| "listen")?;
        let name = sock.local_name().map_err(|_| "the listener's name")?;
        Ok((sock, name))
    }
    pub(super) fn accept_raw(listener: &InetSocket, nonblock: bool) -> Result<(Arc<InetSocket>, SockAddr), u32> {
        let Proto::Tcp(state) = listener.proto() else {
            panic!("ktest accept_raw requires Proto::Tcp");
        };
        accept_inet(listener, state, nonblock)
    }
    pub fn accept(listener: &InetSocket) -> Result<(Arc<InetSocket>, SockAddr), &'static str> {
        accept_raw(listener, false).map_err(|_| "accept")
    }
    /// A client connected by a blocking connect, and its accepted peer.
    pub fn connected(
        listener: &InetSocket,
        addr: &SockAddr,
        v6: bool,
    ) -> Result<(Arc<InetSocket>, Arc<InetSocket>), &'static str> {
        let client = tcp(v6)?;
        client.connect(addr, false).map_err(|_| "connect")?;
        let (server, _) = accept(listener)?;
        Ok((client, server))
    }
    pub fn readiness(sock: &InetSocket) -> Readiness {
        super::readiness(sock)
    }
    /// Waits for a confirmed readiness effect; nothing here is timed.
    pub fn wait(sock: &InetSocket, ready: impl FnMut(Readiness) -> bool) -> Result<(), &'static str> {
        wait_ready(sock, None, ready).map_err(|_| "socket wait interrupted")
    }
    pub fn send_spans(sock: &InetSocket, spans: &[UserSpan], flags: u32, nonblock: bool) -> Result<usize, u32> {
        let mut io = SendIo {
            under_pipe_lock: false,
            iov: UserIovec::new(spans),
            to: None,
            named: false,
            rights: Vec::new(),
            creds: None,
            flags,
            nonblock,
        };
        sock.send(&mut io)
    }
    pub fn send(sock: &InetSocket, va: u64, data: &[u8], flags: u32) -> Result<usize, u32> {
        copy_to_user(va, data).map_err(|_| errno::EFAULT)?;
        send_spans(sock, &[UserSpan { base: va, len: data.len() }], flags, false)
    }
    /// `len` bytes sent from one user page at `va`, repeated.
    pub fn send_repeated(sock: &InetSocket, va: u64, len: usize) -> Result<usize, u32> {
        let spans: Vec<UserSpan> =
            (0..len.div_ceil(4096)).map(|i| UserSpan { base: va, len: (len - i * 4096).min(4096) }).collect();
        send_spans(sock, &spans, 0, false)
    }
    pub fn recv(sock: &InetSocket, va: u64, out: &mut [u8], flags: u32, nonblock: bool) -> Result<usize, u32> {
        let spans = [UserSpan { base: va, len: out.len() }];
        let mut io = RecvIo { iov: UserIovec::new(&spans), flags, nonblock };
        let n = sock.recv(&mut io)?.bytes;
        let shown = n.min(out.len());
        copy_from_user(&mut out[..shown], va).map_err(|_| errno::EFAULT)?;
        Ok(n)
    }
    pub fn linger_zero(sock: &InetSocket) -> Result<(), &'static str> {
        sock.set_opt(SockOpt::Linger, &OptVal::Linger(lumen_sockabi::Linger { onoff: 1, linger: 0 }))
            .map_err(|_| "SO_LINGER")
    }
    pub fn so_error(sock: &InetSocket) -> Result<i32, &'static str> {
        match sock.get_opt(SockOpt::Error) {
            Ok(OptVal::Int(e)) => Ok(e),
            _ => Err("SO_ERROR"),
        }
    }
    /// Until `thread` is seen blocked while subscribed to `sock`'s poll
    /// head (its wait); an error if it returned instead.
    pub fn blocked_on<R>(thread: &KtestThread<R>, sock: &InetSocket) -> Result<(), &'static str> {
        loop {
            if thread.finished() {
                return Err("the waiter returned without blocking");
            }
            if thread.blocked() && sock.poll_subscribers() != 0 {
                return Ok(());
            }
            crate::time::sleep(1_000_000);
        }
    }
}

crate::ktest!(
    fn tcp_echo_names_and_dual_stack_through_sockops() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            for v6 in [false, true] {
                let (l, addr) = listener(v6, 4)?;
                let (c, s) = connected(&l, &addr, v6)?;
                kassert_eq!(c.peer_name(), Ok(addr));
                kassert_eq!(s.local_name(), Ok(addr));
                kassert_eq!(s.peer_name(), c.local_name());
                // 8000 bytes take two chunks; MSG_WAITALL gathers both.
                let data: Vec<u8> = (0..8000u32).map(|i| (i * 7 + u32::from(v6)) as u8).collect();
                kassert_eq!(send(&c, base, &data, 0), Ok(8000));
                let mut got = alloc::vec![0u8; 8000];
                kassert_eq!(recv(&s, base + 8192, &mut got, MSG_WAITALL, false), Ok(8000));
                kassert!(got == data);
                // MSG_PEEK leaves the bytes for the next read.
                kassert_eq!(send(&s, base, b"peek", 0), Ok(4));
                let mut four = [0u8; 4];
                kassert_eq!(recv(&c, base + 8192, &mut four, MSG_PEEK, false), Ok(4));
                kassert_eq!(&four, b"peek");
                four = [0; 4];
                kassert_eq!(recv(&c, base + 8192, &mut four, 0, true), Ok(4));
                kassert_eq!(&four, b"peek");
                kassert_eq!(recv(&c, base + 8192, &mut four, 0, true), Err(errno::EAGAIN));
                linger_zero(&c)?;
            }
            // A dual-stack `::` listener takes both families and names an
            // IPv4 peer v4-mapped.
            let wild = tcp(true)?;
            let any = SockAddr::Inet6 { addr: core::net::Ipv6Addr::UNSPECIFIED, port: 0, flowinfo: 0, scope_id: 0 };
            kassert_eq!(wild.bind(&any), Ok(()));
            kassert_eq!(wild.listen(1), Ok(()));
            let port = port_of(&wild.local_name().map_err(|_| "wildcard name")?);
            let c4 = tcp(false)?;
            kassert_eq!(c4.connect(&loopback(false, port), false), Ok(()));
            let (s4, peer4) = accept(&wild)?;
            let client4 = port_of(&c4.local_name().map_err(|_| "v4 client name")?);
            let mapped = SockAddr::Inet6 {
                addr: core::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
                port: client4,
                flowinfo: 0,
                scope_id: 0,
            };
            kassert_eq!(peer4, mapped);
            kassert_eq!(s4.peer_name(), Ok(mapped));
            let c6 = tcp(true)?;
            kassert_eq!(c6.connect(&loopback(true, port), false), Ok(()));
            let (_s6, peer6) = accept(&wild)?;
            kassert_eq!(peer6, c6.local_name().map_err(|_| "v6 client name")?);
            linger_zero(&c4)?;
            linger_zero(&c6)?;
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_connect_states_and_refusal_follow_linux() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            // backlog 0 queues one connection; the first fills the queue, so
            // the second's SYN is dropped and it stays in SYN-SENT.
            let (l, addr) = listener(false, 0)?;
            let first = tcp(false)?;
            kassert_eq!(first.connect(&addr, false), Ok(()));
            let second = tcp(false)?;
            kassert_eq!(second.connect(&addr, true), Err(errno::EINPROGRESS));
            kassert_eq!(second.connect(&addr, true), Err(errno::EALREADY));
            kassert_eq!(readiness(&second), Readiness::default());
            let (_first_child, _) = accept(&l)?;
            wait(&second, |r| r.writable || r.error)?;
            kassert_eq!(so_error(&second), Ok(0));
            kassert_eq!(second.connect(&addr, true), Ok(()));
            kassert_eq!(second.connect(&addr, true), Err(errno::EISCONN));
            kassert_eq!(second.connect(&addr, false), Err(errno::EISCONN));
            let (_second_child, _) = accept(&l)?;

            // A closed port refuses: non-blocking through SO_ERROR (taken
            // once), blocking directly; the refused socket connects afresh.
            let closed = tcp(false)?;
            kassert_eq!(closed.bind(&loopback(false, 0)), Ok(()));
            let refused = closed.local_name().map_err(|_| "closed port")?;
            drop(closed);
            let nb = tcp(false)?;
            kassert_eq!(nb.connect(&refused, true), Err(errno::EINPROGRESS));
            wait(&nb, |r| r.error)?;
            let r = readiness(&nb);
            kassert!(r.writable && r.hup);
            kassert_eq!(so_error(&nb), Ok(errno::ECONNREFUSED as i32));
            kassert_eq!(so_error(&nb), Ok(0));
            kassert!(!readiness(&nb).error);
            let blocking = tcp(false)?;
            kassert_eq!(blocking.connect(&refused, false), Err(errno::ECONNREFUSED));
            kassert_eq!(blocking.connect(&addr, false), Ok(()));
            let (_third_child, _) = accept(&l)?;
            // Unconnected sends are EPIPE (sk_stream_wait_connect), receives ENOTCONN (even 0-byte).
            let fresh = tcp(false)?;
            kassert_eq!(send(&fresh, process::KTEST_USER_VA, b"x", MSG_NOSIGNAL), Err(errno::EPIPE));
            kassert_eq!(recv(&fresh, process::KTEST_USER_VA, &mut [0; 1], 0, false), Err(errno::ENOTCONN));
            kassert_eq!(recv(&fresh, process::KTEST_USER_VA, &mut [], 0, false), Err(errno::ENOTCONN));
            kassert_eq!(fresh.peer_name(), Err(errno::ENOTCONN));
            kassert_eq!(fresh.shutdown(ShutdownHow::Write), Err(errno::ENOTCONN));
            linger_zero(&first)?;
            linger_zero(&second)?;
            linger_zero(&blocking)?;
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_blocked_waits_wake_on_every_unblocking_event() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let thread_va = base + 2 * 4096;
            const BIG: usize = 256 * 1024;

            // accept: a connection arrives; the listener shuts down; disconnects; closes.
            let (l, addr) = listener(false, 1)?;
            let t = process::spawn_test_thread({
                let l = l.clone();
                move |_| accept_raw(&l, false).map(|(_, peer)| peer)
            })?;
            blocked_on(&t, &l)?;
            let c = tcp(false)?;
            kassert_eq!(c.connect(&addr, true), Err(errno::EINPROGRESS));
            kassert_eq!(t.join()?.ok(), Some(c.local_name().map_err(|_| "client name")?));
            let t = process::spawn_test_thread({
                let l = l.clone();
                move |_| accept_raw(&l, false).map(|_| ())
            })?;
            blocked_on(&t, &l)?;
            kassert_eq!(l.shutdown(ShutdownHow::Read), Ok(()));
            kassert_eq!(t.join()?, Err(errno::EINVAL));
            linger_zero(&c)?;
            drop((c, l));
            let (l_disc, _) = listener(false, 1)?;
            let t = process::spawn_test_thread({
                let l_disc = l_disc.clone();
                move |_| accept_raw(&l_disc, false).map(|_| ())
            })?;
            blocked_on(&t, &l_disc)?;
            kassert_eq!(l_disc.disconnect(), Ok(()));
            kassert_eq!(t.join()?, Err(errno::EINVAL));
            drop(l_disc);
            let (l2, _) = listener(false, 1)?;
            let t = process::spawn_test_thread({
                let l2 = l2.clone();
                move |_| accept_raw(&l2, false).map(|_| ())
            })?;
            blocked_on(&t, &l2)?;
            l2.release();
            kassert_eq!(t.join()?, Err(errno::EINVAL));
            drop(l2);

            // connect: completion once the queue frees; refusal once the
            // listener closes; disconnect wakes with ECONNRESET (consuming it).
            for case in 0..3 {
                let (l, addr) = listener(false, 0)?;
                let first = tcp(false)?;
                kassert_eq!(first.connect(&addr, false), Ok(()));
                let second = tcp(false)?;
                let t = process::spawn_test_thread({
                    let (second, addr) = (second.clone(), addr);
                    move |_| second.connect(&addr, false)
                })?;
                blocked_on(&t, &second)?;
                match case {
                    0 => {
                        let (_child, _) = accept(&l)?;
                        kassert_eq!(t.join()?, Ok(()));
                        kassert_eq!(second.connect(&addr, true), Err(errno::EISCONN));
                        let (_child2, _) = accept(&l)?;
                        linger_zero(&second)?;
                    }
                    1 => {
                        drop(l);
                        kassert_eq!(t.join()?, Err(errno::ECONNREFUSED));
                    }
                    _ => {
                        kassert_eq!(second.disconnect(), Ok(()));
                        kassert_eq!(t.join()?, Err(errno::ECONNRESET));
                        kassert_eq!(so_error(&second), Ok(0));
                    }
                }
                linger_zero(&first)?;
            }

            // recv: data, the peer's FIN, a reset, this socket's SHUT_RD, and disconnect.
            let (l, addr) = listener(false, 4)?;
            for event in 0..5 {
                let (c, s) = connected(&l, &addr, false)?;
                let t = process::spawn_test_thread({
                    let s = s.clone();
                    move |_| {
                        let mut out = [0u8; 16];
                        recv(&s, thread_va + 4096, &mut out, 0, false).map(|n| (n, out))
                    }
                })?;
                blocked_on(&t, &s)?;
                match event {
                    0 => {
                        kassert_eq!(send(&c, base, b"hello", 0), Ok(5));
                        let (n, out) = t.join()?.map_err(|_| "recv after data")?;
                        kassert_eq!(&out[..n], b"hello");
                    }
                    1 => {
                        kassert_eq!(c.shutdown(ShutdownHow::Write), Ok(()));
                        kassert_eq!(t.join()?.map(|(n, _)| n), Ok(0));
                    }
                    2 => {
                        linger_zero(&c)?;
                        drop(c);
                        kassert_eq!(t.join()?.map(|(n, _)| n), Err(errno::ECONNRESET));
                        // After the error is taken: EOF, and EPIPE on send.
                        kassert_eq!(recv(&s, base, &mut [0; 4], 0, false), Ok(0));
                        kassert_eq!(send(&s, base, b"x", MSG_NOSIGNAL), Err(errno::EPIPE));
                        continue;
                    }
                    3 => {
                        kassert_eq!(s.shutdown(ShutdownHow::Read), Ok(()));
                        kassert_eq!(t.join()?.map(|(n, _)| n), Ok(0));
                    }
                    _ => {
                        kassert_eq!(s.disconnect(), Ok(()));
                        kassert_eq!(t.join()?.map(|(n, _)| n), Err(errno::ECONNRESET));
                    }
                }
                linger_zero(&c)?;
                drop((c, s));
            }

            // send: space freed by the reader, a reset, and SHUT_WR (no SIGPIPE on partial send).
            use lumen_signal::{Blocked, SigSet, Signal};
            for event in 0..3 {
                let (c, s) = connected(&l, &addr, false)?;
                let t = process::spawn_test_thread({
                    let c = c.clone();
                    move |_| {
                        process::set_current_blocked(Blocked::new(SigSet::of(&[Signal::PIPE])));
                        let res = send_repeated(&c, thread_va, BIG);
                        (res, process::current_pending().0 & Signal::PIPE.bit() != 0)
                    }
                })?;
                blocked_on(&t, &c)?;
                match event {
                    0 => {
                        let mut drained = 0;
                        let mut page = [0u8; 4096];
                        while drained < BIG {
                            drained += recv(&s, base + 4096, &mut page, 0, false).map_err(|_| "drain")?;
                        }
                        let (res, pending) = t.join()?;
                        kassert_eq!(res, Ok(BIG));
                        kassert!(!pending);
                    }
                    1 => {
                        linger_zero(&s)?;
                        drop(s);
                        let (res, pending) = t.join()?;
                        let n = res.map_err(|_| "partial send before the reset")?;
                        kassert!(n > 0 && n < BIG);
                        kassert!(!pending);
                        // The reset stays pending past the partial send.
                        kassert_eq!(send(&c, base, b"x", MSG_NOSIGNAL), Err(errno::ECONNRESET));
                        kassert_eq!(send(&c, base, b"x", MSG_NOSIGNAL), Err(errno::EPIPE));
                        kassert_eq!(recv(&c, base, &mut [0; 4], 0, false), Ok(0));
                        continue;
                    }
                    _ => {
                        kassert_eq!(c.shutdown(ShutdownHow::Write), Ok(()));
                        let (res, pending) = t.join()?;
                        let n = res.map_err(|_| "partial send before SHUT_WR")?;
                        kassert!(n > 0 && n < BIG);
                        kassert!(!pending); // partial send before SHUT_WR must not raise SIGPIPE
                        kassert_eq!(send(&c, base, b"x", MSG_NOSIGNAL), Err(errno::EPIPE));
                    }
                }
                linger_zero(&s)?;
                drop((c, s));
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_epipe_raises_sigpipe_unless_msg_nosignal() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        use lumen_signal::{Blocked, SigSet, Signal};
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let thread_va = process::KTEST_USER_VA + 2 * 4096;
            let (l, addr) = listener(false, 2)?;
            // A write-shut stream, then a stream whose peer reset (its
            // error already taken by recv).
            let (shut, _shut_peer) = connected(&l, &addr, false)?;
            kassert_eq!(shut.shutdown(ShutdownHow::Write), Ok(()));
            let (gone, gone_peer) = connected(&l, &addr, false)?;
            linger_zero(&gone_peer)?;
            drop(gone_peer);
            kassert_eq!(recv(&gone, process::KTEST_USER_VA, &mut [0; 4], 0, false), Err(errno::ECONNRESET));
            for sock in [shut, gone] {
                for (flags, raised) in [(0, true), (MSG_NOSIGNAL, false)] {
                    let t = process::spawn_test_thread({
                        let sock = sock.clone();
                        move |_| {
                            process::set_current_blocked(Blocked::new(SigSet::of(&[Signal::PIPE])));
                            let sent = send(&sock, thread_va, b"x", flags);
                            (sent, process::current_pending().0 & Signal::PIPE.bit() != 0)
                        }
                    })?;
                    let (sent, pending) = t.join()?;
                    kassert_eq!(sent, Err(errno::EPIPE));
                    kassert_eq!(pending, raised);
                }
            }
            // Positive control: a successful send raises nothing.
            let (ok, _ok_peer) = connected(&l, &addr, false)?;
            let t = process::spawn_test_thread(move |_| {
                process::set_current_blocked(Blocked::new(SigSet::of(&[Signal::PIPE])));
                (send(&ok, thread_va, b"x", 0), process::current_pending().0 & Signal::PIPE.bit() != 0)
            })?;
            let (sent, pending) = t.join()?;
            kassert_eq!(sent, Ok(1));
            kassert!(!pending);
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_backlog_seven_queues_eight_and_unread_close_resets() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            // A burst of LISTEN_POOL_MAX connects against a backlog of 7.
            let (l, addr) = listener(false, 7)?;
            let mut clients = Vec::new();
            for _ in 0..lumen_net::LISTEN_POOL_MAX {
                let c = tcp(false)?;
                kassert_eq!(c.connect(&addr, true), Err(errno::EINPROGRESS));
                clients.push(c);
            }
            // Every handshake completes before any accept: 8 queued.
            for c in &clients {
                wait(c, |r| r.writable || r.error)?;
                kassert_eq!(so_error(c), Ok(0));
            }
            let mut children = Vec::new();
            for _ in 0..clients.len() {
                children.push(accept(&l)?);
            }
            kassert!(!readiness(&l).readable);
            for c in &clients {
                let name = c.local_name().map_err(|_| "client name")?;
                kassert_eq!(children.iter().filter(|(_, peer)| *peer == name).count(), 1);
            }
            // Closing with unread data resets the peer; SO_LINGER 0 too.
            for (i, linger) in [(0, false), (1, true)] {
                let name = clients[i].local_name().map_err(|_| "client name")?;
                let at = children.iter().position(|(_, peer)| *peer == name).ok_or("child of client")?;
                let (child, _) = children.remove(at);
                if linger {
                    linger_zero(&child)?;
                } else {
                    kassert_eq!(send(&clients[i], base, b"unread", 0), Ok(6));
                    wait(&child, |r| r.readable)?;
                }
                drop(child);
                kassert_eq!(recv(&clients[i], base + 4096, &mut [0; 8], 0, false), Err(errno::ECONNRESET));
            }
            for (child, _) in &children {
                linger_zero(child)?;
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_recv_drains_multi_chunk_queue_before_reset_error() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let (l, addr) = listener(false, 1)?;
            let (c, s) = connected(&l, &addr, false)?;
            // Send > CHUNK (8000 bytes), confirm all 8000 bytes are queued,
            // then reset the peer so `readiness.error` is set before recv starts.
            let payload: Vec<u8> = (0..8000u32).map(|i| ((i * 13 + 5) & 0xff) as u8).collect();
            kassert_eq!(send(&c, base, &payload, 0), Ok(payload.len()));
            while s.query(|st, id| st.tcp_recv_queue(id)) < payload.len() {
                crate::time::sleep(1_000_000);
            }
            linger_zero(&c)?;
            drop(c);
            wait(&s, |r| r.error)?;
            // Linux tcp_recvmsg_locked drains the entire receive queue before
            // surfacing ECONNRESET on the next call and EOF after that.
            let mut got = alloc::vec![0u8; payload.len()];
            kassert_eq!(recv(&s, base + 8192, &mut got, 0, false), Ok(payload.len()));
            kassert!(got == payload);
            kassert_eq!(recv(&s, base + 8192, &mut [0; 16], 0, false), Err(errno::ECONNRESET));
            kassert_eq!(recv(&s, base + 8192, &mut [0; 16], 0, false), Ok(0));
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_msg_waitall_blocks_between_chunks_until_filled() {
        use crate::linux::process;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let rx_va = base + 2 * 4096;
            let (l, addr) = listener(false, 1)?;
            let (c, s) = connected(&l, &addr, false)?;
            let payload: Vec<u8> = (0..6000u32).map(|i| ((i % 251) + 1) as u8).collect();
            let zeros = alloc::vec![0u8; payload.len()];
            copy_to_user(rx_va, &zeros).map_err(|_| "zero rx buffer")?;

            let t = process::spawn_test_thread({
                let s = s.clone();
                move |_| {
                    let mut out = alloc::vec![0u8; 6000];
                    recv(&s, rx_va, &mut out, MSG_WAITALL, false).map(|n| (n, out))
                }
            })?;
            blocked_on(&t, &s)?;

            // Send the first 2000 bytes, confirm the waiter copied them into
            // user memory and re-blocked for the remaining 4000 bytes.
            kassert_eq!(send(&c, base, &payload[..2000], 0), Ok(2000));
            let mut sentinel = [0u8; 1];
            loop {
                copy_from_user(&mut sentinel, rx_va + 1999).map_err(|_| "peek sentinel")?;
                if sentinel[0] == payload[1999] {
                    break;
                }
                crate::time::sleep(1_000_000);
            }
            blocked_on(&t, &s)?;

            kassert_eq!(send(&c, base, &payload[2000..], 0), Ok(4000));
            let (n, out) = t.join()?.map_err(|_| "MSG_WAITALL join")?;
            kassert_eq!(n, payload.len());
            kassert!(out == payload);
            linger_zero(&c)?;
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_options_roundtrip_acceptconn_and_child_inheritance() {
        use crate::kassert_eq;
        use crate::linux::process;
        use core::time::Duration as StdDuration;
        use ktest_support::*;
        use lumen_sockabi::Timeout;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let l = tcp(false)?;
            kassert_eq!(l.get_opt(SockOpt::AcceptConn), Ok(OptVal::Int(0)));
            kassert_eq!(l.get_opt(SockOpt::ReuseAddr), Ok(OptVal::Int(0)));
            kassert_eq!(l.get_opt(SockOpt::ReusePort), Ok(OptVal::Int(0)));
            kassert_eq!(l.set_opt(SockOpt::ReuseAddr, &OptVal::Int(1)), Ok(()));
            kassert_eq!(l.set_opt(SockOpt::ReusePort, &OptVal::Int(1)), Ok(()));
            kassert_eq!(
                l.set_opt(SockOpt::RcvTimeo, &OptVal::Timeout(Timeout::from_duration(StdDuration::from_secs(5)))),
                Ok(())
            );
            kassert_eq!(l.get_opt(SockOpt::ReuseAddr), Ok(OptVal::Int(1)));
            kassert_eq!(l.get_opt(SockOpt::ReusePort), Ok(OptVal::Int(1)));

            kassert_eq!(l.bind(&loopback(false, 0)), Ok(()));
            kassert_eq!(l.listen(1), Ok(()));
            kassert_eq!(l.get_opt(SockOpt::AcceptConn), Ok(OptVal::Int(1)));
            let addr = l.local_name().map_err(|_| "listener name")?;

            // Block a waiter in accept, then mutate listener options while it
            // sleeps: the child must inherit the post-accept InetOpts.
            let t = process::spawn_test_thread({
                let l = l.clone();
                move |_| accept_raw(&l, false).map(|(child, _)| child)
            })?;
            blocked_on(&t, &l)?;
            kassert_eq!(l.set_opt(SockOpt::ReuseAddr, &OptVal::Int(0)), Ok(()));
            kassert_eq!(l.set_opt(SockOpt::DontRoute, &OptVal::Int(1)), Ok(()));
            kassert_eq!(l.set_opt(SockOpt::TcpQuickAck, &OptVal::Int(0)), Ok(()));
            kassert_eq!(l.set_opt(SockOpt::TcpUserTimeout, &OptVal::Int(2500)), Ok(()));

            let c = tcp(false)?;
            kassert_eq!(c.connect(&addr, false), Ok(()));
            let child = t.join()?.map_err(|_| "accept child")?;
            kassert_eq!(child.get_opt(SockOpt::ReuseAddr), Ok(OptVal::Int(0)));
            kassert_eq!(child.get_opt(SockOpt::ReusePort), Ok(OptVal::Int(1)));
            kassert_eq!(child.get_opt(SockOpt::DontRoute), Ok(OptVal::Int(1)));
            kassert_eq!(child.get_opt(SockOpt::TcpQuickAck), Ok(OptVal::Int(0)));
            kassert_eq!(child.get_opt(SockOpt::TcpUserTimeout), Ok(OptVal::Int(2500)));
            kassert_eq!(
                child.get_opt(SockOpt::RcvTimeo),
                Ok(OptVal::Timeout(Timeout::from_duration(StdDuration::from_secs(5))))
            );
            kassert_eq!(child.get_opt(SockOpt::AcceptConn), Ok(OptVal::Int(0)));

            // Disconnecting the listener clears SO_ACCEPTCONN and keeps its bind.
            kassert_eq!(l.disconnect(), Ok(()));
            kassert_eq!(l.get_opt(SockOpt::AcceptConn), Ok(OptVal::Int(0)));
            kassert_eq!(l.local_name(), Ok(addr));
            kassert_eq!(l.listen(1), Ok(()));
            kassert_eq!(l.get_opt(SockOpt::AcceptConn), Ok(OptVal::Int(1)));
            linger_zero(&c)?;
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_disconnect_racing_recv_never_panics() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let rx_va = base + 2 * 4096;
            let (l, addr) = listener(false, 1)?;
            let (c, s) = connected(&l, &addr, false)?;
            kassert_eq!(send(&c, base, b"race-bytes", 0), Ok(10));
            while s.query(|st, id| st.tcp_recv_queue(id)) < 10 {
                crate::time::sleep(1_000_000);
            }

            // Pause the reader between peek+copy and consume (while it holds
            // recv_lock), then run disconnect from another thread. Disconnect
            // must wait on recv_lock instead of retiring the slot mid-recv.
            arm_peek_pause();
            let reader = process::spawn_test_thread({
                let s = s.clone();
                move |_| {
                    let mut out = [0u8; 10];
                    recv(&s, rx_va, &mut out, 0, false).map(|n| (n, out))
                }
            })?;
            wait_peek_paused();

            let disconnector = process::spawn_test_thread({
                let s = s.clone();
                move |_| s.disconnect()
            })?;
            loop {
                kassert!(!disconnector.finished());
                if disconnector.blocked() {
                    break;
                }
                crate::time::sleep(1_000_000);
            }
            release_peek_pause();

            let (n, out) = reader.join()?.map_err(|_| "reader returned error")?;
            kassert_eq!(n, 10);
            kassert_eq!(&out, b"race-bytes");
            kassert_eq!(disconnector.join()?, Ok(()));
            kassert_eq!(recv(&s, rx_va, &mut [0; 8], 0, false), Err(errno::ECONNRESET));
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_keepalive_bounds_and_short_optlen_match_linux() {
        use crate::linux::process;
        use crate::net::sock::ktest_support::{neg, syscall};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        use linux_raw_sys::{general, net};

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            for v6 in [false, true] {
                let (l, addr) = listener(v6, 2)?;
                let (c, s) = connected(&l, &addr, v6)?;
                for sock in [&c, &s] {
                    // Linux v6.12 defaults: 7200 / 75 / 9.
                    kassert_eq!(sock.get_opt(SockOpt::TcpKeepIdle), Ok(OptVal::Int(7200)));
                    kassert_eq!(sock.get_opt(SockOpt::TcpKeepIntvl), Ok(OptVal::Int(75)));
                    kassert_eq!(sock.get_opt(SockOpt::TcpKeepCnt), Ok(OptVal::Int(9)));

                    for (opt, max) in
                        [(SockOpt::TcpKeepIdle, 32767), (SockOpt::TcpKeepIntvl, 32767), (SockOpt::TcpKeepCnt, 127)]
                    {
                        for bad in [i32::MIN, -5, -1, 0, max + 1, i32::MAX] {
                            kassert_eq!(sock.set_opt(opt, &OptVal::Int(bad)), Err(errno::EINVAL));
                        }
                        for good in [1, max] {
                            kassert_eq!(sock.set_opt(opt, &OptVal::Int(good)), Ok(()));
                            kassert_eq!(sock.get_opt(opt), Ok(OptVal::Int(good)));
                        }
                    }
                }
                linger_zero(&c)?;
                drop((c, s));

                // Listener inheritance: options updated on the listener propagate to newly accepted sockets.
                kassert_eq!(l.set_opt(SockOpt::TcpKeepIdle, &OptVal::Int(42)), Ok(()));
                kassert_eq!(l.set_opt(SockOpt::TcpKeepIntvl, &OptVal::Int(11)), Ok(()));
                kassert_eq!(l.set_opt(SockOpt::TcpKeepCnt, &OptVal::Int(4)), Ok(()));
                let (c2, s2) = connected(&l, &addr, v6)?;
                kassert_eq!(s2.get_opt(SockOpt::TcpKeepIdle), Ok(OptVal::Int(42)));
                kassert_eq!(s2.get_opt(SockOpt::TcpKeepIntvl), Ok(OptVal::Int(11)));
                kassert_eq!(s2.get_opt(SockOpt::TcpKeepCnt), Ok(OptVal::Int(4)));
                // Client keeps its own defaults (no leakage across sockets).
                kassert_eq!(c2.get_opt(SockOpt::TcpKeepIdle), Ok(OptVal::Int(7200)));
                kassert_eq!(c2.get_opt(SockOpt::TcpKeepIntvl), Ok(OptVal::Int(75)));
                kassert_eq!(c2.get_opt(SockOpt::TcpKeepCnt), Ok(OptVal::Int(9)));
                linger_zero(&c2)?;
            }

            // Syscall ABI check: optlen < sizeof(int) returns -EINVAL on setsockopt,
            // negative optlen returns -EINVAL on getsockopt, and valid roundtrip works.
            let fd = syscall(general::__NR_socket, [u64::from(net::AF_INET), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!((fd as i64) >= 0);
            let val_va = process::KTEST_USER_VA;
            let len_va = process::KTEST_USER_VA + 64;
            let level = u64::from(net::IPPROTO_TCP as u32);
            for (opt, good) in [
                (net::TCP_KEEPIDLE, 32767i32),
                (net::TCP_KEEPINTVL, 32767i32),
                (net::TCP_KEEPCNT, 127i32),
                (net::TCP_LINGER2, 30),
                (net::TCP_WINDOW_CLAMP, 4096),
            ] {
                copy_to_user(val_va, &good.to_le_bytes()).map_err(|_| "write optval")?;
                for short_len in [0u64, 1, 2, 3] {
                    kassert_eq!(
                        syscall(general::__NR_setsockopt, [fd, level, u64::from(opt), val_va, short_len, 0]),
                        neg(errno::EINVAL)
                    );
                }
                kassert_eq!(syscall(general::__NR_setsockopt, [fd, level, u64::from(opt), val_va, 4, 0]), 0);
                copy_to_user(len_va, &(-1i32).to_le_bytes()).map_err(|_| "write neg len")?;
                kassert_eq!(
                    syscall(general::__NR_getsockopt, [fd, level, u64::from(opt), val_va, len_va, 0]),
                    neg(errno::EINVAL)
                );
                copy_to_user(val_va, &0i32.to_le_bytes()).map_err(|_| "zero val")?;
                copy_to_user(len_va, &4i32.to_le_bytes()).map_err(|_| "write len")?;
                kassert_eq!(syscall(general::__NR_getsockopt, [fd, level, u64::from(opt), val_va, len_va, 0]), 0);
                let mut got_val = [0u8; 4];
                let mut got_len = [0u8; 4];
                copy_from_user(&mut got_val, val_va).map_err(|_| "read val")?;
                copy_from_user(&mut got_len, len_va).map_err(|_| "read len")?;
                kassert_eq!(i32::from_le_bytes(got_len), 4);
                kassert_eq!(i32::from_le_bytes(got_val), good);
            }
            kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_linger2_and_window_clamp_bounds_and_inheritance() {
        use crate::kassert_eq;
        use crate::linux::process;
        use ktest_support::*;

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let fresh = tcp(false)?;
            // TCP_LINGER2 default (60), negative (-1), 0 -> default (60), 1..=120, >120 -> 120.
            kassert_eq!(fresh.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(60)));
            kassert_eq!(fresh.set_opt(SockOpt::TcpLinger2, &OptVal::Int(-1234)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(-1)));
            kassert_eq!(fresh.set_opt(SockOpt::TcpLinger2, &OptVal::Int(0)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(60)));
            kassert_eq!(fresh.set_opt(SockOpt::TcpLinger2, &OptVal::Int(59)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(59)));
            kassert_eq!(fresh.set_opt(SockOpt::TcpLinger2, &OptVal::Int(121)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(120)));

            // TCP_WINDOW_CLAMP on TCP_CLOSE (fresh): 0 succeeds, < 1152 clamps to 1152.
            kassert_eq!(fresh.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(0)));
            kassert_eq!(fresh.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(0)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(0)));
            kassert_eq!(fresh.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(1)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(1152)));
            kassert_eq!(fresh.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(0)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(0)));

            kassert_eq!(fresh.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(-1)), Ok(()));
            kassert_eq!(fresh.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(-1)));

            // Listening and connected sockets reject TCP_WINDOW_CLAMP == 0 with -EINVAL,
            // clamp non-zero values below min_so_rcvbuf / 2 to min_so_rcvbuf / 2, and
            // inherit both TCP_LINGER2 and TCP_WINDOW_CLAMP across accept().
            let (l, addr) = listener(false, 2)?;
            kassert_eq!(l.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(0)), Err(errno::EINVAL));
            kassert_eq!(l.set_opt(SockOpt::TcpLinger2, &OptVal::Int(30)), Ok(()));
            kassert_eq!(l.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(4096)), Ok(()));

            let (c, s) = connected(&l, &addr, false)?;
            kassert_eq!(s.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(30)));
            kassert_eq!(s.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(4096)));

            kassert_eq!(c.set_opt(SockOpt::RcvBuf, &OptVal::Int(0)), Ok(()));
            let OptVal::Int(min_rcvbuf) = c.get_opt(SockOpt::RcvBuf).map_err(|_| "min rcvbuf")? else {
                return Err("expected Int for SO_RCVBUF");
            };
            kassert_eq!(min_rcvbuf, 2304);
            kassert_eq!(c.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(0)), Err(errno::EINVAL));
            kassert_eq!(c.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(min_rcvbuf / 2 - 1)), Ok(()));
            kassert_eq!(c.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(min_rcvbuf / 2)));

            // After disconnect (back to TCP_CLOSE), TCP_WINDOW_CLAMP == 0 succeeds again.
            kassert_eq!(c.set_opt(SockOpt::TcpLinger2, &OptVal::Int(30)), Ok(()));
            kassert_eq!(c.disconnect(), Ok(()));
            kassert_eq!(c.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(0)));
            kassert_eq!(c.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(30)));
            kassert_eq!(c.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(0)), Ok(()));
            kassert_eq!(c.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(0)));
            linger_zero(&s)?;

            // Write-only listener shutdown preserves options; read shutdown
            // disconnects and resets only TCP_WINDOW_CLAMP.
            kassert_eq!(l.set_opt(SockOpt::TcpWindowClamp, &OptVal::Int(4096)), Ok(()));
            kassert_eq!(l.shutdown(ShutdownHow::Write), Ok(()));
            kassert_eq!(l.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(4096)));
            kassert_eq!(l.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(30)));
            kassert_eq!(l.shutdown(ShutdownHow::Both), Ok(()));
            kassert_eq!(l.get_opt(SockOpt::TcpWindowClamp), Ok(OptVal::Int(0)));
            kassert_eq!(l.get_opt(SockOpt::TcpLinger2), Ok(OptVal::Int(30)));

            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_shutdown_read_preserves_queue_and_unread_close_resets() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            for v6 in [false, true] {
                let (l, addr) = listener(v6, 1)?;
                for drain in [false, true] {
                    let (c, s) = connected(&l, &addr, v6)?;
                    kassert_eq!(send(&c, base, b"queued", 0), Ok(6));
                    wait(&s, |r| r.readable)?;
                    kassert_eq!(s.shutdown(ShutdownHow::Read), Ok(()));
                    kassert_eq!(s.fionread(), Ok(6));
                    kassert!(!readiness(&c).readable);
                    if drain {
                        let mut out = [0; 6];
                        kassert_eq!(recv(&s, base + 4096, &mut out, MSG_PEEK, true), Ok(6));
                        kassert_eq!(&out, b"queued");
                        kassert_eq!(s.fionread(), Ok(6));
                        kassert_eq!(recv(&s, base + 4096, &mut out, 0, true), Ok(6));
                        kassert_eq!(recv(&s, base + 4096, &mut out, 0, true), Ok(0));
                        kassert_eq!(s.fionread(), Ok(0));
                    }
                    drop(s);
                    kassert_eq!(
                        recv(&c, base + 4096, &mut [0], 0, false),
                        if drain { Ok(0) } else { Err(errno::ECONNRESET) }
                    );
                }
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_linger_zero_preserves_inline_data_without_worker() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            for v6 in [false, true] {
                let (l, addr) = listener(v6, 1)?;
                let (c, s) = connected(&l, &addr, v6)?;
                linger_zero(&c)?;
                let paused = super::stack::PausedWorker::worker_only();
                kassert_eq!(send(&c, base, &[0x53; 1000], 0), Ok(1000));
                kassert_eq!(s.fionread(), Ok(0));
                drop(c);
                // Close delivers pending data before issuing RST, even with
                // the worker parked. Ordinary sends do not poll inline.
                kassert_eq!(s.fionread(), Ok(1000));
                drop(paused);
                wait(&s, |r| r.error)?;
                let mut out = [0; 1000];
                kassert_eq!(recv(&s, base + 4096, &mut out, 0, false), Ok(1000));
                kassert!(out == [0x53; 1000]);
                kassert_eq!(recv(&s, base + 4096, &mut out, 0, false), Err(errno::ECONNRESET));
                kassert_eq!(recv(&s, base + 4096, &mut out, 0, false), Ok(0));
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_fin_wait2_receive_and_close_with_linger() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use ktest_support::*;
        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            for v6 in [false, true] {
                for reset in [false, true] {
                    let (l, addr) = listener(v6, 1)?;
                    let (c, s) = connected(&l, &addr, v6)?;
                    if reset {
                        kassert_eq!(c.set_opt(SockOpt::TcpLinger2, &OptVal::Int(-1)), Ok(()));
                    }
                    kassert_eq!(
                        c.set_opt(SockOpt::Linger, &OptVal::Linger(lumen_sockabi::Linger { onoff: 1, linger: 5 })),
                        Ok(())
                    );
                    kassert_eq!(c.shutdown(ShutdownHow::Write), Ok(()));
                    kassert_eq!(recv(&s, base + 4096, &mut [0], 0, false), Ok(0));
                    kassert_eq!(send(&s, base, b"reply", 0), Ok(5));
                    let mut out = [0; 5];
                    kassert_eq!(recv(&c, base + 4096, &mut out, 0, false), Ok(5));
                    kassert_eq!(&out, b"reply");
                    let OptVal::TcpInfo(info) = c.get_opt(SockOpt::TcpInfo).map_err(|_| "TCP_INFO")? else {
                        return Err("TCP_INFO shape");
                    };
                    kassert_eq!(info[0], 5);
                    // A blocking linger implementation would never finish with
                    // the peer still open and the worker parked. No time ceiling.
                    let paused = super::stack::PausedWorker::worker_only();
                    c.release();
                    kassert!(!c.query(|st, id| st.contains(id)));
                    drop(paused);
                    if reset {
                        wait(&s, |r| r.error)?;
                        kassert_eq!(so_error(&s), Ok(errno::EPIPE as i32));
                    }
                }
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn tcp_info_syscall_clamps_length_and_preserves_tail() {
        use crate::linux::process;
        use crate::net::sock::ktest_support::{neg, syscall};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use linux_raw_sys::{general, net};
        process::in_test_process(|_| -> crate::ktest::TestResult {
            let fd = syscall(general::__NR_socket, [u64::from(net::AF_INET), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!((fd as i64) >= 0);
            let base = process::KTEST_USER_VA;
            let len_va = base + 512;
            for len in [0i32, 1, 104, 248, 256, -1] {
                copy_to_user(base, &[0xa5; 256]).map_err(|_| "sentinel")?;
                copy_to_user(len_va, &len.to_le_bytes()).map_err(|_| "optlen")?;
                let result = syscall(
                    general::__NR_getsockopt,
                    [fd, net::IPPROTO_TCP as u64, net::TCP_INFO as u64, base, len_va, 0],
                );
                if len < 0 {
                    kassert_eq!(result, neg(errno::EINVAL));
                    continue;
                }
                kassert_eq!(result, 0);
                let n = (len as usize).min(248);
                let mut out = [0; 256];
                let mut returned = [0; 4];
                copy_from_user(&mut out, base).map_err(|_| "info")?;
                copy_from_user(&mut returned, len_va).map_err(|_| "returned len")?;
                kassert_eq!(i32::from_le_bytes(returned), n as i32);
                if n > 0 {
                    kassert_eq!(out[0], 7);
                }
                kassert!(out[n..].iter().all(|&b| b == 0xa5));
            }
            kassert_eq!(
                syscall(general::__NR_setsockopt, [fd, net::IPPROTO_TCP as u64, net::TCP_INFO as u64, base, 4, 0]),
                neg(errno::ENOPROTOOPT)
            );
            kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn tcp_congestion_syscall_names_lengths_and_inheritance() {
        use crate::linux::process;
        use crate::net::sock::ktest_support::{neg, syscall};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use ktest_support::loopback;
        use linux_raw_sys::{general, net};

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let len_va = base + 64;
            let level = net::IPPROTO_TCP as u64;
            let option = net::TCP_CONGESTION as u64;
            let set = |fd, addr, len| syscall(general::__NR_setsockopt, [fd, level, option, addr, len, 0]);
            let get = |fd, expected: &[u8], len: i32| -> crate::ktest::TestResult {
                copy_to_user(base, &[0xa5; 32]).map_err(|_| "sentinel")?;
                copy_to_user(len_va, &len.to_le_bytes()).map_err(|_| "optlen")?;
                let result = syscall(general::__NR_getsockopt, [fd, level, option, base, len_va, 0]);
                kassert_eq!(result, if len < 0 { neg(errno::EINVAL) } else { 0 });
                let mut out = [0; 32];
                let mut returned = [0; 4];
                copy_from_user(&mut out, base).map_err(|_| "congestion name")?;
                copy_from_user(&mut returned, len_va).map_err(|_| "returned optlen")?;
                let n = if len < 0 { 0 } else { (len as usize).min(16) };
                kassert_eq!(i32::from_le_bytes(returned), if len < 0 { len } else { n as i32 });
                let mut padded = [0; 16];
                padded[..expected.len()].copy_from_slice(expected);
                kassert_eq!(&out[..n], &padded[..n]);
                kassert!(out[n..].iter().all(|&b| b == 0xa5));
                Ok(())
            };
            for v6 in [false, true] {
                let family = if v6 { net::AF_INET6 } else { net::AF_INET };
                let open = |kind| syscall(general::__NR_socket, [family as u64, kind as u64, 0, 0, 0, 0]);
                let fd = open(net::SOCK_STREAM);
                kassert!((fd as i64) >= 0);
                get(fd, b"none", 16)?;
                for name in [&b"reno"[..], b"cubic", b"none"] {
                    copy_to_user(base, name).map_err(|_| "set name")?;
                    kassert_eq!(set(fd, base, name.len() as u64), 0);
                    for len in [-1, 0, 1, 3, 4, 5, 6, 15, 16, 21, 32] {
                        get(fd, name, len)?;
                    }
                }
                copy_to_user(base, b"cubic\0ignored").map_err(|_| "NUL name")?;
                kassert_eq!(set(fd, base, 13), 0);
                for bad in [&b"invalid_ca_cc"[..], b"Reno", b"renoX", b"\0", &[0xff; 32]] {
                    copy_to_user(base, bad).map_err(|_| "bad name")?;
                    kassert_eq!(set(fd, base, bad.len() as u64), neg(errno::ENOENT));
                    get(fd, b"cubic", 16)?;
                }
                kassert_eq!(set(fd, 0, 0), neg(errno::EINVAL));
                kassert_eq!(set(fd, 0, u64::MAX), neg(errno::EINVAL));
                kassert_eq!(set(fd, 0, 1), neg(errno::EFAULT));
                kassert_eq!(set(fd, 0xffff_8000_0000_0000, 5), neg(errno::EFAULT));
                kassert_eq!(set(fd, crate::user::USER_MAX, 5), neg(errno::EFAULT));
                get(fd, b"cubic", 16)?;
                // Zero-byte gets do not dereference optval.
                copy_to_user(len_va, &0i32.to_le_bytes()).map_err(|_| "zero optlen")?;
                kassert_eq!(syscall(general::__NR_getsockopt, [fd, level, option, 0, len_va, 0]), 0);
                // Unsupported protocols reject the option before copying its name.
                let udp = open(net::SOCK_DGRAM);
                kassert!((udp as i64) >= 0);
                kassert_eq!(set(udp, 0, 1), neg(errno::ENOPROTOOPT));
                copy_to_user(len_va, &16i32.to_le_bytes()).map_err(|_| "UDP optlen")?;
                kassert_eq!(
                    syscall(general::__NR_getsockopt, [udp, level, option, base, len_va, 0]),
                    neg(errno::ENOPROTOOPT)
                );
                kassert_eq!(syscall(general::__NR_close, [udp, 0, 0, 0, 0, 0]), 0);

                // A name terminated just before an unmapped page must succeed.
                let pages = syscall(
                    general::__NR_mmap,
                    [
                        0,
                        8192,
                        (general::PROT_READ | general::PROT_WRITE) as u64,
                        (general::MAP_PRIVATE | general::MAP_ANONYMOUS) as u64,
                        u64::MAX,
                        0,
                    ],
                );
                kassert!((pages as i64) > 0);
                kassert_eq!(syscall(general::__NR_munmap, [pages + 4096, 4096, 0, 0, 0, 0]), 0);
                let edge = pages + 4096;
                copy_to_user(edge - 5, b"reno\0").map_err(|_| "edge name")?;
                kassert_eq!(set(fd, edge - 5, i32::MAX as u64), 0);
                get(fd, b"reno", 16)?;
                copy_to_user(edge - 4, b"reno").map_err(|_| "unterminated name")?;
                kassert_eq!(set(fd, edge - 4, 4), 0);
                kassert_eq!(set(fd, edge - 4, 5), neg(errno::EFAULT));
                // Only 15 input bytes may be read, even with huge optlen.
                copy_to_user(edge - 15, &[b'x'; 15]).map_err(|_| "bounded name")?;
                kassert_eq!(set(fd, edge - 15, i32::MAX as u64), neg(errno::ENOENT));
                get(fd, b"reno", 16)?;
                kassert_eq!(syscall(general::__NR_munmap, [pages, 4096, 0, 0, 0, 0]), 0);

                // An unterminated prefix clipped by USER_MAX must fault even
                // when every byte below the boundary is mapped and readable.
                let top_page = crate::user::USER_MAX - 4096;
                kassert_eq!(
                    syscall(
                        general::__NR_mmap,
                        [
                            top_page,
                            4096,
                            (general::PROT_READ | general::PROT_WRITE) as u64,
                            (general::MAP_PRIVATE | general::MAP_ANONYMOUS | general::MAP_FIXED) as u64,
                            u64::MAX,
                            0,
                        ],
                    ),
                    top_page
                );
                copy_to_user(crate::user::USER_MAX - 4, b"reno").map_err(|_| "user boundary name")?;
                kassert_eq!(set(fd, crate::user::USER_MAX - 4, 4), 0);
                kassert_eq!(set(fd, crate::user::USER_MAX - 4, 5), neg(errno::EFAULT));
                get(fd, b"reno", 16)?;
                kassert_eq!(syscall(general::__NR_munmap, [top_page, 4096, 0, 0, 0, 0]), 0);

                // Linux-observable order: set the listener name before connect.
                copy_to_user(base, b"cubic").map_err(|_| "listener name")?;
                kassert_eq!(set(fd, base, 5), 0);
                let mut address = [0; 28];
                let size = loopback(v6, 0).encode(&mut address);
                copy_to_user(base, &address[..size]).map_err(|_| "bind address")?;
                kassert_eq!(syscall(general::__NR_bind, [fd, base, size as u64, 0, 0, 0]), 0);
                kassert_eq!(syscall(general::__NR_listen, [fd, 1, 0, 0, 0, 0]), 0);
                copy_to_user(len_va, &(size as i32).to_le_bytes()).map_err(|_| "address len")?;
                kassert_eq!(syscall(general::__NR_getsockname, [fd, base, len_va, 0, 0, 0]), 0);
                let client = open(net::SOCK_STREAM);
                kassert!((client as i64) >= 0);
                kassert_eq!(syscall(general::__NR_connect, [client, base, size as u64, 0, 0, 0]), 0);
                let child = syscall(general::__NR_accept, [fd, 0, 0, 0, 0, 0]);
                kassert!((child as i64) >= 0);
                get(child, b"cubic", 16)?;
                get(client, b"none", 16)?;
                copy_to_user(base, b"none").map_err(|_| "listener reset")?;
                kassert_eq!(set(fd, base, 4), 0);
                get(child, b"cubic", 16)?;
                copy_to_user(base, b"reno").map_err(|_| "child name")?;
                kassert_eq!(set(child, base, 4), 0);
                get(child, b"reno", 16)?;
                get(fd, b"none", 16)?;
                get(client, b"none", 16)?;
                // Section 7's accept-time deviation: a post-connect listener
                // change is copied with the other TcpState fields at accept.
                copy_to_user(len_va, &(size as i32).to_le_bytes()).map_err(|_| "address len")?;
                kassert_eq!(syscall(general::__NR_getsockname, [fd, base, len_va, 0, 0, 0]), 0);
                let late_client = open(net::SOCK_STREAM);
                kassert!((late_client as i64) >= 0);
                kassert_eq!(syscall(general::__NR_connect, [late_client, base, size as u64, 0, 0, 0]), 0);
                copy_to_user(base, b"cubic").map_err(|_| "post-connect listener name")?;
                kassert_eq!(set(fd, base, 5), 0);
                let late_child = syscall(general::__NR_accept, [fd, 0, 0, 0, 0, 0]);
                kassert!((late_child as i64) >= 0);
                get(late_child, b"cubic", 16)?;
                copy_to_user(base, &[1, 0, 0, 0, 0, 0, 0, 0]).map_err(|_| "linger zero")?;
                for reset in [client, late_client] {
                    kassert_eq!(
                        syscall(
                            general::__NR_setsockopt,
                            [reset, net::SOL_SOCKET as u64, net::SO_LINGER as u64, base, 8, 0]
                        ),
                        0
                    );
                }
                for close in [client, child, late_client, late_child, fd] {
                    kassert_eq!(syscall(general::__NR_close, [close, 0, 0, 0, 0, 0]), 0);
                }
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);
