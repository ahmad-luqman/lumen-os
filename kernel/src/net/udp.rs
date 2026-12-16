//! UDP over IPv4 and IPv6 on smoltcp through lumen-net (M9 C3, #480).
//!
//! Datagram storage is prepared outside `NetStack::inner` using each socket's
//! configured `BufSizes`, datagrams are staged whole outside the stack lock,
//! and every blocking send/receive releases Lock 0 around `block_on` with wait
//! predicates matching the retried stack operation (ARCHITECTURE §7 and §8).

use super::inet::{
    InetSocket, Proto, buffer, disconnect_datagram, endpoint, fionread_datagram, local_name as inet_local, net_errno,
    peer_name as inet_peer, prepared, prepared_datagram, recv_datagram, send_datagram, shutdown as inet_shutdown,
};
use super::sock::{RecvDone, RecvIo, SendIo, ShutdownHow, SockOps};
use super::stack::EthDevice;
use super::stack::{NetStack, now};
use crate::linux::errno;
use alloc::sync::Arc;
use lumen_net::{BindReq, ConnectPrep, IpAddress, IpEndpoint, NetOpt, OptQuery, PrepFor, SockId, Stack};
use lumen_sockabi::abi::MSG_OOB;
use lumen_sockabi::{Family, OptVal, SockAddr, SockOpt};

/// Maximum UDP payload length before rejecting with `-EMSGSIZE` without
/// staging allocation (Linux v6.12 `net/ipv4/udp.c:1081` checks `len > 0xFFFF`;
/// Lumen's `lo` MTU is 65535 so no larger payload can be sent on either family).
const UDP_MAX_STAGE_LEN: usize = 65535;

/// Whether an `AF_INET6` UDP peer/destination arrived as a plain `AF_INET`
/// sockaddr (`__ip6_datagram_connect` / `udpv6_sendmsg` dual-stack routing).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Native,
    PlainV4,
}

/// Whether a plain `AF_INET` sockaddr on an `AF_INET6` socket must be rejected
/// with `-EAFNOSUPPORT` under `IPV6_V6ONLY` (Linux v6.12
/// `net/ipv6/datagram.c:154-156`, `__ip6_datagram_connect`).
fn v6only_rejects(s: &Stack<EthDevice>, id: SockId, route: Route) -> bool {
    route == Route::PlainV4 && s.get_opt(id, OptQuery::V6Only) == Ok(NetOpt::V6Only(true))
}

/// C3's constructor; port allocation and smoltcp UDP transport storage are
/// deferred to `bind`, `connect`, or the first `send`.
pub fn socket(family: Family) -> Result<Arc<dyn SockOps>, u32> {
    Ok(InetSocket::new(family, Proto::Udp)?)
}

pub(super) fn bind(socket: &InetSocket, addr: &SockAddr) -> Result<(), u32> {
    let _send = socket.send_lock.lock();
    let ep = endpoint(socket.family(), addr)?;
    let opts = socket.opts().lock();
    let req = BindReq {
        addr: (!ep.addr.is_unspecified()).then_some(ep.addr),
        port: ep.port,
        reuse_addr: opts.reuse_addr,
        reuse_port: opts.reuse_port,
    };
    drop(opts);
    prepared_datagram(
        socket,
        super::inet::Route::Local,
        |s, id| s.preps_needed(id, PrepFor::Bind(&req)),
        |s, id, p, _| socket.bind_commit(s, id, req, p),
    )
    .map_err(net_errno)
}

pub(super) fn listen(_socket: &InetSocket, _backlog: i32) -> Result<(), u32> {
    Err(errno::EOPNOTSUPP)
}

pub(super) fn accept(_socket: &InetSocket, _nonblock: bool) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
    Err(errno::EOPNOTSUPP)
}

pub(super) fn connect(socket: &InetSocket, addr: &SockAddr, _nonblock: bool) -> Result<(), u32> {
    let _send = socket.send_lock.lock();
    let (ep, route) = udp_peer_endpoint(socket.family(), addr)?;
    if socket.query(|s, id| v6only_rejects(s, id, route)) {
        return Err(errno::EAFNOSUPPORT);
    }
    connect_prechecked(socket, ep, route)
}

fn connect_prechecked(socket: &InetSocket, ep: IpEndpoint, route: Route) -> Result<(), u32> {
    let sizes = socket.buffer_sizes();
    let budget = NetStack::get().budget();
    prepared(
        socket,
        super::inet::Route::Connect(ep),
        |s, id| {
            if v6only_rejects(s, id, route) {
                return Ok((0, ()));
            }
            Ok((s.preps_needed(id, PrepFor::Connect(ep)), ()))
        },
        |()| lumen_net::prepare_udp(budget, sizes),
        |s, id, _, (), iter, _| {
            // Linux v6.12 net/ipv6/datagram.c:154-156 (__ip6_datagram_connect):
            // a plain AF_INET sockaddr on an IPV6_V6ONLY socket returns -EAFNOSUPPORT
            // (while an IPv4-mapped AF_INET6 address returns -ENETUNREACH at 188-189
            // via lumen-net).
            if v6only_rejects(s, id, route) {
                return Err(lumen_net::NetError::AfNotSupp);
            }
            let prep = iter.next().map(ConnectPrep::Udp);
            s.connect(id, ep, prep, now())
        },
    )
    .map_err(net_errno)
}

#[cfg(feature = "ktest")]
pub(super) fn connect_after_v6only_change(socket: &InetSocket) -> Result<(), u32> {
    let _send = socket.send_lock.lock();
    let ep = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 7);
    assert!(!socket.query(|s, id| v6only_rejects(s, id, Route::PlainV4)));
    socket.with(|s, id| s.set_opt(id, NetOpt::V6Only(true), now())).unwrap();
    connect_prechecked(socket, ep, Route::PlainV4)
}

pub(super) fn disconnect(socket: &InetSocket) -> Result<(), u32> {
    disconnect_datagram(socket)
}

pub(super) fn send(socket: &InetSocket, io: &mut SendIo<'_>) -> Result<usize, u32> {
    if io.flags & MSG_OOB != 0 {
        return Err(errno::EOPNOTSUPP);
    }
    let len = io.iov.total_len();
    let to = io.to.as_ref().map(|a| udp_peer_endpoint(socket.family(), a).map(|(ep, _)| ep)).transpose()?;
    if len > UDP_MAX_STAGE_LEN {
        // Linux v6.12 net/ipv4/udp.c:1081 rejects IPv4 > 65535 before
        // destination lookup; net/ipv6/udp.c checks destination first.
        if socket.family() == Family::Inet6 && to.is_none() && socket.query(|s, id| s.remote_endpoint(id).is_none()) {
            return Err(errno::EDESTADDRREQ);
        }
        return Err(errno::EMSGSIZE);
    }
    let mut data = buffer(len)?;
    {
        let _send = socket.send_lock.lock();
        io.iov.copy_from_user(0, &mut data)?;
    }
    send_datagram(socket, &data, to, io.nonblock, io.flags, !io.under_pipe_lock)
}

pub(super) fn recv(socket: &InetSocket, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
    if io.flags & MSG_OOB != 0 {
        return Err(errno::EINVAL);
    }
    recv_datagram(socket, io)
}

pub(super) fn shutdown(socket: &InetSocket, how: ShutdownHow) -> Result<(), u32> {
    inet_shutdown(socket, how)
}

pub(super) fn local_name(socket: &InetSocket) -> Result<SockAddr, u32> {
    inet_local(socket)
}

pub(super) fn peer_name(socket: &InetSocket) -> Result<SockAddr, u32> {
    inet_peer(socket)
}

pub(super) fn set_opt(socket: &InetSocket, opt: SockOpt, val: &OptVal) -> Result<(), u32> {
    socket.set_common_opt(opt, val).unwrap_or(Err(errno::ENOPROTOOPT))
}

pub(super) fn get_opt(socket: &InetSocket, opt: SockOpt) -> Result<OptVal, u32> {
    socket.get_common_opt(opt).unwrap_or(Err(errno::ENOPROTOOPT))
}

pub(super) fn fionread(socket: &InetSocket) -> Result<usize, u32> {
    fionread_datagram(socket)
}

/// Convert a peer/destination `SockAddr` for UDP `connect` or `send`.
fn udp_peer_endpoint(family: Family, addr: &SockAddr) -> Result<(IpEndpoint, Route), u32> {
    match (family, addr) {
        (Family::Inet, SockAddr::Inet(a)) => Ok((IpEndpoint::new(IpAddress::Ipv4(*a.ip()), a.port()), Route::Native)),
        (Family::Inet6, SockAddr::Inet6 { addr, port, .. }) => {
            Ok((IpEndpoint::new(IpAddress::Ipv6(*addr), *port), Route::Native))
        }
        (Family::Inet6, SockAddr::Inet(a)) => Ok((IpEndpoint::new(IpAddress::Ipv4(*a.ip()), a.port()), Route::PlainV4)),
        _ => Err(errno::EAFNOSUPPORT),
    }
}

#[cfg(feature = "ktest")]
fn send_io<'a>(spans: &'a [super::sock::UserSpan], to: Option<SockAddr>, nonblock: bool) -> SendIo<'a> {
    SendIo {
        under_pipe_lock: false,
        iov: super::sock::UserIovec::new(spans),
        to,
        named: to.is_some(),
        rights: alloc::vec::Vec::new(),
        creds: None,
        flags: 0,
        nonblock,
    }
}

crate::ktest!(
    fn udp_blocked_recv_wakes_on_arrival_shutdown_and_disconnect_retarget() {
        use super::sock::{UserIovec, UserSpan};
        use crate::linux::process;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use core::net::{Ipv4Addr, SocketAddrV4};

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let rx_va = process::KTEST_USER_VA + 64;
            let tx_va = process::KTEST_USER_VA + 256;
            copy_to_user(tx_va, b"hello-udp").map_err(|_| "copy tx")?;

            // 1. Blocked recv on a wildcard UDP socket wakes on loopback arrival
            //    without holding send_lock/recv_lock across block_on. Bind an
            //    explicit nonzero port so SOCK_BINDPORT_LOCK retains it across
            //    step 2's disconnect.
            let srv = socket(Family::Inet).map_err(|_| "open srv")?;
            srv.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 15480))).map_err(|_| "bind srv")?;
            let SockAddr::Inet(srv_addr) = srv.local_name().map_err(|_| "local_name")? else {
                return Err("expected AF_INET local_name");
            };
            kassert_eq!(srv_addr.port(), 15480);
            let dst = SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, srv_addr.port()));

            let srv_rx = Arc::clone(&srv);
            let reader = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: rx_va, len: 64 }];
                let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: false };
                srv_rx.recv(&mut io)
            })?;
            kassert!(reader.settle());

            let cli = socket(Family::Inet).map_err(|_| "open cli")?;
            let tx_spans = [UserSpan { base: tx_va, len: 9 }];
            let mut tx_io = send_io(&tx_spans, Some(dst), false);
            kassert_eq!(cli.send(&mut tx_io), Ok(9));
            let done = reader.join()?.map_err(|_| "reader recv")?;
            kassert_eq!(done.bytes, 9);
            let mut got = [0u8; 9];
            copy_from_user(&mut got, rx_va).map_err(|_| "copy rx")?;
            kassert_eq!(&got, b"hello-udp");

            // 2. Blocked recv on a connected socket wakes after disconnect lets
            //    a different sender's datagram pass the filter.
            let peer_a = socket(Family::Inet).map_err(|_| "open peer_a")?;
            peer_a.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).map_err(|_| "bind peer_a")?;
            let peer_a_addr = peer_a.local_name().map_err(|_| "peer_a name")?;
            srv.connect(&peer_a_addr, false).map_err(|_| "connect peer_a")?;

            let srv_rx2 = Arc::clone(&srv);
            let reader2 = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: rx_va, len: 64 }];
                let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: false };
                srv_rx2.recv(&mut io)
            })?;
            kassert!(reader2.settle());

            // Disconnect clears the peer filter (proves recv didn't hold send_lock
            // and disconnect wakes/notifies cleanly). Then cli (not peer_a) sends.
            kassert_eq!(srv.disconnect(), Ok(()));
            copy_to_user(tx_va, b"from-b").map_err(|_| "copy tx2")?;
            let tx_spans2 = [UserSpan { base: tx_va, len: 6 }];
            let mut tx_io2 = send_io(&tx_spans2, Some(dst), false);
            kassert_eq!(cli.send(&mut tx_io2), Ok(6));
            let done2 = reader2.join()?.map_err(|_| "reader2 recv")?;
            kassert_eq!(done2.bytes, 6);
            let mut got2 = [0u8; 6];
            copy_from_user(&mut got2, rx_va).map_err(|_| "copy rx2")?;
            kassert_eq!(&got2, b"from-b");

            // 3. Blocked recv wakes on SHUT_RD with EOF (0 bytes, no source).
            let srv_rx3 = Arc::clone(&srv);
            let reader3 = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: rx_va, len: 64 }];
                let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: false };
                srv_rx3.recv(&mut io)
            })?;
            kassert!(reader3.settle());
            // Unconnected UDP shutdown still sets SHUT_RD and returns -ENOTCONN.
            kassert_eq!(srv.shutdown(ShutdownHow::Read), Err(errno::ENOTCONN));
            let done3 = reader3.join()?.map_err(|_| "reader3 eof")?;
            kassert_eq!(done3.bytes, 0);
            kassert!(done3.from.is_none());

            // 4. Blocked recv wakes on release (close) instead of hanging or looping.
            let closing = socket(Family::Inet).map_err(|_| "open closing")?;
            closing.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).map_err(|_| "bind closing")?;
            let closing_rx = Arc::clone(&closing);
            let reader4 = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: rx_va, len: 64 }];
                let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: false };
                closing_rx.recv(&mut io)
            })?;
            kassert!(reader4.settle());
            closing.release();
            kassert_eq!(reader4.join()?.map(|d| d.bytes), Err(errno::EINVAL));
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn udp_wildcard_send_blocks_when_lo_full_and_wakes_on_drain_shutdown_or_disconnect() {
        use super::sock::UserSpan;
        use super::stack::PausedWorker;
        use crate::linux::process;
        use crate::linux::signal::raise_for_test;
        use crate::user::copy_to_user;
        use crate::{kassert, kassert_eq};
        use core::net::{Ipv4Addr, SocketAddrV4};
        use core::time::Duration;
        use lumen_signal::Signal;
        use lumen_sockabi::Timeout;

        // Requires eth0 attached (test_ktest.py always boots with net=True).
        kassert!(NetStack::get().with(|s| s.device_mut().is_some()));

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let pause = PausedWorker::new();
            let sock = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open udp")?;
            let buf_va = process::KTEST_USER_VA + 64;
            let payload = [0x42u8; 64];
            copy_to_user(buf_va, &payload).map_err(|_| "copy payload")?;
            let lo_addr = SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5555));
            let lo_ep = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 5555);

            let do_send = |s: &Arc<InetSocket>, to: Option<SockAddr>, nonblock: bool| -> Result<usize, u32> {
                let spans = [UserSpan { base: buf_va, len: payload.len() }];
                let mut io = send_io(&spans, to, nonblock);
                s.send(&mut io)
            };

            // Wildcard auto-bind installs both lo and eth0; 32 sends fill lo's
            // 32-slot UDP TX metadata ring while eth0 stays empty and writable.
            for _ in 0..32 {
                kassert_eq!(do_send(&sock, Some(lo_addr), true), Ok(payload.len()));
            }
            kassert!(sock.query(|s, id| s.readiness(id).writable));
            kassert!(!sock.query(|s, id| s.writable_to(id, Some(lo_ep), payload.len())));
            kassert_eq!(do_send(&sock, Some(lo_addr), true), Err(errno::EAGAIN));

            // Blocking send with SO_SNDTIMEO enters Blocked (not spinning) and
            // returns -EINTR when interrupted by a signal.
            kassert_eq!(
                sock.set_opt(SockOpt::SndTimeo, &OptVal::Timeout(Timeout::from_duration(Duration::from_secs(60)))),
                Ok(())
            );
            let sock_sig = Arc::clone(&sock);
            let blocker = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: buf_va, len: payload.len() }];
                let mut io = send_io(&spans, Some(lo_addr), false);
                sock_sig.send(&mut io)
            })?;
            kassert!(blocker.settle());
            raise_for_test(blocker.thread(), Signal::USR1);
            kassert_eq!(blocker.join()?, Err(errno::EINTR));

            // Immediate SO_SNDTIMEO returns -EAGAIN without spinning.
            kassert_eq!(sock.set_opt(SockOpt::SndTimeo, &OptVal::Timeout(Timeout::Immediate)), Ok(()));
            kassert_eq!(do_send(&sock, Some(lo_addr), false), Err(errno::EAGAIN));

            // Blocking connected send wakes on disconnect() with -EDESTADDRREQ.
            kassert_eq!(sock.set_opt(SockOpt::SndTimeo, &OptVal::Timeout(Timeout::Infinite)), Ok(()));
            kassert_eq!(sock.connect(&lo_addr, false), Ok(()));
            let sock_disc = Arc::clone(&sock);
            let disc_waiter = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: buf_va, len: payload.len() }];
                let mut io = send_io(&spans, None, false);
                sock_disc.send(&mut io)
            })?;
            kassert!(disc_waiter.settle());
            kassert_eq!(sock.disconnect(), Ok(()));
            kassert_eq!(disc_waiter.join()?, Err(errno::EDESTADDRREQ));

            // Blocking send on a full TX queue wakes on SHUT_WR with -EPIPE.
            let shut_sock = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open shut")?;
            kassert_eq!(shut_sock.connect(&lo_addr, false), Ok(()));
            for _ in 0..32 {
                kassert_eq!(do_send(&shut_sock, None, true), Ok(payload.len()));
            }
            let shut_tx = Arc::clone(&shut_sock);
            let shut_waiter = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: buf_va, len: payload.len() }];
                let mut io = send_io(&spans, None, false);
                shut_tx.send(&mut io)
            })?;
            kassert!(shut_waiter.settle());
            kassert_eq!(shut_sock.shutdown(ShutdownHow::Write), Ok(()));
            kassert_eq!(shut_waiter.join()?, Err(errno::EPIPE));

            // Blocking send without timeout wakes when the worker resumes and drains lo.
            let drain_sock = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open drain")?;
            for _ in 0..32 {
                kassert_eq!(do_send(&drain_sock, Some(lo_addr), true), Ok(payload.len()));
            }
            let drain_tx = Arc::clone(&drain_sock);
            let drainer = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: buf_va, len: payload.len() }];
                let mut io = send_io(&spans, Some(lo_addr), false);
                drain_tx.send(&mut io)
            })?;
            kassert!(drainer.settle());
            drop(pause);
            kassert_eq!(drainer.join()?, Ok(payload.len()));
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn udp_dual_stack_v6only_and_live_names_and_options() {
        use super::sock::{UserIovec, UserSpan};
        use crate::linux::net::SOCK_DGRAM;
        use crate::linux::process;
        use crate::user::copy_to_user;
        use crate::{kassert, kassert_eq};
        use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
        use lumen_sockabi::abi::IPPROTO_UDP;

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let v6 = socket(Family::Inet6).map_err(|_| "open v6")?;
            kassert_eq!(v6.get_opt(SockOpt::Type), Ok(OptVal::Int(SOCK_DGRAM as i32)));
            kassert_eq!(v6.get_opt(SockOpt::Protocol), Ok(OptVal::Int(IPPROTO_UDP)));
            kassert_eq!(v6.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(212_992)));
            kassert_eq!(v6.get_opt(SockOpt::RcvBuf), Ok(OptVal::Int(212_992)));
            kassert_eq!(v6.get_opt(SockOpt::TcpNoDelay), Err(errno::ENOPROTOOPT));
            kassert_eq!(v6.get_opt(SockOpt::Icmp6Filter), Err(errno::ENOPROTOOPT));
            kassert_eq!(v6.peer_name(), Err(errno::ENOTCONN));

            // IPV6_V6ONLY = 1 rejects routed plain AF_INET connect with -EAFNOSUPPORT,
            // IPv4-mapped AF_INET6 connect with -ENETUNREACH, and routed AF_INET send
            // with -ENETUNREACH.
            let v6_only = socket(Family::Inet6).map_err(|_| "open v6_only")?;
            kassert_eq!(v6_only.set_opt(SockOpt::Ipv6V6Only, &OptVal::Int(1)), Ok(()));
            let v4_dest = SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5480));
            let mapped_dest =
                SockAddr::Inet6 { addr: Ipv4Addr::LOCALHOST.to_ipv6_mapped(), port: 5480, flowinfo: 0, scope_id: 0 };
            kassert_eq!(v6_only.connect(&v4_dest, false), Err(errno::EAFNOSUPPORT));
            kassert_eq!(v6_only.connect(&mapped_dest, false), Err(errno::ENETUNREACH));
            let buf_va = process::KTEST_USER_VA + 64;
            copy_to_user(buf_va, b"v4").map_err(|_| "copy")?;
            let spans = [UserSpan { base: buf_va, len: 2 }];
            let mut io = send_io(&spans, Some(v4_dest), true);
            kassert_eq!(v6_only.send(&mut io), Err(errno::ENETUNREACH));

            // Dual-stack AF_INET6 socket connects to plain AF_INET, reports
            // live v4-mapped local/peer names, and releases its auto-bound port
            // on disconnect.
            kassert_eq!(v6.connect(&v4_dest, false), Ok(()));
            kassert_eq!(v6.peer_name(), Ok(mapped_dest));
            let SockAddr::Inet6 { addr: local_ip, port: local_port, .. } = v6.local_name().map_err(|_| "local_name")?
            else {
                return Err("expected AF_INET6 local_name");
            };
            kassert_eq!(local_ip, Ipv4Addr::LOCALHOST.to_ipv6_mapped());
            kassert!(lumen_net::EPHEMERAL.contains(&local_port));
            kassert_eq!(v6.disconnect(), Ok(()));
            kassert_eq!(v6.peer_name(), Err(errno::ENOTCONN));
            kassert_eq!(
                v6.local_name(),
                Ok(SockAddr::Inet6 { addr: Ipv6Addr::UNSPECIFIED, port: 0, flowinfo: 0, scope_id: 0 })
            );

            // Lowered SO_SNDBUF enforces -EMSGSIZE above the send buffer size.
            let small = socket(Family::Inet).map_err(|_| "open small")?;
            kassert_eq!(small.set_opt(SockOpt::SndBuf, &OptVal::Int(4096)), Ok(()));
            kassert_eq!(small.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(8192)));
            let big_va = process::KTEST_USER_VA + 4096;
            let big = [0x11u8; 4097];
            copy_to_user(big_va, &big).map_err(|_| "copy big")?;
            let over_spans = [UserSpan { base: big_va, len: 4097 }];
            let mut over_io = send_io(&over_spans, Some(v4_dest), true);
            kassert_eq!(small.send(&mut over_io), Err(errno::EMSGSIZE));

            // Zero-length UDP datagram sends and arrives intact.
            let z_srv = socket(Family::Inet).map_err(|_| "open z_srv")?;
            z_srv.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).map_err(|_| "bind z_srv")?;
            let z_addr = z_srv.local_name().map_err(|_| "z_addr")?;
            let z_cli = socket(Family::Inet).map_err(|_| "open z_cli")?;
            let mut z_tx = send_io(&[], Some(z_addr), false);
            kassert_eq!(z_cli.send(&mut z_tx), Ok(0));
            let rx_spans = [UserSpan { base: buf_va, len: 8 }];
            let mut z_rx = RecvIo { iov: UserIovec::new(&rx_spans), flags: 0, nonblock: false };
            let done = z_srv.recv(&mut z_rx).map_err(|_| "z_srv recv")?;
            kassert_eq!(done.bytes, 0);
            kassert_eq!(done.msg_flags, 0);
            kassert!(done.from.is_some());
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn ip_datagram_options_defaults_bounds_and_membership() {
        use crate::{kassert, kassert_eq};
        use lumen_sockabi::abi::*;
        use lumen_sockabi::{decode_opt, write_opt_for};
        fn get_int(s: &InetSocket, opt: SockOpt) -> Option<i32> {
            s.get_opt(opt).ok().and_then(|v| v.as_int())
        }
        for family in [Family::Inet, Family::Inet6] {
            for tcp in [false, true] {
                let s = InetSocket::new(family, if tcp { Proto::tcp() } else { Proto::Udp }).map_err(|_| "socket")?;
                for opt in [SockOpt::IpPktInfo, SockOpt::IpRecvTos, SockOpt::IpRecvOrigDstAddr] {
                    kassert_eq!(get_int(&s, opt), Some(0));
                    for value in [-1, 0, 7, 0] {
                        kassert_eq!(s.set_opt(opt, &OptVal::Int(value)), Ok(()));
                        kassert_eq!(get_int(&s, opt), Some(i32::from(value != 0)));
                    }
                }
                for opt in [SockOpt::IpMulticastTtl, SockOpt::IpMulticastLoop] {
                    kassert_eq!(get_int(&s, opt), Some(1));
                }
                for opt in [SockOpt::Ipv6RecvPktInfo, SockOpt::Ipv6RecvTclass, SockOpt::Ipv6RecvOrigDstAddr] {
                    if family == Family::Inet {
                        kassert_eq!(s.get_opt(opt), Err(errno::EOPNOTSUPP));
                        kassert_eq!(s.set_opt(opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                    } else {
                        kassert_eq!(get_int(&s, opt), Some(0));
                        kassert_eq!(s.set_opt(opt, &OptVal::Int(1)), Ok(()));
                        kassert_eq!(get_int(&s, opt), Some(1));
                    }
                }
                if family == Family::Inet6 {
                    kassert_eq!(get_int(&s, SockOpt::Ipv6MulticastLoop), Some(1));
                    for input in [0, 1] {
                        kassert_eq!(s.set_opt(SockOpt::Ipv6MulticastLoop, &OptVal::Int(input)), Ok(()));
                        kassert_eq!(get_int(&s, SockOpt::Ipv6MulticastLoop), Some(input));
                    }
                    for input in [-1, 2] {
                        kassert_eq!(s.set_opt(SockOpt::Ipv6MulticastLoop, &OptVal::Int(input)), Err(errno::EINVAL));
                    }
                }
                let (opt, value) = decode_opt(IPPROTO_IP, IP_MULTICAST_LOOP, &[0]).map_err(|_| "decode loop")?;
                kassert_eq!(s.set_opt(opt, &value), Ok(()));
                let value = s.get_opt(opt).map_err(|_| "get loop")?;
                let (bytes, len) = write_opt_for(opt, value, 3);
                kassert_eq!((bytes[0], len), (0, 1));
                for request in [[0; 12], [224, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0]] {
                    let (opt, value) = decode_opt(IPPROTO_IP, IP_ADD_MEMBERSHIP, &request).map_err(|_| "membership")?;
                    kassert_eq!(
                        s.set_opt(opt, &value),
                        Err(if tcp {
                            errno::EPROTO
                        } else if request[0] == 0 {
                            errno::EINVAL
                        } else {
                            errno::ENODEV
                        })
                    );
                }
                if tcp {
                    kassert_eq!(s.set_opt(SockOpt::IpMulticastTtl, &OptVal::Int(3)), Err(errno::EINVAL));
                    if family == Family::Inet6 {
                        kassert_eq!(get_int(&s, SockOpt::Ipv6MulticastHops), Some(1));
                        kassert_eq!(s.set_opt(SockOpt::Ipv6MulticastHops, &OptVal::Int(3)), Err(errno::ENOPROTOOPT));
                    }
                    continue;
                }
                for opt in [SockOpt::IpMulticastTtl, SockOpt::Ipv6MulticastHops] {
                    if opt == SockOpt::Ipv6MulticastHops && family == Family::Inet {
                        continue;
                    }
                    for (input, output) in [(0, 0), (255, 255), (6, 6), (-1, 1)] {
                        kassert_eq!(s.set_opt(opt, &OptVal::Int(input)), Ok(()));
                        kassert_eq!(get_int(&s, opt), Some(output));
                    }
                    for input in [-2, 256] {
                        kassert_eq!(s.set_opt(opt, &OptVal::Int(input)), Err(errno::EINVAL));
                        kassert_eq!(get_int(&s, opt), Some(1));
                    }
                }
                let (opt, value) = decode_opt(IPPROTO_IP, IP_ADD_MEMBERSHIP, &[0; 12]).map_err(|_| "membership")?;
                kassert_eq!(s.set_opt(opt, &value), Err(errno::EINVAL));
                let (opt, value) = decode_opt(IPPROTO_IP, IP_MULTICAST_TTL, &[255]).map_err(|_| "byte TTL")?;
                kassert_eq!(s.set_opt(opt, &value), Ok(()));
                kassert_eq!(get_int(&s, opt), Some(255));
                kassert!(decode_opt(IPPROTO_IP, IP_MULTICAST_TTL, &[]).is_err());
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn udp_recvmsg_ip_control_and_payload_too_big() {
        use super::sock::{UserIovec, UserSpan};
        use crate::linux::process;
        use crate::user::copy_to_user;
        use crate::{kassert, kassert_eq};
        use lumen_sockabi::abi::*;
        use lumen_sockabi::{CmsgIter, CmsgWriter};
        let result = process::in_test_process(|_| -> crate::ktest::TestResult {
            for family in [Family::Inet, Family::Inet6] {
                let rx = InetSocket::new(family, Proto::Udp).map_err(|_| "rx")?;
                let tx = InetSocket::new(family, Proto::Udp).map_err(|_| "tx")?;
                let v6 = family == Family::Inet6;
                let local = if v6 {
                    SockAddr::Inet6 { addr: core::net::Ipv6Addr::LOCALHOST, port: 0, flowinfo: 0, scope_id: 0 }
                } else {
                    SockAddr::Inet(core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 0))
                };
                rx.bind(&local).map_err(|_| "bind")?;
                let dst = rx.local_name().map_err(|_| "name")?;
                let options = if v6 {
                    [SockOpt::Ipv6RecvPktInfo, SockOpt::Ipv6RecvTclass, SockOpt::Ipv6RecvOrigDstAddr]
                } else {
                    [SockOpt::IpPktInfo, SockOpt::IpRecvTos, SockOpt::IpRecvOrigDstAddr]
                };
                for opt in options {
                    rx.set_opt(opt, &OptVal::Int(1)).map_err(|_| "recv opt")?;
                }
                tx.set_opt(SockOpt::IpTos, &OptVal::Int(0xb9)).map_err(|_| "tos")?;
                let va = process::KTEST_USER_VA + 64;
                copy_to_user(va, b"ip").map_err(|_| "copy")?;
                let spans = [UserSpan { base: va, len: 2 }];
                kassert_eq!(tx.send(&mut send_io(&spans, Some(dst), true)), Ok(2));
                for peek in [true, false] {
                    let mut io =
                        RecvIo { iov: UserIovec::new(&spans), flags: if peek { MSG_PEEK } else { 0 }, nonblock: true };
                    let done = rx.recv(&mut io).map_err(|_| "recv")?;
                    kassert_eq!(done.bytes, 2);
                    let control = done.datagram.ok_or("missing control")?;
                    kassert_eq!(
                        control.destination,
                        super::inet::native_address(super::inet::endpoint(family, &dst).map_err(|_| "destination")?)
                    );
                    kassert_eq!((control.ifindex, control.tos), (1, if v6 { 0 } else { 0xb9 }));
                    let mut bytes = [0; lumen_sockabi::opt::DatagramControl::MAX_LEN];
                    let mut w = CmsgWriter::new(&mut bytes);
                    control.write(&mut w);
                    let (n, flags) = w.finish();
                    kassert_eq!(flags, 0);
                    kassert_eq!(CmsgIter::new(&bytes[..n]).count(), 3);
                    let mut w = CmsgWriter::new(&mut []);
                    control.write(&mut w);
                    kassert_eq!(w.finish(), (0, MSG_CTRUNC));
                }
                // Exercise the actual recvmsg syscall, including control copy-out.
                use super::sock::ktest_support::{get_msghdr, put_msghdr, syscall};
                use crate::linux::general;
                let file =
                    super::sock::new_socket_file(Arc::clone(&rx) as Arc<dyn SockOps>, true).map_err(|_| "file")?;
                let fd = process::install_current_fd(file, false).map_err(|_| "fd")? as u64;
                let iov_va = va + 64;
                let hdr_va = va + 128;
                let ctl_va = va + 256;
                let mut raw_iov = [0; 16];
                raw_iov[..8].copy_from_slice(&va.to_le_bytes());
                raw_iov[8..].copy_from_slice(&2u64.to_le_bytes());
                copy_to_user(iov_va, &raw_iov).map_err(|_| "iov")?;
                for cap in [160, 0] {
                    kassert_eq!(tx.send(&mut send_io(&spans, Some(dst), true)), Ok(2));
                    put_msghdr(
                        hdr_va,
                        &Msghdr {
                            msg_iov: iov_va,
                            msg_iovlen: 1,
                            msg_control: ctl_va,
                            msg_controllen: cap,
                            ..Msghdr::default()
                        },
                    )?;
                    kassert_eq!(syscall(general::__NR_recvmsg, [fd, hdr_va, 0, 0, 0, 0]), 2);
                    let hdr = get_msghdr(hdr_va)?;
                    kassert_eq!(hdr.msg_flags & MSG_CTRUNC, if cap == 0 { MSG_CTRUNC } else { 0 });
                    if cap != 0 {
                        let mut control = [0; 160];
                        crate::user::copy_from_user(&mut control[..hdr.msg_controllen as usize], ctl_va)
                            .map_err(|_| "control copy")?;
                        kassert_eq!(CmsgIter::new(&control[..hdr.msg_controllen as usize]).count(), 3);
                    } else {
                        kassert_eq!(hdr.msg_controllen, 0);
                    }
                }
                for opt in options {
                    rx.set_opt(opt, &OptVal::Int(0)).map_err(|_| "disable")?;
                }
                kassert_eq!(tx.send(&mut send_io(&spans, Some(dst), true)), Ok(2));
                let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: true };
                let done = rx.recv(&mut io).map_err(|_| "disabled recv")?;
                let mut w = CmsgWriter::new(&mut []);
                done.datagram.ok_or("metadata")?.write(&mut w);
                kassert_eq!(w.finish(), (0, 0));
                // Length rejection precedes copying an unmapped payload.
                let huge = [UserSpan { base: 0, len: 65536 }];
                kassert_eq!(tx.send(&mut send_io(&huge, Some(dst), true)), Err(errno::EMSGSIZE));
                kassert!(rx.recv(&mut io).is_err());
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        result
    }
);

crate::ktest!(
    fn udp_dual_stack_ipv4_control_order_and_family() {
        use super::sock::{UserIovec, UserSpan};
        use crate::kassert_eq;
        use crate::linux::process;
        use crate::user::copy_to_user;
        use lumen_sockabi::abi::*;
        use lumen_sockabi::{CmsgIter, CmsgWriter};
        let result = process::in_test_process(|_| -> crate::ktest::TestResult {
            let rx = InetSocket::new(Family::Inet6, Proto::Udp).map_err(|_| "rx")?;
            let tx = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "tx")?;
            rx.bind(&SockAddr::Inet6 { addr: core::net::Ipv6Addr::UNSPECIFIED, port: 0, flowinfo: 0, scope_id: 0 })
                .map_err(|_| "bind")?;
            let port = super::tcp::ktest_support::port_of(&rx.local_name().map_err(|_| "name")?);
            let dst = SockAddr::Inet(core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, port));
            for opt in [SockOpt::Ipv6RecvPktInfo, SockOpt::IpPktInfo, SockOpt::IpRecvTos, SockOpt::IpRecvOrigDstAddr] {
                rx.set_opt(opt, &OptVal::Int(1)).map_err(|_| "option")?;
            }
            let va = process::KTEST_USER_VA + 64;
            copy_to_user(va, b"v4").map_err(|_| "copy")?;
            let spans = [UserSpan { base: va, len: 2 }];
            kassert_eq!(tx.send(&mut send_io(&spans, Some(dst), true)), Ok(2));
            let done =
                rx.recv(&mut RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: true }).map_err(|_| "recv")?;
            let control = done.datagram.ok_or("metadata")?;
            kassert_eq!(control.destination, core::net::SocketAddr::new(core::net::Ipv4Addr::LOCALHOST.into(), port));
            let mut bytes = [0; lumen_sockabi::opt::DatagramControl::MAX_LEN];
            let mut writer = CmsgWriter::new(&mut bytes);
            control.write(&mut writer);
            let (len, flags) = writer.finish();
            kassert_eq!(flags, 0);
            let mut messages = CmsgIter::new(&bytes[..len]);
            for (level, kind) in [
                (IPPROTO_IPV6, IPV6_PKTINFO),
                (IPPROTO_IP, IP_PKTINFO),
                (IPPROTO_IP, IP_TOS),
                (IPPROTO_IP, IP_RECVORIGDSTADDR),
            ] {
                let message = messages.next().ok_or("missing cmsg")?.map_err(|_| "cmsg")?;
                kassert_eq!((message.level, message.cmsg_type), (level, kind));
                if kind == IPV6_PKTINFO {
                    kassert_eq!(&message.data[..16], &core::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
                } else if kind == IP_RECVORIGDSTADDR {
                    kassert_eq!(&message.data[..2], &AF_INET.to_le_bytes());
                    kassert_eq!(&message.data[2..4], &port.to_be_bytes());
                }
            }
            kassert_eq!(messages.next(), None);
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        result
    }
);

crate::ktest!(
    fn ip_datagram_protocol_errors_precede_short_optlen() {
        use super::sock::ktest_support::syscall;
        use crate::kassert_eq;
        use crate::linux::net::{SOCK_DGRAM, SOCK_RAW, SOCK_STREAM};
        use crate::linux::{general, process};
        use lumen_sockabi::abi::*;
        let result = process::in_test_process(|_| -> crate::ktest::TestResult {
            for family in [Family::Inet, Family::Inet6] {
                let socket = InetSocket::new(family, Proto::tcp()).map_err(|_| "socket")?;
                let file = super::sock::new_socket_file(socket as Arc<dyn SockOps>, false).map_err(|_| "file")?;
                let fd = process::install_current_fd(file, false).map_err(|_| "fd")? as u64;
                for len in [0, 1, 3, 7, 8, 12] {
                    for (level, name, error) in [
                        (IPPROTO_IP, IP_ADD_MEMBERSHIP, errno::EPROTO),
                        (IPPROTO_IPV6, IPV6_MULTICAST_HOPS, errno::ENOPROTOOPT),
                    ] {
                        // Unmapped pointer also proves rejection precedes the user copy.
                        kassert_eq!(
                            syscall(general::__NR_setsockopt, [fd, level as u64, name as u64, 0, len, 0]),
                            (-(error as i64)) as u64
                        );
                    }
                }
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            let len_ptr = process::KTEST_USER_VA;
            for (kind, protocol) in [
                (SOCK_STREAM, IPPROTO_TCP),
                (SOCK_DGRAM, IPPROTO_UDP),
                (SOCK_RAW, IPPROTO_ICMP),
                (SOCK_DGRAM, IPPROTO_ICMP),
            ] {
                let fd = syscall(general::__NR_socket, [AF_INET as u64, kind as u64, protocol as u64, 0, 0, 0]);
                crate::kassert!((fd as i64) >= 0);
                for name in [IPV6_CHECKSUM, IPV6_RECVHOPLIMIT, IPV6_TCLASS] {
                    for len in [4i32, -1] {
                        crate::user::copy_to_user(len_ptr, &len.to_le_bytes()).map_err(|_| "optlen")?;
                        for ptr in [len_ptr, 0] {
                            kassert_eq!(
                                syscall(general::__NR_getsockopt, [fd, IPPROTO_IPV6 as u64, name as u64, 0, ptr, 0]),
                                (-(errno::EOPNOTSUPP as i64)) as u64
                            );
                        }
                    }
                }
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        result
    }
);
