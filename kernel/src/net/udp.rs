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
use super::stack::{NetStack, now};
use super::virtio_net::VirtioNet;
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
fn v6only_rejects(s: &Stack<VirtioNet>, id: SockId, route: Route) -> bool {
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
    prepared_datagram(socket, |s, id| s.preps_needed(id, PrepFor::Bind(&req)), |s, id, p| s.bind(id, req, p, now()))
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
    let sizes = socket.buffer_sizes();
    let budget = NetStack::get().budget();
    prepared(
        socket,
        |s, id| {
            if v6only_rejects(s, id, route) {
                return Ok((0, ()));
            }
            Ok((s.preps_needed(id, PrepFor::Connect(ep)), ()))
        },
        |()| lumen_net::prepare_udp(budget, sizes),
        |s, id, _, (), iter| {
            // Linux v6.12 net/ipv6/datagram.c:154-156 (__ip6_datagram_connect):
            // a plain AF_INET sockaddr on an IPV6_V6ONLY socket returns -EAFNOSUPPORT
            // (while an IPv4-mapped AF_INET6 address returns -ENETUNREACH at 188-189
            // via lumen-net).
            if v6only_rejects(s, id, route) {
                return Ok(Err(errno::EAFNOSUPPORT));
            }
            let prep = iter.next().map(ConnectPrep::Udp);
            s.connect(id, ep, prep, now()).map(Ok)
        },
    )
    .map_err(net_errno)?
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
    send_datagram(socket, &data, to, io.nonblock, io.flags)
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
