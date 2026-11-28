//! Userspace ping sockets and raw echo over lumen-net (M9 C6, #483).
//! Lumen has no sysctl or gid checks, so every caller may open a ping socket.
//! Raw sockets receive echo traffic only, selected by the first successfully
//! sent identifier (ARCHITECTURE §7).

use super::inet::{InetSocket, Proto, address, buffer, deadline, endpoint, net_errno};
use super::sock::{RecvDone, RecvIo, SendIo, ShutdownHow, SockKind, SockOps, block_on};
use super::stack::{NetStack, now};
use super::virtio_net::VirtioNet;
use crate::linux::errno;
use crate::sync::SpinLock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use lumen_net::{
    BindReq, ConnectPrep, ICMP_PAYLOAD_MAX, IpAddress, IpEndpoint, NetError, PrepFor, Preps, SockId, Stack,
};
use lumen_sockabi::abi::{
    ICMP6_FILTER_LEN, IPPROTO_ICMP, IPPROTO_ICMPV6, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_OOB, MSG_PEEK, MSG_TRUNC,
};
use lumen_sockabi::{Family, OptVal, SockAddr, SockOpt};

/// C6's constructor; identifier reservation and packet allocation are deferred
/// to bind, connect or send. No Linux `ping_group_range` restriction is imposed.
pub fn socket(family: Family, kind: SockKind) -> Result<Arc<dyn SockOps>, u32> {
    let icmp_kind = if kind == SockKind::Raw { IcmpKind::Raw } else { IcmpKind::Ping };
    Ok(InetSocket::new(family, Proto::Icmp(IcmpState::new(icmp_kind)))?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IcmpKind {
    Ping,
    Raw,
}

struct IcmpOpts {
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`Icmp6Filter`: stored and
    /// reported including prefix updates, not applied).
    filter: [u8; ICMP6_FILTER_LEN],
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`Ipv6Checksum`/`RawChecksum`:
    /// stored; Lumen always computes the ICMPv6 checksum at offset 2).
    checksum: i32,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`Ipv6RecvHopLimit`: stored
    /// and reported; no control message is ever attached).
    recv_hop_limit: bool,
}

/// Owns ICMPv6-specific option values; shared inet buffer sizes, timeouts and
/// flags live in `InetOpts`, and lumen-net owns bindings, identifiers, receive
/// filtering and IPv4 header synthesis. No state lock encloses a wait.
pub struct IcmpState {
    kind: IcmpKind,
    opts: SpinLock<IcmpOpts>,
}
impl IcmpState {
    pub(super) fn new(kind: IcmpKind) -> Self {
        Self {
            kind,
            opts: SpinLock::new(IcmpOpts { filter: [0; ICMP6_FILTER_LEN], checksum: 2, recv_hop_limit: false }),
        }
    }

    pub(super) fn is_raw(&self) -> bool {
        self.kind == IcmpKind::Raw
    }

    pub(super) fn bind(&self, socket: &InetSocket, addr: &SockAddr) -> Result<(), u32> {
        let _send = socket.send_lock.lock();
        let ep = icmp_endpoint(socket.family(), addr)?;
        let opts = socket.opts().lock();
        let req = BindReq {
            addr: (!ep.addr.is_unspecified()).then_some(ep.addr),
            port: if self.is_raw() { 0 } else { ep.port },
            reuse_addr: opts.reuse_addr,
            reuse_port: opts.reuse_port,
        };
        drop(opts);
        prepared(socket, |s, id| s.preps_needed(id, PrepFor::Bind(&req)), |s, id, p| s.bind(id, req, p, now()))
    }
    pub(super) fn listen(&self, _socket: &InetSocket, _backlog: i32) -> Result<(), u32> {
        Err(errno::EOPNOTSUPP)
    }
    pub(super) fn accept(
        &self,
        _socket: &InetSocket,
        _nonblock: bool,
    ) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
        Err(errno::EOPNOTSUPP)
    }
    pub(super) fn connect(&self, socket: &InetSocket, addr: &SockAddr, _nonblock: bool) -> Result<(), u32> {
        let _send = socket.send_lock.lock();
        // Linux v6.12 net/ipv4/datagram.c:72 (__ip4_datagram_connect) and
        // net/ipv6/datagram.c:248 (__ip6_datagram_connect) store the caller's
        // peer port so getpeername returns it.
        let ep = icmp_endpoint(socket.family(), addr)?;
        prepared(
            socket,
            |s, id| s.preps_needed(id, PrepFor::Connect(ep)),
            |s, id, p| {
                let prep = match p {
                    Preps::Icmp(iter) => iter.next().map(ConnectPrep::Icmp),
                    _ => None,
                };
                s.connect(id, ep, prep, now())
            },
        )
    }
    pub(super) fn disconnect(&self, socket: &InetSocket) -> Result<(), u32> {
        let _send = socket.send_lock.lock();
        socket.with(|s, id| s.disconnect(id)).map_err(net_errno)
    }
    pub(super) fn send(&self, socket: &InetSocket, io: &mut SendIo<'_>) -> Result<usize, u32> {
        let len = io.iov.total_len();
        // prepare_icmp has a fixed 4 KiB TX buffer; an oversized datagram
        // can never make progress by waiting for writable readiness.
        if len > ICMP_PAYLOAD_MAX {
            return Err(errno::EMSGSIZE);
        }
        if len < 8 {
            return Err(errno::EINVAL);
        }
        if io.flags & MSG_OOB != 0 {
            return Err(errno::EOPNOTSUPP);
        }
        let mut data = buffer(len)?;
        {
            let _send = socket.send_lock.lock();
            io.iov.copy_from_user(0, &mut data)?;
        }
        // Linux v6.12 net/ipv4/ping.c:650-694: family-specific echo request,
        // code zero. The raw echo-only restriction is Lumen's deviation.
        if data[0] != echo_request_type(socket.family()) || data[1] != 0 {
            return Err(errno::EINVAL);
        }
        let to = io.to.as_ref().map(|a| icmp_endpoint(socket.family(), a)).transpose()?;
        let deadline = deadline(socket.opts().lock().sndtimeo);
        loop {
            let send = socket.send_lock.lock();
            let result = prepared(
                socket,
                |s, id| s.preps_needed(id, PrepFor::Send(to)),
                |s, id, p| s.send(id, &data, to, p, now()),
            );
            drop(send);
            match result {
                Err(errno::EAGAIN) if !io.nonblock && io.flags & MSG_DONTWAIT == 0 => {
                    // Wait for capacity on the destination's routed interface
                    // (plus errors/write-shutdown), not aggregate POLLOUT across
                    // unused interfaces: an unconnected wildcard socket with
                    // full lo and empty eth0 would otherwise spin here.
                    block_on(socket, deadline, || socket.query(|s, id| s.writable_to(id, to, data.len())))?;
                }
                result => return result,
            }
        }
    }
    pub(super) fn recv(&self, socket: &InetSocket, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
        if io.flags & MSG_OOB != 0 {
            return Err(errno::EOPNOTSUPP);
        }
        if io.flags & MSG_ERRQUEUE != 0 {
            return Err(errno::EAGAIN);
        }
        let deadline = deadline(socket.opts().lock().rcvtimeo);
        loop {
            let recv = socket.recv_lock.lock();
            let head = socket.query(|s, id| s.datagram_len(id));
            match head {
                Ok((len, ticket)) => {
                    let mut data = buffer(len)?;
                    let received = socket.with(|s, id| s.recv_ticket(id, ticket, &mut data, io.flags & MSG_PEEK != 0));
                    let received = match received {
                        Err(NetError::StaleTicket) => continue,
                        other => other.map_err(net_errno)?,
                    };
                    let copied = io.iov.copy_to_user(0, &data[..received.copied])?;
                    return Ok(RecvDone {
                        bytes: if io.flags & MSG_TRUNC != 0 { received.full_len } else { copied },
                        msg_flags: if copied < received.full_len { MSG_TRUNC } else { 0 },
                        from: received.from.map(|ep| address(socket.family(), ep)),
                        rights: Vec::new(),
                        creds: None,
                    });
                }
                Err(NetError::WouldBlock) => {
                    if let Some(error) = socket.with(|s, id| s.take_error(id)) {
                        return Err(net_errno(error));
                    }
                    if socket.query(|s, id| s.readiness(id).rdhup) {
                        return Ok(RecvDone { bytes: 0, msg_flags: 0, from: None, rights: Vec::new(), creds: None });
                    }
                }
                Err(error) => return Err(net_errno(error)),
            }
            drop(recv);
            if io.nonblock || io.flags & MSG_DONTWAIT != 0 {
                return Err(errno::EAGAIN);
            }
            block_on(socket, deadline, || {
                socket.query(|s, id| {
                    let r = s.readiness(id);
                    r.readable || r.error
                })
            })?;
        }
    }
    pub(super) fn shutdown(&self, socket: &InetSocket, how: ShutdownHow) -> Result<(), u32> {
        // Linux v6.12 net/ipv4/af_inet.c:893-947, inet_shutdown.
        let how = match how {
            ShutdownHow::Read => lumen_net::Shut::Rd,
            ShutdownHow::Write => lumen_net::Shut::Wr,
            ShutdownHow::Both => lumen_net::Shut::RdWr,
        };
        socket.with(|s, id| s.shutdown(id, how, now())).map_err(net_errno)
    }
    pub(super) fn local_name(&self, socket: &InetSocket) -> Result<SockAddr, u32> {
        let mut ep = socket.query(|s, id| s.local_endpoint(id)).unwrap_or_else(|| {
            IpEndpoint::new(
                if socket.family() == Family::Inet {
                    IpAddress::v4(0, 0, 0, 0)
                } else {
                    IpAddress::Ipv6(lumen_net::Ipv6Address::UNSPECIFIED)
                },
                0,
            )
        });
        if self.is_raw() {
            ep.port = protocol(socket.family()) as u16;
        }
        Ok(address(socket.family(), ep))
    }
    pub(super) fn peer_name(&self, socket: &InetSocket) -> Result<SockAddr, u32> {
        socket.query(|s, id| s.remote_endpoint(id)).map(|ep| address(socket.family(), ep)).ok_or(errno::ENOTCONN)
    }
    pub(super) fn set_opt(&self, socket: &InetSocket, opt: SockOpt, val: &OptVal) -> Result<(), u32> {
        let family = socket.family();
        match (opt, family) {
            (SockOpt::Icmp6Filter, Family::Inet6) if self.is_raw() => {
                let OptVal::Icmp6FilterUpdate(update) = val else { return Err(errno::EINVAL) };
                update.apply_to(&mut self.opts.lock().filter);
                return Ok(());
            }
            (SockOpt::Icmp6Filter, _) => return Err(errno::ENOPROTOOPT),
            // Linux v6.12 net/ipv6/raw.c:1005-1015 (RFC 3542): setsockopt
            // IPV6_CHECKSUM is refused with -EINVAL at IPPROTO_IPV6 and
            // accepted at SOL_RAW. Lumen always computes the checksum at
            // offset 2, so -1 and other offsets are stored with no effect.
            (SockOpt::Ipv6Checksum, Family::Inet6) if self.is_raw() => return Err(errno::EINVAL),
            (SockOpt::RawChecksum, Family::Inet6) if self.is_raw() => {
                let (OptVal::Int(value) | OptVal::IntOrByte(value)) = *val else { return Err(errno::EINVAL) };
                if value > 0 && value & 1 != 0 {
                    return Err(errno::EINVAL);
                }
                self.opts.lock().checksum = value.max(-1);
                return Ok(());
            }
            (SockOpt::Ipv6RecvHopLimit, Family::Inet6) => {
                let (OptVal::Int(value) | OptVal::IntOrByte(value)) = *val else { return Err(errno::EINVAL) };
                self.opts.lock().recv_hop_limit = value != 0;
                return Ok(());
            }
            _ => {}
        }
        socket.set_common_opt(opt, val).unwrap_or(Err(errno::ENOPROTOOPT))
    }
    pub(super) fn get_opt(&self, socket: &InetSocket, opt: SockOpt) -> Result<OptVal, u32> {
        match (opt, socket.family()) {
            (SockOpt::Icmp6Filter, Family::Inet6) if self.is_raw() => {
                return Ok(OptVal::Icmp6Filter(self.opts.lock().filter));
            }
            // Linux v6.12 net/ipv6/raw.c:1073-1082: getsockopt IPV6_CHECKSUM
            // works at both IPPROTO_IPV6 and SOL_RAW on raw ICMPv6 sockets.
            (SockOpt::Ipv6Checksum | SockOpt::RawChecksum, Family::Inet6) if self.is_raw() => {
                return Ok(OptVal::Int(self.opts.lock().checksum));
            }
            (SockOpt::Ipv6RecvHopLimit, Family::Inet6) => {
                return Ok(OptVal::Int(i32::from(self.opts.lock().recv_hop_limit)));
            }
            _ => {}
        }
        socket.get_common_opt(opt).unwrap_or(Err(errno::ENOPROTOOPT))
    }
    pub(super) fn fionread(&self, socket: &InetSocket) -> Result<usize, u32> {
        match socket.query(|s, id| s.datagram_len(id)) {
            Ok((len, _)) => Ok(len),
            Err(NetError::WouldBlock) => Ok(0),
            Err(e) => Err(net_errno(e)),
        }
    }
}

const fn protocol(family: Family) -> i32 {
    if matches!(family, Family::Inet) { IPPROTO_ICMP } else { IPPROTO_ICMPV6 }
}

const fn echo_request_type(family: Family) -> u8 {
    if matches!(family, Family::Inet) { 8 } else { 128 }
}

fn icmp_endpoint(family: Family, addr: &SockAddr) -> Result<IpEndpoint, u32> {
    let ep = endpoint(family, addr)?;
    if matches!(ep.addr, IpAddress::Ipv6(a) if a.to_ipv4_mapped().is_some()) {
        return Err(errno::EAFNOSUPPORT);
    }
    Ok(ep)
}

/// Rechecks coverage in the commit hold. Allocation and budget charging are
/// always outside NetStack::inner, including a retry after interface changes.
fn prepared<R>(
    socket: &InetSocket,
    needed: impl Fn(&Stack<VirtioNet>, SockId) -> usize,
    mut commit: impl FnMut(&mut Stack<VirtioNet>, SockId, Preps<'_>) -> Result<R, NetError>,
) -> Result<R, u32> {
    loop {
        let count = socket.query(&needed);
        let mut preps = Vec::new();
        preps.try_reserve_exact(count).map_err(|_| errno::ENOMEM)?;
        for _ in 0..count {
            preps.push(lumen_net::prepare_icmp(NetStack::get().budget()).map_err(net_errno)?);
        }
        let result = socket.with(|s, id| {
            if needed(s, id) > preps.len() {
                return None;
            }
            Some(commit(s, id, Preps::Icmp(&mut preps.into_iter())))
        });
        if let Some(result) = result {
            return result.map_err(net_errno);
        }
    }
}

crate::ktest!(
    fn icmp_options_are_scoped_and_filters_keep_partial_updates() {
        use crate::kassert_eq;
        use lumen_sockabi::OptKind;
        let raw = socket(Family::Inet6, SockKind::Raw).map_err(|_| "raw socket")?;
        let ping = socket(Family::Inet6, SockKind::Dgram).map_err(|_| "ping socket")?;
        let v4 = socket(Family::Inet, SockKind::Raw).map_err(|_| "IPv4 socket")?;
        let full = OptVal::decode(OptKind::Icmp6Filter, &[0x55; ICMP6_FILTER_LEN]).map_err(|_| "decode full")?;
        kassert_eq!(raw.set_opt(SockOpt::Icmp6Filter, &full), Ok(()));
        kassert_eq!(ping.set_opt(SockOpt::Icmp6Filter, &full), Err(errno::ENOPROTOOPT));
        kassert_eq!(v4.get_opt(SockOpt::Icmp6Filter), Err(errno::ENOPROTOOPT));
        let partial = OptVal::decode(OptKind::Icmp6Filter, &[0xaa; 3]).map_err(|_| "decode partial")?;
        kassert_eq!(raw.set_opt(SockOpt::Icmp6Filter, &partial), Ok(()));
        let mut expected = [0x55; ICMP6_FILTER_LEN];
        expected[..3].fill(0xaa);
        kassert_eq!(raw.get_opt(SockOpt::Icmp6Filter), Ok(OptVal::Icmp6Filter(expected)));
        // IPV6_CHECKSUM: set refused at IPPROTO_IPV6 (-EINVAL), accepted at SOL_RAW;
        // get works at both levels; ping sockets refuse both with -ENOPROTOOPT.
        kassert_eq!(raw.get_opt(SockOpt::Ipv6Checksum), Ok(OptVal::Int(2)));
        kassert_eq!(raw.get_opt(SockOpt::RawChecksum), Ok(OptVal::Int(2)));
        kassert_eq!(raw.set_opt(SockOpt::Ipv6Checksum, &OptVal::Int(2)), Err(errno::EINVAL));
        kassert_eq!(raw.set_opt(SockOpt::RawChecksum, &OptVal::Int(3)), Err(errno::EINVAL));
        kassert_eq!(raw.set_opt(SockOpt::RawChecksum, &OptVal::Int(-5)), Ok(()));
        kassert_eq!(raw.get_opt(SockOpt::Ipv6Checksum), Ok(OptVal::Int(-1)));
        kassert_eq!(raw.get_opt(SockOpt::RawChecksum), Ok(OptVal::Int(-1)));
        kassert_eq!(raw.set_opt(SockOpt::RawChecksum, &OptVal::Int(4)), Ok(()));
        kassert_eq!(raw.get_opt(SockOpt::Ipv6Checksum), Ok(OptVal::Int(4)));
        kassert_eq!(raw.get_opt(SockOpt::RawChecksum), Ok(OptVal::Int(4)));
        kassert_eq!(ping.set_opt(SockOpt::RawChecksum, &OptVal::Int(2)), Err(errno::ENOPROTOOPT));
        kassert_eq!(ping.set_opt(SockOpt::Ipv6Checksum, &OptVal::Int(2)), Err(errno::ENOPROTOOPT));
        kassert_eq!(ping.get_opt(SockOpt::RawChecksum), Err(errno::ENOPROTOOPT));
        kassert_eq!(ping.get_opt(SockOpt::Ipv6Checksum), Err(errno::ENOPROTOOPT));
        kassert_eq!(raw.set_opt(SockOpt::Ipv6RecvHopLimit, &OptVal::Int(1)), Ok(()));
        kassert_eq!(raw.get_opt(SockOpt::Ipv6RecvHopLimit), Ok(OptVal::Int(1)));
        // Linux v6.12: IPV6_UNICAST_HOPS accepts 0; IP_TTL rejects 0 with EINVAL.
        kassert_eq!(ping.set_opt(SockOpt::Ipv6UnicastHops, &OptVal::Int(0)), Ok(()));
        kassert_eq!(ping.get_opt(SockOpt::Ipv6UnicastHops), Ok(OptVal::Int(0)));
        kassert_eq!(v4.set_opt(SockOpt::IpTtl, &OptVal::Int(0)), Err(errno::EINVAL));
        kassert_eq!(ping.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(8192)));
        kassert_eq!(ping.get_opt(SockOpt::RcvBuf), Ok(OptVal::Int(8192)));
        kassert_eq!(ping.get_opt(SockOpt::Protocol), Ok(OptVal::Int(IPPROTO_ICMPV6)));
        kassert_eq!(v4.get_opt(SockOpt::Protocol), Ok(OptVal::Int(IPPROTO_ICMP)));
        Ok(())
    }
);

crate::ktest!(
    fn icmp_wildcard_send_blocks_when_lo_full_and_eth_writable() {
        use super::sock::{UserIovec, UserSpan};
        use super::stack::PausedWorker;
        use crate::linux::process;
        use crate::linux::signal::raise_for_test;
        use crate::user::copy_to_user;
        use crate::{kassert, kassert_eq};
        use core::time::Duration;
        use lumen_signal::Signal;
        use lumen_sockabi::Timeout;

        // Requires eth0 attached (test_ktest.py always boots with net=True).
        kassert!(NetStack::get().with(|s| s.device_mut().is_some()));

        process::in_test_process(|_| -> crate::ktest::TestResult {
            let pause = PausedWorker::new();
            let sock =
                InetSocket::new(Family::Inet, Proto::Icmp(IcmpState::new(IcmpKind::Ping))).map_err(|_| "open ping")?;
            let buf_va = process::KTEST_USER_VA + 64;
            let echo: [u8; 8] = [8, 0, 0, 0, 0x12, 0x34, 0, 1];
            copy_to_user(buf_va, &echo).map_err(|_| "copy echo")?;
            let lo_addr = SockAddr::Inet(core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 0));
            let lo_ep = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 0);

            let do_send = |s: &Arc<InetSocket>, nonblock: bool| -> Result<usize, u32> {
                let spans = [UserSpan { base: buf_va, len: echo.len() }];
                let mut io = SendIo {
                    iov: UserIovec::new(&spans),
                    to: Some(lo_addr),
                    named: true,
                    rights: Vec::new(),
                    creds: None,
                    flags: 0,
                    nonblock,
                };
                s.send(&mut io)
            };

            // Wildcard auto-bind installs both lo and eth0; 8 sends fill lo's
            // ICMP TX queue while eth0 stays empty and writable.
            for _ in 0..8 {
                kassert_eq!(do_send(&sock, true), Ok(echo.len()));
            }
            kassert!(sock.query(|s, id| s.readiness(id).writable));
            kassert!(!sock.query(|s, id| s.writable_to(id, Some(lo_ep), echo.len())));
            kassert_eq!(do_send(&sock, true), Err(errno::EAGAIN));

            // Blocking send with SO_SNDTIMEO enters Blocked (not spinning) and
            // returns -EINTR when interrupted by a signal.
            kassert_eq!(
                sock.set_opt(SockOpt::SndTimeo, &OptVal::Timeout(Timeout::Duration(Duration::from_secs(60)))),
                Ok(())
            );
            let sock_sig = Arc::clone(&sock);
            let blocker = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: buf_va, len: echo.len() }];
                let mut io = SendIo {
                    iov: UserIovec::new(&spans),
                    to: Some(lo_addr),
                    named: true,
                    rights: Vec::new(),
                    creds: None,
                    flags: 0,
                    nonblock: false,
                };
                sock_sig.send(&mut io)
            })?;
            kassert!(blocker.settle());
            raise_for_test(blocker.thread(), Signal::USR1);
            kassert_eq!(blocker.join()?, Err(errno::EINTR));

            // Immediate SO_SNDTIMEO returns -EAGAIN immediately instead of spinning.
            kassert_eq!(sock.set_opt(SockOpt::SndTimeo, &OptVal::Timeout(Timeout::Immediate)), Ok(()));
            kassert_eq!(do_send(&sock, false), Err(errno::EAGAIN));

            // Blocking send without timeout blocks until the worker resumes and drains lo.
            kassert_eq!(sock.set_opt(SockOpt::SndTimeo, &OptVal::Timeout(Timeout::Infinite)), Ok(()));
            let sock_drain = Arc::clone(&sock);
            let drainer = process::spawn_test_thread(move |_| {
                let spans = [UserSpan { base: buf_va, len: echo.len() }];
                let mut io = SendIo {
                    iov: UserIovec::new(&spans),
                    to: Some(lo_addr),
                    named: true,
                    rights: Vec::new(),
                    creds: None,
                    flags: 0,
                    nonblock: false,
                };
                sock_drain.send(&mut io)
            })?;
            kassert!(drainer.settle());
            drop(pause);
            kassert_eq!(drainer.join()?, Ok(echo.len()));
            Ok(())
        })?
    }
);
