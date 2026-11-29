//! Internet socket identity, readiness and protocol dispatch (M9 B3, #474).
//! Protocol syscall semantics and socket() constructors belong in udp.rs
//! (C3), tcp.rs (C4), and icmp.rs (C6). Their shared append point is the
//! family/type/protocol match in sock::create_socket; Proto dispatch stays
//! fixed. Accept constructs children with lumen-net's listener_sizes(id).

use super::sock::{RecvDone, RecvIo, SendIo, ShutdownHow, SockKind, SockOps, block_on};
use super::stack::{NetStack, now};
use super::virtio_net::VirtioNet;
use crate::linux::errno;
use crate::sync::{SleepMutex, SpinLock};
use crate::vfs::KernelPollHead;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use lumen_net::{
    BufSizes, Duration, IpAddress, IpEndpoint, NetError, NetOpt, OptQuery, PrepFor, Preps, Readiness, RecvTicket,
    SockId,
};
use lumen_sockabi::abi::{
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_PEEK, MSG_TRUNC,
};
use lumen_sockabi::{Family, Linger, OptVal, SockAddr, SockOpt, Timeout};
use lumen_vfs::{AccessMode, PollGuard, PollMask, PollWaker, Pollable};

use super::icmp::IcmpState;
pub enum Proto {
    Tcp,
    Udp,
    Icmp(IcmpState),
}
impl Proto {
    fn transport(&self) -> lumen_net::Proto {
        match self {
            Self::Tcp => lumen_net::Proto::Tcp,
            Self::Udp => lumen_net::Proto::Udp,
            Self::Icmp(state) => lumen_net::Proto::IcmpEcho { raw: state.is_raw() },
        }
    }
    fn default_reported_bufs(&self) -> (i32, i32) {
        // ARCHITECTURE §7 "Memory": reported defaults per protocol.
        match self {
            Self::Tcp => (131_072, 131_072),
            Self::Udp => (212_992, 212_992),
            Self::Icmp(_) => (8192, 8192),
        }
    }
    fn protocol(&self, family: Family) -> i32 {
        match self {
            Self::Tcp => IPPROTO_TCP,
            Self::Udp => IPPROTO_UDP,
            Self::Icmp(_) => {
                if family == Family::Inet {
                    IPPROTO_ICMP
                } else {
                    IPPROTO_ICMPV6
                }
            }
        }
    }
}

/// Socket options shared across inet protocols, under the level-10c leaf lock.
/// `sizes` holds buffer capacities inherited by a listener's prepared children;
/// `sndbuf`/`rcvbuf` store the doubled values reported by `getsockopt`.
#[derive(Clone, Copy)]
pub struct InetOpts {
    pub sizes: BufSizes,
    pub sndbuf: i32,
    pub rcvbuf: i32,
    pub sndtimeo: Timeout,
    pub rcvtimeo: Timeout,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`Debug`: stored; no effect).
    pub debug: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`DontRoute`: stored; no effect).
    pub dont_route: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`OobInline`: stored; no effect).
    pub oob_inline: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`RcvLowat`: 1 only; other values stored and reported).
    pub rcvlowat: i32,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`IpRecvErr`/`Ipv6RecvErr`: stored; no error queues).
    pub recv_err: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`TcpQuickAck`: stored; no effect; default `true` per Linux).
    pub tcp_quickack: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`TcpUserTimeout`: stored; no effect; default `0`).
    pub tcp_user_timeout: u32,
}

pub struct InetSocket {
    id: SockId,
    family: Family,
    proto: Proto,
    // Serializes senders across prepare/copy/commit chunks; no user copy under inner.
    pub(super) send_lock: SleepMutex<()>,
    // Serializes receivers across peek/copy/consume chunks.
    pub(super) recv_lock: SleepMutex<()>,
    opts: SpinLock<InetOpts>,
    poll: KernelPollHead,
    released: AtomicBool,
    #[cfg(feature = "ktest")]
    test_readiness: SpinLock<Option<Readiness>>,
}
impl InetSocket {
    pub fn new(family: Family, proto: Proto) -> Result<Arc<Self>, u32> {
        let transport_family = match family {
            Family::Inet => lumen_net::Family::V4,
            Family::Inet6 => lumen_net::Family::V6,
            _ => return Err(errno::EAFNOSUPPORT),
        };
        let net = NetStack::try_get().ok_or(errno::ENETDOWN)?;
        let id = net.with(|s| s.open(transport_family, proto.transport())).map_err(net_errno)?;
        Ok(Self::from_id(id, family, proto, BufSizes::default()))
    }
    pub(super) fn from_id(id: SockId, family: Family, proto: Proto, sizes: BufSizes) -> Arc<Self> {
        let (sndbuf, rcvbuf) = proto.default_reported_bufs();
        Self::from_id_with_opts(
            id,
            family,
            proto,
            InetOpts {
                sizes,
                sndbuf,
                rcvbuf,
                sndtimeo: Timeout::Infinite,
                rcvtimeo: Timeout::Infinite,
                reuse_addr: false,
                reuse_port: false,
                debug: false,
                dont_route: false,
                oob_inline: false,
                rcvlowat: 1,
                recv_err: false,
                tcp_quickack: true,
                tcp_user_timeout: 0,
            },
        )
    }
    pub(super) fn from_id_with_opts(id: SockId, family: Family, proto: Proto, opts: InetOpts) -> Arc<Self> {
        let sock = Arc::new(Self {
            id,
            family,
            proto,
            send_lock: SleepMutex::new(()),
            recv_lock: SleepMutex::new(()),
            opts: SpinLock::new(opts),
            poll: KernelPollHead::new(),
            released: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            test_readiness: SpinLock::new(None),
        });
        NetStack::get().register(id, &sock);
        sock
    }
    pub fn id(&self) -> SockId {
        self.id
    }
    pub fn buffer_sizes(&self) -> BufSizes {
        self.opts.lock().sizes
    }
    pub(super) fn opts(&self) -> &SpinLock<InetOpts> {
        &self.opts
    }
    /// Inline mutations notify only after releasing inner. No interface is
    /// polled here; changed events stay listed for the net thread too.
    /// Never drop an InetSocket or call from_id inside this closure.
    pub fn with<R>(&self, f: impl FnOnce(&mut lumen_net::Stack<VirtioNet>, SockId) -> R) -> R {
        let net = NetStack::get();
        let result = net.with(|stack| f(stack, self.id));
        self.notify();
        net.kick();
        result
    }
    /// Reads stack state without notifying or kicking the worker.
    /// Never drop an InetSocket or call from_id inside this closure.
    pub fn query<R>(&self, f: impl FnOnce(&lumen_net::Stack<VirtioNet>, SockId) -> R) -> R {
        NetStack::get().with(|stack| f(stack, self.id))
    }
    /// Event hints include every possibly changed direction; poll reads the
    /// actual level again. Never called under the stack lock.
    pub fn notify(&self) {
        self.poll.notify(PollMask::ALWAYS_READY | PollMask::RDHUP | PollMask::HUP | PollMask::ERR);
    }
    /// Apply a socket option shared across inet protocols (`SO_RCVTIMEO`,
    /// `SO_SNDTIMEO`, `SO_LINGER`, `SO_KEEPALIVE`, `SO_REUSEADDR`,
    /// `SO_REUSEPORT`, `SO_SNDBUF`/`SO_RCVBUF` and `*FORCE` with Linux
    /// doubling, `SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`, `SO_RCVLOWAT`,
    /// `IP_RECVERR`/`IPV6_RECVERR`, `IP_TTL`/`IPV6_UNICAST_HOPS`, `IP_TOS`,
    /// `SO_BROADCAST`, `IPV6_V6ONLY`). Returns `None` for protocol-specific or
    /// unsupported options. Shared with C3/C4/C6.
    pub(super) fn set_common_opt(&self, opt: SockOpt, val: &OptVal) -> Option<Result<(), u32>> {
        if matches!(opt, SockOpt::RcvTimeo | SockOpt::SndTimeo) {
            let OptVal::Timeout(timeout) = val else {
                return Some(Err(errno::EINVAL));
            };
            let mut opts = self.opts.lock();
            match opt {
                SockOpt::RcvTimeo => opts.rcvtimeo = *timeout,
                SockOpt::SndTimeo => opts.sndtimeo = *timeout,
                _ => unreachable!(),
            }
            return Some(Ok(()));
        }
        if opt == SockOpt::Linger {
            let OptVal::Linger(l) = val else {
                return Some(Err(errno::EINVAL));
            };
            // Linux v6.12 net/core/sock.c:1391 (`unsigned long t_sec = ling.l_linger`)
            // treats a negative linger as the maximum linger time (graceful close),
            // not as linger 0 (abortive RST).
            let secs = if l.linger < 0 { i32::MAX as u64 } else { l.linger as u64 };
            let linger = (l.onoff != 0).then(|| Duration::from_secs(secs));
            return Some(self.with(|s, id| s.set_opt(id, NetOpt::Linger(linger), now())).map_err(net_errno));
        }
        let family = self.family;
        let is_common = matches!(
            (opt, family),
            (SockOpt::IpTtl, Family::Inet)
                | (SockOpt::Ipv6UnicastHops | SockOpt::Ipv6V6Only, Family::Inet6)
                | (
                    SockOpt::Broadcast
                        | SockOpt::KeepAlive
                        | SockOpt::IpTos
                        | SockOpt::ReuseAddr
                        | SockOpt::ReusePort
                        | SockOpt::SndBuf
                        | SockOpt::SndBufForce
                        | SockOpt::RcvBuf
                        | SockOpt::RcvBufForce
                        | SockOpt::Debug
                        | SockOpt::DontRoute
                        | SockOpt::OobInline
                        | SockOpt::RcvLowat,
                    _
                )
                | (SockOpt::IpRecvErr, Family::Inet)
                | (SockOpt::Ipv6RecvErr, Family::Inet6)
        );
        if !is_common {
            return None;
        }
        let value = match val {
            OptVal::Int(v) | OptVal::IntOrByte(v) => *v,
            _ => return Some(Err(errno::EINVAL)),
        };
        let transport = match (opt, family) {
            // Linux v6.12 net/ipv4/ip_sockglue.c (do_ip_setsockopt, IP_TTL)
            // rejects 0 with -EINVAL; net/ipv6/ipv6_sockglue.c
            // (do_ipv6_setsockopt, IPV6_UNICAST_HOPS) rejects only
            // val > 255 || val < -1, allowing 0.
            (SockOpt::IpTtl, Family::Inet) => {
                if !(-1..=255).contains(&value) || value == 0 {
                    return Some(Err(errno::EINVAL));
                }
                Some(NetOpt::Ttl(if value == -1 { 64 } else { value as u8 }))
            }
            (SockOpt::Ipv6UnicastHops, Family::Inet6) => {
                if !(-1..=255).contains(&value) {
                    return Some(Err(errno::EINVAL));
                }
                Some(NetOpt::Ttl(if value == -1 { 64 } else { value as u8 }))
            }
            (SockOpt::Ipv6V6Only, Family::Inet6) => Some(NetOpt::V6Only(value != 0)),
            (SockOpt::Broadcast, _) => Some(NetOpt::Broadcast(value != 0)),
            (SockOpt::KeepAlive, _) => Some(NetOpt::KeepAlive(value != 0)),
            (SockOpt::IpTos, _) => Some(NetOpt::Tos(value as u8)),
            _ => None,
        };
        if let Some(opt) = transport {
            return Some(self.with(|s, id| s.set_opt(id, opt, now())).map_err(net_errno));
        }
        let mut opts = self.opts.lock();
        match (opt, family) {
            (SockOpt::ReuseAddr, _) => opts.reuse_addr = value != 0,
            (SockOpt::ReusePort, _) => opts.reuse_port = value != 0,
            (SockOpt::SndBuf | SockOpt::SndBufForce, _) => {
                let (reported, alloc) = lumen_net::buffer_size(value, false);
                opts.sndbuf = reported as i32;
                opts.sizes.tx = alloc;
            }
            (SockOpt::RcvBuf | SockOpt::RcvBufForce, _) => {
                let (reported, alloc) = lumen_net::buffer_size(value, true);
                opts.rcvbuf = reported as i32;
                opts.sizes.rx = alloc;
            }
            (SockOpt::Debug, _) => opts.debug = value != 0,
            (SockOpt::DontRoute, _) => opts.dont_route = value != 0,
            (SockOpt::OobInline, _) => opts.oob_inline = value != 0,
            (SockOpt::RcvLowat, _) => opts.rcvlowat = normalize_rcvlowat(value),
            (SockOpt::IpRecvErr, Family::Inet) | (SockOpt::Ipv6RecvErr, Family::Inet6) => opts.recv_err = value != 0,
            _ => return None,
        }
        Some(Ok(()))
    }
    /// Read a socket option shared across inet protocols (`SO_ERROR`,
    /// `SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`, `SO_ACCEPTCONN`, `SO_LINGER`,
    /// `SO_KEEPALIVE`, `SO_REUSEADDR`, `SO_REUSEPORT`, `SO_SNDBUF`,
    /// `SO_RCVBUF`, `SO_RCVTIMEO`, `SO_SNDTIMEO`, `SO_DEBUG`, `SO_DONTROUTE`,
    /// `SO_OOBINLINE`, `SO_RCVLOWAT`, `SO_SNDLOWAT`, `IP_RECVERR`/
    /// `IPV6_RECVERR`, `IP_TTL`/`IPV6_UNICAST_HOPS`, `IP_TOS`, `SO_BROADCAST`,
    /// `IPV6_V6ONLY`). TCP (C4) intercepts `SO_ACCEPTCONN` before calling this
    /// when listening. Returns `None` for protocol-specific or unsupported
    /// options. Shared with C3/C4/C6.
    pub(super) fn get_common_opt(&self, opt: SockOpt) -> Option<Result<OptVal, u32>> {
        if opt == SockOpt::Error {
            return Some(Ok(OptVal::Int(self.with(|s, id| s.take_error(id)).map_or(0, |e| net_errno(e) as i32))));
        }
        if opt == SockOpt::Linger {
            return Some(match self.query(|s, id| s.get_opt(id, OptQuery::Linger)) {
                Ok(NetOpt::Linger(l)) => Ok(OptVal::Linger(Linger {
                    onoff: i32::from(l.is_some()),
                    linger: l.map_or(0, |d| d.secs().min(i32::MAX as u64) as i32),
                })),
                Ok(_) => Err(errno::EINVAL),
                Err(e) => Err(net_errno(e)),
            });
        }
        let family = self.family;
        let query = match (opt, family) {
            (SockOpt::IpTtl, Family::Inet) | (SockOpt::Ipv6UnicastHops, Family::Inet6) => Some(OptQuery::Ttl),
            (SockOpt::Ipv6V6Only, Family::Inet6) => Some(OptQuery::V6Only),
            (SockOpt::Broadcast, _) => Some(OptQuery::Broadcast),
            (SockOpt::KeepAlive, _) => Some(OptQuery::KeepAlive),
            (SockOpt::IpTos, _) => Some(OptQuery::Tos),
            _ => None,
        };
        if let Some(query) = query {
            return Some(self.query(|s, id| s.get_opt(id, query)).map_err(net_errno).and_then(|v| match v {
                NetOpt::Ttl(v) | NetOpt::Tos(v) => Ok(OptVal::Int(i32::from(v))),
                NetOpt::V6Only(v) | NetOpt::Broadcast(v) | NetOpt::KeepAlive(v) => Ok(OptVal::Int(i32::from(v))),
                _ => {
                    debug_assert!(false, "unexpected NetOpt for {query:?}: {v:?}");
                    Err(errno::EIO)
                }
            }));
        }
        let opts = self.opts.lock();
        Some(Ok(match (opt, family) {
            (SockOpt::Type, _) => OptVal::Int(self.kind().to_raw()),
            (SockOpt::Domain, _) => OptVal::Int(i32::from(family.to_raw())),
            (SockOpt::Protocol, _) => OptVal::Int(self.proto.protocol(family)),
            (SockOpt::AcceptConn, _) => OptVal::Int(0),
            (SockOpt::ReuseAddr, _) => OptVal::Int(i32::from(opts.reuse_addr)),
            (SockOpt::ReusePort, _) => OptVal::Int(i32::from(opts.reuse_port)),
            (SockOpt::SndBuf, _) => OptVal::Int(opts.sndbuf),
            (SockOpt::RcvBuf, _) => OptVal::Int(opts.rcvbuf),
            (SockOpt::RcvTimeo, _) => OptVal::Timeout(opts.rcvtimeo),
            (SockOpt::SndTimeo, _) => OptVal::Timeout(opts.sndtimeo),
            (SockOpt::Debug, _) => OptVal::Int(i32::from(opts.debug)),
            (SockOpt::DontRoute, _) => OptVal::Int(i32::from(opts.dont_route)),
            (SockOpt::OobInline, _) => OptVal::Int(i32::from(opts.oob_inline)),
            (SockOpt::RcvLowat, _) => OptVal::Int(opts.rcvlowat),
            (SockOpt::SndLowat, _) => OptVal::Int(1),
            (SockOpt::IpRecvErr, Family::Inet) | (SockOpt::Ipv6RecvErr, Family::Inet6) => {
                OptVal::Int(i32::from(opts.recv_err))
            }
            _ => return None,
        }))
    }
    #[cfg(feature = "ktest")]
    pub fn set_test_readiness(&self, readiness: Readiness) {
        *self.test_readiness.lock() = Some(readiness);
    }
}

/// Linux v6.12 net/ipv4/tcp.c:tcp_poll, lines 558–611: normal read/write
/// bits accompany IN/OUT. lumen-net guarantees readable alongside rdhup;
/// this mapping preserves both flags without inventing transport state.
pub fn readiness_mask(r: Readiness) -> PollMask {
    let mut mask = PollMask::EMPTY;
    if r.readable {
        mask |= PollMask::IN | PollMask::RDNORM;
    }
    if r.writable {
        mask |= PollMask::OUT | PollMask::WRNORM;
    }
    if r.rdhup {
        mask |= PollMask::RDHUP;
    }
    if r.hup {
        mask |= PollMask::HUP;
    }
    if r.error {
        mask |= PollMask::ERR;
    }
    mask
}
impl Pollable for InetSocket {
    fn poll(&self, _mode: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        let guard = waker.map(|w| self.poll.subscribe(Arc::clone(w)));
        let readiness = self.query(|s, id| s.readiness(id));
        #[cfg(feature = "ktest")]
        let readiness = self.test_readiness.lock().unwrap_or(readiness);
        (readiness_mask(readiness), guard)
    }
}
impl SockOps for InetSocket {
    fn family(&self) -> Family {
        self.family
    }
    fn kind(&self) -> SockKind {
        match &self.proto {
            Proto::Tcp => SockKind::Stream,
            Proto::Udp => SockKind::Dgram,
            Proto::Icmp(state) => {
                if state.is_raw() {
                    SockKind::Raw
                } else {
                    SockKind::Dgram
                }
            }
        }
    }
    fn bind(&self, addr: &SockAddr) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::bind(self, addr),
            Proto::Udp => super::udp::bind(self, addr),
            Proto::Icmp(state) => state.bind(self, addr),
        }
    }
    fn listen(&self, backlog: i32) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::listen(self, backlog),
            Proto::Udp => super::udp::listen(self, backlog),
            Proto::Icmp(state) => state.listen(self, backlog),
        }
    }
    fn accept(&self, nonblock: bool) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::accept(self, nonblock),
            Proto::Udp => super::udp::accept(self, nonblock),
            Proto::Icmp(state) => state.accept(self, nonblock),
        }
    }
    fn connect(&self, addr: &SockAddr, nonblock: bool) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::connect(self, addr, nonblock),
            Proto::Udp => super::udp::connect(self, addr, nonblock),
            Proto::Icmp(state) => state.connect(self, addr, nonblock),
        }
    }
    fn disconnect(&self) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::disconnect(self),
            Proto::Udp => super::udp::disconnect(self),
            Proto::Icmp(state) => state.disconnect(self),
        }
    }
    fn send(&self, io: &mut SendIo<'_>) -> Result<usize, u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::send(self, io),
            Proto::Udp => super::udp::send(self, io),
            Proto::Icmp(state) => state.send(self, io),
        }
    }
    fn recv(&self, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::recv(self, io),
            Proto::Udp => super::udp::recv(self, io),
            Proto::Icmp(state) => state.recv(self, io),
        }
    }
    fn shutdown(&self, how: ShutdownHow) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::shutdown(self, how),
            Proto::Udp => super::udp::shutdown(self, how),
            Proto::Icmp(state) => state.shutdown(self, how),
        }
    }
    fn local_name(&self) -> Result<SockAddr, u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::local_name(self),
            Proto::Udp => super::udp::local_name(self),
            Proto::Icmp(state) => state.local_name(self),
        }
    }
    fn peer_name(&self) -> Result<SockAddr, u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::peer_name(self),
            Proto::Udp => super::udp::peer_name(self),
            Proto::Icmp(state) => state.peer_name(self),
        }
    }
    fn set_opt(&self, opt: SockOpt, val: &OptVal) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::set_opt(self, opt, val),
            Proto::Udp => super::udp::set_opt(self, opt, val),
            Proto::Icmp(state) => state.set_opt(self, opt, val),
        }
    }
    fn get_opt(&self, opt: SockOpt) -> Result<OptVal, u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::get_opt(self, opt),
            Proto::Udp => super::udp::get_opt(self, opt),
            Proto::Icmp(state) => state.get_opt(self, opt),
        }
    }
    fn fionread(&self) -> Result<usize, u32> {
        match &self.proto {
            Proto::Tcp => super::tcp::fionread(self),
            Proto::Udp => super::udp::fionread(self),
            Proto::Icmp(state) => state.fionread(self),
        }
    }
    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            let net = NetStack::get();
            net.with(|s| s.close(self.id, false, now()));
            net.unregister(self.id);
            self.notify();
            net.kick();
        }
    }
}
impl Drop for InetSocket {
    fn drop(&mut self) {
        self.release();
    }
}

/// Convert a decoded `SockAddr` into a `lumen-net` endpoint for `family`.
///
/// Family matching is strict: an `AF_INET` sockaddr on an `AF_INET6` socket
/// returns `EAFNOSUPPORT`, while an IPv4-mapped `AF_INET6` address passes
/// through as IPv6. Dual-stack UDP (C3) must handle `AF_INET` on a v6 socket
/// and unmap itself. Shared with C3/C4.
pub(super) fn endpoint(family: Family, addr: &SockAddr) -> Result<IpEndpoint, u32> {
    match (family, addr) {
        (Family::Inet, SockAddr::Inet(a)) => Ok(IpEndpoint::new(IpAddress::Ipv4(*a.ip()), a.port())),
        (Family::Inet6, SockAddr::Inet6 { addr, port, .. }) => Ok(IpEndpoint::new(IpAddress::Ipv6(*addr), *port)),
        _ => Err(errno::EAFNOSUPPORT),
    }
}

/// Convert a `lumen-net` endpoint back to a `SockAddr` in the socket's family.
/// Shared with C3/C4.
pub(super) fn address(family: Family, ep: IpEndpoint) -> SockAddr {
    match ep.addr {
        IpAddress::Ipv4(addr) if family == Family::Inet => SockAddr::Inet(core::net::SocketAddrV4::new(addr, ep.port)),
        IpAddress::Ipv4(addr) => {
            SockAddr::Inet6 { addr: addr.to_ipv6_mapped(), port: ep.port, flowinfo: 0, scope_id: 0 }
        }
        IpAddress::Ipv6(addr) => {
            debug_assert!(family == Family::Inet6, "IPv6 endpoint on AF_INET socket");
            SockAddr::Inet6 { addr, port: ep.port, flowinfo: 0, scope_id: 0 }
        }
    }
}

/// Map a `lumen-net` error to a positive Linux errno.
///
/// `StaleTicket` must be retried by the caller instead of reaching this
/// mapping. `NetError::Pipe` maps to `EPIPE` without sending `SIGPIPE`: TCP
/// (C4) must raise `SIGPIPE` / honour `MSG_NOSIGNAL` before mapping. Shared
/// with C3/C4.
pub(super) fn net_errno(error: NetError) -> u32 {
    debug_assert!(error.to_errno().is_some() || error == NetError::Pipe, "unexpected non-errno NetError: {error:?}");
    error.to_errno().unwrap_or(if error == NetError::Pipe { errno::EPIPE } else { errno::EIO })
}

/// Fallibly allocate a zeroed staging buffer of `len` bytes outside
/// `NetStack::inner`. Shared with C3/C4.
pub(super) fn buffer(len: usize) -> Result<Vec<u8>, u32> {
    let mut data = Vec::new();
    data.try_reserve_exact(len).map_err(|_| errno::ENOMEM)?;
    data.resize(len, 0);
    Ok(data)
}

/// Unspecified local address and port 0 for `family` (`0.0.0.0:0` or `[::]:0`).
/// Shared with C3/C4/C6.
pub(super) fn unspecified_endpoint(family: Family) -> IpEndpoint {
    IpEndpoint::new(
        if family == Family::Inet {
            IpAddress::v4(0, 0, 0, 0)
        } else {
            IpAddress::Ipv6(lumen_net::Ipv6Address::UNSPECIFIED)
        },
        0,
    )
}

/// Prepare transport buffers outside `NetStack::inner`, re-check the plan in
/// the commit hold, and drop any unused preparations after releasing
/// `NetStack::inner`. Shared with C3/C4/C6.
pub(super) fn prepared<P, S: PartialEq, R>(
    socket: &InetSocket,
    mut plan: impl FnMut(&lumen_net::Stack<VirtioNet>, SockId) -> Result<(usize, S), NetError>,
    mut make: impl FnMut(&S) -> Result<P, NetError>,
    mut commit: impl FnMut(
        &mut lumen_net::Stack<VirtioNet>,
        SockId,
        usize,
        &S,
        &mut alloc::vec::IntoIter<P>,
    ) -> Result<R, NetError>,
) -> Result<R, NetError> {
    loop {
        let (count, state) = socket.query(|s, id| plan(s, id))?;
        let mut preps = Vec::new();
        preps.try_reserve_exact(count).map_err(|_| NetError::NoMem)?;
        for _ in 0..count {
            preps.push(make(&state)?);
        }
        let mut iter = preps.into_iter();
        let result = socket.with(|s, id| {
            let (needed, current) = match plan(s, id) {
                Ok(pair) => pair,
                Err(e) => return Some(Err(e)),
            };
            if current != state || needed > iter.len() {
                return None;
            }
            Some(commit(s, id, needed, &current, &mut iter))
        });
        // Unused preparations are freed here, outside NetStack::inner.
        drop(iter);
        if let Some(result) = result {
            return result;
        }
    }
}

/// Normalize a `SO_RCVLOWAT` integer per Linux v6.12 `net/core/sock.c:1351-1356`
/// (`sk_setsockopt`): negative values clamp to `i32::MAX`, `0` becomes `1`.
/// Shared with `net::unix`.
pub(super) const fn normalize_rcvlowat(value: i32) -> i32 {
    if value < 0 {
        i32::MAX
    } else if value == 0 {
        1
    } else {
        value
    }
}

/// Scheduler tick period in nanoseconds (`lumen_sockabi::TIMEOUT_HZ = 1000`, 1 ms).
const TIMEOUT_TICK_NS: u64 = 1_000_000;

/// Convert a socket `Timeout` option into an absolute monotonic deadline for
/// `block_on`. Positive finite durations round up to the 1 ms tick boundary
/// (`DIV_ROUND_UP`, Linux v6.12 `net/core/sock.c` `sock_set_timeout` at
/// `HZ = 1000`), so sub-millisecond timeouts such as `{0, 1}` still yield at
/// least one tick before expiring. Shared with `net::tcp`, `net::udp`,
/// `net::icmp`, and `net::unix`.
pub(super) fn deadline(timeout: Timeout) -> Option<u64> {
    match timeout {
        Timeout::Infinite => None,
        Timeout::Immediate => Some(0),
        Timeout::Duration(d) => {
            let ns = d.as_nanos().min(u64::MAX as u128) as u64;
            let rounded = ns.div_ceil(TIMEOUT_TICK_NS).saturating_mul(TIMEOUT_TICK_NS);
            Some(crate::time::now_ns().saturating_add(rounded))
        }
    }
}

/// Map `ShutdownHow` to `lumen-net`'s `Shut`.
pub(super) const fn shut(how: ShutdownHow) -> lumen_net::Shut {
    match how {
        ShutdownHow::Read => lumen_net::Shut::Rd,
        ShutdownHow::Write => lumen_net::Shut::Wr,
        ShutdownHow::Both => lumen_net::Shut::RdWr,
    }
}

/// Shared `shutdown` for inet sockets (Linux v6.12 `net/ipv4/af_inet.c:893-947`).
pub(super) fn shutdown(socket: &InetSocket, how: ShutdownHow) -> Result<(), u32> {
    socket.with(|s, id| s.shutdown(id, shut(how), now())).map_err(net_errno)
}

/// Shared datagram `disconnect` under `send_lock`.
pub(super) fn disconnect_datagram(socket: &InetSocket) -> Result<(), u32> {
    let _send = socket.send_lock.lock();
    socket.with(|s, id| s.disconnect(id, now())).map_err(net_errno)
}

/// Shared live `getsockname` for inet sockets; unbound returns the family's
/// unspecified address and port 0.
pub(super) fn local_name(socket: &InetSocket) -> Result<SockAddr, u32> {
    let ep = socket.query(|s, id| s.local_endpoint(id)).unwrap_or_else(|| unspecified_endpoint(socket.family()));
    Ok(address(socket.family(), ep))
}

/// Shared live `getpeername` for inet sockets; unconnected returns `ENOTCONN`.
pub(super) fn peer_name(socket: &InetSocket) -> Result<SockAddr, u32> {
    socket.query(|s, id| s.remote_endpoint(id)).map(|ep| address(socket.family(), ep)).ok_or(errno::ENOTCONN)
}

/// Shared `FIONREAD` for UDP and ICMP datagram sockets (next queued datagram's
/// length, or 0 when empty).
pub(super) fn fionread_datagram(socket: &InetSocket) -> Result<usize, u32> {
    match socket.query(|s, id| s.datagram_len(id)) {
        Ok((len, _)) => Ok(len),
        Err(NetError::WouldBlock) => Ok(0),
        Err(e) => Err(net_errno(e)),
    }
}

/// Prepare UDP or ICMP transport buffers outside `NetStack::inner`, recheck
/// coverage under the commit hold via [`prepared`], and drop unused
/// preparations after unlocking. The transport kind comes from `socket.proto`.
pub(super) fn prepared_datagram<R>(
    socket: &InetSocket,
    mut needed: impl FnMut(&lumen_net::Stack<VirtioNet>, SockId) -> usize,
    mut commit: impl FnMut(&mut lumen_net::Stack<VirtioNet>, SockId, Preps<'_>) -> Result<R, NetError>,
) -> Result<R, u32> {
    let budget = NetStack::get().budget();
    match &socket.proto {
        Proto::Udp => {
            let sizes = socket.buffer_sizes();
            prepared(
                socket,
                |s, id| Ok((needed(s, id), ())),
                |()| lumen_net::prepare_udp(budget, sizes),
                |s, id, _, (), iter| commit(s, id, Preps::Udp(iter)),
            )
        }
        Proto::Icmp(_) => prepared(
            socket,
            |s, id| Ok((needed(s, id), ())),
            |()| lumen_net::prepare_icmp(budget),
            |s, id, _, (), iter| commit(s, id, Preps::Icmp(iter)),
        ),
        Proto::Tcp => {
            debug_assert!(false, "prepared_datagram called on TCP socket");
            Err(NetError::OpNotSupp)
        }
    }
    .map_err(net_errno)
}

/// Blocking/nonblocking datagram send loop shared by UDP and ICMP: acquires
/// `send_lock` only around each prepared commit and releases it across
/// `block_on`, waiting on `writable_to(id, to, data.len())`.
pub(super) fn send_datagram(
    socket: &InetSocket,
    data: &[u8],
    to: Option<IpEndpoint>,
    nonblock: bool,
    flags: u32,
) -> Result<usize, u32> {
    let dl = deadline(socket.opts().lock().sndtimeo);
    loop {
        let send = socket.send_lock.lock();
        let result = prepared_datagram(
            socket,
            |s, id| s.preps_needed(id, PrepFor::Send(to)),
            |s, id, p| s.send(id, data, to, p, now()),
        );
        drop(send);
        match result {
            Err(errno::EAGAIN) if !nonblock && flags & MSG_DONTWAIT == 0 => {
                // Wait for capacity on `to`'s routed interface (plus pending
                // errors, write shutdown, disconnect, or close), not aggregate
                // POLLOUT across an unused interface of a wildcard socket.
                block_on(socket, dl, || socket.query(|s, id| s.writable_to(id, to, data.len())))?;
            }
            result => return result,
        }
    }
}

enum RecvHead {
    PendingError,
    Datagram(usize, RecvTicket),
    Eof,
    Empty,
    Err(NetError),
}

/// Blocking/nonblocking datagram receive shared by UDP and ICMP: reports
/// pending `SO_ERROR` first (Linux v6.12 `net/ipv4/udp.c:1729`,
/// `__skb_recv_udp`), stages outside `NetStack::inner`, retries `StaleTicket`
/// from `datagram_len`, copies to user memory outside the stack lock, and
/// waits without holding `recv_lock`.
pub(super) fn recv_datagram(socket: &InetSocket, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
    if io.flags & MSG_ERRQUEUE != 0 {
        return Err(errno::EAGAIN);
    }
    let dl = deadline(socket.opts().lock().rcvtimeo);
    loop {
        let recv = socket.recv_lock.lock();
        let head = socket.query(|s, id| {
            if !s.contains(id) {
                return RecvHead::Err(NetError::Inval);
            }
            // Linux v6.12 net/ipv4/udp.c:1729 (__skb_recv_udp): report pending
            // SO_ERROR before dequeuing or returning EAGAIN/EOF.
            if s.readiness(id).error {
                return RecvHead::PendingError;
            }
            match s.datagram_len(id) {
                Ok((len, ticket)) => RecvHead::Datagram(len, ticket),
                Err(NetError::WouldBlock) => {
                    if s.readiness(id).rdhup {
                        RecvHead::Eof
                    } else {
                        RecvHead::Empty
                    }
                }
                Err(error) => RecvHead::Err(error),
            }
        });
        match head {
            RecvHead::PendingError => {
                if let Some(error) = socket.with(|s, id| s.take_error(id)) {
                    return Err(net_errno(error));
                }
                continue;
            }
            RecvHead::Datagram(len, ticket) => {
                let copy_cap = len.min(io.iov.total_len());
                let mut data = buffer(copy_cap)?;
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
            RecvHead::Eof => {
                return Ok(RecvDone { bytes: 0, msg_flags: 0, from: None, rights: Vec::new(), creds: None });
            }
            RecvHead::Err(error) => return Err(net_errno(error)),
            RecvHead::Empty => {}
        }
        drop(recv);
        if io.nonblock || io.flags & MSG_DONTWAIT != 0 {
            return Err(errno::EAGAIN);
        }
        block_on(socket, dl, || {
            socket.query(|s, id| {
                let r = s.readiness(id);
                r.readable || r.error || r.hup
            })
        })?;
    }
}

// C4 (#481): a blocked socket wait is subscribed to the socket's poll head.
#[cfg(feature = "ktest")]
impl InetSocket {
    /// Poll subscribers on this socket (ktests confirm a waiter is blocked here).
    pub fn poll_subscribers(&self) -> usize {
        self.poll.subscriber_count()
    }
}

crate::ktest!(
    fn inet_options_table_and_tcp_fionread() {
        use super::tcp::ktest_support::{connected, linger_zero, listener, loopback, send, tcp};
        use crate::linux::process;
        use crate::{kassert, kassert_eq};
        use core::time::Duration as StdDuration;

        // Sub-millisecond positive timeouts round up to at least 1 ms (HZ=1000).
        let before = crate::time::now_ns();
        let dl = deadline(Timeout::Duration(StdDuration::from_micros(1))).ok_or("expected finite deadline")?;
        kassert!(dl >= before + TIMEOUT_TICK_NS);
        kassert_eq!(deadline(Timeout::Immediate), Some(0));
        kassert_eq!(deadline(Timeout::Infinite), None);

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let t4 = tcp(false)?;
            let t6 = tcp(true)?;
            let u4 = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open udp4")?;
            let u6 = InetSocket::new(Family::Inet6, Proto::Udp).map_err(|_| "open udp6")?;

            // Defaults on TCP and UDP sockets.
            kassert_eq!(t4.get_opt(SockOpt::Debug), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::DontRoute), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::OobInline), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::KeepAlive), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::Broadcast), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1)));
            kassert_eq!(t4.get_opt(SockOpt::SndLowat), Ok(OptVal::Int(1)));
            kassert_eq!(t4.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 0, linger: 0 })));
            kassert_eq!(t4.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(131_072)));
            kassert_eq!(t4.get_opt(SockOpt::RcvBuf), Ok(OptVal::Int(131_072)));
            kassert_eq!(u4.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(212_992)));
            kassert_eq!(u4.get_opt(SockOpt::RcvBuf), Ok(OptVal::Int(212_992)));
            kassert_eq!(t4.get_opt(SockOpt::TcpNoDelay), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::TcpCork), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::TcpKeepIdle), Ok(OptVal::Int(7200)));
            kassert_eq!(t4.get_opt(SockOpt::TcpKeepIntvl), Ok(OptVal::Int(75)));
            kassert_eq!(t4.get_opt(SockOpt::TcpKeepCnt), Ok(OptVal::Int(9)));
            kassert_eq!(t4.get_opt(SockOpt::TcpQuickAck), Ok(OptVal::Int(1)));
            kassert_eq!(t4.get_opt(SockOpt::TcpUserTimeout), Ok(OptVal::Int(0)));
            kassert_eq!(t4.get_opt(SockOpt::IpTtl), Ok(OptVal::Int(64)));
            kassert_eq!(t6.get_opt(SockOpt::Ipv6UnicastHops), Ok(OptVal::Int(64)));
            kassert_eq!(t6.get_opt(SockOpt::Ipv6V6Only), Ok(OptVal::Int(0)));

            // SOL_SOCKET round-trips on both TCP and UDP, including SO_LINGER and SO_KEEPALIVE.
            for sock in [&t4, &u4] {
                kassert_eq!(sock.set_opt(SockOpt::Debug, &OptVal::Int(7)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Debug), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::OobInline, &OptVal::Int(3)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::OobInline), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::KeepAlive, &OptVal::Int(1)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::KeepAlive), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::RcvLowat, &OptVal::Int(0)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::RcvLowat, &OptVal::Int(-5)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(i32::MAX)));
                kassert_eq!(sock.set_opt(SockOpt::RcvLowat, &OptVal::Int(64)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(64)));
                kassert_eq!(sock.get_opt(SockOpt::SndLowat), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 1, linger: 5 })), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 1, linger: 5 })));
                kassert_eq!(sock.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 1, linger: -1 })), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 1, linger: i32::MAX })));
                kassert_eq!(sock.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 0, linger: 9 })), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 0, linger: 0 })));
                kassert_eq!(sock.get_opt(SockOpt::SndBufForce), Err(errno::ENOPROTOOPT));
                kassert_eq!(sock.get_opt(SockOpt::RcvBufForce), Err(errno::ENOPROTOOPT));
            }

            // TCP-level options and boundary validation (preventing u16/u32 wrap).
            kassert_eq!(t4.set_opt(SockOpt::TcpNoDelay, &OptVal::Int(2)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpNoDelay), Ok(OptVal::Int(1)));
            kassert_eq!(t4.set_opt(SockOpt::TcpCork, &OptVal::Int(1)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpCork), Ok(OptVal::Int(1)));
            kassert_eq!(t4.set_opt(SockOpt::TcpMaxSeg, &OptVal::Int(87)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpMaxSeg, &OptVal::Int(32768)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpMaxSeg, &OptVal::Int(65536)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpMaxSeg, &OptVal::Int(-1)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpMaxSeg, &OptVal::Int(1200)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpMaxSeg), Ok(OptVal::Int(1200)));
            kassert_eq!(t4.set_opt(SockOpt::TcpMaxSeg, &OptVal::Int(0)), Ok(()));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepIdle, &OptVal::Int(0)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepIdle, &OptVal::Int(32768)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepIdle, &OptVal::Int(-1)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepIdle, &OptVal::Int(120)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpKeepIdle), Ok(OptVal::Int(120)));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepIntvl, &OptVal::Int(0)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepIntvl, &OptVal::Int(32768)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepIntvl, &OptVal::Int(15)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpKeepIntvl), Ok(OptVal::Int(15)));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepCnt, &OptVal::Int(0)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepCnt, &OptVal::Int(128)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpKeepCnt, &OptVal::Int(5)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpKeepCnt), Ok(OptVal::Int(5)));
            kassert_eq!(t4.set_opt(SockOpt::TcpQuickAck, &OptVal::Int(0)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpQuickAck), Ok(OptVal::Int(0)));
            kassert_eq!(t4.set_opt(SockOpt::TcpUserTimeout, &OptVal::Int(-1)), Err(errno::EINVAL));
            kassert_eq!(t4.set_opt(SockOpt::TcpUserTimeout, &OptVal::Int(5000)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::TcpUserTimeout), Ok(OptVal::Int(5000)));

            // Cross-protocol and cross-family refusals (-ENOPROTOOPT).
            for tcp_opt in [
                SockOpt::TcpNoDelay,
                SockOpt::TcpCork,
                SockOpt::TcpMaxSeg,
                SockOpt::TcpKeepIdle,
                SockOpt::TcpKeepIntvl,
                SockOpt::TcpKeepCnt,
                SockOpt::TcpQuickAck,
                SockOpt::TcpUserTimeout,
            ] {
                kassert_eq!(u4.set_opt(tcp_opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                kassert_eq!(u4.get_opt(tcp_opt), Err(errno::ENOPROTOOPT));
            }
            for v6_opt in [SockOpt::Ipv6V6Only, SockOpt::Ipv6UnicastHops, SockOpt::Ipv6RecvErr] {
                kassert_eq!(t4.set_opt(v6_opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                kassert_eq!(t4.get_opt(v6_opt), Err(errno::ENOPROTOOPT));
            }
            for v4_opt in [SockOpt::IpTtl, SockOpt::IpRecvErr] {
                kassert_eq!(t6.set_opt(v4_opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                kassert_eq!(t6.get_opt(v4_opt), Err(errno::ENOPROTOOPT));
                kassert_eq!(u6.set_opt(v4_opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                kassert_eq!(u6.get_opt(v4_opt), Err(errno::ENOPROTOOPT));
            }
            kassert_eq!(t4.set_opt(SockOpt::PassCred, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
            kassert_eq!(t4.get_opt(SockOpt::PeerCred), Err(errno::ENOPROTOOPT));

            // IPV6_V6ONLY refused after bind (-EINVAL).
            kassert_eq!(t6.bind(&loopback(true, 0)), Ok(()));
            kassert_eq!(t6.set_opt(SockOpt::Ipv6V6Only, &OptVal::Int(1)), Err(errno::EINVAL));

            // TCP FIONREAD: unconnected -> 0, listener -> EINVAL, connected -> exact queued bytes.
            kassert_eq!(t4.fionread(), Ok(0));
            let (l, addr) = listener(false, 2)?;
            kassert_eq!(l.fionread(), Err(errno::EINVAL));
            let (c, s) = connected(&l, &addr, false)?;
            kassert_eq!(s.fionread(), Ok(0));
            kassert_eq!(send(&c, process::KTEST_USER_VA, b"fionread-12", 0), Ok(11));
            while s.fionread().unwrap_or(0) < 11 {
                crate::time::sleep(1_000_000);
            }
            kassert_eq!(s.fionread(), Ok(11));
            let mut out = [0u8; 11];
            kassert_eq!(super::tcp::ktest_support::recv(&s, process::KTEST_USER_VA + 4096, &mut out, 0, true), Ok(11));
            kassert_eq!(&out, b"fionread-12");
            kassert_eq!(s.fionread(), Ok(0));
            linger_zero(&c)?;
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);
