//! Internet socket identity, readiness and protocol dispatch (M9 B3, #474).
//! Protocol syscall semantics and socket() constructors belong in udp.rs
//! (C3), tcp.rs (C4), and icmp.rs (C6). Their shared append point is the
//! family/type/protocol match in sock::create_socket; Proto dispatch stays
//! fixed. Accept constructs children with lumen-net's listener_sizes(id).

use super::namespace::NetNs;
use super::sock::{RecvDone, RecvIo, SendIo, ShutdownHow, SockKind, SockOps, block_on};
use super::stack::EthDevice;
use super::stack::{NetStack, now};
use crate::linux::errno;
use crate::sync::{SleepMutex, SpinLock};
use crate::vfs::KernelPollHead;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use lumen_net::loopback;
use lumen_net::namespace::{Protocol, StackChoice, choose_stack};
use lumen_net::{
    BufSizes, Duration, IpAddress, IpEndpoint, NetError, NetOpt, OptQuery, PrepFor, Preps, Readiness, RecvTicket,
    SockId,
};
use lumen_sockabi::abi::{
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_PEEK, MSG_TRUNC,
};
use lumen_sockabi::{EchoedSockOpts, Family, LingerState, OptVal, SockAddr, SockOpt, Timeout};
use lumen_vfs::{AccessMode, PollGuard, PollMask, PollWaker, Pollable};

use super::icmp::IcmpState;
use super::tcp::TcpState;

/// Default reported TCP `SO_RCVBUF` (`ARCHITECTURE §7 "Memory"`). Also stands
/// in for `sysctl_tcp_rmem[2]` in `tcp_set_rcvlowat` before an explicit
/// `SO_RCVBUF` call (`131_072 >> 1 = 65_536`, a Lumen value/deviation: Linux's
/// default cap is 3 MiB and Linux also grows `sk_rcvbuf`).
pub(super) const DEFAULT_TCP_RCVBUF: i32 = 131_072;

pub enum Proto {
    Tcp(TcpState),
    Udp,
    Icmp(IcmpState),
}
impl Proto {
    pub const fn tcp() -> Self {
        Self::Tcp(TcpState::new())
    }
    fn transport(&self) -> lumen_net::Proto {
        match self {
            Self::Tcp(_) => lumen_net::Proto::Tcp,
            Self::Udp => lumen_net::Proto::Udp,
            Self::Icmp(state) => lumen_net::Proto::IcmpEcho { raw: state.is_raw() },
        }
    }
    fn default_reported_bufs(&self) -> (i32, i32) {
        // ARCHITECTURE §7 "Memory": reported defaults per protocol.
        match self {
            Self::Tcp(_) => (DEFAULT_TCP_RCVBUF, DEFAULT_TCP_RCVBUF),
            Self::Udp => (212_992, 212_992),
            Self::Icmp(_) => (8192, 8192),
        }
    }
    fn protocol(&self, family: Family) -> i32 {
        match self {
            Self::Tcp(_) => IPPROTO_TCP,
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
    /// Reported `SO_RCVBUF`; after a forced `SO_RCVBUFFORCE` set, TCP's
    /// `SO_RCVLOWAT` cap (`rcvbuf >> 1`) can exceed the real allocation in `sizes.rx`.
    pub rcvbuf: i32,
    /// Set once `SO_RCVBUF`/`SO_RCVBUFFORCE` is called (`SOCK_RCVBUF_LOCK`).
    pub rcvbuf_locked: bool,
    pub sndtimeo: Timeout,
    pub rcvtimeo: Timeout,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    /// Stored `SO_LINGER` state (preserves seconds when toggled off).
    pub linger: LingerState,
    /// Echoed-only `SOL_SOCKET` options (`SO_DEBUG`, `SO_DONTROUTE`,
    /// `SO_OOBINLINE`, `SO_NO_CHECK`, `SO_RCVLOWAT`).
    pub echoed: EchoedSockOpts,
    /// Per-socket `SO_PASSCRED` flag (not inherited across TCP `accept`,
    /// matching Linux v6.12 `struct socket` `SOCK_PASSCRED`, `net/core/sock.c:1212`;
    /// Linux 6.16 later restricts `SO_PASS*` to AF_UNIX/AF_NETLINK/AF_BLUETOOTH).
    /// Stored and reported only on inet (no `SCM_CREDENTIALS` effect).
    pub passcred: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`IP_RECVERR`: stored; no error queues).
    pub ip_recv_err: bool,
    /// Echoed-only: ARCHITECTURE §8 "Options (C5)" (`IPV6_RECVERR`: stored; no error queues).
    pub ipv6_recv_err: bool,
    /// Separate `SOL_IP` `IP_TTL` (`inet->uc_ttl`) for `AF_INET6` sockets
    /// (Linux v6.12 `ipv6_setsockopt`/`ipv6_getsockopt` keep `uc_ttl` distinct
    /// from `np->hop_limit`). Echoed only on `AF_INET6` (deviation: smoltcp has
    /// one `hop_limit` per socket, used by `IPV6_UNICAST_HOPS`).
    pub ip_ttl: u8,
    /// Independent IPv4/IPv6 receive flags and multicast defaults (#544).
    pub datagram: lumen_sockabi::opt::DatagramOptions,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Location {
    id: SockId,
    choice: Option<StackChoice>,
}

pub struct InetSocket {
    location: SpinLock<Location>,
    route_lock: SleepMutex<()>,
    namespace: Arc<NetNs>,
    udp_ephemeral: AtomicBool,
    weak: Weak<InetSocket>,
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
    #[cfg(feature = "ktest")]
    test_datagram_peer: SpinLock<Option<IpEndpoint>>,
    #[cfg(feature = "ktest")]
    old_alive_at_publish: AtomicBool,
}
fn transport_family(family: Family) -> Result<lumen_net::Family, u32> {
    match family {
        Family::Inet => Ok(lumen_net::Family::V4),
        Family::Inet6 => Ok(lumen_net::Family::V6),
        _ => Err(errno::EAFNOSUPPORT),
    }
}
impl InetSocket {
    pub fn new(family: Family, proto: Proto) -> Result<Arc<Self>, u32> {
        let transport_family = transport_family(family)?;
        NetStack::try_get().ok_or(errno::ENETDOWN)?;
        let namespace = super::namespace::current();
        if matches!(proto, Proto::Icmp(_)) && namespace.policy().is_some() {
            return Err(errno::EACCES);
        }
        let net = namespace.stack();
        let id = net.with(|s| s.open(transport_family, proto.transport())).map_err(net_errno)?;
        Ok(Self::from_id_with_namespace(id, family, proto, BufSizes::default(), namespace))
    }
    #[cfg(feature = "ktest")]
    pub(super) fn from_id(id: SockId, family: Family, proto: Proto, sizes: BufSizes) -> Arc<Self> {
        Self::from_id_with_namespace(id, family, proto, sizes, super::namespace::current())
    }
    fn from_id_with_namespace(
        id: SockId,
        family: Family,
        proto: Proto,
        sizes: BufSizes,
        namespace: Arc<NetNs>,
    ) -> Arc<Self> {
        let (sndbuf, rcvbuf) = proto.default_reported_bufs();
        Self::from_id_in(
            id,
            family,
            proto,
            InetOpts {
                sizes,
                sndbuf,
                rcvbuf,
                rcvbuf_locked: false,
                sndtimeo: Timeout::Infinite,
                rcvtimeo: Timeout::Infinite,
                reuse_addr: false,
                reuse_port: false,
                linger: LingerState::default(),
                echoed: EchoedSockOpts::default(),
                passcred: false,
                ip_recv_err: false,
                ipv6_recv_err: false,
                ip_ttl: 64,
                datagram: lumen_sockabi::opt::DatagramOptions::default(),
            },
            namespace,
            None,
        )
    }
    pub(super) fn from_id_in(
        id: SockId,
        family: Family,
        proto: Proto,
        opts: InetOpts,
        namespace: Arc<NetNs>,
        choice: Option<StackChoice>,
    ) -> Arc<Self> {
        let sock = Arc::new_cyclic(|weak| Self {
            location: SpinLock::new(Location { id, choice }),
            route_lock: SleepMutex::new(()),
            namespace,
            udp_ephemeral: AtomicBool::new(false),
            weak: weak.clone(),
            family,
            proto,
            send_lock: SleepMutex::new(()),
            recv_lock: SleepMutex::new(()),
            opts: SpinLock::new(opts),
            poll: KernelPollHead::new(),
            released: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            test_readiness: SpinLock::new(None),
            #[cfg(feature = "ktest")]
            test_datagram_peer: SpinLock::new(None),
            #[cfg(feature = "ktest")]
            old_alive_at_publish: AtomicBool::new(false),
        });
        sock.net().register(id, &sock);
        sock
    }
    pub fn id(&self) -> SockId {
        self.location.lock().id
    }
    pub(super) fn net(&self) -> &NetStack {
        let choice = self.location.lock().choice;
        self.stack_for(choice)
    }
    fn stack_for(&self, choice: Option<StackChoice>) -> &NetStack {
        if choice == Some(StackChoice::Uplink) { NetStack::get() } else { self.namespace.stack() }
    }
    pub(super) fn accepted(&self, id: SockId, proto: Proto, opts: InetOpts) -> Arc<Self> {
        let choice = self.location.lock().choice;
        Self::from_id_in(id, self.family, proto, opts, self.namespace.clone(), choice)
    }
    fn protocol(&self) -> Protocol {
        // ICMP cannot use an uplink; its policy protocol is unreachable.
        if matches!(self.proto, Proto::Tcp(_)) { Protocol::Tcp } else { Protocol::Udp }
    }
    fn select(&self, addr: Option<IpAddress>) -> Result<(), u32> {
        let _route = self.route_lock.lock();
        let current = *self.location.lock();
        let choice = choose_stack(current.choice, self.namespace.is_initial(), self.namespace.policy().is_some(), addr)
            .map_err(net_errno)?;
        if choice == StackChoice::Uplink {
            return Err(errno::EACCES);
        }
        self.location.lock().choice = Some(choice);
        Ok(())
    }

    /// Reserve a provisional uplink slot. No observer sees the new identity
    /// until the caller accepts the operation under the address generation.
    fn provisional(&self, old: Location, peer: IpEndpoint) -> Result<Location, NetError> {
        if lumen_net::canonical(peer.addr).is_unspecified() || (peer.port == 0 && !matches!(self.proto, Proto::Icmp(_)))
        {
            return Ok(old);
        }
        let rehome =
            self.udp_ephemeral.load(Ordering::Acquire) && old.choice == Some(StackChoice::Own) && !loopback(peer.addr);
        let choice = choose_stack(
            if rehome { None } else { old.choice },
            self.namespace.is_initial(),
            self.namespace.policy().is_some(),
            Some(peer.addr),
        )?;
        if choice == StackChoice::Uplink && matches!(self.proto, Proto::Icmp(_)) {
            return Err(NetError::Acces);
        }
        if old.choice.is_some() && !rehome {
            return Ok(old);
        }
        if choice != StackChoice::Uplink {
            return Ok(Location { id: old.id, choice: Some(choice) });
        }
        let state = self
            .namespace
            .stack()
            .with(|s| if rehome { s.udp_rehome_state(old.id) } else { s.unbound_state(old.id) })?;
        NetStack::get().with(|s| {
            let id = s.open(transport_family(self.family).expect("inet family"), self.proto.transport())?;
            s.install_unbound_state(id, state).expect("fresh slot");
            if let Err(e) = s.restrict_to_eth(id, peer.addr) {
                s.cancel_open(id, now());
                return Err(e);
            }
            Ok(Location { id, choice: Some(choice) })
        })
    }

    fn finish_route(&self, old: Location, next: Location, accepted: bool) {
        let migrated = next.choice == Some(StackChoice::Uplink) && old.choice != next.choice;
        if !accepted {
            if migrated {
                NetStack::get().with(|s| s.cancel_open(next.id, now()));
            }
            return;
        }
        *self.location.lock() = next;
        self.udp_ephemeral.store(false, Ordering::Release);
        if migrated {
            let own = self.namespace.stack();
            NetStack::get().register(next.id, &self.weak.upgrade().expect("live socket"));
            #[cfg(feature = "ktest")]
            self.old_alive_at_publish.store(own.with(|s| s.contains(old.id)), Ordering::Relaxed);
            own.unregister(old.id);
            own.with(|s| s.close(old.id, false, now()));
        }
    }
    pub(super) fn bind_commit(
        &self,
        stack: &mut lumen_net::Stack<EthDevice>,
        id: SockId,
        req: lumen_net::BindReq,
        preps: Preps<'_>,
    ) -> Result<(), NetError> {
        let old = *self.location.lock();
        if old.choice == Some(StackChoice::Uplink) {
            return Err(NetError::Inval);
        }
        let choice = choose_stack(old.choice, self.namespace.is_initial(), false, req.addr)?;
        stack.bind(id, req, preps, now())?;
        self.location.lock().choice = Some(choice);
        self.udp_ephemeral.store(
            matches!(self.proto, Proto::Udp) && req.addr.is_none_or(|a| a.is_unspecified()) && req.port == 0,
            Ordering::Release,
        );
        Ok(())
    }

    #[cfg(feature = "ktest")]
    pub(super) fn proto(&self) -> &Proto {
        &self.proto
    }
    pub fn buffer_sizes(&self) -> BufSizes {
        self.opts.lock().sizes
    }
    pub(super) fn opts(&self) -> &SpinLock<InetOpts> {
        &self.opts
    }
    /// Inline mutations notify only after releasing inner. No interface is
    /// polled here (`send_datagram` and `release` run bounded loopback passes after
    /// releasing `send_lock` and `inner`); changed events stay listed in
    /// `Stack::dirty` for the net thread or an inline loopback drain.
    /// Never drop an InetSocket or call from_id_in inside this closure.
    /// This takes the sleeping route lock; poll callbacks must use query().
    pub fn with<R>(&self, f: impl FnOnce(&mut lumen_net::Stack<EthDevice>, SockId) -> R) -> R {
        let route = self.route_lock.lock();
        let net = self.net();
        let result = net.with(|stack| f(stack, self.id()));
        drop(route);
        self.notify();
        net.kick();
        result
    }
    /// Reads stack state without notifying or kicking the worker.
    /// Never drop an InetSocket or call from_id_in/accepted inside this closure.
    pub fn query<R>(&self, f: impl FnOnce(&lumen_net::Stack<EthDevice>, SockId) -> R) -> R {
        let location = *self.location.lock();
        self.query_from(location, f)
    }
    fn query_from<R>(&self, mut location: Location, f: impl FnOnce(&lumen_net::Stack<EthDevice>, SockId) -> R) -> R {
        // A snapshot taken just before migration may wait for the old stack.
        // Revalidate under 9b before reading its slot; never sleep on route_lock.
        let mut f = Some(f);
        loop {
            if let Some(result) = self.stack_for(location.choice).with(|stack| {
                if *self.location.lock() != location {
                    return None;
                }
                Some(f.take().expect("query called once")(stack, location.id))
            }) {
                return result;
            }
            location = *self.location.lock();
        }
    }
    /// Event hints include every possibly changed direction; poll reads the
    /// actual level again. Never called under the stack lock.
    pub fn notify(&self) {
        self.poll.notify(PollMask::ALWAYS_READY | PollMask::RDHUP | PollMask::HUP | PollMask::ERR);
    }
    /// Whether this socket accepts `SOL_IP` options: `AF_INET`, or non-raw
    /// `AF_INET6` (Linux v6.12 `net/ipv6/ipv6_sockglue.c` `ipv6_setsockopt` /
    /// `ipv6_getsockopt` forward `SOL_IP` when `sk->sk_type != SOCK_RAW`).
    fn accepts_sol_ip(&self) -> bool {
        self.family == Family::Inet || (self.family == Family::Inet6 && self.kind() != SockKind::Raw)
    }
    /// Reject options at an unsupported IP level before inspecting their values.
    fn option_family_guard(&self, opt: SockOpt, setting: bool) -> Result<(), u32> {
        use lumen_sockabi::opt::{DatagramFamily, DatagramOptions};
        let family = DatagramOptions::family(opt).or(match opt {
            SockOpt::Ipv6V6Only | SockOpt::Ipv6UnicastHops | SockOpt::Ipv6RecvErr => Some(DatagramFamily::V6),
            SockOpt::IpTos | SockOpt::IpTtl | SockOpt::IpRecvErr | SockOpt::IpAddMembership => Some(DatagramFamily::V4),
            _ => None,
        });
        match family {
            Some(DatagramFamily::V6) if self.family != Family::Inet6 => {
                Err(if setting { errno::ENOPROTOOPT } else { errno::EOPNOTSUPP })
            }
            Some(DatagramFamily::V4) if !self.accepts_sol_ip() => Err(errno::ENOPROTOOPT),
            _ if matches!(self.proto, Proto::Icmp(_)) && DatagramOptions::is_receive(opt) => Err(errno::ENOPROTOOPT),
            _ => Ok(()),
        }
    }
    /// Apply a socket option shared across inet protocols (`SO_RCVTIMEO`,
    /// `SO_SNDTIMEO`, `SO_LINGER`, `SO_KEEPALIVE`, `SO_PASSCRED`,
    /// `SO_REUSEADDR`, `SO_REUSEPORT`, `SO_SNDBUF`/`SO_RCVBUF` and `*FORCE`
    /// with Linux doubling, `SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`,
    /// `SO_NO_CHECK`, `SO_RCVLOWAT`, `IP_RECVERR`/`IPV6_RECVERR`,
    /// `IP_TTL`/`IPV6_UNICAST_HOPS`, `IP_TOS`, `SO_BROADCAST`, `IPV6_V6ONLY`).
    /// Includes IP_PKTINFO/IP_RECVTOS/IP_RECVORIGDSTADDR, IPV6_RECVPKTINFO/
    /// IPV6_RECVTCLASS/IPV6_RECVORIGDSTADDR and IP/IPv6 multicast TTL/hops/loop.
    /// Returns `None` for protocol-specific or unsupported options. Shared
    /// with C3/C4/C6.
    pub(super) fn set_common_opt(&self, opt: SockOpt, val: &OptVal) -> Option<Result<(), u32>> {
        if let Err(e) = self.option_family_guard(opt, true) {
            return Some(Err(e));
        }
        if opt == SockOpt::IpAddMembership {
            if self.kind() == SockKind::Stream {
                return Some(Err(errno::EPROTO));
            }
            let OptVal::Membership(req) = val else {
                return Some(Err(errno::EINVAL));
            };
            // Linux ip_mc_join_group rejects non-multicast group addresses.
            // Actual multicast routes and group delivery are outside M9.
            return Some(Err(if req.group.is_multicast() { errno::ENODEV } else { errno::EINVAL }));
        }
        if lumen_sockabi::opt::DatagramOptions::family(opt).is_some() {
            if self.kind() == SockKind::Stream && matches!(opt, SockOpt::IpMulticastTtl | SockOpt::Ipv6MulticastHops) {
                return Some(Err(if opt == SockOpt::Ipv6MulticastHops { errno::ENOPROTOOPT } else { errno::EINVAL }));
            }
            return Some(self.opts.lock().datagram.set(opt, val).map_err(|e| e.to_errno()));
        }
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
            // Linux v6.12 net/core/sock.c (`sk_setsockopt`, `SO_LINGER`):
            // toggling `onoff == 0` clears `SOCK_LINGER` while preserving
            // previously stored seconds; negative `l_linger` when enabled
            // clamps to `i32::MAX` (graceful close, not abortive RST).
            let linger = LingerState::active_secs_for(*l).map(Duration::from_secs);
            let res = self.with(|s, id| s.set_opt(id, NetOpt::Linger(linger), now())).map_err(net_errno);
            if res.is_ok() {
                self.opts.lock().linger.apply(*l);
            }
            return Some(res);
        }
        {
            if let Err(e) = super::sock::check_debug_cap(opt, val) {
                return Some(Err(e));
            }
            // TCP sockets always supply their `tcp_set_rcvlowat` cap base so
            // `SO_RCVLOWAT` can never bypass TCP's cap.
            let mut opts = self.opts.lock();
            let tcp_cap = matches!(self.proto, Proto::Tcp(_))
                .then(|| if opts.rcvbuf_locked { opts.rcvbuf } else { DEFAULT_TCP_RCVBUF });
            if let Some(res) = opts.echoed.set(opt, val, tcp_cap) {
                return Some(res.map_err(|e| e.to_errno()));
            }
        }
        let family = self.family;
        let allow_sol_ip = self.accepts_sol_ip();
        let is_common = match opt {
            SockOpt::IpTtl | SockOpt::IpTos | SockOpt::IpRecvErr => allow_sol_ip,
            SockOpt::Ipv6UnicastHops | SockOpt::Ipv6V6Only | SockOpt::Ipv6RecvErr => family == Family::Inet6,
            SockOpt::Broadcast
            | SockOpt::KeepAlive
            | SockOpt::PassCred
            | SockOpt::ReuseAddr
            | SockOpt::ReusePort
            | SockOpt::SndBuf
            | SockOpt::SndBufForce
            | SockOpt::RcvBuf
            | SockOpt::RcvBufForce => true,
            _ => false,
        };
        if !is_common {
            return None;
        }
        let Some(value) = val.as_int() else {
            return Some(Err(errno::EINVAL));
        };
        let transport = match opt {
            // Linux v6.12 net/ipv4/ip_sockglue.c (`do_ip_setsockopt`, `IP_TTL`)
            // rejects 0 with -EINVAL; net/ipv6/ipv6_sockglue.c
            // (`do_ipv6_setsockopt`, `IPV6_UNICAST_HOPS`) rejects only
            // `val > 255 || val < -1`, allowing 0. On AF_INET6 sockets `IP_TTL`
            // writes `inet->uc_ttl` (`opts.ip_ttl`), separate from `np->hop_limit`.
            SockOpt::IpTtl => {
                if !(-1..=255).contains(&value) || value == 0 {
                    return Some(Err(errno::EINVAL));
                }
                let ttl = if value == -1 { 64 } else { value as u8 };
                if family == Family::Inet6 {
                    self.opts.lock().ip_ttl = ttl;
                    return Some(Ok(()));
                }
                Some(NetOpt::Ttl(ttl))
            }
            SockOpt::Ipv6UnicastHops => {
                if !(-1..=255).contains(&value) {
                    return Some(Err(errno::EINVAL));
                }
                Some(NetOpt::Ttl(if value == -1 { 64 } else { value as u8 }))
            }
            SockOpt::Ipv6V6Only => Some(NetOpt::V6Only(value != 0)),
            SockOpt::Broadcast => Some(NetOpt::Broadcast(value != 0)),
            SockOpt::KeepAlive => Some(NetOpt::KeepAlive(value != 0)),
            SockOpt::IpTos => Some(NetOpt::Tos(value as u8)),
            _ => None,
        };
        if let Some(opt) = transport {
            return Some(self.with(|s, id| s.set_opt(id, opt, now())).map_err(net_errno));
        }
        if matches!(opt, SockOpt::SndBuf | SockOpt::SndBufForce | SockOpt::RcvBuf | SockOpt::RcvBufForce) {
            let sz = match super::sock::sock_buf_size(opt, value) {
                Ok(sz) => sz,
                Err(e) => return Some(Err(e)),
            };
            let mut opts = self.opts.lock();
            match opt {
                SockOpt::SndBuf | SockOpt::SndBufForce => {
                    opts.sndbuf = sz.reported;
                    opts.sizes.tx = sz.alloc;
                }
                SockOpt::RcvBuf | SockOpt::RcvBufForce => {
                    opts.rcvbuf = sz.reported;
                    opts.rcvbuf_locked = true;
                    opts.sizes.rx = sz.alloc;
                }
                _ => unreachable!(),
            }
            return Some(Ok(()));
        }
        let mut opts = self.opts.lock();
        match opt {
            SockOpt::PassCred => opts.passcred = value != 0,
            SockOpt::ReuseAddr => opts.reuse_addr = value != 0,
            SockOpt::ReusePort => opts.reuse_port = value != 0,
            SockOpt::IpRecvErr => opts.ip_recv_err = value != 0,
            SockOpt::Ipv6RecvErr => opts.ipv6_recv_err = value != 0,
            _ => return None,
        }
        Some(Ok(()))
    }
    /// Read a socket option shared across inet protocols (`SO_ERROR`,
    /// `SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`, `SO_ACCEPTCONN`, `SO_LINGER`,
    /// `SO_KEEPALIVE`, `SO_PASSCRED`, `SO_PEERCRED`, `SO_REUSEADDR`,
    /// `SO_REUSEPORT`, `SO_SNDBUF`, `SO_RCVBUF`, `SO_RCVTIMEO`, `SO_SNDTIMEO`,
    /// `SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`, `SO_NO_CHECK`,
    /// `SO_RCVLOWAT`, `SO_SNDLOWAT`, `IP_RECVERR`/`IPV6_RECVERR`, `IP_TTL`/
    /// `IPV6_UNICAST_HOPS`, `IP_TOS`, `SO_BROADCAST`, `IPV6_V6ONLY`). TCP (C4)
    /// intercepts `SO_ACCEPTCONN` before calling this when listening. Returns
    /// `None` for protocol-specific or unsupported options. Shared with
    /// C3/C4/C6. Includes IP_PKTINFO/IP_RECVTOS/IP_RECVORIGDSTADDR,
    /// IPV6_RECVPKTINFO/IPV6_RECVTCLASS/IPV6_RECVORIGDSTADDR and multicast TTL/hops/loop.
    pub(super) fn get_common_opt(&self, opt: SockOpt) -> Option<Result<OptVal, u32>> {
        if let Err(e) = self.option_family_guard(opt, false) {
            return Some(Err(e));
        }
        if let Some(value) = self.opts.lock().datagram.get(opt) {
            return Some(Ok(value));
        }
        if opt == SockOpt::Error {
            return Some(Ok(OptVal::Int(self.with(|s, id| s.take_error(id)).map_or(0, |e| net_errno(e) as i32))));
        }
        let family = self.family;
        let allow_sol_ip = self.accepts_sol_ip();
        let query = match opt {
            SockOpt::IpTtl if family == Family::Inet => Some(OptQuery::Ttl),
            SockOpt::Ipv6UnicastHops if family == Family::Inet6 => Some(OptQuery::Ttl),
            SockOpt::Ipv6V6Only if family == Family::Inet6 => Some(OptQuery::V6Only),
            SockOpt::Broadcast => Some(OptQuery::Broadcast),
            SockOpt::KeepAlive => Some(OptQuery::KeepAlive),
            SockOpt::IpTos if allow_sol_ip => Some(OptQuery::Tos),
            _ => None,
        };
        if let Some(query) = query {
            return Some(self.query(|s, id| s.get_opt(id, query)).map_err(net_errno).and_then(|v| match v {
                NetOpt::Ttl(v) | NetOpt::Tos(v) => Ok(OptVal::Int(i32::from(v))),
                NetOpt::V6Only(v) | NetOpt::Broadcast(v) | NetOpt::KeepAlive(v) => Ok(OptVal::Int(i32::from(v))),
                _ => {
                    log::error!(target: "net", "unexpected NetOpt for {query:?}: {v:?}");
                    debug_assert!(false, "unexpected NetOpt for {query:?}: {v:?}");
                    Err(errno::EIO)
                }
            }));
        }
        let opts = self.opts.lock();
        if let Some(v) = opts.echoed.get(opt) {
            return Some(Ok(v));
        }
        Some(Ok(match opt {
            SockOpt::Type => OptVal::Int(self.kind().to_raw()),
            SockOpt::Domain => OptVal::Int(i32::from(family.to_raw())),
            SockOpt::Protocol => OptVal::Int(self.proto.protocol(family)),
            SockOpt::AcceptConn => OptVal::Int(0),
            SockOpt::Linger => OptVal::Linger(opts.linger.to_linger()),
            SockOpt::PassCred => OptVal::Int(i32::from(opts.passcred)),
            SockOpt::PeerCred => OptVal::Ucred(super::sock::invalid_abi_cred()),
            SockOpt::ReuseAddr => OptVal::Int(i32::from(opts.reuse_addr)),
            SockOpt::ReusePort => OptVal::Int(i32::from(opts.reuse_port)),
            SockOpt::SndBuf => OptVal::Int(opts.sndbuf),
            SockOpt::RcvBuf => OptVal::Int(opts.rcvbuf),
            SockOpt::RcvTimeo => OptVal::Timeout(opts.rcvtimeo),
            SockOpt::SndTimeo => OptVal::Timeout(opts.sndtimeo),
            SockOpt::IpTtl if allow_sol_ip => OptVal::Int(i32::from(opts.ip_ttl)),
            SockOpt::IpRecvErr if allow_sol_ip => OptVal::Int(i32::from(opts.ip_recv_err)),
            SockOpt::Ipv6RecvErr if family == Family::Inet6 => OptVal::Int(i32::from(opts.ipv6_recv_err)),
            _ => return None,
        }))
    }
    #[cfg(feature = "ktest")]
    pub fn set_test_readiness(&self, readiness: Readiness) {
        *self.test_readiness.lock() = Some(readiness);
    }
}

/// Native packet address; unlike peer names this never maps IPv4 to IPv6.
pub(super) fn native_address(ep: IpEndpoint) -> core::net::SocketAddr {
    core::net::SocketAddr::new(
        match ep.addr {
            IpAddress::Ipv4(addr) => addr.into(),
            IpAddress::Ipv6(addr) => addr.into(),
        },
        ep.port,
    )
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
    fn net_namespace(&self) -> Arc<super::namespace::NetNs> {
        self.namespace.clone()
    }
    fn family(&self) -> Family {
        self.family
    }
    fn kind(&self) -> SockKind {
        match &self.proto {
            Proto::Tcp(_) => SockKind::Stream,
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
        let ep = endpoint(self.family(), addr)?;
        if self.location.lock().choice == Some(StackChoice::Uplink) {
            return Err(errno::EINVAL);
        }
        let usable =
            self.namespace.stack().with(|s| s.local(ep.addr)) && (self.namespace.is_initial() || loopback(ep.addr));
        if !ep.addr.is_unspecified() && !usable {
            return Err(errno::EADDRNOTAVAIL);
        }
        let port = match addr {
            SockAddr::Inet(a) => a.port(),
            SockAddr::Inet6 { port, .. } => *port,
            _ => 0,
        };
        if !matches!(self.proto, Proto::Icmp(_))
            && port != 0
            && port < 1024
            && !crate::vfs::cred::current().capable(lumen_cred::CAP_NET_BIND_SERVICE)
        {
            return Err(errno::EACCES);
        }
        match &self.proto {
            Proto::Tcp(_) => super::tcp::bind(self, addr),
            Proto::Udp => super::udp::bind(self, addr),
            Proto::Icmp(state) => state.bind(self, addr),
        }
    }
    fn listen(&self, backlog: i32) -> Result<(), u32> {
        // Defence in depth: a listener is never reachable from the uplink.
        if self.namespace.policy().is_some() && matches!(self.proto, Proto::Tcp(_)) {
            let ep = self.query(|s, id| s.local_endpoint(id));
            if ep.is_none_or(|ep| !loopback(ep.addr)) {
                return Err(errno::EACCES);
            }
        }
        if self.location.lock().choice.is_none() {
            self.select(None)?;
        }
        match &self.proto {
            Proto::Tcp(_) => super::tcp::listen(self, backlog),
            Proto::Udp => super::udp::listen(self, backlog),
            Proto::Icmp(state) => state.listen(self, backlog),
        }
    }
    fn accept(&self, nonblock: bool) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
        match &self.proto {
            Proto::Tcp(state) => super::tcp::accept(self, state, nonblock),
            Proto::Udp => super::udp::accept(self, nonblock),
            Proto::Icmp(state) => state.accept(self, nonblock),
        }
    }
    fn connect(&self, addr: &SockAddr, nonblock: bool) -> Result<(), u32> {
        if matches!(self.proto, Proto::Tcp(_)) && self.query(|s, id| s.connect_is_complete(id)) {
            return Err(errno::EISCONN);
        }
        if matches!(self.proto, Proto::Tcp(_)) && self.query(|s, id| s.connect_in_progress(id)) {
            return Err(errno::EALREADY);
        }
        let result = match &self.proto {
            Proto::Tcp(_) => super::tcp::connect(self, addr, nonblock),
            Proto::Udp => super::udp::connect(self, addr, nonblock),
            Proto::Icmp(state) => state.connect(self, addr, nonblock),
        };
        if result.is_ok() {
            self.udp_ephemeral.store(false, Ordering::Release);
        }
        result
    }
    fn disconnect(&self) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp(state) => super::tcp::disconnect(self, state),
            Proto::Udp => super::udp::disconnect(self),
            Proto::Icmp(state) => state.disconnect(self),
        }
    }
    fn send(&self, io: &mut SendIo<'_>) -> Result<usize, u32> {
        match &self.proto {
            Proto::Tcp(_) => super::tcp::send(self, io),
            Proto::Udp => super::udp::send(self, io),
            Proto::Icmp(state) => state.send(self, io),
        }
    }
    fn recv(&self, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
        match &self.proto {
            Proto::Tcp(_) => super::tcp::recv(self, io),
            Proto::Udp => super::udp::recv(self, io),
            Proto::Icmp(state) => state.recv(self, io),
        }
    }
    fn shutdown(&self, how: ShutdownHow) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp(state) => super::tcp::shutdown(self, state, how),
            Proto::Udp => super::udp::shutdown(self, how),
            Proto::Icmp(state) => state.shutdown(self, how),
        }
    }
    fn local_name(&self) -> Result<SockAddr, u32> {
        match &self.proto {
            Proto::Tcp(_) => super::tcp::local_name(self),
            Proto::Udp => super::udp::local_name(self),
            Proto::Icmp(state) => state.local_name(self),
        }
    }
    fn peer_name(&self) -> Result<SockAddr, u32> {
        match &self.proto {
            Proto::Tcp(_) => super::tcp::peer_name(self),
            Proto::Udp => super::udp::peer_name(self),
            Proto::Icmp(state) => state.peer_name(self),
        }
    }
    fn set_opt(&self, opt: SockOpt, val: &OptVal) -> Result<(), u32> {
        match &self.proto {
            Proto::Tcp(state) => super::tcp::set_opt(self, state, opt, val),
            Proto::Udp => super::udp::set_opt(self, opt, val),
            Proto::Icmp(state) => state.set_opt(self, opt, val),
        }
    }
    fn get_opt(&self, opt: SockOpt) -> Result<OptVal, u32> {
        match &self.proto {
            Proto::Tcp(state) => super::tcp::get_opt(self, state, opt),
            Proto::Udp => super::udp::get_opt(self, opt),
            Proto::Icmp(state) => state.get_opt(self, opt),
        }
    }
    fn fionread(&self) -> Result<usize, u32> {
        match &self.proto {
            Proto::Tcp(_) => super::tcp::fionread(self),
            Proto::Udp => super::udp::fionread(self),
            Proto::Icmp(state) => state.fionread(self),
        }
    }
    fn tiocoutq(&self) -> Result<usize, u32> {
        // Not yet implemented for inet sockets (Linux v6.12 returns TCP
        // write-queue length / UDP `sk_wmem_alloc_get`); keep explicit `-ENOTTY`.
        Err(errno::ENOTTY)
    }
    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            let net = self.net();
            let id = self.id();
            net.flush_abortive_close(id);
            net.with(|s| s.close(id, false, now()));
            net.unregister(id);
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

#[derive(Clone, Copy)]
pub(super) enum Route {
    Local,
    Connect(IpEndpoint),
    Send(Option<IpEndpoint>),
}

/// Prepare transport buffers outside `NetStack::inner`, re-check the plan in
/// the commit hold, and drop any unused preparations after releasing
/// `NetStack::inner`. Shared with C3/C4/C6.
pub(super) fn prepared<P, S: PartialEq, R>(
    socket: &InetSocket,
    route: Route,
    mut plan: impl FnMut(&lumen_net::Stack<EthDevice>, SockId) -> Result<(usize, S), NetError>,
    mut make: impl FnMut(&S) -> Result<P, NetError>,
    mut commit: impl FnMut(
        &mut lumen_net::Stack<EthDevice>,
        SockId,
        usize,
        &S,
        &mut alloc::vec::IntoIter<P>,
        Option<Arc<lumen_net::namespace::NetPolicy>>,
    ) -> Result<R, NetError>,
) -> Result<R, NetError> {
    loop {
        let guard = socket.route_lock.lock();
        let old = *socket.location.lock();
        let peer = match route {
            Route::Local => None,
            Route::Connect(ep) => Some(ep),
            Route::Send(to) => to.or_else(|| socket.query(|s, id| s.remote_endpoint(id))),
        };
        let (next, grant) = if let Some(peer) = peer {
            let grant = socket.namespace.check_peer(peer, socket.protocol())?;
            (socket.provisional(old, peer)?, grant)
        } else {
            (old, None)
        };
        let net = socket.stack_for(next.choice);
        let id = next.id;
        let result = (|| {
            let (count, state) = net.with(|s| plan(s, id))?;
            let mut preps = Vec::new();
            preps.try_reserve_exact(count).map_err(|_| NetError::NoMem)?;
            for _ in 0..count {
                preps.push(make(&state)?);
            }
            let mut iter = preps.into_iter();
            #[cfg(feature = "ktest")]
            if grant.is_some() {
                super::stack::tun_tests::before_commit();
            }
            net.with(|s| {
                if grant.as_ref().is_some_and(|(g, _)| *g != s.address_generation())
                    || (matches!(route, Route::Send(None)) && peer != s.remote_endpoint(id))
                {
                    return Ok(None);
                }
                let (needed, current) = plan(s, id)?;
                if state != current || needed > iter.len() {
                    return Ok(None);
                }
                commit(s, id, needed, &current, &mut iter, grant.map(|(_, policy)| policy)).map(Some)
            })
        })();
        if peer.is_some() {
            socket.finish_route(old, next, matches!(result, Ok(Some(_)) | Err(NetError::InProgress)));
        }
        drop(guard);
        socket.notify();
        net.kick();
        if let Some(r) = result? {
            return Ok(r);
        }
    }
}

/// Convert a socket `Timeout` option into an absolute monotonic deadline for
/// `block_on`. Finite durations are already quantized up to whole ticks
/// derived from `lumen_sockabi::TIMEOUT_HZ` by `Timeval::to_timeout`, so no
/// additional rounding is performed here. Shared with `net::tcp`, `net::udp`,
/// `net::icmp`, `net::unix`, and splice retries after releasing pipe locks.
pub(crate) fn deadline(timeout: Timeout) -> Option<u64> {
    match timeout {
        Timeout::Infinite => None,
        Timeout::Immediate => Some(0),
        Timeout::Duration(d) => {
            let ns = d.as_nanos().min(u64::MAX as u128) as u64;
            Some(crate::time::now_ns().saturating_add(ns))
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

/// Shared `shutdown` for inet sockets (Linux v6.12 `net/ipv4/af_inet.c`
/// `inet_shutdown`).
pub(super) fn shutdown(socket: &InetSocket, how: ShutdownHow) -> Result<(), u32> {
    socket.with(|s, id| s.shutdown(id, shut(how), now())).map(|_| ()).map_err(net_errno)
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
    route: Route,
    mut needed: impl FnMut(&lumen_net::Stack<EthDevice>, SockId) -> usize,
    mut commit: impl FnMut(
        &mut lumen_net::Stack<EthDevice>,
        SockId,
        Preps<'_>,
        Option<Arc<lumen_net::namespace::NetPolicy>>,
    ) -> Result<R, NetError>,
) -> Result<R, NetError> {
    let budget = NetStack::get().budget();
    match &socket.proto {
        Proto::Udp => {
            let sizes = socket.buffer_sizes();
            prepared(
                socket,
                route,
                |s, id| Ok((needed(s, id), ())),
                |()| lumen_net::prepare_udp(budget, sizes),
                |s, id, _, (), iter, policy| commit(s, id, Preps::Udp(iter), policy),
            )
        }
        Proto::Icmp(_) => prepared(
            socket,
            route,
            |s, id| Ok((needed(s, id), ())),
            |()| lumen_net::prepare_icmp(budget),
            |s, id, _, (), iter, policy| commit(s, id, Preps::Icmp(iter), policy),
        ),
        Proto::Tcp(_) => {
            debug_assert!(false, "prepared_datagram called on TCP socket");
            Err(NetError::OpNotSupp)
        }
    }
}

/// Blocking/nonblocking datagram send loop shared by UDP and ICMP: acquires
/// `send_lock` only around each prepared commit and releases it across
/// `block_on`, waiting on `writable_to(id, to, data.len())`.
///
/// When the datagram routes to the loopback interface (`lo`), runs bounded
/// inline loopback delivery passes after releasing `send_lock` and
/// `NetStack::inner` (mirroring Linux's `loopback_xmit` -> `__netif_rx`,
/// `NET_RX` softirq on `local_bh_enable`) so loopback receivers see the
/// datagram before `sendto` returns without waiting for the net worker thread.
pub(super) fn send_datagram(
    socket: &InetSocket,
    data: &[u8],
    to: Option<IpEndpoint>,
    nonblock: bool,
    flags: u32,
    inline_loopback: bool,
) -> Result<usize, u32> {
    let dl = deadline(socket.opts().lock().sndtimeo);
    loop {
        let send = socket.send_lock.lock();
        let result = prepared_datagram(
            socket,
            Route::Send(to),
            |s, id| s.preps_needed(id, PrepFor::Send(to)),
            |s, id, p, policy| {
                let is_lo = s.routes_to_loopback(id, to);
                s.send_authorized(id, data, to, p, now(), policy).map(|n| (n, is_lo))
            },
        );
        drop(send);
        match result {
            Ok((n, is_lo)) => {
                // A successful local send fixes the socket to its own stack.
                socket.udp_ephemeral.store(false, Ordering::Release);
                if is_lo && inline_loopback {
                    socket.net().poll_loopback_inline(socket.id());
                }
                return Ok(n);
            }
            Err(NetError::WouldBlock) if !nonblock && flags & MSG_DONTWAIT == 0 => {
                // Wait for capacity on `to`'s routed interface (plus pending
                // errors, write shutdown, disconnect, or close), not aggregate
                // POLLOUT across an unused interface of a wildcard socket.
                block_on(socket, dl, || socket.query(|s, id| s.writable_to(id, to, data.len())))?;
            }
            // Autobind exhaustion also maps to EAGAIN, but must not wait/retry.
            Err(e) => return Err(net_errno(e)),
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
/// pending `SO_ERROR` first (Linux v6.12 `net/ipv4/udp.c` `__skb_recv_udp`),
/// stages outside `NetStack::inner`, retries `StaleTicket` from
/// `datagram_len`, copies to user memory outside the stack lock, and waits
/// without holding `recv_lock`. Denied peers are discarded here; before recv,
/// FIONREAD and poll may expose the length/readiness of a denied queued datagram.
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
            // Linux v6.12 net/ipv4/udp.c (`__skb_recv_udp`): report pending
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
                // The ktest supplies external source metadata on real queued
                // loopback datagrams; guestfwd itself cannot carry UDP.
                #[cfg(feature = "ktest")]
                let received = {
                    let mut received = received;
                    if let Some(peer) = *socket.test_datagram_peer.lock() {
                        received.from = Some(peer);
                    }
                    received
                };
                let choice = socket.location.lock().choice;
                if received.from.is_some_and(|peer| !socket.namespace.allows(peer, socket.protocol(), choice)) {
                    // PEEK must also discard forbidden datagrams, or the head never advances.
                    if io.flags & MSG_PEEK != 0 {
                        let _ = socket.with(|s, id| s.consume(id, ticket));
                    }
                    continue;
                }
                let copied = io.iov.copy_to_user(0, &data[..received.copied])?;
                let (v4, v6) = socket.opts.lock().datagram.receive();
                return Ok(RecvDone {
                    datagram: received.datagram.map(|meta| lumen_sockabi::opt::DatagramControl {
                        v4,
                        v6,
                        destination: native_address(meta.destination),
                        spec_dst: meta.spec_dst,
                        ifindex: meta.ifindex,
                        tos: meta.tos,
                    }),
                    bytes: if io.flags & MSG_TRUNC != 0 { received.full_len } else { copied },
                    msg_flags: if copied < received.full_len { MSG_TRUNC } else { 0 },
                    from: received.from.map(|ep| address(socket.family(), ep)),
                    rights: Vec::new(),
                    creds: None,
                });
            }
            RecvHead::Eof => {
                return Ok(RecvDone {
                    datagram: None,
                    bytes: 0,
                    msg_flags: 0,
                    from: None,
                    rights: Vec::new(),
                    creds: None,
                });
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
        use lumen_sockabi::{Linger, Timeval};

        // Timeval::to_timeout quantizes sub-millisecond positive timeouts up to
        // 1 ms (TIMEOUT_HZ = 1000), and deadline() adds the quantized duration.
        let one_us = Timeval { tv_sec: 0, tv_usec: 1 }.to_timeout().map_err(|_| "to_timeout")?;
        kassert_eq!(one_us, Timeout::from_duration(StdDuration::from_millis(1)));
        let before = crate::time::now_ns();
        let dl = deadline(one_us).ok_or("expected finite deadline")?;
        kassert!(dl >= before + 1_000_000);
        kassert_eq!(deadline(Timeout::Immediate), Some(0));
        kassert_eq!(deadline(Timeout::Infinite), None);

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let t4 = tcp(false)?;
            let t6 = tcp(true)?;
            let u4 = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open udp4")?;
            let u6 = InetSocket::new(Family::Inet6, Proto::Udp).map_err(|_| "open udp6")?;
            let raw6 = super::icmp::socket(Family::Inet6, SockKind::Raw).map_err(|_| "open raw6")?;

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

            // SOL_SOCKET round-trips on both TCP and UDP, including SO_LINGER
            // (toggling off preserves previously stored seconds per Linux).
            for sock in [&t4, &u4] {
                kassert_eq!(sock.set_opt(SockOpt::Debug, &OptVal::Int(7)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Debug), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::OobInline, &OptVal::Int(3)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::OobInline), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::KeepAlive, &OptVal::Int(1)), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::KeepAlive), Ok(OptVal::Int(1)));
                kassert_eq!(sock.get_opt(SockOpt::SndLowat), Ok(OptVal::Int(1)));
                kassert_eq!(sock.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 1, linger: 5 })), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 1, linger: 5 })));
                kassert_eq!(sock.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 0, linger: 9 })), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 0, linger: 5 })));
                kassert_eq!(sock.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 1, linger: -1 })), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 1, linger: i32::MAX })));
                kassert_eq!(sock.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 0, linger: 0 })), Ok(()));
                kassert_eq!(sock.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 0, linger: i32::MAX })));
                kassert_eq!(sock.get_opt(SockOpt::SndBufForce), Err(errno::ENOPROTOOPT));
                kassert_eq!(sock.get_opt(SockOpt::RcvBufForce), Err(errno::ENOPROTOOPT));
            }

            // SO_RCVLOWAT: UDP keeps i32::MAX; TCP caps via `tcp_set_rcvlowat`
            // (`DEFAULT_TCP_RCVBUF >> 1` initially, then `sk_rcvbuf >> 1`).
            kassert_eq!(u4.set_opt(SockOpt::RcvLowat, &OptVal::Int(0)), Ok(()));
            kassert_eq!(u4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1)));
            kassert_eq!(u4.set_opt(SockOpt::RcvLowat, &OptVal::Int(-5)), Ok(()));
            kassert_eq!(u4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(i32::MAX)));
            kassert_eq!(u4.set_opt(SockOpt::RcvLowat, &OptVal::Int(64)), Ok(()));
            kassert_eq!(u4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(64)));

            kassert_eq!(t4.set_opt(SockOpt::RcvLowat, &OptVal::Int(0)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1)));
            kassert_eq!(t4.set_opt(SockOpt::RcvLowat, &OptVal::Int(-5)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(DEFAULT_TCP_RCVBUF >> 1)));
            kassert_eq!(t4.set_opt(SockOpt::RcvLowat, &OptVal::Int(64)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(64)));
            kassert_eq!(t4.set_opt(SockOpt::RcvBuf, &OptVal::Int(16_384)), Ok(()));
            kassert_eq!(t4.set_opt(SockOpt::RcvLowat, &OptVal::Int(-1)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(16_384)));
            kassert_eq!(t4.set_opt(SockOpt::RcvBuf, &OptVal::Int(1_000_000)), Ok(()));
            kassert_eq!(t4.set_opt(SockOpt::RcvLowat, &OptVal::Int(i32::MAX)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(212_992)));
            kassert_eq!(t4.set_opt(SockOpt::RcvBufForce, &OptVal::Int(1_000_000)), Ok(()));
            kassert_eq!(t4.set_opt(SockOpt::RcvLowat, &OptVal::Int(i32::MAX)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1_000_000)));
            // Fresh TCP socket: SO_RCVBUFFORCE alone sets rcvbuf_locked so SO_RCVLOWAT uses it.
            let t4_force = tcp(false)?;
            kassert_eq!(t4_force.set_opt(SockOpt::RcvBufForce, &OptVal::Int(1_000_000)), Ok(()));
            kassert_eq!(t4_force.set_opt(SockOpt::RcvLowat, &OptVal::Int(-1)), Ok(()));
            kassert_eq!(t4_force.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1_000_000)));
            drop(t4_force);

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
                SockOpt::TcpLinger2,
                SockOpt::TcpWindowClamp,
                SockOpt::TcpQuickAck,
                SockOpt::TcpUserTimeout,
                SockOpt::TcpCongestion,
            ] {
                kassert_eq!(u4.set_opt(tcp_opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                kassert_eq!(u4.get_opt(tcp_opt), Err(errno::ENOPROTOOPT));
            }
            for v6_opt in [SockOpt::Ipv6V6Only, SockOpt::Ipv6UnicastHops, SockOpt::Ipv6RecvErr] {
                for v4 in [&t4, &u4] {
                    kassert_eq!(v4.set_opt(v6_opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                    kassert_eq!(v4.get_opt(v6_opt), Err(errno::EOPNOTSUPP));
                }
            }
            // Non-raw AF_INET6 forwards SOL_IP (ipv6_setsockopt/ipv6_getsockopt)
            // with IP_TTL stored separately from IPV6_UNICAST_HOPS (inet->uc_ttl vs
            // np->hop_limit); raw AF_INET6 (ICMPv6) refuses SOL_IP with -ENOPROTOOPT.
            for v6_nonraw in [&t6, &u6] {
                kassert_eq!(v6_nonraw.get_opt(SockOpt::IpTtl), Ok(OptVal::Int(64)));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::Ipv6UnicastHops), Ok(OptVal::Int(64)));
                kassert_eq!(v6_nonraw.set_opt(SockOpt::IpTtl, &OptVal::Int(0)), Err(errno::EINVAL));
                kassert_eq!(v6_nonraw.set_opt(SockOpt::IpTtl, &OptVal::Int(42)), Ok(()));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::IpTtl), Ok(OptVal::Int(42)));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::Ipv6UnicastHops), Ok(OptVal::Int(64)));
                kassert_eq!(v6_nonraw.set_opt(SockOpt::Ipv6UnicastHops, &OptVal::Int(0)), Ok(()));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::Ipv6UnicastHops), Ok(OptVal::Int(0)));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::IpTtl), Ok(OptVal::Int(42)));
                kassert_eq!(v6_nonraw.set_opt(SockOpt::IpTtl, &OptVal::Int(-1)), Ok(()));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::IpTtl), Ok(OptVal::Int(64)));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::Ipv6UnicastHops), Ok(OptVal::Int(0)));
                kassert_eq!(v6_nonraw.set_opt(SockOpt::IpRecvErr, &OptVal::Int(1)), Ok(()));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::IpRecvErr), Ok(OptVal::Int(1)));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::Ipv6RecvErr), Ok(OptVal::Int(0)));
                kassert_eq!(v6_nonraw.set_opt(SockOpt::Ipv6RecvErr, &OptVal::Int(1)), Ok(()));
                kassert_eq!(v6_nonraw.get_opt(SockOpt::Ipv6RecvErr), Ok(OptVal::Int(1)));
            }
            for v4_opt in [SockOpt::IpTtl, SockOpt::IpRecvErr, SockOpt::IpTos] {
                kassert_eq!(raw6.set_opt(v4_opt, &OptVal::Int(1)), Err(errno::ENOPROTOOPT));
                kassert_eq!(raw6.get_opt(v4_opt), Err(errno::ENOPROTOOPT));
            }
            // Linux v6.12 sk_setsockopt/sk_getsockopt accepts SO_PASSCRED on inet
            // and returns {pid 0, uid -1, gid -1} for SO_PEERCRED.
            kassert_eq!(t4.get_opt(SockOpt::PassCred), Ok(OptVal::Int(0)));
            kassert_eq!(t4.set_opt(SockOpt::PassCred, &OptVal::Int(1)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::PassCred), Ok(OptVal::Int(1)));
            kassert_eq!(t4.set_opt(SockOpt::PassCred, &OptVal::Int(0)), Ok(()));
            kassert_eq!(t4.get_opt(SockOpt::PassCred), Ok(OptVal::Int(0)));
            let invalid_cred = lumen_sockabi::Ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
            kassert_eq!(t4.get_opt(SockOpt::PeerCred), Ok(OptVal::Ucred(invalid_cred)));
            kassert_eq!(u4.get_opt(SockOpt::PeerCred), Ok(OptVal::Ucred(invalid_cred)));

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
            block_on(&*s, None, || s.fionread().map_or(true, |n| n >= 11)).map_err(|_| "wait fionread")?;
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

crate::ktest!(
    fn udp_blocking_send_autobind_exhaustion_returns_eagain() {
        use super::sock::{UserIovec, UserSpan};
        use super::tcp::ktest_support::loopback;
        use crate::kassert_eq;
        use crate::linux::process;

        struct RestoreRange((u16, u16));
        impl Drop for RestoreRange {
            fn drop(&mut self) {
                let (min, max) = self.0;
                NetStack::get().set_local_port_range(min, max).expect("restore valid port range");
            }
        }

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let _range = RestoreRange(NetStack::get().local_port_range());
            NetStack::get().set_local_port_range(40000, 40000).map_err(|_| "set port range")?;
            let owner = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open owner")?;
            owner.bind(&loopback(false, 40000)).map_err(|_| "bind sole port")?;
            let tx = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open sender")?;
            let va = process::KTEST_USER_VA;
            crate::user::copy_to_user(va, b"x").map_err(|_| "copy payload")?;
            let spans = [UserSpan { base: va, len: 1 }];
            let mut io = SendIo {
                under_pipe_lock: false,
                iov: UserIovec::new(&spans),
                to: Some(loopback(false, 1234)),
                named: true,
                rights: Vec::new(),
                creds: None,
                flags: 0,
                nonblock: false,
            };
            kassert_eq!(tx.send(&mut io), Err(errno::EAGAIN));
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn udp_loopback_delivers_inline_with_worker_paused() {
        use super::sock::{UserIovec, UserSpan};
        use super::tcp::ktest_support::{linger_zero, listener, loopback, tcp};
        use crate::linux::process;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let tx_va = process::KTEST_USER_VA;
            let rx_va = process::KTEST_USER_VA + 4096;

            // Park ONLY the net worker thread while keeping inline loopback
            // delivery enabled; succeeding under `SO_RCVTIMEO = Timeout::Immediate`
            // (which returns -EAGAIN immediately if empty) proves delivery ran
            // synchronously in the sender's context.
            let pause = super::stack::PausedWorker::worker_only();
            let rounds_before = NetStack::get().rounds();

            for v6 in [false, true] {
                let family = if v6 { Family::Inet6 } else { Family::Inet };
                let rx = InetSocket::new(family, Proto::Udp).map_err(|_| "open udp rx")?;
                let tx = InetSocket::new(family, Proto::Udp).map_err(|_| "open udp tx")?;
                rx.bind(&loopback(v6, 0)).map_err(|_| "bind udp rx")?;
                rx.set_opt(SockOpt::RcvTimeo, &OptVal::Timeout(Timeout::Immediate)).map_err(|_| "set rcvtimeo")?;
                let dst = rx.local_name().map_err(|_| "rx local_name")?;

                let payload = if v6 { b"inline-v6" } else { b"inline-v4" };
                copy_to_user(tx_va, payload).map_err(|_| "copy_to_user")?;
                let send_spans = [UserSpan { base: tx_va, len: payload.len() }];
                let mut sio = SendIo {
                    under_pipe_lock: false,
                    iov: UserIovec::new(&send_spans),
                    to: Some(dst),
                    named: true,
                    rights: Vec::new(),
                    creds: None,
                    flags: 0,
                    nonblock: false,
                };
                kassert_eq!(tx.send(&mut sio), Ok(payload.len()));

                let recv_spans = [UserSpan { base: rx_va, len: 32 }];
                let mut rio = RecvIo { iov: UserIovec::new(&recv_spans), flags: 0, nonblock: false };
                let done = rx.recv(&mut rio).map_err(|_| "immediate recv must see inline loopback datagram")?;
                kassert_eq!(done.bytes, payload.len());
                let tx_port = super::tcp::ktest_support::port_of(&tx.local_name().map_err(|_| "tx local_name")?);
                kassert_eq!(done.from, Some(loopback(v6, tx_port)));
                let mut got = [0u8; 9];
                copy_from_user(&mut got, rx_va).map_err(|_| "copy_from_user")?;
                kassert_eq!(&got, payload);

                // Negative control for Timeout::Immediate: an empty socket returns
                // -EAGAIN at once without waiting.
                let mut rio2 = RecvIo { iov: UserIovec::new(&recv_spans), flags: 0, nonblock: false };
                kassert_eq!(rx.recv(&mut rio2).err(), Some(errno::EAGAIN));
            }

            // ICMP echo on 127.0.0.1 also delivers inline with the worker parked.
            let ping = super::icmp::socket(Family::Inet, SockKind::Dgram).map_err(|_| "open icmp ping")?;
            ping.set_opt(SockOpt::RcvTimeo, &OptVal::Timeout(Timeout::Immediate)).map_err(|_| "ping rcvtimeo")?;
            let req = [8u8, 0, 0, 0, 0, 1, 0, 7];
            copy_to_user(tx_va, &req).map_err(|_| "copy ping req")?;
            let p_send = [UserSpan { base: tx_va, len: req.len() }];
            let mut pio = SendIo {
                under_pipe_lock: false,
                iov: UserIovec::new(&p_send),
                to: Some(loopback(false, 0)),
                named: true,
                rights: Vec::new(),
                creds: None,
                flags: 0,
                nonblock: false,
            };
            kassert_eq!(ping.send(&mut pio), Ok(req.len()));
            let p_recv = [UserSpan { base: rx_va, len: 32 }];
            let mut prio = RecvIo { iov: UserIovec::new(&p_recv), flags: 0, nonblock: false };
            let reply = ping.recv(&mut prio).map_err(|_| "immediate recv must see inline ICMP echo reply")?;
            kassert_eq!(reply.bytes, req.len());
            let mut rep = [0u8; 8];
            copy_from_user(&mut rep, rx_va).map_err(|_| "copy ping reply")?;
            kassert_eq!(rep[0], 0); // Echo Reply
            kassert_eq!(rep[6..8], [0, 7]);

            // TCP remains worker-driven: SYN stays pending while the worker is
            // parked and completes only after resuming it.
            let (l, l_addr) = listener(false, 1)?;
            let c = tcp(false)?;
            kassert_eq!(c.connect(&l_addr, true), Err(errno::EINPROGRESS));
            kassert_eq!(l.accept(true).err(), Some(errno::EAGAIN));

            drop(pause);
            let (_s, _) = super::tcp::ktest_support::accept(&l)?;
            super::tcp::ktest_support::wait(&c, |r| r.writable || r.error)?;
            kassert_eq!(super::tcp::ktest_support::so_error(&c), Ok(0));
            kassert!(NetStack::get().rounds() > rounds_before);
            linger_zero(&c)?;

            // Delivery with 16 frames queued ahead on `lo` (filling the 16-slot
            // loopback ring): pause both worker and inline `lo` to queue 16
            // frames from other senders, then switch to `worker_only()` and
            // send our datagram — bounded multi-pass inline delivery drains the
            // 16 frames ahead and delivers ours before `send` returns.
            let rx_ahead = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open rx_ahead")?;
            rx_ahead.set_opt(SockOpt::RcvBuf, &OptVal::Int(2048)).map_err(|_| "rx_ahead rcvbuf")?;
            rx_ahead.bind(&loopback(false, 0)).map_err(|_| "bind rx_ahead")?;
            let dst_ahead = rx_ahead.local_name().map_err(|_| "dst_ahead")?;
            let mut others = Vec::new();
            for _ in 0..16 {
                let o = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open other")?;
                o.set_opt(SockOpt::SndBuf, &OptVal::Int(2048)).map_err(|_| "other sndbuf")?;
                o.bind(&loopback(false, 0)).map_err(|_| "bind other")?;
                others.push(o);
            }
            let rx_mine = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open rx_mine")?;
            rx_mine.set_opt(SockOpt::RcvTimeo, &OptVal::Timeout(Timeout::Immediate)).map_err(|_| "rx_mine timeo")?;
            rx_mine.bind(&loopback(false, 0)).map_err(|_| "bind rx_mine")?;
            let dst_mine = rx_mine.local_name().map_err(|_| "dst_mine")?;
            let tx_mine = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open tx_mine")?;
            tx_mine.bind(&loopback(false, 0)).map_err(|_| "bind tx_mine")?;

            let full_pause = super::stack::PausedWorker::new();
            copy_to_user(tx_va, b"q").map_err(|_| "copy q")?;
            let one_span = [UserSpan { base: tx_va, len: 1 }];
            for o in &others {
                let mut oio = SendIo {
                    under_pipe_lock: false,
                    iov: UserIovec::new(&one_span),
                    to: Some(dst_ahead),
                    named: true,
                    rights: Vec::new(),
                    creds: None,
                    flags: 0,
                    nonblock: false,
                };
                kassert_eq!(o.send(&mut oio), Ok(1));
            }
            full_pause.enable_inline_lo();
            copy_to_user(tx_va, b"behind-16").map_err(|_| "copy behind-16")?;
            let mine_span = [UserSpan { base: tx_va, len: 9 }];
            let mut mio = SendIo {
                under_pipe_lock: false,
                iov: UserIovec::new(&mine_span),
                to: Some(dst_mine),
                named: true,
                rights: Vec::new(),
                creds: None,
                flags: 0,
                nonblock: false,
            };
            kassert_eq!(tx_mine.send(&mut mio), Ok(9));
            let recv_spans = [UserSpan { base: rx_va, len: 32 }];
            let mut mrio = RecvIo { iov: UserIovec::new(&recv_spans), flags: 0, nonblock: false };
            let got_mine = rx_mine.recv(&mut mrio).map_err(|_| "immediate recv behind 16 frames")?;
            kassert_eq!(got_mine.bytes, 9);
            let mut mbytes = [0u8; 9];
            copy_from_user(&mut mbytes, rx_va).map_err(|_| "copy mine bytes")?;
            kassert_eq!(&mbytes, b"behind-16");
            drop(full_pause);
            Ok(())
        })?;
        super::stack::resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn network_namespace_udp_policy_and_fixed_stack() {
        use crate::{kassert, kassert_eq};
        crate::linux::process::in_test_process(|_| {
            let p = crate::linux::process::current_process();
            let old = p.net_namespace();
            let policy = "10.0.2.100:7/udp".parse::<lumen_net::namespace::NetPolicy>().map_err(|_| "policy")?;
            let private = NetNs::new(0, Some(Arc::new(policy))).map_err(|_| "namespace")?;
            p.install_net_namespace(private.clone());
            let socket = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "socket")?;
            let allowed = IpEndpoint::new(lumen_net::IpAddress::v4(10, 0, 2, 100), 7);
            let denied = IpEndpoint::new(allowed.addr, 80);
            kassert_eq!(send_datagram(&socket, b"blocked", Some(denied), true, 0, false), Err(errno::EACCES));
            kassert!(socket.location.lock().choice.is_none());
            send_datagram(&socket, b"ok", Some(allowed), true, 0, false).map_err(|_| "allowed")?;
            kassert_eq!(socket.location.lock().choice, Some(StackChoice::Uplink));
            kassert_eq!(
                send_datagram(
                    &socket,
                    b"x",
                    Some(IpEndpoint::new(lumen_net::IpAddress::v4(127, 0, 0, 1), 7)),
                    true,
                    0,
                    false
                ),
                Err(errno::ENETUNREACH)
            );
            p.install_net_namespace(old);
            kassert_eq!(send_datagram(&socket, b"blocked", Some(denied), true, 0, false), Err(errno::EACCES));
            kassert_eq!(socket.net_namespace().id(), private.id());
            socket.release();
            Ok(())
        })?
    }
);

crate::ktest!(
    fn network_namespace_udp_receive_drops_denied_peek_and_keeps_allowed_data() {
        use super::sock::{UserIovec, UserSpan};
        use crate::kassert_eq;
        use crate::linux::process;
        use core::net::{Ipv4Addr, SocketAddrV4};
        process::in_test_process(|_| {
            let p = process::current_process();
            let original = p.net_namespace();
            let policy = "10.0.2.100:7/udp".parse::<lumen_net::namespace::NetPolicy>().map_err(|_| "policy")?;
            p.install_net_namespace(NetNs::new(0, Some(Arc::new(policy))).map_err(|_| "namespace")?);
            let receiver = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "receiver")?;
            let sender = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "sender")?;
            receiver.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).map_err(|_| "bind")?;
            let destination =
                endpoint(Family::Inet, &receiver.local_name().map_err(|_| "local name")?).map_err(|_| "endpoint")?;
            let spans = [UserSpan { base: process::KTEST_USER_VA, len: 8 }];
            let denied = IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 80);
            *receiver.test_datagram_peer.lock() = Some(denied);
            kassert_eq!(send_datagram(&sender, b"deny", Some(destination), true, 0, true), Ok(4));
            let mut io = RecvIo { iov: UserIovec::new(&spans), flags: MSG_PEEK, nonblock: true };
            kassert_eq!(receiver.recv(&mut io).map(|done| done.bytes), Err(errno::EAGAIN));
            kassert_eq!(receiver.query(|s, id| s.datagram_len(id)), Err(NetError::WouldBlock));
            *receiver.test_datagram_peer.lock() = Some(IpEndpoint::new(denied.addr, 7));
            kassert_eq!(send_datagram(&sender, b"pass", Some(destination), true, 0, true), Ok(4));
            let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: true };
            let done = receiver.recv(&mut io).map_err(|_| "allowed receive")?;
            kassert_eq!(done.bytes, 4);
            let mut bytes = [0; 4];
            crate::user::copy_from_user(&mut bytes, process::KTEST_USER_VA).map_err(|_| "payload")?;
            kassert_eq!(&bytes, b"pass");
            receiver.release();
            sender.release();
            p.install_net_namespace(original);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn network_namespace_bind_cannot_claim_boot_ports() {
        use crate::{kassert, kassert_eq};
        use core::net::{Ipv4Addr, SocketAddrV4};
        crate::linux::process::in_test_process(|_| {
            let p = crate::linux::process::current_process();
            let boot = p.net_namespace();
            for uplink in [false, true] {
                let policy = uplink.then(|| Arc::new("10.0.2.0/24:1-65535".parse().unwrap()));
                p.install_net_namespace(NetNs::new(0, policy).map_err(|_| "namespace")?);
                for proto in [Proto::Udp, Proto::tcp()] {
                    let tcp = matches!(proto, Proto::Tcp(_));
                    let socket = InetSocket::new(Family::Inet, proto).map_err(|_| "private socket")?;
                    let addr = SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 15), 50657));
                    kassert_eq!(socket.bind(&addr), Err(errno::EADDRNOTAVAIL));
                    kassert!(socket.location.lock().choice.is_none());
                    let private = p.net_namespace();
                    p.install_net_namespace(boot.clone());
                    let other = InetSocket::new(Family::Inet, if tcp { Proto::tcp() } else { Proto::Udp })
                        .map_err(|_| "boot socket")?;
                    other.bind(&addr).map_err(|_| "boot port remains free")?;
                    other.release();
                    p.install_net_namespace(private);
                    socket
                        .bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                        .map_err(|_| "loopback after refusal")?;
                    kassert_eq!(socket.location.lock().choice, Some(StackChoice::Own));
                    socket.release();
                }
            }
            p.install_net_namespace(boot);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn network_namespace_uplink_excludes_boot_loopback() {
        use super::sock::{UserIovec, UserSpan};
        use crate::{kassert, kassert_eq};
        crate::linux::process::in_test_process(|_| {
            let p = crate::linux::process::current_process();
            let boot = p.net_namespace();
            let sender = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "boot sender")?;
            p.install_net_namespace(
                NetNs::new(0, Some(Arc::new("10.0.2.100:7/udp".parse().unwrap()))).map_err(|_| "namespace")?,
            );
            let receiver = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "receiver")?;
            let peer = IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 7);
            namespace_test_peer_arp();
            kassert_eq!(send_datagram(&receiver, b"query", Some(peer), true, 0, true), Ok(5));
            let local = receiver.query(|s, id| s.local_endpoint(id)).ok_or("local")?;
            kassert!(!loopback(local.addr) && !local.addr.is_unspecified());
            let loopback = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), local.port);
            kassert!(!receiver.namespace.allows(loopback, Protocol::Udp, Some(StackChoice::Uplink)));
            kassert_eq!(send_datagram(&sender, b"spoof", Some(loopback), true, 0, true), Ok(5));
            kassert_eq!(fionread_datagram(&receiver), Ok(0));
            let spans = [UserSpan { base: crate::linux::process::KTEST_USER_VA, len: 8 }];
            let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: true };
            kassert_eq!(receiver.recv(&mut io).map(|r| r.bytes), Err(errno::EAGAIN));
            receiver.release();
            sender.release();
            p.install_net_namespace(boot);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn network_namespace_listen_icmp_interfaces_and_accepted_traffic() {
        use super::tcp::ktest_support::{connected, linger_zero, listener, recv};
        use crate::{kassert, kassert_eq};
        use core::net::{Ipv4Addr, SocketAddrV4};
        crate::linux::process::in_test_process(|_| {
            let p = crate::linux::process::current_process();
            let ns = NetNs::new(0, Some(Arc::new("10.0.2.100:7".parse().unwrap()))).map_err(|_| "namespace")?;
            p.install_net_namespace(ns.clone());
            let socket = InetSocket::new(Family::Inet, Proto::tcp()).map_err(|_| "socket")?;
            socket.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))).map_err(|_| "bind")?;
            kassert_eq!(socket.listen(1), Err(errno::EACCES));
            socket.release();
            kassert_eq!(
                InetSocket::new(Family::Inet, Proto::Icmp(IcmpState::new(super::icmp::IcmpKind::Ping))).err(),
                Some(errno::EACCES)
            );
            let udp = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "udp")?;
            send_datagram(&udp, b"x", Some(IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 7)), true, 0, false)
                .map_err(|_| "uplink")?;
            let va = crate::linux::process::KTEST_USER_VA;
            let mut ifreq = [0; crate::linux::ifreq::IFREQ_LEN];
            ifreq[..4].copy_from_slice(b"eth0");
            crate::user::copy_to_user(va, &ifreq).map_err(|_| "ifreq")?;
            kassert_eq!(
                super::stack::netdev_ioctl(crate::linux::ioctl::SIOCGIFINDEX, Family::Inet, va, &udp.net_namespace()),
                Err(errno::ENODEV)
            );
            udp.release();
            let (listen, addr) = listener(false, 1)?;
            let (client, accepted) = connected(&listen, &addr, false)?;
            kassert!(Arc::ptr_eq(&accepted.net_namespace(), &ns));
            kassert_eq!(
                client.connect(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 100), 80)), true),
                Err(errno::EISCONN)
            );
            let mut io = SendIo::kernel(b"x", false);
            io.to = Some(SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 100), 80)));
            io.named = true;
            kassert_eq!(client.send(&mut io), Ok(1));
            let mut byte = [0];
            kassert_eq!(recv(&accepted, va, &mut byte, 0, false), Ok(1));
            kassert_eq!(byte, *b"x");
            linger_zero(&client)?;
            linger_zero(&accepted)?;
            client.release();
            accepted.release();
            listen.release();
            let widening = NetNs::new(0, None).map_err(|_| "unlinked namespace")?;
            p.install_net_namespace(widening.clone());
            let ping = InetSocket::new(Family::Inet, Proto::Icmp(IcmpState::new(super::icmp::IcmpKind::Ping)))
                .map_err(|_| "private ping")?;
            widening.widen(Arc::new("10.0.2.100:7".parse().unwrap())).map_err(|_| "add uplink")?;
            kassert_eq!(ping.select(Some(IpAddress::v4(10, 0, 2, 100))), Err(errno::EACCES));
            ping.release();
            Ok(())
        })?
    }
);

crate::ktest!(
    fn network_namespace_udp_ephemeral_rehomes_and_receives_reply() {
        use super::sock::{UserIovec, UserSpan};
        use crate::{kassert, kassert_eq};
        use core::net::{Ipv4Addr, SocketAddrV4};
        crate::linux::process::in_test_process(|_| {
            let p = crate::linux::process::current_process();
            let boot = p.net_namespace();
            let peer = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "peer")?;
            peer.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 15), 42000)))
                .map_err(|_| "peer bind")?;
            let target = IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 42000);
            let ns = NetNs::new(0, Some(Arc::new("10.0.2.100:42000/udp".parse().unwrap()))).map_err(|_| "namespace")?;
            ns.stack().set_local_port_range(42000, 42000).map_err(|_| "range")?;
            p.install_net_namespace(ns);
            for (family, connect) in [(Family::Inet, false), (Family::Inet, true), (Family::Inet6, true)] {
                let receiver = InetSocket::new(family, Proto::Udp).map_err(|_| "receiver")?;
                receiver
                    .bind(&if family == Family::Inet {
                        SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                    } else {
                        SockAddr::Inet6 { addr: core::net::Ipv6Addr::UNSPECIFIED, port: 0, flowinfo: 0, scope_id: 0 }
                    })
                    .map_err(|_| "wildcard bind")?;
                let old = *receiver.location.lock();
                namespace_test_peer_arp();
                kassert_eq!(receiver.query(|s, id| s.local_endpoint(id)).ok_or("old local")?.port, 42000);
                if connect {
                    receiver.connect(&address(family, target), true).map_err(|_| "ephemeral connect")?;
                } else {
                    kassert_eq!(send_datagram(&receiver, b"query", Some(target), true, 0, true), Ok(5));
                }
                let new = *receiver.location.lock();
                kassert_eq!(new.choice, Some(StackChoice::Uplink));
                kassert!(!receiver.namespace.stack().with(|s| s.contains(old.id)));
                kassert!(receiver.old_alive_at_publish.load(Ordering::Relaxed));
                let readiness = receiver.query_from(old, |s, id| s.readiness(id));
                kassert!(!readiness.hup && !readiness.error);
                let local = receiver.query(|s, id| s.local_endpoint(id)).ok_or("new local")?;
                kassert!(local.port != 42000);
                let va = crate::linux::process::KTEST_USER_VA;
                let spans = [UserSpan { base: va, len: 8 }];
                // The boot stack does not hairpin its Ethernet address. Feed a
                // real reply packet through Ethernet ingress, without a host
                // service or a receive that could hang on missing traffic.
                use lumen_net::NetDevice;
                use smoltcp::wire::{
                    EthernetAddress, EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, UdpPacket,
                };
                receiver.net().with(|stack| {
                    let Some(EthDevice::Virtio(device)) = stack.device_mut() else { panic!("expected virtio-net") };
                    let mut bytes = [0u8; 14 + 20 + 8 + 5];
                    let mut eth = EthernetFrame::new_unchecked(&mut bytes[..]);
                    eth.set_dst_addr(EthernetAddress(device.info().mac));
                    eth.set_src_addr(EthernetAddress([2, 0, 0, 0, 0, 2]));
                    eth.set_ethertype(EthernetProtocol::Ipv4);
                    let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
                    ip.set_version(4);
                    ip.set_header_len(20);
                    ip.set_total_len(33);
                    ip.set_hop_limit(64);
                    ip.set_next_header(IpProtocol::Udp);
                    ip.set_src_addr(Ipv4Addr::new(10, 0, 2, 100));
                    ip.set_dst_addr(Ipv4Addr::new(10, 0, 2, 15));
                    ip.fill_checksum();
                    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
                    udp.set_src_port(target.port);
                    udp.set_dst_port(local.port);
                    udp.set_len(13);
                    udp.payload_mut().copy_from_slice(b"reply");
                    udp.fill_checksum(&target.addr, &lumen_net::canonical(local.addr));
                    device.inject_frame(&bytes);
                    let _ = stack.poll_round(now());
                });
                let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: true };
                kassert_eq!(receiver.recv(&mut io).map(|r| r.bytes), Ok(5));
                let mut bytes = [0; 5];
                crate::user::copy_from_user(&mut bytes, va).map_err(|_| "reply bytes")?;
                kassert_eq!(&bytes, b"reply");
                receiver.release();
            }
            let fixed = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "fixed")?;
            fixed.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5000))).map_err(|_| "fixed bind")?;
            kassert_eq!(send_datagram(&fixed, b"no", Some(target), true, 0, true), Err(errno::ENETUNREACH));
            fixed.release();
            peer.release();
            p.install_net_namespace(boot);
            Ok(())
        })?
    }
);

/// Resolve the synthetic peer before sending, so the test leaves no UDP TX
/// orphan waiting for ARP after close. The packet uses normal Ethernet ingress.
#[cfg(feature = "ktest")]
fn namespace_test_peer_arp() {
    use lumen_net::NetDevice;
    use smoltcp::wire::{ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol};
    NetStack::get().with(|stack| {
        let Some(EthDevice::Virtio(device)) = stack.device_mut() else { panic!("expected virtio-net") };
        let mut arp = [0u8; 42];
        let mut eth = EthernetFrame::new_unchecked(&mut arp[..]);
        eth.set_dst_addr(EthernetAddress(device.info().mac));
        eth.set_src_addr(EthernetAddress([2, 0, 0, 0, 0, 2]));
        eth.set_ethertype(EthernetProtocol::Arp);
        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: EthernetAddress([2, 0, 0, 0, 0, 2]),
            source_protocol_addr: core::net::Ipv4Addr::new(10, 0, 2, 100),
            target_hardware_addr: EthernetAddress(device.info().mac),
            target_protocol_addr: core::net::Ipv4Addr::new(10, 0, 2, 15),
        }
        .emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
        device.inject_frame(&arp);
        let _ = stack.poll_round(now());
    });
}

crate::ktest!(
    fn network_namespace_udp_rehome_failures_preserve_eligibility() {
        use crate::{kassert, kassert_eq};
        crate::linux::process::in_test_process(|_| {
            let p = crate::linux::process::current_process();
            let boot = p.net_namespace();
            let ns = NetNs::new(0, Some(Arc::new("10.0.2.100:42000/udp".parse().unwrap()))).map_err(|_| "namespace")?;
            p.install_net_namespace(ns);
            let target = IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 42000);
            let local = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 42001);
            namespace_test_peer_arp();
            for mode in [0, 1, 2, 3] {
                let socket = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "socket")?;
                socket
                    .bind(&address(Family::Inet, IpEndpoint::new(IpAddress::v4(0, 0, 0, 0), 0)))
                    .map_err(|_| "bind")?;
                let old = *socket.location.lock();
                match mode {
                    0 => {
                        socket.connect(&address(Family::Inet, local), true).map_err(|_| "local connect")?;
                    }
                    1 => {
                        kassert_eq!(send_datagram(&socket, b"x", Some(local), true, 0, true), Ok(1));
                    }
                    2 => {
                        kassert_eq!(
                            socket.connect(&address(Family::Inet, IpEndpoint::new(target.addr, 80)), true),
                            Err(errno::EACCES)
                        );
                    }
                    _ => {
                        // Exhaust only boot bookkeeping slots, not frames or heap.
                        let mut held = Vec::new();
                        while let Ok(id) =
                            NetStack::get().with(|s| s.open(lumen_net::Family::V4, lumen_net::Proto::Udp))
                        {
                            held.push(id);
                        }
                        let failed = send_datagram(&socket, b"x", Some(target), true, 0, true);
                        let released = held.len();
                        for id in held {
                            NetStack::get().with(|s| s.close(id, false, now()));
                        }
                        NetStack::get().kick();
                        // Slot reuse follows notification retirement, not close.
                        while NetStack::get().with(|s| s.free_socket_slots()) < released {
                            crate::sched::yield_now();
                        }
                        kassert_eq!(failed, Err(errno::ENOBUFS));
                        kassert!(*socket.location.lock() == old);
                    }
                }
                if mode < 2 {
                    kassert_eq!(send_datagram(&socket, b"x", Some(target), true, 0, true), Err(errno::ENETUNREACH));
                    kassert!(*socket.location.lock() == old);
                } else {
                    kassert!(socket.udp_ephemeral.load(Ordering::Acquire));
                    kassert_eq!(send_datagram(&socket, b"x", Some(target), true, 0, true), Ok(1));
                    kassert_eq!(socket.location.lock().choice, Some(StackChoice::Uplink));
                    kassert!(!socket.udp_ephemeral.load(Ordering::Acquire));
                }
                socket.release();
            }
            p.install_net_namespace(boot);
            Ok(())
        })?
    }
);
crate::ktest!(
    fn network_namespace_invalid_destinations_keep_stack_errno() {
        use crate::kassert_eq;
        crate::linux::process::in_test_process(|_| {
            let p = crate::linux::process::current_process();
            let boot = p.net_namespace();
            let ns = NetNs::new(0, Some(Arc::new("10.0.2.100:42000".parse().unwrap()))).map_err(|_| "namespace")?;
            p.install_net_namespace(ns);
            for (ep, error) in [
                (IpEndpoint::new(IpAddress::v4(0, 0, 0, 0), 7), errno::EADDRNOTAVAIL),
                (IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 0), errno::EINVAL),
            ] {
                let socket = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "socket")?;
                kassert_eq!(socket.connect(&address(Family::Inet, ep), true), Err(error));
                kassert_eq!(send_datagram(&socket, b"x", Some(ep), true, 0, true), Err(error));
                socket.release();
            }
            namespace_test_peer_arp();
            let socket = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "socket")?;
            socket
                .connect(&address(Family::Inet, IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 42000)), true)
                .map_err(|_| "connect")?;
            kassert_eq!(
                socket.bind(&address(Family::Inet, IpEndpoint::new(IpAddress::v4(0, 0, 0, 0), 0))),
                Err(errno::EINVAL)
            );
            socket.release();
            {
                // Pause by acknowledgement, so SYN-SENT cannot time out or
                // receive a reply between the two calls on a stalled host.
                let _worker = super::stack::PausedWorker::new();
                let tcp = InetSocket::new(Family::Inet, Proto::tcp()).map_err(|_| "tcp")?;
                kassert_eq!(
                    tcp.connect(&address(Family::Inet, IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 42000)), true),
                    Err(errno::EINPROGRESS)
                );
                kassert_eq!(
                    tcp.connect(&address(Family::Inet, IpEndpoint::new(IpAddress::v4(10, 0, 2, 100), 80)), true),
                    Err(errno::EALREADY)
                );
                tcp.release();
            }
            p.install_net_namespace(boot);
            Ok(())
        })?
    }
);
