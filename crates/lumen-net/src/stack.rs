mod link;
pub(crate) mod outgoing;
use crate::device::{Adapter, IcmpSource, LoopDevice, OneFrame};
use crate::memory::{filled, reserved};
use crate::packet::{Tuple, TxTrace, packet_destination, tcp_packet, udp_packet};
use crate::port::Bound;
use crate::*;
use alloc::vec::Vec;
use outgoing::EthUdp;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{Device, RxToken};
use smoltcp::socket::{dhcpv4, icmp, tcp, udp};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr, IpListenEndpoint};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Fresh,
    Active,
    Listener { backlog: usize, sizes: BufSizes },
    Pool(SockId),
    Queued(SockId, u64),
    Orphan,
}
#[derive(Clone, Copy)]
enum FinWait2 {
    Reset,
    After(Duration),
}
impl FinWait2 {
    fn timeout(self) -> Option<Duration> {
        match self {
            Self::Reset => None,
            Self::After(d) => Some(d),
        }
    }
    fn seconds(self) -> i32 {
        self.timeout().map_or(-1, |d| (d.total_millis() / 1000) as i32)
    }
}
#[derive(Clone, Copy)]
struct Options {
    nodelay: bool,
    cork: bool,
    keepalive: bool,
    idle: Duration,
    interval: Duration,
    count: u32,
    linger: Option<Duration>,
    linger2: FinWait2,
    ttl: u8,
    tos: u8,
    broadcast: bool,
    v6: bool,
    v6only: bool,
    maxseg: u16,
}

/// Allocation-free state transferable before a socket's first route choice.
/// No port, transport, queue or namespace-owned reference is included.
#[derive(Clone, Copy)]
pub struct UnboundState {
    options: Options,
    rd: bool,
    wr: bool,
    error: Option<NetError>,
}
impl UnboundState {
    fn of(e: &Entry) -> Self {
        Self { options: e.options, rd: e.rd, wr: e.wr, error: e.error }
    }
}
impl Options {
    fn fin_wait2_deadline(&self, now: Instant) -> Option<Instant> {
        self.linger2.timeout().map(|timeout| now + timeout)
    }
}
impl Default for Options {
    fn default() -> Self {
        Self {
            nodelay: false,
            cork: false,
            keepalive: false,
            idle: Duration::from_secs(7200),
            interval: Duration::from_secs(75),
            count: 9,
            linger: None,
            linger2: FinWait2::After(Duration::from_secs(60)),
            ttl: 64,
            tos: 0,
            broadcast: false,
            v6: false,
            v6only: false,
            maxseg: 0,
        }
    }
}
#[derive(Clone, Copy, Default)]
struct Head {
    len: usize,
    from: Option<IpEndpoint>,
    present: bool,
}
#[derive(Clone, Copy, Default)]
struct Snapshot {
    state: Option<tcp::State>,
    rx: usize,
    tx: usize,
    can_send: bool,
    tuple: Option<Tuple>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AddrBind {
    addr: IpAddress,
    reuse_addr: bool,
    reuse_port: bool,
}
impl AddrBind {
    fn request(self) -> BindReq {
        BindReq { addr: Some(self.addr), port: 0, reuse_addr: self.reuse_addr, reuse_port: self.reuse_port }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalBind {
    /// Neither local address nor local port/identifier is locked.
    None,
    /// `SOCK_BINDADDR_LOCK` preserved across a `disconnect` that released an
    /// ephemeral port/identifier: carries the locked address only (no port),
    /// permitting a later explicit `bind` or implicit `connect`/`send`.
    AddrOnly(AddrBind),
    /// A port/identifier (or raw ICMP transport) is bound in `PortTable`.
    /// `addr_locked` is Linux `SOCK_BINDADDR_LOCK` (set by an explicit `bind`
    /// with a nonzero local address; `net/ipv4/af_inet.c:555`,
    /// `net/ipv4/ping.c:447-454`).
    Port { bound: Bound, addr_locked: bool },
}
impl LocalBind {
    fn is_none(self) -> bool {
        matches!(self, Self::None)
    }
    fn is_port(self) -> bool {
        matches!(self, Self::Port { .. })
    }
    fn port_bound(self) -> Option<Bound> {
        match self {
            Self::Port { bound, .. } => Some(bound),
            Self::None | Self::AddrOnly(_) => None,
        }
    }
    fn addr(self) -> Option<IpAddress> {
        match self {
            Self::None => None,
            Self::AddrOnly(a) => Some(a.addr),
            Self::Port { bound, .. } => bound.addr,
        }
    }
    fn iface(self) -> Option<IfaceId> {
        self.addr().map(|a| if loopback(a) { IfaceId::Lo } else { IfaceId::Eth0 })
    }
}

enum RetiredUdpSocket {
    /// Kept in `interfaces[iface].sockets` while outgoing datagrams await
    /// egress. Ethernet keeps its payload, neighbor backoff and deadlines
    /// in `EthUdp`, including for empty datagrams. Never
    /// receives new packets because `udp_action` only consults `live_entries()`.
    Polling { handle: SocketHandle, deadline: Instant, zero_len: bool },
    /// Removed from `SocketSet` (`count` freed); retained only while unread
    /// RX datagrams remain for `owner`.
    Detached(udp::Socket<'static>),
}

/// UDP transport whose ephemeral port was released by `disconnect`, retained
/// in oldest-first FIFO order while pending TX awaits egress (`Polling`) or
/// unread RX datagrams remain for `owner` (`Polling` or `Detached`).
struct RetiredUdp {
    eth_udp: Vec<EthUdp>,
    owner: Option<SockId>,
    iface: usize,
    socket: RetiredUdpSocket,
    _charge: Charge,
}

// Loopback addresses never change. Ethernet records the selected local
// address on ingress, including for empty datagrams and retired queues.
enum UdpRx<'a> {
    Loop(&'a mut udp::Socket<'static>),
    Ethernet(&'a mut outgoing::Incoming, u16),
}
impl UdpRx<'_> {
    fn peek(&mut self) -> Option<(&[u8], udp::UdpMetadata, Option<Ipv4Address>)> {
        match self {
            Self::Loop(s) => s.peek().ok().map(|(d, m)| (d, *m, None)),
            Self::Ethernet(q, _) => q.peek().ok().map(|((m, ip), d)| (d, *m, Some(*ip))),
        }
    }
    fn port(&self) -> u16 {
        match self {
            Self::Loop(sock) => sock.endpoint().port,
            Self::Ethernet(_, port) => *port,
        }
    }
    fn pop(&mut self) {
        match self {
            Self::Loop(s) => {
                let _ = s.recv();
            }
            Self::Ethernet(q, _) => {
                let _ = q.dequeue();
            }
        }
    }
}

fn udp_rx<'a>(i: usize, sock: &'a mut udp::Socket<'static>, queues: &'a mut [EthUdp]) -> UdpRx<'a> {
    if i == 1 { UdpRx::Ethernet(&mut queues[0].incoming, sock.endpoint().port) } else { UdpRx::Loop(sock) }
}

fn retired_udp_rx<'a>(interfaces: &'a mut [Option<InterfaceState>; 2], r: &'a mut RetiredUdp) -> UdpRx<'a> {
    let sock = match &mut r.socket {
        RetiredUdpSocket::Polling { handle, .. } => {
            interfaces[r.iface].as_mut().unwrap().sockets.get_mut::<udp::Socket>(*handle)
        }
        RetiredUdpSocket::Detached(sock) => sock,
    };
    udp_rx(r.iface, sock, &mut r.eth_udp)
}

/// ICMP transport detached by `close` or `disconnect` while outgoing echo
/// requests still await `poll_egress`. Kept in `SocketSet` until TX empties or
/// `ORPHAN_TIMEOUT` expires; never read by any live entry (`observe` and
/// `ping_recipient` consult `live_entries()` only, and smoltcp fans ICMP
/// ingress out to every matching socket).
struct RetiredIcmpTx {
    iface: usize,
    handle: SocketHandle,
    /// Loopback AnyIP alias source override (`i == 0` only) for `poll_egress`.
    source: Option<IpAddress>,
    deadline: Instant,
    _charge: Charge,
}

#[derive(Clone, Copy)]
enum HeldIcmpOwner {
    Live(usize),
    Retired(usize),
}

struct Entry {
    uplink: bool,
    eth_udp: Vec<EthUdp>,
    id: SockId,
    proto: Proto,
    role: Role,
    bound: LocalBind,
    options: Options,
    handles: [Option<SocketHandle>; 2],
    charges: [Option<Charge>; 2],
    peer: Option<IpEndpoint>,
    error: Option<NetError>,
    rd: bool,
    wr: bool,
    connected: bool,
    iface: Option<IfaceId>,
    deadline: Option<Instant>,
    sent: bool,
    heads: [Head; 2],
    sequence: [u64; 2],
    next_rx: usize,
    icmp_head: [Option<Vec<u8>>; 2],
    connect_reported: bool,
    auto_bound: bool,
    /// Linux `SOCK_BINDPORT_LOCK`: set only by an explicit `bind` with a
    /// nonzero port/identifier (Linux v6.12 `net/ipv4/af_inet.c:557`,
    /// `net/ipv4/ping.c:447-454`).
    bind_port_lock: bool,
    bind_order: u64,
    remote_mss: u16,
    time_wait_until: Option<Instant>,
    /// Set once a segment acknowledging the peer's FIN has reached the device
    /// (sent in `Closing` or `TimeWait`); only meaningful together with
    /// `fin_received`; read by `reap_orphans` only in `TimeWait`.
    fin_ack_sent: bool,
    last_arrival: Instant,
    keep_deadline: Option<Instant>,
    // Closed TCP sockets removed before a destructive smoltcp reset keep their
    // original buffers here. Storage is reserved with entries.
    retired: Option<tcp::Socket<'static>>,
    fin_wait_since: Option<Instant>,
    fin_received: bool,
    /// Rejected TCPABORTONDATA suffix; hidden until the older prefix drains.
    rx_rejected: usize,
    orphan_aborted: bool,
    keep_armed: Option<Instant>,
    keep_probes: u32,
    icmp_destinations: [Destinations; 2],
    raw_ident: Option<u16>,
    /// Tracks whether a zero-length UDP datagram was queued on each interface
    /// since the last disconnect (`send_queue()` reports 0 payload bytes for it).
    udp_zero_tx: [bool; 2],
}
// ICMP metadata in smoltcp contains only the source. Keep one destination
// alongside each of its eight receive slots, including queued alias traffic.
#[derive(Clone, Copy, Default)]
struct Destinations {
    slots: [Option<(IpAddress, bool)>; 8],
    head: usize,
    len: usize,
}
impl Destinations {
    fn push(&mut self, addr: IpAddress, deliver: bool) {
        assert!(self.len < self.slots.len());
        self.slots[(self.head + self.len) % self.slots.len()] = Some((addr, deliver));
        self.len += 1;
    }
    fn pop(&mut self) -> Option<(IpAddress, bool)> {
        if self.len == 0 {
            return None;
        }
        let addr = self.slots[self.head].take();
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        addr
    }
}

// Linux v6.12 include/net/tcp.h:111-118 (TCP_SYN_RETRIES),
// 126-128 (TCP_TIMEWAIT_LEN/TCP_FIN_TIMEOUT). Orphan cleanup is bounded.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(127);
const ORPHAN_TIMEOUT: Duration = Duration::from_secs(60);
// Pinned smoltcp 0.14 socket/tcp.rs, Timer::CLOSE_DELAY (Linux uses 60 s).
const TIME_WAIT: Duration = Duration::from_secs(10);
const SYN_RECEIVED_TIMEOUT: Duration = Duration::from_secs(63);

impl Entry {
    // Connected datagrams report send capacity only on their default route.
    fn datagram_tx_iface(&self, i: usize) -> bool {
        self.peer.is_none() || self.iface == Some(IfaceId::from_index(i))
    }
    fn new(id: SockId, proto: Proto) -> Self {
        Self {
            id,
            proto,
            role: Role::Fresh,
            uplink: false,
            eth_udp: Vec::new(),
            bound: LocalBind::None,
            options: Options::default(),
            handles: [None; 2],
            charges: [None, None],
            peer: None,
            error: None,
            rd: false,
            wr: false,
            connected: false,
            iface: None,
            deadline: None,
            sent: false,
            heads: [Head::default(); 2],
            sequence: [0; 2],
            next_rx: 0,
            icmp_head: [None, None],
            connect_reported: false,
            auto_bound: false,
            bind_port_lock: false,
            bind_order: 0,
            remote_mss: 536,
            time_wait_until: None,
            fin_ack_sent: false,
            last_arrival: Instant::ZERO,
            keep_deadline: None,
            retired: None,
            fin_wait_since: None,
            fin_received: false,
            rx_rejected: 0,
            orphan_aborted: false,
            keep_armed: None,
            keep_probes: 0,
            icmp_destinations: [Destinations::default(); 2],
            raw_ident: None,
            udp_zero_tx: [false; 2],
        }
    }
}
struct InterfaceState {
    iface: Interface,
    sockets: SocketSet<'static>,
    count: usize,
}
impl InterfaceState {
    fn add(&mut self, prep: ConnectPrep) -> Result<(SocketHandle, Charge), NetError> {
        if self.count == NET_SOCKETS {
            return Err(NetError::NoBufs);
        }
        let (handle, charge) = match prep {
            ConnectPrep::Tcp(p) => (self.sockets.add(p.socket), p.charge),
            ConnectPrep::Udp(p) => (self.sockets.add(p.socket), p.charge),
            ConnectPrep::Icmp(p) => (self.sockets.add(p.socket), p.charge),
        };
        self.count += 1;
        Ok((handle, charge))
    }
    fn remove(&mut self, handle: SocketHandle) {
        self.sockets.remove(handle);
        self.count -= 1;
    }
}

struct RstOrphan {
    iface: IfaceId,
    handle: SocketHandle,
    _charge: Charge,
    deadline: Instant,
}

#[derive(Clone, Copy)]
enum IfacePollOrder {
    IngressThenEgress,
    EgressThenIngress,
}

struct IfacePoll {
    more: bool,
    popped: usize,
    queued_after_egress: usize,
}

fn clear_connection(e: &mut Entry) {
    e.role = Role::Fresh;
    e.peer = None;
    e.connected = false;
    e.connect_reported = false;
    e.rx_rejected = 0;
    e.rd = false;
    e.wr = false;
    e.deadline = None;
    e.keep_deadline = None;
}

fn discard_rejected_rx(s: &mut tcp::Socket, rejected: usize) {
    if rejected > 0 && s.recv_queue() <= rejected {
        while s.can_recv() {
            let _ = s.recv(|data| (data.len(), ()));
        }
    }
}

fn quiesce_tcp(s: &mut tcp::Socket) {
    s.set_ack_delay(None);
    s.set_timeout(None);
    s.set_keep_alive(None);
}

fn is_broadcast(iface: &Interface, addr: IpAddress) -> bool {
    let IpAddress::Ipv4(addr) = addr else { return false };
    addr == Ipv4Address::BROADCAST
        || iface.ip_addrs().iter().any(|cidr| matches!(cidr, IpCidr::Ipv4(c) if c.broadcast() == Some(addr)))
}

/// Two independently polled interfaces sharing Linux port and socket state.
pub struct Stack<D: NetDevice> {
    lo: LoopDevice,
    eth: Option<Adapter<D>>,
    interfaces: [Option<InterfaceState>; 2],
    eth_storage: Option<Vec<SocketStorage<'static>>>,
    trace_storage: Option<Vec<TxTrace>>,
    entries: Vec<Option<Entry>>,
    generations: Vec<u32>,
    live: Vec<usize>,
    ports: PortTable,
    dirty: Vec<Option<SockId>>,
    changes: Vec<SockId>,
    shortages: Vec<(SockId, IfaceId, usize)>,
    frame: Vec<u8>,
    empty: SocketSet<'static>,
    // Loopback alias ICMP sockets need a source override during egress.
    held_icmp: Vec<(HeldIcmpOwner, IpAddress, icmp::Socket<'static>)>,
    // Aborted TCP handles detached by `disconnect`, kept until their RST leaves
    // on `poll_egress` or `ORPHAN_TIMEOUT` expires (bounded by total transport slots).
    rst_orphans: Vec<RstOrphan>,
    // ICMP handles detached by `close` or `disconnect` while echo requests
    // await `poll_egress`, bounded by total transport slots (`2 * NET_SOCKETS`).
    retired_icmp: Vec<RetiredIcmpTx>,
    // Preallocated FIFO of UDP transports whose ephemeral port was released by
    // `disconnect` or `close`: up to `2 * NET_SOCKETS` `Polling` handles
    // draining TX plus up to `NET_SOCKETS` `Detached` RX-only queues, read oldest first.
    retired_udp: Vec<RetiredUdp>,
    now: Instant,
    next_poll: [Option<Instant>; 2],
    socket_deadline: Option<Instant>,
    needs_poll: bool,
    lo_needs_poll: bool,
    queue_order: u64,
    dhcp: Option<SocketHandle>,
    paused: bool,
    previous_cidr: Option<Ipv4Cidr>,
    address_generation: u64,
    socket_drops: u64,
    bad_leases: u64,
    discovery: SocketSet<'static>,
    dhcp_only: bool,
    reap_deferred: bool,
    ack: Vec<u8>,
    expiry: Option<Instant>,
    pending_expiry: Option<Instant>,
    pending_lease: Option<Lease>,
    dhcp_retry_at: Option<Instant>,
    gateway: Option<Ipv4Address>,
    snapshots: Vec<Snapshot>,
    bind_order: u64,
}
impl<D: NetDevice> Stack<D> {
    /// Inclusive TCP/UDP automatic port range, shared by IPv4 and IPv6.
    pub fn local_port_range(&self) -> (u16, u16) {
        self.ports.local_port_range()
    }
    /// Change the automatic port range without disturbing existing bindings.
    pub fn set_local_port_range(&mut self, min: u16, max: u16) -> Result<(), NetError> {
        self.ports.set_local_port_range(min, max)
    }

    /// Allocates all fixed bookkeeping and loopback interface state before the stack lock is taken.
    pub fn try_new(lo: Loopback, now: Instant, seed: u64) -> Result<Self, NetError> {
        let mut lo = lo.inner;
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut lo, now);
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8)).unwrap();
            a.push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::LOCALHOST), 128)).unwrap();
        });
        iface.set_any_ip(true);
        let state =
            InterfaceState { iface, sockets: SocketSet::new(filled(NET_SOCKETS, || SocketStorage::EMPTY)?), count: 0 };
        Ok(Self {
            lo,
            eth: None,
            interfaces: [Some(state), None],
            eth_storage: Some(filled(NET_SOCKETS, || SocketStorage::EMPTY)?),
            trace_storage: Some(reserved(NET_SOCKETS)?),
            entries: filled(NET_ENTRIES, || None)?,
            generations: filled(NET_ENTRIES, || 0)?,
            live: reserved(NET_ENTRIES)?,
            ports: PortTable::try_new(NET_ENTRIES)?,
            dirty: filled(NET_ENTRIES, || None)?,
            changes: reserved(NET_ENTRIES)?,
            shortages: reserved(2 * NET_ENTRIES)?,
            frame: filled(65535, || 0)?,
            empty: SocketSet::new(filled(1, || SocketStorage::EMPTY)?),
            held_icmp: reserved(NET_SOCKETS)?,
            rst_orphans: reserved(2 * NET_SOCKETS)?,
            retired_icmp: reserved(2 * NET_SOCKETS)?,
            retired_udp: reserved(3 * NET_SOCKETS)?,
            now,
            next_poll: [None; 2],
            socket_deadline: None,
            needs_poll: false,
            lo_needs_poll: false,
            queue_order: 0,
            dhcp: None,
            paused: false,
            previous_cidr: None,
            address_generation: 0,
            socket_drops: 0,
            bad_leases: 0,
            discovery: SocketSet::new(filled(1, || SocketStorage::EMPTY)?),
            dhcp_only: false,
            reap_deferred: false,
            ack: filled(ETH_FRAME_MAX, || 0)?,
            expiry: None,
            pending_expiry: None,
            pending_lease: None,
            dhcp_retry_at: None,
            gateway: None,
            snapshots: filled(NET_ENTRIES, Snapshot::default)?,
            bind_order: 0,
        })
    }
    /// Attaches the single Ethernet device using storage reserved at boot.
    pub fn attach_eth(&mut self, dev: D, config: EthConfig, now: Instant, seed: u64) -> Result<(), NetError> {
        assert!(self.eth.is_none(), "only one Ethernet device is supported");
        link::validate_config(config)?;
        let mut adapter = Adapter::new(dev, self.trace_storage.take().unwrap());
        let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(adapter.info().mac)));
        cfg.random_seed = seed;
        let iface = Interface::new(cfg, &mut adapter, now);
        self.interfaces[1] =
            Some(InterfaceState { iface, sockets: SocketSet::new(self.eth_storage.take().unwrap()), count: 0 });
        self.eth = Some(adapter);
        match config {
            EthConfig::Static { addr, router } => self.configure_eth(Some(addr), router)?,
            EthConfig::Dhcp => {
                let s = self.interfaces[1].as_mut().unwrap();
                // smoltcp borrows this buffer for the boot client's lifetime.
                // Only the one-shot attach transfers the allocation.
                let mut client = dhcpv4::Socket::new();
                client.set_receive_packet_buffer(core::mem::take(&mut self.ack).leak());
                self.dhcp = Some(s.sockets.add(client));
                s.count += 1;
            }
        }
        self.needs_poll = true;
        Ok(())
    }
    fn entry(&self, id: SockId) -> Result<&Entry, NetError> {
        self.entries
            .get(id.index())
            .and_then(Option::as_ref)
            .filter(|e| e.id == id && e.role != Role::Orphan)
            .ok_or(NetError::Inval)
    }
    fn entry_mut(&mut self, id: SockId) -> Result<&mut Entry, NetError> {
        self.entries
            .get_mut(id.index())
            .and_then(Option::as_mut)
            .filter(|e| e.id == id && e.role != Role::Orphan)
            .ok_or(NetError::Inval)
    }
    fn mark(&mut self, id: SockId) {
        if self.dirty[id.index()].is_none() {
            self.dirty[id.index()] = Some(id);
        }
    }
    fn touch(&mut self, id: SockId) {
        self.mark(id);
        self.needs_poll = true;
    }
    /// Whether this exact generation is a live user or listener identity.
    pub fn contains(&self, id: SockId) -> bool {
        self.entry(id).is_ok()
    }
    /// Creates bookkeeping for the supplied address family and protocol.
    pub fn open(&mut self, family: Family, proto: Proto) -> Result<SockId, NetError> {
        let idx = self.entries.iter().enumerate().position(|(i, _)| self.slot_free(i)).ok_or(NetError::NoBufs)?;
        self.generations[idx] = self.generations[idx].wrapping_add(1);
        let id = SockId { idx: idx as u32, generation: self.generations[idx] };
        let mut e = Entry::new(id, proto);
        e.options.v6 = family == Family::V6;
        self.entries[idx] = Some(e);
        self.live.push(idx);
        Ok(id)
    }

    /// Snapshot only a socket which has never acquired a local binding or
    /// transport. The owner serializes this with operations on that socket.
    pub fn unbound_state(&self, id: SockId) -> Result<UnboundState, NetError> {
        let e = self.entry(id)?;
        if !e.bound.is_none() || e.role != Role::Fresh || e.handles.iter().any(Option::is_some) {
            return Err(NetError::Inval);
        }
        Ok(UnboundState::of(e))
    }

    /// Snapshot a UDP wildcard bind with a kernel-chosen port, before any
    /// connection or send. Re-homing deliberately discards its old port/queues.
    pub fn udp_rehome_state(&self, id: SockId) -> Result<UnboundState, NetError> {
        let e = self.entry(id)?;
        if e.proto != Proto::Udp
            || !e.bound.is_port()
            || e.bound.addr().is_some()
            || e.bind_port_lock
            || e.peer.is_some()
            || e.sent
        {
            return Err(NetError::Inval);
        }
        Ok(UnboundState::of(e))
    }

    /// Restore pre-route options and shutdown state into a newly opened slot.
    pub fn install_unbound_state(&mut self, id: SockId, state: UnboundState) -> Result<(), NetError> {
        self.unbound_state(id)?;
        let e = self.entry_mut(id)?;
        e.options = state.options;
        e.rd = state.rd;
        e.wr = state.wr;
        e.error = state.error;
        Ok(())
    }
    /// Restrict a fresh uplink socket's implicit bind to eth0, excluding lo.
    /// No port or transport buffer is allocated until connect or send.
    pub fn restrict_to_eth(&mut self, id: SockId, peer: IpAddress) -> Result<(), NetError> {
        self.unbound_state(id)?;
        let v6 = canonical(peer).is_ipv6();
        if self.entry(id)?.options.v6only && !v6 {
            return Err(NetError::NetUnreach);
        }
        let addr = self
            .interface_addresses(IfaceId::Eth0)
            .iter()
            .map(|cidr| cidr.address())
            .find(|addr| addr.is_ipv6() == v6)
            .ok_or(NetError::NetUnreach)?;
        self.entry_mut(id)?.uplink = true;
        self.entry_mut(id)?.bound = LocalBind::AddrOnly(AddrBind { addr, reuse_addr: false, reuse_port: false });
        Ok(())
    }

    fn live_entries(&self) -> impl Iterator<Item = &Entry> {
        self.live.iter().map(|&i| self.entries[i].as_ref().unwrap())
    }
    fn unbound_req(&self, id: SockId) -> Result<Bound, NetError> {
        let e = self.entry(id)?;
        Ok(Bound::new(BindReq::default(), e.options.v6, e.options.v6only))
    }
    fn ip_mtu(&self, iface: IfaceId) -> usize {
        match iface {
            IfaceId::Lo => self.lo.capabilities().max_transmission_unit,
            IfaceId::Eth0 => self.eth.as_ref().unwrap().info().mtu.min(ETH_FRAME_MAX - 14),
        }
    }
    fn broadcast(&self, addr: IpAddress, iface: IfaceId) -> bool {
        is_broadcast(&self.interfaces[iface.index()].as_ref().unwrap().iface, addr)
    }
    fn resolve(&self, id: SockId, mut remote: IpEndpoint) -> Result<(IpEndpoint, IfaceId), NetError> {
        let e = self.entry(id)?;
        if remote.port == 0 && !matches!(e.proto, Proto::IcmpEcho { .. }) {
            return Err(NetError::Inval);
        }
        remote.addr = canonical(remote.addr);
        if remote.addr.is_unspecified() {
            return Err(NetError::AddrNotAvail);
        }
        if !family_ok(e.options.v6, e.options.v6only, remote.addr) {
            return Err(NetError::NetUnreach);
        }
        let iface = self.route(remote.addr)?;
        if let Some(addr) = e.bound.addr()
            && !loopback(addr)
            && !self.local(addr)
            && (!e.uplink || !self.interface_addresses(IfaceId::Eth0).is_empty())
        {
            return Err(NetError::AddrNotAvail);
        }
        if e.bound.addr().is_some() && e.iface.is_some_and(|f| f != iface) {
            return Err(NetError::NetUnreach);
        }
        Ok((remote, iface))
    }
    fn route(&self, addr: IpAddress) -> Result<IfaceId, NetError> {
        if loopback(addr) {
            return Ok(IfaceId::Lo);
        }
        if !canonical(addr).is_ipv4() || self.interfaces[1].as_ref().is_none_or(|s| s.iface.ip_addrs().is_empty()) {
            return Err(NetError::NetUnreach);
        }
        if self.gateway.is_none()
            && !self.interfaces[1]
                .as_ref()
                .unwrap()
                .iface
                .ip_addrs()
                .iter()
                .any(|cidr| cidr.contains_addr(&canonical(addr)))
            && canonical(addr) != IpAddress::Ipv4(Ipv4Address::BROADCAST)
        {
            return Err(NetError::NetUnreach);
        }
        Ok(IfaceId::Eth0)
    }
    /// Whether an address belongs to one of this stack's local interfaces.
    pub fn local(&self, addr: IpAddress) -> bool {
        loopback(addr)
            || self.interfaces[1]
                .as_ref()
                .is_some_and(|s| s.iface.ip_addrs().iter().any(|c| c.address() == canonical(addr)))
    }
    fn coverage(&self, addr: Option<IpAddress>) -> [bool; 2] {
        match addr.map(canonical).filter(|a| !a.is_unspecified()) {
            Some(addr) => [loopback(addr), !loopback(addr)],
            None => [true, self.eth.is_some()],
        }
    }
    fn coverage_count(&self, addr: Option<IpAddress>) -> usize {
        self.coverage(addr).into_iter().filter(|v| *v).count()
    }
    fn iface_ipv4(&self, iface: IfaceId) -> Ipv4Address {
        self.interfaces[iface.index()]
            .as_ref()
            .unwrap()
            .iface
            .ip_addrs()
            .iter()
            .find_map(|cidr| if let IpCidr::Ipv4(cidr) = cidr { Some(cidr.address()) } else { None })
            .unwrap_or(Ipv4Address::UNSPECIFIED)
    }
    fn iface_addr(&self, iface: IfaceId, v6: bool) -> Option<IpAddress> {
        if iface == IfaceId::Lo {
            Some(loopback_addr(v6))
        } else {
            self.interfaces[iface.index()].as_ref()?.iface.ip_addrs().first().map(|c| c.address())
        }
    }
    /// Roll back an unpublished socket. No watcher can be waiting for a
    /// close notification on this generation, so its slot is immediately free.
    pub fn cancel_open(&mut self, id: SockId, now: Instant) {
        if self.contains(id) {
            self.close(id, false, now);
            if !self.contains(id) {
                self.dirty[id.index()] = None;
            }
        }
    }
    fn slot_free(&self, idx: usize) -> bool {
        self.entries[idx].is_none() && self.dirty[idx].is_none()
    }
    /// Bookkeeping slots reusable after close notifications have been drained.
    /// A removed entry with a pending generation notification is still busy.
    pub fn free_socket_slots(&self) -> usize {
        (0..self.entries.len()).filter(|&i| self.slot_free(i)).count()
    }
    /// Exact preparations consumed on success. Re-call under the same stack
    /// lock hold as the operation after preparing buffers outside the lock;
    /// another caller may have changed coverage or filled a listener pool.
    pub fn preps_needed(&self, id: SockId, operation: PrepFor<'_>) -> usize {
        let Ok(e) = self.entry(id) else {
            return 0;
        };
        match operation {
            PrepFor::Bind(req) => {
                if e.proto == Proto::Tcp || e.bound.is_port() {
                    0
                } else {
                    self.coverage_count(req.addr)
                }
            }
            PrepFor::Listen(backlog) => {
                if e.proto != Proto::Tcp {
                    0
                } else {
                    self.pool_needed(id, backlog).iter().sum()
                }
            }
            PrepFor::Connect(ep) => {
                self.resolve(id, ep).ok().map_or(0, |(_, i)| usize::from(e.handles[i.index()].is_none()))
            }
            PrepFor::Send(ep) => {
                let Some(ep) = ep.or(e.peer) else {
                    return 0;
                };
                if e.proto == Proto::Tcp {
                    return 0;
                }
                if self.resolve(id, ep).is_err() {
                    return 0;
                }
                if e.bound.is_none() {
                    self.coverage_count(None)
                } else {
                    self.resolve(id, ep).ok().map_or(0, |(_, i)| usize::from(e.handles[i.index()].is_none()))
                }
            }
        }
    }
    /// Reserves a local port and installs prepared datagram slots atomically; expires TIME-WAIT using now.
    pub fn bind(&mut self, id: SockId, req: BindReq, preps: Preps<'_>, now: Instant) -> Result<(), NetError> {
        self.bind_inner(id, req, preps, now, true)
    }
    fn bind_inner(
        &mut self,
        id: SockId,
        req: BindReq,
        mut preps: Preps<'_>,
        now: Instant,
        explicit: bool,
    ) -> Result<(), NetError> {
        self.ports.expire(now);
        let explicit_port = req.port != 0;
        let e = self.entry(id)?;
        let was_addr_only = matches!(e.bound, LocalBind::AddrOnly(_));
        let mut req = Bound::new(req, e.options.v6, e.options.v6only);
        // Linux v6.12 net/ipv4/af_inet.c:528 (`__inet_bind`) rejects only when
        // `inet_num != 0`; after `disconnect` unhashes a port/identifier while
        // keeping `SOCK_BINDADDR_LOCK` (`LocalBind::AddrOnly`), both an
        // explicit `bind` and an implicit `connect`/`send` may bind a port.
        if e.bound.is_port() {
            return Err(NetError::Inval);
        }
        if let Some(addr) = req.addr {
            if req.v6only && canonical(addr).is_ipv4() || !req.v6 && canonical(addr).is_ipv6() {
                return Err(NetError::Inval);
            }
            if !addr.is_unspecified() && !self.local(addr) {
                return Err(NetError::AddrNotAvail);
            }
            req.addr = Some(canonical(addr)).filter(|a| !a.is_unspecified());
        }
        let proto = e.proto;
        let coverage = self.coverage(req.addr);
        let mut prepared: [Option<ConnectPrep>; 2] = [None, None];
        if proto != Proto::Tcp {
            for i in 0..2 {
                if coverage[i] {
                    if self.interfaces[i].as_ref().is_none_or(|s| s.count == NET_SOCKETS) {
                        return Err(NetError::NoBufs);
                    }
                    let p = preps.next().ok_or(NetError::NoBufs)?;
                    if !matches!(
                        (&p, proto),
                        (ConnectPrep::Udp(_), Proto::Udp) | (ConnectPrep::Icmp(_), Proto::IcmpEcho { .. })
                    ) {
                        return Err(NetError::Inval);
                    }
                    prepared[i] = Some(p);
                }
            }
        }
        // Linux v6.12 net/ipv4/udp.c get_port failure reaches inet_autobind
        // in net/ipv4/af_inet.c as -EAGAIN. Keep it distinct from backpressure.
        let bound = self.ports.bind(id, proto, req).map_err(|err| match (err, explicit, proto) {
            (NetError::AddrNotAvail, true, _) => NetError::AddrInUse,
            (NetError::AddrNotAvail, false, Proto::Udp | Proto::IcmpEcho { .. }) => NetError::PortsExhausted,
            _ => err,
        })?;
        for (i, p) in prepared.iter_mut().enumerate() {
            if let Some(p) = p {
                let ok = configure_datagram(p, proto, bound, i, self.entry(id)?.options.ttl).is_ok();
                if !ok {
                    self.ports.release(id);
                    return Err(NetError::Inval);
                }
            }
        }
        for (i, p) in prepared.iter_mut().enumerate() {
            if let Some(p) = p.take() {
                self.install_datagram(id, i, p)?;
            }
        }
        self.bind_order += 1;
        let order = self.bind_order;
        let e = self.entry_mut(id)?;
        let addr_locked = if explicit { bound.addr.is_some() } else { was_addr_only };
        e.bound = LocalBind::Port { bound, addr_locked };
        if explicit {
            e.bind_port_lock = explicit_port;
        }
        e.bind_order = order;
        e.options.v6 = bound.v6;
        e.options.v6only = bound.v6only;
        e.iface = e.bound.iface();
        self.touch(id);
        Ok(())
    }
    fn install_datagram(&mut self, id: SockId, i: usize, mut prep: ConnectPrep) -> Result<(), NetError> {
        if self.interfaces[i].as_ref().is_none_or(|s| s.count == NET_SOCKETS) {
            return Err(NetError::NoBufs);
        }
        let head = if let ConnectPrep::Icmp(ref mut p) = prep {
            if let Some(ident) = self.entry(id)?.raw_ident {
                p.socket.bind(icmp::Endpoint::Ident(ident)).map_err(|_| NetError::Inval)?;
            }
            Some(core::mem::take(&mut p.head))
        } else {
            None
        };
        if i == 1
            && let ConnectPrep::Udp(ref mut p) = prep
        {
            self.entry_mut(id)?.eth_udp = core::mem::take(&mut p.eth_udp);
        }
        let (h, c) = self.interfaces[i].as_mut().unwrap().add(prep)?;
        let e = self.entry_mut(id)?;
        e.handles[i] = Some(h);
        e.charges[i] = Some(c);
        e.icmp_head[i] = head;
        Ok(())
    }
    fn missing_datagram(&mut self, id: SockId, i: usize, mut prep: ConnectPrep) -> Result<(), NetError> {
        let e = self.entry(id)?;
        let req = e.bound.port_bound().ok_or(NetError::Inval)?;
        configure_datagram(&mut prep, e.proto, req, i, e.options.ttl)?;
        self.install_datagram(id, i, prep)
    }
    fn autobind_tcp(
        &mut self,
        id: SockId,
        mut req: Bound,
        local: IpAddress,
        remote: IpEndpoint,
        iface: IfaceId,
        now: Instant,
    ) -> Result<Bound, NetError> {
        req.addr = Some(local);
        self.ports.prepare_connect(req);
        let (min, max) = self.ports.local_port_range();
        // Only retired, quiescent loopback tuples qualify for early recycling.
        // This FIFO analogue of tcp_tw_reuse=2 does not use TCP timestamps.
        let cutoff =
            (iface == IfaceId::Lo && self.lo.queued() == 0).then_some(now + TIME_WAIT - Duration::from_secs(1));
        for _ in min..=max {
            let port = self.ports.connect_candidate();
            let tuple = Tuple { local: IpEndpoint::new(local, port), remote };
            if tuple.local == tuple.remote || self.ports.connect_excluded(port) {
                continue;
            }
            // bind_connect excludes the forward live tuple; tcp_tuple_in_use
            // checks the resolved tuple again before installation.
            // The reverse check is defence in depth: LAST_ACK normally keeps
            // the forward TIME-WAIT socket live until its ACK drains the FIFO.
            let reusable_before = cutoff.filter(|_| {
                !self.ports.tcp_port_used(port) || !self.tcp_live_tuple_in_use(iface.index(), tuple.reversed(), now)
            });
            match self.ports.bind_connect(id, req, tuple, reusable_before) {
                Ok(bound) => return Ok(bound),
                Err(NetError::AddrNotAvail) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(NetError::AddrNotAvail)
    }
    /// Starts TCP nonblocking connection or selects a datagram peer; wrong preparation kinds give Inval.
    pub fn connect(
        &mut self,
        id: SockId,
        mut remote: IpEndpoint,
        prep: Option<ConnectPrep>,
        now: Instant,
    ) -> Result<(), NetError> {
        self.ports.expire(now);
        let e = self.entry(id)?;
        if e.proto == Proto::Tcp {
            if e.connected && (e.connect_reported || self.tcp_ref(id)?.state() != tcp::State::Closed) {
                if e.connect_reported {
                    return Err(NetError::IsConn);
                }
                self.entry_mut(id)?.connect_reported = true;
                return Ok(());
            }
            if e.peer.is_some() {
                if self.tcp_ref(id)?.state() == tcp::State::Closed {
                    let error = e.error.unwrap_or(NetError::ConnAborted);
                    self.drop_tcp_slot(id)?;
                    self.touch(id);
                    return Err(error);
                }
                return Err(NetError::Already);
            }
            if matches!(e.role, Role::Listener { .. }) {
                return Err(NetError::IsConn);
            }
        }
        if prep.as_ref().is_some_and(|p| {
            !matches!(
                (p, e.proto),
                (ConnectPrep::Tcp(_), Proto::Tcp)
                    | (ConnectPrep::Udp(_), Proto::Udp)
                    | (ConnectPrep::Icmp(_), Proto::IcmpEcho { .. })
            )
        }) {
            return Err(NetError::Inval);
        }
        let (resolved, iface) = self.resolve(id, remote)?;
        remote = resolved;
        let i = iface.index();
        let v6 = e.options.v6;
        let proto = e.proto;
        let bound = e.bound;
        if proto == Proto::Tcp {
            let mut p = match prep {
                Some(ConnectPrep::Tcp(p)) => p,
                Some(_) => return Err(NetError::Inval),
                None => return Err(NetError::NoBufs),
            };
            if self.interfaces[i].as_ref().unwrap().count == NET_SOCKETS {
                return Err(NetError::NoBufs);
            }
            let req = match bound.port_bound() {
                Some(b) => b,
                None => {
                    let req = Bound::new(BindReq::default(), v6, e.options.v6only);
                    let local = self.iface_addr(iface, remote.addr.is_ipv6()).ok_or(NetError::AddrNotAvail)?;
                    self.autobind_tcp(id, req, local, remote, iface, now)?
                }
            };
            let s = self.interfaces[i].as_mut().unwrap();
            let endpoint = IpListenEndpoint { addr: req.addr, port: req.port };
            if p.socket.connect(s.iface.context(), remote, endpoint).is_err() {
                if !bound.is_port() {
                    self.ports.release(id);
                }
                return Err(NetError::AddrNotAvail);
            }
            // Resolve the actual local address before checking the tuple, but
            // do not install or transmit the prepared SYN until it is unique.
            let tuple = Tuple { local: p.socket.local_endpoint().unwrap(), remote };
            if self.tcp_tuple_in_use(i, tuple, now) {
                if !bound.is_port() {
                    self.ports.release(id);
                }
                return Err(NetError::AddrNotAvail);
            }
            let (h, c) = self.interfaces[i].as_mut().unwrap().add(ConnectPrep::Tcp(p))?;
            let e = self.entry_mut(id)?;
            e.handles[i] = Some(h);
            e.charges[i] = Some(c);
            e.bound = LocalBind::Port { bound: req, addr_locked: false };
            e.last_arrival = now;
            e.rx_rejected = 0;
            e.rd = false;
            e.wr = false;
            e.error = None;
            e.auto_bound = !bound.is_port();
            e.peer = Some(remote);
            e.iface = Some(iface);
            e.options.v6 = v6;
            e.role = Role::Active;
            e.deadline = Some(now + CONNECT_TIMEOUT);
            self.apply_tcp_options(id);
            self.touch(id);
            return Err(NetError::InProgress);
        }
        match bound {
            LocalBind::AddrOnly(a) => match (proto, prep) {
                (Proto::Udp, Some(ConnectPrep::Udp(p))) => {
                    self.bind_inner(id, a.request(), Preps::Udp(&mut core::iter::once(p)), now, false)?
                }
                (Proto::IcmpEcho { raw: false }, Some(ConnectPrep::Icmp(p))) => {
                    self.bind_inner(id, a.request(), Preps::Icmp(&mut core::iter::once(p)), now, false)?
                }
                (_, Some(_)) => return Err(NetError::Inval),
                (_, None) => return Err(NetError::NoBufs),
            },
            LocalBind::Port { .. } => {
                if self.entry(id)?.handles[i].is_none() {
                    self.missing_datagram(id, i, prep.ok_or(NetError::NoBufs)?)?;
                }
            }
            LocalBind::None => {
                // Connecting selects one interface, unlike a wildcard bind.
                let local = self.iface_addr(iface, remote.addr.is_ipv6()).ok_or(NetError::AddrNotAvail)?;
                let req = BindReq { addr: Some(local), ..BindReq::default() };
                match prep {
                    Some(ConnectPrep::Udp(p)) => {
                        self.bind_inner(id, req, Preps::Udp(&mut core::iter::once(p)), now, false)?
                    }
                    Some(ConnectPrep::Icmp(p)) => {
                        self.bind_inner(id, req, Preps::Icmp(&mut core::iter::once(p)), now, false)?
                    }
                    Some(_) => return Err(NetError::Inval),
                    None => return Err(NetError::NoBufs),
                }
            }
        }
        let e = self.entry_mut(id)?;
        e.peer = Some(remote);
        e.iface = Some(iface);
        e.connected = true;
        e.options.v6 = v6;
        self.filter_datagrams(id);
        self.touch(id);
        Ok(())
    }
    fn tcp_tuple_in_use(&self, i: usize, tuple: Tuple, now: Instant) -> bool {
        self.ports.tuple_reserved(tuple, now) || self.tcp_live_tuple_in_use(i, tuple, now)
    }
    fn tcp_live_tuple_in_use(&self, i: usize, tuple: Tuple, now: Instant) -> bool {
        self.live_entries().any(|e| {
            e.proto == Proto::Tcp
                && e.handles[i].is_some_and(|h| {
                    let s = self.interfaces[i].as_ref().unwrap().sockets.get::<tcp::Socket>(h);
                    !matches!(s.state(), tcp::State::Closed | tcp::State::Listen)
                        && !(s.state() == tcp::State::TimeWait && e.time_wait_until.is_some_and(|t| now >= t))
                        && s.local_endpoint() == Some(tuple.local)
                        && s.remote_endpoint() == Some(tuple.remote)
                })
        })
    }
    /// Disconnects a socket per Linux v6.12 (`tcp_disconnect` /
    /// `__udp_disconnect` / `ping_v4_unhash`).
    ///
    /// - TCP (Linux v6.12 `net/ipv4/tcp.c:3270-3404`, `tcp_disconnect`):
    ///   a listener stops listening (aborting queued children and clearing its
    ///   port-table listening flag) while keeping its local binding; an active
    ///   socket in `tcp_need_reset` (`SynReceived`, `Established`, `FinWait1`,
    ///   `FinWait2`, `CloseWait`) or `Closing`/`LastAck` with unsent data sends
    ///   a RST via a preallocated `RstOrphan` (bounded by total transport slots
    ///   so the RST is never dropped when `entries` is full) and sets
    ///   `NetError::ConnReset`; `SynSent` sets `NetError::ConnReset` without
    ///   sending a RST; `TimeWait`, `Closed`, and clean `Closing`/`LastAck`
    ///   send no RST and preserve any pending error. Explicit binds are kept,
    ///   auto-binds are released, and peer/connected/shutdown flags are reset.
    /// - UDP / ICMP: clears the peer filter. For UDP and ping sockets without an
    ///   explicit nonzero port/identifier bind (`SOCK_BINDPORT_LOCK`, Linux v6.12
    ///   `net/ipv4/udp.c:1950-1960`, `net/ipv4/ping.c:447-454,1007`), also
    ///   releases the auto-bound port/identifier while preserving an explicitly
    ///   bound local address (`SOCK_BINDADDR_LOCK`, `LocalBind::AddrOnly`). UDP
    ///   keeps any already-queued RX datagrams in an oldest-first FIFO after
    ///   releasing the port so `recv` still returns them, and keeps the
    ///   transport polling for egress (while blocking new ingress) until any
    ///   already-accepted outgoing datagrams drain or `ORPHAN_TIMEOUT` expires.
    pub fn disconnect(&mut self, id: SockId, now: Instant) -> Result<(), NetError> {
        self.now = now;
        let e = self.entry(id)?;
        if e.proto == Proto::Tcp {
            if matches!(e.role, Role::Listener { .. }) {
                self.close_children(id, now);
                self.ports.unlisten(id);
                clear_connection(self.entry_mut(id)?);
                self.touch(id);
                self.update_shortfalls();
                return Ok(());
            }
            let has_slot = e.handles.iter().any(Option::is_some) || e.retired.is_some();
            if !has_slot {
                clear_connection(self.entry_mut(id)?);
                self.touch(id);
                return Ok(());
            }
            let prev_error = e.error;
            let iface = e.iface;
            let (old_state, has_unsent) =
                self.tcp_ref(id).map_or((None, false), |s| (Some(s.state()), s.send_queue() > 0));
            // Linux v6.12 net/ipv4/tcp.c:3270-3404 (`tcp_disconnect`):
            // send RST on `tcp_need_reset(old_state)` or unsent data;
            // `SYN_SENT` sets `ECONNRESET` without a RST; `TIME_WAIT`,
            // `CLOSE`, and clean `CLOSING`/`LAST_ACK` set neither and keep
            // any pending `sk_err`.
            let need_reset = matches!(
                old_state,
                Some(
                    tcp::State::SynReceived
                        | tcp::State::Established
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::CloseWait
                )
            ) || (has_unsent && matches!(old_state, Some(tcp::State::Closing | tcp::State::LastAck)));
            let set_reset_err = need_reset || old_state == Some(tcp::State::SynSent);
            if need_reset && let Some(iface) = iface {
                let i = iface.index();
                if self.entry(id)?.handles[i].is_some() {
                    let s = self.tcp_mut(id).unwrap();
                    s.abort();
                    quiesce_tcp(s);
                    let e = self.entry_mut(id).unwrap();
                    if let (Some(handle), Some(charge)) = (e.handles[i].take(), e.charges[i].take()) {
                        // Bounded by total transport slots (2 * NET_SOCKETS),
                        // so pushing never allocates and never drops a RST.
                        self.rst_orphans.push(RstOrphan {
                            iface,
                            handle,
                            _charge: charge,
                            deadline: now + ORPHAN_TIMEOUT,
                        });
                    }
                }
            }
            self.drop_tcp_slot(id)?;
            self.entry_mut(id)?.error = if set_reset_err { Some(NetError::ConnReset) } else { prev_error };
            self.touch(id);
            return Ok(());
        }
        let proto = e.proto;
        let release_binding = proto.releases_ephemeral_on_disconnect() && !e.bind_port_lock;
        let handles = e.handles;
        let bound_addr = e.bound.addr();

        if release_binding {
            for (i, h) in handles.into_iter().enumerate() {
                if let Some(h) = h {
                    let charge = self.entry_mut(id)?.charges[i].take().unwrap();
                    if proto == Proto::Udp {
                        self.retire_udp_handle(id, i, h, charge, true, now);
                    } else {
                        let source =
                            (i == 0).then(|| bound_addr.filter(|a| *a != loopback_addr(a.is_ipv6()))).flatten();
                        self.retire_icmp_handle(i, h, charge, source, now);
                    }
                }
            }
            self.ports.release(id);
        }
        let e = self.entry_mut(id)?;
        e.peer = None;
        e.connected = false;
        if release_binding {
            e.bound = match e.bound {
                LocalBind::Port { bound: b, addr_locked: true } => match b.addr {
                    Some(addr) => {
                        LocalBind::AddrOnly(AddrBind { addr, reuse_addr: b.reuse_addr, reuse_port: b.reuse_port })
                    }
                    None => LocalBind::None,
                },
                LocalBind::AddrOnly(a) => LocalBind::AddrOnly(a),
                _ => LocalBind::None,
            };
            e.handles = [None; 2];
            e.charges = [None, None];
            e.iface = e.bound.iface();
            e.heads = [Head::default(); 2];
            e.sequence = e.sequence.map(|n| n.wrapping_add(1));
            e.icmp_head = [None, None];
            e.icmp_destinations = [Destinations::default(); 2];
            e.bind_order = 0;
            e.udp_zero_tx = [false; 2];
            if proto == Proto::Udp {
                self.filter_datagrams(id);
            }
        } else {
            e.iface = e.bound.iface();
        }
        self.touch(id);
        Ok(())
    }
}

fn listen_endpoint(req: Bound, iface: usize) -> IpListenEndpoint {
    IpListenEndpoint {
        addr: req
            .addr
            .or_else(|| (iface == 0 && req.v6 && req.v6only).then_some(IpAddress::Ipv6(Ipv6Address::LOCALHOST))),
        port: req.port,
    }
}

impl<D: NetDevice> Stack<D> {
    fn snapshot(&mut self, i: usize) {
        let Some(s) = self.interfaces[i].as_mut() else {
            return;
        };
        for &idx in &self.live {
            self.snapshots[idx] = Snapshot::default();
            let e = self.entries[idx].as_mut().unwrap();
            let Some(h) = e.handles[i] else {
                continue;
            };
            if e.proto == Proto::Tcp {
                let t = s.sockets.get_mut::<tcp::Socket>(h);
                self.snapshots[idx] = Snapshot {
                    state: Some(t.state()),
                    rx: t.recv_queue(),
                    tx: t.send_queue(),
                    can_send: t.can_send(),
                    tuple: t.local_endpoint().zip(t.remote_endpoint()).map(|(local, remote)| Tuple { local, remote }),
                };
            } else if e.proto == Proto::Udp {
                let u = s.sockets.get::<udp::Socket>(h);
                self.snapshots[idx].rx = u.recv_queue();
                self.snapshots[idx].tx = u.send_queue();
                self.snapshots[idx].can_send = u.can_send();
            } else {
                let socket = s.sockets.get::<icmp::Socket>(h);
                self.snapshots[idx].tx = socket.send_queue();
                self.snapshots[idx].can_send = socket.can_send();
                self.snapshots[idx].rx = socket.recv_queue();
            }
        }
    }
    fn observe(
        &mut self,
        i: usize,
        packet: Option<&crate::packet::TcpPacketInfo>,
        destination: Option<IpAddress>,
        arrival: bool,
    ) {
        // Select one ping owner at arrival, before any cache drains a queue.
        // Raw sockets remain independent recipients. Record the decision with
        // the destination so later binds cannot steal already queued replies.
        let ping_owner = destination.and_then(|dst| self.ping_recipient(i, dst));
        for pos in (0..self.live.len()).rev() {
            let idx = self.live[pos];
            let e = self.entries[idx].as_ref().unwrap();
            let Some(h) = e.handles[i] else {
                continue;
            };
            let id = e.id;
            if e.proto != Proto::Tcp {
                if matches!(e.proto, Proto::IcmpEcho { .. })
                    && let Some(dst) = destination
                    && self.interfaces[i].as_ref().unwrap().sockets.get::<icmp::Socket>(h).recv_queue()
                        > self.snapshots[idx].rx
                {
                    let deliver = e.proto == (Proto::IcmpEcho { raw: true }) || ping_owner == Some(id);
                    self.entries[idx].as_mut().unwrap().icmp_destinations[i].push(dst, deliver);
                }
                self.filter_datagrams(id);
                let e = self.entries[idx].as_ref().unwrap();
                let sockets = &self.interfaces[i].as_ref().unwrap().sockets;
                let (queued, can_send) = if e.proto == Proto::Udp {
                    let socket = sockets.get::<udp::Socket>(h);
                    (socket.send_queue(), socket.can_send())
                } else {
                    let socket = sockets.get::<icmp::Socket>(h);
                    (socket.send_queue(), socket.can_send())
                };
                // Payload occupancy alone misses zero-length datagrams that
                // exhaust the packet metadata ring.
                let writable = e.datagram_tx_iface(i)
                    && (queued < self.snapshots[idx].tx || can_send && !self.snapshots[idx].can_send);
                if writable || arrival && e.heads[i].present {
                    self.mark(id);
                }
                continue;
            }
            let before = self.snapshots[idx];
            let e = self.entries[idx].as_mut().unwrap();
            let s = self.interfaces[i].as_mut().unwrap().sockets.get_mut::<tcp::Socket>(h);
            if e.rd
                && e.wr
                && matches!(before.state, Some(tcp::State::FinWait1 | tcp::State::FinWait2))
                && s.recv_queue() > before.rx
            {
                // smoltcp exposes prefix dequeue only. Logically truncate the
                // new suffix, then discard it once the legitimate prefix drains.
                e.rx_rejected = s.recv_queue() - before.rx;
                discard_rejected_rx(s, e.rx_rejected);
                s.abort();
                e.error = Some(NetError::ConnReset);
            }
            let state = s.state();
            if state == tcp::State::TimeWait && e.time_wait_until.is_none() {
                e.time_wait_until = Some(self.now + TIME_WAIT);
            }
            let changed = before.state != Some(state) || s.recv_queue() > before.rx || s.send_queue() < before.tx;
            let arrived = packet.is_some_and(|p| Some(p.tuple.reversed()) == before.tuple);
            let reset = arrived && packet.unwrap().rst;
            if arrived {
                e.last_arrival = self.now;
                e.keep_deadline = None;
                e.keep_probes = 0;
                e.keep_armed = s.keep_alive().map(|d| self.now + d);
                if e.role == Role::Orphan
                    && s.send_queue() < before.tx
                    && matches!(state, tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck)
                {
                    e.deadline = Some(self.now + ORPHAN_TIMEOUT);
                }
            }
            e.fin_received |= matches!(
                state,
                tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait
            );
            if state == tcp::State::FinWait2 && before.state != Some(state) {
                e.fin_wait_since = Some(self.now);
                if e.role == Role::Orphan {
                    if let Some(deadline) = e.options.fin_wait2_deadline(self.now) {
                        e.deadline = Some(deadline);
                    } else {
                        s.abort();
                        e.deadline = Some(self.now + ORPHAN_TIMEOUT);
                    }
                }
            }
            if state == tcp::State::Closed
                && before.state != Some(tcp::State::Closed)
                && e.role != Role::Orphan
                && !matches!(e.role, Role::Pool(_))
            {
                e.error = match (reset, before.state) {
                    (_, Some(tcp::State::TimeWait)) | (false, Some(tcp::State::LastAck)) => None,
                    (true, Some(tcp::State::SynSent)) => Some(NetError::ConnRefused),
                    (true, Some(tcp::State::CloseWait)) => Some(NetError::Pipe),
                    _ => Some(NetError::ConnReset),
                };
                e.connected = false;
                e.keep_armed = None;
                e.keep_probes = 0;
                s.set_keep_alive(None);
                e.wr = true;
                e.deadline = None;
                e.keep_deadline = None;
            }
            if matches!(state, tcp::State::Established | tcp::State::CloseWait) && e.role != Role::Orphan {
                e.connected = true;
                e.deadline = None;
                e.peer = s.remote_endpoint();
                s.set_timeout(None);
                if before.state != Some(state) {
                    e.last_arrival = self.now;
                    s.set_keep_alive(e.options.keepalive.then_some(e.options.idle));
                }
                if e.options.keepalive {
                    if arrived || before.state != Some(state) {
                        s.set_keep_alive(Some(e.options.idle));
                    }
                    if e.keep_armed.is_none() {
                        e.keep_armed = Some(self.now);
                    }
                }
                if let Role::Pool(parent) = e.role {
                    self.queue_order = self.queue_order.wrapping_add(1);
                    e.role = Role::Queued(parent, self.queue_order);
                    self.dirty[parent.index()].get_or_insert(parent);
                }
            }
            let failed_pool = matches!(e.role, Role::Pool(_))
                && (state == tcp::State::Closed
                    || state == tcp::State::Listen && before.state != Some(tcp::State::Listen));
            if changed {
                self.mark(id);
            }
            if failed_pool {
                self.remove(id, false, self.now);
            }
        }
    }
    fn ping_recipient(&self, i: usize, destination: IpAddress) -> Option<SockId> {
        let sockets = &self.interfaces[i].as_ref()?.sockets;
        // Only checksum-validated echo delivery grows an Ident socket's RX.
        // Derive the identifier from such a socket rather than parsing twice.
        let ident = self
            .live_entries()
            .find(|e| {
                e.proto == (Proto::IcmpEcho { raw: false })
                    && e.handles[i]
                        .is_some_and(|h| sockets.get::<icmp::Socket>(h).recv_queue() > self.snapshots[e.id.index()].rx)
            })?
            .bound
            .port_bound()?
            .port;
        self.live_entries()
            .filter(|e| {
                e.proto == (Proto::IcmpEcho { raw: false })
                    && e.handles[i].is_some()
                    && e.bound.port_bound().is_some_and(|b| b.port == ident && b.addr.is_none_or(|a| a == destination))
                    && family_ok(e.options.v6, e.options.v6only, destination)
            })
            .max_by_key(|e| e.bind_order)
            .map(|e| e.id)
    }
    /// Select a TCP owner before smoltcp's first-match demultiplexing. The
    /// one-slot set prevents a wildcard pool stealing a tuple or a later
    /// SO_REUSEPORT listener receiving a first-bound listener's excess SYN.
    fn syn_action(&self, i: usize, packet: Option<&crate::packet::TcpPacketInfo>) -> Syn {
        let Some(p) = packet else {
            return Syn::Deliver(None);
        };
        let tuple = p.tuple.reversed();
        let sockets = &self.interfaces[i].as_ref().unwrap().sockets;
        if let Some(e) = self.live_entries().find(|e| {
            e.proto == Proto::Tcp
                && e.handles[i].is_some_and(|h| {
                    let s = sockets.get::<tcp::Socket>(h);
                    !matches!(s.state(), tcp::State::Closed | tcp::State::Listen)
                        && s.local_endpoint() == Some(tuple.local)
                        && s.remote_endpoint() == Some(tuple.remote)
                })
        }) {
            return Syn::Deliver(Some(e.id.index()));
        }
        if !p.syn {
            return Syn::Deliver(None);
        }
        let listener = self
            .live_entries()
            .filter(|e| {
                if !matches!(e.role, Role::Listener { .. }) {
                    return false;
                }
                let req = e.bound.port_bound().unwrap();
                req.port == tuple.local.port
                    && self.coverage(req.addr)[i]
                    && req.addr.is_none_or(|a| a == tuple.local.addr)
                    && family_ok(req.v6, req.v6only, tuple.local.addr)
            })
            .min_by_key(|e| (e.bound.port_bound().unwrap().addr.is_none(), e.bind_order));
        let Some(e) = listener else {
            return Syn::NoOwner;
        };
        let Role::Listener { backlog, .. } = e.role else {
            unreachable!();
        };
        let in_flight = self
            .live_entries()
            .filter(|child| {
                child.role == Role::Pool(e.id)
                    && child.handles.iter().enumerate().any(|(j, h)| {
                        h.is_some_and(|h| {
                            self.interfaces[j].as_ref().unwrap().sockets.get::<tcp::Socket>(h).state()
                                == tcp::State::SynReceived
                        })
                    })
            })
            .count();
        // Reserve an accept slot for each admitted handshake, across both
        // interfaces, so simultaneous final ACKs cannot overfill the queue.
        if self.queued(e.id) + in_flight > backlog {
            return Syn::Drop;
        }
        let free = self.live_entries().find(|child| {
            child.role == Role::Pool(e.id)
                && child.handles[i].is_some_and(|h| sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen)
        });
        free.map_or(Syn::Drop, |e| Syn::Deliver(Some(e.id.index())))
    }
    fn deadlines(&mut self, iface: Option<usize>) {
        for e in self.entries.iter_mut().flatten() {
            let Some(i) = e.iface.map(IfaceId::index) else {
                continue;
            };
            if iface.is_some_and(|want| want != i) {
                continue;
            }
            let expired = e.deadline.is_some_and(|d| self.now >= d);
            let keep_expired = e.keep_deadline.is_some_and(|d| self.now >= d);
            if expired {
                e.deadline = None;
            }
            if keep_expired {
                e.keep_deadline = None;
            }
            let Some(h) = e.handles[i] else {
                continue;
            };
            if e.proto != Proto::Tcp {
                continue;
            }
            let s = self.interfaces[i].as_mut().unwrap().sockets.get_mut::<tcp::Socket>(h);
            if expired && e.role == Role::Orphan {
                if s.state() != tcp::State::Closed {
                    s.abort();
                }
                e.orphan_aborted = true;
                e.keep_deadline = None;
                e.keep_armed = None;
                continue;
            }
            if s.state() == tcp::State::Closed {
                e.keep_deadline = None;
                e.keep_armed = None;
                continue;
            }
            let keep_state = matches!(s.state(), tcp::State::Established | tcp::State::CloseWait);
            if !keep_state {
                e.keep_deadline = None;
                e.keep_armed = None;
            }
            if keep_expired && keep_state && e.keep_probes >= e.options.count {
                // abort() preserves smoltcp's receive buffer.
                s.abort();
                s.set_keep_alive(None);
                e.connected = false;
                e.keep_armed = None;
                e.error = Some(NetError::TimedOut);
                e.wr = true;
                self.dirty[e.id.index()].get_or_insert(e.id);
            } else if expired && s.state() == tcp::State::SynSent {
                s.abort();
                e.error = Some(if i == 1 && !e.sent { NetError::HostUnreach } else { NetError::TimedOut });
                e.rd = true;
                e.wr = true;
                self.dirty[e.id.index()].get_or_insert(e.id);
            }
            // set_keep_alive cannot re-arm an existing timer. Change the
            // interval before its armed probe leaves so dispatch rewinds it
            // using KEEPINTVL, without inventing probes during a late poll.
            if e.options.keepalive && keep_state && e.keep_armed.is_some_and(|d| self.now >= d) {
                s.set_keep_alive(Some(e.options.interval));
            }
        }
    }
    /// Move a socket out of polling before smoltcp would erase its RX queue.
    /// abort() changes its state without clearing either buffer; because the
    /// socket is no longer polled, no reset is emitted. Its charge and slot
    /// reservation remain until close or reconnect. No receive bytes copy.
    fn retain_rx(&mut self, i: usize, expiring_only: bool) {
        if self.interfaces[i].is_none() {
            return;
        }
        if !expiring_only {
            let mut pos = 0;
            while pos < self.rst_orphans.len() {
                if self.rst_orphans[pos].iface.index() == i {
                    let o = self.rst_orphans.swap_remove(pos);
                    self.interfaces[i].as_mut().unwrap().remove(o.handle);
                } else {
                    pos += 1;
                }
            }
            let mut pos = 0;
            while pos < self.retired_icmp.len() {
                if self.retired_icmp[pos].iface == i {
                    let o = self.retired_icmp.swap_remove(pos);
                    self.interfaces[i].as_mut().unwrap().remove(o.handle);
                } else {
                    pos += 1;
                }
            }
            let mut pos = 0;
            while pos < self.retired_udp.len() {
                if self.retired_udp[pos].iface == i
                    && matches!(self.retired_udp[pos].socket, RetiredUdpSocket::Polling { .. })
                {
                    if self.detach_or_drop_polling_udp(pos) {
                        pos += 1;
                    }
                } else {
                    pos += 1;
                }
            }
        }
        for pos in (0..self.live.len()).rev() {
            let idx = self.live[pos];
            let e = self.entries[idx].as_ref().unwrap();
            if e.proto != Proto::Tcp || expiring_only && !e.time_wait_until.is_some_and(|d| self.now >= d) {
                continue;
            }
            let Some(h) = e.handles[i] else {
                continue;
            };
            let state = self.interfaces[i].as_mut().unwrap();
            let socket = state.sockets.get::<tcp::Socket>(h);
            let before = socket.state();
            if expiring_only && before != tcp::State::TimeWait || before == tcp::State::Listen {
                continue;
            }
            if e.role == Role::Orphan || matches!(e.role, Role::Pool(_)) {
                let id = e.id;
                self.remove(id, false, self.now);
                continue;
            }
            let smoltcp::socket::Socket::Tcp(mut socket) = state.sockets.remove(h) else { unreachable!() };
            socket.abort();
            socket.set_keep_alive(None);
            let e = self.entries[idx].as_mut().unwrap();
            e.retired = Some(socket);
            e.handles[i] = None;
            e.connected = false;
            e.wr = true;
            e.deadline = None;
            e.keep_deadline = None;
            e.keep_armed = None;
            e.keep_probes = 0;
            if !matches!(before, tcp::State::Closed | tcp::State::TimeWait | tcp::State::LastAck) {
                e.error = Some(NetError::ConnReset);
            }
            self.dirty[idx].get_or_insert(e.id);
        }
    }
    /// Effective local receive address, including a wildcard connect's source.
    fn udp_local_addr(&self, e: &Entry) -> Option<IpAddress> {
        e.bound.addr().or_else(|| e.peer.and_then(|p| e.iface.and_then(|i| self.iface_addr(i, p.addr.is_ipv6()))))
    }
    fn udp_accepts(&self, e: &Entry, i: usize, tuple: Tuple) -> bool {
        e.proto == Proto::Udp
            && e.handles[i].is_some()
            && e.bound.port_bound().is_some_and(|b| b.port == tuple.local.port)
            && self.udp_local_addr(e).is_none_or(|a| a == tuple.local.addr)
            && family_ok(e.options.v6, e.options.v6only, tuple.local.addr)
            && e.peer.is_none_or(|p| p == tuple.remote)
            && (e.peer.is_none() || e.iface.is_none_or(|iface| iface.index() == i))
    }
    fn udp_action(&self, i: usize, incoming: Tuple) -> Syn {
        let tuple = incoming.reversed();
        if i == 1 && self.dhcp.is_some() && incoming.local.port == 67 && incoming.remote.port == 68 {
            return Syn::Deliver(None); // smoltcp handles DHCP before UDP sockets
        }
        self.live_entries()
            .filter(|e| self.udp_accepts(e, i, tuple))
            // Linux v6.12 __udp{4,6}_lib_lookup tries the exact local
            // address before the wildcard bucket; compute_score then
            // prefers a matching connected peer within that bucket.
            .min_by_key(|e| (self.udp_local_addr(e).is_none(), e.peer.is_none(), e.bind_order))
            .map_or(Syn::NoOwner, |e| Syn::Deliver(Some(e.id.index())))
    }
    fn ingress_frame(&mut self, i: usize, len: usize, now: Instant) {
        let packet = tcp_packet(&self.frame[..len], i == 1);
        let destination = packet_destination(&self.frame[..len], i == 1);
        let action = if let Some(tuple) = udp_packet(&self.frame[..len], i == 1) {
            let action = self.udp_action(i, tuple);
            if i == 1 && self.broadcast(tuple.remote.addr, IfaceId::Eth0) && !matches!(action, Syn::Deliver(None)) {
                // smoltcp returns after its first UDP match, even for a
                // broadcast. Replay through each eligible transport's
                // one-slot set; no new buffers or receive charges are needed.
                self.snapshot(i);
                for pos in 0..self.live.len() {
                    let idx = self.live[pos];
                    if self.udp_accepts(self.entries[idx].as_ref().unwrap(), i, tuple.reversed()) {
                        self.deliver_transport(i, len, now, Syn::Deliver(Some(idx)), None);
                    }
                }
                self.observe(i, None, destination, true);
                self.note_sent(i);
                return;
            }
            action
        } else {
            self.syn_action(i, packet.as_ref())
        };
        if matches!(action, Syn::Drop) {
            return;
        }
        self.snapshot(i);
        self.deliver_transport(i, len, now, action, packet.as_ref());
        self.observe(i, packet.as_ref(), destination, true);
        self.note_sent(i);
    }
    fn deliver_transport(
        &mut self,
        i: usize,
        len: usize,
        now: Instant,
        action: Syn,
        packet: Option<&crate::packet::TcpPacketInfo>,
    ) {
        let selected = match action {
            Syn::Deliver(s) => s,
            Syn::NoOwner => None,
            Syn::Drop => return,
        };
        let state = self.interfaces[i].as_mut().unwrap();
        let temporary = selected.map(|idx| {
            let h = self.entries[idx].as_ref().unwrap().handles[i].unwrap();
            self.empty.add(state.sockets.remove(h))
        });
        let sockets =
            if matches!(action, Syn::NoOwner) || temporary.is_some() { &mut self.empty } else { &mut state.sockets };
        if i == 0 {
            let mut device = OneFrame { device: &mut self.lo, frame: Some(&self.frame[..len]) };
            state.iface.poll_ingress_single(now, &mut device, sockets);
        } else {
            let mut device = OneFrame { device: self.eth.as_mut().unwrap(), frame: Some(&self.frame[..len]) };
            state.iface.poll_ingress_single(now, &mut device, sockets);
        }
        if let Some(h) = temporary {
            let h = state.sockets.add(self.empty.remove(h));
            let entry = self.entries[selected.unwrap()].as_mut().unwrap();
            entry.handles[i] = Some(h);
            if i == 1 && entry.proto == Proto::Udp {
                let socket = state.sockets.get_mut::<udp::Socket>(h);
                if let Ok((bytes, meta)) = socket.recv() {
                    let local = state.iface.ipv4_addr().unwrap_or(Ipv4Address::UNSPECIFIED);
                    if let Ok(buf) = entry.eth_udp[0].incoming.enqueue(bytes.len(), (meta, local)) {
                        buf.copy_from_slice(bytes);
                    }
                }
            }
            if let Some(mss) = packet.as_ref().and_then(|p| p.mss)
                && matches!(self.snapshots[selected.unwrap()].state, Some(tcp::State::Listen | tcp::State::SynSent))
                && matches!(
                    state.sockets.get::<tcp::Socket>(h).state(),
                    tcp::State::SynReceived | tcp::State::Established
                )
            {
                self.entries[selected.unwrap()].as_mut().unwrap().remote_mss = mss;
            }
        }
    }
    fn detached_udp_count(&self) -> usize {
        self.retired_udp.iter().filter(|r| matches!(r.socket, RetiredUdpSocket::Detached(_))).count()
    }
    /// Retires a UDP handle released by `disconnect` (`keep_rx_owner = Some(id)`)
    /// or `close` (`keep_rx_owner = None`). Keeps the handle in `SocketSet`
    /// (`Polling`) while any accepted outgoing datagram awaits `poll_egress`
    /// (including zero-length datagrams), never receiving new packets because
    /// `udp_action` consults `live_entries()` only; otherwise detaches for
    /// unread RX (when `keep_rx_owner` is `Some`) or drops immediately.
    fn retire_udp_handle(&mut self, id: SockId, i: usize, h: SocketHandle, charge: Charge, keep: bool, now: Instant) {
        let keep_rx_owner = keep.then_some(id);
        let e = self.entries[id.index()].as_mut().unwrap();
        let zero_len = e.udp_zero_tx[i];
        let outgoing = if i == 1 { core::mem::take(&mut e.eth_udp) } else { Vec::new() };
        let (tx_pending, h) =
            if i == 1 { (outgoing[0].pending(), h) } else { self.udp_handle_has_tx(i, h, zero_len, now) };
        let has_rx = if i == 1 {
            !outgoing[0].incoming.is_empty()
        } else {
            self.interfaces[i].as_ref().unwrap().sockets.get::<udp::Socket>(h).can_recv()
        };
        if tx_pending {
            let owner = keep_rx_owner.filter(|_| has_rx);
            // Capacity is `3 * NET_SOCKETS` (`2 * NET_SOCKETS` polling slots +
            // `NET_SOCKETS` detached), so this push never allocates or drops TX.
            self.retired_udp.push(RetiredUdp {
                eth_udp: outgoing,
                owner,
                iface: i,
                socket: RetiredUdpSocket::Polling { handle: h, deadline: now + ORPHAN_TIMEOUT, zero_len },
                _charge: charge,
            });
        } else {
            let state = self.interfaces[i].as_mut().unwrap();
            let smoltcp::socket::Socket::Udp(sock) = state.sockets.remove(h) else {
                unreachable!();
            };
            state.count -= 1;
            if let Some(owner) = keep_rx_owner
                && has_rx
                && self.detached_udp_count() < NET_SOCKETS
            {
                self.retired_udp.push(RetiredUdp {
                    eth_udp: outgoing,
                    owner: Some(owner),
                    iface: i,
                    socket: RetiredUdpSocket::Detached(sock),
                    _charge: charge,
                });
            }
        }
    }
    /// Retires an ICMP handle released by `close` or `disconnect`: keeps it in
    /// `SocketSet` until any queued echo request (`send_queue() > 0`) leaves on
    /// `poll_egress` or `ORPHAN_TIMEOUT` expires, otherwise removes immediately.
    fn retire_icmp_handle(
        &mut self,
        i: usize,
        h: SocketHandle,
        charge: Charge,
        source: Option<IpAddress>,
        now: Instant,
    ) {
        let has_tx = self.interfaces[i].as_ref().unwrap().sockets.get::<icmp::Socket>(h).send_queue() > 0;
        if has_tx {
            // Bounded by total transport slots (`2 * NET_SOCKETS`), so pushing
            // never allocates and never drops an accepted echo request.
            self.retired_icmp.push(RetiredIcmpTx {
                iface: i,
                handle: h,
                source,
                deadline: now + ORPHAN_TIMEOUT,
                _charge: charge,
            });
        } else {
            self.interfaces[i].as_mut().unwrap().remove(h);
        }
    }
    /// Reports whether UDP handle `h` on interface `i` still has a queued TX
    /// packet (including zero-length datagrams, which `send_queue()` reports as
    /// `0`). Leaves `h` untouched in `state.sockets` unless `zero_len` is set
    /// and `send_queue() == 0`.
    fn udp_handle_has_tx(&mut self, i: usize, h: SocketHandle, zero_len: bool, now: Instant) -> (bool, SocketHandle) {
        let state = self.interfaces[i].as_mut().unwrap();
        if state.sockets.get::<udp::Socket>(h).send_queue() > 0 {
            return (true, h);
        }
        if !zero_len {
            return (false, h);
        }
        let temp = self.empty.add(state.sockets.remove(h));
        let pending = state.iface.poll_at(now, &self.empty).is_some();
        let h = state.sockets.add(self.empty.remove(temp));
        (pending, h)
    }
    /// Removes a `Polling` retired UDP transport from its `SocketSet` and
    /// either transitions it in place to `Detached` (returning `true`) when
    /// unread RX remains for its live owner, or removes and drops it (returning
    /// `false`) to refund its charge immediately.
    fn detach_or_drop_polling_udp(&mut self, pos: usize) -> bool {
        let i = self.retired_udp[pos].iface;
        let RetiredUdpSocket::Polling { handle, .. } = self.retired_udp[pos].socket else {
            unreachable!();
        };
        let state = self.interfaces[i].as_mut().unwrap();
        let smoltcp::socket::Socket::Udp(sock) = state.sockets.remove(handle) else {
            unreachable!();
        };
        state.count -= 1;
        let owner = self.retired_udp[pos].owner;
        let has_rx = if let Some(q) = self.retired_udp[pos].eth_udp.first_mut() {
            self.socket_drops += q.discard();
            !q.incoming.is_empty()
        } else {
            sock.can_recv()
        };
        if owner.is_some() && has_rx && self.detached_udp_count() < NET_SOCKETS {
            self.retired_udp[pos].socket = RetiredUdpSocket::Detached(sock);
            true
        } else {
            self.retired_udp.remove(pos);
            if let Some(owner) = owner
                && has_rx
            {
                if let Ok(e) = self.entry_mut(owner) {
                    e.sequence[i] = e.sequence[i].wrapping_add(1);
                }
                self.filter_udp(owner);
                self.mark(owner);
            }
            false
        }
    }
    fn reap_orphans(&mut self, i: usize, now: Instant) {
        let egress_ok = if i == 0 { !self.lo.full() } else { self.eth.as_ref().unwrap().tx_ready() };
        {
            for idx in 0..self.entries.len() {
                let Some(e) = self.entries[idx].as_ref() else {
                    continue;
                };
                if e.role != Role::Orphan {
                    continue;
                }
                let Some(h) = e.handles[i] else {
                    continue;
                };
                let socket = self.interfaces[i].as_ref().unwrap().sockets.get::<tcp::Socket>(h);
                let state = socket.state();
                if e.orphan_aborted
                    || egress_ok
                        && (state == tcp::State::Closed && socket.remote_endpoint().is_none()
                            || state == tcp::State::TimeWait && e.fin_ack_sent)
                {
                    self.remove(e.id, state == tcp::State::TimeWait, now);
                }
            }
            let mut pos = 0;
            while pos < self.rst_orphans.len() {
                let o = &self.rst_orphans[pos];
                if o.iface.index() != i {
                    pos += 1;
                    continue;
                }
                let socket = self.interfaces[i].as_ref().unwrap().sockets.get::<tcp::Socket>(o.handle);
                if now >= o.deadline
                    || egress_ok && socket.state() == tcp::State::Closed && socket.remote_endpoint().is_none()
                {
                    let o = self.rst_orphans.swap_remove(pos);
                    self.interfaces[i].as_mut().unwrap().remove(o.handle);
                } else {
                    pos += 1;
                }
            }
            let mut pos = 0;
            while pos < self.retired_icmp.len() {
                let o = &self.retired_icmp[pos];
                if o.iface != i {
                    pos += 1;
                    continue;
                }
                let empty_tx =
                    self.interfaces[i].as_ref().unwrap().sockets.get::<icmp::Socket>(o.handle).send_queue() == 0;
                if now >= o.deadline || empty_tx {
                    let o = self.retired_icmp.swap_remove(pos);
                    if i == 1 && !empty_tx {
                        self.expire_icmp(o.handle);
                    } else {
                        self.interfaces[i].as_mut().unwrap().remove(o.handle);
                    }
                } else {
                    pos += 1;
                }
            }
            let mut pos = 0;
            while pos < self.retired_udp.len() {
                let (iface, handle, deadline, zero_len) = match self.retired_udp[pos].socket {
                    RetiredUdpSocket::Polling { handle, deadline, zero_len } => {
                        (self.retired_udp[pos].iface, handle, deadline, zero_len)
                    }
                    RetiredUdpSocket::Detached(_) => {
                        pos += 1;
                        continue;
                    }
                };
                if iface != i {
                    pos += 1;
                    continue;
                }
                let (still_pending, handle) = if now >= deadline {
                    (false, handle)
                } else if i == 1 {
                    (self.retired_udp[pos].eth_udp[0].pending(), handle)
                } else if zero_len && !egress_ok {
                    (true, handle)
                } else {
                    self.udp_handle_has_tx(i, handle, zero_len, now)
                };
                if let RetiredUdpSocket::Polling { handle: ref mut slot, .. } = self.retired_udp[pos].socket {
                    *slot = handle;
                }
                if !still_pending {
                    if self.detach_or_drop_polling_udp(pos) {
                        pos += 1;
                    }
                } else {
                    pos += 1;
                }
            }
        }
    }
    fn refresh_deadlines(&mut self, now: Instant, iface: Option<usize>) {
        self.socket_deadline = self
            .live_entries()
            .flat_map(|e| e.deadline.into_iter().chain(e.keep_deadline))
            .chain(self.rst_orphans.iter().map(|o| o.deadline))
            .chain(self.retired_icmp.iter().map(|o| o.deadline))
            .chain(self.retired_udp.iter().filter_map(|r| match r.socket {
                RetiredUdpSocket::Polling { deadline, .. } => Some(deadline),
                RetiredUdpSocket::Detached(_) => None,
            }))
            .min();
        match iface {
            Some(i) => {
                self.next_poll[i] = self.interfaces[i].as_mut().and_then(|s| s.iface.poll_at(now, &s.sockets));
            }
            None => {
                self.next_poll[0] = self.interfaces[0].as_mut().and_then(|s| s.iface.poll_at(now, &s.sockets));
                self.next_poll[1] = if self.paused {
                    None
                } else if self.dhcp_only {
                    self.interfaces[1].as_mut().unwrap().iface.poll_at(now, &self.discovery)
                } else {
                    self.interfaces[1]
                        .as_mut()
                        .and_then(|s| s.iface.poll_at(now, &s.sockets))
                        .into_iter()
                        .chain(self.udp_deadline(now))
                        .min()
                };
            }
        }
    }
    fn poll_lo_ingress(&mut self, now: Instant) -> (usize, bool) {
        for n in 0..RX_BUDGET {
            let Some(len) = receive_frame(&mut self.lo, &mut self.frame, now) else {
                return (n, false);
            };
            self.ingress_frame(IfaceId::Lo.index(), len, now);
        }
        (RX_BUDGET, true)
    }
    fn poll_iface_egress(&mut self, i: usize, now: Instant) {
        // Retain expiring TIME-WAIT TCP RX buffers before smoltcp's
        // `poll_egress` can expire and reset the socket.
        self.retain_rx(i, true);
        self.snapshot(i);
        self.poll_egress(i, now);
        self.observe(i, None, None, false);
        self.note_sent(i);
        self.reap_orphans(i, now);
    }
    fn poll_lo(&mut self, now: Instant, order: IfacePollOrder) -> IfacePoll {
        let i = IfaceId::Lo.index();
        self.interfaces[i].as_mut().unwrap().iface.poll_maintenance(now);
        match order {
            IfacePollOrder::IngressThenEgress => {
                let (popped, more) = self.poll_lo_ingress(now);
                self.poll_iface_egress(i, now);
                IfacePoll { more, popped, queued_after_egress: 0 }
            }
            IfacePollOrder::EgressThenIngress => {
                self.poll_iface_egress(i, now);
                let queued_after_egress = self.lo.queued();
                let (popped, more) = self.poll_lo_ingress(now);
                // Reap any orphan closed or ACKed by the frames just delivered.
                self.reap_orphans(i, now);
                IfacePoll { more, popped, queued_after_egress }
            }
        }
    }
    /// Processes bounded ingress, egress and timers at the supplied monotonic instant.
    pub fn poll_round(&mut self, now: Instant) -> Round {
        self.now = now;
        self.needs_poll = false;
        self.lo_needs_poll = false;
        self.ports.expire(now);
        self.deadlines(None);
        self.lo.sent.clear();
        if let Some(eth) = self.eth.as_mut() {
            eth.refresh();
        }
        let mut round = Round { more: self.poll_lo(now, IfacePollOrder::IngressThenEgress).more, lease: None };
        self.poll_ethernet(now, &mut round);
        self.update_shortfalls();
        self.refresh_deadlines(now, None);
        // Egress can enqueue loopback packets after the ingress budget ran.
        // Unlike hardware, this device has no interrupt to wake the owner.
        round.more |= self.lo.take_full() || self.lo.queued() != 0;
        // Work queued by inline calls is now represented in smoltcp's deadline.
        self.needs_poll = false;
        self.lo_needs_poll = false;
        round
    }
    fn timer_deadline(&self, ethernet: Option<Instant>) -> Option<Instant> {
        self.next_poll[0]
            .into_iter()
            .chain(ethernet)
            .chain(self.socket_deadline)
            .chain(self.ports.deadline())
            .chain(self.dhcp_retry_at)
            .chain(self.expiry)
            .chain(self.pending_expiry)
            .min()
    }
    /// Runs one bounded loopback (`lo`) egress-then-ingress delivery pass at
    /// `now` with zero heap allocations, mirroring Linux's inline loopback
    /// delivery (`loopback_xmit` -> `__netif_rx`, `NET_RX` softirq on
    /// `local_bh_enable`). Shares per-interface retention, egress, ingress, and
    /// orphan steps with [`Self::poll_round`] and does not disturb `eth0`'s
    /// pending-poll flag or deadlines.
    pub fn poll_loopback(&mut self, now: Instant) -> crate::LoopbackPoll {
        self.now = now;
        self.lo_needs_poll = false;
        let lo = IfaceId::Lo.index();
        let before_dl = self.timer_deadline(self.next_poll[1]);
        self.ports.expire(now);
        self.deadlines(Some(lo));
        self.lo.sent.clear();
        let step = self.poll_lo(now, IfacePollOrder::EgressThenIngress);
        self.update_shortfalls();
        self.refresh_deadlines(now, Some(lo));
        let after_dl = self.timer_deadline(self.next_poll[1]);
        let earlier_deadline = match (before_dl, after_dl) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(b), Some(a)) => a < b,
        };
        let full = self.lo.take_full();
        let more = step.more || full || self.lo.queued() != 0 || !self.shortages.is_empty();
        if more {
            self.lo_needs_poll = true;
        }
        crate::LoopbackPoll {
            more,
            earlier_deadline,
            popped: step.popped,
            queued_after_egress: step.queued_after_egress,
        }
    }
    /// Whether a datagram send for `id` targeting `to` (or its connected peer)
    /// routes over the loopback interface (`IfaceId::Lo`).
    ///
    /// Shares [`Self::resolve`] (and [`Self::route`]) with [`Self::send`].
    /// Sends to `eth0`'s own local IPv4 address currently route to
    /// `IfaceId::Eth0` in Lumen (pre-existing routing behaviour; Linux routes
    /// them to `lo`), so they are not delivered inline.
    pub fn routes_to_loopback(&self, id: SockId, to: Option<IpEndpoint>) -> bool {
        let Ok(e) = self.entry(id) else {
            return false;
        };
        let Some(remote) = to.or(e.peer) else {
            return false;
        };
        matches!(self.resolve(id, remote), Ok((_, IfaceId::Lo)))
    }
    /// Whether `id` still has an unsent UDP or ICMP datagram queued on `lo`.
    pub fn lo_tx_pending(&self, id: SockId) -> bool {
        let Ok(e) = self.entry(id) else {
            return false;
        };
        let lo = IfaceId::Lo.index();
        let Some(h) = e.handles[lo] else {
            return false;
        };
        let Some(state) = self.interfaces[lo].as_ref() else {
            return false;
        };
        match e.proto {
            Proto::Udp => state.sockets.get::<udp::Socket>(h).send_queue() > 0 || e.udp_zero_tx[lo],
            Proto::IcmpEcho { .. } => state.sockets.get::<icmp::Socket>(h).send_queue() > 0,
            Proto::Tcp => false,
        }
    }
    /// Maximum inline loopback passes; callers release their lock after each pass.
    pub fn lo_max_passes(&self) -> usize {
        self.lo_capacity().div_ceil(crate::RX_BUDGET) + 2
    }
    /// Only descriptor-owned connected TCP sockets may flush before abortive close.
    pub fn abortive_close_needs_flush(&self, id: SockId) -> bool {
        self.entry(id).is_ok_and(|e| e.role == Role::Active && e.connected && e.options.linger == Some(Duration::ZERO))
            && self.routes_to_loopback(id, None)
            && self.tcp_ref(id).is_ok_and(|s| s.send_queue() > 0)
    }
    /// Fixed slot capacity of the loopback ring.
    pub fn lo_capacity(&self) -> usize {
        self.lo.capacity()
    }
    /// Number of frames currently queued in the loopback ring.
    pub fn lo_queued(&self) -> usize {
        self.lo.queued()
    }
    /// Whether `id` is a live ICMP echo socket.
    pub fn is_icmp(&self, id: SockId) -> bool {
        self.entry(id).is_ok_and(|e| matches!(e.proto, Proto::IcmpEcho { .. }))
    }
    fn poll_egress(&mut self, i: usize, now: Instant) {
        let state = self.interfaces[i].as_mut().unwrap();
        // eth0 has one configured IPv4 address, already selected by smoltcp.
        // Keep its sockets in place so neighbor-discovery retry metadata stays
        // intact. Only loopback's AnyIP aliases need the source override.
        if i == 1 {
            let dev = self.eth.as_mut().unwrap();
            if self.dhcp.is_some() {
                dev.poll_client_set(now, &mut state.iface, &mut state.sockets);
            } else {
                state.iface.poll_egress(now, dev, &mut state.sockets);
            }
            self.dispatch_udp(now);
            return;
        }
        for &idx in &self.live {
            let e = self.entries[idx].as_ref().unwrap();
            if matches!(e.proto, Proto::IcmpEcho { .. })
                && let Some(source) = e.bound.addr().filter(|a| *a != loopback_addr(a.is_ipv6()))
                && let Some(h) = e.handles[i]
            {
                let smoltcp::socket::Socket::Icmp(socket) = state.sockets.remove(h) else { unreachable!() };
                self.held_icmp.push((HeldIcmpOwner::Live(idx), source, socket));
            }
        }
        for (pos, r) in self.retired_icmp.iter().enumerate() {
            if r.iface == i
                && let Some(source) = r.source
            {
                let smoltcp::socket::Socket::Icmp(socket) = state.sockets.remove(r.handle) else { unreachable!() };
                self.held_icmp.push((HeldIcmpOwner::Retired(pos), source, socket));
            }
        }
        state.iface.poll_egress(now, &mut self.lo, &mut state.sockets);
        while let Some((owner, source, socket)) = self.held_icmp.pop() {
            let h = self.empty.add(socket);
            state.iface.poll_egress(now, &mut IcmpSource { device: &mut self.lo, source }, &mut self.empty);
            let h = state.sockets.add(self.empty.remove(h));
            match owner {
                HeldIcmpOwner::Live(idx) => {
                    self.entries[idx].as_mut().unwrap().handles[i] = Some(h);
                }
                HeldIcmpOwner::Retired(pos) => {
                    self.retired_icmp[pos].handle = h;
                }
            }
        }
    }
    fn note_sent(&mut self, i: usize) {
        let sent = if i == 0 { &mut self.lo.sent } else { &mut self.eth.as_mut().unwrap().sent };
        for &idx in &self.live {
            let e = self.entries[idx].as_mut().unwrap();
            if let Some(h) = e.handles[i]
                && e.proto == Proto::Tcp
            {
                let s = self.interfaces[i].as_ref().unwrap().sockets.get::<tcp::Socket>(h);
                if let Some((local, remote)) = s.local_endpoint().zip(s.remote_endpoint())
                    && let Some(trace) = sent.iter().find(|t| t.tuple.local == local && t.tuple.remote == remote)
                {
                    let state = s.state();
                    e.sent = true;
                    // Closing is entered only from FinWait1 after the peer's FIN
                    // arrived (smoltcp 0.14 tcp.rs:2008-2016), so every segment
                    // sent there ACKs it; reap_orphans still requires TimeWait,
                    // which smoltcp enters from Closing only on the ACK of our
                    // FIN (tcp.rs:2030), so an orphan with our FIN
                    // unacknowledged is never reaped.
                    e.fin_ack_sent |= matches!(state, tcp::State::Closing | tcp::State::TimeWait);
                    if e.options.keepalive && matches!(state, tcp::State::Established | tcp::State::CloseWait) {
                        e.keep_armed = s.keep_alive().map(|d| self.now + d);
                        // A real one-byte data segment stays in send_queue until
                        // ACKed; the probe's synthetic byte never enters it.
                        if trace.probe && s.send_queue() == 0 {
                            e.keep_probes = e.keep_probes.saturating_add(1);
                            if e.keep_probes >= e.options.count {
                                e.keep_deadline = Some(self.now + e.options.interval);
                            }
                        }
                    }
                }
            }
        }
        sent.clear();
    }
}

impl<D: NetDevice> Stack<D> {
    /// Records shutdown directions and disconnects listeners or SYN-SENT sockets as Linux does.
    /// Returns true only when shutdown disconnected a listener or SYN-SENT socket.
    pub fn shutdown(&mut self, id: SockId, how: Shut, now: Instant) -> Result<bool, NetError> {
        self.now = now;
        let e = self.entry(id)?;
        let state = if e.proto == Proto::Tcp { self.tcp_ref(id).ok().map(tcp::Socket::state) } else { None };
        if matches!(e.role, Role::Listener { .. }) || state == Some(tcp::State::SynSent) {
            if matches!(e.role, Role::Listener { .. }) && how == Shut::Wr {
                return Ok(false);
            }
            self.close_children(id, now);
            if state == Some(tcp::State::SynSent) {
                self.drop_tcp_slot(id)?;
            }
            let e = self.entry_mut(id)?;
            e.role = Role::Fresh;
            e.peer = None;
            e.connected = false;
            e.deadline = None;
            e.keep_deadline = None;
            self.ports.unlisten(id);
            self.touch(id);
            self.update_shortfalls();
            return Ok(true);
        }
        let e = self.entry_mut(id)?;
        let connected = e.connected && state != Some(tcp::State::Closed);
        if matches!(how, Shut::Rd | Shut::RdWr) {
            e.rd = true;
        }
        if matches!(how, Shut::Wr | Shut::RdWr) {
            e.wr = true;
        }
        let (wr, proto) = (e.wr, e.proto);
        if proto == Proto::Tcp {
            if wr && let Ok(s) = self.tcp_mut(id) {
                s.close();
            }
        } else {
            self.filter_datagrams(id);
        }
        self.touch(id);
        if connected { Ok(false) } else { Err(NetError::NotConn) }
    }
    /// Aborts a TCP connection, retaining its slot until its RST can leave.
    pub fn abort(&mut self, id: SockId, now: Instant) -> Result<(), NetError> {
        self.now = now;
        self.tcp_mut(id)?.abort();
        self.entry_mut(id)?.rd = true;
        self.entry_mut(id)?.wr = true;
        self.touch(id);
        Ok(())
    }
    /// Closes an identity or transfers its active transport to bounded orphan
    /// cleanup (TCP FIN/RST orphans, or UDP/ICMP handles with accepted outgoing
    /// packets awaiting egress); stale IDs do nothing.
    pub fn close(&mut self, id: SockId, linger_zero: bool, now: Instant) {
        self.now = now;
        let Ok(e) = self.entry(id) else {
            return;
        };
        if matches!(e.role, Role::Listener { .. }) {
            self.close_children(id, now);
            self.remove(id, false, self.now);
        } else if e.proto == Proto::Tcp && e.handles.iter().any(Option::is_some) {
            if self.tcp_ref(id).is_ok_and(|s| matches!(s.state(), tcp::State::SynSent | tcp::State::Closed)) {
                self.remove(id, false, now);
                return;
            }
            let zero = linger_zero || e.options.linger == Some(Duration::ZERO);
            let fin_wait2_deadline = e.options.fin_wait2_deadline(now);
            let s = self.tcp_mut(id).unwrap();
            let fin_wait2 = s.state() == tcp::State::FinWait2;
            if zero || s.recv_queue() > 0 || fin_wait2 && fin_wait2_deadline.is_none() {
                s.abort();
            } else {
                s.close();
            }
            quiesce_tcp(s);
            let e = self.entry_mut(id).unwrap();
            e.role = Role::Orphan;
            e.rd = true;
            e.wr = true;
            e.keep_deadline = None;
            e.keep_armed = None;
            e.deadline =
                Some(if fin_wait2 { fin_wait2_deadline.unwrap_or(now + ORPHAN_TIMEOUT) } else { now + ORPHAN_TIMEOUT });
            self.touch(id);
        } else {
            let e = self.entry_mut(id).unwrap();
            let proto = e.proto;
            let handles = core::mem::take(&mut e.handles);
            let charges = core::mem::take(&mut e.charges);

            let bound_addr = e.bound.addr();
            for (i, (h, c)) in handles.into_iter().zip(charges).enumerate() {
                if let (Some(h), Some(charge)) = (h, c) {
                    if proto == Proto::Udp {
                        self.retire_udp_handle(id, i, h, charge, false, now);
                    } else if matches!(proto, Proto::IcmpEcho { .. }) {
                        let source =
                            (i == 0).then(|| bound_addr.filter(|a| *a != loopback_addr(a.is_ipv6()))).flatten();
                        self.retire_icmp_handle(i, h, charge, source, now);
                    } else {
                        self.interfaces[i].as_mut().unwrap().remove(h);
                    }
                }
            }
            self.remove(id, false, self.now);
        }
        self.update_shortfalls();
    }
    fn close_children(&mut self, id: SockId, now: Instant) {
        for idx in 0..self.entries.len() {
            let child = self.entries[idx]
                .as_ref()
                .filter(|e| matches!(e.role, Role::Pool(p) | Role::Queued(p, _) if p == id))
                .map(|e| e.id);
            if let Some(child) = child {
                if self.tcp_ref(child).is_ok_and(|s| s.state() == tcp::State::Listen) {
                    self.remove(child, false, now);
                } else {
                    self.close(child, true, now);
                }
            }
        }
    }
    fn remove(&mut self, id: SockId, time_wait: bool, now: Instant) {
        let Some(e) = self.entries[id.index()].take() else {
            return;
        };
        self.live.retain(|&idx| idx != id.index());
        let tuple = if time_wait {
            let i = e.iface.unwrap().index();
            let s = self.interfaces[i].as_ref().unwrap().sockets.get::<tcp::Socket>(e.handles[i].unwrap());
            s.local_endpoint().zip(s.remote_endpoint()).map(|(local, remote)| Tuple { local, remote })
        } else {
            None
        };
        for i in 0..2 {
            if let Some(h) = e.handles[i] {
                self.interfaces[i].as_mut().unwrap().remove(h);
            }
        }
        if e.retired.is_some() {
            self.interfaces[e.iface.unwrap().index()].as_mut().unwrap().count -= 1;
        }
        let mut pos = 0;
        while pos < self.retired_udp.len() {
            if self.retired_udp[pos].owner == Some(id) {
                match self.retired_udp[pos].socket {
                    RetiredUdpSocket::Polling { .. } => {
                        self.retired_udp[pos].owner = None;
                        pos += 1;
                    }
                    RetiredUdpSocket::Detached(_) => {
                        self.retired_udp.remove(pos);
                    }
                }
            } else {
                pos += 1;
            }
        }
        if time_wait {
            self.ports.time_wait(id, e.time_wait_until.unwrap_or(now + TIME_WAIT), tuple);
        } else {
            self.ports.release(id);
        }
        self.touch(id);
    }
    /// Returns current readiness; stale identities report error and hangup.
    pub fn readiness(&self, id: SockId) -> Readiness {
        let Ok(e) = self.entry(id) else {
            return Readiness { hup: true, error: true, ..Readiness::default() };
        };
        let mut r = Readiness { error: e.error.is_some(), ..Readiness::default() };
        if let Role::Listener { .. } = e.role {
            r.readable = self.queued(id) != 0;
            return r;
        }
        if e.proto != Proto::Tcp {
            r.readable = e.rd || e.heads.iter().any(|h| h.present);
            r.writable = e.handles.iter().all(Option::is_none)
                || e.handles.iter().enumerate().any(|(i, h)| {
                    e.datagram_tx_iface(i)
                        && h.is_some_and(|h| {
                            let s = &self.interfaces[i].as_ref().unwrap().sockets;
                            if e.proto == Proto::Udp {
                                if i == 1 { e.eth_udp[0].fits(0) } else { s.get::<udp::Socket>(h).can_send() }
                            } else {
                                s.get::<icmp::Socket>(h).can_send()
                            }
                        })
                });
            r.hup = e.rd && e.wr;
            r.rdhup = e.rd;
            return r;
        }
        let Ok(s) = self.tcp_ref(id) else {
            r.writable = true;
            r.hup = true;
            return r;
        };
        let state = s.state();
        if matches!(state, tcp::State::SynSent | tcp::State::SynReceived) {
            return r;
        }
        let closed = state == tcp::State::Closed;
        let fin =
            matches!(state, tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck | tcp::State::TimeWait);
        r.readable = s.can_recv() || e.rd || fin || closed;
        r.rdhup = e.rd || fin || closed;
        r.writable = closed
            || e.wr
            || s.may_send() && s.send_capacity().saturating_sub(s.send_queue()) >= s.send_capacity().div_ceil(3);
        r.hup = closed || (e.wr && r.rdhup);
        r
    }
    /// Returns whether a send of `len` bytes to `to` (or the connected peer)
    /// can proceed without blocking on `to`'s routed interface.
    ///
    /// Unlike [`Self::readiness`], which reports Linux-style aggregate socket
    /// writability across installed interfaces for `poll`/`epoll`, this checks
    /// only the interface that [`Self::send`] will use, plus pending errors,
    /// write shutdown, stale handles, missing handles, oversized lengths, and
    /// unaddressed/unroutable destinations that return immediately instead of
    /// blocking. For smoltcp's `PacketBuffer`, a non-empty ring may reject
    /// `len` due to wrap-around fragmentation even when `can_send()` is true,
    /// so non-empty queues require at least `2 * len` free payload bytes (an
    /// empty queue always resets to full contiguous capacity). Ethernet UDP
    /// uses a separate FIFO that needs one record and exactly `len` bytes.
    pub fn writable_to(&self, id: SockId, to: Option<IpEndpoint>, len: usize) -> bool {
        let Ok(e) = self.entry(id) else {
            return true;
        };
        if e.error.is_some() || e.wr {
            return true;
        }
        if e.proto == Proto::Tcp {
            return self.readiness(id).writable;
        }
        let Some(remote) = to.or(e.peer) else {
            return true;
        };
        let Ok((_, iface)) = self.resolve(id, remote) else {
            return true;
        };
        let i = iface.index();
        let Some(h) = e.handles[i] else {
            return true;
        };
        let sockets = &self.interfaces[i].as_ref().unwrap().sockets;
        if e.proto == Proto::Udp && i == 1 {
            return e.eth_udp[0].fits(len) || len > e.eth_udp[0].limit;
        }
        let (can_send, queued, cap) = if e.proto == Proto::Udp {
            let s = sockets.get::<udp::Socket>(h);
            (s.can_send(), s.send_queue(), s.payload_send_capacity())
        } else {
            let s = sockets.get::<icmp::Socket>(h);
            (s.can_send(), s.send_queue(), s.payload_send_capacity())
        };
        if len > cap {
            return true;
        }
        can_send && (queued == 0 || cap.saturating_sub(queued) >= len.saturating_mul(2))
    }
    /// Takes the pending SO_ERROR once, or None for a stale identity.
    pub fn take_error(&mut self, id: SockId) -> Option<NetError> {
        self.entry_mut(id).ok()?.error.take()
    }
    /// Returns the local endpoint in the socket’s reported family, or None for a stale identity.
    pub fn local_endpoint(&self, id: SockId) -> Option<IpEndpoint> {
        let e = self.entry(id).ok()?;
        let ep = if e.proto == Proto::Tcp { self.tcp_ref(id).ok().and_then(tcp::Socket::local_endpoint) } else { None };
        ep.or_else(|| match e.bound {
            LocalBind::None => None,
            LocalBind::AddrOnly(a) => Some(IpEndpoint::new(a.addr, 0)),
            LocalBind::Port { bound: b, .. } => {
                let connected_addr =
                    e.peer.and_then(|p| e.iface.and_then(|iface| self.iface_addr(iface, p.addr.is_ipv6())));
                Some(IpEndpoint::new(
                    b.addr.or(connected_addr).unwrap_or(if b.v6 {
                        IpAddress::Ipv6(Ipv6Address::UNSPECIFIED)
                    } else {
                        IpAddress::Ipv4(Ipv4Address::UNSPECIFIED)
                    }),
                    b.port,
                ))
            }
        })
        .map(|p| reported(p, e.options.v6))
    }
    /// Whether TCP connect has already reported its established connection,
    /// or the socket is listening (Linux answers EISCONN before peer policy).
    pub fn connect_is_complete(&self, id: SockId) -> bool {
        self.entry(id).is_ok_and(|e| {
            e.proto == Proto::Tcp && ((e.connected && e.connect_reported) || matches!(e.role, Role::Listener { .. }))
        })
    }
    /// An outstanding TCP handshake must answer EALREADY before peer policy.
    pub fn connect_in_progress(&self, id: SockId) -> bool {
        self.entry(id).is_ok_and(|e| e.proto == Proto::Tcp && e.peer.is_some() && !e.connected)
            && self.tcp_ref(id).is_ok_and(|s| s.state() != tcp::State::Closed)
    }
    /// Returns the peer in the socket’s reported family, or None if absent/stale.
    pub fn remote_endpoint(&self, id: SockId) -> Option<IpEndpoint> {
        let e = self.entry(id).ok()?;
        e.peer
            .or_else(|| self.tcp_ref(id).ok().and_then(tcp::Socket::remote_endpoint))
            .map(|p| reported(p, e.options.v6))
    }
    /// Returns the selected interface, if any, for a live identity.
    pub fn iface_of(&self, id: SockId) -> Option<IfaceId> {
        self.entry(id).ok()?.iface
    }
    /// Sets a supported option; timer changes use now and respect already armed probes.
    pub fn set_opt(&mut self, id: SockId, opt: NetOpt, now: Instant) -> Result<(), NetError> {
        let e = self.entry_mut(id)?;
        match opt {
            NetOpt::NoDelay(v) => e.options.nodelay = v,
            NetOpt::Cork(v) => e.options.cork = v,
            NetOpt::KeepAlive(v) => e.options.keepalive = v,
            NetOpt::KeepIdle(v) if v > Duration::ZERO && v <= Duration::from_secs(32767) => e.options.idle = v,
            NetOpt::KeepIntvl(v) if v > Duration::ZERO && v <= Duration::from_secs(32767) => e.options.interval = v,
            NetOpt::KeepCnt(v) if (1..=127).contains(&v) => e.options.count = v,
            NetOpt::Linger(v) => e.options.linger = v,
            NetOpt::Linger2(-1) => e.options.linger2 = FinWait2::Reset,
            NetOpt::Linger2(v @ 1..=120) => e.options.linger2 = FinWait2::After(Duration::from_secs(v as u64)),
            NetOpt::Ttl(v) if v != 0 || e.options.v6 => e.options.ttl = v,
            NetOpt::Tos(v) => e.options.tos = v,
            NetOpt::Broadcast(v) => e.options.broadcast = v,
            NetOpt::V6Only(v) if e.bound.is_none() && e.options.v6 => {
                e.options.v6only = v;
            }
            NetOpt::MaxSeg(v) if v == 0 || (88..=32767).contains(&v) => e.options.maxseg = v,
            _ => return Err(NetError::Inval),
        }
        if e.proto == Proto::Tcp {
            if matches!(opt, NetOpt::KeepAlive(_) | NetOpt::KeepIdle(_) | NetOpt::KeepIntvl(_) | NetOpt::KeepCnt(_)) {
                self.apply_keepalive(id, now);
            }
            self.apply_tcp_options(id);
        } else {
            let handles = e.handles;
            let ttl = e.options.ttl;
            let proto = e.proto;
            for (i, h) in handles.into_iter().enumerate() {
                if let Some(h) = h {
                    let sockets = &mut self.interfaces[i].as_mut().unwrap().sockets;
                    if proto == Proto::Udp {
                        sockets.get_mut::<udp::Socket>(h).set_hop_limit(smoltcp_hop_limit(ttl));
                    } else {
                        sockets.get_mut::<icmp::Socket>(h).set_hop_limit(smoltcp_hop_limit(ttl));
                    }
                }
            }
        }
        let e = self.entry(id)?;
        if matches!(e.role, Role::Listener { .. }) {
            let options = e.options;
            for pos in 0..self.live.len() {
                let child = self.entries[self.live[pos]].as_mut().unwrap();
                if child.role != Role::Pool(id) {
                    continue;
                }
                child.options = options;
                let child_id = child.id;
                self.apply_tcp_options(child_id);
                if matches!(opt, NetOpt::KeepAlive(_) | NetOpt::KeepIdle(_) | NetOpt::KeepIntvl(_) | NetOpt::KeepCnt(_))
                {
                    self.apply_keepalive(child_id, now);
                }
            }
        }
        self.touch(id);
        Ok(())
    }
    /// Reads the effective or recorded value of a supported option.
    pub fn get_opt(&self, id: SockId, q: OptQuery) -> Result<NetOpt, NetError> {
        let e = self.entry(id)?;
        let o = e.options;
        Ok(match q {
            OptQuery::NoDelay => NetOpt::NoDelay(o.nodelay),
            OptQuery::Cork => NetOpt::Cork(o.cork),
            OptQuery::KeepAlive => NetOpt::KeepAlive(o.keepalive),
            OptQuery::KeepIdle => NetOpt::KeepIdle(o.idle),
            OptQuery::KeepIntvl => NetOpt::KeepIntvl(o.interval),
            OptQuery::KeepCnt => NetOpt::KeepCnt(o.count),
            OptQuery::Linger => NetOpt::Linger(o.linger),
            OptQuery::Linger2 => NetOpt::Linger2(o.linger2.seconds()),
            OptQuery::Ttl => NetOpt::Ttl(o.ttl),
            OptQuery::Tos => NetOpt::Tos(o.tos),
            OptQuery::Broadcast => NetOpt::Broadcast(o.broadcast),
            OptQuery::V6Only => NetOpt::V6Only(o.v6only),
            OptQuery::MaxSeg => {
                // smoltcp 0.14 has no per-socket user-MSS setter. Report
                // Linux's user_mss before connect and its effective clamp
                // afterwards; advertised MSS/actual segmentation remain a
                // documented deviation until the transport supports a clamp.
                if o.maxseg != 0
                    && self.tcp_ref(id).map_or(true, |s| matches!(s.state(), tcp::State::Closed | tcp::State::Listen))
                {
                    NetOpt::MaxSeg(o.maxseg)
                } else {
                    let effective = self.effective_mss(e) as u16;
                    NetOpt::MaxSeg(if o.maxseg == 0 { effective } else { o.maxseg.min(effective) })
                }
            }
        })
    }
    fn apply_tcp_options(&mut self, id: SockId) {
        let Ok(e) = self.entry(id) else {
            return;
        };
        let o = e.options;
        let Ok(s) = self.tcp_mut(id) else {
            return;
        };
        s.set_nagle_enabled(!o.nodelay);
        s.set_hop_limit(smoltcp_hop_limit(o.ttl));
    }
    fn apply_keepalive(&mut self, id: SockId, now: Instant) {
        let active =
            self.tcp_ref(id).is_ok_and(|s| matches!(s.state(), tcp::State::Established | tcp::State::CloseWait));
        let e = self.entry_mut(id).unwrap();
        let o = e.options;
        e.keep_deadline = None;
        e.keep_probes = 0;
        if active && o.keepalive {
            // Existing smoltcp probe time is not changed by set_keep_alive.
            e.keep_armed.get_or_insert(now);
        } else {
            e.keep_armed = None;
        }
        if let Ok(s) = self.tcp_mut(id) {
            s.set_keep_alive((active && o.keepalive).then_some(o.idle));
        }
    }
    /// Only this method (and [`Self::drain_changed`]) clears event flags;
    /// inline I/O cannot erase a wake.
    pub fn changed(&mut self) -> &[SockId] {
        self.changes.clear();
        for id in &mut self.dirty {
            if let Some(id) = id.take() {
                self.changes.push(id);
            }
        }
        &self.changes
    }
    /// Drains up to `out.len()` dirty socket IDs without allocating, returning
    /// `(count, more)` where `more` is `true` if further dirty IDs remain in
    /// `dirty` for a subsequent drain or worker round.
    pub fn drain_changed(&mut self, out: &mut [Option<SockId>]) -> (usize, bool) {
        let mut n = 0;
        for slot in &mut self.dirty {
            if slot.is_some() {
                if n == out.len() {
                    return (n, true);
                }
                out[n] = slot.take();
                n += 1;
            }
        }
        (n, false)
    }
    /// Earliest pending work or timer instant; None means the owner may wait for an event.
    pub fn poll_at(&self, now: Instant) -> Option<Instant> {
        if self.needs_poll || self.lo_needs_poll || self.lo.queued() != 0 {
            Some(now)
        } else {
            self.timer_deadline(self.next_poll[1])
        }
    }
    /// Preserves loopback and Lumen timers while Ethernet cannot transmit.
    /// Only Ethernet's already-due egress request is suppressed; the owner
    /// must also poll periodically to recover a lost completion interrupt.
    pub fn poll_at_while_eth_blocked(&self, now: Instant) -> Option<Instant> {
        if self.needs_poll || self.lo_needs_poll || self.lo.queued() != 0 {
            return Some(now);
        }
        self.timer_deadline(self.next_poll[1].filter(|deadline| *deadline > now))
    }
    /// Number of live port claims plus TIME-WAIT reservations; raw ICMP claims no identifier.
    pub fn port_count(&self) -> usize {
        self.ports.len()
    }
    /// Held TIME-WAIT ports and their absolute expiration instants.
    pub fn time_wait_ports(&self) -> impl Iterator<Item = (u16, Instant)> + '_ {
        self.ports.time_wait_ports()
    }
    /// Transport reservations across both interfaces, including retained closed transports.
    /// Excludes the internal DHCPv4 client socket, which still counts against `NET_SOCKETS`.
    pub fn socket_count(&self) -> usize {
        self.interfaces.iter().flatten().map(|s| s.count).sum::<usize>() - usize::from(self.dhcp.is_some())
    }
    /// Number of live socket identities, including listener pools and orphans.
    pub fn entry_count(&self) -> usize {
        self.live.len()
    }
    /// Whether the single Ethernet device has been attached.
    pub fn has_eth(&self) -> bool {
        self.eth.is_some()
    }
    /// Last sampled Ethernet information, with transmit failures reflected in link state.
    pub fn device_info(&self) -> Option<NetInfo> {
        self.eth.as_ref().map(Adapter::info)
    }
    /// Cumulative dropped transmissions (Full and DeviceFailed); the kernel
    /// can report this counter without logging under the stack lock.
    pub fn failed_transmits(&self) -> usize {
        self.eth.as_ref().map_or(0, |d| d.failed_transmits)
    }
    /// Whether an Ethernet transmit token can currently be acquired.
    pub fn eth_tx_ready(&self) -> bool {
        self.eth.as_ref().is_some_and(Adapter::tx_ready)
    }

    /// Borrows the attached device while holding shared access to the stack.
    pub fn device(&self) -> Option<&D> {
        self.eth.as_ref().map(|adapter| &adapter.device)
    }

    /// Borrows the attached device with exclusive access to the stack.
    /// The owner must serialize diagnostics with polling, just as socket I/O.
    pub fn device_mut(&mut self) -> Option<&mut D> {
        self.eth.as_mut().map(|adapter| &mut adapter.device)
    }

    /// Configured addresses of one interface, or an empty slice if absent.
    pub fn interface_addresses(&self, iface: IfaceId) -> &[IpCidr] {
        self.interfaces[iface.index()].as_ref().map_or(&[], |state| state.iface.ip_addrs())
    }

    /// Default IPv4 gateway currently installed in `eth0`'s route table.
    pub fn eth_default_router(&self) -> Option<Ipv4Address> {
        self.interfaces[1].as_ref()?.iface.routes().get_default_ipv4_route().and_then(|route| match route.via_router {
            IpAddress::Ipv4(v4) => Some(v4),
            IpAddress::Ipv6(_) => None,
        })
    }
}

impl<D: NetDevice> Stack<D> {
    fn pool_needed(&self, id: SockId, backlog: usize) -> [usize; 2] {
        let e = self.entry(id).unwrap();
        let coverage = self.coverage(e.bound.addr());
        core::array::from_fn(
            |i| if coverage[i] { pool_target(backlog).saturating_sub(self.pool_count(id, i)) } else { 0 },
        )
    }
    fn pool_count(&self, id: SockId, iface: usize) -> usize {
        self.live_entries().filter(|e| e.role == Role::Pool(id) && e.handles[iface].is_some()).count()
    }
    fn queued(&self, id: SockId) -> usize {
        self.live_entries().filter(|e| matches!(e.role, Role::Queued(p, _) if p == id)).count()
    }
    /// Creates or resizes a bounded LISTEN pool using the supplied prepared TCP buffers.
    pub fn listen(
        &mut self,
        id: SockId,
        backlog: usize,
        sizes: BufSizes,
        pool: &mut dyn Iterator<Item = TcpPrep>,
        now: Instant,
    ) -> Result<(), NetError> {
        let e = self.entry(id)?;
        if e.proto != Proto::Tcp {
            return Err(NetError::OpNotSupp);
        }
        if !matches!(e.role, Role::Fresh | Role::Listener { .. }) {
            return Err(NetError::Inval);
        }
        let req = e.bound.port_bound().unwrap_or(self.unbound_req(id)?);
        let backlog = backlog.min(SOMAXCONN);
        let target = pool_target(backlog);
        let needed = self.pool_needed(id, backlog);
        if self.ports.remaining() < needed.iter().sum::<usize>() + usize::from(e.bound.is_none()) {
            return Err(NetError::NoBufs);
        }
        if (0..self.entries.len()).filter(|&i| self.slot_free(i)).count() < needed.iter().sum() {
            return Err(NetError::NoBufs);
        }
        let mut prepared: [Option<TcpPrep>; 2 * LISTEN_POOL_MAX] = core::array::from_fn(|_| None);
        let mut n = 0;
        for (i, needed) in needed.iter().copied().enumerate() {
            if needed == 0 {
                continue;
            }
            if self.interfaces[i].as_ref().is_none_or(|s| s.count + needed > NET_SOCKETS) {
                return Err(NetError::NoBufs);
            }
            for _ in 0..needed {
                prepared[n] = Some(pool.next().ok_or(NetError::NoBufs)?);
                n += 1;
            }
        }
        // Linux v6.12 net/ipv4/inet_connection_sock.c:1245-1254 clones
        // listener state. Lumen fixes actual capacities at the first listen.
        // Relisten callers prepare with listener_sizes(id), even if SO_*BUF
        // options changed meanwhile. Existing children retain their buffers.
        let sizes = self.listener_sizes(id).unwrap_or(sizes);
        if prepared
            .iter()
            .flatten()
            .any(|p| p.socket.recv_capacity() != sizes.rx || p.socket.send_capacity() != sizes.tx)
        {
            return Err(NetError::Inval);
        }
        let autobind = self.entry(id)?.bound.is_none();
        if autobind {
            self.bind(id, req.request(), Preps::None, now)?;
        }
        if let Err(err) = self.ports.listen(id) {
            if autobind {
                self.ports.release(id);
                self.entry_mut(id)?.bound = LocalBind::None;
            }
            return Err(err);
        }
        self.entry_mut(id)?.role = Role::Listener { backlog, sizes };
        let mut n = 0;
        for (i, iface) in IfaceId::ALL.into_iter().enumerate() {
            for _ in 0..needed[i] {
                self.install_pool(id, iface, prepared[n].take().unwrap(), now)?;
                n += 1;
            }
            for idx in 0..self.entries.len() {
                if self.pool_count(id, i) <= target {
                    break;
                }
                if let Some(e) = self.entries[idx].as_ref()
                    && e.role == Role::Pool(id)
                    && e.handles[i].is_some_and(|h| {
                        self.interfaces[i].as_ref().unwrap().sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen
                    })
                {
                    self.remove(e.id, false, now);
                }
            }
        }
        self.update_shortfalls();
        self.touch(id);
        Ok(())
    }
    fn install_pool(&mut self, id: SockId, iface: IfaceId, mut prep: TcpPrep, now: Instant) -> Result<(), NetError> {
        let parent = self.entry(id)?;
        let req = parent.bound.port_bound().ok_or(NetError::Inval)?;
        let options = parent.options;
        let i = iface.index();
        if self.interfaces[i].as_ref().is_none_or(|s| s.count == NET_SOCKETS) {
            return Err(NetError::NoBufs);
        }
        prep.socket.listen(listen_endpoint(req, i)).map_err(|_| NetError::Inval)?;
        prep.socket.set_timeout(Some(SYN_RECEIVED_TIMEOUT));
        let child = self.open(if req.v6 { Family::V6 } else { Family::V4 }, Proto::Tcp)?;
        if let Err(err) = self.ports.inherit(id, child) {
            self.entries[child.index()] = None;
            self.live.retain(|&idx| idx != child.index());
            return Err(err);
        }
        let (h, c) = match self.interfaces[i].as_mut().unwrap().add(ConnectPrep::Tcp(prep)) {
            Ok(v) => v,
            Err(err) => {
                self.remove(child, false, now);
                return Err(err);
            }
        };
        let e = self.entry_mut(child)?;
        e.bound = LocalBind::Port { bound: req, addr_locked: false };
        e.options = options;
        e.last_arrival = now;
        e.role = Role::Pool(id);
        e.iface = Some(iface);
        e.handles[i] = Some(h);
        e.charges[i] = Some(c);
        self.apply_tcp_options(child);
        Ok(())
    }
    /// At most `2 * NET_ENTRIES` listener/interface requests, valid until
    /// the next mutation. Copy before releasing the stack lock.
    pub fn shortfalls(&self) -> &[(SockId, IfaceId, usize)] {
        &self.shortages
    }
    /// Actual transport capacities fixed by the first successful listen.
    pub fn listener_sizes(&self, id: SockId) -> Option<BufSizes> {
        match self.entry(id).ok()?.role {
            Role::Listener { sizes, .. } => Some(sizes),
            _ => None,
        }
    }
    fn shortfall(&self, id: SockId, iface: IfaceId) -> usize {
        let Ok(e) = self.entry(id) else {
            return 0;
        };
        let Role::Listener { backlog, .. } = e.role else {
            return 0;
        };
        if self.queued(id) > backlog || !self.coverage(e.bound.addr())[iface.index()] {
            return 0;
        }
        pool_target(backlog).saturating_sub(self.pool_count(id, iface.index()))
    }
    fn update_shortfalls(&mut self) {
        self.shortages.clear();
        for pos in 0..self.live.len() {
            let id = self.entries[self.live[pos]].as_ref().unwrap().id;
            for iface in IfaceId::ALL {
                let count = self.shortfall(id, iface);
                if count != 0 {
                    self.shortages.push((id, iface, count));
                }
            }
        }
    }
    /// Installs one missing pool socket; returns false for excess preparations or a closed listener.
    pub fn refill(&mut self, id: SockId, iface: IfaceId, prep: TcpPrep, now: Instant) -> Result<bool, NetError> {
        if self.shortfall(id, iface) == 0 {
            return Ok(false);
        }
        let sizes = self.listener_sizes(id).ok_or(NetError::Inval)?;
        if prep.socket.recv_capacity() != sizes.rx || prep.socket.send_capacity() != sizes.tx {
            return Err(NetError::Inval);
        }
        self.install_pool(id, iface, prep, now)?;
        self.needs_poll = true;
        self.update_shortfalls();
        Ok(true)
    }
    /// Detaches the oldest completed child only after its peer endpoint is available.
    pub fn accept(&mut self, id: SockId) -> Result<(SockId, IpEndpoint), NetError> {
        if !matches!(self.entry(id)?.role, Role::Listener { .. }) {
            return Err(NetError::Inval);
        }
        let child = self
            .live_entries()
            .filter_map(|e| match e.role {
                Role::Queued(p, n) if p == id => Some((n, e.id)),
                _ => None,
            })
            .min_by_key(|(n, _)| *n)
            .map(|(_, id)| id)
            .ok_or(NetError::WouldBlock)?;
        let remote = self.remote_endpoint(child).ok_or(NetError::NotConn)?;
        self.entry_mut(child)?.role = Role::Active;
        self.entry_mut(child)?.connect_reported = true;
        self.touch(id);
        self.update_shortfalls();
        Ok((child, remote))
    }
    /// Discards one connection while preserving explicit bind/options.
    fn drop_tcp_slot(&mut self, id: SockId) -> Result<(), NetError> {
        let e = self.entry(id)?;
        let i = e.iface.ok_or(NetError::NotConn)?.index();
        if let Some(h) = e.handles[i] {
            self.interfaces[i].as_mut().unwrap().remove(h);
        } else if e.retired.is_some() {
            self.interfaces[i].as_mut().unwrap().count -= 1;
        }
        let e = self.entry_mut(id)?;
        let bound = if e.auto_bound { LocalBind::None } else { e.bound };
        let options = e.options;
        let order = e.bind_order;
        let sequence = e.sequence.map(|n| n.wrapping_add(1));
        *e = Entry::new(id, Proto::Tcp);
        e.sequence = sequence;
        e.options = options;
        e.bound = bound;
        e.bind_order = order;
        e.iface = bound.iface();
        if bound.is_none() {
            self.ports.release(id);
        }
        Ok(())
    }
    fn tcp_slot(&self, id: SockId) -> Result<(usize, SocketHandle), NetError> {
        let e = self.entry(id)?;
        if e.proto != Proto::Tcp {
            return Err(NetError::OpNotSupp);
        }
        let i = e.iface.ok_or(NetError::NotConn)?.index();
        Ok((i, e.handles[i].ok_or(NetError::NotConn)?))
    }
    fn tcp_ref(&self, id: SockId) -> Result<&tcp::Socket<'static>, NetError> {
        if let Some(s) = self.entry(id)?.retired.as_ref() {
            return Ok(s);
        }
        let (i, h) = self.tcp_slot(id)?;
        Ok(self.interfaces[i].as_ref().unwrap().sockets.get::<tcp::Socket>(h))
    }
    fn tcp_mut(&mut self, id: SockId) -> Result<&mut tcp::Socket<'static>, NetError> {
        if self.entry(id)?.retired.is_some() {
            return Ok(self.entry_mut(id)?.retired.as_mut().unwrap());
        }
        let (i, h) = self.tcp_slot(id)?;
        Ok(self.interfaces[i].as_mut().unwrap().sockets.get_mut::<tcp::Socket>(h))
    }
    /// Sends stream bytes or one datagram, applying pending errors and shutdown policy first.
    pub fn send(
        &mut self,
        id: SockId,
        data: &[u8],
        to: Option<IpEndpoint>,
        preps: Preps<'_>,
        now: Instant,
    ) -> Result<usize, NetError> {
        self.send_inner(id, data, to, preps, now, None)
    }
    fn send_inner(
        &mut self,
        id: SockId,
        data: &[u8],
        to: Option<IpEndpoint>,
        mut preps: Preps<'_>,
        now: Instant,
        policy: Option<alloc::sync::Arc<namespace::NetPolicy>>,
    ) -> Result<usize, NetError> {
        let e = self.entry_mut(id)?;
        if let Some(err) = e.error.take() {
            return Err(err);
        }
        if e.wr {
            return Err(NetError::Pipe);
        }
        if e.proto == Proto::Tcp {
            let connected = e.connected;
            let s = self.tcp_mut(id).map_err(|_| NetError::Pipe)?;
            if s.state() == tcp::State::Closed {
                return Err(NetError::Pipe);
            }
            if !connected {
                return Err(NetError::WouldBlock);
            }
            if !s.may_send() {
                return Err(NetError::Pipe);
            }
            let n = s.send_slice(data).map_err(|_| NetError::Pipe)?;
            if n == 0 && !data.is_empty() {
                return Err(NetError::WouldBlock);
            }
            self.touch(id);
            return Ok(n);
        }
        // Linux v6.12 net/ipv4/udp.c:1081 checks the absolute IPv4 length before
        // looking for a destination (the IPv6 path has a larger outer limit).
        if e.proto == Proto::Udp && !e.options.v6 && data.len() > 65535 {
            return Err(NetError::MsgSize);
        }
        let remote = to.or(e.peer).ok_or(NetError::DestAddrReq)?;
        let proto = e.proto;
        // Sends on a withdrawn explicit binding fail even without a route.
        if !e.uplink && e.bound.addr().is_some_and(|a| !loopback(a) && !self.local(a)) {
            return Err(NetError::AddrNotAvail);
        }
        let (remote, iface) = self.resolve(id, remote)?;
        let i = iface.index();
        if proto == Proto::Udp && self.broadcast(remote.addr, iface) && !self.entry(id)?.options.broadcast {
            return Err(NetError::Acces);
        }
        let header = if remote.addr.is_ipv4() { 20 } else { 40 } + if proto == Proto::Udp { 8 } else { 0 };
        if data.len() > self.ip_mtu(iface).saturating_sub(header)
            || matches!(proto, Proto::IcmpEcho { .. }) && data.len() > ICMP_PAYLOAD_MAX
        {
            return Err(NetError::MsgSize);
        }
        let expected_type = if remote.addr.is_ipv4() { 8 } else { 128 };
        if matches!(proto, Proto::IcmpEcho { .. }) && (data.len() < 8 || data[0] != expected_type || data[1] != 0) {
            return Err(NetError::Inval);
        }
        match self.entry(id)?.bound {
            LocalBind::None => {
                let mut req = self.unbound_req(id)?;
                if proto == (Proto::IcmpEcho { raw: true }) {
                    req.port = u16::from_be_bytes([data[4], data[5]]);
                }
                self.bind_inner(id, req.request(), preps, now, false)?;
            }
            LocalBind::AddrOnly(a) => {
                self.bind_inner(id, a.request(), preps, now, false)?;
            }
            LocalBind::Port { .. } if self.entry(id)?.handles[i].is_none() => {
                self.missing_datagram(id, i, preps.next().ok_or(NetError::NoBufs)?)?;
            }
            LocalBind::Port { .. } => {}
        }
        let e = self.entry(id)?;
        let h = e.handles[i].ok_or(NetError::NoBufs)?;
        let ident = e.bound.port_bound().unwrap().port;
        match e.proto {
            Proto::Udp if i == 1 => self.enqueue(id, data, remote, policy)?,
            Proto::Udp => {
                let tos = if remote.addr.is_ipv4() { e.options.tos } else { 0 };
                let s = self.interfaces[i].as_mut().unwrap().sockets.get_mut::<udp::Socket>(h);
                if data.len() > s.payload_send_capacity() {
                    return Err(NetError::MsgSize);
                }
                let mut metadata = udp::UdpMetadata::from(remote);
                metadata.meta = crate::device::tos_meta(tos);
                s.send_slice(data, metadata).map_err(|err| match err {
                    udp::SendError::BufferFull => NetError::WouldBlock,
                    udp::SendError::Unaddressable => NetError::AddrNotAvail,
                })?;
                if data.is_empty() {
                    self.entry_mut(id)?.udp_zero_tx[i] = true;
                }
            }
            Proto::IcmpEcho { raw } => {
                let s = self.interfaces[i].as_mut().unwrap().sockets.get_mut::<icmp::Socket>(h);
                if data.len() > s.payload_send_capacity() {
                    return Err(NetError::MsgSize);
                }
                let out = s.send(data.len(), remote.addr).map_err(|err| match err {
                    icmp::SendError::BufferFull => NetError::WouldBlock,
                    icmp::SendError::Unaddressable => NetError::AddrNotAvail,
                })?;
                out.copy_from_slice(data);
                if !raw {
                    // smoltcp 0.14 socket/icmp.rs:626,650 re-parses the queued
                    // packet and re-emits it from its Repr on dispatch,
                    // recomputing the ICMPv4/ICMPv6 checksum unconditionally.
                    out[4..6].copy_from_slice(&ident.to_be_bytes());
                }
            }
            Proto::Tcp => unreachable!(),
        }
        if proto == (Proto::IcmpEcho { raw: true }) && self.entry(id)?.raw_ident.is_none() {
            let ident = u16::from_be_bytes([data[4], data[5]]);
            let handles = self.entry(id)?.handles;
            for (i, h) in handles.into_iter().enumerate() {
                if let Some(h) = h {
                    // Raw preparations stay unbound until this first successful
                    // enqueue. All installed handles therefore accept the bind.
                    self.interfaces[i]
                        .as_mut()
                        .unwrap()
                        .sockets
                        .get_mut::<icmp::Socket>(h)
                        .bind(icmp::Endpoint::Ident(ident))
                        .expect("unbound raw ICMP transport");
                }
            }
            let e = self.entry_mut(id)?;
            e.raw_ident = Some(ident);
            if let LocalBind::Port { bound: ref mut b, .. } = e.bound {
                b.port = ident;
            }
        }
        if iface == IfaceId::Lo {
            self.mark(id);
            self.lo_needs_poll = true;
        } else {
            self.touch(id);
        }
        Ok(data.len())
    }
    fn filter_datagrams(&mut self, id: SockId) {
        match self.entries[id.index()].as_ref().map(|e| e.proto) {
            Some(Proto::Udp) => self.filter_udp(id),
            Some(Proto::IcmpEcho { raw }) => self.filter_icmp(id, raw),
            _ => (),
        }
    }
    fn live_udp_rx(&mut self, id: SockId, i: usize, h: SocketHandle) -> UdpRx<'_> {
        let sock = self.interfaces[i].as_mut().unwrap().sockets.get_mut::<udp::Socket>(h);
        udp_rx(i, sock, &mut self.entries[id.index()].as_mut().unwrap().eth_udp)
    }
    fn filter_udp(&mut self, id: SockId) {
        fn peek_head(socket: &mut UdpRx<'_>, v6: bool, v6only: bool, head: &mut Head, sequence: &mut u64) {
            while let Some((data, m, _)) = socket.peek() {
                let from = m.endpoint;
                if family_ok(v6, v6only, from.addr) {
                    *head = Head { len: data.len(), from: Some(from), present: true };
                    break;
                }
                socket.pop();
                *sequence = sequence.wrapping_add(1);
            }
        }
        let e = self.entries[id.index()].as_ref().unwrap();
        let v6 = e.options.v6;
        let v6only = e.options.v6only;
        // Peer filtering happens at ingress (`udp_accepts`), and Linux v6.12
        // never checks `RCV_SHUTDOWN` on UDP enqueue (only on the wait path at
        // `net/core/datagram.c:105` and `poll` at `net/ipv4/udp.c:2904`). Both
        // pre-existing and post-`SHUT_RD` datagrams stay readable in oldest-first
        // FIFO order: retired pre-disconnect transports first, then active handle.
        for i in 0..2 {
            let mut head = Head::default();
            let mut seq = self.entries[id.index()].as_ref().unwrap().sequence[i];
            while let Some(pos) = self.retired_udp.iter().position(|r| r.owner == Some(id) && r.iface == i) {
                let mut sock = retired_udp_rx(&mut self.interfaces, &mut self.retired_udp[pos]);
                peek_head(&mut sock, v6, v6only, &mut head, &mut seq);
                if sock.peek().is_none() {
                    match self.retired_udp[pos].socket {
                        RetiredUdpSocket::Detached(_) => {
                            self.retired_udp.remove(pos);
                        }
                        RetiredUdpSocket::Polling { .. } => {
                            self.retired_udp[pos].owner = None;
                        }
                    }
                }
                if head.present {
                    break;
                }
            }
            if !head.present
                && let Some(h) = self.entries[id.index()].as_ref().unwrap().handles[i]
            {
                peek_head(&mut self.live_udp_rx(id, i, h), v6, v6only, &mut head, &mut seq);
            }
            let e = self.entries[id.index()].as_mut().unwrap();
            e.heads[i] = head;
            e.sequence[i] = seq;
        }
    }
    fn filter_icmp(&mut self, id: SockId, raw: bool) {
        let e = self.entries[id.index()].as_mut().unwrap();
        // Linux v6.12 never checks `RCV_SHUTDOWN` on ping/raw ICMP enqueue
        // (`net/core/datagram.c:105`); queued and later replies stay readable
        // and EOF is returned only when the queue is empty.
        for i in 0..2 {
            if e.heads[i].present {
                continue;
            }
            e.heads[i] = Head::default();
            let Some(h) = e.handles[i] else {
                continue;
            };
            let state = self.interfaces[i].as_mut().unwrap();
            let socket = state.sockets.get_mut::<icmp::Socket>(h);
            while let Ok((data, from)) = socket.recv() {
                let destination = e.icmp_destinations[i].pop();
                let local = destination.map(|(addr, _)| addr);
                if destination.is_some_and(|(_, deliver)| !deliver)
                    || !matches!(data.first(), Some(0 | 8 | 128 | 129))
                    || !raw && matches!(data.first(), Some(8 | 128))
                    || !family_ok(e.options.v6, e.options.v6only, from)
                    || e.bound.addr().is_some_and(|addr| local != Some(addr))
                    || raw && e.peer.is_some_and(|p| p.addr != from)
                {
                    continue;
                }
                let cache = e.icmp_head[i].as_mut().unwrap();
                let header = if raw && from.is_ipv4() { 20 } else { 0 };
                cache[header..header + data.len()].copy_from_slice(data);
                if header != 0 {
                    cache[..20].fill(0);
                    cache[0] = 0x45;
                    cache[2..4].copy_from_slice(&((data.len() + 20) as u16).to_be_bytes());
                    cache[8] = 64;
                    cache[9] = 1;
                    if let IpAddress::Ipv4(a) = from {
                        cache[12..16].copy_from_slice(&a.octets());
                    }
                    if let Some(IpAddress::Ipv4(a)) = local {
                        cache[16..20].copy_from_slice(&a.octets());
                    }
                    smoltcp::wire::Ipv4Packet::new_unchecked(&mut cache[..20]).fill_checksum();
                }
                e.heads[i] = Head { len: header + data.len(), from: Some(IpEndpoint::new(from, 0)), present: true };
                break;
            }
        }
    }
    /// Returns the next datagram’s true size and a generation-checked receive ticket.
    pub fn datagram_len(&self, id: SockId) -> Result<(usize, RecvTicket), NetError> {
        let e = self.entry(id)?;
        if e.proto == Proto::Tcp {
            return Err(NetError::OpNotSupp);
        }
        for i in [e.next_rx, 1 - e.next_rx] {
            if e.heads[i].present {
                return Ok((
                    e.heads[i].len,
                    RecvTicket { id, iface: IfaceId::from_index(i), sequence: e.sequence[i], bytes: e.heads[i].len },
                ));
            }
        }
        Err(NetError::WouldBlock)
    }
    /// Copies or peeks the ticket’s datagram; stale tickets must be retried from datagram_len.
    pub fn recv_ticket(
        &mut self,
        id: SockId,
        ticket: RecvTicket,
        buf: &mut [u8],
        peek: bool,
    ) -> Result<Received, NetError> {
        let e = self.entry(id).map_err(|_| NetError::StaleTicket)?;
        let i = ticket.iface.index();
        if ticket.id != id || e.sequence[i] != ticket.sequence || !e.heads[i].present {
            return Err(NetError::StaleTicket);
        }
        let head = e.heads[i];
        let from = head.from.map(|p| reported(p, e.options.v6));
        let proto = e.proto;
        let h = e.handles[i];
        let copied = buf.len().min(head.len);
        let mut datagram = None;
        if proto == Proto::Udp {
            let mut socket = if let Some(r) = self.retired_udp.iter_mut().find(|r| r.owner == Some(id) && r.iface == i)
            {
                retired_udp_rx(&mut self.interfaces, r)
            } else {
                self.live_udp_rx(id, i, h.ok_or(NetError::Inval)?)
            };
            let port = socket.port();
            let (data, metadata, local) = socket.peek().ok_or(NetError::WouldBlock)?;
            buf[..copied].copy_from_slice(&data[..copied]);
            datagram = metadata.local_address.map(|addr| {
                let spec_dst = local.unwrap_or_else(|| match addr {
                    IpAddress::Ipv4(v4) if v4.is_multicast() || self.broadcast(addr, ticket.iface) => {
                        self.iface_ipv4(ticket.iface)
                    }
                    IpAddress::Ipv4(v4) => v4,
                    IpAddress::Ipv6(_) => Ipv4Address::UNSPECIFIED,
                });
                DatagramMeta {
                    destination: IpEndpoint::new(addr, port),
                    spec_dst,
                    ifindex: i as u32 + 1,
                    tos: crate::device::meta_tos(&metadata.meta),
                }
            });
        } else {
            let _ = h.ok_or(NetError::Inval)?;
            buf[..copied]
                .copy_from_slice(&self.entries[id.index()].as_ref().unwrap().icmp_head[i].as_ref().unwrap()[..copied]);
        }
        if !peek {
            self.consume(id, ticket)?;
        }
        Ok(Received { datagram, copied, full_len: head.len, from, ticket })
    }
    /// Bytes currently queued in a TCP receive buffer, including after read
    /// shutdown; zero when absent or non-TCP.
    pub fn tcp_recv_queue(&self, id: SockId) -> usize {
        let Ok(e) = self.entry(id) else {
            return 0;
        };
        if e.proto != Proto::Tcp {
            return 0;
        }
        self.tcp_ref(id).map_or(0, |s| s.recv_queue().saturating_sub(e.rx_rejected))
    }
    fn effective_mss(&self, e: &Entry) -> usize {
        self.ip_mtu(e.iface.unwrap_or(IfaceId::Lo))
            .saturating_sub(if e.peer.is_some_and(|p| p.addr.is_ipv6()) { 60 } else { 40 })
            .min(e.remote_mss as usize)
            .max(1)
    }
    /// Typed diagnostics. RTO and cwnd approximate unavailable transport metrics.
    pub fn tcp_info(&self, id: SockId) -> Result<TcpInfo, NetError> {
        let e = self.entry(id)?;
        if e.proto != Proto::Tcp {
            return Err(NetError::OpNotSupp);
        }
        let socket = self.tcp_ref(id).ok();
        let mut info = TcpInfo::default();
        if let Role::Listener { backlog, .. } = e.role {
            info.state = TcpiState::Listen;
            info.unacked = self.queued(id) as u32;
            info.sacked = backlog as u32;
        } else {
            info.state = socket.map(tcp::Socket::state).unwrap_or(tcp::State::Closed).into();
        }
        if let Some(socket) = socket {
            let mss = self.effective_mss(e);
            info.rto_us = 1_000_000;
            info.snd_mss = mss as u32;
            info.pmtu = if e.peer.is_some() { self.ip_mtu(e.iface.unwrap_or(IfaceId::Lo)) as u32 } else { 0 };
            info.snd_cwnd = socket.send_capacity().div_ceil(mss).max(1) as u32;
            info.rcv_space = socket.recv_capacity() as u32;
        }
        Ok(info)
    }
    /// Reports Linux-visible `TCP_CLOSE`: fresh, closed, or TIME-WAIT.
    /// Linux `tcp_time_wait()` calls `tcp_done()`, closing the still-open socket.
    pub fn tcp_is_closed(&self, id: SockId) -> bool {
        let Ok(e) = self.entry(id) else {
            debug_assert!(false, "kernel callers must pass a live socket id");
            return true;
        };
        if matches!(e.role, Role::Listener { .. }) {
            return false;
        }
        self.tcp_ref(id).map_or(true, |s| matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait))
    }
    /// Reads or peeks queued bytes before errors; FIN preserves EOF priority after the queue drains.
    pub fn recv(&mut self, id: SockId, buf: &mut [u8], peek: bool) -> Result<Received, NetError> {
        let e = self.entry(id)?;
        if e.proto != Proto::Tcp {
            if let Some(err) = self.take_error(id) {
                return Err(err);
            }
            let e = self.entry(id)?;
            if e.rd && !e.heads.iter().any(|h| h.present) {
                let iface = e.iface.unwrap_or(IfaceId::Lo);
                let ticket = RecvTicket { id, iface, sequence: e.sequence[iface.index()], bytes: 0 };
                return Ok(Received { datagram: None, copied: 0, full_len: 0, from: None, ticket });
            }
            let (_, ticket) = self.datagram_len(id)?;
            return self.recv_ticket(id, ticket, buf, peek);
        }
        let iface = e.iface.unwrap_or(IfaceId::Lo);
        let i = iface.index();
        let ticket = RecvTicket { id, iface, sequence: e.sequence[i], bytes: 0 };
        let rejected = e.rx_rejected;
        let queued = self.tcp_recv_queue(id);
        let n = if queued > 0 && self.tcp_ref(id).is_ok_and(|s| s.can_recv()) {
            let len = buf.len().min(queued);
            let s = self.tcp_mut(id)?;
            let n = if peek { s.peek_slice(&mut buf[..len]) } else { s.recv_slice(&mut buf[..len]) }
                .map_err(|_| NetError::WouldBlock)?;
            if !peek {
                discard_rejected_rx(s, rejected);
            }
            n
        } else {
            if !e.fin_received
                && let Some(err) = self.take_error(id)
            {
                return Err(err);
            }
            let e = self.entry(id)?;
            let s = self.tcp_ref(id)?;
            if !e.rd && s.state() != tcp::State::Closed && s.may_recv() && !buf.is_empty()
                || matches!(s.state(), tcp::State::SynSent | tcp::State::SynReceived)
            {
                return Err(NetError::WouldBlock);
            }
            0
        };
        if !peek && n > 0 {
            self.entry_mut(id)?.sequence[i] = ticket.sequence.wrapping_add(1);
            self.touch(id);
        }
        Ok(Received { datagram: None, copied: n, full_len: n, from: None, ticket: RecvTicket { bytes: n, ..ticket } })
    }
    /// Consumes a TCP ticket’s prefix or an entire datagram; stale tickets return StaleTicket.
    pub fn consume(&mut self, id: SockId, ticket: RecvTicket) -> Result<(), NetError> {
        let e = self.entry(id).map_err(|_| NetError::StaleTicket)?;
        let i = ticket.iface.index();
        if ticket.id != id || e.sequence[i] != ticket.sequence {
            return Err(NetError::StaleTicket);
        }
        let h = e.handles[i];
        let proto = e.proto;
        let rejected = e.rx_rejected;
        match proto {
            Proto::Tcp => {
                let mut left = ticket.bytes;
                let s = self.tcp_mut(id).map_err(|_| NetError::StaleTicket)?;
                while left > 0 {
                    let Ok(n) = s.recv(|data| {
                        let n = data.len().min(left);
                        (n, n)
                    }) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    left -= n;
                }
                discard_rejected_rx(s, rejected);
            }
            Proto::Udp => {
                if let Some(pos) = self.retired_udp.iter().position(|r| r.owner == Some(id) && r.iface == i) {
                    let mut sock = retired_udp_rx(&mut self.interfaces, &mut self.retired_udp[pos]);
                    sock.pop();
                    if sock.peek().is_none() {
                        match self.retired_udp[pos].socket {
                            RetiredUdpSocket::Detached(_) => {
                                self.retired_udp.remove(pos);
                            }
                            RetiredUdpSocket::Polling { .. } => {
                                self.retired_udp[pos].owner = None;
                            }
                        }
                    }
                } else {
                    self.live_udp_rx(id, i, h.ok_or(NetError::StaleTicket)?).pop();
                }
            }
            Proto::IcmpEcho { .. } => {
                self.entry_mut(id).unwrap().heads[i] = Head::default();
            }
        }
        let e = self.entry_mut(id).unwrap();
        e.sequence[i] = e.sequence[i].wrapping_add(1);
        if proto != Proto::Tcp {
            e.next_rx = 1 - i;
        }
        self.filter_datagrams(id);
        self.touch(id);
        Ok(())
    }
}

fn pool_target(backlog: usize) -> usize {
    (backlog.min(SOMAXCONN) + 1).min(LISTEN_POOL_MAX)
}
enum Syn {
    Deliver(Option<usize>),
    NoOwner,
    Drop,
}

fn receive_frame<D: Device>(device: &mut D, frame: &mut [u8], now: Instant) -> Option<usize> {
    device.receive(now).map(|(rx, _)| {
        rx.consume(|data| {
            frame[..data.len()].copy_from_slice(data);
            data.len()
        })
    })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

/// smoltcp 0.14 `set_hop_limit(Some(0))` panics even for IPv6 sockets
/// (`socket/{icmp,udp,tcp}.rs`). Store and report 0 for `IPV6_UNICAST_HOPS`
/// while clamping the wire value passed to smoltcp to 1.
fn smoltcp_hop_limit(ttl: u8) -> Option<u8> {
    Some(ttl.max(1))
}

fn configure_datagram(prep: &mut ConnectPrep, proto: Proto, req: Bound, i: usize, ttl: u8) -> Result<(), NetError> {
    match (prep, proto) {
        (ConnectPrep::Udp(p), Proto::Udp) => {
            let payload = core::mem::take(&mut p.payload);
            if i == 1 {
                p.eth_udp[0].install_rx(payload);
            } else {
                let rx = udp::PacketBuffer::new(core::mem::take(&mut p.metadata), payload);
                let tx = core::mem::replace(&mut p.tx, udp::PacketBuffer::new(Vec::new(), Vec::new()));
                p.socket = udp::Socket::new(rx, tx);
            }
            p.socket.set_hop_limit(smoltcp_hop_limit(ttl));
            // Ethernet uses udp_accepts for local-address selection so re-pinning
            // never needs to close the receive socket and lose its unread queue.
            p.socket
                .bind(if i == 1 { IpListenEndpoint { addr: None, port: req.port } } else { listen_endpoint(req, i) })
                .map_err(|_| NetError::Inval)
        }
        (ConnectPrep::Icmp(p), Proto::IcmpEcho { raw }) => {
            p.socket.set_hop_limit(smoltcp_hop_limit(ttl));
            if raw { Ok(()) } else { p.socket.bind(icmp::Endpoint::Ident(req.port)).map_err(|_| NetError::Inval) }
        }
        _ => Err(NetError::Inval),
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    pub(super) struct Device {
        ready: bool,
    }
    impl NetDevice for Device {
        fn info(&self) -> NetInfo {
            NetInfo { mac: [2, 0, 0, 0, 0, 1], mtu: 1500, link_up: true }
        }
        fn tx_ready(&self) -> bool {
            self.ready
        }
        fn receive(&mut self, _: &mut [u8; ETH_FRAME_MAX]) -> Option<usize> {
            None
        }
        fn transmit<R>(&mut self, _: usize, _: impl FnOnce(&mut [u8]) -> R) -> Result<R, TxError> {
            Err(TxError::Full)
        }
        fn reclaim(&mut self) -> usize {
            0
        }
    }
    #[test]
    fn udp_rehome_checks_each_guard() {
        let budget = Box::leak(Box::new(Budget::new(1024 * 1024)));
        for guard in ["none", "proto", "unbound", "addr", "port", "peer", "sent"] {
            let mut s = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 1).unwrap();
            let id = s.open(Family::V4, Proto::Udp).unwrap();
            let mut preps = [prepare_udp(budget, BufSizes::default()).unwrap()].into_iter();
            s.bind(id, BindReq::default(), Preps::Udp(&mut preps), Instant::ZERO).unwrap();
            assert!(s.udp_rehome_state(id).is_ok());
            let e = s.entry_mut(id).unwrap();
            match guard {
                "proto" => e.proto = Proto::Tcp,
                "unbound" => e.bound = LocalBind::None,
                "addr" => {
                    if let LocalBind::Port { bound, .. } = &mut e.bound {
                        bound.addr = Some(IpAddress::v4(127, 0, 0, 1));
                    }
                }
                "port" => e.bind_port_lock = true,
                "peer" => e.peer = Some(IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 7)),
                "sent" => e.sent = true,
                _ => {}
            }
            assert_eq!(s.udp_rehome_state(id).is_ok(), guard == "none", "{guard}");
        }
    }
    #[test]
    fn unbound_state_rejects_address_only_and_eth_restriction_uses_peer_family() {
        for (family, peer, only, ok) in [
            (Family::V4, IpAddress::v4(10, 0, 2, 100), false, true),
            (Family::V6, IpAddress::Ipv6(Ipv4Address::new(10, 0, 2, 100).to_ipv6_mapped()), false, true),
            (Family::V6, IpAddress::Ipv6(Ipv6Address::LOCALHOST), false, false),
            (Family::V6, IpAddress::Ipv6(Ipv6Address::LOCALHOST), true, false),
            (Family::V6, IpAddress::v4(10, 0, 2, 100), true, false),
        ] {
            let mut s = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 1).unwrap();
            s.attach_eth(
                Device { ready: false },
                EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24), router: None },
                Instant::ZERO,
                2,
            )
            .unwrap();
            let id = s.open(family, Proto::Udp).unwrap();
            s.entry_mut(id).unwrap().options.v6only = only;
            assert_eq!(s.restrict_to_eth(id, peer), if ok { Ok(()) } else { Err(NetError::NetUnreach) });
            if ok {
                assert_eq!(s.entry(id).unwrap().bound.addr(), Some(IpAddress::v4(10, 0, 2, 15)));
                assert!(s.entry(id).unwrap().handles.iter().all(Option::is_none));
                assert!(s.unbound_state(id).is_err());
            } else {
                assert!(s.unbound_state(id).is_ok());
            }
        }
    }
    #[test]
    fn connect_completion_distinguishes_listener_syn_sent_and_reported() {
        let mut s = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 1).unwrap();
        let id = s.open(Family::V4, Proto::Tcp).unwrap();
        s.entry_mut(id).unwrap().role = Role::Listener { backlog: 1, sizes: BufSizes::default() };
        assert!(s.connect_is_complete(id));
        s.entry_mut(id).unwrap().role = Role::Fresh;
        let b = Box::leak(Box::new(Budget::new(1024 * 1024)));
        assert_eq!(
            s.connect(
                id,
                IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 7),
                Some(ConnectPrep::Tcp(prepare_tcp(b, BufSizes::default()).unwrap())),
                Instant::ZERO
            ),
            Err(NetError::InProgress)
        );
        assert!(!s.connect_is_complete(id));
        assert!(s.connect_in_progress(id));
        s.entry_mut(id).unwrap().connected = true;
        assert!(!s.connect_is_complete(id));
        s.entry_mut(id).unwrap().connect_reported = true;
        assert!(s.connect_is_complete(id));
        assert!(!s.connect_in_progress(id));
    }
    #[test]
    fn namespace_migration_rejects_role_or_transport_and_preserves_error() {
        let mut own = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 1).unwrap();
        let id = own.open(Family::V4, Proto::Tcp).unwrap();
        own.entry_mut(id).unwrap().role = Role::Active;
        assert!(own.unbound_state(id).is_err());
        own.entry_mut(id).unwrap().role = Role::Listener { backlog: 1, sizes: BufSizes::default() };
        assert!(own.unbound_state(id).is_err());
        own.entry_mut(id).unwrap().role = Role::Fresh;
        let budget = Box::leak(Box::new(Budget::new(1024 * 1024)));
        let prep = prepare_tcp(budget, BufSizes::default()).unwrap();
        assert_eq!(
            own.connect(
                id,
                IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 4444),
                Some(ConnectPrep::Tcp(prep)),
                Instant::ZERO
            ),
            Err(NetError::InProgress)
        );
        // Isolate each defensive guard while retaining a real SYN-SENT transport.
        own.entry_mut(id).unwrap().bound = LocalBind::None;
        assert!(own.unbound_state(id).is_err());
        own.entry_mut(id).unwrap().role = Role::Fresh;
        assert!(own.unbound_state(id).is_err());
        let udp = own.open(Family::V4, Proto::Udp).unwrap();
        own.entry_mut(udp).unwrap().error = Some(NetError::ConnRefused);
        let state = own.unbound_state(udp).unwrap();
        let target = own.open(Family::V4, Proto::Udp).unwrap();
        own.install_unbound_state(target, state).unwrap();
        assert_eq!(own.take_error(target), Some(NetError::ConnRefused));
    }

    #[test]
    fn blocked_ethernet_preserves_loopback_and_socket_deadlines() {
        let mut stack = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 474).unwrap();
        let now = Instant::from_secs(5);
        stack.next_poll = [Some(now + Duration::from_millis(7)), Some(now - Duration::from_secs(1))];
        assert_eq!(stack.poll_at(now), Some(now - Duration::from_secs(1)));
        assert_eq!(stack.poll_at_while_eth_blocked(now), stack.next_poll[0]);
        stack.socket_deadline = Some(now + Duration::from_millis(3));
        assert_eq!(stack.poll_at_while_eth_blocked(now), stack.socket_deadline);
        stack.socket_deadline = None;
        stack.next_poll[0] = None;
        assert_eq!(stack.poll_at_while_eth_blocked(now), None);
        stack.next_poll[1] = Some(now + Duration::from_secs(2));
        assert_eq!(stack.poll_at_while_eth_blocked(now), stack.next_poll[1]);
        stack.needs_poll = true;
        assert_eq!(stack.poll_at_while_eth_blocked(now), Some(now));
        stack.needs_poll = false;
        let id = stack.open(Family::V4, Proto::Tcp).unwrap();
        stack.bind(id, BindReq { port: 1234, ..BindReq::default() }, Preps::None, now).unwrap();
        stack.ports.time_wait(id, now + Duration::from_millis(1), None);
        stack.needs_poll = false;
        assert_eq!(stack.poll_at_while_eth_blocked(now), Some(now + Duration::from_millis(1)));
    }
    #[test]
    fn worker_deadline_selection_preserves_timers_for_every_device_state() {
        let mut stack = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 474).unwrap();
        let now = Instant::from_secs(5);
        let timer = now + Duration::from_millis(7);
        let egress = now - Duration::from_secs(1);
        stack.next_poll = [Some(timer), Some(egress)];
        // Made-up B2 states: usable+full, broken, not ready, usable+free.
        for (state, usable, full, expected) in [
            ("full", true, true, timer),
            ("broken", false, false, timer),
            ("not ready", false, true, timer),
            ("free", true, false, egress),
        ] {
            assert_eq!(
                worker_deadline(usable, full, stack.poll_at(now), stack.poll_at_while_eth_blocked(now)),
                Some(expected),
                "{state}"
            );
        }
    }
    #[test]
    fn diagnostics_follow_the_attached_device_and_address_configuration() {
        let mut stack = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 474).unwrap();
        assert!(stack.device_mut().is_none());
        assert!(stack.interface_addresses(IfaceId::Eth0).is_empty());
        assert_eq!(
            stack.interface_addresses(IfaceId::Lo),
            &[IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8), IpCidr::new(IpAddress::Ipv6(Ipv6Address::LOCALHOST), 128),]
        );
        let addr = Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24);
        stack
            .attach_eth(Device { ready: false }, EthConfig::Static { addr, router: None }, Instant::ZERO, 475)
            .unwrap();
        assert!(!stack.eth_tx_ready());
        stack.device_mut().unwrap().ready = true;
        assert!(stack.eth_tx_ready());
        assert_eq!(stack.interface_addresses(IfaceId::Eth0), &[IpCidr::Ipv4(addr)]);
        stack.configure_eth(None, None).unwrap();
        assert!(stack.interface_addresses(IfaceId::Eth0).is_empty());
        assert_eq!(stack.interface_addresses(IfaceId::Lo).len(), 2);
    }

    use alloc::boxed::Box;

    #[test]
    fn icmp_disconnect_releases_unbound_identifier_and_keeps_explicit_bind() {
        // Linux v6.12 net/ipv4/ping.c:453,1007 and net/ipv4/udp.c:1950-1960:
        // ping_prot.disconnect (__udp_disconnect) keeps the identifier only
        // when SOCK_BINDPORT_LOCK was set by an explicit nonzero bind.
        for family in [Family::V4, Family::V6] {
            let v6 = family == Family::V6;
            let req = [if v6 { 128 } else { 8 }, 0, 0, 0, 0xbe, 0xef, 0, 1];
            let peer = IpEndpoint::new(loopback_addr(v6), 4321);

            // 1. Connected-only ping socket: disconnect releases the identifier;
            //    the next send allocates a fresh one.
            let mut stack =
                Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 483).unwrap();
            let budget = Box::leak(Box::new(Budget::new(100_000)));
            let id = stack.open(family, Proto::IcmpEcho { raw: false }).unwrap();
            stack.connect(id, peer, Some(ConnectPrep::Icmp(prepare_icmp(budget).unwrap())), Instant::ZERO).unwrap();
            let first_ident = stack.local_endpoint(id).unwrap().port;
            assert_ne!(first_ident, 0);
            assert_eq!(stack.remote_endpoint(id), Some(peer));
            assert_eq!(stack.port_count(), 1);
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), None);
            assert_eq!(stack.local_endpoint(id), None);
            assert_eq!(stack.port_count(), 0);
            assert_eq!(budget.used(), 0);
            assert_eq!(stack.send(id, &req, None, Preps::None, Instant::ZERO), Err(NetError::DestAddrReq));
            assert_eq!(stack.preps_needed(id, PrepFor::Send(Some(peer))), 1);
            stack
                .send(
                    id,
                    &req,
                    Some(peer),
                    Preps::Icmp(&mut [prepare_icmp(budget).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            let second_ident = stack.local_endpoint(id).unwrap().port;
            assert_ne!(second_ident, 0);
            assert_ne!(second_ident, first_ident);
            stack.close(id, false, Instant::ZERO);
            assert!(budget.used() > 0, "accepted echo request stays charged until polled");
            let _ = stack.poll_round(Instant::ZERO);
            assert_eq!(budget.used(), 0);

            // 2. Explicit zero-port bind with wildcard address: neither lock
            //    is set, so disconnect releases the auto-chosen identifier and
            //    clears the bound address.
            let id = stack.open(family, Proto::IcmpEcho { raw: false }).unwrap();
            stack
                .bind(
                    id,
                    BindReq { port: 0, ..BindReq::default() },
                    Preps::Icmp(&mut [prepare_icmp(budget).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            let zero_bind_ident = stack.local_endpoint(id).unwrap().port;
            assert_ne!(zero_bind_ident, 0);
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), None);
            assert_eq!(stack.port_count(), 0);
            assert_eq!(budget.used(), 0);
            stack.close(id, false, Instant::ZERO);

            // 2b. Explicit nonzero address with zero port (bind(127.0.0.2:0) /
            //     bind([::1]:0), connect, disconnect): SOCK_BINDADDR_LOCK keeps
            //     the address while releasing the auto-chosen identifier; the
            //     next send re-allocates a fresh identifier on that address.
            let explicit_addr = if v6 { IpAddress::Ipv6(Ipv6Address::LOCALHOST) } else { IpAddress::v4(127, 0, 0, 2) };
            let id = stack.open(family, Proto::IcmpEcho { raw: false }).unwrap();
            stack
                .bind(
                    id,
                    BindReq { addr: Some(explicit_addr), port: 0, ..BindReq::default() },
                    Preps::Icmp(&mut [prepare_icmp(budget).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            let addr_bind_ident = stack.local_endpoint(id).unwrap().port;
            assert_ne!(addr_bind_ident, 0);
            assert_eq!(stack.local_endpoint(id).unwrap().addr, explicit_addr);
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), None);
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 0)));
            assert_eq!(stack.port_count(), 0);
            assert_eq!(budget.used(), 0);
            assert_eq!(stack.preps_needed(id, PrepFor::Send(Some(peer))), 1);
            stack
                .send(
                    id,
                    &req,
                    Some(peer),
                    Preps::Icmp(&mut [prepare_icmp(budget).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            let reallocated = stack.local_endpoint(id).unwrap();
            assert_eq!(reallocated.addr, explicit_addr);
            assert_ne!(reallocated.port, 0);
            assert_ne!(reallocated.port, addr_bind_ident);
            // Re-disconnect and reconnect: connect also re-allocates an
            // identifier while preserving the explicitly bound address.
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 0)));
            assert!(budget.used() > 0, "accepted echo request stays charged until polled");
            let _ = stack.poll_round(Instant::ZERO);
            assert_eq!(budget.used(), 0);
            assert_eq!(stack.preps_needed(id, PrepFor::Connect(peer)), 1);
            stack.connect(id, peer, Some(ConnectPrep::Icmp(prepare_icmp(budget).unwrap())), Instant::ZERO).unwrap();
            let reconnected = stack.local_endpoint(id).unwrap();
            assert_eq!(reconnected.addr, explicit_addr);
            assert_ne!(reconnected.port, 0);
            assert_ne!(reconnected.port, reallocated.port);
            // Re-disconnect into AddrOnly state, then explicit bind with a
            // nonzero identifier succeeds (Linux sets inet_num = 0 on unhash).
            stack.disconnect(id, Instant::ZERO).unwrap();
            let explicit_req = BindReq { addr: Some(explicit_addr), port: 5000, ..BindReq::default() };
            assert_eq!(stack.preps_needed(id, PrepFor::Bind(&explicit_req)), 1);
            stack
                .bind(id, explicit_req, Preps::Icmp(&mut [prepare_icmp(budget).unwrap()].into_iter()), Instant::ZERO)
                .unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 5000)));
            // Now port-locked: a second explicit bind fails with EINVAL, and
            // disconnect preserves the explicit identifier.
            assert_eq!(stack.bind(id, explicit_req, Preps::None, Instant::ZERO), Err(NetError::Inval));
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 5000)));
            stack.close(id, false, Instant::ZERO);
            assert_eq!(budget.used(), 0);

            // 3. Explicit nonzero bind: SOCK_BINDPORT_LOCK keeps the identifier
            //    and transport storage across disconnect.
            let id = stack.open(family, Proto::IcmpEcho { raw: false }).unwrap();
            stack
                .bind(
                    id,
                    BindReq { port: 0x483, ..BindReq::default() },
                    Preps::Icmp(&mut [prepare_icmp(budget).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(loopback_addr(v6), 0x483)));
            let used = budget.used();
            assert_eq!(stack.remote_endpoint(id), Some(peer));
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), None);
            let unspec =
                if v6 { IpAddress::Ipv6(Ipv6Address::UNSPECIFIED) } else { IpAddress::Ipv4(Ipv4Address::UNSPECIFIED) };
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(unspec, 0x483)));
            assert_eq!(budget.used(), used);
            assert_eq!(stack.send(id, &req, None, Preps::None, Instant::ZERO), Err(NetError::DestAddrReq));
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), Some(peer));
            assert_eq!(stack.local_endpoint(id).unwrap().port, 0x483);
            stack.close(id, false, Instant::ZERO);
            assert_eq!(budget.used(), 0);

            // 4. Raw socket: disconnect clears peer while keeping its transport.
            let id = stack.open(family, Proto::IcmpEcho { raw: true }).unwrap();
            stack.connect(id, peer, Some(ConnectPrep::Icmp(prepare_icmp(budget).unwrap())), Instant::ZERO).unwrap();
            let used = budget.used();
            assert_eq!(stack.remote_endpoint(id), Some(peer));
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), None);
            assert_eq!(budget.used(), used);
            assert_eq!(stack.send(id, &req, None, Preps::None, Instant::ZERO), Err(NetError::DestAddrReq));
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), Some(peer));
            stack.close(id, false, Instant::ZERO);
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn ipv6_hop_limit_zero_is_stored_and_ipv4_ttl_zero_is_rejected() {
        let mut stack = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 483).unwrap();
        let budget = Box::leak(Box::new(Budget::new(100_000)));
        let v4 = stack.open(Family::V4, Proto::IcmpEcho { raw: false }).unwrap();
        assert_eq!(stack.set_opt(v4, NetOpt::Ttl(0), Instant::ZERO), Err(NetError::Inval));
        assert_eq!(stack.get_opt(v4, OptQuery::Ttl), Ok(NetOpt::Ttl(64)));

        let v6 = stack.open(Family::V6, Proto::IcmpEcho { raw: false }).unwrap();
        stack.set_opt(v6, NetOpt::Ttl(0), Instant::ZERO).unwrap();
        assert_eq!(stack.get_opt(v6, OptQuery::Ttl), Ok(NetOpt::Ttl(0)));
        // Installing and updating the smoltcp transport with ttl == 0 must not panic.
        stack
            .bind(
                v6,
                BindReq { port: 0, ..BindReq::default() },
                Preps::Icmp(&mut [prepare_icmp(budget).unwrap()].into_iter()),
                Instant::ZERO,
            )
            .unwrap();
        stack.set_opt(v6, NetOpt::Ttl(0), Instant::ZERO).unwrap();
        assert_eq!(stack.get_opt(v6, OptQuery::Ttl), Ok(NetOpt::Ttl(0)));
        stack.close(v6, false, Instant::ZERO);
        stack.close(v4, false, Instant::ZERO);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn tcp_disconnect_clears_rd_wr_on_fresh_and_listener() {
        let mut stack = Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 481).unwrap();
        let budget = Box::leak(Box::new(Budget::new(200_000)));
        // Fresh socket with rd/wr set via shutdown(Shut::RdWr).
        let fresh = stack.open(Family::V4, Proto::Tcp).unwrap();
        assert_eq!(stack.shutdown(fresh, Shut::RdWr, Instant::ZERO), Err(NetError::NotConn));
        assert!(stack.entry(fresh).unwrap().rd && stack.entry(fresh).unwrap().wr);
        stack.changed();
        stack.disconnect(fresh, Instant::ZERO).unwrap();
        assert!(!stack.entry(fresh).unwrap().rd && !stack.entry(fresh).unwrap().wr);
        assert!(stack.changed().contains(&fresh));
        stack.close(fresh, false, Instant::ZERO);

        // Listener with rd/wr set (e.g. before listen) clears both on disconnect.
        let l = stack.open(Family::V4, Proto::Tcp).unwrap();
        let _ = stack.shutdown(l, Shut::RdWr, Instant::ZERO);
        stack
            .bind(
                l,
                BindReq { addr: Some(IpAddress::v4(127, 0, 0, 1)), port: 4444, ..BindReq::default() },
                Preps::None,
                Instant::ZERO,
            )
            .unwrap();
        let sizes = BufSizes { rx: 4096, tx: 4096 };
        let pool = [prepare_tcp(budget, sizes).unwrap()];
        stack.listen(l, 0, sizes, &mut pool.into_iter(), Instant::ZERO).unwrap();
        assert!(stack.entry(l).unwrap().rd && stack.entry(l).unwrap().wr);
        stack.changed();
        stack.disconnect(l, Instant::ZERO).unwrap();
        assert!(!stack.entry(l).unwrap().rd && !stack.entry(l).unwrap().wr);
        assert!(stack.changed().contains(&l));
        stack.close(l, false, Instant::ZERO);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn udp_disconnect_releases_unbound_port_and_keeps_explicit_bind() {
        // Linux v6.12 net/ipv4/udp.c:1950-1960 (__udp_disconnect):
        // release the auto-bound port unless SOCK_BINDPORT_LOCK was set by an
        // explicit nonzero port bind, and keep an explicit nonzero local
        // address under SOCK_BINDADDR_LOCK.
        let sizes = BufSizes { rx: 4096, tx: 4096 };
        for family in [Family::V4, Family::V6] {
            let v6 = family == Family::V6;
            let peer = IpEndpoint::new(loopback_addr(v6), 4321);

            // 1. Connected-only UDP socket: disconnect releases the ephemeral port.
            let mut stack =
                Stack::<Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 480).unwrap();
            let budget = Box::leak(Box::new(Budget::new(256_000)));
            let id = stack.open(family, Proto::Udp).unwrap();
            stack
                .connect(id, peer, Some(ConnectPrep::Udp(prepare_udp(budget, sizes).unwrap())), Instant::ZERO)
                .unwrap();
            let first_port = stack.local_endpoint(id).unwrap().port;
            assert!(EPHEMERAL.contains(&first_port), "{first_port}");
            assert_eq!(stack.remote_endpoint(id), Some(peer));
            assert_eq!(stack.port_count(), 1);
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), None);
            assert_eq!(stack.local_endpoint(id), None);
            assert_eq!(stack.port_count(), 0);
            assert_eq!(budget.used(), 0);
            assert_eq!(stack.send(id, b"hi", None, Preps::None, Instant::ZERO), Err(NetError::DestAddrReq));
            assert_eq!(stack.preps_needed(id, PrepFor::Send(Some(peer))), 1);
            stack
                .send(
                    id,
                    b"hi",
                    Some(peer),
                    Preps::Udp(&mut [prepare_udp(budget, sizes).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            let second_port = stack.local_endpoint(id).unwrap().port;
            assert!(EPHEMERAL.contains(&second_port), "{second_port}");
            // Disconnect an unconnected send-auto-bound socket: releases its port
            // immediately while keeping the transport charge until poll_round
            // transmits the accepted datagram.
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), None);
            assert_eq!(stack.port_count(), 0);
            assert!(budget.used() > 0);
            assert_eq!(stack.socket_count(), 1);
            let _ = stack.poll_round(Instant::ZERO);
            assert_eq!(budget.used(), 0);
            assert_eq!(stack.socket_count(), 0);
            stack.close(id, false, Instant::ZERO);

            // 2. Explicit zero-port wildcard bind: neither lock is set, so
            //    disconnect releases the port and clears local_endpoint.
            let id = stack.open(family, Proto::Udp).unwrap();
            stack
                .bind(
                    id,
                    BindReq { port: 0, ..BindReq::default() },
                    Preps::Udp(&mut [prepare_udp(budget, sizes).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            assert!(EPHEMERAL.contains(&stack.local_endpoint(id).unwrap().port));
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), None);
            assert_eq!(stack.port_count(), 0);
            assert_eq!(budget.used(), 0);
            stack.close(id, false, Instant::ZERO);

            // 3. Explicit nonzero address with zero port: SOCK_BINDADDR_LOCK
            //    keeps the address with port 0 while releasing the port; the
            //    next send or connect re-allocates a fresh ephemeral port on it.
            let explicit_addr = if v6 { IpAddress::Ipv6(Ipv6Address::LOCALHOST) } else { IpAddress::v4(127, 0, 0, 2) };
            let id = stack.open(family, Proto::Udp).unwrap();
            stack
                .bind(
                    id,
                    BindReq { addr: Some(explicit_addr), port: 0, ..BindReq::default() },
                    Preps::Udp(&mut [prepare_udp(budget, sizes).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            let addr_port_before = stack.local_endpoint(id).unwrap().port;
            assert!(EPHEMERAL.contains(&addr_port_before));
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), None);
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 0)));
            assert_eq!(stack.port_count(), 0);
            assert_eq!(budget.used(), 0);
            assert_eq!(stack.preps_needed(id, PrepFor::Send(Some(peer))), 1);
            stack
                .send(
                    id,
                    b"ok",
                    Some(peer),
                    Preps::Udp(&mut [prepare_udp(budget, sizes).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            let reallocated = stack.local_endpoint(id).unwrap();
            assert_eq!(reallocated.addr, explicit_addr);
            assert!(EPHEMERAL.contains(&reallocated.port));
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 0)));
            assert!(budget.used() > 0);
            let _ = stack.poll_round(Instant::ZERO);
            assert_eq!(budget.used(), 0);
            assert_eq!(stack.preps_needed(id, PrepFor::Connect(peer)), 1);
            stack
                .connect(id, peer, Some(ConnectPrep::Udp(prepare_udp(budget, sizes).unwrap())), Instant::ZERO)
                .unwrap();
            let reconnected = stack.local_endpoint(id).unwrap();
            assert_eq!(reconnected.addr, explicit_addr);
            assert!(EPHEMERAL.contains(&reconnected.port));
            // Re-disconnect into AddrOnly state, then explicit bind with a
            // nonzero port succeeds (Linux sets inet_num = 0 on unhash).
            stack.disconnect(id, Instant::ZERO).unwrap();
            let explicit_req = BindReq { addr: Some(explicit_addr), port: 5000, ..BindReq::default() };
            assert_eq!(stack.preps_needed(id, PrepFor::Bind(&explicit_req)), 1);
            stack
                .bind(
                    id,
                    explicit_req,
                    Preps::Udp(&mut [prepare_udp(budget, sizes).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 5000)));
            assert_eq!(stack.bind(id, explicit_req, Preps::None, Instant::ZERO), Err(NetError::Inval));
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(explicit_addr, 5000)));
            stack.close(id, false, Instant::ZERO);
            assert_eq!(budget.used(), 0);

            // 4. Explicit nonzero port bind: SOCK_BINDPORT_LOCK keeps port and
            //    transport storage across disconnect.
            let id = stack.open(family, Proto::Udp).unwrap();
            stack
                .bind(
                    id,
                    BindReq { port: 5480, ..BindReq::default() },
                    Preps::Udp(&mut [prepare_udp(budget, sizes).unwrap()].into_iter()),
                    Instant::ZERO,
                )
                .unwrap();
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(loopback_addr(v6), 5480)));
            let used = budget.used();
            stack.disconnect(id, Instant::ZERO).unwrap();
            assert_eq!(stack.remote_endpoint(id), None);
            let unspec =
                if v6 { IpAddress::Ipv6(Ipv6Address::UNSPECIFIED) } else { IpAddress::Ipv4(Ipv4Address::UNSPECIFIED) };
            assert_eq!(stack.local_endpoint(id), Some(IpEndpoint::new(unspec, 5480)));
            assert_eq!(budget.used(), used);
            assert_eq!(stack.send(id, b"hi", None, Preps::None, Instant::ZERO), Err(NetError::DestAddrReq));
            stack.connect(id, peer, None, Instant::ZERO).unwrap();
            assert_eq!(stack.local_endpoint(id).unwrap().port, 5480);
            stack.close(id, false, Instant::ZERO);
            assert_eq!(budget.used(), 0);
        }
    }
}

#[cfg(test)]
mod datagram_metadata_tests {
    use super::*;
    use smoltcp::phy::TxToken;

    #[test]
    fn ipv6_udp_ingress_keeps_each_packets_traffic_class() {
        let budget = alloc::boxed::Box::leak(alloc::boxed::Box::new(Budget::new(1024 * 1024)));
        let mut s =
            Stack::<diagnostic_tests::Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 544)
                .unwrap();
        let id = s.open(Family::V6, Proto::Udp).unwrap();
        let mut preps = [prepare_udp(budget, BufSizes::default()).unwrap()].into_iter();
        let dst = IpEndpoint::new(IpAddress::Ipv6(Ipv6Address::LOCALHOST), 1544);
        s.bind(
            id,
            BindReq { addr: Some(dst.addr), port: dst.port, ..BindReq::default() },
            Preps::Udp(&mut preps),
            Instant::ZERO,
        )
        .unwrap();
        for tos in [0xb9, 0x26] {
            let mut tx = s.lo.transmit(Instant::ZERO).unwrap();
            tx.set_meta(crate::device::tos_meta(tos));
            tx.consume(49, |frame| {
                frame.fill(0);
                frame[0] = 0x60;
                frame[4..6].copy_from_slice(&9u16.to_be_bytes());
                frame[6] = 17;
                frame[7] = 64;
                frame[8..24].copy_from_slice(&Ipv6Address::LOCALHOST.octets());
                frame[24..40].copy_from_slice(&Ipv6Address::LOCALHOST.octets());
                let mut udp = smoltcp::wire::UdpPacket::new_unchecked(&mut frame[40..]);
                udp.set_src_port(2544);
                udp.set_dst_port(dst.port);
                udp.set_len(9);
                udp.payload_mut()[0] = tos;
                udp.fill_checksum(&dst.addr, &dst.addr);
            });
        }
        let _ = s.poll_loopback(Instant::ZERO);
        for tos in [0xb9, 0x26] {
            let mut bytes = [0];
            let got = s.recv(id, &mut bytes, false).unwrap();
            assert_eq!(bytes, [tos]);
            assert_eq!(
                got.datagram,
                Some(DatagramMeta { destination: dst, spec_dst: Ipv4Address::UNSPECIFIED, ifindex: 1, tos })
            );
        }
    }
}

#[cfg(test)]
mod time_wait_reuse_tests {
    use super::*;
    use smoltcp::phy::TxToken;

    #[test]
    fn queued_loopback_segment_prevents_early_reuse() {
        let b = alloc::boxed::Box::leak(alloc::boxed::Box::new(Budget::new(1024 * 1024)));
        let sizes = BufSizes { rx: 4096, tx: 4096 };
        let mut s =
            Stack::<diagnostic_tests::Device>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 545)
                .unwrap();
        let remote = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 1234);
        let l = s.open(Family::V4, Proto::Tcp).unwrap();
        s.bind(
            l,
            BindReq { addr: Some(remote.addr), port: remote.port, ..BindReq::default() },
            Preps::None,
            Instant::ZERO,
        )
        .unwrap();
        let mut pool = [prepare_tcp(b, sizes).unwrap()].into_iter();
        s.listen(l, 0, sizes, &mut pool, Instant::ZERO).unwrap();
        s.set_local_port_range(40000, 40000).unwrap();
        let c = s.open(Family::V4, Proto::Tcp).unwrap();
        assert_eq!(
            s.connect(c, remote, Some(ConnectPrep::Tcp(prepare_tcp(b, sizes).unwrap())), Instant::ZERO),
            Err(NetError::InProgress)
        );
        let mut now = 0;
        let step = |s: &mut Stack<diagnostic_tests::Device>, now: &mut i64| {
            for _ in 0..16 {
                let _ = s.poll_round(Instant::from_millis(*now));
                *now += 1;
            }
        };
        step(&mut s, &mut now);
        let (a, _) = s.accept(l).unwrap();
        s.shutdown(c, Shut::Wr, Instant::from_millis(now)).unwrap();
        step(&mut s, &mut now);
        s.shutdown(a, Shut::Wr, Instant::from_millis(now)).unwrap();
        s.close(c, false, Instant::from_millis(now));
        s.close(a, false, Instant::from_millis(now));
        step(&mut s, &mut now);
        assert_eq!(s.socket_count(), 0); // consumed listener pool; client reservation survives
        assert_eq!(s.port_count(), 2);
        now += 1500;
        step(&mut s, &mut now);
        // Queue a segment without stepping ingress. Its contents are immaterial:
        // no pending frame may be bypassed by the early-reuse policy.
        s.lo.transmit(Instant::from_millis(now)).unwrap().consume(40, |frame| frame.fill(0));
        assert_eq!(s.lo_queued(), 1);
        let c = s.open(Family::V4, Proto::Tcp).unwrap();
        assert_eq!(
            s.connect(c, remote, Some(ConnectPrep::Tcp(prepare_tcp(b, sizes).unwrap())), Instant::from_millis(now)),
            Err(NetError::AddrNotAvail)
        );
        step(&mut s, &mut now);
        assert_eq!(s.lo_queued(), 0);
        assert_eq!(
            s.connect(c, remote, Some(ConnectPrep::Tcp(prepare_tcp(b, sizes).unwrap())), Instant::from_millis(now)),
            Err(NetError::InProgress)
        );
    }
}
