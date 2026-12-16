//! Linux TCP/UDP semantics with caller-supplied monotonic time.
//!
//! Allocate only in `try_new` and `prepare_*`, before taking the stack lock.
//! All other operations use bounded storage. No method sleeps or reads a clock.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod device;
pub mod lease;
mod memory;
pub mod namespace;
mod packet;
mod port;
mod stack;
pub mod tun;

pub use device::{ETH_FRAME_MAX, Loopback, NetDevice, NetInfo, TxError};
pub use memory::{
    Budget, Charge, ConnectPrep, IcmpPrep, Preps, TcpPrep, UdpPrep, prepare_icmp, prepare_tcp, prepare_udp,
};
use port::PortTable;
pub use smoltcp::time::{Duration, Instant};
pub use smoltcp::wire::{IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv4Cidr, Ipv6Address};
pub use stack::Stack;

/// Maximum transport slots per interface, including retained closed transports.
pub const NET_SOCKETS: usize = 1024;
/// Socket IDs for live sockets, including sockets without a transport slot.
pub const NET_ENTRIES: usize = 2 * NET_SOCKETS;
/// Maximum prepared LISTEN sockets per listener and interface.
pub const LISTEN_POOL_MAX: usize = 8;
/// Maximum ingress frames processed per interface per poll round.
pub const RX_BUDGET: usize = 16;
/// Linux default automatic TCP/UDP port range, inclusive.
pub const EPHEMERAL: core::ops::RangeInclusive<u16> = 32768..=60999;
/// Linux maximum accept backlog.
pub const SOMAXCONN: usize = 4096;
/// Upper bound on the shared socket buffer budget.
pub const NET_MEM_CAP: usize = 32 * 1024 * 1024;
/// Fixed ICMP payload capacity per direction (matches `prepare_icmp`).
pub const ICMP_PAYLOAD_MAX: usize = 4096;

/// Linux's unsigned backlog comparison, including negative backlogs.
pub const fn clamp_backlog(backlog: i32) -> usize {
    if backlog as u32 > SOMAXCONN as u32 { SOMAXCONN } else { backlog as usize }
}

/// Socket payload bytes, independently allocated in each direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufSizes {
    /// Receive payload capacity in bytes.
    pub rx: usize,
    /// Send payload capacity in bytes.
    pub tx: usize,
}
impl Default for BufSizes {
    fn default() -> Self {
        Self { rx: 65536, tx: 65536 }
    }
}

/// Linux default `rmem_max`/`wmem_max` (212992, through Linux 6.17).
pub const MAX_SOCK_BUF: usize = 212_992;
/// Minimum doubled receive buffer size (`SOCK_MIN_RCVBUF` on Linux x86-64).
pub const SOCK_MIN_RCVBUF: usize = 2304;
/// Minimum doubled send buffer size (`SOCK_MIN_SNDBUF` on Linux x86-64).
pub const SOCK_MIN_SNDBUF: usize = 4608;

/// Socket buffer direction for [`buffer_size`] and [`buffer_size_force`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufDir {
    /// Receive buffer (`SO_RCVBUF` / `SO_RCVBUFFORCE`).
    Rx,
    /// Send buffer (`SO_SNDBUF` / `SO_SNDBUFFORCE`).
    Tx,
}

impl BufDir {
    const fn min_buf(self) -> usize {
        match self {
            Self::Rx => SOCK_MIN_RCVBUF,
            Self::Tx => SOCK_MIN_SNDBUF,
        }
    }
}

/// Computed `SO_*BUF` / `SO_*BUFFORCE` values: the doubled size reported by
/// `getsockopt` and the per-socket capped effective and payload allocation sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufSize {
    /// Doubled value reported by `getsockopt(SO_RCVBUF/SO_SNDBUF)`.
    pub reported: i32,
    /// Per-socket doubled effective byte limit, capped at `2 * MAX_SOCK_BUF`
    /// (`425_984`, used by `AF_UNIX` send queues).
    pub limit: usize,
    /// Per-socket payload allocation size (`limit / 2`), capped at
    /// [`MAX_SOCK_BUF`] (`212_992`, used by inet `BufSizes`).
    pub alloc: usize,
}

/// Reported `SO_*BUF` size and per-socket effective/allocation limits for an
/// explicit `SO_RCVBUF` or `SO_SNDBUF` option.
pub fn buffer_size(value: i32, dir: BufDir) -> BufSize {
    let reported = (value as u32 as usize).min(MAX_SOCK_BUF).saturating_mul(2).max(dir.min_buf());
    BufSize { reported: reported as i32, limit: reported, alloc: reported / 2 }
}

/// Reported `SO_*BUFFORCE` size and per-socket effective/allocation limits
/// (Linux v6.12 `net/core/sock.c` `sk_setsockopt` + `__sock_set_rcvbuf`/
/// `__sock_set_sndbuf`): clamps `value` to `[0, i32::MAX / 2]`, doubles it,
/// and applies the [`SOCK_MIN_RCVBUF`] / [`SOCK_MIN_SNDBUF`] floor.
///
/// Deviation: reports a forced size it does not allocate; `limit` (capped at
/// `2 * MAX_SOCK_BUF`) and `alloc` (capped at [`MAX_SOCK_BUF`]) bound a single
/// socket's allocation (`NET_MEM_CAP` bounds the system total).
pub fn buffer_size_force(value: i32, dir: BufDir) -> BufSize {
    let clamped = value.clamp(0, i32::MAX / 2) as usize;
    let reported = (clamped * 2).max(dir.min_buf());
    let limit = reported.min(MAX_SOCK_BUF * 2);
    BufSize { reported: reported as i32, limit, alloc: limit / 2 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// The independently polled loopback and Ethernet interfaces.
pub enum IfaceId {
    /// IP loopback, including IPv4 127/8 and IPv6 ::1.
    Lo,
    /// The attached Ethernet interface.
    Eth0,
}
impl IfaceId {
    pub(crate) const ALL: [Self; 2] = [Self::Lo, Self::Eth0];
    pub(crate) fn from_index(i: usize) -> Self {
        Self::ALL[i]
    }
    pub(crate) fn index(self) -> usize {
        match self {
            Self::Lo => 0,
            Self::Eth0 => 1,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Socket identity including a wrapping generation to reject recycled slots.
pub struct SockId {
    idx: u32,
    generation: u32,
}
impl SockId {
    /// Stable slot index within this stack; the generation still determines identity.
    pub fn index(self) -> usize {
        self.idx as usize
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Address family fixed when the socket is opened.
pub enum Family {
    /// AF_INET.
    V4,
    /// AF_INET6, optionally IPv4-mapped unless V6Only is enabled.
    V6,
}
impl Family {
    /// Returns the address family of the supplied address, including mapped IPv6.
    pub fn of(addr: IpAddress) -> Self {
        if addr.is_ipv6() { Self::V6 } else { Self::V4 }
    }
}
#[derive(Clone, Copy, Debug)]
/// Operation whose preparation consumption is being queried.
pub enum PrepFor<'a> {
    /// An explicit local bind.
    Bind(&'a BindReq),
    /// A connection attempt to this peer.
    Connect(IpEndpoint),
    /// A send to the explicit destination or the connected peer.
    Send(Option<IpEndpoint>),
    /// A listen call with this requested backlog.
    Listen(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Supported transport and ICMP echo socket kinds.
pub enum Proto {
    /// TCP byte stream.
    Tcp,
    /// UDP datagrams.
    Udp,
    /// ICMP echo; raw sockets include a synthesized IPv4 header.
    IcmpEcho {
        /// Include raw echo requests and the synthesized IPv4 receive header.
        raw: bool,
    },
}
impl Proto {
    /// Whether `disconnect` releases an ephemeral port/identifier when no
    /// explicit nonzero port bind locked it (`SOCK_BINDPORT_LOCK`).
    pub(crate) const fn releases_ephemeral_on_disconnect(self) -> bool {
        matches!(self, Self::Udp | Self::IcmpEcho { raw: false })
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Requested local address, port and sharing flags; family policy comes from the socket.
pub struct BindReq {
    /// Specific local address, or None for a wildcard.
    pub addr: Option<IpAddress>,
    /// Port or ping identifier; zero requests automatic allocation.
    pub port: u16,
    /// Permit compatible existing non-listening address reuse.
    pub reuse_addr: bool,
    /// Permit compatible port reuse on both owners.
    pub reuse_port: bool,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Level readiness; event notifications are independently retained by `Stack::changed`.
pub struct Readiness {
    /// Reading, accepting or receiving EOF can complete.
    pub readable: bool,
    /// Sending or observing connect completion can complete.
    pub writable: bool,
    /// The connection is fully shut down.
    pub hup: bool,
    /// The peer’s write half is closed or reading was shut down.
    pub rdhup: bool,
    /// A pending socket error can be taken.
    pub error: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Directions disabled by socket shutdown.
pub enum Shut {
    /// Disable receives.
    Rd,
    /// Disable sends.
    Wr,
    /// Disable both directions.
    RdWr,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Supported socket option values; durations use caller-supplied monotonic time.
pub enum NetOpt {
    /// TCP Nagle disable flag.
    NoDelay(bool),
    /// Recorded and reported only; smoltcp has no cork implementation.
    Cork(bool),
    /// TCP keepalive enable flag.
    KeepAlive(bool),
    /// Idle duration before keepalive probes.
    KeepIdle(Duration),
    /// Interval between unanswered keepalive probes.
    KeepIntvl(Duration),
    /// Number of unanswered transmitted probes before failure.
    KeepCnt(u32),
    /// Close linger policy; zero requests a reset.
    Linger(Option<Duration>),
    /// FIN-WAIT-2 orphan policy: accepts -1 (reset) or 1..=120 seconds.
    /// The ABI caller normalizes negatives, zero and values above 120.
    Linger2(i32),
    /// IP hop limit: 1–255 for IPv4; 0–255 for IPv6 (0 is stored and reported,
    /// transmitted as 1 because smoltcp panics on `set_hop_limit(Some(0))`).
    Ttl(u8),
    /// IPv4 TOS; applied to queued UDP packets, stored only for other transports.
    Tos(u8),
    /// Permission to send UDP broadcast datagrams.
    Broadcast(bool),
    /// Restrict an IPv6 socket to IPv6 peers and bindings.
    V6Only(bool),
    /// User MSS: reported before connect, clamped to the path/peer afterwards.
    /// smoltcp cannot apply this limit to advertised MSS or actual segments.
    MaxSeg(u16),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Option selected for readback.
pub enum OptQuery {
    /// TCP Nagle disable flag.
    NoDelay,
    /// TCP cork value.
    Cork,
    /// TCP keepalive enable flag.
    KeepAlive,
    /// Idle duration before keepalive probes.
    KeepIdle,
    /// Interval between unanswered keepalive probes.
    KeepIntvl,
    /// Number of unanswered transmitted probes before failure.
    KeepCnt,
    /// Close linger policy; zero requests a reset.
    Linger,
    /// FIN-WAIT-2 orphan lifetime in seconds, or -1 for reset.
    Linger2,
    /// IP hop limit (1–255 for IPv4; 0–255 for IPv6).
    Ttl,
    /// IPv4 TOS captured at UDP enqueue and written at transmit.
    Tos,
    /// Permission to send UDP broadcast datagrams.
    Broadcast,
    /// Restrict an IPv6 socket to IPv6 peers and bindings.
    V6Only,
    /// User MSS: reported before connect, clamped to the path/peer afterwards.
    /// smoltcp cannot apply this limit to advertised MSS or actual segments.
    MaxSeg,
}
/// A ticket is valid only for its socket generation and current queue head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvTicket {
    id: SockId,
    iface: IfaceId,
    sequence: u64,
    bytes: usize,
}
impl RecvTicket {
    /// Limits a TCP consume to the bytes successfully copied. Datagram
    /// tickets still consume the entire message, including on a copy fault.
    pub fn prefix(self, n: usize) -> Self {
        Self { bytes: self.bytes.min(n), ..self }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Destination, interface and traffic class captured from one queued UDP packet.
pub struct DatagramMeta {
    /// Destination on the wire, without IPv4 mapping.
    pub destination: IpEndpoint,
    /// IPv4 local address for IP_PKTINFO; primary interface address for broadcast/multicast.
    pub spec_dst: Ipv4Address,
    /// Linux interface index (loopback 1, Ethernet 2).
    pub ifindex: u32,
    /// TOS or traffic-class octet from this packet.
    pub tos: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Copied data and the metadata of the same queued packet.
pub struct Received {
    /// UDP ancillary metadata; absent for streams and ICMP.
    pub datagram: Option<DatagramMeta>,
    /// Number of bytes placed in the supplied output buffer.
    pub copied: usize,
    /// Original datagram length, or copied stream length.
    pub full_len: usize,
    /// Datagram source in the socket’s family.
    pub from: Option<IpEndpoint>,
    /// Token for deferred consumption after a successful user copy.
    pub ticket: RecvTicket,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// DHCP change successfully applied to the Ethernet interface.
pub enum Lease {
    /// A newly applied lease, including at most three DNS servers.
    Configured {
        /// Leased local address and prefix.
        addr: Ipv4Cidr,
        /// Default gateway supplied by the server.
        router: Option<Ipv4Address>,
        /// Up to three resolver addresses.
        dns: [Option<Ipv4Address>; 3],
        /// Address of the DHCP server.
        server: Ipv4Address,
    },
    /// The previous lease has been removed.
    Deconfigured,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Initial Ethernet address configuration policy.
pub enum EthConfig {
    /// Acquire an IPv4 address through DHCP.
    Dhcp,
    /// Use an explicit address/prefix and optional default router.
    Static {
        /// Local IPv4 address and prefix.
        addr: Ipv4Cidr,
        /// Optional default gateway.
        router: Option<Ipv4Address>,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Transport result; internal retry and signal cases have no direct errno mapping.
pub enum NetError {
    /// No progress is currently possible.
    WouldBlock,
    /// The ephemeral port range has no free port for an automatic datagram bind.
    PortsExhausted,
    /// A TCP connect has started.
    InProgress,
    /// The TCP connect is still in progress.
    Already,
    /// The socket is already connected.
    IsConn,
    /// This operation requires an established connection.
    NotConn,
    /// The local port/address conflicts with another owner.
    AddrInUse,
    /// The local address or automatic port is unavailable.
    AddrNotAvail,
    /// A connection attempt was reset.
    ConnRefused,
    /// A completed attempt ended before connect completion was consumed.
    ConnAborted,
    /// The established transport was reset.
    ConnReset,
    /// The caller-driven connect or keepalive deadline expired.
    TimedOut,
    /// No TCP segment could leave before the connect deadline.
    HostUnreach,
    /// Send shutdown; the syscall layer must apply SIGPIPE policy and return EPIPE.
    Pipe,
    /// No supported route or family covers the destination.
    NetUnreach,
    /// The message exceeds the path or prepared-buffer bound.
    MsgSize,
    /// A fixed slot, preparation or memory budget is exhausted.
    NoBufs,
    /// The allocator could not prepare storage.
    NoMem,
    /// Invalid state, option, preparation kind or socket identity.
    Inval,
    /// The socket refuses this address family.
    AfNotSupp,
    /// The protocol does not support this operation.
    OpNotSupp,
    /// An unconnected datagram send has no destination.
    DestAddrReq,
    /// Broadcast permission is required.
    Acces,
    /// Internal retry result; restart from datagram_len rather than expose an errno.
    StaleTicket,
}
impl NetError {
    /// Linux errno, except internal retry tickets and SIGPIPE handling.
    /// Retry `StaleTicket` from `datagram_len`; handle `Pipe` by applying
    /// MSG_NOSIGNAL/SIGPIPE policy and returning EPIPE in the syscall layer.
    pub const fn to_errno(self) -> Option<u32> {
        Some(match self {
            Self::WouldBlock | Self::PortsExhausted => 11,
            Self::InProgress => 115,
            Self::Already => 114,
            Self::IsConn => 106,
            Self::NotConn => 107,
            Self::AddrInUse => 98,
            Self::AddrNotAvail => 99,
            Self::ConnRefused => 111,
            Self::ConnAborted => 103,
            Self::ConnReset => 104,
            Self::TimedOut => 110,
            Self::HostUnreach => 113,
            Self::Pipe => return None,
            Self::NetUnreach => 101,
            Self::MsgSize => 90,
            Self::NoBufs => 105,
            Self::NoMem => 12,
            Self::Inval => 22,
            Self::AfNotSupp => 97,
            Self::OpNotSupp => 95,
            Self::DestAddrReq => 89,
            Self::Acces => 13,
            Self::StaleTicket => return None,
        })
    }
}
impl core::fmt::Display for NetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::WouldBlock => "operation would block",
            Self::PortsExhausted => "ephemeral ports exhausted for automatic bind",
            Self::InProgress => "operation in progress",
            Self::Already => "operation already in progress",
            Self::IsConn => "socket already connected",
            Self::NotConn => "socket not connected",
            Self::AddrInUse => "address already in use",
            Self::AddrNotAvail => "address not available",
            Self::ConnRefused => "connection refused",
            Self::ConnAborted => "connection aborted",
            Self::ConnReset => "connection reset by peer",
            Self::TimedOut => "connection timed out",
            Self::HostUnreach => "host unreachable",
            Self::Pipe => "broken pipe",
            Self::NetUnreach => "network unreachable",
            Self::MsgSize => "message too long",
            Self::NoBufs => "no buffer or route space",
            Self::NoMem => "out of memory",
            Self::Inval => "invalid argument",
            Self::AfNotSupp => "address family not supported",
            Self::OpNotSupp => "operation not supported",
            Self::DestAddrReq => "destination address required",
            Self::Acces => "permission denied",
            Self::StaleTicket => "stale receive ticket",
        };
        f.write_str(msg)
    }
}
#[must_use = "handle any returned lease outcome and immediate poll request"]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Poll result telling the owner whether another round is immediately needed
/// and whether DHCP produced a lease outcome during this round.
pub struct Round {
    /// Another immediate poll can process queued or budget-limited work.
    pub more: bool,
    /// DHCP lease outcome for this poll round: `Some(Ok(lease))` when a lease
    /// (including smoltcp's initial `Deconfigured`, which the owner deduplicates)
    /// was applied, or `Some(Err(err))` when `configure_eth` failed (the event
    /// is retried every second until superseded or expired, never at expiry).
    pub lease: Option<Result<Lease, NetError>>,
}
#[must_use = "handle any remaining work or tightened timer deadline"]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
/// Outcome of one bounded inline loopback (`lo`) poll pass.
pub struct LoopbackPoll {
    /// Further `lo` frames, full-ring egress, or listener shortfalls remain for
    /// another pass or the polling worker.
    pub more: bool,
    /// This pass armed or moved a timer deadline earlier (e.g. a TCP delayed
    /// ACK), so the polling worker must be kicked to recompute its wait.
    pub earlier_deadline: bool,
    /// Number of `lo` ingress frames popped and processed (`0..=RX_BUDGET`).
    pub popped: usize,
    /// Number of frames queued in `lo` right after `poll_egress` (before
    /// ingress popped `popped` frames).
    pub queued_after_egress: usize,
}

pub fn canonical(addr: IpAddress) -> IpAddress {
    match addr {
        IpAddress::Ipv6(v6) => v6.to_ipv4_mapped().map(IpAddress::Ipv4).unwrap_or(addr),
        _ => addr,
    }
}
pub(crate) trait IpFamily {
    fn is_ipv4(&self) -> bool;
    fn is_ipv6(&self) -> bool;
}
impl IpFamily for IpAddress {
    fn is_ipv4(&self) -> bool {
        matches!(self, Self::Ipv4(_))
    }
    fn is_ipv6(&self) -> bool {
        matches!(self, Self::Ipv6(_))
    }
}
pub fn loopback(addr: IpAddress) -> bool {
    match canonical(addr) {
        IpAddress::Ipv4(v4) => v4.octets()[0] == 127,
        IpAddress::Ipv6(v6) => v6 == Ipv6Address::LOCALHOST,
    }
}
pub(crate) fn reported(mut ep: IpEndpoint, v6: bool) -> IpEndpoint {
    if v6 && let IpAddress::Ipv4(v4) = ep.addr {
        ep.addr = IpAddress::Ipv6(v4.to_ipv6_mapped());
    }
    ep
}

pub(crate) fn family_ok(v6: bool, only: bool, addr: IpAddress) -> bool {
    if canonical(addr).is_ipv4() { !only } else { v6 }
}
pub(crate) fn loopback_addr(v6: bool) -> IpAddress {
    if v6 { IpAddress::Ipv6(Ipv6Address::LOCALHOST) } else { IpAddress::v4(127, 0, 0, 1) }
}

/// Selects the worker deadline from this round's device state. Unusable or
/// full Ethernet uses the deadline with past-due Ethernet egress filtered
/// out; that deadline still includes loopback and transport timers.
pub fn worker_deadline(usable: bool, full: bool, normal: Option<Instant>, blocked: Option<Instant>) -> Option<Instant> {
    if !usable || full { blocked } else { normal }
}

/// Linux TCP diagnostic state numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpiState {
    Established = 1,
    SynSent = 2,
    SynReceived = 3,
    FinWait1 = 4,
    FinWait2 = 5,
    TimeWait = 6,
    #[default]
    Closed = 7,
    CloseWait = 8,
    LastAck = 9,
    Listen = 10,
    Closing = 11,
}
impl From<smoltcp::socket::tcp::State> for TcpiState {
    fn from(state: smoltcp::socket::tcp::State) -> Self {
        use smoltcp::socket::tcp::State;
        match state {
            State::Established => Self::Established,
            State::SynSent => Self::SynSent,
            State::SynReceived => Self::SynReceived,
            State::FinWait1 => Self::FinWait1,
            State::FinWait2 => Self::FinWait2,
            State::CloseWait => Self::CloseWait,
            State::LastAck => Self::LastAck,
            State::Listen => Self::Listen,
            State::Closing => Self::Closing,
            // TIME-WAIT is reported as closed after Linux tcp_done().
            State::TimeWait | State::Closed => Self::Closed,
        }
    }
}
/// Supported TCP diagnostics, independent of the Linux wire layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpInfo {
    pub state: TcpiState,
    pub rto_us: u32,
    pub snd_mss: u32,
    pub pmtu: u32,
    pub snd_cwnd: u32,
    pub rcv_space: u32,
    pub unacked: u32,
    pub sacked: u32,
}

/// Reported TCP congestion selection. Reno and Cubic are compatibility names
/// only: this build enables neither smoltcp controller, so transport behaviour
/// remains `NoControl`. Setting `none` restores the default; Reno/Cubic are
/// stored and reported only.
/// All three selections are unrestricted; there is no algorithm module loading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TcpCongestion {
    #[default]
    NoControl,
    Reno,
    Cubic,
}

impl TcpCongestion {
    pub const ALL: [Self; 3] = [Self::NoControl, Self::Reno, Self::Cubic];

    /// Match an exact, case-sensitive name without its wire NUL terminator.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }

    /// Reported name without a NUL terminator.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::NoControl => b"none",
            Self::Reno => b"reno",
            Self::Cubic => b"cubic",
        }
    }
}

const _: () = {
    let mut i = 0;
    while i < TcpCongestion::ALL.len() {
        // Keep ALL in sync: a new variant requires an exhaustive-match arm
        // and its corresponding entry in the list.
        let index = match TcpCongestion::ALL[i] {
            TcpCongestion::NoControl => 0,
            TcpCongestion::Reno => 1,
            TcpCongestion::Cubic => 2,
        };
        assert!(index == i);
        i += 1;
    }
};

#[cfg(test)]
mod congestion_tests {
    use super::*;

    #[test]
    fn tcp_congestion_names_and_default_match_stack_build() {
        use smoltcp::socket::tcp::{CongestionControl, Socket, SocketBuffer};
        let socket = Socket::new(SocketBuffer::new(alloc::vec![0; 64]), SocketBuffer::new(alloc::vec![0; 64]));
        assert_eq!(socket.congestion_control(), CongestionControl::None);
        assert_eq!(TcpCongestion::default(), TcpCongestion::NoControl);
        for (name, selection) in [
            (&b"none"[..], TcpCongestion::NoControl),
            (&b"reno"[..], TcpCongestion::Reno),
            (&b"cubic"[..], TcpCongestion::Cubic),
        ] {
            assert_eq!(TcpCongestion::from_name(name), Some(selection));
            assert_eq!(selection.name(), name);
        }
        for name in [&b""[..], b"invalid_ca_cc", b"Reno", b"renoX", b"reno\0", b"cub", &[0xff]] {
            assert_eq!(TcpCongestion::from_name(name), None);
        }
    }
}
