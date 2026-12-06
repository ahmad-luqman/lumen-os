//! Namespace routing and Lumen's address-based peer grants (#657).
//!
//! Linux v6.12 `net/core/net_namespace.c` gives each namespace independent
//! interfaces and ports. The optional uplink grants, replaced only by a kernel
//! superset grant, are Lumen policy; no Linux syscall installs or widens them.

use alloc::vec::Vec;
use core::ops::RangeInclusive;
use core::str::FromStr;

use crate::{IpAddress, IpCidr, IpEndpoint, NetError, canonical, loopback};

/// A canonical address prefix; mapped IPv6 prefixes normalize to IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPrefix(IpCidr);

impl IpPrefix {
    pub fn new(addr: IpAddress, bits: u8) -> Result<Self, NetError> {
        let (addr, bits) = match addr {
            IpAddress::Ipv6(v6) if v6.to_ipv4_mapped().is_some() => {
                (canonical(addr), bits.checked_sub(96).ok_or(NetError::Inval)?)
            }
            _ => (addr, bits),
        };
        let width = max_prefix(addr);
        if bits > width {
            return Err(NetError::Inval);
        }
        let addr = match addr {
            IpAddress::Ipv4(a) => {
                IpAddress::Ipv4((u32::from(a) & u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0)).into())
            }
            IpAddress::Ipv6(a) => {
                IpAddress::Ipv6((u128::from(a) & u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0)).into())
            }
        };
        Ok(Self(IpCidr::new(addr, bits)))
    }

    pub fn contains(self, addr: IpAddress) -> bool {
        self.0.contains_addr(&canonical(addr))
    }

    fn covers(self, other: Self) -> bool {
        self.0.prefix_len() <= other.0.prefix_len() && self.contains(other.0.address())
    }

    fn exact(self) -> bool {
        self.0.prefix_len() == max_prefix(self.0.address())
    }
}

/// Transport protocols accepted by one grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    Any,
}

impl Protocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Any => "any",
        }
    }
}

/// One inclusive address, port and protocol grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub net: IpPrefix,
    pub ports: RangeInclusive<u16>,
    pub proto: Protocol,
}

/// An immutable peer allowlist. Empty policies deny every external peer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetPolicy {
    peers: Vec<Peer>,
}

impl NetPolicy {
    pub fn new(peers: Vec<Peer>) -> Result<Self, NetError> {
        if peers.iter().any(|p| p.ports.is_empty()) {
            return Err(NetError::Inval);
        }
        Ok(Self { peers })
    }

    /// Return a new policy containing every existing grant plus `peer`.
    pub fn with(&self, peer: Peer) -> Result<Self, NetError> {
        if peer.ports.is_empty() {
            return Err(NetError::Inval);
        }
        let mut peers = Vec::new();
        peers.try_reserve(self.peers.len() + 1).map_err(|_| NetError::NoMem)?;
        peers.extend(self.peers.iter().cloned());
        peers.push(peer);
        Ok(Self { peers })
    }

    /// Match a peer after IPv4-mapped normalization. Boot-local addresses
    /// require an exact host rule, even when a broader prefix includes them.
    pub fn allows(&self, peer: IpEndpoint, proto: Protocol, boot_local: bool) -> bool {
        proto != Protocol::Any
            && self.peers.iter().any(|rule| {
                (!boot_local || rule.net.exact())
                    && rule.net.contains(peer.addr)
                    && rule.ports.contains(&peer.port)
                    && (rule.proto == Protocol::Any || rule.proto == proto)
            })
    }

    /// Conservative superset proof: every old grant must fit within a new
    /// grant. Refusing a union of narrower grants cannot widen authority.
    pub fn is_superset_of(&self, old: &Self) -> bool {
        old.peers.iter().all(|before| {
            self.peers.iter().any(|after| {
                after.net.covers(before.net)
                    // An exact boot-local grant must remain exact.
                    && (!before.net.exact() || after.net.exact())
                    && after.ports.start() <= before.ports.start()
                    && after.ports.end() >= before.ports.end()
                    && (after.proto == Protocol::Any || after.proto == before.proto)
            })
        })
    }
}

impl FromStr for NetPolicy {
    type Err = NetError;

    /// Parse comma-separated `IP[/prefix]:port[-port][/tcp|udp|any]` grants.
    /// IPv6 addresses use brackets, for example `[::1]/128:80/tcp`.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let mut peers = Vec::new();
        for item in input.split(',') {
            let (addr, port_proto) = item.rsplit_once(':').ok_or(NetError::Inval)?;
            let (port, proto) = match port_proto.split_once('/') {
                Some((port, "tcp")) => (port, Protocol::Tcp),
                Some((port, "udp")) => (port, Protocol::Udp),
                Some((port, "any")) => (port, Protocol::Any),
                Some(_) => return Err(NetError::Inval),
                None => (port_proto, Protocol::Any),
            };
            let (addr, prefix) = addr.split_once('/').map_or((addr, None), |(a, p)| (a, Some(p)));
            let addr = match addr.strip_prefix('[') {
                Some(addr) => addr.strip_suffix(']').ok_or(NetError::Inval)?,
                None if addr.contains(':') => return Err(NetError::Inval),
                None => addr,
            };
            let addr = addr.parse::<IpAddress>().map_err(|_| NetError::Inval)?;
            let bits = prefix.map_or_else(|| Ok(max_prefix(addr)), decimal::<u8>)?;
            let (first, last) = port.split_once('-').unwrap_or((port, port));
            let first = decimal::<u16>(first)?;
            let last = decimal::<u16>(last)?;
            peers.try_reserve(1).map_err(|_| NetError::NoMem)?;
            peers.push(Peer { net: IpPrefix::new(addr, bits)?, ports: first..=last, proto });
        }
        Self::new(peers)
    }
}

/// The stack selected by the first bind, connect or send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackChoice {
    Own,
    Uplink,
}

/// An unselected socket can choose once. Policy checks precede this decision;
/// changing from local to external traffic or back returns ENETUNREACH.
pub fn choose_stack(
    selected: Option<StackChoice>,
    boot_namespace: bool,
    has_uplink: bool,
    addr: Option<IpAddress>,
) -> Result<StackChoice, NetError> {
    let local = addr.is_none_or(|a| canonical(a).is_unspecified() || loopback(a));
    let wanted = if boot_namespace || local {
        StackChoice::Own
    } else if has_uplink {
        StackChoice::Uplink
    } else {
        return Err(NetError::NetUnreach);
    };
    if selected.is_some_and(|previous| previous != wanted) {
        return Err(NetError::NetUnreach);
    }
    Ok(wanted)
}

fn max_prefix(addr: IpAddress) -> u8 {
    if matches!(addr, IpAddress::Ipv4(_)) { 32 } else { 128 }
}

fn decimal<T: FromStr>(value: &str) -> Result<T, NetError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetError::Inval);
    }
    value.parse().map_err(|_| NetError::Inval)
}
