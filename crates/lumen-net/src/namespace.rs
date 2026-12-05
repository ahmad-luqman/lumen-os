//! Namespace routing and Lumen's address-based peer grants (#657).
//!
//! Linux v6.12 `net/core/net_namespace.c` gives each namespace independent
//! interfaces and ports. The optional uplink and its immutable grants are
//! Lumen policy; no Linux syscall installs or widens them.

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
        let width = if matches!(addr, IpAddress::Ipv4(_)) { 32 } else { 128 };
        if bits > width {
            return Err(NetError::Inval);
        }
        Ok(Self(IpCidr::new(addr, bits)))
    }

    pub fn contains(self, addr: IpAddress) -> bool {
        self.0.contains_addr(&canonical(addr))
    }

    fn exact(self) -> bool {
        self.0.prefix_len() == if matches!(self.0.address(), IpAddress::Ipv4(_)) { 32 } else { 128 }
    }
}

/// Transport protocols accepted by one grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    Any,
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

    /// Match a peer after IPv4-mapped normalization. Boot-local addresses
    /// require an exact host rule, even when a broader prefix includes them.
    pub fn allows(&self, peer: IpEndpoint, proto: Protocol, boot_local: bool) -> bool {
        self.peers.iter().any(|rule| {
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
                after.net.0.prefix_len() <= before.net.0.prefix_len()
                    && after.net.contains(before.net.0.address())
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
        if input.is_empty() {
            return Ok(Self::default());
        }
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
            let addr = if addr.starts_with('[') {
                addr.strip_prefix('[').and_then(|a| a.strip_suffix(']')).ok_or(NetError::Inval)?
            } else {
                if addr.contains(':') {
                    return Err(NetError::Inval);
                }
                addr
            };
            let addr = addr.parse::<IpAddress>().map_err(|_| NetError::Inval)?;
            let bits = prefix.map_or_else(
                || Ok(if matches!(addr, IpAddress::Ipv4(_)) { 32 } else { 128 }),
                |p| p.parse::<u8>().map_err(|_| NetError::Inval),
            )?;
            let (first, last) = port.split_once('-').unwrap_or((port, port));
            let first = first.parse::<u16>().map_err(|_| NetError::Inval)?;
            let last = last.parse::<u16>().map_err(|_| NetError::Inval)?;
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

/// Loopback traffic stays within the socket's creation namespace.
pub fn is_loopback(addr: IpAddress) -> bool {
    loopback(addr)
}
