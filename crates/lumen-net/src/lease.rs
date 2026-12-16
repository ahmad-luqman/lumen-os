//! Address checks shared by the boot parser and DHCP.
use crate::{Ipv4Address, Ipv4Cidr, Lease};

pub fn is_usable_unicast(addr: Ipv4Address) -> bool {
    is_usable_dns(addr) && !addr.is_loopback()
}
pub fn is_usable_dns(addr: Ipv4Address) -> bool {
    !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
}
pub fn is_endpoint(net: Ipv4Cidr, ip: Ipv4Address) -> bool {
    net.prefix_len() != 0
        && is_usable_unicast(ip)
        && net.contains_addr(&ip)
        && (net.prefix_len() >= 31 || (net.network().address() != ip && net.broadcast() != Some(ip)))
}
pub(crate) fn valid_route(addr: Ipv4Cidr, router: Option<Ipv4Address>) -> bool {
    is_endpoint(addr, addr.address()) && router.is_none_or(|r| r != addr.address() && is_endpoint(addr, r))
}
pub fn valid(lease: Lease) -> bool {
    let Lease::Configured { addr, router, dns, server } = lease else { return true };
    valid_route(addr, router) && is_usable_unicast(server) && dns.into_iter().flatten().all(is_usable_dns)
}
