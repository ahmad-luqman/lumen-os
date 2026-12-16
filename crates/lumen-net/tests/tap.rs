mod support;
use lumen_net::*;
use smoltcp::wire::{Ipv4Packet, UdpPacket};
#[path = "support/counting.rs"]
mod counting;
use counting::counted;
use std::sync::atomic::Ordering;
use support::*;

fn ip(n: u8) -> Ipv4Address {
    Ipv4Address::new(10, 0, 2, n)
}
fn ep(n: u8) -> IpEndpoint {
    IpEndpoint::new(ip(n).into(), 7000)
}
fn cidr(n: u8, prefix: u8) -> Ipv4Cidr {
    Ipv4Cidr::new(ip(n), prefix)
}
fn fixed(n: u8) -> EthConfig {
    EthConfig::Static { addr: cidr(n, 24), router: None }
}
fn dhcp() -> (Stack<Wire>, Wire) {
    let (dev, peer) = Wire::pair();
    let mut s = stack();
    s.attach_eth(dev, EthConfig::Dhcp, at(0), 745).unwrap();
    (s, peer)
}

#[derive(Clone, Copy)]
struct Ack {
    source: Ipv4Address,
    host: u8,
    prefix: u8,
    router: Option<Ipv4Address>,
    lease: Option<u32>,
    immediate: bool,
    dns: &'static [Ipv4Address],
}
const GOOD: Ack = Ack {
    source: Ipv4Address::new(10, 0, 2, 2),
    host: 15,
    prefix: 24,
    router: Some(Ipv4Address::new(10, 0, 2, 2)),
    lease: Some(60),
    immediate: false,
    dns: &[],
};
fn reply(peer: &mut Wire, xid: u32, kind: u8, a: Ack) {
    let mut packet = vec![0; 240];
    packet[..3].copy_from_slice(&[2, 1, 6]);
    packet[4..8].copy_from_slice(&xid.to_be_bytes());
    packet[16..20].copy_from_slice(&ip(a.host).octets());
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    packet[236..].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend([53, 1, kind, 54, 4, 10, 0, 2, 2, 1, 4]);
    packet.extend((u32::MAX << (32 - a.prefix)).to_be_bytes());
    if let Some(r) = a.router {
        packet.extend([3, 4]);
        packet.extend(r.octets());
    }
    if !a.dns.is_empty() {
        packet.extend([6, (a.dns.len() * 4) as u8]);
        for d in a.dns {
            packet.extend(d.octets());
        }
    }
    if a.immediate {
        packet.extend([58, 4, 0, 0, 0, 0]);
    }
    if let Some(duration) = a.lease {
        packet.extend([51, 4]);
        packet.extend(duration.to_be_bytes());
        packet.push(255);
    }
    let len = 42 + packet.len();
    peer.transmit(len, |frame| {
        frame[..6].fill(255);
        frame[6..14].copy_from_slice(&[2, 0, 0, 0, 0, 2, 8, 0]);
        let mut ip = Ipv4Packet::new_unchecked(&mut frame[14..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len((len - 14) as u16);
        ip.set_next_header(smoltcp::wire::IpProtocol::Udp);
        ip.set_src_addr(a.source);
        ip.set_dst_addr(Ipv4Address::BROADCAST);
        ip.set_hop_limit(64);
        ip.fill_checksum();
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_len((len - 34) as u16);
        udp.set_src_port(67);
        udp.set_dst_port(68);
        udp.payload_mut().copy_from_slice(&packet);
        udp.fill_checksum(&a.source.into(), &Ipv4Address::BROADCAST.into());
    })
    .unwrap();
}
fn outgoing(peer: &mut Wire, kind: u8) -> u32 {
    let mut frame = [0; ETH_FRAME_MAX];
    let n = peer.receive(&mut frame).expect("DHCP frame");
    assert!(n > 284);
    assert_eq!(&frame[6..12], &[2, 0, 0, 0, 0, 1]);
    assert_eq!(&frame[282..285], &[53, 1, kind]);
    u32::from_be_bytes(frame[46..50].try_into().unwrap())
}
fn offer(s: &mut Stack<Wire>, peer: &mut Wire, t: i64, a: Ack) -> u32 {
    let _ = s.poll_round(at(t));
    let x = outgoing(peer, 1);
    reply(peer, x, 2, a);
    let _ = s.poll_round(at(t + 1));
    assert_eq!(outgoing(peer, 3), x);
    x
}
fn acquire(s: &mut Stack<Wire>, peer: &mut Wire, t: i64, a: Ack) -> u32 {
    let x = offer(s, peer, t, a);
    reply(peer, x, 5, a);
    assert!(matches!(s.poll_round(at(t + 2)).lease, Some(Ok(Lease::Configured { .. }))));
    x
}
fn empty(peer: &mut Wire) {
    assert_eq!(peer.receive(&mut [0; ETH_FRAME_MAX]), None);
}
#[test]
fn tap_dhcp_before_egress() {
    for resume in [false, true] {
        let (mut s, mut peer) = dhcp();
        if resume {
            s.pause_eth(at(0));
            s.resume_eth(EthConfig::Dhcp, at(1), 888).unwrap();
        }
        let bad = Ack { source: Ipv4Address::UNSPECIFIED, immediate: true, ..GOOD };
        let x = offer(&mut s, &mut peer, 2, bad);
        reply(&mut peer, x, 5, Ack { immediate: true, ..GOOD });
        let round = s.poll_round(at(4));
        assert_eq!(round.lease, None);
        assert_eq!(s.bad_leases(), 1);
        empty(&mut peer);
        let x = acquire(&mut s, &mut peer, 5, GOOD);
        reply(&mut peer, x, 5, Ack { immediate: true, router: Some(ip(15)), ..GOOD });
        assert_eq!(s.poll_round(at(8)).lease, None);
        empty(&mut peer);
        assert_eq!(s.bad_leases(), 2);
        acquire(&mut s, &mut peer, 9, Ack { immediate: true, ..GOOD });
        assert!(peer.receive(&mut [0; ETH_FRAME_MAX]).is_some());
    }
}
#[test]
fn tap_rejects_bad_leases() {
    let (mut s, mut peer) = dhcp();
    for (i, r) in
        [Ipv4Address::UNSPECIFIED, Ipv4Address::new(10, 0, 3, 1), ip(15), ip(0), ip(255)].into_iter().enumerate()
    {
        let t = i as i64 * 4;
        let x = offer(&mut s, &mut peer, t, GOOD);
        reply(&mut peer, x, 5, Ack { router: Some(r), ..GOOD });
        assert_eq!(s.poll_round(at(t + 2)).lease, None);
        assert_eq!(s.bad_leases(), 1 + i as u64);
        assert!(s.interface_addresses(IfaceId::Eth0).is_empty());
        assert_eq!(s.eth_default_router(), None);
        empty(&mut peer);
    }
    for (addr, server, dns) in [
        (cidr(0, 24), ip(2), ip(3)),
        (cidr(15, 0), ip(2), ip(3)),
        (cidr(15, 24), Ipv4Address::LOCALHOST, ip(3)),
        (cidr(15, 24), ip(2), Ipv4Address::BROADCAST),
    ] {
        assert!(!lease::valid(Lease::Configured { addr, router: None, server, dns: [Some(dns), None, None] }));
    }
    for slot in 0..3 {
        let mut dns = [Some(ip(3)); 3];
        dns[slot] = Some(Ipv4Address::BROADCAST);
        assert!(!lease::valid(Lease::Configured { addr: cidr(15, 24), router: None, server: ip(2), dns }));
    }
    acquire(&mut s, &mut peer, 21, Ack { router: None, ..GOOD });
    assert_eq!(s.eth_default_router(), None);
}
fn connected(s: &mut Stack<Wire>, peer: Wire, t: &mut i64) -> (Stack<Wire>, SockId, SockId) {
    let mut other = stack();
    other.attach_eth(peer, fixed(10), at(*t), 19).unwrap();
    let b = budget();
    let l = listener(&mut other, b, None, false, false, 7000, 0);
    let c = connect(s, b, ep(10), *t);
    wire_steps(s, &mut other, t, 12);
    let child = other.accept(l).unwrap().0;
    (other, c, child)
}
fn exchange(s: &mut Stack<Wire>, other: &mut Stack<Wire>, c: SockId, child: SockId, t: &mut i64) {
    assert_eq!(s.send(c, b"live", None, Preps::None, at(*t)), Ok(4));
    wire_steps(s, other, t, 16);
    *t += 1100;
    wire_steps(s, other, t, 16);
    let mut buf = [0; 4];
    assert_eq!(other.recv(child, &mut buf, false).unwrap().copied, 4);
    assert_eq!(&buf, b"live");
}
#[test]
fn tap_prefix_renewal() {
    let (mut s, mut peer) = dhcp();
    let a = Ack { router: None, ..GOOD };
    let x = acquire(&mut s, &mut peer, 0, a);
    let mut t = 4;
    let (mut other, c, child) = connected(&mut s, peer, &mut t);
    exchange(&mut s, &mut other, c, child, &mut t);
    let u = bind_udp(&mut s, budget(), None, 5555, false);
    assert_eq!(s.send(u, b"before", Some(ep(200)), Preps::None, at(t)), Ok(6));
    reply(other.device_mut().unwrap(), x, 5, Ack { prefix: 25, ..a });
    let _ = s.poll_round(at(t));
    assert_eq!(s.interface_addresses(IfaceId::Eth0), &[IpCidr::Ipv4(cidr(15, 25))]);
    // The previously queued off-link datagram cannot keep an immediate
    // egress deadline or generate stale ARP probes after the prefix change.
    assert_eq!(s.socket_drops(), 1);
    assert_eq!(s.send(u, b"after", Some(ep(200)), Preps::None, at(t)), Err(NetError::NetUnreach));
    exchange(&mut s, &mut other, c, child, &mut t);
}
#[test]
fn tap_link_cycle_preserves_sockets() {
    let mut tap = Stack::try_new(Loopback::try_new(65535, 16).unwrap(), at(0), 12).unwrap();
    tap.attach_eth(tun::Tap::new(tun::Mac::new([2; 6]).unwrap()).unwrap(), EthConfig::Dhcp, at(0), 13).unwrap();
    let _ = tap.poll_round(at(0));
    assert_eq!(tap.device().unwrap().depths(), (0, 1));
    let mac = [2, 3, 4, 5, 6, 7];
    tap.device_mut().unwrap().link(Some(tun::Mac::new(mac).unwrap()));
    tap.pause_eth(at(1));
    tap.resume_eth(EthConfig::Dhcp, at(2), 14).unwrap();
    let _ = tap.poll_round(at(2));
    let mut packet = [0; ETH_FRAME_MAX];
    assert!(tap.device_mut().unwrap().read(&mut packet).unwrap() > 284);
    assert_eq!(&packet[6..12], &mac);
    assert_eq!(&packet[70..76], &mac);
    assert_eq!(&packet[282..285], &[53, 1, 1]);
    assert_eq!(tap.device().unwrap().counters.tx_drops, 1);

    for config in [EthConfig::Dhcp, fixed(15)] {
        let (dev, mut peer) = Wire::pair();
        let mut s = stack();
        s.attach_eth(dev, config, at(0), 21).unwrap();
        let old = if config == EthConfig::Dhcp { acquire(&mut s, &mut peer, 0, GOOD) } else { 0 };
        let mut t = 5;
        let (mut other, c, child) = connected(&mut s, peer, &mut t);
        assert_eq!(s.send(c, b"live", None, Preps::None, at(t)), Ok(4));
        s.pause_eth(at(t));
        let b = budget();
        let l = listener(&mut s, b, Some(addr(false)), false, false, 9000, 0);
        let _local = connect(&mut s, b, IpEndpoint::new(addr(false), 9000), t);
        steps(&mut s, &mut t, 12);
        assert!(s.accept(l).is_ok());
        s.resume_eth(config, at(t), 45).unwrap();
        if config == EthConfig::Dhcp {
            let peer = other.device_mut().unwrap();
            let _ = s.poll_round(at(t));
            let new = outgoing(peer, 1);
            assert_ne!(new, old);
            assert!(s.poll_at(at(t)).unwrap() > at(t));
            reply(peer, old, 2, GOOD);
            let _ = s.poll_round(at(t + 1));
            empty(peer);
            reply(peer, new, 2, GOOD);
            let _ = s.poll_round(at(t + 2));
            assert_eq!(outgoing(peer, 3), new);
            reply(peer, new, 5, GOOD);
            t += 3;
        }
        wire_steps(&mut s, &mut other, &mut t, 20);
        let mut buf = [0; 4];
        assert_eq!(other.recv(child, &mut buf, false).unwrap().copied, 4);
        assert_eq!(&buf, b"live");
        exchange(&mut s, &mut other, c, child, &mut t);
    }
}
#[test]
fn tap_rejected_renewal_preserves_fin_wait2_reset() {
    let (mut s, mut peer) = dhcp();
    let x = acquire(&mut s, &mut peer, 0, GOOD);
    let mut t = 4;
    let (mut other, c, child) = connected(&mut s, peer, &mut t);
    s.set_opt(c, NetOpt::Linger2(3), at(t)).unwrap();
    s.shutdown(c, Shut::Wr, at(t)).unwrap();
    wire_steps(&mut s, &mut other, &mut t, 20);
    assert_eq!(s.tcp_info(c).unwrap().state, TcpiState::FinWait2);
    assert_eq!(other.tcp_info(child).unwrap().state, TcpiState::CloseWait);
    s.close(c, false, at(t));

    t += 3000;
    reply(other.device_mut().unwrap(), x, 5, Ack { router: Some(ip(GOOD.host)), ..GOOD });
    let round = s.poll_round(at(t));
    assert_eq!(s.bad_leases(), 1);
    assert_eq!(s.lease_expiry(), Some(at(60002)));
    assert!(round.more);
    empty(other.device_mut().unwrap());
    t += 1;
    wire_steps(&mut s, &mut other, &mut t, 1);
    assert_eq!(other.take_error(child), Some(NetError::Pipe));
    assert_eq!(s.socket_count(), 0);
}
#[test]
fn tap_pause_clears_fin_wait2_reap_deferral() {
    let (mut s, mut peer) = dhcp();
    let old = acquire(&mut s, &mut peer, 0, GOOD);
    let mut t = 4;
    let (mut other, c, child) = connected(&mut s, peer, &mut t);
    s.set_opt(c, NetOpt::Linger2(3), at(t)).unwrap();
    s.shutdown(c, Shut::Wr, at(t)).unwrap();
    wire_steps(&mut s, &mut other, &mut t, 20);
    assert_eq!(s.tcp_info(c).unwrap().state, TcpiState::FinWait2);
    assert_eq!(other.tcp_info(child).unwrap().state, TcpiState::CloseWait);
    s.close(c, false, at(t));

    t += 3000 - 10;
    let peer = other.device_mut().unwrap();
    let bad = Ack { router: Some(ip(GOOD.host)), ..GOOD };
    reply(peer, old, 5, bad);
    assert!(s.poll_round(at(t)).more);
    assert_eq!(s.bad_leases(), 1);
    s.pause_eth(at(t));
    s.resume_eth(EthConfig::Dhcp, at(t), 888).unwrap();

    // Predict the fresh DISCOVER without polling s before the orphan expires.
    let (mut probe, mut wire) = dhcp();
    probe.pause_eth(at(t));
    probe.resume_eth(EthConfig::Dhcp, at(t), 888).unwrap();
    t += 10;
    let _ = probe.poll_round(at(t));
    let new = outgoing(&mut wire, 1);
    assert_ne!(new, old);
    reply(peer, new, 2, GOOD);
    reply(peer, new, 5, GOOD);
    reply(peer, new, 5, bad);
    assert!(s.poll_round(at(t)).more);
    assert_eq!(outgoing(peer, 1), new);
    assert_eq!(s.lease_expiry(), Some(at(t + 60000)));
    assert_eq!(s.bad_leases(), 2);

    // Resume cleared the neighbor cache. Let the peer resolve us before RST egress.
    other.pause_eth(at(t));
    other.resume_eth(fixed(10), at(t), 19).unwrap();
    let u = bind_udp(&mut other, budget(), None, 5555, false);
    other.send(u, b"arp", Some(ep(GOOD.host)), Preps::None, at(t)).unwrap();
    let _ = other.poll_round(at(t));
    t += 1;
    wire_steps(&mut s, &mut other, &mut t, 1);
    assert_eq!(other.take_error(child), Some(NetError::Pipe));
    assert_eq!(s.socket_count(), 0);
}
#[test]
fn tap_repeated_rejected_renewals_reap_fin_wait2() {
    let (mut s, mut peer) = dhcp();
    let x = acquire(&mut s, &mut peer, 0, GOOD);
    let mut t = 4;
    let (mut other, c, _) = connected(&mut s, peer, &mut t);
    s.set_opt(c, NetOpt::Linger2(3), at(t)).unwrap();
    s.shutdown(c, Shut::Wr, at(t)).unwrap();
    wire_steps(&mut s, &mut other, &mut t, 20);
    assert_eq!(s.tcp_info(c).unwrap().state, TcpiState::FinWait2);
    s.close(c, false, at(t));

    t += 3000;
    let peer = other.device_mut().unwrap();
    for rejected in 1..=2 {
        // Recovery keeps the transaction ID until a DISCOVER can leave.
        reply(peer, x, 2, GOOD);
        reply(peer, x, 5, GOOD);
        reply(peer, x, 5, Ack { router: Some(ip(GOOD.host)), ..GOOD });
        assert!(s.poll_round(at(t)).more);
        assert_eq!(s.lease_expiry(), Some(at(t + 60000)));
        assert_eq!(s.bad_leases(), rejected);
        empty(peer);
        t += 1;
    }
    assert_eq!(s.socket_count(), 0);
}
#[test]
fn tap_bad_renewal_expiry() {
    for mode in 0..4 {
        let (mut s, mut peer) = dhcp();
        let x = acquire(&mut s, &mut peer, 0, GOOD);
        assert_eq!(s.lease_expiry(), Some(at(60002)));
        if mode <= 1 {
            reply(&mut peer, x, 5, Ack { lease: Some(900), router: Some(Ipv4Address::new(10, 0, 3, 1)), ..GOOD });
            let _ = s.poll_round(at(10));
            assert_eq!(s.bad_leases(), 1);
            assert_eq!(s.lease_expiry(), Some(at(60002)));
        }
        if mode == 1 {
            acquire(&mut s, &mut peer, 100, Ack { lease: Some(900), ..GOOD });
        }
        if mode >= 2 {
            reply(&mut peer, x, 5, Ack { lease: if mode == 3 { None } else { Some(60) }, ..GOOD });
            let _ = s.poll_round(at(102));
        }
        let expected = [60002, 900102, 60102, 120102][mode];
        assert_eq!(s.lease_expiry(), Some(at(expected)));
        let mut t = 110;
        let (mut other, c, _child) = connected(&mut s, peer, &mut t);
        let u = bind_udp(&mut s, budget(), None, 0, false);
        s.device().unwrap().control.block.store(true, Ordering::Relaxed);
        s.send(u, b"queued", Some(ep(10)), Preps::None, at(t)).unwrap();
        let _ = s.poll_round(at(60001));
        assert_eq!(s.eth_default_router(), Some(ip(2)));
        assert!(s.local(ip(15).into()));
        if mode == 0 {
            assert_eq!(s.poll_at_while_eth_blocked(at(60001)), Some(at(expected)));
        }
        let round = s.poll_round(at(60002));
        if mode == 0 {
            assert_eq!(round.lease, Some(Ok(Lease::Deconfigured)));
            assert_eq!(s.eth_default_router(), None);
            assert_eq!(s.take_error(c), Some(NetError::ConnReset));
            assert_eq!(s.socket_drops(), 1);
            assert_eq!(s.poll_round(at(60003)).lease, None);
        } else {
            assert_eq!(round.lease, None);
            assert!(s.local(ip(15).into()));
            assert_eq!(s.take_error(c), None);
        }
        empty(other.device_mut().unwrap());
    }
}
#[test]
fn tap_address_withdrawal() {
    for replacement in [false, true] {
        let (mut s, mut peer) = dhcp();
        let x = acquire(&mut s, &mut peer, 0, GOOD);
        let b = budget();
        let mut t = 5;
        let (mut other, c, child) = connected(&mut s, peer, &mut t);
        let listener = listener(&mut s, b, None, false, false, 7676, 0);
        let pinned = bind_udp(&mut s, b, Some(ip(15).into()), 8001, false);
        let live = bind_udp(&mut s, b, None, 8002, false);
        let closed = bind_udp(&mut s, b, None, 8003, false);
        let implicit = s.open(Family::V4, Proto::Udp).unwrap();
        s.connect(implicit, ep(10), Some(ConnectPrep::Udp(udp(b))), at(t)).unwrap();
        let tx = bind_udp(&mut other, b, None, 7001, false);
        other.send(tx, b"queued", Some(IpEndpoint::new(ip(15).into(), 8002)), Preps::None, at(t)).unwrap();
        other.send(child, b"unread", None, Preps::None, at(t)).unwrap();
        wire_steps(&mut other, &mut s, &mut t, 12);
        for id in [live, closed] {
            for payload in [&[][..], &[], b"stale"] {
                s.send(id, payload, Some(ep(10)), Preps::None, at(t)).unwrap();
            }
        }
        s.close(closed, false, at(t));
        if replacement {
            reply(other.device_mut().unwrap(), x, 5, Ack { host: 16, ..GOOD });
        } else {
            t = 60002;
        }
        assert_eq!(
            counted(|| {
                let _ = s.poll_round(at(t));
            }),
            0
        );
        assert_eq!(s.socket_drops(), 6);
        let mut buf = [0; 6];
        assert_eq!(s.recv(live, &mut buf, false).unwrap().copied, 6);
        assert_eq!(&buf, b"queued");
        assert_eq!(s.recv(c, &mut buf, false).unwrap().copied, 6);
        assert_eq!(&buf, b"unread");
        assert_eq!(s.recv(c, &mut buf, false), Err(NetError::ConnReset));
        assert_eq!(s.send(pinned, b"x", Some(ep(10)), Preps::None, at(t)), Err(NetError::AddrNotAvail));
        if !replacement {
            let peer = other.device_mut().unwrap();
            let xid = outgoing(peer, 1);
            reply(peer, xid, 2, Ack { host: 16, ..GOOD });
            let _ = s.poll_round(at(t + 1));
            assert_eq!(outgoing(peer, 3), xid);
            reply(peer, xid, 5, Ack { host: 16, ..GOOD });
            t += 2;
            let _ = s.poll_round(at(t));
        }
        assert!(s.listener_sizes(listener).is_some());
        empty(other.device_mut().unwrap());
        for id in [live, implicit] {
            s.send(id, b"new", Some(IpEndpoint::new(ip(10).into(), 7001)), Preps::None, at(t)).unwrap();
            wire_steps(&mut s, &mut other, &mut t, 12);
            t += 1100;
            wire_steps(&mut s, &mut other, &mut t, 12);
            let got = other.recv(tx, &mut buf, false).unwrap();
            assert_eq!(got.from.unwrap().addr, ip(16).into());
            assert_eq!(&buf[..got.copied], b"new");
        }
        let _new = connect(&mut other, b, IpEndpoint::new(ip(16).into(), 7676), t);
        wire_steps(&mut other, &mut s, &mut t, 16);
        assert!(s.accept(listener).is_ok());
    }
}
#[test]
fn tap_detached_cleanup() {
    for resume in [false, true] {
        let (mut s, mut peer) = dhcp();
        acquire(&mut s, &mut peer, 0, GOOD);
        let mut t = 5;
        let (mut other, c, _child) = connected(&mut s, peer, &mut t);
        let b = budget();
        let l = listener(&mut s, b, None, false, false, 7000, 0);
        let _half = connect(&mut other, budget(), ep(15), t);
        // Deliver the SYN but withhold the final ACK.
        let _ = other.poll_round(at(t));
        let _ = s.poll_round(at(t));
        t += 1;
        let u = bind_udp(&mut s, b, Some(ip(15).into()), 7777, false);
        s.send(u, b"", Some(ep(10)), Preps::None, at(t)).unwrap();
        s.send(u, b"pending", Some(ep(10)), Preps::None, at(t)).unwrap();
        let ping = s.open(Family::V4, Proto::IcmpEcho { raw: false }).unwrap();
        s.connect(ping, ep(10), Some(ConnectPrep::Icmp(prepare_icmp(b).unwrap())), at(t)).unwrap();
        s.send(ping, &[8, 0, 0, 0, 0, 0, 0, 1], None, Preps::None, at(t)).unwrap();
        for id in [ping, u, c] {
            s.close(id, false, at(t));
        }
        let deadline = at(t + 60000);
        assert_eq!(s.socket_count(), 5);
        s.pause_eth(at(t));
        assert_eq!(s.socket_count(), 4);
        if resume {
            s.resume_eth(EthConfig::Dhcp, at(t), 32).unwrap();
        }
        let local = connect(&mut s, b, IpEndpoint::new(addr(false), 7000), t);
        steps(&mut s, &mut t, 12);
        let a = s.accept(l).unwrap().0;
        assert!(s.readiness(local).writable);
        assert!(s.readiness(a).writable);
        let before = b.used();
        if resume {
            s.device().unwrap().control.block.store(true, Ordering::Relaxed);
        }
        let _ = s.poll_round(deadline - Duration::from_millis(1));
        assert_eq!(s.poll_at_while_eth_blocked(deadline - Duration::from_millis(1)), Some(deadline));
        assert_eq!(s.socket_count(), 5);
        assert_eq!(s.socket_drops(), 0);
        let _ = s.poll_round(deadline);
        assert_eq!(s.socket_drops(), 3);
        assert_eq!(s.socket_count(), 2);
        assert!(b.used() < before);
        assert_eq!(b.used(), 16384);
        for port in 8000..8003 {
            bind_udp(&mut s, b, None, port, false);
        }
        assert_eq!(s.socket_count(), 8);
    }
}
#[test]
fn tap_dhcp_slot_limit() {
    let (mut s, mut peer) = dhcp();
    s.pause_eth(at(0));
    s.resume_eth(EthConfig::Dhcp, at(1), 88).unwrap();
    let b = budget();
    let bind = |s: &mut Stack<Wire>| {
        let id = s.open(Family::V4, Proto::Udp).unwrap();
        let mut preps = (0..2).map(|_| prepare_udp(b, BufSizes { rx: 14, tx: 14 }).unwrap());
        s.bind(id, BindReq::default(), Preps::Udp(&mut preps), at(1)).map(|_| id)
    };
    let mut ids: Vec<_> = (1..NET_SOCKETS).map(|_| bind(&mut s).unwrap()).collect();
    assert_eq!(bind(&mut s), Err(NetError::NoBufs));
    acquire(&mut s, &mut peer, 2, GOOD);
    assert_eq!(s.socket_count(), 2 * (NET_SOCKETS - 1));
    s.close(ids.pop().unwrap(), false, at(5));
    bind(&mut s).unwrap();
    assert_eq!(bind(&mut s), Err(NetError::NoBufs));
}

#[test]
fn tap_restart_rejects_previous_transaction() {
    for seed in [888, 745] {
        let (mut s, mut peer) = dhcp();
        let old = acquire(&mut s, &mut peer, 0, GOOD);
        let u = bind_udp(&mut s, budget(), None, 68, false);
        s.set_opt(u, NetOpt::Broadcast(true), at(3)).unwrap();
        s.send(u, &[0; 240], Some(IpEndpoint::new(Ipv4Address::BROADCAST.into(), 67)), Preps::None, at(3)).unwrap();
        let _ = s.poll_round(at(3));
        let mut frame = [0; ETH_FRAME_MAX];
        assert_eq!(peer.receive(&mut frame), Some(282));
        assert_eq!(&frame[34..38], &[0, 68, 0, 67]);
        assert_eq!(&frame[42..282], &[0; 240]);
        s.pause_eth(at(3));
        s.resume_eth(EthConfig::Dhcp, at(4), seed).unwrap();
        reply(&mut peer, old, 2, GOOD);
        reply(&mut peer, old, 5, GOOD);
        assert_eq!(s.poll_round(at(5)).lease, None);
        assert!(s.interface_addresses(IfaceId::Eth0).is_empty());
        let new = outgoing(&mut peer, 1);
        assert_ne!(old, new);
        reply(&mut peer, new, 2, GOOD);
        let _ = s.poll_round(at(6));
        assert_eq!(outgoing(&mut peer, 3), new);
        reply(&mut peer, old, 5, GOOD);
        assert_eq!(s.poll_round(at(7)).lease, None);
        reply(&mut peer, new, 5, GOOD);
        assert!(matches!(s.poll_round(at(8)).lease, Some(Ok(Lease::Configured { .. }))));
    }
}

#[test]
fn tap_restart_preserves_mode() {
    for (config, wrong) in [(fixed(15), EthConfig::Dhcp), (EthConfig::Dhcp, fixed(15))] {
        let (dev, mut peer) = Wire::pair();
        let mut s = stack();
        s.attach_eth(dev, config, at(0), 12).unwrap();
        s.pause_eth(at(1));
        let generation = s.address_generation();
        assert_eq!(s.resume_eth(wrong, at(2), 13), Err(NetError::Inval));
        let _ = s.poll_round(at(3));
        assert_eq!(s.address_generation(), generation);
        assert!(s.interface_addresses(IfaceId::Eth0).is_empty());
        empty(&mut peer);
        s.resume_eth(config, at(4), 14).unwrap();
        if config == EthConfig::Dhcp {
            acquire(&mut s, &mut peer, 5, GOOD);
        } else {
            let _ = s.poll_round(at(5));
            empty(&mut peer);
        }
        assert!(s.local(ip(15).into()));
    }
}

#[test]
fn tap_detached_connect_routes_first() {
    let (mut s, mut peer) = dhcp();
    acquire(&mut s, &mut peer, 0, GOOD);
    let id = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(id, BindReq { addr: Some(ip(15).into()), ..Default::default() }, Preps::None, at(3)).unwrap();
    s.pause_eth(at(4));
    assert_eq!(s.connect(id, ep(10), None, at(5)), Err(NetError::NetUnreach));
}

#[test]
fn tap_broadcast_after_prefix_change() {
    let (mut s, mut peer) = dhcp();
    let xid = acquire(&mut s, &mut peer, 0, GOOD);
    let id = bind_udp(&mut s, budget(), None, 9001, false);
    s.send(id, b"denied", Some(ep(127)), Preps::None, at(3)).unwrap();
    s.set_opt(id, NetOpt::Broadcast(true), at(3)).unwrap();
    s.send(id, b"allowed", Some(ep(127)), Preps::None, at(3)).unwrap();
    reply(&mut peer, xid, 5, Ack { prefix: 25, ..GOOD });
    let _ = s.poll_round(at(4));
    assert_eq!(s.socket_drops(), 1);
    let mut frame = [0; ETH_FRAME_MAX];
    let n = peer.receive(&mut frame).unwrap();
    assert_eq!(&frame[..6], &[255; 6]);
    assert_eq!(&frame[42..n], b"allowed");
    empty(&mut peer);
}

#[test]
fn tap_uplink_prefix_change_delivers_live_and_retired() {
    let (mut s, mut peer) = dhcp();
    let xid = acquire(&mut s, &mut peer, 0, GOOD);
    let mut other = stack();
    other.attach_eth(peer, fixed(10), at(3), 23).unwrap();
    let b = budget();
    let dst = bind_udp(&mut other, b, None, 7000, false);
    let policy = std::sync::Arc::new("10.0.2.0/24:7000/udp".parse::<namespace::NetPolicy>().unwrap());
    for payload in [b"live".as_slice(), b"closed"] {
        let id = s.open(Family::V4, Proto::Udp).unwrap();
        s.restrict_to_eth(id, ep(10).addr).unwrap();
        s.send_authorized(
            id,
            payload,
            Some(ep(10)),
            Preps::Udp(&mut [udp(b)].into_iter()),
            at(3),
            Some(policy.clone()),
        )
        .unwrap();
        if payload == b"closed" {
            s.close(id, false, at(3));
        }
    }
    reply(other.device_mut().unwrap(), xid, 5, Ack { prefix: 25, ..GOOD });
    let mut t = 4;
    wire_steps(&mut s, &mut other, &mut t, 8);
    t += 1100;
    wire_steps(&mut s, &mut other, &mut t, 8);
    assert_eq!(s.interface_addresses(IfaceId::Eth0), &[IpCidr::Ipv4(cidr(15, 25))]);
    assert_eq!(s.socket_drops(), 0);
    let mut packets = Vec::new();
    for _ in 0..2 {
        let mut buf = [0; 8];
        let got = other.recv(dst, &mut buf, false).unwrap();
        assert_eq!(got.from.unwrap().addr, ip(15).into());
        packets.push(buf[..got.copied].to_vec());
    }
    packets.sort();
    assert_eq!(packets, [b"closed".as_slice(), b"live"]);
}

#[test]
fn tap_replacement_discards_icmp() {
    let (mut s, mut peer) = dhcp();
    let xid = acquire(&mut s, &mut peer, 0, GOOD);
    for close in [false, true] {
        let ping = s.open(Family::V4, Proto::IcmpEcho { raw: false }).unwrap();
        s.bind(
            ping,
            BindReq { addr: Some(ip(15).into()), ..Default::default() },
            Preps::Icmp(&mut [prepare_icmp(budget()).unwrap()].into_iter()),
            at(3),
        )
        .unwrap();
        for seq in [1, 2] {
            s.send(ping, &[8, 0, 0, 0, 0, 0, 0, seq], Some(ep(10)), Preps::None, at(3)).unwrap();
        }
        if close {
            s.close(ping, false, at(3));
        }
    }
    reply(&mut peer, xid, 5, Ack { host: 16, ..GOOD });
    assert_eq!(
        counted(|| {
            let _ = s.poll_round(at(4));
        }),
        0
    );
    assert_eq!(s.socket_drops(), 4);
    assert!(s.local(ip(16).into()));
    let _ = s.poll_round(at(5));
    empty(&mut peer);
}

#[test]
fn tap_replacement_flushes_device_tx() {
    let mut s = Stack::try_new(Loopback::try_new(65535, 16).unwrap(), at(0), 12).unwrap();
    s.attach_eth(tun::Tap::new(tun::Mac::new([2; 6]).unwrap()).unwrap(), fixed(15), at(0), 13).unwrap();
    let id = s.open(Family::V4, Proto::Udp).unwrap();
    s.set_opt(id, NetOpt::Broadcast(true), at(1)).unwrap();
    let b = budget();
    s.send(id, b"old", Some(ep(255)), Preps::Udp(&mut [udp(b), udp(b)].into_iter()), at(1)).unwrap();
    let _ = s.poll_round(at(2));
    assert_eq!(s.device().unwrap().depths(), (0, 1));
    s.configure_eth(Some(cidr(16, 24)), None).unwrap();
    let tap = s.device_mut().unwrap();
    assert_eq!(tap.counters.tx_drops, 1);
    assert_eq!(tap.read(&mut [0; ETH_FRAME_MAX]), None);
    assert_eq!(s.socket_drops(), 0);
}

#[test]
fn tap_dhcp_validates_each_frame() {
    let (mut s, mut peer) = dhcp();
    let xid = offer(&mut s, &mut peer, 0, GOOD);
    reply(&mut peer, xid, 5, GOOD);
    reply(&mut peer, xid + 1, 5, Ack { lease: None, router: None, ..GOOD });
    assert!(matches!(s.poll_round(at(2)).lease, Some(Ok(Lease::Configured { .. }))));
    assert_eq!(s.lease_expiry(), Some(at(60002)));
    assert_eq!(s.bad_leases(), 0);
}

#[test]
fn tap_reacquire_different_ip_preserves_unread_tcp() {
    let (mut s, mut peer) = dhcp();
    acquire(&mut s, &mut peer, 0, GOOD);
    let mut t = 4;
    let (mut other, c, child) = connected(&mut s, peer, &mut t);
    other.send(child, b"unread", None, Preps::None, at(t)).unwrap();
    wire_steps(&mut other, &mut s, &mut t, 12);
    s.pause_eth(at(t));
    s.resume_eth(EthConfig::Dhcp, at(t), 73).unwrap();
    acquire(&mut s, other.device_mut().unwrap(), t, Ack { host: 16, ..GOOD });
    let mut buf = [0; 6];
    assert_eq!(s.recv(c, &mut buf, false).unwrap().copied, 6);
    assert_eq!(&buf, b"unread");
    assert_eq!(s.recv(c, &mut buf, false), Err(NetError::ConnReset));
}

#[test]
fn tap_resume_reaps_before_dispatch() {
    let (dev, mut peer) = Wire::pair();
    let mut s = stack();
    s.attach_eth(dev, fixed(15), at(0), 7).unwrap();
    let u = bind_udp(&mut s, budget(), None, 7000, false);
    s.set_opt(u, NetOpt::Broadcast(true), at(0)).unwrap();
    for data in [&[][..], b"pending"] {
        s.send(u, data, Some(ep(255)), Preps::None, at(0)).unwrap();
    }
    s.close(u, false, at(0));
    let ping = s.open(Family::V4, Proto::IcmpEcho { raw: false }).unwrap();
    s.connect(ping, ep(10), Some(ConnectPrep::Icmp(prepare_icmp(budget()).unwrap())), at(0)).unwrap();
    for seq in [1, 2] {
        s.send(ping, &[8, 0, 0, 0, 0, 0, 0, seq], None, Preps::None, at(0)).unwrap();
    }
    s.close(ping, false, at(0));
    s.pause_eth(at(1));
    s.resume_eth(fixed(15), at(60000), 8).unwrap();
    let _ = s.poll_round(at(60000));
    empty(&mut peer);
    assert_eq!(s.socket_drops(), 4);
    assert_eq!(s.socket_count(), 0);
}

#[test]
fn tap_queued_rx_keeps_spec_dst() {
    let (mut s, peer) = dhcp();
    let mut other = stack();
    other.attach_eth(peer, fixed(10), at(0), 18).unwrap();
    acquire(&mut s, other.device_mut().unwrap(), 0, GOOD);
    let rx = bind_udp(&mut s, budget(), None, 7000, false);
    let tx = bind_udp(&mut other, budget(), None, 8000, false);
    other.set_opt(tx, NetOpt::Broadcast(true), at(3)).unwrap();
    for tos in [0xb9, 0x26] {
        other.set_opt(tx, NetOpt::Tos(tos), at(3)).unwrap();
        other.send(tx, &[], Some(ep(255)), Preps::None, at(3)).unwrap();
    }
    wire_steps(&mut other, &mut s, &mut 3, 2);
    let first = s.recv(rx, &mut [], true).unwrap();
    assert_eq!(first.datagram.unwrap().spec_dst, ip(15));
    s.pause_eth(at(6));
    s.resume_eth(EthConfig::Dhcp, at(7), 873).unwrap();
    acquire(&mut s, other.device_mut().unwrap(), 7, Ack { prefix: 25, ..GOOD });
    assert_eq!(s.recv_ticket(rx, first.ticket, &mut [], false).unwrap(), first);
    let second = s.recv(rx, &mut [], false).unwrap().datagram.unwrap();
    assert_eq!((second.spec_dst, second.tos), (ip(15), 0x26));
}

#[test]
fn tap_loopback_connect_ignores_ethernet_drain() {
    let (dev, mut peer) = Wire::pair();
    let mut s = stack();
    s.attach_eth(dev, fixed(15), at(0), 7).unwrap();
    let u = bind_udp(&mut s, budget(), None, 7000, false);
    s.set_opt(u, NetOpt::Broadcast(true), at(0)).unwrap();
    s.send(u, b"x", Some(ep(255)), Preps::None, at(1)).unwrap();
    s.connect(u, IpEndpoint::new(addr(false), 7001), None, at(2)).unwrap();
    s.changed();
    let _ = s.poll_round(at(3));
    assert_eq!(peer.receive(&mut [0; ETH_FRAME_MAX]), Some(43));
    assert!(!s.changed().contains(&u));
}

#[test]
fn tap_rejects_wire_dns_and_zero_duration() {
    const DNS: &[Ipv4Address] = &[Ipv4Address::new(10, 0, 2, 3), Ipv4Address::BROADCAST, Ipv4Address::new(10, 0, 2, 4)];
    for bad in [Ack { lease: Some(0), ..GOOD }, Ack { dns: DNS, ..GOOD }] {
        let (mut s, mut peer) = dhcp();
        let x = offer(&mut s, &mut peer, 0, GOOD);
        reply(&mut peer, x, 5, bad);
        assert_eq!(s.poll_round(at(2)).lease, None);
        assert_eq!(s.bad_leases(), 1);
        assert_eq!(s.lease_expiry(), None);
        empty(&mut peer);
        acquire(&mut s, &mut peer, 3, GOOD);
    }
}

#[test]
fn tap_rediscovery_keeps_unblocked_expiry() {
    let (mut s, mut peer) = dhcp();
    let x = acquire(&mut s, &mut peer, 0, GOOD);
    reply(&mut peer, x, 5, Ack { router: Some(ip(15)), ..GOOD });
    let _ = s.poll_round(at(10));
    assert_eq!(s.bad_leases(), 1);
    let _ = s.poll_round(at(60001));
    outgoing(&mut peer, 1);
    assert_eq!(s.poll_at(at(60001)), Some(at(60002)));
}

#[test]
fn tap_udp_wrap_keeps_payload_ttl_and_tos() {
    let mut s = Stack::try_new(Loopback::try_new(65535, 16).unwrap(), at(0), 12).unwrap();
    s.attach_eth(tun::Tap::new(tun::Mac::new([2; 6]).unwrap()).unwrap(), fixed(15), at(0), 13).unwrap();
    let u = s.open(Family::V4, Proto::Udp).unwrap();
    let b = budget();
    s.bind(u, BindReq::default(), Preps::Udp(&mut [udp(b), udp(b)].into_iter()), at(0)).unwrap();
    s.set_opt(u, NetOpt::Broadcast(true), at(0)).unwrap();
    for _ in 1..tun::SLOTS {
        s.device_mut().unwrap().transmit(14, |f| f.fill(0)).unwrap();
    }
    for n in 1..=4 {
        s.set_opt(u, NetOpt::Ttl(41 + n), at(1)).unwrap();
        s.set_opt(u, NetOpt::Tos(0xb8 + n), at(1)).unwrap();
        s.send(u, &[n; 1200], Some(ep(255)), Preps::None, at(1)).unwrap();
        if n == 3 {
            let _ = s.poll_round(at(1));
        }
    }
    let mut frame = [0; ETH_FRAME_MAX];
    for _ in 1..tun::SLOTS {
        assert_eq!(s.device_mut().unwrap().read(&mut frame), Some(14));
    }
    s.set_opt(u, NetOpt::Ttl(64), at(2)).unwrap();
    s.set_opt(u, NetOpt::Tos(0), at(2)).unwrap();
    let _ = s.poll_round(at(2));
    for n in 1..=4 {
        assert_eq!(s.device_mut().unwrap().read(&mut frame), Some(1242));
        assert_eq!((frame[22], frame[15]), (41 + n, 0xb8 + n));
        assert_eq!(&frame[42..1242], &[n; 1200]);
    }
}

#[test]
fn tap_pause_before_attach_is_inert() {
    let mut s = stack();
    s.pause_eth(at(0));
    assert_eq!(s.address_generation(), 0);
    let (dev, mut peer) = Wire::pair();
    s.attach_eth(dev, EthConfig::Dhcp, at(1), 45).unwrap();
    acquire(&mut s, &mut peer, 2, GOOD);
}

#[test]
fn tap_rejects_active_resume() {
    let (mut s, mut peer) = dhcp();
    acquire(&mut s, &mut peer, 0, GOOD);
    let generation = s.address_generation();
    assert_eq!(s.resume_eth(EthConfig::Dhcp, at(4), 42), Err(NetError::Inval));
    assert_eq!(s.address_generation(), generation);
    assert_eq!(s.lease_expiry(), Some(at(60002)));
    assert!(s.local(ip(15).into()));
}

#[test]
fn tap_rejects_configure_during_pause() {
    let (mut s, mut peer) = dhcp();
    acquire(&mut s, &mut peer, 0, GOOD);
    s.pause_eth(at(3));
    let generation = s.address_generation();
    assert_eq!(s.configure_eth(Some(cidr(15, 24)), None), Err(NetError::Inval));
    assert_eq!(s.address_generation(), generation);
    assert!(!s.local(ip(15).into()));
}

#[test]
fn tap_static_resume_validates_before_mutation() {
    let mut s = stack();
    let (dev, _) = Wire::pair();
    s.attach_eth(dev, fixed(15), at(0), 5).unwrap();
    s.pause_eth(at(1));
    let generation = s.address_generation();
    let bad = EthConfig::Static { addr: cidr(15, 24), router: Some(Ipv4Address::new(10, 0, 3, 1)) };
    assert_eq!(s.resume_eth(bad, at(2), 6), Err(NetError::Inval));
    assert_eq!(s.address_generation(), generation);
    assert_eq!(s.eth_default_router(), None);
    s.resume_eth(fixed(15), at(3), 7).unwrap();
    assert!(s.local(ip(15).into()));
}

#[test]
fn tap_queued_policy_denial_with_current_source() {
    let (mut s, mut peer) = dhcp();
    let x = acquire(&mut s, &mut peer, 0, GOOD);
    let u = bind_udp(&mut s, budget(), None, 7000, false);
    s.set_opt(u, NetOpt::Broadcast(true), at(3)).unwrap();
    // Deliberately bypass the caller's initial grant check to isolate dispatch.
    let policy = std::sync::Arc::new("10.0.2.10:7000/udp".parse().unwrap());
    s.send_authorized(u, b"denied", Some(ep(127)), Preps::None, at(3), Some(policy)).unwrap();
    s.send(u, b"allowed", Some(ep(127)), Preps::None, at(3)).unwrap();
    reply(&mut peer, x, 5, Ack { prefix: 25, ..GOOD });
    let _ = s.poll_round(at(4));
    assert_eq!(s.socket_drops(), 1);
    let mut frame = [0; ETH_FRAME_MAX];
    let n = peer.receive(&mut frame).unwrap();
    assert_eq!(&frame[26..30], &ip(15).octets());
    assert_eq!(&frame[42..n], b"allowed");
    empty(&mut peer);
}
