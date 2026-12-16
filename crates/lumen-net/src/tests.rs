use super::*;
use alloc::boxed::Box;
struct TestDevice {
    frames: usize,
    received: usize,
    ready: bool,
    last: [u8; ETH_FRAME_MAX],
    last_len: usize,
}
impl NetDevice for TestDevice {
    fn info(&self) -> NetInfo {
        NetInfo { mac: [2, 0, 0, 0, 0, 1], mtu: 1200, link_up: true }
    }
    fn tx_ready(&self) -> bool {
        self.ready
    }
    fn receive(&mut self, out: &mut [u8; ETH_FRAME_MAX]) -> Option<usize> {
        if self.frames == 0 {
            return None;
        }
        self.frames -= 1;
        self.received += 1;
        out[..14].fill(0);
        Some(14)
    }
    fn reclaim(&mut self) -> usize {
        0
    }
    fn transmit<R>(&mut self, len: usize, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, TxError> {
        if !self.ready {
            return Err(TxError::Full);
        }
        self.last_len = len;
        Ok(f(&mut self.last[..len]))
    }
}
fn stack() -> Stack<TestDevice> {
    Stack::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 459).unwrap()
}
fn budget() -> &'static Budget {
    Box::leak(Box::new(Budget::new(32 * 1024 * 1024)))
}
fn tcp(b: &'static Budget) -> TcpPrep {
    prepare_tcp(b, BufSizes { rx: 64, tx: 64 }).unwrap()
}
fn eth(s: &mut Stack<TestDevice>, frames: usize) {
    s.attach_eth(
        TestDevice { frames, received: 0, ready: true, last: [0; ETH_FRAME_MAX], last_len: 0 },
        EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24), router: None },
        Instant::ZERO,
        73,
    )
    .unwrap();
}
#[test]
fn ethernet_receive_budget_requests_another_round_for_seventeenth_frame() {
    let mut s = stack();
    eth(&mut s, 17);
    assert!(s.poll_round(Instant::ZERO).more);
    assert_eq!(s.eth.as_ref().unwrap().device.received, 16);
    assert!(!s.poll_round(Instant::ZERO).more);
    assert_eq!(s.eth.as_ref().unwrap().device.received, 17);
}
#[test]
fn socket_generation_wrap_and_live_list_removal() {
    let mut s = stack();
    s.generations[0] = u32::MAX;
    let id = s.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(id.generation, 0);
    assert_eq!(s.live, &[0]);
    s.close(id, false, Instant::ZERO);
    assert!(s.live.is_empty());
    s.changed();
    assert_eq!(s.open(Family::V4, Proto::Tcp).unwrap().generation, 1);
}
#[test]
fn bind_and_pool_installation_roll_back_on_failure() {
    let mut s = stack();
    eth(&mut s, 0);
    let b = budget();
    let id = s.open(Family::V4, Proto::Udp).unwrap();
    let first = prepare_udp(b, BufSizes::default()).unwrap();
    let mut bad = prepare_udp(b, BufSizes::default()).unwrap();
    bad.socket.bind(7777).unwrap();
    assert_eq!(
        s.bind(
            id,
            BindReq { port: 1234, ..BindReq::default() },
            Preps::Udp(&mut [first, bad].into_iter()),
            Instant::ZERO
        ),
        Err(NetError::Inval)
    );
    assert_eq!(s.port_count(), 0);
    assert_eq!(s.socket_count(), 0);
    assert_eq!(b.used(), 0);
    assert!(s.entry(id).unwrap().bound.is_none());
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(l, BindReq { port: 1234, ..BindReq::default() }, Preps::None, Instant::ZERO).unwrap();
    s.ports = PortTable::try_new(1).unwrap();
    s.ports.bind(l, Proto::Tcp, Bound { port: 1234, ..Bound::default() }).unwrap();
    let entries = s.entry_count();
    assert_eq!(s.install_pool(l, IfaceId::Lo, tcp(b), Instant::ZERO), Err(NetError::NoBufs));
    assert_eq!(s.entry_count(), entries);
    assert_eq!(s.socket_count(), 0);
    assert_eq!(s.live.len(), entries);
    assert_eq!(b.used(), 0);
}
#[test]
fn accept_failure_keeps_child_queued() {
    let mut s = stack();
    let b = budget();
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.listen(l, 0, BufSizes { rx: 64, tx: 64 }, &mut [tcp(b)].into_iter(), Instant::ZERO).unwrap();
    let idx = *s.live.last().unwrap();
    let c = s.entries[idx].as_mut().unwrap();
    c.role = Role::Queued(l, 1);
    let id = c.id;
    assert_eq!(s.accept(l), Err(NetError::NotConn));
    assert_eq!(s.entry(id).unwrap().role, Role::Queued(l, 1));
}
#[test]
fn somaxconn_plus_one_clamps_and_refill_reports_capacity_failure() {
    // Linux v6.12 net/socket.c, __sys_listen_socket:1883-1891 uses an unsigned
    // backlog comparison. The public helper also covers negative inputs.
    let mut s = stack();
    let b = budget();
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    let pool: Vec<_> = (0..8).map(|_| tcp(b)).collect();
    s.listen(l, SOMAXCONN + 1, BufSizes { rx: 64, tx: 64 }, &mut pool.into_iter(), Instant::ZERO).unwrap();
    assert_eq!(s.entry(l).unwrap().role, Role::Listener { backlog: SOMAXCONN, sizes: BufSizes { rx: 64, tx: 64 } });
    assert_eq!(s.preps_needed(l, PrepFor::Listen(SOMAXCONN + 1)), 0);
    assert_eq!(clamp_backlog((SOMAXCONN + 1) as i32), SOMAXCONN);
    let child = s.entries[*s.live.last().unwrap()].as_ref().unwrap().id;
    s.remove(child, false, Instant::ZERO);
    s.interfaces[0].as_mut().unwrap().count = NET_SOCKETS;
    let used = b.used();
    assert_eq!(s.refill(l, IfaceId::Lo, tcp(b), Instant::ZERO), Err(NetError::NoBufs));
    assert_eq!(b.used(), used);
}
#[test]
fn configure_eth_reports_route_capacity_error() {
    let mut s = stack();
    eth(&mut s, 0);
    let initial_addr = s.interface_addresses(IfaceId::Eth0)[0];
    s.interfaces[1].as_mut().unwrap().iface.routes_mut().update(|r| {
        for n in [1, 2] {
            r.push(smoltcp::iface::Route {
                cidr: IpCidr::new(IpAddress::v4(192, 0, n, 0), 24),
                via_router: IpAddress::v4(10, 0, 0, 2),
                preferred_until: None,
                expires_at: None,
            })
            .unwrap();
        }
    });
    assert_eq!(
        s.configure_eth(Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 99), 24)), Some(Ipv4Address::new(10, 0, 0, 2))),
        Err(NetError::NoBufs)
    );
    // Route failure must leave the prior address and routes intact.
    assert_eq!(s.interface_addresses(IfaceId::Eth0), &[initial_addr]);
    assert_eq!(s.eth_default_router(), None);

    // Replacing an existing default route updates in place even when the table is full.
    s.interfaces[1].as_mut().unwrap().iface.routes_mut().update(|r| {
        r.pop();
    });
    s.configure_eth(Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24)), Some(Ipv4Address::new(10, 0, 0, 2)))
        .unwrap();
    assert_eq!(s.eth_default_router(), Some(Ipv4Address::new(10, 0, 0, 2)));
    s.configure_eth(Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24)), Some(Ipv4Address::new(10, 0, 0, 3)))
        .unwrap();
    assert_eq!(s.eth_default_router(), Some(Ipv4Address::new(10, 0, 0, 3)));
}
#[test]
fn pause_removes_default_route_and_cached_gateway() {
    let mut s = stack();
    eth(&mut s, 0);
    let gateway = Some(Ipv4Address::new(10, 0, 0, 2));
    s.configure_eth(Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24)), gateway).unwrap();
    assert_eq!(s.gateway, gateway);
    assert_eq!(s.eth_default_router(), gateway);
    let generation = s.address_generation();
    s.pause_eth(Instant::from_secs(1));
    assert_eq!(s.address_generation(), generation + 1);
    assert_eq!(s.gateway, None);
    assert_eq!(s.eth_default_router(), None);
}
#[test]
fn time_wait_deadline_is_poll_at_and_bind_expires_without_poll() {
    // Linux v6.12 net/ipv4/inet_timewait_sock.c, inet_twsk_alloc:205-206
    // preserves creator reuse flags; expiry releases the reservation.
    let mut s = stack();
    let id = s.open(Family::V4, Proto::Tcp).unwrap();
    let req = BindReq { port: 1234, ..BindReq::default() };
    s.bind(id, req, Preps::None, Instant::ZERO).unwrap();
    // This fixture exercises a port-only reservation, without a transport.
    // Real TIME-WAIT tuple retention is covered by the delivery tests.
    s.ports.time_wait(id, Instant::from_secs(10), None);
    s.remove(id, false, Instant::ZERO);
    let _ = s.poll_round(Instant::ZERO);
    assert_eq!(s.poll_at(Instant::ZERO), Some(Instant::from_secs(10)));
    let n = s.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(s.bind(n, req, Preps::None, Instant::from_millis(9999)), Err(NetError::AddrInUse));
    s.bind(n, req, Preps::None, Instant::from_secs(10)).unwrap();
}
#[test]
fn orphan_removal_waits_for_egress_capacity() {
    let mut s = stack();
    eth(&mut s, 0);
    let b = budget();
    let id = s.open(Family::V4, Proto::Tcp).unwrap();
    let (h, charge) = s.interfaces[1].as_mut().unwrap().add(ConnectPrep::Tcp(tcp(b))).unwrap();
    let e = s.entry_mut(id).unwrap();
    e.handles[1] = Some(h);
    e.charges[1] = Some(charge);
    e.iface = Some(IfaceId::Eth0);
    s.entry_mut(id).unwrap().role = Role::Orphan;
    s.eth.as_mut().unwrap().device.ready = false;
    let _ = s.poll_round(Instant::ZERO);
    assert_eq!(s.socket_count(), 1);
    assert_eq!(b.used(), 128);
    s.eth.as_mut().unwrap().device.ready = true;
    let _ = s.poll_round(Instant::ZERO);
    assert_eq!(s.socket_count(), 0);
    assert_eq!(b.used(), 0);
}
#[test]
fn udp_ttl_and_maxseg_use_the_device_ip_mtu() {
    let mut s = stack();
    eth(&mut s, 0);
    let b = budget();
    let u = s.open(Family::V4, Proto::Udp).unwrap();
    s.set_opt(u, NetOpt::Ttl(42), Instant::ZERO).unwrap();
    let req = BindReq { addr: Some(IpAddress::v4(10, 0, 0, 1)), port: 1234, ..BindReq::default() };
    s.bind(u, req, Preps::Udp(&mut [prepare_udp(b, BufSizes::default()).unwrap()].into_iter()), Instant::ZERO).unwrap();
    let h = s.entry(u).unwrap().handles[1].unwrap();
    assert_eq!(s.interfaces[1].as_ref().unwrap().sockets.get::<udp::Socket>(h).hop_limit(), Some(42));
    s.set_opt(u, NetOpt::Ttl(37), Instant::from_secs(1)).unwrap();
    assert_eq!(s.interfaces[1].as_ref().unwrap().sockets.get::<udp::Socket>(h).hop_limit(), Some(37));
    let to = Some(IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234));
    assert_eq!(s.send(u, &[0; 1173], to, Preps::None, Instant::ZERO), Err(NetError::MsgSize));
    assert_eq!(s.send(u, &[0; 1172], to, Preps::None, Instant::ZERO), Ok(1172));
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    s.entry_mut(c).unwrap().iface = Some(IfaceId::Eth0);
    s.entry_mut(c).unwrap().remote_mss = 1500;
    assert_eq!(s.get_opt(c, OptQuery::MaxSeg), Ok(NetOpt::MaxSeg(1160)));
}

#[test]
fn hop_by_hop_ipv6_syn_cannot_steal_an_ipv4_listen_slot() {
    use smoltcp::phy::TxToken;
    let mut lo = Loopback::try_new(65535, 16).unwrap();
    let addr = IpAddress::Ipv6(Ipv6Address::LOCALHOST);
    lo.inner.transmit(Instant::ZERO).unwrap().consume(68, |p| {
        p.fill(0);
        p[0] = 0x60;
        p[5] = 28;
        p[6] = 0;
        p[7] = 64;
        p[23] = 1;
        p[39] = 1;
        p[40] = 6;
        p[48..50].copy_from_slice(&3000u16.to_be_bytes());
        p[50..52].copy_from_slice(&1234u16.to_be_bytes());
        p[60] = 0x50;
        p[61] = 2;
        p[62] = 0x10;
        smoltcp::wire::TcpPacket::new_unchecked(&mut p[48..]).fill_checksum(&addr, &addr);
    });
    let mut s: Stack<TestDevice> = Stack::try_new(lo, Instant::ZERO, 459).unwrap();
    let b = budget();
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(l, BindReq { port: 1234, ..BindReq::default() }, Preps::None, Instant::ZERO).unwrap();
    s.listen(l, 0, BufSizes { rx: 64, tx: 64 }, &mut [tcp(b)].into_iter(), Instant::ZERO).unwrap();
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(
        s.connect(c, IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 1234), Some(ConnectPrep::Tcp(tcp(b))), Instant::ZERO),
        Err(NetError::InProgress)
    );
    for n in 0..16 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    let (_, peer) = s.accept(l).unwrap();
    assert!(peer.addr.is_ipv4());
    assert!(s.readiness(c).writable);
}
#[test]
fn loopback_full_ring_frees_a_slot_for_reply_and_preserves_fifo() {
    use smoltcp::phy::{RxToken, TxToken};
    let mut lo = LoopDevice::try_new(64, 2).unwrap();
    for b in [1, 2] {
        lo.transmit(Instant::ZERO).unwrap().consume(1, |out| out[0] = b);
    }
    assert!(lo.full());
    assert!(lo.transmit(Instant::ZERO).is_none());
    let (rx, tx) = lo.receive(Instant::ZERO).unwrap();
    rx.consume(|data| assert_eq!(data, &[1]));
    tx.consume(1, |out| out[0] = 3);
    for b in [2, 3] {
        let (rx, _) = lo.receive(Instant::ZERO).unwrap();
        rx.consume(|data| assert_eq!(data, &[b]));
    }
    assert_eq!(lo.queued(), 0);
}

#[test]
fn ethernet_ipv6_syn_and_udp_filters_do_not_depend_on_loopback_pinning() {
    use smoltcp::wire::{TcpPacket, UdpPacket};
    let mut s = stack();
    eth(&mut s, 0);
    let b = budget();
    // Test-only IPv6 interface address lets real Ethernet ingress reach the
    // family filter; production eth0 configuration remains IPv4-only.
    let src = IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let dst = IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    s.interfaces[1].as_mut().unwrap().iface.update_ip_addrs(|a| a.push(IpCidr::new(dst, 64)).unwrap());
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(l, BindReq { port: 1234, ..BindReq::default() }, Preps::None, Instant::ZERO).unwrap();
    s.listen(l, 0, BufSizes { rx: 64, tx: 64 }, &mut [tcp(b), tcp(b)].into_iter(), Instant::ZERO).unwrap();
    let mut p = [0u8; 74];
    p[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    p[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    p[12..14].copy_from_slice(&[0x86, 0xdd]);
    p[14] = 0x60;
    p[19] = 20;
    p[20] = 6;
    p[21] = 64;
    if let (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) = (src, dst) {
        p[22..38].copy_from_slice(&src.octets());
        p[38..54].copy_from_slice(&dst.octets());
    }
    p[54..56].copy_from_slice(&3000u16.to_be_bytes());
    p[56..58].copy_from_slice(&1234u16.to_be_bytes());
    p[66] = 0x50;
    p[67] = 2;
    p[68] = 0x10;
    TcpPacket::new_unchecked(&mut p[54..]).fill_checksum(&src, &dst);
    s.frame[..74].copy_from_slice(&p);
    s.ingress_frame(1, 74, Instant::ZERO);
    assert!(
        s.live_entries()
            .filter(|e| e.role == Role::Pool(l))
            .all(|e| s.tcp_ref(e.id).unwrap().state() == tcp::State::Listen)
    );
    let u = s.open(Family::V4, Proto::Udp).unwrap();
    let ps: Vec<_> = (0..2).map(|_| prepare_udp(b, BufSizes { rx: 64, tx: 64 }).unwrap()).collect();
    s.bind(u, BindReq { port: 2345, ..BindReq::default() }, Preps::Udp(&mut ps.into_iter()), Instant::ZERO).unwrap();
    p[19] = 12;
    p[20] = 17;
    p[54..66].fill(0);
    p[54..56].copy_from_slice(&3000u16.to_be_bytes());
    p[56..58].copy_from_slice(&2345u16.to_be_bytes());
    p[58..60].copy_from_slice(&12u16.to_be_bytes());
    p[62..66].copy_from_slice(b"data");
    UdpPacket::new_unchecked(&mut p[54..66]).fill_checksum(&src, &dst);
    s.frame[..66].copy_from_slice(&p[..66]);
    s.ingress_frame(1, 66, Instant::ZERO);
    assert_eq!(s.recv(u, &mut [0; 8], false), Err(NetError::WouldBlock));
    let v = s.open(Family::V6, Proto::Udp).unwrap();
    let ps: Vec<_> = (0..2).map(|_| prepare_udp(b, BufSizes { rx: 64, tx: 64 }).unwrap()).collect();
    s.bind(v, BindReq { port: 2346, ..BindReq::default() }, Preps::Udp(&mut ps.into_iter()), Instant::ZERO).unwrap();
    p[56..58].copy_from_slice(&2346u16.to_be_bytes());
    UdpPacket::new_unchecked(&mut p[54..66]).fill_checksum(&src, &dst);
    s.frame[..66].copy_from_slice(&p[..66]);
    s.ingress_frame(1, 66, Instant::ZERO);
    assert_eq!(s.recv(v, &mut [0; 8], false).unwrap().copied, 4);
}

#[test]
fn supplied_seeds_control_tcp_isns_and_dhcp_transaction_ids() {
    fn syn(seed: u64) -> [u8; 4] {
        let mut s: Stack<TestDevice> =
            Stack::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, seed).unwrap();
        let id = s.open(Family::V4, Proto::Tcp).unwrap();
        assert_eq!(
            s.connect(
                id,
                IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 1234),
                Some(ConnectPrep::Tcp(tcp(budget()))),
                Instant::ZERO
            ),
            Err(NetError::InProgress)
        );
        let _ = s.poll_round(Instant::ZERO);
        let (rx, _) = s.lo.receive(Instant::ZERO).unwrap();
        rx.consume(|p| p[24..28].try_into().unwrap())
    }
    fn xid(seed: u64) -> [u8; 4] {
        let mut s = stack();
        s.attach_eth(
            TestDevice { frames: 0, received: 0, ready: true, last: [0; ETH_FRAME_MAX], last_len: 0 },
            EthConfig::Dhcp,
            Instant::ZERO,
            seed,
        )
        .unwrap();
        let _ = s.poll_round(Instant::ZERO);
        let dev = &s.eth.as_ref().unwrap().device;
        assert!(dev.last_len >= 50);
        assert_eq!(&dev.last[34..38], &[0, 68, 0, 67]);
        dev.last[46..50].try_into().unwrap()
    }
    assert_eq!(syn(459), syn(459));
    assert_ne!(syn(459), syn(460));
    assert_eq!(xid(459), xid(459));
    assert_ne!(xid(459), xid(460));
}

fn connected_pair(s: &mut Stack<TestDevice>, b: &'static Budget) -> (SockId, SockId) {
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(l, BindReq { port: 1234, ..BindReq::default() }, Preps::None, Instant::ZERO).unwrap();
    s.listen(l, 0, BufSizes { rx: 64, tx: 64 }, &mut [tcp(b)].into_iter(), Instant::ZERO).unwrap();
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(
        s.connect(c, IpEndpoint::new(loopback_addr(false), 1234), Some(ConnectPrep::Tcp(tcp(b))), Instant::ZERO),
        Err(NetError::InProgress)
    );
    for n in 0..12 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    (c, s.accept(l).unwrap().0)
}
#[test]
fn receive_queue_is_moved_only_before_a_destructive_reset() {
    let mut s = stack();
    let b = budget();
    let (c, peer) = connected_pair(&mut s, b);
    let payload = [0x61; 64];
    s.send(peer, &payload, None, Preps::None, Instant::from_secs(1)).unwrap();
    for n in 1000..1012 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    assert_eq!(s.tcp_ref(c).unwrap().recv_queue(), 64);
    assert!(s.entry(c).unwrap().retired.is_none(), "ordinary ingress does not copy the queue");
    s.shutdown(c, Shut::Wr, Instant::from_secs(2)).unwrap();
    for n in 2000..2012 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    s.close(peer, false, Instant::from_secs(3));
    for n in 3000..3012 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    assert_eq!(s.tcp_ref(c).unwrap().state(), tcp::State::TimeWait);
    assert!(s.entry(c).unwrap().retired.is_none());
    s.changed();
    let _ = s.poll_round(Instant::from_secs(14));
    assert!(s.changed().contains(&c));
    assert_eq!(s.tcp_ref(c).unwrap().state(), tcp::State::Closed);
    assert!(s.entry(c).unwrap().retired.is_some(), "preserve the socket before TIME-WAIT reset");
    assert_eq!(s.tcp_ref(c).unwrap().recv_queue(), 64);
    let mut got = [0; 64];
    assert_eq!(s.recv(c, &mut got, false).unwrap().copied, 64);
    assert_eq!(got, payload);
    assert_eq!(s.recv(c, &mut got, false).unwrap().copied, 0);
    assert_eq!(s.take_error(c), None);
}
#[test]
fn rst_really_delivered_in_time_wait_is_not_a_socket_error() {
    // Linux v6.12 net/ipv4/tcp_minisocks.c, tcp_timewait_state_process:
    // 187-200 retires the mini-socket, without setting a user socket error.
    use smoltcp::phy::{RxToken, TxToken};
    use smoltcp::wire::{Ipv4Packet, TcpPacket};
    let mut s = stack();
    let b = budget();
    let (c, peer) = connected_pair(&mut s, b);
    s.shutdown(c, Shut::Wr, Instant::from_secs(1)).unwrap();
    for n in 1000..1012 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    s.shutdown(peer, Shut::Wr, Instant::from_secs(2)).unwrap();
    let _ = s.poll_round(Instant::from_secs(2));
    let mut fin = Vec::new();
    let mut frames = Vec::new();
    while let Some((rx, _)) = s.lo.receive(Instant::from_secs(2)) {
        let bytes = rx.consume(|d| d.to_vec());
        let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
        let t = TcpPacket::new_checked(ip.payload()).unwrap();
        if t.fin() {
            fin = bytes.clone();
        }
        frames.push(bytes);
    }
    assert!(!fin.is_empty(), "capture the peer FIN's actual sequence number");
    for frame in frames {
        s.lo.transmit(Instant::from_secs(2)).unwrap().consume(frame.len(), |out| out.copy_from_slice(&frame));
    }
    for n in 2001..2012 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    assert_eq!(s.tcp_ref(c).unwrap().state(), tcp::State::TimeWait);
    let ip = Ipv4Packet::new_checked(&fin[..]).unwrap();
    let (src, dst, offset) = (IpAddress::Ipv4(ip.src_addr()), IpAddress::Ipv4(ip.dst_addr()), ip.header_len() as usize);
    let mut packet = TcpPacket::new_unchecked(&mut fin[offset..]);
    packet.set_seq_number(packet.seq_number() + 1);
    packet.set_fin(false);
    packet.set_rst(true);
    packet.fill_checksum(&src, &dst);
    s.lo.transmit(Instant::from_secs(3)).unwrap().consume(fin.len(), |out| out.copy_from_slice(&fin));
    let _ = s.poll_round(Instant::from_secs(3));
    assert_eq!(s.tcp_ref(c).unwrap().state(), tcp::State::Closed, "RST reached TIME-WAIT socket");
    assert_eq!(s.take_error(c), None);
    assert_eq!(s.recv(c, &mut [0; 8], false).unwrap().copied, 0);
}
#[test]
fn keepalive_counts_transmissions_and_retuning_preserves_armed_probe_time() {
    // Linux v6.12 net/ipv4/tcp_timer.c, tcp_keepalive_timer:806-820.
    let mut s = stack();
    let b = budget();
    let (c, _) = connected_pair(&mut s, b);
    s.set_opt(c, NetOpt::KeepAlive(true), Instant::from_secs(1)).unwrap();
    for n in 1000..1010 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    let armed = s.entry(c).unwrap().keep_armed.unwrap();
    s.set_opt(c, NetOpt::KeepIdle(Duration::from_secs(1)), Instant::from_secs(2)).unwrap();
    s.set_opt(c, NetOpt::KeepIntvl(Duration::from_secs(1)), Instant::from_secs(2)).unwrap();
    s.set_opt(c, NetOpt::KeepCnt(1), Instant::from_secs(2)).unwrap();
    assert_eq!(s.entry(c).unwrap().keep_armed, Some(armed));
    assert_eq!(s.entry(c).unwrap().keep_probes, 0);
    let _ = s.poll_round(Instant::from_secs(10));
    assert_eq!(s.entry(c).unwrap().keep_deadline, None);
    assert_eq!(s.take_error(c), None);
}
#[test]
fn failed_dhcp_configuration_is_retained_for_retry() {
    check_route_retry(false);
}

#[test]
fn expired_dhcp_candidate_is_not_installed_on_retry() {
    check_route_retry(true);
}

fn check_route_retry(expires: bool) {
    let mut s = stack();
    s.attach_eth(
        TestDevice { frames: 0, received: 0, ready: true, last: [0; ETH_FRAME_MAX], last_len: 0 },
        EthConfig::Dhcp,
        Instant::ZERO,
        77,
    )
    .unwrap();
    let initial = s.poll_round(Instant::from_secs(1)); // consume smoltcp's initial Deconfigured event
    assert_eq!(initial.lease, Some(Ok(Lease::Deconfigured)));
    s.interfaces[1].as_mut().unwrap().iface.routes_mut().update(|r| {
        for n in [1, 2] {
            r.push(smoltcp::iface::Route {
                cidr: IpCidr::new(IpAddress::v4(192, 0, n, 0), 24),
                via_router: IpAddress::v4(10, 0, 0, 2),
                preferred_until: None,
                expires_at: None,
            })
            .unwrap();
        }
    });
    let event = Lease::Configured {
        addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24),
        router: Some(Ipv4Address::new(10, 0, 0, 2)),
        dns: [None; 3],
        server: Ipv4Address::new(10, 0, 0, 2),
    };
    s.pending_lease = Some(event);
    // Block eth0 egress so poll_at_while_eth_blocked drops any past-due eth0
    // egress request and must still preserve the 1 s DHCP retry deadline.
    s.eth.as_mut().unwrap().device.ready = false;
    let t_fail = Instant::from_secs(2);
    s.pending_expiry = Some(t_fail + Duration::from_secs(if expires { 1 } else { 2 }));
    let failed = s.poll_round(t_fail);
    assert_eq!(s.pending_lease, Some(event));
    assert_eq!(failed.lease, Some(Err(NetError::NoBufs)));
    let expected_retry = t_fail + Duration::from_secs(1);
    let retry_deadline = s.poll_at(t_fail).expect("failed configure_eth must schedule a retry deadline");
    assert!(retry_deadline > t_fail && retry_deadline <= expected_retry);
    assert_eq!(s.poll_at_while_eth_blocked(t_fail), Some(expected_retry));
    assert_eq!(s.dhcp_retry_at, Some(expected_retry));

    s.eth.as_mut().unwrap().device.ready = true;
    s.interfaces[1].as_mut().unwrap().iface.routes_mut().update(|r| r.clear());
    let retried = s.poll_round(expected_retry);
    assert_eq!(s.pending_lease, None);
    assert_eq!(s.dhcp_retry_at, None);
    if expires {
        assert_eq!(retried.lease, None);
        assert_eq!(s.iface_addr(IfaceId::Eth0, false), None);
        assert_eq!(s.eth_default_router(), None);
        assert_eq!(s.lease_expiry(), None);
        return;
    }
    assert_eq!(retried.lease, Some(Ok(event)));
    assert_eq!(s.iface_addr(IfaceId::Eth0, false), Some(IpAddress::v4(10, 0, 0, 1)));
    assert_eq!(s.eth_default_router(), Some(Ipv4Address::new(10, 0, 0, 2)));
}

#[test]
fn icmp_zero_payload_metadata_release_lists_writable() {
    // Public echo sends require an eight-byte header. Exercise the underlying
    // smoltcp zero-byte queue directly: discarding an invalid packet must also
    // release metadata and notify a blocked writer, despite zero payload use.
    // Linux v6.12 net/core/sock.c, sock_def_write_space:3454-3472.
    let mut s = stack();
    let b = budget();
    let id = s.open(Family::V4, Proto::IcmpEcho { raw: true }).unwrap();
    s.bind(
        id,
        BindReq { port: 1234, ..BindReq::default() },
        Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
        Instant::ZERO,
    )
    .unwrap();
    let h = s.entry(id).unwrap().handles[0].unwrap();
    let socket = s.interfaces[0].as_mut().unwrap().sockets.get_mut::<icmp::Socket>(h);
    for _ in 0..8 {
        socket.send_slice(&[], loopback_addr(false)).unwrap();
    }
    assert_eq!(socket.send_queue(), 0);
    assert!(!socket.can_send());
    s.changed();
    let _ = s.poll_round(Instant::ZERO);
    assert!(s.readiness(id).writable);
    assert!(s.changed().contains(&id));
    for _ in 0..8 {
        let _ = s.poll_round(Instant::ZERO);
    }
    s.changed();
    let _ = s.poll_round(Instant::ZERO);
    assert!(!s.changed().contains(&id), "an idle writable socket is not a new writable event");
}

#[test]
fn listener_option_changes_update_prefilled_children_before_handshake() {
    // Linux v6.12 net/ipv4/inet_connection_sock.c, inet_csk_clone_lock:
    // 1245-1254 clones current listener state when creating the child.
    let mut s = stack();
    let b = budget();
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(l, BindReq { port: 1234, ..BindReq::default() }, Preps::None, Instant::ZERO).unwrap();
    s.listen(l, 0, BufSizes { rx: 64, tx: 64 }, &mut [tcp(b)].into_iter(), Instant::ZERO).unwrap();
    let options = [
        (OptQuery::NoDelay, NetOpt::NoDelay(true)),
        (OptQuery::KeepIdle, NetOpt::KeepIdle(Duration::from_secs(2))),
        (OptQuery::KeepIntvl, NetOpt::KeepIntvl(Duration::from_secs(1))),
        (OptQuery::KeepCnt, NetOpt::KeepCnt(2)),
        (OptQuery::KeepAlive, NetOpt::KeepAlive(true)),
        (OptQuery::Ttl, NetOpt::Ttl(37)),
        (OptQuery::Tos, NetOpt::Tos(16)),
        (OptQuery::Cork, NetOpt::Cork(true)),
        (OptQuery::Linger, NetOpt::Linger(Some(Duration::from_secs(7)))),
        (OptQuery::MaxSeg, NetOpt::MaxSeg(1000)),
    ];
    for (_, option) in options {
        s.set_opt(l, option, Instant::ZERO).unwrap();
    }
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(
        s.connect(c, IpEndpoint::new(loopback_addr(false), 1234), Some(ConnectPrep::Tcp(tcp(b))), Instant::ZERO),
        Err(NetError::InProgress)
    );
    for now in 0..12 {
        let _ = s.poll_round(Instant::from_millis(now));
    }
    // A completed child is independent, even before userspace accepts it.
    s.set_opt(l, NetOpt::NoDelay(false), Instant::from_millis(12)).unwrap();
    s.set_opt(l, NetOpt::KeepAlive(false), Instant::from_millis(12)).unwrap();
    let (child, _) = s.accept(l).unwrap();
    for (query, expected) in options {
        assert_eq!(s.get_opt(child, query), Ok(expected));
    }
    let transport = s.tcp_ref(child).unwrap();
    assert!(!transport.nagle_enabled(), "NoDelay must reach smoltcp, not just readback");
    assert_eq!(transport.hop_limit(), Some(37));
    assert_eq!(transport.keep_alive(), Some(Duration::from_secs(2)));
    assert!(s.entry(child).unwrap().keep_armed.is_some());
}

#[test]
fn udp_family_demux_preserves_dhcp_dispatch() {
    // smoltcp 0.14 iface/interface/ipv4.rs processes DHCP before UDP. Keep
    // its DHCP socket visible rather than using the one-UDP-socket scratch set.
    let mut s = stack();
    s.attach_eth(
        TestDevice { frames: 0, received: 0, ready: true, last: [0; ETH_FRAME_MAX], last_len: 0 },
        EthConfig::Dhcp,
        Instant::ZERO,
        99,
    )
    .unwrap();
    let packet = Tuple {
        local: IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 67),
        remote: IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::BROADCAST), 68),
    };
    assert!(matches!(s.udp_action(1, packet), Syn::Deliver(None)));
    assert!(matches!(s.udp_action(0, packet), Syn::NoOwner));
    let ordinary = Tuple { local: IpEndpoint::new(packet.local.addr, 1234), ..packet };
    assert!(matches!(s.udp_action(1, ordinary), Syn::NoOwner));
}

#[test]
fn icmp_ttl_before_and_after_bind_reaches_all_transports_and_wire() {
    // Linux v6.12 net/ipv4/ping.c, ping_v4_sendmsg:822-828 and
    // net/ipv4/raw.c, raw_sendmsg:651-662 use ip_append_data/push;
    // net/ipv4/ip_output.c, __ip_make_skb:1437-1449 selects the socket's
    // TTL for the emitted header. Binding does not freeze that option.
    use smoltcp::wire::{Icmpv4Packet, Ipv4Packet};
    for raw in [false, true] {
        let mut s = stack();
        eth(&mut s, 0);
        let b = budget();
        let id = s.open(Family::V4, Proto::IcmpEcho { raw }).unwrap();
        s.set_opt(id, NetOpt::Ttl(37), Instant::ZERO).unwrap();
        s.bind(
            id,
            BindReq { port: 1234, ..BindReq::default() },
            Preps::Icmp(&mut [prepare_icmp(b).unwrap(), prepare_icmp(b).unwrap()].into_iter()),
            Instant::ZERO,
        )
        .unwrap();
        for ttl in [37, 91] {
            if ttl == 91 {
                s.set_opt(id, NetOpt::Ttl(ttl), Instant::ZERO).unwrap();
            }
            for i in 0..2 {
                let h = s.entry(id).unwrap().handles[i].unwrap();
                assert_eq!(s.interfaces[i].as_ref().unwrap().sockets.get::<icmp::Socket>(h).hop_limit(), Some(ttl));
            }
            let mut request = [8, 0, 0, 0, 0x04, 0xd2, 0, 1];
            Icmpv4Packet::new_unchecked(&mut request[..]).fill_checksum();
            s.send(id, &request, Some(IpEndpoint::new(loopback_addr(false), 0)), Preps::None, Instant::ZERO).unwrap();
            let _ = s.poll_round(Instant::ZERO);
            let (rx, _) = s.lo.receive(Instant::ZERO).expect("echo request was transmitted");
            rx.consume(|data| {
                let packet = Ipv4Packet::new_checked(data).unwrap();
                assert_eq!(packet.hop_limit(), ttl);
                assert_eq!(packet.next_header(), smoltcp::wire::IpProtocol::Icmp);
                assert_eq!(packet.payload()[0], 8);
            });
        }
    }
}

fn icmp_reply_frame(src: IpAddress, dst: IpAddress, ident: u16, sequence: u16, ethernet: bool) -> Vec<u8> {
    use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr};
    let offset = if ethernet { 14 } else { 0 };
    let header = if src.is_ipv4() { 20 } else { 40 };
    let mut frame = alloc::vec![0; offset + header + 8];
    if ethernet {
        frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        frame[12..14].copy_from_slice(if src.is_ipv4() { &[8, 0] } else { &[0x86, 0xdd] });
    }
    let data = &mut frame[offset + header..];
    data[4..6].copy_from_slice(&ident.to_be_bytes());
    data[6..8].copy_from_slice(&sequence.to_be_bytes());
    match (src, dst) {
        (IpAddress::Ipv4(src_addr), IpAddress::Ipv4(dst_addr)) => {
            Icmpv4Packet::new_unchecked(data).fill_checksum();
            Ipv4Repr { src_addr, dst_addr, next_header: IpProtocol::Icmp, payload_len: 8, hop_limit: 64 }
                .emit(&mut Ipv4Packet::new_unchecked(&mut frame[offset..]), &Default::default());
        }
        (IpAddress::Ipv6(src_addr), IpAddress::Ipv6(dst_addr)) => {
            data[0] = 129;
            Icmpv6Packet::new_unchecked(data).fill_checksum(&src_addr, &dst_addr);
            Ipv6Repr { src_addr, dst_addr, next_header: IpProtocol::Icmpv6, payload_len: 8, hop_limit: 64 }
                .emit(&mut Ipv6Packet::new_unchecked(&mut frame[offset..]));
        }
        _ => unreachable!(),
    }
    frame
}

#[test]
fn ping_same_identifier_filters_each_bound_local_address_v4_and_v6() {
    // Linux v6.12 net/ipv4/ping.c, ping_lookup:194-218 checks the
    // identifier and inet_rcv_saddr / sk_v6_rcv_saddr against destination.
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let addresses = if v6 {
            [
                IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            ]
        } else {
            [IpAddress::v4(127, 0, 0, 1), IpAddress::v4(127, 0, 0, 2)]
        };
        if v6 {
            eth(&mut s, 0);
            // Production eth0 has IPv4 configuration only. Install two test
            // IPv6 addresses so real ingress can exercise the same filter.
            s.interfaces[1].as_mut().unwrap().iface.update_ip_addrs(|a| {
                a.clear();
                for addr in addresses {
                    a.push(IpCidr::new(addr, 64)).unwrap();
                }
            });
        }
        let mut ids = Vec::new();
        for addr in addresses {
            let id = s.open(Family::of(addr), Proto::IcmpEcho { raw: false }).unwrap();
            s.bind(
                id,
                BindReq { addr: Some(addr), port: 0x459, ..BindReq::default() },
                Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
                Instant::ZERO,
            )
            .unwrap();
            ids.push(id);
        }
        s.changed();
        // Keep the first result cached while alternating later arrivals;
        // this exercises destination FIFO alignment behind the cached head.
        for sequence in 0..6 {
            let dst = addresses[sequence % 2];
            let p = icmp_reply_frame(addresses[0], dst, 0x459, sequence as u16, v6);
            s.frame[..p.len()].copy_from_slice(&p);
            s.ingress_frame(usize::from(v6), p.len(), Instant::ZERO);
            if sequence == 0 {
                assert!(s.changed().contains(&ids[0]));
                assert!(!s.readiness(ids[1]).readable);
            }
        }
        for (index, id) in ids.into_iter().enumerate() {
            for sequence in (index..6).step_by(2) {
                let mut data = [0; 8];
                assert_eq!(s.recv(id, &mut data, false).unwrap().full_len, 8);
                assert_eq!(u16::from_be_bytes([data[6], data[7]]), sequence as u16);
            }
            assert_eq!(s.recv(id, &mut [0; 8], false), Err(NetError::WouldBlock));
        }
    }
}

#[test]
fn connected_raw_icmp_rejects_replies_from_other_peers() {
    // Linux v6.12 net/ipv4/raw.c, raw_v4_match:125-128 and
    // net/ipv6/raw.c, raw_v6_match:72-80 check remote and local addresses.
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let local = loopback_addr(v6);
        let id = s.open(Family::of(local), Proto::IcmpEcho { raw: true }).unwrap();
        s.connect(id, IpEndpoint::new(local, 0), Some(ConnectPrep::Icmp(prepare_icmp(b).unwrap())), Instant::ZERO)
            .unwrap();
        let mut request = [8, 0, 0, 0, 4, 89, 0, 0];
        if v6 {
            request[0] = 128;
        }
        s.send(id, &request, None, Preps::None, Instant::ZERO).unwrap();
        // Do not poll egress yet; only the deliberately injected replies
        // reach the receive queue in this fixture.
        let other = if v6 {
            IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9))
        } else {
            IpAddress::v4(127, 0, 0, 9)
        };
        for (src, sequence) in [(other, 1), (local, 2)] {
            let p = icmp_reply_frame(src, local, 0x459, sequence, false);
            s.frame[..p.len()].copy_from_slice(&p);
            s.ingress_frame(0, p.len(), Instant::ZERO);
        }
        let mut data = [0; 64];
        let r = s.recv(id, &mut data, false).unwrap();
        let offset = if v6 { 0 } else { 20 };
        assert_eq!(r.from.unwrap().addr, local);
        assert_eq!(data[offset + 7], 2);
        assert_eq!(s.recv(id, &mut data, false), Err(NetError::WouldBlock));
    }
}

#[test]
fn icmp_source_override_preserves_checksums_and_neighbor_discovery() {
    // Linux v6.12 net/ipv4/ping.c, ping_v4_sendmsg:761-762 selects the
    // bound source. The adapter must keep IPv6's pseudo-header checksum
    // consistent, without changing neighbor discovery or other protocols.
    use smoltcp::wire::{Icmpv6Packet, Ipv4Packet, Ipv6Packet};
    for ethernet in [false, true] {
        for v6 in [false, true] {
            let original = loopback_addr(v6);
            let replacement = if v6 {
                IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
            } else {
                IpAddress::v4(127, 0, 0, 2)
            };
            let mut frame = icmp_reply_frame(original, original, 1234, 1, ethernet);
            let offset = if ethernet { 14 } else { 0 };
            let header = if v6 { 40 } else { 20 };
            frame[offset + header] = if v6 { 128 } else { 8 };
            crate::packet::icmp_source(&mut frame, ethernet, replacement);
            if v6 {
                let ip = Ipv6Packet::new_checked(&frame[offset..]).unwrap();
                assert_eq!(IpAddress::Ipv6(ip.src_addr()), replacement);
                assert!(
                    Icmpv6Packet::new_checked(ip.payload()).unwrap().verify_checksum(&ip.src_addr(), &ip.dst_addr())
                );
                // A neighbor solicitation is generated while resolving an
                // echo's route; its source must stay as smoltcp selected it.
                frame[offset + header] = 135;
            } else {
                let ip = Ipv4Packet::new_checked(&frame[offset..]).unwrap();
                assert_eq!(IpAddress::Ipv4(ip.src_addr()), replacement);
                assert!(ip.verify_checksum());
                frame[offset + 9] = 17; // UDP is not this adapter's traffic.
            }
            let before = frame.clone();
            crate::packet::icmp_source(&mut frame, ethernet, original);
            assert_eq!(frame, before);
            if ethernet {
                frame[12..14].copy_from_slice(&[8, 6]); // ARP
                let before = frame.clone();
                crate::packet::icmp_source(&mut frame, true, original);
                assert_eq!(frame, before);
            }
        }
    }
}

#[test]
fn ping_reuse_selects_one_owner_while_raw_icmp_still_fans_out() {
    // Linux v6.12 net/ipv4/ping.c, ping_get_port:111-133 inserts at
    // the hash head; ping_lookup:190-228 returns the first matching ping
    // socket. net/ipv4/raw.c, raw_v4_input:174-193 clones for raw sockets.
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let local = loopback_addr(v6);
        let mut ids = Vec::new();
        for _ in 0..2 {
            let id = s.open(Family::of(local), Proto::IcmpEcho { raw: false }).unwrap();
            s.bind(
                id,
                BindReq { addr: Some(local), port: 0x459, reuse_addr: true, ..BindReq::default() },
                Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
                Instant::ZERO,
            )
            .unwrap();
            ids.push(id);
        }
        let raw = s.open(Family::of(local), Proto::IcmpEcho { raw: true }).unwrap();
        s.send(
            raw,
            &[if v6 { 128 } else { 8 }, 0, 0, 0, 4, 89, 0, 1],
            Some(IpEndpoint::new(local, 0)),
            Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
            Instant::ZERO,
        )
        .unwrap();
        s.changed();
        let p = icmp_reply_frame(local, local, 0x459, 1, false);
        s.frame[..p.len()].copy_from_slice(&p);
        s.ingress_frame(0, p.len(), Instant::ZERO);
        assert_eq!(s.recv(ids[0], &mut [0; 64], false), Err(NetError::WouldBlock));
        let changed = s.changed();
        assert!(!changed.contains(&ids[0]));
        assert!(changed.contains(&ids[1]) && changed.contains(&raw));
        assert_eq!(s.recv(ids[1], &mut [0; 64], false).unwrap().full_len, 8);
        assert_eq!(s.recv(raw, &mut [0; 64], false).unwrap().full_len, if v6 { 8 } else { 28 });
    }
}

#[test]
fn closed_tcp_tuple_cannot_shadow_a_new_connection() {
    // Linux v6.12 net/ipv4/inet_hashtables.c, __inet_check_established:
    // 565-573 operates on hashed connections. A closed/unhashed transport
    // cannot win lookup against its replacement's live tuple.
    let mut s = stack();
    let b = budget();
    let local = loopback_addr(false);
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(l, BindReq { port: 1234, ..BindReq::default() }, Preps::None, Instant::ZERO).unwrap();
    s.listen(l, 0, BufSizes { rx: 64, tx: 64 }, &mut [tcp(b)].into_iter(), Instant::ZERO).unwrap();
    let mut clients = Vec::new();
    for _ in 0..2 {
        let c = s.open(Family::V4, Proto::Tcp).unwrap();
        s.bind(
            c,
            BindReq { addr: Some(local), port: 4000, reuse_addr: true, ..BindReq::default() },
            Preps::None,
            Instant::ZERO,
        )
        .unwrap();
        clients.push(c);
    }
    let remote = IpEndpoint::new(local, 1234);
    assert_eq!(s.connect(clients[0], remote, Some(ConnectPrep::Tcp(tcp(b))), Instant::ZERO), Err(NetError::InProgress));
    for n in 0..12 {
        let _ = s.poll_round(Instant::from_millis(n));
    }
    s.accept(l).unwrap();
    s.abort(clients[0], Instant::from_millis(12)).unwrap();
    assert_eq!(
        s.connect(clients[1], remote, Some(ConnectPrep::Tcp(tcp(b))), Instant::from_millis(12)),
        Err(NetError::InProgress)
    );
    let packet = crate::packet::TcpPacketInfo {
        tuple: Tuple { local: remote, remote: IpEndpoint::new(local, 4000) },
        syn: false,
        rst: false,
        probe: false,
        mss: None,
    };
    assert!(matches!(s.syn_action(0, Some(&packet)), Syn::Deliver(Some(idx)) if idx == clients[1].index()));
}

#[test]
fn dhcp_socket_is_excluded_from_socket_count_but_keeps_slot_cap() {
    let mut s = stack();
    s.attach_eth(
        TestDevice { frames: 0, received: 0, ready: true, last: [0; ETH_FRAME_MAX], last_len: 0 },
        EthConfig::Dhcp,
        Instant::ZERO,
        475,
    )
    .unwrap();
    // Internal DHCP client occupies one SocketSet slot on eth0 without inflating
    // the reported transport socket count.
    assert_eq!(s.socket_count(), 0);
    assert_eq!(s.interfaces[1].as_ref().unwrap().count, 1);

    // Filling the remaining NET_SOCKETS - 1 eth0 slots must still cap at NET_SOCKETS.
    let b = budget();
    s.interfaces[1].as_mut().unwrap().count = NET_SOCKETS;
    s.configure_eth(Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24)), None).unwrap();
    let id = s.open(Family::V4, Proto::Udp).unwrap();
    let req = BindReq { addr: Some(IpAddress::v4(10, 0, 2, 15)), port: 5000, ..BindReq::default() };
    let prep = prepare_udp(b, BufSizes { rx: 64, tx: 64 }).unwrap();
    assert_eq!(s.bind(id, req, Preps::Udp(&mut [prep].into_iter()), Instant::ZERO), Err(NetError::NoBufs));
}

#[test]
fn dhcp_wire_lease_sets_address_route_and_dns_and_expiry_clears_them() {
    wire_lease(false);
}
#[test]
fn rejected_ack_cancels_route_retry() {
    wire_lease(true);
}
fn wire_lease(reject: bool) {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        DhcpMessageType, DhcpPacket, DhcpRepr, EthernetFrame, EthernetProtocol, EthernetRepr, IpProtocol, Ipv4Packet,
        Ipv4Repr, UdpPacket, UdpRepr,
    };
    struct DhcpDevice {
        rx: Option<alloc::vec::Vec<u8>>,
        last_tx: alloc::vec::Vec<u8>,
    }
    impl NetDevice for DhcpDevice {
        fn info(&self) -> NetInfo {
            NetInfo { mac: [2, 0, 0, 0, 0, 1], mtu: 1500, link_up: true }
        }
        fn tx_ready(&self) -> bool {
            true
        }
        fn receive(&mut self, out: &mut [u8; ETH_FRAME_MAX]) -> Option<usize> {
            let frame = self.rx.take()?;
            out[..frame.len()].copy_from_slice(&frame);
            Some(frame.len())
        }
        fn reclaim(&mut self) -> usize {
            0
        }
        fn transmit<R>(&mut self, len: usize, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, TxError> {
            self.last_tx.resize(len, 0);
            Ok(f(&mut self.last_tx[..len]))
        }
    }
    fn build_reply(xid: u32, kind: DhcpMessageType, router: u8) -> alloc::vec::Vec<u8> {
        let mut dhcp = DhcpRepr {
            message_type: kind,
            transaction_id: xid,
            secs: 0,
            client_hardware_address: EthernetAddress([2, 0, 0, 0, 0, 1]),
            client_ip: Ipv4Address::UNSPECIFIED,
            your_ip: Ipv4Address::new(10, 0, 2, 15),
            server_ip: Ipv4Address::new(10, 0, 2, 2),
            router: Some(Ipv4Address::new(10, 0, 2, router)),
            subnet_mask: Some(Ipv4Address::new(255, 255, 255, 0)),
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: true,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(Ipv4Address::new(10, 0, 2, 2)),
            parameter_request_list: None,
            dns_servers: Some(Default::default()),
            max_size: None,
            lease_duration: Some(60),
            renew_duration: Some(30),
            rebind_duration: Some(50),
            additional_options: &[],
        };
        dhcp.dns_servers.as_mut().unwrap().push(Ipv4Address::new(10, 0, 2, 3)).unwrap();
        let udp = UdpRepr { src_port: 67, dst_port: 68 };
        let ip = Ipv4Repr {
            src_addr: Ipv4Address::new(10, 0, 2, 2),
            dst_addr: Ipv4Address::BROADCAST,
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + dhcp.buffer_len(),
            hop_limit: 64,
        };
        let eth = EthernetRepr {
            src_addr: EthernetAddress([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]),
            dst_addr: EthernetAddress::BROADCAST,
            ethertype: EthernetProtocol::Ipv4,
        };
        let total = eth.buffer_len() + ip.buffer_len() + ip.payload_len;
        let mut buf = alloc::vec![0u8; total];
        let mut eth_frame = EthernetFrame::new_unchecked(&mut buf);
        eth.emit(&mut eth_frame);
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
        ip.emit(&mut ip_pkt, &ChecksumCapabilities::default());
        let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
        udp.emit(
            &mut udp_pkt,
            &IpAddress::Ipv4(ip.src_addr),
            &IpAddress::Ipv4(ip.dst_addr),
            dhcp.buffer_len(),
            |payload| {
                let mut pkt = DhcpPacket::new_unchecked(payload);
                dhcp.emit(&mut pkt).unwrap();
            },
            &ChecksumCapabilities::default(),
        );
        buf
    }

    let mut s: Stack<DhcpDevice> = Stack::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 475).unwrap();
    s.attach_eth(DhcpDevice { rx: None, last_tx: alloc::vec::Vec::new() }, EthConfig::Dhcp, Instant::ZERO, 476)
        .unwrap();
    // Initial round sends DHCPDISCOVER and consumes smoltcp's initial Deconfigured.
    let r1 = s.poll_round(Instant::from_secs(1));
    assert_eq!(r1.lease, Some(Ok(Lease::Deconfigured)));
    let tx = &s.eth.as_ref().unwrap().device.last_tx;
    let xid = u32::from_be_bytes(tx[46..50].try_into().unwrap());

    // Deliver DHCPOFFER -> client transmits DHCPREQUEST.
    s.eth.as_mut().unwrap().device.rx = Some(build_reply(xid, DhcpMessageType::Offer, 2));
    let r2 = s.poll_round(Instant::from_secs(2));
    assert_eq!(r2.lease, None);

    // Deliver DHCPACK -> lease configured with 10.0.2.15/24, router 10.0.2.2, DNS 10.0.2.3.
    let t3 = Instant::from_secs(3);
    s.eth.as_mut().unwrap().device.rx = Some(build_reply(xid, DhcpMessageType::Ack, 2));
    if reject {
        s.interfaces[1].as_mut().unwrap().iface.routes_mut().update(|r| {
            for n in [1, 2] {
                r.push(smoltcp::iface::Route {
                    cidr: IpCidr::new(IpAddress::v4(192, 0, n, 0), 24),
                    via_router: IpAddress::v4(10, 0, 2, 2),
                    preferred_until: None,
                    expires_at: None,
                })
                .unwrap();
            }
        });
        assert_eq!(s.poll_round(t3).lease, Some(Err(NetError::NoBufs)));
        s.eth.as_mut().unwrap().device.rx = Some(build_reply(xid, DhcpMessageType::Ack, 15));
        assert_eq!(s.poll_round(Instant::from_millis(3500)).lease, None);
        assert_eq!(s.bad_leases(), 1);
        s.interfaces[1].as_mut().unwrap().iface.routes_mut().update(|r| r.clear());
        assert_eq!(s.poll_round(Instant::from_secs(4)).lease, None);
        assert!(s.interface_addresses(IfaceId::Eth0).is_empty());
        assert_eq!(s.dhcp_retry_at, None);
        return;
    }
    let r3 = s.poll_round(t3);
    assert_eq!(
        r3.lease,
        Some(Ok(Lease::Configured {
            addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24),
            router: Some(Ipv4Address::new(10, 0, 2, 2)),
            dns: [Some(Ipv4Address::new(10, 0, 2, 3)), None, None],
            server: Ipv4Address::new(10, 0, 2, 2),
        }))
    );
    assert_eq!(
        s.interface_addresses(IfaceId::Eth0),
        &[IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24))]
    );
    assert_eq!(
        s.interfaces[1].as_ref().unwrap().iface.routes().get_default_ipv4_route().map(|r| r.via_router),
        Some(IpAddress::Ipv4(Ipv4Address::new(10, 0, 2, 2)))
    );
    assert_eq!(s.eth_default_router(), Some(Ipv4Address::new(10, 0, 2, 2)));
    assert_eq!(s.gateway, Some(Ipv4Address::new(10, 0, 2, 2)));
    // The DHCP renew/rebind timer must reach the worker's poll_at deadline.
    let renew_at = s.poll_at(t3).expect("DHCP renew/rebind timer");
    assert!(renew_at > t3 && renew_at <= t3 + Duration::from_secs(60), "unexpected DHCP deadline: {renew_at:?}");

    // Advance past the 60s lease without server replies -> Deconfigured clears addr & smoltcp route.
    let r4 = s.poll_round(Instant::from_secs(100));
    assert_eq!(r4.lease, Some(Ok(Lease::Deconfigured)));
    assert!(s.interface_addresses(IfaceId::Eth0).is_empty());
    assert!(s.interfaces[1].as_ref().unwrap().iface.routes().get_default_ipv4_route().is_none());
    assert_eq!(s.eth_default_router(), None);
    assert_eq!(s.gateway, None);
}

#[test]
fn ping_transmitted_echo_has_valid_checksum_after_identifier_rewrite() {
    // Linux v6.12 net/ipv4/ping.c:816 (ping_v4_sendmsg) and net/ipv6/ping.c
    // (ping_v6_sendmsg) overwrite the echo identifier and transmit a valid
    // checksum; this guards smoltcp's dispatch-time checksum recomputation.
    use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpProtocol, Ipv4Packet, Ipv6Packet};
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let id = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::IcmpEcho { raw: false }).unwrap();
        let mut req = [0x5a; 16];
        req[0] = if v6 { 128 } else { 8 };
        req[1] = 0;
        // Deliberately wrong checksum and caller-supplied identifier.
        req[2..4].copy_from_slice(&[0x12, 0x34]);
        req[4..6].copy_from_slice(&0xbeefu16.to_be_bytes());
        req[6..8].copy_from_slice(&7u16.to_be_bytes());
        s.send(
            id,
            &req,
            Some(IpEndpoint::new(loopback_addr(v6), 0)),
            Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
            Instant::ZERO,
        )
        .unwrap();
        let ident = s.local_endpoint(id).unwrap().port;
        assert_ne!(ident, 0);
        assert_ne!(ident, 0xbeef);
        let _ = s.poll_round(Instant::ZERO);
        let (rx, _) = s.lo.receive(Instant::ZERO).expect("ping echo request was transmitted");
        rx.consume(|data| {
            if v6 {
                let ip = Ipv6Packet::new_checked(data).unwrap();
                assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
                let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
                assert_eq!(ip.payload()[0], 128);
                assert_eq!(&ip.payload()[4..6], &ident.to_be_bytes());
                assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
            } else {
                let ip = Ipv4Packet::new_checked(data).unwrap();
                assert_eq!(ip.next_header(), IpProtocol::Icmp);
                let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
                assert_eq!(ip.payload()[0], 8);
                assert_eq!(&ip.payload()[4..6], &ident.to_be_bytes());
                assert!(icmp.verify_checksum());
            }
        });
    }
}

#[test]
fn writable_to_tracks_destination_interface_and_payload_capacity() {
    let mut s = stack();
    eth(&mut s, 0);
    let b = budget();
    let lo_dest = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 0);
    let eth_dest = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 0);
    let unroutable = IpEndpoint::new(IpAddress::v4(192, 0, 2, 1), 0);
    let echo = [8, 0, 0, 0, 0x12, 0x34, 0, 1];

    // 1. Unconnected wildcard ping socket with both lo and eth0 handles:
    //    filling lo's 8-slot ICMP TX queue leaves eth0 writable, so
    //    readiness().writable stays true while writable_to(lo) is false.
    let id = s.open(Family::V4, Proto::IcmpEcho { raw: false }).unwrap();
    let preps = [prepare_icmp(b).unwrap(), prepare_icmp(b).unwrap()];
    s.bind(id, BindReq::default(), Preps::Icmp(&mut preps.into_iter()), Instant::ZERO).unwrap();
    assert_eq!(s.socket_count(), 2);
    for _ in 0..8 {
        assert_eq!(s.send(id, &echo, Some(lo_dest), Preps::None, Instant::ZERO), Ok(echo.len()));
    }
    assert_eq!(s.send(id, &echo, Some(lo_dest), Preps::None, Instant::ZERO), Err(NetError::WouldBlock));
    assert!(s.readiness(id).writable, "aggregate POLLOUT stays true while eth0 is writable");
    assert!(!s.writable_to(id, Some(lo_dest), echo.len()), "lo TX is full");
    assert!(s.writable_to(id, Some(eth_dest), echo.len()), "eth0 TX still has space");
    assert!(s.writable_to(id, None, echo.len()), "missing destination fails immediately");
    assert!(s.writable_to(id, Some(unroutable), echo.len()), "unroutable destination fails immediately");
    assert_eq!(s.send(id, &echo, Some(eth_dest), Preps::None, Instant::ZERO), Ok(echo.len()));

    // Draining lo makes lo writable again.
    while s.poll_round(Instant::ZERO).more {}
    assert!(s.writable_to(id, Some(lo_dest), echo.len()));
    assert_eq!(s.send(id, &echo, Some(lo_dest), Preps::None, Instant::ZERO), Ok(echo.len()));
    while s.poll_round(Instant::ZERO).more {}

    // 2. Payload-byte exhaustion on lo while metadata slots are still free:
    //    3000 bytes queued in a 4096-byte TX buffer rejects a 2000-byte send
    //    with WouldBlock, and writable_to reports false until lo drains.
    let mut big_a = [0x5a; 3000];
    big_a[0] = 8;
    big_a[1] = 0;
    let mut big_b = [0x5a; 2000];
    big_b[0] = 8;
    big_b[1] = 0;
    assert_eq!(s.send(id, &big_a, Some(lo_dest), Preps::None, Instant::ZERO), Ok(big_a.len()));
    assert_eq!(s.send(id, &big_b, Some(lo_dest), Preps::None, Instant::ZERO), Err(NetError::WouldBlock));
    assert!(!s.writable_to(id, Some(lo_dest), big_b.len()));
    while s.poll_round(Instant::ZERO).more {}
    assert!(s.writable_to(id, Some(lo_dest), big_b.len()));
    assert_eq!(s.send(id, &big_b, Some(lo_dest), Preps::None, Instant::ZERO), Ok(big_b.len()));
    while s.poll_round(Instant::ZERO).more {}

    // 3. Connected ping socket routes None via peer; SHUT_WR alone wakes waits.
    s.connect(id, lo_dest, None, Instant::ZERO).unwrap();
    for _ in 0..8 {
        assert_eq!(s.send(id, &echo, None, Preps::None, Instant::ZERO), Ok(echo.len()));
    }
    assert!(!s.writable_to(id, None, echo.len()));
    assert!(!s.readiness(id).writable);
    s.shutdown(id, Shut::Wr, Instant::ZERO).unwrap();
    assert!(!s.readiness(id).hup, "SHUT_WR without SHUT_RD does not set hup");
    assert!(s.writable_to(id, None, echo.len()), "SHUT_WR wakes blocked sender for EPIPE");
    assert_eq!(s.send(id, &echo, None, Preps::None, Instant::ZERO), Err(NetError::Pipe));
    s.close(id, false, Instant::ZERO);

    // 4. Unconnected wildcard UDP socket shares the same per-destination query (for C3).
    let udp = s.open(Family::V4, Proto::Udp).unwrap();
    let upreps = [prepare_udp(b, BufSizes::default()).unwrap(), prepare_udp(b, BufSizes::default()).unwrap()];
    s.bind(udp, BindReq::default(), Preps::Udp(&mut upreps.into_iter()), Instant::ZERO).unwrap();
    let lo_udp = IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 9999);
    let eth_udp = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 9999);
    for _ in 0..32 {
        assert_eq!(s.send(udp, b"x", Some(lo_udp), Preps::None, Instant::ZERO), Ok(1));
    }
    assert_eq!(s.send(udp, b"x", Some(lo_udp), Preps::None, Instant::ZERO), Err(NetError::WouldBlock));
    assert!(s.readiness(udp).writable);
    assert!(!s.writable_to(udp, Some(lo_udp), 1));
    assert!(s.writable_to(udp, Some(eth_udp), 1));
    s.close(udp, false, Instant::ZERO);
}

#[test]
fn simultaneous_close_keeps_buffers_until_closing_ack_reaches_device() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct WireCtrl {
        hold_rx: AtomicBool,
        drop_all: AtomicBool,
    }
    struct PairWire {
        rx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        ctrl: Arc<WireCtrl>,
        mac: [u8; 6],
    }
    impl NetDevice for PairWire {
        fn info(&self) -> NetInfo {
            NetInfo { mac: self.mac, mtu: 1500, link_up: true }
        }
        fn tx_ready(&self) -> bool {
            true
        }
        fn receive(&mut self, buf: &mut [u8; ETH_FRAME_MAX]) -> Option<usize> {
            if self.ctrl.hold_rx.load(Ordering::Relaxed) {
                return None;
            }
            let frame = self.rx.lock().unwrap().pop_front()?;
            buf[..frame.len()].copy_from_slice(&frame);
            Some(frame.len())
        }
        fn transmit<R>(&mut self, len: usize, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, TxError> {
            let mut frame = [0u8; ETH_FRAME_MAX];
            let res = f(&mut frame[..len]);
            if !self.ctrl.drop_all.load(Ordering::Relaxed) {
                self.tx.lock().unwrap().push_back(frame[..len].to_vec());
            }
            Ok(res)
        }
        fn reclaim(&mut self) -> usize {
            0
        }
    }
    let q_a = Arc::new(Mutex::new(VecDeque::new()));
    let q_b = Arc::new(Mutex::new(VecDeque::new()));
    let ca = Arc::new(WireCtrl::default());
    let cb = Arc::new(WireCtrl::default());
    let mut a = Stack::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 559).unwrap();
    let mut b = Stack::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 560).unwrap();
    a.attach_eth(
        PairWire { rx: q_a.clone(), tx: q_b.clone(), ctrl: ca.clone(), mac: [2, 0, 0, 0, 0, 1] },
        EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24), router: None },
        Instant::ZERO,
        559,
    )
    .unwrap();
    b.attach_eth(
        PairWire { rx: q_b, tx: q_a, ctrl: cb.clone(), mac: [2, 0, 0, 0, 0, 2] },
        EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 2), 24), router: None },
        Instant::ZERO,
        560,
    )
    .unwrap();

    let tcp_state = |s: &Stack<PairWire>, id: SockId| -> Option<tcp::State> {
        let e = s.entries[id.index()].as_ref()?;
        let h = e.handles[1]?;
        Some(s.interfaces[1].as_ref()?.sockets.get::<tcp::Socket>(h).state())
    };
    let wire_steps = |a: &mut Stack<PairWire>, b: &mut Stack<PairWire>, now: &mut i64, n: usize| {
        for _ in 0..n {
            let _ = a.poll_round(Instant::from_millis(*now));
            let _ = b.poll_round(Instant::from_millis(*now));
            *now += 1;
        }
    };

    let ba = budget();
    let bb = budget();
    let sizes = BufSizes { rx: 4096, tx: 4096 };
    let l = b.open(Family::V4, Proto::Tcp).unwrap();
    b.bind(
        l,
        BindReq { addr: Some(IpAddress::v4(10, 0, 0, 2)), port: 1234, ..BindReq::default() },
        Preps::None,
        Instant::ZERO,
    )
    .unwrap();
    b.listen(l, 0, sizes, &mut [prepare_tcp(bb, sizes).unwrap()].into_iter(), Instant::ZERO).unwrap();
    let c = a.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(
        a.connect(
            c,
            IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234),
            Some(ConnectPrep::Tcp(prepare_tcp(ba, sizes).unwrap())),
            Instant::ZERO,
        ),
        Err(NetError::InProgress)
    );
    let mut now = 0;
    wire_steps(&mut a, &mut b, &mut now, 16);
    let (server, _) = b.accept(l).unwrap();
    let client_port = a.local_endpoint(c).unwrap().port;
    assert_eq!(tcp_state(&a, c), Some(tcp::State::Established));
    assert_eq!(tcp_state(&b, server), Some(tcp::State::Established));

    // Hold inbound frames on `b` while both sides close so both FINs leave
    // their devices before either side ingests the peer's FIN (true simultaneous close).
    cb.hold_rx.store(true, Ordering::Relaxed);
    a.close(c, false, Instant::from_millis(now));
    b.close(server, false, Instant::from_millis(now));
    let _ = a.poll_round(Instant::from_millis(now));
    let _ = b.poll_round(Instant::from_millis(now));
    assert_eq!(tcp_state(&a, c), Some(tcp::State::FinWait1));
    assert_eq!(tcp_state(&b, server), Some(tcp::State::FinWait1));
    // Sending our FIN in FinWait1 must not set fin_ack_sent (kills widening to FinWait1).
    assert!(!a.entries[c.index()].as_ref().unwrap().fin_ack_sent);
    assert!(!b.entries[server.index()].as_ref().unwrap().fin_ack_sent);
    cb.hold_rx.store(false, Ordering::Relaxed);

    // Clear `a`'s neighbor cache and drop `a -> b` frames so `a` cannot emit
    // its Closing ACK when `b`'s FIN arrives, while `b -> a` still arrives.
    a.configure_eth(Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24)), None).unwrap();
    ca.drop_all.store(true, Ordering::Relaxed);

    // `a` ingests `b`'s FIN: FinWait1 -> Closing, with its ACK blocked by missing ARP.
    let _ = a.poll_round(Instant::from_millis(now));
    assert_eq!(tcp_state(&a, c), Some(tcp::State::Closing));
    assert!(!a.entries[c.index()].as_ref().unwrap().fin_ack_sent);
    assert_eq!(ba.used(), 8192);

    // `b` ingests `a`'s FIN: FinWait1 -> Closing, and emits its Closing ACK to `a`.
    let _ = b.poll_round(Instant::from_millis(now));
    assert_eq!(tcp_state(&b, server), Some(tcp::State::Closing));
    assert!(b.entries[server.index()].as_ref().unwrap().fin_ack_sent);
    // `b` stays in Closing with its buffers held while its own FIN is unacknowledged.
    assert_eq!(bb.used(), 8192);

    // `a` ingests `b`'s ACK: Closing -> TimeWait while `a`'s Closing ACK never
    // left `a`'s device. `a` must keep its buffers (kills widening to FinWait1).
    let _ = a.poll_round(Instant::from_millis(now));
    assert_eq!(tcp_state(&a, c), Some(tcp::State::TimeWait));
    assert!(!a.entries[c.index()].as_ref().unwrap().fin_ack_sent);
    assert_eq!(ba.used(), 8192);
    assert!(!a.time_wait_ports().any(|(p, _)| p == client_port));

    // Unblock `a -> b` and advance to retransmission: `b` (in Closing)
    // retransmits FIN+ACK, `a` resolves ARP and sends its final ACK in
    // TimeWait (reaping `a`), and `b` ingests `a`'s ACK (`Closing -> TimeWait`,
    // emitting nothing in TimeWait) and reaps immediately because its Closing
    // ACK was counted (kills reverting to TimeWait-only).
    ca.drop_all.store(false, Ordering::Relaxed);
    now += 1;
    wire_steps(&mut a, &mut b, &mut now, 16);
    now = 2000;
    wire_steps(&mut a, &mut b, &mut now, 16);
    assert_eq!(ba.used(), 0);
    assert_eq!(bb.used(), 0);
    assert!(a.time_wait_ports().any(|(p, _)| p == client_port));
    assert!(b.time_wait_ports().any(|(p, _)| p == 1234));
    b.close(l, false, Instant::from_millis(now));
}
