//! #545: distinguish transient LISTEN capacity from retained connection charges.
mod support;
use lumen_net::*;
use support::*;

#[test]
fn listener_refill_recovers_after_budget_pressure() {
    for v6 in [false, true] {
        let mut s = stack();
        let sizes = BufSizes::default();
        let charge = sizes.rx + sizes.tx;
        // Six pool buffers plus the client leave no room for a replacement.
        let b = budget_of(7 * charge);
        let mut now = 0;
        let (l, c, peer) = default_pair(&mut s, b, addr(v6), &mut now);
        assert_eq!(b.used(), b.limit());
        assert_eq!(s.shortfalls(), &[(l, IfaceId::Lo, 1)]);
        assert!(matches!(prepare_tcp(b, sizes), Err(NetError::NoBufs)));
        assert_eq!(b.used(), b.limit());
        // Reset the accepted connection but keep the listener alive.
        s.send(c, b"unread", None, Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 16);
        assert_eq!(s.tcp_recv_queue(peer), 6);
        s.close(peer, false, at(now));
        steps(&mut s, &mut now, 16);
        assert_eq!(s.take_error(c), Some(NetError::ConnReset));
        s.close(c, false, at(now));
        steps(&mut s, &mut now, 16);
        assert_eq!(b.used(), 5 * charge);
        assert!(s.refill(l, IfaceId::Lo, prepare_tcp(b, sizes).unwrap(), at(now)).unwrap());
        assert!(s.shortfalls().is_empty());
        assert_eq!(b.used(), 6 * charge);
        // A recovered listener must actually accept another connection.
        let (c, peer) = connect_accept(&mut s, b, l, &mut now);
        assert_eq!(s.shortfalls(), &[(l, IfaceId::Lo, 1)]);
        s.close(c, true, at(now));
        s.close(peer, true, at(now));
        s.close(l, false, at(now));
        steps(&mut s, &mut now, 32);
        assert_eq!(b.used(), 0);
        assert_eq!(s.socket_count(), 0);
        assert_eq!(s.port_count(), 0);
    }
}

#[test]
fn hundred_tcp_pairs_fit_when_creation_pools_do_not_overlap() {
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let sizes = BufSizes::default();
        let charge = sizes.rx + sizes.tx;
        let mut now = 0;
        // Repeat on the same stack and budget to expose retained charges.
        for _ in 0..2 {
            let mut pairs = Vec::new();
            for _ in 0..100 {
                let (l, c, peer) = default_pair(&mut s, b, addr(v6), &mut now);
                assert!(b.used() <= b.limit());
                // Like CreateTCPAcceptBindSocketPair, close the creation listener.
                s.close(l, false, at(now));
                pairs.push((c, peer));
                assert_eq!(b.used(), pairs.len() * 2 * charge);
            }
            assert_eq!(b.used(), 100 * 2 * charge); // = 25 MiB at default sizes
            assert_eq!(s.socket_count(), 200);
            for (c, peer) in pairs {
                s.send(c, b"abc", None, Preps::None, at(now)).unwrap();
                steps(&mut s, &mut now, 16);
                assert_eq!(s.tcp_recv_queue(peer), 3);
                s.close(peer, false, at(now));
                steps(&mut s, &mut now, 16);
                assert_eq!(s.take_error(c), Some(NetError::ConnReset));
                s.close(c, false, at(now));
            }
            steps(&mut s, &mut now, 32);
            assert_eq!(b.used(), 0);
            assert_eq!(s.socket_count(), 0);
            assert_eq!(s.port_count(), 0);
        }
    }
}

#[test]
fn local_port_range_changes_and_exhaustion_errors() {
    for v6 in [false, true] {
        let mut s = stack();
        let family = Family::of(addr(v6));
        assert_eq!(s.local_port_range(), (32768, 60999));
        s.set_local_port_range(40000, 40001).unwrap();
        for port in 40000..=40001 {
            let id = s.open(family, Proto::Tcp).unwrap();
            s.bind(id, BindReq::default(), Preps::None, at(0)).unwrap();
            assert_eq!(s.local_endpoint(id).unwrap().port, port);
        }
        let id = s.open(family, Proto::Tcp).unwrap();
        assert_eq!(s.bind(id, BindReq::default(), Preps::None, at(0)), Err(NetError::AddrInUse));
        assert_eq!(
            s.connect(id, IpEndpoint::new(addr(v6), 1234), Some(prep(budget())), at(0)),
            Err(NetError::AddrNotAvail)
        );
        for (min, max) in [(0, 50), (1023, 40050), (40050, 40049)] {
            assert_eq!(s.set_local_port_range(min, max), Err(NetError::Inval));
            assert_eq!(s.local_port_range(), (40000, 40001));
        }
        s.set_local_port_range(65535, 65535).unwrap();
        s.bind(id, BindReq::default(), Preps::None, at(0)).unwrap();
        assert_eq!(s.local_endpoint(id).unwrap().port, 65535);
        s.set_local_port_range(1024, 1024).unwrap();
        let id = s.open(family, Proto::Tcp).unwrap();
        s.bind(id, BindReq::default(), Preps::None, at(0)).unwrap();
        assert_eq!(s.local_endpoint(id).unwrap().port, 1024);
    }
}

fn tcp_addresses() -> [IpAddress; 3] {
    [addr(false), addr(true), IpAddress::Ipv6(Ipv6Address::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1))]
}

#[test]
fn tcp_pair_exhaustion_reaches_bind_even_with_an_odd_port_range() {
    for address in tcp_addresses() {
        let mut s = stack();
        let b = budget();
        let mut now = 0;
        s.set_local_port_range(40000, 40004).unwrap();
        let mut pairs = Vec::new();
        loop {
            let l = s.open(Family::of(address), Proto::Tcp).unwrap();
            let result = s.bind(l, BindReq { addr: Some(address), ..BindReq::default() }, Preps::None, at(now));
            if result == Err(NetError::AddrInUse) {
                s.close(l, false, at(now));
                break;
            }
            result.unwrap();
            let pool: Vec<_> = (0..6).map(|_| prepare_tcp(b, BufSizes::default()).unwrap()).collect();
            s.listen(l, 5, BufSizes::default(), &mut pool.into_iter(), at(now)).unwrap();
            pairs.push(connect_accept(&mut s, b, l, &mut now));
            s.close(l, false, at(now));
            assert!(pairs.len() <= 5);
        }
        assert_eq!(pairs.len(), 3);
        for (c, a) in pairs {
            s.close(c, true, at(now));
            s.close(a, true, at(now));
        }
        steps(&mut s, &mut now, 16);
        assert_eq!(s.port_count(), 0);
        assert_eq!(b.used(), 0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseMode {
    Simultaneous,
    ClientFirst,
    ServerFirst,
}

#[test]
fn persistent_tcp_listener_recycles_closed_connections_in_a_small_range() {
    for address in tcp_addresses() {
        for close_mode in [CloseMode::Simultaneous, CloseMode::ClientFirst, CloseMode::ServerFirst] {
            let mut s = stack();
            let b = budget();
            let mut now = 0;
            s.set_local_port_range(40000, 40003).unwrap();
            let l = default_listener(&mut s, b, address, now);
            let remote = s.local_endpoint(l).unwrap();
            let mut retries = 0;
            for _ in 0..12 {
                let c = s.open(Family::of(address), Proto::Tcp).unwrap();
                let mut result = s.connect(c, remote, Some(prep(b)), at(now));
                if result == Err(NetError::AddrNotAvail) {
                    // Same retry interval as NewSocketSleep in gVisor.
                    assert_ne!(close_mode, CloseMode::ServerFirst, "server closes first, so client ports must be free");
                    retries += 1;
                    now += 1500;
                    steps(&mut s, &mut now, 1);
                    result = s.connect(c, remote, Some(prep(b)), at(now));
                }
                assert_eq!(result, Err(NetError::InProgress), "{address:?} mode={close_mode:?}");
                assert!((40000..=40003).contains(&s.local_endpoint(c).unwrap().port));
                steps(&mut s, &mut now, 16);
                let (a, _) = s.accept(l).unwrap();
                refill(&mut s, b, BufSizes::default(), at(now));
                if close_mode == CloseMode::Simultaneous {
                    s.close(c, false, at(now));
                    s.close(a, false, at(now));
                } else {
                    let (first, second) = if close_mode == CloseMode::ClientFirst { (c, a) } else { (a, c) };
                    s.shutdown(first, Shut::RdWr, at(now)).unwrap();
                    steps(&mut s, &mut now, 16);
                    s.shutdown(second, Shut::RdWr, at(now)).unwrap();
                    s.close(c, false, at(now));
                    s.close(a, false, at(now));
                }
                steps(&mut s, &mut now, 16);
            }
            if close_mode != CloseMode::ServerFirst {
                assert!(retries > 0);
            }
            s.close(l, false, at(now));
            now += 11000;
            steps(&mut s, &mut now, 16);
            assert_eq!(s.port_count(), 0);
            assert_eq!(b.used(), 0);
        }
    }
}

#[test]
fn ephemeral_range_is_shared_across_v4_v6_and_mapped_sockets() {
    let mut s = stack();
    s.set_local_port_range(40000, 40002).unwrap();
    for (index, address) in tcp_addresses().into_iter().enumerate() {
        let id = s.open(Family::of(address), Proto::Tcp).unwrap();
        s.bind(id, BindReq { addr: Some(address), ..BindReq::default() }, Preps::None, at(0)).unwrap();
        assert_eq!(s.local_endpoint(id).unwrap().port, 40000 + index as u16);
    }
    for address in tcp_addresses() {
        let id = s.open(Family::of(address), Proto::Tcp).unwrap();
        assert_eq!(s.bind(id, BindReq::default(), Preps::None, at(0)), Err(NetError::AddrInUse));
    }
}

#[test]
fn udp_autobind_exhaustion_is_distinct_from_backpressure() {
    assert_eq!(NetError::PortsExhausted.to_errno(), Some(11));
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        s.set_local_port_range(40000, 40000).unwrap();
        bind_udp(&mut s, b, None, 40000, v6);
        let explicit = s.open(Family::of(addr(v6)), Proto::Udp).unwrap();
        let mut preps = [udp(b), udp(b)].into_iter();
        assert_eq!(s.bind(explicit, BindReq::default(), Preps::Udp(&mut preps), at(0)), Err(NetError::AddrInUse));
        let remote = IpEndpoint::new(addr(v6), 1234);
        let c = s.open(Family::of(remote.addr), Proto::Udp).unwrap();
        assert_eq!(s.connect(c, remote, Some(ConnectPrep::Udp(udp(b))), at(0)), Err(NetError::PortsExhausted));
        let c = s.open(Family::of(remote.addr), Proto::Udp).unwrap();
        let mut preps = [udp(b), udp(b)].into_iter();
        assert_eq!(s.send(c, b"x", Some(remote), Preps::Udp(&mut preps), at(0)), Err(NetError::PortsExhausted));
    }
}

#[test]
fn tcp_connect_uses_the_last_and_only_free_candidate() {
    let mut s = stack();
    let b = budget();
    s.set_local_port_range(40000, 40002).unwrap();
    for port in 40000..40002 {
        let c = s.open(Family::V4, Proto::Tcp).unwrap();
        s.bind(c, BindReq { port, ..BindReq::default() }, Preps::None, at(0)).unwrap();
    }
    let c = connect(&mut s, b, IpEndpoint::new(addr(false), 1234), 0);
    assert_eq!(s.local_endpoint(c).unwrap().port, 40002);
    // A one-port inclusive range must also visit its sole candidate.
    let mut s = stack();
    s.set_local_port_range(40002, 40002).unwrap();
    let c = connect(&mut s, b, IpEndpoint::new(addr(false), 1234), 0);
    assert_eq!(s.local_endpoint(c).unwrap().port, 40002);
}

#[test]
fn ethernet_time_wait_cannot_recycle_after_one_second() {
    let (mut client, mut server, _, _) = wire_stacks();
    let b = budget();
    let remote = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234);
    let l = listener(&mut server, b, Some(remote.addr), false, false, remote.port, 1);
    client.set_local_port_range(40000, 40000).unwrap();
    let c = connect(&mut client, b, remote, 0);
    let mut now = 0;
    wire_steps(&mut client, &mut server, &mut now, 32);
    let (a, _) = server.accept(l).unwrap();
    client.shutdown(c, Shut::Wr, at(now)).unwrap();
    wire_steps(&mut client, &mut server, &mut now, 16);
    server.shutdown(a, Shut::Wr, at(now)).unwrap();
    client.close(c, false, at(now));
    server.close(a, false, at(now));
    wire_steps(&mut client, &mut server, &mut now, 32);
    assert_eq!(client.socket_count(), 0);
    assert_eq!(client.port_count(), 1);
    now += 1500;
    wire_steps(&mut client, &mut server, &mut now, 1);
    let c = client.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(client.connect(c, remote, Some(prep(b)), at(now)), Err(NetError::AddrNotAvail));
}
