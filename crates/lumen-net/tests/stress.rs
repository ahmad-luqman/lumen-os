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
        for (min, max) in [(0, 50), (50, 49)] {
            assert_eq!(s.set_local_port_range(min, max), Err(NetError::Inval));
            assert_eq!(s.local_port_range(), (40000, 40001));
        }
        s.set_local_port_range(65535, 65535).unwrap();
        s.bind(id, BindReq::default(), Preps::None, at(0)).unwrap();
        assert_eq!(s.local_endpoint(id).unwrap().port, 65535);
        s.set_local_port_range(1, 1).unwrap();
        let id = s.open(family, Proto::Tcp).unwrap();
        s.bind(id, BindReq::default(), Preps::None, at(0)).unwrap();
        assert_eq!(s.local_endpoint(id).unwrap().port, 1);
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
        assert!(pairs.len() >= 2);
        for (c, a) in pairs {
            s.close(c, true, at(now));
            s.close(a, true, at(now));
        }
        steps(&mut s, &mut now, 16);
        assert_eq!(s.port_count(), 0);
        assert_eq!(b.used(), 0);
    }
}

#[test]
fn persistent_tcp_listener_recycles_closed_connections_in_a_small_range() {
    for address in tcp_addresses() {
        for close_mode in 0..3 {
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
                    assert_ne!(close_mode, 2, "server closes first, so client ports must be free");
                    retries += 1;
                    now += 1500;
                    steps(&mut s, &mut now, 1);
                    result = s.connect(c, remote, Some(prep(b)), at(now));
                }
                assert_eq!(result, Err(NetError::InProgress), "{address:?} mode={close_mode}");
                assert!((40000..=40003).contains(&s.local_endpoint(c).unwrap().port));
                steps(&mut s, &mut now, 16);
                let (a, _) = s.accept(l).unwrap();
                for (owner, iface, count) in s.shortfalls().to_vec() {
                    for _ in 0..count {
                        s.refill(owner, iface, prepare_tcp(b, BufSizes::default()).unwrap(), at(now)).unwrap();
                    }
                }
                if close_mode == 0 {
                    s.close(c, false, at(now));
                    s.close(a, false, at(now));
                } else {
                    let (first, second) = if close_mode == 1 { (c, a) } else { (a, c) };
                    s.shutdown(first, Shut::RdWr, at(now)).unwrap();
                    steps(&mut s, &mut now, 16);
                    s.shutdown(second, Shut::RdWr, at(now)).unwrap();
                    s.close(c, false, at(now));
                    s.close(a, false, at(now));
                }
                steps(&mut s, &mut now, 16);
            }
            if close_mode != 2 {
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
