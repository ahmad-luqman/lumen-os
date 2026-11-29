mod support;
use lumen_net::*;
use std::sync::atomic::Ordering;
use support::*;
fn at(ms: i64) -> Instant {
    Instant::from_millis(ms)
}
fn echo(id: u16) -> [u8; 12] {
    let mut data = [8, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4];
    data[4..6].copy_from_slice(&id.to_be_bytes());
    smoltcp::wire::Icmpv4Packet::new_unchecked(&mut data[..]).fill_checksum();
    data
}
fn ping(s: &mut Stack<Wire>, b: &'static Budget, raw: bool, dst: IpAddress, ident: u16) -> SockId {
    let id = s.open(Family::V4, Proto::IcmpEcho { raw }).unwrap();
    let preps: Vec<_> = (0..s.preps_needed(id, PrepFor::Send(Some(IpEndpoint::new(dst, 0)))))
        .map(|_| prepare_icmp(b).unwrap())
        .collect();
    s.send(id, &echo(ident), Some(IpEndpoint::new(dst, 0)), Preps::Icmp(&mut preps.into_iter()), at(0)).unwrap();
    id
}
#[test]
fn probe_ping_lo_while_dhcp_pending() {
    // Linux v6.12 net/ipv4/ping.c, ping_v4_sendmsg:816 uses the socket
    // identifier. Lack of an Ethernet lease must not affect loopback ping.
    let (wire, _) = Wire::pair();
    let mut s = stack();
    let b = budget();
    s.attach_eth(wire, EthConfig::Dhcp, at(0), 1).unwrap();
    let id = ping(&mut s, b, false, addr(false), 17);
    let mut now = 0;
    steps(&mut s, &mut now, 12);
    let mut data = [0; 32];
    assert_eq!(s.recv(id, &mut data, false).unwrap().full_len, 12);
    assert_eq!(data[0], 0);
    assert_eq!(u16::from_be_bytes([data[4], data[5]]), s.local_endpoint(id).unwrap().port);
}
#[test]
fn probe_ping_survives_address_loss() {
    let (mut s, _, _, _) = wire_stacks();
    let b = budget();
    let id = ping(&mut s, b, false, addr(false), 17);
    s.configure_eth(None, None).unwrap();
    let mut now = 0;
    steps(&mut s, &mut now, 12);
    assert_eq!(s.recv(id, &mut [0; 32], false).unwrap().full_len, 12);
    assert_eq!(s.take_error(id), None);
}
#[test]
fn raw_ping_headers_follow_each_received_destination_and_identifiers_are_shared() {
    // Linux v6.12 net/ipv4/ping.c, ping_get_port:78-103 reserves ping
    // identifiers; net/ipv4/raw.c, raw_v4_match:119-129 and raw_v4_input:
    // 174-193 deliver to every matching raw socket without identifier ownership.
    // raw_rcv:311-322 retains the received IP header, including its destination.
    let mut s = stack();
    let b = budget();
    let p = ping(&mut s, b, false, addr(false), 100);
    let ident = s.local_endpoint(p).unwrap().port;
    let alias = IpAddress::v4(127, 0, 0, 2);
    let r = ping(&mut s, b, true, alias, ident);
    let r2 = ping(&mut s, b, true, alias, ident);
    assert_eq!(s.port_count(), 1, "raw sockets do not reserve identifiers");
    let mut now = 0;
    steps(&mut s, &mut now, 16);
    for id in [r, r2] {
        let mut requests = 0;
        let mut replies = 0;
        let mut data = [0; 64];
        while let Ok(received) = s.recv(id, &mut data, false) {
            assert_eq!(received.full_len, 32);
            let header = smoltcp::wire::Ipv4Packet::new_checked(&data[..received.full_len]).unwrap();
            assert!(header.verify_checksum());
            if data[20] == 8 && header.dst_addr() == Ipv4Address::new(127, 0, 0, 2) {
                requests += 1;
            }
            if data[20] == 0 && header.src_addr() == Ipv4Address::new(127, 0, 0, 2) {
                replies += 1;
            }
        }
        assert_eq!((requests, replies), (2, 2));
    }
}
#[test]
fn closing_syn_sent_or_closed_releases_all_resources_without_arp() {
    // Linux v6.12 net/ipv4/tcp.c, new_state:2950 and __tcp_close:3076-3078.
    for timeout in [false, true] {
        let (mut s, _, control, _) = wire_stacks();
        control.drop_all.store(true, Ordering::Relaxed);
        let b = budget();
        let id = connect(&mut s, b, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
        let _ = s.poll_round(at(0));
        if timeout {
            let _ = s.poll_round(at(127_000));
            assert_eq!(s.take_error(id), Some(NetError::HostUnreach));
        }
        s.close(id, false, at(127_001));
        assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
    }
}
#[test]
fn deadline_aborted_orphan_does_not_wait_forever_for_arp_or_tx_capacity() {
    // Lumen deviation: bounded orphan cleanup, including an unsent reset.
    for (blocked, reset) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut s, mut peer, control, _) = wire_stacks();
        let b = budget();
        let pb = budget();
        let l = listener(&mut peer, pb, None, false, false, 1234, 0);
        let c = connect(&mut s, b, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
        let mut now = 0;
        wire_steps(&mut s, &mut peer, &mut now, 30);
        peer.accept(l).unwrap();
        control.drop_all.store(true, Ordering::Relaxed);
        s.send(c, b"pending", None, Preps::None, at(now)).unwrap();
        s.close(c, reset, at(now));
        control.block.store(blocked, Ordering::Relaxed);
        let _ = s.poll_round(at(now + 60_001));
        let _ = s.poll_round(at(now + 60_002));
        assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
    }
}
#[test]
fn half_close_then_idle_or_streaming_close_starts_a_fresh_orphan_deadline() {
    // Linux v6.12 net/ipv4/tcp.c, __tcp_close:3164-3180 starts the orphan
    // FIN-WAIT-2 timer at close; tcp_input.c tcp_rcv_state_process:6888-6915
    // only arms it on entry for an already orphaned socket.
    for streaming in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(false);
        s.shutdown(c, Shut::Wr, at(now)).unwrap();
        steps(&mut s, &mut now, 20);
        for _ in 0..70 {
            now += 1000;
            if streaming {
                s.send(peer, b"stream", None, Preps::None, at(now)).unwrap();
            }
            steps(&mut s, &mut now, 8);
            if streaming {
                assert_eq!(s.recv(c, &mut [0; 8], false).unwrap().copied, 6);
            }
        }
        s.close(c, false, at(now));
        steps(&mut s, &mut now, 8);
        assert_eq!(s.recv(peer, &mut [0; 8], false).unwrap().copied, 0);
        assert_eq!(s.take_error(peer), None);
        now += 5000;
        s.close(peer, false, at(now));
        steps(&mut s, &mut now, 20);
    }
}
#[test]
fn slow_reader_receives_all_64k_after_close() {
    // Linux v6.12 net/ipv4/tcp_timer.c, tcp_orphan_retries:148-161:
    // retransmission failure, not time since close, ends FIN-WAIT-1.
    let mut s = stack();
    let b = budget();
    let l = listener(&mut s, b, Some(addr(false)), false, false, 1234, 0);
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    let prep = prepare_tcp(b, BufSizes { rx: 4096, tx: 65536 }).unwrap();
    assert_eq!(
        s.connect(c, IpEndpoint::new(addr(false), 1234), Some(ConnectPrep::Tcp(prep)), at(0)),
        Err(NetError::InProgress)
    );
    let mut now = 0;
    steps(&mut s, &mut now, 20);
    let (peer, _) = s.accept(l).unwrap();
    let payload: Vec<_> = (0..65536).map(|i| (i % 251) as u8).collect();
    assert_eq!(s.send(c, &payload, None, Preps::None, at(now)), Ok(payload.len()));
    s.close(c, false, at(now));
    let mut got = Vec::new();
    let mut buf = [0; 1024];
    let mut eof = false;
    for _ in 0..100 {
        now += 1000;
        steps(&mut s, &mut now, 8);
        match s.recv(peer, &mut buf, false) {
            Ok(r) if r.copied == 0 => {
                eof = true;
                break;
            }
            Ok(r) => got.extend_from_slice(&buf[..r.copied]),
            Err(NetError::WouldBlock) => (),
            Err(e) => panic!("slow reader failed at {} bytes: {e:?}", got.len()),
        }
    }
    assert_eq!(got, payload);
    assert!(eof);
    assert_eq!(s.take_error(peer), None);
}
fn keep(s: &mut Stack<Wire>, c: SockId, idle: u64, intvl: u64, count: u32, now: i64) {
    for opt in [
        NetOpt::KeepIdle(Duration::from_secs(idle)),
        NetOpt::KeepIntvl(Duration::from_secs(intvl)),
        NetOpt::KeepCnt(count),
        NetOpt::KeepAlive(true),
    ] {
        s.set_opt(c, opt, at(now)).unwrap();
    }
}
#[test]
fn late_keepalive_poll_probes_a_live_peer_instead_of_timing_out() {
    // Linux v6.12 net/ipv4/tcp_timer.c, tcp_keepalive_timer:806-820:
    // failure counts actual unanswered probes, not elapsed intervals.
    let (mut s, _, _, c, peer, mut now) = pair(false);
    keep(&mut s, c, 1, 1, 1, now);
    now += 10_000;
    assert!(s.poll_round(at(now)).more, "late poll must emit the first probe");
    steps(&mut s, &mut now, 10);
    assert_eq!(s.take_error(c), None);
    s.send(peer, b"alive", None, Preps::None, at(now)).unwrap();
    steps(&mut s, &mut now, 10);
    assert_eq!(s.recv(c, &mut [0; 16], false).unwrap().copied, 5);
}
#[test]
fn probe_keepalive_retuned_after_enable() {
    // Linux v6.12 net/ipv4/tcp.c, tcp_sock_set_keepidle_locked:3612-3631.
    // smoltcp cannot re-arm an existing timer: Lumen waits for real probes
    // on that timer, instead of timing out at a fictional earlier deadline.
    for (idle, intvl, count) in [(60, 10, 3), (1, 1, 1)] {
        let (mut s, _, _, c, peer, mut now) = pair(false);
        s.set_opt(c, NetOpt::KeepAlive(true), at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        now += 100_000;
        keep(&mut s, c, idle, intvl, count, now);
        for _ in 0..800 {
            now += 10_000;
            steps(&mut s, &mut now, 8);
            assert_eq!(s.take_error(c), None);
            assert!(!s.readiness(c).hup);
        }
        s.send(peer, b"ok", None, Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        assert_eq!(s.recv(c, &mut [0; 8], false).unwrap().copied, 2);
    }
}
#[test]
fn keepalive_timeout_preserves_unread_data_error_eof_and_wake() {
    // Linux v6.12 net/ipv4/tcp.c, tcp_recvmsg_locked:2626-2669;
    // tcp_timer.c, tcp_keepalive_timer:806-820 (count sent probes).
    let (mut s, mut peer, control, _) = wire_stacks();
    let b = budget();
    let l = listener(&mut peer, b, None, false, false, 1234, 0);
    let c = connect(&mut s, b, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
    let mut now = 0;
    wire_steps(&mut s, &mut peer, &mut now, 20);
    let (p, _) = peer.accept(l).unwrap();
    peer.send(p, b"unread", None, Preps::None, at(now)).unwrap();
    wire_steps(&mut s, &mut peer, &mut now, 20);
    control.drop_all.store(true, Ordering::Relaxed);
    keep(&mut s, c, 1, 1, 3, now);
    s.changed();
    for _ in 0..5 {
        let _ = s.poll_round(at(now));
        now += 1000;
    }
    assert!(s.changed().contains(&c));
    assert!(s.readiness(c).error);
    let mut data = [0; 8];
    assert_eq!(s.recv(c, &mut data, false).unwrap().copied, 6);
    assert_eq!(&data[..6], b"unread");
    assert_eq!(s.recv(c, &mut data, false), Err(NetError::TimedOut));
    assert_eq!(s.recv(c, &mut data, false).unwrap().copied, 0);
    let _ = s.poll_round(at(now + 10_000));
    assert_eq!(s.take_error(c), None);
    assert!(s.poll_at(at(now + 10_000)).is_none_or(|d| d > at(now + 10_000)));
}
#[test]
fn keepalive_after_reset_or_time_wait_has_no_second_error_or_poll_spin() {
    for reset in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(false);
        s.send(peer, b"preserved", None, Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        if reset {
            s.close(peer, true, at(now));
        } else {
            s.shutdown(c, Shut::Wr, at(now)).unwrap();
            steps(&mut s, &mut now, 8);
            s.close(peer, false, at(now));
        }
        steps(&mut s, &mut now, 8);
        assert_eq!(s.take_error(c), if reset { Some(NetError::ConnReset) } else { None });
        keep(&mut s, c, 1, 1, 1, now);
        now += 20_000;
        steps(&mut s, &mut now, 8);
        assert_eq!(s.take_error(c), None);
        let mut buf = [0; 16];
        assert_eq!(s.recv(c, &mut buf, false).unwrap().copied, 9);
        assert_eq!(&buf[..9], b"preserved");
        assert_eq!(s.recv(c, &mut buf, false).unwrap().copied, 0);
        steps(&mut s, &mut now, 2);
        assert!(s.poll_at(at(now)).is_none_or(|d| d > at(now)));
        if reset {
            assert_eq!(s.connect(c, IpEndpoint::new(addr(false), 1234), None, at(now)), Err(NetError::ConnAborted));
            steps(&mut s, &mut now, 2);
            assert!(s.poll_at(at(now)).is_none_or(|d| d > at(now)));
        }
    }
}
#[test]
fn received_fin_suppresses_later_reset_on_recv_but_preserves_so_error() {
    // Linux v6.12 net/ipv4/tcp.c, tcp_recvmsg_locked:2664-2669 checks
    // SOCK_DONE before sk_err; tcp_input.c, tcp_reset:4541-4543 sets EPIPE.
    let (mut s, _, _, c, peer, mut now) = pair(false);
    s.send(peer, b"tail", None, Preps::None, at(now)).unwrap();
    s.shutdown(peer, Shut::Wr, at(now)).unwrap();
    steps(&mut s, &mut now, 10);
    s.close(peer, true, at(now));
    steps(&mut s, &mut now, 10);
    assert_eq!(s.recv(c, &mut [0; 8], false).unwrap().copied, 4);
    assert_eq!(s.recv(c, &mut [0; 8], false).unwrap().copied, 0);
    assert_eq!(s.take_error(c), Some(NetError::Pipe));
}
#[test]
fn tcp_ticket_prefix_consumes_only_successfully_copied_bytes() {
    // Linux v6.12 net/ipv4/tcp.c, tcp_recvmsg_locked:2740-2782 advances
    // copied/seq only for bytes copied; UDP consumes the complete skb.
    let (mut s, _, _, c, peer, mut now) = pair(false);
    s.send(peer, b"0123456789", None, Preps::None, at(now)).unwrap();
    steps(&mut s, &mut now, 8);
    let ticket = s.recv(c, &mut [0; 10], true).unwrap().ticket;
    s.consume(c, ticket.prefix(4)).unwrap();
    let mut data = [0; 16];
    assert_eq!(s.recv(c, &mut data, false).unwrap().copied, 6);
    assert_eq!(&data[..6], b"456789");
    assert_eq!(s.consume(c, ticket), Err(NetError::StaleTicket));
    assert_eq!(NetError::StaleTicket.to_errno(), None);
    assert_eq!(NetError::Pipe.to_errno(), None);
}
#[test]
fn explicit_bind_preserves_v6only_and_connected_send_needs_no_preparation() {
    // Linux v6.12 net/ipv6/af_inet6.c, __inet6_bind:325 and 402-418
    // reads the socket's ipv6only flag, not a bind argument.
    let mut s = stack();
    let b = budget();
    let u = s.open(Family::V6, Proto::Udp).unwrap();
    s.set_opt(u, NetOpt::V6Only(true), at(0)).unwrap();
    s.bind(u, BindReq { port: 4000, ..BindReq::default() }, Preps::Udp(&mut [udp(b)].into_iter()), at(0)).unwrap();
    assert_eq!(s.get_opt(u, OptQuery::V6Only), Ok(NetOpt::V6Only(true)));
    assert_eq!(s.connect(u, IpEndpoint::new(addr(false), 4001), None, at(0)), Err(NetError::NetUnreach));
    s.connect(u, IpEndpoint::new(addr(true), 4001), None, at(0)).unwrap();
    assert_eq!(s.preps_needed(u, PrepFor::Send(None)), 0);
    assert_eq!(s.send(u, b"one", None, Preps::None, at(0)), Ok(3));
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    assert_eq!(
        s.connect(c, IpEndpoint::new(addr(false), 1234), Some(ConnectPrep::Udp(udp(b))), at(0)),
        Err(NetError::Inval)
    );
    assert_eq!(s.socket_count(), 1);
}
#[test]
fn v4_and_v6only_wildcard_listeners_coexist_in_both_orders() {
    // Linux v6.12 net/ipv4/inet_connection_sock.c, ipv6_rcv_saddr_equal:58-64
    // and ipv4_rcv_saddr_equal:78-88 allow this disjoint pair.
    for v6_first in [false, true] {
        let mut s = stack();
        let b = budget();
        let first = listener(&mut s, b, None, v6_first, v6_first, 1234, 4);
        let second = listener(&mut s, b, None, !v6_first, !v6_first, 1234, 4);
        let (v4, v6) = if v6_first { (second, first) } else { (first, second) };
        let clients: Vec<_> = [addr(false), addr(true), IpAddress::v4(127, 0, 0, 2)]
            .into_iter()
            .map(|dst| connect(&mut s, b, IpEndpoint::new(dst, 1234), 0))
            .collect();
        let mut now = 0;
        steps(&mut s, &mut now, 30);
        for c in clients {
            assert_eq!(s.take_error(c), None);
            assert!(s.readiness(c).writable);
        }
        assert!(s.accept(v4).is_ok());
        assert!(s.accept(v4).is_ok());
        assert_eq!(s.accept(v4), Err(NetError::WouldBlock));
        assert!(s.accept(v6).is_ok());
        assert_eq!(s.accept(v6), Err(NetError::WouldBlock));
    }
}
#[test]
fn accepted_connect_udp_write_shutdown_and_listener_shutdown() {
    // Linux v6.12 net/ipv4/af_inet.c, __inet_stream_connect:658-660
    // (SS_CONNECTED -> EISCONN), inet_shutdown:917-939.
    let (mut s, b, l, _, peer, now) = pair(false);
    assert_eq!(s.connect(peer, IpEndpoint::new(addr(false), 1234), None, at(now)), Err(NetError::IsConn));
    refill(&mut s, b);
    let count = s.socket_count();
    s.shutdown(l, Shut::Rd, at(now)).unwrap();
    assert_eq!(s.socket_count(), count - 1);
    let u = bind_udp(&mut s, b, None, 4000, false);
    assert_eq!(s.shutdown(u, Shut::Wr, at(now)), Err(NetError::NotConn));
    assert_eq!(s.send(u, b"x", Some(IpEndpoint::new(addr(false), 4001)), Preps::None, at(now)), Err(NetError::Pipe));
}
#[test]
fn reconnect_after_time_wait_clears_old_connection_deadlines() {
    // Linux v6.12 net/ipv4/af_inet.c, __inet_stream_connect:718-739
    // disconnects a failed CONNECTING socket before allowing another try.
    let (mut s, b, l, c, peer, mut now) = pair(false);
    s.send(peer, b"old", None, Preps::None, at(now)).unwrap();
    steps(&mut s, &mut now, 8);
    let old_ticket = s.recv(c, &mut [0; 3], true).unwrap().ticket;
    s.shutdown(c, Shut::Wr, at(now)).unwrap();
    steps(&mut s, &mut now, 8);
    s.close(peer, false, at(now));
    steps(&mut s, &mut now, 8);
    now += 11_000;
    steps(&mut s, &mut now, 8);
    assert_eq!(s.connect(c, IpEndpoint::new(addr(false), 1234), None, at(now)), Err(NetError::ConnAborted));
    refill(&mut s, b);
    assert_eq!(s.connect(c, IpEndpoint::new(addr(false), 1234), Some(prep(b)), at(now)), Err(NetError::InProgress));
    steps(&mut s, &mut now, 8);
    let (peer, _) = s.accept(l).unwrap();
    s.send(peer, b"new", None, Preps::None, at(now)).unwrap();
    steps(&mut s, &mut now, 8);
    assert_eq!(s.consume(c, old_ticket), Err(NetError::StaleTicket));
    let mut data = [0; 3];
    assert_eq!(s.recv(c, &mut data, false).unwrap().copied, 3);
    assert_eq!(&data, b"new");
    let port = s.local_endpoint(c).unwrap().port;
    s.close(c, false, at(now));
    steps(&mut s, &mut now, 8);
    s.close(peer, false, at(now));
    steps(&mut s, &mut now, 8);
    let deadline = s.time_wait_ports().find(|(p, _)| *p == port).unwrap().1;
    assert!(deadline > at(now) && deadline <= at(now + 10_000));
    let _ = s.poll_round(deadline - Duration::from_millis(1));
    assert!(s.time_wait_ports().any(|(p, _)| p == port));
    let _ = s.poll_round(deadline);
    assert!(!s.time_wait_ports().any(|(p, _)| p == port));
}

#[test]
fn datagram_ticket_prefix_still_discards_the_whole_message() {
    // Linux v6.12 net/ipv4/udp.c, udp_recvmsg:1869-1876 consumes the skb
    // even when the user copy fails; only a TCP consume can be partial.
    let mut s = stack();
    let b = budget();
    let u = bind_udp(&mut s, b, None, 5555, false);
    for data in [b"first".as_slice(), b"second"] {
        s.send(u, data, Some(IpEndpoint::new(addr(false), 5555)), Preps::None, at(0)).unwrap();
    }
    let mut now = 0;
    steps(&mut s, &mut now, 8);
    let (_, ticket) = s.datagram_len(u).unwrap();
    s.consume(u, ticket.prefix(0)).unwrap();
    let mut data = [0; 16];
    assert_eq!(s.recv(u, &mut data, false).unwrap().copied, 6);
    assert_eq!(&data[..6], b"second");
    assert_eq!(s.consume(u, ticket), Err(NetError::StaleTicket));
}

#[test]
fn reset_error_precedes_local_read_shutdown_without_peer_fin() {
    // Linux v6.12 net/ipv4/tcp.c, tcp_recvmsg_locked:2664-2673 checks
    // SOCK_DONE, sk_err, then RCV_SHUTDOWN. Local shutdown is not peer FIN.
    let (mut s, _, _, c, peer, mut now) = pair(false);
    s.close(peer, true, at(now));
    steps(&mut s, &mut now, 8);
    assert_eq!(s.shutdown(c, Shut::Rd, at(now)), Err(NetError::NotConn));
    assert_eq!(s.recv(c, &mut [0; 8], false), Err(NetError::ConnReset));
    assert_eq!(s.recv(c, &mut [0; 8], false).unwrap().copied, 0);
}

#[test]
fn keepalive_failed_transmissions_do_not_count_as_unanswered_probes() {
    // Linux v6.12 net/ipv4/tcp_timer.c, tcp_keepalive_timer:818-825 only
    // increments icsk_probes_out when tcp_write_wakeup succeeds.
    let (mut s, mut peer, control, _) = wire_stacks();
    let b = budget();
    let l = listener(&mut peer, b, None, false, false, 1234, 0);
    let c = connect(&mut s, b, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
    let mut now = 0;
    wire_steps(&mut s, &mut peer, &mut now, 30);
    peer.accept(l).unwrap();
    control.fail.store(true, Ordering::Relaxed);
    keep(&mut s, c, 1, 1, 1, now);
    for _ in 0..10 {
        now += 1000;
        let _ = s.poll_round(at(now));
        assert_eq!(s.take_error(c), None);
        assert!(!s.readiness(c).hup);
    }
    assert!(s.failed_transmits() >= 10);
    control.fail.store(false, Ordering::Relaxed);
    control.drop_all.store(true, Ordering::Relaxed);
    now += 1000;
    let _ = s.poll_round(at(now)); // the first probe actually leaves the device
    assert_eq!(s.take_error(c), None);
    s.changed();
    now += 1000;
    let _ = s.poll_round(at(now));
    assert!(s.changed().contains(&c));
    assert_eq!(s.take_error(c), Some(NetError::TimedOut));
}

#[test]
fn udp_read_shutdown_returns_eof_consistent_with_readiness() {
    // Linux v6.12 net/ipv4/udp.c, udp_recvmsg:1832-1834, udp_poll:2904 and
    // __skb_recv_udp:1775-1781; net/core/datagram.c:104-106: Linux never checks
    // RCV_SHUTDOWN on UDP enqueue, so both pre-existing and post-SHUT_RD
    // datagrams are queued and delivered; recv returns EOF (0) only when the
    // queue is empty. Lumen exposes this blocking-path EOF through its unified
    // recv API (Linux MSG_DONTWAIT can instead return EAGAIN).
    for v6 in [false, true] {
        for how in [Shut::Rd, Shut::RdWr] {
            let mut s = stack();
            let b = budget();
            let receiver = bind_udp(&mut s, b, Some(addr(v6)), 4000, v6);
            let sender = bind_udp(&mut s, b, Some(addr(v6)), 4001, v6);
            s.connect(receiver, IpEndpoint::new(addr(v6), 4001), None, at(0)).unwrap();
            s.send(sender, b"queued", Some(IpEndpoint::new(addr(v6), 4000)), Preps::None, at(0)).unwrap();
            let mut now = 0;
            steps(&mut s, &mut now, 8);
            assert_eq!(s.datagram_len(receiver).unwrap().0, 6);
            s.shutdown(receiver, how, at(now)).unwrap();
            assert!(s.readiness(receiver).readable);
            assert_eq!(s.datagram_len(receiver).unwrap().0, 6, "SHUT_RD keeps already-queued datagrams");
            let mut buf = [0u8; 8];
            let r = s.recv(receiver, &mut buf, false).unwrap();
            assert_eq!((r.copied, r.full_len, &buf[..r.copied]), (6, 6, b"queued".as_slice()));
            assert_eq!(r.from, Some(IpEndpoint::new(addr(v6), 4001)));
            assert_eq!(s.datagram_len(receiver), Err(NetError::WouldBlock));
            for peek in [false, true] {
                let r = s.recv(receiver, &mut [0; 8], peek).unwrap();
                assert_eq!((r.copied, r.full_len, r.from), (0, 0, None));
                assert!(s.readiness(receiver).readable);
            }
            // Later arrivals after SHUT_RD are still queued and delivered, as Linux.
            s.send(sender, b"later", Some(IpEndpoint::new(addr(v6), 4000)), Preps::None, at(now)).unwrap();
            steps(&mut s, &mut now, 8);
            assert_eq!(s.datagram_len(receiver).unwrap().0, 5, "arrivals after SHUT_RD are queued");
            let r = s.recv(receiver, &mut buf, false).unwrap();
            assert_eq!((r.copied, r.full_len, &buf[..r.copied]), (5, 5, b"later".as_slice()));
            assert_eq!(r.from, Some(IpEndpoint::new(addr(v6), 4001)));
            assert_eq!(s.recv(receiver, &mut [0; 8], false).unwrap().copied, 0);
            assert_eq!(s.datagram_len(receiver), Err(NetError::WouldBlock));
        }
    }
    let mut s = stack();
    let u = s.open(Family::V4, Proto::Udp).unwrap();
    assert_eq!(s.shutdown(u, Shut::Rd, at(0)), Err(NetError::NotConn));
    assert_eq!(s.recv(u, &mut [0; 8], false).unwrap().copied, 0, "no transport slot is required for EOF");
}

#[test]
fn udp_repeated_disconnects_keep_all_queued_datagrams_fifo() {
    // Linux v6.12 keeps one `sk_receive_queue` across repeated `__udp_disconnect`
    // calls; disconnecting a second time while unread datagrams sit in a prior
    // retired transport must preserve both queues in oldest-first FIFO order.
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let peer = bind_udp(&mut s, b, Some(addr(v6)), 4150, v6);
        let client = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Udp).unwrap();
        let mut now = 0;

        // First connect -> peer sends "one" -> disconnect (retires first queue).
        s.connect(client, IpEndpoint::new(addr(v6), 4150), Some(ConnectPrep::Udp(udp(b))), at(now)).unwrap();
        let ep1 = s.local_endpoint(client).unwrap();
        s.send(peer, b"one", Some(ep1), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        s.disconnect(client, at(now)).unwrap();

        // Reconnect without reading -> peer sends "two" -> disconnect (retires second queue).
        s.connect(client, IpEndpoint::new(addr(v6), 4150), Some(ConnectPrep::Udp(udp(b))), at(now)).unwrap();
        let ep2 = s.local_endpoint(client).unwrap();
        s.send(peer, b"two", Some(ep2), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        s.disconnect(client, at(now)).unwrap();

        let mut buf = [0u8; 16];
        let r1 = s.recv(client, &mut buf, false).unwrap();
        assert_eq!(&buf[..r1.copied], b"one");
        let r2 = s.recv(client, &mut buf, false).unwrap();
        assert_eq!(&buf[..r2.copied], b"two");
        assert_eq!(s.recv(client, &mut buf, false), Err(NetError::WouldBlock));

        // Closing while multiple retired transports hold unread datagrams refunds all budget.
        for msg in [b"a1".as_slice(), b"a2".as_slice()] {
            s.connect(client, IpEndpoint::new(addr(v6), 4150), Some(ConnectPrep::Udp(udp(b))), at(now)).unwrap();
            let ep = s.local_endpoint(client).unwrap();
            s.send(peer, msg, Some(ep), Preps::None, at(now)).unwrap();
            steps(&mut s, &mut now, 8);
            s.disconnect(client, at(now)).unwrap();
        }
        s.close(client, false, at(now));
        s.close(peer, false, at(now));
        assert_eq!(b.used(), 0);
    }
}

#[test]
fn icmp_read_shutdown_keeps_queued_and_later_replies_and_returns_eof_when_empty() {
    // Linux v6.12 net/core/datagram.c:104-106 (`__skb_wait_for_more_packets`):
    // ping and raw ICMP sockets keep already-queued replies and still accept
    // later arrivals after SHUT_RD, returning EOF (0) only when empty.
    for v6 in [false, true] {
        for raw in [false, true] {
            let mut s = stack();
            let b = budget();
            let id = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::IcmpEcho { raw }).unwrap();
            let peer = IpEndpoint::new(addr(v6), 0);
            s.connect(id, peer, Some(ConnectPrep::Icmp(prepare_icmp(b).unwrap())), at(0)).unwrap();

            let mut req1 = [if v6 { 128 } else { 8 }, 0, 0, 0, 0x12, 0x34, 0, 1];
            let mut req2 = [if v6 { 128 } else { 8 }, 0, 0, 0, 0x12, 0x34, 0, 2];
            if !v6 {
                for r in [&mut req1, &mut req2] {
                    let sum: u32 = r.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
                    let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
                    r[2..4].copy_from_slice(&sum.to_be_bytes());
                }
            }
            let ip_hdr = if raw && !v6 { 20 } else { 0 };
            let reply_type = if v6 { 129 } else { 0 };

            // Queue first echo reply before SHUT_RD.
            s.send(id, &req1, None, Preps::None, at(0)).unwrap();
            let mut now = 0;
            steps(&mut s, &mut now, 8);
            assert!(s.datagram_len(id).is_ok());

            s.shutdown(id, Shut::Rd, at(now)).unwrap();
            assert!(s.readiness(id).readable);
            assert!(s.datagram_len(id).is_ok(), "SHUT_RD keeps queued ICMP packets");

            // Drain pre-shutdown packet(s) (raw sees both request and reply; ping sees reply).
            let mut buf = [0u8; 64];
            let mut saw_reply1 = false;
            while s.datagram_len(id).is_ok() {
                let r = s.recv(id, &mut buf, false).unwrap();
                assert!(r.copied >= ip_hdr + 8);
                if buf[ip_hdr] == reply_type && buf[ip_hdr + 7] == 1 {
                    saw_reply1 = true;
                }
            }
            assert!(saw_reply1, "pre-SHUT_RD reply must be delivered (v6={v6}, raw={raw})");

            // Empty queue after SHUT_RD returns EOF (0, 0, None) consistent with readable.
            let eof = s.recv(id, &mut buf, false).unwrap();
            assert_eq!((eof.copied, eof.full_len, eof.from), (0, 0, None));
            assert!(s.readiness(id).readable);

            // Later echo reply arriving after SHUT_RD is still delivered.
            s.send(id, &req2, None, Preps::None, at(now)).unwrap();
            steps(&mut s, &mut now, 8);
            assert!(s.datagram_len(id).is_ok(), "post-SHUT_RD ICMP reply must be queued");
            let mut saw_reply2 = false;
            while s.datagram_len(id).is_ok() {
                let r = s.recv(id, &mut buf, false).unwrap();
                assert!(r.copied >= ip_hdr + 8);
                if buf[ip_hdr] == reply_type && buf[ip_hdr + 7] == 2 {
                    saw_reply2 = true;
                }
            }
            assert!(saw_reply2, "post-SHUT_RD reply must be delivered (v6={v6}, raw={raw})");

            // Empty again -> EOF.
            assert_eq!(s.recv(id, &mut buf, false).unwrap().copied, 0);
            s.close(id, false, at(now));
            assert_eq!(b.used(), 0);
        }
    }
}

#[test]
fn udp_disconnect_keeps_queued_datagrams_while_releasing_port() {
    // Linux v6.12 net/ipv4/udp.c:1950-1960 (`__udp_disconnect`): unhashes an
    // auto-bound socket without flushing `sk_receive_queue`, so datagrams
    // queued before disconnect stay readable while later packets to the old
    // port are no longer delivered.
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let peer = bind_udp(&mut s, b, Some(addr(v6)), 4100, v6);
        let client = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Udp).unwrap();
        s.connect(client, IpEndpoint::new(addr(v6), 4100), Some(ConnectPrep::Udp(udp(b))), at(0)).unwrap();
        let old_ep = s.local_endpoint(client).unwrap();
        assert_ne!(old_ep.port, 0);
        assert_eq!(s.port_count(), 2);

        // Peer replies to the connect-only socket, then client disconnects.
        s.send(peer, b"before", Some(old_ep), Preps::None, at(0)).unwrap();
        let mut now = 0;
        steps(&mut s, &mut now, 8);
        assert_eq!(s.datagram_len(client).unwrap().0, 6);

        s.disconnect(client, at(now)).unwrap();
        assert_eq!(s.remote_endpoint(client), None);
        assert_eq!(s.local_endpoint(client), None);
        assert_eq!(s.port_count(), 1, "client's ephemeral port was released");
        assert!(s.readiness(client).readable, "pre-disconnect datagram stays readable");

        // A packet sent to the released port after disconnect is NOT delivered.
        s.send(peer, b"after", Some(old_ep), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);

        let mut buf = [0u8; 16];
        let r = s.recv(client, &mut buf, false).unwrap();
        assert_eq!((r.copied, r.full_len, &buf[..r.copied]), (6, 6, b"before".as_slice()));
        assert_eq!(r.from, Some(IpEndpoint::new(addr(v6), 4100)));
        assert_eq!(s.recv(client, &mut buf, false), Err(NetError::WouldBlock));
        assert!(!s.readiness(client).readable);

        // Reconnect while a pre-disconnect datagram is still queued: FIFO
        // delivers the pre-disconnect datagram before post-reconnect arrivals.
        s.connect(client, IpEndpoint::new(addr(v6), 4100), Some(ConnectPrep::Udp(udp(b))), at(now)).unwrap();
        let mid_ep = s.local_endpoint(client).unwrap();
        s.send(peer, b"first", Some(mid_ep), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        s.disconnect(client, at(now)).unwrap();
        s.connect(client, IpEndpoint::new(addr(v6), 4100), Some(ConnectPrep::Udp(udp(b))), at(now)).unwrap();
        let new_ep = s.local_endpoint(client).unwrap();
        s.send(peer, b"second", Some(new_ep), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        let r1 = s.recv(client, &mut buf, false).unwrap();
        assert_eq!(&buf[..r1.copied], b"first");
        let r2 = s.recv(client, &mut buf, false).unwrap();
        assert_eq!(&buf[..r2.copied], b"second");
        assert_eq!(s.recv(client, &mut buf, false), Err(NetError::WouldBlock));

        // Closing while a retired queue still holds data refunds all budget.
        s.send(peer, b"unseen", Some(new_ep), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);
        s.disconnect(client, at(now)).unwrap();
        s.close(client, false, at(now));
        s.close(peer, false, at(now));
        assert_eq!(b.used(), 0);
    }
}

#[test]
fn udp_connect_keeps_preexisting_datagrams_and_filters_later_arrivals() {
    // Linux v6.12 net/ipv4/datagram.c (`ip4_datagram_connect`) and
    // net/ipv6/datagram.c (`__ip6_datagram_connect`) set the destination filter
    // without flushing already-queued datagrams in `sk_receive_queue`.
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let s1 = bind_udp(&mut s, b, Some(addr(v6)), 4200, v6);
        let s2 = bind_udp(&mut s, b, Some(addr(v6)), 4201, v6);
        let s3 = bind_udp(&mut s, b, Some(addr(v6)), 4202, v6);
        let dst = IpEndpoint::new(addr(v6), 4200);

        s.send(s2, b"from-s2-before", Some(dst), Preps::None, at(0)).unwrap();
        let mut now = 0;
        steps(&mut s, &mut now, 8);
        assert_eq!(s.datagram_len(s1).unwrap().0, 14);

        // Connect s1 to s3 after s2's datagram is already queued.
        s.connect(s1, IpEndpoint::new(addr(v6), 4202), None, at(now)).unwrap();
        // Later arrival from s2 must be filtered; later arrival from s3 passes.
        s.send(s2, b"from-s2-after", Some(dst), Preps::None, at(now)).unwrap();
        s.send(s3, b"from-s3-after", Some(dst), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 8);

        let mut buf = [0u8; 32];
        let r1 = s.recv(s1, &mut buf, false).unwrap();
        assert_eq!(&buf[..r1.copied], b"from-s2-before");
        assert_eq!(r1.from, Some(IpEndpoint::new(addr(v6), 4201)));

        let r2 = s.recv(s1, &mut buf, false).unwrap();
        assert_eq!(&buf[..r2.copied], b"from-s3-after");
        assert_eq!(r2.from, Some(IpEndpoint::new(addr(v6), 4202)));

        assert_eq!(s.recv(s1, &mut buf, false), Err(NetError::WouldBlock));
    }
}

#[test]
fn tcp_maxseg_reports_user_mss_before_connect_and_clamps_after() {
    // Linux v6.12 net/ipv4/tcp.c, do_tcp_setsockopt:3809-3818 stores
    // user_mss; do_tcp_getsockopt:4314-4318 selects it in CLOSE/LISTEN.
    // Deviation: smoltcp has no user-MSS setter; only readback is clamped.
    let (mut s, mut peer, _, _) = wire_stacks();
    let b = budget();
    let l = listener(&mut peer, b, None, false, false, 1234, 0);
    peer.set_opt(l, NetOpt::MaxSeg(5000), at(0)).unwrap();
    assert_eq!(peer.get_opt(l, OptQuery::MaxSeg), Ok(NetOpt::MaxSeg(5000)));
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    s.set_opt(c, NetOpt::MaxSeg(5000), at(0)).unwrap();
    assert_eq!(s.get_opt(c, OptQuery::MaxSeg), Ok(NetOpt::MaxSeg(5000)));
    assert_eq!(
        s.connect(c, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), Some(prep(b)), at(0)),
        Err(NetError::InProgress)
    );
    let mut now = 0;
    wire_steps(&mut s, &mut peer, &mut now, 20);
    let (child, _) = peer.accept(l).unwrap();
    assert_eq!(s.get_opt(c, OptQuery::MaxSeg), Ok(NetOpt::MaxSeg(1460)));
    assert_eq!(peer.get_opt(child, OptQuery::MaxSeg), Ok(NetOpt::MaxSeg(1460)));
    for (requested, expected) in [(1000, 1000), (88, 88), (32767, 1460), (0, 1460)] {
        s.set_opt(c, NetOpt::MaxSeg(requested), at(now)).unwrap();
        assert_eq!(s.get_opt(c, OptQuery::MaxSeg), Ok(NetOpt::MaxSeg(expected)));
    }
    for invalid in [1, 87, 32768] {
        assert_eq!(s.set_opt(c, NetOpt::MaxSeg(invalid), at(now)), Err(NetError::Inval));
        assert_eq!(s.get_opt(c, OptQuery::MaxSeg), Ok(NetOpt::MaxSeg(1460)));
    }
}

#[test]
fn udp_zero_length_datagrams_free_metadata_and_wake_writers() {
    // Linux v6.12 net/core/datagram.c, datagram_poll:919-923 uses available
    // send space; net/core/sock.c, sock_def_write_space:3454-3472 wakes writers.
    let mut s = stack();
    let b = budget();
    let sender = bind_udp(&mut s, b, Some(addr(false)), 4000, false);
    let receiver = bind_udp(&mut s, b, Some(addr(false)), 4001, false);
    for _ in 0..32 {
        assert_eq!(s.send(sender, &[], Some(IpEndpoint::new(addr(false), 4001)), Preps::None, at(0)), Ok(0));
    }
    assert!(!s.readiness(sender).writable);
    assert_eq!(
        s.send(sender, &[], Some(IpEndpoint::new(addr(false), 4001)), Preps::None, at(0)),
        Err(NetError::WouldBlock)
    );
    s.changed();
    let _ = s.poll_round(at(0));
    assert!(s.readiness(sender).writable);
    assert!(s.changed().contains(&sender), "payload count stays zero, but a metadata slot became free");
    let mut now = 1;
    steps(&mut s, &mut now, 40);
    for _ in 0..32 {
        let r = s.recv(receiver, &mut [], false).unwrap();
        assert_eq!(r.full_len, 0);
        assert!(r.from.is_some(), "zero-length datagram is distinct from shutdown EOF");
    }
    assert_eq!(s.recv(receiver, &mut [], false), Err(NetError::WouldBlock));
    s.changed();
    let _ = s.poll_round(at(now));
    assert!(!s.changed().contains(&sender), "idle writable state is not a new event");
}

#[test]
fn udp_wildcard_recipients_are_selected_by_family_in_both_bind_orders() {
    // Linux v6.12 net/ipv4/udp.c, compute_score:378-381 excludes v6only;
    // net/ipv6/udp.c, compute_score:126-129 excludes AF_INET before delivery.
    for v6_first in [false, true] {
        let mut s = stack();
        let b = budget();
        let mut receivers = Vec::new();
        for v6 in [v6_first, !v6_first] {
            let id = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Udp).unwrap();
            if v6 {
                s.set_opt(id, NetOpt::V6Only(true), at(0)).unwrap();
            }
            s.bind(id, BindReq { port: 4000, ..BindReq::default() }, Preps::Udp(&mut [udp(b)].into_iter()), at(0))
                .unwrap();
            receivers.push((v6, id));
        }
        for (v6, _) in &receivers {
            let sender = bind_udp(&mut s, b, Some(addr(*v6)), 4001, *v6);
            s.send(sender, if *v6 { b"v6" } else { b"v4" }, Some(IpEndpoint::new(addr(*v6), 4000)), Preps::None, at(0))
                .unwrap();
        }
        let mut now = 0;
        steps(&mut s, &mut now, 12);
        for (v6, receiver) in receivers {
            let mut data = [0; 8];
            let r = s.recv(receiver, &mut data, false).unwrap();
            assert_eq!(r.copied, 2);
            assert_eq!(&data[..2], if v6 { b"v6" } else { b"v4" });
            assert_eq!(r.from.unwrap().addr, addr(v6));
            assert_eq!(s.recv(receiver, &mut data, false), Err(NetError::WouldBlock));
        }
    }
}

fn reuse_udp(s: &mut Stack<Wire>, b: &'static Budget, v6: bool, local: Option<IpAddress>) -> SockId {
    let id = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Udp).unwrap();
    s.bind(
        id,
        BindReq { addr: local, port: 4000, reuse_addr: true, ..BindReq::default() },
        Preps::Udp(&mut [udp(b)].into_iter()),
        at(0),
    )
    .unwrap();
    id
}

#[test]
fn udp_specific_local_binding_wins_in_both_orders() {
    // Linux v6.12 net/ipv4/udp.c, __udp4_lib_lookup:497-527, and
    // net/ipv6/udp.c, __udp6_lib_lookup:235-265 try the specific local
    // address before the wildcard bucket, regardless of bind order.
    for v6 in [false, true] {
        for specific_first in [false, true] {
            let mut s = stack();
            let b = budget();
            let mut receivers = Vec::new();
            for specific in [specific_first, !specific_first] {
                receivers.push((specific, reuse_udp(&mut s, b, v6, specific.then_some(addr(v6)))));
            }
            let sender = bind_udp(&mut s, b, Some(addr(v6)), 4001, v6);
            s.send(sender, b"specific", Some(IpEndpoint::new(addr(v6), 4000)), Preps::None, at(0)).unwrap();
            steps(&mut s, &mut 0, 12);
            for (specific, receiver) in receivers {
                let mut data = [0; 16];
                if specific {
                    assert_eq!(s.recv(receiver, &mut data, false).unwrap().copied, 8);
                    assert_eq!(&data[..8], b"specific");
                }
                assert_eq!(s.recv(receiver, &mut data, false), Err(NetError::WouldBlock));
            }
        }
    }
}

#[test]
fn udp_connected_peer_wins_on_shared_binding() {
    // Linux v6.12 net/ipv4/udp.c, compute_score:389-401 and
    // udp4_lib_lookup2:438-449; net/ipv6/udp.c, compute_score:137-147
    // and udp6_lib_lookup2:181-192 prefer a matching peer address/port.
    for v6 in [false, true] {
        for connected_first in [false, true] {
            for specific in [false, true] {
                let mut s = stack();
                let b = budget();
                let mut receivers = Vec::new();
                for connected in [connected_first, !connected_first] {
                    let id = reuse_udp(&mut s, b, v6, specific.then_some(addr(v6)));
                    if connected {
                        s.connect(id, IpEndpoint::new(addr(v6), 4001), None, at(0)).unwrap();
                    }
                    receivers.push((connected, id));
                }
                let mut now = 0;
                for (port, payload) in [(4001, b"peer"), (4002, b"else")] {
                    let sender = bind_udp(&mut s, b, Some(addr(v6)), port, v6);
                    s.send(sender, payload, Some(IpEndpoint::new(addr(v6), 4000)), Preps::None, at(now)).unwrap();
                }
                steps(&mut s, &mut now, 12);
                for (connected, receiver) in receivers {
                    let mut data = [0; 16];
                    assert_eq!(s.recv(receiver, &mut data, false).unwrap().copied, 4);
                    assert_eq!(&data[..4], if connected { b"peer" } else { b"else" });
                    assert_eq!(s.recv(receiver, &mut data, false), Err(NetError::WouldBlock));
                }
            }
        }
    }
}

#[test]
fn udp_equal_specificity_uses_bind_order_not_slot_order() {
    // Linux v6.12 net/ipv4/udp.c, udp4_lib_lookup2:438-441 and
    // net/ipv6/udp.c, udp6_lib_lookup2:181-184 replace only on a higher
    // score. Lumen's deterministic tie policy is earliest bind.
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let earlier_slot = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Udp).unwrap();
        let earlier_bind = reuse_udp(&mut s, b, v6, Some(addr(v6)));
        s.bind(
            earlier_slot,
            BindReq { addr: Some(addr(v6)), port: 4000, reuse_addr: true, ..BindReq::default() },
            Preps::Udp(&mut [udp(b)].into_iter()),
            at(0),
        )
        .unwrap();
        let sender = bind_udp(&mut s, b, Some(addr(v6)), 4001, v6);
        s.send(sender, b"tie", Some(IpEndpoint::new(addr(v6), 4000)), Preps::None, at(0)).unwrap();
        steps(&mut s, &mut 0, 12);
        let mut data = [0; 3];
        assert_eq!(s.recv(earlier_bind, &mut data, false).unwrap().copied, 3);
        assert_eq!(&data, b"tie");
        assert_eq!(s.recv(earlier_slot, &mut data, false), Err(NetError::WouldBlock));
    }
}

#[test]
fn connected_udp_writability_ignores_unused_interface() {
    // Linux v6.12 net/core/datagram.c, datagram_poll:919-923 reports
    // this socket's send capacity. Lumen's two transport queues must not
    // let an unused interface conceal exhaustion on the connected route.
    let (mut s, mut peer, control, _) = wire_stacks();
    let b = budget();
    let receiver = bind_udp(&mut peer, budget(), None, 4000, false);
    let id = bind_udp(&mut s, b, None, 4001, false);
    assert_eq!(s.socket_count(), 2);
    // A queued sendto on lo will drain after connect fixes the route to eth0.
    s.send(id, b"unused", Some(IpEndpoint::new(addr(false), 4999)), Preps::None, at(0)).unwrap();
    s.connect(id, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 4000), None, at(0)).unwrap();
    assert_eq!(s.iface_of(id), Some(IfaceId::Eth0));
    control.block.store(true, Ordering::Relaxed);
    for _ in 0..32 {
        s.send(id, &[], None, Preps::None, at(0)).unwrap();
    }
    assert_eq!(s.send(id, &[], None, Preps::None, at(0)), Err(NetError::WouldBlock));
    assert!(!s.readiness(id).writable);
    s.changed();
    let _ = s.poll_round(at(0));
    assert!(!s.readiness(id).writable);
    assert!(!s.changed().contains(&id), "unused lo transmit space is not a writable event");
    control.block.store(false, Ordering::Relaxed);
    let mut now = 1;
    wire_steps(&mut s, &mut peer, &mut now, 48);
    assert!(s.readiness(id).writable);
    assert!(s.changed().contains(&id), "selected eth0 transmit space wakes the sender");
    assert_eq!(peer.recv(receiver, &mut [], false).unwrap().full_len, 0);
}

#[test]
fn raw_icmp_connect_or_bind_before_send_selects_request_identifier() {
    // Linux v6.12 net/ipv4/raw.c, raw_v4_match:119-129 demultiplexes
    // protocol/addresses, not an echo identifier claimed during connect.
    // raw_sendmsg:651-654 preserves the caller's ICMP payload. Lumen's
    // echo-only transport learns its identifier from the first send.
    for v6 in [false, true] {
        for bind_first in [false, true] {
            let mut s = stack();
            let b = budget();
            let id = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::IcmpEcho { raw: true }).unwrap();
            if bind_first {
                s.bind(
                    id,
                    BindReq { addr: Some(addr(v6)), ..BindReq::default() },
                    Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
                    at(0),
                )
                .unwrap();
            }
            let prep = (!bind_first).then(|| ConnectPrep::Icmp(prepare_icmp(b).unwrap()));
            s.connect(id, IpEndpoint::new(addr(v6), 0), prep, at(0)).unwrap();
            assert_eq!(s.port_count(), 0);
            // A rejected send must not latch an identifier.
            assert_eq!(s.send(id, &[8; 4097], None, Preps::None, at(0)), Err(NetError::MsgSize));
            let mut request = echo(0x459);
            if v6 {
                request[0] = 128;
                smoltcp::wire::Icmpv6Packet::new_unchecked(&mut request[..])
                    .fill_checksum(&Ipv6Address::LOCALHOST, &Ipv6Address::LOCALHOST);
            }
            s.send(id, &request, None, Preps::None, at(0)).unwrap();
            assert_eq!(s.local_endpoint(id).unwrap().port, 0x459);
            assert_eq!(s.port_count(), 0);
            steps(&mut s, &mut 0, 12);
            let mut data = [0; 64];
            let mut replies = 0;
            while let Ok(r) = s.recv(id, &mut data, false) {
                let offset = if v6 { 0 } else { 20 };
                assert_eq!(r.full_len, offset + request.len());
                assert_eq!(u16::from_be_bytes([data[offset + 4], data[offset + 5]]), 0x459);
                replies += usize::from(data[offset] == if v6 { 129 } else { 0 });
            }
            assert_eq!(replies, 1);
        }
    }
}

#[test]
fn icmp_bound_loopback_alias_is_used_as_the_request_source() {
    // Linux v6.12 net/ipv4/ping.c, ping_v4_sendmsg:737,761-762 uses
    // inet_saddr via include/net/ip.h, ipcm_init_sk:101; raw_sendmsg in
    // net/ipv4/raw.c:540 uses the same bound source. Test wire-visible
    // round trips, including two same-identifier sockets and queued sends.
    for raw in [false, true] {
        let mut s = stack();
        let b = budget();
        let mut sockets = Vec::new();
        for last in [1, 2] {
            let local = IpAddress::v4(127, 0, 0, last);
            let id = s.open(Family::V4, Proto::IcmpEcho { raw }).unwrap();
            s.bind(
                id,
                BindReq { addr: Some(local), port: 0x459, ..BindReq::default() },
                Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
                at(0),
            )
            .unwrap();
            for sequence in [last, last + 2] {
                let mut data = echo(0x459);
                data[7] = sequence;
                smoltcp::wire::Icmpv4Packet::new_unchecked(&mut data[..]).fill_checksum();
                s.send(id, &data, Some(IpEndpoint::new(IpAddress::v4(127, 0, 0, 9), 0)), Preps::None, at(0)).unwrap();
            }
            sockets.push((last, local, id));
        }
        steps(&mut s, &mut 0, 16);
        for (last, local, id) in sockets {
            for sequence in [last, last + 2] {
                let mut data = [0; 64];
                let r = s.recv(id, &mut data, false).unwrap();
                let offset = if raw { 20 } else { 0 };
                assert_eq!(r.from.unwrap().addr, IpAddress::v4(127, 0, 0, 9));
                assert_eq!(data[offset], 0);
                assert_eq!(data[offset + 7], sequence);
                if raw {
                    let ip = smoltcp::wire::Ipv4Packet::new_checked(&data[..r.full_len]).unwrap();
                    assert_eq!(IpAddress::Ipv4(ip.dst_addr()), local);
                }
            }
            assert_eq!(s.recv(id, &mut [0; 64], false), Err(NetError::WouldBlock));
        }
    }
}

#[test]
fn raw_icmp_late_interface_inherits_first_identifier() {
    // Linux v6.12 net/ipv4/raw.c, raw_v4_match:119-129 has no ping-port
    // reservation. Lumen's first-request identifier must follow every
    // transport, including one installed after the original send.
    for ident in [0, 0x459] {
        let mut s = stack();
        let b = budget();
        let id = s.open(Family::V4, Proto::IcmpEcho { raw: true }).unwrap();
        let request = echo(ident);
        s.send(
            id,
            &request,
            Some(IpEndpoint::new(addr(false), 0)),
            Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
            at(0),
        )
        .unwrap();
        let mut now = 0;
        steps(&mut s, &mut now, 8);
        while s.recv(id, &mut [0; 64], false).is_ok() {}
        let (wire, other) = Wire::pair();
        let mut peer = stack();
        s.attach_eth(
            wire,
            EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24), router: None },
            at(now),
            459,
        )
        .unwrap();
        peer.attach_eth(
            other,
            EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 2), 24), router: None },
            at(now),
            460,
        )
        .unwrap();
        s.connect(
            id,
            IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 0),
            Some(ConnectPrep::Icmp(prepare_icmp(b).unwrap())),
            at(now),
        )
        .unwrap();
        s.send(id, &request, None, Preps::None, at(now)).unwrap();
        wire_steps(&mut s, &mut peer, &mut now, 16);
        let mut data = [0; 64];
        assert_eq!(s.recv(id, &mut data, false).unwrap().full_len, 32);
        assert_eq!(data[20], 0);
        assert_eq!(u16::from_be_bytes([data[24], data[25]]), ident);
        assert_eq!(s.port_count(), 0);
    }
}

#[test]
fn bound_icmp_unresolved_neighbor_keeps_poll_deadline() {
    // Source selection must preserve smoltcp's neighbor retry metadata:
    // a missing ARP response must not turn poll_at into a busy loop.
    let (mut s, _unpolled_peer, _, _) = wire_stacks();
    let id = s.open(Family::V4, Proto::IcmpEcho { raw: true }).unwrap();
    s.connect(
        id,
        IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 0),
        Some(ConnectPrep::Icmp(prepare_icmp(budget()).unwrap())),
        at(0),
    )
    .unwrap();
    s.send(id, &echo(0x459), None, Preps::None, at(0)).unwrap();
    for now in [0, 1] {
        let _ = s.poll_round(at(now));
        assert!(s.poll_at(at(now)).is_some_and(|deadline| deadline > at(now)));
    }
}

#[test]
fn udp_send_then_disconnect_delivers_datagram_before_reaping() {
    // Linux v6.12 net/ipv4/udp.c:1950-1960 (`__udp_disconnect`): a datagram
    // accepted by sendmsg is already on its way and must not be discarded by
    // an immediate AF_UNSPEC disconnect before poll_egress runs.
    for v6 in [false, true] {
        let family = if v6 { Family::V6 } else { Family::V4 };
        let mut s = stack();
        let b = budget();
        let peer = bind_udp(&mut s, b, Some(addr(v6)), 4300, v6);
        let peer_ep = IpEndpoint::new(addr(v6), 4300);
        let peer_used = b.used();
        let mut now = 0;

        // 1. Non-empty datagram: send -> disconnect -> poll_round delivers it
        //    while keeping the transport charged until transmitted.
        let client = s.open(family, Proto::Udp).unwrap();
        s.send(client, b"accepted", Some(peer_ep), Preps::Udp(&mut [udp(b)].into_iter()), at(now)).unwrap();
        let ep1 = s.local_endpoint(client).unwrap();
        s.disconnect(client, at(now)).unwrap();
        assert_eq!(s.local_endpoint(client), None);
        assert_eq!(s.port_count(), 1, "ephemeral port released immediately");
        assert!(b.used() > peer_used, "charge stays held until TX drains");
        assert_eq!(s.socket_count(), 2);
        assert_eq!(s.poll_at(at(now)), Some(at(now)));

        let r1 = s.poll_round(at(now));
        assert!(r1.more, "loopback frame awaits ingress delivery");
        assert_eq!(b.used(), peer_used, "charge refunded once TX leaves");
        assert_eq!(s.socket_count(), 1);
        let _ = s.poll_round(at(now));

        let mut buf = [0u8; 32];
        let got = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!((got.copied, got.full_len, &buf[..got.copied]), (8, 8, b"accepted".as_slice()));
        assert_eq!(got.from, Some(IpEndpoint::new(addr(v6), ep1.port)));

        // 2. Zero-length datagram: send_queue() is 0, yet the queued packet
        //    must still be preserved across disconnect and delivered.
        s.send(client, b"", Some(peer_ep), Preps::Udp(&mut [udp(b)].into_iter()), at(now)).unwrap();
        let ep2 = s.local_endpoint(client).unwrap();
        s.disconnect(client, at(now)).unwrap();
        assert_eq!(s.port_count(), 1);
        assert!(b.used() > peer_used, "zero-length TX stays charged until sent");
        assert_eq!(s.socket_count(), 2);
        steps(&mut s, &mut now, 4);
        assert_eq!(b.used(), peer_used);
        assert_eq!(s.socket_count(), 1);
        let got = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!((got.copied, got.full_len, got.from), (0, 0, Some(IpEndpoint::new(addr(v6), ep2.port))));

        // 3. send -> disconnect -> close before poll_round still delivers the
        //    accepted datagram and refunds budget/slots once drained.
        s.send(client, b"after-close", Some(peer_ep), Preps::Udp(&mut [udp(b)].into_iter()), at(now)).unwrap();
        let ep3 = s.local_endpoint(client).unwrap();
        s.disconnect(client, at(now)).unwrap();
        s.close(client, false, at(now));
        assert!(b.used() > peer_used);
        assert_eq!(s.socket_count(), 2);
        steps(&mut s, &mut now, 4);
        assert_eq!(b.used(), peer_used);
        assert_eq!(s.socket_count(), 1);
        let got = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!((got.copied, got.full_len, &buf[..got.copied]), (11, 11, b"after-close".as_slice()));
        assert_eq!(got.from, Some(IpEndpoint::new(addr(v6), ep3.port)));

        // 4. Simultaneous unread RX + pending TX across disconnect in both
        //    orders: (a) recv before poll_round must not discard pending TX;
        //    (b) poll_round before recv must preserve unread RX.
        let both = s.open(family, Proto::Udp).unwrap();
        s.connect(both, peer_ep, Some(ConnectPrep::Udp(udp(b))), at(now)).unwrap();
        let ep4 = s.local_endpoint(both).unwrap();
        s.send(peer, b"rx-1", Some(ep4), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 4);
        s.send(both, b"tx-1", None, Preps::None, at(now)).unwrap();
        s.disconnect(both, at(now)).unwrap();
        // (a) Drain RX before poll_round; TX must still be delivered.
        let got_rx = s.recv(both, &mut buf, false).unwrap();
        assert_eq!(&buf[..got_rx.copied], b"rx-1");
        assert!(b.used() > peer_used, "TX still pending after RX drained");
        steps(&mut s, &mut now, 4);
        let got_tx = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!(&buf[..got_tx.copied], b"tx-1");
        assert_eq!((b.used(), s.socket_count()), (peer_used, 1));

        // (b) Drain TX via poll_round before recv; RX must stay queued in Detached.
        s.connect(both, peer_ep, Some(ConnectPrep::Udp(udp(b))), at(now)).unwrap();
        let ep5 = s.local_endpoint(both).unwrap();
        s.send(peer, b"rx-2", Some(ep5), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 4);
        s.send(both, b"tx-2", None, Preps::None, at(now)).unwrap();
        s.disconnect(both, at(now)).unwrap();
        steps(&mut s, &mut now, 4);
        let got_tx = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!(&buf[..got_tx.copied], b"tx-2");
        assert_eq!(s.socket_count(), 1, "SocketSet slot freed once TX drained");
        assert!(b.used() > peer_used, "charge held while unread RX remains");
        let got_rx = s.recv(both, &mut buf, false).unwrap();
        assert_eq!(&buf[..got_rx.copied], b"rx-2");
        assert_eq!(b.used(), peer_used, "charge refunded once RX drained");

        s.close(both, false, at(now));
        s.close(peer, false, at(now));
        assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
    }
}

#[test]
fn udp_released_port_rebind_while_retired_tx_drains() {
    // While a retired auto-bound UDP socket still holds pending TX in
    // SocketSet, its port is immediately free for another socket to bind, and
    // any packet arriving for that port must be delivered only to the new
    // owner — never to the retired socket.
    for v6 in [false, true] {
        let family = if v6 { Family::V6 } else { Family::V4 };
        let mut s = stack();
        let b = budget();
        let peer = bind_udp(&mut s, b, Some(addr(v6)), 4310, v6);
        let other = bind_udp(&mut s, b, Some(addr(v6)), 4311, v6);
        let peer_ep = IpEndpoint::new(addr(v6), 4310);
        let other_ep = IpEndpoint::new(addr(v6), 4311);
        let base_used = b.used();
        let mut now = 0;

        let client_a = s.open(family, Proto::Udp).unwrap();
        s.send(client_a, b"from-a", Some(peer_ep), Preps::Udp(&mut [udp(b)].into_iter()), at(now)).unwrap();
        let released_port = s.local_endpoint(client_a).unwrap().port;
        let released_ep = IpEndpoint::new(addr(v6), released_port);
        s.disconnect(client_a, at(now)).unwrap();
        assert_eq!(s.port_count(), 2, "client_a's port was released");
        assert_eq!(s.socket_count(), 3, "retired TX transport stays polled");
        assert!(b.used() > base_used);

        // Immediately bind the released port to a new socket while client_a's
        // retired TX is still queued and unpolled.
        let client_b = bind_udp(&mut s, b, Some(addr(v6)), released_port, v6);
        assert_eq!(s.local_endpoint(client_b), Some(released_ep));
        assert_eq!(s.port_count(), 3);
        assert_eq!(s.socket_count(), 4);

        // Send traffic to the re-bound port before client_a's retired TX drains.
        s.send(other, b"for-b", Some(released_ep), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 6);

        // 1. client_a's retired TX reached peer with its original source port.
        let mut buf = [0u8; 32];
        let got_peer = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!((got_peer.copied, &buf[..got_peer.copied]), (6, b"from-a".as_slice()));
        assert_eq!(got_peer.from, Some(released_ep));

        // 2. Traffic to the re-bound port went only to client_b, never client_a.
        let got_b = s.recv(client_b, &mut buf, false).unwrap();
        assert_eq!((got_b.copied, &buf[..got_b.copied]), (5, b"for-b".as_slice()));
        assert_eq!(got_b.from, Some(other_ep));
        assert_eq!(s.recv(client_a, &mut buf, false), Err(NetError::WouldBlock));
        assert!(!s.readiness(client_a).readable);

        // 3. Retired TX transport has been reaped and refunded; peer replies to
        //    released_ep continue going exclusively to client_b.
        assert_eq!(s.socket_count(), 3);
        s.send(peer, b"reply-to-b", Some(released_ep), Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 4);
        let got_reply = s.recv(client_b, &mut buf, false).unwrap();
        assert_eq!((got_reply.copied, &buf[..got_reply.copied]), (10, b"reply-to-b".as_slice()));
        assert_eq!(s.recv(client_a, &mut buf, false), Err(NetError::WouldBlock));

        s.close(client_a, false, at(now));
        s.close(client_b, false, at(now));
        s.close(other, false, at(now));
        s.close(peer, false, at(now));
        assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
    }
}

#[test]
fn udp_retired_tx_reaps_at_orphan_timeout_when_eth_unreachable() {
    // A retired UDP TX transport whose Ethernet neighbor never answers ARP must
    // not hold its SocketSet slot or memory charge forever: ORPHAN_TIMEOUT
    // bounds its lifetime and poll_at schedules the reap.
    let (mut s, _unpolled_peer, _, _) = wire_stacks();
    let b = budget();
    let client = s.open(Family::V4, Proto::Udp).unwrap();
    let dst = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 9999);
    // Wildcard auto-bind installs both lo and eth0; disconnecting releases the
    // idle lo handle immediately and retains only eth0's pending TX transport.
    s.send(client, b"no-arp", Some(dst), Preps::Udp(&mut [udp(b), udp(b)].into_iter()), at(0)).unwrap();
    s.disconnect(client, at(0)).unwrap();
    assert_eq!(s.port_count(), 0);
    assert_eq!(s.socket_count(), 1);
    assert!(b.used() > 0);

    let _ = s.poll_round(at(0));
    assert_eq!(s.socket_count(), 1, "still waiting for ARP before deadline");
    assert!(b.used() > 0);
    assert!(s.poll_at(at(0)).is_some_and(|d| d > at(0) && d <= at(60_000)));

    let _ = s.poll_round(at(60_000));
    assert_eq!(s.socket_count(), 0, "reaped at ORPHAN_TIMEOUT");
    assert_eq!(b.used(), 0, "charge refunded at ORPHAN_TIMEOUT");
    s.close(client, false, at(60_000));
    assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
}

#[test]
fn udp_send_then_close_delivers_datagram_before_reaping() {
    // Closing a UDP socket (or exiting) immediately after send() before the
    // worker polls egress must still transmit the accepted datagram, release
    // the port immediately so another socket can bind it without the closed
    // transport receiving anything, and refund budget/slots once TX drains.
    for v6 in [false, true] {
        let family = if v6 { Family::V6 } else { Family::V4 };
        let mut s = stack();
        let b = budget();
        let peer = bind_udp(&mut s, b, Some(addr(v6)), 4320, v6);
        let other = bind_udp(&mut s, b, Some(addr(v6)), 4321, v6);
        let peer_ep = IpEndpoint::new(addr(v6), 4320);
        let other_ep = IpEndpoint::new(addr(v6), 4321);
        let base_used = b.used();
        let mut now = 0;

        // 1. Non-empty datagram: send -> close -> rebind released port -> poll_round.
        let client = s.open(family, Proto::Udp).unwrap();
        s.send(client, b"one-shot", Some(peer_ep), Preps::Udp(&mut [udp(b)].into_iter()), at(now)).unwrap();
        let released_port = s.local_endpoint(client).unwrap().port;
        let released_ep = IpEndpoint::new(addr(v6), released_port);
        s.close(client, false, at(now));
        assert_eq!(s.entry_count(), 2, "closed entry removed immediately");
        assert_eq!(s.port_count(), 2, "closed port released immediately");
        assert_eq!(s.socket_count(), 3, "draining TX handle stays polled");
        assert!(b.used() > base_used, "charge stays held until TX drains");
        assert_eq!(s.poll_at(at(now)), Some(at(now)));

        // Rebind the released port immediately before poll_round runs.
        let replacement = bind_udp(&mut s, b, Some(addr(v6)), released_port, v6);
        s.send(other, b"to-new", Some(released_ep), Preps::None, at(now)).unwrap();

        let r1 = s.poll_round(at(now));
        assert!(r1.more);
        assert_eq!(s.socket_count(), 3, "retired TX handle reaped after egress");
        let _ = s.poll_round(at(now));

        let mut buf = [0u8; 32];
        let got_peer = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!((got_peer.copied, &buf[..got_peer.copied]), (8, b"one-shot".as_slice()));
        assert_eq!(got_peer.from, Some(released_ep));

        let got_new = s.recv(replacement, &mut buf, false).unwrap();
        assert_eq!((got_new.copied, &buf[..got_new.copied]), (6, b"to-new".as_slice()));
        assert_eq!(got_new.from, Some(other_ep));
        s.close(replacement, false, at(now));
        assert_eq!((s.socket_count(), s.port_count(), b.used()), (2, 2, base_used));

        // 2. Zero-length datagram: send(b"") -> close -> poll_round.
        let zero = s.open(family, Proto::Udp).unwrap();
        s.send(zero, b"", Some(peer_ep), Preps::Udp(&mut [udp(b)].into_iter()), at(now)).unwrap();
        let zero_port = s.local_endpoint(zero).unwrap().port;
        s.close(zero, false, at(now));
        assert_eq!(s.socket_count(), 3);
        assert!(b.used() > base_used, "zero-length TX stays charged until sent");
        steps(&mut s, &mut now, 4);
        assert_eq!((s.socket_count(), b.used()), (2, base_used));
        let got_zero = s.recv(peer, &mut buf, false).unwrap();
        assert_eq!(
            (got_zero.copied, got_zero.full_len, got_zero.from),
            (0, 0, Some(IpEndpoint::new(addr(v6), zero_port)))
        );

        s.close(other, false, at(now));
        s.close(peer, false, at(now));
        assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
    }
}

#[test]
fn udp_send_then_close_reaps_at_orphan_timeout_when_eth_unreachable() {
    // send -> close toward an Ethernet peer that never answers ARP releases
    // the entry, port, and idle lo transport immediately, keeps eth0's TX
    // transport charged until ORPHAN_TIMEOUT, and reaps + refunds it then.
    let (mut s, _unpolled_peer, _, _) = wire_stacks();
    let b = budget();
    let client = s.open(Family::V4, Proto::Udp).unwrap();
    let dst = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 9999);
    s.send(client, b"no-arp-close", Some(dst), Preps::Udp(&mut [udp(b), udp(b)].into_iter()), at(0)).unwrap();
    s.close(client, false, at(0));
    assert_eq!((s.entry_count(), s.port_count(), s.socket_count()), (0, 0, 1));
    assert!(b.used() > 0);

    let _ = s.poll_round(at(0));
    assert_eq!(s.socket_count(), 1);
    assert!(b.used() > 0);
    assert!(s.poll_at(at(0)).is_some_and(|d| d > at(0) && d <= at(60_000)));

    let _ = s.poll_round(at(60_000));
    assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
}

#[test]
fn icmp_send_then_close_delivers_echo_and_reaps_eth_timeout() {
    // Ping and raw ICMP sockets also enqueue TX into smoltcp before poll_egress:
    // send -> close must still transmit the echo request (including loopback
    // alias source overrides) and bound unreachable eth0 TX by ORPHAN_TIMEOUT.
    let build_echo = |v6: bool, ident: u16, seq: u16| -> [u8; 8] {
        let mut req = [if v6 { 128 } else { 8 }, 0, 0, 0, 0, 0, 0, 0];
        req[4..6].copy_from_slice(&ident.to_be_bytes());
        req[6..8].copy_from_slice(&seq.to_be_bytes());
        if !v6 {
            let sum: u32 = req.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
            let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
            req[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        req
    };

    for v6 in [false, true] {
        let family = if v6 { Family::V6 } else { Family::V4 };
        for raw in [false, true] {
            let mut s = stack();
            let b = budget();
            let ident = 0x515u16;
            // Live unconnected raw observer on `ident` confirms the closed
            // socket's echo request actually crossed loopback (including alias
            // source `127.0.0.2`, which a connected observer would filter out).
            let obs = s.open(family, Proto::IcmpEcho { raw: true }).unwrap();
            let prime = build_echo(v6, ident, 1);
            s.send(
                obs,
                &prime,
                Some(IpEndpoint::new(addr(v6), 0)),
                Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
                at(0),
            )
            .unwrap();
            let mut now = 0;
            steps(&mut s, &mut now, 6);
            while s.recv(obs, &mut [0; 64], false).is_ok() {}
            let obs_used = b.used();

            let sender = s.open(family, Proto::IcmpEcho { raw }).unwrap();
            let bind_addr = if !v6 && !raw { Some(IpAddress::v4(127, 0, 0, 2)) } else { Some(addr(v6)) };
            if !raw {
                s.bind(
                    sender,
                    BindReq { addr: bind_addr, port: ident, ..BindReq::default() },
                    Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
                    at(now),
                )
                .unwrap();
            } else {
                s.connect(
                    sender,
                    IpEndpoint::new(addr(v6), 0),
                    Some(ConnectPrep::Icmp(prepare_icmp(b).unwrap())),
                    at(now),
                )
                .unwrap();
            }
            let req = build_echo(v6, ident, 42);
            s.send(sender, &req, Some(IpEndpoint::new(addr(v6), 0)), Preps::None, at(now)).unwrap();
            s.close(sender, false, at(now));
            assert_eq!(s.entry_count(), 1);
            assert_eq!(s.port_count(), 0, "closed ICMP ident released immediately");
            assert_eq!(s.socket_count(), 2, "retired ICMP TX stays polled");
            assert!(b.used() > obs_used);

            // Re-bind the same ping identifier immediately while retired TX drains.
            let repl = s.open(family, Proto::IcmpEcho { raw: false }).unwrap();
            s.bind(
                repl,
                BindReq { addr: Some(addr(v6)), port: ident, ..BindReq::default() },
                Preps::Icmp(&mut [prepare_icmp(b).unwrap()].into_iter()),
                at(now),
            )
            .unwrap();

            steps(&mut s, &mut now, 6);
            assert_eq!(s.socket_count(), 2, "retired ICMP TX reaped after egress");

            // Observer saw seq 42 (and for v4 ping alias, the echo request carried 127.0.0.2).
            let ip_hdr = if !v6 { 20 } else { 0 };
            let mut saw_seq42_req = false;
            let mut buf = [0u8; 64];
            while let Ok(r) = s.recv(obs, &mut buf, false) {
                if r.copied >= ip_hdr + 8
                    && buf[ip_hdr] == if v6 { 128 } else { 8 }
                    && u16::from_be_bytes([buf[ip_hdr + 6], buf[ip_hdr + 7]]) == 42
                {
                    if !v6 && !raw {
                        assert_eq!(&buf[12..16], &[127, 0, 0, 2], "loopback alias source preserved across close");
                    }
                    saw_seq42_req = true;
                }
            }
            assert!(saw_seq42_req, "closed ICMP socket's echo request must be transmitted (v6={v6}, raw={raw})");

            // Replacement ping socket receives its own echo reply normally.
            let repl_req = build_echo(v6, ident, 99);
            s.send(repl, &repl_req, Some(IpEndpoint::new(addr(v6), 0)), Preps::None, at(now)).unwrap();
            steps(&mut s, &mut now, 6);
            let mut saw_repl = false;
            while let Ok(r) = s.recv(repl, &mut buf, false) {
                if r.copied >= 8 && u16::from_be_bytes([buf[6], buf[7]]) == 99 {
                    saw_repl = true;
                }
            }
            assert!(saw_repl, "re-bound ping socket receives replies cleanly (v6={v6}, raw={raw})");

            s.close(repl, false, at(now));
            s.close(obs, false, at(now));
            assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
        }
    }

    // Unreachable eth0 peer: retired ICMP TX (ping and raw) reaps at ORPHAN_TIMEOUT.
    for raw in [false, true] {
        let (mut s, _unpolled_peer, _, _) = wire_stacks();
        let b = budget();
        let id = s.open(Family::V4, Proto::IcmpEcho { raw }).unwrap();
        let dst = IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 0);
        let req = build_echo(false, 0x516, 1);
        s.send(
            id,
            &req,
            Some(dst),
            Preps::Icmp(&mut [prepare_icmp(b).unwrap(), prepare_icmp(b).unwrap()].into_iter()),
            at(0),
        )
        .unwrap();
        s.close(id, false, at(0));
        assert_eq!((s.entry_count(), s.port_count(), s.socket_count()), (0, 0, 1));
        assert!(b.used() > 0);
        let _ = s.poll_round(at(0));
        assert_eq!(s.socket_count(), 1);
        assert!(s.poll_at(at(0)).is_some_and(|d| d > at(0) && d <= at(60_000)));
        let _ = s.poll_round(at(60_000));
        assert_eq!((s.socket_count(), s.port_count(), s.entry_count(), b.used()), (0, 0, 0, 0));
    }
}
