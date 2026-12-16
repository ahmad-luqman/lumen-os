//! #543: deterministic versions of the named gVisor cases, using made-up time.
#![allow(non_snake_case)]
mod support;
use lumen_net::*;
use support::*;

#[test]
fn ReceiveAfterShutdownWrite() {
    for v6 in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(v6);
        s.set_opt(c, NetOpt::Linger2(-1), at(now)).unwrap();
        s.shutdown(c, Shut::Wr, at(now)).unwrap();
        steps(&mut s, &mut now, 16);
        assert_eq!(s.tcp_info(c).unwrap().state as u8, 5);
        assert_eq!(s.recv(peer, &mut [0], false).unwrap().copied, 0);
        // Negative LINGER2 must not kill a descriptor still open for reading.
        now += 120_000;
        for byte in *b"ab" {
            s.send(peer, &[byte], None, Preps::None, at(now)).unwrap();
            steps(&mut s, &mut now, 16);
            let mut out = [0];
            assert_eq!(s.recv(c, &mut out, false).unwrap().copied, 1);
            assert_eq!(out, [byte]);
            assert_eq!(s.tcp_info(c).unwrap().state as u8, 5);
        }
        s.close(c, false, at(now));
        steps(&mut s, &mut now, 16);
        assert_eq!(s.take_error(peer), Some(NetError::Pipe));
    }
}

#[test]
fn ShutdownRdAllowsReadOfReceivedDataBeforeEOF() {
    for v6 in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(v6);
        s.send(c, b"queued", None, Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 16);
        s.shutdown(peer, Shut::Rd, at(now)).unwrap();
        assert_eq!(s.tcp_recv_queue(peer), 6);
        let mut out = [0; 6];
        assert_eq!(s.recv(peer, &mut out, true).unwrap().copied, 6);
        assert_eq!(&out, b"queued");
        assert_eq!(s.tcp_recv_queue(peer), 6);
        assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 6);
        assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 0);
        s.send(c, b"later!", None, Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 16);
        assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 6);
        assert_eq!(&out, b"later!");
        assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 0);
    }
}

#[test]
fn ShutdownRdUnreadDataShouldCauseNoPacketsUnlessClosed() {
    for v6 in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(v6);
        s.send(c, b"unread", None, Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 32);
        // Flush the ordinary delayed ACK before checking SHUT_RD itself.
        now += 1000;
        steps(&mut s, &mut now, 16);
        s.shutdown(peer, Shut::Rd, at(now)).unwrap();
        let poll = s.poll_loopback(at(now));
        assert_eq!(poll.queued_after_egress, 0);
        assert_eq!(poll.popped, 0);
        assert!(!s.readiness(c).readable);
        assert_eq!(s.tcp_info(c).unwrap().state as u8, 1);
        s.close(peer, false, at(now));
        steps(&mut s, &mut now, 16);
        assert_eq!(s.recv(c, &mut [0], false), Err(NetError::ConnReset));
        assert_eq!(s.recv(c, &mut [0], false).unwrap().copied, 0);
    }
}

#[test]
fn SoLingerOptionWithReset() {
    for v6 in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(v6);
        s.set_opt(c, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
        s.send(c, b"before reset", None, Preps::None, at(now)).unwrap();
        assert_eq!(s.tcp_recv_queue(peer), 0);
        flush_abortive_close(&mut s, c, at(now));
        s.close(c, false, at(now));
        assert_eq!(s.tcp_recv_queue(peer), 12);
        steps(&mut s, &mut now, 16);
        assert!(s.readiness(peer).error);
        let mut out = [0; 12];
        assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 12);
        assert_eq!(&out, b"before reset");
        assert_eq!(s.recv(peer, &mut out, false), Err(NetError::ConnReset));
        assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 0);
    }
}

#[test]
fn TCPResetDuringClose() {
    // Enumerate both close orders instead of depending on host thread timing.
    for v6 in [false, true] {
        for sender_first in [false, true] {
            let (mut s, b, l, c, peer, mut now) = pair(v6);
            s.send(c, b"abc", None, Preps::None, at(now)).unwrap();
            steps(&mut s, &mut now, 16);
            if sender_first {
                s.close(c, false, at(now));
            }
            s.close(peer, false, at(now));
            steps(&mut s, &mut now, 16);
            if !sender_first {
                assert_eq!(s.take_error(c), Some(NetError::ConnReset));
                s.close(c, false, at(now));
            }
            s.close(l, false, at(now));
            steps(&mut s, &mut now, 16);
            assert_eq!(s.socket_count(), 0);
            assert_eq!(b.used(), 0);
            assert_eq!(s.port_count(), 0);
        }
    }
}

#[test]
fn CloseWithLingerOptionInFinWait2() {
    for v6 in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(v6);
        s.set_opt(c, NetOpt::Linger(Some(Duration::from_secs(5))), at(now)).unwrap();
        s.shutdown(c, Shut::Wr, at(now)).unwrap();
        steps(&mut s, &mut now, 16);
        assert_eq!(s.tcp_info(c).unwrap().state as u8, 5);
        s.close(c, false, at(now));
        // No advancement of the supplied clock or peer close is needed.
        assert!(!s.contains(c));
        assert_eq!(s.tcp_info(peer).unwrap().state as u8, 8);
        assert_eq!(s.take_error(peer), None);
    }
}

#[test]
fn ethernet_fin_wait2_linger2_expiry_resets_peer() {
    let (mut a, mut b, _, _) = wire_stacks();
    let budget = budget();
    let l = listener(&mut b, budget, None, false, false, 1234, 0);
    let c = connect(&mut a, budget, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
    let mut now = 0;
    wire_steps(&mut a, &mut b, &mut now, 20);
    let peer = b.accept(l).unwrap().0;
    a.set_opt(c, NetOpt::Linger2(3), at(now)).unwrap();
    a.shutdown(c, Shut::Wr, at(now)).unwrap();
    wire_steps(&mut a, &mut b, &mut now, 20);
    assert_eq!(a.tcp_info(c).unwrap().state, TcpiState::FinWait2);
    assert_eq!(b.tcp_info(peer).unwrap().state, TcpiState::CloseWait);
    a.close(c, false, at(now));
    now += 2999;
    wire_steps(&mut a, &mut b, &mut now, 1);
    assert_eq!(b.take_error(peer), None);
    wire_steps(&mut a, &mut b, &mut now, 1);
    assert_eq!(b.take_error(peer), Some(NetError::Pipe));
    assert_eq!(a.socket_count(), 0);
}

#[test]
fn linger2_deadline_starts_at_orphan_fin_wait2_and_is_inherited() {
    for close_before_ack in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(false);
        s.set_opt(c, NetOpt::Linger2(3), at(now)).unwrap();
        s.shutdown(c, Shut::Wr, at(now)).unwrap();
        if !close_before_ack {
            steps(&mut s, &mut now, 16);
        }
        s.close(c, false, at(now));
        steps(&mut s, &mut now, 16);
        now += 2000;
        steps(&mut s, &mut now, 16);
        assert_eq!(s.take_error(peer), None);
        now += 2000;
        steps(&mut s, &mut now, 16);
        assert_eq!(s.take_error(peer), Some(NetError::Pipe));
    }
    let mut s = stack();
    let b = budget();
    let l = listener(&mut s, b, Some(addr(false)), false, false, 1234, 0);
    s.set_opt(l, NetOpt::Linger2(-1), at(0)).unwrap();
    let c = connect(&mut s, b, IpEndpoint::new(addr(false), 1234), 0);
    let mut now = 0;
    steps(&mut s, &mut now, 16);
    let peer = s.accept(l).unwrap().0;
    assert_eq!(s.get_opt(peer, OptQuery::Linger2), Ok(NetOpt::Linger2(-1)));
    assert_eq!(s.get_opt(c, OptQuery::Linger2), Ok(NetOpt::Linger2(60)));
    s.close(peer, false, at(now));
    steps(&mut s, &mut now, 16);
    assert_eq!(s.take_error(c), Some(NetError::Pipe));
}

#[test]
fn tcp_info_reports_state_and_supported_metrics() {
    for v6 in [false, true] {
        let (mut s, _, l, c, peer, mut now) = pair(v6);
        let fresh = s.open(Family::V4, Proto::Tcp).unwrap();
        assert_eq!(s.tcp_info(fresh).unwrap().state as u8, 7);
        assert_eq!(s.tcp_info(l).unwrap().state as u8, 10);
        let info = s.tcp_info(c).unwrap();
        assert_eq!(
            info,
            TcpInfo {
                state: TcpiState::Established,
                rto_us: 1_000_000,
                snd_mss: if v6 { 65475 } else { 65495 },
                pmtu: 65535,
                snd_cwnd: 1,
                rcv_space: sizes().rx as u32,
                unacked: 0,
                sacked: 0,
            }
        );
        assert_eq!(s.tcp_info(fresh).unwrap().pmtu, 0);
        let udp = s.open(Family::V4, Proto::Udp).unwrap();
        assert_eq!(s.tcp_info(udp), Err(NetError::OpNotSupp));
        s.shutdown(c, Shut::Wr, at(now)).unwrap();
        assert_eq!(s.tcp_info(c).unwrap().state as u8, 4);
        steps(&mut s, &mut now, 16);
        assert_eq!(s.tcp_info(c).unwrap().state as u8, 5);
        assert_eq!(s.tcp_info(peer).unwrap().state as u8, 8);
        s.shutdown(peer, Shut::Wr, at(now)).unwrap();
        assert_eq!(s.tcp_info(peer).unwrap().state as u8, 9);
        steps(&mut s, &mut now, 16);
        assert_eq!(s.tcp_info(c).unwrap().state as u8, 7);
        assert_eq!(s.tcp_info(peer).unwrap().state as u8, 7);
    }
}

#[test]
fn concurrent_listener_pools_exhaust_budget_and_refund_on_close() {
    let mut s = stack();
    let b = budget_of(NET_MEM_CAP);
    let sizes = BufSizes::default();
    let charge = sizes.rx + sizes.tx;
    let mut now = 0;
    // Repeat on the same stack and budget to detect retained reset/pool charges.
    for _ in 0..2 {
        let mut pairs = Vec::new();
        // gVisor uses backlog 5: six pool transports plus one client per pair.
        // 35 simultaneous creations fit; replenishing all pools does not.
        for _ in 0..35 {
            let (l, c, peer) = default_pair(&mut s, b, addr(false), &mut now);
            pairs.push((l, c, peer));
        }
        assert_eq!(b.used(), 35 * 7 * charge);
        let needs = s.shortfalls().to_vec();
        assert_eq!(needs.len(), 35);
        let mut failed = false;
        for (l, iface, n) in needs {
            assert_eq!(n, 1);
            match prepare_tcp(b, sizes) {
                Ok(prep) => {
                    assert!(s.refill(l, iface, prep, at(now)).unwrap());
                }
                Err(error) => {
                    assert_eq!(error, NetError::NoBufs);
                    assert_eq!(b.used(), b.limit());
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed);
        for (l, c, peer) in pairs {
            let before = b.used();
            s.close(l, false, at(now));
            // Unconnected LISTEN buffers are refunded synchronously.
            assert!(b.used() <= before - 5 * charge);
            s.send(c, b"abc", None, Preps::None, at(now)).unwrap();
            let _ = s.poll_loopback(at(now));
            s.close(c, false, at(now));
            s.close(peer, false, at(now));
        }
        steps(&mut s, &mut now, 64);
        assert_eq!(b.used(), 0);
        assert_eq!(s.socket_count(), 0);
        assert_eq!(s.port_count(), 0);
    }
}

#[test]
fn tcp_info_syn_sent_and_listener_queue() {
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let l = listener(&mut s, b, Some(addr(v6)), v6, false, 1234, 3);
        let c = connect(&mut s, b, IpEndpoint::new(addr(v6), 1234), 0);
        assert_eq!(s.tcp_info(c).unwrap().state, TcpiState::SynSent);
        let mut now = 0;
        steps(&mut s, &mut now, 16);
        let info = s.tcp_info(l).unwrap();
        assert_eq!((info.state, info.unacked, info.sacked, info.pmtu), (TcpiState::Listen, 1, 3, 0));
    }
}

#[test]
fn simultaneous_close_reports_closing() {
    let (mut a, mut b, _, _) = wire_stacks();
    let budget = budget();
    let l = listener(&mut b, budget, None, false, false, 1234, 0);
    let c = connect(&mut a, budget, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
    let mut now = 0;
    wire_steps(&mut a, &mut b, &mut now, 20);
    let p = b.accept(l).unwrap().0;
    a.shutdown(c, Shut::Wr, at(now)).unwrap();
    b.shutdown(p, Shut::Wr, at(now)).unwrap();
    let _ = a.poll_round(at(now));
    let _ = b.poll_round(at(now));
    assert_eq!(b.tcp_info(p).unwrap().state, TcpiState::Closing);
}

#[test]
fn shutdown_both_resets_on_new_data_in_fin_wait() {
    for v6 in [false, true] {
        for acked in [false, true] {
            for combined in [false, true] {
                let (mut s, _, _, c, peer, mut now) = pair(v6);
                if combined {
                    s.shutdown(c, Shut::RdWr, at(now)).unwrap();
                } else {
                    s.shutdown(c, Shut::Rd, at(now)).unwrap();
                    s.shutdown(c, Shut::Wr, at(now)).unwrap();
                }
                if acked {
                    steps(&mut s, &mut now, 16);
                }
                s.send(peer, b"new", None, Preps::None, at(now)).unwrap();
                steps(&mut s, &mut now, 16);
                assert_eq!(s.tcp_info(c).unwrap().state, TcpiState::Closed);
                assert_eq!(s.take_error(c), Some(NetError::ConnReset));
            }
        }
    }
}

#[test]
fn linger2_stack_boundary_requires_normalized_policy() {
    let mut s = stack();
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    for value in [-1, 1, 60, 120] {
        s.set_opt(c, NetOpt::Linger2(value), at(0)).unwrap();
        assert_eq!(s.get_opt(c, OptQuery::Linger2), Ok(NetOpt::Linger2(value)));
    }
    for value in [i32::MIN, -2, 0, 121, i32::MAX] {
        assert_eq!(s.set_opt(c, NetOpt::Linger2(value), at(0)), Err(NetError::Inval));
    }
}

#[test]
fn fin_wait1_orphan_uses_progress_timeout_not_linger2() {
    use std::sync::atomic::Ordering;
    let (mut a, mut b, control, _) = wire_stacks();
    let budget = budget();
    let l = listener(&mut b, budget, None, false, false, 1234, 0);
    let c = connect(&mut a, budget, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
    let mut now = 0;
    wire_steps(&mut a, &mut b, &mut now, 20);
    let _p = b.accept(l).unwrap().0;
    control.drop_all.store(true, Ordering::Relaxed);
    a.set_opt(c, NetOpt::Linger2(1), at(now)).unwrap();
    a.shutdown(c, Shut::Wr, at(now)).unwrap();
    assert_eq!(a.tcp_info(c).unwrap().state, TcpiState::FinWait1);
    let charged = budget.used();
    a.close(c, false, at(now));
    now += 2000;
    wire_steps(&mut a, &mut b, &mut now, 4);
    assert_eq!(budget.used(), charged);
    now += 60_000;
    wire_steps(&mut a, &mut b, &mut now, 4);
    assert_eq!(budget.used(), charged - sizes().rx - sizes().tx);
}

#[test]
fn listener_close_never_polls_queued_children_or_siblings() {
    let mut s = stack();
    let b = budget();
    let l = listener(&mut s, b, Some(addr(false)), false, false, 1234, 4);
    for _ in 0..4 {
        connect(&mut s, b, IpEndpoint::new(addr(false), 1234), 0);
    }
    let mut now = 0;
    steps(&mut s, &mut now, 20);
    let sibling = listener(&mut s, b, Some(addr(false)), false, false, 1235, 0);
    let c = connect(&mut s, b, IpEndpoint::new(addr(false), 1235), now);
    assert!(!s.abortive_close_needs_flush(l));
    s.close(l, false, at(now));
    assert_eq!(s.tcp_info(c).unwrap().state, TcpiState::SynSent);
    assert_eq!(s.tcp_info(sibling).unwrap().unacked, 0);
}

#[test]
fn abortive_flush_spans_rx_budget_and_stops_at_bound() {
    for v6 in [false, true] {
        for window_limited in [false, true] {
            let mut s: Stack<Wire> = Stack::try_new(Loopback::try_new(1500, 512).unwrap(), at(0), 459).unwrap();
            let b = budget();
            let mut sizes = BufSizes::default();
            if window_limited {
                sizes.rx = 4096;
            }
            let l = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Tcp).unwrap();
            s.bind(l, BindReq { addr: Some(addr(v6)), port: 1234, ..BindReq::default() }, Preps::None, at(0)).unwrap();
            let pool: Vec<_> =
                (0..s.preps_needed(l, PrepFor::Listen(0))).map(|_| prepare_tcp(b, sizes).unwrap()).collect();
            s.listen(l, 0, sizes, &mut pool.into_iter(), at(0)).unwrap();
            let c = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Tcp).unwrap();
            assert_eq!(
                s.connect(
                    c,
                    IpEndpoint::new(addr(v6), 1234),
                    Some(ConnectPrep::Tcp(prepare_tcp(b, sizes).unwrap())),
                    at(0)
                ),
                Err(NetError::InProgress)
            );
            let mut now = 0;
            steps(&mut s, &mut now, 16);
            let p = s.accept(l).unwrap().0;
            assert_eq!(s.tcp_info(c).unwrap().rcv_space, sizes.rx as u32);
            s.set_opt(c, NetOpt::NoDelay(true), at(now)).unwrap();
            s.set_opt(c, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
            let data = vec![42; 32 * 1024];
            assert_eq!(s.send(c, &data, None, Preps::None, at(now)), Ok(data.len()));
            let passes = flush_abortive_close(&mut s, c, at(now));
            assert!(passes > 1);
            assert!(passes <= s.lo_max_passes());
            assert_eq!(s.lo_max_passes(), s.lo_capacity().div_ceil(RX_BUDGET) + 2);
            assert_eq!(s.tcp_recv_queue(p), data.len().min(sizes.rx));
            if window_limited {
                assert_eq!(passes, s.lo_max_passes());
            }
            s.close(c, false, at(now));
            let delivered = data.len().min(sizes.rx);
            let mut out = vec![0; delivered];
            assert_eq!(s.recv(p, &mut out, false).unwrap().copied, delivered);
            assert_eq!(out, data[..delivered]);
        }
    }
}

#[test]
fn close_resets_on_new_data_in_fin_wait() {
    for v6 in [false, true] {
        let (mut s, _, _, c, peer, mut now) = pair(v6);
        assert_eq!(s.tcp_recv_queue(c), 0);
        s.close(c, false, at(now));
        steps(&mut s, &mut now, 16);
        assert_eq!(s.tcp_info(peer).unwrap().state, TcpiState::CloseWait);
        s.send(peer, b"late", None, Preps::None, at(now)).unwrap();
        steps(&mut s, &mut now, 16);
        assert_eq!(s.take_error(peer), Some(NetError::Pipe));
        assert_eq!(s.send(peer, b"again", None, Preps::None, at(now)), Err(NetError::Pipe));
    }
}

#[test]
fn abortive_close_flush_requires_pending_active_loopback_linger_zero() {
    for v6 in [false, true] {
        let (mut s, _, l, c, _, mut now) = pair(v6);
        s.send(c, b"pending", None, Preps::None, at(now)).unwrap();
        assert!(!s.abortive_close_needs_flush(c));
        s.set_opt(c, NetOpt::Linger(Some(Duration::from_secs(5))), at(now)).unwrap();
        assert!(!s.abortive_close_needs_flush(c));
        s.set_opt(c, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
        assert!(s.abortive_close_needs_flush(c));
        steps(&mut s, &mut now, 32);
        now += 1000;
        steps(&mut s, &mut now, 16);
        assert!(!s.abortive_close_needs_flush(c));
        let fresh = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Tcp).unwrap();
        s.set_opt(fresh, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
        assert!(!s.abortive_close_needs_flush(fresh));
        s.set_opt(l, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
        assert!(!s.abortive_close_needs_flush(l));
        s.send(c, b"pending again", None, Preps::None, at(now)).unwrap();
        assert!(s.abortive_close_needs_flush(c));
        s.close(c, false, at(now));
        assert!(!s.abortive_close_needs_flush(c));
    }
    let (mut a, mut b, _, _) = wire_stacks();
    let budget = budget();
    let l = listener(&mut b, budget, None, false, false, 1234, 0);
    let c = connect(&mut a, budget, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), 0);
    let mut now = 0;
    wire_steps(&mut a, &mut b, &mut now, 20);
    b.accept(l).unwrap();
    a.set_opt(c, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
    a.send(c, b"pending", None, Preps::None, at(now)).unwrap();
    assert!(!a.abortive_close_needs_flush(c));
}

#[test]
fn close_after_time_wait_retirement_releases_resources() {
    for v6 in [false, true] {
        for poll_before_close in [false, true] {
            let (mut s, b, l, c, peer, mut now) = pair(v6);
            s.shutdown(c, Shut::Wr, at(now)).unwrap();
            steps(&mut s, &mut now, 16);
            s.shutdown(peer, Shut::Wr, at(now)).unwrap();
            steps(&mut s, &mut now, 16);
            // TCP_INFO maps TIME-WAIT to Closed; its buffers remain charged.
            assert_eq!(s.tcp_info(c).unwrap().state, TcpiState::Closed);
            assert!(b.used() > 0);
            now += 11_000;
            if poll_before_close {
                let _ = s.poll_loopback(at(now));
            }
            s.set_opt(c, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
            s.close(c, false, at(now));
            s.close(peer, false, at(now));
            s.close(l, false, at(now));
            steps(&mut s, &mut now, 16);
            assert_eq!(s.socket_count(), 0);
            assert_eq!(b.used(), 0);
            assert_eq!(s.port_count(), 0);
        }
    }
}

#[test]
fn shutdown_both_keeps_old_data_but_discards_reset_triggering_data() {
    for v6 in [false, true] {
        for acked in [false, true] {
            for ticket_read in [false, true] {
                let (mut s, _, _, c, peer, mut now) = pair(v6);
                // Leave the receive ring near its end so the preserved data
                // crosses the wrap boundary when the rejected suffix arrives.
                let padding = vec![0; sizes().rx - 2];
                s.send(peer, &padding, None, Preps::None, at(now)).unwrap();
                steps(&mut s, &mut now, 16);
                assert_eq!(s.recv(c, &mut vec![0; padding.len()], false).unwrap().copied, padding.len());
                s.send(peer, b"old", None, Preps::None, at(now)).unwrap();
                steps(&mut s, &mut now, 16);
                s.shutdown(c, Shut::RdWr, at(now)).unwrap();
                if acked {
                    steps(&mut s, &mut now, 16);
                }
                s.send(peer, b"rejected", None, Preps::None, at(now)).unwrap();
                steps(&mut s, &mut now, 16);
                assert_eq!(s.tcp_recv_queue(c), 3);
                let mut out = [0; 32];
                let read = s.recv(c, &mut out, true).unwrap();
                assert_eq!(read.copied, 3);
                assert_eq!(&out[..3], b"old");
                if ticket_read {
                    s.consume(c, read.ticket).unwrap();
                } else {
                    assert_eq!(s.recv(c, &mut out[..1], false).unwrap().copied, 1);
                    assert_eq!(out[0], b'o');
                    assert_eq!(s.recv(c, &mut out, false).unwrap().copied, 2);
                    assert_eq!(&out[..2], b"ld");
                }
                assert_eq!(s.tcp_recv_queue(c), 0);
                assert_eq!(s.recv(c, &mut out, false), Err(NetError::ConnReset));
                assert_eq!(s.recv(c, &mut out, false).unwrap().copied, 0);
            }
        }
    }
}

#[test]
fn payload_and_fin_after_shutdown_or_close_resets() {
    for v6 in [false, true] {
        for close in [false, true] {
            for acked in [false, true] {
                let (mut s, _, _, c, peer, mut now) = pair(v6);
                if close {
                    s.close(c, false, at(now));
                } else {
                    s.shutdown(c, Shut::RdWr, at(now)).unwrap();
                }
                if acked {
                    steps(&mut s, &mut now, 16);
                }
                // Queue both before polling: smoltcp emits the small payload
                // and FIN together, entering CLOSING or TIME-WAIT on ingress.
                s.send(peer, b"late", None, Preps::None, at(now)).unwrap();
                s.shutdown(peer, Shut::Wr, at(now)).unwrap();
                steps(&mut s, &mut now, 16);
                if !close {
                    assert_eq!(s.tcp_recv_queue(c), 0);
                    assert_eq!(s.recv(c, &mut [0; 16], false), Err(NetError::ConnReset));
                    assert_eq!(s.recv(c, &mut [0; 16], false).unwrap().copied, 0);
                }
                assert!(s.take_error(peer).is_some());
            }
        }
    }
}
