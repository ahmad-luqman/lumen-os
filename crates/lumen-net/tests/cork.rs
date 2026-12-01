//! Ordinary TCP sends stay on the worker path; only abortive close polls inline.
mod support;
use lumen_net::*;
use support::*;

#[test]
fn sends_never_poll_inline_and_uncork_uses_normal_poll() {
    for v6 in [false, true] {
        for nodelay in [false, true] {
            let (mut s, _, _, c, peer, mut now) = pair(v6);
            s.set_opt(c, NetOpt::NoDelay(nodelay), at(now)).unwrap();
            s.set_opt(c, NetOpt::Cork(true), at(now)).unwrap();
            s.send(c, b"abc", None, Preps::None, at(now)).unwrap();
            assert_eq!(s.get_opt(c, OptQuery::Cork), Ok(NetOpt::Cork(true)));
            assert_eq!(s.tcp_recv_queue(peer), 0);
            s.set_opt(c, NetOpt::Cork(false), at(now)).unwrap();
            steps(&mut s, &mut now, 16);
            let mut out = [0; 3];
            assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 3);
            assert_eq!(&out, b"abc");
        }
    }
}

#[test]
fn inline_nagle_waits_for_ack_and_nodelay_flushes() {
    for v6 in [false, true] {
        let (mut s, _, _, c, peer, now) = pair(v6);
        s.send(c, b"a", None, Preps::None, at(now)).unwrap();
        let _ = s.poll_loopback(at(now));
        assert_eq!(s.tcp_recv_queue(peer), 1);
        s.send(c, b"b", None, Preps::None, at(now)).unwrap();
        let _ = s.poll_loopback(at(now));
        assert_eq!(s.tcp_recv_queue(peer), 1);
        s.set_opt(c, NetOpt::NoDelay(true), at(now)).unwrap();
        let _ = s.poll_loopback(at(now));
        assert_eq!(s.tcp_recv_queue(peer), 2);
    }
}

#[test]
fn abortive_close_delivers_pending_loopback_data_before_reset() {
    for v6 in [false, true] {
        {
            let (mut s, _, _, c, peer, mut now) = pair(v6);
            s.set_opt(c, NetOpt::Linger(Some(Duration::ZERO)), at(now)).unwrap();
            s.set_opt(c, NetOpt::Cork(true), at(now)).unwrap();
            s.send(c, b"before reset", None, Preps::None, at(now)).unwrap();
            assert_eq!(s.tcp_recv_queue(peer), 0);
            flush_abortive_close(&mut s, c, at(now));
            s.close(c, false, at(now));
            assert_eq!(s.tcp_recv_queue(peer), 12);
            steps(&mut s, &mut now, 16);
            let mut out = [0; 12];
            assert_eq!(s.recv(peer, &mut out, false).unwrap().copied, 12);
            assert_eq!(&out, b"before reset");
            assert_eq!(s.recv(peer, &mut out, false), Err(NetError::ConnReset));
        }
    }
}
