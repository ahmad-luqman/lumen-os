mod support;
use lumen_net::*;
use smoltcp::phy::{Device, TxToken};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use support::*;

struct Counting;
thread_local! { static COUNT: Cell<Option<usize>> = const { Cell::new(None) }; }
fn record() {
    let _ = COUNT.try_with(|n| {
        if let Some(v) = n.get() {
            n.set(Some(v + 1));
        }
    });
}
// SAFETY: allocations and deallocations retain System's layouts and pointers;
// the thread-local counter neither allocates nor alters the allocation.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: the caller supplied this valid Layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        // SAFETY: the caller supplied this valid Layout.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record();
        // SAFETY: GlobalAlloc's caller guarantees the pointer/layout and new size.
        unsafe { System.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller returns a live System allocation with its original layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: Counting = Counting;
fn counted(f: impl FnOnce()) -> usize {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            COUNT.with(|n| n.set(None));
        }
    }
    COUNT.with(|n| n.set(Some(0)));
    let _reset = Reset;
    f();
    COUNT.with(|n| n.get().unwrap())
}

#[test]
fn all_stack_operations_after_preparation_allocate_nothing() {
    let (mut s, b, l, c, a, mut now) = pair(false);
    let udp_preps: Vec<_> = (0..2).map(|_| udp(b)).collect();
    let auto_udp_prep = udp(b);
    let close_udp_prep = udp(b);
    let close_icmp_prep = prepare_icmp(b).unwrap();
    let replacement = prepare_tcp(b, sizes()).unwrap();
    assert_eq!(
        counted(|| {
            let u = s.open(Family::V4, Proto::Udp).unwrap();
            s.bind(
                u,
                BindReq { port: 2000, ..BindReq::default() },
                Preps::Udp(&mut udp_preps.into_iter()),
                Instant::from_millis(now),
            )
            .unwrap();
            s.connect(u, IpEndpoint::new(addr(false), 2000), None, Instant::from_millis(now)).unwrap();
            s.send(u, b"datagram", None, Preps::None, Instant::from_millis(now)).unwrap();
            s.send(c, b"stream", None, Preps::None, Instant::from_millis(now)).unwrap();
            steps(&mut s, &mut now, 8);
            let (_, t) = s.datagram_len(u).unwrap();
            s.recv_ticket(u, t, &mut [0; 8], true).unwrap();
            s.consume(u, t).unwrap();
            let r = s.recv(a, &mut [0; 8], true).unwrap();
            s.consume(a, r.ticket).unwrap();
            s.set_opt(c, NetOpt::NoDelay(true), Instant::from_millis(now)).unwrap();
            s.set_opt(c, NetOpt::KeepAlive(true), Instant::from_millis(now)).unwrap();
            s.get_opt(c, OptQuery::KeepAlive).unwrap();
            s.readiness(c);
            s.local_endpoint(c);
            s.remote_endpoint(c);
            s.iface_of(c);
            s.poll_at(Instant::from_millis(now));
            s.take_error(c);
            s.changed();
            s.preps_needed(c, PrepFor::Bind(&BindReq::default()));
            s.refill(l, IfaceId::Lo, replacement, Instant::from_millis(now)).unwrap();
            s.disconnect(u, Instant::from_millis(now)).unwrap();
            s.close(u, false, Instant::from_millis(now));
            let auto_u = s.open(Family::V4, Proto::Udp).unwrap();
            s.send(
                auto_u,
                b"retire-tx",
                Some(IpEndpoint::new(addr(false), 2001)),
                Preps::Udp(&mut [auto_udp_prep].into_iter()),
                Instant::from_millis(now),
            )
            .unwrap();
            s.disconnect(auto_u, Instant::from_millis(now)).unwrap();
            s.close(auto_u, false, Instant::from_millis(now));
            let close_u = s.open(Family::V4, Proto::Udp).unwrap();
            s.send(
                close_u,
                b"close-tx",
                Some(IpEndpoint::new(addr(false), 2002)),
                Preps::Udp(&mut [close_udp_prep].into_iter()),
                Instant::from_millis(now),
            )
            .unwrap();
            s.close(close_u, false, Instant::from_millis(now));
            let close_icmp = s.open(Family::V4, Proto::IcmpEcho { raw: false }).unwrap();
            let echo_req = [8u8, 0, 0, 0, 0, 1, 0, 1];
            s.send(
                close_icmp,
                &echo_req,
                Some(IpEndpoint::new(addr(false), 0)),
                Preps::Icmp(&mut [close_icmp_prep].into_iter()),
                Instant::from_millis(now),
            )
            .unwrap();
            s.close(close_icmp, false, Instant::from_millis(now));
            s.shutdown(c, Shut::RdWr, Instant::from_millis(now)).unwrap();
            s.disconnect(c, Instant::from_millis(now)).unwrap();
            s.disconnect(l, Instant::from_millis(now)).unwrap();
            s.close(c, true, Instant::from_millis(now));
            s.close(a, true, Instant::from_millis(now));
            s.close(l, false, Instant::from_millis(now));
            steps(&mut s, &mut now, 16);
        }),
        0
    );
    assert_eq!(b.used(), 0);
    assert!(
        counted(|| {
            let v = vec![42; 128];
            std::hint::black_box(v);
        }) > 0,
        "allocator positive control"
    );
}
#[test]
fn connect_listen_accept_and_ethernet_poll_allocate_nothing() {
    let (wire_a, wire_b) = Wire::pair();
    let (mut a, mut b) = (stack(), stack());
    let budget = budget();
    let pool = vec![prepare_tcp(budget, sizes()).unwrap()];
    let client = prep(budget);
    assert_eq!(
        counted(|| {
            a.attach_eth(
                wire_a,
                EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 1), 24), router: None },
                Instant::ZERO,
                459,
            )
            .unwrap();
            b.attach_eth(
                wire_b,
                EthConfig::Static { addr: Ipv4Cidr::new(Ipv4Address::new(10, 0, 0, 2), 24), router: None },
                Instant::ZERO,
                459,
            )
            .unwrap();
            let l = b.open(Family::V4, Proto::Tcp).unwrap();
            b.bind(
                l,
                BindReq { addr: Some(IpAddress::v4(10, 0, 0, 2)), port: 1234, ..BindReq::default() },
                Preps::None,
                Instant::ZERO,
            )
            .unwrap();
            b.listen(l, 0, sizes(), &mut pool.into_iter(), Instant::ZERO).unwrap();
            let c = a.open(Family::V4, Proto::Tcp).unwrap();
            assert_eq!(
                a.connect(c, IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 1234), Some(client), Instant::ZERO),
                Err(NetError::InProgress)
            );
            let mut now = 0;
            wire_steps(&mut a, &mut b, &mut now, 16);
            let (server, _) = b.accept(l).unwrap();
            a.send(c, b"wire", None, Preps::None, Instant::from_millis(now)).unwrap();
            wire_steps(&mut a, &mut b, &mut now, 8);
            assert_eq!(b.recv(server, &mut [0; 8], false).unwrap().copied, 4);
            a.close(c, true, Instant::from_millis(now));
            b.close(server, true, Instant::from_millis(now));
            b.close(l, false, Instant::from_millis(now));
            wire_steps(&mut a, &mut b, &mut now, 8);
        }),
        0
    );
    assert_eq!(budget.used(), 0);
    let (wire, _) = Wire::pair();
    let mut dhcp = stack();
    assert_eq!(
        counted(|| {
            dhcp.attach_eth(wire, EthConfig::Dhcp, Instant::ZERO, 459).unwrap();
            let _ = dhcp.poll_round(Instant::ZERO);
        }),
        0
    );
}
#[test]
fn full_loopback_ring_can_receive_and_reply_without_allocation() {
    let mut s = stack();
    let b = budget();
    let u = bind_udp(&mut s, b, Some(addr(false)), 1234, false);
    let senders: Vec<_> = (0..16).map(|n| bind_udp(&mut s, b, Some(addr(false)), 2000 + n, false)).collect();
    assert_eq!(
        counted(|| {
            for &sender in &senders {
                s.send(sender, b"ring", Some(IpEndpoint::new(addr(false), 1234)), Preps::None, Instant::ZERO).unwrap();
            }
            assert!(s.poll_round(Instant::ZERO).more);
            let _ = s.poll_round(Instant::ZERO);
            for _ in 0..16 {
                assert_eq!(s.recv(u, &mut [0; 4], false).unwrap().copied, 4);
            }
            assert_eq!(s.recv(u, &mut [0; 4], false), Err(NetError::WouldBlock));
        }),
        0
    );
    let mut original = smoltcp::phy::Loopback::new(smoltcp::phy::Medium::Ip);
    assert!(counted(|| original.transmit(Instant::ZERO).unwrap().consume(1, |b| b[0] = 1)) > 0);
}
#[test]
fn charges_refund_on_drop_and_failed_preparation() {
    let b = Box::leak(Box::new(Budget::new(128)));
    let charge = b.try_charge(100).unwrap();
    assert_eq!(b.used(), 100);
    assert!(matches!(b.try_charge(93), Err(NetError::NoBufs)));
    assert_eq!(b.used(), 100);
    drop(charge);
    assert_eq!(b.used(), 0);
    let p = prepare_tcp(b, BufSizes { rx: 64, tx: 64 }).unwrap();
    assert_eq!(b.used(), 128);
    drop(p);
    assert_eq!(b.used(), 0);
    let big = Box::leak(Box::new(Budget::new(usize::MAX)));
    assert!(matches!(prepare_tcp(big, BufSizes { rx: 1, tx: usize::MAX - 2 }), Err(NetError::NoMem)));
    assert_eq!(big.used(), 0);
    assert_eq!(Budget::for_usable_memory(128 * 1024 * 1024).limit(), 16 * 1024 * 1024);
    assert_eq!(Budget::for_usable_memory(1024 * 1024 * 1024).limit(), NET_MEM_CAP);
}
#[test]
fn entry_and_socket_capacity_return_enobufs_without_growing_storage() {
    let mut s = stack();
    let b = budget();
    let preps: Vec<_> = (0..NET_SOCKETS + 1).map(|_| prepare_udp(b, BufSizes { rx: 1, tx: 1 }).unwrap()).collect();
    assert_eq!(
        counted(|| {
            let mut preps = preps.into_iter();
            for port in 1..=NET_SOCKETS {
                let id = s.open(Family::V4, Proto::Udp).unwrap();
                s.bind(
                    id,
                    BindReq { addr: Some(addr(false)), port: port as u16, ..BindReq::default() },
                    Preps::Udp(&mut preps),
                    Instant::ZERO,
                )
                .unwrap();
            }
            let id = s.open(Family::V4, Proto::Udp).unwrap();
            assert_eq!(
                s.bind(
                    id,
                    BindReq { addr: Some(addr(false)), port: 2000, ..BindReq::default() },
                    Preps::Udp(&mut preps),
                    Instant::ZERO
                ),
                Err(NetError::NoBufs)
            );
            assert_eq!(s.socket_count(), NET_SOCKETS);
            for _ in NET_SOCKETS + 1..NET_ENTRIES {
                s.open(Family::V4, Proto::Tcp).unwrap();
            }
            assert_eq!(s.open(Family::V4, Proto::Tcp), Err(NetError::NoBufs));
        }),
        0
    );
    drop(s);
    assert_eq!(b.used(), 0);
}

#[test]
fn retired_tcp_queues_need_no_backup_allocation_and_refund_exactly_once() {
    let (mut s, b, l, c, peer, mut now) = pair(false);
    s.send(peer, b"retained", None, Preps::None, Instant::from_millis(now)).unwrap();
    steps(&mut s, &mut now, 8);
    s.shutdown(c, Shut::Wr, Instant::from_millis(now)).unwrap();
    steps(&mut s, &mut now, 8);
    s.close(peer, false, Instant::from_millis(now));
    steps(&mut s, &mut now, 8);
    s.close(l, false, Instant::from_millis(now));
    assert_eq!(b.used(), sizes().rx + sizes().tx);
    assert_eq!(s.socket_count(), 1);
    assert_eq!(
        counted(|| {
            now += 11_000;
            let _ = s.poll_round(Instant::from_millis(now));
            assert_eq!(s.socket_count(), 1, "retired sockets keep their slot reservation");
            let mut bytes = [0; 8];
            let ticket = s.recv(c, &mut bytes, true).unwrap().ticket;
            assert_eq!(&bytes, b"retained");
            s.consume(c, ticket.prefix(3)).unwrap();
            assert_eq!(s.recv(c, &mut bytes, false).unwrap().copied, 5);
            assert_eq!(&bytes[..5], b"ained");
            s.close(c, false, Instant::from_millis(now));
            assert_eq!((b.used(), s.socket_count(), s.entry_count()), (0, 0, 0));
        }),
        0
    );
}

#[test]
fn bound_icmp_egress_and_identifier_selection_allocate_nothing() {
    // The per-socket ICMP egress path must retain the stack's no-allocation
    // guarantee, including Ethernet neighbor discovery before the echo.
    for (raw, alias) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut s, mut peer, _, _) = wire_stacks();
        let b = budget();
        let prep = prepare_icmp(b).unwrap();
        assert_eq!(
            counted(|| {
                let id = s.open(Family::V4, Proto::IcmpEcho { raw }).unwrap();
                if alias {
                    s.bind(
                        id,
                        BindReq { addr: Some(IpAddress::v4(127, 0, 0, 2)), ..BindReq::default() },
                        Preps::Icmp(&mut [prep].into_iter()),
                        Instant::ZERO,
                    )
                    .unwrap();
                    s.connect(id, IpEndpoint::new(IpAddress::v4(127, 0, 0, 9), 0), None, Instant::ZERO).unwrap();
                } else {
                    s.connect(
                        id,
                        IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 0),
                        Some(ConnectPrep::Icmp(prep)),
                        Instant::ZERO,
                    )
                    .unwrap();
                }
                let mut request = [8, 0, 0, 0, 4, 89, 0, 1];
                smoltcp::wire::Icmpv4Packet::new_unchecked(&mut request[..]).fill_checksum();
                s.send(id, &request, None, Preps::None, Instant::ZERO).unwrap();
                let mut now = 0;
                wire_steps(&mut s, &mut peer, &mut now, 16);
                let mut data = [0; 32];
                let received = s.recv(id, &mut data, false).unwrap();
                let offset = if raw { 20 } else { 0 };
                assert_eq!(received.full_len, offset + 8);
                assert_eq!(data[offset], 0);
                s.close(id, false, Instant::from_millis(now));
            }),
            0
        );
        assert_eq!(b.used(), 0);
    }
}

#[test]
fn udp_broadcast_fanout_preserves_charges_wakes_and_unicast_without_allocation() {
    // Linux v6.12 net/ipv4/udp.c, __udp4_lib_mcast_deliver:2277-2315
    // queues a copy to each eligible socket; __udp4_lib_rcv:2443-2446
    // sends both broadcast and multicast through that path.
    let (mut sender, mut receiver, _, _) = wire_stacks();
    let b = budget();
    let source = bind_udp(&mut sender, budget(), None, 4001, false);
    sender.set_opt(source, NetOpt::Broadcast(true), Instant::ZERO).unwrap();
    let mut ids = Vec::new();
    for _ in 0..3 {
        let id = receiver.open(Family::V4, Proto::Udp).unwrap();
        receiver
            .bind(
                id,
                BindReq { port: 4000, reuse_addr: true, ..BindReq::default() },
                Preps::Udp(&mut [udp(b), udp(b)].into_iter()),
                Instant::ZERO,
            )
            .unwrap();
        ids.push(id);
    }
    let connected = receiver.open(Family::V4, Proto::Udp).unwrap();
    receiver
        .bind(
            connected,
            BindReq { port: 4000, reuse_addr: true, ..BindReq::default() },
            Preps::Udp(&mut [udp(b), udp(b)].into_iter()),
            Instant::ZERO,
        )
        .unwrap();
    receiver.connect(connected, IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 4001), None, Instant::ZERO).unwrap();
    let used = b.used();
    let sockets = receiver.socket_count();
    let mut now = 0;
    assert_eq!(
        counted(|| {
            for destination in [IpAddress::Ipv4(Ipv4Address::BROADCAST), IpAddress::v4(10, 0, 0, 255)] {
                receiver.changed();
                sender
                    .send(
                        source,
                        b"all",
                        Some(IpEndpoint::new(destination, 4000)),
                        Preps::None,
                        Instant::from_millis(now),
                    )
                    .unwrap();
                wire_steps(&mut sender, &mut receiver, &mut now, 8);
                let changed = receiver.changed();
                for &id in &ids {
                    assert!(changed.contains(&id));
                }
                assert!(!changed.contains(&connected), "connected local unicast address excludes broadcast");
                assert_eq!(receiver.recv(connected, &mut [0; 8], false), Err(NetError::WouldBlock));
                for &id in &ids {
                    let mut data = [0; 8];
                    assert_eq!(receiver.recv(id, &mut data, false).unwrap().copied, 3);
                    assert_eq!(&data[..3], b"all");
                    assert_eq!(receiver.recv(id, &mut data, false), Err(NetError::WouldBlock));
                }
                assert_eq!((receiver.socket_count(), b.used()), (sockets, used));
            }
            receiver.disconnect(connected, Instant::from_millis(now)).unwrap();
            receiver.changed();
            sender
                .send(
                    source,
                    b"one",
                    Some(IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), 4000)),
                    Preps::None,
                    Instant::from_millis(now),
                )
                .unwrap();
            wire_steps(&mut sender, &mut receiver, &mut now, 16);
            let mut data = [0; 8];
            assert_eq!(receiver.recv(ids[0], &mut data, false).unwrap().copied, 3);
            assert_eq!(&data[..3], b"one");
            for &id in &ids[1..] {
                assert_eq!(receiver.recv(id, &mut data, false), Err(NetError::WouldBlock));
            }
            assert_eq!(receiver.recv(connected, &mut data, false), Err(NetError::WouldBlock));
            for &id in &ids {
                receiver.close(id, false, Instant::from_millis(now));
            }
            receiver.close(connected, false, Instant::from_millis(now));
            assert_eq!(b.used(), 0);
        }),
        0
    );
}

#[test]
fn inline_loopback_poll_delivers_udp_and_icmp_without_allocation() {
    let mut s = stack();
    let b = budget();
    let mut preps: Vec<_> = (0..6).map(|_| udp(b)).collect();
    let icmp_prep = prepare_icmp(b).unwrap();
    let now = Instant::from_millis(10);

    assert_eq!(
        counted(|| {
            // IPv4 and IPv6 UDP receivers + senders on loopback (both explicit `to`
            // and connected `to = None`).
            for v6 in [false, true] {
                let fam = if v6 { Family::V6 } else { Family::V4 };
                let rx = s.open(fam, Proto::Udp).unwrap();
                let tx = s.open(fam, Proto::Udp).unwrap();
                let lo = addr(v6);
                let mut rx_prep = [preps.pop().unwrap()].into_iter();
                s.bind(
                    rx,
                    BindReq { addr: Some(lo), port: 4100 + u16::from(v6), ..BindReq::default() },
                    Preps::Udp(&mut rx_prep),
                    now,
                )
                .unwrap();
                let dst = IpEndpoint::new(lo, 4100 + u16::from(v6));
                assert!(s.routes_to_loopback(tx, Some(dst)));
                assert!(!s.routes_to_loopback(tx, Some(IpEndpoint::new(IpAddress::v4(192, 0, 2, 1), 80))));
                assert!(!s.routes_to_loopback(tx, None));

                let mut tx_prep = [preps.pop().unwrap()].into_iter();
                let payload = if v6 { b"lo6" } else { b"lo4" };
                s.send(tx, payload, Some(dst), Preps::Udp(&mut tx_prep), now).unwrap();
                // Single bounded inline loopback poll delivers immediately without poll_round.
                let poll = s.poll_loopback(now);
                assert!(!poll.more);
                assert!(!poll.earlier_deadline);
                assert_eq!(poll.popped, 1);

                // Drain dirty notifications in a tiny 1-slot batch to prove batching never loses a wake.
                let mut saw_rx = false;
                let mut batch = [None; 1];
                loop {
                    let (n, more) = s.drain_changed(&mut batch);
                    if n == 0 {
                        assert!(!more);
                        break;
                    }
                    assert_eq!(n, 1);
                    if batch[0] == Some(rx) {
                        saw_rx = true;
                    }
                    if !more {
                        break;
                    }
                }
                assert!(saw_rx, "receiver must be marked dirty by poll_loopback");

                let mut buf = [0u8; 8];
                let got = s.recv(rx, &mut buf, false).unwrap();
                assert_eq!(&buf[..got.copied], payload);

                // Connected UDP send (`to = None`): routes_to_loopback must resolve `e.peer`.
                let conn_tx = s.open(fam, Proto::Udp).unwrap();
                let c_prep = ConnectPrep::Udp(preps.pop().unwrap());
                s.connect(conn_tx, dst, Some(c_prep), now).unwrap();
                assert!(s.routes_to_loopback(conn_tx, None));
                let payload2 = if v6 { b"cn6" } else { b"cn4" };
                s.send(conn_tx, payload2, None, Preps::None, now).unwrap();
                let poll2 = s.poll_loopback(now);
                assert!(!poll2.more);
                let got2 = s.recv(rx, &mut buf, false).unwrap();
                assert_eq!(&buf[..got2.copied], payload2);

                s.close(conn_tx, false, now);
                s.close(tx, false, now);
                s.close(rx, false, now);
            }

            // ICMP echo ping on loopback also receives its reply in one poll_loopback pass.
            let ping = s.open(Family::V4, Proto::IcmpEcho { raw: false }).unwrap();
            let mut iprep = [icmp_prep].into_iter();
            let req = [8u8, 0, 0, 0, 0, 1, 0, 7];
            s.send(ping, &req, Some(IpEndpoint::new(addr(false), 0)), Preps::Icmp(&mut iprep), now).unwrap();
            let ipoll = s.poll_loopback(now);
            assert!(!ipoll.more);
            let mut reply = [0u8; 16];
            let got = s.recv(ping, &mut reply, false).unwrap();
            assert_eq!(got.copied, 8);
            assert_eq!(reply[0], 0); // Echo Reply
            assert_eq!(reply[7], 7);
            s.close(ping, false, now);
            // Reap any retired UDP/ICMP transports cleanly.
            let _ = s.poll_loopback(now + Duration::from_millis(1));
        }),
        0
    );
    assert_eq!(b.used(), 0);
}

#[test]
fn inline_loopback_leftover_work_and_earlier_deadline() {
    let b = budget();
    let now = Instant::from_millis(100);

    // 1. Exact RX_BUDGET (16) frames from 16 senders: `poll_loopback` pops all 16
    //    (`lo_queued == 0`), returns `more == true`, and sets `lo_needs_poll = true`
    //    so `poll_at(now) == Some(now)`. (Kills any mutant that drops
    //    `if more { self.lo_needs_poll = true; }`.)
    {
        let mut s = Stack::<Wire>::try_new(Loopback::try_new(65535, 32).unwrap(), Instant::ZERO, 4821).unwrap();
        let rx = s.open(Family::V4, Proto::Udp).unwrap();
        let dst = IpEndpoint::new(addr(false), 4200);
        s.bind(
            rx,
            BindReq { addr: Some(addr(false)), port: 4200, ..BindReq::default() },
            Preps::Udp(&mut [udp(b)].into_iter()),
            now,
        )
        .unwrap();
        let mut senders = Vec::new();
        for i in 0..(RX_BUDGET + 2) {
            let tx = s.open(Family::V4, Proto::Udp).unwrap();
            s.bind(
                tx,
                BindReq { addr: Some(addr(false)), port: 4201 + i as u16, ..BindReq::default() },
                Preps::Udp(&mut [udp(b)].into_iter()),
                now,
            )
            .unwrap();
            senders.push(tx);
        }
        let _ = s.poll_round(now);
        assert_eq!(s.poll_at(now), None);

        for (i, &tx) in senders[..RX_BUDGET].iter().enumerate() {
            s.send(tx, &[i as u8], Some(dst), Preps::None, now).unwrap();
        }
        let poll = s.poll_loopback(now);
        assert!(poll.more);
        assert_eq!(poll.popped, RX_BUDGET);
        assert_eq!(s.lo_queued(), 0);
        assert_eq!(s.poll_at(now), Some(now));
        let _ = s.poll_round(now);
        assert_eq!(s.poll_at(now), None);

        // Drain the 16 received datagrams.
        let mut buf = [0u8; 4];
        for _ in 0..RX_BUDGET {
            let got = s.recv(rx, &mut buf, false).unwrap();
            assert_eq!(got.copied, 1);
        }

        // 2. 18 (> RX_BUDGET) queued `lo` frames: single `poll_loopback` delivers 16,
        //    returns `more == true`, `poll_at(now) == Some(now)`, and a later `poll_round`
        //    delivers the remaining 2.
        for (i, &tx) in senders.iter().enumerate() {
            s.send(tx, &[i as u8], Some(dst), Preps::None, now).unwrap();
        }
        let poll = s.poll_loopback(now);
        assert!(poll.more);
        assert_eq!(poll.popped, RX_BUDGET);
        assert_eq!(s.lo_queued(), 2);
        assert_eq!(s.poll_at(now), Some(now));
        let mut got_count = 0;
        while s.recv(rx, &mut buf, false).is_ok() {
            got_count += 1;
        }
        assert_eq!(got_count, RX_BUDGET);

        let r = s.poll_round(now);
        assert!(!r.more);
        assert_eq!(s.lo_queued(), 0);
        assert_eq!(s.poll_at(now), None);
        while s.recv(rx, &mut buf, false).is_ok() {
            got_count += 1;
        }
        assert_eq!(got_count, RX_BUDGET + 2);

        for tx in senders {
            s.close(tx, false, now);
        }
        s.close(rx, false, now);
        let _ = s.poll_round(now + Duration::from_millis(1));
    }

    // 3. Sender's datagram is delivered when 16 frames from other sockets are
    //    queued ahead of it on a 16-slot loopback ring (2 bounded `poll_loopback` passes).
    {
        let mut s = Stack::<Wire>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 4822).unwrap();
        let rx_other = s.open(Family::V4, Proto::Udp).unwrap();
        let rx = s.open(Family::V4, Proto::Udp).unwrap();
        let dst_other = IpEndpoint::new(addr(false), 4300);
        let dst = IpEndpoint::new(addr(false), 4301);
        for (sock, port) in [(rx_other, 4300), (rx, 4301)] {
            s.bind(
                sock,
                BindReq { addr: Some(addr(false)), port, ..BindReq::default() },
                Preps::Udp(&mut [udp(b)].into_iter()),
                now,
            )
            .unwrap();
        }
        let mut others = Vec::new();
        for i in 0..16u16 {
            let tx_o = s.open(Family::V4, Proto::Udp).unwrap();
            s.bind(
                tx_o,
                BindReq { addr: Some(addr(false)), port: 4310 + i, ..BindReq::default() },
                Preps::Udp(&mut [udp(b)].into_iter()),
                now,
            )
            .unwrap();
            others.push(tx_o);
        }
        let tx = s.open(Family::V4, Proto::Udp).unwrap();
        s.bind(
            tx,
            BindReq { addr: Some(addr(false)), port: 4350, ..BindReq::default() },
            Preps::Udp(&mut [udp(b)].into_iter()),
            now,
        )
        .unwrap();
        let _ = s.poll_round(now);
        // Queue 16 frames from `others` (earlier SocketSet slots) ahead of `tx`.
        for (i, &tx_o) in others.iter().enumerate() {
            s.send(tx_o, &[i as u8], Some(dst_other), Preps::None, now).unwrap();
        }
        s.send(tx, b"mine", Some(dst), Preps::None, now).unwrap();
        // Pass 1 fills and drains the 16 frames ahead; `tx`'s datagram is still pending TX.
        let p1 = s.poll_loopback(now);
        assert!(p1.more);
        assert!(s.lo_tx_pending(tx));
        // Pass 2 transmits and pops `tx`'s datagram.
        let p2 = s.poll_loopback(now);
        assert!(!p2.more);
        assert!(!s.lo_tx_pending(tx));
        let mut buf = [0u8; 8];
        let got = s.recv(rx, &mut buf, false).unwrap();
        assert_eq!(&buf[..got.copied], b"mine");

        for sock in others.into_iter().chain([tx, rx, rx_other]) {
            s.close(sock, false, now);
        }
        let _ = s.poll_round(now + Duration::from_millis(1));
    }

    // 4. Inline `poll_loopback` processing a TCP segment that arms a delayed ACK
    //    reports `earlier_deadline == true` so the worker is kicked.
    {
        let mut s = Stack::<Wire>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 4823).unwrap();
        let l = s.open(Family::V4, Proto::Tcp).unwrap();
        s.bind(l, BindReq { addr: Some(addr(false)), port: 4400, ..BindReq::default() }, Preps::None, now).unwrap();
        let mut pool = [prepare_tcp(b, sizes()).unwrap(), prepare_tcp(b, sizes()).unwrap()].into_iter();
        s.listen(l, 1, sizes(), &mut pool, now).unwrap();
        let c = s.open(Family::V4, Proto::Tcp).unwrap();
        let dst = IpEndpoint::new(addr(false), 4400);
        assert_eq!(s.connect(c, dst, Some(prep(b)), now), Err(NetError::InProgress));
        for step in 0..8 {
            let _ = s.poll_round(now + Duration::from_millis(step));
        }
        let (srv, _) = s.accept(l).unwrap();
        let settled = now + Duration::from_millis(50);
        let _ = s.poll_round(settled);
        assert_eq!(s.poll_at(settled), None);

        // Queue 1 TCP byte and let `poll_loopback` deliver it (simulating a
        // concurrent UDP loopback send while a TCP segment is pending on `lo`).
        assert_eq!(s.send(c, b"a", None, Preps::None, settled), Ok(1));
        let poll = s.poll_loopback(settled);
        assert!(poll.earlier_deadline, "TCP delayed ACK timer must move deadline earlier");
        assert!(s.poll_at(settled).is_some());

        s.close(c, true, settled);
        s.close(srv, true, settled);
        s.close(l, false, settled);
        let _ = s.poll_round(settled + Duration::from_millis(1));
    }

    assert_eq!(b.used(), 0);
}

#[test]
fn inline_loopback_preserves_expiring_time_wait_tcp_rx() {
    let b = budget();
    let mut s = Stack::<Wire>::try_new(Loopback::try_new(65535, 16).unwrap(), Instant::ZERO, 4824).unwrap();
    let mut now = Instant::from_millis(100);

    // 1. Establish a loopback TCP pair and queue unread data at `c`.
    let l = s.open(Family::V4, Proto::Tcp).unwrap();
    s.bind(l, BindReq { addr: Some(addr(false)), port: 4500, ..BindReq::default() }, Preps::None, now).unwrap();
    let mut pool = [prepare_tcp(b, sizes()).unwrap(), prepare_tcp(b, sizes()).unwrap()].into_iter();
    s.listen(l, 1, sizes(), &mut pool, now).unwrap();
    let c = s.open(Family::V4, Proto::Tcp).unwrap();
    let dst = IpEndpoint::new(addr(false), 4500);
    assert_eq!(s.connect(c, dst, Some(prep(b)), now), Err(NetError::InProgress));
    for _ in 0..8 {
        now += Duration::from_millis(1);
        let _ = s.poll_round(now);
    }
    let (srv, _) = s.accept(l).unwrap();
    s.close(l, false, now);
    let payload = b"preserved-across-tw";
    assert_eq!(s.send(srv, payload, None, Preps::None, now), Ok(payload.len()));
    for _ in 0..8 {
        now += Duration::from_millis(1);
        let _ = s.poll_round(now);
    }

    // 2. Drive `c` into TIME-WAIT while keeping its unread RX bytes buffered.
    s.shutdown(c, Shut::Wr, now).unwrap();
    for _ in 0..8 {
        now += Duration::from_millis(1);
        let _ = s.poll_round(now);
    }
    s.close(srv, false, now);
    for _ in 0..8 {
        now += Duration::from_millis(1);
        let _ = s.poll_round(now);
    }
    assert!(s.poll_at(now).is_some(), "TIME-WAIT timer must be armed");

    // 3. Open an unrelated loopback UDP pair.
    let udp_rx = s.open(Family::V4, Proto::Udp).unwrap();
    let udp_tx = s.open(Family::V4, Proto::Udp).unwrap();
    let udp_dst = IpEndpoint::new(addr(false), 4501);
    s.bind(
        udp_rx,
        BindReq { addr: Some(addr(false)), port: 4501, ..BindReq::default() },
        Preps::Udp(&mut [udp(b)].into_iter()),
        now,
    )
    .unwrap();
    s.bind(
        udp_tx,
        BindReq { addr: Some(addr(false)), port: 4502, ..BindReq::default() },
        Preps::Udp(&mut [udp(b)].into_iter()),
        now,
    )
    .unwrap();
    let _ = s.poll_round(now);

    // 4. Advance past TIME-WAIT expiry (10 s) and run an unrelated UDP
    //    `poll_loopback` with no preceding `poll_round`.
    let expired = now + Duration::from_secs(11);
    assert_eq!(s.send(udp_tx, b"ping", Some(udp_dst), Preps::None, expired), Ok(4));
    let mut poll = LoopbackPoll::default();
    assert_eq!(
        counted(|| {
            poll = s.poll_loopback(expired);
        }),
        0
    );
    assert!(!poll.more);

    // UDP datagram was delivered inline.
    let mut ubuf = [0u8; 8];
    let ugot = s.recv(udp_rx, &mut ubuf, false).unwrap();
    assert_eq!(&ubuf[..ugot.copied], b"ping");

    // TCP receiver's unread RX bytes were retained before `poll_egress`, not lost.
    let mut tbuf = [0u8; 32];
    let tgot = s.recv(c, &mut tbuf, false).unwrap();
    assert_eq!(&tbuf[..tgot.copied], payload);
    assert_eq!(s.recv(c, &mut tbuf, false).unwrap().copied, 0);
    assert_eq!(s.take_error(c), None);

    s.close(c, false, expired);
    s.close(udp_tx, false, expired);
    s.close(udp_rx, false, expired);
    let _ = s.poll_round(expired + Duration::from_millis(1));
    assert_eq!(b.used(), 0);
}
