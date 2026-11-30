mod support;
use lumen_net::*;
use support::*;

#[test]
fn udp_metadata_preserves_destination_tos_and_peek_across_disconnect() {
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let family = if v6 { Family::V6 } else { Family::V4 };
        let rx = s.open(family, Proto::Udp).unwrap();
        let tx = s.open(family, Proto::Udp).unwrap();
        let mut preps = [udp(b)].into_iter();
        s.bind(
            rx,
            BindReq { addr: v6.then(|| addr(true)), port: 0, ..BindReq::default() },
            Preps::Udp(&mut preps),
            Instant::ZERO,
        )
        .unwrap();
        let mut dst = s.local_endpoint(rx).unwrap();
        if !v6 {
            // A wildcard binding must report the actual alias destination,
            // not 0.0.0.0 or the interface's primary 127.0.0.1 address.
            dst.addr = IpAddress::v4(127, 0, 0, 2);
        }
        s.connect(tx, dst, Some(ConnectPrep::Udp(udp(b))), Instant::ZERO).unwrap();
        // Changing a sender's option after enqueue must not change old packets.
        for tos in [0xb9, 0x26, 0] {
            s.set_opt(tx, NetOpt::Tos(tos), Instant::ZERO).unwrap();
            s.send(tx, &[tos], None, Preps::None, Instant::ZERO).unwrap();
        }
        let mut now = 0;
        steps(&mut s, &mut now, 8);
        // Auto-bound port release retires the receive queue intact.
        s.disconnect(rx, Instant::from_millis(now)).unwrap();
        for tos in [0xb9, 0x26, 0] {
            for peek in [true, true, false] {
                let (len, ticket) = s.datagram_len(rx).unwrap();
                assert_eq!(len, 1);
                let mut bytes = [0; 1];
                let got = s.recv_ticket(rx, ticket, &mut bytes, peek).unwrap();
                assert_eq!(bytes, [tos]);
                assert_eq!(
                    got.datagram,
                    Some(DatagramMeta {
                        destination: dst,
                        spec_dst: if v6 { Ipv4Address::UNSPECIFIED } else { Ipv4Address::new(127, 0, 0, 2) },
                        ifindex: 1,
                        tos: if v6 { 0 } else { tos }
                    })
                );
            }
        }
        assert_eq!(s.datagram_len(rx), Err(NetError::WouldBlock));
    }
}

#[test]
fn udp_payload_above_max_returns_message_size() {
    for v6 in [false, true] {
        let mut s = stack();
        let b = budget();
        let tx = s.open(if v6 { Family::V6 } else { Family::V4 }, Proto::Udp).unwrap();
        s.connect(tx, IpEndpoint::new(addr(v6), 1234), Some(ConnectPrep::Udp(udp(b))), Instant::ZERO).unwrap();
        assert_eq!(s.send(tx, &[0; 65536], None, Preps::None, Instant::ZERO), Err(NetError::MsgSize));
        assert_eq!(s.send(tx, b"ok", None, Preps::None, Instant::ZERO), Ok(2));
    }
}

#[test]
fn ethernet_udp_tos_checksum_and_broadcast_spec_dst() {
    use smoltcp::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet, UdpPacket};
    let (nic, mut peer) = Wire::pair();
    let mut s = stack();
    let local = Ipv4Address::new(10, 0, 0, 1);
    let remote = Ipv4Address::new(10, 0, 0, 2);
    s.attach_eth(nic, EthConfig::Static { addr: Ipv4Cidr::new(local, 24), router: None }, Instant::ZERO, 544).unwrap();
    let b = budget();
    let rx = bind_udp(&mut s, b, None, 1544, false);
    let tx = bind_udp(&mut s, b, Some(local.into()), 2544, false);
    s.set_opt(tx, NetOpt::Broadcast(true), Instant::ZERO).unwrap();
    let mut now = 0;
    for destination in [Ipv4Address::new(10, 0, 0, 255), Ipv4Address::BROADCAST, Ipv4Address::new(224, 0, 0, 1)] {
        for tos in [0xb9, 0x26] {
            s.set_opt(tx, NetOpt::Tos(tos), Instant::ZERO).unwrap();
            let wire_destination = if destination.is_multicast() { Ipv4Address::BROADCAST } else { destination };
            s.send(tx, &[tos], Some(IpEndpoint::new(wire_destination.into(), 1544)), Preps::None, Instant::ZERO)
                .unwrap();
            s.set_opt(tx, NetOpt::Tos(0), Instant::ZERO).unwrap();
            steps(&mut s, &mut now, 4);
            let mut frame = [0; ETH_FRAME_MAX];
            let len = peer.receive(&mut frame).expect("Ethernet UDP transmission");
            let eth = EthernetFrame::new_checked(&frame[..len]).unwrap();
            assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            assert_eq!((ip.dscp() << 2) | ip.ecn(), tos);
            assert!(ip.verify_checksum());
            assert_eq!(ip.dst_addr(), wire_destination);
            // Replay as an incoming packet from the peer, repairing both checksums.
            frame[6..12].copy_from_slice(&peer.info().mac);
            if destination.is_multicast() {
                frame[..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);
            }
            let mut ip = Ipv4Packet::new_checked(&mut frame[14..len]).unwrap();
            ip.set_src_addr(remote);
            ip.set_dst_addr(destination);
            ip.fill_checksum();
            let mut udp = UdpPacket::new_checked(ip.payload_mut()).unwrap();
            udp.fill_checksum(&remote.into(), &destination.into());
            peer.transmit(len, |out| out.copy_from_slice(&frame[..len])).unwrap();
            steps(&mut s, &mut now, 4);
            for peek in [true, false] {
                let mut data = [0];
                let got = s.recv(rx, &mut data, peek).unwrap();
                assert_eq!(data, [tos]);
                assert_eq!(
                    got.datagram,
                    Some(DatagramMeta {
                        destination: IpEndpoint::new(destination.into(), 1544),
                        spec_dst: local,
                        ifindex: 2,
                        tos,
                    })
                );
            }
        }
    }
}
