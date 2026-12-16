use super::*;
use crate::{
    kassert, kassert_eq,
    ktest::TestResult,
    linux::{
        errno,
        general::*,
        process::{self, KTEST_USER_VA as BASE},
    },
    net::{
        inet::{Proto, send_datagram},
        namespace::NetNs,
        sock::{RecvIo, SockOps, UserIovec, UserSpan, ktest_support::neg},
    },
    vfs::tun::tests::*,
};
use core::net::{Ipv4Addr, SocketAddrV4};
use lumen_net::{IpEndpoint, Ipv4Cidr, NetDevice, tun::*};
use lumen_sockabi::{Family, SockAddr};

pub(super) fn cycle() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        let old = file(fd);
        let net = NetStack::get();
        let ns = NetNs::initial();
        let up = list_interfaces(&ns)[1].unwrap();
        kassert_eq!((up.index, up.flags, up.mtu, up.mac[0] & 3), (2, 0x1043, 1500, 2));
        kassert_eq!(virtio_net::request_selftest(net), Err("net selftest: requires virtio-net"));
        let socket = call(__NR_socket, 2, 2, 0);
        put(BASE, &ifreq(None));
        kassert_eq!(ioctl(socket, crate::linux::ioctl::SIOCGIFADDR, BASE), neg(errno::EADDRNOTAVAIL));
        kassert_eq!(ioctl(socket, crate::linux::ioctl::SIOCGIFNETMASK, BASE), neg(errno::EADDRNOTAVAIL));
        kassert_eq!(ioctl(socket, crate::linux::ioctl::SIOCGIFFLAGS, BASE), 0);
        let mut req = [0; 40];
        crate::user::copy_from_user(&mut req, BASE).unwrap();
        kassert_eq!(&req[16..18], &0x1043u16.to_ne_bytes());
        close(socket);
        let previous = net.lock().generation;
        queue(fd, 8, 42);
        let counts = q(fd, |q| q.counters);
        close(fd);
        kassert_eq!(list_interfaces(&ns)[1].unwrap().flags, 0x1003);
        kassert_eq!(virtio_net::request_selftest(net), Err("net selftest: requires virtio-net"));
        kassert_eq!(open(true), fd);
        kassert_eq!(attach(fd), 0);
        kassert!(net.lock().generation > previous);
        kassert_eq!(tap::queues(old.tun().unwrap(), |q| q.inject(&[7; 64])), Err(errno::EBADFD));
        kassert_eq!(
            q(fd, |q| (q.depths(), q.counters.tx, q.counters.tx_drops)),
            ((0, 0), counts.tx, counts.tx_drops + 1)
        );
        Ok(())
    })
}
pub(super) fn exclusive() -> TestResult {
    run(|fd| {
        let held = file(fd);
        let other = open(true);
        let first = tap::reserve(held.tun().unwrap()).map_err(|_| "reserve")?;
        kassert_eq!(attach(other), neg(errno::EBUSY));
        close(fd);
        let mac = Mac::new([2; 6]).unwrap();
        kassert_eq!(
            tap::commit(held.tun().unwrap(), first.then(|| Tap::new(mac).unwrap()), mac, 1),
            Err(errno::EBADFD)
        );
        kassert_eq!(open(true), fd);
        kassert_eq!(attach(other), 0);
        kassert_eq!(attach(fd), neg(errno::EBUSY));
        close(other);
        kassert_eq!(attach(fd), 0);
        Ok(())
    })
}
pub(super) fn drops() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        let before = q(fd, |q| q.counters);
        for _ in 0..SLOTS {
            queue(fd, 1, 32);
            kassert_eq!(call(__NR_write, fd, BUF, 64), 64);
        }
        kassert_eq!(call(__NR_write, fd, BUF, 64), neg(errno::EAGAIN));
        kassert!(q(fd, |q| q.transmit(64, |_| ())).is_err());
        kassert_eq!(call(__NR_write, fd, BUF, 1515), 1515);
        let mac = [2, 3, 4, 5, 6, 7];
        put(BASE, &ifreq(Some(mac)));
        kassert_eq!(ioctl(fd, SIOCSIFHWADDR, BASE), 0);
        kassert_eq!(q(fd, |q| (q.depths(), q.info().mac)), ((0, 0), mac));
        let c = q(fd, |q| q.counters);
        kassert_eq!((c.rx_drops - before.rx_drops, c.tx_drops - before.tx_drops), (17, 16));
        kassert_eq!((c.rx_full - before.rx_full, c.tx_full - before.tx_full), (1, 1));
        // Replacement must discard already staged frames through the
        // kernel EthDevice wrapper, independently of socket TX drops.
        configure(15);
        NetStack::get()
            .with(|s| {
                s.device_mut().unwrap().transmit(43, |frame| {
                    frame.fill(0);
                    frame[12..14].copy_from_slice(&[8, 0]);
                    frame[26..30].copy_from_slice(&ip(15).octets());
                })
            })
            .map_err(|_| "stage old TX")?;
        kassert_eq!(q(fd, |q| q.depths()), (0, 1));
        let drops = q(fd, |q| q.counters.tx_drops);
        configure(16);
        kassert_eq!(q(fd, |q| (q.depths(), q.counters.tx_drops)), ((0, 0), drops + 1));
        Ok(())
    })
}

fn ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 2, n)
}
fn endpoint(n: u8) -> IpEndpoint {
    IpEndpoint::new(ip(n).into(), 7)
}
fn addr(n: u8) -> SockAddr {
    SockAddr::Inet(SocketAddrV4::new(ip(n), 7))
}
fn configure(n: u8) {
    NetStack::get().with(|s| s.configure_eth(Some(Ipv4Cidr::new(ip(n), 24)), None)).unwrap();
}
fn private(policy: Option<&str>) -> Arc<NetNs> {
    let ns = NetNs::new(0, policy.map(|v| Arc::new(v.parse().unwrap()))).unwrap();
    process::current_process().install_net_namespace(ns.clone());
    ns
}
fn udp() -> Arc<InetSocket> {
    InetSocket::new(Family::Inet, Proto::Udp).unwrap()
}
fn send(s: &InetSocket, n: u8) -> Result<usize, u32> {
    send_datagram(s, b"!", Some(endpoint(n)), true, 0, false)
}
fn round() {
    let _ = NetStack::get().with(|s| s.poll_round(now()));
}
fn reply(fd: u64, src: u8, port: u16) {
    use smoltcp::wire::*;
    q(fd, |q| {
        let mut data = [0; 43];
        let mut eth = EthernetFrame::new_unchecked(&mut data[..]);
        eth.set_src_addr(EthernetAddress([2; 6]));
        eth.set_dst_addr(EthernetAddress(q.info().mac));
        eth.set_ethertype(EthernetProtocol::Ipv4);
        let mut pkt = Ipv4Packet::new_unchecked(eth.payload_mut());
        pkt.set_version(4);
        pkt.set_header_len(20);
        pkt.set_total_len(29);
        pkt.set_hop_limit(64);
        pkt.set_next_header(IpProtocol::Udp);
        pkt.set_src_addr(ip(src));
        pkt.set_dst_addr(ip(15));
        pkt.fill_checksum();
        let mut u = UdpPacket::new_unchecked(pkt.payload_mut());
        u.set_src_port(7);
        u.set_dst_port(port);
        u.set_len(9);
        u.payload_mut()[0] = src;
        u.fill_checksum(&ip(src).into(), &ip(15).into());
        q.inject(&data).unwrap();
    });
    round();
}
fn fill(s: &InetSocket, n: u8) -> TestResult {
    for _ in 0..32 {
        kassert_eq!(send(s, n), Ok(1));
    }
    kassert_eq!(send(s, n), Err(errno::EAGAIN));
    Ok(())
}
pub(super) fn policy() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        configure(15);
        let p = process::current_process();
        let boot = p.net_namespace();
        private(None);
        let s = udp();
        kassert_eq!(send(&s, 100), Err(errno::ENETUNREACH));
        s.release();
        let ns = private(Some("10.0.2.100:7"));
        // A refusal after the preliminary plain-v4 check must leave the
        // private socket eligible for its first authorized external route.
        let dual = InetSocket::new(Family::Inet6, Proto::Udp).map_err(|_| "dual")?;
        kassert_eq!(crate::net::udp::connect_after_v6only_change(&dual), Err(errno::EAFNOSUPPORT));
        kassert_eq!(dual.with(|s, id| s.set_opt(id, lumen_net::NetOpt::V6Only(false), now())), Ok(()));
        kassert_eq!(dual.connect(&addr(100), true), Ok(()));
        kassert!(core::ptr::eq(dual.net(), NetStack::get()));
        dual.release();
        let connected = udp();
        kassert_eq!(connected.connect(&addr(101), true), Err(errno::EACCES));
        kassert_eq!(connected.connect(&addr(100), true), Ok(()));
        connected.release();
        let s = udp();
        kassert_eq!(send(&s, 101), Err(errno::EACCES));
        kassert_eq!(send(&s, 100), Ok(1));
        let port = s.query(|s, id| s.local_endpoint(id)).unwrap().port;
        let spans = [UserSpan { base: BUF, len: 1 }];
        for (src, expected) in [(101, Err(errno::EAGAIN)), (100, Ok(1))] {
            reply(fd, src, port);
            kassert_eq!(s.query(|s, id| s.datagram_len(id).map(|v| v.0)), Ok(1));
            let mut io = RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: true };
            kassert_eq!(s.recv(&mut io).map(|r| r.bytes), expected);
            kassert_eq!(s.query(|s, id| s.datagram_len(id)), Err(NetError::WouldBlock));
        }
        configure(16);
        kassert_eq!(send(&s, 100), Ok(1));
        // Supply the neighbor's ARP reply and inspect the emitted IPv4 source.
        let mut arp = [0u8; 42];
        arp[6..12].fill(2);
        arp[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
        arp[22..28].fill(2);
        arp[28..32].copy_from_slice(&ip(100).octets());
        arp[38..].copy_from_slice(&ip(16).octets());
        q(fd, |q| {
            let mac = q.info().mac;
            arp[..6].copy_from_slice(&mac);
            arp[32..38].copy_from_slice(&mac);
            q.inject(&arp).unwrap();
        });
        round();
        let mut frame = [0; 1514];
        let mut found = false;
        while let Some(n) = q(fd, |q| q.read(&mut frame)) {
            if n == 43 && frame[42] == b'!' {
                kassert_eq!(&frame[26..30], &ip(16).octets());
                found = true;
            }
        }
        kassert!(found);
        p.install_net_namespace(boot.clone());
        let reserved = udp();
        reserved.bind(&SockAddr::Inet(SocketAddrV4::new(ip(16), 42007))).map_err(|_| "reserve")?;
        configure(15);
        p.install_net_namespace(ns);
        // Ephemeral selection skips every occupied port, even on another
        // IP. Bind the provisional uplink explicitly to force a collision.
        let net = NetStack::get();
        let mut preps = [lumen_net::prepare_udp(net.budget(), BufSizes::default()).unwrap()].into_iter();
        let conflict = net.with(|stack| {
            let id = stack.open(lumen_net::Family::V4, lumen_net::Proto::Udp).unwrap();
            stack.restrict_to_eth(id, endpoint(100).addr).unwrap();
            let req = lumen_net::BindReq { port: 42007, addr: Some(ip(15).into()), ..Default::default() };
            stack.bind(id, req, lumen_net::Preps::Udp(&mut preps), now()).unwrap();
            id
        });
        configure(16);
        let result = net.with(|stack| stack.send(conflict, b"x", Some(endpoint(100)), lumen_net::Preps::None, now()));
        kassert_eq!(result, Err(NetError::AddrNotAvail));
        reserved.release();
        net.with(|s| s.close(conflict, false, now()));
        fill(&s, 100)?;
        let other = s.clone();
        let t = process::spawn_test_thread(move |_| send_datagram(&other, b"x", Some(endpoint(100)), false, 0, false))?;
        wait_for(|| t.blocked());
        p.install_net_namespace(boot);
        close(fd);
        wait_for(|| t.finished());
        kassert_eq!(t.join()?, Err(errno::ENETUNREACH));
        s.release();
        kassert_eq!(open(true), fd);
        Ok(())
    })
}

// Force a lease replacement exactly between preparation and commit.
static REPLACE: AtomicU8 = AtomicU8::new(0);
pub(crate) fn before_commit() {
    let n = REPLACE.swap(0, Ordering::AcqRel);
    if n != 0 {
        configure(n);
    }
}
pub(super) fn generation() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        let p = process::current_process();
        let boot = p.net_namespace();
        let net = NetStack::get();
        for exact in [false, true] {
            let ns = private(Some(if exact { "10.0.2.16:7" } else { "10.0.2.0/24:7" }));
            configure(15);
            let tcp = InetSocket::new(Family::Inet, Proto::tcp()).map_err(|_| "TCP socket")?;
            let before = net.with(|s| s.free_socket_slots());
            REPLACE.store(16, Ordering::Release);
            let connected = tcp.connect(&addr(16), true);
            if exact {
                kassert_eq!(connected, Err(errno::EINPROGRESS));
                kassert!(core::ptr::eq(tcp.net(), net));
            } else {
                kassert_eq!(connected, Err(errno::EACCES));
                kassert!(core::ptr::eq(tcp.net(), ns.stack()));
                kassert_eq!(net.with(|s| s.free_socket_slots()), before);
            }
            tcp.release();
            for connect in [false, true] {
                configure(15);
                let s = udp();
                s.bind(&SockAddr::Inet(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))).map_err(|_| "bind")?;
                let old = s.id();
                let name = s.local_name().unwrap();
                let slots = net.with(|s| s.free_socket_slots());
                REPLACE.store(16, Ordering::Release);
                let result = if connect { s.connect(&addr(16), true) } else { send(&s, 16).map(|_| ()) };
                if exact {
                    kassert_eq!(result, Ok(()));
                } else {
                    kassert_eq!(result, Err(errno::EACCES));
                    kassert_eq!(s.local_name(), Ok(name));
                    kassert!(ns.stack().lock().entries[old.index()].as_ref().is_some_and(|e| e.id == old));
                    kassert_eq!(net.with(|s| s.free_socket_slots()), slots);
                    kassert_eq!(q(fd, |q| q.depths()), (0, 0));
                    kassert_eq!(send(&s, 17), Ok(1));
                }
                kassert!(core::ptr::eq(s.net(), net));
                kassert!(!ns.stack().with(|s| s.contains(old)));
                s.release();
            }
        }
        private(Some("10.0.2.0/24:7"));
        configure(15);
        let (live, retired) = (udp(), udp());
        fill(&live, 16)?;
        kassert_eq!(send(&retired, 16), Ok(1));
        retired.release();
        let other = live.clone();
        let t = process::spawn_test_thread(move |_| send_datagram(&other, b"x", Some(endpoint(16)), false, 0, false))?;
        wait_for(|| t.blocked());
        let drops = net.with(|s| s.socket_drops());
        configure(16);
        live.notify();
        wait_for(|| t.finished());
        kassert_eq!(t.join()?, Err(errno::EACCES));
        round();
        round();
        kassert_eq!(net.with(|s| s.socket_drops()), drops + 33);
        live.release();
        p.install_net_namespace(boot);
        Ok(())
    })
}
