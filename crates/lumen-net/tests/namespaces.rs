mod support;

use lumen_net::namespace::{NetPolicy, Protocol, StackChoice, choose_stack};
use lumen_net::*;
use support::*;

fn endpoint(addr: &str, port: u16) -> IpEndpoint {
    IpEndpoint::new(addr.parse().unwrap(), port)
}

#[test]
fn namespace_policy_matches_prefix_ports_protocol_and_mapped_addresses() {
    let p: NetPolicy = "10.0.2.100:7,10.0.2.0/24:53-54/udp,[2001:db8::]/32:443/tcp".parse().unwrap();
    for ip in ["10.0.2.100", "::ffff:10.0.2.100"] {
        assert!(p.allows(endpoint(ip, 7), Protocol::Tcp, false));
        assert!(p.allows(endpoint(ip, 7), Protocol::Udp, false));
        assert!(!p.allows(endpoint(ip, 80), Protocol::Tcp, false));
    }
    for port in [53, 54] {
        assert!(p.allows(endpoint("10.0.2.3", port), Protocol::Udp, false));
        assert!(!p.allows(endpoint("10.0.2.3", port), Protocol::Tcp, false));
    }
    for port in [52, 55] {
        assert!(!p.allows(endpoint("10.0.2.3", port), Protocol::Udp, false));
    }
    assert!(!p.allows(endpoint("10.0.3.3", 53), Protocol::Udp, false));
    assert!(p.allows(endpoint("2001:db8::12", 443), Protocol::Tcp, false));
    assert!(!p.allows(endpoint("2001:db9::12", 443), Protocol::Tcp, false));
    assert!(!p.allows(endpoint("2001:db8::12", 443), Protocol::Udp, false));
    let mapped: NetPolicy = "[::ffff:10.0.2.100]/128:7/tcp".parse().unwrap();
    assert!(mapped.allows(endpoint("10.0.2.100", 7), Protocol::Tcp, false));
}

#[test]
fn namespace_policy_denies_empty_and_requires_exact_boot_address() {
    let ep = endpoint("10.0.2.15", 53);
    assert!(!NetPolicy::default().allows(ep, Protocol::Udp, false));
    let broad: NetPolicy = "10.0.2.0/24:53/udp".parse().unwrap();
    assert!(broad.allows(ep, Protocol::Udp, false));
    assert!(!broad.allows(ep, Protocol::Udp, true));
    let exact: NetPolicy = "10.0.2.15/32:53/udp".parse().unwrap();
    assert!(exact.allows(ep, Protocol::Udp, true));
    assert!(!broad.is_superset_of(&exact));
    let extended: NetPolicy = "10.0.2.15:1-100/any,10.0.2.0/24:53/udp".parse().unwrap();
    assert!(extended.is_superset_of(&exact));
    assert!(extended.is_superset_of(&broad));
    assert!(!exact.is_superset_of(&extended));
}

#[test]
fn namespace_policy_rejects_malformed_grants() {
    for bad in [
        "host:80",
        "10.0.0.1/33:80",
        "10.0.0.1:65536",
        "10.0.0.1:3-1",
        "10.0.0.1:80/icmp",
        "[::1]/129:80",
        "[::ffff:10.0.0.1]/95:80",
        "::1:80",
        "10.0.0.1:80,",
        ",",
        "10.0.0.1:",
    ] {
        assert_eq!(bad.parse::<NetPolicy>(), Err(NetError::Inval), "{bad}");
    }
}

#[test]
fn namespace_stack_choice_is_fixed_and_wildcard_is_private() {
    for addr in [
        None,
        Some(endpoint("0.0.0.0", 0).addr),
        Some(endpoint("::", 0).addr),
        Some(endpoint("127.99.0.1", 0).addr),
        Some(endpoint("::1", 0).addr),
        Some(endpoint("::ffff:127.0.0.1", 0).addr),
    ] {
        assert_eq!(choose_stack(None, false, true, addr), Ok(StackChoice::Own));
        assert_eq!(choose_stack(Some(StackChoice::Uplink), false, true, addr), Err(NetError::NetUnreach));
    }
    let external = Some(endpoint("10.0.2.100", 7).addr);
    assert_eq!(choose_stack(None, false, false, external), Err(NetError::NetUnreach));
    assert_eq!(choose_stack(None, false, true, external), Ok(StackChoice::Uplink));
    assert_eq!(choose_stack(Some(StackChoice::Own), false, true, external), Err(NetError::NetUnreach));
    assert_eq!(choose_stack(Some(StackChoice::Uplink), false, true, external), Ok(StackChoice::Uplink));
    assert_eq!(choose_stack(Some(StackChoice::Own), true, false, external), Ok(StackChoice::Own));
}

#[test]
fn namespace_stacks_isolate_ports_and_loopback_delivery() {
    for v6 in [false, true] {
        let mut first = stack();
        let mut second = stack();
        let b = budget();
        let a = bind_udp(&mut first, b, Some(addr(v6)), 12345, v6);
        let other = bind_udp(&mut second, b, Some(addr(v6)), 12345, v6);
        let sender = bind_udp(&mut first, b, Some(addr(v6)), 12346, v6);
        first.send(sender, b"private", Some(IpEndpoint::new(addr(v6), 12345)), Preps::None, Instant::ZERO).unwrap();
        let mut clock = 0;
        steps(&mut first, &mut clock, 8);
        steps(&mut second, &mut clock, 8);
        let mut out = [0; 7];
        assert_eq!(first.recv(a, &mut out, false).unwrap().copied, 7);
        assert_eq!(&out, b"private");
        assert_eq!(second.recv(other, &mut out, false), Err(NetError::WouldBlock));
        assert_eq!(second.interface_addresses(IfaceId::Eth0), &[]);
        assert_eq!(
            second.send(other, b"x", Some(endpoint("10.0.2.100", 7)), Preps::None, Instant::ZERO),
            Err(NetError::NetUnreach)
        );
    }
}

#[test]
fn namespace_migration_preserves_options_and_shutdown_and_refuses_bound_socket() {
    let mut own = stack();
    let mut boot = stack();
    let id = own.open(Family::V6, Proto::Udp).unwrap();
    own.set_opt(id, NetOpt::V6Only(true), Instant::ZERO).unwrap();
    own.set_opt(id, NetOpt::Ttl(23), Instant::ZERO).unwrap();
    let _ = own.shutdown(id, Shut::RdWr, Instant::ZERO);
    let state = own.unbound_state(id).unwrap();
    let migrated = boot.open(Family::V6, Proto::Udp).unwrap();
    boot.install_unbound_state(migrated, state).unwrap();
    assert_eq!(boot.get_opt(migrated, OptQuery::V6Only), Ok(NetOpt::V6Only(true)));
    assert_eq!(boot.get_opt(migrated, OptQuery::Ttl), Ok(NetOpt::Ttl(23)));
    assert_eq!(boot.readiness(migrated), own.readiness(id));
    assert!(boot.readiness(migrated).rdhup);
    assert_eq!(boot.send(migrated, b"x", Some(endpoint("::1", 1234)), Preps::None, Instant::ZERO), Err(NetError::Pipe));
    own.bind(
        id,
        BindReq { addr: Some(addr(true)), port: 1234, ..Default::default() },
        Preps::Udp(&mut [udp(budget())].into_iter()),
        Instant::ZERO,
    )
    .unwrap();
    assert!(own.unbound_state(id).is_err());
    assert!(own.install_unbound_state(id, state).is_err());
}

#[test]
fn namespace_policy_superset_checks_each_clause_and_ipv6_exactness() {
    for (new, old) in [
        ("10.0.2.0/32:53", "10.0.2.0/24:53"),
        ("10.0.3.0/24:53", "10.0.2.0/24:53"),
        ("10.0.2.0/24:53-60", "10.0.2.0/24:50-60"),
        ("10.0.2.0/24:50-55", "10.0.2.0/24:50-60"),
        ("10.0.2.0/24:53/udp", "10.0.2.0/24:53/any"),
    ] {
        assert!(
            !new.parse::<NetPolicy>().unwrap().is_superset_of(&old.parse().unwrap()),
            "{new} must not contain {old}"
        );
    }
    let broad: NetPolicy = "[fec0::]/64:53".parse().unwrap();
    let exact: NetPolicy = "[fec0::]/128:53".parse().unwrap();
    assert!(!broad.allows(endpoint("fec0::", 53), Protocol::Udp, true));
    assert!(exact.allows(endpoint("fec0::", 53), Protocol::Udp, true));
    assert!(!exact.allows(endpoint("fec0::", 53), Protocol::Any, false));
    assert_eq!("10.0.2.5/24:53".parse::<NetPolicy>(), "10.0.2.0/24:53".parse());
    assert_eq!("[fec0::5]/64:53".parse::<NetPolicy>(), "[fec0::]/64:53".parse());
    for bad in ["", "10.0.2.0/+24:53", "10.0.2.0: +53", "10.0.2.0:+53", "10.0.2.0:50-+60"] {
        assert_eq!(bad.parse::<NetPolicy>(), Err(NetError::Inval), "{bad}");
    }
}
