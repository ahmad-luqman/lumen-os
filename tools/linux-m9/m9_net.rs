//! `m9_net`: M9's ring-3 checks of TCP, UDP, ICMP, socket options and network
//! stress (`tests/scenarios/test_net.py`; ARCHITECTURE section 15, "M9's tests").
//!
//! B0 (#471) builds and stages the empty skeleton; C3, C4, C5, C6 and C8 add
//! their modes and checks.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[macro_use]
mod common;

use common::*;
use core::ffi::c_int;

const USAGE: &str = "usage: m9_net <mode>";

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: c_int, argv: *const *const u8) -> c_int {
    // SAFETY: musl supplies argc readable pointers to NUL-terminated arguments.
    let (args, n) = unsafe { common::args(argc, argv) };
    if n == 2 && args[1] == b"icmp" {
        return common::run_checks(&[
            ("ping_ipv4_identifiers_and_replies", &|| ping(false)),
            ("ping_ipv6_identifiers_and_replies", &|| ping(true)),
            ("raw_ipv4_headers_requests_and_replies", &|| raw(false)),
            ("raw_ipv6_requests_and_replies", &|| raw(true)),
            ("icmpv6_options_and_partial_filter", &icmpv6_options),
            ("icmp_errors_peek_truncation_and_disconnect", &icmp_io),
        ]);
    }
    say!("{USAGE}");
    common::USAGE_EXIT
}

fn icmp_socket(v6: bool, raw: bool) -> Result<Socket, Fail> {
    Socket::open(
        if v6 { AF_INET6 } else { AF_INET },
        if raw { SOCK_RAW } else { SOCK_DGRAM },
        if v6 { IPPROTO_ICMPV6 } else { IPPROTO_ICMP },
    )
}

fn send_icmp(socket: &Socket, v6: bool, bytes: &[u8], named: bool) -> i64 {
    let (addr, len) = loopback(v6, 0);
    socket.sendto(bytes, 0, named.then_some(&addr[..len]))
}

fn request(v6: bool, ident: u16, seq: u16) -> [u8; 24] {
    let mut bytes = [0x5a; 24];
    bytes[0] = if v6 { 128 } else { 8 };
    bytes[1..4].fill(0);
    bytes[4..6].copy_from_slice(&ident.to_be_bytes());
    bytes[6..8].copy_from_slice(&seq.to_be_bytes());
    // Raw v4 callers supply the checksum; ping sockets rewrite it, and raw
    // ICMPv6 always has the transport's pseudo-header checksum.
    if !v6 {
        let sum = checksum(&bytes);
        bytes[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    bytes
}

fn reply(bytes: &[u8], v6: bool, ident: u16, seq: u16) -> R {
    eq("echo reply type, never request", i64::from(bytes[0]), if v6 { 129 } else { 0 })?;
    eq("identifier", i64::from(u16::from_be_bytes([bytes[4], bytes[5]])), i64::from(ident))?;
    eq("sequence", i64::from(u16::from_be_bytes([bytes[6], bytes[7]])), i64::from(seq))?;
    ensure("payload", bytes[8..] == [0x5a; 16], bytes.len() as i64)?;
    if !v6 {
        eq("reply checksum", i64::from(checksum(bytes)), 0)?;
    }
    Ok(())
}

fn ping(v6: bool) -> R {
    for bound in [false, true] {
        let socket = icmp_socket(v6, false)?;
        let explicit = 0x483;
        if bound {
            let (addr, len) = loopback(v6, explicit);
            socket.bind_raw(&addr[..len])?;
        }
        for seq in 1..=3 {
            let req = request(v6, 0xbeef, seq);
            eq("send echo", send_icmp(&socket, v6, &req, true), 24)?;
            let ident = socket.local_port()?;
            ensure("nonzero autobind", ident != 0 && ident != 0xbeef, i64::from(ident))?;
            if bound {
                eq("explicit identifier", i64::from(ident), i64::from(explicit))?;
            }
            let mut buf = [0u8; 128];
            eq("ping has no IP header", socket.recvfrom(&mut buf, 0), 24)?;
            reply(&buf[..24], v6, ident, seq)?;
        }
        let mut buf = [0; 128];
        eq("ping queue contains no requests", socket.recvfrom(&mut buf, MSG_DONTWAIT), EAGAIN)?;
    }
    Ok(())
}

fn raw(v6: bool) -> R {
    let socket = icmp_socket(v6, true)?;
    let (addr, len) = loopback(v6, 777);
    socket.bind_raw(&addr[..len])?; // must not select the raw identifier
    let req = request(v6, 0x4321, 7);
    eq("send raw echo", send_icmp(&socket, v6, &req, true), 24)?;
    let mut seen = [false; 2];
    for _ in 0..2 {
        let mut buf = [0u8; 128];
        let header = if v6 { 0 } else { 20 };
        eq("raw datagram size", socket.recvfrom(&mut buf, 0), (24 + header) as i64)?;
        if !v6 {
            eq("IPv4 version and IHL", i64::from(buf[0]), 0x45)?;
            eq("IPv4 length", i64::from(u16::from_be_bytes([buf[2], buf[3]])), 44)?;
            eq("IPv4 protocol", i64::from(buf[9]), 1)?;
            ensure("IPv4 endpoints", buf[12..20] == [127, 0, 0, 1, 127, 0, 0, 1], 0)?;
            eq("IPv4 header checksum", i64::from(checksum(&buf[..20])), 0)?;
        }
        let packet = &buf[header..header + 24];
        eq("raw first-send identifier", i64::from(u16::from_be_bytes([packet[4], packet[5]])), 0x4321)?;
        if packet[0] == if v6 { 128 } else { 8 } {
            ensure("one request", !seen[0], 0)?;
            seen[0] = true;
        } else {
            reply(packet, v6, 0x4321, 7)?;
            ensure("one reply", !seen[1], 0)?;
            seen[1] = true;
        }
    }
    ensure("raw keeps both directions", seen == [true, true], 0)
}

fn icmpv6_options() -> R {
    let socket = icmp_socket(true, true)?;
    let mut filter = [0xffu8; 32];
    filter[16] &= !2; // permit type 129
    socket.set_opt(IPPROTO_ICMPV6, ICMPV6_FILTER, &filter)?;
    let mut out = [0; 40];
    eq("filter output length", socket.get_opt(IPPROTO_ICMPV6, ICMPV6_FILTER, &mut out)? as i64, 32)?;
    ensure("all filter bits", out[..32] == filter, 0)?;
    socket.set_opt(IPPROTO_ICMPV6, ICMPV6_FILTER, &[0x12, 0x34, 0x56])?;
    filter[..3].copy_from_slice(&[0x12, 0x34, 0x56]);
    socket.set_opt(IPPROTO_ICMPV6, ICMPV6_FILTER, &[])?;
    eq("partial filter length", socket.get_opt(IPPROTO_ICMPV6, ICMPV6_FILTER, &mut out)? as i64, 32)?;
    ensure("partial set retains tail", out[..32] == filter, 0)?;

    // IPV6_CHECKSUM (Linux v6.12 net/ipv6/raw.c:1005-1015, 1073-1082):
    // set at IPPROTO_IPV6 is -EINVAL; get works at both levels (default 2);
    // set at SOL_RAW rejects odd positive and normalizes negative to -1.
    let mut val = [0u8; 4];
    eq("default IPV6_CHECKSUM at IPPROTO_IPV6", socket.get_opt(IPPROTO_IPV6, IPV6_CHECKSUM, &mut val)? as i64, 4)?;
    eq("default IPV6_CHECKSUM value", i64::from(i32::from_le_bytes(val)), 2)?;
    eq(
        "setsockopt(IPPROTO_IPV6, IPV6_CHECKSUM) -> -EINVAL",
        socket.set_opt_raw(IPPROTO_IPV6, IPV6_CHECKSUM, &2i32.to_le_bytes()),
        EINVAL,
    )?;
    eq(
        "odd SOL_RAW IPV6_CHECKSUM -> -EINVAL",
        socket.set_opt_raw(SOL_RAW, IPV6_CHECKSUM, &3i32.to_le_bytes()),
        EINVAL,
    )?;
    socket.set_opt(SOL_RAW, IPV6_CHECKSUM, &(-5i32).to_le_bytes())?;
    eq("get negative checksum at SOL_RAW", socket.get_opt(SOL_RAW, IPV6_CHECKSUM, &mut val)? as i64, 4)?;
    eq("negative checksum normalized to -1", i64::from(i32::from_le_bytes(val)), -1)?;
    eq("get negative checksum at IPPROTO_IPV6", socket.get_opt(IPPROTO_IPV6, IPV6_CHECKSUM, &mut val)? as i64, 4)?;
    eq("negative checksum at IPPROTO_IPV6", i64::from(i32::from_le_bytes(val)), -1)?;
    socket.set_opt(SOL_RAW, IPV6_CHECKSUM, &2i32.to_le_bytes())?;
    eq("get checksum at IPPROTO_IPV6", socket.get_opt(IPPROTO_IPV6, IPV6_CHECKSUM, &mut val)? as i64, 4)?;
    eq("checksum value at IPPROTO_IPV6", i64::from(i32::from_le_bytes(val)), 2)?;

    // IPV6_HOPLIMIT (52) is a cmsg type only, not a socket option (-ENOPROTOOPT).
    eq(
        "set IPV6_HOPLIMIT -> -ENOPROTOOPT",
        socket.set_opt_raw(IPPROTO_IPV6, IPV6_HOPLIMIT, &37i32.to_le_bytes()),
        ENOPROTOOPT,
    )?;
    eq("get IPV6_HOPLIMIT -> -ENOPROTOOPT", socket.get_opt_raw(IPPROTO_IPV6, IPV6_HOPLIMIT, &mut val).0, ENOPROTOOPT)?;

    // IPV6_RECVHOPLIMIT (51) is stored and reported.
    socket.set_opt(IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &1i32.to_le_bytes())?;
    eq("IPV6_RECVHOPLIMIT length", socket.get_opt(IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &mut val)? as i64, 4)?;
    eq("IPV6_RECVHOPLIMIT value", i64::from(i32::from_le_bytes(val)), 1)?;

    // Ping sockets refuse raw-only ICMPv6 options at both levels.
    let ping = icmp_socket(true, false)?;
    eq("filter is raw only", ping.set_opt_raw(IPPROTO_ICMPV6, ICMPV6_FILTER, &filter), ENOPROTOOPT)?;
    eq("ping SOL_RAW checksum refused", ping.set_opt_raw(SOL_RAW, IPV6_CHECKSUM, &2i32.to_le_bytes()), ENOPROTOOPT)?;
    eq("ping IPPROTO_IPV6 checksum refused", ping.get_opt_raw(IPPROTO_IPV6, IPV6_CHECKSUM, &mut val).0, ENOPROTOOPT)?;

    // Linux v6.12: IPV6_UNICAST_HOPS accepts 0 and reads 0 back; IP_TTL 0 is -EINVAL.
    ping.set_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS, &0i32.to_le_bytes())?;
    eq("IPV6_UNICAST_HOPS length", ping.get_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS, &mut val)? as i64, 4)?;
    eq("IPV6_UNICAST_HOPS 0 reads back 0", i64::from(i32::from_le_bytes(val)), 0)?;
    let ping4 = icmp_socket(false, false)?;
    eq("IP_TTL 0 -> -EINVAL", ping4.set_opt_raw(IPPROTO_IP, IP_TTL, &0i32.to_le_bytes()), EINVAL)?;
    Ok(())
}

fn icmp_io() -> R {
    eq("other raw protocols", sys(SYS_SOCKET, [AF_INET, SOCK_RAW, IPPROTO_TCP, 0, 0, 0]), EPROTONOSUPPORT)?;
    let socket = icmp_socket(false, false)?;
    let mut out = [0; 128];
    eq("nonblocking empty receive", socket.recvfrom(&mut out, MSG_DONTWAIT), EAGAIN)?;
    let req = request(false, 333, 9);
    eq("short echo", send_icmp(&socket, false, &req[..7], true), EINVAL)?;
    let mut bad = req;
    bad[1] = 1;
    eq("nonzero code", send_icmp(&socket, false, &bad, true), EINVAL)?;
    bad = req;
    bad[0] = 128;
    eq("wrong family type", send_icmp(&socket, false, &bad, true), EINVAL)?;
    eq("over fixed capacity", send_icmp(&socket, false, &[8; 4097], true), EMSGSIZE)?;
    eq("unconnected destination required", send_icmp(&socket, false, &req, false), EDESTADDRREQ)?;

    // Ping connect retains the caller's port for getpeername (datagram.c:72).
    let (addr, len) = loopback(false, 4321);
    eq("connect ping", socket.connect_raw(&addr[..len]), 0)?;
    let mut peer = [0u8; 28];
    let (peer_ret, peer_len) = socket.getpeername_raw(&mut peer);
    eq("getpeername", peer_ret, 0)?;
    eq("getpeername len", i64::from(peer_len), 16)?;
    eq("getpeername keeps connect port", i64::from(u16::from_be_bytes([peer[2], peer[3]])), 4321)?;
    ensure("getpeername addr", peer[4..8] == [127, 0, 0, 1], 0)?;

    eq("connected send", send_icmp(&socket, false, &req, false), 24)?;
    let (peek_n, peek_flags) = socket.recvmsg(&mut out[..8], MSG_PEEK | MSG_TRUNC);
    eq("peek short with MSG_TRUNC", peek_n, 24)?;
    eq("truncated recvmsg sets MSG_TRUNC in msg_flags", i64::from(peek_flags), MSG_TRUNC as i64)?;
    eq("peek reply type", i64::from(out[0]), 0)?;
    let mut readable = 0u32;
    eq("FIONREAD", socket.call(SYS_IOCTL, [FIONREAD, &mut readable as *mut u32 as u64, 0, 0, 0]), 0)?;
    eq("peek did not consume", i64::from(readable), 24)?;
    let (full_n, full_flags) = socket.recvmsg(&mut out, 0);
    eq("receive after peek", full_n, 24)?;
    eq("untruncated recvmsg clears MSG_TRUNC", i64::from(full_flags), 0)?;
    let ident_before = socket.local_port()?;
    ensure("connected ident nonzero", ident_before != 0, i64::from(ident_before))?;
    reply(&out[..24], false, ident_before, 9)?;
    eq("receive consumed packet", socket.recvfrom(&mut out, MSG_DONTWAIT), EAGAIN)?;

    // Connected-only ping socket: disconnect releases the auto-bound identifier,
    // so the next send allocates a fresh one (ping.c:453,1007; udp.c:1950-1960).
    let unspec = [0u8; 16];
    eq("disconnect connected-only", socket.connect_raw(&unspec), 0)?;
    eq("disconnect clears peer", socket.getpeername_raw(&mut peer).0, ENOTCONN)?;
    eq("disconnect clears destination", send_icmp(&socket, false, &req, false), EDESTADDRREQ)?;
    eq("disconnect releases unbound identifier", i64::from(socket.local_port()?), 0)?;
    eq("send after disconnect", send_icmp(&socket, false, &req, true), 24)?;
    let ident_after = socket.local_port()?;
    ensure(
        "fresh identifier after disconnect",
        ident_after != 0 && ident_after != ident_before,
        i64::from(ident_after),
    )?;
    eq("receive after disconnect", socket.recvfrom(&mut out, 0), 24)?;
    reply(&out[..24], false, ident_after, 9)?;

    // Explicitly nonzero-port bound ping socket: disconnect keeps the bound identifier.
    let bound = icmp_socket(false, false)?;
    let explicit = 0x484u16;
    let (bind_addr, bind_len) = loopback(false, explicit);
    bound.bind_raw(&bind_addr[..bind_len])?;
    eq("connect bound ping", bound.connect_raw(&addr[..len]), 0)?;
    let bound_before = bound.local_port()?;
    eq("bound ident before disconnect", i64::from(bound_before), i64::from(explicit))?;
    eq("disconnect bound", bound.connect_raw(&unspec), 0)?;
    eq("bound ident retained after disconnect", i64::from(bound.local_port()?), i64::from(bound_before))?;
    eq("bound send after disconnect", send_icmp(&bound, false, &req, true), 24)?;
    eq("bound receive after disconnect", bound.recvfrom(&mut out, 0), 24)?;
    reply(&out[..24], false, bound_before, 9)?;

    // Explicit address with zero port (bind(127.0.0.2:0), connect, disconnect):
    // SOCK_BINDADDR_LOCK keeps 127.0.0.2 while releasing the identifier.
    let addr_bound = icmp_socket(false, false)?;
    let (mut alias, alias_len) = loopback(false, 0);
    alias[4..8].copy_from_slice(&[127, 0, 0, 2]);
    addr_bound.bind_raw(&alias[..alias_len])?;
    let alias_ident_before = addr_bound.local_port()?;
    ensure("alias bind allocates ident", alias_ident_before != 0, i64::from(alias_ident_before))?;
    eq("connect alias ping", addr_bound.connect_raw(&addr[..len]), 0)?;
    eq("disconnect alias ping", addr_bound.connect_raw(&unspec), 0)?;
    let mut local = [0u8; 28];
    eq("getsockname len after alias disconnect", addr_bound.getsockname(&mut local)? as i64, 16)?;
    ensure("disconnect keeps explicit 127.0.0.2", local[4..8] == [127, 0, 0, 2], 0)?;
    eq("disconnect releases zero-port ident", i64::from(u16::from_be_bytes([local[2], local[3]])), 0)?;
    eq("send after alias disconnect", send_icmp(&addr_bound, false, &req, true), 24)?;
    let alias_ident_after = addr_bound.local_port()?;
    ensure(
        "alias send allocates fresh ident",
        alias_ident_after != 0 && alias_ident_after != alias_ident_before,
        i64::from(alias_ident_after),
    )?;
    eq("receive after alias disconnect", addr_bound.recvfrom(&mut out, 0), 24)?;
    reply(&out[..24], false, alias_ident_after, 9)?;

    // IPv6 ping connect retains the caller's port for getpeername (datagram.c:248).
    let ping6 = icmp_socket(true, false)?;
    let (addr6, len6) = loopback(true, 4321);
    eq("connect ping6", ping6.connect_raw(&addr6[..len6]), 0)?;
    let (peer6_ret, peer6_len) = ping6.getpeername_raw(&mut peer);
    eq("getpeername v6", peer6_ret, 0)?;
    eq("getpeername v6 len", i64::from(peer6_len), 28)?;
    eq("getpeername v6 keeps connect port", i64::from(u16::from_be_bytes([peer[2], peer[3]])), 4321)?;
    let mut expected_v6 = [0u8; 16];
    expected_v6[15] = 1;
    ensure("getpeername v6 addr", peer[8..24] == expected_v6, 0)?;
    Ok(())
}
