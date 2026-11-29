//! `m9_net`: M9's ring-3 checks of TCP, UDP, ICMP, socket options and network
//! stress (`tests/scenarios/test_net.py`; ARCHITECTURE section 15, "M9's tests").
//!
//! B0 (#471) builds and stages the empty skeleton; C3, C4, C5, C6 and C8 add
//! their modes and checks. C4 (#481): `tcp` (every loopback TCP check of
//! `test_ipv4_and_ipv6_tcp_echo`), `tcp-echo-lo` (1 MiB echoed over
//! 127.0.0.1 and ::1) and `tcp-echo <host> <port>` (1 MiB echoed by a remote
//! echo service, the name resolved by musl's `getaddrinfo`). C8 (#485):
//! `stress` (500 sequential loopback TCP connections, 50 bursts of 8 over
//! IPv4/IPv6 loopback across all CPUs, and loopback throughput measurement).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[macro_use]
mod common;

use common::*;
use core::ffi::c_int;

const USAGE: &str = "usage: m9_net <icmp|tcp|tcp-echo-lo|tcp-echo <host> <port>|stress>";

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: c_int, argv: *const *const u8) -> c_int {
    // SAFETY: musl supplies argc readable pointers to NUL-terminated arguments.
    let (args, n) = unsafe { common::args(argc, argv) };
    match (n, args.get(1).copied()) {
        (2, Some(b"icmp")) => common::run_checks(&[
            ("ping_ipv4_identifiers_and_replies", &|| ping(false)),
            ("ping_ipv6_identifiers_and_replies", &|| ping(true)),
            ("raw_ipv4_headers_requests_and_replies", &|| raw(false)),
            ("raw_ipv6_requests_and_replies", &|| raw(true)),
            ("icmpv6_options_and_partial_filter", &icmpv6_options),
            ("icmp_errors_peek_truncation_and_disconnect", &icmp_io),
        ]),
        // C4 (#481).
        (2, Some(b"tcp")) => common::run_checks(tcp::CHECKS),
        (2, Some(b"tcp-echo-lo")) => common::run_checks(&[("tcp_echo_loopback", &tcp::echo_loopback)]),
        (4, Some(b"tcp-echo")) => {
            // `args` are views of the NUL-terminated `argv` strings.
            let (host, port) = (args[2], args[3]);
            common::run_checks(&[("tcp_echo_remote", &|| tcp::echo_remote(host, port))])
        }
        // C8 (#485).
        (2, Some(b"stress")) => common::run_checks(stress::CHECKS),
        _ => {
            say!("{USAGE}");
            common::USAGE_EXIT
        }
    }
}

/// C4 (#481): TCP over IPv4 and IPv6. Every blocking call here waits for an
/// effect the kernel confirms; nothing is timed.
mod tcp {
    use core::ffi::c_int;
    use core::sync::atomic::{AtomicU32, Ordering};

    use super::common::*;

    const EVENTS: i16 = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM | POLLRDHUP;
    const IN: i16 = POLLIN | POLLRDNORM;
    const OUT: i16 = POLLOUT | POLLWRNORM;
    const LOOP4: [u8; 4] = [127, 0, 0, 1];
    const LOOP6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const ANY4: [u8; 4] = [0; 4];
    const ANY6: [u8; 16] = [0; 16];
    const MIB: usize = 1 << 20;
    const STEP: usize = 16 * 1024;
    /// A closed loopback port: nothing in the image listens on TCP port 1.
    const CLOSED_PORT: u16 = 1;

    pub const CHECKS: &[(&str, &dyn Fn() -> R)] = &[
        ("tcp_echo_ipv4_and_ipv6_loopback", &echo_loopback),
        ("tcp_wildcard_listeners", &wildcard_listeners),
        ("tcp_dual_stack_names_ipv4_peer_v4_mapped", &dual_stack_v4_mapped),
        ("tcp_listen_7_queues_8_simultaneous_clients", &backlog_seven_queues_eight),
        ("tcp_closed_port_refuses", &closed_port_refuses),
        ("tcp_nonblocking_connect_states", &nonblocking_connect_states),
        ("tcp_poll_masks_through_a_connection", &poll_masks_through_a_connection),
        ("tcp_linger_zero_and_unread_close_reset_the_peer", &resets_reach_the_peer),
        ("tcp_af_unspec_disconnect_then_reconnect", &af_unspec_disconnect_then_reconnect),
        ("tcp_shut_wr_and_shut_rd", &half_close),
        ("tcp_epipe_with_sigpipe_unless_msg_nosignal", &epipe_and_sigpipe),
    ];

    static SIGPIPES: AtomicU32 = AtomicU32::new(0);

    extern "C" fn on_sigpipe(_sig: c_int) {
        SIGPIPES.fetch_add(1, Ordering::SeqCst);
    }

    #[repr(C)]
    struct AddrInfo {
        ai_flags: c_int,
        ai_family: c_int,
        ai_socktype: c_int,
        ai_protocol: c_int,
        ai_addrlen: u32,
        ai_addr: *const u8,
        ai_canonname: *const u8,
        ai_next: *mut AddrInfo,
    }

    // SAFETY: musl's resolver, from `libc.musl-x86_64.so.1`.
    unsafe extern "C" {
        fn getaddrinfo(node: *const u8, service: *const u8, hints: *const AddrInfo, res: *mut *mut AddrInfo) -> c_int;
        fn freeaddrinfo(res: *mut AddrInfo);
    }

    fn socket(family: u64, flags: u64) -> Result<Socket, Fail> {
        Socket::open(family, SOCK_STREAM | flags, 0)
    }

    fn name(fd: &Socket, peer: bool) -> Result<Sa, Fail> {
        let mut sa = Sa { buf: [0; 28], len: 28 };
        let (ret, len) = if peer { fd.getpeername_raw(&mut sa.buf) } else { fd.getsockname_raw(&mut sa.buf) };
        eq("getsockname/getpeername", ret, 0)?;
        sa.len = len as usize;
        Ok(sa)
    }

    /// A listener on `sa` (port 0: ephemeral) and its bound name.
    fn listener(sa: &Sa, backlog: u64) -> Result<(Socket, Sa), Fail> {
        let fd = socket(sa.family(), 0)?;
        fd.bind_raw(sa.as_bytes())?;
        fd.listen(backlog)?;
        let bound = name(&fd, false)?;
        Ok((fd, bound))
    }

    /// A client connected by a blocking connect to `to`, and its accepted peer.
    fn pair(listener: &Socket, to: &Sa) -> Result<(Socket, Socket), Fail> {
        let client = socket(to.family(), 0)?;
        eq("blocking connect", client.connect_raw(to.as_bytes()), 0)?;
        let (server, _) = listener.accept4(0)?;
        Ok((client, server))
    }

    fn send_all(fd: &Socket, mut buf: &[u8]) -> R {
        while !buf.is_empty() {
            let n = ok("send", fd.sendto(buf, 0, None))? as usize;
            ensure("send made progress", n > 0, 0)?;
            buf = &buf[n..];
        }
        Ok(())
    }

    fn recv_exact(fd: &Socket, mut buf: &mut [u8]) -> R {
        while !buf.is_empty() {
            let n = ok("recv", fd.recvfrom(buf, 0))? as usize;
            ensure("recv before EOF", n > 0, 0)?;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    fn so_error(fd: &Socket) -> Result<i64, Fail> {
        let mut bytes = [0u8; 4];
        eq("SO_ERROR len", fd.get_opt(SOL_SOCKET, SO_ERROR, &mut bytes)? as i64, 4)?;
        Ok(-i64::from(i32::from_le_bytes(bytes)))
    }

    fn get_int_opt(fd: &Socket, opt: u64) -> Result<i64, Fail> {
        let mut bytes = [0u8; 4];
        eq("int opt len", fd.get_opt(SOL_SOCKET, opt, &mut bytes)? as i64, 4)?;
        Ok(i64::from(i32::from_le_bytes(bytes)))
    }

    fn set_linger(fd: &Socket, onoff: i32, linger: i32) -> R {
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&onoff.to_le_bytes());
        bytes[4..8].copy_from_slice(&linger.to_le_bytes());
        fd.set_opt(SOL_SOCKET, SO_LINGER, &bytes)
    }

    /// The current mask, read without waiting.
    fn mask(fd: &Socket) -> i64 {
        i64::from(fd.poll(EVENTS, 0).1)
    }

    /// Waits until `fd` reports one of `events` (or an error or hangup).
    fn wait(fd: &Socket, events: i16) -> R {
        let (ret, _) = fd.poll(events, -1);
        eq("poll(-1)", ret, 1)
    }

    /// Deterministic bytes for stream `seed` at `offset`.
    fn fill(buf: &mut [u8], seed: u32, offset: usize) {
        for (i, b) in buf.iter_mut().enumerate() {
            let x = (offset + i) as u32;
            *b = (x.wrapping_mul(2_654_435_761) >> 13) as u8 ^ seed as u8;
        }
    }

    /// `total` bytes from `client` echoed through `echo` (in this process,
    /// or `None` for a remote echo service) back to `client`, a step at a
    /// time so neither side's buffers fill; every chunk is compared byte for byte.
    fn echo_through(client: &Socket, echo: Option<&Socket>, total: usize, seed: u32) -> R {
        let mut out = [0u8; STEP];
        let mut mid = [0u8; STEP];
        let mut back = [0u8; STEP];
        let mut done = 0;
        while done < total {
            let n = STEP.min(total - done);
            fill(&mut out[..n], seed, done);
            send_all(client, &out[..n])?;
            if let Some(echo) = echo {
                recv_exact(echo, &mut mid[..n])?;
                ensure("server received the bytes sent", mid[..n] == out[..n], done as i64)?;
                send_all(echo, &mid[..n])?;
            }
            recv_exact(client, &mut back[..n])?;
            ensure("echoed bytes intact and in order", back[..n] == out[..n], done as i64)?;
            done += n;
        }
        Ok(())
    }

    /// 1 MiB echoed over 127.0.0.1 and over ::1.
    pub fn echo_loopback() -> R {
        for (seed, sa) in [(4, Sa::v4(LOOP4, 0)), (6, Sa::v6(LOOP6, 0))] {
            let (l, bound) = listener(&sa, 1)?;
            let (client, server) = pair(&l, &bound)?;
            echo_through(&client, Some(&server), MIB, seed)?;
        }
        Ok(())
    }

    /// 1 MiB echoed by the remote service `host:port` (by name, through
    /// `getaddrinfo`), then EOF after this side's `SHUT_WR`.
    pub fn echo_remote(host: &[u8], port: &[u8]) -> R {
        let hints = AddrInfo {
            ai_flags: 0,
            ai_family: AF_INET as c_int,
            ai_socktype: SOCK_STREAM as c_int,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_addr: core::ptr::null(),
            ai_canonname: core::ptr::null(),
            ai_next: core::ptr::null_mut(),
        };
        let mut res: *mut AddrInfo = core::ptr::null_mut();
        // SAFETY: `host` and `port` are views of NUL-terminated argv strings;
        // `hints` and `res` outlive the call.
        let rc = unsafe { getaddrinfo(host.as_ptr(), port.as_ptr(), &hints, &mut res) };
        eq("getaddrinfo", i64::from(rc), 0)?;
        let mut to = Sa { buf: [0; 28], len: 16 };
        // SAFETY: on success `res` is musl's list; its first `ai_addr` holds
        // `ai_addrlen` bytes, at most a sockaddr_in for AF_INET. It is
        // freed once, after the copy.
        unsafe {
            let first = &*res;
            let len = (first.ai_addrlen as usize).min(to.buf.len());
            core::ptr::copy_nonoverlapping(first.ai_addr, to.buf.as_mut_ptr(), len);
            to.len = len;
            freeaddrinfo(res);
        }
        let client = socket(AF_INET, 0)?;
        eq("connect to the echo service", client.connect_raw(to.as_bytes()), 0)?;
        echo_through(&client, None, MIB, 7)?;
        client.shutdown(SHUT_WR)?;
        eq("EOF after the echo service saw our FIN", client.recvfrom(&mut [0; 16], 0), 0)
    }

    /// Wildcard listeners (0.0.0.0 and `::`) answer loopback clients.
    fn wildcard_listeners() -> R {
        for (any, to) in [(Sa::v4(ANY4, 0), Sa::v4(LOOP4, 0)), (Sa::v6(ANY6, 0), Sa::v6(LOOP6, 0))] {
            let (l, bound) = listener(&any, 1)?;
            let (client, server) = pair(&l, &to.with_port(bound.port()))?;
            echo_through(&client, Some(&server), 64 * 1024, 9)?;
        }
        Ok(())
    }

    /// A dual-stack `::` listener accepts an IPv4 client and names it
    /// `::ffff:127.0.0.1` with the client's port, in accept and getpeername.
    fn dual_stack_v4_mapped() -> R {
        let (l, bound) = listener(&Sa::v6(ANY6, 0), 1)?;
        let (client, server) = pair(&l, &Sa::v4(LOOP4, bound.port()))?;
        let mut mapped = [0u8; 16];
        mapped[10..12].copy_from_slice(&[0xff, 0xff]);
        mapped[12..].copy_from_slice(&LOOP4);
        let want = Sa::v6(mapped, name(&client, false)?.port());
        ensure("peer name is v4-mapped", name(&server, true)? == want, 0)?;
        // And accept's own name for it.
        let second = socket(AF_INET, 0)?;
        eq("second v4 connect", second.connect_raw(Sa::v4(LOOP4, bound.port()).as_bytes()), 0)?;
        let (_s2, peer) = l.accept4(0)?;
        let want2 = Sa::v6(mapped, name(&second, false)?.port());
        ensure("accept names the peer v4-mapped", peer == want2, peer.len as i64)
    }

    /// `listen(fd, 7)` queues 8: a burst of 8 non-blocking connects all
    /// complete (POLLOUT, SO_ERROR 0) before any accept; a 9th non-blocking
    /// connect stays in progress until the 8 are accepted, then completes
    /// and is accepted too.
    fn backlog_seven_queues_eight() -> R {
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 7)?;
        let mut clients: [Option<Socket>; 8] = Default::default();
        for slot in clients.iter_mut() {
            let c = socket(AF_INET, SOCK_NONBLOCK)?;
            eq("non-blocking connect", c.connect_raw(bound.as_bytes()), EINPROGRESS)?;
            *slot = Some(c);
        }
        for c in clients.iter().flatten() {
            wait(c, POLLOUT)?;
            eq("SO_ERROR after the handshake", so_error(c)?, 0)?;
        }
        // Queue is full at 8: a 9th non-blocking connect stays in progress
        // until queued connections are accepted.
        let ninth = socket(AF_INET, SOCK_NONBLOCK)?;
        eq("ninth connect in progress", ninth.connect_raw(bound.as_bytes()), EINPROGRESS)?;
        eq("ninth connect still in progress", ninth.connect_raw(bound.as_bytes()), EALREADY)?;
        eq("ninth mask while queue full", mask(&ninth), 0)?;

        let mut servers: [Option<(Socket, Sa)>; 8] = Default::default();
        for slot in servers.iter_mut() {
            *slot = Some(l.accept4(0)?);
        }
        wait(&ninth, POLLOUT)?;
        eq("ninth SO_ERROR after accept freed a slot", so_error(&ninth)?, 0)?;
        let (_s9, peer9) = l.accept4(0)?;
        ensure("ninth accepted peer matches", peer9 == name(&ninth, false)?, peer9.len as i64)?;
        let (ret, _) = l.poll(POLLIN, 0);
        eq("no tenth connection queued", ret, 0)?;

        for (i, c) in clients.iter().flatten().enumerate() {
            let me = name(c, false)?;
            let server = servers.iter().flatten().find(|(_, peer)| *peer == me);
            let Some((server, _)) = server else {
                return Err(Fail { what: "an accepted peer for each client", got: i as i64 });
            };
            let tag = [i as u8; 32];
            eq("client send", c.sendto(&tag, 0, None), 32)?;
            let mut got = [0u8; 32];
            wait(server, POLLIN)?;
            recv_exact(server, &mut got)?;
            ensure("server got its client's bytes", got == tag, i as i64)?;
            send_all(server, &got)?;
            wait(c, POLLIN)?;
            let mut back = [0u8; 32];
            eq("client recv", c.recvfrom(&mut back, 0), 32)?;
            ensure("client got its echo", back == tag, i as i64)?;
        }
        Ok(())
    }

    /// A closed port: blocking connect `ECONNREFUSED` over 127.0.0.1 and
    /// ::1; a non-blocking one `-EINPROGRESS`, then POLLERR and SO_ERROR
    /// `ECONNREFUSED` (taken once).
    fn closed_port_refuses() -> R {
        for to in [Sa::v4(LOOP4, CLOSED_PORT), Sa::v6(LOOP6, CLOSED_PORT)] {
            let c = socket(to.family(), 0)?;
            eq("blocking connect to a closed port", c.connect_raw(to.as_bytes()), ECONNREFUSED)?;
            let nb = socket(to.family(), SOCK_NONBLOCK)?;
            eq("non-blocking connect to a closed port", nb.connect_raw(to.as_bytes()), EINPROGRESS)?;
            wait(&nb, POLLOUT)?;
            ensure("POLLERR before SO_ERROR", mask(&nb) & i64::from(POLLERR) != 0, mask(&nb))?;
            eq("SO_ERROR", so_error(&nb)?, ECONNREFUSED)?;
            eq("SO_ERROR taken once", so_error(&nb)?, 0)?;
        }
        Ok(())
    }

    /// `-EINPROGRESS`, `-EALREADY`, then POLLOUT and SO_ERROR 0, then 0 and
    /// `-EISCONN`. The listener's queue (backlog 0 holds one) is full while
    /// the second connect runs, so its SYN waits for the queue: the
    /// `-EALREADY` is deterministic.
    fn nonblocking_connect_states() -> R {
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 0)?;
        let first = socket(AF_INET, 0)?;
        eq("first connect", first.connect_raw(bound.as_bytes()), 0)?;
        wait(&l, POLLIN)?;
        let c = socket(AF_INET, SOCK_NONBLOCK)?;
        eq("connect", c.connect_raw(bound.as_bytes()), EINPROGRESS)?;
        eq("second connect while in progress", c.connect_raw(bound.as_bytes()), EALREADY)?;
        eq("mask while connecting", mask(&c), 0)?;
        let (_first_server, _) = l.accept4(0)?;
        wait(&c, POLLOUT)?;
        eq("SO_ERROR after POLLOUT", so_error(&c)?, 0)?;
        eq("first connect after completion", c.connect_raw(bound.as_bytes()), 0)?;
        eq("connect when connected", c.connect_raw(bound.as_bytes()), EISCONN)
    }

    /// `poll`'s masks (section 7's table) through one connection's life.
    fn poll_masks_through_a_connection() -> R {
        let fresh = socket(AF_INET, 0)?;
        eq("new socket", mask(&fresh), i64::from(OUT | POLLHUP))?;
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 1)?;
        eq("idle listener", mask(&l), 0)?;
        let c = socket(AF_INET, 0)?;
        eq("connect", c.connect_raw(bound.as_bytes()), 0)?;
        wait(&l, POLLIN)?;
        eq("listener with a queued connection", mask(&l), i64::from(IN))?;
        let (s, _) = l.accept4(0)?;
        eq("connected without data", mask(&c), i64::from(OUT))?;
        eq("server send", s.sendto(b"data", 0, None), 4)?;
        wait(&c, POLLIN)?;
        eq("connected with data", mask(&c), i64::from(IN | OUT))?;
        eq("drain", c.recvfrom(&mut [0; 4], 0), 4)?;
        s.shutdown(SHUT_WR)?;
        wait(&c, POLLRDHUP)?;
        eq("after the peer's FIN", mask(&c), i64::from(IN | OUT | POLLRDHUP))?;
        c.shutdown(SHUT_WR)?;
        eq("both directions shut", mask(&c), i64::from(IN | OUT | POLLRDHUP | POLLHUP))?;
        // A reset: POLLERR until SO_ERROR takes it, then closed readiness without POLLERR.
        let (c2, s2) = pair(&l, &bound)?;
        set_linger(&s2, 1, 0)?;
        drop(s2);
        wait(&c2, POLLIN)?;
        let closed = i64::from(IN | OUT | POLLRDHUP | POLLHUP);
        eq("after a reset", mask(&c2), closed | i64::from(POLLERR))?;
        eq("the reset's error", so_error(&c2)?, ECONNRESET)?;
        eq("after SO_ERROR", mask(&c2), closed)
    }

    /// `SO_LINGER` 0 and `close`, and a close with unread data, each give
    /// the peer `ECONNRESET`; negative `SO_LINGER` maps to the maximum linger
    /// time (Linux `net/core/sock.c:1391`) so close with no unread data gives
    /// the peer EOF.
    fn resets_reach_the_peer() -> R {
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 1)?;
        let (c, s) = pair(&l, &bound)?;
        set_linger(&c, 1, 0)?;
        drop(c);
        eq("recv after SO_LINGER 0 close", s.recvfrom(&mut [0; 8], 0), ECONNRESET)?;
        eq("recv after the error is taken", s.recvfrom(&mut [0; 8], 0), 0)?;
        let (c, s) = pair(&l, &bound)?;
        eq("send unread bytes", c.sendto(b"unread", 0, None), 6)?;
        wait(&s, POLLIN)?;
        drop(s);
        eq("recv after a close with unread data", c.recvfrom(&mut [0; 8], 0), ECONNRESET)?;
        let (c, s) = pair(&l, &bound)?;
        set_linger(&c, 1, -1)?;
        // Setting negative l_linger yields a graceful close per Linux
        // net/core/sock.c:1391; reading back i32::MAX is Lumen's clamped
        // deviation (Linux returns HZ-dependent sk_lingertime / HZ as int).
        let mut linger = [0u8; 8];
        eq("SO_LINGER len", c.get_opt(SOL_SOCKET, SO_LINGER, &mut linger)? as i64, 8)?;
        eq("SO_LINGER onoff", i64::from(i32::from_le_bytes([linger[0], linger[1], linger[2], linger[3]])), 1)?;
        eq(
            "Lumen clamped SO_LINGER read-back",
            i64::from(i32::from_le_bytes([linger[4], linger[5], linger[6], linger[7]])),
            i64::from(i32::MAX),
        )?;
        drop(c);
        eq("recv after negative SO_LINGER close is EOF", s.recvfrom(&mut [0; 8], 0), 0)
    }

    /// `connect(AF_UNSPEC)` on TCP (Linux `tcp_disconnect`): established
    /// disconnects (peer gets RST, `getpeername` `-ENOTCONN`, `SO_ERROR`
    /// `ECONNRESET` once, then reconnect succeeds); a listener disconnects
    /// (keeps its bind, aborts queued peer, `SO_ACCEPTCONN` 0, then `listen`
    /// succeeds again).
    fn af_unspec_disconnect_then_reconnect() -> R {
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 2)?;
        let (c, s) = pair(&l, &bound)?;
        let unspec = Sa::unspec();
        eq("AF_UNSPEC disconnect on established", c.connect_raw(unspec.as_bytes()), 0)?;
        let mut peer_buf = [0u8; 28];
        eq("getpeername after disconnect", c.getpeername_raw(&mut peer_buf).0, ENOTCONN)?;
        eq("SO_ERROR after disconnect", so_error(&c)?, ECONNRESET)?;
        eq("SO_ERROR taken once", so_error(&c)?, 0)?;
        eq("peer sees RST after disconnect", s.recvfrom(&mut [0; 8], 0), ECONNRESET)?;
        drop(s);

        // Reconnect the disconnected client and exchange data.
        eq("reconnect after AF_UNSPEC", c.connect_raw(bound.as_bytes()), 0)?;
        let (s2, _) = l.accept4(0)?;
        eq("send after reconnect", c.sendto(b"again", 0, None), 5)?;
        let mut got = [0u8; 5];
        recv_exact(&s2, &mut got)?;
        ensure("data after reconnect", &got == b"again", 0)?;
        drop((c, s2, l));

        // Listener disconnect stops listening, keeps its bind, and can re-listen.
        let (l2, bound2) = listener(&Sa::v4(LOOP4, 0), 1)?;
        eq("SO_ACCEPTCONN while listening", get_int_opt(&l2, SO_ACCEPTCONN)?, 1)?;
        let queued = socket(AF_INET, 0)?;
        eq("queued client connect", queued.connect_raw(bound2.as_bytes()), 0)?;
        wait(&l2, POLLIN)?;
        eq("AF_UNSPEC disconnect on listener", l2.connect_raw(unspec.as_bytes()), 0)?;
        eq("SO_ACCEPTCONN after disconnect", get_int_opt(&l2, SO_ACCEPTCONN)?, 0)?;
        ensure("listener kept its bind", name(&l2, false)? == bound2, 0)?;
        eq("queued peer reset on listener disconnect", queued.recvfrom(&mut [0; 8], 0), ECONNRESET)?;
        drop(queued);
        l2.listen(1)?;
        eq("SO_ACCEPTCONN after re-listen", get_int_opt(&l2, SO_ACCEPTCONN)?, 1)?;
        let (c2, s3) = pair(&l2, &bound2)?;
        eq("send after listener re-listen", c2.sendto(b"ok", 0, None), 2)?;
        let mut two = [0u8; 2];
        recv_exact(&s3, &mut two)?;
        ensure("echo after listener re-listen", &two == b"ok", 0)
    }

    /// After `SHUT_WR` the peer reads EOF and can still reply; after
    /// `SHUT_RD`, recv returns 0 at once.
    fn half_close() -> R {
        let (l, bound) = listener(&Sa::v6(LOOP6, 0), 1)?;
        let (c, s) = pair(&l, &bound)?;
        eq("send before SHUT_WR", c.sendto(b"last", 0, None), 4)?;
        c.shutdown(SHUT_WR)?;
        let mut got = [0u8; 4];
        recv_exact(&s, &mut got)?;
        ensure("bytes before the FIN", &got == b"last", 0)?;
        eq("peer reads EOF", s.recvfrom(&mut got, 0), 0)?;
        eq("peer replies after EOF", s.sendto(b"reply", 0, None), 5)?;
        let mut reply = [0u8; 5];
        recv_exact(&c, &mut reply)?;
        ensure("reply after SHUT_WR", &reply == b"reply", 0)?;
        let (c, _s) = pair(&l, &bound)?;
        c.shutdown(SHUT_RD)?;
        eq("recv after SHUT_RD", c.recvfrom(&mut got, MSG_DONTWAIT), 0)
    }

    /// A send on a peer-gone stream (its reset taken by recv) or a
    /// write-shut stream is `-EPIPE` with SIGPIPE, and without it under
    /// MSG_NOSIGNAL; a successful send raises nothing.
    fn epipe_and_sigpipe() -> R {
        install_handler(SIGPIPE, on_sigpipe, 0)?;
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 1)?;
        let result = (|| {
            let (gone, peer) = pair(&l, &bound)?;
            eq("positive control: a send", gone.sendto(b"x", 0, None), 1)?;
            eq("no SIGPIPE for a send that worked", i64::from(SIGPIPES.load(Ordering::SeqCst)), 0)?;
            set_linger(&peer, 1, 0)?;
            drop(peer);
            eq("the reset", gone.recvfrom(&mut [0; 4], 0), ECONNRESET)?;
            let (shut, _peer) = pair(&l, &bound)?;
            shut.shutdown(SHUT_WR)?;
            for fd in [&gone, &shut] {
                let before = SIGPIPES.load(Ordering::SeqCst);
                eq("send", fd.sendto(b"x", 0, None), EPIPE)?;
                eq("SIGPIPE delivered", i64::from(SIGPIPES.load(Ordering::SeqCst) - before), 1)?;
                eq("send(MSG_NOSIGNAL)", fd.sendto(b"x", MSG_NOSIGNAL, None), EPIPE)?;
                eq("no SIGPIPE under MSG_NOSIGNAL", i64::from(SIGPIPES.load(Ordering::SeqCst) - before), 1)?;
            }
            Ok(())
        })();
        restore_default(SIGPIPE)?;
        result
    }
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

/// C8 (#485): SMP loopback TCP stress (500 sequential connections, 50 bursts
/// of 8 over IPv4 and IPv6, and loopback throughput measurement).
mod stress {
    use super::common::*;

    const O_CLOEXEC: u64 = 0o2_000_000;
    const CLOCK_MONOTONIC: u64 = 1;
    const NS_PER_SEC: u64 = 1_000_000_000;
    const LOOP4: [u8; 4] = [127, 0, 0, 1];
    const LOOP6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const SEQ_CONNS: usize = 500;
    const BURSTS_PER_FAMILY: usize = 25;
    const BURST_WORKERS: usize = 4;
    const CONNS_PER_WORKER: usize = 2;
    const BURST_SIZE: usize = BURST_WORKERS * CONNS_PER_WORKER;
    const THROUGHPUT_BYTES: usize = 4 * 1024 * 1024;
    const CHUNK: usize = 16 * 1024;

    pub const CHECKS: &[(&str, &dyn Fn() -> R)] = &[
        ("tcp_500_sequential", &tcp_500_sequential),
        ("tcp_50_bursts_of_8", &tcp_50_bursts_of_8),
        ("tcp_loopback_throughput", &tcp_loopback_throughput),
    ];

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    fn mono_ns() -> Result<u64, Fail> {
        let mut ts = Timespec::default();
        eq("clock_gettime", sys(SYS_CLOCK_GETTIME, [CLOCK_MONOTONIC, &mut ts as *mut Timespec as u64, 0, 0, 0, 0]), 0)?;
        Ok((ts.tv_sec as u64).saturating_mul(NS_PER_SEC).saturating_add(ts.tv_nsec as u64))
    }

    fn pipe_cloexec() -> Result<[i32; 2], Fail> {
        let mut fds = [0i32; 2];
        eq("pipe2", sys(SYS_PIPE2, [fds.as_mut_ptr() as u64, O_CLOEXEC, 0, 0, 0, 0]), 0)?;
        Ok(fds)
    }

    fn write_byte(fd: i32, b: u8) -> R {
        eq("pipe write byte", sys(SYS_WRITE, [fd as u64, &b as *const u8 as u64, 1, 0, 0, 0]), 1)
    }

    fn read_byte(fd: i32) -> Result<u8, Fail> {
        let mut b = 0u8;
        eq("pipe read byte", sys(SYS_READ, [fd as u64, &mut b as *mut u8 as u64, 1, 0, 0, 0]), 1)?;
        Ok(b)
    }

    fn wait_child(pid: i64) -> R {
        let mut status: i32 = -1;
        eq("wait4", sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), pid)?;
        eq("child exit status", i64::from(status), 0)
    }

    fn listener(sa: &Sa, backlog: u64) -> Result<(Socket, Sa), Fail> {
        let fd = Socket::open(sa.family(), SOCK_STREAM | SOCK_CLOEXEC, 0)?;
        fd.bind_raw(sa.as_bytes())?;
        fd.listen(backlog)?;
        let port = fd.local_port()?;
        Ok((fd, sa.with_port(port)))
    }

    fn so_error(fd: &Socket) -> Result<i64, Fail> {
        let mut bytes = [0u8; 4];
        eq("SO_ERROR len", fd.get_opt(SOL_SOCKET, SO_ERROR, &mut bytes)? as i64, 4)?;
        Ok(-i64::from(i32::from_le_bytes(bytes)))
    }

    fn send_all(fd: &Socket, mut buf: &[u8]) -> R {
        while !buf.is_empty() {
            let ret = fd.sendto(buf, 0, None);
            if ret == EAGAIN {
                eq("poll(POLLOUT)", fd.poll(POLLOUT, -1).0, 1)?;
                continue;
            }
            let n = ok("send", ret)? as usize;
            ensure("send made progress", n > 0, 0)?;
            buf = &buf[n..];
        }
        Ok(())
    }

    fn recv_exact(fd: &Socket, mut buf: &mut [u8]) -> R {
        while !buf.is_empty() {
            let ret = fd.recvfrom(buf, 0);
            if ret == EAGAIN {
                eq("poll(POLLIN)", fd.poll(POLLIN, -1).0, 1)?;
                continue;
            }
            let n = ok("recv", ret)? as usize;
            ensure("recv before EOF", n > 0, 0)?;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    fn fill(buf: &mut [u8], seed: u32, offset: usize) {
        for (i, b) in buf.iter_mut().enumerate() {
            let x = (offset + i) as u32;
            *b = (x.wrapping_mul(2_654_435_761) >> 13) as u8 ^ seed as u8;
        }
    }

    fn seq_tag(i: usize) -> [u8; 64] {
        let mut buf = [0u8; 64];
        for (k, slot) in buf.iter_mut().enumerate() {
            *slot = ((i.wrapping_mul(31) ^ k.wrapping_mul(17)) & 0xff) as u8;
        }
        buf
    }

    fn burst_tag(burst: usize, worker: usize, slot: usize) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0] = burst as u8;
        buf[1] = worker as u8;
        buf[2] = slot as u8;
        for (k, b) in buf[3..].iter_mut().enumerate() {
            *b = ((burst ^ (worker << 3) ^ (slot << 6) ^ k) & 0xff) as u8;
        }
        buf
    }

    /// 500 sequential loopback TCP connections across all online CPUs, each
    /// exchanging a 64-byte tagged echo and closing cleanly (exercising
    /// TIME-WAIT port reservation without buffer retention).
    fn tcp_500_sequential() -> R {
        let (cpu_mask, n_cpus) = online_cpus()?;
        say!("stress: cpus={n_cpus}");

        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 8)?;
        let srv_cpu = nth_cpu(cpu_mask, 0);

        let srv_pid = ok("fork seq server", sys(SYS_FORK, [0; 6]))?;
        if srv_pid == 0 {
            let run = (|| -> R {
                pin_and_confirm(srv_cpu)?;
                for i in 0..SEQ_CONNS {
                    let (conn, _) = l.accept4(SOCK_CLOEXEC)?;
                    let want = seq_tag(i);
                    let mut got = [0u8; 64];
                    recv_exact(&conn, &mut got)?;
                    ensure("seq server payload", got == want, i as i64)?;
                    send_all(&conn, &got)?;
                    eq("seq server EOF", conn.recvfrom(&mut [0u8; 8], 0), 0)?;
                }
                Ok(())
            })();
            match run {
                Ok(()) => exit_group(0),
                Err(Fail { what, got }) => {
                    say!("FAIL seq_server: {what} (got {got})");
                    exit_group(1);
                }
            }
        }
        drop(l);

        let client_res = (|| -> R {
            let batch = SEQ_CONNS / 4;
            for i in 0..SEQ_CONNS {
                if i % batch == 0 {
                    let phase = (i / batch) as u32;
                    pin_and_confirm(nth_cpu(cpu_mask, phase + 1))?;
                }
                let c = Socket::open(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)?;
                eq("seq connect", c.connect_raw(bound.as_bytes()), 0)?;
                let want = seq_tag(i);
                send_all(&c, &want)?;
                let mut back = [0u8; 64];
                recv_exact(&c, &mut back)?;
                ensure("seq echo intact", back == want, i as i64)?;
            }
            Ok(())
        })();

        let srv_res = wait_child(srv_pid);
        client_res?;
        srv_res
    }

    fn run_bursts(sa: Sa, backlog: u64, bursts: usize, cpu_mask: u64) -> R {
        // Section 15: at most LISTEN_POOL_MAX (8) connects against a backlog
        // of at least burst - 1 (7), each burst started only after the
        // previous one is accepted and drained.
        let (l, bound) = listener(&sa, backlog)?;
        let mut go_pipes = [[0i32; 2]; BURST_WORKERS];
        let mut done_pipes = [[0i32; 2]; BURST_WORKERS];
        for w in 0..BURST_WORKERS {
            go_pipes[w] = pipe_cloexec()?;
            done_pipes[w] = pipe_cloexec()?;
        }
        let srv_done = pipe_cloexec()?;

        let srv_cpu = nth_cpu(cpu_mask, 0);
        let srv_pid = ok("fork burst server", sys(SYS_FORK, [0; 6]))?;
        if srv_pid == 0 {
            for w in 0..BURST_WORKERS {
                let _ = close(go_pipes[w][0]);
                let _ = close(go_pipes[w][1]);
                let _ = close(done_pipes[w][0]);
                let _ = close(done_pipes[w][1]);
            }
            let _ = close(srv_done[0]);
            let run = (|| -> R {
                pin_and_confirm(srv_cpu)?;
                for b in 0..bursts {
                    let mut conns: [Option<Socket>; BURST_SIZE] = Default::default();
                    for slot in conns.iter_mut() {
                        *slot = Some(l.accept4(SOCK_CLOEXEC)?.0);
                    }
                    for conn in conns.iter().flatten() {
                        let mut buf = [0u8; 32];
                        recv_exact(conn, &mut buf)?;
                        send_all(conn, &buf)?;
                    }
                    for conn in conns.iter().flatten() {
                        eq("burst server EOF", conn.recvfrom(&mut [0u8; 8], 0), 0)?;
                    }
                    drop(conns);
                    write_byte(srv_done[1], b as u8)?;
                }
                Ok(())
            })();
            let _ = close(srv_done[1]);
            match run {
                Ok(()) => exit_group(0),
                Err(Fail { what, got }) => {
                    say!("FAIL burst_server: {what} (got {got})");
                    exit_group(1);
                }
            }
        }
        drop(l);

        let mut worker_pids = [0i64; BURST_WORKERS];
        for w in 0..BURST_WORKERS {
            let cpu = nth_cpu(cpu_mask, w as u32);
            let pid = ok("fork burst client", sys(SYS_FORK, [0; 6]))?;
            if pid == 0 {
                let _ = close(srv_done[0]);
                let _ = close(srv_done[1]);
                for j in 0..BURST_WORKERS {
                    if j != w {
                        let _ = close(go_pipes[j][0]);
                        let _ = close(done_pipes[j][1]);
                    }
                    let _ = close(go_pipes[j][1]);
                    let _ = close(done_pipes[j][0]);
                }
                let run = (|| -> R {
                    pin_and_confirm(cpu)?;
                    for b in 0..bursts {
                        let token = read_byte(go_pipes[w][0])?;
                        eq("burst go token", i64::from(token), i64::from(b as u8))?;
                        let mut socks: [Option<Socket>; CONNS_PER_WORKER] = Default::default();
                        let mut pending = [false; CONNS_PER_WORKER];
                        for k in 0..CONNS_PER_WORKER {
                            let c = Socket::open(bound.family(), SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
                            let ret = c.connect_raw(bound.as_bytes());
                            ensure("burst non-blocking connect", ret == 0 || ret == EINPROGRESS, ret)?;
                            pending[k] = ret == EINPROGRESS;
                            socks[k] = Some(c);
                        }
                        for k in 0..CONNS_PER_WORKER {
                            let c = socks[k].as_ref().unwrap();
                            if pending[k] {
                                eq("burst connect POLLOUT", c.poll(POLLOUT, -1).0, 1)?;
                                eq("burst connect SO_ERROR", so_error(c)?, 0)?;
                            }
                            let tag = burst_tag(b, w, k);
                            send_all(c, &tag)?;
                        }
                        for k in 0..CONNS_PER_WORKER {
                            let c = socks[k].as_ref().unwrap();
                            let want = burst_tag(b, w, k);
                            let mut back = [0u8; 32];
                            recv_exact(c, &mut back)?;
                            ensure(
                                "burst echo intact",
                                back == want,
                                (b * BURST_SIZE + w * CONNS_PER_WORKER + k) as i64,
                            )?;
                        }
                        drop(socks);
                        write_byte(done_pipes[w][1], b as u8)?;
                    }
                    Ok(())
                })();
                let _ = close(go_pipes[w][0]);
                let _ = close(done_pipes[w][1]);
                match run {
                    Ok(()) => exit_group(0),
                    Err(Fail { what, got }) => {
                        say!("FAIL burst_client_{w}: {what} (got {got})");
                        exit_group(1);
                    }
                }
            }
            worker_pids[w] = pid;
        }

        // Parent coordinator: close unused ends, run each burst strictly after the last.
        let _ = close(srv_done[1]);
        for w in 0..BURST_WORKERS {
            let _ = close(go_pipes[w][0]);
            let _ = close(done_pipes[w][1]);
        }

        let mut coord_res: R = Ok(());
        for b in 0..bursts {
            for w in 0..BURST_WORKERS {
                if let Err(e) = write_byte(go_pipes[w][1], b as u8) {
                    coord_res = Err(e);
                    break;
                }
            }
            if coord_res.is_err() {
                break;
            }
            for w in 0..BURST_WORKERS {
                match read_byte(done_pipes[w][0]) {
                    Ok(tok) if tok == b as u8 => {}
                    Ok(tok) => {
                        coord_res = Err(Fail { what: "burst done token", got: i64::from(tok) });
                        break;
                    }
                    Err(e) => {
                        coord_res = Err(e);
                        break;
                    }
                }
            }
            if coord_res.is_err() {
                break;
            }
            match read_byte(srv_done[0]) {
                Ok(tok) if tok == b as u8 => {}
                Ok(tok) => {
                    coord_res = Err(Fail { what: "burst srv token", got: i64::from(tok) });
                    break;
                }
                Err(e) => {
                    coord_res = Err(e);
                    break;
                }
            }
        }

        let _ = close(srv_done[0]);
        for w in 0..BURST_WORKERS {
            let _ = close(go_pipes[w][1]);
            let _ = close(done_pipes[w][0]);
        }

        let mut child_res: R = Ok(());
        for pid in worker_pids {
            if let Err(e) = wait_child(pid)
                && child_res.is_ok()
            {
                child_res = Err(e);
            }
        }
        if let Err(e) = wait_child(srv_pid)
            && child_res.is_ok()
        {
            child_res = Err(e);
        }
        coord_res?;
        child_res
    }

    /// 50 bursts of 8 connections over loopback (25 IPv4 with exact backlog 7
    /// + 25 IPv6 with backlog 16) across all CPUs.
    fn tcp_50_bursts_of_8() -> R {
        let (cpu_mask, _) = online_cpus()?;
        run_bursts(Sa::v4(LOOP4, 0), 7, BURSTS_PER_FAMILY, cpu_mask)?;
        run_bursts(Sa::v6(LOOP6, 0), 16, BURSTS_PER_FAMILY, cpu_mask)
    }

    /// Stream 4 MiB over loopback across two CPUs, check every byte, and print
    /// throughput (never asserted).
    fn tcp_loopback_throughput() -> R {
        let (cpu_mask, _) = online_cpus()?;
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 1)?;
        let srv_cpu = nth_cpu(cpu_mask, 0);
        let cli_cpu = nth_cpu(cpu_mask, 1);

        let srv_pid = ok("fork throughput server", sys(SYS_FORK, [0; 6]))?;
        if srv_pid == 0 {
            let run = (|| -> R {
                pin_and_confirm(srv_cpu)?;
                let (conn, _) = l.accept4(SOCK_CLOEXEC)?;
                let mut got = [0u8; CHUNK];
                let mut want = [0u8; CHUNK];
                let mut done = 0usize;
                while done < THROUGHPUT_BYTES {
                    let n = CHUNK.min(THROUGHPUT_BYTES - done);
                    recv_exact(&conn, &mut got[..n])?;
                    fill(&mut want[..n], 0x485, done);
                    ensure("throughput bytes intact", got[..n] == want[..n], done as i64)?;
                    done += n;
                }
                send_all(&conn, b"DONE")?;
                eq("throughput server EOF", conn.recvfrom(&mut [0u8; 8], 0), 0)?;
                Ok(())
            })();
            match run {
                Ok(()) => exit_group(0),
                Err(Fail { what, got }) => {
                    say!("FAIL throughput_server: {what} (got {got})");
                    exit_group(1);
                }
            }
        }
        drop(l);

        let cli_res = (|| -> R {
            pin_and_confirm(cli_cpu)?;
            let c = Socket::open(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)?;
            eq("throughput connect", c.connect_raw(bound.as_bytes()), 0)?;
            let mut buf = [0u8; CHUNK];
            let t0 = mono_ns()?;
            let mut done = 0usize;
            while done < THROUGHPUT_BYTES {
                let n = CHUNK.min(THROUGHPUT_BYTES - done);
                fill(&mut buf[..n], 0x485, done);
                send_all(&c, &buf[..n])?;
                done += n;
            }
            let mut ack = [0u8; 4];
            recv_exact(&c, &mut ack)?;
            let t1 = mono_ns()?;
            ensure("throughput ack", &ack == b"DONE", 0)?;
            let elapsed_ns = t1.saturating_sub(t0).max(1);
            let mib_s_x100 = (u128::from(THROUGHPUT_BYTES as u64) * 100 * u128::from(NS_PER_SEC))
                / (u128::from(elapsed_ns) * 1_048_576);
            say!(
                "throughput: tcp-loopback bytes={THROUGHPUT_BYTES} ns={elapsed_ns} mib_s={}.{:02}",
                mib_s_x100 / 100,
                mib_s_x100 % 100
            );
            Ok(())
        })();

        let srv_res = wait_child(srv_pid);
        cli_res?;
        srv_res
    }
}
