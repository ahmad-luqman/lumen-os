//! `m9_net`: M9's ring-3 checks of TCP, UDP, ICMP, socket options and network
//! stress (`tests/scenarios/test_net.py`; ARCHITECTURE section 15, "M9's tests").
//!
//! B0 (#471) builds and stages the empty skeleton; C3, C4, C5, C6 and C8 add
//! their modes and checks. C4 (#481): `tcp` (every loopback TCP check of
//! `test_ipv4_and_ipv6_tcp_echo`), `tcp-echo-lo` (1 MiB echoed over
//! 127.0.0.1 and ::1) and `tcp-echo <host> <port>` (1 MiB echoed by a remote
//! echo service, the name resolved by musl's `getaddrinfo`). C8 (#485):
//! `stress [round]` (500 sequential loopback TCP connections, 25 bursts of 8
//! each over IPv4 with backlog 7 and IPv6 with backlog 16 across all CPUs, and
//! loopback throughput measurement).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[macro_use]
mod common;

use common::*;
use core::ffi::c_int;

const USAGE: &str = "usage: m9_net <icmp|udp|udp-poll-blocked|tcp|tcp-echo-lo|tcp-echo <host> <port>|opts|opts-timewait|opts-signal|stress [round]>";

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
        // C3 (#480).
        (2, Some(b"udp")) => common::run_checks(&[
            ("udp_boundaries_ipv4_and_ipv6", &udp_boundaries_ipv4_and_ipv6),
            ("udp_peek_trunc_and_fionread", &udp_peek_trunc_and_fionread),
            ("udp_connect_filter_and_unspec_disconnect", &udp_connect_filter_and_unspec_disconnect),
            ("udp_max_sizes_and_emsgsize", &udp_max_sizes_and_emsgsize),
            ("udp_ephemeral_port_range", &udp_ephemeral_port_range),
            ("udp_nonblock_eagain_and_poll_ready", &udp_nonblock_eagain_and_poll_ready),
            ("udp_child_send_and_exit_delivers", &udp_child_send_and_exit_delivers),
        ]),
        (2, Some(b"udp-poll-blocked")) => {
            common::run_checks(&[("udp_poll_blocked_wakes_on_arrival", &udp_poll_blocked_wakes_on_arrival)])
        }
        // C4 (#481).
        (2, Some(b"tcp")) => common::run_checks(tcp::CHECKS),
        (2, Some(b"tcp-echo-lo")) => common::run_checks(&[("tcp_echo_loopback", &tcp::echo_loopback)]),
        (4, Some(b"tcp-echo")) => {
            // `args` are views of the NUL-terminated `argv` strings.
            let (host, port) = (args[2], args[3]);
            common::run_checks(&[("tcp_echo_remote", &|| tcp::echo_remote(host, port))])
        }
        // C5 (#482).
        (2, Some(b"opts")) => common::run_checks(opts::CHECKS),
        (2, Some(b"opts-timewait")) => {
            common::run_checks(&[("timewait_rebind_with_reuseaddr", &opts::timewait_rebind_with_reuseaddr)])
        }
        (2, Some(b"opts-signal")) => common::run_checks(&[(
            "signal_eintr_timed_and_restart_untimed",
            &opts::signal_eintr_timed_and_restart_untimed,
        )]),
        // C8 (#485).
        (2, Some(b"stress")) => stress::run(None),
        (3, Some(b"stress")) => match common::parse_u64(args[2]) {
            Some(r) => stress::run(Some(r as u32)),
            None => {
                say!("{USAGE}");
                common::USAGE_EXIT
            }
        },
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
        s2.set_linger(1, 0)?;
        drop(s2);
        wait(&c2, POLLIN)?;
        let closed = i64::from(IN | OUT | POLLRDHUP | POLLHUP);
        eq("after a reset", mask(&c2), closed | i64::from(POLLERR))?;
        eq("the reset's error", so_error(&c2)?, ECONNRESET)?;
        eq("after SO_ERROR", mask(&c2), closed)
    }

    /// `SO_LINGER` 0 and `close`, and a close with unread data, each give
    /// the peer `ECONNRESET`; negative `SO_LINGER` maps to the maximum linger
    /// time (Linux `net/core/sock.c` `sk_setsockopt`) so close with no unread
    /// data gives the peer EOF.
    fn resets_reach_the_peer() -> R {
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 1)?;
        let (c, s) = pair(&l, &bound)?;
        c.set_linger(1, 0)?;
        drop(c);
        eq("recv after SO_LINGER 0 close", s.recvfrom(&mut [0; 8], 0), ECONNRESET)?;
        eq("recv after the error is taken", s.recvfrom(&mut [0; 8], 0), 0)?;
        let (c, s) = pair(&l, &bound)?;
        eq("send unread bytes", c.sendto(b"unread", 0, None), 6)?;
        wait(&s, POLLIN)?;
        drop(s);
        eq("recv after a close with unread data", c.recvfrom(&mut [0; 8], 0), ECONNRESET)?;
        let (c, s) = pair(&l, &bound)?;
        c.set_linger(1, -1)?;
        // Setting negative l_linger yields a graceful close per Linux
        // net/core/sock.c (`sk_setsockopt`); reading back i32::MAX is Lumen's
        // clamped deviation (Linux returns HZ-dependent sk_lingertime / HZ as int).
        let (onoff, linger) = c.get_linger()?;
        eq("SO_LINGER onoff", i64::from(onoff), 1)?;
        eq("Lumen clamped SO_LINGER read-back", i64::from(linger), i64::from(i32::MAX))?;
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
        eq("SO_ACCEPTCONN while listening", l2.get_int_opt(SOL_SOCKET, SO_ACCEPTCONN)?, 1)?;
        let queued = socket(AF_INET, 0)?;
        eq("queued client connect", queued.connect_raw(bound2.as_bytes()), 0)?;
        wait(&l2, POLLIN)?;
        eq("AF_UNSPEC disconnect on listener", l2.connect_raw(unspec.as_bytes()), 0)?;
        eq("SO_ACCEPTCONN after disconnect", l2.get_int_opt(SOL_SOCKET, SO_ACCEPTCONN)?, 0)?;
        ensure("listener kept its bind", name(&l2, false)? == bound2, 0)?;
        eq("queued peer reset on listener disconnect", queued.recvfrom(&mut [0; 8], 0), ECONNRESET)?;
        drop(queued);
        l2.listen(1)?;
        eq("SO_ACCEPTCONN after re-listen", l2.get_int_opt(SOL_SOCKET, SO_ACCEPTCONN)?, 1)?;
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
            peer.set_linger(1, 0)?;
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

/// C8 (#485): SMP loopback TCP stress (500 sequential connections, 25 bursts
/// of 8 each over IPv4 with backlog 7 and IPv6 with backlog 16, and loopback
/// throughput measurement).
mod stress {
    use core::ffi::c_int;

    use super::common::*;

    const O_CLOEXEC: u64 = 0o2_000_000;
    const LOOP4: [u8; 4] = [127, 0, 0, 1];
    const LOOP6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const SEQ_CONNS: usize = 500;
    const BURSTS_PER_FAMILY: usize = 25;
    const BURST_WORKERS: usize = 4;
    const CONNS_PER_WORKER: usize = 2;
    const BURST_SIZE: usize = BURST_WORKERS * CONNS_PER_WORKER;
    const THROUGHPUT_BYTES: usize = 4 * 1024 * 1024;
    const CHUNK: usize = 16 * 1024;

    pub fn run(round: Option<u32>) -> c_int {
        let cpus = match online_cpus() {
            Ok(c) => c,
            Err(Fail { what, got }) => {
                say!("FAIL stress: {what} (got {got})");
                return 1;
            }
        };
        say!("stress: cpus={}", cpus.count());
        if let Err(Fail { what, got }) = ignore_sig(SIGPIPE) {
            say!("FAIL stress: {what} (got {got})");
            return 1;
        }
        let code = run_checks(&[
            ("tcp_500_sequential", &|| tcp_500_sequential(cpus, round)),
            ("tcp_50_bursts_of_8", &|| tcp_50_bursts_of_8(cpus, round)),
            ("tcp_loopback_throughput", &|| tcp_loopback_throughput(cpus, round)),
        ]);
        let _ = restore_default(SIGPIPE);
        let _ = set_affinity(cpus);
        code
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    fn pipe_cloexec() -> Result<(OwnedFd, OwnedFd), Fail> {
        let mut fds = [0i32; 2];
        eq("pipe2", sys(SYS_PIPE2, [fds.as_mut_ptr() as u64, O_CLOEXEC, 0, 0, 0, 0]), 0)?;
        Ok((OwnedFd::from_raw(fds[0]), OwnedFd::from_raw(fds[1])))
    }

    fn write_byte(fd: &OwnedFd, b: u8) -> R {
        eq("pipe write byte", sys(SYS_WRITE, [fd.fd() as u64, &b as *const u8 as u64, 1, 0, 0, 0]), 1)
    }

    fn read_byte(fd: &OwnedFd) -> Result<u8, Fail> {
        let mut b = 0u8;
        eq("pipe read byte", sys(SYS_READ, [fd.fd() as u64, &mut b as *mut u8 as u64, 1, 0, 0, 0]), 1)?;
        Ok(b)
    }

    fn listener(sa: &Sa, backlog: u64) -> Result<(Socket, Sa), Fail> {
        let fd = Socket::open(sa.family(), SOCK_STREAM | SOCK_CLOEXEC, 0)?;
        fd.bind_raw(sa.as_bytes())?;
        fd.listen(backlog)?;
        let port = fd.local_port()?;
        Ok((fd, sa.with_port(port)))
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
    fn tcp_500_sequential(cpus: CpuSet, round: Option<u32>) -> R {
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 8)?;
        let srv_cpu = cpus.nth(0);
        let mut children = Children::new("tcp_500_sequential", round);

        children.spawn("seq_server", None, || {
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
        })?;
        drop(l);

        let client_res = (|| -> R {
            let batch = SEQ_CONNS / 4;
            for i in 0..SEQ_CONNS {
                if i % batch == 0 {
                    let phase = (i / batch) as u32;
                    pin_and_confirm(cpus.nth(phase + 1))?;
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

        let res = children.finish(client_res);
        let _ = set_affinity(cpus);
        res
    }

    /// Wait for every pipe in `fds` to deliver byte `want`, polling all of them
    /// together so an early EOF/POLLHUP from any failed child wakes immediately.
    fn await_tokens(fds: &[&OwnedFd; BURST_WORKERS + 1], want: u8) -> R {
        let mut got = [false; BURST_WORKERS + 1];
        let mut remaining = fds.len();
        while remaining > 0 {
            let mut pfds = [PollFd::default(); BURST_WORKERS + 1];
            let mut map = [0usize; BURST_WORKERS + 1];
            let mut n_poll = 0usize;
            for (i, fd) in fds.iter().enumerate() {
                if !got[i] {
                    pfds[n_poll] = PollFd { fd: fd.fd(), events: POLLIN, revents: 0 };
                    map[n_poll] = i;
                    n_poll += 1;
                }
            }
            let ret = sys(SYS_POLL, [pfds.as_mut_ptr() as u64, n_poll as u64, (-1i64) as u64, 0, 0, 0]);
            if ret == EINTR {
                continue;
            }
            ensure("burst coordinator poll", ret > 0, ret)?;
            for j in 0..n_poll {
                if pfds[j].revents != 0 {
                    let idx = map[j];
                    let tok = read_byte(fds[idx])?;
                    eq("burst completion token", i64::from(tok), i64::from(want))?;
                    got[idx] = true;
                    remaining -= 1;
                }
            }
        }
        Ok(())
    }

    fn close_slots(slots: &[Option<OwnedFd>]) {
        for fd in slots.iter().flatten() {
            let _ = close(fd.fd());
        }
    }

    fn run_bursts(
        check_name: &'static str,
        sa: Sa,
        backlog: u64,
        bursts: usize,
        cpus: CpuSet,
        round: Option<u32>,
    ) -> R {
        // Section 15: at most LISTEN_POOL_MAX (8) connects against a backlog
        // of at least burst - 1 (7), each burst started only after the
        // previous one is accepted and drained.
        let (l, bound) = listener(&sa, backlog)?;
        let mut go_r: [Option<OwnedFd>; BURST_WORKERS] = Default::default();
        let mut go_w: [Option<OwnedFd>; BURST_WORKERS] = Default::default();
        let mut done_r: [Option<OwnedFd>; BURST_WORKERS] = Default::default();
        let mut done_w: [Option<OwnedFd>; BURST_WORKERS] = Default::default();
        for w in 0..BURST_WORKERS {
            let (r, wr) = pipe_cloexec()?;
            go_r[w] = Some(r);
            go_w[w] = Some(wr);
            let (r, wr) = pipe_cloexec()?;
            done_r[w] = Some(r);
            done_w[w] = Some(wr);
        }
        let (srv_r, srv_w) = pipe_cloexec()?;
        let mut children = Children::new(check_name, round);

        let srv_cpu = cpus.nth(0);
        children.spawn("burst_server", None, || {
            close_slots(&go_r);
            close_slots(&go_w);
            close_slots(&done_r);
            close_slots(&done_w);
            let _ = close(srv_r.fd());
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
                write_byte(&srv_w, b as u8)?;
            }
            Ok(())
        })?;
        drop(l);
        drop(srv_w);

        for w in 0..BURST_WORKERS {
            let cpu = cpus.nth(w as u32);
            children.spawn("burst_client", Some(w), || {
                let _ = close(srv_r.fd());
                close_slots(&go_w);
                close_slots(&done_r);
                for (i, fd) in go_r.iter().enumerate() {
                    if i != w {
                        let _ = close(fd.as_ref().unwrap().fd());
                    }
                }
                for (i, fd) in done_w.iter().enumerate() {
                    if i != w {
                        let _ = close(fd.as_ref().unwrap().fd());
                    }
                }
                let my_go = go_r[w].as_ref().unwrap();
                let my_done = done_w[w].as_ref().unwrap();
                pin_and_confirm(cpu)?;
                for b in 0..bursts {
                    let token = read_byte(my_go)?;
                    eq("burst go token", i64::from(token), i64::from(b as u8))?;
                    let mut socks: [Option<(Socket, bool)>; CONNS_PER_WORKER] = Default::default();
                    for slot in socks.iter_mut() {
                        let c = Socket::open(bound.family(), SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)?;
                        let ret = c.connect_raw(bound.as_bytes());
                        ensure("burst non-blocking connect", ret == 0 || ret == EINPROGRESS, ret)?;
                        *slot = Some((c, ret == EINPROGRESS));
                    }
                    for (k, entry) in socks.iter().enumerate() {
                        let (c, pending) = entry.as_ref().unwrap();
                        if *pending {
                            eq("burst connect POLLOUT", c.poll(POLLOUT, -1).0, 1)?;
                            eq("burst connect SO_ERROR", so_error(c)?, 0)?;
                        }
                        let tag = burst_tag(b, w, k);
                        send_all(c, &tag)?;
                    }
                    for (k, entry) in socks.iter().enumerate() {
                        let (c, _) = entry.as_ref().unwrap();
                        let want = burst_tag(b, w, k);
                        let mut back = [0u8; 32];
                        recv_exact(c, &mut back)?;
                        ensure("burst echo intact", back == want, (b * BURST_SIZE + w * CONNS_PER_WORKER + k) as i64)?;
                    }
                    drop(socks);
                    write_byte(my_done, b as u8)?;
                }
                Ok(())
            })?;
        }

        // Parent coordinator: close child ends, run each burst strictly after the last.
        drop(go_r);
        drop(done_w);
        let watch = [
            done_r[0].as_ref().unwrap(),
            done_r[1].as_ref().unwrap(),
            done_r[2].as_ref().unwrap(),
            done_r[3].as_ref().unwrap(),
            &srv_r,
        ];

        let coord_res = (|| -> R {
            for b in 0..bursts {
                for wr in go_w.iter().flatten() {
                    write_byte(wr, b as u8)?;
                }
                await_tokens(&watch, b as u8)?;
            }
            Ok(())
        })();

        drop(go_w);
        drop(done_r);
        drop(srv_r);
        children.finish(coord_res)
    }

    /// 50 bursts of 8 connections over loopback (25 bursts each over IPv4 with
    /// backlog 7 and IPv6 with backlog 16) across all CPUs.
    fn tcp_50_bursts_of_8(cpus: CpuSet, round: Option<u32>) -> R {
        run_bursts("tcp_50_bursts_of_8/v4", Sa::v4(LOOP4, 0), 7, BURSTS_PER_FAMILY, cpus, round)?;
        run_bursts("tcp_50_bursts_of_8/v6", Sa::v6(LOOP6, 0), 16, BURSTS_PER_FAMILY, cpus, round)
    }

    /// Stream 4 MiB over loopback across two CPUs, check every byte, and print
    /// throughput (never asserted).
    fn tcp_loopback_throughput(cpus: CpuSet, round: Option<u32>) -> R {
        let (l, bound) = listener(&Sa::v4(LOOP4, 0), 1)?;
        let srv_cpu = cpus.nth(0);
        let cli_cpu = cpus.nth(1);
        let mut children = Children::new("tcp_loopback_throughput", round);

        children.spawn("throughput_server", None, || {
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
        })?;
        drop(l);

        let cli_res = (|| -> R {
            pin_and_confirm(cli_cpu)?;
            let c = Socket::open(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)?;
            eq("throughput connect", c.connect_raw(bound.as_bytes()), 0)?;
            let mut buf = [0u8; CHUNK];
            let t0 = clock_ns(CLOCK_MONOTONIC)?;
            let mut done = 0usize;
            while done < THROUGHPUT_BYTES {
                let n = CHUNK.min(THROUGHPUT_BYTES - done);
                fill(&mut buf[..n], 0x485, done);
                send_all(&c, &buf[..n])?;
                done += n;
            }
            let mut ack = [0u8; 4];
            recv_exact(&c, &mut ack)?;
            let t1 = clock_ns(CLOCK_MONOTONIC)?;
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

        let res = children.finish(cli_res);
        let _ = set_affinity(cpus);
        res
    }
}

// --- C3 (#480): UDP over IPv4 and IPv6 checks ---------------------------------

fn udp_socket(v6: bool, extra_flags: u64) -> Result<Socket, Fail> {
    Socket::open(if v6 { AF_INET6 } else { AF_INET }, SOCK_DGRAM | extra_flags, IPPROTO_UDP)
}

fn bound_loopback(v6: bool) -> Result<(Socket, u16), Fail> {
    let sock = udp_socket(v6, 0)?;
    let (addr, len) = loopback(v6, 0);
    sock.bind_raw(&addr[..len])?;
    let port = sock.local_port()?;
    Ok((sock, port))
}

fn udp_ephemeral(port: u16) -> bool {
    (32768..=60999).contains(&port)
}

fn udp_boundaries_ipv4_and_ipv6() -> R {
    for v6 in [false, true] {
        let (srv, srv_port) = bound_loopback(v6)?;
        let bind_len = if v6 { 28 } else { 16 };
        ensure("server port nonzero", srv_port != 0, i64::from(srv_port))?;

        let cli = udp_socket(v6, 0)?;
        let (dst, dst_len) = loopback(v6, srv_port);

        let msgs: [&[u8]; 3] = [b"", b"alpha", b"beta-gamma"];
        for msg in msgs {
            eq("sendto boundary", cli.sendto(msg, 0, Some(&dst[..dst_len])), msg.len() as i64)?;
        }
        let cli_port = cli.local_port()?;
        ensure("client auto-bound ephemeral", udp_ephemeral(cli_port), i64::from(cli_port))?;

        for msg in msgs {
            let mut buf = [0u8; 32];
            let mut from = [0u8; 28];
            let (n, from_len) = srv.recvfrom_addr(&mut buf, 0, &mut from);
            eq("recvfrom boundary len", n, msg.len() as i64)?;
            ensure("recvfrom payload", &buf[..msg.len()] == msg, n)?;
            eq("source addrlen", i64::from(from_len), bind_len as i64)?;
            eq("source port", i64::from(u16::from_be_bytes([from[2], from[3]])), i64::from(cli_port))?;
        }
        let mut extra = [0u8; 8];
        eq("no leftover datagram", srv.recvfrom(&mut extra, MSG_DONTWAIT), EAGAIN)?;
    }

    // Dual-stack AF_INET6 wildcard receives IPv4 datagram with v4-mapped source.
    let v6_wild = udp_socket(true, 0)?;
    let mut unspec6 = [0u8; 28];
    unspec6[0] = AF_INET6 as u8;
    v6_wild.bind_raw(&unspec6)?;
    let wild_port = v6_wild.local_port()?;
    let v4_cli = udp_socket(false, 0)?;
    let (v4_dst, v4_len) = loopback(false, wild_port);
    eq("v4 to dual-stack v6", v4_cli.sendto(b"dual", 0, Some(&v4_dst[..v4_len])), 4)?;
    let v4_port = v4_cli.local_port()?;
    let mut buf = [0u8; 16];
    let mut from = [0u8; 28];
    let (n, from_len) = v6_wild.recvfrom_addr(&mut buf, 0, &mut from);
    eq("dual-stack recv len", n, 4)?;
    ensure("dual-stack payload", &buf[..4] == b"dual", n)?;
    eq("dual-stack addrlen", i64::from(from_len), 28)?;
    eq("dual-stack family", i64::from(u16::from_le_bytes([from[0], from[1]])), AF_INET6 as i64)?;
    eq("dual-stack port", i64::from(u16::from_be_bytes([from[2], from[3]])), i64::from(v4_port))?;
    let expected_mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    ensure("v4-mapped source addr", from[8..24] == expected_mapped, 0)?;
    Ok(())
}

fn udp_peek_trunc_and_fionread() -> R {
    let (srv, port) = bound_loopback(false)?;
    let cli = udp_socket(false, 0)?;
    let (dst, dst_len) = loopback(false, port);

    // Queue two datagrams (16 bytes then 5 bytes): FIONREAD must report the
    // next datagram's length (16), never the sum (21), and then 5 once drained.
    let msg = b"0123456789abcdef";
    eq("send 16", cli.sendto(msg, 0, Some(&dst[..dst_len])), 16)?;
    eq("send 5", cli.sendto(b"short", 0, Some(&dst[..dst_len])), 5)?;

    // Wait for arrival via MSG_PEEK, then check FIONREAD and MSG_TRUNC.
    let mut small = [0u8; 6];
    let (peek_n, peek_flags) = srv.recvmsg(&mut small, MSG_PEEK);
    eq("peek truncated len", peek_n, 6)?;
    eq("peek sets MSG_TRUNC", i64::from(peek_flags), MSG_TRUNC as i64)?;
    ensure("peek bytes", &small == b"012345", peek_n)?;

    let mut avail = 0u32;
    eq("FIONREAD after peek", srv.call(SYS_IOCTL, [FIONREAD, &mut avail as *mut u32 as u64, 0, 0, 0]), 0)?;
    eq("FIONREAD first datagram len", i64::from(avail), 16)?;

    small.fill(0);
    let (pt_n, pt_flags) = srv.recvmsg(&mut small, MSG_PEEK | MSG_TRUNC);
    eq("peek+trunc returns full len", pt_n, 16)?;
    eq("peek+trunc sets MSG_TRUNC", i64::from(pt_flags), MSG_TRUNC as i64)?;
    ensure("peek+trunc prefix", &small == b"012345", pt_n)?;

    small.fill(0);
    let (t_n, t_flags) = srv.recvmsg(&mut small, MSG_TRUNC);
    eq("trunc returns full len and consumes", t_n, 16)?;
    eq("trunc sets MSG_TRUNC", i64::from(t_flags), MSG_TRUNC as i64)?;
    ensure("trunc prefix", &small == b"012345", t_n)?;

    // Wait for the second datagram (5 bytes) and confirm FIONREAD reports 5.
    let (pret, prev) = srv.poll(POLLIN, -1);
    eq("poll second datagram", pret, 1)?;
    ensure("poll second POLLIN", prev & POLLIN != 0, i64::from(prev))?;
    eq("FIONREAD second datagram", srv.call(SYS_IOCTL, [FIONREAD, &mut avail as *mut u32 as u64, 0, 0, 0]), 0)?;
    eq("FIONREAD second datagram len", i64::from(avail), 5)?;
    let mut second = [0u8; 8];
    let (s_n, s_flags) = srv.recvmsg(&mut second, 0);
    eq("second datagram len", s_n, 5)?;
    eq("second datagram flags 0", i64::from(s_flags), 0)?;
    ensure("second datagram bytes", &second[..5] == b"short", s_n)?;

    let (empty_n, _) = srv.recvmsg(&mut small, MSG_DONTWAIT);
    eq("consumed queue empty", empty_n, EAGAIN)?;
    eq("FIONREAD empty", srv.call(SYS_IOCTL, [FIONREAD, &mut avail as *mut u32 as u64, 0, 0, 0]), 0)?;
    eq("FIONREAD zero", i64::from(avail), 0)?;

    eq("send full 16", cli.sendto(msg, 0, Some(&dst[..dst_len])), 16)?;
    let mut full = [0u8; 32];
    let (full_n, full_flags) = srv.recvmsg(&mut full, 0);
    eq("untruncated recvmsg len", full_n, 16)?;
    eq("untruncated clears MSG_TRUNC", i64::from(full_flags), 0)?;
    ensure("untruncated payload", &full[..16] == msg, full_n)?;
    Ok(())
}

fn udp_connect_filter_and_unspec_disconnect() -> R {
    for v6 in [false, true] {
        let r = udp_socket(v6, 0)?;
        let (s1, s1_port) = bound_loopback(v6)?;
        let (s2, _) = bound_loopback(v6)?;
        let bind_len = if v6 { 28 } else { 16 };
        // Bind `r` to an explicit nonzero port so SOCK_BINDPORT_LOCK keeps the
        // port across AF_UNSPEC disconnect (Linux v6.12 net/ipv4/udp.c:1957).
        let r_explicit = if v6 { 15482 } else { 15481 };
        let (r_bind, r_bind_len) = loopback(v6, r_explicit);
        r.bind_raw(&r_bind[..r_bind_len])?;
        let r_port = r.local_port()?;
        eq("explicit r port", i64::from(r_port), i64::from(r_explicit))?;

        let (r_dst, r_len) = loopback(v6, r_port);
        let (s1_dst, s1_len) = loopback(v6, s1_port);
        eq("connect r to s1", r.connect_raw(&s1_dst[..s1_len]), 0)?;

        let mut peer = [0u8; 28];
        let (peer_ret, peer_len) = r.getpeername_raw(&mut peer);
        eq("getpeername connected", peer_ret, 0)?;
        eq("getpeername len", i64::from(peer_len), bind_len as i64)?;
        eq("getpeername port", i64::from(u16::from_be_bytes([peer[2], peer[3]])), i64::from(s1_port))?;

        // s2 is filtered out; s1's datagram passes.
        eq("s2 send filtered", s2.sendto(b"bad", 0, Some(&r_dst[..r_len])), 3)?;
        eq("s1 send allowed", s1.sendto(b"good", 0, Some(&r_dst[..r_len])), 4)?;
        let mut buf = [0u8; 32];
        eq("r receives only s1", r.recvfrom(&mut buf, 0), 4)?;
        ensure("r payload from s1", &buf[..4] == b"good", 0)?;
        eq("stranger dropped", r.recvfrom(&mut buf, MSG_DONTWAIT), EAGAIN)?;

        // Connected send without destination goes to s1.
        eq("connected send", r.sendto(b"reply", 0, None), 5)?;
        eq("s1 recv reply", s1.recvfrom(&mut buf, 0), 5)?;
        ensure("reply bytes", &buf[..5] == b"reply", 0)?;

        // AF_UNSPEC disconnects: clears peer and filter.
        let unspec2 = [0u8; 2];
        eq("disconnect AF_UNSPEC", r.connect_raw(&unspec2), 0)?;
        eq("getpeername after disconnect", r.getpeername_raw(&mut peer).0, ENOTCONN)?;
        eq("send without dest after disconnect", r.sendto(b"x", 0, None), EDESTADDRREQ)?;

        eq("s2 send after disconnect", s2.sendto(b"after", 0, Some(&r_dst[..r_len])), 5)?;
        eq("r receives s2 after disconnect", r.recvfrom(&mut buf, 0), 5)?;
        ensure("after payload", &buf[..5] == b"after", 0)?;

        // Connected-only (unbound) socket: disconnect releases its ephemeral
        // port while keeping already-queued datagrams readable (udp.c:1950-1960).
        let c = udp_socket(v6, 0)?;
        eq("connect unbound", c.connect_raw(&s1_dst[..s1_len]), 0)?;
        let p_before = c.local_port()?;
        ensure("connected ephemeral", udp_ephemeral(p_before), i64::from(p_before))?;
        let (c_dst, c_len) = loopback(v6, p_before);
        eq("s1 send before disconnect", s1.sendto(b"queued-disc", 0, Some(&c_dst[..c_len])), 11)?;
        let (cret, crev) = c.poll(POLLIN, -1);
        eq("poll queued before disconnect", cret, 1)?;
        ensure("POLLIN before disconnect", crev & POLLIN != 0, i64::from(crev))?;
        let unspec16 = [0u8; 16];
        eq("disconnect unbound", c.connect_raw(&unspec16), 0)?;
        eq("unbound port released", i64::from(c.local_port()?), 0)?;
        eq("recv queued after disconnect", c.recvfrom(&mut buf, MSG_DONTWAIT), 11)?;
        ensure("queued-disc bytes", &buf[..11] == b"queued-disc", 0)?;
        eq("send after unbound disconnect", c.sendto(b"ok", 0, Some(&s1_dst[..s1_len])), 2)?;
        let p_after = c.local_port()?;
        ensure("ephemeral after disconnect", udp_ephemeral(p_after), i64::from(p_after))?;
        eq("s1 recv ok", s1.recvfrom(&mut buf, 0), 2)?;

        // connect() keeps already-queued datagrams from another sender and
        // filters only later arrivals.
        let (q1, q1_port) = bound_loopback(v6)?;
        let (q1_dst, q1_len) = loopback(v6, q1_port);
        eq("s2 send pre-connect", s2.sendto(b"pre-conn", 0, Some(&q1_dst[..q1_len])), 8)?;
        let (qret, _) = q1.poll(POLLIN, -1);
        eq("poll pre-connect", qret, 1)?;
        eq("connect q1 to s1", q1.connect_raw(&s1_dst[..s1_len]), 0)?;
        eq("s2 send post-connect", s2.sendto(b"post-bad", 0, Some(&q1_dst[..q1_len])), 8)?;
        eq("s1 send post-connect", s1.sendto(b"post-s1", 0, Some(&q1_dst[..q1_len])), 7)?;
        eq("recv pre-connect from s2", q1.recvfrom(&mut buf, 0), 8)?;
        ensure("pre-conn payload", &buf[..8] == b"pre-conn", 0)?;
        eq("recv post-connect from s1", q1.recvfrom(&mut buf, 0), 7)?;
        ensure("post-s1 payload", &buf[..7] == b"post-s1", 0)?;
        eq("post-bad filtered", q1.recvfrom(&mut buf, MSG_DONTWAIT), EAGAIN)?;

        // SHUT_RD keeps already-queued datagrams readable, returns 0 (EOF)
        // when empty, and still delivers later arrivals (as Linux v6.12).
        let (q2, q2_port) = bound_loopback(v6)?;
        let (q2_dst, q2_len) = loopback(v6, q2_port);
        eq("connect q2 to s1", q2.connect_raw(&s1_dst[..s1_len]), 0)?;
        eq("s1 send pre-shut", s1.sendto(b"pre-shut", 0, Some(&q2_dst[..q2_len])), 8)?;
        let (q2ret, _) = q2.poll(POLLIN, -1);
        eq("poll pre-shut", q2ret, 1)?;
        q2.shutdown(SHUT_RD)?;
        eq("recv pre-shut after SHUT_RD", q2.recvfrom(&mut buf, MSG_DONTWAIT), 8)?;
        ensure("pre-shut payload", &buf[..8] == b"pre-shut", 0)?;
        eq("EOF after SHUT_RD queue drained", q2.recvfrom(&mut buf, MSG_DONTWAIT), 0)?;
        eq("s1 send post-shut", s1.sendto(b"post-shut", 0, Some(&q2_dst[..q2_len])), 9)?;
        let mut avail = 0u32;
        while avail == 0 {
            eq("FIONREAD wait post-shut", q2.call(SYS_IOCTL, [FIONREAD, &mut avail as *mut u32 as u64, 0, 0, 0]), 0)?;
        }
        eq("recv post-shut after SHUT_RD", q2.recvfrom(&mut buf, MSG_DONTWAIT), 9)?;
        ensure("post-shut payload", &buf[..9] == b"post-shut", 0)?;
        eq("EOF again after post-shut drained", q2.recvfrom(&mut buf, MSG_DONTWAIT), 0)?;
    }
    Ok(())
}

fn udp_max_sizes_and_emsgsize() -> R {
    let buf_len = 2 * 65536usize;
    let map = sys(SYS_MMAP, [0, buf_len as u64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0]);
    ok("mmap udp buffers", map)?;
    let base = map as *mut u8;
    // SAFETY: `mmap` succeeded and returned a readable/writable private anonymous
    // mapping of `2 * 65536` bytes; we split it into two non-overlapping 65536-byte
    // slices and unmap only after both slices go out of scope.
    let res = (|| -> R {
        let (tx, rx) = unsafe {
            (core::slice::from_raw_parts_mut(base, 65536), core::slice::from_raw_parts_mut(base.add(65536), 65536))
        };
        for (i, byte) in tx.iter_mut().enumerate() {
            *byte = ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8;
        }

        // IPv4 lo: 65507 arrives intact, 65508 -> -EMSGSIZE.
        let (srv4, p4) = bound_loopback(false)?;
        let cli4 = udp_socket(false, 0)?;
        let (d4, d4_len) = loopback(false, p4);
        eq("send 65507 v4", cli4.sendto(&tx[..65507], 0, Some(&d4[..d4_len])), 65507)?;
        rx.fill(0);
        eq("recv 65507 v4", srv4.recvfrom(&mut rx[..65507], 0), 65507)?;
        ensure("65507 payload matches", rx[..65507] == tx[..65507], 0)?;
        eq("send 65508 v4 -> EMSGSIZE", cli4.sendto(&tx[..65508], 0, Some(&d4[..d4_len])), EMSGSIZE)?;

        // IPv6 lo: 65487 arrives intact, 65488 -> -EMSGSIZE.
        let (srv6, p6) = bound_loopback(true)?;
        let cli6 = udp_socket(true, 0)?;
        let (d6, d6_len) = loopback(true, p6);
        eq("send 65487 v6", cli6.sendto(&tx[..65487], 0, Some(&d6[..d6_len])), 65487)?;
        rx.fill(0);
        eq("recv 65487 v6", srv6.recvfrom(&mut rx[..65487], 0), 65487)?;
        ensure("65487 payload matches", rx[..65487] == tx[..65487], 0)?;
        eq("send 65488 v6 -> EMSGSIZE", cli6.sendto(&tx[..65488], 0, Some(&d6[..d6_len])), EMSGSIZE)?;

        // eth0 (MTU 1500): 1472 accepted, 1473 -> -EMSGSIZE.
        let mut eth_dst = [0u8; 16];
        eth_dst[0] = AF_INET as u8;
        eth_dst[2..4].copy_from_slice(&9999u16.to_be_bytes());
        eth_dst[4..8].copy_from_slice(&[10, 0, 2, 100]);
        eq("send 1473 eth0 -> EMSGSIZE", cli4.sendto(&tx[..1473], 0, Some(&eth_dst)), EMSGSIZE)?;
        eq("send 1472 eth0", cli4.sendto(&tx[..1472], 0, Some(&eth_dst)), 1472)?;

        // Lowered SO_SNDBUF: above send buffer -> -EMSGSIZE even below MTU.
        let small = udp_socket(false, 0)?;
        small.set_opt(SOL_SOCKET, SO_SNDBUF, &4096i32.to_le_bytes())?;
        eq("send 4096 within sndbuf", small.sendto(&tx[..4096], 0, Some(&d4[..d4_len])), 4096)?;
        eq("recv 4096", srv4.recvfrom(&mut rx[..4096], 0), 4096)?;
        eq("send 4097 above sndbuf -> EMSGSIZE", small.sendto(&tx[..4097], 0, Some(&d4[..d4_len])), EMSGSIZE)?;
        Ok(())
    })();
    let _ = sys(SYS_MUNMAP, [map as u64, buf_len as u64, 0, 0, 0, 0]);
    res
}

fn udp_ephemeral_port_range() -> R {
    let (_srv4, p4) = bound_loopback(false)?;
    ensure("explicit bind(:0) v4 ephemeral", udp_ephemeral(p4), i64::from(p4))?;

    let (_srv6, p6) = bound_loopback(true)?;
    ensure("explicit bind(:0) v6 ephemeral", udp_ephemeral(p6), i64::from(p6))?;

    let (d4, d4_len) = loopback(false, p4);
    let (d6, d6_len) = loopback(true, p6);
    let mut prev4 = 0u16;
    let mut prev6 = 0u16;
    for _ in 0..4 {
        let c4 = udp_socket(false, 0)?;
        eq("autobind send v4", c4.sendto(b"a", 0, Some(&d4[..d4_len])), 1)?;
        let cp4 = c4.local_port()?;
        ensure("autobind v4 ephemeral", udp_ephemeral(cp4) && cp4 != prev4, i64::from(cp4))?;
        prev4 = cp4;

        let c6 = udp_socket(true, 0)?;
        eq("autobind send v6", c6.sendto(b"b", 0, Some(&d6[..d6_len])), 1)?;
        let cp6 = c6.local_port()?;
        ensure("autobind v6 ephemeral", udp_ephemeral(cp6) && cp6 != prev6, i64::from(cp6))?;
        prev6 = cp6;
    }
    Ok(())
}

fn udp_nonblock_eagain_and_poll_ready() -> R {
    // musl resolver pattern: non-blocking UDP socket, bind(:0), recvmsg -> EAGAIN,
    // poll reports POLLIN when a datagram arrives, recvmsg reads it.
    let rx = udp_socket(false, SOCK_NONBLOCK)?;
    let (b4, b4_len) = loopback(false, 0);
    rx.bind_raw(&b4[..b4_len])?;
    let port = rx.local_port()?;

    let mut buf = [0u8; 32];
    eq("nonblock empty recvmsg -> EAGAIN", rx.recvmsg(&mut buf, 0).0, EAGAIN)?;

    let (ret0, rev0) = rx.poll(POLLIN, 0);
    eq("poll empty timeout 0", ret0, 0)?;
    eq("poll empty revents", i64::from(rev0), 0)?;

    let tx = udp_socket(false, 0)?;
    let (dst, dst_len) = loopback(false, port);
    eq("send to wake poll", tx.sendto(b"wake-poll", 0, Some(&dst[..dst_len])), 9)?;

    let (ret1, rev1) = rx.poll(POLLIN, -1);
    eq("poll wakes on datagram", ret1, 1)?;
    ensure("POLLIN set", rev1 & POLLIN != 0, i64::from(rev1))?;

    let (n, flags) = rx.recvmsg(&mut buf, 0);
    eq("recvmsg after poll", n, 9)?;
    eq("recvmsg flags 0", i64::from(flags), 0)?;
    ensure("recvmsg payload", &buf[..9] == b"wake-poll", n)?;
    eq("drained recvmsg -> EAGAIN", rx.recvmsg(&mut buf, 0).0, EAGAIN)?;
    Ok(())
}

fn udp_child_send_and_exit_delivers() -> R {
    // A one-shot sender that transmits one UDP datagram and immediately exits
    // (or closes its last socket descriptor) must not lose the accepted packet
    // before the network worker polls egress.
    for v6 in [false, true] {
        let (rx, port) = bound_loopback(v6)?;
        let (dst, dst_len) = loopback(v6, port);

        let pid = ok("fork udp child", sys(SYS_FORK, [0; 6]))?;
        if pid == 0 {
            drop(rx);
            let Ok(tx) = udp_socket(v6, 0) else {
                exit_group(11);
            };
            let msg = b"child-exit-dgram";
            if tx.sendto(msg, 0, Some(&dst[..dst_len])) != msg.len() as i64 {
                exit_group(12);
            }
            // Exit immediately so process-exit fd teardown closes `tx` right
            // after sendto returns.
            exit_group(0);
        }

        let mut buf = [0u8; 32];
        let n = rx.recvfrom(&mut buf, 0);
        eq("parent recvfrom child-exit datagram", n, 16)?;
        ensure("child-exit payload", &buf[..16] == b"child-exit-dgram", n)?;

        let mut status = 0i32;
        eq("wait4 udp child", sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), pid)?;
        eq("udp child exit 0", i64::from(status), 0)?;

        // Also check sendto immediately followed by close() in the same process.
        {
            let tx = udp_socket(v6, 0)?;
            eq("sendto before immediate close", tx.sendto(b"close-shot", 0, Some(&dst[..dst_len])), 10)?;
        }
        let n2 = rx.recvfrom(&mut buf, 0);
        eq("recvfrom after immediate close", n2, 10)?;
        ensure("close-shot payload", &buf[..10] == b"close-shot", n2)?;
    }
    Ok(())
}

fn udp_poll_blocked_wakes_on_arrival() -> R {
    let rx = udp_socket(false, SOCK_NONBLOCK)?;
    let (b4, b4_len) = loopback(false, 0);
    rx.bind_raw(&b4[..b4_len])?;
    let port = rx.local_port()?;

    let mut buf = [0u8; 32];
    eq("nonblock empty recvmsg -> EAGAIN", rx.recvmsg(&mut buf, 0).0, EAGAIN)?;
    let (ret0, rev0) = rx.poll(POLLIN, 0);
    eq("poll empty timeout 0", ret0, 0)?;
    eq("poll empty revents", i64::from(rev0), 0)?;

    let pid = ok("fork", sys(SYS_FORK, [0; 6]))?;
    if pid == 0 {
        let (ret, revents) = rx.poll(POLLIN, -1);
        if ret != 1 || revents & POLLIN == 0 {
            exit_group(11);
        }
        let mut child_buf = [0u8; 32];
        let (n, flags) = rx.recvmsg(&mut child_buf, 0);
        if n != 9 || flags != 0 || &child_buf[..9] != b"wake-poll" {
            exit_group(12);
        }
        if rx.recvmsg(&mut child_buf, 0).0 != EAGAIN {
            exit_group(13);
        }
        exit_group(0);
    }

    // The scenario confirms `pid` is in state `blocked` via `ps` before typing
    // `go\n`, so `poll` is proven to block and wake on datagram arrival.
    say!("udp-poll: pid={pid} ready");
    let mut go = [0u8; 8];
    let _ = ok("read go", sys(SYS_READ, [0, go.as_mut_ptr() as u64, go.len() as u64, 0, 0, 0]))?;

    let tx = udp_socket(false, 0)?;
    let (dst, dst_len) = loopback(false, port);
    eq("send to blocked poller", tx.sendto(b"wake-poll", 0, Some(&dst[..dst_len])), 9)?;

    let mut status = 0i32;
    eq("wait4 child", sys(SYS_WAIT4, [pid as u64, &mut status as *mut i32 as u64, 0, 0, 0, 0]), pid)?;
    eq("child exit 0", i64::from(status), 0)
}

/// C5 (#482): socket options, names, non-blocking modes, timeouts, signals,
/// and multi-span `sendmsg`/`recvmsg` checks. Every timed check asserts a
/// floor only; blocked waits and full peer windows are confirmed via `ps` /
/// `FIONREAD` before triggering the next step.
mod opts {
    use core::ffi::c_int;
    use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

    use super::common::*;

    const LOOP4: [u8; 4] = [127, 0, 0, 1];
    const LOOP6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const ANY4: [u8; 4] = [0; 4];
    const ANY6: [u8; 16] = [0; 16];
    const TEST_NET_1: [u8; 4] = [192, 0, 2, 1];

    pub const CHECKS: &[(&str, &dyn Fn() -> R)] = &[
        ("opts_roundtrip_and_errors", &opts_roundtrip_and_errors),
        ("reuseport_and_v6only_bind_conflicts", &reuseport_and_v6only_bind_conflicts),
        ("nonblocking_modes_eagain", &nonblocking_modes_eagain),
        ("rcvtimeo_eagain_and_connect_sndtimeo_einprogress", &rcvtimeo_eagain_and_connect_sndtimeo_einprogress),
        ("full_peer_timed_send_eagain", &full_peer_timed_send_eagain),
        ("names_truncation_as_linux", &names_truncation_as_linux),
        ("sendmsg_recvmsg_spans_waitall_and_flags", &sendmsg_recvmsg_spans_waitall_and_flags),
    ];

    static SIG_COUNT: AtomicU32 = AtomicU32::new(0);
    static SIG_ACK_FD: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn on_sigusr1(_sig: c_int) {
        SIG_COUNT.fetch_add(1, Ordering::SeqCst);
        let fd = SIG_ACK_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let b = [1u8; 1];
            if sys(SYS_WRITE, [fd as u64, b.as_ptr() as u64, 1, 0, 0, 0]) != 1 {
                exit_group(99);
            }
        }
    }

    fn timeval_bytes(sec: i64, usec: i64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&sec.to_le_bytes());
        out[8..16].copy_from_slice(&usec.to_le_bytes());
        out
    }

    fn parse_timeval(bytes: &[u8; 16]) -> (i64, i64) {
        let sec = i64::from_le_bytes(bytes[..8].try_into().unwrap());
        let usec = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
        (sec, usec)
    }

    fn sleep_ms(ms: u64) -> R {
        let req = Timespec::from_ns(ms * NS_PER_MS);
        loop {
            let ret = sys(SYS_NANOSLEEP, [&req as *const Timespec as u64, 0, 0, 0, 0, 0]);
            if ret == EINTR {
                continue;
            }
            return eq("nanosleep", ret, 0);
        }
    }

    /// Observed byte at the first differing position (or `got.len()` on length mismatch).
    fn first_diff_byte(got: &[u8], want: &[u8]) -> i64 {
        if got.len() != want.len() {
            return got.len() as i64;
        }
        got.iter().zip(want.iter()).find(|(a, b)| a != b).map_or(-1, |(&a, _)| i64::from(a))
    }

    /// First byte in `slice` that differs from `fill` (or `-1` if all match).
    fn first_non_fill(slice: &[u8], fill: u8) -> i64 {
        slice.iter().copied().find(|&b| b != fill).map_or(-1, i64::from)
    }

    /// Read a "go" handshake from stdin; EOF (0 bytes) or error fails.
    fn read_go(what: &'static str) -> R {
        let mut go = [0u8; 8];
        let n = ok(what, sys(SYS_READ, [0, go.as_mut_ptr() as u64, go.len() as u64, 0, 0, 0]))?;
        ensure(what, n >= 1, n)
    }

    fn tcp_pair_with_bufs(
        v6: bool,
        rcvbuf: Option<i32>,
        sndbuf: Option<i32>,
    ) -> Result<(Socket, Socket, Socket), Fail> {
        let domain = if v6 { AF_INET6 } else { AF_INET };
        let l = Socket::open(domain, SOCK_STREAM, 0)?;
        if let Some(rb) = rcvbuf {
            l.set_int_opt(SOL_SOCKET, SO_RCVBUF, rb)?;
        }
        let bind_sa = if v6 { Sa::v6(LOOP6, 0) } else { Sa::v4(LOOP4, 0) };
        l.bind_raw(bind_sa.as_bytes())?;
        l.listen(4)?;
        let port = l.local_port()?;
        let dst = bind_sa.with_port(port);

        let c = Socket::open(domain, SOCK_STREAM, 0)?;
        if let Some(sb) = sndbuf {
            c.set_int_opt(SOL_SOCKET, SO_SNDBUF, sb)?;
        }
        eq("tcp connect", c.connect_raw(dst.as_bytes()), 0)?;
        let (s, _) = l.accept4(0)?;
        Ok((l, c, s))
    }

    fn opts_roundtrip_and_errors() -> R {
        let t4 = Socket::open(AF_INET, SOCK_STREAM, 0)?;
        let t6 = Socket::open(AF_INET6, SOCK_STREAM, 0)?;
        let u4 = Socket::open(AF_INET, SOCK_DGRAM, 0)?;
        let u6 = Socket::open(AF_INET6, SOCK_DGRAM, 0)?;
        let raw6 = Socket::open(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)?;
        let ux = Socket::open(AF_UNIX, SOCK_STREAM, 0)?;

        // Identity / read-only defaults.
        eq("t4 SO_TYPE", t4.get_int_opt(SOL_SOCKET, SO_TYPE)?, SOCK_STREAM as i64)?;
        eq("t4 SO_DOMAIN", t4.get_int_opt(SOL_SOCKET, SO_DOMAIN)?, AF_INET as i64)?;
        eq("t4 SO_PROTOCOL", t4.get_int_opt(SOL_SOCKET, SO_PROTOCOL)?, IPPROTO_TCP as i64)?;
        eq("t4 SO_ACCEPTCONN", t4.get_int_opt(SOL_SOCKET, SO_ACCEPTCONN)?, 0)?;
        eq("t4 SO_ERROR", t4.get_int_opt(SOL_SOCKET, SO_ERROR)?, 0)?;
        eq("u4 SO_PROTOCOL", u4.get_int_opt(SOL_SOCKET, SO_PROTOCOL)?, IPPROTO_UDP as i64)?;
        eq("ux SO_DOMAIN", ux.get_int_opt(SOL_SOCKET, SO_DOMAIN)?, AF_UNIX as i64)?;
        eq("ux SO_PROTOCOL", ux.get_int_opt(SOL_SOCKET, SO_PROTOCOL)?, 0)?;

        // Read-only options refuse writes: len < 4 -> EINVAL before len >= 4 -> ENOPROTOOPT.
        for ro in [SO_TYPE, SO_DOMAIN, SO_PROTOCOL, SO_ACCEPTCONN, SO_ERROR, SO_SNDLOWAT, SO_PEERCRED] {
            eq("ro len=2 EINVAL", t4.set_opt_raw(SOL_SOCKET, ro, &[0u8; 2]), EINVAL)?;
            eq("ro len=4 ENOPROTOOPT", t4.set_int_opt_raw(SOL_SOCKET, ro, 1), ENOPROTOOPT)?;
        }
        eq("unknown len=2 EINVAL", t4.set_opt_raw(SOL_SOCKET, 999, &[0u8; 2]), EINVAL)?;
        eq("unknown len=4 ENOPROTOOPT", t4.set_int_opt_raw(SOL_SOCKET, 999, 1), ENOPROTOOPT)?;

        // getsockopt negative *len -> EINVAL; short *len truncates and stores written len.
        let mut neg_len: i32 = -1;
        let mut val_buf = [0xAAu8; 4];
        eq(
            "getsockopt neg len EINVAL",
            t4.call(
                SYS_GETSOCKOPT,
                [SOL_SOCKET, SO_TYPE, val_buf.as_mut_ptr() as u64, &mut neg_len as *mut i32 as u64, 0],
            ),
            EINVAL,
        )?;
        let (ret, out_len) = t4.get_opt_raw(SOL_SOCKET, SO_RCVBUF, &mut val_buf[..2]);
        eq("getsockopt trunc ret", ret, 0)?;
        eq("getsockopt trunc len", i64::from(out_len), 2)?;
        let expected_le = 131_072i32.to_le_bytes();
        ensure(
            "getsockopt trunc prefix",
            val_buf[..2] == expected_le[..2],
            i64::from(u16::from_le_bytes([val_buf[0], val_buf[1]])),
        )?;
        ensure(
            "getsockopt trunc tail untouched",
            val_buf[2..] == [0xAA, 0xAA],
            i64::from(u16::from_le_bytes([val_buf[2], val_buf[3]])),
        )?;

        // TCP SO_RCVLOWAT before explicit SO_RCVBUF caps at Lumen's default
        // receive buffer >> 1 = 131_072 >> 1 = 65_536 (deviation from Linux v6.12
        // `tcp_set_rcvlowat`, which caps at `tcp_rmem[2] >> 1` = 3 MiB by default
        // and grows `sk_rcvbuf`).
        eq("tcp rcvlowat default 1", t4.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 1)?;
        t4.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, 0)?;
        eq("tcp rcvlowat 0 -> 1", t4.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 1)?;
        t4.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, -5)?;
        eq("tcp rcvlowat neg -> Lumen default cap 65536", t4.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 65_536)?;
        t4.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, 64)?;
        eq("tcp rcvlowat 64", t4.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 64)?;

        // SO_RCVBUF / SO_SNDBUF clamp at 2 * 212_992 = 425_984; SO_*BUFFORCE
        // bypasses rmem_max/wmem_max for CAP_NET_ADMIN (#540).
        eq("tcp default rcvbuf", t4.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 131_072)?;
        eq("tcp default sndbuf", t4.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 131_072)?;
        eq("udp default rcvbuf", u4.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 212_992)?;
        eq("unix default sndbuf", ux.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 212_992)?;

        for sock in [&t4, &u4, &ux] {
            sock.set_int_opt(SOL_SOCKET, SO_RCVBUF, 0)?;
            eq("rcvbuf min clamp", sock.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 2304)?;
            sock.set_int_opt(SOL_SOCKET, SO_RCVBUF, 16_384)?;
            eq("rcvbuf 2N", sock.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 32_768)?;
            sock.set_int_opt(SOL_SOCKET, SO_RCVBUF, 1_000_000)?;
            eq("rcvbuf max clamp 425984", sock.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 425_984)?;
            sock.set_int_opt(SOL_SOCKET, SO_RCVBUFFORCE, 1_000_000)?;
            eq("rcvbufforce above max 2000000", sock.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 2_000_000)?;
            eq(
                "get rcvbufforce ENOPROTOOPT",
                sock.get_opt_raw(SOL_SOCKET, SO_RCVBUFFORCE, &mut [0u8; 4]).0,
                ENOPROTOOPT,
            )?;

            sock.set_int_opt(SOL_SOCKET, SO_SNDBUF, 0)?;
            eq("sndbuf min clamp", sock.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 4608)?;
            sock.set_int_opt(SOL_SOCKET, SO_SNDBUF, 16_384)?;
            eq("sndbuf 2N", sock.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 32_768)?;
            sock.set_int_opt(SOL_SOCKET, SO_SNDBUF, 1_000_000)?;
            eq("sndbuf max clamp 425984", sock.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 425_984)?;
            sock.set_int_opt(SOL_SOCKET, SO_SNDBUFFORCE, 1_000_000)?;
            eq("sndbufforce above max 2000000", sock.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 2_000_000)?;
            eq(
                "get sndbufforce ENOPROTOOPT",
                sock.get_opt_raw(SOL_SOCKET, SO_SNDBUFFORCE, &mut [0u8; 4]).0,
                ENOPROTOOPT,
            )?;
        }

        // TCP SO_RCVLOWAT after SO_RCVBUFFORCE = 1_000_000 (sk_rcvbuf = 2_000_000)
        // caps at 1_000_000, and after SO_RCVBUF = 16_384 (sk_rcvbuf = 32_768) caps at 16_384.
        t4.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, -1)?;
        eq("tcp rcvlowat cap 2000000>>1", t4.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 1_000_000)?;
        t4.set_int_opt(SOL_SOCKET, SO_RCVBUF, 16_384)?;
        t4.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, -1)?;
        eq("tcp rcvlowat cap 32768>>1", t4.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 16_384)?;
        // UDP and AF_UNIX keep i32::MAX for negative SO_RCVLOWAT.
        for sock in [&u4, &ux] {
            eq("non-tcp rcvlowat default 1", sock.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 1)?;
            sock.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, 0)?;
            eq("non-tcp rcvlowat 0 -> 1", sock.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 1)?;
            sock.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, -5)?;
            eq("non-tcp rcvlowat neg -> i32::MAX", sock.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, i64::from(i32::MAX))?;
            sock.set_int_opt(SOL_SOCKET, SO_RCVLOWAT, 64)?;
            eq("non-tcp rcvlowat 64", sock.get_int_opt(SOL_SOCKET, SO_RCVLOWAT)?, 64)?;
        }

        // Common SOL_SOCKET boolean/sndlowat/linger/timeval options across TCP, UDP and AF_UNIX.
        for sock in [&t4, &u4, &ux] {
            for opt in [SO_DEBUG, SO_REUSEADDR, SO_REUSEPORT, SO_KEEPALIVE, SO_BROADCAST, SO_DONTROUTE, SO_OOBINLINE] {
                eq("bool opt default 0", sock.get_int_opt(SOL_SOCKET, opt)?, 0)?;
                sock.set_int_opt(SOL_SOCKET, opt, 42)?;
                eq("bool opt set 1", sock.get_int_opt(SOL_SOCKET, opt)?, 1)?;
                sock.set_int_opt(SOL_SOCKET, opt, 0)?;
                eq("bool opt clear 0", sock.get_int_opt(SOL_SOCKET, opt)?, 0)?;
            }
            eq("sndlowat always 1", sock.get_int_opt(SOL_SOCKET, SO_SNDLOWAT)?, 1)?;

            // SO_LINGER: toggling off preserves previously stored seconds.
            let (onoff, secs) = sock.get_linger()?;
            eq("linger default onoff", i64::from(onoff), 0)?;
            eq("linger default secs", i64::from(secs), 0)?;
            sock.set_linger(1, 5)?;
            let (onoff, secs) = sock.get_linger()?;
            eq("linger (1,5) onoff", i64::from(onoff), 1)?;
            eq("linger (1,5) secs", i64::from(secs), 5)?;
            sock.set_linger(0, 9)?;
            let (onoff, secs) = sock.get_linger()?;
            eq("linger off onoff", i64::from(onoff), 0)?;
            eq("linger off keeps 5", i64::from(secs), 5)?;
            sock.set_linger(1, -1)?;
            let (onoff, secs) = sock.get_linger()?;
            eq("linger neg onoff", i64::from(onoff), 1)?;
            eq("linger neg -> i32::MAX", i64::from(secs), i64::from(i32::MAX))?;
            sock.set_linger(0, 0)?;
            let (onoff, secs) = sock.get_linger()?;
            eq("linger off2 onoff", i64::from(onoff), 0)?;
            eq("linger off keeps i32::MAX", i64::from(secs), i64::from(i32::MAX))?;

            // SO_RCVTIMEO / SO_SNDTIMEO old and new numbers + 1 ms tick quantization.
            let mut tv = [0u8; 16];
            sock.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(0, 1))?;
            eq("rcvtimeo 1us len", sock.get_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &mut tv)? as i64, 16)?;
            let (sec, usec) = parse_timeval(&tv);
            eq("rcvtimeo {0,1} sec", sec, 0)?;
            eq("rcvtimeo {0,1} -> 1000us", usec, 1000)?;
            sock.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(2, 250_000))?;
            eq("rcvtimeo_new len", sock.get_opt(SOL_SOCKET, SO_RCVTIMEO_NEW, &mut tv)? as i64, 16)?;
            let (sec, usec) = parse_timeval(&tv);
            eq("rcvtimeo old->new sec", sec, 2)?;
            eq("rcvtimeo old->new usec", usec, 250_000)?;
            sock.set_opt(SOL_SOCKET, SO_SNDTIMEO_NEW, &timeval_bytes(3, 500_000))?;
            eq("sndtimeo_old len", sock.get_opt(SOL_SOCKET, SO_SNDTIMEO_OLD, &mut tv)? as i64, 16)?;
            let (sec, usec) = parse_timeval(&tv);
            eq("sndtimeo new->old sec", sec, 3)?;
            eq("sndtimeo new->old usec", usec, 500_000)?;
            eq(
                "rcvtimeo bad usec EDOM",
                sock.set_opt_raw(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(0, 1_000_000)),
                EDOM,
            )?;
            sock.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(-1, 0))?;
            eq("rcvtimeo neg readback", sock.get_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &mut tv)? as i64, 16)?;
            let (sec, usec) = parse_timeval(&tv);
            eq("rcvtimeo neg -> sec 0", sec, 0)?;
            eq("rcvtimeo neg -> usec 0", usec, 0)?;
            sock.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(0, 0))?;
            sock.set_opt(SOL_SOCKET, SO_SNDTIMEO_OLD, &timeval_bytes(0, 0))?;
        }

        // TCP-level options.
        t4.set_int_opt(IPPROTO_TCP, TCP_NODELAY, 1)?;
        eq("TCP_NODELAY", t4.get_int_opt(IPPROTO_TCP, TCP_NODELAY)?, 1)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_CORK, 1)?;
        eq("TCP_CORK", t4.get_int_opt(IPPROTO_TCP, TCP_CORK)?, 1)?;
        eq("TCP_MAXSEG 87 EINVAL", t4.set_int_opt_raw(IPPROTO_TCP, TCP_MAXSEG, 87), EINVAL)?;
        eq("TCP_MAXSEG 65536 EINVAL", t4.set_int_opt_raw(IPPROTO_TCP, TCP_MAXSEG, 65_536), EINVAL)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_MAXSEG, 1024)?;
        eq("TCP_MAXSEG 1024", t4.get_int_opt(IPPROTO_TCP, TCP_MAXSEG)?, 1024)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_MAXSEG, 0)?;

        eq("TCP_KEEPIDLE def", t4.get_int_opt(IPPROTO_TCP, TCP_KEEPIDLE)?, 7200)?;
        eq("TCP_KEEPIDLE 0 EINVAL", t4.set_int_opt_raw(IPPROTO_TCP, TCP_KEEPIDLE, 0), EINVAL)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_KEEPIDLE, 120)?;
        eq("TCP_KEEPIDLE 120", t4.get_int_opt(IPPROTO_TCP, TCP_KEEPIDLE)?, 120)?;

        eq("TCP_KEEPINTVL def", t4.get_int_opt(IPPROTO_TCP, TCP_KEEPINTVL)?, 75)?;
        eq("TCP_KEEPINTVL 0 EINVAL", t4.set_int_opt_raw(IPPROTO_TCP, TCP_KEEPINTVL, 0), EINVAL)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_KEEPINTVL, 15)?;
        eq("TCP_KEEPINTVL 15", t4.get_int_opt(IPPROTO_TCP, TCP_KEEPINTVL)?, 15)?;

        eq("TCP_KEEPCNT def", t4.get_int_opt(IPPROTO_TCP, TCP_KEEPCNT)?, 9)?;
        eq("TCP_KEEPCNT 128 EINVAL", t4.set_int_opt_raw(IPPROTO_TCP, TCP_KEEPCNT, 128), EINVAL)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_KEEPCNT, 5)?;
        eq("TCP_KEEPCNT 5", t4.get_int_opt(IPPROTO_TCP, TCP_KEEPCNT)?, 5)?;

        eq("TCP_QUICKACK def 1", t4.get_int_opt(IPPROTO_TCP, TCP_QUICKACK)?, 1)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_QUICKACK, 0)?;
        eq("TCP_QUICKACK 0", t4.get_int_opt(IPPROTO_TCP, TCP_QUICKACK)?, 0)?;

        eq("TCP_USER_TIMEOUT def 0", t4.get_int_opt(IPPROTO_TCP, TCP_USER_TIMEOUT)?, 0)?;
        eq("TCP_USER_TIMEOUT -1 EINVAL", t4.set_int_opt_raw(IPPROTO_TCP, TCP_USER_TIMEOUT, -1), EINVAL)?;
        t4.set_int_opt(IPPROTO_TCP, TCP_USER_TIMEOUT, 5000)?;
        eq("TCP_USER_TIMEOUT 5000", t4.get_int_opt(IPPROTO_TCP, TCP_USER_TIMEOUT)?, 5000)?;

        // IP_TOS (incl. 1-byte rule), IP_TTL, IP_RECVERR, IPV6_UNICAST_HOPS, IPV6_RECVERR, IPV6_V6ONLY.
        t4.set_int_opt(IPPROTO_IP, IP_TOS, 0x28)?;
        let mut tos1 = [0u8; 2];
        let (r_tos, l_tos) = t4.get_opt_raw(IPPROTO_IP, IP_TOS, &mut tos1);
        eq("IP_TOS 1-byte get ret", r_tos, 0)?;
        eq("IP_TOS 1-byte get len", i64::from(l_tos), 1)?;
        eq("IP_TOS 1-byte get val", i64::from(tos1[0]), 0x28)?;

        eq("IP_TTL def 64", t4.get_int_opt(IPPROTO_IP, IP_TTL)?, 64)?;
        eq("IP_TTL 0 EINVAL", t4.set_int_opt_raw(IPPROTO_IP, IP_TTL, 0), EINVAL)?;
        t4.set_int_opt(IPPROTO_IP, IP_TTL, 128)?;
        eq("IP_TTL 128", t4.get_int_opt(IPPROTO_IP, IP_TTL)?, 128)?;
        t4.set_int_opt(IPPROTO_IP, IP_TTL, -1)?;
        eq("IP_TTL -1 -> 64", t4.get_int_opt(IPPROTO_IP, IP_TTL)?, 64)?;

        t4.set_int_opt(IPPROTO_IP, IP_RECVERR, 1)?;
        eq("IP_RECVERR 1", t4.get_int_opt(IPPROTO_IP, IP_RECVERR)?, 1)?;

        eq("IPV6_UNICAST_HOPS def 64", t6.get_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS)?, 64)?;
        t6.set_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0)?;
        eq("IPV6_UNICAST_HOPS 0", t6.get_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS)?, 0)?;
        t6.set_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS, 99)?;
        eq("IPV6_UNICAST_HOPS 99", t6.get_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS)?, 99)?;
        eq("IPV6_UNICAST_HOPS 256 EINVAL", t6.set_int_opt_raw(IPPROTO_IPV6, IPV6_UNICAST_HOPS, 256), EINVAL)?;
        t6.set_int_opt(IPPROTO_IPV6, IPV6_RECVERR, 1)?;
        eq("IPV6_RECVERR 1", t6.get_int_opt(IPPROTO_IPV6, IPV6_RECVERR)?, 1)?;
        eq("IPV6_V6ONLY def 0", t6.get_int_opt(IPPROTO_IPV6, IPV6_V6ONLY)?, 0)?;
        t6.set_int_opt(IPPROTO_IPV6, IPV6_V6ONLY, 1)?;
        eq("IPV6_V6ONLY 1", t6.get_int_opt(IPPROTO_IPV6, IPV6_V6ONLY)?, 1)?;

        // Non-raw AF_INET6 forwards SOL_IP (`ipv6_setsockopt`/`ipv6_getsockopt`),
        // with `IP_TTL` (`inet->uc_ttl`) independent of `IPV6_UNICAST_HOPS` (`np->hop_limit`).
        // Raw AF_INET6 (ICMPv6) refuses SOL_IP with -ENOPROTOOPT.
        for (v6_nonraw, expected_hops) in [(&t6, 99i64), (&u6, 64i64)] {
            eq("v6 IP_TTL 0 EINVAL", v6_nonraw.set_int_opt_raw(IPPROTO_IP, IP_TTL, 0), EINVAL)?;
            v6_nonraw.set_int_opt(IPPROTO_IP, IP_TTL, 42)?;
            eq("v6 IP_TTL 42", v6_nonraw.get_int_opt(IPPROTO_IP, IP_TTL)?, 42)?;
            eq(
                "v6 IP_TTL leaves IPV6_UNICAST_HOPS unchanged",
                v6_nonraw.get_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS)?,
                expected_hops,
            )?;
            v6_nonraw.set_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0)?;
            eq("v6 IPV6_UNICAST_HOPS 0", v6_nonraw.get_int_opt(IPPROTO_IPV6, IPV6_UNICAST_HOPS)?, 0)?;
            eq("v6 IPV6_UNICAST_HOPS leaves IP_TTL at 42", v6_nonraw.get_int_opt(IPPROTO_IP, IP_TTL)?, 42)?;
            v6_nonraw.set_int_opt(IPPROTO_IP, IP_RECVERR, 1)?;
            eq("v6 IP_RECVERR 1", v6_nonraw.get_int_opt(IPPROTO_IP, IP_RECVERR)?, 1)?;
        }
        eq("raw6 IP_TTL ENOPROTOOPT", raw6.set_int_opt_raw(IPPROTO_IP, IP_TTL, 64), ENOPROTOOPT)?;
        eq("raw6 IP_RECVERR ENOPROTOOPT", raw6.set_int_opt_raw(IPPROTO_IP, IP_RECVERR, 1), ENOPROTOOPT)?;
        eq("raw6 IP_TOS ENOPROTOOPT", raw6.set_int_opt_raw(IPPROTO_IP, IP_TOS, 1), ENOPROTOOPT)?;

        // Cross-family and cross-protocol refusals (`SO_PASSCRED` and `SO_PEERCRED`
        // are generic in Linux v6.12 `sk_setsockopt`/`sk_getsockopt`, #540).
        eq("UDP TCP_NODELAY ENOPROTOOPT", u4.set_int_opt_raw(IPPROTO_TCP, TCP_NODELAY, 1), ENOPROTOOPT)?;
        eq("v4 IPV6_V6ONLY ENOPROTOOPT", t4.set_int_opt_raw(IPPROTO_IPV6, IPV6_V6ONLY, 1), ENOPROTOOPT)?;
        eq("inet SO_PASSCRED default 0", t4.get_int_opt(SOL_SOCKET, SO_PASSCRED)?, 0)?;
        t4.set_int_opt(SOL_SOCKET, SO_PASSCRED, 1)?;
        eq("inet SO_PASSCRED 1", t4.get_int_opt(SOL_SOCKET, SO_PASSCRED)?, 1)?;
        t4.set_int_opt(SOL_SOCKET, SO_PASSCRED, 0)?;
        eq("inet SO_PASSCRED 0", t4.get_int_opt(SOL_SOCKET, SO_PASSCRED)?, 0)?;
        let mut peer_cred = [0u8; 12];
        eq("inet SO_PEERCRED len", t4.get_opt(SOL_SOCKET, SO_PEERCRED, &mut peer_cred)? as i64, 12)?;
        eq("inet SO_PEERCRED pid", i64::from(i32::from_le_bytes(peer_cred[0..4].try_into().unwrap())), 0)?;
        eq(
            "inet SO_PEERCRED uid",
            i64::from(u32::from_le_bytes(peer_cred[4..8].try_into().unwrap())),
            i64::from(u32::MAX),
        )?;
        eq(
            "inet SO_PEERCRED gid",
            i64::from(u32::from_le_bytes(peer_cred[8..12].try_into().unwrap())),
            i64::from(u32::MAX),
        )?;
        eq("unix IPPROTO_TCP EOPNOTSUPP", ux.set_int_opt_raw(IPPROTO_TCP, TCP_NODELAY, 1), EOPNOTSUPP)?;
        eq("unix IPPROTO_IP EOPNOTSUPP", ux.get_opt_raw(IPPROTO_IP, IP_TTL, &mut [0u8; 4]).0, EOPNOTSUPP)?;
        Ok(())
    }

    fn reuseport_and_v6only_bind_conflicts() -> R {
        // Two SO_REUSEPORT binds on the same IPv4 port succeed (TCP and UDP);
        // negative control: a third bind without SO_REUSEPORT returns -EADDRINUSE.
        for ty in [SOCK_STREAM, SOCK_DGRAM] {
            let a = Socket::open(AF_INET, ty, 0)?;
            a.set_int_opt(SOL_SOCKET, SO_REUSEPORT, 1)?;
            a.bind_raw(Sa::v4(LOOP4, 0).as_bytes())?;
            let port = a.local_port()?;
            let b = Socket::open(AF_INET, ty, 0)?;
            b.set_int_opt(SOL_SOCKET, SO_REUSEPORT, 1)?;
            b.bind_raw(Sa::v4(LOOP4, port).as_bytes())?;
            let c = Socket::open(AF_INET, ty, 0)?;
            eq(
                "3rd bind without SO_REUSEPORT EADDRINUSE",
                c.call(SYS_BIND, [Sa::v4(LOOP4, port).ptr(), 16, 0, 0, 0]),
                EADDRINUSE,
            )?;
        }

        // IPV6_V6ONLY = 0 (dual-stack): `::` conflicts with `0.0.0.0` on the same port.
        let dual = Socket::open(AF_INET6, SOCK_STREAM, 0)?;
        dual.set_int_opt(IPPROTO_IPV6, IPV6_V6ONLY, 0)?;
        dual.bind_raw(Sa::v6(ANY6, 0).as_bytes())?;
        let p_dual = dual.local_port()?;
        eq("IPV6_V6ONLY after bind EINVAL", dual.set_int_opt_raw(IPPROTO_IPV6, IPV6_V6ONLY, 1), EINVAL)?;
        let v4_conflict = Socket::open(AF_INET, SOCK_STREAM, 0)?;
        eq(
            "dual :: conflicts with 0.0.0.0",
            v4_conflict.call(SYS_BIND, [Sa::v4(ANY4, p_dual).ptr(), 16, 0, 0, 0]),
            EADDRINUSE,
        )?;

        // IPV6_V6ONLY = 1: `::` does NOT conflict with `0.0.0.0` on the same port.
        let v6only = Socket::open(AF_INET6, SOCK_STREAM, 0)?;
        v6only.set_int_opt(IPPROTO_IPV6, IPV6_V6ONLY, 1)?;
        v6only.bind_raw(Sa::v6(ANY6, 0).as_bytes())?;
        let p_only = v6only.local_port()?;
        let v4_ok = Socket::open(AF_INET, SOCK_STREAM, 0)?;
        v4_ok.bind_raw(Sa::v4(ANY4, p_only).as_bytes())?;
        Ok(())
    }

    fn nonblocking_modes_eagain() -> R {
        let mut buf = [0u8; 16];
        // 1. SOCK_NONBLOCK at socket() creation.
        {
            let l = Socket::open(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
            l.bind_raw(Sa::v4(LOOP4, 0).as_bytes())?;
            l.listen(2)?;
            let sa = Sa::unspec();
            let mut len = 16u32;
            eq(
                "SOCK_NONBLOCK accept EAGAIN",
                l.call(SYS_ACCEPT4, [sa.ptr(), &mut len as *mut u32 as u64, 0, 0, 0]),
                EAGAIN,
            )?;
            let port = l.local_port()?;
            let c = Socket::open(AF_INET, SOCK_STREAM, 0)?;
            eq("connect", c.connect_raw(Sa::v4(LOOP4, port).as_bytes()), 0)?;
            let (s, _) = l.accept4(SOCK_NONBLOCK)?;
            eq("SOCK_NONBLOCK recv EAGAIN", s.recvfrom(&mut buf, 0), EAGAIN)?;
            c.set_linger(1, 0)?;
        }

        // 2. fcntl(F_SETFL, O_NONBLOCK).
        {
            let (l, c, s) = tcp_pair_with_bufs(false, None, None)?;
            for sock in [&l, &s] {
                let fl = ok("F_GETFL", sys(SYS_FCNTL, [sock.fd() as u64, F_GETFL, 0, 0, 0, 0]))? as u64;
                eq("F_SETFL O_NONBLOCK", sys(SYS_FCNTL, [sock.fd() as u64, F_SETFL, fl | O_NONBLOCK, 0, 0, 0]), 0)?;
                let fl2 = ok("F_GETFL 2", sys(SYS_FCNTL, [sock.fd() as u64, F_GETFL, 0, 0, 0, 0]))? as u64;
                ensure("O_NONBLOCK visible in F_GETFL", fl2 & O_NONBLOCK != 0, fl2 as i64)?;
            }
            let sa = Sa::unspec();
            let mut len = 16u32;
            eq("fcntl accept EAGAIN", l.call(SYS_ACCEPT4, [sa.ptr(), &mut len as *mut u32 as u64, 0, 0, 0]), EAGAIN)?;
            eq("fcntl recv EAGAIN", s.recvfrom(&mut buf, 0), EAGAIN)?;
            c.set_linger(1, 0)?;
        }

        // 3. ioctl(FIONBIO).
        {
            let (l, c, s) = tcp_pair_with_bufs(false, None, None)?;
            let on: i32 = 1;
            let off: i32 = 0;
            eq("FIONBIO on l", l.call(SYS_IOCTL, [FIONBIO, &on as *const i32 as u64, 0, 0, 0]), 0)?;
            eq("FIONBIO on s", s.call(SYS_IOCTL, [FIONBIO, &on as *const i32 as u64, 0, 0, 0]), 0)?;
            let sa = Sa::unspec();
            let mut len = 16u32;
            eq("FIONBIO accept EAGAIN", l.call(SYS_ACCEPT4, [sa.ptr(), &mut len as *mut u32 as u64, 0, 0, 0]), EAGAIN)?;
            eq("FIONBIO recv EAGAIN", s.recvfrom(&mut buf, 0), EAGAIN)?;
            eq("FIONBIO off s", s.call(SYS_IOCTL, [FIONBIO, &off as *const i32 as u64, 0, 0, 0]), 0)?;
            let fl = ok("F_GETFL after FIONBIO off", sys(SYS_FCNTL, [s.fd() as u64, F_GETFL, 0, 0, 0, 0]))? as u64;
            ensure("O_NONBLOCK cleared by FIONBIO 0", fl & O_NONBLOCK == 0, fl as i64)?;
            c.set_linger(1, 0)?;
        }
        Ok(())
    }

    fn rcvtimeo_eagain_and_connect_sndtimeo_einprogress() -> R {
        const WAIT_MS: u64 = 150;
        const WAIT_US: i64 = (WAIT_MS * 1000) as i64;
        let mut buf = [0u8; 16];

        // TCP SO_RCVTIMEO waits at least its floor and returns -EAGAIN.
        {
            let (_l, c, s) = tcp_pair_with_bufs(false, None, None)?;
            s.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(0, WAIT_US))?;
            let t0 = clock_ns(CLOCK_MONOTONIC)?;
            eq("tcp SO_RCVTIMEO EAGAIN", s.recvfrom(&mut buf, 0), EAGAIN)?;
            let elapsed = clock_ns(CLOCK_MONOTONIC)?.saturating_sub(t0);
            ensure("tcp SO_RCVTIMEO floor", elapsed >= WAIT_MS * NS_PER_MS, elapsed as i64)?;

            // Negative tv_sec is immediate -EAGAIN.
            s.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(-1, 0))?;
            eq("tcp neg SO_RCVTIMEO EAGAIN", s.recvfrom(&mut buf, 0), EAGAIN)?;
            c.set_linger(1, 0)?;
        }

        // UDP SO_RCVTIMEO waits at least its floor and returns -EAGAIN.
        {
            let u = Socket::open(AF_INET, SOCK_DGRAM, 0)?;
            u.bind_raw(Sa::v4(LOOP4, 0).as_bytes())?;
            u.set_opt(SOL_SOCKET, SO_RCVTIMEO_NEW, &timeval_bytes(0, WAIT_US))?;
            let t0 = clock_ns(CLOCK_MONOTONIC)?;
            eq("udp SO_RCVTIMEO EAGAIN", u.recvfrom(&mut buf, 0), EAGAIN)?;
            let elapsed = clock_ns(CLOCK_MONOTONIC)?.saturating_sub(t0);
            ensure("udp SO_RCVTIMEO floor", elapsed >= WAIT_MS * NS_PER_MS, elapsed as i64)?;
        }

        // Blocking connect to 192.0.2.1 over eth0 with short SO_SNDTIMEO returns -EINPROGRESS
        // after at least SO_SNDTIMEO (floor only).
        {
            let c = Socket::open(AF_INET, SOCK_STREAM, 0)?;
            c.set_opt(SOL_SOCKET, SO_SNDTIMEO_OLD, &timeval_bytes(0, WAIT_US))?;
            let t0 = clock_ns(CLOCK_MONOTONIC)?;
            eq("connect 192.0.2.1 EINPROGRESS", c.connect_raw(Sa::v4(TEST_NET_1, 80).as_bytes()), EINPROGRESS)?;
            let elapsed = clock_ns(CLOCK_MONOTONIC)?.saturating_sub(t0);
            ensure("connect SO_SNDTIMEO floor", elapsed >= WAIT_MS * NS_PER_MS, elapsed as i64)?;
            c.set_linger(1, 0)?;
        }
        Ok(())
    }

    fn full_peer_timed_send_eagain() -> R {
        const BUF_CAP: i32 = 4096;
        const WAIT_MS: u64 = 150;
        const HANG_GUARD_SECS: u64 = 60;
        let (l, c, peer) = tcp_pair_with_bufs(false, Some(BUF_CAP), Some(BUF_CAP))?;

        // Listener FIONREAD returns -EINVAL per Linux net/ipv4/tcp.c (`tcp_ioctl`).
        let mut dummy: i32 = 0;
        eq("listener FIONREAD EINVAL", l.call(SYS_IOCTL, [FIONREAD, &mut dummy as *mut i32 as u64, 0, 0, 0]), EINVAL)?;
        // Verify SO_RCVBUF/SO_SNDBUF report doubled values; changing them after connect
        // updates readback without resizing the live transport.
        eq("peer rcvbuf 2*4096", peer.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 8192)?;
        eq("client sndbuf 2*4096", c.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 8192)?;

        // Push non-blocking until BOTH:
        // 1. `FIONREAD` on `peer` confirms its 4096-byte RX buffer is full (window == 0), AND
        // 2. `c` has accepted at least `2 * BUF_CAP` bytes total (4096 in `peer`'s RX buffer
        //    + 4096 in `c`'s own TX buffer after `peer`'s ACKs have arrived at `c`), AND
        // 3. a 1-byte non-blocking send on `c` returns -EAGAIN.
        // No yield ceiling on worker progress: block on `poll(POLLOUT, 10)` between passes
        // and only fail on a 60 s hang guard.
        let chunk = [0x5Au8; 1024];
        let mut total_sent = 0usize;
        let full_target = (BUF_CAP as usize) * 2;
        let deadline = clock_ns(CLOCK_MONOTONIC)?.saturating_add(HANG_GUARD_SECS * NS_PER_SEC);
        loop {
            for _ in 0..64 {
                let r = c.sendto(&chunk, MSG_DONTWAIT | MSG_NOSIGNAL, None);
                if r == EAGAIN {
                    break;
                }
                let n = ok("fill send", r)? as usize;
                ensure("fill send nonzero", n > 0, n as i64)?;
                total_sent += n;
            }
            let last_fionread = peer.fionread()?;
            if last_fionread >= BUF_CAP && total_sent >= full_target {
                let r = c.sendto(&chunk[..1], MSG_DONTWAIT | MSG_NOSIGNAL, None);
                if r == EAGAIN {
                    break;
                }
                total_sent += ok("fill send 1b", r)? as usize;
            }
            if clock_ns(CLOCK_MONOTONIC)? >= deadline {
                if last_fionread < BUF_CAP {
                    return Err(Fail {
                        what: "fill hang guard: peer RX did not fill (fionread)",
                        got: i64::from(last_fionread),
                    });
                }
                return Err(Fail { what: "fill hang guard: TX did not saturate (total_sent)", got: total_sent as i64 });
            }
            let _ = c.poll(POLLOUT, 10);
        }
        eq("peer window closed FIONREAD", i64::from(peer.fionread()?), i64::from(BUF_CAP))?;

        // Now a blocking send with SO_SNDTIMEO must wait at least WAIT_MS and return -EAGAIN.
        c.set_opt(SOL_SOCKET, SO_SNDTIMEO_OLD, &timeval_bytes(0, (WAIT_MS * 1000) as i64))?;
        let t0 = clock_ns(CLOCK_MONOTONIC)?;
        eq("timed send into full peer EAGAIN", c.sendto(&chunk[..1], MSG_NOSIGNAL, None), EAGAIN)?;
        let elapsed = clock_ns(CLOCK_MONOTONIC)?.saturating_sub(t0);
        ensure("timed send SO_SNDTIMEO floor", elapsed >= WAIT_MS * NS_PER_MS, elapsed as i64)?;

        // Changing SO_RCVBUF/SO_SNDBUF after connect/listen is recorded and reported (deviation: buffer unchanged).
        peer.set_int_opt(SOL_SOCKET, SO_RCVBUF, 32_768)?;
        eq("post-connect peer rcvbuf 2*32768", peer.get_int_opt(SOL_SOCKET, SO_RCVBUF)?, 65_536)?;
        c.set_int_opt(SOL_SOCKET, SO_SNDBUF, 32_768)?;
        eq("post-connect client sndbuf 2*32768", c.get_int_opt(SOL_SOCKET, SO_SNDBUF)?, 65_536)?;
        eq("post-connect peer FIONREAD unchanged", i64::from(peer.fionread()?), i64::from(BUF_CAP))?;

        c.set_linger(1, 0)?;
        peer.set_linger(1, 0)?;
        Ok(())
    }

    fn check_name_truncation(sock: &Socket, peer: bool, expected: &[u8]) -> R {
        let nr = if peer { SYS_GETPEERNAME } else { SYS_GETSOCKNAME };
        // Full read.
        let mut full = [0xAAu8; 64];
        let mut len = full.len() as u32;
        eq("full name ret", sock.call(nr, [full.as_mut_ptr() as u64, &mut len as *mut u32 as u64, 0, 0, 0]), 0)?;
        eq("full name len", i64::from(len), expected.len() as i64)?;
        ensure(
            "full name bytes",
            &full[..expected.len()] == expected,
            first_diff_byte(&full[..expected.len()], expected),
        )?;

        // Truncated to 4 bytes: prefix written, tail untouched, full length stored in *addrlen.
        let mut trunc = [0xAAu8; 32];
        let mut tlen = 4u32;
        eq("trunc name ret", sock.call(nr, [trunc.as_mut_ptr() as u64, &mut tlen as *mut u32 as u64, 0, 0, 0]), 0)?;
        eq("trunc stores full len", i64::from(tlen), expected.len() as i64)?;
        ensure("trunc prefix", trunc[..4] == expected[..4], first_diff_byte(&trunc[..4], &expected[..4]))?;
        ensure("trunc tail untouched", trunc[4..].iter().all(|&b| b == 0xAA), first_non_fill(&trunc[4..], 0xAA))?;

        // Zero-length buffer: writes nothing, stores full length in *addrlen.
        let mut zbuf = [0x55u8; 8];
        let mut zlen = 0u32;
        eq("zero name ret", sock.call(nr, [zbuf.as_mut_ptr() as u64, &mut zlen as *mut u32 as u64, 0, 0, 0]), 0)?;
        eq("zero stores full len", i64::from(zlen), expected.len() as i64)?;
        ensure("zero buf untouched", zbuf.iter().all(|&b| b == 0x55), first_non_fill(&zbuf, 0x55))?;

        // Negative *addrlen -> -EINVAL.
        let mut neg: i32 = -1;
        eq(
            "neg addrlen EINVAL",
            sock.call(nr, [zbuf.as_mut_ptr() as u64, &mut neg as *mut i32 as u64, 0, 0, 0]),
            EINVAL,
        )?;
        Ok(())
    }

    fn names_truncation_as_linux() -> R {
        // Unconnected getpeername -> -ENOTCONN across families.
        for (dom, ty) in [(AF_INET, SOCK_STREAM), (AF_INET6, SOCK_DGRAM), (AF_UNIX, SOCK_STREAM)] {
            let s = Socket::open(dom, ty, 0)?;
            let mut buf = [0u8; 32];
            eq("unconnected getpeername ENOTCONN", s.getpeername_raw(&mut buf).0, ENOTCONN)?;
        }

        // IPv4 and IPv6 connected TCP getsockname/getpeername truncation.
        for v6 in [false, true] {
            let (_l, c, s) = tcp_pair_with_bufs(v6, None, None)?;
            let want_len = if v6 { 28 } else { 16 };
            let mut c_local = [0u8; 28];
            let mut s_local = [0u8; 28];
            eq("c local len", c.getsockname(&mut c_local)? as i64, want_len as i64)?;
            eq("s local len", s.getsockname(&mut s_local)? as i64, want_len as i64)?;
            check_name_truncation(&c, false, &c_local[..want_len])?;
            check_name_truncation(&c, true, &s_local[..want_len])?;
            check_name_truncation(&s, true, &c_local[..want_len])?;
            c.set_linger(1, 0)?;
        }

        // AF_UNIX abstract name truncation (length > 4).
        let u_srv = Socket::open(AF_UNIX, SOCK_STREAM, 0)?;
        let mut uaddr = [0u8; 16];
        uaddr[..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
        uaddr[2] = 0; // abstract
        uaddr[3..15].copy_from_slice(b"c5-name-test");
        u_srv.bind_raw(&uaddr[..15])?;
        u_srv.listen(2)?;
        let u_cli = Socket::open(AF_UNIX, SOCK_STREAM, 0)?;
        eq("unix connect", u_cli.connect_raw(&uaddr[..15]), 0)?;
        let (_u_acc, _) = u_srv.accept4(0)?;
        check_name_truncation(&u_srv, false, &uaddr[..15])?;
        check_name_truncation(&u_cli, true, &uaddr[..15])?;
        Ok(())
    }

    fn sendmsg_recvmsg_spans_waitall_and_flags() -> R {
        // 1. UDP multi-span sendmsg (incl. empty span) + multi-span recvmsg + MSG_TRUNC flag.
        {
            let srv = Socket::open(AF_INET, SOCK_DGRAM, 0)?;
            srv.bind_raw(Sa::v4(LOOP4, 0).as_bytes())?;
            let port = srv.local_port()?;
            let dst = Sa::v4(LOOP4, port);
            let cli = Socket::open(AF_INET, SOCK_DGRAM, 0)?;

            let iovs = [Iovec::of(b"hello-"), Iovec::of(b""), Iovec::of(b"scatter-"), Iovec::of(b"gather")];
            let hdr = Msghdr::new(&iovs).with_name(dst.ptr(), dst.len as u32);
            eq("udp sendmsg 4 spans", cli.call(SYS_SENDMSG, [&hdr as *const Msghdr as u64, 0, 0, 0, 0]), 20)?;

            // Receive truncated into 3 spans totaling 10 bytes: returns 10, sets MSG_TRUNC.
            let mut r0 = [0u8; 4];
            let mut r1 = [0u8; 0];
            let mut r2 = [0u8; 6];
            let riovs = [Iovec::of_mut(&mut r0), Iovec::of_mut(&mut r1), Iovec::of_mut(&mut r2)];
            let mut from = [0u8; 28];
            let mut rhdr = Msghdr::new(&riovs).with_name(from.as_mut_ptr() as u64, from.len() as u32);
            eq("udp recvmsg trunc", srv.call(SYS_RECVMSG, [&mut rhdr as *mut Msghdr as u64, 0, 0, 0, 0]), 10)?;
            ensure("udp recvmsg r0", &r0 == b"hell", first_diff_byte(&r0, b"hell"))?;
            ensure("udp recvmsg r2", &r2 == b"o-scat", first_diff_byte(&r2, b"o-scat"))?;
            ensure("udp recvmsg MSG_TRUNC", rhdr.msg_flags & (MSG_TRUNC as u32) != 0, i64::from(rhdr.msg_flags))?;
            eq("udp recvmsg namelen", i64::from(rhdr.msg_namelen), 16)?;

            // Second datagram with MSG_TRUNC input flag returns full length (20) and sets MSG_TRUNC.
            eq("udp sendmsg 2", cli.call(SYS_SENDMSG, [&hdr as *const Msghdr as u64, 0, 0, 0, 0]), 20)?;
            rhdr.msg_namelen = from.len() as u32;
            rhdr.msg_flags = 0;
            eq(
                "udp recvmsg MSG_TRUNC full len",
                srv.call(SYS_RECVMSG, [&mut rhdr as *mut Msghdr as u64, MSG_TRUNC, 0, 0, 0]),
                20,
            )?;
            ensure("udp recvmsg 2 MSG_TRUNC", rhdr.msg_flags & (MSG_TRUNC as u32) != 0, i64::from(rhdr.msg_flags))?;
        }

        // 2. TCP multi-span sendmsg + recvmsg(MSG_WAITALL) across 2 separate sends.
        {
            const PART1: usize = 3000;
            const PART2: usize = 5192;
            const TOTAL: usize = PART1 + PART2;
            const HANG_GUARD_SECS: u64 = 60;
            let (_l, c, s) = tcp_pair_with_bufs(false, None, None)?;
            let mut pipe_fds = [0i32; 2];
            eq("pipe2", sys(SYS_PIPE2, [pipe_fds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
            let (pr, pw) = (OwnedFd::from_raw(pipe_fds[0]), OwnedFd::from_raw(pipe_fds[1]));

            let mut children = Children::new("sendmsg_recvmsg_waitall", None);
            children.spawn("waitall_reader", None, || {
                let mut go = [0u8; 1];
                eq("reader wait pipe", sys(SYS_READ, [pr.fd() as u64, go.as_mut_ptr() as u64, 1, 0, 0, 0]), 1)?;
                let mut b0 = [0u8; 2000];
                let mut b1 = [0u8; 3000];
                let mut b2 = [0u8; 3192];
                let iovs = [Iovec::of_mut(&mut b0), Iovec::of_mut(&mut b1), Iovec::of_mut(&mut b2)];
                let mut hdr = Msghdr::new(&iovs);
                hdr.msg_flags = 0xDEAD;
                let n = s.call(SYS_RECVMSG, [&mut hdr as *mut Msghdr as u64, MSG_WAITALL, 0, 0, 0]);
                eq("tcp recvmsg MSG_WAITALL total", n, TOTAL as i64)?;
                eq("tcp recvmsg msg_flags 0", i64::from(hdr.msg_flags), 0)?;
                for (i, &byte) in b0.iter().chain(b1.iter()).chain(b2.iter()).enumerate() {
                    if byte != ((i * 13 + 5) & 0xff) as u8 {
                        return Err(Fail { what: "waitall payload mismatch", got: i as i64 });
                    }
                }
                Ok(())
            })?;

            let mut full_data = [0u8; TOTAL];
            for (i, slot) in full_data.iter_mut().enumerate() {
                *slot = ((i * 13 + 5) & 0xff) as u8;
            }
            // Send part 1 and confirm all of it arrived in `s`'s RX buffer, then release child.
            send_all(&c, &full_data[..PART1])?;
            eq("waitall part1 POLLIN", s.poll(POLLIN, -1).0, 1)?;
            let deadline1 = clock_ns(CLOCK_MONOTONIC)?.saturating_add(HANG_GUARD_SECS * NS_PER_SEC);
            let mut seen;
            loop {
                seen = s.fionread()?;
                if seen >= PART1 as i32 {
                    break;
                }
                if clock_ns(CLOCK_MONOTONIC)? >= deadline1 {
                    return Err(Fail { what: "waitall part1 FIONREAD hang guard", got: i64::from(seen) });
                }
                sleep_ms(5)?;
            }
            eq("release waitall reader", sys(SYS_WRITE, [pw.fd() as u64, b"g".as_ptr() as u64, 1, 0, 0, 0]), 1)?;
            // Wait until the child consumes part 1 (`FIONREAD == 0`): proves it entered
            // `recvmsg(MSG_WAITALL)`, drained part 1, and is now waiting for part 2.
            let deadline2 = clock_ns(CLOCK_MONOTONIC)?.saturating_add(HANG_GUARD_SECS * NS_PER_SEC);
            loop {
                seen = s.fionread()?;
                if seen == 0 {
                    break;
                }
                if clock_ns(CLOCK_MONOTONIC)? >= deadline2 {
                    return Err(Fail { what: "waitall reader drain hang guard (fionread)", got: i64::from(seen) });
                }
                sleep_ms(5)?;
            }
            // Send part 2 via multi-span sendmsg.
            let mut off = 0usize;
            while off < PART2 {
                let n = if off < 2000 {
                    let spans =
                        [Iovec::of(&full_data[PART1 + off..PART1 + 2000]), Iovec::of(&full_data[PART1 + 2000..])];
                    let hdr = Msghdr::new(&spans);
                    ok("tcp sendmsg part2", c.call(SYS_SENDMSG, [&hdr as *const Msghdr as u64, MSG_NOSIGNAL, 0, 0, 0]))?
                        as usize
                } else {
                    let span = [Iovec::of(&full_data[PART1 + off..])];
                    let hdr = Msghdr::new(&span);
                    ok("tcp sendmsg tail", c.call(SYS_SENDMSG, [&hdr as *const Msghdr as u64, MSG_NOSIGNAL, 0, 0, 0]))?
                        as usize
                };
                off += n;
            }
            children.finish(Ok(()))?;
            c.set_linger(1, 0)?;
        }

        // 3. AF_UNIX recvmsg MSG_CTRUNC + MSG_CMSG_CLOEXEC in msg_flags.
        {
            let mut sv = [0i32; 2];
            eq("socketpair", sys(SYS_SOCKETPAIR, [AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr() as u64, 0, 0]), 0)?;
            let (ua, ub) = (Socket::from_raw(sv[0]), Socket::from_raw(sv[1]));
            let mut pfds = [0i32; 2];
            eq("pipe2 cmsg", sys(SYS_PIPE2, [pfds.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
            let (pr, pw) = (OwnedFd::from_raw(pfds[0]), OwnedFd::from_raw(pfds[1]));

            let mut cmsg = [0u8; 24];
            cmsg[0..8].copy_from_slice(&20u64.to_le_bytes()); // cmsg_len = 16 + 4
            cmsg[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
            cmsg[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
            cmsg[16..20].copy_from_slice(&pr.fd().to_le_bytes());
            let siov = [Iovec::of(b"r")];
            let shdr = Msghdr::new(&siov).with_control(cmsg.as_ptr() as u64, 24);

            // Short control buffer (8 bytes) -> MSG_CTRUNC | MSG_CMSG_CLOEXEC, controllen = 0.
            eq("unix sendmsg 1", ua.call(SYS_SENDMSG, [&shdr as *const Msghdr as u64, 0, 0, 0, 0]), 1)?;
            let mut rbyte = [0u8; 1];
            let riov = [Iovec::of_mut(&mut rbyte)];
            let mut small_ctl = [0u8; 8];
            let mut rhdr = Msghdr::new(&riov).with_control(small_ctl.as_mut_ptr() as u64, 8);
            eq(
                "unix recvmsg ctrunc",
                ub.call(SYS_RECVMSG, [&mut rhdr as *mut Msghdr as u64, MSG_CMSG_CLOEXEC, 0, 0, 0]),
                1,
            )?;
            eq("unix ctrunc controllen 0", rhdr.msg_controllen as i64, 0)?;
            eq("unix ctrunc msg_flags", i64::from(rhdr.msg_flags), (MSG_CTRUNC | MSG_CMSG_CLOEXEC) as i64)?;

            // Full control buffer (24 bytes) -> MSG_CMSG_CLOEXEC only, received fd has FD_CLOEXEC.
            eq("unix sendmsg 2", ua.call(SYS_SENDMSG, [&shdr as *const Msghdr as u64, 0, 0, 0, 0]), 1)?;
            let mut full_ctl = [0u8; 24];
            rhdr.msg_control = full_ctl.as_mut_ptr() as u64;
            rhdr.msg_controllen = 24;
            rhdr.msg_flags = 0;
            eq(
                "unix recvmsg cloexec",
                ub.call(SYS_RECVMSG, [&mut rhdr as *mut Msghdr as u64, MSG_CMSG_CLOEXEC, 0, 0, 0]),
                1,
            )?;
            eq("unix cloexec msg_flags", i64::from(rhdr.msg_flags), MSG_CMSG_CLOEXEC as i64)?;
            ensure("unix cloexec controllen >= 20", rhdr.msg_controllen >= 20, rhdr.msg_controllen as i64)?;
            let rfd = OwnedFd::from_raw(i32::from_le_bytes(full_ctl[16..20].try_into().unwrap()));
            let fd_flags = ok("F_GETFD", sys(SYS_FCNTL, [rfd.fd() as u64, F_GETFD, 0, 0, 0, 0]))? as u64;
            ensure("received fd has FD_CLOEXEC", fd_flags & FD_CLOEXEC != 0, fd_flags as i64)?;
            drop(pw);
            drop(pr);
            drop(rfd);
        }
        Ok(())
    }

    /// Rebind over TIME-WAIT with `SO_REUSEADDR`: prints
    /// `timewait-ready: port=<P>` once the active-closed child has finished
    /// its FIN handshake, waits for the scenario to confirm `P` appears in
    /// the kernel shell's `net` TIME-WAIT list and type `go\n`, confirms a
    /// negative-control bind without `SO_REUSEADDR` returns `-EADDRINUSE`,
    /// then rebinds `P` with `SO_REUSEADDR = 1`.
    pub fn timewait_rebind_with_reuseaddr() -> R {
        let l = Socket::open(AF_INET, SOCK_STREAM, 0)?;
        l.set_int_opt(SOL_SOCKET, SO_REUSEADDR, 1)?;
        l.bind_raw(Sa::v4(LOOP4, 0).as_bytes())?;
        l.listen(2)?;
        let port = l.local_port()?;
        let dst = Sa::v4(LOOP4, port);

        let c = Socket::open(AF_INET, SOCK_STREAM, 0)?;
        eq("tw connect", c.connect_raw(dst.as_bytes()), 0)?;
        let (s, _) = l.accept4(0)?;
        // Drop listener before active close on accepted child `s`.
        drop(l);
        // Exchange one byte so the connection is cleanly established with 0 unread bytes.
        send_all(&c, b"x")?;
        let mut one = [0u8; 1];
        recv_exact(&s, &mut one)?;
        eq("tw byte", i64::from(one[0]), i64::from(b'x'))?;

        // Active close on `s` (port `port`): sends FIN -> client sees EOF -> client closes -> `s` enters TIME-WAIT.
        drop(s);
        eq("tw client sees EOF", c.recvfrom(&mut one, 0), 0)?;
        drop(c);

        say!("timewait-ready: port={port}");
        read_go("read go")?;

        // Negative control: while `port` is in TIME-WAIT, rebind without SO_REUSEADDR fails.
        let l_no = Socket::open(AF_INET, SOCK_STREAM, 0)?;
        eq(
            "timewait rebind without SO_REUSEADDR EADDRINUSE",
            l_no.call(SYS_BIND, [Sa::v4(LOOP4, port).ptr(), 16, 0, 0, 0]),
            EADDRINUSE,
        )?;
        drop(l_no);

        let l2 = Socket::open(AF_INET, SOCK_STREAM, 0)?;
        l2.set_int_opt(SOL_SOCKET, SO_REUSEADDR, 1)?;
        l2.bind_raw(Sa::v4(LOOP4, port).as_bytes())?;
        l2.listen(1)?;
        Ok(())
    }

    /// Busy-host signal checks:
    /// 1. 1-hour `SO_RCVTIMEO` + `SA_RESTART` handler: once `ps` confirms the
    ///    reader is `blocked`, `SIGUSR1` returns `-EINTR` (never restarted).
    /// 2. Untimed wait (`SO_RCVTIMEO = {0, 0}`) + `SA_RESTART` handler: once
    ///    `ps` confirms `blocked`, `SIGUSR1` runs the handler (confirmed by a
    ///    pipe byte from `on_sigusr1` before printing `opts-sig2-sent`) and
    ///    restarts the wait (confirmed `blocked` again via `ps`), then data
    ///    completes it.
    pub fn signal_eintr_timed_and_restart_untimed() -> R {
        install_handler(SIGUSR1, on_sigusr1, SA_RESTART)?;
        let (_l, c, s) = tcp_pair_with_bufs(false, None, None)?;

        // Phase 1: 1-hour SO_RCVTIMEO -> -EINTR even with SA_RESTART.
        s.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(3600, 0))?;
        let mut p1 = [0i32; 2];
        eq("pipe2 p1", sys(SYS_PIPE2, [p1.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
        let (p1r, p1w) = (OwnedFd::from_raw(p1[0]), OwnedFd::from_raw(p1[1]));
        SIG_COUNT.store(0, Ordering::SeqCst);
        SIG_ACK_FD.store(-1, Ordering::Release);
        let pid1 = ok("fork sig1", sys(SYS_FORK, [0; 6]))?;
        if pid1 == 0 {
            drop(p1r);
            let mut buf = [0u8; 16];
            let ret = s.recvfrom(&mut buf, 0);
            let cnt = SIG_COUNT.load(Ordering::SeqCst) as i64;
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&ret.to_le_bytes());
            out[8..16].copy_from_slice(&cnt.to_le_bytes());
            let _ = sys(SYS_WRITE, [p1w.fd() as u64, out.as_ptr() as u64, 16, 0, 0, 0]);
            exit_group(0);
        }
        drop(p1w);
        say!("opts-sig1: pid={pid1} ready");
        read_go("read go1")?;
        eq("kill pid1 SIGUSR1", sys(SYS_KILL, [pid1 as u64, SIGUSR1, 0, 0, 0, 0]), 0)?;
        let mut res1 = [0u8; 16];
        eq("read res1", sys(SYS_READ, [p1r.fd() as u64, res1.as_mut_ptr() as u64, 16, 0, 0, 0]), 16)?;
        wait_child(pid1)?;
        let ret1 = i64::from_le_bytes(res1[..8].try_into().unwrap());
        let cnt1 = i64::from_le_bytes(res1[8..16].try_into().unwrap());
        eq("timed wait signal -> EINTR", ret1, EINTR)?;
        eq("timed wait handler count", cnt1, 1)?;

        // Phase 2: untimed wait + SA_RESTART -> handler writes ack byte, then
        // restarts wait and completes once data arrives.
        s.set_opt(SOL_SOCKET, SO_RCVTIMEO_OLD, &timeval_bytes(0, 0))?;
        let mut p2 = [0i32; 2];
        eq("pipe2 p2", sys(SYS_PIPE2, [p2.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
        let (p2r, p2w) = (OwnedFd::from_raw(p2[0]), OwnedFd::from_raw(p2[1]));
        let mut ack = [0i32; 2];
        eq("pipe2 ack", sys(SYS_PIPE2, [ack.as_mut_ptr() as u64, 0, 0, 0, 0, 0]), 0)?;
        let (ack_r, ack_w) = (OwnedFd::from_raw(ack[0]), OwnedFd::from_raw(ack[1]));
        SIG_COUNT.store(0, Ordering::SeqCst);
        let pid2 = ok("fork sig2", sys(SYS_FORK, [0; 6]))?;
        if pid2 == 0 {
            drop(p2r);
            drop(ack_r);
            SIG_ACK_FD.store(ack_w.fd(), Ordering::Release);
            let mut buf = [0u8; 16];
            let ret = s.recvfrom(&mut buf, 0);
            SIG_ACK_FD.store(-1, Ordering::Release);
            let cnt = SIG_COUNT.load(Ordering::SeqCst) as i64;
            let mut out = [0u8; 32];
            out[..8].copy_from_slice(&ret.to_le_bytes());
            out[8..16].copy_from_slice(&cnt.to_le_bytes());
            out[16..32].copy_from_slice(&buf);
            let _ = sys(SYS_WRITE, [p2w.fd() as u64, out.as_ptr() as u64, 32, 0, 0, 0]);
            exit_group(0);
        }
        drop(p2w);
        drop(ack_w);
        say!("opts-sig2: pid={pid2} ready");
        read_go("read go2")?;
        eq("kill pid2 SIGUSR1", sys(SYS_KILL, [pid2 as u64, SIGUSR1, 0, 0, 0, 0]), 0)?;
        // Confirm `on_sigusr1` ran in `pid2` before telling the scenario to
        // check `ps` for the restarted blocked wait.
        let mut ack_byte = [0u8; 1];
        loop {
            let n = sys(SYS_READ, [ack_r.fd() as u64, ack_byte.as_mut_ptr() as u64, 1, 0, 0, 0]);
            if n == EINTR {
                continue;
            }
            eq("read sigusr1 ack", n, 1)?;
            break;
        }
        say!("opts-sig2-sent: pid={pid2}");
        read_go("read go3")?;
        send_all(&c, b"restarted")?;
        let mut res2 = [0u8; 32];
        eq("read res2", sys(SYS_READ, [p2r.fd() as u64, res2.as_mut_ptr() as u64, 32, 0, 0, 0]), 32)?;
        wait_child(pid2)?;
        let ret2 = i64::from_le_bytes(res2[..8].try_into().unwrap());
        let cnt2 = i64::from_le_bytes(res2[8..16].try_into().unwrap());
        eq("restarted recv len", ret2, 9)?;
        eq("restarted handler count", cnt2, 1)?;
        ensure("restarted recv bytes", &res2[16..25] == b"restarted", first_diff_byte(&res2[16..25], b"restarted"))?;

        let _ = restore_default(SIGUSR1);
        c.set_linger(1, 0)?;
        Ok(())
    }
}
