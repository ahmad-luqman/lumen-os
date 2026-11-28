"""M9 networking, socket, AF_UNIX, ICMP and epoll/socket stress scenarios (#471)."""

import re

from lumen_harness import tap
from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.gui import confirmed_keys, poll, type_confirmed
from lumen_harness.klog import unexpected_warnings, without_stamp
from lumen_harness.netfix import NetFixture
from lumen_harness.qemu import EXIT_SUCCESS, SERVICE_ADDRESS, Devices, require_user_network
from lumen_harness.rootfs import copy_rootfs, debugfs, debugfs_names, e2fsck_check
from lumen_harness.screen import expect_screen, read_screen
from lumen_harness.shell import PROMPT, run

SHELLS = r"INFO  shell: shells? on serial.*; type 'help'\n"
M9_UNIX = "/usr/local/bin/m9_unix"
ATTEMPTS = 40


def test_virtio_net_frames(boot):
    require_user_network()
    m = boot("qemutest", devices=Devices(net=True, rng=True))
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    # QEMU's configured MAC is the independent control for config-space reads.
    mac = m.qmp().command("qom-get", path="/machine/peripheral/lumen-nic", property="mac")
    state = run(m, "net")
    assert f"net: mac {mac}, link up (Up), mtu 1500\n" in state
    assert "127.0.0.1/8" in state and "::1/128" in state, state
    limit = re.search(r"INFO  net: lo .*; memory limit (\d+)\n", m.output)
    assert limit, m.output
    assert (
        f"net: open sockets 0, transport slots 0, refill failures 0, socket memory 0/{limit[1]}\n"
        in state
    ), state
    counts = re.compile(
        r"net: rx (\d+), tx (\d+), rx_drops (\d+), tx_drops (\d+), "
        r"tx_free (\d+)/16, reclaimed (\d+), irqs (\d+)"
    )
    # More than the RX ring capacity: a missing repost must exhaust it.
    for _ in range(17):
        out = run(m, "net selftest", timeout=60)
        # This is slirp's MAC, not ours: an echoed request cannot be a success.
        assert out == "net selftest: ARP reply 10.0.2.2 is 52:55:0a:00:02:02\n", out

    # Wait for an observed effect, never assert a completion-time ceiling.
    def reclaimed_all(out):
        found = counts.search(out)
        assert found, out
        rx, tx, rx_drops, tx_drops, free, reclaimed, irqs = map(int, found.groups())
        assert rx >= 17 and tx >= 17 and rx_drops == tx_drops == 0, out
        if free == 16:
            assert reclaimed == tx and irqs > 0, out
            return True
        return False

    out, done = poll(m, lambda: run(m, "net"), reclaimed_all, timeout=30)
    assert done, f"TX buffers never returned: {out}"
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_net_without_entropy_keeps_raw_diagnostics(boot):
    require_user_network()
    m = boot("qemutest", devices=Devices(net=True))
    m.expect(
        r"INFO  net: stack waiting for entropy: no randomness source has answered \(no RDRAND, and no virtio-rng device bound.*\n",
        60,
    )
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    state = run(m, "net")
    assert "net: stack failed\n" in state, state
    assert (
        "INFO  net: stack disabled: no entropy source can answer later; raw diagnostics retained"
        in m.output
    )
    assert "link up (Up), mtu 1500" in state
    assert "127.0.0.1/8" not in state and "::1/128" not in state, state
    assert (
        run(m, "net selftest", timeout=60)
        == "net selftest: ARP reply 10.0.2.2 is 52:55:0a:00:02:02\n"
    )
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_dhcp_dns_and_loopback(boot, artifacts, tmp_path):
    require_user_network()

    # Boot 1: default DHCPv4 lease from slirp, net command output, and /etc/hosts via musl.
    with NetFixture(artifacts=artifacts) as net:
        disk = net.prepare_image(tmp_path)
        m = boot("qemutest", devices=Devices(blk_image=disk, services=net.services, rng=True))
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        # Under NetFixture's restrict=on, libslirp (src/bootp.c) omits DHCP options
        # 3 (router) and 6 (DNS) while still leasing 10.0.2.15/24 from server 10.0.2.2.
        dhcp_line = "INFO  net: eth0 dhcp 10.0.2.15/24 router none dns none\n"
        if dhcp_line not in m.output:
            m.expect(re.escape(dhcp_line), 60)
        state = run(m, "net")
        assert "net: lo 127.0.0.1/8 ::1/128\n" in state, state
        lease_line = "net: eth0 dhcp 10.0.2.15/24 router none dns none server 10.0.2.2\n"
        assert lease_line in state, state
        hosts_out = run(m, "linux /usr/bin/getent hosts echo.lumen.test", timeout=60)
        assert f"{SERVICE_ADDRESS} " in hosts_out and "echo.lumen.test" in hosts_out, hosts_out
        assert "linux: /usr/bin/getent exit=0 " in hosts_out, hosts_out
        _tcp_over_eth0_and_loopback(m, net)  # C4 (#481)
        assert unexpected_warnings(m.output) == [], m.output
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
        m.close()

    # Boot 2: static IPv4 address and gateway; no DHCP log line.
    m = boot(
        "qemutest",
        cmdline="lumen.net=10.0.2.20/24,gw=10.0.2.2",
        devices=Devices(net=True, rng=True),
    )
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    state = run(m, "net")
    assert "net: lo 127.0.0.1/8 ::1/128\n" in state, state
    assert "net: eth0 static 10.0.2.20/24 router 10.0.2.2 dns none\n" in state, state
    assert (
        run(m, "net selftest", timeout=60)
        == "net selftest: ARP reply 10.0.2.2 is 52:55:0a:00:02:02\n"
    )
    assert "INFO  net: eth0 static 10.0.2.20/24 router 10.0.2.2 dns none\n" in m.output, m.output
    assert "eth0 dhcp" not in m.output, m.output
    assert unexpected_warnings(m.output) == [], m.output
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS

    # Boot 3: lumen.net=off leaves eth0 down while lo stays up.
    m = boot("qemutest", cmdline="lumen.net=off", devices=Devices(net=True, rng=True))
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    state = run(m, "net")
    assert "net: lo 127.0.0.1/8 ::1/128\n" in state, state
    assert "net: eth0 down (off)\n" in state, state
    assert "INFO  net: eth0 off\n" in m.output, m.output
    assert "eth0 dhcp" not in m.output, m.output
    assert unexpected_warnings(m.output) == [], m.output
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS

    # Boot 4: lumen.net=off ktest proves loopback carries IPv4/IPv6 TCP with eth0 down.
    lo_ktest = boot(
        "ktest",
        cmdline=(
            "lumen.net=off "
            "lumen.ktest=lumen_kernel::net::stack::loopback_tcp_echo_through_the_net_thread"
        ),
        devices=Devices(net=True, rng=True),
    )
    assert lo_ktest.wait_exit(120) == EXIT_SUCCESS
    report = tap.parse(lo_ktest.output)
    assert report.complete and report.all_passed and len(report.cases) == 1, report.summary()
    assert "INFO  net: eth0 off\n" in lo_ktest.output, lo_ktest.output
    assert "eth0 dhcp" not in lo_ktest.output, lo_ktest.output

    # Boot 5: invalid lumen.net= value is refused with one warning and falls back to DHCP.
    m = boot("qemutest", cmdline="lumen.net=10.0.2.20", devices=Devices(net=True, rng=True))
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    dhcp_line = "INFO  net: eth0 dhcp 10.0.2.15/24 router none dns none\n"
    if dhcp_line not in m.output:
        m.expect(re.escape(dhcp_line), 60)
    state = run(m, "net")
    lease_line = "net: eth0 dhcp 10.0.2.15/24 router none dns none server 10.0.2.2\n"
    assert lease_line in state, state
    expected_warn = (
        "WARN  net: lumen.net=10.0.2.20: "
        "missing /prefix (expected off, dhcp, or <addr>/<prefix>[,gw=<addr>][,dns=<addr>]), "
        "ignored; using dhcp"
    )
    warns = [without_stamp(line) for line in unexpected_warnings(m.output)]
    assert warns == [expected_warn], warns
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_af_unix_and_scm_rights(boot, tmp_path):
    """M9 C1 (#478) ring-3 check of `AF_UNIX` stream, datagram and seqpacket
    over `socketpair`, path (`/tmp` and ext4 root) and abstract names,
    autobind, `unlink` while bound, `SO_PEERCRED`, stale-node `ECONNREFUSED`,
    shutdown/EOF/`SIGPIPE`, `FIONREAD`, a `ps`-confirmed blocked `connect`
    woken by `accept`, and `e2fsck -fn` on the ext4 image afterwards.
    (C2 appends `SCM_RIGHTS` and `SCM_CREDENTIALS` checks here.)"""
    disk = copy_rootfs(tmp_path)
    m = boot("qemutest", devices=Devices(blk_image=disk, rng=True))
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    start = len(m.output)

    # C1 checks: socketpair, path (/tmp + ext4), abstract/autobind, unlink while
    # bound, shutdown/EOF/SIGPIPE, FIONREAD, SO_PEERCRED across fork.
    m.send_line(f"linux {M9_UNIX} c1")
    for check in (
        "socketpair_stream_dgram_seqpacket",
        "path_tmp_ext4_and_stale",
        "abstract_and_autobind",
        "unlink_while_bound",
        "shutdown_eof_dgram_errors_and_fork_peercred",
        "zero_length_reset_and_explicit_destination",
        "unconnected_stream_shutdown_has_no_sigpipe",
        "pre_connect_shutdown_and_dgram_send_order",
        "dgram_reset_on_send_and_late_peer_bind",
        "connected_recv_source_address",
    ):
        match = m.expect(re.compile(rf"^(ok|FAIL) {check}[^\r\n]*\r?\n", re.MULTILINE), 60)
        assert match.group(1) == "ok", f"{match.group(0).strip()}\n{m.output[start:]}"
    m.expect(rf"linux: {re.escape(M9_UNIX)} exit=0 leaked_frames=-?\d+\n", 30)
    m.expect(PROMPT, 10)

    # C1 busy-host check: confirm blocked `connect` is in state `blocked` via
    # serial `ps` before releasing `accept` on VT2.
    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {M9_UNIX} c1-blocked\n")
    ready = expect_screen(
        m, r"^(?:unix-blocked: pid=(\d+) ready|(FAIL blocked_connect_wakes_on_accept[^\n]*))$", 60
    )
    assert ready.group(1), ready.group(2)
    pid = int(ready.group(1))
    for _ in range(ATTEMPTS):
        ps_out = run(m, "ps")
        if re.search(rf"^\s*{pid}\s+\d+\s+{pid}\s+blocked\s", ps_out, re.MULTILINE):
            break
    else:
        raise AssertionError(f"blocked connect child {pid} never blocked: {ps_out}")
    state = run(m, "net")
    memory = re.search(r"socket memory (\d+)/(\d+)", state)
    assert memory and 0 < int(memory[1]) <= int(memory[2]), state
    type_confirmed(m, "go\n")
    res = expect_screen(m, r"^(ok|FAIL) blocked_connect_wakes_on_accept[^\n]*$", 60)
    assert res.group(1) == "ok", res.group(0)
    screen = read_screen(m).text
    assert "FAIL" not in screen, screen
    expect_screen(m, rf"linux: {re.escape(M9_UNIX)} exit=0", 30)

    assert CRASH_BEGIN not in m.output[start:]
    run(m, "sync")
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS

    # Verify the ext4 image is e2fsck-clean and the kept socket inode is a clean
    # special inode (Type: socket, no EXTENTS flag, 0 blocks).
    e2fsck_check(disk)
    names = debugfs_names(disk, "/")
    assert "m9-unix-ext4-keep.sock" in names, names
    assert "m9-unix-ext4-del.sock" not in names, names
    stat = debugfs(disk, "stat /m9-unix-ext4-keep.sock")
    assert "Type: socket" in stat, stat
    flags = re.search(r"Flags:\s+(0x[0-9a-fA-F]+)", stat)
    assert flags and int(flags[1], 16) & 0x80000 == 0, stat
    assert "Blockcount: 0" in stat, stat


def test_af_unix_without_network_stack(boot, tmp_path):
    """AF_UNIX shares the memory cap even when inet cannot start without entropy."""
    disk = copy_rootfs(tmp_path)
    m = boot("qemutest", devices=Devices(blk_image=disk))
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    state = run(m, "net")
    assert "net: stack failed\n" in state, state
    assert re.search(r"socket memory 0/[1-9]\d*", state), state
    out = run(
        m,
        f"linux {M9_UNIX} c1",
        timeout=120,
        allow=r"WARN  exec: AT_RANDOM: no seeded RNG; using TSC/time fallback$",
    )
    assert "FAIL" not in out, out
    assert "ok dgram_reset_on_send_and_late_peer_bind" in out, out
    assert "ok connected_recv_source_address" in out, out
    assert re.search(rf"linux: {re.escape(M9_UNIX)} exit=0 leaked_frames=-?\d+", out), out
    state = run(m, "net")
    assert re.search(r"socket memory 0/[1-9]\d*", state), state
    run(m, "sync")
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_ping_over_loopback(boot, tmp_path, artifacts):
    """Raw busybox ping and ping sockets on both loopback families (#483)."""
    from lumen_harness.netfix import NetFixture
    from lumen_harness.rootfs import copy_rootfs, e2fsck_check, run_busybox

    disk = copy_rootfs(tmp_path)
    with NetFixture(artifacts=artifacts) as net:
        m = boot(
            "qemutest", devices=Devices(blk_image=disk, net=True, rng=True, services=net.services)
        )
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        for destination in ("127.0.0.1", "::1"):
            done = run_busybox(m, f"ping -c 3 {destination}")
            assert done.status == 0, done.raw
            assert "3 packets transmitted, 3 packets received" in done.output, done.raw
        out = run(m, "linux /usr/local/bin/m9_net icmp", timeout=120)
        for check in (
            "ping_ipv4_identifiers_and_replies",
            "ping_ipv6_identifiers_and_replies",
            "raw_ipv4_headers_requests_and_replies",
            "raw_ipv6_requests_and_replies",
            "icmpv6_options_and_partial_filter",
            "icmp_errors_peek_truncation_and_disconnect",
        ):
            assert f"ok {check}\n" in out, out
        assert "linux: /usr/local/bin/m9_net exit=0 " in out, out
        assert "FAIL " not in out, out
        run(m, "sync")
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)


# C4 (#481): TCP over IPv4 and IPv6, through tools/linux-m9's m9_net.
M9_NET = "/usr/local/bin/m9_net"
TCP_LOOPBACK_CHECKS = (
    "tcp_echo_ipv4_and_ipv6_loopback",
    "tcp_wildcard_listeners",
    "tcp_dual_stack_names_ipv4_peer_v4_mapped",
    "tcp_listen_7_queues_8_simultaneous_clients",
    "tcp_closed_port_refuses",
    "tcp_nonblocking_connect_states",
    "tcp_poll_masks_through_a_connection",
    "tcp_linger_zero_and_unread_close_reset_the_peer",
    "tcp_af_unspec_disconnect_then_reconnect",
    "tcp_shut_wr_and_shut_rd",
    "tcp_epipe_with_sigpipe_unless_msg_nosignal",
)
TCP_ECHO_RECORD = re.compile(r"service=echo connection=\d+ echo bytes=1048576 status=EOF")


def _m9_net(m, args, checks, timeout=240):
    """Run `m9_net <args>`; each named check must print `ok`, and it exits 0."""
    start = len(m.output)
    m.send_line(f"linux {M9_NET} {args}")
    for check in checks:
        found = m.expect(re.compile(rf"^(ok|FAIL) {check}[^\r\n]*\r?\n", re.MULTILINE), timeout)
        assert found.group(1) == "ok", f"{found.group(0).strip()}\n{m.output[start:]}"
    m.expect(rf"linux: {re.escape(M9_NET)} exit=0 leaked_frames=-?\d+\n", 60)
    m.expect(PROMPT, 10)


def _tcp_over_eth0_and_loopback(m, net):
    """The fixture's echo service by name over eth0 (1 MiB, then EOF after
    our FIN, which the service records), and 1 MiB echoed over 127.0.0.1
    and ::1 with the NIC present."""
    dhcp_line = "INFO  net: eth0 dhcp 10.0.2.15/24 router none dns none\n"
    if dhcp_line not in m.output:
        m.expect(re.escape(dhcp_line), 60)
    _m9_net(m, "tcp-echo echo.lumen.test 7", ("tcp_echo_remote",))
    records = net.services_log.read_text()
    assert TCP_ECHO_RECORD.search(records), records
    _m9_net(m, "tcp-echo-lo", ("tcp_echo_loopback",))


def test_ipv4_and_ipv6_tcp_echo(boot, artifacts, tmp_path):
    """C4: TCP servers on 127.0.0.1, ::1 and the wildcards, a dual-stack `::`
    listener naming an IPv4 client v4-mapped, 1 MiB echoed byte-for-byte intact,
    8 simultaneous clients that `listen(fd, 7)` queues before any accept (with a
    9th staying in progress until one is accepted), ECONNREFUSED, a non-blocking
    connect's EINPROGRESS, EALREADY, POLLOUT and SO_ERROR 0, then EISCONN,
    `poll`'s masks through a connection's life, resets made by SO_LINGER 0 and
    by a close with unread data (plus negative SO_LINGER graceful EOF),
    AF_UNSPEC disconnect and reconnect on established sockets and listeners,
    SHUT_WR and SHUT_RD, EPIPE with SIGPIPE and without it under MSG_NOSIGNAL,
    and the same echo over eth0 to the fixture. Each wait is for a confirmed
    effect; no check names a time."""
    require_user_network()
    with NetFixture(artifacts=artifacts) as net:
        disk = net.prepare_image(tmp_path)
        m = boot("qemutest", devices=Devices(blk_image=disk, services=net.services, rng=True))
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        _m9_net(m, "tcp", TCP_LOOPBACK_CHECKS)
        _tcp_over_eth0_and_loopback(m, net)
        assert unexpected_warnings(m.output) == [], m.output
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
        m.close()
