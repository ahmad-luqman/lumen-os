"""M9 networking, socket, AF_UNIX, ICMP and epoll/socket stress scenarios (#471)."""

import re

from lumen_harness import tap
from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.gui import confirmed_keys, poll, type_confirmed
from lumen_harness.klog import unexpected_warnings, without_stamp
from lumen_harness.netfix import NetFixture
from lumen_harness.qemu import (
    EXIT_SUCCESS,
    SERVICE_ADDRESS,
    Devices,
    pci_devices,
    require_user_network,
    wait_restricted_dhcp_lease,
)
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import copy_rootfs, debugfs, debugfs_names, e2fsck_check
from lumen_harness.screen import expect_screen, read_screen
from lumen_harness.shell import PROMPT, heap_line, run, settle_screen_shells

SHELLS = r"INFO  shell: shells? on serial.*; type 'help'\n"
M9_UNIX = "/usr/local/bin/m9_unix"
ATTEMPTS = 40


def test_virtio_net_frames(boot):
    require_user_network()
    m = boot_with_virtio_rng(boot, "qemutest", devices=Devices(net=True, rng=True))
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    # QEMU's configured MAC is the independent control for config-space reads.
    mac = m.qmp().command("qom-get", path="/machine/peripheral/lumen-nic", property="mac")
    state = run(m, "net")
    assert "net: bad_leases=0\n" in state, state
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
        m = boot_with_virtio_rng(
            boot, "qemutest", devices=Devices(blk_image=disk, services=net.services, rng=True)
        )
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        # Under NetFixture's restrict=on, libslirp (src/bootp.c) omits DHCP options
        # 3 (router) and 6 (DNS) while still leasing 10.0.2.15/24 from server 10.0.2.2.
        wait_restricted_dhcp_lease(m)
        state = run(m, "net")
        assert "net: lo 127.0.0.1/8 ::1/128\n" in state, state
        lease_line = "net: eth0 dhcp 10.0.2.15/24 router none dns none server 10.0.2.2\n"
        assert lease_line in state, state
        hosts_out = run(m, "linux /usr/bin/getent hosts echo.lumen.test", timeout=60)
        assert f"{SERVICE_ADDRESS} " in hosts_out and "echo.lumen.test" in hosts_out, hosts_out
        assert "linux: /usr/bin/getent exit=0 " in hosts_out, hosts_out
        _tcp_over_eth0_and_loopback(m, net)  # C4 (#481)
        # C3 (#480): dnsd on 127.0.0.1:53 answers musl's getaddrinfo (A, AAAA,
        # NXDOMAIN, and NODATA) through the test copy's /etc/resolv.conf.
        # Keep fd 3 open on the FIFO while dnsd runs so its per-reply stdout
        # logs buffer cleanly without EPIPE and drain via `cat <&3` after exit.
        dns_start = len(m.output)
        m.send_line("linux /bin/busybox ash -s")
        for line in (
            "mkfifo /tmp/dnsd.fifo",
            "/usr/local/bin/dnsd dns.lumen.test 127.0.0.42 2001:db8::42 > /tmp/dnsd.fifo &",
            "pid=$!",
            "exec 3</tmp/dnsd.fifo",
            "read ready <&3",
            'printf "DNSD:%s\\n" "$ready"',
            "/usr/bin/getent ahosts dns.lumen.test; rc=$?",
            "if /usr/bin/getent ahosts unknown.lumen.test >/dev/null 2>&1; then rc=99; else printf 'NX_%s\\n' OK; fi",
            "kill $pid; wait $pid; cat <&3; exec 3<&-; rm -f /tmp/dnsd.fifo",
            "mkfifo /tmp/dnsd2.fifo",
            "/usr/local/bin/dnsd nodata.lumen.test 127.0.0.43 > /tmp/dnsd2.fifo &",
            "pid2=$!",
            "exec 3</tmp/dnsd2.fifo",
            "read ready2 <&3",
            'printf "DNSD2:%s\\n" "$ready2"',
            "/usr/bin/getent ahosts nodata.lumen.test || rc=98",
            "kill $pid2; wait $pid2; cat <&3; exec 3<&-; rm -f /tmp/dnsd2.fifo",
            "exit $rc",
        ):
            m.send_line(line)
        m.expect(r"linux: /bin/busybox exit=0 leaked_frames=-?\d+\n", 60)
        m.expect(PROMPT, 10)
        dns_out = m.output[dns_start:]
        assert re.search(r"^DNSD:ready 127\.0\.0\.1:53\r?$", dns_out, re.MULTILINE), dns_out
        assert re.search(r"^127\.0\.0\.42\s+", dns_out, re.MULTILINE), dns_out
        assert re.search(r"^2001:db8::42\s+", dns_out, re.MULTILINE), dns_out
        assert re.search(r"^NX_OK\r?$", dns_out, re.MULTILINE), dns_out
        assert re.search(
            r"^dnsd: reply NXDOMAIN unknown\.lumen\.test qtype=\d+\r?$", dns_out, re.MULTILINE
        ), dns_out
        assert re.search(r"^DNSD2:ready 127\.0\.0\.1:53\r?$", dns_out, re.MULTILINE), dns_out
        assert re.search(r"^127\.0\.0\.43\s+", dns_out, re.MULTILINE), dns_out
        assert not re.search(
            r"^[0-9a-fA-F:]+:[0-9a-fA-F:]+\s+.*nodata\.lumen\.test\r?$", dns_out, re.MULTILINE
        ), dns_out
        assert re.search(
            r"^dnsd: reply NOERROR nodata\.lumen\.test qtype=1\r?$", dns_out, re.MULTILINE
        ), dns_out
        assert re.search(
            r"^dnsd: reply NODATA nodata\.lumen\.test qtype=28\r?$", dns_out, re.MULTILINE
        ), dns_out
        assert unexpected_warnings(m.output) == [], m.output
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
        m.close()

    # Boot 2: static IPv4 address and gateway; no DHCP log line.
    m = boot_with_virtio_rng(
        boot,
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
    m = boot_with_virtio_rng(
        boot, "qemutest", cmdline="lumen.net=off", devices=Devices(net=True, rng=True)
    )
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
    lo_ktest = boot_with_virtio_rng(
        boot,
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
    m = boot_with_virtio_rng(
        boot, "qemutest", cmdline="lumen.net=10.0.2.20", devices=Devices(net=True, rng=True)
    )
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    wait_restricted_dhcp_lease(m)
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
    m = boot_with_virtio_rng(boot, "qemutest", devices=Devices(blk_image=disk, rng=True))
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

    # C2 checks (#479): SCM_RIGHTS across fork (pipe + socket), MSG_CMSG_CLOEXEC,
    # short control buffer MSG_CTRUNC + extra fd closed, SCM_CREDENTIALS +
    # SO_PASSCRED + autobind, and RLIMIT_NOFILE=8 ninth/tenth -ETOOMANYREFS.
    m.send_line(f"linux {M9_UNIX} c2")
    for check in (
        "scm_rights_across_fork",
        "scm_rights_cloexec_and_truncation",
        "scm_credentials_passcred_and_autobind",
        "scm_rights_inflight_cap_etoomanyrefs",
    ):
        match = m.expect(re.compile(rf"^(ok|FAIL) {check}[^\r\n]*\r?\n", re.MULTILINE), 60)
        assert match.group(1) == "ok", f"{match.group(0).strip()}\n{m.output[start:]}"
    m.expect(rf"linux: {re.escape(M9_UNIX)} exit=0 leaked_frames=-?\d+\n", 30)
    m.expect(PROMPT, 10)

    # C2 unreachable cycle leak check: two rounds under section 15's leak rule
    # (socket memory back to idle; free frames and heap in-use bytes equal after round 2).
    # Fill the 100-line shell history with the same 4-command length pattern as each
    # round so replacing history entries leaves heap in-use bytes unchanged.
    cycle_cmd = f"linux {M9_UNIX} c2-cycle"
    for i in range(25):
        run(m, f"echo {i:02d} " + "x" * (len(cycle_cmd) - 8))
        run(m, f"echo a{i:02d}")
        run(m, f"echo b{i:02d}")
        run(m, f"echo c{i:02d}")
    round_mem = []
    for _ in range(2):
        m.send_line(cycle_cmd)
        match = m.expect(
            re.compile(r"^(ok|FAIL) scm_rights_unreachable_cycle[^\r\n]*\r?\n", re.MULTILINE),
            60,
        )
        assert match.group(1) == "ok", f"{match.group(0).strip()}\n{m.output[start:]}"
        m.expect(rf"linux: {re.escape(M9_UNIX)} exit=0 leaked_frames=-?\d+\n", 30)
        m.expect(PROMPT, 10)
        out, idle = poll(
            m,
            lambda: run(m, "net"),
            lambda s: bool(re.search(r"socket memory 0/[1-9]\d*", s)),
            timeout=30,
        )
        assert idle, f"socket memory did not return to idle: {out}"
        mem_out = run(m, "mem")
        free_match = re.search(r"(\d+) frames of \d+ free", mem_out)
        assert free_match, mem_out
        heap_used = int(heap_line(run(m, "heap"))["used"])
        round_mem.append((int(free_match.group(1)), heap_used))
    assert round_mem[1] == round_mem[0], f"C2 cycle leaked across rounds: {round_mem}"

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
        m = boot_with_virtio_rng(
            boot,
            "qemutest",
            devices=Devices(blk_image=disk, net=True, rng=True, services=net.services),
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


def _m9_net(m, args, checks, timeout=240, *, pad=False, program=M9_NET, label=""):
    """Run `<program> <args>`; each named check must print `ok`, and it exits 0.
    Returns the serial output captured up to the next prompt."""
    start = len(m.output)
    cmd = f"linux {program} {args}"
    if pad:
        cmd = _pad_cmd(cmd)
    m.send_line(cmd)
    for check in checks:
        found = m.expect(
            re.compile(
                rf"^(?:(ok|FAIL) {check}[^\r\n]*|PANIC[^\r\n]*|"
                rf"linux: {re.escape(program)} exit=(?!0\b)[^\r\n]*)\r?\n",
                re.MULTILINE,
            ),
            timeout,
        )
        assert found.group(1) == "ok", f"{label}{found.group(0).strip()}\n{m.output[start:]}"
    m.expect(rf"linux: {re.escape(program)} exit=0 leaked_frames=-?\d+\n", 60)
    end = m.expect(PROMPT, 10)
    return m.output[start : end.start()]


def _tcp_over_eth0_and_loopback(m, net):
    """The fixture's echo service by name over eth0 (1 MiB, then EOF after
    our FIN, which the service records), and 1 MiB echoed over 127.0.0.1
    and ::1 with the NIC present."""
    wait_restricted_dhcp_lease(m)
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
        m = boot_with_virtio_rng(
            boot, "qemutest", devices=Devices(blk_image=disk, services=net.services, rng=True)
        )
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        _m9_net(m, "tcp", TCP_LOOPBACK_CHECKS)
        _tcp_over_eth0_and_loopback(m, net)
        assert unexpected_warnings(m.output) == [], m.output
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
        m.close()


# C8 (#485): SMP network and epoll stress with two-round leak check.
M9_IO = "/usr/local/bin/m9_io"
STRESS_NET_CHECKS = (
    "tcp_500_sequential",
    "tcp_50_bursts_of_8",
    "tcp_loopback_throughput",
)
STRESS_HISTORY_SLOTS = 100
STRESS_CMD_LEN = 64
FREE_FRAMES_RE = re.compile(r"\((\d+) frames of (\d+) free, 4 KiB each;")
NET_SUMMARY_RE = re.compile(
    r"^net: open sockets (?P<open>\d+), transport slots (?P<slots>\d+), "
    r"refill failures (?P<refill>\d+), socket memory (?P<used>\d+)/(?P<limit>\d+)$",
    re.MULTILINE,
)
THROUGHPUT_RE = re.compile(
    r"^throughput: tcp-loopback bytes=(\d+) ns=(\d+) mib_s=(\d+\.\d+)\r?$", re.MULTILINE
)


def _pad_cmd(cmd: str) -> str:
    """Pad `cmd` to `STRESS_CMD_LEN` so every distinct line pushed into the
    full 100-slot serial history ring replaces an identical-size `String`
    (`History::push` deduplicates consecutive repeated lines)."""
    assert len(cmd) <= STRESS_CMD_LEN, cmd
    return cmd.ljust(STRESS_CMD_LEN)


def _net_idle_diffs(out: str, mem_limit: int, round_num: int) -> list[str]:
    """Return every `net` summary field that differs from idle, or `[]` when
    idle. Any non-zero refill failure fails immediately instead of waiting out
    the poll timeout."""
    found = NET_SUMMARY_RE.search(out)
    if not found:
        return ["missing `net: open sockets ...` summary line"]
    refill = int(found["refill"])
    assert refill == 0, f"round {round_num}: net refill failures={refill} (expected 0):\n{out}"
    diffs = []
    for key, label, want in (
        ("open", "open sockets", 0),
        ("slots", "transport slots", 0),
        ("used", "socket memory used", 0),
        ("limit", "socket memory limit", mem_limit),
    ):
        got = int(found[key])
        if got != want:
            diffs.append(f"{label}={got} (expected {want})")
    return diffs


def _memory_snapshot(m, round_num: int) -> tuple[int, int, int, int]:
    """Read exact `(free_frames, heap_mapped, heap_pt_frames, heap_used)` from
    `mem` and `heap`."""
    mem_out = run(m, _pad_cmd("mem"), timeout=30)
    frames = FREE_FRAMES_RE.search(mem_out)
    assert frames, f"round {round_num}: missing frames line in `mem`:\n{mem_out}"
    heap_out = run(m, _pad_cmd("heap"), timeout=30)
    heap = heap_line(heap_out)
    return int(frames[1]), int(heap["mapped"]), int(heap["pt_frames"]), int(heap["used"])


def test_connection_and_epoll_stress(boot, artifacts, tmp_path):
    """C8 (#485): 500 sequential loopback TCP connections, 25 bursts of 8 each
    over IPv4 (backlog 7) and IPv6 (backlog 16) loopback, and 4 processes each
    watching 1000 descriptors (pipes and eventfds) in one epoll set across all
    4 CPUs. Two rounds run under the leak rule: after each round `net` returns
    to idle socket memory, and `free_frames + heap_mapped / 4096 +
    heap_pt_frames` and heap in-use bytes after round 2 equal those after
    round 1. Loopback throughput is printed and never asserted."""
    require_user_network()
    with NetFixture(artifacts=artifacts) as net:
        disk = net.prepare_image(tmp_path)
        m = boot_with_virtio_rng(
            boot,
            "qemutest",
            extra=["-smp", "4"],
            devices=Devices(blk_image=disk, services=net.services, rng=True),
        )
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        assert "INFO  smp: 4 CPUs online\n" in m.output, m.output
        limit_match = re.search(r"INFO  net: lo .*; memory limit (\d+)\n", m.output)
        assert limit_match, m.output
        mem_limit = int(limit_match[1])

        # Wait for DHCP and screen shells to settle before round 1 so neither
        # performs a one-time heap allocation between round 1 and round 2.
        wait_restricted_dhcp_lease(m)
        settle_screen_shells(m)

        # Fill the 100-slot serial history ring with fixed-size comments so
        # every equal-length command in round 1 and round 2 keeps history's
        # heap footprint constant.
        for i in range(STRESS_HISTORY_SLOTS):
            run(m, _pad_cmd(f"# {i}"), timeout=10)

        snapshots: list[tuple[int, int, int, int]] = []
        throughputs: list[str] = []

        for round_num in (1, 2):
            label = f"round {round_num}: "
            net_out = _m9_net(
                m,
                f"stress {round_num}",
                STRESS_NET_CHECKS,
                timeout=300,
                pad=True,
                label=label,
            )
            assert "stress: cpus=4\n" in net_out, f"{label}expected 4 CPUs:\n{net_out}"
            tp = THROUGHPUT_RE.search(net_out)
            assert tp, f"{label}missing throughput line:\n{net_out}"
            throughputs.append(tp.group(0).strip())

            io_out = _m9_net(
                m,
                f"epoll-stress {round_num}",
                ("epoll_1000_fds_4_procs",),
                timeout=300,
                pad=True,
                program=M9_IO,
                label=label,
            )
            assert "epoll-stress: cpus=4 procs=4 fds=1000\n" in io_out, (
                f"{label}missing epoll-stress header:\n{io_out}"
            )

            net_state, idle = poll(
                m,
                lambda: run(m, _pad_cmd("net"), timeout=30),
                lambda out, r=round_num: not _net_idle_diffs(out, mem_limit, r),
                timeout=60,
            )
            assert idle, (
                f"round {round_num}: net did not return to idle "
                f"({', '.join(_net_idle_diffs(net_state, mem_limit, round_num))}):\n{net_state}"
            )
            snapshots.append(_memory_snapshot(m, round_num))

        (frames_r1, mapped_r1, pt_r1, used_r1), (frames_r2, mapped_r2, pt_r2, used_r2) = snapshots
        assert mapped_r1 % 4096 == 0 and mapped_r2 % 4096 == 0, snapshots
        total_r1 = frames_r1 + mapped_r1 // 4096 + pt_r1
        total_r2 = frames_r2 + mapped_r2 // 4096 + pt_r2
        print(
            f"\nC8 stress: round1(frames={frames_r1}, heap_mapped={mapped_r1}, heap_pt={pt_r1}, "
            f"heap_used={used_r1}, frames+heap={total_r1}) "
            f"round2(frames={frames_r2}, heap_mapped={mapped_r2}, heap_pt={pt_r2}, "
            f"heap_used={used_r2}, frames+heap={total_r2}) "
            f"throughputs={throughputs}"
        )
        detail = (
            f"round 1: free_frames={frames_r1}, heap_mapped={mapped_r1}, heap_pt={pt_r1}, "
            f"heap_used={used_r1}, frames+heap={total_r1}; "
            f"round 2: free_frames={frames_r2}, heap_mapped={mapped_r2}, heap_pt={pt_r2}, "
            f"heap_used={used_r2}, frames+heap={total_r2}"
        )
        if total_r2 != total_r1:
            delta = total_r2 - total_r1
            direction = "lost" if delta < 0 else "gained"
            raise AssertionError(
                f"frames+heap total differs ({direction} {abs(delta)} frames outside the heap) "
                f"between round 1 and round 2 ({detail})"
            )
        if used_r2 != used_r1:
            used_delta = used_r2 - used_r1
            mapped_delta = mapped_r2 - mapped_r1
            raise AssertionError(
                f"heap in-use differs by {used_delta:+d} bytes between round 1 and round 2 "
                f"(heap_mapped delta {mapped_delta:+d} bytes; {detail})"
            )
        assert CRASH_BEGIN not in m.output
        assert unexpected_warnings(m.output) == [], m.output
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
        m.close()


def test_udp_datagrams_over_loopback(boot, artifacts, tmp_path):
    """UDP over IPv4 and IPv6 loopback and eth0 MTU checks (M9 C3, #480)."""
    require_user_network()
    with NetFixture(artifacts=artifacts) as net:
        disk = net.prepare_image(tmp_path)
        m = boot_with_virtio_rng(
            boot, "qemutest", devices=Devices(blk_image=disk, services=net.services, rng=True)
        )
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        wait_restricted_dhcp_lease(m)
        out = run(m, "linux /usr/local/bin/m9_net udp", timeout=120)
        for check in (
            "udp_boundaries_ipv4_and_ipv6",
            "udp_peek_trunc_and_fionread",
            "udp_connect_filter_and_unspec_disconnect",
            "udp_max_sizes_and_emsgsize",
            "udp_ephemeral_port_range",
            "udp_nonblock_eagain_and_poll_ready",
            "udp_child_send_and_exit_delivers",
        ):
            assert f"ok {check}\n" in out, out
        assert "linux: /usr/local/bin/m9_net exit=0 " in out, out
        assert "FAIL " not in out, out

        # Busy-host check: confirm a child polling a non-blocking UDP socket
        # with infinite timeout enters `blocked` in serial `ps` before sending
        # the datagram that wakes it with POLLIN.
        confirmed_keys(m, ["alt", "f2"])
        type_confirmed(m, "clear\n")
        expect_screen(m, r"\Alumen>\s*\Z")
        type_confirmed(m, f"linux {M9_NET} udp-poll-blocked\n")
        ready = expect_screen(
            m,
            r"^(?:udp-poll: pid=(\d+) ready|(FAIL udp_poll_blocked_wakes_on_arrival[^\n]*))$",
            60,
        )
        assert ready.group(1), ready.group(2)
        pid = int(ready.group(1))
        for _ in range(ATTEMPTS):
            ps_out = run(m, "ps")
            if re.search(rf"^\s*{pid}\s+\d+\s+{pid}\s+blocked\s", ps_out, re.MULTILINE):
                break
        else:
            raise AssertionError(f"blocked UDP poll child {pid} never blocked: {ps_out}")
        type_confirmed(m, "go\n")
        res = expect_screen(m, r"^(ok|FAIL) udp_poll_blocked_wakes_on_arrival[^\n]*$", 60)
        assert res.group(1) == "ok", res.group(0)
        screen = read_screen(m).text
        assert "FAIL" not in screen, screen
        expect_screen(m, rf"linux: {re.escape(M9_NET)} exit=0", 30)

        assert unexpected_warnings(m.output) == [], m.output
        run(m, "sync")
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)


# C5 (#482): socket options, names, non-blocking modes, timeouts, signals and sendmsg/recvmsg.
C5_OPTS_CHECKS = (
    "opts_roundtrip_and_errors",
    "reuseport_and_v6only_bind_conflicts",
    "nonblocking_modes_eagain",
    "rcvtimeo_eagain_and_connect_sndtimeo_einprogress",
    "full_peer_timed_send_eagain",
    "names_truncation_as_linux",
    "sendmsg_recvmsg_spans_waitall_and_flags",
)


def _wait_blocked(m, pid: int, label: str) -> None:
    """Poll `ps` on serial until `pid` is observed in state `blocked`."""
    ps_out = ""
    for _ in range(ATTEMPTS):
        ps_out = run(m, "ps")
        if re.search(rf"^\s*{pid}\s+\d+\s+{pid}\s+blocked\s", ps_out, re.MULTILINE):
            return
    raise AssertionError(f"{label} (pid={pid}) never entered blocked state:\n{ps_out}")


def test_bsd_socket_options_and_nonblocking(boot, tmp_path):
    """M9 C5 (#482): every section 8 option round-trips (SO_*BUF doubling and
    clamps, read-only refusals, len < 4 EINVAL before ENOPROTOOPT), TIME-WAIT
    rebind with SO_REUSEADDR after seeing the port in `net`'s TIME-WAIT list,
    SO_REUSEPORT binds, IPV6_V6ONLY deciding `::`/0.0.0.0 conflict, non-blocking
    by SOCK_NONBLOCK/fcntl/FIONBIO, SO_RCVTIMEO/SO_SNDTIMEO floors (EAGAIN and
    connect to 192.0.2.1 -> EINPROGRESS), full-peer FIONREAD-confirmed timed
    send, ps-confirmed blocked signal EINTR (timed) vs SA_RESTART (untimed),
    name truncation, and multi-span sendmsg/recvmsg with MSG_WAITALL and
    msg_flags (MSG_TRUNC, MSG_CTRUNC, MSG_CMSG_CLOEXEC)."""
    require_user_network()
    disk = copy_rootfs(tmp_path)
    # Static eth0 with an unanswered on-link gateway (10.0.2.99) routes
    # 192.0.2.1 over eth0 without slirp sending an immediate restricted-mode RST.
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        cmdline="lumen.net=10.0.2.20/24,gw=10.0.2.99",
        devices=Devices(blk_image=disk, net=True, rng=True),
    )
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    assert "INFO  net: eth0 static 10.0.2.20/24 router 10.0.2.99 dns none\n" in m.output, m.output

    # 1. Self-contained option, non-blocking, timeout, FIONREAD, name and message checks.
    _m9_net(m, "opts", C5_OPTS_CHECKS)

    # 2. TIME-WAIT rebind with SO_REUSEADDR: confirm port in `net`'s TIME-WAIT list first.
    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {M9_NET} opts-timewait\n")
    tw_ready = expect_screen(
        m,
        r"^(?:timewait-ready: port=(\d+)|(FAIL timewait_rebind_with_reuseaddr[^\n]*))$",
        60,
    )
    assert tw_ready.group(1), tw_ready.group(2)
    tw_port = int(tw_ready.group(1))
    tw_pattern = re.compile(rf"^net: TIME-WAIT port {tw_port} until \d+ us$", re.MULTILINE)
    net_out, saw_tw = poll(
        m, lambda: run(m, "net"), lambda s: bool(tw_pattern.search(s)), timeout=30
    )
    assert saw_tw, f"port {tw_port} never appeared in `net` TIME-WAIT list:\n{net_out}"
    type_confirmed(m, "go\n")
    tw_res = expect_screen(m, r"^(ok|FAIL) timewait_rebind_with_reuseaddr[^\n]*$", 60)
    assert tw_res.group(1) == "ok", tw_res.group(0)
    expect_screen(m, rf"linux: {re.escape(M9_NET)} exit=0", 30)

    # 3. Signal during timed (1 h SO_RCVTIMEO -> EINTR) vs untimed (SA_RESTART -> completes) wait.
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {M9_NET} opts-signal\n")
    sig1 = expect_screen(
        m,
        r"^(?:opts-sig1: pid=(\d+) ready|(FAIL signal_eintr_timed_and_restart_untimed[^\n]*))$",
        60,
    )
    assert sig1.group(1), sig1.group(2)
    _wait_blocked(m, int(sig1.group(1)), "timed SO_RCVTIMEO reader")
    type_confirmed(m, "go1\n")

    sig2 = expect_screen(
        m,
        r"^(?:opts-sig2: pid=(\d+) ready|(FAIL signal_eintr_timed_and_restart_untimed[^\n]*))$",
        60,
    )
    assert sig2.group(1), sig2.group(2)
    pid2 = int(sig2.group(1))
    _wait_blocked(m, pid2, "untimed SA_RESTART reader (before signal)")
    type_confirmed(m, "go2\n")
    sig2_sent = expect_screen(
        m,
        rf"^(?:opts-sig2-sent: pid={pid2}|(FAIL signal_eintr_timed_and_restart_untimed[^\n]*))$",
        60,
    )
    assert not sig2_sent.group(1), sig2_sent.group(1)
    _wait_blocked(m, pid2, "untimed SA_RESTART reader (restarted)")
    type_confirmed(m, "go3\n")

    sig_res = expect_screen(m, r"^(ok|FAIL) signal_eintr_timed_and_restart_untimed[^\n]*$", 60)
    assert sig_res.group(1) == "ok", sig_res.group(0)
    screen = read_screen(m).text
    assert "FAIL" not in screen, screen
    expect_screen(m, rf"linux: {re.escape(M9_NET)} exit=0", 30)

    assert unexpected_warnings(m.output) == [], m.output
    run(m, "sync")
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)


TUN_PROBE = "/usr/local/bin/tun-probe"
TUN_STATIC = "lumen.net=10.0.2.20/24,gw=10.0.2.2,dns=10.0.2.3"


def _no_pci_network(m):
    functions = pci_devices(m)
    assert functions
    assert not [d for d in functions if d["class_info"]["class"] >> 8 == 2], functions


def test_tun_ktests(boot):
    """Exercise the shared boot stack without a PCI Ethernet function."""

    def checked_boot(variant, **kwargs):
        # Inspect every attempt before the vCPUs can reach isa-debug-exit.
        m = boot(variant, extra=["-S"], **kwargs)
        assert not m.qmp().command("query-status")["running"]
        _no_pci_network(m)
        m.qmp().command("cont")
        return m

    m = boot_with_virtio_rng(
        checked_boot,
        "ktest",
        node=boot.node,
        cmdline="lumen.net=dhcp lumen.ktest=lumen_kernel::vfs::tun::,lumen_kernel::net::stack::tun_",
        devices=Devices(net_model="none", rng=True),
    )
    assert m.wait_exit(180) == EXIT_SUCCESS
    assert "eth0 dhcp: waiting for a device" in m.output
    report = tap.parse(m.output)
    assert report.complete and report.all_passed, report.summary()
    vfs = (
        "io_and_poll",
        "readv_faults",
        "vectored_no_alloc",
        "blocking_io",
        "authority_wakes_waiters",
        "last_close_wakes_waiters",
    )
    stack = (
        "attach_detach_and_reuse",
        "exclusive_attach",
        "queue_drops",
        "uplink_keeps_peer_policy",
        "peer_generation",
    )
    expected = [f"lumen_kernel::vfs::tun::tun_{name}" for name in vfs]
    expected += [f"lumen_kernel::net::stack::tun_{name}" for name in stack]
    assert sorted(case.name for case in report.cases) == sorted(expected)


def _tun_boot(boot, disk, config=TUN_STATIC, *, native=False):
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        devices=Devices(
            blk_image=disk, net=native, net_model="virtio" if native else "none", rng=True
        ),
        cmdline=config,
    )
    if not native:
        _no_pci_network(m)
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    return m


def _probe(m, mode):
    out = run(m, f"linux {TUN_PROBE} {mode}", 120)
    assert "FAIL" not in out and f"PASS {mode}" in out and "exit=0" in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    return out


def test_tun_access_control(boot, tmp_path):
    disk = copy_rootfs(tmp_path)
    m = _tun_boot(boot, disk)
    sandbox = run(m, "sandbox -- tun-probe sandbox", 90)
    assert "PASS sandbox" in sandbox and "sandbox: exit=0" in sandbox, sandbox
    _probe(m, "access")
    _probe(_tun_boot(boot, disk, "lumen.net=off"), "off")
    require_user_network()
    _probe(_tun_boot(boot, disk, native=True), "native")


def test_tun_static_restart(boot, tmp_path):
    m = _tun_boot(boot, copy_rootfs(tmp_path))
    assert "eth0 static 10.0.2.20/24 router 10.0.2.2 dns 10.0.2.3: waiting for a device" in m.output
    initial = (
        "tap attached=0 generation=0 address_generation=0 link=down mac=none mode=static "
        "address=none router none dns none lease=none server=none rx=0 tx=0 rx_depth=0 "
        "tx_depth=0 rx_full=0 tx_full=0 rx_drops=0 tx_drops=0 bad_leases=0 socket_drops=0"
    )
    assert initial in run(m, "net")
    out = _probe(m, "restart")
    assert initial in out
    assert out.count("mode=static address=10.0.2.20/24 router 10.0.2.2 dns 10.0.2.3") == 2, out
