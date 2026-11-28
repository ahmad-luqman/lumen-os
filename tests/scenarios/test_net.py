"""M9 networking, socket, AF_UNIX, ICMP and epoll/socket stress scenarios (#471)."""

import re

from lumen_harness import tap
from lumen_harness.gui import poll
from lumen_harness.klog import unexpected_warnings, without_stamp
from lumen_harness.netfix import NetFixture
from lumen_harness.qemu import EXIT_SUCCESS, SERVICE_ADDRESS, Devices, require_user_network
from lumen_harness.shell import PROMPT, run

SHELLS = r"INFO  shell: shells? on serial.*; type 'help'\n"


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
