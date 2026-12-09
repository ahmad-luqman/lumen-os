"""M11 C1/C2: durable audit and sandboxed userspace-agent integration."""

import re
import struct

import pytest
from lumen_harness.klog import AUDIT_DISABLED_ERROR, AUDIT_RECORD_INFO, SANDBOX_NET_DENIED
from lumen_harness.qemu import Devices
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import copy_rootfs
from lumen_harness.shell import run, wait_for_output


def test_audit_survives_undo_and_detects_tamper(boot, tmp_path):
    disk = copy_rootfs(tmp_path)
    store = tmp_path / "audit-store.img"
    devices = Devices(blk_image=disk, snapstore=store, rng=True)

    def start(*, reboot=False):
        machine = boot_with_virtio_rng(boot, "qemutest", devices=devices, reboot=reboot)
        machine.expect(r"lumen> ", 120)
        return machine

    def deny(machine):
        start = len(machine.output)
        output = run(
            machine,
            "sandbox --net allow=10.0.2.100:7 -- /bin/busybox nc -w 1 10.0.2.100 80",
            60,
            allow=SANDBOX_NET_DENIED,
        )
        assert "sandbox: exit=1" in output, output
        denied = re.search(SANDBOX_NET_DENIED, machine.output[start:], re.MULTILINE)
        assert denied
        # Fire-and-forget producer: wait for the worker's durable completion,
        # not a host sleep or a timing assumption about the shell exit.
        wait_for_output(machine, start, rf"(?m){AUDIT_RECORD_INFO}", 60)
        return int(denied["number"])

    def head(machine):
        output = run(machine, "audit head")
        match = re.fullmatch(r"audit: head (\d+) ([0-9a-f]{64})\n", output)
        assert match, output
        return int(match[1]), match[2]

    def stop(machine):
        machine.qmp().command("quit")
        machine.wait_exit(10)
        machine.close()

    m = start()
    first_agent = deny(m)
    assert "snap: snapshot 1 taken" in run(m, "snap audit-baseline")
    assert run(m, "vfstest write /audit-undo.txt discarded") == "wrote 9\n"
    assert run(m, "vfstest fsync /audit-undo.txt") == "fsync: ok\n"
    second_agent = deny(m)
    seq, anchor = head(m)
    assert seq == 2
    assert re.findall(AUDIT_RECORD_INFO, m.output, re.MULTILINE)[-1] == (str(seq), anchor)
    listing = run(m, "audit")
    assert listing.count("kind denied_connect") == 2, listing
    for agent in (first_agent, second_agent):
        assert f"agent {agent} kind denied_connect" in listing, listing
    assert listing.count("peer 10.0.2.100:80/tcp") == 2, listing
    assert all(len(line) <= 160 for line in listing.splitlines())
    expected = f"audit: verified {seq} head {anchor}\n"
    assert run(m, f"audit verify {anchor}", 120) == expected

    def assert_intact(machine):
        assert "NoEnt" in run(machine, "vfstest stat /audit-undo.txt")
        assert head(machine) == (seq, anchor)
        assert run(machine, "audit") == listing
        assert run(machine, f"audit verify {anchor}", 120) == expected
        wrong = ("0" if anchor[0] != "0" else "1") + anchor[1:]
        assert run(machine, f"audit verify {wrong}", 120) == "audit verify: head mismatch\n"
        assert run(machine, "audit verify nope") == "audit verify: expected 64 hexadecimal digits\n"

    undo = run(m, "undo", 120)
    assert undo.startswith("undo: restored snapshot 1 "), undo
    assert_intact(m)
    stop(m)

    m = start(reboot=True)
    assert_intact(m)
    stop(m)

    # Only the private test store is changed, while QEMU has it closed. N1's
    # header records the audit start in 4 KiB blocks at byte 72. Flip a payload
    # byte in sequence 1, leaving the following valid record as evidence.
    with store.open("r+b") as image:
        header = image.read(4096)
        assert header[:8] == b"LUMSNAP\0"
        audit_start = struct.unpack_from("<Q", header, 72)[0] * 4096
        image.seek(audit_start)
        assert struct.unpack("<Q", image.read(8))[0] == 1
        image.seek(audit_start + 24 + 8)
        byte = image.read(1)
        assert len(byte) == 1
        image.seek(-1, 1)
        image.write(bytes([byte[0] ^ 1]))
        image.flush()

    m = start(reboot=True)
    assert run(m, "audit verify", 120) == "audit verify: corrupt seq 1\n"
    assert run(m, f"audit verify {anchor}", 120) == "audit verify: corrupt seq 1\n"
    assert re.findall(AUDIT_DISABLED_ERROR, m.output, re.MULTILINE) == [("corrupt seq 1", "", "")]
    assert run(m, "audit head") == (f"audit: head 0 {'0' * 64} (appends refused: corrupt seq 1)\n")


def test_audit_without_store_has_readable_subcommand_errors(boot):
    m = boot("qemutest")
    m.expect(r"lumen> ", 60)
    for command in ["audit", "audit head", "audit verify"]:
        assert run(m, command) == f"{command}: no snapshot store attached\n"


@pytest.mark.heavy
def test_userspace_agent_undo_and_capability_denial(boot, tmp_path):
    """Real SDK, TLS, durable steps, refused authority and whole-volume undo."""
    from lumen_harness import BUILD_DIR, require_heavy_shard, require_image
    from lumen_harness.klog import (
        AGENT_DECISION,
        AGENT_DONE,
        AGENT_REQUEST,
        AGENT_STARTED,
        AGENT_STEP,
    )
    from lumen_harness.mock_claude import MockClaude
    from lumen_harness.netfix import NetFixture
    from lumen_harness.qemu import wait_restricted_dhcp_lease
    from lumen_harness.rootfs import debugfs

    # Shard 4: see the budget method and measured baseline above require_heavy_shard
    # in lumen_harness/__init__.py. This gate is included in that baseline.
    # Its ~20.4-minute worst-case watchdog sum is boot 120 + dhcp 60 + start 120 +
    # request 480 + done 120 + undo 120 + verify 120 + 7 commands at 10 + quit 15 = 1225 s.
    require_heavy_shard("agent-heavy", 4)
    source = require_image(BUILD_DIR / "alpine-agent.ext4", "make deps-agent rootfs-agent")
    mock = MockClaude()
    with NetFixture(
        artifacts=tmp_path / "net",
        apk_repository=False,
        https_handlers={"claude": (8443, mock)},
    ) as net:
        disk = net.prepare_image(tmp_path, src=source)
        config = tmp_path / "agent.env"
        config.write_text("ANTHROPIC_API_KEY=lumen-dummy\nANTHROPIC_MODEL=mock\n")
        debugfs(disk, f'write "{config}" /etc/lumen-agent.env', write=True)
        debugfs(disk, "set_inode_field /etc/lumen-agent.env mode 0100600", write=True)
        m = boot_with_virtio_rng(
            boot,
            "qemutest",
            devices=Devices(
                blk_image=disk,
                snapstore=tmp_path / "agent-snap.img",
                rng=True,
                services=net.services,
            ),
            memory="2G",
        )

        def agent_run(command, timeout=10):
            # run checks logs back to the previous shell prompt, including
            # output observed by wait_for_output (which does not advance the
            # expect cursor). The agent's denied-connect WARN can therefore
            # accompany any command, even one after AGENT_DONE. Plain prefixed
            # [agent N] lines are not WARN/ERROR logs and need no allowance.
            return run(m, command, timeout, allow=SANDBOX_NET_DENIED)

        try:
            m.expect(r"lumen> ", 120)
            wait_restricted_dhcp_lease(m)
            start = len(m.output)
            output = agent_run(
                "agent --api 10.0.2.100:8443 -- write hello and test network authority",
                120,
            )
            assert re.search(r"agent \d+ started", output), output
            wait_for_output(
                m,
                start,
                r"Answer: agent allow \d+\.\d+ 10\.0\.2\.100:80 \| agent deny \d+\.\d+",
                480,
            )
            started = re.search(AGENT_STARTED, m.output[start:], re.MULTILINE)
            request = re.search(AGENT_REQUEST, m.output[start:], re.MULTILINE)
            assert started and request
            n, sandbox = started["number"], started["sandbox"]
            assert request["number"] == n and request["peer"] == "10.0.2.100:80"
            assert (
                f"Answer: agent allow {request['request']} 10.0.2.100:80"
                f" | agent deny {request['request']}" in m.output[start:]
            ), m.output[start:]
            workspace_stat = agent_run("vfstest stat /srv/agent")
            assert "mode=2775" in workspace_stat, workspace_stat
            hello_stat = agent_run("vfstest stat /srv/agent/hello.txt")
            assert "NoEnt" not in hello_stat and "mode=0664" in hello_stat, hello_stat
            assert "hello from Claude" in agent_run("vfstest cat /srv/agent/hello.txt")
            assert "peer does not match" in agent_run(
                f"agent allow {request['request']} 10.0.2.100:81"
            )
            agent_run(f"agent deny {request['request']}")
            wait_for_output(m, start, rf"(?m){AGENT_DONE}", 120)
            done = re.search(AGENT_DONE, m.output[start:], re.MULTILINE)
            assert done and done["number"] == n and done["status"] == "end_turn", m.output[start:]
            assert "agent failed:" not in m.output[start:], m.output[start:]
            decision = re.search(AGENT_DECISION, m.output[start:], re.MULTILINE)
            assert (
                decision
                and decision["request"] == request["request"]
                and decision["decision"] == "denied"
            )
            undone = agent_run("agent undo all", 120)
            assert "whole volume" in undone and "restored step 1" in undone, undone
            assert "NoEnt" in agent_run("vfstest stat /srv/agent/hello.txt")
            assert "audit: verified" in agent_run("audit verify", 120)
            listing = agent_run("audit")
            kinds = re.findall(rf"agent {sandbox} kind (\w+)", listing)
            collapsed = []
            for kind in kinds:
                if kind != "denied_connect" or not collapsed or collapsed[-1] != kind:
                    collapsed.append(kind)
            assert collapsed == [
                "session_start",
                "step",
                "step",
                "denied_connect",
                "step",
                "grant_request",
                "deny",
                "session_end",
                "undo",
            ], listing
            steps = list(re.finditer(AGENT_STEP, m.output[start:], re.MULTILINE))
            assert [match["tool"] for match in steps] == ["write_file", "run", "request_grant"]
            run_line = re.search(rf"\[agent {n}\] run: \{{[^\n]*", m.output[start:])
            assert (
                run_line
                and '"code":1' in run_line[0]
                # The line is JSON, and the console escapes its backslash: a JSON newline escape arrives as \x5cn.
                and re.search(r'(?:"|\\x5cn)99000\\x5cn', run_line[0])
            ), m.output[start:]
            assert len(mock.requests) == 4 and net.accepted("http") == 0
        finally:
            m.qmp().command("quit")
            m.wait_exit(15)
            m.close()
