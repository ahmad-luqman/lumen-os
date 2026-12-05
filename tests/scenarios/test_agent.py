"""M11 C1: persistent audit records, trusted anchors, and offline tamper detection."""

import re
import struct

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
        assert re.search(SANDBOX_NET_DENIED, machine.output[start:], re.MULTILINE)
        # Fire-and-forget producer: wait for the worker's durable completion,
        # not a host sleep or a timing assumption about the shell exit.
        wait_for_output(machine, start, rf"(?m){AUDIT_RECORD_INFO}", 60)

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
    deny(m)
    assert "snap: snapshot 1 taken" in run(m, "snap audit-baseline")
    assert run(m, "vfstest write /audit-undo.txt discarded") == "wrote 9\n"
    assert run(m, "vfstest fsync /audit-undo.txt") == "fsync: ok\n"
    deny(m)
    seq, anchor = head(m)
    assert seq == 2
    assert re.findall(AUDIT_RECORD_INFO, m.output, re.MULTILINE)[-1] == (str(seq), anchor)
    listing = run(m, "audit")
    assert listing.count("kind denied_connect") == 2, listing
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
    assert "undo" in undo and "snapshot 1" in undo and "failed" not in undo, undo
    # N1 defers undo until boot; N2 completes it live. Always check after boot,
    # and also check immediately when the command has completed a live undo.
    if "next boot" not in undo:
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
    assert re.findall(AUDIT_DISABLED_ERROR, m.output, re.MULTILINE) == [("corrupt seq 1", "1")]
    assert run(m, "audit head") == (f"audit: head 0 {'0' * 64} (appends refused: corrupt seq 1)\n")


def test_audit_without_store_has_readable_subcommand_errors(boot):
    m = boot("qemutest")
    m.expect(r"lumen> ", 60)
    for command in ["audit", "audit head", "audit verify"]:
        assert run(m, command) == f"{command}: no snapshot store attached\n"
