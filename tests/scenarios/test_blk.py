"""Block device (`virtio-blk`) and block cache (`lumen-bcache`) scenarios."""

import re

import pytest
from lumen_harness.calibration import assert_quiet_boot
from lumen_harness.qemu import EXIT_SUCCESS, Devices
from lumen_harness.shell import PROMPT, run

SHELLS = r"INFO  shell: shells? on serial.*; type 'help'\n"


def shell(boot, **kwargs):
    m = boot("qemutest", cmdline="lumen.qemu_exit", **kwargs)
    m.expect(SHELLS, 60)
    m.expect(PROMPT, 60)
    return m


def parse_blk_read(out: str) -> bytes:
    """Parse `blk read` hex dump lines (`0000: <hex>`) into raw bytes."""
    buf = bytearray()
    for line in out.splitlines():
        m = re.fullmatch(r"[0-9a-f]{4}: ([0-9a-f]+)", line.strip())
        assert m, f"unexpected blk read line: {line!r}\n{out}"
        buf.extend(bytes.fromhex(m[1]))
    return bytes(buf)


def test_read_write_sectors(boot):
    # Boot 1: 1 MiB scratch disk (2048 sectors of 512 bytes).
    m1 = shell(boot, devices=Devices(blk_mib=1))
    assert_quiet_boot(m1.output)
    disk = m1.blk_image

    info_out = run(m1, "blk")
    assert "blk: 1 device\n" in info_out, info_out
    assert "2048" in info_out and "rw" in info_out and "yes" in info_out, info_out
    assert run(m1, "blk | count") == "1\n"

    # Out-of-range read/write returns an error cleanly without WARN/ERROR log lines.
    assert "out of range" in run(m1, "blk read 0 2048 1")
    assert "out of range" in run(m1, "blk write 0 2048 deadbeef 1")

    # Multi-sector write (> 4 KiB: 10 sectors = 5120 bytes) at LBA 0 + 1 sector at LBA 17.
    pat0 = bytes.fromhex("cafebabe12345678")
    expected0 = (pat0 * (5120 // len(pat0)))[:5120]
    pat17 = bytes.fromhex("a55a9669")
    expected17 = (pat17 * (512 // len(pat17)))[:512]

    out_w0 = run(m1, "blk write 0 0 cafebabe12345678 10")
    assert out_w0 == "blk 0: wrote 10 sector(s) at lba 0\n", out_w0
    out_w17 = run(m1, "blk write 0 17 a55a9669 1")
    assert out_w17 == "blk 0: wrote 1 sector(s) at lba 17\n", out_w17

    assert run(m1, "blk flush 0") == "blk 0: flushed\n"

    assert parse_blk_read(run(m1, "blk read 0 0 10")) == expected0
    assert parse_blk_read(run(m1, "blk read 0 17 1")) == expected17

    # Verify MSI-X interrupts were delivered (and no missed-interrupt warnings).
    irqs = run(m1, "irqs | where use ~ msix")
    assert "msix " in irqs, irqs
    assert "interrupt never came" not in m1.output

    # Clean QEMU shutdown before checking host image and rebooting on it.
    m1.send_line("exit")
    assert m1.wait_exit(10) == EXIT_SUCCESS
    m1.close()

    # Host-side verification of backing file bytes.
    raw = disk.read_bytes()
    assert len(raw) == 1 << 20
    assert raw[0:5120] == expected0
    assert raw[17 * 512 : 18 * 512] == expected17

    # Boot 2: attach the exact same backing image and verify persistence across reboot.
    m2 = shell(boot, devices=Devices(blk_image=disk))
    assert_quiet_boot(m2.output)
    assert parse_blk_read(run(m2, "blk read 0 0 10")) == expected0
    assert parse_blk_read(run(m2, "blk read 0 17 1")) == expected17

    m2.send_line("exit")
    assert m2.wait_exit(10) == EXIT_SUCCESS
    m2.close()


def test_readonly_device_rejects_writes(boot, tmp_path):
    img = tmp_path / "ro.img"
    seed = (b"LUMEN-RO-SECTOR!" * 32)[:512]
    img.write_bytes(seed + b"\x00" * ((1 << 20) - 512))
    before = img.read_bytes()

    m = shell(boot, devices=Devices(blk_image=img, blk_readonly=True))
    assert_quiet_boot(m.output)
    info_out = run(m, "blk")
    assert "ro" in info_out, info_out
    assert parse_blk_read(run(m, "blk read 0 0 1")) == seed
    assert "read-only" in run(m, "blk write 0 0 deadbeef 1")

    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    m.close()
    assert img.read_bytes() == before


def test_max_blk_devices_declines_fifth(boot, tmp_path):
    extra = []
    for i in range(1, 5):
        p = tmp_path / f"extra{i}.img"
        p.write_bytes(b"\x00" * (1 << 20))
        extra += [
            "-drive",
            f"if=none,id=extra-disk-{i},format=raw,file={p}",
            "-device",
            f"virtio-blk-pci,id=extra-blk-{i},drive=extra-disk-{i}",
        ]
    m = shell(boot, devices=Devices(blk_mib=1), extra=extra)
    assert_quiet_boot(m.output)
    assert re.search(
        r"INFO  drivers: 4 bound, 0 failed, 1 declined, 0 not probed \(\d+ driver rows?\)\n",
        m.output,
    )
    out = run(m, "lspci | where name = 'virtio block' | select driver")
    assert out.count("virtio-blk: bound") == 4, out
    assert out.count("no driver (virtio-blk declined it)") == 1, out
    assert run(m, "blk | count") == "4\n"

    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    m.close()


def test_gpt_partitions_and_partuuid_root(boot, tmp_path):
    import shutil
    import struct
    import subprocess
    import sys
    from uuid import UUID

    from lumen_harness import REPO_ROOT
    from lumen_harness.gpt import Partition, write
    from lumen_harness.rootfs import find_e2fsprogs

    mke2fs, _ = find_e2fsprogs()
    first = UUID("01234567-89ab-cdef-0123-456789abcdef")
    second = UUID("89abcdef-0123-4567-89ab-cdef01234567")
    disk = tmp_path / "gpt.img"
    parts = [Partition(2048, 34815, first, "first"), Partition(34816, 67583, second, "second")]
    write(disk, 69632, parts)
    for part in parts:
        source = tmp_path / part.name
        source.mkdir()
        (source / "marker").write_text(part.name + "\n")
        subprocess.run(
            [
                str(mke2fs),
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-O",
                "^metadata_csum,^64bit,^orphan_file",
                "-d",
                str(source),
                "-E",
                f"offset={part.first * 512}",
                str(disk),
                "4096",
            ],
            check=True,
        )
    third = tmp_path / "third"
    third.mkdir()
    (third / "marker").write_text("third\n")
    other = tmp_path / "other.img"
    with other.open("wb") as f:
        f.truncate(16 << 20)
    subprocess.run(
        [
            str(mke2fs),
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-O",
            "^metadata_csum,^64bit,^orphan_file",
            "-d",
            str(third),
            str(other),
        ],
        check=True,
    )

    def start(value=None, second_disk=other, **kwargs):
        m = boot(
            "qemutest",
            cmdline="lumen.qemu_exit" + (f" lumen.root={value}" if value is not None else ""),
            devices=Devices(blk_image=disk, **kwargs),
            extra=[
                "-drive",
                f"if=none,id=other,format=raw,file={second_disk}",
                "-device",
                "virtio-blk-pci,drive=other",
            ],
        )
        m.expect(SHELLS, 60)
        m.expect(PROMPT, 60)
        return m

    def finish(m):
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
        m.close()

    m = start()
    assert "first" in run(m, "vfstest cat /marker")
    # A clean GPT disk logs nothing from blk (no skipped entries, no
    # rejection); other subsystems' boot WARNs (ext4's RNG seed) are not ours.
    assert "ERROR" not in m.output
    assert "WARN  blk:" not in m.output
    assert ": blk3 virtio-blk," in m.output
    finish(m)
    m = start(f"PARTUUID={str(second).upper()}")
    assert "second" in run(m, "vfstest cat /marker")
    rows = run(m, "blk")
    assert "part" in rows and "p1" in rows and "p2" in rows
    assert "is a GPT parent and is protected" in run(m, "blk write 0 0 aa")
    finish(m)
    m = start("PARTUUID=00000000-0000-0000-0000-000000000001")
    assert "ERROR vfs: lumen.root=PARTUUID=00000000-0000-0000-0000-000000000001: none" in m.output
    assert "mounted / (tmpfs," in m.output
    finish(m)
    duplicate = tmp_path / "duplicate.img"
    shutil.copyfile(disk, duplicate)
    m = start(f"PARTUUID={second}", duplicate)
    assert f"ERROR vfs: lumen.root=PARTUUID={second}: on blk" in m.output
    assert "mounted / (tmpfs," in m.output
    finish(m)
    # A separate physical store must never receive this selected root's writes.
    m = start(f"PARTUUID={second}", snapstore=True)
    assert "found snapshot store on blk" in m.output
    assert "attached snapshot store" not in m.output
    assert "attached clean snapshot store" not in m.output
    assert "second" in run(m, "vfstest cat /marker")
    finish(m)

    for bad in ("partuuid=" + str(second), "PARTUUID=aaaa", "typo", f"PARTUUID={second}0"):
        m = start(bad)
        assert f"ERROR vfs: lumen.root={bad}: bad value" in m.output
        assert "mounted / (tmpfs," in m.output
        finish(m)
    # A valid backup is used after a primary signature failure. Read-only:
    # OVMF's partition driver rewrites a bad primary from the backup before
    # Lumen runs, so a writable disk would reach the kernel already repaired.
    with disk.open("r+b") as f:
        f.seek(512)
        f.write(b"BAD PART")
    m = start(f"PARTUUID={second}", blk_readonly=True)
    assert disk.read_bytes()[512:520] == b"BAD PART"
    assert "GPT primary header bad (Signature); using the backup" in m.output
    assert "second" in run(m, "vfstest cat /marker")
    finish(m)
    with disk.open("r+b") as f:
        f.seek(512)
        f.write(b"EFI PART")

    # Preserve ext4 magic but give it an invalid inode size: selection must
    # report won't mount rather than silently selecting the other ext4 disk.
    inode_at = parts[0].first * 512 + 1024 + 0x58
    with disk.open("r+b") as f:
        f.seek(inode_at)
        inode_size = f.read(2)
        f.seek(inode_at)
        f.write(struct.pack("<H", 1025))
    m = start(f"PARTUUID={first}")
    assert f"ERROR vfs: lumen.root=PARTUUID={first}: won't mount" in m.output
    assert "mounted / (tmpfs," in m.output
    finish(m)
    with disk.open("r+b") as f:
        f.seek(inode_at)
        f.write(inode_size)

    # Format a store with the normal tool, then place the complete image at
    # p1's offset in this temporary test disk (never an image under build/).
    store = tmp_path / "store.img"
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools/mksnapstore.py"),
            str(store),
            "--size-mib",
            "16",
            "--audit-mib",
            "1",
        ],
        check=True,
    )
    with disk.open("r+b") as f, store.open("rb") as source:
        f.seek(parts[0].first * 512)
        shutil.copyfileobj(source, f)
    m = start(f"PARTUUID={second}")
    assert "attached snapshot store blk1 to blk2" in m.output
    assert "second" in run(m, "vfstest cat /marker")
    assert "taken (label gpt-pair)" in run(m, "snap gpt-pair")
    finish(m)
    # Selecting the store itself is specifically not ext4.
    m = start(f"PARTUUID={first}")
    assert f"ERROR vfs: lumen.root=PARTUUID={first}: not ext4" in m.output
    assert "mounted / (tmpfs," in m.output
    finish(m)
    # The snapshot marked the base. Move the same store to another physical
    # disk: the marked base must become read-only.
    with disk.open("r+b") as f, store.open("wb") as target:
        f.seek(parts[0].first * 512)
        target.write(f.read(16 << 20))
        f.seek(parts[0].first * 512)
        f.write(bytes(4096))
    m = start(f"PARTUUID={second}", store)
    assert "was snapshotted but its store is missing; mounted read-only" in m.output
    assert "RoFs" in run(m, "vfstest write /refused.txt blocked")
    assert "attached snapshot store" not in m.output
    assert "attached clean snapshot store" not in m.output
    assert "second" in run(m, "vfstest cat /marker")
    finish(m)
    m = start(f"PARTUUID={first}")
    assert f"ERROR vfs: lumen.root=PARTUUID={first}: not ext4" in m.output
    assert "mounted / (tmpfs," in m.output
    finish(m)


def nvme_shutdown(m):
    """Require the root controller's notice and a genuine guest power-off."""
    controller = re.search(r"INFO  nvme: (\S+): .* serial lumen-nvme0,", m.output)
    assert controller, m.output
    m.qmp()
    m.send_line("shutdown")
    assert m.wait_event("SHUTDOWN", 120)["data"] == {"guest": True, "reason": "guest-shutdown"}
    assert m.wait_exit(30) == 0
    assert f"INFO  nvme: {controller[1]}: shut down\n" in m.output
    m.close()


@pytest.mark.native
def test_nvme_root(boot, tmp_path):
    from lumen_harness.rootfs import copy_rootfs, run_busybox

    disk = copy_rootfs(tmp_path)
    devices = Devices(blk_image=disk, blk_model="nvme", rng=True)
    m = shell(boot, devices=devices)
    assert "lumen-nvme0" in run(m, "blk | select serial")
    result = run_busybox(m, "ash -c 'echo nvme-persisted > /nvme-proof'")
    assert result.status == 0, result.raw
    nvme_shutdown(m)
    m = shell(boot, devices=devices)
    result = run_busybox(m, "cat /nvme-proof")
    assert result.status == 0 and result.output == "nvme-persisted\n", result.raw
    nvme_shutdown(m)


@pytest.mark.native
def test_nvme_read_only_without_writable(boot, tmp_path):
    import hashlib

    from lumen_harness.rootfs import copy_rootfs

    # Bare ext4, no GPT parent/partition protection and no QEMU readonly flag.
    disk = copy_rootfs(tmp_path)
    before = hashlib.sha256(disk.read_bytes()).digest()
    assert disk.read_bytes()[512:520] != b"EFI PART"
    m = shell(boot, devices=Devices(blk_image=disk, blk_model="nvme", nvme_writable="omit"))
    assert re.search(r"INFO  nvme: \S+ n1: \d+ sectors of 512, read-only\n", m.output)
    rows = run(m, "blk | select id kind mode serial")
    assert re.search(r"0\s+nvme\s+ro\s+lumen-nvme0", rows), rows
    assert run(m, "blk write 0 128 deadbeef") == "blk write: block device is read-only\n"
    assert "RoFs" in run(m, "vfstest write /nvme-refused blocked")
    mounts = run(m, "mount")
    assert re.search(r"^\s*/\s+ext4\s+\S+\s+ro(?:\s|$)", mounts, re.MULTILINE), mounts
    nvme_shutdown(m)
    assert hashlib.sha256(disk.read_bytes()).digest() == before


@pytest.mark.native
def test_nvme_reboot(boot):
    m = shell(boot, devices=Devices(blk_mib=1, blk_model="nvme"), reboot=False)
    controller = re.search(r"INFO  nvme: (\S+): .* serial lumen-nvme0,", m.output)
    assert controller, m.output
    m.qmp()
    m.send_line("reboot")
    assert m.wait_event("SHUTDOWN", 120)["data"]["reason"] == "guest-reset"
    assert m.wait_exit(30) == 0
    assert f"INFO  nvme: {controller[1]}: shut down\n" in m.output
    assert "INFO  power: rebooting: reset through port 0xcf9" in m.output
    m.close()


@pytest.mark.native
def test_nvme_read_only_snapshot_store(boot, tmp_path):
    import hashlib
    import subprocess
    import sys

    from lumen_harness import REPO_ROOT
    from lumen_harness.rootfs import copy_rootfs

    disk = copy_rootfs(tmp_path)
    store = tmp_path / "store.img"
    subprocess.run(
        [sys.executable, REPO_ROOT / "tools/mksnapstore.py", store, "--size-mib", "32"],
        check=True,
    )
    # Pair the volume and store on a writable boot so the base carries its store ID.
    m = shell(boot, devices=Devices(blk_image=disk, blk_model="nvme", snapstore=store))
    assert "attached snapshot store blk1 to blk0" in m.output
    assert "taken (label nvme-pair)" in run(m, "snap nvme-pair")
    nvme_shutdown(m)
    before = hashlib.sha256(store.read_bytes()).digest()
    devices = Devices(
        blk_image=disk,
        blk_model="nvme",
        snapstore=store,
        nvme_writable=("lumen-nvme0",),
    )
    m = shell(boot, devices=devices)
    assert re.search(r"INFO  nvme: \S+ n1: \d+ sectors of 512, writable\n", m.output)
    assert "WARN  snap: store on blk1 is read-only; mounting blk0 read-only" in m.output
    assert "RoFs" in run(m, "vfstest write /nvme-refused blocked")
    assert "is protected by the snapshot store" in run(m, "blk write 0 128 deadbeef")
    nvme_shutdown(m)
    assert hashlib.sha256(store.read_bytes()).digest() == before
