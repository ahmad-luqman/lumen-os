"""The pinned Linux Kernel Library runs in a userspace process on Lumen (#732)."""

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from lumen_harness import BUILD_DIR, REPO_ROOT
from lumen_harness.qemu import Devices, Machine
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import copy_dev_rootfs, debugfs, find_e2fsprogs
from lumen_harness.shell import PROMPT, run


def _unavailable(reason: str) -> None:
    if os.environ.get("LUMEN_LKL_REQUIRED") == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def _check_release(image: Path, identity: str) -> None:
    # debugfs ls -p emits /inode/mode/uid/gid/name/size/ for each directory entry.
    rows = (line.split("/") for line in debugfs(image, "ls -p /opt/lkl").splitlines())
    modes = {row[5]: int(row[2], 8) for row in rows if len(row) > 6}
    if (
        not stat.S_ISREG(modes.get("RELEASE", 0))
        or debugfs(image, "cat /opt/lkl/RELEASE") != identity
    ):
        _unavailable("stale LKL image (run make rootfs-lkl)")
    for name in ("lkl-boot", "lkl-disk", "lkl-disk-vfio-pci", "lkl-kunit"):
        mode = modes.get(name, 0)
        assert stat.S_ISREG(mode) and mode & 0o111, f"missing executable /opt/lkl/{name}"


@pytest.fixture
def lkl_disk(tmp_path: Path) -> Path:
    identity = subprocess.check_output(
        [sys.executable, REPO_ROOT / "tools/lkl/lock.py", "identity"], text=True
    )
    tag, _ = identity.split()
    if not (BUILD_DIR / "lkl" / tag / "lkl.tar.gz").is_file():
        _unavailable("no LKL asset (run make deps-lkl or make lkl-build, then make rootfs-lkl)")
    image = BUILD_DIR / "alpine-lkl.ext4"
    if not image.is_file():
        _unavailable("no build/alpine-lkl.ext4 (run make rootfs-lkl)")
    disk = copy_dev_rootfs(tmp_path, src=image, name=image.name)
    _check_release(disk, identity)
    return disk


def _guest(boot, disk: Path) -> Machine:
    machine = boot_with_virtio_rng(
        boot, "qemutest", memory="1G", devices=Devices(blk_image=disk, rng=True)
    )
    machine.expect(PROMPT, 60)
    return machine


def _run(machine: Machine, program: str, args: str = "") -> str:
    path = f"/opt/lkl/lkl-{program}"
    output = run(machine, f"linux {path}{args}", timeout=180)
    status = output.splitlines()[-1] if output else ""
    assert re.fullmatch(rf"linux: {path} exit=0 leaked_frames=-?\d+", status), output
    assert "not ok " not in output and "Bail out!" not in output, output
    return output


def _check_tap(output: str, suite: str, count: int) -> None:
    assert f"1..{count} # {suite}" in output.splitlines(), output
    passed = re.findall(r"^ok (\d+) (\w+)$", output, re.MULTILINE)
    assert [int(n) for n, _ in passed] == list(range(1, count + 1)), output
    assert len({name for _, name in passed}) == count, output


def test_lkl_boot_and_disk(boot, tmp_path, lkl_disk):
    """A fresh ext4 mounted through LKL's own block layer exposes our sentinel."""
    inner = tmp_path / "disk.img"
    mke2fs, _ = find_e2fsprogs()
    subprocess.run([mke2fs, "-q", "-t", "ext4", "-F", inner, "10M"], check=True)
    debugfs(inner, "mkdir x1-fresh-disk", write=True)
    debugfs(lkl_disk, f'write "{inner}" /opt/lkl/disk.img', write=True)
    machine = _guest(boot, lkl_disk)
    _check_tap(_run(machine, "boot"), "boot", 35)
    output = _run(machine, "disk", " -d /opt/lkl/disk.img -t ext4")
    _check_tap(output, "disk ext4", 10)
    assert "x1-fresh-disk" in output, output


def test_lkl_pci_kunit(boot, lkl_disk):
    """Require the named KTAP cases and the enclosing suite, with no skips."""
    output = _run(_guest(boot, lkl_disk), "kunit")
    lines = [re.sub(r"^\[\s*\d+\.\d+\]\s*", "", line).strip() for line in output.splitlines()]
    assert "# Subtest: lkl_pci" in lines, output
    assert "1..4" in lines, output
    assert [line for line in lines if line.startswith("ok ")] == [
        "ok 1 lkl_dma_alloc_free_test",
        "ok 2 lkl_dma_boundary_test",
        "ok 3 lkl_dma_overflow_test",
        "ok 4 lkl_dma_sg_failure_test",
        "ok 1 lkl_pci",
    ], output
