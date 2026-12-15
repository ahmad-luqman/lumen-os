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


def _passthrough_guest(boot, disk: Path, *, small=False) -> Machine:
    from lumen_harness.qemu import DEVICE_IDS, PASSTHROUGH_BDF
    from test_pci import lspci_rows, qdev_addresses

    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        devices=Devices(blk_image=disk, rng=True, passthrough_nvme=True),
        cmdline="lumen.passthrough_mem=64" if small else None,
    )
    m.expect(PROMPT, 60)
    addresses = qdev_addresses(m)
    root, pt = addresses[DEVICE_IDS["blk"]], addresses["lumen-pt"]
    assert root != pt == PASSTHROUGH_BDF
    rows = lspci_rows(m)
    assert rows[root][4] == "virtio-blk: bound"
    assert rows[pt][4] == "passthrough (noiommu-0)"
    return m


def _sample(output: str) -> dict[str, str]:
    from lumen_harness.qemu import PASSTHROUGH_BDF

    lines = [
        line for line in output.splitlines() if line.startswith(f"noiommu-0 {PASSTHROUGH_BDF} ")
    ]
    assert len(lines) == 1, output
    return dict(re.findall(r"(\w+)=(\[[^\]]+\]|\S+)", lines[0]))


def _idle(m: Machine, before: dict[str, str]) -> dict[str, str]:
    # The shell can return before the worker finishes FLR. Wait for the
    # observable transition, with the harness watchdog guarding a hung guest.
    wait = 'while ! grep -q "state=free .*block=free" /proc/lumen/passthrough; do :; done'
    output = run(m, f"linux /bin/sh -c '{wait}'", timeout=120)
    assert "linux: /bin/sh exit=0 " in output, output
    after = _sample(run(m, "passthrough"))
    for field in ("bus_master", "msix", "unmasked"):
        assert after[field] == "0", after
    for field in ("state", "block"):
        assert after[field] == "free", after
    for field in ("flrs", "releases"):
        assert int(after[field]) == int(before[field]) + 1, after
    assert after["vectors"] == before["vectors"]
    assert after["restored"] == "1"
    assert "vfio-irq/" not in run(m, "ps")
    # Kernel workers appear in the scheduler listing.
    threads = run(m, "threads")
    assert "shell" in threads and "vfio-irq/" not in threads, threads
    return after


def _nvme_script(tmp_path: Path, disk: Path) -> None:
    # The serial shell has a 160-byte line limit. Stage the long command
    # in the scenario's private copy, including the expected digest.
    from lumen_harness.qemu import PASSTHROUGH_BDF, PASSTHROUGH_SHA256

    script = tmp_path / "nvme.sh"
    script.write_text(
        f"""set -eu
mode=${{1:-run}}
set -- /opt/lkl/lkl-disk-vfio-pci -n noiommu0@{PASSTHROUGH_BDF} -s 67108864 -h {PASSTHROUGH_SHA256} -m
case "$mode" in
    kill)
        "$@" -l /tmp/io-started &
        pid=$!
        while ! test -f /tmp/io-started; do kill -0 "$pid" || exit 2; done
        kill -9 "$pid"
        status=0
        wait "$pid" || status=$?
        test "$status" = 137
        echo KILLED_AFTER_READ
        ;;
    full)
        exec /opt/lkl/vfio-probe full "$@" -p /proc/lumen/passthrough
        ;;
    *) exec "$@" -p /proc/lumen/passthrough ;;
esac
"""
    )
    debugfs(disk, f'write "{script}" /opt/lkl/nvme.sh', write=True)


def _hash_pass(m: Machine, before: dict[str, str]) -> dict[str, str]:
    from lumen_harness.qemu import PASSTHROUGH_SHA256

    output = run(m, "linux /bin/sh /opt/lkl/nvme.sh", timeout=300)
    assert "linux: /bin/sh exit=0 " in output, output
    assert "Bail out!" not in output and "not ok " not in output, output
    assert re.search(r"^1\.\.3\b", output, re.MULTILINE), output
    assert re.findall(r"^ok (\d+) (\w+)$", output, re.MULTILINE) == [
        ("1", "start_kernel"),
        ("2", "blkdev"),
        ("3", "stop_kernel"),
    ], output
    assert f"read 67108864 bytes sha256={PASSTHROUGH_SHA256}" in output
    assert "timeout, aborting" not in output and "timeout, completion polled" not in output
    during = _sample(output)
    assert during["state"] == "open" and during["block"] == "held"
    assert during["msix"] == during["mapped"] == during["bus_master"] == "1"
    assert int(during["unmasked"]) == int(during["bound"]) >= 2
    # Admin completions alone must not satisfy the I/O interrupt check.
    old = list(map(int, before["delivered"].split(",")))
    new = list(map(int, during["delivered"].split(",")))
    assert len(old) == len(new) == 8 and new[1] > old[1], (before, during)
    return _idle(m, before)


def test_nvme_passthrough(boot, tmp_path, lkl_disk):
    """LKL drives the attached controller, then releases it even on nonzero exit with stdout on /dev/full."""
    _nvme_script(tmp_path, lkl_disk)
    m = _passthrough_guest(boot, lkl_disk)
    after = _hash_pass(m, _sample(run(m, "passthrough")))
    full = run(m, "linux /bin/sh /opt/lkl/nvme.sh full", timeout=300)
    assert "stdout on full" in full and "FAIL line" not in full, full
    assert re.search(r"linux: /bin/sh exit=[1-9]\d* leaked_frames=", full), full
    failed = _idle(m, after)
    assert int(failed["delivered"].split(",")[1]) > int(after["delivered"].split(",")[1])

    # This binary hardcodes 128 MiB. Its pre-boot size check runs before TAP.
    small = copy_dev_rootfs(tmp_path, src=BUILD_DIR / "alpine-lkl.ext4", name="small.ext4")
    other = _passthrough_guest(boot, small, small=True)
    from lumen_harness.qemu import PASSTHROUGH_BDF

    path = "/opt/lkl/lkl-disk-vfio-pci"
    output = run(other, f"linux {path} -n noiommu0@{PASSTHROUGH_BDF}", timeout=120)
    assert "RAM size 134217728 exceeds DMA block 67108864" in output, output
    assert f"linux: {path} exit=1 leaked_frames=" in output and "blkdev" not in output
    assert _sample(run(other, "passthrough"))["block"] == "free"


def test_nvme_passthrough_kill_and_reuse(boot, tmp_path, lkl_disk):
    """SIGKILL after the first completed read, then verify a fresh full-device read."""
    _nvme_script(tmp_path, lkl_disk)
    m = _passthrough_guest(boot, lkl_disk)
    before = _sample(run(m, "passthrough"))
    output = run(m, "linux /bin/sh /opt/lkl/nvme.sh kill", timeout=300)
    assert "KILLED_AFTER_READ" in output and "linux: /bin/sh exit=0 " in output, output
    assert "timeout, aborting" not in output and "timeout, completion polled" not in output
    _hash_pass(m, _idle(m, before))


def _probe(m: Machine, mode: str, before: dict[str, str]) -> dict[str, str]:
    from lumen_harness.qemu import PASSTHROUGH_BDF

    path = "/opt/lkl/vfio-probe"
    output = run(m, f"linux {path} {mode} {PASSTHROUGH_BDF}", timeout=180)
    assert f"linux: {path} exit=0 " in output and f"PASS {mode}" in output, output
    if mode == "access":
        assert "PASS exec" in output
    else:
        last = _sample([line for line in output.splitlines() if line.startswith("noiommu-0 ")][-1])
        assert int(last["releases"]) == int(before["releases"]) + 1
    return _idle(m, before)


def test_vfio_access_control(boot, lkl_disk):
    """Check DAC, RAWIO, shared-mm authority, rights transfer, exec and sandbox devfs."""
    m = _passthrough_guest(boot, lkl_disk)
    _probe(m, "access", _sample(run(m, "passthrough")))
    output = run(m, "sandbox --bind /opt/lkl:/probe:ro -- /probe/vfio-probe sandbox", timeout=120)
    assert "PASS sandbox" in output and "sandbox: exit=0" in output, output


def test_vfio_probe(boot, lkl_disk):
    """Repeat the direct ABI, shadow, rebind and forked last-mapping checks."""
    m = _passthrough_guest(boot, lkl_disk)
    state = _sample(run(m, "passthrough"))
    for _ in range(3):
        state = _probe(m, "device", state)
