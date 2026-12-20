"""The pinned Linux Kernel Library runs in a userspace process on Lumen (#732)."""

import hashlib
import os
import re
import secrets
import stat
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from lumen_harness import BUILD_DIR, REPO_ROOT
from lumen_harness.qemu import IGB_BDF, PASSTHROUGH_BDF, Devices, Machine
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import copy_dev_rootfs, debugfs, find_e2fsprogs
from lumen_harness.shell import PROMPT, run

TRAFFIC_SIZE = 1 << 30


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
    for name in ("lkl-boot", "lkl-disk", "lkl-disk-vfio-pci", "lkl-kunit", "lkl-net", "lkl-wifi"):
        mode = modes.get(name, 0)
        assert stat.S_ISREG(mode) and mode & 0o111, f"missing executable /opt/lkl/{name}"


def _release_identity() -> str:
    identity = subprocess.check_output(
        [sys.executable, REPO_ROOT / "tools/lkl/lock.py", "identity"], text=True
    )
    tag, _ = identity.split()
    if not (BUILD_DIR / "lkl" / tag / "lkl.tar.gz").is_file():
        _unavailable("no LKL asset (run make deps-lkl or make lkl-build)")
    return identity


@pytest.fixture
def lkl_disk(tmp_path: Path) -> Path:
    identity = _release_identity()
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
    from lumen_harness.qemu import DEVICE_IDS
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


def _igb_script(tmp_path: Path, disk: Path) -> None:
    # Capture printk from kernel start. An IRQ can precede the handshake.
    script = tmp_path / "igb.sh"
    script.write_text(
        f"""set -eu
file=$1
digest=$2
mode=$3
log=/tmp/$file.log
: >"$log"
option=
if test "$mode" = positional; then option=--positional; fi
/opt/lkl/lkl-net $option -n noiommu0@{IGB_BDF} >"$log" 2>&1 &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || :; cat "$log"' EXIT
poll_igb() {{
    kill -0 "$pid"
    # Yield guest CPU to the IRQ and driver threads, especially during
    # positional BAR I/O. Only the observed log and lease advance the test.
    sleep 0.2
}}
while ! grep -q '^lkl-net: tap=' "$log"; do poll_igb; done
while ! grep -q 'link=up .*mode=dhcp .*lease=active' /proc/lumen/net; do poll_igb; done
cat /proc/lumen/net
/bin/busybox wget -q -O "/tmp/$file" "http://10.0.2.100/$file"
echo "$digest  /tmp/$file" | /bin/busybox sha256sum -c -
/bin/busybox sha256sum "/tmp/$file"
for queue in rx tx; do
    while ! grep -q "igb_msix_ring .*-$queue-0 count=1" "$log"; do poll_igb; done
done
cat /proc/lumen/passthrough
cat /proc/lumen/net
if test "$mode" = kill; then
    # Confirm data from a further transfer before killing the pump.
    /bin/busybox wget -q -O /tmp/traffic.bin http://10.0.2.100/traffic.bin &
    traffic=$!
    wait_traffic() {{
        status=0
        wait "$traffic" || status=$?
        echo traffic_exit=$status
        test "$status" != 0
    }}
    require_traffic() {{
        # kill -0 also succeeds for an unreaped zombie, whose statm is zero.
        if read -r pages rest <"/proc/$traffic/statm" && test "$pages" -gt 0 && kill -0 "$traffic"; then
            return
        fi
        wait_traffic
        exit "$status"
    }}
    while ! test -s /tmp/traffic.bin; do require_traffic; poll_igb; done
    require_traffic
    kill -9 "$pid"
    kill -9 "$traffic" 2>/dev/null || :
    wait_traffic
    # A killed wget may already have written the last byte.
    test "$(stat -c %s /tmp/traffic.bin)" -lt {TRAFFIC_SIZE}
else
    kill -TERM "$pid"
fi
status=0
wait "$pid" || status=$?
trap - EXIT
cat "$log"
echo pump_exit=$status
if test "$mode" = kill; then
    test "$status" = 137
else
    exit "$status"
fi
"""
    )
    debugfs(disk, f'write "{script}" /opt/lkl/igb.sh', write=True)


def _tap_counter(sample: str, field: str) -> int:
    match = re.search(rf"\b{field}=(\d+)\b", sample)
    assert match, sample
    return int(match[1])


def _igb_live(
    output: str, before: dict[str, str], baseline: str, positional: bool
) -> dict[str, str]:
    mac = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
    [handshake] = re.findall(
        rf"^lkl-net: tap=eth0 nic=(\w+) index=([1-9]\d*) mac=({mac}) tap_mac=({mac}) "
        r"addresses=none aggregation=off msix=0:(\d+),1:(\d+),2:(\d+)$",
        output,
        re.MULTILINE,
    )
    name, _, nic_mac, tap_mac, *irqs = handshake
    assert nic_mac == tap_mac and len(set(irqs)) == 3 and min(map(int, irqs)) > 0
    assert re.search(r"igb_msix_request vectors=3 rx=1 tx=1$", output, re.MULTILINE), output
    deliveries = re.findall(r"igb_msix_ring irq=(\d+) queue=(\S+) count=1\b", output)
    assert sorted(deliveries) == sorted([(irqs[1], f"{name}-rx-0"), (irqs[2], f"{name}-tx-0")])
    live = _sample(output, IGB_BDF)
    assert live["state"] == "open" and live["block"] == "held", live
    assert live["bus_master"] == live["msix"] == live["mapped"] == "1", live
    if positional:
        assert live["user_maps"] == "0", live
        assert re.search(
            r"^lkl-net: positional reads=[1-9]\d* writes=[1-9]\d* maps=0$", output, re.MULTILINE
        ), output
    else:
        assert int(live["user_maps"]) > 0, live
    assert live["unmasked"] == live["bound"] == "3", live
    for field in ("vectors", "releases", "flrs"):
        assert live[field] == before[field], live
    old = list(map(int, before["delivered"].split(",")))
    new = list(map(int, live["delivered"].split(",")))
    assert len(old) == len(new) == 8 and all(new[i] > old[i] for i in (1, 2)), (before, live)

    lease, after = re.findall(r"^tap .+$", output, re.MULTILINE)
    for sample in (lease, after):
        assert sample.startswith("tap attached=1 ") and f"link=up mac={nic_mac} " in sample
        assert "mode=dhcp address=10.0.2.15/24 router none dns none lease=active" in sample
    generation = _tap_counter(lease, "generation")
    assert generation == _tap_counter(after, "generation") > _tap_counter(baseline, "generation")
    for field in ("rx", "tx"):
        assert _tap_counter(after, field) > _tap_counter(baseline, field), after
    return live


def _igb_guest(boot, tmp_path: Path, lkl_disk: Path, net, *, modules=()) -> Machine:
    from lumen_harness.qemu import DEVICE_IDS
    from test_pci import assert_lists_what_qemu_has, lspci_rows, pci_address, qdev_addresses

    _igb_script(tmp_path, lkl_disk)
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        devices=Devices(blk_image=lkl_disk, rng=True, net_model="igb", services=net.services),
        modules=modules,
    )
    m.expect(PROMPT, 60)
    addresses = qdev_addresses(m)
    root, nic = addresses[DEVICE_IDS["blk"]], addresses[DEVICE_IDS["net"]]
    assert root != nic == IGB_BDF
    rows = lspci_rows(m)
    functions = assert_lists_what_qemu_has(m, rows)
    assert [pci_address(d) for d in functions if d["class_info"]["class"] >> 8 == 2] == [nic]
    assert rows[root][4] == "virtio-blk: bound"
    assert [addr for addr, row in rows.items() if row[2] == "ethernet controller"] == [nic]
    assert rows[nic][:2] == (0x8086, 0x10C9)
    assert rows[nic][4] == "passthrough (noiommu-0)"
    return m


def _igb_start_state(m: Machine) -> tuple[dict[str, str], str]:
    before = _sample(run(m, "passthrough"), IGB_BDF)
    assert before["state"] == before["block"] == "free", before
    assert before["claims"] == before["flrs"] == before["restored"] == "1"
    assert before["mib"] == "128" and before["releases"] == "0"
    assert before["bus_master"] == before["msix"] == before["unmasked"] == "0"
    baseline = run(m, "linux /bin/cat /proc/lumen/net")
    assert (
        "tap attached=0 generation=0 address_generation=0 link=down mac=none mode=dhcp "
        "address=none router none dns none lease=none server=none rx=0 tx=0 rx_depth=0 "
        "tx_depth=0 rx_full=0 tx_full=0 rx_drops=0 tx_drops=0 bad_leases=0 socket_drops=0"
    ) in baseline, baseline
    return before, baseline


def _igb_orderly_stop(output: str, live: dict[str, str]) -> None:
    prefix = "lkl-net: post-close "
    records = [line for line in output.splitlines() if line.startswith(prefix)]
    assert len(records) == 1, output
    closed = _sample(records[0].removeprefix(prefix), IGB_BDF)
    # The pump also reads back the three exact index/IRQ pairs on both
    # sides of close. The host report gives the binding count and vectors.
    fields = ("state", "block", "bus_master", "msix", "bound", "unmasked", "vectors", "mapped")
    for field in (*fields, "user_maps", "releases", "flrs"):
        assert closed[field] == live[field], (live, closed)
    assert output.index(records[0]) < output.index("reboot: Restarting system"), output
    drops = re.findall(
        r"^lkl-net: drops from=(\w+) short=\d+ oversize=\d+ vlan=\d+ eapol=\d+ "
        r"outgoing=\d+ truncated=\d+ control=\d+ missing_aux=\d+ bad_aux=\d+$",
        output,
        re.MULTILINE,
    )
    assert drops == ["tap", "igb"], output
    assert output.count("lkl-net: joined=2 halted=1") == 1
    assert output.splitlines()[-3:-1] == ["lkl-net: joined=2 halted=1", "pump_exit=0"], output


def _igb_pass(
    m: Machine,
    net,
    name: str,
    before: dict[str, str],
    baseline: str,
    *,
    kill: bool = False,
    positional: bool = False,
) -> dict[str, str]:
    from lumen_harness.qemu import RESTRICTED_DHCP_LEASE_LINE

    payload = hashlib.shake_256(name.encode()).digest(65537)
    digest = hashlib.sha256(payload).hexdigest()
    (net.web / name).write_bytes(payload)
    if kill:
        with (net.web / "traffic.bin").open("wb") as traffic:
            traffic.truncate(TRAFFIC_SIZE)

    # A repeated IRQ number or lease is normal. Only this process's log and
    # serial output since this launch can demonstrate fresh delivery.
    start = len(m.output)
    mode = "kill" if kill else "positional" if positional else "stop"
    output = run(m, f"linux /bin/sh /opt/lkl/igb.sh {name} {digest} {mode}", timeout=300)
    assert "linux: /bin/sh exit=0 " in output and "lkl-net: FAIL" not in output, output
    serial = m.output[start:]
    assert RESTRICTED_DHCP_LEASE_LINE in serial, serial
    assert f"{digest}  /tmp/{name}" in output.splitlines(), output
    records = net.services_log.read_text()
    for path in (name, "traffic.bin") if kill else (name,):
        get = rf'service=http .*"GET /{re.escape(path)} HTTP/1\.[01]" 200 '
        assert re.search(get, records), records
    live = _igb_live(output, before, baseline, positional)
    if kill:
        assert re.search(r"^traffic_exit=[1-9]\d*$", output, re.MULTILINE), output
        assert output.splitlines()[-2] == "pump_exit=137", output
        assert "lkl-net: joined=" not in output and "lkl-net: post-close" not in output, output
        deconfigured = "INFO  net: eth0 dhcp deconfigured\n"
        assert deconfigured in serial.split(RESTRICTED_DHCP_LEASE_LINE, 1)[1], serial
    else:
        _igb_orderly_stop(output, live)
    return _idle(m, before, IGB_BDF)


def test_igb_passthrough_network(boot, tmp_path, artifacts, lkl_disk):
    """Lumen gets the lease and fetches the host file through a VFIO-backed igb."""
    from lumen_harness.netfix import NetFixture

    with NetFixture(apk_repository=False, artifacts=artifacts) as net:
        m = _igb_guest(boot, tmp_path, lkl_disk, net)
        assert "lkl-net: selftest passed" in _run(m, "net", " --selftest")
        _igb_pass(m, net, "payload.bin", *_igb_start_state(m))


def test_igb_passthrough_network_kill_and_reuse(boot, tmp_path, artifacts, lkl_disk):
    """Kill a busy pump, wait for release, then prove fresh DHCP, RX and TX in the same boot."""
    from lumen_harness.netfix import NetFixture

    with NetFixture(apk_repository=False, artifacts=artifacts) as net:
        m = _igb_guest(boot, tmp_path, lkl_disk, net)
        after = _igb_pass(m, net, "first.bin", *_igb_start_state(m), kill=True)
        down = run(m, "linux /bin/cat /proc/lumen/net")
        assert "tap attached=0 " in down and "link=down " in down, down
        assert "mode=dhcp address=none router none dns none lease=none server=none " in down, down
        assert "rx_depth=0 tx_depth=0 " in down, down
        assert _tap_counter(down, "generation") > 0, down
        _igb_pass(m, net, "second.bin", after, down)


def _sample(output: str, bdf: str = PASSTHROUGH_BDF) -> dict[str, str]:
    prefix = f"noiommu-0 {bdf} "
    lines = [line for line in output.splitlines() if line.startswith(prefix)]
    assert len(lines) == 1, output
    fields = lines[0].removeprefix(prefix)
    sample = {}
    # Both vector lists and quarantine reasons can contain spaces.
    word = r"[^\s=\[\]]+"
    for field in re.split(r" (?=\w+=)", fields):
        assert re.fullmatch(
            rf"\w+=(?:\[[\d, ]+\]|{word})|state=quarantined:{word}(?: {word})*", field
        ), lines[0]
        key, value = field.split("=", 1)
        assert key not in sample, lines[0]
        sample[key] = value
    return sample


def _idle(m: Machine, before: dict[str, str], bdf: str = PASSTHROUGH_BDF) -> dict[str, str]:
    # The shell can return before the worker finishes FLR. Wait for the
    # observable transition, with the harness watchdog guarding a hung guest.
    wait = 'while ! grep -q "state=free .*block=free" /proc/lumen/passthrough; do sleep 0.2; done'
    output = run(m, f"linux /bin/sh -c '{wait}'", timeout=120)
    assert "linux: /bin/sh exit=0 " in output, output
    after = _sample(run(m, "passthrough"), bdf)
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
    from lumen_harness.qemu import PASSTHROUGH_SHA256

    script = tmp_path / "nvme.sh"
    script.write_text(
        f"""set -eu
mode=${{1:-run}}
set -- /opt/lkl/lkl-disk-vfio-pci -n noiommu0@{PASSTHROUGH_BDF} -s 67108864 -h {PASSTHROUGH_SHA256} -m
case "$mode" in
    kill)
        "$@" -l /tmp/io-started &
        pid=$!
        # Poll briefly to catch the hashed read while I/O is still in flight.
        while ! test -f /tmp/io-started; do kill -0 "$pid" || exit 2; sleep 0.01; done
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


def test_igb_positional_io(boot, tmp_path, artifacts, lkl_disk):
    """Fault each BAR accessor independently, then repeat T2 with real DMA and no BAR maps."""
    from lumen_harness.netfix import NetFixture

    with NetFixture(apk_repository=False, artifacts=artifacts) as net:
        m = _igb_guest(boot, tmp_path, lkl_disk, net)
        for op in ("pread", "pwrite"):
            out = run(m, f"linux /opt/lkl/lkl-net --fail-{op}")
            # Only a verified first-error latch and suppressed subsequent I/O emit this line.
            latch = f"lkl-net: BAR {op} errno=9 ones=1 attempts=1 suppressed=4 latched=1"
            assert out.splitlines().count(latch) == 1 and "lkl-net: FAIL" not in out, out
            assert "linux: /opt/lkl/lkl-net exit=1 leaked_frames=" in out, out
        _igb_pass(m, net, "positional.bin", *_igb_start_state(m), positional=True)


def _wifi_guest(boot, disk, *, modules=()):
    from test_pci import assert_lists_what_qemu_has, lspci_rows

    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        memory="1G",
        cmdline="lumen.net=dhcp",
        devices=Devices(net_model="none", rng=True, blk_image=disk),
        modules=modules,
    )
    m.expect(PROMPT, 60)
    functions = assert_lists_what_qemu_has(m, lspci_rows(m))
    assert not [d for d in functions if d["class_info"]["class"] >> 8 == 2]
    if disk is None:
        assert not [
            d
            for d in functions
            if d["id"]["vendor"] == 0x1AF4 and d["id"]["device"] in (0x1001, 0x1042)
        ]
        assert "INFO  vfs: mounted / (tmpfs, rw)" in m.output
    return m


def _wifi_privacy(output):
    # Bare addresses must be separate from the longer SHA-256 payload digests.
    mac = r"\b(?:[0-9a-f]{12}|(?:[0-9a-f]{2}[:. -]+){5}[0-9a-f]{2})\b"
    assert not re.search(mac, output, re.IGNORECASE), "full Wi-Fi MAC in output"


def _association(output, transition=False):
    _wifi_privacy(output)
    suites = "PSK,SAE" if transition else "PSK"
    assert (
        f"lkl-wifi: scan akm={suites} mfpc=1 mfpr=0 beacon=probe=m3 retries=32,32"
        in output.splitlines()
    ), output
    pmf = re.findall(
        r"^lkl-wifi: COMPLETED WPA2-PSK CCMP pmf=([01]) peer_pmf=([01]) authorized=1 "
        r"nl80211 tx=[1-9]\d* rx=[1-9]\d* ap_tx=[1-9]\d* ap_rx=[1-9]\d*$",
        output,
        re.MULTILINE,
    )
    assert pmf and len(pmf) == output.count("lkl-wifi: COMPLETED "), output
    if transition:
        assert all(pair == ("1", "1") for pair in pmf), output


def test_wifi_boot_modules(boot, tmp_path):
    """Boot lkl-wifi and two files without a disk, then verify an untagged boot lacks /dev/boot."""
    _release_identity()
    stage = tmp_path / "bin"
    subprocess.run([sys.executable, REPO_ROOT / "tools/lkl/lock.py", "stage", stage], check=True)
    program = stage / "lkl-wifi"
    files = {"one.bin": b"\x00one\xff", "two.bin": bytes(range(256)) * 17}
    modules = [("0500:lkl-wifi", program)]
    for name, data in files.items():
        path = tmp_path / name
        path.write_bytes(data)
        modules.append((f"0400:{name}", path))

    stat_cmd = 'linux busybox stat -c "%a %u %g %s" /dev/boot'
    m = _wifi_guest(boot, None, modules=modules)
    assert "linux: busybox exit=0 " in run(m, "linux busybox true")
    listing = run(m, "linux")
    assert "linux: 2 boot module(s):" in listing and "hello (" in listing and "busybox (" in listing
    assert "bootfs:" not in listing and all(path.name not in listing for _, path in modules)
    assert "500 0 0 0" in run(m, stat_cmd).splitlines()
    for tag, path in modules:
        mode = tag.split(":")[0][1:]
        assert f"{mode} 0 0 {path.stat().st_size}" in run(m, f"{stat_cmd}/{path.name}").splitlines()
    for name, data in files.items():
        out = run(m, f"linux busybox sha256sum /dev/boot/{name}")
        assert f"{hashlib.sha256(data).hexdigest()}  /dev/boot/{name}" in out.splitlines()
    for name in ("lkl-wifi", "bootfs:0500:lkl-wifi"):
        assert f"linux: unknown binary '{name}'" in run(m, f"linux {name}")
    out = run(m, "linux /dev/boot/lkl-wifi hwsim", timeout=180)
    _association(out)
    assert "frames sta-ap=1 ap-sta=1 broadcast=1" in out, out
    assert "lkl-wifi: map=empty halted=1" in out, out
    assert "linux: /dev/boot/lkl-wifi exit=0 leaked_frames=" in out, out
    m.close()

    m = _wifi_guest(boot, None)
    assert "linux: busybox exit=0 " in run(m, "linux busybox true")
    assert "'/dev/boot': No such file or directory" in run(m, stat_cmd)


def test_wifi_shim(boot, lkl_disk, artifacts):
    """Exercise both fd tables, the state wrapper, PSK capability and teardown in one boot."""
    m = _wifi_guest(boot, lkl_disk)
    start = len(m.output)
    for setting in ("NLCB=debug", "NLDBG=1"):
        out = run(m, f"linux /bin/busybox env {setting} /opt/lkl/lkl-wifi --selftest")
        refusal, status = out.splitlines()
        assert refusal == "lkl-wifi: unsafe libnl environment", out
        assert re.fullmatch(r"linux: /bin/busybox exit=[1-9]\d* leaked_frames=-?\d+", status), out
    for arg in ("--selftest", "hwsim"):
        deltas = []
        for _ in range(3):
            out = _run(m, "wifi", " " + arg)
            assert "lkl-wifi: FAIL" not in out and "lkl-wifi: interrupted" not in out, out
            assert "lkl-wifi: map=empty halted=1" in out and "lkl-wifi: tap=" not in out, out
            if arg == "--selftest":
                assert "lkl-wifi: real defaults=1 latch=first vt-checks=ok" in out
                assert "lkl-wifi: selector twins=4 strongest=3 masks=ok" in out
                assert out.splitlines().count("lkl-wifi: busy") == 1, out
                assert "shim ok radios=0 psk=3 busy=1 ordered=7 attaches=2 stale=0" in out, out
            else:
                _association(out)
                assert "frames sta-ap=1 ap-sta=1 broadcast=1" in out, out
            deltas.append(int(out.splitlines()[-1].split("leaked_frames=")[1]))
        (artifacts / f"{arg.lstrip('-')}-frames.txt").write_text(
            "".join(f"run={i} leaked_frames={delta}\n" for i, delta in enumerate(deltas, 1))
        )
        assert deltas[-1] == 0, (arg, deltas)
        assert "tap attached=0 generation=0 " in run(m, "net")
    _wifi_privacy(m.output[start:])


def test_wifi_assoc(boot, lkl_disk):
    """Check the negotiated suite and both directions on each hwsim advertisement."""
    m = _wifi_guest(boot, lkl_disk)
    start = len(m.output)
    for transition in (False, True):
        out = _run(m, "wifi", " hwsim transition" if transition else " hwsim")
        _association(out, transition)
        assert "frames sta-ap=1 ap-sta=1 broadcast=1" in out, out
        assert "lkl-wifi: map=empty halted=1" in out, out
        assert "tap attached=0 generation=0 " in run(m, "net")
    _wifi_privacy(m.output[start:])


# A foreground script on VT2 holds the FIFO writer. Only the serial harness
# acknowledges a phase, after inspecting both live views and the kernel log.
# Host tests source the helpers with WF0_HELPERS_ONLY=1 and point LOG, NET
# and STATM_DIR at fixtures. The guest sets none of these variables.
_WIFI_SCRIPT = """set -eu
exec 4>&1
if test -z "${WF0_HELPERS_ONLY:-}"; then exec >/tmp/result 2>&1; fi
mode=$1
seed=$2
log=${LOG:-/tmp/first.log}
proc=${STATM_DIR:-/proc}
net=${NET:-/proc/lumen/net}
pid=
client=
fixed=
expected=
reason="script error"
failed() {
    test -z "$client" || kill -9 "$client" 2>/dev/null || :
    test -z "$pid" || kill -9 "$pid" 2>/dev/null || :
    cat "$log" || :
    echo "WF0-failed $reason" >&4
}
trap failed EXIT
fail() {
    reason=$1
    exit 1
}
trap 'fail "lkl-wifi command pipe closed"' PIPE
# Under TCG a busy poll starves the radio timers. Only observed events
# advance the test, regardless of how long the guest actually sleeps.
pause() { sleep 0.2; }
alive() {
    # kill -0 alone also succeeds for an unreaped zombie.
    read -r pages rest 2>/dev/null <"$proc/$1/statm" &&
        test "$pages" -gt 0 && kill -0 "$1" 2>/dev/null
}
scan() {
    # One pass to EOF. Check the entire sequence so even a disconnect and
    # reattach between polls fails unless we requested loss and resume.
    events=
    up=
    rekey=
    holding=
    while IFS= read -r line; do
        case "$line" in
            "lkl-wifi: interrupted")
                test "${1:-}" = interrupted || fail "$line" ;;
            "lkl-wifi: FAIL"*|"lkl-wifi: auth failed"*)
                fail "$line" ;;
            "lkl-wifi: up generation="*) events=$events/up; up=${line##*=} ;;
            "lkl-wifi: joined="*) events=$events/joined; up=; holding= ;;
            "lkl-wifi: rekeys="*) rekey=$line ;;
            "lkl-wifi: holding body after 32768") holding=yes ;;
            "lkl-wifi: down") events=$events/down; up= ;;
        esac
    done <"$log"
    # The log may contain any prefix of the transitions requested so far.
    case "$expected" in
        ""|"$events"*) ;;
        *) fail "unexpected link change" ;;
    esac
}
check() {
    scan
    alive "$pid" || fail "lkl-wifi exited"
    if test -n "$fixed" && test "$up" != "$fixed"; then
        fail "link changed during rekey"
    fi
}
phase() {
    if test -n "$pid"; then check; fi
    echo "WF0-$1" >&4
    read -r answer && test "$answer" = go || fail "missing go for $1"
    if test -n "$pid"; then check; fi
}
lease() {
    while :; do
        check
        if test -n "$up" && grep -q 'link=up .*lease=active' "$net"; then
            return
        fi
        pause
    done
}
launch() {
    expected=/up
    : >"$log"
    mkfifo "$log.gate"
    /opt/lkl/lkl-wifi hwsim "$1" "$seed" <"$log.gate" >"$log" 2>&1 &
    pid=$!
    exec 3>"$log.gate"
}
url=http://192.0.2.1:8080/payload?pass
fetch() {
    lease
    file=/tmp/body$1
    if test "$mode" = kill && test "$1" = 1; then file=/tmp/prefix; fi
    : >"$file"
    /bin/busybox wget -q -O "$file" "$url=$1" &
    client=$!
    while :; do
        check
        alive "$client" || break
        if test "$file" = /tmp/prefix && test -n "$holding" && test -s "$file"; then
            return
        fi
        pause
    done
    wait "$client" || fail "wget failed"
    client=
    test "$file" != /tmp/prefix || fail "prefix wget exited"
    /bin/busybox sha256sum "$file"
}
rekey_to() {
    previous=$rekey
    echo "$1" >&3
    while :; do
        check
        if test "$rekey" != "$previous"; then
            test "$rekey" = "lkl-wifi: rekeys=$2 generation=$fixed" || fail "unexpected $rekey"
            return
        fi
        pause
    done
}
if test -n "${WF0_HELPERS_ONLY:-}"; then return 0; fi
if test "$mode" = interrupt; then launch dhcp; else launch "$mode"; fi
fetch 1
phase live
if test "$mode" = kill; then
    alive "$client" || fail "prefix wget exited"
    test -n "$holding" || fail "lost held response"
    kill -9 "$pid"
    status=0
    wait "$pid" || status=$?
    pid=
    echo wifi_exit=$status
    test "$status" = 137 || fail "lkl-wifi exit $status after kill"
    scan
    exec 3>&-
    phase down
    kill -9 "$client" 2>/dev/null || :
    status=0
    wait "$client" || status=$?
    client=
    test "$status" != 0 || fail "prefix wget succeeded"
    test "$(stat -c %s /tmp/prefix)" -le 32768 || fail "oversized prefix"
    log=/tmp/second.log
    launch dhcp
    fetch 2
    phase fresh
elif test "$mode" = reconnect; then
    fixed=$up
    rekey_to gtk '1 gtk=1 ptk=0'
    phase gtk
    rekey_to ptk '2 gtk=1 ptk=1'
    fetch 2
    phase ptk
    fixed=
    expected=$expected/joined/down
    echo loss >&3
    while test "$events" != "$expected"; do pause; check; done
    phase down
    expected=$expected/up
    echo resume >&3
    fetch 3
    phase fresh
fi
expected=$expected/joined
if test "$mode" = interrupt; then
    # Keep the FIFO open through wait so EOF cannot race SIGTERM.
    kill -TERM "$pid"
    status=0
    wait "$pid" || status=$?
    pid=
    echo wifi_exit=$status
    test "$status" = 1 || fail "lkl-wifi exit $status after TERM"
    scan interrupted
else
    echo q >&3
    while alive "$pid"; do scan; pause; done
    wait "$pid" || fail "lkl-wifi exit $?"
    pid=
    scan
fi
test "$events" = "$expected" || fail "missing pump shutdown"
exec 3>&-
trap - EXIT
echo WF0-finished >&4
"""


def _wifi_snapshot(m, up):
    reports = (run(m, "net"), run(m, "linux /bin/cat /proc/lumen/net"))
    generations = []
    for report in reports:
        _wifi_privacy(report)
        [sample] = re.findall(r"^(?:net: )?(tap attached=.*)$", report, re.MULTILINE)
        assert f"tap attached={int(up)} " in sample, sample
        link = "up" if up else "down"
        assert f"link={link} mac=02:00:00:**:**:00 mode=dhcp " in sample, sample
        if up:
            assert (
                "address=192.0.2.2/24 router none dns none lease=active server=192.0.2.1 " in sample
            ), sample
            assert min(_tap_counter(sample, key) for key in ("rx", "tx")) > 0, sample
        else:
            assert "address=none router none dns none lease=none server=none " in sample, sample
            assert "rx_depth=0 tx_depth=0 " in sample, sample
        generations.append(
            (_tap_counter(sample, "generation"), _tap_counter(sample, "address_generation"))
        )
    first, last = generations
    assert first == last, ("unexpected link change", generations)
    return last


def _wifi_records(phase, records):
    if phase in ("gtk", "ptk"):
        assert not records, records
        return
    lease = "192.0.2.2/24 router none dns none"
    expected = "deconfigured" if phase in ("down", "finished") else lease
    assert records == [expected], records


def _wifi_log(log, mode):
    _wifi_privacy(log)
    assert "lkl-wifi: FAIL" not in log, log
    if mode == "interrupt":
        assert log.splitlines().count("lkl-wifi: interrupted") == 1, log
        assert "map=empty" not in log, log
    else:
        assert "lkl-wifi: interrupted" not in log, log
    generations = [
        int(n) for n in re.findall(r"^lkl-wifi: up generation=(\d+)$", log, re.MULTILINE)
    ]
    assert generations and generations[0] > 0 and generations == sorted(set(generations)), log
    if mode == "kill":
        _association(log)
        # Earlier generations may have joined. SIGKILL must interrupt the
        # generation that served the prefix, without orderly teardown.
        active = log.rsplit("lkl-wifi: up generation=", 1)[1]
        assert "holding body after 32768" in active and "joined=" not in active, log
        assert "halted=" not in log, log
        return
    sessions = log.split("lkl-wifi: down\n")
    if mode == "reconnect":
        before, after = sessions
        assert "lkl-wifi: up generation=" in after and "rekeys=" not in after, log
        # Both completions must belong to one uninterrupted attachment.
        attachments = before.split("lkl-wifi: up generation=")[1:]
        [active] = [part for part in attachments if "rekeys=" in part]
        generation = active.splitlines()[0]
        assert active.partition("lkl-wifi: joined=")[0].count("rekeys=") == 2, log
        assert re.findall(r"^lkl-wifi: rekeys=(.*)$", log, re.MULTILINE) == [
            f"1 gtk=1 ptk=0 generation={generation}",
            f"2 gtk=1 ptk=1 generation={generation}",
        ], log
    else:
        assert len(sessions) == 1, log
    for session in sessions:
        _association(session)
        assert "tap=eth0 mac=02:00:00:**:**:00 addresses=none aggregation=off" in session
        assert re.search(r"joined=2 tx=[1-9]\d* rx=[1-9]\d*", session), session
        assert re.search(
            r"capture discover=[1-9]\d* offer=[1-9]\d* request=[1-9]\d* ack=[1-9]\d* "
            r"tcp=[1-9]\d* reply=[1-9]\d*",
            session,
        ), session
    if mode != "interrupt":
        assert "lkl-wifi: map=empty halted=1" in log, log


def _wifi_traffic(boot, tmp_path, disk, mode):
    from lumen_harness.gui import confirmed_keys, type_confirmed
    from lumen_harness.klog import STAMP
    from lumen_harness.screen import expect_screen

    script = tmp_path / "wifi.sh"
    script.write_text(_WIFI_SCRIPT)
    debugfs(disk, f'write "{script}" /opt/lkl/wifi.sh', write=True)
    m = _wifi_guest(boot, disk)
    seed = secrets.randbits(32)
    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    serial_start = start = len(m.output)
    type_confirmed(m, f"linux /bin/sh /opt/lkl/wifi.sh {mode} {seed}\n")

    phases = ["live"]
    if mode == "reconnect":
        phases.extend(["gtk", "ptk"])
    if mode in ("kill", "reconnect"):
        phases.extend(["down", "fresh"])
    generation = (0, 0)
    for phase in [*phases, "finished"]:
        found = expect_screen(m, rf"^WF0-({phase}|failed .*)$", 300)
        assert found[1] == phase, (found[1], run(m, "linux /bin/cat /tmp/result"))
        current = _wifi_snapshot(m, phase not in ("down", "finished"))
        if phase in ("gtk", "ptk"):
            assert current == generation
        else:
            assert current[0] > generation[0]
        generation = current
        records = re.findall(rf"{STAMP} INFO  net: eth0 dhcp ([^\n]+)\n", m.output[start:])
        _wifi_records(phase, records)
        start = len(m.output)
        if phase != "finished":
            type_confirmed(m, "go\n")
    expect_screen(m, r"linux: /bin/sh exit=0 ", 60)
    result = run(m, "linux /bin/cat /tmp/result")
    for number in {"dhcp": [1], "interrupt": [1], "kill": [2], "reconnect": [1, 2, 3]}[mode]:
        digest = hashlib.sha256()
        for index in range(2048):
            digest.update(hashlib.sha256(struct.pack(">III", seed, number, index)).digest())
        assert f"{digest.hexdigest()}  /tmp/body{number}" in result.splitlines(), result
    _wifi_log(run(m, "linux /bin/cat /tmp/first.log"), mode)
    if mode == "interrupt":
        assert "wifi_exit=1" in result.splitlines(), result
    if mode == "kill":
        assert "wifi_exit=137" in result.splitlines(), result
        _wifi_log(run(m, "linux /bin/cat /tmp/second.log"), "dhcp")
    _wifi_privacy(m.output[serial_start:])
    return m


def test_wifi_dhcp(boot, tmp_path, lkl_disk):
    """Check DHCP, wget and both captures, then reject a corrupt console download."""
    m = _wifi_traffic(boot, tmp_path, lkl_disk, "dhcp")
    _console_session(m, "corrupt")


def test_wifi_interrupt(boot, tmp_path, lkl_disk):
    """SIGTERM after a live transfer interrupts once, exits 1 and releases TAP."""
    _wifi_traffic(boot, tmp_path, lkl_disk, "interrupt")


def test_wifi_reconnect(boot, tmp_path, lkl_disk):
    """Preserve one lease across GTK and PTK, then require withdrawal and a fresh generation."""
    _wifi_traffic(boot, tmp_path, lkl_disk, "reconnect")


def test_wifi_kill_and_reuse(boot, tmp_path, lkl_disk):
    """Check reuse, both kill paths and clean quit before association and at both prompts."""
    m = _wifi_traffic(boot, tmp_path, lkl_disk, "kill")
    for mode in ("early-q", "traffic", "a3", "q", "a3-q"):
        _console_session(m, mode)


_WIFI = "/opt/lkl/lkl-wifi"


def _clear_vt(m, vt=1):
    from lumen_harness.gui import confirmed_keys
    from lumen_harness.screen import expect_screen

    confirmed_keys(m, ["alt", f"f{vt}"], "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")


def _summary(m):
    from lumen_harness.screen import read_screen

    text = read_screen(m).text
    _wifi_privacy(text)
    summary = text.split("linux: ", 1)[0].rstrip()
    assert summary.startswith("lkl-wifi: rng ready mac=02:00:00:**:**:00")
    assert len(summary.splitlines()) <= 12
    assert all(len(line) <= 78 for line in summary.splitlines())
    return summary


def _console_session(m, mode):
    """Use the console client in the same boot as the WF0 scripted run."""
    from lumen_harness.gui import confirmed_keys
    from lumen_harness.klog import STAMP
    from lumen_harness.screen import expect_screen

    def records(start):
        return re.findall(rf"{STAMP} INFO  net: eth0 dhcp ([^\n]+)\n", m.output[start:])

    _clear_vt(m)
    old = _wifi_snapshot(m, False)
    start = len(m.output)
    if mode == "early-q":
        # Hold selection in hwsim so association cannot win the race against q.
        confirmed_keys(m, f"linux {_WIFI} hwsim join 192.0.2.1 early-q\n")
        expect_screen(m, "^lkl-wifi: fixture holding join$", 300)
        confirmed_keys(m, "q\n")
        expect_screen(m, rf"^linux: {_WIFI} exit=0 leaked_frames=-?\d+$", 300)
        summary = _summary(m)
        assert "fetch hashes=0 failures=0" in summary and "map=empty halted=1" in summary
        assert "COMPLETED" not in summary and _wifi_snapshot(m, False) == old
        assert not records(start)
        _wifi_privacy(m.output[start:])
        return
    # An extra Enter during association must leave the owner running.
    confirmed_keys(m, f"linux {_WIFI} hwsim join 192.0.2.1\n\n")
    expect_screen(m, "^wifi> *$", 300)
    summary = _summary(m)
    assert re.search(r"COMPLETED WPA2-PSK CCMP pmf=[01] tap eth0 up dhcp 192\.0\.2\.2", summary)
    assert "fetch 65536 sha256 ok hashes=1 failures=0" in summary
    live = _wifi_snapshot(m, True)
    assert live[0] > old[0]
    _wifi_records("live", records(start))
    start = len(m.output)
    status = "exit=137 signal=9"
    if mode == "corrupt":
        confirmed_keys(m, "corrupt\n")
        status = "exit=1"
    else:
        a3 = mode in ("a3", "a3-q")
        confirmed_keys(m, "a3\n" if a3 else "traffic\n")
        prompt = "a3" if a3 else "wifi"
        checked = 2 if a3 else 1
        line = expect_screen(
            m,
            rf"^lkl-wifi: traffic prefix=32768 hashes={checked}\n"
            rf"(linux busybox kill -9 (\d+))\n{prompt}>",
            300,
        )
        assert _WIFI in run(m, f"linux /bin/busybox readlink /proc/{line[2]}/exe").splitlines()
        assert _wifi_snapshot(m, True) == live
        if mode == "traffic":
            _clear_vt(m, 2)
            confirmed_keys(m, line[1] + "\n")
            expect_screen(m, "linux: busybox exit=0 ", 60)
            confirmed_keys(m, ["alt", "f1"])
        elif mode == "a3":
            confirmed_keys(m, line[1] + " extra\n")
            expect_screen(m, r"^lkl-wifi: invalid command\na3> *$")
            assert _wifi_snapshot(m, True) == live
            confirmed_keys(m, line[1] + "\n")
        else:
            status = "exit=0"
            confirmed_keys(m, "q\n")
    expect_screen(m, rf"^linux: {_WIFI} {status} leaked_frames=-?\d+$", 300)
    if mode == "corrupt":
        summary = _summary(m)
        assert "hashes=1 failures=1" in summary and "first failure: fetch (digest)" in summary
    if mode in ("q", "a3-q"):
        summary = _summary(m)
        assert f"hashes={checked} failures=0" in summary and "map=empty halted=1" in summary
    assert _wifi_snapshot(m, False)[0] > live[0]
    _wifi_records("down", records(start))
    _wifi_privacy(m.output[start:])


def test_wifi_firmware_order(boot, tmp_path, artifacts, lkl_disk):
    """No probe until both files survive staging and Linux's firmware loader."""
    from lumen_harness.netfix import NetFixture

    cases = {
        "missing-file": "file",
        "missing-entry": "entry",
        "short": "size",
        "version": "version",
        "header": "version",
        "hash": "hash",
        "pin": "pin",
        "device-error": None,
        "late-device-error": None,
        "ok": None,
    }
    modules = []

    def module(name, data):
        path = tmp_path / name
        path.write_bytes(data)
        modules.append((f"0400:{name}", path))

    for case in cases:
        manifest = "version 89.d2579d43.0\n" if case != "header" else "version 88.d2579d43.0\n"
        fw = bytes(4) + b"IWL\n" + bytes(80)
        fw += struct.pack("<5I", 36, 12, 89, 0xD2579D43, int(case == "version"))
        for suffix, body in [("ucode", fw), ("pnvm", bytes(range(256)) * 17)]:
            name = f"{case}.{suffix}"
            digest = hashlib.sha256(body).hexdigest()
            if suffix == "pnvm":
                if case == "missing-entry":
                    break
                if case == "pin":
                    name = "wrong-name.pnvm"
                if case == "hash":
                    digest = "0" * 64
            manifest += f"{name} {len(body)} {digest}\n"
            if suffix == "ucode" or case != "missing-file":
                module(name, body[:-1] if suffix == "pnvm" and case == "short" else body)
        module(case, manifest.encode())

    with NetFixture(apk_repository=False, artifacts=artifacts) as net:
        m = _igb_guest(boot, tmp_path, lkl_disk, net, modules=modules)
        before = _sample(run(m, "passthrough"), IGB_BDF)
        for args in ("scan ok", "join 192.0.2.1 ok"):
            out = run(m, f"linux {_WIFI} {args}")
            assert out.startswith("lkl-wifi: invalid arguments\n") and " exit=1 " in out
            assert _sample(run(m, "passthrough"), IGB_BDF) == before
        # Only igb is reserved. The real scan finds no free 0000:00:14.3
        # and must refuse before opening the group.
        out = run(m, f"linux {_WIFI} scan", timeout=300)
        assert "FAIL VFIO (not reserved or busy)" in out and f"linux: {_WIFI} exit=1 " in out
        assert "lkl-wifi: bind " not in out and _sample(run(m, "passthrough"), IGB_BDF) == before
        out = run(m, f"linux {_WIFI} igb-order wrong-device", timeout=300)
        assert "FAIL PCI (identity or hold)" in out and f"linux: {_WIFI} exit=1 " in out
        assert "lumen-hold" not in out and "lkl-wifi: bind " not in out
        before = _idle(m, before, IGB_BDF)
        # Two consecutive clean probes prove reuse after the failure cases.
        for case in [*cases, "ok"]:
            out = run(m, f"linux {_WIFI} igb-order {case}", timeout=300)
            hold = "lkl-wifi: lumen-hold driver=none netdev=none"
            assert out.count(hold) == 2, out
            if reason := cases[case]:
                _, middle, last = out.split(hold)
                assert f"FAIL firmware ({reason})" in middle, out
                assert "lkl-wifi: bind " not in out and f"linux: {_WIFI} exit=1 " in last
            elif case in ("device-error", "late-device-error"):
                error = "lkl-wifi: device-error device-reset"
                unbind = "lkl-wifi: unbind igb driver=none state=open bound=0"
                assert out.count("lkl-wifi: device-error ") == 1
                assert out.splitlines().count(error) == 1
                bind = out.index("lkl-wifi: bind igb")
                assert bind < out.index(error) < out.index(unbind)
                if case == "late-device-error":
                    assert bind < out.index("lkl-wifi: FAIL PCI (fixture)") < out.index(error)
                else:
                    assert "lkl-wifi: FAIL" not in out
                assert "igb up" not in out and "map=empty halted=1" not in out
                assert f"linux: {_WIFI} exit=1 " in out
            else:
                expected = [
                    hold,
                    "lkl-wifi: test_firmware ok.ucode bytes=108 ok",
                    "lkl-wifi: test_firmware ok.pnvm bytes=4352 ok",
                    hold,
                    "lkl-wifi: bind igb",
                    "lkl-wifi: igb up carrier=1",
                    "lkl-wifi: unbind igb driver=none state=open bound=0",
                    "lkl-wifi: map=empty halted=1",
                ]
                assert [line for line in out.splitlines() if line in expected] == expected, out
                assert f"linux: {_WIFI} exit=0 " in out
            before = _idle(m, before, IGB_BDF)


def _fixture(text):
    """Mirror wifi_fixture. Only the random ID may cross the command line."""
    token = re.search(r"fixture id=([0-9a-f]{8})", text)[1]
    digest = hashlib.sha256(bytes.fromhex(token)).hexdigest()
    return token, "n" + digest[:10] + "z", "d" + digest[10:20] + "y", digest[20:36]


def _audit(m, token):
    out = run(m, f"linux {_WIFI} --scan-secret {token}", timeout=300)
    assert re.search(r"secret-scan files=[1-9]\d* hits=0 errors=0", out)
    assert f"linux: {_WIFI} exit=0 " in out


def _audit_control(m):
    # Four distinct bytes with hex letters exercise parsing and byte order.
    # Split writes to fit the binary PMK in the serial shell's 160-byte line.
    token, name, decoy, key = _fixture("fixture id=c0ffee42")
    pmk = hashlib.pbkdf2_hmac("sha1", key.encode(), name.encode(), 4096, 32)
    paths = []
    for i, data in enumerate(
        (name.encode(), decoy.encode(), key.encode(), pmk, pmk.hex().encode())
    ):
        root = "/tmp" if i % 2 else "/dev/shm"
        path = f"{root}/wf3-{i}"
        paths.append(path)
        for start in range(0, len(data), 16):
            chunk = "".join(f"\\{byte:03o}" for byte in data[start : start + 16])
            script = f'printf "{chunk}" >>{path}'
            assert "exit=0 " in run(m, f"linux /bin/sh -c '{script}'")
    out = run(m, f"linux {_WIFI} --scan-secret {token}", timeout=300)
    assert re.search(rf"secret-scan files=[1-9]\d* hits={len(paths)} errors=0", out)
    assert f"linux: {_WIFI} exit=1 " in out
    _audit(m, "00000000")  # The five files must match only the planted ID.
    assert "exit=0 " in run(m, "linux /bin/busybox rm " + " ".join(paths))
    _audit(m, token)


@dataclass
class _PromptProgress:
    # Only static labels may enter the failure report.
    case: str = "setup"
    step: str = "boot"


def _private_frame(m, fifo):
    """QMP writes the PNG into a pipe. Never save pixels containing the echoed name."""
    import io
    import threading

    from PIL import Image

    data = bytearray()
    errors = []

    def capture():
        try:
            data.extend(fifo.read_bytes())
        except OSError as exc:
            errors.append(exc)

    reader = threading.Thread(target=capture, daemon=True)
    reader.start()
    m.qmp().command("screendump", filename=str(fifo), format="png")
    reader.join(timeout=10 * m.timeout_scale)
    assert not reader.is_alive()
    if errors:
        raise errors[0]
    with Image.open(io.BytesIO(data)) as frame:
        return frame.convert("RGB")


def _wait_frame(m, fifo, changed):
    import time

    deadline = time.monotonic() + 20 * m.timeout_scale
    while time.monotonic() < deadline:
        frame = _private_frame(m, fifo)
        if changed(frame):
            return frame
        time.sleep(0.05)
    raise AssertionError("missing VT redraw")


def _private_keys(m, value):
    from lumen_harness.gui import confirmed_keys, poll
    from test_input import events

    start = int(events(m, "kbd events 1")[-1][0])
    confirmed_keys(m, value)
    # IRQ counts may lead the decoded history on a busy guest.
    end = start + 2 * len(value)
    rows, ready = poll(
        m, lambda: events(m, "kbd events 128"), lambda r: r and int(r[-1][0]) >= end, 10
    )
    assert ready and len(rows) >= 2 * len(value)
    for seq, code, _, text, _, _ in rows:
        if int(seq) > start:
            assert code == "redacted" and text == "-"
    assert int(rows[-1][0]) == end


def _wifi_scan(m, progress):
    from lumen_harness.gui import confirmed_keys
    from lumen_harness.screen import expect_screen, read_screen

    _clear_vt(m, 2)
    start = len(m.output)
    progress.step = "start scan"
    if progress.case in ("verbose-failure", "verbose-interrupt"):
        confirmed_keys(m, f"linux {_WIFI} hwsim scan --verbose failure\n")
        for page, (first, end) in enumerate(((0, 7), (7, 17), (17, 27), (27, 29)), 1):
            progress.step = f"driver page {page}"
            address = r"base HW address: aa:bb:cc:\*\*:\*\*:"
            expect_screen(m, rf"{address}{first:02x}[\s\S]+more \(Enter\)", 180)
            text = read_screen(m).text
            _wifi_privacy(text)
            assert "first failure:" not in text and "exit=" not in text
            suffixes = ["ff", "ff"] if first == 0 else []
            assert re.findall(address + r"([0-9a-f]{2})", text) == suffixes + [
                f"{i:02x}" for i in range(first, end)
            ]
            if first == 0:
                assert "Direct firmware load" in text and "device-error device-reset" in text
            if page == 2 and progress.case == "verbose-interrupt":
                progress.step = "interrupt driver page 2"
                confirmed_keys(m, ["ctrl", "c"])
                expect_screen(m, rf"^linux: {_WIFI} exit=1 ", 180)
                text = read_screen(m).text
                assert "lkl-wifi: interrupted" in text
                assert "lkl-wifi: diagnostics skipped=15" in text
                assert "first failure: device-error device-reset" in text
                assert re.findall(address + r"([0-9a-f]{2})", text) == [
                    f"{i:02x}" for i in range(first, end)
                ]
                return
            if end == 29:
                assert "3 more lines dropped" in text
            confirmed_keys(m, "\n")
        progress.step = "failure summary"
        expect_screen(m, rf"first failure: device-error device-reset\nlinux: {_WIFI} exit=1 ", 180)
        return
    verbose = progress.case in ("verbose", "verbose-late-failure")
    arg = " --verbose" if verbose else ""
    if progress.case == "verbose-late-failure":
        arg += " late-failure"
    confirmed_keys(m, f"linux {_WIFI} hwsim scan{arg}\n")
    if verbose:
        progress.step = "driver page"
        expect_screen(m, r"more \(Enter\)", 180)
        output = read_screen(m).text
        assert output.count("base HW address: aa:bb:cc:**:**:ff") == 2
        assert "OTP minor version: 0x42" in output
        assert (
            "Direct firmware load for iwlwifi-so-a0-gf-a0-89.ucode failed with error -2" in output
        )
        confirmed_keys(m, "\n")
        if progress.case == "verbose-late-failure":
            progress.step = "reset after driver page"
            assert "lkl-wifi: rng ready" in output and "device-error" not in output
            expect_screen(
                m,
                r"device-error device-reset\nTimeout waiting for PNVM load!\nlkl-wifi: more \(Enter\)",
                180,
            )
            assert "alpha2=" not in read_screen(m).text
            confirmed_keys(m, "\n")
            progress.step = "late reset summary"
            expect_screen(
                m, rf"first failure: device-error device-reset\nlinux: {_WIFI} exit=1 ", 180
            )
            return
        progress.step = "channel page"
        expect_screen(m, r"alpha2=\S{2}\n(?:channel \d+ flags=0x[0-9a-f]+\n){11}lkl-wifi: more", 60)
        confirmed_keys(m, "\n")
        progress.step = "results page"
        expect_screen(m, r"scan count=2[\s\S]+more \(Enter\)", 180)
        confirmed_keys(m, "\n")
    progress.step = "scan summary"
    expect_screen(m, rf"linux: {_WIFI} exit=0 ", 180)
    screen = _summary(m)
    assert "scan count=2" in screen
    assert sorted(re.findall(r"^2\.4 GHz signal=-?\d+ dBm SSID=(\S+)$", screen, re.MULTILINE)) == [
        "d**********y",
        "n**********z",
    ]
    _, name, decoy, _ = _fixture(screen)
    transcript = m.output[start:]
    _wifi_privacy(transcript)
    for forbidden in (name, decoy, "rejected-record", "lkl-wifi: kernel", "associated with"):
        assert forbidden not in transcript
    if not verbose:
        assert "base HW address" not in transcript and "Direct firmware load" not in transcript


def _invalid_commands(m, progress):
    from lumen_harness.gui import confirmed_keys, poll
    from lumen_harness.screen import read_screen

    rejected = "lkl-wifi: invalid command"

    def at_prompt(screen):
        if screen.cursor is None:
            return False
        col, row = screen.cursor
        return col == len("wifi> ") and screen.rows[row].rstrip() == "wifi>"

    progress.step = "command prompt after audit"
    screen, ready = poll(m, lambda: read_screen(m), at_prompt, 30)
    assert ready
    for label, command in (("unknown", "zz"), ("overflow", "x" * 64)):
        progress.step = f"{label} command echo"
        start = screen.cursor[1]
        assert rejected not in screen.rows[start:]
        confirmed_keys(m, command)

        def echoed(view, start=start, command=command):
            # term text trims and separates physical rows, including a wrapped echo.
            return "".join(view.rows[start:]).rstrip() == "wifi> " + command

        _, ready = poll(m, lambda: read_screen(m), echoed, 30)
        assert ready
        progress.step = f"{label} command rejection"
        confirmed_keys(m, "\n")
        screen, ready = poll(m, lambda: read_screen(m), at_prompt, 30)
        assert ready and screen.cursor[1] > start
        assert screen.rows[start:].count(rejected) == 1
        assert screen.rows[screen.cursor[1] - 1] == rejected


def _wifi_prompt_case(m, fifo, progress):
    from lumen_harness.gui import confirmed_keys
    from lumen_harness.screen import CELL_W, GRID_X, cursor_box, expect_screen, read_screen
    from test_input import events

    unsupported = {
        "sae-only": "network unsupported WPA3-only",
        "8021x-only": "network unsupported 802.1X",
        "tkip-only": "network unsupported cipher",
        "open": "network unsupported open",
        "missing": "no match",
    }
    case = progress.case
    mode = case if case == "twin" or (case in unsupported and case != "missing") else "psk"
    invalid = case in ("long-name", "nonprintable", "partial-eof")
    # Kernel logs go to VT1. In particular the serial audit can log frame
    # accounting between the first wifi> prompt and the echoed command.
    _clear_vt(m, 2)
    start = len(m.output)
    progress.step = "SSID prompt"
    confirmed_keys(m, f"linux {_WIFI} hwsim prompt {mode}\n")
    expect_screen(m, r"^lkl-wifi: SSID\? *$", 180)
    screen = read_screen(m)
    token, name, decoy, key = _fixture(screen.text)
    typed = "x" + name[1:] if case == "missing" else name
    if case == "long-name":
        typed = name * 3
    progress.step = "SSID history"
    x, y, _, bottom = cursor_box(screen)
    blank = _private_frame(m, fifo)
    _private_keys(m, typed)

    # Do not use term text until the clear has erased the echoed name.
    progress.step = "SSID echo"
    cells = [(x + i * CELL_W, y, x + (i + 1) * CELL_W, bottom) for i in range(1, len(typed))]
    _wait_frame(m, fifo, lambda frame: all(frame.crop(c) != blank.crop(c) for c in cells))
    progress.step = "SSID redraw"
    if case == "nonprintable":
        confirmed_keys(m, ["ctrl", "g"])
    confirmed_keys(m, ["ctrl", "d"] if case == "partial-eof" else "\n")
    # The first line changes from the fixture ID to the masked redraw.
    # A refusal or the key prompt may already occupy the second line.
    header = (GRID_X, y - (bottom - y), x, y)
    _wait_frame(m, fifo, lambda frame: frame.crop(header) != blank.crop(header))
    if not invalid:
        expect_screen(m, rf"^lkl-wifi: SSID {typed[0]}\*{{10}}z$", 30)
    entered = key
    success = case in ("psk", "twin")
    if invalid or case in unsupported:
        progress.step = "SSID refusal"
        reason = "FAIL SSID (invalid or cancelled)" if invalid else unsupported[case]
        expect_screen(m, "lkl-wifi: " + re.escape(reason))
        expect_screen(m, "lkl-wifi: termios restored")
        assert "passphrase?" not in read_screen(m).text
    else:
        progress.step = "key prompt"
        expect_screen(m, r"^lkl-wifi: passphrase\? *$")
        before = read_screen(m)
        cursor = cursor_box(before)

        def row(frame):
            frame.paste((0, 0, 0), cursor)
            return frame.crop((GRID_X, cursor[1], frame.width - GRID_X, cursor[3]))

        pixels = row(_private_frame(m, fifo))
        if case == "short":
            entered = key[:7]
        elif case == "long":
            entered = key * 4
        elif case == "wrong":
            entered = key + "x"
        progress.step = "key history"
        _private_keys(m, entered)
        progress.step = "echo off"
        assert row(_private_frame(m, fifo)) == pixels
        progress.step = "termios restore"
        finish = {
            "cancel": ["ctrl", "c"],
            "quit": ["ctrl", "backslash"],
            "suspend": ["ctrl", "z"],
            "eof": ["ctrl", "d"],
        }
        confirmed_keys(m, finish.get(case, "\n"))
        expect_screen(m, "lkl-wifi: termios restored", 60)
        if case in ("cancel", "quit", "suspend"):
            expect_screen(m, "^lkl-wifi: interrupted$")
        progress.step = "key row after restore"
        assert row(_private_frame(m, fifo)) == pixels
        assert before.rows[before.cursor[1]] == read_screen(m).rows[before.cursor[1]]
        rows = events(m, "kbd events 128")
        presses = "".join(t.strip("'") for _, _, a, t, _, _ in rows if a == "press" and t != "-")
        assert entered not in presses and name not in presses
        assert sum(r[1] == "redacted" and r[3] == "-" for r in rows) >= min(120, 2 * len(entered))
        if success or case == "wrong":
            progress.step = "live restored echo"
            expect_screen(m, r"passphrase=unset\nlkl-wifi: more \(Enter\)")
            confirmed_keys(m, "zz")
            expect_screen(m, "^zz$")
            confirmed_keys(m, "\n")
            progress.step = "association"
            if success:
                expect_screen(m, "^wifi> *$", 300)
                summary = _summary(m)
                assert "scan count=2" in summary and "ap radio=0 authorized" in summary
                assert "COMPLETED WPA2-PSK CCMP" in summary and "fetch 65536 sha256 ok" in summary
                progress.step = "live audit"
                _audit(m, token)
                _invalid_commands(m, progress)
                progress.step = "quit after invalid commands"
                confirmed_keys(m, "q\n")
            else:
                expect_screen(m, "^lkl-wifi: auth failed$", 300)
    progress.step = "exit"
    expect_screen(m, rf"linux: {_WIFI} exit={0 if success else 1} ", 180)
    progress.step = "shell echo"
    confirmed_keys(m, "visible")
    expect_screen(m, "^lumen> visible$")
    confirmed_keys(m, ["ctrl", "c"])
    progress.step = "post-exit audit"
    if case not in unsupported:
        _audit(m, token)
    progress.step = "serial privacy"
    _wifi_privacy(m.output[start:])
    for value in {key, entered}:
        pmk = hashlib.pbkdf2_hmac("sha1", value.encode(), name.encode(), 4096, 32)
        for forbidden in (name, typed, decoy, value, pmk.hex()):
            assert forbidden not in m.output


def test_wifi_prompt(boot, tmp_path, lkl_disk, monkeypatch):
    """Suppress even failing transcripts, keyboard diagnostics and register traces on disk."""
    progress = _PromptProgress()
    try:
        _wifi_prompt(boot, tmp_path, lkl_disk, monkeypatch, progress)
    except (Exception, pytest.fail.Exception) as exc:  # noqa: BLE001 - suppress private text
        # Never attach the original exception, screen, key labels or locals.
        failure = type(exc).__name__
    else:
        return
    pytest.fail(
        f"Wi-Fi case={progress.case} step={progress.step} ({failure}, transcript suppressed)",
        pytrace=False,
    )


def _wifi_prompt(boot, tmp_path, lkl_disk, monkeypatch, progress):
    import io

    from lumen_harness.gui import confirmed_keys
    from lumen_harness.screen import expect_screen, read_screen

    read_loop = Machine._read_loop
    options = Machine.options

    def private_options(self, vars_file):
        opts = options(self, vars_file)
        opts.log_file = None
        return opts

    def private_read(self, stream, log, keep):
        read_loop(self, stream, io.BytesIO(), keep)

    monkeypatch.setattr(Machine, "options", private_options)
    monkeypatch.setattr(Machine, "_read_loop", private_read)
    m = _wifi_guest(boot, lkl_disk)
    progress.step = "invalid arguments"
    for args in ("scan --scan-secret 00000000", "join 192.0.2.1 --scan-secret 00000000"):
        assert "invalid arguments" in run(m, f"linux {_WIFI} {args}")
    progress.step = "serial refusal"
    command = f"{_WIFI} hwsim prompt psk"
    assert "foreground VT required" in run(m, "linux " + command)
    # Differing VT numbers cannot be opened by path. Exercise those and a
    # background pgrp through the same device/group comparison as the ioctls.
    progress.step = "VT selftest"
    assert "vt-checks=ok" in _run(m, "wifi", " --selftest")
    for step, script in (
        ("stdin pipe", f"echo x | {command}"),
        ("stdout pipe", f"set -o pipefail; {command} | busybox cat"),
        ("background", f"set -m; {command} </dev/tty & wait"),
    ):
        progress.step = step
        _clear_vt(m)
        confirmed_keys(m, f"linux /bin/sh -c '{script}'\n")
        expect_screen(m, "foreground VT required", 60)
        status = "" if step == "background" else "1 "
        expect_screen(m, f"linux: /bin/sh exit={status}")
        assert "SSID?" not in read_screen(m).text
    progress.step = "audit positive control"
    _audit_control(m)
    progress.step = "frame pipe"
    fifo = tmp_path / "frame"
    os.mkfifo(fifo)
    for case in (
        "scan",
        "verbose",
        "verbose-failure",
        "verbose-interrupt",
        "verbose-late-failure",
        "long-name",
        "nonprintable",
        "partial-eof",
        "open",
        "sae-only",
        "8021x-only",
        "tkip-only",
        "missing",
        "short",
        "long",
        "cancel",
        "quit",
        "suspend",
        "eof",
        "wrong",
        "psk",
        "twin",
    ):
        progress.case = case
        progress.step = "clear VT"
        if case == "scan" or case.startswith("verbose"):
            _wifi_scan(m, progress)
        else:
            _wifi_prompt_case(m, fifo, progress)
