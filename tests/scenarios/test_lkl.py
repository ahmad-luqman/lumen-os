"""The pinned Linux Kernel Library runs in a userspace process on Lumen (#732)."""

import hashlib
import os
import re
import stat
import subprocess
import sys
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
    for name in ("lkl-boot", "lkl-disk", "lkl-disk-vfio-pci", "lkl-kunit", "lkl-net"):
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
/opt/lkl/lkl-net -n noiommu0@{IGB_BDF} >"$log" 2>&1 &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || :; cat "$log"' EXIT
while ! grep -q '^lkl-net: tap=' "$log"; do kill -0 "$pid"; done
while ! grep -q 'link=up .*mode=dhcp .*lease=active' /proc/lumen/net; do kill -0 "$pid"; done
cat /proc/lumen/net
/bin/busybox wget -q -O "/tmp/$file" "http://10.0.2.100/$file"
echo "$digest  /tmp/$file" | /bin/busybox sha256sum -c -
/bin/busybox sha256sum "/tmp/$file"
for queue in rx tx; do
    while ! grep -q "igb_msix_ring .*-$queue-0 count=1" "$log"; do kill -0 "$pid"; done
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
    while ! test -s /tmp/traffic.bin; do require_traffic; kill -0 "$pid"; done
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


def _igb_live(output: str, before: dict[str, str], baseline: str) -> dict[str, str]:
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


# SPIKE(#729-p5) Allow the same igb fixture to exercise BAR positional I/O.
def _igb_guest(boot, tmp_path: Path, lkl_disk: Path, net, *, cmdline=None) -> Machine:
    from lumen_harness.qemu import DEVICE_IDS
    from test_pci import assert_lists_what_qemu_has, lspci_rows, pci_address, qdev_addresses

    _igb_script(tmp_path, lkl_disk)
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        devices=Devices(blk_image=lkl_disk, rng=True, net_model="igb", services=net.services),
        cmdline=cmdline,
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
    for field in (*fields, "releases", "flrs"):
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
    m: Machine, net, name: str, before: dict[str, str], baseline: str, *, kill: bool = False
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
    mode = "kill" if kill else "stop"
    output = run(m, f"linux /bin/sh /opt/lkl/igb.sh {name} {digest} {mode}", timeout=300)
    assert "linux: /bin/sh exit=0 " in output and "lkl-net: FAIL" not in output, output
    serial = m.output[start:]
    assert RESTRICTED_DHCP_LEASE_LINE in serial, serial
    assert f"{digest}  /tmp/{name}" in output.splitlines(), output
    records = net.services_log.read_text()
    for path in (name, "traffic.bin") if kill else (name,):
        get = rf'service=http .*"GET /{re.escape(path)} HTTP/1\.[01]" 200 '
        assert re.search(get, records), records
    live = _igb_live(output, before, baseline)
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
    wait = 'while ! grep -q "state=free .*block=free" /proc/lumen/passthrough; do :; done'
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


# SPIKE(#729-p5) Only watchdogs bound the runs. Match the program's own status.
def _wifi(m: Machine, args: str, *, fw_run: int | None = None) -> list[str]:
    path = "/opt/lkl/lkl-wifi"
    output = run(m, f"linux {path} {args}", timeout=600)
    lines = output.splitlines()
    assert lines and re.fullmatch(rf"linux: {path} exit=0 leaked_frames=-?\d+", lines[-1]), output
    if fw_run is not None:
        print(f"--spike-fw run={fw_run} {lines[-1].split()[-1]}", flush=True)
    assert "lkl-wifi: FAIL" not in output, output
    steps = [line.removeprefix("lkl-wifi: ") for line in lines if line.startswith("lkl-wifi: ")]
    assert steps and steps[0] == "boot ok" and steps[-1] == "halt ok", output
    return steps[1:-1]


# SPIKE(#729-p5) The scan must identify the AP by its actual MAC.
def _wifi_radios(steps: list[str]) -> tuple[str, str]:
    mac = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
    addresses = []
    for i in range(2):
        match = re.fullmatch(rf"wiphy ok phy={i} net=wlan{i} index=[1-9]\d* mac=({mac})", steps[i])
        assert match, steps
        addresses.append(match[1])
    ap, sta = addresses
    assert ap != sta
    assert steps[2] == f"scan ok sta=wlan1 ssid=lumen-hwsim freq=2412 bssid={ap}", steps
    assert steps[-1] == "supplicant ok stopped=1", steps
    return ap, sta


# SPIKE(#729-p5)
def test_wifi_spike_hwsim(boot, lkl_disk):
    """Two distinct radios and wlan1's nl80211 BSS record for wlan0."""
    steps = _wifi(_guest(boot, lkl_disk), "--spike-hwsim")
    assert len(steps) == 4, steps
    _wifi_radios(steps)


# SPIKE(#729-p5) The foreign source result is a measurement, not a prediction.
def _wifi_assoc(m: Machine, mode: str) -> None:
    steps = _wifi(m, f"--spike-assoc {mode}")
    assert len(steps) == 11, steps
    ap, sta = _wifi_radios(steps)
    suite = "open akm=NONE" if mode == "open" else "WPA2-PSK-CCMP akm=WPA2-PSK"
    profile = ""
    if mode == "sae-mixed":
        profile = " sae-mixed fallback=WPA-PSK ieee80211w=1 reason=no-internal-ecc"
    assert re.fullmatch(
        rf"assoc ok sta=wlan1 state=COMPLETED suite={suite} pmf=[01]{profile}", steps[3]
    ), steps
    assert steps[4] == f"own ok seq=1 rx=ap src={sta}", steps
    assert steps[6] == f"own ok seq=3 rx=ap src={sta}", steps
    assert re.fullmatch(r"monitor ok own-ta=[1-9]\d* foreign-ta=\d+", steps[7]), steps
    # SPIKE(#729-p5) Require both AP probes on the associated station.
    assert steps[8] == f"ap-unicast ok seq=4 rx=sta src={ap} dst={sta}", steps
    assert steps[9] == f"ap-broadcast ok seq=5 rx=sta src={ap} dst=ff:ff:ff:ff:ff:ff", steps
    mac = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
    match = re.fullmatch(
        rf"foreign ok result=(not-seen|rewritten|unchanged) src=({mac})(?: rx=({mac}))?", steps[5]
    )
    assert match, steps
    outcome, src, rx = match.groups()
    assert src not in (ap, sta)
    assert outcome == ("not-seen" if rx is None else "unchanged" if rx == src else "rewritten")


# SPIKE(#729-p5)
def test_wifi_spike_assoc_open(boot, lkl_disk):
    """An open association carries the probes in both directions."""
    _wifi_assoc(_guest(boot, lkl_disk), "open")


# SPIKE(#729-p5)
def _wifi_psk(tmp_path: Path, lkl_disk: Path) -> None:
    dummy = tmp_path / "hwsim-psk"
    dummy.write_bytes(b"hwsimonly729demo")
    debugfs(lkl_disk, f'write "{dummy}" /opt/lkl/hwsim-psk', write=True)


# SPIKE(#729-p5)
def test_wifi_spike_assoc_psk(boot, tmp_path, lkl_disk):
    """WPA2-PSK with CCMP carries unicast and group traffic."""
    _wifi_psk(tmp_path, lkl_disk)
    _wifi_assoc(_guest(boot, lkl_disk), "psk")


# SPIKE(#729-p5)
def test_wifi_spike_assoc_sae_mixed(boot, tmp_path, lkl_disk):
    """Report the PSK fallback and negotiated AKM with optional PMF on both peers."""
    _wifi_psk(tmp_path, lkl_disk)
    _wifi_assoc(_guest(boot, lkl_disk), "sae-mixed")


# SPIKE(#729-p5)
def test_wifi_spike_fw(boot, lkl_disk):
    """Check both readbacks in one boot and report each process's frame delta."""
    m = _guest(boot, lkl_disk)
    for attempt in (1, 2):
        assert _wifi(m, "--spike-fw", fw_run=attempt) == [
            "firmware-write ok bytes=9",
            "request_firmware ok matched=9",
        ]


# SPIKE(#729-p5)
def test_wifi_spike_igb_no_bar_mmap(boot, tmp_path, artifacts, lkl_disk):
    """Run the phase-4 network flow with a refused BAR mmap and successful positional I/O."""
    from lumen_harness.netfix import NetFixture

    with NetFixture(apk_repository=False, artifacts=artifacts) as net:
        m = _igb_guest(boot, tmp_path, lkl_disk, net, cmdline="lumen.spike_no_bar_mmap=1")
        assert "lkl-net: selftest passed" in _run(m, "net", " --selftest")
        start = len(m.output)
        _igb_pass(m, net, "payload.bin", *_igb_start_state(m))
        serial = m.output[start:]
        prefix = "INFO  vfio: SPIKE(#729-p5)"
        transfers = list(
            re.finditer(
                rf"{re.escape(prefix)} {re.escape(IGB_BDF)} (BAR[0-5]) (?:pread|pwrite) ok ",
                serial,
            )
        )
        assert len(transfers) == 1, serial
        [transfer] = transfers
        assert f"{prefix} {transfer[1]} mmap refused ENODEV" in serial[: transfer.start()], serial


# SPIKE(#729-p5)
def test_wifi_spike_rebind(boot, lkl_disk):
    """An igb unbind removes the netdev and rebinding restores carrier on a fresh one."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=lkl_disk, rng=True, passthrough_igb=True)
    )
    m.expect(PROMPT, 60)
    before = _sample(run(m, "passthrough"), IGB_BDF)
    assert before["state"] == before["block"] == "free"
    first, removed, last = _wifi(m, f"--spike-rebind {IGB_BDF}")
    initial = re.fullmatch(
        rf"igb ok host={re.escape(IGB_BDF)} pci=\S+ net=\w+ index=([1-9]\d*) carrier=1", first
    )
    assert initial, first
    assert removed == "unbind ok netdev=absent"
    rebound = re.fullmatch(r"rebind ok net=\w+ index=([1-9]\d*) carrier=1", last)
    assert rebound and rebound[1] != initial[1], last
    _idle(m, before, IGB_BDF)
