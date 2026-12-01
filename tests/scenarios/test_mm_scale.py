"""#583 measurement spike; no performance ceilings and no MM fixes.

Run after `make build iso rootfs` (pinned Zig must already be in build/deps):
  LUMEN_ACCEL=kvm uv run pytest tests/scenarios/test_mm_scale.py -m heavy -s -x
Prefer LUMEN_ACCEL=kvm. TCG with the boot fixture’s -d int trace can make
a huge qemu.log for the fork probe. LUMEN_TIMEOUT_SCALE scales the observation
window (one 1800 s window per probe run); an exhausted window means inconclusive, not hang.

Each stdout MM_SCALE line is JSON with guest_mib, probe and accelerator. Records
are also written to build/test-results/mm-scale/<probe>-<MiB>-<accel>.jsonl
(overwritten per case), including observed guest crashes. `memory`
is a /proc/meminfo snapshot: MemFree deltas are aggregate frame consumption;
MemAvailable includes ALL ext4 cache, including pinned pages, so is not a measured
reclaimable count. `vma_fault_lookup` includes allocation and fault costs;
scatter includes 64 mprotect calls as well as faults; `mprotect` includes
syscall/VMA/locking/local flush/remote shootdown costs. Compare
1 and 4 CPUs, but do not call their difference isolated IPI latency. `fork` stops
at the parent's return; `exec_wait` includes release of the child's pipe gate,
exec and wait. rss_populate counts physically written pages, not reserved VA.

The cache case needs ~10 GiB of host disk space: nonzero data (RAM + 256 MiB)
is staged into an expanded private ext4 image. No holes, repeated small file, or
tmpfs quota stands in for a working set bigger than RAM. Each probe gets a fresh
4-vCPU q35 guest. 4 GiB uses Machine.memory, including q35's above-4G RAM remap.
Only heavy shard 2 runs these cases when LUMEN_GVISOR_SHARD is set.
Sparse reservation ENOMEM fails; only cache/fork SIGKILL with a kernel OOM log
can record partial capacity measurements. Printed failures still fail.
Unavailable kernel-only counters are explicit records, never invented numbers.
"""

import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from lumen_harness import BUILD_DIR, REPO_ROOT
from lumen_harness.gvisor_guest import Shard
from lumen_harness.mm_scale import (
    GIB,
    MIB,
    OBSERVATION_SECONDS,
    OUTCOMES,
    PROBES,
    START_SECONDS,
    analyze,
    boot_timeline,
    memory_phase,
)
from lumen_harness.qemu import Devices, ExpectTimeout, default_accel
from lumen_harness.rootfs import copy_rootfs, debugfs, e2fsck_check, find_e2fsprogs
from lumen_harness.shell import PROMPT, run


@pytest.fixture(scope="module", autouse=True)
def mm_scale_shard():
    raw = os.environ.get("LUMEN_GVISOR_SHARD", "").strip()
    if raw and Shard.parse(raw).index != 2:
        pytest.skip("MM scale measurements run only on heavy shard 2")


@pytest.fixture(scope="module")
def mm_scale_binary(tmp_path_factory):
    """Build only from the checkout's pinned compiler; never fetch tools."""
    dest = tmp_path_factory.mktemp("mm-scale-build")
    zig = BUILD_DIR / "deps/zig/zig"
    if not zig.is_file():
        pytest.fail(f"missing pinned compiler: {zig}; no download attempted")
    binary = dest / "mm-scale"
    subprocess.run(
        [str(zig), "cc", "-target", "x86_64-linux-musl", "-static", "-O2",
         "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
         str(REPO_ROOT / "tools/linux-m10/mm_scale.c"), "-o", str(binary)],
        env={**os.environ, "ZIG_GLOBAL_CACHE_DIR": str(dest / "cache"),
             "ZIG_LOCAL_CACHE_DIR": str(dest / "local")},
        check=True,
    )  # fmt: skip
    return binary


def _stage(disk: Path, local: Path, guest: str):
    debugfs(disk, f'write "{local}" {guest}', write=True)
    info = debugfs(disk, f"stat {guest}")
    assert re.search(rf"Size:\s+{local.stat().st_size}\b", info), info


def _pressure_file(disk: Path, tmp_path: Path, guest_mib: int):
    """Use real allocated nonzero file data, with bounded host memory."""
    _, check = find_e2fsprogs()
    resize = check.parent / "resize2fs"
    if not resize.is_file():
        pytest.fail(f"missing {resize}; no download attempted")
    with disk.open("r+b") as f:
        f.truncate((guest_mib + 2048) * MIB)
    subprocess.run([str(check), "-fy", str(disk)], check=True, capture_output=True)
    subprocess.run([str(resize), str(disk)], check=True, capture_output=True)
    data = tmp_path / "mm-scale-data"
    with data.open("wb") as f:
        block = b"Z" * MIB
        for _ in range(guest_mib + 256):
            f.write(block)
    _stage(disk, data, "/mm-scale-data")
    data.unlink()
    e2fsck_check(disk)


@pytest.mark.heavy
@pytest.mark.parametrize("guest_mib", [2048, 4096])
@pytest.mark.parametrize("probe", PROBES)
def test_mm_scale(boot, tmp_path, artifacts, mm_scale_binary, guest_mib, probe):
    """Record completed operations, errno, crashes or inconclusive observation windows."""
    census = tomllib.loads((REPO_ROOT / "tests/linux/m10-census.toml").read_text())
    census_reservation = max(int(n) for n in census["syscalls"]["mmap"]["args"]["none_length"])
    spec = PROBES[probe]
    report = BUILD_DIR / "test-results/mm-scale" / f"{probe}-{guest_mib}-{default_accel()}.jsonl"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("")

    def emit(metric, **fields):
        if metric == "outcome":
            assert fields["outcome"] in OUTCOMES
            assert fields["verdict"] in ("pass", "fail")
            assert isinstance(fields["reasons"], list)
        record = dict(
            metric=metric, guest_mib=guest_mib, probe=probe, accelerator=default_accel(), **fields
        )
        line = "MM_SCALE " + json.dumps(record, sort_keys=True)
        print(line, flush=True)
        for path in (report, artifacts / "mm-scale.jsonl"):
            with path.open("a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")

    disk = None
    m = None
    try:
        disk = copy_rootfs(tmp_path)
        _stage(disk, mm_scale_binary, "/mm-scale")
        debugfs(disk, "set_inode_field /mm-scale mode 0100755", write=True)
        if probe == "cache":
            _pressure_file(disk, tmp_path, guest_mib)
        m = boot(
            "qemutest",
            memory=f"{guest_mib}M",
            extra=["-smp", "4"],
            cmdline="lumen.log=debug",
            devices=Devices(blk_image=disk),
        )
        emit(
            "context",
            census_max_prot_none_bytes=census_reservation,
            census="tests/linux/m10-census.toml (#580/A3)",
        )
        try:
            m.expect(PROMPT, START_SECONDS)
        except ExpectTimeout:
            rows, _, errors = analyze(m.output, "boot", start_timeout=True, qemu_exit=m.proc.poll())
            for row in rows:
                emit(**row)
            pytest.fail(str(errors))
        if "INFO  smp: 4 CPUs online\n" not in m.output:
            rows, _, _ = analyze(m.output, "boot", boot_incomplete=True)
            for row in rows:
                emit(**row)
            pytest.fail("four CPUs did not boot")
        for metric in spec.unavailable:
            emit(metric, status="unavailable", reason="no isolated counter in owned interfaces")
        if probe == "boot":
            sizes = {}
            for name in ("frame bitmap", "frame refcounts"):
                found = re.search(
                    r"reservation (0x[0-9a-f]+)-(0x[0-9a-f]+) " + name + r"\b", m.output
                )
                if found:
                    sizes[name] = int(found[2], 16) - int(found[1], 16)
            covered = sizes.get("frame bitmap", 0) * 4 * 4096
            for name, size in sizes.items():
                emit(
                    "allocator_metadata",
                    component=name,
                    bytes=size,
                    covered_bytes=covered,
                    bytes_per_covered_gib=size / (covered / GIB) if covered else None,
                    covered_source="bitmap storage capacity, 2 bits/frame; includes storage rounding",
                )
            emit(**boot_timeline(m.output))
            emit(**memory_phase(m.output))
            boot_errors = []
            timed_out = False
            try:
                emit("heap_snapshot", text=str(run(m, "heap")))
                emit("frame_snapshot", text=str(run(m, "mem")))
            except (ExpectTimeout, AssertionError) as exc:
                timed_out = isinstance(exc, ExpectTimeout)
                boot_errors.append(str(exc))
            emit(
                "heap_design_limit",
                bytes=(1 << 40) - GIB,
                min_growth_bytes=64 * 1024,
                preferred_growth_cap_bytes=4 * MIB,
                shrinks=False,
                kind="copied_design_constant",
                source="docs/ARCHITECTURE.md section 5",
            )
            rows, _, errors = analyze(
                m.output, "boot", timed_out=timed_out, qemu_exit=m.proc.poll()
            )
            errors.extend(boot_errors)
            if len(sizes) != 2:
                errors.append("missing allocator reservations")
            rows[-1].update(verdict="fail" if errors else "pass", reasons=errors.copy())
            for row in rows:
                emit(**row)
            assert not errors, errors
            return
        begin = len(m.output)
        m.send_line(f"linux /mm-scale {spec.args(census_reservation)}")
        timed_out = False
        try:
            m.expect(PROMPT, OBSERVATION_SECONDS)
        except ExpectTimeout:
            timed_out = True
        reservation = census_reservation if spec.reservation == -1 else spec.reservation
        rows, _, errors = analyze(
            m.output[begin:],
            probe,
            reservation=reservation,
            file_bytes=(guest_mib + 256) * MIB,
            timed_out=timed_out,
            qemu_exit=m.proc.poll(),
        )
        for row in rows:
            if row["metric"] == "outcome":
                row["observation_seconds"] = OBSERVATION_SECONDS * m.timeout_scale
            emit(**row)
        assert not errors, errors
    finally:
        if m is not None:
            m.close()
        if disk is not None:
            disk.unlink(missing_ok=True)
        (tmp_path / "mm-scale-data").unlink(missing_ok=True)
