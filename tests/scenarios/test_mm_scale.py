"""#583 measurement spike; no performance ceilings and no MM fixes.

Run after `make build iso rootfs` (pinned Zig must already be in build/deps):
  LUMEN_ACCEL=tcg uv run pytest tests/scenarios/test_mm_scale.py -m heavy -s -x
Use LUMEN_ACCEL=kvm on the heavy host. LUMEN_TIMEOUT_SCALE scales the observation
window (1800 s per operation); an exhausted window means inconclusive, not hang.

Each stdout MM_SCALE line is JSON with guest_mib, probe and accelerator. Records
are also written to build/test-results/mm-scale/<probe>-<MiB>-<accel>.jsonl
(overwritten per case), including observed guest crashes. `memory`
is a /proc/meminfo snapshot: MemFree deltas are aggregate frame consumption;
MemAvailable includes ALL ext4 cache, including pinned pages, so is not a measured
reclaimable count. `vma_fault_lookup` includes allocation and fault costs;
`mprotect` includes syscall/VMA/locking/local flush/remote shootdown costs. Compare
1 and 4 CPUs, but do not call their difference isolated IPI latency. `fork` stops
at the parent's return; `exec_wait` includes release of the child's pipe gate,
exec and wait. rss_populate counts physically written pages, not reserved VA.

The cache case needs ~10 GiB of host disk space: nonzero data (RAM + 256 MiB)
is staged into an expanded private ext4 image. No holes, repeated small file, or
tmpfs quota stands in for a working set bigger than RAM. Each probe gets a fresh
4-vCPU q35 guest. 4 GiB uses Machine.memory, including q35's above-4G RAM remap.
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
from lumen_harness.qemu import Devices, ExpectTimeout, default_accel
from lumen_harness.rootfs import copy_rootfs, debugfs, e2fsck_check, find_e2fsprogs
from lumen_harness.shell import run, split_logs

MIB = 1024**2
GIB = 1024**3
CENSUS = tomllib.loads((REPO_ROOT / "tests/linux/m10-census.toml").read_text())
CENSUS_RESERVATION = max(int(n) for n in CENSUS["syscalls"]["mmap"]["args"]["none_length"])
PROBES = ["boot", "census", "4g", "8g", "32g", "vmas", "churn", "cache", "fork"]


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
    report = BUILD_DIR / "test-results/mm-scale" / f"{probe}-{guest_mib}-{default_accel()}.jsonl"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("")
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

    def emit(metric, **fields):
        record = dict(
            metric=metric, guest_mib=guest_mib, probe=probe, accelerator=default_accel(), **fields
        )
        line = "MM_SCALE " + json.dumps(record, sort_keys=True)
        print(line, flush=True)
        for path in (report, artifacts / "mm-scale.jsonl"):
            with path.open("a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")

    emit(
        "context",
        census_max_prot_none_bytes=CENSUS_RESERVATION,
        census="tests/linux/m10-census.toml (#580/A3)",
        relevance="D1-D4; JIT: node; sparse: go/node; fork: cargo/rustc",
        a3_rss_va="not present in merged census; correlate with A3 run artifacts",
    )
    try:
        m.expect(r"lumen> ", 180)
    except ExpectTimeout:
        emit(
            "boot_outcome",
            outcome="exit" if m.proc.poll() is not None else "timeout",
            qemu_exit=m.proc.poll(),
        )
        raise  # A workload that never starts is not a successful measurement run.
    assert "INFO  smp: 4 CPUs online\n" in m.output, m.output[-4000:]
    if probe == "boot":
        for name in ("frame bitmap", "frame refcounts"):
            found = re.search(r"reservation (0x[0-9a-f]+)-(0x[0-9a-f]+) " + name + r"\b", m.output)
            assert found, f"missing reservation {name}"
            size = int(found[2], 16) - int(found[1], 16)
            emit(
                "allocator_metadata",
                component=name,
                bytes=size,
                bytes_per_guest_gib=size / (guest_mib / 1024),
            )
        timeline = re.search(r"boot: timeline: ([^\n]+)", m.output)
        assert timeline, "missing boot timeline"
        emit(
            "boot_timeline",
            text=timeline[1],
            note="symbols-to-memory includes map logging, frames, paging, heap and stacks",
        )
        phases = {
            name: int(ms.replace(".", "")) * 1000
            for name, ms in re.findall(r"(\S+) \+(\d+\.\d{3}) ms", timeline[1])
        }
        if "memory" in phases and "symbols" in phases:
            emit(
                "memory_phase_ns",
                ns=phases["memory"] - phases["symbols"],
                note="aggregate boot MM phase, including debug map/reservation logging",
            )
        emit("heap_snapshot", text=str(run(m, "heap")))
        emit("frame_snapshot", text=str(run(m, "mem")))
        emit(
            "heap_design_limit",
            bytes=(1 << 40) - GIB,
            min_growth_bytes=64 * 1024,
            preferred_growth_cap_bytes=4 * MIB,
            shrinks=False,
            source="ARCHITECTURE section 5; requests may exceed preferred growth cap",
        )
        for metric in ("frame_init_ns", "largest_kernel_allocation_bytes"):
            emit(metric, status="unavailable", reason="no isolated probe in owned interfaces")
        return

    sizes = {"census": CENSUS_RESERVATION, "4g": 4 * GIB, "8g": 8 * GIB, "32g": 32 * GIB}
    args = f"sparse {sizes[probe]}" if probe in sizes else probe
    if probe in sizes:
        emit(
            "page_table_bytes",
            status="unavailable",
            reason="no user PT counter; memory snapshots include PTs, data and kernel heap",
        )
    if probe == "churn":
        emit(
            "isolated_shootdown_ns",
            status="unavailable",
            reason="report end-to-end 1/4-CPU ns_per_flip instead",
        )
    if probe == "cache":
        emit(
            "reclaimable_bytes",
            status="unavailable",
            reason="no clean/unpinned counter; Cached plateau demonstrates turnover only",
            file_bytes=(guest_mib + 256) * MIB,
        )
    begin = len(m.output)
    m.send_line(f"linux /mm-scale {args}")
    m.expect(r'MM_SCALE {"metric":"start",[^\n]+\n', 180)
    outcome = "returned"
    try:
        m.expect(r"lumen> ", 1800)
    except ExpectTimeout:
        outcome = "qemu_exit" if m.proc.poll() is not None else "inconclusive_timeout"
    text, _ = split_logs(m.output[begin:])
    rows = []
    for match in re.finditer(r"^MM_SCALE (\{[^\n]+\})$", text, re.MULTILINE):
        row = json.loads(match[1])
        rows.append(row)
        emit(**row)
    assert any(row["metric"] == "start" for row in rows), text[-4000:]
    if "LUMEN CRASH" in m.output[begin:] or "PANIC" in m.output[begin:]:
        outcome = "kernel_crash"
    exit_line = re.search(r"linux: /mm-scale exit=([^\n]+)", text)
    emit(
        "outcome",
        outcome=outcome,
        helper_done=any(r["metric"] == "done" for r in rows),
        linux_exit=exit_line[1] if exit_line else None,
        qemu_exit=m.proc.poll(),
        observation_seconds=1800 * m.timeout_scale,
    )
    if probe == "cache":
        read = next((r for r in rows if r["metric"] == "cache_read"), None)
        after = next((r for r in rows if r.get("phase") == "after_read"), None)
        if read and after and after["cached_kb"] >= 0:
            emit(
                "cache_turnover_floor",
                bytes=max(0, read["bytes"] - after["cached_kb"] * 1024),
                note="unique bytes read minus ALL remaining cache; not reclaimable-now bytes",
            )
    if outcome == "returned":
        assert exit_line, "shell returned without reporting the helper exit"
    # Fail helper-integrity errors, but retain legitimate measured OOM/signals.
    if exit_line:
        code = int(exit_line[1].split()[0])
        assert not 0 < code < 128, f"measurement helper failed: {exit_line[0]}"
        if code == 0:
            assert any(r["metric"] == "done" for r in rows), text[-4000:]
            expected = {
                "sparse": {"reserve"},
                "vmas": {"vma_fault_lookup", "vma_setup"},
                "churn": {"mprotect", "churn_setup"},
                "cache": {"cache_read", "cache_open"},
                "fork": {"fork", "rss_setup"},
            }
            assert any(r["metric"] in expected[args.split()[0]] for r in rows), rows
