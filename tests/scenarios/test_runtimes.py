"""M10 Tier-1 runtime heavy gates (ARCHITECTURE sections 8 and 15).

Each gate runs unmodified Alpine binaries from `build/alpine-runtimes.ext4`
(#581/#592) on a 2 GiB guest under KVM (`@pytest.mark.heavy`), with work
directories on the ext4 image (never `/tmp`) and assertions on outcomes and
floors only (no timing ceilings; CLAUDE.md "Tests on a busy host").
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import struct
import sys
import time
from collections.abc import Collection, Iterator, Mapping
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import NamedTuple

import pytest
from lumen_harness import BUILD_DIR
from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.gvisor_guest import Shard
from lumen_harness.qemu import (
    EXIT_SUCCESS,
    Devices,
    ExpectTimeout,
    Machine,
    default_accel,
    timeout_scale,
)
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import (
    BusyboxRun,
    copy_dev_rootfs,
    debugfs,
    debugfs_names,
    dump_regular,
    e2fsck_check,
    run_busybox,
    stage_guest_files,
)
from lumen_harness.shell import PROMPT, assert_frame_floor, mem_frames, parse_kv_lines, run

logger = logging.getLogger(__name__)

# Heavy-shard assignment: D1-D4 use the test names in ARCHITECTURE section 8.
# Keep Rust off shard 2 (27.5 min on main, including test_mm_scale);
# shard 4 was 14 min, shard 3 16.4, shard 1 22.2.
# Each gate runs once across heavy.yml's four KVM shards. Local unsharded
# runs (unset LUMEN_GVISOR_SHARD) run every test.
# Shard 3 runs its quarter of gVisor (~7 min on KVM) plus both Node gates inside
# heavy.yml's 60-minute job timeout. All steps inside run-d3.sh (/opt/m10/run.sh
# node with its 600 s watchdog in main.cjs, `timeout 300 npm install`, and
# app.cjs with its 240 s unref'd watchdog) share the single Python driver
# watchdog `_NODE_FULL_TIMEOUT = 900` s (15 min). Combined with
# `_NODE_SMOKE_TIMEOUT = 300` s (5 min), two 120 s boots + two 120 s syncs
# (8 min), ~7 min for gVisor shard 3, ~8 min build/setup, and a 180 s
# recovery sync gives ~46 min (14 min headroom under 60 min).
# Shard 4 worst-case watchdog budget: D2's 180 + 900 s drivers and D4's
# 300 s driver = 23 min (all three passed locally under TCG in 146 s total).
# Three 120 s boots + three 120 s normal syncs + three 30 s exits = 13.5 min.
# Allow another three 180 s recovery syncs (9 min), even if normal syncs fail.
# Adding main's entire 14 min shard-4 baseline (conservatively including
# its measured C++ run/setup again) gives 59.5 min under heavy.yml's 60 min.
# Host image copying/fsck and runner stalls remain risks near the job limit;
# watchdogs are failure bounds, never assertions on workload performance.
# Shard 1: main's ~22 min + D1's 300 + 600 s drivers (15 min), two
# 120 s boots + two 120 s normal syncs + two 30 s exits (9 min), plus
# two failure-path 30 s prompt waits + 180 s recovery syncs (7 min) =
# ~53 min, leaving ~7 min for copying/fsck and host stalls under 60 min.
# The 7 min recovery allowance is a worst case overlapping the normal path.
# A revision without the #581 workload measured 6 s / 21 s on KVM with
# go1.23.9; these are observations, not timing assertions. The driver watchdog
# bounds the whole script; step watchdogs only name the hung step. Their sum
# exceeds the driver timeout, so a late hang under slow TCG may lose the QUIT dump.
_RUNTIME_SHARDS: dict[str, int] = {
    "test_go_run_smoke": 1,
    "test_go_build_goroutines_and_http": 1,
    "test_rustc_tiny_smoke": 4,
    "test_rustc_cargo_with_proc_macro": 4,
    "test_node_eval_smoke": 3,
    "test_node_v8_jit_libuv_http_and_npm": 3,
    "test_cpp20_multifile_build": 4,
}


def _require_runtime_shard(test_name: str) -> None:
    """Skip `test_name` unless it belongs to the active `LUMEN_GVISOR_SHARD`.

    Raises `KeyError` loudly if `test_name` is missing from `_RUNTIME_SHARDS`.
    Non-gVisor heavy tests emit no `<property name="shard">` on their JUnit
    testcase: `n - 1` shards record `<skipped/>` and the single owning shard
    records the real outcome, so after `merge-junit`, `junit_results` (which
    ignores `<skipped/>`) sees exactly one result per test.
    """
    slot = _RUNTIME_SHARDS[test_name]
    raw = os.environ.get("LUMEN_GVISOR_SHARD", "").strip()
    if not raw:
        return
    shard = Shard.parse(raw)
    target = ((slot - 1) % shard.total) + 1
    if shard.index != target:
        pytest.skip(f"{test_name} runs on heavy shard {target}/{shard.total} (current: {shard})")


@pytest.fixture(autouse=True)
def _runtime_shard_gate(request: pytest.FixtureRequest) -> None:
    """Enforce single-shard execution by test name for every test in this file."""
    _require_runtime_shard(request.node.originalname)


_RUNTIME_IMAGE = BUILD_DIR / "alpine-runtimes.ext4"
_RUNTIME_BOOT_TIMEOUT = 120
_RUNTIME_RECOVERY_SYNC_TIMEOUT = 180
_CPP20_BUILD_TIMEOUT = 300
_ELF_REL = frozenset({1})
_ELF_DYN = frozenset({3})
_ELF_EXEC_TYPES = frozenset({2, 3})  # ET_EXEC or PIE ET_DYN
_CPP20_EXPECTED_FORMATTED = "total=312 [w1=33,w2=63,w3=93,w4=123]"
_CPP20_EXPECTED_REPORT = f"{_CPP20_EXPECTED_FORMATTED}\n"

_CPP20_MATH_LIB_HPP = r"""#pragma once
#include <concepts>
#include <span>

namespace lumen_cpp20 {

template <std::integral T>
constexpr T weighted_value(T value, T weight) noexcept {
    return value * weight;
}

int sum_span(std::span<const int> xs, int *dtor_hits);

}  // namespace lumen_cpp20
"""

_CPP20_MATH_LIB_CPP = r"""#include "math_lib.hpp"
#include <numeric>
#include <stdexcept>

namespace lumen_cpp20 {
namespace {
struct ScopeCounter {
    int *hits;
    ~ScopeCounter() {
        if (hits != nullptr) {
            ++(*hits);
        }
    }
};
}  // namespace

int sum_span(std::span<const int> xs, int *dtor_hits) {
    ScopeCounter guard{dtor_hits};
    if (xs.empty()) {
        throw std::runtime_error("empty-span");
    }
    return std::accumulate(xs.begin(), xs.end(), 0);
}

}  // namespace lumen_cpp20
"""

_CPP20_WORKER_HPP = r"""#pragma once
#include <string>

namespace lumen_cpp20 {

struct WorkerSummary {
    int total;
    std::string formatted;
};

WorkerSummary run_workers(int worker_count);

}  // namespace lumen_cpp20
"""

_CPP20_WORKER_CPP = r"""#include "worker.hpp"
#include "math_lib.hpp"
#include <array>
#include <format>
#include <mutex>
#include <thread>
#include <vector>

namespace lumen_cpp20 {

WorkerSummary run_workers(int worker_count) {
    std::vector<int> per_worker(static_cast<std::size_t>(worker_count), 0);
    std::mutex mu;
    int total = 0;

    std::vector<std::thread> threads;
    threads.reserve(static_cast<std::size_t>(worker_count));
    for (int i = 0; i < worker_count; ++i) {
        threads.emplace_back([i, &per_worker, &mu, &total] {
            const int base = weighted_value(i + 1, 10);
            const std::array<int, 3> values{base, base + 1, base + 2};
            const int part = sum_span(values, nullptr);
            std::scoped_lock lock(mu);
            per_worker[static_cast<std::size_t>(i)] = part;
            total += part;
        });
    }
    for (auto &t : threads) {
        t.join();
    }

    std::string joined;
    for (int i = 0; i < worker_count; ++i) {
        if (i > 0) {
            joined += ',';
        }
        joined += std::format("w{}={}", i + 1, per_worker[static_cast<std::size_t>(i)]);
    }
    return WorkerSummary{total, std::format("total={} [{}]", total, joined)};
}

}  // namespace lumen_cpp20
"""

_CPP20_MAIN_CPP = r"""#include "math_lib.hpp"
#include "worker.hpp"
#include <array>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

int main() {
    const auto summary = lumen_cpp20::run_workers(4);

    const fs::path out_dir = "fs_out";
    fs::create_directory(out_dir);
    const fs::path report_path = out_dir / "report.txt";
    const std::string report_body = std::format("{}\n", summary.formatted);
    {
        std::ofstream out(report_path, std::ios::binary | std::ios::trunc);
        out << report_body;
        out.flush();
        if (!out.good()) {
            return 10;
        }
    }

    const bool lib_exists = fs::exists("libmath20.so") && fs::is_regular_file("libmath20.so");
    const auto report_size = fs::file_size(report_path);
    std::set<std::string> entries;
    for (const auto &entry : fs::directory_iterator(".")) {
        entries.insert(entry.path().filename().string());
    }
    const bool entries_ok = entries.contains("libmath20.so")
        && entries.contains("worker.o")
        && entries.contains("app")
        && entries.contains("fs_out");

    int dtor_hits = 0;
    const std::array<int, 3> xs{10, 12, 20};
    const int direct_sum = lumen_cpp20::sum_span(xs, &dtor_hits);
    std::string caught = "none";
    try {
        (void)lumen_cpp20::sum_span({}, &dtor_hits);
    } catch (const std::runtime_error &e) {
        caught = e.what();
    }

    std::cout << std::format("cpp-std={}\n", __cplusplus);
    std::cout << std::format("threads-sum={}\n", summary.total);
    std::cout << std::format("threads-formatted={}\n", summary.formatted);
    std::cout << std::format("direct-sum={}\n", direct_sum);
    std::cout << std::format("fs-lib-exists={}\n", lib_exists ? 1 : 0);
    std::cout << std::format("fs-report-size={}\n", report_size);
    std::cout << std::format("fs-entries-ok={}\n", entries_ok ? 1 : 0);
    std::cout << std::format("exception-caught={}\n", caught);
    std::cout << std::format("exception-dtor={}\n", dtor_hits);

    return (summary.total == 312 && direct_sum == 42 && lib_exists
            && report_size == report_body.size() && entries_ok
            && caught == "empty-span" && dtor_hits == 2)
        ? 0
        : 1;
}
"""

_CPP20_MAKEFILE = r"""CXX := g++
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Werror

.PHONY: all
all: app

libmath20.so: math_lib.cpp math_lib.hpp
	$(CXX) $(CXXFLAGS) -fPIC -shared -o $@ math_lib.cpp

worker.o: worker.cpp worker.hpp math_lib.hpp
	$(CXX) $(CXXFLAGS) -pthread -c -o $@ worker.cpp

app: main.cpp worker.o libmath20.so worker.hpp math_lib.hpp
	$(CXX) $(CXXFLAGS) -pthread -o $@ main.cpp worker.o -L. -lmath20 '-Wl,-rpath,$$ORIGIN'
"""

_CPP20_DRIVER_SH = r"""set -eu
export PATH=/bin:/usr/bin
export TMPDIR=/work-cpp20/tmp
mkdir -p "$TMPDIR" /work-cpp20/m10

printf 'g++-version=%s\n' "$(g++ -dumpfullversion -dumpversion)"

printf 'step=m10-offline-cpp start\n'
cp -a /opt/m10/run.sh /opt/m10/cpp /work-cpp20/m10/
if ! sh /work-cpp20/m10/run.sh cpp > /work-cpp20/m10-build.log 2>&1; then
    cat /work-cpp20/m10-build.log
    exit 11
fi
printf 'm10-offline-cpp=ok\n'

printf 'step=cpp20-multifile-build start\n'
cd /work-cpp20/app
if ! make -j2 > build.log 2>&1; then
    cat build.log
    exit 12
fi
printf 'step=cpp20-multifile-run start\n'
./app
make -j2 -q
printf 'make-uptodate=ok\n'
"""


def _require_runtime_rootfs() -> Path:
    """Skip locally when `build/alpine-runtimes.ext4` is absent; fail on Linux CI."""
    if not _RUNTIME_IMAGE.is_file():
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail(
                "build/alpine-runtimes.ext4 is missing: run `make deps-runtimes rootfs-runtimes` first"
            )
        pytest.skip("no build/alpine-runtimes.ext4 (run `make deps-runtimes rootfs-runtimes`)")
    return _RUNTIME_IMAGE


class _RuntimeGuest(NamedTuple):
    """Live runtime-gate guest plus its backing ext4 copy and sizing."""

    machine: Machine
    disk: Path
    memory_mib: int
    smp: int


@contextlib.contextmanager
def _runtime_guest(
    boot,
    tmp_path: Path,
    files: Mapping[str, str],
    *,
    memory_mib: int = 2048,
    smp: int = 2,
    logs: Mapping[str, Path] | None = None,
) -> Iterator[_RuntimeGuest]:
    """Clone `alpine-runtimes.ext4`, stage `files`, boot a guest with
    virtio-rng, yield `_RuntimeGuest`, and clean up both in `finally`.

    `logs=` maps guest files to artifact paths for best-effort recovery,
    including interruption and sync when the body raises."""
    assert smp >= 1, smp
    runtime_image = _require_runtime_rootfs()
    disk: Path | None = None
    m: Machine | None = None
    try:
        disk = copy_dev_rootfs(tmp_path, src=runtime_image, name="alpine-runtimes.ext4")
        stage_guest_files(disk, tmp_path, files)
        m = boot_with_virtio_rng(
            boot,
            "qemutest",
            memory=f"{memory_mib}M",
            extra=["-smp", str(smp)],
            devices=Devices(blk_image=disk, rng=True),
        )
        m.expect(PROMPT, _RUNTIME_BOOT_TIMEOUT)
        cpu_label = "CPU" if smp == 1 else "CPUs"
        assert f"INFO  smp: {smp} {cpu_label} online\n" in m.output, m.output
        failed = True
        try:
            yield _RuntimeGuest(m, disk, memory_mib, smp)
            failed = False
        finally:
            if logs:
                _preserve_runtime_logs(m, disk, logs, failed=failed)
    finally:
        if m is not None:
            # Machine.close() is idempotent, so closing again after _shutdown_and_fsck is safe.
            try:
                m.close()
            except Exception:
                logger.warning("Could not close runtime guest", exc_info=True)
        if disk is not None:
            try:
                disk.unlink(missing_ok=True)
            except Exception:
                logger.warning("Could not remove runtime disk %s", disk, exc_info=True)


def _run_driver(m: Machine, cmd: str, *, timeout: float) -> tuple[BusyboxRun, float]:
    """Run a busybox driver command, asserting clean exit and no kernel crash."""
    started = time.monotonic()
    done = run_busybox(m, cmd, timeout=timeout)
    elapsed_s = time.monotonic() - started
    assert done.status == 0, done.raw
    assert CRASH_BEGIN not in m.output
    return done, elapsed_s


def _record_runtime_metrics(
    guest: _RuntimeGuest,
    artifacts: Path,
    request: pytest.FixtureRequest,
    *,
    workload: str,
    elapsed_s: float,
    **extra: object,
) -> None:
    """Record observational metrics and then assert the free-frame floor."""
    frames = mem_frames(guest.machine)
    free_frames, owned_frames, min_free_frames, _ = frames

    # Observational metrics only (never asserted against timing ceilings).
    standard: dict[str, object] = {
        "workload": workload,
        "accelerator": default_accel(),
        "guest_mib": guest.memory_mib,
        "smp": guest.smp,
        "wall_seconds": round(elapsed_s, 3),
        "free_frames": free_frames,
        "owned_frames": owned_frames,
        "min_free_frames": min_free_frames,
    }
    overlap = extra.keys() & standard.keys()
    assert not overlap, f"extra metric keys collide with standard keys: {sorted(overlap)}"
    metrics = {**standard, **extra}

    # Write metrics and JUnit properties before asserting the frame floor so a
    # floor failure still preserves the measured numbers.
    (artifacts / f"{workload}-metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    prefix = workload.replace("-", "_")
    for key, value in metrics.items():
        # Append directly to user_properties rather than calling
        # `record_property` to avoid pytest's xunit2 PytestWarning while
        # still emitting `<property>` entries in `scenarios-heavy.xml`.
        request.node.user_properties.append((f"{prefix}_{key}", value))

    assert_frame_floor(guest.machine, frames=frames)


def _shutdown_and_fsck(m: Machine, disk: Path, *, sync_timeout: float = 120) -> None:
    """Sync ext4, exit QEMU cleanly, close the guest, and run `e2fsck -fn`."""
    assert run(m, "sync", sync_timeout) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(30) == EXIT_SUCCESS
    m.close()
    e2fsck_check(disk)


def _assert_installed_package_dir(
    disk: Path,
    node_modules: str,
    name: str,
    *,
    expected_files: Collection[str] = ("index.cjs", "package.json"),
) -> None:
    """Assert `node_modules/name` is a real directory (not a symlink) holding `expected_files`."""
    assert name in debugfs_names(disk, node_modules)
    pkg_dir = f"{node_modules}/{name}"
    pkg_stat = debugfs(disk, f"stat {pkg_dir}")
    assert "Type: directory" in pkg_stat, pkg_stat
    assert set(expected_files) <= debugfs_names(disk, pkg_dir)


def _try_dump_artifact(disk: Path, guest_path: str, dest: Path) -> bool:
    """Best-effort copy of a regular guest file; returns False instead of raising."""
    try:
        dump_regular(disk, guest_path, dest)
    except Exception:
        logger.warning("Could not copy runtime artifact %s to %s", guest_path, dest, exc_info=True)
        return False
    return True


def _preserve_runtime_logs(
    m: Machine, disk: Path, logs: Mapping[str, Path], *, failed: bool
) -> None:
    """Best-effort log recovery: interrupt a failed workload, await the shell,
    sync, close QEMU, then copy logs without masking the original failure.
    """
    if failed and m.proc is not None and m.proc.poll() is None:
        try:
            m.send("\x03")
            with contextlib.suppress(ExpectTimeout):
                m.expect(PROMPT, 30)
        except Exception:
            logger.warning("Could not interrupt runtime guest", exc_info=True)
        try:
            out = run(m, "sync", _RUNTIME_RECOVERY_SYNC_TIMEOUT, keep_logs=True)
            assert "sync: ok" in out, out
        except Exception:
            logger.warning("Could not sync runtime guest logs", exc_info=True)
    try:
        m.close()
    except Exception:
        logger.warning("Could not close runtime guest", exc_info=True)
    for guest_path, dest in logs.items():
        try:
            if not _try_dump_artifact(disk, guest_path, dest):
                logger.warning("Could not dump runtime artifact %s to %s", guest_path, dest)
        except Exception:
            logger.warning(
                "Could not dump runtime artifact %s to %s", guest_path, dest, exc_info=True
            )


def _assert_x86_64_elf(
    disk: Path, guest_path: str, dest: Path, *, elf_types: AbstractSet[int]
) -> None:
    """Assert `guest_path` is a persisted regular x86-64 ELF of an expected `e_type`."""
    data = dump_regular(disk, guest_path, dest)
    assert len(data) >= 64, f"{guest_path} too small ({len(data)} B)"
    assert data[:6] == b"\x7fELF\x02\x01", data[:16]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_type in elf_types and e_machine == 62, (guest_path, e_type, e_machine)
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 0x3A)
    detail = (
        f"{guest_path}: e_shoff={e_shoff}, e_shentsize={e_shentsize}, "
        f"e_shnum={e_shnum}, len(data)={len(data)}"
    )
    assert e_shnum > 1, f"ELF needs non-null sections: {detail}"
    assert e_shoff >= 64 and e_shentsize == 64, f"Invalid section header table: {detail}"
    section_end = e_shoff + e_shnum * e_shentsize
    assert len(data) >= section_end, f"Truncated section header table: {detail}"
    assert any(data[e_shoff + e_shentsize : section_end]), f"Zero section table: {detail}"
    sections = []
    for offset in range(e_shoff, section_end, e_shentsize):
        sh_type = struct.unpack_from("<I", data, offset + 4)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", data, offset + 24)
        if sh_type != 8:  # SHT_NOBITS occupies no file bytes.
            sections.append((sh_offset + sh_size, sh_offset))
    extent, start = max(sections, default=(0, 0))
    assert len(data) >= extent, f"Truncated section data (extent={extent}): {detail}"
    assert any(data[start:extent]), f"Zero final section (extent={extent}): {detail}"


@pytest.mark.heavy
def test_cpp20_multifile_build(boot, tmp_path, artifacts, request):
    """M10 D4 (#606): Alpine g++ C++20 multi-file build on a 2 GiB guest.

    Uses `build/alpine-runtimes.ext4` (#581/#592) with work directories and
    `TMPDIR` on the ext4 image (never `/tmp`), asserting outcomes and floors
    only:
    - runs `#581`'s pinned offline `/opt/m10/run.sh cpp` (shared library +
      executable using `<thread>`, `<filesystem>`, `std::format`, `std::span`,
      and cross-`.so` exception unwinding) from a writable ext4 copy;
    - compiles and links a multi-file C++20 project (`libmath20.so`,
      `worker.o`, `app`) in parallel with `make -j2` (`-std=c++20 -O2`),
      verifying `<thread>` + `std::mutex`, `<filesystem>` creation/listing/size,
      `std::format`, C++20 concepts, and RAII exception unwinding across the
      shared library boundary, then confirms `make -j2 -q` sees up-to-date
      targets;
    - checks the post-build free-frame low-water floor (`mem`), clean `sync`,
      `e2fsck -fn`, and persisted ELF outputs and report file on disk.
    """
    with _runtime_guest(
        boot,
        tmp_path,
        {
            "/work-cpp20/app/math_lib.hpp": _CPP20_MATH_LIB_HPP,
            "/work-cpp20/app/math_lib.cpp": _CPP20_MATH_LIB_CPP,
            "/work-cpp20/app/worker.hpp": _CPP20_WORKER_HPP,
            "/work-cpp20/app/worker.cpp": _CPP20_WORKER_CPP,
            "/work-cpp20/app/main.cpp": _CPP20_MAIN_CPP,
            "/work-cpp20/app/Makefile": _CPP20_MAKEFILE,
            "/work-cpp20/run-d4.sh": _CPP20_DRIVER_SH,
        },
        logs={
            "/work-cpp20/m10-build.log": artifacts / "m10-cpp.log",
            "/work-cpp20/app/build.log": artifacts / "cpp-build.log",
        },
    ) as guest:
        m, disk = guest.machine, guest.disk
        done, elapsed_s = _run_driver(m, "ash /work-cpp20/run-d4.sh", timeout=_CPP20_BUILD_TIMEOUT)

        kv = parse_kv_lines(
            done.output.splitlines(),
            [
                "g++-version",
                "m10-offline-cpp",
                "cpp-std",
                "threads-sum",
                "threads-formatted",
                "direct-sum",
                "fs-lib-exists",
                "fs-report-size",
                "fs-entries-ok",
                "exception-caught",
                "exception-dtor",
                "make-uptodate",
            ],
        )
        _record_runtime_metrics(
            guest,
            artifacts,
            request,
            workload="cpp20",
            elapsed_s=elapsed_s,
            gpp_version=kv["g++-version"],
        )

        assert kv["g++-version"], kv
        assert kv["m10-offline-cpp"] == "ok", kv
        assert int(kv["cpp-std"]) >= 202002, kv
        assert kv["threads-sum"] == "312", kv
        assert kv["threads-formatted"] == _CPP20_EXPECTED_FORMATTED, kv
        assert kv["direct-sum"] == "42", kv
        assert kv["fs-lib-exists"] == "1", kv
        assert int(kv["fs-report-size"]) == len(_CPP20_EXPECTED_REPORT.encode("utf-8")), kv
        assert kv["fs-entries-ok"] == "1", kv
        assert kv["exception-caught"] == "empty-span", kv
        assert kv["exception-dtor"] == "2", kv
        assert kv["make-uptodate"] == "ok", kv

        _shutdown_and_fsck(m, disk)

        assert {"libsum.so", "main"} <= debugfs_names(disk, "/work-cpp20/m10/cpp")
        assert {"libmath20.so", "worker.o", "app", "build.log", "fs_out"} <= debugfs_names(
            disk, "/work-cpp20/app"
        )
        assert debugfs_names(disk, "/work-cpp20/app/fs_out") == {"report.txt"}

        dump_dir = tmp_path / "cpp20-dump"
        dump_dir.mkdir(exist_ok=True)
        # ET_DYN (3) for shared libraries and PIE executables; ET_EXEC (2) also
        # allowed for executables; ET_REL (1) for object files.
        _assert_x86_64_elf(
            disk, "/work-cpp20/m10/cpp/libsum.so", dump_dir / "libsum.so", elf_types=_ELF_DYN
        )
        _assert_x86_64_elf(
            disk, "/work-cpp20/m10/cpp/main", dump_dir / "m10-main", elf_types=_ELF_EXEC_TYPES
        )
        _assert_x86_64_elf(
            disk, "/work-cpp20/app/libmath20.so", dump_dir / "libmath20.so", elf_types=_ELF_DYN
        )
        _assert_x86_64_elf(
            disk, "/work-cpp20/app/worker.o", dump_dir / "worker.o", elf_types=_ELF_REL
        )
        _assert_x86_64_elf(disk, "/work-cpp20/app/app", dump_dir / "app", elf_types=_ELF_EXEC_TYPES)
        report_bytes = dump_regular(
            disk, "/work-cpp20/app/fs_out/report.txt", dump_dir / "report.txt"
        )
        assert report_bytes == _CPP20_EXPECTED_REPORT.encode("utf-8"), report_bytes
        build_log = debugfs(disk, "cat /work-cpp20/app/build.log")
        assert "-std=c++20" in build_log and "libmath20.so" in build_log, build_log


_NODE_SMOKE_TIMEOUT = 300
_NODE_FULL_TIMEOUT = 900
_NODE_VERSION_RE = re.compile(r"v\d+\.\d+\.\d+")
_NPM_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
_V8_OPTIMIZED_BIT = 16
_NODE_EXPECTED_EVAL = "338350"
_NODE_EXPECTED_PKG = "140"
_NODE_EXPECTED_JIT_SUM = "149995000"
_NODE_EXPECTED_WASM_RESULT = "130"
_NODE_EXPECTED_WASM_MEM = "123"
_NODE_EXPECTED_WASM_GROW_RESULT = "328"
_NODE_EXPECTED_WASM_GROW_MEM = "321"
# V8's x86-64 trap-handler Wasm cage reserves ~10 GiB (measured on Lumen) with
# an 8 GiB guard region minus the two committed 64 KiB pages (128 KiB) at its
# base after memory.grow(1). Both are address-space floors, never timing.
_NODE_WASM_RESERVATION_FLOOR_KIB = 8 * 1024 * 1024
_NODE_WASM_GUARD_FLOOR_KIB = 8 * 1024 * 1024 - 128
_NODE_ASYNC_BODY = "libuv-fs-promises\n"
_NODE_TIMER_FLOOR_MS = 25
_NODE_EXPECTED_WORKER = "77"
_NODE_EXPECTED_HTTP = "42:140"
_NODE_EXPECTED_REPORT = (
    f"pkg={_NODE_EXPECTED_PKG} jit={_NODE_EXPECTED_JIT_SUM} "
    f"wasm={_NODE_EXPECTED_WASM_RESULT}/{_NODE_EXPECTED_WASM_GROW_RESULT} "
    f"worker={_NODE_EXPECTED_WORKER} http={_NODE_EXPECTED_HTTP}\n"
)

_NODE_SMOKE_DRIVER_SH = r"""set -eu
export PATH=/bin:/usr/bin
export HOME=/work-node-smoke/home
export TMPDIR=/work-node-smoke/tmp
mkdir -p "$HOME" "$TMPDIR"

node_version=$(node --version)
printf 'node-version=%s\n' "$node_version"
node_eval=$(node -e 'let s = 0; for (let i = 1; i <= 100; i++) s += i * i; console.log(s);')
printf 'node-eval=%s\n' "$node_eval"
"""

_NODE_LOCAL_PKG_JSON = r"""{
  "name": "lumen-local-pkg",
  "version": "1.0.0",
  "main": "index.cjs"
}
"""

_NODE_LOCAL_PKG_INDEX_CJS = r"""'use strict';

exports.weightedSum = function weightedSum(xs) {
    let total = 0;
    for (let i = 0; i < xs.length; i++) {
        total += xs[i] * (i + 1);
    }
    return total;
};
"""

_NODE_APP_PACKAGE_JSON = r"""{
  "name": "lumen-node-app",
  "version": "1.0.0",
  "private": true,
  "scripts": {
    "test": "node app.cjs"
  }
}
"""

_NODE_APP_CJS = r"""'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const http = require('node:http');
const v8 = require('node:v8');
const { once } = require('node:events');
const { Worker } = require('node:worker_threads');
const localPkg = require('lumen-local-pkg');

const ASYNC_BODY = 'libuv-fs-promises\n';
const V8_OPTIMIZED_BIT = 16;

let done = false;
let currentStep = 'init';

process.on('exit', (code) => {
    if (!done && code === 0) {
        console.error(`main never settled (last step: ${currentStep})`);
        process.exitCode = 70;
    }
});

// Unref'd 240 s watchdog for app.cjs within run-d3.sh's shared 900 s Python
// driver timeout (which also covers /opt/m10/run.sh node and npm install).
const watchdog = setTimeout(() => {
    console.error(`node app watchdog expired during step=${currentStep}`);
    process.exit(71);
}, 240_000);
watchdog.unref();

function beginStep(name) {
    currentStep = name;
    console.log(`step=${name} start`);
}

function readProcStatmKiB() {
    const parts = fs.readFileSync('/proc/self/statm', 'utf8').trim().split(/\s+/);
    return {
        sizeKiB: Number(parts[0]) * 4,
        rssKiB: Number(parts[1]) * 4,
    };
}

function readProcStatusKiB(field) {
    const text = fs.readFileSync('/proc/self/status', 'utf8');
    const re = new RegExp(`^${field}:\\s+(\\d+)\\s+kB$`, 'm');
    const match = text.match(re);
    return match ? Number(match[1]) : -1;
}

function readLargestProtNoneKiB() {
    const text = fs.readFileSync('/proc/self/maps', 'utf8');
    let parsed = 0;
    let largestBytes = 0;
    for (const line of text.split('\n')) {
        const match = /^([0-9a-f]+)-([0-9a-f]+)\s+([rwxps-]{4})\b/.exec(line);
        if (!match) {
            continue;
        }
        parsed += 1;
        if (match[3].startsWith('---')) {
            const span = Number(BigInt('0x' + match[2]) - BigInt('0x' + match[1]));
            if (span > largestBytes) {
                largestBytes = span;
            }
        }
    }
    return parsed > 0 ? Math.floor(largestBytes / 1024) : -1;
}

// (module
//   (memory (export "mem") 1)
//   (func (export "store_and_add") (param i32 i32) (result i32)
//     local.get 0
//     local.get 1
//     i32.store
//     local.get 0
//     i32.load
//     i32.const 7
//     i32.add))
const WASM_WITH_MEMORY = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x05, 0x03, 0x01, 0x00, 0x01,
    0x07, 0x17, 0x02,
    0x03, 0x6d, 0x65, 0x6d, 0x02, 0x00,
    0x0d, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x5f, 0x61, 0x6e, 0x64, 0x5f, 0x61, 0x64, 0x64, 0x00, 0x00,
    0x0a, 0x13, 0x01, 0x11, 0x00,
    0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00,
    0x20, 0x00, 0x28, 0x02, 0x00,
    0x41, 0x07, 0x6a, 0x0b,
]);

async function main() {
    beginStep('npm-pkg');
    const pkgValue = localPkg.weightedSum([10, 20, 30]);
    assert.equal(pkgValue, 140);

    beginStep('v8-jit');
    // Enable V8 natives syntax before parsing `hot` so we deterministically
    // optimize it and assert kOptimized (bit 4 = 16).
    v8.setFlagsFromString('--allow-natives-syntax');
    const runJitCheck = new Function(`
        function hot(x) { return (x * 3 + 1) | 0; }
        %PrepareFunctionForOptimization(hot);
        let total = 0;
        for (let i = 0; i < 1000; i++) total += hot(i);
        %OptimizeFunctionOnNextCall(hot);
        for (let i = 1000; i < 10000; i++) total += hot(i);
        return { total, status: %GetOptimizationStatus(hot) };
    `);
    const jit = runJitCheck();
    assert.equal(jit.total, 149995000);
    assert.notEqual(jit.status & V8_OPTIMIZED_BIT, 0, `expected kOptimized, status=${jit.status}`);

    beginStep('wasm-memory');
    // Measure VmSize/VmRSS (/proc/self/statm), VmPTE (/proc/self/status), and
    // largest PROT_NONE VMA (/proc/self/maps) around WebAssembly linear-memory
    // creation so D3 captures V8's guard-region reservation on Lumen
    // (ARCHITECTURE section 8).
    const statmBefore = readProcStatmKiB();
    const largestNoneBeforeKiB = readLargestProtNoneKiB();
    const { instance } = await WebAssembly.instantiate(WASM_WITH_MEMORY);
    const wasmResult = instance.exports.store_and_add(16, 123);
    const wasmMemVal = new DataView(instance.exports.mem.buffer).getInt32(16, true);
    assert.equal(wasmResult, 130);
    assert.equal(wasmMemVal, 123);

    // Together with the >= 8 GiB reservation floors (trap-handler mode) checked
    // below, these out-of-bounds RuntimeErrors show the SIGSEGV -> trap handler
    // -> RuntimeError path before and after memory.grow(1).
    const isOobError = (err) =>
        err instanceof WebAssembly.RuntimeError && /memory access out of bounds/i.test(err.message);
    assert.throws(() => instance.exports.store_and_add(65536, 1), isOobError);

    // Growing linear memory by one 64 KiB page makes offset 65536 writable and
    // moves the out-of-bounds boundary to 131072.
    const prevPages = instance.exports.mem.grow(1);
    assert.equal(prevPages, 1);
    const wasmGrowResult = instance.exports.store_and_add(65536, 321);
    const wasmGrowMemVal = new DataView(instance.exports.mem.buffer).getInt32(65536, true);
    assert.equal(wasmGrowResult, 328);
    assert.equal(wasmGrowMemVal, 321);
    assert.throws(() => instance.exports.store_and_add(131072, 1), isOobError);

    const statmAfter = readProcStatmKiB();
    const vmPteKiB = readProcStatusKiB('VmPTE');
    const largestNoneAfterKiB = readLargestProtNoneKiB();

    beginStep('fs-promises');
    await fsp.mkdir('fs_out', { recursive: true });
    await fsp.writeFile('fs_out/async.txt', ASYNC_BODY, 'utf8');
    const asyncText = await fsp.readFile('fs_out/async.txt', 'utf8');
    const asyncStat = await fsp.stat('fs_out/async.txt');
    assert.equal(asyncText, ASYNC_BODY);
    assert.equal(asyncStat.size, Buffer.byteLength(ASYNC_BODY));

    beginStep('libuv-timer');
    const t0 = Date.now();
    await new Promise((resolve) => setTimeout(resolve, 30));
    const timerElapsedMs = Date.now() - t0;
    assert.ok(timerElapsedMs >= 25, `timer fired early: ${timerElapsedMs} ms`);

    beginStep('fs-watch');
    await fsp.writeFile('fs_out/watched.txt', 'before', 'utf8');
    let earlyEvent = null;
    const watcher = fs.watch('fs_out/watched.txt');
    const changed = new Promise((resolve, reject) => {
        watcher.once('change', (eventType, filename) => {
            earlyEvent = { eventType, filename };
            resolve(earlyEvent);
        });
        watcher.once('error', reject);
    });
    // Quiet window: two setImmediate turns plus a >= 50 ms wait with no write.
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(earlyEvent, null, `unexpected fs.watch event before write: ${JSON.stringify(earlyEvent)}`);
    await fsp.writeFile('fs_out/watched.txt', 'after', 'utf8');
    const watchEvent = await changed;
    watcher.close();
    assert.equal(watchEvent.eventType, 'change');
    assert.equal(watchEvent.filename, 'watched.txt');
    const watchedText = await fsp.readFile('fs_out/watched.txt', 'utf8');
    assert.equal(watchedText, 'after');

    beginStep('worker-threads');
    const worker = new Worker(
        `const { parentPort, workerData } = require('node:worker_threads');
         parentPort.postMessage(workerData.reduce((a, b) => a + b * b, 0));`,
        { eval: true, workerData: [4, 5, 6] }
    );
    const workerExited = once(worker, 'exit');
    const [workerResult] = await once(worker, 'message');
    assert.deepEqual(await workerExited, [0]);
    assert.equal(workerResult, 77);

    beginStep('loopback-http');
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');
        if (url.pathname !== '/compute') {
            res.writeHead(404);
            res.end('not-found');
            return;
        }
        const n = Number(url.searchParams.get('n'));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, double: n * 2, pkg: pkgValue }));
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const port = server.address().port;
    const httpReply = await new Promise((resolve, reject) => {
        http.get(`http://127.0.0.1:${port}/compute?n=21`, (res) => {
            let body = '';
            res.setEncoding('utf8');
            res.on('data', (chunk) => {
                body += chunk;
            });
            res.on('error', reject);
            res.on('end', () => resolve({ status: res.statusCode, body }));
        }).on('error', reject);
    });
    const serverClosed = once(server, 'close');
    server.close();
    await serverClosed;
    assert.equal(httpReply.status, 200);
    const parsed = JSON.parse(httpReply.body);
    assert.deepEqual(parsed, { ok: true, double: 42, pkg: 140 });
    const httpSummary = `${parsed.double}:${parsed.pkg}`;

    beginStep('report');
    const report = `pkg=${pkgValue} jit=${jit.total} wasm=${wasmResult}/${wasmGrowResult} worker=${workerResult} http=${httpSummary}\n`;
    await fsp.writeFile('fs_out/report.txt', report, 'utf8');
    const reportStat = await fsp.stat('fs_out/report.txt');
    assert.equal(reportStat.size, Buffer.byteLength(report));

    console.log(`npm-pkg=${pkgValue}`);
    console.log(`jit-sum=${jit.total}`);
    console.log(`jit-status=${jit.status}`);
    console.log(`wasm-result=${wasmResult}`);
    console.log(`wasm-mem-val=${wasmMemVal}`);
    console.log(`wasm-oob-trap=ok`);
    console.log(`wasm-grow-result=${wasmGrowResult}`);
    console.log(`wasm-grow-mem-val=${wasmGrowMemVal}`);
    console.log(`wasm-grow-oob-trap=ok`);
    console.log(`wasm-vmsize-before-kib=${statmBefore.sizeKiB}`);
    console.log(`wasm-vmsize-after-kib=${statmAfter.sizeKiB}`);
    console.log(`wasm-vmrss-kib=${statmAfter.rssKiB}`);
    console.log(`wasm-vmpte-kib=${vmPteKiB}`);
    console.log(`wasm-largest-none-before-kib=${largestNoneBeforeKiB}`);
    console.log(`wasm-largest-none-after-kib=${largestNoneAfterKiB}`);
    console.log(`timer-elapsed-ms=${timerElapsedMs}`);
    console.log(`fs-watch=${watchEvent.eventType}:${watchEvent.filename}`);
    console.log(`worker-result=${workerResult}`);
    console.log(`http-status=${httpReply.status}`);
    console.log(`http-body=${httpSummary}`);
    done = true;
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
"""

_NODE_FULL_DRIVER_SH = r"""set -eu
export PATH=/bin:/usr/bin
export HOME=/work-node/home
export TMPDIR=/work-node/tmp
export npm_config_cache=/work-node/npm-cache
mkdir -p "$HOME" "$TMPDIR" "$npm_config_cache" /work-node/m10

node_version=$(node --version)
printf 'node-version=%s\n' "$node_version"
npm_version=$(npm --version)
printf 'npm-version=%s\n' "$npm_version"

printf 'step=m10-offline-node start\n'
cp -a /opt/m10/run.sh /opt/m10/node /work-node/m10/
if ! sh /work-node/m10/run.sh node > /work-node/m10-node.log 2>&1; then
    cat /work-node/m10-node.log
    exit 11
fi
printf 'm10-offline-node=ok\n'

printf 'step=node-app-npm-install start\n'
cd /work-node/app
rc=0
timeout 300 npm install --offline --ignore-scripts --no-audit --no-fund --install-links \
    --cache "$npm_config_cache" file:../pkg > install.log 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    printf 'npm-install-failed rc=%d\n' "$rc" >&2
    cat install.log
    exit 12
fi
printf 'step=node-app-run start\n'
if ! npm test --offline --silent; then
    for log in "$npm_config_cache"/_logs/*-debug-*.log; do
        [ -f "$log" ] && tail -n 80 "$log" >&2
    done
    exit 13
fi
"""


@pytest.mark.heavy
def test_node_eval_smoke(boot, tmp_path, artifacts, request):
    """M10 D3 (#605): Alpine Node.js smoke check on a 2 GiB guest.

    Uses `build/alpine-runtimes.ext4` (#581/#592) with work directories, `HOME`,
    and `TMPDIR` on the ext4 image (never `/tmp`), asserting outcomes and
    floors only:
    - runs `node --version` (matching `vX.Y.Z`) and `node -e` computing a
      deterministic sum of squares;
    - checks the post-run free-frame low-water floor (`mem`), clean `sync`,
      and `e2fsck -fn`.
    """
    with _runtime_guest(
        boot,
        tmp_path,
        {
            "/work-node-smoke/run-d3-smoke.sh": _NODE_SMOKE_DRIVER_SH,
        },
    ) as guest:
        m, disk = guest.machine, guest.disk
        done, elapsed_s = _run_driver(
            m, "ash /work-node-smoke/run-d3-smoke.sh", timeout=_NODE_SMOKE_TIMEOUT
        )

        kv = parse_kv_lines(
            done.output.splitlines(),
            [
                "node-version",
                "node-eval",
            ],
        )
        _record_runtime_metrics(
            guest,
            artifacts,
            request,
            workload="node-smoke",
            elapsed_s=elapsed_s,
            node_version=kv["node-version"],
        )

        assert _NODE_VERSION_RE.fullmatch(kv["node-version"]), kv
        assert kv["node-eval"] == _NODE_EXPECTED_EVAL, kv

        _shutdown_and_fsck(m, disk)


@pytest.mark.heavy
def test_node_v8_jit_libuv_http_and_npm(boot, tmp_path, artifacts, request):
    """M10 D3 (#605): Alpine Node.js V8 JIT, libuv, HTTP, and offline npm gate.

    Uses `build/alpine-runtimes.ext4` (#581/#592) with work directories, `HOME`,
    `TMPDIR`, and npm cache on the ext4 image (never `/tmp`), asserting outcomes
    and floors only:
    - runs `#581`'s pinned offline `/opt/m10/run.sh node` (`npm install --offline`
      of `census-local-1.0.0.tgz` and `npm test --offline`: V8 hot loop, Wasm,
      `worker_threads`, loopback HTTP, and `fs.watch` change event) from a
      writable ext4 copy;
    - installs a staged local `file:` package offline (`npm install --offline
      --install-links`) into `/work-node/app` and executes it via `npm test
      --offline --silent`, exercising:
      - `require` of the installed local package;
      - deterministic V8 optimizing JIT compilation (`--allow-natives-syntax`
        `%OptimizeFunctionOnNextCall` + `%GetOptimizationStatus & 16`);
      - WebAssembly linear memory read/write, out-of-bounds `RuntimeError`
        before and after `memory.grow(1)` (which together with the >= 8 GiB
        `VmSize` delta and `PROT_NONE` guard-region floors in trap-handler mode
        show the `SIGSEGV -> trap handler -> RuntimeError` path; recording
        `/proc/self/statm`, `/proc/self/status` `VmPTE`, and largest
        `/proc/self/maps` `PROT_NONE` VMA before and after instantiation);
      - libuv `fs/promises` (`io_uring` returns `-ENOSYS`; the fallback path
        isn't observed), a timer elapsed floor (`>= 25 ms`), and `fs.watch`
        (no event before the write; a `change` event on `watched.txt` after it;
        Linux libuv: inotify);
      - `worker_threads` message/exit and an in-process loopback `127.0.0.1`
        HTTP server/client JSON exchange;
    - checks the post-run free-frame low-water floor (`mem`), clean `sync`,
      `e2fsck -fn`, real-directory (`Type: directory`) `node_modules` copies,
      preserved logs in `artifacts`, and persisted ext4 output files.
    """
    with _runtime_guest(
        boot,
        tmp_path,
        {
            "/work-node/pkg/package.json": _NODE_LOCAL_PKG_JSON,
            "/work-node/pkg/index.cjs": _NODE_LOCAL_PKG_INDEX_CJS,
            "/work-node/app/package.json": _NODE_APP_PACKAGE_JSON,
            "/work-node/app/app.cjs": _NODE_APP_CJS,
            "/work-node/run-d3.sh": _NODE_FULL_DRIVER_SH,
        },
        logs={
            "/work-node/m10-node.log": artifacts / "m10-node.log",
            "/work-node/app/install.log": artifacts / "install.log",
        },
    ) as guest:
        m, disk = guest.machine, guest.disk
        done, elapsed_s = _run_driver(m, "ash /work-node/run-d3.sh", timeout=_NODE_FULL_TIMEOUT)

        kv = parse_kv_lines(
            done.output.splitlines(),
            [
                "node-version",
                "npm-version",
                "m10-offline-node",
                "npm-pkg",
                "jit-sum",
                "jit-status",
                "wasm-result",
                "wasm-mem-val",
                "wasm-oob-trap",
                "wasm-grow-result",
                "wasm-grow-mem-val",
                "wasm-grow-oob-trap",
                "wasm-vmsize-before-kib",
                "wasm-vmsize-after-kib",
                "wasm-vmrss-kib",
                "wasm-vmpte-kib",
                "wasm-largest-none-before-kib",
                "wasm-largest-none-after-kib",
                "timer-elapsed-ms",
                "fs-watch",
                "worker-result",
                "http-status",
                "http-body",
            ],
        )
        jit_status = int(kv["jit-status"])
        timer_elapsed_ms = int(kv["timer-elapsed-ms"])
        vm_before_kib = int(kv["wasm-vmsize-before-kib"])
        vm_after_kib = int(kv["wasm-vmsize-after-kib"])
        vm_delta_kib = vm_after_kib - vm_before_kib
        vm_rss_kib = int(kv["wasm-vmrss-kib"])
        vm_pte_kib = int(kv["wasm-vmpte-kib"])
        largest_none_before_kib = int(kv["wasm-largest-none-before-kib"])
        largest_none_after_kib = int(kv["wasm-largest-none-after-kib"])

        # Record metrics before kv assertions so a failed check still keeps
        # the measured values in artifacts and JUnit properties.
        _record_runtime_metrics(
            guest,
            artifacts,
            request,
            workload="node",
            elapsed_s=elapsed_s,
            node_version=kv["node-version"],
            npm_version=kv["npm-version"],
            jit_status=jit_status,
            timer_elapsed_ms=timer_elapsed_ms,
            wasm_vmsize_before_kib=vm_before_kib,
            wasm_vmsize_after_kib=vm_after_kib,
            wasm_vmsize_delta_kib=vm_delta_kib,
            wasm_vmrss_kib=vm_rss_kib,
            wasm_vmpte_kib=vm_pte_kib,
            wasm_largest_none_before_kib=largest_none_before_kib,
            wasm_largest_none_after_kib=largest_none_after_kib,
        )

        assert _NODE_VERSION_RE.fullmatch(kv["node-version"]), kv
        assert _NPM_VERSION_RE.fullmatch(kv["npm-version"]), kv
        assert kv["m10-offline-node"] == "ok", kv
        assert kv["npm-pkg"] == _NODE_EXPECTED_PKG, kv
        assert kv["jit-sum"] == _NODE_EXPECTED_JIT_SUM, kv
        assert jit_status & _V8_OPTIMIZED_BIT, kv
        assert kv["wasm-result"] == _NODE_EXPECTED_WASM_RESULT, kv
        assert kv["wasm-mem-val"] == _NODE_EXPECTED_WASM_MEM, kv
        assert kv["wasm-oob-trap"] == "ok", kv
        assert kv["wasm-grow-result"] == _NODE_EXPECTED_WASM_GROW_RESULT, kv
        assert kv["wasm-grow-mem-val"] == _NODE_EXPECTED_WASM_GROW_MEM, kv
        assert kv["wasm-grow-oob-trap"] == "ok", kv
        assert vm_before_kib > 0 and vm_after_kib > 0 and vm_rss_kib > 0, kv
        assert vm_delta_kib >= _NODE_WASM_RESERVATION_FLOOR_KIB, (vm_delta_kib, kv)
        assert vm_pte_kib >= 0, kv
        assert largest_none_before_kib >= 0, kv
        assert largest_none_after_kib >= _NODE_WASM_GUARD_FLOOR_KIB, (
            largest_none_after_kib,
            kv,
        )
        assert timer_elapsed_ms >= _NODE_TIMER_FLOOR_MS, kv
        assert kv["fs-watch"] == "change:watched.txt", kv
        assert kv["worker-result"] == _NODE_EXPECTED_WORKER, kv
        assert kv["http-status"] == "200", kv
        assert kv["http-body"] == _NODE_EXPECTED_HTTP, kv

        _shutdown_and_fsck(m, disk)

        _assert_installed_package_dir(disk, "/work-node/m10/node/node_modules", "census-local")
        _assert_installed_package_dir(disk, "/work-node/app/node_modules", "lumen-local-pkg")
        assert {"async.txt", "watched.txt", "report.txt"} <= debugfs_names(
            disk, "/work-node/app/fs_out"
        )

        dump_dir = tmp_path / "node-dump"
        dump_dir.mkdir(exist_ok=True)
        async_bytes = dump_regular(disk, "/work-node/app/fs_out/async.txt", dump_dir / "async.txt")
        assert async_bytes == _NODE_ASYNC_BODY.encode("utf-8"), async_bytes
        report_bytes = dump_regular(
            disk, "/work-node/app/fs_out/report.txt", dump_dir / "report.txt"
        )
        assert report_bytes == _NODE_EXPECTED_REPORT.encode("utf-8"), report_bytes
        watched_bytes = dump_regular(
            disk, "/work-node/app/fs_out/watched.txt", dump_dir / "watched.txt"
        )
        assert watched_bytes == b"after", watched_bytes


_RUST_SMOKE_TIMEOUT = 180
_RUST_CARGO_TIMEOUT = 900
_RUST_VERSION_PREFIX = "rustc 1.83.0 "  # tools/alpine-runtimes.lock: rust 1.83.0-r1
_CARGO_VERSION_PREFIX = "cargo 1.83.0 "  # tools/alpine-runtimes.lock
_RUST_EXPECTED_ANSWER = "42"  # census_mac::answer!() and census_dep::answer()
_RUST_EXPECTED_THREADS = str(4 * 4096 * int(_RUST_EXPECTED_ANSWER))
_RUST_SMOKE_MAIN = r"""fn main() {
    let sum: u64 = (1..=100).sum();
    assert_eq!(sum, 5050);
    println!("rustc-smoke={sum}");
}
"""
# Only src/main.rs is swapped: print results for Python assertions while
# preserving the pinned macro, dependency, build script and workspace.
_RUST_CARGO_MAIN = r"""fn main() {
    let mac = census_mac::answer!();
    let dep = census_dep::answer();
    let build = env!("CENSUS_BUILD");
    let workers: Vec<_> = (0..4).map(|_| std::thread::spawn(|| {
        let data = vec![census_mac::answer!(); 4096];
        data.iter().sum::<u64>()
    })).collect();
    let sum: u64 = workers.into_iter().map(|w| w.join().unwrap()).sum();
    println!("cargo-macro={mac}");
    println!("cargo-vendor={dep}");
    println!("cargo-build={build}");
    println!("cargo-threads={sum}");
}
"""
_RUST_SMOKE_DRIVER_SH = r"""set -eu
export PATH=/bin:/usr/bin
export HOME=/work-rust-smoke/home
export TMPDIR=/work-rust-smoke/tmp
mkdir -p "$HOME" "$TMPDIR"
cd /work-rust-smoke
printf 'step=rustc-version start\n'
rust_version=$(rustc --version)
printf 'rust-version=%s\n' "$rust_version"
printf 'step=rustc-build start\n'
rc=0
timeout 100 rustc --edition=2021 main.rs -o tiny > build.log 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    cat build.log
    printf 'rustc-build-rc=%s\n' "$rc"
    case "$rc" in 124|143) printf 'step=rustc-build timed-out\n' ;; esac
    exit 11
fi
printf 'step=rustc-run start\n'
rc=0
timeout 60 ./tiny > run.log 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    cat run.log
    printf 'rustc-run-rc=%s\n' "$rc"
    case "$rc" in 124|143) printf 'step=rustc-run timed-out\n' ;; esac
    exit 12
fi
cat run.log
"""
_RUST_CARGO_DRIVER_SH = r"""set -eu
export PATH=/bin:/usr/bin
export HOME=/work-rust/home
export TMPDIR=/work-rust/tmp
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
mkdir -p "$HOME" "$TMPDIR" /work-rust/m10
printf 'step=rustc-version start\n'
rust_version=$(rustc --version)
printf 'rust-version=%s\n' "$rust_version"
printf 'step=cargo-version start\n'
cargo_version=$(cargo --version)
printf 'cargo-version=%s\n' "$cargo_version"

printf 'step=m10-offline-rust start\n'
cp -a /opt/m10/run.sh /opt/m10/rust /work-rust/m10/ || { echo "rust-copy-m10-failed" >&2; exit 20; }
# run.sh executes ./target/debug/census, so its target must stay at that path.
export CARGO_TARGET_DIR=/work-rust/m10/rust/target
test ! -e "$CARGO_TARGET_DIR" || {
    printf 'rust-target-exists=%s\n' "$CARGO_TARGET_DIR" >&2
    exit 23
}
rc=0
timeout 350 sh /work-rust/m10/run.sh rust > /work-rust/m10-rust.log 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    cat /work-rust/m10-rust.log
    printf 'm10-rust-rc=%s\n' "$rc"
    case "$rc" in 124|143) printf 'step=m10-rust timed-out\n' ;; esac
    exit 12
fi
printf 'm10-offline-rust=ok\n'

printf 'step=cargo-build start\n'
cp -a /opt/m10/rust /work-rust/project || { echo "rust-copy-project-failed" >&2; exit 21; }
cp /work-rust/main.rs /work-rust/project/src/main.rs || { echo "rust-copy-main-failed" >&2; exit 22; }
cd /work-rust/project
export CARGO_HOME=/work-rust/cargo-home
export CARGO_TARGET_DIR=/work-rust/target
mkdir -p "$CARGO_HOME"
test ! -e "$CARGO_TARGET_DIR" || {
    printf 'cargo-target-exists=%s\n' "$CARGO_TARGET_DIR" >&2
    exit 24
}
# Keep the image's pinned workspace, lockfile, vendor checksums, macro and build script.
rc=0
timeout 350 cargo build --offline --locked > /work-rust/build.log 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    cat /work-rust/build.log
    printf 'cargo-build-rc=%s\n' "$rc"
    case "$rc" in 124|143) printf 'step=cargo-build timed-out\n' ;; esac
    exit 13
fi
printf 'step=cargo-run start\n'
rc=0
timeout 60 "$CARGO_TARGET_DIR/debug/census" > /work-rust/run.log 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    cat /work-rust/run.log
    printf 'cargo-run-rc=%s\n' "$rc"
    case "$rc" in 124|143) printf 'step=cargo-run timed-out\n' ;; esac
    exit 14
fi
cat /work-rust/run.log
"""


@pytest.mark.heavy
def test_rustc_tiny_smoke(boot, tmp_path, artifacts, request):
    """M10 D2 (#604): rustc compiles and runs a one-file program on ext4.

    Check the version, computed output, frame floor, clean filesystem, and
    persisted x86-64 executable on a 2 GiB guest; timings are observational.
    """
    with _runtime_guest(
        boot,
        tmp_path,
        {
            "/work-rust-smoke/main.rs": _RUST_SMOKE_MAIN,
            "/work-rust-smoke/run-d2.sh": _RUST_SMOKE_DRIVER_SH,
        },
        logs={
            "/work-rust-smoke/build.log": artifacts / "rustc-build.log",
            "/work-rust-smoke/run.log": artifacts / "rustc-run.log",
        },
    ) as guest:
        m, disk = guest.machine, guest.disk
        done, elapsed_s = _run_driver(
            m, "ash /work-rust-smoke/run-d2.sh", timeout=_RUST_SMOKE_TIMEOUT
        )
        kv = parse_kv_lines(done.output.splitlines(), ["rust-version", "rustc-smoke"])
        _record_runtime_metrics(
            guest,
            artifacts,
            request,
            workload="rust-smoke",
            elapsed_s=elapsed_s,
            rust_version=kv["rust-version"],
            result=kv["rustc-smoke"],
        )
        assert kv["rust-version"].startswith(_RUST_VERSION_PREFIX), kv
        assert kv["rustc-smoke"] == "5050", kv
        _shutdown_and_fsck(m, disk)
        _assert_x86_64_elf(
            disk, "/work-rust-smoke/tiny", tmp_path / "rust-tiny", elf_types=_ELF_EXEC_TYPES
        )


@pytest.mark.heavy
def test_rustc_cargo_with_proc_macro(boot, tmp_path, artifacts, request):
    """M10 D2 (#604): offline locked Cargo builds the pinned proc-macro workspace.

    Run #581's workload unchanged, then build a fresh copy whose binary prints
    the macro, vendored dependency, build-script and joined-thread results.
    Keep caches and temporaries on ext4; check the frame floor, fsck and both ELFs.
    """
    with _runtime_guest(
        boot,
        tmp_path,
        {
            "/work-rust/main.rs": _RUST_CARGO_MAIN,
            "/work-rust/run-d2.sh": _RUST_CARGO_DRIVER_SH,
        },
        logs={
            "/work-rust/m10-rust.log": artifacts / "m10-rust.log",
            "/work-rust/build.log": artifacts / "cargo-build.log",
            "/work-rust/run.log": artifacts / "cargo-run.log",
        },
    ) as guest:
        m, disk = guest.machine, guest.disk
        done, elapsed_s = _run_driver(m, "ash /work-rust/run-d2.sh", timeout=_RUST_CARGO_TIMEOUT)
        kv = parse_kv_lines(
            done.output.splitlines(),
            [
                "rust-version",
                "cargo-version",
                "m10-offline-rust",
                "cargo-macro",
                "cargo-vendor",
                "cargo-build",
                "cargo-threads",
            ],
        )
        _record_runtime_metrics(
            guest,
            artifacts,
            request,
            workload="rust-cargo",
            elapsed_s=elapsed_s,
            rust_version=kv["rust-version"],
            cargo_version=kv["cargo-version"],
            cargo_macro=kv["cargo-macro"],
            cargo_vendor=kv["cargo-vendor"],
            cargo_build=kv["cargo-build"],
            cargo_threads=kv["cargo-threads"],
        )
        assert kv["rust-version"].startswith(_RUST_VERSION_PREFIX), kv
        assert kv["cargo-version"].startswith(_CARGO_VERSION_PREFIX), kv
        assert kv["m10-offline-rust"] == "ok", kv
        assert kv["cargo-macro"] == _RUST_EXPECTED_ANSWER, kv
        assert kv["cargo-vendor"] == _RUST_EXPECTED_ANSWER, kv
        assert kv["cargo-build"] == "ready", kv
        assert kv["cargo-threads"] == _RUST_EXPECTED_THREADS, kv
        _shutdown_and_fsck(m, disk)
        _assert_x86_64_elf(
            disk,
            "/work-rust/target/debug/census",
            tmp_path / "rust-census",
            elf_types=_ELF_EXEC_TYPES,
        )
        _assert_x86_64_elf(
            disk,
            "/work-rust/m10/rust/target/debug/census",
            tmp_path / "m10-rust-census",
            elf_types=_ELF_EXEC_TYPES,
        )


_GO_SMOKE_TIMEOUT = 300
_GO_FULL_TIMEOUT = 600
_GO_STEP_TIMEOUT = 240
_GO_VERSION_TIMEOUT = 30
_GO_COMPILE_ALLOWANCE = 90
_GO_VERSION = "go version go1.23.9 linux/amd64"  # tools/alpine-runtimes.lock
_GO_EXPECTED_COUNT = 64
_GO_EXPECTED_SUM = sum(n * n for n in range(1, _GO_EXPECTED_COUNT + 1))
_GO_EXPECTED_HTTP = f"count={_GO_EXPECTED_COUNT} sum={_GO_EXPECTED_SUM}"
_GO_MOD = "module lumen.local/gate\n\ngo 1.23\n"
_GO_HELLO = 'package main\nimport "fmt"\nfunc main() { fmt.Println("hello=lumen-go") }\n'
_GO_MAIN = r"""package main

import (
    "fmt"
    "io"
    "net"
    "net/http"
    "os"
    "runtime"
    "sync"
)

const wantCount, wantSum = @COUNT@, @SUM@

func fanout() (int, int) {
    jobs := make(chan int)
    results := make(chan int)
    var wg sync.WaitGroup
    for worker := 0; worker < 8; worker++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for n := range jobs {
                results <- n * n
            }
        }()
    }
    go func() {
        // Keep the input literal independent of the expected count.
        for n := 1; n <= 64; n++ {
            jobs <- n
        }
        close(jobs)
        wg.Wait()
        close(results)
    }()
    count, total := 0, 0
    for n := range results {
        count++
        total += n
    }
    return count, total
}

func main() {
    procs := runtime.GOMAXPROCS(0)
    count, total := fanout()
    if count != wantCount || total != wantSum {
        panic(fmt.Sprintf("fanout: count=%d sum=%d", count, total))
    }
    runtime.GC()
    listener, err := net.Listen("tcp", "127.0.0.1:0")
    if err != nil {
        panic(err)
    }
    wantBody := fmt.Sprintf("count=%d sum=%d", count, total)
    server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        if r.Method != "GET" || r.URL.Path != "/fanout" {
            http.Error(w, "unexpected request", http.StatusBadRequest)
            return
        }
        fmt.Fprint(w, wantBody)
    })}
    served := make(chan struct{})
    go func() {
        err := server.Serve(listener)
        if err != http.ErrServerClosed {
            fmt.Fprintln(os.Stderr, "Serve:", err)
            os.Exit(1)
        }
        close(served)
    }()
    // No proxy or external network, and no short guest-clock deadline:
    // the step's timeout and the driver watchdog bound a stalled exchange.
    transport := &http.Transport{Proxy: nil}
    client := &http.Client{Transport: transport}
    response, err := client.Get("http://" + listener.Addr().String() + "/fanout")
    if err != nil {
        panic(err)
    }
    body, err := io.ReadAll(response.Body)
    closeErr := response.Body.Close()
    if err != nil || closeErr != nil || response.StatusCode != 200 || string(body) != wantBody {
        panic(fmt.Sprintf("HTTP: status=%d body=%q read=%v close=%v", response.StatusCode, body, err, closeErr))
    }
    transport.CloseIdleConnections()
    if err := server.Close(); err != nil {
        panic(err)
    }
    <-served
    fmt.Printf("numcpu=%d\n", runtime.NumCPU())
    fmt.Printf("gomaxprocs=%d\ngoroutines-count=%d\ngoroutines-sum=%d\n", procs, count, total)
    fmt.Printf("http-status=%d\nhttp-body=%s\nhttp-closed=ok\n", response.StatusCode, body)
}
""".replace("@COUNT@", str(_GO_EXPECTED_COUNT)).replace("@SUM@", str(_GO_EXPECTED_SUM))
_GO_TEST = r"""package main

import "testing"

func TestFanout(t *testing.T) {
    count, total := fanout()
    if count != wantCount || total != wantSum {
        t.Fatalf("fanout: count=%d sum=%d", count, total)
    }
}
"""
_GO_ENV_SH = r"""set -eu
export PATH=/bin:/usr/bin
export HOME=/work-go/home GOPATH=/work-go/gopath GOCACHE=/work-go/cache
export GOTMPDIR=/work-go/tmp TMPDIR=/work-go/tmp
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
export GOPRIVATE= GONOPROXY= GONOSUMDB= GOFLAGS=-mod=readonly
mkdir -p "$HOME" "$GOPATH" "$GOCACHE" "$GOTMPDIR"
cd /work-go/app
step() {
    name=$1 code=$2 log=$3 signal=$4 seconds=$5
    shift 5
    printf 'step=%s start\n' "$name"
    rc=0
    # BusyBox signals only the direct child; Go compile/test children are orphaned on TERM.
    timeout -k 10 -s "$signal" "$seconds" "$@" > "$log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        cat "$log" || true
        case "$rc" in
            124|131|137|143) printf 'step=%s timed-out\n' "$name" ;;
        esac
        # After SIGQUIT the Go runtime exits 2, just like a panic; the log says which.
        printf '%s-rc=%s\n' "$name" "$rc"
        exit "$code"
    fi
}
"""


def _go_driver(*, full: bool) -> str:
    """Return the smoke or full ash script; watchdogs scale with timeout_scale().

    Failed steps exit 10-15 (20 for copy, 21/22 for cache cleanup) and print
    <step>-rc=, plus timed-out for watchdog signal/timeout exit codes.
    """
    scale = timeout_scale()
    step_timeout = max(1, int(_GO_STEP_TIMEOUT * scale))
    version_timeout = max(1, int(_GO_VERSION_TIMEOUT * scale))
    test_timeout = max(1, int(max(30, _GO_STEP_TIMEOUT - _GO_COMPILE_ALLOWANCE) * scale))
    script = (
        _GO_ENV_SH
        + rf"""
step go-version 10 /work-go/version.log TERM {version_timeout} go version
printf 'go-version='
cat /work-go/version.log
"""
    )
    if not full:
        script += rf"""
step go-run 11 /work-go/run.log TERM {step_timeout} go run .
cat /work-go/run.log
"""
    else:
        script += rf"""
mkdir -p /work-go/m10
cp -a /opt/m10/run.sh /opt/m10/go /opt/m10/go-proxy /work-go/m10/ || {{
    echo "go-copy-m10-failed" >&2
    exit 20
}}
step m10-offline-go 15 /work-go/m10-go.log TERM {step_timeout} sh /work-go/m10/run.sh go
printf 'm10-offline-go=ok\n'
# The pinned workload's own caches (GOCACHE and GOPATH under its base) are
# removed to make room on the image for the supplemental build.
# Its built binary (go/main) stays for the on-disk ELF check.
[ -d /work-go/m10/go-build ] && [ -d /work-go/m10/go-cache ] || {{ echo go-cache-missing >&2; exit 21; }}
rm -rf /work-go/m10/go-build /work-go/m10/go-cache || {{ echo go-cache-rm-failed >&2; exit 22; }}
step go-test 12 /work-go/test.log TERM {step_timeout} go test -timeout {test_timeout}s -count=1 -v ./...
printf 'go-test=ok\n'
step go-build 13 /work-go/build.log TERM {step_timeout} go build -o /work-go/app/main .
# The image's BusyBox timeout supports -s SIG; QUIT dumps Go goroutines.
step go-binary 14 /work-go/run.log QUIT {step_timeout} ./main
cat /work-go/run.log
"""
    return script


@pytest.mark.heavy
def test_go_run_smoke(boot, tmp_path, artifacts, request):
    """D1 (#603): offline Alpine Go compiles and runs hello on a 2 GiB guest.

    Check the version, hello output, frame floor and persisted output after
    sync/e2fsck. Sources, home, temporary files and caches all live on ext4.
    """
    with _runtime_guest(
        boot,
        tmp_path,
        {
            "/work-go/app/go.mod": _GO_MOD,
            "/work-go/app/main.go": _GO_HELLO,
            "/work-go/run-d1.sh": _go_driver(full=False),
        },
        logs={f"/work-go/{name}": artifacts / name for name in ("version.log", "run.log")},
    ) as guest:
        m, disk = guest.machine, guest.disk
        done, elapsed_s = _run_driver(m, "ash /work-go/run-d1.sh", timeout=_GO_SMOKE_TIMEOUT)
        kv = parse_kv_lines(done.output.splitlines(), ["go-version", "hello"])
        _record_runtime_metrics(
            guest,
            artifacts,
            request,
            workload="go-smoke",
            elapsed_s=elapsed_s,
            go_version=kv["go-version"],
        )
        assert kv["go-version"] == _GO_VERSION, kv
        assert kv["hello"] == "lumen-go", kv
        _shutdown_and_fsck(m, disk)
    assert (artifacts / "run.log").read_bytes() == b"hello=lumen-go\n"


@pytest.mark.heavy
def test_go_build_goroutines_and_http(boot, tmp_path, artifacts, request):
    """D1 (#603): offline go test/build and an ext4 binary's goroutine/HTTP gate.

    Run #581's pinned file:// GOPROXY workload unchanged. The extra program
    supplies printed WaitGroup/channel fanout and HTTP results it lacks, and
    checks NumCPU/GOMAXPROCS against the guest SMP from Lumen's affinity mask.
    Check same-process loopback HTTP and clean server shutdown, frame floor,
    persisted ELF/report and sync/e2fsck. Compiler/test child processes must
    finish with pidfd support unavailable on Lumen; this checks the outcome,
    not the fallback syscalls.
    """
    with _runtime_guest(
        boot,
        tmp_path,
        {
            "/work-go/app/go.mod": _GO_MOD,
            "/work-go/app/main.go": _GO_MAIN,
            "/work-go/app/main_test.go": _GO_TEST,
            "/work-go/run-d1.sh": _go_driver(full=True),
        },
        logs={
            f"/work-go/{name}": artifacts / name
            for name in ("version.log", "m10-go.log", "test.log", "build.log", "run.log")
        },
    ) as guest:
        m, disk = guest.machine, guest.disk
        done, elapsed_s = _run_driver(m, "ash /work-go/run-d1.sh", timeout=_GO_FULL_TIMEOUT)
        report_keys = [
            "numcpu",
            "gomaxprocs",
            "goroutines-count",
            "goroutines-sum",
            "http-status",
            "http-body",
            "http-closed",
        ]
        kv = parse_kv_lines(
            done.output.splitlines(), ["go-version", "m10-offline-go", "go-test", *report_keys]
        )
        _record_runtime_metrics(
            guest,
            artifacts,
            request,
            workload="go-build",
            elapsed_s=elapsed_s,
            go_version=kv["go-version"],
        )
        assert kv["go-version"] == _GO_VERSION, kv
        assert kv["go-test"] == "ok", kv
        assert kv["m10-offline-go"] == "ok", kv
        assert int(kv["numcpu"]) == guest.smp, kv
        assert int(kv["gomaxprocs"]) == guest.smp, kv
        assert int(kv["goroutines-count"]) == _GO_EXPECTED_COUNT, kv
        assert int(kv["goroutines-sum"]) == _GO_EXPECTED_SUM, kv
        assert kv["http-status"] == "200", kv
        assert kv["http-body"] == _GO_EXPECTED_HTTP, kv
        assert kv["http-closed"] == "ok", kv
        _shutdown_and_fsck(m, disk)
        _assert_x86_64_elf(
            disk, "/work-go/app/main", tmp_path / "go-main", elf_types=_ELF_EXEC_TYPES
        )
        _assert_x86_64_elf(
            disk, "/work-go/m10/go/main", tmp_path / "m10-go-main", elf_types=_ELF_EXEC_TYPES
        )
    report = "".join(f"{key}={kv[key]}\n" for key in report_keys)
    assert (artifacts / "run.log").read_bytes() == report.encode()
    test_log = (artifacts / "test.log").read_text()
    assert "--- PASS: TestFanout" in test_log and "\nPASS\n" in test_log, test_log

    m10_log = (artifacts / "m10-go.log").read_text()
    assert re.search(r"^ok[ \t]+census\.local/workload[ \t]+", m10_log, re.MULTILINE), m10_log
