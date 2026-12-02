"""M10 Tier-1 runtime heavy gates (ARCHITECTURE sections 8 and 15).

Each gate runs unmodified Alpine binaries from `build/alpine-runtimes.ext4`
(#581/#592) on a 2 GiB guest under KVM (`@pytest.mark.heavy`), with work
directories on the ext4 image (never `/tmp`) and assertions on outcomes and
floors only (no timing ceilings; CLAUDE.md "Tests on a busy host").
"""

from __future__ import annotations

import json
import os
import struct
import sys
import time
from pathlib import Path

import pytest
from lumen_harness import BUILD_DIR
from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.gvisor_guest import Shard
from lumen_harness.qemu import EXIT_SUCCESS, Devices, default_accel
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import (
    BUSYBOX_EXIT,
    copy_dev_rootfs,
    debugfs,
    debugfs_names,
    e2fsck_check,
)
from lumen_harness.shell import PROMPT, mem_frames, parse_kv_lines, run

# Heavy-shard assignment for M10 D1-D4 so each runtime gate runs on exactly one
# of heavy.yml's 4 KVM shards (`LUMEN_GVISOR_SHARD=i/4`) and D1-D4 execute in
# parallel. D4 (the lightest runtime gate) shares shard 2 with `test_mm_scale`.
# Local unsharded runs (unset `LUMEN_GVISOR_SHARD`) run every test.
_RUNTIME_SHARDS: dict[str, int] = {
    "test_go_run_smoke": 1,
    "test_go_build_goroutines_and_http": 1,
    "test_cpp20_multifile_build": 2,
    "test_rustc_tiny_smoke": 3,
    "test_rustc_cargo_with_proc_macro": 3,
    "test_node_eval_smoke": 4,
    "test_node_v8_jit_libuv_http_and_npm": 4,
}


def _require_runtime_shard(test_name: str) -> None:
    """Skip `test_name` unless it belongs to the active `LUMEN_GVISOR_SHARD`.

    Non-gVisor heavy tests emit no `<property name="shard">` on their JUnit
    testcase: `n - 1` shards record `<skipped/>` and the single owning shard
    records the real outcome, so `merge-junit` and `status --check --tier heavy`
    see exactly one result per test.
    """
    raw = os.environ.get("LUMEN_GVISOR_SHARD", "").strip()
    if not raw:
        return
    shard = Shard.parse(raw)
    slot = _RUNTIME_SHARDS[test_name]
    target = ((slot - 1) % shard.total) + 1
    if shard.index != target:
        pytest.skip(f"{test_name} runs on heavy shard {target}/{shard.total} (current: {shard})")


_CPP20_IMAGE = BUILD_DIR / "alpine-runtimes.ext4"
_CPP20_BOOT_TIMEOUT = 120
_CPP20_BUILD_TIMEOUT = 1200
_CPP20_FRAME_FLOOR_MIB = 64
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


def _cpp20_require_runtime_rootfs() -> Path:
    """Skip locally when `build/alpine-runtimes.ext4` is absent; fail on Linux CI."""
    if not _CPP20_IMAGE.is_file():
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail(
                "build/alpine-runtimes.ext4 is missing: run `make deps-runtimes rootfs-runtimes` first"
            )
        pytest.skip("no build/alpine-runtimes.ext4 (run `make deps-runtimes rootfs-runtimes`)")
    return _CPP20_IMAGE


def _cpp20_stage_files(disk: Path, tmp_path: Path, files: dict[str, str]) -> None:
    """Write `guest_path -> content` fixtures into `disk` before QEMU opens it."""
    stage_dir = tmp_path / "cpp20-stage"
    stage_dir.mkdir(exist_ok=True)
    root_names = debugfs_names(disk, "/")
    top_dirs = {Path(p).parts[1] for p in files if len(Path(p).parts) >= 3}
    for name in sorted(top_dirs):
        assert name not in root_names, f"staging directory /{name} already exists on {disk}"
    created: set[str] = {"/"}
    for guest_path in files:
        for parent in reversed(Path(guest_path).parents):
            parent_str = str(parent)
            if parent_str in created:
                continue
            debugfs(disk, f"mkdir {parent_str}", write=True)
            created.add(parent_str)
    for idx, (guest_path, content) in enumerate(files.items()):
        local = stage_dir / f"{idx}-{Path(guest_path).name}"
        local.write_text(content, encoding="utf-8")
        debugfs(disk, f'write "{local}" {guest_path}', write=True)


def _cpp20_dump_regular(disk: Path, guest_path: str, dest: Path) -> bytes:
    """Assert `guest_path` is a regular file on `disk`, dump it to `dest`, and return its bytes."""
    stat_out = debugfs(disk, f"stat {guest_path}")
    assert "Type: regular" in stat_out, stat_out
    debugfs(disk, f'dump {guest_path} "{dest}"')
    return dest.read_bytes()


def _cpp20_assert_x86_64_elf(
    disk: Path, guest_path: str, dest: Path, *, elf_types: set[int]
) -> int:
    """Assert `guest_path` is a persisted regular x86-64 ELF of an expected `e_type`."""
    data = _cpp20_dump_regular(disk, guest_path, dest)
    assert len(data) >= 64, f"{guest_path} too small ({len(data)} B)"
    assert data[:6] == b"\x7fELF\x02\x01", data[:16]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_type in elf_types and e_machine == 62, (guest_path, e_type, e_machine)
    return len(data)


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
    _require_runtime_shard("test_cpp20_multifile_build")
    runtime_image = _cpp20_require_runtime_rootfs()
    disk: Path | None = None
    m = None
    try:
        disk = copy_dev_rootfs(tmp_path, src=runtime_image, name="alpine-runtimes.ext4")
        _cpp20_stage_files(
            disk,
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
        )
        m = boot_with_virtio_rng(
            boot,
            "qemutest",
            memory="2048M",
            extra=["-smp", "2"],
            devices=Devices(blk_image=disk, rng=True),
        )
        m.expect(PROMPT, _CPP20_BOOT_TIMEOUT)
        assert "INFO  smp: 2 CPUs online\n" in m.output, m.output

        started = time.monotonic()
        raw = run(m, "linux /bin/busybox ash /work-cpp20/run-d4.sh", _CPP20_BUILD_TIMEOUT)
        elapsed_s = time.monotonic() - started

        lines = raw.splitlines()
        done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
        assert done, f"no `linux: /bin/busybox exit=...` line last:\n{raw}"
        assert int(done.group(1)) == 0, raw
        assert CRASH_BEGIN not in m.output

        kv = parse_kv_lines(
            lines[:-1],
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

        free_frames, owned_frames, min_free_frames, mem_out = mem_frames(m)
        assert min_free_frames <= free_frames <= owned_frames, mem_out
        assert min_free_frames * 4096 >= _CPP20_FRAME_FLOOR_MIB * 1024 * 1024, (
            f"free-frame low-water mark fell below {_CPP20_FRAME_FLOOR_MIB} MiB: "
            f"{min_free_frames} frames\n{mem_out}"
        )

        # Observational metrics only (never asserted against timing ceilings).
        metrics = {
            "workload": "cpp20",
            "accelerator": default_accel(),
            "guest_mib": 2048,
            "smp": 2,
            "gpp_version": kv["g++-version"],
            "wall_seconds": round(elapsed_s, 3),
            "free_frames": free_frames,
            "owned_frames": owned_frames,
            "min_free_frames": min_free_frames,
        }
        (artifacts / "cpp20-metrics.json").write_text(
            json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        for key, value in metrics.items():
            # Append directly to user_properties rather than calling
            # `record_property` to avoid pytest's xunit2 PytestWarning while
            # still emitting `<property>` entries in `scenarios-heavy.xml`.
            request.node.user_properties.append((f"cpp20_{key}", value))

        assert run(m, "sync", 120) == "sync: ok\n"
        m.send_line("exit")
        assert m.wait_exit(30) == EXIT_SUCCESS
        m.close()
        m = None

        e2fsck_check(disk)

        assert {"libsum.so", "main"} <= debugfs_names(disk, "/work-cpp20/m10/cpp")
        assert {"libmath20.so", "worker.o", "app", "build.log", "fs_out"} <= debugfs_names(
            disk, "/work-cpp20/app"
        )
        assert debugfs_names(disk, "/work-cpp20/app/fs_out") == {"report.txt"}

        dump_dir = tmp_path / "cpp20-dump"
        dump_dir.mkdir(exist_ok=True)
        # ET_DYN (3) for shared libraries and PIE executables; ET_EXEC (2) also allowed for executables; ET_REL (1) for objects.
        _cpp20_assert_x86_64_elf(
            disk, "/work-cpp20/m10/cpp/libsum.so", dump_dir / "libsum.so", elf_types={3}
        )
        _cpp20_assert_x86_64_elf(
            disk, "/work-cpp20/m10/cpp/main", dump_dir / "m10-main", elf_types={2, 3}
        )
        _cpp20_assert_x86_64_elf(
            disk, "/work-cpp20/app/libmath20.so", dump_dir / "libmath20.so", elf_types={3}
        )
        _cpp20_assert_x86_64_elf(
            disk, "/work-cpp20/app/worker.o", dump_dir / "worker.o", elf_types={1}
        )
        _cpp20_assert_x86_64_elf(disk, "/work-cpp20/app/app", dump_dir / "app", elf_types={2, 3})
        report_bytes = _cpp20_dump_regular(
            disk, "/work-cpp20/app/fs_out/report.txt", dump_dir / "report.txt"
        )
        assert report_bytes == _CPP20_EXPECTED_REPORT.encode("utf-8"), report_bytes
        build_log = debugfs(disk, "cat /work-cpp20/app/build.log")
        assert "-std=c++20" in build_log and "libmath20.so" in build_log, build_log
    finally:
        if m is not None:
            m.close()
        if disk is not None:
            disk.unlink(missing_ok=True)
