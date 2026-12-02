"""M10 Tier-1 runtime heavy gates (ARCHITECTURE sections 8 and 15).

Each gate runs unmodified Alpine binaries from `build/alpine-runtimes.ext4`
(#581/#592) on a 2 GiB guest under KVM (`@pytest.mark.heavy`), with work
directories on the ext4 image (never `/tmp`) and assertions on outcomes and
floors only (no timing ceilings; CLAUDE.md "Tests on a busy host").
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import struct
import sys
import time
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from lumen_harness import BUILD_DIR
from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.gvisor_guest import Shard
from lumen_harness.qemu import EXIT_SUCCESS, Devices, Machine, default_accel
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

# Heavy-shard assignment for M10 D1-D4 so each runtime gate runs on exactly one
# of heavy.yml's 4 KVM shards (`LUMEN_GVISOR_SHARD=i/4`) and D1-D4 execute in
# parallel. Placed by measured shard durations on main before D4 (re-check as
# D1-D2 land); keeps Go and Node off shard 2, which also runs `test_mm_scale`.
# D3 (shard 3) and D4 (shard 4) are implemented here; D1-D2 entries reserve
# shards for the exact test names in docs/ARCHITECTURE.md section 8's M10 issue
# table (parallel lanes must use those names). Local unsharded runs (unset
# `LUMEN_GVISOR_SHARD`) run every test.
_RUNTIME_SHARDS: dict[str, int] = {
    "test_go_run_smoke": 1,
    "test_go_build_goroutines_and_http": 1,
    "test_rustc_tiny_smoke": 2,
    "test_rustc_cargo_with_proc_macro": 2,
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
_CPP20_BUILD_TIMEOUT = 1200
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


@contextlib.contextmanager
def _runtime_guest(
    boot, tmp_path: Path, files: Mapping[str, str]
) -> Iterator[tuple[Machine, Path]]:
    """Clone `alpine-runtimes.ext4`, stage `files`, boot a 2 GiB 2-vCPU guest
    with virtio-rng, yield `(machine, disk)`, and clean up both in `finally`."""
    runtime_image = _require_runtime_rootfs()
    disk: Path | None = None
    m: Machine | None = None
    try:
        disk = copy_dev_rootfs(tmp_path, src=runtime_image, name="alpine-runtimes.ext4")
        stage_guest_files(disk, tmp_path, files)
        m = boot_with_virtio_rng(
            boot,
            "qemutest",
            memory="2048M",
            extra=["-smp", "2"],
            devices=Devices(blk_image=disk, rng=True),
        )
        m.expect(PROMPT, _RUNTIME_BOOT_TIMEOUT)
        assert "INFO  smp: 2 CPUs online\n" in m.output, m.output
        yield m, disk
    finally:
        if m is not None:
            m.close()
        if disk is not None:
            disk.unlink(missing_ok=True)


def _run_driver(m: Machine, cmd: str, *, timeout: float) -> tuple[BusyboxRun, float]:
    """Run a busybox driver command, asserting clean exit and no kernel crash."""
    started = time.monotonic()
    done = run_busybox(m, cmd, timeout=timeout)
    elapsed_s = time.monotonic() - started
    assert done.status == 0, done.raw
    assert CRASH_BEGIN not in m.output
    return done, elapsed_s


def _record_runtime_metrics(
    m: Machine,
    artifacts: Path,
    request: pytest.FixtureRequest,
    *,
    prefix: str,
    workload: str,
    elapsed_s: float,
    **extra: object,
) -> dict[str, object]:
    """Check the free-frame low-water floor and record observational metrics."""
    frames = mem_frames(m)
    free_frames, owned_frames, _, _ = frames
    min_free_frames = assert_frame_floor(m, frames=frames)

    # Observational metrics only (never asserted against timing ceilings).
    metrics: dict[str, object] = {
        "workload": workload,
        "accelerator": default_accel(),
        "guest_mib": 2048,
        "smp": 2,
        "wall_seconds": round(elapsed_s, 3),
        "free_frames": free_frames,
        "owned_frames": owned_frames,
        "min_free_frames": min_free_frames,
        **extra,
    }
    (artifacts / f"{workload}-metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    for key, value in metrics.items():
        # Append directly to user_properties rather than calling
        # `record_property` to avoid pytest's xunit2 PytestWarning while
        # still emitting `<property>` entries in `scenarios-heavy.xml`.
        request.node.user_properties.append((f"{prefix}_{key}", value))
    return metrics


def _shutdown_and_fsck(m: Machine, disk: Path) -> None:
    """Sync ext4, exit QEMU cleanly, close the guest, and run `e2fsck -fn`."""
    assert run(m, "sync", 120) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(30) == EXIT_SUCCESS
    m.close()
    e2fsck_check(disk)


def _assert_x86_64_elf(disk: Path, guest_path: str, dest: Path, *, elf_types: set[int]) -> None:
    """Assert `guest_path` is a persisted regular x86-64 ELF of an expected `e_type`."""
    data = dump_regular(disk, guest_path, dest)
    assert len(data) >= 64, f"{guest_path} too small ({len(data)} B)"
    assert data[:6] == b"\x7fELF\x02\x01", data[:16]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_type in elf_types and e_machine == 62, (guest_path, e_type, e_machine)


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
    ) as (m, disk):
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

        _record_runtime_metrics(
            m,
            artifacts,
            request,
            prefix="cpp20",
            workload="cpp20",
            elapsed_s=elapsed_s,
            gpp_version=kv["g++-version"],
        )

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
            disk, "/work-cpp20/m10/cpp/libsum.so", dump_dir / "libsum.so", elf_types={3}
        )
        _assert_x86_64_elf(
            disk, "/work-cpp20/m10/cpp/main", dump_dir / "m10-main", elf_types={2, 3}
        )
        _assert_x86_64_elf(
            disk, "/work-cpp20/app/libmath20.so", dump_dir / "libmath20.so", elf_types={3}
        )
        _assert_x86_64_elf(disk, "/work-cpp20/app/worker.o", dump_dir / "worker.o", elf_types={1})
        _assert_x86_64_elf(disk, "/work-cpp20/app/app", dump_dir / "app", elf_types={2, 3})
        report_bytes = dump_regular(
            disk, "/work-cpp20/app/fs_out/report.txt", dump_dir / "report.txt"
        )
        assert report_bytes == _CPP20_EXPECTED_REPORT.encode("utf-8"), report_bytes
        build_log = debugfs(disk, "cat /work-cpp20/app/build.log")
        assert "-std=c++20" in build_log and "libmath20.so" in build_log, build_log


# Shard 3 runs gVisor (~7 min on KVM) plus both Node gates inside heavy.yml's
# 60-minute job timeout. Keeping smoke <= 300 s and full <= 900 s (with a
# 600 s unref'd in-guest watchdog in app.cjs and 600 s in /opt/m10/node/main.cjs)
# leaves comfortable headroom even if a run hits its watchdog.
_NODE_SMOKE_TIMEOUT = 300
_NODE_FULL_TIMEOUT = 900
_NODE_VERSION_RE = re.compile(r"v\d+\.\d+\.\d+")
_NPM_VERSION_RE = re.compile(r"\d+\.\d+\.\d+")
_NODE_EXPECTED_EVAL = "338350"
_NODE_EXPECTED_PKG = "140"
_NODE_EXPECTED_JIT_SUM = "149995000"
_NODE_EXPECTED_WASM_RESULT = "130"
_NODE_EXPECTED_WASM_MEM = "123"
_NODE_EXPECTED_WASM_GROW_RESULT = "328"
_NODE_EXPECTED_WASM_GROW_MEM = "321"
_NODE_WASM_GUARD_FLOOR_KIB = 8 * 1024 * 1024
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

// Generous unref'd watchdog well below the Python driver timeout so a stuck
// async step names itself rather than hanging silently.
const watchdog = setTimeout(() => {
    console.error(`node app watchdog expired during step=${currentStep}`);
    process.exit(71);
}, 600_000);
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

    // Out-of-bounds store hits the guard region -> SIGSEGV -> V8 trap handler
    // -> WebAssembly.RuntimeError, proving trap recovery works.
    assert.throws(
        () => instance.exports.store_and_add(65536, 1),
        (err) => err instanceof WebAssembly.RuntimeError && /memory access out of bounds/i.test(err.message)
    );

    // Growing linear memory by one 64 KiB page makes offset 65536 writable.
    const prevPages = instance.exports.mem.grow(1);
    assert.equal(prevPages, 1);
    const wasmGrowResult = instance.exports.store_and_add(65536, 321);
    const wasmGrowMemVal = new DataView(instance.exports.mem.buffer).getInt32(65536, true);
    assert.equal(wasmGrowResult, 328);
    assert.equal(wasmGrowMemVal, 321);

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
    let watchSeq = 0;
    let writeSeq = 0;
    let eventSeq = 0;
    const watcher = fs.watch('fs_out/watched.txt');
    const changed = new Promise((resolve, reject) => {
        watcher.once('change', (eventType, filename) => {
            eventSeq = ++watchSeq;
            resolve({ eventType, filename });
        });
        watcher.once('error', reject);
    });
    writeSeq = ++watchSeq;
    await fsp.writeFile('fs_out/watched.txt', 'after', 'utf8');
    const watchEvent = await changed;
    watcher.close();
    assert.ok(writeSeq > 0 && eventSeq > writeSeq, `event preceded write: ${writeSeq} vs ${eventSeq}`);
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
    console.log(`wasm-vmsize-before-kib=${statmBefore.sizeKiB}`);
    console.log(`wasm-vmsize-after-kib=${statmAfter.sizeKiB}`);
    console.log(`wasm-vmrss-kib=${statmAfter.rssKiB}`);
    console.log(`wasm-vmpte-kib=${vmPteKiB}`);
    console.log(`wasm-largest-none-before-kib=${largestNoneBeforeKiB}`);
    console.log(`wasm-largest-none-after-kib=${largestNoneAfterKiB}`);
    console.log(`fs-promises-size=${asyncStat.size}`);
    console.log(`timer-elapsed-ms=${timerElapsedMs}`);
    console.log(`fs-watch=${watchEvent.eventType}:${watchEvent.filename}`);
    console.log(`worker-result=${workerResult}`);
    console.log(`http-status=${httpReply.status}`);
    console.log(`http-body=${httpSummary}`);
    console.log(`report-size=${reportStat.size}`);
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
if ! npm install --offline --ignore-scripts --no-audit --no-fund --install-links \
    --cache "$npm_config_cache" file:../pkg > install.log 2>&1; then
    cat install.log
    exit 12
fi
printf 'step=node-app-run start\n'
npm test --offline --silent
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
    ) as (m, disk):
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
        assert _NODE_VERSION_RE.fullmatch(kv["node-version"]), kv
        assert kv["node-eval"] == _NODE_EXPECTED_EVAL, kv

        _record_runtime_metrics(
            m,
            artifacts,
            request,
            prefix="node_smoke",
            workload="node-smoke",
            elapsed_s=elapsed_s,
            node_version=kv["node-version"],
        )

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
      - WebAssembly linear memory read/write, out-of-bounds guard-page trap
        recovery (`WebAssembly.RuntimeError`), `memory.grow(1)`, and a >= 8 GiB
        `VmSize` guard-region reservation floor (recording `/proc/self/statm`,
        `/proc/self/status` `VmPTE`, and largest `/proc/self/maps` `PROT_NONE`
        VMA before and after instantiation);
      - libuv `fs/promises` (confirming epoll/threadpool fallback with
        `io_uring` at `-ENOSYS`), a timer elapsed floor (`>= 25 ms`), and
        `fs.watch` change event (`change`, `watched.txt`, ordered after the
        write; libuv inotify backend);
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
    ) as (m, disk):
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
                "wasm-vmsize-before-kib",
                "wasm-vmsize-after-kib",
                "wasm-vmrss-kib",
                "wasm-vmpte-kib",
                "wasm-largest-none-before-kib",
                "wasm-largest-none-after-kib",
                "fs-promises-size",
                "timer-elapsed-ms",
                "fs-watch",
                "worker-result",
                "http-status",
                "http-body",
                "report-size",
            ],
        )
        assert _NODE_VERSION_RE.fullmatch(kv["node-version"]), kv
        assert _NPM_VERSION_RE.fullmatch(kv["npm-version"]), kv
        assert kv["m10-offline-node"] == "ok", kv
        assert kv["npm-pkg"] == _NODE_EXPECTED_PKG, kv
        assert kv["jit-sum"] == _NODE_EXPECTED_JIT_SUM, kv
        assert int(kv["jit-status"]) & 16, kv
        assert kv["wasm-result"] == _NODE_EXPECTED_WASM_RESULT, kv
        assert kv["wasm-mem-val"] == _NODE_EXPECTED_WASM_MEM, kv
        assert kv["wasm-oob-trap"] == "ok", kv
        assert kv["wasm-grow-result"] == _NODE_EXPECTED_WASM_GROW_RESULT, kv
        assert kv["wasm-grow-mem-val"] == _NODE_EXPECTED_WASM_GROW_MEM, kv
        vm_before_kib = int(kv["wasm-vmsize-before-kib"])
        vm_after_kib = int(kv["wasm-vmsize-after-kib"])
        vm_delta_kib = vm_after_kib - vm_before_kib
        vm_rss_kib = int(kv["wasm-vmrss-kib"])
        vm_pte_kib = int(kv["wasm-vmpte-kib"])
        largest_none_before_kib = int(kv["wasm-largest-none-before-kib"])
        largest_none_after_kib = int(kv["wasm-largest-none-after-kib"])
        assert vm_before_kib > 0 and vm_after_kib > 0 and vm_rss_kib > 0, kv
        assert vm_delta_kib >= _NODE_WASM_GUARD_FLOOR_KIB, (vm_delta_kib, kv)
        assert vm_pte_kib >= 0, kv
        assert largest_none_before_kib >= 0 and largest_none_after_kib >= 0, kv
        assert int(kv["fs-promises-size"]) == len(_NODE_ASYNC_BODY.encode("utf-8")), kv
        assert int(kv["timer-elapsed-ms"]) >= _NODE_TIMER_FLOOR_MS, kv
        assert kv["fs-watch"] == "change:watched.txt", kv
        assert kv["worker-result"] == _NODE_EXPECTED_WORKER, kv
        assert kv["http-status"] == "200", kv
        assert kv["http-body"] == _NODE_EXPECTED_HTTP, kv
        assert int(kv["report-size"]) == len(_NODE_EXPECTED_REPORT.encode("utf-8")), kv

        _record_runtime_metrics(
            m,
            artifacts,
            request,
            prefix="node",
            workload="node",
            elapsed_s=elapsed_s,
            node_version=kv["node-version"],
            npm_version=kv["npm-version"],
            jit_status=int(kv["jit-status"]),
            timer_elapsed_ms=int(kv["timer-elapsed-ms"]),
            wasm_vmsize_before_kib=vm_before_kib,
            wasm_vmsize_after_kib=vm_after_kib,
            wasm_vmsize_delta_kib=vm_delta_kib,
            wasm_vmrss_kib=vm_rss_kib,
            wasm_vmpte_kib=vm_pte_kib,
            wasm_largest_none_before_kib=largest_none_before_kib,
            wasm_largest_none_after_kib=largest_none_after_kib,
        )

        _shutdown_and_fsck(m, disk)

        dump_regular(disk, "/work-node/m10-node.log", artifacts / "m10-node.log")
        dump_regular(disk, "/work-node/app/install.log", artifacts / "install.log")

        assert "census-local" in debugfs_names(disk, "/work-node/m10/node/node_modules")
        census_pkg_stat = debugfs(disk, "stat /work-node/m10/node/node_modules/census-local")
        assert "Type: directory" in census_pkg_stat, census_pkg_stat
        assert {"index.cjs", "package.json"} <= debugfs_names(
            disk, "/work-node/m10/node/node_modules/census-local"
        )
        assert "lumen-local-pkg" in debugfs_names(disk, "/work-node/app/node_modules")
        local_pkg_stat = debugfs(disk, "stat /work-node/app/node_modules/lumen-local-pkg")
        assert "Type: directory" in local_pkg_stat, local_pkg_stat
        assert {"index.cjs", "package.json"} <= debugfs_names(
            disk, "/work-node/app/node_modules/lumen-local-pkg"
        )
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
