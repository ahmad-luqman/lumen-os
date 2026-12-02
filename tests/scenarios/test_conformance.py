"""Linux ABI conformance suites (ARCHITECTURE section 15): musl's libc-test
core in M8 (D4, #396), gVisor's syscall suites in M9 and M10.

The core runs every built static and dynamic test under its own runtest."""

import json
import os
import re
import sys
import time
from pathlib import Path

import pytest
from lumen_harness import gvisor, gvisor_guest, libctest
from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.klog import LOUD, is_host_timed, level_of, without_stamp
from lumen_harness.qemu import EXIT_SUCCESS, Devices, default_accel
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import BUSYBOX_EXIT, copy_dev_rootfs, copy_rootfs, debugfs, e2fsck_check
from lumen_harness.shell import PROMPT, run


def test_musl_libc_test_core(boot, tmp_path, artifacts):
    """D4: every built libc-test runs in Lumen, with strict expected failures.

    Timeouts and listed flaky failures get one retry, preserving both
    attempts. Missing EXIT lines and runner errors cannot be expected away.
    """
    # libc-test is its own target (`make libc-test`, after `make deps-zig`):
    # `make test` leaves it out, so a local run without it skips. CI builds
    # it first, so there a missing build fails rather than skips (as
    # test_libctest.py's _require_build and D1's developer-image guard do).
    if not (libctest.BUILD / libctest.TESTS_FILE).is_file():
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail("build/libc-test/tests.txt is missing: CI runs `make libc-test` first")
        pytest.skip("no build/libc-test (run `make deps-zig libc-test`)")
    tests = libctest.read_tests()
    assert len(tests) == len(set(tests)) == 284
    assert sum(libctest.is_static(test) for test in tests) == 140
    assert (libctest.BUILD / "not-built.txt").read_text() == ""
    assert libctest.linkage_problems() == []
    xfail = libctest.load_xfail()
    # The minirootfs supplies musl and busybox; only this test's private
    # image is staged. Keep the build's relative paths for dlopen's DSOs.
    disk = copy_rootfs(tmp_path)
    debugfs(disk, "mkdir /libc-test", write=True)
    debugfs(disk, "mkdir /libc-test/src", write=True)
    for directory in ("common", "functional", "regression"):
        debugfs(disk, f"mkdir /libc-test/src/{directory}", write=True)
    libraries = sorted(
        p.relative_to(libctest.BUILD).as_posix() for p in libctest.BUILD.glob("src/*/*.so")
    )
    for name in [libctest.RUNTEST, *tests, *libraries, libctest.TESTS_FILE]:
        debugfs(disk, f'write "{libctest.BUILD / name}" /libc-test/{name}', write=True)
    script = tmp_path / "libc-test.sh"
    script.write_text(
        "cd /libc-test || exit 1\n"
        f'./{libctest.RUNTEST} -t 30 "$1" </dev/null 2>&1\n'
        "status=$?\n"
        'printf "\\nEXIT %s %s\\n" "$1" "$status"\n'
    )
    debugfs(disk, f'write "{script}" /libc-test.sh', write=True)
    e2fsck_check(disk)
    m = boot_with_virtio_rng(
        boot, "qemutest", memory="512M", devices=Devices(blk_image=disk, rng=True)
    )
    m.expect(PROMPT, 60)
    transcript = artifacts / "libc-test.log"

    def execute(test):
        # An outer harness limit, distinct from runtest's guest timeout.
        raw = run(
            m,
            f"linux /bin/busybox ash /libc-test.sh {test}",
            180,
            # libc-test deliberately faults children; runtest's verdict
            # decides whether that signal was expected by the test.
            allow=r"WARN  user: pid \d+: killed by signal \d+: trap \d+ error=0x[0-9a-f]+ rip=0x[0-9a-f]+ cr2=0x[0-9a-f]+$",
        )
        lines = raw.splitlines()
        done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
        assert done and int(done.group(1)) == 0, raw
        return "\n".join(lines[:-1]) + "\n"

    with transcript.open("w") as output:
        for test in tests:
            entry = xfail.get(test)
            text = libctest.run_with_retry(
                test,
                lambda test=test: execute(test),
                retry_failure=entry is not None and entry.kind == "flaky",
            )
            output.write(text)
            output.flush()
    verdict = libctest.compare(libctest.parse(transcript.read_text()), xfail, tests)
    assert CRASH_BEGIN not in m.output
    assert run(m, "sync", 60) == "sync: ok\n"
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)
    assert verdict.ok, verdict.summary()


_GVISOR_ALLOWED_WARN = re.compile(
    r"WARN  user: pid \d+: killed by signal \d+: trap \d+ error=0x[0-9a-f]+ rip=0x[0-9a-f]+ cr2=0x[0-9a-f]+$"
    # Listener pool exhaustion under socket_stress/backlog cases (logged once
    # per episode by kernel/src/net/stack.rs; tracked by #545).
    r"|WARN  net: listener SockId \{ idx: \d+, generation: \d+ \}: pool refill failed: NoBufs \(once per episode\)$"
)


# These exact cases touch past the backing object's EOF; their verdict must
# still pass. Trap lines stay global via _GVISOR_ALLOWED_WARN across suites.
_GVISOR_SIGBUS_CASES = frozenset(
    {
        "mmap_test:MMapDeathTest.TruncateAfterCOWBreak",
        "mmap_test:MMapFileTest.MapOffsetBeyondEnd",
        "mmap_test:MMapFileTest.ReadSharedTruncateSIGBUS",
        "mmap_test:MMapFileTest.WriteSharedTruncateSIGBUS",
        *(f"mmap_test:ReadWriteSharedPrivate/MMapFileParamTest.SigBusDeath/{i}" for i in range(6)),
        "mremap_test:MremapDeathTest.SharedAnon",
    }
)
_GVISOR_SIGBUS_WARN = re.compile(
    r"WARN  user: pid \d+: killed by signal 7: file-backed page fault "
    r"error=0x[46] rip=0x[0-9a-f]+ cr2=0x[0-9a-f]+$"
)


def _gvisor_executor(session, log_cases):
    """Associate logs with exact cases/retries; relies on kernel_logs being append-only."""

    def execute(cmd, binary, arg, log, timeout_s):
        before = len(session.kernel_logs)
        try:
            return session.execute(cmd, binary, arg, log, timeout_s)
        finally:
            if cmd == "CASE":
                for index in range(before, len(session.kernel_logs)):
                    log_cases[index] = f"{binary}:{arg}"

    return execute


def _unexpected_gvisor_logs(
    logs: list[str], accel: str, log_cases: dict[int, str] | None = None
) -> list[str]:
    log_cases = log_cases or {}
    unexpected = []
    for index, line in enumerate(logs):
        text = without_stamp(line)
        if (
            level_of(line) in LOUD
            and not is_host_timed(line, accel)
            and _GVISOR_ALLOWED_WARN.match(text) is None
            and not _is_case_sigbus(text, log_cases.get(index))
        ):
            unexpected.append(line)
    return unexpected


def _is_case_sigbus(text: str, case: str | None) -> bool:
    return case in _GVISOR_SIGBUS_CASES and _GVISOR_SIGBUS_WARN.fullmatch(text) is not None


@pytest.mark.heavy
def test_gvisor_socket_suite(boot, tmp_path, artifacts, request, pytestconfig):
    """M9 D4 (#490, #550): gVisor's socket, epoll, eventfd and timerfd subset on Lumen.

    Runs each case in its own process (--gtest_filter=<case>) as root on
    build/alpine-gvisor.ext4 with loopback-only networking (no external NIC)
    and a 60 s outer per-case watchdog (`gvisor.GUEST_CASE_TIMEOUT_S`; 15 s
    in `gvisor.GUEST_LISTED_TIMEOUT_S` for cases listed as `timeout`; the
    native reference runner keeps 300 s in `gvisor.CASE_TIMEOUT_S`). Every
    TIMEOUT not listed as `timeout`, and every flaky FAIL, is retried once;
    the retry decides while the first attempt and per-case attempt durations
    stay in gvisor-report.json. Cases listed as `timeout` run once with no
    retry.
    Every native baseline pass must pass minus reviewed entries in
    tests/conformance/gvisor-xfail.txt; ERRORs, missing results and stale
    xfails are never excused.

    `LUMEN_GVISOR_SHARD=i/n` (allowed under CI; unsharded is the local default)
    deterministically splits the 34 binaries by greedy longest-first duration
    balancing (`gvisor_guest.BINARY_DURATIONS_S`), checks only that shard's
    binaries against the baseline and xfail list, and stamps
    `<property name="shard" value="i/n"/>` on the JUnit testcase so `status.py`
    passes the heavy feature row only when every shard `1..n` ran and passed.
    After each binary, one progress line with outcome counts, elapsed time, and
    the slowest cases is written to real stderr (bypassing pytest capture).

    Kernel log lines logged before and during each case are checked for
    unexpected WARN/ERROR lines (excluding host-timed warnings and deliberate
    `WARN  user: pid ...: killed by signal ...` lines from tests that provoke
    user traps, where gtest's own verdict decides whether the signal was
    expected). File-backed SIGBUS is exempt only in the exact EOF death cases
    named by _GVISOR_SIGBUS_CASES. Local subset runs (`LUMEN_GVISOR_BINARIES`, forbidden in CI)
    write their report and check the selected binaries, then skip so they
    cannot record a green heavy-tier pass.
    """
    _run_gvisor_suite(
        boot,
        tmp_path,
        artifacts,
        request,
        pytestconfig,
        image=gvisor.IMAGE,
        build=gvisor.BUILD,
        native=gvisor.NATIVE_FILE,
        xfail=gvisor.load_xfail(gvisor.XFAIL_FILE),
        expected_count=gvisor.SOCKET_BINARY_COUNT,
    )


@pytest.mark.heavy
def test_gvisor_mm_suite(boot, tmp_path, artifacts, request, pytestconfig):
    """M10 D5 (#607): gate all 17 mm/signal binaries against reviewed xfails.

    The native musl sigtimedwait timeout keeps its short watchdog, without an
    xfail. Hardware exception cases remain strict: KVM supplies the evidence
    for #AC/#XM and x87 #MF without fwait that TCG does not implement.
    A local TCG run is expected to fail on the four ExceptionTest cases.
    Build with `make gvisor-mm-tests rootfs-gvisor-mm`.
    LUMEN_GVISOR_SHARD splits this suite independently across the heavy jobs;
    unmeasured binaries use gvisor_guest's default duration until KVM reports
    provide weights. Reports use LUMEN_GVISOR_MM_REPORT, separate from sockets.
    """
    _run_gvisor_suite(
        boot,
        tmp_path,
        artifacts,
        request,
        pytestconfig,
        image=gvisor.MM_IMAGE,
        build=gvisor.MM_BUILD,
        native=gvisor.MM_NATIVE_FILE,
        xfail=gvisor.load_xfail(gvisor.MM_XFAIL_FILE),
        expected_count=len(gvisor.MM_BINARIES),
        report_env="LUMEN_GVISOR_MM_REPORT",
        allow_native_timeout=True,
        report_name="gvisor-mm-report.json",
        build_command="make gvisor-mm-tests rootfs-gvisor-mm",
    )


def _run_gvisor_suite(
    boot,
    tmp_path,
    artifacts,
    request,
    pytestconfig,
    *,
    image,
    build,
    native,
    xfail,
    expected_count,
    allow_native_timeout=False,
    report_env="LUMEN_GVISOR_REPORT",
    report_name="gvisor-report.json",
    build_command="make gvisor-tests rootfs-gvisor",
):
    if not image.is_file():
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail(f"{image} is missing: run `{build_command}`")
        pytest.skip(f"no {image}; run `{build_command}`")

    if not native.is_file():
        pytest.fail(f"missing {native}: re-record the native reference on Linux")
    baseline = gvisor.read_native(native, allow_timeout=allow_native_timeout)
    disk = copy_dev_rootfs(tmp_path, src=image, name=image.name)
    image_tests = [
        line.strip() for line in debugfs(disk, "cat /gvisor/tests.txt").splitlines() if line.strip()
    ]
    assert len(image_tests) == len(set(image_tests)) == expected_count, image_tests
    if (build / "tests.txt").is_file():
        assert image_tests == gvisor.read_tests(build)
    gvisor.check_xfail_binary_names(image_tests, xfail)
    baseline_binaries = {case.split(":", 1)[0] for case in baseline}
    assert baseline_binaries == set(image_tests), sorted(baseline_binaries ^ set(image_tests))

    selection = gvisor_guest.resolve_selection(image_tests)
    selected = list(selection.binaries)
    if selection.junit_shard is not None:
        # Append directly to user_properties rather than calling `record_property`
        # to avoid pytest's xunit2 PytestWarning while still writing `<property>`
        # on `<testcase>` under both direct and pytest-xdist `-n 1` runs.
        request.node.user_properties.append(("shard", selection.junit_shard))
    runner = tmp_path / "gvisor-runner.sh"
    runner.write_text(gvisor_guest.GUEST_RUNNER_SCRIPT)
    debugfs(disk, f'write "{runner}" {gvisor_guest.GUEST_RUNNER_PATH}', write=True)
    e2fsck_check(disk)

    accel = default_accel()
    m = boot_with_virtio_rng(
        boot, "qemutest", memory="512M", devices=Devices(blk_image=disk, rng=True)
    )
    m.expect(PROMPT, 60)

    logs_dir = artifacts / "logs"
    report_path = artifacts / report_name
    problems_path = artifacts / "gvisor-problems.txt"
    extra_report = os.environ.get(report_env, "").strip()
    runs: dict[str, gvisor.Run] = {}
    started = time.monotonic()
    env_info = {
        "mode": "per-case",
        "accel": accel,
        "memory": "512M",
        "shard": str(selection.shard) if selection.shard is not None else None,
        "subset": selection.is_subset,
        "binaries_selected": len(selected),
        "binaries_total": len(image_tests),
    }

    def save_report(kernel_warnings: list[str] | None = None) -> dict:
        info = dict(env_info)
        if kernel_warnings is not None:
            info["unexpected_kernel_logs"] = kernel_warnings
        data = gvisor.report_data(selected, runs, time.monotonic() - started, environment=info)
        text = json.dumps(data, indent=2, sort_keys=True) + "\n"
        report_path.write_text(text)
        if extra_report:
            target = Path(extra_report)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        return data

    save_report()
    session = gvisor_guest.GuestSession(m)
    log_cases: dict[int, str] = {}
    execute = _gvisor_executor(session, log_cases)
    try:
        with session:
            for idx, binary in enumerate(selected, 1):
                bin_started = time.monotonic()
                runs[binary] = gvisor_guest.run_guest_binary(
                    execute,
                    binary,
                    logs=logs_dir,
                    xfail=xfail,
                    baseline=baseline,
                )
                save_report()
                gvisor_guest.write_progress(
                    gvisor_guest.format_progress_line(
                        binary,
                        runs[binary],
                        time.monotonic() - bin_started,
                        index=idx,
                        total=len(selected),
                        shard=selection.shard,
                    ),
                    pytestconfig=pytestconfig,
                )
                if session.broken is not None:
                    break
    except gvisor_guest.GuestRunnerError:
        assert session.broken is not None
    finally:
        unexpected_logs = _unexpected_gvisor_logs(session.kernel_logs, accel, log_cases)
        report = save_report(unexpected_logs)

    problems = gvisor.compare_binaries(selected, runs, baseline, xfail)
    if session.broken is not None and not any(session.broken in p for p in problems):
        problems.append(session.broken)
    problems.extend(f"unexpected kernel log: {line}" for line in unexpected_logs)
    problems_path.write_text("\n".join(problems) + ("\n" if problems else ""))

    assert CRASH_BEGIN not in m.output
    if session.broken is None:
        assert run(m, "sync", 60) == "sync: ok\n"
        m.send_line("exit")
        assert m.wait_exit(10) == EXIT_SUCCESS
        e2fsck_check(disk)
    assert not problems, gvisor_guest.format_problems(problems, report)
    if selection.is_subset:
        scope = f"shard {selection.shard} " if selection.shard is not None else ""
        pytest.skip(
            f"local subset ({scope}{len(selected)}/{len(image_tests)} binaries: "
            f"{', '.join(selected)}); report written, not a full heavy-tier pass"
        )
