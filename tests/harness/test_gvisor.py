"""#454: gtest transcripts, strict xfails, bounded runners and the Linux reference."""

import ast
import fcntl
import hashlib
import importlib.util
import json
import os
import pty
import re
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

import pytest
from lumen_harness import REPO_ROOT, elf, gvisor, gvisor_build, gvisor_guest, libctest, rootfs
from lumen_harness.gvisor import Outcome
from lumen_harness.qemu import ExpectTimeout

# googletest v1.18.0 googletest/src/gtest.cc:3547,3575-3594,3628-3646:
# RUN/end records, optional parameter comments before duration, and repeated
# FAILED names in the summary. These fixtures model the printer, not Linux.
SAMPLE = """\
[==========] Running 3 tests from 2 test suites.
[ RUN      ] EventfdTest.Nonblock
[       OK ] EventfdTest.Nonblock (0 ms)
[ RUN      ] All/SocketTest.Send/IPv4
socket.cc:123: Failure
Expected: 0
[  FAILED  ] All/SocketTest.Send/IPv4, where GetParam() = IPv4 (10 ms)
[ RUN      ] EventfdTest.IllegalSeek
skipped on native Linux
[  SKIPPED ] EventfdTest.IllegalSeek (0 ms)
[==========] 3 tests from 2 test suites ran. (10 ms total)
[  PASSED  ] 1 test.
[  SKIPPED ] 1 test, listed below:
[  SKIPPED ] EventfdTest.IllegalSeek
[  FAILED  ] 1 test, listed below:
[  FAILED  ] All/SocketTest.Send/IPv4, where GetParam() = IPv4
"""


def _compare(binary, run, expected, xfail):
    # Legacy parser fixtures express a pass-only baseline as a set.
    return gvisor.compare(binary, run, dict.fromkeys(expected, "pass"), xfail)


NATIVE_ENV = {
    "uid": 0,
    "euid": 0,
    "capabilities": {"CapEff": "0000000000000000"},
    "mode": "per-case",
    "netns": "per-case",
    "zig_version": "0.15.2",
    "uname_r": "fixture",
}


@pytest.mark.parametrize("color", [False, True])
def test_gtest_output_parses_each_case(color):
    text = SAMPLE.replace("[ RUN      ]", "\x1b[32m[ RUN      ]\x1b[0m") if color else SAMPLE
    run = gvisor.parse(text, exit_code=1)
    assert run.errors == ()
    assert run.results == {
        "EventfdTest.Nonblock": Outcome.PASS,
        "All/SocketTest.Send/IPv4": Outcome.FAIL,
        "EventfdTest.IllegalSeek": Outcome.SKIP,
    }


@pytest.mark.parametrize(
    "text,code,error",
    [
        ("[  PASSED  ] 123 tests.\n", 0, "incomplete run"),
        (SAMPLE, 0, "exit 0 disagrees with verdicts (expected 1)"),
        (SAMPLE, 139, "exit 139 disagrees with verdicts (expected 1)"),
        (SAMPLE.replace("[ RUN      ] EventfdTest.Nonblock\n", ""), 1, "does not match RUN None"),
        (
            SAMPLE.replace("EventfdTest.Nonblock (0 ms)", "EventfdTest.Other (0 ms)"),
            1,
            "terminal case EventfdTest.Other",
        ),
        (
            SAMPLE.replace("[       OK ] EventfdTest.Nonblock (0 ms)\n", ""),
            1,
            "out-of-order RUN: All/SocketTest.Send/IPv4",
        ),
        (SAMPLE.replace("Running 3 tests", "Running 4 tests"), 1, "incomplete run: header=4"),
        (
            SAMPLE.replace("3 tests from 2 test suites ran.", "4 tests from 2 test suites ran."),
            1,
            "footer=4",
        ),
        (SAMPLE.split("[==========] 3 tests")[0], 1, "footer=None"),
        (SAMPLE + SAMPLE, 1, "duplicate run header"),
        (
            SAMPLE.replace("EventfdTest.IllegalSeek", "EventfdTest.Nonblock"),
            1,
            "duplicate case: EventfdTest.Nonblock",
        ),
        (SAMPLE.replace(" (0 ms)", ""), 1, "malformed gtest record"),
        (
            SAMPLE + "SetUpTestSuite or TearDownTestSuite failed\n",
            1,
            "suite failure outside a case",
        ),
        ("file.cc:42: Failure\n" + SAMPLE, 1, "assertion outside a case: file.cc:42: Failure"),
    ],
)
def test_broken_runs_never_become_expected_failures(text, code, error):
    run = gvisor.parse(text, exit_code=code)
    assert any(error in e for e in run.errors), run.errors
    expected = {f"socket_test:{case}" for case in run.results}
    xfail = {case: gvisor.Xfail("fixture", 454) for case in expected}
    assert any(error in e for e in _compare("socket_test", run, expected, xfail))


@pytest.mark.parametrize(
    "entry",
    [
        "eventfd_test:E.A",
        "eventfd_test:E.A # reason",
        "eventfd_test:E.A # #454",
        "eventfd_test:E.A # #537 #540",
        "eventfd_test:E.A # reason #0",
        "eventfd_test:E.A # reason #x",
        "eventfd_test:E.* # reason #454",
        "../eventfd_test:E.A # reason #454",
        "eventfd_test:E.A # reason #454\neventfd_test:E.A # again #455",
    ],
)
def test_xfail_entries_need_a_reason_and_issue(entry, tmp_path):
    with pytest.raises(ValueError, match="line"):
        gvisor.parse_xfail(entry)
    path = tmp_path / "xfail.txt"
    path.write_text(
        "# comment\n\n"
        "socket_test:All/Suite.Case/0 # unsupported option #454\n"
        "socket_test:All/Suite.Case/1 flaky # blocked before #537; tighten later #540\n"
    )
    assert gvisor.load_xfail(path) == {
        "socket_test:All/Suite.Case/0": gvisor.Xfail("unsupported option", 454),
        "socket_test:All/Suite.Case/1": gvisor.Xfail(
            "blocked before #537; tighten later", 540, "flaky"
        ),
    }


@pytest.mark.parametrize("outcome", list(Outcome))
def test_xfail_is_strict_and_missing_extra_stale_cases_fail(outcome):
    test = "eventfd_test:E.A"
    run = gvisor.Run(
        {"E.A": outcome}, retries={"E.A": outcome} if outcome is Outcome.TIMEOUT else {}
    )
    xfail = {test: gvisor.Xfail("fixture", 454)}
    assert bool(_compare("eventfd_test", run, {test}, xfail)) == (outcome is not Outcome.FAIL)
    assert bool(_compare("eventfd_test", run, {test}, {})) == (outcome is not Outcome.PASS)
    assert _compare("eventfd_test", run, {test, "eventfd_test:E.B"}, {})
    assert _compare("eventfd_test", run, set(), {})
    assert _compare("eventfd_test", run, set(), xfail)


def test_listing_keeps_parameters_and_excludes_only_disabled_cases():
    assert gvisor.parse_list(
        "All/Suite.\n  Case/0  # GetParam() = 123\n  Case/1\n  DISABLED_Off/0\n"
        "Typed/0.  # TypeParam = int\n  Case\nDISABLED_Suite.\n  Case\n"
    ) == {"All/Suite.Case/0", "All/Suite.Case/1", "Typed/0.Case"}
    for bad in ("", "Suite.\n  Case\n  Case\n", "garbage\n", "  Orphan\n"):
        with pytest.raises(ValueError):
            gvisor.parse_list(bad)


def _fake(root: Path, body: str):
    binary = root / "cmake/eventfd_test"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text("#!/bin/sh\n" + body)
    binary.chmod(0o755)


GOOD = """\
[==========] Running 1 test from 1 test suite.
[ RUN      ] E.A
[       OK ] E.A (0 ms)
[==========] 1 test from 1 test suite ran. (0 ms total)
[  PASSED  ] 1 test.
"""
LISTING = 'case "$*" in *--gtest_list_tests*) printf "E.\\n  A\\n"; exit 0;; esac\n'


def test_native_runner_checks_listing_exit_and_cleans_environment(tmp_path, monkeypatch):
    for key in ("GTEST_FILTER", "TEST_ON_GVISOR", "GVISOR_PLATFORM"):
        monkeypatch.setenv(key, "bad")
    _fake(
        tmp_path,
        LISTING
        + '[ -z "$GTEST_FILTER$TEST_ON_GVISOR$GVISOR_PLATFORM" ] || exit 5\n'
        + '[ "$PWD" = "$TEST_TMPDIR" ] || exit 6\n'
        + "cat <<'EOF'\n"
        + GOOD
        + "EOF\n",
    )
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs")
    assert run == gvisor.Run({"E.A": Outcome.PASS}, listed={"E.A"})
    assert (tmp_path / "logs/eventfd_test.1.log").read_text() == GOOD
    assert not (tmp_path / "logs/eventfd_test.2.log").exists()


class _WatchdogClock:
    """Partial `gvisor.time` stand-in for `gvisor._execute` watchdog tests.

    Replaces only `monotonic` and `sleep`. Real wall-clock time never expires a
    watchdog: `monotonic()` returns `now`, and `sleep()` calls `on_sleep(self)`
    to advance `now` only after the child has written its expected
    output/marker. While waiting for that marker, `sleep()` yields to the OS
    scheduler via a short real `time.sleep(0.005)`, and raises `AssertionError`
    after `real_limit_s` (default 30 s real-time cap) without progress so a
    regression fails instead of hanging.
    """

    def __init__(self, on_sleep, *, where: Path | str, real_limit_s: float = 30.0):
        self.now = 0.0
        self._on_sleep = on_sleep
        self._where = where
        self._real_sleep = time.sleep
        self._real_monotonic = time.monotonic
        self._real_limit_s = real_limit_s
        self._real_deadline = self._real_monotonic() + real_limit_s

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        if self._on_sleep(self):
            self._real_deadline = self._real_monotonic() + self._real_limit_s
            return
        if self._real_monotonic() >= self._real_deadline:
            raise AssertionError(
                f"no progress for {self._real_limit_s}s of real time (watching {self._where})"
            )
        self._real_sleep(0.005)


def _clock_advancing_when(path: Path, by: float) -> _WatchdogClock:
    """Return a `_WatchdogClock` that adds `by` on every sleep once `path` exists."""

    def advance(clock: _WatchdogClock) -> bool:
        if path.exists():
            clock.now += by
            return True
        return False

    return _WatchdogClock(advance, where=path)


def _patch_execute_clock(monkeypatch, clock_for):
    """Run `gvisor._execute` with the fake clock returned by `clock_for(argv, log, timeout_s)`."""
    execute = gvisor._execute

    def wrapped(argv, log, timeout_s, **kwargs):
        clock = clock_for(argv, log, timeout_s)
        if clock is None:
            return execute(argv, log, timeout_s, **kwargs)
        with monkeypatch.context() as patch:
            patch.setattr(gvisor, "time", clock)
            return execute(argv, log, timeout_s, **kwargs)

    monkeypatch.setattr(gvisor, "_execute", wrapped)


@pytest.mark.parametrize("filtered", [False, True])
def test_native_runner_resumes_after_timeout_without_replacing_verdicts(
    tmp_path, monkeypatch, filtered
):
    args = tmp_path / "args"
    resumed = "E.C" if filtered else "-E.A:E.B"
    initial = " --gtest_filter=E.A:E.B:E.C" if filtered else ""
    _fake(
        tmp_path,
        f'echo "$*" >> "{args}"\n'
        + 'case "$*" in *--gtest_list_tests*) printf "E.\\n  A\\n  B\\n  C\\n"; exit 0;; esac\n'
        + f"case \"$*\" in *--gtest_filter={resumed}) cat <<'EOF'\n"
        + GOOD.replace("E.A", "E.C")
        + "EOF\nexit 0;; esac\n"
        + "case \"$*\" in *--gtest_filter=E.B) cat <<'EOF'\n"
        + GOOD.replace("E.A", "E.B")
        + "EOF\nexit 0;; esac\n"
        + "cat <<'EOF'\n[==========] Running 3 tests from 1 test suite.\n"
        + "[ RUN      ] E.A\n[       OK ] E.A (0 ms)\n[ RUN      ] E.B\nEOF\nsleep 30\n",
    )

    def clock_for(argv, log, timeout_s):
        if log.name != "eventfd_test.1.log":
            return None

        def advance(clock: _WatchdogClock) -> bool:
            if log.exists() and "[ RUN      ] E.B\n" in log.read_text(errors="replace"):
                clock.now += timeout_s + 1.0
                return True
            return False

        return _WatchdogClock(advance, where=log)

    _patch_execute_clock(monkeypatch, clock_for)
    filters = {"eventfd_test": {"E.A", "E.B", "E.C"}} if filtered else None
    run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / "logs", timeout_s=5, filters=filters
    )
    assert run.results == {"E.A": Outcome.PASS, "E.B": Outcome.TIMEOUT, "E.C": Outcome.PASS}
    assert run.final_results == dict.fromkeys(("E.A", "E.B", "E.C"), Outcome.PASS)
    assert run.errors == () and not run.not_run
    assert args.read_text().splitlines() == [
        "--gtest_color=no" + initial + " --gtest_list_tests",
        "--gtest_color=no" + initial,
        "--gtest_color=no --gtest_filter=E.B",
        "--gtest_color=no --gtest_filter=" + resumed,
    ]
    # A misbehaving resumed binary cannot overwrite A's original pass.
    _fake(
        tmp_path,
        (tmp_path / "cmake/eventfd_test")
        .read_text()
        .split("\n", 1)[1]
        .replace(GOOD.replace("E.A", "E.C"), GOOD.replace("[       OK ]", "[  FAILED  ]")),
    )
    run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / "bad", timeout_s=5, filters=filters
    )
    assert run.results["E.A"] == Outcome.PASS
    assert "resumed case repeated: E.A" in run.errors
    assert run.not_run == {"E.C"}


@pytest.mark.parametrize("prefix", ["", GOOD, GOOD.split("[==========] 1 test")[0]])
def test_native_runner_watchdog_outside_case_is_error(tmp_path, monkeypatch, prefix):
    ready = tmp_path / "ready"
    _fake(
        tmp_path,
        LISTING + "cat <<'EOF'\n" + prefix + f'EOF\n: > "{ready}"\nsleep 30\n',
    )
    monkeypatch.setattr(gvisor, "time", _clock_advancing_when(ready, 10.0))
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", timeout_s=5)
    assert "watchdog expired outside a case" in run.errors
    assert not any("exit " in e for e in run.errors)
    assert not (tmp_path / "logs/eventfd_test.2.log").exists()


@pytest.mark.parametrize(
    "tail,error", [("exit 1", "listing failed: exit 1"), ("sleep 30", "listing timed out")]
)
def test_native_runner_rejects_partial_listing(tmp_path, monkeypatch, tail, error):
    ready = tmp_path / "ready"
    _fake(tmp_path, f'printf "E.\\n  A\\n"\n: > "{ready}"\n{tail}\n')
    if tail == "sleep 30":
        monkeypatch.setattr(gvisor, "time", _clock_advancing_when(ready, 10.0))
    run = gvisor.run_binary(
        tmp_path,
        "eventfd_test",
        logs=tmp_path / "logs",
        listing_timeout_s=5,
    )
    assert run.errors == (error,)
    assert run.results == {}
    assert not (tmp_path / "logs/eventfd_test.1.log").exists()


def test_native_runner_listing_has_its_own_timeout(tmp_path, monkeypatch):
    go = tmp_path / "list-go"
    _fake(
        tmp_path,
        f'case "$*" in *--gtest_list_tests*) while [ ! -e "{go}" ]; do sleep 0.01; done; '
        + 'printf "E.\\n  A\\n"; exit 0;; esac\n'
        + "cat <<'EOF'\n"
        + GOOD
        + "EOF\n",
    )
    timeouts: list[float] = []
    released = False

    def advance(clock: _WatchdogClock) -> bool:
        nonlocal released
        if not released:
            # Exceed timeout_s=5 while staying under LISTING_TIMEOUT_S=120.
            clock.now += 10.0
            released = True
            go.touch()
            return True
        return False

    clock = _WatchdogClock(advance, where=tmp_path / "logs/eventfd_test.list.log")

    def clock_for(argv, log, timeout_s):
        timeouts.append(timeout_s)
        return clock if "--gtest_list_tests" in argv else None

    _patch_execute_clock(monkeypatch, clock_for)
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", timeout_s=5)
    assert clock.now == 10.0
    assert run.results == {"E.A": Outcome.PASS} and not run.errors
    assert timeouts == [gvisor.LISTING_TIMEOUT_S, 5]


def test_native_runner_rejects_missing_binaries_and_filtered_or_missing_cases(tmp_path):
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "missing")
    assert "No such file or directory" in run.errors[0]
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD.replace("E.A", "E.B") + "EOF\n")
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "mismatch")
    assert any("listing mismatch" in e for e in run.errors)
    run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / "filter", filters={"eventfd_test": {"E.B"}}
    )
    assert run.errors == ("listing does not match the exact requested filter",)


@pytest.mark.parametrize(
    "options,error",
    [
        ({"timeout_s": 0}, "timeout_s"),
        ({"timeout_s": -1}, "timeout_s"),
        ({"timeout_s": float("nan")}, "timeout_s"),
        ({"timeout_s": float("inf")}, "timeout_s"),
        ({"listing_timeout_s": 0}, "listing_timeout_s"),
        ({"listing_timeout_s": float("inf")}, "listing_timeout_s"),
        ({"filters": {}}, "filter must"),
        ({"filters": {"eventfd_test": set()}}, "filter must"),
        ({"filters": {"eventfd_test": {"E.*"}}}, "filter must"),
    ],
)
def test_native_runner_validates_inputs(tmp_path, options, error):
    with pytest.raises(ValueError, match=error):
        gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", **options)


def test_native_runner_passes_exact_filter(tmp_path):
    args = tmp_path / "args"
    _fake(tmp_path, f'echo "$*" >> "{args}"\n' + LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / "logs", filters={"eventfd_test": {"E.A"}}
    )
    assert not run.errors
    assert all("--gtest_filter=E.A" in line for line in args.read_text().splitlines())


def test_build_manifest_cannot_be_empty_duplicate_or_escape_root(tmp_path):
    for text in ("", "../eventfd_test\n", "eventfd_test\neventfd_test\n"):
        (tmp_path / "tests.txt").write_text(text)
        with pytest.raises(ValueError):
            gvisor.read_tests(tmp_path)
    (tmp_path / "tests.txt").write_text("eventfd_test\nepoll_test\n")
    (tmp_path / "build-report.json").write_text(json.dumps({"zig_version": "0.15.2"}))
    assert gvisor.read_tests(tmp_path) == ["eventfd_test", "epoll_test"]


def test_the_native_reference_run_passes_the_recorded_set():
    baseline = REPO_ROOT / "tests/conformance/gvisor-native.txt"
    if not os.environ.get("LUMEN_GVISOR_REFERENCE"):
        pytest.skip("full native reference is gated in gvisor-reference.yml")
    recorded = gvisor.read_native(baseline)
    measured = gvisor.native_outcomes(gvisor.BUILD)
    assert measured == recorded, gvisor.native_diff(recorded, measured)


def test_the_native_mm_reference_run_passes_the_recorded_set():
    if not os.environ.get("LUMEN_GVISOR_MM_REFERENCE"):
        pytest.skip("full native mm reference is gated in gvisor-reference.yml")
    recorded = gvisor.read_native(gvisor.MM_NATIVE_FILE, allow_timeout=True)
    measured = gvisor.native_outcomes(gvisor.MM_BUILD, allow_timeout=True)
    assert measured == recorded, gvisor.native_diff(recorded, measured)


def test_mm_native_list_matches_built_binaries():
    recorded = gvisor.read_native(gvisor.MM_NATIVE_FILE, allow_timeout=True)
    binaries = {case.split(":", 1)[0] for case in recorded}
    assert binaries == set(gvisor.MM_BINARIES), (
        "mm binary set changed: re-record with sudo -E tools/run-gvisor-mm-native.sh on Linux/CI"
    )
    root = gvisor.MM_BUILD
    if (root / "tests.txt").exists():
        assert binaries == set(gvisor.read_tests(root)), (
            "mm build changed: re-record native reference on Linux/CI"
        )


def test_cross_build_contains_the_recorded_targets():
    if not (gvisor.BUILD / "build-report.json").exists():
        if os.environ.get("LUMEN_GVISOR_REFERENCE"):
            pytest.fail("missing build-report.json")
        pytest.skip("no gVisor cross-build")
    report = json.loads((gvisor.BUILD / "build-report.json").read_text())
    assert report["zig_version"] == "0.15.2"
    assert "uid" in report and "capabilities" in report
    assert report["uname_r"]
    assert report["cmake_version"].startswith("cmake version ")
    assert report["ninja_version"]
    assert len(gvisor.read_tests()) == 34
    assert (gvisor.BUILD / "not-built.txt").read_text() == ""
    assert set(report["binaries"]) == set(gvisor.read_tests())
    for name, metadata in report["binaries"].items():
        data = (gvisor.BUILD / "cmake" / name).read_bytes()
        elf = libctest.read_elf(gvisor.BUILD / "cmake" / name)
        assert elf.interp is None and not elf.dynamic
        assert elf.stack_size == 0
        assert metadata == {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        assert str(REPO_ROOT).encode() not in data


def test_native_runner_kills_children_after_a_successful_parent(tmp_path):
    pidfile = tmp_path / "child.pid"
    # Sleep far longer than libctest.GROUP_EXIT_WAIT_S (30 s) so a mutant that
    # skips kill_group still leaves the child alive when run_binary returns.
    _fake(
        tmp_path,
        LISTING + f'sleep 300 &\necho $! > "{pidfile}"\n' + "cat <<'EOF'\n" + GOOD + "EOF\n",
    )
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs")
    assert run == gvisor.Run({"E.A": Outcome.PASS}, listed={"E.A"})
    pid = int(pidfile.read_text())

    def running():
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        # Linux containers may leave an orphan zombie for PID 1 to reap.
        stat = Path(f"/proc/{pid}/stat")
        try:
            return stat.read_text().rsplit(")", 1)[1].split()[0] not in ("Z", "X")
        except ProcessLookupError:
            # Reaped between open and read: fs/proc/base.c's proc_single_show
            # finds no task and the read fails with ESRCH.
            return False
        except FileNotFoundError:
            return sys.platform != "linux"

    try:
        # gvisor._execute waits for the killed group to exit via wait_group_gone
        # before run_binary returns, so one check suffices with no deadline race.
        assert not running(), f"child {pid} survived the runner"
    finally:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_wait_group_gone_waits_for_live_members_and_ignores_linux_zombies(tmp_path, monkeypatch):
    class FakeClock:
        def __init__(self):
            self.now = 0.0
            self.sleeps: list[float] = []

        def monotonic(self) -> float:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.sleeps.append(seconds)
            self.now += seconds

    # Fast path: ESRCH on first probe returns without sleeping.
    clock = FakeClock()
    monkeypatch.setattr(libctest, "time", clock)
    monkeypatch.setattr(
        libctest.os, "killpg", lambda pgid, sig: (_ for _ in ()).throw(ProcessLookupError())
    )
    libctest.wait_group_gone(123, timeout_s=5.0, _proc=tmp_path / "no-proc")
    assert clock.sleeps == []

    # Darwin: EPERM while exiting/unreaped, then ESRCH once launchd reaps.
    clock = FakeClock()
    monkeypatch.setattr(libctest, "time", clock)
    monkeypatch.setattr(libctest.os, "uname", lambda: SimpleNamespace(sysname="Darwin"))
    darwin_outcomes = iter(
        [PermissionError("exiting"), PermissionError("exiting"), ProcessLookupError()]
    )

    def darwin_killpg(pgid, sig):
        assert sig == 0
        raise next(darwin_outcomes)

    monkeypatch.setattr(libctest.os, "killpg", darwin_killpg)
    libctest.wait_group_gone(123, timeout_s=5.0, poll_s=0.1, _proc=tmp_path / "no-proc")
    assert clock.sleeps == [0.1, 0.1]

    # Linux: unexpected EPERM is never swallowed.
    monkeypatch.setattr(libctest.os, "uname", lambda: SimpleNamespace(sysname="Linux"))
    monkeypatch.setattr(
        libctest.os, "killpg", lambda pgid, sig: (_ for _ in ()).throw(PermissionError("denied"))
    )
    with pytest.raises(PermissionError):
        libctest.wait_group_gone(123, timeout_s=5.0, _proc=tmp_path / "no-proc")

    # Linux container zombie + live process in ANOTHER pgrp (456 != 123):
    # both are ignored and wait_group_gone returns immediately without sleeping.
    proc = tmp_path / "proc"
    (proc / "888").mkdir(parents=True)
    (proc / "888/stat").write_text("888 (other) S 1 456 456 0\n")
    (proc / "999").mkdir(parents=True)
    (proc / "999/stat").write_text("999 (sleep (1)) Z 1 123 123 0\n")
    clock = FakeClock()
    monkeypatch.setattr(libctest, "time", clock)
    monkeypatch.setattr(libctest.os, "killpg", lambda pgid, sig: None)
    libctest.wait_group_gone(123, timeout_s=5.0, poll_s=0.1, _proc=proc)
    assert clock.sleeps == []

    # Linux live member in pgrp 123 turning zombie after one sleep -> waits once, then returns.
    (proc / "999/stat").write_text("999 (sleep) S 1 123 123 0\n")
    clock = FakeClock()
    orig_sleep = clock.sleep

    def turn_zombie(seconds: float) -> None:
        orig_sleep(seconds)
        (proc / "999/stat").write_text("999 (sleep) Z 1 123 123 0\n")

    clock.sleep = turn_zombie  # type: ignore[method-assign]
    monkeypatch.setattr(libctest, "time", clock)
    libctest.wait_group_gone(123, timeout_s=5.0, poll_s=0.1, _proc=proc)
    assert clock.sleeps == [0.1]

    # Live member surviving past timeout_s -> raises OSError at the bound.
    (proc / "999/stat").write_text("999 (sleep) S 1 123 123 0\n")
    clock = FakeClock()
    monkeypatch.setattr(libctest, "time", clock)
    with pytest.raises(OSError, match="process group 123 still has live members after 0.25 s"):
        libctest.wait_group_gone(123, timeout_s=0.25, poll_s=0.1, _proc=proc)
    assert len(clock.sleeps) == 3 and clock.now >= 0.25


def test_native_runner_kill_and_wait_order_and_live_group_error(tmp_path, monkeypatch, fake_netns):
    # Seam test: verify exact (kill, unreaped_wait, kill, reap, wait_gone) ordering
    # on both normal-exit and timed-out paths, with proc.returncode already set
    # before wait_group_gone runs, plus error propagation when wait_group_gone
    # reports a surviving group or Darwin's kqueue wait times out.
    orig_kill = gvisor.kill_group
    orig_unreaped = gvisor._wait_exit_unreaped
    orig_wait = subprocess.Popen.wait
    orig_gone = gvisor.wait_group_gone

    def run_recording(body: str, *, patch_timeout: bool = False):
        _fake(tmp_path, body)
        events: list[tuple[str, int]] = []
        procs: dict[int, subprocess.Popen] = {}

        def rec_kill(pgid: int) -> None:
            events.append(("kill", pgid))
            orig_kill(pgid)

        def rec_unreaped(proc: subprocess.Popen, queue) -> None:
            events.append(("unreaped_wait", proc.pid))
            orig_unreaped(proc, queue)

        def rec_wait(self: subprocess.Popen, *args, **kwargs):
            procs[self.pid] = self
            res = orig_wait(self, *args, **kwargs)
            events.append(("reap", self.pid))
            return res

        def rec_gone(pgid: int, *args, **kwargs) -> None:
            assert pgid in procs and procs[pgid].returncode is not None
            events.append(("wait_gone", pgid))
            orig_gone(pgid, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(gvisor, "kill_group", rec_kill)
            patch.setattr(gvisor, "_wait_exit_unreaped", rec_unreaped)
            patch.setattr(subprocess.Popen, "wait", rec_wait)
            patch.setattr(gvisor, "wait_group_gone", rec_gone)
            if patch_timeout:

                def clock_for(argv, log, timeout_s):
                    if log.name != "eventfd_test.1.log":
                        return None

                    def advance(clock: _WatchdogClock) -> bool:
                        if log.exists() and "[ RUN      ] E.A\n" in log.read_text(errors="replace"):
                            clock.now += timeout_s + 1.0
                            return True
                        return False

                    return _WatchdogClock(advance, where=log)

                _patch_execute_clock(patch, clock_for)
            run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", timeout_s=5)
        by_pid: dict[int, list[str]] = {}
        for action, pid in events:
            by_pid.setdefault(pid, []).append(action)
        return run, list(by_pid.values())

    # Normal exit: listing and case each do [kill, reap, wait_gone] (single kill).
    normal_run, normal_seqs = run_recording(LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    assert not normal_run.errors and normal_run.results == {"E.A": Outcome.PASS}
    assert normal_seqs == [["kill", "reap", "wait_gone"], ["kill", "reap", "wait_gone"]]

    # Timed-out path: the timed-out attempt does [kill, unreaped_wait, kill, reap, wait_gone].
    hang_body = (
        LISTING
        + "case \"$*\" in *--gtest_filter=E.A) cat <<'EOF'\n"
        + GOOD
        + "EOF\nexit 0;; esac\n"
        + "cat <<'EOF'\n[==========] Running 1 test from 1 test suite.\n[ RUN      ] E.A\nEOF\nsleep 30\n"
    )
    to_run, to_seqs = run_recording(hang_body, patch_timeout=True)
    assert not to_run.errors and to_run.results == {"E.A": Outcome.TIMEOUT}
    assert to_run.retries == {"E.A": Outcome.PASS}
    assert to_seqs[0] == ["kill", "reap", "wait_gone"]  # listing
    assert to_seqs[1] == ["kill", "unreaped_wait", "kill", "reap", "wait_gone"]  # timed out
    assert to_seqs[2] == ["kill", "reap", "wait_gone"]  # retry passed

    # Darwin kqueue timeout in _wait_exit_unreaped raises OSError instead of continuing silently.
    fake_queue = SimpleNamespace(control=lambda changelist, max_events, timeout: [])
    with pytest.raises(OSError, match="did not exit within 5.0 s"):
        gvisor._wait_exit_unreaped(SimpleNamespace(pid=42), fake_queue)  # type: ignore[arg-type]

    # Live group surviving wait_group_gone surfaces in Run.errors with its own
    # message in both batched and per-case modes (never relabeled as a netns
    # launch failure in per-case mode).
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    for mode in ("batched", "per-case"):
        gone_calls = 0

        def live_group_on_case(pgid: int, *args, **kwargs) -> None:
            nonlocal gone_calls
            gone_calls += 1
            if gone_calls == 2:
                raise OSError(f"process group {pgid} still has live members after 30.0 s")
            orig_gone(pgid, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(gvisor, "wait_group_gone", live_group_on_case)
            err_run = gvisor.run_binary(
                tmp_path, "eventfd_test", logs=tmp_path / f"err-logs-{mode}", mode=mode
            )
        assert any("still has live members after 30.0 s" in e for e in err_run.errors)
        assert not any("network namespace launch failed" in e for e in err_run.errors)

    # A genuine Popen launch OSError in per-case mode still reports netns launch failure.
    with monkeypatch.context() as patch:
        patch.setattr(
            gvisor,
            "_execute",
            lambda *a, **kw: (_ for _ in ()).throw(
                gvisor._LaunchError(2, "No such file or directory", "unshare")
            ),
        )
        with pytest.raises(ValueError, match="per-case network namespace launch failed"):
            gvisor._execute_case(["eventfd_test"], tmp_path / "launch.log", 5, mode="per-case")


def test_native_cli_records_case_results_and_returns_failure(tmp_path, monkeypatch, fake_netns):
    monkeypatch.setattr(gvisor.sys, "platform", "linux")
    monkeypatch.setattr(gvisor.platform, "machine", lambda: "x86_64")
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    (tmp_path / "build-report.json").write_text(json.dumps({"zig_version": "0.15.2"}))
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    assert gvisor.main(["native", "--root", str(tmp_path)]) == 0
    report = json.loads((tmp_path / "native-report.json").read_text())
    assert report["binaries"]["eventfd_test"]["cases"] == {"E.A": "pass"}
    assert report["environment"] == {
        **gvisor.host_identity(),
        "mode": "per-case",
        "netns": "per-case",
        "zig_version": "0.15.2",
    }
    assert report["summary"] == {
        "pass": 1,
        "fail": 0,
        "skip": 0,
        "timeout": 0,
        "error": 0,
        "listed": 1,
        "not_run": 0,
        "errors": 0,
        "unmeasured": [],
    }
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD + "EOF\nexit 1\n")
    assert gvisor.main(["native", "--root", str(tmp_path)]) == 1
    report = json.loads((tmp_path / "native-report.json").read_text())
    assert report["binaries"]["eventfd_test"]["errors"] == [
        "exit 1 disagrees with verdicts (expected 0)"
    ]
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD.split("[       OK ]")[0] + "EOF\nexit 17\n")
    assert gvisor.main(["native", "--root", str(tmp_path)]) == 1
    report = json.loads((tmp_path / "native-report.json").read_text())
    assert report["binaries"]["eventfd_test"]["cases"] == {"E.A": "error"}
    assert report["summary"]["error"] == 1


def test_native_cli_lists_unmeasured_binaries(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(gvisor.sys, "platform", "linux")
    monkeypatch.setattr(gvisor.platform, "machine", lambda: "x86_64")
    (tmp_path / "tests.txt").write_text("eventfd_test\nepoll_test\n")
    (tmp_path / "build-report.json").write_text(json.dumps({"zig_version": "0.15.2"}))

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(gvisor, "run_binary", interrupted)
    with pytest.raises(KeyboardInterrupt):
        gvisor.main(["native", "--root", str(tmp_path)])
    report = json.loads((tmp_path / "native-report.json").read_text())
    assert report["summary"]["unmeasured"] == ["epoll_test", "eventfd_test"]
    assert "unmeasured binaries: epoll_test, eventfd_test" in capsys.readouterr().out


def test_fetch_checks_pins_and_fsck_without_network(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    shutil.copyfile(REPO_ROOT / "tools/fetch-gvisor-tests.sh", tools / "fetch-gvisor-tests.sh")
    sources = tmp_path / "build/gvisor-sources"
    for name in ("gvisor", "googletest", "abseil"):
        (sources / name / ".git").mkdir(parents=True)
    # Stub git records every invocation; the real network path is never used.
    git = tools / "git"
    git.write_text(
        "#!/bin/sh\n"
        + f'echo "$*" >> "{tmp_path}/git.args"\n'
        + 'case "$*" in *rev-parse*) case "$2" in *googletest) echo 063de7e9578f82b369302001269680b4b1553359;; *abseil) echo 2065f4ded0558c6f89fee67c8e5228feb4eb960e;; *) echo cc5b7474bf134432a4f41a47d37022fc4f05ede6;; esac;; *fsck*) exit "${FSCK_EXIT:-0}";; esac\n'
    )
    git.chmod(0o755)
    env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"}
    argv = ["bash", str(tools / "fetch-gvisor-tests.sh"), "--check"]
    good = subprocess.run(argv, env=env, capture_output=True, text=True, check=False)
    assert good.returncode == 0, good.stderr
    args = (tmp_path / "git.args").read_text()
    assert args.count("fsck --full --no-dangling") == 3
    assert "fetch " not in args
    bad = subprocess.run(
        argv, env={**env, "FSCK_EXIT": "1"}, capture_output=True, text=True, check=False
    )
    assert bad.returncode == 1
    assert "gvisor missing, changed, or corrupt" in bad.stderr


def test_xfail_stale_entries_are_scoped_per_binary():
    entries = gvisor.parse_xfail("epoll_test:E.A # fixture #454\neventfd_test:E.B # stale #454")
    assert _compare(
        "eventfd_test", gvisor.Run({"E.A": Outcome.PASS}), {"eventfd_test:E.A"}, entries
    ) == ["stale xfail: eventfd_test:E.B"]


@pytest.mark.parametrize(
    "kind,allowed",
    [
        ("fail", {Outcome.FAIL}),
        ("skip", {Outcome.SKIP}),
        ("timeout", {Outcome.TIMEOUT}),
        ("flaky", {Outcome.PASS, Outcome.FAIL, Outcome.TIMEOUT}),
    ],
)
def test_xfail_kinds_allow_only_their_outcomes(kind, allowed):
    entries = gvisor.parse_xfail(f"eventfd_test:E.A {kind} # fixture #454")
    for outcome in Outcome:
        needs_retry = (outcome is Outcome.TIMEOUT and kind != "timeout") or (
            kind == "flaky" and outcome is Outcome.FAIL
        )
        problems = _compare(
            "eventfd_test",
            gvisor.Run({"E.A": outcome}, retries={"E.A": outcome} if needs_retry else {}),
            {"eventfd_test:E.A"},
            entries,
        )
        assert bool(problems) == (outcome not in allowed)
    if kind == "timeout":
        # A listed timeout must not retry; a stray retry fails comparison.
        retried = gvisor.Run({"E.A": Outcome.TIMEOUT}, retries={"E.A": Outcome.TIMEOUT})
        assert "unexpected retry: eventfd_test:E.A" in _compare(
            "eventfd_test", retried, {"eventfd_test:E.A"}, entries
        )


def test_flaky_failure_retries_once_and_uses_final_verdict(tmp_path):
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    marker = tmp_path / "marker"
    _fake(
        tmp_path,
        LISTING
        + f"if [ -e \"{marker}\" ]; then\ncat <<'EOF'\n"
        + GOOD
        + f"EOF\nexit 0\nfi\ntouch \"{marker}\"\ncat <<'EOF'\n"
        + GOOD.replace("[       OK ]", "[  FAILED  ]")
        + "EOF\nexit 1\n",
    )
    xfail = gvisor.parse_xfail("eventfd_test:E.A flaky # fixture #454")
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", xfail=xfail)
    assert run.results == {"E.A": Outcome.FAIL}
    assert run.retries == {"E.A": Outcome.PASS}
    assert run.final_results == {"E.A": Outcome.PASS}
    assert not _compare("eventfd_test", run, {"eventfd_test:E.A"}, xfail)
    assert len(list((tmp_path / "logs").glob("*.retry-*.log"))) == 1


def test_run_is_frozen_and_parse_checks_listing():
    run = gvisor.parse(GOOD, exit_code=0, listed={"E.A", "E.B"})
    assert any("listing mismatch" in e for e in run.errors)
    assert run.not_run == {"E.B"}
    with pytest.raises(FrozenInstanceError):
        run.errors = ()
    with pytest.raises(TypeError):
        run.results["E.A"] = Outcome.FAIL


def test_record_roundtrips_full_set_and_rejects_incomplete_reports(tmp_path):
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    (tmp_path / "build-report.json").write_text(json.dumps({"zig_version": "0.15.2"}))
    (tmp_path / "targets.txt").write_text("eventfd_test\n")
    (tmp_path / "not-built.txt").write_text("")
    report_file = tmp_path / "native-report.json"
    run = gvisor.Run(
        {"E.A": Outcome.PASS, "E.B": Outcome.SKIP, "E.C": Outcome.FAIL, "E.D": Outcome.TIMEOUT},
        listed={"E.A", "E.B", "E.C", "E.D"},
    )
    report = gvisor.report_data(
        ["eventfd_test"], {"eventfd_test": run}, 1.0, environment=NATIVE_ENV
    )
    report_file.write_text(json.dumps(report))
    output = tmp_path / "baseline.txt"
    assert gvisor.main(["record", str(tmp_path), "--output", str(output), "--allow-timeout"]) == 0
    assert gvisor.read_native(output, allow_timeout=True) == {
        "eventfd_test:E.A": "pass",
        "eventfd_test:E.B": "skip",
        "eventfd_test:E.C": "fail",
        "eventfd_test:E.D": "timeout",
    }
    assert "# skip: eventfd_test:E.B" in output.read_text()
    for broken in (
        gvisor.Run({"E.A": Outcome.PASS}, listed={"E.A", "E.B"}),
        gvisor.Run({"E.A": Outcome.ERROR}, listed={"E.A"}),
        gvisor.Run({"E.A": Outcome.PASS}, errors=("exit disagrees",), listed={"E.A"}),
    ):
        report_file.write_text(
            json.dumps(
                gvisor.report_data(
                    ["eventfd_test"], {"eventfd_test": broken}, 1, environment=NATIVE_ENV
                )
            )
        )
        with pytest.raises(ValueError):
            gvisor.native_outcomes(tmp_path)
    report_file.write_text(json.dumps(gvisor.report_data(["eventfd_test"], {}, 1)))
    with pytest.raises(ValueError, match="unmeasured"):
        gvisor.native_outcomes(tmp_path)


def test_gvisor_build_helpers_are_reexported_without_copies():
    for consumer, provider, names in (
        (
            gvisor,
            gvisor_build,
            {"SOCKET_BINARY_COUNT", "MM_BINARIES", "Rule", "build_rules", "host_identity"},
        ),
        (libctest, elf, {"Elf", "read_elf"}),
    ):
        for name in names:
            assert getattr(consumer, name) is getattr(provider, name), name
        # Small integers are interned: copying SOCKET_BINARY_COUNT = 34 could
        # pass `is`, so also reject definitions shadowing the public imports.
        for node in ast.parse(Path(consumer.__file__).read_text()).body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                assert node.name not in names
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                assert not any(isinstance(t, ast.Name) and t.id in names for t in targets)


@pytest.mark.parametrize("suite", ["socket", "mm"])
def test_gvisor_build_heredocs_run_without_harness_package(tmp_path, suite):
    """Both real heredocs run with only the two standalone files and stdlib."""
    source = (REPO_ROOT / "tools/build-gvisor-tests.sh").read_text()
    [generator, reporter] = re.findall(r"<<'PY'\n(.*?)\nPY\n", source, re.DOTALL)
    helpers = tmp_path / "tools/harness/lumen_harness"
    helpers.mkdir(parents=True)
    for name in ("gvisor_build.py", "elf.py"):
        shutil.copyfile(REPO_ROOT / "tools/harness/lumen_harness" / name, helpers / name)
    (helpers / "__init__.py").write_text('raise AssertionError("package must not run")\n')
    out = tmp_path / "output"
    util = out / "src/gvisor/test/util"
    linux = out / "src/gvisor/test/syscalls/linux"
    util.mkdir(parents=True)
    linux.mkdir(parents=True)
    (util / "BUILD").write_text('cc_library(name="helper", srcs=["helper.cc"])\n')
    socket_names = [f"socket_generic_{i}_test" for i in range(34)]
    names = sorted(set(socket_names) | set(gvisor_build.MM_BINARIES))
    (linux / "BUILD").write_text(
        "\n".join(
            f'cc_binary(name="{name}", srcs=["{name[:-5]}.cc"], deps=["//test/util:helper"])'
            for name in names
        )
    )
    # Stable report environment; the existing host_identity test checks Linux
    # capabilities separately. A finder rejects package imports even if a
    # later edit adds the harness to sys.path before importing it.
    bootstrap = """
import os, sys, time, platform, subprocess
from pathlib import Path
class StandaloneOnly:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".", 1)[0] not in sys.stdlib_module_names:
            raise ImportError("non-stdlib import: " + fullname)
sys.meta_path.insert(0, StandaloneOnly())
os.getuid = lambda: 123
os.geteuid = lambda: 456
platform.release = lambda: "fixture-kernel"
time.time = lambda: 1000
exists = Path.exists
Path.exists = lambda self: False if str(self) == "/proc/self/status" else exists(self)
versions = {("build/deps/zig/zig", "version"): "0.15.2\\n",
            ("cmake", "--version"): "cmake fixture\\nextra line\\n",
            ("ninja", "--version"): "ninja fixture\\n"}
subprocess.check_output = lambda argv, **kwargs: versions[tuple(argv)]
"""

    def run_heredoc(code, *args):
        return subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                bootstrap
                + code
                + '\nassert not any(n == "lumen_harness" or n.startswith("lumen_harness.") for n in sys.modules)\n',
                str(out),
                *args,
            ],
            cwd=tmp_path,
            env={**os.environ, "GVISOR_TEST_SUITE": suite},
            capture_output=True,
            text=True,
            check=False,
        )

    result = run_heredoc(generator)
    assert result.returncode == 0, result.stdout + result.stderr
    selected = sorted(socket_names) if suite == "socket" else list(gvisor_build.MM_BINARIES)
    assert (out / "targets.txt").read_text() == "\n".join(selected) + "\n"
    targets = json.loads((out / "targets.json").read_text())
    assert targets == (
        dict.fromkeys(selected, "socket_generic") if suite == "socket" else gvisor_build.MM_BINARIES
    )
    cmake = (out / "CMakeLists.txt").read_text()
    for name in selected:
        [registration] = [
            line for line in cmake.splitlines() if line.startswith(f"add_executable({name} ")
        ]
        for object_name in ("adapter", "obj_helper", f"obj_{name[:-5]}"):
            assert f"$<TARGET_OBJECTS:{object_name}>" in registration
    (out / "cmake").mkdir()
    data = bytearray(64)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", data, 18, 62)
    for name in selected:
        (out / "cmake" / name).write_bytes(data)
    (out / "tests.txt").write_bytes((out / "targets.txt").read_bytes())
    result = run_heredoc(reporter, "900")
    assert result.returncode == 0, result.stdout + result.stderr
    families = {}
    for family in targets.values():
        counts = families.setdefault(family, {"built": 0, "not_built": 0, "bytes": 0})
        counts["built"] += 1
        counts["bytes"] += len(data)
    assert json.loads((out / "build-report.json").read_text()) == {
        "uid": 123,
        "euid": 456,
        "capabilities": None,
        "uname_r": "fixture-kernel",
        "zig_version": "0.15.2",
        "cmake_version": "cmake fixture",
        "ninja_version": "ninja fixture",
        "elapsed_seconds": 100,
        "families": families,
        "binaries": {
            name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name in selected
        },
    }
    # The actual build report must still reject a dynamic binary, not merely
    # import the ELF reader and forget to apply the static-linking check.
    data.extend(bytes(56))
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HH", data, 54, 56, 1)
    struct.pack_into("<I", data, 64, 2)  # PT_DYNAMIC
    (out / "cmake" / selected[0]).write_bytes(data)
    result = run_heredoc(reporter, "900")
    assert result.returncode != 0 and "PT_DYNAMIC or PT_INTERP" in result.stderr


def test_build_parser_preserves_one_line_lists_and_rejects_unknown_syntax():
    rule = gvisor.build_rules('cc_binary(name="a", srcs=["a.cc"], deps=[":b"])', "test")["//test:a"]
    assert rule.sources == ("test/a.cc",) and rule.deps == ("//test:b",)
    benchmark = gvisor.build_rules('cc_binary(name="a", deps=[gbenchmark])', "test")["//test:a"]
    assert benchmark.deps == ("@com_google_benchmark//:benchmark",)
    for attr in (
        "deps=unknown()",
        'srcs=glob(["*.cc"])',
        "deps=[unknown]",
        "srcs=[gbenchmark]",
        'srcs=select_arch(arm64=["a.cc"])',
        "mystery=[]",
    ):
        with pytest.raises(ValueError, match="unsupported BUILD"):
            gvisor.build_rules(f'cc_binary(name="a", {attr})', "test")


def test_elf_dynamic_segment_without_interpreter_is_detected(tmp_path):
    # Minimal ELF64 with a single PT_DYNAMIC, no interpreter or sections.
    data = bytearray(120)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", data, 18, 62)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HH", data, 54, 56, 1)
    struct.pack_into("<I", data, 64, 2)
    binary = tmp_path / "dynamic"
    binary.write_bytes(data)
    elf = libctest.read_elf(binary)
    assert elf.interp is None and elf.dynamic


def test_watchdog_has_no_whole_binary_ceiling(tmp_path, monkeypatch):
    gate = tmp_path / "gate"
    gate.mkdir()
    _fake(
        tmp_path,
        'case "$*" in *--gtest_list_tests*) printf "E.\\n  A\\n  B\\n  C\\n"; exit 0;; esac\n'
        + 'echo "[==========] Running 3 tests from 1 test suite."\n'
        + "for name in A B C; do\n"
        + 'echo "[ RUN      ] E.$name"\n'
        + f'while [ ! -e "{gate}/$name" ]; do sleep 0.01; done\n'
        + 'echo "[       OK ] E.$name (1000 ms)"\n'
        + 'done\necho "[==========] 3 tests from 1 test suite ran. (3000 ms total)"\n',
    )
    clocks: list[_WatchdogClock] = []

    def clock_for(argv, log, timeout_s):
        if "--gtest_list_tests" in argv:
            return None
        released: set[str] = set()

        def advance(clock: _WatchdogClock) -> bool:
            if not log.exists():
                return False
            text = log.read_text(errors="replace")
            for name in ("A", "B", "C"):
                if name not in released and f"[ RUN      ] E.{name}\n" in text:
                    # 6s per case (< timeout_s=10), 18s total (> timeout_s=10):
                    # passes only because _execute resets the deadline per case.
                    clock.now += 6.0
                    released.add(name)
                    (gate / name).touch()
                    return True
            return False

        clock = _WatchdogClock(advance, where=log)
        clocks.append(clock)
        return clock

    _patch_execute_clock(monkeypatch, clock_for)
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", timeout_s=10)
    assert run.results == dict.fromkeys(("E.A", "E.B", "E.C"), Outcome.PASS)
    assert not run.errors
    assert not (tmp_path / "logs/eventfd_test.2.log").exists()
    assert len(clocks) == 1 and clocks[0].now == 18.0


def test_native_runner_kills_group_before_reaping(tmp_path, monkeypatch):
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    killed = set()
    kill_group, wait = gvisor.kill_group, subprocess.Popen.wait

    def kill(pgid):
        killed.add(pgid)
        kill_group(pgid)

    def reap(proc, *args, **kwargs):
        assert proc.pid in killed
        return wait(proc, *args, **kwargs)

    monkeypatch.setattr(gvisor, "kill_group", kill)
    monkeypatch.setattr(subprocess.Popen, "wait", reap)
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs")
    assert not run.errors and len(killed) == 2


def test_native_gate_rejects_drift_and_missing_baseline_in_ci(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", tmp_path)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("LUMEN_GVISOR_REFERENCE", "1")
    with pytest.raises(ValueError, match="missing gvisor-native.txt") as missing:
        test_the_native_reference_run_passes_the_recorded_set()
    assert gvisor.RECORD_COMMAND in str(missing.value)
    baseline = tmp_path / "tests/conformance/gvisor-native.txt"
    baseline.parent.mkdir(parents=True)
    expected = {"eventfd_test:E.A": "pass", "eventfd_test:E.B": "skip"}
    baseline.write_text(gvisor.format_native(expected))
    monkeypatch.setattr(gvisor, "native_outcomes", lambda _: expected.copy())
    test_the_native_reference_run_passes_the_recorded_set()
    for changed in (
        {"eventfd_test:E.A": "fail", "eventfd_test:E.B": "skip"},
        {"eventfd_test:E.A": "pass", "eventfd_test:E.B": "fail"},
        {"eventfd_test:E.A": "pass"},
    ):
        monkeypatch.setattr(gvisor, "native_outcomes", lambda _, result=changed: result)
        with pytest.raises(AssertionError, match="Re-record after reviewing drift"):
            test_the_native_reference_run_passes_the_recorded_set()


@pytest.mark.parametrize("mode", ["batched", "per-case"])
@pytest.mark.parametrize(
    "last", [Outcome.PASS, Outcome.FAIL, Outcome.SKIP, Outcome.TIMEOUT, Outcome.ERROR, None]
)
def test_a_timed_out_case_is_run_once_more(tmp_path, monkeypatch, mode, last):
    prefix = GOOD.split("[       OK ]")[0]
    if last is Outcome.TIMEOUT:
        final = (prefix, -9, True)
    elif last is Outcome.ERROR:
        final = (prefix, -11, False)
    elif last is None:
        final = ("", 0, False)
    else:
        terminal = {
            Outcome.PASS: "[       OK ]",
            Outcome.FAIL: "[  FAILED  ]",
            Outcome.SKIP: "[  SKIPPED ]",
        }[last]
        final = (GOOD.replace("[       OK ]", terminal), int(last is Outcome.FAIL), False)
    outputs = iter([("E.\n  A\n", 0, False), (prefix, -9, True), final])
    calls = []

    def execute(argv, log, timeout_s, **kwargs):
        calls.append(argv)
        return next(outputs)

    monkeypatch.setattr(gvisor, "_execute", execute)
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", mode=mode)
    assert len(calls) == 3 and calls[-1][-1] == "--gtest_filter=E.A"
    assert run.results == {"E.A": Outcome.TIMEOUT}
    assert run.final_results == {"E.A": last or Outcome.ERROR}
    assert not run.errors if last is not None else run.errors
    report = gvisor.report_data(["eventfd_test"], {"eventfd_test": run}, 1, environment=NATIVE_ENV)
    assert report["binaries"]["eventfd_test"]["cases"] == {"E.A": (last or Outcome.ERROR).value}
    assert report["binaries"]["eventfd_test"]["first_attempts"] == {"E.A": "timeout"}
    baseline = {"eventfd_test:E.A": "pass"}
    assert bool(gvisor.compare("eventfd_test", run, baseline, {})) == (last is not Outcome.PASS)
    # Because `run` was executed unlisted and retried, comparing it against a
    # `timeout` xfail must reject the unexpected retry.
    timeout = gvisor.parse_xfail("eventfd_test:E.A timeout # deterministic hang #454")
    assert "unexpected retry: eventfd_test:E.A" in gvisor.compare(
        "eventfd_test", run, baseline, timeout
    )
    if last in (Outcome.PASS, Outcome.FAIL, Outcome.SKIP):
        (tmp_path / "tests.txt").write_text("eventfd_test\n")
        (tmp_path / "targets.txt").write_text("eventfd_test\n")
        (tmp_path / "not-built.txt").write_text("")
        (tmp_path / "native-report.json").write_text(json.dumps(report))
        assert gvisor.native_outcomes(tmp_path) == {"eventfd_test:E.A": last.value}


@pytest.mark.parametrize("first", [Outcome.FAIL, Outcome.TIMEOUT])
@pytest.mark.parametrize("last", [*Outcome, None])
def test_a_flaky_entry_covers_a_fail_or_timeout_never_an_error(first, last):
    run = gvisor.Run({"E.A": first}, retries={"E.A": last} if last else {})
    entry = gvisor.parse_xfail("eventfd_test:E.A flaky # fixture #454")
    problems = gvisor.compare("eventfd_test", run, {"eventfd_test:E.A": "pass"}, entry)
    assert bool(problems) == (last not in {Outcome.PASS, Outcome.FAIL, Outcome.TIMEOUT})
    # An ERROR cannot be turned into a pass through an unauthorized retry.
    error = gvisor.Run({"E.A": Outcome.ERROR}, retries={"E.A": Outcome.PASS})
    assert "unexpected retry: eventfd_test:E.A" in gvisor.compare(
        "eventfd_test", error, {"eventfd_test:E.A": "pass"}, entry
    )


@pytest.mark.parametrize("code", [-11, 0, 1])
def test_crashed_or_unfinished_case_is_error_and_batch_resumes(tmp_path, monkeypatch, code):
    outputs = iter(
        [
            ("E.\n  A\n  B\n  C\n", 0, False),
            (
                "[==========] Running 3 tests from 1 test suite.\n[ RUN      ] E.A\n[       OK ] E.A (0 ms)\n[ RUN      ] E.B\n",
                code,
                False,
            ),
            (GOOD.replace("E.A", "E.C"), 0, False),
        ]
    )
    calls = []

    def execute(argv, log, timeout_s, **kwargs):
        calls.append(argv)
        return next(outputs)

    monkeypatch.setattr(gvisor, "_execute", execute)
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs")
    assert run.results == {"E.A": Outcome.PASS, "E.B": Outcome.ERROR, "E.C": Outcome.PASS}
    assert not run.errors and not run.not_run and not run.retries
    assert calls[-1][-1] == "--gtest_filter=-E.A:E.B"
    problems = _compare("eventfd_test", run, {"eventfd_test:" + c for c in run.results}, {})
    assert problems == ["eventfd_test:E.B: expected pass, got error"]


def test_per_case_mode_launches_each_exact_filter(tmp_path, fake_netns):
    args = tmp_path / "args"
    _fake(
        tmp_path,
        f'echo "$*" >> "{args}"\n'
        + 'case "$*" in *--gtest_list_tests*) printf "E.\n  A\n  B\n"; exit 0;; esac\n'
        + 'case "$*" in *--gtest_filter=E.A) name=A;; *--gtest_filter=E.B) name=B;; *) exit 7;; esac\n'
        + 'echo "[==========] Running 1 test from 1 test suite."\n'
        + 'echo "[ RUN      ] E.$name"\necho "[       OK ] E.$name (0 ms)"\n'
        + 'echo "[==========] 1 test from 1 test suite ran. (0 ms total)"\n',
    )
    run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / "logs", mode="per-case", timeout_s=5
    )
    assert not run.errors and run.final_results == {"E.A": Outcome.PASS, "E.B": Outcome.PASS}
    assert args.read_text().splitlines() == [
        "--gtest_color=no --gtest_list_tests",
        "--gtest_color=no --gtest_filter=E.A",
        "--gtest_color=no --gtest_filter=E.B",
    ]

    assert fake_netns.read_text().splitlines() == [
        "unshare 1",
        "ip 1 link set dev lo up",
        "unshare 2",
        "ip 2 link set dev lo up",
    ]


def test_non_utf8_output_does_not_discard_verdicts(tmp_path, fake_netns):
    before, after = GOOD.split("[       OK ]", 1)
    _fake(
        tmp_path,
        LISTING
        + "cat <<'EOF'\n"
        + before
        + "EOF\nprintf '\\377\\376\\n'\ncat <<'EOF'\n[       OK ]"
        + after
        + "EOF\n",
    )
    run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / "logs", mode="per-case", timeout_s=5
    )
    assert not run.errors and run.final_results == {"E.A": Outcome.PASS}
    assert b"\xff\xfe" in (tmp_path / "logs/eventfd_test.1.log").read_bytes()


def test_compare_reads_native_skips_and_checks_all_xfail_binaries(tmp_path):
    baseline = tmp_path / "native.txt"
    baseline.write_text("eventfd_test:E.A\n# skip: eventfd_test:E.B\n# fail: eventfd_test:E.C\n")
    run = gvisor.Run({"E.A": Outcome.PASS, "E.B": Outcome.SKIP, "E.C": Outcome.FAIL})
    assert not gvisor.compare("eventfd_test", run, baseline, {})
    changed = gvisor.Run({"E.A": Outcome.SKIP, "E.B": Outcome.PASS, "E.C": Outcome.PASS})
    assert gvisor.compare("eventfd_test", changed, baseline, {}) == [
        "eventfd_test:E.A: expected pass, got skip"
    ]
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    entries = gvisor.parse_xfail("eventfd_test:E.A # failure #454\nepoll_test:E.A # typo #454")
    with pytest.raises(ValueError, match="xfail binaries absent from tests.txt: epoll_test"):
        gvisor.check_xfail_binaries(tmp_path, entries)
    with pytest.raises(ValueError, match="xfail binaries absent"):
        gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", xfail=entries)
    gvisor.check_xfail_binaries(tmp_path, {"eventfd_test:E.A": entries["eventfd_test:E.A"]})


@pytest.mark.parametrize("outcome", list(Outcome))
def test_compare_native_timeout_accepts_non_error_outcomes(tmp_path, outcome):
    baseline = tmp_path / "native.txt"
    baseline.write_text("# timeout: eventfd_test:E.A\n")
    problems = gvisor.compare("eventfd_test", gvisor.Run({"E.A": outcome}), baseline, {})
    if outcome is Outcome.ERROR:
        assert problems == ["eventfd_test:E.A: expected fail,pass,skip,timeout, got error"]
    else:
        assert not problems


@pytest.mark.parametrize("timeout_s", [60, 5])
@pytest.mark.parametrize("timed_out", [True, False])
def test_native_timeout_uses_short_guest_watchdog_without_retry(tmp_path, timeout_s, timed_out):
    baseline = {"eventfd_test:E.A": "timeout"}
    calls = []

    def execute(cmd, binary, arg, log, watchdog):
        calls.append((cmd, watchdog))
        if cmd == "LIST":
            return "E.\n  A\n", 0, False
        if timed_out:
            return GOOD.split("[       OK ]")[0], 137, True
        return GOOD, 0, False

    run = gvisor_guest.run_guest_binary(
        execute, "eventfd_test", logs=tmp_path, baseline=baseline, timeout_s=timeout_s
    )
    assert calls == [("LIST", gvisor.LISTING_TIMEOUT_S), ("CASE", min(timeout_s, 15))]
    assert not run.retries
    assert not gvisor.compare("eventfd_test", run, baseline, {})
    report = tmp_path / "gvisor-report.json"
    report.write_text(json.dumps(gvisor.report_data(["eventfd_test"], {"eventfd_test": run}, 0)))
    assert gvisor.binary_durations([report], baseline=baseline) == {"eventfd_test": 15.0}


@pytest.mark.parametrize("attr", ["copts", "linkopts", "data"])
def test_selected_rule_keeps_unsupported_attributes(attr):
    rule = gvisor.build_rules(f'cc_binary(name="a", srcs=["a.cc"], {attr}=["value"])', "test")[
        "//test:a"
    ]
    assert rule.unsupported == (attr,)


def test_select_system_defaults_to_linux_define():
    rule = gvisor.build_rules(
        'cc_library(name="a", srcs=select_system(), defines=select_system())', "test"
    )["//test:a"]
    assert rule.sources == ("test/__linux__",)


@pytest.mark.parametrize(
    "text,error",
    [
        (GOOD.replace("E.A", "E.C").replace("Running 1 test", "Running 2 tests"), "header=2"),
        (GOOD.replace("E.A", "E.D"), "extra=['E.D']"),
    ],
)
def test_resumed_attempt_rejects_header_and_extra_cases(tmp_path, monkeypatch, text, error):
    outputs = iter(
        [
            ("E.\n  A\n  B\n  C\n", 0, False),
            (
                "[==========] Running 3 tests from 1 test suite.\n[ RUN      ] E.A\n[       OK ] E.A (0 ms)\n[ RUN      ] E.B\n",
                -11,
                False,
            ),
            (text, 0, False),
        ]
    )
    monkeypatch.setattr(gvisor, "_execute", lambda *args, **kwargs: next(outputs))
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs")
    assert any(error in e for e in run.errors)


def test_large_explicit_resume_filter_only_contains_remaining_cases(tmp_path, monkeypatch):
    names = {f"E.Case{i:04d}" + "x" * 90 for i in range(1000)}
    ordered = sorted(names)
    listing = "E.\n" + "".join("  " + c[2:] + "\n" for c in ordered)
    first = (
        "[==========] Running 1000 tests from 1 test suite.\n"
        + "".join(f"[ RUN      ] {c}\n[       OK ] {c} (0 ms)\n" for c in ordered[:-2])
        + f"[ RUN      ] {ordered[-2]}\n"
    )
    outputs = iter(
        [(listing, 0, False), (first, -11, False), (GOOD.replace("E.A", ordered[-1]), 0, False)]
    )
    calls = []

    def execute(argv, log, timeout_s, **kwargs):
        calls.append(argv)
        return next(outputs)

    monkeypatch.setattr(gvisor, "_execute", execute)
    run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / "logs", filters={"eventfd_test": names}
    )
    assert not run.errors and not run.not_run
    assert calls[-1][-1] == "--gtest_filter=" + ordered[-1]
    assert all(len(arg.encode()) + 1 <= 131072 for argv in calls for arg in argv)


@pytest.mark.parametrize(
    "annotation",
    [
        "#skip: eventfd_test:E.A",
        "# skip:eventfd_test:E.A",
        "# fail : eventfd_test:E.A",
        "# SKIP: eventfd_test:E.A",
        "# timeout:eventfd_test:E.A",
        "# TIMEOUT: eventfd_test:E.A",
    ],
)
def test_read_native_rejects_mistyped_annotations(tmp_path, annotation):
    baseline = tmp_path / "native.txt"
    baseline.write_text("eventfd_test:E.B\n" + annotation + "\n")
    with pytest.raises(ValueError, match="malformed native annotation"):
        gvisor.read_native(baseline)


def test_native_diff_is_bounded_and_names_downloaded_artifact():
    recorded = {f"eventfd_test:E.Case{i}": "pass" for i in range(10000)}
    summary = gvisor.native_diff(recorded, dict.fromkeys(recorded, "skip"))
    assert "changed=10000" in summary
    assert len(summary.splitlines()) == 13
    assert gvisor.RECORD_COMMAND in summary


@pytest.mark.parametrize(
    "system,probe",
    [
        ("Darwin", "gone"),
        ("Darwin", "zombie"),
        ("Darwin", "live"),
        ("Darwin", "denied"),
        ("Linux", "gone"),
    ],
)
def test_kill_group_only_swallows_darwin_zombie_permission_error(monkeypatch, system, probe):
    calls = []

    def killpg(pgid, sig):
        calls.append((pgid, sig))
        if sig:
            raise PermissionError("denied kill")
        if probe == "gone":
            raise ProcessLookupError
        if probe in {"denied", "zombie"}:
            raise PermissionError("denied probe")

    def getpgid(pid):
        if probe == "zombie":
            raise ProcessLookupError
        return pid

    monkeypatch.setattr(libctest.os, "killpg", killpg)
    monkeypatch.setattr(libctest.os, "getpgid", getpgid)
    monkeypatch.setattr(libctest.os, "uname", lambda: SimpleNamespace(sysname=system))
    if system == "Darwin" and probe in {"gone", "zombie"}:
        libctest.kill_group(123)
    else:
        with pytest.raises(PermissionError):
            libctest.kill_group(123)
    assert len(calls) == (2 if system == "Darwin" else 1)


@pytest.mark.parametrize(
    "field,value",
    [
        ("mode", "batched"),
        ("uid", 1000),
        ("euid", 1000),
        ("capabilities", None),
        ("zig_version", ""),
        ("uname_r", ""),
    ],
)
def test_native_record_requires_per_case_root_identity(tmp_path, field, value):
    for manifest in ("tests.txt", "targets.txt"):
        (tmp_path / manifest).write_text("eventfd_test\n")
    (tmp_path / "not-built.txt").write_text("")
    run = gvisor.Run({"E.A": Outcome.PASS}, listed={"E.A"})
    report = gvisor.report_data(
        ["eventfd_test"], {"eventfd_test": run}, 1, environment={**NATIVE_ENV, field: value}
    )
    (tmp_path / "native-report.json").write_text(json.dumps(report))
    with pytest.raises(ValueError, match="native reference"):
        gvisor.native_outcomes(tmp_path)


def test_build_removes_stale_native_artifacts_before_building(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    shutil.copyfile(REPO_ROOT / "tools/build-gvisor-tests.sh", tools / "build-gvisor-tests.sh")
    fetch = tools / "fetch-gvisor-tests.sh"
    fetch.write_text("#!/bin/sh\nexit 0\n")
    fetch.chmod(0o755)
    zig = tmp_path / "build/deps/zig/zig"
    zig.parent.mkdir(parents=True)
    zig.write_text("#!/bin/sh\necho 0.15.2\n")
    zig.chmod(0o755)
    for name in ("cmake", "ninja"):
        stub = tools / name
        stub.write_text("#!/bin/sh\nexit 1\n")
        stub.chmod(0o755)
    out = tmp_path / "build/gvisor-tests"
    (out / "native").mkdir(parents=True)
    (out / "native/old.log").write_text("old verdicts")
    (out / "native-report.json").write_text("old reference")
    # No source checkout: extraction fails, but cannot retain an old reference.
    result = subprocess.run(
        ["bash", str(tools / "build-gvisor-tests.sh")],
        env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert not (out / "native").exists()
    assert not (out / "native-report.json").exists()


def test_host_identity_records_linux_capability_masks(tmp_path, monkeypatch):
    status = tmp_path / "status"
    status.write_text(
        "Name:\tpython\nUid:\t0\t0\t0\t0\nCapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
    )
    monkeypatch.setattr(gvisor_build, "Path", lambda _: status)
    monkeypatch.setattr(gvisor.os, "getuid", lambda: 0)
    monkeypatch.setattr(gvisor.os, "geteuid", lambda: 0)
    monkeypatch.setattr(gvisor.platform, "release", lambda: "fixture-kernel")
    assert gvisor.host_identity() == {
        "uid": 0,
        "euid": 0,
        "uname_r": "fixture-kernel",
        "capabilities": {
            "CapInh": "0000000000000000",
            "CapPrm": "000001ffffffffff",
            "CapEff": "000001ffffffffff",
            "CapBnd": "000001ffffffffff",
            "CapAmb": "0000000000000000",
        },
    }


@pytest.fixture(scope="module")
def fake_netns_bin(tmp_path_factory):
    """Static unshare/ip stubs built once per module (reading per-test trace/counter
    paths from the environment)."""
    tools = tmp_path_factory.mktemp("netns-tools")
    unshare = tools / "unshare"
    unshare.write_text(
        '#!/bin/sh\n[ "$1" = --net ] && [ "$2" = -- ] || exit 99\n'
        + 'n=0; if [ -f "$FAKE_NETNS_COUNTER" ]; then n=$(cat "$FAKE_NETNS_COUNTER"); fi\n'
        + 'n=$((n + 1)); echo "$n" > "$FAKE_NETNS_COUNTER"; echo "unshare $n" >> "$FAKE_NETNS_TRACE"\n'
        + 'if [ "$FAKE_NETNS_DENY" = "$n" ]; then\n'
        + 'echo "unshare: unshare failed: Operation not permitted" >&2; exit 1; fi\n'
        + 'export FAKE_NETNS_TOKEN="$n"\nshift 2\nexec "$@"\n'
    )
    unshare.chmod(0o755)
    ip = tools / "ip"
    ip.write_text(
        '#!/bin/sh\n[ -n "$FAKE_NETNS_TOKEN" ] && [ "$*" = "link set dev lo up" ] || exit 99\n'
        + 'echo "ip $FAKE_NETNS_TOKEN $*" >> "$FAKE_NETNS_TRACE"\n'
        + '[ "$FAKE_LO_FAIL" != 1 ] || { echo "ip: permission denied" >&2; exit 1; }\n'
    )
    ip.chmod(0o755)
    return tools


@pytest.fixture
def fake_netns(tmp_path, monkeypatch, fake_netns_bin):
    """Exercise the real wrapper on macOS without changing any host networking."""
    trace, counter = tmp_path / "netns.trace", tmp_path / "netns.counter"
    monkeypatch.setenv("FAKE_NETNS_TRACE", str(trace))
    monkeypatch.setenv("FAKE_NETNS_COUNTER", str(counter))
    monkeypatch.setenv("PATH", f"{fake_netns_bin}:{os.environ['PATH']}")
    return trace


@pytest.mark.parametrize("deny_retry", [False, True])
def test_per_case_retry_gets_a_new_network_namespace(tmp_path, fake_netns, monkeypatch, deny_retry):
    # gVisor cc5b7474 test/runner/main.go:249-255 and
    # setup_container/setup_container.cc:101-119 isolate networking and raise lo.
    # socket_util.cc:1201-1219 shrinks the namespace's ephemeral range as root.
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    if deny_retry:
        monkeypatch.setenv("FAKE_NETNS_DENY", "2")
    _fake(
        tmp_path,
        LISTING
        + "if [ \"$FAKE_NETNS_TOKEN\" = 1 ]; then\ncat <<'EOF'\n"
        + GOOD.replace("[       OK ]", "[  FAILED  ]")
        + 'EOF\nexit 1\nfi\n[ "$FAKE_NETNS_TOKEN" = 2 ] || exit 99\n'
        + "cat <<'EOF'\n"
        + GOOD
        + "EOF\n",
    )
    run = gvisor.run_binary(
        tmp_path,
        "eventfd_test",
        logs=tmp_path / "logs",
        mode="per-case",
        xfail=gvisor.parse_xfail("eventfd_test:E.A flaky # fixture #454"),
    )
    assert run.results == {"E.A": Outcome.FAIL}
    if deny_retry:
        assert run.final_results == {"E.A": Outcome.ERROR}
        assert (
            "per-case network namespace setup failed: unshare: unshare failed: Operation not permitted"
            in run.errors
        )
    else:
        assert run.final_results == {"E.A": Outcome.PASS} and not run.errors
    assert fake_netns.read_text().splitlines() == [
        "unshare 1",
        "ip 1 link set dev lo up",
        "unshare 2",
        *([] if deny_retry else ["ip 2 link set dev lo up"]),
    ]


@pytest.mark.parametrize("failure", ["unshare", "loopback"])
def test_per_case_network_setup_failure_is_fatal(tmp_path, fake_netns, monkeypatch, failure):
    monkeypatch.setenv("FAKE_NETNS_DENY" if failure == "unshare" else "FAKE_LO_FAIL", "1")
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", mode="per-case")
    assert not run.results and run.not_run == {"E.A"}
    assert len(run.errors) == 1
    assert "per-case network namespace setup failed" in run.errors[0]
    assert (
        "Operation not permitted" if failure == "unshare" else "cannot bring lo up"
    ) in run.errors[0]
    assert not (tmp_path / "logs/eventfd_test.2.log").exists()


def test_batched_mode_does_not_create_network_namespaces(tmp_path, fake_netns, monkeypatch):
    monkeypatch.setenv("FAKE_NETNS_DENY", "1")
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    run = gvisor.run_binary(tmp_path, "eventfd_test", logs=tmp_path / "logs", mode="batched")
    assert not run.errors and run.results == {"E.A": Outcome.PASS}
    assert not fake_netns.exists()


@pytest.mark.parametrize("netns", [None, "shared"])
def test_record_refuses_a_reference_without_per_case_netns(tmp_path, netns):
    for name in ("tests.txt", "targets.txt"):
        (tmp_path / name).write_text("eventfd_test\n")
    (tmp_path / "not-built.txt").write_text("")
    environment = {k: v for k, v in NATIVE_ENV.items() if k != "netns"}
    if netns is not None:
        environment["netns"] = netns
    report = gvisor.report_data(
        ["eventfd_test"],
        {"eventfd_test": gvisor.Run({"E.A": Outcome.PASS}, listed={"E.A"})},
        1,
        environment=environment,
    )
    (tmp_path / "native-report.json").write_text(json.dumps(report))
    baseline = tmp_path / "baseline.txt"
    baseline.write_text("existing baseline\n")
    with pytest.raises(ValueError, match="native reference requires netns=per-case"):
        gvisor.main(["record", str(tmp_path), "--output", str(baseline)])
    assert baseline.read_text() == "existing baseline\n"


def test_native_cli_reports_network_namespace_failure(tmp_path, fake_netns, monkeypatch, capsys):
    monkeypatch.setattr(gvisor.sys, "platform", "linux")
    monkeypatch.setattr(gvisor.platform, "machine", lambda: "x86_64")
    monkeypatch.setenv("FAKE_NETNS_DENY", "1")
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    (tmp_path / "build-report.json").write_text(json.dumps({"zig_version": "0.15.2"}))
    _fake(tmp_path, LISTING + "cat <<'EOF'\n" + GOOD + "EOF\n")
    assert gvisor.main(["native", "--root", str(tmp_path)]) == 1
    diagnostic = (
        "per-case network namespace setup failed: unshare: unshare failed: Operation not permitted"
    )
    assert diagnostic in capsys.readouterr().err
    report = json.loads((tmp_path / "native-report.json").read_text())
    assert report["binaries"]["eventfd_test"]["errors"] == [diagnostic]
    assert report["environment"]["netns"] == "per-case"


# --- #490 (M9 D4): guest runner, xfail file, subset guard, rootfs-gvisor ------


def test_checked_in_xfail_list_is_well_formed_and_matches_native_baseline():
    baseline = gvisor.read_native(gvisor.NATIVE_FILE)
    xfail = gvisor.load_xfail(gvisor.XFAIL_FILE)
    stale = sorted(xfail.keys() - baseline.keys())
    assert not stale, f"stale entries in gvisor-xfail.txt: {stale}"
    if (gvisor.BUILD / "tests.txt").is_file():
        gvisor.check_xfail_binaries(gvisor.BUILD, xfail)


def test_select_binaries_allows_local_subset_and_refuses_subset_in_ci():
    all_bins = ["epoll_test", "eventfd_test", "timerfd_test"]
    assert gvisor_guest.select_binaries(all_bins, {}) == all_bins
    assert gvisor_guest.select_binaries(all_bins, {"CI": "true"}) == all_bins
    assert gvisor_guest.select_binaries(
        all_bins, {"LUMEN_GVISOR_BINARIES": "eventfd_test, timerfd_test"}
    ) == [
        "eventfd_test",
        "timerfd_test",
    ]
    with pytest.raises(ValueError, match="forbidden in CI"):
        gvisor_guest.select_binaries(
            all_bins, {"CI": "true", "LUMEN_GVISOR_BINARIES": "eventfd_test"}
        )
    for bad in ("unknown_test", "eventfd_test,", "eventfd_test,eventfd_test"):
        with pytest.raises(ValueError, match="LUMEN_GVISOR_BINARIES"):
            gvisor_guest.select_binaries(all_bins, {"LUMEN_GVISOR_BINARIES": bad})


def test_parse_guest_frame_strips_kernel_logs_and_rejects_bad_framing():
    cmd = "CASE tok-1 eventfd_test 300 E.A"
    # WARN logged while the case ran lands BEFORE GVISOR_BEGIN; INFO logged
    # while emitting output lands AFTER. Both must be captured, leaving only
    # the echoed command before BEGIN and clean gtest output after BEGIN.
    chunk = (
        f"{cmd}\n"
        "[    1.100000] WARN  net: unexpected socket warning during case\n"
        "\nGVISOR_BEGIN tok-1\n"
        "[==========] Running 1 test from 1 test suite.\n"
        "[    1.234567] INFO  net: loopback ready\n"
        "[ RUN      ] E.A\n"
        "[       OK ] E.A (0 ms)\n"
        "[==========] 1 test from 1 test suite ran. (0 ms total)\n"
    )
    text, logs = gvisor_guest.parse_guest_frame(chunk, "tok-1", cmd)
    assert logs == [
        "[    1.100000] WARN  net: unexpected socket warning during case",
        "[    1.234567] INFO  net: loopback ready",
    ]
    assert "WARN  net" not in text and "INFO  net" not in text
    assert "[       OK ] E.A (0 ms)" in text
    for broken in (
        f"{cmd}\nno marker\n",
        f"{cmd}\nGVISOR_BEGIN tok-1\na\nGVISOR_BEGIN tok-1\nb\n",
        f"{cmd}\nstray shell error\nGVISOR_BEGIN tok-1\n{GOOD}",
        f"CASE tok-1 other_test 300 E.A\nGVISOR_BEGIN tok-1\n{GOOD}",
        f"\nGVISOR_BEGIN tok-1\n{GOOD}",
    ):
        with pytest.raises(gvisor_guest.GuestRunnerError):
            gvisor_guest.parse_guest_frame(broken, "tok-1", cmd)


def test_guest_runner_isolates_cases_retries_timeout_and_flaky_and_keeps_errors(tmp_path):
    calls: list[tuple[str, str, str, float]] = []
    # Cases: A passes, B times out then passes, C flaky-fails then fails,
    # D crashes (ERROR, never retried even though listed flaky), E has a
    # protocol error (exit 1 on OK) yet F still runs so the report stays full.
    listing = "E.\n  A\n  B\n  C\n  D\n  E\n  F\n"
    responses = iter(
        [
            (listing, 0, False),
            (GOOD, 0, False),  # E.A pass
            (GOOD.replace("E.A", "E.B").split("[       OK ]")[0], 137, True),  # E.B timeout
            (GOOD.replace("E.A", "E.B"), 0, False),  # E.B retry -> pass
            (
                GOOD.replace("E.A", "E.C").replace("[       OK ]", "[  FAILED  ]"),
                1,
                False,
            ),  # E.C flaky fail
            (
                GOOD.replace("E.A", "E.C").replace("[       OK ]", "[  FAILED  ]"),
                1,
                False,
            ),  # E.C retry -> fail
            (GOOD.replace("E.A", "E.D").split("[       OK ]")[0], 139, False),  # E.D crash -> ERROR
            (GOOD.replace("E.A", "E.E"), 1, False),  # E.E protocol error (exit disagrees)
            (GOOD.replace("E.A", "E.F"), 0, False),  # E.F still runs!
        ]
    )

    def fake_exec(cmd: str, binary: str, arg: str, log: Path, timeout_s: float):
        calls.append((cmd, binary, arg, timeout_s))
        text, code, timed_out = next(responses)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(text)
        return text, code, timed_out

    xfail = gvisor.parse_xfail(
        "eventfd_test:E.C flaky # timing #490\neventfd_test:E.D flaky # crash must not retry #490\n"
    )
    run = gvisor_guest.run_guest_binary(
        fake_exec,
        "eventfd_test",
        logs=tmp_path / "logs",
        xfail=xfail,
    )
    assert calls == [
        ("LIST", "eventfd_test", "", gvisor.LISTING_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.A", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.B", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.B", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.C", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.C", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.D", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.E", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.F", gvisor.GUEST_CASE_TIMEOUT_S),
    ]
    assert {k: len(v) for k, v in run.durations.items()} == {
        "E.A": 1,
        "E.B": 2,
        "E.C": 2,
        "E.D": 1,
        "E.E": 1,
        "E.F": 1,
    }
    report = gvisor.report_data(["eventfd_test"], {"eventfd_test": run}, 1.0)
    assert set(report["binaries"]["eventfd_test"]["durations"]) == {
        "E.A",
        "E.B",
        "E.C",
        "E.D",
        "E.E",
        "E.F",
    }
    assert len(report["binaries"]["eventfd_test"]["durations"]["E.B"]) == 2
    assert run.results == {
        "E.A": Outcome.PASS,
        "E.B": Outcome.TIMEOUT,
        "E.C": Outcome.FAIL,
        "E.D": Outcome.ERROR,
        "E.E": Outcome.PASS,
        "E.F": Outcome.PASS,
    }
    assert run.retries == {"E.B": Outcome.PASS, "E.C": Outcome.FAIL}
    assert run.final_results == {
        "E.A": Outcome.PASS,
        "E.B": Outcome.PASS,
        "E.C": Outcome.FAIL,
        "E.D": Outcome.ERROR,
        "E.E": Outcome.PASS,
        "E.F": Outcome.PASS,
    }
    assert run.errors == ("exit 1 disagrees with verdicts (expected 0)",)
    assert not run.not_run
    baseline = {f"eventfd_test:E.{c}": "pass" for c in "ABCDEF"}
    problems = gvisor.compare("eventfd_test", run, baseline, xfail)
    assert "exit 1 disagrees with verdicts (expected 0)" in problems
    assert "eventfd_test:E.D: expected fail,pass,timeout, got error" in problems
    assert not any("E.B" in p or "E.C" in p or "E.F" in p for p in problems)


def test_guest_runner_turns_broken_retry_into_error_and_validates_inputs(tmp_path):
    # A retry that raises GuestRunnerError must record Outcome.ERROR in retries
    # rather than falling back to the original TIMEOUT.
    responses = iter(
        [
            ("E.\n  A\n  B\n", 0, False),
            (GOOD.split("[       OK ]")[0], 137, True),
        ]
    )

    def fail_on_retry(cmd, binary, arg, log, timeout_s):
        try:
            return next(responses)
        except StopIteration as err:
            raise gvisor_guest.GuestRunnerError("guest hung on retry") from err

    run = gvisor_guest.run_guest_binary(fail_on_retry, "eventfd_test", logs=tmp_path / "logs")
    assert run.results == {"E.A": Outcome.TIMEOUT}
    assert run.retries == {"E.A": Outcome.ERROR}
    assert run.final_results == {"E.A": Outcome.ERROR}
    assert run.not_run == {"E.B"}
    assert "guest hung on retry" in run.errors

    with pytest.raises(ValueError, match="xfail binaries absent"):
        gvisor.check_xfail_binary_names(
            ["eventfd_test"], gvisor.parse_xfail("other_test:E.A # bad #490")
        )
    for bad in ({"timeout_s": 0}, {"listing_timeout_s": float("nan")}, {"filters": {}}):
        with pytest.raises(ValueError):
            gvisor_guest.run_guest_binary(
                fail_on_retry, "eventfd_test", logs=tmp_path / "logs", **bad
            )


def test_guest_session_protocol_and_error_handling(tmp_path):
    class FakeMachine:
        def __init__(
            self,
            *,
            exit_code: int = 0,
            hang_on_case: bool = False,
            isolation_fail: bool = False,
            bad_frame: bool = False,
            missing_begin: bool = False,
            marker_warn: bool = False,
            case_rc: int = 0,
            case_timed_out: int = 0,
        ):
            self.buf = ""
            self.pos = 0
            self.sent: list[str] = []
            self.exit_code = exit_code
            self.hang_on_case = hang_on_case
            self.isolation_fail = isolation_fail
            self.bad_frame = bad_frame
            self.missing_begin = missing_begin
            self.marker_warn = marker_warn
            self.case_rc = case_rc
            self.case_timed_out = case_timed_out

        @property
        def output(self) -> str:
            return self.buf

        def send_line(self, line: str) -> None:
            self.sent.append(line)
            self.buf += line + "\n"
            if line.startswith("linux /bin/busybox ash "):
                self.buf += "\n"
                if self.marker_warn:
                    self.buf += "[    0.100000] WARN  net: before ready\n"
                self.buf += "GVISOR_READY\n"
            elif line.startswith("LIST "):
                _, tok, _bin, _to = line.split(" ", 3)
                self.buf += f"\nGVISOR_BEGIN {tok}\nE.\n  A\n\nGVISOR_END {tok} 0 0\n"
            elif line.startswith("CASE "):
                if self.hang_on_case:
                    return
                _, tok, _bin, _to, _case = line.split(" ", 4)
                if self.missing_begin:
                    self.buf += (
                        f"[    0.400000] WARN  net: missing begin warning\nGVISOR_END {tok} 0 0\n"
                    )
                    return
                if self.bad_frame:
                    self.buf += (
                        "[    0.400000] WARN  net: malformed frame warning\n"
                        "stray noise before begin\n"
                        f"GVISOR_BEGIN {tok}\n" + GOOD + f"\nGVISOR_END {tok} 0 0\n"
                    )
                    return
                if self.isolation_fail:
                    self.buf += (
                        f"\nGVISOR_BEGIN {tok}\n"
                        "process-group isolation failed (pgid != pid)\n"
                        f"\nGVISOR_END {tok} 125 2\n"
                    )
                    return
                # Kernel WARN emitted while the case ran lands BEFORE GVISOR_BEGIN.
                self.buf += (
                    "[    0.400000] WARN  net: logged during case\n"
                    f"\nGVISOR_BEGIN {tok}\n"
                    "[    0.500000] INFO  net: packet\n"
                    + GOOD
                    + "\n"
                    + ("[    0.600000] WARN  net: before end\n" if self.marker_warn else "")
                    + f"GVISOR_END {tok} {self.case_rc} {self.case_timed_out}\n"
                )
            elif line == "QUIT":
                self.buf += (
                    "\nGVISOR_BYE\n"
                    f"linux: /bin/busybox exit={self.exit_code} leaked_frames=0\n"
                    "lumen> "
                )

        def expect(self, pattern: str, timeout: float = 30.0):
            full = re.compile(pattern).search(self.buf, self.pos)
            if full is None:
                raise ExpectTimeout(f"timeout after {timeout}s waiting for {pattern}")
            self.pos = full.end()
            return full

    m = FakeMachine()
    session = gvisor_guest.GuestSession(m)
    with pytest.raises(AttributeError):
        session.broken = "mutated"  # type: ignore[misc]
    with pytest.raises(gvisor_guest.GuestRunnerError, match="new"):
        session.execute("LIST", "eventfd_test", "", tmp_path / "early.log", 10)
    with session:
        listing, code, timed_out = session.execute(
            "LIST", "eventfd_test", "", tmp_path / "list.log", 10
        )
        assert (listing, code, timed_out) == ("E.\n  A\n", 0, False)
        body, code, timed_out = session.execute(
            "CASE", "eventfd_test", "E.A", tmp_path / "case.log", 10
        )
        assert code == 0 and not timed_out
        assert "[       OK ] E.A (0 ms)" in body
        assert session.kernel_logs == [
            "[    0.400000] WARN  net: logged during case",
            "[    0.500000] INFO  net: packet",
        ]
        # Whitespace in arg must be rejected before sending anything over serial.
        sent_before = len(m.sent)
        for bad_arg in ("E.A E.B", "E.A\tE.B", "E.A\nQUIT"):
            with pytest.raises(ValueError, match="invalid guest runner argument"):
                session.execute("CASE", "eventfd_test", bad_arg, tmp_path / "badarg.log", 10)
        assert len(m.sent) == sent_before
    assert session.broken is None
    assert (tmp_path / "case.log").read_text() == body
    with pytest.raises(gvisor_guest.GuestRunnerError, match="closed"):
        session.execute("LIST", "eventfd_test", "", tmp_path / "late.log", 10)

    # Non-zero exit code and timed_out flag must propagate faithfully, so a case
    # printing `[ OK ]` then dying with 139 cannot pass.
    to_machine = FakeMachine(case_rc=139, case_timed_out=1)
    with gvisor_guest.GuestSession(to_machine) as session_to:
        _, rc, was_to = session_to.execute("CASE", "eventfd_test", "E.A", tmp_path / "to.log", 10)
        assert (rc, was_to) == (139, True)
    # Two sessions must generate distinct random nonces.
    nonce1 = m.sent[1].split()[1].split("-", 1)[0]
    nonce2 = to_machine.sent[1].split()[1].split("-", 1)[0]
    assert nonce1 != nonce2

    sig_machine = FakeMachine(case_rc=139, case_timed_out=0)
    with gvisor_guest.GuestSession(sig_machine) as session_sig:
        run_sig = gvisor_guest.run_guest_binary(
            session_sig.execute, "eventfd_test", logs=tmp_path / "sig_logs"
        )
    assert "exit 139 disagrees with verdicts (expected 0)" in run_sig.errors
    assert gvisor.compare("eventfd_test", run_sig, {"eventfd_test:E.A": "pass"}, {})

    # Framing error must mark the session broken and refuse later commands without sending.
    frame_fail = FakeMachine(bad_frame=True)
    session_frame = gvisor_guest.GuestSession(frame_fail).start()
    with pytest.raises(
        gvisor_guest.GuestRunnerError, match="unexpected output before GVISOR_BEGIN"
    ):
        session_frame.execute("CASE", "eventfd_test", "E.A", tmp_path / "frame.log", 10)
    assert session_frame.kernel_logs == ["[    0.400000] WARN  net: malformed frame warning"]
    assert session_frame.broken is not None
    sent_after_frame = len(frame_fail.sent)
    with pytest.raises(
        gvisor_guest.GuestRunnerError, match="unexpected output before GVISOR_BEGIN"
    ):
        session_frame.execute("CASE", "eventfd_test", "E.A", tmp_path / "frame2.log", 10)
    assert len(frame_fail.sent) == sent_after_frame

    missing = gvisor_guest.GuestSession(FakeMachine(missing_begin=True)).start()
    with pytest.raises(gvisor_guest.GuestRunnerError, match="found 0"):
        missing.execute("CASE", "eventfd_test", "E.A", tmp_path / "missing.log", 10)
    assert missing.kernel_logs == ["[    0.400000] WARN  net: missing begin warning"]
    assert missing.broken is not None

    with gvisor_guest.GuestSession(FakeMachine(marker_warn=True)) as marked:
        marked.execute("CASE", "eventfd_test", "E.A", tmp_path / "marked.log", 10)
    assert marked.kernel_logs == [
        "[    0.100000] WARN  net: before ready",
        "[    0.400000] WARN  net: logged during case",
        "[    0.500000] INFO  net: packet",
        "[    0.600000] WARN  net: before end",
    ]

    iso_fail = FakeMachine(isolation_fail=True)
    session_iso = gvisor_guest.GuestSession(iso_fail).start()
    with pytest.raises(gvisor_guest.GuestRunnerError, match="isolation error"):
        session_iso.execute("CASE", "eventfd_test", "E.A", tmp_path / "iso.log", 10)
    assert session_iso.broken is not None
    sent_after_iso = len(iso_fail.sent)
    with pytest.raises(gvisor_guest.GuestRunnerError, match="isolation error"):
        session_iso.execute("CASE", "eventfd_test", "E.A", tmp_path / "iso2.log", 10)
    assert len(iso_fail.sent) == sent_after_iso

    hung = FakeMachine(hang_on_case=True)
    session_hung = gvisor_guest.GuestSession(hung, host_grace_s=1.0).start()
    with pytest.raises(gvisor_guest.GuestRunnerError, match="hung or exited"):
        session_hung.execute("CASE", "eventfd_test", "E.A", tmp_path / "hung.log", 1)
    assert session_hung.broken is not None
    sent_after_hung = len(hung.sent)
    with pytest.raises(gvisor_guest.GuestRunnerError, match="hung or exited"):
        session_hung.execute("CASE", "eventfd_test", "E.A", tmp_path / "hung2.log", 1)
    assert len(hung.sent) == sent_after_hung

    bad_exit = FakeMachine(exit_code=2)
    session_bad = gvisor_guest.GuestSession(bad_exit).start()
    with pytest.raises(gvisor_guest.GuestRunnerError, match="exited unexpectedly"):
        session_bad.close()
    assert session_bad.broken is not None


def test_xfail_and_run_invariants_and_compare_not_run():
    for kind in ("fail", "skip", "timeout", "flaky"):
        assert gvisor.Xfail("reason", 490, kind).kind == kind
    for args in (
        ("reason", 490, "bogus"),
        ("reason", 490, ""),
        ("", 490, "fail"),
        ("   ", 490, "fail"),
        ("reason", 0, "fail"),
        ("reason", -5, "fail"),
        ("reason", True, "fail"),
    ):
        with pytest.raises(ValueError):
            gvisor.Xfail(*args)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="retries without first attempt"):
        gvisor.Run({}, retries={"E.A": Outcome.PASS})

    # compare reports run.not_run directly even when a listed case is absent from baseline.
    run = gvisor.Run({"E.A": Outcome.PASS}, listed={"E.A", "E.Unrun"})
    problems = gvisor.compare("eventfd_test", run, {"eventfd_test:E.A": "pass"}, {})
    assert "not run: eventfd_test:E.Unrun" in problems


def test_guest_case_port_windows_rotate_within_default_range():
    minimum, maximum = gvisor_guest.DEFAULT_LOCAL_PORT_RANGE
    windows = (maximum - minimum - 50) // 64 + 1
    body = gvisor_guest.GUEST_RUNNER_SCRIPT.split("        CASE)\n", 1)[1].split(
        "            ;;", 1
    )[0]
    command = (
        'run_cmd() { echo "$port_min"; }; case_index=0; i=0; while [ "$i" -le '
        + str(windows)
        + " ]; do\n"
        + body
        + "\ni=$((i + 1)); done"
    )
    result = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, check=True)
    starts = [int(port) for port in result.stdout.splitlines()]
    assert starts == [minimum + 64 * (index % windows) for index in range(windows + 1)]
    assert all(port + 50 <= maximum for port in starts)
    assert len(set(starts[:-1])) == windows


def test_guest_case_command_resets_ephemeral_ports(tmp_path):
    # Exercise the existing per-case shell tail without requiring host job control.
    command = gvisor_guest.GUEST_RUNNER_SCRIPT.split(
        'kill -0 -"$$" 2>/dev/null || { : > "$1"; exit 125; }', 1
    )[1].split("' gvisor-pgid", 1)[0]
    port_range = tmp_path / "ip_local_port_range"
    command = command.replace("/proc/sys/net/ipv4/ip_local_port_range", str(port_range))
    port_range.write_text("40000 40050\n")
    for index in range(2):
        min_port = gvisor_guest.DEFAULT_LOCAL_PORT_RANGE[0] + 64 * index
        result = subprocess.run(
            [
                "/bin/sh",
                "-c",
                command,
                "gvisor-pgid",
                "unused",
                "CASE",
                str(min_port),
                "/bin/cat",
                str(port_range),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert result.stdout == f"{min_port} {gvisor_guest.DEFAULT_LOCAL_PORT_RANGE[1]}\n"
        port_range.write_text("40000 40050\n")
    port_range.unlink()
    subprocess.run(
        ["/bin/sh", "-c", command, "gvisor-pgid", "unused", "CASE", "32768", "/bin/sh", "-c", ":"],
        check=True,
    )
    assert not port_range.exists()

    port_range.mkdir()
    failed = subprocess.run(
        ["/bin/sh", "-c", command, "gvisor-pgid", "unused", "CASE", "32768", "/bin/true"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert failed.returncode == 125
    assert "gvisor-runner: port range reset failed" in failed.stdout


def test_guest_runner_script_kills_forked_children_caps_output_and_checks_pgid(tmp_path):
    shell = ["busybox", "ash"] if shutil.which("busybox") else [shutil.which("dash") or "/bin/sh"]
    root = tmp_path.resolve()
    bin_dir = root / "gvisor"
    tmp_root = root / "tmp"
    bin_dir.mkdir()
    tmp_root.mkdir()
    pidfile = root / "child.pid"
    next_saw = root / "next_saw_child"
    hang_pidfile = root / "hang_child.pid"
    after_hang_saw = root / "after_hang_saw_child"
    ran_marker = root / "ran_without_pgid"
    port_range = root / "ip_local_port_range"
    port_range.write_text("40000 40050\n")
    seen_ranges = root / "seen_ranges"

    def _poll_dead_snippet(target_pidfile: Path, out_file: Path) -> str:
        return (
            f'    child=$(cat "{target_pidfile}")\n'
            "    # Poll briefly for async host reaping after SIGKILL.\n"
            "    alive=0\n"
            "    for _ in 1 2 3 4 5 6 7 8 9 10; do\n"
            '      if ! kill -0 "$child" 2>/dev/null; then alive=0; break; fi\n'
            '      if [ -r "/proc/$child/stat" ] && sed "s/.*) //" "/proc/$child/stat" | awk \'{exit ($1 != "Z")}\'; then alive=0; break; fi\n'
            "      alive=1; sleep 0.05\n"
            "    done\n"
            f'    echo "$alive" > "{out_file}"\n'
        )

    fake = bin_dir / "eventfd_test"
    fake.write_text(
        "#!/bin/sh\n"
        # Record and narrow the range on every case, including the timed-out case.
        f'case "$*" in *--gtest_list_tests*) ;; *) cat "{port_range}" >> "{seen_ranges}"; '
        f'echo "40000 40050" > "{port_range}";; esac\n'
        f'if [ "$FAKE_RECORD_RUN" = 1 ]; then : > "{ran_marker}"; fi\n'
        'case "$*" in\n'
        '  *--gtest_list_tests*) printf "E.\\n  Forks\\n  Next\\n  Verbose\\n  Hang\\n  AfterHang\\n  Env\\n"; exit 0;;\n'
        "  *--gtest_filter=E.Forks)\n"
        f'    sleep 60 &\n    echo $! > "{pidfile}"\n'
        '    printf "[==========] Running 1 test from 1 test suite.\\n"\n'
        '    printf "[ RUN      ] E.Forks\\n[       OK ] E.Forks (0 ms)\\n"\n'
        '    printf "[==========] 1 test from 1 test suite ran. (0 ms total)\\n"\n'
        "    exit 0;;\n"
        "  *--gtest_filter=E.Next)\n"
        + _poll_dead_snippet(pidfile, next_saw)
        + '    printf "[==========] Running 1 test from 1 test suite.\\n"\n'
        '    printf "[ RUN      ] E.Next\\n[       OK ] E.Next (0 ms)\\n"\n'
        '    printf "[==========] 1 test from 1 test suite ran. (0 ms total)\\n"\n'
        "    exit 0;;\n"
        "  *--gtest_filter=E.Verbose)\n"
        '    printf "[==========] Running 1 test from 1 test suite.\\n"\n'
        '    printf "[ RUN      ] E.Verbose\\n"\n'
        "    i=0\n"
        '    while [ "$i" -lt 200 ]; do\n'
        '      printf "noise line %04d xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n" "$i"\n'
        "      i=$((i + 1))\n"
        "    done\n"
        '    printf "[       OK ] E.Verbose (0 ms)\\n"\n'
        '    printf "[==========] 1 test from 1 test suite ran. (0 ms total)\\n"\n'
        "    exit 0;;\n"
        "  *--gtest_filter=E.Hang)\n"
        f'    sleep 60 &\n    echo $! > "{hang_pidfile}"\n'
        '    printf "[==========] Running 1 test from 1 test suite.\\n"\n'
        '    printf "[ RUN      ] E.Hang\\n"\n'
        "    sleep 60\n"
        "    exit 0;;\n"
        "  *--gtest_filter=E.AfterHang)\n"
        + _poll_dead_snippet(hang_pidfile, after_hang_saw)
        + '    printf "[==========] Running 1 test from 1 test suite.\\n"\n'
        '    printf "[ RUN      ] E.AfterHang\\n[       OK ] E.AfterHang (0 ms)\\n"\n'
        '    printf "[==========] 1 test from 1 test suite ran. (0 ms total)\\n"\n'
        "    exit 0;;\n"
        "  *--gtest_filter=E.Env)\n"
        '    printf "[==========] Running 1 test from 1 test suite.\\n"\n'
        '    printf "[ RUN      ] E.Env\\n"\n'
        "    env | sort\n"
        '    if [ -n "${LUMEN_LEAK_SENTINEL+x}" ] || [ -n "${GTEST_FILTER+x}" ] || '
        '[ -n "${TEST_ON_GVISOR+x}" ] || [ -n "${GVISOR_PLATFORM+x}" ] || '
        '[ -z "$TEST_TMPDIR" ] || [ "$(pwd)" != "$TEST_TMPDIR" ]; then\n'
        '      printf "[  FAILED  ] E.Env (0 ms)\\n"\n'
        "      exit 1\n"
        "    fi\n"
        '    printf "[       OK ] E.Env (0 ms)\\n"\n'
        '    printf "[==========] 1 test from 1 test suite ran. (0 ms total)\\n"\n'
        "    exit 0;;\n"
        "  *--gtest_filter=E.Removed|*--gtest_filter=E.Left)\n"
        '    : > "$TEST_PREMATURE_EXIT_FILE"\n'
        '    case "$*" in *E.Removed) rm "$TEST_PREMATURE_EXIT_FILE";; esac\n'
        "    exit 0;;\n"
        "esac\n"
        "exit 9\n"
    )
    fake.chmod(0o755)

    script = root / "runner.sh"
    # Never touch the host sysctl when exercising the guest shell script.
    runner_script = gvisor_guest.GUEST_RUNNER_SCRIPT.replace(
        "/proc/sys/net/ipv4/ip_local_port_range", str(port_range)
    )
    script.write_text(runner_script)
    env = {
        **os.environ,
        "GVISOR_BIN_DIR": str(bin_dir),
        "GVISOR_TMP_ROOT": str(tmp_root),
        "GVISOR_ENV": shutil.which("env") or "/usr/bin/env",
        "GVISOR_OUTPUT_CAP": "4096",
        # Dirty vars (including one outside the script's top-level unset list)
        # that `env -i` must strip before executing each case.
        "LUMEN_LEAK_SENTINEL": "must_not_leak",
        "GTEST_FILTER": "dirty",
        "TEST_ON_GVISOR": "1",
        "GVISOR_PLATFORM": "dirty",
    }
    commands = (
        "LIST tok-1 eventfd_test 10\n"
        "CASE tok-2 eventfd_test 10 E.Forks\n"
        "CASE tok-3 eventfd_test 10 E.Next\n"
        "CASE tok-4 eventfd_test 10 E.Verbose\n"
        "CASE tok-5 eventfd_test 1 E.Hang\n"
        "CASE tok-6 eventfd_test 10 E.AfterHang\n"
        "CASE tok-7 eventfd_test 10 E.Env\n"
        "CASE tok-8 eventfd_test 10 E.Removed\n"
        "CASE tok-9 eventfd_test 10 E.Left\n"
        "QUIT\n"
    )

    def _run_with_ctty(
        args: list[str], *, input_text: str, run_env: dict[str, str], timeout: float
    ) -> subprocess.CompletedProcess[str]:
        # Give the shell its own session + controlling tty (like Lumen's
        # /dev/console) so `set -m` works under dash/busybox ash on headless CI
        # and background runners without blocking on the caller's tty.
        master, slave = pty.openpty()

        def _setup_ctty() -> None:
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            os.close(slave)

        try:
            return subprocess.run(
                args,
                input=input_text,
                env=run_env,
                capture_output=True,
                text=True,
                timeout=timeout,
                preexec_fn=_setup_ctty,
                pass_fds=(slave,),
                check=False,
            )
        finally:
            os.close(master)
            os.close(slave)

    try:
        proc = _run_with_ctty(
            [*shell, str(script)],
            input_text=commands,
            run_env=env,
            timeout=20,
        )
    finally:
        for pf in (pidfile, hang_pidfile):
            if pf.exists():
                try:
                    pid = int(pf.read_text().strip())
                    try:
                        os.killpg(os.getpgid(pid), signal.SIGKILL)
                    except OSError:
                        os.kill(pid, signal.SIGKILL)
                except (OSError, ValueError):
                    pass
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "GVISOR_END tok-2 0 0" in proc.stdout
    assert "GVISOR_END tok-3 0 0" in proc.stdout
    assert "GVISOR_END tok-4 0 0" in proc.stdout
    assert "GVISOR_END tok-6 0 0" in proc.stdout
    assert "GVISOR_END tok-7 0 0" in proc.stdout
    assert seen_ranges.read_text().splitlines() == [
        f"{gvisor_guest.DEFAULT_LOCAL_PORT_RANGE[0] + 64 * i} {gvisor_guest.DEFAULT_LOCAL_PORT_RANGE[1]}"
        for i in range(8)
    ]
    assert next_saw.read_text().strip() == "0", "forked child survived into E.Next"

    # Extract E.Verbose's frame and prove output was capped yet gtest still parses PASS.
    verbose_body = proc.stdout.split("GVISOR_BEGIN tok-4\n", 1)[1].split(
        "\nGVISOR_END tok-4 0 0", 1
    )[0]
    assert "[gvisor-runner: output truncated; total " in verbose_body
    assert len(verbose_body) < 4600
    parsed = gvisor.parse(verbose_body, exit_code=0, listed={"E.Verbose"})
    assert parsed.results == {"E.Verbose": Outcome.PASS} and not parsed.errors

    # E.Hang: watchdog must kill the hung case's process group and set timed_out=1.
    hang_match = re.search(
        r"GVISOR_BEGIN tok-5\n(.*?)\nGVISOR_END tok-5 (\d+) 1\b", proc.stdout, re.DOTALL
    )
    assert hang_match is not None, f"expected timed-out frame for E.Hang:\n{proc.stdout}"
    hang_parsed = gvisor.parse(
        hang_match.group(1), exit_code=int(hang_match.group(2)), listed={"E.Hang"}, timed_out=True
    )
    assert hang_parsed.results == {"E.Hang": Outcome.TIMEOUT} and not hang_parsed.errors
    assert after_hang_saw.read_text().strip() == "0", "watchdog left E.Hang's forked child alive"

    assert "GVISOR_END tok-8 0 0" in proc.stdout
    assert "GVISOR_END tok-9 0 0" in proc.stdout
    assert "GVISOR_NORMAL_EXIT tok-8\n" in proc.stdout
    assert "GVISOR_NORMAL_EXIT tok-9\n" not in proc.stdout

    # E.Env: `env -i` must strip arbitrary inherited env vars and set HOME/TEST_TMPDIR.
    env_body = proc.stdout.split("GVISOR_BEGIN tok-7\n", 1)[1].split("\nGVISOR_END tok-7 0 0", 1)[0]
    env_names = {line.split("=", 1)[0] for line in env_body.splitlines() if "=" in line}
    for leaked in ("LUMEN_LEAK_SENTINEL", "GTEST_FILTER", "TEST_ON_GVISOR", "GVISOR_PLATFORM"):
        assert leaked not in env_names
    assert f"GVISOR_PLATFORM_SUPPORT={gvisor.NATIVE_PLATFORM_SUPPORT}" in env_body
    assert f"TEST_PREMATURE_EXIT_FILE={tmp_root}/gvisor." in env_body
    assert "HOME=/root" in env_body
    assert f"TEST_TMPDIR={tmp_root}/gvisor." in env_body
    env_parsed = gvisor.parse(env_body, exit_code=0, listed={"E.Env"})
    assert env_parsed.results == {"E.Env": Outcome.PASS} and not env_parsed.errors

    # Disabling `set -m` must trigger the pgid check and return status 2 without running the test.
    bad_script = root / "runner-nom.sh"
    bad_script.write_text(runner_script.replace("set -m || exit 3", "set +m"))
    bad = _run_with_ctty(
        [*shell, str(bad_script)],
        input_text="CASE tok-bad eventfd_test 1 E.Next\nQUIT\n",
        run_env={**env, "FAKE_RECORD_RUN": "1"},
        timeout=20,
    )
    assert bad.returncode == 0, bad.stdout + bad.stderr
    assert "GVISOR_END tok-bad 125 2" in bad.stdout
    assert "process-group isolation failed" in bad.stdout
    assert not ran_marker.exists()


def test_mkrootfs_gvisor_builds_deterministic_image_and_rejects_incomplete_build(tmp_path):
    try:
        rootfs.find_e2fsprogs()
    except FileNotFoundError:
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail("e2fsprogs missing on Linux CI")
        pytest.skip("e2fsprogs not installed")

    mini = tmp_path / "minirootfs"
    for d in ("bin", "lib", "etc", "dev", "proc", "tmp"):
        (mini / d).mkdir(parents=True)
    (mini / ".version").write_text("alpine-3.21.0\n")
    (mini / "lib/ld-musl-x86_64.so.1").write_bytes(b"musl")
    busybox = mini / "bin/busybox"
    busybox.write_text("#!/bin/sh\n")
    busybox.chmod(0o755)

    gdir = tmp_path / "gvisor-tests"
    (gdir / "cmake").mkdir(parents=True)
    (gdir / "targets.txt").write_text("eventfd_test\ntimerfd_test\n")
    (gdir / "tests.txt").write_text("eventfd_test\ntimerfd_test\n")
    (gdir / "not-built.txt").write_text("")
    for name in ("eventfd_test", "timerfd_test"):
        p = gdir / "cmake" / name
        p.write_bytes(f"binary-{name}".encode())
        p.chmod(0o755)

    env = {
        **os.environ,
        "MINIROOTFS": str(mini),
        "GVISOR_DIR": str(gdir),
        "LUMEN_PYTHON": sys.executable,
    }
    img1 = tmp_path / "out1.ext4"
    img2 = tmp_path / "out2.ext4"
    for img in (img1, img2):
        res = subprocess.run(
            ["bash", str(REPO_ROOT / "tools/mkrootfs-gvisor.sh"), str(img)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stdout + res.stderr
    rootfs.e2fsck_check(img1)
    assert (
        hashlib.sha256(img1.read_bytes()).hexdigest()
        == hashlib.sha256(img2.read_bytes()).hexdigest()
    )
    assert rootfs.debugfs_names(img1, "/gvisor") == {"tests.txt", "eventfd_test", "timerfd_test"}
    assert rootfs.debugfs(img1, "cat /gvisor/tests.txt") == "eventfd_test\ntimerfd_test\n"

    # mkrootfs-gvisor.sh passes the computed inode count (-N) through ext4-image.sh.
    inodes_match = re.search(r"with (\d+) inodes", res.stdout)
    assert inodes_match is not None, res.stdout
    inodes = int(inodes_match[1])
    stats = rootfs.debugfs(img1, "stats")
    inode_count = int(re.search(r"^Inode count:\s+(\d+)", stats, re.MULTILINE)[1])
    per_group = int(re.search(r"^Inodes per group:\s+(\d+)", stats, re.MULTILINE)[1])
    assert per_group == inode_count == -(-inodes // 16) * 16

    # Non-empty not-built.txt or missing targets.txt must be refused.
    (gdir / "not-built.txt").write_text("epoll_test # failed\n")
    bad = subprocess.run(
        ["bash", str(REPO_ROOT / "tools/mkrootfs-gvisor.sh"), str(tmp_path / "bad.ext4")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0
    assert "incomplete gVisor build" in bad.stderr

    (gdir / "not-built.txt").write_text("")
    (gdir / "targets.txt").unlink()
    no_targets = subprocess.run(
        ["bash", str(REPO_ROOT / "tools/mkrootfs-gvisor.sh"), str(tmp_path / "notargets.ext4")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_targets.returncode != 0
    assert "targets.txt missing" in no_targets.stderr

    # Makefile wiring: rootfs-gvisor builds alpine-gvisor.ext4; `make test` leaves it out.
    dry = subprocess.run(
        ["make", "-n", "-B", "-C", str(REPO_ROOT), "rootfs-gvisor"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert "tools/mkrootfs-gvisor.sh build/alpine-gvisor.ext4" in dry.stdout
    # `-W tools/ext4-image.sh` rebuilds even when alpine-gvisor.ext4 is up to date.
    fake_build = tmp_path / "make-build"
    fake_files = (
        "deps/alpine-minirootfs/.version",
        "gvisor-tests/tests.txt",
        "alpine-gvisor.ext4",
    )
    now = (
        max(
            (REPO_ROOT / t).stat().st_mtime
            for t in (
                "Makefile",
                "tools/fetch-deps.sh",
                "tools/mkrootfs-gvisor.sh",
                "tools/ext4-image.sh",
                "tools/alpine-lock.py",
                "tools/ext4-signed-hash.sh",
            )
        )
        + 200
    )
    for i, rel in enumerate(fake_files):
        p = fake_build / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"")
        os.utime(p, (now - 100 + i,) * 2)
    dry_clean = subprocess.run(
        ["make", "-n", "-C", str(REPO_ROOT), "rootfs-gvisor", f"BUILD={fake_build}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_clean.returncode == 0, dry_clean.stderr
    assert "mkrootfs-gvisor.sh" not in dry_clean.stdout
    dry_ext4 = subprocess.run(
        [
            "make",
            "-n",
            "-W",
            "tools/ext4-image.sh",
            "-C",
            str(REPO_ROOT),
            "rootfs-gvisor",
            f"BUILD={fake_build}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_ext4.returncode == 0, dry_ext4.stderr
    assert f"tools/mkrootfs-gvisor.sh {fake_build}/alpine-gvisor.ext4" in dry_ext4.stdout
    dry_test = subprocess.run(
        ["make", "-n", "-B", "-C", str(REPO_ROOT), "test"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_test.returncode == 0, dry_test.stderr
    assert "mkrootfs-gvisor.sh" not in dry_test.stdout


def test_gvisor_imports_with_stdlib_only_no_pil():
    """Native CLI callers can import gvisor with stdlib alone (no venv / Pillow)."""
    harness_dir = str(REPO_ROOT / "tools/harness")
    code = f"""
import sys

class _BlockThirdParty:
    def find_spec(self, fullname, path=None, target=None):
        top = fullname.split(".", 1)[0]
        if top == "PIL" or (
            top != "lumen_harness"
            and top not in sys.stdlib_module_names
            and top not in sys.builtin_module_names
        ):
            raise ModuleNotFoundError(f"blocked non-stdlib import: {{fullname}}")
        return None

sys.meta_path.insert(0, _BlockThirdParty())
sys.path.insert(0, {harness_dir!r})
import lumen_harness.gvisor as gvisor

assert not any(m == "PIL" or m.startswith("PIL.") for m in sys.modules)
assert callable(gvisor.build_rules) and callable(gvisor.host_identity)
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_shard_split_is_deterministic_complete_disjoint_and_separate_from_subset():
    assert gvisor.CASE_TIMEOUT_S == 300
    assert gvisor.GUEST_CASE_TIMEOUT_S == 60
    assert gvisor.GUEST_LISTED_TIMEOUT_S == 15
    assert gvisor_guest.GUEST_LISTED_TIMEOUT_S == 15
    assert f":-{gvisor_guest.GUEST_OUTPUT_CAP_BYTES}" in gvisor_guest.GUEST_RUNNER_SCRIPT
    all_bins = sorted({k.split(":", 1)[0] for k in gvisor.read_native(gvisor.NATIVE_FILE)})
    assert len(all_bins) == 34

    # Shard value object: frozen, formatted as i/n, bounds-checked.
    s24 = gvisor.Shard.parse("2/4")
    assert s24 == gvisor.Shard(2, 4) and str(s24) == "2/4"
    with pytest.raises(FrozenInstanceError):
        s24.index = 1  # type: ignore[misc]
    for bad_args in ((0, 4), (5, 4), (1, 0), (True, 4), (1, True)):
        with pytest.raises(ValueError, match="invalid shard"):
            gvisor.Shard(*bad_args)  # type: ignore[arg-type]

    # Deterministic regardless of input order, complete union, pairwise disjoint.
    reversed_bins = list(reversed(all_bins))
    assert gvisor_guest.shard_binaries(reversed_bins, None) == all_bins
    for total in (1, 2, 4, 7):
        shards = [
            gvisor_guest.shard_binaries(all_bins, gvisor.Shard(i, total))
            for i in range(1, total + 1)
        ]
        shards_rev = [
            gvisor_guest.shard_binaries(reversed_bins, gvisor.Shard(i, total))
            for i in range(1, total + 1)
        ]
        assert shards == shards_rev
        assert all(s for s in shards)
        flat = [b for s in shards for b in s]
        assert len(flat) == len(set(flat)) == len(all_bins)
        assert set(flat) == set(all_bins)

    # Unsharded default is sorted and has junit_shard=None; sharding is allowed
    # under CI, while LUMEN_GVISOR_BINARIES remains forbidden under CI.
    unsharded = gvisor_guest.resolve_selection(reversed_bins, {})
    assert unsharded == gvisor_guest.Selection(tuple(all_bins), shard=None, is_subset=False)
    assert unsharded.junit_shard is None

    sel_ci = gvisor_guest.resolve_selection(all_bins, {"CI": "true", "LUMEN_GVISOR_SHARD": "2/4"})
    assert sel_ci.shard == gvisor.Shard(2, 4) and not sel_ci.is_subset
    assert sel_ci.junit_shard == "2/4"
    assert list(sel_ci.binaries) == gvisor_guest.shard_binaries(all_bins, gvisor.Shard(2, 4))

    with pytest.raises(ValueError, match="forbidden in CI"):
        gvisor_guest.resolve_selection(
            all_bins,
            {
                "CI": "true",
                "LUMEN_GVISOR_SHARD": "2/4",
                "LUMEN_GVISOR_BINARIES": sel_ci.binaries[0],
            },
        )

    # Local subset inside a shard marks is_subset=True and never exposes junit_shard.
    other_shard = gvisor_guest.shard_binaries(all_bins, gvisor.Shard(1, 4))
    sub = gvisor_guest.resolve_selection(
        all_bins, {"LUMEN_GVISOR_SHARD": "2/4", "LUMEN_GVISOR_BINARIES": sel_ci.binaries[0]}
    )
    assert sub == gvisor_guest.Selection(
        (sel_ci.binaries[0],), shard=gvisor.Shard(2, 4), is_subset=True
    )
    assert sub.junit_shard is None
    with pytest.raises(ValueError, match="not in shard 2/4"):
        gvisor_guest.resolve_selection(
            all_bins, {"LUMEN_GVISOR_SHARD": "2/4", "LUMEN_GVISOR_BINARIES": other_shard[0]}
        )

    for bad in ("", "0/4", "5/4", "1/0", "1/2/3", "a/b", "01/4", "1/04"):
        with pytest.raises(ValueError, match="invalid shard"):
            gvisor.Shard.parse(bad)
    with pytest.raises(ValueError, match="exceeds binary count"):
        gvisor_guest.shard_binaries(["eventfd_test", "timerfd_test"], gvisor.Shard(1, 3))


def test_compare_binaries_is_shard_aware_and_ignores_other_shards():
    baseline = {
        "epoll_test:Ep.A": "pass",
        "eventfd_test:Ev.A": "pass",
        "eventfd_test:Ev.B": "pass",
        "timerfd_test:Tm.A": "pass",
    }
    xfail = gvisor.parse_xfail(
        "eventfd_test:Ev.B # known #490\n"
        # Stale xfail belonging to another shard must not taint this shard's compare.
        "timerfd_test:Tm.Gone # stale in other shard #490\n"
    )
    runs = {
        "eventfd_test": gvisor.Run(
            {"Ev.A": Outcome.PASS, "Ev.B": Outcome.FAIL},
            listed={"Ev.A", "Ev.B"},
        )
    }
    assert gvisor.compare_binaries(["eventfd_test"], runs, baseline, xfail) == []

    # Empty or duplicated `selected` must raise ValueError (no vacuous pass).
    with pytest.raises(ValueError, match="non-empty and unique"):
        gvisor.compare_binaries([], runs, baseline, xfail)
    with pytest.raises(ValueError, match="non-empty and unique"):
        gvisor.compare_binaries(["eventfd_test", "eventfd_test"], runs, baseline, xfail)

    # Missing binary inside the shard fails; extra binary outside the shard fails.
    problems = gvisor.compare_binaries(["epoll_test", "eventfd_test"], runs, baseline, xfail)
    assert problems == ["unmeasured binary: epoll_test"]
    extra_runs = {
        **runs,
        "epoll_test": gvisor.Run({"Ep.A": Outcome.PASS}, listed={"Ep.A"}),
    }
    assert gvisor.compare_binaries(["eventfd_test"], extra_runs, baseline, xfail) == [
        "unexpected binary: epoll_test"
    ]

    # A stale xfail or regression inside the selected shard still fails.
    bad_xfail = gvisor.parse_xfail("eventfd_test:Ev.Stale # stale #490\n")
    shard_problems = gvisor.compare_binaries(["eventfd_test"], runs, baseline, bad_xfail)
    assert "stale xfail: eventfd_test:Ev.Stale" in shard_problems
    assert "eventfd_test:Ev.B: expected pass, got fail" in shard_problems


def test_progress_line_formats_counts_and_bypasses_pytest_capture(tmp_path):
    run = gvisor.Run(
        {
            "E.A": Outcome.PASS,
            "E.B": Outcome.TIMEOUT,
            "E.C": Outcome.FAIL,
            "E.D": Outcome.SKIP,
            "E.E": Outcome.ERROR,
        },
        errors=("frame error",),
        listed={"E.A", "E.B", "E.C", "E.D", "E.E", "E.F"},
        retries={"E.B": Outcome.PASS},
        durations={
            "E.A": (0.12,),
            "E.B": (5.5, 0.2),
            "E.C": (1.24,),
            "E.D": (0.05,),
            "E.E": (0.31,),
        },
    )
    line = gvisor_guest.format_progress_line(
        "eventfd_test", run, 12.34, index=2, total=9, shard=gvisor.Shard(2, 4)
    )
    assert line == (
        "[gvisor shard 2/4 2/9] eventfd_test: "
        "2 pass, 1 fail, 1 skip, 0 timeout, 1 error, 1 not_run, 1 runner_err "
        "(12.3s; slowest: E.B 5.5s, E.C 1.2s, E.E 0.3s)"
    )

    # Prove write_progress bypasses pytest's real fd capture on a passing test.
    (tmp_path / "pytest.ini").write_text(f"[pytest]\npythonpath = {REPO_ROOT / 'tools/harness'}\n")
    (tmp_path / "test_prog.py").write_text(
        "from lumen_harness import gvisor_guest\n"
        "def test_emit(pytestconfig):\n"
        f"    gvisor_guest.write_progress({line!r}, pytestconfig=pytestconfig)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:xdist", "test_prog.py", "-q"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert line in proc.stderr.splitlines()


def test_unexpected_gvisor_logs_allows_listener_nobufs_only():
    spec = importlib.util.spec_from_file_location(
        "test_conformance_under_test", REPO_ROOT / "tests/scenarios/test_conformance.py"
    )
    assert spec is not None and spec.loader is not None
    conformance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(conformance)

    nobufs = (
        "[    4.200000] WARN  net: listener SockId { idx: 7, generation: 12 }: "
        "pool refill failed: NoBufs (once per episode)"
    )
    user_trap = (
        "[    4.300000] WARN  user: pid 42: killed by signal 11: "
        "trap 14 error=0x4 rip=0x401000 cr2=0x0"
    )
    nomem = (
        "[    4.400000] WARN  net: listener SockId { idx: 7, generation: 12 }: "
        "pool refill failed: NoMem (once per episode)"
    )
    truncated = (
        "[    4.500000] WARN  net: listener SockId { idx: 7, generation: 12 }: "
        "pool refill failed: NoBufs"
    )
    error_level = (
        "[    4.600000] ERROR net: listener SockId { idx: 7, generation: 12 }: "
        "pool refill failed: NoBufs (once per episode)"
    )
    info = "[    4.100000] INFO  net: loopback ready"

    assert conformance._unexpected_gvisor_logs([info, nobufs, user_trap], "kvm") == []
    assert conformance._unexpected_gvisor_logs([nobufs, nomem, truncated, error_level], "kvm") == [
        nomem,
        truncated,
        error_level,
    ]


# --- #550: listed-timeout single attempt + shorter watchdog, balanced shards ---


@pytest.mark.parametrize("mode", ["batched", "per-case"])
def test_listed_timeout_runs_once_with_shorter_guest_watchdog_and_no_retry(
    tmp_path, monkeypatch, mode
):
    assert gvisor.CASE_TIMEOUT_S == 300
    assert gvisor.GUEST_CASE_TIMEOUT_S == 60
    assert gvisor.GUEST_LISTED_TIMEOUT_S == 15

    # Guest runner: listed `timeout` gets GUEST_LISTED_TIMEOUT_S and no retry;
    # unlisted TIMEOUT, `flaky` TIMEOUT, and `fail` TIMEOUT keep 60 s and retry.
    listing = "E.\n  FailTo\n  FlakyTo\n  ListedPass\n  ListedTo\n  UnlistedTo\n"

    def timeout_prefix(name: str) -> str:
        return GOOD.replace("E.A", name).split("[       OK ]")[0]

    responses = iter(
        [
            (listing, 0, False),
            (timeout_prefix("E.FailTo"), 137, True),  # fail-listed -> unexpected timeout -> retry
            (GOOD.replace("E.A", "E.FailTo").replace("[       OK ]", "[  FAILED  ]"), 1, False),
            (timeout_prefix("E.FlakyTo"), 137, True),  # flaky -> retry
            (timeout_prefix("E.FlakyTo"), 137, True),
            (GOOD.replace("E.A", "E.ListedPass"), 0, False),  # listed timeout that now passes
            (timeout_prefix("E.ListedTo"), 137, True),  # listed timeout -> 1 attempt, no retry
            (timeout_prefix("E.UnlistedTo"), 137, True),  # unlisted timeout -> retry
            (GOOD.replace("E.A", "E.UnlistedTo"), 0, False),
        ]
    )
    calls: list[tuple[str, str, str, float]] = []

    def fake_exec(cmd: str, binary: str, arg: str, log: Path, timeout_s: float):
        calls.append((cmd, binary, arg, timeout_s))
        text, code, timed_out = next(responses)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(text)
        return text, code, timed_out

    xfail = gvisor.parse_xfail(
        "eventfd_test:E.FailTo fail # known failure #550\n"
        "eventfd_test:E.FlakyTo flaky # flaky hang #550\n"
        "eventfd_test:E.ListedPass timeout # fixed splice #535\n"
        "eventfd_test:E.ListedTo timeout # splice ENOSYS #535\n"
    )
    run = gvisor_guest.run_guest_binary(
        fake_exec, "eventfd_test", logs=tmp_path / "guest-logs", xfail=xfail
    )
    assert calls == [
        ("LIST", "eventfd_test", "", gvisor.LISTING_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.FailTo", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.FailTo", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.FlakyTo", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.FlakyTo", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.ListedPass", gvisor.GUEST_LISTED_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.ListedTo", gvisor.GUEST_LISTED_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.UnlistedTo", gvisor.GUEST_CASE_TIMEOUT_S),
        ("CASE", "eventfd_test", "E.UnlistedTo", gvisor.GUEST_CASE_TIMEOUT_S),
    ]
    assert not run.errors
    assert run.retries == {
        "E.FailTo": Outcome.FAIL,
        "E.FlakyTo": Outcome.TIMEOUT,
        "E.UnlistedTo": Outcome.PASS,
    }
    assert len(run.durations["E.ListedTo"]) == 1
    assert len(run.durations["E.ListedPass"]) == 1
    baseline = {
        f"eventfd_test:E.{name}": "pass"
        for name in ("FailTo", "FlakyTo", "ListedPass", "ListedTo", "UnlistedTo")
    }
    # Listed timeout that now passes must still fail the gate (stale entry).
    assert gvisor.compare("eventfd_test", run, baseline, xfail) == [
        "eventfd_test:E.ListedPass: expected timeout, got pass"
    ]
    # Unlisted TIMEOUT without a retry fails with missing retry; flaky TIMEOUT without retry too.
    assert "missing retry: eventfd_test:E.UnlistedTo" in gvisor.compare(
        "eventfd_test",
        gvisor.Run({"E.UnlistedTo": Outcome.TIMEOUT}),
        {"eventfd_test:E.UnlistedTo": "pass"},
        {},
    )
    assert "missing retry: eventfd_test:E.FlakyTo" in gvisor.compare(
        "eventfd_test",
        gvisor.Run({"E.FlakyTo": Outcome.TIMEOUT}),
        {"eventfd_test:E.FlakyTo": "pass"},
        xfail,
    )
    # Caller's smaller timeout_s caps listed_timeout_s; invalid listed_timeout_s rejected.
    capped_calls: list[float] = []
    cap_outputs = iter([("E.\n  ListedTo\n", 0, False), (timeout_prefix("E.ListedTo"), 137, True)])

    def cap_exec(cmd, binary, arg, log, timeout_s):
        if cmd == "CASE":
            capped_calls.append(timeout_s)
        return next(cap_outputs)

    gvisor_guest.run_guest_binary(
        cap_exec, "eventfd_test", logs=tmp_path / "cap-logs", timeout_s=5, xfail=xfail
    )
    assert capped_calls == [5]
    for bad in (0, -1, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="listed_timeout_s"):
            gvisor_guest.run_guest_binary(
                cap_exec, "eventfd_test", logs=tmp_path / "bad-logs", listed_timeout_s=bad
            )

    # Native runner: listed `timeout` runs once at CASE_TIMEOUT_S (300 s) with no retry.
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    native_calls: list[tuple[list[str], float]] = []
    native_outputs = iter([("E.\n  A\n", 0, False), (GOOD.split("[       OK ]")[0], -9, True)])

    def native_exec(argv, log, timeout_s, **kwargs):
        native_calls.append((argv, timeout_s))
        return next(native_outputs)

    monkeypatch.setattr(gvisor, "_execute", native_exec)
    timeout_xfail = gvisor.parse_xfail("eventfd_test:E.A timeout # known hang #550")
    native_run = gvisor.run_binary(
        tmp_path, "eventfd_test", logs=tmp_path / f"native-{mode}", mode=mode, xfail=timeout_xfail
    )
    assert len(native_calls) == 2
    assert native_calls[1][1] == gvisor.CASE_TIMEOUT_S
    assert native_run.results == {"E.A": Outcome.TIMEOUT}
    assert native_run.retries == {}
    assert (
        gvisor.compare("eventfd_test", native_run, {"eventfd_test:E.A": "pass"}, timeout_xfail)
        == []
    )


def test_shard_split_balances_checked_in_durations_and_handles_missing_binaries():
    all_bins = sorted({k.split(":", 1)[0] for k in gvisor.read_native(gvisor.NATIVE_FILE)})
    durations = gvisor_guest.BINARY_DURATIONS_S
    assert set(durations) == set(all_bins)
    assert all(isinstance(v, float) and v > 0 for v in durations.values())
    with pytest.raises(TypeError):
        durations["epoll_test"] = 1.0  # type: ignore[index]

    # Checked-in 4-way split achieves a strictly lower peak shard load than
    # sorted-name round-robin.
    shards = [gvisor_guest.shard_binaries(all_bins, gvisor.Shard(i, 4)) for i in range(1, 5)]
    loads = [sum(durations[b] for b in shard) for shard in shards]
    rr_loads = [
        sum(durations[b] for pos, b in enumerate(all_bins) if pos % 4 == i) for i in range(4)
    ]
    assert max(loads) < max(rr_loads)

    # Synthetic greedy longest-first check:
    # 100 -> s1 (100), 60 -> s2 (60), 50 -> s3 (50), 40 -> s3 (90),
    # 30 -> s2 (90), 20 -> s2 (110, tie on load=90, count=2 breaks to lower index).
    synth = {
        "a_test": 100.0,
        "b_test": 60.0,
        "c_test": 50.0,
        "d_test": 40.0,
        "e_test": 30.0,
        "f_test": 20.0,
    }
    synth_shards = [
        gvisor_guest.shard_binaries(reversed(list(synth)), gvisor.Shard(i, 3), durations=synth)
        for i in range(1, 4)
    ]
    assert synth_shards == [["a_test"], ["b_test", "e_test", "f_test"], ["c_test", "d_test"]]

    # Missing binary receives DEFAULT_BINARY_DURATION_S (or custom default_duration).
    with_unknown = ["a_test", "b_test", "unknown_test"]
    two = [
        gvisor_guest.shard_binaries(
            with_unknown,
            gvisor.Shard(i, 2),
            durations={"a_test": 10.0, "b_test": 10.0},
            default_duration=gvisor_guest.DEFAULT_BINARY_DURATION_S,
        )
        for i in range(1, 3)
    ]
    # unknown_test (30 s) goes to shard 1; a_test (10 s) + b_test (10 s) go to shard 2.
    assert two == [["unknown_test"], ["a_test", "b_test"]]

    # Zero-duration binaries still produce non-empty shards via count tie-breaking.
    zeros = [
        gvisor_guest.shard_binaries(
            ["a_test", "b_test", "c_test", "d_test"],
            gvisor.Shard(i, 4),
            durations={"a_test": 100.0, "b_test": 0.0, "c_test": 0.0, "d_test": 0.0},
        )
        for i in range(1, 5)
    ]
    assert all(len(s) == 1 for s in zeros)


def test_binary_durations_cli_derives_table_from_shard_reports(tmp_path, capsys):
    reports_root = tmp_path / "reports"
    shard1 = reports_root / "shard-1" / "test-results"
    shard2 = reports_root / "shard-2" / "test-results"
    shard1.mkdir(parents=True)
    shard2.mkdir(parents=True)
    run_tcp = gvisor.Run(
        {"S.Fast": Outcome.PASS, "S.Hang": Outcome.TIMEOUT},
        listed={"S.Fast", "S.Hang"},
        retries={"S.Hang": Outcome.TIMEOUT},
        durations={"S.Fast": (2.34,), "S.Hang": (60.1, 60.2)},
    )
    run_ev = gvisor.Run(
        {"E.A": Outcome.PASS, "E.B": Outcome.FAIL},
        listed={"E.A", "E.B"},
        retries={"E.B": Outcome.PASS},
        durations={"E.A": (1.2,), "E.B": (0.8, 0.9)},
    )
    report1_data = gvisor.report_data(
        ["socket_ip_tcp_test"], {"socket_ip_tcp_test": run_tcp}, 123.0
    )
    # Extra duration key absent from `cases` must be ignored when summing.
    report1_data["binaries"]["socket_ip_tcp_test"]["durations"]["S.Extra"] = [999.0]
    report1_text = json.dumps(report1_data)
    (shard1 / "gvisor-report-1.json").write_text(report1_text)
    (shard2 / "gvisor-report-2.json").write_text(
        json.dumps(gvisor.report_data(["eventfd_test"], {"eventfd_test": run_ev}, 3.0))
    )
    # Mirror `save_report()` on scenario failure: identical copy under test-artifacts/
    # must be deduplicated cleanly rather than rejected as a duplicate binary.
    artifact_copy = (
        reports_root
        / "shard-1"
        / "test-artifacts"
        / "test_conformance"
        / "test_gvisor_socket_suite"
        / "gvisor-report.json"
    )
    artifact_copy.parent.mkdir(parents=True)
    artifact_copy.write_text(report1_text)

    xfail_path = tmp_path / "xfail.txt"
    xfail_path.write_text(
        "socket_ip_tcp_test:S.Hang timeout # splice ENOSYS #535\n"
        "eventfd_test:E.B flaky # timing #550\n"
    )
    xfail = gvisor.load_xfail(xfail_path)
    mini_baseline = {"socket_ip_tcp_test:S.Fast": "pass", "eventfd_test:E.A": "pass"}

    # Without allow_partial against full gvisor-native.txt: fails listing missing binaries.
    with pytest.raises(ValueError, match="missing baseline binaries:.*epoll_test"):
        gvisor.binary_durations([reports_root])
    with pytest.raises(ValueError, match="missing baseline binaries:"):
        gvisor.main(["durations", str(reports_root)])

    # With matching baseline (or allow_partial): raw sum without xfail, projected with xfail.
    assert gvisor.binary_durations([reports_root], baseline=mini_baseline) == {
        "eventfd_test": 2.9,
        "socket_ip_tcp_test": 122.6,
    }
    projected = gvisor.binary_durations([reports_root], xfail=xfail, baseline=mini_baseline)
    assert projected == {
        "eventfd_test": 2.9,
        "socket_ip_tcp_test": 17.3,
    }
    baseline_path = tmp_path / "native.txt"
    baseline_path.write_text(gvisor.format_native(mini_baseline))
    # CLI subcommand with --allow-partial emits valid Python dict matching projected durations.
    assert (
        gvisor.main(
            [
                "durations",
                str(reports_root),
                "--xfail",
                str(xfail_path),
                "--allow-partial",
                "--baseline",
                str(baseline_path),
            ]
        )
        == 0
    )
    assert ast.literal_eval(capsys.readouterr().out) == projected

    # Conflicting duplicate binary (different duration) must still be rejected.
    conflict = tmp_path / "gvisor-report-conflict.json"
    conflict.write_text(report1_text.replace("2.34", "9.99"))
    with pytest.raises(ValueError, match="conflicting duplicate binary socket_ip_tcp_test"):
        gvisor.binary_durations(
            [shard1 / "gvisor-report-1.json", conflict], baseline=mini_baseline, allow_partial=True
        )

    # Rejects binaries with runner errors, unrun cases, or durations missing cases.
    errored = tmp_path / "gvisor-report-err.json"
    errored.write_text(
        json.dumps(
            gvisor.report_data(
                ["eventfd_test"],
                {
                    "eventfd_test": gvisor.Run(
                        {"E.A": Outcome.PASS},
                        errors=("frame error",),
                        listed={"E.A"},
                        durations={"E.A": (1.0,)},
                    )
                },
                1.0,
            )
        )
    )
    with pytest.raises(ValueError, match="runner errors"):
        gvisor.binary_durations([errored], allow_partial=True)

    unrun = tmp_path / "gvisor-report-unrun.json"
    unrun.write_text(
        json.dumps(
            gvisor.report_data(
                ["eventfd_test"],
                {
                    "eventfd_test": gvisor.Run(
                        {"E.A": Outcome.PASS},
                        listed={"E.A", "E.B"},
                        durations={"E.A": (1.0,)},
                    )
                },
                1.0,
            )
        )
    )
    with pytest.raises(ValueError, match="unrun cases"):
        gvisor.binary_durations([unrun], allow_partial=True)

    missing_dur = tmp_path / "gvisor-report-missing-dur.json"
    missing_dur.write_text(
        json.dumps(
            gvisor.report_data(
                ["eventfd_test"],
                {
                    "eventfd_test": gvisor.Run(
                        {"E.A": Outcome.PASS, "E.B": Outcome.PASS},
                        listed={"E.A", "E.B"},
                        durations={"E.A": (1.0,)},
                    )
                },
                1.0,
            )
        )
    )
    with pytest.raises(ValueError, match="durations missing cases: E.B"):
        gvisor.binary_durations([missing_dur], allow_partial=True)

    # Rejects missing path, empty dir, bad schema, and missing durations.
    with pytest.raises(ValueError, match="does not exist"):
        gvisor.binary_durations([tmp_path / "missing"], allow_partial=True)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="no gvisor-report"):
        gvisor.binary_durations([empty], allow_partial=True)
    bad_schema = tmp_path / "gvisor-report-bad.json"
    bad_schema.write_text(json.dumps({"schema": 2, "binaries": {}}))
    with pytest.raises(ValueError, match="schema-3"):
        gvisor.binary_durations([bad_schema], allow_partial=True)
    no_dur = tmp_path / "gvisor-report-nodur.json"
    no_dur.write_text(
        json.dumps(
            {"schema": 3, "binaries": {"eventfd_test": {"cases": {"E.A": "pass"}, "durations": {}}}}
        )
    )
    with pytest.raises(ValueError, match="missing per-case durations"):
        gvisor.binary_durations([no_dur], allow_partial=True)


def test_native_timeout_requires_explicit_opt_in(tmp_path):
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    (tmp_path / "targets.txt").write_text("eventfd_test\n")
    (tmp_path / "not-built.txt").write_text("")
    report = gvisor.report_data(
        ["eventfd_test"],
        {"eventfd_test": gvisor.Run({"E.A": Outcome.TIMEOUT}, listed={"E.A"})},
        300,
        environment=NATIVE_ENV,
    )
    (tmp_path / "native-report.json").write_text(json.dumps(report))
    output = tmp_path / "baseline.txt"
    with pytest.raises(ValueError, match="cannot record timeout"):
        gvisor.main(["record", str(tmp_path), "--output", str(output)])
    assert not output.exists()
    output.write_text("# #582 custom header\n# musl note\n# timeout: eventfd_test:E.A\n")
    with pytest.raises(ValueError, match="allow_timeout"):
        gvisor.read_native(output)
    assert gvisor.main(["record", str(tmp_path), "--output", str(output), "--allow-timeout"]) == 0
    assert output.read_text().startswith("# #582 custom header\n# musl note\n")
    assert gvisor.read_native(output, allow_timeout=True) == {"eventfd_test:E.A": "timeout"}
    report["binaries"]["eventfd_test"]["cases"]["E.A"] = "pass"
    report["summary"]["not_run"] = 1
    (tmp_path / "native-report.json").write_text(json.dumps(report))
    with pytest.raises(ValueError, match="incomplete measurements"):
        gvisor.native_outcomes(tmp_path)
    report["summary"] = {}
    (tmp_path / "native-report.json").write_text(json.dumps(report))
    assert gvisor.native_outcomes(tmp_path) == {"eventfd_test:E.A": "pass"}


def test_native_listed_timeout_keeps_watchdog_without_retry(tmp_path, monkeypatch):
    calls = []

    def execute(argv, log, timeout_s, **kwargs):
        calls.append(timeout_s)
        if "--gtest_list_tests" in argv:
            return "E.\n  A\n", 0, False
        return "[==========] Running 1 test from 1 test suite.\n[ RUN      ] E.A\n", -9, True

    monkeypatch.setattr(gvisor, "_execute", execute)
    monkeypatch.setattr(gvisor, "_execute_case", execute)
    run = gvisor.run_binary(
        tmp_path,
        "eventfd_test",
        logs=tmp_path / "logs",
        mode="per-case",
        baseline={"eventfd_test:E.A": "timeout"},
    )
    assert calls == [gvisor.LISTING_TIMEOUT_S, 300]
    assert run.final_results == {"E.A": Outcome.TIMEOUT}
    assert not run.retries and not run.errors


def test_durations_partial_requires_baseline(tmp_path):
    report = gvisor.report_data(
        ["eventfd_test"],
        {
            "eventfd_test": gvisor.Run(
                {"E.A": Outcome.PASS}, listed={"E.A"}, durations={"E.A": [2.0]}
            )
        },
        2,
    )
    path = tmp_path / "gvisor-report.json"
    path.write_text(json.dumps(report))
    with pytest.raises((ValueError, FileNotFoundError)):
        gvisor.main(
            ["durations", str(path), "--allow-partial", "--baseline", str(tmp_path / "absent")]
        )
    with pytest.raises(ValueError, match="non-empty native reference"):
        gvisor.binary_durations([path], baseline={}, allow_partial=True)


@pytest.mark.parametrize("allow_timeout,expected_status", [(False, 2), (True, 1)])
def test_native_cli_timeout_policy_and_baseline(
    tmp_path, monkeypatch, allow_timeout, expected_status
):
    monkeypatch.setattr(gvisor.sys, "platform", "linux")
    monkeypatch.setattr(gvisor.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(gvisor, "host_identity", lambda: NATIVE_ENV)
    (tmp_path / "tests.txt").write_text("eventfd_test\n")
    (tmp_path / "build-report.json").write_text(json.dumps({"zig_version": "0.15.2"}))
    baseline = tmp_path / "native.txt"
    baseline.write_text("# timeout: eventfd_test:E.A\n")
    calls = []

    def run_binary(*args, **kwargs):
        calls.append(kwargs)
        return gvisor.Run({"E.A": Outcome.TIMEOUT}, listed={"E.A"})

    monkeypatch.setattr(gvisor, "run_binary", run_binary)
    args = ["native", "--root", str(tmp_path)]
    if allow_timeout:
        args += ["--allow-timeout", "--baseline", str(baseline)]
    assert gvisor.main(args) == expected_status
    assert calls[0]["timeout_s"] == 300
    assert calls[0]["baseline"] == ({"eventfd_test:E.A": "timeout"} if allow_timeout else {})
    if not allow_timeout:
        with pytest.raises(ValueError, match="allow_timeout"):
            gvisor.main([*args, "--baseline", str(baseline)])
        assert len(calls) == 1


@pytest.mark.parametrize("runner", ["native", "guest"])
@pytest.mark.parametrize("removed", [False, True])
@pytest.mark.parametrize("ending", ["exit 0", "exit 7", "kill -TERM $$"])
@pytest.mark.parametrize("verdict", [False, True, "failure"])
def test_runners_premature_exit_protocol(tmp_path, monkeypatch, runner, removed, ending, verdict):
    """Exercise native env/file handling, guest framing and shared classification."""
    monkeypatch.setenv("GVISOR_PLATFORM_SUPPORT", "bad")
    monkeypatch.setenv("TEST_PREMATURE_EXIT_FILE", str(tmp_path / "inherited"))
    binary = "fault_test" if verdict == "failure" else "eventfd_test"
    case = "FaultTest.InRange" if verdict == "failure" else "E.A"
    output = GOOD if verdict is True else GOOD.split("[       OK ]")[0]
    output = output.replace("E.A", case)
    if verdict == "failure":
        output += "fault.cc:59: Failure\nExpected: (rip) >= (begin), actual: 0 vs 4096\n"
    body = (
        LISTING
        + f'[ "$GVISOR_PLATFORM_SUPPORT" = "{gvisor.NATIVE_PLATFORM_SUPPORT}" ] || exit 8\n'
        + '[ -n "$TEST_PREMATURE_EXIT_FILE" ] || exit 9\n'
        + '[ ! -e "$TEST_PREMATURE_EXIT_FILE" ] || exit 10\n'
        + ': > "$TEST_PREMATURE_EXIT_FILE"\n'
        + "cat <<'EOF'\n"
        + output
        + "EOF\n"
        + ('rm "$TEST_PREMATURE_EXIT_FILE"\n' if removed else "")
        + ending
        + "\n"
    )
    if verdict == "failure":
        body = body.replace("E.", "FaultTest.").replace("  A", "  InRange")
    _fake(tmp_path, body)
    (tmp_path / "cmake/eventfd_test").rename(tmp_path / "cmake" / binary)
    logs = tmp_path / "logs"
    if runner == "native":
        run = gvisor.run_binary(tmp_path, binary, logs=logs, mode="batched")
    else:
        # Model the shell's exit/file frame, exercising GuestSession and the
        # guest runner together. The script integration test checks real env setup.
        class ScriptMachine:
            output = ""
            pos = 0

            def send_line(self, line):
                self.output += line + "\n"
                if line.startswith("linux "):
                    self.output += "\nGVISOR_READY\n"
                    return
                cmd, token, *_ = line.split()
                listing = "FaultTest.\n  InRange\n" if verdict == "failure" else "E.\n  A\n"
                text = listing if cmd == "LIST" else output
                code = (
                    0 if cmd == "LIST" or ending == "exit 0" else 7 if ending == "exit 7" else 143
                )
                marker = f"\nGVISOR_NORMAL_EXIT {token}\n" if removed else ""
                self.output += (
                    f"\nGVISOR_BEGIN {token}\n{text}{marker}\nGVISOR_END {token} {code} 0\n"
                )

            def expect(self, pattern, timeout):
                match = re.compile(pattern).search(self.output, self.pos)
                assert match, self.output
                self.pos = match.end()
                return match

        session = gvisor_guest.GuestSession(ScriptMachine()).start()
        run = gvisor_guest.run_guest_binary(session.execute, binary, logs=logs)
    expected = (
        Outcome.FAIL
        if verdict == "failure" and ending == "exit 0"
        else Outcome.PASS
        if verdict is True or (verdict is False and removed and ending == "exit 0")
        else Outcome.ERROR
    )
    assert run.results == {case: expected}
    assert bool(run.errors) == (verdict is True and ending != "exit 0")
    assert not (tmp_path / "inherited").exists()


@pytest.mark.parametrize("code", [0, 1, 139, -11])
def test_premature_exit_evidence_does_not_change_socket_verdicts(code):
    # SAMPLE includes PASS, FAIL and SKIP from socket/eventfd cases.
    assert gvisor.parse(SAMPLE, exit_code=code, normal_exit=True) == gvisor.parse(
        SAMPLE, exit_code=code
    )


def test_premature_exit_evidence_requires_run_and_cannot_override_timeout():
    assert not gvisor.parse("", exit_code=0, normal_exit=True).results
    run = gvisor.parse(GOOD.split("[       OK ]")[0], exit_code=0, timed_out=True, normal_exit=True)
    assert run.results == {"E.A": Outcome.TIMEOUT}


@pytest.mark.parametrize("code", [1, -11])
def test_premature_exit_evidence_cannot_override_nonzero_exit(code):
    run = gvisor.parse(GOOD.split("[       OK ]")[0], exit_code=code, normal_exit=True)
    assert run.results == {"E.A": Outcome.ERROR}


@pytest.mark.parametrize(
    "marker", ["fault.cc:59: Failure", "[  FAILED  ] E.A", "SetUpTestSuite or TearDownTestSuite"]
)
@pytest.mark.parametrize("normal_exit", [False, True])
def test_unfinished_case_retains_failure_markers(marker, normal_exit):
    run = gvisor.parse(GOOD.split("[       OK ]")[0] + marker, exit_code=0, normal_exit=normal_exit)
    assert run.results == {"E.A": Outcome.FAIL}


@pytest.mark.parametrize("normal_exit", [False, True])
@pytest.mark.parametrize("timed_out", [False, True])
def test_unfinished_failure_cannot_mask_crash_or_timeout(normal_exit, timed_out):
    run = gvisor.parse(
        GOOD.split("[       OK ]")[0] + "fault.cc:59: Failure\n",
        exit_code=-11,
        timed_out=timed_out,
        normal_exit=normal_exit,
    )
    outcome = Outcome.TIMEOUT if timed_out else Outcome.ERROR
    assert run.results == {"E.A": outcome}
    assert not run.errors
    for xfail in ({}, {"eventfd_test:E.A": gvisor.Xfail("known failure", 582)}):
        problems = gvisor.compare("eventfd_test", run, {"eventfd_test:E.A": "fail"}, xfail)
        assert any(f"got {outcome.value}" in problem for problem in problems)
        assert gvisor._needs_retry(outcome, xfail.get("eventfd_test:E.A"), "fail") == timed_out
        assert ("missing retry: eventfd_test:E.A" in problems) == timed_out
