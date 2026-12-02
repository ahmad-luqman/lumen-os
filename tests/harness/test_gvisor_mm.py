"""#582: offline mm/signal selection and native-reference plumbing."""

import ast
import hashlib
import importlib.util
import json
import os
import subprocess
import sys

import pytest
from lumen_harness import REPO_ROOT, gvisor, gvisor_guest, libctest


def test_gvisor_mm_build_selects_complete_closures(tmp_path):
    # Run the build script's actual generator against a small BUILD fixture.
    # Socket targets stay present to detect accidental mixing of profiles.
    source = (REPO_ROOT / "tools/build-gvisor-tests.sh").read_text()
    generator = source.split("python3 - \"$OUT\" <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    util = tmp_path / "src/gvisor/test/util"
    linux = tmp_path / "src/gvisor/test/syscalls/linux"
    util.mkdir(parents=True)
    linux.mkdir(parents=True)
    (util / "BUILD").write_text('cc_library(name="helper", srcs=["helper.cc"], alwayslink=1)\n')
    rules = []
    for name in sorted(set(gvisor.MM_BINARIES) | {f"socket_generic_{i}_test" for i in range(34)}):
        rules.append(
            f'cc_binary(name="{name}", srcs=["{name[:-5]}.cc"], '
            'malloc="//test/util:errno_safe_allocator", deps=["//test/util:helper"])'
        )
    # An unsupported candidate must not silently enter the selected suite.
    rules.append('cc_binary(name="sigaltstack_test", srcs=["sigaltstack.cc"], data=[":helper"])')
    (linux / "BUILD").write_text("\n".join(rules))
    for suite, expected in (
        ("mm", set(gvisor.MM_BINARIES)),
        ("socket", {f"socket_generic_{i}_test" for i in range(34)}),
    ):
        result = subprocess.run(
            [sys.executable, "-c", generator, str(tmp_path)],
            env={
                **os.environ,
                "GVISOR_TEST_SUITE": suite,
                "PYTHONPATH": str(REPO_ROOT / "tools/harness"),
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert set((tmp_path / "targets.txt").read_text().splitlines()) == expected
        cmake = (tmp_path / "CMakeLists.txt").read_text()
        for name in expected:
            line = next(
                line for line in cmake.splitlines() if line.startswith(f"add_executable({name} ")
            )
            assert "$<TARGET_OBJECTS:obj_helper>" in line
            assert "$<TARGET_OBJECTS:obj_errno_safe_allocator>" in line
        assert "sigaltstack" not in cmake


def test_gvisor_mm_cross_build_is_complete_and_static():
    root = gvisor.MM_BUILD
    if not (root / "build-report.json").is_file():
        if os.environ.get("LUMEN_GVISOR_MM_REFERENCE"):
            pytest.fail("missing mm build-report.json")
        pytest.skip("build with make gvisor-mm-tests rootfs-gvisor-mm")
    assert set(gvisor.read_tests(root)) == set(gvisor.MM_BINARIES)
    assert set((root / "targets.txt").read_text().splitlines()) == set(gvisor.MM_BINARIES)
    assert (root / "not-built.txt").read_text() == ""
    report = json.loads((root / "build-report.json").read_text())
    assert report["zig_version"] == "0.15.2"
    assert set(report["binaries"]) == set(gvisor.MM_BINARIES)
    for name, metadata in report["binaries"].items():
        binary = root / "cmake" / name
        elf = libctest.read_elf(binary)
        assert elf.interp is None and not elf.dynamic and elf.stack_size == 0
        data = binary.read_bytes()
        assert metadata == {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        assert str(REPO_ROOT).encode() not in data


@pytest.mark.parametrize(
    "native_status,record_status,expected_status",
    [(0, 0, 0), (1, 0, 0), (1, 1, 1), (0, 1, 1), (2, 0, 2)],
)
def test_gvisor_mm_native_script_records_and_propagates_errors(
    tmp_path, native_status, record_status, expected_status
):
    calls = tmp_path / "calls"
    for name, body in {
        "uname": 'if [ "$1" = -s ]; then echo Linux; else echo x86_64; fi',
        "id": "echo 0",
        "python": f'echo "$*" >> "{calls}"\ncase "$*" in *" native "*) exit {native_status};; *" record "*) exit {record_status};; esac',
    }.items():
        script = tmp_path / name
        script.write_text("#!/bin/sh\n" + body + "\n")
        script.chmod(0o755)
    output = tmp_path / "reference.txt"
    result = subprocess.run(
        ["bash", str(REPO_ROOT / "tools/run-gvisor-mm-native.sh"), str(output)],
        env={
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "LUMEN_PYTHON": str(tmp_path / "python"),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected_status, result.stderr
    expected = [
        "-m lumen_harness.gvisor native --root build/gvisor-mm-tests --mode per-case --allow-timeout --baseline tests/conformance/gvisor-mm-native.txt"
    ]
    if native_status <= 1:
        expected.append(
            f"-m lumen_harness.gvisor record build/gvisor-mm-tests --output {output} --allow-timeout"
        )
    assert calls.read_text().splitlines() == expected


def test_gvisor_mm_scenario_uses_separate_reference_and_image(monkeypatch, tmp_path):
    module = _conformance_module()
    calls = []
    monkeypatch.setattr(module, "_run_gvisor_suite", lambda *args, **kwargs: calls.append(kwargs))
    module.test_gvisor_mm_suite(None, tmp_path, tmp_path, None, None)
    module.test_gvisor_socket_suite(None, tmp_path, tmp_path, None, None)
    mm, socket = calls
    assert mm["build"].name == "gvisor-mm-tests"
    assert mm["image"].name == "alpine-gvisor-mm.ext4"
    assert mm["native"].name == "gvisor-mm-native.txt"
    assert mm["expected_count"] == len(gvisor.MM_BINARIES)
    assert mm["xfail"] == gvisor.load_xfail(gvisor.MM_XFAIL_FILE)
    assert mm["xfail"]
    assert mm["report_env"] == "LUMEN_GVISOR_MM_REPORT"
    assert mm["report_name"] == "gvisor-mm-report.json"
    assert mm["build_command"] == "make gvisor-mm-tests rootfs-gvisor-mm"
    assert socket.get("report_env", "LUMEN_GVISOR_REPORT") == "LUMEN_GVISOR_REPORT"
    assert [mark.name for mark in module.test_gvisor_mm_suite.pytestmark] == ["heavy"]
    assert mm["allow_native_timeout"] is True
    assert socket.get("allow_native_timeout", False) is False
    assert socket["image"] == gvisor.IMAGE and socket["native"] == gvisor.NATIVE_FILE
    assert socket["expected_count"] == 34
    monkeypatch.undo()
    # No baseline: fail before copying the image or booting any guest.
    image = tmp_path / "alpine-gvisor-mm.ext4"
    image.touch()
    with pytest.raises(pytest.fail.Exception, match="re-record the native reference"):
        module._run_gvisor_suite(
            None,
            tmp_path,
            tmp_path,
            None,
            None,
            image=image,
            build=tmp_path,
            native=tmp_path / "gvisor-mm-native.txt",
            xfail={},
            expected_count=len(gvisor.MM_BINARIES),
        )


def test_mm_binary_names():
    assert set(gvisor.MM_BINARIES) == {
        "mmap_test",
        "mremap_test",
        "madvise_test",
        "memfd_test",
        "msync_test",
        "mlock_test",
        "munmap_test",
        "sigaction_test",
        "sigprocmask_test",
        "sigreturn_test",
        "sigtimedwait_test",
        "exceptions_test",
        "fault_test",
        "inotify_test",
        "rlimits_test",
        "splice_test",
        "sendfile_test",
    }


def test_gvisor_scenario_passes_baseline_to_guest_runner(monkeypatch, tmp_path):
    from types import SimpleNamespace

    module = _conformance_module()
    image = tmp_path / "image.ext4"
    image.touch()
    native = tmp_path / "native.txt"
    native.write_text("# timeout: mmap_test:M.A\n")
    monkeypatch.setattr(module, "copy_dev_rootfs", lambda *a, **k: image)
    monkeypatch.setattr(module, "debugfs", lambda *a, **k: "mmap_test\n")
    monkeypatch.setattr(module, "e2fsck_check", lambda *a: None)
    monkeypatch.setattr(module, "default_accel", lambda: "kvm")
    monkeypatch.setattr(
        module, "boot_with_virtio_rng", lambda *a, **k: SimpleNamespace(expect=lambda *a: None)
    )

    class StopAfterRouting(Exception):
        pass

    class Session:
        broken = None
        kernel_logs = ()
        execute = None

        def __init__(self, machine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    calls = []

    def execute(*args, **kwargs):
        calls.append(kwargs["baseline"])
        raise StopAfterRouting

    monkeypatch.setattr(module.gvisor_guest, "GuestSession", Session)
    monkeypatch.setattr(module.gvisor_guest, "run_guest_binary", execute)
    with pytest.raises(StopAfterRouting):
        module._run_gvisor_suite(
            None,
            tmp_path,
            tmp_path,
            None,
            None,
            image=image,
            build=tmp_path,
            native=native,
            xfail={},
            expected_count=1,
            allow_native_timeout=True,
        )
    assert calls == [{"mmap_test:M.A": "timeout"}]


def test_gvisor_scenario_rejects_native_timeout_by_default(monkeypatch, tmp_path):
    module = _conformance_module()
    image = tmp_path / "image.ext4"
    image.touch()
    native = tmp_path / "native.txt"
    native.write_text("# timeout: eventfd_test:E.A\n")

    def unexpected_boot(*args, **kwargs):
        pytest.fail("must reject native timeouts before booting")

    monkeypatch.setattr(module, "boot_with_virtio_rng", unexpected_boot)
    with pytest.raises(ValueError, match="allow_timeout"):
        module._run_gvisor_suite(
            None,
            tmp_path,
            tmp_path,
            None,
            None,
            image=image,
            build=tmp_path,
            native=native,
            xfail={},
            expected_count=1,
        )


def _conformance_module():
    spec = importlib.util.spec_from_file_location(
        "d5_conformance", REPO_ROOT / "tests/scenarios/test_conformance.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_mm_xfails_are_strict_native_passes():
    """Xfails require FAIL; a native-timeout case accepts any Lumen verdict."""
    baseline = gvisor.read_native(gvisor.MM_NATIVE_FILE, allow_timeout=True)
    xfail = gvisor.load_xfail(gvisor.MM_XFAIL_FILE)
    assert {case for case, verdict in baseline.items() if verdict == "timeout"} == {
        "sigtimedwait_test:SigtimedwaitTest.NullTimeoutReturnsEINTR"
    }
    gvisor.check_xfail_binary_names(gvisor.MM_BINARIES, xfail)
    assert all(baseline[case] == "pass" and entry.kind == "fail" for case, entry in xfail.items())
    assert not any(case.startswith("exceptions_test:") for case in xfail)
    assert "sigtimedwait_test:SigtimedwaitTest.NullTimeoutReturnsEINTR" not in xfail
    for full_case, entry in xfail.items():
        binary, case = full_case.split(":", 1)
        for outcome in gvisor.Outcome:
            run = gvisor.Run({case: outcome}, (), frozenset({case}))
            problems = gvisor.compare(binary, run, {full_case: "pass"}, {full_case: entry})
            assert bool(problems) == (outcome != gvisor.Outcome.FAIL), (full_case, outcome)


@pytest.mark.parametrize("error", ["0x4", "0x6"])
def test_sigbus_logs_require_exact_case_and_message(error):
    module = _conformance_module()
    line = (
        "[    1.000000] WARN  user: pid 42: killed by signal 7: "
        f"file-backed page fault error={error} rip=0x401000 cr2=0x70000000"
    )
    baseline = gvisor.read_native(gvisor.MM_NATIVE_FILE, allow_timeout=True)
    for case in module._GVISOR_SIGBUS_CASES:
        assert baseline[case] == "pass"
        assert module._unexpected_gvisor_logs([line], "kvm", {0: case}) == []
        for bad in (
            line.replace("signal 7", "signal 11"),
            line.replace("WARN ", "ERROR"),
            *(
                line.replace(f"error={error}", f"error={bad}")
                for bad in ("0x0", "0x5", "0x7", "0x14")
            ),
            line + " extra",
            line.replace("file-backed page fault", "anonymous page fault"),
        ):
            assert module._unexpected_gvisor_logs([bad], "kvm", {0: case}) == [bad]
    for case in (
        "mmap_test:MMapFileTest.ReadSharedTruncatePartialPage",
        "mmap_test:ReadWriteSharedPrivate/MMapFileParamTest.SigBusDeath/6",
        "socket_test:MMapDeathTest.TruncateAfterCOWBreak",
    ):
        assert module._unexpected_gvisor_logs([line], "kvm", {0: case}) == [line]
    assert module._unexpected_gvisor_logs([line], "kvm") == [line]
    case = "mremap_test:MremapDeathTest.SharedAnon"
    # Identical text outside the case must not inherit the allowance.
    assert module._unexpected_gvisor_logs([line, line], "kvm", {0: case}) == [line]


def test_gvisor_executor_attributes_only_case_logs(tmp_path):
    module = _conformance_module()

    class Session:
        def __init__(self):
            self.kernel_logs = ["startup"]

        def execute(self, cmd, binary, arg, log, timeout_s):
            self.kernel_logs.append(f"{cmd} log")
            if arg == "broken":
                raise gvisor_guest.GuestRunnerError("isolation failure")
            return "output", 0, False

    session = Session()
    contexts = {}
    execute = module._gvisor_executor(session, contexts)
    assert execute("LIST", "mmap_test", "", tmp_path, 10) == ("output", 0, False)
    case = "MMapDeathTest.TruncateAfterCOWBreak"
    for _ in range(2):  # A retry receives its own log positions.
        execute("CASE", "mmap_test", case, tmp_path, 10)
    with pytest.raises(gvisor_guest.GuestRunnerError):
        execute("CASE", "mmap_test", "broken", tmp_path, 10)
    session.kernel_logs.append("shutdown")
    assert contexts == {
        2: f"mmap_test:{case}",
        3: f"mmap_test:{case}",
        4: "mmap_test:broken",
    }


def test_mm_heavy_workflow_builds_and_keeps_separate_evidence():
    workflow = (REPO_ROOT / ".github/workflows/heavy.yml").read_text()
    assert "run: make gvisor-mm-tests rootfs-gvisor-mm" in workflow
    assert '"tests/conformance/gvisor-mm-xfail.txt",' in workflow
    assert '"tests/conformance/gvisor-mm-native.txt",' in workflow
    assert "LUMEN_GVISOR_MM_REPORT: build/test-results/gvisor-mm-report-" in workflow
    assert "for report in gvisor-report gvisor-mm-report; do" in workflow
    assert 'test -s "build/test-results/${report}-${{ matrix.shard }}.json"' in workflow
    assert "${report} shard ${{ matrix.shard }} missing" in workflow
    upload = workflow.split("- name: Upload heavy results and failure artifacts", 1)[1]
    assert "build/test-results/gvisor-mm-report-${{ matrix.shard }}.json" in upload
    assert "build/test-results/gvisor-report-${{ matrix.shard }}.json" in upload
    shards = [
        gvisor_guest.resolve_selection(gvisor.MM_BINARIES, {"LUMEN_GVISOR_SHARD": f"{i}/4"})
        for i in range(1, 5)
    ]
    assert sorted(b for shard in shards for b in shard.binaries) == sorted(gvisor.MM_BINARIES)
    assert all(not shard.is_subset and shard.junit_shard for shard in shards)


_SIGBUS_LINE = (
    "[    1.000000] WARN  user: pid 42: killed by signal 7: "
    "file-backed page fault error=0x6 rip=0x401000 cr2=0x70000000"
)
_PARAM_CASE = "ReadWriteSharedPrivate/MMapFileParamTest.SigBusDeath/3"


def test_parameterized_sigbus_through_executor(tmp_path):
    module = _conformance_module()

    class Session:
        def __init__(self):
            self.kernel_logs = []

        def execute(self, *args):
            self.kernel_logs.append(_SIGBUS_LINE)
            return "output", 0, False

    session = Session()
    log_cases = {}
    module._gvisor_executor(session, log_cases)("CASE", "mmap_test", _PARAM_CASE, tmp_path, 10)
    assert log_cases == {0: f"mmap_test:{_PARAM_CASE}"}
    assert module._unexpected_gvisor_logs(session.kernel_logs, "kvm", log_cases) == []


@pytest.mark.parametrize("mode", ["unlisted", "missing", "allowed", "shutdown"])
def test_gvisor_suite_fake_machine_gates_logs_and_missing_binary(monkeypatch, tmp_path, mode):
    import re

    module = _conformance_module()
    case = "MMapFileTest.ReadSharedTruncatePartialPage" if mode == "unlisted" else _PARAM_CASE
    suite, name = case.split(".")
    image = tmp_path / "image.ext4"
    image.touch()
    native = tmp_path / "native.txt"
    native.write_text(f"mmap_test:{case}\n")
    for key in ("LUMEN_GVISOR_SHARD", "LUMEN_GVISOR_BINARIES", "LUMEN_GVISOR_MM_REPORT"):
        monkeypatch.delenv(key, raising=False)

    class Machine:
        output = ""
        cursor = 0

        def send_line(self, line):
            self.output += line + "\n"
            if line.startswith("linux "):
                self.output += "GVISOR_READY\n"
            elif line.startswith(("LIST ", "CASE ")):
                cmd, token, *_ = line.split()
                if cmd == "LIST":
                    body = f"{suite}.\n  {name}\n"
                    if mode == "missing":
                        body = "/gvisor/mmap_test: not found\n"
                    code = 127 if mode == "missing" else 0
                else:
                    self.output += _SIGBUS_LINE + "\n"
                    body = (
                        "[==========] Running 1 test from 1 test suite.\n"
                        f"[ RUN      ] {case}\n[       OK ] {case} (0 ms)\n"
                        "[==========] 1 test from 1 test suite ran. (0 ms total)\n"
                        "[  PASSED  ] 1 test.\n"
                    )
                    code = 0
                self.output += f"GVISOR_BEGIN {token}\n{body}\nGVISOR_END {token} {code} 0\n"
            elif line == "QUIT":
                if mode == "shutdown":
                    self.output += _SIGBUS_LINE + "\n"
                self.output += "GVISOR_BYE\nlinux: /bin/busybox exit=0 leaked_frames=0\nlumen> "

        def expect(self, pattern, timeout=30):
            # The boot prompt precedes the session protocol in this fake.
            if not self.output:
                return None
            match = re.compile(pattern).search(self.output, self.cursor)
            assert match, (pattern, self.output[self.cursor :])
            self.cursor = match.end()
            return match

        def wait_exit(self, timeout):
            return module.EXIT_SUCCESS

    machine = Machine()
    monkeypatch.setattr(module, "boot_with_virtio_rng", lambda *a, **k: machine)
    monkeypatch.setattr(module, "copy_dev_rootfs", lambda *a, **k: image)
    monkeypatch.setattr(module, "debugfs", lambda *a, **k: "mmap_test\n")
    monkeypatch.setattr(module, "e2fsck_check", lambda *a: None)
    monkeypatch.setattr(module, "default_accel", lambda: "kvm")
    monkeypatch.setattr(module, "run", lambda *a: "sync: ok\n")

    def run_suite():
        module._run_gvisor_suite(
            None,
            tmp_path,
            tmp_path,
            None,
            None,
            image=image,
            build=tmp_path,
            native=native,
            xfail={},
            expected_count=1,
            report_name="gvisor-mm-report.json",
            report_env="LUMEN_GVISOR_MM_REPORT",
        )

    if mode == "allowed":
        run_suite()
    else:
        with pytest.raises(
            AssertionError, match="unexpected kernel log" if mode != "missing" else "list"
        ):
            run_suite()
    report = json.loads((tmp_path / "gvisor-mm-report.json").read_text())
    assert not (tmp_path / "gvisor-report.json").exists()
    assert report["environment"]["unexpected_kernel_logs"] == (
        [_SIGBUS_LINE] if mode in ("unlisted", "shutdown") else []
    )


def test_mm_durations_select_reference_and_find_distinct_artifacts(tmp_path, capsys):
    reports = {
        "gvisor-report.json": {
            "eventfd_test": gvisor.Run(
                {"E.A": gvisor.Outcome.PASS}, listed={"E.A"}, durations={"E.A": [100]}
            )
        },
        "gvisor-mm-report-1.json": {
            "mmap_test": gvisor.Run(
                {_PARAM_CASE: gvisor.Outcome.PASS},
                listed={_PARAM_CASE},
                durations={_PARAM_CASE: [2]},
            )
        },
    }
    for name, runs in reports.items():
        (tmp_path / name).write_text(json.dumps(gvisor.report_data(runs, runs, 0)))
    baseline = {f"mmap_test:{_PARAM_CASE}": "pass"}
    assert gvisor.binary_durations([tmp_path], baseline=baseline) == {"mmap_test": 2.0}
    assert gvisor.binary_durations([tmp_path], baseline={"eventfd_test:E.A": "pass"}) == {
        "eventfd_test": 100.0
    }
    assert gvisor.main(["durations", str(tmp_path), "--suite", "mm", "--allow-partial"]) == 0
    assert ast.literal_eval(capsys.readouterr().out) == {"mmap_test": 2.0}
