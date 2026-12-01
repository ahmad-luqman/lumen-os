"""#582: offline mm/signal selection and native-reference plumbing."""

import hashlib
import importlib.util
import json
import os
import subprocess
import sys

import pytest
from lumen_harness import REPO_ROOT, gvisor, libctest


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
    root = gvisor.BUILD.with_name("gvisor-mm-tests")
    if not (root / "build-report.json").is_file():
        if os.environ.get("LUMEN_GVISOR_MM_REFERENCE"):
            pytest.fail("missing mm build-report.json")
        pytest.skip("build with GVISOR_TEST_SUITE=mm tools/build-gvisor-tests.sh")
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
    spec = importlib.util.spec_from_file_location(
        "mm_conformance", REPO_ROOT / "tests/scenarios/test_conformance.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    calls = []
    monkeypatch.setattr(module, "_run_gvisor_suite", lambda *args, **kwargs: calls.append(kwargs))
    module.test_gvisor_mm_suite(None, tmp_path, tmp_path, None, None)
    module.test_gvisor_socket_suite(None, tmp_path, tmp_path, None, None)
    mm, socket = calls
    assert mm["build"].name == "gvisor-mm-tests"
    assert mm["image"].name == "alpine-gvisor-mm.ext4"
    assert mm["native"].name == "gvisor-mm-native.txt"
    assert mm["expected_count"] == len(gvisor.MM_BINARIES)
    assert mm["xfail"] == {}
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

    spec = importlib.util.spec_from_file_location(
        "baseline_conformance", REPO_ROOT / "tests/scenarios/test_conformance.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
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
    spec = importlib.util.spec_from_file_location(
        "timeout_conformance", REPO_ROOT / "tests/scenarios/test_conformance.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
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
