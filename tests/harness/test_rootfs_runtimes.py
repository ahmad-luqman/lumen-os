"""M10 image/source checks. Default CI uses tiny APK fixtures, never a heavy build.

The feasibility job sets LUMEN_TEST_RUNTIME_IMAGE=1 to require the real closure
and compare two full builds with build/alpine-runtimes.ext4. No test fetches.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest
from lumen_harness import REPO_ROOT, rootfs
from test_rootfs_dev import _e2fsprogs, _mkrootfs_dev_tree, _openssl, al

LOCK = REPO_ROOT / "tools/alpine-runtimes.lock"


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sources = load_tool("runtime-sources")
measure = load_tool("runtime-measure")


def runtime_lock():
    if not LOCK.exists():
        pytest.skip("runtime lock absent: lead must resolve tools/alpine-runtimes.txt on host")
    return al.parse_lock(LOCK.read_text())


def test_runtime_lock_pins_every_package():
    lock = runtime_lock()
    names = {p.name for p in lock.packages}
    wanted = al.parse_wanted((REPO_ROOT / "tools/alpine-runtimes.txt").read_text())
    assert set(wanted) <= names
    assert {"go", "rust", "cargo", "nodejs", "npm", "g++", "musl-dev", "make"} <= names
    for package in lock.packages:
        path = REPO_ROOT / "build/deps/alpine-runtimes" / package.filename
        if path.exists() or os.environ.get("LUMEN_TEST_RUNTIME_IMAGE") == "1":
            assert path.is_file(), f"missing {path}; run make deps-runtimes"
            assert al.sha256_file(path) == package.sha256
            for script, sha in al.split_apk(path.read_bytes()).scripts:
                assert (package.name, script, sha) in al.HANDLED_SCRIPTS, (
                    f"unhandled install script: {package.name} {script} sha256 {sha}"
                )


def test_handled_scripts_name_only_locked_packages():
    """HANDLED_SCRIPTS is shared by the developer and runtime locks: an entry
    for a package neither lock holds is stale."""
    dev = al.parse_lock((REPO_ROOT / "tools/alpine-packages.lock").read_text())
    names = {p.name for p in dev.packages} | {p.name for p in runtime_lock().packages}
    assert {k[0] for k in al.HANDLED_SCRIPTS} <= names


def test_runtime_image_builds_the_same_twice(tmp_path):
    _, debugfs = _e2fsprogs()
    _openssl()
    real = os.environ.get("LUMEN_TEST_RUNTIME_IMAGE") == "1"
    if real:
        runtime_lock()
        repo = REPO_ROOT
    else:
        repo = _mkrootfs_dev_tree(tmp_path)
        (repo / "tools/alpine-packages.lock").rename(repo / "tools/alpine-runtimes.lock")
        (repo / "build/deps/alpine-packages").rename(repo / "build/deps/alpine-runtimes")
        for name in ("mkrootfs-runtimes.sh", "runtime-sources.py"):
            shutil.copy2(REPO_ROOT / "tools" / name, repo / "tools" / name)
        shutil.copytree(REPO_ROOT / "tools/runtimes", repo / "tools/runtimes")
    images = [tmp_path / "first.ext4", tmp_path / "second.ext4"]
    for image in images:
        proc = subprocess.run(
            ["bash", str(repo / "tools/mkrootfs-runtimes.sh"), str(image)],
            check=False,
            capture_output=True,
            text=True,
            env={**os.environ, "LUMEN_PYTHON": sys.executable},
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
    assert al.sha256_file(images[0]) == al.sha256_file(images[1])
    stats = rootfs.debugfs(images[0], "stats", tool=debugfs)
    assert "lumen-runtimes" in stats
    assert "4c756d65-6e2d-3130-8000-000000000001" in stats
    assert "v1.0.0.zip" in rootfs.debugfs_names(
        images[0], "/opt/m10/go-proxy/example.com/census/@v", tool=debugfs
    )
    if real:
        assert al.sha256_file(images[0]) == al.sha256_file(REPO_ROOT / "build/alpine-runtimes.ext4")
        for tool in ("go", "rustc", "cargo", "node", "npm", "g++"):
            assert tool in rootfs.debugfs_names(images[0], "/usr/bin", tool=debugfs)


def test_offline_sources_are_pinned(tmp_path):
    files = sources.artifacts()
    sources.verify(files, sources.SOURCES / "sources.lock")
    assert files == sources.artifacts()
    sources.stage(tmp_path / "m10")
    checksum = json.loads(files["rust/vendor/census-dep/.cargo-checksum.json"])
    assert checksum["files"]["src/lib.rs"] == sources.digest(
        files["rust/vendor/census-dep/src/lib.rs"]
    )
    for name in files:
        damaged = {**files, name: files[name] + b"corrupt"}
        with pytest.raises(ValueError, match="sha256 mismatch"):
            sources.verify(damaged, sources.SOURCES / "sources.lock")
    with pytest.raises(ValueError, match="sha256 mismatch"):
        sources.verify({}, sources.SOURCES / "sources.lock")


@pytest.mark.parametrize("status, returncode", [(0, 0), (7 << 8, 7), (9, -9)])
@pytest.mark.parametrize("child_rss, descendants_rss", [(65536, 131072), (131072, 65536)])
def test_runtime_kernel_measurement(monkeypatch, status, returncode, child_rss, descendants_rss):
    fixture = json.loads((REPO_ROOT / "tests/harness/fixtures/runtimes/usage.json").read_text())
    proc = SimpleNamespace(pid=123, returncode=None)

    def popen(command, **kwargs):
        assert command == ["sh", "/work/run.sh", "go"]
        assert kwargs["start_new_session"] is True
        return proc

    waits = iter([(0, 0, None), (123, status, SimpleNamespace(ru_maxrss=child_rss))])

    def wait4(pid, flags):
        assert pid == proc.pid
        assert flags == os.WNOHANG
        return next(waits)

    def getrusage(who):
        assert who == measure.resource.RUSAGE_CHILDREN
        assert proc.returncode == returncode
        return SimpleNamespace(ru_maxrss=descendants_rss)

    ticks = iter(fixture["monotonic_seconds"])
    samples = iter(fixture["vmpeak_samples_kib"])
    monkeypatch.setattr(measure.subprocess, "Popen", popen)
    monkeypatch.setattr(measure.os, "wait4", wait4)
    monkeypatch.setattr(measure.resource, "getrusage", getrusage)
    monkeypatch.setattr(measure.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(measure.time, "sleep", lambda _: None)
    monkeypatch.setattr(measure, "sample_group", lambda _: next(samples))
    result = measure.measure_workload(["sh", "/work/run.sh", "go"])
    assert result["wall_seconds"] == 75.25
    assert result["peak_rss_kib"] == 131072
    assert result["exit_status"] == result["workload_returncode"] == returncode
    assert result["peak_va_kib_sampled"] == 262144
    assert "waited-for descendants" in result["peak_rss_method"]
    assert "lower bound" in result["peak_va_method"]


def test_runtime_package_list_and_diagnostics():
    wanted = al.parse_wanted((REPO_ROOT / "tools/alpine-runtimes.txt").read_text())
    assert "time" not in wanted
    assert "python3" in wanted
    with pytest.raises(al.LockError, match="alpine-runtimes.txt names time, which the index lacks"):
        al.resolve(["time"], {}, {}, "alpine-runtimes.txt")
    with pytest.raises(al.LockError, match="alpine-runtimes.txt:2: python3 listed twice"):
        al.parse_wanted("python3\npython3", "alpine-runtimes.txt")


def test_runtime_fetch_uses_separate_lock_and_directory(tmp_path):
    from test_rootfs_dev import _fixture_lock

    packages = tmp_path / "apks"
    lock = tmp_path / "runtime.lock"
    lock.write_text(_fixture_lock(packages))
    proc = subprocess.run(
        ["bash", str(REPO_ROOT / "tools/fetch-alpine-packages.sh"), str(lock), str(packages)],
        capture_output=True,
        text=True,
        check=False,
        env={
            **os.environ,
            "LUMEN_PYTHON": sys.executable,
            "LUMEN_APK_MIRROR": "",
            "LUMEN_APK_CDN": "",
            "LUMEN_APK_FALLBACK": "",
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert "2 already there" in proc.stdout
    for pkg in al.parse_lock(lock.read_text()).packages:
        assert al.sha256_file(packages / pkg.filename) == pkg.sha256
