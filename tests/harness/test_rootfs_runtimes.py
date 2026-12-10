"""M10 image/source checks. Default CI uses tiny APK fixtures, never a heavy build.

The feasibility job sets LUMEN_TEST_RUNTIME_IMAGE=1 to require the real closure
and compare three full builds with build/alpine-runtimes.ext4. No test fetches.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest
from lumen_harness import REPO_ROOT, rootfs
from test_rootfs_dev import _e2fsprogs, _mkrootfs_dev, _mkrootfs_dev_tree, _openssl, al, load_tool

LOCK = REPO_ROOT / "tools/alpine-runtimes.lock"


sources = load_tool("runtime-sources")
measure = load_tool("runtime-measure")


def runtime_lock():
    if not LOCK.exists():
        pytest.skip("runtime lock absent: lead must resolve tools/alpine-runtimes.txt on host")
    return al.parse_lock(LOCK.read_text())


def gui_package_names():
    return {
        p.name
        for name in ("alpine-gui.lock", "alpine-gui-apps.lock")
        for p in al.parse_lock((REPO_ROOT / "tools" / name).read_text()).packages
    }


def test_runtime_lock_pins_every_package():
    lock = runtime_lock()
    names = {p.name for p in lock.packages}
    wanted = al.parse_wanted((REPO_ROOT / "tools/alpine-runtimes.txt").read_text())
    assert set(wanted) <= names
    assert {"go", "rust", "cargo", "nodejs", "npm", "g++", "musl-dev", "make"} <= names
    assert len(names) == len(lock.packages)
    for package in lock.packages:
        assert re.fullmatch(r"[0-9a-f]{64}", package.sha256)
        assert package.repo in al.DEFAULT_REPOS
    text = LOCK.read_text()
    assert text.startswith(
        "# tools/alpine-runtimes.lock: written by tools/alpine-lock.py; do not edit.\n"
    )
    assert "the closure of tools/alpine-runtimes.txt less the" in text
    assert al.format_lock(lock) == text
    dev = al.parse_lock((REPO_ROOT / "tools/alpine-packages.lock").read_text())
    other_names = {p.name for p in dev.packages} | gui_package_names()
    runtime_only_scripts = {k[0] for k in al.HANDLED_SCRIPTS} - other_names
    assert runtime_only_scripts <= names


def test_runtime_apks_match_the_lock():
    lock = runtime_lock()
    apk_dir = REPO_ROOT / "build/deps/alpine-runtimes"
    ready = all((apk_dir / p.filename).is_file() for p in lock.packages)
    if not ready:
        if os.environ.get("LUMEN_TEST_RUNTIME_IMAGE") == "1":
            pytest.fail("runtime APK closure missing; run make deps-runtimes")
        pytest.skip("runtime APK closure missing; run make deps-runtimes")
    from test_rootfs_dev import assert_lock_scripts

    assert_lock_scripts(lock, apk_dir, "alpine-packages")


def test_handled_scripts_name_only_locked_packages():
    """HANDLED_SCRIPTS is shared by the developer, runtime, GUI and GUI apps locks:
    an entry absent from all four locks is stale."""
    dev = al.parse_lock((REPO_ROOT / "tools/alpine-packages.lock").read_text())
    names = (
        {p.name for p in dev.packages}
        | {p.name for p in runtime_lock().packages}
        | gui_package_names()
    )
    assert {k[0] for k in al.HANDLED_SCRIPTS} <= names


def test_runtime_image_builds_the_same_twice(tmp_path):
    _, debugfs = _e2fsprogs()
    _openssl()
    real = os.environ.get("LUMEN_TEST_RUNTIME_IMAGE") == "1"
    if real:
        runtime_lock()
        repo = REPO_ROOT
    else:
        repo = _mkrootfs_dev_tree(
            tmp_path,
            script="mkrootfs-runtimes.sh",
            lock="alpine-runtimes.lock",
            apk_dir="alpine-runtimes",
        )
        shutil.copy2(REPO_ROOT / "tools/runtime-sources.py", repo / "tools/runtime-sources.py")
        shutil.copytree(REPO_ROOT / "tools/runtimes", repo / "tools/runtimes")
    images = [tmp_path / name for name in ("first.ext4", "second.ext4", "umask.ext4")]
    for image, mask in zip(images, (-1, -1, 0o077), strict=True):
        proc = _mkrootfs_dev(repo, image, tmp_path, umask=mask, script="mkrootfs-runtimes.sh")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        sizes = re.search(r"content (\d+) MiB .*image (\d+) MiB", proc.stdout)
        assert sizes and int(sizes[2]) >= int(sizes[1]) + 512
    assert al.sha256_file(images[0]) == al.sha256_file(images[2])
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

    ticks = iter(
        [
            fixture["monotonic_seconds"][0],
            fixture["monotonic_seconds"][0],
            fixture["monotonic_seconds"][1],
        ]
    )
    samples = iter(fixture["vmpeak_samples_kib"])
    monkeypatch.setattr(measure.subprocess, "Popen", popen)
    monkeypatch.setattr(measure.os, "wait4", wait4)
    monkeypatch.setattr(measure.resource, "getrusage", getrusage)
    monkeypatch.setattr(measure.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(measure.time, "sleep", lambda _: None)
    monkeypatch.setattr(measure, "sample_group", lambda _: (next(samples), 1))
    result = measure.measure_workload(["sh", "/work/run.sh", "go"])
    assert result["wall_seconds"] == 75.25
    assert result["peak_rss_kib"] == 131072
    assert result["exit_status"] == returncode
    assert result["failed_va_samples"] == 2
    assert not result["timed_out"]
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


def test_npm_gzip_uses_stored_blocks(monkeypatch):
    gzip_file = sources.gzip.GzipFile
    levels = []

    def capture(**kwargs):
        levels.append(kwargs["compresslevel"])
        return gzip_file(**kwargs)

    monkeypatch.setattr(sources.gzip, "GzipFile", capture)
    data = sources.artifacts()["node/local/census-local-1.0.0.tgz"]
    assert levels == [0]
    assert data[:10] == bytes.fromhex("1f8b08000000000000ff")
    assert data[10] & 6 == 0  # First DEFLATE block is stored, not compressed.


def test_stage_verifies_before_creating_destination(tmp_path):
    source = tmp_path / "sources"
    shutil.copytree(sources.SOURCES, source)
    (source / "go/main.go").write_text("tampered")
    destination = tmp_path / "destination"
    with pytest.raises(ValueError, match="sha256 mismatch.*go/main.go"):
        sources.stage(destination, source)
    assert not destination.exists()


def test_stage_refuses_existing_destination(tmp_path):
    with pytest.raises(ValueError, match="destination already exists"):
        sources.stage(tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "name", [".DS_Store", "rust/target/junk", "node/node_modules/junk", "go/main"]
)
def test_sources_refuse_unknown_files(tmp_path, name):
    source = tmp_path / "sources"
    shutil.copytree(sources.SOURCES, source)
    path = source / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("junk")
    with pytest.raises(ValueError, match=re.escape(name) + ".*remove these files"):
        sources.artifacts(source)


@pytest.mark.parametrize("name", ["alpine-packages", "alpine-runtimes"])
def test_committed_lock_header_round_trip(name):
    text = (REPO_ROOT / "tools" / f"{name}.lock").read_text()
    assert al.format_lock(al.parse_lock(text)) == text
    assert text.startswith(f"# tools/{name}.lock: written by tools/alpine-lock.py; do not edit.\n")
    assert f"the closure of tools/{name}.txt less the" in text


def test_runtime_stage_missing_package_names_runtime_target(tmp_path):
    mini = tmp_path / "mini"
    mini.mkdir()
    lock = runtime_lock()
    (mini / ".version").write_text(lock.minirootfs)
    lock_path = tmp_path / "alpine-runtimes.lock"
    lock_path.write_text(LOCK.read_text())
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools/alpine-lock.py"),
            "stage",
            "--lock",
            str(lock_path),
            "--apk-dir",
            str(tmp_path),
            "--minirootfs",
            str(mini),
            str(tmp_path / "stage"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1 and "make deps-runtimes" in proc.stderr


def test_runtime_timeout_kills_group_and_records_failure(monkeypatch):
    proc = SimpleNamespace(pid=123, returncode=None)
    monkeypatch.setattr(measure.subprocess, "Popen", lambda *a, **kw: proc)
    waits = iter([(0, 0, None), (123, 9, SimpleNamespace(ru_maxrss=1))])
    monkeypatch.setattr(measure.os, "wait4", lambda *a: next(waits))
    kills = []
    monkeypatch.setattr(measure.os, "killpg", lambda *a: kills.append(a))
    monkeypatch.setattr(measure, "sample_group", lambda _: (10, 2))
    monkeypatch.setattr(measure.resource, "getrusage", lambda _: SimpleNamespace(ru_maxrss=1))
    ticks = iter([0, 1201, 1202])
    monkeypatch.setattr(measure.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(measure.time, "sleep", lambda _: None)
    result = measure.measure_workload(["sleep", "9999"])
    assert kills == [(123, measure.signal.SIGKILL)]
    assert result["timed_out"] and result["exit_status"] == -9
    assert result["failed_va_samples"] == 4


@pytest.mark.parametrize("docker_status", [0, 7, -15])
@pytest.mark.parametrize("stale_input", ["image", "mini", "apks"])
def test_feasibility_setup_failures_keep_rows_and_logs(tmp_path, docker_status, stale_input):
    repo = _mkrootfs_dev_tree(
        tmp_path,
        script="mkrootfs-runtimes.sh",
        lock="alpine-runtimes.lock",
        apk_dir="alpine-runtimes",
    )
    for name in ("runtime-feasibility.sh", "runtime-sources.py", "runtime-measure.py"):
        shutil.copy2(REPO_ROOT / "tools" / name, repo / "tools" / name)
    shutil.copytree(sources.SOURCES, repo / "tools/runtimes")
    image = repo / "build/alpine-runtimes.ext4"
    image.touch()
    stamp = repo / "build/deps/alpine-runtimes/.lock"
    stamp.write_text("fixture")
    newest = max(p.stat().st_mtime for p in (repo / "tools").rglob("*") if p.is_file()) + 1
    os.utime(image, (newest, newest))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(
        f'#!/bin/sh\n[ "$1" != pull ] || exit 0\necho "setup failed"\nexit {docker_status}\n'
    )
    if docker_status == -15:
        docker.write_text('#!/bin/sh\nkill -TERM "$PPID"\nexit 0\n')
    else:
        docker.write_text(
            docker.read_text().replace(
                'echo "setup failed"',
                'echo "setup failed"; for arg; do last=$arg; done; echo "timeout=$last"',
            )
        )
    docker.chmod(0o755)
    out = repo / "build/runtime-feasibility"
    out.mkdir()
    (out / "stale.json").write_text("stale")
    proc = subprocess.run(
        ["bash", str(repo / "tools/runtime-feasibility.sh")],
        check=False,
        env={
            **os.environ,
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
            "LUMEN_PYTHON": sys.executable,
            **({"LUMEN_RUNTIME_TIMEOUT_SECONDS": "17"} if docker_status == 7 else {}),
        },
        capture_output=True,
        text=True,
    )
    if docker_status == -15:
        assert proc.returncode == -15, proc.stdout + proc.stderr
        rows = [json.loads(path.read_text()) for path in out.glob("*.json")]
        assert len(rows) == 8
        assert all(row["stage"] == "not_run" and row["exit_status"] is None for row in rows)
        return
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert not (out / "stale.json").exists()
    for workload in ("go", "rust", "node", "cpp"):
        for ram in (2, 4):
            assert json.loads((out / f"{workload}-{ram}g.json").read_text()) == {
                "workload": workload,
                "ram_gib": ram,
                "stage": "setup",
                "exit_status": docker_status or 1,
            }
            log = (out / f"{workload}-{ram}g.log").read_text()
            assert "setup failed" in log
            assert f"timeout={17 if docker_status == 7 else 300}" in log
    if stale_input == "image":
        os.utime(image, (0, 0))
    else:
        path = stamp if stale_input == "apks" else repo / "build/deps/alpine-minirootfs/.version"
        os.utime(path, (newest + 1, newest + 1))
    proc = subprocess.run(
        ["bash", str(repo / "tools/runtime-feasibility.sh")],
        check=False,
        env={
            **os.environ,
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
            "LUMEN_PYTHON": sys.executable,
            **({"LUMEN_RUNTIME_TIMEOUT_SECONDS": "17"} if docker_status == 7 else {}),
        },
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0 and "image missing or stale" in proc.stderr
    assert not list(out.glob("*.json"))


def test_script_equality_is_per_locked_version(tmp_path, monkeypatch):
    import test_rootfs_dev as dev

    monkeypatch.setattr(dev, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(dev, "BUILD_DIR", tmp_path / "build")
    (tmp_path / "tools").mkdir()
    locks = []
    handled = {}
    for name, version in (("alpine-packages", "1-r0"), ("alpine-runtimes", "2-r0")):
        data = dev._apk([], scripts={".post-install": version.encode()})
        package = al.Locked("shared", version, "main", sources.digest(data))
        directory = tmp_path / "build/deps" / name
        directory.mkdir(parents=True)
        (directory / package.filename).write_bytes(data)
        text = f"# minirootfs 3.21.10\nshared {version} main {package.sha256}\n"
        (tmp_path / "tools" / f"{name}.lock").write_text(text)
        locks.append((al.parse_lock(text), directory))
        handled.update({("shared", *script): "fixture" for script in al.split_apk(data).scripts})
    monkeypatch.setattr(al, "HANDLED_SCRIPTS", handled)
    dev.assert_lock_scripts(*locks[0], "alpine-runtimes")
    dev.assert_lock_scripts(*locks[1], "alpine-packages")
    handled[("shared", ".post-upgrade", "0" * 64)] = "stale"
    for lock, directory in locks:
        with pytest.raises(AssertionError):
            dev.assert_lock_scripts(
                lock,
                directory,
                "alpine-runtimes" if directory.name == "alpine-packages" else "alpine-packages",
            )


def test_vmpeak_sampling_reports_read_failures(tmp_path, monkeypatch):
    from pathlib import Path

    paths = []
    for pid, text in ((1, "VmPeak:\t42 kB\n"), (2, "missing VmPeak"), (3, "gone")):
        path = tmp_path / str(pid) / "status"
        path.parent.mkdir()
        path.write_text(text)
        paths.append(path)
    paths[-1].unlink()
    monkeypatch.setattr(Path, "glob", lambda *args: iter(paths))
    monkeypatch.setattr(measure.os, "getpgid", lambda _: 123)
    assert measure.sample_group(123) == (42, 2)


def test_make_uses_locked_source_list():
    text = (REPO_ROOT / "Makefile").read_text()
    assert "$(shell python3 tools/runtime-sources.py files)" in text
    assert "find tools/runtimes" not in text
    assert set(sources.source_names()) == set(sources.pins(sources.artifacts())) - sources.GENERATED


def test_runtime_fetch_default_directory_preserves_dev(tmp_path):
    from test_rootfs_dev import _fixture_lock

    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("fetch-alpine-packages.sh", "alpine-lock.py"):
        shutil.copy2(REPO_ROOT / "tools" / name, tools / name)
    packages = tmp_path / "build/deps/alpine-runtimes"
    (tools / "alpine-runtimes.lock").write_text(_fixture_lock(packages))
    dev = tmp_path / "build/deps/alpine-packages"
    dev.mkdir()
    (dev / "dev-only.apk").write_bytes(b"preserve dev")
    (dev / "hello-1.0-r0.apk").write_bytes(b"different bytes")
    before = {p.name: p.read_bytes() for p in dev.iterdir()}
    (packages / "stale.apk").write_bytes(b"remove runtime stale")
    proc = subprocess.run(
        ["bash", "tools/fetch-alpine-packages.sh", "tools/alpine-runtimes.lock"],
        cwd=tmp_path,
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
    assert "2 already there, 1 stale removed" in proc.stdout
    assert before == {p.name: p.read_bytes() for p in dev.iterdir()}


def test_sources_lock_adds_new_file_and_excludes_outputs(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "runtime-sources.py"
    shutil.copy2(REPO_ROOT / "tools/runtime-sources.py", script)
    source = tools / "runtimes"
    shutil.copytree(sources.SOURCES, source)
    (source / "go/new.go").write_text("package main\n")
    excluded = [
        "rust/target/junk",
        "node/node_modules/junk",
        "home/junk",
        "go-cache/junk",
        "go-build/junk",
        ".DS_Store",
        "go/main",
        "cpp/main",
        "cpp/libsum.so",
        "other-binary",
    ]
    for name in excluded:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\x7fELFcompiled")
    for command in ("check", "files", "stage"):
        proc = subprocess.run(
            [sys.executable, str(script), command, str(tmp_path / "dest")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "remove these files/build outputs" in proc.stderr
        assert "python3 tools/runtime-sources.py lock" in proc.stderr
    subprocess.run([sys.executable, str(script), "lock"], check=True)
    pins = json.loads((source / "sources.lock").read_text())
    assert pins["go/new.go"] == sources.digest(b"package main\n")
    assert not set(excluded).intersection(pins)
    for name in excluded:
        (source / name).unlink()
    subprocess.run([sys.executable, str(script), "check"], check=True)


def test_runtime_lock_cli_header_names(tmp_path):
    from test_rootfs_dev import FIXTURE_APKS, _lock_tree, _stanza

    stanzas = "\n".join(_stanza(stem, data) for stem, data in sorted(FIXTURE_APKS.items()))
    args, old_lock, _ = _lock_tree(tmp_path, stanzas)
    lock = tmp_path / "alpine-runtimes.lock"
    packages = tmp_path / "alpine-runtimes.txt"
    (tmp_path / "packages.txt").rename(packages)
    args[args.index(str(old_lock))] = str(lock)
    args[args.index(str(tmp_path / "packages.txt"))] = str(packages)
    subprocess.run([sys.executable, str(REPO_ROOT / "tools/alpine-lock.py"), *args], check=True)
    text = lock.read_text()
    assert text.startswith("# tools/alpine-runtimes.lock: written by tools/alpine-lock.py;")
    assert "the closure of tools/alpine-runtimes.txt less the" in text


def test_make_reports_source_list_failure(tmp_path):
    shutil.copy2(REPO_ROOT / "Makefile", tmp_path / "Makefile")
    proc = subprocess.run(
        ["make", "-n", "rootfs-runtimes"], cwd=tmp_path, capture_output=True, text=True, check=False
    )
    assert proc.returncode != 0
    assert "Runtime source list failed" in proc.stderr
