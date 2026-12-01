"""Offline checks of curl retry flags and checksum enforcement in fetch-deps."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile

import pytest
from lumen_harness import REPO_ROOT


def archive(path, files):
    with tarfile.open(path, "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_fetch(tmp_path, supported, *, corrupt=None, fail=None):
    script = "fetch-deps.sh"
    tools = tmp_path / "tools"
    tools.mkdir()
    source = (REPO_ROOT / "tools" / script).read_text()
    fixtures = {
        "LIMINE": {"limine/BOOTX64.EFI": b"boot"},
        "OVMF": {"ovmf/x64/code.fd": b"code", "ovmf/x64/vars.fd": b"vars"},
        "BUSYBOX": {"bin/busybox.static": b"busybox"},
        "ALPINE_MINIROOTFS": {
            "lib/ld-musl-x86_64.so.1": b"loader",
            "bin/busybox": b"busybox",
        },
    }
    for pin, files in fixtures.items():
        path = tmp_path / f"{pin}.tar.gz"
        digest = archive(path, files)
        source = re.sub(rf"^{pin}_SHA256=.*$", f"{pin}_SHA256={digest}", source, flags=re.MULTILINE)
        source = re.sub(rf"^{pin}_URL=.*$", f'{pin}_URL="{path}"', source, flags=re.MULTILINE)
    (tools / script).write_text(source)
    log = tmp_path / "curl.jsonl"
    stub = tools / "curl"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, shutil, sys\n"
        "args = sys.argv[1:]\n"
        f"with open({str(log)!r}, 'a') as f: f.write(json.dumps(args) + '\\n')\n"
        "if args == ['--retry-all-errors', '--version']:\n"
        f"    sys.exit({0 if supported else 2})\n"
        "pin = pathlib.Path(args[-1]).name.removesuffix('.tar.gz')\n"
        f"if pin == {fail!r}: sys.exit(22)\n"
        "out = pathlib.Path(args[args.index('-o') + 1])\n"
        f"if pin == {corrupt!r}: out.write_bytes(b'corrupt')\n"
        "else: shutil.copyfile(args[-1], out)\n"
    )
    stub.chmod(0o755)
    proc = invoke_fetch(tmp_path)
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert calls.count(["--retry-all-errors", "--version"]) == 1
    return proc, calls[1:]


def invoke_fetch(tmp_path):
    tools = tmp_path / "tools"
    return subprocess.run(
        ["bash", str(tools / "fetch-deps.sh")],
        env={**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"},
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_fetch_deps_requires_curl(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "fetch-deps.sh"
    shutil.copyfile(REPO_ROOT / "tools/fetch-deps.sh", script)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # Only these external tools run before the first uncached download.
    # Keep the entire system PATH out so a real curl cannot be found.
    for command in ("bash", "dirname", "mkdir", "rm"):
        executable = shutil.which(command)
        assert executable is not None, f"required test tool missing: {command}"
        (bin_dir / command).symlink_to(executable)
    proc = subprocess.run(
        ["bash", str(script)],
        env={**os.environ, "PATH": str(bin_dir)},
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "fetch-deps: curl is required" in proc.stderr
    assert "legacy retry flags" not in proc.stderr
    assert not list((tmp_path / "build/deps").rglob(".version"))


@pytest.mark.parametrize("supported", [True, False])
def test_fetch_curl_retry_flags(tmp_path, supported):
    # Curl retries within one invocation, so assert its retry policy rather
    # than pretending a stub's exit 22 should make the shell invoke it again.
    proc, calls = run_fetch(tmp_path, supported)
    assert proc.returncode == 0, proc.stderr
    assert len(calls) == 4
    assert len(list((tmp_path / "build/deps").glob("*/.version"))) == 4
    flags = ["-fsSL", "--retry", "3"]
    if supported:
        flags += ["--retry-all-errors", "--retry-delay", "5", "--connect-timeout", "15"]
    for args in calls:
        assert args[: args.index("-o")] == flags
    notes = [line for line in proc.stderr.splitlines() if "legacy retry flags" in line]
    assert len(notes) == (0 if supported else 1)

    # A fully cached run must neither probe curl nor emit an old-curl note.
    log = tmp_path / "curl.jsonl"
    log.unlink()
    cached = invoke_fetch(tmp_path)
    assert cached.returncode == 0, cached.stderr
    assert not log.exists()
    assert "legacy retry flags" not in cached.stderr


DEPENDENCIES = [
    ("LIMINE", "limine", "limine.tar.gz"),
    ("OVMF", "ovmf", "ovmf.tar.xz"),
    ("BUSYBOX", "busybox", "busybox-static.apk"),
    ("ALPINE_MINIROOTFS", "alpine-minirootfs", "alpine-minirootfs.tar.gz"),
]


@pytest.mark.parametrize("pin,name,archive_name", DEPENDENCIES)
def test_fetch_deps_rejects_bad_checksum(tmp_path, pin, name, archive_name):
    proc, calls = run_fetch(tmp_path, True, corrupt=pin)
    assert proc.returncode != 0
    assert f"checksum mismatch for {name}:" in proc.stderr
    assert calls[-1][-1] == str(tmp_path / f"{pin}.tar.gz")
    assert not (tmp_path / f"build/deps/{name}/.version").exists()
    assert not (tmp_path / f"build/deps/{archive_name}").exists()


@pytest.mark.parametrize("pin,name,archive_name", DEPENDENCIES)
def test_fetch_deps_failed_download_has_no_version(tmp_path, pin, name, archive_name):
    proc, calls = run_fetch(tmp_path, True, fail=pin)
    assert proc.returncode == 22
    assert calls[-1][-1] == str(tmp_path / f"{pin}.tar.gz")
    assert not (tmp_path / f"build/deps/{name}/.version").exists()
