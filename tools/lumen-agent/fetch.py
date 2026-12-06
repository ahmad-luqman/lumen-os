"""Fetch and stage the locked SDK without npm, lifecycle scripts, or resolution."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK = Path(__file__).with_name("sdk.lock")
MIRROR = "https://github.com/ahmad-luqman/lumen-os/releases/download/alpine-apk-mirror"


def pin():
    rows = [
        line.split() for line in LOCK.read_text().splitlines() if line and not line.startswith("#")
    ]
    if len(rows) != 1 or len(rows[0]) != 3:
        raise ValueError("sdk.lock: expected one package version sha256 row")
    name, version, digest = rows[0]
    if name != "@anthropic-ai/sdk" or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("sdk.lock: invalid SDK identity")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("sdk.lock: invalid sha256")
    return name, version, digest


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unpack(archive, destination, version):
    """Extract regular package files only; reject traversal and link members."""
    destination.mkdir(parents=True, exist_ok=True)
    destination.chmod(0o755)
    with tarfile.open(archive, "r:gz") as source:
        for member in source.getmembers():
            parts = Path(member.name).parts
            if not parts or parts[0] != "package" or ".." in parts:
                raise ValueError(f"SDK archive path: {member.name}")
            if member.isdir():
                continue
            if not member.isfile() or len(parts) < 2:
                raise ValueError(f"SDK archive non-file: {member.name}")
            path = destination.joinpath(*parts[1:])
            path.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(member) as stream:
                path.write_bytes(stream.read())
            path.chmod(0o644)
    for directory in destination.rglob("*"):
        if directory.is_dir():
            directory.chmod(0o755)
    package = json.loads((destination / "package.json").read_text())
    if package["name"] != "@anthropic-ai/sdk" or package["version"] != version:
        raise ValueError("SDK package identity disagrees with lock")
    if package.get("dependencies"):
        raise ValueError("SDK unexpectedly needs dependencies; lock its closure before use")


def stage(destination):
    """Verify tarball bytes again before offline image extraction."""
    _, version, digest = pin()
    archive = ROOT / f"build/deps/agent/sdk-{version}.tgz"
    if sha256(archive) != digest:
        raise ValueError("cached SDK sha256 disagrees with sdk.lock")
    unpack(archive, destination, version)


def main():
    _, version, digest = pin()
    destination = ROOT / "build/deps/agent"
    destination.mkdir(parents=True, exist_ok=True)
    archive = destination / f"sdk-{version}.tgz"
    valid = archive.is_file() and sha256(archive) == digest
    with tempfile.TemporaryDirectory(prefix=".agent-", dir=destination) as temporary:
        scratch = Path(temporary)
        if not valid:
            urls = [
                f"https://registry.npmjs.org/@anthropic-ai/sdk/-/sdk-{version}.tgz",
                f"{os.environ.get('LUMEN_AGENT_MIRROR', MIRROR)}/{digest}.tgz",
            ]
            for url in urls:
                download = scratch / "download"
                result = subprocess.run(
                    [
                        "curl",
                        "-fsSL",
                        "--connect-timeout",
                        "15",
                        "--max-time",
                        "120",
                        "-o",
                        str(download),
                        url,
                    ],
                    check=False,
                )
                if result.returncode == 0 and download.is_file() and sha256(download) == digest:
                    download.replace(archive)
                    break
            else:
                raise RuntimeError(f"no source supplied sdk-{version}.tgz with sha256 {digest}")
        unpack(archive, scratch / "sdk", version)
        shutil.copyfile(LOCK, destination / ".lock")
    print(f"deps-agent: verified @anthropic-ai/sdk {version} {digest}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "stage":
        stage(Path(sys.argv[2]))
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("usage: fetch.py [stage DESTINATION]")
