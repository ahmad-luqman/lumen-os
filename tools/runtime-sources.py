#!/usr/bin/env python3
"""Build deterministic M10 offline sources; `lock` deliberately refreshes sha256 pins."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import shutil
import tarfile
import zipfile
from pathlib import Path

SOURCES = Path(__file__).resolve().parent / "runtimes"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


GENERATED = {
    "go-proxy/example.com/census/@v/" + name
    for name in ("list", "v1.0.0.mod", "v1.0.0.info", "v1.0.0.zip")
} | {"node/local/census-local-1.0.0.tgz", "rust/vendor/census-dep/.cargo-checksum.json"}


def source_names(source: Path = SOURCES) -> list[str]:
    return sorted(set(json.loads((source / "sources.lock").read_text())) - GENERATED)


def pins(files: dict[str, bytes]) -> dict[str, str]:
    return {name: digest(data) for name, data in sorted(files.items())}


def scan_names(source: Path) -> list[str]:
    excluded_dirs = {
        "target",
        "node_modules",
        "home",
        "go-cache",
        "go-build",
        "cargo-home",
        "npm-cache",
    }
    names = []
    for path in source.rglob("*"):
        name = path.relative_to(source).as_posix()
        if not path.is_file() or excluded_dirs.intersection(path.relative_to(source).parts):
            continue
        if name in GENERATED | {"sources.lock", "go/main", "cpp/main"}:
            continue
        if path.name == ".DS_Store" or path.suffix in {".o", ".a", ".so", ".dylib", ".exe", ".pyc"}:
            continue
        if path.read_bytes()[:4] in {
            b"\x7fELF",
            b"\xcf\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xca\xfe\xba\xbe",
        }:
            continue
        names.append(name)
    return sorted(names)


def artifacts(source: Path = SOURCES, *, refresh: bool = False) -> dict[str, bytes]:
    names = scan_names(source) if refresh else source_names(source)
    unknown = (
        {p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()}
        - set(names)
        - {"sources.lock"}
    )
    if unknown and not refresh:
        raise ValueError(
            "unknown runtime source files: "
            + ", ".join(sorted(unknown))
            + "; remove these files/build outputs, or add the file with python3 tools/runtime-sources.py lock"
        )
    files = {name: (source / name).read_bytes() for name in names}
    _go_proxy(files)
    _npm_tarball(files)
    _cargo_checksum(files)
    return files


def _go_proxy(files: dict[str, bytes]) -> None:
    proxy = "go-proxy/example.com/census/@v/"
    files[proxy + "v1.0.0.mod"] = files["go-dependency/go.mod"]
    files[proxy + "v1.0.0.info"] = b'{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}\n'
    files[proxy + "list"] = b"v1.0.0\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in ("answer.go", "go.mod"):
            info = zipfile.ZipInfo("example.com/census@v1.0.0/" + name, (2024, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, files["go-dependency/" + name])
    files[proxy + "v1.0.0.zip"] = buf.getvalue()


def _npm_tarball(files: dict[str, bytes]) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in ("index.cjs", "package.json"):
            info = tarfile.TarInfo("package/" + name)
            data = files["node/local/" + name]
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 1700000000
            archive.addfile(info, io.BytesIO(data))
    # GzipFile fixes filename and mtime, including the platform-independent OS byte.
    compressed = io.BytesIO()
    with gzip.GzipFile(
        fileobj=compressed, mode="wb", filename="", mtime=0, compresslevel=0
    ) as archive:
        archive.write(buf.getvalue())
    files["node/local/census-local-1.0.0.tgz"] = compressed.getvalue()


def _cargo_checksum(files: dict[str, bytes]) -> None:
    vendor = "rust/vendor/census-dep/"
    checksums = {
        name[len(vendor) :]: digest(data) for name, data in files.items() if name.startswith(vendor)
    }
    files[vendor + ".cargo-checksum.json"] = (
        json.dumps({"files": checksums, "package": None}, sort_keys=True) + "\n"
    ).encode()


def verify(files: dict[str, bytes], lock: Path) -> None:
    expected = json.loads(lock.read_text())
    actual = pins(files)
    if actual != expected:
        changed = sorted(
            name
            for name in actual.keys() | expected.keys()
            if actual.get(name) != expected.get(name)
        )
        raise ValueError("offline source sha256 mismatch: " + ", ".join(changed))


def stage(destination: Path, source: Path = SOURCES) -> None:
    files = artifacts(source)
    verify(files, source / "sources.lock")
    if destination.exists():
        raise ValueError(f"destination already exists: {destination}")
    for name, data in files.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o755 if name == "run.sh" else 0o644)
    shutil.copyfile(source / "sources.lock", destination / "sources.lock")
    (destination / "sources.lock").chmod(0o644)
    destination.chmod(0o755)
    for path in destination.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("lock", "check", "stage", "files"))
    parser.add_argument("destination", nargs="?", type=Path)
    args = parser.parse_args()
    if args.command == "files":
        verify(artifacts(), SOURCES / "sources.lock")
        print(" ".join("tools/runtimes/" + name for name in ["sources.lock", *source_names()]))
    elif args.command == "lock":
        (SOURCES / "sources.lock").write_text(
            json.dumps(pins(artifacts(refresh=True)), indent=2) + "\n"
        )
    elif args.command == "check":
        verify(artifacts(), SOURCES / "sources.lock")
    elif args.destination is None:
        parser.error("stage requires a destination")
    else:
        stage(args.destination)


if __name__ == "__main__":
    main()
