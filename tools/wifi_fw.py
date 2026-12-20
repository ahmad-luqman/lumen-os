"""Check and publish the external Intel firmware used by the Wi-Fi ISO."""

import argparse
import hashlib
import os
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

LOCK = Path(__file__).with_name("wifi-fw.lock")
DEPS = LOCK.parent.parent / "build/deps"
PARTS = ("ucode", "pnvm", "licence")
MANIFEST = "wifi-fw.manifest"


def version(data: bytes) -> str:
    # struct iwl_tlv_ucode_header, followed by 4-byte-aligned little-endian TLVs.
    if len(data) < 88 or data[:8] != b"\0\0\0\0IWL\n":
        raise ValueError("invalid ucode header")
    pos = 88
    found = None
    while pos < len(data):
        if len(data) - pos < 8:
            raise ValueError("truncated TLV header")
        kind, size = struct.unpack_from("<II", data, pos)
        pos += 8
        end = pos + ((size + 3) & ~3)
        if end > len(data):
            raise ValueError("truncated TLV value")
        if kind == 36:
            if found is not None or size != 12:
                raise ValueError("invalid version TLV")
            major, minor, local = struct.unpack_from("<III", data, pos)
            found = f"{major}.{minor:08x}.{local}"
        pos = end
    if found is None:
        raise ValueError("missing version TLV")
    return found


def manifest(pin: dict) -> bytes:
    lines = [f"version {pin['version']}"]
    for key in ("ucode", "pnvm"):
        spec = pin[key]
        lines.append(f"{Path(spec['path']).name} {spec['size']} {spec['sha256']}")
    return ("\n".join(lines) + "\n").encode("ascii")


def verify(pin: dict, directory: Path) -> None:
    for key in PARTS:
        spec = pin[key]
        path = directory / Path(spec["path"]).name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != spec["size"]:
            raise ValueError(f"missing or wrong size: {path.name}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != spec["sha256"]:
            raise ValueError(f"sha256 mismatch: {path.name}")
        if key == "ucode" and version(data) != pin["version"]:
            raise ValueError("wrong firmware version")
    if (directory / MANIFEST).read_bytes() != manifest(pin):
        raise ValueError("wrong firmware manifest")


def check_whence(pin: dict, text: str) -> None:
    lines = text.splitlines()
    for key in ("ucode", "pnvm"):
        spec = pin[key]
        name = Path(spec["path"]).name
        path = f"intel/iwlwifi/{name}"
        i = spec["whence_line"] - 1
        if not (
            0 <= i < len(lines)
            and lines[i] == f"File: {path}"
            and f"Link: {name} -> {path}" in lines
            and "Licence: Redistributable. See LICENCE.iwlwifi_firmware for details" in lines
        ):
            raise ValueError(f"WHENCE mismatch: {name}")


def extract(pin: dict, archive: Path, dest: Path) -> None:
    whence = f"linux-firmware-{pin['release']}/WHENCE"
    needed = {pin[key]["path"] for key in PARTS} | {whence}
    # Extract only the pinned regular files from the same descriptor we hashed.
    with archive.open("rb") as src:
        if (
            os.fstat(src.fileno()).st_size != pin["size"]
            or hashlib.file_digest(src, "sha256").hexdigest() != pin["sha256"]
        ):
            raise ValueError("archive size or sha256 mismatch")
        src.seek(0)
        with tarfile.open(fileobj=src, mode="r|xz") as tar:
            for member in tar:
                if member.name not in needed:
                    continue
                if not member.isfile():
                    raise ValueError(f"not a regular file: {member.name}")
                with tar.extractfile(member) as f:
                    if member.name == whence:
                        check_whence(pin, f.read().decode())
                    else:
                        (dest / Path(member.name).name).write_bytes(f.read())
                needed.remove(member.name)
                if not needed:
                    break
    if needed:
        raise ValueError(f"missing archive files: {sorted(needed)}")
    (dest / MANIFEST).write_bytes(manifest(pin))
    verify(pin, dest)


def fetch(pin: dict, deps: Path, local: Path | None) -> None:
    deps.mkdir(parents=True, exist_ok=True)
    current = deps / "wifi-fw"
    generation = deps / (".wifi-fw-" + pin["sha256"])
    if local is None and current.is_symlink() and current.readlink() == Path(generation.name):
        verify(pin, current)
        return
    with tempfile.TemporaryDirectory(dir=deps) as tmp:
        if local is None:
            local = Path(tmp) / "firmware.tar.xz"
            subprocess.run(["curl", "-fLsS", "--retry", "3", "-o", local, pin["url"]], check=True)
        stage = Path(tmp) / "files"
        stage.mkdir()
        extract(pin, local, stage)
        # One relative symlink swap publishes the three files and manifest
        # together. A failed replacement leaves the previous set reachable.
        if generation.exists():
            verify(pin, generation)
        else:
            stage.rename(generation)
        link = Path(tmp) / "current"
        link.symlink_to(generation.name)
        link.replace(current)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["fetch", "verify"])
    parser.add_argument("directory", nargs="?", type=Path)
    args = parser.parse_args()
    pin = tomllib.loads(LOCK.read_text())
    if args.action == "fetch":
        local = os.environ.get("WIFI_FW_ARCHIVE")
        fetch(pin, DEPS, Path(local) if local else None)
    else:
        verify(pin, args.directory or DEPS / "wifi-fw")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise SystemExit(f"wifi-fw: {exc}") from exc
