"""Check and publish the external Intel firmware used by the Wi-Fi ISO."""

import argparse
import ctypes
import hashlib
import os
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

LOCK = Path(__file__).with_name("wifi-fw.lock")
DEPS = LOCK.parent.parent / "build/deps"
FIRMWARE = ("ucode", "pnvm")
PARTS = (*FIRMWARE, "licence")
MANIFEST = "wifi-fw.manifest"


@dataclass(frozen=True)
class Part:
    path: str
    size: int
    sha256: str
    whence_line: int | None

    @property
    def name(self) -> str:
        return Path(self.path).name


@dataclass(frozen=True)
class Pin:
    release: str
    version: str
    url: str
    size: int
    sha256: str
    ucode: Part
    pnvm: Part
    licence: Part

    @property
    def parts(self) -> tuple[Part, ...]:
        return self.ucode, self.pnvm, self.licence

    def names(self) -> tuple[str, ...]:
        return (*[part.name for part in self.parts], MANIFEST)


def load(text: str) -> Pin:
    raw = tomllib.loads(text)

    def field(key: str, pattern: str | None = None, section: str = ""):
        table = raw.get(section) if section else raw
        value = table.get(key) if isinstance(table, dict) else None
        label = f"{section}.{key}" if section else key
        if pattern is None:
            if type(value) is not int or value <= 0:
                raise ValueError(f"{label} must be a positive integer")
        elif not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError(f"missing or invalid {label}")
        return value

    release = field("release", r"[0-9]{8}")
    sha = r"[0-9a-f]{64}"
    parts = {}
    names = {MANIFEST}
    for key in PARTS:
        path = field(
            "path", rf"linux-firmware-{release}/(?:[a-zA-Z0-9._-]+/)*[a-zA-Z0-9._-]{{1,255}}", key
        )
        if any(component in (".", "..") for component in path.split("/")):
            raise ValueError(f"invalid {key}.path")
        part = Part(
            path,
            field("size", section=key),
            field("sha256", sha, key),
            field("whence_line", section=key) if key in FIRMWARE else None,
        )
        if part.name in names:
            raise ValueError(f"duplicate basename in {key}.path")
        names.add(part.name)
        parts[key] = part
    return Pin(
        release,
        field("version", r"[0-9]+\.[0-9a-f]{8}\.[0-9]+"),
        field("url", r"https://\S+"),
        field("size"),
        field("sha256", sha),
        **parts,
    )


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


def manifest(pin: Pin) -> bytes:
    lines = [f"version {pin.version}"]
    for part in pin.parts:
        if part.whence_line is not None:
            lines.append(f"{part.name} {part.size} {part.sha256}")
    return ("\n".join(lines) + "\n").encode("ascii")


def check_files(pin: Pin, directory: Path, *, temporary: bool = False) -> None:
    path = directory.absolute()
    try:
        directory = path.resolve()
        for part in pin.parts:
            path = directory / part.name
            if path.is_symlink() or not path.is_file() or path.stat().st_size != part.size:
                raise ValueError("missing or wrong size or non-regular file")
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != part.sha256:
                raise ValueError("sha256 mismatch")
            if part == pin.ucode and version(data) != pin.version:
                raise ValueError("wrong firmware version")
        path = directory / MANIFEST
        if path.is_symlink() or not path.is_file() or path.read_bytes() != manifest(pin):
            raise ValueError("wrong firmware manifest")
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path.name if temporary else path}: {exc}") from exc


def verify(pin: Pin, directory: Path) -> None:
    try:
        check_files(pin, directory)
    except ValueError as exc:
        raise ValueError(f"{exc}. Rerun make deps-wifi-fw with a verified WIFI_FW_ARCHIVE") from exc


def check_whence(pin: Pin, text: str) -> None:
    lines = text.splitlines()
    for part in pin.parts:
        if part.whence_line is None:
            continue
        path = part.path.removeprefix(f"linux-firmware-{pin.release}/")
        i = part.whence_line - 1
        if not (
            i < len(lines)
            and lines[i] == f"File: {path}"
            and f"Link: {part.name} -> {path}" in lines
            and f"Licence: Redistributable. See {pin.licence.name} for details" in lines
        ):
            raise ValueError(f"WHENCE mismatch: {path}")


def extract(pin: Pin, archive: Path, dest: Path) -> None:
    whence = f"linux-firmware-{pin.release}/WHENCE"
    needed = {part.path for part in pin.parts} | {whence}
    # Extract only the pinned regular files from the same descriptor we hashed.
    with archive.open("rb") as src:
        if (
            os.fstat(src.fileno()).st_size != pin.size
            or hashlib.file_digest(src, "sha256").hexdigest() != pin.sha256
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
    check_files(pin, dest, temporary=True)


def exchange(stage: Path, generation: Path) -> None:
    # rename() cannot replace a nonempty directory. Swap in one operation
    # so even readers following the old symlink never see a missing target.
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = os.fsencode(stage), os.fsencode(generation)
    if sys.platform == "darwin":
        result = libc.renamex_np(src, dst, 2)  # RENAME_SWAP
    elif sys.platform == "linux" and hasattr(libc, "renameat2"):
        result = libc.renameat2(-100, src, -100, dst, 2)  # AT_FDCWD, RENAME_EXCHANGE
    else:
        raise OSError(f"cannot exchange directories on this host. Remove {generation} and retry")
    if result:
        error = ctypes.get_errno()
        raise OSError(error, f"{os.strerror(error)}. Remove {generation} and retry")


def valid_generation(pin: Pin, generation: Path) -> bool:
    if generation.is_symlink():
        print(f"wifi-fw: unexpected symlink {generation}. Rebuilding cache.", file=sys.stderr)
        return False
    if not generation.exists():
        return False
    try:
        check_files(pin, generation)
        return True
    except ValueError as exc:
        print(f"wifi-fw: {exc}. Rebuilding cache.", file=sys.stderr)
        return False


def download(url: str, archive: Path) -> None:
    try:
        subprocess.run(["curl", "-fLs", "--retry", "3", "-o", archive, url], check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        reason = (
            f"exit {exc.returncode}" if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        )
        raise ValueError(
            f"download of {url} failed (curl {reason}). Set WIFI_FW_ARCHIVE to a local copy"
        ) from exc


def fetch(pin: Pin, deps: Path, local: Path | None) -> None:
    deps.mkdir(parents=True, exist_ok=True)
    current = deps / "wifi-fw"
    generation = deps / (".wifi-fw-" + pin.sha256)
    # Always check an explicitly supplied archive. In that case verify
    # the cached generation after extraction, just before publication.
    cached = local is None and valid_generation(pin, generation)
    if cached and current.is_symlink() and current.readlink() == Path(generation.name):
        return
    with tempfile.TemporaryDirectory(dir=deps) as tmp:
        if not cached:
            archive = local
            if archive is None:
                archive = Path(tmp) / "firmware.tar.xz"
                download(pin.url, archive)
            stage = Path(tmp) / "files"
            stage.mkdir()
            try:
                extract(pin, archive, stage)
            except (OSError, ValueError, tarfile.TarError) as exc:
                source = pin.url if local is None else local.absolute()
                raise ValueError(
                    f"{source}: {exc}. Supply the pinned release via WIFI_FW_ARCHIVE"
                ) from exc
            if not generation.exists() and not generation.is_symlink():
                stage.rename(generation)
            elif local is None or not valid_generation(pin, generation):
                exchange(stage, generation)
        link = Path(tmp) / "current"
        link.symlink_to(generation.name)
        link.replace(current)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["fetch", "verify", "names"])
    parser.add_argument("directory", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        pin = load(LOCK.read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"{LOCK}: {exc}. Restore the pinned lock file") from exc
    if args.action == "fetch":
        local = os.environ.get("WIFI_FW_ARCHIVE")
        fetch(pin, DEPS, Path(local) if local else None)
    elif args.action == "names":
        print(*pin.names(), sep="\n")
    else:
        verify(pin, args.directory or DEPS / "wifi-fw")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise SystemExit(f"wifi-fw: {exc}") from exc
