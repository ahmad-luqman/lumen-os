"""Alpine minirootfs ext4 helpers and dynamic musl ELF validation.

Used by:
- `tools/mkrootfs.sh` / `Makefile` build-time ELF checks on `build/linux/*`
- `tests/scenarios/test_fs.py`, `test_linux_user.py`, `test_alpine.py` (M7-M8):
  matched `(mke2fs, e2fsck)` discovery, per-test copy isolation of
  `build/alpine-rootfs.ext4`, post-QEMU `e2fsck -fn` integrity checks, and
  `debugfs` reads of what a guest left on the disk
- `tests/harness/test_rootfs.py`
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from collections import deque
from collections.abc import Callable, Collection, Mapping
from pathlib import Path
from typing import NamedTuple

from . import BUILD_DIR
from .audit import llvm_tool

DEFAULT_INTERP = "/lib/ld-musl-x86_64.so.1"
FORBIDDEN_NEEDED = frozenset({"libgcc_s.so.1", "libc.so.6"})
ROOTFS_LIB_DIRS = ("lib", "usr/local/lib", "usr/lib")
DEFAULT_E2FSPROGS_DIRS = (
    Path("/opt/homebrew/opt/e2fsprogs/sbin"),
    Path("/usr/local/opt/e2fsprogs/sbin"),
)

_INTERP_RE = re.compile(r"^\s*\[Requesting program interpreter:\s*(.+?)\]\s*$")
_DEBUGFS_BANNER = re.compile(r"debugfs \S+ \(.*\)$")
_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")


def _pair_in(directory: Path) -> tuple[Path, Path] | None:
    mke2fs = directory / "mke2fs"
    e2fsck = directory / "e2fsck"
    if (
        mke2fs.is_file()
        and os.access(mke2fs, os.X_OK)
        and e2fsck.is_file()
        and os.access(e2fsck, os.X_OK)
    ):
        return mke2fs, e2fsck
    return None


def find_e2fsprogs(env: Mapping[str, str] | None = None) -> tuple[Path, Path]:
    """Locate a matched `(mke2fs, e2fsck)` pair in the same directory.

    Search order (matching `docs/ARCHITECTURE.md` §15):
      1. `LUMEN_E2FSPROGS_SBIN` (if non-empty; fails loudly if invalid)
      2. `/opt/homebrew/opt/e2fsprogs/sbin`
      3. `/usr/local/opt/e2fsprogs/sbin`
      4. `$PATH` directories (accepting a dir only if both tools exist there)

    The shell helper `tools/ext4-image.sh` uses the same search order and also
    requires `debugfs` in the same directory.
    """
    environ = os.environ if env is None else env
    override = environ.get("LUMEN_E2FSPROGS_SBIN", "")
    if override:
        pair = _pair_in(Path(override))
        if pair is None:
            raise FileNotFoundError(
                f"LUMEN_E2FSPROGS_SBIN={override!r} must contain executable mke2fs and e2fsck"
            )
        return pair

    for candidate in DEFAULT_E2FSPROGS_DIRS:
        pair = _pair_in(candidate)
        if pair is not None:
            return pair

    for entry in environ.get("PATH", "").split(os.pathsep):
        if not entry:
            continue
        pair = _pair_in(Path(entry))
        if pair is not None:
            return pair

    raise FileNotFoundError(
        "could not find a matched (mke2fs, e2fsck) pair in the same directory; "
        "install e2fsprogs (`brew install e2fsprogs` on macOS, "
        "`sudo apt-get install e2fsprogs` on Ubuntu/Debian) or set LUMEN_E2FSPROGS_SBIN"
    )


# A `linux /bin/busybox ...` run's last line: its exit code and leaked frames.
BUSYBOX_EXIT = re.compile(r"linux: /bin/busybox exit=(\d+) leaked_frames=(-?\d+)")


class BusyboxRun(NamedTuple):
    """One `linux /bin/busybox <args>` run: what it printed before the
    `linux:` line, and that line's exit code and leaked frames; `raw`, the
    whole output, for failure messages."""

    output: str
    status: int
    leaked: int
    raw: str


def run_busybox(m, args: str, *, timeout: float = 60) -> BusyboxRun:
    """Run `/bin/busybox <args>` on machine `m` (booted with a rootfs) from
    the serial shell, waiting up to `timeout` seconds for the prompt after it.
    Raises AssertionError, with the output, unless its
    last line is the `linux:` line giving the exit code and leaked frames
    (`BUSYBOX_EXIT`)."""
    from . import shell

    raw = shell.run(m, f"linux /bin/busybox {args}", timeout)
    lines = raw.splitlines()
    done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
    assert done, f"no `linux: /bin/busybox exit=...` line last:\n{raw}"
    output = "".join(line + "\n" for line in lines[:-1])
    return BusyboxRun(output, int(done.group(1)), int(done.group(2)), raw)


def warm_up(m) -> None:
    """On machine `m` (booted with a rootfs), one `linux /bin/busybox true`, leaking 0 frames or 1: the first
    process's kernel stack may find no freed slot to reuse and take fresh
    addresses, whose 68 KiB can cross into one new 2 MiB page table; every
    later one reuses the last one's slot (#300), so its count is exact."""
    done = run_busybox(m, "true")
    assert done.status == 0 and done.leaked in (0, 1), done.raw


def copy_rootfs(
    dest_dir: Path, *, src: Path | None = None, name: str = "alpine-rootfs.ext4"
) -> Path:
    """Copy the master `alpine-rootfs.ext4` into a writable per-test path."""
    if not name or name in (".", "..") or Path(name).name != name or "/" in name or "\\" in name:
        raise ValueError(f"invalid rootfs filename: {name!r}")
    master = BUILD_DIR / "alpine-rootfs.ext4" if src is None else src
    if not master.is_file():
        raise FileNotFoundError(f"rootfs image not found: {master} (run `make rootfs` first)")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    shutil.copyfile(master, dest)
    return dest


def e2fsck_check(image: Path, *, e2fsck: Path | None = None) -> None:
    """Validate an ext4 image non-destructively using `e2fsck -fn`."""
    tool = find_e2fsprogs()[1] if e2fsck is None else e2fsck
    proc = subprocess.run(
        [str(tool), "-fn", str(image)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
        raise RuntimeError(
            f"e2fsck -fn failed on {image} (exit {proc.returncode})"
            + (f":\n{detail}" if detail else "")
        )


def debugfs(image: Path, request: str, *, tool: Path | None = None, write: bool = False) -> str:
    """What `debugfs -R <request>` prints for `image`, opened read-only
    (read-write with `write`). `debugfs` exits 0 even when it can't open
    the image or the request fails, so any stderr line but its version
    banner is an error."""
    if tool is None:
        _, e2fsck = find_e2fsprogs()
        tool = e2fsck.parent / "debugfs"
    mode = ["-w"] if write else []
    proc = subprocess.run(
        [str(tool), *mode, "-R", request, str(image)], capture_output=True, text=True, check=False
    )
    errors = [line for line in proc.stderr.splitlines() if line and not _DEBUGFS_BANNER.match(line)]
    if proc.returncode != 0 or errors:
        raise RuntimeError(
            f"debugfs -R {request!r} on {image} (exit {proc.returncode}): {proc.stderr}"
        )
    return proc.stdout


def debugfs_names(image: Path, directory: str, *, tool: Path | None = None) -> set[str]:
    """The names in `directory` on `image` (`debugfs`'s `ls -p`:
    `/inode/mode/uid/gid/name/size/` lines), without `.` and `..`."""
    rows = [
        line.split("/") for line in debugfs(image, f"ls -p {directory}", tool=tool).splitlines()
    ]
    return {row[5] for row in rows if len(row) > 6} - {".", ".."}


def dump_regular(disk: Path, guest_path: str, dest: Path, *, tool: Path | None = None) -> bytes:
    """Assert `guest_path` is a regular file on `disk`, dump it to `dest`, and
    return its bytes."""
    stat_out = debugfs(disk, f"stat {guest_path}", tool=tool)
    assert "Type: regular" in stat_out, stat_out
    debugfs(disk, f'dump {guest_path} "{dest}"', tool=tool)
    return dest.read_bytes()


def stage_guest_files(
    disk: Path,
    tmp_path: Path,
    files: Mapping[str, str],
    *,
    tool: Path | None = None,
) -> None:
    """Write each `guest_path -> content` file into `disk` before QEMU opens it.

    Asserts each top-level staging directory (e.g. `/d2-py`, `/d3-ruby`,
    `/work-cpp20`) is absent beforehand so staging always starts fresh, then
    creates only the needed parent directories below it.
    """
    stage_dir = tmp_path / "guest-stage"
    stage_dir.mkdir(exist_ok=True)
    root_names = debugfs_names(disk, "/", tool=tool)
    top_dirs = {Path(p).parts[1] for p in files if len(Path(p).parts) >= 3}
    for name in sorted(top_dirs):
        assert name not in root_names, f"staging directory /{name} already exists on {disk}"
    created: set[str] = {"/"}
    for guest_path in files:
        for parent in reversed(Path(guest_path).parents):
            parent_str = str(parent)
            if parent_str in created:
                continue
            debugfs(disk, f"mkdir {parent_str}", tool=tool, write=True)
            created.add(parent_str)
    for idx, (guest_path, content) in enumerate(files.items()):
        local = stage_dir / f"{idx}-{Path(guest_path).name}"
        local.write_text(content, encoding="utf-8")
        debugfs(disk, f'write "{local}" {guest_path}', tool=tool, write=True)


def parse_gnu_readobj(text: str) -> tuple[str | None, tuple[str, ...]]:
    """Extract `(PT_INTERP, DT_NEEDED...)` from `llvm-readobj --elf-output-style=GNU -l -d`."""
    interp: str | None = None
    needed: list[str] = []
    for line in text.splitlines():
        if m := _INTERP_RE.match(line):
            interp = m.group(1)
        elif m := _NEEDED_RE.search(line):
            needed.append(m.group(1))
    return interp, tuple(needed)


def read_dynamic_elf(
    elf_path: Path, *, readobj: str | None = None
) -> tuple[str | None, tuple[str, ...]]:
    """Run `llvm-readobj --elf-output-style=GNU -l -d` on `elf_path`."""
    tool = llvm_tool("llvm-readobj") if readobj is None else readobj
    proc = subprocess.run(
        [tool, "--elf-output-style=GNU", "-l", "-d", str(elf_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
        raise RuntimeError(
            f"llvm-readobj failed on {elf_path} (exit {proc.returncode})"
            + (f":\n{detail}" if detail else "")
        )
    return parse_gnu_readobj(proc.stdout)


def _resolve_in_rootfs(rootfs_dir: Path, rootfs_path: str, *, max_hops: int = 40) -> Path | None:
    """Resolve `rootfs_path` strictly inside `rootfs_dir` without host-FS symlink escape."""
    pending = deque(part for part in rootfs_path.split("/") if part)
    resolved: list[str] = []
    hops = 0

    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if resolved:
                if not rootfs_dir.joinpath(*resolved).is_dir():
                    return None
                resolved.pop()
            continue
        candidate = rootfs_dir.joinpath(*resolved, part)
        if candidate.is_symlink():
            hops += 1
            if hops > max_hops:
                return None
            target = os.readlink(candidate)
            if target.startswith("/"):
                resolved = []
            target_parts = [seg for seg in target.split("/") if seg]
            pending.extendleft(reversed(target_parts))
            continue
        if not candidate.exists():
            return None
        resolved.append(part)

    if not resolved:
        return None
    final = rootfs_dir.joinpath(*resolved)
    if not final.is_symlink() and final.is_file():
        return final
    return None


def resolve_soname(rootfs_dir: Path, soname: str) -> Path | None:
    """Resolve a library name through the guest's library directories, never the host's."""
    if not soname:
        return None
    if soname.startswith("/"):
        return _resolve_in_rootfs(rootfs_dir, soname)
    for rel_dir in ROOTFS_LIB_DIRS:
        resolved = _resolve_in_rootfs(rootfs_dir, f"{rel_dir}/{soname}")
        if resolved is not None:
            return resolved
    return None


def validate_dynamic_elf(
    elf_path: Path,
    rootfs_dir: Path,
    *,
    expect_interp: bool = True,
    expected_interp: str = DEFAULT_INTERP,
    forbidden_needed: Collection[str] = FORBIDDEN_NEEDED,
    readobj: str | None = None,
) -> tuple[str | None, tuple[str, ...]]:
    """Validate `PT_INTERP` and `DT_NEEDED` resolution against `rootfs_dir`.

    Reject dependencies in `forbidden_needed`; callers inspecting packaged
    Alpine programs may relax the default policy for Lumen-built binaries.
    """
    interp, needed = read_dynamic_elf(elf_path, readobj=readobj)
    if expect_interp:
        if interp != expected_interp:
            raise ValueError(f"{elf_path}: expected PT_INTERP {expected_interp!r}, got {interp!r}")
        if _resolve_in_rootfs(rootfs_dir, expected_interp) is None:
            raise ValueError(f"{elf_path}: PT_INTERP {expected_interp!r} missing in {rootfs_dir}")
    elif interp is not None:
        raise ValueError(f"{elf_path}: expected no PT_INTERP, got {interp!r}")

    forbidden = [lib for lib in needed if lib in forbidden_needed]
    if forbidden:
        raise ValueError(f"{elf_path}: forbidden DT_NEEDED libraries: {forbidden}")

    missing = [lib for lib in needed if resolve_soname(rootfs_dir, lib) is None]
    if missing:
        raise ValueError(f"{elf_path}: unresolved DT_NEEDED in {rootfs_dir}: {missing}")

    return interp, needed


def check_transitive_dt_needed(
    root: Path,
    *,
    elfs: Collection[Path] | None = None,
    require_interp: bool = False,
    read_elf: Callable[[Path], tuple[str | None, tuple[str, ...]]] = read_dynamic_elf,
) -> dict[str, set[str]]:
    """Verify every ELF in `root` (or the given `elfs`) resolves its `PT_INTERP`
    and full transitive `DT_NEEDED` closure strictly inside `root` via
    `resolve_soname`. When `require_interp` is true, refuse an ELF that has no
    `PT_INTERP`."""
    if elfs is None:
        targets: list[Path] = []
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            with open(path, "rb") as f:
                if f.read(4) == b"\x7fELF":
                    targets.append(path)
        if not targets:
            raise ValueError(f"no ELF files found in {root}")
    else:
        targets = list(elfs)
        if not targets:
            raise ValueError("no ELF files specified")
        for path in targets:
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"{path}: not a regular file")

    def label(path: Path) -> str:
        return path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)

    cache: dict[Path, tuple[str | None, tuple[str, ...]]] = {}

    def inspect(elf: Path) -> tuple[str | None, tuple[str, ...]]:
        if elf not in cache:
            cache[elf] = read_elf(elf)
        return cache[elf]

    closures: dict[str, set[str]] = {}
    for elf in targets:
        interp, needed = inspect(elf)
        if interp is None:
            if require_interp:
                raise ValueError(f"{label(elf)}: missing PT_INTERP")
        elif _resolve_in_rootfs(root, interp) is None:
            raise ValueError(f"{label(elf)}: unresolved PT_INTERP {interp!r}")
        visited: set[Path] = {elf}
        queue: deque[tuple[Path, str]] = deque((elf, lib) for lib in needed)
        resolved_names: set[str] = set()
        while queue:
            owner, soname = queue.popleft()
            target = resolve_soname(root, soname)
            if target is None:
                raise ValueError(
                    f"{label(elf)}: unresolved transitive DT_NEEDED "
                    f"{soname!r} (needed by {label(owner)})"
                )
            resolved_names.add(soname)
            if target not in visited:
                visited.add(target)
                _, sub_needed = inspect(target)
                for sub in sub_needed:
                    queue.append((target, sub))
        closures[label(elf)] = resolved_names
    return closures


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="lumen_harness.rootfs")
    p.add_argument("elf", type=Path, help="ELF binary or shared object to inspect")
    p.add_argument("--rootfs-dir", type=Path, required=True, help="staged rootfs directory")
    p.add_argument(
        "--no-interp",
        action="store_true",
        help="expect no PT_INTERP (for shared libraries / cdylib)",
    )
    p.add_argument(
        "--transitive",
        action="store_true",
        help="validate PT_INTERP and the full transitive DT_NEEDED closure inside --rootfs-dir",
    )
    a = p.parse_args(argv)
    try:
        if a.transitive:
            closures = check_transitive_dt_needed(
                a.rootfs_dir, elfs=[a.elf], require_interp=not a.no_interp
            )
            (needed_names,) = closures.values()
            print(f"rootfs check-elf: {a.elf.name} ok (transitive needed={sorted(needed_names)})")
            return 0
        interp, needed = validate_dynamic_elf(a.elf, a.rootfs_dir, expect_interp=not a.no_interp)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"rootfs check-elf: {exc}", file=sys.stderr)
        return 1
    print(f"rootfs check-elf: {a.elf.name} ok (interp={interp}, needed={list(needed)})")
    return 0


def copy_dev_rootfs(
    dest_dir: Path, *, src: Path | None = None, name: str = "alpine-dev.ext4"
) -> Path:
    """Copy the master `alpine-dev.ext4` (#344, `make rootfs-dev`) into a
    writable per-test path: a clone where the filesystem makes one (`cp -c`,
    clonefile, on macOS; `cp --reflink=auto`, btrfs or XFS, on Linux), else,
    when `cp` fails or is missing, a plain copy. A clone shares the master's
    blocks until the test writes, so a test's copy of the ~350 MiB image
    costs little on APFS, btrfs or XFS. The copy is made under a temporary
    name and renamed over `dest_dir/name`, so a failed copy leaves nothing
    half-written there, and made writable by its owner whatever the
    master's mode; a `dest_dir/name` that is the master is refused."""
    if not name or name in (".", "..") or Path(name).name != name or "/" in name or "\\" in name:
        raise ValueError(f"invalid rootfs filename: {name!r}")
    master = BUILD_DIR / "alpine-dev.ext4" if src is None else src
    if not master.is_file():
        raise FileNotFoundError(f"rootfs image not found: {master} (run `make rootfs-dev` first)")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    if dest.exists() and os.path.samefile(dest, master):
        raise ValueError(f"{dest} is the master image itself")
    tmp = dest_dir / f".{name}.{os.getpid()}.part"
    tmp.unlink(missing_ok=True)
    flag = "-c" if sys.platform == "darwin" else "--reflink=auto"
    try:
        try:
            subprocess.run(
                ["cp", flag, str(master), str(tmp)], capture_output=True, check=False
            ).check_returncode()
        except (OSError, subprocess.CalledProcessError):
            shutil.copyfile(master, tmp)
        # cp gives the copy the master's mode: writable for QEMU even if
        # the master is read-only.
        tmp.chmod(tmp.stat().st_mode | 0o200)
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)
    return dest


def copy_gui_rootfs(
    dest_dir: Path, *, src: Path | None = None, name: str = "alpine-gui.ext4"
) -> Path:
    """Copy the master `alpine-gui.ext4` (#695, `make rootfs-gui`) into a
    writable per-test path, using a filesystem clone when available."""
    master = BUILD_DIR / "alpine-gui.ext4" if src is None else src
    if not master.is_file():
        raise FileNotFoundError(f"rootfs image not found: {master} (run `make rootfs-gui` first)")
    return copy_dev_rootfs(dest_dir, src=master, name=name)


if __name__ == "__main__":
    sys.exit(main())
