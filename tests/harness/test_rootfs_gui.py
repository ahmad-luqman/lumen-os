"""Self-tests for the M12 GUI image (#695): per-package file filters in
tools/alpine-lock.py, tools/alpine-gui.{txt,lock}, tools/mkrootfs-gui.sh,
fetch/mirror apk-dir mapping, harness helpers, transitive DT_NEEDED checks,
wl_probe case-table parity, and deterministic image builds.

Everything runs with no network on fixtures, except the built-image tests at
the end, which check `build/alpine-gui.ext4` (skipped locally when not built,
failed in CI, which builds it).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import lumen_harness
import pytest
from lumen_harness import BUILD_DIR, REPO_ROOT, rootfs
from test_rootfs_dev import (
    _apk,
    _built_or_skip,
    _e2fsprogs,
    _lock_tree,
    _mkrootfs_dev,
    _openssl,
    _stanza,
    _stub_minirootfs,
    al,
)

GUI_LOCK = REPO_ROOT / "tools" / "alpine-gui.lock"
GUI_WANTED = REPO_ROOT / "tools" / "alpine-gui.txt"
GUI_IMAGE = BUILD_DIR / "alpine-gui.ext4"
GUI_UUID = "4c756d65-6e2d-3132-8000-000000000001"
WL_PROBE_SRC = REPO_ROOT / "tools" / "linux-m12" / "wl_probe.c"
ARCH_DOC = REPO_ROOT / "docs" / "ARCHITECTURE.md"


def _alpine_lock(*args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "tools/alpine-lock.py"), *args],
        capture_output=True,
        text=True,
        check=check,
    )


def _minimal_static_elf64() -> bytes:
    """Minimal valid 64-byte x86-64 static ELF64 header accepted by llvm-readobj."""
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    return struct.pack("<16sHHIQQQIHHHHHH", e_ident, 2, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0)


def _minimal_interp_elf64(interp: bytes = b"/lib/ld-musl-x86_64.so.1") -> bytes:
    """Minimal valid x86-64 ELF64 with one PT_INTERP program header."""
    raw_interp = interp + b"\x00"
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", e_ident, 2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 3, 4, 120, 120, 120, len(raw_interp), len(raw_interp), 1)
    return ehdr + phdr + raw_interp


def _fixture_lib_apk() -> bytes:
    return _apk(
        [
            ("usr", "d", None, 0o755),
            ("usr/lib", "d", None, 0o755),
            ("usr/lib/libwayland-client.so.0.23.1", "f", _minimal_static_elf64(), 0o755),
            ("usr/lib/libwayland-client.so.0", "l", "libwayland-client.so.0.23.1", 0o777),
        ]
    )


def _fixture_weston_apk(
    *,
    shm_bytes: bytes | None = None,
    bin_mode: int = 0o755,
    scripts: dict[str, bytes] | None = None,
) -> bytes:
    return _apk(
        [
            ("usr", "d", None, 0o755),
            ("usr/bin", "d", None, bin_mode),
            ("usr/bin/weston-simple-shm", "f", shm_bytes or _minimal_interp_elf64(), 0o755),
            ("usr/bin/weston-flower", "f", b"\x7fELFflower", 0o755),
            ("usr/share", "d", None, 0o755),
            ("usr/share/weston", "d", None, 0o755),
            ("usr/share/weston/icon.png", "f", b"PNG", 0o644),
        ],
        scripts=scripts,
    )


@pytest.fixture(autouse=True)
def _no_durable_mirror(monkeypatch):
    monkeypatch.setenv("LUMEN_APK_FALLBACK", "")


# --- Per-package file filter: wanted & lock syntax ----------------------------


def test_parse_wanted_accepts_filtered_packages():
    text = """\
    # M12 GUI image
    wayland-libs-client  # client library
    libffi
    weston-clients:usr/bin/weston-simple-shm
    extra-pkg:usr/bin/a,usr/share/data/b.txt  # two paths
    """
    got = al.parse_wanted(text, "alpine-gui.txt")
    assert got == [
        "wayland-libs-client",
        "libffi",
        "weston-clients:usr/bin/weston-simple-shm",
        "extra-pkg:usr/bin/a,usr/share/data/b.txt",
    ]
    assert al.split_wanted(got[0]) == ("wayland-libs-client", ())
    assert al.split_wanted(got[2]) == ("weston-clients", ("usr/bin/weston-simple-shm",))
    assert al.split_wanted(got[3]) == ("extra-pkg", ("usr/bin/a", "usr/share/data/b.txt"))


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("weston-clients:\n", "empty path filter"),
        ("weston-clients:usr/bin/a,\n", "empty path in filter"),
        ("weston-clients:,usr/bin/a\n", "empty path in filter"),
        ("weston-clients:usr/bin/a,,usr/bin/b\n", "empty path in filter"),
        ("weston-clients:usr/bin/*\n", "globs are not allowed"),
        ("weston-clients:usr/bin/weston-?\n", "globs are not allowed"),
        ("weston-clients:usr/bin/[ab]\n", "globs are not allowed"),
        ("weston-clients:/usr/bin/weston-simple-shm\n", "alpine-gui.txt:1: unsafe path"),
        ("weston-clients:usr/bin/\n", "canonical relative path"),
        ("weston-clients:usr//bin/a\n", "canonical relative path"),
        ("weston-clients:usr/./bin/a\n", "canonical relative path"),
        ("weston-clients:../etc/passwd\n", "alpine-gui.txt:1: unsafe path"),
        ("weston-clients:usr/bin/a usr/bin/b\n", "whitespace in path filter"),
        ("weston-clients:usr/bin/a,usr/bin/a\n", "duplicate path"),
        ("weston-clients:.PKGINFO\n", "alpine-gui.txt:1: control file"),
        ("bad pkg:usr/bin/a\n", "not a package name"),
        ("weston-clients\nweston-clients:usr/bin/a\n", "weston-clients listed twice"),
        ("weston-clients:usr/bin/a\nweston-clients:usr/bin/b\n", "weston-clients listed twice"),
    ],
)
def test_parse_wanted_refuses_bad_filter_syntax(text, why):
    with pytest.raises(al.LockError, match=re.escape(why)):
        al.parse_wanted(text, "alpine-gui.txt")


def test_lock_format_and_parse_round_trip_with_filter():
    index = """\
P:libffi
V:3.8.2-r0

P:wayland-libs-client
V:1.23.1-r0
D:libffi

P:weston-clients
V:14.0.0-r1
D:mesa-dri
"""
    installed = "P:musl\nV:1.2.5-r12\n"
    wanted = al.parse_wanted(
        "wayland-libs-client\nweston-clients:usr/bin/z,usr/bin/a\n", "alpine-gui.txt"
    )
    resolution = al.resolve(
        wanted,
        al.parse_index(index, "main"),
        al.parse_index(installed, "installed"),
        "alpine-gui.txt",
    )
    hashes = {p.name: hashlib.sha256(p.name.encode()).hexdigest() for p in resolution.packages}
    text = al.format_lock(
        resolution,
        hashes,
        "3.21.10",
        15,
        {"main": ("v3.21.10-1", "a" * 64)},
        lock_file="tools/alpine-gui.lock",
        packages_file="tools/alpine-gui.txt",
    )
    assert "# tools/alpine-gui.lock: written by tools/alpine-lock.py; do not edit.\n" in text
    assert "# Alpine v3.21 x86_64, the closure of tools/alpine-gui.txt less the\n" in text
    assert "# minirootfs' 15 packages, resolved from:\n" in text
    assert "# filtered packages contribute only their listed paths\n" in text
    assert "# name version repo sha256 [paths=a,b]\n" in text
    # Filtered paths are sorted canonically; whole packages carry no 5th field.
    assert (
        f"weston-clients 14.0.0-r1 main {hashes['weston-clients']} paths=usr/bin/a,usr/bin/z\n"
        in text
    )
    assert f"libffi 3.8.2-r0 main {hashes['libffi']}\n" in text

    lock = al.parse_lock(text)
    by_name = {p.name: p for p in lock.packages}
    assert by_name["libffi"].paths == ()
    assert by_name["wayland-libs-client"].paths == ()
    assert by_name["weston-clients"].paths == ("usr/bin/a", "usr/bin/z")
    # format_lock reads back the header and round-trips identically.
    assert al.format_lock(lock) == text


@pytest.mark.parametrize(
    ("tail", "why"),
    [
        ("foo=bar", "want `name version repo sha256`"),
        ("paths=", "empty path filter"),
        ("paths=usr/bin/*", "globs are not allowed"),
        ("paths=/usr/bin/a", "unsafe path"),
        ("paths=../a", "unsafe path"),
        ("paths=usr/bin/a,usr/bin/a", "duplicate path"),
        ("paths=usr/bin/z,usr/bin/a", "not sorted"),
        ("paths=usr/bin/a extra", "want `name version repo sha256`"),
    ],
)
def test_parse_lock_refuses_bad_paths_field(tail, why):
    sha = "a" * 64
    text = f"# minirootfs 3.21.10\nweston-clients 14.0.0-r1 community {sha} {tail}\n"
    with pytest.raises(al.LockError, match=re.escape(why)):
        al.parse_lock(text)


def test_locks_ca_certificates_ignores_filtered_package():
    sha = "a" * 64
    whole = al.parse_lock(f"# minirootfs 3.21.10\nca-certificates 20241121-r1 main {sha}\n")
    filtered = al.parse_lock(
        f"# minirootfs 3.21.10\nca-certificates 20241121-r1 main {sha} paths=etc/ca.conf\n"
    )
    assert al.locks_ca_certificates(whole) is True
    assert al.locks_ca_certificates(filtered) is False


def test_gui_lock_and_wanted_are_well_formed():
    wanted = al.parse_wanted(GUI_WANTED.read_text(), "alpine-gui.txt")
    text = GUI_LOCK.read_text()
    lock = al.parse_lock(text)
    names = [p.name for p in lock.packages]
    assert names == sorted(names)
    assert len(names) == len(set(names))
    by_name = {p.name: p for p in lock.packages}
    for spec in wanted:
        name, paths = al.split_wanted(spec, "alpine-gui.txt")
        assert name in by_name, f"{name} in alpine-gui.txt is missing from alpine-gui.lock"
        assert by_name[name].paths == tuple(sorted(paths))
    assert "# filtered packages contribute only their listed paths\n" in text
    assert "# name version repo sha256 [paths=a,b]\n" in text
    assert al.format_lock(lock) == text

    pinned = re.search(
        r"^ALPINE_MINIROOTFS_VERSION=(\S+)$",
        (REPO_ROOT / "tools/fetch-deps.sh").read_text(),
        re.MULTILINE,
    )
    assert pinned and lock.minirootfs == pinned[1]


# --- Per-package file filter: resolver ----------------------------------------


def test_resolver_does_not_follow_filtered_package_deps_or_install_if():
    index = """\
P:libffi
V:3.8.2-r0
p:so:libffi.so.8=8

P:wayland-libs-client
V:1.23.1-r0
D:so:libffi.so.8

P:weston-clients
V:14.0.0-r1
D:mesa-dri llvm-libs
p:cmd:weston-simple-shm=14.0.0-r1

P:mesa-dri
V:24.0-r0

P:llvm-libs
V:19.0-r0

P:weston-extra
V:14.0.0-r1
i:weston-clients
"""
    installed = "P:musl\nV:1.2.5-r12\n"
    res = al.resolve(
        ["wayland-libs-client", "weston-clients:usr/bin/weston-simple-shm"],
        al.parse_index(index, "main"),
        al.parse_index(installed, "installed"),
        "alpine-gui.txt",
    )
    assert [p.name for p in res.packages] == ["libffi", "wayland-libs-client", "weston-clients"]
    assert res.paths == {"weston-clients": ("usr/bin/weston-simple-shm",)}


def test_resolver_refuses_filtered_package_needed_whole():
    installed = al.parse_index("P:musl\nV:1.2.5-r12\n", "installed")

    # 1. Direct dependency by package name.
    direct = al.parse_index(
        "P:app\nV:1-r0\nD:weston-clients\n\nP:weston-clients\nV:14-r0\n", "main"
    )
    with pytest.raises(al.LockError, match="app needs weston-clients whole"):
        al.resolve(["app", "weston-clients:usr/bin/weston-simple-shm"], direct, installed)

    # 1b. Versioned direct dependency on a filtered package refuses as needed-whole
    # (before candidate() would fail on the unsatisfiable version constraint).
    direct_versioned = al.parse_index(
        "P:app\nV:1-r0\nD:weston-clients>=99\n\nP:weston-clients\nV:14-r0\n", "main"
    )
    with pytest.raises(al.LockError, match="app needs weston-clients whole"):
        al.resolve(["app", "weston-clients:usr/bin/weston-simple-shm"], direct_versioned, installed)

    # 2. Dependency through a `so:` provide of the filtered package.
    via_provide = al.parse_index(
        "P:app\nV:1-r0\nD:so:libfoo.so.1\n\nP:weston-clients\nV:14-r0\np:so:libfoo.so.1=1\n",
        "main",
    )
    with pytest.raises(al.LockError, match="app needs weston-clients whole"):
        al.resolve(["app", "weston-clients:usr/bin/weston-simple-shm"], via_provide, installed)

    # 3. `install_if` pulling the filtered package whole.
    via_install_if = al.parse_index("P:base\nV:1-r0\n\nP:extra\nV:1-r0\ni:base\n", "main")
    with pytest.raises(al.LockError, match="extra joined by install_if whole"):
        al.resolve(["base", "extra:usr/bin/tool"], via_install_if, installed)

    # 4. Filtered package already in minirootfs.
    with pytest.raises(al.LockError, match="filters musl, which is already in the minirootfs"):
        al.resolve(["musl:lib/ld-musl-x86_64.so.1"], direct, installed)

    # 5. Direct resolve() call with duplicate wanted name (whole + filtered).
    with pytest.raises(al.LockError, match="weston-clients listed twice"):
        al.resolve(
            ["weston-clients", "weston-clients:usr/bin/weston-simple-shm"], direct, installed
        )


# --- Per-package file filter: extraction & staging ----------------------------


def test_stage_extracts_only_listed_paths_from_filtered_package(tmp_path):
    mini, apks, dest = tmp_path / "mini", tmp_path / "apks", tmp_path / "stage"
    _stub_minirootfs(mini)
    shutil.copytree(mini, dest, symlinks=True)
    apks.mkdir()

    lib_apk = _fixture_lib_apk()
    weston_apk = _fixture_weston_apk(shm_bytes=b"\x7fELFshm", bin_mode=0o750)
    (apks / "wayland-libs-client-1.23.1-r0.apk").write_bytes(lib_apk)
    (apks / "weston-clients-14.0.0-r1.apk").write_bytes(weston_apk)

    lock_text = (
        "# minirootfs 3.21.10\n"
        f"wayland-libs-client 1.23.1-r0 main {hashlib.sha256(lib_apk).hexdigest()}\n"
        f"weston-clients 14.0.0-r1 community {hashlib.sha256(weston_apk).hexdigest()} "
        "paths=usr/bin/weston-simple-shm\n"
    )
    al.stage(al.parse_lock(lock_text), apks, mini, dest, "deps-gui")

    assert (dest / "usr/bin/weston-simple-shm").read_bytes() == b"\x7fELFshm"
    assert (dest / "usr/bin/weston-simple-shm").stat().st_mode & 0o777 == 0o755
    # Ancestor directory modes from a filtered package are preserved.
    assert (dest / "usr/bin").stat().st_mode & 0o777 == 0o750
    assert (dest / "usr/lib/libwayland-client.so.0").is_symlink()
    assert not (dest / "usr/bin/weston-flower").exists()
    assert not (dest / "usr/share/weston").exists()


def test_stage_refuses_missing_or_directory_filtered_path(tmp_path):
    mini, apks = tmp_path / "mini", tmp_path / "apks"
    _stub_minirootfs(mini)
    apks.mkdir()

    weston_apk = _apk(
        [
            ("usr", "d", None, 0o755),
            ("usr/bin", "d", None, 0o755),
            ("usr/bin/weston-simple-shm", "f", b"\x7fELFshm", 0o755),
            ("usr/bin/weston-sym", "l", "weston-simple-shm", 0o777),
            ("usr/bin/weston-hard", "h", "usr/bin/weston-simple-shm", 0o755),
            ("usr/bin/weston-fifo", "p", None, 0o644),
        ]
    )
    sha = hashlib.sha256(weston_apk).hexdigest()
    (apks / "weston-clients-14.0.0-r1.apk").write_bytes(weston_apk)

    cases = [
        ("usr/bin/missing", "filtered path(s) not found in .apk: usr/bin/missing"),
        ("usr/bin", "filtered path 'usr/bin' is a directory, list its files"),
        (
            "usr/bin/weston-sym",
            "filtered path 'usr/bin/weston-sym' is a symlink, list its target instead",
        ),
        (
            "usr/bin/weston-hard",
            "filtered path 'usr/bin/weston-hard' is a hardlink, list its target instead",
        ),
        (
            "usr/bin/weston-fifo",
            "filtered path 'usr/bin/weston-fifo' is not a regular file",
        ),
    ]
    for idx, (listed, why) in enumerate(cases):
        dest = tmp_path / f"stage{idx}"
        shutil.copytree(mini, dest, symlinks=True)
        lock = al.parse_lock(
            f"# minirootfs 3.21.10\nweston-clients 14.0.0-r1 community {sha} paths={listed}\n"
        )
        with pytest.raises(al.LockError, match=re.escape(why)):
            al.stage(lock, apks, mini, dest)


def test_stage_skips_install_scripts_of_filtered_package(tmp_path):
    mini, apks = tmp_path / "mini", tmp_path / "apks"
    _stub_minirootfs(mini)
    apks.mkdir()

    scripted_weston = _apk(
        [
            ("usr", "d", None, 0o755),
            ("usr/bin", "d", None, 0o755),
            ("usr/bin/weston-simple-shm", "f", b"\x7fELFshm", 0o755),
            ("usr/bin/weston-other", "f", b"\x7fELFother", 0o755),
        ],
        scripts={
            ".post-install": b"#!/bin/sh\necho should-not-run\n",
            ".trigger": b"#!/bin/sh\necho trigger\n",
        },
    )
    sha = hashlib.sha256(scripted_weston).hexdigest()
    (apks / "weston-clients-14.0.0-r1.apk").write_bytes(scripted_weston)

    # Filtered: scripts are skipped cleanly and reported in Staged.skipped / CLI output.
    dest_filtered = tmp_path / "stage-filtered"
    shutil.copytree(mini, dest_filtered, symlinks=True)
    filtered_lock_text = (
        f"# minirootfs 3.21.10\n"
        f"weston-clients 14.0.0-r1 community {sha} paths=usr/bin/weston-simple-shm\n"
    )
    staged = al.stage(al.parse_lock(filtered_lock_text), apks, mini, dest_filtered)
    assert staged.handled == ()
    assert staged.skipped == (("weston-clients", ".post-install"), ("weston-clients", ".trigger"))
    assert (dest_filtered / "usr/bin/weston-simple-shm").read_bytes() == b"\x7fELFshm"
    assert not (dest_filtered / "usr/bin/weston-other").exists()

    dest_cli = tmp_path / "stage-cli"
    shutil.copytree(mini, dest_cli, symlinks=True)
    lock_path = tmp_path / "filtered.lock"
    lock_path.write_text(filtered_lock_text)
    cli = _alpine_lock(
        "stage",
        "--lock",
        str(lock_path),
        "--apk-dir",
        str(apks),
        "--minirootfs",
        str(mini),
        str(dest_cli),
    )
    assert cli.returncode == 0, cli.stderr
    assert "install script skipped (filtered): weston-clients .post-install" in cli.stdout
    assert "install script skipped (filtered): weston-clients .trigger" in cli.stdout

    # Unfiltered: the exact same .apk is refused for its unhandled script.
    dest_whole = tmp_path / "stage-whole"
    shutil.copytree(mini, dest_whole, symlinks=True)
    whole_lock = al.parse_lock(f"# minirootfs 3.21.10\nweston-clients 14.0.0-r1 community {sha}\n")
    with pytest.raises(al.LockError, match="weston-clients carries .post-install"):
        al.stage(whole_lock, apks, mini, dest_whole)


def test_cmd_lock_checks_filtered_paths_and_writes_lock(tmp_path):
    weston = _apk(
        [
            ("usr", "d", None, 0o755),
            ("usr/bin", "d", None, 0o755),
            ("usr/bin/weston-simple-shm", "f", b"\x7fELFshm", 0o755),
            ("usr/bin/weston-sym", "l", "weston-simple-shm", 0o777),
            ("usr/bin/weston-hard", "h", "usr/bin/weston-simple-shm", 0o755),
            ("usr/bin/weston-fifo", "p", None, 0o644),
        ]
    )
    lib = _apk(
        [
            ("usr", "d", None, 0o755),
            ("usr/lib", "d", None, 0o755),
            ("usr/lib/libfoo.so.1", "f", b"\x7fELFlib", 0o755),
        ]
    )
    apks = {"weston-clients-14.0.0-r1": weston, "libfoo-1.0-r0": lib}
    stanzas = "\n".join(_stanza(stem, data) for stem, data in sorted(apks.items()))
    args, old_lock, repo_dir = _lock_tree(tmp_path, stanzas)
    for stem, data in apks.items():
        (repo_dir / f"{stem}.apk").write_bytes(data)
    pkg_file = tmp_path / "alpine-gui.txt"
    lock_file = tmp_path / "alpine-gui.lock"
    pkg_file.write_text("libfoo\nweston-clients:usr/bin/weston-simple-shm\n")
    args[args.index(str(old_lock))] = str(lock_file)
    args[args.index(str(tmp_path / "packages.txt"))] = str(pkg_file)

    ok = _alpine_lock(*args)
    assert ok.returncode == 0, ok.stderr
    text = lock_file.read_text()
    assert "# filtered packages contribute only their listed paths\n" in text
    assert "# name version repo sha256 [paths=a,b]\n" in text
    assert (
        f"weston-clients 14.0.0-r1 main {hashlib.sha256(weston).hexdigest()} "
        "paths=usr/bin/weston-simple-shm\n" in text
    )
    assert al.format_lock(al.parse_lock(text)) == text

    # `files` subcommand still prints 3 columns for fetch/mirror scripts.
    files_proc = _alpine_lock("files", "--lock", str(lock_file), check=True)
    lines = [line.split() for line in files_proc.stdout.splitlines()]
    assert len(lines) == 2 and all(len(cols) == 3 for cols in lines)

    # Missing, directory, symlink, hardlink and FIFO filtered paths fail at lock time too.
    bad_cases = [
        ("usr/bin/does-not-exist", "filtered path(s) not found in .apk: usr/bin/does-not-exist"),
        ("usr/bin", "filtered path 'usr/bin' is a directory, list its files"),
        (
            "usr/bin/weston-sym",
            "filtered path 'usr/bin/weston-sym' is a symlink, list its target instead",
        ),
        (
            "usr/bin/weston-hard",
            "filtered path 'usr/bin/weston-hard' is a hardlink, list its target instead",
        ),
        (
            "usr/bin/weston-fifo",
            "filtered path 'usr/bin/weston-fifo' is not a regular file",
        ),
    ]
    for listed, why in bad_cases:
        pkg_file.write_text(f"libfoo\nweston-clients:{listed}\n")
        bad = _alpine_lock(*args)
        assert bad.returncode == 1
        assert why in bad.stderr
    assert repo_dir.is_dir()


def test_gui_stage_missing_package_names_deps_gui(tmp_path):
    mini = tmp_path / "mini"
    mini.mkdir()
    lock = al.parse_lock(GUI_LOCK.read_text())
    (mini / ".version").write_text(lock.minirootfs)
    lock_path = tmp_path / "alpine-gui.lock"
    lock_path.write_text(GUI_LOCK.read_text())
    proc = _alpine_lock(
        "stage",
        "--lock",
        str(lock_path),
        "--apk-dir",
        str(tmp_path),
        "--minirootfs",
        str(mini),
        str(tmp_path / "stage"),
    )
    assert proc.returncode == 1 and "make deps-gui" in proc.stderr


# --- Transitive DT_NEEDED check over a staged image ---------------------------


def test_transitive_dt_needed_check_catches_dropped_library(tmp_path, capsys):
    root = tmp_path / "stage"
    (root / "lib").mkdir(parents=True)
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/lib").mkdir(parents=True)

    ld = root / "lib/ld-musl-x86_64.so.1"
    ld.write_bytes(_minimal_static_elf64())
    (root / "lib/libc.musl-x86_64.so.1").symlink_to("ld-musl-x86_64.so.1")
    app = root / "usr/bin/weston-simple-shm"
    app.write_bytes(_minimal_interp_elf64())
    libwl = root / "usr/lib/libwayland-client.so.0.23.1"
    libwl.write_bytes(_minimal_static_elf64())
    (root / "usr/lib/libwayland-client.so.0").symlink_to("libwayland-client.so.0.23.1")
    libffi = root / "usr/lib/libffi.so.8.1.4"
    libffi.write_bytes(_minimal_static_elf64())
    (root / "usr/lib/libffi.so.8").symlink_to("libffi.so.8.1.4")

    table = {
        ld: (None, ()),
        app: (
            rootfs.DEFAULT_INTERP,
            ("libwayland-client.so.0", "libc.musl-x86_64.so.1"),
        ),
        libwl: (None, ("libffi.so.8", "libc.musl-x86_64.so.1")),
        libffi: (None, ("libc.musl-x86_64.so.1",)),
    }

    closures = rootfs.check_transitive_dt_needed(root, read_elf=table.__getitem__)
    assert closures["usr/bin/weston-simple-shm"] == {
        "libwayland-client.so.0",
        "libffi.so.8",
        "libc.musl-x86_64.so.1",
    }

    # Explicit target list checks just that binary and its transitive closure.
    single = rootfs.check_transitive_dt_needed(root, elfs=[app], read_elf=table.__getitem__)
    assert list(single) == ["usr/bin/weston-simple-shm"]
    assert single["usr/bin/weston-simple-shm"] == closures["usr/bin/weston-simple-shm"]

    # CLI `--transitive` works on a real minimal ELF64 with PT_INTERP.
    assert rootfs.main([str(app), "--rootfs-dir", str(root), "--transitive"]) == 0
    assert "weston-simple-shm ok (transitive needed=[])" in capsys.readouterr().out

    # Empty tree and non-regular explicit `elfs=` target are refused.
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="no ELF files found"):
        rootfs.check_transitive_dt_needed(empty, read_elf=table.__getitem__)
    with pytest.raises(ValueError, match="not a regular file"):
        rootfs.check_transitive_dt_needed(
            root, elfs=[root / "lib/libc.musl-x86_64.so.1"], read_elf=table.__getitem__
        )

    # Missing PT_INTERP is refused when required (and by CLI `--transitive`)
    # unless `--no-interp` is given.
    with pytest.raises(ValueError, match="missing PT_INTERP"):
        rootfs.check_transitive_dt_needed(
            root, elfs=[ld], require_interp=True, read_elf=table.__getitem__
        )
    assert rootfs.main([str(ld), "--rootfs-dir", str(root), "--transitive"]) == 1
    assert "missing PT_INTERP" in capsys.readouterr().err
    assert rootfs.main([str(ld), "--rootfs-dir", str(root), "--transitive", "--no-interp"]) == 0
    assert "ld-musl-x86_64.so.1 ok (transitive needed=[])" in capsys.readouterr().out

    # Dropping a transitive library (libffi) must fail loudly.
    (root / "usr/lib/libffi.so.8").unlink()
    with pytest.raises(ValueError, match="unresolved transitive DT_NEEDED 'libffi.so.8'"):
        rootfs.check_transitive_dt_needed(root, read_elf=table.__getitem__)

    # Restore libffi, break PT_INTERP -> fails loudly (function and CLI).
    (root / "usr/lib/libffi.so.8").symlink_to("libffi.so.8.1.4")
    ld.unlink()
    with pytest.raises(ValueError, match="unresolved PT_INTERP"):
        rootfs.check_transitive_dt_needed(root, read_elf=table.__getitem__)
    assert rootfs.main([str(app), "--rootfs-dir", str(root), "--transitive"]) == 1
    assert "unresolved PT_INTERP" in capsys.readouterr().err


# --- wl_probe case table parity with ARCHITECTURE.md --------------------------


def test_wl_probe_bad_cases_match_architecture_table():
    """wl_probe.c's BAD_CASES table equals ARCHITECTURE.md's rows, including W4."""
    src = WL_PROBE_SRC.read_text()
    block = re.search(
        r"static\s+const\s+struct\s+bad_case\s+BAD_CASES\[\]\s*=\s*\{(.*?)\};",
        src,
        re.DOTALL,
    )
    assert block is not None, "BAD_CASES[] table not found in wl_probe.c"
    body = re.sub(r"/\*.*?\*/|//[^\n]*", "", block[1], flags=re.DOTALL)
    rows = re.findall(r'\{\s*"(\w+)"\s*,\s*(\w+)\s*,\s*(?:true|false)\s*\}', body)
    assert rows
    probe_cases = [name for name, _ in rows]
    assert len(probe_cases) == len(set(probe_cases))
    for name, handler in rows:
        assert handler == f"bad_{name}", (name, handler)

    arch = ARCH_DOC.read_text()
    section = re.search(
        r"#### The GUI image and the probe \(I\).*?"
        r"[ \t]*\| Case \| What it sends \| Expected line \|\n"
        r"[ \t]*\|---\|---\|---\|\n"
        r"((?:[ \t]*\|[^\n]*\n)+)",
        arch,
        re.DOTALL,
    )
    assert section is not None, "probe case table not found in ARCHITECTURE.md"
    arch_cases: list[str] = []
    for line in section[1].splitlines():
        m = re.match(r"\s*\|\s*`([^`]+)`([^|]*)\|", line)
        assert m is not None, line
        arch_cases.append(m[1])

    # Pin the cycle error to wayland.xml independently of the case-table parity check.
    cycle = src.split("static int bad_cycle", 1)[1].split("static int bad_subsurfaces", 1)[0]
    assert "c->err_code != 1" in cycle
    assert probe_cases == arch_cases


# --- Fetch/mirror mapping, harness helpers & Makefile -------------------------


def test_fetch_and_mirror_default_to_alpine_gui_dir(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("fetch-alpine-packages.sh", "mirror-alpine-packages.sh", "alpine-lock.py"):
        shutil.copy2(REPO_ROOT / "tools" / name, tools / name)

    pkg = _apk([("usr/bin/weston-simple-shm", "f", b"\x7fELF", 0o755)])
    sha = hashlib.sha256(pkg).hexdigest()
    gui_dir = tmp_path / "build/deps/alpine-gui"
    gui_dir.mkdir(parents=True)
    (gui_dir / "weston-clients-14.0.0-r1.apk").write_bytes(pkg)
    (gui_dir / "stale.apk").write_bytes(b"stale")
    (tools / "alpine-gui.lock").write_text(
        f"# minirootfs 3.21.10\n"
        f"weston-clients 14.0.0-r1 community {sha} paths=usr/bin/weston-simple-shm\n"
    )

    dev_dir = tmp_path / "build/deps/alpine-packages"
    dev_dir.mkdir(parents=True)
    (dev_dir / "dev-only.apk").write_bytes(b"preserve dev")

    proc = subprocess.run(
        ["bash", "tools/fetch-alpine-packages.sh", "tools/alpine-gui.lock"],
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
    assert "1 already there, 1 stale removed" in proc.stdout
    assert (dev_dir / "dev-only.apk").read_bytes() == b"preserve dev"
    assert not (gui_dir / "stale.apk").exists()

    # mirror-alpine-packages.sh selects build/deps/alpine-gui and advises `make deps-gui`.
    (gui_dir / "weston-clients-14.0.0-r1.apk").unlink()
    gh_stub = tmp_path / "gh"
    gh_stub.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = release ] && [ "$2" = view ]; then echo "123 false"; exit 0; fi\n'
        'if [ "$1" = api ]; then exit 0; fi\n'
        "exit 1\n"
    )
    gh_stub.chmod(0o755)
    mirror = subprocess.run(
        ["bash", "tools/mirror-alpine-packages.sh", "upload", "tools/alpine-gui.lock"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        env={
            **os.environ,
            "LUMEN_PYTHON": sys.executable,
            "LUMEN_GH": str(gh_stub),
            "LUMEN_GH_RETRY_SLEEP": "0",
        },
    )
    assert mirror.returncode == 1
    assert "build/deps/alpine-gui/weston-clients-14.0.0-r1.apk is missing" in mirror.stderr
    assert "run `make deps-gui` first" in mirror.stderr


def test_require_gui_rootfs_and_copy_gui_rootfs(tmp_path, monkeypatch):
    monkeypatch.setattr(lumen_harness, "BUILD_DIR", tmp_path)
    monkeypatch.delenv("CI", raising=False)
    with pytest.raises(pytest.skip.Exception, match="make rootfs-gui"):
        lumen_harness.require_gui_rootfs()

    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(lumen_harness.sys, "platform", "linux")
    with pytest.raises(pytest.fail.Exception, match="make rootfs-gui"):
        lumen_harness.require_gui_rootfs()

    master = tmp_path / "alpine-gui.ext4"
    master.write_bytes(b"gui image bytes" * 100)
    assert lumen_harness.require_gui_rootfs() == master

    dest = rootfs.copy_gui_rootfs(tmp_path / "run", src=master)
    assert dest == tmp_path / "run" / "alpine-gui.ext4"
    assert dest.read_bytes() == master.read_bytes()
    with open(dest, "r+b") as f:
        f.write(b"mutated")
    assert master.read_bytes().startswith(b"gui image bytes")

    with pytest.raises(FileNotFoundError, match="make rootfs-gui"):
        rootfs.copy_gui_rootfs(tmp_path / "run2", src=tmp_path / "missing.ext4")


def test_make_gui_targets_and_run_gui_switch():
    for target in ("deps", "build", "test"):
        dry = subprocess.run(
            ["make", "-n", "-B", "-C", str(REPO_ROOT), target],
            capture_output=True,
            text=True,
            check=False,
        )
        assert dry.returncode == 0, (target, dry.stderr)
        assert "mkrootfs-gui.sh" not in dry.stdout, target

    dry = subprocess.run(
        ["make", "-n", "-B", "-C", str(REPO_ROOT), "rootfs-gui"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert (
        "tools/fetch-alpine-packages.sh tools/alpine-gui.lock build/deps/alpine-gui" in dry.stdout
    )
    probe_lines = [line for line in dry.stdout.splitlines() if "wl_probe.c" in line]
    assert len(probe_lines) == 1
    assert "-Werror" in probe_lines[0]
    assert "-static" in probe_lines[0]
    assert "tools/linux-m12/wl_probe.c -o build/gui/wl_probe" in probe_lines[0]
    assert "tools/mkrootfs-gui.sh build/alpine-gui.ext4" in dry.stdout

    # `make run GUI=1` boots a copy so the guest never mutates the master image.
    run_gui = subprocess.run(
        ["make", "-n", "-C", str(REPO_ROOT), "run", "GUI=1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_gui.returncode == 0, run_gui.stderr
    assert "cp build/alpine-gui.ext4 build/run/alpine-gui.ext4" in run_gui.stdout.splitlines()
    assert "--rootfs build/run/alpine-gui.ext4" in run_gui.stdout
    assert "--rootfs build/alpine-gui.ext4" not in run_gui.stdout

    both = subprocess.run(
        ["make", "-n", "-C", str(REPO_ROOT), "run", "GUI=1", "ROOTFS=1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert both.returncode != 0
    assert "set either ROOTFS or GUI, not both" in both.stderr


# --- Determinism test 1: tools/mkrootfs-gui.sh on fixtures --------------------


def _mkrootfs_gui_tree(
    tmp_path: Path,
    *,
    probe_bytes: bytes | None = None,
    shm_bytes: bytes | None = None,
) -> Path:
    """A stub repository for mkrootfs-gui.sh with a whole library package, a
    filtered binary package carrying extra files and an unhandled install
    script, and a static ELF stub at build/gui/wl_probe."""
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    for name in (
        "mkrootfs-gui.sh",
        "alpine-image-lib.sh",
        "ext4-image.sh",
        "alpine-lock.py",
        "ext4-signed-hash.sh",
    ):
        shutil.copy2(REPO_ROOT / "tools" / name, repo / "tools" / name)
    (repo / "tools" / "harness").symlink_to(REPO_ROOT / "tools" / "harness")
    _stub_minirootfs(repo / "build/deps/alpine-minirootfs")

    apks = repo / "build/deps/alpine-gui"
    apks.mkdir(parents=True)
    lib_apk = _fixture_lib_apk()
    weston_apk = _fixture_weston_apk(
        shm_bytes=shm_bytes,
        scripts={".post-install": b"#!/bin/sh\necho skipped\n"},
    )
    (apks / "wayland-libs-client-1.23.1-r0.apk").write_bytes(lib_apk)
    (apks / "weston-clients-14.0.0-r1.apk").write_bytes(weston_apk)

    lock_text = (
        "# minirootfs 3.21.10\n"
        f"wayland-libs-client 1.23.1-r0 main {hashlib.sha256(lib_apk).hexdigest()}\n"
        f"weston-clients 14.0.0-r1 community {hashlib.sha256(weston_apk).hexdigest()} "
        "paths=usr/bin/weston-simple-shm\n"
    )
    (repo / "tools/alpine-gui.lock").write_text(lock_text)

    if probe_bytes is None:
        probe_bytes = _minimal_static_elf64()
    if probe_bytes:
        probe = repo / "build/gui/wl_probe"
        probe.parent.mkdir(parents=True, exist_ok=True)
        probe.write_bytes(probe_bytes)
        probe.chmod(0o755)
    return repo


def test_mkrootfs_gui_builds_the_same_image_twice_from_fixtures(tmp_path):
    """mkrootfs-gui.sh end to end on fixtures: two builds (plus a third under
    umask 077) give identical bytes, e2fsck -fn passes, only the filtered path
    is extracted, scripts of the filtered package are skipped and logged,
    /usr/local/bin/wl_probe is staged with mode 0755 and owner 0:0, the label
    and FIXED_UUID match, and every allocated inode has 0:0 ownership and fixed
    epoch times."""
    e2fsck, debugfs = _e2fsprogs()
    repo = _mkrootfs_gui_tree(tmp_path)
    first, second, masked = (
        tmp_path / "first.ext4",
        tmp_path / "second.ext4",
        tmp_path / "umask.ext4",
    )
    for out, mask in ((first, -1), (second, -1), (masked, 0o077)):
        proc = _mkrootfs_dev(repo, out, tmp_path, umask=mask, script="mkrootfs-gui.sh")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert (
            "mkrootfs-gui: install script skipped (filtered): weston-clients .post-install"
            in proc.stdout
        )
        assert "install script not run, reproduced" not in proc.stdout
        assert re.search(r"mkrootfs-gui: content \d+ MiB in \d+ inodes; image 6\d MiB", proc.stdout)

    assert first.read_bytes() == second.read_bytes()
    assert first.read_bytes() == masked.read_bytes()
    rootfs.e2fsck_check(first, e2fsck=e2fsck)

    usr_bin = rootfs.debugfs_names(first, "/usr/bin", tool=debugfs)
    assert "weston-simple-shm" in usr_bin
    assert "weston-flower" not in usr_bin
    assert "libwayland-client.so.0" in rootfs.debugfs_names(first, "/usr/lib", tool=debugfs)
    assert "share" not in rootfs.debugfs_names(first, "/usr", tool=debugfs)

    probe_stat = rootfs.debugfs(first, "stat /usr/local/bin/wl_probe", tool=debugfs)
    assert "Type: regular" in probe_stat
    assert "Mode:  0755" in probe_stat
    assert re.search(r"User:\s+0\s+Group:\s+0\b", probe_stat)

    stats = rootfs.debugfs(first, "stats", tool=debugfs)
    assert re.search(r"^Filesystem volume name:\s+lumen-gui$", stats, re.MULTILINE)
    assert re.search(rf"^Filesystem UUID:\s+{GUI_UUID}$", stats, re.MULTILINE)
    assert re.search(r"^Filesystem flags:\s+signed_directory_hash\s*$", stats, re.MULTILINE)
    assert "Mode:  01777" in rootfs.debugfs(first, "stat /tmp", tool=debugfs)
    assert "Mode:  0555" in rootfs.debugfs(first, "stat /proc", tool=debugfs)

    # Every allocated inode has 0:0 ownership and fixed epoch timestamps.
    inode_count = int(re.search(r"^Inode count:\s+(\d+)", stats, re.MULTILINE)[1])
    used = inode_count - int(re.search(r"^Free inodes:\s+(\d+)", stats, re.MULTILINE)[1])
    numbers = [2, *range(11, 11 + used + 16)]
    out = subprocess.run(
        [str(debugfs), "-f", "-", str(first)],
        input="".join(f"stat <{n}>\n" for n in numbers),
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout
    allocated = 0
    for block in out.split("debugfs: stat")[1:]:
        if re.search(r"^Links: 0\b", block, re.MULTILINE):
            continue
        allocated += 1
        assert re.search(r"^User:\s+0\s+Group:\s+0\b", block, re.MULTILINE), block
        times = re.findall(r"^\s*(c|a|m|cr)time: (0x[0-9a-f]+)", block, re.MULTILINE)
        assert {t for _, t in times} == {"0x6553f100"}, block
    # `used` counts the reserved inodes 1-10 too; only the root among them is stat'ed.
    assert allocated == used - 9

    assert not [p for p in tmp_path.iterdir() if p.name.startswith("lumen-rootfs-gui")]

    # Missing build/gui/wl_probe is an error, not a warning.
    (repo / "build/gui/wl_probe").unlink()
    missing_probe = _mkrootfs_dev(
        repo, tmp_path / "no-probe.ext4", tmp_path, script="mkrootfs-gui.sh"
    )
    assert missing_probe.returncode != 0
    assert "wl_probe not found" in missing_probe.stderr

    # A dynamic wl_probe (carrying PT_INTERP) fails mkrootfs-gui.sh's --no-interp check.
    (repo / "build/gui/wl_probe").write_bytes(_minimal_interp_elf64())
    (repo / "build/gui/wl_probe").chmod(0o755)
    dyn_probe = _mkrootfs_dev(repo, tmp_path / "dyn-probe.ext4", tmp_path, script="mkrootfs-gui.sh")
    assert dyn_probe.returncode != 0
    assert "expected no PT_INTERP" in dyn_probe.stderr

    # Broken PT_INTERP on weston-simple-shm fails mkrootfs-gui.sh's build-time --transitive check.
    bad_repo = _mkrootfs_gui_tree(
        tmp_path / "bad-shm", shm_bytes=_minimal_interp_elf64(b"/lib/missing-ld.so")
    )
    bad_shm = _mkrootfs_dev(bad_repo, tmp_path / "bad-shm.ext4", tmp_path, script="mkrootfs-gui.sh")
    assert bad_shm.returncode != 0
    assert "unresolved PT_INTERP" in bad_shm.stderr

    # Missing PT_INTERP on weston-simple-shm also fails the build-time --transitive check.
    static_repo = _mkrootfs_gui_tree(tmp_path / "static-shm", shm_bytes=_minimal_static_elf64())
    static_shm = _mkrootfs_dev(
        static_repo, tmp_path / "static-shm.ext4", tmp_path, script="mkrootfs-gui.sh"
    )
    assert static_shm.returncode != 0
    assert "missing PT_INTERP" in static_shm.stderr


# --- Determinism test 2 & ELF closure on the built image ----------------------


@pytest.fixture
def _gui_image():
    _built_or_skip(GUI_IMAGE, GUI_IMAGE.is_file(), "make rootfs-gui")


needs_image = pytest.mark.usefixtures("_gui_image")


@pytest.fixture(scope="module")
def gui_root(tmp_path_factory):
    """The built GUI image dumped into a directory tree without executing it."""
    _built_or_skip(GUI_IMAGE, GUI_IMAGE.is_file(), "make rootfs-gui")
    _, debugfs = _e2fsprogs()
    root = tmp_path_factory.mktemp("gui-root")
    proc = subprocess.run(
        [str(debugfs), "-R", f"rdump / {root}", str(GUI_IMAGE)],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "LC_ALL": "C"},
    )
    errors = [
        line
        for line in proc.stderr.splitlines()
        if line
        and not line.startswith("debugfs ")
        and "Operation not permitted while changing ownership" not in line
    ]
    assert proc.returncode == 0 and not errors, proc.stderr
    return root


def test_gui_image_passes_e2fsck_and_resolves_all_elfs(gui_root):
    """The built GUI image passes e2fsck -fn, carries weston-simple-shm and
    static wl_probe (mode 0755, owner 0:0, and not weston-clients' unfiltered
    binaries), and every ELF in the image resolves its transitive DT_NEEDED
    closure inside the image."""
    e2fsck, debugfs = _e2fsprogs()
    rootfs.e2fsck_check(GUI_IMAGE, e2fsck=e2fsck)

    assert (gui_root / "usr/bin/weston-simple-shm").is_file()
    assert (gui_root / "usr/local/bin/wl_probe").is_file()
    assert not (gui_root / "usr/bin/weston-flower").exists()

    probe_stat = rootfs.debugfs(GUI_IMAGE, "stat /usr/local/bin/wl_probe", tool=debugfs)
    assert "Type: regular" in probe_stat
    assert "Mode:  0755" in probe_stat
    assert re.search(r"User:\s+0\s+Group:\s+0\b", probe_stat)

    # wl_probe is static (no PT_INTERP, no DT_NEEDED).
    probe_interp, probe_needed = rootfs.validate_dynamic_elf(
        gui_root / "usr/local/bin/wl_probe", gui_root, expect_interp=False
    )
    assert probe_interp is None and probe_needed == ()

    # Every ELF in the image resolves its full transitive DT_NEEDED closure.
    closures = rootfs.check_transitive_dt_needed(gui_root)
    shm_deps = closures["usr/bin/weston-simple-shm"]
    assert "libwayland-client.so.0" in shm_deps
    assert any(lib.startswith("libffi.so.") for lib in shm_deps)
    assert "libc.musl-x86_64.so.1" in shm_deps


@needs_image
def test_gui_image_builds_the_same_twice(tmp_path):
    """Two fresh builds give identical bytes matching build/alpine-gui.ext4."""
    _openssl()
    first, second = tmp_path / "first.ext4", tmp_path / "second.ext4"
    for out in (first, second):
        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "tools/mkrootfs-gui.sh"), str(out)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
    assert al.sha256_file(first) == al.sha256_file(second)
    assert al.sha256_file(first) == al.sha256_file(GUI_IMAGE), "rebuild it: `make rootfs-gui`"
