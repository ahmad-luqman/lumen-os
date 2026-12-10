#!/usr/bin/env python3
"""The Alpine developer image's package lock (#344), and the helpers that build
the image from it.

    uv run --frozen python tools/alpine-lock.py lock    # by hand, when bumping
    uv run --frozen python tools/alpine-lock.py stage --lock L --apk-dir D --minirootfs M DEST
    uv run --frozen python tools/alpine-lock.py openssl  # locate and check OpenSSL >= 3
    uv run --frozen python tools/alpine-lock.py ca-store --lock L STAGE
    uv run --frozen python tools/alpine-lock.py size STAGE
    uv run --frozen python tools/alpine-lock.py files [--lock L]

`lock` reads Alpine v3.21's `APKINDEX.tar.gz` (`main`, then `community` for a
name `main` lacks), resolves the closure of `tools/alpine-packages.txt` through
`D:` dependencies, `p:` provides (`so:` and `cmd:` included) and `i:`
install-if rules, leaving out the minirootfs' packages (its
`lib/apk/db/installed`), downloads each `.apk` once to record its sha256, and
writes
`tools/alpine-packages.lock`. Each download is tied to the index before its
sha256 is recorded: its length to the index's `S:`, its control segment to
`C:` (a SHA-1 of that segment, not a file hash), and its data segment to the
`datahash` the control segment's `.PKGINFO` gives. It keeps the downloads in
`build/deps/alpine-packages/`, where `tools/fetch-alpine-packages.sh` would
put them.

`stage` and `size` serve `tools/mkrootfs-dev.sh`, `tools/mkrootfs-runtimes.sh`
and `tools/mkrootfs-gui.sh`, with any selected lock: `stage` checks every locked
`.apk`'s sha256, then extracts each one's data segment only (never its install
scripts; a package carrying any is refused unless `HANDLED_SCRIPTS` says how
the image reproduces them, or the package is filtered to listed `paths=...`,
in which case only those listed regular files are extracted (symlinks,
hardlinks and directories are refused) and its install scripts are
skipped) into a staged root; `size` works out the image's
size and inode count from the staged content, the same on every host. `files`
is `tools/fetch-alpine-packages.sh`'s: the lock, parsed and checked here, as
`mirror-path file sha256` lines (the path under an Alpine-layout mirror's
base URL), so the lock has one reader and the URL layout one writer.
`openssl` checks the host OpenSSL prerequisite; `ca-store` builds the fresh
CA bundle and links in configuration order, refusing subject-hash collisions
and local certificates rather than diverging from Alpine's trigger.

Standard library only, so the harness tests import it and `LUMEN_PYTHON` can
run it without uv (the tests' stub trees).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.request
import zlib
from collections import deque
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALPINE_BRANCH = "v3.21"
ARCH = "x86_64"
DEFAULT_MIRROR = "https://dl-cdn.alpinelinux.org/alpine"
DEFAULT_REPOS = ("main", "community")
LOCK_HEADER = "# tools/alpine-packages.lock: written by tools/alpine-lock.py; do not edit."
_SHA256 = re.compile(r"[0-9a-f]{64}")
# A package name or version: what apk accepts, and nothing a shell or a URL
# would read differently.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]*")
_VERSION = re.compile(r"[0-9][A-Za-z0-9._~]*-r[0-9]+")
_DEP = re.compile(r"(!?)([^<>=~!]+)(?:(<=|>=|=~|<|>|=|~)(.+))?")


class LockError(Exception):
    """A resolution, lockfile or archive that can't be used, with why."""


# --- Versions (apk-tools' ordering, as far as Alpine's packages use it) ------

_SUFFIX_RANK = {
    "alpha": 0,
    "beta": 1,
    "pre": 2,
    "rc": 3,
    "cvs": 5,
    "svn": 6,
    "git": 7,
    "hg": 8,
    "p": 9,
}
# No suffix sorts between `_rc` and `_cvs`: every key ends with it, so a
# version whose suffixes run out compares as having this one next.
_NO_SUFFIX = (4, 0)
_VERSION_PARTS = re.compile(
    r"(?P<nums>[0-9]+(?:\.[0-9]+)*)(?P<letter>[a-z]?)(?P<sufs>(?:_[a-z]+[0-9]*)*)"
    r"(?:~[0-9a-f]+)?(?:-r(?P<rev>[0-9]+))?"
)


def _version_key(version: str) -> tuple:
    """`version` as a tuple that sorts in apk's order (`vercmp`)."""
    m = _VERSION_PARTS.fullmatch(version)
    if m is None:
        raise LockError(f"can't compare version {version!r}")
    nums = tuple(int(n) for n in m["nums"].split("."))
    sufs = []
    for suf in filter(None, m["sufs"].split("_")):
        word = suf.rstrip("0123456789")
        if word not in _SUFFIX_RANK:
            raise LockError(f"unknown suffix _{word} in version {version!r}")
        sufs.append((_SUFFIX_RANK[word], int(suf[len(word) :] or 0)))
    sufs.append(_NO_SUFFIX)
    return nums, m["letter"], tuple(sufs), int(m["rev"] or 0)


def vercmp(a: str, b: str) -> int:
    """-1, 0 or 1 as `a` sorts before, with or after `b` in apk's order:
    numbers, then a letter, then `_alpha` < `_beta` < `_pre` < `_rc` < none
    < `_cvs` < `_svn` < `_git` < `_hg` < `_p`, then `-rN`. (apk compares a
    later segment with a leading zero as a decimal fraction; no constraint
    in the closure needs that.)"""
    ka, kb = _version_key(a), _version_key(b)
    return (ka > kb) - (ka < kb)


# --- APKINDEX and the installed database --------------------------------------


@dataclass(frozen=True)
class Dep:
    """One `D:` or `i:` atom: a name (maybe `so:` or `cmd:`), an optional
    version constraint, or a conflict (`!name`)."""

    name: str
    op: str | None = None
    version: str | None = None
    conflict: bool = False

    def allows(self, version: str | None) -> bool:
        """Whether a package or provide at `version` meets the constraint (a
        provide without a version meets only an unconstrained atom)."""
        if self.op is None:
            return True
        if version is None:
            return False
        if self.op == "~" or self.op == "=~":
            return version == self.version or version.startswith(
                tuple(self.version + c for c in ".-_")
            )
        c = vercmp(version, self.version)
        return {"=": c == 0, "<": c < 0, ">": c > 0, "<=": c <= 0, ">=": c >= 0}[self.op]

    def __str__(self) -> str:
        return ("!" if self.conflict else "") + self.name + (self.op or "") + (self.version or "")


def parse_dep(atom: str) -> Dep:
    m = _DEP.fullmatch(atom)
    if m is None or not m[2]:
        raise LockError(f"can't parse dependency {atom!r}")
    return Dep(m[2], m[3], m[4], bool(m[1]))


@dataclass
class Package:
    name: str
    version: str
    repo: str
    deps: tuple[Dep, ...] = ()
    provides: tuple[tuple[str, str | None], ...] = ()
    install_if: tuple[Dep, ...] = ()
    priority: int = 0
    checksum: str | None = None
    size: int | None = None

    @property
    def filename(self) -> str:
        return f"{self.name}-{self.version}.apk"

    def provided_version(self, name: str) -> str | None:
        """The version this package gives `name`: its own, or a provide's."""
        if name == self.name:
            return self.version
        return next((ver for pname, ver in self.provides if pname == name), None)

    def satisfies(self, dep: Dep) -> bool:
        if dep.name == self.name and dep.allows(self.version):
            return True
        return any(name == dep.name and dep.allows(ver) for name, ver in self.provides)


def parse_index(text: str, repo: str) -> dict[str, Package]:
    """An APKINDEX (or `lib/apk/db/installed`, the same format) by package
    name: blank-line separated stanzas of `X:value` lines; keys it doesn't
    use (file lists, maintainers) are skipped. A name listed at two
    versions (two origins' subpackages) keeps the higher, as apk picks."""
    packages: dict[str, Package] = {}
    for stanza in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        for line in stanza.splitlines():
            if len(line) >= 2 and line[1] == ":" and line[0] in "PVDpikCS":
                fields.setdefault(line[0], line[2:])
        if "P" not in fields:
            continue
        name, version = fields["P"], fields.get("V", "")
        if not _NAME.fullmatch(name) or not _VERSION.fullmatch(version):
            raise LockError(f"{repo}: bad package name or version {name!r} {version!r}")
        if name in packages and vercmp(packages[name].version, version) >= 0:
            continue
        provides = []
        for atom in fields.get("p", "").split():
            pname, _, pver = atom.partition("=")
            provides.append((pname, pver or None))
        packages[name] = Package(
            name=name,
            version=version,
            repo=repo,
            deps=tuple(parse_dep(a) for a in fields.get("D", "").split()),
            provides=tuple(provides),
            install_if=tuple(parse_dep(a) for a in fields.get("i", "").split()),
            priority=int(fields.get("k", "0")),
            checksum=fields.get("C"),
            size=int(fields["S"]) if "S" in fields else None,
        )
    return packages


_GLOB_CHARS = frozenset("*?[]")


def _parse_filter_paths(raw: str, where: str) -> tuple[str, ...]:
    """Parse a comma-separated list of literal relative paths for a filtered
    package. Globs, empty entries, whitespace, leading/trailing slashes, `.` or
    `..` segments, control paths and duplicates are refused."""
    if not raw:
        raise LockError(f"{where}: empty path filter")
    paths: list[str] = []
    seen: set[str] = set()
    for p in raw.split(","):
        if not p:
            raise LockError(f"{where}: empty path in filter {raw!r}")
        if any(ch in _GLOB_CHARS for ch in p):
            raise LockError(f"{where}: globs are not allowed in path filter: {p!r}")
        if any(ch.isspace() for ch in p):
            raise LockError(f"{where}: whitespace in path filter: {p!r}")
        try:
            parts = _safe_parts(p)
        except LockError as exc:
            raise LockError(f"{where}: {exc}") from None
        if "/".join(parts) != p:
            raise LockError(f"{where}: path must be a canonical relative path: {p!r}")
        if p in seen:
            raise LockError(f"{where}: duplicate path {p!r}")
        seen.add(p)
        paths.append(p)
    return tuple(paths)


def split_wanted(spec: str, where: str = "wanted") -> tuple[str, tuple[str, ...]]:
    """Split a wanted specification (`pkg` or `pkg:path,path`) into `(name, paths)`."""
    name, sep, raw_paths = spec.partition(":")
    if not _NAME.fullmatch(name):
        raise LockError(f"{where}: not a package name: {spec!r}")
    if not sep:
        return name, ()
    return name, _parse_filter_paths(raw_paths, where)


def parse_wanted(text: str, packages_file: str = "alpine-packages.txt") -> list[str]:
    """Parse the selected packages file: `name` or `name:path,path` per line, `#` comments."""
    specs: list[str] = []
    seen_names: set[str] = set()
    for n, line in enumerate(text.splitlines(), 1):
        word = line.split("#", 1)[0].strip()
        if not word:
            continue
        name, _ = split_wanted(word, f"{packages_file}:{n}")
        if name in seen_names:
            raise LockError(f"{packages_file}:{n}: {name} listed twice")
        seen_names.add(name)
        specs.append(word)
    if not specs:
        raise LockError(f"{packages_file} names no package")
    return specs


# --- Resolution ----------------------------------------------------------------


@dataclass(frozen=True)
class Resolution:
    packages: tuple[Package, ...]
    paths: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def repos(self) -> list[str]:
        """The repositories the packages came from, sorted."""
        return sorted({p.repo for p in self.packages})


def resolve(
    wanted: Sequence[str],
    available: dict[str, Package],
    installed: dict[str, Package],
    packages_file: str = "alpine-packages.txt",
) -> Resolution:
    """The packages `wanted` needs that `installed` doesn't have, from
    `available`, sorted by name.

    A dependency is met by an installed or already chosen package with that
    name or provide (its version constraint checked); otherwise by the
    available package of that name, or else by a provider of it: the
    highest `k:` priority, then a provide with a version over one without,
    then the highest version of what it provides (apk's order: isl26's
    `so:libisl.so.23=23.3.0` over isl25's 23.2.0),
    and a tie an error (name one in alpine-packages.txt to choose). Then,
    as apk does, every package whose `i:` atoms are all met joins, with its
    dependencies, until none does.
    An `i:` atom `!name` holds while nothing meets `name`, and must still
    hold in the result (an error otherwise). A conflict (`!name`) in a
    chosen or installed package's `D:` met by the result is an error, and
    so is an installed package too old or too new for an atom naming it.

    A filtered entry (`pkg:path,path`) locks `pkg` without following its
    dependencies, does not satisfy other packages' dependencies or
    `install_if` rules, and is left out of the `D:` conflict check in both
    directions (file clashes are still caught at extraction); another package
    needing a filtered package whole is an error."""
    chosen: dict[str, Package] = {}
    filtered: dict[str, tuple[str, ...]] = {}

    def met(dep: Dep) -> bool:
        return any(p.satisfies(dep) for p in (*installed.values(), *chosen.values()))

    def holds(atom: Dep) -> bool:
        """An `i:` atom: met, or for `!name`, not met."""
        return met(atom) != atom.conflict

    def candidate(dep: Dep, needed_by: str) -> Package:
        pkg = available.get(dep.name)
        if pkg is not None:
            if not dep.allows(pkg.version):
                raise LockError(
                    f"{needed_by} needs {dep}, but the index has {pkg.name}-{pkg.version}"
                )
            return pkg
        providers = [p for p in available.values() if p.satisfies(dep)]
        if not providers:
            raise LockError(f"{needed_by} needs {dep}, which no package provides")

        def rank(p: Package) -> tuple:
            v = p.provided_version(dep.name)
            return p.priority, v is not None, _version_key(v) if v is not None else ()

        providers.sort(key=rank, reverse=True)
        if len(providers) > 1 and rank(providers[0]) == rank(providers[1]):
            names = ", ".join(sorted(p.name for p in providers))
            raise LockError(
                f"{needed_by} needs {dep}, which {names} all provide: "
                f"name the one to use in {packages_file}"
            )
        return providers[0]

    queue: deque[tuple[Dep, str]] = deque()

    def choose(pkg: Package) -> None:
        chosen[pkg.name] = pkg
        queue.extend((d, pkg.name) for d in pkg.deps if not d.conflict)

    def drain() -> None:
        while queue:
            dep, needed_by = queue.popleft()
            if met(dep):
                continue
            if dep.name in filtered:
                raise LockError(
                    f"{needed_by} needs {dep.name} whole, but {packages_file} filters it"
                )
            # Unmet, so an installed package of that name is the wrong version.
            if (wrong := installed.get(dep.name)) is not None:
                raise LockError(
                    f"{needed_by} needs {dep}, but the minirootfs has {wrong.name}-{wrong.version}"
                )
            pkg = candidate(dep, needed_by)
            if pkg.name in filtered:
                raise LockError(
                    f"{needed_by} needs {pkg.name} whole, but {packages_file} filters it"
                )
            # An index package chosen already would have met `dep`; one the
            # minirootfs has at another version may provide it here.
            if pkg.name in installed:
                raise LockError(
                    f"{needed_by} needs {dep}, which {pkg.name}-{pkg.version} doesn't meet"
                )
            choose(pkg)

    # Also guards direct callers of resolve() that bypass parse_wanted().
    seen_wanted: set[str] = set()
    for spec in wanted:
        name, paths = split_wanted(spec, packages_file)
        if name in seen_wanted:
            raise LockError(f"{packages_file}: {name} listed twice")
        seen_wanted.add(name)
        if name in installed:
            if paths:
                raise LockError(
                    f"{packages_file} filters {name}, which is already in the minirootfs"
                )
            continue
        if name not in available:
            providers = sorted(p.name for p in available.values() if p.satisfies(Dep(name)))
            hint = f" ({', '.join(providers)} provide it: name one)" if providers else ""
            raise LockError(f"{packages_file} names {name}, which the index lacks{hint}")
        if paths:
            filtered[name] = tuple(sorted(paths))
            continue
        choose(available[name])
    drain()

    while True:
        for name in sorted(filtered):
            p = available[name]
            if p.install_if and all(holds(d) for d in p.install_if):
                raise LockError(
                    f"{name} joined by install_if whole, but {packages_file} filters it"
                )
        joining = [
            p
            for name, p in sorted(available.items())
            if p.install_if
            and name not in chosen
            and name not in installed
            and all(holds(d) for d in p.install_if)
        ]
        if not joining:
            break
        for pkg in joining:
            choose(pkg)
        drain()

    # A `!name` in `i:` was checked when its package joined; something that
    # joined later (or its dependencies) may meet name since. apk's solver
    # would leave the package out; this resolver refuses instead of guessing.
    for pkg in chosen.values():
        for atom in pkg.install_if:
            if atom.conflict and met(atom):
                raise LockError(
                    f"{pkg.name} joined by install_if, but {atom} no longer holds: "
                    f"name the packages to use in {packages_file}"
                )

    # Filtered packages are left out of the conflict check (in both directions);
    # file clashes are still caught at extraction.
    everything = (*installed.values(), *chosen.values())
    for pkg in everything:
        for dep in pkg.deps:
            if dep.conflict:
                clash = [p.name for p in everything if p.name != pkg.name and p.satisfies(dep)]
                if clash:
                    raise LockError(f"{pkg.name} conflicts with {dep.name} ({', '.join(clash)})")

    return Resolution(
        tuple(
            sorted(
                (*chosen.values(), *(available[name] for name in filtered)),
                key=lambda p: p.name,
            )
        ),
        filtered,
    )


def merge_repos(indexes: list[dict[str, Package]]) -> dict[str, Package]:
    """Several repositories' packages as one: an earlier repository's name
    hides a later one's (`main` before `community`)."""
    merged: dict[str, Package] = {}
    for index in indexes:
        for name, pkg in index.items():
            merged.setdefault(name, pkg)
    return merged


# --- The lockfile --------------------------------------------------------------


@dataclass(frozen=True)
class Locked:
    name: str
    version: str
    repo: str
    sha256: str
    paths: tuple[str, ...] = ()

    @property
    def filename(self) -> str:
        return f"{self.name}-{self.version}.apk"


@dataclass(frozen=True)
class Lock:
    minirootfs: str
    packages: tuple[Locked, ...]
    header: tuple[str, ...] = field(default=(), compare=False)


def parse_lock(text: str) -> Lock:
    """`tools/alpine-*.lock`: `#` header lines (one `# minirootfs <version>`),
    then `name version repo sha256 [paths=a,b]` lines, sorted by name, each
    name once."""
    minirootfs = None
    packages: list[Locked] = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("#"):
            words = line[1:].split()
            if words[:1] == ["minirootfs"]:
                if minirootfs is not None or len(words) != 2:
                    raise LockError(f"lock:{n}: a second or malformed minirootfs line")
                minirootfs = words[1]
            continue
        words = line.split()
        if len(words) not in (4, 5):
            raise LockError(
                f"lock:{n}: want `name version repo sha256` (optional `paths=a,b`), got {line!r}"
            )
        name, version, repo, sha = words[:4]
        paths: tuple[str, ...] = ()
        if len(words) == 5:
            if not words[4].startswith("paths="):
                raise LockError(
                    f"lock:{n}: want `name version repo sha256` (optional `paths=a,b`), got {line!r}"
                )
            paths = _parse_filter_paths(words[4][len("paths=") :], f"lock:{n}")
            if list(paths) != sorted(paths):
                raise LockError(f"lock:{n}: filtered paths are not sorted: {words[4]}")
        if not _NAME.fullmatch(name) or not _VERSION.fullmatch(version):
            raise LockError(f"lock:{n}: bad name or version {name!r} {version!r}")
        if repo not in DEFAULT_REPOS:
            raise LockError(f"lock:{n}: unknown repository {repo!r}")
        if not _SHA256.fullmatch(sha):
            raise LockError(f"lock:{n}: bad sha256 {sha!r}")
        if packages and name <= packages[-1].name:
            raise LockError(f"lock:{n}: {name} is out of order or listed twice")
        packages.append(Locked(name, version, repo, sha, paths))
    if minirootfs is None:
        raise LockError("lock: no `# minirootfs <version>` line")
    if not packages:
        raise LockError("lock: no packages")
    return Lock(
        minirootfs,
        tuple(packages),
        tuple(line for line in text.splitlines() if line.startswith("#")),
    )


def format_lock(
    resolution: Resolution | Lock,
    hashes: dict[str, str] | None = None,
    minirootfs: str | None = None,
    installed: int | None = None,
    indexes: dict[str, tuple[str, str]] | None = None,
    lock_file: str = "tools/alpine-packages.lock",
    packages_file: str = "tools/alpine-packages.txt",
) -> str:
    if isinstance(resolution, Lock):
        header = "\n".join(resolution.header)
        lock_file = re.search(r"^# (.+): written by", header, re.MULTILINE)[1]
        packages_file = re.search(r"the closure of (.+) less the", header)[1]
        installed = int(re.search(r"minirootfs' (\d+) packages", header)[1])
        indexes = {
            repo: (description, sha)
            for repo, description, sha in re.findall(
                r"#   (\S+)/" + ARCH + r"/APKINDEX.tar.gz (.+) sha256 (\S+)", header
            )
        }
        hashes = {p.name: p.sha256 for p in resolution.packages}
        minirootfs = resolution.minirootfs
        filtered = {p.name: p.paths for p in resolution.packages if p.paths}
        resolution = Resolution(resolution.packages, filtered)
    assert hashes is not None and indexes is not None
    has_filter = bool(resolution.paths)
    lines = [
        LOCK_HEADER.replace("tools/alpine-packages.lock", lock_file),
        f"# Alpine {ALPINE_BRANCH} {ARCH}, the closure of {packages_file} less the",
        f"# minirootfs' {installed} packages, resolved from:",
    ]
    for repo in resolution.repos:
        description, sha = indexes[repo]
        lines.append(f"#   {repo}/{ARCH}/APKINDEX.tar.gz {description} sha256 {sha}")
    if has_filter:
        lines.append("# filtered packages contribute only their listed paths")
    columns = (
        "# name version repo sha256 [paths=a,b]" if has_filter else "# name version repo sha256"
    )
    lines += [f"# minirootfs {minirootfs}", columns]
    for p in resolution.packages:
        suffix = (
            f" paths={','.join(resolution.paths[p.name])}" if p.name in resolution.paths else ""
        )
        lines.append(f"{p.name} {p.version} {p.repo} {hashes[p.name]}{suffix}")
    return "\n".join(lines) + "\n"


# --- .apk files ------------------------------------------------------------------

_CHUNK = 1 << 20


def gzip_members(data: bytes) -> list[bytes]:
    """The gzip members an `.apk` concatenates, each as its compressed bytes:
    a signed package's signature, control and data segments."""
    members = []
    pos = 0
    while pos < len(data):
        if data[pos : pos + 2] != b"\x1f\x8b":
            raise LockError(f"no gzip member at byte {pos}")
        d = zlib.decompressobj(wbits=31)
        tail = memoryview(data)[pos:]
        while not d.eof:
            if not tail:
                raise LockError(f"the gzip member at byte {pos} is truncated")
            d.decompress(tail, _CHUNK)  # the output, bounded, is dropped
            tail = d.unconsumed_tail
        end = len(data) - len(d.unused_data)
        members.append(data[pos:end])
        pos = end
    return members


def control_checksum(data: bytes) -> str:
    """The APKINDEX `C:` value for an `.apk`: `Q1` and the base64 SHA-1 of its
    control segment (the member before the data)."""
    members = gzip_members(data)
    if len(members) < 2:
        raise LockError("an .apk has at least a control and a data segment")
    return "Q1" + base64.b64encode(hashlib.sha1(members[-2]).digest()).decode()


def _member_names(member: bytes) -> list[str]:
    with tarfile.open(fileobj=io.BytesIO(member), mode="r:gz") as tar:
        return tar.getnames()


def _member_files(member: bytes) -> dict[str, bytes]:
    """A segment's regular files by name (a control segment's are small)."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(member), mode="r:gz") as tar:
        for m in tar:
            f = tar.extractfile(m) if m.isreg() else None
            if f is not None:
                files[m.name] = f.read()
    return files


@dataclass(frozen=True)
class ApkParts:
    """An `.apk` split once: the scripts its control segment carries
    (`.pre-install`, `.post-install`, `.trigger`, ...: what `stage` never
    runs), each with its content's sha256, and its data segment (a gzipped
    tar), already checked against `.PKGINFO`'s `datahash` when that is
    there (`has_datahash`)."""

    scripts: tuple[tuple[str, str], ...]
    data: bytes
    has_datahash: bool


def split_apk(data: bytes) -> ApkParts:
    """An `.apk`'s parts: the last gzip member is its data segment, after
    the control segment (`.PKGINFO`, the install scripts) and, when signed,
    the signature (`.SIGN.*`). Checked by what each holds, and the data
    segment by `.PKGINFO`'s `datahash` (its sha256: the index's `C:` covers
    only the control segment, so this is what ties the payload to it)."""
    members = gzip_members(data)
    if len(members) not in (2, 3):
        raise LockError(f"an .apk has 2 or 3 gzip members, this one {len(members)}")
    control = _member_files(members[-2])
    if ".PKGINFO" not in control:
        raise LockError("the .apk's control segment has no .PKGINFO")
    if len(members) == 3 and not all(n.startswith(".SIGN.") for n in _member_names(members[0])):
        raise LockError("the .apk's first segment isn't a signature")
    pkginfo = control.pop(".PKGINFO").decode("utf-8", "replace")
    hashes = re.findall(r"^datahash = ([0-9a-f]{64})$", pkginfo, re.MULTILINE)
    if len(hashes) > 1:
        raise LockError("the .apk's .PKGINFO gives two datahash lines")
    if hashes and hashlib.sha256(members[-1]).hexdigest() != hashes[0]:
        raise LockError("the .apk's data segment doesn't match its .PKGINFO datahash")
    scripts = tuple(sorted((n, hashlib.sha256(b).hexdigest()) for n, b in control.items()))
    return ApkParts(scripts, members[-1], bool(hashes))


def _safe_parts(name: str) -> list[str]:
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or name.startswith("/") or ".." in parts:
        raise LockError(f"unsafe path in .apk: {name!r}")
    if len(parts) == 1 and parts[0].startswith((".PKGINFO", ".SIGN.")):
        raise LockError(f"control file {name!r} in a data segment")
    return parts


def _real_parent(dest: Path, parts: list[str]) -> Path:
    """`dest/parts[:-1]`, refusing a symlink on the way (a write through one
    could leave the staged root)."""
    here = dest
    for part in parts[:-1]:
        here = here / part
        if here.is_symlink() or (here.exists() and not here.is_dir()):
            raise LockError(f"{here.relative_to(dest)} is not a directory")
        if not here.exists():
            here.mkdir(mode=0o755)
    return here


@dataclass(frozen=True)
class Extracted:
    """What `extract_data` wrote, in archive order (directories with a
    trailing `/`), which of the `replaceable` paths it replaced, and each
    directory's mode from the archive, for `apply_dir_modes` once every
    package is in."""

    written: tuple[str, ...]
    replaced: frozenset[str]
    dir_modes: dict[Path, int]


def apply_dir_modes(dir_modes: dict[Path, int]) -> None:
    """Directories' modes, deepest first: last, so a read-only directory
    (`usr/share/x` at 0555) never stops a later file going in."""
    for path, mode in sorted(dir_modes.items(), reverse=True):
        os.chmod(path, mode)


def _extracted_file(dest: Path, parts: list[str]) -> Path | None:
    """`dest/parts` if it is a regular file reached through real
    directories only (no symlink on the way, nor at the end: `os.link`
    would follow one, maybe out of the staged root), else None."""
    here = dest
    for part in parts[:-1]:
        here = here / part
        if here.is_symlink() or not here.is_dir():
            return None
    here = here / parts[-1]
    return None if here.is_symlink() or not here.is_file() else here


def _check_filter_members(tar_bytes: bytes, paths: Collection[str], where: str) -> None:
    """Verify every filtered path exists in `tar_bytes` and is a regular file.

    Shared by `cmd_lock` and `extract_data` so lock time and stage time apply
    the exact same checks and wording (missing paths, directories, symlinks,
    hardlinks, and special files). Every archive member is also checked with
    `_safe_parts`."""
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        members = {"/".join(_safe_parts(m.name)): m for m in tar}
    missing = [p for p in sorted(paths) if p not in members]
    if missing:
        raise LockError(f"{where}: filtered path(s) not found in .apk: {', '.join(missing)}")
    for wanted_path in sorted(paths):
        m = members[wanted_path]
        if m.isdir():
            raise LockError(
                f"{where}: filtered path {wanted_path!r} is a directory, list its files"
            )
        if m.issym() or m.islnk():
            kind = "symlink" if m.issym() else "hardlink"
            raise LockError(
                f"{where}: filtered path {wanted_path!r} is a {kind}, list its target instead"
            )
        if not m.isreg():
            raise LockError(f"{where}: filtered path {wanted_path!r} is not a regular file")


def extract_data(
    apk: ApkParts,
    dest: Path,
    replaceable: frozenset[str] = frozenset(),
    pending_modes: Mapping[Path, int] | None = None,
    only_paths: Collection[str] | None = None,
    where: str = ".apk",
) -> Extracted:
    """Extract an `.apk`'s data segment into `dest`. Stricter than apk,
    which overwrites any file no package owns: a path already in `dest` (the
    minirootfs', or another package's) is an error, unless both are
    directories or the path is in `replaceable` (the busybox applet links
    `stage` passes, the only unowned files the minirootfs has in the way).
    Each directory entry's archive mode is handed back (`Extracted.dir_modes`)
    for the caller to apply when every package is in (`apply_dir_modes`), so
    a read-only one can still be filled; one this call creates is made at
    0755 meanwhile. A directory an earlier package gave a mode
    (`pending_modes`, not yet applied) and this archive gives another is an
    error; one the minirootfs made takes the package's mode, as apk sets it
    (the minirootfs' own modes went through the umask of
    tools/fetch-deps.sh's extraction). When `only_paths` is given, only those
    exact regular files (and their ancestor directories) are extracted, and
    any listed path that is missing, a directory, a symlink, a hardlink, or a
    non-regular file is an error. Owners and times are left to
    mkrootfs-dev.sh."""
    pending = pending_modes or {}
    wanted: frozenset[str] | None = frozenset(only_paths) if only_paths is not None else None
    ancestors: set[str] = set()
    if wanted is not None:
        _check_filter_members(apk.data, wanted, where)
        for rel in wanted:
            segs = rel.split("/")
            for i in range(1, len(segs)):
                ancestors.add("/".join(segs[:i]))
    written = []
    replaced = set()
    dir_modes: dict[Path, int] = {}
    with tarfile.open(fileobj=io.BytesIO(apk.data), mode="r:gz") as tar:
        for m in tar:
            parts = _safe_parts(m.name)
            rel = "/".join(parts)
            if wanted is not None:
                if m.isdir():
                    if rel not in ancestors:
                        continue
                elif rel not in wanted:
                    continue
            parent = _real_parent(dest, parts)
            path = parent / parts[-1]
            if m.isdir():
                if path.is_symlink() or (path.exists() and not path.is_dir()):
                    raise LockError(f"{rel}: a directory over a file")
                mode = m.mode & 0o7777
                have = dir_modes.get(path, pending.get(path))
                if have is not None and have != mode:
                    raise LockError(f"{rel}/: mode {mode:04o}, but a package gave it {have:04o}")
                path.mkdir(mode=0o755, exist_ok=True)
                dir_modes[path] = mode
                written.append(rel + "/")
                continue
            if os.path.lexists(path):
                if rel not in replaceable or rel in replaced:
                    raise LockError(f"{rel} is already in the image")
                replaced.add(rel)
                path.unlink()
            if m.isreg():
                src = tar.extractfile(m)
                assert src is not None
                with open(path, "xb") as out:
                    shutil.copyfileobj(src, out, _CHUNK)
                os.chmod(path, m.mode & 0o7777)
            elif m.issym():
                os.symlink(m.linkname, path)
            elif m.islnk():
                target = _extracted_file(dest, _safe_parts(m.linkname))
                if target is None:
                    raise LockError(f"{rel}: hard link to {m.linkname}, not an extracted file")
                os.link(target, path, follow_symlinks=False)
            else:
                raise LockError(f"{rel}: a device node or FIFO, which the image doesn't take")
            written.append(rel)
    return Extracted(tuple(written), frozenset(replaced), dir_modes)


BUSYBOX = "/bin/busybox"
BUSYBOX_TRIGGER_DIRS = ("bin", "usr/bin", "sbin", "usr/sbin")


def owned_paths(installed_db: str) -> set[str]:
    """The paths `lib/apk/db/installed` says its packages own: each `R:`
    file under the `F:` directory before it."""
    owned = set()
    directory = ""
    for line in installed_db.splitlines():
        if line.startswith("F:"):
            directory = line[2:]
        elif line.startswith("R:"):
            owned.add(f"{directory}/{line[2:]}" if directory else line[2:])
        elif not line.strip():
            directory = ""
    return owned


def busybox_links(root: Path, owned: set[str]) -> set[str]:
    """The applet links busybox's trigger made (`busybox --install -s`):
    symlinks to /bin/busybox in the directories it watches that no package
    owns. apk lets a package's file replace one, since no package owns it,
    and the trigger, run again, makes links only where nothing is, so a
    replaced link stays replaced."""
    links = set()
    for d in BUSYBOX_TRIGGER_DIRS:
        here = root / d
        if not here.is_dir() or here.is_symlink():
            continue
        for entry in here.iterdir():
            rel = f"{d}/{entry.name}"
            if entry.is_symlink() and os.readlink(entry) == BUSYBOX and rel not in owned:
                links.add(rel)
    return links


# The triggers the minirootfs' packages may hold (`lib/apk/db/triggers`: a
# package's C: and the paths it watches), and what of busybox's trigger the
# image doesn't reproduce: `busybox --install -s` makes nothing new (the
# minirootfs has every link; `busybox_links`), but `depmod` for a modules
# directory, and bbsuid's and busybox-extras' installs, are left out, so a
# package bringing any of those paths is refused.
KNOWN_TRIGGERS = {
    "busybox": ("/bin", "/usr/bin", "/sbin", "/usr/sbin", "/lib/modules/*", "/usr/lib/modules/*")
}
BUSYBOX_UNREPRODUCED = ("lib/modules", "usr/lib/modules", "bin/bbsuid", "bin/busybox-extras")


def check_triggers(minirootfs: Path, installed: dict[str, Package]) -> None:
    """Every trigger the minirootfs holds is one `KNOWN_TRIGGERS` lists:
    the package its C: names, watching exactly those paths. Another one
    (a minirootfs bump's) fails, so nothing a trigger does goes missing
    from the image unnoticed."""
    path = minirootfs / "lib/apk/db/triggers"
    text = path.read_text() if path.is_file() else ""
    by_checksum = {p.checksum: p.name for p in installed.values() if p.checksum}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        checksum, *paths = line.split()
        name = by_checksum.get(checksum)
        if name is None or KNOWN_TRIGGERS.get(name) != tuple(paths):
            raise LockError(
                f"{path}:{n}: a trigger the image doesn't reproduce ({name or checksum}: "
                f"{' '.join(paths)}): work out what it does and add it to KNOWN_TRIGGERS"
            )


def sha256_file(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


# Install scripts the image reproduces statically: (package, script, the
# script's sha256) to how, printed by `stage`; `alpine-lock.py ca-store`
# reproduces the CA trigger. A lock bump
# that brings one, or changes a listed one, fails `stage` until it is worked
# out and listed here.
HANDLED_SCRIPTS: dict[tuple[str, str, str], str] = {
    (
        "ca-certificates",
        ".trigger",
        "2305936620ac8c79e6dfa9f1dec27626d99121f2ff64c7dca8bc061bacbb02c3",
    ): "alpine-lock.py ca-store assembles the CA bundle and subject-hash links on the host (#452)",
    (
        "ca-certificates",
        ".post-deinstall",
        "9523860edc396093bd41270c6e33a569a30657e2ffd729829514ee6b6d54d652",
    ): "no package is removed from the fresh image; no broken CA links to clean (#452)",
    (
        "ruby",
        ".post-upgrade",
        "54cc3475aeed9c363fadad8b7d6ca506c557a384f38f98e26163c947510d313d",
    ): "only prints a notice for upgrades from Ruby <2.5; this is a fresh install (#452)",
    (
        "icu-data-en",
        ".post-install",
        "1b60012707d8e5c6735bbe4620a08335e019618b776462da11fe2574d4a3dba4",
    ): "only prints a notice pointing at icu-data-full for non-English locales (#581)",
    (
        "nodejs",
        ".post-upgrade",
        "c8583fb8e4a56334d1ecf10341ea5710b67b32954aa504a2691d507d1227454b",
    ): "only warns about a stale pre-split npm package on upgrade; this is a fresh install (#581)",
    (
        "bash",
        ".post-install",
        "8d3f6002c8da057110c04bb8e823d2a90e555df1cec438833cd1768ef293bbf8",
    ): "only runs `add-shell /bin/bash`; busybox `su` checks /etc/shells for non-root users, which nothing Lumen runs invokes (#652)",
    (
        "bash",
        ".post-upgrade",
        "8d3f6002c8da057110c04bb8e823d2a90e555df1cec438833cd1768ef293bbf8",
    ): "the same `add-shell` script; this is a fresh install (#652)",
    (
        "bash",
        ".pre-deinstall",
        "c704907faf0ff83d5e6625bb8b1adbc7334eee9f0e78f76dd482aa7104507fa6",
    ): "no package is removed from the fresh image (#652)",
    (
        "fontconfig",
        ".trigger",
        "672cb2670f1085f515f5710e01c5a747830f14acc5fa20ded1fb7d46b282719d",
    ): "fontconfig caches copied from tools/gui-apps-caches by mkrootfs-gui-apps.sh (#698)",
    (
        "gdk-pixbuf",
        ".pre-deinstall",
        "fd84902f4a5b022ae744959f225edd0b63eed37b59510b4d34b39f282edb304a",
    ): "no packages are removed from the fresh image; loaders.cache copied from tools/gui-apps-caches by mkrootfs-gui-apps.sh (#698)",
    (
        "gdk-pixbuf",
        ".trigger",
        "2fd3cd1475ccecc0dfc532ff8e8d18ec8e453d89d4d90c0065fe4bd685080c3a",
    ): "loaders.cache copied from tools/gui-apps-caches by mkrootfs-gui-apps.sh (#698)",
    (
        "glib",
        ".trigger",
        "47a959a0b09988b921da0d5880e8f3cabe709890091337943a5a01702caa8567",
    ): "gschemas.compiled copied from tools/gui-apps-caches by mkrootfs-gui-apps.sh; gio modules not reproduced (empty directory) (#698)",
    (
        "gtk+3.0",
        ".post-deinstall",
        "f4878050feb35cde3f2b4ac30f3e052017a4a0fddae442ba2a273947761490dd",
    ): "no packages are removed from the fresh image; immodules.cache copied from tools/gui-apps-caches by mkrootfs-gui-apps.sh (#698)",
    (
        "gtk+3.0",
        ".trigger",
        "edc121ec3060526ab1570f09a54dea67d1c4b67d7d3e49f65534c87c2f101f64",
    ): "immodules.cache copied from tools/gui-apps-caches by mkrootfs-gui-apps.sh (#698)",
    (
        "gtk-update-icon-cache",
        ".trigger",
        "725f88f6562dfe1672fb26c24f87ab6272fae5af3e607aa2c4a0079b4fbdd421",
    ): "icon cache not reproduced; GTK scans the theme (#698)",
    (
        "mkfontscale",
        ".trigger",
        "7d6b49d96c7e0a5dee3882cd19f96c39194bdda1bbdee11e2efeb71deb443cd0",
    ): "mkfontscale not reproduced; X core fonts are unused (#698)",
    (
        "pango",
        ".pre-deinstall",
        "6fe4326d584998b025079e6dd9dda062c5e7c575192ffd81905b901305da247e",
    ): "no packages are removed from the fresh image; pango modules not reproduced; none in 1.54 (#698)",
    (
        "pango",
        ".trigger",
        "51f357708846c111f2d070f3ecb9f92d0cb66d93f4d654ee568b7f3658a5c355",
    ): "pango modules not reproduced; none in 1.54 (#698)",
    (
        "shared-mime-info",
        ".post-deinstall",
        "ff4d2b3e67576e02cc06ace8a16113f2839b656ebe1ffceea8f76b33c97140ea",
    ): "no packages are removed from the fresh image; shared-mime-info indexes copied (per-type description XML not reproduced) from tools/gui-apps-caches by mkrootfs-gui-apps.sh (#698)",
    (
        "shared-mime-info",
        ".trigger",
        "b68b78c1a662082c7c321649979c3884cbc8d89c7bf07e2dbc723c3d33bce723",
    ): "shared-mime-info indexes copied (per-type description XML not reproduced) from tools/gui-apps-caches by mkrootfs-gui-apps.sh (#698)",
}


# The trigger hash above pins only its wrapper, not the hook it invokes.
# Refuse new hooks or a changed certhash until their effects are reproduced.
CA_HOOK = "etc/ca-certificates/update.d/certhash"
CA_HOOK_SHA256 = "dcdcc8690bcb948d9cf90da1f3e6c504273bd13d560edc7482f141ff17acd76a"


def check_ca_hooks(dest: Path, *, required: bool) -> None:
    directory = dest / "etc/ca-certificates/update.d"
    if directory.is_symlink():
        raise LockError("ca-certificates update.d must be a directory, not a symlink")
    hooks = list(directory.iterdir()) if directory.exists() else []
    if required and not hooks:
        raise LockError(f"missing {CA_HOOK}")
    for hook in hooks:
        if (
            hook != dest / CA_HOOK
            or not stat.S_ISREG(hook.lstat().st_mode)
            or sha256_file(hook) != CA_HOOK_SHA256
        ):
            raise LockError(f"unhandled CA update hook: {hook.relative_to(dest)}")


@dataclass(frozen=True)
class Staged:
    """What `stage` did beyond extracting: the install scripts it let pass
    (`HANDLED_SCRIPTS`' entries, with how each is reproduced), the busybox
    applet links packages' files replaced, and any install scripts skipped
    because their package is filtered."""

    handled: tuple[tuple[str, str, str], ...]
    replaced: tuple[str, ...]
    skipped: tuple[tuple[str, str], ...] = ()


def stage(
    lock: Lock, apk_dir: Path, minirootfs: Path, dest: Path, deps_target: str = "deps-dev"
) -> Staged:
    """Every locked package's data into `dest` (the minirootfs already
    copied there), in lock order, once every `.apk` has matched its sha256
    and none carries a script `HANDLED_SCRIPTS` doesn't list. Each file is
    read once: the bytes hashed are the bytes extracted."""
    version_file = minirootfs / ".version"
    have = version_file.read_text().strip() if version_file.is_file() else None
    if have != lock.minirootfs:
        raise LockError(
            f"the lock was resolved against minirootfs {lock.minirootfs}, "
            f"but {minirootfs} has {have}: re-run tools/alpine-lock.py"
        )
    apks = []
    for pkg in lock.packages:
        path = apk_dir / pkg.filename
        if not path.is_file():
            raise LockError(f"{path} is missing: run `make {deps_target}`")
        data = path.read_bytes()
        got = hashlib.sha256(data).hexdigest()
        if got != pkg.sha256:
            raise LockError(
                f"{path}: sha256 {got}, the lock says {pkg.sha256}: run `make {deps_target}`"
            )
        apks.append((pkg, split_apk(data)))
    handled = []
    skipped = []
    for pkg, apk in apks:
        if pkg.paths:
            for script, _ in apk.scripts:
                skipped.append((pkg.name, script))
            continue
        for script, sha in apk.scripts:
            how = HANDLED_SCRIPTS.get((pkg.name, script, sha))
            if how is None:
                raise LockError(
                    f"{pkg.name} carries {script} (sha256 {sha}), which the image never runs: work "
                    "out what it does, reproduce it in alpine-lock.py ca-store and list it in "
                    "tools/alpine-lock.py's HANDLED_SCRIPTS"
                )
            handled.append((pkg.name, script, how))
    installed_db = (minirootfs / "lib/apk/db/installed").read_text()
    check_triggers(minirootfs, parse_index(installed_db, "installed"))
    owned = owned_paths(installed_db)
    links = frozenset(busybox_links(dest, owned))
    replaced: set[str] = set()
    dir_modes: dict[Path, int] = {}
    for pkg, apk in apks:
        out = extract_data(
            apk,
            dest,
            links - replaced,
            dir_modes,
            only_paths=pkg.paths or None,
            where=pkg.filename,
        )
        replaced |= out.replaced
        dir_modes |= out.dir_modes
    apply_dir_modes(dir_modes)
    for rel in BUSYBOX_UNREPRODUCED:
        if os.path.lexists(dest / rel):
            raise LockError(
                f"{rel} is in the image: busybox's trigger would act on it, which mkrootfs-dev.sh "
                "doesn't reproduce"
            )
    check_ca_hooks(dest, required=locks_ca_certificates(lock))
    return Staged(tuple(handled), tuple(sorted(replaced)), tuple(skipped))


# --- Fresh-install CA store ---------------------------------------------------------

OPENSSL_DIRS = ("/opt/homebrew/opt/openssl@3/bin", "/usr/local/opt/openssl@3/bin")


def locks_ca_certificates(lock: Lock) -> bool:
    """Whether the lock requires the CA package's trigger effects."""
    return any(p.name == "ca-certificates" and not p.paths for p in lock.packages)


def find_openssl(env: Mapping[str, str] | None = None) -> Path:
    """Find OpenSSL >= 3, honoring an explicit LUMEN_OPENSSL before Homebrew and PATH."""
    environ = os.environ if env is None else env
    override = environ.get("LUMEN_OPENSSL")
    if override:
        candidates = [override]
    else:
        candidates = [
            *(str(Path(d) / "openssl") for d in OPENSSL_DIRS),
            *(str(Path(d) / "openssl") for d in environ.get("PATH", "").split(os.pathsep) if d),
        ]
    failures: list[tuple[str, str]] = []
    for candidate in candidates:
        try:
            proc = subprocess.run(
                [candidate, "version"], capture_output=True, text=True, check=False
            )
        except OSError as exc:
            failures.append((candidate, str(exc)))
            continue
        version = re.match(r"OpenSSL (\d+)\.", proc.stdout)
        if proc.returncode == 0 and version and int(version[1]) >= 3:
            return Path(candidate)
        detail = proc.stderr.strip() or proc.stdout.strip() or "no version output"
        reason = (
            f"exit {proc.returncode}: {detail}"
            if proc.returncode
            else f"unsupported version: {detail}"
        )
        failures.append((candidate, reason))
    raise LockError(
        "OpenSSL >= 3 is required; install openssl@3 or set LUMEN_OPENSSL to its executable"
        + (f" (invalid LUMEN_OPENSSL={override!r})" if override else "")
        + "".join(f"\n  {candidate}: {reason}" for candidate, reason in failures)
    )


def ca_store(root: Path, lock: Lock, openssl: Path) -> None:
    """Build Alpine's fresh CA bundle, absolute PEM links and new-style hash links.

    Configured certificates stay in configuration order, including duplicates;
    duplicate fingerprints share one hash link. Local entries and subject-hash
    collisions are refused: Alpine's collision winner depends on directory order.
    """
    local = root / "usr/local/share/ca-certificates"
    if local.exists() and (entries := sorted(local.iterdir())):
        raise LockError(
            "usr/local/share/ca-certificates must be empty: "
            + ", ".join(entry.name for entry in entries)
        )
    conf = root / "etc/ca-certificates.conf"
    if not conf.is_file():
        if locks_ca_certificates(lock):
            raise LockError("missing etc/ca-certificates.conf for locked ca-certificates")
        return
    sources = [
        root / "usr/share/ca-certificates" / line
        for raw in conf.read_text(encoding="utf-8").splitlines()
        if (line := raw.strip()) and not line.startswith(("#", "!"))
    ]
    certs = root / "etc/ssl/certs"
    bundle = bytearray()
    fingerprints: set[str] = set()
    hash_sources: dict[str, Path] = {}
    for source in sources:
        name = "ca-cert-" + source.stem.replace(" ", "_") + ".pem"
        (certs / name).symlink_to("/" + source.relative_to(root).as_posix())
        body = source.read_bytes()
        # update-ca-certificates appends a newline after every source, even
        # one that already has a trailing newline.
        bundle.extend(body + b"\n")
        proc = subprocess.run(
            [str(openssl), "x509", "-in", str(source), "-noout", "-subject_hash", "-fingerprint"],
            capture_output=True,
            text=True,
            check=False,
        )
        lines = proc.stdout.splitlines()
        if proc.returncode or len(lines) != 2 or not re.fullmatch(r"[0-9a-f]{8}", lines[0]):
            raise LockError(f"OpenSSL could not hash {source}: {proc.stderr or proc.stdout}")
        value, fingerprint = lines
        if fingerprint not in fingerprints:
            if value in hash_sources:
                raise LockError(
                    f"CA subject-hash collision {value}: "
                    f"{hash_sources[value].relative_to(root)} and {source.relative_to(root)}"
                )
            (certs / f"{value}.0").symlink_to(name)
            hash_sources[value] = source
            fingerprints.add(fingerprint)
    if not bundle:
        raise LockError("no configured CA certificates")
    (certs / "ca-certificates.crt").write_bytes(bundle)


# --- Image size --------------------------------------------------------------------

BLOCK = 4096
MIB = 1 << 20
FREE_HEADROOM = 64 * MIB
INODE_HEADROOM = 4096
INODE_SIZE = 256


@dataclass(frozen=True)
class ImageSize:
    content: int
    inodes_used: int
    size_mib: int
    inodes: int


def image_size(stage_dir: Path, free_mib: int = 64) -> ImageSize:
    """The image's size and inode count from the staged tree, counted the
    same on every host: each regular file's length in whole 4 KiB blocks
    (hard links once), a block per directory and per symlink too long to
    sit in its inode (60 bytes or more); then free_mib (default 64) MiB and a
    quarter more inodes (at least 4096) for what the gates write, and room
    for the inode tables."""
    if not stage_dir.is_dir() or stage_dir.is_symlink():
        raise LockError(f"no staged tree at {stage_dir}")

    def unreadable(exc: OSError) -> None:
        raise exc

    content = 0
    inodes = 1
    seen: set[tuple[int, int]] = set()
    for dirpath, dirnames, filenames in os.walk(stage_dir, onerror=unreadable):
        for name in (*dirnames, *filenames):
            st = os.lstat(os.path.join(dirpath, name))
            if (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            inodes += 1
            if stat.S_ISREG(st.st_mode):
                content += -(-st.st_size // BLOCK) * BLOCK
            elif stat.S_ISDIR(st.st_mode) or (stat.S_ISLNK(st.st_mode) and st.st_size >= 60):
                content += BLOCK
    content += BLOCK  # the root directory
    total_inodes = inodes + max(inodes // 4, INODE_HEADROOM)
    size = content + free_mib * MIB + total_inodes * INODE_SIZE
    return ImageSize(content, inodes, -(-size // MIB), total_inodes)


# --- lock: network and command line --------------------------------------------------


def mirror_path(repo: str, filename: str) -> str:
    """Where a mirror laid out as Alpine's keeps a file, under its base URL:
    `lock` and tools/fetch-alpine-packages.sh both use it."""
    return f"{ALPINE_BRANCH}/{repo}/{ARCH}/{filename}"


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "lumen-alpine-lock"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def _read_index(blob: bytes, repo: str) -> tuple[dict[str, Package], str]:
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:

        def text(name: str) -> str:
            f = tar.extractfile(name)
            if f is None:
                raise LockError(f"{repo}: APKINDEX.tar.gz has no {name}")
            return f.read().decode()

        return parse_index(text("APKINDEX"), repo), text("DESCRIPTION").strip()


def cmd_lock(a: argparse.Namespace) -> int:
    wanted = parse_wanted(a.packages.read_text(), a.packages.name)
    version_file = a.minirootfs / ".version"
    db = a.minirootfs / "lib/apk/db/installed"
    if not version_file.is_file() or not db.is_file():
        raise LockError(f"no minirootfs in {a.minirootfs}: run `make deps`")
    installed = parse_index(db.read_text(), "installed")
    indexes: dict[str, tuple[str, str]] = {}
    parsed = []
    for repo in a.repo or DEFAULT_REPOS:
        url = f"{a.mirror}/{mirror_path(repo, 'APKINDEX.tar.gz')}"
        print(f"alpine-lock: reading {url}", file=sys.stderr)
        blob = _fetch(url)
        index, description = _read_index(blob, repo)
        indexes[repo] = (description, hashlib.sha256(blob).hexdigest())
        parsed.append(index)
    resolution = resolve(wanted, merge_repos(parsed), installed, a.packages.name)

    a.apk_dir.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for pkg in resolution.packages:
        # The index's size and control checksum (and the datahash the
        # control segment carries, checked by split_apk) are what tie a download to
        # the index: a stanza without them can't be locked.
        if pkg.checksum is None or pkg.size is None:
            raise LockError(f"{pkg.repo}: the index gives {pkg.name} no C: or S:")
        path = a.apk_dir / pkg.filename
        downloaded = not path.is_file()
        if downloaded:
            url = f"{a.mirror}/{mirror_path(pkg.repo, pkg.filename)}"
            print(f"alpine-lock: downloading {pkg.filename}", file=sys.stderr)
            data = _fetch(url)
        else:
            data = path.read_bytes()
        if len(data) != pkg.size:
            raise LockError(f"{pkg.filename}: {len(data)} bytes, the index says {pkg.size}")
        if control_checksum(data) != pkg.checksum:
            raise LockError(f"{pkg.filename}: its control segment doesn't match the index's C:")
        try:
            parts = split_apk(data)
        except LockError as exc:
            raise LockError(f"{pkg.filename}: {exc}") from None
        if not parts.has_datahash:
            raise LockError(f"{pkg.filename}: its .PKGINFO gives no datahash for the data segment")
        if pkg.name in resolution.paths:
            _check_filter_members(parts.data, resolution.paths[pkg.name], pkg.filename)
        if downloaded:
            tmp = path.with_suffix(".apk.part")
            tmp.write_bytes(data)
            tmp.replace(path)
        hashes[pkg.name] = hashlib.sha256(data).hexdigest()

    minirootfs = version_file.read_text().strip()
    a.lock.write_text(
        format_lock(
            resolution,
            hashes,
            minirootfs,
            len(installed),
            indexes,
            "tools/" + a.lock.name,
            "tools/" + a.packages.name,
        )
    )
    print(f"alpine-lock: {len(resolution.packages)} packages into {a.lock}", file=sys.stderr)
    return 0


_DEPS_TARGETS = {
    "alpine-runtimes.lock": "deps-runtimes",
    "alpine-gui.lock": "deps-gui",
    "alpine-gui-apps.lock": "deps-gui-apps",
}


def cmd_stage(a: argparse.Namespace) -> int:
    staged = stage(
        parse_lock(a.lock.read_text()),
        a.apk_dir,
        a.minirootfs,
        a.dest,
        _DEPS_TARGETS.get(a.lock.name, "deps-dev"),
    )
    for name, script, how in staged.handled:
        print(f"install script not run, reproduced: {name} {script}: {how}")
    for name, script in staged.skipped:
        print(f"install script skipped (filtered): {name} {script}")
    if staged.replaced:
        print(f"busybox applet links replaced: {' '.join(staged.replaced)}")
    return 0


def cmd_openssl(a: argparse.Namespace) -> int:
    print(find_openssl())
    return 0


def cmd_ca_store(a: argparse.Namespace) -> int:
    ca_store(a.stage, parse_lock(a.lock.read_text()), find_openssl())
    return 0


def copy_gui_apps_caches(stage: Path, lock: Path, caches: Path) -> None:
    """Verify the pinned lock and every cache before copying into a fresh stage."""
    if caches.is_symlink():
        raise LockError("GUI cache directory must not be a symlink")
    manifest = (caches / "VERSIONS").read_text()
    if f"(sha256 {sha256_file(lock)})" not in manifest:
        raise LockError("GUI cache VERSIONS does not match the apps lock")
    epoch = re.search(
        r"^FIXED_EPOCH=(\d+)$", (ROOT / "tools/ext4-image.sh").read_text(), re.MULTILINE
    )
    if epoch is None or f"font directories at mtime {epoch[1]}." not in manifest:
        raise LockError("GUI cache VERSIONS mtime does not match FIXED_EPOCH")
    generator = "tools/gen-gtk-caches.sh"
    if (
        f"# generator {generator} sha256 {sha256_file(ROOT / generator)}"
        not in manifest.splitlines()
    ):
        raise LockError("GUI cache VERSIONS does not match the generator")
    files = []
    for line in manifest.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split("  ", 1)
        if len(fields) != 2:
            raise LockError(f"malformed GUI cache VERSIONS line: {line}")
        digest, name = fields
        parts = _safe_parts(name)
        source = caches.joinpath(*parts)
        if (
            not _SHA256.fullmatch(digest)
            or not source.is_file()
            or any(caches.joinpath(*parts[:i]).is_symlink() for i in range(1, len(parts) + 1))
            or sha256_file(source) != digest
        ):
            raise LockError(f"GUI cache hash mismatch: {name}")
        files.append((source, parts))
    actual = {
        p.relative_to(caches).as_posix()
        for p in caches.rglob("*")
        if p.is_file() and p.name != "VERSIONS"
    }
    if actual != {"/".join(parts) for _, parts in files}:
        raise LockError("GUI cache VERSIONS must list every cache exactly")
    for source, parts in files:
        target = _real_parent(stage, parts) / parts[-1]
        if target.is_symlink():
            raise LockError(f"GUI cache destination is a symlink: {target}")
        shutil.copyfile(source, target)
        target.chmod(0o644)
    # ext4-image.sh normalizes all staged timestamps to the verified FIXED_EPOCH.


def cmd_gui_apps_caches(a: argparse.Namespace) -> int:
    copy_gui_apps_caches(a.stage, a.lock, ROOT / "tools/gui-apps-caches")
    return 0


def cmd_size(a: argparse.Namespace) -> int:
    s = image_size(a.stage, a.free_mib)
    for key in ("size_mib", "inodes", "content", "inodes_used"):
        print(f"{key}={getattr(s, key)}")
    return 0


def cmd_files(a: argparse.Namespace) -> int:
    for pkg in parse_lock(a.lock.read_text()).packages:
        print(mirror_path(pkg.repo, pkg.filename), pkg.filename, pkg.sha256)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="alpine-lock.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    lk = sub.add_parser("lock", help="resolve tools/alpine-packages.txt into the lock")
    lk.add_argument("--packages", type=Path, default=ROOT / "tools/alpine-packages.txt")
    lk.add_argument("--lock", type=Path, default=ROOT / "tools/alpine-packages.lock")
    lk.add_argument("--minirootfs", type=Path, default=ROOT / "build/deps/alpine-minirootfs")
    lk.add_argument("--apk-dir", type=Path, default=ROOT / "build/deps/alpine-packages")
    lk.add_argument("--mirror", default=DEFAULT_MIRROR)
    lk.add_argument("--repo", action="append", choices=DEFAULT_REPOS)
    lk.set_defaults(fn=cmd_lock)
    st = sub.add_parser("stage", help="extract every locked package's data into DEST")
    st.add_argument("--lock", type=Path, required=True)
    st.add_argument("--apk-dir", type=Path, required=True)
    st.add_argument("--minirootfs", type=Path, required=True)
    st.add_argument("dest", type=Path)
    st.set_defaults(fn=cmd_stage)
    ossl = sub.add_parser("openssl", help="check for OpenSSL >= 3 and print its path")
    ossl.set_defaults(fn=cmd_openssl)
    ca = sub.add_parser("ca-store", help="assemble the fresh-install CA trust store")
    ca.add_argument("--lock", type=Path, required=True)
    ca.add_argument("stage", type=Path)
    ca.set_defaults(fn=cmd_ca_store)
    gc = sub.add_parser("gui-apps-caches", help="verify and copy the pinned GTK caches")
    gc.add_argument("--lock", type=Path, required=True)
    gc.add_argument("stage", type=Path)
    gc.set_defaults(fn=cmd_gui_apps_caches)
    sz = sub.add_parser(
        "size", help="print size_mib=, inodes=, content= and inodes_used= lines for STAGE"
    )
    sz.add_argument("stage", type=Path)
    sz.add_argument("--free-mib", type=int, default=64)
    sz.set_defaults(fn=cmd_size)
    fl = sub.add_parser("files", help="print the lock's `mirror-path file sha256` lines")
    fl.add_argument("--lock", type=Path, default=ROOT / "tools/alpine-packages.lock")
    fl.set_defaults(fn=cmd_files)
    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except (LockError, OSError, tarfile.TarError, zlib.error) as exc:
        print(f"alpine-lock: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
