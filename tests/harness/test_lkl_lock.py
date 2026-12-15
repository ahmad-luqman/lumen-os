"""Offline release checks, with tiny source archives and an intercepted downloader."""

import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

import pytest
from lumen_harness import REPO_ROOT

TOOLS = REPO_ROOT / "tools"
SPEC = importlib.util.spec_from_file_location("lkl_lock", TOOLS / "lkl/lock.py")
lock = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lock)
BINS = ["lkl-boot", "lkl-disk", "lkl-disk-vfio-pci", "lkl-kunit"]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_lkl_lock_fields():
    inputs, asset = lock.load()
    assert inputs["commit"] == "642b93a78e92460fa95bb9fab0c9ed9565f3173d"
    assert re.fullmatch("[0-9a-f]{64}", inputs["source_sha256"])
    assert inputs["config"] == "defconfig"
    assert re.fullmatch(r"debian:trixie@sha256:([0-9a-f]{64}|TODO-LEAD)", inputs["builder"])
    assert re.fullmatch(r"\d{8}T\d{6}Z", inputs["snapshot"])
    assert asset == "TODO-LEAD" or re.fullmatch("[0-9a-f]{64}", asset)
    assert inputs["KBUILD_BUILD_TIMESTAMP"] == "Sat Dec 5 16:43:47 UTC 2026"
    assert inputs["SOURCE_DATE_EPOCH"] == "1796489027"
    assert inputs["KBUILD_BUILD_USER"] == "lumen"
    assert inputs["KBUILD_BUILD_HOST"] == "lkl"
    assert inputs["KBUILD_BUILD_VERSION"] == "1"
    for key, file in {
        "patch": "0001-vfio-pci-no-IOMMU-path.patch",
        "fragment": "config.fragment",
        "build": "build.sh",
        "bundle": "bundle.sh",
        "relink": "relink.sh",
        "kunit": "kunit.c",
        "lock_script": "lock.py",
    }.items():
        assert inputs[key + "_sha256"] == digest((TOOLS / "lkl" / file).read_bytes())


@pytest.fixture
def tools(tmp_path):
    here = tmp_path / "tools"
    shutil.copytree(TOOLS / "lkl", here / "lkl")
    shutil.copy(TOOLS / "lkl.lock", here)
    return here


def cli(tools: Path, *args, check=True):
    return subprocess.run(
        [sys.executable, tools / "lkl/lock.py", *args], capture_output=True, text=True, check=check
    )


def test_input_only_tag(tools):
    path = tools / "lkl.lock"
    inputs = tomllib.loads(path.read_text())["inputs"]
    expected = digest(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode())
    assert cli(tools, "tag").stdout.strip() == expected
    before = cli(tools, "inputs").stdout
    path.write_text(
        path.read_text().split("[asset]")[0] + f'[asset]\nsha256 = "{digest(b"new")}"\n'
    )
    assert cli(tools, "tag").stdout.strip() == expected
    assert cli(tools, "inputs").stdout == before
    path.write_text(
        path.read_text().replace('KBUILD_BUILD_USER = "lumen"', 'KBUILD_BUILD_USER = "other"')
    )
    assert cli(tools, "tag").stdout.strip() != expected


def test_reject_stale_input(tools):
    fragment = tools / "lkl/config.fragment"
    fragment.write_text(fragment.read_text() + "CONFIG_MMU=y\n")
    result = cli(tools, "tag", check=False)
    assert result.returncode != 0 and "stale fragment_sha256" in result.stderr


def test_docker_uses_pinned_builder(tools, tmp_path, monkeypatch):
    path = tools / "lkl.lock"
    inputs = tomllib.loads(path.read_text())["inputs"]
    image = "debian:trixie@sha256:" + digest(b"builder")
    path.write_text(path.read_text().replace(inputs["builder"], image))
    expected = cli(tools, "tag").stdout.strip()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(lock, "LOCK", path)
    monkeypatch.setattr(lock, "HERE", tools / "lkl")
    monkeypatch.setattr(sys, "argv", ["lock.py", "build"])

    def docker(args, *, check):
        assert check and args[:3] == ["docker", "run", "--rm"]
        assert args[-3:] == [image, "bash", "/inputs/lkl/build.sh"]
        assert args[args.index("--platform") + 1] == "linux/amd64"
        assert f"SNAPSHOT={inputs['snapshot']}" in args
        assert f"{path}:/inputs/lkl.lock:ro" in args
        assert f"{tools}/lkl:/inputs/lkl:ro" in args
        (out,) = (Path(arg.removesuffix(":/out")) for arg in args if arg.endswith(":/out"))
        (out / "lkl.tar.gz").write_bytes(b"built")

    monkeypatch.setattr(subprocess, "run", docker)
    lock.main()
    assert (tmp_path / "build/lkl" / expected / "lkl.tar.gz").read_bytes() == b"built"


def test_verify_asset_before_install(tmp_path, monkeypatch):
    path = tmp_path / "lkl.tar.gz"
    expected = digest(b"correct")
    tag = digest(b"inputs")
    payload = b"corrupt"
    calls = []

    def curl(args, *, check):
        assert check and args[0] == "curl"
        calls.append(args[-1])
        Path(args[args.index("-o") + 1]).write_bytes(payload)

    monkeypatch.setattr(subprocess, "run", curl)
    with pytest.raises(ValueError, match="TODO-LEAD"):
        lock.fetch(path, tag, "TODO-LEAD")
    assert not calls
    path.write_bytes(b"old")
    with pytest.raises(ValueError, match="sha256 mismatch"):
        lock.fetch(path, tag, expected)
    assert path.read_bytes() == b"old"
    payload = b"correct"
    lock.fetch(path, tag, expected)
    assert path.read_bytes() == payload
    lock.fetch(path, tag, expected)
    assert (
        calls
        == [f"https://github.com/ahmad-luqman/lumen-os/releases/download/{tag}/lkl.tar.gz"] * 2
    )


def put(archive, name, body):
    info = tarfile.TarInfo(name)
    info.size = len(body)
    archive.addfile(info, io.BytesIO(body))


@pytest.fixture
def release(tools, tmp_path):
    root = tmp_path / "release"
    src = root / "source"
    for directory in (src, root / "bin", root / "relink"):
        directory.mkdir(parents=True)
    for name in BINS:
        (root / "bin" / name).write_text(name)
        (root / "relink" / (name.removeprefix("lkl-") + "-in.o")).write_text(name)
    (root / "relink/tests-common-in.o").write_bytes(b"common")
    (root / "relink/liblkl.a").write_bytes(b"archive")
    (src / "kernel.config").write_bytes(b"kernel")
    with tarfile.open(src / "linux.tar", "w") as linux:
        put(linux, "linux/COPYING", b"upstream")
        put(linux, "linux/LICENSES/preferred/GPL-2.0", (tools / "lkl/GPL-2.0").read_bytes())
        put(linux, "linux/LICENSES/preferred/LGPL-2.1", b"lesser")
    path = tools / "lkl.lock"
    source = tomllib.loads(path.read_text())["inputs"]["source_sha256"]
    path.write_text(path.read_text().replace(source, digest((src / "linux.tar").read_bytes())))
    for package in ("glibc", "libmd"):
        folder = src / package
        folder.mkdir()
        (folder / "version").write_text(f"{package}=1")
        (folder / "copyright").write_text("notices")
        files = []
        for suffix in ("orig.tar.xz", "debian.tar.xz"):
            file = folder / f"{package}_1.{suffix}"
            body = file.name.encode()
            file.write_bytes(body)
            files.append(f" {digest(body)} {len(body)} {file.name}\n")
        (folder / f"{package}_1.dsc").write_text(
            f"Source: {package}\nVersion: 1\nChecksums-Sha256:\n" + "".join(files)
        )
    return root


def bundle(tools, release, out, *, check=True):
    return subprocess.run(
        ["bash", tools / "lkl/bundle.sh", release, out],
        capture_output=True,
        text=True,
        check=check,
    )


def test_corresponding_source_and_relink_bundle(tools, release, tmp_path):
    out = tmp_path / "lkl.tar.gz"
    bundle(tools, release, out)
    original = out.read_bytes()
    os.utime(release / "relink/liblkl.a", (1, 1))
    bundle(tools, release, out)
    assert out.read_bytes() == original
    with tarfile.open(out) as archive:
        assert archive.getnames() == sorted(archive.getnames())
        assert {member.mtime for member in archive} == {1796489027}

        def read(name):
            return archive.extractfile(name).read()

        assert read("GPL-2.0") == (tools / "lkl/GPL-2.0").read_bytes()
        assert b"GNU GENERAL PUBLIC LICENSE" in read("GPL-2.0")
        assert read("COPYING") == b"upstream"
        assert read("LGPL-2.1") == b"lesser"
        assert b"glibc under LGPL-2.1" in read("NOTICE")
        assert read("source/linux.tar") == (release / "source/linux.tar").read_bytes()
        for package in ("glibc", "libmd"):
            for suffix in ("dsc", "orig.tar.xz", "debian.tar.xz"):
                name = f"source/{package}/{package}_1.{suffix}"
                assert read(name) == (release / name).read_bytes()
        for name in lock.FILES.values():
            assert read("source/tools/lkl/" + name) == (tools / "lkl" / name).read_bytes()
        patch = read("source/tools/lkl/0001-vfio-pci-no-IOMMU-path.patch")
        changes = patch.split(b"diff --git ")[1:]
        assert len(changes) >= 5
        for change in changes:
            assert change.split()[0][2:] in read("NOTICE")
            assert b"+/* Modified for Lumen, 2026-12-15" in change
        assert read("relink/liblkl.a") == b"archive"
        assert read("relink/tests-common-in.o") == b"common"
        link = read("relink/relink.sh")
        assert b"x86_64-linux-gnu-gcc -static" in link
        assert b"tests-common-in.o liblkl.a" in link and b"-lrt -lpthread" in link
        for name in BINS:
            assert read("bin/" + name) == name.encode()
            assert read("relink/" + name[4:] + "-in.o") == name.encode()
    dest = tmp_path / "opt/lkl"
    lock.stage(out, dest, digest(original))
    assert sorted(p.name for p in dest.iterdir()) == BINS
    assert all(os.access(p, os.X_OK) and p.read_text() == p.name for p in dest.iterdir())


def test_incomplete_glibc_source_refused(tools, release, tmp_path):
    (release / "source/glibc/glibc_1.debian.tar.xz").write_bytes(b"bad")
    result = bundle(tools, release, tmp_path / "bad.tar.gz", check=False)
    assert result.returncode != 0 and "bad source file glibc_1.debian.tar.xz" in result.stderr


def test_stage_rejects_corruption_and_symlinks(tmp_path):
    path = tmp_path / "lkl.tar.gz"
    dest = tmp_path / "bin"
    with tarfile.open(path, "w:gz") as archive:
        link = tarfile.TarInfo("bin/lkl-boot")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../unexpected"
        archive.addfile(link)
    with pytest.raises(ValueError, match="sha256 mismatch"):
        lock.stage(path, dest, digest(b"wrong"))
    with pytest.raises(ValueError, match="missing regular bin/lkl-boot"):
        lock.stage(path, dest, digest(path.read_bytes()))
    assert not list(dest.iterdir())
