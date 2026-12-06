"""Offline SDK integrity and archive boundary checks, without npm or downloads."""

import hashlib
import importlib.util
import io
import json
import os
import tarfile
from pathlib import Path

import pytest
from lumen_harness import REPO_ROOT


def loader():
    spec = importlib.util.spec_from_file_location(
        "agent_fetch", REPO_ROOT / "tools/lumen-agent/fetch.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def archive(path, *, dependency=False, extra=None):
    package = json.dumps(
        {
            "name": "@anthropic-ai/sdk",
            "version": "0.62.0",
            "dependencies": {"bad": "1"} if dependency else {},
        }
    ).encode()
    with tarfile.open(path, "w:gz") as tar:
        for name, data in [
            ("package/package.json", package),
            ("package/index.mjs", b"export default 1;\n"),
        ]:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
        if extra:
            tar.addfile(extra)


def test_sdk_stage_checks_hash_identity_and_preserves_bytes(tmp_path):
    fetch = loader()
    fetch.ROOT = tmp_path
    cached = tmp_path / "build/deps/agent/sdk-0.62.0.tgz"
    cached.parent.mkdir(parents=True)
    archive(cached)
    digest = hashlib.sha256(cached.read_bytes()).hexdigest()
    fetch.pin = lambda: ("@anthropic-ai/sdk", "0.62.0", digest)
    old = os.umask(0o077)
    try:
        fetch.stage(tmp_path / "stage")
    finally:
        os.umask(old)
    assert (tmp_path / "stage").stat().st_mode & 0o777 == 0o755
    assert (tmp_path / "stage/index.mjs").read_bytes() == b"export default 1;\n"
    assert (tmp_path / "stage/index.mjs").stat().st_mode & 0o777 == 0o644
    cached.write_bytes(cached.read_bytes() + b"tamper")
    with pytest.raises(ValueError, match="sha256"):
        fetch.stage(tmp_path / "bad")
    assert not (tmp_path / "bad").exists()


@pytest.mark.parametrize("kind", ["path", "symlink", "dependency", "version"])
def test_sdk_unpack_refuses_unlocked_content(tmp_path, kind):
    fetch = loader()
    member = None
    if kind == "path":
        member = tarfile.TarInfo("package/../../escape")
    if kind == "symlink":
        member = tarfile.TarInfo("package/link")
        member.type, member.linkname = tarfile.SYMTYPE, "/outside"
    blob = tmp_path / "sdk.tgz"
    archive(blob, dependency=kind == "dependency", extra=member)
    with pytest.raises(ValueError):
        fetch.unpack(blob, tmp_path / "stage", "0.63.0" if kind == "version" else "0.62.0")
    assert not (tmp_path / "escape").exists()


def test_sdk_lock_pins_downloaded_release():
    fetch = loader()
    assert fetch.pin() == (
        "@anthropic-ai/sdk",
        "0.62.0",
        "3175be62e271b44d569f00ca00e3908dbee1584fd57b5b01d3e9b7b82dca053f",
    )
    assert Path(fetch.LOCK).is_file()
