"""Small offline APK inputs shared by fixture and slirp harness tests."""

import gzip
import hashlib

import pytest
from netfix_fakes import archive


def _make_packages(root):
    payload = gzip.compress(archive({"usr/bin/hello": b"hello\n"}) + bytes(1024), mtime=0)
    info = (
        "pkgname = hello\npkgver = 1.0-r0\narch = x86_64\nsize = 6\n"
        "pkgdesc = local fixture\nlicense = MIT\ndepend = musl\ndepend = so:libc.musl-x86_64.so.1\n"
        "provides = cmd:hello=1.0-r0\ninstall_if = musl hello-helper\n"
        "provider_priority = 7\norigin = hello-source\nreplaces = old-hello\n"
        f"datahash = {hashlib.sha256(payload).hexdigest()}\n"
    ).encode()
    control = gzip.compress(archive({".PKGINFO": info}), mtime=0)
    blob = (
        gzip.compress(archive({".SIGN.RSA.upstream.pub": b"upstream"}), mtime=0) + control + payload
    )
    package = root / "hello-1.0-r0.apk"
    package.write_bytes(blob)
    lock = root / "packages.lock"
    lock.write_text(f"# minirootfs 3.21.10\nhello 1.0-r0 main {hashlib.sha256(blob).hexdigest()}\n")
    return {"lock": lock, "packages": root}


@pytest.fixture
def packages(tmp_path):
    return _make_packages(tmp_path)


@pytest.fixture(scope="module")
def packages_readonly(tmp_path_factory):
    """Module-scoped synthetic APK fixture; callers must not mutate its files."""
    return _make_packages(tmp_path_factory.mktemp("packages"))


@pytest.fixture(autouse=True)
def isolated_hw_profile(monkeypatch):
    """Harness defaults do not inherit a developer's hardware profile."""
    monkeypatch.delenv("LUMEN_HW_PROFILE", raising=False)
