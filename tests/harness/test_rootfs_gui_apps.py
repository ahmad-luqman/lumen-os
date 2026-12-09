"""W4's pinned GTK cache staging and complete local install-script allowlist."""

import shutil

import pytest
from lumen_harness import REPO_ROOT
from test_rootfs_dev import al


def test_gui_apps_caches_copy_and_refuse_stale_inputs(tmp_path):
    caches = tmp_path / "caches"
    shutil.copytree(REPO_ROOT / "tools/gui-apps-caches", caches)
    lock = tmp_path / "apps.lock"
    shutil.copyfile(REPO_ROOT / "tools/alpine-gui-apps.lock", lock)
    stage = tmp_path / "stage"
    stage.mkdir()
    al.copy_gui_apps_caches(stage, lock, caches)
    for path in caches.rglob("*"):
        if path.is_file() and path.name != "VERSIONS":
            assert (stage / path.relative_to(caches)).read_bytes() == path.read_bytes()
    lock.write_text(lock.read_text() + "# stale\n")
    with pytest.raises(al.LockError, match="does not match"):
        al.copy_gui_apps_caches(stage, lock, caches)
    shutil.copyfile(REPO_ROOT / "tools/alpine-gui-apps.lock", lock)
    cache = caches / "usr/share/glib-2.0/schemas/gschemas.compiled"
    cache.write_bytes(b"corrupt")
    with pytest.raises(al.LockError, match="hash mismatch"):
        al.copy_gui_apps_caches(stage, lock, caches)


def test_gui_apps_install_scripts_are_pinned():
    lock = al.parse_lock((REPO_ROOT / "tools/alpine-gui-apps.lock").read_text())
    apk_dir = REPO_ROOT / "build/deps/alpine-gui-apps"
    if not apk_dir.is_dir():
        pytest.skip("apps APKs not present locally")
    seen = set()
    for pkg in lock.packages:
        path = apk_dir / pkg.filename
        assert al.sha256_file(path) == pkg.sha256
        for script, digest in al.split_apk(path.read_bytes()).scripts:
            assert (pkg.name, script, digest) in al.HANDLED_SCRIPTS
            seen.add(pkg.name)
    assert {
        "fontconfig",
        "gdk-pixbuf",
        "glib",
        "gtk+3.0",
        "gtk-update-icon-cache",
        "mkfontscale",
        "pango",
        "shared-mime-info",
    } <= seen


def test_require_gui_apps_rootfs(tmp_path, monkeypatch):
    import lumen_harness

    monkeypatch.setattr(lumen_harness, "BUILD_DIR", tmp_path)
    monkeypatch.delenv("CI", raising=False)
    with pytest.raises(pytest.skip.Exception, match="make rootfs-gui-apps"):
        lumen_harness.require_gui_apps_rootfs()
    image = tmp_path / "alpine-gui-apps.ext4"
    image.write_bytes(b"image")
    assert lumen_harness.require_gui_apps_rootfs() == image
