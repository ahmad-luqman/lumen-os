"""W4's pinned GTK cache staging and complete local install-script allowlist."""

import io
import os
import shutil
import tarfile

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
        if os.environ.get("CI"):
            pytest.fail("apps APKs required in CI; run make deps-gui-apps")
        pytest.skip("apps APKs not present locally")
    seen = set()
    seen_keys = set()
    staged_paths = set()
    for pkg in lock.packages:
        path = apk_dir / pkg.filename
        assert al.sha256_file(path) == pkg.sha256
        apk = al.split_apk(path.read_bytes())
        with tarfile.open(fileobj=io.BytesIO(apk.data), mode="r:gz") as archive:
            for member in archive:
                name = "/".join(al._safe_parts(member.name))
                if not pkg.paths or name in pkg.paths:
                    staged_paths.add(name)
        for script, digest in apk.scripts:
            assert (pkg.name, script, digest) in al.HANDLED_SCRIPTS
            seen.add(pkg.name)
            seen_keys.add((pkg.name, script, digest))
    assert {
        "fontconfig",
        "gdk-pixbuf",
        "glib",
        "gtk+3.0",
        "gtk-update-icon-cache",
        "mkfontscale",
        "pango",
        "shared-mime-info",
    } == seen
    # Mutant: remove/widen ncurses-terminfo's paths= filter in the apps lock.
    # Shared directory paths are identical; distinct spellings must never collide.
    assert len({path.casefold() for path in staged_paths}) == len(staged_paths)
    names = {p.name for p in lock.packages}
    assert seen_keys == {key for key in al.HANDLED_SCRIPTS if key[0] in names}


def test_require_gui_apps_rootfs(tmp_path, monkeypatch):
    import lumen_harness

    monkeypatch.setattr(lumen_harness, "BUILD_DIR", tmp_path)
    monkeypatch.delenv("CI", raising=False)
    with pytest.raises(pytest.skip.Exception, match="make rootfs-gui-apps"):
        lumen_harness.require_gui_apps_rootfs()
    image = tmp_path / "alpine-gui-apps.ext4"
    image.write_bytes(b"image")
    assert lumen_harness.require_gui_apps_rootfs() == image


@pytest.mark.parametrize(
    "mutant",
    [
        "extra",
        "missing",
        "source-link",
        "source-dir-link",
        "cache-dir-link",
        "target-link",
        "mode",
        "mtime",
        "generator",
        "malformed",
    ],
)
def test_gui_apps_cache_manifest_guards(tmp_path, mutant):
    # One-line mutants: remove exact-list, source/target symlink, chmod, epoch,
    # generator or malformed-line checks; accept a missing cache.
    caches = tmp_path / "caches"
    shutil.copytree(REPO_ROOT / "tools/gui-apps-caches", caches)
    stage = tmp_path / "stage"
    stage.mkdir()
    lock = REPO_ROOT / "tools/alpine-gui-apps.lock"
    rel = "usr/share/glib-2.0/schemas/gschemas.compiled"
    source = caches / rel
    target = stage / rel
    target.parent.mkdir(parents=True)
    manifest = caches / "VERSIONS"
    if mutant == "extra":
        (caches / "extra").write_bytes(b"extra")
    elif mutant == "missing":
        source.unlink()
    elif mutant == "source-link":
        saved = tmp_path / "saved"
        source.rename(saved)
        source.symlink_to(saved)
    elif mutant in {"source-dir-link", "cache-dir-link"}:
        # Mutants: scan only the leaf, or omit the cache-root symlink check.
        directory = source.parent if mutant == "source-dir-link" else caches
        saved = tmp_path / "saved-directory"
        directory.rename(saved)
        directory.symlink_to(saved, target_is_directory=True)
    elif mutant == "target-link":
        saved = tmp_path / "saved"
        saved.write_bytes(b"untouched")
        target.symlink_to(saved)
    elif mutant == "mode":
        source.chmod(0o600)
        target.write_bytes(b"old")
        target.chmod(0o600)
        al.copy_gui_apps_caches(stage, lock, caches)
        assert target.stat().st_mode & 0o777 == 0o644
        return
    elif mutant == "mtime":
        manifest.write_text(manifest.read_text().replace("mtime 1700000000", "mtime 1700000001"))
    elif mutant == "generator":
        manifest.write_text(
            manifest.read_text().replace("# generator tools/", "# generator stale/")
        )
    else:
        manifest.write_text(manifest.read_text() + "malformed\n")
    # Reject the source directory during path validation, before the exact-list check.
    reason = {
        "source-dir-link": "GUI cache hash mismatch",
        "cache-dir-link": "GUI cache directory must not be a symlink",
    }.get(mutant)
    with pytest.raises(al.LockError, match=reason):
        al.copy_gui_apps_caches(stage, lock, caches)
    if mutant == "target-link":
        assert saved.read_bytes() == b"untouched"


def test_mkrootfs_gui_apps_builds_the_same_image_twice_from_fixtures(tmp_path):
    """Mutants: random UUID, wrong label, no chmod or no FIXED_EPOCH normalization."""
    import re

    from lumen_harness import rootfs
    from test_rootfs_dev import _apk, _e2fsprogs, _mkrootfs_dev, _openssl
    from test_rootfs_gui import _minimal_interp_elf64, _mkrootfs_gui_tree

    e2fsck, debugfs = _e2fsprogs()
    _openssl()
    repo = _mkrootfs_gui_tree(tmp_path)
    for name in ("mkrootfs-gui-apps.sh", "gen-gtk-caches.sh"):
        shutil.copy2(REPO_ROOT / "tools" / name, repo / "tools" / name)
    caches = repo / "tools/gui-apps-caches"
    shutil.copytree(REPO_ROOT / "tools/gui-apps-caches", caches)
    apks = repo / "build/deps/alpine-gui-apps"
    apks.mkdir()
    directories = {"usr", "usr/bin", "usr/share/fonts", "usr/share/fonts/dejavu"}
    for path in caches.rglob("*"):
        if path.is_dir():
            directories.add(path.relative_to(caches).as_posix())
    payload = _apk(
        [(name, "d", None, 0o755) for name in sorted(directories)]
        + [
            (f"usr/bin/{name}", "f", _minimal_interp_elf64(), 0o755)
            for name in ("foot", "gtk3-demo")
        ]
    )
    apk = apks / "fixture-apps-1-r0.apk"
    apk.write_bytes(payload)
    lock = repo / "tools/alpine-gui-apps.lock"
    lock.write_text(f"# minirootfs 3.21.10\nfixture-apps 1-r0 main {al.sha256_file(apk)}\n")
    manifest = caches / "VERSIONS"
    manifest.write_text(
        manifest.read_text().replace(
            al.sha256_file(REPO_ROOT / "tools/alpine-gui-apps.lock"), al.sha256_file(lock)
        )
    )
    images = [tmp_path / f"{name}.ext4" for name in ("first", "second", "umask")]
    for image, mask in zip(images, (-1, -1, 0o077), strict=True):
        result = _mkrootfs_dev(repo, image, tmp_path, umask=mask, script="mkrootfs-gui-apps.sh")
        assert result.returncode == 0, result.stdout + result.stderr
    assert len({al.sha256_file(image) for image in images}) == 1
    rootfs.e2fsck_check(images[0], e2fsck=e2fsck)
    stats = rootfs.debugfs(images[0], "stats", tool=debugfs)
    assert re.search(r"^Filesystem volume name:\s+lumen-gui-apps$", stats, re.MULTILINE)
    assert re.search(
        r"^Filesystem UUID:\s+4c756d65-6e2d-3132-8000-000000000002$", stats, re.MULTILINE
    )
    for path in caches.rglob("*"):
        if path.is_file() and path.name != "VERSIONS":
            info = rootfs.debugfs(images[0], f"stat /{path.relative_to(caches)}", tool=debugfs)
            assert "Mode:  0644" in info
    for directory in ("/usr/share/fonts", "/usr/share/fonts/dejavu"):
        info = rootfs.debugfs(images[0], f"stat {directory}", tool=debugfs)
        assert re.search(r"mtime: 0x6553f100", info), info  # FIXED_EPOCH = 1700000000


def test_gui_apps_uuid_and_make_targets():
    """Mutants: duplicate UUID, drop cache/generator prerequisites, build apps in ordinary deps."""
    import re
    import subprocess

    uuids = []
    for script in (REPO_ROOT / "tools").glob("mkrootfs*.sh"):
        uuids += re.findall(r"^FIXED_UUID=(\S+)$", script.read_text(), re.MULTILINE)
    assert len(uuids) == len(set(uuids))
    makefile = (REPO_ROOT / "Makefile").read_text()
    rule = next(
        line for line in makefile.splitlines() if line.startswith("$(BUILD)/alpine-gui-apps.ext4:")
    )
    for prerequisite in (
        "tools/gen-gtk-caches.sh",
        "tools/gui-apps-caches",
        "$(BUILD)/gui/wl_probe",
        "$(BUILD)/deps/alpine-gui-apps/.lock",
    ):
        assert prerequisite in rule
    result = subprocess.run(
        ["make", "-n", "-B", "rootfs-gui-apps"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert (
        "tools/fetch-alpine-packages.sh tools/alpine-gui-apps.lock build/deps/alpine-gui-apps"
        in result.stdout
    )
    assert "tools/mkrootfs-gui-apps.sh build/alpine-gui-apps.ext4" in result.stdout
    result = subprocess.run(
        ["make", "-n", "-B", "deps"], cwd=REPO_ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert "alpine-gui-apps" not in result.stdout
