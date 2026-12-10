"""Host-side harness for Lumen: boots QEMU, scripts serial, compares screenshots."""

import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_DIR = REPO_ROOT / "build"


def rerun_dir() -> Path | None:
    """LUMEN_ARTIFACTS_DIR (relative to the repo root, or absolute), if set and
    non-empty: a re-run keeps its artifacts and its ktest.tap there, apart from
    the first run's (CI re-runs failed scenarios under TCG). Otherwise None.

    Raises ValueError if it names the first run's build/test-results or
    build/test-artifacts, which it exists to keep (compared ignoring case,
    as macOS file systems do)."""
    name = os.environ.get("LUMEN_ARTIFACTS_DIR")
    if not name:
        return None
    path = REPO_ROOT / name
    for first_run in ("test-results", "test-artifacts"):
        if str(path.resolve()).casefold() == str((BUILD_DIR / first_run).resolve()).casefold():
            raise ValueError(
                f"LUMEN_ARTIFACTS_DIR={name!r} is the first run's build/{first_run}: "
                "a re-run keeps apart from it (CI uses build/test-artifacts-tcg)"
            )
    return path


def artifacts_root() -> Path:
    """Where scenarios keep their artifacts: build/test-artifacts, or a
    re-run's own directory (`rerun_dir`)."""
    return rerun_dir() or BUILD_DIR / "test-artifacts"


def save_ktest_tap(text: str) -> Path:
    """Save the in-kernel tests' TAP where `make status` reads it
    (build/test-results/ktest.tap), or in a re-run's own directory
    (`rerun_dir`), so the first run's file (which the feature gate read for
    the CI job summary) survives. Returns the path."""
    path = (rerun_dir() or BUILD_DIR / "test-results") / "ktest.tap"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def artifact_dir(root: Path, nodeid: str) -> Path:
    """Where a test keeps its artifacts: `root/<module>/<test>`, from a pytest
    node ID: `tests/scenarios/test_crash.py::test_fault_produces_symbolized_report[pf]`
    -> `root/test_crash/test_fault_produces_symbolized_report_pf_`.

    The module is part of it because tests run side by side (pytest-xdist): two
    same-named tests in different files must not delete each other's files.
    (Only the file's stem is used, so two test files with one name in different
    directories would still share a directory. Today the fixture's users are
    tests/scenarios and tests/harness/test_artifacts.py, whose stems differ.)"""
    file, _, test = nodeid.partition("::")
    return root / Path(file).stem / re.sub(r"[^A-Za-z0-9_.-]+", "_", test)


def require_image(path: Path, hint: str) -> Path:
    """Skip locally when `path` hasn't been built; fail on Linux CI."""
    import pytest

    if not path.is_file():
        if path.is_relative_to(REPO_ROOT):
            shown = str(path.relative_to(REPO_ROOT))
        elif path.parent == BUILD_DIR:
            shown = f"build/{path.name}"
        else:
            shown = str(path)
        if os.environ.get("CI") and sys.platform == "linux":
            pytest.fail(f"{shown} is missing: run `{hint}` first")
        pytest.skip(f"no {shown} (run `{hint}`)")
    return path


def require_dev_rootfs() -> Path:
    """Skip locally when `build/alpine-dev.ext4` hasn't been built; fail on Linux CI."""
    return require_image(BUILD_DIR / "alpine-dev.ext4", "make rootfs-dev")


def require_gui_rootfs() -> Path:
    """Skip locally when `build/alpine-gui.ext4` hasn't been built; fail on Linux CI."""
    return require_image(BUILD_DIR / "alpine-gui.ext4", "make rootfs-gui")


def require_gui_apps_rootfs() -> Path:
    """Skip locally without the heavy apps image; fail if CI forgot to build it."""
    return require_image(BUILD_DIR / "alpine-gui-apps.ext4", "make rootfs-gui-apps")


def require_runtime_rootfs(path: Path | None = None) -> Path:
    """Skip locally when `build/alpine-runtimes.ext4` hasn't been built; fail on Linux CI."""
    return require_image(
        path if path is not None else BUILD_DIR / "alpine-runtimes.ext4",
        "make deps-runtimes rootfs-runtimes",
    )


# Heavy shard budget method (shared by `test_gui.py`, `test_runtimes.py`
# and `test_agent.py`): count each shard as the baseline heavy-job duration (total job time
# including build/setup) plus the worst-case watchdog sum of every gate added
# since that run, keeping every shard under 50 of `heavy.yml`'s 60 minutes.
# Baseline PR run 48002447020: shards 1-4 took 26.1 / 22.2 / 19.8 / 19.3 min.
# It includes gVisor, M10 D1-D4, and every gate placed so far:
# - shard 1: reclaim (`test_linux_vm.py`), chosen from measured durations (see its comment).
# - shard 2: MM scale (`test_mm_scale.py`).
# - shard 3: PTY gate (`test_gui.py`).
# - shard 4: `agent-heavy` (`test_agent.py`).
# Gates placed since run 48002447020: W4 foot/GTK on shard 4 (#698).
# Their combined boot/step watchdog budget is under 16 minutes. Reserve another
# 10 minutes for the W4 mirror check, APK fetch/verification, cache and image
# assembly steps (an allowance, not a measured duration): 19.3 + 16 + 10 < 50 min.
def require_heavy_shard(name: str, slot: int) -> None:
    """Run a non-gVisor heavy test once across `heavy.yml`'s KVM shards."""
    import pytest

    from .gvisor_guest import Shard

    raw = os.environ.get("LUMEN_GVISOR_SHARD", "").strip()
    if not raw:
        return
    shard = Shard.parse(raw)
    target = ((slot - 1) % shard.total) + 1
    if shard.index != target:
        pytest.skip(f"{name} runs on heavy shard {target}/{shard.total} (current: {shard})")
