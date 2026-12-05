"""Command line: `python -m lumen_harness {run,debug,audit,status,census}`."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import BUILD_DIR
from .qemu import QemuOptions, fresh_vars, host_audio_driver, qemu_args


def interactive(**options: Any) -> QemuOptions:
    """A machine someone uses (`make run`, `make debug`): with a virtio
    tablet, so the mouse moves the pointer in the window (drawn only once
    the tablet reports, so nothing changes until the mouse moves there)."""
    return QemuOptions(virtio_tablet=True, **options)


def run_options(
    iso: Path,
    vars_file: Path,
    headless: bool,
    sound: bool = False,
    rootfs: Path | None = None,
    snapstore: Path | None = None,
) -> QemuOptions:
    """`make run`'s machine: serial on the terminal (`interactive`), with
    virtio-sound on the host's audio when `sound` (`make run SOUND=1`), an
    optional virtio-blk disk when `rootfs` (`make run ROOTFS=1`), and an
    optional snapshot store when `snapstore` (`make run SNAP=1`)."""
    return interactive(
        iso=iso,
        vars_file=vars_file,
        headless=headless,
        serial="mon:stdio",  # Ctrl-A c reaches the QEMU monitor
        monitor=None,
        log_file=BUILD_DIR / "run/qemu.log",
        host_audio=host_audio_driver(sys.platform, os.environ) if sound else None,
        # So `random` works (QEMU's default CPU has no RDRAND).
        virtio_rng=True,
        blk_image=rootfs,
        snapstore_image=snapstore,
    )


def debug_options(iso: Path, vars_file: Path, batch: bool) -> QemuOptions:
    """`make debug`'s machine: paused for gdb, serial to a file
    (`interactive`)."""
    return interactive(
        iso=iso,
        vars_file=vars_file,
        headless=batch,
        serial=f"file:{BUILD_DIR / 'debug/serial.log'}",
        log_file=BUILD_DIR / "debug/qemu.log",
        gdb=True,
        accel="tcg",  # gdb breakpoints are most reliable under TCG
    )


def cmd_run(a: argparse.Namespace) -> int:
    rootfs = getattr(a, "rootfs", None)
    if rootfs is not None and not rootfs.is_file():
        raise SystemExit(f"rootfs image not found: {rootfs} (run `make rootfs` first)")
    snapstore = getattr(a, "snapstore", None)
    if snapstore is not None and not snapstore.is_file():
        raise SystemExit(
            f"snapshot store image not found: {snapstore} (run `tools/mksnapstore.py` first)"
        )
    opts = run_options(
        a.iso,
        fresh_vars(BUILD_DIR / "run/OVMF_VARS.fd"),
        a.headless,
        a.sound,
        rootfs=rootfs,
        snapstore=snapstore,
    )
    args = qemu_args(opts)
    print("+", " ".join(args), file=sys.stderr)
    print("(serial is attached here; Ctrl-A x quits QEMU)", file=sys.stderr)
    rc = subprocess.call(args)
    if rc == 1 and a.sound:
        # (QEMU exits with 1 when it refuses its command line.)
        print(
            "(QEMU exited with 1; with SOUND=1, its audio driver may be missing (LUMEN_AUDIO=<driver> "
            "picks another; `qemu-system-x86_64 -audiodev help` lists them), or this QEMU has no "
            "virtio-sound-pci (8.2 or later))",
            file=sys.stderr,
        )
    return rc


def gdb_binary() -> str:
    """The gdb to run (override: LUMEN_GDB; unset or empty: `gdb`)."""
    return os.environ.get("LUMEN_GDB") or "gdb"


def find_gdb() -> str | None:
    """The gdb `make debug` would run (make debug's scenario checks with this;
    cmd_debug itself doesn't), resolved with `shutil.which` as subprocess finds it:
    a name on PATH, or a path (a relative one from the current directory; `make`
    runs from the repo root). None when LUMEN_GDB is unset or empty and there is no
    `gdb`: gdb is optional. A set LUMEN_GDB that can't be found raises ValueError
    naming it: someone asked for that gdb, so it's a setting to fix, not a missing
    tool (and not an OSError, which a missing QEMU binary or OVMF variable store
    raises)."""
    gdb = gdb_binary()
    found = shutil.which(gdb)
    if found is None and os.environ.get("LUMEN_GDB"):
        raise ValueError(
            f"LUMEN_GDB={gdb!r} not found or not executable (give a name on PATH or a path)"
        )
    return found


def gdb_command(kernel: Path, batch: bool) -> list[str]:
    """gdb invocation that attaches to QEMU's stub and stops at kmain."""
    cmd = [gdb_binary()]
    if batch:
        cmd += ["--batch", "-nx"]
    cmd += [
        str(kernel),
        "-ex", "set architecture i386:x86-64",
        "-ex", "target remote :1234",
        # `*kmain`: kmain's first instruction. Plain `kmain` stops after the
        # prologue, where the next instruction may belong to code inlined
        # into kmain (e.g. serial setup), and gdb then reports that frame.
        "-ex", "hbreak *kmain",
        "-ex", "continue",
    ]  # fmt: skip
    if batch:
        cmd += ["-ex", "bt", "-ex", "info registers rip", "-ex", "kill"]
    return cmd


def cmd_debug(a: argparse.Namespace) -> int:
    opts = debug_options(a.iso, fresh_vars(BUILD_DIR / "debug/OVMF_VARS.fd"), a.batch)
    (BUILD_DIR / "debug").mkdir(parents=True, exist_ok=True)
    qemu = subprocess.Popen(qemu_args(opts))
    print(f"QEMU paused, gdb stub on :1234, serial -> {BUILD_DIR / 'debug/serial.log'}")
    try:
        return subprocess.call(gdb_command(a.kernel, a.batch), timeout=120 if a.batch else None)
    finally:
        qemu.terminate()
        qemu.wait(timeout=10)


def cmd_audit(a: argparse.Namespace) -> int:
    from .audit import run_audit

    return run_audit([Path(p) for p in a.kernels])


def cmd_census(a: argparse.Namespace) -> int:
    from .census import run_census

    return run_census(a.repo, a.days)


def cmd_status(a: argparse.Namespace) -> int:
    from .status import run_status

    return run_status(write=a.write, check=a.check, tier=a.tier)


def cmd_merge_junit(a: argparse.Namespace) -> int:
    from .status import merge_junit

    return merge_junit(a.output, a.inputs)


def main() -> int:
    from .status import SELECTIONS

    p = argparse.ArgumentParser(prog="lumen_harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="boot with a window, serial on this terminal")
    r.add_argument("--iso", type=Path, required=True)
    r.add_argument("--headless", action="store_true", help="no window (e.g. over SSH)")
    r.add_argument(
        "--sound",
        action="store_true",
        help="virtio-sound through the host's audio (LUMEN_AUDIO: the QEMU audio driver)",
    )
    r.add_argument("--rootfs", type=Path, help="attach a raw disk image via virtio-blk")
    r.add_argument("--snapstore", type=Path, help="attach a snapshot store image via virtio-blk")
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("debug", help="boot paused under gdb")
    d.add_argument("--iso", type=Path, required=True)
    d.add_argument("--kernel", type=Path, required=True)
    d.add_argument("--batch", action="store_true", help="headless: stop at kmain, print bt, quit")
    d.set_defaults(func=cmd_debug)

    au = sub.add_parser("audit", help="check kernel code-generation flags")
    au.add_argument("kernels", nargs="+")
    au.set_defaults(func=cmd_audit)

    st = sub.add_parser("status", help="generate docs/STATUS.md from test results")
    st.add_argument("--tier", choices=SELECTIONS, help="default: pr for --check, all for --write")
    g = st.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    st.set_defaults(func=cmd_status)

    mj = sub.add_parser("merge-junit", help="merge sharded JUnit XML files into one report")
    mj.add_argument("output", type=Path)
    mj.add_argument("inputs", nargs="+", type=Path)
    mj.set_defaults(func=cmd_merge_junit)

    ce = sub.add_parser(
        "census",
        help="CI's red first attempts, failing tests, and RNG probe retries (needs gh)",
    )
    ce.add_argument("--days", type=int, default=7)
    ce.add_argument("--repo", help="owner/name (default: the current repository, through gh)")
    ce.set_defaults(func=cmd_census)

    a = p.parse_args()
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
