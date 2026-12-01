#!/usr/bin/env python3
"""Measure a runtime workload on Linux; VmPeak is a sampled per-process lower bound."""

from __future__ import annotations

import argparse
import json
import os
import re
import resource
import subprocess
import time
from pathlib import Path


def measure_workload(command: list[str]) -> dict:
    """Measure one workload in a fresh helper process (Linux rusage is in KiB).

    Do not poll/wait through Popen: that would reap the child before wait4 can
    capture its resource usage. RUSAGE_CHILDREN includes descendants only when
    their parents waited for them; ru_maxrss is a maximum, not a sum.
    """
    started = time.monotonic()
    proc = subprocess.Popen(command, start_new_session=True, env={**os.environ, "LC_ALL": "C"})
    peak = 0
    while True:
        peak = max(peak, sample_group(proc.pid))
        pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
        if pid:
            break
        time.sleep(0.01)
    elapsed = time.monotonic() - started
    proc.returncode = os.waitstatus_to_exitcode(status)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "wall_seconds": elapsed,
        "peak_rss_kib": max(usage.ru_maxrss, children.ru_maxrss),
        "peak_rss_method": "Linux kernel ru_maxrss (KiB): maximum over direct child and waited-for descendants, not aggregate; RUSAGE_CHILDREN is cumulative for this measurement helper",
        "exit_status": proc.returncode,
        "workload_returncode": proc.returncode,
        "peak_va_kib_sampled": peak or None,
        "peak_va_method": "maximum per-process VmPeak across the workload process tree in its process group, sampled every 10ms; lower bound, not aggregate; exited processes and descendants leaving the group can be missed",
    }


def sample_group(group: int) -> int:
    """Inspect the entire workload's process group, including compiler children.

    Short-lived processes may escape sampling; this is not aggregate VA or
    an exact high-water mark. wait4/getrusage supply the kernel's peak RSS.
    """
    peak = 0
    for path in Path("/proc").glob("[0-9]*/status"):
        try:
            if os.getpgid(int(path.parent.name)) != group:
                continue
            match = re.search(r"^VmPeak:\s+(\d+) kB$", path.read_text(), re.MULTILINE)
            if match:
                peak = max(peak, int(match[1]))
        except (OSError, ProcessLookupError):
            continue
    return peak


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--image-size", type=int, required=True)
    parser.add_argument("--ram-gib", type=int, choices=(2, 4), required=True)
    parser.add_argument("--job-limit-seconds", type=int, default=3600)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    result = measure_workload(args.command)
    result.update(
        image_size_bytes=args.image_size,
        platform="native Linux x86_64 container (not a Lumen guest)",
        container_ram_gib=args.ram_gib,
        guest_ram_gib=None,
        guest_ram_note="2/4 GiB container trials are feasibility evidence only; guest RAM remains unmeasured until D gates",
        tcg="not measured; no extrapolation from native Linux",
        kvm="not measured; native Linux workload only",
        job_limit_seconds=args.job_limit_seconds,
        budget_seconds=args.job_limit_seconds / 3,
        fits_native_budget=result["exit_status"] == 0
        and result["wall_seconds"] <= args.job_limit_seconds / 3,
    )
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    raise SystemExit(result["workload_returncode"])


if __name__ == "__main__":
    main()
