"""Pure #583 transcript measurements and outcome/floor validation."""

import json
import re
from dataclasses import dataclass

from lumen_harness.crash import BEGIN
from lumen_harness.klog import OOM_FALLBACK_WARNING, OOM_KILL_WARNING
from lumen_harness.shell import split_logs

MIB = 1024**2
GIB = 1024**3
OBSERVATION_SECONDS = 1800
START_SECONDS = 180
OUTCOMES = (
    "returned",
    "capacity_kill",
    "boot_incomplete",
    "kernel_crash",
    "qemu_exit",
    "inconclusive_timeout",
    "start_timeout",
    "parse_error",
)


@dataclass(frozen=True)
class Probe:
    mode: str
    reservation: int | None = None
    expected: tuple[str, ...] = ()
    unavailable: tuple[str, ...] = ()

    def args(self, census):
        size = census if self.reservation == -1 else self.reservation
        return f"{self.mode} {size}" if size is not None else self.mode


PROBES = {
    "boot": Probe("boot", unavailable=("frame_init_ns", "largest_kernel_allocation_bytes")),
    **{
        name: Probe("sparse", size, ("reserve",), ("page_table_bytes",))
        for name, size in (
            ("sparse_census", -1),
            ("sparse_4g", 4 * GIB),
            ("sparse_8g", 8 * GIB),
            ("sparse_32g", 32 * GIB),
        )
    },
    "vmas": Probe("vmas", expected=("vma_fault_lookup",)),
    "churn": Probe("churn", expected=("mprotect",), unavailable=("isolated_shootdown_ns",)),
    "cache": Probe("cache", expected=("cache_read",), unavailable=("reclaimable_bytes",)),
    "fork": Probe("fork", expected=("fork", "exec_child", "exec_wait")),
}


def parse_exit(text):
    match = re.search(r"linux: /mm-scale exit=([^\n]+)", text)
    if not match:
        return None
    fields = {
        k: int(v, 16 if "0x" in v else 10)
        for k, v in re.findall(
            r"(exit|signal|leaked_frames|vector|error|rip|cr2)=(-?0x[0-9a-f]+|-?\d+)",
            "exit=" + match[1],
        )
    }
    if "exit" not in fields:
        return None
    fields["exit_code"] = fields.pop("exit")
    fields.setdefault("signal", None)
    if "non-canonical" in match[1]:
        fields["non_canonical_rip"] = True
    return fields


def boot_timeline(text):
    timeline = re.search(r"boot: timeline: ([^\n]+)", text)
    if timeline:
        return {"metric": "boot_timeline", "text": timeline[1]}
    return {"metric": "boot_timeline", "status": "unavailable", "reason": "timeline missing"}


def memory_phase(text):
    row = {
        "metric": "memory_phase_ns",
        "status": "unavailable",
        "reason": "timeline unavailable or missing marks",
    }
    timeline = re.search(r"boot: timeline: ([^\n]+)", text)
    if not timeline:
        return row
    marks = {}
    for name in ("symbols", "memory"):
        mark = re.search(rf"\b{name} \+(\d+)\.(\d{{3}}) ms( \(out of order\))?", timeline[1])
        if not mark or mark[3]:
            return row
        marks[name] = (int(mark[1]) * 1000 + int(mark[2])) * 1000
    if marks["memory"] < marks["symbols"]:
        return row
    return {
        "metric": "memory_phase_ns",
        "ns": marks["memory"] - marks["symbols"],
        "note": "microsecond resolution; includes map logging and stack subsystem init, not install_stacks",
    }


def _oom_victim(log):
    match = re.search(OOM_KILL_WARNING, log) or re.search(OOM_FALLBACK_WARNING, log)
    return int(match["victim"]) if match else None


def analyze(
    transcript,
    probe,
    *,
    reservation=None,
    file_bytes=None,
    timed_out=False,
    start_timeout=False,
    boot_incomplete=False,
    qemu_exit=None,
):
    """Return all rows, a closed-vocabulary outcome, and verdict errors."""
    text, logs = split_logs(transcript)
    rows, errors = [], []
    malformed = False
    for line in text.splitlines():
        if not line.startswith("MM_SCALE "):
            continue
        try:
            row = json.loads(line[len("MM_SCALE ") :])
            if not isinstance(row, dict) or not isinstance(row.get("metric"), str):
                raise TypeError("expected metric object")
            for key in (
                "bytes",
                "progress_bytes",
                "affinity_errno",
                "errno",
                "cached_kb",
                "free_kb",
                "available_kb",
                "flips",
                "cpus_requested",
                "readers",
                "vmas_intended",
                "pid",
                "exit_code",
                "signal",
            ):
                if key in row and row[key] is not None and type(row[key]) is not int:
                    raise TypeError(f"{key} must be an integer or null")
            if row.keys() & {"probe", "guest_mib", "accelerator"}:
                raise ValueError("guest supplied reserved context keys")
        except (ValueError, TypeError) as exc:
            malformed = True
            errors.append(str(exc))
            rows.append({"metric": "parse_error", "raw_line": line, "reason": str(exc)})
            continue
        rows.append(row)
    spec = PROBES[probe]
    starts = [r for r in rows if r["metric"] == "start"]
    outcome = "returned"
    if malformed:
        outcome = "parse_error"
    elif BEGIN in transcript or qemu_exit == 37:
        outcome = "kernel_crash"
    elif qemu_exit is not None:
        outcome = "qemu_exit"
    elif (probe != "boot" and not starts) or start_timeout:
        outcome = "start_timeout"
    elif boot_incomplete:
        outcome = "boot_incomplete"
    elif timed_out:
        outcome = "inconclusive_timeout"
    if outcome != "returned":
        errors.append(outcome)
    exit_fields = parse_exit(text)
    probe_pid = starts[0].get("pid") if starts else None
    capacity_kill = bool(
        probe in ("cache", "fork")
        and probe_pid is not None
        and any(_oom_victim(log) == probe_pid for log in logs)
        and exit_fields
        and exit_fields["exit_code"] == 137
        and exit_fields["signal"] == 9
        and not (exit_fields.keys() & {"vector", "rip", "cr2"})
    )
    if capacity_kill and outcome == "returned":
        outcome = "capacity_kill"
    if probe == "boot" and exit_fields is not None:
        errors.append("unexpected helper exit during boot")
    if probe != "boot":
        if not starts or starts[0].get("mode") != spec.mode:
            errors.append("missing or mismatched start mode")
        if spec.mode == "sparse" and starts and starts[0].get("bytes") != reservation:
            errors.append("start reservation mismatch")
        if exit_fields is None:
            errors.append("missing helper exit")
        elif "leaked_frames" not in exit_fields:
            errors.append("missing exit frame accounting")
        elif capacity_kill:
            pass
        elif (
            exit_fields["exit_code"] != 0
            or exit_fields["signal"] is not None
            or exit_fields.keys() & {"vector", "rip", "cr2"}
        ):
            errors.append("helper failed or faulted")
        by_metric = lambda metric: [r for r in rows if r["metric"] == metric]
        if not capacity_kill:
            if not by_metric("done"):
                errors.append("missing done")
            for metric in spec.expected:
                if not any(r.get("errno") == 0 for r in by_metric(metric)):
                    errors.append(f"missing successful {metric}")
            if spec.mode == "sparse" and not any(
                r.get("bytes") == reservation for r in by_metric("reserve")
            ):
                errors.append("reserve length mismatch")
            if probe == "churn":
                for cpus in (1, 4):
                    if not any(
                        r.get("errno") == 0
                        and r.get("complete") is True
                        and r.get("affinity_errno") == 0
                        and r.get("cpus_requested") == cpus
                        and (r.get("flips") or 0) > 0
                        and r.get("readers") == cpus - 1
                        for r in by_metric("mprotect")
                    ):
                        errors.append(f"missing complete churn {cpus}")
            if probe == "vmas" and {
                r.get("vmas_intended") for r in by_metric("vma_fault_lookup") if r.get("errno") == 0
            } != {2, 256, 2048, 8192, 16384}:
                errors.append("missing VMA counts")
            if probe == "fork" and not any(
                r.get("errno") == 0 and r.get("exit_code") == 0 and r.get("signal") is None
                for r in by_metric("exec_wait")
            ):
                errors.append("child exec failed")
    for r in rows:
        if r["metric"] in (
            "vma_setup",
            "churn_setup",
            "cache_open",
            "rss_setup",
            "vma_cleanup",
        ):
            errors.append("setup/cleanup failure")
        if r.get("errno", 0) not in (0, None) and r["metric"] != "memory":
            errors.append("operation errno")
        if r.get("complete") is False:
            errors.append("incomplete row")
        if r["metric"] == "exec_wait" and (
            r.get("errno") != 0 or r.get("exit_code") != 0 or r.get("signal") is not None
        ):
            errors.append("child exec failed")
    if probe == "cache":
        read = next((r for r in rows if r["metric"] == "cache_read"), {})
        after = next((r for r in rows if r.get("phase") == "after_read"), {})
        complete = (
            file_bytes is not None and read.get("bytes") == file_bytes and read.get("errno") == 0
        )
        if not complete and not capacity_kill:
            errors.append("cache read incomplete")
        if complete and after.get("cached_kb") is not None:
            rows.append(
                {
                    "metric": "cache_turnover_floor",
                    "bytes": read["bytes"] - after["cached_kb"] * 1024,
                    "note": "unique bytes minus ALL remaining cache; not reclaimable-now bytes",
                }
            )
        else:
            rows.append(
                {
                    "metric": "cache_turnover_floor",
                    "status": "unavailable",
                    "reason": "incomplete read or missing Cached",
                }
            )
    assert outcome in OUTCOMES
    rows.append(
        dict(
            metric="outcome",
            outcome=outcome,
            verdict="fail" if errors else "pass",
            reasons=errors.copy()
            + (["capacity kill; measurements are partial"] if outcome == "capacity_kill" else []),
            helper_done=any(r["metric"] == "done" for r in rows),
            qemu_exit=qemu_exit,
            **(exit_fields or {}),
        )
    )
    return rows, outcome, errors
