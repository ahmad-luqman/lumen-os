"""Deterministic #583 verdicts; no QEMU and no performance ceilings."""

import json

import pytest
from lumen_harness.crash import BEGIN
from lumen_harness.mm_scale import GIB, OUTCOMES, analyze, boot_timeline, memory_phase, parse_exit


def transcript(*rows, code=0, suffix=""):
    rows = [{"pid": 42, **r} if r.get("metric") == "start" else r for r in rows]
    return (
        "\n".join("MM_SCALE " + json.dumps(r) for r in rows)
        + f"\nlinux: /mm-scale exit={code}{suffix} leaked_frames=0\n"
    )


def sparse(*rows, code=0, suffix="", done=True):
    return transcript(
        {"metric": "start", "mode": "sparse", "bytes": 4 * GIB},
        *rows,
        *([{"metric": "done"}] if done else []),
        code=code,
        suffix=suffix,
    )


def result(text, **kwargs):
    return analyze(text, "sparse_4g", reservation=4 * GIB, **kwargs)


def test_exit_zero_without_done_fails():
    assert result(sparse({"metric": "reserve", "bytes": 4 * GIB, "errno": 0}, done=False))[2]


def test_exit_three_fails():
    assert result(sparse({"metric": "reserve", "bytes": 4 * GIB, "errno": 0}, code=3))[2] == [
        "helper failed or faulted"
    ]


@pytest.mark.parametrize(
    "code,suffix",
    [
        (0, " signal=11"),
        (0, " vector=14"),
        (139, " signal=11"),
        (139, " signal=11 vector=14 (page fault) error=0x4 rip=0x123 cr2=0x456"),
        (139, " signal=11 non-canonical rip=0x123"),
        (139, " signal=7 rip=0x123 cr2=0x456"),
    ],
)
def test_signal_and_fault_exit_fails(code, suffix):
    text = sparse({"metric": "reserve", "bytes": 4 * GIB, "errno": 0}, code=code, suffix=suffix)
    assert result(text)[2] == ["helper failed or faulted"]
    fields = parse_exit(text)
    assert fields["exit_code"] == code
    assert fields["leaked_frames"] == 0
    if "cr2" in suffix and "vector" in suffix:
        assert (
            fields["vector"] == 14
            and fields["rip"] == 0x123
            and fields["cr2"] == 0x456
            and fields["error"] == 4
        )


def test_crash_marker_fails():
    rows, outcome, errors = result(sparse() + BEGIN)
    assert errors and outcome == "kernel_crash" and rows[-1]["outcome"] == outcome


@pytest.mark.parametrize("text", ["", "linux: failed to load '/mm-scale': bad ELF\n"])
def test_missing_start_fails(text):
    rows, outcome, errors = result(text)
    assert errors and outcome == "start_timeout" and rows[-1]["outcome"] == outcome


def test_interleaved_log_parses():
    text = sparse({"metric": "reserve", "bytes": 4 * GIB, "errno": 0})
    text = text.replace('"reserve"', '"res[    1.000000] INFO  mm: hello\nerve"')
    assert not result(text)[2]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "boot: timeline: unavailable",
        "boot: timeline: symbols +1.000 ms",
        "boot: timeline: symbols +2.000 ms, memory +1.000 ms (out of order)",
        "boot: timeline: symbols +2.000 ms (out of order), memory +3.000 ms",
        "boot: timeline: symbols +2.000 ms, memory +1.000 ms",
    ],
)
def test_memory_phase_unavailable(text):
    assert memory_phase(text)["status"] == "unavailable"


def test_memory_phase_microsecond_resolution():
    assert memory_phase("boot: timeline: symbols +1.001 ms, memory +3.002 ms")["ns"] == 2001000


@pytest.mark.parametrize("error,passes", [(0, True), (12, False), (22, False)])
def test_sparse_capacity_errno(error, passes):
    assert (
        not result(sparse({"metric": "reserve", "bytes": 4 * GIB, "errno": error}))[2]
    ) == passes


@pytest.mark.parametrize(
    "size,error,cached,passes",
    [(10, 0, 0, False), (20, 5, 0, False), (20, 0, None, True), (20, 0, 1, True)],
)
def test_cache_read_and_turnover(size, error, cached, passes):
    text = transcript(
        {"metric": "start", "mode": "cache"},
        {"metric": "cache_read", "bytes": size, "errno": error},
        {"metric": "memory", "phase": "after_read", "cached_kb": cached},
        {"metric": "done"},
    )
    rows, _, errors = analyze(text, "cache", file_bytes=20)
    assert (not errors) == passes
    floor = next(r for r in rows if r["metric"] == "cache_turnover_floor")
    if passes and cached is not None:
        assert floor["bytes"] == -1004  # Never clamp a measured difference.
    else:
        assert floor["status"] == "unavailable"


@pytest.mark.parametrize(
    "child_code,has_child,signal",
    [
        (7, False, None),
        (6, False, None),
        (0, False, None),
        (0, True, None),
        (7, True, None),
        (6, True, None),
        (0, True, 9),
    ],
)
def test_fork_exec_requires_clean_child(child_code, has_child, signal):
    text = transcript(
        {"metric": "start", "mode": "fork"},
        {"metric": "fork", "errno": 0},
        *([{"metric": "exec_child", "errno": 0}] if has_child else []),
        {"metric": "exec_wait", "errno": 0, "exit_code": child_code, "signal": signal},
        {"metric": "done"},
    )
    assert (not analyze(text, "fork")[2]) == (child_code == 0 and has_child and signal is None)


@pytest.mark.parametrize(
    "raw",
    [
        "{bad",
        '{"metric":"reserve","probe":"evil"}',
        '{"metric":"reserve","guest_mib":1}',
        '{"metric":"reserve","accelerator":"evil"}',
        "null",
    ],
)
def test_parse_error_preserves_later_rows(raw):
    text = sparse({"metric": "reserve", "errno": 0, "bytes": 4 * GIB}).replace(
        'MM_SCALE {"metric": "done"}', "MM_SCALE " + raw + '\nMM_SCALE {"metric": "done"}'
    )
    rows, outcome, errors = result(text)
    assert errors and outcome == "parse_error"
    assert any(r["metric"] == "done" for r in rows)
    assert any(r.get("raw_line") == "MM_SCALE " + raw for r in rows)


@pytest.mark.parametrize(
    "facts,outcome",
    [
        ({"qemu_exit": 0}, "qemu_exit"),
        ({"qemu_exit": 37}, "kernel_crash"),
        ({"timed_out": True}, "inconclusive_timeout"),
    ],
)
def test_machine_failure_outcomes(facts, outcome):
    rows, got, errors = result(sparse(), **facts)
    assert errors and got == outcome and rows[-1]["outcome"] in OUTCOMES


def test_boot_uses_closed_outcomes():
    for facts in ({}, {"start_timeout": True}, {"boot_incomplete": True}, {"qemu_exit": 37}):
        rows, outcome, errors = analyze("", "boot", **facts)
        assert outcome in OUTCOMES and rows[-1]["outcome"] == outcome
        assert bool(errors) == bool(facts)
        assert rows[-1]["verdict"] == ("fail" if facts else "pass")
        assert rows[-1]["reasons"] == errors
        assert rows[-1]["helper_done"] is False
        if facts.get("boot_incomplete"):
            assert outcome == "boot_incomplete"


@pytest.mark.parametrize(
    "metric", ["vma_setup", "churn_setup", "cache_open", "rss_setup", "vma_cleanup"]
)
def test_setup_failure_fails(metric):
    assert result(
        sparse({"metric": metric, "errno": 12}, {"metric": "reserve", "errno": 0, "bytes": 4 * GIB})
    )[2]


def test_reservation_and_mode_must_match():
    text = sparse({"metric": "reserve", "errno": 0, "bytes": 4 * GIB})
    assert result(text.replace('"sparse"', '"churn"'))[2]
    assert result(text.replace(str(4 * GIB), "1"))[2]


def test_churn_requires_both_cpu_counts_and_readers():
    rows = [
        {
            "metric": "mprotect",
            "errno": 0,
            "cpus_requested": c,
            "readers": c - 1,
            "flips": 1,
            "complete": True,
            "affinity_errno": 0,
        }
        for c in (1, 4)
    ]

    def check(items):
        return analyze(
            transcript({"metric": "start", "mode": "churn"}, *items, {"metric": "done"}), "churn"
        )[2]

    assert not check(rows)
    assert check(rows[:1])
    rows[1]["readers"] = 0
    assert check(rows)
    rows[1]["readers"] = 3
    rows[1]["flips"] = 0
    assert check(rows)
    rows[1]["flips"] = 1
    rows[1]["errno"] = None
    assert check(rows)


def test_vmas_requires_all_counts():
    rows = [
        {"metric": "vma_fault_lookup", "errno": 0, "vmas_intended": n}
        for n in (2, 256, 2048, 8192, 16384)
    ]

    def check(items):
        return analyze(
            transcript({"metric": "start", "mode": "vmas"}, *items, {"metric": "done"}), "vmas"
        )[2]

    assert not check(rows)
    assert check(rows[:-1])
    rows[-1]["errno"] = None
    assert check(rows)


def test_cache_sigkill_is_capacity_outcome():
    rows, _, errors = analyze(
        OOM_LOG + transcript({"metric": "start", "mode": "cache"}, code=137, suffix=" signal=9"),
        "cache",
        file_bytes=20,
    )
    assert not errors
    assert next(r for r in rows if r["metric"] == "cache_turnover_floor")["status"] == "unavailable"


def test_exit_fields_are_integers():
    assert parse_exit("linux: /mm-scale exit=0 leaked_frames=12") == {
        "exit_code": 0,
        "signal": None,
        "leaked_frames": 12,
    }


def test_null_memory_fields_are_missing():
    text = sparse(
        {"metric": "reserve", "errno": 0, "bytes": 4 * GIB},
        {"metric": "memory", "free_kb": None, "cached_kb": None, "available_kb": None, "errno": 2},
    )
    assert not result(text)[2]


OOM_LOG = "[    1.000000] WARN  mm: pid 42: out of memory resolving a user page fault at cr2 0x123 (rip 0x456); ending the process\n"
OOM_KILL_LOG = "[    1.000000] WARN  mm: out of memory: killed pid 42 (mm-scale) rss 8192 kB, faulting pid 43\n"
OOM_LOGS = (OOM_LOG, OOM_KILL_LOG)


@pytest.mark.parametrize(
    "probe", ["sparse_census", "sparse_4g", "sparse_8g", "sparse_32g", "vmas", "churn", "boot"]
)
def test_non_capacity_probe_sigkill_fails(probe):
    if probe.startswith("sparse"):
        text = sparse({"metric": "reserve", "bytes": 4 * GIB, "errno": 0})
    elif probe == "vmas":
        text = transcript(
            {"metric": "start", "mode": probe},
            *[
                {"metric": "vma_fault_lookup", "errno": 0, "vmas_intended": n}
                for n in (2, 256, 2048, 8192, 16384)
            ],
            {"metric": "done"},
        )
    elif probe == "churn":
        text = transcript(
            {"metric": "start", "mode": probe},
            *[
                {
                    "metric": "mprotect",
                    "errno": 0,
                    "cpus_requested": c,
                    "readers": c - 1,
                    "flips": 1,
                    "complete": True,
                    "affinity_errno": 0,
                }
                for c in (1, 4)
            ],
            {"metric": "done"},
        )
    else:
        text = ""
    assert not analyze(text, probe, reservation=4 * GIB)[2]
    text = text.replace("linux: /mm-scale exit=0 leaked_frames=0\n", "")
    text += "linux: /mm-scale exit=137 signal=9 leaked_frames=0\n"
    assert analyze(OOM_LOG + text, probe, reservation=4 * GIB)[2]


@pytest.mark.parametrize("probe", ["cache", "fork"])
@pytest.mark.parametrize("log", ["", *OOM_LOGS, *(log.split("] ")[1] for log in OOM_LOGS)])
@pytest.mark.parametrize("probe_pid", [42, 43, None])
def test_capacity_kill_requires_kernel_oom(probe, log, probe_pid):
    rows, outcome, errors = analyze(
        log
        + transcript(
            {"metric": "start", "mode": probe, "pid": probe_pid}, code=137, suffix=" signal=9"
        ),
        probe,
    )
    if log in OOM_LOGS and probe_pid == 42:
        assert not errors and outcome == "capacity_kill"
        assert rows[-1]["verdict"] == "pass" and rows[-1]["reasons"]
        assert not rows[-1]["helper_done"]
    else:
        assert "helper failed or faulted" in errors


@pytest.mark.parametrize("probe", ["cache", "fork"])
@pytest.mark.parametrize(
    "row,reason",
    [
        ({"metric": "scatter", "errno": 22}, "operation errno"),
        ({"metric": "scatter", "errno": 12}, "operation errno"),
        ({"metric": "rss_setup", "errno": 0}, "setup/cleanup failure"),
        ({"metric": "cache_read", "complete": False, "errno": 0}, "incomplete row"),
        ({"metric": "exec_wait", "exit_code": 7, "errno": 0}, "child exec failed"),
        ({"metric": "exec_wait", "exit_code": 0, "signal": 9, "errno": 0}, "child exec failed"),
    ],
)
def test_capacity_kill_preserves_row_failures(probe, row, reason):
    text = OOM_LOG + transcript(
        {"metric": "start", "mode": probe}, row, code=137, suffix=" signal=9"
    )
    assert reason in analyze(text, probe)[2]


@pytest.mark.parametrize("cpus", [1, 4])
@pytest.mark.parametrize(
    "complete,affinity_errno", [(False, 22), (False, 0), (True, 22), (None, 0), (True, None)]
)
def test_churn_requires_completion_and_affinity(cpus, complete, affinity_errno):
    rows = [
        {
            "metric": "mprotect",
            "errno": 0,
            "cpus_requested": c,
            "readers": c - 1,
            "flips": 1,
            "complete": True,
            "affinity_errno": 0,
        }
        for c in (1, 4)
    ]
    rows[(1, 4).index(cpus)].update(complete=complete, affinity_errno=affinity_errno)
    assert (
        f"missing complete churn {cpus}"
        in analyze(
            transcript({"metric": "start", "mode": "churn"}, *rows, {"metric": "done"}), "churn"
        )[2]
    )


def test_incomplete_row_fails():
    assert (
        "incomplete row"
        in result(
            sparse(
                {"metric": "reserve", "bytes": 4 * GIB, "errno": 0},
                {"metric": "scatter", "errno": 0, "complete": False},
            )
        )[2]
    )


@pytest.mark.parametrize("error", [22, 12])
def test_operation_errno_fails(error):
    assert result(
        sparse(
            {"metric": "reserve", "bytes": 4 * GIB, "errno": 0},
            {"metric": "scatter", "pages": 3, "errno": error},
        )
    )[2] == ["operation errno"]


def test_missing_helper_exit_fails():
    text = sparse({"metric": "reserve", "bytes": 4 * GIB, "errno": 0}).split("linux:")[0]
    assert result(text)[2] == ["missing helper exit"]


def test_boot_timeline_unavailable():
    row = boot_timeline("")
    assert row["status"] == "unavailable" and row["reason"]
    assert boot_timeline("boot: timeline: symbols +1.001 ms")["text"] == "symbols +1.001 ms"


@pytest.mark.parametrize("progress", [None, 123])
def test_snapshot_progress_bytes(progress):
    rows, _, errors = result(
        sparse(
            {"metric": "reserve", "bytes": 4 * GIB, "errno": 0},
            {"metric": "memory", "progress_bytes": progress},
        )
    )
    assert not errors and rows[2]["progress_bytes"] == progress


@pytest.mark.parametrize("probe", ["cache", "fork"])
def test_capacity_kill_checks_all_victims(probe):
    text = (
        OOM_KILL_LOG.replace("killed pid 42", "killed pid 7")
        + OOM_KILL_LOG
        + transcript({"metric": "start", "mode": probe, "pid": 42}, code=137, suffix=" signal=9")
    )
    rows, outcome, errors = analyze(text, probe)
    assert not errors and outcome == "capacity_kill"
    assert rows[-1]["verdict"] == "pass"
