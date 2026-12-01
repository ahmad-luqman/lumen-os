"""Deterministic #583 verdicts; no QEMU and no performance ceilings."""

import json

import pytest
from lumen_harness.crash import BEGIN
from lumen_harness.mm_scale import GIB, OUTCOMES, analyze, memory_phase, parse_exit


def transcript(*rows, code=0, suffix=""):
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
    assert result(sparse(code=3))[2]


def test_sigkill_passes():
    assert not result(sparse(code=137, suffix=" signal=9", done=False))[2]


@pytest.mark.parametrize(
    "suffix",
    [
        " signal=11",
        " signal=11 vector=14 (page fault) error=0x4 rip=0x123 cr2=0x456",
        " signal=11 non-canonical rip=0x123",
        " signal=7 rip=0x123 cr2=0x456",
    ],
)
def test_signal_and_fault_exit_fails(suffix):
    text = sparse(code=139, suffix=suffix)
    assert result(text)[2]
    fields = parse_exit(text)
    assert fields["exit_code"] == 139
    assert fields["leaked_frames"] == 0
    if "vector" in suffix:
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


@pytest.mark.parametrize("error,passes", [(0, True), (12, True), (22, False)])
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


@pytest.mark.parametrize("child_code,has_child", [(7, False), (6, False), (0, False), (0, True)])
def test_fork_exec_requires_clean_child(child_code, has_child):
    text = transcript(
        {"metric": "start", "mode": "fork"},
        {"metric": "fork", "errno": 0},
        *([{"metric": "exec_child", "errno": 0}] if has_child else []),
        {"metric": "exec_wait", "errno": 0, "exit_code": child_code, "signal": None},
        {"metric": "done"},
    )
    assert (not analyze(text, "fork")[2]) == (child_code == 0 and has_child)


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
    for facts in ({}, {"start_timeout": True}, {"qemu_exit": 37}):
        rows, outcome, errors = analyze("", "boot", **facts)
        assert outcome in OUTCOMES and rows[-1]["outcome"] == outcome
        assert bool(errors) == bool(facts)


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
        {"metric": "mprotect", "errno": 0, "cpus_requested": c, "readers": c - 1, "flips": 1}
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
        transcript({"metric": "start", "mode": "cache"}, code=137, suffix=" signal=9"),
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
