"""The flake census (lumen_harness.census): what a CI log says failed, retried
virtio-rng boots, the summary, and collecting first attempts, with the GitHub
API faked."""

import json
import pathlib
import subprocess
import warnings
from datetime import UTC, datetime

import pytest
from lumen_harness import census, rng
from lumen_harness.census import RngStatus, Run, failures_in_log, rng_retries_in_log, summary

CI_YML = pathlib.Path(__file__).parents[2] / ".github/workflows/ci.yml"


def _ci_step_containing(ci: str, needle: str) -> str:
    """Return the single YAML step block in `ci` that contains `needle`."""
    start = ci.rindex("- name:", 0, ci.index(needle))
    next_step = ci.find("\n      - ", start + 1)
    return ci[start:] if next_step == -1 else ci[start:next_step]


LOG = """\
2026-11-18T04:00:00.0Z ##[group]Run make test-host
2026-11-18T04:00:01.0Z test tests::writing_never_allocates ... FAILED
2026-11-18T04:00:01.1Z test surface::tests::row_outside_panics - should panic ... FAILED
2026-11-18T04:00:01.2Z test crates/lumen-mm/src/window.rs - window::Window (line 34) ... FAILED
2026-11-18T04:00:02.0Z ##[group]Run make test-scenarios
2026-11-18T04:11:44.5Z E           not ok 25 - lumen_kernel::sched::a_scope_joins_every_thread_before_it_returns
2026-11-18T04:11:44.6Z     not ok 25 - lumen_kernel::sched::a_scope_joins_every_thread_before_it_returns
2026-11-18T04:11:44.7Z [gw3] [ 54%] FAILED tests/scenarios/test_time.py::progress_lines_are_not_the_record
2026-11-18T04:11:45.0Z \x1b[31mFAILED\x1b[0m tests/scenarios/test_acpi.py::test_cpu_count_matches_qemu[1-1 CPU] - boom
2026-11-18T04:11:45.1Z FAILED tests/scenarios/test_serial.py::test_the_safety_net - AssertionError
2026-11-18T04:11:45.2Z ERROR tests/scenarios/test_gui.py::test_a_teardown_failed - OSError
2026-11-18T04:11:45.3Z FAILED tests/scenarios/test_serial.py::test_the_safety_net - again
2026-11-18T04:12:00.0Z ##[group]Run rc=0
2026-11-18T04:12:00.1Z rc=0
2026-11-18T04:12:00.2Z LUMEN_ACCEL=tcg LUMEN_ARTIFACTS_DIR=build/test-artifacts-tcg \\
2026-11-18T04:12:30.0Z FAILED tests/scenarios/test_time.py::only_under_tcg - the re-run's failure
2026-11-18T04:12:30.1Z ok 26 - lumen_kernel::sched::fine
"""


def test_a_log_s_failures_are_read_once_each_in_order():
    assert failures_in_log(LOG) == [
        "cargo:tests::writing_never_allocates",
        "cargo:surface::tests::row_outside_panics",
        "cargo:crates/lumen-mm/src/window.rs - window::Window (line 34)",
        "lumen_kernel::sched::a_scope_joins_every_thread_before_it_returns",
        "tests/scenarios/test_acpi.py::test_cpu_count_matches_qemu[1-1 CPU]",
        "tests/scenarios/test_serial.py::test_the_safety_net",
        "tests/scenarios/test_gui.py::test_a_teardown_failed",
    ]


def test_early_ci_s_tcg_step_is_left_out_too():
    # Before PR #46 the TCG step's header named it, and with no ISO built it
    # failed every scenario.
    log = (
        "2026-11-12T04:00:00Z ##[group]Run make test-host\n"
        "2026-11-12T04:00:01Z test tests::torn ... FAILED\n"
        "2026-11-12T04:01:00Z ##[group]Run LUMEN_ACCEL=tcg uv run pytest tests/scenarios --last-failed\n"
        "2026-11-12T04:01:30Z FAILED tests/scenarios/test_boot.py::test_x - build/lumen-qemutest.iso "
        "not found; run `make iso` first\n"
    )
    assert failures_in_log(log) == ["cargo:tests::torn"]


def test_a_step_cut_short_is_read_from_its_progress_lines():
    # pytest killed before its summary: xdist's progress lines are all there is.
    cut = (
        "##[group]Run make test-scenarios\n"
        "[gw1] [ 10%] PASSED tests/scenarios/test_a.py::fine\n"
        "[gw2] [ 54%] FAILED tests/scenarios/test_b.py::hung_neighbour\n"
        "##[error]The job has exceeded the maximum execution time\n"
    )
    assert failures_in_log(cut) == ["tests/scenarios/test_b.py::hung_neighbour"]
    # With a summary, the summary is the record.
    summed = cut + "FAILED tests/scenarios/test_c.py::summed - x\n"
    assert failures_in_log(summed) == ["tests/scenarios/test_c.py::summed"]


def test_the_tcg_marker_is_ci_s_rerun_step_and_only_it():
    # ci.yml names it once, in the step that re-runs the failed scenarios,
    # near enough its script's start to be in the echo `failures_in_log` reads.
    ci = CI_YML.read_text()
    assert ci.count(census.TCG_RERUN) == 1, "the TCG marker must name one step"
    step = _ci_step_containing(ci, census.TCG_RERUN)
    assert "--last-failed" in step, step
    script = step[step.index("run: |") :]
    head = script[: script.index(census.TCG_RERUN)]
    # Each echoed line carries a timestamp of about 30 characters.
    assert len(head) + 30 * (head.count("\n") + 2) < census.SCRIPT_ECHO, head


def test_a_log_with_nothing_failed_has_no_failures():
    assert failures_in_log("ok 1 - a\nPASSED tests/x.py::y\ntest t ... ok\n1 passed\n") == []


def test_the_summary_counts_red_first_attempts_flakes_and_their_tests():
    runs = [
        Run("2026-11-18", False, rng_retries=()),
        Run("2026-11-18", True, ("k::heap", "tests/x.py::y"), rerun_passed=True, rng_retries=()),
        Run("2026-11-18", True, rng_retries=()),
        Run("2026-11-17", False, rng_retries=()),
        Run("2026-11-17", True, ("k::heap",), rng_retries=()),
        Run("2026-11-17", False, rng_retries=()),
    ]
    text = summary(runs)
    # Days in order, whatever order the runs came in; shares round down.
    assert text.index("2026-11-17") < text.index("2026-11-18")
    assert "| 2026-11-17 | 3 | 1 (33%) | 0 | 0 |" in text
    assert "| 2026-11-18 | 3 | 2 (66%) | 1 | 0 |" in text
    assert "| **all** | 6 | 3 (50%) | 1 | 0 |" in text
    assert text.index("`k::heap` | 2 |") < text.index("`tests/x.py::y` | 1 |")
    assert "| (red, no test named in its logs) | 1 |" in text
    assert census.RNG_LOG_UNAVAILABLE not in text
    assert census.RNG_NOT_SCANNED not in text


def test_the_unnamed_row_is_left_out_when_every_red_run_names_a_test():
    assert "no test named" not in summary([Run("2026-11-18", True, ("t",))])


def test_no_runs_is_no_division_by_zero():
    assert "| **all** | 0 | 0 (0%) | 0 | 0 |" in summary([])


REPO = "o/r"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """No test here reaches GitHub: gh fails loudly unless a fake stands in."""

    def refuse(*a, **k):
        raise AssertionError(f"a test ran a real command: {a}")

    monkeypatch.setattr(census.subprocess, "run", refuse)


def _run(
    id,
    conclusion,
    attempt=1,
    day="2026-11-17",
    *,
    event="pull_request",
    head_branch="feat",
):
    return {
        "id": id,
        "run_attempt": attempt,
        "conclusion": conclusion,
        "created_at": f"{day}T10:00:00Z",
        "event": event,
        "head_branch": head_branch,
    }


def _main_push(id, conclusion, attempt=1, day="2026-11-17"):
    return _run(id, conclusion, attempt=attempt, day=day, event="push", head_branch="main")


class FakeGitHub:
    """`_json` and `_log` over canned answers; records every call."""

    def __init__(self, pages, attempts=None, jobs=None, logs=None, rate_limits=None):
        self.pages = pages  # [[run, ...], ...], page 1 first
        self.attempts = attempts or {}  # run id -> attempt 1's run
        self.jobs = jobs or {}  # run id -> jobs list, raw response dict, or Exception
        self.logs = logs or {}  # job id -> log text, or None: unreadable
        self.rate_limits = iter(rate_limits or ())
        self._last_rate_limit: int | Exception = 5000
        self.calls: list[str] = []
        self.logs_read: list[int] = []

    def json(self, path):
        self.calls.append(path)
        if path == "rate_limit":
            self._last_rate_limit = next(self.rate_limits, self._last_rate_limit)
            if isinstance(self._last_rate_limit, Exception):
                raise self._last_rate_limit
            return {"resources": {"core": {"remaining": self._last_rate_limit}}}
        if "/workflows/" in path:
            page = int(path.rsplit("page=", 1)[1])
            return {"workflow_runs": self.pages[page - 1] if page <= len(self.pages) else []}
        run_id = int(path.split("/runs/")[1].split("/")[0])
        if path.endswith("/attempts/1/jobs"):
            answer = self.jobs.get(run_id, [])
            if isinstance(answer, Exception):
                raise answer
            return answer if isinstance(answer, dict) else {"jobs": answer}
        if path.endswith("/attempts/1"):
            return self.attempts[run_id]
        raise AssertionError(f"unexpected gh api {path}")

    def log(self, repo, job_id):
        assert repo == REPO
        self.logs_read.append(job_id)
        return self.logs.get(job_id, "")


@pytest.fixture
def github(monkeypatch):
    def make(**kw):
        f = FakeGitHub(**kw)
        monkeypatch.setattr(census, "_json", f.json)
        monkeypatch.setattr(census, "_log", f.log)
        return f

    return make


def test_a_rerun_counts_by_its_first_attempt(github):
    # Run 2's first attempt was red and its re-run passed: red, a flake, its
    # failures from attempt 1's jobs. Run 3 went red only on a re-run.
    f = github(
        pages=[[_run(1, "success"), _run(2, "success", attempt=2), _run(3, "failure", attempt=2)]],
        attempts={2: _run(2, "failure"), 3: _run(3, "success")},
        jobs={2: [{"id": 20, "conclusion": "failure"}]},
        logs={20: "FAILED tests/scenarios/a.py::t - boom\n"},
    )
    assert census.collect(REPO, 7) == [
        Run("2026-11-17", False),
        Run("2026-11-17", True, ("tests/scenarios/a.py::t",), rerun_passed=True),
        Run("2026-11-17", False),
    ]
    assert f"repos/{REPO}/actions/runs/2/attempts/1/jobs" in f.calls
    assert not any("runs/1/attempts" in c for c in f.calls), "a first attempt fetched again"


def test_only_red_conclusions_count_and_the_rest_are_left_out(github):
    github(
        pages=[
            [
                _run(1, "cancelled"),
                _run(2, "skipped"),
                _run(3, None),
                _run(4, "action_required"),
                _run(5, "neutral"),
                _run(6, "success", attempt=2),  # a re-run of a cancelled first attempt
                _run(7, "cancelled", attempt=2),  # a red first attempt, its re-run cancelled
                _run(8, "timed_out"),
                _run(9, "startup_failure"),
            ]
        ],
        attempts={6: _run(6, "cancelled"), 7: _run(7, "failure")},
        jobs={i: [{"id": i * 10, "conclusion": "failure"}] for i in (7, 8, 9)},
    )
    runs = census.collect(REPO, 7)
    assert [(r.red, r.rerun_passed) for r in runs] == [(True, False)] * 3


def test_failed_and_timed_out_jobs_logs_are_read_and_a_run_counts_a_test_once(github):
    f = github(
        pages=[[_run(1, "failure", day="2026-11-18")]],
        jobs={
            1: [
                {"id": 10, "conclusion": "success"},
                {"id": 11, "conclusion": "failure"},
                {"id": 12, "conclusion": "timed_out"},
            ]
        },
        logs={
            10: "FAILED tests/never.py::read\n",
            11: "FAILED tests/a.py::t\nE   not ok 3 - k::t\n",
            12: "FAILED tests/a.py::t\nFAILED tests/b.py::u\n",
        },
    )
    assert census.collect(REPO, 7) == [
        Run("2026-11-18", True, ("tests/a.py::t", "k::t", "tests/b.py::u"))
    ]
    assert f.logs_read == [11, 12]


def test_a_red_attempt_with_no_jobs_never_ran_and_is_left_out(github):
    github(pages=[[_run(1, "failure"), _run(2, "success")]], jobs={1: []})
    assert census.collect(REPO, 7) == [Run("2026-11-17", False)]


def test_a_cancelled_job_in_a_red_attempt_is_read(github):
    f = github(
        pages=[[_run(1, "failure")]],
        jobs={1: [{"id": 10, "conclusion": "cancelled"}, {"id": 11, "conclusion": "skipped"}]},
        logs={10: "[gw0] [ 50%] FAILED tests/scenarios/a.py::hang\n"},
    )
    assert census.collect(REPO, 7) == [Run("2026-11-17", True, ("tests/scenarios/a.py::hang",))]
    assert f.logs_read == [10]


def test_github_s_cap_on_a_listing_is_said(github, monkeypatch, capsys):
    f = github(pages=[[_run(1, "success")]])

    def capped(path):
        got = f.json(path)
        if "/workflows/" in path:
            got["total_count"] = 1500
        return got

    monkeypatch.setattr(census, "_json", capped)
    census.collect(REPO, 30)
    assert "GitHub listed 1 of 1500 runs" in capsys.readouterr().err


def test_a_log_that_cant_be_read_is_said_not_taken_for_no_failure(github):
    github(
        pages=[[_run(1, "failure")]],
        jobs={1: [{"id": 10, "conclusion": "failure"}]},
        logs={10: None},
    )
    assert census.collect(REPO, 7) == [Run("2026-11-17", True, (census.LOG_UNAVAILABLE,))]


def test_pages_are_read_until_a_short_one_and_a_run_shifted_onto_two_counts_once(github):
    first = [_run(i, "success") for i in range(100)]
    # A new run during paging pushes run 99 onto page 2 as well.
    f = github(
        pages=[first, [_run(99, "success"), _run(100, "failure")]],
        jobs={100: [{"id": 1000, "conclusion": "failure"}]},
    )
    assert len(census.collect(REPO, 7)) == 101
    listed = [c.rsplit("page=", 1)[1] for c in f.calls if "/workflows/" in c]
    assert listed == ["1", "2"]


def test_a_full_last_page_stops_at_the_empty_one(github):
    f = github(pages=[[_run(i, "success") for i in range(100)]])
    assert len(census.collect(REPO, 7)) == 100
    assert len([c for c in f.calls if "/workflows/" in c]) == 2


def test_the_window_is_the_last_days_to_the_second(github, monkeypatch):
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 11, 18, 3, 4, 5, tzinfo=UTC)

    monkeypatch.setattr(census, "datetime", Frozen)
    f = github(pages=[])
    assert census.collect(REPO, 3) == []
    assert f.calls == [
        f"repos/{REPO}/actions/workflows/ci.yml/runs?created=>=2026-11-15T03:04:05Z&per_page=100&page=1"
    ]


def _proc(rc, out="", err=""):
    return subprocess.CompletedProcess([], rc, out, err)


def test_gh_is_tried_again_and_its_last_error_raised(monkeypatch):
    answers = [_proc(1, err="502"), _proc(1, err="502"), _proc(0, '{"ok": 1}')]
    monkeypatch.setattr(census.subprocess, "run", lambda *a, **k: answers.pop(0))
    slept = []
    monkeypatch.setattr(census.time, "sleep", slept.append)
    assert census._json("p") == {"ok": 1}
    assert slept == [2, 4]
    monkeypatch.setattr(census.subprocess, "run", lambda *a, **k: _proc(1, err="gone"))
    with pytest.raises(RuntimeError, match="gh api p: gone"):
        census._gh("p")


def test_a_log_is_asked_for_with_allow_escape_sequences_first(monkeypatch):
    seen = []

    def run(args, **k):
        seen.append(args)
        return _proc(0, "LOG")

    monkeypatch.setattr(census.subprocess, "run", run)
    assert census._log(REPO, 7) == "LOG"
    assert seen == [["gh", "api", "--allow-escape-sequences", f"repos/{REPO}/actions/jobs/7/logs"]]


def test_a_log_is_tried_again_through_gh_s_retries(monkeypatch):
    answers = [_proc(1, err="502"), _proc(0, "LOG")]
    monkeypatch.setattr(census.subprocess, "run", lambda *a, **k: answers.pop(0))
    slept = []
    monkeypatch.setattr(census.time, "sleep", slept.append)
    assert census._log(REPO, 7) == "LOG"
    assert slept == [2]


def test_a_log_falls_back_to_a_gh_without_allow_escape_sequences(monkeypatch, capsys):
    monkeypatch.setattr(census.time, "sleep", lambda s: None)
    seen = []
    unknown = "unknown flag: --allow-escape-sequences"

    def run(args, **k):
        seen.append(args)
        return _proc(1, err=unknown) if "--allow-escape-sequences" in args else _proc(0, "LOG")

    monkeypatch.setattr(census.subprocess, "run", run)
    assert census._log(REPO, 7) == "LOG"
    assert seen[-1] == ["gh", "api", f"repos/{REPO}/actions/jobs/7/logs"]
    # Any other error is the real one, said as it was, with no fallback.
    monkeypatch.setattr(census.subprocess, "run", lambda *a, **k: _proc(1, err="HTTP 410: gone"))
    assert census._log(REPO, 7) is None
    err = capsys.readouterr().err
    assert "job 7's log couldn't be read" in err and "410" in err


def test_the_census_command_names_the_repository_and_its_days(monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(census, "collect", lambda repo, days: asked.append((repo, days)) or [])
    monkeypatch.setattr(census, "_gh", lambda *a, **k: "found/repo\n")
    assert census.run_census(None, 3) == 0
    assert census.run_census("o/r", 30) == 0
    assert asked == [("found/repo", 3), ("o/r", 30)]
    out = capsys.readouterr().out
    assert "last 3 days (found/repo)" in out and "last 30 days (o/r)" in out


RNG_LOG = """\
2026-11-30T04:00:00.0Z ##[group]Run make test-host
2026-11-30T04:00:01.0Z   /work/tests/harness/test_rng.py:10: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_fake.py::host_only boot 1 attempt 1: host self-test
2026-11-30T04:00:02.0Z =================== 10 passed in 0.50s ===================
2026-11-30T04:01:00.0Z ##[group]Run make test-scenarios
2026-11-30T04:05:00.0Z ----------------------------- Captured stderr call -----------------------------
2026-11-30T04:05:00.1Z RNG-PROBE-RETRY tests/scenarios/test_fs.py::test_failed_after_retry boot 1 attempt 1: virtio-rng on 00:05.0 missed its 1000 ms probe deadline
2026-11-30T04:06:00.0Z =============================== warnings summary ===============================
2026-11-30T04:06:00.1Z tests/scenarios/test_net.py::test_dhcp_dns_and_loopback
2026-11-30T04:06:00.2Z   /work/tests/scenarios/test_net.py:95: \x1b[33mUserWarning\x1b[0m: RNG-PROBE-RETRY tests/scenarios/test_net.py::test_dhcp_dns_and_loopback boot 1 attempt 1: waited 1002 ms
2026-11-30T04:06:00.3Z tests/scenarios/test_acpi.py::test_cpu_count_matches_qemu[1-1 CPU]
2026-11-30T04:06:00.4Z   /work/tests/scenarios/test_acpi.py:42: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_acpi.py::test_cpu_count_matches_qemu[1-1 CPU] boot 1 attempt 1: waited 1005 ms
2026-11-30T04:06:00.5Z tests/scenarios/test_net.py::test_dhcp_dns_and_loopback
2026-11-30T04:06:00.6Z   /work/tests/scenarios/test_net.py:95: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::test_dhcp_dns_and_loopback boot 1 attempt 2: waited 1009 ms
2026-11-30T04:06:00.7Z tests/scenarios/test_net.py::test_dhcp_dns_and_loopback
2026-11-30T04:06:00.8Z   /work/tests/scenarios/test_net.py:220: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::test_dhcp_dns_and_loopback boot 2 attempt 1: waited 1003 ms
2026-11-30T04:06:00.9Z tests/scenarios/test_fs.py::test_failed_after_retry
2026-11-30T04:06:01.0Z   /work/tests/scenarios/test_fs.py:96: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_fs.py::test_failed_after_retry boot 1 attempt 1: waited 1001 ms
2026-11-30T04:06:01.5Z =================== 1 failed, 44 passed, 5 warnings in 95.12s (0:01:35) ===================
2026-11-30T04:07:00.0Z ##[group]Run rc=0
2026-11-30T04:07:00.1Z LUMEN_ACCEL=tcg LUMEN_ARTIFACTS_DIR=build/test-artifacts-tcg \\
2026-11-30T04:07:30.0Z   /work/tests/scenarios/test_time.py:12: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_time.py::tcg_only boot 1 attempt 1: waited 1004 ms
2026-11-30T04:07:31.0Z =================== 1 passed, 1 warning in 12.00s ===================
"""


def test_rng_retries_in_log_counts_distinct_boots_and_skips_non_scenario_steps():
    # Distinct (test, boot) pairs count once each (boot 1 attempt 1 + attempt 2
    # is one boot even interleaved with another test; boot 2 is a second boot);
    # a failing test in both Captured stderr and warnings summary counts once;
    # host-test and TCG re-run steps are left out.
    got = rng_retries_in_log(RNG_LOG)
    assert got is not None
    assert list(got.items()) == [
        ("tests/scenarios/test_net.py::test_dhcp_dns_and_loopback", 2),
        ("tests/scenarios/test_acpi.py::test_cpu_count_matches_qemu[1-1 CPU]", 1),
        ("tests/scenarios/test_fs.py::test_failed_after_retry", 1),
    ]


def test_rng_retries_in_log_handles_collapsed_warnings_and_two_boots():
    # Collapsed pytest warnings-summary form: one warning line under two
    # location lines still counts once for that (test, boot), while two
    # distinct boots in the same test count as 2.
    log = (
        "=============================== warnings summary ===============================\n"
        "tests/scenarios/test_net.py::test_dhcp_dns_and_loopback\n"
        "tests/scenarios/test_net.py::test_dhcp_dns_and_loopback\n"
        "  /work/tools/harness/lumen_harness/rng.py:513: UserWarning: "
        "RNG-PROBE-RETRY tests/scenarios/test_net.py::test_dhcp_dns_and_loopback boot 1 attempt 1: waited 1002 ms\n"
        "tests/scenarios/test_net.py::test_dhcp_dns_and_loopback\n"
        "  /work/tools/harness/lumen_harness/rng.py:513: UserWarning: "
        "RNG-PROBE-RETRY tests/scenarios/test_net.py::test_dhcp_dns_and_loopback boot 2 attempt 1: waited 1002 ms\n"
        "=================== 1 passed, 2 warnings in 12.34s ===================\n"
    )
    assert rng_retries_in_log(log) == {
        "tests/scenarios/test_net.py::test_dhcp_dns_and_loopback": 2,
    }
    # Older logs without `boot <k>` still count once per test.
    legacy = (
        "  /work/test_net.py:95: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::t attempt 1: stall\n"
        "  /work/test_net.py:95: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::t attempt 2: stall\n"
        "=================== 1 passed, 2 warnings in 5.00s ===================\n"
    )
    assert rng_retries_in_log(legacy) == {"tests/scenarios/test_net.py::t": 1}


def test_rng_retries_in_log_treats_cut_short_or_missing_scenario_step_as_unread():
    # Under xdist a killed or timed-out step prints no pytest summary line:
    # must return None (unread), never 0 or a partial count.
    cut_short = (
        "2026-11-30T04:01:00.0Z ##[group]Run make test-scenarios\n"
        "2026-11-30T04:02:00.0Z RNG-PROBE-RETRY tests/scenarios/test_net.py::test_a boot 1 attempt 1: stall\n"
        "##[error]The job has exceeded the maximum execution time\n"
    )
    assert rng_retries_in_log(cut_short) is None

    # A job that failed before `make test-scenarios` ran has no scenario step -> None.
    build_failed = (
        "2026-11-30T04:00:00.0Z ##[group]Run make build\nerror: could not compile `lumen-kernel`\n"
    )
    assert rng_retries_in_log(build_failed) is None

    # Finished pytest with failure reports printed but warnings summary absent:
    # falls back to bare stderr lines as a floor.
    stderr_only = (
        "2026-11-30T04:01:00.0Z ##[group]Run make test-scenarios\n"
        "2026-11-30T04:02:00.0Z RNG-PROBE-RETRY tests/scenarios/test_net.py::test_a boot 1 attempt 1: stall\n"
        "2026-11-30T04:02:05.0Z RNG-PROBE-RETRY tests/scenarios/test_net.py::test_a boot 1 attempt 2: stall\n"
        "2026-11-30T04:02:10.0Z RNG-PROBE-RETRY tests/scenarios/test_net.py::test_a boot 2 attempt 1: stall\n"
        "2026-11-30T04:02:20.0Z =================== 1 failed in 20.00s ===================\n"
    )
    assert rng_retries_in_log(stderr_only) == {"tests/scenarios/test_net.py::test_a": 2}

    # Finished clean run with zero retries returns {} (distinct from None).
    clean = (
        "##[group]Run make test-scenarios\n"
        "=================== 45 passed in 80.12s (0:01:20) ===================\n"
    )
    assert rng_retries_in_log(clean) == {}
    # Bare TCG snippet is not a scenario run.
    assert (
        rng_retries_in_log(
            "LUMEN_ACCEL=tcg\n=================== 1 passed in 1.00s ===================\n"
        )
        is None
    )


def test_rng_retries_in_log_matches_rng_record_retry_output(tmp_path, capsys):
    class FakeNode:
        nodeid = "tests/scenarios/test_conformance.py::test_gvisor_socket_suite"

        def __init__(self):
            self.user_properties: list[tuple[str, str]] = []

    class FakeMachine:
        artifacts = None

    node = FakeNode()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        for boot_index in (1, 2):
            rng._record_retry(
                boot_index=boot_index,
                attempt=1,
                reason="virtio-rng on 00:05.0 missed its 1000 ms probe deadline",
                machine=FakeMachine(),  # type: ignore[arg-type]
                node=node,
                retry_root=tmp_path,
            )
    stderr_out = capsys.readouterr().err
    assert len(caught) == 2
    footer = "=================== 1 passed, 2 warnings in 10.00s ===================\n"
    warnings_log = (
        "".join(
            f"  /work/tests/scenarios/test_conformance.py:187: UserWarning: {w.message}\n"
            for w in caught
        )
        + footer
    )
    assert rng_retries_in_log(warnings_log) == {node.nodeid: 2}
    assert rng_retries_in_log(stderr_out + footer) == {node.nodeid: 2}


def test_the_scenario_markers_match_ci_yml():
    ci = CI_YML.read_text()
    assert f"    name: {census.SCENARIO_JOB} (${{{{ matrix.shard }}}}/2)\n" in ci
    for name in (
        "build, audit, test",
        "build, audit, test (1/2)",
        "build, audit, test (2/2)",
    ):
        assert census._is_scenario_job(name)
    for name in ("host", "build, audit, test (1/2) extra", "extra build, audit, test (1/2)"):
        assert not census._is_scenario_job(name)
    assert ci.count(census.SCENARIO_STEP) == 1, "the scenario marker must name one step"
    step = _ci_step_containing(ci, census.SCENARIO_STEP)
    assert census.TCG_RERUN not in step
    script = step[step.index("run:") :]
    head = script[: script.index(census.SCENARIO_STEP)]
    assert len(head) + 30 * (head.count("\n") + 2) < census.SCRIPT_ECHO, head


def test_the_summary_distinguishes_zero_unread_and_not_scanned():
    runs = [
        Run("2026-11-27", False, rng_retries=()),
        Run("2026-11-28", False, rng_retries=(("tests/scenarios/test_a.py::t1", 1),)),
        Run("2026-11-28", False, rng_retries=RngStatus.NOT_SCANNED),
        Run(
            "2026-11-29",
            False,
            rng_retries=(
                ("tests/scenarios/test_b.py::t2", 2),
                ("tests/scenarios/test_a.py::t1", 1),
            ),
        ),
        Run("2026-11-29", False, rng_retries=RngStatus.UNREAD),
        Run(
            "2026-11-30",
            True,
            ("tests/scenarios/test_b.py::t2",),
            rng_retries=(("tests/scenarios/test_b.py::t2", 1),),
        ),
        Run("2026-11-30", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-30", False, rng_retries=RngStatus.NOT_SCANNED),
    ]
    text = summary(runs)
    # Fully-read days show exact counts; unread and not-scanned render distinctly.
    assert "| 2026-11-27 | 1 | 0 (0%) | 0 | 0 |" in text
    assert "| 2026-11-28 | 2 | 0 (0%) | 0 | ≥1 (1 not scanned) |" in text
    assert "| 2026-11-29 | 2 | 0 (0%) | 0 | ≥3 (1 unread) |" in text
    assert "| 2026-11-30 | 3 | 1 (33%) | 0 | ≥1 (1 unread, 1 not scanned) |" in text
    assert "| **all** | 8 | 1 (12%) | 0 | ≥5 (2 unread, 2 not scanned) |" in text
    # Sorted by retried boots desc, then runs desc, then test name asc.
    row_b = "| `tests/scenarios/test_b.py::t2` | 3 | 2 |"
    row_a = "| `tests/scenarios/test_a.py::t1` | 2 | 2 |"
    assert row_b in text and row_a in text
    assert text.index(row_b) < text.index(row_a)
    assert f"| {census.RNG_LOG_UNAVAILABLE} | - | 2 |" in text
    assert f"| {census.RNG_NOT_SCANNED} | - | 2 |" in text


def test_collect_scans_only_main_pushes_for_green_runs_and_reuses_red_scenario_logs(github):
    done = "=================== 45 passed in 90.00s (0:01:30) ===================\n"
    f = github(
        pages=[
            [
                # Green PR run: never scanned for RNG retries.
                _run(1, "success", day="2026-11-29"),
                # Green push to non-main branch: never scanned.
                _run(2, "success", day="2026-11-29", event="push", head_branch="dev"),
                # Green push to main: only SCENARIO_JOB's log is read.
                _main_push(3, "success", day="2026-11-29"),
                # Red run where host failed and scenario passed: no extra read -> NOT_SCANNED.
                _main_push(4, "failure", day="2026-11-29"),
                # Red PR run where scenario failed: reuses that single log for failures + retries.
                _run(5, "failure", day="2026-11-30"),
                # Green main push with 0 retries -> () distinct from UNREAD / NOT_SCANNED.
                _main_push(6, "success", day="2026-11-30"),
                # Green main push whose scenario log is unavailable -> UNREAD.
                _main_push(7, "success", day="2026-11-30"),
                # Green main push whose scenario job was skipped -> UNREAD, no log fetch.
                _main_push(8, "success", day="2026-11-30"),
                # Re-run of a main push whose attempt 1 passed with a retry.
                _main_push(9, "failure", attempt=2, day="2026-11-30"),
            ]
        ],
        attempts={9: _main_push(9, "success", day="2026-11-30")},
        jobs={
            1: [{"id": 10, "name": census.SCENARIO_JOB, "conclusion": "success"}],
            2: [{"id": 20, "name": census.SCENARIO_JOB, "conclusion": "success"}],
            3: [
                {"id": 30, "name": "host", "conclusion": "success"},
                {"id": 31, "name": census.SCENARIO_JOB, "conclusion": "success"},
                {"id": 32, "name": "feature gate", "conclusion": "success"},
            ],
            4: [
                {"id": 40, "name": "host", "conclusion": "failure"},
                {"id": 41, "name": census.SCENARIO_JOB, "conclusion": "success"},
            ],
            5: [{"id": 50, "name": census.SCENARIO_JOB, "conclusion": "failure"}],
            6: [{"id": 60, "name": census.SCENARIO_JOB, "conclusion": "success"}],
            7: [{"id": 70, "name": census.SCENARIO_JOB, "conclusion": "success"}],
            8: [{"id": 80, "name": census.SCENARIO_JOB, "conclusion": "skipped"}],
            9: [{"id": 90, "name": census.SCENARIO_JOB, "conclusion": "success"}],
        },
        logs={
            30: f"RNG-PROBE-RETRY tests/scenarios/test_never.py::host boot 1 attempt 1: x\n{done}",
            31: (
                "##[group]Run make test-scenarios\n"
                "  /w/test_net.py:95: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::t1 boot 1 attempt 1: stall\n"
                + done
            ),
            40: "test crates::host_fail ... FAILED\n",
            41: f"##[group]Run make test-scenarios\n{done}",
            50: (
                "##[group]Run make test-scenarios\n"
                "FAILED tests/scenarios/test_net.py::t3 - boom\n"
                "RNG-PROBE-RETRY tests/scenarios/test_net.py::t3 boot 1 attempt 1: stall\n"
                "  /w/test_net.py:95: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::t3 boot 1 attempt 1: stall\n"
                "=================== 1 failed, 44 passed, 1 warning in 80.00s ===================\n"
            ),
            60: f"##[group]Run make test-scenarios\n{done}",
            70: None,
            90: (
                "##[group]Run make test-scenarios\n"
                "  /w/test_alpine.py:99: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_alpine.py::t4 boot 1 attempt 1: stall\n"
                + done
            ),
        },
    )
    assert census.collect(REPO, 7) == [
        Run("2026-11-29", False, rng_retries=RngStatus.NOT_SCANNED),
        Run("2026-11-29", False, rng_retries=RngStatus.NOT_SCANNED),
        Run("2026-11-29", False, rng_retries=(("tests/scenarios/test_net.py::t1", 1),)),
        Run("2026-11-29", True, ("cargo:crates::host_fail",), rng_retries=RngStatus.NOT_SCANNED),
        Run(
            "2026-11-30",
            True,
            ("tests/scenarios/test_net.py::t3",),
            rng_retries=(("tests/scenarios/test_net.py::t3", 1),),
        ),
        Run("2026-11-30", False, rng_retries=()),
        Run("2026-11-30", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-30", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-30", False, rng_retries=(("tests/scenarios/test_alpine.py::t4", 1),)),
    ]
    # Runs 1 and 2 (PR / non-main push) had neither jobs nor logs fetched;
    # run 4's passing scenario job (41) and run 8's skipped job (80) weren't fetched.
    assert not any("runs/1/" in c or "runs/2/" in c for c in f.calls)
    assert f.logs_read == [31, 40, 50, 60, 70, 90]


def test_collect_red_run_cut_short_is_unread_and_failed_host_retries_ignored(github):
    f = github(
        pages=[[_run(1, "timed_out"), _run(2, "failure")]],
        jobs={
            # Run 1: failed scenario job cut short before pytest footer -> UNREAD (not 0).
            1: [{"id": 10, "name": census.SCENARIO_JOB, "conclusion": "timed_out"}],
            # Run 2: failed host job (with summary + RNG-PROBE-RETRY) next to failed scenario job.
            2: [
                {"id": 20, "name": "host", "conclusion": "failure"},
                {"id": 21, "name": census.SCENARIO_JOB, "conclusion": "failure"},
            ],
        },
        logs={
            10: (
                "##[group]Run make test-scenarios\n"
                "[gw1] [ 50%] FAILED tests/scenarios/test_a.py::hung\n"
                "##[error]The job has exceeded the maximum execution time\n"
            ),
            20: (
                "##[group]Run make test-host\n"
                "FAILED tests/harness/test_rng.py::test_x - boom\n"
                "RNG-PROBE-RETRY tests/scenarios/test_fake.py::from_host boot 1 attempt 1: stall\n"
                "=================== 1 failed in 2.00s ===================\n"
            ),
            21: (
                "##[group]Run make test-scenarios\n"
                "FAILED tests/scenarios/test_net.py::t_real - boom\n"
                "  /w/test_net.py:95: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::t_real boot 1 attempt 1: stall\n"
                "=================== 1 failed, 44 passed, 1 warning in 80.00s ===================\n"
            ),
        },
    )
    assert census.collect(REPO, 7) == [
        Run("2026-11-17", True, ("tests/scenarios/test_a.py::hung",), rng_retries=RngStatus.UNREAD),
        Run(
            "2026-11-17",
            True,
            ("tests/harness/test_rng.py::test_x", "tests/scenarios/test_net.py::t_real"),
            rng_retries=(("tests/scenarios/test_net.py::t_real", 1),),
        ),
    ]
    assert f.logs_read == [10, 20, 21]


def test_failing_and_malformed_green_run_jobs_do_not_abort_census(github, capsys):
    done = "=================== 1 passed in 1.00s ===================\n"
    f = github(
        pages=[
            [
                _main_push(1, "success"),
                _main_push(2, "success"),
                _main_push(3, "success"),
                _main_push(4, "success"),
                _main_push(5, "success"),
            ]
        ],
        jobs={
            1: RuntimeError("gh api ...: HTTP 403 rate limit"),
            2: json.JSONDecodeError("bad json", "{", 1),
            3: {"jobs": "not-a-list"},
            4: [{"name": census.SCENARIO_JOB}],  # missing id and conclusion
            5: [{"id": 50, "name": census.SCENARIO_JOB, "conclusion": "success"}],
        },
        logs={
            50: (
                "##[group]Run make test-scenarios\n"
                "  /w/test_net.py:95: UserWarning: RNG-PROBE-RETRY tests/scenarios/test_net.py::t1 boot 1 attempt 1: stall\n"
                + done
            )
        },
    )
    assert census.collect(REPO, 7) == [
        Run("2026-11-17", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-17", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-17", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-17", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-17", False, rng_retries=(("tests/scenarios/test_net.py::t1", 1),)),
    ]
    assert f.logs_read == [50]
    err = capsys.readouterr().err
    assert "run 1's jobs couldn't be read" in err and "403" in err
    assert "run 2's jobs couldn't be read" in err and "bad json" in err
    assert "run 3's jobs couldn't be read" in err
    assert "run 4's scenario job had no integer id" in err


def test_rate_limit_floor_stops_rng_only_scanning_and_reports_skipped_runs(github, capsys):
    done = "=================== 1 passed in 1.00s ===================\n"
    f = github(
        pages=[[_main_push(1, "success"), _main_push(2, "success"), _main_push(3, "success")]],
        rate_limits=[census.RATE_LIMIT_FLOOR, census.RATE_LIMIT_FLOOR - 1],
        jobs={
            1: [{"id": 10, "name": census.SCENARIO_JOB, "conclusion": "success"}],
            2: [{"id": 20, "name": census.SCENARIO_JOB, "conclusion": "success"}],
            3: [{"id": 30, "name": census.SCENARIO_JOB, "conclusion": "success"}],
        },
        logs={
            10: f"##[group]Run make test-scenarios\n{done}",
            20: f"##[group]Run make test-scenarios\n{done}",
            30: f"##[group]Run make test-scenarios\n{done}",
        },
    )
    assert census.collect(REPO, 7) == [
        Run("2026-11-17", False, rng_retries=()),
        Run("2026-11-17", False, rng_retries=RngStatus.UNREAD),
        Run("2026-11-17", False, rng_retries=RngStatus.UNREAD),
    ]
    # Only run 1 was scanned; once exhausted on run 2, run 3 did not even poll rate_limit.
    assert f.logs_read == [10]
    assert f.calls.count("rate_limit") == 2
    err = capsys.readouterr().err
    assert f"{census.RATE_LIMIT_FLOOR - 1} API requests remaining" in err
    assert "2 main-push run(s) not scanned" in err


def test_unreadable_rate_limit_stops_rng_only_scanning_non_fatally(github, capsys):
    f = github(
        pages=[[_main_push(1, "success")]],
        rate_limits=[RuntimeError("gh api rate_limit: 502")],
        jobs={1: [{"id": 10, "name": census.SCENARIO_JOB, "conclusion": "success"}]},
    )
    assert census.collect(REPO, 7) == [Run("2026-11-17", False, rng_retries=RngStatus.UNREAD)]
    assert f.logs_read == []
    err = capsys.readouterr().err
    assert "rate limit couldn't be read" in err
    assert "1 main-push run(s) not scanned" in err


@pytest.mark.parametrize(
    "conclusions,total",
    [
        (("success", "success"), 2),
        (("failure", "success"), 2),
        (("failure", "failure"), 2),
        (("failure",), 2),
        (("success",), 2),
        (("failure", "success"), 3),
        (("failure", "success", "success"), 3),
    ],
)
def test_collect_scenario_shards_sums_retries_and_counts_one_red_run(github, conclusions, total):
    def log(test, boots, failed=False):
        return (
            "##[group]Run make test-scenarios\n"
            + (f"FAILED {test} - boom\n" if failed else "")
            + "".join(
                f"RNG-PROBE-RETRY {test} boot {i} attempt 1: stall\n" for i in range(1, boots + 1)
            )
            + "=================== 1 passed in 1.00s ===================\n"
            + "##[group]Run LUMEN_ACCEL=tcg\nFAILED tests/scenarios/test_s.py::tcg_only - boom\n"
        )

    red = "failure" in conclusions
    names = [f"tests/scenarios/test_s.py::test_{i}" for i in range(len(conclusions))]
    complete = len(conclusions) == total
    fake = github(
        pages=[[_main_push(1, "success"), _main_push(2, "failure" if red else "success")]],
        jobs={
            1: [{"id": 10, "name": "build, audit, test", "conclusion": "success"}],
            2: [
                {
                    "id": 20 + i,
                    "name": f"build, audit, test ({i + 1}/{total})",
                    "conclusion": result,
                }
                for i, result in enumerate(conclusions)
            ]
            + [{"id": 99, "name": "host", "conclusion": "success"}],
        },
        logs={
            10: log(names[0], 1),
            **{
                20 + i: log(name, i + 2, conclusions[i] == "failure")
                for i, name in enumerate(names)
            },
            99: log("tests/scenarios/test_s.py::host_only", 9),
        },
    )
    runs = census.collect(REPO, 7)
    assert runs == [
        Run("2026-11-17", False, rng_retries=((names[0], 1),)),
        Run(
            "2026-11-17",
            red,
            tuple(t for t, c in zip(names, conclusions, strict=True) if c == "failure"),
            rng_retries=(
                tuple((name, i + 2) for i, name in enumerate(names))
                if complete
                else RngStatus.UNREAD
            ),
        ),
    ]
    assert fake.logs_read == [10] + ([20 + i for i in range(len(names))] if red or complete else [])
    retries = str(1 + sum(range(2, len(names) + 2))) if complete else "≥1 (1 unread)"
    assert f"| **all** | 2 | {int(red)} ({50 if red else 0}%) | 0 | {retries} |" in summary(runs)
