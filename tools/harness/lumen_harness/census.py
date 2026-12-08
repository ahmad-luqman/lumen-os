"""The flake census: how often CI's first attempt goes red, on what, and how
often virtio-rng boot probes had to retry.

A run's first attempt is what a pull request meets. A red one is a flake
when re-running the same commit passes; one whose re-run failed too, or
that wasn't re-run, may be either a flake or a fault in that push. So the
census counts every red first attempt and, of those, how many passed on a
re-run: a floor on the flakes. Each red first attempt's failing pytest
tests, ktests and host tests are read from its failed jobs' logs; those
already-read scenario logs plus passing `push` runs on `main` (bounded by
the GitHub API rate-limit floor) are scanned for `RNG-PROBE-RETRY` lines,
giving a floor on retried virtio-rng boots per day and per test. Runs
skipped by design (`RngStatus.NOT_SCANNED`: green non-main-push runs and
red runs whose scenario job passed) are reported separately from read
failures, budget-skipped runs and cut-short logs (`RngStatus.UNREAD`).
Only `ci.yml` is inspected: heavy-tier runs (`test_gvisor_socket_suite` in
`heavy.yml`) are not read (`make census`, through `gh`; CI's weekly
`flake-census` workflow writes it to the job summary). Self-tested in
tests/harness/test_census.py, with the GitHub API faked.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any

# What a CI log names as failed, each line maybe prefixed with a timestamp:
# - pytest's short summary, `FAILED tests/x.py::name - why` (or `ERROR` for
#   a setup error; an id may hold spaces, `[1-1 CPU]`; scenarios and harness
#   self-tests alike);
# - a ktest's TAP line, as pytest prints it (`E   not ok 25 - name`);
# - a host test, as cargo prints it (`test name ... FAILED`, with
#   ` - should panic` for one, or a doctest's `src/x.rs - f (line 3)`).
FAILED = re.compile(
    r"^(?:\S+ )?(?:"
    r"(?:FAILED|ERROR) (?P<scenario>tests/.+?)(?: - .*)?"
    r"|(?:E\s+)?not ok \d+ - (?P<ktest>\S+)"
    r"|test (?P<cargo>.+?)(?: - should panic)? \.\.\. FAILED"
    r")$",
    re.MULTILINE,
)
# xdist's progress lines (`[gw3] [ 54%] FAILED tests/...`): read only from a
# step with no short summary (pytest cut short: a timeout, a killed runner);
# else the summary is the record.
PROGRESS = re.compile(
    r"^(?:\S+ )?\[gw\d+\] \[ *\d+%\] (?:FAILED|ERROR) (?P<scenario>tests/\S+)", re.MULTILINE
)
# Colour codes in pytest's output.
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# Where each step's part of a job's log starts.
STEP = re.compile(r"^(?:\S+ )?##\[group\]Run ", re.MULTILINE)
# CI's re-run of failed scenarios under TCG (`.github/workflows/ci.yml`'s
# `--last-failed` step, whose script starts with it; tied by a test): it
# never decides a run, so what it prints isn't what failed the run. (Early
# CI's version of it, before PR #46, ran every scenario with no ISO built.)
TCG_RERUN = "LUMEN_ACCEL=tcg"
# How far into a step's part its echoed script can name TCG_RERUN or SCENARIO_STEP.
SCRIPT_ECHO = 2000
# The CI job and step that run `tests/scenarios` (`.github/workflows/ci.yml`,
# tied by a test): RNG probe retries are read only from this job's scenario
# step, so `host` self-tests and TCG re-runs are never counted.
SCENARIO_JOB = "build, audit, test"
SCENARIO_SHARD_JOB = re.compile(re.escape(SCENARIO_JOB) + r" \((\d+)/(\d+)\)")
SCENARIO_STEP = "make test-scenarios"
# Only passing `push` runs on `DEFAULT_BRANCH` receive extra RNG-only API reads
# (PR runs are skipped to stay within `github.token`'s hourly rate limit).
DEFAULT_BRANCH = "main"
# Stop RNG-only scanning when core API quota drops below this floor.
RATE_LIMIT_FLOOR = 200
# Pytest's final summary line (`=== 45 passed in 95.12s (0:01:35) ===`). Under
# xdist, a killed or timed-out step prints neither warnings nor stderr lines, so
# a step missing this footer is treated as unread rather than zero retries.
PYTEST_SUMMARY = re.compile(
    r"^(?:\S+ )?=+ .+ in \d+\.\d+s(?: \([^)]+\))? =+$",
    re.MULTILINE,
)
# `lumen_harness.rng._record_retry` emits `RNG-PROBE-RETRY <nodeid> boot <k>
# attempt <N>: <reason>` (older logs omitted `boot <k>`) both to stderr and via
# `warnings.warn`. Both forms are scanned into one distinct `(test, boot)` set,
# so a failing test appearing in both `warnings summary` and `Captured stderr
# call` is counted once.
RNG_RETRY_WARNING = re.compile(
    r"^.+?:\d+: UserWarning: RNG-PROBE-RETRY (?P<test>.+?) (?:boot (?P<boot>\d+) )?attempt \d+:",
    re.MULTILINE,
)
RNG_RETRY_STDERR = re.compile(
    r"^(?:\S+ )?RNG-PROBE-RETRY (?P<test>.+?) (?:boot (?P<boot>\d+) )?attempt \d+:",
    re.MULTILINE,
)
# A failed job whose log couldn't be read.
LOG_UNAVAILABLE = "(a failed job's log couldn't be read)"
# A run whose scenario log couldn't be read (fetch error, malformed response,
# budget-skipped, or cut-short pytest step).
RNG_LOG_UNAVAILABLE = "(scenario log unreadable, cut short, or budget-skipped)"
# A run skipped by design (green PR/non-main push, or red run whose scenario job passed).
RNG_NOT_SCANNED = "(not scanned: PR run or passing scenario job on a red run)"
# Conclusions that make a first attempt red; others are left out: cancelled
# (a newer push replaced it), skipped, neutral, action_required (it didn't
# really run), and None (not finished). A red attempt with no jobs at all
# never ran either, and is left out too. Within a red attempt, every job
# that didn't pass (or wasn't skipped) has its log read (and a failed scenario
# job's log is reused for RNG retries). For passing first attempts, only `push`
# runs on `DEFAULT_BRANCH` have their scenario job's log read for RNG retries.
RED = ("failure", "timed_out", "startup_failure")
PASSED = ("success", "skipped")


class RngStatus(Enum):
    """Why a run has no RNG retry counts (distinct from an empty tuple, 0)."""

    NOT_SCANNED = "not-scanned"
    UNREAD = "unread"


def _steps(log: str) -> tuple[list[str], bool]:
    """Split `log` (ANSI stripped) on `##[group]Run ` headers.

    Returns `(parts, grouped)`: when `grouped` is True, each item is one step's
    body starting at its echoed script; otherwise `[cleaned]`.
    """
    parts = STEP.split(ANSI.sub("", log))
    if len(parts) > 1:
        return parts[1:], True
    return parts, False


def failures_in_log(log: str) -> list[str]:
    """The tests a CI job's log says failed, each once, in the order the log
    first names them: pytest tests as `tests/...`, ktests by name, host
    tests as `cargo:<name>`. The TCG re-run's part of the log is left out."""
    found = []
    for part in _steps(log)[0]:
        # The step's own script is echoed at its start.
        if TCG_RERUN in part[:SCRIPT_ECHO]:
            continue
        named = [
            m["scenario"] or m["ktest"] or f"cargo:{m['cargo']}" for m in FAILED.finditer(part)
        ]
        if not any(n.startswith("tests/") for n in named):
            named += [m["scenario"] for m in PROGRESS.finditer(part)]
        found += named
    return list(dict.fromkeys(found))


def rng_retries_in_log(log: str) -> dict[str, int] | None:
    """Retried virtio-rng boots per test in a CI job's scenario step, in the
    order the log first names them, or None if no finished scenario step was
    found (so the count is unknown rather than zero).

    In a multi-step job log, only `SCENARIO_STEP` is scanned (leaving out host
    tests and the TCG re-run); a snippet with no `##[group]Run ` headers is
    scanned whole unless it is a TCG re-run. Both `warnings summary` and bare
    stderr lines are scanned into one distinct `(test, boot)` set, which
    prevents double-counting failing tests. A step missing pytest's final
    summary line (`PYTEST_SUMMARY`) is treated as unread (under xdist, a killed
    step prints neither warnings nor stderr). Counts are a floor.
    """
    parts, grouped = _steps(log)
    if grouped:
        step_parts = [p for p in parts if SCENARIO_STEP in p[:SCRIPT_ECHO]]
    else:
        step_parts = [] if TCG_RERUN in parts[0][:SCRIPT_ECHO] else parts

    if not step_parts or not all(PYTEST_SUMMARY.search(p) for p in step_parts):
        return None

    seen: set[tuple[str, str | None]] = set()
    boots: Counter[str] = Counter()
    for part in step_parts:
        for pattern in (RNG_RETRY_WARNING, RNG_RETRY_STDERR):
            for m in pattern.finditer(part):
                key = (m["test"], m["boot"])
                if key not in seen:
                    seen.add(key)
                    boots[m["test"]] += 1
    return dict(boots)


@dataclass(frozen=True)
class Run:
    """One CI run's first attempt."""

    # Its UTC date, `YYYY-MM-DD`.
    day: str
    red: bool
    # What its failed jobs' logs named (red runs only), each once.
    failures: tuple[str, ...] = ()
    # Whether a re-run of the same commit passed (red runs only).
    rerun_passed: bool = False
    # Retried virtio-rng boots in this attempt's scenario job, as `(test, boots)`
    # pairs, or `RngStatus.NOT_SCANNED` / `RngStatus.UNREAD`.
    rng_retries: tuple[tuple[str, int], ...] | RngStatus = RngStatus.NOT_SCANNED


def _share(n: int, of: int) -> str:
    return f"{n} ({100 * n // of if of else 0}%)"


def _rng_cell(boots: int, unread: int, not_scanned: int) -> str:
    notes = []
    if unread:
        notes.append(f"{unread} unread")
    if not_scanned:
        notes.append(f"{not_scanned} not scanned")
    return f"≥{boots} ({', '.join(notes)})" if notes else str(boots)


def summary(runs: list[Run]) -> str:
    """A Markdown census of `runs`: red first attempts, flakes, and retried
    virtio-rng boots per day and in all, then the tests that failed them and
    the tests with retried virtio-rng boots, most often first."""
    per_day = Counter(r.day for r in runs)
    red = Counter(r.day for r in runs if r.red)
    flaky = Counter(r.day for r in runs if r.red and r.rerun_passed)
    retried_day: Counter[str] = Counter()
    unread_day: Counter[str] = Counter()
    not_scanned_day: Counter[str] = Counter()
    retried_boots: Counter[str] = Counter()
    retried_runs: Counter[str] = Counter()
    for r in runs:
        if r.rng_retries is RngStatus.UNREAD:
            unread_day[r.day] += 1
            continue
        if r.rng_retries is RngStatus.NOT_SCANNED:
            not_scanned_day[r.day] += 1
            continue
        for t, n in r.rng_retries:
            retried_day[r.day] += n
            retried_boots[t] += n
        for t in {t for t, _ in r.rng_retries}:
            retried_runs[t] += 1

    lines = [
        "| Day | Runs | Red on first attempt | Of those, passed on a re-run | RNG-retried boots |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {d} | {per_day[d]} | {_share(red[d], per_day[d])} | {flaky[d]} "
        f"| {_rng_cell(retried_day[d], unread_day[d], not_scanned_day[d])} |"
        for d in sorted(per_day)
    ]
    lines.append(
        f"| **all** | {len(runs)} | {_share(red.total(), len(runs))} | {flaky.total()} "
        f"| {_rng_cell(retried_day.total(), unread_day.total(), not_scanned_day.total())} |"
    )
    tests = Counter(t for r in runs if r.red for t in set(r.failures))
    unnamed = sum(r.red and not r.failures for r in runs)
    lines += ["", "| Failed on a first attempt | Runs |", "|---|---|"]
    lines += [f"| `{t}` | {n} |" for t, n in sorted(tests.items(), key=lambda kv: (-kv[1], kv[0]))]
    if unnamed:
        lines.append(f"| (red, no test named in its logs) | {unnamed} |")

    lines += [
        "",
        "| RNG-retried boots on a first attempt | Retried boots | Runs |",
        "|---|---|---|",
    ]
    lines += [
        f"| `{t}` | {n} | {retried_runs[t]} |"
        for t, n in sorted(
            retried_boots.items(), key=lambda kv: (-kv[1], -retried_runs[kv[0]], kv[0])
        )
    ]
    if unread_day.total():
        lines.append(f"| {RNG_LOG_UNAVAILABLE} | - | {unread_day.total()} |")
    if not_scanned_day.total():
        lines.append(f"| {RNG_NOT_SCANNED} | - | {not_scanned_day.total()} |")
    return "\n".join(lines) + "\n"


def _gh(*args: str, tries: int = 3) -> str:
    """`gh api args`'s output, tried again (GitHub's API fails now and then)."""
    for attempt in range(tries):
        got = subprocess.run(["gh", "api", *args], check=False, capture_output=True, text=True)
        if got.returncode == 0:
            return got.stdout
        if attempt + 1 < tries:
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"gh api {' '.join(args)}: {got.stderr.strip()}")


def _json(path: str) -> Any:
    return json.loads(_gh(path))


def _log(repo: str, job_id: int) -> str | None:
    """A job's log, or None (said on stderr, with why) if it can't be had.
    Newer gh refuses to print colour codes without --allow-escape-sequences;
    an older one that doesn't know the flag is asked without it."""
    path = f"repos/{repo}/actions/jobs/{job_id}/logs"
    try:
        return _gh("--allow-escape-sequences", path)
    except RuntimeError as e:
        error = e
    if "unknown flag" in str(error):
        try:
            return _gh(path)
        except RuntimeError as e:
            error = e
    print(f"census: job {job_id}'s log couldn't be read: {error}", file=sys.stderr)
    return None


def _is_main_push(run: dict[str, Any]) -> bool:
    return run.get("event") == "push" and run.get("head_branch") == DEFAULT_BRANCH


def _rate_limit_remaining() -> int | None:
    """Remaining GitHub core API quota (`GET /rate_limit` is unmetered), or
    None (logged to stderr) if it couldn't be read."""
    try:
        data = _json("rate_limit")
        return int(data["resources"]["core"]["remaining"])
    except (RuntimeError, KeyError, TypeError, ValueError) as e:
        print(f"census: rate limit couldn't be read: {e}", file=sys.stderr)
        return None


def _jobs_optional(repo: str, run_id: int) -> list[dict[str, Any]] | None:
    """Attempt 1's jobs for an RNG-only scan, or None (logged to stderr) on
    error or malformed response."""
    try:
        data = _json(f"repos/{repo}/actions/runs/{run_id}/attempts/1/jobs")
        jobs = data["jobs"]
        if not isinstance(jobs, list) or not all(isinstance(j, dict) for j in jobs):
            raise TypeError("expected a list of job objects")
        return jobs
    except (RuntimeError, ValueError, KeyError, TypeError) as e:
        print(f"census: run {run_id}'s jobs couldn't be read: {e}", file=sys.stderr)
        return None


def _rng_retries_from_logs(logs: list[str | None]) -> tuple[tuple[str, int], ...] | RngStatus:
    if not logs:
        return RngStatus.UNREAD
    counts: Counter[str] = Counter()
    for log in logs:
        if log is None:
            return RngStatus.UNREAD
        parsed = rng_retries_in_log(log)
        if parsed is None:
            return RngStatus.UNREAD
        counts.update(parsed)
    return tuple(counts.items())


def _is_scenario_job(name: str) -> bool:
    return name == SCENARIO_JOB or SCENARIO_SHARD_JOB.fullmatch(name) is not None


def _scenario_shards_complete(jobs: list[dict[str, Any]]) -> bool:
    """Numbered jobs must include every sibling named by their denominator."""
    shards = [
        tuple(map(int, match.groups()))
        for job in jobs
        if (match := SCENARIO_SHARD_JOB.fullmatch(job.get("name", "")))
    ]
    if not shards:
        return True  # Historical runs had one unnumbered scenario job.
    total = shards[0][1]
    return (
        len(shards) == total
        and len({index for index, _ in shards}) == total
        and all(count == total and 1 <= index <= total for index, count in shards)
    )


def _collect_green_rng_retries(repo: str, run_id: int) -> tuple[tuple[str, int], ...] | RngStatus:
    jobs = _jobs_optional(repo, run_id)
    if jobs is None or not _scenario_shards_complete(jobs):
        return RngStatus.UNREAD
    scenario_logs: list[str | None] = []
    for job in jobs:
        if not _is_scenario_job(job.get("name", "")) or job.get("conclusion") == "skipped":
            continue
        job_id = job.get("id")
        if not isinstance(job_id, int) or isinstance(job_id, bool):
            print(f"census: run {run_id}'s scenario job had no integer id", file=sys.stderr)
            return RngStatus.UNREAD
        scenario_logs.append(_log(repo, job_id))
    return _rng_retries_from_logs(scenario_logs)


def collect(repo: str, days: int, workflow: str = "ci.yml") -> list[Run]:
    """The first attempts of `workflow`'s runs (pushes to main and pull
    requests) created in the last `days` days, those that didn't finish or
    really run left out (`RED`).

    Red runs reuse failed job logs and read the passing sibling shards when
    any scenario shard failed, summing `RNG-PROBE-RETRY` boots across shards
    (a red run whose scenario jobs all passed is marked
    `RngStatus.NOT_SCANNED`). An incomplete numbered shard set is always
    `RngStatus.UNREAD`. Passing runs are scanned for RNG retries only on
    `push` events to `DEFAULT_BRANCH`, non-fatally and only while core API
    quota stays at or above `RATE_LIMIT_FLOOR`; other passing runs are marked
    `RngStatus.NOT_SCANNED`, and budget-skipped or unreadable ones
    `RngStatus.UNREAD`.
    """
    since = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    runs: dict[int, Run] = {}
    listed: set[int] = set()
    budget_exhausted = False
    budget_remaining: int | None = None
    budget_skipped = 0
    page = 1
    while True:
        response = _json(
            f"repos/{repo}/actions/workflows/{workflow}/runs"
            f"?created=>={since}&per_page=100&page={page}"
        )
        batch = response["workflow_runs"]
        listed |= {r["id"] for r in batch}
        for r in batch:
            # Runs created while paging shift the pages: one may come twice.
            if r["id"] in runs:
                continue
            first = (
                r
                if r["run_attempt"] == 1
                else _json(f"repos/{repo}/actions/runs/{r['id']}/attempts/1")
            )
            conclusion = first["conclusion"]
            if conclusion not in RED and conclusion != "success":
                continue
            day = r["created_at"][:10]
            if conclusion in RED:
                jobs = _json(f"repos/{repo}/actions/runs/{r['id']}/attempts/1/jobs")["jobs"]
                if not jobs:
                    continue
                failures: list[str] = []
                scenario_logs: list[str | None] = []
                scenario_failed = any(
                    _is_scenario_job(job.get("name", "")) and job["conclusion"] not in PASSED
                    for job in jobs
                )
                for job in jobs:
                    scenario = _is_scenario_job(job.get("name", ""))
                    failed = job["conclusion"] not in PASSED
                    if not failed and not (
                        scenario_failed and scenario and job["conclusion"] == "success"
                    ):
                        continue
                    log = _log(repo, job["id"])
                    if failed:
                        failures += [LOG_UNAVAILABLE] if log is None else failures_in_log(log)
                    if scenario:
                        scenario_logs.append(log)
                rerun_passed = r["run_attempt"] > 1 and r["conclusion"] == "success"
                rng_retries: tuple[tuple[str, int], ...] | RngStatus = (
                    _rng_retries_from_logs(scenario_logs)
                    if scenario_logs
                    else RngStatus.NOT_SCANNED
                )
                if not _scenario_shards_complete(jobs):
                    rng_retries = RngStatus.UNREAD
                runs[r["id"]] = Run(
                    day,
                    True,
                    tuple(dict.fromkeys(failures)),
                    rerun_passed,
                    rng_retries,
                )
                continue

            rng_retries = RngStatus.NOT_SCANNED
            if _is_main_push(first):
                if not budget_exhausted:
                    remaining = _rate_limit_remaining()
                    if remaining is None or remaining < RATE_LIMIT_FLOOR:
                        budget_exhausted = True
                        budget_remaining = remaining
                if budget_exhausted:
                    budget_skipped += 1
                    rng_retries = RngStatus.UNREAD
                else:
                    rng_retries = _collect_green_rng_retries(repo, r["id"])
            runs[r["id"]] = Run(day, False, rng_retries=rng_retries)
        if len(batch) < 100:
            # GitHub lists at most 1000 runs for a filter: say if it cut some.
            if len(listed) < response.get("total_count", 0):
                print(
                    f"census: GitHub listed {len(listed)} of {response['total_count']} runs; "
                    "the oldest are missing (ask for fewer days)",
                    file=sys.stderr,
                )
            if budget_skipped:
                detail = (
                    f"with {budget_remaining} API requests remaining (floor {RATE_LIMIT_FLOOR})"
                    if budget_remaining is not None
                    else "(rate limit unavailable)"
                )
                print(
                    f"census: stopped RNG-only scanning {detail}; "
                    f"{budget_skipped} main-push run(s) not scanned",
                    file=sys.stderr,
                )
            return list(runs.values())
        page += 1


def run_census(repo: str | None, days: int) -> int:
    """`make census`: the census of the last `days` days, printed."""
    repo = repo or _gh("repos/{owner}/{repo}", "--jq", ".full_name").strip()
    print(f"## CI's first attempts over the last {days} days ({repo})\n")
    print(summary(collect(repo, days)))
    return 0
