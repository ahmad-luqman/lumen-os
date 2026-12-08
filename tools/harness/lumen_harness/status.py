"""Generate docs/STATUS.md from test results (hard rule 10: one status doc, from tests).

Inputs (`make test` and `make test-heavy`; JUnit suites carry a commit stamp):
  build/test-results/scenarios.xml        PR scenario JUnit
  build/test-results/scenarios-heavy.xml  heavy scenario JUnit (must match HEAD)
  build/test-results/harness.xml          harness self-test JUnit
  build/test-results/ktest.tap            in-kernel TAP (LUMEN_ARTIFACTS_DIR
                                        keeps a re-run's copy apart)
  build/test-results/audit.json           result of `make audit`
  build/test-results/cargo.json           result of `cargo test` per crate

Features in tests/features/*.toml map to tests. A feature is passing only if
all its patterns match evidence and every match passed. Heavy features name
only scenarios, with evidence stamped with a clean HEAD. Writes apply the same
freshness check to PR scenarios; the PR gate keeps its last-run policy.

`--check --tier pr|heavy|all` fails if any selected feature is not passing.
`--write --tier all` writes failing and missing rows too, including absent/stale heavy
results on hosts without KVM. Neither mode reads previous STATUS.md rows.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path

from . import BUILD_DIR, REPO_ROOT, rerun_dir, tap
from .gvisor import Shard

RESULTS = BUILD_DIR / "test-results"
STATUS_MD = REPO_ROOT / "docs" / "STATUS.md"
FEATURES_DIR = REPO_ROOT / "tests" / "features"
FEATURE_TIERS = ("pr", "heavy")
SELECTIONS = (*FEATURE_TIERS, "all")
COMMIT_PROPERTY = "commit"
SHARD_PROPERTY = "shard"
SCENARIO_REPORTS = {"pr": "scenarios.xml", "heavy": "scenarios-heavy.xml"}
_PR_SOURCES: dict[str, str] = {
    SCENARIO_REPORTS["pr"]: "scenario",
    "harness.xml": "harness",
    "ktest.tap": "ktest",
    "audit.json": "audit",
    "cargo.json": "cargo",
}
PR_RESULT_FILES: tuple[str, ...] = tuple(_PR_SOURCES)

ICON = {
    "pass": "passing",
    "fail": "**FAILING**",
    "missing": "not run",
    "heavy_missing": "not run (no heavy results for this commit)",
    "scenario_missing": "not run (no results for this commit)",
}


def current_commit() -> str:
    """HEAD with a -dirty suffix when tracked files differ; Git errors propagate."""
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip()
    dirty = subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=no"], cwd=REPO_ROOT, text=True
    )
    return f"{commit}-dirty" if dirty else commit


def report_is_current(path: Path, commit: str) -> bool:
    """Every suite must carry the clean checkout's exact stamp; dirty runs never match."""
    if commit.endswith("-dirty") or not path.exists():
        return False
    try:
        suites = list(ET.parse(path).iter("testsuite"))
    except ET.ParseError:
        return False
    return bool(suites) and all(
        [p.get("value") for p in suite.findall(f"./properties/property[@name='{COMMIT_PROPERTY}']")]
        == [commit]
        for suite in suites
    )


def junit_results(path: Path, prefix: str) -> dict[str, bool]:
    """Read JUnit results, ANDing duplicate cases and requiring every shard 1..n.

    Testcases stamped with `<property name="shard" value="i/n"/>` pass only
    when every shard `1..n` is present and passed; a failing, duplicate, or
    inconsistent shard fails, and a proper subset of shards leaves the test
    absent (not run) so one shard can never satisfy a feature row (hard rule 1).
    """
    out: dict[str, bool] = {}
    sharded: dict[str, list[tuple[str, bool]]] = {}
    if not path.exists():
        return out
    for case in ET.parse(path).iter("testcase"):
        if case.find("skipped") is not None:
            continue
        module = case.get("classname", "").rsplit(".", 1)[-1]
        name = case.get("name", "")
        tid = f"{prefix}:{module}::{name}"
        ok = not any(case.find(t) is not None for t in ("failure", "error"))
        shard_props = [
            p.get("value", "")
            for p in case.findall(f"./properties/property[@name='{SHARD_PROPERTY}']")
        ]
        if shard_props:
            if len(shard_props) != 1:
                out[tid] = False
            else:
                sharded.setdefault(tid, []).append((shard_props[0], ok))
        else:
            out[tid] = out.get(tid, True) and ok
    for tid, entries in sharded.items():
        if any(not ok for _, ok in entries):
            out[tid] = False
            continue
        totals: set[int] = set()
        seen: set[int] = set()
        invalid = False
        for spec, _ in entries:
            try:
                shard = Shard.parse(spec)
            except ValueError:
                invalid = True
                break
            if shard.index in seen:
                invalid = True
                break
            totals.add(shard.total)
            seen.add(shard.index)
        if invalid or len(totals) != 1:
            out[tid] = False
        elif seen == set(range(1, next(iter(totals)) + 1)):
            out[tid] = out.get(tid, True)
        elif out.get(tid) is True:
            del out[tid]
    return out


def merge_junit(output: Path, inputs: Sequence[Path]) -> int:
    """Combine JUnit `<testsuite>` elements from `inputs` into `output`.

    Preserves each suite's commit property and each testcase's shard property
    so `report_is_current` and `junit_results` verify every shard. Missing
    inputs are named on stderr and return non-zero (while still merging the
    remaining inputs so `status --check` writes the summary); malformed XML
    fails closed by writing `<testsuites/>` and returning non-zero.
    """
    root = ET.Element("testsuites")
    missing = False
    corrupt = False
    for path in inputs:
        if not path.exists():
            print(f"merge-junit: missing input {path}", file=sys.stderr)
            missing = True
            continue
        try:
            tree = ET.parse(path)
        except ET.ParseError as error:
            print(f"merge-junit: {path}: {error}", file=sys.stderr)
            corrupt = True
            break
        for suite in tree.iter("testsuite"):
            root.append(suite)
    if corrupt:
        root = ET.Element("testsuites")
    output.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(output, encoding="utf-8", xml_declaration=True)
    return 0 if not (missing or corrupt) else 1


def collect_results(tier: str, *, freshness: dict[str, bool] | None = None) -> dict[str, bool]:
    """Read current results; scenario evidence stays within the requested tier."""
    if tier not in SELECTIONS:
        raise ValueError(f"unknown status tier {tier!r}")
    if freshness is None:
        freshness = {}
        if tier in ("heavy", "all"):
            freshness["heavy"] = report_is_current(
                RESULTS / SCENARIO_REPORTS["heavy"], current_commit()
            )
    results: dict[str, bool] = {}
    if tier in ("pr", "all"):
        for filename in PR_RESULT_FILES:
            prefix = _PR_SOURCES[filename]
            if prefix == "scenario" and not freshness.get("pr", True):
                continue
            path = RESULTS / filename
            if filename.endswith(".xml"):
                results |= junit_results(path, prefix)
            elif filename.endswith(".tap"):
                if path.exists():
                    for c in tap.parse(path.read_text()).cases:
                        results[f"{prefix}:{c.name}"] = c.ok
            elif filename == "audit.json":
                try:
                    evidence = json.loads(path.read_text())
                    if not isinstance(evidence, dict):
                        raise TypeError("expected a JSON object")
                except FileNotFoundError:
                    continue
                except (OSError, UnicodeError, json.JSONDecodeError, TypeError) as error:
                    print(
                        f"status: {path}: invalid audit evidence; treating as not run: {error}",
                        file=sys.stderr,
                    )
                    continue
                for key, ok in evidence.items():
                    results[f"{prefix}:{key}"] = ok is True
            elif filename.endswith(".json"):
                if path.exists():
                    for key, ok in json.loads(path.read_text()).items():
                        results[f"{prefix}:{key}"] = bool(ok)
            else:
                raise ValueError(f"unsupported result file {filename!r}")
    if tier in ("heavy", "all") and freshness["heavy"]:
        results |= junit_results(RESULTS / SCENARIO_REPORTS["heavy"], "scenario")
    return results


def pattern_matches(pattern: str, test_id: str) -> bool:
    """`*` is the only wildcard (brackets are literal: pytest IDs use `[param]`)."""
    rx = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return re.match(rx, test_id) is not None


def feature_status(patterns: list[str], results: dict[str, bool]) -> str:
    any_missing = False
    for pat in patterns:
        matched = [ok for tid, ok in results.items() if pattern_matches(pat, tid)]
        if not matched:
            any_missing = True
        elif not all(matched):
            return "fail"
    return "missing" if any_missing else "pass"


def load_features() -> list[dict]:
    features: list[dict] = []
    for path in sorted(FEATURES_DIR.glob("*.toml")):
        for f in tomllib.loads(path.read_text()).get("feature", []):
            unknown = f.keys() - {"name", "milestone", "tests", "tier"}
            if unknown:
                raise ValueError(f"{path}: unknown feature keys: {', '.join(sorted(unknown))}")
            missing = {"name", "milestone", "tests"} - f.keys()
            if missing:
                raise ValueError(f"{path}: missing feature keys: {', '.join(sorted(missing))}")
            if (
                not isinstance(f["tests"], list)
                or not f["tests"]
                or not all(isinstance(p, str) and p for p in f["tests"])
            ):
                raise ValueError(f"{path}: feature tests must be a non-empty list of test patterns")
            tier = f.get("tier", "pr")
            if tier not in FEATURE_TIERS:
                raise ValueError(f"{path}: unknown feature tier {tier!r} (expected pr or heavy)")
            if tier == "heavy" and any(not p.startswith("scenario:") for p in f["tests"]):
                raise ValueError(f"{path}: heavy features may list only scenario: patterns")
            features.append({**f, "area": path.stem, "tier": tier})
    return features


def render(evaluated: list[tuple[dict, str]]) -> str:
    rows = []
    for f, st in evaluated:
        tests = "<br>".join(f"`{t}`" for t in f["tests"])
        rows.append(f"| {f['milestone']} | {f['area']} | {f['name']} | {ICON[st]} | {tests} |")
    lines = [
        "# Lumen status",
        "",
        "<!-- Generated by `make status` from test results. Do not edit by hand. -->",
        "",
        "Only features with automated tests appear here (hard rule 1). Planned work",
        "is in [ROADMAP.md](ROADMAP.md). PR and heavy features have separate CI gates;",
        "`make status` writes failures and missing results too. Scenario results must match a clean HEAD.",
        "",
        "| Milestone | Area | Feature | Status | Tests |",
        "|---|---|---|---|---|",
        *rows,
        "",
        "## Known gaps (exceptions to the hard rules)",
        "",
        "- Rule 4 (stacks from the allocator with guard pages): early boot runs on",
        "  Limine's stack, without a guard page, until `kmain` switches to an",
        "  allocated one right after `mm::init`; #DF, NMI and #MC run on it too",
        "  (no IST yet), so a #DF from a broken stack pointer then is a triple fault.",
        "  Each other CPU also starts on a Limine stack, until it loads the kernel's",
        "  page tables; nothing in that stretch may fault: its IST stacks are mapped",
        "  only in those (an NMI, #DF or #MC there is a triple fault), and any other",
        "  exception loses its report. CPUs past the limit of 8 halt for good on their",
        "  Limine stacks.",
        "",
    ]
    return "\n".join(lines)


def missing_tap_hint(bad: list[dict]) -> str | None:
    """Why ktests show as not run, if a failing feature lists one and there is
    no ktest.tap: the ktest scenario didn't run, or saved its TAP elsewhere
    because LUMEN_ARTIFACTS_DIR was set (a re-run's copy is never read)."""
    tap_file = RESULTS / "ktest.tap"
    if tap_file.exists() or not any(p.startswith("ktest:") for f in bad for p in f["tests"]):
        return None
    try:
        rerun = rerun_dir()
    except ValueError:
        rerun = None  # an invalid value is reported where the TAP is saved
    if rerun and (rerun / "ktest.tap").exists():
        return (
            f"status: no {tap_file}, but there is {rerun / 'ktest.tap'}: LUMEN_ARTIFACTS_DIR "
            "keeps a re-run's ktest results apart (unset it for a first run)"
        )
    return (
        f"status: no {tap_file}: the ktest scenario did not run, or ran with "
        "LUMEN_ARTIFACTS_DIR set (its TAP is then in that directory)"
    )


def run_status(write: bool, check: bool, tier: str | None = None) -> int:
    if tier is None:
        tier = "all" if write else "pr"
    if write and tier != "all":
        print("status: --write needs --tier all", file=sys.stderr)
        return 1
    missing_reports = (
        check
        and tier == "all"
        and not all((RESULTS / name).is_file() for name in ("scenarios.xml", "scenarios-heavy.xml"))
    )
    if missing_reports:
        print("status: --tier all needs both result files", file=sys.stderr)
    try:
        features = [f for f in load_features() if tier == "all" or f["tier"] == tier]
    except ValueError as error:
        print(f"status: {error}", file=sys.stderr)
        return 1
    selected_tiers = {f["tier"] for f in features}
    freshness = {}
    if write or "heavy" in selected_tiers:
        commit = current_commit()
        freshness = {
            t: report_is_current(RESULTS / SCENARIO_REPORTS[t], commit)
            for t in selected_tiers
            if write or t == "heavy"
        }
    by_tier = {t: collect_results(t, freshness=freshness) for t in selected_tiers}
    evaluated = []
    for f in features:
        st = feature_status(f["tests"], by_tier[f["tier"]])
        if (
            st == "missing"
            and not freshness.get(f["tier"], True)
            and any(p.startswith("scenario:") for p in f["tests"])
        ):
            st = "heavy_missing" if f["tier"] == "heavy" else "scenario_missing"
        evaluated.append((f, st))
    text = render(evaluated)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as fh:
            fh.write(text + "\n")
    bad = [(f, st) for f, st in evaluated if st != "pass"]
    for f, st in bad:
        results = by_tier[f["tier"]]
        print(f"status: {ICON[st]}: [{f['area']}] {f['name']}", file=sys.stderr)
        for pat in f["tests"]:
            matched = {t: ok for t, ok in results.items() if pattern_matches(pat, t)}
            if not matched:
                print(f"    {pat}: no test ran with this id", file=sys.stderr)
            for t, ok in matched.items():
                if not ok:
                    print(f"    {t}: failed", file=sys.stderr)
    if hint := missing_tap_hint([f for f, _ in bad]):
        print(hint, file=sys.stderr)
    if write:
        STATUS_MD.write_text(text)
        print(f"status: wrote {STATUS_MD.relative_to(REPO_ROOT)}")
    if check:
        if bad or missing_reports:
            print(f"status: {len(bad)} feature(s) not passing", file=sys.stderr)
            return 1
        print(f"status: all {len(evaluated)} features passing")
    return 0
