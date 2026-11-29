"""STATUS.md must only say "passing" when every listed test ran and passed."""

import subprocess

import pytest
from lumen_harness import status
from lumen_harness.status import feature_status, pattern_matches


def test_brackets_are_literal_and_star_globs():
    assert pattern_matches("scenario:t::f[df]", "scenario:t::f[df]")
    assert not pattern_matches("scenario:t::f[df]", "scenario:t::fd")
    assert pattern_matches("scenario:t::f[*]", "scenario:t::f[pf]")
    assert pattern_matches("harness:test_tap::*", "harness:test_tap::test_x")


def test_feature_status():
    results = {"a:x::1": True, "a:x::2": True, "a:y::1": False}
    assert feature_status(["a:x::*"], results) == "pass"
    assert feature_status(["a:x::*", "a:y::1"], results) == "fail"
    assert feature_status(["a:x::1", "a:z::*"], results) == "missing"
    assert feature_status(["a:z::*"], {}) == "missing"


@pytest.fixture
def results_dir(tmp_path, monkeypatch):
    """One feature (`harness:test_x::t`) and an empty results dir (returned) for
    the test to fill."""
    features = tmp_path / "features"
    features.mkdir()
    (features / "demo.toml").write_text(
        '[[feature]]\nname = "Thing"\nmilestone = "M1"\ntests = ["harness:test_x::t"]\n'
    )
    results = tmp_path / "results"
    results.mkdir()
    monkeypatch.setattr(status, "FEATURES_DIR", features)
    monkeypatch.setattr(status, "RESULTS", results)
    monkeypatch.setattr(status, "current_commit", lambda: "head")
    # Under CI, run_status would append these fake tables to the job summary.
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return results


@pytest.mark.parametrize(
    ("body", "shown", "rc"),
    [("", "passing", 0), ("<failure/>", "**FAILING**", 1)],
    ids=["passing", "failing"],
)
def test_ci_job_summary_gets_the_table(results_dir, tmp_path, monkeypatch, body, shown, rc):
    (results_dir / "harness.xml").write_text(
        f'<testsuite><testcase classname="tests.harness.test_x" name="t">{body}'
        "</testcase></testsuite>"
    )
    summary = tmp_path / "summary.md"
    summary.write_text("from an earlier step\n")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert status.run_status(write=False, check=True) == rc
    text = summary.read_text()
    assert text.startswith("from an earlier step\n# Lumen status\n")
    assert f"| M1 | demo | Thing | {shown} | `harness:test_x::t` |" in text


@pytest.fixture
def ktest_feature(results_dir):
    """A second feature, listing a ktest (`ktest:k::t`)."""
    (results_dir.parent / "features/k.toml").write_text(
        '[[feature]]\nname = "Kernel thing"\nmilestone = "M1"\ntests = ["ktest:k::t"]\n'
    )
    return results_dir


def status_hint(capsys) -> list[str]:
    """The lines run_status printed about ktest.tap."""
    assert status.run_status(write=False, check=True) == 1
    return [line for line in capsys.readouterr().err.splitlines() if "ktest.tap" in line]


def test_a_missing_ktest_tap_is_explained(ktest_feature, monkeypatch, capsys):
    monkeypatch.delenv("LUMEN_ARTIFACTS_DIR", raising=False)
    [hint] = status_hint(capsys)
    assert hint == (
        f"status: no {ktest_feature / 'ktest.tap'}: the ktest scenario did not run, or ran "
        "with LUMEN_ARTIFACTS_DIR set (its TAP is then in that directory)"
    )


def test_a_ktest_tap_saved_in_a_rerun_dir_is_named(ktest_feature, tmp_path, monkeypatch, capsys):
    # LUMEN_ARTIFACTS_DIR set on a first run: the ktest scenario saved its TAP
    # in the re-run's directory, which status never reads.
    rerun = tmp_path / "rerun"
    rerun.mkdir()
    (rerun / "ktest.tap").write_text("ok 1 - k::t\n")
    monkeypatch.setenv("LUMEN_ARTIFACTS_DIR", str(rerun))
    [hint] = status_hint(capsys)
    assert f"but there is {rerun / 'ktest.tap'}: LUMEN_ARTIFACTS_DIR keeps" in hint, hint


def test_the_hint_survives_an_invalid_rerun_dir(ktest_feature, monkeypatch, capsys):
    monkeypatch.setenv("LUMEN_ARTIFACTS_DIR", "build/test-results")
    [hint] = status_hint(capsys)
    assert ": the ktest scenario did not run, or ran with LUMEN_ARTIFACTS_DIR set" in hint, hint


def test_no_hint_with_a_ktest_tap_or_no_failing_ktest_feature(results_dir, monkeypatch, capsys):
    monkeypatch.delenv("LUMEN_ARTIFACTS_DIR", raising=False)
    # Only the harness feature fails: the ktests are not the problem.
    assert status_hint(capsys) == []
    (results_dir.parent / "features/k.toml").write_text(
        '[[feature]]\nname = "Kernel thing"\nmilestone = "M1"\ntests = ["ktest:k::t"]\n'
    )
    (results_dir / "ktest.tap").write_text("TAP version 13\n1..1\nnot ok 1 - k::t\n")
    assert status_hint(capsys) == []


@pytest.mark.parametrize("pr", [None, "pass", "fail", "skip"])
@pytest.mark.parametrize("heavy", [None, "pass", "fail", "skip"])
def test_heavy_tier_is_gated_apart(results_dir, monkeypatch, pr, heavy):
    from lumen_harness.__main__ import main

    features = results_dir.parent / "features/demo.toml"
    features.write_text(
        '[[feature]]\nname = "PR"\nmilestone = "M9"\n'
        'tests = ["scenario:test_demo::pr_case[*]"]\n'
        '[[feature]]\nname = "Heavy"\nmilestone = "M9"\ntier = "heavy"\n'
        'tests = ["scenario:test_demo::heavy_case[*]"]\n'
    )
    assert [f["tier"] for f in status.load_features()] == ["pr", "heavy"]
    bodies = {"pass": "", "fail": "<failure/>", "skip": "<skipped/>"}
    for tier, outcome, other, filename in (
        ("pr", pr, "heavy", "scenarios.xml"),
        ("heavy", heavy, "pr", "scenarios-heavy.xml"),
    ):
        if outcome is not None:
            # A passing copy of the other tier's test must never satisfy it.
            (results_dir / filename).write_text(
                '<testsuite><properties><property name="commit" value="head"/></properties>'
                '<testcase classname="tests.scenarios.test_demo" '
                f'name="{tier}_case[bad]">{bodies[outcome]}</testcase>'
                '<testcase classname="tests.scenarios.test_demo" '
                f'name="{other}_case[wrong-file]"/>'
                "</testsuite>"
            )
    for tier, ok in (
        ("pr", pr == "pass"),
        ("heavy", heavy == "pass"),
        ("all", pr == heavy == "pass"),
    ):
        monkeypatch.setattr("sys.argv", ["lumen_harness", "status", "--check", "--tier", tier])
        assert main() == (0 if ok else 1), tier
    merged = status.collect_results("all")
    if pr is not None:
        assert merged["scenario:test_demo::heavy_case[wrong-file]"]
    if heavy is not None:
        assert merged["scenario:test_demo::pr_case[wrong-file]"]


def test_a_tier_does_not_read_the_other_report(results_dir):
    (results_dir / "scenarios-heavy.xml").write_text("not XML")
    (results_dir / "harness.xml").write_text(
        '<testsuite><testcase classname="test_x" name="t"/></testsuite>'
    )
    assert status.run_status(write=False, check=True, tier="pr") == 0
    (results_dir / "scenarios.xml").write_text("not XML either")
    heavy_feature = results_dir.parent / "features/heavy.toml"
    heavy_feature.write_text(
        '[[feature]]\nname = "Heavy"\nmilestone = "M9"\ntier = "heavy"\n'
        'tests = ["scenario:test_x::t"]\n'
    )
    (results_dir / "scenarios-heavy.xml").write_text(
        '<testsuite><properties><property name="commit" value="head"/></properties>'
        '<testcase classname="test_x" name="t"/></testsuite>'
    )
    assert status.run_status(write=False, check=True, tier="heavy") == 0
    # No heavy rows yet: no evidence is needed, including PR harness results.
    heavy_feature.unlink()
    (results_dir / "harness.xml").unlink()
    (results_dir / "scenarios-heavy.xml").write_text("not XML")
    assert status.run_status(write=False, check=True, tier="heavy") == 0


@pytest.mark.parametrize("tier", ["hevy", "all"])
def test_unknown_feature_tiers_fail_the_gate(results_dir, capsys, tier):
    feature = results_dir.parent / "features/demo.toml"
    feature.write_text(feature.read_text() + f'tier = "{tier}"\n')
    assert status.run_status(write=False, check=True, tier="pr") == 1
    assert f"unknown feature tier {tier!r}" in capsys.readouterr().err


@pytest.mark.parametrize("commit", [None, "old", "head-dirty", "head"])
@pytest.mark.parametrize("outcome", ["pass", "fail"])
def test_status_write_includes_failures_and_missing_heavy_results(
    results_dir, monkeypatch, capsys, commit, outcome
):
    output = results_dir.parent / "STATUS.md"
    output.write_text("old passing rows\n")
    monkeypatch.setattr(status, "STATUS_MD", output)
    monkeypatch.setattr(status, "REPO_ROOT", results_dir.parent)
    (results_dir.parent / "features/heavy.toml").write_text(
        '[[feature]]\nname = "Heavy"\nmilestone = "M9"\ntier = "heavy"\n'
        'tests = ["scenario:test_x::t"]\n'
    )
    (results_dir / "harness.xml").write_text(
        '<testsuite><testcase classname="test_x" name="t"><failure/></testcase></testsuite>'
    )
    report = results_dir / "scenarios-heavy.xml"
    if commit is not None:
        body = "<failure/>" if outcome == "fail" else ""
        report.write_text(
            f'<testsuite><properties><property name="commit" value="{commit}"/></properties>'
            f'<testcase classname="test_x" name="t">{body}</testcase></testsuite>'
        )
    # Writing needs neither both XML files nor a passing PR row, even with no KVM.
    assert status.run_status(write=True, check=False, tier="all") == 0
    text = output.read_text()
    assert "old passing rows" not in text
    assert "| Thing | **FAILING** |" in text
    if commit != "head":
        expected = "not run (no heavy results for this commit)"
    elif outcome == "fail":
        expected = "**FAILING**"
    else:
        expected = "passing"
    assert f"| Heavy | {expected} |" in text
    assert ("no heavy results for this commit" in capsys.readouterr().err) == (commit != "head")
    assert status.run_status(write=False, check=True, tier="heavy") == (
        0 if commit == "head" and outcome == "pass" else 1
    )
    # A subsequent missing PR report replaces its old failing row with not run.
    (results_dir / "harness.xml").unlink()
    assert status.run_status(write=True, check=False, tier="all") == 0
    assert "| Thing | not run |" in output.read_text()


@pytest.mark.parametrize(
    "stamp",
    [
        "",
        '<property name="commit" value="old"/>',
        '<property name="commit" value="head"/><property name="commit" value="old"/>',
    ],
)
def test_unstamped_or_conflicting_heavy_commits_are_not_evidence(results_dir, stamp):
    (results_dir / "scenarios-heavy.xml").write_text(
        f"<testsuite><properties>{stamp}</properties>"
        '<testcase classname="test_x" name="t"/></testsuite>'
    )
    assert status.collect_results("heavy") == {}


def test_every_heavy_suite_must_match_head(results_dir):
    (results_dir / "scenarios-heavy.xml").write_text(
        '<testsuites><testsuite><properties><property name="commit" value="head"/>'
        '</properties><testcase classname="test_x" name="t"/></testsuite>'
        '<testsuite><testcase classname="test_y" name="t"/></testsuite></testsuites>'
    )
    assert status.collect_results("heavy") == {}


@pytest.mark.parametrize("prefix", ["ktest", "harness", "cargo", "audit"])
def test_heavy_features_reject_non_scenario_patterns(results_dir, prefix):
    patterns = f'["scenario:test_x::t", "{prefix}:t"]'
    (results_dir.parent / "features/demo.toml").write_text(
        f'[[feature]]\nname = "Heavy"\nmilestone = "M9"\ntier = "heavy"\ntests = {patterns}\n'
    )
    with pytest.raises(ValueError, match="heavy features may list only scenario:"):
        status.load_features()
    assert status.run_status(write=False, check=True, tier="heavy") == 1


@pytest.mark.parametrize("key", ["teir", "test", "extra"])
def test_unknown_feature_keys_are_rejected(results_dir, key):
    path = results_dir.parent / "features/demo.toml"
    path.write_text(path.read_text() + f'{key} = "heavy"\n')
    with pytest.raises(ValueError, match=f"unknown feature keys: {key}"):
        status.load_features()
    assert status.run_status(write=False, check=True, tier="pr") == 1


def test_all_gate_requires_both_reports_but_writing_does_not(results_dir, monkeypatch, capsys):
    output = results_dir.parent / "STATUS.md"
    monkeypatch.setattr(status, "STATUS_MD", output)
    monkeypatch.setattr(status, "REPO_ROOT", results_dir.parent)
    (results_dir / "harness.xml").write_text(
        '<testsuite><testcase classname="test_x" name="t"/></testsuite>'
    )
    for filename in (None, "scenarios.xml", "scenarios-heavy.xml"):
        if filename:
            (results_dir / filename).write_text("<testsuite/>")
        assert status.run_status(write=True, check=False, tier="all") == 0
        assert output.exists()
        assert status.run_status(write=False, check=True, tier="all") == (
            0 if filename == "scenarios-heavy.xml" else 1
        )
        error = capsys.readouterr().err
        assert ("--tier all needs both result files" in error) == (
            filename != "scenarios-heavy.xml"
        )
        assert "--write needs" not in error and "fresh" not in error


def test_status_write_requires_all_tier_selection(results_dir, monkeypatch, capsys):
    from lumen_harness.__main__ import main

    output = results_dir.parent / "STATUS.md"
    output.write_text("complete table\n")
    monkeypatch.setattr(status, "STATUS_MD", output)
    monkeypatch.setattr(status, "REPO_ROOT", results_dir.parent)
    for tier in ("pr", "heavy"):
        assert status.run_status(write=True, check=False, tier=tier) == 1
        assert capsys.readouterr().err == "status: --write needs --tier all\n"
        assert output.read_text() == "complete table\n"
    # The pre-tier CLI remains valid: an unspecified write tier means all.
    assert status.run_status(write=True, check=False) == 0
    monkeypatch.setattr("sys.argv", ["lumen_harness", "status", "--write"])
    assert main() == 0
    assert "| Thing | not run |" in output.read_text()


@pytest.mark.parametrize(
    "dirty", ["", " M tools/harness/lumen_harness/status.py\n", "M  tracked.py\n"]
)
def test_commit_stamp_marks_tracked_changes(monkeypatch, dirty):
    calls = []

    def git(args, *, cwd, text):
        assert cwd == status.REPO_ROOT and text is True
        calls.append(args)
        if args == ["git", "rev-parse", "HEAD"]:
            return "head\n"
        assert args == ["git", "status", "--porcelain", "--untracked-files=no"]
        return dirty

    monkeypatch.setattr(status.subprocess, "check_output", git)
    assert status.current_commit() == ("head-dirty" if dirty else "head")
    assert len(calls) == 2


def test_commit_stamp_propagates_git_errors(monkeypatch):
    def not_a_checkout(*args, **kwargs):
        raise subprocess.CalledProcessError(128, "git")

    monkeypatch.setattr(status.subprocess, "check_output", not_a_checkout)
    with pytest.raises(subprocess.CalledProcessError):
        status.current_commit()


@pytest.mark.parametrize("report_commit", ["head", "head-dirty"])
def test_dirty_checkout_never_accepts_heavy_evidence(results_dir, monkeypatch, report_commit):
    monkeypatch.setattr(status, "current_commit", lambda: "head-dirty")
    (results_dir / "scenarios-heavy.xml").write_text(
        f'<testsuite><properties><property name="commit" value="{report_commit}"/></properties>'
        '<testcase classname="test_x" name="t"/></testsuite>'
    )
    assert status.collect_results("heavy") == {}


@pytest.mark.parametrize("report", ["<testsuites/>", "not XML"])
def test_a_heavy_report_without_suites_is_unstamped(results_dir, report):
    path = results_dir / "scenarios-heavy.xml"
    path.write_text(report)
    assert not status.report_is_current(path, "head")
    assert status.collect_results("heavy") == {}


@pytest.mark.parametrize("tier", status.FEATURE_TIERS)
@pytest.mark.parametrize("problem", ["name", "milestone", "tests", "empty tests"])
def test_incomplete_features_fail_with_a_status_message(results_dir, capsys, tier, problem):
    fields = {
        "name": 'name = "Thing"',
        "milestone": 'milestone = "M9"',
        "tier": f'tier = "{tier}"',
        "tests": 'tests = ["scenario:test_x::t"]',
    }
    if problem == "empty tests":
        fields["tests"] = "tests = []"
        message = "feature tests must be a non-empty list"
    else:
        del fields[problem]
        message = f"missing feature keys: {problem}"
    (results_dir.parent / "features/demo.toml").write_text(
        "[[feature]]\n" + "\n".join(fields.values()) + "\n"
    )
    assert status.run_status(write=False, check=True, tier=tier) == 1
    error = capsys.readouterr().err
    assert error.startswith("status: ") and message in error
    assert "KeyError" not in error


@pytest.mark.parametrize("commit", [None, "old", "head-dirty", "head"])
def test_status_write_checks_pr_scenario_commit_but_pr_gate_does_not(
    results_dir, monkeypatch, commit
):
    (results_dir.parent / "features/pr.toml").write_text(
        '[[feature]]\nname="Scenario"\nmilestone="M9"\ntests=["scenario:test_x::t"]\n'
    )
    (results_dir / "harness.xml").write_text(
        '<testsuite><testcase classname="test_x" name="t"/></testsuite>'
    )
    stamp = f'<properties><property name="commit" value="{commit}"/></properties>' if commit else ""
    (results_dir / "scenarios.xml").write_text(
        f'<testsuite>{stamp}<testcase classname="test_x" name="t"/></testsuite>'
    )
    output = results_dir.parent / "STATUS.md"
    monkeypatch.setattr(status, "STATUS_MD", output)
    monkeypatch.setattr(status, "REPO_ROOT", results_dir.parent)
    assert status.run_status(write=False, check=True, tier="pr") == 0
    assert status.run_status(write=True, check=False) == 0
    expected = "passing" if commit == "head" else "not run (no results for this commit)"
    assert f"| Scenario | {expected} |" in output.read_text()
    assert "| Thing | passing |" in output.read_text()  # Host evidence is unchanged.


def test_status_computes_scenario_freshness_once(results_dir, monkeypatch):
    (results_dir.parent / "features/heavy.toml").write_text(
        '[[feature]]\nname="Heavy"\nmilestone="M9"\ntier="heavy"\ntests=["scenario:test_x::t"]\n'
    )
    calls = []

    def fresh(path, commit):
        calls.append((path.name, commit))
        return False

    monkeypatch.setattr(status, "report_is_current", fresh)
    monkeypatch.setattr(status, "STATUS_MD", results_dir.parent / "STATUS.md")
    monkeypatch.setattr(status, "REPO_ROOT", results_dir.parent)
    assert status.run_status(write=True, check=False) == 0
    assert sorted(calls) == [("scenarios-heavy.xml", "head"), ("scenarios.xml", "head")]


def _shard_xml(commit: str, shard: str, *, body: str = "") -> str:
    return (
        f'<testsuite><properties><property name="commit" value="{commit}"/></properties>'
        '<testcase classname="tests.scenarios.test_conformance" name="test_gvisor_socket_suite">'
        f'<properties><property name="shard" value="{shard}"/></properties>{body}'
        "</testcase></testsuite>"
    )


def test_sharded_heavy_junit_requires_every_shard_to_pass(results_dir, monkeypatch, capsys):
    from lumen_harness.__main__ import main

    (results_dir.parent / "features/heavy.toml").write_text(
        '[[feature]]\nname = "gVisor"\nmilestone = "M9"\ntier = "heavy"\n'
        'tests = ["scenario:test_conformance::test_gvisor_socket_suite"]\n'
    )
    shard_files = [results_dir / f"scenarios-heavy-{i}.xml" for i in range(1, 5)]
    for i, path in enumerate(shard_files, 1):
        path.write_text(_shard_xml("head", f"{i}/4"))

    merged = results_dir / "scenarios-heavy.xml"
    monkeypatch.setattr(
        "sys.argv", ["lumen_harness", "merge-junit", str(merged), *(str(p) for p in shard_files)]
    )
    assert main() == 0
    assert status.run_status(write=False, check=True, tier="heavy") == 0

    # Missing one shard (only 3/4 present): merge_junit names it and fails, and
    # the merged report must NOT pass (hard rule 1).
    shard_files[2].unlink()
    assert status.merge_junit(merged, shard_files) == 1
    assert f"merge-junit: missing input {shard_files[2]}" in capsys.readouterr().err
    assert status.collect_results("heavy") == {}
    assert status.run_status(write=False, check=True, tier="heavy") == 1

    # Single shard alone: must NOT pass.
    assert status.merge_junit(merged, [shard_files[0]]) == 0
    assert status.collect_results("heavy") == {}
    assert status.run_status(write=False, check=True, tier="heavy") == 1

    # 3 sharded passes plus 1 unsharded pass must still read as not run (`{}`).
    unsharded = results_dir / "unsharded.xml"
    unsharded.write_text(
        '<testsuite><properties><property name="commit" value="head"/></properties>'
        '<testcase classname="tests.scenarios.test_conformance" name="test_gvisor_socket_suite"/>'
        "</testsuite>"
    )
    assert (
        status.merge_junit(merged, [shard_files[0], shard_files[1], shard_files[3], unsharded]) == 0
    )
    assert status.collect_results("heavy") == {}
    assert status.run_status(write=False, check=True, tier="heavy") == 1

    # A testcase carrying two shard properties must fail closed.
    merged.write_text(
        '<testsuite><properties><property name="commit" value="head"/></properties>'
        '<testcase classname="tests.scenarios.test_conformance" name="test_gvisor_socket_suite">'
        '<properties><property name="shard" value="1/4"/><property name="shard" value="2/4"/></properties>'
        "</testcase></testsuite>"
    )
    assert status.collect_results("heavy") == {
        "scenario:test_conformance::test_gvisor_socket_suite": False
    }
    assert status.run_status(write=False, check=True, tier="heavy") == 1

    # Any failing shard fails the merged result even when others pass.
    shard_files[2].write_text(_shard_xml("head", "3/4", body="<failure/>"))
    assert status.merge_junit(merged, shard_files) == 0
    assert status.collect_results("heavy") == {
        "scenario:test_conformance::test_gvisor_socket_suite": False
    }
    assert status.run_status(write=False, check=True, tier="heavy") == 1

    # Stale commit stamp on one shard rejects the merged report.
    shard_files[2].write_text(_shard_xml("old", "3/4"))
    assert status.merge_junit(merged, shard_files) == 0
    assert not status.report_is_current(merged, "head")
    assert status.run_status(write=False, check=True, tier="heavy") == 1

    # Duplicate shard or mismatched shard totals fail closed.
    shard_files[2].write_text(_shard_xml("head", "2/4"))
    assert status.merge_junit(merged, shard_files) == 0
    assert status.collect_results("heavy") == {
        "scenario:test_conformance::test_gvisor_socket_suite": False
    }
    shard_files[2].write_text(_shard_xml("head", "3/3"))
    assert status.merge_junit(merged, shard_files) == 0
    assert status.collect_results("heavy") == {
        "scenario:test_conformance::test_gvisor_socket_suite": False
    }

    # Malformed shard XML fails closed and writes an empty <testsuites/>.
    shard_files[2].write_text("not xml")
    assert status.merge_junit(merged, shard_files) == 1
    assert not status.report_is_current(merged, "head")
    assert status.run_status(write=False, check=True, tier="heavy") == 1

    # Duplicate unsharded testcase: a later pass must not overwrite an earlier failure.
    merged.write_text(
        '<testsuites><testsuite><properties><property name="commit" value="head"/></properties>'
        '<testcase classname="tests.scenarios.test_conformance" name="test_gvisor_socket_suite"><failure/></testcase>'
        '</testsuite><testsuite><properties><property name="commit" value="head"/></properties>'
        '<testcase classname="tests.scenarios.test_conformance" name="test_gvisor_socket_suite"/>'
        "</testsuite></testsuites>"
    )
    assert status.collect_results("heavy") == {
        "scenario:test_conformance::test_gvisor_socket_suite": False
    }
