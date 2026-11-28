"""STATUS.md must only say "passing" when every listed test ran and passed."""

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


def test_unknown_feature_tiers_fail_the_gate(results_dir, capsys):
    feature = results_dir.parent / "features/demo.toml"
    feature.write_text(feature.read_text() + 'tier = "hevy"\n')
    assert status.run_status(write=False, check=True, tier="pr") == 1
    assert "unknown feature tier 'hevy'" in capsys.readouterr().err


@pytest.mark.parametrize("commit", [None, "old", "head"])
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
    expected = (
        "not run (no heavy results for this commit)"
        if commit != "head"
        else "**FAILING**"
        if outcome == "fail"
        else "passing"
    )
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


@pytest.mark.parametrize("prefix", ["ktest", "harness", "cargo", "audit", None])
def test_heavy_features_reject_non_scenario_patterns(results_dir, prefix):
    patterns = f'["scenario:test_x::t", "{prefix}:t"]' if prefix else "[]"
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
