"""The build and CI wiring that no other test exercises: scenarios run in
parallel by default, CI's feature gate (which writes the job summary) also
runs after failed scenarios, and CI's TCG re-run of failed scenarios (its
step's shell, and the pinned pytest's --last-failed behaviour it relies on)."""

import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

from lumen_harness import REPO_ROOT

# What a calling make (`make test SCENARIO_JOBS=0`) or the shell would pass
# down: the defaults are checked, not this session's settings.
_INHERITED = {"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "SCENARIO_JOBS"}


def scenario_command(*make_args: str) -> str:
    """The pytest line `make test-scenarios` would run (`make -n` runs nothing)."""
    env = {k: v for k, v in os.environ.items() if k not in _INHERITED}
    run = subprocess.run(
        ["make", "-n", "-C", str(REPO_ROOT), "test-scenarios", *make_args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert run.returncode == 0, run.stderr
    lines = [line for line in run.stdout.splitlines() if "pytest tests/scenarios" in line]
    assert len(lines) == 1, run.stdout
    return lines[0]


def ci_steps() -> list[str]:
    text = (REPO_ROOT / ".github/workflows/ci.yml").read_text()
    steps = re.split(r"\n(?=      - )", text)
    assert len(steps) > 5, "ci.yml steps are no longer indented by 6 spaces"
    return steps


def ci_step(needle: str) -> str:
    """The one ci.yml step that contains `needle`."""
    [step] = [s for s in ci_steps() if needle in s]
    return step


def test_scenarios_run_in_parallel_by_default(monkeypatch):
    # Also from inside `make test SCENARIO_JOBS=0`, which must not fail here.
    monkeypatch.setenv("MAKEFLAGS", "-- SCENARIO_JOBS=0")
    monkeypatch.setenv("SCENARIO_JOBS", "7")
    assert re.search(r" -n auto\b", scenario_command())
    assert re.search(r" -n 0\b", scenario_command("SCENARIO_JOBS=0"))


def test_tcg_rerun_only_reruns_failed_scenarios():
    rerun = ci_step("Re-run failed scenarios under TCG")
    assert "if: ${{ failure() && steps.scenarios.outcome == 'failure' }}" in rerun
    assert "id: scenarios" in ci_step("run: make test-scenarios")
    assert re.search(r"^ +timeout-minutes: 10$", rerun, re.MULTILINE), rerun
    # The re-run's root is uploaded, after the re-run.
    steps = ci_steps()
    upload = ci_step("Upload test artifacts on failure")
    assert "build/test-artifacts-tcg" in upload
    assert steps.index(rerun) < steps.index(upload)


def run_rerun_step(
    tmp_path: Path, uv_exit: int, junit: str = ""
) -> subprocess.CompletedProcess[str]:
    """The re-run step's shell, as GitHub runs it (bash -e), with a stub `uv`
    that records its environment and arguments and exits with `uv_exit` (after
    writing `junit` as the re-run's scenarios.xml, if given)."""
    script = textwrap.dedent(ci_step("Re-run failed scenarios under TCG").split("run: |\n", 1)[1])
    stub = tmp_path / "bin/uv"
    stub.parent.mkdir(exist_ok=True)
    stub.write_text(
        "#!/bin/sh\n"
        'echo "LUMEN_ACCEL=$LUMEN_ACCEL LUMEN_ARTIFACTS_DIR=$LUMEN_ARTIFACTS_DIR uv $*" > uv.args\n'
        'if [ -n "$JUNIT" ]; then mkdir -p build/test-artifacts-tcg; '
        'printf %s "$JUNIT" > build/test-artifacts-tcg/scenarios.xml; fi\n'
        f"exit {uv_exit}\n"
    )
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{stub.parent}:{os.environ['PATH']}", "JUNIT": junit}
    return subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_tcg_rerun_step_annotates_every_outcome(tmp_path):
    outcomes = {
        0: "::notice::the scenarios that failed under KVM passed under TCG",
        1: "",
        5: "::notice::pytest recorded no failure at all",
        4: "::warning::TCG re-run broke (pytest exit 4)",
        127: "::warning::TCG re-run broke (pytest exit 127)",
    }
    for code, annotation in outcomes.items():
        step = run_rerun_step(tmp_path, code)
        # Never fatal: the job is red already; the step only adds evidence.
        assert step.returncode == 0, (code, step.stdout, step.stderr)
        assert step.stdout.startswith(annotation) if annotation else step.stdout == "", (
            code,
            step.stdout,
        )
    errors = run_rerun_step(tmp_path, 1, junit='<testsuite errors="2" failures="0"></testsuite>')
    assert "::warning::the TCG re-run had setup errors" in errors.stdout, errors.stdout
    # The command it ran: the failed scenarios only, under TCG, into its own root.
    assert (tmp_path / "uv.args").read_text().split() == [
        "LUMEN_ACCEL=tcg",
        "LUMEN_ARTIFACTS_DIR=build/test-artifacts-tcg",
        "uv",
        "run",
        "--frozen",
        "pytest",
        "tests/scenarios",
        "--last-failed",
        "--lfnf=none",
        "-v",
        "--junitxml=build/test-artifacts-tcg/scenarios.xml",
    ]


def pytest_in(directory: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """This environment's pytest, run in `directory` with its own root and
    cache (an empty pytest.ini there) and no inherited PYTEST_ADDOPTS."""
    (directory / "pytest.ini").touch()
    env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
    return subprocess.run(
        [sys.executable, "-m", "pytest", *args],
        cwd=directory,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_last_failed_behaves_as_the_rerun_step_relies_on(tmp_path):
    # The pinned pytest's --last-failed/--lfnf semantics, which the re-run
    # step's condition and flags depend on (a pytest upgrade could change them).
    (tmp_path / "harness").mkdir()
    (tmp_path / "scenarios").mkdir()
    (tmp_path / "harness/test_h.py").write_text("def test_h():\n    assert False\n")
    (tmp_path / "scenarios/test_s.py").write_text(
        "def test_ok():\n    pass\n\ndef test_fails():\n    assert False\n"
    )
    rerun = ("-p", "no:xdist", "scenarios", "--last-failed", "--lfnf=none", "-q")
    # Nothing recorded yet: nothing re-run (exit 5).
    nothing = pytest_in(tmp_path, *rerun)
    assert nothing.returncode == 5, nothing.stdout + nothing.stderr
    # A failure recorded outside the selection: every selected test runs,
    # --lfnf notwithstanding. Hence the step runs only after failed scenarios.
    pytest_in(tmp_path, "-p", "no:xdist", "harness")
    leak = pytest_in(tmp_path, *rerun)
    assert "1 failed, 1 passed" in leak.stdout, leak.stdout + leak.stderr
    # A fresh cache, then a scenario failure recorded by an xdist run (as
    # `make test-scenarios` records them): only it is re-run.
    first = pytest_in(tmp_path, "scenarios", "--cache-clear", "-n", "2")
    assert "1 failed, 1 passed" in first.stdout, first.stdout + first.stderr
    only = pytest_in(tmp_path, *rerun)
    assert "1 failed" in only.stdout and "passed" not in only.stdout, only.stdout + only.stderr


def test_feature_gate_runs_after_failed_scenarios():
    steps = ci_steps()
    [scenarios] = [s for s in steps if "run: make test-scenarios" in s]
    [gate] = [s for s in steps if "run: make status-check" in s]
    assert "id: scenarios" in scenarios
    assert "if: ${{ !cancelled() && steps.scenarios.outcome != 'skipped' }}" in gate


_USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)\s*$", re.MULTILINE)
_ALPINE_DIGEST_RE = re.compile(r"docker\.io/library/alpine:3\.21@sha256:[0-9a-f]{64}")


def _workflow_actions(text: str) -> dict[str, set[str]]:
    """Map action name (before `@`) to the set of `@ref` values in a workflow."""
    actions: dict[str, set[str]] = {}
    for ref in _USES_RE.findall(text):
        name, sep, pin = ref.partition("@")
        actions.setdefault(name, set()).add(pin if sep else "")
    return actions


def _syscall_census_pin_problems(
    workflow_text: str, ci_text: str, census_sh_text: str
) -> list[str]:
    problems: list[str] = []
    script_pin = re.search(r"^IMAGE=(\S+)$", census_sh_text, re.MULTILINE)
    if not script_pin:
        return ["tools/syscall-census.sh has no IMAGE= pin"]
    expected_image = script_pin.group(1)
    if not _ALPINE_DIGEST_RE.fullmatch(expected_image):
        problems.append(f"script IMAGE is not a sha256-pinned alpine:3.21 digest: {expected_image}")

    wf_images = set(_ALPINE_DIGEST_RE.findall(workflow_text))
    if wf_images != {expected_image}:
        problems.append(
            f"workflow alpine digest {sorted(wf_images)} != script IMAGE {expected_image}"
        )

    problems.extend(_action_pin_problems(workflow_text, ci_text))
    return problems


def test_syscall_census_workflow_is_pinned():
    """The unattended syscall-census workflow (#451) runs on ubuntu-24.04 with
    timeouts and if: always() artifact upload, matches tools/syscall-census.sh's
    pinned alpine:3.21 digest, and pins every action as ci.yml does."""
    wf_text = (REPO_ROOT / ".github/workflows/syscall-census.yml").read_text()
    ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text()
    sh_text = (REPO_ROOT / "tools/syscall-census.sh").read_text()

    assert _syscall_census_pin_problems(wf_text, ci_text, sh_text) == []
    assert "runs-on: ubuntu-24.04" in wf_text
    assert "workflow_dispatch:" in wf_text
    assert "pull_request:" in wf_text
    assert "tools/census/**" in wf_text
    assert "tools/syscall-census.sh" in wf_text
    assert "contents: read" in wf_text
    assert re.search(r"^\s+timeout-minutes:\s+\d+$", wf_text, re.MULTILINE)

    wf_steps = re.split(r"\n(?=      - )", wf_text)
    [report_step] = [s for s in wf_steps if "| tee" in s]
    assert re.search(r"^\s+shell:\s+bash$", report_step, re.MULTILINE), report_step
    [upload_step] = [s for s in wf_steps if "actions/upload-artifact" in s]
    assert re.search(r"^\s+if:\s+always\(\)$", upload_step, re.MULTILINE), upload_step

    # Negative checks: drifting digest, unpinned action or ci.yml mismatch fails.
    bad_digest = _ALPINE_DIGEST_RE.sub(
        "docker.io/library/alpine:3.21@sha256:" + "0" * 64, wf_text, count=1
    )
    assert _syscall_census_pin_problems(bad_digest, ci_text, sh_text)
    unpinned = wf_text.replace("actions/checkout@v7", "actions/checkout@main", 1)
    assert _syscall_census_pin_problems(unpinned, ci_text, sh_text)
    drifted = wf_text.replace("actions/upload-artifact@v7", "actions/upload-artifact@v4", 1)
    assert _syscall_census_pin_problems(drifted, ci_text, sh_text)


def _action_pin_problems(workflow: str, ci: str) -> list[str]:
    expected = _workflow_actions(ci)
    actions = _workflow_actions(workflow)
    problems = []
    if not actions:
        problems.append("no actions")
    for action, pins in actions.items():
        if (
            not pins
            or pins & {"", "main", "master", "HEAD", "latest"}
            or action not in expected
            or pins != expected[action]
        ):
            problems.append(f"{action}: pins {sorted(pins)} differ from ci.yml")
    return problems


def test_gvisor_reference_workflow_is_pinned():
    workflow = (REPO_ROOT / ".github/workflows/gvisor-reference.yml").read_text()
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text()
    assert not _action_pin_problems(workflow, ci)
    for bad in (
        workflow.replace("actions/checkout@v7", "actions/checkout@main"),
        workflow.replace("actions/upload-artifact@v7", "actions/upload-artifact@v4"),
    ):
        assert _action_pin_problems(bad, ci)
    assert "runs-on: ubuntu-24.04" in workflow
    assert "contents: read" in workflow
    assert "workflow_dispatch:" in workflow and "pull_request:" in workflow
    paths = re.findall(r"^      - '([^']+)'$", workflow, re.MULTILINE)
    assert set(paths) == {
        "tools/*gvisor*",
        "tools/harness/lumen_harness/gvisor.py",
        "tools/harness/lumen_harness/libctest.py",
        "tools/fetch-zig.sh",
        "tools/harness/lumen_harness/__init__.py",
        "tests/harness/test_gvisor.py",
        "tests/conformance/gvisor-*",
        ".github/workflows/gvisor-reference.yml",
    }
    steps = re.split(r"\n(?=      - )", workflow)
    [native] = [s for s in steps if "-m lumen_harness.gvisor native" in s]
    [gate] = [s for s in steps if "pytest tests/harness/test_gvisor.py" in s]
    [upload] = [s for s in steps if "actions/upload-artifact" in s]
    assert "--timeout" not in native and "--case-timeout" not in native
    assert "timeout-minutes: 30" in native
    assert "timeout-minutes: 45" in workflow
    assert "46062869835" in workflow and "434 s" in workflow and "551 s" in workflow
    assert 'sudo -E env PYTHONPATH=tools/harness "$reference_python"' in native
    assert "native --mode per-case" in native
    assert "cmake ninja-build util-linux iproute2" in workflow
    assert steps.index(native) < steps.index(gate) < steps.index(upload)
    assert "LUMEN_GVISOR_REFERENCE: '1'" in workflow
    assert "continue-on-error" not in workflow
    assert "if: ${{ !cancelled() && steps.build.outcome == 'success' }}" in gate
    assert "if: always()" in upload


def test_heavy_workflow_is_pinned_and_kvm_only():
    workflow = (REPO_ROOT / ".github/workflows/heavy.yml").read_text()
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text()
    assert not _action_pin_problems(workflow, ci)
    assert "runs-on: ubuntu-24.04" in workflow
    assert "contents: read" in workflow
    assert "workflow_dispatch:" in workflow and "schedule:" in workflow
    assert "pull_request:" in workflow
    paths = re.findall(r"^      - '([^']+)'$", workflow, re.MULTILINE)
    assert set(paths) == {
        ".github/workflows/heavy.yml",
        "tests/scenarios/test_conformance.py",
    }
    # Keep new heavy scenarios reachable by the workflow's PR filter.
    for path in (REPO_ROOT / "tests/scenarios").glob("test_*.py"):
        if "pytest.mark.heavy" in path.read_text():
            assert path.relative_to(REPO_ROOT).as_posix() in paths
    assert "LUMEN_ACCEL: kvm" in workflow
    assert "SCENARIO_JOBS: '1'" in workflow
    assert "tcg" not in workflow.lower()
    assert "continue-on-error" not in workflow
    assert re.findall(r"^(\s*)timeout-minutes:", workflow, re.MULTILINE) == ["    "]
    steps = re.split(r"\n(?=      - )", workflow)
    [kvm] = [s for s in steps if "name: Enable and require KVM" in s]
    [scenarios] = [s for s in steps if "run: make test-heavy" in s]
    [gate] = [s for s in steps if "status --check --tier heavy" in s]
    [upload] = [s for s in steps if "actions/upload-artifact" in s]
    assert steps.index(kvm) < steps.index(scenarios) < steps.index(gate) < steps.index(upload)
    assert "udevadm trigger --name-match=kvm" in kvm
    assert "test -c /dev/kvm && test -r /dev/kvm && test -w /dev/kvm" in kvm
    assert "exit 1" in kvm
    assert "id: scenarios" in scenarios
    assert "if: ${{ !cancelled() && steps.scenarios.outcome != 'skipped' }}" in gate
    assert "if: always()" in upload
    assert "build/test-results/scenarios-heavy.xml" in upload


def test_heavy_target_preserves_pr_evidence_and_propagates_errors(tmp_path):
    makefile = (REPO_ROOT / "Makefile").read_text()
    heavy = makefile[makefile.index(".PHONY: test-heavy\n") :]
    results = tmp_path / "build/test-results"
    results.mkdir(parents=True)
    for name in ("scenarios.xml", "ktest.tap"):
        (results / name).write_text("PR evidence")
    stub = tmp_path / "uv"
    stub.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$LUMEN_ACCEL" "$@" > uv.args\n'
        'printf "<testsuite/>" > build/test-results/scenarios-heavy.xml\n'
        'exit "$PYTEST_EXIT"\n'
    )
    stub.chmod(0o755)
    builder = tmp_path / "build-stub"
    builder.write_text('#!/bin/sh\ntouch build-called\nexit "$BUILD_EXIT"\n')
    builder.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in _INHERITED}
    env.update(PATH=f"{tmp_path}:{env['PATH']}", LUMEN_ACCEL="tcg", BUILD_EXIT="0")
    for device, build_exit, pytest_exit, ok in (
        (str(tmp_path / "missing-kvm"), "0", "0", False),
        ("/dev/null", "1", "0", False),
        *(("/dev/null", "0", str(rc), rc in (0, 5)) for rc in range(6)),
    ):
        # /dev/null models an accessible character device; no QEMU is launched.
        (tmp_path / "Makefile").write_text(
            "SHELL := bash\nRESULTS := build/test-results\nMAKE := ./build-stub\n"
            + heavy.replace("/dev/kvm", device)
        )
        (results / "scenarios-heavy.xml").write_text("stale heavy pass")
        (tmp_path / "uv.args").unlink(missing_ok=True)
        (tmp_path / "build-called").unlink(missing_ok=True)
        run = subprocess.run(
            ["make", "test-heavy", "SCENARIO_JOBS=8"],
            cwd=tmp_path,
            env={**env, "PYTEST_EXIT": pytest_exit, "BUILD_EXIT": build_exit},
            capture_output=True,
            text=True,
            check=False,
        )
        assert (run.returncode == 0) == ok, run.stdout + run.stderr
        for name in ("scenarios.xml", "ktest.tap"):
            assert (results / name).read_text() == "PR evidence"
        if device != "/dev/null" or build_exit != "0":
            assert not (results / "scenarios-heavy.xml").exists()
            assert not (tmp_path / "uv.args").exists()
            if device != "/dev/null":
                assert "requires readable/writable" in run.stderr
                assert not (tmp_path / "build-called").exists()
        else:
            assert (tmp_path / "uv.args").read_text().splitlines() == [
                "kvm",
                "run",
                "--frozen",
                "pytest",
                "tests/scenarios",
                "-m",
                "heavy",
                "-v",
                "-n",
                "1",
                "--junitxml=build/test-results/scenarios-heavy.xml",
            ]
            assert (results / "scenarios-heavy.xml").read_text() == "<testsuite/>"


def test_scenario_markers_select_disjoint_tiers_and_allow_empty_heavy(tmp_path):
    import shlex

    # Execute the production target's actual pytest arguments against tiny scenarios.
    pr_args = shlex.split(scenario_command("SCENARIO_JOBS=0"))
    makefile = (REPO_ROOT / "Makefile").read_text()
    heavy_line = next(
        line for line in makefile.splitlines() if "pytest tests/scenarios -m heavy" in line
    )
    heavy_args = shlex.split(heavy_line.split(" || rc=", 1)[0])
    scenarios = tmp_path / "tests/scenarios"
    scenarios.mkdir(parents=True)
    (scenarios / "test_pr.py").write_text("def test_pr():\n    pass\n")
    (scenarios / "test_heavy.py").write_text(
        "import pytest\n@pytest.mark.heavy\ndef test_heavy():\n    pass\n"
    )
    config_args = ("-c", str(REPO_ROOT / "pyproject.toml"), "-o", f"cache_dir={tmp_path / 'cache'}")
    for args, selected in ((pr_args, "test_pr"), (heavy_args, "test_heavy")):
        args = args[args.index("pytest") + 1 :]
        args = [
            a.replace("$(SCENARIO_JOBS)", "1").replace("$(RESULTS)", "build/test-results")
            for a in args
        ]
        run = pytest_in(tmp_path, *config_args, "--strict-markers", *args)
        assert run.returncode == 0, run.stdout + run.stderr
        assert f"{selected}.py::" in run.stdout
        assert "1 passed" in run.stdout
    (scenarios / "test_heavy.py").unlink()
    empty = pytest_in(tmp_path, *config_args, *args)
    assert empty.returncode == 5, empty.stdout + empty.stderr
    assert (tmp_path / "build/test-results/scenarios.xml").is_file()
    assert (tmp_path / "build/test-results/scenarios-heavy.xml").is_file()
    pr_recipe = makefile.split("test-scenarios:", 1)[1].split("\naudit:", 1)[0]
    assert "scenarios-heavy.xml" not in pr_recipe
    assert "status --check --tier pr" in makefile
    assert "status --write --tier all" in makefile
