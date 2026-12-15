"""The build and CI wiring that no other test exercises: scenarios run in
parallel by default with slow-first interleaved ordering, CI splits host checks,
flag audit and KVM scenarios and merges them in the feature gate (which also runs after
failed scenarios to write the job summary), and CI's TCG re-run of failed
scenarios (its step's shell, and the pinned pytest's --last-failed behaviour it
relies on)."""

import ast
import fnmatch
import functools
import importlib.util
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from lumen_harness import REPO_ROOT, status

# What a calling make (`make test SCENARIO_JOBS=0`) or the shell would pass
# down: the defaults are checked, not this session's settings.
_INHERITED = {
    "MAKEFLAGS",
    "MFLAGS",
    "MAKELEVEL",
    "MAKEOVERRIDES",
    "SCENARIO_JOBS",
    "SCENARIO_JUNIT",
    "HEAVY_JUNIT",
}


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


def ci_jobs(workflow: str = "ci.yml") -> dict[str, str]:
    """Top-level job blocks in a workflow, keyed by job id."""
    text = (REPO_ROOT / ".github/workflows" / workflow).read_text()
    body = text.split("\njobs:\n", 1)[1]
    blocks = re.split(r"(?:^|\n)(?=  [a-z][a-z0-9_-]*:\n)", body)
    jobs: dict[str, str] = {}
    for block in blocks:
        m = re.match(r"  ([a-z][a-z0-9_-]*):\n", block)
        if not m:
            assert not jobs and all(
                not line.strip() or line.lstrip().startswith("#") for line in block.splitlines()
            ), f"unexpected text between jobs:\n{block[:120]}"
            continue
        jobs[m.group(1)] = block
    assert jobs, f"{workflow} defines no jobs"
    return jobs


def ci_job_steps(job_id: str, workflow: str = "ci.yml") -> list[str]:
    steps = re.split(r"\n(?=      - )", ci_jobs(workflow)[job_id])
    assert len(steps) > 1, f"{workflow} job {job_id!r} steps are no longer indented by 6 spaces"
    return steps[1:]


def ci_step(needle: str, job_id: str, workflow: str = "ci.yml") -> str:
    """The one step in the workflow job `job_id` that contains `needle`."""
    [step] = [s for s in ci_job_steps(job_id, workflow) if needle in s]
    return step


def test_scenarios_run_in_parallel_by_default(monkeypatch):
    # Also from inside `make test SCENARIO_JOBS=0`, which must not fail here.
    monkeypatch.setenv("MAKEFLAGS", "-- SCENARIO_JOBS=0")
    monkeypatch.setenv("SCENARIO_JOBS", "7")
    cmd = scenario_command()
    assert re.search(r" -n auto\b", cmd)
    assert "--maxschedchunk=1" in cmd
    assert re.search(r" -n 0\b", scenario_command("SCENARIO_JOBS=0"))


def test_tcg_rerun_only_reruns_failed_scenarios():
    rerun = ci_step("Re-run failed scenarios under TCG", job_id="ci")
    assert "if: ${{ failure() && steps.scenarios.outcome == 'failure' }}" in rerun
    assert '--last-failed --lfnf=none -m "not heavy" -v' in rerun
    assert "id: scenarios" in ci_step("run: make test-scenarios", job_id="ci")
    assert re.search(r"^ +timeout-minutes: 10$", rerun, re.MULTILINE), rerun
    # The re-run's root is uploaded only on failure, after the re-run, inside `ci`.
    steps = ci_job_steps("ci")
    upload = ci_step("Upload test artifacts on failure", job_id="ci")
    assert re.search(r"^        if: failure\(\)$", upload, re.MULTILINE), upload
    assert "build/test-artifacts-tcg" in upload
    assert steps.index(rerun) < steps.index(upload)


@pytest.fixture(scope="module")
def rerun_uv_stub_dir(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("ci-uv-stub")
    stub = root / "uv"
    stub.write_text(
        "#!/bin/sh\n"
        'echo "LUMEN_ACCEL=$LUMEN_ACCEL LUMEN_ARTIFACTS_DIR=$LUMEN_ARTIFACTS_DIR uv $*" > uv.args\n'
        'if [ -n "$JUNIT" ]; then mkdir -p build/test-artifacts-tcg; '
        'printf %s "$JUNIT" > build/test-artifacts-tcg/scenarios-1.xml; fi\n'
        'exit "$UV_EXIT"\n'
    )
    stub.chmod(0o755)
    return root


def run_rerun_step(
    tmp_path: Path, uv_stub_dir: Path, uv_exit: int, junit: str = ""
) -> subprocess.CompletedProcess[str]:
    """The re-run step's shell, as GitHub runs it (bash -e), with a stub `uv`
    that records its environment and arguments and exits with `uv_exit` (after
    writing `junit` as the re-run's scenarios-1.xml, if given)."""
    script = textwrap.dedent(
        ci_step("Re-run failed scenarios under TCG", job_id="ci")
        .split("run: |\n", 1)[1]
        .replace("${{ matrix.shard }}", "1")
    )
    env = {
        **os.environ,
        "PATH": f"{uv_stub_dir}:{os.environ['PATH']}",
        "JUNIT": junit,
        "UV_EXIT": str(uv_exit),
    }
    return subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_tcg_rerun_step_annotates_every_outcome(tmp_path, rerun_uv_stub_dir):
    outcomes = {
        0: "::notice::the scenarios that failed under KVM passed under TCG",
        1: "",
        5: "::notice::pytest recorded no failure at all",
        4: "::warning::TCG re-run broke (pytest exit 4)",
        127: "::warning::TCG re-run broke (pytest exit 127)",
    }
    for code, annotation in outcomes.items():
        step = run_rerun_step(tmp_path, rerun_uv_stub_dir, code)
        # Never fatal: the job is red already; the step only adds evidence.
        assert step.returncode == 0, (code, step.stdout, step.stderr)
        assert step.stdout.startswith(annotation) if annotation else step.stdout == "", (
            code,
            step.stdout,
        )
    errors = run_rerun_step(
        tmp_path, rerun_uv_stub_dir, 1, junit='<testsuite errors="2" failures="0"></testsuite>'
    )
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
        "-m",
        "not",
        "heavy",
        "-v",
        "--junitxml=build/test-artifacts-tcg/scenarios-1.xml",
    ]


def pytest_in(
    directory: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """This environment's pytest, run in `directory` with its own root and
    cache (an empty pytest.ini there) and no inherited PYTEST_ADDOPTS."""
    (directory / "pytest.ini").touch()
    run_env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "pytest", *args],
        cwd=directory,
        env=run_env,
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
    rerun = ("-p", "no:xdist", "scenarios", "--last-failed", "--lfnf=none", "-m", "not heavy", "-q")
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
    (tmp_path / "scenarios/test_heavy.py").write_text(
        "import pytest\n@pytest.mark.heavy\ndef test_heavy_fails():\n    assert False\n"
    )
    (tmp_path / "pytest.ini").write_text("[pytest]\nmarkers = heavy: heavy scenario\n")
    first = pytest_in(tmp_path, "scenarios", "--cache-clear", "-n", "2")
    assert "2 failed, 1 passed" in first.stdout, first.stdout + first.stderr
    only = pytest_in(tmp_path, *rerun)
    assert "1 failed" in only.stdout and "passed" not in only.stdout, only.stdout + only.stderr


@pytest.mark.parametrize("workers", [0, 2])
def test_empty_scenario_shard_exits_five(tmp_path, workers):
    from lumen_harness.scenario_shards import belongs_to_shard, parse_shard

    tests = _shard_project(tmp_path)
    (tests / "scenarios/test_s.py").write_text(
        "from pathlib import Path\ndef test_runs():\n    Path('ran').touch()\n"
    )
    nodeid = "tests/scenarios/test_s.py::test_runs"
    owner = 1 if belongs_to_shard(nodeid, parse_shard("1/2")) else 2
    args = ("tests/scenarios", "-q", *(["-n", "2"] if workers else []))
    selected = pytest_in(tmp_path, *args, env={"LUMEN_SCENARIO_SHARD": f"{owner}/2"})
    assert selected.returncode == 0, selected.stdout + selected.stderr
    (tmp_path / "ran").unlink()
    empty = pytest_in(tmp_path, *args, env={"LUMEN_SCENARIO_SHARD": f"{3 - owner}/2"})
    assert empty.returncode == pytest.ExitCode.NO_TESTS_COLLECTED, empty.stdout + empty.stderr
    assert not (tmp_path / "ran").exists()


def _upload_paths(step: str) -> list[str]:
    """Entries in a `path: |` block of an `actions/upload-artifact` step."""
    block = step.split("path: |\n", 1)[1]
    paths: list[str] = []
    for line in block.splitlines():
        if not line.startswith("            "):
            break
        paths.append(line.strip())
    assert paths, step
    return paths


def test_feature_gate_runs_after_failed_scenarios():
    jobs = ci_jobs()
    ci_steps = ci_job_steps("ci")
    scenarios = ci_step("run: make test-scenarios", job_id="ci")
    rerun = ci_step("Re-run failed scenarios under TCG", job_id="ci")
    ci_upload = ci_step("Upload scenario results for feature gate", job_id="ci")
    assert "id: scenarios" in scenarios
    assert "id: ci-upload" in ci_upload
    assert "ci-results-uploaded" not in jobs["ci"]
    # Results upload happens right after scenarios, before the TCG re-run, so a
    # job timeout during the re-run cannot lose the evidence the gate needs.
    assert ci_steps.index(scenarios) < ci_steps.index(ci_upload) < ci_steps.index(rerun)
    assert "if: ${{ !cancelled() && steps.scenarios.outcome != 'skipped' }}" in ci_upload
    assert re.search(r"^          overwrite: true$", ci_upload, re.MULTILINE), ci_upload

    host_steps = ci_job_steps("host")
    host_tests = ci_step("run: make test-host", job_id="host")
    host_upload = ci_step("Upload host test results for feature gate", job_id="host")
    mirror_fail = ci_step("Fail if the durable mirror check failed", job_id="host")
    assert "id: host-tests" in host_tests
    assert "id: host-upload" in host_upload
    assert "host-results-uploaded: ${{ steps.host-upload.outcome == 'success' }}" in jobs["host"]
    assert (
        host_steps.index(host_tests) < host_steps.index(host_upload) < host_steps.index(mirror_fail)
    )
    assert "if: ${{ !cancelled() && steps.host-tests.outcome != 'skipped' }}" in host_upload
    assert re.search(r"^          overwrite: true$", host_upload, re.MULTILINE), host_upload

    # Together the three uploads cover status.PR_RESULT_FILES with no overlap,
    # plus retained virtio-rng probe retry logs (#496) on ci-<shard>-test-results so
    # retries remain inspectable on green runs.
    host_paths = _upload_paths(host_upload)
    ci_paths = [
        p.replace("scenarios-${{ matrix.shard }}.xml", "scenarios.xml")
        for p in _upload_paths(ci_upload)
    ]
    audit_paths = _upload_paths(ci_step("Upload audit results for feature gate", job_id="audit"))
    assert set(host_paths).isdisjoint(ci_paths), (host_paths, ci_paths)
    assert set(audit_paths).isdisjoint(host_paths + ci_paths)
    assert "build/test-results/rng-retries" in ci_paths
    assert "if-no-files-found: ignore" in ci_upload
    assert set(host_paths) | set(ci_paths) | set(audit_paths) == {
        *(f"build/test-results/{name}" for name in status.PR_RESULT_FILES),
        "build/test-results/rng-retries",
    }

    status_job = jobs["status"]
    assert "needs: [host, ci, audit]" in status_job
    assert status_job.split("    steps:")[0].count("if: ${{ !cancelled() }}") == 1
    assert "needs.ci.outputs" not in status_job
    download = ci_step("actions/download-artifact@", job_id="status")
    assert "pattern: '*-test-results'" in download
    assert "merge-multiple: true" in download
    assert "path: build/test-results" in download
    host_note = ci_step("Note if host results were not uploaded", job_id="status")
    assert "if: ${{ needs.host.outputs.host-results-uploaded != 'true' }}" in host_note
    assert re.search(
        r"^        env:\n          HOST_RESULT: \$\{\{ needs\.host\.result \}\}$",
        host_note,
        re.MULTILINE,
    ), host_note
    gate = ci_step("run: make status-check", job_id="status")
    assert re.search(r"^        run: make status-check$", gate, re.MULTILINE), gate
    status_steps = ci_job_steps("status")
    assert status_steps.index(download) < status_steps.index(host_note) < status_steps.index(gate)


def test_host_failure_note_script_warns_and_writes_summary(tmp_path):
    host_note = ci_step("Note if host results were not uploaded", job_id="status")
    summary = tmp_path / "summary.md"
    script = textwrap.dedent(host_note.split("run: |\n", 1)[1])
    note_run = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        env={**os.environ, "HOST_RESULT": "failure", "GITHUB_STEP_SUMMARY": str(summary)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert note_run.returncode == 0, note_run.stderr
    assert "::warning::" in note_run.stdout
    assert "(failure)" in note_run.stdout
    assert "missing, or from an earlier attempt of this run" in note_run.stdout
    summary_text = summary.read_text()
    assert "(failure)" in summary_text
    assert "missing, or from an earlier attempt of this run" in summary_text


def test_ci_workflow_runs_host_and_qemu_in_parallel():
    jobs = ci_jobs()
    assert set(jobs) == {"host", "ci", "audit", "status"}
    # `host` and `ci` have no `needs:` so they overlap; `ci` keeps the
    # numbered `build, audit, test` names for the Actions UI and the census.
    assert "needs:" not in jobs["host"]
    assert "needs:" not in jobs["ci"]
    assert "    name: build, audit, test (${{ matrix.shard }}/2)\n" in jobs["ci"]
    assert re.search(r"^    name: host$", jobs["host"], re.MULTILINE)
    # `host` needs no KVM, no kernel build, and no bootable ISOs.
    assert "/dev/kvm" not in jobs["host"]
    assert "make build" not in jobs["host"]
    assert "make audit" not in jobs["host"]
    assert "make test-scenarios" not in jobs["host"]
    host_steps = ci_job_steps("host")
    fmt_step = ci_step("run: make fmt-check", job_id="host")
    lint_step = ci_step("run: make lint", job_id="host")
    host_tests = ci_step("run: make test-host", job_id="host")
    mirror_check = ci_step("tools/mirror-alpine-packages.sh check", job_id="host")
    mirror_fail = ci_step("Fail if the durable mirror check failed", job_id="host")
    assert (
        host_steps.index(fmt_step)
        < host_steps.index(lint_step)
        < host_steps.index(host_tests)
        < host_steps.index(mirror_fail)
    )
    # `continue-on-error` appears in ci.yml only on the mirror-check step.
    ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text()
    continue_lines = re.findall(r"^\s*continue-on-error:.*$", ci_text, re.MULTILINE)
    assert continue_lines == ["        continue-on-error: true"], continue_lines
    assert re.search(r"^\s*continue-on-error: true$", mirror_check, re.MULTILINE), mirror_check
    # `ci` runs build/scenarios and saves shared caches; host saves only GUI apps.
    assert "make fmt-check" not in jobs["ci"]
    assert "make lint" not in jobs["ci"]
    assert "make test-host" not in jobs["ci"]
    assert "actions/cache/save@" in jobs["ci"]
    host_saves = [step for step in host_steps if "uses: actions/cache/save@" in step]
    assert len(host_saves) == 1
    assert re.search(r"^          path: build/deps/alpine-gui-apps$", host_saves[0], re.MULTILINE)
    # Every action used in ci.yml is pinned to one consistent ref across all jobs.
    actions = _workflow_actions(ci_text)
    assert all(len(pins) == 1 and "" not in pins for pins in actions.values()), actions


def test_audit_runs_in_its_own_job_and_gates_the_feature_gate():
    jobs = ci_jobs()
    audit = jobs["audit"]
    assert re.search(r"^    name: flag audit$", audit, re.MULTILINE)
    assert re.search(r"^    runs-on: ubuntu-24.04$", audit, re.MULTILINE)
    assert re.search(r"^    timeout-minutes: 30$", audit, re.MULTILINE)
    assert "needs:" not in audit
    assert not re.search(r"^    if:", audit, re.MULTILINE)
    for job_id, job in jobs.items():
        if job_id != "audit":
            assert "make audit" not in job
    steps = ci_job_steps("audit")
    build = ci_step("run: make build", job_id="audit")
    check = ci_step("run: make audit", job_id="audit")
    assert re.search(r"^      - run: make build$", build, re.MULTILINE)
    assert check.splitlines() == [
        "      - name: Flag audit (no SSE/AVX, no red zone, kernel code model)",
        "        run: make audit",
    ]
    upload = ci_step("actions/upload-artifact@", job_id="audit")
    assert steps.index(build) < steps.index(check) < steps.index(upload)
    assert steps.index(upload) == steps.index(check) + 1
    assert "if: ${{ !cancelled() }}" in upload
    assert "name: audit-test-results" in upload
    assert _upload_paths(upload) == ["build/test-results/audit.json"]
    assert "overwrite: true" in upload
    assert "if-no-files-found: ignore" in upload
    assert "build/test-results/audit.json" not in jobs["ci"]

    # No new cache entries, including setup-uv's automatic dependency cache.
    assert "actions/cache@" not in audit
    assert "actions/cache/save@" not in audit
    rust_cache = ci_step("Swatinem/rust-cache@v2", job_id="audit")
    ci_rust_cache = ci_step("Swatinem/rust-cache@v2", job_id="ci")
    assert re.search(r"^          save-if: false$", rust_cache, re.MULTILINE)
    for cache in (rust_cache, ci_rust_cache):
        assert re.search(r"^          shared-key: ci$", cache, re.MULTILINE)
        assert "workspaces: |\n            . -> target\n            apps -> ../target-apps" in cache
    assert "enable-cache: false" in ci_step("astral-sh/setup-uv@", job_id="audit")
    # Identical paths AND keys reuse ci's existing cache versions. Zig is
    # needed by make build; libc-test sources need no fetch or build here.
    for needle in ("boot and userspace dependencies", "Restore the pinned zig"):
        restore = ci_step(needle, job_id="audit")
        original = ci_step(needle, job_id="ci")
        assert "uses: actions/cache/restore@v6" in restore
        assert (
            restore.split("        with:\n", 1)[1].strip()
            == original.split("        with:\n", 1)[1].strip()
        )
        assert steps.index(restore) < steps.index(build)
    for needle in ("actions/checkout@", "rustup toolchain install", "run: make deps\n"):
        assert steps.index(ci_step(needle, job_id="audit")) < steps.index(build)
    assert steps.index(ci_step("run: make deps-zig", job_id="audit")) < steps.index(build)
    for unnecessary in (
        "apt-get",
        "QEMU",
        "xorriso",
        "gdb",
        "KVM",
        "make libc-test",
        "fetch-libc-test.sh\n",
    ):
        assert unnecessary not in audit

    assert "needs: [host, ci, audit]" in jobs["status"]
    failure = ci_step("Fail if the flag audit did not succeed", job_id="status")
    assert "if: ${{ !cancelled() && needs.audit.result != 'success' }}" in failure
    status_steps = ci_job_steps("status")
    assert status_steps.index(ci_step("run: make status-check", job_id="status")) < (
        status_steps.index(failure)
    )
    assert status_steps[-1] == failure
    script = textwrap.dedent(failure.split("run: |\n", 1)[1])
    failed = subprocess.run(
        ["bash", "-e", "-c", script], capture_output=True, text=True, check=False
    )
    assert failed.returncode == 1, failed.stdout + failed.stderr
    assert "::error::" in failed.stdout


def test_feature_gate_requires_audit_results(tmp_path, monkeypatch, capsys):
    """Only true audit evidence passes; missing/invalid evidence still renders a table."""
    audit_features = [
        f
        for f in status.load_features()
        if f["tier"] == "pr" and any(p.startswith("audit:") for p in f["tests"])
    ]
    assert audit_features, "the PR gate must retain features requiring audit results"
    monkeypatch.setattr(status, "RESULTS", tmp_path)
    monkeypatch.setattr(status, "load_features", lambda: audit_features)
    # Supply every other required test so only the audit can make this gate fail.
    other = {
        pattern: True
        for f in audit_features
        for pattern in f["tests"]
        if not pattern.startswith("audit:")
    }
    collect = status.collect_results
    monkeypatch.setattr(status, "collect_results", lambda *a, **kw: other | collect(*a, **kw))
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert status.run_status(write=False, check=True, tier="pr") == 1
    assert "not run" in summary.read_text()
    for passed in (False, True):
        (tmp_path / "audit.json").write_text(json.dumps({"flags": passed}))
        summary.write_text("")
        assert status.run_status(write=False, check=True, tier="pr") == (0 if passed else 1)
        assert ("**FAILING**" if not passed else "passing") in summary.read_text()

    audit_file = tmp_path / "audit.json"
    for payload, expected_status in (
        (b"", "not run"),
        (b'{"flags":', "not run"),
        (b"[]", "not run"),
        (b"\xff", "not run"),
        (b'{"flags": "false"}', "**FAILING**"),
        (b'{"flags": 1}', "**FAILING**"),
    ):
        audit_file.write_bytes(payload)
        summary.unlink()
        capsys.readouterr()
        assert status.run_status(write=False, check=True, tier="pr") == 1
        assert expected_status in summary.read_text()
        if expected_status == "not run":
            error = capsys.readouterr().err
            assert str(audit_file) in error
            assert "invalid audit evidence; treating as not run" in error

    # A directory deterministically exercises an unreadable file without
    # depending on whether the test runner can bypass permission bits.
    audit_file.unlink()
    audit_file.mkdir()
    summary.unlink()
    capsys.readouterr()
    assert status.run_status(write=False, check=True, tier="pr") == 1
    assert "not run" in summary.read_text()
    error = capsys.readouterr().err
    assert str(audit_file) in error
    assert "invalid audit evidence; treating as not run" in error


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


def _action_pin_problems(
    workflow: str, ci: str, *, extra_pins: dict[str, set[str]] | None = None
) -> list[str]:
    expected = {**_workflow_actions(ci), **(extra_pins or {})}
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
        "tools/run-gvisor-mm-native.sh",
        "tools/harness/lumen_harness/gvisor.py",
        "tools/harness/lumen_harness/gvisor_build.py",
        "tools/harness/lumen_harness/elf.py",
        "tools/harness/lumen_harness/libctest.py",
        "tools/fetch-zig.sh",
        "tools/harness/lumen_harness/__init__.py",
        "tests/harness/test_gvisor.py",
        "tests/harness/test_gvisor_mm.py",
        "tests/conformance/gvisor-*",
        ".github/workflows/gvisor-reference.yml",
    }
    socket = workflow.split("\n  mm-reference:\n", 1)[0]
    steps = re.split(r"\n(?=      - )", socket)
    [native] = [s for s in steps if "-m lumen_harness.gvisor native" in s]
    [gate] = [s for s in steps if "pytest tests/harness/test_gvisor.py" in s]
    [upload] = [s for s in steps if "actions/upload-artifact" in s]
    assert "--timeout" not in native and "--case-timeout" not in native
    assert "timeout-minutes: 30" in native
    assert "timeout-minutes: 45" in socket
    assert "46062869835" in socket and "434 s" in socket and "551 s" in socket
    assert 'sudo -E env PYTHONPATH=tools/harness "$reference_python"' in native
    assert "native --mode per-case" in native
    assert "cmake ninja-build util-linux iproute2" in socket
    assert steps.index(native) < steps.index(gate) < steps.index(upload)
    assert "LUMEN_GVISOR_REFERENCE: '1'" in socket
    assert "continue-on-error" not in socket
    assert "if: ${{ !cancelled() && steps.build.outcome == 'success' }}" in gate
    assert "if: always()" in upload

    assert "--allow-timeout" not in native
    assert "native_status" not in native and "||" not in native


def test_gvisor_mm_reference_workflow_records_and_uploads_native_baseline():
    workflow = (REPO_ROOT / ".github/workflows/gvisor-reference.yml").read_text()
    socket, mm = workflow.split("\n  mm-reference:\n")
    assert "runs-on: ubuntu-24.04" in mm
    assert "timeout-minutes: 45" in mm
    assert "GVISOR_TEST_JOBS: '2'" in mm
    assert "continue-on-error" not in mm and "needs:" not in mm
    # Keep tool installation, action pins, source verification and cache keys identical.
    assert (
        mm.split("    steps:\n", 1)[1].split("      - name: Cross-build", 1)[0]
        == (socket.split("    steps:\n", 1)[1].split("      - name: Cross-build", 1)[0])
    )
    steps = re.split(r"\n(?=      - )", mm)
    [build] = [s for s in steps if "run: GVISOR_TEST_SUITE=mm" in s]
    assert "run: GVISOR_TEST_SUITE=mm tools/build-gvisor-tests.sh" in build
    [native] = [s for s in steps if "-m lumen_harness.gvisor native" in s]
    assert "reference_python=$(uv run --frozen python -c" in native
    command = 'sudo -E env PYTHONPATH=tools/harness "$reference_python" -m lumen_harness.gvisor'
    assert f"{command} native --root build/gvisor-mm-tests --mode per-case" in native
    [record] = [s for s in steps if "-m lumen_harness.gvisor record" in s]
    assert (
        f"{command} record build/gvisor-mm-tests "
        "--output build/gvisor-mm-tests/gvisor-mm-native.txt"
    ) in record
    assert "native_status=0" in native
    assert "|| native_status=$?" in native
    assert '[[ $native_status -le 1 ]] || exit "$native_status"' in native
    [gate] = [s for s in steps if "pytest tests/harness/test_gvisor.py" in s]
    assert "tests/harness/test_gvisor_mm.py" in gate
    assert "--allow-timeout" in native and "--allow-timeout" in record
    assert "--baseline tests/conformance/gvisor-mm-native.txt" in native
    assert "46613204987" in mm and "190 s" in mm and "344 s" in mm and "10m09s" in mm
    assert "46608659429" in mm and "198 s" in mm and "349 s" in mm and "10m03s" in mm
    assert "LUMEN_GVISOR_MM_REFERENCE: '1'" in mm
    for step in (record, gate):
        assert "if: ${{ !cancelled() && steps.build.outcome == 'success' }}" in step
    assert "timeout-minutes: 30" in native
    assert "--timeout" not in native and "--case-timeout" not in native
    [upload] = [s for s in steps if "actions/upload-artifact" in s]
    assert (
        steps.index(build)
        < steps.index(native)
        < steps.index(record)
        < steps.index(gate)
        < steps.index(upload)
    )
    assert "if: always()" in upload
    assert "name: gvisor-mm-reference" in upload
    assert "if-no-files-found: warn" in upload
    assert set(_upload_paths(upload)) == {
        "build/gvisor-mm-tests/*.json",
        "build/gvisor-mm-tests/*.txt",
        "build/gvisor-mm-tests/*.xml",
        "build/gvisor-mm-tests/configure.log",
        "build/gvisor-mm-tests/logs",
        "build/gvisor-mm-tests/native",
    }


def assert_heavy_workflow(workflow):
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text()
    assert not _action_pin_problems(workflow, ci, extra_pins={"actions/download-artifact": {"v8"}})
    assert "runs-on: ubuntu-24.04" in workflow
    assert "contents: read" in workflow
    assert "workflow_dispatch:" in workflow and "schedule:" in workflow
    assert "pull_request:" in workflow
    paths = re.findall(r"^      - '([^']+)'$", workflow, re.MULTILINE)
    assert {
        ".github/workflows/heavy.yml",
        "tests/features/**",
        "tests/scenarios/**",
        "tools/harness/lumen_harness/status.py",
        "tools/harness/lumen_harness/__main__.py",
        "tests/conftest.py",
        "Makefile",
        "pyproject.toml",
        "tools/runtimes/**",
        "tools/alpine-runtimes.*",
        "tools/mkrootfs-runtimes.sh",
        "tools/runtime-sources.py",
        "tools/alpine-image-lib.sh",
        "tools/alpine-lock.py",
        "tools/fetch-alpine-packages.sh",
        "tools/fetch-deps.sh",
        "tools/mirror-alpine-packages.sh",
        "tools/harness/lumen_harness/rootfs.py",
        "tools/harness/lumen_harness/shell.py",
        "kernel/src/termwin.rs",
        "kernel/src/vfs/devpts.rs",
        "crates/lumen-term/**",
        "tools/lumen-agent/**",
        "tools/harness/lumen_harness/mock_claude.py",
        "tools/harness/lumen_harness/netfix.py",
        "kernel/src/linux/process/agent.rs",
        "kernel/src/linux/process/table.rs",
        "kernel/src/linux/process.rs",
        "kernel/src/linux/sandbox.rs",
        "kernel/src/shell/commands.rs",
        "crates/lumen-shell/src/agent.rs",
        "crates/lumen-net/src/namespace.rs",
        "kernel/src/wayland/**",
        "kernel/src/desktop.rs",
        "crates/lumen-wayland/**",
        "crates/lumen-wm/**",
        "tools/linux-m12/**",
        "tools/alpine-gui-apps.*",
        "tools/mkrootfs-gui-apps.sh",
        "tools/gui-apps-caches/**",
        "tools/gen-gtk-caches.sh",
        "tools/harness/lumen_harness/__init__.py",
        "tools/harness/lumen_harness/gui.py",
    } <= set(paths)
    assert "tcg" not in workflow.lower()
    assert "continue-on-error" not in workflow
    assert re.findall(r"^(\s*)timeout-minutes:", workflow, re.MULTILINE) == ["    ", "    ", "    "]
    steps = re.split(r"\n(?=      - )", workflow.split("\njobs:", 1)[1])
    [selection] = [s for s in steps if "id: filter" in s]
    assert steps.index(selection) == 2  # Only checkout precedes the first run step.
    assert "fetch-depth: 0" in steps[1]
    assert "uses: actions/checkout@v7" in steps[1]
    assert "needs: changes" in workflow
    assert "if: needs.changes.outputs.run == 'true'" in workflow
    assert "needs: [changes, heavy]" in workflow
    assert "if: ${{ !cancelled() && needs.changes.outputs.run == 'true' }}" in workflow
    assert "always() && !cancelled()" not in workflow
    assert "run: ${{ steps.filter.outputs.run }}" in workflow
    assert (
        workflow.index("  changes:") < workflow.index("  heavy:") < workflow.index("  heavy-gate:")
    )
    assert "gvisor(?:-mm)?-tests|rootfs-gvisor(?:-mm)?" in workflow
    assert "fail-fast: false" in workflow
    assert "shard: [1, 2, 3, 4]" in workflow
    assert "LUMEN_GVISOR_SHARD: ${{ matrix.shard }}/4" in workflow
    assert "HEAVY_JUNIT: build/test-results/scenarios-heavy-${{ matrix.shard }}.xml" in workflow
    assert (
        "LUMEN_GVISOR_REPORT: build/test-results/gvisor-report-${{ matrix.shard }}.json" in workflow
    )
    assert "heavy-junit-${{ github.run_id }}" not in workflow
    [kvm] = [s for s in steps if "name: Enable and require KVM" in s]
    [runtime_restore] = [s for s in steps if "name: Restore M10 runtime packages" in s]
    [runtime_fetch] = [s for s in steps if "run: make deps-runtimes" in s]
    [runtime_save] = [
        s for s in steps if "name: Save verified M10 runtime packages before building" in s
    ]
    [runtime_build] = [s for s in steps if "run: make rootfs-runtimes" in s]
    [agent_restore] = [s for s in steps if "name: Restore M11 agent SDK" in s]
    [agent_fetch] = [s for s in steps if "run: make deps-agent" in s]
    [agent_save] = [s for s in steps if "name: Save verified M11 agent SDK before building" in s]
    [agent_build] = [s for s in steps if "run: make rootfs-agent" in s]
    [scenarios] = [s for s in steps if "run: make test-heavy" in s]
    [junit_upload] = [s for s in steps if "name: Upload shard JUnit for heavy feature gate" in s]
    [shard_upload] = [s for s in steps if "name: Upload heavy results and failure artifacts" in s]
    [download] = [s for s in steps if "name: Download shard JUnit reports" in s]
    [merge] = [s for s in steps if "name: Merge shard JUnit reports" in s]
    [gate] = [s for s in steps if "status --check --tier heavy" in s]
    [gate_upload] = [s for s in steps if "name: Upload combined heavy JUnit" in s]
    [require_shards] = [s for s in steps if "name: Require all heavy shards to succeed" in s]
    assert (
        steps.index(selection)
        < steps.index(kvm)
        < steps.index(runtime_restore)
        < steps.index(runtime_fetch)
        < steps.index(runtime_save)
        < steps.index(runtime_build)
        < steps.index(agent_restore)
        < steps.index(agent_fetch)
        < steps.index(agent_save)
        < steps.index(agent_build)
        < steps.index(scenarios)
        < steps.index(junit_upload)
        < steps.index(shard_upload)
        < steps.index(download)
        < steps.index(merge)
        < steps.index(gate)
        < steps.index(gate_upload)
        < steps.index(require_shards)
    )
    assert "id: runtime-packages" in runtime_restore
    assert "uses: actions/cache/restore@v6" in runtime_restore
    assert "path: build/deps/alpine-runtimes" in runtime_restore
    assert (
        "hashFiles('tools/alpine-runtimes.lock', 'tools/fetch-alpine-packages.sh', "
        "'tools/alpine-lock.py')"
    ) in runtime_restore
    assert re.search(r"^        run: make deps-runtimes$", runtime_fetch, re.MULTILINE)
    assert "if: steps.runtime-packages.outputs.cache-hit != 'true'" in runtime_save
    assert "uses: actions/cache/save@v6" in runtime_save
    assert "path: build/deps/alpine-runtimes" in runtime_save
    assert "key: ${{ steps.runtime-packages.outputs.cache-primary-key }}" in runtime_save
    assert re.search(r"^        run: make rootfs-runtimes$", runtime_build, re.MULTILINE)
    assert "rootfs-runtimes" not in ci
    assert "id: agent-sdk" in agent_restore
    assert "uses: actions/cache/restore@v6" in agent_restore
    assert "path: build/deps/agent" in agent_restore
    assert "hashFiles('tools/lumen-agent/sdk.lock', 'tools/lumen-agent/fetch.py')" in agent_restore
    for step in (agent_restore, agent_fetch, agent_build):
        assert re.search(r"^        if: matrix.shard == 4$", step, re.MULTILINE)
    assert re.search(r"^        run: make deps-agent$", agent_fetch, re.MULTILINE)
    assert "if: matrix.shard == 4 && steps.agent-sdk.outputs.cache-hit != 'true'" in agent_save
    assert "uses: actions/cache/save@v6" in agent_save
    assert "path: build/deps/agent" in agent_save
    assert "key: ${{ steps.agent-sdk.outputs.cache-primary-key }}" in agent_save
    assert re.search(r"^        run: make rootfs-agent$", agent_build, re.MULTILINE)
    # Mutants: remove/mask the W4 mirror, dependency, image or allowlist step;
    # move it off shard 4, omit cache inputs, or upload no harness evidence.
    gui_names = [
        "Check the pinned GUI apps mirror",
        "Restore GUI apps packages",
        "Verify pinned GUI apps packages",
        "Save verified GUI apps packages",
        "Build the GUI apps image",
    ]
    gui_steps = [next(step for step in steps if f"name: {name}\n" in step) for name in gui_names]
    assert steps.index(agent_build) < steps.index(gui_steps[0])
    assert [steps.index(step) for step in gui_steps] == sorted(
        steps.index(step) for step in gui_steps
    )
    assert steps.index(gui_steps[-1]) < steps.index(scenarios)
    for step in gui_steps:
        assert re.search(
            r"^        if: (?:always\(\) && )?matrix.shard == 4(?:$| && steps.gui-apps-packages.outputs.cache-hit != 'true'$)",
            step,
            re.MULTILINE,
        )
    mirror, restore, fetch, save, build = gui_steps
    for step, command in [
        (mirror, "tools/mirror-alpine-packages.sh check tools/alpine-gui-apps.lock"),
        (fetch, "make deps-gui-apps"),
        (build, "make rootfs-gui-apps"),
    ]:
        assert re.search(rf"^        run: {re.escape(command)}$", step, re.MULTILINE)
    assert "id: gui-apps-packages" in restore
    assert "uses: actions/cache/restore@v6" in restore
    assert "path: build/deps/alpine-gui-apps" in restore
    assert (
        "key: alpine-gui-apps-${{ runner.os }}-${{ hashFiles('tools/alpine-gui-apps.lock', 'tools/fetch-alpine-packages.sh', 'tools/alpine-lock.py') }}"
        in restore
    )
    assert "uses: actions/cache/save@v6" in save
    assert "path: build/deps/alpine-gui-apps" in save
    assert "if: matrix.shard == 4 && steps.gui-apps-packages.outputs.cache-hit != 'true'" in save
    assert "key: ${{ steps.gui-apps-packages.outputs.cache-primary-key }}" in save
    assert kvm.index("udevadm trigger") < kvm.index("udevadm settle") < kvm.index("test -c")
    assert "test -c /dev/kvm && test -r /dev/kvm && test -w /dev/kvm" in kvm
    assert "exit 1" in kvm
    assert "id: scenarios" in scenarios
    assert re.search(r"^        run: make test-heavy$", scenarios, re.MULTILINE)
    assert "if: always()" in junit_upload
    assert "name: heavy-junit-${{ github.sha }}-shard-${{ matrix.shard }}" in junit_upload
    assert "overwrite: true" in junit_upload
    assert "path: build/test-results/scenarios-heavy-${{ matrix.shard }}.xml" in junit_upload
    assert "if: always()" in shard_upload
    assert "name: heavy-results-${{ github.sha }}-shard-${{ matrix.shard }}" in shard_upload
    assert "overwrite: true" in shard_upload
    assert "build/test-results/scenarios-heavy-${{ matrix.shard }}.xml" in shard_upload
    assert "build/test-results/gvisor-report-${{ matrix.shard }}.json" in shard_upload
    assert re.search(r"^            build/test-results/rng-retries$", shard_upload, re.MULTILINE)
    assert re.search(r"^            build/test-results/mm-scale$", shard_upload, re.MULTILINE)
    assert re.search(r"^            build/test-artifacts$", shard_upload, re.MULTILINE)
    assert "if-no-files-found: ignore" in shard_upload
    assert "uses: actions/download-artifact@v8" in download
    assert "pattern: heavy-junit-${{ github.sha }}-shard-*" in download
    assert "path: build/test-results" in download
    assert "merge-multiple: true" in download
    assert "id: merge" in merge
    for i in range(1, 5):
        assert f"build/test-results/scenarios-heavy-{i}.xml" in merge
    assert "merge-junit" in merge
    assert "if: ${{ !cancelled() && steps.merge.outcome != 'skipped' }}" in gate
    assert re.search(
        r"^        run: PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness status --check --tier heavy$",
        gate,
        re.MULTILINE,
    )
    assert "if: always()" in gate_upload
    assert "name: heavy-results-${{ github.sha }}" in gate_upload
    assert "overwrite: true" in gate_upload
    assert "build/test-results/scenarios-heavy.xml" in gate_upload
    assert re.search(
        r"^        if: \$\{\{ needs\.heavy\.result != 'success' \}\}$",
        require_shards,
        re.MULTILINE,
    )
    assert "exit 1" in require_shards


def _heavy_steps():
    workflow = (REPO_ROOT / ".github/workflows/heavy.yml").read_text()
    job = workflow.split("\n  heavy:\n", 1)[1].split("\n  heavy-gate:\n", 1)[0]
    return [step + "\n" for step in re.split(r"\n(?=      - )", job)[1:]]


def _heavy_step(needle):
    [step] = [s for s in _heavy_steps() if needle in s]
    return step


def _assert_standalone_build_imports(tree):
    """Build inputs may use only stdlib imports, including inside functions."""
    for node in ast.walk(tree):
        modules = []
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "build input must not use relative imports"
            modules = [node.module]
        elif isinstance(node, ast.Call) and (
            isinstance(node.func, ast.Name)
            and node.func.id == "__import__"
            or isinstance(node.func, ast.Attribute)
            and node.func.attr == "import_module"
        ):
            modules = [ast.literal_eval(node.args[0])]
        for module in modules:
            top = module.split(".", 1)[0]
            assert top != "lumen_harness", "build must not import the lumen_harness package"
            assert top in sys.stdlib_module_names, f"non-stdlib build import: {module}"


def _gvisor_build_inputs():
    """Discover build inputs and the scripts implementing pack/unpack in Heavy."""
    inputs = {"tools/build-gvisor-tests.sh", "tools/fetch-gvisor-tests.sh", "tools/fetch-zig.sh"}
    for step_id in ("gvisor-pack", "gvisor-unpack", "gvisor-nightly-verify"):
        shell = _heavy_step(f"id: {step_id}\n").split("run: |\n", 1)[1]
        scripts = set(re.findall(r"\btools/[\w./-]+\.sh\b", shell))
        assert scripts, f"{step_id} no longer names its cache script"
        inputs.update(scripts)
    build = (REPO_ROOT / "tools/build-gvisor-tests.sh").read_text()
    assert "PYTHONPATH=tools/harness" not in build
    code = "\n".join(line for line in build.splitlines() if not line.lstrip().startswith("#"))
    code = code.replace("${ROOT}/", "").replace("$ROOT/", "")
    for path in re.findall(r"(?<![\w/])(?:tools|crates|apps|kernel|vendor|tests)/[\w./-]+", code):
        if not (REPO_ROOT / path).is_dir():
            inputs.add(path)
    heredocs = re.findall(r"python3[^\n]*<<'([A-Z]+)'\n(.*?)\n\1\n", build, re.DOTALL)
    assert len(heredocs) == 2, "build script Python heredoc syntax changed; update input discovery"
    loaded = set()
    for _, source in heredocs:
        tree = ast.parse(source)
        _assert_standalone_build_imports(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            name = (
                function.attr
                if isinstance(function, ast.Attribute)
                else (function.id if isinstance(function, ast.Name) else None)
            )
            if name == "spec_from_file_location":
                # Require literal repo paths: a dynamic expression must not
                # silently disappear from the key's dependency analysis.
                path = ast.literal_eval(node.args[1])
                assert isinstance(path, str) and not Path(path).is_absolute()
                assert ".." not in Path(path).parts and path.endswith(".py")
                loaded.add(path)
    assert loaded, "build must load its standalone helpers by path"
    for path in loaded:
        _assert_standalone_build_imports(ast.parse((REPO_ROOT / path).read_text()))
    return inputs | loaded


def test_gvisor_build_cache_key_covers_every_build_input(tmp_path, monkeypatch):
    key_step = _heavy_step("id: gvisor-build-key\n")
    [key] = re.findall(r"^          KEY: (.+)$", key_step, re.MULTILINE)
    assert key.startswith("gvisor-build-v1-${{ runner.os }}-")
    [arguments] = re.findall(r"hashFiles\(([^)]+)\)", key)
    hashed = set(ast.literal_eval("[" + arguments + "]"))
    # Equality also prevents unrelated harness modules from churning this cache.
    assert hashed == _gvisor_build_inputs()
    assert all((REPO_ROOT / path).is_file() for path in hashed), hashed
    for step in _heavy_steps():
        if "path: build/gvisor-build-cache" in step:
            assert "restore-keys:" not in step
    paths = re.findall(
        r"^      - '([^']+)'$",
        (REPO_ROOT / ".github/workflows/heavy.yml").read_text(),
        re.MULTILINE,
    )
    for path in ("tools/gvisor-build-cache.sh", *(p for p in hashed if p.endswith(".py"))):
        assert any(Path(path).match(pattern) for pattern in paths), path

    # A future helper load or shell-script call grows the derived set without
    # adding a second dependency list to this test.
    for name in {*hashed, ".github/workflows/heavy.yml"}:
        destination = tmp_path / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((REPO_ROOT / name).read_bytes())
    extra_script = "tools/new-build-input.sh"
    extra_cache_script = "tools/new-cache-input.sh"
    extra_module = "tools/harness/lumen_harness/new_cache_input.py"
    (tmp_path / extra_script).touch()
    (tmp_path / extra_cache_script).touch()
    (tmp_path / extra_module).write_text("import pathlib\n")
    build = tmp_path / "tools/build-gvisor-tests.sh"
    build.write_text(
        build.read_text().replace(
            "import sys\n",
            f'import sys\nimportlib.util.spec_from_file_location("extra", "{extra_module}")\n',
            1,
        )
        + f'\n"${{ROOT}}/{extra_script}"\n'
    )
    workflow = tmp_path / ".github/workflows/heavy.yml"
    workflow.write_text(
        workflow.read_text().replace(
            "          tools/gvisor-build-cache.sh pack socket",
            f"          {extra_cache_script}\n          tools/gvisor-build-cache.sh pack socket",
        )
    )
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", tmp_path)
    assert _gvisor_build_inputs() - hashed == {extra_script, extra_cache_script, extra_module}
    # Even dormant imports in a newly loaded helper must fail the same gate.
    for forbidden, message in (
        ("from . import gvisor", "build input must not use relative imports"),
        ("import lumen_harness.gvisor", "build must not import the lumen_harness package"),
        ("import PIL", "non-stdlib build import: PIL"),
    ):
        (tmp_path / extra_module).write_text(f"def unused():\n    {forbidden}\n")
        with pytest.raises(AssertionError, match=message):
            _gvisor_build_inputs()


def test_gvisor_build_cache_restores_or_builds_and_only_shard_one_saves(tmp_path):
    import shutil

    steps = _heavy_steps()
    key = _heavy_step("id: gvisor-build-key\n")
    restore = _heavy_step("id: gvisor-build\n")
    lookup = _heavy_step("id: gvisor-build-lookup\n")
    nightly_restore = _heavy_step("id: gvisor-nightly-restore\n")
    nightly_verify = _heavy_step("id: gvisor-nightly-verify\n")
    unpack = _heavy_step("id: gvisor-unpack\n")
    pack = _heavy_step("id: gvisor-pack\n")
    [save] = [s for s in steps if "actions/cache/save@" in s and "gvisor-build-cache" in s]
    install = _heavy_step("name: Install QEMU, xorriso, e2fsprogs, and the gVisor build tools")
    assert "cmake ninja-build" in install
    assert steps.index(install) < steps.index(key)
    key_shell = textwrap.dedent(key.split("run: |\n", 1)[1])
    assert "cmake --version" in key_shell and "ninja --version" in key_shell
    # An isolated PATH makes a removed stub truly missing even on hosts with
    # CMake/Ninja installed. Run the production shell, including the real hash.
    key_tools = tmp_path / "key-tools"
    key_tools.mkdir()
    (key_tools / "python3").symlink_to(sys.executable)
    for tool, variable in (("cmake", "CMAKE"), ("ninja", "NINJA")):
        stub = key_tools / tool
        stub.write_text(
            '#!/bin/sh\n[ "$*" = --version ] || exit 2\n'
            f'printf "%s\\n" "${variable}_VERSION"\nexit "${{{variable}_EXIT:-0}}"\n'
        )
        stub.chmod(0o755)
    bash = shutil.which("bash")
    assert bash
    key_output = tmp_path / "key-output"

    def compute_key(cmake="cmake version 3.31.6\ntrailer", ninja="1.12.1", **env):
        key_output.write_text("")
        result = subprocess.run(
            [bash, "-e", "-o", "pipefail", "-c", key_shell],
            env={
                **os.environ,
                "PATH": str(key_tools),
                "KEY": "gvisor-build-v1-Linux-fixture",
                "GITHUB_OUTPUT": str(key_output),
                "CMAKE_VERSION": cmake,
                "NINJA_VERSION": ninja,
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
        )
        return result, key_output.read_text()

    result, baseline_key = compute_key()
    assert result.returncode == 0, result.stderr
    assert re.fullmatch(r"key=gvisor-build-v1-Linux-fixture-[0-9a-f]{16}\n", baseline_key)
    for cmake, ninja, changed in (
        ("cmake version 3.31.6\ntrailer", "1.12.1", False),
        ("cmake version 3.31.6\ndifferent trailer", "1.12.1", False),
        ("cmake version 4.0.0\ntrailer", "1.12.1", True),
        ("cmake version 3.31.6\ntrailer", "1.13.0", True),
    ):
        result, actual_key = compute_key(cmake, ninja)
        assert result.returncode == 0, result.stderr
        assert (actual_key != baseline_key) == changed
    for tool in ("cmake", "ninja"):
        stub = key_tools / tool
        missing = key_tools / f"{tool}.absent"
        stub.rename(missing)
        result, actual_key = compute_key()
        missing.rename(stub)
        assert result.returncode != 0 and actual_key == "", (tool, result.stderr)
        # Nonzero version commands must fail even when they print a version;
        # successful commands producing no version must not hash empty text.
        result, actual_key = compute_key(**{f"{tool.upper()}_EXIT": "7"})
        assert result.returncode != 0 and actual_key == "", tool
        result, actual_key = compute_key(**{tool: ""})
        assert result.returncode != 0 and actual_key == "", tool
    assert "if: github.event_name != 'schedule'" in restore
    assert "lookup-only:" not in restore
    assert "if: github.event_name == 'schedule'" in lookup
    assert "lookup-only: true" in lookup
    for step in (restore, lookup, nightly_restore):
        assert "uses: actions/cache/restore@v6" in step
        assert "key: ${{ steps.gvisor-build-key.outputs.key }}" in step
    assert "if: steps.gvisor-build.outputs.cache-hit == 'true'" in unpack
    assert "key: ${{ steps.gvisor-build-key.outputs.key }}" in save
    for step in (unpack, nightly_verify):
        assert "KEY: ${{ steps.gvisor-build-key.outputs.key }}" in step
    nightly_condition = (
        "if: github.event_name == 'schedule' && matrix.shard == 1 && "
        "steps.gvisor-build-lookup.outputs.cache-hit == 'true'"
    )
    assert nightly_condition in nightly_restore and nightly_condition in nightly_verify
    assert "lookup-only:" not in nightly_restore
    for step in (restore, lookup, nightly_restore, save):
        assert re.findall(r"^          path: (.+)$", step, re.MULTILINE) == [
            "build/gvisor-build-cache"
        ]
        assert "build/gvisor-tests" not in step and "build/gvisor-mm-tests" not in step
    build_steps = [_heavy_step(f"id: gvisor-{suite}-build\n") for suite in ("socket", "mm")]
    image_steps = [
        _heavy_step(f"run: make {target}\n") for target in ("rootfs-gvisor", "rootfs-gvisor-mm")
    ]
    for step, target in zip(build_steps, ("gvisor-tests", "gvisor-mm-tests"), strict=True):
        assert "if: steps.gvisor-unpack.outputs.verified != 'true'" in step
        assert re.search(rf"^        run: make {target}$", step, re.MULTILINE)
    for step in image_steps:
        assert "if:" not in step
        assert max(map(steps.index, build_steps)) < steps.index(step) < steps.index(pack)
    assert steps.index(key) < steps.index(restore) < steps.index(lookup) < steps.index(unpack)
    assert steps.index(unpack) < min(map(steps.index, build_steps))
    assert max(map(steps.index, image_steps)) < steps.index(nightly_restore)
    assert steps.index(nightly_restore) < steps.index(nightly_verify) < steps.index(pack)
    assert steps.index(pack) < steps.index(save)
    workflow = (REPO_ROOT / ".github/workflows/heavy.yml").read_text()
    assert workflow.count("permissions:") == 1
    assert workflow.split("\npermissions:\n")[1].split("\njobs:")[0].strip() == "contents: read"
    condition = (
        "matrix.shard == 1 && steps.gvisor-socket-build.outcome == 'success' && "
        "steps.gvisor-mm-build.outcome == 'success' && "
    )
    absent = "steps.gvisor-build.outputs.cache-hit != 'true' && steps.gvisor-build-lookup.outputs.cache-hit != 'true'"
    assert f"if: {condition}{absent}" in pack
    assert f"if: {condition}steps.gvisor-pack.outcome == 'success' && {absent}" in save
    assert textwrap.dedent(pack.split("run: |\n")[1]).strip().splitlines() == [
        "tools/gvisor-build-cache.sh pack socket",
        "tools/gvisor-build-cache.sh pack mm",
    ]
    # Execute both real shells: rejected entries fall back on PRs, while any
    # other failure is fatal. Nightly verifies both suites without unpacking.
    (tmp_path / "tools").mkdir()
    stub = tmp_path / "tools/gvisor-build-cache.sh"
    stub.write_text(
        '#!/bin/sh\necho "$*" >> calls\n'
        'case "$2" in socket) exit "$SOCKET_EXIT";; mm) exit "$MM_EXIT";; esac\n'
    )
    stub.chmod(0o755)
    for step, operation in ((unpack, "unpack"), (nightly_verify, "verify")):
        for socket_status, mm_status in (
            (0, 0),
            (1, 0),
            (0, 1),
            (1, 1),
            (2, 0),
            (0, 2),
            (127, 0),
            (0, 127),
            (126, 0),
            (0, 139),
            (1, 2),
            (127, 1),
        ):
            output = tmp_path / "output"
            output.write_text("")
            (tmp_path / "calls").write_text("")
            run = subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", textwrap.dedent(step.split("run: |\n")[1])],
                cwd=tmp_path,
                env={
                    **os.environ,
                    "SOCKET_EXIT": str(socket_status),
                    "MM_EXIT": str(mm_status),
                    "KEY": "fixture-key",
                    "GITHUB_OUTPUT": str(output),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            statuses = {"socket": socket_status, "mm": mm_status}
            fatal = any(
                exit_code > (1 if operation == "unpack" else 0) for exit_code in statuses.values()
            )
            assert (run.returncode != 0) == fatal, run.stdout + run.stderr
            assert (tmp_path / "calls").read_text().splitlines() == [
                f"{operation} socket",
                f"{operation} mm",
            ]
            assert output.read_text() == (
                "verified=true\n" if operation == "unpack" and not any(statuses.values()) else ""
            )
            for suite, exit_code in statuses.items():
                if not exit_code:
                    continue
                if operation == "verify":
                    assert (
                        f"::error::gVisor {suite} cache verification exited {exit_code} for key fixture-key"
                        in run.stdout
                    )
                    assert "gh cache delete fixture-key" in run.stdout
                elif exit_code > 1:
                    assert (
                        f"::error::gVisor {suite} unpack exited {exit_code} for key fixture-key"
                        in run.stdout
                    )
            if operation == "unpack" and 1 in statuses.values():
                rejected = " ".join(
                    suite for suite, exit_code in statuses.items() if exit_code == 1
                )
                assert (
                    f"::warning::gVisor cache rejected for suite(s): {rejected}; key fixture-key"
                    in run.stdout
                )
                assert (
                    "The entry stays until deleted (gh cache delete fixture-key) or the key changes."
                    in run.stdout
                )
            elif not any(statuses.values()):
                assert "::warning::" not in run.stdout and "::error::" not in run.stdout


@pytest.mark.parametrize("suite,directory", [("socket", "gvisor-tests"), ("mm", "gvisor-mm-tests")])
def test_gvisor_build_cache_pack_unpack_round_trip_and_rejects_bad_entries(
    tmp_path, suite, directory
):
    import hashlib
    import shutil

    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "gvisor-build-cache.sh"
    shutil.copyfile(REPO_ROOT / "tools/gvisor-build-cache.sh", script)
    out = tmp_path / "build" / directory
    stage = tmp_path / "build/gvisor-build-cache" / suite
    binaries = {"alpha_test": b"alpha\x00\xff", "beta_test": b"beta\x01\x02"}
    report = {
        "binaries": {
            name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in binaries.items()
        }
    }
    files = {
        "tests.txt": b"alpha_test\nbeta_test\n",
        "targets.txt": b"alpha_test\nbeta_test\n",
        "not-built.txt": b"",
        "targets.json": b'{"alpha_test": "socket", "beta_test": "mm"}\n',
        "build-report.json": json.dumps(report).encode(),
        **{f"cmake/{name}": data for name, data in binaries.items()},
    }

    def populate(root):
        if root.exists():
            shutil.rmtree(root)
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def run(operation, **env):
        return subprocess.run(
            ["bash", str(script), operation, suite],
            env={**os.environ, **env},
            capture_output=True,
            text=True,
            check=False,
        )

    def state():
        # Include paths, bytes, permissions and mtimes to catch writes that
        # restore identical bytes, plus directory creation/removal.
        return {
            path.relative_to(tmp_path).as_posix(): (
                path.read_bytes() if path.is_file() else None,
                path.stat().st_mode,
                path.stat().st_mtime_ns,
            )
            for path in (tmp_path / "build").rglob("*")
        }

    image = (
        tmp_path
        / "build"
        / ("alpine-gvisor.ext4" if suite == "socket" else "alpine-gvisor-mm.ext4")
    )

    def snapshot(root):
        return {
            p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()
        }

    # Use mkrootfs's real preflight as the acceptance oracle. Stop at the first
    # image-tool call, before any image can be created (no uv/e2fsprogs needed).
    shutil.copyfile(REPO_ROOT / "tools/mkrootfs-gvisor.sh", tools / "mkrootfs-gvisor.sh")
    ext4 = tools / "ext4-image.sh"
    ext4.write_text("#!/bin/sh\necho ACCEPTED_BUILD\nexit 42\n")
    ext4.chmod(0o755)
    mini = tmp_path / "mini"
    for name in (".version", "lib/ld-musl-x86_64.so.1", "bin/busybox"):
        path = mini / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o755)

    def accepted(root):
        result = subprocess.run(
            ["bash", str(tools / "mkrootfs-gvisor.sh")],
            env={**os.environ, "MINIROOTFS": str(mini), "GVISOR_DIR": str(root)},
            capture_output=True,
            text=True,
            check=False,
        )
        return "ACCEPTED_BUILD" in result.stdout

    populate(out)
    for name in ("src/source.cc", "cmake/CMakeFiles/config", ".zig-cache/object", "logs/build.log"):
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("not cached")
    populate(stage)
    (stage / "stale").touch()
    assert accepted(out)
    result = run("pack")
    assert result.returncode == 0, result.stderr
    assert snapshot(stage) == files
    assert {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_dir()} == {"cmake"}
    (out / "cmake/obsolete_test").write_text("old binary")
    (out / "targets.old").write_text("old manifest")
    (out / "cmake/alpha_test").write_bytes(b"stale")
    result = run("unpack")
    assert result.returncode == 0, result.stderr
    assert all((out / name).read_bytes() == data for name, data in files.items())
    assert all((out / "cmake" / name).stat().st_mode & 0o111 == 0o111 for name in binaries)
    assert not (out / "cmake/obsolete_test").exists() and not (out / "targets.old").exists()
    assert (out / "src/source.cc").read_text() == "not cached"
    assert accepted(out)

    image.write_bytes(b"old image")
    before = state()
    result = run("verify")
    assert result.returncode == 0, result.stderr
    assert state() == before
    shutil.rmtree(out)
    before = state()
    assert run("verify").returncode == 0
    assert state() == before and not out.exists()
    assert run("invalid-operation").returncode == 2

    damages = {
        "omission": ("not-built.txt", b"missing_test\n", "ValueError: not-built.txt is non-empty"),
        "targets": (
            "targets.txt",
            b"alpha_test\n",
            "ValueError: tests.txt does not match targets.txt",
        ),
        "missing-binary": (
            "cmake/beta_test",
            None,
            "ValueError: missing or non-regular binary: beta_test",
        ),
        "hash": (
            "cmake/beta_test",
            b"Xeta\x01\x02",
            "ValueError: beta_test: sha256 differs from build-report.json",
        ),
        "report-size": (
            "build-report.json",
            json.dumps(
                {
                    "binaries": {
                        **report["binaries"],
                        "beta_test": {**report["binaries"]["beta_test"], "bytes": 999},
                    }
                }
            ).encode(),
            "ValueError: beta_test: size differs from build-report.json",
        ),
        "size": (
            "cmake/beta_test",
            b"short",
            "ValueError: beta_test: size differs from build-report.json",
        ),
        "json": (
            "build-report.json",
            b"{",
            "JSONDecodeError: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)",
        ),
        "missing-binaries": ("build-report.json", b"{}", "KeyError: 'binaries'"),
        "non-dict-json": (
            "build-report.json",
            b"[]",
            "ValueError: build-report.json must be an object",
        ),
        "non-dict-binaries": (
            "build-report.json",
            b'{"binaries": []}',
            "ValueError: build-report.json binaries must be an object",
        ),
        "recursion": (
            "build-report.json",
            b"[" * 10000 + b"]" * 10000,
            "RecursionError: maximum recursion depth exceeded while decoding a JSON array from a unicode string",
        ),
        **{
            name: (name, None, f"ValueError: missing or non-regular manifest: {name}")
            for name in (
                "build-report.json",
                "tests.txt",
                "not-built.txt",
                "targets.txt",
                "targets.json",
            )
        },
    }
    for label, (name, data, message) in damages.items():
        for operation in ("pack", "unpack", "verify"):
            populate(out)
            populate(stage)
            image.write_bytes(b"old image")
            broken = out if operation == "pack" else stage
            if data is None:
                (broken / name).unlink()
            else:
                (broken / name).write_bytes(data)
            before = state()
            result = run(operation)
            assert result.returncode == 1, (label, operation, result.stderr)
            assert len(result.stderr.splitlines()) == 1, result.stderr
            assert result.stderr.startswith(f"gvisor-build-cache: {operation}: {message}"), (
                result.stderr
            )
            if operation == "verify":
                assert state() == before
                assert accepted(out)
                continue
            destination = stage if operation == "pack" else out
            assert not accepted(destination), (label, operation)
            assert not accepted(out), (label, operation)
            if operation == "pack":
                assert not image.exists()
                assert f"removed image {image} (if present)" in result.stderr
                # A rejected pack cannot leave a previous valid cache behind.
                result = run("unpack")
                assert result.returncode == 1 and not accepted(out)
            else:
                assert image.read_bytes() == b"old image"
    for text, message in (
        (b"", "tests.txt must contain newline-terminated binary names"),
        (b"../bad_test\n", "invalid binary name in tests.txt"),
        (b"alpha_test\nalpha_test\n", "duplicate binary name in tests.txt"),
    ):
        populate(stage)
        (stage / "tests.txt").write_bytes(text)
        (stage / "targets.txt").write_bytes(text)
        result = run("unpack")
        assert result.returncode == 1
        assert result.stderr == f"gvisor-build-cache: unpack: ValueError: {message}\n"
        assert not accepted(out)

    # A successful checksum command with no digest is a typed rejection, not
    # an IndexError traceback. Exercise all operations through the real script.
    checksum = tools / "sha256sum"
    checksum.write_text("#!/bin/sh\nexit 0\n")
    checksum.chmod(0o755)
    for operation in ("pack", "unpack", "verify"):
        populate(out)
        populate(stage)
        image.write_bytes(b"old image")
        before = state()
        result = run(operation, PATH=f"{tools}:{os.environ['PATH']}")
        assert result.returncode == 1
        assert len(result.stderr.splitlines()) == 1
        assert result.stderr.startswith(
            f"gvisor-build-cache: {operation}: ValueError: alpha_test: checksum tool returned empty output"
        )
        if operation == "verify":
            assert state() == before
        else:
            assert not accepted(out)
            if operation == "pack":
                assert not image.exists()


def test_heavy_rust_cache_reuses_ci_entry_without_saving():
    heavy = _heavy_step("Swatinem/rust-cache@v2")
    ci = ci_step("Swatinem/rust-cache@v2", job_id="ci")
    assert re.search(r"^          shared-key: ci$", heavy, re.MULTILINE)
    assert re.search(r"^          save-if: false$", heavy, re.MULTILINE)
    assert _upload_paths(heavy.replace("workspaces:", "path:")) == _upload_paths(
        ci.replace("workspaces:", "path:")
    )


def test_pr_cache_cleanup_workflow_deletes_only_the_closed_prs_entries(tmp_path):
    workflow = (REPO_ROOT / ".github/workflows/cache-cleanup.yml").read_text()
    assert (
        workflow.split("\non:\n")[1].split("\npermissions:")[0].strip()
        == "pull_request:\n    types: [closed]"
    )
    permissions = workflow.split("\npermissions:\n")[1].split("\njobs:")[0]
    grants = dict(re.findall(r"^  ([\w-]+): (\w+)$", permissions, re.MULTILINE))
    assert grants in ({"actions": "write"}, {"actions": "write", "contents": "read"})
    assert workflow.count("permissions:") == 1
    assert "runs-on: ubuntu-24.04" in workflow and "timeout-minutes: 5" in workflow
    assert "actions/checkout" not in workflow
    assert "uses:" not in workflow  # No checkout or other action is needed.
    assert re.findall(r"\bgithub\.event(?:\.\w+)*", workflow) == [
        "github.event.pull_request.head.repo.full_name",
        "github.event.pull_request.number",
    ]
    assert "  cleanup:\n" in workflow
    assert re.search(
        r"^    if: github.event.pull_request.head.repo.full_name == github.repository$",
        workflow,
        re.MULTILINE,
    )
    assert "GH_TOKEN: ${{ github.token }}" in workflow
    assert "GH_REPO: ${{ github.repository }}" in workflow
    assert "PR_NUMBER: ${{ github.event.pull_request.number }}" in workflow
    script = textwrap.dedent(workflow.split("run: |\n")[1])
    assert "${{" not in script
    stub = tmp_path / "gh"
    stub.write_text(
        f"#!{sys.executable}\n"
        + textwrap.dedent("""\
        import json, os, sys
        from pathlib import Path
        with open('calls', 'a') as f:
            f.write(json.dumps(sys.argv[1:]) + '\\n')
        state = Path('entries')
        entries = state.read_text().splitlines()
        if sys.argv[1:3] == ['cache', 'list']:
            list_count = sum(json.loads(line)[1] == 'list' for line in Path('calls').read_text().splitlines())
            if os.environ['LIST_EXIT'] == '1' or (os.environ['LIST_EXIT'] == '2' and list_count == 2):
                sys.exit(1)
            print('\\n'.join(entries[:100]))
        else:
            if os.environ['MODE'] != 'stuck':
                entries = [entry for entry in entries if entry != sys.argv[3]]
                state.write_text('\\n'.join(entries))
            sys.exit(1 if os.environ['MODE'] in ('race', 'stuck') else 0)
        """)
    )
    stub.chmod(0o755)
    for invalid_number in (
        "",
        "abc",
        "68x",
        "x680",
        "680\n",
        "680/merge",
        "٦٨٠",
        "$(touch injected)",
        "680; touch injected",
    ):
        (tmp_path / "calls").write_text("")
        (tmp_path / "entries").write_text("")
        result = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", script],
            cwd=tmp_path,
            env={
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "PR_NUMBER": invalid_number,
                "LIST_EXIT": "0",
                "MODE": "success",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 1, (invalid_number, result.stdout, result.stderr)
        assert "::error::PR_NUMBER must contain only digits" in result.stdout
        assert not (tmp_path / "calls").read_text(), invalid_number
        assert not (tmp_path / "injected").exists()

    for count, list_exit, mode in (
        (2, 0, "success"),
        (2, 0, "stuck"),
        (2, 0, "race"),
        (0, 0, "success"),
        (1, 1, "success"),
        (1, 2, "success"),
        (205, 0, "success"),
        (100, 0, "stuck"),
    ):
        (tmp_path / "calls").write_text("")
        ids = [str(number) for number in range(1, count + 1)]
        (tmp_path / "entries").write_text("\n".join(ids))
        result = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", script],
            cwd=tmp_path,
            env={
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "PR_NUMBER": "680",
                "LIST_EXIT": str(list_exit),
                "MODE": mode,
            },
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert (result.returncode == 0) == (list_exit == 0 and mode != "stuck"), (
            result.stdout + result.stderr
        )
        calls = [json.loads(line) for line in (tmp_path / "calls").read_text().splitlines()]
        lists = [call for call in calls if call[1] == "list"]
        deletes = [call for call in calls if call[1] == "delete"]
        assert all(
            call
            == [
                "cache",
                "list",
                "--ref",
                "refs/pull/680/merge",
                "--limit",
                "100",
                "--json",
                "id",
                "--jq",
                ".[].id",
            ]
            for call in lists
        )
        if list_exit:
            assert len(lists) == list_exit
            assert deletes == ([["cache", "delete", "1"]] if list_exit == 2 else [])
            continue
        assert len(lists) == (11 if count == 100 and mode == "stuck" else count // 100 + 2)
        assert deletes == [["cache", "delete", id] for id in ids] * (
            10 if count == 100 and mode == "stuck" else 1
        )
        deleted = count if mode == "success" else 0
        assert f"found {count} entries; deleted {deleted} entries" in result.stdout
        if mode in ("race", "stuck"):
            for id in ids:
                assert (
                    f"::warning::Cache {id} could not be deleted (possibly already removed)"
                    in result.stdout
                )
        else:
            assert "::warning::" not in result.stdout
        if mode == "stuck":
            assert "::error::Cache entries remain for refs/pull/680/merge" in result.stdout
            assert (tmp_path / "entries").read_text().splitlines() == ids
        else:
            assert "::error::" not in result.stdout
            assert not (tmp_path / "entries").read_text()


def test_heavy_workflow_is_pinned_and_kvm_only():
    assert_heavy_workflow((REPO_ROOT / ".github/workflows/heavy.yml").read_text())


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("run: make rootfs-gui-apps", "run: make rootfs-gui-apps || true"),
        ("run: make deps-gui-apps", "run: make deps-gui-apps || true"),
        ("run: tools/mirror-alpine-packages.sh check tools/alpine-gui-apps.lock", "run: true"),
        (
            "run: tools/mirror-alpine-packages.sh check tools/alpine-gui-apps.lock",
            "run: tools/mirror-alpine-packages.sh check tools/alpine-gui-apps.lock || true",
        ),
        ("      - 'tools/gui-apps-caches/**'\n", ""),
        ("      - 'tools/gen-gtk-caches.sh'\n", ""),
        ("run: make test-heavy", "run: make test-heavy || true"),
        ("run: make deps-runtimes", "run: make deps-runtimes || true"),
        ("run: make rootfs-runtimes", "run: make rootfs-runtimes || true"),
        ("run: make deps-agent", "run: make deps-agent || true"),
        ("run: make rootfs-agent", "run: make rootfs-agent || true"),
        ("if: matrix.shard == 4", "if: matrix.shard == 2"),
        ("      - 'tools/lumen-agent/**'\n", ""),
        ("status --check --tier heavy", "status --check --tier heavy || true"),
        ("          sudo udevadm settle\n", ""),
        (
            "sudo udevadm trigger --name-match=kvm",
            "sudo udevadm settle\n          sudo udevadm trigger --name-match=kvm",
        ),
        (
            "sudo udevadm settle\n          test -c /dev/kvm",
            "test -c /dev/kvm\n          sudo udevadm settle\n          test -c /dev/kvm",
        ),
        ("            build/test-artifacts\n", ""),
        ("      - 'tests/features/**'\n", ""),
        ("      fail-fast: false\n", ""),
        ("        shard: [1, 2, 3, 4]\n", "        shard: [1, 2]\n"),
        (
            "          pattern: heavy-junit-${{ github.sha }}-shard-*\n",
            "          pattern: other-*\n",
        ),
        ("          merge-multiple: true\n", ""),
        ("          overwrite: true\n", ""),
        (
            "        if: ${{ needs.heavy.result != 'success' }}\n",
            "        if: ${{ needs.heavy.result == 'never' }}\n",
        ),
        (
            "    if: ${{ !cancelled() && needs.changes.outputs.run == 'true' }}\n",
            "    if: ${{ always() && !cancelled() && needs.changes.outputs.run == 'true' }}\n",
        ),
    ],
)
def test_heavy_workflow_rejects_masked_failures_and_missing_evidence(before, after):
    workflow = (REPO_ROOT / ".github/workflows/heavy.yml").read_text()
    assert before in workflow
    with pytest.raises((AssertionError, ValueError)):
        assert_heavy_workflow(workflow.replace(before, after))


def test_heavy_target_preserves_pr_evidence_and_propagates_errors(tmp_path):
    empty_junit = (
        '<testsuite><properties><property name="commit" value="head"/></properties></testsuite>'
    )
    makefile = (REPO_ROOT / "Makefile").read_text()
    heavy = makefile[makefile.index(".PHONY: test-heavy\n") : makefile.index("# M10 runtime image")]
    results = tmp_path / "build/test-results"
    results.mkdir(parents=True)
    for name in ("scenarios.xml", "ktest.tap"):
        (results / name).write_text("PR evidence")
    stub = tmp_path / "uv"
    stub.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$LUMEN_ACCEL" "$@" > uv.args\n'
        'printf "%s" "$EMPTY_JUNIT" > build/test-results/scenarios-heavy.xml\n'
        'exit "$PYTEST_EXIT"\n'
    )
    stub.chmod(0o755)
    builder = tmp_path / "build-stub"
    builder.write_text('#!/bin/sh\ntouch build-called\nexit "$BUILD_EXIT"\n')
    builder.chmod(0o755)
    (tmp_path / "features").mkdir()
    gate = tmp_path / "gate.py"
    gate.write_text(
        f"import sys\nsys.path.insert(0, {str(REPO_ROOT / 'tools/harness')!r})\n"
        "from pathlib import Path\nfrom lumen_harness import status\n"
        "status.FEATURES_DIR = Path('features')\nstatus.RESULTS = Path('build/test-results')\n"
        "status.current_commit = lambda: 'head'\n"
        "sys.exit(status.run_status(write=False, check=True, tier='heavy'))\n"
    )
    env = {k: v for k, v in os.environ.items() if k not in _INHERITED}
    env.update(
        PATH=f"{tmp_path}:{env['PATH']}", LUMEN_ACCEL="tcg", BUILD_EXIT="0", EMPTY_JUNIT=empty_junit
    )
    for device, build_exit, pytest_exit, has_heavy, ok in (
        (str(tmp_path / "missing-kvm"), "0", "0", False, False),
        ("/dev/null", "1", "0", False, False),
        *(("/dev/null", "0", str(rc), False, rc in (0, 5)) for rc in range(6)),
        ("/dev/null", "0", "5", True, False),
    ):
        feature = tmp_path / "features/demo.toml"
        if has_heavy:
            feature.write_text(
                '[[feature]]\nname="Heavy"\nmilestone="M9"\ntier="heavy"\n'
                'tests=["scenario:test_x::t"]\n'
            )
        else:
            feature.unlink(missing_ok=True)
        # /dev/null models an accessible character device; no QEMU is launched.
        (tmp_path / "Makefile").write_text(
            "SHELL := bash\nRESULTS := build/test-results\nMAKE := ./build-stub\n"
            + f"HARNESS := {sys.executable} {gate}\n"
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
            assert (results / "scenarios-heavy.xml").read_text() == empty_junit


def test_scenario_markers_select_disjoint_tiers_and_allow_empty_heavy(tmp_path):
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
            a.replace("$(SCENARIO_JOBS)", "1")
            .replace("$(HEAVY_JUNIT)", "build/test-results/scenarios-heavy.xml")
            .replace("$(RESULTS)", "build/test-results")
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


@pytest.mark.parametrize("workers", ["0", "2"])
@pytest.mark.parametrize("outcome", ["pass", "fail", "empty"])
def test_junit_commit_stamp_covers_failed_empty_and_xdist_runs(tmp_path, workers, outcome):
    tests = tmp_path / "tests"
    tests.mkdir()
    # Exercise the production hooks, including pytest's actual JUnit hook order.
    (tests / "conftest.py").write_text((REPO_ROOT / "tests/conftest.py").read_text())
    (tmp_path / "pytest.ini").write_text(f"[pytest]\npythonpath = {REPO_ROOT / 'tools/harness'}\n")
    report = tmp_path / "results.xml"
    report.write_text("stale report that must not be restamped")
    (tests / "test_sample.py").write_text(
        "from pathlib import Path\nimport conftest\n"
        "def test_sample():\n"
        f"    assert not Path({str(report)!r}).exists()\n"
        "    conftest.current_commit = lambda: 'changed-after-session-start'\n"
        f"    assert {outcome != 'fail'}\n"
    )
    run = pytest_in(
        tmp_path,
        "tests",
        "-n",
        workers,
        f"--junitxml={report}",
        *(("-k", "absent") if outcome == "empty" else ()),
    )
    assert run.returncode == {"pass": 0, "fail": 1, "empty": 5}[outcome], run.stdout + run.stderr
    suites = list(ET.parse(report).iter("testsuite"))
    assert suites
    for suite in suites:
        assert suite[0].tag == "properties"
        assert [p.get("value") for p in suite.findall("./properties/property[@name='commit']")] == [
            status.current_commit()
        ]
    cases = list(ET.parse(report).iter("testcase"))
    assert len(cases) == (0 if outcome == "empty" else 1)
    assert any(case.find("failure") is not None for case in cases) == (outcome == "fail")


@pytest.fixture(scope="module")
def heavy_git_stub_dir(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("ci-git-stub")
    stub = root / "git"
    stub.write_text(
        f"#!{sys.executable}\nimport json, os, sys\nfrom pathlib import Path\n"
        "args = json.dumps(sys.argv[1:])\n"
        "with open('git.calls', 'a') as calls: calls.write(args + '\\n')\n"
        "if os.environ['GIT_FAILS'] == '1': sys.exit(128)\n"
        "sys.stdout.write(json.loads(os.environ['GIT_RESPONSES'])[args])\n"
    )
    stub.chmod(0o755)
    return root


def run_heavy_filter(tmp_path, git_stub_dir, responses, event="pull_request", git_fails=False):
    workflow = (REPO_ROOT / ".github/workflows/heavy.yml").read_text()
    script = textwrap.dedent(workflow.split("        run: |\n", 1)[1].split("\n  heavy:", 1)[0])
    output = tmp_path / "output"
    output.touch()
    run = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        env={
            **os.environ,
            "PATH": f"{git_stub_dir}:{os.environ['PATH']}",
            "EVENT_NAME": event,
            "BASE_REF": "main",
            "GITHUB_OUTPUT": str(output),
            "GIT_RESPONSES": json.dumps({json.dumps(k): v for k, v in responses.items()}),
            "GIT_FAILS": str(int(git_fails)),
        },
    )
    return run, output.read_text()


@pytest.mark.parametrize(
    ("path", "patch", "needed"),
    [
        ("tests/features/net.toml", '+tier = "heavy"\n', True),
        ("tests/features/net.toml", '-tier = "heavy"\n', True),
        ("tests/features/net.toml", '+  "tier" = "pr"\n', True),
        ("tests/features/net.toml", '+name = "PR feature"\n', False),
        ("tests/scenarios/test_net.py", "+@pytest.mark.heavy\n", True),
        ("tests/scenarios/test_net.py", "-pytestmark = pytest.mark.heavy\n", True),
        ("tests/scenarios/test_net.py", "+    assert tcp_echo()\n", False),
        ("tests/scenarios/test_conformance.py", "+    assert socket_suite()\n", True),
        ("tests/scenarios/test_runtimes.py", "+    assert cpp20()\n", True),
        ("tests/scenarios/test_agent.py", "+    assert denied\n", True),
        ("tools/lumen-agent/agent.mjs", "+// change\n", True),
        ("tools/lumen-agent/sdk.lock", "+sdk\n", True),
        ("tools/lumen-agent/fetch.py", "+pass\n", True),
        ("tools/lumen-agent/mkrootfs.sh", "+echo hi\n", True),
        ("tools/harness/lumen_harness/mock_claude.py", "+pass\n", True),
        ("tools/harness/lumen_harness/netfix.py", "+pass\n", True),
        ("kernel/src/linux/process/agent.rs", "+// change\n", True),
        ("kernel/src/linux/process/table.rs", "+// change\n", True),
        ("kernel/src/linux/process.rs", "+// change\n", True),
        (
            "tests/scenarios/test_linux_vm.py",
            "@@ -1010,1 +1010,1 @@ def test_page_cache_reclaim_under_memory_pressure(boot, tmp_path):\n+    pass\n",
            True,
        ),
        (
            "tests/scenarios/test_linux_vm.py",
            "+_RECLAIM_HEAVY_SHARD = 2\n",
            True,
        ),
        (
            "tests/scenarios/test_linux_vm.py",
            "@@ -20,1 +20,1 @@ def test_cross_cpu_munmap_and_mprotect_shootdown(boot, tmp_path):\n+    pass\n",
            False,
        ),
        ("kernel/src/linux/sandbox.rs", "+// change\n", True),
        ("kernel/src/shell/commands.rs", "+// change\n", True),
        ("crates/lumen-shell/src/agent.rs", "+// change\n", True),
        ("crates/lumen-net/src/namespace.rs", "+// change\n", True),
        ("tools/runtimes/cpp/main.cpp", "+int x;\n", True),
        ("tools/alpine-runtimes.lock", "+pkg\n", True),
        ("tools/alpine-runtimes.txt", "+g++\n", True),
        ("tools/mkrootfs-runtimes.sh", "+echo hi\n", True),
        ("tools/runtime-sources.py", "+pass\n", True),
        ("tools/alpine-image-lib.sh", "+pass\n", True),
        ("tools/alpine-lock.py", "+pass\n", True),
        ("tools/fetch-alpine-packages.sh", "+pass\n", True),
        ("tools/fetch-deps.sh", "+pass\n", True),
        ("tools/mirror-alpine-packages.sh", "+pass\n", True),
        ("tools/harness/lumen_harness/rootfs.py", "+pass\n", True),
        ("tools/harness/lumen_harness/shell.py", "+pass\n", True),
        ("tools/harness/lumen_harness/gvisor_guest.py", "", True),
        ("tools/gvisor-build-cache.sh", "+echo changed\n", True),
        ("tools/gvisor-build-cache.sh", "", True),
        ("tools/harness/lumen_harness/gvisor_build.py", "+pass\n", True),
        ("tools/harness/lumen_harness/gvisor_build.py", "", True),
        ("tools/harness/lumen_harness/elf.py", "+pass\n", True),
        ("tools/harness/lumen_harness/elf.py", "", True),
        (".github/workflows/heavy.yml", "", True),
        ("tools/harness/lumen_harness/status.py", "", True),
        ("tools/harness/lumen_harness/__main__.py", "", True),
        ("tests/conftest.py", "", True),
        ("kernel/src/termwin.rs", "+// change\n", True),
        ("kernel/src/vfs/devpts.rs", "+// change\n", True),
        ("crates/lumen-term/src/encode.rs", "+// change\n", True),
        (
            "tests/scenarios/test_gui.py",
            "@@ -1780,1 +1780,1 @@ def test_terminal_window_runs_linux_shell_over_pty(boot, tmp_path):\n+    pass\n",
            True,
        ),
        (
            "tests/scenarios/test_gui.py",
            "+_PTY_HEAVY_SHARD = 4\n",
            True,
        ),
        (
            "tests/scenarios/test_gui.py",
            "@@ -50,1 +50,1 @@ def test_screenshot_matches_screendump(boot, artifacts):\n+    pass\n",
            False,
        ),
        ("kernel/src/tty.rs", "+// change\n", False),
        ("crates/lumen-wm/src/wm.rs", "+// change\n", True),
        ("kernel/src/wayland/subsurface.rs", "+// change\n", True),
        ("kernel/src/desktop.rs", "+// change\n", True),
        ("crates/lumen-wayland/src/composition.rs", "+// change\n", True),
        ("tools/linux-m12/wl_probe.c", "+// change\n", True),
        ("tools/alpine-gui-apps.lock", "+pkg\n", True),
        ("tools/mkrootfs-gui-apps.sh", "+echo changed\n", True),
        ("tools/gui-apps-caches/VERSIONS", "+hash\n", True),
        ("tools/alpine-gui-apps.txt", "+foot\n", True),
        ("tools/gen-gtk-caches.sh", "+echo stale\n", True),
        ("tools/harness/lumen_harness/__init__.py", "+pass\n", True),
        ("tools/harness/lumen_harness/gui.py", "+pass\n", True),
        ("crates/lumen-wayland/src/object.rs", "+// changed\n", True),
        ("tests/scenarios/test_wayland.py", "+    pass\n", True),
        ("pyproject.toml", "+line-length = 99\n", False),
        ("tests/scenarios/test_net.py", " @pytest.mark.heavy\n+    pass\n", False),
    ],
)
def test_heavy_pr_filter_selects_only_relevant_changes(
    tmp_path, heavy_git_stub_dir, path, patch, needed
):
    revision = "origin/main...HEAD"
    responses = {
        ("diff", "--no-ext-diff", "--name-only", "-z", revision, "--"): path + "\0",
        ("diff", "--no-ext-diff", "--unified=0", revision, "--", path): patch,
    }
    run, output = run_heavy_filter(tmp_path, heavy_git_stub_dir, responses)
    assert run.returncode == 0, run.stdout + run.stderr
    assert output == f"run={str(needed).lower()}\n"
    if not needed:
        assert "skipping KVM build and scenarios" in run.stdout


@pytest.mark.parametrize(
    "target",
    [
        "test-heavy",
        "status",
        "status-check",
        "deps-runtimes",
        "rootfs-runtimes",
        "$(BUILD)/deps/alpine-runtimes/.lock",
        "$(BUILD)/alpine-runtimes.ext4",
        "deps-gui-apps",
        "rootfs-gui-apps",
        "$(BUILD)/deps/alpine-gui-apps/.lock",
        "$(BUILD)/alpine-gui-apps.ext4",
        "$(BUILD)/gui/wl_probe",
        "deps-agent",
        "rootfs-agent",
        "$(BUILD)/deps/agent/.lock",
        "$(BUILD)/alpine-agent.ext4",
        "gvisor-tests",
        "rootfs-gvisor",
        "gvisor-mm-tests",
        "rootfs-gvisor-mm",
        "$(BUILD)/alpine-gvisor.ext4",
        "$(BUILD)/alpine-gvisor-mm.ext4",
        "test-host",
        "build",
    ],
)
def test_heavy_pr_filter_limits_makefile_changes_to_heavy_and_status(
    tmp_path, heavy_git_stub_dir, target
):
    before = (
        "build:\n\tbuild\n"
        "test-host:\n\thost\n"
        "status:\n\twrite\n"
        "status-check:\n\tcheck\n"
        "test-heavy:\n\theavy\n"
        "deps-runtimes:\n\tdeps\n"
        "rootfs-runtimes:\n\trootfs\n"
        "$(BUILD)/deps/alpine-runtimes/.lock:\n\tlock\n"
        "$(BUILD)/alpine-runtimes.ext4:\n\timage\n"
        "deps-gui-apps:\n\tdeps\n"
        "rootfs-gui-apps:\n\trootfs\n"
        "$(BUILD)/deps/alpine-gui-apps/.lock:\n\tlock\n"
        "$(BUILD)/alpine-gui-apps.ext4:\n\timage\n"
        "$(BUILD)/gui/wl_probe:\n\tprobe\n"
        "deps-agent:\n\tdeps\n"
        "rootfs-agent:\n\trootfs\n"
        "$(BUILD)/deps/agent/.lock:\n\tlock\n"
        "$(BUILD)/alpine-agent.ext4:\n\timage\n"
        "gvisor-tests:\n\timage\n"
        "rootfs-gvisor:\n\timage\n"
        "gvisor-mm-tests:\n\timage\n"
        "rootfs-gvisor-mm:\n\timage\n"
        "$(BUILD)/alpine-gvisor.ext4:\n\timage\n"
        "$(BUILD)/alpine-gvisor-mm.ext4:\n\timage\n"
    )
    after = before.replace(target + ":\n\t", target + ":\n\tchanged ")
    revision = "origin/main...HEAD"
    responses = {
        ("diff", "--no-ext-diff", "--name-only", "-z", revision, "--"): "Makefile\0",
        ("merge-base", "origin/main", "HEAD"): "base-sha\n",
        ("show", "base-sha:Makefile"): before,
        ("show", "HEAD:Makefile"): after,
        ("diff", "--no-ext-diff", "--unified=0", revision, "--", "Makefile"): "",
    }
    run, output = run_heavy_filter(tmp_path, heavy_git_stub_dir, responses)
    assert run.returncode == 0, run.stdout + run.stderr
    expected = target not in ("test-host", "build")
    assert output == f"run={str(expected).lower()}\n"


@pytest.mark.parametrize("event", ["workflow_dispatch", "schedule"])
def test_heavy_manual_and_nightly_runs_bypass_the_diff(tmp_path, heavy_git_stub_dir, event):
    run, output = run_heavy_filter(tmp_path, heavy_git_stub_dir, {}, event=event, git_fails=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert output == "run=true\n"
    assert not (tmp_path / "git.calls").exists()


def test_heavy_pr_filter_git_failure_is_not_a_successful_skip(tmp_path, heavy_git_stub_dir):
    run, output = run_heavy_filter(tmp_path, heavy_git_stub_dir, {}, git_fails=True)
    assert run.returncode != 0
    assert output == ""


def _load_root_conftest():
    path = REPO_ROOT / "tests/conftest.py"
    spec = importlib.util.spec_from_file_location("_lumen_root_conftest", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_order_slow_first_interleaves_and_preserves_all_items():
    root_conftest = _load_root_conftest()
    slow = ("s0", "s1", "s2")
    fast = ("f0", "f1", "f2", "f3", "f4")
    order = functools.partial(root_conftest.order_slow_first, key=str, slow=slow)
    # Slow items scattered anywhere in collection move to even slots while
    # fillers last, in `slow` rank order; non-slow items keep their original
    # relative order.
    mixed = ["f0", "s2", "f1", "f2", "s0", "f3", "s1", "f4"]
    ordered = order(mixed)
    assert ordered == ["s0", "f0", "s1", "f1", "s2", "f2", "f3", "f4"]
    # Deterministic regardless of where slow items appeared in collection.
    assert order(["s1", "f0", "f1", "s2", "f2", "f3", "f4", "s0"]) == ordered
    # Fewer fast items than slow items, zero fast items, zero slow items.
    assert order(["s2", "f0", "s0", "s1"]) == ["s0", "f0", "s1", "s2"]
    assert order(["s2", "s0"]) == ["s0", "s2"]
    assert order(list(fast)) == list(fast)


def test_slow_scenarios_list_matches_collected_tests():
    root_conftest = _load_root_conftest()
    slow = root_conftest.SLOW_SCENARIOS
    assert slow
    assert len(slow) == len(set(slow)), "duplicate entry in SLOW_SCENARIOS"
    env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/scenarios",
            "-m",
            "not heavy",
            "--collect-only",
            "-q",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    collected = [line.strip() for line in run.stdout.splitlines() if "::" in line]
    assert len(collected) > 2 * len(slow)
    # Every listed slow scenario exists in the collected PR scenario suite and
    # sits at its expected even slot (0, 2, 4, ...) ahead of the rest.
    for i, nodeid in enumerate(slow):
        assert nodeid in collected, f"{nodeid} not found in collected PR scenarios"
        assert collected[2 * i] == nodeid, (i, collected[: 2 * len(slow)])
    # Odd slots in the interleaved prefix are non-slow fillers.
    slow_set = set(slow)
    for i in range(len(slow)):
        assert collected[2 * i + 1] not in slow_set


def test_slow_ordering_holds_after_deselection_and_last_failed_still_wins(tmp_path):
    """`trylast=True` runs after `-m`/`-k` deselection so dropped fillers never
    leave two slow scenarios adjacent, while `--last-failed` (the TCG re-run)
    still filters after ordering."""
    tests = tmp_path / "tests"
    scenarios = tests / "scenarios"
    scenarios.mkdir(parents=True)
    (tests / "conftest.py").write_text((REPO_ROOT / "tests/conftest.py").read_text())
    (tmp_path / "pytest.ini").write_text(
        f"[pytest]\npythonpath = {REPO_ROOT / 'tools/harness'}\nmarkers = heavy: heavy scenario\n"
    )
    # Alphabetically first fillers are heavy or `-k`-dropped: without
    # `trylast=True`, ordering before deselection would pair slow scenarios
    # with these fillers and leave the slow scenarios adjacent after filtering.
    (scenarios / "test_aaa_heavy.py").write_text(
        "import pytest\n"
        "@pytest.mark.heavy\n"
        "def test_heavy_filler_0():\n    pass\n"
        "@pytest.mark.heavy\n"
        "def test_heavy_filler_1():\n    pass\n"
    )
    (scenarios / "test_bbb_fast.py").write_text(
        "def test_drop_filler():\n    pass\n"
        "def test_keep_0():\n    pass\n"
        "def test_keep_1():\n    pass\n"
        "def test_keep_2():\n    pass\n"
    )
    (scenarios / "test_conformance.py").write_text("def test_musl_libc_test_core():\n    pass\n")
    (scenarios / "test_alpine.py").write_text(
        "def test_ruby_http_fibers_and_native_gem():\n    assert False\n"
        "def test_python3_asyncio_sqlite_and_c_ext():\n    pass\n"
    )
    # Deselection by `-m "not heavy"` preserves interleaving.
    by_mark = pytest_in(
        tmp_path, "tests/scenarios", "-p", "no:xdist", "-m", "not heavy", "--collect-only", "-q"
    )
    assert by_mark.returncode == 0, by_mark.stdout + by_mark.stderr
    mark_items = [line.strip() for line in by_mark.stdout.splitlines() if "::" in line]
    assert mark_items == [
        "tests/scenarios/test_alpine.py::test_ruby_http_fibers_and_native_gem",
        "tests/scenarios/test_bbb_fast.py::test_drop_filler",
        "tests/scenarios/test_alpine.py::test_python3_asyncio_sqlite_and_c_ext",
        "tests/scenarios/test_bbb_fast.py::test_keep_0",
        "tests/scenarios/test_conformance.py::test_musl_libc_test_core",
        "tests/scenarios/test_bbb_fast.py::test_keep_1",
        "tests/scenarios/test_bbb_fast.py::test_keep_2",
    ]
    # Deselection by `-m "not heavy" -k "not drop"` also preserves interleaving.
    by_kw = pytest_in(
        tmp_path,
        "tests/scenarios",
        "-p",
        "no:xdist",
        "-m",
        "not heavy",
        "-k",
        "not drop",
        "--collect-only",
        "-q",
    )
    assert by_kw.returncode == 0, by_kw.stdout + by_kw.stderr
    kw_items = [line.strip() for line in by_kw.stdout.splitlines() if "::" in line]
    assert kw_items == [
        "tests/scenarios/test_alpine.py::test_ruby_http_fibers_and_native_gem",
        "tests/scenarios/test_bbb_fast.py::test_keep_0",
        "tests/scenarios/test_alpine.py::test_python3_asyncio_sqlite_and_c_ext",
        "tests/scenarios/test_bbb_fast.py::test_keep_1",
        "tests/scenarios/test_conformance.py::test_musl_libc_test_core",
        "tests/scenarios/test_bbb_fast.py::test_keep_2",
    ]
    # `--last-failed --lfnf=none -m "not heavy"` still runs only the one failed test.
    first = pytest_in(tmp_path, "tests/scenarios", "-p", "no:xdist", "-m", "not heavy", "-q")
    assert "1 failed, 6 passed" in first.stdout, first.stdout + first.stderr
    rerun = pytest_in(
        tmp_path,
        "tests/scenarios",
        "-p",
        "no:xdist",
        "--last-failed",
        "--lfnf=none",
        "-m",
        "not heavy",
        "-q",
    )
    assert "1 failed" in rerun.stdout and "passed" not in rerun.stdout, rerun.stdout + rerun.stderr


def test_xdist_starts_distinct_slow_scenarios_first_per_worker(tmp_path):
    """Under `-n 3 --maxschedchunk=1` with the production hook, each worker
    starts a distinct slow scenario first; without `--maxschedchunk=1` on the
    same 40-test suite (`items_per_node // 4 == 3 > 2`), xdist's default chunk
    batches two slow scenarios onto gw0."""
    tests = tmp_path / "tests"
    scenarios = tests / "scenarios"
    scenarios.mkdir(parents=True)
    (tests / "conftest.py").write_text((REPO_ROOT / "tests/conftest.py").read_text())
    (tmp_path / "pytest.ini").write_text(f"[pytest]\npythonpath = {REPO_ROOT / 'tools/harness'}\n")
    # Put 36 fast tests in an alphabetically earlier file so total=40 and
    # `items_per_node // 4 = (40 // 3) // 4 = 3 > 2`, making `--maxschedchunk=1`
    # load-bearing. Slow tests use their real production names so the unmodified
    # SLOW_SCENARIOS hook matches them.
    record = (
        "import os\nfrom pathlib import Path\n"
        "def _rec(name):\n"
        "    w = os.environ['PYTEST_XDIST_WORKER']\n"
        "    with open(Path(os.environ['LOG_DIR']) / f'{w}.log', 'a') as fh:\n"
        "        fh.write(name + '\\n')\n"
    )
    (scenarios / "test_aaa_fast.py").write_text(
        record + "\n".join(f"def test_fast_{i}():\n    _rec('fast_{i}')\n" for i in range(36))
    )
    (scenarios / "test_conformance.py").write_text(
        record + "def test_musl_libc_test_core():\n    _rec('musl')\n"
    )
    (scenarios / "test_alpine.py").write_text(
        record
        + "def test_ruby_http_fibers_and_native_gem():\n    _rec('ruby')\n"
        + "def test_python3_asyncio_sqlite_and_c_ext():\n    _rec('python')\n"
        + "def test_gcc_gpp_compile_cpp_and_shared_lib():\n    _rec('gcc')\n"
    )

    def run_xdist(name: str, *extra_args: str) -> list[list[str]]:
        log_dir = tmp_path / name
        log_dir.mkdir()
        run = pytest_in(
            tmp_path,
            "tests/scenarios",
            "-n",
            "3",
            *extra_args,
            "-q",
            env={"LOG_DIR": str(log_dir)},
        )
        assert run.returncode == 0, run.stdout + run.stderr
        logs = sorted(log_dir.glob("gw*.log"))
        assert len(logs) == 3
        return [p.read_text().splitlines() for p in logs]

    # With `--maxschedchunk=1`, each worker gets a 2-item initial batch: one of
    # the top 3 slow scenarios first, followed by a fast filler.
    chunked = run_xdist("with-maxschedchunk", "--maxschedchunk=1")
    first_per_worker = [lines[0] for lines in chunked]
    second_per_worker = [lines[1] for lines in chunked]
    assert set(first_per_worker) == {"ruby", "python", "musl"}, first_per_worker
    assert all(name.startswith("fast_") for name in second_per_worker), second_per_worker

    # Negative control without `--maxschedchunk=1`: initial chunk size is 3, so
    # gw0 receives `[ruby, fast_0, python]` and the top 3 slow scenarios do not
    # start on 3 distinct workers.
    unchunked = run_xdist("without-maxschedchunk")
    assert {lines[0] for lines in unchunked} != {"ruby", "python", "musl"}, unchunked


def test_m10_census_workflow_and_workloads():
    """PR matrix keeps M9 and adds M10; dispatch selects one; all traces survive failure."""
    workflow = (REPO_ROOT / ".github/workflows/syscall-census.yml").read_text()
    assert "milestone: ${{ fromJSON(" in workflow
    assert '\'["m9","m10"]\'' in workflow
    assert "format('[\"{0}\"]', inputs.milestone)" in workflow
    assert "MILESTONE: ${{ matrix.milestone }}" in workflow
    assert "name: syscall-census-${{ matrix.milestone }}" in workflow
    assert "fail-fast: false" in workflow
    assert "build/census-m10" in workflow
    assert '--milestone "M${MILESTONE#m}"' in workflow
    assert '"build/census-$MILESTONE/$MILESTONE-census.toml"' in workflow
    runner = (REPO_ROOT / "tools/syscall-census.sh").read_text()
    branch = runner.split("m10)\n", 1)[1].split(";;", 1)[0]
    assert "WORKLOAD_SCRIPT=/census/m10-workloads.sh" in branch
    assert 'OUT="$ROOT/build/census-m10"' in branch
    assert 'TOML="m10-census.toml"' in branch
    script = (REPO_ROOT / "tools/census/m10-workloads.sh").read_text()
    assert set(re.findall(r"^trace (\S+) ", script, re.MULTILINE)) == {
        "go",
        "rust-cargo",
        "node-npm",
        "cpp20",
    }
    assert "set -eu" in script
    assert 'timeout 300 $STRACE -o "$OUT/$name.strace" "$@"' in script
    assert "strace -f -qq -X raw -s 0 -e signal=none" in script
    assert 'GOPROXY="file://$W/go-proxy"' in script
    assert "GOSUMDB=off GOTOOLCHAIN=local" in script
    assert "export GOFLAGS=-mod=mod" in script
    assert "export GOPRIVATE= GONOPROXY= GONOSUMDB=" in script
    for proxy_file in ("list", "v1.0.0.info", "v1.0.0.mod", "v1.0.0.zip"):
        assert f'proxy / "{proxy_file}"' in script
    assert "example.com/census@v1.0.0/go.mod" in script
    assert "example.com/census@v1.0.0/answer.go" in script
    for command in (
        "go run hello.go",
        "go test ./...",
        "go mod download",
        "rustc hello.rs",
        "node -e",
        "-std=c++20",
        "-pthread",
    ):
        assert command in script
    assert "[source.vendored-sources]" in script
    assert ".cargo-checksum.json" in script and "rust/build.rs" in script
    assert 'census-dep = "=1.0.0"' in script
    for header in ("<thread>", "<filesystem>", "<format>"):
        assert header in script
    assert "std::format" in script
    node = (REPO_ROOT / "tools/census/m10_node.cjs").read_text()
    assert "WebAssembly.instantiate" in node and "node:worker_threads" in node
    assert "if-no-files-found: warn" in workflow
    assert "cargo build --offline" in script and "proc-macro = true" in script
    assert "npm install --offline" in script and "npm test --offline" in script
    assert "--milestone M10" in script
    syntax = subprocess.run(
        ["sh", "-n", str(REPO_ROOT / "tools/census/m10-workloads.sh")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert syntax.returncode == 0, syntax.stderr


@pytest.mark.parametrize("milestone", ["m9", "m10"])
@pytest.mark.parametrize("has_census", [True, False])
def test_census_report_step_uses_matrix_paths_and_propagates_failure(
    tmp_path, milestone, has_census
):
    workflow = (REPO_ROOT / ".github/workflows/syscall-census.yml").read_text()
    step = workflow.split("      - name: Generate census report\n", 1)[1].split(
        "\n      - name:", 1
    )[0]
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    harness = tmp_path / "tools/harness/lumen_harness"
    harness.mkdir(parents=True)
    (harness / "syscalls.py").write_text(
        (REPO_ROOT / "tools/harness/lumen_harness/syscalls.py").read_text()
    )
    kernel = tmp_path / "kernel/src/linux"
    kernel.mkdir(parents=True)
    (kernel / "mod.rs").write_text((REPO_ROOT / "kernel/src/linux/mod.rs").read_text())
    output = tmp_path / f"build/census-{milestone}"
    output.mkdir(parents=True)
    if has_census:
        (output / f"{milestone}-census.toml").write_text(
            '[meta]\nalpine="fixture"\nkernel="fixture"\nworkloads=["fixture"]\n'
            '[syscalls.read]\nnr=0\ncalls=1\nworkloads=["fixture"]\n'
        )
    if milestone == "m9":
        (output / "m9-proc-net.txt").write_text("none\n")
    summary = tmp_path / "summary"
    run = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path,
        env={**os.environ, "MILESTONE": milestone, "GITHUB_STEP_SUMMARY": str(summary)},
        capture_output=True,
        text=True,
        check=False,
    )
    if has_census:
        assert run.returncode == 0, run.stdout + run.stderr
        report = (output / f"{milestone}-report.txt").read_text()
        assert report.startswith(f"{milestone.upper()} census of fixture")
        assert report in summary.read_text()
        assert ("/proc/net/* trace hits" in summary.read_text()) == (milestone == "m9")
    else:
        assert run.returncode != 0
        assert not summary.exists()


def test_runtime_feasibility_workflow_is_offline_and_path_triggered():
    workflow = (REPO_ROOT / ".github/workflows/runtime-feasibility.yml").read_text()
    script = (REPO_ROOT / "tools/runtime-feasibility.sh").read_text()
    census = (REPO_ROOT / "tools/syscall-census.sh").read_text()
    assert "workflow_dispatch:" in workflow
    assert '"tools/runtimes/**"' in workflow
    assert '"tools/alpine-runtimes.*"' in workflow
    assert "make deps deps-runtimes rootfs-runtimes" in workflow
    assert "LUMEN_TEST_RUNTIME_IMAGE=1" in workflow
    assert "actions/upload-artifact@" in workflow
    image = re.search(r"^IMAGE=(.+)$", census, re.MULTILINE)[1]
    assert f"IMAGE={image}" in script
    assert "--network none" in script
    assert "apk add --no-network" in script
    assert "sha256sum -c" in script
    assert "for ram in 2 4" in script
    assert "for workload in go rust node cpp" in script
    assert "rootfs-runtimes" not in (REPO_ROOT / ".github/workflows/ci.yml").read_text()


def test_runtime_workflow_covers_image_inputs_and_failure_reporting():
    workflow = (REPO_ROOT / ".github/workflows/runtime-feasibility.yml").read_text()
    script = (REPO_ROOT / "tools/runtime-feasibility.sh").read_text()
    for path in (
        "Makefile",
        "tools/ext4-image.sh",
        "tools/ext4-signed-hash.sh",
        "tests/harness/test_rootfs_runtimes.py",
        "tests/harness/test_rootfs_dev.py",
        "tools/alpine-lock.py",
        "tools/fetch-alpine-packages.sh",
        "tools/mirror-alpine-packages.sh",
        "tools/alpine-image-lib.sh",
    ):
        assert f'"{path}"' in workflow
    assert "astral-sh/setup-uv@v10.3.2" in workflow
    assert (
        "run: LUMEN_TEST_RUNTIME_IMAGE=1 uv run --frozen pytest "
        "tests/harness/test_rootfs_runtimes.py -q\n"
    ) in workflow
    for text in (
        "|| failed=1",
        'exit "$failed"',
        "--memory-swap",
        "--network none",
        'rm -rf "$OUT"',
        'tee "$OUT/$1-${2}g.log"',
        'stage="setup"',
    ):
        assert text in script
    assert "/apks/*.apk" not in script
    check = ci_step("tools/mirror-alpine-packages.sh check", job_id="host")
    assert "tools/mirror-alpine-packages.sh check tools/alpine-runtimes.lock" in check
    assert "fetch-alpine-packages" not in check


def _load_test_runtimes():
    path = REPO_ROOT / "tests/scenarios/test_runtimes.py"
    spec = importlib.util.spec_from_file_location("_lumen_test_runtimes", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_go_driver_scales_step_watchdogs(monkeypatch):
    mod = _load_test_runtimes()
    monkeypatch.setenv("LUMEN_TIMEOUT_SCALE", "2")
    script = mod._go_driver(full=True)
    assert f"TERM {2 * mod._GO_STEP_TIMEOUT} go test" in script
    assert f"QUIT {2 * mod._GO_STEP_TIMEOUT} ./main" in script


def test_runtime_shard_assignment_and_merged_heavy_gate(tmp_path, monkeypatch):
    """Every `@pytest.mark.heavy` function in `test_runtimes.py` is mapped in
    `_RUNTIME_SHARDS`, runs on exactly one heavy shard (distributed across all
    4 shards for D1-D4), raises KeyError loudly when unmapped, runs unsharded
    locally, and after `merge-junit` yields one verdict in `junit_results`."""
    runtimes_path = REPO_ROOT / "tests/scenarios/test_runtimes.py"
    mod = _load_test_runtimes()

    def _is_heavy_mark(dec: ast.expr) -> bool:
        return (
            isinstance(dec, ast.Attribute)
            and dec.attr == "heavy"
            and isinstance(dec.value, ast.Attribute)
            and dec.value.attr == "mark"
            and isinstance(dec.value.value, ast.Name)
            and dec.value.value.id == "pytest"
        )

    tree = ast.parse(runtimes_path.read_text())
    heavy_funcs = {
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and any(_is_heavy_mark(dec) for dec in node.decorator_list)
    }
    shards = mod._RUNTIME_SHARDS
    expected_shards = {
        "test_go_run_smoke": 1,
        "test_go_build_goroutines_and_http": 1,
        "test_rustc_tiny_smoke": 4,
        "test_rustc_cargo_with_proc_macro": 4,
        "test_node_eval_smoke": 3,
        "test_node_v8_jit_libuv_http_and_npm": 3,
        "test_cpp20_multifile_build": 4,
    }
    assert heavy_funcs, "expected at least one @pytest.mark.heavy test in test_runtimes.py"
    assert heavy_funcs <= set(shards), sorted(heavy_funcs - set(shards))
    assert shards == expected_shards, shards

    # Unmapped test fails loudly with KeyError both unsharded and on every shard.
    monkeypatch.delenv("LUMEN_GVISOR_SHARD", raising=False)
    with pytest.raises(KeyError):
        mod._require_runtime_shard("test_unmapped_runtime_gate")
    for idx in range(1, 5):
        monkeypatch.setenv("LUMEN_GVISOR_SHARD", f"{idx}/4")
        with pytest.raises(KeyError):
            mod._require_runtime_shard("test_unmapped_runtime_gate")

    # Unset LUMEN_GVISOR_SHARD: every runtime gate runs locally without skipping.
    monkeypatch.delenv("LUMEN_GVISOR_SHARD", raising=False)
    for name in shards:
        mod._require_runtime_shard(name)

    # Sharded runs: every runtime gate runs on exactly one shard for total=4 and total=2.
    for total in (4, 2):
        for name in shards:
            ran_on = []
            for idx in range(1, total + 1):
                monkeypatch.setenv("LUMEN_GVISOR_SHARD", f"{idx}/{total}")
                try:
                    mod._require_runtime_shard(name)
                except pytest.skip.Exception:
                    continue
                ran_on.append(idx)
            assert len(ran_on) == 1, (name, total, ran_on)
            if total == 4:
                assert ran_on == [expected_shards[name]]

    # Simulate 4 heavy shards merging JUnit (3 skipped + 1 executed for D4) and
    # verify merge-junit + junit_results + feature_status against runtimes.toml.
    [cpp_feature] = [
        f
        for f in status.load_features()
        if f["area"] == "runtimes"
        and "scenario:test_runtimes::test_cpp20_multifile_build" in f["tests"]
    ]
    assert cpp_feature["tier"] == "heavy"
    owner = shards["test_cpp20_multifile_build"]
    for owner_ok in (True, False):
        shard_xmls = []
        for idx in range(1, 5):
            xml_path = tmp_path / f"scenarios-heavy-{owner_ok}-{idx}.xml"
            if idx == owner:
                body = "" if owner_ok else '<failure message="boom"/>'
            else:
                body = '<skipped type="pytest.skip" message="other shard"/>'
            xml_path.write_text(
                '<testsuite name="pytest">'
                '<properties><property name="commit" value="deadbeef"/></properties>'
                '<testcase classname="tests.scenarios.test_runtimes" '
                f'name="test_cpp20_multifile_build">{body}</testcase>'
                "</testsuite>"
            )
            shard_xmls.append(xml_path)
        merged = tmp_path / f"scenarios-heavy-{owner_ok}.xml"
        assert status.merge_junit(merged, shard_xmls) == 0
        assert status.report_is_current(merged, "deadbeef")
        results = status.junit_results(merged, "scenario")
        assert results == {"scenario:test_runtimes::test_cpp20_multifile_build": owner_ok}
        assert status.feature_status(cpp_feature["tests"], results) == (
            "pass" if owner_ok else "fail"
        )


def _assigned_value(tree, name):
    """Return the single module assignment's value, with or without an annotation."""
    [assignment] = [
        node
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and any(
            isinstance(target, ast.Name) and target.id == name
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
        )
    ]
    return assignment.value


def _autouse_shard_fixture(tree, name):
    [fixture] = [
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name
    ]
    assert any(
        isinstance(dec, ast.Call)
        and ast.unparse(dec.func) == "pytest.fixture"
        and any(
            kw.arg == "autouse" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in dec.keywords
        )
        for dec in fixture.decorator_list
    ), f"{name} must be a pytest.fixture with autouse=True"
    return fixture


def _mm_scale_shard_slot(fixture):
    """Check the environment/skip condition and return its literal owning shard."""
    message = "mm_scale_shard's shape changed; update _mm_scale_shard_slot in test_ci_config.py"
    body = fixture.body[1:] if ast.get_docstring(fixture) is not None else fixture.body
    assert len(body) == 2, message
    [assignment, branch] = body
    expected = ast.parse('raw = os.environ.get("LUMEN_GVISOR_SHARD", "").strip()').body[0]
    assert ast.dump(assignment) == ast.dump(expected), message
    assert isinstance(branch, ast.If) and not branch.orelse, message
    assert isinstance(branch.test, ast.BoolOp) and len(branch.test.values) == 2, message
    comparison = branch.test.values[1]
    assert isinstance(comparison, ast.Compare) and len(comparison.comparators) == 1, message
    slot = ast.literal_eval(comparison.comparators[0])
    expected = ast.parse(f"raw and Shard.parse(raw).index != {slot}", mode="eval").body
    assert ast.dump(branch.test) == ast.dump(expected), message
    assert len(branch.body) == 1, message
    [skip] = branch.body
    assert isinstance(skip, ast.Expr) and isinstance(skip.value, ast.Call), message
    assert ast.unparse(skip.value.func) == "pytest.skip", message
    return slot


def test_reclaim_gate_runs_on_exactly_one_heavy_shard(monkeypatch):
    """Reclaim skips before image setup, runs locally, and runs only on shard 1 in CI."""
    from lumen_harness import require_heavy_shard

    name = "test_page_cache_reclaim_under_memory_pressure"
    tree = ast.parse((REPO_ROOT / "tests/scenarios/test_linux_vm.py").read_text())
    assert ast.literal_eval(_assigned_value(tree, "_RECLAIM_HEAVY_SHARD")) == 1
    [function] = [
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name
    ]
    body = function.body[1:] if ast.get_docstring(function) is not None else function.body
    expected = ast.parse(f'require_heavy_shard("{name}", _RECLAIM_HEAVY_SHARD)').body[0]
    # Exact first-statement shape also excludes calls hidden in its arguments,
    # so no call in the test body (including copy_rootfs) can run before the shard check.
    assert ast.dump(body[0]) == ast.dump(expected)

    monkeypatch.delenv("LUMEN_GVISOR_SHARD", raising=False)
    require_heavy_shard(name, 1)
    for total in (4, 2):
        ran_on = []
        for idx in range(1, total + 1):
            monkeypatch.setenv("LUMEN_GVISOR_SHARD", f"{idx}/{total}")
            try:
                require_heavy_shard(name, 1)
            except pytest.skip.Exception:
                continue
            ran_on.append(idx)
        assert ran_on == [1], (total, ran_on)


def test_heavy_gate_slots_are_pinned():
    """Changing a non-runtime gate's slot requires revisiting the shared budget comment."""
    trees = {
        name: ast.parse((REPO_ROOT / f"tests/scenarios/{name}.py").read_text())
        for name in ("test_linux_vm", "test_gui", "test_agent", "test_mm_scale", "test_wayland")
    }
    [agent_gate] = [
        node
        for node in ast.walk(trees["test_agent"])
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) == "require_heavy_shard"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "agent-heavy"
    ]
    assert len(agent_gate.args) == 2 and not agent_gate.keywords
    apps = [
        node
        for node in ast.walk(trees["test_wayland"])
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) == "require_heavy_shard"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == "Wayland real apps"
    ]
    assert len(apps) == 2
    assert all(
        len(node.args) == 2 and not node.keywords and ast.literal_eval(node.args[1]) == 4
        for node in apps
    )
    slots = {
        "test_page_cache_reclaim_under_memory_pressure": ast.literal_eval(
            _assigned_value(trees["test_linux_vm"], "_RECLAIM_HEAVY_SHARD")
        ),
        "test_terminal_window_runs_linux_shell_over_pty": ast.literal_eval(
            _assigned_value(trees["test_gui"], "_PTY_HEAVY_SHARD")
        ),
        "agent-heavy": ast.literal_eval(agent_gate.args[1]),
        "test_mm_scale": _mm_scale_shard_slot(
            _autouse_shard_fixture(trees["test_mm_scale"], "mm_scale_shard")
        ),
    }
    assert slots == {
        "test_page_cache_reclaim_under_memory_pressure": 1,
        "test_terminal_window_runs_linux_shell_over_pty": 3,
        "agent-heavy": 4,
        "test_mm_scale": 2,
    }, "heavy gate slots changed; revisit the budget comment in lumen_harness/__init__.py"


def test_every_heavy_scenario_is_shard_pinned_or_excepted():
    """Scan heavy function decorators and test_* functions under module-level heavy
    pytestmark in every scenarios/test_*.py; reject heavy pytest.param marks because
    parametrized heavy cases are not scanned. Require body gates, checked autouse
    fixtures, or named exceptions; do not analyze gate reachability.
    """

    def has_heavy_mark(node):
        return any(
            isinstance(child, ast.Attribute)
            and child.attr == "heavy"
            and isinstance(child.value, ast.Attribute)
            and child.value.attr == "mark"
            for child in ast.walk(node)
        )

    allowlist = {
        # Both suites split their binaries internally using LUMEN_GVISOR_SHARD.
        "test_conformance::test_gvisor_socket_suite",
        "test_conformance::test_gvisor_mm_suite",
    }
    heavy = set()
    unpinned = set()
    for path in sorted((REPO_ROOT / "tests/scenarios").glob("test_*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        module_heavy = any(
            isinstance(node, (ast.Assign, ast.AnnAssign))
            and any(
                isinstance(target, ast.Name) and target.id == "pytestmark"
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
            )
            and node.value is not None
            and has_heavy_mark(node.value)
            for node in tree.body
        )
        module_gated = False
        if path.stem == "test_mm_scale":
            fixture = _autouse_shard_fixture(tree, "mm_scale_shard")
            assert _mm_scale_shard_slot(fixture) == 2
            module_gated = True
        elif path.stem == "test_runtimes":
            # Its behaviour is covered by test_runtime_autouse_shard_fixture_wires_skip_and_ci_fail.
            _autouse_shard_fixture(tree, "_runtime_shard_gate")
            module_gated = True
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "pytest.param":
                assert not any(
                    kw.arg == "marks" and has_heavy_mark(kw.value) for kw in node.keywords
                ), (
                    f"{path.name}:{node.lineno}: pytest.param heavy marks are not scanned; use a heavy function decorator"
                )
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not (
                (module_heavy and node.name.startswith("test_"))
                or any(has_heavy_mark(dec) for dec in node.decorator_list)
            ):
                continue
            name = f"{path.stem}::{node.name}"
            heavy.add(name)
            calls = [
                call.func
                for statement in node.body
                for call in ast.walk(statement)
                if isinstance(call, ast.Call)
            ]
            call_names = [
                func.id if isinstance(func, ast.Name) else func.attr
                for func in calls
                if isinstance(func, (ast.Name, ast.Attribute))
            ]
            if (
                not module_gated
                and name not in allowlist
                and not any(
                    "require_heavy_shard" in called or "_require_runtime_shard" in called
                    for called in call_names
                )
            ):
                unpinned.add(name)
    assert not allowlist - heavy, f"stale heavy sharding exceptions: {sorted(allowlist - heavy)}"
    assert not unpinned, f"heavy scenarios without a shard gate: {sorted(unpinned)}"


def test_runtime_rootfs_missing_fails_in_ci_and_skips_locally(tmp_path, monkeypatch):
    """A missing runtime image fails closed on Linux CI and skips locally."""
    mod = _load_test_runtimes()
    missing = tmp_path / "missing-alpine-runtimes.ext4"
    monkeypatch.setattr(mod, "_RUNTIME_IMAGE", missing)

    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(pytest.fail.Exception, match=re.escape(f"{missing} is missing")):
        try:
            mod._require_runtime_rootfs()
        except pytest.skip.Exception as exc:
            raise AssertionError(f"CI skipped instead of failing: {exc}") from exc

    monkeypatch.delenv("CI", raising=False)
    with pytest.raises(pytest.skip.Exception, match=re.escape(f"no {missing}")):
        mod._require_runtime_rootfs()

    present = tmp_path / "alpine-runtimes.ext4"
    present.write_bytes(b"img")
    monkeypatch.setattr(mod, "_RUNTIME_IMAGE", present)
    assert mod._require_runtime_rootfs() == present


@pytest.mark.parametrize("shard", [None, "1/4", "2/4", "3/4", "4/4"])
@pytest.mark.parametrize("ci", [False, True])
def test_agent_shard_and_missing_image_fail_closed_in_ci(tmp_path, monkeypatch, shard, ci):
    """The owning shard requires its image before fixture setup; other shards skip."""
    import lumen_harness
    from lumen_harness import netfix

    spec = importlib.util.spec_from_file_location(
        "_lumen_test_agent", REPO_ROOT / "tests/scenarios/test_agent.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(lumen_harness, "BUILD_DIR", tmp_path)
    monkeypatch.setattr(sys, "platform", "linux")
    if ci:
        monkeypatch.setenv("CI", "true")
    else:
        monkeypatch.delenv("CI", raising=False)
    if shard is None:
        monkeypatch.delenv("LUMEN_GVISOR_SHARD", raising=False)
    else:
        monkeypatch.setenv("LUMEN_GVISOR_SHARD", shard)

    def unexpected_fixture(**_):
        raise AssertionError("agent fixture setup reached without an image")

    monkeypatch.setattr(netfix, "NetFixture", unexpected_fixture)
    owner = shard in (None, "4/4")
    expected = pytest.fail.Exception if owner and ci else pytest.skip.Exception
    message = (
        "alpine-agent.ext4 is missing: run `make deps-agent rootfs-agent` first"
        if owner and ci
        else "no build/alpine-agent.ext4"
        if owner
        else "agent-heavy runs on heavy shard 4/4"
    )
    with pytest.raises(expected, match=re.escape(message)):
        mod.test_userspace_agent_undo_and_capability_denial(None, tmp_path)


def test_runtime_autouse_shard_fixture_wires_skip_and_ci_fail(tmp_path):
    """Subprocess pytest confirms the autouse shard fixture runs before boot:
    selecting only `test_cpp20_multifile_build` so new runtime tests do not
    change the counts, shard 1/4 skips on shard mismatch and shard 4/4 reaches
    the missing-image check (skipping locally, failing on Linux CI) without
    booting QEMU."""
    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTEST_ADDOPTS", "CI", "LUMEN_GVISOR_SHARD")
    }
    base_env["PYTHONPATH"] = str(REPO_ROOT / "tools/harness")

    def run_runtimes(shard: str, *, ci_linux: bool = False) -> subprocess.CompletedProcess[str]:
        env = {**base_env, "LUMEN_GVISOR_SHARD": shard}
        if ci_linux:
            env["CI"] = "true"
        platform_patch = "sys.platform = 'linux'; " if ci_linux else ""
        code = (
            "import sys; from pathlib import Path; import pytest, lumen_harness; "
            f"{platform_patch}"
            "lumen_harness.BUILD_DIR = Path(sys.argv[1]); "
            "sys.exit(pytest.main("
            "['tests/scenarios/test_runtimes.py', '-k', 'test_cpp20_multifile_build', "
            "'-m', 'heavy', '-rs', '-p', 'no:xdist']))"
        )
        return subprocess.run(
            [sys.executable, "-c", code, str(tmp_path)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    other = run_runtimes("1/4")
    assert other.returncode == 0, other.stdout + other.stderr
    assert "1 skipped" in other.stdout and "runs on heavy shard 4/4" in other.stdout, other.stdout

    owner_local = run_runtimes("4/4")
    assert owner_local.returncode == 0, owner_local.stdout + owner_local.stderr
    assert (
        "1 skipped" in owner_local.stdout and "no build/alpine-runtimes.ext4" in owner_local.stdout
    ), owner_local.stdout

    owner_ci = run_runtimes("4/4", ci_linux=True)
    assert owner_ci.returncode == 1, owner_ci.stdout + owner_ci.stderr
    assert (
        "1 failed" in owner_ci.stdout and "build/alpine-runtimes.ext4 is missing" in owner_ci.stdout
    ), owner_ci.stdout


@pytest.mark.parametrize("layout", ["table-last", "go"])
@pytest.mark.parametrize(
    "damage", [None, "truncated", "zero-tail", "missing-table", "bad-shoff", "null-only"]
)
@pytest.mark.parametrize("elf_type", [1, 2, 3])
def test_runtime_elf_requires_persisted_section_table(
    tmp_path, monkeypatch, damage, elf_type, layout
):
    """A valid ELF header alone must not let an incompletely persisted file pass."""
    mod = _load_test_runtimes()
    data = bytearray(256)
    shoff, payload = (128, 64) if layout == "table-last" else (64, 192)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HH", data, 16, elf_type, 62)
    struct.pack_into("<Q", data, 0x28, shoff)
    struct.pack_into("<HH", data, 0x3A, 64, 2)
    struct.pack_into("<I", data, shoff + 64 + 4, 1)  # SHT_PROGBITS
    struct.pack_into("<QQ", data, shoff + 64 + 24, payload, 64)
    data[payload : payload + 64] = b"x" * 64
    if damage == "truncated":
        del data[224:]
    elif damage == "zero-tail":
        data[224:] = bytes(32)
        if layout == "go":
            data[payload:] = bytes(64)
        else:
            data[shoff + 64 :] = bytes(64)
    elif damage == "missing-table":
        struct.pack_into("<Q", data, 0x28, 0)
        struct.pack_into("<HH", data, 0x3A, 0, 0)
    elif damage == "bad-shoff":
        struct.pack_into("<Q", data, 0x28, 0)
    elif damage == "null-only":
        struct.pack_into("<H", data, 0x3C, 1)
    monkeypatch.setattr(mod, "dump_regular", lambda *_: bytes(data))

    def check():
        mod._assert_x86_64_elf(tmp_path / "disk", "/app", tmp_path / "app", elf_types={elf_type})

    if damage is None:
        check()
    else:
        message = {
            "bad-shoff": "Invalid section header table",
            "null-only": "ELF needs non-null sections",
        }.get(damage)
        with pytest.raises(AssertionError, match=message) as exc:
            check()
        for field in ("/app", "e_shoff=", "e_shentsize=", "e_shnum=", "len(data)="):
            assert field in str(exc.value)


@pytest.mark.parametrize("broken", [None, "interrupt", "prompt", "sync", "close", "dump"])
def test_runtime_failure_flushes_before_close_and_reports_missing_logs(
    tmp_path, monkeypatch, caplog, broken
):
    """Even a failed interruption/sync must allow closing and artifact recovery."""
    mod = _load_test_runtimes()
    events = []

    def interrupt(data):
        events.append(("interrupt", data))
        if broken == "interrupt":
            raise RuntimeError("interrupt failed")

    def expect(prompt, timeout):
        events.append(("prompt", prompt, timeout))
        if broken == "prompt":
            raise mod.ExpectTimeout("prompt missing")

    def close():
        events.append("close")
        if broken == "close":
            raise RuntimeError("close failed")

    machine = SimpleNamespace(
        expect=expect,
        proc=SimpleNamespace(poll=lambda: None),
        send=interrupt,
        close=close,
    )

    def sync(m, cmd, timeout, *, keep_logs):
        assert keep_logs
        assert m is machine
        events.append((cmd, timeout))
        if broken == "sync":
            raise RuntimeError("sync failed")
        return "kernel noise\nsync: ok\nmore noise\n"

    def dump(*_):
        events.append("dump")
        if broken == "dump":
            raise OSError("dump failed")
        return False

    monkeypatch.setattr(mod, "run", sync)
    monkeypatch.setattr(mod, "_try_dump_artifact", dump)
    mod._preserve_runtime_logs(
        machine,
        tmp_path / "disk",
        {"/build.log": tmp_path / "build.log", "/run.log": tmp_path / "run.log"},
        failed=True,
    )
    expected = [("interrupt", "\x03")]
    if broken != "interrupt":
        expected.append(("prompt", mod.PROMPT, 30))
    expected.extend([("sync", mod._RUNTIME_RECOVERY_SYNC_TIMEOUT), "close", "dump", "dump"])
    assert events == expected
    assert "Could not dump runtime artifact /build.log" in caplog.text
    if broken in ("interrupt", "sync", "close"):
        assert f"Could not {broken} runtime guest" in caplog.text
    if broken != "sync":
        assert "Could not sync runtime guest" not in caplog.text


@pytest.mark.parametrize("failed", [False, True])
def test_runtime_guest_wires_failure_log_recovery(tmp_path, monkeypatch, failed):
    """The context body controls recovery; failures retain their original exception."""
    mod = _load_test_runtimes()
    events = []
    disk = tmp_path / "disk"
    disk.touch()

    class Machine:
        proc = SimpleNamespace(poll=lambda: None)
        output = "INFO  smp: 2 CPUs online\n"

        def expect(self, prompt, timeout):
            events.append(("expect", prompt, timeout))

        def send(self, data):
            events.append(("send", data))

        def close(self):
            events.append("close")

    machine = Machine()

    def boot(*args, **kwargs):
        return machine

    monkeypatch.setattr(mod, "Machine", Machine)
    monkeypatch.setattr(mod, "_require_runtime_rootfs", lambda: tmp_path / "source")
    monkeypatch.setattr(mod, "copy_dev_rootfs", lambda *a, **kw: disk)
    monkeypatch.setattr(mod, "stage_guest_files", lambda *a: None)
    monkeypatch.setattr(mod, "boot_with_virtio_rng", lambda boot, *a, **kw: boot(*a, **kw))
    preserve = mod._preserve_runtime_logs

    def record_preserve(*args, **kwargs):
        events.append(("failed", kwargs["failed"]))
        preserve(*args, **kwargs)

    def sync(m, cmd, timeout, *, keep_logs):
        events.append((cmd, timeout, keep_logs))
        return "sync: ok\n"

    monkeypatch.setattr(mod, "_preserve_runtime_logs", record_preserve)
    monkeypatch.setattr(mod, "run", sync)
    monkeypatch.setattr(mod, "_try_dump_artifact", lambda *a: True)
    error = RuntimeError("body failed")

    def body():
        with mod._runtime_guest(boot, tmp_path, {}, logs={"/log": tmp_path / "log"}):
            if failed:
                raise error

    if failed:
        with pytest.raises(RuntimeError) as exc:
            body()
        assert exc.value is error
    else:
        body()
    assert ("failed", failed) in events
    assert (("send", "\x03") in events) == failed
    assert (("sync", mod._RUNTIME_RECOVERY_SYNC_TIMEOUT, True) in events) == failed
    assert not disk.exists()


def _scenario_collection(shard=None, *, mark="not heavy", extra=()):
    env = {
        k: v for k, v in os.environ.items() if k not in ("PYTEST_ADDOPTS", "LUMEN_SCENARIO_SHARD")
    }
    if shard is not None:
        env["LUMEN_SCENARIO_SHARD"] = shard
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/scenarios",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "-m",
            mark,
            *extra,
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    return [line for line in run.stdout.splitlines() if line.startswith("tests/scenarios/")]


def test_scenario_shards_partition_every_pr_scenario_exactly_once():
    whole = set(_scenario_collection())
    assert whole
    for total in (2, 3):
        shards = [set(_scenario_collection(f"{i}/{total}")) for i in range(1, total + 1)]
        assert all(shards)
        assert set.union(*shards) == whole
        assert sum(map(len, shards)) == len(whole), "a scenario appears in multiple shards"
    heavy = _scenario_collection(mark="heavy")
    assert heavy
    for shard in ("1/2", "2/2", "1/3", "2/3", "3/3"):
        assert _scenario_collection(shard, mark="heavy") == heavy


def test_scenario_shard_is_a_pure_function_of_the_nodeid():
    from lumen_harness.gvisor import Shard
    from lumen_harness.scenario_shards import belongs_to_shard

    known = "tests/scenarios/test_ktest.py::test_in_kernel_tests_pass"
    assert zlib.crc32(known.encode("utf-8")) == 3707370224
    assert [belongs_to_shard(known, Shard(i, 3)) for i in (1, 2, 3)] == [False, False, True]
    whole = _scenario_collection()
    for total in (2, 3):
        for index in range(1, total + 1):
            shard = Shard(index, total)
            expected = {n for n in whole if zlib.crc32(n.encode("utf-8")) % total == index - 1}
            for items in (whole, whole[::-1], whole[::3], [known]):
                assert {n for n in items if belongs_to_shard(n, shard)} == expected.intersection(
                    items
                )
            collected = _scenario_collection(str(shard))
            assert set(collected) == expected
            # Filtering precedes slow-first ordering, including its filler choices.
            mod = _load_root_conftest()
            assert collected == mod.order_slow_first([n for n in whole if n in expected], key=str)
            subset = _scenario_collection(str(shard), extra=("-k", "ktest or boot"))
            assert set(subset) == expected.intersection(
                _scenario_collection(extra=("-k", "ktest or boot"))
            )


def _shard_project(tmp_path):
    tests = tmp_path / "tests"
    (tests / "scenarios").mkdir(parents=True)
    (tests / "harness").mkdir()
    (tests / "conftest.py").write_text((REPO_ROOT / "tests/conftest.py").read_text())
    (tmp_path / "pytest.ini").write_text(
        f"[pytest]\npythonpath = {REPO_ROOT / 'tools/harness'}\nmarkers = heavy: heavy scenario\n"
    )
    return tests


def test_scenario_shard_rejects_malformed_values(tmp_path, monkeypatch):
    monkeypatch.delenv("LUMEN_SCENARIO_SHARD", raising=False)
    tests = _shard_project(tmp_path)
    (tests / "scenarios/test_s.py").write_text(
        "from pathlib import Path\ndef test_runs():\n    Path('ran').touch()\n"
    )
    for invalid in ("0/2", "3/2", "a/b", "1/0", "1", "1/2/3", "-1/2"):
        run = pytest_in(tmp_path, "tests", "-q", env={"LUMEN_SCENARIO_SHARD": invalid})
        assert run.returncode == pytest.ExitCode.USAGE_ERROR, run.stdout + run.stderr
        assert "LUMEN_SCENARIO_SHARD" in run.stderr
        assert not (tmp_path / "ran").exists()
    scenario = tests / "scenarios/test_s.py"
    scenario.write_text(
        scenario.read_text() + "\n".join(f"def test_more_{i}():\n    pass\n" for i in range(8))
    )
    for env in ({}, {"LUMEN_SCENARIO_SHARD": ""}):
        run = pytest_in(tmp_path, "tests/scenarios", "-q", env=env)
        assert "9 passed" in run.stdout, run.stdout + run.stderr
    assert _scenario_collection("") == _scenario_collection()
    # Harness tests are never filtered, even when their hashes belong elsewhere.
    (tests / "harness/test_h.py").write_text(
        "\n".join(f"def test_host_{i}():\n    pass\n" for i in range(8))
    )
    for shard in ("1/2", "2/2"):
        run = pytest_in(tmp_path, "tests/harness", "-q", env={"LUMEN_SCENARIO_SHARD": shard})
        assert "8 passed" in run.stdout, run.stdout + run.stderr


def _offline_uv(tmp_path):
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    uv = stub_dir / "uv"
    uv.write_text(
        "#!/bin/sh\nset -eu\n"
        '[ "$1" = run ] && [ "$2" = --frozen ]\nshift 2\n'
        'if [ "$1" = python ]; then shift; '
        f'exec {shlex.quote(sys.executable)} "$@"; fi\n'
        f'exec {shlex.quote(sys.executable)} -m "$@"\n'
    )
    uv.chmod(0o755)
    return {**os.environ, "PATH": f"{stub_dir}:{os.environ['PATH']}", "PYTEST_ADDOPTS": ""}


def test_tcg_rerun_stays_inside_its_shard(tmp_path):
    from lumen_harness.gvisor import Shard
    from lumen_harness.scenario_shards import belongs_to_shard

    tests = _shard_project(tmp_path)
    (tests / "scenarios/test_s.py").write_text(
        "\n".join(f"def test_fail_{i}():\n    assert False\n" for i in range(8))
        + "\ndef test_pass():\n    pass\n"
    )
    first = pytest_in(
        tmp_path, "tests/scenarios", "-q", "-n", "2", env={"LUMEN_SCENARIO_SHARD": ""}
    )
    assert "8 failed, 1 passed" in first.stdout, first.stdout + first.stderr
    expected = {
        f"test_fail_{i}"
        for i in range(8)
        if belongs_to_shard(f"tests/scenarios/test_s.py::test_fail_{i}", Shard(1, 2))
    }
    assert 0 < len(expected) < 8
    step = ci_step("Re-run failed scenarios under TCG", "ci")
    script = textwrap.dedent(step.split("run: |\n")[1]).replace("${{ matrix.shard }}", "1")
    env = _offline_uv(tmp_path)
    env["LUMEN_SCENARIO_SHARD"] = "1/2"
    run = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    report = ET.parse(tmp_path / "build/test-artifacts-tcg/scenarios-1.xml")
    cases = list(report.iter("testcase"))
    assert {case.get("name") for case in cases} == expected
    assert all(case.find("failure") is not None for case in cases)
    assert f"{8 - len(expected)} deselected" in run.stdout, run.stdout
    # The same workers also agree on selection with sharding enabled.
    xdist = pytest_in(
        tmp_path,
        "tests/scenarios",
        "--last-failed",
        "--lfnf=none",
        "-n",
        "2",
        "-q",
        env={"LUMEN_SCENARIO_SHARD": "1/2"},
    )
    assert f"{len(expected)} failed" in xdist.stdout, xdist.stdout + xdist.stderr


def test_ci_scenarios_run_as_two_shards_with_one_cache_saver():
    ci = ci_jobs()["ci"]
    assert "    strategy:\n      fail-fast: false\n      matrix:\n        shard: [1, 2]\n" in ci
    assert "name: build, audit, test (${{ matrix.shard }}/2)" in ci
    for needle in ("run: make test-scenarios", "Re-run failed scenarios under TCG"):
        assert "env:\n          LUMEN_SCENARIO_SHARD: ${{ matrix.shard }}/2" in ci_step(
            needle, "ci"
        )
    scenarios = ci_step("run: make test-scenarios", "ci")
    assert "SCENARIO_JUNIT: build/test-results/scenarios-${{ matrix.shard }}.xml" in scenarios
    assert "--junitxml=build/test-results/scenarios.xml" in scenario_command()
    assert "--junitxml=build/test-results/scenarios-2.xml" in scenario_command(
        "SCENARIO_JUNIT=build/test-results/scenarios-2.xml"
    )
    make = (
        (REPO_ROOT / "Makefile")
        .read_text()
        .split("test-scenarios: iso rootfs", 1)[1]
        .split("\naudit:")[0]
    )
    assert "rm -f $(SCENARIO_JUNIT) $(RESULTS)/ktest.tap" in make
    upload = ci_step("Upload scenario results for feature gate", "ci")
    assert "name: ci-${{ matrix.shard }}-test-results" in upload
    assert _upload_paths(upload) == [
        "build/test-results/scenarios-${{ matrix.shard }}.xml",
        "build/test-results/ktest.tap",
        "build/test-results/rng-retries",
    ]
    pattern = re.search(r"pattern: '([^']+)'", ci_step("actions/download-artifact@", "status"))[1]
    for shard in (1, 2):
        assert fnmatch.fnmatch(f"ci-{shard}-test-results", pattern)
    assert "name: test-artifacts-${{ matrix.shard }}" in ci_step(
        "Upload test artifacts on failure", "ci"
    )
    rerun = ci_step("Re-run failed scenarios under TCG", "ci")
    assert "--junitxml=build/test-artifacts-tcg/scenarios-${{ matrix.shard }}.xml" in rerun
    assert (
        "grep -q 'errors=\"[1-9]' build/test-artifacts-tcg/scenarios-${{ matrix.shard }}.xml"
        in rerun
    )
    rust = ci_step("Swatinem/rust-cache@", "ci")
    assert "shared-key: ci" in rust
    assert "save-if: ${{ matrix.shard == 1 }}" in rust
    # v10.3.2 defaults enable-cache to auto and restore-cache to true. Restrict
    # only saving: both shards must retain the action's normal restore behavior.
    uv_cache = ci_step("astral-sh/setup-uv@", "ci")
    assert "uses: astral-sh/setup-uv@v10.3.2" in uv_cache
    assert "save-cache: ${{ matrix.shard == 1 }}" in uv_cache
    assert not re.search(r"^\s*(?:enable-cache|restore-cache):", uv_cache, re.MULTILINE)
    assert not re.search(r"^\s*if:", uv_cache, re.MULTILINE)
    assert "uses: actions/cache@" not in ci
    saves = [s for s in ci_job_steps("ci") if "uses: actions/cache/save@" in s]
    assert len(saves) == 4
    for save, cache_id, fetch_id in zip(
        saves,
        ("deps-cache", "libc-test-cache", "apk-cache", "lkl-cache"),
        (None, "libc-test-fetch", "apk-fetch", "lkl-fetch"),
        strict=True,
    ):
        assert "if: matrix.shard == 1 && " in save
        assert f"steps.{cache_id}.outputs.cache-hit != 'true'" in save
        assert f"key: ${{{{ steps.{cache_id}.outputs.cache-primary-key }}}}" in save
        restore = ci_step(f"id: {cache_id}\n", "ci")
        assert "uses: actions/cache/restore@" in restore
        assert _upload_paths(save) == _upload_paths(restore)
        if cache_id == "lkl-cache":
            assert _upload_paths(restore) == ["build/lkl"]
        if cache_id == "apk-cache":
            assert _upload_paths(restore) == [
                "build/deps/alpine-packages",
                "build/deps/alpine-gui",
            ]
        if fetch_id:
            assert f"steps.{fetch_id}.outcome == 'success'" in save
        else:
            steps = ci_job_steps("ci")
            [fetch] = [step for step in steps if step.strip() == "- run: make deps"]
            assert steps.index(restore) < steps.index(fetch) < steps.index(save)


def test_feature_gate_merges_both_scenario_shards_and_fails_on_a_missing_one(tmp_path):
    import shutil

    merge = ci_step("name: Merge scenario shard JUnit reports", "status")
    assert "id: merge" in merge and "if: ${{ !cancelled() }}" in merge
    assert "shell: bash" in merge  # Actions invokes bash with -e and -o pipefail.
    assert "python -m lumen_harness merge-junit" in merge
    for name in ("scenarios.xml", "scenarios-1.xml", "scenarios-2.xml"):
        assert f"build/test-results/{name}" in merge
    checker = merge.split("python -m lumen_harness.scenario_shards", 1)[1]
    assert shlex.split(checker.replace("\\\n", ""), comments=True) == [
        "build/test-results/scenarios-1.xml",
        "build/test-results/scenarios-2.xml",
    ]
    assert merge.index("merge-junit") < merge.index("lumen_harness.scenario_shards")
    gate = ci_step("run: make status-check", "status")
    assert "if: ${{ !cancelled() && steps.merge.outcome != 'skipped' }}" in gate
    steps = ci_job_steps("status")
    assert (
        steps.index(ci_step("actions/download-artifact@", "status"))
        < steps.index(merge)
        < steps.index(gate)
    )
    upload = ci_step("Upload merged PR scenarios for status refresh", "status")
    assert steps.index(merge) < steps.index(upload) < steps.index(gate)
    assert (
        "if: ${{ !cancelled() && steps.merge.outcome == 'success' && needs.ci.result == 'success' }}"
        in upload
    )
    assert "uses: actions/upload-artifact@v7" in upload
    assert "path: build/test-results/scenarios.xml" in upload
    assert "overwrite: true" in upload
    assert "if-no-files-found: error" in upload
    name = re.search(r"^          name: (.+)$", upload, re.MULTILINE)[1]
    assert name == "pr-scenario-results"
    pattern = re.search(r"pattern: '([^']+)'", ci_step("actions/download-artifact@", "status"))[1]
    assert not fnmatch.fnmatch(name, pattern), "merged evidence must never feed back into the gate"
    failure = ci_step("Fail if the scenario shards did not succeed", "status")
    assert "if: ${{ !cancelled() && needs.ci.result != 'success' }}" in failure
    assert steps.index(gate) < steps.index(failure)
    failed = subprocess.run(
        ["bash", "-e", "-c", textwrap.dedent(failure.split("run: |\n")[1])],
        capture_output=True,
        text=True,
        check=False,
    )
    assert failed.returncode == 1 and "::error::" in failed.stdout

    # Relocate the real harness and status recipe: CLI commands resolve only tmp evidence.
    shutil.copytree(
        REPO_ROOT / "tools/harness",
        tmp_path / "tools/harness",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    makefile = (REPO_ROOT / "Makefile").read_text()
    harness = re.search(r"^HARNESS +:= .+$", makefile, re.MULTILINE)[0]
    recipe = makefile.split("status-check: ", 1)[1].split("\n\n", 1)[0]
    (tmp_path / "Makefile").write_text(harness + "\nstatus-check: " + recipe + "\n")
    features = tmp_path / "tests/features"
    features.mkdir(parents=True)
    (features / "probe.toml").write_text(
        '[[feature]]\nname = "shards"\nmilestone = "M10"\n'
        'tests = ["scenario:test_s::test_one", "scenario:test_s::test_two", "ktest:kernel_probe"]\n'
    )
    env = _offline_uv(tmp_path)
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "summary.md")
    results = tmp_path / "build/test-results"
    results.mkdir(parents=True)
    script = textwrap.dedent(merge.split("run: |\n")[1])
    for tap_owner in (1, 2):
        for damage in (
            None,
            "missing-1",
            "missing-2",
            "duplicate",
            "neither",
            "failed",
            "corrupt",
            "call-and-teardown",
        ):
            for path in results.iterdir():
                path.unlink()
            # Model merge-multiple download: either artifact supplies the same TAP path.
            uploads = tmp_path / f"ci-{tap_owner}-test-results"
            uploads.mkdir(exist_ok=True)
            (uploads / "ktest.tap").write_text("TAP version 13\n1..1\nok 1 - kernel_probe\n")
            shutil.copyfile(uploads / "ktest.tap", results / "ktest.tap")
            for index, name in ((1, "test_one"), (2, "test_two")):
                if damage == f"missing-{index}":
                    continue
                cases = (
                    f'<testcase classname="tests.scenarios.test_s" name="{name}">'
                    + (
                        "<failure/>"
                        if damage in ("failed", "call-and-teardown") and index == 2
                        else ""
                    )
                    + "</testcase>"
                )
                if damage == "duplicate" and index == 2:
                    cases += '<testcase classname="tests.scenarios.test_s" name="test_one"/>'
                if damage == "call-and-teardown" and index == 2:
                    cases += (
                        '<testcase classname="tests.scenarios.test_s" name="test_two">'
                        "<error/></testcase>"
                    )
                # Even complete evidence in the surviving artifact cannot excuse
                # a missing shard file (for example, an older attempt's upload).
                if damage in ("missing-1", "missing-2"):
                    other = "test_one" if index == 2 else "test_two"
                    cases += f'<testcase classname="tests.scenarios.test_s" name="{other}"/>'
                if damage == "neither" and index == 2:
                    cases = ""
                (results / f"scenarios-{index}.xml").write_text(
                    "broken"
                    if damage == "corrupt" and index == 2
                    else f"<testsuite>{cases}</testsuite>"
                )
            combined = subprocess.run(
                ["bash", "-e", "-c", script],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            checked = subprocess.run(
                ["make", "status-check"],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert (combined.returncode == 0 and checked.returncode == 0) == (damage is None), (
                damage,
                combined.stdout,
                combined.stderr,
                checked.stdout,
                checked.stderr,
            )
            assert "# Lumen status" in (tmp_path / "summary.md").read_text()
            (tmp_path / "summary.md").unlink()
            if damage == "duplicate":
                assert "duplicate testcase tests.scenarios.test_s::test_one" in combined.stderr
                assert "scenarios-1.xml" in combined.stderr
                assert "scenarios-2.xml" in combined.stderr
            if damage == "call-and-teardown":
                assert combined.returncode == 0, combined.stderr
                assert "duplicate" not in combined.stderr
                assert checked.returncode != 0
                assert "scenario:test_s::test_two: failed" in checked.stderr
                repeated = ET.parse(results / "scenarios.xml").findall(
                    ".//testcase[@name='test_two']"
                )
                assert len(repeated) == 2
                assert repeated[0].find("failure") is not None
                assert repeated[1].find("error") is not None
            if damage and damage.startswith("missing"):
                assert combined.returncode != 0
                assert checked.returncode == 0, checked.stdout + checked.stderr
                assert "missing input" in combined.stderr


@pytest.mark.parametrize("damage", ["missing", "malformed", "encoding", "unreadable", "no-input"])
def test_scenario_shard_checker_reports_input_errors(tmp_path, damage):
    path = tmp_path / "shard.xml"
    if damage == "malformed":
        path.write_text("<testsuite>")
    elif damage == "encoding":
        path.write_text('<?xml version="1.0" encoding="unknown-encoding"?><testsuite/>')
    elif damage == "unreadable":
        path.mkdir()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "lumen_harness.scenario_shards",
            *([] if damage == "no-input" else [str(path)]),
        ],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "tools/harness")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert len(result.stderr.splitlines()) == 1, result.stderr
    assert "Traceback" not in result.stderr
    reason = {
        "missing": "missing file",
        "malformed": "invalid XML in",
        "encoding": "invalid XML in",
        "unreadable": "cannot read file",
        "no-input": "expected shard JUnit files",
    }[damage]
    assert result.stderr.startswith(f"scenario-shards: {reason}")
    if damage != "no-input":
        assert str(path) in result.stderr


def test_status_refresh_readme_artifacts_match_workflows():
    """Refresh instructions name existing artifacts with every required status input."""
    readme = (REPO_ROOT / "tests/features/README.md").read_text()
    rows = re.findall(r"^\| `([^`]+\.yml)` \| (.+?) \| (.+?) \|$", readme, re.MULTILINE)
    assert rows, "the refresh artifact table is missing"
    shard_spec = re.search(r"^        shard: \[([^]]+)\]$", ci_jobs()["ci"], re.MULTILINE)[1]
    shards = [str(int(value.strip())) for value in shard_spec.split(",")]
    uploads = {}
    for workflow in {row[0] for row in rows}:
        text = (REPO_ROOT / ".github/workflows" / workflow).read_text()
        for step in re.split(r"\n(?=      - )", text):
            if "uses: actions/upload-artifact@" not in step:
                continue
            name = re.search(r"^          name: (.+)$", step, re.MULTILINE)[1]
            path = re.search(r"^          path: (.+)$", step, re.MULTILINE)[1]
            paths = _upload_paths(step) if path == "|" else [path]
            for shard in shards:
                artifact = name.replace("${{ matrix.shard }}", shard).replace(
                    "${{ github.sha }}", "<sha>"
                )
                uploads[workflow, artifact] = {Path(p).name for p in paths}

    documented = set()
    inputs = set()
    for workflow, names, contents in rows:
        artifacts = re.findall(r"`([^`]+)`", names)
        files = {name.rstrip("/") for name in re.findall(r"`([^`]+)`", contents)}
        assert artifacts and files, (workflow, names, contents)
        for artifact in artifacts:
            key = (workflow, artifact)
            assert key in uploads, f"README names absent artifact {key}"
            assert files <= uploads[key], f"{key} does not supply {files - uploads[key]}"
            documented.add(key)
        inputs |= files
    assert inputs == {*status.PR_RESULT_FILES, "scenarios-heavy.xml", "rng-retries"}
    # TAP can come from either shard, so instructions must include both uploads.
    name = re.search(
        r"^          name: (.+)$",
        ci_step("Upload scenario results for feature gate", "ci"),
        re.MULTILINE,
    )[1]
    assert {
        ("ci.yml", name.replace("${{ matrix.shard }}", shard)) for shard in shards
    } <= documented


def test_ci_mirrors_caches_and_builds_gui_rootfs():
    """ci.yml checks alpine-gui.lock on the durable mirror, caches
    build/deps/alpine-gui with the apk cache key, excludes it from the generic
    build/deps/* cache, and builds `make rootfs-gui` in host and both scenario
    shards."""
    check = ci_step("tools/mirror-alpine-packages.sh check", job_id="host")
    assert "tools/mirror-alpine-packages.sh check tools/alpine-gui.lock" in check

    expected_key = (
        "key: alpine-packages-${{ hashFiles('tools/alpine-packages.lock', "
        "'tools/alpine-gui.lock') }}"
    )
    for job_id, gate_needle in (
        ("host", "run: make test-host"),
        ("ci", "run: make test-scenarios"),
    ):
        steps = ci_job_steps(job_id)
        deps_cache = ci_step("boot and userspace dependencies", job_id=job_id)
        assert "!build/deps/alpine-gui" in _upload_paths(deps_cache)

        apk_restore = ci_step("Restore the Alpine image packages", job_id=job_id)
        assert _upload_paths(apk_restore) == [
            "build/deps/alpine-packages",
            "build/deps/alpine-gui",
        ]
        assert expected_key in apk_restore

        apk_fetch = ci_step("Fetch the Alpine image packages", job_id=job_id)
        assert "run: make deps-dev deps-gui" in apk_fetch

        gui_build = ci_step("run: make rootfs-gui", job_id=job_id)
        gate = ci_step(gate_needle, job_id=job_id)
        assert steps.index(apk_restore) < steps.index(apk_fetch) < steps.index(gui_build)
        assert steps.index(gui_build) < steps.index(gate)

    audit_deps = ci_step("boot and userspace dependencies", job_id="audit")
    assert "!build/deps/alpine-gui" in _upload_paths(audit_deps)


def test_host_job_fetches_gui_apps_before_allowlist_tests():
    # Mutants: omit the host deps/cache/mirror inputs so the PR-tier test skips.
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text()
    host = ci.split("      - name: Host tests (", 1)[0]
    assert "tools/mirror-alpine-packages.sh check tools/alpine-gui-apps.lock" in host
    assert "path: build/deps/alpine-gui-apps" in host
    assert (
        "key: alpine-gui-apps-${{ runner.os }}-${{ hashFiles('tools/alpine-gui-apps.lock', 'tools/fetch-alpine-packages.sh', 'tools/alpine-lock.py') }}"
        in host
    )
    assert re.search(r"^        run: make deps-gui-apps$", host, re.MULTILINE)

    # Mutants: remove any generic deps-cache exclusion, timeout, restore/save or save guard.
    generic = [
        step
        for step in re.split(r"(?=^      - )", ci, flags=re.MULTILINE)
        if "build/deps/*" in step and "uses: actions/cache" in step
    ]
    assert len(generic) == 4
    for step in generic:
        assert "!build/deps/alpine-gui-apps" in _upload_paths(step)
    restore = ci_step("Restore GUI apps packages for host tests", job_id="host")
    fetch = ci_step("Verify GUI apps packages for host tests", job_id="host")
    save = ci_step("Save verified GUI apps packages for host tests", job_id="host")
    assert "uses: actions/cache/restore@v6" in restore
    assert "id: gui-apps-cache" in restore
    assert "id: gui-apps-fetch" in fetch
    assert "LUMEN_APK_MAX_TIME: 300" in fetch
    assert "uses: actions/cache/save@v6" in save
    assert "!cancelled()" in save
    assert "steps.gui-apps-fetch.outcome == 'success'" in save
    assert "steps.gui-apps-cache.outputs.cache-hit != 'true'" in save
    assert "path: build/deps/alpine-gui-apps" in save
    assert "key: ${{ steps.gui-apps-cache.outputs.cache-primary-key }}" in save
    assert host.index(restore) < host.index(fetch) < host.index(save)
