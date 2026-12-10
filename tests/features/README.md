# Feature manifest

`docs/STATUS.md` is generated from these files plus the latest test results.
Nothing counts as working unless a test listed here checks it (hard rule 1).

One file per area (`boot.toml`, `crash.toml`, `mm.toml`, ...), so parallel PRs
touch different files. Add the feature in the same PR that adds its tests:

```toml
[[feature]]
name = "Kernel heap with working free"
milestone = "M1"
tests = ["ktest:lumen_kernel::mm::heap::*", "cargo:lumen-heap"]
```

Test IDs:

| Prefix | Source |
|---|---|
| `scenario:<file>::<test>` | `tests/scenarios` (QEMU) |
| `harness:<file>::<test>` | `tests/harness` (host-side harness self-tests) |
| `ktest:<path>` | in-kernel test, by TAP name |
| `audit:flags` | `make audit` |
| `cargo:<crate>` | `cargo test` of a crate in `crates/` |

`*` is the only wildcard; brackets are literal (`test_x[pf]`).

CI (`make status-check`) fails if any listed feature has a failing test, or if
a pattern matches no test that ran (a typo or a deleted test).

## PR and heavy tiers (#486)

Every feature defaults to `tier = "pr"`. Long-running scenarios declare
`tier = "heavy"` in their feature and carry `@pytest.mark.heavy` (registered
in `pyproject.toml`). Heavy features list only `scenario:` patterns.
Only `name`, `milestone`, `tests`, and `tier` are valid feature keys.
`name`, `milestone`, and a non-empty `tests` list are required for every feature.
Only `pr` and `heavy` are feature tiers; `all` is a CLI selection.
A parametrized test's feature pattern ends in `[*]` so every parameter must pass.

```toml
[[feature]]
name = "A long-running runtime suite"
milestone = "M10"
tier = "heavy"
tests = ["scenario:test_runtimes::test_full_suite[*]"]
```

`make test-scenarios` selects `-m "not heavy"` and writes
`build/test-results/scenarios.xml` by default; CI sets `SCENARIO_JUNIT` to
`build/test-results/scenarios-<shard>.xml` and merges both reports in the feature gate.
`make test-heavy` selects `-m heavy`,
forces one worker and `LUMEN_ACCEL=kvm`, and writes
`build/test-results/scenarios-heavy.xml`. Each preserves the other's XML.
The heavy target requires readable/writable `/dev/kvm`, even with no heavy
tests yet. Pytest exit 5 runs the heavy feature gate: zero selected tests
succeed only while there are no heavy feature rows.
Other pytest failures remain failures. Neither the target nor `heavy.yml`
falls back to TCG or runs a TCG retry. Only the workflow's outer job has a
timeout. Its PR paths cover itself, all features/scenarios, `status.py`,
`__main__.py`, `tests/conftest.py`, `Makefile`, `pyproject.toml`, the gVisor
suite inputs, and the M10 runtime image and harness inputs (`tools/runtimes/**`,
`tools/alpine-runtimes.*`, `tools/mkrootfs-runtimes.sh`,
`tools/runtime-sources.py`, `tools/alpine-image-lib.sh`,
`tools/alpine-lock.py`, `tools/fetch-alpine-packages.sh`,
`tools/fetch-deps.sh`, `tools/mirror-alpine-packages.sh`,
`tools/harness/lumen_harness/rootfs.py`, `tools/harness/lumen_harness/shell.py`),
and M11 lane T's PTY terminal files (`kernel/src/termwin.rs`,
`kernel/src/vfs/devpts.rs`, `crates/lumen-term/**`).
After checkout, a cheap first job compares `origin/<base>...HEAD`. It enables the
KVM job only for changed feature `tier` lines, added/removed `mark.heavy`
lines, changes anywhere in the known heavy scenario files `test_conformance.py`
and `test_runtimes.py`, changes to the heavy PTY test or `_PTY_HEAVY_SHARD` in
`test_gui.py` (edits only to the shared helpers above that test do not trigger
a PR heavy run; the nightly run catches them), `kernel/src/termwin.rs`,
`kernel/src/vfs/devpts.rs`, `crates/lumen-term/**`,
heavy.yml, status.py, conftest.py, `__main__.py`, the
gVisor or M10 runtime image/harness inputs, or changes to Makefile's
`test-heavy`, `status`, `status-check`, `deps-runtimes`, `rootfs-runtimes`,
`$(BUILD)/deps/alpine-runtimes/.lock`, or `$(BUILD)/alpine-runtimes.ext4`
targets. Otherwise the workflow
succeeds without installing dependencies, building images or running heavy
scenarios. Dispatch and nightly runs always enable the KVM job; there is no
merge-queue trigger.

M12 W4 (#698) adds `test_wayland.py`'s foot-shell and GTK-window gates on
heavy shard 4. `make deps-gui-apps rootfs-gui-apps` builds their separate
`alpine-gui-apps.ext4`; missing images skip locally and fail on Linux CI.
The workflow's paths and detector include the Wayland bridge/codec, desktop,
probe, apps lock, cache files, image script and GUI harness helpers, plus the
new Make targets. APKs are cached by the lock/fetch/staging inputs; the image
is rebuilt, so changes to committed GTK caches cannot reuse a stale image.
The ci.yml host job also fetches/caches the APKs and checks their mirror so
the install-script and case-collision tests run in the PR tier.
The exact `wl_probe sub` pixel/error scenario stays in the PR tier.

`PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness status
--check --tier pr|heavy|all` selects the feature gate (`pr` is the default).
`make status-check` checks PR features only; the heavy workflow checks heavy
features only. Each feature reads scenario evidence from its own tier's XML,
including with `--tier all`; a passing test in the other XML cannot satisfy
it. PR evidence also includes host tests (`harness.xml` and `cargo.json`),
audit (`audit.json`) and ktests (`ktest.tap`); heavy features cannot name them.
An empty heavy feature list passes. No gate reads the committed status document or carries forward
an older passing row.

Each JUnit report is stamped at test-session start, including empty, failed
and xdist runs. Its `commit` property is HEAD plus `-dirty` if
`git status --porcelain --untracked-files=no` reports tracked changes. Build
outputs are ignored. A JUnit run outside a Git checkout fails closed with
INTERNALERROR rather than producing an unidentified report.

Heavy evidence counts only when every suite's stamp equals a **clean** HEAD;
a dirty report never counts, even on the same dirty tree. Missing, unstamped,
malformed, dirty or other-commit heavy reports show
`not run (no heavy results for this commit)`. On **`--write`**, the same check
applies to `scenarios.xml`: affected PR scenario rows show
`not run (no results for this commit)`. Thus pulling another commit without
rerunning scenarios cannot carry their old passes into STATUS. The PR
**`--check`** gate keeps its existing last-run policy; it runs on a fresh CI
checkout. Host, audit and ktest evidence keep their previous policy.
A current report with no matching test shows `not run`; a failed test shows
`FAILING`.
`--check --tier all` requires both scenario XML files; writing does not.
`--write` defaults to `--tier all`; an explicit PR/heavy-only write is rejected
so it cannot replace STATUS with a partial table.

The lead refreshes `docs/STATUS.md` on main with `make status`
(`status --write --tier all`), after running the available PR tests. It works
without KVM and always writes failing and missing rows too; it does not claim
that unrun heavy features pass. Unset `LUMEN_ARTIFACTS_DIR` for first runs.
On a KVM host, run `make test-heavy` too to include current heavy evidence.
No old STATUS rows are carried forward. Do not commit STATUS in feature PRs.

### Refresh from CI artifacts

Use successful CI and Heavy runs for the same clean checkout's commit. Download
these artifacts into a fresh `build/test-results/`, merging their contents
without per-artifact subdirectories (`<sha>` is that commit's full SHA):

| Workflow | Artifact | Refresh inputs |
|---|---|---|
| `ci.yml` | `host-test-results` | `cargo.json`, `harness.xml` |
| `ci.yml` | `audit-test-results` | `audit.json` |
| `ci.yml` | `pr-scenario-results` | `scenarios.xml` |
| `ci.yml` | `ci-1-test-results`, `ci-2-test-results` | `ktest.tap` (one shard), `rng-retries/` |
| `heavy.yml` | `heavy-results-<sha>` | `scenarios-heavy.xml` |

The merged PR artifact is uploaded only when the scenario matrix, merge and
duplicate check succeed. Then check both tiers and regenerate the table:

```sh
PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness status --check --tier all
make status
```
