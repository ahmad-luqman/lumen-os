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
Only `name`, `milestone`, `tests`, and `tier` are valid feature keys; no other
feature tier is valid. A parametrized test's feature pattern ends in `[*]` so every parameter must pass.

```toml
[[feature]]
name = "A long-running runtime suite"
milestone = "M10"
tier = "heavy"
tests = ["scenario:test_runtimes::test_full_suite[*]"]
```

`make test-scenarios` selects `-m "not heavy"` and writes
`build/test-results/scenarios.xml`. `make test-heavy` selects `-m heavy`,
forces one worker and `LUMEN_ACCEL=kvm`, and writes
`build/test-results/scenarios-heavy.xml`. Each preserves the other's XML.
The heavy target requires readable/writable `/dev/kvm`, even with no heavy
tests yet. Pytest exit 5 runs the heavy feature gate: zero selected tests
succeed only while there are no heavy feature rows.
Other pytest failures remain failures. Neither the target nor `heavy.yml`
falls back to TCG or runs a TCG retry. Only the workflow's outer job has a
timeout. Its PR paths cover itself, all features/scenarios, `status.py`,
`Makefile`, and `pyproject.toml`, so tier migrations get a pre-merge check.
Nightly runs cover changes to shared code, and `workflow_dispatch` lets the
lead request a run.

`PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness status
--check --tier pr|heavy|all` selects the feature gate (`pr` is the default).
`make status-check` checks PR features only; the heavy workflow checks heavy
features only. Each feature reads scenario evidence from its own tier's XML,
including with `--tier all`; a passing test in the other XML cannot satisfy
it. PR evidence also includes host tests (`harness.xml` and `cargo.json`),
audit (`audit.json`) and ktests (`ktest.tap`); heavy features cannot name them.
An empty heavy feature list passes. No gate reads the committed status document or carries forward
an older passing row.

Each JUnit report is stamped with the commit at test-session start, including
empty and failed runs and xdist runs. Heavy evidence is used only when every
suite's `commit` property equals `git rev-parse HEAD`. Missing, unstamped,
malformed or other-commit heavy reports show
`not run (no heavy results for this commit)`. A current report with no matching
test shows `not run`; a failed test shows `FAILING`. PR evidence keeps the
existing last-run policy, so regenerate it after changing the checkout.
`--check --tier all` requires both scenario XML files; writing does not.
`--write` defaults to `--tier all`; an explicit PR/heavy-only write is rejected
so it cannot replace STATUS with a partial table.

The lead refreshes `docs/STATUS.md` on main with `make status`
(`status --write --tier all`), after running the available PR tests. It works
without KVM and always writes failing and missing rows too; it does not claim
that unrun heavy features pass. Unset `LUMEN_ARTIFACTS_DIR` for first runs.
On a KVM host, run `make test-heavy` too to include current heavy evidence.
No old STATUS rows are carried forward. Do not commit STATUS in feature PRs.
