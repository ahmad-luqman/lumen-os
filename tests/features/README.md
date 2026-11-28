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
in `pyproject.toml`). No other feature tier is valid. A parametrized test's
feature pattern ends in `[*]` so every parameter must pass.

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
tests yet; on a KVM host, zero selected tests (pytest exit 5) succeeds.
Other pytest failures remain failures. Neither the target nor `heavy.yml`
falls back to TCG or runs a TCG retry. Only the workflow's outer job has a
timeout. Its PR paths cover itself and D4's `test_conformance.py`; add future
heavy scenario files to that list. Nightly runs cover changes to shared code,
and `workflow_dispatch` lets the lead request a run.

`PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness status
--check --tier pr|heavy|all` selects the feature gate (`pr` is the default).
`make status-check` checks PR features only; the heavy workflow checks heavy
features only. Each feature reads scenario evidence from its own tier's XML,
including with `--tier all`; a passing test in the other XML cannot satisfy
it. Host tests, audit and ktest results remain shared. An empty heavy feature
list passes. No gate reads the committed status document or carries forward
an older passing row.

The lead refreshes `docs/STATUS.md` only from fresh results for the same
checkout on main. On a KVM host, unset `LUMEN_ARTIFACTS_DIR`, remove the old
`build/test-results` directory, prepare the suites' dependencies/images, then
run `make test-host audit test-scenarios test-heavy` successfully, followed by
`make status` (`status --write --tier all`). Alternatively, merge fresh PR
and heavy artifacts from the **same commit** into an empty results directory.
Never combine different commits or retain an old XML for a tier that did not
run. Writing requires both scenario XML files (an empty heavy report counts)
and all feature rows passing; freshness is the lead's responsibility, not
inferred from timestamps or the previous document. Do not refresh STATUS in
feature PRs.
