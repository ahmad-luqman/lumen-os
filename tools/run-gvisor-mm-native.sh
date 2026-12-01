#!/usr/bin/env bash
# #582: run on an x86-64 Linux reference runner (as root, with unshare/ip).
# Build first, offline: GVISOR_TEST_SUITE=mm tools/build-gvisor-tests.sh
# Usage: tools/run-gvisor-mm-native.sh [output.txt]
# Keep build/gvisor-mm-tests/{*.json,*.txt,native,logs} as the run artifact.
# A missing/partial reference is an error, never an empty baseline.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
[[ $# -le 1 ]] || { echo "usage: $0 [output.txt]" >&2; exit 2; }
PYTHON=${LUMEN_PYTHON:-python3}
OUT=${1:-tests/conformance/gvisor-mm-native.txt}
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 || $(id -u) != 0 ]]; then
    echo "gvisor-mm-native: requires root on x86-64 Linux with network namespace privileges" >&2
    exit 1
fi
export PYTHONPATH="$ROOT/tools/harness${PYTHONPATH:+:$PYTHONPATH}"
native_status=0
"$PYTHON" -m lumen_harness.gvisor native --root build/gvisor-mm-tests --mode per-case --allow-timeout --baseline tests/conformance/gvisor-mm-native.txt || native_status=$?
[[ $native_status -le 1 ]] || exit "$native_status"
"$PYTHON" -m lumen_harness.gvisor record build/gvisor-mm-tests --output "$OUT" --allow-timeout
# record validates errors, not_run, unmeasured and ERROR outcomes; TIMEOUT is recordable.
echo "gvisor-mm-native: recorded $OUT; review pass/skip/fail/timeout counts before accepting it"
