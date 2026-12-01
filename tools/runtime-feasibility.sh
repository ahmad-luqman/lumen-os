#!/usr/bin/env bash
# Python in each container measures monotonic wall time, kernel RSS and sampled VmPeak.
# Requires the resolved packages and built image. Only docker pull uses network.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
PYTHON=${LUMEN_PYTHON:-python3}
OUT="$PWD/build/runtime-feasibility"
rm -rf "$OUT"
mkdir -p "$OUT"
# Check pins before apk installation. The workload containers cannot fetch.
"$PYTHON" tools/alpine-lock.py files --lock tools/alpine-runtimes.lock > "$OUT/packages.txt"
while read -r path file sha; do
    echo "$sha  build/deps/alpine-runtimes/$file"
done < "$OUT/packages.txt" > "$OUT/packages.sha256"
sha256sum -c "$OUT/packages.sha256"
# Refuse stale evidence; building the image is an explicit host/CI prerequisite.
SIZE=$("$PYTHON" - <<'PYCODE'
import importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location("sources", "tools/runtime-sources.py")
sources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sources)
image = Path("build/alpine-runtimes.ext4")
inputs = [Path("tools/alpine-runtimes.lock"), Path("tools/runtimes/sources.lock"),
          Path("tools/runtime-sources.py"), Path("tools/alpine-lock.py"),
          Path("tools/alpine-image-lib.sh"), Path("tools/mkrootfs-runtimes.sh"),
          Path("tools/ext4-image.sh"), Path("tools/ext4-signed-hash.sh"),
          Path("build/deps/alpine-minirootfs/.version"),
          Path("build/deps/alpine-runtimes/.lock")]
inputs += [sources.SOURCES / name for name in sources.source_names()]
if not image.is_file() or any(not p.is_file() or p.stat().st_mtime_ns >= image.stat().st_mtime_ns for p in inputs):
    raise SystemExit("runtime image missing or stale: run make rootfs-runtimes first")
print(image.stat().st_size)
PYCODE
)
"$PYTHON" tools/runtime-sources.py check
SOURCES=$(mktemp -d)
trap 'rm -rf "$SOURCES"' EXIT
"$PYTHON" tools/runtime-sources.py stage "$SOURCES/m10"
# Seed the complete matrix before setup; interruption leaves unstarted rows visible.
"$PYTHON" - "$OUT" <<'PYCODE'
import json, sys
from pathlib import Path
for ram in (2, 4):
    for workload in ("go", "rust", "node", "cpp"):
        (Path(sys.argv[1]) / f"{workload}-{ram}g.json").write_text(json.dumps(
            dict(workload=workload, ram_gib=ram, stage="not_run", exit_status=None)) + "\n")
PYCODE
docker pull --platform linux/amd64 "$IMAGE"
# fits_native_budget is evidence only; workload/setup failures still fail the job.
failed=0
run_workload() {
    local status=0
    rm -f "$OUT/$1-${2}g.json"
    docker_run "$@" 2>&1 | tee "$OUT/$1-${2}g.log" || status=$?
    if [[ ! -s "$OUT/$1-${2}g.json" ]]; then
        [[ $status -ne 0 ]] || status=1
        "$PYTHON" -c 'import json,sys; from pathlib import Path; Path(sys.argv[1]).write_text(json.dumps(dict(workload=sys.argv[2], ram_gib=int(sys.argv[3]), stage="setup", exit_status=int(sys.argv[4]))) + "\n")' "$OUT/$1-${2}g.json" "$1" "$2" "$status"
    fi
    return "$status"
}
docker_run() {
    local workload=$1 ram=$2
    docker run --rm --platform linux/amd64 --network none --memory "${ram}g" --memory-swap "${ram}g" \
        -v "$PWD/build/deps/alpine-runtimes:/apks:ro" \
        -v "$SOURCES/m10:/sources:ro" -v "$PWD/tools/runtime-measure.py:/measure.py:ro" \
        -v "$OUT:/out" "$IMAGE" sh -ec '
            apks=$(awk '"'"'{print "/apks/" $2}'"'"' /out/packages.txt)
            apk add --no-network --allow-untrusted $apks
            cp -a /sources /work
            python3 /measure.py --output "/out/$1-${2}g.json" --image-size "$3" --ram-gib "$2" --timeout-seconds "$4" sh /work/run.sh "$1"
        ' sh "$workload" "$ram" "$SIZE" "${LUMEN_RUNTIME_TIMEOUT_SECONDS:-300}"
}
for ram in 2 4; do
    for workload in go rust node cpp; do
        run_workload "$workload" "$ram" || failed=1
    done
done
exit "$failed"
