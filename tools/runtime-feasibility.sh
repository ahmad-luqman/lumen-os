#!/usr/bin/env bash
# Python in each container measures monotonic wall time, kernel RSS and sampled VmPeak.
# Requires the resolved packages and built image. Only docker pull uses network.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
PYTHON=${LUMEN_PYTHON:-python3}
OUT="$PWD/build/runtime-feasibility"
mkdir -p "$OUT"
# Check pins before apk installation. The workload containers cannot fetch.
"$PYTHON" tools/alpine-lock.py files --lock tools/alpine-runtimes.lock > "$OUT/packages.txt"
while read -r path file sha; do
    echo "$sha  build/deps/alpine-runtimes/$file"
done < "$OUT/packages.txt" > "$OUT/packages.sha256"
sha256sum -c "$OUT/packages.sha256"
SIZE=$("$PYTHON" -c 'from pathlib import Path; print(Path("build/alpine-runtimes.ext4").stat().st_size)')
"$PYTHON" tools/runtime-sources.py check
SOURCES=$(mktemp -d)
trap 'rm -rf "$SOURCES"' EXIT
"$PYTHON" tools/runtime-sources.py stage "$SOURCES/m10"
docker pull --platform linux/amd64 "$IMAGE"
failed=0
for ram in 2 4; do
    for workload in go rust node cpp; do
        docker run --rm --platform linux/amd64 --network none --memory "${ram}g" --memory-swap "${ram}g" \
            -v "$PWD/build/deps/alpine-runtimes:/apks:ro" \
            -v "$SOURCES/m10:/sources:ro" -v "$PWD/tools/runtime-measure.py:/measure.py:ro" \
            -v "$OUT:/out" "$IMAGE" sh -ec '
                apk add --no-network --allow-untrusted /apks/*.apk
                cp -a /sources /work
                python3 /measure.py --output "/out/$1-${2}g.json" --image-size "$3" --ram-gib "$2" sh /work/run.sh "$1"
            ' sh "$workload" "$ram" "$SIZE" || failed=1
    done
done
exit "$failed"
