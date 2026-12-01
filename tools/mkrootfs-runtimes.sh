#!/usr/bin/env bash
# M10 pinned runtime image (#581); no guest code or package scripts execute.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/build/alpine-runtimes.ext4}
MINIROOTFS="$ROOT/build/deps/alpine-minirootfs"
APK_DIR="$ROOT/build/deps/alpine-runtimes"
LOCK="$ROOT/tools/alpine-runtimes.lock"

# mkrootfs-dev.sh's UUID with "10" (3130) for "M8" (4d38).
FIXED_UUID=4c756d65-6e2d-3130-8000-000000000001

IMAGE_NAME=mkrootfs-runtimes
source "$ROOT/tools/alpine-image-lib.sh"
require_minirootfs

"$ROOT/tools/ext4-image.sh" --check

# Check the host prerequisite before allocating a staging tree or image.
lumen_py alpine-lock.py openssl >/dev/null

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-runtimes.XXXXXX")
# The stage may hold read-only directories (from a package's modes): make
# them writable before removing it.
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

stage_alpine

# Generate and verify all offline sources before they enter the image.
install -d -m 0755 "$STAGE/opt"
lumen_py runtime-sources.py stage "$STAGE/opt/m10"

read_image_size 512

echo "mkrootfs-runtimes: content $((CONTENT / 1048576)) MiB in $INODES_USED inodes; image ${SIZE_MIB} MiB with $INODES inodes"

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-runtimes "$FIXED_UUID" "${SIZE_MIB}M" "$INODES"
echo "mkrootfs-runtimes: wrote $OUT"
