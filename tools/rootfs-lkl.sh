#!/usr/bin/env bash
# Stage only the LKL programs in an isolated Alpine image (#732).
set -euo pipefail
umask 022
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
IMAGE_NAME=lumen-lkl
MINIROOTFS=${MINIROOTFS:-$ROOT/build/deps/alpine-minirootfs}
source tools/alpine-image-lib.sh
require_minirootfs
tools/ext4-image.sh --check
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-lkl.XXXXXX")
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT
COPYFILE_DISABLE=1 cp -a "$MINIROOTFS/." "$STAGE/"
rm -f "$STAGE/.version"
rm -rf "${STAGE:?}"/{dev,proc,tmp}
mkdir -p "$STAGE/dev" "$STAGE/proc" "$STAGE/tmp" "$STAGE/opt/lkl"
chmod 0555 "$STAGE/proc"
chmod 1777 "$STAGE/tmp"
lumen_py lkl/lock.py stage "$STAGE/opt/lkl"
read_image_size
tools/ext4-image.sh "$STAGE" build/alpine-lkl.ext4 "$IMAGE_NAME" \
    4c756d65-6e2d-4c4b-8000-000000000001 "${SIZE_MIB}M" "$INODES"
