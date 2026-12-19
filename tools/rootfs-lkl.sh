#!/usr/bin/env bash
# Stage the LKL programs and the VFIO probe in an isolated Alpine image.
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
stage_minirootfs
set_mount_modes
lumen_py lkl/lock.py stage "$STAGE/opt/lkl"
test -x "$STAGE/opt/lkl/lkl-net"
# SPIKE(#729-p5) lock.py stages this with the other executables.
test -x "$STAGE/opt/lkl/lkl-wifi"
install -m 0755 build/lkl/vfio-probe "$STAGE/opt/lkl/vfio-probe"
read_image_size
tools/ext4-image.sh "$STAGE" build/alpine-lkl.ext4 "$IMAGE_NAME" \
    4c756d65-6e2d-4c4b-8000-000000000001 "${SIZE_MIB}M" "$INODES"
