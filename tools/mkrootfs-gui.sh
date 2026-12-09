#!/usr/bin/env bash
# Assemble the deterministic Alpine GUI image into build/alpine-gui.ext4 (#695).
#
#   tools/mkrootfs-gui.sh [output.ext4]
#
# The minirootfs (build/deps/alpine-minirootfs/, `make deps`) plus the packages
# in tools/alpine-gui.lock (build/deps/alpine-gui/, `make deps-gui`: filtered
# weston-simple-shm and its library closure), plus build/linux/wl_probe staged
# at /usr/local/bin/wl_probe.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/build/alpine-gui.ext4}
MINIROOTFS="$ROOT/build/deps/alpine-minirootfs"
APK_DIR="$ROOT/build/deps/alpine-gui"
LOCK="$ROOT/tools/alpine-gui.lock"
WL_PROBE="$ROOT/build/linux/wl_probe"

# mkrootfs-dev.sh's UUID with "12" (3132) for "M8" (4d38).
FIXED_UUID=4c756d65-6e2d-3132-8000-000000000001

IMAGE_NAME=mkrootfs-gui
source "$ROOT/tools/alpine-image-lib.sh"
require_minirootfs

"$ROOT/tools/ext4-image.sh" --check

# Check the host prerequisite before allocating a staging tree or image.
lumen_py alpine-lock.py openssl >/dev/null

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-gui.XXXXXX")
# The stage may hold read-only directories (from a package's modes): make
# them writable before removing it.
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

stage_alpine

if [[ -f "$WL_PROBE" ]]; then
    install -d -m 0755 "$STAGE/usr/local/bin"
    cp "$WL_PROBE" "$STAGE/usr/local/bin/wl_probe"
    chmod 0755 "$STAGE/usr/local/bin/wl_probe"
    if [[ -n "${LUMEN_PYTHON:-}" ]]; then
        PYTHONPATH="$ROOT/tools/harness" "$LUMEN_PYTHON" -m lumen_harness.rootfs \
            "$STAGE/usr/local/bin/wl_probe" --rootfs-dir "$STAGE" --no-interp
    else
        PYTHONPATH="$ROOT/tools/harness" uv run --frozen --project "$ROOT" \
            python -m lumen_harness.rootfs "$STAGE/usr/local/bin/wl_probe" --rootfs-dir "$STAGE" --no-interp
    fi
else
    echo "mkrootfs-gui: warning: $WL_PROBE not found; building the image without /usr/local/bin/wl_probe" >&2
fi

read_image_size

echo "mkrootfs-gui: content $((CONTENT / 1048576)) MiB in $INODES_USED inodes; image ${SIZE_MIB} MiB with $INODES inodes"

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-gui "$FIXED_UUID" "${SIZE_MIB}M" "$INODES"
echo "mkrootfs-gui: wrote $OUT"
