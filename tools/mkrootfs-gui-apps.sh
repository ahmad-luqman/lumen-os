#!/usr/bin/env bash
# Assemble the deterministic Alpine GUI apps image into build/alpine-gui-apps.ext4 (#698).
#
#   tools/mkrootfs-gui-apps.sh [output.ext4]
# Pinned foot/DejaVu/GTK3 closure and host-copied, verified GTK caches.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/build/alpine-gui-apps.ext4}
MINIROOTFS="$ROOT/build/deps/alpine-minirootfs"
APK_DIR="$ROOT/build/deps/alpine-gui-apps"
LOCK="$ROOT/tools/alpine-gui-apps.lock"
WL_PROBE="$ROOT/build/gui/wl_probe"

# Separate from the lane I GUI image: fixed W4 UUID for reproducible assembly.
FIXED_UUID=4c756d65-6e2d-3132-8000-000000000002

IMAGE_NAME=mkrootfs-gui-apps
source "$ROOT/tools/alpine-image-lib.sh"
require_minirootfs

if [[ ! -f "$WL_PROBE" ]]; then
    echo "mkrootfs-gui-apps: $WL_PROBE not found; build it with \`make rootfs-gui-apps\`" >&2
    exit 1
fi

"$ROOT/tools/ext4-image.sh" --check

# Check the host prerequisite before allocating a staging tree or image.
lumen_py alpine-lock.py openssl >/dev/null

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-gui-apps.XXXXXX")
# The stage may hold read-only directories (from a package's modes): make
# them writable before removing it.
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

# tools/alpine-gui-apps.txt filters ncurses-terminfo to foot's own entries,
# so no two staged paths differ only in case and a macOS stage works.

stage_alpine

install -d -m 0755 "$STAGE/usr/local/bin"
install -m 0755 "$WL_PROBE" "$STAGE/usr/local/bin/wl_probe"
lumen_harness_py "$STAGE/usr/local/bin/wl_probe" --rootfs-dir "$STAGE" --no-interp
lumen_py alpine-lock.py gui-apps-caches --lock "$LOCK" "$STAGE"
lumen_harness_py "$STAGE/usr/bin/foot" --rootfs-dir "$STAGE" --transitive
lumen_harness_py "$STAGE/usr/bin/gtk3-demo" --rootfs-dir "$STAGE" --transitive

read_image_size

echo "mkrootfs-gui-apps: content $((CONTENT / 1048576)) MiB in $INODES_USED inodes; image ${SIZE_MIB} MiB with $INODES inodes"

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-gui-apps "$FIXED_UUID" "${SIZE_MIB}M" "$INODES"
echo "mkrootfs-gui-apps: wrote $OUT"
