#!/usr/bin/env bash
# Deterministic runtime closure plus the pinned, read-only agent installation.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OUT=${1:-$ROOT/build/alpine-agent.ext4}
MINIROOTFS="$ROOT/build/deps/alpine-minirootfs"
APK_DIR="$ROOT/build/deps/alpine-runtimes"
LOCK="$ROOT/tools/alpine-runtimes.lock"
IMAGE_NAME=mkrootfs-agent
source "$ROOT/tools/alpine-image-lib.sh"
require_minirootfs
cmp "$ROOT/tools/lumen-agent/sdk.lock" "$ROOT/build/deps/agent/.lock"
"$ROOT/tools/ext4-image.sh" --check
lumen_py alpine-lock.py openssl >/dev/null
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-agent.XXXXXX")
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT
stage_alpine
install -d -m 0755 "$STAGE/opt" "$STAGE/usr/lib/lumen-agent" "$STAGE/srv/agent"
lumen_py runtime-sources.py stage "$STAGE/opt/m10"
install -d -m 0755 "$STAGE/usr/lib/lumen-agent/node_modules/@anthropic-ai/sdk"
python3 "$ROOT/tools/lumen-agent/fetch.py" stage "$STAGE/usr/lib/lumen-agent/node_modules/@anthropic-ai/sdk"
install -m 0444 "$ROOT/tools/lumen-agent/agent.mjs" "$STAGE/usr/lib/lumen-agent/agent.mjs"
chmod -R a-w "$STAGE/usr/lib/lumen-agent"
read_image_size 512
"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-agent 4c756d65-6e2d-3131-8000-000000000001 "${SIZE_MIB}M" "$INODES"
