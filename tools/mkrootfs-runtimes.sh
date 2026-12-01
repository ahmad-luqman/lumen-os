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

if [[ ! -f "$MINIROOTFS/.version" || ! -e "$MINIROOTFS/lib/ld-musl-x86_64.so.1" || ! -x "$MINIROOTFS/bin/busybox" ]]; then
    echo "mkrootfs-runtimes: Alpine minirootfs not found in $MINIROOTFS; run \`make deps\` (or tools/fetch-deps.sh)" >&2
    exit 1
fi

"$ROOT/tools/ext4-image.sh" --check

# LUMEN_PYTHON, if set, runs tools/alpine-lock.py instead of the project's
# uv environment (the harness's tests, on a stub tree with no uv project).
alpine_lock() {
    if [[ -n "${LUMEN_PYTHON:-}" ]]; then
        "$LUMEN_PYTHON" "$ROOT/tools/alpine-lock.py" "$@"
    else
        uv run --frozen --project "$ROOT" python "$ROOT/tools/alpine-lock.py" "$@"
    fi
}

# Check the host prerequisite before allocating a staging tree or image.
alpine_lock openssl >/dev/null

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-runtimes.XXXXXX")
# The stage may hold read-only directories (from a package's modes): make
# them writable before removing it.
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

COPYFILE_DISABLE=1 cp -a "$MINIROOTFS/." "$STAGE/"
rm -f "$STAGE/.version"
rm -rf "${STAGE:?}/dev" "${STAGE:?}/proc" "${STAGE:?}/tmp"
mkdir -p "$STAGE/dev" "$STAGE/proc" "$STAGE/tmp"

alpine_lock stage --lock "$LOCK" --apk-dir "$APK_DIR" --minirootfs "$MINIROOTFS" "$STAGE" \
    | sed 's/^/mkrootfs-runtimes: /'
# After the packages, so none can change them.
chmod 0755 "$STAGE/dev"
chmod 0555 "$STAGE/proc"
chmod 1777 "$STAGE/tmp"

# #453 owns the test CA, signing key and resolver/hosts contents. Keep the
# minirootfs' /etc/hosts and /etc/resolv.conf as supplied until #450 settles
# their values; never copy the build host's resolver or trust configuration.
install -d -m 0755 "$STAGE/etc/ssl" "$STAGE/etc/ssl/certs" \
    "$STAGE/etc/apk" "$STAGE/etc/apk/keys" "$STAGE/usr/local" \
    "$STAGE/usr/local/share" "$STAGE/usr/local/share/ca-certificates"

# Alpine's update-ca-certificates and certhash: absolute ca-cert-*.pem links,
# the bundle, and new-style subject hashes only, with duplicate fingerprints
# skipped. No guest binary runs; host OpenSSL reads explicit staged inputs.
alpine_lock ca-store --lock "$LOCK" "$STAGE"

# Generate and verify all offline sources before they enter the image.
if [[ -n "${LUMEN_PYTHON:-}" ]]; then
    "$LUMEN_PYTHON" "$ROOT/tools/runtime-sources.py" stage "$STAGE/opt/m10"
else
    uv run --frozen --project "$ROOT" python "$ROOT/tools/runtime-sources.py" stage "$STAGE/opt/m10"
fi

# The size: the content, 64 MiB free and a quarter more inodes (at least
# 4096) for what the gates write (tools/alpine-lock.py's image_size).
SIZE_MIB='' INODES='' CONTENT='' INODES_USED=''
SIZES=$(alpine_lock size "$STAGE")
while IFS='=' read -r key value; do
    if [[ ! "$value" =~ ^[0-9]+$ ]]; then
        echo "mkrootfs-runtimes: alpine-lock.py size gave $key=$value" >&2
        exit 1
    fi
    case $key in
    size_mib) SIZE_MIB=$value ;;
    inodes) INODES=$value ;;
    content) CONTENT=$value ;;
    inodes_used) INODES_USED=$value ;;
    esac
done <<< "$SIZES"
if [[ -z "$SIZE_MIB" || -z "$INODES" || -z "$CONTENT" || -z "$INODES_USED" ]]; then
    echo "mkrootfs-runtimes: alpine-lock.py size left out a value: $SIZES" >&2
    exit 1
fi
# Compilers need writable caches and link outputs: 512 MiB total headroom,
# adding to the shared size helper's 64 MiB without changing the dev image.
SIZE_MIB=$((SIZE_MIB + 448))
echo "mkrootfs-runtimes: content $((CONTENT / 1048576)) MiB in $INODES_USED inodes; image ${SIZE_MIB} MiB with $INODES inodes"

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-runtimes "$FIXED_UUID" "${SIZE_MIB}M" "$INODES"
echo "mkrootfs-runtimes: wrote $OUT"
