#!/usr/bin/env bash
# Assemble the deterministic Alpine developer image into build/alpine-dev.ext4 (#344).
#
#   tools/mkrootfs-dev.sh [output.ext4]
#
# The minirootfs (build/deps/alpine-minirootfs/, `make deps`) plus the data of
# every package in tools/alpine-packages.lock (build/deps/alpine-packages/,
# `make deps-dev`: M8's compiler tools and M9's curl, Python and Ruby with
# development headers and setuptools, and their closure), plus build/linux/*
# as tools/mkrootfs.sh copies them. Both milestones share this image (#452).
#
# Deterministic ext4 image assembly (e2fsprogs discovery, mtime/inode
# normalization, #248 mke2fs flags, #308 signed directory hashes, and
# e2fsck -fn) is shared with tools/mkrootfs.sh and tools/mkrootfs-gvisor.sh via
# tools/ext4-image.sh (#530). What differs here: the packages' data, the size
# and inode count worked out from the staged content (tools/alpine-lock.py
# `size`), the label (`lumen-dev`) and the UUID. The build/linux/* copy and its
# ELF-check loop (with the hard-coded binary list) still match tools/mkrootfs.sh,
# so a change to either belongs in both.
#
# Install scripts: none is ever run. tools/alpine-lock.py's `stage` checks
# every .apk's sha256, then extracts only each one's data segment, and refuses
# a package whose control segment carries a script its HANDLED_SCRIPTS table
# doesn't list with how the image reproduces it. `alpine-lock.py ca-store`
# reproduces the CA trigger with host OpenSSL; no guest code runs (#452).
# Its deinstall cleanup and Ruby's pre-2.5 upgrade notice have nothing to
# do in a fresh image. The other script
# the packages set off is the minirootfs' busybox trigger (on /bin, /usr/bin,
# /sbin, /usr/sbin), which runs `busybox --install -s`: links for applets
# with nothing at their path. The minirootfs already has every link, so it
# would add none; a package's file replaces an applet link no package owns,
# as apk does (strings from binutils, xxd), and the trigger leaves a replaced
# link replaced. The staged tree was checked against `apk add` of the same
# files in docker.io/library/alpine:3.21 (by hand, not in CI; see #344's PR).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/build/alpine-dev.ext4}
MINIROOTFS="$ROOT/build/deps/alpine-minirootfs"
APK_DIR="$ROOT/build/deps/alpine-packages"
LOCK="$ROOT/tools/alpine-packages.lock"
LINUX_DIR="$ROOT/build/linux"

# mkrootfs.sh's UUID with "M8" (4d38) for "M7" (4d37).
FIXED_UUID=4c756d65-6e2d-4d38-8000-000000000001

if [[ ! -f "$MINIROOTFS/.version" || ! -e "$MINIROOTFS/lib/ld-musl-x86_64.so.1" || ! -x "$MINIROOTFS/bin/busybox" ]]; then
    echo "mkrootfs-dev: Alpine minirootfs not found in $MINIROOTFS; run \`make deps\` (or tools/fetch-deps.sh)" >&2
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

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-dev.XXXXXX")
# The stage may hold read-only directories (from a package's modes): make
# them writable before removing it.
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

COPYFILE_DISABLE=1 cp -a "$MINIROOTFS/." "$STAGE/"
rm -f "$STAGE/.version"
rm -rf "${STAGE:?}/dev" "${STAGE:?}/proc" "${STAGE:?}/tmp"
mkdir -p "$STAGE/dev" "$STAGE/proc" "$STAGE/tmp"

alpine_lock stage --lock "$LOCK" --apk-dir "$APK_DIR" --minirootfs "$MINIROOTFS" "$STAGE" \
    | sed 's/^/mkrootfs-dev: /'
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

if [[ -d "$LINUX_DIR" ]]; then
    mkdir -p "$STAGE/usr/local/bin" "$STAGE/usr/local/lib"
    for f in "$LINUX_DIR"/*; do
        [[ -f "$f" ]] || continue
        base=$(basename "$f")
        if [[ "$base" == *.so || "$base" == *.so.* ]]; then
            cp "$f" "$STAGE/usr/local/lib/$base"
            chmod 0755 "$STAGE/usr/local/lib/$base"
        else
            cp "$f" "$STAGE/usr/local/bin/$base"
            chmod 0755 "$STAGE/usr/local/bin/$base"
        fi
    done
else
    echo "mkrootfs-dev: warning: $LINUX_DIR not found; building the image without build/linux/* binaries" >&2
fi

if [[ -f "$STAGE/usr/local/lib/libm7.so" ]]; then
    PYTHONPATH="$ROOT/tools/harness" uv run --frozen --project "$ROOT" \
        python -m lumen_harness.rootfs "$STAGE/usr/local/lib/libm7.so" --rootfs-dir "$STAGE" --no-interp
fi
for bin in m7_test m7_vfs m8_proc m8_io m8_vm ptyrun m8_pty m9_net m9_unix m9_io m9_proc dnsd; do
    if [[ -f "$STAGE/usr/local/bin/$bin" ]]; then
        PYTHONPATH="$ROOT/tools/harness" uv run --frozen --project "$ROOT" \
            python -m lumen_harness.rootfs "$STAGE/usr/local/bin/$bin" --rootfs-dir "$STAGE"
    fi
done

# The size: the content, 64 MiB free and a quarter more inodes (at least
# 4096) for what the gates write (tools/alpine-lock.py's image_size).
SIZE_MIB='' INODES='' CONTENT='' INODES_USED=''
SIZES=$(alpine_lock size "$STAGE")
while IFS='=' read -r key value; do
    if [[ ! "$value" =~ ^[0-9]+$ ]]; then
        echo "mkrootfs-dev: alpine-lock.py size gave $key=$value" >&2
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
    echo "mkrootfs-dev: alpine-lock.py size left out a value: $SIZES" >&2
    exit 1
fi
echo "mkrootfs-dev: content $((CONTENT / 1048576)) MiB in $INODES_USED inodes; image ${SIZE_MIB} MiB with $INODES inodes"

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-dev "$FIXED_UUID" "${SIZE_MIB}M" "$INODES"
echo "mkrootfs-dev: wrote $OUT"
