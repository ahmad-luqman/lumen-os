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

IMAGE_NAME=mkrootfs-dev
source "$ROOT/tools/alpine-image-lib.sh"
require_minirootfs

"$ROOT/tools/ext4-image.sh" --check

# Check the host prerequisite before allocating a staging tree or image.
lumen_py alpine-lock.py openssl >/dev/null

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-dev.XXXXXX")
# The stage may hold read-only directories (from a package's modes): make
# them writable before removing it.
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

stage_alpine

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
# S1's credential probe, X's X-ray probe, and N2's live-undo probe are static; T's window probe below is dynamic musl.
for bin in m11_cred m11_xray m11_undo; do
    if [[ -f "$STAGE/usr/local/bin/$bin" ]]; then
        PYTHONPATH="$ROOT/tools/harness" uv run --frozen --project "$ROOT" \
            python -m lumen_harness.rootfs "$STAGE/usr/local/bin/$bin" --rootfs-dir "$STAGE" --no-interp
    fi
done
for bin in m7_test m7_vfs m8_proc m8_io m8_vm ptyrun m8_pty m9_net m9_unix m9_io m9_proc dnsd m11_winch; do
    if [[ -f "$STAGE/usr/local/bin/$bin" ]]; then
        PYTHONPATH="$ROOT/tools/harness" uv run --frozen --project "$ROOT" \
            python -m lumen_harness.rootfs "$STAGE/usr/local/bin/$bin" --rootfs-dir "$STAGE"
    fi
done

read_image_size

echo "mkrootfs-dev: content $((CONTENT / 1048576)) MiB in $INODES_USED inodes; image ${SIZE_MIB} MiB with $INODES inodes"

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-dev "$FIXED_UUID" "${SIZE_MIB}M" "$INODES"
echo "mkrootfs-dev: wrote $OUT"
