#!/usr/bin/env bash
# Assemble a deterministic Alpine minirootfs ext4 image into build/alpine-rootfs.ext4.
#
#   tools/mkrootfs.sh [output.ext4]
#
# Stages build/deps/alpine-minirootfs/ plus build/linux/* (/usr/local/bin and
# /usr/local/lib), checks dynamic ELF linkage, and delegates deterministic ext4
# image assembly (e2fsprogs discovery, mtime/inode normalization, #248 mke2fs
# flags, #308 signed directory hashes, and e2fsck -fn) to tools/ext4-image.sh
# (#530). ROOTFS_SIZE (default 64M) must be `<n>K|M|G` (ext4-image.sh rejects
# bare block counts and lowercase units).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/build/alpine-rootfs.ext4}
MINIROOTFS="$ROOT/build/deps/alpine-minirootfs"
LINUX_DIR="$ROOT/build/linux"
ROOTFS_SIZE=${ROOTFS_SIZE:-64M}

FIXED_UUID=4c756d65-6e2d-4d37-8000-000000000001

if [[ ! -f "$MINIROOTFS/.version" || ! -e "$MINIROOTFS/lib/ld-musl-x86_64.so.1" || ! -x "$MINIROOTFS/bin/busybox" ]]; then
    echo "mkrootfs: Alpine minirootfs not found in $MINIROOTFS; run \`make deps\` (or tools/fetch-deps.sh)" >&2
    exit 1
fi

"$ROOT/tools/ext4-image.sh" --check

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs.XXXXXX")
trap 'rm -rf "$STAGE"; rm -f "$STAGE-metadata"' EXIT

COPYFILE_DISABLE=1 cp -a "$MINIROOTFS/." "$STAGE/"
rm -f "$STAGE/.version"
rm -rf "${STAGE:?}/dev" "${STAGE:?}/proc" "${STAGE:?}/tmp"
mkdir -p "$STAGE/dev" "$STAGE/proc" "$STAGE/tmp"
chmod 0755 "$STAGE/dev"
chmod 0555 "$STAGE/proc"
chmod 1777 "$STAGE/tmp"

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
    echo "mkrootfs: warning: $LINUX_DIR not found; building rootfs without build/linux/* binaries" >&2
fi

: > "$STAGE-metadata"
if [[ -f "$STAGE/usr/local/bin/m11_cred" ]]; then
    cp "$STAGE/usr/local/bin/m11_cred" "$STAGE/usr/local/bin/m11_cred_suid"
    chmod 4755 "$STAGE/usr/local/bin/m11_cred_suid"
    printf 'sif /usr/local/bin/m11_cred_suid mode 0104755\n' >> "$STAGE-metadata"
    mkdir -p "$STAGE/srv"
    printf 'credential test secret\n' > "$STAGE/srv/secret"
    chmod 0600 "$STAGE/srv/secret"
fi

# S2's persistent root contains only its programs and dependencies.
if [[ -f "$STAGE/usr/local/bin/m11_escape" ]]; then
    mkdir -p "$STAGE/srv/box" "$STAGE/srv/data/dir"
    chmod 0777 "$STAGE/srv/box" "$STAGE/srv/data" "$STAGE/srv/data/dir"
    cp -a "$STAGE/bin" "$STAGE/lib" "$STAGE/etc" "$STAGE/srv/box/"
    mkdir -p "$STAGE/srv/box/usr/local/bin" "$STAGE/srv/box/tmp" "$STAGE/srv/box/proc" "$STAGE/srv/box/dev"
    for probe in m11_escape m11_cred m11_cred_suid m11_net m11_mem; do
        cp "$STAGE/usr/local/bin/$probe" "$STAGE/srv/box/usr/local/bin/$probe"
    done
    chmod 4755 "$STAGE/srv/box/usr/local/bin/m11_cred_suid"
    printf 'sif /srv/box/usr/local/bin/m11_cred_suid mode 0104755\n' >> "$STAGE-metadata"
    printf 'S2_BOX_MARKER\n' > "$STAGE/srv/box/marker"
    ln -s /marker "$STAGE/srv/box/absolute-marker"
    printf 'S2_BIND_DATA\n' > "$STAGE/srv/data/file"
    chmod 0666 "$STAGE/srv/data/file"
fi

if [[ -f "$STAGE/usr/local/lib/libm7.so" ]]; then
    PYTHONPATH="$ROOT/tools/harness" uv run --frozen --project "$ROOT" \
        python -m lumen_harness.rootfs "$STAGE/usr/local/lib/libm7.so" --rootfs-dir "$STAGE" --no-interp
fi
# S1's credential probe, X's X-ray probe, S3's net/mem probes, and N2's live-undo probe are static; T's window probe below is dynamic musl.
for bin in m11_cred m11_xray m11_net m11_mem m11_undo; do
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

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-rootfs "$FIXED_UUID" "$ROOTFS_SIZE" "" "$STAGE-metadata"
