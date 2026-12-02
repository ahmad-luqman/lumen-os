#!/usr/bin/env bash
# Assemble the deterministic Alpine gVisor test image into build/alpine-gvisor.ext4 (#490).
#
#   tools/mkrootfs-gvisor.sh [output.ext4]
#
# Stages build/deps/alpine-minirootfs/ plus the pinned gVisor socket/epoll/
# eventfd/timerfd binaries from build/gvisor-tests/ (`make gvisor-tests`) under
# /gvisor/, computes deterministic size and inode counts with
# tools/alpine-lock.py, and delegates ext4 image assembly (e2fsprogs discovery,
# mtime/inode normalization, #248 mke2fs flags, #308 signed directory hashes,
# and e2fsck -fn) to tools/ext4-image.sh (#530).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/build/alpine-gvisor.ext4}
MINIROOTFS=${MINIROOTFS:-$ROOT/build/deps/alpine-minirootfs}
GVISOR_DIR=${GVISOR_DIR:-$ROOT/build/gvisor-tests}
BUILD_TARGET=gvisor-tests
[[ "${GVISOR_DIR%/}" == */gvisor-mm-tests ]] && BUILD_TARGET=gvisor-mm-tests

# mkrootfs.sh's UUID with "M9" (4d39) for "M7" (4d37).
FIXED_UUID=4c756d65-6e2d-4d39-8000-000000000001

if [[ ! -f "$MINIROOTFS/.version" || ! -e "$MINIROOTFS/lib/ld-musl-x86_64.so.1" || ! -x "$MINIROOTFS/bin/busybox" ]]; then
    echo "mkrootfs-gvisor: Alpine minirootfs not found in $MINIROOTFS; run \`make deps\` (or tools/fetch-deps.sh)" >&2
    exit 1
fi

if [[ ! -f "$GVISOR_DIR/tests.txt" ]]; then
    echo "mkrootfs-gvisor: gVisor tests not found in $GVISOR_DIR; run \`make $BUILD_TARGET\` first" >&2
    exit 1
fi

if [[ ! -f "$GVISOR_DIR/not-built.txt" ]]; then
    echo "mkrootfs-gvisor: $GVISOR_DIR/not-built.txt missing; run \`make $BUILD_TARGET\` first" >&2
    exit 1
fi

if [[ -s "$GVISOR_DIR/not-built.txt" ]]; then
    echo "mkrootfs-gvisor: refusing incomplete gVisor build ($GVISOR_DIR/not-built.txt is non-empty)" >&2
    cat "$GVISOR_DIR/not-built.txt" >&2
    exit 1
fi

if [[ ! -f "$GVISOR_DIR/targets.txt" ]]; then
    echo "mkrootfs-gvisor: $GVISOR_DIR/targets.txt missing; run \`make $BUILD_TARGET\` first" >&2
    exit 1
fi

if ! cmp -s "$GVISOR_DIR/targets.txt" "$GVISOR_DIR/tests.txt"; then
    echo "mkrootfs-gvisor: refusing incomplete gVisor build (tests.txt does not match targets.txt)" >&2
    exit 1
fi

BINARIES=()
while IFS= read -r name; do
    if [[ ! "$name" =~ ^[a-z][a-z0-9_]*_test$ ]]; then
        echo "mkrootfs-gvisor: invalid binary name in tests.txt: '$name'" >&2
        exit 1
    fi
    for existing in ${BINARIES[@]+"${BINARIES[@]}"}; do
        if [[ "$existing" == "$name" ]]; then
            echo "mkrootfs-gvisor: duplicate binary name in tests.txt: '$name'" >&2
            exit 1
        fi
    done
    if [[ ! -f "$GVISOR_DIR/cmake/$name" ]]; then
        echo "mkrootfs-gvisor: missing built binary $GVISOR_DIR/cmake/$name" >&2
        exit 1
    fi
    BINARIES+=("$name")
done < "$GVISOR_DIR/tests.txt"

if [[ ${#BINARIES[@]} -eq 0 ]]; then
    echo "mkrootfs-gvisor: $GVISOR_DIR/tests.txt is empty" >&2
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

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-gvisor.XXXXXX")
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

COPYFILE_DISABLE=1 cp -a "$MINIROOTFS/." "$STAGE/"
rm -f "$STAGE/.version"
rm -rf "${STAGE:?}/dev" "${STAGE:?}/proc" "${STAGE:?}/tmp"
mkdir -p "$STAGE/dev" "$STAGE/proc" "$STAGE/tmp"
chmod 0755 "$STAGE/dev"
chmod 0555 "$STAGE/proc"
chmod 1777 "$STAGE/tmp"

mkdir -p "$STAGE/gvisor"
chmod 0755 "$STAGE/gvisor"
cp "$GVISOR_DIR/tests.txt" "$STAGE/gvisor/tests.txt"
chmod 0644 "$STAGE/gvisor/tests.txt"
for name in "${BINARIES[@]}"; do
    cp "$GVISOR_DIR/cmake/$name" "$STAGE/gvisor/$name"
    chmod 0755 "$STAGE/gvisor/$name"
done

# Deterministic size and inode count from the staged tree (same formula as mkrootfs-dev.sh).
SIZE_MIB='' INODES='' CONTENT='' INODES_USED=''
SIZES=$(alpine_lock size "$STAGE")
while IFS='=' read -r key value; do
    if [[ ! "$value" =~ ^[0-9]+$ ]]; then
        echo "mkrootfs-gvisor: alpine-lock.py size gave $key=$value" >&2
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
    echo "mkrootfs-gvisor: alpine-lock.py size left out a value: $SIZES" >&2
    exit 1
fi
echo "mkrootfs-gvisor: ${#BINARIES[@]} binaries; content $((CONTENT / 1048576)) MiB in $INODES_USED inodes; image ${SIZE_MIB} MiB with $INODES inodes"

"$ROOT/tools/ext4-image.sh" "$STAGE" "$OUT" lumen-gvisor "$FIXED_UUID" "${SIZE_MIB}M" "$INODES"
echo "mkrootfs-gvisor: wrote $OUT"
