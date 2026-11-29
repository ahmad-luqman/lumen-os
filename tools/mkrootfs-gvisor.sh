#!/usr/bin/env bash
# Assemble the deterministic Alpine gVisor test image into build/alpine-gvisor.ext4 (#490).
#
#   tools/mkrootfs-gvisor.sh [output.ext4]
#
# Stages build/deps/alpine-minirootfs/ plus the pinned gVisor socket/epoll/
# eventfd/timerfd binaries from build/gvisor-tests/ (`make gvisor-tests`) under
# /gvisor/, normalizes timestamps and inodes, builds the ext4 filesystem with
# the exact #248-pinned mke2fs -O mask, sets signed directory hashes
# (tools/ext4-signed-hash.sh, #308), and verifies it with e2fsck -fn.
#
# Duplication: the e2fsprogs discovery, the mtime normalization, the mke2fs
# flags, the signed-hash step, the inode normalization and the final e2fsck
# below match tools/mkrootfs.sh and tools/mkrootfs-dev.sh. Sharing them via
# tools/ext4-image.sh is a follow-up (#530); a change to one belongs in all three.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-$ROOT/build/alpine-gvisor.ext4}
MINIROOTFS=${MINIROOTFS:-$ROOT/build/deps/alpine-minirootfs}
GVISOR_DIR=${GVISOR_DIR:-$ROOT/build/gvisor-tests}

FIXED_EPOCH=1700000000
FIXED_TOUCH_TS=202311142213.20
# mkrootfs.sh's UUID with "M9" (4d39) for "M7" (4d37).
FIXED_UUID=4c756d65-6e2d-4d39-8000-000000000001

if [[ ! -f "$MINIROOTFS/.version" || ! -e "$MINIROOTFS/lib/ld-musl-x86_64.so.1" || ! -x "$MINIROOTFS/bin/busybox" ]]; then
    echo "mkrootfs-gvisor: Alpine minirootfs not found in $MINIROOTFS; run \`make deps\` (or tools/fetch-deps.sh)" >&2
    exit 1
fi

if [[ ! -f "$GVISOR_DIR/tests.txt" ]]; then
    echo "mkrootfs-gvisor: gVisor tests not found in $GVISOR_DIR; run \`make gvisor-tests\` first" >&2
    exit 1
fi

if [[ ! -f "$GVISOR_DIR/not-built.txt" ]]; then
    echo "mkrootfs-gvisor: $GVISOR_DIR/not-built.txt missing; run \`make gvisor-tests\` first" >&2
    exit 1
fi

if [[ -s "$GVISOR_DIR/not-built.txt" ]]; then
    echo "mkrootfs-gvisor: refusing incomplete gVisor build ($GVISOR_DIR/not-built.txt is non-empty)" >&2
    cat "$GVISOR_DIR/not-built.txt" >&2
    exit 1
fi

if [[ ! -f "$GVISOR_DIR/targets.txt" ]]; then
    echo "mkrootfs-gvisor: $GVISOR_DIR/targets.txt missing; run \`make gvisor-tests\` first" >&2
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

find_e2fsprogs_sbin() {
    local dir
    if [[ -n "${LUMEN_E2FSPROGS_SBIN:-}" ]]; then
        dir="$LUMEN_E2FSPROGS_SBIN"
        if [[ -x "$dir/mke2fs" && -x "$dir/e2fsck" && -x "$dir/debugfs" ]]; then
            printf '%s\n' "$dir"
            return 0
        fi
        echo "mkrootfs-gvisor: LUMEN_E2FSPROGS_SBIN=$dir must contain executable mke2fs, e2fsck, and debugfs" >&2
        return 1
    fi
    for dir in /opt/homebrew/opt/e2fsprogs/sbin /usr/local/opt/e2fsprogs/sbin; do
        if [[ -x "$dir/mke2fs" && -x "$dir/e2fsck" && -x "$dir/debugfs" ]]; then
            printf '%s\n' "$dir"
            return 0
        fi
    done
    local -a path_dirs=()
    IFS=: read -ra path_dirs <<< "${PATH:-}"
    for dir in ${path_dirs[@]+"${path_dirs[@]}"}; do
        [[ -n "$dir" ]] || continue
        if [[ -x "$dir/mke2fs" && -x "$dir/e2fsck" && -x "$dir/debugfs" ]]; then
            printf '%s\n' "$dir"
            return 0
        fi
    done
    echo "mkrootfs-gvisor: could not find matched (mke2fs, e2fsck, debugfs) in the same directory." >&2
    echo "  macOS: brew install e2fsprogs (keg-only under /opt/homebrew/opt/e2fsprogs/sbin)" >&2
    echo "  Ubuntu/Debian: sudo apt-get install e2fsprogs" >&2
    echo "  Or set LUMEN_E2FSPROGS_SBIN=/path/to/sbin" >&2
    return 1
}

SBIN=$(find_e2fsprogs_sbin)
MKE2FS="$SBIN/mke2fs"
E2FSCK="$SBIN/e2fsck"
DEBUGFS="$SBIN/debugfs"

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
DBG_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lumen-rootfs-gvisor-dbg.XXXXXX")
mkdir -p "$(dirname "$OUT")"
TMP_IMG="${OUT}.tmp.$$"
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE" "$DBG_DIR" "$TMP_IMG"' EXIT

COPYFILE_DISABLE=1 cp -a "$MINIROOTFS/." "$STAGE/"
rm -f "$STAGE/.version"
rm -rf "${STAGE:?}/dev" "$STAGE/proc" "$STAGE/tmp"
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

# Normalize staged entry mtimes bottom-up (E2FSPROGS_FAKE_TIME does not rewrite `-d` mtimes).
find "$STAGE" -depth -print0 | xargs -0 env TZ=UTC0 touch -h -t "$FIXED_TOUCH_TS"

COPYFILE_DISABLE=1 E2FSPROGS_FAKE_TIME="$FIXED_EPOCH" "$MKE2FS" -q -F \
    -t ext4 -b 4096 -I 256 -N "$INODES" \
    -O '^orphan_file,^metadata_csum_seed,^metadata_csum,^has_journal' \
    -m 0 -L lumen-gvisor -U "$FIXED_UUID" \
    -E "hash_seed=${FIXED_UUID},root_owner=0:0,lazy_itable_init=0,no_copy_xattrs" \
    -d "$STAGE" "$TMP_IMG" "${SIZE_MIB}M"

# As tools/mkrootfs.sh: s_flags said signed on every host (#308).
E2FSPROGS_FAKE_TIME="$FIXED_EPOCH" "$ROOT/tools/ext4-signed-hash.sh" "$DEBUGFS" "$TMP_IMG"

# As tools/mkrootfs.sh: uid/gid 0:0, ctime and atime the fixed epoch, on every
# allocated inode (`mke2fs -d` copies the host's owners and ctimes).
LC_ALL=C "$DEBUGFS" -R "stats" "$TMP_IMG" > "$DBG_DIR/stats.out" 2> "$DBG_DIR/stats.err"
if grep -qvE '^(debugfs [0-9]|$)' "$DBG_DIR/stats.err"; then
    cat "$DBG_DIR/stats.err" >&2
    exit 1
fi
INODE_COUNT=$(LC_ALL=C awk '/^Inode count:/ { print $3; exit }' "$DBG_DIR/stats.out")
FIRST_INODE=$(LC_ALL=C awk '/^First inode:/ { print $3; exit }' "$DBG_DIR/stats.out")
FIRST_INODE=${FIRST_INODE:-11}
if [[ -z "$INODE_COUNT" || ! "$INODE_COUNT" =~ ^[0-9]+$ || ! "$FIRST_INODE" =~ ^[0-9]+$ ]]; then
    echo "mkrootfs-gvisor: failed to parse inode bounds from debugfs stats" >&2
    exit 1
fi

LC_ALL=C awk -v first="$FIRST_INODE" -v n="$INODE_COUNT" \
    'BEGIN { for (i = first; i <= n; i++) printf "testi <%d>\n", i }' > "$DBG_DIR/testi.cmd"
LC_ALL=C "$DEBUGFS" -f "$DBG_DIR/testi.cmd" "$TMP_IMG" > "$DBG_DIR/testi.out" 2> "$DBG_DIR/testi.err"
if grep -qvE '^(debugfs [0-9]|$)' "$DBG_DIR/testi.err"; then
    cat "$DBG_DIR/testi.err" >&2
    exit 1
fi

LC_ALL=C awk -v epoch="$FIXED_EPOCH" '
    BEGIN {
        printf "sif <2> uid 0\nsif <2> gid 0\nsif <2> ctime @%s\nsif <2> ctime_extra 0\nsif <2> atime @%s\nsif <2> atime_extra 0\n",
            epoch, epoch
    }
    /^Inode [0-9]+ is marked in use$/ {
        ino = $2
        printf "sif <%s> uid 0\nsif <%s> gid 0\nsif <%s> ctime @%s\nsif <%s> ctime_extra 0\nsif <%s> atime @%s\nsif <%s> atime_extra 0\n",
            ino, ino, ino, epoch, ino, ino, epoch, ino
    }
' "$DBG_DIR/testi.out" > "$DBG_DIR/sif.cmd"

if [[ ! -s "$DBG_DIR/sif.cmd" ]]; then
    echo "mkrootfs-gvisor: debugfs produced empty inode normalization script" >&2
    exit 1
fi

LC_ALL=C E2FSPROGS_FAKE_TIME="$FIXED_EPOCH" "$DEBUGFS" -w -f "$DBG_DIR/sif.cmd" "$TMP_IMG" \
    >/dev/null 2> "$DBG_DIR/sif.err"
if grep -qvE '^(debugfs [0-9]|$)' "$DBG_DIR/sif.err"; then
    cat "$DBG_DIR/sif.err" >&2
    exit 1
fi

if ! "$E2FSCK" -fn "$TMP_IMG" > "$DBG_DIR/fsck.out" 2>&1; then
    cat "$DBG_DIR/fsck.out" >&2
    echo "mkrootfs-gvisor: e2fsck -fn failed on the image (one cause: an indexed directory, left in unsigned-hash order by ext4-signed-hash.sh's switch, holding a name with a byte of 0x80 or above: #308)" >&2
    exit 1
fi
mv -f "$TMP_IMG" "$OUT"
echo "mkrootfs-gvisor: wrote $OUT"
