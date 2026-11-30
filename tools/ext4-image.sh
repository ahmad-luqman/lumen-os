#!/usr/bin/env bash
# Assemble a deterministic ext4 image from a staged directory (#530).
#
#   tools/ext4-image.sh --check
#   tools/ext4-image.sh STAGE OUT LABEL UUID SIZE [INODES]
#
# Normalizes staged entry mtimes bottom-up to a fixed epoch, builds the ext4
# filesystem with the #248-pinned mke2fs -O mask (and optional -N INODES),
# forces signed directory hashes on every host (tools/ext4-signed-hash.sh,
# #308), normalizes every allocated inode's uid/gid/ctime/atime with debugfs,
# verifies the image with e2fsck -fn, and atomically moves it to OUT.
#
# `--check` verifies matched e2fsprogs (mke2fs, e2fsck, debugfs) are available
# before a caller allocates a staging tree.
set -euo pipefail

TOOLS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

FIXED_EPOCH=1700000000
FIXED_TOUCH_TS=202311142213.20

find_e2fsprogs_sbin() {
    local dir
    if [[ -n "${LUMEN_E2FSPROGS_SBIN:-}" ]]; then
        dir="$LUMEN_E2FSPROGS_SBIN"
        if [[ -x "$dir/mke2fs" && -x "$dir/e2fsck" && -x "$dir/debugfs" ]]; then
            printf '%s\n' "$dir"
            return 0
        fi
        echo "ext4-image: LUMEN_E2FSPROGS_SBIN=$dir must contain executable mke2fs, e2fsck, and debugfs" >&2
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
    echo "ext4-image: could not find matched (mke2fs, e2fsck, debugfs) in the same directory." >&2
    echo "  macOS: brew install e2fsprogs (keg-only under /opt/homebrew/opt/e2fsprogs/sbin)" >&2
    echo "  Ubuntu/Debian: sudo apt-get install e2fsprogs" >&2
    echo "  Or set LUMEN_E2FSPROGS_SBIN=/path/to/sbin" >&2
    return 1
}

if (( $# == 1 )) && [[ "$1" == "--check" ]]; then
    find_e2fsprogs_sbin >/dev/null
    exit 0
fi

if (( $# < 5 || $# > 6 )); then
    echo "usage: $0 --check | $0 STAGE OUT LABEL UUID SIZE [INODES]" >&2
    exit 2
fi

STAGE=$1
OUT=$2
LABEL=$3
UUID=$4
SIZE=$5
INODES=${6:-}

if [[ ! -d "$STAGE" ]]; then
    echo "ext4-image: stage directory not found: $STAGE" >&2
    exit 1
fi
if [[ -z "$OUT" || -z "$LABEL" || -z "$UUID" || -z "$SIZE" ]]; then
    echo "ext4-image: OUT, LABEL, UUID, and SIZE must be non-empty" >&2
    exit 1
fi
if [[ -n "$INODES" && ! "$INODES" =~ ^[1-9][0-9]*$ ]]; then
    echo "ext4-image: invalid inode count: $INODES" >&2
    exit 1
fi

SBIN=$(find_e2fsprogs_sbin)
MKE2FS="$SBIN/mke2fs"
E2FSCK="$SBIN/e2fsck"
DEBUGFS="$SBIN/debugfs"

DBG_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lumen-ext4-image-dbg.XXXXXX")
mkdir -p "$(dirname "$OUT")"
TMP_IMG="${OUT}.tmp.$$"
trap 'rm -rf "$DBG_DIR" "$TMP_IMG"' EXIT

# Normalize staged entry mtimes bottom-up (E2FSPROGS_FAKE_TIME does not rewrite `-d` mtimes).
find "$STAGE" -depth -print0 | xargs -0 env TZ=UTC0 touch -h -t "$FIXED_TOUCH_TS"

MKE2FS_ARGS=(-q -F -t ext4 -b 4096 -I 256)
if [[ -n "$INODES" ]]; then
    MKE2FS_ARGS+=(-N "$INODES")
fi
MKE2FS_ARGS+=(
    -O '^orphan_file,^metadata_csum_seed,^metadata_csum,^has_journal'
    -m 0 -L "$LABEL" -U "$UUID"
    -E "hash_seed=${UUID},root_owner=0:0,lazy_itable_init=0,no_copy_xattrs"
    -d "$STAGE" "$TMP_IMG" "$SIZE"
)
COPYFILE_DISABLE=1 E2FSPROGS_FAKE_TIME="$FIXED_EPOCH" "$MKE2FS" "${MKE2FS_ARGS[@]}"

# mke2fs sets s_flags' EXT2_FLAGS_UNSIGNED_HASH where `char` is unsigned (e.g.
# Linux on aarch64); Lumen mounts such a volume writable since #313, but the
# image should come out the same on every host. Set s_flags to signed on every
# host: only the flag changes, which is all it takes since `mke2fs -d` indexes
# no directory, and an image already signed (x86-64, macOS) is untouched. It
# checks the flag from the image's bytes either way.
E2FSPROGS_FAKE_TIME="$FIXED_EPOCH" "$TOOLS_DIR/ext4-signed-hash.sh" "$DEBUGFS" "$TMP_IMG"

# Normalize uid/gid (0:0), i_ctime/ctime_extra, and i_atime/atime_extra on every
# allocated inode: `mke2fs -d` copies host st_uid/st_gid and wall-clock st_ctime
# (updated by touch), and strictatime hosts can advance atime on read; `-E
# root_owner=0:0` only sets `/` and `lost+found`. Keep
# E2FSPROGS_FAKE_TIME="$FIXED_EPOCH" on `debugfs -w` so superblock wtime is
# preserved, and force `LC_ALL=C` so debugfs output is never localized.
LC_ALL=C "$DEBUGFS" -R "stats" "$TMP_IMG" > "$DBG_DIR/stats.out" 2> "$DBG_DIR/stats.err"
if grep -qvE '^(debugfs [0-9]|$)' "$DBG_DIR/stats.err"; then
    cat "$DBG_DIR/stats.err" >&2
    exit 1
fi
INODE_COUNT=$(LC_ALL=C awk '/^Inode count:/ { print $3; exit }' "$DBG_DIR/stats.out")
FIRST_INODE=$(LC_ALL=C awk '/^First inode:/ { print $3; exit }' "$DBG_DIR/stats.out")
FIRST_INODE=${FIRST_INODE:-11}
if [[ -z "$INODE_COUNT" || ! "$INODE_COUNT" =~ ^[0-9]+$ || ! "$FIRST_INODE" =~ ^[0-9]+$ ]]; then
    echo "ext4-image: failed to parse inode bounds from debugfs stats" >&2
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
    echo "ext4-image: debugfs produced empty inode normalization script" >&2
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
    echo "ext4-image: e2fsck -fn failed on the image (one cause: an indexed directory, left in unsigned-hash order by ext4-signed-hash.sh's switch, holding a name with a byte of 0x80 or above: #308)" >&2
    exit 1
fi
mv -f "$TMP_IMG" "$OUT"
