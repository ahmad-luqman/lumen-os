#!/usr/bin/env bash
# Assemble a deterministic ext4 image from a staged directory (#530).
#
#   tools/ext4-image.sh (--check | STAGE OUT LABEL UUID SIZE [INODES [METADATA_COMMANDS]])
#
# Rewrites mtimes inside STAGE in place (bottom-up to a fixed epoch), creates
# OUT's parent directory, builds the ext4 filesystem into temporary file
# OUT.tmp.<pid> with the #248-pinned mke2fs -O mask (and optional -N INODES),
# forces signed directory hashes on every host (tools/ext4-signed-hash.sh,
# #308), normalizes every allocated inode's uid/gid/ctime/atime with debugfs,
# verifies the image with e2fsck -fn, and atomically renames OUT.tmp.<pid> to
# OUT (which must not be a directory).
#
# e2fsck output is shown only on failure, except non-empty e2fsck stderr is
# still printed on success so warnings remain visible.
#
# `--check` verifies matched e2fsprogs (mke2fs, e2fsck, debugfs) are available
# before a caller allocates a staging tree.
#
# Exit codes: 2 for usage/argument errors; non-zero for runtime failures (1 from
# the script's own checks).
set -euo pipefail

TOOLS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# Same UTC instant (2023-11-14T22:13:20Z): Unix seconds for E2FSPROGS_FAKE_TIME
# and debugfs `@epoch`, and touch -t format (YYYYMMDDhhmm.ss) for staged mtimes.
FIXED_EPOCH=1700000000
FIXED_TOUCH_TS=202311142213.20

TAG="ext4-image"

has_e2fsprogs() {
    local dir=$1
    [[ -n "$dir" && -x "$dir/mke2fs" && -x "$dir/e2fsck" && -x "$dir/debugfs" ]]
}

find_e2fsprogs_sbin() {
    local dir
    if [[ -n "${LUMEN_E2FSPROGS_SBIN:-}" ]]; then
        if has_e2fsprogs "$LUMEN_E2FSPROGS_SBIN"; then
            printf '%s\n' "$LUMEN_E2FSPROGS_SBIN"
            return 0
        fi
        echo "$TAG: LUMEN_E2FSPROGS_SBIN=$LUMEN_E2FSPROGS_SBIN must contain executable mke2fs, e2fsck, and debugfs" >&2
        return 1
    fi
    local -a path_dirs=()
    IFS=: read -ra path_dirs <<< "${PATH:-}"
    for dir in /opt/homebrew/opt/e2fsprogs/sbin /usr/local/opt/e2fsprogs/sbin ${path_dirs[@]+"${path_dirs[@]}"}; do
        if has_e2fsprogs "$dir"; then
            printf '%s\n' "$dir"
            return 0
        fi
    done
    echo "$TAG: could not find matched (mke2fs, e2fsck, debugfs) in the same directory." >&2
    echo "  macOS: brew install e2fsprogs (keg-only under /opt/homebrew/opt/e2fsprogs/sbin)" >&2
    echo "  Ubuntu/Debian: sudo apt-get install e2fsprogs" >&2
    echo "  Or set LUMEN_E2FSPROGS_SBIN=/path/to/sbin" >&2
    return 1
}

if (( $# == 1 )) && [[ "$1" == "--check" ]]; then
    find_e2fsprogs_sbin >/dev/null
    exit 0
fi

if (( $# < 5 || $# > 7 )); then
    echo "usage: $0 (--check | STAGE OUT LABEL UUID SIZE [INODES [METADATA_COMMANDS]])" >&2
    exit 2
fi

STAGE=$1
OUT=$2
LABEL=$3
UUID=$4
SIZE=$5
INODES=${6:-}
METADATA_COMMANDS=${7:-}

if [[ -z "$OUT" ]]; then
    echo "$TAG: OUT must be non-empty" >&2
    exit 2
fi
if [[ -z "$LABEL" ]]; then
    echo "$TAG: LABEL must be non-empty" >&2
    exit 2
fi
LABEL_BYTES=$(( $(printf '%s' "$LABEL" | wc -c) ))
if (( LABEL_BYTES > 16 )); then
    echo "$TAG: LABEL '$LABEL' exceeds 16 bytes ($LABEL_BYTES bytes)" >&2
    exit 2
fi
TAG="ext4-image ($LABEL)"

UUID_RE='^[0123456789abcdef]{8}-[0123456789abcdef]{4}-[0123456789abcdef]{4}-[0123456789abcdef]{4}-[0123456789abcdef]{12}$'
if [[ ! "$UUID" =~ $UUID_RE ]]; then
    echo "$TAG: UUID '$UUID' must be canonical lowercase hex (8-4-4-4-12)" >&2
    exit 2
fi
if [[ ! "$SIZE" =~ ^[1-9][0-9]*[KMG]$ ]]; then
    echo "$TAG: SIZE '$SIZE' must match ^[1-9][0-9]*[KMG]$" >&2
    exit 2
fi
if (( $# == 6 )) && [[ ! "$INODES" =~ ^[1-9][0-9]*$ ]]; then
    echo "$TAG: invalid inode count: '$INODES'" >&2
    exit 2
fi

if [[ ! -d "$STAGE" ]]; then
    echo "$TAG: stage directory not found: $STAGE" >&2
    exit 1
fi
if [[ -d "$OUT" ]]; then
    echo "$TAG: output path is a directory: $OUT" >&2
    exit 1
fi

SBIN=$(find_e2fsprogs_sbin)
MKE2FS="$SBIN/mke2fs"
E2FSCK="$SBIN/e2fsck"
DEBUGFS="$SBIN/debugfs"

mkdir -p "$(dirname "$OUT")"
TMP_IMG="${OUT}.tmp.$$"
DBG_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lumen-ext4-image-dbg.XXXXXX")
trap 'rm -rf "$DBG_DIR" "$TMP_IMG"' EXIT

check_debugfs_err() {
    local step=$1 err_file=$2
    if grep -qvE '^(debugfs [0-9]|$)' "$err_file"; then
        cat "$err_file" >&2
        echo "$TAG: debugfs $step failed on $TMP_IMG" >&2
        exit 1
    fi
}

# Normalize staged entry mtimes bottom-up in place (E2FSPROGS_FAKE_TIME does not rewrite `-d` mtimes).
find "$STAGE" -depth -print0 | xargs -0 env TZ=UTC0 touch -h -t "$FIXED_TOUCH_TS"

# mke2fs -d copies lstat modes: Linux symlinks are always 0777, but macOS
# symlink creation honours umask and needs lchmod (chmod -h) to normalize them.
# Probe support outside STAGE; older GNU chmod has no -h and Linux cannot
# change a symlink's mode anyway (its symlinks are always 0777), so Linux stays a no-op.
ln -s missing "$DBG_DIR/symlink-mode-probe"
if chmod -h 0777 "$DBG_DIR/symlink-mode-probe" 2>/dev/null; then
    find "$STAGE" -type l -exec chmod -h 0777 {} +
fi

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
if ! LC_ALL=C "$DEBUGFS" -R "stats" "$TMP_IMG" > "$DBG_DIR/stats.out" 2> "$DBG_DIR/stats.err"; then
    cat "$DBG_DIR/stats.err" >&2
    echo "$TAG: debugfs stats failed on $TMP_IMG" >&2
    exit 1
fi
check_debugfs_err stats "$DBG_DIR/stats.err"

INODE_COUNT=$(LC_ALL=C awk '/^Inode count:/ { print $3; exit }' "$DBG_DIR/stats.out")
FIRST_INODE=$(LC_ALL=C awk '/^First inode:/ { print $3; exit }' "$DBG_DIR/stats.out")
FIRST_INODE=${FIRST_INODE:-11}
if [[ ! "$INODE_COUNT" =~ ^[0-9]+$ || ! "$FIRST_INODE" =~ ^[0-9]+$ ]]; then
    echo "$TAG: failed to parse inode bounds from debugfs stats" >&2
    exit 1
fi

LC_ALL=C awk -v first="$FIRST_INODE" -v n="$INODE_COUNT" \
    'BEGIN { for (i = first; i <= n; i++) printf "testi <%d>\n", i }' > "$DBG_DIR/testi.cmd"
if ! LC_ALL=C "$DEBUGFS" -f "$DBG_DIR/testi.cmd" "$TMP_IMG" > "$DBG_DIR/testi.out" 2> "$DBG_DIR/testi.err"; then
    cat "$DBG_DIR/testi.err" >&2
    echo "$TAG: debugfs testi failed on $TMP_IMG" >&2
    exit 1
fi
check_debugfs_err testi "$DBG_DIR/testi.err"

LC_ALL=C awk -v epoch="$FIXED_EPOCH" '
    function norm(ino) {
        printf "sif <%s> uid 0\nsif <%s> gid 0\nsif <%s> ctime @%s\nsif <%s> ctime_extra 0\nsif <%s> atime @%s\nsif <%s> atime_extra 0\n",
            ino, ino, ino, epoch, ino, ino, epoch, ino
    }
    BEGIN { norm(2) }
    /^Inode [0-9]+ is marked in use$/ { norm($2) }
' "$DBG_DIR/testi.out" > "$DBG_DIR/sif.cmd"

# Builder-provided debugfs metadata overrides run inside the temporary image,
# before fsck and atomic publication. This supports set-ID modes even on hosts
# whose sandbox silently removes those bits from staged files (#653).
if [[ -n "$METADATA_COMMANDS" ]]; then
    cat "$METADATA_COMMANDS" >> "$DBG_DIR/sif.cmd"
fi

if [[ ! -s "$DBG_DIR/sif.cmd" ]]; then
    echo "$TAG: debugfs produced empty inode normalization script" >&2
    exit 1
fi

if ! LC_ALL=C E2FSPROGS_FAKE_TIME="$FIXED_EPOCH" "$DEBUGFS" -w -f "$DBG_DIR/sif.cmd" "$TMP_IMG" \
    >/dev/null 2> "$DBG_DIR/sif.err"; then
    cat "$DBG_DIR/sif.err" >&2
    echo "$TAG: debugfs sif failed on $TMP_IMG" >&2
    exit 1
fi
check_debugfs_err sif "$DBG_DIR/sif.err"

if ! "$E2FSCK" -fn "$TMP_IMG" > "$DBG_DIR/fsck.out" 2> "$DBG_DIR/fsck.err"; then
    cat "$DBG_DIR/fsck.out" "$DBG_DIR/fsck.err" >&2
    echo "$TAG: e2fsck -fn failed on the image (one cause: an indexed directory, left in unsigned-hash order by ext4-signed-hash.sh's switch, holding a name with a byte of 0x80 or above: #308)" >&2
    exit 1
fi
if [[ -s "$DBG_DIR/fsck.err" ]]; then
    cat "$DBG_DIR/fsck.err" >&2
fi
mv -f "$TMP_IMG" "$OUT"
