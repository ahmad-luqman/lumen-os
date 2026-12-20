#!/usr/bin/env bash
# tools/mkiso.sh <kernel-elf> <output.iso> [--module mode:name file]... [cmdline...]
# tools/mkiso.sh <kernel-elf> <output.iso> --wifi <verified-lkl-wifi>
# --wifi needs STICK_BYTES (device bytes) and accepts an optional KEYMAP.
# Licence hygiene: GPL BusyBox and redistributable Intel firmware come
# from build/deps as separate modules and stay outside the kernel ELF.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
KERNEL=$1
OUT=$2
shift 2
# A failed rebuild must never leave a flashable stale Wi-Fi image.
if [[ ${1:-} == --wifi ]]; then rm -f -- "$OUT"; fi
LIMINE="$ROOT/build/deps/limine"
fail() { echo "mkiso: $*" >&2; exit 1; }

[[ -s "$LIMINE/BOOTX64.EFI" ]] || fail "Limine not found; run tools/fetch-deps.sh"
[[ -s "$KERNEL" && -s "$LIMINE/limine-uefi-cd.bin" ]] || fail "missing kernel or EFI boot image"
mkdir -p "$(dirname "$OUT")"
WORK=$(mktemp -d "$(dirname "$OUT")/.lumen-iso.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/stage"
CONF="$STAGE/boot/limine/limine.conf"
mkdir -p "$STAGE/boot/limine" "$STAGE/EFI/BOOT" "$STAGE/boot/linux"
cp "$KERNEL" "$STAGE/boot/lumen-kernel"
cp "$LIMINE/limine-uefi-cd.bin" "$STAGE/boot/limine/"
cp "$LIMINE/BOOTX64.EFI" "$STAGE/EFI/BOOT/"

wifi=false
if [[ ${1:-} == --wifi ]]; then
    wifi=true
    [[ $# -le 2 ]] || fail "unexpected argument after --wifi file: $3"
    [[ $# == 2 ]] || fail "--wifi requires an lkl-wifi file"
    [[ -f "$2" && -s "$2" ]] || fail "missing lkl-wifi: $2"
    [[ ${STICK_BYTES:-} =~ ^[1-9][0-9]*$ ]] || fail "set STICK_BYTES to the device size in bytes (positive decimal)"
    case "${KEYMAP:-}" in
        ''|us|uk|de|fr|no|se|jp|dvorak|colemak) ;;
        *) fail "unknown KEYMAP" ;;
    esac
    program=$2
    shift 2
fi

# Keep the normal module directives identical in every menu entry.
: > "$WORK/normal"
: > "$WORK/tagged"
normal_module() {
    local name=$1 src=$2
    if [[ ! -f "$src" || ! -s "$src" ]]; then
        if $wifi; then fail "missing $name"; fi
        echo "mkiso: warning: skipping missing module $name ($src)" >&2
        return
    fi
    cp "$src" "$STAGE/boot/linux/$name"
    {
        echo "    module_path: boot():/boot/linux/$name"
        echo "    module_string: $name"
    } >> "$WORK/normal"
}
normal_module hello "$ROOT/build/linux/hello"
normal_module busybox "$ROOT/build/deps/busybox/busybox"

tagged_module() {
    local tag=$1 src=$2 name=${1#*:}
    [[ $tag =~ ^0[45]00:[a-zA-Z0-9._-]{1,255}$ && $name != . && $name != .. ]] || fail "invalid module tag"
    mkdir -p "$STAGE/boot/files"
    [[ -f "$src" ]] || fail "missing module $name: $src (for firmware, run make deps-wifi-fw)"
    [[ ! -e "$STAGE/boot/files/$name" ]] || fail "duplicate module name $name: $src (for firmware, run make deps-wifi-fw)"
    cp "$src" "$STAGE/boot/files/$name"
    {
        echo "    module_path: boot():/boot/files/$name"
        echo "    module_string: bootfs:$tag"
    } >> "$WORK/tagged"
}

if $wifi; then
    sed -e 's/^timeout: 0$/timeout: 10\
default_entry: 1\
remember_last_entry: no/' -e 's/@CMDLINE@//' "$ROOT/boot/limine.conf" > "$CONF"
    cat "$WORK/normal" >> "$CONF"
    cat >> "$CONF" <<EOF

/Lumen Wi-Fi
    protocol: limine
    path: boot():/boot/lumen-kernel
    cmdline: lumen.net=dhcp lumen.passthrough=0000:00:14.3@8086:7a70${KEYMAP:+ lumen.keymap=$KEYMAP}
    resolution: 1920x1080
EOF
    tagged_module 0500:lkl-wifi "$program"
    names=$(uv run --frozen python "$ROOT/tools/wifi_fw.py" names)
    while IFS= read -r name; do
        tagged_module "0400:$name" "$ROOT/build/deps/wifi-fw/$name"
    done <<< "$names"
    # Check the actual ISO inputs, even if the dependency cache changed.
    uv run --frozen python "$ROOT/tools/wifi_fw.py" verify "$STAGE/boot/files"
else
    while [[ ${1:-} == --module ]]; do
        [[ $# -ge 3 ]] || fail "expected --module mode:name file"
        tagged_module "$2" "$3"
        shift 3
    done
    [[ " $* " != *" --module "* && " $* " != *" --wifi "* ]] || fail "options must precede cmdline words"
    sed "s|@CMDLINE@|$*|" "$ROOT/boot/limine.conf" > "$CONF"
fi
cat "$WORK/normal" "$WORK/tagged" >> "$CONF"

xorriso -as mkisofs -R -r -J \
    --efi-boot boot/limine/limine-uefi-cd.bin \
    -efi-boot-part --efi-boot-image --protective-msdos-label \
    "$STAGE" -o "$WORK/image.iso" 2>"$WORK/xorriso.log" || { cat "$WORK/xorriso.log" >&2; exit 1; }
if $wifi; then
    size=$(wc -c < "$WORK/image.iso" | tr -d ' ')
    # Compare decimal strings without overflowing shell arithmetic on large budgets.
    if [[ ${#size} -gt ${#STICK_BYTES} || ( ${#size} -eq ${#STICK_BYTES} && $size > $STICK_BYTES ) ]]; then
        fail "image ($size bytes) exceeds STICK_BYTES=$STICK_BYTES"
    fi
    if command -v sha256sum >/dev/null; then
        digest=$(sha256sum "$WORK/image.iso")
    else
        digest=$(shasum -a 256 "$WORK/image.iso")
    fi
    echo "$OUT: $size bytes sha256=${digest%% *}"
fi
mv "$WORK/image.iso" "$OUT"
