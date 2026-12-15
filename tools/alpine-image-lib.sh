#!/usr/bin/env bash
# Shared host-only Alpine image assembly; callers set ROOT, LOCK, APK_DIR,
# MINIROOTFS and IMAGE_NAME. stage_alpine and read_image_size also require STAGE.
require_minirootfs() {
    if [[ ! -f "$MINIROOTFS/.version" || ! -e "$MINIROOTFS/lib/ld-musl-x86_64.so.1" || ! -x "$MINIROOTFS/bin/busybox" ]]; then
        echo "$IMAGE_NAME: Alpine minirootfs not found in $MINIROOTFS; run \`make deps\` (or tools/fetch-deps.sh)" >&2
        exit 1
    fi
}

lumen_py() {
    local tool=$1
    shift
    if [[ -n "${LUMEN_PYTHON:-}" ]]; then
        "$LUMEN_PYTHON" "$ROOT/tools/$tool" "$@"
    else
        uv run --frozen --project "$ROOT" python "$ROOT/tools/$tool" "$@"
    fi
}

lumen_harness_py() {
    local pp="$ROOT/tools/harness${PYTHONPATH:+:$PYTHONPATH}"
    if [[ -n "${LUMEN_PYTHON:-}" ]]; then
        PYTHONPATH="$pp" "$LUMEN_PYTHON" -m lumen_harness.rootfs "$@"
    else
        PYTHONPATH="$pp" uv run --frozen --project "$ROOT" python -m lumen_harness.rootfs "$@"
    fi
}

stage_minirootfs() {
    COPYFILE_DISABLE=1 cp -a "$MINIROOTFS/." "$STAGE/"
    rm -f "$STAGE/.version"
    rm -rf "${STAGE:?}/dev" "${STAGE:?}/proc" "${STAGE:?}/tmp"
    mkdir -p "$STAGE/dev" "$STAGE/proc" "$STAGE/tmp"
}

set_mount_modes() {
    chmod 0755 "$STAGE/dev"
    chmod 0555 "$STAGE/proc"
    chmod 1777 "$STAGE/tmp"
}

stage_alpine() {
    stage_minirootfs
    lumen_py alpine-lock.py stage --lock "$LOCK" --apk-dir "$APK_DIR" --minirootfs "$MINIROOTFS" "$STAGE" \
        | sed "s/^/$IMAGE_NAME: /"
    # After the packages, so none can change them.
    set_mount_modes

    # Preserve Alpine's hosts/resolver and trust configuration. Scenario fixtures
    # install their test CA and network values in isolated writable image copies.
    install -d -m 0755 "$STAGE/etc/ssl" "$STAGE/etc/ssl/certs" \
        "$STAGE/etc/apk" "$STAGE/etc/apk/keys" "$STAGE/usr/local" \
        "$STAGE/usr/local/share" "$STAGE/usr/local/share/ca-certificates"

    # Alpine's update-ca-certificates and certhash: absolute ca-cert-*.pem links,
    # the bundle, and new-style subject hashes only, with duplicate fingerprints
    # skipped. No guest binary runs; host OpenSSL reads explicit staged inputs.
    lumen_py alpine-lock.py ca-store --lock "$LOCK" "$STAGE"
}

read_image_size() {
    SIZE_MIB='' INODES='' CONTENT='' INODES_USED=''
    SIZES=$(lumen_py alpine-lock.py size "$STAGE" --free-mib "${1:-64}")
    while IFS='=' read -r key value; do
        if [[ ! "$value" =~ ^[0-9]+$ ]]; then
            echo "$IMAGE_NAME: alpine-lock.py size gave $key=$value" >&2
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
        echo "$IMAGE_NAME: alpine-lock.py size left out a value: $SIZES" >&2
        exit 1
    fi
}
