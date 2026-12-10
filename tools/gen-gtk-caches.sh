#!/bin/sh
# Generate the caches GTK and fontconfig need at start-up for the Alpine GUI
# apps image (M12 W4, #698; ARCHITECTURE section 11, "Real apps (W4)").
#
# Their trigger tools (fc-cache, gdk-pixbuf-query-loaders,
# glib-compile-schemas, gtk-query-immodules-3.0, update-mime-database) are
# Alpine binaries that can't run on a macOS host. So this runs them once, in an
# Alpine v3.21 x86_64 container (pinned by digest) with no network, over the
# exact apks tools/alpine-gui-apps.lock pins (fetched and sha256-checked by
# tools/fetch-alpine-packages.sh), and writes the results under
# tools/gui-apps-caches/<path in the image>, with VERSIONS naming the lock and
# each file's sha256. mkrootfs-gui-apps.sh copies them in (HANDLED_SCRIPTS).
#
# fontconfig checks each font directory's mtime against its cache, and the
# image builder sets every mtime to tools/ext4-image.sh's FIXED_EPOCH, so the
# font directories get that mtime here before fc-cache runs.
#
# Not generated: gtk-update-icon-cache (GTK scans the icon theme without it),
# mkfontscale/mkfontdir (X core fonts; Wayland clients use fontconfig), pango's
# modules (pango 1.54 has none) and gio's modules (the directory is empty).
#
# Usage: tools/gen-gtk-caches.sh        (needs docker and the network for the fetch)
set -eu
cd "$(dirname "$0")/.."
LOCK=tools/alpine-gui-apps.lock
APKDIR=build/deps/alpine-gui-apps
OUT=tools/gui-apps-caches
IMAGE=docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
EPOCH=$(sed -n 's/^FIXED_EPOCH=\([0-9]*\)$/\1/p' tools/ext4-image.sh)
[ -n "$EPOCH" ] || { echo "gen-gtk-caches: no FIXED_EPOCH in tools/ext4-image.sh" >&2; exit 1; }

tools/fetch-alpine-packages.sh "$LOCK" "$APKDIR"
# Filtered packages (`paths=` in the lock) put only their listed files in the
# image, none of which feeds a cache, and their dependencies aren't locked, so
# they are left out here.
APKS=$(awk '$1 !~ /^#/ && NF >= 4 && $5 !~ /^paths=/ {printf "%s/work/%s-%s.apk", (n++ ? " " : ""), $1, $2}' "$LOCK")

rm -rf "$OUT"
mkdir -p "$OUT"
docker run --rm --network none --platform linux/amd64 \
    -v "$PWD/$APKDIR:/work:ro" -v "$PWD/$OUT:/out" \
    -e APKS="$APKS" -e EPOCH="$EPOCH" \
    "$IMAGE" sh -euc '
        # shellcheck disable=SC2086
        apk add --no-network --no-scripts --allow-untrusted $APKS >/dev/null
        find /usr/share/fonts -exec touch -h -d "@$EPOCH" {} +
        fc-cache --system-only --force >/dev/null
        gdk-pixbuf-query-loaders > /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache
        glib-compile-schemas /usr/share/glib-2.0/schemas
        gtk-query-immodules-3.0 > /usr/lib/gtk-3.0/3.0.0/immodules.cache
        PKGSYSTEM_ENABLE_FSYNC=0 update-mime-database /usr/share/mime </dev/null >/dev/null 2>&1
        for f in /var/cache/fontconfig/* \
                 /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache \
                 /usr/share/glib-2.0/schemas/gschemas.compiled \
                 /usr/lib/gtk-3.0/3.0.0/immodules.cache \
                 /usr/share/mime/mime.cache /usr/share/mime/globs /usr/share/mime/globs2 \
                 /usr/share/mime/magic /usr/share/mime/aliases /usr/share/mime/subclasses \
                 /usr/share/mime/types /usr/share/mime/icons /usr/share/mime/generic-icons \
                 /usr/share/mime/treemagic /usr/share/mime/XMLnamespaces /usr/share/mime/version; do
            mkdir -p "/out$(dirname "$f")"
            cp "$f" "/out$f"
        done
        chown -R "$(stat -c %u:%g /out)" /out
    '
{
    echo "# tools/gui-apps-caches: written by tools/gen-gtk-caches.sh; do not edit."
    echo "# From $(sed -n 's/^# \(Alpine v3.21 x86_64\).*/\1/p' "$LOCK") apks in $LOCK (sha256 $(sha256 "$LOCK")),"
    echo "# run in $IMAGE with --network none; font directories at mtime $EPOCH."
    echo "# generator tools/gen-gtk-caches.sh sha256 $(sha256 tools/gen-gtk-caches.sh)"
    awk '$1 !~ /^#/ && /^(fontconfig|gdk-pixbuf|glib|gtk\+3\.0|shared-mime-info|font-dejavu) / {print "# " $1 " " $2}' "$LOCK"
    (cd "$OUT" && find . -type f ! -name VERSIONS | LC_ALL=C sort | while read -r f; do
        printf '%s  %s\n' "$(sha256 "$f")" "${f#./}"
    done)
} > "$OUT/VERSIONS"
echo "gen-gtk-caches: wrote $(find "$OUT" -type f | wc -l | tr -d " ") files into $OUT"
