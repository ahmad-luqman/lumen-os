#!/bin/bash
# Run by make lkl-build inside the pinned linux/amd64 image. Only /out
# crosses back to the host. The case-sensitive kernel tree lives in /src.
set -euo pipefail
export LC_ALL=C TZ=UTC PYTHONHASHSEED=0 DEBIAN_FRONTEND=noninteractive
umask 022
tools=/inputs/lkl
mkdir -p /src/release/{source,relink}
cd /src
# The base image has apt but no Python or CA store. apt verifies the signed
# snapshot and package hashes. Use only this snapshot for both deb and deb-src.
rm -f /etc/apt/sources.list.d/debian.sources
for type in deb deb-src; do
    echo "$type [check-valid-until=no] http://snapshot.debian.org/archive/debian/$SNAPSHOT/ trixie main"
done >/etc/apt/sources.list
apt-get update -qq
apt-get install -y --no-install-recommends build-essential flex bison bc git python3 \
    ca-certificates xz-utils cpio libelf-dev libssl-dev libmd-dev curl
python3 "$tools/lock.py" env > build.env
# shellcheck source=/dev/null
source ./build.env
: "${commit:?}" "${source_sha256:?}" "${config:?}"

git init -q --bare upstream
git -C upstream fetch -q --depth=1 https://github.com/lkl/linux.git "$commit"
git -C upstream -c tar.umask=0002 archive --format=tar --prefix=linux/ "$commit" >release/source/linux.tar
echo "$source_sha256  release/source/linux.tar" | sha256sum -c -
tar -xf release/source/linux.tar
cd linux
git apply "$tools/0001-vfio-pci-no-IOMMU-path.patch"
export CROSS_COMPILE=x86_64-linux-gnu-
cd tools/lkl
# Upstream appends kernel.config after defconfig, then runs olddefconfig.
make conf
grep -qx '#define LKL_HOST_CONFIG_VFIO_PCI y' include/lkl_autoconf.h
cat "$tools/config.fragment" >>kernel.config
make -j"$(nproc)" KCONFIG="$config" "$PWD/liblkl.a" \
    "$PWD/tests/"{boot,disk,disk-vfio-pci,tests-common}-in.o
while read -r line; do
    case "$line" in
        CONFIG_*|'# CONFIG_'*) grep -Fxq "$line" ../../.config || { echo "Missing $line"; exit 1; } ;;
    esac
done < "$tools/config.fragment"
if grep -E '^CONFIG_(MMU|ACPI|EFI|FW_LOADER_USER_HELPER)=' ../../.config; then
    exit 1
fi
cp ../../.config /src/release/source/kernel.config
cp liblkl.a tests/{boot,disk,disk-vfio-pci,tests-common}-in.o /src/release/relink/
x86_64-linux-gnu-gcc -Iinclude -O2 -c "$tools/kunit.c" -o /src/release/relink/kunit-in.o
x86_64-linux-gnu-gcc -Iinclude -O2 -c "$tools/net.c" -o /src/release/relink/net-in.o
kit=/src/release/relink
for unit in pump wifi wifi-ap wifi-shim; do
    x86_64-linux-gnu-gcc -Iinclude -O2 -Wall -c "$tools/$unit.c" -o "$kit/$unit-in.o"
done

cd /src
fetch_source() {
    local file="release/source/$2"
    curl -fsSL --retry 3 -o "$file" "$1/$2"
    echo "$3  $file" | sha256sum -c -
    tar -xzf "$file"
}
fetch_source https://w1.fi/releases "$wpa_archive" "$wpa_sha256"
fetch_source "https://github.com/thom311/libnl/releases/download/libnl${libnl_version//./_}" \
    "$libnl_archive" "$libnl_sha256"
cd "/src/libnl-$libnl_version"
CC=x86_64-linux-gnu-gcc ./configure --disable-shared --enable-static --disable-cli --disable-debug
make -j"$(nproc)" lib/libnl-3.la lib/libnl-genl-3.la
cp lib/.libs/libnl{,-genl}-3.a "$kit/"

cd "/src/wpa_supplicant-$wpa_version"
git apply "$tools/wpa.patch"
cd wpa_supplicant
cp "$tools"/{wifi-wpa.c,wifi.h} .
cp "$tools/wpa.config" .config
flags=(LIBNL_INC="/src/libnl-$libnl_version/include" CC=x86_64-linux-gnu-gcc AR=x86_64-linux-gnu-ar)
make -j"$(nproc)" "${flags[@]}" wifi-objects
make "${flags[@]}" CONFIG_BACKEND=file file-control
cp wpa-in.a file-control.o "$kit/"
cd /src/release/relink
bash "$tools/relink.sh"

# Resolve the source version of the actual static libraries, including any
# binary-only rebuild suffixes handled by dpkg, from the same signed index.
for library in libc6-dev libmd-dev; do
    pin=$(dpkg-query -W -f='${source:Package}=${source:Version}' "$library")
    dir=/src/release/source/${pin%=*}
    mkdir -p "$dir"
    cd "$dir"
    apt-get source --download-only --only-source "$pin"
    cp "/usr/share/doc/$library/copyright" copyright
    echo "$pin" > version
done
bash "$tools/bundle.sh" /src/release /out/lkl.tar.gz
sha256sum /out/lkl.tar.gz
