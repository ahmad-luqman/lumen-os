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
# SPIKE(#729-p5) curl for the two pinned source archives.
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
# SPIKE(#729-p5) Measure the same stripped program on both sides. Appending
# the second half makes kernel.config newer, rerunning defconfig + olddefconfig.
measure_boot() {
    x86_64-linux-gnu-gcc -static -s -o /src/lkl-boot \
        tests/{boot,tests-common}-in.o liblkl.a -lrt -lpthread
    stat -c "SPIKE(#729-p5) $1 %n bytes=%s" liblkl.a /src/lkl-boot
}
sed '/^# SPIKE(/,$d' "$tools/config.fragment" >>kernel.config
make -j"$(nproc)" KCONFIG="$config" "$PWD/liblkl.a" "$PWD/tests/"{boot,tests-common}-in.o
measure_boot before
sed -n '/^# SPIKE(/,$p' "$tools/config.fragment" >>kernel.config
make -j"$(nproc)" KCONFIG="$config" "$PWD/liblkl.a" \
    "$PWD/tests/"{boot,disk,disk-vfio-pci,tests-common}-in.o
while read -r line; do
    case "$line" in
        CONFIG_*|'# CONFIG_'*) grep -Fxq "$line" ../../.config || { echo "Missing $line"; exit 1; } ;;
    esac
done < "$tools/config.fragment"
# SPIKE(#729-p5) Report Q1 even if the supplicant build fails later.
measure_boot after
cp ../../.config /src/release/source/kernel.config
cp liblkl.a tests/{boot,disk,disk-vfio-pci,tests-common}-in.o /src/release/relink/
x86_64-linux-gnu-gcc -Iinclude -O2 -c "$tools/kunit.c" -o /src/release/relink/kunit-in.o
x86_64-linux-gnu-gcc -Iinclude -O2 -c "$tools/net.c" -o /src/release/relink/net-in.o
# SPIKE(#729-p5) Keep the sources and independent relink inputs, no firmware.
kit=/src/release/relink
mkdir -p /src/release/source/tools/lkl
cp "$tools"/wifi{,-shim,-wpa}.c /src/release/source/tools/lkl/
for unit in wifi wifi-shim; do
    x86_64-linux-gnu-gcc -Iinclude -O2 -Wall -c "$tools/$unit.c" -o "$kit/$unit-in.o"
done
cd /src
fetch_source() {
    local file="release/source/${1##*/}"
    curl -fsSL --retry 3 -o "$file" "$1"
    echo "$2  $file" | sha256sum -c -
    tar -xzf "$file"
}
fetch_source https://w1.fi/releases/wpa_supplicant-2.11.tar.gz \
    912ea06f74e30a8e36fbb68064d6cdff218d8d591db0fc5d75dee6c81ac7fc0a
fetch_source https://github.com/thom311/libnl/releases/download/libnl3_11_0/libnl-3.11.0.tar.gz \
    2a56e1edefa3e68a7c00879496736fdbf62fc94ed3232c0baba127ecfa76874d
cd /src/libnl-3.11.0
CC=x86_64-linux-gnu-gcc ./configure --disable-shared --enable-static --disable-cli
make -j"$(nproc)" lib/libnl-3.la lib/libnl-genl-3.la
cp lib/.libs/libnl{,-genl}-3.a "$kit/"
cd /src/wpa_supplicant-2.11/wpa_supplicant
cp "$tools/wifi-wpa.c" .
cat >.config <<'EOF'
# SPIKE(#729-p5) Use the upstream object list and the same flags for our entry.
CONFIG_MAIN=wifi-wpa
CONFIG_DRIVER_NL80211=y
CONFIG_LIBNL32=y
LIBNL_INC=/src/libnl-3.11.0/include
CONFIG_AP=y
CONFIG_ELOOP_POLL=y
CONFIG_TLS=internal
CONFIG_INTERNAL_LIBTOMMATH=y
CONFIG_NO_RANDOM_POOL=y
CONFIG_NO_CONFIG_WRITE=y
EOF
make -j"$(nproc)" CC=x86_64-linux-gnu-gcc LDO=x86_64-linux-gnu-ld \
    LDFLAGS=-r LIBS= wpa_supplicant
cp wpa_supplicant "$kit/wpa-in.o"
cd /src/release/relink
bash "$tools/relink.sh"
# SPIKE(#729-p5)
stat -c 'SPIKE(#729-p5) %n bytes=%s' ../bin/lkl-wifi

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
