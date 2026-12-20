#!/bin/bash
# Run in relink/ with Debian's x86-64 gcc, libc6-dev and libmd-dev.
set -euo pipefail
mkdir -p ../bin
for test in boot disk disk-vfio-pci kunit net; do
    libs=()
    extra=()
    if [[ $test == net ]]; then extra+=(pump-in.o); fi
    if [[ $test == disk-vfio-pci ]]; then libs+=(-lmd); fi
    x86_64-linux-gnu-gcc -static -s -o "../bin/lkl-$test" \
        "$test-in.o" "${extra[@]}" tests-common-in.o liblkl.a "${libs[@]}" -lrt -lpthread
done

# Only the supplicant and the libnl members it pulls in use the descriptor map.
wrap=(socket bind connect getsockname getpeername getsockopt setsockopt send recv sendto recvfrom
      sendmsg recvmsg ioctl fcntl fcntl64 close read write poll if_nametoindex if_indextoname
      dup dup2 dup3 fdatasync wpas_notify_state_changed)
x86_64-linux-gnu-ld -r "${wrap[@]/#/--wrap=}" -o wifi-stack.o \
    --whole-archive wpa-in.a --no-whole-archive libnl-genl-3.a libnl-3.a
undefined=$(x86_64-linux-gnu-nm -u wifi-stack.o | awk '{print $NF}')
for symbol in socket poll sendmsg recvmsg; do
    grep -Fxq "__wrap_$symbol" <<<"$undefined"
done
# The state wrapper is defined inside this link. Verify actual calls to it.
x86_64-linux-gnu-objdump -r wifi-stack.o | grep -E '(PLT32|PC32)[[:space:]]+__wrap_wpas_notify_state_changed' >/dev/null
# Each mapped socket reserves a host /dev/null fd to prevent number collisions.
# An unwrapped descriptor call (including a libc alias) would act on that placeholder.
for symbol in "${wrap[@]}" socketpair sendmmsg recvmmsg accept accept4 listen shutdown ppoll select pselect \
    readv writev pread pwrite pread64 pwrite64 preadv pwritev preadv64 pwritev64 \
    preadv2 pwritev2 preadv64v2 pwritev64v2 sendfile sendfile64 splice vmsplice tee copy_file_range \
    'epoll_.*' getifaddrs lseek lseek64 fstat fstat64 fxstat fxstat64 fdopen fsync; do
    if grep -Ex "(_+((libc|GI|GI___libc)_+)?)?${symbol}(_chk|_nocancel)?" <<<"$undefined"; then
        echo "unwrapped descriptor call: $symbol" >&2
        exit 1
    fi
done
x86_64-linux-gnu-gcc -static -s -o ../bin/lkl-wifi wifi-in.o wifi-stack.o \
    wifi-shim-in.o wifi-ap-in.o wifi-probe-in.o wifi-console-in.o pump-in.o liblkl.a -lmd -lm -lrt -lpthread
../bin/lkl-wifi --selftest
