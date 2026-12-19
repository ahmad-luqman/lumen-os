#!/bin/bash
# Run in relink/ with Debian's x86-64 gcc, libc6-dev and libmd-dev.
set -euo pipefail
mkdir -p ../bin
for test in boot disk disk-vfio-pci kunit net; do
    libs=()
    if [[ $test == disk-vfio-pci ]]; then libs+=(-lmd); fi
    x86_64-linux-gnu-gcc -static -s -o "../bin/lkl-$test" \
        "$test-in.o" tests-common-in.o liblkl.a "${libs[@]}" -lrt -lpthread
done

# SPIKE(#729-p5) Wrap only the supplicant and libnl. The shim itself, glibc
# and liblkl (including VFIO's host ioctl/poll) see ordinary host symbols.
wrap=(socket bind connect getsockname getsockopt setsockopt send recv sendto recvfrom
      sendmsg recvmsg ioctl fcntl fcntl64 close read write poll if_nametoindex if_indextoname)
x86_64-linux-gnu-ld -r "${wrap[@]/#/--wrap=}" -o wifi-stack.o \
    wpa-in.o libnl-genl-3.a libnl-3.a
x86_64-linux-gnu-nm -u wifi-stack.o | grep -w __wrap_socket
x86_64-linux-gnu-gcc -static -s -o ../bin/lkl-wifi wifi-in.o wifi-stack.o \
    wifi-shim-in.o liblkl.a -lm -lrt -lpthread
