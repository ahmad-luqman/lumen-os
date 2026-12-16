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
