#!/usr/bin/env bash
# Link the ten Linux-versioned exports without pulling unused archive members.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
host=$(rustc -vV | sed -n 's/^host: //p')
lld="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
exports=()
for name in clock_gettime gettimeofday time getcpu clock_getres; do
    exports+=(-u "__vdso_$name" -u "$name")
done
mkdir -p "$root/build/vdso"
"$lld" -flavor gnu -shared --hash-style=both --gc-sections --strip-all \
    --orphan-handling=error -soname linux-vdso.so.1 "${exports[@]}" \
    --version-script "$root/vdso/versions.ld" -T "$root/vdso/linker.ld" \
    -o "$root/build/vdso/lumen-vdso.so" \
    "$root/target/vdso/x86_64-unknown-none/release/liblumen_vdso.a"
