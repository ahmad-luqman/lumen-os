#!/bin/sh
# M10 runtime census (#580), inside the pinned Alpine x86-64 container.
# Run via tools/syscall-census.sh m10. Only setup installs use the network;
# every traced workload builds offline and checks its result before success.
set -eu
OUT=/out
W=/work
mkdir -p "$W"
cd "$W"
apk add --no-cache -q strace gcc g++ musl-dev make go rust cargo nodejs npm python3 >/dev/null
cat /etc/alpine-release >"$OUT/alpine-release"
uname -r >"$OUT/kernel"
apk info -v >"$OUT/packages"
STRACE="strace -f -qq -X raw -s 0 -e signal=none"
trace() {
    name=$1
    shift
    echo "census(m10): $name"
    timeout 300 $STRACE -o "$OUT/$name.strace" "$@"
}
strace -f -qq -o "$W/sanity.strace" true
grep -q 'execve(' "$W/sanity.strace" || {
    echo "census(m10): strace sees no execve: not a real x86-64 Linux kernel" >&2
    exit 1
}

# Go: cold compile, goroutines, GC and a loopback HTTP request. No module fetches.
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOMAXPROCS=2
cp /census/m10_go.go main.go
trace go sh -ec 'go build -o go-runtime main.go; ./go-runtime'

# Rust: local proc-macro shared object, Cargo locking and LLVM linking; no crates.io.
mkdir -p rust/src rust/mac/src
cat >rust/Cargo.toml <<'TOML'
[package]
name = "census"
version = "0.1.0"
edition = "2021"
[dependencies]
census-mac = { path = "mac" }
TOML
cat >rust/mac/Cargo.toml <<'TOML'
[package]
name = "census-mac"
version = "0.1.0"
edition = "2021"
[lib]
proc-macro = true
TOML
cat >rust/mac/src/lib.rs <<'RS'
extern crate proc_macro;
#[proc_macro]
pub fn answer(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    "42u64".parse().unwrap()
}
RS
cat >rust/src/main.rs <<'RS'
fn main() {
    let workers: Vec<_> = (0..4).map(|_| std::thread::spawn(|| {
        let data = vec![census_mac::answer!(); 4096];
        data.iter().sum::<u64>()
    })).collect();
    assert_eq!(workers.into_iter().map(|w| w.join().unwrap()).sum::<u64>(), 688128);
}
RS
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
trace rust-cargo sh -ec 'cd rust; cargo build --offline; ./target/debug/census'

# Node: default V8 JIT, workers, libuv file watching and loopback HTTP.
# npm installs a local tarball (not a symlink); npm scripts then require it.
mkdir -p node/local
cp /census/m10_node.cjs node/main.cjs
cat >node/local/package.json <<'JSON'
{"name":"census-local","version":"1.0.0","main":"index.cjs"}
JSON
printf 'module.exports = 42;\n' >node/local/index.cjs
cat >node/package.json <<'JSON'
{"name":"census-node","version":"1.0.0","private":true,"scripts":{"test":"node main.cjs"}}
JSON
trace node-npm sh -ec 'cd node/local; npm pack --offline --ignore-scripts; cd ..; npm install --offline --ignore-scripts --no-audit --no-fund ./local/census-local-1.0.0.tgz; npm test --offline'

# C++20: separate translation units, shared-library relocation and exceptions.
mkdir -p cpp
cat >cpp/lib.cpp <<'CPP'
#include <numeric>
#include <span>
#include <stdexcept>
int sum(std::span<const int> xs) {
    if (xs.empty()) throw std::runtime_error("empty");
    return std::accumulate(xs.begin(), xs.end(), 0);
}
CPP
cat >cpp/main.cpp <<'CPP'
#include <array>
#include <span>
#include <stdexcept>
int sum(std::span<const int>);
int main() {
    const std::array<int, 3> xs{10, 12, 20};
    if (sum(xs) != 42) return 1;
    try { sum({}); } catch (const std::runtime_error &) { return 0; }
    return 2;
}
CPP
trace cpp20 sh -ec 'cd cpp; g++ -std=c++20 -O2 -fPIC -shared lib.cpp -o libsum.so; g++ -std=c++20 -O2 main.cpp -L. -lsum -Wl,-rpath,\$ORIGIN -o main; ./main'

python3 /harness/syscalls.py build --milestone M10 --traces "$OUT" --meta "$OUT" -o "$OUT/m10-census.toml"
echo "census(m10): wrote m10-census.toml"
