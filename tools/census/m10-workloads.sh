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

# Go: go run hello, tests, a local file GOPROXY fetch, GC and loopback HTTP.
export GOSUMDB=off GOTOOLCHAIN=local GOMAXPROCS=2
# Permit checksum creation for the fresh module; all downloads stay on the file proxy.
export GOFLAGS=-mod=mod
export GOPROXY="file://$W/go-proxy"
export GOPRIVATE= GONOPROXY= GONOSUMDB=
mkdir -p go-proxy/example.com/census/@v go-module
# Build the module proxy layout locally, including the canonical module ZIP.
python3 - <<'PYTHON'
from pathlib import Path
from zipfile import ZipFile
proxy = Path("go-proxy/example.com/census/@v")
mod = 'module example.com/census\n\ngo 1.23\n'
(proxy / "v1.0.0.mod").write_text(mod)
(proxy / "v1.0.0.info").write_text('{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}')
(proxy / "list").write_text("v1.0.0\n")
with ZipFile(proxy / "v1.0.0.zip", "w") as archive:
    archive.writestr("example.com/census@v1.0.0/go.mod", mod)
    archive.writestr("example.com/census@v1.0.0/answer.go", "package census\nfunc Answer() int { return 42 }\n")
PYTHON
cat >go-module/go.mod <<'MOD'
module census.local/workload

go 1.23

require example.com/census v1.0.0
MOD
cp /census/m10_go.go go-module/main.go
cat >go-module/main_test.go <<'GO'
package main
import (
    "testing"
    "example.com/census"
)
func TestDependency(t *testing.T) {
    if census.Answer() != 42 { t.Fatal("local proxy dependency mismatch") }
}
GO
printf 'package main\nimport "fmt"\nfunc main() { fmt.Println("hello") }\n' >hello.go
trace go sh -ec 'go run hello.go; cd go-module; go mod download; go test ./...; go build -o go-runtime .; ./go-runtime'

# Rust: local proc-macro shared object, Cargo locking and LLVM linking; no crates.io.
mkdir -p rust/src rust/mac/src rust/vendor/census-dep/src rust/.cargo
cat >hello.rs <<'RS'
fn main() { println!("hello"); }
RS
cat >rust/.cargo/config.toml <<'TOML'
[source.crates-io]
replace-with = "vendored-sources"
[source.vendored-sources]
directory = "vendor"
TOML
cat >rust/vendor/census-dep/Cargo.toml <<'TOML'
[package]
name = "census-dep"
version = "1.0.0"
edition = "2021"
TOML
printf 'pub fn answer() -> u64 { 42 }\n' >rust/vendor/census-dep/src/lib.rs
printf '{"files":{},"package":null}\n' >rust/vendor/census-dep/.cargo-checksum.json
cat >rust/build.rs <<'RS'
fn main() { println!("cargo:rustc-env=CENSUS_BUILD=ready"); }
RS
cat >rust/Cargo.toml <<'TOML'
[package]
name = "census"
version = "0.1.0"
edition = "2021"
[dependencies]
census-mac = { path = "mac" }
census-dep = "=1.0.0"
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
    assert_eq!(env!("CENSUS_BUILD"), "ready");
    assert_eq!(census_dep::answer(), census_mac::answer!());
    let workers: Vec<_> = (0..4).map(|_| std::thread::spawn(|| {
        let data = vec![census_mac::answer!(); 4096];
        data.iter().sum::<u64>()
    })).collect();
    assert_eq!(workers.into_iter().map(|w| w.join().unwrap()).sum::<u64>(), 688128);
}
RS
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
trace rust-cargo sh -ec 'rustc hello.rs -o rust-hello; ./rust-hello; cd rust; cargo build --offline; ./target/debug/census'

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
trace node-npm sh -ec 'node -e "console.log(42)"; cd node/local; npm pack --offline --ignore-scripts; cd ..; npm install --offline --ignore-scripts --no-audit --no-fund ./local/census-local-1.0.0.tgz; npm test --offline'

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
#include <thread>
#include <filesystem>
#include <format>
#include <string>
#include <span>
#include <stdexcept>
int sum(std::span<const int>);
int main() {
    std::string result;
    std::thread worker([&] { result = std::format("answer={}", 42); });
    worker.join();
    if (result != "answer=42" || !std::filesystem::exists("libsum.so")) return 3;
    const std::array<int, 3> xs{10, 12, 20};
    if (sum(xs) != 42) return 1;
    try { sum({}); } catch (const std::runtime_error &) { return 0; }
    return 2;
}
CPP
trace cpp20 sh -ec 'cd cpp; g++ -std=c++20 -O2 -fPIC -shared lib.cpp -o libsum.so; g++ -std=c++20 -O2 -pthread main.cpp -L. -lsum -Wl,-rpath,\$ORIGIN -o main; ./main'

python3 /harness/syscalls.py build --milestone M10 --traces "$OUT" --meta "$OUT" -o "$OUT/m10-census.toml"
echo "census(m10): wrote m10-census.toml"
