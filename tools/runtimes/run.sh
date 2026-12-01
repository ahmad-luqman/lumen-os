#!/bin/sh
# Run one D-gate workload from a writable copy of /opt/m10. No network sources.
set -eu
cd "$(dirname "$0")"
BASE=$PWD
export HOME="$BASE/home"
mkdir -p "$HOME"
case "${1:?go|rust|node|cpp}" in
    go)
        export GOPROXY="file://$BASE/go-proxy" GOSUMDB=off GOTOOLCHAIN=local
        export GOPRIVATE= GONOPROXY= GONOSUMDB= GOFLAGS=-mod=readonly GOMAXPROCS=2
        export GOPATH="$BASE/go-cache" GOCACHE="$BASE/go-build"
        cd go
        go mod download
        go test ./...
        go build -o main .
        ./main
        ;;
    rust)
        export CARGO_HOME="$BASE/cargo-home" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
        cd rust
        cargo build --offline --locked
        ./target/debug/census
        ;;
    node)
        cd node
        npm install --offline --ignore-scripts --no-audit --no-fund --cache "$BASE/npm-cache" ./local/census-local-1.0.0.tgz
        npm test --offline
        ;;
    cpp)
        cd cpp
        g++ -std=c++20 -O2 -fPIC -shared lib.cpp -o libsum.so
        g++ -std=c++20 -O2 -pthread main.cpp -L. -lsum '-Wl,-rpath,$ORIGIN' -o main
        ./main
        ;;
    *) echo "unknown workload: $1" >&2; exit 2 ;;
esac
