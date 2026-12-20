#!/usr/bin/env bash
# Use the project's Python for tar.xz, TOML and binary TLV handling.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec uv run --frozen python tools/wifi_fw.py fetch
