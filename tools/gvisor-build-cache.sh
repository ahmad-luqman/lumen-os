#!/usr/bin/env bash
# #680: cache only complete, checksummed gVisor manifests and static binaries.
# Copying this script into a fixture's tools/ also gives it an isolated root.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ $# == 2 ]] || { echo "usage: $0 pack|unpack socket|mm" >&2; exit 2; }
case "$1" in pack|unpack) ;; *) echo "gvisor-build-cache: expected pack or unpack" >&2; exit 2 ;; esac
case "$2" in
    socket) OUT="$ROOT/build/gvisor-tests" ;;
    mm) OUT="$ROOT/build/gvisor-mm-tests" ;;
    *) echo "gvisor-build-cache: expected socket or mm" >&2; exit 2 ;;
esac
STAGE="$ROOT/build/gvisor-build-cache/$2"
# Match fetch-deps.sh's portable checksum selection.
if command -v sha256sum >/dev/null; then
    SHA256=(sha256sum)
else
    SHA256=(shasum -a 256)
fi
python3 - "$1" "$OUT" "$STAGE" "${SHA256[@]}" <<'PY'
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

operation, out, stage = sys.argv[1:4]
out, stage = Path(out), Path(stage)
checksum = sys.argv[4:]
manifests = ('not-built.txt', 'targets.txt', 'targets.json', 'build-report.json', 'tests.txt')


def remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def clear_build():
    # Invalidate first, even if verification or a later copy fails. Keep sources
    # and CMake configuration so the normal build can still rebuild from them.
    remove(out / 'tests.txt')
    for path in [out / 'not-built.txt', out / 'build-report.json',
                 *out.glob('targets.*'), *out.glob('cmake/*_test')]:
        remove(path)


def verify(root):
    for name in manifests:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'missing or non-regular {path}')
    if (root / 'not-built.txt').stat().st_size:
        raise ValueError('not-built.txt is non-empty')
    tests = (root / 'tests.txt').read_bytes()
    if tests != (root / 'targets.txt').read_bytes():
        raise ValueError('tests.txt does not match targets.txt')
    names = tests.decode('ascii').splitlines()
    if not names or not tests.endswith(b'\n'):
        raise ValueError('tests.txt must contain newline-terminated binary names')
    if len(set(names)) != len(names):
        raise ValueError('duplicate binary name in tests.txt')
    if any(not re.fullmatch(r'[a-z][a-z0-9_]*_test', name) for name in names):
        raise ValueError('invalid binary name in tests.txt')
    report = json.loads((root / 'build-report.json').read_text())['binaries']
    if set(report) != set(names):
        raise ValueError('build-report.json binaries do not match tests.txt')
    for name in names:
        path = root / 'cmake' / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'missing or non-regular binary {path}')
        entry = report[name]
        if path.stat().st_size != entry['bytes']:
            raise ValueError(f'{name}: size differs from build-report.json')
        digest = subprocess.check_output([*checksum, str(path)], text=True).split()[0]
        if digest != entry['sha256']:
            raise ValueError(f'{name}: sha256 differs from build-report.json')
    return names


destination = stage if operation == 'pack' else out
try:
    if operation == 'pack':
        remove(stage)
        source = out
    else:
        clear_build()
        source = stage
    names = verify(source)
    (destination / 'cmake').mkdir(parents=True, exist_ok=True)
    for name in names:
        path = destination / 'cmake' / name
        shutil.copyfile(source / 'cmake' / name, path)
        path.chmod(0o755)
    # Publish tests.txt last: an interrupted copy cannot look complete.
    for name in manifests:
        shutil.copyfile(source / name, destination / name)
except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
    remove(destination / 'tests.txt')
    # A rejected pack may have discovered corrupt build bytes that the image
    # builder's completeness-only checks cannot detect. Invalidate those too.
    remove(out / 'tests.txt')
    print(f'gvisor-build-cache: {operation}: {error}', file=sys.stderr)
    sys.exit(1)
print(f'gvisor-build-cache: {operation}: verified {len(names)} binaries')
PY
