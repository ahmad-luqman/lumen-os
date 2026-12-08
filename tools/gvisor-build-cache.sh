#!/usr/bin/env bash
# #680: cache only complete, checksummed gVisor manifests and static binaries.
# Copying this script into a fixture's tools/ also gives it an isolated root.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ $# == 2 ]] || { echo "usage: $0 pack|unpack|verify socket|mm" >&2; exit 2; }
case "$1" in pack|unpack|verify) ;; *) echo "gvisor-build-cache: expected pack, unpack or verify" >&2; exit 2 ;; esac
case "$2" in
    socket) OUT="$ROOT/build/gvisor-tests"; IMAGE="$ROOT/build/alpine-gvisor.ext4" ;;
    mm) OUT="$ROOT/build/gvisor-mm-tests"; IMAGE="$ROOT/build/alpine-gvisor-mm.ext4" ;;
    *) echo "gvisor-build-cache: expected socket or mm" >&2; exit 2 ;;
esac
STAGE="$ROOT/build/gvisor-build-cache/$2"
# Match fetch-deps.sh's portable checksum selection.
if command -v sha256sum >/dev/null; then
    SHA256=(sha256sum)
else
    SHA256=(shasum -a 256)
fi
python3 - "$1" "$OUT" "$STAGE" "$IMAGE" "${SHA256[@]}" <<'PY'
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

operation, out, stage, image = sys.argv[1:5]
out, stage = Path(out), Path(stage)
checksum = sys.argv[5:]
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
            raise ValueError(f'missing or non-regular manifest: {name}')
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
    document = json.loads((root / 'build-report.json').read_text())
    if not isinstance(document, dict):
        raise ValueError('build-report.json must be an object')
    report = document['binaries']
    if not isinstance(report, dict):
        raise ValueError('build-report.json binaries must be an object')
    if set(report) != set(names):
        raise ValueError('build-report.json binaries do not match tests.txt')
    for name in names:
        path = root / 'cmake' / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'missing or non-regular binary: {name}')
        entry = report[name]
        if path.stat().st_size != entry['bytes']:
            raise ValueError(f'{name}: size differs from build-report.json')
        output = subprocess.check_output([*checksum, str(path)], text=True, stderr=subprocess.PIPE).split()
        if not output:
            raise ValueError(f'{name}: checksum tool returned empty output')
        digest = output[0]
        if digest != entry['sha256']:
            raise ValueError(f'{name}: sha256 differs from build-report.json')
    return names


destination = stage if operation == 'pack' else out
try:
    if operation == 'pack':
        remove(stage)
        source = out
    else:
        if operation == 'unpack':
            clear_build()
        source = stage
    names = verify(source)
    if operation != 'verify':
        (destination / 'cmake').mkdir(parents=True, exist_ok=True)
        for name in names:
            path = destination / 'cmake' / name
            shutil.copyfile(source / 'cmake' / name, path)
            path.chmod(0o755)
        # Publish tests.txt last: an interrupted copy cannot look complete.
        for name in manifests:
            shutil.copyfile(source / name, destination / name)
except Exception as error:
    # Verification is read-only, even for a rejected entry. Pack/unpack must
    # invalidate incomplete copies, and pack must invalidate the old image too.
    details = []
    if operation != 'verify':
        invalid = [destination / 'tests.txt', out / 'tests.txt']
        if operation == 'pack':
            invalid.append(Path(image))
        for path in invalid:
            try:
                remove(path)
                if operation == 'pack' and path == Path(image):
                    details.append(f'removed image {image} (if present)')
            except Exception as cleanup_error:
                details.append(f'could not remove {path}: {type(cleanup_error).__name__}: {cleanup_error}')
    message = f'{type(error).__name__}: {error}'
    if details:
        message += '; ' + '; '.join(details)
    # Malformed input can include newlines; keep every rejection on one line.
    print(f'gvisor-build-cache: {operation}: ' + ' '.join(message.splitlines()), file=sys.stderr)
    sys.exit(1)
print(f'gvisor-build-cache: {operation}: verified {len(names)} binaries')
PY
