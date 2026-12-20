#!/bin/bash
# Pack the static programs together with their sources and relink kit.
set -euo pipefail
tools=$(cd "$(dirname "$0")" && pwd)
out=$2
root=$1
mkdir -p "$root/source/tools/lkl"
cp "$tools/relink.sh" "$root/relink/"
cp "$tools/GPL-2.0" "$root/"
# Keep the asset digest out of its own archive.
python3 "$tools/lock.py" inputs > "$root/source/tools/lkl.lock"
python3 -B - "$root" "$out" "$tools" <<'PY'
import gzip
import hashlib
import re
import shutil
import sys
import tarfile
import tomllib
from pathlib import Path

root, out, tools = map(Path, sys.argv[1:])
sys.path.insert(0, str(tools))
from lock import BINS, FILES

src = root / "source"
for name in (*FILES.values(), "GPL-2.0"):
    shutil.copyfile(tools / name, src / "tools/lkl" / name)
inputs = tomllib.loads((src / "tools/lkl.lock").read_text())["inputs"]
for binary in BINS:
    test = binary.removeprefix("lkl-")
    for name in (f"bin/{binary}", f"relink/{test}-in.o"):
        if not (root / name).stat().st_size:
            sys.exit(f"empty {name}")
for name in ("relink/liblkl.a", "relink/tests-common-in.o", "source/kernel.config",
             "relink/wifi-probe-in.o", "relink/wifi-console-in.o",
             "relink/pump-in.o", "relink/wifi-ap-in.o", "relink/wifi-shim-in.o",
             "relink/wpa-in.a", "relink/libnl-3.a", "relink/libnl-genl-3.a",
             "relink/wifi-stack.o", "relink/file-control.o"):
    if not (root / name).stat().st_size:
        sys.exit(f"empty {name}")

for package, licence in (("wpa", "README"), ("libnl", "COPYING")):
    name = inputs[package + "_archive"]
    with (src / name).open("rb") as data:
        if hashlib.file_digest(data, "sha256").hexdigest() != inputs[package + "_sha256"]:
            sys.exit(f"wrong {package} source")
        data.seek(0)
        with tarfile.open(fileobj=data, mode="r:gz") as archive:
            text = archive.extractfile(name.removesuffix(".tar.gz") + "/" + licence).read()
            if not text:
                sys.exit(f"missing {package} licence")
            (root / (package + "-LICENSE")).write_bytes(text)

# A .dsc alone is not the source. Include and verify every referenced file.
for package in ("glibc", "libmd"):
    folder = src / package
    dsc, = folder.glob("*.dsc")
    version = (folder / "version").read_text().strip()
    fields = dsc.read_text().splitlines()
    if (f"Source: {package}" not in fields or
        f"Version: {version.removeprefix(package + '=')}" not in fields or
        not (folder / "copyright").stat().st_size):
        sys.exit(f"wrong source for {version}")
    entries = fields[fields.index("Checksums-Sha256:") + 1:]
    if not entries or not entries[0].startswith(" "):
        sys.exit(f"no checksums in {dsc}")
    for entry in entries:
        if not entry.startswith(" "):
            break
        digest, size, name = entry.split()
        path = folder / name
        with path.open("rb") as data:
            if path.stat().st_size != int(size) or hashlib.file_digest(data, "sha256").hexdigest() != digest:
                sys.exit(f"bad source file {name}")

with (src / "linux.tar").open("rb") as data:
    if hashlib.file_digest(data, "sha256").hexdigest() != inputs["source_sha256"]:
        sys.exit("wrong LKL source")
with tarfile.open(src / "linux.tar") as linux:
    for name in ("COPYING", "LICENSES/preferred/GPL-2.0", "LICENSES/preferred/LGPL-2.1"):
        content = linux.extractfile("linux/" + name).read()
        dest = root / Path(name).name
        if dest.name == "GPL-2.0" and content != dest.read_bytes():
            sys.exit("GPL text differs from upstream")
        dest.write_bytes(content)

patch, = (src / "tools/lkl").glob("0001-*.patch")
changed = re.findall(r"^\+\+\+ b/(.+)$", patch.read_text(), re.M)
wpa = re.findall(r"^\+\+\+ b/(.+)$", (src / "tools/lkl/wpa.patch").read_text(), re.M)
(root / "NOTICE").write_text(
    "LKL and Linux are distributed under GPL-2.0. See COPYING and GPL-2.0.\n"
    "Modified for Lumen, 2026-12-15, for no-IOMMU VFIO, DMA checks and tests\n"
    "Modified for Lumen, 2026-12-16, for VFIO teardown and igb MSI-X reporting.\n"
    "Modified for Lumen, 2026-12-20, for positional VFIO BAR I/O and zero default radios.\n"
    "Modified for Lumen, 2026-12-20, for held PCI binding and iwlwifi status and reset control.\n"
    "lkl-net is distributed under GPL-2.0-only. See source/tools/lkl/net.c.\n"
    + "\n".join(changed) + "\n"
    "lkl-wifi and the shared pump are GPL-2.0-only. See source/tools/lkl/.\n"
    "wpa_supplicant and hostapd are BSD-3-Clause. See wpa-LICENSE.\n"
    "Modified for Lumen, 2026-12-20, for host randomness, station events, hwsim fixtures and derivation wipes.\n"
    + "\n".join(wpa) + "\n"
    "libnl is LGPL-2.1. See libnl-LICENSE. The original archives are in source/.\n"
    "The programs statically link glibc under LGPL-2.1. See LGPL-2.1 and source/glibc.\n"
    "The NVMe and Wi-Fi checks use libmd. See source/libmd/copyright.\n"
    "To relink with a modified libc, install it in your compiler's search path,\n"
    "or replace libnl-3.a and libnl-genl-3.a in relink/ with compatible archives.\n"
    "Run bash relink.sh there to repeat the partial and final links and selftest.\n"
    "To rebuild, mount source/tools at /inputs and an output directory at /out in the\n"
    "locked amd64 builder, set SNAPSHOT from lkl.lock and run bash /inputs/lkl/build.sh.\n"
)
epoch = int(inputs["SOURCE_DATE_EPOCH"])
with out.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=epoch) as gz:
    with tarfile.open(fileobj=gz, mode="w|") as tar:
        for path in sorted(root.rglob("*"), key=str):
            if path.is_dir():
                continue
            info = tarfile.TarInfo(path.relative_to(root).as_posix())
            info.size = path.stat().st_size
            info.mtime = epoch
            info.mode = 0o755 if path.parent.name == "bin" or path.suffix == ".sh" else 0o644
            with path.open("rb") as data:
                tar.addfile(info, data)
PY
