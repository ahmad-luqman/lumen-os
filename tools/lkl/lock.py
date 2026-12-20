"""LKL's release identity, input checks and verified download (Python 3.11+)."""

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCK = HERE.parent / "lkl.lock"
FILES = {
    "patch": "0001-vfio-pci-no-IOMMU-path.patch",
    "fragment": "config.fragment",
    "build": "build.sh",
    "bundle": "bundle.sh",
    "relink": "relink.sh",
    "kunit": "kunit.c",
    "net": "net.c",
    "pump_c": "pump.c",
    "pump_h": "pump.h",
    "wifi_c": "wifi.c",
    "wifi_h": "wifi.h",
    "wifi_hooks_h": "wifi-hooks.h",
    "wifi_wpa_c": "wifi-wpa.c",
    "wifi_shim_c": "wifi-shim.c",
    "wifi_ap_c": "wifi-ap.c",
    "wifi_probe_c": "wifi-probe.c",
    "wifi_console_c": "wifi-console.c",
    "wpa_patch": "wpa.patch",
    "wpa_config": "wpa.config",
    "lock_script": "lock.py",
}
BINS = ("lkl-boot", "lkl-disk", "lkl-disk-vfio-pci", "lkl-kunit", "lkl-net", "lkl-wifi")
RELEASES = "https://github.com/ahmad-luqman/lumen-os/releases/download"


def sha256(path: Path) -> str:
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def tag(inputs: dict[str, str]) -> str:
    encoded = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
    # GitHub rejects bare 40- and 64-character hex refs.
    return f"lkl-{hashlib.sha256(encoded).hexdigest()}"


def refresh() -> None:
    """Update local file digests without changing the builder, source or asset pin."""
    text = LOCK.read_text()
    for key, name in FILES.items():
        text, count = re.subn(
            rf'^{key}_sha256 = "[^"]*"$',
            f'{key}_sha256 = "{sha256(HERE / name)}"',
            text,
            flags=re.MULTILINE,
        )
        if count != 1:
            raise ValueError(f"expected one {key}_sha256 in {LOCK}")
    LOCK.write_text(text)


def load(*, require_asset: bool = True) -> tuple[dict[str, str], str]:
    lock = tomllib.loads(LOCK.read_text())
    inputs = lock["inputs"]
    if not isinstance(inputs, dict):
        raise TypeError(f"expected [inputs] in {LOCK}")
    versions = {"wpa_version": r"[0-9]+\.[0-9]+", "libnl_version": r"[0-9]+\.[0-9]+\.[0-9]+"}
    for key, pattern in versions.items():
        value = inputs.get(key)
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError(f"invalid {key} in {LOCK}")
    patterns = {
        "commit": "[a-f0-9]{40}",
        "source_sha256": "[a-f0-9]{64}",
        "builder": r"debian:trixie@sha256:[a-f0-9]{64}",
        "snapshot": "[0-9]{8}T[0-9]{6}Z",
        "config": "defconfig",
        "wpa_sha256": "[a-f0-9]{64}",
        "libnl_sha256": "[a-f0-9]{64}",
        "wpa_archive": re.escape(f"wpa_supplicant-{inputs['wpa_version']}.tar.gz"),
        "libnl_archive": re.escape(f"libnl-{inputs['libnl_version']}.tar.gz"),
        "SOURCE_DATE_EPOCH": "[0-9]+",
        "KBUILD_BUILD_VERSION": "[0-9]+",
        "KBUILD_BUILD_TIMESTAMP": ".+",
        "KBUILD_BUILD_USER": ".+",
        "KBUILD_BUILD_HOST": ".+",
    }
    unknown = inputs.keys() - versions.keys() - patterns.keys() - {f"{key}_sha256" for key in FILES}
    if unknown:
        raise ValueError(f"unknown input {min(unknown)} in {LOCK}")
    for key, value in inputs.items():
        if not isinstance(value, str):
            raise TypeError(f"input {key} must be a string in {LOCK}")
    for key, name in FILES.items():
        if inputs.get(key + "_sha256") != sha256(HERE / name):
            raise ValueError(f"stale {key}_sha256 for {name} in {LOCK}")
    for key, pattern in patterns.items():
        if not re.fullmatch(pattern, inputs.get(key, "")):
            raise ValueError(f"invalid {key} in {LOCK}")
    # The corresponding-source bundle can rebuild itself with [inputs] alone.
    section = lock.get("asset", {})
    asset = section.get("sha256") if isinstance(section, dict) else None
    if (require_asset or "asset" in lock) and (
        not isinstance(asset, str) or not re.fullmatch("[a-f0-9]{64}", asset)
    ):
        raise ValueError(f"invalid asset sha256 in {LOCK}")
    return inputs, asset or ""


def fetch(path: Path, release: str, expected: str) -> None:
    if path.is_file() and sha256(path) == expected:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        download = Path(tmp) / path.name
        subprocess.run(
            ["curl", "-fLsS", "--retry", "3", "-o", download, f"{RELEASES}/{release}/{path.name}"],
            check=True,
        )
        if sha256(download) != expected:
            raise ValueError("LKL release asset sha256 mismatch")
        download.replace(path)


def stage(path: Path, dest: Path, release: str, expected: str) -> None:
    if not path.is_file():
        raise ValueError("missing LKL asset, run make deps-lkl or make lkl-build")
    # A concurrent build may replace path. Extract from the descriptor we hashed.
    with path.open("rb") as data:
        if hashlib.file_digest(data, "sha256").hexdigest() != expected:
            raise ValueError("LKL release asset sha256 mismatch")
        data.seek(0)
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "RELEASE").unlink(missing_ok=True)
        with tarfile.open(fileobj=data, mode="r|gz") as archive:
            for name in BINS:
                member = archive.next()
                while member is not None and member.name < "bin/" + name:
                    member = archive.next()
                if not member or member.name != "bin/" + name or not member.isfile():
                    raise ValueError(f"missing regular bin/{name}")
                with archive.extractfile(member) as src, (dest / name).open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                (dest / name).chmod(0o755)
    (dest / "RELEASE").write_text(f"{release} {expected}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["tag", "identity", "refresh", "inputs", "env", "fetch", "stage", "build"]
    )
    parser.add_argument("dest", type=Path, nargs="?")
    args = parser.parse_args()
    if args.action == "refresh":
        refresh()
    inputs, asset = load(require_asset=args.action in {"identity", "fetch", "stage"})
    release = tag(inputs)
    path = Path("build/lkl") / release / "lkl.tar.gz"
    if args.action in {"tag", "refresh"}:
        print(release)
    elif args.action == "identity":
        print(release, asset)
    elif args.action == "inputs":
        print("[inputs]")
        for key, value in sorted(inputs.items()):
            print(f"{key} = {json.dumps(value)}")
    elif args.action == "env":
        for key in (
            "commit",
            "config",
            "source_sha256",
            "wpa_version",
            "wpa_archive",
            "wpa_sha256",
            "libnl_version",
            "libnl_archive",
            "libnl_sha256",
            "SOURCE_DATE_EPOCH",
            "KBUILD_BUILD_TIMESTAMP",
            "KBUILD_BUILD_HOST",
            "KBUILD_BUILD_USER",
            "KBUILD_BUILD_VERSION",
        ):
            print(f"export {key}={shlex.quote(inputs[key])}")
    elif args.action == "fetch":
        fetch(path, release, asset)
    elif args.action == "stage":
        if not args.dest:
            parser.error("stage requires a destination")
        stage(path, args.dest, release, asset)
    elif args.action == "build":
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--platform",
                    "linux/amd64",
                    "-v",
                    f"{HERE}:/inputs/lkl:ro",
                    "-v",
                    f"{LOCK}:/inputs/lkl.lock:ro",
                    "-v",
                    f"{Path(tmp).resolve()}:/out",
                    "-e",
                    f"SNAPSHOT={inputs['snapshot']}",
                    inputs["builder"],
                    "bash",
                    "/inputs/lkl/build.sh",
                ],
                check=True,
            )
            os.replace(Path(tmp) / path.name, path)
        print(path)


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        tarfile.TarError,
        subprocess.CalledProcessError,
    ) as exc:
        raise SystemExit(f"lkl: {exc}") from exc
