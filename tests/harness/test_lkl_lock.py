"""Offline release checks, with tiny source archives and an intercepted downloader."""

import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import textwrap
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
from lumen_harness import BUILD_DIR, REPO_ROOT
from test_ci_config import ci_step

TOOLS = REPO_ROOT / "tools"
SPEC = importlib.util.spec_from_file_location("lkl_lock", TOOLS / "lkl/lock.py")
lock = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lock)
BINS = ["lkl-boot", "lkl-disk", "lkl-disk-vfio-pci", "lkl-kunit", "lkl-net", "lkl-wifi"]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_lkl_make_targets_use_project_python():
    output = subprocess.check_output(
        ["make", "-n", "deps-lkl", "lkl-build"], cwd=REPO_ROOT, text=True
    )
    assert [line for line in output.splitlines() if "lock.py" in line] == [
        "uv run --frozen python tools/lkl/lock.py fetch",
        "uv run --frozen python tools/lkl/lock.py build",
    ]


def test_lkl_lock_fields():
    inputs, asset = lock.load()
    assert list(lock.BINS) == sorted(BINS)
    assert inputs["commit"] == "642b93a78e92460fa95bb9fab0c9ed9565f3173d"
    assert re.fullmatch("[0-9a-f]{64}", inputs["source_sha256"])
    assert inputs["config"] == "defconfig"
    assert re.fullmatch(r"debian:trixie@sha256:[0-9a-f]{64}", inputs["builder"])
    assert re.fullmatch(r"\d{8}T\d{6}Z", inputs["snapshot"])
    assert re.fullmatch("[0-9a-f]{64}", asset)
    assert inputs["KBUILD_BUILD_TIMESTAMP"] == "Sat Dec 5 16:43:47 UTC 2026"
    assert inputs["SOURCE_DATE_EPOCH"] == "1796489027"
    assert inputs["KBUILD_BUILD_USER"] == "lumen"
    assert inputs["KBUILD_BUILD_HOST"] == "lkl"
    assert inputs["KBUILD_BUILD_VERSION"] == "1"
    env = cli(TOOLS, "env").stdout.splitlines()
    for key, value in {
        "wpa_version": "2.11",
        "libnl_version": "3.11.0",
        "wpa_archive": "wpa_supplicant-2.11.tar.gz",
        "libnl_archive": "libnl-3.11.0.tar.gz",
        "wpa_sha256": "912ea06f74e30a8e36fbb68064d6cdff218d8d591db0fc5d75dee6c81ac7fc0a",
        "libnl_sha256": "2a56e1edefa3e68a7c00879496736fdbf62fc94ed3232c0baba127ecfa76874d",
    }.items():
        assert inputs[key] == value and f"export {key}={value}" in env
    for key, file in {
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
        "wpa_config": "wpa.config",
        "wpa_patch": "wpa.patch",
        "lock_script": "lock.py",
    }.items():
        assert inputs[key + "_sha256"] == digest((TOOLS / "lkl" / file).read_bytes())


@pytest.fixture
def tools(tmp_path):
    here = tmp_path / "tools"
    shutil.copytree(TOOLS / "lkl", here / "lkl")
    shutil.copy(TOOLS / "lkl.lock", here)
    return here


def cli(tools: Path, *args, check=True):
    return subprocess.run(
        [sys.executable, tools / "lkl/lock.py", *args],
        cwd=tools.parent,
        capture_output=True,
        text=True,
        check=check,
    )


def test_input_only_tag(tools):
    path = tools / "lkl.lock"
    inputs = tomllib.loads(path.read_text())["inputs"]
    expected = "lkl-" + digest(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode())
    assert cli(tools, "tag").stdout.strip() == expected
    before = cli(tools, "inputs").stdout
    assert tomllib.loads(before) == {"inputs": inputs}
    path.write_text(
        path.read_text().split("[asset]")[0] + f'[asset]\nsha256 = "{digest(b"new")}"\n'
    )
    assert cli(tools, "tag").stdout.strip() == expected
    assert cli(tools, "inputs").stdout == before
    path.write_text(
        path.read_text().replace('KBUILD_BUILD_USER = "lumen"', 'KBUILD_BUILD_USER = "other"')
    )
    assert cli(tools, "tag").stdout.strip() != expected


def test_reject_stale_input(tools):
    pin = tomllib.loads((tools / "lkl.lock").read_text())
    fragment = tools / "lkl/config.fragment"
    fragment.write_text(fragment.read_text() + "CONFIG_MMU=y\n")
    result = cli(tools, "tag", check=False)
    assert result.returncode != 0 and "stale fragment_sha256" in result.stderr
    pin["inputs"]["fragment_sha256"] = digest(fragment.read_bytes())
    assert cli(tools, "refresh").stdout.strip() == lock.tag(pin["inputs"])
    assert tomllib.loads((tools / "lkl.lock").read_text()) == pin


@pytest.mark.parametrize("placeholder", ["TODO-LEAD", "PENDING"])
def test_reject_placeholder_pin(tools, placeholder):
    path = tools / "lkl.lock"
    pin = tomllib.loads(path.read_text())
    path.write_text(path.read_text().replace(pin["asset"]["sha256"], placeholder))
    result = cli(tools, "identity", check=False)
    assert result.returncode != 0 and "invalid asset sha256" in result.stderr


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("\n[inputs]", '\n[inputs]\n"gcc.version" = "14"', "unknown input gcc.version"),
        (
            'KBUILD_BUILD_VERSION = "1"',
            "KBUILD_BUILD_VERSION = 1",
            "input KBUILD_BUILD_VERSION must be a string",
        ),
        ("libnl-3.11.0.tar.gz", "libnl-3.10.0.tar.gz", "invalid libnl_archive"),
        ('wpa_version = "2.11"', 'wpa_version = "2x11"', "invalid wpa_version"),
        ('wpa_sha256 = "', 'wpa_sha256 = "z', "invalid wpa_sha256"),
        ('libnl_version = "3.11.0"', 'libnl_version = "3.11"', "invalid libnl_version"),
        ('libnl_sha256 = "', 'libnl_sha256 = "z', "invalid libnl_sha256"),
        ("wpa_supplicant-2.11.tar.gz", "wpa_supplicant-2.10.tar.gz", "invalid wpa_archive"),
        ('wpa_version = "2.11"', "", "invalid wpa_version"),
        ('libnl_version = "3.11.0"', "", "invalid libnl_version"),
        ('wpa_version = "2.11"', "wpa_version = 2.11", "invalid wpa_version"),
        ('libnl_version = "3.11.0"', "libnl_version = 3", "invalid libnl_version"),
    ],
    ids=[
        "unknown-key",
        "non-string",
        "archive",
        "version",
        "digest",
        "libnl-version",
        "libnl-digest",
        "wpa-archive",
        "missing-wpa",
        "missing-libnl",
        "numeric-wpa",
        "numeric-libnl",
    ],
)
def test_reject_unsupported_input(tools, old, new, message):
    path = tools / "lkl.lock"
    path.write_text(path.read_text().replace(old, new))
    result = cli(tools, "inputs", check=False)
    assert result.returncode != 0 and message in result.stderr


def test_docker_uses_pinned_builder(tools, tmp_path, monkeypatch):
    path = tools / "lkl.lock"
    inputs = tomllib.loads(path.read_text())["inputs"]
    image = "debian:trixie@sha256:" + digest(b"builder")
    path.write_text(path.read_text().replace(inputs["builder"], image))
    expected = cli(tools, "tag").stdout.strip()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(lock, "LOCK", path)
    monkeypatch.setattr(lock, "HERE", tools / "lkl")
    monkeypatch.setattr(sys, "argv", ["lock.py", "build"])

    def docker(args, *, check):
        assert check and args[:3] == ["docker", "run", "--rm"]
        assert args[-3:] == [image, "bash", "/inputs/lkl/build.sh"]
        assert args[args.index("--platform") + 1] == "linux/amd64"
        assert f"SNAPSHOT={inputs['snapshot']}" in args
        assert f"{path}:/inputs/lkl.lock:ro" in args
        assert f"{tools}/lkl:/inputs/lkl:ro" in args
        (out,) = (Path(arg.removesuffix(":/out")) for arg in args if arg.endswith(":/out"))
        (out / "lkl.tar.gz").write_bytes(b"built")

    monkeypatch.setattr(subprocess, "run", docker)
    lock.main()
    assert (tmp_path / "build/lkl" / expected / "lkl.tar.gz").read_bytes() == b"built"


def test_verify_asset_before_install(tools, tmp_path, monkeypatch):
    pin = tools / "lkl.lock"
    old = tomllib.loads(pin.read_text())["asset"]["sha256"]
    pin.write_text(pin.read_text().replace(old, digest(b"correct")))
    tag = cli(tools, "tag").stdout.strip()
    path = tmp_path / "build/lkl" / tag / "lkl.tar.gz"
    path.parent.mkdir(parents=True)
    curl = tmp_path / "curl"
    curl.write_text(
        """#!/bin/sh
set -eu
while [ "$1" != -o ]; do shift; done
echo "$3" >> calls
printf '%s' "$PAYLOAD" > "$2"
"""
    )
    curl.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("PAYLOAD", "corrupt")
    path.write_bytes(b"old")
    result = cli(tools, "fetch", check=False)
    assert result.returncode != 0 and "sha256 mismatch" in result.stderr
    assert path.read_bytes() == b"old"
    monkeypatch.setenv("PAYLOAD", "correct")
    cli(tools, "fetch")
    assert path.read_bytes() == b"correct"
    cli(tools, "fetch")
    calls = (tmp_path / "calls").read_text().splitlines()
    assert (
        calls
        == [f"https://github.com/ahmad-luqman/lumen-os/releases/download/{tag}/lkl.tar.gz"] * 2
    )


def put(archive, name, body):
    info = tarfile.TarInfo(name)
    info.size = len(body)
    archive.addfile(info, io.BytesIO(body))


NETWORK_CONFIG = {
    "CONFIG_NET=y",
    "CONFIG_NETDEVICES=y",
    "CONFIG_ETHERNET=y",
    "CONFIG_NET_VENDOR_INTEL=y",
    "CONFIG_IGB=y",
    "CONFIG_PACKET=y",
    "CONFIG_PCI=y",
    "CONFIG_PCI_MSI=y",
    "CONFIG_LKL_PCI_KUNIT_TEST=y",
}


def check_network_config(path, expected):
    with path.open("rb") as data:
        assert hashlib.file_digest(data, "sha256").hexdigest() == expected, "LKL sha256 mismatch"
        data.seek(0)
        with tarfile.open(fileobj=data, mode="r|gz") as archive:
            for member in archive:
                if member.name == "source/kernel.config":
                    assert member.isfile(), member.name
                    with archive.extractfile(member) as config:
                        lines = config.read().decode().splitlines()
                    for setting in NETWORK_CONFIG:
                        key = setting.removesuffix("=y")
                        assignments = [
                            line
                            for line in lines
                            if line.startswith(f"{key}=") or line == f"# {key} is not set"
                        ]
                        assert assignments == [setting], (
                            f"{member.name} requires exactly one {setting}"
                        )
                    return
    pytest.fail("missing source/kernel.config")


def check_fragment_and_release(tmp_path, build_dir, fragment):
    # build.sh checks every configuration setting in the fragment against the merged .config.
    fixture = tmp_path / "lkl.tar.gz"
    with tarfile.open(fixture, "w:gz") as archive:
        put(archive, "source/kernel.config", fragment)
    check_network_config(fixture, digest(fixture.read_bytes()))
    check_release(build_dir)


def check_release(build_dir):
    inputs, expected = lock.load()
    path = build_dir / "lkl" / lock.tag(inputs) / "lkl.tar.gz"
    required = (
        os.environ.get("GITHUB_WORKFLOW") == "LKL" or os.environ.get("LUMEN_LKL_REQUIRED") == "1"
    )
    if required or path.is_file():
        check_network_config(path, expected)


EXPECTED_NETWORK_CONFIG = [
    "CONFIG_NET=y",
    "CONFIG_NETDEVICES=y",
    "CONFIG_ETHERNET=y",
    "CONFIG_NET_VENDOR_INTEL=y",
    "CONFIG_IGB=y",
    "CONFIG_PACKET=y",
    "CONFIG_PCI=y",
    "CONFIG_PCI_MSI=y",
    "CONFIG_LKL_PCI_KUNIT_TEST=y",
]


def test_lkl_network_config(tmp_path):
    assert NETWORK_CONFIG == set(EXPECTED_NETWORK_CONFIG)
    check_fragment_and_release(tmp_path, BUILD_DIR, (TOOLS / "lkl/config.fragment").read_bytes())


@pytest.fixture
def network_build_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("LUMEN_LKL_REQUIRED", raising=False)
    monkeypatch.delenv("GITHUB_WORKFLOW", raising=False)
    return tmp_path / "build"


def test_lkl_network_config_rejects_incomplete_fragment(tmp_path, network_build_dir):
    fragment = (TOOLS / "lkl/config.fragment").read_bytes().replace(b"CONFIG_PACKET=y\n", b"")
    with pytest.raises(AssertionError, match="CONFIG_PACKET=y"):
        check_fragment_and_release(tmp_path, network_build_dir, fragment)


def test_lkl_network_config_rejects_wrong_release_sha(tmp_path, network_build_dir):
    inputs, _ = lock.load()
    path = network_build_dir / "lkl" / lock.tag(inputs) / "lkl.tar.gz"
    path.parent.mkdir(parents=True)
    config = "\n".join(EXPECTED_NETWORK_CONFIG).encode()
    with tarfile.open(path, "w:gz") as archive:
        put(archive, "source/kernel.config", config)
    with pytest.raises(AssertionError, match="sha256 mismatch"):
        check_fragment_and_release(tmp_path, network_build_dir, config)


REQUIRED_RELEASE_FLAGS = [("LUMEN_LKL_REQUIRED", "1"), ("GITHUB_WORKFLOW", "LKL")]


@pytest.mark.parametrize(
    ("flag", "value"), [pytest.param(None, None, id="optional"), *REQUIRED_RELEASE_FLAGS]
)
def test_lkl_network_config_checks_merged_release(network_build_dir, monkeypatch, flag, value):
    if flag is not None:
        monkeypatch.setenv(flag, value)
    inputs, _ = lock.load()
    path = network_build_dir / "lkl" / lock.tag(inputs) / "lkl.tar.gz"
    path.parent.mkdir(parents=True)
    fragment = "\n".join(EXPECTED_NETWORK_CONFIG).encode()
    merged = fragment.replace(b"CONFIG_IGB=y", b"CONFIG_IGB=m")
    with tarfile.open(path, "w:gz") as archive:
        put(archive, "source/tools/lkl/config.fragment", fragment)
        put(archive, "source/kernel.config", merged)
    expected = digest(path.read_bytes())
    monkeypatch.setattr(lock, "load", lambda: (inputs, expected))
    with pytest.raises(AssertionError, match="CONFIG_IGB=y"):
        check_release(network_build_dir)


@pytest.mark.parametrize(("flag", "value"), REQUIRED_RELEASE_FLAGS)
def test_lkl_network_config_requires_release(network_build_dir, monkeypatch, flag, value):
    monkeypatch.setenv(flag, value)
    with pytest.raises(FileNotFoundError, match=r"lkl\.tar\.gz"):
        check_release(network_build_dir)


def test_lkl_network_config_skips_missing_optional_release(network_build_dir):
    check_release(network_build_dir)


@pytest.mark.parametrize("setting", EXPECTED_NETWORK_CONFIG)
def test_lkl_network_config_requires_builtin(tmp_path, setting):
    path = tmp_path / "lkl.tar.gz"
    key = setting.removesuffix("=y")
    disabled = f"# {key} is not set"
    for replacement in (
        "",
        disabled,
        f"{key}=m",
        f"{setting}\n{disabled}",
        f"{setting}\n{key}=m",
        f"{setting}\n{setting}",
    ):
        lines = [replacement if line == setting else line for line in EXPECTED_NETWORK_CONFIG]
        with tarfile.open(path, "w:gz") as archive:
            put(archive, "source/kernel.config", "\n".join(lines).encode())
        with pytest.raises(AssertionError, match=setting):
            check_network_config(path, digest(path.read_bytes()))


def test_lkl_network_config_requires_verified_archive(tmp_path):
    path = tmp_path / "lkl.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        put(
            archive, "source/tools/lkl/config.fragment", "\n".join(EXPECTED_NETWORK_CONFIG).encode()
        )
    with pytest.raises(AssertionError, match="sha256 mismatch"):
        check_network_config(path, digest(b"wrong"))
    with pytest.raises(pytest.fail.Exception, match="missing source/kernel.config"):
        check_network_config(path, digest(path.read_bytes()))


WIFI_BUILTINS = [
    "WIRELESS",
    "CFG80211",
    "MAC80211",
    "MAC80211_HWSIM",
    "WLAN",
    "WLAN_VENDOR_INTEL",
    "IWLWIFI",
    "IWLMVM",
    "RFKILL",
    "FW_LOADER",
    "RUNTIME_TESTING_MENU",
    "TEST_FIRMWARE",
    "EVENTFD",
    "DEVTMPFS",
    "INET",
    "PACKET",
    "PROC_SYSCTL",
    "SYSCTL",
    "SYSFS",
    "PROC_FS",
    "PCI",
    "IGB",
    "BLK_DEV_NVME",
]


def _wifi_config(text):
    lines = text.splitlines()
    for key in [*WIFI_BUILTINS, "EXTRA_FIRMWARE"]:
        name = "CONFIG_" + key
        value = '""' if key == "EXTRA_FIRMWARE" else "y"
        assert [s for s in lines if s.startswith(name + "=") or s == f"# {name} is not set"] == [
            f"{name}={value}"
        ], name
    for key in ("MMU", "ACPI", "EFI", "FW_LOADER_USER_HELPER"):
        assert not any(s.startswith(f"CONFIG_{key}=") for s in lines), key


def test_lkl_wifi_fragment():
    config_lines = (TOOLS / "lkl/wpa.config").read_text().splitlines()
    assert sorted(config_lines) == sorted(
        [
            "CONFIG_MAIN=wifi-wpa",
            "CONFIG_DRIVER_NL80211=y",
            "CONFIG_LIBNL32=y",
            "CONFIG_AP=y",
            "CONFIG_ELOOP_POLL=y",
            "CONFIG_TLS=internal",
            "CONFIG_CRYPTO=internal",
            "CONFIG_INTERNAL_LIBTOMMATH=y",
            "CONFIG_NO_RANDOM_POOL=y",
            "CONFIG_NO_CONFIG_WRITE=y",
            "CONFIG_BACKEND=none",
            "CONFIG_NO_STDOUT_DEBUG=y",
        ]
    )
    fragment = (TOOLS / "lkl/config.fragment").read_text()
    _wifi_config(fragment)
    for name in WIFI_BUILTINS:
        for wrong in ("", f"CONFIG_{name}=m"):
            with pytest.raises(AssertionError, match=name):
                _wifi_config(fragment.replace(f"CONFIG_{name}=y\n", wrong + "\n"))
    for name in ("MMU", "ACPI", "EFI", "FW_LOADER_USER_HELPER"):
        with pytest.raises(AssertionError, match=name):
            _wifi_config(fragment + f"CONFIG_{name}=y\n")
    with pytest.raises(AssertionError, match="EXTRA_FIRMWARE"):
        _wifi_config(fragment.replace('FIRMWARE=""', 'FIRMWARE="blob"'))


def check_wifi_release(build_dir, tmp_path):
    inputs, expected = lock.load()
    path = build_dir / "lkl" / lock.tag(inputs) / "lkl.tar.gz"
    if not path.is_file() and all(os.getenv(k) != v for k, v in REQUIRED_RELEASE_FLAGS):
        pytest.skip("LKL release not staged (make deps-lkl)")
    check_wifi_archive(path, expected, tmp_path)


def check_wifi_archive(path, expected, tmp_path):
    symbols = {}
    config = None
    with path.open("rb") as data:
        assert hashlib.file_digest(data, "sha256").hexdigest() == expected
        data.seek(0)
        with tarfile.open(fileobj=data, mode="r|gz") as archive:
            for member in archive:
                if member.name == "source/kernel.config":
                    assert member.isfile()
                    config = archive.extractfile(member).read().decode()
                    break
                if member.name in ("relink/file-control.o", "relink/wifi-stack.o"):
                    assert member.isfile()
                    obj = tmp_path / Path(member.name).name
                    obj.write_bytes(archive.extractfile(member).read())
                    nm = shutil.which("x86_64-elf-nm") or "nm"
                    output = subprocess.check_output([nm, "--defined-only", obj], text=True)
                    symbols[obj.name] = {
                        line.split()[-1].split(".")[0] for line in output.splitlines() if line
                    }
    assert config
    _wifi_config(config)
    stack = symbols["wifi-stack.o"]
    for name in ("wpa_msg_register_cb", "__wrap_wpas_notify_state_changed", "wpa_config_read"):
        assert name in stack, f"missing stack symbol: {name}"
    assert "wpa_config_read_cred" in symbols["file-control.o"], "missing file-backend control"
    forbidden = {
        "wpa_printf",
        "wpa_hexdump_key",
        "wpa_debug_print_timestamp",
        "wpa_config_read_cred",
    }
    assert not (forbidden & stack), f"forbidden symbols: {forbidden & stack}"


def test_lkl_wifi_config(tmp_path):
    check_wifi_release(BUILD_DIR, tmp_path)


@pytest.mark.parametrize(("flag", "value"), REQUIRED_RELEASE_FLAGS)
def test_lkl_wifi_config_requires_release(network_build_dir, tmp_path, monkeypatch, flag, value):
    monkeypatch.setenv(flag, value)
    try:
        with pytest.raises(FileNotFoundError, match=r"lkl\.tar\.gz"):
            check_wifi_release(network_build_dir, tmp_path)
    except pytest.skip.Exception:
        pytest.fail(f"skipped although {flag}={value} requires the release")


def test_lkl_wifi_config_skips_missing_optional_release(network_build_dir, tmp_path):
    with pytest.raises(pytest.skip.Exception, match="release not staged"):
        check_wifi_release(network_build_dir, tmp_path)


@pytest.mark.parametrize(
    "defect",
    [
        None,
        "wpa_printf",
        "wpa_hexdump_key",
        "wpa_debug_print_timestamp",
        "wpa_config_read_cred",
        "missing-control",
        "wpa_msg_register_cb",
        "__wrap_wpas_notify_state_changed",
        "wpa_config_read",
    ],
)
def test_lkl_wifi_config_checks_symbols(network_build_dir, tmp_path, monkeypatch, defect):
    def obj(*names):
        # Keep the fixtures ELF even when the host compiler defaults to Mach-O.
        cc = ["cc"] if sys.platform != "darwin" else ["clang", "-target", "x86_64-linux-gnu"]
        path = tmp_path / "fixture.o"
        source = "".join(f"int {name};\n" for name in names)
        subprocess.run([*cc, "-x", "c", "-c", "-", "-o", path], input=source, text=True, check=True)
        return path.read_bytes()

    inputs, _ = lock.load()
    path = network_build_dir / "lkl" / lock.tag(inputs) / "lkl.tar.gz"
    path.parent.mkdir(parents=True)
    control = "wpa_config_read_cred"
    stack = ["wpa_msg_register_cb", "__wrap_wpas_notify_state_changed", "wpa_config_read"]
    if defect == "missing-control":
        control = "unrelated"
        reason = "missing file-backend control"
    elif defect in stack:
        stack.remove(defect)
        reason = f"missing stack symbol: {defect}"
    elif defect:
        stack.append(defect)
        reason = f"forbidden symbols: .*{defect}"
    with tarfile.open(path, "w:gz") as archive:
        put(archive, "relink/file-control.o", obj(control))
        put(archive, "relink/wifi-stack.o", obj(*stack))
        put(archive, "source/kernel.config", (TOOLS / "lkl/config.fragment").read_bytes())
    expected = digest(path.read_bytes())
    monkeypatch.setattr(lock, "load", lambda: (inputs, expected))
    try:
        if defect is None:
            check_wifi_release(network_build_dir, tmp_path)
        else:
            with pytest.raises(AssertionError, match=reason):
                check_wifi_release(network_build_dir, tmp_path)
    except pytest.skip.Exception:
        pytest.fail("skipped a staged Wi-Fi symbol fixture")


WIFI_KIT = (
    "pump-in.o",
    "wifi-ap-in.o",
    "wifi-shim-in.o",
    "wifi-probe-in.o",
    "wifi-console-in.o",
    "wpa-in.a",
    "libnl-3.a",
    "libnl-genl-3.a",
    "wifi-stack.o",
    "file-control.o",
)


@pytest.fixture
def release(tools, tmp_path):
    root = tmp_path / "release"
    src = root / "source"
    for directory in (src, root / "bin", root / "relink"):
        directory.mkdir(parents=True)
    for name in BINS:
        (root / "bin" / name).write_text(name)
        (root / "relink" / (name.removeprefix("lkl-") + "-in.o")).write_text(name)
    (root / "relink/tests-common-in.o").write_bytes(b"common")
    (root / "relink/liblkl.a").write_bytes(b"archive")
    (src / "kernel.config").write_bytes(b"kernel")
    with tarfile.open(src / "linux.tar", "w") as linux:
        put(linux, "linux/COPYING", b"upstream")
        put(linux, "linux/LICENSES/preferred/GPL-2.0", (tools / "lkl/GPL-2.0").read_bytes())
        put(linux, "linux/LICENSES/preferred/LGPL-2.1", b"lesser")
    path = tools / "lkl.lock"
    source = tomllib.loads(path.read_text())["inputs"]["source_sha256"]
    path.write_text(path.read_text().replace(source, digest((src / "linux.tar").read_bytes())))
    for name in WIFI_KIT:
        (root / "relink" / name).write_text(name)
    pins = tomllib.loads(path.read_text())["inputs"]
    for key, licence in (("wpa", "README"), ("libnl", "COPYING")):
        archive = src / pins[key + "_archive"]
        with tarfile.open(archive, "w:gz") as tar:
            put(tar, archive.name.removesuffix(".tar.gz") + "/" + licence, key.encode())
        path.write_text(
            path.read_text().replace(pins[key + "_sha256"], digest(archive.read_bytes()))
        )
    for package in ("glibc", "libmd"):
        folder = src / package
        folder.mkdir()
        (folder / "version").write_text(f"{package}=1")
        (folder / "copyright").write_text(f"{package} notices")
        files = []
        for suffix in ("orig.tar.xz", "debian.tar.xz"):
            file = folder / f"{package}_1.{suffix}"
            body = file.name.encode()
            file.write_bytes(body)
            files.append(f" {digest(body)} {len(body)} {file.name}\n")
        (folder / f"{package}_1.dsc").write_text(
            f"Source: {package}\nVersion: 1\nChecksums-Sha256:\n" + "".join(files)
        )
    return root


def bundle(tools, release, out, *, check=True):
    return subprocess.run(
        ["bash", tools / "lkl/bundle.sh", release, out],
        capture_output=True,
        text=True,
        check=check,
    )


def test_corresponding_source_and_relink_bundle(tools, release, tmp_path):
    out = tmp_path / "lkl.tar.gz"
    path = tools / "lkl.lock"
    pin = tomllib.loads(path.read_text())
    tag = cli(tools, "tag").stdout.strip()
    bundle(tools, release, out)
    original = out.read_bytes()
    path.write_text(path.read_text().replace(pin["asset"]["sha256"], digest(original)))
    assert cli(tools, "identity").stdout == f"{tag} {digest(original)}\n"
    bundle(tools, release, out)
    assert out.read_bytes() == original
    os.utime(release / "relink/liblkl.a", (1, 1))
    bundle(tools, release, out)
    assert out.read_bytes() == original
    with tarfile.open(out) as archive:
        assert archive.getnames() == sorted(archive.getnames())
        assert {member.mtime for member in archive} == {1796489027}

        def read(name):
            return archive.extractfile(name).read()

        assert read("GPL-2.0") == (tools / "lkl/GPL-2.0").read_bytes()
        assert read("source/tools/lkl/GPL-2.0") == read("GPL-2.0")
        assert read("source/kernel.config") == b"kernel"
        assert b"GNU GENERAL PUBLIC LICENSE" in read("GPL-2.0")
        assert read("COPYING") == b"upstream"
        assert read("LGPL-2.1") == b"lesser"
        assert b"glibc under LGPL-2.1" in read("NOTICE")
        assert read("source/linux.tar") == (release / "source/linux.tar").read_bytes()
        bundled = tomllib.loads(read("source/tools/lkl.lock").decode())
        assert bundled == {"inputs": pin["inputs"]}
        assert cli(release / "source/tools", "tag").stdout.strip() == tag
        for package in ("glibc", "libmd"):
            assert read(f"source/{package}/copyright") == f"{package} notices".encode()
            for suffix in ("dsc", "orig.tar.xz", "debian.tar.xz"):
                name = f"source/{package}/{package}_1.{suffix}"
                assert read(name) == (release / name).read_bytes()
        for name in lock.FILES.values():
            assert read("source/tools/lkl/" + name) == (tools / "lkl" / name).read_bytes()
        patch = read("source/tools/lkl/0001-vfio-pci-no-IOMMU-path.patch")
        changes = patch.split(b"diff --git ")[1:]
        assert b"+++ b/drivers/net/ethernet/intel/igb/igb_main.c" in patch
        assert b"lkl_vfio_irqs" in patch and b"lkl_vfio_stop_error" in patch
        assert b"lkl-net" in read("NOTICE")
        assert digest(read("source/tools/lkl/net.c")) == pin["inputs"]["net_sha256"]
        assert b"+++ b/tools/lkl/Targets" in patch
        assert b"+LDLIBS_tests/disk-vfio-pci-y += -lmd" in patch
        for key in ("wpa", "libnl"):
            assert read(key + "-LICENSE") == key.encode()
            assert (
                digest(read("source/" + pin["inputs"][key + "_archive"]))
                == pin["inputs"][key + "_sha256"]
            )
        for name in WIFI_KIT:
            assert read("relink/" + name) == name.encode()
        for name in re.findall(
            rb"^\+\+\+ b/(.+)$", read("source/tools/lkl/wpa.patch"), re.MULTILINE
        ):
            assert name in read("NOTICE").splitlines()
        described = patch.split(b"Modified files:\n", 1)[1].split(b"\n\n", 1)[0].splitlines()
        assert described == [change.split()[0][2:] for change in changes]
        assert len(described) == 18
        for src in ("iwl-drv.c", "iwl-trans.c", "pcie/gen1_2/trans.c", "fw/pnvm.c", "mvm/fw.c"):
            assert f"drivers/net/wireless/intel/iwlwifi/{src}".encode() in described
        assert b"arch/lkl/include/asm/io.h" in described
        assert b"drivers/net/wireless/virtual/mac80211_hwsim.c" in described
        for change in changes:
            assert change.split()[0][2:] in read("NOTICE").splitlines()
            date = b"2026-12-16" if change.startswith(b"a/drivers/net/") else b"2026-12-15"
            if change.startswith((b"a/arch/lkl/include/asm/io.h ", b"a/drivers/net/wireless/")):
                date = b"2026-12-20"
            assert re.search(rb"^\+(?:/\*|#) Modified for Lumen, " + date, change, re.MULTILINE)
            assert date in read("NOTICE")
        assert read("relink/liblkl.a") == b"archive"
        assert read("relink/tests-common-in.o") == b"common"
        link = read("relink/relink.sh")
        assert b"x86_64-linux-gnu-gcc -static" in link
        assert b"tests-common-in.o liblkl.a" in link and b"-lrt -lpthread" in link
        assert b"-lmd" in link
        assert b"x86_64-linux-gnu-ld -r" in link and b"../bin/lkl-wifi --selftest" in link
        assert b"wifi-probe-in.o wifi-console-in.o" in link
        assert b"libnl-genl-3.a libnl-3.a" in link and b"wifi-shim-in.o" in link
        assert re.search(rb"^for test in .*\bnet\b.*; do$", link, re.MULTILINE)
        build = read("source/tools/lkl/build.sh")
        assert (
            b"for unit in kunit net pump wifi wifi-ap wifi-shim wifi-probe wifi-console; do"
            in build
        )
        assert b'"$tools/$unit.c" -o "$kit/$unit-in.o"' in build
        for name in BINS:
            assert read("bin/" + name) == name.encode()
            assert read("relink/" + name[4:] + "-in.o") == name.encode()
    for key in ("wpa", "libnl"):
        archive_path = release / "source" / pin["inputs"][key + "_archive"]
        saved = archive_path.read_bytes()
        archive_path.write_bytes(saved + b"wrong")
        result = bundle(tools, release, out, check=False)
        assert result.returncode and f"wrong {key} source" in result.stderr
        archive_path.write_bytes(saved)
    dest = tmp_path / "opt/lkl"
    lock.stage(out, dest, tag, digest(original))
    assert sorted(p.name for p in dest.iterdir()) == ["RELEASE", *BINS]
    assert (dest / "RELEASE").read_text() == f"{tag} {digest(original)}\n"
    for name in BINS:
        assert os.access(dest / name, os.X_OK) and (dest / name).read_text() == name


@pytest.mark.parametrize("name", ["bin/lkl-wifi", "relink/wifi-in.o"])
def test_wifi_bundle_rejects_empty_binary(tools, release, tmp_path, name):
    (release / name).write_bytes(b"")
    result = bundle(tools, release, tmp_path / "bad.tar.gz", check=False)
    assert result.returncode and f"empty {name}" in result.stderr


@pytest.mark.parametrize("name", WIFI_KIT)
def test_wifi_bundle_requires_object(tools, release, tmp_path, name):
    (release / "relink" / name).unlink()
    result = bundle(tools, release, tmp_path / "bad.tar.gz", check=False)
    assert result.returncode and name in result.stderr


@pytest.mark.parametrize(("key", "licence"), [("libnl", "COPYING"), ("wpa", "README")])
def test_wifi_bundle_requires_licence(tools, release, tmp_path, key, licence):
    path = tools / "lkl.lock"
    pins = tomllib.loads(path.read_text())["inputs"]
    source = release / "source" / pins[key + "_archive"]
    with tarfile.open(source, "w:gz") as archive:
        put(archive, source.name.removesuffix(".tar.gz") + "/" + licence, b"")
    path.write_text(path.read_text().replace(pins[key + "_sha256"], digest(source.read_bytes())))
    result = bundle(tools, release, tmp_path / "bad.tar.gz", check=False)
    assert result.returncode and f"missing {key} licence" in result.stderr


@pytest.mark.parametrize("package", ["glibc", "libmd"])
def test_corrupt_debian_source_refused(tools, release, tmp_path, package):
    source = release / "source" / package / f"{package}_1.debian.tar.xz"
    source.write_bytes(b"X" + source.read_bytes()[1:])
    result = bundle(tools, release, tmp_path / "bad.tar.gz", check=False)
    assert result.returncode != 0 and f"bad source file {source.name}" in result.stderr


def test_substituted_linux_tarball_refused(tools, release, tmp_path):
    with tarfile.open(release / "source/linux.tar", "a") as linux:
        put(linux, "linux/extra", b"unverified")
    result = bundle(tools, release, tmp_path / "bad.tar.gz", check=False)
    assert result.returncode != 0 and "wrong LKL source" in result.stderr


def test_wrong_debian_version_refused(tools, release, tmp_path):
    dsc = release / "source/glibc/glibc_1.dsc"
    dsc.write_text(dsc.read_text().replace("Version: 1", "Version: 2"))
    result = bundle(tools, release, tmp_path / "bad.tar.gz", check=False)
    assert result.returncode != 0 and "wrong source for glibc=1" in result.stderr


def test_stage_cli_checks_pin(tools, release, tmp_path):
    tag = cli(tools, "tag").stdout.strip()
    path = tmp_path / "build/lkl" / tag / "lkl.tar.gz"
    path.parent.mkdir(parents=True)
    bundle(tools, release, path)
    dest = tmp_path / "bin"
    result = cli(tools, "stage", dest, check=False)
    assert result.returncode != 0 and "sha256 mismatch" in result.stderr
    assert not dest.exists()
    pin = tools / "lkl.lock"
    old = tomllib.loads(pin.read_text())["asset"]["sha256"]
    pin.write_text(pin.read_text().replace(old, digest(path.read_bytes())))
    cli(tools, "stage", dest)
    assert (dest / "RELEASE").read_text() == cli(tools, "identity").stdout


def test_stage_uses_verified_descriptor(tmp_path, monkeypatch):
    path = tmp_path / "lkl.tar.gz"
    other = tmp_path / "other.tar.gz"
    for file in (path, other):
        with tarfile.open(file, "w:gz") as archive:
            for name in BINS:
                put(archive, f"bin/{name}", file.name.encode())
    file_digest = hashlib.file_digest

    def replace_after_hash(data, algorithm):
        result = file_digest(data, algorithm)
        other.replace(path)
        return result

    monkeypatch.setattr(hashlib, "file_digest", replace_after_hash)
    dest = tmp_path / "bin"
    lock.stage(path, dest, lock.tag({}), digest(path.read_bytes()))
    assert not other.exists()
    assert all((dest / name).read_text() == path.name for name in BINS)


def test_stage_rejects_corruption_and_symlinks(tmp_path):
    path = tmp_path / "lkl.tar.gz"
    dest = tmp_path / "bin"
    with tarfile.open(path, "w:gz") as archive:
        link = tarfile.TarInfo("bin/lkl-boot")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../unexpected"
        archive.addfile(link)
    with pytest.raises(ValueError, match="sha256 mismatch"):
        lock.stage(path, dest, lock.tag({}), digest(b"wrong"))
    with pytest.raises(ValueError, match="missing regular bin/lkl-boot"):
        lock.stage(path, dest, lock.tag({}), digest(path.read_bytes()))
    assert not list(dest.iterdir())


RELEASE_TAG = "lkl-" + digest(b"inputs")


UV_TAG_STUB = """
uv() {
    [[ $# == 5 && "$*" == "run --frozen python tools/lkl/lock.py tag" ]] || exit 2
    echo "$EXPECTED_TAG"
}
"""


def workflow_script(step):
    return textwrap.dedent(step.split("run: |\n", 1)[1])


def check_required_report(tmp_path, script, filename, required):
    assert f"--junitxml=build/{filename}" in script
    check = script.split("python - <<'PY'\n")[1].split("\nPY")[0]
    report = tmp_path / "build" / filename
    report.parent.mkdir()
    for skipped in [None, *required]:
        cases = "".join(
            f'<testcase name="{name}">{"<skipped/>" if name == skipped else ""}</testcase>'
            for name in required
        )
        report.write_text(f"<testsuite>{cases}</testsuite>")
        result = subprocess.run(
            [sys.executable, "-c", check], cwd=tmp_path, capture_output=True, check=False
        )
        assert (result.returncode == 0) == (skipped is None), (skipped, result.stderr)


def test_lkl_required_harness(tmp_path):
    script = workflow_script(ci_step("tests/harness/test_lkl_lock.py", "scenarios", "lkl.yml"))
    required = [
        "test_lkl_network_config",
        "test_lkl_wifi_config",
        "test_lkl_wifi_config_requires_release[GITHUB_WORKFLOW-LKL]",
        "test_lkl_wifi_config_checks_symbols[None]",
        "test_wifi_firmware_pins",
        "test_wifi_firmware_schema",
        "test_wifi_firmware_cache_recovery",
        "test_wifi_iso_entries",
    ]
    check_required_report(tmp_path, script, "lkl-harness.xml", required)


def test_lkl_required_guests(tmp_path):
    script = workflow_script(ci_step("LUMEN_LKL_REQUIRED=1", "scenarios", "lkl.yml"))
    required = {
        "test_lkl_boot_and_disk",
        "test_lkl_pci_kunit",
        "test_igb_passthrough_network",
        "test_igb_passthrough_network_kill_and_reuse",
        "test_igb_positional_io",
        "test_wifi_boot_modules",
        "test_wifi_shim",
        "test_wifi_assoc",
        "test_wifi_dhcp",
        "test_wifi_interrupt",
        "test_wifi_reconnect",
        "test_wifi_kill_and_reuse",
        "test_wifi_firmware_order",
        "test_wifi_prompt",
    }
    assert set(re.findall(r"tests/scenarios/test_lkl.py::(\w+)", script)) == required
    check_required_report(tmp_path, script, "lkl-guests.xml", required)


@pytest.mark.parametrize("exists", [True, False])
def test_lkl_release_check(tmp_path, exists):
    script = workflow_script(ci_step("id: pin", "build", "lkl.yml"))
    stubs = (
        UV_TAG_STUB
        + """
    gh() {
        [[ $# == 5 && "$1" == api && "$2" == --paginate &&
           "$3" == repos/owner/lumen/releases && "$4" == --jq && "$5" == '.[].tag_name' ]] || exit 2
        echo "$LISTED"
    }
    """
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "EXPECTED_TAG": RELEASE_TAG,
        "GITHUB_REPOSITORY": "owner/lumen",
        "LISTED": RELEASE_TAG
        if exists
        else f"{RELEASE_TAG.removeprefix('lkl-')}\n{RELEASE_TAG}-old",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": "output",
    }
    subprocess.run(["/bin/bash", "-ec", stubs + script], cwd=tmp_path, env=env, check=True)
    outputs = dict(line.split("=", 1) for line in (tmp_path / "output").read_text().splitlines())
    assert outputs["tag"] == RELEASE_TAG
    assert (outputs.get("exists") == "true") == exists


def test_lkl_release_create(tmp_path):
    step = ci_step("gh release create", "publish", "lkl.yml")
    [binding] = re.findall(r"^          TAG: (.+)$", step, re.MULTILINE)
    tag = binding.replace("${{ needs.build.outputs.tag }}", RELEASE_TAG)
    script = workflow_script(step)
    stubs = """
    sha256sum() { echo checksum; }
    tee() { :; }
    gh() { printf '%s\\n' "$@" > args; }
    """
    subprocess.run(
        ["/bin/bash", "-ec", stubs + script],
        cwd=tmp_path,
        env={"PATH": str(tmp_path), "TAG": tag},
        check=True,
    )
    assert (tmp_path / "args").read_text().splitlines()[:3] == ["release", "create", RELEASE_TAG]


@pytest.mark.parametrize(
    ("status", "fetch_exit", "target", "success"),
    [
        (404, 0, "lkl-build", True),
        (200, 0, "deps-lkl", True),
        (200, 1, "deps-lkl", False),
        (503, 0, "", False),
    ],
)
def test_ci_builds_only_unpublished_releases(tmp_path, status, fetch_exit, target, success):
    script = workflow_script(ci_step("id: lkl-fetch\n", "ci"))
    # Run the actual conditional with only shell functions on the search path.
    stubs = (
        UV_TAG_STUB
        + """
    curl() { echo "${!#}" > url; echo "$STATUS"; }
    make() { echo "$1" >> calls; if [[ "$1" == deps-lkl ]]; then return "$FETCH_EXIT"; fi; }
    """
    )
    result = subprocess.run(
        ["/bin/bash", "-e", "-c", stubs + script],
        cwd=tmp_path,
        env={
            "PATH": str(tmp_path),
            "STATUS": str(status),
            "FETCH_EXIT": str(fetch_exit),
            "EXPECTED_TAG": RELEASE_TAG,
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_REPOSITORY": "owner/lumen",
        },
        check=False,
    )
    assert (tmp_path / "url").read_text().splitlines() == [
        f"https://api.github.com/repos/owner/lumen/releases/tags/{RELEASE_TAG}"
    ]
    calls = tmp_path / "calls"
    assert (calls.read_text().strip() if calls.exists() else "") == target
    assert (result.returncode == 0) == success


@pytest.fixture
def scenario():
    spec = importlib.util.spec_from_file_location(
        "lkl_scenario", REPO_ROOT / "tests/scenarios/test_lkl.py"
    )
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)
    return scenario


def test_wifi_waits_fail_fast(scenario, tmp_path):
    # Exercise the guest shell helpers without starting the pump or sending signals.
    (tmp_path / "wifi.sh").write_text(scenario._WIFI_SCRIPT)
    (tmp_path / "pump").mkdir()
    (tmp_path / "net").write_text("link=up lease=active\n")

    def run_wait(log, command, pages=1):
        (tmp_path / "log").write_text(log)
        (tmp_path / "pump/statm").write_text(f"{pages} 0 0 0 0 0 0\n")
        result = subprocess.run(
            [
                "/bin/sh",
                "-eu",
                "-c",
                "kill() { :; }\n. ./wifi.sh\npid=pump\n" + command,
                "wifi.sh",
                "reconnect",
                "42",
            ],
            env={"WF0_HELPERS_ONLY": "1", "LOG": "log", "NET": "net", "STATM_DIR": "."},
            check=False,
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert result.returncode == 1, result
        return result.stdout.splitlines()[-1]

    old = "lkl-wifi: up generation=3\nlkl-wifi: down\n"
    for reason in ("auth failed", "FAIL x (-5)", "interrupted"):
        log = old + f"lkl-wifi: {reason}\n"
        assert run_wait(log, "lease") == f"WF0-failed lkl-wifi: {reason}"
    assert run_wait(old, "lease", pages=0) == "WF0-failed lkl-wifi exited"
    # An active lease cannot make the pre-down marker current.
    new = old + "lkl-wifi: up generation=7\n"
    assert run_wait(old, 'scan; fail "up=$up"') == "WF0-failed up="
    assert run_wait(new, 'lease; fail "up=$up"') == "WF0-failed up=7"
    assert run_wait(new, "expected=/up; scan") == "WF0-failed unexpected link change"
    assert run_wait(new, "fixed=3; check") == "WF0-failed link changed during rekey"


def test_wifi_reconnect_evidence(scenario):
    lease = "192.0.2.2/24 router none dns none"
    scenario._wifi_records("live", [lease])
    scenario._wifi_records("finished", ["deconfigured"])
    for phase, bad in [
        ("fresh", []),
        ("live", [lease, lease]),
        ("down", [lease]),
        ("gtk", [lease]),
        ("ptk", ["deconfigured"]),
    ]:
        with pytest.raises(AssertionError):
            scenario._wifi_records(phase, bad)
    assoc = (
        "lkl-wifi: scan akm=PSK mfpc=1 mfpr=0 beacon=probe=m3 retries=32,32\n"
        "lkl-wifi: COMPLETED WPA2-PSK CCMP pmf=1 peer_pmf=1 authorized=1 "
        "nl80211 tx=2 rx=3 ap_tx=3 ap_rx=2\n"
        "lkl-wifi: tap=eth0 mac=02:00:00:**:**:00 addresses=none aggregation=off\n"
    )
    transition = assoc.replace("akm=PSK", "akm=PSK,SAE")
    scenario._association(transition, True)
    for bad in (
        transition.replace("pmf=1 peer", "pmf=0 peer"),
        transition.replace("peer_pmf=1", "peer_pmf=0"),
    ):
        with pytest.raises(AssertionError):
            scenario._association(bad, True)
    first = assoc + "lkl-wifi: up generation=2\nlkl-wifi: joined=2 tx=1 rx=0\n" + assoc
    first += "lkl-wifi: up generation=4\n"
    held = first + "lkl-wifi: holding body after 32768\n"
    scenario._wifi_log(held, "kill")
    for extra in (
        "joined=2 tx=1 rx=1",
        "map=empty halted=1",
        "FAIL x (EIO)",
        "interrupted",
        "peer=AA:11:22:33:44:55",
        "peer=AA-11-22-33-44-55",
        "peer=AA1122334455",
        "dump=AA 11 22  33 44 55 66",
    ):
        with pytest.raises(AssertionError):
            scenario._wifi_log(held + f"lkl-wifi: {extra}\n", "kill")
    close = (
        "lkl-wifi: capture discover=1 offer=1 request=1 ack=1 tcp=1 reply=1\n"
        "lkl-wifi: joined=2 tx=1 rx=1\n"
    )
    log = (
        first + "lkl-wifi: rekeys=1 gtk=1 ptk=0 generation=4\n"
        "lkl-wifi: rekeys=2 gtk=1 ptk=1 generation=4\n"
        + close
        + "lkl-wifi: down\n"
        + assoc
        + "lkl-wifi: up generation=6\n"
        + close
        + "lkl-wifi: map=empty halted=1\n"
    )
    scenario._wifi_log(log, "reconnect")
    dhcp = log.split("lkl-wifi: down\n")[1]
    scenario._wifi_log(dhcp, "dhcp")
    interrupted = "lkl-wifi: interrupted\n"
    clean = "lkl-wifi: map=empty halted=1\n"
    for ending in (
        "",
        interrupted * 2,
        interrupted + clean,
        interrupted + "lkl-wifi: FAIL stop (EIO)",
    ):
        with pytest.raises(AssertionError):
            scenario._wifi_log(dhcp.replace(clean, ending), "interrupt")
    scenario._wifi_log(dhcp.replace(clean, interrupted), "interrupt")
    with pytest.raises(AssertionError):
        scenario._wifi_log(log, "dhcp")
    for bad in (
        log.replace("discover=1", "discover=0", 1),
        log.replace("tap=eth0", "tap=wrong"),
        log.replace("02:00:00:**:**:00", "02:00:00:ff:ff:00", 1),
        log.replace("ptk=1 generation=4", "ptk=1 generation=5"),
        log.replace("up generation=6", "up generation=4"),
    ):
        with pytest.raises(AssertionError):
            scenario._wifi_log(bad, "reconnect")


@pytest.mark.parametrize(
    "bad",
    [
        "garbage state=open",
        "state=open junk",
        "state=free state=open",
        "state=quarantined:bad=value",
    ],
)
def test_passthrough_sample_requires_complete_unique_fields(scenario, bad):
    prefix = f"noiommu-0 {scenario.IGB_BDF} "
    good = prefix + "state=open vectors=[64, 65] block=held"
    assert scenario._sample(good, scenario.IGB_BDF) == {
        "state": "open",
        "vectors": "[64, 65]",
        "block": "held",
    }
    with pytest.raises(AssertionError):
        scenario._sample(prefix + bad, scenario.IGB_BDF)


def test_passthrough_sample_quarantine_reason(scenario):
    line = (
        f"noiommu-0 {scenario.IGB_BDF} state=quarantined:unreadable MSI-X capability "
        "bus_master=unknown vectors=[64, 65] block=leaked"
    )
    assert scenario._sample(line, scenario.IGB_BDF) == {
        "state": "quarantined:unreadable MSI-X capability",
        "bus_master": "unknown",
        "vectors": "[64, 65]",
        "block": "leaked",
    }


def test_igb_kill_traffic_file(scenario, tmp_path, monkeypatch):
    def stop_at_launch(*args, **kwargs):
        raise RuntimeError("guest launch")

    monkeypatch.setattr(scenario, "run", stop_at_launch)
    guest = SimpleNamespace(output="")
    net = SimpleNamespace(web=tmp_path)
    with pytest.raises(RuntimeError, match="guest launch"):
        scenario._igb_pass(guest, net, "first.bin", {}, "", kill=True)
    traffic = (tmp_path / "traffic.bin").stat()
    assert traffic.st_size == 1 << 30
    assert traffic.st_blocks == 0


def test_igb_kill_requires_live_incomplete_traffic(scenario, tmp_path, monkeypatch):
    monkeypatch.setattr(scenario, "debugfs", lambda *args, **kwargs: None)
    scenario._igb_script(tmp_path, tmp_path / "disk")
    script = (tmp_path / "igb.sh").read_text()
    # Run the guest's kill branch with scripted child state and no real signals.
    branch = script.split("traffic=$!", 1)[1].split("\nelse", 1)[0]
    branch = branch.replace("/tmp/traffic.bin", "traffic.bin").replace("/proc/$traffic/", "")
    stubs = """
pid=pump
traffic=wget
reaped=no
kill() {
    echo "$*" >> calls
    if test "$*" = "-0 wget"; then test "$alive" = yes; fi
}
wait() { echo "wait $1" >> calls; reaped=yes; return "$child_status"; }
stat() {
    echo stat >> calls
    if test "$reaped" = yes; then echo "$length"; else echo 42; fi
}
"""

    def check(size, alive, status, pages=1):
        (tmp_path / "traffic.bin").write_bytes(b"x" if size else b"")
        (tmp_path / "statm").write_text(f"{pages} 0 0 0 0 0 0\n")
        (tmp_path / "calls").write_text("")
        result = subprocess.run(
            ["/bin/sh", "-eu", "-c", stubs + branch],
            check=False,
            cwd=tmp_path,
            env={"length": str(size), "alive": alive, "child_status": str(status)},
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result, (tmp_path / "calls").read_text().splitlines()

    killed = ["-0 wget", "-9 pump", "-9 wget", "wait wget", "stat"]
    # wget can finish writing the file and still be killed before it exits.
    result, calls = check(1 << 30, "yes", 137)
    assert result.returncode and calls == killed
    result, calls = check((1 << 30) - 1, "yes", 137)
    assert result.returncode == 0 and calls == killed
    for size, alive, pages in [(0, "no", 0), (42, "no", 1), (42, "yes", 0)]:
        result, calls = check(size, alive, 7, pages)
        assert result.returncode == 7 and "traffic_exit=7" in result.stdout
        assert "-9 pump" not in calls
    result, calls = check(42, "yes", 0)
    assert result.returncode and "-9 pump" in calls


@pytest.mark.parametrize("required", [False, True])
def test_image_requires_current_release_and_executables(tmp_path, monkeypatch, required, scenario):
    if required:
        monkeypatch.setenv("LUMEN_LKL_REQUIRED", "1")
        unavailable = pytest.fail.Exception
    else:
        monkeypatch.delenv("LUMEN_LKL_REQUIRED", raising=False)
        unavailable = pytest.skip.Exception
    identity = cli(TOOLS, "identity").stdout
    tag, asset_digest = identity.split()
    monkeypatch.setattr(scenario, "BUILD_DIR", tmp_path)
    monkeypatch.setattr(scenario, "copy_dev_rootfs", lambda tmp_path, src, name: src)
    prepare = scenario.lkl_disk.__wrapped__
    with pytest.raises(unavailable, match="run make deps-lkl"):
        prepare(tmp_path)
    asset = tmp_path / "lkl" / tag / "lkl.tar.gz"
    asset.parent.mkdir(parents=True)
    asset.touch()
    with pytest.raises(unavailable, match="run make rootfs-lkl"):
        prepare(tmp_path)
    image = tmp_path / "alpine-lkl.ext4"
    image.touch()
    modes = dict.fromkeys(BINS, "100755")
    marker = identity

    def inspect(image, request):
        if request == "ls -p /opt/lkl":
            return "".join(f"/1/{mode}/0/0/{name}/42/\n" for name, mode in modes.items())
        assert request == "cat /opt/lkl/RELEASE"
        return marker

    monkeypatch.setattr(scenario, "debugfs", inspect)
    with pytest.raises(unavailable, match="run make rootfs-lkl"):
        prepare(tmp_path)
    modes["RELEASE"] = "100644"
    assert prepare(tmp_path) == image
    marker = identity.removeprefix("lkl-")
    with pytest.raises(unavailable, match="run make rootfs-lkl"):
        prepare(tmp_path)
    changed = digest(b"changed")
    for marker in (
        identity.replace(tag, "lkl-" + changed),
        identity.replace(asset_digest, changed),
    ):
        with pytest.raises(unavailable, match="run make rootfs-lkl"):
            prepare(tmp_path)
    marker = identity
    for name in BINS:
        del modes[name]
        with pytest.raises(AssertionError, match=name):
            prepare(tmp_path)
        modes[name] = "100644"
        with pytest.raises(AssertionError, match=name):
            prepare(tmp_path)
        modes[name] = "120777"
        with pytest.raises(AssertionError, match=name):
            prepare(tmp_path)
        modes[name] = "100755"
