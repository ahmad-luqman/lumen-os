"""Diskless image checks with a tiny local firmware release and no downloaded inputs."""

import hashlib
import importlib.util
import io
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tomllib
from pathlib import Path

import pytest
from lumen_harness import REPO_ROOT

TOOLS = REPO_ROOT / "tools"
SPEC = importlib.util.spec_from_file_location("wifi_fw", TOOLS / "wifi_fw.py")
fw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fw)
UCODE = "iwlwifi-so-a0-gf-a0-89.ucode"
PNVM = "iwlwifi-so-a0-gf-a0.pnvm"
LICENCE = "LICENCE.iwlwifi_firmware"
HEADER = bytes(4) + b"IWL\n" + bytes(80)
VERSION = struct.pack("<IIIII", 36, 12, 89, 0xD2579D43, 0)
DATA = {
    UCODE: HEADER + struct.pack("<II", 7, 1) + b"x\0\0\0" + VERSION,
    PNVM: b"\x00pnvm\xff",
    LICENCE: b"Intel licence fixture\n",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_fixture(root, *, data=DATA, omit=None, bad_whence=False):
    text = fw.LOCK.read_text()
    pin = tomllib.loads(text)
    lines = [""] * 1043
    members = {}
    for key in ("ucode", "pnvm", "licence"):
        entry = pin[key]
        name = Path(entry["path"]).name
        content = data[name]
        if name != omit:
            members[entry["path"]] = content
        text = text.replace(entry["sha256"], digest(content)).replace(
            f"size = {entry['size']}", f"size = {len(content)}"
        )
        if key != "licence":
            path = f"intel/iwlwifi/{name}"
            lines[entry["whence_line"] - 1] = f"File: {path}"
            lines.append(f"Link: {name} -> {path}")
    lines.append("Licence: Redistributable. See LICENCE.iwlwifi_firmware for details")
    members["linux-firmware-20260916/WHENCE"] = b"" if bad_whence else "\n".join(lines).encode()
    archive = root / "tiny.tar.xz"
    with tarfile.open(archive, "w:xz") as tar:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    text = text.replace(pin["sha256"], digest(archive.read_bytes())).replace(
        f"size = {pin['size']}", f"size = {archive.stat().st_size}"
    )
    (root / "tools/wifi-fw.lock").write_text(text)
    return tomllib.loads(text), archive


@pytest.fixture
def image(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("mkiso.sh", "fetch-wifi-fw.sh", "wifi_fw.py"):
        shutil.copy2(TOOLS / name, tools)
    # The copied scripts run from an isolated tree. Use the active project Python.
    monkeypatch.setenv("UV_PROJECT", str(REPO_ROOT))
    monkeypatch.setenv("UV_NO_SYNC", "1")
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.delenv("KEYMAP", raising=False)
    monkeypatch.delenv("STICK_BYTES", raising=False)
    pin, archive = archive_fixture(tmp_path)
    monkeypatch.setenv("WIFI_FW_ARCHIVE", str(archive))
    # Even a broken cache check may only contact this local downloader.
    curl = tools / "curl"
    curl.write_text(
        "#!/bin/sh\nset -eu\n"
        'test "$4" = -o && test "$6" = "$EXPECTED_URL" || exit 1\n'
        'cp "$WIFI_FW_ARCHIVE" "$5"\n'
    )
    curl.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    monkeypatch.setenv("EXPECTED_URL", pin["url"])
    subprocess.run([tools / "fetch-wifi-fw.sh"], check=True)
    return tmp_path, pin, archive


def test_wifi_firmware_pins(image):
    root, pin, archive = image
    deps = root / "build/deps"
    stage = deps / "wifi-fw"
    real = tomllib.loads(fw.LOCK.read_text())
    assert real["release"] == "20260916" and real["version"] == "89.d2579d43.0"
    assert (
        real["url"]
        == "https://cdn.kernel.org/pub/linux/kernel/firmware/linux-firmware-20260916.tar.xz"
    )
    assert real["size"] == 662182768
    assert real["sha256"] == "f80dcb757a623deda62200c08e0e1a88c76fb6b54964f31b35fa74da1c90ccc5"
    assert (
        real["ucode"]["sha256"]
        == "698c913f938d9a8adce7ab9c049b1cd37daaa7473d8185f93e98f22733092f6b"
    )
    assert (
        real["pnvm"]["sha256"] == "776606c7b5d0f582b5ec78a591fb1e5e621a6efa670e8261f29114bbf1b0f8d1"
    )
    assert (real["ucode"]["size"], real["pnvm"]["size"]) == (1737012, 55176)
    assert {p.name for p in stage.iterdir()} == {*DATA, "wifi-fw.manifest"}
    manifest = (stage / "wifi-fw.manifest").read_text()
    assert manifest.splitlines() == [
        "version 89.d2579d43.0",
        *(f"{name} {len(DATA[name])} {digest(DATA[name])}" for name in (UCODE, PNVM)),
    ]
    cold = root / "cold"
    fw.fetch(pin, cold, None)
    fw.verify(pin, cold / "wifi-fw")
    fw.fetch(pin, deps, None)
    with pytest.raises(ValueError, match="wrong firmware version"):
        fw.fetch(dict(pin, version="89.b20dcd1f.0"), deps, None)
    for name, original in DATA.items():
        path = stage / name
        assert path.read_bytes() == original
        path.write_bytes(bytes(len(original)))
        with pytest.raises(ValueError, match="sha256 mismatch"):
            fw.fetch(pin, deps, None)
        path.write_bytes(original)
    for broken in (
        manifest[:-1],
        "",
        manifest.replace(UCODE, PNVM),
        manifest.replace("89.", "88."),
    ):
        (stage / "wifi-fw.manifest").write_text(broken)
        with pytest.raises(ValueError, match="manifest"):
            fw.fetch(pin, deps, None)
    (stage / "wifi-fw.manifest").write_text(manifest)

    for bad in (
        HEADER[:87],
        HEADER,
        HEADER + VERSION[:-1],
        HEADER + VERSION * 2,
        HEADER + VERSION + b"x",
        HEADER + struct.pack("<II", 36, 0),
    ):
        with pytest.raises(ValueError):
            fw.version(bad)
    before = stage.resolve()
    archive.write_bytes(bytes(archive.stat().st_size))
    with pytest.raises(ValueError, match="archive size or sha256"):
        fw.fetch(pin, deps, archive)
    wrong = HEADER + struct.pack("<IIIII", 36, 12, 89, 0xB20DCD1F, 0)
    for options, reason in (
        ({"data": {**DATA, UCODE: wrong}}, "wrong firmware version"),
        ({"omit": PNVM}, "missing archive files"),
        ({"bad_whence": True}, "WHENCE mismatch"),
    ):
        other, archive = archive_fixture(root, **options)
        with pytest.raises(ValueError, match=reason):
            fw.fetch(other, deps, archive)
        assert stage.resolve() == before
        fw.verify(pin, stage)
    (stage / UCODE).write_bytes(DATA[PNVM])
    (stage / PNVM).write_bytes(DATA[UCODE])
    with pytest.raises(ValueError):
        fw.verify(pin, stage)


def test_wifi_iso_entries(image, monkeypatch):
    root, _, _ = image
    build = root / "build"
    (root / "boot").mkdir()
    shutil.copy2(REPO_ROOT / "boot/limine.conf", root / "boot")
    sources = {
        "kernel": b"kernel",
        "deps/limine/BOOTX64.EFI": b"EFI",
        "deps/limine/limine-uefi-cd.bin": bytes(4096),
        "linux/hello": b"hello",
        "deps/busybox/busybox": b"busybox",
        "lkl-wifi": b"\x7fELF" + bytes(4096),
    }
    for name, content in sources.items():
        path = build / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    # The host job needn't install xorriso. Capture the exact input tree there.
    real_iso = shutil.which("xorriso")
    if not real_iso:
        stub = root / "tools/xorriso"
        stub.write_text('#!/bin/sh\nwhile [ "$#" -gt 3 ]; do shift; done\ntar -cf "$3" -C "$1" .\n')
        stub.chmod(0o755)
        monkeypatch.setenv("PATH", f"{stub.parent}:{os.environ['PATH']}")
    iso = build / "test.iso"
    command = [root / "tools/mkiso.sh", build / "kernel", iso]

    def pack(*args, **env):
        return subprocess.run(
            [*command, *args],
            check=False,
            env={**os.environ, **env},
            text=True,
            capture_output=True,
        )

    def unpack(dest):
        if real_iso:
            subprocess.run(
                [real_iso, "-osirrox", "on", "-indev", iso, "-extract", "/", dest], check=True
            )
        else:
            subprocess.run(["tar", "-xf", iso, "-C", dest], check=True)
        return (dest / "boot/limine/limine.conf").read_text()

    wifi = ["--wifi", build / "lkl-wifi"]
    assert pack(*wifi).returncode
    budget = "4000000000"
    for keymap in ("", "uk"):
        dest = root / ("wifi-" + keymap)
        dest.mkdir()
        result = pack(*wifi, STICK_BYTES=budget, **({"KEYMAP": keymap} if keymap else {}))
        assert result.returncode == 0, result.stderr
        assert f"{iso.stat().st_size} bytes sha256={digest(iso.read_bytes())}" in result.stdout
        conf = unpack(dest)
        head, first, second = re.split(r"^/", conf, flags=re.MULTILINE)
        assert [line for line in head.splitlines() if line and not line.startswith("#")] == [
            "timeout: 10",
            "default_entry: 1",
            "remember_last_entry: no",
            "serial: yes",
        ]
        assert first.startswith("Lumen\n") and second.startswith("Lumen Wi-Fi\n")
        assert "resolution: 1920x1080" in second
        assert "lumen.passthrough" not in first and "lumen.keymap" not in first
        assert "lumen.writable" not in conf and "lumen.root" not in conf
        cmdline = "lumen.net=dhcp lumen.passthrough=0000:00:14.3@8086:7a70"
        if keymap:
            cmdline += f" lumen.keymap={keymap}"
        assert re.findall(r"cmdline: (.*)", second) == [cmdline]
        normal = {"hello": b"hello", "busybox": b"busybox"}
        tagged = {
            "bootfs:0500:lkl-wifi": sources["lkl-wifi"],
            **{f"bootfs:0400:{p.name}": p.read_bytes() for p in (build / "deps/wifi-fw").iterdir()},
        }
        for entry, expected in ((first, normal), (second, normal | tagged)):
            paths = re.findall(r"module_path: boot\(\):/(\S+)", entry)
            names = re.findall(r"module_string: (\S+)", entry)
            assert len(paths) == len(names) == len(expected) and set(names) == set(expected)
            for name, path in zip(names, paths, strict=True):
                assert Path(path).name == name.split(":")[-1]
                assert (dest / path).read_bytes() == expected[name]
        assert (dest / "boot/lumen-kernel").read_bytes() == sources["kernel"]
        assert (dest / "EFI/BOOT/BOOTX64.EFI").read_bytes() == b"EFI"
        expected_files = {
            "boot/lumen-kernel",
            "boot/limine/limine.conf",
            "boot/limine/limine-uefi-cd.bin",
            "EFI/BOOT/BOOTX64.EFI",
            *paths,
        }
        assert {str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()} - {
            "boot.catalog"
        } == expected_files

    good = iso.read_bytes()
    assert "exceeds" in pack(*wifi, STICK_BYTES="1").stderr
    assert "KEYMAP" in pack(*wifi, STICK_BYTES=budget, KEYMAP="uk lumen.writable=1").stderr
    for path in (
        build / "deps/wifi-fw" / LICENCE,
        build / "deps/busybox/busybox",
        build / "lkl-wifi",
    ):
        data = path.read_bytes()
        path.unlink()
        assert pack(*wifi, STICK_BYTES=budget).returncode
        path.write_bytes(data)
    (build / "deps/wifi-fw" / PNVM).write_bytes(bytes(len(DATA[PNVM])))
    assert "sha256 mismatch" in pack(*wifi, STICK_BYTES=budget).stderr
    assert iso.read_bytes() == good

    dest = root / "ordinary"
    dest.mkdir()
    assert pack("lumen.qemu_exit", KEYMAP="bad").returncode == 0
    conf = unpack(dest)
    assert "timeout: 0" in conf and "cmdline: lumen.qemu_exit" in conf
    assert "bootfs:" not in conf and "Wi-Fi" not in conf and "lumen.keymap" not in conf
