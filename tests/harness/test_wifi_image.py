"""Diskless image checks with a tiny local firmware release and no downloaded inputs."""

import hashlib
import importlib.util
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tomllib
from dataclasses import replace
from pathlib import Path

import pytest
from lumen_harness import REPO_ROOT

TOOLS = REPO_ROOT / "tools"
SPEC = importlib.util.spec_from_file_location("wifi_fw", TOOLS / "wifi_fw.py")
fw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fw)
REAL = fw.load(fw.LOCK.read_text())
UCODE, PNVM, LICENCE, MANIFEST = REAL.names()
HEADER = bytes(4) + b"IWL\n" + bytes(80)
VERSION = struct.pack("<IIIII", 36, 12, 89, 0xD2579D43, 0)
DATA = {
    UCODE: HEADER + struct.pack("<II", 7, 1) + b"x\0\0\0" + VERSION,
    PNVM: b"\x00pnvm\xff",
    LICENCE: b"Intel licence fixture\n",
}


def test_wifi_probe_pins():
    """The real-card loader must accept exactly the firmware shipped on the ISO."""
    pin = tomllib.loads(fw.LOCK.read_text())
    probe = (TOOLS / "lkl/wifi-probe.c").read_text()
    owner = (TOOLS / "lkl/wifi.c").read_text()
    defines = dict(re.findall(r'^#define (VERSION|PNVM) "([^"]+)"$', probe, re.MULTILINE))
    assert defines == {
        "VERSION": pin["version"],
        "PNVM": Path(pin["pnvm"]["path"]).name,
    }
    major, build, minor = pin["version"].split(".")
    assert re.findall(r"^#define API (\d+)$", probe, re.MULTILINE) == [major]
    assert "return api == API &&" in probe
    prefix, suffix = re.search(
        r'#define REDUCED_UCODE "([^"]+)" STRINGIFY\(API\) "([^"]+)"', probe
    ).groups()
    assert '#define UCODE "iwlwifi-" REDUCED_UCODE' in probe
    assert f"iwlwifi-{prefix}{major}{suffix}" == Path(pin["ucode"]["path"]).name
    assert '"loaded firmware version " VERSION " " REDUCED_UCODE " op_mode iwlmvm"' in probe
    fields = re.search(r"tuple\[\]\s*=\s*\{([^}]+)\}", probe)[1].split(",")
    assert fields[0].strip() == "API"
    assert [int(field, 0) for field in fields[1:]] == [int(build, 16), int(minor)]
    assert re.search(r"files\[\]\s*=\s*\{\s*UCODE,\s*PNVM\s*\}", probe)
    hashes = re.search(r"hash\[\]\s*=\s*\{([^}]+)\}", probe)[1]
    assert re.findall(r'"([^"]+)"', hashes) == [pin[k]["sha256"] for k in ("ucode", "pnvm")]
    assert re.findall(r'r->manifest = "([^"]+)";', owner) == [fw.MANIFEST]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_fixture(
    root, *, data=DATA, omit=None, missing_clause=None, shift_file=False, symlink=False
):
    # Derive WHENCE from the pinned member, including a directory that
    # differs from the real release to catch hard-coded Intel paths.
    text = fw.LOCK.read_text().replace(
        REAL.ucode.path, f"linux-firmware-{REAL.release}/fixture/{UCODE}"
    )
    pin = fw.load(text)
    lines = [""] * max(part.whence_line for part in pin.parts if part.whence_line is not None)
    members = {}
    for part in pin.parts:
        content = data[part.name]
        if part.name != omit:
            members[part.path] = content
        text = text.replace(part.sha256, digest(content)).replace(
            f"size = {part.size}", f"size = {len(content)}"
        )
        if part.whence_line is not None:
            path = part.path.split("/", 1)[1]
            lines[part.whence_line - 1] = f"File: {path}"
            lines.append(f"Link: {part.name} -> {path}")
    lines.append(f"Licence: Redistributable. See {LICENCE} for details")
    if shift_file:
        lines.insert(pin.ucode.whence_line - 1, "")
    if missing_clause:
        index = next(i for i, line in enumerate(lines) if line.startswith(missing_clause))
        lines[index] = ""
    members[f"linux-firmware-{pin.release}/WHENCE"] = "\n".join(lines).encode()
    archive = root / "tiny.tar.xz"
    with tarfile.open(archive, "w:xz") as tar:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            if symlink and name == pin.ucode.path:
                info.type = tarfile.SYMTYPE
                info.linkname = pin.pnvm.path
                tar.addfile(info)
                continue
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    text = text.replace(pin.sha256, digest(archive.read_bytes())).replace(
        f"size = {pin.size}", f"size = {archive.stat().st_size}"
    )
    (root / "tools/wifi-fw.lock").write_text(text)
    return fw.load(text), archive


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
        'test -f "$FIXTURE_ARCHIVE" || exit 6\n'
        'cp "$FIXTURE_ARCHIVE" "$5"\n'
    )
    curl.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    monkeypatch.setenv("EXPECTED_URL", pin.url)
    monkeypatch.setenv("FIXTURE_ARCHIVE", str(archive))
    subprocess.run([tools / "fetch-wifi-fw.sh"], check=True)
    return tmp_path, pin, archive


def test_wifi_firmware_pins(image):
    root, pin, archive = image
    deps = root / "build/deps"
    stage = deps / "wifi-fw"
    names = subprocess.check_output([sys.executable, root / "tools/wifi_fw.py", "names"], text=True)
    assert names.splitlines() == [UCODE, PNVM, LICENCE, MANIFEST]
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
    assert {p.name for p in stage.iterdir()} == {*DATA, MANIFEST}
    manifest = (stage / MANIFEST).read_text()
    assert manifest.splitlines() == [
        "version 89.d2579d43.0",
        *(f"{name} {len(DATA[name])} {digest(DATA[name])}" for name in (UCODE, PNVM)),
    ]
    cold = root / "cold"
    fw.fetch(pin, cold, None)
    fw.verify(pin, cold / "wifi-fw")
    fw.fetch(pin, deps, None)
    with pytest.raises(ValueError, match="wrong firmware version"):
        fw.verify(replace(pin, version="89.b20dcd1f.0"), stage)
    for name, original in DATA.items():
        path = stage / name
        assert path.read_bytes() == original
        path.write_bytes(bytes(len(original)))
        with pytest.raises(ValueError, match="sha256 mismatch") as error:
            fw.verify(pin, stage)
        assert str(path.resolve()) in str(error.value) and "make deps-wifi-fw" in str(error.value)
        path.write_bytes(original)
    for broken in (
        manifest[:-1],
        "",
        manifest.replace(UCODE, PNVM),
        manifest.replace("89.", "88."),
    ):
        (stage / MANIFEST).write_text(broken)
        with pytest.raises(ValueError, match="manifest"):
            fw.verify(pin, stage)
    (stage / MANIFEST).write_text(manifest)

    assert fw.version(HEADER + struct.pack("<IIIII", 36, 12, 89, 0xAB, 1)) == "89.000000ab.1"
    for bad in (
        HEADER.replace(b"IWL", b"BAD") + VERSION,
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
    with pytest.raises(ValueError, match="archive size or sha256") as error:
        fw.fetch(pin, deps, archive)
    assert str(archive) in str(error.value)
    with pytest.raises(ValueError, match="archive size or sha256") as error:
        fw.fetch(pin, root / "download", None)
    assert pin.url in str(error.value) and "WIFI_FW_ARCHIVE" in str(error.value)
    assert "firmware.tar.xz" not in str(error.value)
    wrong = HEADER + struct.pack("<IIIII", 36, 12, 89, 0xB20DCD1F, 0)
    for options, reason in (
        ({"data": {**DATA, UCODE: wrong}}, "wrong firmware version"),
        ({"omit": PNVM}, "missing archive files"),
        ({"symlink": True}, "not a regular file"),
        ({"missing_clause": "File:"}, "WHENCE mismatch"),
        ({"shift_file": True}, "WHENCE mismatch"),
        ({"missing_clause": "Link:"}, "WHENCE mismatch"),
        ({"missing_clause": "Licence:"}, "WHENCE mismatch"),
    ):
        other, archive = archive_fixture(root, **options)
        with pytest.raises(ValueError, match=reason) as error:
            fw.fetch(other, deps, archive)
        assert str(error.value).count("WIFI_FW_ARCHIVE") == 1
        assert str(archive) in str(error.value) and str(deps) not in str(error.value)
        assert stage.resolve() == before
        fw.verify(pin, stage)
    (stage / UCODE).write_bytes(DATA[PNVM])
    (stage / PNVM).write_bytes(DATA[UCODE])
    with pytest.raises(ValueError):
        fw.verify(pin, stage)


def test_wifi_firmware_schema(tmp_path):
    text = fw.LOCK.read_text()
    for key, old, new in (
        ("ucode.whence_line", "whence_line =", "typo ="),
        ("ucode.whence_line", f"whence_line = {REAL.ucode.whence_line}", "whence_line = 0"),
        ("pnvm.size", f"size = {REAL.pnvm.size}", 'size = "55176"'),
        ("licence.size", f"size = {REAL.licence.size}", "size = -1"),
        ("size", f"size = {REAL.size}", "size = true"),
        ("sha256", REAL.sha256, "g" * 64),
        ("pnvm.sha256", REAL.pnvm.sha256, "a" * 63),
        ("ucode.path", REAL.ucode.path, "other/ucode"),
        ("ucode.path", REAL.ucode.path, f"linux-firmware-{REAL.release}/../ucode"),
        ("pnvm.path", PNVM, UCODE),
        ("licence.path", LICENCE, MANIFEST),
        ("release", f'release = "{REAL.release}"', "release = 1"),
        ("version", REAL.version, "not-a-version"),
        ("url", REAL.url, "invalid"),
    ):
        broken = text.replace(old, new)
        with pytest.raises(ValueError, match=re.escape(key)):
            fw.load(broken)
    shutil.copy2(TOOLS / "wifi_fw.py", tmp_path)
    lock = tmp_path / fw.LOCK.name
    lock.write_text(text.replace("whence_line =", "typo ="))
    result = subprocess.run(
        [sys.executable, tmp_path / "wifi_fw.py", "names"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode and "Traceback" not in result.stderr
    assert str(lock) in result.stderr and "ucode.whence_line" in result.stderr


def test_wifi_firmware_cache_recovery(image, capsys):
    root, pin, archive = image
    deps = root / "build/deps"
    current = deps / "wifi-fw"
    generation = current.resolve()
    # A cache hit must not consult the downloader. Its fixture source is
    # temporarily absent while we check that path.
    saved = archive.rename(root / "saved")
    fw.fetch(pin, deps, None)
    with pytest.raises(ValueError, match="curl exit 6") as error:
        fw.fetch(pin, root / "uncached", None)
    message = str(error.value)
    assert pin.url in message and "WIFI_FW_ARCHIVE" in message and "\n" not in message
    saved.rename(archive)
    damaged = generation / PNVM
    damaged.write_bytes(bytes(len(DATA[PNVM])))
    fw.fetch(pin, deps, None)
    message = capsys.readouterr().err
    assert str(damaged) in message and "Rebuilding cache" in message and "Rerun" not in message
    assert damaged.read_bytes() == DATA[PNVM]
    fw.verify(pin, current)
    for name in (UCODE, MANIFEST):
        path = generation / name
        source = path.rename(root / name)
        path.symlink_to(source)
        with pytest.raises(ValueError, match=name):
            fw.verify(pin, current)
        current.unlink()
        # A good local archive repairs a damaged generation even when the
        # visible symlink is missing. A bad archive must not publish it.
        bad = root / "broken.tar.xz"
        bad.write_bytes(b"bad")
        with pytest.raises(ValueError, match="archive size or sha256"):
            fw.fetch(pin, deps, bad)
        assert not current.is_symlink() and path.is_symlink()
        fw.fetch(pin, deps, archive)
        assert current.resolve() == generation and not path.is_symlink()
        fw.verify(pin, current)

    for dangling in (False, True):
        saved = generation.rename(root / f"saved-generation-{dangling}")
        generation.symlink_to(root / "absent" if dangling else saved)
        fw.fetch(pin, deps, None)
        message = capsys.readouterr().err
        assert "unexpected symlink" in message and str(generation) in message
        assert generation.is_dir() and not generation.is_symlink()
        assert current.resolve() == generation
        fw.verify(pin, current)
        fw.verify(pin, saved)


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
            cwd=root,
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

    # A prerequisite can fail before mkiso runs. A deliberately missing
    # kernel source makes this exercise the real Make ordering offline.
    stale = build / "lumen-wifi.iso"
    stale.write_bytes(b"old")
    missing = root / "missing-kernel-source"
    result = subprocess.run(
        [
            "make",
            "-o",
            "tools/fetch-deps.sh",
            "-o",
            "deps-lkl",
            "-o",
            "deps-wifi-fw",
            f"BUILD={build}",
            f"KERNEL_SRCS={missing}",
            "iso-wifi",
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode and str(missing) in result.stderr
    assert not stale.exists()

    wifi = ["--wifi", build / "lkl-wifi"]
    budget = "4000000000"
    for value in (None, "", "size", "a[$(touch x)]", "0", "01", "1e9", budget + " "):
        iso.write_bytes(b"old")
        result = pack(*wifi, **({} if value is None else {"STICK_BYTES": value}))
        assert not (root / "x").exists()
        assert result.returncode and "set STICK_BYTES" in result.stderr
        assert not iso.exists()
    result = pack(*wifi, "extra", STICK_BYTES=budget)
    assert result.returncode and "extra" in result.stderr and "missing" not in result.stderr
    assert not iso.exists()
    assert pack(*wifi, STICK_BYTES=str(1 << 64)).returncode == 0
    keys = (REPO_ROOT / "crates/lumen-input/src/keys.rs").read_text()
    layouts = keys.split("pub const LAYOUTS:", 1)[1].split("];", 1)[0]
    keymaps = re.findall(r'LayoutInfo\s*\{\s*name:\s*"([^"]+)"', layouts)
    assert len(keymaps) == layouts.count("LayoutInfo {") > 0
    case = command[0].read_text().split('case "${KEYMAP:-}" in', 1)[1]
    assert set(case.split(")", 1)[0].strip().split("|")) == {"''", *keymaps}
    for keymap in ["", *keymaps]:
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
        assert re.findall(r"cmdline: (.*)", first) == [""]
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

    size = iso.stat().st_size
    assert pack(*wifi, KEYMAP=keymaps[-1], STICK_BYTES=str(size)).returncode == 0
    assert iso.stat().st_size == size
    assert "exceeds" in pack(*wifi, KEYMAP=keymaps[-1], STICK_BYTES=str(size - 1)).stderr
    assert not iso.exists()
    iso.write_bytes(b"old")
    assert "KEYMAP" in pack(*wifi, STICK_BYTES=budget, KEYMAP="uk lumen.writable=1").stderr
    assert not iso.exists()
    for path in (
        build / "kernel",
        build / "deps/wifi-fw" / LICENCE,
        build / "deps/busybox/busybox",
        build / "lkl-wifi",
    ):
        iso.write_bytes(b"old")
        data = path.read_bytes()
        path.unlink()
        result = pack(*wifi, STICK_BYTES=budget)
        assert result.returncode
        if path.name == LICENCE:
            assert "missing module" in result.stderr and str(path) in result.stderr
            assert "make deps-wifi-fw" in result.stderr and "duplicate" not in result.stderr
        if path.name == "lkl-wifi":
            assert f"missing lkl-wifi: {path}" in result.stderr
        assert not iso.exists()
        path.write_bytes(data)
    iso.write_bytes(b"old")
    (build / "deps/wifi-fw" / PNVM).write_bytes(bytes(len(DATA[PNVM])))
    assert "sha256 mismatch" in pack(*wifi, STICK_BYTES=budget).stderr
    assert not iso.exists()

    dest = root / "ordinary"
    dest.mkdir()
    assert pack("lumen.qemu_exit", KEYMAP="bad").returncode == 0
    conf = unpack(dest)
    assert "timeout: 0" in conf and "cmdline: lumen.qemu_exit" in conf
    assert "bootfs:" not in conf and "Wi-Fi" not in conf and "lumen.keymap" not in conf

    dest = root / "modules"
    dest.mkdir()
    a = ["--module", "0400:a", build / "linux/hello"]
    b = ["--module", "0500:b", build / "lkl-wifi"]
    assert pack(*a, *b, "lumen.qemu_exit").returncode == 0
    conf = unpack(dest)
    assert re.findall(r"^/.*", conf, re.MULTILINE) == ["/Lumen"]
    assert "cmdline: lumen.qemu_exit" in conf
    assert re.findall(r"module_string: bootfs:(.*)", conf) == ["0400:a", "0500:b"]
    for name, source in (("a", "linux/hello"), ("b", "lkl-wifi")):
        assert f"module_path: boot():/boot/files/{name}" in conf
        assert (dest / "boot/files" / name).read_bytes() == sources[source]
    for tag in ("0600:a", "0400:..", "0400:.", "0400:a:b"):
        result = pack("--module", tag, a[2])
        assert result.returncode and "invalid module tag" in result.stderr
    result = pack(*a, "--module", "0500:a", b[2])
    assert result.returncode and "duplicate module name a" in result.stderr
    assert str(b[2]) in result.stderr and "make deps-wifi-fw" in result.stderr
    for option in (a, wifi):
        result = pack("lumen.qemu_exit", *option)
        assert result.returncode and "precede" in result.stderr
