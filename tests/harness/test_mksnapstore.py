"""Self-tests for `tools/mksnapstore.py` and `Devices(snapstore=...)`."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest
from lumen_harness import REPO_ROOT
from lumen_harness.qemu import Devices, Machine
from qemu_fakes import fake_qemu

TOOL = REPO_ROOT / "tools/mksnapstore.py"


def _load_tool():
    spec = importlib.util.spec_from_file_location("mksnapstore", TOOL)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_crc32c_matches_rfc3720():
    mod = _load_tool()
    assert mod.crc32c(b"123456789") == 0xE3069283
    assert mod.crc32c(b"") == 0


def test_create_and_dump_roundtrip(tmp_path):
    store = tmp_path / "snap.img"
    store_id = "0123456789abcdef0123456789abcdef"
    res = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            str(store),
            "--size-mib",
            "32",
            "--audit-mib",
            "16",
            "--store-id",
            store_id,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert store_id in res.stdout
    assert store.stat().st_size == 32 * 1024 * 1024

    # Refuses overwrite without --force.
    refused = subprocess.run(
        [sys.executable, str(TOOL), str(store), "--size-mib", "32"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode != 0

    # --dump prints header and active empty table.
    dump = subprocess.run(
        [sys.executable, str(TOOL), "--dump", str(store)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"store_id: {store_id}" in dump.stdout
    assert "total_blocks: 8192" in dump.stdout
    assert "audit: 4096..8192 (4096 blocks)" in dump.stdout
    assert "active: A seq=0 next_id=1 clean=False undo_target=None layers=0" in dump.stdout


def test_machine_snapstore_created_once_and_kept_across_boots(tmp_path, monkeypatch):
    vars_tmpl = tmp_path / "OVMF_VARS.fd"
    vars_tmpl.write_bytes(b"vars")
    monkeypatch.setenv("LUMEN_OVMF_VARS", str(vars_tmpl))
    monkeypatch.setenv("LUMEN_QEMU", str(fake_qemu(tmp_path, "exit 0")))
    store = tmp_path / "kept-snap.img"
    assert not store.exists()

    with Machine(Path("x.iso"), tmp_path / "boot1", devices=Devices(snapstore=store)) as m1:
        assert m1.snapstore_image == store
        assert store.is_file()
        assert store.stat().st_size == 256 * 1024 * 1024
        first_hdr = store.read_bytes()[:4096]

    # Second boot keeps the exact same store image (same store_id, untouched).
    with Machine(Path("x.iso"), tmp_path / "boot2", devices=Devices(snapstore=store)) as m2:
        assert m2.snapstore_image == store
        assert store.read_bytes()[:4096] == first_hdr

    # `snapstore=True` (as in `Devices.every()`) creates `snapstore.img` in artifacts.
    art3 = tmp_path / "boot3"
    with Machine(Path("x.iso"), art3, devices=Devices(snapstore=True)) as m3:
        assert m3.snapstore_image == art3 / "snapstore.img"
        assert m3.snapstore_image.is_file()
        assert m3.snapstore_image.read_bytes()[:8] == b"LUMSNAP\x00"


def test_dump_rejects_corrupt_header(tmp_path):
    store = tmp_path / "bad.img"
    subprocess.run(
        [sys.executable, str(TOOL), str(store), "--size-mib", "20", "--audit-mib", "16"], check=True
    )
    data = bytearray(store.read_bytes())
    data[20] ^= 0xFF
    store.write_bytes(data)

    mod = _load_tool()
    with pytest.raises(ValueError, match="crc32c mismatch"):
        mod.dump_snapstore(store)


def test_golden_vectors_match_lumen_snap():
    # Identical golden vectors asserted by `lumen-snap::tests::golden_header_and_one_layer_table_vectors`.
    import struct

    mod = _load_tool()
    store_id = bytes(range(16))
    hdr = mod.encode_header(store_id, 8192, 4096)
    assert struct.unpack_from("<I", hdr, 88)[0] == 0xA316B48A
    assert hdr[:92] == bytes.fromhex(
        "4c554d534e4150000100000000100000000102030405060708090a0b0c0d0e0f"
        "0020000000000000010000000000000011000000000000001000000000000000"
        "2100000000000000001000000000000000100000000000008ab416a3"
    )

    empty = mod.encode_empty_table()
    assert struct.unpack_from("<I", empty, 40)[0] == 0x5ED19AF5

    one = bytearray(mod.TABLE_BYTES)
    struct.pack_into("<8sIQ6I", one, 0, mod.TABLE_MAGIC, mod.FORMAT_VERSION, 1, 2, 1, 0, 0, 1, 0)
    struct.pack_into("<IIBBHIIqQ", one, 64, 1, 0, 1, 4, 0, 0, 1, 1_700_000_000, 1)
    one[64 + 36 : 64 + 40] = b"boot"
    struct.pack_into("<Q", one, 7232, 33)
    one_crc = mod.crc32c(bytes(one))
    struct.pack_into("<I", one, 40, one_crc)
    assert one_crc == 0xB06A86E0
    decoded = mod.decode_table(bytes(one))
    assert decoded is not None
    assert decoded["layers"][0]["label"] == "boot"
    assert decoded["layers"][0]["map_pages"] == [33]


def test_pool_size_cap_and_table_bounds_checks():
    import struct

    mod = _load_tool()
    overhead = 1 + 2 * mod.TABLE_BLOCKS
    audit = 4096
    max_total = overhead + mod.MAX_POOL_BLOCKS + audit
    assert mod.decode_header(mod.encode_header(b"\x11" * 16, max_total, audit))["pool_blocks"] == (
        mod.MAX_POOL_BLOCKS
    )
    with pytest.raises(ValueError, match="pool too large"):
        mod.encode_header(b"\x11" * 16, max_total + 1, audit)

    # Corrupt map_off beyond map_list_count returns None instead of raising struct.error.
    bad = bytearray(mod.TABLE_BYTES)
    struct.pack_into("<8sIQ6I", bad, 0, mod.TABLE_MAGIC, mod.FORMAT_VERSION, 1, 2, 1, 0, 0, 0, 0)
    struct.pack_into("<IIBBHIIqQ", bad, 64, 1, 0, 1, 0, 0, 999_999, 1, 0, 0)
    crc = mod.crc32c(bytes(bad))
    struct.pack_into("<I", bad, 40, crc)
    assert mod.decode_table(bytes(bad)) is None
