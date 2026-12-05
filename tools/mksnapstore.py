#!/usr/bin/env python3
"""Create and inspect Lumen snapshot store images (M11 N1, #655).

Creates a sparse raw disk image carrying the `lumen-snap` header and initial
empty A/B layer table, or dumps an existing store's header and layer table
(`--dump`).
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
from pathlib import Path

BLOCK_SIZE = 4096
TABLE_BLOCKS = 16
TABLE_BYTES = TABLE_BLOCKS * BLOCK_SIZE
MAX_LAYERS = 64
MAX_LABEL_LEN = 64
DEFAULT_SIZE_MIB = 256
DEFAULT_AUDIT_MIB = 16

HEADER_MAGIC = b"LUMSNAP\x00"
TABLE_MAGIC = b"LUMTABL\x00"
FORMAT_VERSION = 1

HEADER_CRC_OFFSET = 88
TABLE_HEADER_SIZE = 64
LAYER_ENTRY_SIZE = 112
MAP_LIST_OFFSET = TABLE_HEADER_SIZE + MAX_LAYERS * LAYER_ENTRY_SIZE
MAX_TABLE_MAP_PAGES = (TABLE_BYTES - MAP_LIST_OFFSET) // 8
MAP_PAGE_HEADER_SIZE = 32
MAP_ENTRIES_PER_PAGE = (BLOCK_SIZE - MAP_PAGE_HEADER_SIZE) // 16
MAX_POOL_BLOCKS = (MAX_TABLE_MAP_PAGES - MAX_LAYERS) * MAP_ENTRIES_PER_PAGE
TABLE_FLAG_CLEAN = 1 << 0

LAYER_STATES = {
    1: "open",
    2: "sealed",
    3: "dropping",
    4: "committing",
}

_CRC32C_POLY = 0x82F63B78


def _make_crc32c_table() -> tuple[int, ...]:
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ _CRC32C_POLY if (crc & 1) else (crc >> 1)
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _make_crc32c_table()


def crc32c(data: bytes) -> int:
    """Standard RFC 3720 / iSCSI CRC-32C."""
    crc = 0xFFFFFFFF
    table = _CRC32C_TABLE
    for b in data:
        crc = (crc >> 8) ^ table[(crc ^ b) & 0xFF]
    return crc ^ 0xFFFFFFFF


def encode_header(
    store_id: bytes,
    total_blocks: int,
    audit_blocks: int,
) -> bytes:
    if len(store_id) != 16:
        raise ValueError("store_id must be 16 bytes")
    table_a = 1
    table_b = table_a + TABLE_BLOCKS
    data_start = table_b + TABLE_BLOCKS
    audit_start = total_blocks - audit_blocks
    if audit_start <= data_start:
        raise ValueError(
            f"store too small: {total_blocks} blocks cannot fit header, tables, data pool, and {audit_blocks} audit blocks"
        )
    pool_blocks = audit_start - data_start
    if pool_blocks > MAX_POOL_BLOCKS:
        raise ValueError(
            f"store pool too large: {pool_blocks} blocks exceeds table capacity of {MAX_POOL_BLOCKS} blocks"
        )
    buf = bytearray(BLOCK_SIZE)
    struct.pack_into(
        "<8sII16sQQQQQQQ",
        buf,
        0,
        HEADER_MAGIC,
        FORMAT_VERSION,
        BLOCK_SIZE,
        store_id,
        total_blocks,
        table_a,
        table_b,
        TABLE_BLOCKS,
        data_start,
        audit_start,
        audit_blocks,
    )
    crc = crc32c(bytes(buf[:HEADER_CRC_OFFSET]))
    struct.pack_into("<I", buf, HEADER_CRC_OFFSET, crc)
    return bytes(buf)


def encode_empty_table() -> bytes:
    buf = bytearray(TABLE_BYTES)
    # magic, version, seq=0, next_layer_id=1, layer_count=0, flags=0, undo_target=0, map_list_count=0, crc=0
    struct.pack_into("<8sIQIIIIII", buf, 0, TABLE_MAGIC, FORMAT_VERSION, 0, 1, 0, 0, 0, 0, 0)
    crc = crc32c(bytes(buf))
    struct.pack_into("<I", buf, 40, crc)
    return bytes(buf)


def create_snapstore(
    path: Path,
    *,
    size_mib: int = DEFAULT_SIZE_MIB,
    audit_mib: int = DEFAULT_AUDIT_MIB,
    store_id: bytes | None = None,
    force: bool = False,
) -> bytes:
    """Create a fresh sparse snapshot store at `path` and return its 16-byte store id."""
    if path.exists() and not force:
        raise FileExistsError(f"snapshot store already exists: {path} (pass --force to overwrite)")
    if size_mib <= 0:
        raise ValueError(f"size_mib must be positive, got {size_mib}")
    if audit_mib < 0:
        raise ValueError(f"audit_mib must be non-negative, got {audit_mib}")

    total_bytes = size_mib * 1024 * 1024
    total_blocks = total_bytes // BLOCK_SIZE
    audit_blocks = (audit_mib * 1024 * 1024) // BLOCK_SIZE
    sid = os.urandom(16) if store_id is None else store_id

    header = encode_header(sid, total_blocks, audit_blocks)
    table_a = encode_empty_table()

    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(total_bytes)
        f.seek(0)
        f.write(header)
        f.seek(BLOCK_SIZE)
        f.write(table_a)
        f.flush()
    return sid


def decode_header(buf: bytes) -> dict[str, object]:
    if len(buf) < BLOCK_SIZE:
        raise ValueError("image smaller than one 4 KiB block")
    (
        magic,
        version,
        block_size,
        store_id,
        total_blocks,
        ta,
        tb,
        tblocks,
        data_start,
        audit_start,
        audit_blocks,
    ) = struct.unpack_from("<8sII16sQQQQQQQ", buf, 0)
    if magic != HEADER_MAGIC:
        raise ValueError(f"invalid store magic: {magic!r}")
    stored_crc = struct.unpack_from("<I", buf, HEADER_CRC_OFFSET)[0]
    computed = crc32c(buf[:HEADER_CRC_OFFSET])
    if stored_crc != computed:
        raise ValueError(
            f"header crc32c mismatch: stored {stored_crc:#010x} != computed {computed:#010x}"
        )
    if version != FORMAT_VERSION or block_size != BLOCK_SIZE:
        raise ValueError(f"unsupported version={version} block_size={block_size}")
    pool_blocks = audit_start - data_start
    if audit_start <= data_start or pool_blocks > MAX_POOL_BLOCKS:
        raise ValueError(
            f"invalid store pool geometry: {pool_blocks} blocks (max {MAX_POOL_BLOCKS})"
        )
    return {
        "version": version,
        "block_size": block_size,
        "store_id": store_id.hex(),
        "total_blocks": total_blocks,
        "table_a_block": ta,
        "table_b_block": tb,
        "table_blocks": tblocks,
        "data_start_block": data_start,
        "audit_start_block": audit_start,
        "audit_block_count": audit_blocks,
        "pool_blocks": pool_blocks,
    }


def decode_table(buf: bytes) -> dict[str, object] | None:
    if len(buf) != TABLE_BYTES or buf[:8] != TABLE_MAGIC:
        return None
    stored_crc = struct.unpack_from("<I", buf, 40)[0]
    zeroed = bytearray(buf)
    zeroed[40:44] = b"\x00\x00\x00\x00"
    if crc32c(bytes(zeroed)) != stored_crc:
        return None
    _magic, version, seq, next_id, layer_count, flags, undo_target, map_list_count, _crc = (
        struct.unpack_from("<8sIQIIIIII", buf, 0)
    )
    if (
        version != FORMAT_VERSION
        or layer_count > MAX_LAYERS
        or map_list_count > MAX_TABLE_MAP_PAGES
    ):
        return None
    layers = []
    for i in range(layer_count):
        base = TABLE_HEADER_SIZE + i * LAYER_ENTRY_SIZE
        lid, parent, state_raw, label_len, _pad, map_off, map_len, created_sec, block_count = (
            struct.unpack_from("<IIBBHIIqQ", buf, base)
        )
        if label_len > MAX_LABEL_LEN or map_off + map_len > map_list_count:
            return None
        label_bytes = buf[base + 36 : base + 36 + label_len]
        try:
            label = label_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return None
        map_pages = [
            struct.unpack_from("<Q", buf, MAP_LIST_OFFSET + (map_off + j) * 8)[0]
            for j in range(map_len)
        ]
        layers.append(
            {
                "id": lid,
                "parent": parent,
                "state": LAYER_STATES.get(state_raw, f"unknown({state_raw})"),
                "created_sec": created_sec,
                "blocks": block_count,
                "label": label,
                "map_pages": map_pages,
            }
        )
    return {
        "seq": seq,
        "next_layer_id": next_id,
        "clean": bool(flags & TABLE_FLAG_CLEAN),
        "undo_target": undo_target if undo_target != 0 else None,
        "layers": layers,
    }


def dump_snapstore(path: Path) -> str:
    """Return a human-readable dump of the store header and active A/B table."""
    with open(path, "rb") as f:
        hdr_bytes = f.read(BLOCK_SIZE)
        hdr = decode_header(hdr_bytes)
        f.seek(int(hdr["table_a_block"]) * BLOCK_SIZE)
        ta = decode_table(f.read(TABLE_BYTES))
        f.seek(int(hdr["table_b_block"]) * BLOCK_SIZE)
        tb = decode_table(f.read(TABLE_BYTES))

    lines = [
        f"store: {path}",
        f"store_id: {hdr['store_id']}",
        f"version: {hdr['version']} block_size: {hdr['block_size']} total_blocks: {hdr['total_blocks']}",
        (
            f"pool: {hdr['data_start_block']}..{hdr['audit_start_block']} ({hdr['pool_blocks']} blocks) "
            f"audit: {hdr['audit_start_block']}..{hdr['total_blocks']} ({hdr['audit_block_count']} blocks)"
        ),
        (
            f"table_a: {'seq=' + str(ta['seq']) if ta else 'invalid'} "
            f"table_b: {'seq=' + str(tb['seq']) if tb else 'invalid'}"
        ),
    ]
    active_name: str
    active: dict[str, object] | None
    if ta and tb:
        if int(tb["seq"]) > int(ta["seq"]):
            active_name, active = "B", tb
        else:
            active_name, active = "A", ta
    elif ta:
        active_name, active = "A", ta
    elif tb:
        active_name, active = "B", tb
    else:
        raise ValueError("neither layer table copy A nor B is valid")

    assert active is not None
    lines.append(
        f"active: {active_name} seq={active['seq']} next_id={active['next_layer_id']} "
        f"clean={active['clean']} undo_target={active['undo_target']} layers={len(active['layers'])}"
    )
    for layer in active["layers"]:  # type: ignore[union-attr]
        lines.append(
            f"  layer {layer['id']}: parent={layer['parent']} state={layer['state']} "
            f"blocks={layer['blocks']} created={layer['created_sec']} "
            f"map_pages={len(layer['map_pages'])} label={layer['label']!r}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Create or inspect a Lumen snapshot store image.")
    p.add_argument("path", type=Path, help="Path to the snapshot store image")
    p.add_argument(
        "--dump", action="store_true", help="Dump the store header and active layer table"
    )
    p.add_argument(
        "--size-mib",
        type=int,
        default=DEFAULT_SIZE_MIB,
        help="Total store size in MiB (default: 256)",
    )
    p.add_argument(
        "--audit-mib",
        type=int,
        default=DEFAULT_AUDIT_MIB,
        help="Reserved trailing audit region size in MiB (default: 16)",
    )
    p.add_argument(
        "--store-id", type=str, help="Explicit 32-hex-digit 128-bit store id (default: random)"
    )
    p.add_argument("--force", action="store_true", help="Overwrite an existing store image")
    args = p.parse_args(argv)

    if args.dump:
        print(dump_snapstore(args.path))
        return 0

    sid = bytes.fromhex(args.store_id) if args.store_id else None
    created_id = create_snapstore(
        args.path,
        size_mib=args.size_mib,
        audit_mib=args.audit_mib,
        store_id=sid,
        force=args.force,
    )
    print(f"created snapshot store {args.path} ({args.size_mib} MiB, store_id={created_id.hex()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
