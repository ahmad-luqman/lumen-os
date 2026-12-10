"""Deterministic GPT fixture images, in logical sectors; no external partitioning tool."""

import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

LINUX_DATA = UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
DISK_GUID = UUID("01234567-89ab-cdef-0123-456789abcdef")


@dataclass(frozen=True)
class Partition:
    first: int
    last: int
    guid: UUID
    name: str = ""
    type_guid: UUID = LINUX_DATA


def _chs(lba: int) -> bytes:
    """The MBR CHS triple for `lba` on GPT fdisk's 255-head, 63-sector geometry."""
    cyl, rem = divmod(lba, 255 * 63)
    if cyl > 1023:
        return b"\xfe\xff\xff"
    head, sec = divmod(rem, 63)
    return bytes([head, ((cyl >> 2) & 0xC0) | (sec + 1), cyl & 0xFF])


def write(
    path: Path,
    sectors: int,
    partitions: list[Partition],
    *,
    sector_size: int = 512,
    disk_guid: UUID = DISK_GUID,
) -> None:
    """Write both GPT headers and arrays to a fresh sparse image."""
    if sector_size < 512 or sector_size & (sector_size - 1) or len(partitions) > 128:
        raise ValueError("invalid sector size or partition count")
    array = bytearray(128 * 128)
    array_sectors = (len(array) + sector_size - 1) // sector_size
    first, last = 2 + array_sectors, sectors - array_sectors - 2
    if first > last:
        raise ValueError("disk too small")
    seen = set()
    for i, part in enumerate(partitions):
        if (
            not first <= part.first <= part.last <= last
            or part.guid.int == 0
            or part.type_guid.int == 0
        ):
            raise ValueError("invalid partition")
        if part.guid in seen or any(
            part.first <= p.last and p.first <= part.last for p in partitions[:i]
        ):
            raise ValueError("duplicate GUID or overlapping partitions")
        seen.add(part.guid)
        name = part.name.encode("utf-16-le")
        if len(name) > 72:
            raise ValueError("partition name too long")
        struct.pack_into(
            "<16s16sQQQ72s",
            array,
            i * 128,
            part.type_guid.bytes_le,
            part.guid.bytes_le,
            part.first,
            part.last,
            0,
            name,
        )
    mbr = bytearray(sector_size)
    # Protective entry: CHS start 0/0/2 and the end LBA's CHS on a 255-head,
    # 63-sector geometry (FE FF FF past cylinder 1023), as GPT fdisk 1.0.10
    # emits; the committed fixture is its real output.
    struct.pack_into(
        "<B3sB3sII",
        mbr,
        446,
        0,
        b"\x00\x02\x00",
        0xEE,
        _chs(min(sectors - 1, 0xFFFFFFFF)),
        1,
        min(sectors - 1, 0xFFFFFFFF),
    )
    mbr[510:512] = b"\x55\xaa"

    def header(at: int, alternate: int, entries: int) -> bytes:
        h = bytearray(sector_size)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            h,
            0,
            b"EFI PART",
            0x10000,
            92,
            0,
            0,
            at,
            alternate,
            first,
            last,
            disk_guid.bytes_le,
            entries,
            128,
            128,
            zlib.crc32(array),
        )
        struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
        return bytes(h)

    with path.open("wb") as f:
        f.truncate(sectors * sector_size)
        for lba, data in [
            (0, mbr),
            (1, header(1, sectors - 1, 2)),
            (2, array),
            (sectors - 1 - array_sectors, array),
            (sectors - 1, header(sectors - 1, 1, sectors - 1 - array_sectors)),
        ]:
            f.seek(lba * sector_size)
            f.write(data)


def read(path: Path, *, sector_size: int = 512, backup: bool = False) -> list[Partition]:
    """Decode and CRC-check either header and its array, including header locations."""
    with path.open("rb") as f:
        sectors = path.stat().st_size // sector_size
        at = sectors - 1 if backup else 1
        f.seek(at * sector_size)
        h = bytearray(f.read(sector_size))
        if h[:8] != b"EFI PART":
            raise ValueError("GPT signature")
        size, expected = struct.unpack_from("<II", h, 12)
        if not 92 <= size <= sector_size:
            raise ValueError("GPT header size")
        h[16:20] = bytes(4)
        if zlib.crc32(h[:size]) != expected:
            raise ValueError("GPT header CRC")
        entries, count, stride, crc = struct.unpack_from("<QIII", h, 72)
        if stride not in (128, 256, 512) or count * stride > 1 << 20:
            raise ValueError("GPT array size")
        my_lba, alternate = struct.unpack_from("<QQ", h, 24)
        expected_entries = (
            sectors - 1 - (count * stride + sector_size - 1) // sector_size if backup else 2
        )
        if (my_lba, alternate, entries) != (at, 1 if backup else sectors - 1, expected_entries):
            raise ValueError("GPT header locations")
        f.seek(entries * sector_size)
        array = f.read(count * stride)
        if len(array) != count * stride or zlib.crc32(array) != crc:
            raise ValueError("GPT array CRC")
    result = []
    for at in range(0, len(array), stride):
        kind, guid, first, last, _, name = struct.unpack_from("<16s16sQQQ72s", array, at)
        if kind == bytes(16):
            continue
        result.append(
            Partition(
                first,
                last,
                UUID(bytes_le=guid),
                name.decode("utf-16-le").rstrip("\0"),
                UUID(bytes_le=kind),
            )
        )
    return result
