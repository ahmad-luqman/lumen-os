"""GPT builder bytes, geometry, mixed-endian UUIDs and CRC validation."""

from uuid import UUID

import pytest
from lumen_harness import REPO_ROOT
from lumen_harness.gpt import Partition, read, write

FIXTURE_PARTS = [
    Partition(2048, 8191, UUID("11111111-2222-3333-4444-555555555555"), "first"),
    Partition(8192, 14335, UUID("fedcba98-7654-3210-0123-456789abcdef"), "second"),
]

PARTS = [
    Partition(2048, 8191, UUID("01234567-89ab-cdef-0123-456789abcdef"), "first"),
    Partition(8192, 14335, UUID("89abcdef-0123-4567-89ab-cdef01234567"), "second"),
]


def test_gpt_fixture_and_roundtrip(tmp_path):
    image = tmp_path / "disk.img"
    write(image, 32768, FIXTURE_PARTS)
    with image.open("rb") as f:
        assert f.read(34 * 512) == (REPO_ROOT / "tests/fixtures/gpt/first34.bin").read_bytes()
    assert read(image) == FIXTURE_PARTS
    assert read(image, backup=True) == FIXTURE_PARTS
    write(image, 32768, PARTS)
    assert read(image) == PARTS
    assert read(image, backup=True) == PARTS
    with image.open("rb") as f:
        f.seek(2 * 512 + 16)
        assert f.read(16) == PARTS[0].guid.bytes_le


def test_gpt_4kn_and_crc_rejection(tmp_path):
    image = tmp_path / "disk.img"
    write(image, 32768, PARTS, sector_size=4096)
    assert read(image, sector_size=4096) == PARTS
    assert read(image, sector_size=4096, backup=True) == PARTS
    with image.open("r+b") as f:
        f.seek(8192)
        f.write(b"\0")
    with pytest.raises(ValueError, match="array CRC"):
        read(image, sector_size=4096)


def test_gpt_invalid_extents_and_duplicate_guids(tmp_path):
    for parts in [
        [PARTS[0], PARTS[0]],
        [Partition(1, 3000, PARTS[0].guid)],
        [Partition(2048, 3000, UUID(int=0))],
    ]:
        with pytest.raises(ValueError):
            write(tmp_path / "bad.img", 32768, parts)


@pytest.mark.parametrize(
    "offset,repair,message",
    [
        (16, False, "header CRC"),
        (24, True, "locations"),
        (32, True, "locations"),
        (72, True, "locations"),
        (-512, False, "array CRC"),
    ],
)
def test_gpt_backup_validates_locations_and_crcs(tmp_path, offset, repair, message):
    import struct
    import zlib

    image = tmp_path / "disk.img"
    write(image, 32768, PARTS)
    with image.open("r+b") as f:
        at = 32767 * 512
        f.seek(at + offset)
        value = f.read(1)
        f.seek(at + offset)
        f.write(bytes([value[0] ^ 1]))
        if repair:
            f.seek(at)
            h = bytearray(f.read(512))
            h[16:20] = bytes(4)
            struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
            f.seek(at)
            f.write(h)
    with pytest.raises(ValueError, match=message):
        read(image, backup=True)
