"""GPT builder bytes, geometry, mixed-endian UUIDs and CRC validation."""

from uuid import UUID

import pytest
from lumen_harness import REPO_ROOT
from lumen_harness.gpt import Partition, read, write

PARTS = [
    Partition(2048, 8191, UUID("11111111-2222-3333-4444-555555555555"), "first"),
    Partition(8192, 14335, UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"), "second"),
]


def test_gpt_fixture_and_roundtrip(tmp_path):
    image = tmp_path / "disk.img"
    write(image, 32768, PARTS)
    with image.open("rb") as f:
        assert f.read(34 * 512) == (REPO_ROOT / "tests/fixtures/gpt/first34.bin").read_bytes()
    assert read(image) == PARTS
    with image.open("rb") as f:
        f.seek(-512, 2)
        assert f.read(8) == b"EFI PART"


def test_gpt_4kn_and_crc_rejection(tmp_path):
    image = tmp_path / "disk.img"
    write(image, 32768, PARTS, sector_size=4096)
    assert read(image, sector_size=4096) == PARTS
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
