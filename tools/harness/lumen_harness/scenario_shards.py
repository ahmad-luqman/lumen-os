"""Stable PR scenario membership and duplicate evidence validation (#681).

The CLI checks a merged PR JUnit report. Heavy reports intentionally repeat
testcases across shards and must not use this check.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

from lumen_harness.gvisor import Shard

ENV = "LUMEN_SCENARIO_SHARD"


def parse_shard(raw: str) -> Shard | None:
    """Empty means unsharded; invalid nonempty selectors raise ValueError."""
    return Shard.parse(raw) if raw.strip() else None


def belongs_to_shard(nodeid: str, shard: Shard) -> bool:
    """Membership depends only on the UTF-8 nodeid and the shard selector."""
    return zlib.crc32(nodeid.encode("utf-8")) % shard.total == shard.index - 1


def check_unique_junit(path: Path) -> int:
    """Reject repeated PR testcases, including skipped cases, in merged evidence."""
    seen: set[tuple[str, str]] = set()
    duplicates = False
    for case in ET.parse(path).iter("testcase"):
        key = (case.get("classname", ""), case.get("name", ""))
        if key in seen:
            print(f"scenario-shards: duplicate testcase {key[0]}::{key[1]}", file=sys.stderr)
            duplicates = True
        seen.add(key)
    return int(duplicates)


if __name__ == "__main__":
    raise SystemExit(check_unique_junit(Path(sys.argv[1])))
