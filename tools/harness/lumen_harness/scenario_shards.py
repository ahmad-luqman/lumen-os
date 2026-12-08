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
# CI run 48176978510's measured JUnit times for M=2: unsalted 1430 s / 2213 s
# (194 / 209 tests); salt "5" gives 1793 s / 1850 s (199 / 204 tests).
# Re-pick from measured JUnit times if shards drift apart: this is a tuning
# value, not a correctness input. Keep it fixed across collections and workers.
SCENARIO_SHARD_SALT = "5"


def parse_shard(raw: str) -> Shard | None:
    """Empty means unsharded; invalid nonempty selectors raise ValueError."""
    return Shard.parse(raw) if raw.strip() else None


def belongs_to_shard(nodeid: str, shard: Shard) -> bool:
    """With the fixed salt, membership depends only on the nodeid and selector."""
    return zlib.crc32(f"{SCENARIO_SHARD_SALT}:{nodeid}".encode()) % shard.total == shard.index - 1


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
