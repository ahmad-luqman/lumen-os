"""Stable PR scenario membership and duplicate evidence validation (#681).

The CLI checks for testcases shared by separate PR shard reports. Heavy reports
intentionally repeat testcases across shards and must not use this check.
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
    """Membership depends only on the nodeid and selector."""
    return zlib.crc32(nodeid.encode("utf-8")) % shard.total == shard.index - 1


def check_unique_junit(paths: list[Path]) -> int:
    """Reject cross-file testcase overlap, allowing repeated phases within a shard."""
    if not paths:
        print("scenario-shards: expected shard JUnit files", file=sys.stderr)
        return 1
    seen: dict[tuple[str, str], Path] = {}
    duplicates = False
    for path in paths:
        try:
            root = ET.parse(path)
        except FileNotFoundError:
            print(f"scenario-shards: missing file {path}", file=sys.stderr)
            return 1
        except OSError:
            print(f"scenario-shards: cannot read file {path}", file=sys.stderr)
            return 1
        except (ET.ParseError, LookupError, ValueError):
            print(f"scenario-shards: invalid XML in {path}", file=sys.stderr)
            return 1
        keys = dict.fromkeys(
            (case.get("classname", ""), case.get("name", "")) for case in root.iter("testcase")
        )
        for key in keys:
            if key in seen and seen[key] != path:
                print(
                    f"scenario-shards: duplicate testcase {key[0]}::{key[1]} "
                    f"in {seen[key]} and {path}",
                    file=sys.stderr,
                )
                duplicates = True
            else:
                seen[key] = path
    return int(duplicates)


if __name__ == "__main__":
    raise SystemExit(check_unique_junit([Path(arg) for arg in sys.argv[1:]]))
