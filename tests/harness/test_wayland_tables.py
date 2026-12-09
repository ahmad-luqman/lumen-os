"""The committed wire metadata must be exactly reproducible from the pinned XML."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_wayland_tables_regenerate(tmp_path):
    output = tmp_path / "tables.rs"
    subprocess.run(
        [sys.executable, str(ROOT / "tools/wayland-tables.py"), "--output", str(output)],
        cwd=tmp_path,
        check=True,
    )
    assert output.read_bytes() == (ROOT / "crates/lumen-wayland/src/tables.rs").read_bytes()
