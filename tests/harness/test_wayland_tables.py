"""The committed wire metadata must be exactly reproducible from the pinned XML."""

import runpy
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_wayland_tables_regenerate(tmp_path):
    output = tmp_path / "tables.rs"
    subprocess.run(
        [sys.executable, str(ROOT / "tools/wayland-tables.py"), "--output", str(output)],
        cwd=tmp_path,
        check=True,
    )
    assert output.read_bytes() == (ROOT / "crates/lumen-wayland/src/tables.rs").read_bytes()


@pytest.mark.parametrize("direction", ["request", "event"])
@pytest.mark.parametrize("count", [28, 29])
def test_fd_signature_limit(tmp_path, direction, count):
    args = '<arg name="fd" type="fd"/>' * count
    (tmp_path / "probe.xml").write_text(
        f'<protocol name="probe"><interface name="probe" version="1">'
        f'<{direction} name="rights">{args}</{direction}></interface></protocol>'
    )
    generate = runpy.run_path(str(ROOT / "tools/wayland-tables.py"))["generate"]
    generate.__globals__["PROTOCOLS"] = tmp_path
    if count > 28:
        with pytest.raises(ValueError, match="more than 28 fds"):
            generate()
    else:
        assert f'signature: "{"h" * count}"' in generate()


@pytest.mark.parametrize("direction", ["request", "event"])
def test_deprecation_is_event_only(tmp_path, direction):
    (tmp_path / "probe.xml").write_text(
        f'<protocol name="probe"><interface name="probe" version="2">'
        f'<{direction} name="old" deprecated-since="2"/></interface></protocol>'
    )
    generate = runpy.run_path(str(ROOT / "tools/wayland-tables.py"))["generate"]
    generate.__globals__["PROTOCOLS"] = tmp_path
    if direction == "request":
        with pytest.raises(ValueError, match="deprecated request"):
            generate()
    else:
        assert "deprecated_since: Some(2)" in generate()
