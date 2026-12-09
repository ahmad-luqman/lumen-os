"""M12 W2: real shm clients, exact pixels and protocol failures (#696)."""

import re

from lumen_harness import gui, require_gui_rootfs
from lumen_harness.klog import (
    WAYLAND_DISCONNECTED_INFO,
    WAYLAND_LISTENING_INFO,
    WAYLAND_STOPPED_INFO,
)
from lumen_harness.qemu import Devices
from lumen_harness.rootfs import copy_gui_rootfs
from lumen_harness.shell import PROMPT, run
from PIL import Image

RNG_WARNING = r"WARN  exec: AT_RANDOM: no seeded RNG; using TSC/time fallback$"
PROBE = "/usr/local/bin/wl_probe"
PROGRESS = re.compile(r"pid=(\d+) size=(\d+)x(\d+) commits=(\d+) frames=(\d+)")


def start(boot, tmp_path):
    disk = copy_gui_rootfs(tmp_path, src=require_gui_rootfs())
    m = boot("qemutest", devices=Devices(blk_image=disk))
    m.expect(PROMPT, 120)
    gui.start_desktop(m)
    run(m, "wayland start")
    assert re.search(WAYLAND_LISTENING_INFO, m.output, re.MULTILINE)
    return m


def terminal(m, command):
    out = run(m, f"terminal linux {command}", 60, allow=RNG_WARNING)
    match = re.fullmatch(r"terminal: window (\d+)\n", out)
    assert match, out
    return match[1]


def surfaces(m):
    return [row for row in gui.ui_tree(m) if row["role"] == "surface"]


def progress(row):
    match = PROGRESS.fullmatch(row["value"])
    assert match, row
    return tuple(map(int, match.groups()))


def no_clients(m):
    out = run(m, "wayland status")
    return not any(re.fullmatch(r"\d+ \d+ \d+ \d+ \d+ \d+", line) for line in out.splitlines())


def wait_gone(m):
    gui.wait_for(
        m,
        "all Wayland windows and clients closed",
        lambda: (surfaces(m), no_clients(m)),
        lambda got: not got[0] and got[1],
        60,
    )


def test_weston_simple_shm_renders(boot, tmp_path):
    m = start(boot, tmp_path)
    terminal(m, "/usr/bin/weston-simple-shm")
    rows = gui.wait_for(
        m,
        "250x250 simple-shm surface",
        lambda: surfaces(m),
        lambda rows: any(progress(r)[1:3] == (250, 250) for r in rows),
        60,
    )
    x, y, w, h = gui.bounds(rows[0])

    def crop():
        with Image.open(m.screendump("simple-shm-changing.png")) as image:
            return image.convert("RGB").crop((x, y, x + w, y + h)).tobytes()

    first_pixels = gui.wait_for(
        m,
        "client pixels presented",
        crop,
        lambda pixels: len(set(zip(pixels[::3], pixels[1::3], pixels[2::3]))) >= 2,
        60,
    )
    first = progress(rows[0])
    rows = gui.wait_for(
        m,
        "frame callbacks drive another commit",
        lambda: surfaces(m),
        lambda rows: any(progress(r)[3] > first[3] and progress(r)[4] >= 2 for r in rows),
        60,
    )
    gui.wait_for(m, "client-area pixels change", crop, lambda pixels: pixels != first_pixels, 60)
    row = rows[0]
    root = next(r for r in gui.ui_tree(m) if r["role"] == "window" and r["window"] == row["window"])
    assert root["name"] == "simple-shm", root
    x, y, w, h = gui.bounds(row)
    with Image.open(m.screendump("simple-shm.png")) as image:
        colours = image.convert("RGB").crop((x, y, x + w, y + h)).getcolors(w * h)
        assert colours and len(colours) >= 2
    gui.invoke(m, root["id"], "close", animating=True)
    wait_gone(m)


# Exact protocol texts, with object IDs chosen by the probe.
BAD = {
    "opcode": r"error wl_display#1 1 invalid method 9, object wl_display#1",
    "object": r"error wl_display#1 0 invalid object 999",
    "newid": r"error wl_display#1 1 invalid arguments for wl_display#1.get_registry",
    "fd": r"error wl_display#1 1 invalid arguments for wl_shm#\d+.create_pool",
    "pipe": r"error wl_shm#\d+ 2 invalid fd",
    "size": r"error wl_display#1 1 invalid arguments for wl_display#1.sync",
    "huge": r"closed",
    "stride": r"error wl_shm_pool#\d+ 1 invalid width, height or stride \(16x16, 32\)",
    "format": r"error wl_shm_pool#\d+ 0 invalid format 0x34325258",
    "shrink": r"error wl_shm_pool#\d+ 2 shrinking pool invalid",
    "truncate": r"error wl_buffer#\d+ 2 error accessing SHM buffer",
    "scale": r"error wl_surface#\d+ 0 buffer scale must be at least one \('0' specified\)",
    "transform": r"error wl_surface#\d+ 1 buffer transform must be a valid transform \('-1' specified\)",
    "unconfigured": r"error xdg_surface#\d+ 3 buffer committed before configure acknowledged",
    "serial": r"error xdg_surface#\d+ 4 invalid configure serial",
    "remap": r"remapped",
    "windows": r"error wl_display#1 2 too many Wayland windows",
    "fds": r"error wl_display#1 2 too many descriptors",
    "big": r"error wl_display#1 2 window is larger than the screen",
}


def test_probe_pixels_and_protocol_errors(boot, tmp_path):
    m = start(boot, tmp_path)
    assert "wayland: already running" in run(m, "wayland start", allow=r".*already running.*")
    wid = terminal(m, f"{PROBE} paint")
    gui.wait_for(
        m,
        "paint ready",
        lambda: run(m, f"term text {wid}"),
        lambda text: "ready wl_probe" in text,
        60,
    )
    row = gui.wait_for(m, "paint surface", lambda: surfaces(m), bool, 60)[0]
    terminal_root = next(
        r for r in gui.ui_tree(m) if r["role"] == "window" and str(r["window"]) == wid
    )
    gui.invoke(m, terminal_root["id"], "focus", animating=True)
    row = gui.wait_for(
        m,
        "surface loses focus",
        lambda: surfaces(m),
        lambda rows: bool(rows) and "focused" not in rows[0]["state"],
        60,
    )[0]
    assert "focused" not in row["state"], row
    reply = gui.invoke(m, row["id"], "focus", animating=True)
    assert reply.row is not None and "focused" in reply.row["state"], reply
    pid, w, h, _, _ = progress(row)
    assert (w, h) == (64, 48)
    x, y, _, _ = gui.bounds(row)
    points = [(x + 16, y + 12), (x + 48, y + 12), (x + 16, y + 36), (x + 48, y + 36)]

    def pixels(name):
        with Image.open(m.screendump(name)) as image:
            rgb = image.convert("RGB")
            return [rgb.getpixel(p) for p in points]

    assert pixels("paint.png") == [(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255)]
    run(m, f"linux /bin/kill -USR1 {pid}", 60)
    gui.wait_for(
        m,
        "damaged frame presented",
        lambda: run(m, f"term text {wid}"),
        lambda text: "wl_probe: damaged" in text,
        60,
    )
    assert pixels("damage.png") == [(255, 255, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255)]
    run(m, "wayland stop", 60)
    assert any(
        match["pid"] == str(pid) and match["reason"] == "stopped"
        for match in re.finditer(WAYLAND_DISCONNECTED_INFO, m.output, re.MULTILINE)
    )
    assert re.search(WAYLAND_STOPPED_INFO, m.output, re.MULTILINE)
    wait_gone(m)
    run(m, "wayland start")
    out = run(m, f"linux {PROBE} frames 3", 60)
    assert "frames 3\n" in out and f"linux: {PROBE} exit=0 leaked_frames=0" in out, out
    wait_gone(m)
    for case, expected in BAD.items():
        before = len(m.output)
        out = run(m, f"linux {PROBE} bad {case}", 60)
        assert f"linux: {PROBE} exit=0 leaked_frames=0" in out, (case, out)
        match = re.search(rf"^{expected}$", out, re.MULTILINE)
        assert match, (case, out)
        wait_gone(m)
        log = m.output[before:]
        reasons = [m["reason"] for m in re.finditer(WAYLAND_DISCONNECTED_INFO, log, re.MULTILINE)]
        if case == "huge":
            assert "oversized message" in reasons
        elif case != "remap":
            iface, code, message = match[0].removeprefix("error ").split(" ", 2)
            assert f"protocol error on {iface}: {code} {message}" in reasons
    run(m, "wayland stop")
    assert run(m, "echo wayland-alive") == "wayland-alive\n"
