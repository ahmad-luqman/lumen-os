"""M12 W2: real shm clients, exact pixels and protocol failures (#696)."""

import re

import pytest
from lumen_harness import gui, require_gui_apps_rootfs, require_gui_rootfs, require_heavy_shard
from lumen_harness.klog import (
    WAYLAND_BOUND_DEBUG,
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


def start(boot, tmp_path, *, tablet: bool = False):
    disk = copy_gui_rootfs(tmp_path, src=require_gui_rootfs())
    m = boot("qemutest", devices=Devices(blk_image=disk, tablet=tablet))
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


def _lines_in_order(text: str, wanted: list[str]) -> bool:
    """Whether `term text`'s rows (each printed after a `|`) hold `wanted` in order.

    An entry starting with `re:` is matched as a full-line regular expression.
    """
    lines = [line.removeprefix("|").strip() for line in text.splitlines()]
    pos = 0
    for want in wanted:
        if want.startswith("re:"):
            pat = re.compile(want.removeprefix("re:"))
            found = next((i for i in range(pos, len(lines)) if pat.fullmatch(lines[i])), None)
            if found is None:
                return False
            pos = found + 1
        else:
            try:
                pos = lines.index(want, pos) + 1
            except ValueError:
                return False
    return True


def test_seat_delivers_keys_and_pointer(boot, tmp_path):
    """M12 W3 (#697): wl_seat keyboard, pointer, hover and surface type/key."""
    m = start(boot, tmp_path, tablet=True)
    wid = terminal(m, f"{PROBE} seat")
    gui.wait_for(
        m,
        "seat probe ready",
        lambda: run(m, f"term text {wid}"),
        lambda text: "ready wl_probe" in text,
        60,
    )
    row = gui.wait_for(m, "seat probe surface", lambda: surfaces(m), bool, 60)[0]
    terminal_root = next(
        r for r in gui.ui_tree(m) if r["role"] == "window" and str(r["window"]) == wid
    )
    if "focused" not in row["state"]:
        reply = gui.invoke(m, row["id"], "focus", animating=True)
        assert reply.row is not None and "focused" in reply.row["state"], reply
    # Step 1: ready wl_probe, mapped keymap check, then kbd-enter once focused.
    gui.wait_for(
        m,
        "ready, keymap ok, then kbd-enter",
        lambda: run(m, f"term text {wid}"),
        lambda text: _lines_in_order(text, ["ready wl_probe", r"re:keymap \d+ ok", "kbd-enter"]),
        60,
    )
    # Step 2: QMP send-key a gives key 30 1 and key 30 0.
    gui.confirmed_keys(m, ["a"])
    gui.wait_for(
        m,
        "hardware key a delivered",
        lambda: run(m, f"term text {wid}"),
        lambda text: _lines_in_order(text, ["kbd-enter", "key 30 1", "key 30 0"]),
        60,
    )
    # Step 3: QMP click in the window gives ptr-enter, button 272 1, button 272 0.
    x, y, w, h = gui.bounds(row)
    click_x, click_y = x + w // 2, y + h // 2
    gui.click(m, click_x, click_y)
    gui.wait_for(
        m,
        "pointer enter and click delivered",
        lambda: run(m, f"term text {wid}"),
        lambda text: _lines_in_order(text, ["ptr-enter", "button 272 1", "button 272 0"]),
        60,
    )
    # Step 4: ui invoke <surface> type hi gives keys for h (35) and i (23).
    reply = gui.invoke(m, row["id"], "type", "hi", animating=True)
    assert reply.row is not None and reply.message is None, reply
    gui.wait_for(
        m,
        "typed hi delivered",
        lambda: run(m, f"term text {wid}"),
        lambda text: _lines_in_order(text, ["key 35 1", "key 35 0", "key 23 1", "key 23 0"]),
        60,
    )
    gui.invoke(m, row["id"], "type", "H", animating=True)
    gui.wait_for(
        m,
        "Shift modifiers delivered",
        lambda: run(m, f"term text {wid}"),
        lambda text: re.search(r"modifiers 1 ", text) is not None,
        60,
    )
    # Step 5: raising the terminal covers the click point, so hover emits ptr-leave
    # (FocusLost itself only emits kbd-leave).
    tx, ty, tw, th = gui.bounds(terminal_root)
    assert tx <= click_x < tx + tw and ty <= click_y < ty + th, (
        f"terminal frame {(tx, ty, tw, th)} does not cover click point {(click_x, click_y)}"
    )
    gui.invoke(m, terminal_root["id"], "focus", animating=True)
    gui.wait_for(
        m,
        "kbd-leave and ptr-leave delivered",
        lambda: run(m, f"term text {wid}"),
        lambda text: "kbd-leave" in text and "ptr-leave" in text,
        60,
    )
    gui.wait_for(
        m,
        "surface loses focus",
        lambda: surfaces(m),
        lambda rows: bool(rows) and "focused" not in rows[0]["state"],
        60,
    )
    # Step 6: ui invoke <surface> type x on the unfocused window answers Failed: not focused
    # and emits no key event for x (evdev 45).
    reply = gui.invoke(m, row["id"], "type", "x", animating=True)
    assert reply.row is None and reply.message == "ui invoke: not focused", reply
    gui.invoke(m, row["id"], "focus", animating=True)
    gui.invoke(m, row["id"], "type", "y", animating=True)
    text = gui.wait_for(
        m,
        "refocused y release barrier",
        lambda: run(m, f"term text {wid}"),
        lambda text: "key 21 0" in text,
        60,
    )
    assert "key 45" not in text.split("key 21 0", 1)[0]
    run(m, "wayland stop", 60)
    wait_gone(m)


def test_subsurfaces_composite(boot, tmp_path):
    """W4: sibling alpha blending, right-edge clipping and cycle/count errors."""
    m = start(boot, tmp_path)
    wid = terminal(m, f"{PROBE} sub")
    gui.wait_for(
        m,
        "subsurface frame presented",
        lambda: run(m, f"term text {wid}"),
        lambda text: "ready sub" in text,
        60,
    )
    row = gui.wait_for(m, "subsurface toplevel", lambda: surfaces(m), bool, 60)[0]
    reply = gui.invoke(m, row["id"], "focus", animating=True)
    assert reply.row is not None and "focused" in reply.row["state"], reply
    x, y, w, h = gui.bounds(reply.row)
    assert (w, h) == (64, 48)
    with Image.open(m.screendump("subsurfaces.png")) as image:
        pixels = image.convert("RGB")
        # Check every pixel, including the untouched border and both overlap edges.
        for py in range(h):
            for px in range(w):
                expected = (0, 0, 255)
                if 8 <= px < 40 and 8 <= py < 40:
                    expected = (255, 0, 0)
                if 24 <= px < 64 and 8 <= py < 40:
                    expected = (127, 128, 0) if px < 40 else (0, 128, 127)
                assert pixels.getpixel((x + px, y + py)) == expected, (px, py)
        # The overhanging eight columns must not paint the right-hand frame.
        border = pixels.getpixel((x + w, y + 4))
        for py in range(8, 40):
            assert pixels.getpixel((x + w, y + py)) == border, py
    run(m, "wayland stop", 60)
    wait_gone(m)
    run(m, "wayland start")
    for case, expected in {
        "cycle": r"error wl_subcompositor#\d+ 1 subsurface parent would create a cycle",
        "subsurfaces": r"error wl_display#1 2 too many subsurfaces",
    }.items():
        out = run(m, f"linux {PROBE} bad {case}", 60)
        assert re.search(rf"^{expected}$", out, re.MULTILINE), out
        assert f"linux: {PROBE} exit=0 leaked_frames=0" in out, out
        wait_gone(m)
    run(m, "wayland stop")


def start_apps(boot, tmp_path):
    disk = copy_gui_rootfs(tmp_path, src=require_gui_apps_rootfs(), name="alpine-gui-apps.ext4")
    m = boot("qemutest", devices=Devices(blk_image=disk), cmdline="lumen.log=debug")
    m.expect(PROMPT, 120)
    gui.start_desktop(m)
    run(m, "wayland start")
    return m


@pytest.mark.heavy
def test_foot_runs_a_shell(boot, tmp_path):
    """W4's four steps: foot window, focus, type/key, shell-created file."""
    require_heavy_shard("Wayland real apps", 4)
    m = start_apps(boot, tmp_path)
    terminal(m, "/usr/bin/foot --title=foot /bin/sh")
    rows = gui.wait_for(
        m,
        "foot window",
        lambda: gui.ui_tree(m),
        lambda rows: (
            any(r["role"] == "window" and r["name"] == "foot" for r in rows)
            and any(r["role"] == "surface" for r in rows)
        ),
        120,
    )
    window = next(r["window"] for r in rows if r["role"] == "window" and r["name"] == "foot")
    row = next(r for r in rows if r["role"] == "surface" and r["window"] == window)
    reply = gui.invoke(m, row["id"], "focus", animating=True)
    assert reply.row is not None and "focused" in reply.row["state"], reply
    reply = gui.invoke(m, row["id"], "type", "echo ok > /tmp/foot-ok", animating=True)
    assert reply.row is not None and reply.message is None, reply
    reply = gui.invoke(m, row["id"], "key", "Enter", animating=True)
    assert reply.row is not None and reply.message is None, reply
    gui.wait_for(
        m,
        "foot's shell writes ok",
        lambda: run(m, "linux /bin/cat /tmp/foot-ok", 60),
        lambda text: re.search(r"^ok$", text, re.MULTILINE) is not None,
        120,
    )
    run(m, "wayland stop", 60)
    wait_gone(m)


@pytest.mark.heavy
def test_gtk3_demo_opens_a_window(boot, tmp_path):
    """W4 measurement gate: GTK must create a surface and commit its first buffer."""
    require_heavy_shard("Wayland real apps", 4)
    m = start_apps(boot, tmp_path)
    terminal(m, "/usr/bin/gtk3-demo")
    rows = gui.wait_for(
        m,
        "GTK demo commits a buffer",
        lambda: surfaces(m),
        lambda rows: any(progress(r)[3] >= 1 for r in rows),
        120,
    )
    pid = next(progress(row)[0] for row in rows if progress(row)[3] >= 1)
    # Mutants: drop lumen.log=debug or disconnect GTK after its first buffer.
    serial = m.output
    assert any(
        match["pid"] == str(pid) and match["interface"] == "xdg_wm_base"
        for match in re.finditer(WAYLAND_BOUND_DEBUG, serial, re.MULTILINE)
    ), serial
    assert not re.search(r"wayland:.*disconnected: protocol error\b", serial), serial
    run(m, "wayland stop", 60)
    wait_gone(m)
    reasons = [
        match["reason"]
        for match in re.finditer(WAYLAND_DISCONNECTED_INFO, m.output, re.MULTILINE)
        if match["pid"] == str(pid)
    ]
    assert reasons == ["stopped"], reasons
