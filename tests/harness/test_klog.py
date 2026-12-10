"""lumen_harness.klog's host-timed warnings and the "no warning" check."""

import re
from pathlib import Path

import pytest
from lumen_harness.klog import (
    HELD_ALL,
    HELD_BACK,
    HOLDING,
    HOST_TIMED,
    OOM_EXITING_INFO,
    OOM_FALLBACK_WARNING,
    OOM_KILL_WARNING,
    OOM_POLL_INFO,
    OOM_WRITABLE_FALLBACK_WARNING,
    SNAP_CLEAN_ATTACHED_INFO,
    SNAP_COMMIT_UNREADABLE_ERROR,
    SNAP_COMMITTED_INFO,
    SNAP_CRASH_RECOVERY_WARN,
    SNAP_FOREIGN_STORE_ERROR,
    SNAP_MISSING_STORE_ERROR,
    SNAP_TAKEN_INFO,
    SNAP_UNDO_COMPLETED_INFO,
    SNAP_UNDO_INFO,
    UNDERRUNS,
    is_host_timed,
    unexpected_warnings,
    without_stamp,
)

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = [(e, h) for h in HOST_TIMED for e in h.examples]
NEAR_MISSES = [(e, h) for h in HOST_TIMED for e in h.near_misses]


@pytest.mark.parametrize("h", HOST_TIMED, ids=lambda h: h.text)
def test_each_host_timed_text_is_in_the_kernel_once_with_an_example(h):
    assert (ROOT / h.source).read_text().count(h.text) == 1, (h.source, h.text)
    assert h.examples and h.near_misses, h.text


@pytest.mark.parametrize(("example", "h"), EXAMPLES, ids=[e[:60] for e, _ in EXAMPLES])
def test_each_example_is_left_out_and_matches_its_own_pattern_only(example, h):
    stamped = f"[    1.204210] {example}"
    assert (
        is_host_timed(stamped, accel="tcg")
        and unexpected_warnings(stamped + "\n", accel="tcg") == []
    )
    assert [g for g in HOST_TIMED if re.match(g.pattern, without_stamp(stamped))] == [h]
    # And it is the kernel's text, its placeholders filled in.
    words = re.split(r"\{[^}]*\}", h.text)
    assert re.search(".+".join(map(re.escape, words)), example), (h.text, example)


@pytest.mark.parametrize(("near", "h"), NEAR_MISSES, ids=[e[:60] for e, _ in NEAR_MISSES])
def test_each_near_miss_is_unexpected(near, h):
    # A warning beside the host-timed one (its file's, or its subsystem's)
    # stays unexpected: the pattern isn't the whole subsystem.
    assert not is_host_timed(f"[    1.204210] {near}", accel="tcg"), (h.text, near)


def test_other_warnings_and_errors_are_unexpected():
    out = (
        "[    0.100000] INFO  boot: boot complete\n"
        "[    0.200000] WARN  boot: timeline: kmain 0.1 ms (incomplete)\n"
        "[    0.300000] ERROR mouse: 0000:00:03.0: the mouse thread (a bug): not held\n"
        "[    0.400000] WARN  sound: a sound found the queue empty 2 times (underruns)\n"
        "[    0.500000] WARN  irq: unexpected interrupt on vector 0x8f\n"
    )
    assert unexpected_warnings(out, accel="kvm") == [
        "[    0.200000] WARN  boot: timeline: kmain 0.1 ms (incomplete)",
        "[    0.300000] ERROR mouse: 0000:00:03.0: the mouse thread (a bug): not held",
        "[    0.500000] WARN  irq: unexpected interrupt on vector 0x8f",
    ]
    assert unexpected_warnings(out, "irq", accel="kvm") == [
        "[    0.500000] WARN  irq: unexpected interrupt on vector 0x8f"
    ]
    assert unexpected_warnings(out, "time", accel="kvm") == []


def test_a_first_tick_missing_is_the_hosts_only_under_tcg():
    # Under KVM a tick due while the vCPU is descheduled is delivered as it
    # resumes: no stall makes the first one missing for 100 ms. Under TCG
    # the host can starve QEMU's timer thread meanwhile. Any accelerator
    # but TCG counts as KVM (fails closed).
    line = "[    0.400000] WARN  irq: no timer interrupt in 100 ms"
    for accel in ("kvm", "kvm,kernel-irqchip=split", "hvf"):
        assert unexpected_warnings(line + "\n", accel=accel) == [line], accel
    assert is_host_timed(line, accel="tcg")
    # And a longer line is something else, even under TCG.
    assert not is_host_timed(line + " on cpu 3", accel="tcg")


def test_a_broken_pit_is_unexpected():
    # The PIT measured again after an imprecise HPET calibration failed: a
    # broken PIT (time.rs's the_steadier), not the host's.
    line = (
        "[    1.000000] WARN  time: tsc calibration: against the HPET within 1.4% (past the 1.0% allowed), "
        "against the PIT it failed (it didn't count through a window): kept the HPET"
    )
    assert unexpected_warnings(line + "\n", accel="tcg") == [line]


def test_a_warning_after_part_of_a_line_is_found():
    out = "lumen> ech[    0.200000] WARN  boot: timeline: kmain 0.1 ms (incomplete)\n"
    assert unexpected_warnings(out) == [
        "[    0.200000] WARN  boot: timeline: kmain 0.1 ms (incomplete)"
    ]


def test_the_underrun_count_is_read_from_the_warning():
    m = UNDERRUNS.search(
        "[    9.330000] WARN  sound: a sound found the queue empty 3 times (underruns)\n"
    )
    assert m and m["n"] == "3"


def test_held_back_lines_are_read_and_a_summarys_copy_is_no_log_line():
    # kernel/src/klog.rs's lines for `hold_repeats` (#347): each format text
    # once in the kernel.
    source = (ROOT / "kernel/src/klog.rs").read_text()
    for text in (
        '"holding {tag}\'s repeated warnings and errors back from serial"',
        '"{count} more held back, the last: {last}"',
        '"no longer holding {tag}\'s repeats: {total} held back"',
    ):
        assert source.count(text) == 1, text
    start = (
        "[   11.240000] INFO  klog: holding vfs's repeated warnings and errors back from serial\n"
    )
    m = HOLDING.fullmatch(start)
    assert m and m["tag"] == "vfs"
    line = (
        "[   11.241244] INFO  klog: 1294 more held back, the last: ERROR vfs: ext4 DevId(1048580) inode 13: "
        "links_count on disk is 2, keeping 1 in memory until a write lands; run e2fsck if the volume is "
        "unmounted first\n"
    )
    m = HELD_BACK.fullmatch(line)
    assert m and m["n"] == "1294"
    assert m["last"] == (
        "ERROR vfs: ext4 DevId(1048580) inode 13: links_count on disk is 2, keeping 1 in memory until a "
        "write lands; run e2fsck if the volume is unmounted first"
    )
    end = "[   11.245000] INFO  klog: no longer holding vfs's repeats: 1294 held back\n"
    m = HELD_ALL.fullmatch(end)
    assert m and (m["tag"], m["n"]) == ("vfs", "1294")
    # The copy of the newest line inside a summary isn't a warning of its own.
    assert unexpected_warnings(start + line + end) == []
    # Found wherever its stamped line starts, as other log lines are.
    assert HELD_BACK.search(
        "ok 9 - x\nlumen> [    1.000000] INFO  klog: 2 more held back, the last: WARN  a: b\n"
    )


@pytest.mark.parametrize("comm", ["big", "", "name ) ( space", "é?odd"])
def test_oom_kill_warning_fields_and_not_host_timed(comm):
    line = f"WARN  mm: out of memory: killed pid 42 ({comm}) rss 8192 kB, faulting pid 43"
    found = re.fullmatch(OOM_KILL_WARNING, line)
    assert found and found.groupdict() == {
        "victim": "42",
        "comm": comm,
        "kb": "8192",
        "faulter": "43",
    }
    stamped = f"[    1.000000] {line}"
    assert unexpected_warnings(stamped + "\n", accel="tcg") == [stamped]
    assert not re.search(OOM_FALLBACK_WARNING, line)
    assert not re.search(OOM_KILL_WARNING, line + " extra")
    assert not re.search(OOM_KILL_WARNING, line.replace("WARN  mm:", "ERROR mm:"))


def test_oom_fallback_warning_is_exact_and_not_host_timed():
    line = (
        "WARN  mm: pid 42: out of memory resolving a user page fault at cr2 0x123 "
        "(rip 0x456); ending the process"
    )
    assert re.fullmatch(OOM_FALLBACK_WARNING, line)
    assert not re.search(OOM_KILL_WARNING, line)
    assert not re.search(OOM_FALLBACK_WARNING, line + " extra")
    assert not re.search(OOM_FALLBACK_WARNING, line.replace("user page", "kernel user copy's"))
    stamped = f"[    1.000000] {line}"
    assert unexpected_warnings(stamped + "\n", accel="tcg") == [stamped]


@pytest.mark.parametrize("sharers", [0, 1, 2])
def test_oom_exiting_info_fields(sharers):
    line = (
        "INFO  mm: out of memory: waiting for exiting pid 42 (oom-victim), "
        f"faulting pid 43, killed {sharers} sharing processes"
    )
    found = re.fullmatch(OOM_EXITING_INFO, line)
    assert found and found.groupdict() == {
        "victim": "42",
        "comm": "oom-victim",
        "faulter": "43",
        "sharers": str(sharers),
    }
    assert not re.search(OOM_EXITING_INFO, line + " extra")
    assert not re.search(OOM_EXITING_INFO, line.replace("INFO ", "WARN "))


def test_oom_poll_info_fields():
    line = "INFO  mm: out of memory: no room to queue pid 43's wait; polling for teardown"
    found = re.fullmatch(OOM_POLL_INFO, line)
    assert found and found.groupdict() == {"faulter": "43"}
    assert not re.search(OOM_POLL_INFO, line + " extra")
    assert not re.search(OOM_POLL_INFO, line.replace("INFO ", "WARN "))


def test_oom_writable_fallback_warning_is_exact_and_not_host_timed():
    line = (
        "WARN  mm: out of memory resolving a writable user fault at cr2 0x123; "
        "giving FaultIn::OutOfMemory"
    )
    assert re.fullmatch(OOM_WRITABLE_FALLBACK_WARNING, line)
    assert not re.search(OOM_WRITABLE_FALLBACK_WARNING, line + " extra")
    stamped = f"[    1.000000] {line}"
    assert unexpected_warnings(stamped + "\n", accel="tcg") == [stamped]


@pytest.mark.parametrize("address", ["10.0.2.100", "[2001:db8::1]"])
def test_sandbox_net_denied_fields(address):
    from lumen_harness.klog import SANDBOX_NET_DENIED

    line = (
        f"WARN  sandbox: sandbox 7: denied connect from pid 42 (probe) to {address}:80/tcp "
        "(suppressed 3)"
    )
    found = re.fullmatch(SANDBOX_NET_DENIED, line)
    assert found and found.groupdict() == {
        "number": "7",
        "pid": "42",
        "comm": "probe",
        "address": address,
        "port": "80",
        "protocol": "tcp",
        "suppressed": "3",
    }
    assert not re.fullmatch(SANDBOX_NET_DENIED, line + " extra")


def test_sandbox_oom_kill_fields():
    from lumen_harness.klog import SANDBOX_OOM_KILL

    line = (
        "WARN  mm: out of memory in sandbox 7 (limit 32768 kB): "
        "killed pid 42 (m11_mem) rss 24576 kB, faulting pid 43"
    )
    found = re.fullmatch(SANDBOX_OOM_KILL, line)
    assert found and found.groupdict() == {
        "number": "7",
        "limit": "32768",
        "victim": "42",
        "comm": "m11_mem",
        "kb": "24576",
        "faulter": "43",
    }
    assert not re.fullmatch(SANDBOX_OOM_KILL, line + " extra")


@pytest.mark.parametrize(
    ("pattern", "source", "snippets", "example", "groups"),
    [
        (
            SNAP_TAKEN_INFO,
            "kernel/src/shell/snap.rs",
            ('"snapshot {id} taken (label {shown})"',),
            "INFO  snap: snapshot 1 taken (label baseline)",
            {"id": "1", "label": "baseline"},
        ),
        (
            SNAP_COMMITTED_INFO,
            "kernel/src/shell/snap.rs",
            ('"committed {} layer(s), {} blocks"',),
            "INFO  snap: committed 2 layer(s), 14 blocks",
            {"layers": "2", "blocks": "14"},
        ),
        (
            SNAP_CLEAN_ATTACHED_INFO,
            "kernel/src/vfs/mod.rs",
            ('"attached clean snapshot store blk{store_blk_id} to blk{base_blk_id}"',),
            "INFO  snap: attached clean snapshot store blk1 to blk0",
            {"store": "1", "base": "0"},
        ),
        (
            SNAP_UNDO_INFO,
            "kernel/src/shell/snap.rs",
            ('"undo to snapshot {}: dropped {} layer(s), {} blocks; {} stale inode(s)"',),
            "INFO  snap: undo to snapshot 1: dropped 2 layer(s), 14 blocks; 3 stale inode(s)",
            {"id": "1", "layers": "2", "blocks": "14", "stale": "3"},
        ),
        (
            SNAP_UNDO_COMPLETED_INFO,
            "kernel/src/vfs/mod.rs",
            (
                '"boot recovery completed undo to snapshot {target_id} (dropped {dropped_layers} layer(s))"',
            ),
            "INFO  snap: boot recovery completed undo to snapshot 1 (dropped 2 layer(s))",
            {"id": "1", "dropped": "2"},
        ),
        (
            SNAP_CRASH_RECOVERY_WARN,
            "kernel/src/vfs/mod.rs",
            (
                "crash recovery emptied the open layer {snapshot_id}",
                "({dropped_blocks} blocks as of the last clean shutdown);",
                "the volume is at snapshot {snapshot_id}",
            ),
            "WARN  snap: crash recovery emptied the open layer 1 (0 blocks as of the last clean shutdown); the volume is at snapshot 1",
            {"id": "1", "blocks": "0"},
        ),
        (
            SNAP_FOREIGN_STORE_ERROR,
            "kernel/src/vfs/mod.rs",
            ('"store on blk{s_blk_id} belongs to another volume; ignored"',),
            "ERROR snap: store on blk1 belongs to another volume; ignored",
            {"blk": "1"},
        ),
        (
            SNAP_MISSING_STORE_ERROR,
            "kernel/src/vfs/mod.rs",
            ('"blk{base_blk_id} was snapshotted but its store is missing; mounted read-only"',),
            "ERROR snap: blk0 was snapshotted but its store is missing; mounted read-only",
            {"blk": "0"},
        ),
        (
            SNAP_COMMIT_UNREADABLE_ERROR,
            "kernel/src/vfs/mod.rs",
            ("\"commit recovery can't read layer {layer_id}'s map; volume mounted read-only\"",),
            "ERROR snap: commit recovery can't read layer 2's map; volume mounted read-only",
            {"layer": "2"},
        ),
    ],
    ids=[
        "SNAP_TAKEN_INFO",
        "SNAP_COMMITTED_INFO",
        "SNAP_CLEAN_ATTACHED_INFO",
        "SNAP_UNDO_INFO",
        "SNAP_UNDO_COMPLETED_INFO",
        "SNAP_CRASH_RECOVERY_WARN",
        "SNAP_FOREIGN_STORE_ERROR",
        "SNAP_MISSING_STORE_ERROR",
        "SNAP_COMMIT_UNREADABLE_ERROR",
    ],
)
def test_snap_log_patterns_match_kernel_strings(pattern, source, snippets, example, groups):
    text = (ROOT / source).read_text()
    for snippet in snippets:
        assert snippet in text, (source, snippet)
    found = re.fullmatch(pattern, example)
    assert found and found.groupdict() == groups, (pattern, example)
    assert not re.fullmatch(pattern, example + " extra")


@pytest.mark.parametrize(
    ("name", "source", "snippet", "example", "groups"),
    [
        (
            "WAYLAND_LISTENING_INFO",
            "mod",
            '"listening on {PATH}"',
            "INFO  wayland: listening on /tmp/wayland-0",
            {},
        ),
        (
            "WAYLAND_CONNECTED_INFO",
            "client",
            '"client pid {pid} ({comm}) connected"',
            "INFO  wayland: client pid 42 (probe) connected",
            {"pid": "42", "comm": "probe"},
        ),
        (
            "WAYLAND_WINDOW_INFO",
            "client",
            '"client pid {}: window {} opened ({})"',
            "INFO  wayland: client pid 42: window 7 opened (test)",
            {"pid": "42", "window": "7", "title": "test"},
        ),
        (
            "WAYLAND_DISCONNECTED_INFO",
            "client",
            '"client pid {pid} disconnected: {}"',
            "INFO  wayland: client pid 42 disconnected: stopped",
            {"pid": "42", "reason": "stopped"},
        ),
        (
            "WAYLAND_BOUND_DEBUG",
            "client",
            '"client pid {} bound {} v{version}"',
            "DEBUG wayland: client pid 42 bound wl_shm v1",
            {"pid": "42", "interface": "wl_shm", "version": "1"},
        ),
        (
            "WAYLAND_REFUSED_WARN",
            "mod",
            '"refusing client pid {}: {why}"',
            "WARN  wayland: refusing client pid 42: four clients for this uid",
            {"pid": "42", "reason": "four clients for this uid"},
        ),
        (
            "WAYLAND_BACKLOG_WARN",
            "client",
            '"client pid {} is not reading: dropped"',
            "WARN  wayland: client pid 42 is not reading: dropped",
            {"pid": "42"},
        ),
        (
            "WAYLAND_STOPPED_INFO",
            "mod",
            'target: "wayland", "stopped"',
            "INFO  wayland: stopped",
            {},
        ),
        (
            "WAYLAND_ACCEPT_WARN",
            "mod",
            '"accept: errno {e}"',
            "WARN  wayland: accept: errno 12",
            {"errno": "12"},
        ),
        (
            "WAYLAND_ENCODER_ERROR",
            "client",
            '"client pid {}: encoder bug: {e:?}"',
            "ERROR wayland: client pid 42: encoder bug: Truncated",
            {"pid": "42", "error": "Truncated"},
        ),
        (
            "WAYLAND_ERROR_EVENT_WARN",
            "client",
            '"client pid {}: error event: {other:?}"',
            "WARN  wayland: client pid 42: error event: Truncated",
            {"pid": "42", "error": "Truncated"},
        ),
    ],
)
def test_wayland_log_patterns_match_kernel_strings(name, source, snippet, example, groups):
    from lumen_harness import klog

    assert snippet in (ROOT / f"kernel/src/wayland/{source}.rs").read_text()
    pattern = getattr(klog, name)
    found = re.fullmatch(pattern, example)
    assert found and found.groupdict() == groups
    assert not re.fullmatch(pattern, example + "\nforged")


def test_blk_slow_warning_is_host_timed_on_every_accelerator():
    line = (
        "[    5.200000] WARN  blk: 0000:00:04.0: request flush sector 0 still waiting "
        "after 5000 ms (avail 9, used 8, status 0x0f, missed interrupts 0)"
    )
    retired = (
        "[  120.200000] WARN  blk: 0000:00:04.0: the device didn't answer in 120000 ms "
        "(status 0x0f) (2 DMA runs leaked); device retired"
    )
    for accel in ("tcg", "kvm", "hvf"):
        assert unexpected_warnings(line + "\n" + retired + "\n", accel=accel) == [retired]
        assert not is_host_timed(line + "; device retired", accel=accel)
        # Mutants: omit the ring delta, forget u16 wrap, accept ERROR/another
        # tag/trim, treat unknown indices as host latency, or accept delta 0xffff.
        wrapped = line.replace("avail 9, used 8", "avail 0, used 65535")
        assert is_host_timed(wrapped, accel=accel)
        for bad in (
            line.replace("avail 9", "avail 8"),
            line.replace("avail 9", "avail 10"),
            line.replace("used 8", "used 10"),
            line.replace("avail 9", "avail ?"),
            line.replace("used 8", "used ?"),
            line.replace("WARN  blk:", "ERROR blk:"),
            line.replace("WARN  blk:", "WARN  snap:"),
            line.replace("request flush", "request trim"),
        ):
            assert not is_host_timed(bad, accel=accel)
            assert unexpected_warnings(bad + "\n", accel=accel) == [bad]
