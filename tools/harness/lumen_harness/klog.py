"""The kernel log's lines on serial, as the harness matches them.

The format is kernel/src/klog.rs's (the stamp is lumen_time::Stamp):
`[seconds.micros] LEVEL tag: message` and a newline, the seconds
right-aligned in at least 5 columns, or `[    ?.??????]` before the TSC is
calibrated; the level padded to 5 columns. Change this module with them:
`lumen_harness.shell` takes these lines out of a serial command's output,
and test_boot checks every boot line against a stricter form built from
the same pieces. `unexpected_warnings` is a run's "no warning" check, less
the warnings a loaded host can cause on its own (`HOST_TIMED`).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from lumen_harness.qemu import default_accel

# A calibrated stamp's seconds (5 columns or more, right-aligned) and
# microseconds.
SECONDS = r"(?=[ \d]{5}) *\d+\.\d{6}"
# Before the TSC is calibrated.
UNKNOWN = r"    \?\.\?{6}"
STAMP = rf"\[(?:{SECONDS}|{UNKNOWN})\]"


def stamp_capturing(name: str) -> str:
    """`STAMP`, capturing a calibrated stamp's `seconds.micros` (without its
    padding) as group `name`; the group is None for `[    ?.??????]`."""
    return rf"\[(?:(?=[ \d]{{5}}) *(?P<{name}>\d+\.\d{{6}})|{UNKNOWN})\]"


LEVEL = r"(?:ERROR|WARN |INFO |DEBUG|TRACE)"
# The levels a test should see: they fail a command's output (shell.run).
LOUD = ("ERROR", "WARN")
# One whole line, newline included, wherever it starts: one can follow part
# of a line on serial (a key's echo, a command's write that didn't end its
# line). No groups, so patterns can repeat it.
LOG_LINE = re.compile(rf"{STAMP} {LEVEL} [^ \n]+: [^\n]*\n")


# The ktest kernel's `klog::hold_repeats` (#347), as serial shows it: a
# guard's first line (`HOLDING`, its tag `tag`), a summary per call site of
# the lines it held back (`HELD_BACK`: how many, `n`, after the site's
# printed first, and the newest of them from its level on, `last`; a cut one
# ends `...`), and the guard's last line (`HELD_ALL`: its tag and the total).
# A summary's copied line is no log line of its own to a reader matching
# lines from their stamps (`LOG_LINE`, `unexpected_warnings`): no stamp
# precedes it.
HOLDING = re.compile(
    rf"{STAMP} INFO  klog: holding (?P<tag>\S+)'s repeated warnings and errors back from serial\n"
)
HELD_BACK = re.compile(
    rf"{STAMP} INFO  klog: (?P<n>\d+) more held back, the last: (?P<last>[^\n]*)\n"
)
HELD_ALL = re.compile(
    rf"{STAMP} INFO  klog: no longer holding (?P<tag>\S+)'s repeats: (?P<n>\d+) held back\n"
)


def is_log_line(text: str) -> bool:
    """Whether `text` is one whole log line (its newline optional)."""
    return LOG_LINE.fullmatch(text if text.endswith("\n") else text + "\n") is not None


def level_of(line: str) -> str:
    """A log line's level: `ERROR`, `WARN`, `INFO`, `DEBUG` or `TRACE`."""
    found = re.match(rf"{STAMP} ({LEVEL}) ", line)
    if not found:
        raise ValueError(f"not a log line: {line!r}")
    return found[1].strip()


def without_stamp(line: str) -> str:
    """Log line `line` from its level on (`WARN  mouse: ...`), its stamp
    taken off if it has one."""
    return re.sub(rf"^{STAMP} ", "", line)


# The HPET's calibration said nothing and the PIT's is taken instead
# (calibration.tsc_reference reads it).
PIT_FALLBACK_WARNING = (
    r"WARN  time: can't calibrate the tsc against the HPET: .*; calibrating against the PIT$"
)
# A sound's underruns, its count as group `n` (test_sound adds them up).
UNDERRUN_WARNING = r"WARN  sound: a sound found the queue empty (?P<n>\d+) times \(underruns\)"


# OOM decisions are code-driven, never HOST_TIMED allowances.
OOM_KILL_WARNING = (
    r"WARN  mm: out of memory: killed pid (?P<victim>\d+) \((?P<comm>[^\n]*)\) "
    r"rss (?P<kb>\d+) kB, faulting pid (?P<faulter>\d+)$"
)
OOM_FALLBACK_WARNING = (
    r"WARN  mm: pid (?P<victim>\d+): out of memory resolving a user page fault at cr2 0x[0-9a-f]+ "
    r"\(rip 0x[0-9a-f]+\); ending the process$"
)

OOM_WRITABLE_FALLBACK_WARNING = r"WARN  mm: out of memory resolving a writable user fault at cr2 0x[0-9a-f]+; giving FaultIn::OutOfMemory$"
OOM_EXITING_INFO = (
    r"INFO  mm: out of memory: waiting for exiting pid (?P<victim>\d+) \((?P<comm>[^\n]*)\), "
    r"faulting pid (?P<faulter>\d+), killed (?P<sharers>\d+) sharing processes$"
)
OOM_POLL_INFO = (
    r"INFO  mm: out of memory: no room to queue pid (?P<faulter>\d+)'s wait; polling for teardown$"
)

# M11 T (#652): PTY terminal window lifecycle INFO lines (kernel/src/termwin.rs).
TERMWIN_PTY_RUNS_INFO = (
    r"INFO  termwin: pty window (?P<window>\d+) runs pid (?P<pid>\d+) "
    r"\((?P<comm>[^\n]*)\) on /dev/pts/(?P<pts>\d+)$"
)
TERMWIN_PTY_EXITED_INFO = (
    r"INFO  termwin: pty window (?P<window>\d+): pid (?P<pid>\d+) "
    r"exited with status (?P<status>-?\d+)$"
)

# M11 X (#654): Linux workload tracing toggle INFO lines (kernel/src/trace.rs).
TRACE_LINUX_ON_INFO = r"INFO  trace: linux tracing on \((?:all|pid (?P<pid>\d+))\)$"
TRACE_LINUX_OFF_INFO = r"INFO  trace: linux tracing off$"

# M11 N1 (#655) / N2 (#658): snapshot store lifecycle, live undo, recovery, and pairing lines.
SNAP_TAKEN_INFO = r"INFO  snap: snapshot (?P<id>\d+) taken \(label (?P<label>[^\n]*)\)$"
SNAP_COMMITTED_INFO = r"INFO  snap: committed (?P<layers>\d+) layer\(s\), (?P<blocks>\d+) blocks$"
SNAP_CLEAN_ATTACHED_INFO = (
    r"INFO  snap: attached clean snapshot store blk(?P<store>\d+) to blk(?P<base>\d+)$"
)
SNAP_UNDO_INFO = (
    r"INFO  snap: undo to snapshot (?P<id>\d+): dropped (?P<layers>\d+) layer\(s\), "
    r"(?P<blocks>\d+) blocks; (?P<stale>\d+) stale inode\(s\)$"
)
SNAP_UNDO_COMPLETED_INFO = (
    r"INFO  snap: boot recovery completed undo to snapshot (?P<id>\d+) "
    r"\(dropped (?P<dropped>\d+) layer\(s\)\)$"
)
SNAP_CRASH_RECOVERY_WARN = (
    r"WARN  snap: crash recovery emptied the open layer (?P<id>\d+) "
    r"\((?P<blocks>\d+) blocks as of the last clean shutdown\); "
    r"the volume is at snapshot (?P=id)$"
)
SNAP_FOREIGN_STORE_ERROR = (
    r"ERROR snap: store on blk(?P<blk>\d+) belongs to another volume; ignored$"
)
SNAP_MISSING_STORE_ERROR = (
    r"ERROR snap: blk(?P<blk>\d+) was snapshotted but its store is missing; mounted read-only$"
)
SNAP_COMMIT_UNREADABLE_ERROR = (
    r"ERROR snap: commit recovery can't read layer (?P<layer>\d+)'s map; volume mounted read-only$"
)


@dataclass(frozen=True)
class HostTimed:
    """A warning a loaded host can cause on its own through a stalled vCPU
    or slow host I/O. A whole run's "no warning" check leaves these out
    when their diagnostic fields support that explanation (CLAUDE.md,
    "Tests on a busy host")."""

    # The line from its level on (as `shell.run`'s `allow`), matched from
    # its start.
    pattern: str
    # The kernel file that logs it, and text its format string holds, once
    # in that file; lines in the kernel's words (a calibration's windows
    # made up), each matching this pattern only; and lines that must not
    # match (other warnings near it). tests/harness/test_klog.py ties them.
    source: str
    text: str
    examples: tuple[str, ...]
    near_misses: tuple[str, ...]
    # Why the host decides it, and what judges it instead.
    why: str
    # If only some runs' lines are the host's: a decision from the match and
    # the accelerator the run used.
    holds: Callable[[re.Match[str], str], bool] | None = None


HOST_TIMED = (
    HostTimed(
        r"WARN  blk: [0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]: request (?:read|write|flush) "
        r"sector \d+ still waiting after 5000 ms \(avail (?P<avail>\d+), used (?P<used>\d+), status 0x[0-9a-f]{2}, "
        r"missed interrupts \d+\)$",
        "kernel/src/blk/virtio_blk.rs",
        "{addr}: request {kind} sector {sector} still waiting after {warn_ms} ms (avail {avail}, used {used}, status {status:#04x}, missed interrupts {missed})",
        (
            "WARN  blk: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail 9, used 8, status 0x0f, missed interrupts 0)",
            "WARN  blk: 0000:00:04.0: request read sector 128 still waiting after 5000 ms (avail 0, used 65535, status 0x0f, missed interrupts 2)",
            "WARN  blk: 0000:00:04.0: request write sector 256 still waiting after 5000 ms (avail 10, used 9, status 0x0f, missed interrupts 1)",
        ),
        (
            "WARN  blk: 0000:00:04.0: the device didn't answer in 120000 ms (status 0x0f) (2 DMA runs leaked); device retired",
            "WARN  blk: 0000:00:04.0: the device needs a reset (status 0x4f) (2 DMA runs leaked); device retired",
            "WARN  blk: 0000:00:04.0: request flush sector 0 still waiting after 120000 ms (avail 9, used 8, status 0x0f, missed interrupts 0)",
            "WARN  blk: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail 8, used 8, status 0x0f, missed interrupts 0)",
            "WARN  blk: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail 9, used 10, status 0x0f, missed interrupts 0)",
            "ERROR blk: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail 9, used 8, status 0x0f, missed interrupts 0)",
            "WARN  snap: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail 9, used 8, status 0x0f, missed interrupts 0)",
            "WARN  blk: 0000:00:04.0: request trim sector 0 still waiting after 5000 ms (avail 9, used 8, status 0x0f, missed interrupts 0)",
            "WARN  blk: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail ?, used 8, status 0x0f, missed interrupts 0)",
            "WARN  blk: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail 9, used ?, status 0x0f, missed interrupts 0)",
            "WARN  blk: 0000:00:04.0: request flush sector 0 still waiting after 5000 ms (avail 10, used 8, status 0x0f, missed interrupts 0)",
        ),
        "host disk I/O can exceed 5 s even while the vCPU runs (#688); the driver keeps waiting, "
        "and the blk_slow_request_warns_and_completes and blk_unanswered_request_retires_at_the_bound "
        "ktests check warning and retirement with a synthetic clock; retirement stays unexpected. "
        "avail == used fails closed on purpose: it does not show an outstanding request",
        holds=lambda m, _accel: (int(m["avail"]) - int(m["used"])) & 0xFFFF == 1,
    ),
    HostTimed(
        r"WARN  time: (?:tsc|local APIC timer) calibration: only \d+ of \d+ windows read promptly \(5 wanted; ",
        "kernel/src/time.rs",
        "calibration: only {steady} of {taken} windows read promptly ({WINDOWS} wanted; a stall",
        (
            (
                "WARN  time: local APIC timer calibration: only 2 of 20 windows read promptly (5 wanted; a stall "
                "next to the timer's register accesses), so its rate may be off by up to 3.1% (0.5% of it the TSC's "
                "calibration), over the 2.0% allowed (tsc/reference/polls/start_gap/end_gap: 1/2/3/4/5)"
            ),
            (
                "WARN  time: tsc calibration: only 0 of 20 windows read promptly (5 wanted; a stall next to the "
                "HPET's reads), so its rate may be off by up to 1.3%, over the 1.0% allowed "
                "(tsc/reference/polls/start_gap/end_gap: 1/2/3/4/5)"
            ),
        ),
        (
            (
                "WARN  time: tsc calibration: against the HPET within 1.4% (past the 1.0% allowed), against the "
                "PIT it failed (it didn't count through a window): kept the HPET"
            ),
        ),
        "stalls next to a calibration's reads widen its windows' bounds past the clock's tolerance "
        "(#158's audit); calibration.verdict checks the line against its own numbers wherever "
        "unexpected_boot_warnings runs, and warned_exactly_when_past against the windows in test_time",
    ),
    HostTimed(
        r"WARN  time: local APIC timer calibration: \d+ of \d+ windows read promptly, but the TSC ",
        "kernel/src/time.rs",
        "calibration: {steady} of {taken} windows read promptly, but the TSC it is measured",
        (
            (
                "WARN  time: local APIC timer calibration: 0 of 20 windows read promptly, but the TSC it is "
                "measured against may be off by up to 1.0%, so its rate may be off by up to 2.6%, over the 2.0% "
                "allowed (tsc/reference/polls/start_gap/end_gap: 1/2/3/4/5)"
            ),
        ),
        (
            "WARN  time: lumen.stall_timer_windows=x: not <end ppm>[,<start ppm>], each at most 10000000; ignored",
        ),
        "the timer's bound past its tolerance through a stalled TSC calibration's; judged as the one above",
    ),
    HostTimed(
        PIT_FALLBACK_WARNING,
        "kernel/src/time.rs",
        "{judged}; calibrating against the PIT",
        (
            (
                "WARN  time: can't calibrate the tsc against the HPET: only 0 of 20 windows read promptly (5 wanted), "
                "and the middle ones' end stalls were as long as the rest of their windows, so the rate says nothing "
                "(tsc/reference/polls/start_gap/end_gap: 1/2/3/4/5); calibrating against the PIT"
            ),
        ),
        (
            "WARN  time: the HPET at 0xfed00000 is unusable (it doesn't count); calibrating against the PIT",
        ),
        "the HPET's windows stalled until its median had no bound; calibration.fallback checks the "
        "line's numbers say so, and tsc_reference takes the PIT as the boot's reference",
    ),
    HostTimed(
        r"WARN  irq: no timer interrupt in 100 ms$",
        "kernel/src/main.rs",
        "no timer interrupt in 100 ms",
        ("WARN  irq: no timer interrupt in 100 ms",),
        ("WARN  irq: unexpected interrupt on vector 0x8f",),
        "under TCG only: QEMU's timer is its own thread there, which a loaded host can starve while the "
        "vCPU runs on (#45). Under KVM the timer is the host kernel's, and a tick due while the vCPU is "
        "descheduled is delivered as it resumes: a stall delays the first tick, never loses it, so the "
        "warning is the code's (unexpected under any other accelerator: fails closed)",
        holds=lambda _m, accel: accel == "tcg",
    ),
    HostTimed(
        r"WARN  shell: serial prompt held: .* not yet waiting for keys \(still waiting\)$",
        "kernel/src/shell/mod.rs",
        "not yet waiting for keys (still waiting)",
        (
            "WARN  shell: serial prompt held: shell-vt2 (ready) not yet waiting for keys (still waiting)",
        ),
        ("WARN  shell: top left the screen paused; took it back",),
        "a screen shell's thread stalled past the prompt's 5 s warning; the ktest "
        "shell::the_serial_prompt_waits_on_past_its_warning judges the wait (test_smp and test_shell "
        "still assert it never comes)",
    ),
    HostTimed(
        r"WARN  mm: cpus 0x[0-9a-f]+ didn't flush their TLBs within 2 s: freed stack addresses wait for them$",
        "kernel/src/mm/tlb.rs",
        "didn't flush their TLBs within 2 s: freed stack addresses wait for them",
        (
            "WARN  mm: cpus 0x4 didn't flush their TLBs within 2 s: freed stack addresses wait for them",
        ),
        (
            "WARN  mm: too many free stack ranges: the stack at 0xffffd00000001000 is never reused",
            "WARN  mm: cpus 0x4 still haven't flushed their TLBs: freed stack addresses wait for them",
        ),
        "a vCPU stalled past the 2 s a spawn waits for every CPU to flush a freed stack's pages (#300): "
        "the spawn takes other addresses instead (at worst one page table mapped for good), and later "
        "spawns don't wait until that CPU catches up, each of those that finds its range not flushed "
        "taking other addresses too (maybe a table each; mem counts them; a CPU still behind 10 s on is "
        "warned about again, not host-timed); a leaked_frames count it changes fails on its own",
    ),
    HostTimed(
        r"WARN  mm: cpus 0x[0-9a-f]+ haven't answered TLB shootdown within 2 s \(unsent 0x[0-9a-f]+, still waiting\)$",
        "kernel/src/mm/tlb.rs",
        "haven't answered {what} within 2 s (unsent {unsent:#x}, still waiting)",
        (
            "WARN  mm: cpus 0x6 haven't answered TLB shootdown within 2 s (unsent 0x0, still waiting)",
        ),
        (
            "WARN  mm: cpus 0x6 still haven't answered TLB shootdown after 4 s (unsent 0x0)",
            "WARN  mm: cpus 0x2 still have 0x100000 loaded: teardown waits for them",
        ),
        "a target vCPU stalled past 2 s before answering vector 0x3e (TLB_SHOOTDOWN) (#376): "
        "shoot_down keeps waiting so frames are never freed while a stale translation may remain; "
        "later 2 s repeats use distinct text that is not host-timed, so a real wedge fails a run "
        "(nothing in QEMU exercises the 2 s wait itself)",
    ),
    HostTimed(
        UNDERRUN_WARNING + "$",
        "kernel/src/sound.rs",
        "a sound found the queue empty {} times (underruns)",
        ("WARN  sound: a sound found the queue empty 3 times (underruns)",),
        ("WARN  sound: 0000:00:05.0: playing failed: no answer; the device is given up",),
        "the sound thread late past the 160 ms queued (or QEMU returning periods in a burst after a "
        "stall); test_sound checks the count `sound` shows is the warnings' sum, at most one per 8 "
        "periods (the queue's depth), and none for a sound of 8 periods or fewer",
    ),
    HostTimed(
        r"WARN  mm: cpus 0x[0-9a-f]+ haven't answered membarrier within 2 s \(unsent 0x[0-9a-f]+, still waiting\)$",
        "kernel/src/mm/tlb.rs",
        "haven't answered {what} within 2 s (unsent {unsent:#x}, still waiting)",
        ("WARN  mm: cpus 0x2 haven't answered membarrier within 2 s (unsent 0x0, still waiting)",),
        ("WARN  mm: cpus 0x2 still haven't answered membarrier after 4 s (unsent 0x0)",),
        "a target vCPU can stall before answering vector 0x3d; the caller keeps waiting, "
        "and subsequent warnings remain unexpected (#640)",
    ),
)
UNDERRUNS = re.compile(UNDERRUN_WARNING)


def is_host_timed(line: str, accel: str | None = None) -> bool:
    """Whether log line `line` (its stamp optional) is a `HOST_TIMED` warning,
    for a run under `accel` (by default the scenarios', `qemu.default_accel`)."""
    accel = accel or default_accel()
    rest = without_stamp(line)
    for h in HOST_TIMED:
        m = re.match(h.pattern, rest)
        if m and (h.holds is None or h.holds(m, accel)):
            return True
    return False


def unexpected_warnings(out: str, target: str | None = None, accel: str | None = None) -> list[str]:
    """The ERROR and WARN lines in `out` (only `target`'s, if given) that
    aren't host-timed (`HOST_TIMED`) for a run under `accel`: what a run
    that should be quiet must not log, however loaded its host. A line is
    found wherever it starts (it can follow part of a line on serial), from
    its stamp."""
    tag = re.escape(target) if target else r"[^ \n]+"
    lines = re.findall(rf"{STAMP} (?:ERROR|WARN ) {tag}: [^\n]*", out)
    return [line for line in lines if not is_host_timed(line, accel)]


# S2's root setup, emitted before dropping launcher credentials.
SANDBOX_MOUNT_ROOT = (
    r"INFO  sandbox: sandbox (?P<number>\d+): root (?P<root>[^,]+), "
    r"(?P<binds>\d+) binds, mount ns (?P<namespace>\d+)$"
)

# S3 peer refusals and budget victim reports describe policy decisions.
# Admission timing and suppression counts are checked with synthetic host inputs.
SANDBOX_NET_DENIED = (
    r"WARN  sandbox: sandbox (?P<number>\d+): denied connect from pid (?P<pid>\d+) "
    r"\((?P<comm>[^\n]*)\) to (?P<address>[^ ]+):(?P<port>\d+)/(?P<protocol>tcp|udp) "
    r"\(suppressed (?P<suppressed>\d+)\)$"
)
SANDBOX_OOM_KILL = (
    r"WARN  mm: out of memory in sandbox (?P<number>\d+) \(limit (?P<limit>\d+) kB\): "
    r"killed pid (?P<victim>\d+) \((?P<comm>[^\n]*)\) rss (?P<kb>\d+) kB, "
    r"faulting pid (?P<faulter>\d+)$"
)

# M11 C1 (#660): a record's flushed append, never a trusted external anchor.
AUDIT_RECORD_INFO = r"INFO  audit: record (?P<seq>\d+) head (?P<head>[0-9a-f]{64})$"

AUDIT_TORN_WARN = r"WARN  audit: torn slot (?P<seq>\d+) ignored$"
AUDIT_DISABLED_ERROR = (
    r"ERROR audit: appends disabled: (?P<cause>[^\n]+?)"
    r"(?: (?P<location>at seq|reading from seq) (?P<seq>\d+))?$"
)

AUDIT_VOLUME_DEVICE_ERROR = (
    r"ERROR vfs: ext4 DevId\(\d+\): audit failed writing to the device \([^()]+\); "
    r"the volume is read-only until reboot \(errors=remount-ro\); run e2fsck -f"
)

# An audit worker failure can escalate the volume's recoverable StoreFull latch.
AUDIT_STORE_FULL_DEVICE_ERROR = (
    r"ERROR vfs: ext4 DevId\(\d+\): escalated from snapshot store full: device write failed; "
    r"the volume is read-only until reboot \(errors=remount-ro\); run e2fsck -f"
)

# M11 C2 (#661): userspace-agent lifecycle, durable steps and console decisions.
AGENT_STARTED = r"INFO  agent: agent (?P<number>\d+) started \(pid (?P<pid>\d+), uid (?P<uid>\d+), sandbox (?P<sandbox>\d+)\)$"
AGENT_STEP = r"INFO  agent: agent (?P<number>\d+) step (?P<step>\d+): (?P<tool>[a-z_]{1,32}) \(snapshot (?P<snapshot>\d+)\)$"
AGENT_REQUEST = r"INFO  agent: agent (?P<number>\d+) asks to connect to (?P<peer>[0-9.]+:\d+) \(request (?P<request>\d+\.\d+)\)$"
AGENT_DECISION = r"INFO  agent: agent (?P<number>\d+): request (?P<request>\d+\.\d+) (?P<decision>allowed|denied) by the user$"
AGENT_DONE = r"INFO  agent: agent (?P<number>\d+) done: (?P<status>[a-z_]+)$"

# M12 W2 (#696): Wayland lifecycle and bounded-client failures.
WAYLAND_LISTENING_INFO = r"INFO  wayland: listening on /tmp/wayland-0$"
WAYLAND_CONNECTED_INFO = r"INFO  wayland: client pid (?P<pid>\d+) \((?P<comm>[^\n]*)\) connected$"
WAYLAND_WINDOW_INFO = (
    r"INFO  wayland: client pid (?P<pid>\d+): window (?P<window>\d+) opened \((?P<title>[^\n]*)\)$"
)
WAYLAND_DISCONNECTED_INFO = (
    r"INFO  wayland: client pid (?P<pid>\d+) disconnected: (?P<reason>[^\n]*)$"
)
WAYLAND_BOUND_DEBUG = (
    r"DEBUG wayland: client pid (?P<pid>\d+) bound (?P<interface>\w+) v(?P<version>\d+)$"
)
WAYLAND_REFUSED_WARN = r"WARN  wayland: refusing client pid (?P<pid>\d+): (?P<reason>[^\n]*)$"
WAYLAND_BACKLOG_WARN = r"WARN  wayland: client pid (?P<pid>\d+) is not reading: dropped$"
WAYLAND_STOPPED_INFO = r"INFO  wayland: stopped$"

WAYLAND_ACCEPT_WARN = r"WARN  wayland: accept: errno (?P<errno>\d+)$"
WAYLAND_ENCODER_ERROR = r"ERROR wayland: client pid (?P<pid>\d+): encoder bug: (?P<error>[^\n]*)$"
WAYLAND_ERROR_EVENT_WARN = (
    r"WARN  wayland: client pid (?P<pid>\d+): error event: (?P<error>[^\n]*)$"
)
