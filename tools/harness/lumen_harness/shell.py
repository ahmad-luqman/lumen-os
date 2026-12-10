"""Running a command in the serial shell and reading what it printed, with
the kernel log's lines taken out (#124).

Serial carries two streams at once: the serial shell (the echo of what is
typed, a command's output, the prompt) and the kernel log, whose lines any
thread may print at any moment. Each log line is written whole, under the
log's line lock (kernel/src/klog.rs); the shell's writes take that lock
too, each `write!` whole. So a log line can land between two of the
shell's writes: between the prompt and a typed line's echo, inside the
echo (the line editor writes once per key, and Enter's newline on its
own), between two writes of a command's output, or after the output,
before the prompt. The log isn't held while a command prints: a line
shows when it is logged, in stamp order with the others.

`run` takes the log's lines out of what it returns, so a command's output
parses the same whether a log line came along or not, and keeps them on
the result (`Output.logs`), from the prompt before the echo on. A WARN or
ERROR line among them fails the run, unless the caller expects it
(`allow`): it is something a test should see, and before #124 it showed up
as output a test didn't expect. One a loaded host can cause on its own
(`klog.HOST_TIMED`, e.g. a sound's late underrun, blk's slow request or a TLB
shootdown's wait, any of which can arrive mid-command) doesn't fail it, and
stays in the logs. A command
whose output *is* log lines (`dmesg`) is read with `keep_logs`, which
skips that check (its lines can't be told from live ones), or with
`run_dmesg`, which tells them apart.

Limits: the serial shell in plain text only (`lumen.ansi`'s editor
redraws lines with escapes, which the echo pattern doesn't follow); a log
message with a newline in it leaves its continuation lines in the output;
`Machine.output` interleaves QEMU's stderr with serial by chunk, so a
QEMU message can land inside a log line (as can the crash reporter's
writes, which take no lock), and that line is then not recognised.
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Self

from lumen_harness.klog import LOG_LINE, LOUD, is_host_timed, is_log_line, level_of, without_stamp
from lumen_harness.qemu import ExpectTimeout

if TYPE_CHECKING:
    from lumen_harness.qemu import Machine

PROMPT = "lumen> "
# Opt-in for newline-terminated tables: quoted cells may contain `lumen> `.
# Ordinary commands can end without a newline, so keep their unanchored prompt.
PROMPT_LINE = rf"(?<=\n){re.escape(PROMPT)}"


class Output(str):
    """A command's output; `logs` are the log lines taken out of it (and
    out of its echo, and from the prompt before it), in order, without their
    newlines; None when they were left in (`keep_logs`)."""

    logs: list[str] | None

    def __new__(cls, text: str, logs: list[str] | None = None) -> Self:
        out = super().__new__(cls, text)
        out.logs = logs
        return out


def split_logs(text: str) -> tuple[str, list[str]]:
    """`text` without the log lines in it, and those lines (without their
    newlines), in order."""
    logs = [found[0][:-1] for found in LOG_LINE.finditer(text)]
    return LOG_LINE.sub("", text), logs


def echo_pattern(line: str) -> str:
    """A regex for `line`'s echo and the newline after it: right after the
    prompt or a newline (a log line that landed between them), with only
    log lines between its characters (and before its newline)."""
    gap = f"(?:{LOG_LINE.pattern})*"
    anchor = rf"(?:(?<={re.escape(PROMPT)})|(?<=\n))"
    return anchor + gap.join(re.escape(c) for c in line + "\n")


def allowed(log: str, allow: str | None) -> bool:
    """Whether log line `log` matches `allow`, a regex matched from the
    level on (`WARN  mouse: ...`)."""
    return allow is not None and re.match(allow, without_stamp(log)) is not None


def check_quiet(line: str, logs: list[str], allow: str | None, text: str) -> None:
    """Fail if a WARN or ERROR among `logs` (which came with `line`'s output
    `text`) is neither `allow`ed nor one a loaded host can cause on its own
    (`klog.HOST_TIMED`; such a line stays in the logs)."""
    loud = [
        log
        for log in logs
        if level_of(log) in LOUD and not allowed(log, allow) and not is_host_timed(log)
    ]
    if loud:
        shown = "\n".join(loud)
        raise AssertionError(
            f"{line!r}: a warning or error came with its output (allow= it if expected):\n"
            f"{shown}\n--- output ---\n{text}"
        )


def run(
    m: Machine,
    line: str,
    timeout: float = 10,
    *,
    keep_logs: bool = False,
    allow: str | None = None,
    prompt: str = PROMPT,
) -> Output:
    """Run `line` in the serial shell: what it printed between its echo and
    the next prompt (waiting up to `timeout` seconds for the prompt), the
    log's lines taken out unless `keep_logs`. Raises AssertionError if a
    WARN or ERROR line came with it, from the prompt before its echo on,
    that doesn't match `allow`; `keep_logs` skips that check. `prompt` overrides
    the completion regex for callers with a stricter output contract."""
    m.send_line(line)
    return read_output(m, line, timeout, keep_logs=keep_logs, allow=allow, prompt=prompt)


def read_output(
    m: Machine,
    line: str,
    timeout: float = 10,
    *,
    keep_logs: bool = False,
    allow: str | None = None,
    prompt: str = PROMPT,
) -> Output:
    """`run`'s reading, for a `line` already sent (in pieces, say)."""
    if keep_logs and allow is not None:
        raise ValueError("keep_logs leaves the log lines in: nothing to allow")
    echo, end = _echo_and_prompt(m, line, timeout, prompt)
    output = m.output
    out = output[echo.end() : end.start()]
    if keep_logs:
        return Output(out)
    text, logs = split_logs(out)
    logs = _lines_before_output(output, echo) + logs
    check_quiet(line, logs, allow, text)
    return Output(text, logs)


def _echo_and_prompt(
    m: Machine, line: str, timeout: float, prompt: str = PROMPT
) -> tuple[re.Match[str], re.Match[str]]:
    """Wait for `line`'s echo (up to 10 s, or `timeout` if shorter), then
    the prompt after it (`timeout` s)."""
    try:
        echo = m.expect(echo_pattern(line), min(10, timeout))
    except ExpectTimeout as e:
        tail = m.output[-2000:]
        raise ExpectTimeout(f"no echo of {line!r}\n--- last serial output ---\n{tail}") from e
    return echo, m.expect(prompt, timeout)


def run_dmesg(m: Machine, line: str = "dmesg", *, allow: str | None = None) -> list[str]:
    """Run `line` (`dmesg`, perhaps piped): its lines, less any log line
    logged while it ran, wherever that landed. dmesg copies lines serial
    printed already (up to its echo's end: it runs after Enter), so a log
    line in its output that serial didn't print before is a live one. A
    live WARN or ERROR, or one between the prompt and the end of the echo,
    fails the run unless `allow`ed, as in `run`."""
    m.send_line(line)
    echo, end = _echo_and_prompt(m, line, 10)
    output = m.output
    before = output[: echo.end()]
    lines, live = [], []
    for text in output[echo.end() : end.start()].splitlines():
        if is_log_line(text) and text + "\n" not in before:
            live.append(text)
        else:
            lines.append(text)
    check_quiet(line, _lines_before_output(output, echo) + live, allow, "\n".join(lines))
    return lines


def _lines_before_output(output: str, echo: re.Match[str]) -> list[str]:
    """The log lines from the prompt `echo` follows (not earlier: boot's
    lines stay out) to the end of the echo."""
    prompt = output.rfind(PROMPT, 0, echo.start())
    start = prompt + len(PROMPT) if prompt >= 0 else echo.start()
    return split_logs(output[start : echo.start()])[1] + split_logs(echo[0])[1]


def wait_for_output(m: Machine, start: int, pattern: str, timeout: float = 10) -> re.Match[str]:
    """Wait until `pattern` (a regex) matches serial's output from `start`
    on (up to `timeout` seconds, scaled; lookbehinds see before `start`),
    without moving `Machine.expect`'s place; its match."""
    rx = re.compile(pattern)
    deadline = time.monotonic() + timeout * m.timeout_scale
    while not (found := rx.search(m.output, start)):
        if time.monotonic() > deadline:
            raise AssertionError(f"no {pattern!r} in {m.output[start:]!r}")
        time.sleep(0.05)
    return found


# The heap's one-line summary (the shell's `heap`, crash reports), written by
# `Snapshot::write` in kernel/src/mm/heap.rs. This matches only the plain
# form with an intact free list: a crash with the heap's lock held labels it
# "heap (lock held; may be mid-update)", and a failed walk replaces the
# "in N blocks" part.
HEAP_LINE = re.compile(
    r"^heap: (?P<mapped>\d+) bytes mapped at (?P<base>0x[0-9a-f]+), (?P<used>\d+) used in "
    r"(?P<live>\d+) allocations, (?P<free>\d+) free in (?P<blocks>\d+) blocks "
    r"\(largest (?P<largest>\d+)\), (?P<pt_frames>\d+) pt frames"
    r"(?:; last growth failed for (?P<fail_size>\d+) bytes \(align (?P<fail_align>\d+)\): (?P<error>.+))?$",
    re.MULTILINE,
)


def heap_line(text: str) -> dict[str, str]:
    """The fields of the heap line in `text` (the shell's `heap`, a crash
    report)."""
    m = HEAP_LINE.search(text)
    assert m, f"no heap line in:\n{text}"
    return m.groupdict()


# `mem`'s frames line (`mem` in kernel/src/shell/sysinfo.rs).
MEM_FRAMES_LINE = re.compile(
    r"^  frames  [\d.]+ (?:[KMG]i)?B of [\d.]+ (?:[KMG]i)?B used "
    r"\((?P<free>\d+) frames of (?P<owned>\d+) free, 4 KiB each; "
    r"low [\d.]+ (?:[KMG]i)?B, (?P<low>\d+) frames\)$",
    re.MULTILINE,
)


def mem_frames(m: Machine, *, timeout: float = 10) -> tuple[int, int, int, str]:
    """Read `(free, owned, low, raw_output)` physical frame counts from the
    shell's `mem` command (`low` is the free-frame low-water mark since boot;
    `raw_output` is returned for failure diagnostics)."""
    out = run(m, "mem", timeout=timeout)
    match = MEM_FRAMES_LINE.search(out)
    assert match, f"no frames line in `mem`:\n{out}"
    return int(match["free"]), int(match["owned"]), int(match["low"]), out


def assert_frame_floor(
    m: Machine,
    floor_mib: int = 64,
    *,
    frames: tuple[int, int, int, str] | None = None,
) -> int:
    """Assert `mem`'s free-frame low-water mark since boot stayed at or above
    `floor_mib` MiB (`min <= free <= owned`), and return the low-water mark."""
    free_frames, owned_frames, min_free_frames, mem_out = (
        mem_frames(m) if frames is None else frames
    )
    assert min_free_frames <= free_frames <= owned_frames, mem_out
    assert min_free_frames * 4096 >= floor_mib * 1024 * 1024, (
        f"free-frame low-water mark since boot fell below {floor_mib} MiB: "
        f"{min_free_frames} frames ({min_free_frames * 4096 / (1024 * 1024):.1f} MiB)\n{mem_out}"
    )
    return min_free_frames


def blk_dirty(m: Machine, *, timeout: float = 10) -> int:
    """How many 4 KiB blocks the block cache holds dirty (`blk | select dirty`,
    requiring a single block device row)."""
    out = run(m, "blk | select dirty", timeout=timeout)
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    assert len(lines) == 2 and lines[0] == "dirty" and lines[1].isdigit(), (
        f"unexpected `blk | select dirty` output:\n{out}"
    )
    return int(lines[1])


_STEP_START_RE = re.compile(r"^step=\S+ start$")


def parse_kv_lines(lines: list[str], expected_keys: list[str]) -> dict[str, str]:
    """Parse `key=value` output lines, dropping exact `step=<name> start`
    progress markers and asserting exact key order with no duplicates."""
    assert len(set(expected_keys)) == len(expected_keys), (
        f"duplicate expected keys: {expected_keys}"
    )
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in lines:
        if _STEP_START_RE.fullmatch(line):
            continue
        key, sep, value = line.partition("=")
        assert sep == "=" and key, f"expected key=value line, got {line!r} in:\n{lines}"
        assert key not in seen, f"duplicate key {key!r} in:\n{lines}"
        seen.add(key)
        pairs.append((key, value))
    keys = [k for k, _ in pairs]
    assert keys == expected_keys, (
        f"unexpected keys:\n  got:  {keys}\n  want: {expected_keys}\n{lines}"
    )
    return dict(pairs)


# The screen shells' threads (`SCREEN_THREADS` in kernel/src/shell/mod.rs).
SCREEN_SHELLS = ("shell-vt1", "shell-vt2", "shell-vt3", "shell-vt4")
# `top`'s row for a screen shell (`render` in kernel/src/shell/sysinfo.rs:
# name, id, CPU, state).
SCREEN_SHELL_ROW = re.compile(r"^  (?P<name>shell-vt\d) +\d+ +\d+ +(?P<state>\w+) ", re.MULTILINE)


def settle_screen_shells(m: Machine, *, attempts: int = 10, timeout: float = 30) -> None:
    """Wait until every screen shell is blocked for a key, not mid-allocation
    (`top 1` shows each `blocked`)."""
    seen = []
    for _ in range(attempts):
        out = run(m, "top 1", timeout=timeout)
        states = {row["name"]: row["state"] for row in SCREEN_SHELL_ROW.finditer(out)}
        seen.append(states)
        if all(states.get(name) == "blocked" for name in SCREEN_SHELLS):
            return
    raise AssertionError(
        f"the screen shells weren't all blocked for a key in {attempts} `top 1`s: {seen}"
    )
