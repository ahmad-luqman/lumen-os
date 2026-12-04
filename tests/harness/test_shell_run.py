"""lumen_harness.shell: a serial command's output, the log's lines taken
out wherever they land, warnings failing the run unless expected (#124);
and lumen_harness.klog's line format."""

import re

import pytest
from lumen_harness import rootfs
from lumen_harness.klog import LOG_LINE, is_log_line, level_of, stamp_capturing
from lumen_harness.qemu import ExpectTimeout
from lumen_harness.shell import (
    PROMPT_LINE,
    Output,
    allowed,
    assert_frame_floor,
    blk_dirty,
    echo_pattern,
    mem_frames,
    parse_kv_lines,
    read_output,
    run,
    run_dmesg,
    split_logs,
)
from qemu_fakes import FakeMachine

WARN = (
    "[    0.589291] WARN  mouse: 0000:00:03.0: 30 events in one batch: the event ring was nearly "
    "full, so frames may have been lost (said once; `mouse` counts such batches)"
)
OVERRUN = r"WARN  mouse: \S+: \d+ events in one batch"
# #124's failure, as serial printed it (TCG run 26): the mouse thread's
# warning came after `mouse`'s three lines, before the prompt.
RUN_26_LINES = [
    (
        'mouse: "QEMU Virtio Tablet" on 0000:00:03.0, screen 1280x800, 870 events in 290 frames '
        "(0 ignored, 0 dropped, at least 0 overruns)"
    ),
    "  device           x     y  buttons  presses  wheel  hwheel  pointer  stale  failed",
    "  0000:00:03.0   101   389  none           0      0       0  drawn    no     -",
]
RUN_26 = "lumen> mouse\n" + "".join(f"{line}\n" for line in RUN_26_LINES) + f"{WARN}\nlumen> "
INFO = "[   12.000001] INFO  drivers: probing virtio-tablet on 0000:00:03.0"
DEBUG = '[   12.000002] DEBUG term: view 20 lines up, top row "81"'
ERROR = "[    1.000000] ERROR mm: something else"


def test_a_warning_fails_the_run_unless_allowed():
    with pytest.raises(AssertionError, match=r"'mouse': a warning or error came with its output"):
        run(FakeMachine(RUN_26), "mouse")
    out = run(FakeMachine(RUN_26), "mouse", allow=OVERRUN)
    assert out == "".join(f"{line}\n" for line in RUN_26_LINES)
    assert isinstance(out, Output) and out.logs == [WARN]


def test_a_host_timed_warning_doesnt_fail_the_run_and_stays_in_its_logs():
    # A loaded host's underrun (klog.HOST_TIMED) lands in `sound`'s output.
    underrun = "[    9.330000] WARN  sound: a sound found the queue empty 3 times (underruns)"
    out = run(FakeMachine(f"lumen> sound\n{underrun}\nidle\nlumen> "), "sound")
    assert out == "idle\n" and out.logs == [underrun]
    # Beside another warning, that one still fails it, alone.
    with pytest.raises(AssertionError) as e:
        run(FakeMachine(f"lumen> sound\n{underrun}\n{ERROR}\nidle\nlumen> "), "sound")
    assert str(e.value).split("\n--- output ---")[0].splitlines()[1:] == [ERROR]


def test_allow_lets_only_its_lines_through():
    m = FakeMachine(f"lumen> x\n{WARN}\n{ERROR}\nok\nlumen> ")
    with pytest.raises(AssertionError) as e:
        run(m, "x", allow=OVERRUN)
    loud = str(e.value).split("\n--- output ---")[0].splitlines()[1:]
    assert loud == [ERROR]


def test_allow_is_matched_from_the_level_on():
    assert allowed(WARN, OVERRUN)
    assert not allowed(WARN, r"mouse: \S+: \d+ events"), "the level comes first"
    assert not allowed(WARN, r"ERROR mouse"), "nor another level"
    assert not allowed(WARN, None)


def test_a_warning_inside_the_echo_fails_the_run():
    m = FakeMachine(f"lumen> mo{WARN}\nuse\nout\nlumen> ")
    with pytest.raises(AssertionError, match="WARN  mouse"):
        run(m, "mouse")


def test_a_warning_followed_by_a_quiet_line_fails_the_run():
    m = FakeMachine(f"lumen> mouse\nout\n{WARN}\n{INFO}\nlumen> ")
    with pytest.raises(AssertionError, match="WARN  mouse"):
        run(m, "mouse")


def test_lines_between_the_prompt_and_the_echo_count_and_come_first():
    # A WARN there fails the run (seen in #124's runs: right after the
    # prompt, before the next `mouse`); an INFO there is kept, first.
    with pytest.raises(AssertionError, match="WARN  mouse"):
        run(FakeMachine(f"lumen> {WARN}\nmouse\nout\nlumen> "), "mouse")
    out = run(FakeMachine(f"lumen> {INFO}\nmouse\nout\n{DEBUG}\nlumen> "), "mouse")
    assert (out, out.logs) == ("out\n", [INFO, DEBUG])


def test_only_lines_since_the_last_prompt_count():
    # Boot's warning, before an earlier prompt, isn't this command's.
    m = FakeMachine(f"{WARN}\nlumen> echo a\na\nlumen> mouse\nout\nlumen> ")
    run(m, "echo a")
    out = run(m, "mouse")
    assert (out, out.logs) == ("out\n", [])


def test_quiet_lines_inside_the_echo_and_between_writes_are_taken_out():
    # The editor echoes each key in its own write (Enter's newline too),
    # and a command may write part of a line: a log line can follow any of
    # them.
    m = FakeMachine(f"lumen> mo{INFO}\nuse{DEBUG}\n\nmouse: {INFO}\none\ntwo\n{DEBUG}\nlumen> ")
    out = run(m, "mouse")
    assert out == "mouse: one\ntwo\n"
    assert out.logs == [INFO, DEBUG, INFO, DEBUG]


def test_the_echo_starts_after_the_prompt_or_a_newline():
    # A log line whose message ends with the command's text isn't its echo.
    m = FakeMachine("lumen> [    1.000000] INFO  shell: typed mouse\nmouse\nout\nlumen> ")
    assert run(m, "mouse") == "out\n"


def test_midline_prompt_in_output_does_not_truncate():
    # `ui tree` on a kernel-shell terminal window quotes `"lumen> ..."` inside
    # the value cell; only a prompt starting a new line ends the command.
    row = '    25       5      1  terminal  text  "lumen> echo hi\ufffdhi\ufffdlumen>"\n'
    m = FakeMachine(f"lumen> ui tree 2\n{row}lumen> ")
    assert run(m, "ui tree 2", prompt=PROMPT_LINE) == row


@pytest.mark.parametrize("body", ["", "no trailing newline", 'ends in a quote"'])
def test_default_prompt_accepts_output_without_a_newline(body):
    assert run(FakeMachine(f"lumen> x\n{body}lumen> "), "x") == body


@pytest.mark.parametrize("body", ["", "row\n", f"row\n{INFO}\n"])
def test_table_prompt_accepts_empty_output_and_logs(body):
    out = run(FakeMachine(f"lumen> x\n{body}lumen> "), "x", prompt=PROMPT_LINE)
    assert out == split_logs(body)[0]


def test_only_log_lines_may_sit_inside_the_echo():
    m = FakeMachine("lumen> mo\nnot a log line\nuse\nout\nlumen> ")
    with pytest.raises(ExpectTimeout, match=r"no echo of 'mouse'") as e:
        run(m, "mouse")
    assert "not a log line" in str(e.value)
    assert isinstance(e.value.__cause__, ExpectTimeout)


def echoed(line: str, text: str) -> bool:
    """Whether `text`, right after the prompt, is `line`'s whole echo."""
    found = re.compile(echo_pattern(line)).match("lumen> " + text, len("lumen> "))
    return bool(found) and found.end() == len("lumen> " + text)


def test_echo_pattern():
    assert echoed("a|b (c)", "a|b (c)\n")
    assert not echoed("ab", "a b\n")
    assert echoed("ab", f"a{WARN}\n{WARN}\nb{INFO}\n\n")
    assert not echoed("ab", "a\nx\nb\n")
    assert not re.search(echo_pattern("ab"), "xab\n"), "not after the prompt or a newline"


def test_keep_logs_leaves_the_output_as_printed():
    # dmesg's output is log lines (a warning among them doesn't fail it).
    m = FakeMachine(f"lumen> dmesg\ndmesg: the newest 2 log lines\n{INFO}\n{WARN}\nlumen> ")
    out = run(m, "dmesg", keep_logs=True)
    assert out == f"dmesg: the newest 2 log lines\n{INFO}\n{WARN}\n"
    assert out.logs is None
    with pytest.raises(ValueError, match="nothing to allow"):
        run(FakeMachine(""), "dmesg", keep_logs=True, allow=OVERRUN)


def test_run_dmesg_drops_live_lines_and_fails_on_a_live_warning():
    # INFO was printed before the command (dmesg copies it); DEBUG and the
    # WARN were logged while it ran.
    head = "dmesg: the newest 2 log lines"
    printed = f"{INFO}\nlumen> dmesg\n{head}\n{DEBUG}\n{INFO}\n"
    assert run_dmesg(FakeMachine(printed + "lumen> ")) == [head, INFO]
    with pytest.raises(AssertionError, match="WARN  mouse"):
        run_dmesg(FakeMachine(printed + f"{WARN}\nlumen> "))
    m = FakeMachine(printed + f"{WARN}\nlumen> ")
    assert run_dmesg(m, allow=OVERRUN) == [head, INFO]
    # A line logged inside the echo was printed before dmesg ran (it is
    # dmesg's); a warning there, or between the prompt and the echo, fails.
    inside = f"lumen> dm{DEBUG}\nesg\n{head}\n{DEBUG}\nlumen> "
    assert run_dmesg(FakeMachine(inside)) == [head, DEBUG]
    with pytest.raises(AssertionError, match="WARN  mouse"):
        run_dmesg(FakeMachine(f"lumen> {WARN}\ndmesg\n{head}\nlumen> "))


def test_split_logs_returns_the_lines_in_order():
    out, logs = split_logs(f"a\n{WARN}\nb\n[    ?.??????] ERROR mm::frame: x\n")
    assert (out, logs) == ("a\nb\n", [WARN, "[    ?.??????] ERROR mm::frame: x"])


def test_read_output_reads_a_line_sent_in_pieces():
    m = FakeMachine(f"lumen> echo hel{DEBUG}\nlo\nhello\nlumen> ")
    out = read_output(m, "echo hello")
    assert (out, out.logs, m.sent) == ("hello\n", [DEBUG], [])


@pytest.mark.parametrize(
    "text",
    [
        "[    0.589291] WARN  mouse: no newline",  # not a whole line yet
        "[0.589291] WARN  mouse: x\n",  # the stamp is padded to 5 digits
        "[    0.58929] WARN  mouse: x\n",  # microseconds: 6 digits
        "[    0.589291] WARN mouse: x\n",  # the level is padded to 5
        "[    0.589291] NOTE  mouse: x\n",  # not a level
        "[    0.589291] WARN  mouse x\n",  # no tag
        "  addr   vendor  device\n",
    ],
)
def test_text_that_is_not_a_log_line_stays(text):
    assert split_logs(text) == (text, [])


@pytest.mark.parametrize(
    ("line", "level"),
    [
        ("[123456.000000] TRACE x: \n", "TRACE"),
        ("[    1.000000] DEBUG shell-vt2: y\n", "DEBUG"),
        ("[    1.000000] INFO  klogtest: kept for dmesg <formatting failed>\n", "INFO"),
        ("[    ?.??????] WARN  mem: no ACPI RSDP from Limine\n", "WARN"),
        ("[   10.123456] ERROR mm::frame: z\n", "ERROR"),
    ],
)
def test_log_lines_and_their_levels(line, level):
    assert LOG_LINE.fullmatch(line), line
    assert is_log_line(line) and is_log_line(line[:-1])
    assert level_of(line) == level


def test_stamp_capturing_takes_the_seconds_without_padding():
    # test_boot's `micros` reads the group: digits only, None before the
    # TSC is calibrated.
    rx = re.compile(stamp_capturing("s"))
    assert rx.fullmatch("[    0.224043]")["s"] == "0.224043"
    assert rx.fullmatch("[12345.000001]")["s"] == "12345.000001"
    assert rx.fullmatch("[    ?.??????]")["s"] is None
    assert not rx.fullmatch("[0.224043]")


@pytest.mark.parametrize(
    ("body", "want"),
    [
        ("  dirty\n      0\n", 0),
        ("  dirty\n      6\n", 6),
    ],
)
def test_blk_dirty_reads_single_row(body, want):
    m = FakeMachine(f"lumen> blk | select dirty\n{body}lumen> ")
    assert blk_dirty(m) == want
    assert m.sent == ["blk | select dirty"]


@pytest.mark.parametrize(
    "body",
    [
        "blk: no block devices\n",
        "  dirty\n",
        "  dirty\n      2\n     11\n",
        "  other\n      0\n",
        "  dirty\n      -\n",
    ],
)
def test_blk_dirty_rejects_unexpected_output(body):
    m = FakeMachine(f"lumen> blk | select dirty\n{body}lumen> ")
    with pytest.raises(AssertionError, match="unexpected `blk | select dirty` output"):
        blk_dirty(m)


@pytest.mark.parametrize(
    ("line", "want"),
    [
        (
            (
                "  frames  180.0 MiB of 511.0 MiB used "
                "(84736 frames of 130816 free, 4 KiB each; low 271.5 MiB, 69499 frames)"
            ),
            (84736, 130816, 69499),
        ),
        (
            (
                "  frames  4.0 KiB of 1.0 GiB used "
                "(262143 frames of 262144 free, 4 KiB each; low 1020.0 KiB, 255 frames)"
            ),
            (262143, 262144, 255),
        ),
        (
            (
                "  frames  0 B of 1.0 GiB used "
                "(262144 frames of 262144 free, 4 KiB each; low 0 B, 0 frames)"
            ),
            (262144, 262144, 0),
        ),
    ],
)
def test_mem_frames_parses_counts(line, want):
    body = f"mem: frames, heap and kernel stacks\n{line}\n  heap    1.0 MiB of 2.0 MiB used\n"
    m = FakeMachine(f"lumen> mem\n{body}lumen> ")
    free, owned, low, raw = mem_frames(m)
    assert (free, owned, low) == want
    assert raw == body
    assert m.sent == ["mem"]


def test_mem_frames_rejects_missing_frames_line():
    m = FakeMachine("lumen> mem\nmem: frames, heap and kernel stacks\nlumen> ")
    with pytest.raises(AssertionError, match="no frames line in `mem`"):
        mem_frames(m)


def _fake_mem_machine(free: int, owned: int, low: int) -> FakeMachine:
    line = (
        f"  frames  1.0 MiB of 1.0 GiB used "
        f"({free} frames of {owned} free, 4 KiB each; low 64.0 MiB, {low} frames)"
    )
    return FakeMachine(f"lumen> mem\nmem: frames, heap and kernel stacks\n{line}\nlumen> ")


def test_assert_frame_floor_checks_floor_order_and_frames_arg():
    floor_frames = 64 * 1024 * 1024 // 4096

    # Passes at the exact 64 MiB floor via `mem`.
    m = _fake_mem_machine(free=floor_frames, owned=floor_frames * 2, low=floor_frames)
    assert assert_frame_floor(m) == floor_frames
    assert m.sent == ["mem"]

    # Fails one frame below the floor.
    m_low = _fake_mem_machine(free=floor_frames, owned=floor_frames * 2, low=floor_frames - 1)
    with pytest.raises(AssertionError, match="fell below 64 MiB"):
        assert_frame_floor(m_low)

    # Fails when min_free > free.
    m_bad_order = _fake_mem_machine(free=floor_frames, owned=floor_frames * 2, low=floor_frames + 1)
    with pytest.raises(AssertionError):
        assert_frame_floor(m_bad_order)

    # `frames=` path reuses supplied counts without sending `mem`.
    silent = FakeMachine("")
    assert (
        assert_frame_floor(silent, frames=(floor_frames, floor_frames * 2, floor_frames, "raw"))
        == floor_frames
    )
    assert silent.sent == []
    with pytest.raises(AssertionError, match="fell below 64 MiB"):
        assert_frame_floor(silent, frames=(floor_frames, floor_frames * 2, floor_frames - 1, "raw"))
    assert silent.sent == []


def test_stage_guest_files_rejects_existing_dir_and_stages_fresh(tmp_path, monkeypatch):
    calls: list[tuple[str, bool]] = []

    def fake_debugfs(_image, request, *, tool=None, write=False):
        calls.append((request, write))
        return ""

    monkeypatch.setattr(rootfs, "debugfs", fake_debugfs)
    monkeypatch.setattr(rootfs, "debugfs_names", lambda _img, _dir, *, tool=None: {"etc", "work"})

    with pytest.raises(AssertionError, match="staging directory /work already exists"):
        rootfs.stage_guest_files(tmp_path / "disk.ext4", tmp_path, {"/work/app/main.cpp": "x"})
    assert calls == []

    monkeypatch.setattr(rootfs, "debugfs_names", lambda _img, _dir, *, tool=None: {"etc"})
    rootfs.stage_guest_files(tmp_path / "disk.ext4", tmp_path, {"/work/app/main.cpp": "int x;"})
    assert [req for req, _ in calls[:2]] == ["mkdir /work", "mkdir /work/app"]
    assert calls[2][0].startswith("write ") and calls[2][0].endswith(" /work/app/main.cpp")
    assert all(write for _, write in calls)


def test_parse_kv_lines_accepts_values_and_drops_step_starts():
    lines = [
        "step=one start",
        "a=1",
        "step=two start",
        "b=x=y",
    ]
    assert parse_kv_lines(lines, ["a", "b"]) == {"a": "1", "b": "x=y"}


@pytest.mark.parametrize(
    ("lines", "expected", "match"),
    [
        (["a=1"], ["a", "b"], "unexpected keys"),  # missing
        (["a=1", "b=2", "c=3"], ["a", "b"], "unexpected keys"),  # extra
        (["a=1", "a=2"], ["a", "b"], "duplicate key 'a'"),  # duplicate
        (["b=2", "a=1"], ["a", "b"], "unexpected keys"),  # out of order
        (["not-kv"], ["a"], "expected key=value line"),  # malformed
        (["step=bad", "a=1"], ["a"], "unexpected keys"),  # non-start step line stays
        (["step=a start extra", "a=1"], ["a"], "unexpected keys"),  # extra token not dropped
    ],
)
def test_parse_kv_lines_rejects_bad_inputs(lines, expected, match):
    with pytest.raises(AssertionError, match=match):
        parse_kv_lines(lines, expected)
