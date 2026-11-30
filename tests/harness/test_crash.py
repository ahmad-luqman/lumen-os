"""Self-tests for `lumen_harness.crash` main-stack overflow shape checks (#492)."""

import pytest
from lumen_harness.crash import BEGIN, END, assert_main_stack_overflow

MAIN_BOTTOM = 0xFFFF_D000_0004_1000
MAIN_TOP = MAIN_BOTTOM + 128 * 1024
GUARD_ADDR = MAIN_BOTTOM - 0x10
HEAP_SUMMARY = (
    "heap: 262144 bytes mapped at 0xffffc00000000000, "
    "49152 used in 152 allocations, 212992 free in 1 blocks (largest 212992), 4 pt frames"
)


def make_overflow_report(
    frames: list[str],
    *,
    rip: str | None = None,
    cr2: int = GUARD_ADDR,
    rsp: int = MAIN_BOTTOM - 8,
    bottom: int = MAIN_BOTTOM,
    top: int = MAIN_TOP,
    exception: str = "exception: #DF double fault (vector 8, error code 0x0)",
    heap: str | None = HEAP_SUMMARY,
    extra: str = "",
    include_begin: bool = True,
    include_end: bool = True,
) -> str:
    rip_sym = frames[0] if rip is None else rip
    lines: list[str] = []
    if include_begin:
        lines.append(BEGIN)
    lines.extend(
        [
            "cpu: 0 (lapic id 0)",
            "running on: the #DF IST stack 0xffffd00000001000..0xffffd00000011000",
            "thread: main (id 0)",
            exception,
            (
                f"kernel stack overflow (guard page hit): cr2 {cr2:#018x} is in the guard page "
                f"below the kernel main stack [{bottom:#x}, {top:#x})"
            ),
            f"rip: 0xffffffff80104200 <{rip_sym}>",
            f"rsp: {rsp:#018x}  rflags: 0x00010002  cs: 0x0028  ss: 0x0030",
            "backtrace:",
        ]
    )
    for i, frame in enumerate(frames):
        lines.append(f"  #{i:<2} {0xFFFFFFFF80100000 + i * 0x10:#018x} <{frame}>")
    if extra:
        lines.append(extra)
    lines.extend(
        [
            "recent trace events (oldest first):",
            "trace: 16 events claimed, 0 dropped",
        ]
    )
    if heap is not None:
        lines.append(heap)
    lines.append("interrupts: off")
    if include_end:
        lines.append(END)
    return "\n".join(lines) + "\n"


def test_plain_stack_overflow_shape_passes():
    frames = [
        "lumen_kernel::shell::crash::recurse_big+0x42",
        "lumen_kernel::shell::crash::recurse_big+0x90",
        "lumen_kernel::shell::crash::crash_big_frame_overflow+0x14",
        "_start+0x10",
    ]
    report = make_overflow_report(frames)
    recursing = assert_main_stack_overflow(report, "shell::crash::recurse_big")
    assert recursing == frames


def test_interrupt_on_top_shape_from_issue_492_passes():
    # Shape from #492: a timer interrupt landed while recurse_big sat just
    # above the guard page, so rip/#0 is lumen_exception_dispatch, #1 is the
    # untyped assembly entry stub (<unknown>), and #2 is recurse_big.
    frames = [
        "lumen_exception_dispatch+0x18",
        "<unknown>",
        "lumen_kernel::shell::crash::recurse_big+0x74",
        "lumen_kernel::shell::crash::recurse_big+0x90",
        "lumen_kernel::shell::crash::crash_big_frame_overflow+0x14",
        "_start+0x10",
    ]
    report = make_overflow_report(frames)
    recursing = assert_main_stack_overflow(report, "shell::crash::recurse_big")
    assert recursing == frames[2:]


@pytest.mark.parametrize(
    "prefix",
    [
        # 1-frame pre-prologue shapes (before lumen_exception_dispatch sets up rbp).
        ["<unknown>"],
        ["lumen_isr_common+0x2a"],
        ["lumen_isr_stubs+0x208"],
        ["lumen_exception_dispatch+0x4"],
        # 2-frame direct-callee fault on `push rbp` (+0x0), skipping dispatcher.
        ["lumen_kernel::arch::x86_64::apic::eoi+0x0", "lumen_isr_common+0x34"],
        ["lumen_kernel::arch::x86_64::idt::unexpected+0x0", "<unknown>"],
        # Named entry stub + dispatcher.
        ["lumen_exception_dispatch+0x18", "lumen_isr_common+0x34"],
        # Non-inlined idt::dispatch above lumen_exception_dispatch + stub.
        [
            "lumen_kernel::arch::x86_64::idt::dispatch+0x10",
            "lumen_exception_dispatch+0x18",
            "<unknown>",
        ],
        # Timer/interrupt handler frames above dispatch (recurse_big has up to 16 KiB slack).
        ["lumen_kernel::sched::tick+0x20", "lumen_exception_dispatch+0x18", "<unknown>"],
        [
            "lumen_kernel::term::on_tick+0x14",
            "lumen_kernel::arch::x86_64::idt::dispatch+0x10",
            "lumen_exception_dispatch+0x18",
            "<unknown>",
        ],
    ],
)
def test_valid_interrupt_entry_prefixes_pass(prefix):
    tail = [
        "lumen_kernel::shell::crash::recurse_big+0x74",
        "lumen_kernel::shell::crash::crash_big_frame_overflow+0x14",
        "_start+0x10",
    ]
    report = make_overflow_report(prefix + tail)
    assert assert_main_stack_overflow(report, "shell::crash::recurse_big") == tail


def test_report_with_no_recursion_frame_fails():
    report = make_overflow_report(
        [
            "lumen_exception_dispatch+0x18",
            "<unknown>",
            "lumen_kernel::shell::run+0x120",
            "_start+0x10",
        ]
    )
    with pytest.raises(AssertionError, match="no recursion frame"):
        assert_main_stack_overflow(report, "shell::crash::recurse_big")


@pytest.mark.parametrize(
    "prefix",
    [
        # Unrelated function alone on top.
        ["lumen_kernel::shell::commands::echo+0x12"],
        # Prefix without the entry stub directly above the recursion frame.
        ["lumen_kernel::sched::tick+0x20", "lumen_exception_dispatch+0x18"],
        ["lumen_exception_dispatch+0x18", "lumen_kernel::shell::commands::echo+0x12"],
        ["lumen_exception_dispatch+0x18", "lumen_exception_dispatch+0x20"],
        # Non-+0x0 symbolized frame directly above the stub (missing dispatcher).
        ["lumen_kernel::sched::tick+0x20", "<unknown>"],
        ["lumen_kernel::arch::x86_64::apic::eoi+0x4", "lumen_isr_common+0x34"],
        ["lumen_kernel::arch::x86_64::idt::dispatch+0x10", "<unknown>"],
        # Entry stub at +0x0 above entry stub is still malformed.
        ["lumen_isr_common+0x0", "<unknown>"],
        # <unknown> anywhere outside the stub position.
        ["<unknown>", "lumen_exception_dispatch+0x18"],
        ["<unknown>", "<unknown>"],
        ["<unknown>", "lumen_exception_dispatch+0x18", "<unknown>"],
        [
            "lumen_kernel::sched::tick+0x20",
            "<unknown>",
            "lumen_exception_dispatch+0x18",
            "<unknown>",
        ],
    ],
)
def test_unrelated_or_malformed_frames_on_top_fail(prefix):
    tail = [
        "lumen_kernel::shell::crash::recurse_big+0x74",
        "_start+0x10",
    ]
    report = make_overflow_report(prefix + tail)
    with pytest.raises(AssertionError, match="unexpected frames above"):
        assert_main_stack_overflow(report, "shell::crash::recurse_big")


def test_overflow_invariants_reject_bad_bounds_and_incomplete_reports():
    plain = [
        "lumen_kernel::shell::crash::recurse_big+0x42",
        "_start+0x10",
    ]
    # Non-#DF exception.
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(
                plain, exception="exception: #PF page fault (vector 14, error code 0x2)"
            ),
            "shell::crash::recurse_big",
        )
    # Wrong stack size (not 128 KiB).
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, top=MAIN_BOTTOM + 64 * 1024),
            "shell::crash::recurse_big",
        )
    # cr2 outside guard page.
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, cr2=MAIN_BOTTOM), "shell::crash::recurse_big"
        )
    # rsp outside the guard-page window.
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, rsp=MAIN_BOTTOM + 8192), "shell::crash::recurse_big"
        )
    # Stack outside the stack window (0xffffd0...).
    bad_bottom = 0xFFFF_C000_0004_1000
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(
                plain,
                cr2=bad_bottom - 8,
                rsp=bad_bottom - 8,
                bottom=bad_bottom,
                top=bad_bottom + 128 * 1024,
            ),
            "shell::crash::recurse_big",
        )
    # rip doesn't match frame #0.
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, rip="lumen_kernel::shell::run+0x10"),
            "shell::crash::recurse_big",
        )
    # Incomplete report: nested crash, missing BEGIN/END, or missing heap line.
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, extra="!!! nested crash"), "shell::crash::recurse_big"
        )
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, include_begin=False), "shell::crash::recurse_big"
        )
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, include_end=False), "shell::crash::recurse_big"
        )
    with pytest.raises(AssertionError):
        assert_main_stack_overflow(
            make_overflow_report(plain, heap=None), "shell::crash::recurse_big"
        )
