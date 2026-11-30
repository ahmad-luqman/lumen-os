"""Parsing crash reports (the format is written by kernel/src/crash.rs and
kernel/src/mm/paging.rs `write_walk`; change them together)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from lumen_harness.shell import heap_line

BEGIN = "==== LUMEN CRASH REPORT ===="
END = "==== END CRASH REPORT ===="
# Printed by the shell's `crash wtext` / `crash nx` when the fault didn't happen.
PROTECTION_BROKEN = r"crash: .* succeeded \((?:W\^X|NX) broken\)"

# The crash reporter's line for a main-stack overflow (kernel/src/crash.rs,
# write_guard_hit): cr2 in the guard page below the 128 KiB main stack, with
# rsp at it.
OVERFLOW = re.compile(
    r"^kernel stack overflow \(guard page hit\): cr2 (0x[0-9a-f]{16}) is in the guard page below "
    r"the kernel main stack \[(0x[0-9a-f]+), (0x[0-9a-f]+)\)$",
    re.MULTILINE,
)

_FRAME = re.compile(r"^  #\d+\s+0x[0-9a-f]{16} <(.+)>$", re.MULTILINE)
_RIP = re.compile(r"^rip: 0x[0-9a-f]{16} <(.+)>$", re.MULTILINE)
_RSP = re.compile(r"^rsp: (0x[0-9a-f]{16})", re.MULTILINE)
_WALK_HEAD = re.compile(r"^page walk of (0x[0-9a-f]+) \(cr3 (0x[0-9a-f]+)\):$", re.MULTILINE)
_WALK_STEP = re.compile(r"  L(\d)\[(\d{3})\] (0x[0-9a-f]{16})")

# Valid innermost-first interrupt/exception entry prefixes that may sit above
# the recursing function if an interrupt lands while rsp sits just above the
# guard page (#492): `idt::dispatch` (if not inlined) -> `lumen_exception_dispatch`
# -> the assembly entry stub (`lumen_isr_common`/`lumen_isr_stubs`, symbolized
# as `<unknown>` while untyped in the ELF symbol table).
_INTERRUPT_ENTRY_PREFIXES: frozenset[tuple[str, ...]] = frozenset(
    {
        ("entry_stub",),
        ("exception_dispatch",),
        ("exception_dispatch", "entry_stub"),
        ("dispatch", "entry_stub"),
        ("dispatch", "exception_dispatch", "entry_stub"),
    }
)


def _classify_interrupt_entry_frame(frame: str) -> str | None:
    """Classify an interrupt/exception entry frame above a stack overflow, or
    return None for any unrelated function."""
    if frame.startswith("lumen_kernel::arch::x86_64::idt::dispatch+"):
        return "dispatch"
    if frame.startswith("lumen_exception_dispatch+"):
        return "exception_dispatch"
    if frame == "<unknown>" or frame.startswith(("lumen_isr_common+", "lumen_isr_stubs+")):
        return "entry_stub"
    return None


def backtrace(report: str) -> list[str]:
    """The symbol of every backtrace frame, innermost first."""
    return _FRAME.findall(report)


def assert_main_stack_overflow(report: str, recursing: str) -> list[str]:
    """Assert `report` is a complete #DF report for a 128 KiB main-stack
    overflow in `recursing`, and return the backtrace from the first frame
    matching `recursing` onward.

    An interrupt (for example the timer tick) may fire while `recursing`'s
    deepest frame sits just above the guard page and push the stack over the
    edge (#492). In that case `rip` and frame `#0` are in the interrupt entry
    path rather than `recursing`; every frame between `#0` and the first
    `recursing` frame must then be a valid interrupt/exception entry frame in
    call order (dispatch, then the entry stub, possibly `<unknown>`).
    """
    assert "exception: #DF double fault (vector 8, error code 0x0)" in report, report
    overflow = OVERFLOW.search(report)
    assert overflow, report
    cr2, bottom, top = (int(g, 16) for g in overflow.groups())
    assert bottom - 4096 <= cr2 < bottom and top - bottom == 128 * 1024, report
    # What makes it an overflow: the interrupted rsp is at the guard page.
    rsp = _RSP.search(report)
    assert rsp and bottom - 4096 <= int(rsp.group(1), 16) < bottom + 4096, report
    assert bottom >> 40 == 0xFFFFD0, report  # the stack window
    rip = _RIP.search(report)
    frames = backtrace(report)
    assert rip and frames and frames[0] == rip.group(1), report
    first = next((i for i, frame in enumerate(frames) if recursing in frame), None)
    assert first is not None, f"no recursion frame matching {recursing!r} in {frames}\n{report}"
    if first > 0:
        prefix = frames[:first]
        kinds = tuple(_classify_interrupt_entry_frame(frame) for frame in prefix)
        assert None not in kinds and kinds in _INTERRUPT_ENTRY_PREFIXES, (
            f"unexpected frames above {recursing!r}: {prefix}\n{report}"
        )
    # The reporter ran to the end on its 64 KiB IST stack: both delimiters, no
    # nested crash, and the last section (the heap line) is there.
    assert BEGIN in report and END in report and "!!!" not in report and heap_line(report), report
    return frames[first:]


@dataclass
class PageWalk:
    virt: int
    steps: list[tuple[int, int, int]]  # (level, index, raw entry)
    end: str  # the "-> ..." line without the arrow


def page_walk(report: str) -> PageWalk:
    """The page-table walk in a #PF report."""
    head = _WALK_HEAD.search(report)
    if not head:
        raise AssertionError(f"no page walk in the report:\n{report}")
    steps = []
    for line in report[head.end() + 1 :].splitlines():
        step = _WALK_STEP.fullmatch(line)
        if step:
            steps.append((int(step.group(1)), int(step.group(2)), int(step.group(3), 16)))
        elif line.startswith("  -> "):
            return PageWalk(int(head.group(1), 16), steps, line[len("  -> ") :])
        else:
            break
    raise AssertionError(f"page walk has no end line:\n{report}")
