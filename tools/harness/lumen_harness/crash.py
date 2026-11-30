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


def _is_entry_stub(frame: str) -> bool:
    """Whether `frame` is the interrupt/exception assembly entry stub
    (`lumen_isr_common`/`lumen_isr_stubs`, symbolized as `<unknown>` while
    those labels are untyped in the ELF symbol table)."""
    return frame == "<unknown>" or frame.startswith(("lumen_isr_common+", "lumen_isr_stubs+"))


def _is_valid_interrupt_prefix(prefix: list[str]) -> bool:
    """Check whether the frames above the first recursion frame (`frames[:first]`)
    form an allowed interrupt/exception entry stack (#492).

    Accepted shapes (innermost first, `prefix` non-empty):
    - 1-frame prefix: fault landed before `lumen_exception_dispatch` finished
      its frame-pointer prologue (`push rbp; mov rbp, rsp`), so `%rbp` is still
      the recursing function's frame pointer:
      - `[entry_stub]` (fault in `lumen_isr_stubs` / `lumen_isr_common`), or
      - `[lumen_exception_dispatch+...]` (fault in dispatcher prologue).
    - 2-frame pre-prologue direct-callee prefix: fault landed on the first
      instruction (`push rbp`, offset `+0x0`) of a function called directly by
      `lumen_exception_dispatch` (with `idt::dispatch` inlined, e.g.
      `apic::eoi+0x0`): `%rbp` still points at the dispatcher's frame, so the
      dispatcher is skipped and the chain reads `[callee+0x0, entry_stub]`.
    - 2+-frame prefix: fault landed after `lumen_exception_dispatch` set up its
      frame pointer (inside the dispatcher, `idt::dispatch`, or a timer/device
      handler and its callees using `recurse_big`'s up to 16 KiB of slack):
      - `prefix[-1]` (directly above the recursion frame) is `entry_stub`,
      - `prefix[-2]` (directly above the stub) is `lumen_exception_dispatch+...`,
      - any symbolized frames may sit above `prefix[-2]` (`prefix[:-2]`), with
        `<unknown>` forbidden anywhere outside the stub position `prefix[-1]`.
    """
    if len(prefix) == 1:
        return _is_entry_stub(prefix[0]) or prefix[0].startswith("lumen_exception_dispatch+")
    if (
        len(prefix) == 2
        and _is_entry_stub(prefix[1])
        and not _is_entry_stub(prefix[0])
        and prefix[0].endswith("+0x0")
    ):
        return True
    return (
        _is_entry_stub(prefix[-1])
        and prefix[-2].startswith("lumen_exception_dispatch+")
        and all(frame != "<unknown>" for frame in prefix[:-1])
    )


def backtrace(report: str) -> list[str]:
    """The symbol of every backtrace frame, innermost first."""
    return _FRAME.findall(report)


def assert_main_stack_overflow(report: str, recursing: str) -> list[str]:
    """Assert `report` is a complete #DF report for a 128 KiB main-stack
    overflow in `recursing`, and return the backtrace from the first frame
    matching `recursing` onward.

    An interrupt (for example the timer tick) may fire while `recursing`'s
    deepest frame sits above the guard page and push the stack over the edge
    (#492). In that case `rip` and frame `#0` are in the interrupt path rather
    than `recursing`, and the frames above the first `recursing` frame must
    satisfy `_is_valid_interrupt_prefix`.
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
        assert _is_valid_interrupt_prefix(prefix), (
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
