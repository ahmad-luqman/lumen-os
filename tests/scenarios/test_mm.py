"""Memory management: the frame allocator, the kernel's page tables and the
heap.

The allocators' and the mapper's correctness are checked in-kernel
(`lumen_kernel::mm::{frame,paging,heap}::*`, run by test_ktest) and on the
host (`cargo test -p lumen-mm -p lumen-heap`); this checks what boot and
the shell reports, that W^X is enforced (writing to the kernel's code and
executing its data both fault with a page-table walk in the crash report),
and that heap failures end in a crash report showing the heap.
"""

import re

from lumen_harness.crash import (
    BEGIN,
    END,
    assert_main_stack_overflow,
    backtrace,
    page_walk,
)
from lumen_harness.qemu import EXIT_CRASH
from lumen_harness.shell import heap_line, settle_screen_shells

BOOT_TIMEOUT = 60
MIB = 1024 * 1024
HEAP_BASE = 0xFFFF_C000_0000_0000


def test_frame_allocator_summary_logged(boot):
    m = boot("qemutest")
    regions = m.expect(r"INFO  mem: \d+ regions, (\d+) MiB usable\n", BOOT_TIMEOUT)
    frames = m.expect(r"INFO  mem: frames: (\d+) usable, (\d+) reserved\n")
    m.expect(r"INFO  boot: boot complete")
    usable_mib = int(regions.group(1))
    usable, reserved = int(frames.group(1)), int(frames.group(2))
    # The allocator hands out the map's usable memory minus its own bitmaps
    # (64 KiB per GiB) and a few reserved frames: well under 2 MiB here.
    # (The map's figure is rounded down to whole MiB.)
    assert (usable_mib - 2) * MIB <= usable * 4096 < (usable_mib + 1) * MIB, (usable, usable_mib)
    assert reserved > 0


def test_kernel_page_tables_active(boot):
    m = boot("qemutest")
    tables = m.expect(
        r"INFO  mem: paging: kernel page tables active \((\d+) tables, root 0x[0-9a-f]+\)\n",
        BOOT_TIMEOUT,
    )
    m.expect(r"INFO  boot: boot complete")
    assert int(tables.group(1)) > 1


def test_write_to_text_crashes_cleanly(crash_report):
    report = crash_report("wtext")
    # Error code 0x3: present page, write access.
    assert "exception: #PF page fault (vector 14, error code 0x3)" in report, report
    assert "page fault: write of protection violation (kernel mode)" in report, report
    rip = r"^rip: 0x[0-9a-f]{16} <lumen_kernel::shell::crash::crash_write_text"
    assert re.search(rip, report, re.MULTILINE), report
    walk = page_walk(report)
    cr2 = re.search(r"faulting address \(cr2\): (0x[0-9a-f]{16})", report)
    assert cr2 and walk.virt == int(cr2.group(1), 16), report
    # The kernel is in the top 2 GiB: L4 entry 511, L3 entry 510; the text is
    # mapped with 4 KiB pages (2 MiB once it is big and aligned enough).
    assert [(lvl, idx) for lvl, idx, _ in walk.steps[:2]] == [(4, 511), (3, 510)], report
    end = r"(4 KiB|2 MiB) page at phys 0x[0-9a-f]+: read-only, executable"
    assert re.fullmatch(end, walk.end), report


def test_nx_data_crashes_cleanly(crash_report):
    report = crash_report("nx")
    # Error code 0x11: present page, instruction fetch.
    assert "exception: #PF page fault (vector 14, error code 0x11)" in report, report
    assert "page fault: instruction fetch of protection violation (kernel mode)" in report, report
    # The fetch faults at the target itself: rip == cr2 == the walked address.
    cr2 = re.search(r"faulting address \(cr2\): (0x[0-9a-f]{16})", report)
    rip = re.search(r"^rip: (0x[0-9a-f]{16})", report, re.MULTILINE)
    assert cr2 and rip and cr2.group(1) == rip.group(1), report
    walk = page_walk(report)
    assert walk.virt == int(cr2.group(1), 16), report
    end = r"(4 KiB|2 MiB) page at phys 0x[0-9a-f]+: writable, no-execute"
    assert re.fullmatch(end, walk.end), report
    # rip is in .data, which has no function symbols; the frame-pointer walk
    # still reaches the shell (`shell::run`; the faulting `call` set up no frame, so its
    # caller's caller is the first named frame).
    frames = backtrace(report)
    assert any("shell::run" in f for f in frames) and frames[-1].startswith("_start"), report


# `shell::run` logs which shells it starts, just before it spawns the
# screen's (one per virtual terminal, each on a thread of its own) and runs
# the serial one: "shells on serial and the screen", or "shell on serial
# (none on the screen: <why>)".
SHELLS_STARTED = r"INFO  shell: shells? on serial[^\n]*\n"

HEAP_NUMBERS = ("mapped", "base", "used", "live", "free", "blocks", "largest")


def heap_numbers(text: str) -> dict[str, int]:
    """The heap summary's numbers in `text` (not the optional failure fields).
    A summary only matches with an intact free list whose bytes add up."""
    heap = heap_line(text)
    return {k: int(heap[k], 0) for k in HEAP_NUMBERS}


def shell_heap(m) -> dict[str, int]:
    """Run the shell's `heap` at its prompt; the summary's numbers, back at the prompt."""
    m.send_line("heap")
    heap = heap_numbers(m.expect(r"heap: .*\n").group(0))
    m.expect(r"lumen> ")
    return heap


def boot_settled(boot):
    """Boot qemutest and wait at the serial prompt until every screen shell
    is blocked for a key: `top 1` (up to 10 runs) shows each `blocked`.

    `shell::run` spawns the screen shells, each on a thread of its own, and
    then runs the serial shell, whose first prompt now waits until they are
    all blocked (#119); this checks the same from outside. Until
    each screen shell has drawn its first prompt (keeping the buffer
    `run_on` writes the editor's output into) and blocked in
    `vt::wait_key` (the keyboard's wait queue allocating its buffer when
    the first of them blocks, freed on every wake-up; none come here), the
    heap isn't settled and two summaries can differ. `WaitQueue::wait_until`
    marks a thread blocked and queues it with interrupts off, and `spawn`
    put them on the serial shell's CPU (threads stay on theirs), so `top`
    can't see one without the other. `top` polls serial for its `q`, never
    the keyboard, so it can't wake a screen shell."""
    m = boot("qemutest")
    started = m.expect(SHELLS_STARTED, BOOT_TIMEOUT).group(0)
    assert "shells on serial and the screen" in started, f"no shell on the screen: {started}"
    m.expect(r"lumen> ", BOOT_TIMEOUT)
    settle_screen_shells(m, timeout=10)
    return m


def crash_after_heap_summary(boot, kind: str) -> tuple[dict[str, int], str]:
    """`crash <kind>`: the heap summary it prints before doing its damage
    (the shell's own allocations for the command included), and the
    report."""
    # Once every screen shell is blocked for a key, none can allocate
    # between the summary and the report.
    m = boot_settled(boot)
    m.send_line(f"crash {kind}")
    before = heap_numbers(m.expect(r"heap: .*\n", 30).group(0))
    m.expect(re.escape(END), 30)
    assert m.wait_exit(10) == EXIT_CRASH
    out = m.output
    return before, out[out.index(BEGIN) : out.index(END) + len(END)]


def test_heap_command_reports_usage(boot):
    m = boot_settled(boot)
    heap = shell_heap(m)
    # What boot keeps (`acpi::Info`, for one), the four virtual terminals
    # (each grid's cells, scrollback, tab stops and dirty marks), the VFS
    # boot mounts (`/`, `/tmp`, `/dev` + 7 char nodes + the pts/shm mountpoints,
    # `/proc`, `/dev/pts`, `/dev/shm`, and the mount/inode tables), pid 1 (its process,
    # its placeholder address space and the process table's nodes, #372),
    # and the shells (their editors and histories, the screen shells' threads and the keyboard's
    # wait queue they block in) is in use (91 allocations when the VFS mounts
    # arrived, 95 before pid 1, 101 with it, 102 on main before B6, and
    # 116 allocations with B6's per-CPU run-queue reservations). B6 keeps
    # ready and sleeper buffers for all 8 CPU slots: CPU 0 already had both,
    # so the other 7 slots add 14 allocations, even in this single-CPU boot.
    # C9 (#388), measured over three settled boots each: main 5d17fc0a has
    # 118 live blocks, C9 6de0195d has 129. The 11 extra blocks are two
    # devfs nodes (ptmx, pts), the devpts filesystem and root inode, its
    # mount-path string, and six dentry-cache allocations from resolving
    # /dev/pts (two names, each kept in the map and eviction queue, plus
    # those containers' initial buffers). C10 adds 15 persistent allocations:
    # five consoles, each with its Tty Arc, input ring and PollHead Arc.
    # /dev/shm (#433) adds eight: its devfs mountpoint, four tmpfs Arcs
    # (filesystem, shared state, quota, root inode), mount-path string,
    # and two dentry-cache name allocations. Measured over two settled boots
    # of 7c0e054a: 152 live blocks (144 before /dev/shm).
    # B5 (#600), measured over three settled boots each: main 9687f484
    # has 156 live blocks, B5 9b726b3b has 158. The two extra blocks are
    # kreclaimd's Thread Arc and its wait queue's buffer. Its stack uses
    # physical frames, not heap blocks; the shared tmpfs quota and memory
    # counters are statics and add no allocations. Keep the same five-block
    # margin above 158. #600's inline page-cache cursors and #601's inline
    # inode watch counters grow existing blocks, not the live-block count;
    # neither requires raising this budget. Wave A (#628, #632), measured
    # locally: main 186e3b1f has 158 live blocks, this branch 174. The 16
    # extra blocks are procfs's per-mount state: the design's strong fixed
    # singletons (the files and directories under /proc that aren't per pid,
    # previously made anew on each lookup) and the shared state that holds
    # them and the per-pid inode cache. Keep the five-block margin above 174.
    # M11 S1 (#653), measured over two settled boots on db23dade: 180 live
    # blocks (174 before), matching the count from the code. The extra blocks
    # are six MountPolicy Arcs, one each for /, /tmp, /dev, /proc, /dev/pts and
    # /dev/shm. The shared initial Creds Arc
    # replaces pid 1's former empty groups Arc; empty groups now use a static
    # slice and the initial user namespace is inline. Keep the five-block
    # margin above 180.
    # Round 2 adds two persistent allocations, UID_TASKS' initial Vec buffer
    # and uid 0's Arc<AtomicU64>: measured over two settled boots, 182 live
    # blocks, matching the count from Process::new. Keep the five-block margin
    # above 182.
    # M11 S2 (#656), measured over two settled boots on the uncommitted
    # feat/656-mount-namespaces tree based on 7da2ef86: 183 live blocks
    # (182 before). The extra block is the initial MntNamespace Arc. Six
    # Mount Arcs replace six mount-path strings; the six MountPolicy Arcs
    # and two BTreeMap nodes are unchanged. Root/cwd Paths clone existing
    # Arcs and add no blocks. Reusing resolved boot mountpoints avoids four
    # redundant /tmp and /proc dentry-name blocks (map and eviction queue);
    # the registry's first Weak is inline, avoiding its one-entry buffer.
    # These remove five blocks from S2's initial 188. Keep the five-block
    # margin above 183.
    # The rest of the mapped heap is free.
    # (`discovery_keeps_nothing_it_does_not_return` checks that ACPI
    # discovery frees what it doesn't keep.)
    assert heap["base"] == HEAP_BASE, heap
    assert 0 < heap["live"] <= 188, (
        f"{heap}: nothing kept at boot (did acpi::init fail?), or a leak"
    )
    assert 0 < heap["largest"] <= heap["free"] < heap["mapped"], heap
    # Running it again leaves the heap as it was (the line's allocations are
    # freed; a repeated line isn't kept in the history).
    assert shell_heap(m) == heap


def test_out_of_memory_report_shows_the_heap(crash_report):
    # the shell asks for 2 TiB (more than the heap window) and treats the null as
    # an infallible allocation would: alloc's error handler panics.
    report = crash_report("oom")
    assert f"panic: memory allocation of {1 << 41} bytes failed" in report, report
    heap = heap_line(report)
    assert (heap["fail_size"], heap["fail_align"], heap["error"]) == (
        str(1 << 41),
        "1",
        "heap window full",
    ), heap
    # After the trace events (the serial-only part of the report).
    assert report.index("heap: ") > report.index("recent trace events"), report


def test_double_free_is_refused(boot):
    before, report = crash_after_heap_summary(boot, "dfree")
    bad_free = (
        r"^panic: heap: bad free of 0xffffc[0-9a-f]{11} \(64 bytes, align 16\): "
        r"block overlaps free memory \(double free or wrong layout\)$"
    )
    assert re.search(bad_free, report, re.MULTILINE), report
    assert any("shell::crash::crash_double_free" in f for f in backtrace(report)), report
    # The block was freed after its lower neighbour, so the second free is
    # caught by its overlap with the merged free block below. It changed
    # nothing: compared with the summary printed first, exactly the 128-byte
    # block it keeps is in use, and the free list is intact (the summary only matches
    # when the walk finds its bytes add up). Where the block landed, and so
    # the free blocks' count and largest size, depends on boot's layout.
    heap = heap_numbers(report)
    change = {k: heap[k] - before[k] for k in ("mapped", "base", "used", "live", "free")}
    assert change == {"mapped": 0, "base": 0, "used": 128, "live": 1, "free": -128}, (before, heap)


def test_corrupt_free_list_is_a_crash_not_a_hang(boot):
    # the shell links a freed block's free-list node back to itself and then
    # allocates past it. The walk must panic (with the heap's lock held),
    # and the report must still show the heap, naming the corruption.
    before, report = crash_after_heap_summary(boot, "heapcorrupt")
    corrupt = re.search(
        r"^panic: heap free list corrupt at offset (0x[0-9a-f]+) "
        r"\(size (0x[0-9a-f]+), next (0x[0-9a-f]+)\)$",
        report,
        re.MULTILINE,
    )
    assert corrupt and corrupt[1] == corrupt[3], report  # the node links to itself
    offset, size = int(corrupt[1], 16), int(corrupt[2], 16)
    assert offset % 16 == 0 and offset < before["mapped"], (before, report)
    # The freed 64-byte block, merged with whatever free space it landed
    # next to (first fit depends on boot's layout).
    assert size >= 0x40 and size % 16 == 0, report
    # One more 64-byte block in use than the summary printed first.
    locked = (
        r"^heap \(lock held; may be mid-update\): \d+ bytes mapped at 0xffffc00000000000, "
        rf"{before['used'] + 64} used in {before['live'] + 1} allocations"
    )
    assert re.search(locked, report, re.MULTILINE), (before, report)
    assert f"(free list broken: block at {corrupt[1]} is out of order or overlaps)" in report, (
        report
    )


def test_stack_overflow_hits_guard(crash_report):
    # Unbounded recursion on the main kernel stack runs into its guard page.
    # The #PF can't be delivered on the full stack, so it arrives as a #DF on
    # the double-fault IST stack, with cr2 still in the guard page: the report
    # says so, and QEMU exits with the crash code (no reset, no triple fault).
    report = crash_report("stack")
    recursing = assert_main_stack_overflow(report, "shell::crash::recurse+")
    frames = backtrace(report)
    assert len(frames) == 32 and all("shell::crash::recurse+" in f for f in recursing), report
    assert "(stopped after 32 frames)" in report, report


def test_big_frames_hit_the_guard_page_too(crash_report):
    # Sparse 16 KiB frames (only the lowest word written): stack probes touch
    # every page in turn, so the overflow still faults in the guard page
    # instead of jumping over it into the stack mapped below (the #MC IST
    # stack).
    report = crash_report("bigframe")
    recursing = assert_main_stack_overflow(report, "shell::crash::recurse_big")
    # Only about 8 such frames fit in 128 KiB, so the walk goes past them,
    # back across the stack switch, to the entry point.
    assert any("shell::crash::crash_big_frame_overflow" in f for f in recursing), report
    assert recursing[-1].startswith("_start"), report


def test_touching_a_guard_page_is_named(crash_report):
    # A write into the main stack's guard page from a healthy stack is a
    # plain #PF (it can be delivered), and the report names the guard page
    # as a stray access, not an overflow (rsp is nowhere near it).
    report = crash_report("guard")
    assert "exception: #PF page fault (vector 14, error code 0x2)" in report, report
    assert "kernel stack overflow" not in report, report
    cr2 = re.search(r"faulting address \(cr2\): (0x[0-9a-f]{16})", report)
    line = re.search(
        r"^guard page hit: cr2 (?P<cr2>0x[0-9a-f]{16}) is in the guard page below the kernel main stack "
        r"\[(?P<bottom>0x[0-9a-f]+), (?P<top>0x[0-9a-f]+)\), above the #MC IST stack; "
        r"rsp (?P<rsp>0x[0-9a-f]{16}) is not near it: a stray access, not an overflow$",
        report,
        re.MULTILINE,
    )
    assert cr2 and line and line["cr2"] == cr2.group(1), report
    bottom, top = int(line["bottom"], 16), int(line["top"], 16)
    assert bottom - 4096 + 8 == int(cr2.group(1), 16), report
    # the shell runs well inside the main stack, nowhere near its guard page.
    assert bottom + 4096 <= int(line["rsp"], 16) < top, report
    assert page_walk(report).end == "not present at L1", report
