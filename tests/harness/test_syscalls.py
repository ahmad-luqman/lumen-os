"""The M8 syscall census (lumen_harness.syscalls, #337): strace traces into
the census, the census file, and the report against the kernel's dispatch."""

import re
import tomllib
from pathlib import Path

import pytest
from lumen_harness import syscalls
from lumen_harness.syscalls import (
    X86_64,
    Call,
    CensusError,
    census,
    classify,
    key_values,
    parse_trace,
    render_toml,
    render_value,
    report,
    split_args,
)

ROOT = Path(__file__).resolve().parents[2]
CENSUS = ROOT / "tests/linux/m8-census.toml"
WORKLOADS_SH = ROOT / "tools/census/workloads.sh"
CENSUS_SH = ROOT / "tools/syscall-census.sh"

# Lines in strace's shapes (from the arm64 trial run, renumbered): two pids
# interleaving unfinished and resumed calls, plus the `+++`/`---` lines that
# `-qq -e signal=none` suppresses, to check the parser skips them. The futex
# at the end never returns.
TRACE = """\
12    execve("/bin/sh", [...], 0xfffff69dc000 /* 6 vars */) = 0
12    rt_sigaction(17, {sa_handler=0xaaaab49d7590, sa_mask=~[32 33 34], sa_flags=0x4000000, \
sa_restorer=0xffffaf227a74}, NULL, 8) = 0
12    clone(child_stack=NULL, flags=0x4100|17 <unfinished ...>
13    set_tid_address(0xffffaf298e80 <unfinished ...>
12    <... clone resumed>)              = 13
13    <... set_tid_address resumed>)    = 13
13    newfstatat(-100, "/usr/local/bin/cat",  <unfinished ...>
12    wait4(-1,  <unfinished ...>
13    <... newfstatat resumed>0xfffffded4390, 0) = -1 ENOENT (No such file or directory)
13    ioctl(1, 0x5413, 0xffffd15dbbe8)  = -1 ENOTTY (Not a tty)
13    exit_group(1)                     = ?
13    +++ exited with 1 +++
12    --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=13} ---
12    <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 1}], 0, NULL) = 13
12    futex(0x7f00, 0x80, 2, NULL <unfinished ...>
"""


def test_split_args_keeps_brackets_braces_quotes_and_comments_whole():
    text = '{a=1, b=[2, 3]}, "x, \\"y", 0x5 /* a, b */, NULL'
    assert split_args(text) == ["{a=1, b=[2, 3]}", '"x, \\"y"', "0x5 /* a, b */", "NULL"]
    assert split_args("") == []
    assert split_args("7") == ["7"]


def test_parse_trace_joins_resumed_calls_per_pid_and_skips_the_rest():
    calls = parse_trace(TRACE.splitlines())
    assert [c.name for c in calls] == [
        "execve",
        "rt_sigaction",
        "clone",
        "set_tid_address",
        "newfstatat",
        "ioctl",
        "exit_group",
        "wait4",
        "futex",
    ]
    newfstatat = calls[4]
    assert newfstatat.args == ["-100", '"/usr/local/bin/cat"', "0xfffffded4390", "0"]
    assert (newfstatat.ret, newfstatat.errno) == ("-1", "ENOENT")
    assert calls[6].ret == "?" and calls[6].errno is None
    assert calls[7].args[0] == "-1" and calls[7].ret == "13"


def test_a_call_unfinished_when_the_trace_ends_is_kept_with_no_return():
    calls = parse_trace([*TRACE.splitlines(), "14    wait4(-1,  <unfinished ...>"])
    assert [(c.name, c.args, c.ret, c.errno) for c in calls[-2:]] == [
        ("futex", ["0x7f00", "0x80", "2", "NULL"], "?", None),
        ("wait4", ["-1"], "?", None),
    ]
    assert key_values(calls[-2]) == {"op": "0x80"}


def test_a_resumption_cut_off_by_the_threads_end_is_kept_with_no_return():
    lines = [
        "146   rt_sigtimedwait([32],  <unfinished ...>",
        "146   <... rt_sigtimedwait resumed> <unfinished ...>) = ?",
    ]
    [call] = parse_trace(lines)
    assert (call.name, call.args, call.ret, call.errno) == ("rt_sigtimedwait", ["[32]"], "?", None)


@pytest.mark.parametrize(
    ("lines", "match"),
    [
        (
            ["7    <... mmap resumed>0x3, 0x22, -1, 0) = 0x1000"],
            "mmap resumed with nothing pending",
        ),
        (
            ["7    wait4(-1,  <unfinished ...>", "7    read(3,  <unfinished ...>"],
            "a new call while wait4 was pending",
        ),
        (
            ["7    wait4(-1,  <unfinished ...>", "7    getpid() = 7"],
            "a new call while wait4 was pending",
        ),
        (
            ["5    read(3,  <unfinished ...>", "5    <... write resumed>) = 1"],
            "write resumed while read was pending",
        ),
    ],
)
def test_calls_out_of_order_on_one_pid_are_refused(lines, match):
    with pytest.raises(CensusError, match=match):
        parse_trace(lines)


def test_a_return_value_in_a_string_argument_is_not_the_calls():
    [call] = parse_trace(['7    open("a) = b", 0) = -1 ENOENT (No such file or directory)'])
    assert (call.args, call.ret, call.errno) == (['"a) = b"', "0"], "-1", "ENOENT")


def test_a_success_strace_annotates_is_kept_and_has_no_errno():
    lines = [
        "7    fcntl(3, 0x3)                     = 0x8800 (flags O_RDONLY|O_NONBLOCK|O_LARGEFILE)",
        "7    pselect6(4, [3], NULL, NULL, {tv_sec=0, tv_nsec=0}, NULL) = 0 (Timeout)",
        "7    poll([{fd=0, events=0x1}], 1, -1) = 1 ([{fd=0, revents=0x1}])",
        "7    rt_sigsuspend([], 8)              = ? ERESTARTNOHAND (To be restarted if no handler)",
        "7    exit_group(0)                     = ?",
    ]
    calls = parse_trace(lines)
    assert [(c.name, c.ret, c.errno) for c in calls] == [
        ("fcntl", "0x8800", None),
        ("pselect6", "0", None),
        ("poll", "1", None),
        ("rt_sigsuspend", "?", "ERESTARTNOHAND"),
        ("exit_group", "?", None),
    ]
    assert key_values(calls[0]) == {"cmd": "0x3"}


def test_an_interrupted_call_keeps_its_restart_code_and_rt_sigreturn_has_no_errno():
    # The errno with an underscore is read whole. The handler's return restores
    # the interrupted nanosleep's -EINTR: nanosleep's result, not an error of
    # rt_sigreturn's.
    lines = [
        (
            "9    nanosleep({tv_sec=5, tv_nsec=0}, {tv_sec=3, tv_nsec=999979558}) "
            "= ? ERESTART_RESTARTBLOCK (Interrupted by signal)"
        ),
        "9    rt_sigreturn({mask=[]})           = -1 EINTR (Interrupted system call)",
    ]
    calls = parse_trace(lines)
    assert [(c.name, c.ret, c.errno) for c in calls] == [
        ("nanosleep", "?", "ERESTART_RESTARTBLOCK"),
        ("rt_sigreturn", "-1", None),
    ]
    seen = census({"signals": calls})
    assert seen["nanosleep"].errors == {"ERESTART_RESTARTBLOCK": 1}
    assert seen["rt_sigreturn"].errors == {}


@pytest.mark.parametrize(
    ("line", "match"),
    [
        ('open("/x", 0) = 3', "not an strace -f line"),
        ("7    write(1, ..., 4", "not a completed syscall"),
        ('7    write(1, "", 4) = ', "not a completed syscall"),
        ('7    open("/x", 0) = -1', "no errno after -1"),
        ('7    open("/x", 0) = -1 (No such file or directory)', "no errno after -1"),
        ("7    exit_group(0) = ? <unavailable>", "not an errno after \\?"),
    ],
)
def test_a_line_the_parser_cant_read_is_refused(line, match):
    with pytest.raises(CensusError, match=match):
        parse_trace([line])


# One line per syscall in KEY_ARGS, in `strace -X raw`'s shapes: from the
# x86-64 traces for the 18 the census has, the rest written the same way.
KEY_ARG_LINES = [
    (
        (
            "clone(child_stack=0x78b82aec5af8, flags=0x7d0f00, parent_tid=[158], "
            "tls=0x78b82aec5b38, child_tidptr=0x78b82af6af90) = 158"
        ),
        {"flags": "0x7d0f00"},
    ),
    ("ioctl(0, 0x540b, 0)               = 0", {"request": "0x540b"}),
    (
        (
            "rt_sigaction(17, {sa_handler=0x5784e90091f8, sa_mask=~[32 33 34], sa_flags=0x4000000, "
            "sa_restorer=0x7ebf4256b57e}, NULL, 8) = 0"
        ),
        {"signal": "17", "sa_flags": "0x4000000"},
    ),
    (
        "prlimit64(0, 0x3, {rlim_cur=67108864, rlim_max=18446744073709551615}, NULL) = 0",
        {"resource": "3", "new_limit": "set"},
    ),
    ("futex(0x7ffda3c64ff4, 0x81, 1)    = 1", {"op": "0x81"}),
    (
        "mmap(0x578506282000, 4096, 0, 0x32, -1, 0) = 0x578506282000",
        {"prot": "0x0", "flags": "0x32"},
    ),
    ('open("ash.sh", 0x88000)           = 3', {"flags": "0x88000"}),
    ("lseek(3, 376, 0)                  = 376", {"whence": "0"}),
    ("mprotect(0x7ebf425ae000, 4096, 0x1) = 0", {"prot": "0x1"}),
    ("rt_sigprocmask(0x1, [33 34], NULL, 8) = 0", {"how": "0x1"}),
    (
        "prlimit64(0, 0x3, NULL, {rlim_cur=8388608, rlim_max=18446744073709551615}) = 0",
        {"resource": "3", "new_limit": "NULL"},
    ),
    ("arch_prctl(0x1002, 0x7ebf425b1b28) = 0", {"code": "4098"}),
    ("kill(19, 2)                       = 0", {"signal": "2"}),
    ("tkill(171, 10)                    = 0", {"signal": "10"}),
    (
        'faccessat2(-100, "/usr/local/sbin/gcc", 0x1, 0x200) = -1 ENOENT (No such file)',
        {"flags": "0x200"},
    ),
    ("pipe2([...], 0x80000)             = 0", {"flags": "0x80000"}),
    ("fcntl(3, 0x2, 0x1)                = 0", {"cmd": "0x2"}),
    ("wait4(-1, 0x7ffe34ace10c, 0x1, NULL) = -1 ECHILD (No child process)", {"options": "0x1"}),
    ("membarrier(0x10, 0)               = 0", {"cmd": "0x10"}),
    # Written, not traced:
    (
        "clone3({flags=0x3d0f00, exit_signal=0, stack=0x7f, stack_size=0x1000}, 88) = 5",
        {"flags": "0x3d0f00"},
    ),
    ("clock_getres(1, 0x7ffe0000)       = 0", {"clock": "1"}),
    ("clock_gettime(7, 0x7ffe0000)      = 0", {"clock": "7"}),
    ("clock_nanosleep(1, 0x1, {tv_sec=1, tv_nsec=0}, NULL) = 0", {"clock": "1", "flags": "0x1"}),
    ("dup3(3, 4, 0x80000)               = 4", {"flags": "0x80000"}),
    ("flock(3, 0x6)                     = 0", {"operation": "0x6"}),
    ('getrandom(""..., 16, 0x1)         = 16', {"flags": "0x1"}),
    ("madvise(0x7f0000, 4096, 0x4)      = 0", {"advice": "0x4"}),
    ("mremap(0x7f0000, 4096, 8192, 0x1) = 0x7f1000", {"flags": "0x1"}),
    ("msync(0x7f0000, 4096, 0x4)        = 0", {"flags": "0x4"}),
    ('newfstatat(-100, "/x", 0x7ffe0000, 0x100) = 0', {"flags": "0x100"}),
    ('openat(-100, "/x", 0x80000)       = 3', {"flags": "0x80000"}),
    ("personality(0xffffffff)           = 0", {"persona": "0xffffffff"}),
    ("prctl(0xf, 0x7ffe0000)            = 0", {"option": "0xf"}),
    ('renameat2(-100, "/a", -100, "/b", 0x1) = 0', {"flags": "0x1"}),
    ("rt_sigqueueinfo(5, 10, {si_signo=10, si_code=-1}) = 0", {"signal": "10"}),
    ("socket(0x1, 0x80001, 0)           = 3", {"domain": "1", "type": "0x80001", "protocol": "0"}),
    (
        "socketpair(0x1, 0x80801, 0, [3, 4]) = 0",
        {"domain": "1", "type": "0x80801", "protocol": "0"},
    ),
    ("accept4(3, NULL, NULL, 0x80800)   = 4", {"flags": "0x80800"}),
    ("epoll_create1(0x80000)            = 3", {"flags": "0x80000"}),
    (
        "epoll_ctl(3, 0x1, 4, {events=0x80000001, data={u32=4, u64=4}}) = 0",
        {"op": "0x1", "events": "0x80000001"},
    ),
    ("eventfd2(0, 0x80800)              = 3", {"flags": "0x80800"}),
    ("getsockopt(3, 0x1, 0x4, [0], [4]) = 0", {"option": "1:4"}),
    ("inotify_init1(0x80800)            = 3", {"flags": "0x80800"}),
    ('memfd_create("x", 0x1)            = 3', {"flags": "0x1"}),
    ('recvfrom(3, ""..., 64, 0x40, NULL, NULL) = 4', {"flags": "0x40"}),
    ("recvmmsg(3, [...], 2, 0x40, NULL) = 1", {"flags": "0x40"}),
    ("recvmsg(3, {msg_name=NULL}, 0x40000000) = 1", {"flags": "0x40000000"}),
    ("sendmmsg(3, [...], 2, 0x4000)     = 2", {"flags": "0x4000"}),
    ("sendmsg(3, {msg_name=NULL}, 0x4000) = 1", {"flags": "0x4000"}),
    ('sendto(3, ""..., 5, 0x4000, NULL, 0) = 5', {"flags": "0x4000"}),
    ("setsockopt(3, 0x1, 0x2, [1], 4)   = 0", {"option": "1:2"}),
    ("shutdown(3, 0x1)                  = 0", {"how": "0x1"}),
    ("signalfd4(-1, [17], 8, 0x80800)   = 3", {"flags": "0x80800"}),
    ("timer_create(0x1, NULL, [0])      = 0", {"clock": "1"}),
    ("timerfd_create(0x1, 0x80800)      = 3", {"clock": "1", "flags": "0x80800"}),
    (
        "timerfd_settime(3, 0x1, {it_interval={tv_sec=0, tv_nsec=0}, it_value={tv_sec=1, tv_nsec=0}}, NULL) = 0",
        {"flags": "0x1"},
    ),
    ('statx(-100, "/x", 0x100, 0xfff, 0x7ffe0000) = 0', {"flags": "0x100"}),
    ("tgkill(5, 6, 6)                   = 0", {"signal": "6"}),
    ('unlinkat(-100, "/x", 0x200)       = 0', {"flags": "0x200"}),
    ('utimensat(-100, "/x", NULL, 0x100) = 0', {"flags": "0x100"}),
    ("waitid(0x1, 5, {si_signo=17}, 0x4, NULL) = 0", {"idtype": "1", "options": "0x4"}),
]


@pytest.mark.parametrize(("line", "expected"), KEY_ARG_LINES)
def test_key_values_of_each_syscall_with_recorded_arguments(line, expected):
    [call] = parse_trace([f"7    {line}"])
    assert key_values(call) == expected


def test_every_key_args_syscall_has_a_line():
    assert {line.split("(", 1)[0] for line, _ in KEY_ARG_LINES} == set(syscalls.KEY_ARGS)


@pytest.mark.parametrize(
    ("call", "match"),
    [
        (Call("futex", ["0x7f00"], "0", None), "futex: no argument 1 for its op"),
        (Call("clone", ["child_stack=NULL", "0x11"], "5", None), "clone: no flags= in argument 1"),
        (Call("ioctl", ["1", "TCGETS", "0x7f00"], "0", None), "request='TCGETS': not a number"),
    ],
)
def test_a_recorded_argument_missing_or_not_a_number_is_refused(call, match):
    with pytest.raises(CensusError, match=match):
        key_values(call)
    with pytest.raises(CensusError, match="make: "):
        census({"make": [call]})


def test_key_args_and_decimal_labels_agree():
    specs = syscalls.KEY_ARGS | syscalls.M10_KEY_ARGS
    labels = {label for spec in specs.values() for label, _, _ in spec}
    assert syscalls.DECIMAL_LABELS <= labels
    for name, spec in specs.items():
        for label, pos, fld in spec:
            assert isinstance(pos, int) and pos >= 0, (name, label)
            assert fld is None or re.fullmatch(r"\w+", fld), (name, label)


def test_render_value_folds_or_and_picks_the_base_by_label():
    assert render_value("flags", "0x4100|17") == "0x4111"
    assert render_value("flags", "16") == "0x10"
    for label in ("signal", "clock", "resource", "domain", "idtype", "whence", "code"):
        assert render_value(label, "0x1") == "1", label
    assert render_value("flags", "-1") == "-1"
    assert render_value("new_limit", "NULL") == "NULL"
    assert render_value("new_limit", "{rlim_cur=8388608, rlim_max=8388608}") == "set"
    with pytest.raises(CensusError, match="not a number"):
        render_value("flags", "NULL")


def test_key_values_reads_positions_named_args_and_fields():
    calls = {c.name: c for c in parse_trace(TRACE.splitlines())}
    # Named argument, its OR'd exit signal folded in: CLONE_VM|CLONE_VFORK|SIGCHLD.
    assert key_values(calls["clone"]) == {"flags": "0x4111"}
    assert key_values(calls["ioctl"]) == {"request": "0x5413"}
    assert key_values(calls["wait4"]) == {"options": "0x0"}
    # Signals are decimal; sa_flags only from the new action (argument 1).
    act = Call(
        "rt_sigaction",
        ["2", "{sa_handler=0x1, sa_flags=0x14000000}", "{sa_handler=0, sa_flags=0x4000000}", "8"],
        "0",
        None,
    )
    assert key_values(act) == {"signal": "2", "sa_flags": "0x14000000"}
    old_only = Call("rt_sigaction", ["2", "NULL", "{sa_flags=0x4000000}", "8"], "0", None)
    assert key_values(old_only) == {"signal": "2"}
    # EPOLL_CTL_DEL: strace prints the ignored event as a bare address.
    dele = Call("epoll_ctl", ["3", "0x2", "7", "0x7ffdfac494ac"], "0", None)
    assert key_values(dele) == {"op": "0x2"}
    with pytest.raises(CensusError):
        key_values(Call("epoll_ctl", ["3", "0x1", "7", "{data=0x1}"], "0", None))
    # Only DEL's event is ignored: an ADD with an undecoded event is refused.
    with pytest.raises(CensusError):
        key_values(Call("epoll_ctl", ["3", "0x1", "7", "0x7ffdfac494ac"], "0", None))
    clone3 = Call("clone3", ["{flags=0x3d0f00, exit_signal=0, stack=0x7f}", "88"], "5", None)
    assert key_values(clone3) == {"flags": "0x3d0f00"}
    # A position past the arguments strace printed records nothing, in a call
    # that never returned (printed in part).
    assert key_values(Call("futex", ["0x7f00"], "?", None)) == {}
    assert key_values(Call("getpid", [], "1", None)) == {}


def test_census_counts_calls_workloads_arguments_and_errors():
    seen = census({"ash": parse_trace(TRACE.splitlines()), "make": parse_trace(TRACE.splitlines())})
    ioctl = seen["ioctl"]
    assert ioctl.calls == 2
    assert ioctl.workloads == {"ash", "make"}
    assert ioctl.args == {"request": {"0x5413"}}
    assert ioctl.errors == {"ENOTTY": 2}
    assert seen["futex"].calls == 2 and seen["futex"].errors == {}


def test_the_census_file_sorts_workloads_and_values_numerically():
    calls = [
        Call("ioctl", ["1", "0x10", "0"], "0", None),
        Call("ioctl", ["1", "0x9", "0"], "-1", "ENOTTY"),
    ]
    # Five workloads, so a set's order is almost never the sorted one.
    seen = census(
        {"vim": calls[:1], "make": calls, "git": calls[:1], "gcc": calls[:1], "ash": calls[:1]}
    )
    meta = {"alpine": "3.21.10", "image": "img", "kernel": "6.6", "packages": [], "workloads": []}
    entry = tomllib.loads(render_toml(meta, seen))["syscalls"]["ioctl"]
    assert entry["calls"] == 6
    assert entry["workloads"] == ["ash", "gcc", "git", "make", "vim"]
    assert entry["args"]["request"] == ["0x9", "0x10"]
    assert entry["errors"] == {"ENOTTY": 1}


def test_census_refuses_a_translated_trace():
    rosetta = ["15    syscall_0xf000205372f0(0xf000205372f0, 0x1) = 0x8000000a0000"]
    with pytest.raises(CensusError, match="not an x86-64 trace"):
        census({"ash": parse_trace(rosetta)})


def test_the_census_file_round_trips_through_tomllib_in_number_order():
    seen = census({"ash": parse_trace(TRACE.splitlines())})
    meta = {"alpine": "3.21.10", "image": "img", "kernel": "6.6", "packages": ["a-1"]}
    meta["workloads"] = ["ash"]
    data = tomllib.loads(render_toml(meta, seen))
    assert data["meta"] == meta
    assert list(data["syscalls"]) == sorted(data["syscalls"], key=X86_64.__getitem__)
    clone = data["syscalls"]["clone"]
    assert clone == {"nr": 56, "calls": 1, "workloads": ["ash"], "args": {"flags": ["0x4111"]}}
    assert data["syscalls"]["newfstatat"]["errors"] == {"ENOENT": 1}


IMAGE = "docker.io/library/alpine:3.21@sha256:" + "0" * 64


def _write_meta(directory: Path) -> None:
    (directory / "alpine-release").write_text("3.21.10\n")
    (directory / "kernel").write_text("6.6.87.2-microsoft-standard-WSL2\n")
    (directory / "image").write_text(IMAGE + "\n")
    (directory / "packages").write_text("musl-1.2.5-r9\nbusybox-1.37.0-r14\n")


def test_build_reads_every_trace_and_the_containers_facts(tmp_path):
    (tmp_path / "ash.strace").write_text(TRACE)
    (tmp_path / "vim-pty.strace").write_text("7    getpid()  = 7\n")
    _write_meta(tmp_path)
    data = tomllib.loads(syscalls.build(tmp_path, tmp_path))
    assert data["meta"] == {
        "alpine": "3.21.10",
        "image": IMAGE,
        "kernel": "6.6.87.2-microsoft-standard-WSL2",
        "packages": ["busybox-1.37.0-r14", "musl-1.2.5-r9"],
        "workloads": ["ash", "vim-pty"],
    }
    assert data["syscalls"]["getpid"]["workloads"] == ["vim-pty"]
    with pytest.raises(CensusError, match="no \\*.strace files"):
        syscalls.build(tmp_path / "missing", tmp_path)


@pytest.mark.parametrize("fact", ["alpine-release", "kernel", "image", "packages"])
def test_build_refuses_a_missing_or_empty_fact(tmp_path, fact):
    (tmp_path / "ash.strace").write_text(TRACE)
    _write_meta(tmp_path)
    (tmp_path / fact).write_text("\n")
    with pytest.raises(CensusError, match=f"{fact}: missing or empty"):
        syscalls.build(tmp_path, tmp_path)
    (tmp_path / fact).unlink()
    with pytest.raises(CensusError, match=f"{fact}: missing or empty"):
        syscalls.build(tmp_path, tmp_path)


def test_the_syscall_table_is_linux_x86_64s():
    known = {"read": 0, "write": 1, "poll": 7, "clone": 56, "fork": 57, "vfork": 58,
             "execve": 59, "wait4": 61, "futex": 202, "pselect6": 270, "pipe2": 293,
             "clone3": 435}  # fmt: skip
    assert {name: X86_64[name] for name in known} == known
    assert len(set(X86_64.values())) == len(X86_64)
    for planned in syscalls.PLANNED.values():
        assert planned <= X86_64.keys()
    assert set(syscalls.KEY_ARGS) <= X86_64.keys()
    assert set(syscalls.VDSO) <= X86_64.keys()
    assert syscalls.ENOSYS_BY_DECISION <= X86_64.keys()


DISPATCH_RS = """
    match nr {
        Ok(general::__NR_read) => {
            // A mention in a comment, such as general::__NR_clone, is not dispatched.
        }
        Ok(general::__NR_poll) => {}
        Ok(general::__NR_exit | general::__NR_exit_group) => {}
        // The shape rustfmt wraps a long arm into, and a guarded arm:
        Ok(
            general::__NR_getuid
            | general::__NR_getgid
            | general::__NR_geteuid,
        ) => 1,
        Ok(general::__NR_wait4) if nr > 0 => {}
        _ => {}
    }
"""


def test_dispatched_reads_the_arms_only():
    assert syscalls.dispatched(DISPATCH_RS) == {
        "read", "poll", "exit", "exit_group", "getuid", "getgid", "geteuid", "wait4"
    }  # fmt: skip
    with pytest.raises(CensusError, match="no `Ok"):
        syscalls.dispatched("fn dispatch() {}")
    stray = DISPATCH_RS.replace("_ => {}", "Some(general::__NR_kill) => {}\n        _ => {}")
    with pytest.raises(CensusError, match="outside an arm the report can read: kill"):
        syscalls.dispatched(stray)


def test_the_planned_milestones_are_disjoint():
    milestones = [*syscalls.PLANNED.values(), syscalls.ENOSYS_BY_DECISION]
    for i, a in enumerate(milestones):
        for b in milestones[i + 1 :]:
            assert not a & b, a & b


def test_report_classifies_against_the_dispatch_table():
    implemented = syscalls.dispatched(DISPATCH_RS)
    assert classify("read", implemented) == "implemented"
    # Implemented wins over planned: poll is in M8's plan and dispatched.
    assert "poll" in syscalls.PLANNED["M8"] and classify("poll", implemented) == "implemented"
    assert classify("clone", implemented) == "M8"
    assert classify("socket", implemented) == "M9"
    assert classify("mremap", implemented) == "M10"
    assert classify("membarrier", implemented) == "post-M10"
    assert classify("ptrace", implemented) == "unplanned"
    data = {
        "meta": {"workloads": ["ash", "make"], "alpine": "3.21.10", "kernel": "6.6"},
        "syscalls": {
            "read": {"nr": 0, "calls": 3, "workloads": ["ash", "make"], "errors": {"EINTR": 2}},
            "clone": {"nr": 56, "calls": 1, "workloads": ["make"]},
            "fork": {"nr": 57, "calls": 1, "workloads": ["ash"]},
            "socket": {"nr": 41, "calls": 1, "workloads": ["make"]},
            "mremap": {"nr": 25, "calls": 1, "workloads": ["make"]},
            "membarrier": {"nr": 324, "calls": 1, "workloads": ["ash"], "args": {"cmd": ["0x0"]}},
            "ptrace": {"nr": 101, "calls": 1, "workloads": ["make"]},
        },
    }
    text = report(data, implemented, verbose=True)
    assert "Census of ash, make on Alpine 3.21.10 (kernel 6.6): 7 syscalls." in text
    headers = [
        "unplanned (1):",
        "M8 (2):",
        "M9 (1):",
        "M10 (1):",
        "post-M10 (1):",
        "implemented (1):",
    ]
    at = [text.index(h) for h in headers]
    assert at == sorted(at)
    rows = [line for line in text.splitlines() if re.match(r"  +\d+ \w", line)]
    assert len(rows) == len(data["syscalls"])
    assert "    0 read                       3  ash, make" in rows
    assert "        cmd: 0x0" in text
    assert "        errors: EINTR=2" in text
    assert "clock_gettime, gettimeofday, time, getcpu" in text
    quiet = report(data, implemented)
    assert "        cmd:" not in quiet and "        errors:" not in quiet


def test_main_reports_the_checked_in_census_by_default(capsys):
    assert syscalls.main(["report", "--verbose"]) == 0
    out = capsys.readouterr().out
    count = len(tomllib.loads(CENSUS.read_text())["syscalls"])
    assert f": {count} syscalls." in out
    assert len([line for line in out.splitlines() if re.match(r"  +\d+ \w", line)]) == count
    assert "implemented (" in out and "        errors: " in out


def test_main_reports_the_census_it_is_given(tmp_path, capsys):
    census_file = tmp_path / "census.toml"
    census_file.write_text(
        '[meta]\nalpine = "3.21.10"\nkernel = "6.6"\nworkloads = ["ash"]\n\n'
        '[syscalls.getpid]\nnr = 39\ncalls = 2\nworkloads = ["ash"]\n'
    )
    assert syscalls.main(["report", "--census", str(census_file)]) == 0
    out = capsys.readouterr().out
    assert "Census of ash on Alpine 3.21.10 (kernel 6.6): 1 syscalls." in out
    assert "   39 getpid                     2  ash" in out


def test_main_builds_the_census_file(tmp_path):
    (tmp_path / "ash.strace").write_text(TRACE)
    _write_meta(tmp_path)
    out = tmp_path / "out.toml"
    assert (
        syscalls.main(["build", "--traces", str(tmp_path), "--meta", str(tmp_path), "-o", str(out)])
        == 0
    )
    assert out.read_text() == syscalls.build(tmp_path, tmp_path)


def test_main_fails_with_a_message_on_a_census_error(tmp_path, capsys):
    out = tmp_path / "out.toml"
    assert (
        syscalls.main(["build", "--traces", str(tmp_path), "--meta", str(tmp_path), "-o", str(out)])
        == 1
    )
    assert "no *.strace files" in capsys.readouterr().err
    assert not out.exists()
    rs = tmp_path / "mod.rs"
    rs.write_text("fn dispatch() {}\n")
    assert syscalls.main(["report", "--dispatch", str(rs)]) == 1
    assert "no `Ok(general::__NR_<name>) =>` arms" in capsys.readouterr().err


def _script_workloads() -> set[str]:
    script = WORKLOADS_SH.read_text()
    names = set(re.findall(r"^trace (\S+) ", script, re.MULTILINE))
    names |= set(re.findall(r'"\$OUT/([\w-]+)\.strace"', script))
    return names


def test_the_checked_in_census_matches_the_table_and_the_script():
    data = tomllib.loads(CENSUS.read_text())
    meta = data["meta"]
    assert meta["alpine"].startswith("3.21.")
    pin = re.search(r"^IMAGE=(\S+)$", CENSUS_SH.read_text(), re.MULTILINE)
    assert pin and meta["image"] == pin.group(1)
    assert meta["kernel"] and meta["packages"]
    assert set(meta["workloads"]) == _script_workloads()
    names = list(data["syscalls"])
    assert names == sorted(names, key=X86_64.__getitem__)
    for name, entry in data["syscalls"].items():
        assert entry["nr"] == X86_64[name], name
        assert entry["calls"] > 0, name
        assert set(entry["workloads"]) <= set(meta["workloads"]), name


LINUX_MOD_RS = ROOT / "kernel/src/linux/mod.rs"
DISPATCH_FILE = ROOT / "kernel/src/linux/syscall/mod.rs"

TABLES_RS = """
pub const M6_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_read, "read"),
    // a comment: (general::__NR_write, "write"),
    (general::__NR_exit, "exit"),
];
pub const M8_SYSCALLS: &[(u32, &str)] = &[(general::__NR_fork, "fork"), (general::__NR_pipe, "pipe")];
"""


def test_kernel_tables_reads_each_milestones_rows():
    assert syscalls.kernel_tables(TABLES_RS) == {"M6": ["read", "exit"], "M8": ["fork", "pipe"]}
    with pytest.raises(CensusError, match="no `pub const"):
        syscalls.kernel_tables("fn main() {}")
    with pytest.raises(CensusError, match="a shape this can't read: M9_SYSCALLS"):
        syscalls.kernel_tables(TABLES_RS + "pub const M9_SYSCALLS: &[(u32, &'static str)] = &[];")
    with pytest.raises(CensusError, match="__NR_fork named 'vfork'"):
        syscalls.kernel_tables(TABLES_RS.replace('"fork"', '"vfork"'))
    with pytest.raises(CensusError, match="not a row: 'general::__NR_pipe'"):
        syscalls.kernel_tables(
            TABLES_RS.replace('(general::__NR_pipe, "pipe")', "general::__NR_pipe")
        )
    bogus = TABLES_RS.replace('__NR_fork, "fork"', '__NR_frok, "frok"')
    with pytest.raises(CensusError, match="'frok' isn't an x86-64 syscall"):
        syscalls.kernel_tables(bogus)


def test_m8_table_covers_the_census():
    """ARCHITECTURE section 8: every syscall the M8 census (#337) saw is in
    M6_SYSCALLS–M10_SYSCALLS or -ENOSYS by a recorded decision
    (ENOSYS_BY_DECISION); M8's table is the plan's (PLANNED["M8"]),
    each of its numbers dispatched, and no decided -ENOSYS one dispatched or
    in a table."""
    tables = syscalls.kernel_tables(LINUX_MOD_RS.read_text())
    assert set(tables) == {"M6", "M7", "M8", "M9", "M10", "M11", "post-M10"}
    rows = [name for names in tables.values() for name in names]
    assert len(rows) == len(set(rows)), "a syscall in two tables, or twice in one"
    assert (len(tables["M6"]), len(tables["M7"]), len(tables["M8"])) == (30, 47, 57)

    census_names = tomllib.loads(CENSUS.read_text())["syscalls"].keys()
    assert syscalls.uncovered(census_names, tables) == []
    # The check could have failed: a census syscall in no table and no
    # decision is reported, and so is one a table lost.
    assert syscalls.uncovered([*census_names, "ptrace"], tables) == ["ptrace"]
    without_pipe = {**tables, "M8": [n for n in tables["M8"] if n != "pipe"]}
    assert syscalls.uncovered(census_names, without_pipe) == ["pipe"]

    assert set(tables["M8"]) == syscalls.PLANNED["M8"] == syscalls.M8_ARGS.keys()
    assert not syscalls.ENOSYS_BY_DECISION & set(rows)
    implemented = syscalls.dispatched(DISPATCH_FILE.read_text())
    assert set(tables["M8"]) <= implemented
    assert not syscalls.ENOSYS_BY_DECISION & implemented
    # Wave A implements membarrier; sendfile, recvmmsg and sendmmsg moved
    # to M9_SYSCALLS.
    assert "membarrier" in census_names & set(tables["post-M10"])
    assert {"sendfile", "recvmmsg", "sendmmsg"} <= set(tables["M9"])
    assert syscalls.ENOSYS_BY_DECISION == M10_ENOSYS | {
        "clone3",
        "execveat",
        "futex_waitv",
        "signalfd",
        "signalfd4",
    }
    assert len(syscalls.ENOSYS_BY_DECISION) == 16


ARMS_RS = """
    match nr {
        Ok(general::__NR_read) => {
            frame.rax = fd::sys_read(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx));
            SyscallReturn::Sysret
        }
        Ok(general::__NR_exit | general::__NR_exit_group) => task::sys_exit(frame),
        Ok(general::__NR_getuid | general::__NR_getgid) => {
            frame.rax = 0;
            SyscallReturn::Sysret
        }
        Ok(general::__NR_execve) => task::sys_execve(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), frame),
        Ok(general::__NR_clone) => {
            // The frame's registers: frame.r9 in a comment isn't read.
            frame.rax = task::sys_clone(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10), reg(frame.r8), frame);
            SyscallReturn::Sysret
        }
        Ok(general::__NR_socketpair) => {
            frame.rax = socket::sys_socketpair(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), reg(frame.r10));
            SyscallReturn::Sysret
        }
        _ => {
            log_unknown_once(frame.r9);
        }
    }
"""


def test_dispatch_arms_reads_each_arms_handlers_and_registers():
    five = ("rdi", "rsi", "rdx", "r10", "r8")
    assert syscalls.dispatch_arms(ARMS_RS) == [
        syscalls.Arm(("read",), ("sys_read",), ("rdi", "rsi", "rdx")),
        syscalls.Arm(("exit", "exit_group"), ("sys_exit",), ()),
        syscalls.Arm(("getuid", "getgid"), (), ()),
        syscalls.Arm(("execve",), ("sys_execve",), ("rdi", "rsi", "rdx")),
        syscalls.Arm(("clone",), ("sys_clone",), five),
        syscalls.Arm(("socketpair",), ("sys_socketpair",), ("rdi", "rsi", "rdx", "r10")),
    ]
    assert syscalls.arm_problems(syscalls.dispatch_arms(ARMS_RS)) == []


EXECVE_ARM = "task::sys_execve(reg(frame.rdi), reg(frame.rsi), reg(frame.rdx), frame),"


@pytest.mark.parametrize(
    ("old", "new", "problems"),
    [
        ("fd::sys_read(", "fd::sys_write(", ["read: calls sys_write"]),
        ("reg(frame.rsi), reg(frame.rdx));", "reg(frame.rdx), reg(frame.rsi));", ["read: reads rdi, rdx, rsi"]),
        (", reg(frame.r8), frame)", ", frame)", ["clone: reads 4 registers, not 5"]),
        (", reg(frame.r8), frame)", ", reg(frame.r8), reg(frame.r9), frame)", ["clone: reads 6 registers, not 5"]),
        (", reg(frame.r10));", ");", ["socketpair: reads 3 registers, not 4"]),
        ("__NR_socketpair)", "__NR_socketpair | general::__NR_socket)", ["socketpair: shares its arm with socket"]),
        (EXECVE_ARM, "{ frame.rax = 0; SyscallReturn::Sysret }", ["execve: calls no handler", "execve: reads 0 registers, not 3"]),
        ("__NR_execve)", "__NR_execve | general::__NR_execveat)", ["execve: shares its arm with execveat"]),
        ("frame.rax = 0;", "frame.rax = proc::sys_uname(frame.rdi);", ["getuid: calls sys_uname"]),
    ],
)  # fmt: skip
def test_arm_problems_catch_a_wrong_handler_or_register(old, new, problems):
    assert old in ARMS_RS
    assert syscalls.arm_problems(syscalls.dispatch_arms(ARMS_RS.replace(old, new, 1))) == problems


def test_each_arm_calls_its_own_handler_with_its_registers_in_order():
    """ARCHITECTURE section 8: each dispatch arm passes the registers of its
    syscall's Linux signature, in order, to the handler named after it (but
    M6's two inline arms); an M8 or M9 syscall's arm is its own, and reads
    Linux's argument count."""
    assert syscalls.arm_problems(syscalls.dispatch_arms(DISPATCH_FILE.read_text())) == []


STUBS_RS = """
/// `pipe2(fds, flags)` (293): M8 stub, replaced by C7 (#386).
pub(super) fn sys_pipe2(_fds: UserPtr, _flags: OpenFlags) -> u64 {
    not_implemented(general::__NR_pipe2)
}

/// `execve(path, argv, envp)` (59): M8 stub, replaced by C2 (#381). It
/// returns through the frame.
pub(super) fn sys_execve(
    _path: UserPtr,
    frame: &mut SyscallFrame,
) -> SyscallReturn {
    frame.rax = not_implemented(general::__NR_execve);
    SyscallReturn::Sysret
}

/// `sendfile(out, in, offset, count)` (40): M9 stub, replaced by C7 (#484).
pub(super) fn sys_sendfile(_out: Fd, _in: Fd, _off: UserPtr, _count: usize) -> u64 {
    not_implemented(general::__NR_sendfile)
}

/// `getpid()` (39): not a stub.
pub(super) fn sys_getpid(frame: &mut SyscallFrame) -> SyscallReturn {
    frame.rax = 1;
    SyscallReturn::Sysret
}
"""
STUBS_DESIGN = {"pipe2": ("C7",), "execve": ("C2",), "sendfile": ("C7",), "getpid": ("B1",)}
STUBS_ISSUES = {"C7": 386, "C2": 381, "B1": 372}


def test_stubs_reads_each_stub_and_its_doc():
    found = syscalls.stubs([STUBS_RS])
    m8 = syscalls.stubs([STUBS_RS], milestone="M8")
    m9 = syscalls.stubs([STUBS_RS], milestone="M9")
    assert set(found) == {"pipe2", "execve", "sendfile"}
    assert set(m8) == {"pipe2", "execve"}
    assert set(m9) == {"sendfile"}
    assert found["pipe2"].body == "not_implemented(general::__NR_pipe2)"
    assert found["execve"].doc.endswith("replaced by C2 (#381). It returns through the frame.")
    assert syscalls.stub_problems(m8, STUBS_DESIGN, STUBS_ISSUES) == []
    assert syscalls.stub_problems(m9, STUBS_DESIGN, {"C7": 484}) == []
    # Any visibility is read; a handler of a shape it can't read is refused.
    assert set(
        syscalls.stubs([STUBS_RS.replace("pub(super) fn sys_pipe2", "pub(crate) fn sys_pipe2")])
    ) == {"pipe2", "execve", "sendfile"}
    one_line = (
        STUBS_RS + "\npub(super) fn sys_pause() -> u64 { not_implemented(general::__NR_pause) }\n"
    )
    with pytest.raises(CensusError, match="a handler of a shape this can't read: sys_pause"):
        syscalls.stubs([one_line])


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        ("not_implemented(general::__NR_pipe2)", "0", "pipe2: body '0'"),
        ("not_implemented(general::__NR_pipe2)", "not_implemented(general::__NR_pipe)", "pipe2: body"),
        ("not_implemented(general::__NR_pipe2)", "neg_errno(errno::ENOSYS)", "pipe2: body"),
        ("frame.rax = not_implemented(general::__NR_execve);", "frame.rax = 0;", "execve: body"),
        ("C7 (#386)", "C13 (#392)", "pipe2: its doc names C13 (#392), the design (('C7', '386'),)"),
        ("C7 (#386)", "C7 (#999)", "pipe2: its doc names C7 (#999)"),
        ("C7 (#386)", "C7 (#386) and C1 (#380)", "pipe2: its doc names C7 (#386), C1 (#380)"),
        (", replaced by C7 (#386).", ".", "pipe2: its doc names none"),
    ],
)  # fmt: skip
def test_stub_problems_catch_a_stub_doing_more_or_naming_other_issues(old, new, problem):
    assert old in STUBS_RS
    found = syscalls.stubs([STUBS_RS.replace(old, new, 1)], milestone="M8")
    problems = syscalls.stub_problems(found, STUBS_DESIGN, STUBS_ISSUES)
    assert len(problems) == 1 and problems[0].startswith(problem), problems


ARCHITECTURE_MD = ROOT / "docs/ARCHITECTURE.md"
# M8's issue labels and their GitHub issues (filed from ARCHITECTURE section 8's
# "M8's issues", epic #335).
# fmt: off
M8_ISSUES = {
    "B0": 371, "B1": 372, "B2": 373, "B3": 374, "B4": 375, "B5": 376, "B6": 377, "B7": 378,
    "B8": 379, "C1": 380, "C2": 381, "C3": 382, "C4": 383, "C5": 384, "C6": 385, "C7": 386,
    "C8": 387, "C9": 388, "C10": 389, "C11": 390, "C12": 391, "C13": 392, "D1": 393,
    "D2": 394, "D3": 395, "D4": 396,
}
# M9's issue labels and their GitHub issues (filed from ARCHITECTURE section 8's
# "M9's issues", epic #449).
M9_ISSUES = {
    "B0": 471, "B1": 472, "B2": 473, "B3": 474, "B4": 475, "B5": 476, "B6": 477,
    "C1": 478, "C2": 479, "C3": 480, "C4": 481, "C5": 482, "C6": 483, "C7": 484, "C8": 485,
}
# fmt: on


M10_ISSUES = {"B1": 596, "B2": 597, "B3": 598, "B4": 599, "C1": 601, "C2": 602}
M10_EXISTING = {
    "madvise": "mem",
    "fcntl": "lock",
    "prlimit64": "proc",
    "getitimer": "timer",
    "setitimer": "timer",
    "sendfile": "io",
    "copy_file_range": "io",
}
# The additions, excluding the two decisions that the paragraph carries forward.
M10_ENOSYS = syscalls.design_enosys(ARCHITECTURE_MD.read_text()) - {"membarrier", "clone3"}


def test_overlapping_argument_counts_agree():
    tables = [syscalls.M8_ARGS, syscalls.M9_ARGS, syscalls.M10_ARGS]
    for i, left in enumerate(tables):
        for right in tables[i + 1 :]:
            assert all(left[name] == right[name] for name in left.keys() & right.keys())


def test_design_enosys_expands_only_explicit_family_members():
    source = """**Stays `-ENOSYS` in M10, and why.** `clone3`,
`io_uring_*`, `pidfd_*`, `pkey_*`.
- `io_uring_setup`, `io_uring_enter`; `pidfd_open`, `pidfd_getfd`.
- `pkey_alloc`, `pkey_free`, `pkey_foo`, `PR_SET_VMA`, `wait4` (a fallback).
**VM** `io_uring_register`
"""
    assert syscalls.design_enosys(source) == {
        "clone3",
        "io_uring_setup",
        "io_uring_enter",
        "pidfd_open",
        "pidfd_getfd",
        "pkey_alloc",
        "pkey_free",
    }
    with pytest.raises(syscalls.CensusError, match="no M10 ENOSYS"):
        syscalls.design_enosys("")
    with pytest.raises(syscalls.CensusError, match="family foo_\\* has no explicit names"):
        syscalls.design_enosys(source.replace("`pkey_*`", "`foo_*`"))


def test_design_issues_reads_m10_names_numbers_and_owners():
    source = """**The M10 syscall table**
| `mlock` (149), `munlock` (150) | A4 | accounting | B1 |
| `fcntl` `F_ADD_SEALS` | A4 | seals | B2 |
**Structures**
"""
    assert syscalls.design_issues(source, milestone="M10") == {
        "mlock": ("B1",),
        "munlock": ("B1",),
        "fcntl": ("B2",),
    }
    with pytest.raises(syscalls.CensusError, match="row"):
        syscalls.design_issues(source.replace("(149)", "(150)"), milestone="M10")
    for cell in ["`mlock`", "`mlock` (149), `munlock`", "`fcntl` `F_ADD_SEALS`, `mlock`"]:
        with pytest.raises(syscalls.CensusError, match="no syscall numbers"):
            syscalls.design_issues(
                f"**The M10 syscall table**\n| {cell} | A4 | accounting | B1 |\n**Structures**",
                milestone="M10",
            )


def test_design_issues_reads_the_m8_tables_last_column():
    design = syscalls.design_issues(ARCHITECTURE_MD.read_text())
    tables = syscalls.kernel_tables(LINUX_MOD_RS.read_text())
    assert set(tables["M8"]) <= design.keys()
    assert design["clone"] == ("C1", "C3")
    assert design["setfsuid"] == design["setfsgid"] == ("C12",)
    assert design["sendfile"] == ()
    m9_design = syscalls.design_issues(ARCHITECTURE_MD.read_text(), milestone="M9")
    assert set(tables["M9"]) <= m9_design.keys()
    assert m9_design["connect"] == ("C1", "C3", "C4")
    assert m9_design["sendfile"] == ("C7",)
    assert m9_design["epoll_create1"] == ("B5",)
    with pytest.raises(CensusError, match="row 57 names vfork"):
        syscalls.design_issues(
            ARCHITECTURE_MD.read_text().replace("| 57 | `fork()`", "| 57 | `vfork()`")
        )
    with pytest.raises(CensusError, match="no M8 syscall table"):
        syscalls.design_issues("# nothing")
    with pytest.raises(CensusError, match="no M9 syscall table"):
        syscalls.design_issues("# nothing", milestone="M9")


def test_each_m8_stub_returns_enosys_and_names_its_issue():
    """ARCHITECTURE section 8, "B0's stubs": a stub (its doc says "M8 stub")
    only returns `not_implemented`'s -ENOSYS for its own number, and its doc
    names the issues the design's table names for it; every stub is an M8
    syscall's."""
    found = syscalls.stubs(syscalls.cluster_sources(DISPATCH_FILE.parent), milestone="M8")
    design = syscalls.design_issues(ARCHITECTURE_MD.read_text(), milestone="M8")
    assert syscalls.stub_problems(found, design, M8_ISSUES) == []
    tables = syscalls.kernel_tables(LINUX_MOD_RS.read_text())
    assert set(found) <= set(tables["M8"])


# Implemented M9 syscalls, by issue: B0's stubs replaced by B1/B5/B6/C7, plus
# entries added directly without a stub phase (e.g. #537). Each issue appends
# its entry.
M9_REPLACED = {
    "B1 #472": {
        "socket", "connect", "accept", "sendto", "recvfrom", "sendmsg", "recvmsg", "shutdown",
        "bind", "listen", "getsockname", "getpeername", "socketpair", "setsockopt",
        "getsockopt", "accept4",
    },
    "B6 #477": {"timerfd_create", "eventfd", "timerfd_settime", "timerfd_gettime", "eventfd2"},
    "B5 #476": {
        "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait",
        "epoll_pwait2",
    },
    "C7 #484": {"madvise", "sendfile", "copy_file_range", "getresuid", "getresgid"},
    "#537": {"capget", "capset"},
    "#539": {"recvmmsg", "sendmmsg"},
}  # fmt: skip


def test_each_m9_stub_returns_enosys_and_names_its_issue():
    """ARCHITECTURE section 8, "B0's stubs": every remaining M9 stub (its doc
    says "M9 stub") only returns `not_implemented`'s -ENOSYS for its own
    number, its doc names the exact issues section 8's M9 table names for it,
    and the remaining stubs are exactly M9's table minus `M9_REPLACED`."""
    found = syscalls.stubs(syscalls.cluster_sources(DISPATCH_FILE.parent), milestone="M9")
    design = syscalls.design_issues(ARCHITECTURE_MD.read_text(), milestone="M9")
    assert syscalls.stub_problems(found, design, M9_ISSUES) == []
    tables = syscalls.kernel_tables(LINUX_MOD_RS.read_text())
    assert set(found) == set(tables["M9"]) - set().union(*M9_REPLACED.values())


def test_the_report_lists_a_stub_under_its_milestone(capsys):
    stubbed = set(syscalls.stubs(syscalls.cluster_sources(DISPATCH_FILE.parent)))
    assert syscalls.main(["report"]) == 0
    sections = re.split(r"\n\n", capsys.readouterr().out)
    implemented = next(s for s in sections if s.startswith("implemented ("))
    for name in stubbed & tomllib.loads(CENSUS.read_text())["syscalls"].keys():
        milestone = classify(name, set())
        section = next((s for s in sections if s.startswith(f"{milestone} (")), "")
        assert re.search(rf"^ +\d+ {name} ", section, re.MULTILINE), (name, milestone)
        assert not re.search(rf"^ +\d+ {name} ", implemented, re.MULTILINE), name


M9_CENSUS = ROOT / "tests/linux/m9-census.toml"
M9_WORKLOADS_SH = ROOT / "tools/census/m9-workloads.sh"

# Fixture traces in `strace -f -qq -X raw -s 0` format for M9 (#451).
# Linux x86-64 syscall numbers and ABI constants cited from Linux 6.12:
# - arch/x86/entry/syscalls/syscall_64.tbl: read(0), ioctl(16), mremap(25),
#   madvise(28), sendfile(40), socket(41)..getsockopt(55), times(100),
#   clock_gettime(228), clock_getres(229), epoll_wait(232), epoll_ctl(233),
#   epoll_pwait(281), timerfd_create(283), timerfd_settime(286),
#   timerfd_gettime(287), accept4(288), signalfd4(289), eventfd2(290),
#   epoll_create1(291), pipe2(293), recvmmsg(299), sendmmsg(307),
#   memfd_create(319), clone3(435), epoll_pwait2(441).
# - include/linux/socket.h: AF_UNIX(1), AF_INET(2), AF_INET6(10),
#   AF_NETLINK(16), AF_PACKET(17).
# - include/uapi/linux/sockios.h: SIOCGSTAMP(0x8906), SIOCGIFCONF(0x8912),
#   SIOCGIFFLAGS(0x8913).
# - include/uapi/linux/time.h: CLOCK_MONOTONIC(1), CLOCK_PROCESS_CPUTIME_ID(2),
#   CLOCK_THREAD_CPUTIME_ID(3); negative clockids are dynamic POSIX CPU clocks.
# - include/uapi/asm-generic/socket.h & linux/in.h & linux/tcp.h:
#   SOL_SOCKET(1), SO_REUSEADDR(2), SO_ERROR(4), SO_REUSEPORT(15),
#   IPPROTO_TCP(6), TCP_NODELAY(1), IPPROTO_IPV6(41), IPV6_V6ONLY(26).
M9_TRACE_NET = """\
101   read(3, ""..., 64)                = 6
101   socket(0x2, 0x80801, 0x6)         = 4
101   socket(0xa, 0x80801, 0x6)         = 5
101   socket(0x10, 0x80003, 0)          = 6
101   socket(0x11, 0x3, htons(0x0003))  = 7
101   socketpair(0x1, 0x80801, 0, [8, 9]) = 0
101   setsockopt(4, 0x1, 0x2, [1], 4)   = 0
101   setsockopt(4, 0x1, 0xf, [1], 4)   = 0
101   setsockopt(4, 0x6, 0x1, [1], 4)   = 0
101   setsockopt(5, 0x29, 0x1a, [1], 4) = 0
101   getsockopt(4, 0x1, 0x4, [0], [4]) = 0
101   bind(4, {sa_family=0x2, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
101   listen(4, 128)                    = 0
101   getsockname(4, {sa_family=0x2}, [16]) = 0
101   connect(5, {sa_family=0xa}, 28)   = -1 EINPROGRESS (Operation now in progress)
101   accept(4, {sa_family=0x2}, [16])  = 10
101   accept4(4, {sa_family=0x2}, [16], 0x80800) = 11
101   getpeername(11, {sa_family=0x2}, [16]) = 0
101   sendto(11, ""..., 5, 0x4000, NULL, 0) = 5
101   recvfrom(11, ""..., 64, 0x40, NULL, NULL) = -1 EAGAIN (Resource temporarily unavailable)
101   sendmsg(8, {msg_name=NULL, msg_control=[{cmsg_level=0x1, cmsg_type=0x1}]}, 0x4000) = 1
101   recvmsg(9, {msg_name=NULL}, 0x40000000) = 1
101   shutdown(11, 0x1)                 = 0
101   ioctl(4, 0x8906, 0x7ffe0000)      = 0
101   ioctl(4, 0x8913, {ifr_name="lo"}) = 0
101   ioctl(4, 0x8912, {ifc_len=4096})  = 0
101   epoll_create1(0x80000)            = 12
101   epoll_ctl(12, 0x1, 9, {events=0x80000001, data={u32=9, u64=9}}) = 0
101   epoll_ctl(12, 0x3, 9, {events=0x5, data={u32=9, u64=9}}) = 0
101   epoll_ctl(12, 0x2, 9, NULL)       = 0
101   epoll_ctl(12, 0x2, 9, 0x7ffe12340000) = 0
101   epoll_wait(12, [{events=0x1, data={u32=9, u64=9}}], 8, 100) = 1
101   epoll_pwait(12, [{events=0x1, data={u32=9, u64=9}}], 8, 100, [], 8) = 1
101   epoll_pwait2(12, [], 8, {tv_sec=0, tv_nsec=1000}, NULL, 8) = 0
101   eventfd2(0, 0x80800)              = 13
101   timerfd_create(0x1, 0x80800)      = 14
101   timerfd_settime(14, 0, {it_interval={tv_sec=0, tv_nsec=0}, it_value={tv_sec=0, tv_nsec=1000}}, NULL) = 0
101   timerfd_gettime(14, {it_interval={tv_sec=0, tv_nsec=0}, it_value={tv_sec=0, tv_nsec=500}}) = 0
101   sendmmsg(4, [{msg_hdr={msg_name=NULL}, msg_len=4}], 1, 0x4000) = 1
101   recvmmsg(4, [{msg_hdr={msg_name=NULL}, msg_len=4}], 1, 0x40, NULL) = 1
"""

M9_TRACE_RUNTIME = """\
202   clock_gettime(0x1, {tv_sec=1, tv_nsec=0}) = 0
202   clock_gettime(0x2, {tv_sec=0, tv_nsec=10}) = 0
202   clock_gettime(0x3, {tv_sec=0, tv_nsec=5}) = 0
202   clock_gettime(-6, {tv_sec=0, tv_nsec=2}) = 0
202   clock_getres(0x3, {tv_sec=0, tv_nsec=1}) = 0
202   pipe2([3, 4], 0x80000)            = 0
202   mremap(0x7f0000, 4096, 8192, 0x1) = 0x7f1000
202   madvise(0x7f1000, 4096, 0x4)      = 0
202   memfd_create("jit", 0x1)          = 5
202   sendfile(4, 5, NULL, 1024)        = 1024
202   times({tms_utime=1, tms_stime=0, tms_cutime=0, tms_cstime=0}) = 100
202   clone3({flags=0x3d0f00, exit_signal=0}, 88) = -1 ENOSYS (Function not implemented)
202   signalfd4(-1, [17], 8, 0x80800)   = 6
"""


def _m9_script_workloads() -> set[str]:
    script = M9_WORKLOADS_SH.read_text()
    return set(re.findall(r"^\s*trace (\S+) ", script, re.MULTILINE))


def test_m9_census_parses(tmp_path):
    """M9 census (#451): strace traces of socket/epoll/eventfd/timerfd and
    runtime syscalls parse into a deterministic TOML recording families, types,
    protocols, sockopt option pairs, epoll ops/events, flags and ioctls, and
    the checked-in tests/linux/m9-census.toml validates against X86_64, the
    workload script and the pinned image."""
    (tmp_path / "net-bench.strace").write_text(M9_TRACE_NET)
    (tmp_path / "python-asyncio.strace").write_text(M9_TRACE_RUNTIME)
    _write_meta(tmp_path)

    toml_a = syscalls.build(tmp_path, tmp_path, milestone="M9")
    assert toml_a.splitlines()[0].startswith("# The M9 syscall census (#451)")
    data = tomllib.loads(toml_a)

    names = list(data["syscalls"])
    assert names == sorted(names, key=X86_64.__getitem__)
    assert data["meta"]["workloads"] == ["net-bench", "python-asyncio"]

    # Socket families, types and protocols (AF_PACKET htons(0x0003) -> 768).
    assert data["syscalls"]["socket"]["args"] == {
        "domain": ["2", "10", "16", "17"],
        "protocol": ["0", "6", "768"],
        "type": ["0x3", "0x80003", "0x80801"],
    }
    assert data["syscalls"]["socketpair"]["args"] == {
        "domain": ["1"],
        "protocol": ["0"],
        "type": ["0x80801"],
    }
    # sockopt pairs sorted numerically by (level, optname): 1:2 before 1:15.
    assert data["syscalls"]["setsockopt"]["args"] == {"option": ["1:2", "1:15", "6:1", "41:26"]}
    assert data["syscalls"]["getsockopt"]["args"] == {"option": ["1:4"]}
    assert data["syscalls"]["ioctl"]["args"] == {"request": ["0x8906", "0x8912", "0x8913"]}
    assert data["syscalls"]["epoll_ctl"]["args"] == {
        "events": ["0x5", "0x80000001"],
        "op": ["0x1", "0x2", "0x3"],
    }
    assert data["syscalls"]["accept4"]["args"] == {"flags": ["0x80800"]}
    assert data["syscalls"]["sendmsg"]["args"] == {"flags": ["0x4000"]}
    assert data["syscalls"]["recvmsg"]["args"] == {"flags": ["0x40000000"]}
    assert data["syscalls"]["sendmmsg"]["args"] == {"flags": ["0x4000"]}
    assert data["syscalls"]["recvmmsg"]["args"] == {"flags": ["0x40"]}
    assert data["syscalls"]["shutdown"]["args"] == {"how": ["0x1"]}
    assert data["syscalls"]["timerfd_create"]["args"] == {"clock": ["1"], "flags": ["0x80800"]}
    assert data["syscalls"]["connect"]["errors"] == {"EINPROGRESS": 1}
    assert data["syscalls"]["recvfrom"]["errors"] == {"EAGAIN": 1}

    # EPOLL_CTL_DEL skips bare-address pointers, but a malformed decoded struct
    # or an undecoded pointer on EPOLL_CTL_ADD still raises CensusError.
    with pytest.raises(CensusError, match="epoll_ctl: no events= in argument 3"):
        key_values(Call("epoll_ctl", ["12", "0x2", "9", "{data=0x1}"], "0", None))
    with pytest.raises(CensusError, match="epoll_ctl: no events= in argument 3"):
        key_values(Call("epoll_ctl", ["12", "0x1", "9", "0x7ffe12340000"], "0", None))

    # Half-printed unfinished sockopt (`ret == "?"` with only `level`) records {}.
    [unfinished_opt] = parse_trace(["101   setsockopt(3, 0x1 <unfinished ...>"])
    assert unfinished_opt.ret == "?" and key_values(unfinished_opt) == {}

    # Determinism: meta keys and trace insertion order do not change output.
    seen_rev = census(
        {
            "python-asyncio": parse_trace(M9_TRACE_RUNTIME.splitlines()),
            "net-bench": parse_trace(M9_TRACE_NET.splitlines()),
        }
    )
    meta_rev = {
        "workloads": ["net-bench", "python-asyncio"],
        "packages": ["busybox-1.37.0-r14", "musl-1.2.5-r9"],
        "kernel": "6.6.87.2-microsoft-standard-WSL2",
        "image": IMAGE,
        "alpine": "3.21.10",
    }
    assert render_toml(meta_rev, seen_rev, milestone="M9") == toml_a
    with pytest.raises(CensusError, match="unknown milestone"):
        render_toml(meta_rev, seen_rev, milestone="M11")  # type: ignore[arg-type]

    # The M9 workload script declares all expected gate workloads.
    assert _m9_script_workloads() == {
        "apk",
        "busybox-nc",
        "busybox-ping",
        "busybox-wget",
        "curl",
        "net-bench",
        "python-asyncio",
        "python-cext",
        "python-sqlite",
        "ruby-fiber",
        "ruby-gem",
        "ruby-http",
    }

    # Validate the checked-in tests/linux/m9-census.toml from the workflow run.
    assert M9_CENSUS.exists(), "tests/linux/m9-census.toml missing"
    m9_text = M9_CENSUS.read_text()
    assert m9_text.splitlines()[0].startswith("# The M9 syscall census (#451)")
    real = tomllib.loads(m9_text)
    meta = real["meta"]
    assert meta["alpine"].startswith("3.21.")
    pin = re.search(r"^IMAGE=(\S+)$", CENSUS_SH.read_text(), re.MULTILINE)
    assert pin and meta["image"] == pin.group(1)
    assert meta["kernel"] and meta["packages"]
    assert set(meta["workloads"]) == _m9_script_workloads()
    real_names = list(real["syscalls"])
    assert real_names == sorted(real_names, key=X86_64.__getitem__)
    for name, entry in real["syscalls"].items():
        assert entry["nr"] == X86_64[name], name
        assert entry["calls"] > 0, name
        assert set(entry["workloads"]) <= set(meta["workloads"]), name


def test_m9_report_lists_m10_rows_the_gate_needs(tmp_path, capsys):
    """M9 census report (#451): compares the census against M6-M8 kernel tables
    and ROADMAP's M9/M10 lists, surfacing M10 rows, ENOSYS_BY_DECISION calls
    (syscall count only), CPU-time clocks separately, unplanned calls, and the
    #450 design probes."""
    (tmp_path / "net-bench.strace").write_text(M9_TRACE_NET)
    (tmp_path / "ruby-fiber.strace").write_text(
        M9_TRACE_RUNTIME + "202   ptrace(0, 0, NULL, NULL) = -1 EPERM (Operation not permitted)\n"
    )
    _write_meta(tmp_path)
    census_file = tmp_path / "m9-census.toml"
    census_file.write_text(syscalls.build(tmp_path, tmp_path, milestone="M9"))

    assert (
        syscalls.main(
            [
                "report",
                "--milestone",
                "M9",
                "--census",
                str(census_file),
                "--tables",
                str(LINUX_MOD_RS),
                "--verbose",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    sections = {s.splitlines()[0]: s for s in out.split("\n\n")}

    # Priority section order (ENOSYS header counts syscalls only; CPU-time clocks separate).
    order = [
        "unplanned (1):",
        "M10 rows seen in the M9 census (2):",
        "ENOSYS_BY_DECISION seen in the M9 census (2):",
        "CPU-time clocks seen in the M9 census (2):",
        "M9 planned (29):",
        "M6-M8 tables (5):",
        "M9 design probes (#450):",
    ]
    positions = [out.index(header) for header in order]
    assert positions == sorted(positions)

    # M10 rows seen in the census: mremap and memfd_create (madvise moved to M9).
    m10 = sections["M10 rows seen in the M9 census (2):"]
    for name in ("mremap", "memfd_create"):
        assert re.search(rf"^ +\d+ {name} ", m10, re.MULTILINE), m10
    assert "madvise" not in m10
    assert "io_uring_setup" not in m10
    assert " read " not in m10

    assert re.search(r"^ +100 times ", sections["post-M10 (1):"], re.MULTILINE)
    # ENOSYS_BY_DECISION rows (2 syscalls only); CPU-time clocks on their own block.
    enosys = sections["ENOSYS_BY_DECISION seen in the M9 census (2):"]
    for name in ("signalfd4", "clone3"):
        assert re.search(rf"^ +\d+ {name} ", enosys, re.MULTILINE), enosys
    assert "sendfile" not in enosys
    assert "recvmmsg" not in enosys
    assert "sendmmsg" not in enosys
    assert "CPU-time" not in enosys

    clocks_sec = sections["CPU-time clocks seen in the M9 census (2):"]
    assert "  clock_gettime: -6, 2, 3 (ruby-fiber)" in clocks_sec
    assert "  clock_getres: 3 (ruby-fiber)" in clocks_sec

    # Unplanned: ptrace (not in M6-M8, M9, M10 or ENOSYS_BY_DECISION).
    unplanned = sections["unplanned (1):"]
    assert "ptrace" in unplanned

    # M9 planned includes madvise, sendfile, recvmmsg, and sendmmsg alongside socket/epoll/evfd.
    m9_planned = sections["M9 planned (29):"]
    for name in ("madvise", "sendfile", "socket", "epoll_ctl", "recvmmsg", "sendmmsg"):
        assert re.search(rf"^ +\d+ {name} ", m9_planned, re.MULTILINE), m9_planned

    # M6-M8 tables include M6/M7 (read, ioctl, clock_gettime) and M8-only (clock_getres, pipe2).
    m6_m8 = sections["M6-M8 tables (5):"]
    for name in ("read", "ioctl", "clock_gettime", "clock_getres", "pipe2"):
        assert re.search(rf"^ +\d+ {name} ", m6_m8, re.MULTILINE), m6_m8

    # Design probes for #450 (0x8906 SIOCGSTAMP excluded from 0x8910-0x893f).
    probes = sections["M9 design probes (#450):"]
    assert "  AF_NETLINK (domain 16): seen\n" in probes
    assert "  AF_PACKET (domain 17): seen\n" in probes
    assert "  SIOC*IF* ioctls (0x8910–0x893f): 0x8912, 0x8913\n" in probes
    assert "0x8906" not in probes
    assert "accept: 1 calls (net-bench); accept4: 1 calls (net-bench)" in probes
    assert "sendmmsg: 1 calls (net-bench); recvmmsg: 1 calls (net-bench)" in probes
    assert "epoll_pwait2: 1 calls (net-bench)" in probes
    assert "sendfile: 1 calls (ruby-fiber)" in probes
    assert "CPU-time clocks: clock_gettime=-6,2,3; clock_getres=3" in probes

    # Default --census for --milestone M9 reads tests/linux/m9-census.toml.
    assert syscalls.main(["report", "--milestone", "M9"]) == 0
    default_out = capsys.readouterr().out
    m9_count = len(tomllib.loads(M9_CENSUS.read_text())["syscalls"])
    assert default_out.startswith("M9 census of ")
    assert f": {m9_count} syscalls." in default_out

    # Contrast: a trace with no M10, no ENOSYS_BY_DECISION, no unplanned, and
    # only CLOCK_MONOTONIC reports none of those sections and honest probe wording.
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "curl.strace").write_text(
        "10    socket(0x2, 0x80801, 0x6) = 3\n"
        "10    ioctl(3, 0x8906, 0x7ffe0000) = 0\n"
        "10    clock_gettime(0x1, {tv_sec=1, tv_nsec=0}) = 0\n"
    )
    _write_meta(clean_dir)
    clean_data = tomllib.loads(syscalls.build(clean_dir, clean_dir, milestone="M9"))
    tables = syscalls.kernel_tables(LINUX_MOD_RS.read_text())
    clean_out = syscalls.report_m9(clean_data, tables)
    assert "M10 rows seen in the M9 census" not in clean_out
    assert "ENOSYS_BY_DECISION seen in the M9 census" not in clean_out
    assert "CPU-time clocks seen in the M9 census" not in clean_out
    assert "unplanned (" not in clean_out
    not_seen = "not seen (no workload runs udhcpc, getifaddrs or if_nameindex)"
    assert f"AF_NETLINK (domain 16): {not_seen}" in clean_out
    assert f"AF_PACKET (domain 17): {not_seen}" in clean_out
    assert f"SIOC*IF* ioctls (0x8910–0x893f): {not_seen}" in clean_out
    assert "CPU-time clocks: none" in clean_out


def test_m9_table_covers_the_census():
    """ARCHITECTURE section 8 (B0, #471): every syscall the M9 census (#451)
    saw is in M6_SYSCALLS–M10_SYSCALLS or -ENOSYS by a recorded decision
    (ENOSYS_BY_DECISION); M9's table matches PLANNED["M9"] and M9_ARGS,
    each of its numbers is dispatched, and no decided -ENOSYS syscall is
    dispatched or in a table."""
    tables = syscalls.kernel_tables(LINUX_MOD_RS.read_text())
    assert set(tables) == {"M6", "M7", "M8", "M9", "M10", "M11", "post-M10"}
    rows = [name for names in tables.values() for name in names]
    assert len(rows) == len(set(rows)), "a syscall in two tables, or twice in one"
    assert (len(tables["M6"]), len(tables["M7"]), len(tables["M8"]), len(tables["M9"])) == (
        30,
        47,
        57,
        34,
    )

    census_names = tomllib.loads(M9_CENSUS.read_text())["syscalls"].keys()
    assert syscalls.uncovered(census_names, tables) == []
    # An uncovered syscall or one dropped from M9_SYSCALLS is reported.
    assert syscalls.uncovered([*census_names, "ptrace"], tables) == ["ptrace"]
    without_socket = {**tables, "M9": [n for n in tables["M9"] if n != "socket"]}
    assert syscalls.uncovered(census_names, without_socket) == ["socket"]

    assert set(tables["M9"]) == syscalls.PLANNED["M9"] == syscalls.M9_ARGS.keys()
    assert not syscalls.ENOSYS_BY_DECISION & set(rows)
    implemented = syscalls.dispatched(DISPATCH_FILE.read_text())
    assert set(tables["M9"]) <= implemented
    assert not syscalls.ENOSYS_BY_DECISION & implemented
    assert census_names & syscalls.ENOSYS_BY_DECISION == set()
    assert {"signalfd", "signalfd4"} <= syscalls.ENOSYS_BY_DECISION


# Hand-written x86-64 strace -X raw fixture, not a measured Linux census.
M10_TRACE = """\
42 mmap(NULL, 4294967296, 0, 0x4022, -1, 0) = 0x100000000
42 mprotect(0x100000000, 4096, 0x3) = 0
42 mprotect(0x100000000, 4096, 0x5) = 0
42 madvise(0x100000000, 4096, 0x4) = 0
42 madvise(0x100000000, 4096, 0x8) = 0
42 mremap(0x200000000, 4096, 8192, 0x1) = 0x200010000
42 memfd_create("jit", 0x1) = 3
42 rt_sigaction(11, {sa_handler=0x1234, sa_mask=[], sa_flags=0xc000004}, NULL, 8) = 0
42 sigaltstack({ss_sp=0x700000, ss_flags=0, ss_size=32768}, NULL) = 0
42 sigaltstack(NULL, {ss_sp=0x700000, ss_flags=0x1, ss_size=32768}) = 0
42 prctl(0xf, "worker") = 0
42 arch_prctl(0x1002, 0x700000) = 0
42 clone3({flags=0x3d0f00, exit_signal=0}, 88) = -1 ENOSYS (Function not implemented)
42 rseq(0x700000, 32, 0, 0x53053053) = -1 ENOSYS (Function not implemented)
42 io_uring_setup(8, {flags=0}) = -1 EPERM (Operation not permitted)
42 io_uring_enter(-1, 0, 0, 0, NULL, 8) = -1 EBADF (Bad file descriptor)
42 io_uring_register(-1, 0, NULL, 0) = -1 EBADF (Bad file descriptor)
42 inotify_init1(0x80800) = 4
42 inotify_add_watch(4, "/work/watched", 0x2) = 1
42 inotify_rm_watch(4, 1) = 0
42 prlimit64(0, 0x7, NULL, {rlim_cur=1024, rlim_max=4096}) = 0
42 prlimit64(0, 0x7, {rlim_cur=2048, rlim_max=4096}, NULL) = 0
42 ptrace(0, 0, NULL, NULL) = -1 EPERM (Operation not permitted)
"""


def test_m10_census_parses(tmp_path):
    trace = (
        M10_TRACE
        + """\
240 rt_sigreturn({mask=[]})       = -1 (errno 638)
240 read(3, 0x700000, 1) = -1 (errno 638)
"""
    )
    (tmp_path / "node-npm.strace").write_text(trace)
    (tmp_path / "go.strace").write_text(M10_TRACE.splitlines()[0] + "\n")
    _write_meta(tmp_path)
    output = tmp_path / "m10-census.toml"
    assert (
        syscalls.main(
            [
                "build",
                "--milestone",
                "M10",
                "--traces",
                str(tmp_path),
                "--meta",
                str(tmp_path),
                "-o",
                str(output),
            ]
        )
        == 0
    )
    text = output.read_text()
    assert text.startswith("# The M10 syscall census (#580)")
    assert text == syscalls.build(tmp_path, tmp_path, milestone="M10")
    data = tomllib.loads(text)
    calls = data["syscalls"]
    assert data["meta"]["workloads"] == ["go", "node-npm"]
    assert list(calls) == sorted(calls, key=X86_64.__getitem__)
    assert calls["mmap"] == {
        "nr": 9,
        "calls": 2,
        "workloads": ["go", "node-npm"],
        "args": {"none_length": ["4294967296"], "prot": ["0x0"], "flags": ["0x4022"]},
    }
    expected = {
        "mprotect": {"prot": ["0x3", "0x5"]},
        "madvise": {"advice": ["0x4", "0x8"]},
        "mremap": {"flags": ["0x1"]},
        "memfd_create": {"flags": ["0x1"]},
        "rt_sigaction": {"signal": ["11"], "sa_flags": ["0xc000004"]},
        "sigaltstack": {"ss_flags": ["0x0"], "ss_size": ["32768"]},
        "prctl": {"option": ["0xf"]},
        "arch_prctl": {"code": ["4098"]},
        "clone3": {"flags": ["0x3d0f00"]},
        "rseq": {"flags": ["0x0"]},
        "inotify_init1": {"flags": ["0x80800"]},
        "inotify_add_watch": {"mask": ["0x2"]},
        "prlimit64": {"resource": ["7"], "new_limit": ["NULL", "set"]},
    }
    for name, args in expected.items():
        assert calls[name]["args"] == args, name
    for name, error in {
        "clone3": "ENOSYS",
        "rseq": "ENOSYS",
        "io_uring_setup": "EPERM",
        "io_uring_enter": "EBADF",
        "io_uring_register": "EBADF",
        "ptrace": "EPERM",
    }.items():
        assert calls[name]["errors"] == {error: 1}
    assert calls["sigaltstack"]["calls"] == 2
    assert calls["rt_sigreturn"]["calls"] == 1
    assert "errors" not in calls["rt_sigreturn"]
    assert calls["read"]["errors"] == {"errno 638": 1}
    # rt_sigreturn restores a register, rather than returning its own errno.
    signal_returns = parse_trace(
        [
            f"240 {name}({{mask=[]}}) = {result}"
            for name in ("rt_sigreturn",)
            for result in ("-1 (errno 638)", "-1 EINTR (Interrupted system call)", "-1", "?", "0")
        ],
        milestone="M10",
    )
    assert all(call.errno is None for call in signal_returns)
    # Determinism across input ordering, not just repeated execution.
    traces = {
        "node-npm": parse_trace(trace.splitlines(), milestone="M10"),
        "go": parse_trace(M10_TRACE.splitlines()[:1]),
    }
    assert render_toml(data["meta"], census(traces, "M10"), "M10") == text
    assert (
        render_toml(data["meta"], census(dict(reversed(list(traces.items()))), "M10"), "M10")
        == text
    )


def test_m10_report_lists_runtime_arguments_and_gaps(tmp_path, capsys):
    (tmp_path / "node-npm.strace").write_text(M10_TRACE)
    _write_meta(tmp_path)
    path = tmp_path / "m10-census.toml"
    path.write_text(syscalls.build(tmp_path, tmp_path, "M10"))
    assert (
        syscalls.main(
            [
                "report",
                "--milestone",
                "M10",
                "--census",
                str(path),
                "--tables",
                str(LINUX_MOD_RS),
                "--verbose",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    sections = {s.splitlines()[0]: s for s in out.split("\n\n")}
    headers = [
        "unplanned (1):",
        "M10 (5):",
        "ENOSYS_BY_DECISION (5):",
        "M6-M9 tables (7):",
        "M10 runtime arguments (#580):",
    ]
    assert [out.index(h) for h in headers] == sorted(out.index(h) for h in headers)
    assert "ptrace" in sections[headers[0]]
    assert "clone3" in sections[headers[2]]
    for name in ("inotify_add_watch", "mremap"):
        assert name in sections[headers[1]]
    for name in ("rseq", "io_uring_setup", "io_uring_enter", "io_uring_register"):
        assert name in sections[headers[2]]
    for name in ("mmap", "mprotect", "madvise", "prlimit64", "sigaltstack"):
        assert name in sections[headers[3]]
    probes = sections[headers[4]]
    for name in syscalls.M10_RUNTIME_CALLS:
        assert re.search(rf"^ +(?:\d+ {name} +|{name}: not seen$)", probes, re.MULTILINE)
    for text in (
        "length: 4294967296",
        "prot: 0x3 0x5",
        "advice: 0x4 0x8",
        "sa_flags: 0xc000004",
        "ss_size: 32768",
        "new_limit: NULL set",
        "errors: ENOSYS=1",
        "errors: EPERM=1",
        "inotify_init: not seen",
    ):
        assert text in probes
    assert "not evidence of Lumen fallback" in out
    assert "independent sets" in out
    assert "vDSO calls" in out
    assert (
        "Interrupted ERESTART* calls are counted as errors; the restarted call is counted again."
        in out
    )
    tables = syscalls.kernel_tables(LINUX_MOD_RS.read_text())
    clean = tomllib.loads(
        render_toml(
            tomllib.loads(path.read_text())["meta"],
            census({"go": [Call("read", ["0", "NULL", "0"], "0", None)]}),
            "M10",
        )
    )
    quiet = syscalls.report_m10(clean, tables)
    assert "M6-M9 tables (1):" in quiet
    assert "unplanned (" not in quiet and "M10 (" not in quiet
    for name in syscalls.M10_RUNTIME_CALLS:
        assert f"  {name}: not seen" in quiet
    # Future M10 tables must not erase the pre-M10 baseline gap.
    assert (
        syscalls.report_m10(
            tomllib.loads(path.read_text()), {**tables, "M10": list(syscalls.PLANNED["M10"])}, True
        )
        == out.rstrip()
    )


# Exercise every numeric key in the M10 policy, including its extra keys.
M10_KEY_CASES = [
    (name, label, pos, fld)
    for name, spec in (syscalls.KEY_ARGS | syscalls.M10_KEY_ARGS).items()
    for label, pos, fld in spec
]


@pytest.mark.parametrize(("name", "label", "pos", "fld"), M10_KEY_CASES)
@pytest.mark.parametrize("resumed", [False, True])
def test_m10_symbolic_keys_rejected(name, label, pos, fld, resumed):
    if label in syscalls.PRESENCE_LABELS:
        return
    spec = (syscalls.KEY_ARGS | syscalls.M10_KEY_ARGS)[name]
    args = ["0"] * (max(p for _, p, _ in spec) + 1)
    for _, p, field in spec:
        if field:
            args[p] = "{" + ", ".join(f"{f}=0" for _, i, f in spec if i == p and f) + "}"
    args[pos] = args[pos].replace(f"{fld}=0", f"{fld}=SYMBOLIC") if fld else "SYMBOLIC"
    prefix = ", ".join(args[:pos]) + (", " if pos else "")
    tail = ", ".join(args[pos:])
    lines = (
        [f"42 {name}({prefix} <unfinished ...>", f"42 <... {name} resumed>{tail}) = 0"]
        if resumed
        else [f"42 {name}({prefix}{tail}) = 0"]
    )
    with pytest.raises(CensusError, match=r"not a number \(a trace without -X raw\?\)"):
        census({"go": parse_trace(lines, "M10")}, "M10")


@pytest.mark.parametrize(("name", "label", "pos", "fld"), M10_KEY_CASES)
def test_m10_cut_off_resumptions_record_missing_keys(name, label, pos, fld):
    calls = parse_trace(
        [f"42 {name}( <unfinished ...>", f"42 <... {name} resumed> <unfinished ...>) = ?"],
        milestone="M10",
    )
    values = key_values(calls[0], milestone="M10")
    if name in ("setsockopt", "getsockopt"):
        assert values == {"option": "unknown:unknown"}
    elif label == "none_length":
        assert label not in values  # No evidence that this was PROT_NONE.
    else:
        assert values[label] == "unknown"
    assert key_values(calls[0], milestone="M9") == {}


@pytest.mark.parametrize("name", ["mprotect", "mmap"])
@pytest.mark.parametrize("resumed", [False, True])
def test_m10_bare_cut_off_results_record_unknown_prot(name, resumed):
    lines = (
        [f"42 {name}(0x7000, 4096,  <unfinished ...>", f"42 <... {name} resumed>) = ?"]
        if resumed
        else [f"42 {name}(0x7000, 4096, ) = ?"]
    )
    seen = census({"go": parse_trace(lines, "M10")}, "M10")[name]
    assert seen.args["prot"] == {"unknown"}
    assert "none_length" not in seen.args


def test_m10_completed_call_missing_key_argument_rejected():
    calls = parse_trace(["42 mprotect(0x7000, 4096) = 0"], "M10")
    with pytest.raises(CensusError, match="no argument 2"):
        census({"go": calls}, "M10")


def test_m10_raw_zero_flags_and_reservation_lengths(tmp_path):
    (tmp_path / "go.strace").write_text("""\
42 statx(3, "", , 0x7ff, {}) = 0
42 statx(3, "", |0x100, 0x7ff, {}) = 0
42 mremap(0x1000, 4096, 8192,  <unfinished ...>
42 <... mremap resumed>) = 0x2000
42 clone3({flags=, exit_signal=0}, 88) = -1 ENOSYS (Function not implemented)
42 rt_sigaction(11, {sa_flags=}, NULL, 8) = 0
42 sigaltstack({ss_flags=, ss_size=32768}, NULL) = 0
42 mmap(NULL, 4294967296, 0, 0x4022, -1, 0) = 0x100000000
42 mmap(NULL, 12345, 0x3, 0x22, -1, 0) = 0x200000000
""")
    _write_meta(tmp_path)
    calls = tomllib.loads(syscalls.build(tmp_path, tmp_path, "M10"))["syscalls"]
    assert calls["statx"]["args"] == {"flags": ["0x0", "0x100"]}
    assert calls["mremap"]["args"] == {"flags": ["0x0"]}
    assert calls["clone3"]["args"] == {"flags": ["0x0"]}
    assert calls["rt_sigaction"]["args"] == {"signal": ["11"], "sa_flags": ["0x0"]}
    assert calls["sigaltstack"]["args"] == {"ss_flags": ["0x0"], "ss_size": ["32768"]}
    assert calls["mmap"]["args"]["none_length"] == ["4294967296"]
    assert "length" not in calls["mmap"]["args"]
    with pytest.raises(CensusError, match="not a number"):
        syscalls.build(tmp_path, tmp_path, "M9")


@pytest.mark.parametrize("milestone", ["M8", "M9"])
def test_strict_empty_recorded_fields_rejected(milestone):
    calls = parse_trace(["42 rt_sigaction(11, {sa_flags=}, NULL, 8) = 0"], milestone)
    with pytest.raises(CensusError, match="no sa_flags= in argument 1"):
        key_values(calls[0], milestone)


def test_m9_key_set_and_strict_errno_unchanged():
    calls = parse_trace(M10_TRACE.splitlines(), "M9")
    values = {call.name: key_values(call, "M9") for call in calls}
    assert values["mmap"] == {"prot": "0x0", "flags": "0x4022"}
    for name in ("sigaltstack", "rseq", "inotify_add_watch"):
        assert values[name] == {}
    for milestone in ("M8", "M9"):
        for line in ("42 read(3, NULL, 0) = -1 (errno 638)", "42 rt_sigreturn({mask=[]}) = -1"):
            with pytest.raises(CensusError, match="no errno after -1"):
                parse_trace([line], milestone)
        assert (
            parse_trace(["42 rt_sigreturn({mask=[]}) = -1 EINTR (Interrupted)"], milestone)[0].errno
            is None
        )


# Shapes from the M10 artifact, with small arguments/PIDs. Unknown records
# must remain visible without being classified as a known syscall or ENOSYS.
M10_EXIT_TRACE = """\
925 exit_group(0 <unfinished ...>
926 ???()                             = ?
932 ???( <unfinished ...>
932 <... ??? resumed>) = ?
933 ???( <unfinished ...>
933 <... ??? resumed> <unfinished ...>) = ?
934 ???( <unfinished ...>
925 <... exit_group resumed>)         = ?
927 futex(0x7000, 0x80, 0, NULL <unfinished ...>
927 <... futex resumed>)              = ?
928 read(3,  <unfinished ...>
928 <... read resumed> <unfinished ...>) = ?
929 execve("/bin/true", [], NULL) = ?
929 +++ exited with 0 +++
930 poll([], 0, -1 <unfinished ...>
930 +++ killed by SIGKILL +++
931 --- SIGURG {si_signo=SIGURG, si_code=SI_TKILL, si_pid=931} ---
931 rt_sigreturn({mask=[]}) = -1
931 read(3, 0x7000, 1) = -1 (errno 638)
931 nanosleep({tv_sec=1, tv_nsec=0}, NULL) = ? ERESTART_RESTARTBLOCK (Interrupted by signal)
931 rt_sigsuspend([], 8) = ? ERESTARTNOHAND (To be restarted if no handler)
931 futex(0x7000, 0x80, 0, NULL) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)
931 pause() = ? ERESTARTNOINTR (To be restarted)
"""


def test_m10_exit_trace_preserves_unidentified_and_interrupted_calls(tmp_path):
    calls = parse_trace(M10_EXIT_TRACE.splitlines(), milestone="M10")
    assert [(c.name, c.ret, c.errno) for c in calls] == [
        ("???", "?", None),
        ("???", "?", None),
        ("???", "?", None),
        ("exit_group", "?", None),
        ("futex", "?", None),
        ("read", "?", None),
        ("execve", "?", None),
        ("rt_sigreturn", "-1", None),
        ("read", "-1", "errno 638"),
        ("nanosleep", "?", "ERESTART_RESTARTBLOCK"),
        ("rt_sigsuspend", "?", "ERESTARTNOHAND"),
        ("futex", "?", "ERESTARTSYS"),
        ("pause", "?", "ERESTARTNOINTR"),
        ("???", "?", None),
        ("poll", "?", None),
    ]
    (tmp_path / "go.strace").write_text(M10_EXIT_TRACE)
    _write_meta(tmp_path)
    data = tomllib.loads(syscalls.build(tmp_path, tmp_path, "M10"))
    assert data["unidentified"] == {"calls": 4, "workloads": ["go"]}
    assert "???" not in data["syscalls"]
    assert sum(c["calls"] for c in data["syscalls"].values()) + 4 == len(calls)
    assert "Unidentified strace calls: 4 calls (go); ???() = ?" in syscalls.report_m10(data, {})
    for milestone in ("M8", "M9"):
        with pytest.raises(CensusError, match="not a completed syscall"):
            parse_trace(M10_EXIT_TRACE.splitlines(), milestone=milestone)
        with pytest.raises(CensusError, match="unknown syscall"):
            census({"go": calls}, milestone=milestone)


@pytest.mark.parametrize("line", ["42 ???(1) = ?", "42 ???() = 0", "42 syscall_0xffff() = 0"])
def test_m10_unknown_form_does_not_hide_malformed_or_foreign_calls(line):
    with pytest.raises(CensusError):
        census({"go": parse_trace([line], milestone="M10")}, milestone="M10")


@pytest.mark.parametrize("annotation", ["unavailable", "detached ...", "other tracer annotation"])
@pytest.mark.parametrize("resumed", [False, True])
def test_m10_annotated_cut_off_results(annotation, resumed):
    # The nanosleep shape is from the full M10 Go trace. mprotect checks that
    # the unprinted argument is unknown, not an empty raw constant (zero).
    lines = [
        f"258 nanosleep({{tv_sec=0, tv_nsec=80000}}, ) = ? <{annotation}>",
        f"259 mprotect(0x7000, 4096, ) = ? <{annotation}>",
    ]
    if resumed:
        lines = [
            "258 nanosleep({tv_sec=0, tv_nsec=80000},  <unfinished ...>",
            f"258 <... nanosleep resumed>) = ? <{annotation}>",
            "259 mprotect(0x7000, 4096,  <unfinished ...>",
            f"259 <... mprotect resumed>) = ? <{annotation}>",
        ]
    calls = parse_trace(lines, milestone="M10")
    assert [(c.args, c.ret, c.errno) for c in calls] == [
        (["{tv_sec=0, tv_nsec=80000}"], "?", None),
        (["0x7000", "4096"], "?", None),
    ]
    assert key_values(calls[1], "M10") == {"prot": "unknown"}
    seen = census({"go": calls}, "M10")
    assert all(entry.calls == 1 and not entry.errors for entry in seen.values())
    for milestone in ("M8", "M9"):
        with pytest.raises(CensusError, match="not an errno after"):
            parse_trace(lines, milestone=milestone)


def test_measured_m10_census_has_all_workloads():
    data = tomllib.loads((ROOT / "tests/linux/m10-census.toml").read_text())
    assert data["meta"]["workloads"] == ["cpp20", "go", "node-npm", "rust-cargo"]
    assert list(data["syscalls"]) == sorted(data["syscalls"], key=X86_64.__getitem__)
    for name, entry in data["syscalls"].items():
        assert entry["nr"] == X86_64[name]
        assert entry["calls"] > 0
        assert set(entry["workloads"]) <= set(data["meta"]["workloads"])

    meta = data["meta"]
    pin = re.search(r"^IMAGE=(\S+)$", CENSUS_SH.read_text(), re.MULTILINE)
    assert pin and meta["image"] == pin.group(1)
    assert meta["alpine"].startswith("3.21.")
    assert meta["kernel"] and meta["packages"]
    script = (ROOT / "tools/census/m10-workloads.sh").read_text()
    assert set(meta["workloads"]) == set(re.findall(r"^trace (\S+)", script, re.MULTILINE))
    assert syscalls.main(["report", "--milestone", "M10"]) == 0


def test_m10_table_covers_the_census():
    """Every design row has an owner and dispatch arm; every census number
    is in a milestone table or deliberately ENOSYS. New stubs cannot
    replace existing implementations.
    """
    architecture = ARCHITECTURE_MD.read_text()
    design = syscalls.design_issues(architecture, milestone="M10")
    assert len(design) == 30
    assert {name: design[name] for name in M10_EXISTING} == {
        "madvise": ("B1",),
        "fcntl": ("B2",),
        "prlimit64": ("B3",),
        "getitimer": ("B4",),
        "setitimer": ("B4",),
        "sendfile": ("C2",),
        "copy_file_range": ("C2",),
    }

    source = LINUX_MOD_RS.read_text()
    tables = syscalls.kernel_tables(source)
    m10 = tables["M10"]
    assert len(m10) == 22
    assert m10 == sorted(
        design.keys() - M10_EXISTING.keys() - {"setgroups"}, key=X86_64.__getitem__
    )
    assert set(m10) == syscalls.PLANNED["M10"]
    assert design.keys() == syscalls.M10_ARGS.keys()
    assert syscalls.M10_ARGS.items() <= syscalls.EXPECTED_ARGS.items()
    assert {"membarrier", "clone3"} <= syscalls.design_enosys(architecture)
    body = source.split("pub const M10_SYSCALLS:", 1)[1].split("];", 1)[0]
    tags = re.findall(r'"(\w+)"\), +// ([BC]\d+) \(#(\d+)\)', body)
    assert tags == [(n, design[n][0], str(M10_ISSUES[design[n][0]])) for n in m10]

    baseline = set().union(*(tables[m] for m in ("M6", "M7", "M8", "M9")))
    assert M10_EXISTING.keys() <= baseline
    assert not set(m10) & baseline
    assert M10_ENOSYS <= syscalls.ENOSYS_BY_DECISION
    assert not syscalls.ENOSYS_BY_DECISION & (baseline | set(m10))

    dispatch = DISPATCH_FILE.read_text()
    dispatched = syscalls.dispatched(dispatch)
    assert set(m10) <= dispatched
    assert not syscalls.ENOSYS_BY_DECISION & dispatched
    assert syscalls.arm_problems(syscalls.dispatch_arms(dispatch)) == []
    # Existing calls still route to their original modules, with no new stub.
    for name, module in M10_EXISTING.items():
        assert f"frame.rax = {module}::sys_{name}(" in dispatch
    found = syscalls.stubs(syscalls.cluster_sources(DISPATCH_FILE.parent), milestone="M10")
    assert set(found) <= set(m10)
    assert syscalls.stub_problems(found, design, M10_ISSUES) == []
    owners = {
        "mem": {"mremap", "mlock", "munlock", "mlockall", "munlockall", "mlock2", "memfd_create"},
        "proc": {"getrlimit", "setrlimit", "getgroups", "setgroups"},
        "io": {"preadv", "pwritev", "preadv2", "pwritev2", "fallocate"},
        "pipe": {"splice", "tee", "vmsplice"},
        "fd": {"inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch"},
    }
    for module, names in owners.items():
        for name in names:
            assert f"frame.rax = {module}::sys_{name}(" in dispatch
            assert f"fn sys_{name}(" in (DISPATCH_FILE.parent / f"{module}.rs").read_text()
        assert (
            set(syscalls.stubs([(DISPATCH_FILE.parent / f"{module}.rs").read_text()], "M10"))
            <= names
        )
    # Every by-decision call has a logging name, including the M10 additions.
    decision_table = source.split("const ENOSYS_BY_DECISION_NAMES:", 1)[1].split("];", 1)[0]
    decision_rows = re.findall(r'\(general::__NR_(\w+), "(\w+)"\)', decision_table)
    for const, name in decision_rows:
        assert const == name
    assert {name for _, name in decision_rows} == syscalls.ENOSYS_BY_DECISION

    census_names = tomllib.loads((ROOT / "tests/linux/m10-census.toml").read_text())["syscalls"]
    assert syscalls.uncovered(census_names, tables) == []
    # Negative coverage checks: neither an unknown call nor a lost planned
    # number may be hidden by the baseline or the decision set.
    assert syscalls.uncovered([*census_names, "ptrace"], tables) == ["ptrace"]
    without_mremap = {**tables, "M10": [n for n in m10 if n != "mremap"]}
    assert syscalls.uncovered(census_names, without_mremap) == ["mremap"]


def test_post_m10_table_and_renamed_table_guard():
    source = LINUX_MOD_RS.read_text()
    tables = syscalls.kernel_tables(source)
    expected = {
        "gettimeofday",
        "time",
        "times",
        "sched_setparam",
        "sched_getparam",
        "sched_setscheduler",
        "sched_getscheduler",
        "sched_get_priority_max",
        "sched_get_priority_min",
        "sched_rr_get_interval",
        "readahead",
        "fadvise64",
        "syncfs",
        "membarrier",
        "close_range",
    }
    assert set(tables["post-M10"]) == expected == syscalls.PLANNED["post-M10"]
    implemented = syscalls.dispatched(DISPATCH_FILE.read_text())
    for name in expected:
        assert classify(name, set()) == "post-M10"
        assert classify(name, implemented) == "implemented"
    with pytest.raises(CensusError, match="a shape this can't read"):
        syscalls.kernel_tables(source.replace("POST_M10_SYSCALLS:", "POST_M11_SYSCALLS:"))
    with pytest.raises(CensusError, match="a shape this can't read"):
        syscalls.kernel_tables(
            source.replace(
                "POST_M10_SYSCALLS: &[(u32, &str)]", "POST_M10_SYSCALLS: &[(u32, &'static str)]"
            )
        )
    data = {
        "meta": {"workloads": ["probe"], "alpine": "3.21", "kernel": "6.12"},
        "syscalls": {
            name: {"nr": X86_64[name], "calls": 1, "workloads": ["probe"]} for name in expected
        },
    }
    assert "implemented (15):" in report(data, implemented)
    assert "post-M10 (15):" in report(data, set())
    assert "post-M10 (15):" in syscalls.report_m9(data, tables)
    assert "post-M10 (15):" in syscalls.report_m10(data, tables)


def test_lumen_trace_syscall_table_matches_x86_64():
    """`crates/lumen-trace/src/syscall.rs` ENTRIES matches `lumen_harness.syscalls.X86_64`
    for every x86-64 syscall number below 512 (no missing, swapped, or mistyped names)."""
    source = (ROOT / "crates/lumen-trace/src/syscall.rs").read_text()
    m = re.search(r"const ENTRIES: &\[\(usize, &str\)\] = &\[(.*?)\];", source, re.DOTALL)
    assert m is not None, "could not locate ENTRIES in crates/lumen-trace/src/syscall.rs"
    entries = {int(nr): name for nr, name in re.findall(r'\((\d+),\s*"([a-z0-9_]+)"\)', m[1])}
    expected = {nr: name for name, nr in X86_64.items() if nr < 512}
    assert entries == expected
