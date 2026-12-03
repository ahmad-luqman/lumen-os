"""M8 ring-3 scenarios of pipes, FIFOs, readiness (`poll`, `select`), PTYs
and the console as a tty (ARCHITECTURE section 15, "M8's tests"): most
checks an `ok` line of `tools/linux-m8/m8_io`, the console's job control
(C10) Alpine's `ash -i` on the serial console."""

import re

from lumen_harness.crash import BEGIN as CRASH_BEGIN
from lumen_harness.qemu import EXIT_SUCCESS, Devices
from lumen_harness.rng import boot_for_devices
from lumen_harness.rootfs import copy_rootfs, debugfs, debugfs_names, e2fsck_check
from lumen_harness.shell import run

BOOT_TIMEOUT = 60
ATTEMPTS = 20
M8_IO = "/usr/local/bin/m8_io"
SERIAL_POLL = re.compile(
    r"serial: poll safety-step hits: (?P<hits>\d+), woken: (?P<woken>\d+), subscribers: (?P<subs>\d+)\n"
)


def _serial_poll(m) -> tuple[int, int, int]:
    out = run(m, "serial poll")
    found = SERIAL_POLL.fullmatch(out)
    assert found, out
    return int(found["hits"]), int(found["woken"]), int(found["subs"])


def boot_shell(boot, *, devices=None):
    m = boot_for_devices(boot, "qemutest", devices=devices)
    m.expect(r"lumen> ", BOOT_TIMEOUT)
    return m


def _console_poll_run(m) -> tuple[int, int, int]:
    """Run every console readiness check and return the checked poll counters."""
    start = len(m.output)
    m.send_line(f"linux {M8_IO} console-poll")

    for check in (
        "poll_nval",
        "poll_timeout_no_input",
        "ppoll_timeout_no_input",
        "select_timeout_no_input",
        "pselect6_timeout_no_input",
    ):
        m.expect(re.compile(rf"^ok {check}\r?$", re.MULTILINE), 20)

    # Interactive readiness checks: `m8_io` prints `ready <tag>` immediately
    # before each syscall; send the serial bytes and confirm the check passes.
    for tag, payload, check in (
        ("poll", "ab", "poll_with_input"),
        ("ppoll", "c", "ppoll_with_input"),
        ("select", "d", "select_with_input"),
        ("pselect6", "e", "pselect6_with_input"),
    ):
        m.expect(re.compile(rf"^ready {tag}\r?$", re.MULTILINE), 20)
        m.send(payload)
        m.expect(re.compile(rf"^ok {check}\r?$", re.MULTILINE), 20)

    m.expect(rf"linux: {re.escape(M8_IO)} exit=0 leaked_frames=0\n", 20)
    m.expect(r"lumen> ", 10)
    assert CRASH_BEGIN not in m.output[start:]

    # C10's terminal pollers subscribe to the discipline, with no timed
    # console recheck. The legacy safety counter stays zero; the subscriber
    # count includes the terminal and must return to zero on every exit.
    hits, woken, subs = _serial_poll(m)
    assert hits == 0, (hits, woken, subs)
    assert subs == 0, (hits, woken, subs)

    return hits, woken, subs


def test_poll_and_select_on_console(boot, tmp_path):
    """`poll`, `ppoll`, `select` and `pselect6` on the console's stdin with and
    without typed input; timeouts last at least their requested floor; remaining
    time is written back (0 on timeout; `rem < asked` and `rem + elapsed >= asked`
    when woken); invalid/O_PATH descriptors report POLLNVAL / ready / EBADF.

    COM1 must report input by interrupt. C10's input thread feeds the tty,
    whose notifications wake pollers. `serial poll` counts those notifications
    and checks that all subscriptions are removed. Repeat up to `ATTEMPTS`:
    input can legitimately arrive before a poll subscribes, but twenty runs
    without a notification fail. The kernel test separately confirms a blocked
    poller wakes, so this counter is not a wall-clock latency assertion.
    """
    disk = copy_rootfs(tmp_path)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))

    serial = run(m, "serial")
    assert "serial: COM1 input by interrupt (ISA IRQ 4," in serial, serial
    assert _serial_poll(m) == (0, 0, 0)

    # `ready` precedes syscall entry, not the block. Repeat up to ATTEMPTS
    # successful runs: one with no wake is legitimate, ATTEMPTS without one
    # fails. Bound the run count so a missing wake cannot hang the CI job.
    for _ in range(ATTEMPTS):
        hits, woken, subs = _console_poll_run(m)
        if woken >= 1:
            break
    else:
        raise AssertionError(
            f"no console poll subscription was notified in {ATTEMPTS} runs: {(hits, woken, subs)}"
        )

    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_pipes_and_poll(boot, tmp_path):
    """M8 C7 ring-3 check of pipes, FIFOs, `dup`/`dup2`/`dup3`, `O_CLOEXEC`,
    `SIGPIPE`, `F_SETPIPE_SZ`, `FIONREAD`, `posix_spawn`, `fork`'s `inc_fd_ref`
    for pipes and `flock`, `mknodat` errno rows, and an ext4 FIFO checked with
    host `e2fsck -fn`."""
    disk = copy_rootfs(tmp_path)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))

    start = len(m.output)
    m.send_line(f"linux {M8_IO} pipes")

    for check in (
        "busybox_pipeline",
        "pipe_buf_atomicity",
        "eof_fionread_and_sigpipe",
        "nonblock_and_setpipe_sz",
        "pipe_writev_and_faults",
        "blocked_sigpipe_and_writev",
        "proc_pipe_reopen_and_large_write",
        "dup_redirections",
        "fifo_open_rules_and_poll",
        "posix_spawn_cloexec",
        "fork_inc_fd_ref",
        "mknodat_and_ext4_fifo",
    ):
        m.expect(re.compile(rf"^ok {check}\r?$", re.MULTILINE), 30)

    m.expect(rf"linux: {re.escape(M8_IO)} exit=0 leaked_frames=-?\d+\n", 20)
    m.expect(r"lumen> ", 10)
    assert CRASH_BEGIN not in m.output[start:]

    run(m, "sync")
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS

    # Confirm the ext4 FIFO created (and the second one unlinked) on the rootfs
    # leave an e2fsck-clean ext4 image.
    e2fsck_check(disk)

    names = debugfs_names(disk, "/")
    assert "ext4-fifo-keep" in names
    assert "ext4-fifo-del" not in names
    stat = debugfs(disk, "stat /ext4-fifo-keep")
    assert "Type: FIFO" in stat, stat
    flags = re.search(r"Flags:\s+(0x[0-9a-fA-F]+)", stat)
    assert flags and int(flags[1], 16) & 0x80000 == 0, stat
    assert "Blockcount: 0" in stat, stat
    # imap gives the on-disk inode position; inspect all 60 i_block bytes,
    # including bytes debugfs's block listing may omit for special files.
    location = debugfs(disk, "imap /ext4-fifo-keep")
    match = re.search(r"block (\d+), offset (0x[0-9a-fA-F]+)", location)
    assert match, location
    stats = debugfs(disk, "stats")
    block_size = re.search(r"Block size:\s+(\d+)", stats)
    assert block_size, stats
    with disk.open("rb") as image:
        image.seek(int(match[1]) * int(block_size[1]) + int(match[2], 16) + 40)
        assert image.read(60) == bytes(60)


def test_pty_termios_and_job_control(boot, tmp_path):
    """C9: real PTY data, timers, process groups, session detach and hangup."""
    disk = copy_rootfs(tmp_path)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))
    start = len(m.output)
    program = "/usr/local/bin/m8_pty"
    m.send_line(f"linux {program}")
    for check in (
        "pty_data_and_timers",
        "pty_job_control_and_hangup",
        "pty_orphans_and_leader_exit",
    ):
        m.expect(re.compile(rf"^ok {check}\r?$", re.MULTILINE), 60)
    m.expect(rf"linux: {re.escape(program)} exit=0 leaked_frames=-?\d+\n", 30)
    m.expect(r"lumen> ", 10)
    assert CRASH_BEGIN not in m.output[start:]
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_console_ash_job_control(boot, tmp_path):
    """C10: ash owns the console, controls real jobs, and returns it to Lumen."""
    from lumen_harness.gui import type_confirmed
    from lumen_harness.screen import expect_screen

    disk = copy_rootfs(tmp_path)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))
    start = len(m.output)
    prompt = r"[~/][^\n]* # "
    m.send_line("linux /bin/busybox ash -i")
    m.expect(prompt, 30)

    def command(text, result):
        m.send_line(text)
        m.expect(re.compile(result, re.MULTILINE), 30)
        m.expect(prompt, 30)

    command("printf 'console-pipe\\n' | /bin/busybox tr a-z A-Z", r"^CONSOLE-PIPE\r?$")
    m.send_line("/bin/busybox ash -c 'printf \"BG_%s\\n\" READY; while :; do sleep 1; done' &")
    # The child can print after the prompt. Require its completed output line;
    # the split format keeps a partially echoed command from matching readiness.
    m.expect(re.compile(r"BG_READY\r?\n"), 30)
    command("jobs", r"Running.*ash -c")
    command("kill $!; wait $!; printf 'BG_DONE\\n'", r"^BG_DONE\r?$")

    m.send_line(
        "/bin/busybox ash -c 'trap \"echo FG_CONTINUED\" CONT; echo FG_READY; while :; do sleep 1; done'"
    )
    m.expect(re.compile(r"^FG_READY\r?$", re.MULTILINE), 30)
    m.send("\x1a")
    m.expect(r"Stopped", 30)
    m.expect(prompt, 30)
    command("jobs", r"Stopped.*ash -c")
    m.send_line("fg")
    m.expect(re.compile(r"^FG_CONTINUED\r?$", re.MULTILINE), 30)
    m.send("\x03")
    m.expect(prompt, 30)
    command("printf 'SHELL_ALIVE\\n'", r"^SHELL_ALIVE\r?$")

    m.send_line(
        "stty -echo; printf 'READ_READY\\n'; read -r value < /dev/tty; stty echo; printf 'TTY_READ:%s\\n' \"$value\""
    )
    m.expect(re.compile(r"^READ_READY\r?$", re.MULTILINE), 30)
    noecho = len(m.output)
    m.send("console-abx\x7fc\n")
    m.expect(re.compile(r"^TTY_READ:console-abc\r?$", re.MULTILINE), 30)
    m.expect(prompt, 30)
    assert "console-abx" not in m.output[noecho:]

    m.send_line(
        "stty -icanon -echo min 1 time 0; printf 'RAW_READY\\n'; dd bs=1 count=1 2>/dev/null | od -An -tu1; stty sane; printf 'RAW_DONE\\n'"
    )
    m.expect(re.compile(r"^RAW_READY\r?$", re.MULTILINE), 30)
    m.send("Q")
    m.expect(re.compile(r"^\s*81\r?$", re.MULTILINE), 30)
    m.expect(re.compile(r"^RAW_DONE\r?$", re.MULTILINE), 30)
    m.expect(prompt, 30)
    m.send_line("exit 0")
    m.expect(r"linux: /bin/busybox exit=0 leaked_frames=-?\d+\n", 30)
    m.expect(r"lumen> ", 10)
    assert run(m, "echo console-returned") == "console-returned\n"
    assert "can't access tty" not in m.output[start:]
    assert "job control turned off" not in m.output[start:]
    assert CRASH_BEGIN not in m.output[start:]

    # Serial is back at its kernel prompt, so each PS/2 key is confirmed by kbd.
    type_confirmed(
        m,
        'linux /bin/busybox ash -c \'echo VT_READY; read x < /dev/tty; printf "VT_READ:%s\\n" "$x"\'\n',
    )
    expect_screen(m, r"^VT_READY$")
    type_confirmed(m, "console-vt\n")
    expect_screen(m, r"^VT_READ:console-vt$")
    expect_screen(m, r"linux: /bin/busybox exit=0")
    type_confirmed(m, "echo vt-returned\n")
    expect_screen(m, r"^vt-returned$")
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_ptyrun_console_relay(boot, tmp_path):
    """#437: deterministic regression tests for `ptyrun`'s console relay mode.

    Runs `m8_pty ptyrun-relay` (bounded two-way backpressure while output is
    undrained, partial writes to stdout and master, failed stdout write
    reported after termios/flag cleanup rather than the child's status,
    `SIGPIPE` on a closed stdout reaching cleanup with child `SIGPIPE` reset to
    `SIG_DFL`, `SIGWINCH` resize forwarding from stdin's `TIOCGWINSZ` to
    master's `TIOCSWINSZ`, and exit-status/EOF forwarding), then runs `ptyrun`
    directly on the serial console and compares the console tty's `TCGETS`
    termios before and after to confirm restoration.
    """
    disk = copy_rootfs(tmp_path)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))
    start = len(m.output)
    program = "/usr/local/bin/m8_pty"
    m.send_line(f"linux {program} ptyrun-relay")
    for check in (
        "ptyrun_relay_two_way_backpressure",
        "ptyrun_relay_partial_writes",
        "ptyrun_relay_stdout_write_error_cleanup",
        "ptyrun_relay_sigpipe_reaches_cleanup",
        "ptyrun_relay_sigwinch_forwards_resize",
        "ptyrun_relay_exit_status_and_eof",
    ):
        match = m.expect(re.compile(rf"^(ok|FAIL) {check}[^\r\n]*\r?\n", re.MULTILINE), 60)
        assert match.group(1) == "ok", f"{match.group(0).strip()}\n{m.output[start:]}"
    m.expect(rf"linux: {re.escape(program)} exit=0 leaked_frames=-?\d+\n", 30)
    m.expect(r"lumen> ", 10)

    def read_console_termios() -> str:
        m.send_line(f"linux {program} termios")
        found = m.expect(
            re.compile(r"^(TERMIOS:[0-9a-f]{72}|FAIL termios[^\r\n]*)\r?\n", re.MULTILINE), 20
        )
        line = found.group(1)
        assert line.startswith("TERMIOS:"), line
        m.expect(rf"linux: {re.escape(program)} exit=0 leaked_frames=-?\d+\n", 20)
        m.expect(r"lumen> ", 10)
        return line.removeprefix("TERMIOS:")

    termios_before = read_console_termios()
    # Bytes 12..16 hold c_lflag; console must start cooked (non-zero) so raw=0 is observable.
    assert termios_before[24:32] != "00000000", termios_before

    # Interactive serial-console relay: console enters raw mode during the
    # relay, input reaches child over PTY, output returns over serial, non-zero
    # exit code propagates, and console tty termios is restored.
    m.send_line(f"linux /usr/local/bin/ptyrun {program} ptyrun-child console-echo")
    lflag_match = m.expect(re.compile(r"^RELAY_CONSOLE_LFLAG:(\d+)\r?\n", re.MULTILINE), 30)
    assert int(lflag_match.group(1)) == 0, lflag_match.group(0)
    m.expect(re.compile(r"^RELAY_CONSOLE_READY\r?$", re.MULTILINE), 30)
    m.send("hello-relay-console\n")
    m.expect(re.compile(r"^RELAY_GOT:hello-relay-console\r?$", re.MULTILINE), 30)
    m.expect(r"linux: /usr/local/bin/ptyrun exit=7 leaked_frames=-?\d+\n", 30)
    m.expect(r"lumen> ", 10)
    assert read_console_termios() == termios_before
    assert run(m, "echo relay-console-returned") == "relay-console-returned\n"
    assert CRASH_BEGIN not in m.output[start:]
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_eventfd_and_timerfd(boot, tmp_path):
    """M9 B6 (#477): ring-3 checks of `eventfd`/`eventfd2` and
    `timerfd_create`/`timerfd_settime`/`timerfd_gettime` (counter and semaphore
    modes, blocking/non-blocking reads and writes, overflow wait, `poll` masks
    and `POLLIN`/`POLLOUT` wakes with infinite timeout, one-shot and interval
    timers on `CLOCK_MONOTONIC`, `TFD_TIMER_ABSTIME` on `CLOCK_REALTIME`,
    `gettime` after disarm, `/proc/self/fd` anon names, and `EINTR`/`SA_RESTART`
    signal interruption)."""
    disk = copy_rootfs(tmp_path)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))
    start = len(m.output)
    program = "/usr/local/bin/m9_io"
    m.send_line(f"linux {program} evfd")
    for check in (
        "eventfd_counter_and_semaphore",
        "eventfd_blocking_and_overflow_wait",
        "eventfd_poll_masks",
        "timerfd_monotonic_oneshot_and_interval",
        "timerfd_realtime_abstime_and_poll",
        "signal_interruption",
    ):
        match = m.expect(re.compile(rf"^(ok|FAIL) {check}[^\r\n]*\r?\n", re.MULTILINE), 60)
        assert match.group(1) == "ok", f"{match.group(0).strip()}\n{m.output[start:]}"
    m.expect(rf"linux: {re.escape(program)} exit=0 leaked_frames=-?\d+\n", 30)
    m.expect(r"lumen> ", 10)
    assert CRASH_BEGIN not in m.output[start:]
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_epoll_edge_and_level_triggered(boot, tmp_path):
    """M9 B5 ring-3 check of `epoll`: LT, ET and `EPOLLONESHOT`; `epoll_ctl`
    errors in Linux's order and `EPOLLEXCLUSIVE`; `dup`, `fork` and
    `/proc/self/fd`'s `anon_inode:[eventpoll]`; nested epoll (five accepted,
    sixth and cycles `-ELOOP`) and `poll` on an epoll fd; `epoll_wait` and
    `epoll_pwait2` timeout floors; and `epoll_pwait`'s signal mask both for a
    signal pending before the call and one sent once the caller is seen
    blocked."""
    from lumen_harness.gui import confirmed_keys, type_confirmed
    from lumen_harness.screen import expect_screen, read_screen

    disk = copy_rootfs(tmp_path)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))
    start = len(m.output)
    program = "/usr/local/bin/m9_io"

    # Keep serial at its shell so ps can confirm each infinite waiter is
    # blocked before its producer is released on the VT.
    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {program} epoll\n")

    def blocked(pid):
        for _ in range(ATTEMPTS):
            ps_out = run(m, "ps")
            if re.search(rf"^\s*{pid}\s+\d+\s+{pid}\s+blocked\s", ps_out, re.MULTILINE):
                return
        raise AssertionError(f"epoll waiter {pid} never blocked: {ps_out}")

    for check in (
        "lt_et_and_oneshot",
        "epoll_ctl_errors_and_exclusive",
        "dup_fork_and_proc_fd",
        "nested_epoll_and_poll",
        "timeouts_and_pwait_pending",
        "pwait_restores_mask_on_success",
        "mixed_socket_eventfd_and_timerfd",  # C8 (#485)
    ):
        tag = {
            "dup_fork_and_proc_fd": "fork",
            "nested_epoll_and_poll": "nested",
            "mixed_socket_eventfd_and_timerfd": "mixed",
        }.get(check)
        if tag:
            ready = expect_screen(
                m, rf"^(?:epoll-wake: pid=(\d+) {tag}-ready|(FAIL {check}[^\n]*))$", 60
            )
            assert ready.group(1), ready.group(2)
            blocked(int(ready.group(1)))
            type_confirmed(m, "w\n")
        result = expect_screen(m, rf"^(ok|FAIL) {check}[^\n]*$", 60)
        assert result.group(1) == "ok", result.group(0)
    expect_screen(m, rf"linux: {re.escape(program)} exit=0", 30)

    # Confirm a signal sent ONCE the caller is observed blocked in `epoll_pwait`
    # interrupts it with `-EINTR` (even with `SA_RESTART`), delivers the
    # handler under the temporary mask, and restores the original mask.
    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {program} epoll-pwait-blocked\n")
    ready = expect_screen(m, r"^epoll-pwait: pid=(\d+) ready$", 30)
    pid = int(ready.group(1))

    blocked(pid)

    # The waiter is already confirmed blocked. Send once, then wait for the
    # handler and return on the VT; do not substitute repeated signals for a wake.
    sent = run(m, f"linux {program} send-sig {pid} 10", 30)
    assert "ok send_sig" in sent, sent
    result = expect_screen(m, r"^(ok|FAIL) epoll_pwait_blocked_signal[^\n]*$", 30)
    assert result.group(1) == "ok", result.group(0)
    screen = read_screen(m).text
    assert "FAIL" not in screen, screen
    expect_screen(m, rf"linux: {re.escape(program)} exit=0", 30)

    assert CRASH_BEGIN not in m.output[start:]
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


M10_IO_SOURCE = r"""
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <termios.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
static int file(void) {
    char name[]="/tmp/c2-XXXXXX";
    int fd=mkstemp(name); assert(fd>=0); assert(unlink(name)==0); return fd;
}
static void bytes(int fd, const char *expected, size_t n) {
    char buf[64]; assert(n<=sizeof(buf));
    assert(read(fd,buf,n)==(ssize_t)n); assert(!memcmp(buf,expected,n));
}
static volatile sig_atomic_t signals;
static void xfsz(int sig) { assert(sig==SIGXFSZ); ++signals; }
struct transfer { int in, out; size_t len; };
static void *splice_all(void *arg) {
    struct transfer *t=arg; size_t done=0;
    while (done<t->len) {
        ssize_t n=splice(t->in,0,t->out,0,t->len-done,0);
        assert(n>0); done+=(size_t)n;
    }
    return 0;
}
static void large_tcp(int client,int server,int *p) {
    size_t len=1<<20;
    assert(fcntl(p[1],F_SETPIPE_SZ,len)>=(int)len);
    char *sent=malloc(len), *got=malloc(len); assert(sent && got);
    for (size_t i=0;i<len;i++) sent[i]=(char)(i*17+3);
    assert(write(p[1],sent,len)==(ssize_t)len);
    int small=4096; assert(setsockopt(client,SOL_SOCKET,SO_SNDBUF,&small,sizeof(small))==0);
    struct transfer t={p[0],client,len}; pthread_t thread;
    assert(pthread_create(&thread,0,splice_all,&t)==0);
    size_t done=0;
    while(done<len) { ssize_t n=read(server,got+done,len-done); assert(n>0); done+=n; }
    assert(pthread_join(thread,0)==0); assert(!memcmp(sent,got,len));
    free(sent); free(got);
    /* Empty socket receive: producer and splicer run concurrently. The kernel
       ktest separately proves the splicer reached its blocked state. */
    t=(struct transfer){client,p[1],6};
    assert(pthread_create(&thread,0,splice_all,&t)==0);
    assert(write(server,"wake!!",6)==6);
    assert(pthread_join(thread,0)==0); bytes(p[0],"wake!!",6);
}
static void sendfile_edges(void) {
    int in=file(),out=file(); assert(write(in,"abcdefghij",10)==10);
    assert(lseek(in,0,SEEK_SET)==0); assert(lseek(out,LLONG_MAX-1,SEEK_SET)==LLONG_MAX-1);
    errno=0; assert(sendfile(out,in,0,10)==-1 && errno==EINVAL);
    struct stat st; assert(fstat(out,&st)==0 && st.st_size==0);
    assert(lseek(in,0,SEEK_CUR)==0);
    int self=file(); assert(write(self,"x",1)==1); off_t offset=0;
    assert(sendfile(self,self,&offset,0xa00000)==0xa00000 && offset==0xa00000);
    assert(fstat(self,&st)==0 && st.st_size==0xa00001); close(self);
    int master=posix_openpt(O_RDWR|O_NOCTTY); assert(master>=0);
    assert(grantpt(master)==0 && unlockpt(master)==0);
    int slave=open(ptsname(master),O_RDWR|O_NOCTTY); assert(slave>=0);
    offset=0; assert(sendfile(slave,in,&offset,10)==10); bytes(master,"abcdefghij",10);
    int console=open("/dev/console",O_WRONLY|O_NOCTTY); assert(console>=0);
    offset=0; assert(sendfile(console,in,&offset,10)==10); close(console);
    close(slave); close(master); close(in); close(out);
}
static void transfers(void) {
    int a[2],b[2],s[2]; assert(pipe(a)==0 && pipe(b)==0);
    int in=file(),out=file(); assert(write(in,"abcdef",6)==6);
    off_t p=0;
    assert(splice(in,&p,a[1],0,6,0)==6 && p==6);
    assert(lseek(in,0,SEEK_CUR)==6);
    assert(tee(a[0],b[1],6,SPLICE_F_NONBLOCK)==6);
    bytes(b[0],"abcdef",6);
    p=3; assert(splice(a[0],0,out,&p,4,0)==4 && p==7);
    bytes(a[0],"ef",2);
    assert(lseek(out,0,SEEK_CUR)==0);
    char got[16]={0}; assert(pread(out,got,7,0)==7);
    assert(!memcmp(got,"\0\0\0abcd",7));
    errno=0; assert(splice(a[0],0,a[1],0,1,0)==-1 && errno==EINVAL);
    errno=0; assert(tee(a[0],a[1],1,0)==-1 && errno==EINVAL);
    errno=0; assert(splice(a[0],0,b[1],0,1,SPLICE_F_NONBLOCK)==-1 && errno==EAGAIN);
    p=1; errno=0;
    assert(splice(a[0],0,out,&p,LLONG_MAX,SPLICE_F_NONBLOCK)==-1 && errno==EINVAL && p==1);
    off_t *ro=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(ro!=MAP_FAILED); *ro=0; assert(mprotect(ro,4096,PROT_READ)==0);
    errno=0; assert(splice(a[0],0,out,ro,1,SPLICE_F_NONBLOCK)==-1 && errno==EAGAIN);
    assert(*ro==0); assert(munmap(ro,4096)==0);
    p=LLONG_MAX; errno=0;
    assert(splice(in,&p,a[1],0,1,0)==-1 && errno==EINVAL);
    assert(lseek(in,0,SEEK_SET)==0);
    assert(splice(in,0,a[1],0,2,0)==2 && lseek(in,0,SEEK_CUR)==2);
    bytes(a[0],"ab",2);
    struct iovec v[2]={{"ABC",3},{"DEF",3}};
    assert(vmsplice(a[1],v,2,SPLICE_F_GIFT)==6);
    assert(splice(a[0],0,b[1],0,6,0)==6); bytes(b[0],"ABCDEF",6);
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);
    errno=0; assert(splice(s[0],0,a[1],0,1,SPLICE_F_NONBLOCK)==-1 && errno==EAGAIN);
    assert(fcntl(a[1],F_SETFL,O_NONBLOCK)==0);
    errno=0; assert(splice(s[0],0,a[1],0,1,0)==-1 && errno==EAGAIN);
    assert(fcntl(a[1],F_SETFL,0)==0);
    for (int kind=SOCK_DGRAM; kind<=SOCK_SEQPACKET; kind+=SOCK_SEQPACKET-SOCK_DGRAM) {
        int d[2]; assert(socketpair(AF_UNIX,kind,0,d)==0);
        assert(write(d[0],"one",3)==3 && write(d[0],"two",3)==3);
        assert(splice(d[1],0,a[1],0,3,0)==3); bytes(a[0],"one",3);
        assert(splice(d[1],0,a[1],0,6,0)==3); bytes(a[0],"two",3);
        close(d[0]); close(d[1]);
    }
    off_t invalid=0; errno=0;
    assert(splice(a[0],0,s[0],&invalid,1,SPLICE_F_NONBLOCK)==-1 && errno==EINVAL);
    errno=0; assert(splice(s[0],&invalid,a[1],0,1,SPLICE_F_NONBLOCK)==-1 && errno==EINVAL);
    int zero=open("/dev/zero",O_RDONLY); assert(zero>=0);
    assert(splice(zero,0,a[1],0,4,0)==4); bytes(a[0],"\0\0\0\0",4); close(zero);
    assert(write(a[1],"socket",6)==6);
    assert(splice(a[0],0,s[0],0,6,0)==6); bytes(s[1],"socket",6);
    assert(write(s[1],"return",6)==6);
    assert(splice(s[0],0,a[1],0,6,0)==6); bytes(a[0],"return",6);
    int listener=socket(AF_INET,SOCK_STREAM,0),client=socket(AF_INET,SOCK_STREAM,0);
    assert(listener>=0 && client>=0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
    assert(bind(listener,(struct sockaddr *)&addr,sizeof(addr))==0 && listen(listener,1)==0);
    socklen_t addrlen=sizeof(addr);
    assert(getsockname(listener,(struct sockaddr *)&addr,&addrlen)==0);
    assert(connect(client,(struct sockaddr *)&addr,sizeof(addr))==0);
    int server=accept(listener,0,0); assert(server>=0);
    assert(write(a[1],"tcp-out",7)==7);
    assert(splice(a[0],0,client,0,4096,0)==7); bytes(server,"tcp-out",7);
    assert(write(server,"tcp-in",6)==6);
    assert(splice(client,0,a[1],0,6,0)==6); bytes(a[0],"tcp-in",6);
    large_tcp(client,server,a);
    close(server); close(client); close(listener);
    int udp=socket(AF_INET,SOCK_DGRAM,0),udp_peer=socket(AF_INET,SOCK_DGRAM,0);
    assert(udp>=0 && udp_peer>=0); addr.sin_port=0;
    assert(bind(udp_peer,(struct sockaddr *)&addr,sizeof(addr))==0);
    addrlen=sizeof(addr); assert(getsockname(udp_peer,(struct sockaddr *)&addr,&addrlen)==0);
    assert(connect(udp,(struct sockaddr *)&addr,sizeof(addr))==0);
    char packet[8192],reply[8192]; memset(packet,23,sizeof(packet));
    assert(write(a[1],packet,sizeof(packet))==(ssize_t)sizeof(packet));
    assert(splice(a[0],0,udp,0,sizeof(packet),0)==(ssize_t)sizeof(packet));
    assert(recv(udp_peer,reply,sizeof(reply),0)==(ssize_t)sizeof(reply));
    assert(!memcmp(packet,reply,sizeof(packet)));
    assert(write(udp,"input",5)==5);
    assert(splice(udp_peer,0,a[1],0,16,0)==5); bytes(a[0],"input",5);
    int datagram=file(); assert(write(datagram,packet,sizeof(packet))==(ssize_t)sizeof(packet));
    off_t datapos=0; assert(sendfile(udp,datagram,&datapos,1024)==1024);
    assert(recv(udp_peer,reply,sizeof(reply),MSG_DONTWAIT)==1024);
    assert(!memcmp(packet,reply,1024)); close(datagram); close(udp); close(udp_peer);
    p=0; assert(sendfile(a[1],in,&p,6)==6 && p==6); bytes(a[0],"abcdef",6);
    p=LLONG_MAX; errno=0; assert(sendfile(out,in,&p,1)==-1 && errno==EINVAL);
    assert(lseek(in,0,SEEK_SET)==0); assert(sendfile(in,in,0,6)==6);
    assert(lseek(in,0,SEEK_CUR)==6);
    off_t q=0; p=0;
    assert(copy_file_range(in,&p,out,&q,6,0)==6 && p==6 && q==6);
    assert(pread(out,got,6,0)==6 && !memcmp(got,"abcdef",6));
    int cross=open("/dev/shm/c2-cross",O_CREAT|O_RDWR|O_TRUNC,0600); assert(cross>=0);
    errno=0; assert(copy_file_range(in,0,cross,0,1,0)==-1 && errno==EXDEV);
    assert(close(cross)==0 && unlink("/dev/shm/c2-cross")==0);
    /* Fill a non-O_NONBLOCK pipe. SPLICE_F_NONBLOCK must independently win. */
    int cap=fcntl(b[1],F_GETPIPE_SZ); assert(cap>0);
    char *fill=malloc(cap); assert(fill); memset(fill,7,cap);
    assert(write(b[1],fill,cap)==cap); free(fill);
    p=0; errno=0; assert(splice(in,&p,b[1],0,6,SPLICE_F_NONBLOCK)==-1 && errno==EAGAIN && p==0);
    assert(read(b[0],got,2)==2);
    errno=0; assert(splice(in,&p,b[1],0,6,SPLICE_F_NONBLOCK)==-1 && errno==EAGAIN && p==0);
    errno=0; assert(vmsplice(b[1],v,2,SPLICE_F_NONBLOCK)==-1 && errno==EAGAIN);
    assert(write(a[1],"X",1)==1);
    errno=0; assert(tee(a[0],b[1],1,SPLICE_F_NONBLOCK)==-1 && errno==EAGAIN);
    bytes(a[0],"X",1);
    int nullfd=open("/dev/null",O_WRONLY); assert(nullfd>=0);
    assert(write(a[1],"discard",7)==7);
    assert(splice(a[0],0,nullfd,0,7,0)==7); close(nullfd);
    assert(write(a[1],"123456",6)==6);
    struct rlimit old,lim; assert(getrlimit(RLIMIT_FSIZE,&old)==0); lim=old; lim.rlim_cur=3;
    assert(signal(SIGXFSZ,xfsz)!=SIG_ERR); assert(setrlimit(RLIMIT_FSIZE,&lim)==0);
    p=0; assert(splice(a[0],0,out,&p,6,0)==3 && p==3 && signals==0);
    bytes(a[0],"456",3);
    assert(setrlimit(RLIMIT_FSIZE,&old)==0);
    close(in); close(out); close(a[0]); close(a[1]); close(b[0]); close(b[1]); close(s[0]); close(s[1]);
}
static void vectors(void) {
    int fd=file(); char a[]="ab",b[]="cdef",got[32];
    struct iovec v[2]={{a,2},{b,4}};
    assert(syscall(SYS_pwritev,fd,v,2,5L,0L)==6);
    assert(lseek(fd,0,SEEK_CUR)==0);
    memset(a,0,2); memset(b,0,4);
    assert(syscall(SYS_preadv,fd,v,2,5L,0L)==6);
    assert(!memcmp(a,"ab",2) && !memcmp(b,"cdef",4));
    assert(syscall(SYS_pwritev2,fd,v,2,-1L,0L,0L)==6);
    assert(lseek(fd,0,SEEK_CUR)==6);
    assert(lseek(fd,0,SEEK_SET)==0);
    assert(syscall(SYS_preadv2,fd,v,2,-1L,0L,0L)==6);
    assert(lseek(fd,0,SEEK_CUR)==6);
    for (long flags=1; flags<=7; ++flags) {
        assert(syscall(SYS_pwritev2,fd,v,2,0L,0L,flags)==6);
        assert(syscall(SYS_preadv2,fd,v,2,0L,0L,flags)==6);
    }
    errno=0; assert(syscall(SYS_pwritev2,fd,v,2,0L,0L,0x80000000L)==-1 && errno==EOPNOTSUPP);
    errno=0; assert(syscall(SYS_preadv,fd,v,2,-1L,0L)==-1 && errno==EINVAL);
    assert(fallocate(fd,0,0,9000)==0);
    struct stat st; assert(fstat(fd,&st)==0 && st.st_size==9000);
    assert(lseek(fd,0,SEEK_CUR)==6);
    assert(pread(fd,got,6,0)==6 && !memcmp(got,"abcdef",6));
    assert(pread(fd,got,sizeof(got),11)==sizeof(got));
    for (size_t i=0;i<sizeof(got);++i) assert(got[i]==0);
    assert(fallocate(fd,0,0,2)==0 && fstat(fd,&st)==0 && st.st_size==9000);
    errno=0; assert(fallocate(fd,FALLOC_FL_KEEP_SIZE,0,1)==-1 && errno==EOPNOTSUPP);
    errno=0; assert(fallocate(fd,0,LLONG_MAX,1)==-1 && errno==EFBIG);
    struct rlimit old,lim; assert(getrlimit(RLIMIT_FSIZE,&old)==0); lim=old; lim.rlim_cur=3;
    assert(signal(SIGXFSZ,xfsz)!=SIG_ERR); assert(setrlimit(RLIMIT_FSIZE,&lim)==0);
    assert(syscall(SYS_pwritev,fd,v,2,0L,0L)==3 && signals==0);
    errno=0; assert(syscall(SYS_pwritev,fd,v,2,3L,0L)==-1 && errno==EFBIG && signals==1);
    errno=0; assert(fallocate(fd,0,0,10000)==-1 && errno==EFBIG && signals==2);
    assert(setrlimit(RLIMIT_FSIZE,&old)==0);
    close(fd);
}
int main(int argc,char **argv) {
    assert(argc==2);
    if (!strcmp(argv[1],"splice")) { transfers(); sendfile_edges(); } else vectors();
    puts("M10_IO_OK"); return 0;
}
"""


def _run_m10_io(boot, tmp_path, mode):
    import os
    import subprocess

    from lumen_harness import BUILD_DIR

    source = tmp_path / "m10_io.c"
    binary = tmp_path / "m10_io"
    source.write_text(M10_IO_SOURCE)
    subprocess.run(
        [str(BUILD_DIR / "deps/zig/zig"), "cc", "-target", "x86_64-linux-musl",
         "-static", "-pthread", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)],
        env={**os.environ, "ZIG_GLOBAL_CACHE_DIR": str(tmp_path / "cache"),
             "ZIG_LOCAL_CACHE_DIR": str(tmp_path / "local")},
        check=True,
    )  # fmt: skip
    disk = copy_rootfs(tmp_path)
    debugfs(disk, f'write "{binary}" /m10_io', write=True)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))
    out = run(m, f"linux /m10_io {mode}", 180)
    assert "M10_IO_OK" in out, out
    assert re.search(r"linux: /m10_io exit=0 leaked_frames=-?\d+\b", out), out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_splice_tee_sendfile_copy_file_range(boot, tmp_path):
    """Check bytes, offsets, socket directions, nonblocking pressure and limits."""
    _run_m10_io(boot, tmp_path, "splice")


def test_preadv_pwritev_fallocate(boot, tmp_path):
    """Check vector offsets, v2 position updates, zero extension and SIGXFSZ."""
    _run_m10_io(boot, tmp_path, "vectors")


M10_INOTIFY_SOURCE = r"""
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

struct ev_rec {
    int wd;
    uint32_t mask;
    uint32_t cookie;
    char name[64];
};

static size_t read_all_events(int ifd, struct ev_rec *out, size_t max_out) {
    _Alignas(struct inotify_event) unsigned char buf[4096];
    size_t count = 0;
    for (;;) {
        ssize_t n = read(ifd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EAGAIN) break;
            assert(!"unexpected read error");
        }
        assert(n > 0);
        size_t off = 0;
        while (off < (size_t)n) {
            assert(off + sizeof(struct inotify_event) <= (size_t)n);
            struct inotify_event ev;
            memcpy(&ev, buf + off, sizeof(ev));
            assert((ev.len % sizeof(struct inotify_event)) == 0);
            assert(off + sizeof(ev) + ev.len <= (size_t)n);
            assert(count < max_out);
            out[count].wd = ev.wd;
            out[count].mask = ev.mask;
            out[count].cookie = ev.cookie;
            out[count].name[0] = '\0';
            if (ev.len > 0) {
                const char *nm = (const char *)(buf + off + sizeof(ev));
                size_t slen = strnlen(nm, ev.len);
                assert(slen < sizeof(out[count].name));
                memcpy(out[count].name, nm, slen);
                out[count].name[slen] = '\0';
            }
            count++;
            off += sizeof(ev) + ev.len;
        }
    }
    return count;
}

static void check_ev(const struct ev_rec *e, int wd, uint32_t mask, const char *name) {
    assert(e->wd == wd);
    assert(e->mask == mask);
    assert(strcmp(e->name, name) == 0);
}

static void read_sysctl_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, buf, cap - 1);
    assert(n > 0);
    buf[n] = '\0';
    assert(close(fd) == 0);
}

static unsigned long read_sysctl_ul(const char *path) {
    char buf[64];
    read_sysctl_str(path, buf, sizeof(buf));
    char *end = NULL;
    unsigned long v = strtoul(buf, &end, 10);
    assert(end != buf && (*end == '\n' || *end == '\0'));
    return v;
}

static void write_sysctl_ul(const char *path, unsigned long val) {
    char buf[64];
    int len = snprintf(buf, sizeof(buf), "%lu\n", val);
    assert(len > 0 && (size_t)len < sizeof(buf));
    int fd = open(path, O_WRONLY | O_TRUNC);
    assert(fd >= 0);
    assert(write(fd, buf, (size_t)len) == len);
    assert(close(fd) == 0);
}

static void test_init_and_fd_semantics(void) {
    errno = 0;
    assert(inotify_init1(1) == -1 && errno == EINVAL);

    /* Linux validates mask (EINVAL) before fd (EBADF). */
    errno = 0;
    assert(inotify_add_watch(-1, "/tmp", 0) == -1 && errno == EINVAL);
    errno = 0;
    assert(inotify_add_watch(-1, "/tmp", IN_OPEN) == -1 && errno == EBADF);

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    assert(ifd >= 0);
    assert((fcntl(ifd, F_GETFD) & FD_CLOEXEC) != 0);
    assert((fcntl(ifd, F_GETFL) & O_NONBLOCK) != 0);

    char fdpath[64], target[64];
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", ifd);
    ssize_t tlen = readlink(fdpath, target, sizeof(target) - 1);
    assert(tlen > 0);
    target[tlen] = '\0';
    assert(strcmp(target, "anon_inode:inotify") == 0);

    char dummy[32];
    errno = 0;
    assert(write(ifd, "x", 1) == -1 && errno == EBADF);
    errno = 0;
    assert(read(ifd, dummy, sizeof(dummy)) == -1 && errno == EAGAIN);
    assert(lseek(ifd, 0, SEEK_CUR) == 0);
    errno = 0;
    assert(pread(ifd, dummy, sizeof(dummy), 0) == -1 && errno == ESPIPE);

    assert(close(ifd) == 0);
    puts("ok init_and_fd_semantics");
}

/* Measured Linux v6.12 sequences A-K plus utimensat, named FIFO, and execve. */
static void test_measured_sequences(const char *root, const char *label) {
    char d[128], dir_a[160], dir_b[160], p1[192], p2[192], p_fifo[192];
    snprintf(d, sizeof(d), "%s/seq", root);
    snprintf(dir_a, sizeof(dir_a), "%s/A", d);
    snprintf(dir_b, sizeof(dir_b), "%s/B", d);
    assert(mkdir(root, 0755) == 0);
    assert(mkdir(d, 0755) == 0);
    assert(mkdir(dir_a, 0755) == 0);
    assert(mkdir(dir_b, 0755) == 0);

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    assert(ifd >= 0);
    int wd_d = inotify_add_watch(ifd, d, IN_ALL_EVENTS);
    assert(wd_d > 0);
    struct ev_rec evs[32];

    /* Case A: rename src over existing vic (watch d, src, vic):
     * d:MOVED_FROM(src); d:MOVED_TO(vic); vic:ATTRIB; src:MOVE_SELF; vic:DELETE_SELF; vic:IGNORED */
    snprintf(p1, sizeof(p1), "%s/src", d);
    snprintf(p2, sizeof(p2), "%s/vic", d);
    int f = open(p1, O_WRONLY | O_CREAT, 0644);
    assert(f >= 0 && close(f) == 0);
    f = open(p2, O_WRONLY | O_CREAT, 0644);
    assert(f >= 0 && close(f) == 0);
    (void)read_all_events(ifd, evs, 32);
    int wd_src = inotify_add_watch(ifd, p1, IN_ALL_EVENTS);
    int wd_vic = inotify_add_watch(ifd, p2, IN_ALL_EVENTS);
    assert(wd_src > 0 && wd_vic > 0);
    assert(rename(p1, p2) == 0);
    size_t n = read_all_events(ifd, evs, 32);
    assert(n == 6);
    check_ev(&evs[0], wd_d, IN_MOVED_FROM, "src");
    assert(evs[0].cookie != 0);
    check_ev(&evs[1], wd_d, IN_MOVED_TO, "vic");
    assert(evs[1].cookie == evs[0].cookie);
    check_ev(&evs[2], wd_vic, IN_ATTRIB, "");
    check_ev(&evs[3], wd_src, IN_MOVE_SELF, "");
    check_ev(&evs[4], wd_vic, IN_DELETE_SELF, "");
    check_ev(&evs[5], wd_vic, IN_IGNORED, "");

    /* Case D: open(vic, O_WRONLY|O_TRUNC); close (watch d, vic):
     * d:OPEN(vic); vic:OPEN; d:MODIFY(vic); vic:MODIFY; d:CLOSE_WRITE(vic); vic:CLOSE_WRITE */
    f = open(p2, O_WRONLY | O_TRUNC);
    assert(f >= 0 && close(f) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 6);
    check_ev(&evs[0], wd_d, IN_OPEN, "vic");
    check_ev(&evs[1], wd_src, IN_OPEN, "");
    check_ev(&evs[2], wd_d, IN_MODIFY, "vic");
    check_ev(&evs[3], wd_src, IN_MODIFY, "");
    check_ev(&evs[4], wd_d, IN_CLOSE_WRITE, "vic");
    check_ev(&evs[5], wd_src, IN_CLOSE_WRITE, "");

    /* Case E: append-write (watch d, vic): parent before child for OPEN, MODIFY, CLOSE_WRITE. */
    f = open(p2, O_WRONLY | O_APPEND);
    assert(f >= 0 && write(f, "hi", 2) == 2 && close(f) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 6);
    check_ev(&evs[0], wd_d, IN_OPEN, "vic");
    check_ev(&evs[1], wd_src, IN_OPEN, "");
    check_ev(&evs[2], wd_d, IN_MODIFY, "vic");
    check_ev(&evs[3], wd_src, IN_MODIFY, "");
    check_ev(&evs[4], wd_d, IN_CLOSE_WRITE, "vic");
    check_ev(&evs[5], wd_src, IN_CLOSE_WRITE, "");

    /* Case K: chown(vic, -1, -1) -> no event. */
    assert(chown(p2, (uid_t)-1, (gid_t)-1) == 0);
    assert(read_all_events(ifd, evs, 32) == 0);

    /* utimensat: atime-only -> IN_ACCESS, mtime-only -> IN_MODIFY, both -> IN_ATTRIB. */
    struct timespec ts_a[2] = {{1700000001, 0}, {0, UTIME_OMIT}};
    struct timespec ts_m[2] = {{0, UTIME_OMIT}, {1700000002, 0}};
    struct timespec ts_b[2] = {{1700000003, 0}, {1700000004, 0}};
    assert(utimensat(AT_FDCWD, p2, ts_a, 0) == 0);
    assert(utimensat(AT_FDCWD, p2, ts_m, 0) == 0);
    assert(utimensat(AT_FDCWD, p2, ts_b, 0) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 6);
    check_ev(&evs[0], wd_d, IN_ACCESS, "vic");
    check_ev(&evs[1], wd_src, IN_ACCESS, "");
    check_ev(&evs[2], wd_d, IN_MODIFY, "vic");
    check_ev(&evs[3], wd_src, IN_MODIFY, "");
    check_ev(&evs[4], wd_d, IN_ATTRIB, "vic");
    check_ev(&evs[5], wd_src, IN_ATTRIB, "");

    /* Case B: unlink unopened file (watch d, vic):
     * vic:ATTRIB; vic:DELETE_SELF; vic:IGNORED; d:DELETE(vic) */
    assert(unlink(p2) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 4);
    check_ev(&evs[0], wd_src, IN_ATTRIB, "");
    check_ev(&evs[1], wd_src, IN_DELETE_SELF, "");
    check_ev(&evs[2], wd_src, IN_IGNORED, "");
    check_ev(&evs[3], wd_d, IN_DELETE, "vic");

    /* Cases C & G: rmdir sub (watch d, sub):
     * sub:DELETE_SELF; sub:IGNORED; d:DELETE|ISDIR(sub) (NO IN_ISDIR on self events). */
    snprintf(p1, sizeof(p1), "%s/sub", d);
    assert(mkdir(p1, 0755) == 0);
    (void)read_all_events(ifd, evs, 32);
    int wd_sub = inotify_add_watch(ifd, p1, IN_ALL_EVENTS);
    assert(wd_sub > 0);
    assert(rmdir(p1) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 3);
    check_ev(&evs[0], wd_sub, IN_DELETE_SELF, "");
    check_ev(&evs[1], wd_sub, IN_IGNORED, "");
    check_ev(&evs[2], wd_d, IN_DELETE | IN_ISDIR, "sub");

    /* Cases F & H: rename dir s over empty dir v (watch d, s, v):
     * d:MOVED_FROM|ISDIR(s); d:MOVED_TO|ISDIR(v); v:ATTRIB|ISDIR; s:MOVE_SELF; v:DELETE_SELF; v:IGNORED */
    snprintf(p1, sizeof(p1), "%s/ds", d);
    snprintf(p2, sizeof(p2), "%s/dv", d);
    assert(mkdir(p1, 0755) == 0);
    assert(mkdir(p2, 0755) == 0);
    (void)read_all_events(ifd, evs, 32);
    int wd_ds = inotify_add_watch(ifd, p1, IN_ALL_EVENTS);
    int wd_dv = inotify_add_watch(ifd, p2, IN_ALL_EVENTS);
    assert(wd_ds > 0 && wd_dv > 0);
    assert(rename(p1, p2) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 6);
    check_ev(&evs[0], wd_d, IN_MOVED_FROM | IN_ISDIR, "ds");
    assert(evs[0].cookie != 0);
    check_ev(&evs[1], wd_d, IN_MOVED_TO | IN_ISDIR, "dv");
    assert(evs[1].cookie == evs[0].cookie);
    check_ev(&evs[2], wd_dv, IN_ATTRIB | IN_ISDIR, "");
    check_ev(&evs[3], wd_ds, IN_MOVE_SELF, "");
    check_ev(&evs[4], wd_dv, IN_DELETE_SELF, "");
    check_ev(&evs[5], wd_dv, IN_IGNORED, "");
    assert(rmdir(p2) == 0);
    (void)read_all_events(ifd, evs, 32);

    /* Case I: fd=open(A/f, O_WRONLY); rename(A/f, B/g); write(fd); close(fd) (watch A, B):
     * A:OPEN(f); A:MOVED_FROM(f); B:MOVED_TO(g); B:MODIFY(g); B:CLOSE_WRITE(g) */
    int wd_a = inotify_add_watch(ifd, dir_a, IN_ALL_EVENTS);
    int wd_b = inotify_add_watch(ifd, dir_b, IN_ALL_EVENTS);
    assert(wd_a > 0 && wd_b > 0);
    snprintf(p1, sizeof(p1), "%s/f", dir_a);
    snprintf(p2, sizeof(p2), "%s/g", dir_b);
    f = open(p1, O_WRONLY | O_CREAT, 0644);
    assert(f >= 0 && close(f) == 0);
    (void)read_all_events(ifd, evs, 32);

    f = open(p1, O_WRONLY);
    assert(f >= 0);
    assert(rename(p1, p2) == 0);
    assert(write(f, "ok", 2) == 2);
    assert(close(f) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 5);
    check_ev(&evs[0], wd_a, IN_OPEN, "f");
    check_ev(&evs[1], wd_a, IN_MOVED_FROM, "f");
    assert(evs[1].cookie != 0);
    check_ev(&evs[2], wd_b, IN_MOVED_TO, "g");
    assert(evs[2].cookie == evs[1].cookie);
    check_ev(&evs[3], wd_b, IN_MODIFY, "g");
    check_ev(&evs[4], wd_b, IN_CLOSE_WRITE, "g");

    /* Hard link opened at the old name after a rename keeps its own name while
     * the pre-rename fd follows the renamed path. */
    assert(rename(p2, p1) == 0);
    (void)read_all_events(ifd, evs, 32);
    f = open(p1, O_WRONLY);
    assert(f >= 0);
    assert(rename(p1, p2) == 0);
    assert(link(p2, p1) == 0);
    int f_hl = open(p1, O_WRONLY);
    assert(f_hl >= 0);
    (void)read_all_events(ifd, evs, 32);
    assert(write(f_hl, "1", 1) == 1 && close(f_hl) == 0);
    assert(write(f, "2", 1) == 1 && close(f) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 4);
    check_ev(&evs[0], wd_a, IN_MODIFY, "f");
    check_ev(&evs[1], wd_a, IN_CLOSE_WRITE, "f");
    check_ev(&evs[2], wd_b, IN_MODIFY, "g");
    check_ev(&evs[3], wd_b, IN_CLOSE_WRITE, "g");
    assert(unlink(p1) == 0);
    assert(unlink(p2) == 0);
    (void)read_all_events(ifd, evs, 32);

    /* Named FIFO read/write emit IN_MODIFY and IN_ACCESS (parent before child). */
    snprintf(p_fifo, sizeof(p_fifo), "%s/fifo", d);
    assert(mkfifo(p_fifo, 0644) == 0);
    int wd_fifo = inotify_add_watch(ifd, p_fifo, IN_ALL_EVENTS);
    assert(wd_fifo > 0);
    (void)read_all_events(ifd, evs, 32);
    int fr = open(p_fifo, O_RDONLY | O_NONBLOCK);
    int fw = open(p_fifo, O_WRONLY | O_NONBLOCK);
    assert(fr >= 0 && fw >= 0);
    (void)read_all_events(ifd, evs, 32);
    assert(write(fw, "abc", 3) == 3);
    char fbuf[4];
    assert(read(fr, fbuf, 3) == 3);
    n = read_all_events(ifd, evs, 32);
    assert(n == 4);
    check_ev(&evs[0], wd_d, IN_MODIFY, "fifo");
    check_ev(&evs[1], wd_fifo, IN_MODIFY, "");
    check_ev(&evs[2], wd_d, IN_ACCESS, "fifo");
    check_ev(&evs[3], wd_fifo, IN_ACCESS, "");
    assert(close(fw) == 0 && close(fr) == 0);
    assert(unlink(p_fifo) == 0);
    (void)read_all_events(ifd, evs, 32);

    assert(close(ifd) == 0);
    assert(rmdir(dir_b) == 0);
    assert(rmdir(dir_a) == 0);
    assert(rmdir(d) == 0);
    assert(rmdir(root) == 0);
    printf("ok measured_sequences_%s\n", label);
}

static void test_fs_lifecycle(const char *root, const char *label) {
    char d1[128], d2[128], p_f[160], p_f2[160], p_g[160], p_sub[160];
    snprintf(d1, sizeof(d1), "%s/d1", root);
    snprintf(d2, sizeof(d2), "%s/d2", root);
    snprintf(p_f, sizeof(p_f), "%s/f", d1);
    snprintf(p_f2, sizeof(p_f2), "%s/f2", d2);
    snprintf(p_g, sizeof(p_g), "%s/g", d1);
    snprintf(p_sub, sizeof(p_sub), "%s/sub", d1);

    assert(mkdir(root, 0755) == 0);
    assert(mkdir(d1, 0755) == 0);
    assert(mkdir(d2, 0755) == 0);

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    assert(ifd >= 0);

    /* Watch d1 with IN_ALL_EVENTS and d2 with Node's fs.watch mask 0xfc6. */
    uint32_t node_mask = IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO
                       | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF;
    assert(node_mask == 0xfc6U);
    int wd1 = inotify_add_watch(ifd, d1, IN_ALL_EVENTS);
    int wd2 = inotify_add_watch(ifd, d2, node_mask);
    assert(wd1 > 0 && wd2 > 0 && wd1 != wd2);

    /* Create, write, read, chmod, utimensat, ftruncate, close. */
    int fd = open(p_f, O_RDWR | O_CREAT, 0644);
    assert(fd >= 0);
    assert(write(fd, "hello", 5) == 5);
    char rbuf[8];
    assert(pread(fd, rbuf, 5, 0) == 5);
    assert(fchmod(fd, 0600) == 0);
    struct timespec ts[2] = {{1700000000, 0}, {1700000000, 0}};
    assert(utimensat(AT_FDCWD, p_f, ts, 0) == 0);
    assert(ftruncate(fd, 2) == 0);
    assert(close(fd) == 0);

    struct ev_rec evs[32];
    size_t n = read_all_events(ifd, evs, 32);
    /* Consecutive IN_ATTRIB from fchmod + utimensat merge when identical. */
    assert(n == 7);
    uint32_t expected[7] = {
        IN_CREATE, IN_OPEN, IN_MODIFY, IN_ACCESS, IN_ATTRIB, IN_MODIFY, IN_CLOSE_WRITE
    };
    for (size_t i = 0; i < 7; i++) {
        check_ev(&evs[i], wd1, expected[i], "f");
    }

    /* Read-only open/close produces IN_OPEN + IN_CLOSE_NOWRITE. */
    int ro = open(p_f, O_RDONLY);
    assert(ro >= 0);
    assert(close(ro) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 2 && evs[0].mask == IN_OPEN && evs[1].mask == IN_CLOSE_NOWRITE);

    /* Cross-dir rename over an existing watched target (Linux order: vic ATTRIB before src MOVE_SELF). */
    int vf = open(p_f2, O_RDWR | O_CREAT, 0644);
    assert(vf >= 0 && close(vf) == 0);
    (void)read_all_events(ifd, evs, 32);

    int wd_src = inotify_add_watch(ifd, p_f, IN_ALL_EVENTS);
    int wd_vic = inotify_add_watch(ifd, p_f2, IN_ALL_EVENTS);
    assert(wd_src > 0 && wd_vic > 0);
    assert(rename(p_f, p_f2) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 6);
    check_ev(&evs[0], wd1, IN_MOVED_FROM, "f");
    assert(evs[0].cookie != 0);
    check_ev(&evs[1], wd2, IN_MOVED_TO, "f2");
    assert(evs[1].cookie == evs[0].cookie);
    check_ev(&evs[2], wd_vic, IN_ATTRIB, "");
    check_ev(&evs[3], wd_src, IN_MOVE_SELF, "");
    check_ev(&evs[4], wd_vic, IN_DELETE_SELF, "");
    check_ev(&evs[5], wd_vic, IN_IGNORED, "");

    /* Open-unlinked file keeps watch until last close. */
    int ofd = open(p_f2, O_RDWR);
    assert(ofd >= 0);
    (void)read_all_events(ifd, evs, 32);
    assert(unlink(p_f2) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 2);
    check_ev(&evs[0], wd_src, IN_ATTRIB, "");
    check_ev(&evs[1], wd2, IN_DELETE, "f2");
    assert(write(ofd, "ab", 2) == 2);
    assert(close(ofd) == 0);
    n = read_all_events(ifd, evs, 32);
    size_t src_k = 0;
    uint32_t src_got[8];
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_src && src_k < 8) src_got[src_k++] = evs[i].mask;
    }
    assert(src_k == 4 && src_got[0] == IN_MODIFY && src_got[1] == IN_CLOSE_WRITE
           && src_got[2] == IN_DELETE_SELF && src_got[3] == IN_IGNORED);

    /* Mapped-and-unlinked file defers BOTH IN_CLOSE_WRITE and IN_DELETE_SELF+IN_IGNORED
     * past close(fd) until munmap (after writes through the mapping). */
    int mfd = open(p_g, O_RDWR | O_CREAT, 0644);
    assert(mfd >= 0);
    assert(write(mfd, "page", 4) == 4);
    int wd_g = inotify_add_watch(ifd, p_g, IN_ALL_EVENTS);
    assert(wd_g > 0);
    void *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    assert(map != MAP_FAILED);
    (void)read_all_events(ifd, evs, 32);
    assert(close(mfd) == 0);
    /* Active mapping still holds the open description -> no IN_CLOSE_WRITE yet. */
    assert(read_all_events(ifd, evs, 32) == 0);
    ((volatile char *)map)[0] = 'Z';
    assert(unlink(p_g) == 0);
    n = read_all_events(ifd, evs, 32);
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == wd_g) assert((evs[i].mask & (IN_CLOSE_WRITE | IN_DELETE_SELF | IN_IGNORED)) == 0);
    }
    assert(munmap(map, 4096) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 4);
    check_ev(&evs[0], wd1, IN_CLOSE_WRITE, "g");
    check_ev(&evs[1], wd_g, IN_CLOSE_WRITE, "");
    check_ev(&evs[2], wd_g, IN_DELETE_SELF, "");
    check_ev(&evs[3], wd_g, IN_IGNORED, "");

    /* mkdir + rmdir emits DELETE_SELF + IGNORED on subdir BEFORE DELETE|ISDIR on parent. */
    assert(mkdir(p_sub, 0755) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 1);
    check_ev(&evs[0], wd1, IN_CREATE | IN_ISDIR, "sub");
    int wd_sub = inotify_add_watch(ifd, p_sub, IN_ALL_EVENTS);
    assert(wd_sub > 0);
    assert(rmdir(p_sub) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 3);
    check_ev(&evs[0], wd_sub, IN_DELETE_SELF, "");
    check_ev(&evs[1], wd_sub, IN_IGNORED, "");
    check_ev(&evs[2], wd1, IN_DELETE | IN_ISDIR, "sub");

    assert(close(ifd) == 0);
    assert(rmdir(d2) == 0);
    assert(rmdir(d1) == 0);
    assert(rmdir(root) == 0);
    printf("ok fs_lifecycle_%s\n", label);
}

static void test_flags_poll_readv_and_exec(void) {
    const char *dir = "/tmp/m10_ino_flags";
    const char *file = "/tmp/m10_ino_flags/a";
    const char *file_b = "/tmp/m10_ino_flags/b";
    const char *file_c = "/tmp/m10_ino_flags/c";
    const char *linkp = "/tmp/m10_ino_flags/ln";
    assert(mkdir(dir, 0755) == 0);
    int f = open(file, O_RDWR | O_CREAT, 0644);
    assert(f >= 0 && close(f) == 0);
    f = open(file_b, O_RDWR | O_CREAT, 0644);
    assert(f >= 0 && close(f) == 0);
    f = open(file_c, O_RDWR | O_CREAT, 0644);
    assert(f >= 0 && close(f) == 0);
    assert(symlink("a", linkp) == 0);

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    assert(ifd >= 0);

    /* IN_ONLYDIR & IN_DONT_FOLLOW. */
    errno = 0;
    assert(inotify_add_watch(ifd, file, IN_OPEN | IN_ONLYDIR) == -1 && errno == ENOTDIR);
    errno = 0;
    assert(inotify_add_watch(ifd, linkp, IN_OPEN | IN_ONLYDIR | IN_DONT_FOLLOW) == -1
           && errno == ENOTDIR);
    int wd_ln = inotify_add_watch(ifd, linkp, IN_ATTRIB | IN_DONT_FOLLOW);
    int wd_a = inotify_add_watch(ifd, file, IN_MODIFY | IN_CLOSE_WRITE);
    assert(wd_ln > 0 && wd_a > 0 && wd_ln != wd_a);

    /* IN_MASK_CREATE & IN_MASK_ADD. */
    errno = 0;
    assert(inotify_add_watch(ifd, file, IN_OPEN | IN_MASK_CREATE) == -1 && errno == EEXIST);
    assert(inotify_add_watch(ifd, file, IN_OPEN | IN_MASK_ADD) == wd_a);

    /* IN_EXCL_UNLINK on directory watch suppresses post-unlink directory events while plain file watch keeps them. */
    int wd_dir = inotify_add_watch(ifd, dir, IN_ALL_EVENTS | IN_EXCL_UNLINK);
    assert(wd_dir > 0);
    f = open(file, O_RDWR);
    assert(f >= 0);
    struct ev_rec evs[32];
    (void)read_all_events(ifd, evs, 32);
    assert(unlink(file) == 0);
    (void)read_all_events(ifd, evs, 32);
    assert(write(f, "xyz", 3) == 3);
    assert(close(f) == 0);
    size_t n = read_all_events(ifd, evs, 32);
    assert(n == 3);
    check_ev(&evs[0], wd_a, IN_MODIFY, "");
    check_ev(&evs[1], wd_a, IN_CLOSE_WRITE, "");
    check_ev(&evs[2], wd_a, IN_IGNORED, "");

    /* Measured Linux L1: IN_EXCL_UNLINK on both dir and file drops path events
     * (write MODIFY, close CLOSE_WRITE) while dentry changes (fchmod ATTRIB,
     * ftruncate MODIFY, futimens ATTRIB) still arrive on both watches. */
    int wd_b = inotify_add_watch(ifd, file_b, IN_ALL_EVENTS | IN_EXCL_UNLINK);
    assert(wd_b > 0);
    f = open(file_b, O_RDWR);
    assert(f >= 0);
    assert(unlink(file_b) == 0);
    assert(write(f, "xyz", 3) == 3);
    assert(fchmod(f, 0600) == 0);
    assert(ftruncate(f, 0) == 0);
    struct timespec ft[2] = {{1700000010, 0}, {1700000011, 0}};
    assert(futimens(f, ft) == 0);
    char zbuf[4];
    assert(read(f, zbuf, 1) == 0);
    assert(close(f) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 12);
    check_ev(&evs[0], wd_dir, IN_OPEN, "b");
    check_ev(&evs[1], wd_b, IN_OPEN, "");
    check_ev(&evs[2], wd_b, IN_ATTRIB, "");
    check_ev(&evs[3], wd_dir, IN_DELETE, "b");
    check_ev(&evs[4], wd_dir, IN_ATTRIB, "b");
    check_ev(&evs[5], wd_b, IN_ATTRIB, "");
    check_ev(&evs[6], wd_dir, IN_MODIFY, "b");
    check_ev(&evs[7], wd_b, IN_MODIFY, "");
    check_ev(&evs[8], wd_dir, IN_ATTRIB, "b");
    check_ev(&evs[9], wd_b, IN_ATTRIB, "");
    check_ev(&evs[10], wd_b, IN_DELETE_SELF, "");
    check_ev(&evs[11], wd_b, IN_IGNORED, "");

    /* Measured Linux L2: same sequence without IN_EXCL_UNLINK keeps parent
     * events named "c" for write MODIFY and close CLOSE_WRITE after unlink. */
    assert(inotify_add_watch(ifd, dir, IN_ALL_EVENTS) == wd_dir);
    int wd_c = inotify_add_watch(ifd, file_c, IN_ALL_EVENTS);
    assert(wd_c > 0);
    f = open(file_c, O_RDWR);
    assert(f >= 0);
    assert(unlink(file_c) == 0);
    assert(write(f, "xyz", 3) == 3);
    assert(fchmod(f, 0600) == 0);
    assert(ftruncate(f, 0) == 0);
    assert(futimens(f, ft) == 0);
    assert(read(f, zbuf, 1) == 0);
    assert(close(f) == 0);
    n = read_all_events(ifd, evs, 32);
    assert(n == 16);
    check_ev(&evs[0], wd_dir, IN_OPEN, "c");
    check_ev(&evs[1], wd_c, IN_OPEN, "");
    check_ev(&evs[2], wd_c, IN_ATTRIB, "");
    check_ev(&evs[3], wd_dir, IN_DELETE, "c");
    check_ev(&evs[4], wd_dir, IN_MODIFY, "c");
    check_ev(&evs[5], wd_c, IN_MODIFY, "");
    check_ev(&evs[6], wd_dir, IN_ATTRIB, "c");
    check_ev(&evs[7], wd_c, IN_ATTRIB, "");
    check_ev(&evs[8], wd_dir, IN_MODIFY, "c");
    check_ev(&evs[9], wd_c, IN_MODIFY, "");
    check_ev(&evs[10], wd_dir, IN_ATTRIB, "c");
    check_ev(&evs[11], wd_c, IN_ATTRIB, "");
    check_ev(&evs[12], wd_dir, IN_CLOSE_WRITE, "c");
    check_ev(&evs[13], wd_c, IN_CLOSE_WRITE, "");
    check_ev(&evs[14], wd_c, IN_DELETE_SELF, "");
    check_ev(&evs[15], wd_c, IN_IGNORED, "");

    /* rm_watch emits IN_IGNORED; second rm_watch returns EINVAL. */
    assert(inotify_rm_watch(ifd, wd_dir) == 0);
    errno = 0;
    assert(inotify_rm_watch(ifd, wd_dir) == -1 && errno == EINVAL);
    n = read_all_events(ifd, evs, 32);
    assert(n == 1 && evs[0].wd == wd_dir && evs[0].mask == IN_IGNORED);

    /* IN_ONESHOT + FIONREAD + short-buffer EINVAL + readv + poll/epoll readiness. */
    int ep = epoll_create1(EPOLL_CLOEXEC);
    assert(ep >= 0);
    struct epoll_event eev = {.events = EPOLLIN, .data.fd = ifd};
    assert(epoll_ctl(ep, EPOLL_CTL_ADD, ifd, &eev) == 0);
    struct pollfd pfd = {.fd = ifd, .events = POLLIN};
    assert(poll(&pfd, 1, 0) == 0);
    assert(epoll_wait(ep, &eev, 1, 0) == 0);

    int wd_once = inotify_add_watch(ifd, dir, IN_OPEN | IN_ONESHOT);
    assert(wd_once > 0);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    assert(dfd >= 0 && close(dfd) == 0);

    int avail = 0;
    assert(ioctl(ifd, FIONREAD, &avail) == 0);
    assert(avail == (int)(2 * sizeof(struct inotify_event)));
    assert(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN) != 0);
    assert(epoll_wait(ep, &eev, 1, 0) == 1 && (eev.events & EPOLLIN) != 0);

    char tiny[sizeof(struct inotify_event) - 1];
    errno = 0;
    assert(read(ifd, tiny, sizeof(tiny)) == -1 && errno == EINVAL);

    /* readv short-read rule: [EVENT_SIZE + 8, EVENT_SIZE] with two events
     * queued returns EVENT_SIZE and leaves the second event queued. */
    _Alignas(struct inotify_event) unsigned char v1[sizeof(struct inotify_event) + 8];
    _Alignas(struct inotify_event) unsigned char v2[sizeof(struct inotify_event)];
    struct iovec iov[2] = {{v1, sizeof(v1)}, {v2, sizeof(v2)}};
    ssize_t vn = readv(ifd, iov, 2);
    assert(vn == (ssize_t)sizeof(struct inotify_event));
    struct inotify_event e1, e2;
    memcpy(&e1, v1, sizeof(e1));
    assert(e1.wd == wd_once && e1.mask == (IN_OPEN | IN_ISDIR) && e1.len == 0);
    /* Second event stays queued and readable. */
    n = read_all_events(ifd, evs, 32);
    assert(n == 1);
    check_ev(&evs[0], wd_once, IN_IGNORED, "");
    assert(poll(&pfd, 1, 0) == 0);

    /* Exact-fit readv [EVENT_SIZE, EVENT_SIZE] reads one event per iovec. */
    wd_once = inotify_add_watch(ifd, dir, IN_OPEN | IN_ONESHOT);
    assert(wd_once > 0);
    dfd = open(dir, O_RDONLY | O_DIRECTORY);
    assert(dfd >= 0 && close(dfd) == 0);
    struct iovec iov_exact[2] = {{v1, sizeof(struct inotify_event)}, {v2, sizeof(struct inotify_event)}};
    vn = readv(ifd, iov_exact, 2);
    assert(vn == (ssize_t)(2 * sizeof(struct inotify_event)));
    memcpy(&e1, v1, sizeof(e1));
    memcpy(&e2, v2, sizeof(e2));
    assert(e1.wd == wd_once && e1.mask == (IN_OPEN | IN_ISDIR) && e1.len == 0);
    assert(e2.wd == wd_once && e2.mask == IN_IGNORED && e2.len == 0);
    assert(poll(&pfd, 1, 0) == 0);

    /* Faulting read across a PROT_NONE page boundary loses only the single
     * faulting event, returns -EFAULT even after copying event 1, and leaves
     * event 3 queued. */
    unsigned char *fault_pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(fault_pages != MAP_FAILED);
    assert(mprotect(fault_pages + 4096, 4096, PROT_NONE) == 0);
    int wd_flt = inotify_add_watch(ifd, dir, IN_OPEN | IN_ATTRIB | IN_CLOSE_NOWRITE);
    assert(wd_flt > 0);
    dfd = open(dir, O_RDONLY | O_DIRECTORY);
    assert(dfd >= 0);
    assert(fchmod(dfd, 0755) == 0);
    assert(close(dfd) == 0);
    errno = 0;
    assert(read(ifd, fault_pages + 4096 - sizeof(struct inotify_event), 4096) == -1 && errno == EFAULT);
    n = read_all_events(ifd, evs, 32);
    assert(n == 1);
    check_ev(&evs[0], wd_flt, IN_CLOSE_NOWRITE | IN_ISDIR, "");
    assert(inotify_rm_watch(ifd, wd_flt) == 0);
    (void)read_all_events(ifd, evs, 32);
    assert(munmap(fault_pages, 8192) == 0);

    /* Measured Linux L3: execve on a watched binary emits IN_OPEN and IN_ACCESS
     * while the process is running, and IN_CLOSE_NOWRITE only after it exits. */
    int wd_exe = inotify_add_watch(ifd, "/m10_inotify", IN_OPEN | IN_ACCESS | IN_CLOSE_NOWRITE);
    assert(wd_exe > 0);
    int p_ready[2], p_go[2];
    assert(pipe(p_ready) == 0 && pipe(p_go) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(p_ready[0]);
        close(p_go[1]);
        char s_r[16], s_g[16];
        snprintf(s_r, sizeof(s_r), "%d", p_ready[1]);
        snprintf(s_g, sizeof(s_g), "%d", p_go[0]);
        char *argv[] = {"/m10_inotify", "exec-hold", s_r, s_g, NULL};
        char *envp[] = {NULL};
        execve("/m10_inotify", argv, envp);
        _exit(127);
    }
    close(p_ready[1]);
    close(p_go[0]);
    char sig = 0;
    assert(read(p_ready[0], &sig, 1) == 1 && sig == 'R');
    /* Child is running: OPEN and ACCESS arrived, NO CLOSE_NOWRITE yet! */
    n = read_all_events(ifd, evs, 32);
    assert(n == 2);
    check_ev(&evs[0], wd_exe, IN_OPEN, "");
    check_ev(&evs[1], wd_exe, IN_ACCESS, "");
    assert(write(p_go[1], "G", 1) == 1);
    close(p_ready[0]);
    close(p_go[1]);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    /* After child exits: CLOSE_NOWRITE now fires. */
    n = read_all_events(ifd, evs, 32);
    assert(n == 1);
    check_ev(&evs[0], wd_exe, IN_CLOSE_NOWRITE, "");

    assert(close(ep) == 0);
    assert(close(ifd) == 0);
    assert(unlink(linkp) == 0);
    assert(rmdir(dir) == 0);
    puts("ok flags_poll_readv_and_exec");
}

static void test_proc_sys_limits(void) {
    const char *p_inst = "/proc/sys/fs/inotify/max_user_instances";
    const char *p_ev = "/proc/sys/fs/inotify/max_queued_events";
    const char *p_w = "/proc/sys/fs/inotify/max_user_watches";

    unsigned long orig_inst = read_sysctl_ul(p_inst);
    unsigned long orig_ev = read_sysctl_ul(p_ev);
    unsigned long orig_w = read_sysctl_ul(p_w);
    assert(orig_inst == 128);
    assert(orig_ev == 16384);
    assert(orig_w >= 8192 && orig_w <= 1048576);

    write_sysctl_ul(p_inst, 1);
    write_sysctl_ul(p_ev, 2);
    write_sysctl_ul(p_w, 1);

    int f1 = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    assert(f1 >= 0);
    errno = 0;
    assert(inotify_init1(IN_NONBLOCK) == -1 && errno == EMFILE);

    assert(mkdir("/tmp/m10_ino_lim", 0755) == 0);
    assert(inotify_add_watch(f1, "/tmp", IN_ALL_EVENTS) > 0);
    errno = 0;
    assert(inotify_add_watch(f1, "/tmp/m10_ino_lim", IN_ALL_EVENTS) == -1 && errno == ENOSPC);

    /* Queue > 2 distinct events so IN_Q_OVERFLOW is recorded. */
    for (int i = 0; i < 4; i++) {
        char p[64];
        snprintf(p, sizeof(p), "/tmp/m10_ino_lim_%d", i);
        int cf = open(p, O_WRONLY | O_CREAT, 0644);
        assert(cf >= 0 && close(cf) == 0);
        assert(unlink(p) == 0);
    }
    struct ev_rec evs[16];
    size_t n = read_all_events(f1, evs, 16);
    int saw_overflow = 0;
    for (size_t i = 0; i < n; i++) {
        if (evs[i].wd == -1 && evs[i].mask == IN_Q_OVERFLOW) saw_overflow = 1;
    }
    assert(saw_overflow);

    assert(close(f1) == 0);
    assert(rmdir("/tmp/m10_ino_lim") == 0);

    write_sysctl_ul(p_inst, orig_inst);
    write_sysctl_ul(p_ev, orig_ev);
    write_sysctl_ul(p_w, orig_w);
    assert(read_sysctl_ul(p_inst) == orig_inst);
    assert(read_sysctl_ul(p_ev) == orig_ev);
    assert(read_sysctl_ul(p_w) == orig_w);
    puts("ok proc_sys_limits");
}

static int run_blocking_wait(const char *dir) {
    assert(mkdir(dir, 0755) == 0);
    int bfd = inotify_init();
    assert(bfd >= 0);
    int bwd = inotify_add_watch(bfd, dir, IN_CREATE);
    assert(bwd > 0);
    printf("inotify-wait: pid=%d ready\n", (int)getpid());
    fflush(stdout);
    _Alignas(struct inotify_event) unsigned char bbuf[256];
    ssize_t bn = read(bfd, bbuf, sizeof(bbuf));
    assert(bn >= (ssize_t)sizeof(struct inotify_event));
    struct inotify_event bev;
    memcpy(&bev, bbuf, sizeof(bev));
    assert(bev.wd == bwd && bev.mask == IN_CREATE);
    assert(bev.len > 0 && strcmp((const char *)(bbuf + sizeof(bev)), "woke") == 0);
    assert(close(bfd) == 0);
    char path[160];
    snprintf(path, sizeof(path), "%s/woke", dir);
    assert(unlink(path) == 0);
    assert(rmdir(dir) == 0);
    puts("ok blocking_read_confirmed");
    return 0;
}

static int run_blocking_wake(const char *dir) {
    char path[160];
    snprintf(path, sizeof(path), "%s/woke", dir);
    int cf = open(path, O_WRONLY | O_CREAT, 0644);
    assert(cf >= 0 && close(cf) == 0);
    puts("ok blocking_wake_sent");
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "exec-hold") == 0) {
        int rfd = atoi(argv[2]);
        int gfd = atoi(argv[3]);
        assert(write(rfd, "R", 1) == 1);
        char b = 0;
        assert(read(gfd, &b, 1) == 1 && b == 'G');
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "blocking-wait") == 0) {
        return run_blocking_wait(argv[2]);
    }
    if (argc >= 3 && strcmp(argv[1], "blocking-wake") == 0) {
        return run_blocking_wake(argv[2]);
    }
    test_init_and_fd_semantics();
    test_measured_sequences("/tmp/m10_ino_seq_tmp", "tmpfs");
    test_measured_sequences("/m10_ino_seq_ext4", "ext4");
    test_fs_lifecycle("/tmp/m10_ino_tmp", "tmpfs");
    test_fs_lifecycle("/m10_ino_ext4", "ext4");
    test_flags_poll_readv_and_exec();
    test_proc_sys_limits();
    puts("M10_INOTIFY_OK");
    return 0;
}
"""


def test_inotify_watch(boot, tmp_path):
    """M10 C1 (#601): ring-3 checks of inotify on tmpfs and ext4 (init/fd
    semantics, measured Linux v6.12 event sequences A-K, utimensat/chown,
    named FIFO read/write, execve open/access/close, Node's 0xfc6 mask,
    open-unlinked and mmap-unlinked deletion checkpoints, IN_ONLYDIR/
    IN_DONT_FOLLOW/IN_EXCL_UNLINK (dir and file)/IN_ONESHOT/IN_MASK_ADD/
    IN_MASK_CREATE, FIONREAD, short-buffer EINVAL, readv, poll/epoll,
    confirmed-blocked cross-process read wake, and /proc/sys/fs/inotify/*
    limits)."""
    import os
    import subprocess

    from lumen_harness import BUILD_DIR
    from lumen_harness.gui import confirmed_keys, type_confirmed
    from lumen_harness.screen import expect_screen

    source = tmp_path / "m10_inotify.c"
    binary = tmp_path / "m10_inotify"
    source.write_text(M10_INOTIFY_SOURCE)
    subprocess.run(
        [
            str(BUILD_DIR / "deps/zig/zig"),
            "cc",
            "-target",
            "x86_64-linux-musl",
            "-static",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(source),
            "-o",
            str(binary),
        ],
        env={
            **os.environ,
            "ZIG_GLOBAL_CACHE_DIR": str(tmp_path / "cache"),
            "ZIG_LOCAL_CACHE_DIR": str(tmp_path / "local"),
        },
        check=True,
    )
    disk = copy_rootfs(tmp_path)
    debugfs(disk, f'write "{binary}" /m10_inotify', write=True)
    m = boot_shell(boot, devices=Devices(blk_image=disk, rng=True))
    start = len(m.output)
    out = run(m, "linux /m10_inotify", 120)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "init_and_fd_semantics",
        "measured_sequences_tmpfs",
        "measured_sequences_ext4",
        "fs_lifecycle_tmpfs",
        "fs_lifecycle_ext4",
        "flags_poll_readv_and_exec",
        "proc_sys_limits",
    ], out
    assert "M10_INOTIFY_OK" in out, out
    assert re.search(r"linux: /m10_inotify exit=0 leaked_frames=-?\d+\b", out), out

    # Confirm the blocking reader is actually observed blocked in `ps` on serial
    # before a separate process creates the file that wakes it.
    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, "linux /m10_inotify blocking-wait /tmp/m10_ino_blk\n")
    ready = expect_screen(m, r"^inotify-wait: pid=(\d+) ready$", 30)
    waiter_pid = int(ready.group(1))
    for _ in range(ATTEMPTS):
        ps_out = run(m, "ps")
        if re.search(rf"^\s*{waiter_pid}\s+\d+\s+{waiter_pid}\s+blocked\s", ps_out, re.MULTILINE):
            break
    else:
        raise AssertionError(f"inotify waiter {waiter_pid} never blocked: {ps_out}")
    wake_out = run(m, "linux /m10_inotify blocking-wake /tmp/m10_ino_blk", 30)
    assert "ok blocking_wake_sent" in wake_out, wake_out
    expect_screen(m, r"^ok blocking_read_confirmed$", 30)
    expect_screen(m, r"linux: /m10_inotify exit=0", 30)

    assert CRASH_BEGIN not in m.output[start:]
    run(m, "sync")
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS
    e2fsck_check(disk)
