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
    assert(splice(in,&p,b[1],0,6,SPLICE_F_NONBLOCK)==2 && p==2);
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
