"""M8 process and signal behavior through real ring-3 programs."""

import os
import re
import time

import pytest
from lumen_harness.gui import confirmed_keys, type_confirmed
from lumen_harness.qemu import EXIT_SUCCESS, Devices, default_accel
from lumen_harness.rng import boot_with_virtio_rng
from lumen_harness.rootfs import copy_rootfs, warm_up
from lumen_harness.screen import expect_screen
from lumen_harness.shell import run

PROC = "/usr/local/bin/m8_proc"
SIGNALS = [
    "senders_and_masks",
    "raise_without_siginfo",
    "blocked_pending_and_sigqueue",
    "nodefer_and_resethand",
    "alternate_stack",
    "fork_altstack",
    "vfork_altstack",
    "clone_vm_clears_altstack",
    "fp_and_mxcsr",
    "sigreturn_ss_sanitized",
    "sigreturn_rax_is_not_restart",
    "force_sigsegv",
]
FAULTS = ["de", "ud", "bp", "gp", "ss", "xm", "maperr", "accerr", "bus", "db"]


@pytest.mark.parametrize("cpu", ["qemu64", "max"])
def test_signals_and_sigaltstack(boot, tmp_path, cpu):
    """Signals, real trap recovery, and sigreturn's hardware safety on FX/XSAVE."""
    m = boot_with_virtio_rng(
        boot, "qemutest", cpu=cpu, devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    if cpu == "max":
        assert "INFO  fpu: XSAVE64" in m.output
    else:
        assert "INFO  fpu: FXSAVE64" in m.output

    def checks(mode, names):
        out = run(m, f"linux {PROC} {mode}", 90)
        assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == names, out
        assert f"linux: {PROC} exit=0 " in out, out
        assert "FAIL" not in out, out

    checks("signals", SIGNALS)
    checks("faults", FAULTS)
    for kind in ["mxcsr", "cs", "rip", "segvframe"] + (["xstate", "xcomp"] if cpu == "max" else []):
        serial_start = len(m.output)
        out = run(m, f"linux {PROC} signal-bad {kind}", 60)
        assert f"linux: {PROC} exit=139 signal=11 " in out, out
        assert "survived" not in out, out
        serial = m.output[serial_start:]
        assert (
            len(re.findall(r"INFO  signal: pid \d+: could not deliver SIG11: .+", serial)) == 1
        ), serial
    if cpu == "max":
        checks("signal-bad magic", ["fx_fallback"])
    for kind in ["blocked", "ignored"]:
        out = run(
            m,
            f"linux {PROC} signal-fatal {kind}",
            60,
            allow=r"WARN  user: pid \d+: killed by signal 11",
        )
        assert f"linux: {PROC} exit=139 signal=11 " in out, out

    # Two independent linux runs: the target is confirmed alive before the
    # sender attempts a privileged si_code. No fork/clone dependency.
    confirmed_keys(m, ["alt", "f2"])
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {PROC} signal-hold\n")
    pid = int(expect_screen(m, r"^signal-hold: pid=(\d+) ready$", 30)[1])
    checks(f"signal-probe {pid}", ["sigqueue_permission"])
    confirmed_keys(m, "\n")
    expect_screen(m, rf"^signal-hold: done\nlinux: {PROC} exit=0 leaked_frames=-?\d+$", 30)

    def blocked(pid):
        deadline = time.monotonic() + 30 * m.timeout_scale
        while True:
            out = run(m, "ps")
            if re.search(rf"^\s*{pid}\s+\d+\s+{pid}\s+blocked\s", out, re.MULTILINE):
                return
            assert time.monotonic() < deadline, out

    for mode in ["eintr", "restart"]:
        confirmed_keys(m, ["alt", "f2"])
        type_confirmed(m, "clear\n")
        expect_screen(m, r"\Alumen>\s*\Z")
        type_confirmed(m, f"linux {PROC} signal-hold\n")
        expect_screen(m, r"^signal-hold: pid=\d+ ready$", 30)
        confirmed_keys(m, ["alt", "f3"])
        type_confirmed(m, "clear\n")
        expect_screen(m, r"\Alumen>\s*\Z")
        type_confirmed(m, f"linux {PROC} signal-wait {mode}\n")
        waiter = int(expect_screen(m, r"^signal-wait: pid=(\d+) ready$", 30)[1])
        blocked(waiter)  # Confirm F_SETLKW blocked before sending.
        checks(f"signal-kill {waiter}", ["send_usr1"])
        expect_screen(m, r"^signal-wait: handler$", 30)
        if mode == "eintr":
            expect_screen(m, rf"^ok eintr\nlinux: {PROC} exit=0 leaked_frames=-?\d+$", 30)
        else:
            blocked(waiter)  # SA_RESTART re-entered the contended lock wait.
        confirmed_keys(m, ["alt", "f2"])
        confirmed_keys(m, "\n")
        expect_screen(m, rf"^signal-hold: done\nlinux: {PROC} exit=0 leaked_frames=-?\d+$", 30)
        confirmed_keys(m, ["alt", "f3"])
        if mode == "restart":
            expect_screen(m, rf"^ok sa_restart\nlinux: {PROC} exit=0 leaked_frames=-?\d+$", 30)
    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {PROC} signal-spin\n")
    spinner = int(expect_screen(m, r"^signal-spin: pid=(\d+) ready$", 30)[1])
    checks(f"signal-kill {spinner}", ["send_usr1"])
    expect_screen(m, rf"^ok async_delivery\nlinux: {PROC} exit=0 leaked_frames=-?\d+$", 30)
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_fork_wait_and_exit_status(boot, tmp_path):
    """C1: fork, zombies, waits, autoreaping, reparenting and vfork.

    C3/C6/C8/C9/C12 extend this scenario with their design-tagged checks.
    """
    disk = copy_rootfs(tmp_path)
    m = boot_with_virtio_rng(boot, "qemutest", devices=Devices(blk_image=disk, rng=True))
    m.expect(r"lumen> ", 60)
    warm_up(m)
    out = run(m, "linux /usr/local/bin/m8_proc fork-wait", 120)
    for check in (
        "exit-status",
        "wait-nohang",
        "waitid-zombie",
        "wait-copyout-fault",
        "sigchld-autoreap",
        "orphan-init",
        "vfork-clone",
        "clone-tids",
        "clone-wait-errors",
        "fork-context",
        "clone-stack-tls",
        "clone-shared-resources",
        "fork-inherited-state",
        "rusage",
        "wait-pgrp",
    ):
        assert f"ok {check}\n" in out, out
    assert re.search(r"linux: /usr/local/bin/m8_proc exit=0 leaked_frames=0\b", out), out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_fork_cow_and_exec_shebang(boot, tmp_path):
    """C2/C3: CoW, scripts, exec state, vfork, and competing non-leader execs."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    out = run(m, f"linux {PROC} fork-exec", 180)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "fork-cow",
        "exec-self-identity",
        "exec-renamed-fd",
        "exec-unlinked-fd",
        "exec-random-fresh",
        "exec-shebang-state",
        "exec-refusals",
        "exec-relative-and-bytes",
        "exec-nesting-limit",
        "vfork-exec-files",
        "exec-over-16m",
        "thread-exec-image",
        "thread-exec-image",
        "thread-exec",
    ], out
    assert f"linux: {PROC} exit=0 " in out, out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_exec_uses_unseeded_random_fallback(boot, tmp_path):
    """Shell load and execve share an infallible AT_RANDOM policy, warning once."""
    m = boot("qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path)), cpu="qemu64")
    m.expect(r"lumen> ", 60)
    warning = r"WARN  exec: AT_RANDOM: no seeded RNG; using TSC/time fallback"
    first = run(m, f"linux {PROC} fork-exec", 180, allow=warning)
    assert "FAIL" not in first, first
    assert f"linux: {PROC} exit=0 " in first, first
    assert sum("AT_RANDOM:" in line for line in first.logs) == 1, first.logs
    second = run(m, f"linux {PROC} exec-exit", 60)
    assert f"linux: {PROC} exit=42 leaked_frames=0" in second, second
    assert not any("AT_RANDOM:" in line for line in second.logs), second.logs
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_futex_timeouts_and_nanosleep(boot, tmp_path):
    """C4: backing keys, queued wakes/requeues, robust recovery and time floors."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    out = run(m, f"linux {PROC} futex", 180)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "futex-errors-and-demand",
        "futex-and-sleep-floors",
        "futex-wakes-requeues-bitsets",
        "futex-requeue-wake-limits",
        "futex-keys-across-fork",
        "futex-private-file-cow",
        "futex-robust-owner-death",
        "futex-clear-child-tid-exit-exec",
        "futex-robust-exec",
    ], out
    assert f"linux: {PROC} exit=0 " in out, out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_small_syscalls(boot, tmp_path):
    """C12: scheduling, names, accounting, capacity and stack-limit exec behavior."""
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        extra=["-smp", "2"],
        devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True),
    )
    m.expect(r"lumen> ", 60)
    memory = run(m, "mem | where area = frames")
    frames = re.search(r"^\s*frames\s+(\d+)\s+\d+\s+\d+\s*$", memory, re.MULTILINE)
    assert frames, memory
    out = run(m, f"linux {PROC} small-syscalls", 180)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "affinity-getcpu",
        "priority-name-ids",
        "fork-raw-comm",
        "exec-raw-comm",
        "zombie-priority",
        "name-page-end",
        "syscall-error-order",
        "statfs",
        "rusage",
        "sysinfo-clocks",
        "stack-reduced",
        "stack-reduced-budget",
        "stack-exec",
    ], out
    info = re.search(r"sysinfo totalram=(\d+) uptime=(\d+) before=(\d+)", out)
    assert info, out
    assert int(info[1]) == int(frames[1]), out
    assert int(info[2]) >= int(info[3]), out
    assert f"linux: {PROC} exit=0 " in out, out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_sigchld_and_sigint_interrupt_wait(boot, tmp_path):
    """C6: real handlers, signal waits, mask swaps, restart and stop/continue."""
    from lumen_harness.screen import read_screen

    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    out = run(m, f"linux {PROC} signal-waits", 120)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "signal-wanted-and-timeout",
        "signal-child-mask-swap",
        "signal-stop-continue",
    ], out
    assert f"linux: {PROC} exit=0 " in out, out

    attempts = 20

    def blocked(pid):
        for _ in range(attempts):
            out = run(m, "ps")
            if re.search(rf"^\s*{pid}\s+\d+\s+{pid}\s+blocked\s", out, re.MULTILINE):
                return
        raise AssertionError(f"waiter {pid} never blocked: {out}")

    confirmed_keys(m, ["alt", "f2"])
    for kind in [
        "read",
        "wait4",
        "nanosleep",
        "pselect6",
        "ppoll",
        "pause",
        "suspend",
        "timedwait",
    ]:
        for mode in ["eintr", "restart"]:
            type_confirmed(m, "clear\n")
            expect_screen(m, r"\Alumen>\s*\Z")
            type_confirmed(m, f"linux {PROC} c6-wait {kind} {mode}\n")
            ready = expect_screen(m, r"^c6: pid=(\d+) child=(\d+) ready$", 30)
            pid, child = map(int, ready.groups())
            blocked(pid)
            # A signal can land after the ready line but before the wait.
            # Resend for a bounded number of confirmed attempts.
            restarts = mode == "restart" and kind in ("read", "wait4")
            for _ in range(attempts):
                sent = run(m, f"linux {PROC} c6-kill {pid} 2", 30)
                screen = read_screen(m).text
                assert "FAIL" not in screen, screen
                if (restarts and "c6: handler" in screen) or (
                    not restarts and "ok c6-blocking" in screen
                ):
                    break
                assert "ok c6-send" in sent, sent
            else:
                raise AssertionError(f"signal never interrupted {kind}: {screen}")
            if restarts:
                blocked(pid)
                if kind == "read":
                    type_confirmed(m, "z\n")
                else:
                    sent = run(m, f"linux {PROC} c6-kill {child} 9", 30)
                    assert "ok c6-send" in sent, sent
            expect_screen(m, rf"^ok c6-blocking\nlinux: {PROC} exit=0 leaked_frames=-?\d+$", 30)

    # A background child ignores the departing console leader's SIGHUP and
    # polls its inherited tty with events=0. Confirm each effect before proceeding.
    serial_start = len(m.output)
    out = run(m, f"linux {PROC} c6-wait poll eintr")
    child = re.search(r"^c6: poll-child=(\d+)$", out, re.MULTILINE)
    assert child, out
    pid = int(child[1])
    for _ in range(attempts):
        # Sample on VT2, confirming all keys before reading the snapshot.
        # The tty subscription must survive the console input owner's shutdown.
        type_confirmed(m, "ps\n")
        screen = read_screen(m).text
        if re.search(rf"^\s*{pid}\s+\d+\s+{pid}\s+blocked\s", screen, re.MULTILINE):
            break
    else:
        raise AssertionError(f"serial poller never blocked: {screen}")
    for _ in range(attempts):
        out = run(m, "serial poll")
        if re.search(r"subscribers: 1\n", out):
            break
    else:
        raise AssertionError(f"poll never subscribed: {out}")
    out = run(m, f"linux {PROC} c6-kill {pid} 2")
    assert "ok c6-send" in out, out
    for _ in range(attempts):
        out = run(m, "serial poll")
        if "ok c6-blocking" in m.output[serial_start:] and re.search(r"subscribers: 0\n", out):
            break
    else:
        raise AssertionError(f"interrupted poll did not finish and unsubscribe: {out}")
    assert "FAIL" not in m.output[serial_start:], m.output[serial_start:]
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_pthread_create_and_join(boot, tmp_path):
    """C3: clone ABI, musl joining, exec tid exchange and a reserved kernel stack."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    out = run(m, f"linux {PROC} threads", 180)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "thread-clone-flags",
        "thread-parent-tid-and-clear",
        "pthread-create-join-mask-tls",
        "thread-exit-status",
    ], out
    assert f"linux: {PROC} exit=0 " in out, out
    assert "FAIL" not in out, out
    for mode, marker, status in [
        ("exec", "thread-exec-image", 42),
        ("exit", "root-leader-exited", 23),
    ]:
        out = run(m, f"linux {PROC} thread-root-{mode}", 180)
        assert f"ok {marker}\nlinux: {PROC} exit={status} " in out, out
    confirmed_keys(m, ["alt", "f2"])
    # Warm the registry, heap and page tables; the second identical run must
    # return all frames. Readiness comes from a confirmed exhaustion result.
    for attempt in range(2):
        type_confirmed(m, "clear\n")
        expect_screen(m, r"\Alumen>\s*\Z")
        type_confirmed(m, f"linux {PROC} thread-exhaust\n")
        expect_screen(m, r"^threads: exhausted count=\d+ errno=11 ready$", 180)
        assert run(m, "rhai -e '382'", 60) == "382\n"
        confirmed_keys(m, "\n")
        done = expect_screen(
            m,
            rf"^ok thread-stack-exhaustion\nlinux: {PROC} exit=0 leaked_frames=(-?\d+)$",
            180,
        )
        if attempt:
            assert int(done[1]) == 0
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_sessions_and_process_groups(boot, tmp_path):
    """C8: setsid, setpgid, getpgid, getsid, getpgrp, kill(-pgid) and group waits."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    warm_up(m)
    out = run(m, f"linux {PROC} sessions", 120)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "setsid-and-inheritance",
        "setpgid-success-and-zombie",
        "setpgid-errnos-and-exec",
        "nonleader-tid-esrch",
        "kill-process-group",
        "wait-pgrp",
    ], out
    assert re.search(rf"linux: {PROC} exit=0 leaked_frames=0\b", out), out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_interval_and_posix_timers(boot, tmp_path):
    """C13: interval floors, every notification, timer retirement and musl helper."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    out = run(m, f"linux {PROC} timers", 180)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "timer-real",
        "timer-notifications",
        "timer-replacements",
        "timer-overruns-ignore",
        "timer-errors-fork",
        "timer-exec-image",
        "timer-exec",
        "timer-musl-thread",
    ], out
    assert f"linux: {PROC} exit=0 " in out, out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_futex_and_pthread_mutex_stress(boot, tmp_path):
    """C11: cross-CPU pthread_mutex counter contention, pthread_cond handoffs, and kernel blocking."""
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        extra=["-smp", "4"],
        devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True),
    )
    m.expect(r"lumen> ", 60)
    assert "INFO  smp: 4 CPUs online\n" in m.output, m.output
    # First run warms multi-thread stack-window page tables; the second identical
    # run must return every frame.
    for attempt in range(2):
        out = run(m, f"linux {PROC} futex-stress", 180)
        assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
            "pthread-mutex-stress",
            "pthread-cond-turns",
        ], out
        assert "FAIL" not in out, out
        if attempt == 0:
            assert f"linux: {PROC} exit=0 " in out, out
        else:
            assert re.search(rf"linux: {PROC} exit=0 leaked_frames=0\b", out), out

    # Confirm musl pthread_mutex_lock and pthread_cond_wait genuinely block
    # contenders in the kernel (not spinning on EAGAIN) before the owner wakes them.
    def all_four_blocked(pid):
        deadline = time.monotonic() + 30 * m.timeout_scale
        while True:
            out = run(m, "ps")
            if re.search(
                rf"^\s*{pid}\s+\d+\s+\S+\s+blocked,blocked,blocked,blocked\s",
                out,
                re.MULTILINE,
            ):
                return
            assert time.monotonic() < deadline, out

    confirmed_keys(m, ["alt", "f2"])
    type_confirmed(m, "clear\n")
    expect_screen(m, r"\Alumen>\s*\Z")
    type_confirmed(m, f"linux {PROC} futex-block\n")
    pid = int(expect_screen(m, r"^futex-block: mutex pid=(\d+) ready$", 30)[1])
    all_four_blocked(pid)
    confirmed_keys(m, "\n")
    pid2 = int(expect_screen(m, r"^futex-block: cond pid=(\d+) ready$", 30)[1])
    assert pid2 == pid
    all_four_blocked(pid)
    confirmed_keys(m, "\n")
    expect_screen(m, rf"^ok futex-kernel-blocking\nlinux: {PROC} exit=0 leaked_frames=0$", 30)
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_posix_shm_and_named_semaphores(boot, tmp_path):
    """#433: musl shm/sem APIs share across fork and survive removal of their names."""
    from test_fs import TMPFS_LIMIT, mount_table, quota_in, stat_fields

    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    table = mount_table(m)
    assert table["/dev/shm"][:3] == ("tmpfs", "0:7", "rw"), table
    assert quota_in(table, "/dev/shm") == (0, TMPFS_LIMIT), table
    tmp_quota = quota_in(table, "/tmp")
    # Show that the new mount charges its own quota, independently of /tmp.
    assert run(m, "vfstest write-pattern /dev/shm/quota-probe 8192") == "wrote 8192\n"
    charged = mount_table(m)
    assert quota_in(charged, "/dev/shm")[0] >= 8192, charged
    assert quota_in(charged, "/tmp") == tmp_quota, charged
    assert run(m, "vfstest unlink /dev/shm/quota-probe") == "unlink: ok\n"
    st = stat_fields(m, "/dev/shm")
    assert (st["type"], st["mode"]) == ("dir", "1777"), st
    assert "tmpfs /dev/shm tmpfs rw 0 0\n" in run(m, "vfstest cat /proc/mounts")
    for _ in range(2):
        out = run(m, f"linux {PROC} posix-shm", 120)
        assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
            "shm-metadata-and-open-flags",
            "shm-and-semaphores-across-fork",
        ], out
        assert re.search(rf"linux: {PROC} exit=0 leaked_frames=0\b", out), out
        assert "FAIL" not in out, out
        assert set(run(m, "vfstest ls /dev/shm").splitlines()) == {".", ".."}
        assert quota_in(mount_table(m), "/dev/shm") == (0, TMPFS_LIMIT)
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


@pytest.mark.parametrize(
    ("stage", "failure"),
    [
        ("child-early", "injected child before post"),
        ("child-late", "injected child after wait"),
        ("parent", "injected parent before release"),
    ],
)
def test_posix_shm_failure_releases_peer(boot, tmp_path, stage, failure):
    """On EBADF the failing side releases the other; the parent reaps the child."""
    from test_fs import TMPFS_LIMIT, mount_table, quota_in

    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    out = run(m, f"linux {PROC} posix-shm-fail {stage}", 120)
    assert "ok shm-metadata-and-open-flags\n" in out, out
    assert f"{failure} (got -9)" in out, out
    assert "FAIL shm child wait: exit status word (got 256)\n" in out, out
    assert f"linux: {PROC} exit=2 " in out, out
    for error in ("FAIL shm child release", "FAIL shm parent release", "FAIL shm cleanup"):
        assert error not in out, out
    assert set(run(m, "vfstest ls /dev/shm").splitlines()) == {".", ".."}
    assert quota_in(mount_table(m), "/dev/shm") == (0, TMPFS_LIMIT)
    # The same names and resources remain usable after the failed run.
    recovered = run(m, f"linux {PROC} posix-shm", 120)
    assert re.search(rf"linux: {PROC} exit=0 leaked_frames=0\b", recovered), recovered
    assert "FAIL" not in recovered, recovered
    assert quota_in(mount_table(m), "/dev/shm") == (0, TMPFS_LIMIT)
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_m9_small_syscalls(boot, tmp_path):
    """M9 C7 (#484): sendfile, copy_file_range, getresuid/getresgid,
    madvise(MADV_FREE/MADV_DONTNEED), CPU-time clocks, and membarrier(0x10) registration;
    capget/capset (#537); and /proc/<pid>/{uid_map,gid_map,ns/net} as Linux
    v6.12 answers them (#549)."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    warm_up(m)
    for attempt in range(2):
        # First run triggers the one-time WARN for unknown madvise advice;
        # second run must emit none (proving once-per-boot suppression).
        allow = r"WARN  linux: unsupported madvise advice=32767" if attempt == 0 else None
        out = run(m, "linux /usr/local/bin/m9_proc small-syscalls", 120, allow=allow)
        assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
            "sendfile-pipe",
            "sendfile-unix",
            "copy-file-range",
            "getresuid-getresgid",
            "madvise-free",
            "cputime-clocks",
            "membarrier-register",
            "capget-capset",
            "proc-id-map-ns",
        ], out
        assert "FAIL" not in out, out
        if attempt == 0:
            assert "linux: /usr/local/bin/m9_proc exit=0 " in out, out
            madvise_warns = [
                line for line in out.logs if "WARN  linux: unsupported madvise advice=" in line
            ]
            assert len(madvise_warns) == 1, out.logs
            assert "advice=32767" in madvise_warns[0], out.logs
        else:
            assert re.search(r"linux: /usr/local/bin/m9_proc exit=0 leaked_frames=0\b", out), out
            assert not any("unsupported madvise advice=" in line for line in out.logs), out.logs
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_rlimit_as_data_and_fsize(boot, tmp_path):
    """M10 B3 (#598): prlimit64/getrlimit/setrlimit across all resources,
    RLIMIT_AS/DATA/FSIZE enforcement (SIGXFSZ + EFBIG, short writes, truncate),
    /proc/<pid>/statm, and getgroups/setgroups."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    warm_up(m)
    for attempt in range(2):
        out = run(
            m,
            "linux /usr/local/bin/m9_proc b3-rlimit",
            120,
            allow=r"WARN  user: pid \d+: killed by signal 11: trap 14\b",
        )
        assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
            "rlimit-get-set-prlimit",
            "rlimit-as",
            "rlimit-data",
            "rlimit-fsize",
            "proc-statm",
            "groups",
        ], out
        assert "FAIL" not in out, out
        segv_warns = [
            line for line in out.logs if re.search(r"killed by signal 11: trap 14\b", line)
        ]
        assert len(segv_warns) == 1, out.logs
        if attempt == 0:
            assert "linux: /usr/local/bin/m9_proc exit=0 " in out, out
        else:
            assert re.search(r"linux: /usr/local/bin/m9_proc exit=0 leaked_frames=0\b", out), out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_sigsegv_ucontext_recovery(boot, tmp_path):
    """M10 B4 (#599): SIGSEGV ucontext RIP/GPR recovery, CR0.AM #AC -> SIGBUS,
    x87 #MF and SSE #XM -> SIGFPE, and ITIMER_VIRTUAL/ITIMER_PROF delivery."""
    if os.environ.get("GITHUB_ACTIONS") and not os.environ.get("LUMEN_ACCEL"):
        assert default_accel() == "kvm", (
            f"CI must run test_sigsegv_ucontext_recovery under KVM so #AC and #XM "
            f"cannot silently fall back (got accel={default_accel()!r})"
        )
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    warm_up(m)
    out = run(m, f"linux {PROC} ucontext-recovery", 120)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "sigsegv_ucontext_recovery",
        "alignment_check",
        "x87_divide_by_zero_unmasked",
        "sse_divide_by_zero_unmasked",
        "itimer_virtual_and_prof",
    ], out
    if default_accel() == "kvm":
        assert "note alignment_check:" not in out, out
        assert "note sse_div0:" not in out, out
    assert re.search(rf"linux: {PROC} exit=0 leaked_frames=0\b", out), out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_initial_stack_argv_envp_layout(boot, tmp_path):
    """#623: initial stack argv/envp strings are contiguous and ascending below
    AT_EXECFN and the 8-byte zero end marker (libuv process.title)."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    warm_up(m)
    out = run(m, f"linux {PROC} exec-stack-layout first second", 120)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "shell-load-layout",
        "execve-argv-envp-layout",
        "execve-null-envp-layout",
        "execve-empty-envp-layout",
    ], out
    assert re.search(rf"linux: {PROC} exit=0 leaked_frames=0\b", out), out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_post_m10_small_syscalls(boot, tmp_path):
    """#640: Wave A raw ABI, check order, shared files and fork/exec state."""
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        extra=["-smp", "2"],
        devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True),
    )
    m.expect(r"lumen> ", 60)
    out = run(m, "linux /usr/local/bin/m8_post_m10 post-m10-small-syscalls", 180)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "wall-time",
        "times",
        "scheduler-policy",
        "advice-syncfs",
        "membarrier",
        "close-range-boundaries",
        "close-range-unshare",
        "exec-clears-registration-and-cloexec",
        "exec-reset",
    ], out
    assert "FAIL" not in out, out
    assert "linux: /usr/local/bin/m8_post_m10 exit=0 " in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


def test_pdeathsig_and_procfs(boot, tmp_path):
    """Wave A A2 (#628, #629, #632): PR_SET_PDEATHSIG/PR_GET_PDEATHSIG
    multi-hop parent-death delivery, /proc/filesystems, /proc/<pid>/comm,
    /proc/<pid>/limits, and stable procfs inotify identity."""
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    warm_up(m)
    out = run(m, f"linux {PROC} pdeath-procfs", 120)
    assert re.findall(r"^ok (.+)$", out, re.MULTILINE) == [
        "pdeath-three-exits",
        "pdeath-args-and-inheritance",
        "procfs-files-and-inotify",
        "procfs-comm-writes",
    ], out
    assert f"linux: {PROC} exit=0 " in out, out
    assert "FAIL" not in out, out
    m.send_line("exit")
    assert m.wait_exit(10) == EXIT_SUCCESS


@pytest.mark.parametrize(
    "cpu,warp", [("qemu64", False), ("max", False), ("max", True), ("max", "ap")]
)
def test_vdso_clock_gettime_without_syscall(boot, tmp_path, cpu, warp):
    """Count all fast paths, or require clock syscalls after an injected TSC warp."""
    ticks = -1000000000000000 if warp == "ap" else 1000000000000000
    m = boot_with_virtio_rng(
        boot,
        "qemutest",
        cpu=cpu,
        cmdline=f"lumen.tsc_warp={ticks}" if warp else "",
        extra=["-smp", "2"],
        devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True),
    )
    m.expect(r"lumen> ", 60)
    expected = "(?:rdpid|rdtscp)" if cpu == "max" else "syscall"
    clock = "off" if warp else "tsc"
    assert re.search(rf"INFO  vdso: clock {clock}, getcpu {expected}", m.output), m.output
    if warp:
        assert f"INFO  vdso: lumen.tsc_warp={ticks} injected" in m.output, m.output
        assert "WARN  vdso: TSC warp of" in m.output, m.output
    confirmed_keys(m, ["alt", "f2"])
    expect_screen(m, r"\Alumen>\s*\Z")
    extra = " fast-getcpu" if cpu == "max" else ""
    if warp:
        extra += " expect-syscalls"
    type_confirmed(m, f"linux /usr/local/bin/m12_vdso{extra}\n")
    pid = int(expect_screen(m, r"^vdso: pid=(\d+) ready$", 30)[1])
    run(m, f"trace linux on {pid}")
    confirmed_keys(m, "\n")
    expect_screen(m, r"^vdso: counted syscalls expected$" if warp else r"^vdso: counted$", 120)
    out = run(m, f"trace linux counts {pid}")
    counts = {
        int(nr): int(count) for nr, count in re.findall(r"^(\d+) \w+ (\d+)$", out, re.MULTILINE)
    }
    assert counts.get(110, 0) >= 1000, out
    for nr in [228, 96, 201, 229]:
        if warp:
            assert counts.get(nr, 0) >= 1000, out
        else:
            assert counts.get(nr, 0) < 10, out
    if cpu == "max":
        assert counts.get(309, 0) < 10, out
    confirmed_keys(m, "\n")
    expect_screen(m, r"^vdso: all checks passed$", 120)
    expect_screen(m, r"^linux: /usr/local/bin/m12_vdso exit=0 leaked_frames=-?\d+$", 30)
    run(m, "trace linux off")


def test_vdso_dynamic_date(boot, tmp_path):
    """Alpine's dynamic loader receives vDSO auxv and RTC-anchored time."""
    import math

    before = time.time()
    m = boot_with_virtio_rng(
        boot, "qemutest", devices=Devices(blk_image=copy_rootfs(tmp_path), rng=True)
    )
    m.expect(r"lumen> ", 60)
    out = run(m, "linux /bin/date +%s", 60)
    after = time.time()
    seconds = re.findall(r"^\d{9,}$", out, re.MULTILINE)
    assert len(seconds) == 1, out
    assert math.floor(before) - 1 <= int(seconds[0]) <= math.ceil(after), out
    assert "exit=0" in out, out
    maps = run(m, "linux /bin/cat /proc/self/maps", 60)
    assert re.search(r"r-xp .+\[vdso\]", maps), maps
    assert re.search(r"r--p .+\[vvar\]", maps), maps
    assert "ld-musl" in maps, maps
