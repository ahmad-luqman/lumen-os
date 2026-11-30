"""Self-tests for `lumen_harness.rng` probe-precondition decision and EGD server (#496)."""

import re
import socket
import threading
from pathlib import Path

import pytest
from lumen_harness.rng import (
    EgdRequest,
    EgdServer,
    EgdSnapshot,
    ProbeOutcome,
    boot_with_egd_rng,
    boot_with_virtio_rng,
    check_virtio_rng_probe,
)

ROOT = Path(__file__).resolve().parents[2]

HEALTHY_BOOT_LOG = (
    "[    0.200000] INFO  drivers: probing virtio-rng on 0000:00:03.0\n"
    "[    0.205000] INFO  drivers: 1 bound, 0 failed, 0 declined, 0 not probed (5 driver rows)\n"
    "[    0.205100] INFO  rng: sources: virtio-rng\n"
)

# Exact lines from CI run 45725792872 (attempt 1) when the host stalled the probe.
TIMEOUT_BOOT_LOG = (
    "[    0.200000] INFO  drivers: probing virtio-rng on 0000:00:03.0\n"
    "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
    "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
    "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
    "the device didn't answer in 1000 ms (status 0x0f) (1 DMA runs left outstanding)\n"
    "[    1.201600] INFO  drivers: 0 bound, 1 failed, 0 declined, 0 not probed (5 driver rows)\n"
    "[    1.201700] INFO  rng: no randomness source has answered "
    "(no RDRAND, and the virtio-rng device failed (lspci says why)): `random` refuses until one does\n"
)


def _healthy_egd(requests: tuple[EgdRequest, ...] | None = None) -> EgdSnapshot:
    reqs = (EgdRequest(count=64, arrived=1.0, answered=1.001),) if requests is None else requests
    return EgdSnapshot(connected=True, silenced=False, ignored=0, error=None, requests=reqs)


def test_probe_timeout_patterns_match_kernel_format_strings():
    # Pin our regexes against the kernel's actual format strings so a log edit
    # cannot silently disable the host-stall check.
    assert "virtio-rng on {addr}: its first request:" in (ROOT / "kernel/src/rng.rs").read_text()
    assert (
        "the device didn't answer within the request's {} ms (status {status:#04x})"
        in (ROOT / "kernel/src/rng.rs").read_text()
    )
    assert "{}: {} probe failed: {e}{vector}{left}" in (ROOT / "kernel/src/drivers.rs").read_text()
    assert (
        "the device didn't answer in {} ms (status {status:#04x})"
        in (ROOT / "kernel/src/virtio.rs").read_text()
    )


def test_decision_healthy_boot():
    check_file = check_virtio_rng_probe(HEALTHY_BOOT_LOG)
    assert check_file.outcome is ProbeOutcome.HEALTHY

    check_egd = check_virtio_rng_probe(HEALTHY_BOOT_LOG, backend=_healthy_egd())
    assert check_egd.outcome is ProbeOutcome.HEALTHY


def test_decision_host_stall_with_healthy_egd_backend():
    check = check_virtio_rng_probe(
        TIMEOUT_BOOT_LOG,
        backend=_healthy_egd(
            (
                EgdRequest(count=64, arrived=10.0, answered=10.002),
                EgdRequest(count=32, arrived=10.5, answered=10.515),
            )
        ),
    )
    assert check.outcome is ProbeOutcome.HOST_STALL
    assert check.addr == "0000:00:03.0"
    assert "2 requests answered" in check.reason
    assert "15.0 ms" in check.reason

    # Even if QEMU's main loop stalled before forwarding any request to EGD,
    # a connected, unsilenced, error-free server is still a host stall.
    no_reqs = check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=_healthy_egd(()))
    assert no_reqs.outcome is ProbeOutcome.HOST_STALL


def test_decision_host_stall_with_file_or_builtin_backend():
    check = check_virtio_rng_probe(TIMEOUT_BOOT_LOG)
    assert check.outcome is ProbeOutcome.HOST_STALL
    assert check.addr == "0000:00:03.0"
    assert "file/builtin backend" in check.reason

    # Without the "(1 DMA runs left outstanding)" suffix (e.g. deadline passed
    # before posting) and with a slightly longer waited_ms (1012 ms).
    log = (
        "[    1.201000] WARN  rng: virtio-rng on 0000:00:04.0: its first request: "
        "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
        "[    1.201500] WARN  drivers: 0000:00:04.0: virtio-rng probe failed: "
        "the device didn't answer in 1012 ms (status 0x0f)\n"
    )
    check2 = check_virtio_rng_probe(log)
    assert check2.outcome is ProbeOutcome.HOST_STALL
    assert check2.addr == "0000:00:04.0"


@pytest.mark.parametrize(
    "backend",
    [
        EgdSnapshot(connected=True, silenced=True, ignored=0, error=None, requests=()),
        EgdSnapshot(
            connected=True,
            silenced=True,
            ignored=1,
            error=None,
            requests=(EgdRequest(count=32, arrived=1.0, answered=None),),
        ),
        EgdSnapshot(
            connected=True,
            silenced=False,
            ignored=1,
            error=None,
            requests=(EgdRequest(count=32, arrived=1.0, answered=1.001),),
        ),
        EgdSnapshot(
            connected=True,
            silenced=False,
            ignored=0,
            error=None,
            requests=(EgdRequest(count=32, arrived=1.0, answered=None),),
        ),
    ],
    ids=["silenced-flag", "silenced-and-ignored", "ignored-count", "unanswered-request"],
)
def test_decision_device_really_silent_is_not_host_stall(backend):
    check = check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=backend)
    assert check.outcome is ProbeOutcome.DEVICE_SILENT


def test_decision_backend_errors_are_not_host_stall():
    # Error in EGD server fails even when the kernel log itself looks healthy.
    errored = EgdSnapshot(
        connected=True, silenced=False, ignored=0, error="BrokenPipeError()", requests=()
    )
    assert check_virtio_rng_probe(HEALTHY_BOOT_LOG, backend=errored).outcome is (
        ProbeOutcome.BACKEND_ERROR
    )
    assert check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=errored).outcome is (
        ProbeOutcome.BACKEND_ERROR
    )

    # Timeout when QEMU never even connected to the EGD socket is a backend
    # wiring error, never a host stall.
    unconnected = EgdSnapshot(connected=False, silenced=False, ignored=0, error=None, requests=())
    assert check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=unconnected).outcome is (
        ProbeOutcome.BACKEND_ERROR
    )


@pytest.mark.parametrize(
    "log",
    [
        # Device answering zeros.
        (
            "[    0.200000] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
            "unusable device: its first answer is 32 bytes of 0x00\n"
        ),
        # Device without MSI-X.
        (
            "[    0.200000] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
            "MSI-X: no MSI-X capability\n"
        ),
        # Timeout after a latched MSI-X vector refusal: broken device, not host stall.
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
            "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
            "the device didn't answer in 1000 ms (status 0x0f) "
            "(after MSI-X: the device refused its vector for queue 0 (NO_VECTOR read back)) "
            "(1 DMA runs left outstanding)\n"
        ),
        # Unhealthy virtio status (FAILED bit set).
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x8f)\n"
            "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
            "the device didn't answer in 1000 ms (status 0x8f)\n"
        ),
        # Mismatched PCI address between rng and drivers lines.
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
            "[    1.201500] WARN  drivers: 0000:00:04.0: virtio-rng probe failed: "
            "the device didn't answer in 1000 ms (status 0x0f)\n"
        ),
        # First-request timeout without driver probe-failed line.
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
        ),
    ],
    ids=[
        "zeros",
        "no-msix",
        "after-msix-refusal",
        "unhealthy-status",
        "mismatched-addr",
        "missing-driver-line",
    ],
)
def test_decision_non_host_stall_probe_failures(log):
    assert check_virtio_rng_probe(log).outcome is ProbeOutcome.PROBE_FAILED
    assert check_virtio_rng_probe(log, backend=_healthy_egd()).outcome is ProbeOutcome.PROBE_FAILED


class _FakeMachine:
    def __init__(self, output: str) -> None:
        self.output = output
        self.closed = False
        self.expected: list[str] = []

    def expect(self, pattern, timeout: float = 30):
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        self.expected.append(rx.pattern)
        m = rx.search(self.output)
        assert m, f"pattern {rx.pattern!r} not in fake output"
        return m

    def close(self) -> None:
        self.closed = True


class _FakeEgd:
    def __init__(self, snap: EgdSnapshot) -> None:
        self._snap = snap
        self.entered = False
        self.exited = False
        self.qemu_args = ["-device", "virtio-rng-pci,rng=fake"]

    def snapshot(self) -> EgdSnapshot:
        return self._snap

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, *exc):
        self.exited = True


def test_boot_with_virtio_rng_reboots_on_host_stall_then_succeeds():
    machines = [_FakeMachine(TIMEOUT_BOOT_LOG), _FakeMachine(HEALTHY_BOOT_LOG)]
    calls = 0

    def fake_boot(variant, **kwargs):
        nonlocal calls
        m = machines[calls]
        calls += 1
        return m

    with pytest.warns(UserWarning, match="rebooting after host-stalled virtio-rng probe"):
        m = boot_with_virtio_rng(fake_boot, "qemutest", attempts=3)

    assert calls == 2
    assert m is machines[1]
    assert machines[0].closed is True
    assert machines[1].closed is False


def test_boot_with_virtio_rng_fails_when_all_attempts_stall():
    machines = [_FakeMachine(TIMEOUT_BOOT_LOG) for _ in range(3)]
    calls = 0

    def fake_boot(variant, **kwargs):
        nonlocal calls
        m = machines[calls]
        calls += 1
        return m

    with (
        pytest.warns(UserWarning, match="rebooting after host-stalled virtio-rng probe"),
        pytest.raises(AssertionError, match="missed its deadline on all 3 boot attempts"),
    ):
        boot_with_virtio_rng(fake_boot, "qemutest", attempts=3)

    assert calls == 3
    assert all(m.closed for m in machines)


def test_boot_with_egd_rng_reboots_only_for_healthy_stall_not_silent_device():
    # Healthy EGD stall on attempt 1 -> reboot and succeed on attempt 2.
    machines = [_FakeMachine(TIMEOUT_BOOT_LOG), _FakeMachine(HEALTHY_BOOT_LOG)]
    egds = [_FakeEgd(_healthy_egd()), _FakeEgd(_healthy_egd())]
    boot_calls = 0
    egd_calls = 0

    def fake_boot(variant, **kwargs):
        nonlocal boot_calls
        m = machines[boot_calls]
        boot_calls += 1
        return m

    def fake_egd():
        nonlocal egd_calls
        e = egds[egd_calls]
        egd_calls += 1
        return e

    ctx = boot_with_egd_rng(fake_boot, "qemutest", attempts=3, egd_factory=fake_egd)
    with pytest.warns(UserWarning, match="EGD backend was healthy"):
        m, e = ctx.__enter__()
    try:
        assert m is machines[1] and e is egds[1]
        assert machines[0].closed and egds[0].exited
        assert not machines[1].closed and not egds[1].exited
    finally:
        ctx.__exit__(None, None, None)
    assert machines[1].closed and egds[1].exited

    # Silent EGD backend during probe -> fail immediately on attempt 1, no retry.
    silent_machines = [_FakeMachine(TIMEOUT_BOOT_LOG), _FakeMachine(HEALTHY_BOOT_LOG)]
    silent_snap = EgdSnapshot(
        connected=True,
        silenced=True,
        ignored=1,
        error=None,
        requests=(EgdRequest(count=32, arrived=1.0, answered=None),),
    )
    silent_egd = _FakeEgd(silent_snap)
    silent_calls = 0

    def fake_silent_boot(variant, **kwargs):
        nonlocal silent_calls
        m = silent_machines[silent_calls]
        silent_calls += 1
        return m

    with (
        pytest.raises(AssertionError, match="device-silent"),
        boot_with_egd_rng(fake_silent_boot, "qemutest", attempts=3, egd_factory=lambda: silent_egd),
    ):
        pass
    assert silent_calls == 1
    assert silent_machines[0].closed and silent_egd.exited


def test_decision_multi_device_probe_outcomes():
    # First virtio-rng timed out cleanly on a busy host, second bound: still a
    # host stall because the first device's failure broke the boot precondition.
    first_timed_out = (
        "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
        "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
        "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
        "the device didn't answer in 1000 ms (status 0x0f) (1 DMA runs left outstanding)\n"
        "[    1.205000] INFO  drivers: probing virtio-rng on 0000:00:04.0\n"
        "[    1.206000] INFO  rng: sources: virtio-rng\n"
    )
    assert check_virtio_rng_probe(first_timed_out).outcome is ProbeOutcome.HOST_STALL

    # One real failure alongside a timeout is PROBE_FAILED, never retried.
    mixed = (
        "[    0.200000] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
        "unusable device: its first answer is 32 bytes of 0x00\n"
        + TIMEOUT_BOOT_LOG.replace("0000:00:03.0", "0000:00:04.0")
    )
    assert check_virtio_rng_probe(mixed).outcome is ProbeOutcome.PROBE_FAILED


def test_boot_with_virtio_rng_does_not_retry_non_timeout_probe_failure():
    zeros_log = (
        "[    0.200000] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
        "unusable device: its first answer is 32 bytes of 0x00\n"
        "[    0.201000] INFO  rng: no randomness source has answered\n"
    )
    machines = [_FakeMachine(zeros_log), _FakeMachine(HEALTHY_BOOT_LOG)]
    calls = 0

    def fake_boot(variant, **kwargs):
        nonlocal calls
        m = machines[calls]
        calls += 1
        return m

    with pytest.raises(AssertionError, match="probe-failed"):
        boot_with_virtio_rng(fake_boot, "qemutest", attempts=3)

    assert calls == 1
    assert machines[0].closed is True


def test_egd_server_records_request_timestamps_and_silence():
    egd = EgdServer()
    server_sock, client = socket.socketpair()
    thread = threading.Thread(target=egd._serve_conn, args=(server_sock,), daemon=True)
    thread.start()
    try:
        with client:
            client.settimeout(5)
            client.sendall(bytes([0x02, 32]))
            got = bytearray()
            while len(got) < 32:
                chunk = client.recv(32 - len(got))
                assert chunk
                got += chunk
            assert len(got) == 32
            snap = egd.snapshot()
            assert snap.connected is True
            assert snap.silenced is False
            assert snap.ignored == 0
            assert snap.error is None
            assert len(snap.requests) == 1
            req = snap.requests[0]
            assert req.count == 32
            assert req.answered is not None and req.answered >= req.arrived

            egd.silence()
            client.sendall(bytes([0x02, 16]))
            assert egd.wait_ignored(5)
            snap2 = egd.snapshot()
            assert snap2.silenced is True
            assert snap2.ignored == 1
            assert len(snap2.requests) == 2
            assert snap2.requests[1].count == 16
            assert snap2.requests[1].answered is None
    finally:
        egd._stop.set()
        thread.join(timeout=5)
