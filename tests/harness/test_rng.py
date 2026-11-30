"""Self-tests for `lumen_harness.rng` probe-precondition decision and EGD server (#496)."""

import re
import socket
import threading
from pathlib import Path

import pytest
from lumen_harness import artifact_dir, rng
from lumen_harness.qemu import Devices
from lumen_harness.rng import (
    KERNEL_BOOT_LINE,
    RNG_INIT_LINE,
    EgdRequest,
    EgdServer,
    EgdSnapshot,
    ProbeOutcome,
    boot_for_devices,
    boot_with_egd_rng,
    boot_with_virtio_rng,
    check_virtio_rng_probe,
)

ROOT = Path(__file__).resolve().parents[2]

KERNEL_START_LINE = "[    ?.??????] INFO  boot: Lumen 0.1.0 (x86_64) booting\n"

HEALTHY_BOOT_LOG = (
    KERNEL_START_LINE
    + "[    0.200000] INFO  drivers: probing virtio-rng on 0000:00:03.0\n"
    + "[    0.205000] INFO  drivers: 1 bound, 0 failed, 0 declined, 0 not probed (5 driver rows)\n"
    + "[    0.205100] INFO  rng: sources: virtio-rng\n"
)

# Modelled on CI run 45725792872 (attempt 1) when the host stalled the probe.
TIMEOUT_BOOT_LOG = (
    KERNEL_START_LINE
    + "[    0.200000] INFO  drivers: probing virtio-rng on 0000:00:03.0\n"
    + "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
    + "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
    + "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
    + "the device didn't answer in 1000 ms (status 0x0f) (1 DMA runs left outstanding)\n"
    + "[    1.201600] INFO  drivers: 0 bound, 1 failed, 0 declined, 0 not probed (5 driver rows)\n"
    + "[    1.201700] INFO  rng: no randomness source has answered "
    + "(no RDRAND, and the virtio-rng device failed (lspci says why)): "
    + "`random` refuses until one does\n"
)


def _healthy_egd(requests: tuple[EgdRequest, ...] | None = None) -> EgdSnapshot:
    reqs = (EgdRequest(count=64, arrived=1.0, answered=1.001),) if requests is None else requests
    return EgdSnapshot(connected=True, error=None, requests=reqs)


def test_probe_timeout_patterns_match_kernel_format_strings():
    # Pin our regexes against the kernel's actual format strings so a log edit
    # cannot silently disable the precondition, firmware baseline, or stall check.
    assert (
        'info!(target: "boot", "Lumen {VERSION} (x86_64) booting");'
        in (ROOT / "kernel/src/main.rs").read_text()
    )
    rng_src = (ROOT / "kernel/src/rng.rs").read_text()
    assert 'info!(target: "rng", "sources: {s}");' in rng_src
    assert "`random` refuses until one does" in rng_src
    assert "virtio-rng on {addr}: its first request:" in rng_src
    assert "the device didn't answer within the request's {} ms (status {status:#04x})" in rng_src
    assert "{}: {} probe failed: {e}{vector}{left}" in (ROOT / "kernel/src/drivers.rs").read_text()
    assert (
        "the device didn't answer in {} ms (status {status:#04x})"
        in (ROOT / "kernel/src/virtio.rs").read_text()
    )


def test_kernel_boot_and_rng_init_lines():
    assert KERNEL_BOOT_LINE.search(KERNEL_START_LINE) is not None
    assert (
        KERNEL_BOOT_LINE.search("[    0.001234] INFO  boot: Lumen 0.1.0 (x86_64) booting\n")
        is not None
    )
    # `rng::probe` logs "already bound; one is enough" for a second device
    # before `rng::init()` runs; RNG_INIT_LINE must wait for `rng::init()`.
    already_bound = (
        "[    0.204000] INFO  rng: 0000:00:04.0: a virtio-rng device is already bound; "
        "one is enough\n"
    )
    assert RNG_INIT_LINE.search(already_bound) is None
    assert RNG_INIT_LINE.search("[    0.205100] INFO  rng: sources: virtio-rng\n") is not None
    assert (
        RNG_INIT_LINE.search("[    0.205100] INFO  rng: sources: RDRAND, virtio-rng\n") is not None
    )
    assert (
        RNG_INIT_LINE.search(
            "[    0.205100] INFO  rng: no randomness source has answered "
            "(no RDRAND, and no virtio-rng device bound): `random` refuses until one does\n"
        )
        is not None
    )


def test_decision_healthy_boot_requires_positive_virtio_evidence():
    assert check_virtio_rng_probe(HEALTHY_BOOT_LOG).outcome is ProbeOutcome.HEALTHY
    assert (
        check_virtio_rng_probe(HEALTHY_BOOT_LOG, backend=_healthy_egd()).outcome
        is ProbeOutcome.HEALTHY
    )
    both_sources = "[    0.205100] INFO  rng: sources: RDRAND, virtio-rng\n"
    assert check_virtio_rng_probe(both_sources).outcome is ProbeOutcome.HEALTHY

    # No probe failure, yet virtio-rng is absent from `INFO  rng: sources:` -> FAILED.
    rdrand_only = "[    0.205100] INFO  rng: sources: RDRAND\n"
    no_source = (
        "[    0.205100] INFO  rng: no randomness source has answered "
        "(no RDRAND, and no virtio-rng device bound): `random` refuses until one does\n"
    )
    for log in (rdrand_only, no_source):
        check = check_virtio_rng_probe(log)
        assert check.outcome is ProbeOutcome.FAILED
        assert "not listed" in check.reason


def test_decision_host_stall_with_healthy_egd_backend():
    # Firmware made a slow 500 ms read before baseline=1; kernel made two fast
    # reads after baseline=1. Latency and count must cover post-baseline only.
    check = check_virtio_rng_probe(
        TIMEOUT_BOOT_LOG,
        backend=_healthy_egd(
            (
                EgdRequest(count=64, arrived=1.0, answered=1.500),
                EgdRequest(count=32, arrived=10.0, answered=10.002),
                EgdRequest(count=32, arrived=10.5, answered=10.515),
            )
        ),
        baseline=1,
    )
    assert check.outcome is ProbeOutcome.HOST_STALL
    assert check.addr == "0000:00:03.0"
    assert "2 post-boot requests answered" in check.reason
    assert "max EGD answer latency 15.0 ms" in check.reason

    # Answered firmware requests before baseline, none after -> FAILED.
    firmware_only = check_virtio_rng_probe(
        TIMEOUT_BOOT_LOG,
        backend=_healthy_egd(
            (
                EgdRequest(count=64, arrived=1.0, answered=1.001),
                EgdRequest(count=96, arrived=1.1, answered=1.102),
            )
        ),
        baseline=2,
    )
    assert firmware_only.outcome is ProbeOutcome.FAILED
    assert "no request reached the EGD backend after the kernel started" in firmware_only.reason

    # Zero requests overall (baseline=0) -> FAILED.
    no_reqs = check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=_healthy_egd(()))
    assert no_reqs.outcome is ProbeOutcome.FAILED
    assert "no request reached the EGD backend after the kernel started" in no_reqs.reason


def test_decision_host_stall_with_file_or_builtin_backend():
    check = check_virtio_rng_probe(TIMEOUT_BOOT_LOG)
    assert check.outcome is ProbeOutcome.HOST_STALL
    assert check.addr == "0000:00:03.0"
    assert "treated as host stall" in check.reason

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
    ("requests", "baseline"),
    [
        ((EgdRequest(count=32, arrived=1.0, answered=None),), 0),
        (
            (
                EgdRequest(count=64, arrived=1.0, answered=1.001),
                EgdRequest(count=32, arrived=2.0, answered=None),
            ),
            1,
        ),
    ],
    ids=["first-unanswered", "post-baseline-unanswered"],
)
def test_decision_device_really_silent_is_failed(requests, baseline):
    backend = EgdSnapshot(connected=True, error=None, requests=requests)
    check = check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=backend, baseline=baseline)
    assert check.outcome is ProbeOutcome.FAILED
    assert "silent" in check.reason


def test_decision_backend_errors_are_failed():
    # Error in EGD server fails even when the kernel log itself looks healthy.
    errored = EgdSnapshot(connected=True, error="BrokenPipeError()", requests=())
    check_healthy = check_virtio_rng_probe(HEALTHY_BOOT_LOG, backend=errored)
    assert check_healthy.outcome is ProbeOutcome.FAILED
    assert "EGD backend error" in check_healthy.reason

    check_timeout = check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=errored)
    assert check_timeout.outcome is ProbeOutcome.FAILED
    assert "EGD backend error" in check_timeout.reason

    # Timeout when QEMU never even connected to the EGD socket is a backend
    # wiring error, never a host stall.
    unconnected = EgdSnapshot(connected=False, error=None, requests=())
    check_unconn = check_virtio_rng_probe(TIMEOUT_BOOT_LOG, backend=unconnected)
    assert check_unconn.outcome is ProbeOutcome.FAILED
    assert "never connected" in check_unconn.reason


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
        # Unhealthy virtio status on both lines.
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x8f)\n"
            "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
            "the device didn't answer in 1000 ms (status 0x8f)\n"
        ),
        # Unhealthy virtio status on the rng line only.
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x8f)\n"
            "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
            "the device didn't answer in 1000 ms (status 0x0f)\n"
        ),
        # Unhealthy virtio status on the drivers line only.
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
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
        # First-request timeout with `sources: virtio-rng` present and no driver
        # probe-failed line: pins the `if req_timeouts:` branch specifically.
        (
            "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
            "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
            "[    1.205000] INFO  rng: sources: virtio-rng\n"
        ),
    ],
    ids=[
        "zeros",
        "no-msix",
        "after-msix-refusal",
        "unhealthy-status-both",
        "unhealthy-status-rng-only",
        "unhealthy-status-drivers-only",
        "mismatched-addr",
        "missing-driver-line-with-sources",
    ],
)
def test_decision_non_host_stall_probe_failures(log):
    assert check_virtio_rng_probe(log).outcome is ProbeOutcome.FAILED
    assert check_virtio_rng_probe(log, backend=_healthy_egd()).outcome is ProbeOutcome.FAILED


def test_decision_multi_device_probe_outcomes():
    # First virtio-rng timed out cleanly while a second one later bound (e.g.
    # test_a_second_virtio_rng_is_declined): treated as HOST_STALL rather than
    # HEALTHY because the first device's timeout broke the clean-boot precondition.
    first_timed_out = (
        "[    1.201000] WARN  rng: virtio-rng on 0000:00:03.0: its first request: "
        "the device didn't answer within the request's 1000 ms (status 0x0f)\n"
        "[    1.201500] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
        "the device didn't answer in 1000 ms (status 0x0f) (1 DMA runs left outstanding)\n"
        "[    1.205000] INFO  drivers: probing virtio-rng on 0000:00:04.0\n"
        "[    1.206000] INFO  rng: sources: virtio-rng\n"
    )
    assert check_virtio_rng_probe(first_timed_out).outcome is ProbeOutcome.HOST_STALL

    # One real failure alongside a timeout is FAILED, never retried.
    mixed = (
        "[    0.200000] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
        "unusable device: its first answer is 32 bytes of 0x00\n"
        + TIMEOUT_BOOT_LOG.replace("0000:00:03.0", "0000:00:04.0")
    )
    assert check_virtio_rng_probe(mixed).outcome is ProbeOutcome.FAILED


class _FakeNode:
    def __init__(self, nodeid: str = "tests/scenarios/test_dev.py::test_fake") -> None:
        self.nodeid = nodeid
        self.user_properties: list[tuple[str, object]] = []


class _FakeMachine:
    def __init__(
        self,
        output: str,
        *,
        artifacts: Path | None = None,
        expect_error: BaseException | None = None,
        on_expect=None,
    ) -> None:
        self.output = output
        self.artifacts = artifacts
        self._expect_error = expect_error
        self._on_expect = on_expect
        self.closed = False
        self.expected: list[str] = []

    def expect(self, pattern, timeout: float = 30):
        if self._expect_error is not None:
            raise self._expect_error
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        self.expected.append(rx.pattern)
        if self._on_expect is not None:
            self._on_expect(rx)
        m = rx.search(self.output)
        assert m, f"pattern {rx.pattern!r} not in fake output"
        return m

    def close(self) -> None:
        self.closed = True


class _FakeEgd:
    def __init__(
        self,
        initial: EgdSnapshot,
        *,
        after_boot: EgdSnapshot | None = None,
        args: list[str] | None = None,
    ) -> None:
        self._snap = initial
        self._after_boot = after_boot
        self.entered = False
        self.exited = False
        self.qemu_args = args or ["-device", "virtio-rng-pci,rng=fake"]

    def advance_to_probe(self) -> None:
        if self._after_boot is not None:
            self._snap = self._after_boot

    def snapshot(self) -> EgdSnapshot:
        return self._snap

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, *exc):
        self.exited = True


def test_boot_with_virtio_rng_retries_durably_per_boot_and_restores_blk_image(
    tmp_path, capsys, monkeypatch
):
    disk = tmp_path / "disk.ext4"
    disk.write_bytes(b"PRISTINE-EXT4-BYTES")
    art1 = tmp_path / "art1"
    art1.mkdir()
    (art1 / "serial.log").write_text("boot1 attempt1 serial\n")
    (art1 / "qemu.log").write_text("boot1 attempt1 qemu\n")
    art2 = tmp_path / "art2"
    art2.mkdir()
    art3 = tmp_path / "art3"
    art3.mkdir()
    (art3 / "serial.log").write_text("boot2 attempt1 serial\n")
    (art3 / "qemu.log").write_text("boot2 attempt1 qemu\n")
    retry_root = tmp_path / "rng-retries"
    node = _FakeNode("tests/scenarios/test_fs.py::test_disk_retry")

    # Plant a stale retry directory from an earlier run; the first helper call
    # must clear it, while the second helper call in the same test must keep
    # boot-1's logs alongside boot-2's.
    stale = artifact_dir(retry_root, node.nodeid) / "boot-1" / "attempt-9"
    stale.mkdir(parents=True)
    (stale / "serial.log").write_text("stale\n")

    # Simulate CoW reflink cleanly regardless of host filesystem.
    def fake_reflink(src: Path, dst: Path) -> bool:
        dst.write_bytes(src.read_bytes())
        return True

    monkeypatch.setattr(rng, "_try_reflink", fake_reflink)

    machines_b1 = [
        _FakeMachine(TIMEOUT_BOOT_LOG, artifacts=art1),
        _FakeMachine(HEALTHY_BOOT_LOG, artifacts=art2),
    ]
    seen_disk_bytes: list[bytes] = []

    def fake_boot_1(variant, **kwargs):
        idx = len(seen_disk_bytes)
        seen_disk_bytes.append(disk.read_bytes())
        if idx == 0:
            disk.write_bytes(b"HALF-MOUNTED-DIRTY!")
        return machines_b1[idx]

    with pytest.warns(UserWarning, match=rf"RNG-PROBE-RETRY {re.escape(node.nodeid)} attempt 1:"):
        m1 = boot_with_virtio_rng(
            fake_boot_1,
            "qemutest",
            attempts=3,
            devices=Devices(blk_image=disk, rng=True),
            node=node,
            retry_root=retry_root,
        )

    assert m1 is machines_b1[1]
    assert machines_b1[0].closed is True
    assert machines_b1[1].closed is False
    assert seen_disk_bytes == [b"PRISTINE-EXT4-BYTES", b"PRISTINE-EXT4-BYTES"]
    assert [p.name for p in tmp_path.glob("*.pristine.*")] == []
    assert not stale.exists()

    # Second boot in the same test gets `boot-2/attempt-1` without clobbering `boot-1`.
    machines_b2 = [
        _FakeMachine(TIMEOUT_BOOT_LOG, artifacts=art3),
        _FakeMachine(HEALTHY_BOOT_LOG, artifacts=art2),
    ]
    b2_calls = 0

    def fake_boot_2(variant, **kwargs):
        nonlocal b2_calls
        m = machines_b2[b2_calls]
        b2_calls += 1
        return m

    with pytest.warns(UserWarning, match=rf"RNG-PROBE-RETRY {re.escape(node.nodeid)} attempt 1:"):
        m2 = boot_with_virtio_rng(
            fake_boot_2,
            "qemutest",
            attempts=3,
            node=node,
            retry_root=retry_root,
        )

    assert m2 is machines_b2[1]
    assert len(node.user_properties) == 2
    assert node.user_properties[0][0] == "rng_probe_retries"
    saved1 = artifact_dir(retry_root, node.nodeid) / "boot-1" / "attempt-1"
    saved2 = artifact_dir(retry_root, node.nodeid) / "boot-2" / "attempt-1"
    assert (saved1 / "serial.log").read_text() == "boot1 attempt1 serial\n"
    assert (saved1 / "qemu.log").read_text() == "boot1 attempt1 qemu\n"
    assert (saved2 / "serial.log").read_text() == "boot2 attempt1 serial\n"
    assert (saved2 / "qemu.log").read_text() == "boot2 attempt1 qemu\n"
    err = capsys.readouterr().err
    assert f"RNG-PROBE-RETRY {node.nodeid} attempt 1: " in err


def test_readonly_and_non_reflink_blk_image_skip_upfront_copy(tmp_path, monkeypatch):
    disk = tmp_path / "ro.ext4"
    disk.write_bytes(b"READONLY-IMAGE")
    reflink_calls = 0

    def fail_reflink(src: Path, dst: Path) -> bool:
        nonlocal reflink_calls
        reflink_calls += 1
        return False

    monkeypatch.setattr(rng, "_try_reflink", fail_reflink)

    # Read-only blk_image must never attempt any backup.
    m_ro = _FakeMachine(HEALTHY_BOOT_LOG)
    assert (
        boot_with_virtio_rng(
            lambda variant, **kw: m_ro,
            "qemutest",
            attempts=3,
            devices=Devices(blk_image=disk, blk_readonly=True, rng=True),
            retry_root=tmp_path / "retries",
        )
        is m_ro
    )
    assert reflink_calls == 0
    assert [p.name for p in tmp_path.glob("*.pristine.*")] == []

    # Writable blk_image without reflink makes no copy and notes it on retry.
    machines = [_FakeMachine(TIMEOUT_BOOT_LOG), _FakeMachine(HEALTHY_BOOT_LOG)]
    idx = 0

    def fake_boot(variant, **kw):
        nonlocal idx
        m = machines[idx]
        idx += 1
        return m

    with pytest.warns(UserWarning, match="not restored: filesystem has no CoW reflink"):
        m_rw = boot_with_virtio_rng(
            fake_boot,
            "qemutest",
            attempts=3,
            devices=Devices(blk_image=disk, rng=True),
            retry_root=tmp_path / "retries",
        )
    assert m_rw is machines[1]
    assert reflink_calls == 1
    assert [p.name for p in tmp_path.glob("*.pristine.*")] == []


def test_boot_with_virtio_rng_fails_when_all_attempts_stall(tmp_path, capsys):
    retry_root = tmp_path / "rng-retries"
    node = _FakeNode("tests/scenarios/test_dev.py::test_all_stall")
    machines = [_FakeMachine(TIMEOUT_BOOT_LOG) for _ in range(3)]
    calls = 0

    def fake_boot(variant, **kwargs):
        nonlocal calls
        m = machines[calls]
        calls += 1
        return m

    with (
        pytest.warns(UserWarning, match="RNG-PROBE-RETRY"),
        pytest.raises(AssertionError, match="missed its deadline on all 3 boot attempts"),
    ):
        boot_with_virtio_rng(fake_boot, "qemutest", attempts=3, node=node, retry_root=retry_root)

    assert calls == 3
    assert all(m.closed for m in machines)
    assert len(node.user_properties) == 2
    err = capsys.readouterr().err
    assert f"RNG-PROBE-RETRY {node.nodeid} attempt 1:" in err
    assert f"RNG-PROBE-RETRY {node.nodeid} attempt 2:" in err


def test_boot_with_virtio_rng_does_not_retry_non_timeout_probe_failure(tmp_path):
    zeros_log = (
        "[    0.200000] WARN  drivers: 0000:00:03.0: virtio-rng probe failed: "
        "unusable device: its first answer is 32 bytes of 0x00\n"
        "[    0.201000] INFO  rng: no randomness source has answered: "
        "`random` refuses until one does\n"
    )
    node = _FakeNode()
    machines = [_FakeMachine(zeros_log), _FakeMachine(HEALTHY_BOOT_LOG)]
    calls = 0

    def fake_boot(variant, **kwargs):
        nonlocal calls
        m = machines[calls]
        calls += 1
        return m

    with pytest.raises(AssertionError, match="virtio-rng probe precondition failed"):
        boot_with_virtio_rng(
            fake_boot, "qemutest", attempts=3, node=node, retry_root=tmp_path / "retries"
        )

    assert calls == 1
    assert machines[0].closed is True
    assert node.user_properties == []


def test_boot_with_virtio_rng_closes_machine_when_expect_raises(tmp_path):
    machine = _FakeMachine("", expect_error=RuntimeError("serial closed"))

    with pytest.raises(RuntimeError, match="serial closed"):
        boot_with_virtio_rng(
            lambda variant, **kw: machine,
            "qemutest",
            attempts=3,
            retry_root=tmp_path / "retries",
        )

    assert machine.closed is True


def test_boot_with_egd_rng_passes_args_uses_baseline_and_retries_only_healthy_stall(
    tmp_path, capsys
):
    # Healthy EGD stall: firmware read (1 request) recorded at KERNEL_BOOT_LINE,
    # then a kernel probe request arrives before RNG_INIT_LINE -> retry and
    # succeed on attempt 2.
    retry_root = tmp_path / "rng-retries"
    node = _FakeNode("tests/scenarios/test_dev.py::test_egd")
    fw_req = EgdRequest(count=64, arrived=1.0, answered=1.001)
    kern_req = EgdRequest(count=32, arrived=2.0, answered=2.004)
    egds = [
        _FakeEgd(
            _healthy_egd((fw_req,)),
            after_boot=_healthy_egd((fw_req, kern_req)),
            args=["-device", "virtio-rng-pci,rng=egd0"],
        ),
        _FakeEgd(
            _healthy_egd((fw_req,)),
            after_boot=_healthy_egd((fw_req, kern_req)),
            args=["-device", "virtio-rng-pci,rng=egd1"],
        ),
    ]
    machines = [
        _FakeMachine(
            TIMEOUT_BOOT_LOG,
            on_expect=lambda rx: egds[0].advance_to_probe() if rx is RNG_INIT_LINE else None,
        ),
        _FakeMachine(
            HEALTHY_BOOT_LOG,
            on_expect=lambda rx: egds[1].advance_to_probe() if rx is RNG_INIT_LINE else None,
        ),
    ]
    seen_extra: list[list[str]] = []
    boot_calls = 0
    egd_calls = 0

    def fake_boot(variant, **kwargs):
        nonlocal boot_calls
        seen_extra.append(list(kwargs["extra"]))
        m = machines[boot_calls]
        boot_calls += 1
        return m

    def fake_egd():
        nonlocal egd_calls
        e = egds[egd_calls]
        egd_calls += 1
        return e

    ctx = boot_with_egd_rng(
        fake_boot,
        "qemutest",
        extra=["-smp", "2"],
        attempts=3,
        egd_factory=fake_egd,
        node=node,
        retry_root=retry_root,
    )
    with pytest.warns(UserWarning, match=rf"RNG-PROBE-RETRY {re.escape(node.nodeid)} attempt 1:"):
        m, e = ctx.__enter__()
    try:
        assert m is machines[1]
        assert e is egds[1]
        assert machines[0].closed is True
        assert egds[0].exited is True
        assert machines[1].closed is False
        assert egds[1].exited is False
    finally:
        ctx.__exit__(None, None, None)
    assert machines[1].closed is True
    assert egds[1].exited is True
    assert seen_extra == [
        ["-smp", "2", "-device", "virtio-rng-pci,rng=egd0"],
        ["-smp", "2", "-device", "virtio-rng-pci,rng=egd1"],
    ]
    assert len(node.user_properties) == 1
    assert f"RNG-PROBE-RETRY {node.nodeid} attempt 1:" in capsys.readouterr().err

    # Firmware requests before KERNEL_BOOT_LINE, NO kernel request after -> FAILED
    # immediately on attempt 1 without retrying.
    fw_only_machines = [_FakeMachine(TIMEOUT_BOOT_LOG), _FakeMachine(HEALTHY_BOOT_LOG)]
    fw_only_egd = _FakeEgd(_healthy_egd((fw_req,)))
    fw_only_calls = 0

    def fake_fw_only_boot(variant, **kwargs):
        nonlocal fw_only_calls
        m = fw_only_machines[fw_only_calls]
        fw_only_calls += 1
        return m

    with (
        pytest.raises(AssertionError, match="no request reached the EGD backend after the kernel"),
        boot_with_egd_rng(
            fake_fw_only_boot,
            "qemutest",
            attempts=3,
            egd_factory=lambda: fw_only_egd,
            retry_root=retry_root,
        ),
    ):
        pass
    assert fw_only_calls == 1
    assert fw_only_machines[0].closed is True
    assert fw_only_egd.exited is True

    # Silent EGD backend during kernel probe -> fail immediately on attempt 1, no retry.
    silent_egd = _FakeEgd(
        _healthy_egd((fw_req,)),
        after_boot=EgdSnapshot(
            connected=True,
            error=None,
            requests=(fw_req, EgdRequest(count=32, arrived=2.0, answered=None)),
        ),
    )
    silent_machines = [
        _FakeMachine(
            TIMEOUT_BOOT_LOG,
            on_expect=lambda rx: silent_egd.advance_to_probe() if rx is RNG_INIT_LINE else None,
        ),
        _FakeMachine(HEALTHY_BOOT_LOG),
    ]
    silent_calls = 0

    def fake_silent_boot(variant, **kwargs):
        nonlocal silent_calls
        m = silent_machines[silent_calls]
        silent_calls += 1
        return m

    with (
        pytest.raises(AssertionError, match="silent"),
        boot_with_egd_rng(
            fake_silent_boot,
            "qemutest",
            attempts=3,
            egd_factory=lambda: silent_egd,
            retry_root=retry_root,
        ),
    ):
        pass
    assert silent_calls == 1
    assert silent_machines[0].closed is True
    assert silent_egd.exited is True

    # Cleanup when expect() raises inside boot_with_egd_rng.
    err_machine = _FakeMachine("", expect_error=RuntimeError("boot crashed"))
    err_egd = _FakeEgd(_healthy_egd())
    with (
        pytest.raises(RuntimeError, match="boot crashed"),
        boot_with_egd_rng(
            lambda variant, **kw: err_machine,
            "qemutest",
            attempts=3,
            egd_factory=lambda: err_egd,
            retry_root=retry_root,
        ),
    ):
        pass
    assert err_machine.closed is True
    assert err_egd.exited is True


def test_boot_for_devices_routes_by_rng_flag(tmp_path):
    # Devices(rng=True) runs the probe-precondition helper (waits on RNG_INIT_LINE).
    m_rng = _FakeMachine(HEALTHY_BOOT_LOG)
    got = boot_for_devices(
        lambda variant, **kw: m_rng,
        "qemutest",
        devices=Devices(rng=True),
        retry_root=tmp_path / "retries",
    )
    assert got is m_rng
    assert m_rng.expected == [RNG_INIT_LINE.pattern]

    # Devices(rng_no_msix=True) and absent devices bypass the precondition helper.
    for devices in (None, Devices(), Devices(rng_no_msix=True)):
        plain = _FakeMachine("no rng init line needed")
        seen_kw: dict[str, object] = {}

        def fake_plain(variant, *, _plain=plain, _seen=seen_kw, **kw):
            _seen.update(kw)
            return _plain

        assert boot_for_devices(fake_plain, "qemutest", devices=devices) is plain
        assert plain.expected == []
        if devices is None:
            assert "devices" not in seen_kw

    # expect_rng=True opts in even when rng comes via extra args rather than Devices(rng=True).
    m_extra = _FakeMachine(HEALTHY_BOOT_LOG)
    assert (
        boot_for_devices(
            lambda variant, **kw: m_extra,
            "qemutest",
            expect_rng=True,
            extra=["-device", "virtio-rng-pci"],
            retry_root=tmp_path / "retries",
        )
        is m_extra
    )
    assert m_extra.expected == [RNG_INIT_LINE.pattern]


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
            assert snap.error is None
            assert egd.answered == 1
            assert egd.ignored == 0
            assert len(snap.requests) == 1
            req = snap.requests[0]
            assert req.count == 32
            assert req.answered is not None
            assert req.answered >= req.arrived

            egd.silence()
            client.sendall(bytes([0x02, 16]))
            assert egd.wait_ignored(5)
            snap2 = egd.snapshot()
            assert egd.answered == 1
            assert egd.ignored == 1
            assert len(snap2.requests) == 2
            assert snap2.requests[1].count == 16
            assert snap2.requests[1].answered is None
    finally:
        egd._stop.set()
        thread.join(timeout=5)
