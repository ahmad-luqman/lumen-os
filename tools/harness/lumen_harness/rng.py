"""virtio-rng boot-probe precondition and EGD entropy backend (#496).

The kernel's virtio-rng driver (`kernel/src/rng.rs`) keeps a 1000 ms deadline
per request, including its probe's first seed request. On a loaded host, the
host can stall QEMU's main loop or the EGD server thread past 1000 ms while the
guest's clock runs on, causing a healthy backend to miss the probe deadline.

This module makes "the probe answered in time" an explicit precondition decided
from what the kernel printed and what the backend saw:
- `check_virtio_rng_probe` classifies a boot as `HEALTHY`, `HOST_STALL`,
  `DEVICE_SILENT`, `BACKEND_ERROR`, or `PROBE_FAILED`.
- `boot_with_virtio_rng` and `boot_with_egd_rng` reboot only on `HOST_STALL`,
  up to a small fixed number of attempts, failing at once on any real device or
  backend failure and failing if every attempt stalls.
"""

from __future__ import annotations

import itertools
import os
import re
import socket
import threading
import time
import warnings
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

from lumen_harness.klog import STAMP

if TYPE_CHECKING:
    from lumen_harness.qemu import Machine

DEFAULT_PROBE_ATTEMPTS = 3

# Virtio 1.0 healthy device status: ACKNOWLEDGE(1) | DRIVER(2) | DRIVER_OK(4) | FEATURES_OK(8).
HEALTHY_VIRTIO_STATUS = "0x0f"

# Logged once per boot by `rng::init()` right after `drivers::probe_all()`.
RNG_INIT_LINE = re.compile(rf"{STAMP} INFO  rng: [^\n]+\n")

# Logged by `rng::bring_up` (`kernel/src/rng.rs`) when the probe's first
# request hits its 1000 ms deadline.
PROBE_REQUEST_TIMEOUT = re.compile(
    rf"{STAMP} WARN  rng: virtio-rng on (?P<addr>\S+): its first request: "
    r"the device didn't answer within the request's (?P<deadline_ms>\d+) ms "
    r"\(status (?P<status>0x[0-9a-f]{2})\)\n"
)

# Logged by `drivers::probe_with` (`kernel/src/drivers.rs`) right after the
# failed probe. Intentionally does NOT match `(after MSI-X: ...)` — a latched
# vector error is a broken device, never a host stall.
PROBE_FAILED_TIMEOUT = re.compile(
    rf"{STAMP} WARN  drivers: (?P<addr>\S+): virtio-rng probe failed: "
    r"the device didn't answer in (?P<waited_ms>\d+) ms "
    r"\(status (?P<status>0x[0-9a-f]{2})\)"
    r"(?: \((?P<leaked>\d+) DMA runs left outstanding\))?\n"
)

# Any virtio-rng probe failure line (timeout or otherwise).
PROBE_FAILED_ANY = re.compile(
    rf"{STAMP} WARN  drivers: (?P<addr>\S+): virtio-rng probe failed: (?P<reason>[^\n]+)\n"
)


@dataclass(frozen=True)
class EgdRequest:
    """One `[0x02, count]` entropy request observed by `EgdServer`."""

    count: int
    arrived: float
    answered: float | None


@dataclass(frozen=True)
class EgdSnapshot:
    """Point-in-time state of an `EgdServer` used to judge a probe outcome."""

    connected: bool
    silenced: bool
    ignored: int
    error: str | None
    requests: tuple[EgdRequest, ...]


class ProbeOutcome(Enum):
    HEALTHY = "healthy"
    HOST_STALL = "host-stall"
    DEVICE_SILENT = "device-silent"
    BACKEND_ERROR = "backend-error"
    PROBE_FAILED = "probe-failed"


@dataclass(frozen=True)
class ProbeCheck:
    outcome: ProbeOutcome
    reason: str
    addr: str | None = None


def check_virtio_rng_probe(output: str, backend: EgdSnapshot | None = None) -> ProbeCheck:
    """Decide whether a boot's virtio-rng probe succeeded, missed its deadline
    because of a host stall on a healthy backend, or failed for a real device
    or backend reason.

    For an EGD backend (`backend is not None`), a clean 1000 ms timeout with
    healthy virtio status (`0x0f`) is classified as `HOST_STALL` only when the
    server accepted QEMU's connection, had no errors, was not silenced, and
    answered every request it received. Any silence (`silenced`, `ignored > 0`,
    or an unanswered request) is `DEVICE_SILENT`; an error or missing
    connection is `BACKEND_ERROR`.

    For file/`/dev/urandom`/builtin backends (`backend is None`), the kernel's
    clean `status 0x0f` probe-timeout pair alone identifies a `HOST_STALL`. Any
    other probe failure (zeros, missing/refused MSI-X, unhealthy device status)
    is `PROBE_FAILED`.
    """
    if backend is not None and backend.error is not None:
        return ProbeCheck(ProbeOutcome.BACKEND_ERROR, f"EGD backend error: {backend.error}")

    failed = list(PROBE_FAILED_ANY.finditer(output))
    req_timeouts = {m["addr"]: m for m in PROBE_REQUEST_TIMEOUT.finditer(output)}
    if not failed:
        if req_timeouts:
            addr = next(iter(req_timeouts))
            return ProbeCheck(
                ProbeOutcome.PROBE_FAILED,
                f"virtio-rng on {addr} logged a first-request timeout without a driver probe-failed line",
                addr=addr,
            )
        return ProbeCheck(ProbeOutcome.HEALTHY, "virtio-rng probe succeeded")

    clean_timeouts: list[tuple[re.Match[str], re.Match[str]]] = []
    for match in failed:
        addr = match["addr"]
        drv_tm = PROBE_FAILED_TIMEOUT.fullmatch(match.group(0))
        req_tm = req_timeouts.get(addr)
        if (
            drv_tm is None
            or req_tm is None
            or drv_tm["status"] != HEALTHY_VIRTIO_STATUS
            or req_tm["status"] != HEALTHY_VIRTIO_STATUS
        ):
            return ProbeCheck(
                ProbeOutcome.PROBE_FAILED,
                f"virtio-rng on {addr} failed probe: {match['reason']}",
                addr=addr,
            )
        clean_timeouts.append((req_tm, drv_tm))

    req_tm, drv_tm = clean_timeouts[0]
    addr = drv_tm["addr"]
    if backend is None:
        return ProbeCheck(
            ProbeOutcome.HOST_STALL,
            (
                f"virtio-rng on {addr} missed its {req_tm['deadline_ms']} ms probe deadline "
                f"(waited {drv_tm['waited_ms']} ms, status {drv_tm['status']}) with a "
                "file/builtin backend"
            ),
            addr=addr,
        )

    if backend.silenced or backend.ignored > 0 or any(r.answered is None for r in backend.requests):
        return ProbeCheck(
            ProbeOutcome.DEVICE_SILENT,
            (
                f"virtio-rng on {addr} missed its probe deadline while EGD backend was silent "
                f"(silenced={backend.silenced}, ignored={backend.ignored}, "
                f"requests={len(backend.requests)})"
            ),
            addr=addr,
        )
    if not backend.connected:
        return ProbeCheck(
            ProbeOutcome.BACKEND_ERROR,
            (
                f"virtio-rng on {addr} missed its probe deadline and QEMU never connected to "
                "the EGD backend"
            ),
            addr=addr,
        )

    answered_count = len(backend.requests)
    max_ms = max(
        ((r.answered - r.arrived) * 1000.0 for r in backend.requests if r.answered is not None),
        default=0.0,
    )
    return ProbeCheck(
        ProbeOutcome.HOST_STALL,
        (
            f"virtio-rng on {addr} missed its {req_tm['deadline_ms']} ms probe deadline "
            f"(waited {drv_tm['waited_ms']} ms, status {drv_tm['status']}) although EGD backend "
            f"was healthy (connected, {answered_count} requests answered, max {max_ms:.1f} ms)"
        ),
        addr=addr,
    )


_egd_ids = itertools.count()


class EgdServer:
    """Minimal EGD (Entropy Gathering Daemon) server for QEMU's `rng-egd`.

    Answers QEMU's blocking-read requests (`[0x02, count]`) immediately with
    `os.urandom(count)` until `silence()` is called, then keeps the socket open
    and leaves every later request unanswered. Records arrival and answer
    timestamps for every request (`snapshot()`).
    """

    def __init__(self) -> None:
        # Short socket directory (macOS limits unix socket paths to ~104 bytes),
        # matching `Machine.qmp_path`.
        sock_dir = Path(os.environ.get("LUMEN_SOCK_DIR") or "/tmp")
        self.path = sock_dir / f"lumen-egd-{os.getpid()}-{next(_egd_ids)}.sock"
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._silent = threading.Event()
        self._saw_ignored = threading.Event()
        self._lock = threading.Lock()
        self._connected = False
        self._answered = 0
        self._ignored = 0
        self._requests: list[EgdRequest] = []
        self.error: str | None = None

    @property
    def qemu_args(self) -> list[str]:
        escaped = str(self.path).replace(",", ",,")
        return [
            "-chardev", f"socket,id=lumen-rng-egd,path={escaped}",
            "-object", "rng-egd,id=lumen-rng-backend,chardev=lumen-rng-egd",
            "-device", "virtio-rng-pci,id=lumen-rng,rng=lumen-rng-backend",
        ]  # fmt: skip

    @property
    def answered(self) -> int:
        with self._lock:
            return self._answered

    @property
    def ignored(self) -> int:
        with self._lock:
            return self._ignored

    def snapshot(self) -> EgdSnapshot:
        with self._lock:
            return EgdSnapshot(
                connected=self._connected,
                silenced=self._silent.is_set(),
                ignored=self._ignored,
                error=self.error,
                requests=tuple(self._requests),
            )

    def silence(self) -> None:
        self._silent.set()

    def wait_ignored(self, timeout: float = 5) -> bool:
        return self._saw_ignored.wait(timeout)

    def __enter__(self) -> Self:
        self.path.unlink(missing_ok=True)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(self.path))
            sock.listen(1)
            sock.settimeout(0.1)
        except BaseException:
            sock.close()
            self.path.unlink(missing_ok=True)
            raise
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._sock is not None:
            self._sock.close()
        self.path.unlink(missing_ok=True)

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n and not self._stop.is_set():
            try:
                chunk = conn.recv(n - len(buf))
            except TimeoutError:
                continue
            if not chunk:
                return None
            buf += chunk
        return bytes(buf) if len(buf) == n else None

    def _serve(self) -> None:
        assert self._sock is not None
        conn: socket.socket | None = None
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                    break
                except TimeoutError:
                    continue
            if conn is None:
                return
            self._serve_conn(conn)
        except BaseException as e:  # noqa: BLE001 -- any death is reported, not swallowed
            if not self._stop.is_set():
                with self._lock:
                    self.error = repr(e)

    def _serve_conn(self, conn: socket.socket) -> None:
        try:
            with self._lock:
                self._connected = True
            conn.settimeout(0.1)
            with conn:
                while not self._stop.is_set():
                    header = self._recv_exact(conn, 2)
                    if header is None:
                        return
                    arrived = time.monotonic()
                    cmd, count = header[0], header[1]
                    if cmd != 0x02:
                        with self._lock:
                            self.error = f"unexpected EGD command {cmd:#04x}"
                        return
                    if self._silent.is_set():
                        with self._lock:
                            self._ignored += 1
                            self._requests.append(EgdRequest(count, arrived, None))
                        self._saw_ignored.set()
                        continue
                    try:
                        if count:
                            conn.sendall(os.urandom(count))
                    except BaseException as e:  # noqa: BLE001
                        with self._lock:
                            self._requests.append(EgdRequest(count, arrived, None))
                            if not self._stop.is_set():
                                self.error = repr(e)
                        return
                    answered = time.monotonic()
                    with self._lock:
                        self._answered += 1
                        self._requests.append(EgdRequest(count, arrived, answered))
        except BaseException as e:  # noqa: BLE001 -- any death is reported, not swallowed
            if not self._stop.is_set():
                with self._lock:
                    self.error = repr(e)


def _boot_with_rng_probe(
    start: Callable[[], tuple[Machine, EgdServer | None]],
    *,
    attempts: int = DEFAULT_PROBE_ATTEMPTS,
    probe_timeout: float = 60,
) -> tuple[Machine, EgdServer | None]:
    if attempts < 1:
        raise ValueError(f"attempts={attempts!r}: expected at least 1")
    reasons: list[str] = []
    for attempt in range(1, attempts + 1):
        m, egd = start()
        try:
            m.expect(RNG_INIT_LINE, probe_timeout)
            snap = egd.snapshot() if egd is not None else None
            check = check_virtio_rng_probe(m.output, backend=snap)
        except BaseException:
            m.close()
            if egd is not None:
                egd.__exit__(None, None, None)
            raise
        if check.outcome is ProbeOutcome.HEALTHY:
            return m, egd
        if check.outcome is not ProbeOutcome.HOST_STALL:
            m.close()
            if egd is not None:
                egd.__exit__(None, None, None)
            raise AssertionError(
                f"virtio-rng probe precondition failed ({check.outcome.value}): {check.reason}"
            )
        reasons.append(f"attempt {attempt}/{attempts}: {check.reason}")
        warnings.warn(
            f"rebooting after host-stalled virtio-rng probe ({reasons[-1]})",
            stacklevel=3,
        )
        m.close()
        if egd is not None:
            egd.__exit__(None, None, None)
    raise AssertionError(
        f"virtio-rng probe missed its deadline on all {attempts} boot attempts:\n"
        + "\n".join(f"  - {r}" for r in reasons)
    )


def boot_with_virtio_rng(
    boot: Callable[..., Machine],
    variant: str = "qemutest",
    *,
    attempts: int = DEFAULT_PROBE_ATTEMPTS,
    probe_timeout: float = 60,
    **boot_kwargs: Any,
) -> Machine:
    """Boot a machine expecting its virtio-rng probe to answer in time (#496).

    Waits for `rng::init()`'s log line right after `drivers::probe_all()`. If
    the probe missed its 1000 ms deadline on a healthy file/builtin backend
    (`ProbeOutcome.HOST_STALL`), closes that machine and reboots up to
    `attempts` times; fails immediately on any other probe failure or after
    `attempts` consecutive host stalls.
    """
    m, _ = _boot_with_rng_probe(
        lambda: (boot(variant, **boot_kwargs), None),
        attempts=attempts,
        probe_timeout=probe_timeout,
    )
    return m


@contextmanager
def boot_with_egd_rng(
    boot: Callable[..., Machine],
    variant: str = "qemutest",
    *,
    extra: Sequence[str] = (),
    attempts: int = DEFAULT_PROBE_ATTEMPTS,
    probe_timeout: float = 60,
    egd_factory: Callable[[], EgdServer] = EgdServer,
    **boot_kwargs: Any,
) -> Iterator[tuple[Machine, EgdServer]]:
    """Boot a machine backed by a fresh `EgdServer` expecting its virtio-rng
    probe to answer in time (#496).

    Each attempt starts its own `EgdServer`. Only a `HOST_STALL` (healthy,
    connected, unsilenced EGD backend) triggers a reboot; a silent or broken
    backend fails immediately without retrying.
    """

    def start() -> tuple[Machine, EgdServer]:
        egd = egd_factory()
        egd.__enter__()
        try:
            m = boot(variant, extra=[*extra, *egd.qemu_args], **boot_kwargs)
        except BaseException:
            egd.__exit__(None, None, None)
            raise
        return m, egd

    m, egd = _boot_with_rng_probe(start, attempts=attempts, probe_timeout=probe_timeout)
    assert egd is not None
    try:
        yield m, egd
    finally:
        m.close()
        egd.__exit__(None, None, None)
