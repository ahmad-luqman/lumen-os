"""virtio-rng boot-probe precondition and EGD entropy backend (#496).

The kernel's virtio-rng driver (`kernel/src/rng.rs`) keeps a 1000 ms deadline
per request, including its probe's first seed request, and `StatusHandle::wait`
re-checks the used ring at the deadline (so a lost interrupt still succeeds).
A clean `status 0x0f` timeout therefore means QEMU never filled the buffer
before the deadline: either a host stall (QEMU's main loop or the EGD thread
stalled past 1000 ms while the guest's clock ran on) or a guest request that
never reached the device (e.g. a notify/avail race).

This module makes "the probe answered in time" an explicit boot precondition:
- `check_virtio_rng_probe` classifies a boot as `HEALTHY`, `HOST_STALL`, or
  `FAILED`. For an EGD backend, the helper records a `baseline` index into
  `EgdServer`'s request list once `KERNEL_BOOT_LINE` is logged (after
  `ExitBootServices`, so OVMF/bootloader reads are excluded), and `HOST_STALL`
  requires QEMU to have connected, at least one post-baseline request to have
  arrived, and every post-baseline request to have been answered (zero
  post-baseline requests is `FAILED`). For file/`/dev/urandom`/builtin
  backends there is no host-side request signal, so the classifier *treats* a
  clean `status 0x0f` timeout as a `HOST_STALL` — an honest limit that cannot
  tell a host stall from an intermittent notify/avail race on a single boot.
- `boot_with_virtio_rng`, `boot_for_devices`, and `boot_with_egd_rng` boot up
  to `DEFAULT_PROBE_ATTEMPTS` times only on `HOST_STALL`. For a writable
  `blk_image`, an upfront zero-copy CoW reflink snapshot (`cp -c` on Darwin,
  `cp --reflink=always` on Linux) is taken and restored before retries; where
  the filesystem has no reflink, no upfront copy is made and a retry logs a
  note that the image was not restored. Every retry is durable and visible even
  on green CI: it records `rng_probe_retries` in JUnit XML (`user_properties`),
  copies the stalled attempt's `serial.log` and `qemu.log` into
  `build/test-results/rng-retries/<module>/<test>/boot-<k>/attempt-<N>/`
  (uploaded by `ci-test-results` in `ci.yml` and `heavy-results-*` in
  `heavy.yml`; TCG re-runs write under `build/test-artifacts-tcg/rng-retries/`,
  uploaded by `test-artifacts` on failure), prints `RNG-PROBE-RETRY ...` to
  stderr, and emits the same line via `warnings.warn` so pytest's warnings
  summary displays it on passing runs (including under xdist).
"""

from __future__ import annotations

import itertools
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

from lumen_harness import BUILD_DIR, artifact_dir, rerun_dir
from lumen_harness.klog import STAMP

if TYPE_CHECKING:
    from lumen_harness.qemu import Devices, Machine

DEFAULT_PROBE_ATTEMPTS = 3
PROBE_TIMEOUT = 60

# Virtio 1.0 healthy device status: ACKNOWLEDGE(1) | DRIVER(2) | DRIVER_OK(4) | FEATURES_OK(8).
HEALTHY_VIRTIO_STATUS = "0x0f"

# First kernel log line after Limine's ExitBootServices, well before
# `drivers::probe_all()` (`kernel/src/main.rs`): separates firmware EGD reads
# from kernel probe requests.
KERNEL_BOOT_LINE = re.compile(rf"{STAMP} INFO  boot: Lumen \S+ \(x86_64\) booting\n")

# Logged once per boot by `rng::init()` right after `drivers::probe_all()`
# (deliberately does not match `rng::probe`'s "a virtio-rng device is already
# bound; one is enough" line).
RNG_INIT_LINE = re.compile(
    rf"{STAMP} INFO  rng: (?:sources: [^\n]+|[^\n]+: `random` refuses until one does)\n"
)

# Positive evidence from `rng::init()` that virtio-rng bound and seeded the pool.
RNG_SOURCES_VIRTIO = re.compile(rf"{STAMP} INFO  rng: sources: (?:RDRAND, )?virtio-rng\n")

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
    error: str | None
    requests: tuple[EgdRequest, ...]


class ProbeOutcome(Enum):
    HEALTHY = "healthy"
    HOST_STALL = "host-stall"
    FAILED = "failed"


@dataclass(frozen=True)
class ProbeCheck:
    outcome: ProbeOutcome
    reason: str
    addr: str | None = None


def check_virtio_rng_probe(
    output: str, backend: EgdSnapshot | None = None, *, baseline: int = 0
) -> ProbeCheck:
    """Classify a boot's virtio-rng probe outcome as `HEALTHY`, `HOST_STALL`,
    or `FAILED`.

    - `HEALTHY` requires no virtio-rng probe failure, no EGD error, and
      positive evidence that `INFO  rng: sources:` includes `virtio-rng`.
    - For an EGD backend (`backend is not None`), `baseline` is the number of
      requests already recorded when `KERNEL_BOOT_LINE` printed (excluding
      firmware/bootloader reads). A clean 1000 ms timeout with healthy virtio
      status (`0x0f`) is `HOST_STALL` only when QEMU connected, at least one
      post-baseline request arrived, every post-baseline request was answered,
      and no error occurred. Zero post-baseline requests or any unanswered
      post-baseline request is `FAILED`.
    - For file/`/dev/urandom`/builtin backends (`backend is None`), there is no
      host-side request signal, so a clean `status 0x0f` probe timeout is
      *treated* as a `HOST_STALL` (this cannot distinguish a host stall from an
      intermittent notify/avail race on a single boot; retries are therefore
      recorded durably).
    - Any other probe failure (zeros, missing/refused MSI-X, unhealthy status)
      is `FAILED`.
    """
    if baseline < 0:
        raise ValueError(f"baseline={baseline!r}: expected >= 0")
    if backend is not None and backend.error is not None:
        return ProbeCheck(ProbeOutcome.FAILED, f"EGD backend error: {backend.error}")

    failed = list(PROBE_FAILED_ANY.finditer(output))
    req_timeouts = {m["addr"]: m for m in PROBE_REQUEST_TIMEOUT.finditer(output)}
    if not failed:
        if req_timeouts:
            addr = next(iter(req_timeouts))
            return ProbeCheck(
                ProbeOutcome.FAILED,
                (
                    f"virtio-rng on {addr} logged a first-request timeout without a driver "
                    "probe-failed line"
                ),
                addr=addr,
            )
        if not RNG_SOURCES_VIRTIO.search(output):
            return ProbeCheck(
                ProbeOutcome.FAILED,
                "virtio-rng is not listed in `INFO  rng: sources:`",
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
                ProbeOutcome.FAILED,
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
                f"(waited {drv_tm['waited_ms']} ms, status {drv_tm['status']}); treated as host "
                "stall for file/builtin backend"
            ),
            addr=addr,
        )

    if not backend.connected:
        return ProbeCheck(
            ProbeOutcome.FAILED,
            (
                f"virtio-rng on {addr} missed its probe deadline and QEMU never connected to "
                "the EGD backend"
            ),
            addr=addr,
        )
    post_boot = backend.requests[baseline:]
    if not post_boot:
        return ProbeCheck(
            ProbeOutcome.FAILED,
            (
                f"virtio-rng on {addr} missed its probe deadline: no request reached the EGD "
                "backend after the kernel started"
            ),
            addr=addr,
        )
    unanswered = sum(1 for r in post_boot if r.answered is None)
    if unanswered:
        return ProbeCheck(
            ProbeOutcome.FAILED,
            (
                f"virtio-rng on {addr} missed its probe deadline while EGD backend was silent "
                f"({unanswered} of {len(post_boot)} post-boot requests unanswered)"
            ),
            addr=addr,
        )

    answered_count = len(post_boot)
    max_ms = max(
        ((r.answered - r.arrived) * 1000.0 for r in post_boot if r.answered is not None),
        default=0.0,
    )
    return ProbeCheck(
        ProbeOutcome.HOST_STALL,
        (
            f"virtio-rng on {addr} missed its {req_tm['deadline_ms']} ms probe deadline "
            f"(waited {drv_tm['waited_ms']} ms, status {drv_tm['status']}) although EGD backend "
            f"was healthy (connected, {answered_count} post-boot requests answered, "
            f"max EGD answer latency {max_ms:.1f} ms)"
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
            return sum(1 for r in self._requests if r.answered is not None)

    @property
    def ignored(self) -> int:
        with self._lock:
            return sum(1 for r in self._requests if r.answered is None)

    def snapshot(self) -> EgdSnapshot:
        with self._lock:
            return EgdSnapshot(
                connected=self._connected,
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
                        self._requests.append(EgdRequest(count, arrived, answered))
        except BaseException as e:  # noqa: BLE001 -- any death is reported, not swallowed
            if not self._stop.is_set():
                with self._lock:
                    self.error = repr(e)


def _close(m: Machine | None, egd: EgdServer | None) -> None:
    try:
        if m is not None:
            m.close()
    finally:
        if egd is not None:
            egd.__exit__(None, None, None)


def _try_reflink(src: Path, dst: Path) -> bool:
    """Create a zero-copy CoW clone of `src` at `dst` (`cp -c` on Darwin,
    `cp --reflink=always` on Linux). Returns False without copying bytes when
    the filesystem does not support reflinks."""
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.part"
    tmp.unlink(missing_ok=True)
    flag = "-c" if sys.platform == "darwin" else "--reflink=always"
    try:
        proc = subprocess.run(["cp", flag, str(src), str(tmp)], capture_output=True, check=False)
        if proc.returncode != 0:
            return False
        tmp.chmod(tmp.stat().st_mode | 0o200)
        os.replace(tmp, dst)
        return True
    except OSError:
        return False
    finally:
        tmp.unlink(missing_ok=True)


def _restore_file(src: Path, dst: Path) -> None:
    """Restore `dst` from `src` atomically, preferring CoW reflink."""
    if _try_reflink(src, dst):
        return
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.part"
    tmp.unlink(missing_ok=True)
    try:
        shutil.copyfile(src, tmp)
        tmp.chmod(tmp.stat().st_mode | 0o200)
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)


@contextmanager
def _pristine_blk_image(devices: Devices | None, *, attempts: int) -> Iterator[Callable[[], str]]:
    """Keep a CoW reflink snapshot of a writable `devices.blk_image` so a
    retried boot never inherits a half-mounted image from a stalled attempt.

    Never copies bytes up front on non-reflink filesystems (returns a logged
    note instead of restoring), and never backs up read-only images.
    """
    image = (
        devices.blk_image
        if attempts > 1
        and devices is not None
        and devices.blk_image is not None
        and not devices.blk_readonly
        and devices.blk_image.is_file()
        else None
    )
    if image is None:
        yield lambda: ""
        return
    backup = image.parent / f".{image.name}.pristine.{os.getpid()}"
    if not _try_reflink(image, backup):
        yield lambda: f" (blk_image {image.name} not restored: filesystem has no CoW reflink)"
        return
    try:

        def _restore() -> str:
            _restore_file(backup, image)
            return ""

        yield _restore
    finally:
        backup.unlink(missing_ok=True)


def retry_artifacts_root() -> Path:
    """Retained directory for stalled virtio-rng probe logs (survives passing
    tests, uploaded on green CI from `build/test-results/rng-retries`, and
    respects `LUMEN_ARTIFACTS_DIR` on re-runs)."""
    return (rerun_dir() or BUILD_DIR / "test-results") / "rng-retries"


def _next_boot_index(node: Any | None, retry_root: Path) -> int:
    """Per-test helper-call counter (`boot-1`, `boot-2`, ...). Clears stale
    retry logs for `node` on the test's first helper call."""
    if node is None:
        return 1
    boot_index = getattr(node, "_rng_boot_count", 0) + 1
    node._rng_boot_count = boot_index
    if boot_index == 1:
        shutil.rmtree(artifact_dir(retry_root, node.nodeid), ignore_errors=True)
    return boot_index


def _record_retry(
    *,
    boot_index: int,
    attempt: int,
    reason: str,
    machine: Machine,
    node: Any | None,
    retry_root: Path,
) -> None:
    nodeid = node.nodeid if node is not None else "unknown"
    if node is not None and hasattr(node, "user_properties"):
        node.user_properties.append(("rng_probe_retries", f"{attempt}: {reason}"))
    src_dir = getattr(machine, "artifacts", None)
    if src_dir is not None:
        src_path = Path(src_dir)
        dest_dir = artifact_dir(retry_root, nodeid) / f"boot-{boot_index}" / f"attempt-{attempt}"
        dest_dir.mkdir(parents=True, exist_ok=True)
        for name in ("serial.log", "qemu.log"):
            src = src_path / name
            if src.is_file():
                shutil.copy2(src, dest_dir / name)
    msg = f"RNG-PROBE-RETRY {nodeid} attempt {attempt}: {reason}"
    print(msg, file=sys.stderr, flush=True)
    warnings.warn(msg, stacklevel=4)


def _boot_with_rng_probe(
    start: Callable[[], tuple[Machine, EgdServer | None]],
    *,
    attempts: int = DEFAULT_PROBE_ATTEMPTS,
    devices: Devices | None = None,
    node: Any | None = None,
    retry_root: Path | None = None,
) -> tuple[Machine, EgdServer | None]:
    if attempts < 1:
        raise ValueError(f"attempts={attempts!r}: expected at least 1")
    root = retry_artifacts_root() if retry_root is None else retry_root
    boot_index = _next_boot_index(node, root)
    reasons: list[str] = []
    with _pristine_blk_image(devices, attempts=attempts) as restore_image:
        for attempt in range(1, attempts + 1):
            m, egd = start()
            try:
                baseline = 0
                if egd is not None:
                    m.expect(KERNEL_BOOT_LINE, PROBE_TIMEOUT)
                    baseline = len(egd.snapshot().requests)
                m.expect(RNG_INIT_LINE, PROBE_TIMEOUT)
                snap = egd.snapshot() if egd is not None else None
                check = check_virtio_rng_probe(m.output, backend=snap, baseline=baseline)
            except BaseException:
                _close(m, egd)
                raise
            if check.outcome is ProbeOutcome.HEALTHY:
                return m, egd
            _close(m, egd)
            if check.outcome is not ProbeOutcome.HOST_STALL:
                raise AssertionError(f"virtio-rng probe precondition failed: {check.reason}")
            note = restore_image() if attempt < attempts else ""
            reason = f"{check.reason}{note}"
            reasons.append(f"attempt {attempt}/{attempts}: {reason}")
            if attempt < attempts:
                _record_retry(
                    boot_index=boot_index,
                    attempt=attempt,
                    reason=reason,
                    machine=m,
                    node=node,
                    retry_root=root,
                )
    raise AssertionError(
        f"virtio-rng probe missed its deadline on all {attempts} boot attempts:\n"
        + "\n".join(f"  - {r}" for r in reasons)
    )


def boot_with_virtio_rng(
    boot: Callable[..., Machine],
    variant: str = "qemutest",
    *,
    attempts: int = DEFAULT_PROBE_ATTEMPTS,
    node: Any | None = None,
    retry_root: Path | None = None,
    **boot_kwargs: Any,
) -> Machine:
    """Boot a machine expecting its virtio-rng probe to answer in time (#496).

    Waits for `rng::init()`'s summary line right after `drivers::probe_all()`.
    Boots up to `attempts` times when a clean `status 0x0f` timeout is treated
    as a `HOST_STALL` (restoring any writable `blk_image` when CoW reflink is
    available and recording the retry durably); fails immediately on any other
    probe failure or if every attempt misses.
    """
    m, _ = _boot_with_rng_probe(
        lambda: (boot(variant, **boot_kwargs), None),
        attempts=attempts,
        devices=boot_kwargs.get("devices"),
        node=getattr(boot, "node", None) if node is None else node,
        retry_root=retry_root,
    )
    return m


def boot_for_devices(
    boot: Callable[..., Machine],
    variant: str = "qemutest",
    *,
    expect_rng: bool = False,
    **boot_kwargs: Any,
) -> Machine:
    """Boot `variant`, using `boot_with_virtio_rng` whenever `expect_rng` is
    True or `devices.rng` is set (never for `rng_no_msix` or absent rng)."""
    devices = boot_kwargs.get("devices")
    if devices is None:
        boot_kwargs.pop("devices", None)
    if expect_rng or (devices is not None and devices.rng):
        return boot_with_virtio_rng(boot, variant, **boot_kwargs)
    return boot(variant, **boot_kwargs)


@contextmanager
def boot_with_egd_rng(
    boot: Callable[..., Machine],
    variant: str = "qemutest",
    *,
    extra: Sequence[str] = (),
    attempts: int = DEFAULT_PROBE_ATTEMPTS,
    egd_factory: Callable[[], EgdServer] = EgdServer,
    node: Any | None = None,
    retry_root: Path | None = None,
    **boot_kwargs: Any,
) -> Iterator[tuple[Machine, EgdServer]]:
    """Boot a machine backed by a fresh `EgdServer` expecting its virtio-rng
    probe to answer in time (#496).

    Each attempt starts its own `EgdServer`, records a firmware-read baseline
    at `KERNEL_BOOT_LINE`, and classifies only post-baseline requests. Boots up
    to `attempts` times only when `check_virtio_rng_probe` classifies a
    `HOST_STALL` (connected backend, at least one post-baseline request
    arrived, all post-baseline requests answered, no errors); zero
    post-baseline requests, silence, backend errors, or non-timeout probe
    failures fail immediately without retrying.
    """

    def start() -> tuple[Machine, EgdServer]:
        egd = egd_factory()
        egd.__enter__()
        try:
            m = boot(variant, extra=[*extra, *egd.qemu_args], **boot_kwargs)
        except BaseException:
            _close(None, egd)
            raise
        return m, egd

    m, egd = _boot_with_rng_probe(
        start,
        attempts=attempts,
        devices=boot_kwargs.get("devices"),
        node=getattr(boot, "node", None) if node is None else node,
        retry_root=retry_root,
    )
    assert egd is not None
    try:
        yield m, egd
    finally:
        _close(m, egd)
