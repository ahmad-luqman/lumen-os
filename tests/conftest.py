"""Shared pytest fixtures for Lumen.

`boot` starts a headless QEMU machine from one of the ISOs built by
`make iso` and closes it after the test. Each test gets its own artifacts
directory, build/test-artifacts/<module>/<test>/ (a re-run's, with
LUMEN_ARTIFACTS_DIR set, goes under that root instead): keyed by module too,
so same-named tests in two files can run side by side under pytest-xdist.
Artifacts of passing tests are deleted; failing tests keep serial.log, qemu-stderr.log, qemu.log
(CPU resets, and the `-d int` interrupt trace under TCG), cmdline.txt,
environment.txt and any screenshots, and CI uploads them.
"""

from __future__ import annotations

import operator
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

import pytest
from lumen_harness import BUILD_DIR, REPO_ROOT, artifact_dir, artifacts_root
from lumen_harness.crash import BEGIN, END, PROTECTION_BROKEN
from lumen_harness.gvisor import Shard
from lumen_harness.qemu import (
    EXIT_CRASH,
    NO_DEVICES,
    Devices,
    Machine,
    default_accel,
    environment,
)
from lumen_harness.scenario_shards import ENV, belongs_to_shard, parse_shard
from lumen_harness.status import COMMIT_PROPERTY, current_commit

ISOS = {
    "interactive": BUILD_DIR / "lumen.iso",
    "qemutest": BUILD_DIR / "lumen-qemutest.iso",
    "ktest": BUILD_DIR / "lumen-ktest.iso",
}
# The kernel behind each test ISO, and the command line the Makefile's `iso`
# targets give it (keep in step), for `boot(..., cmdline=...)`.
KERNELS = {"qemutest": BUILD_DIR / "lumen-kernel", "ktest": BUILD_DIR / "lumen-kernel-ktest"}
ISO_CMDLINE = "lumen.qemu_exit"
GOLDEN_DIR = Path(__file__).parent / "golden"

_JUNIT_COMMIT = pytest.StashKey[str]()
_SCENARIO_SHARD = pytest.StashKey[Shard | None]()


def pytest_configure(config: pytest.Config) -> None:
    """Reject malformed shard settings before any tests run, including empty selections."""
    try:
        config.stash[_SCENARIO_SHARD] = parse_shard(os.environ.get(ENV, ""))
    except ValueError as error:
        raise pytest.UsageError(f"{ENV}: {error}") from error


# Longest-running PR scenarios, slowest first (#533; ranked from CI KVM
# run 46280898342's `scenarios.xml`: 65 s down to 21 s).
SLOW_SCENARIOS: tuple[str, ...] = (
    "tests/scenarios/test_ktest.py::test_in_kernel_tests_pass",
    "tests/scenarios/test_linux_proc.py::test_sigchld_and_sigint_interrupt_wait",
    "tests/scenarios/test_net.py::test_dhcp_dns_and_loopback",
    "tests/scenarios/test_alpine.py::test_ruby_http_fibers_and_native_gem",
    "tests/scenarios/test_alpine.py::test_python3_asyncio_sqlite_and_c_ext",
    "tests/scenarios/test_net.py::test_connection_and_epoll_stress",
    "tests/scenarios/test_conformance.py::test_musl_libc_test_core",
    "tests/scenarios/test_alpine.py::test_gcc_gpp_compile_cpp_and_shared_lib",
)


def order_slow_first[T](
    items: Sequence[T],
    *,
    key: Callable[[T], str] = operator.attrgetter("nodeid"),
    slow: Sequence[str] = SLOW_SCENARIOS,
) -> list[T]:
    """Order known-slow items first (in `slow` rank order), interleaved with
    remaining items (`[S0, F0, S1, F1, ...]`) so pytest-xdist's 2-item initial
    worker chunk (`--dist load --maxschedchunk=1`) starts a distinct slow test
    on each worker at t=0 instead of pairing two slow tests on gw0. Only the
    first wave of slow tests is guaranteed to spread across workers, because
    xdist keeps one queued item per worker and feeds subsequent items as
    workers finish."""
    ranks = {name: i for i, name in enumerate(slow)}
    ranked: list[tuple[int, T]] = []
    rest: list[T] = []
    for item in items:
        if (rank := ranks.get(key(item))) is not None:
            ranked.append((rank, item))
        else:
            rest.append(item)
    ranked.sort(key=operator.itemgetter(0))
    ordered: list[T] = []
    rest_iter = iter(rest)
    for _, item in ranked:
        ordered.append(item)
        if (filler := next(rest_iter, None)) is not None:
            ordered.append(filler)
    ordered.extend(rest_iter)
    return ordered


# Run after pytest's built-in `-m`/`-k` deselection so dropped fillers never
# leave two slow scenarios adjacent; `--last-failed` wraps the hook and still
# filters after this returns.
@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if (shard := config.stash[_SCENARIO_SHARD]) is not None:
        deselected = [
            item
            for item in items
            if item.nodeid.startswith("tests/scenarios/")
            and item.get_closest_marker("heavy") is None
            and not belongs_to_shard(item.nodeid, shard)
        ]
        dropped = set(deselected)
        items[:] = [item for item in items if item not in dropped]
        if deselected:
            config.hook.pytest_deselected(items=deselected)
    items[:] = order_slow_first(items)


def pytest_sessionstart(session: pytest.Session):
    """Capture HEAD before testing; never stamp an older report after an aborted run."""
    config = session.config
    if not hasattr(config, "workerinput") and (path := config.getoption("xmlpath")):
        Path(path).unlink(missing_ok=True)
        # Outside a Git checkout this raises INTERNALERROR: fail closed rather
        # than producing a --junitxml report that could claim an unknown commit.
        config.stash[_JUNIT_COMMIT] = current_commit()


@pytest.hookimpl(wrapper=True)
def pytest_sessionfinish(session: pytest.Session):
    """Stamp the controller's finished JUnit, including failed and empty xdist runs."""
    result = yield
    config = session.config
    if _JUNIT_COMMIT in config.stash:
        path = Path(config.getoption("xmlpath"))
        if path.exists():
            tree = ET.parse(path)
            for suite in tree.iter("testsuite"):
                properties = suite.find("properties")
                if properties is None:
                    properties = ET.Element("properties")
                    suite.insert(0, properties)
                for prop in properties.findall(f"property[@name='{COMMIT_PROPERTY}']"):
                    properties.remove(prop)
                ET.SubElement(
                    properties, "property", name=COMMIT_PROPERTY, value=config.stash[_JUNIT_COMMIT]
                )
            tree.write(path, encoding="utf-8", xml_declaration=True)
    return result


def pytest_report_header(config: pytest.Config) -> list[str]:
    # Under pytest-xdist only the controller's header is shown; workers would
    # each probe QEMU for nothing.
    if hasattr(config, "workerinput"):
        return []
    return [f"lumen {line}" for line in environment(default_accel())]


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]):
    report = yield
    if report.when == "call":
        item.stash[_FAILED] = report.failed
    return report


_FAILED = pytest.StashKey[bool]()


@pytest.fixture
def artifacts(request: pytest.FixtureRequest) -> Iterator[Path]:
    path = artifact_dir(artifacts_root(), request.node.nodeid)
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    yield path
    if not request.node.stash.get(_FAILED, True):
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def boot(artifacts: Path, request: pytest.FixtureRequest) -> Iterator[Callable[..., Machine]]:
    """`boot("qemutest")` -> a started Machine (closed automatically).
    `extra` is appended to QEMU's command line, e.g. `extra=["-smp", "2"]`;
    `cmdline` to the kernel's, e.g. `cmdline="lumen.keymap=de"`, in an ISO
    built for this test in its artifacts directory (so parallel tests don't
    share one; `qemutest` and `ktest` only). `modules` adds ("0400:name", path)
    or ("0500:name", path) bootfs files to that entry. `serial=False` boots without a
    serial port (keyboard, screendumps and the exit code only). `reboot=True`
    lets a reset boot the machine again (no `-no-reboot`). `devices` attaches
    virtio devices (`Devices(rng=True)`, `Devices.every()`), `cpu` sets the
    CPU model (`cpu="max"`), `com1_irq` puts COM1 on another ISA IRQ
    (`com1_irq=3`), `memory` sets the guest's RAM (e.g. `memory="384M"`).
    None selects 1 GiB for NVMe or igb passthrough and 256 MiB otherwise."""
    machines: list[Machine] = []

    def _boot(
        variant: str = "qemutest",
        *,
        extra: Sequence[str] = (),
        cmdline: str | None = None,
        modules: Sequence[tuple[str, Path]] = (),
        serial: bool = True,
        reboot: bool = False,
        devices: Devices = NO_DEVICES,
        cpu: str | None = None,
        com1_irq: int | None = None,
        trace_events: Sequence[str] = (),
        memory: str | None = None,
    ) -> Machine:
        iso = ISOS[variant]
        if not iso.exists():
            pytest.fail(f"{iso} not found; run `make iso` first")
        sub = artifacts if not machines else artifacts / f"run{len(machines)}"
        cmdline = devices.writable_cmdline(cmdline)
        cmdline = devices.passthrough_cmdline(cmdline)
        if cmdline is not None or modules:
            iso = sub / "custom.iso"
            files = [arg for tag, path in modules for arg in ("--module", tag, path)]
            words = [*files, ISO_CMDLINE, *(cmdline or "").split()]
            subprocess.run(
                [REPO_ROOT / "tools" / "mkiso.sh", KERNELS[variant], iso, *words], check=True
            )
        m = Machine(
            iso,
            sub,
            trace_interrupts=True,
            extra_args=extra,
            serial=serial,
            reboot=reboot,
            devices=devices,
            cpu=cpu,
            com1_irq=com1_irq,
            trace_events=trace_events,
            memory=memory,
        ).start()
        machines.append(m)
        return m

    _boot.node = request.node  # type: ignore[attr-defined]
    yield _boot
    for m in machines:
        m.close()


@pytest.fixture
def golden_dir() -> Path:
    return GOLDEN_DIR


@pytest.fixture
def crash_report(boot: Callable[..., Machine]) -> Callable[..., str]:
    """`crash_report("pf")` boots, runs `crash pf` in the serial shell, checks
    QEMU exits with the crash code, and returns the report (both markers
    included)."""

    def _crash(kind: str) -> str:
        m = boot("qemutest")
        m.expect(r"lumen> ", 60)
        m.send_line(f"crash {kind}")
        # A deliberate protection fault that doesn't fault says so at once.
        done = m.expect(rf"{re.escape(END)}|{PROTECTION_BROKEN}", 30)
        assert done.group(0) == END, f"no crash: {done.group(0)}"
        assert m.wait_exit(10) == EXIT_CRASH
        out = m.output
        return out[out.index(BEGIN) : out.index(END) + len(END)]

    return _crash
