"""QEMU configuration and a scriptable, headless machine.

This module is the single source of truth for how Lumen boots under QEMU:
`make run`, `make debug` and every scenario test build their command line
with `qemu_args`.

`Devices` picks the virtio devices a `Machine` attaches (none by default):
tablet, keyboard, rng, sound (into a wav file), blk (a scratch disk or a
kept image), net (user networking with TCP ports forwarded from the host)
and 9p (a shared host folder). `Machine(cpu=...)` sets the CPU model.

`Machine` boots an ISO headless with serial on a pipe (or none at all), then lets a test wait
for output (`expect`, with a timeout, never fixed sleeps), type input
(`send_line` on serial, `type_text` and `press` on the keyboard through QMP,
`move_pointer`, `click` and `release` on a tablet through QMP),
take screenshots over QMP (`screendump`) or from the kernel itself
(`screenshot_via_serial`, its `screenshot` command), and collect the exit
status that the kernel sets through `isa-debug-exit`.

Every `Machine` run writes its artifacts to a directory: `serial.log`
(everything the guest printed), `qemu-stderr.log` (QEMU's own warnings and
errors), `qemu.log` (QEMU `-d` trace: interrupts, CPU
resets, guest errors), `cmdline.txt`, `environment.txt` (QEMU version,
accelerator, OVMF version) and any screenshots. (`make run` and `make debug`
keep only `qemu.log`, and debug also `serial.log`, in build/run/ and
build/debug/.)
"""

from __future__ import annotations

import hashlib
import itertools
import math
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import InitVar, dataclass, field
from pathlib import Path
from typing import IO, Any, Literal, NamedTuple, Self

from PIL import Image

from . import BUILD_DIR, REPO_ROOT
from .qmp import QmpClient, QmpError, button_args, pointer_move_args, qcodes_for

# isa-debug-exit: QEMU exits with (code << 1) | 1. Must match kernel qemu.rs.
# Any other status fails a test; the only exception is 0 in the power-off
# scenarios, together with a SHUTDOWN event whose reason is guest-shutdown
# (`Machine.wait_event`).
EXIT_SUCCESS = (0x10 << 1) | 1  # 33
EXIT_FAILURE = (0x11 << 1) | 1  # 35
EXIT_CRASH = (0x12 << 1) | 1  # 37

# Outside slirp's gateway, DNS proxy, and default DHCP leases.
SERVICE_ADDRESS = "10.0.2.100"
RESTRICTED_DHCP_LEASE_LINE = "INFO  net: eth0 dhcp 10.0.2.15/24 router none dns none\n"


def wait_restricted_dhcp_lease(m: Machine, timeout: float = 60) -> None:
    """Wait for `eth0` to log slirp's restricted-network (`restrict=on`) DHCPv4 lease.

    Requires QEMU user networking with `restrict=on` (where libslirp omits
    router/DNS options and assigns `10.0.2.15/24`). Returns at once if
    `RESTRICTED_DHCP_LEASE_LINE` is already in `m.output`; otherwise waits up
    to `timeout` seconds (an outer hang guard, not a timing bound). Raises
    `ExpectTimeout` naming the eth0 DHCP lease and the expected line on timeout.
    """
    if RESTRICTED_DHCP_LEASE_LINE in m.output:
        return
    try:
        m.expect(re.escape(RESTRICTED_DHCP_LEASE_LINE), timeout)
    except ExpectTimeout as error:
        raise ExpectTimeout(
            f"timed out waiting for eth0 DHCP lease "
            f"({RESTRICTED_DHCP_LEASE_LINE.strip()!r}): {error}"
        ) from error


class Service(NamedTuple):
    """A guest TCP port and its private host Unix socket."""

    port: int
    path: Path


def qemu_binary() -> str:
    """The QEMU to run (override: LUMEN_QEMU)."""
    return os.environ.get("LUMEN_QEMU") or "qemu-system-x86_64"


def ovmf_code() -> Path:
    """Pinned OVMF firmware from tools/fetch-deps.sh (override: LUMEN_OVMF_CODE)."""
    return Path(os.environ.get("LUMEN_OVMF_CODE") or BUILD_DIR / "deps/ovmf/OVMF_CODE.fd")


def ovmf_vars_template() -> Path:
    return Path(os.environ.get("LUMEN_OVMF_VARS") or BUILD_DIR / "deps/ovmf/OVMF_VARS.fd")


def default_accel() -> str:
    """KVM when usable (Linux CI), otherwise TCG. Override with LUMEN_ACCEL."""
    if accel := os.environ.get("LUMEN_ACCEL"):
        return accel
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        return "kvm"
    return "tcg"


# Successful `--version` probes, per binary (failures are retried: a probe can
# time out while the host is busy booting many guests).
_qemu_versions: dict[str, str] = {}


def qemu_version(binary: str) -> str:
    """First non-blank line of `binary --version`, or why it could not be read
    (never raises: this feeds a report header and environment.txt)."""
    if known := _qemu_versions.get(binary):
        return known
    try:
        run = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            check=False,
        )
    except FileNotFoundError:
        return f"not found ({binary})"
    except (OSError, subprocess.SubprocessError) as e:
        return f"unknown ({binary}: {e})"
    if run.returncode != 0:
        return f"unknown ({binary} --version exited {run.returncode})"
    first = next((line.strip() for line in run.stdout.splitlines() if line.strip()), "")
    if not first:
        return f"unknown ({binary} --version printed nothing)"
    _qemu_versions[binary] = first
    return first


def ovmf_version() -> str:
    """The OVMF release from fetch-deps' `.version` stamp, with the firmware's
    path; `custom` under LUMEN_OVMF_CODE, `unknown` without a (non-empty) stamp. A custom
    variable store (LUMEN_OVMF_VARS) is noted too."""
    if custom := os.environ.get("LUMEN_OVMF_CODE"):
        firmware = f"custom, LUMEN_OVMF_CODE={custom}"
    else:
        code = ovmf_code()
        stamp = code.parent / ".version"
        try:
            release = stamp.read_text().strip()
        except OSError:
            release = ""
        firmware = f"{release} ({code})" if release else f"unknown, no {stamp} ({code})"
    if vars_template := os.environ.get("LUMEN_OVMF_VARS"):
        firmware += f", custom vars LUMEN_OVMF_VARS={vars_template}"
    return firmware


def environment(accel: str) -> list[str]:
    """The versions behind a run's command line (cmdline.txt names the QEMU
    binary and OVMF file, not their versions), plus the accelerator for quick
    reading. Shown in the pytest header (by the xdist controller; not under -q)
    and saved as environment.txt by every `Machine` run."""
    return [
        f"qemu: {qemu_version(qemu_binary())}",
        f"accel: {accel}",
        f"ovmf: {ovmf_version()}",
    ]


def timeout_scale() -> float:
    """The factor for `Machine.expect` and `wait_exit` timeouts (LUMEN_TIMEOUT_SCALE;
    unset or empty: 1), e.g. for slow CI runners. Each `Machine` reads it once,
    when it is created.

    It must be a finite number above 0, or this raises ValueError naming the
    variable: 0 or less would time out at once, and nan or inf would never time
    out, so a hung kernel would hang the run. For a long wait while debugging,
    set e.g. 100."""
    raw = os.environ.get("LUMEN_TIMEOUT_SCALE")
    if not raw:
        return 1.0
    try:
        scale = float(raw)
    except ValueError:
        scale = math.nan  # not a number at all: rejected below with the rest
    if not (math.isfinite(scale) and scale > 0):
        raise ValueError(f"LUMEN_TIMEOUT_SCALE={raw!r}: expected a finite number above 0, e.g. 2.5")
    return scale


# Default guest RAM (-m) for boots without passthrough.
DEFAULT_MEMORY_MIB = 256
DEFAULT_MEMORY = f"{DEFAULT_MEMORY_MIB}M"
PASSTHROUGH_SLOT = 0x10
IGB_SLOT = 0x3  # Slot 0x10 overflows igb's VF addresses.
IGB_BDF = f"0000:00:{IGB_SLOT:02x}.0"
PASSTHROUGH_BDF = f"0000:00:{PASSTHROUGH_SLOT:02x}.0"
PASSTHROUGH_SHA256 = "d5f547370bc4cb4781bc9126df3ba8a0d1528b07f9474b10344d6e3d2451de16"


def _guest_memory(memory: str | None, net_model: str, passthrough_nvme: bool) -> str:
    # Both passthrough devices reserve a 128 MiB DMA block by default.
    if memory is not None:
        return memory
    return "1024M" if net_model == "igb" or passthrough_nvme else DEFAULT_MEMORY


def sets_memory(arg: str) -> bool:
    """Is `arg` QEMU's `-m` option, in any of the spellings QEMU takes
    (`-m`, `--m`, fused with `=`)?"""
    return arg in ("-m", "--m") or arg.startswith(("-m=", "--m="))


def _validate_device_models(blk_model: str, net_model: str, input_model: str) -> None:
    for name, model, valid in (
        ("blk_model", blk_model, ("virtio", "nvme")),
        ("net_model", net_model, ("virtio", "e1000e", "none", "igb")),
        ("input_model", input_model, ("virtio", "usb")),
    ):
        if model not in valid:
            raise ValueError(f"invalid {name}: {model!r}")


def _validate_igb(blk_model: str, passthrough_nvme: bool, restrict: bool) -> None:
    if blk_model == "nvme" or os.environ.get("LUMEN_HW_PROFILE") == "native":
        raise ValueError("igb passthrough is unsafe with an NVMe root")
    if passthrough_nvme or not restrict:
        raise ValueError("igb requires restricted networking and no passthrough NVMe")


@dataclass
class QemuOptions:
    iso: Path
    vars_file: Path
    headless: bool = True
    accel: str = field(default_factory=default_accel)
    memory: str | None = None
    serial: str = "stdio"
    # COM1 on this ISA IRQ instead of its own 4 (QEMU's `isa-serial` with
    # `irq=`; with `serial="stdio"` only): the interrupt never reaches the
    # IRQ the kernel routes, so its safety net reads the input (#120).
    com1_irq: int | None = None
    # "none" for tests; None when the serial mux (mon:stdio) provides the monitor.
    monitor: str | None = "none"
    qmp_socket: Path | None = None
    log_file: Path | None = None
    trace: str = "cpu_reset,guest_errors"
    # QEMU trace events to enable (`-trace`), e.g. "virtio_input_queue_full":
    # they go to `log_file` with the `-d` trace, never to stderr.
    trace_events: tuple[str, ...] = ()
    gdb: bool = False
    # False: `-no-reboot`, so a reset (a triple fault among them) ends QEMU
    # with status 0, which fails a test; the power-off scenarios pass on a
    # 0 that comes with a guest-shutdown event (see EXIT_SUCCESS). True: a
    # reset boots the machine again (the reboot scenarios).
    reboot: bool = False
    # `-cpu` (None: QEMU's default model, qemu64, which has no RDRAND). Use
    # `max`, not `host`: `host` is fatal under TCG, and CI re-runs failed
    # scenarios under TCG. Under KVM `max` is the host CPU's features, so
    # RDRAND only if the host has it.
    cpu: str | None = None
    # Virtio devices, all PCI (see `Devices`; `Machine` fills these in).
    virtio_tablet: bool = False
    virtio_keyboard: bool = False
    virtio_rng: bool = False
    # virtio-rng's rate limit, QEMU's `max-bytes` per `period` ms (implies
    # virtio-rng). None: unlimited.
    virtio_rng_rate: tuple[int, int] | None = None
    # virtio-rng without an MSI-X capability (QEMU's `vectors=0`; implies
    # virtio-rng).
    virtio_rng_no_msix: bool = False
    # virtio-sound, played into this wav file through QEMU's wav audiodev.
    sound_wav: Path | None = None
    # virtio-sound, played through the host's speakers by this QEMU audio
    # driver (`make run SOUND=1`: `host_audio_driver()`). Not with
    # `sound_wav`.
    host_audio: str | None = None
    # virtio-blk backed by this raw image (read-write unless `blk_readonly`).
    blk_image: Path | None = None
    # Attach `blk_image` read-only (`readonly=on`).
    blk_readonly: bool = False
    # Second virtio-blk drive carrying the M11 snapshot store (kept across boots).
    snapstore_image: Path | None = None
    passthrough_image: Path | None = None
    # virtio-net on user networking: guest TCP port -> host port forwarded
    # from the host's 127.0.0.1. None: no virtio-net; {}: no forwards.
    net_forwards: dict[int, int] | None = None
    # virtio-9p sharing this host folder, mount tag `SHARE_TAG`.
    share_dir: Path | None = None
    extra: list[str] = field(default_factory=list)
    # False disables isolation for the user backend (when net_forwards is set).
    net_restrict: bool = True
    # Guest TCP port -> Unix socket via a fresh helper; requires net_forwards
    # (an empty mapping enables networking without any host forwards).
    net_services: tuple[tuple[int, Path], ...] = ()

    blk_model: str = "virtio"
    net_model: str = "virtio"
    input_model: str = "virtio"

    def __post_init__(self) -> None:
        _validate_device_models(self.blk_model, self.net_model, self.input_model)
        self.memory = _guest_memory(self.memory, self.net_model, self.passthrough_image is not None)
        if self.net_model == "igb":
            if self.net_forwards is None:
                self.net_forwards = {}
            _validate_igb(self.blk_model, self.passthrough_image is not None, self.net_restrict)
        if self.net_model == "none" and (
            self.net_forwards is not None or self.net_services or not self.net_restrict
        ):
            raise ValueError("net_model=none conflicts with user networking")
        if self.net_services and self.net_forwards is None:
            raise ValueError("net_services requires net_forwards (use {} for no host forwards)")
        if self.sound_wav and self.host_audio:
            raise ValueError("sound_wav and host_audio: one virtio-sound device, recorded or heard")
        if self.blk_readonly and not self.blk_image:
            raise ValueError("blk_readonly requires blk_image")


# The 9p mount tag the device advertises (a guest driver mounts by it).
SHARE_TAG = "lumen-share"
# Each device's qdev id, so QMP's `query-pci` (`qdev_id`) names it.
DEVICE_IDS = {
    "tablet": "lumen-tablet",
    "keyboard": "lumen-keyboard",
    "rng": "lumen-rng",
    "sound": "lumen-sound",
    "blk": "lumen-blk",
    "snapstore": "lumen-snapstore",
    "net": "lumen-nic",
    "share": "lumen-9p",
}


def host_audio_driver(platform: str, env: Mapping[str, str]) -> str:
    """The QEMU audio driver `make run SOUND=1` plays through: `LUMEN_AUDIO`
    if set and non-empty (e.g. `alsa`, `pipewire`, `sdl`), else Core Audio on macOS and
    PulseAudio elsewhere (PipeWire serves it too)."""
    return env.get("LUMEN_AUDIO") or ("coreaudio" if platform == "darwin" else "pa")


def _opt(value: object) -> str:
    """A value inside a QEMU `key=value,...` option: commas doubled, or QEMU
    would read the rest of a path with one as more options."""
    return str(value).replace(",", ",,")


def _user_netdev(o: QemuOptions) -> str:
    """The shared slirp configuration for machines and Ethernet probes."""
    # Empty guest address means the first DHCP lease, 10.0.2.15.
    forwards = "".join(
        f",hostfwd=tcp:127.0.0.1:{host}-:{guest}" for guest, host in (o.net_forwards or {}).items()
    )
    # IPv6 is always off for now; M9 B4 adds it.
    forwards += f",restrict={'on' if o.net_restrict else 'off'},ipv6=off"
    for port, path in o.net_services:
        command = shlex.join(
            [
                sys.executable,
                "-W",
                "ignore",  # Suppress compile-time warnings before the relay redirects fd 2.
                str(Path(__file__).with_name("netfix.py")),
                "--relay",
                str(path),
                "--log",
                str(path.parent / "relay.log"),
            ]
        )
        forwards += f",guestfwd=tcp:{SERVICE_ADDRESS}:{port}-cmd:{_opt(command)}"
    return f"user,id=lumen-net{forwards}"


def require_user_network() -> None:
    """Fail clearly when this QEMU lacks the slirp backend required by net scenarios."""
    binary = qemu_binary()
    result = subprocess.run(
        [binary, "-netdev", "help"], capture_output=True, text=True, timeout=10, check=False
    )
    if result.returncode or "user" not in (result.stdout + result.stderr).split():
        raise RuntimeError(
            f"{binary}: user networking (libslirp) unavailable; "
            "install a QEMU with slirp support (Ubuntu: qemu-system-x86). "
            f"-netdev help said: {result.stdout}{result.stderr}"
        )


def user_network_probe_args(wire_fd: int, qmp_path: Path, devices: Devices) -> list[str]:
    """Connect the normal user backend to a test's Ethernet socket, without a CPU.

    The socket carries QEMU's four-byte big-endian length followed by a frame.
    This lets harness tests exercise slirp before Lumen has a network driver.
    Host forwards are dropped: the probe exercises guest-to-host services only.
    """
    options = QemuOptions(
        iso=Path("unused"),
        vars_file=Path("unused"),
        net_forwards={},
        net_restrict=devices.restrict,
        net_services=devices.services,
    )
    return [
        qemu_binary(), "-machine", "none", "-display", "none", "-nodefaults",
        "-qmp", f"unix:{qmp_path},server=on,wait=off",
        "-netdev", _user_netdev(options),
        "-netdev", f"socket,id=lumen-wire,fd={wire_fd}",
        "-netdev", "hubport,id=lumen-user-port,hubid=0,netdev=lumen-net",
        "-netdev", "hubport,id=lumen-wire-port,hubid=0,netdev=lumen-wire",
    ]  # fmt: skip


def device_args(o: QemuOptions) -> list[str]:
    """The selected device models' part of the command line (ids from `DEVICE_IDS`)."""
    ids = DEVICE_IDS
    args: list[str] = []
    profile = os.environ.get("LUMEN_HW_PROFILE", "")
    if profile not in ("", "virtio", "native"):
        raise ValueError(f"invalid LUMEN_HW_PROFILE: {profile!r}")
    blk = "nvme" if profile == "native" else o.blk_model
    net = "e1000e" if profile == "native" else o.net_model
    inputs = "usb" if profile == "native" else o.input_model
    # Reserve slot 3 before the auto-addressed RNG and disk.
    if o.net_model == "igb":
        _validate_igb(blk, o.passthrough_image is not None, o.net_restrict)
        args += [
            "-netdev",
            _user_netdev(o),
            "-device",
            f"igb,id={ids['net']},bus=pcie.0,addr={IGB_SLOT:#x},netdev=lumen-net,romfile=",
        ]
    if inputs == "usb" and (o.virtio_tablet or o.virtio_keyboard):
        args += ["-device", "qemu-xhci,id=lumen-xhci"]
    if o.virtio_tablet:
        args += [
            "-device",
            f"{'usb-tablet' if inputs == 'usb' else 'virtio-tablet-pci'},id={ids['tablet']}"
            + (",bus=lumen-xhci.0" if inputs == "usb" else ""),
        ]
    if o.virtio_keyboard:
        args += [
            "-device",
            f"{'usb-kbd' if inputs == 'usb' else 'virtio-keyboard-pci'},id={ids['keyboard']}"
            + (",bus=lumen-xhci.0" if inputs == "usb" else ""),
        ]
    if o.virtio_rng or o.virtio_rng_rate or o.virtio_rng_no_msix:
        rate = o.virtio_rng_rate
        limit = f",max-bytes={rate[0]},period={rate[1]}" if rate else ""
        vectors = ",vectors=0" if o.virtio_rng_no_msix else ""
        args += ["-device", f"virtio-rng-pci,id={ids['rng']}{limit}{vectors}"]
    # The sound device's audiodev (its driver and options): the host's
    # speakers (`make run SOUND=1`), or a wav file.
    audiodev = None
    if o.host_audio:
        audiodev = (_opt(o.host_audio), "")
    elif o.sound_wav:
        # QEMU creates the wav file when it realizes the device. The header's
        # lengths depend on the version: 8.2 (CI) fills them in at exit (an
        # atexit audio_cleanup), 11.1 leaves them at 0 (seen after
        # debug-exit, QMP `quit` and SIGTERM). While QEMU runs the file can
        # be 0 bytes (the header still in stdio's buffer). Readers take the
        # length from the file size, once QEMU has exited.
        audiodev = ("wav", f",path={_opt(o.sound_wav)}")
    if audiodev:
        # `streams=1`: the output stream only, on either audiodev. The wav
        # backend has no capture side (QEMU warns about the input stream
        # otherwise), and playback is all Lumen does.
        driver, options = audiodev
        args += [
            "-audiodev", f"{driver},id=lumen-audio{options}",
            "-device", f"virtio-sound-pci,id={ids['sound']},audiodev=lumen-audio,streams=1",
        ]  # fmt: skip
    if o.blk_image:
        ro = ",readonly=on" if o.blk_readonly else ""
        args += [
            "-drive", f"if=none,id=lumen-disk,format=raw,file={_opt(o.blk_image)}{ro}",
            "-device", (f"nvme,serial=lumen-nvme0,id={ids['blk']},drive=lumen-disk" if blk == "nvme" else f"virtio-blk-pci,id={ids['blk']},drive=lumen-disk"),
        ]  # fmt: skip
    if o.passthrough_image:
        if blk == "nvme":
            raise ValueError("passthrough is unsafe with an NVMe root")
        args += [
            "-drive", f"if=none,id=lumen-pt-disk,format=raw,file={_opt(o.passthrough_image)}",
            "-device", f"nvme,serial=lkl-pt0,id=lumen-pt,drive=lumen-pt-disk,addr={PASSTHROUGH_SLOT:#x}",
        ]  # fmt: skip
    if o.snapstore_image:
        args += [
            "-drive", f"if=none,id=lumen-snapstore-disk,format=raw,file={_opt(o.snapstore_image)}",
            "-device", (f"nvme,serial=lumen-nvme1,id={ids['snapstore']},drive=lumen-snapstore-disk" if blk == "nvme" else f"virtio-blk-pci,id={ids['snapstore']},drive=lumen-snapstore-disk"),
        ]  # fmt: skip
    if o.net_model == "none":
        args += ["-nic", "none"]
    elif net != "igb" and o.net_forwards is not None:
        # `romfile=` (empty): no iPXE option ROM is loaded; nothing here boots
        # from the network.
        args += [
            "-netdev", _user_netdev(o),
            "-device", f"{'e1000e' if net == 'e1000e' else 'virtio-net-pci'},id={ids['net']},netdev=lumen-net,romfile=",
        ]  # fmt: skip
    if o.share_dir:
        # security_model=none: no root needed on the host. Files are the QEMU
        # user's; only ownership failures when the guest creates a file are
        # ignored (an explicit chown from the guest still fails), and a chmod
        # applies to the host's file.
        args += [
            "-fsdev", f"local,id=lumen-fs,path={_opt(o.share_dir)},security_model=none",
            "-device",
            f"virtio-9p-pci,id={ids['share']},fsdev=lumen-fs,mount_tag={SHARE_TAG}",
        ]  # fmt: skip
    return args


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Devices:
    """The virtio devices a `Machine` attaches (none by default). Their
    files are `Machine.wav_path`, `Machine.blk_image` and `Machine.share_dir`
    (in the machine's artifacts directory, except an image given as
    `blk_image`); forwarded ports are `Machine.forwards` (guest port -> host
    port). `test_pci::test_boots_with_every_virtio_device` boots `every()`."""

    tablet: bool = False
    keyboard: bool = False
    rng: bool = False
    # virtio-rng limited to `max-bytes` per `period` ms (QEMU's properties):
    # attaches virtio-rng (whatever `rng` says). The firmware's reads share
    # the quota, so the device may run dry before the kernel's probe (#410):
    # not a reliable way to make it stop answering on cue.
    rng_rate: tuple[int, int] | None = None
    # virtio-rng without an MSI-X capability (QEMU's `vectors=0`): attaches
    # virtio-rng (whatever `rng` says), a device left with INTx only, which
    # Lumen doesn't route.
    rng_no_msix: bool = False
    # virtio-sound, recorded to `Machine.wav_path`.
    sound: bool = False
    # virtio-blk on a scratch image of this many MiB, zero-filled again on
    # every start().
    blk_mib: int | None = None
    # virtio-blk on this existing raw image, used as it is (never zeroed), so
    # a second boot sees what the first wrote, once the first QEMU has exited
    # (QEMU takes a write lock on the image). Kept as an absolute path. Not
    # with `blk_mib`.
    blk_image: Path | None = None
    # Attach the virtio-blk drive read-only (`readonly=on`); needs `blk_mib` or `blk_image`.
    blk_readonly: bool = False
    # Second virtio-blk drive holding the snapshot store: `True` uses
    # `Machine.artifacts / "snapstore.img"` (created if absent), a `Path` uses
    # that path (kept across boots, initialized via `tools/mksnapstore.py` on
    # first start if absent).
    snapstore: Path | bool | None = None
    # virtio-net on user networking (implied by forward or services).
    net: bool = False
    # Guest TCP ports reachable from the host, each on a free host port.
    forward: tuple[int, ...] = ()
    # virtio-9p sharing a folder, `Machine.share_dir` (empty when the
    # artifacts directory is fresh, as scenarios' are).
    share: bool = False
    # False disables network isolation; requires a network device.
    restrict: bool = True
    # Each service implies net. Ports live at SERVICE_ADDRESS, not on the host.
    services: tuple[tuple[int, Path], ...] = ()

    # None authorizes the attached built-in NVMe disks; () authorizes none.
    # "omit" leaves the key absent even with a native disk.
    nvme_writable: tuple[str, ...] | Literal["omit"] | None = None
    passthrough_nvme: bool = False
    # Constructor alias only. dataclasses.replace copies the selected model.
    passthrough_igb: InitVar[bool] = False
    passthrough_key: Literal["match", "omit", "wrong-id", "wrong-bdf"] = "match"
    blk_model: str = "virtio"
    net_model: str = "virtio"
    input_model: str = "virtio"

    def passthrough_cmdline(self, cmdline: str | None) -> str | None:
        """Select only the passthrough device. Keep the memory option independent."""
        words = (cmdline or "").split()
        if any(w.startswith("lumen.passthrough=") for w in words):
            raise ValueError("set Devices.passthrough_key instead of lumen.passthrough=")
        if self.passthrough_key == "omit":
            return cmdline
        if self.net_model == "igb":
            slot = IGB_SLOT
            model = "8086:10c8" if self.passthrough_key == "wrong-id" else "8086:10c9"
        elif self.passthrough_nvme:
            slot = PASSTHROUGH_SLOT
            model = "1b36:0011" if self.passthrough_key == "wrong-id" else "1b36:0010"
        else:
            return cmdline
        if self.passthrough_key == "wrong-bdf":
            slot ^= 1
        bdf = f"0000:00:{slot:02x}.0"
        return " ".join([*words, f"lumen.passthrough={bdf}@{model}"])

    def writable_cmdline(self, cmdline: str | None) -> str | None:
        """Add exactly one write allowlist for native disks or explicitly supplied serials."""
        native = os.environ.get("LUMEN_HW_PROFILE") == "native" or self.blk_model == "nvme"
        words = (cmdline or "").split()
        if any(w.startswith("lumen.writable=") for w in words):
            raise ValueError("set Devices.nvme_writable instead of lumen.writable=")
        serials = self.nvme_writable
        if serials == "omit":
            return cmdline
        if serials is None:
            if not native or not (self.wants_blk or self.snapstore):
                return cmdline
            serials = tuple(
                serial
                for serial, attached in (
                    ("lumen-nvme0", self.wants_blk and not self.blk_readonly),
                    ("lumen-nvme1", bool(self.snapstore)),
                )
                if attached
            )
        return " ".join([*words, "lumen.writable=" + ",".join(serials)])

    def __post_init__(self, passthrough_igb: bool) -> None:
        if passthrough_igb:
            if self.net_model not in ("virtio", "igb"):
                raise ValueError("passthrough_igb conflicts with net_model")
            object.__setattr__(self, "net_model", "igb")
        if self.net_model == "igb":
            _validate_igb(self.blk_model, self.passthrough_nvme, self.restrict)
        if self.passthrough_nvme and (
            self.blk_model == "nvme" or os.environ.get("LUMEN_HW_PROFILE") == "native"
        ):
            raise ValueError("passthrough is unsafe with an NVMe root")
        if self.passthrough_key not in ("match", "omit", "wrong-id", "wrong-bdf"):
            raise ValueError(f"invalid passthrough_key: {self.passthrough_key!r}")
        if self.nvme_writable is not None and self.nvme_writable != "omit":
            if isinstance(self.nvme_writable, str):
                raise ValueError("nvme_writable: expected a tuple or omit")
            serials = tuple(self.nvme_writable)
            if any(not s or "," in s or any(c.isspace() or c == "\0" for c in s) for s in serials):
                raise ValueError("nvme_writable: serials must be nonempty command-line tokens")
            if self.blk_readonly and "lumen-nvme0" in serials:
                raise ValueError("nvme_writable: lumen-nvme0 conflicts with blk_readonly")
            object.__setattr__(self, "nvme_writable", serials)
        _validate_device_models(self.blk_model, self.net_model, self.input_model)
        if self.blk_mib is not None and self.blk_image is not None:
            raise ValueError("blk_mib and blk_image: give one (a fresh image or an existing one)")
        if self.blk_mib is not None and not (_is_int(self.blk_mib) and self.blk_mib > 0):
            raise ValueError(f"blk_mib={self.blk_mib!r}: expected a whole number of MiB above 0")
        if self.blk_image is not None:
            object.__setattr__(self, "blk_image", Path(self.blk_image).absolute())
        if self.snapstore is False:
            object.__setattr__(self, "snapstore", None)
        elif self.snapstore is not None and self.snapstore is not True:
            object.__setattr__(self, "snapstore", Path(self.snapstore).absolute())
        if (
            isinstance(self.snapstore, Path)
            and self.blk_image is not None
            and self.snapstore.resolve() == self.blk_image.resolve()
        ):
            raise ValueError("snapstore and blk_image must be distinct image paths")
        if self.blk_readonly and not self.wants_blk:
            raise ValueError("blk_readonly requires blk_mib or blk_image")
        if self.rng_rate is not None:
            rate = tuple(self.rng_rate)
            if len(rate) != 2 or not all(_is_int(v) and v > 0 for v in rate):
                raise ValueError(
                    f"rng_rate={self.rng_rate!r}: expected (max-bytes, period ms), both above 0"
                )
            object.__setattr__(self, "rng_rate", rate)
        forward = tuple(self.forward)
        for port in forward:
            if not (_is_int(port) and 1 <= port <= 65535):
                raise ValueError(f"forward={forward!r}: {port!r} is not a TCP port (1 to 65535)")
        if len(set(forward)) != len(forward):
            raise ValueError(f"forward={forward!r}: a port is forwarded twice")
        object.__setattr__(self, "forward", forward)
        try:
            pairs = tuple(self.services)
            if any(not isinstance(pair, (tuple, list)) or len(pair) != 2 for pair in pairs):
                raise ValueError("not pairs")
            services = tuple(Service(port, Path(path).absolute()) for port, path in pairs)
        except (TypeError, ValueError) as error:
            raise ValueError("services: expected (port, path) pairs") from error
        if any(not (_is_int(port) and 1 <= port <= 65535) for port, _ in services):
            raise ValueError("services: expected TCP ports (1 to 65535)")
        if len({port for port, _ in services}) != len(services):
            raise ValueError("services: a port is forwarded twice")
        if any("\x00" in str(path) or "\n" in str(path) for _, path in services):
            raise ValueError("services: socket paths must not contain NUL or newline")
        if any(len(os.fsencode(path)) >= 104 for _, path in services):
            raise ValueError("services: Unix socket paths must be shorter than 104 bytes")
        object.__setattr__(self, "services", services)
        if self.net_model == "none" and (self.wants_net or not self.restrict):
            raise ValueError("net_model=none conflicts with user networking")
        if not self.restrict and not self.wants_net:
            raise ValueError("restrict=False disables isolation and requires a network device")

    @property
    def wants_blk(self) -> bool:
        return self.blk_mib is not None or self.blk_image is not None

    @property
    def wants_net(self) -> bool:
        return self.net_model == "igb" or self.net or bool(self.forward) or bool(self.services)

    @classmethod
    def every(cls) -> Devices:
        """Every device the harness knows (`blk_image` is the alternative to
        `blk_mib`, so it stays off; `rng_rate` and `rng_no_msix` only change
        virtio-rng, which is on, unlimited, with MSI-X)."""
        return cls(
            tablet=True,
            keyboard=True,
            rng=True,
            sound=True,
            blk_mib=16,
            snapstore=True,
            net=True,
            forward=(80,),
            share=True,
        )


# No devices: the default (a frozen value, so one is shared).
NO_DEVICES = Devices()


def free_ports(count: int) -> list[int]:
    """`count` distinct TCP ports on 127.0.0.1 that nothing listens on right
    now (the OS picks them; every socket stays open until all are picked, so
    no two are the same). Another process may still take one before QEMU
    binds it: `Machine.start` retries once if QEMU says so."""
    sockets = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sockets.append(s)
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:
            s.close()


# What QEMU prints when it can't bind a forwarded host port
# (test_pci::test_a_taken_host_port_is_picked_again checks it).
HOSTFWD_FAILED = "Could not set up host forwarding rule"


# Lines QEMU prints on stderr that say nothing about the devices or the
# guest (`Machine.qemu_complaints` leaves them out), each with its reason:
QEMU_NOISE = [
    # QEMU's default CPU model, qemu64, asks for SVM; under KVM on a host
    # without it (CI's runners), QEMU warns and leaves the bit out.
    re.compile(r"warning: host doesn't support requested feature: CPUID\.80000001H:ECX\.svm "),
]


def _ports(forwards: dict[int, int]) -> str:
    """`forwards` (guest -> host) for a message: `host 5555 for guest 80`."""
    return ", ".join(f"host {host} for guest {guest}" for guest, host in forwards.items())


def _serial_args(o: QemuOptions) -> list[str]:
    """COM1: QEMU's default one on `o.serial`, or (`o.com1_irq`) none, and an
    `isa-serial` at COM1's port on stdio, interrupting on that IRQ."""
    if o.com1_irq is None:
        return ["-serial", o.serial]
    if o.serial != "stdio":
        raise ValueError(f"com1_irq needs serial on stdio, not {o.serial!r}")
    return [
        "-serial", "none",
        "-chardev", "stdio,id=lumen-com1",
        "-device", f"isa-serial,chardev=lumen-com1,iobase=0x3f8,irq={o.com1_irq}",
    ]  # fmt: skip


def qemu_args(o: QemuOptions) -> list[str]:
    # The guest's RAM is `o.memory`, QEMU's one `-m`: a second one in
    # `extra` would win silently.
    if any(sets_memory(a) for a in o.extra):
        raise ValueError("the guest's RAM goes in `memory`, not `-m` in extra args")
    args = [
        qemu_binary(),
        "-machine", "q35",
        "-accel", o.accel,
        "-m", o.memory,
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code()}",
        "-drive", f"if=pflash,format=raw,file={o.vars_file}",
        "-cdrom", str(o.iso),
        "-boot", "d",
        *_serial_args(o),
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        # A triple fault must end the run, not silently reboot (but for the
        # reboot scenarios, `reboot=True`).
        *([] if o.reboot else ["-no-reboot"]),
    ]  # fmt: skip
    if o.monitor:
        args += ["-monitor", o.monitor]
    if o.headless:
        args += ["-display", "none"]
    if o.qmp_socket:
        args += ["-qmp", f"unix:{o.qmp_socket},server=on,wait=off"]
    if o.trace_events and not o.log_file:
        raise ValueError("trace events need a log file (they would go to stderr)")
    if o.log_file and o.trace:
        args += ["-d", o.trace]
    if o.log_file and (o.trace or o.trace_events):
        args += ["-D", str(o.log_file)]
    for event in o.trace_events:
        args += ["-trace", event]
    if o.gdb:
        args += ["-s", "-S"]
    # The RTC keeps UTC (the shell's `date` says so; the tests compare it
    # with the host's clock).
    args += ["-rtc", "base=utc"]
    if o.cpu:
        args += ["-cpu", o.cpu]
    return args + device_args(o) + o.extra


def fresh_vars(dest: Path) -> Path:
    """OVMF needs a writable variable store; give each run its own copy."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ovmf_vars_template(), dest)
    return dest


class ExpectTimeout(AssertionError):
    pass


_machine_ids = itertools.count()


# How long QEMU holds a key pressed by `Machine.press`. QEMU waits that
# long after each key's press and after each key's release (`ui/input.c`
# `qmp_send_key`), so a press of n keys takes 2n hold times to send:
# measured, 30 shift+a presses reached the guest over 2.4 s.
KEY_HOLD_MS = 20
# How far ahead of QEMU `Machine.press` lets the keys queue, in seconds
# (see there).
KEYS_AHEAD = 3.2
# The least time between two pointer events (`move_pointer`, `click`): the
# kernel's tablet thread looks for events every 5 ms and has 32 event
# buffers (a move takes three: x, y and the sync), so this keeps QEMU from
# finding none free, even with the guest slowed down several times.
POINTER_GAP = 0.03


class Machine:
    """A headless QEMU instance driven over serial and QMP."""

    def __init__(
        self,
        iso: Path,
        artifacts: Path,
        *,
        trace_interrupts: bool = False,
        extra_args: Sequence[str] = (),
        serial: bool = True,
        reboot: bool = False,
        devices: Devices = NO_DEVICES,
        cpu: str | None = None,
        com1_irq: int | None = None,
        trace_events: Sequence[str] = (),
        memory: str | None = None,
    ):
        # Read once, before anything starts: a value timeout_scale() rejects fails
        # here, not in the first expect() or wait_exit(). (One so large that it
        # overflows a particular wait fails in _scaled, when that wait starts.)
        self.timeout_scale = timeout_scale()
        self.iso = Path(iso)
        self.artifacts = Path(artifacts)
        self.trace_interrupts = trace_interrupts
        # Appended to the command line, e.g. ["-smp", "2"].
        self.extra_args = list(extra_args)
        self.memory = _guest_memory(memory, devices.net_model, devices.passthrough_nvme)
        # False: no serial port at all (`-serial none`: q35 then has no COM1),
        # so nothing from the guest arrives for expect() (QEMU's own messages
        # still do); drive it with the keyboard and read the screen through
        # screendump().
        self.serial = serial
        # True: a reset boots the machine again instead of ending QEMU.
        self.reboot = reboot
        # COM1 on this ISA IRQ instead of 4 (see QemuOptions.com1_irq).
        self.com1_irq = com1_irq
        self._devices = devices
        self.cpu = cpu
        # QEMU trace events, logged to the artifacts' qemu.log (`trace_log`).
        self.trace_events = tuple(trace_events)
        # Guest TCP port -> the host port forwarded to it (on 127.0.0.1),
        # picked by start() just before QEMU starts (see `_pick_forwards`).
        self.forwards: dict[int, int] = {}
        self.proc: subprocess.Popen[bytes] | None = None
        self._buf = bytearray()
        self._cond = threading.Condition()
        self._pos = 0  # expect() cursor into the normalized output
        self._reader: threading.Thread | None = None
        # QEMU's own messages (its stderr), kept apart from the guest's serial
        # output (and also added to `output`, so expect()'s errors show them).
        self._stderr = bytearray()
        self._err_reader: threading.Thread | None = None
        self._qmp: QmpClient | None = None
        # When QEMU will have sent every key pressed so far (see `press`).
        self._keys_sent_by = 0.0
        self._pointer_sent_at = 0.0
        self._screen_size: tuple[int, int] | None = None
        # The QMP socket's directory (LUMEN_SOCK_DIR; unset or empty: /tmp). A
        # short one: macOS limits unix socket paths to ~104 bytes.
        self._sock_dir = Path(os.environ.get("LUMEN_SOCK_DIR") or "/tmp")
        # pid: parallel pytest-xdist workers; counter: machines in one process.
        self.qmp_path = self._sock_dir / f"lumen-qmp-{os.getpid()}-{next(_machine_ids)}.sock"

    # -- devices ---------------------------------------------------------
    @property
    def devices(self) -> Devices:
        """The devices this machine attaches (fixed when it is created)."""
        return self._devices

    @property
    def wav_path(self) -> Path:
        """Where virtio-sound's output goes. QEMU writes it, and it is complete
        only after QEMU has exited (see `device_args` and `close`)."""
        if not self._devices.sound:
            raise AttributeError("no virtio-sound: boot with Devices(sound=True)")
        return self.artifacts / "audio.wav"

    @property
    def blk_image(self) -> Path:
        """virtio-blk's raw image: the one given as `Devices.blk_image`, or the
        scratch image start() makes for `Devices.blk_mib`."""
        if self._devices.blk_image is not None:
            return self._devices.blk_image
        if self._devices.blk_mib is None:
            raise AttributeError(
                "no virtio-blk: boot with Devices(blk_mib=...) or Devices(blk_image=...)"
            )
        return self.artifacts / "disk.img"

    @property
    def passthrough_image(self) -> Path:
        """A fresh 64 MiB image with initial digest PASSTHROUGH_SHA256."""
        if not self._devices.passthrough_nvme:
            raise AttributeError("no passthrough NVMe")
        return self.artifacts / "passthrough.img"

    @property
    def snapstore_image(self) -> Path:
        """The snapshot store's raw image (`Devices.snapstore`)."""
        if self._devices.snapstore is None:
            raise AttributeError("no snapshot store: boot with Devices(snapstore=...)")
        if self._devices.snapstore is True:
            return self.artifacts / "snapstore.img"
        return self._devices.snapstore

    @property
    def share_dir(self) -> Path:
        """The host folder virtio-9p shares."""
        if not self._devices.share:
            raise AttributeError("no virtio-9p: boot with Devices(share=True)")
        return self.artifacts / "share"

    def _pick_forwards(self) -> None:
        """Pick a free host port for each forwarded guest port, all distinct."""
        guests = self._devices.forward
        self.forwards = dict(zip(guests, free_ports(len(guests)), strict=True))

    # -- lifecycle -------------------------------------------------------
    def start(self) -> Self:
        self.artifacts.mkdir(parents=True, exist_ok=True)
        if self._devices.passthrough_nvme:
            with self.passthrough_image.open("xb") as disk:
                for i in range(64):
                    disk.write(hashlib.shake_256(f"lkl-pt0:{i}".encode()).digest(1 << 20))
        if self._devices.blk_mib is not None:
            with open(self.blk_image, "wb") as disk:
                disk.truncate(self._devices.blk_mib << 20)
        if self._devices.snapstore is not None and not self.snapstore_image.exists():
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "tools/mksnapstore.py"),
                    str(self.snapstore_image),
                ],
                check=True,
            )
        if self._devices.share:
            self.share_dir.mkdir(exist_ok=True)
        self._launch()
        # Another process can take a forwarded host port between picking it
        # and QEMU binding it; QEMU then exits at once. Pick again, once,
        # keeping the first attempt's files as *-attempt1.*.
        if self.forwards and self._forwarding_failed():
            taken = self.forwards
            self.close()
            for name in ("serial.log", "cmdline.txt", "qemu-stderr.log"):
                f = self.artifacts / name
                if f.exists():
                    f.rename(f.with_name(f"{f.stem}-attempt1{f.suffix}"))
            self._launch()
            warnings.warn(
                f"forwarded host port taken ({_ports(taken)}): retried with {_ports(self.forwards)}",
                stacklevel=2,
            )
        return self

    def _launch(self) -> None:
        self.qmp_path.unlink(missing_ok=True)
        with self._cond:
            self._buf = bytearray()
            self._stderr = bytearray()
            self._pos = 0
        self._pick_forwards()
        opts = self.options(fresh_vars(self.artifacts / "OVMF_VARS.fd"))
        args = qemu_args(opts)
        (self.artifacts / "cmdline.txt").write_text(" ".join(args) + "\n")
        (self.artifacts / "environment.txt").write_text("\n".join(environment(opts.accel)) + "\n")
        # Live as long as the machine; closed in close().
        self._serial_log = open(self.artifacts / "serial.log", "wb")  # noqa: SIM115
        self._stderr_log = open(self.artifacts / "qemu-stderr.log", "wb")  # noqa: SIM115
        self.proc = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        assert self.proc.stdout and self.proc.stderr
        self._reader = threading.Thread(
            target=self._read_loop, args=(self.proc.stdout, self._serial_log, None), daemon=True
        )
        self._err_reader = threading.Thread(
            target=self._read_loop,
            args=(self.proc.stderr, self._stderr_log, self._stderr),
            daemon=True,
        )
        self._reader.start()
        self._err_reader.start()

    def _forwarding_failed(self, timeout: float = 30) -> bool:
        """Whether QEMU exited because it couldn't bind a forwarded port.
        QEMU's QMP socket listens early, but the monitor's greeting (which a
        connect waits for) comes only after the netdevs are set up, so a
        completed connect means the forwards are bound. The probe connection
        is closed again: `qmp()` makes its own, with its usual timeouts. A
        failed QEMU exits within milliseconds but may leave its socket file
        behind, so this watches the process too, not only the socket."""
        proc = self.proc
        assert proc
        wait, _ = self._scaled(timeout)
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                probe = QmpClient.connect(
                    self.qmp_path, timeout=2, stop=lambda: proc.poll() is not None
                )
            except (QmpError, OSError):
                continue
            probe.close()
            return False
        if proc.poll() is None:
            return False  # still starting: let the test's own waits report it
        self._join_readers()
        return HOSTFWD_FAILED in self.output

    def qemu_stderr(self) -> str:
        """What QEMU itself printed so far (warnings and errors, on its
        stderr; also in `qemu-stderr.log`)."""
        with self._cond:
            return self._stderr.decode("utf-8", "replace")

    def qemu_complaints(self) -> list[str]:
        """The lines of `qemu_stderr()` but the known noise (`QEMU_NOISE`).
        A device scenario asserts there are none: QEMU complains there
        about devices and backends it dislikes."""
        return [
            line
            for line in self.qemu_stderr().splitlines()
            if not any(noise.search(line) for noise in QEMU_NOISE)
        ]

    def trace_log(self, offset: int = 0) -> str:
        """QEMU's log so far (artifacts/qemu.log): its `-d` trace and the
        `trace_events` asked for; from byte `offset` on (a length it
        returned before, to read only what came since)."""
        log = self.artifacts / "qemu.log"
        if not log.exists():
            return ""
        with log.open("rb") as f:
            f.seek(offset)
            return f.read().decode(errors="replace")

    def options(self, vars_file: Path) -> QemuOptions:
        """How start() runs QEMU (separate so the harness tests can check it)."""
        trace = "cpu_reset,guest_errors" + (",int" if self.trace_interrupts else "")
        d = self._devices
        return QemuOptions(
            iso=self.iso,
            vars_file=vars_file,
            memory=self.memory,
            qmp_socket=self.qmp_path,
            log_file=self.artifacts / "qemu.log",
            trace=trace,
            trace_events=self.trace_events,
            serial="stdio" if self.serial else "none",
            com1_irq=self.com1_irq,
            reboot=self.reboot,
            cpu=self.cpu,
            blk_model=d.blk_model,
            net_model=d.net_model,
            input_model=d.input_model,
            virtio_tablet=d.tablet,
            virtio_keyboard=d.keyboard,
            virtio_rng=d.rng,
            virtio_rng_rate=d.rng_rate,
            virtio_rng_no_msix=d.rng_no_msix,
            sound_wav=self.wav_path if d.sound else None,
            blk_image=self.blk_image if d.wants_blk else None,
            blk_readonly=d.blk_readonly,
            passthrough_image=self.passthrough_image if d.passthrough_nvme else None,
            snapstore_image=self.snapstore_image if d.snapstore is not None else None,
            net_forwards=dict(self.forwards) if d.wants_net else None,
            share_dir=self.share_dir if d.share else None,
            extra=self.extra_args,
            net_restrict=d.restrict,
            net_services=d.services,
        )

    def _read_loop(self, stream: IO[bytes], log: IO[bytes], keep: bytearray | None) -> None:
        """Copy one of QEMU's output streams to its log and to `output` (and,
        for stderr, to `keep`) until QEMU closes it."""
        fd = stream.fileno()
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            log.write(chunk)
            log.flush()
            with self._cond:
                self._buf += chunk.replace(b"\r", b"")
                if keep is not None:
                    keep += chunk
                self._cond.notify_all()
        with self._cond:
            self._cond.notify_all()

    def _join_readers(self) -> None:
        for reader in (self._reader, self._err_reader):
            if reader:
                reader.join(timeout=5)

    def close(self) -> None:
        if self._devices.sound and self.proc and self.proc.poll() is None:
            self._quit()
        if self._qmp:
            self._qmp.close()
            self._qmp = None
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self._join_readers()
        for log in ("_serial_log", "_stderr_log"):
            if hasattr(self, log):
                getattr(self, log).close()
        if hasattr(self, "qmp_path"):
            self.qmp_path.unlink(missing_ok=True)

    def _quit(self, timeout: float = 5) -> None:
        """Ask QEMU to quit (QMP `quit`) and wait for it (`timeout`, scaled
        like expect's): unlike a kill, that lets the wav audiodev write out
        what it still buffers (a kill drops it: the tail, or everything when
        little was played). close() kills QEMU if it is still running after
        this; a failure here only warns."""
        assert self.proc
        try:
            self.qmp().command("quit")
        except (QmpError, OSError) as e:
            warnings.warn(
                f"QMP quit failed ({e}): QEMU will be killed, so {self.wav_path} may be truncated",
                stacklevel=3,
            )
        wait, said = self._scaled(timeout)
        try:
            self.proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            warnings.warn(
                f"QEMU did not quit within {said}: killing it, so {self.wav_path} may be truncated",
                stacklevel=3,
            )

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- serial ----------------------------------------------------------
    @property
    def output(self) -> str:
        with self._cond:
            return self._buf.decode("utf-8", "replace")

    def expect(self, pattern: str | re.Pattern[str], timeout: float = 30) -> re.Match[str]:
        """Wait until `pattern` (regex) appears after the previous match."""
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        wait, said = self._scaled(timeout)
        deadline = time.monotonic() + wait
        with self._cond:
            while True:
                text = self._buf.decode("utf-8", "replace")
                m = rx.search(text, self._pos)
                if m:
                    self._pos = m.end()
                    return m
                remaining = deadline - time.monotonic()
                exited = self.proc is not None and self.proc.poll() is not None
                if remaining <= 0 or (exited and not self._reader_alive()):
                    tail = text[-2000:]
                    why = "QEMU exited" if exited else f"timeout after {said}"
                    raise ExpectTimeout(
                        f"{why} waiting for {rx.pattern!r}\n--- last serial output ---\n{tail}"
                    )
                self._cond.wait(min(remaining, 0.5))

    def _scaled(self, timeout: float) -> tuple[float, str]:
        """The wait for `timeout` under this machine's LUMEN_TIMEOUT_SCALE, and how
        a timeout error says it: when the scale isn't 1, with the unscaled timeout
        and the scale too. A timeout that isn't finite, or a scale so large that
        the wait overflows to inf, raises ValueError: that wait would never time
        out."""
        if not math.isfinite(timeout):
            raise ValueError(f"timeout={timeout!r}: expected a finite number of seconds")
        wait = timeout * self.timeout_scale
        if not math.isfinite(wait):
            raise ValueError(
                f"LUMEN_TIMEOUT_SCALE={self.timeout_scale!r} makes a {timeout:g}s wait "
                "overflow to inf"
            )
        said = f"{wait:g}s"
        if self.timeout_scale != 1:
            said += f" ({timeout:g}s scaled by LUMEN_TIMEOUT_SCALE={self.timeout_scale!r})"
        return wait, said

    def _reader_alive(self) -> bool:
        return any(r is not None and r.is_alive() for r in (self._reader, self._err_reader))

    def send(self, data: str) -> None:
        assert self.proc and self.proc.stdin
        self.proc.stdin.write(data.encode())
        self.proc.stdin.flush()

    def send_line(self, line: str) -> None:
        self.send(line + "\r")

    def wait_exit(self, timeout: float = 30) -> int:
        """Wait for QEMU to exit; returns its status."""
        assert self.proc
        wait, said = self._scaled(timeout)
        try:
            code = self.proc.wait(timeout=wait)
        except subprocess.TimeoutExpired as e:
            raise ExpectTimeout(f"QEMU still running after {said}") from e
        self._join_readers()
        return code

    # -- QMP -------------------------------------------------------------
    def qmp(self) -> QmpClient:
        if self._qmp is None:
            self._qmp = QmpClient.connect(self.qmp_path, timeout=10)
        return self._qmp

    def press(self, qcodes: Sequence[str]) -> None:
        """Press `qcodes` together on the guest's keyboard (QMP `send-key`,
        held 20 ms). QEMU queues each key behind the last one, so keys
        pressed back to back arrive in order. The shown virtual terminal's
        shell answers them on the screen, not on serial: wait for what they
        did with
        `lumen_harness.screen.expect_screen`. Scenarios type through
        `gui.confirmed_keys` rather than this: a raw press there needs an
        `# unconfirmed: <why>` comment (tests/harness/test_scenario_typing.py).

        QEMU's input queue holds 1024 entries and silently drops the rest
        (`ui/input.c`): a `send-key` of n keys takes 6n (each key's press
        and release, a sync after each, and the hold time after each), and
        2n hold times to send. So this paces itself: it waits whenever the
        keys queued would take more than `KEYS_AHEAD` seconds to send, which
        is at most 150 entries a second ahead whatever n is (about 480, under
        the limit). `test_a_long_line_of_shifted_keys` checks 150 shifted
        keys arrive."""
        ahead = self._keys_sent_by - time.monotonic()
        if ahead > KEYS_AHEAD:
            time.sleep(ahead - KEYS_AHEAD / 2)
        self.qmp().send_key(qcodes, hold_ms=KEY_HOLD_MS)
        cost = 2 * len(qcodes) * KEY_HOLD_MS / 1000
        self._keys_sent_by = max(self._keys_sent_by, time.monotonic()) + cost

    def keys_sent_by(self) -> float:
        """When (`time.monotonic()`) QEMU will have sent every key `press`
        has handed it so far, releases included, by its hold times."""
        return self._keys_sent_by

    def type_text(self, text: str) -> None:
        """Type `text` on the guest's keyboard as a US layout would, a key at
        a time (see `press`)."""
        for ch in text:
            self.press(qcodes_for(ch))

    def screen_size(self) -> tuple[int, int]:
        """The guest's screen (width, height) in pixels, from a screendump
        (taken once)."""
        if self._screen_size is None:
            with Image.open(self.screendump("screen-size.png")) as shot:
                self._screen_size = shot.size
        return self._screen_size

    def _pointer(self, args: dict[str, Any]) -> None:
        if not self.devices.tablet:
            # QEMU would hand the events to the PS/2 mouse, and nothing
            # would say so.
            raise ValueError("no tablet to point with: boot with Devices(tablet=True)")
        wait = self._pointer_sent_at + POINTER_GAP - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.qmp().send_input(args)
        self._pointer_sent_at = time.monotonic()

    def move_pointer(self, x: int, y: int) -> None:
        """Move the guest's absolute pointer (a virtio tablet,
        `Devices(tablet=True)`) to pixel (`x`, `y`) of its screen (QMP
        `input-send-event`), at least `POINTER_GAP` after the last pointer
        event. Wait for the guest's answer (`mouse`) before relying on it."""
        self._pointer(pointer_move_args(x, y, self.screen_size()))

    def click(self, button: str = "left", release: bool = True) -> None:
        """Press `button` on the guest's pointer, and release it again
        unless `release` is false (each paced like `move_pointer`). Wait
        for the guest's answer (`mouse`) before relying on it."""
        self._pointer(button_args(button, True))
        if release:
            self.release(button)

    def release(self, button: str = "left") -> None:
        """Release `button` (pressed with `click(release=False)`)."""
        self._pointer(button_args(button, False))

    def wait_event(self, name: str, timeout: float = 30) -> dict[str, Any]:
        """Wait for QEMU's QMP event `name` (e.g. `SHUTDOWN`), the timeout
        scaled like `expect`'s. Connect (`qmp()`) before what makes it
        happen: QEMU sends events only to clients already connected."""
        wait, _ = self._scaled(timeout)
        try:
            return self.qmp().wait_event(name, wait)
        except QmpError as e:
            tail = self.output[-2000:]
            raise QmpError(f"{e}\n--- last serial output ---\n{tail}") from e

    def screenshot_via_serial(
        self, timeout: float = 60, *, allow_torn: bool = False
    ) -> Image.Image:
        """The kernel's own `screenshot` of the screen, run at the serial
        shell's prompt and checked (lumen_harness.screenshot; a capture
        flagged as possibly torn fails unless `allow_torn`)."""
        from .screenshot import screenshot_via_serial

        return screenshot_via_serial(self, timeout, allow_torn=allow_torn)

    def screendump(self, name: str) -> Path:
        """Save the current screen as PNG in the artifacts directory."""
        path = (self.artifacts / name).resolve()
        self.qmp().command("screendump", filename=str(path), format="png")
        # QEMU writes the file before replying, but be robust to slow disks.
        for _ in range(50):
            if path.exists() and path.stat().st_size > 0:
                return path
            time.sleep(0.05)
        raise AssertionError(f"screendump did not produce {path}")


def pci_devices(m: Machine) -> list[dict]:
    """Every device QMP's `query-pci` reports, behind bridges too."""

    def walk(devices: list[dict]) -> list[dict]:
        found = []
        for d in devices:
            found.append(d)
            found += walk(d.get("pci_bridge", {}).get("devices", []))
        return found

    return [d for bus in m.qmp().command("query-pci") for d in walk(bus["devices"])]
