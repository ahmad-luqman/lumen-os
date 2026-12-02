"""Guest-side per-case gVisor runner over Lumen's serial console (#490, M9 D4).

The guest advertises the same native capabilities as the host runner. Each
attempt uses gtest's premature-exit file; a separate frame marker records its
absence before cleanup, and only exit 0 can complete a case without a verdict.

Kept separate from `lumen_harness.gvisor` so build scripts running under the
system Python (outside the project venv, without Pillow) can import `gvisor`
without reaching `shell`/`klog`/`qemu`.

Shards are balanced by measured per-binary duration (`BINARY_DURATIONS_S`) with
deterministic greedy longest-first assignment (`shard_binaries`). Refresh the
table for BOTH suites from downloaded heavy-shard reports with:

    PYTHONPATH=tools/harness python3 -m lumen_harness.gvisor \\
        durations <downloaded heavy-results dir>

The default uses the union of both native references and xfail lists; download
both suites' reports. `--suite socket` or `--suite mm` refreshes only that
suite (with its matching xfail list); merge both outputs before replacing the
shared table. The selected xfail lists project each `timeout`-listed case once
at `GUEST_LISTED_TIMEOUT_S`, including pre-#550 reports such as socket run
46314735754. Use `--xfail <historical-xfail-file>` to override those lists when
refreshing from older evidence.
"""

from __future__ import annotations

import enum
import math
import os
import re
import secrets
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Self, TextIO

from . import gvisor
from .gvisor import (
    _BINARY,
    GUEST_CASE_TIMEOUT_S,
    GUEST_LISTED_TIMEOUT_S,
    LISTING_TIMEOUT_S,
    Outcome,
    Run,
    Shard,
    Xfail,
    _check_run_args,
    _listed_timeout,
    _needs_retry,
    _read_listing,
    _retry,
    parse,
)
from .rootfs import BUSYBOX_EXIT
from .shell import PROMPT, split_logs

GUEST_HOST_GRACE_S = 60.0
GUEST_RUNNER_PATH = "/gvisor-runner.sh"
# Bound each frame's output so one runaway case cannot saturate serial past the
# host's grace window (first half + truncation notice + last half keeps both
# gtest's RUN header and terminal verdict/footer intact).
GUEST_OUTPUT_CAP_BYTES = 524288

# Driven by GuestSession over serial. An optional `GVISOR_NORMAL_EXIT <token>`
# after captured output records an absent premature-exit file; the host also
# requires rc=0 and no timeout before saving normal-exit evidence. Each frame ends with
# `GVISOR_END <token> <rc> <flag>`, where `<rc>` is the child's exit code and
# `<flag>` is `0` (normal exit), `1` (watchdog timed out), or `2` (runner
# setup/isolation failure, including `mktemp` failure or `pgid != pid`, which
# makes the host raise `GuestRunnerError` rather than falling back):
# - `set -m` runs BEFORE redirecting stderr so job-control failure is fatal.
# - Each LIST or CASE runs in a fresh process group verified before `exec`:
#   field 5 of `/proc/$$/stat` when present (Linux) and `kill -0 -"$$"` on all
#   targets (Lumen, Linux, macOS).
# - `killtree` sends SIGKILL to the process group `-pgid` with no single-PID
#   fallback, terminating the case's group and its watchdog's group (note: a
#   descendant that calls `setsid` creates a new session and escapes `-pgid`).
# - Output is captured outside TEST_TMPDIR and capped at `GVISOR_OUTPUT_CAP`
#   bytes (default `GUEST_OUTPUT_CAP_BYTES`) so one verbose case cannot exhaust
#   the frame timeout.
DEFAULT_LOCAL_PORT_RANGE = (32768, 60999)

GUEST_RUNNER_SCRIPT = (
    r"""#!/bin/sh
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
unset GTEST_FILTER GTEST_ALSO_RUN_DISABLED_TESTS GTEST_REPEAT GTEST_SHUFFLE
unset TEST_ON_GVISOR GVISOR_PLATFORM GVISOR_PLATFORM_SUPPORT TEST_TMPDIR TEST_PREMATURE_EXIT_FILE
BIN_DIR="${GVISOR_BIN_DIR:-/gvisor}"
TMP_ROOT="${GVISOR_TMP_ROOT:-/tmp}"
ENV_BIN="${GVISOR_ENV:-env}"
CAP="${GVISOR_OUTPUT_CAP:-__GUEST_OUTPUT_CAP_BYTES__}"
HALF=$((CAP / 2))
case_index=0
set -m || exit 3
exec 2>/dev/null""".replace("__GUEST_OUTPUT_CAP_BYTES__", str(GUEST_OUTPUT_CAP_BYTES))
    + r"""

killtree() {
    kill -KILL -"$1" 2>/dev/null || true
}

emit_output() {
    file="$1"
    [ -f "$file" ] || return 0
    size=$(wc -c < "$file")
    size=$((size + 0))
    if [ "$size" -le "$CAP" ]; then
        cat "$file"
    else
        head -c "$HALF" "$file"
        printf '\n[gvisor-runner: output truncated; total %s bytes]\n' "$size"
        tail -c "$HALF" "$file"
    fi
}

run_cmd() {
    token="$1"
    timeout_s="$2"
    shift 2
    tmp=$(mktemp -d "${TMP_ROOT}/gvisor.XXXXXX") || {
        printf '\nGVISOR_BEGIN %s\nmktemp failed\nGVISOR_END %s 125 2\n' "$token" "$token"
        return 0
    }
    out="${TMP_ROOT}/gvisor-out.${token}"
    marker="${TMP_ROOT}/gvisor-to.${token}"
    pgid_err="${TMP_ROOT}/gvisor-pgid.${token}"
    premature="$tmp/premature-exit"
    rm -f "$out" "$marker" "$pgid_err" "$premature"
    (
        cd "$tmp" || exit 125
        exec "$ENV_BIN" -i PATH="$PATH" HOME=/root TEST_TMPDIR="$tmp" \
            GVISOR_PLATFORM_SUPPORT="__NATIVE_PLATFORM_SUPPORT__" \
            TEST_PREMATURE_EXIT_FILE="$premature" \
            /bin/sh -c '
                if [ -r "/proc/$$/stat" ]; then
                    pgrp=$(sed "s/.*) //" "/proc/$$/stat" | awk "{print \$3}")
                    [ "$pgrp" = "$$" ] || { : > "$1"; exit 125; }
                fi
                kill -0 -"$$" 2>/dev/null || { : > "$1"; exit 125; }
                # Lumen shares one network stack across cases, unlike native netns.
                if [ "$2" = CASE ] && [ -e /proc/sys/net/ipv4/ip_local_port_range ]; then
                    echo "$3 __PORT_MAX__" > /proc/sys/net/ipv4/ip_local_port_range || {
                        echo "gvisor-runner: port range reset failed"
                        exit 125
                    }
                fi
                shift 3
                exec "$@"
            ' gvisor-pgid "$pgid_err" "$cmd" "$port_min" "$@"
    ) </dev/null >"$out" 2>&1 &
    pid=$!
    (
        sleep "$timeout_s"
        if kill -0 "$pid" 2>/dev/null; then
            : > "$marker"
            killtree "$pid"
        fi
    ) </dev/null >/dev/null 2>&1 &
    wd=$!
    wait "$pid" 2>/dev/null
    rc=$?
    killtree "$wd"
    wait "$wd" 2>/dev/null || true
    killtree "$pid"
    if [ -f "$pgid_err" ]; then
        printf '\nGVISOR_BEGIN %s\nprocess-group isolation failed (pgid != pid)\nGVISOR_END %s 125 2\n' "$token" "$token"
        rm -rf "$tmp" "$out" "$marker" "$pgid_err"
        return 0
    fi
    timed_out=0
    if [ -f "$marker" ]; then
        timed_out=1
    fi
    [ "$rc" -eq 125 ] && timed_out=2
    printf '\nGVISOR_BEGIN %s\n' "$token"
    emit_output "$out"
    if [ ! -e "$premature" ]; then
        printf '\nGVISOR_NORMAL_EXIT %s\n' "$token"
    fi
    printf '\nGVISOR_END %s %s %s\n' "$token" "$rc" "$timed_out"
    rm -rf "$tmp" "$out" "$marker" "$pgid_err"
}

printf '\nGVISOR_READY\n'
while IFS=' ' read -r cmd token bin timeout_s arg; do
    case "$cmd" in
        LIST)
            if [ -n "$arg" ]; then
                run_cmd "$token" "$timeout_s" "${BIN_DIR}/${bin}" --gtest_color=no "--gtest_filter=$arg" --gtest_list_tests
            else
                run_cmd "$token" "$timeout_s" "${BIN_DIR}/${bin}" --gtest_color=no --gtest_list_tests
            fi
            ;;
        CASE)
            port_min=$((__PORT_MIN__ + 64 * (case_index % __PORT_WINDOWS__)))
            case_index=$((case_index + 1))
            run_cmd "$token" "$timeout_s" "${BIN_DIR}/${bin}" --gtest_color=no "--gtest_filter=$arg"
            ;;
        QUIT)
            printf '\nGVISOR_BYE\n'
            exit 0
            ;;
        *)
            printf '\nGVISOR_BAD %s\n' "$cmd"
            exit 2
            ;;
    esac
done
""".replace("__PORT_MIN__", str(DEFAULT_LOCAL_PORT_RANGE[0]))
    .replace("__PORT_MAX__", str(DEFAULT_LOCAL_PORT_RANGE[1]))
    .replace(
        "__PORT_WINDOWS__",
        str((DEFAULT_LOCAL_PORT_RANGE[1] - DEFAULT_LOCAL_PORT_RANGE[0] - 50) // 64 + 1),
    )
    .replace("__NATIVE_PLATFORM_SUPPORT__", gvisor.NATIVE_PLATFORM_SUPPORT)
)

GuestExecutor = Callable[[str, str, str, Path, float], tuple[str, int, bool]]


class GuestRunnerError(RuntimeError):
    """Transport, framing, isolation, or guest-hang error in the serial gVisor runner."""

    def __init__(self, message: str, kernel_logs: list[str] | None = None):
        super().__init__(message)
        self.kernel_logs = kernel_logs or []


class _SessionState(enum.Enum):
    NEW = "new"
    READY = "ready"
    BROKEN = "broken"
    CLOSED = "closed"


def parse_guest_frame(chunk: str, token: str, expected_cmd: str) -> tuple[str, list[str]]:
    """Strip kernel logs across the full frame (both sides of BEGIN) and validate the echo.

    Because the guest prints `GVISOR_BEGIN` only after the case exits, kernel
    logs emitted while the case ran land before `GVISOR_BEGIN`. Stripping logs
    across the entire chunk captures every WARN/ERROR, and requiring that only
    `expected_cmd` remains before `GVISOR_BEGIN` rejects unexpected shell noise
    or desynced output.
    """
    clean, logs = split_logs(chunk)
    begin_rx = re.compile(rf"(?:^|\n)GVISOR_BEGIN {re.escape(token)}\n")
    matches = list(begin_rx.finditer(clean))
    if len(matches) != 1:
        raise GuestRunnerError(
            f"expected 1 GVISOR_BEGIN {token} marker, found {len(matches)}", logs
        )
    before = [line for line in clean[: matches[0].start()].splitlines() if line]
    if before != [expected_cmd]:
        raise GuestRunnerError(
            f"unexpected output before GVISOR_BEGIN {token}: {before!r} (expected [{expected_cmd!r}])",
            logs,
        )
    return clean[matches[0].end() :], logs


@dataclass(frozen=True)
class Selection:
    """Resolved binaries, optional shard, and whether a local subset narrowed them."""

    binaries: tuple[str, ...]
    shard: Shard | None = None
    is_subset: bool = False

    @property
    def junit_shard(self) -> str | None:
        """Shard string to stamp into JUnit, or None for unsharded/subset runs."""
        if self.shard is None or self.is_subset:
            return None
        return str(self.shard)


# Conservative fallback weight (seconds) for any binary absent from
# `BINARY_DURATIONS_S` (the mean of binaries without listed timeouts is ~25 s).
DEFAULT_BINARY_DURATION_S = 30.0

# Measured per-binary KVM durations in seconds from heavy run 46314735754
# (gvisor-report-{1..4}.json), projecting each `timeout`-listed case in
# gvisor-xfail.txt once at GUEST_LISTED_TIMEOUT_S = 15 s (#550).
# See the module docstring for how to refresh this table.
BINARY_DURATIONS_S: Mapping[str, float] = MappingProxyType(
    {
        "epoll_test": 5.3,
        "eventfd_test": 5.5,
        "socket_abstract_non_blocking_test": 1.1,
        "socket_abstract_test": 155.0,
        "socket_blocking_local_test": 4.6,
        "socket_domain_non_blocking_test": 1.1,
        "socket_domain_test": 55.6,
        "socket_filesystem_non_blocking_test": 1.2,
        "socket_filesystem_test": 152.3,
        "socket_ip_tcp_generic_loopback_test": 684.2,
        "socket_ip_tcp_loopback_non_blocking_test": 1.2,
        "socket_ip_tcp_loopback_test": 41.7,
        "socket_ip_tcp_udp_generic_loopback_test": 1.3,
        "socket_ip_udp_loopback_non_blocking_test": 0.7,
        "socket_ip_udp_loopback_test": 49.1,
        "socket_non_stream_blocking_local_test": 14.0,
        "socket_non_stream_blocking_udp_test": 4.5,
        "socket_stream_blocking_local_test": 9.1,
        "socket_stream_blocking_tcp_test": 21.0,
        "socket_stream_local_test": 5.4,
        "socket_stream_nonblock_local_test": 0.4,
        "socket_stress_test": 2.7,
        "socket_unix_dgram_local_test": 132.6,
        "socket_unix_dgram_non_blocking_test": 0.4,
        "socket_unix_pair_test": 100.5,
        "socket_unix_seqpacket_local_test": 34.0,
        "socket_unix_stream_listener_close_test": 0.1,
        "socket_unix_stream_test": 29.8,
        "socket_unix_unbound_abstract_test": 4.1,
        "socket_unix_unbound_dgram_test": 4.7,
        "socket_unix_unbound_filesystem_test": 1.1,
        "socket_unix_unbound_seqpacket_test": 1.1,
        "socket_unix_unbound_stream_test": 15.7,
        "timerfd_test": 45.5,
    }
)


def shard_binaries(
    all_binaries: Iterable[str],
    shard: Shard | None,
    *,
    durations: Mapping[str, float] = BINARY_DURATIONS_S,
    default_duration: float = DEFAULT_BINARY_DURATION_S,
) -> list[str]:
    """Deterministically split unique binaries into `n` disjoint, complete shards.

    Assigns binaries by greedy longest-first (LPT) using `durations` (missing
    binaries get `default_duration`, ties broken by binary name), placing each
    binary into the least-loaded shard (ties broken by shard binary count then
    shard index, guaranteeing every shard is non-empty when `n <= len`). Each
    shard is returned sorted by name, independent of input order; `shard=None`
    returns all binaries sorted by name.
    """
    names = list(all_binaries)
    if not names or len(set(names)) != len(names):
        raise ValueError("binary list must be non-empty and unique")
    if shard is None:
        return sorted(names)
    if shard.total > len(names):
        raise ValueError(f"shard count {shard.total} exceeds binary count {len(names)}")
    ordered = sorted(names, key=lambda name: (-durations.get(name, default_duration), name))
    loads = [0.0] * shard.total
    buckets: list[list[str]] = [[] for _ in range(shard.total)]
    for name in ordered:
        target = min(range(shard.total), key=lambda idx: (loads[idx], len(buckets[idx]), idx))
        buckets[target].append(name)
        loads[target] += durations.get(name, default_duration)
    return sorted(buckets[shard.index - 1])


def select_binaries(all_binaries: list[str], env: Mapping[str, str] | None = None) -> list[str]:
    """Select all binaries, or a local-only subset from LUMEN_GVISOR_BINARIES.

    CI runs never permit a subset: setting LUMEN_GVISOR_BINARIES alongside CI
    raises ValueError so the heavy gate cannot silently shrink.
    """
    environ = os.environ if env is None else env
    raw = environ.get("LUMEN_GVISOR_BINARIES", "").strip()
    if not raw:
        return list(all_binaries)
    if environ.get("CI"):
        raise ValueError("LUMEN_GVISOR_BINARIES is for local runs only and forbidden in CI")
    known = set(all_binaries)
    selected: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        name = part.strip()
        if not name or name not in known:
            raise ValueError(f"LUMEN_GVISOR_BINARIES: unknown binary {name!r}")
        if name in seen:
            raise ValueError(f"LUMEN_GVISOR_BINARIES: duplicate binary {name!r}")
        seen.add(name)
        selected.append(name)
    return selected


def resolve_selection(all_binaries: list[str], env: Mapping[str, str] | None = None) -> Selection:
    """Apply optional `LUMEN_GVISOR_SHARD` (allowed in CI) and `LUMEN_GVISOR_BINARIES` (local only).

    `Selection.is_subset` is True only when `LUMEN_GVISOR_BINARIES` narrowed
    the run to fewer binaries than the active shard (or full suite when
    unsharded), and `Selection.junit_shard` returns `None` for any subset so a
    subset run can never be stamped as a complete shard.
    """
    environ = os.environ if env is None else env
    raw_shard = environ.get("LUMEN_GVISOR_SHARD", "").strip()
    shard: Shard | None = None
    if raw_shard:
        try:
            shard = Shard.parse(raw_shard)
        except ValueError as error:
            raise ValueError(f"LUMEN_GVISOR_SHARD: {error}") from error
    shard_bins = shard_binaries(all_binaries, shard)
    raw_subset = environ.get("LUMEN_GVISOR_BINARIES", "").strip()
    if raw_subset and shard is not None and not environ.get("CI"):
        full_set = set(all_binaries)
        shard_set = set(shard_bins)
        for part in raw_subset.split(","):
            name = part.strip()
            if name in full_set and name not in shard_set:
                raise ValueError(f"LUMEN_GVISOR_BINARIES: {name!r} is not in shard {shard}")
    selected = select_binaries(shard_bins, environ)
    return Selection(tuple(selected), shard=shard, is_subset=set(selected) != set(shard_bins))


class GuestSession:
    """Drive `/gvisor-runner.sh` inside a booted Lumen guest over serial."""

    def __init__(
        self,
        machine,
        *,
        runner_path: str = GUEST_RUNNER_PATH,
        host_grace_s: float = GUEST_HOST_GRACE_S,
        start_timeout_s: float = 60.0,
    ) -> None:
        self._machine = machine
        self._runner_path = runner_path
        self._host_grace_s = host_grace_s
        self._start_timeout_s = start_timeout_s
        self._nonce = secrets.token_hex(4)
        self._seq = 0
        self._cursor = 0
        self._state = _SessionState.NEW
        self._broken: str | None = None
        self.kernel_logs: list[str] = []

    @property
    def broken(self) -> str | None:
        return self._broken

    def _fail(self, reason: str) -> GuestRunnerError:
        self._state = _SessionState.BROKEN
        self._broken = reason
        return GuestRunnerError(reason)

    def start(self) -> Self:
        if self._state is not _SessionState.NEW:
            raise GuestRunnerError(f"cannot start guest session in state {self._state.value}")
        before = len(self._machine.output)
        self._machine.send_line(f"linux /bin/busybox ash {self._runner_path}")
        try:
            ready = self._machine.expect(r"(?:^|(?<=\n))GVISOR_READY\n", self._start_timeout_s)
        except AssertionError as error:
            raise self._fail(f"guest runner did not start: {error}") from error
        _, logs = split_logs(ready.string[before : ready.start()])
        self.kernel_logs.extend(logs)
        self._cursor = ready.end()
        self._state = _SessionState.READY
        return self

    def execute(
        self, cmd: str, binary: str, arg: str, log: Path, timeout_s: float
    ) -> tuple[str, int, bool]:
        if self._state is _SessionState.BROKEN:
            assert self._broken is not None
            raise GuestRunnerError(self._broken)
        if self._state is not _SessionState.READY:
            raise GuestRunnerError(f"guest runner session is {self._state.value}")
        if cmd not in ("LIST", "CASE"):
            raise ValueError(f"unknown guest runner command: {cmd!r}")
        if not _BINARY.fullmatch(binary):
            raise ValueError(f"invalid binary name: {binary!r}")
        if timeout_s <= 0 or not math.isfinite(timeout_s):
            raise ValueError("timeout_s must be finite and positive")
        if any(ch.isspace() for ch in arg):
            raise ValueError(f"invalid guest runner argument: {arg!r}")
        self._seq += 1
        token = f"{self._nonce}-{self._seq}"
        timeout_arg = str(max(1, math.ceil(timeout_s)))
        line = f"{cmd} {token} {binary} {timeout_arg}" + (f" {arg}" if arg else "")
        self._machine.send_line(line)
        end_rx = rf"(?:^|(?<=\n))GVISOR_END {re.escape(token)} (\d+) ([012])\n"
        try:
            end = self._machine.expect(end_rx, timeout_s + self._host_grace_s)
        except AssertionError as error:
            raise self._fail(
                f"guest runner hung or exited during {cmd} {binary} {arg}: {error}"
            ) from error
        raw_chunk = end.string[self._cursor : end.start()]
        self._cursor = end.end()
        try:
            text, logs = parse_guest_frame(raw_chunk, token, line)
        except GuestRunnerError as error:
            self.kernel_logs.extend(error.kernel_logs)
            raise self._fail(str(error)) from error
        self.kernel_logs.extend(logs)
        # Remove the runner's separator only after collecting complete log lines.
        text = text.removesuffix("\n")
        if end.group(2) == "2":
            raise self._fail(
                f"guest runner isolation error during {cmd} {binary} {arg}: {text.strip()}"
            )
        log.parent.mkdir(parents=True, exist_ok=True)
        evidence = gvisor.normal_exit_file(log)
        evidence.unlink(missing_ok=True)
        marker = f"\nGVISOR_NORMAL_EXIT {token}\n"
        if text.endswith(marker):
            text = text[: -len(marker)]
            if end.group(1) == "0" and end.group(2) == "0":
                evidence.touch()
        log.write_text(text)
        return text, int(end.group(1)), end.group(2) == "1"

    def close(self) -> None:
        if self._state is not _SessionState.READY:
            return
        self._machine.send_line("QUIT")
        try:
            bye = self._machine.expect(r"(?:^|(?<=\n))GVISOR_BYE\n", 30.0)
            _, logs = split_logs(bye.string[self._cursor : bye.start()])
            self.kernel_logs.extend(logs)
            prompt = self._machine.expect(PROMPT, 30.0)
        except AssertionError as error:
            raise self._fail(f"guest runner did not exit cleanly: {error}") from error
        tail, logs = split_logs(prompt.string[bye.end() : prompt.start()])
        self.kernel_logs.extend(logs)
        lines = [ln for ln in tail.splitlines() if ln]
        done = BUSYBOX_EXIT.fullmatch(lines[-1]) if lines else None
        if not done or int(done.group(1)) != 0:
            raise self._fail(f"guest runner exited unexpectedly: {tail!r}")
        self._state = _SessionState.CLOSED

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is None and self._state is _SessionState.READY:
            self.close()


def run_guest_binary(
    executor: GuestExecutor,
    binary: str,
    *,
    logs: Path,
    timeout_s: float = GUEST_CASE_TIMEOUT_S,
    listed_timeout_s: float = GUEST_LISTED_TIMEOUT_S,
    listing_timeout_s: float = LISTING_TIMEOUT_S,
    filters: dict[str, set[str]] | None = None,
    xfail: Mapping[str, Xfail] | None = None,
    baseline: Mapping[str, str] | None = None,
) -> Run:
    """Run one gVisor binary in the guest, strictly one case per process.

    Listing failures are never retried. Cases listed as `timeout` in `xfail`
    or the native `baseline` run once under `min(timeout_s, listed_timeout_s)`
    with no retry; every
    TIMEOUT not listed as `timeout`, and every `flaky` failure, is retried
    once under `timeout_s`.
    The retry decides, while first attempts stay in `Run.results` for the report
    and each attempt's elapsed time is kept in `Run.durations`. Per-case
    protocol errors are retained in `Run.errors` (and fail `compare`) without
    hiding the rest of the binary's cases. Transport, framing, or isolation
    errors (`GuestRunnerError`) abort immediately, are returned in `Run.errors`
    (recording `Outcome.ERROR` in `retries` if raised mid-retry), and leave the
    `GuestSession` marked broken so the caller stops sending commands.
    """
    _check_run_args(
        binary,
        timeout_s=timeout_s,
        listed_timeout_s=listed_timeout_s,
        listing_timeout_s=listing_timeout_s,
        filters=filters,
    )
    logs.mkdir(parents=True, exist_ok=True)
    results: dict[str, Outcome] = {}
    errors: list[str] = []
    retries: dict[str, Outcome] = {}
    durations: dict[str, list[float]] = {}
    expected: set[str] = set()
    try:
        expected = _read_listing(
            lambda positive: executor(
                "LIST", binary, positive, logs / f"{binary}.list.log", listing_timeout_s
            ),
            binary,
            filters,
        )
        for attempt, case in enumerate(sorted(expected), 1):
            entry = (xfail or {}).get(f"{binary}:{case}")
            native = (baseline or {}).get(f"{binary}:{case}")
            case_timeout_s = (
                min(timeout_s, listed_timeout_s) if _listed_timeout(entry, native) else timeout_s
            )
            case_started = time.monotonic()
            try:
                text, code, timed_out = executor(
                    "CASE", binary, case, logs / f"{binary}.{attempt}.log", case_timeout_s
                )
            finally:
                durations[case] = [round(time.monotonic() - case_started, 3)]
            run = parse(
                text,
                exit_code=code,
                listed={case},
                timed_out=timed_out,
                normal_exit=gvisor.normal_exit_file(logs / f"{binary}.{attempt}.log").exists(),
            )
            errors.extend(run.errors)
            for got_case, verdict in run.results.items():
                if got_case in results:
                    errors.append(f"resumed case repeated: {got_case}")
                results.setdefault(got_case, verdict)
            if run.errors or case not in run.results:
                continue
            verdict = run.results[case]
            if _needs_retry(verdict, entry, native):
                _retry(
                    lambda c, log_path: executor("CASE", binary, c, log_path, timeout_s),
                    case,
                    log=logs / f"{binary}.retry-{len(retries) + 1}.log",
                    errors=errors,
                    retries=retries,
                    error_on_exc=(GuestRunnerError,),
                    durations=durations,
                )
    except (GuestRunnerError, OSError, ValueError) as error:
        errors.append(str(error))
    return Run(results, tuple(errors), frozenset(expected), retries, durations)


def format_progress_line(
    binary: str,
    run: Run,
    elapsed_s: float,
    *,
    index: int | None = None,
    total: int | None = None,
    shard: Shard | None = None,
    slowest_limit: int = 3,
) -> str:
    """Format one single-line per-binary progress summary for live CI logs."""
    counts = {outcome: 0 for outcome in Outcome}
    for outcome in run.final_results.values():
        counts[outcome] += 1
    tag = ["gvisor"]
    if shard is not None:
        tag.append(f"shard {shard}")
    if index is not None and total is not None:
        tag.append(f"{index}/{total}")
    parts = [
        f"{counts[Outcome.PASS]} pass",
        f"{counts[Outcome.FAIL]} fail",
        f"{counts[Outcome.SKIP]} skip",
        f"{counts[Outcome.TIMEOUT]} timeout",
        f"{counts[Outcome.ERROR]} error",
    ]
    if run.not_run:
        parts.append(f"{len(run.not_run)} not_run")
    if run.errors:
        parts.append(f"{len(run.errors)} runner_err")
    timing = f"{elapsed_s:.1f}s"
    if run.durations and slowest_limit > 0:
        slowest = sorted(
            ((max(times), case) for case, times in run.durations.items()),
            key=lambda item: (-item[0], item[1]),
        )[:slowest_limit]
        timing += "; slowest: " + ", ".join(f"{case} {sec:.1f}s" for sec, case in slowest)
    return f"[{' '.join(tag)}] {binary}: {', '.join(parts)} ({timing})"


def write_progress(
    line: str,
    *,
    pytestconfig=None,
    stream: TextIO | None = None,
) -> None:
    """Write a progress line to real stderr, bypassing pytest's fd/sys capture.

    Under pytest (including pytest-xdist workers), disables capture briefly via
    `capturemanager.global_and_fixture_disabled()` so the line streams live to
    the CI log. Outside pytest (when `pytestconfig` is None or has no capture
    manager), falls back to `sys.__stderr__` (or `sys.stderr` if `None`).
    """
    if stream is not None:
        print(line, file=stream, flush=True)
        return
    capman = (
        pytestconfig.pluginmanager.getplugin("capturemanager") if pytestconfig is not None else None
    )
    if capman is not None:
        with capman.global_and_fixture_disabled():
            print(line, file=sys.stderr, flush=True)
        return
    target = sys.__stderr__ if sys.__stderr__ is not None else sys.stderr
    print(line, file=target, flush=True)


def format_problems(problems: Iterable[str], report: Mapping, *, limit: int = 40) -> str:
    """Summarize a guest gVisor run and its comparison problems."""
    summary = report["summary"]
    items = list(problems)
    lines = [
        (
            f"gvisor: {summary['pass']} pass, {summary['fail']} fail, "
            f"{summary['skip']} skip, {summary['timeout']} timeout, "
            f"{summary['error']} error, {summary['not_run']} not_run, "
            f"{summary['errors']} runner errors, {len(items)} comparison problem(s)"
        )
    ]
    if summary["unmeasured"]:
        lines.append("  unmeasured binaries: " + ", ".join(summary["unmeasured"]))
    lines += [f"  {item}" for item in items[:limit]]
    if len(items) > limit:
        lines.append(f"  ... and {len(items) - limit} more (see gvisor-problems.txt)")
    return "\n".join(lines)


__all__ = [
    "BINARY_DURATIONS_S",
    "DEFAULT_BINARY_DURATION_S",
    "DEFAULT_LOCAL_PORT_RANGE",
    "GUEST_CASE_TIMEOUT_S",
    "GUEST_HOST_GRACE_S",
    "GUEST_LISTED_TIMEOUT_S",
    "GUEST_OUTPUT_CAP_BYTES",
    "GUEST_RUNNER_PATH",
    "GUEST_RUNNER_SCRIPT",
    "GuestExecutor",
    "GuestRunnerError",
    "GuestSession",
    "Selection",
    "Shard",
    "format_problems",
    "format_progress_line",
    "gvisor",
    "parse_guest_frame",
    "resolve_selection",
    "run_guest_binary",
    "select_binaries",
    "shard_binaries",
    "write_progress",
]
