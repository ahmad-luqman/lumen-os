"""Standalone, stdlib-only gVisor build selection, BUILD parsing and host identity.

Safe to load by file path without importing the harness package.
"""

from __future__ import annotations

import ast
import os
import platform
from pathlib import Path
from typing import NamedTuple

SOCKET_BINARY_COUNT = 34
# #582 drops: sigiret_test has no target in the pinned BUILD.
# prctl_test: unsupported BUILD data=["//test/cmd/test_app"], used via RunfilePath.
# sigaltstack_test: unsupported BUILD data helper sigaltstack_check via RunfilePath.
# mprotect cases live in mmap.cc and are included through mmap_test.
MM_BINARIES = {
    "mmap_test": "mm",
    "mremap_test": "mm",
    "madvise_test": "mm",
    "memfd_test": "mm",
    "sigaction_test": "signal",
    "sigprocmask_test": "signal",
    "sigreturn_test": "signal",
    "sigtimedwait_test": "signal",
    "msync_test": "mm",
    "mlock_test": "mm",
    "munmap_test": "mm",
    "exceptions_test": "signal",
    "fault_test": "mm",
    "inotify_test": "fs",
    "rlimits_test": "process",
    "splice_test": "fs",
    "sendfile_test": "fs",
}

_BENCHMARK_SYMBOLS = frozenset({"gbenchmark", "gbenchmark_internal"})
_KNOWN_ATTRS = frozenset(
    {
        "name",
        "srcs",
        "hdrs",
        "deps",
        "testonly",
        "defines",
        "linkstatic",
        "malloc",
        "alwayslink",
        "tags",
        "data",
        "linkopts",
        "copts",
    }
)


def host_identity() -> dict:
    """Record the actual process identity, kernel, and Linux capability masks."""
    status = Path("/proc/self/status")
    capabilities = None
    if status.exists():
        capabilities = {}
        for line in status.read_text().splitlines():
            if line.startswith("Cap"):
                key, value = line.split(":", 1)
                capabilities[key] = value.strip()
    return {
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "capabilities": capabilities,
        "uname_r": platform.release(),
    }


class Rule(NamedTuple):
    kind: str
    sources: tuple[str, ...]
    deps: tuple[str, ...]
    allocator: bool
    unsupported: tuple[str, ...]


def build_rules(text: str, package: str) -> dict[str, Rule]:
    """Parse the pinned BUILD vocabulary for x86-64 Linux; reject unknowns.

    This is deliberately not a Starlark interpreter. Single-line lists and
    list concatenations have the same meaning as multiline declarations.
    """

    def strings(node, *, benchmark=False):
        if isinstance(node, ast.List):
            values = []
            for value in node.elts:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    values.append(value.value)
                elif benchmark and isinstance(value, ast.Name) and value.id in _BENCHMARK_SYMBOLS:
                    # tools/bazeldefs/cc.bzl maps both symbols to this label.
                    values.append("@com_google_benchmark//:benchmark")
                else:
                    raise ValueError(f"unsupported BUILD list element: {ast.unparse(value)}")
            return values
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return strings(node.left, benchmark=benchmark) + strings(
                node.right, benchmark=benchmark
            )
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.args:
            name = node.func.id
            if name in {"select_gtest", "coreutil", "default_net_util"} and not node.keywords:
                # gmock is linked explicitly; the other two return [] upstream.
                return []
            options = {kw.arg: strings(kw.value, benchmark=benchmark) for kw in node.keywords}
            if name == "select_arch" and options.keys() <= {"amd64", "arm64", "riscv64", "default"}:
                if "amd64" not in options and "default" not in options:
                    raise ValueError("unsupported BUILD selection: no amd64 or default branch")
                return options.get("amd64", options.get("default", []))
            if name == "select_system" and options.keys() <= {"linux", "darwin"}:
                return options.get("linux", ["__linux__"])
        raise ValueError(f"unsupported BUILD expression: {ast.unparse(node)}")

    rules = {}
    for statement in ast.parse(text).body:
        if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
            continue
        call = statement.value
        if not isinstance(call.func, ast.Name) or call.func.id not in {"cc_library", "cc_binary"}:
            continue
        attrs = {kw.arg: kw.value for kw in call.keywords}
        if call.args or len(attrs) != len(call.keywords) or attrs.keys() - _KNOWN_ATTRS:
            raise ValueError(
                f"unsupported BUILD attributes: {sorted(str(k) for k in attrs.keys() - _KNOWN_ATTRS)}"
            )
        name = ast.literal_eval(attrs["name"])
        key = f"//{package}:{name}"
        if key in rules:
            raise ValueError(f"duplicate BUILD rule: {key}")
        sources = strings(attrs["srcs"]) if "srcs" in attrs else []
        deps = strings(attrs["deps"], benchmark=True) if "deps" in attrs else []
        if key == "//test/util:test_util":
            # Only test_util_impl.cc is replaced by the benchmark-free adapter.
            # Any other selected rule needing Benchmark must still fail to link.
            deps = [d for d in deps if d != "@com_google_benchmark//:benchmark"]
        malloc = ast.literal_eval(attrs["malloc"]) if "malloc" in attrs else None
        if malloc not in (None, "//test/util:errno_safe_allocator"):
            raise ValueError(f"unsupported malloc: {malloc}")
        unsupported = tuple(k for k in ("data", "linkopts", "copts") if k in attrs)
        if "defines" in attrs and strings(attrs["defines"]) != ["__linux__"]:
            raise ValueError(f"unsupported defines: {key}")
        rules[key] = Rule(
            call.func.id[3:],
            tuple(f"{package}/{p}" for p in sources),
            tuple(f"//{package}{d}" if d.startswith(":") else d for d in deps),
            malloc is not None,
            unsupported,
        )
    return rules
