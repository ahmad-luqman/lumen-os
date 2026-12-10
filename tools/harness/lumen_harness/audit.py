"""Kernel code-generation audit (hard rule 3: compiler flags are tested, not assumed).

v1 silently never applied its architecture flags. This audit checks the
artifacts themselves, with the pinned toolchain's LLVM tools so macOS and CI
behave the same:

Binary checks (the built kernel ELFs):
  * Each ELF defines at least one smoltcp symbol (not just an undefined reference).
  * ELF64 x86-64 executable, every allocated section in the top 2 GiB
    (0xffffffff80000000+), as the kernel code model requires.
  * The exception fixup tables (`.lumen_fixup`, `.lumen_fixup_nofault`)
    present, non-empty, and read-only data in the rodata segment.
  * Every allocated section inside [__kernel_start, __kernel_end): the
    kernel's page tables map exactly that range and the frame allocator
    reserves it, so a section the linker script doesn't place (an orphan,
    like `.got` once was) would be unmapped and unprotected. Writable
    sections must be in the data segment and executable ones in the text
    segment, which is how the page tables map them.
  * No SSE/AVX/MMX/AVX-512/AMX register or AMX instruction anywhere in the
    disassembly, and no FP state save/restore instruction outside the two
    user-thread assembly stubs (`fxsave64`/`xsave64` in `lumen_fpu_save` and
    `fxrstor64`/`xrstor64` in `lumen_fpu_restore`). The kernel never saves vector state on interrupts,
    so one stray `movaps` would corrupt user state later.
  * No red-zone use: no memory access below %rsp (`-0x..(%rsp)`). Interrupts
    push onto the current stack and would clobber a red zone.
  * No 64-bit absolute kernel addresses materialized with `movabs` (a sign of
    the large code model).

Compiler checks (LLVM IR of both the normal and `ktest` kernel builds and
every Cargo dependency compiled for `x86_64-unknown-none`):
  * Emitted into `build/audit-target` by appending `--emit=llvm-ir,link`
    through Cargo's `--config` array merging. Both `Makefile` (kernel builds,
    `audit`, and `test`) and `emit_kernel_ir` refuse rustflags environment
    overrides.
  * `--emit=llvm-ir` uses one codegen unit, so the audited CGU split differs
    from the shipped build while the function attributes are the same.
  * Prebuilt sysroot rlibs (`core`, `alloc`, `compiler_builtins`) are not
    built by Cargo and receive only the binary checks above: their stack
    probes and `noredzone` come from the target defaults, and precompiled
    `core` has no forced frame pointers.
  * Both kernel builds' IR (smoltcp generics instantiated in the kernel) and
    `smoltcp`'s own crate IR define smoltcp functions, and required core
    dependencies (`smoltcp`, `wasmi`, `rhai`, `ext4plus`, `sha2`) define functions.
  * Every crate's module flag "Code Model" == 2 (kernel).
  * Every function definition across both kernels and every Cargo dependency
    carries an attribute group with `noredzone`, `"frame-pointer"="all"`,
    target features that disable SSE/SSE2, enable no SIMD/SHA/AMX features
    and never re-enable a disabled feature, and inline stack probes
    (`"probe-stack"="inline-asm"`). A frame bigger than a page touches each
    page in turn, so it can't jump over a stack's guard page (hard rule 4).
  * `macro_rules!`-only, generic-only, or data-only dependency crates with
    zero IR function definitions receive only the module "Code Model" check
    plus an `llvm-nm --defined-only` cross-check proving their rlib defines
    no `T`/`t`/`W`/`w`/`i` code symbols (not function-attribute checks).
"""

from __future__ import annotations

import filecmp
import json
import os
import platform
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import BUILD_DIR, REPO_ROOT

KERNEL_TARGET = "x86_64-unknown-none"
KERNEL_BASE = 0xFFFFFFFF80000000
KERNEL_BUILDS: tuple[tuple[str, ...], ...] = ((), ("ktest",))
EMIT_RUSTFLAGS_CONFIG = f'target.{KERNEL_TARGET}.rustflags=["--emit=llvm-ir,link"]'
FORBIDDEN_RUSTFLAGS_ENV = (
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_TARGET_X86_64_UNKNOWN_NONE_RUSTFLAGS",
)
REQUIRED_CODE_CRATES = ("smoltcp", "wasmi", "rhai", "ext4plus", "sha2")

DEFINE_LINE = re.compile(r"^define\b.*$", re.MULTILINE)
DEFINE_ATTR_GROUP = re.compile(r"\)\s[^\{]*?(#\d+)\b")
NM_CODE_SYMBOL = re.compile(r"^[0-9a-fA-F]+\s+[TtWwi]\s+(.+)$", re.MULTILINE)

SIMD_REG = re.compile(r"%(?:[xyz]mm\d+|tmm\d+|mm[0-7]|k[0-7])\b")
# Function-level target_feature attributes may add +sse2 alongside the
# target's -sse2. Require the disables AND reject positive SIMD/SHA features.
# sse* includes sse4*; avx* and sha* include their newer extensions.
# Rejecting the sse-unaligned-mem tuning flag is harmless: it enables no
# instructions, but the kernel has no SSE to tune and rustc cannot enable
# this flag through target_feature. Keep this conservative match.
SIMD_TARGET_FEATURE = re.compile(
    r"\+(?:sse.*|ssse3|avx.*|sha.*|mmx|aes|pclmul|vaes|vpclmulqdq|f16c|fma|"
    r"gfni|xop|fma4|kl|widekl|sm3|sm4|amx.*|3dnow.*)"
)
SIMD_MNEMONICS = {
    "fxsave", "fxsave64", "fxrstor", "fxrstor64", "xsave", "xsave64", "xsaveopt",
    "xsavec", "xsaves", "xrstor", "xrstor64", "xrstors", "ldmxcsr", "stmxcsr",
    "vldmxcsr", "vstmxcsr", "emms", "femms", "vzeroupper", "vzeroall",
    "ldtilecfg", "sttilecfg",
}  # fmt: skip
# M6 user-thread FPU save/restore stubs (docs/ARCHITECTURE.md §6): only these
# exact mnemonics are exempt, and only inside these two raw assembly symbols.
# Vector/MMX/mask/tile registers (SIMD_REG) remain banned everywhere, including
# inside these two symbols.
ALLOWED_FPU_MNEMONICS: dict[str, frozenset[str]] = {
    "lumen_fpu_save": frozenset({"fxsave64", "xsave64"}),
    "lumen_fpu_restore": frozenset({"fxrstor64", "xrstor64"}),
}
RED_ZONE = re.compile(r"-0x[0-9a-f]+\(%rsp\)")
MOVABS_KERNEL = re.compile(r"movabsq?\s+\$0xffffffff8[0-9a-f]{7}\b")
INSN = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")


@dataclass
class Finding:
    check: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.check}] {self.detail}"


def llvm_tool(name: str) -> str:
    """Path to an LLVM tool from the pinned toolchain's llvm-tools component."""
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True, cwd=REPO_ROOT)
    host = subprocess.check_output(["rustc", "--print", "host-tuple"], text=True, cwd=REPO_ROOT)
    path = Path(sysroot.strip()) / "lib/rustlib" / host.strip() / "bin" / name
    if not path.exists():
        raise SystemExit(f"audit: {path} missing; is the llvm-tools component installed?")
    return str(path)


def scan_disassembly(text: str) -> list[Finding]:
    """Check AT&T-syntax `llvm-objdump -d` output for forbidden instructions."""
    findings: list[Finding] = []
    func = "?"
    for line in text.splitlines():
        if line.endswith(">:"):
            func = line.split("<", 1)[-1].rstrip(">:")
            continue
        m = INSN.match(line)
        if not m:
            continue
        addr, mnemonic, operands = m.groups()
        where = f"{func} @ {addr}: {mnemonic} {operands}".strip()
        allowed = ALLOWED_FPU_MNEMONICS.get(func, frozenset())
        # AMX tile loads/stores, zero/release, and dot products stay forbidden
        # even when no tile register appears (e.g. ldtilecfg, tilerelease).
        if (
            (mnemonic in SIMD_MNEMONICS and mnemonic not in allowed)
            or mnemonic.startswith(("tile", "tdp"))
            or SIMD_REG.search(operands)
        ):
            findings.append(Finding("simd", where))
        if RED_ZONE.search(operands) and not mnemonic.startswith("lea"):
            findings.append(Finding("red-zone", where))
        if MOVABS_KERNEL.search(f"{mnemonic} {operands}"):
            findings.append(Finding("code-model", where))
    return findings


@dataclass
class Section:
    name: str
    addr: int
    size: int | None  # None if the readobj output has no Size line
    flags: set[str]


def alloc_sections(readobj: str) -> tuple[list[Section], list[Finding]]:
    """The SHF_ALLOC sections in `llvm-readobj --sections` output. An
    allocated section whose name or address can't be parsed is a finding,
    not skipped: a format change must not make the checks pass vacuously."""
    sections: list[Section] = []
    findings: list[Finding] = []
    for block in readobj.split("Section {")[1:]:
        flags = set(re.findall(r"^\s*(SHF_\w+) \(", block, re.MULTILINE))
        if "SHF_ALLOC" not in flags:
            continue
        name = re.search(r"^\s*Name: (\S+)", block, re.MULTILINE)
        addr = re.search(r"^\s*Address: (0x[0-9A-Fa-f]+)$", block, re.MULTILINE)
        size = re.search(r"^\s*Size: (\d+)$", block, re.MULTILINE)
        if not (name and addr):
            findings.append(Finding("elf", f"unparseable allocated section: {block[:80]!r}"))
            continue
        sections.append(
            Section(
                name.group(1), int(addr.group(1), 16), int(size.group(1)) if size else None, flags
            )
        )
    return sections, findings


def check_sections(readobj: str) -> list[Finding]:
    """Check `llvm-readobj --file-headers --sections` output."""
    findings: list[Finding] = []
    if "Class: 64-bit" not in readobj:
        findings.append(Finding("elf", "not an ELF64 file"))
    if "Machine: EM_X86_64" not in readobj:
        findings.append(Finding("elf", "not an x86-64 file"))
    if "Type: Executable" not in readobj:
        findings.append(Finding("elf", "not a static executable (ET_EXEC)"))
    sections, problems = alloc_sections(readobj)
    findings += problems
    if not any(s.name == ".text" for s in sections):
        findings.append(
            Finding("elf", "no allocated .text section found (readobj format changed?)")
        )
    for s in sections:
        if s.addr < KERNEL_BASE:
            findings.append(Finding("code-model", f"section {s.name} at {s.addr:#x} below -2GiB"))
    return findings


# Sections the linker flags writable that the kernel maps read-only on
# purpose. `.got`: the kernel is statically linked, so its entries are fixed
# at link time and nothing (no dynamic loader) writes them; read-only keeps
# those function pointers from being overwritten.
READ_ONLY_WRITABLE = {".got"}


def nm_symbols(nm: str) -> dict[str, int]:
    """Read defined addresses from demangled `llvm-nm -C` output, only names without spaces."""
    return {
        name: int(addr, 16)
        for addr, _, name in re.findall(r"^([0-9a-f]+) (\w) (\S+)$", nm, re.MULTILINE)
    }


def check_smoltcp_symbols(nm: str) -> list[Finding]:
    """Require a defined smoltcp symbol in demangled `llvm-nm -C` output."""
    if any(
        kind != "U" and name.startswith(("smoltcp::", "<smoltcp::"))
        for kind, name in re.findall(r"^[0-9a-fA-F]+\s+([A-Za-z])\s+(.+)$", nm, re.MULTILINE)
    ):
        return []
    return [Finding("smoltcp", "no defined smoltcp:: symbol in the kernel ELF")]


def check_smoltcp_ir(ir: str) -> list[Finding]:
    """Require a function definition naming the smoltcp crate root in the given crate's IR."""
    # Inspect function symbols only, not comments, declarations or metadata.
    # Anchor smoltcp at a crate root (v0 C or legacy _ZN), so a kernel module
    # with the same name cannot satisfy the check. v0 permits disambiguators
    # on the crate and on the following identifier.
    names = re.findall(r'^define\b[^@\n]*@(?:"([^"]+)"|([^\s(]+))\(', ir, re.MULTILINE)
    root = r"(?:^_ZN|C(?:s[0-9A-Za-z]*_)?)7smoltcp(?:\d|s[0-9A-Za-z]*_)"
    if any(re.search(root, quoted or bare) for quoted, bare in names):
        return []
    return [Finding("smoltcp", "no smoltcp function definition in the crate IR")]


def check_image_bounds(readobj: str, nm: str) -> list[Finding]:
    """Check every allocated section (`llvm-readobj --sections`) lies inside
    [__kernel_start, __kernel_end), and in the segment the page tables give
    the rights it needs: writable sections in [__data_start, __kernel_end),
    executable ones in [__kernel_start, __rodata_start) (symbols from
    `llvm-nm`)."""
    symbols = nm_symbols(nm)
    names = ("__kernel_start", "__rodata_start", "__data_start", "__kernel_end")
    missing = [n for n in names if n not in symbols]
    if missing:
        return [Finding("image", f"{', '.join(missing)} missing from the symbol table")]
    start, rodata, data, end = (symbols[n] for n in names)
    if not start <= rodata <= data <= end:
        return [Finding("image", "segment symbols out of order (start <= rodata <= data <= end)")]
    # Parse problems are reported by check_sections (same input).
    sections, findings = alloc_sections(readobj)[0], []
    if not sections:
        findings.append(Finding("image", "no allocated sections parsed (readobj format changed?)"))
    for s in sections:
        if s.size is None:
            findings.append(Finding("image", f"section {s.name} has no size"))
            continue
        lo, hi = s.addr, s.addr + s.size
        if lo < start or hi > end:
            findings.append(
                Finding(
                    "image",
                    f"section {s.name} [{lo:#x}, {hi:#x}) is outside the kernel image "
                    f"[{start:#x}, {end:#x}): place it in linker.ld",
                )
            )
            continue
        writable = "SHF_WRITE" in s.flags and s.name not in READ_ONLY_WRITABLE
        if "SHF_EXECINSTR" in s.flags:
            segment, lo_ok, hi_ok = "text", start, rodata
        elif writable:
            segment, lo_ok, hi_ok = "data", data, end
        else:
            segment, lo_ok, hi_ok = "rodata", rodata, data
        if not (lo_ok <= lo and hi <= hi_ok):
            findings.append(
                Finding(
                    "image",
                    f"section {s.name} [{lo:#x}, {hi:#x}) belongs in the {segment} segment "
                    f"[{lo_ok:#x}, {hi_ok:#x}), which gives it the rights it needs",
                )
            )
    return findings


# The exception fixup tables (`kernel/linker.ld`): `.lumen_fixup` for the
# user copies, `.lumen_fixup_nofault` for the non-faulting accesses (B2). The
# `#PF` handler redirects `rip` through them, so each must exist, hold
# entries, and be mapped read-only: in the rodata segment, neither writable
# nor executable (docs/ARCHITECTURE.md section 6, steps 3 and 6).
FIXUP_SECTIONS = (".lumen_fixup", ".lumen_fixup_nofault")


def check_fixup_sections(readobj: str, nm: str) -> list[Finding]:
    """Check each of `FIXUP_SECTIONS` (`llvm-readobj --sections`) is present,
    non-empty, neither writable nor executable, and inside
    [__rodata_start, __data_start) (symbols from `llvm-nm`)."""
    symbols = nm_symbols(nm)
    if "__rodata_start" not in symbols or "__data_start" not in symbols:
        return [Finding("fixup", "__rodata_start or __data_start missing from the symbol table")]
    rodata, data = symbols["__rodata_start"], symbols["__data_start"]
    by_name = {s.name: s for s in alloc_sections(readobj)[0]}
    findings: list[Finding] = []
    for name in FIXUP_SECTIONS:
        s = by_name.get(name)
        if s is None:
            findings.append(Finding("fixup", f"no allocated {name} section"))
            continue
        if not s.size:
            findings.append(Finding("fixup", f"{name} is empty"))
            continue
        if s.flags & {"SHF_WRITE", "SHF_EXECINSTR"}:
            findings.append(
                Finding("fixup", f"{name} is writable or executable: {sorted(s.flags)}")
            )
        if not (rodata <= s.addr and s.addr + s.size <= data):
            findings.append(
                Finding(
                    "fixup",
                    f"{name} [{s.addr:#x}, {s.addr + s.size:#x}) is outside the rodata segment "
                    f"[{rodata:#x}, {data:#x})",
                )
            )
    return findings


@dataclass(frozen=True)
class CrateIr:
    """One crate's emitted LLVM IR file from the kernel target build."""

    crate: str
    name: str
    path: Path
    is_kernel: bool = False
    rlib: Path | None = None


@dataclass(frozen=True)
class IrAuditResult:
    """Summary of LLVM IR checks across the kernel and dependency crates."""

    findings: list[Finding]
    crates_with_code: int
    total_defs: int
    zero_define_crates: tuple[str, ...]


def rlib_code_symbols(nm_output: str) -> list[str]:
    """Return defined code (`T`/`t`/`W`/`w`/`i`) symbol names from `llvm-nm --defined-only`."""
    return NM_CODE_SYMBOL.findall(nm_output)


def check_ir(
    ir: str, *, crate: str | None = None, require_defines: bool = True
) -> tuple[list[Finding], int]:
    """Check LLVM IR (`--emit=llvm-ir`) of one crate, returning `(findings, define_count)`."""
    prefix = f"{crate}: " if crate else ""
    findings: list[Finding] = []
    if not re.search(r'!"Code Model", i32 2\}', ir):
        findings.append(
            Finding("code-model", f"{prefix}LLVM module flag 'Code Model' is not kernel (2)")
        )
    groups = dict(re.findall(r"^attributes (#\d+) = \{(.*)\}$", ir, re.MULTILINE))
    define_lines = DEFINE_LINE.findall(ir)
    if not define_lines:
        if require_defines:
            findings.append(Finding("ir", f"{prefix}no function definitions found in IR"))
        return findings, 0
    seen_groups: set[str] = set()
    for line in define_lines:
        m = DEFINE_ATTR_GROUP.search(line)
        if not m:
            findings.append(
                Finding("ir", f"{prefix}function definition lacks attribute group: {line[:80]}")
            )
            continue
        seen_groups.add(m.group(1))
    for group in sorted(seen_groups):
        attrs = groups.get(group, "")
        if "noredzone" not in attrs:
            findings.append(Finding("red-zone", f"{prefix}attribute group {group} lacks noredzone"))
        if '"frame-pointer"="all"' not in attrs:
            findings.append(
                Finding("frame-pointer", f"{prefix}attribute group {group} lacks frame pointers")
            )
        feats = re.search(r'"target-features"="([^"]*)"', attrs)
        feat_set = set(feats.group(1).split(",")) if feats else set()
        if not {"-sse", "-sse2"} <= feat_set:
            findings.append(
                Finding("simd", f"{prefix}attribute group {group} does not disable SSE/SSE2")
            )
        # Deliberately order-insensitive: +sse2,-sse2 is rejected too, even
        # though LLVM's last-wins rule would disable it. Safe over-rejection
        # prevents a function from overriding any of the target's disables.
        forbidden_features = sorted(
            f
            for f in feat_set
            if f.startswith("+") and (SIMD_TARGET_FEATURE.fullmatch(f) or "-" + f[1:] in feat_set)
        )
        if forbidden_features:
            findings.append(
                Finding(
                    "simd",
                    f"{prefix}attribute group {group} enables forbidden target features: "
                    + ", ".join(forbidden_features),
                )
            )
        if '"probe-stack"="inline-asm"' not in attrs:
            findings.append(
                Finding("stack-probe", f"{prefix}attribute group {group} lacks inline stack probes")
            )
    return findings, len(define_lines)


def check_crate_irs(
    crates: Sequence[CrateIr], *, nm: str, expected_kernels: int = 1
) -> IrAuditResult:
    """Check LLVM IR across kernel and Cargo dependency crates, reading one `.ll` at a time.

    Requirements enforced:
      * Exactly `expected_kernels` kernel crate IRs, each with definitions and a
        smoltcp crate-root definition.
      * Every crate passes `check_ir` (finding details prefixed with `c.path.stem`
        so duplicate builds and path packages stay distinguishable).
      * A dependency crate with zero IR definitions is allowed only if its rlib
        exists and `llvm-nm --defined-only` shows no `T`/`t`/`W`/`w`/`i` code
        symbols; such crates receive only the module code-model check and this
        cross-check.
      * At least one dependency crate defines functions, every crate in
        `REQUIRED_CODE_CRATES` defines functions, and `smoltcp`'s own crate IR
        defines a smoltcp-rooted function.
    """
    findings: list[Finding] = []
    kernel_count = 0
    crates_with_code = 0
    total_defs = 0
    dep_crates_with_defs: set[str] = set()
    zero_define_crates: list[str] = []
    for c in crates:
        stem = c.path.stem
        ir = c.path.read_text()
        crate_findings, n_defs = check_ir(ir, crate=stem, require_defines=c.is_kernel)
        findings += crate_findings
        if n_defs:
            crates_with_code += 1
            total_defs += n_defs
        if c.is_kernel:
            kernel_count += 1
            for f in check_smoltcp_ir(ir):
                findings.append(Finding(f.check, f"{stem}: {f.detail}"))
            continue
        if n_defs:
            dep_crates_with_defs.add(c.crate)
            if c.crate == "smoltcp" and check_smoltcp_ir(ir):
                findings.append(
                    Finding("smoltcp", f"{stem}: no smoltcp function definition in crate IR")
                )
        else:
            if c.rlib is None or not c.rlib.is_file():
                findings.append(
                    Finding(
                        "ir",
                        f"{stem}: zero definitions in IR and no rlib to verify symbols",
                    )
                )
            else:
                proc = subprocess.run(
                    [nm, "--defined-only", str(c.rlib)],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                if proc.returncode != 0:
                    err = proc.stderr.strip() or f"exit {proc.returncode}"
                    raise SystemExit(f"audit: {nm} failed on {c.rlib}: {err}")
                code_syms = rlib_code_symbols(proc.stdout)
                if code_syms:
                    findings.append(
                        Finding(
                            "ir",
                            f"{stem}: zero definitions in IR but rlib defines "
                            f"{len(code_syms)} code symbol(s) (e.g. {code_syms[0]})",
                        )
                    )
                else:
                    zero_define_crates.append(c.name)
    if kernel_count != expected_kernels:
        findings.append(
            Finding("ir", f"expected {expected_kernels} kernel crate IR(s), found {kernel_count}")
        )
    if not len(dep_crates_with_defs):
        findings.append(Finding("ir", "no dependency crate IR with function definitions checked"))
    for req in REQUIRED_CODE_CRATES:
        if req not in dep_crates_with_defs:
            check = "smoltcp" if req == "smoltcp" else "ir"
            findings.append(
                Finding(check, f"required dependency crate {req!r} has no audited definitions")
            )
    return IrAuditResult(
        findings=findings,
        crates_with_code=crates_with_code,
        total_defs=total_defs,
        zero_define_crates=tuple(sorted(zero_define_crates)),
    )


def check_cargo_config(config_path: Path | None = None) -> None:
    """Refuse unsupported rustflags scopes in `.cargo/config.toml`."""
    path = config_path or (REPO_ROOT / ".cargo/config.toml")
    data = tomllib.loads(path.read_text())
    build = data.get("build", {})
    if isinstance(build, dict) and "rustflags" in build:
        raise SystemExit(
            f"audit: unsupported [build] rustflags in {path}; "
            f"put kernel flags under [target.{KERNEL_TARGET}]"
        )
    targets = data.get("target", {})
    if not isinstance(targets, dict):
        raise SystemExit(f"audit: unexpected [target] table in {path}")
    for key, section in targets.items():
        if not isinstance(section, dict) or "rustflags" not in section:
            continue
        if key.startswith("cfg("):
            raise SystemExit(
                f"audit: unsupported [target.{key!r}] rustflags in {path}; "
                f"put kernel flags under [target.{KERNEL_TARGET}]"
            )
        if key == KERNEL_TARGET and not isinstance(section["rustflags"], list):
            raise SystemExit(
                f"audit: [target.{KERNEL_TARGET}].rustflags in {path} must be a list "
                "so Cargo can merge --config rustflags"
            )


def _crate_label(msg: dict[str, Any]) -> tuple[str, str]:
    target = msg.get("target")
    if not isinstance(target, dict) or not isinstance(target.get("name"), str):
        raise SystemExit(f"audit: malformed Cargo compiler-artifact message: {msg!r}")
    crate = target["name"]
    pkg_id = str(msg.get("package_id", ""))
    tail = pkg_id.rsplit("#", 1)[-1]
    name = f"{crate}@{tail.rsplit('@', 1)[-1]}" if "@" in tail else crate
    return crate, name


def _check_ll_fresh_and_single_cgu(ll: Path, ref_paths: Sequence[Path], label: str) -> None:
    """Reject multi-CGU `.rcgu.ll` siblings or a `.ll` older than its build inputs/metadata."""
    rcgus = sorted(ll.parent.glob(f"{ll.stem}.*.rcgu.ll"))
    if rcgus:
        sample = ", ".join(p.name for p in rcgus[:3])
        raise SystemExit(
            f"audit: unexpected multi-CGU LLVM IR for {label}: {sample} "
            "(delete build/audit-target and re-run)"
        )
    ll_mtime = ll.stat().st_mtime_ns
    for ref in ref_paths:
        if ll_mtime < ref.stat().st_mtime_ns:
            raise SystemExit(f"audit: stale LLVM IR for {label}: {ll} is older than {ref}")


def _match_bin_ir(exe: Path, deps_dir: Path, crate_ident: str, label: str) -> Path:
    """Resolve the exact `deps/<ident>-<hash>.ll` matching Cargo's linked binary."""
    exe_resolved = exe.resolve()
    if not exe_resolved.is_file():
        raise SystemExit(f"audit: kernel binary missing: {exe}")
    exe_size = exe_resolved.stat().st_size
    matches: list[Path] = []
    for cand in deps_dir.glob(f"{crate_ident}-*"):
        if cand.suffix or not cand.is_file():
            continue
        if os.path.samefile(exe_resolved, cand) or (
            cand.stat().st_size == exe_size and filecmp.cmp(exe_resolved, cand, shallow=False)
        ):
            matches.append(cand)
    if not matches:
        raise SystemExit(f"audit: no deps binary matching {exe}")
    cand = max(matches, key=lambda p: p.stat().st_mtime_ns)
    ll = cand.with_suffix(".ll")
    if not ll.is_file():
        raise SystemExit(f"audit: missing LLVM IR for {crate_ident}: {ll}")
    dep_info = cand.with_suffix(".d")
    refs = [dep_info] if dep_info.is_file() else [cand]
    _check_ll_fresh_and_single_cgu(ll, refs, label)
    return ll


def _dedupe_and_sort_crates(crates: Sequence[CrateIr]) -> list[CrateIr]:
    seen: set[Path] = set()
    unique: list[CrateIr] = []
    for item in crates:
        resolved = item.path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(item)
    return sorted(unique, key=lambda c: (not c.is_kernel, c.name, c.path.name))


def _parse_build_artifacts(stdout: str, target_dir: Path) -> list[CrateIr]:
    """Parse one Cargo `--message-format=json` build's target artifacts into `CrateIr`s."""
    release_dir = (target_dir / KERNEL_TARGET / "release").resolve()
    deps_dir = release_dir / "deps"
    crates: list[CrateIr] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        filenames = [Path(f) for f in msg.get("filenames", [])]
        if not any(f.resolve().is_relative_to(release_dir) for f in filenames):
            continue
        crate, label = _crate_label(msg)
        kinds = msg["target"].get("kind", [])
        rlibs = [f for f in filenames if f.suffix == ".rlib"]
        if rlibs:
            rmetas = [f for f in filenames if f.suffix == ".rmeta" and f.is_file()]
            for rlib in rlibs:
                stem = rlib.stem.removeprefix("lib")
                ll = rlib.parent / f"{stem}.ll"
                if not ll.is_file():
                    raise SystemExit(f"audit: missing LLVM IR for {label}: {ll}")
                # rustc writes .d and .rmeta before emitting .ll, and archives
                # .rlib after codegen; fall back to .rlib when neither exists.
                dep_info = rlib.parent / f"{stem}.d"
                refs = [p for p in (*rmetas, dep_info) if p.is_file()] or [rlib]
                _check_ll_fresh_and_single_cgu(ll, refs, label)
                crates.append(CrateIr(crate=crate, name=label, path=ll, is_kernel=False, rlib=rlib))
        elif "bin" in kinds and msg.get("executable"):
            crate_ident = crate.replace("-", "_")
            ll = _match_bin_ir(Path(msg["executable"]), deps_dir, crate_ident, label)
            crates.append(CrateIr(crate=crate, name=label, path=ll, is_kernel=True))
        else:
            raise SystemExit(
                f"audit: unexpected target artifact for {label} ({kinds}): {filenames}"
            )
    unique_kernels = {c.path.resolve() for c in crates if c.is_kernel}
    if len(unique_kernels) != 1:
        raise SystemExit(f"audit: expected 1 kernel binary LLVM IR, found {len(unique_kernels)}")
    if not any(not c.is_kernel for c in crates):
        raise SystemExit("audit: no dependency LLVM IR produced")
    return crates


def parse_cargo_ir_artifacts(stdout: str, target_dir: Path) -> list[CrateIr]:
    """Map Cargo's `--message-format=json` target artifacts to their emitted `.ll` files.

    Host artifacts (build scripts, proc macros, and their dependencies under
    `<target_dir>/release/`) are excluded; every artifact compiled for
    `x86_64-unknown-none` must have a fresh single-CGU `.ll` file. Prebuilt
    sysroot rlibs (`core`, `alloc`, `compiler_builtins`) are not built by Cargo
    and have no entries.
    """
    return _dedupe_and_sort_crates(_parse_build_artifacts(stdout, target_dir))


def emit_kernel_ir(feature_sets: Sequence[Sequence[str]] = KERNEL_BUILDS) -> list[CrateIr]:
    """Emit LLVM IR for the kernel build(s) and every Cargo dependency for `x86_64-unknown-none`.

    Appends `--emit=llvm-ir,link` via Cargo's `--config` array merging so the
    audited build inherits `.cargo/config.toml` directly (refusing rustflags
    environment overrides and unsupported config scopes). `--emit=llvm-ir`
    forces a single codegen unit, so the CGU split differs from the shipped
    build while the function attributes match. Prebuilt sysroot rlibs (`core`,
    `alloc`, `compiler_builtins`) are not compiled by Cargo and receive only
    the ELF binary checks.
    """
    smoltcp_overrides = sorted(name for name in os.environ if name.startswith("SMOLTCP_"))
    if smoltcp_overrides:
        raise SystemExit(
            "audit: smoltcp configuration is pinned in Cargo.toml; unset "
            + ", ".join(smoltcp_overrides)
        )
    rustflags_overrides = [name for name in FORBIDDEN_RUSTFLAGS_ENV if name in os.environ]
    if rustflags_overrides:
        raise SystemExit(
            "audit: kernel rustflags are pinned in .cargo/config.toml; unset "
            + ", ".join(rustflags_overrides)
        )
    check_cargo_config()
    target_dir = BUILD_DIR / "audit-target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    raw: list[CrateIr] = []
    for features in feature_sets:
        cmd = [
            "cargo",
            "build",
            "-q",
            "-p",
            "lumen-kernel",
            "--target",
            KERNEL_TARGET,
            "--release",
            "--message-format=json",
            "--config",
            EMIT_RUSTFLAGS_CONFIG,
        ]
        if features:
            cmd += ["--features", ",".join(features)]
        proc = subprocess.run(
            cmd,
            check=True,
            cwd=REPO_ROOT,
            env=env,
            stdout=subprocess.PIPE,
            text=True,
        )
        raw += _parse_build_artifacts(proc.stdout, target_dir)
    return _dedupe_and_sort_crates(raw)


def run_audit(kernels: list[Path]) -> int:
    objdump = llvm_tool("llvm-objdump")
    readobj = llvm_tool("llvm-readobj")
    nm = llvm_tool("llvm-nm")
    total: list[Finding] = []
    for k in kernels:
        hdr = subprocess.check_output([readobj, "--file-headers", "--sections", str(k)], text=True)
        dis = subprocess.check_output(
            [objdump, "-d", "--no-show-raw-insn", "--x86-asm-syntax=att", str(k)], text=True
        )
        syms = subprocess.check_output([nm, "-C", str(k)], text=True)
        found = (
            check_sections(hdr)
            + check_image_bounds(hdr, syms)
            + check_fixup_sections(hdr, syms)
            + scan_disassembly(dis)
            + check_smoltcp_symbols(syms)
        )
        n_insns = sum(1 for line in dis.splitlines() if INSN.match(line))
        status = "ok" if not found else f"{len(found)} finding(s)"
        print(f"audit: {k}: {n_insns} instructions scanned, {status}")
        total += found
    vdso = BUILD_DIR / "vdso" / "lumen-vdso.so"
    dis = subprocess.check_output(
        [objdump, "-d", "--no-show-raw-insn", "--x86-asm-syntax=att", str(vdso)], text=True
    )
    vdso_findings = check_vdso(vdso.read_bytes(), dis)
    print(f"audit: {vdso}: {len(vdso_findings)} finding(s)")
    total += vdso_findings
    crates = emit_kernel_ir()
    ir_result = check_crate_irs(crates, expected_kernels=len(KERNEL_BUILDS), nm=nm)
    ir_status = "ok" if not ir_result.findings else f"{len(ir_result.findings)} finding(s)"
    zero_note = (
        f"; zero-define: {', '.join(ir_result.zero_define_crates)}"
        if ir_result.zero_define_crates
        else ""
    )
    print(
        f"audit: LLVM IR: {len(crates)} crates "
        f"({ir_result.crates_with_code} with code, {ir_result.total_defs} functions{zero_note}), "
        f"{ir_status}"
    )
    total += ir_result.findings
    results = BUILD_DIR / "test-results"
    results.mkdir(parents=True, exist_ok=True)
    (results / "audit.json").write_text(json.dumps({"flags": not total}) + "\n")
    for f in total[:50]:
        print(f"  {f}", file=sys.stderr)
    if total:
        print(f"audit: FAILED ({len(total)} findings)", file=sys.stderr)
        return 1
    print(f"audit: passed ({platform.system()})")
    return 0


VDSO_EXPORTS = tuple(
    prefix + name
    for name in ("clock_gettime", "gettimeofday", "time", "getcpu", "clock_getres")
    for prefix in ("__vdso_", "")
)


def check_vdso(data: bytes, disassembly: str) -> list[Finding]:
    """Validate the shipped ELF and instruction stream, including libc discovery data."""
    import struct

    findings = scan_disassembly(disassembly)
    load_memsz = 0

    def require(ok, message):
        if not ok:
            raise ValueError(message)

    def unpack(fmt, offset):
        require(0 <= offset <= len(data) - struct.calcsize(fmt), "truncated ELF structure")
        return struct.unpack_from(fmt, data, offset)

    def string(offset):
        require(0 <= offset < len(data), "string outside ELF")
        end = data.find(b"\0", offset)
        require(end >= 0, "unterminated ELF string")
        return data[offset:end].decode("ascii")

    try:
        require(len(data) <= 8192, "image exceeds two pages")
        require(data[:7] == b"\x7fELF\x02\x01\x01", "not little-endian ELF64")
        typ, machine, version, _, phoff, shoff, _, ehsize, phsize, phnum, shsize, shnum, _ = unpack(
            "<HHIQQQIHHHHHH", 16
        )
        require(
            (typ, machine, version, ehsize, phsize, shsize) == (3, 62, 1, 64, 56, 64),
            "not x86-64 ET_DYN",
        )
        phdrs = [unpack("<IIQQQQQQ", phoff + i * phsize) for i in range(phnum)]
        loads = [p for p in phdrs if p[0] == 1]
        require(len(loads) == 1, "expected one PT_LOAD")
        load = loads[0]
        load_memsz = load[6]
        require(
            load[1] == 5 and load[2] == 0 and load[3] == 0, "PT_LOAD must map headers at zero, R+X"
        )
        require(load[5] <= load[6] <= 8192 and load[5] <= len(data), "invalid PT_LOAD bounds")
        dynamic = [p for p in phdrs if p[0] == 2]
        require(len(dynamic) == 1, "expected PT_DYNAMIC")
        dyn = dynamic[0]
        require(dyn[2] + dyn[5] <= load[5], "dynamic table outside load")
        tags = dict(unpack("<qQ", off) for off in range(dyn[2], dyn[2] + dyn[5], 16))
        require(
            all(t in tags for t in (4, 5, 6, 0x6FFFFEF5, 0x6FFFFFF0, 0x6FFFFFFC)),
            "missing hash/version/symbol dynamic tag",
        )
        require(not any(t in tags for t in (7, 17, 22, 36)), "dynamic relocation tag")
        require(not any(tags.get(t, 0) for t in (2, 8, 18, 35)), "dynamic relocations")
        sections = [unpack("<IIQQQQIIQQ", shoff + i * shsize) for i in range(shnum)]
        require(not any(s[1] in (4, 9, 19) and s[5] for s in sections), "relocation section")
        symbols = [s for s in sections if s[1] == 11]
        require(len(symbols) == 1 and symbols[0][9] == 24, "missing dynamic symbols")
        sym = symbols[0]
        require(unpack("<II", tags[4])[1] == sym[5] // 24, "hash symbol count mismatch")
        require(sym[4] == tags[6], "dynamic symbol address mismatch")
        versions = {}
        offset = tags[0x6FFFFFFC]
        seen = set()
        while offset not in seen:
            seen.add(offset)
            ver, flags, index, _, hash_value, aux, next_def = unpack("<HHHHIII", offset)
            require(ver == 1, "bad version definition")
            name, _ = unpack("<II", offset + aux)
            versions[index] = (string(tags[5] + name), hash_value, flags)
            if not next_def:
                break
            offset += next_def
        exports = {}
        for i in range(1, sym[5] // 24):
            name, info, _, section, value, _ = unpack("<IBBHQQ", sym[4] + i * 24)
            require(section != 0, "undefined dynamic symbol")
            name = string(tags[5] + name)
            versym = unpack("<H", tags[0x6FFFFFF0] + 2 * i)[0]
            if name in VDSO_EXPORTS:
                require(info >> 4 in (1, 2) and info & 15 == 2, "export not a global/weak function")
                require(
                    versions.get(versym) == ("LINUX_2.6", 0x03AE75F6, 0),
                    "export version is not LINUX_2.6",
                )
                require(0 < value < load[5], "export outside load")
                exports[name] = value
        require(set(exports) == set(VDSO_EXPORTS), "missing vDSO export")
        require(
            all(
                exports[n] == exports["__vdso_" + n] for n in VDSO_EXPORTS if not n.startswith("__")
            ),
            "alias address differs",
        )
    except (ValueError, UnicodeError, struct.error) as error:
        findings.append(Finding("vdso-elf", str(error)))

    previous = None
    instructions = 0
    for line in disassembly.splitlines():
        if line.endswith(">:"):
            previous = None
        match = INSN.match(line)
        if not match:
            continue
        instructions += 1
        _, mnemonic, operands = match.groups()
        if mnemonic in ("rdtsc", "rdtscp") and previous != "lfence":
            findings.append(Finding("vdso-fence", line.strip()))
        if mnemonic in ("lea", "leaq") and "%rip" in operands:
            target = re.search(r"#\s*(?:0x)?([0-9a-fA-F]+)", operands)
            if target is None or not (
                0 <= int(target[1], 16) < load_memsz or int(target[1], 16) == 0xFFFFFFFFFFFFF000
            ):
                findings.append(Finding("vdso-vvar", line.strip()))
        adjustment = re.search(r"\$(0x[0-9a-fA-F]+|\d+),\s*%rsp", operands)
        if (
            mnemonic in ("subq", "addq", "sub", "add")
            and adjustment
            and int(adjustment[1], 0) > 256
        ):
            findings.append(Finding("vdso-stack", line.strip()))
        previous = mnemonic
    if not instructions:
        findings.append(Finding("vdso-code", "no instructions"))
    return findings
