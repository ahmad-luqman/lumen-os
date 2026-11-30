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
  * No SSE/AVX/MMX/AVX-512 register anywhere in the disassembly, and no FP
    state save/restore instruction outside the two user-thread assembly stubs
    (`fxsave64`/`xsave64` in `lumen_fpu_save` and `fxrstor64`/`xrstor64` in
    `lumen_fpu_restore`). The kernel never saves vector state on interrupts,
    so one stray `movaps` would corrupt user state later.
  * No red-zone use: no memory access below %rsp (`-0x..(%rsp)`). Interrupts
    push onto the current stack and would clobber a red zone.
  * No 64-bit absolute kernel addresses materialized with `movabs` (a sign of
    the large code model).

Compiler checks (LLVM IR of the kernel crate and every Cargo dependency
compiled for `x86_64-unknown-none`, built in a separate target dir with
`--emit=llvm-ir,link` and the rustflags from `.cargo/config.toml`; prebuilt
sysroot rlibs — `core`, `alloc`, `compiler_builtins`,
`rustc_std_workspace_core`, `rustc_std_workspace_alloc` — are not built by
Cargo and receive the binary checks above):
  * Both the kernel crate's IR (smoltcp generics instantiated in the kernel)
    and smoltcp's own crate IR define smoltcp functions.
  * Every crate's module flag "Code Model" == 2 (kernel).
  * Every function definition across the kernel and every Cargo dependency
    carries an attribute group with `noredzone`, `"frame-pointer"="all"`,
    target features that disable SSE/SSE2, and inline stack probes
    (`"probe-stack"="inline-asm"`): a frame bigger than a page touches each
    page in turn, so it can't jump over a stack's guard page (hard rule 4).
  * Macro-, generic-, or data-only dependency crates with zero compiled
    function definitions still have their module "Code Model" flag checked.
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

from . import BUILD_DIR, REPO_ROOT

KERNEL_TARGET = "x86_64-unknown-none"
KERNEL_BASE = 0xFFFFFFFF80000000

DEFINE_LINE = re.compile(r"^define\b.*$", re.MULTILINE)
DEFINE_ATTR_GROUP = re.compile(r"\)\s[^\{]*?(#\d+)\b")

SIMD_REG = re.compile(r"%(?:[xyz]mm\d+|mm[0-7]|k[0-7])\b")
SIMD_MNEMONICS = {
    "fxsave", "fxsave64", "fxrstor", "fxrstor64", "xsave", "xsave64", "xsaveopt",
    "xsavec", "xsaves", "xrstor", "xrstor64", "xrstors", "ldmxcsr", "stmxcsr",
    "vldmxcsr", "vstmxcsr", "emms", "femms", "vzeroupper", "vzeroall",
}  # fmt: skip
# M6 user-thread FPU save/restore stubs (docs/ARCHITECTURE.md §6): only these
# exact mnemonics are exempt, and only inside these two raw assembly symbols.
# Vector/MMX/mask registers (SIMD_REG) remain banned everywhere, including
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
        if (mnemonic in SIMD_MNEMONICS and mnemonic not in allowed) or SIMD_REG.search(operands):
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
    """Require a function definition naming the smoltcp crate root in kernel-crate IR."""
    # Inspect function symbols only, not comments, declarations or metadata.
    # Anchor smoltcp at a crate root (v0 C or legacy _ZN), so a kernel module
    # with the same name cannot satisfy the check. v0 permits disambiguators
    # on the crate and on the following identifier.
    names = re.findall(r'^define\b[^@\n]*@(?:"([^"]+)"|([^\s(]+))\(', ir, re.MULTILINE)
    root = r"(?:^_ZN|C(?:s[0-9A-Za-z]*_)?)7smoltcp(?:\d|s[0-9A-Za-z]*_)"
    if any(re.search(root, quoted or bare) for quoted, bare in names):
        return []
    return [Finding("smoltcp", "no smoltcp function definition in the kernel-crate IR")]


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

    name: str
    path: Path
    is_kernel: bool = False


def check_ir(ir: str, *, crate: str | None = None, require_defines: bool = True) -> list[Finding]:
    """Check LLVM IR (`--emit=llvm-ir`) of one crate."""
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
        return findings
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
        if '"probe-stack"="inline-asm"' not in attrs:
            findings.append(
                Finding("stack-probe", f"{prefix}attribute group {group} lacks inline stack probes")
            )
    return findings


def check_crate_irs(crates: Sequence[CrateIr]) -> tuple[list[Finding], int, int]:
    """Check LLVM IR for the kernel crate and every Cargo dependency crate.

    Streams one `.ll` file at a time. Returns `(findings, crates_with_code, total_defs)`.
    """
    if not crates:
        return [Finding("ir", "no crate LLVM IR files to check")], 0, 0
    findings: list[Finding] = []
    kernel_found = False
    smoltcp_dep_checked = False
    dep_with_defs = 0
    crates_with_code = 0
    total_defs = 0
    for c in crates:
        ir = c.path.read_text()
        n_defs = len(DEFINE_LINE.findall(ir))
        if n_defs:
            crates_with_code += 1
            total_defs += n_defs
            if not c.is_kernel:
                dep_with_defs += 1
        findings += check_ir(ir, crate=c.name, require_defines=c.is_kernel)
        if c.is_kernel:
            kernel_found = True
            findings += check_smoltcp_ir(ir)
        elif c.name.split("@", 1)[0] == "smoltcp":
            smoltcp_dep_checked = True
            if not n_defs:
                findings.append(
                    Finding("smoltcp", f"{c.name}: no function definitions in smoltcp crate IR")
                )
            elif check_smoltcp_ir(ir):
                findings.append(
                    Finding("smoltcp", f"{c.name}: no smoltcp function definition in crate IR")
                )
    if not kernel_found:
        findings.append(Finding("ir", "kernel crate IR missing from audit"))
    if not dep_with_defs:
        findings.append(Finding("ir", "no dependency crate IR with function definitions checked"))
    if not smoltcp_dep_checked:
        findings.append(Finding("smoltcp", "smoltcp dependency crate IR missing from audit"))
    return findings, crates_with_code, total_defs


def kernel_target_rustflags(config_path: Path | None = None) -> list[str]:
    """Read `[target.x86_64-unknown-none].rustflags` from `.cargo/config.toml`."""
    path = config_path or (REPO_ROOT / ".cargo/config.toml")
    data = tomllib.loads(path.read_text())
    raw = data.get("target", {}).get(KERNEL_TARGET, {}).get("rustflags", [])
    if isinstance(raw, str):
        return raw.split()
    if isinstance(raw, list) and all(isinstance(x, str) for x in raw):
        return list(raw)
    raise SystemExit(f"audit: unexpected target.{KERNEL_TARGET}.rustflags in {path}")


def _crate_label(msg: dict[str, object]) -> str:
    target = msg["target"]
    assert isinstance(target, dict)
    name = str(target["name"])
    pkg_id = str(msg.get("package_id", ""))
    tail = pkg_id.rsplit("#", 1)[-1]
    if "@" in tail:
        return f"{name}@{tail.rsplit('@', 1)[-1]}"
    return name


def _match_bin_ir(exe: Path, deps_dir: Path, crate_ident: str) -> Path:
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
    return ll


def parse_cargo_ir_artifacts(stdout: str, target_dir: Path) -> list[CrateIr]:
    """Map Cargo's `--message-format=json` target artifacts to their emitted `.ll` files.

    Host artifacts (build scripts, proc macros, and their dependencies under
    `<target_dir>/release/`) are excluded; every artifact compiled for
    `x86_64-unknown-none` must have a matching `.ll` file. Prebuilt sysroot
    rlibs (`core`, `alloc`, `compiler_builtins`, `rustc_std_workspace_core`,
    `rustc_std_workspace_alloc`) are not built by Cargo and have no entries.
    """
    release_dir = (target_dir / KERNEL_TARGET / "release").resolve()
    deps_dir = release_dir / "deps"
    crates: list[CrateIr] = []
    seen_paths: set[Path] = set()
    for line in stdout.splitlines():
        if not line.strip():
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        filenames = [Path(f) for f in msg.get("filenames", [])]
        if not any(f.resolve().is_relative_to(release_dir) for f in filenames):
            continue
        label = _crate_label(msg)
        kinds = msg["target"]["kind"]
        rlibs = [f for f in filenames if f.suffix == ".rlib"]
        if rlibs:
            for rlib in rlibs:
                stem = rlib.stem.removeprefix("lib")
                ll = rlib.parent / f"{stem}.ll"
                if not ll.is_file():
                    raise SystemExit(f"audit: missing LLVM IR for {label}: {ll}")
                resolved = ll.resolve()
                if resolved not in seen_paths:
                    seen_paths.add(resolved)
                    crates.append(CrateIr(name=label, path=ll, is_kernel=False))
        elif "bin" in kinds and msg.get("executable"):
            crate_ident = str(msg["target"]["name"]).replace("-", "_")
            ll = _match_bin_ir(Path(msg["executable"]), deps_dir, crate_ident)
            resolved = ll.resolve()
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                crates.append(CrateIr(name=label, path=ll, is_kernel=True))
        else:
            raise SystemExit(
                f"audit: unexpected target artifact for {label} ({kinds}): {filenames}"
            )
    if not any(c.is_kernel for c in crates):
        raise SystemExit("audit: no kernel binary LLVM IR produced")
    if not any(not c.is_kernel for c in crates):
        raise SystemExit("audit: no dependency LLVM IR produced")
    return sorted(crates, key=lambda c: (not c.is_kernel, c.name, c.path.name))


def emit_kernel_ir() -> list[CrateIr]:
    """Emit LLVM IR for the kernel crate and every Cargo dependency for `x86_64-unknown-none`."""
    overrides = sorted(name for name in os.environ if name.startswith("SMOLTCP_"))
    if overrides:
        raise SystemExit(
            "audit: smoltcp configuration is pinned in Cargo.toml; unset " + ", ".join(overrides)
        )
    target_dir = BUILD_DIR / "audit-target"
    rustflags = [*kernel_target_rustflags(), "--emit=llvm-ir,link"]
    env = dict(os.environ)
    env.pop("RUSTFLAGS", None)
    env.pop(f"CARGO_TARGET_{KERNEL_TARGET.upper().replace('-', '_')}_RUSTFLAGS", None)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
    proc = subprocess.run(
        [
            "cargo",
            "build",
            "-q",
            "-p",
            "lumen-kernel",
            "--target",
            KERNEL_TARGET,
            "--release",
            "--message-format=json",
        ],
        check=True,
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        text=True,
    )
    return parse_cargo_ir_artifacts(proc.stdout, target_dir)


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
    crates = emit_kernel_ir()
    ir_findings, crates_with_code, total_defs = check_crate_irs(crates)
    ir_status = "ok" if not ir_findings else f"{len(ir_findings)} finding(s)"
    print(
        f"audit: LLVM IR: {len(crates)} crates "
        f"({crates_with_code} with code, {total_defs} functions), {ir_status}"
    )
    total += ir_findings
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
