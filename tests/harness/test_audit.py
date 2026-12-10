"""The flag audit must actually catch the problems it claims to catch."""

import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
from lumen_harness import REPO_ROOT, audit
from lumen_harness.audit import (
    EMIT_RUSTFLAGS_CONFIG,
    FORBIDDEN_RUSTFLAGS_ENV,
    CrateIr,
    check_cargo_config,
    check_crate_irs,
    check_fixup_sections,
    check_image_bounds,
    check_ir,
    check_sections,
    check_smoltcp_ir,
    check_smoltcp_symbols,
    parse_cargo_ir_artifacts,
    rlib_code_symbols,
    scan_disassembly,
)

CLEAN = """
ffffffff80001000 <lumen_kernel::kmain>:
ffffffff80001000:      	pushq	%rbp
ffffffff80001001:      	movq	%rsp, %rbp
ffffffff80001004:      	subq	$0x20, %rsp
ffffffff80001008:      	movq	%rax, -0x8(%rbp)
ffffffff8000100c:      	leaq	-0x10(%rsp), %rdi
ffffffff80001010:      	movq	0x8(%rsp), %rax
"""


def test_clean_disassembly_passes():
    assert scan_disassembly(CLEAN) == []


def test_detects_sse_register():
    bad = CLEAN + "ffffffff80001014:      \tmovaps\t%xmm0, (%rdi)\n"
    assert [f.check for f in scan_disassembly(bad)] == ["simd"]


def test_detects_avx512_and_state_instructions():
    bad = (
        CLEAN
        + "ffffffff80001014:      \tkmovw\t%k1, %eax\n"
        + "ffffffff80001018:      \tfxsave64\t(%rdi)\n"
    )
    assert [f.check for f in scan_disassembly(bad)] == ["simd", "simd"]


def test_fpu_allowlist_rejects_simd_outside_named_stubs():
    # Exact allowlisted save/restore mnemonics inside the two named stubs pass.
    allowed_stubs = """
ffffffff80002000 <lumen_fpu_save>:
ffffffff80002000:      \ttestq\t%rsi, %rsi
ffffffff80002003:      \tje\t0xffffffff80002010
ffffffff80002005:      \txsave64\t(%rdi)
ffffffff80002009:      \tretq
ffffffff80002010:      \tfxsave64\t(%rdi)
ffffffff80002014:      \tretq

ffffffff80002020 <lumen_fpu_restore>:
ffffffff80002020:      \ttestq\t%rsi, %rsi
ffffffff80002023:      \tje\t0xffffffff80002030
ffffffff80002025:      \txrstor64\t(%rdi)
ffffffff80002029:      \tretq
ffffffff80002030:      \tfxrstor64\t(%rdi)
ffffffff80002034:      \tretq
"""
    assert scan_disassembly(allowed_stubs) == []

    # Swapped save/restore mnemonics inside the two named stubs are rejected.
    swapped_save = """
ffffffff80002000 <lumen_fpu_save>:
ffffffff80002000:      \tfxrstor64\t(%rdi)
ffffffff80002004:      \txrstor64\t(%rdi)
"""
    assert [f.check for f in scan_disassembly(swapped_save)] == ["simd", "simd"]

    swapped_restore = """
ffffffff80002020 <lumen_fpu_restore>:
ffffffff80002020:      \tfxsave64\t(%rdi)
ffffffff80002024:      \txsave64\t(%rdi)
"""
    assert [f.check for f in scan_disassembly(swapped_restore)] == ["simd", "simd"]

    # State instructions in any other symbol (including near-miss names) fail.
    for sym in ("lumen_kernel::sched::switch", "lumen_fpu_save_helper"):
        for insn in (
            "fxsave64\t(%rdi)",
            "xsave64\t(%rdi)",
            "fxrstor64\t(%rdi)",
            "xrstor64\t(%rdi)",
        ):
            bad = f"ffffffff80003000 <{sym}>:\nffffffff80003000:      \t{insn}\n"
            assert [f.check for f in scan_disassembly(bad)] == ["simd"], (sym, insn)

    # Vector/MMX/mask registers and non-allowlisted state instructions (including
    # 32-bit fxsave/xsave/fxrstor/xrstor and ldmxcsr/stmxcsr) are banned
    # everywhere, even inside the two named stubs.
    for stub in ("lumen_fpu_save", "lumen_fpu_restore"):
        for insn in (
            "movaps\t%xmm0, (%rdi)",
            "vmovdqu\t%ymm0, (%rdi)",
            "vmovdqu64\t%zmm0, (%rdi)",
            "movq\t%mm0, (%rdi)",
            "kmovw\t%k1, %eax",
            "fxsave\t(%rdi)",
            "xsave\t(%rdi)",
            "fxrstor\t(%rdi)",
            "xrstor\t(%rdi)",
            "ldmxcsr\t(%rdi)",
            "stmxcsr\t(%rdi)",
        ):
            bad = f"ffffffff80002000 <{stub}>:\nffffffff80002000:      \t{insn}\n"
            assert [f.check for f in scan_disassembly(bad)] == ["simd"], (stub, insn)


@pytest.mark.parametrize("register", ["tmm0", "tmm7", "tmm12"])
def test_detects_amx_registers(register):
    # Use a scalar mnemonic so this exercises the register check independently.
    for symbol in ("lumen_kernel::kmain", "lumen_fpu_save", "lumen_fpu_restore"):
        text = f"ffffffff80002000 <{symbol}>:\n"
        text += f"ffffffff80002000:      \tmovq\t%{register}, (%rdi)\n"
        assert [f.check for f in scan_disassembly(text)] == ["simd"]


@pytest.mark.parametrize(
    "mnemonic",
    [
        "ldtilecfg",
        "sttilecfg",
        "tileloadd",
        "tileloaddt1",
        "tilestored",
        "tilezero",
        "tilerelease",
        "tdpbf16ps",
        "tdpbssd",
        "tdpbsud",
        "tdpbusd",
        "tdpbuud",
    ],
)
def test_detects_amx_mnemonics(mnemonic):
    # Omit tile registers to exercise the mnemonic check independently.
    for symbol in ("lumen_kernel::kmain", "lumen_fpu_save", "lumen_fpu_restore"):
        text = f"ffffffff80002000 <{symbol}>:\n"
        text += f"ffffffff80002000:      \t{mnemonic}\t(%rdi)\n"
        assert [f.check for f in scan_disassembly(text)] == ["simd"]


def test_sha2_workspace_dependency_uses_force_soft():
    manifest = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text())
    assert manifest["workspace"]["dependencies"]["sha2"] == {
        "version": "=0.10.9",
        "default-features": False,
        "features": ["force-soft"],
    }


def test_detects_red_zone_access():
    bad = CLEAN + "ffffffff80001014:      \tmovq\t%rax, -0x18(%rsp)\n"
    findings = scan_disassembly(bad)
    assert [f.check for f in findings] == ["red-zone"]
    assert "lumen_kernel::kmain" in findings[0].detail


def test_detects_large_code_model_movabs():
    bad = CLEAN + "ffffffff80001014:      \tmovabsq\t$0xffffffff80012340, %rax\n"
    assert [f.check for f in scan_disassembly(bad)] == ["code-model"]


READOBJ_OK = """
  Class: 64-bit (0x2)
  Type: Executable (0x2)
  Machine: EM_X86_64 (0x3E)
  Section {
    Name: .text (1)
    Flags [ (0x6)
      SHF_ALLOC (0x2)
      SHF_EXECINSTR (0x4)
    ]
    Address: 0xFFFFFFFF80000000
  }
  Section {
    Name: .comment (5)
    Flags [ (0x30)
    ]
    Address: 0x0
  }
"""


def test_sections_in_top_2gib_pass():
    assert check_sections(READOBJ_OK) == []


def test_low_allocated_section_fails():
    bad = READOBJ_OK.replace("Address: 0xFFFFFFFF80000000", "Address: 0x200000")
    assert [f.check for f in check_sections(bad)] == ["code-model"]


def test_pie_is_rejected():
    bad = READOBJ_OK.replace("Type: Executable (0x2)", "Type: SharedObject (0x3)")
    assert [f.check for f in check_sections(bad)] == ["elf"]


IMAGE_READOBJ = """
  Section {
    Name: .text (1)
    Flags [ (0x6)
      SHF_ALLOC (0x2)
      SHF_EXECINSTR (0x4)
    ]
    Address: 0xFFFFFFFF80000000
    Size: 4096
  }
  Section {
    Name: .rodata (7)
    Flags [ (0x2)
      SHF_ALLOC (0x2)
    ]
    Address: 0xFFFFFFFF80001000
    Size: 4096
  }
  Section {
    Name: .bss (29)
    Flags [ (0x3)
      SHF_ALLOC (0x2)
      SHF_WRITE (0x1)
    ]
    Address: 0xFFFFFFFF80002000
    Size: 4096
  }
  Section {
    Name: .debug_info (53)
    Flags [ (0x0)
    ]
    Address: 0x0
    Size: 407006
  }
"""
IMAGE_NM = """\
ffffffff80000000 T __kernel_start
ffffffff80001000 T __rodata_start
ffffffff80002000 R __data_start
ffffffff80003000 B __kernel_end
ffffffff80000010 t lumen_kernel::kmain
"""


def section(name: str, addr: int, size: int, flags: str) -> str:
    lines = "".join(f"      {f} (0x0)\n" for f in ["SHF_ALLOC", *flags.split()])
    return f"""
  Section {{
    Name: {name} (99)
    Flags [ (0x0)
{lines}    ]
    Address: 0x{addr:X}
    Size: {size}
  }}
"""


def test_sections_inside_the_image_pass():
    assert check_image_bounds(IMAGE_READOBJ, IMAGE_NM) == []


def test_orphan_section_after_the_image_fails():
    # The real case: the linker put `.got` after __kernel_end, where the
    # kernel's page tables don't map it.
    found = check_image_bounds(
        IMAGE_READOBJ + section(".got", 0xFFFFFFFF80003000, 232, ""), IMAGE_NM
    )
    assert [f.check for f in found] == ["image"]
    assert ".got" in found[0].detail


def test_section_before_the_image_fails():
    found = check_image_bounds(
        IMAGE_READOBJ + section(".early", 0xFFFFFFFF7FFFF000, 16, ""), IMAGE_NM
    )
    assert [f.check for f in found] == ["image"]


def test_section_running_past_the_end_fails():
    long_bss = IMAGE_READOBJ.replace(
        "Address: 0xFFFFFFFF80002000\n    Size: 4096", "Address: 0xFFFFFFFF80002000\n    Size: 4097"
    )
    assert [f.check for f in check_image_bounds(long_bss, IMAGE_NM)] == ["image"]


def test_writable_section_outside_the_data_segment_fails():
    # Mapped read-only by the kernel: the first write would fault.
    found = check_image_bounds(
        IMAGE_READOBJ + section(".wdata", 0xFFFFFFFF80001800, 8, "SHF_WRITE"), IMAGE_NM
    )
    assert [f.check for f in found] == ["image"] and "data segment" in found[0].detail


def test_executable_section_outside_the_text_segment_fails():
    found = check_image_bounds(
        IMAGE_READOBJ + section(".xtra", 0xFFFFFFFF80001000, 8, "SHF_EXECINSTR"), IMAGE_NM
    )
    assert [f.check for f in found] == ["image"] and "text segment" in found[0].detail


def test_read_only_section_outside_the_rodata_segment_fails():
    # An orphan read-only section in the data segment would become writable
    # (in the text segment, executable).
    for addr in (0xFFFFFFFF80002800, 0xFFFFFFFF80000800):
        found = check_image_bounds(IMAGE_READOBJ + section(".orphan", addr, 8, ""), IMAGE_NM)
        assert [f.check for f in found] == ["image"] and "rodata segment" in found[0].detail


def test_segment_symbols_out_of_order_fail():
    swapped = IMAGE_NM.replace(
        "ffffffff80001000 T __rodata_start", "ffffffff80002800 T __rodata_start"
    )
    assert [f.check for f in check_image_bounds(IMAGE_READOBJ, swapped)] == ["image"]


def test_read_only_got_is_allowed():
    # The linker flags .got writable; the kernel maps it read-only on purpose.
    got = IMAGE_READOBJ + section(".got", 0xFFFFFFFF80001800, 232, "SHF_WRITE")
    assert check_image_bounds(got, IMAGE_NM) == []


def test_missing_image_symbols_fail():
    assert [f.check for f in check_image_bounds(IMAGE_READOBJ, "")] == ["image"]


def test_unparseable_readobj_fails():
    # A format change must not make the checks pass with nothing checked.
    assert [f.check for f in check_image_bounds("", IMAGE_NM)] == ["image"]
    assert "elf" in [
        f.check for f in check_sections("Class: 64-bit\nMachine: EM_X86_64\nType: Executable\n")
    ]
    garbled = IMAGE_READOBJ.replace("Address: 0xFFFFFFFF80001000", "Address: ???")
    assert "elf" in [f.check for f in check_sections(garbled)]


PLAIN_FIXUP = section(".lumen_fixup", 0xFFFFFFFF80001400, 64, "")
NOFAULT_FIXUP = section(".lumen_fixup_nofault", 0xFFFFFFFF80001440, 32, "")


def test_nofault_fixup_section_is_read_only_and_in_rodata():
    # Both fixup tables in the rodata segment, read-only: clean, and inside
    # the image as the bounds check sees it.
    image = IMAGE_READOBJ + PLAIN_FIXUP + NOFAULT_FIXUP
    assert check_fixup_sections(image, IMAGE_NM) == []
    assert check_image_bounds(image, IMAGE_NM) == []
    # The kernel as built before B2 (no nofault table): the #PF handler
    # would have nothing to look up.
    found = check_fixup_sections(IMAGE_READOBJ + PLAIN_FIXUP, IMAGE_NM)
    assert [f.check for f in found] == ["fixup"] and ".lumen_fixup_nofault" in found[0].detail
    nofault = ".lumen_fixup_nofault"
    bad = {
        # Writable (the linker's "aw"): a stray store could redirect a fault.
        "writable": section(nofault, 0xFFFFFFFF80001440, 32, "SHF_WRITE"),
        "executable": section(nofault, 0xFFFFFFFF80001440, 32, "SHF_EXECINSTR"),
        # In the data segment, or in the text one: mapped writable or executable.
        "in data": section(nofault, 0xFFFFFFFF80002800, 32, ""),
        "in text": section(nofault, 0xFFFFFFFF80000800, 32, ""),
        "straddling": section(nofault, 0xFFFFFFFF80001FF0, 32, ""),
        # Empty: no access registered (KEEP lost, or the routines gone).
        "empty": section(nofault, 0xFFFFFFFF80001440, 0, ""),
    }
    for why, nofault_section in bad.items():
        found = check_fixup_sections(IMAGE_READOBJ + PLAIN_FIXUP + nofault_section, IMAGE_NM)
        assert [f.check for f in found] == ["fixup"], why
        assert nofault in found[0].detail, why
    # The user copies' table is checked the same way.
    misplaced = section(".lumen_fixup", 0xFFFFFFFF80002800, 64, "")
    found = check_fixup_sections(IMAGE_READOBJ + misplaced + NOFAULT_FIXUP, IMAGE_NM)
    assert [f.check for f in found] == ["fixup"] and nofault not in found[0].detail


IR_OK = """
define void @_RNvCs123_12lumen_kernel1f() unnamed_addr #0 {
}
attributes #0 = { noredzone nounwind "frame-pointer"="all" "probe-stack"="inline-asm" "target-features"="-mmx,-sse,-sse2,+soft-float" }
!1 = !{i32 1, !"Code Model", i32 2}
"""

SMOLTCP_SYMBOL = "_RINvMs0_NtCs123_7smoltcp5iface4pollE"
SMOLTCP_IR_OK = IR_OK.replace("_RNvCs123_12lumen_kernel1f", SMOLTCP_SYMBOL)


def test_ir_ok():
    assert check_ir(IR_OK) == ([], 1)


def test_ir_missing_noredzone_and_sse_disable():
    bad = IR_OK.replace("noredzone ", "").replace("-sse,-sse2,", "")
    findings, n_defs = check_ir(bad)
    assert n_defs == 1
    assert sorted(f.check for f in findings) == ["red-zone", "simd"]


@pytest.mark.parametrize(
    "features",
    [
        "+sse",
        "+sse2",
        "+sse3",
        "+ssse3",
        "+sse4.1",
        "+sse4.2",
        "+avx",
        "+avx2",
        "+avx512f",
        "+sha",
        "+sha512",
        "+mmx",
        "+aes",
        "+pclmul",
        "+vaes",
        "+vpclmulqdq",
        "+f16c",
        "+fma",
        "+gfni",
        "+xop",
        "+fma4",
        "+kl",
        "+widekl",
        "+sm3",
        "+sm4",
        "+amx-tile",
        "+amx-int8",
        "+amx-bf16",
        "+3dnow",
        "+3dnowa",
        "+sse-unaligned-mem",
        "+sse2,+sha",
    ],
)
def test_ir_rejects_enabled_simd_even_with_target_disables(features):
    # A clean first function must not hide a target_feature-enabled second
    # function. Keep -sse/-sse2: the old subset-only check accepted this IR.
    extra = IR_OK.replace("1f()", "1g()").replace("#0", "#1")
    bad = IR_OK + extra.replace("+soft-float", f"+soft-float,{features}")
    findings, n_defs = check_ir(bad, crate="sha2-test")
    assert n_defs == 2
    assert [f.check for f in findings] == ["simd"]
    assert "sha2-test: attribute group #1" in findings[0].detail
    for feature in features.split(","):
        assert feature in findings[0].detail
    # Disabling these extensions is valid, as are unrelated scalar features.
    clean = extra.replace("+soft-float", f"+soft-float,+bmi2,+adx,{features.replace('+', '-')}")
    assert check_ir(IR_OK + clean) == ([], 2)


def test_ir_missing_stack_probes():
    # Without probes a big frame can jump over a stack's guard page.
    for bad in (
        IR_OK.replace('"probe-stack"="inline-asm" ', ""),
        IR_OK.replace("inline-asm", "__rust_probestack"),
    ):
        findings, n_defs = check_ir(bad)
        assert n_defs == 1
        assert [f.check for f in findings] == ["stack-probe"]


def test_ir_wrong_code_model():
    bad = IR_OK.replace('"Code Model", i32 2', '"Code Model", i32 1')
    findings, n_defs = check_ir(bad)
    assert n_defs == 1
    assert [f.check for f in findings] == ["code-model"]


def test_smoltcp_requires_a_defined_elf_symbol():
    for name in (
        "smoltcp::socket::tcp::Socket::process",
        "<smoltcp::phy::loopback::Loopback as smoltcp::phy::Device>::receive",
    ):
        assert check_smoltcp_symbols(f"ffffffff80001000 t {name}\n") == []
        assert check_smoltcp_symbols(f"ffffffff80001000 W {name}\n") == []
    for nm in (
        "",
        "                 U smoltcp::socket::tcp::Socket::process\n",
        "                 w smoltcp::socket::tcp::Socket::process\n",
        "0000000000000000 U smoltcp::socket::tcp::Socket::process\n",
        "ffffffff80001000 t lumen_kernel::ktest::smoltcp_links_and_echoes_over_loopback\n",
        "ffffffff80001000 t not_smoltcp::process\n",
        "ffffffff80001000 t lumen_kernel::net::smoltcp::device\n",
        "ffffffff80001000 t <lumen_kernel::X as smoltcp::phy::Device>::receive\n",
        "ffffffff80001000 t core::ptr::drop_in_place<smoltcp::socket::tcp::Socket>\n",
        "smoltcp::socket::tcp::Socket::process\n",  # Unparseable output cannot pass.
    ):
        assert [f.check for f in check_smoltcp_symbols(nm)] == ["smoltcp"], nm


def test_smoltcp_requires_an_ir_definition():
    symbol = SMOLTCP_SYMBOL
    # v0 (the pinned compiler), its optional crate/identifier disambiguators,
    # then legacy mangling and quoted LLVM symbols.
    for name in (
        symbol,
        "_RINvMs0_NtC7smoltcp5iface4pollE",
        "_RINvMs0_NtCs123_7smoltcps456_5iface4pollE",
        "_RINvMs0_NtC7smoltcps456_5iface4pollE",
        "_ZN7smoltcp5iface9Interface4poll17h0123456789abcdefE",
        f'"{symbol}"',
    ):
        assert check_smoltcp_ir(SMOLTCP_IR_OK.replace(symbol, name)) == []
    without = SMOLTCP_IR_OK.replace(symbol, "kernel_function")
    for ir in (
        without,
        without + f"; define void @{symbol}() #0 {{}}\n",
        without + f"declare void @{symbol}() #0\n",
        without + f'!2 = !{{!"{symbol}"}}\n',
        without.replace("@kernel_function()", f"@kernel_function(ptr %{symbol})"),
        without.replace("kernel_function", "smoltcp_links_and_echoes_over_loopback"),
        without.replace("kernel_function", "_ZN12lumen_kernel3net7smoltcp6deviceE"),
        without.replace("kernel_function", "_RNvNtNtCs123_12lumen_kernel3net7smoltcp6device"),
    ):
        assert [f.check for f in check_smoltcp_ir(ir)] == ["smoltcp"], ir


def _stub_elf_tools(monkeypatch, *, missing_elf: str | None = None) -> list[str]:
    visited: list[str] = []
    monkeypatch.setattr(audit, "llvm_tool", lambda name: name)

    def output(command, *, text, **_kwargs):
        assert text
        tool, *args = command
        if tool == "llvm-readobj":
            return (
                "Class: 64-bit\nMachine: EM_X86_64\nType: Executable\n"
                + IMAGE_READOBJ
                + PLAIN_FIXUP
                + NOFAULT_FIXUP
            )
        if tool == "llvm-objdump":
            return CLEAN
        assert tool == "llvm-nm"
        if args[0] == "--defined-only":
            return ""
        assert args[0] == "-C"
        visited.append(args[-1])
        return IMAGE_NM + (
            ""
            if missing_elf == args[-1]
            else "ffffffff80001000 t smoltcp::socket::tcp::Socket::process\n"
        )

    monkeypatch.setattr(audit.subprocess, "check_output", output)
    return visited


def _make_cargo_artifact(
    *,
    pkg_id: str,
    name: str,
    kinds: list[str],
    filenames: list[Path],
    executable: Path | None = None,
) -> str:
    return json.dumps(
        {
            "reason": "compiler-artifact",
            "package_id": pkg_id,
            "target": {"name": name, "kind": kinds},
            "filenames": [str(f) for f in filenames],
            "executable": str(executable) if executable else None,
        }
    )


def _make_required_deps(
    tmp_path: Path, *, skip: str | None = None, ir: dict[str, str] | None = None
) -> list[CrateIr]:
    specs = [
        ("smoltcp", "smoltcp@0.14.0", SMOLTCP_IR_OK),
        ("wasmi", "wasmi@2.0.1", IR_OK),
        ("rhai", "rhai@1.27.0", IR_OK),
        ("ext4plus", "ext4plus@0.1.0-rc.2", IR_OK),
        ("sha2", "sha2@0.10.9", IR_OK),
    ]
    out: list[CrateIr] = []
    for crate, name, ir_text in specs:
        if crate == skip:
            continue
        ll = tmp_path / f"{crate}-1111.ll"
        rlib = tmp_path / f"lib{crate}-1111.rlib"
        ll.write_text((ir or {}).get(crate, ir_text))
        rlib.write_bytes(b"rlib")
        out.append(CrateIr(crate=crate, name=name, path=ll, is_kernel=False, rlib=rlib))
    return out


def _make_kernels(
    tmp_path: Path, *, normal_ir: str = SMOLTCP_IR_OK, ktest_ir: str | None = SMOLTCP_IR_OK
) -> list[CrateIr]:
    normal_ll = tmp_path / "lumen_kernel-normal.ll"
    normal_ll.write_text(normal_ir)
    kernels = [
        CrateIr(crate="lumen-kernel", name="lumen-kernel@0.0.1", path=normal_ll, is_kernel=True)
    ]
    if ktest_ir is not None:
        ktest_ll = tmp_path / "lumen_kernel-ktest.ll"
        ktest_ll.write_text(ktest_ir)
        kernels.append(
            CrateIr(crate="lumen-kernel", name="lumen-kernel@0.0.1", path=ktest_ll, is_kernel=True)
        )
    return kernels


@pytest.mark.parametrize("missing", [None, "normal", "ktest", "ir", "ktest_ir", "smoltcp_dep"])
def test_audit_requires_smoltcp_in_each_elf_kernel_and_dep_ir(
    monkeypatch, tmp_path, missing, vdso_image
):
    (tmp_path / "vdso").mkdir()
    (tmp_path / "vdso/lumen-vdso.so").write_bytes(vdso_image[0])
    # Exercise run_audit with stubbed LLVM/Cargo outputs so dropping any
    # smoltcp check from run_audit fails even if the helper tests pass.
    monkeypatch.setattr(audit, "BUILD_DIR", tmp_path)
    visited = _stub_elf_tools(monkeypatch, missing_elf=missing)
    crates = _make_kernels(
        tmp_path,
        normal_ir=IR_OK if missing == "ir" else SMOLTCP_IR_OK,
        ktest_ir=IR_OK if missing == "ktest_ir" else SMOLTCP_IR_OK,
    ) + _make_required_deps(tmp_path, skip="smoltcp" if missing == "smoltcp_dep" else None)
    monkeypatch.setattr(audit, "emit_kernel_ir", lambda: crates)

    assert audit.run_audit([Path("normal"), Path("ktest")]) == (0 if missing is None else 1)
    assert visited == ["normal", "ktest"]
    assert json.loads((tmp_path / "test-results/audit.json").read_text()) == {
        "flags": missing is None
    }


@pytest.mark.parametrize("case", ["defined", "enabled-simd"])
def test_audit_requires_sha2_definitions_without_enabled_simd(
    monkeypatch, tmp_path, case, vdso_image
):
    (tmp_path / "vdso").mkdir()
    (tmp_path / "vdso/lumen-vdso.so").write_bytes(vdso_image[0])
    monkeypatch.setattr(audit, "BUILD_DIR", tmp_path)
    _stub_elf_tools(monkeypatch)
    ir = IR_OK if case == "defined" else IR_OK.replace("+soft-float", "+soft-float,+sse2,+sha")
    crates = _make_kernels(tmp_path) + _make_required_deps(tmp_path, ir={"sha2": ir})
    monkeypatch.setattr(audit, "emit_kernel_ir", lambda: crates)
    result = check_crate_irs(crates, expected_kernels=2, nm="llvm-nm")
    if case == "defined":
        assert result.findings == []
    else:
        assert [f.check for f in result.findings] == ["simd"]
        assert "sha2-1111: attribute group #0" in result.findings[0].detail
    assert audit.run_audit([Path("normal"), Path("ktest")]) == (0 if case == "defined" else 1)
    assert json.loads((tmp_path / "test-results/audit.json").read_text()) == {
        "flags": case == "defined"
    }


@pytest.mark.parametrize(
    "bad_ir",
    [
        IR_OK.replace('"probe-stack"="inline-asm" ', ""),
        IR_OK.replace("inline-asm", "__rust_probestack"),
    ],
    ids=["missing", "wrong-kind"],
)
def test_dependency_ir_missing_stack_probe_fails_audit(monkeypatch, tmp_path, bad_ir, vdso_image):
    (tmp_path / "vdso").mkdir()
    (tmp_path / "vdso/lumen-vdso.so").write_bytes(vdso_image[0])
    # Even when both kernels and smoltcp are clean, a dependency lacking inline
    # stack probes must fail both check_crate_irs and run_audit.
    monkeypatch.setattr(audit, "BUILD_DIR", tmp_path)
    _stub_elf_tools(monkeypatch)
    crates = _make_kernels(tmp_path) + _make_required_deps(tmp_path, skip="wasmi")
    dep_ll = tmp_path / "wasmi-bad1.ll"
    dep_rlib = tmp_path / "libwasmi-bad1.rlib"
    dep_ll.write_text(bad_ir)
    dep_rlib.write_bytes(b"rlib")
    crates.append(CrateIr(crate="wasmi", name="wasmi@2.0.1", path=dep_ll, rlib=dep_rlib))

    result = check_crate_irs(crates, expected_kernels=2, nm="llvm-nm")
    assert result.crates_with_code == 7
    assert result.total_defs == 7
    assert [f.check for f in result.findings] == ["stack-probe"]
    assert "wasmi-bad1" in result.findings[0].detail

    monkeypatch.setattr(audit, "emit_kernel_ir", lambda: crates)
    assert audit.run_audit([Path("normal"), Path("ktest")]) == 1
    assert json.loads((tmp_path / "test-results/audit.json").read_text()) == {"flags": False}


def test_dependency_ir_checks_all_flags_versions_and_data_only_crates(monkeypatch, tmp_path):
    base = _make_kernels(tmp_path, ktest_ir=None) + _make_required_deps(tmp_path)
    nm_by_rlib: dict[str, tuple[int, str, str]] = {}

    def fake_run(command, *, text, capture_output, check):
        assert text and capture_output and not check
        assert command[:2] == ["llvm-nm", "--defined-only"]
        rc, out, err = nm_by_rlib.get(command[2], (0, "", ""))
        return subprocess.CompletedProcess(command, rc, stdout=out, stderr=err)

    monkeypatch.setattr(audit.subprocess, "run", fake_run)

    # macro_rules!-/generic-/data-only dependency with 0 IR defines passes when
    # Code Model == 2 and its rlib defines no T/t/W/w/i code symbols.
    data_ll = tmp_path / "cfg_if-aaa1.ll"
    data_rlib = tmp_path / "libcfg_if-aaa1.rlib"
    data_ll.write_text('!1 = !{i32 1, !"Code Model", i32 2}\n')
    data_rlib.write_bytes(b"rlib")
    nm_by_rlib[str(data_rlib)] = (
        0,
        "0000000000000000 R _DATA_ONLY\n0000000000000010 D _MUT\n0000000000000020 B _BSS\n",
        "lib.rmeta: no symbols\n",
    )
    data_crate = CrateIr(crate="cfg_if", name="cfg_if@1.0.5", path=data_ll, rlib=data_rlib)

    result = check_crate_irs([*base, data_crate], nm="llvm-nm")
    assert result.findings == []
    assert result.crates_with_code == 6
    assert result.zero_define_crates == ("cfg_if@1.0.5",)

    # Same 0-define dependency must fail if its rlib defines T/t/W/w/i code symbols.
    for kind in ("T", "t", "W", "w", "i"):
        sym = f"_hidden_{kind}"
        nm_out = f"0000000000000000 {kind} {sym}\n"
        assert rlib_code_symbols(nm_out) == [sym], kind
        nm_by_rlib[str(data_rlib)] = (0, nm_out, "")
        result = check_crate_irs([*base, data_crate], nm="llvm-nm")
        assert [f.check for f in result.findings] == ["ir"], kind
        assert "cfg_if-aaa1" in result.findings[0].detail and sym in result.findings[0].detail

    # Non-zero llvm-nm exit surfaces stderr via SystemExit instead of swallowing it.
    nm_by_rlib[str(data_rlib)] = (1, "", "llvm-nm: truncated archive")
    with pytest.raises(SystemExit, match="truncated archive"):
        check_crate_irs([*base, data_crate], nm="llvm-nm")
    nm_by_rlib[str(data_rlib)] = (0, "", "")

    # A 0-define dependency without an rlib to cross-check must fail.
    no_rlib_crate = CrateIr(crate="cfg_if", name="cfg_if@1.0.5", path=data_ll, rlib=None)
    result = check_crate_irs([*base, no_rlib_crate], nm="llvm-nm")
    assert [f.check for f in result.findings] == ["ir"]
    assert "cfg_if-aaa1" in result.findings[0].detail

    # Same 0-define dependency with wrong Code Model must fail.
    data_ll.write_text('!1 = !{i32 1, !"Code Model", i32 1}\n')
    result = check_crate_irs([*base, data_crate], nm="llvm-nm")
    assert [f.check for f in result.findings] == ["code-model"]
    assert "cfg_if-aaa1" in result.findings[0].detail

    # Each flag regression in a dependency fails with c.path.stem named.
    bad_cases = {
        "red-zone": IR_OK.replace("noredzone ", ""),
        "frame-pointer": IR_OK.replace('"frame-pointer"="all" ', ""),
        "simd": IR_OK.replace("-sse,-sse2,", ""),
        "code-model": IR_OK.replace('"Code Model", i32 2', '"Code Model", i32 1'),
        "ir": IR_OK + "define void @unattributed() {\n}\n",
    }
    dep_ll = tmp_path / "extra_dep-beef.ll"
    dep_rlib = tmp_path / "libextra_dep-beef.rlib"
    dep_rlib.write_bytes(b"rlib")
    for expected_check, bad_ir in bad_cases.items():
        dep_ll.write_text(bad_ir)
        result = check_crate_irs(
            [*base, CrateIr(crate="extra_dep", name="extra_dep@0.1.0", path=dep_ll, rlib=dep_rlib)],
            nm="llvm-nm",
        )
        assert [f.check for f in result.findings] == [expected_check], expected_check
        assert "extra_dep-beef" in result.findings[0].detail, expected_check

    # Two versions of the same crate are both checked (neither overwrites the other),
    # and findings name the failing path stem.
    hb_good = tmp_path / "hashbrown-15.ll"
    hb_bad = tmp_path / "hashbrown-16.ll"
    hb_good.write_text(IR_OK)
    hb_bad.write_text(IR_OK.replace('"probe-stack"="inline-asm" ', ""))
    result = check_crate_irs(
        [
            *base,
            CrateIr(crate="hashbrown", name="hashbrown@0.15.5", path=hb_good),
            CrateIr(crate="hashbrown", name="hashbrown@0.16.1", path=hb_bad),
        ],
        nm="llvm-nm",
    )
    assert [f.check for f in result.findings] == ["stack-probe"]
    assert "hashbrown-16" in result.findings[0].detail

    # Dropping any required code crate fails.
    for req in ("wasmi", "rhai", "ext4plus", "sha2"):
        subset = _make_kernels(tmp_path, ktest_ir=None) + _make_required_deps(tmp_path, skip=req)
        result = check_crate_irs(subset, nm="llvm-nm")
        assert [f.check for f in result.findings] == ["ir"]
        assert req in result.findings[0].detail


@pytest.mark.parametrize(
    "case,expected_checks,expected_substrings",
    [
        (
            "empty",
            ["ir", "ir", "smoltcp", "ir", "ir", "ir", "ir"],
            [
                "expected 1 kernel crate IR(s), found 0",
                "no dependency crate IR",
                "'smoltcp'",
                "'wasmi'",
            ],
        ),
        (
            "deps_only",
            ["ir"],
            ["expected 1 kernel crate IR(s), found 0"],
        ),
        (
            "two_kernels",
            ["ir"],
            ["expected 1 kernel crate IR(s), found 2"],
        ),
        (
            "kernel_zero_def_deps",
            ["ir", "smoltcp", "ir", "ir", "ir", "ir"],
            ["no dependency crate IR", "'smoltcp'", "'wasmi'", "'rhai'", "'ext4plus'", "'sha2'"],
        ),
        (
            "smoltcp_zero_defines",
            ["smoltcp"],
            ["'smoltcp'"],
        ),
        (
            "smoltcp_no_smoltcp_symbol",
            ["smoltcp"],
            ["smoltcp-1111", "no smoltcp function definition"],
        ),
    ],
    ids=[
        "empty",
        "deps-only",
        "two-kernels",
        "kernel-zero-def-deps",
        "smoltcp-zero-defines",
        "smoltcp-no-smoltcp-symbol",
    ],
)
def test_check_crate_irs_rejects_structural_gaps(
    monkeypatch, tmp_path, case, expected_checks, expected_substrings
):
    monkeypatch.setattr(
        audit.subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )
    zero_ir = '!1 = !{i32 1, !"Code Model", i32 2}\n'

    if case == "empty":
        crates: list[CrateIr] = []
    elif case == "deps_only":
        crates = _make_required_deps(tmp_path)
    elif case == "two_kernels":
        crates = _make_kernels(tmp_path) + _make_required_deps(tmp_path)
    elif case == "kernel_zero_def_deps":
        z_ll = tmp_path / "cfg_if-0000.ll"
        z_rlib = tmp_path / "libcfg_if-0000.rlib"
        z_ll.write_text(zero_ir)
        z_rlib.write_bytes(b"rlib")
        crates = _make_kernels(tmp_path, ktest_ir=None) + [
            CrateIr(crate="cfg_if", name="cfg_if@1.0.5", path=z_ll, rlib=z_rlib)
        ]
    elif case == "smoltcp_zero_defines":
        crates = _make_kernels(tmp_path, ktest_ir=None) + _make_required_deps(
            tmp_path, skip="smoltcp"
        )
        s_ll = tmp_path / "smoltcp-zero.ll"
        s_rlib = tmp_path / "libsmoltcp-zero.rlib"
        s_ll.write_text(zero_ir)
        s_rlib.write_bytes(b"rlib")
        crates.append(CrateIr(crate="smoltcp", name="smoltcp@0.14.0", path=s_ll, rlib=s_rlib))
    else:
        assert case == "smoltcp_no_smoltcp_symbol"
        crates = _make_kernels(tmp_path, ktest_ir=None) + _make_required_deps(tmp_path)
        for c in crates:
            if c.crate == "smoltcp":
                c.path.write_text(IR_OK)

    result = check_crate_irs(crates, expected_kernels=1, nm="llvm-nm")
    assert [f.check for f in result.findings] == expected_checks
    joined = "\n".join(f.detail for f in result.findings)
    for sub in expected_substrings:
        assert sub in joined


def test_parse_cargo_ir_artifacts_filters_host_dedups_and_rejects_bad_ll(tmp_path):
    target_dir = tmp_path / "audit-target"
    release_dir = target_dir / "x86_64-unknown-none/release"
    deps_dir = release_dir / "deps"
    host_deps = target_dir / "release/deps"
    deps_dir.mkdir(parents=True)
    host_deps.mkdir(parents=True)

    # Host proc-macro artifact (must be ignored even without a .ll file).
    host_macro = host_deps / "libserde_derive-1111.dylib"
    host_macro.write_bytes(b"host")

    # Target dependency .rlib + .rmeta + .ll.
    smoltcp_rlib = deps_dir / "libsmoltcp-2222.rlib"
    smoltcp_rmeta = deps_dir / "libsmoltcp-2222.rmeta"
    smoltcp_ll = deps_dir / "smoltcp-2222.ll"
    smoltcp_rmeta.write_bytes(b"rmeta")
    smoltcp_ll.write_text(SMOLTCP_IR_OK)
    smoltcp_rlib.write_bytes(b"rlib")
    os.utime(smoltcp_rmeta, (1000, 1000))
    os.utime(smoltcp_ll, (1001, 1001))
    os.utime(smoltcp_rlib, (1002, 1002))  # rustc archives .rlib after emitting .ll

    # Target kernel binary + stale older-content binary that has a NEWER mtime.
    cur_bin = deps_dir / "lumen_kernel-new"
    cur_ll = deps_dir / "lumen_kernel-new.ll"
    exe = release_dir / "lumen-kernel"
    cur_bin.write_bytes(b"NEW_KERNEL_ELF_BYTES")
    exe.write_bytes(b"NEW_KERNEL_ELF_BYTES")
    cur_ll.write_text(SMOLTCP_IR_OK)
    os.utime(cur_bin, (1000, 1000))
    os.utime(cur_ll, (1001, 1001))

    stale_bin = deps_dir / "lumen_kernel-old"
    stale_ll = deps_dir / "lumen_kernel-old.ll"
    stale_bin.write_bytes(b"OLD_KERNEL_ELF")
    stale_ll.write_text(IR_OK)
    os.utime(stale_bin, (2000, 2000))
    os.utime(stale_ll, (2000, 2000))

    smoltcp_msg = _make_cargo_artifact(
        pkg_id="registry#smoltcp@0.14.0",
        name="smoltcp",
        kinds=["lib"],
        filenames=[smoltcp_rlib, smoltcp_rmeta],
    )
    kernel_msg = _make_cargo_artifact(
        pkg_id="path#lumen-kernel@0.0.1",
        name="lumen-kernel",
        kinds=["bin"],
        filenames=[exe],
        executable=exe,
    )
    stdout = "\n".join(
        [
            _make_cargo_artifact(
                pkg_id="registry#serde_derive@1.0.229",
                name="serde_derive",
                kinds=["proc-macro"],
                filenames=[host_macro],
            ),
            smoltcp_msg,
            smoltcp_msg,  # Repeated artifact message must deduplicate to one entry.
            kernel_msg,
        ]
    )

    parsed = parse_cargo_ir_artifacts(stdout, target_dir)
    assert parsed == [
        CrateIr("lumen-kernel", "lumen-kernel@0.0.1", cur_ll, is_kernel=True),
        CrateIr("smoltcp", "smoltcp@0.14.0", smoltcp_ll, is_kernel=False, rlib=smoltcp_rlib),
    ]

    # Multi-CGU `.rcgu.ll` siblings must fail with a recovery hint.
    rcgu = deps_dir / "smoltcp-2222.0.rcgu.ll"
    rcgu.write_text(SMOLTCP_IR_OK)
    with pytest.raises(
        SystemExit, match=r"unexpected multi-CGU LLVM IR.*delete build/audit-target"
    ):
        parse_cargo_ir_artifacts(stdout, target_dir)
    rcgu.unlink()

    # Stale rlib `.ll` (older than `.rmeta`) must fail.
    os.utime(smoltcp_ll, (900, 900))
    with pytest.raises(SystemExit, match="stale LLVM IR for smoltcp@0.14.0"):
        parse_cargo_ir_artifacts(stdout, target_dir)
    os.utime(smoltcp_ll, (1001, 1001))

    # Removing the current binary's .ll must fail rather than fall back to newer stale_ll.
    cur_ll.unlink()
    with pytest.raises(SystemExit, match="missing LLVM IR for lumen_kernel"):
        parse_cargo_ir_artifacts(stdout, target_dir)
    cur_ll.write_text(SMOLTCP_IR_OK)
    os.utime(cur_ll, (1001, 1001))

    # Removing a dependency's .ll must fail loudly.
    smoltcp_ll.unlink()
    with pytest.raises(SystemExit, match="missing LLVM IR for smoltcp@0.14.0"):
        parse_cargo_ir_artifacts(stdout, target_dir)
    smoltcp_ll.write_text(SMOLTCP_IR_OK)
    os.utime(smoltcp_ll, (1001, 1001))

    # Two distinct kernel binaries in one build must fail (require exactly 1).
    exe2 = release_dir / "lumen-kernel-extra"
    cur_bin2 = deps_dir / "lumen_kernel_extra-new"
    cur_ll2 = deps_dir / "lumen_kernel_extra-new.ll"
    exe2.write_bytes(b"EXTRA_KERNEL_ELF")
    cur_bin2.write_bytes(b"EXTRA_KERNEL_ELF")
    cur_ll2.write_text(SMOLTCP_IR_OK)
    os.utime(cur_bin2, (1000, 1000))
    os.utime(cur_ll2, (1001, 1001))
    two_bins = (
        stdout
        + "\n"
        + _make_cargo_artifact(
            pkg_id="path#lumen-kernel-extra@0.0.1",
            name="lumen-kernel-extra",
            kinds=["bin"],
            filenames=[exe2],
            executable=exe2,
        )
    )
    with pytest.raises(SystemExit, match="expected 1 kernel binary LLVM IR, found 2"):
        parse_cargo_ir_artifacts(two_bins, target_dir)

    # Malformed target metadata raises SystemExit (not AssertionError).
    malformed = json.dumps(
        {
            "reason": "compiler-artifact",
            "target": "not-a-dict",
            "filenames": [str(smoltcp_rlib)],
        }
    )
    with pytest.raises(SystemExit, match="malformed Cargo compiler-artifact"):
        parse_cargo_ir_artifacts(malformed, target_dir)


def test_cargo_config_rejects_unsupported_rustflags_scopes(tmp_path):
    # Repo's real .cargo/config.toml passes.
    check_cargo_config()

    for name, body, match in (
        (
            "build-rustflags",
            '[build]\nrustflags = ["-C", "force-frame-pointers=yes"]\n',
            r"unsupported \[build\] rustflags",
        ),
        (
            "cfg-target-rustflags",
            '[target.\'cfg(target_os = "none")\']\nrustflags = ["-C", "code-model=kernel"]\n',
            r"unsupported \[target\.'cfg\(target_os = \"none\"\)'\] rustflags",
        ),
        (
            "string-rustflags",
            '[target.x86_64-unknown-none]\nrustflags = "-C code-model=kernel"\n',
            r"must be a list",
        ),
    ):
        cfg = tmp_path / f"{name}.toml"
        cfg.write_text(body)
        with pytest.raises(SystemExit, match=match):
            check_cargo_config(cfg)


@pytest.fixture(scope="module")
def kernel_probe_ir(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("kernel-probe")
    # Prove with real Cargo + .cargo/config.toml that --config array merging
    # keeps the config's target flags and appends --emit=llvm-ir,link.
    (tmp_path / ".cargo").mkdir()
    shutil.copy(REPO_ROOT / ".cargo/config.toml", tmp_path / ".cargo/config.toml")
    shutil.copy(REPO_ROOT / "rust-toolchain.toml", tmp_path / "rust-toolchain.toml")
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "probe"\nversion = "0.0.1"\nedition = "2024"\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/lib.rs").write_text(
        '#![no_std]\n#[inline(never)]\npub extern "C" fn bump(x: u64) -> u64 { x.wrapping_add(1) }\n'
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in FORBIDDEN_RUSTFLAGS_ENV and not k.startswith("SMOLTCP_")
    }
    proc = subprocess.run(
        [
            "cargo",
            "build",
            "-v",
            "--offline",
            "--target",
            "x86_64-unknown-none",
            "--release",
            "--config",
            EMIT_RUSTFLAGS_CONFIG,
        ],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    lls = list((tmp_path / "target/x86_64-unknown-none/release/deps").glob("probe-*.ll"))
    assert len(lls) == 1
    return proc.stderr, lls[0].read_text()


def test_cargo_config_array_merge_preserves_kernel_rustflags(kernel_probe_ir):
    stderr, ir = kernel_probe_ir
    for flag in (
        "-C code-model=kernel",
        "-C relocation-model=static",
        "-C force-frame-pointers=yes",
        "--emit=llvm-ir,link",
    ):
        assert flag in stderr, stderr
    findings, n_defs = check_ir(ir)
    assert findings == [] and n_defs >= 1


def test_ir_rejects_reenabling_every_baseline_disabled_feature(kernel_probe_ir):
    _, ir = kernel_probe_ir
    baselines = set(re.findall(r'"target-features"="([^"]+)"', ir))
    assert len(baselines) == 1
    baseline = baselines.pop()
    features = baseline.split(",")
    assert {"+soft-float", "-sse", "-sse2"} <= set(features)
    findings, n_defs = check_ir(ir)
    assert findings == [] and n_defs == 1  # +soft-float remains permitted.
    for disabled in features:
        if not disabled.startswith("-"):
            continue
        enabled = "+" + disabled[1:]
        # Reject both orders, including LLVM's otherwise harmless last-wins disable.
        for conflicting in (f"{baseline},{enabled}", f"{enabled},{baseline}"):
            bad = ir.replace(
                f'"target-features"="{baseline}"', f'"target-features"="{conflicting}"'
            )
            findings, bad_defs = check_ir(bad)
            assert bad_defs == n_defs
            assert [f.check for f in findings] == ["simd"], conflicting
            assert "attribute group #0" in findings[0].detail
            assert enabled in findings[0].detail


@pytest.mark.parametrize("target", ["build", "audit"])
@pytest.mark.parametrize(
    "name,value",
    [
        ("SMOLTCP_IFACE_MAX_ADDR_COUNT", "3"),
        ("SMOLTCP_IFACE_MAX_ROUTE_COUNT", ""),
        ("SMOLTCP_UNKNOWN_SETTING", "1"),
    ],
)
def test_make_rejects_smoltcp_environment_overrides(target, name, value):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("SMOLTCP_")
        and k not in FORBIDDEN_RUSTFLAGS_ENV
        and k not in {"MAKELEVEL", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"}
    }
    # A dry run still evaluates Make's guard, but cannot rebuild or fetch
    # anything if the guard regresses. A clean environment is the control.
    command = ["make", "--no-print-directory", "-n", target]
    clean = subprocess.run(
        command, cwd=REPO_ROOT, env=env, text=True, capture_output=True, check=False
    )
    assert clean.returncode == 0, clean.stderr
    bad = subprocess.run(
        command,
        cwd=REPO_ROOT,
        env={**env, name: value},
        text=True,
        capture_output=True,
        check=False,
    )
    assert bad.returncode != 0
    assert "smoltcp configuration is pinned in Cargo.toml; unset" in bad.stderr
    assert name in bad.stderr
    assert bad.stdout == ""  # Before any build recipe, even when artifacts are current.


@pytest.mark.parametrize("target", ["audit", "test"])
@pytest.mark.parametrize("name", FORBIDDEN_RUSTFLAGS_ENV)
@pytest.mark.parametrize("value", ["-C opt-level=0", ""], ids=["non-empty", "empty"])
def test_make_audit_rejects_rustflags_environment_overrides(target, name, value):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("SMOLTCP_")
        and k not in FORBIDDEN_RUSTFLAGS_ENV
        and k not in {"MAKELEVEL", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"}
    }
    command = ["make", "--no-print-directory", "-n", target]
    clean = subprocess.run(
        command, cwd=REPO_ROOT, env=env, text=True, capture_output=True, check=False
    )
    assert clean.returncode == 0, clean.stderr
    bad = subprocess.run(
        command,
        cwd=REPO_ROOT,
        env={**env, name: value},
        text=True,
        capture_output=True,
        check=False,
    )
    assert bad.returncode != 0
    assert "kernel rustflags are pinned in .cargo/config.toml; unset" in bad.stderr
    assert name in bad.stderr
    assert bad.stdout == ""


@pytest.mark.parametrize("target", ["build", "build/lumen-kernel", "build/lumen-kernel-ktest"])
@pytest.mark.parametrize("name", FORBIDDEN_RUSTFLAGS_ENV)
@pytest.mark.parametrize("value", ["-C force-frame-pointers=no", ""], ids=["non-empty", "empty"])
def test_make_kernel_build_rejects_rustflags_environment_overrides(target, name, value):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("SMOLTCP_")
        and k not in FORBIDDEN_RUSTFLAGS_ENV
        and k not in {"MAKELEVEL", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"}
    }
    # `-W kernel/src/main.rs` marks kernel sources newer without touching disk,
    # so the kernel recipe guard is always evaluated even when binaries are fresh.
    command = ["make", "--no-print-directory", "-n", "-W", "kernel/src/main.rs", target]
    clean = subprocess.run(
        command, cwd=REPO_ROOT, env=env, text=True, capture_output=True, check=False
    )
    assert clean.returncode == 0, clean.stderr
    bad = subprocess.run(
        command,
        cwd=REPO_ROOT,
        env={**env, name: value},
        text=True,
        capture_output=True,
        check=False,
    )
    assert bad.returncode != 0
    assert "kernel rustflags are pinned in .cargo/config.toml; unset" in bad.stderr
    assert name in bad.stderr


@pytest.mark.parametrize("target", ["test-host", "apps"])
def test_make_non_kernel_targets_allow_rustflags(target):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("SMOLTCP_")
        and k not in FORBIDDEN_RUSTFLAGS_ENV
        and k not in {"MAKELEVEL", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"}
    }
    res = subprocess.run(
        ["make", "--no-print-directory", "-n", target],
        cwd=REPO_ROOT,
        env={**env, "RUSTFLAGS": "-C opt-level=0"},
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


def _setup_stub_cargo_emit(monkeypatch, tmp_path: Path):
    for key in list(os.environ):
        if key.startswith("SMOLTCP_") or key in FORBIDDEN_RUSTFLAGS_ENV:
            monkeypatch.delenv(key)
    monkeypatch.setattr(audit, "BUILD_DIR", tmp_path)
    release_dir = tmp_path / "audit-target/x86_64-unknown-none/release"
    deps_dir = release_dir / "deps"
    deps_dir.mkdir(parents=True)

    exe = release_dir / "lumen-kernel"
    normal_bin = deps_dir / "lumen_kernel-norm"
    normal_ll = deps_dir / "lumen_kernel-norm.ll"
    ktest_bin = deps_dir / "lumen_kernel-ktst"
    ktest_ll = deps_dir / "lumen_kernel-ktst.ll"
    smoltcp_rlib = deps_dir / "libsmoltcp-abc.rlib"
    smoltcp_ll = deps_dir / "smoltcp-abc.ll"
    proc_norm_rlib = deps_dir / "liblumen_proc-norm.rlib"
    proc_norm_ll = deps_dir / "lumen_proc-norm.ll"
    proc_ktst_rlib = deps_dir / "liblumen_proc-ktst.rlib"
    proc_ktst_ll = deps_dir / "lumen_proc-ktst.ll"

    for p, content in (
        (normal_bin, b"kernel-normal"),
        (ktest_bin, b"kernel-ktest"),
        (smoltcp_rlib, b"smoltcp-rlib"),
        (proc_norm_rlib, b"proc-norm"),
        (proc_ktst_rlib, b"proc-ktst"),
    ):
        p.write_bytes(content)
        os.utime(p, (1000, 1000))
    for p, text in (
        (normal_ll, SMOLTCP_IR_OK),
        (ktest_ll, SMOLTCP_IR_OK),
        (smoltcp_ll, SMOLTCP_IR_OK),
        (proc_norm_ll, IR_OK),
        (proc_ktst_ll, IR_OK),
    ):
        p.write_text(text)
        os.utime(p, (1001, 1001))

    calls: list[list[str]] = []

    def run(command, **kwargs):
        env = kwargs["env"]
        assert not any(key.startswith("SMOLTCP_") for key in env)
        assert not any(key in FORBIDDEN_RUSTFLAGS_ENV for key in env)
        is_ktest = "--features" in command
        expected = [
            "cargo",
            "build",
            "-q",
            "-p",
            "lumen-kernel",
            "--target",
            "x86_64-unknown-none",
            "--release",
            "--message-format=json",
            "--config",
            EMIT_RUSTFLAGS_CONFIG,
        ]
        if is_ktest:
            expected += ["--features", "ktest"]
        assert command == expected
        calls.append(command)
        if is_ktest:
            exe.write_bytes(b"kernel-ktest")
            proc_rlib = proc_ktst_rlib
        else:
            exe.write_bytes(b"kernel-normal")
            proc_rlib = proc_norm_rlib
        stdout = "\n".join(
            [
                _make_cargo_artifact(
                    pkg_id="registry#smoltcp@0.14.0",
                    name="smoltcp",
                    kinds=["lib"],
                    filenames=[smoltcp_rlib],
                ),
                _make_cargo_artifact(
                    pkg_id="path#lumen-proc@0.0.1",
                    name="lumen-proc",
                    kinds=["lib"],
                    filenames=[proc_rlib],
                ),
                _make_cargo_artifact(
                    pkg_id="path#lumen-kernel@0.0.1",
                    name="lumen-kernel",
                    kinds=["bin"],
                    filenames=[exe],
                    executable=exe,
                ),
            ]
        )
        return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(audit.subprocess, "run", run)
    expected_crates = sorted(
        [
            CrateIr("lumen-kernel", "lumen-kernel@0.0.1", normal_ll, is_kernel=True),
            CrateIr("lumen-kernel", "lumen-kernel@0.0.1", ktest_ll, is_kernel=True),
            CrateIr("smoltcp", "smoltcp@0.14.0", smoltcp_ll, is_kernel=False, rlib=smoltcp_rlib),
            CrateIr(
                "lumen-proc", "lumen-proc@0.0.1", proc_norm_ll, is_kernel=False, rlib=proc_norm_rlib
            ),
            CrateIr(
                "lumen-proc", "lumen-proc@0.0.1", proc_ktst_ll, is_kernel=False, rlib=proc_ktst_rlib
            ),
        ],
        key=lambda c: (not c.is_kernel, c.name, c.path.name),
    )
    return calls, expected_crates


@pytest.mark.parametrize(
    "name,value",
    [
        ("SMOLTCP_IFACE_MAX_ADDR_COUNT", "3"),
        ("SMOLTCP_IFACE_MAX_ROUTE_COUNT", ""),
        ("SMOLTCP_UNKNOWN_SETTING", "1"),
    ],
)
def test_emit_kernel_ir_rejects_smoltcp_environment_overrides(monkeypatch, tmp_path, name, value):
    calls, expected_crates = _setup_stub_cargo_emit(monkeypatch, tmp_path)
    assert audit.emit_kernel_ir() == expected_crates  # Clean environment runs normal + ktest.
    assert len(calls) == 2
    monkeypatch.setenv(name, value)
    with pytest.raises(
        SystemExit, match=f"smoltcp configuration is pinned in Cargo.toml; unset {name}"
    ):
        audit.emit_kernel_ir()
    assert len(calls) == 2  # An override is rejected before starting Cargo.


@pytest.mark.parametrize("name", FORBIDDEN_RUSTFLAGS_ENV)
@pytest.mark.parametrize("value", ["-C opt-level=0", ""], ids=["non-empty", "empty"])
def test_emit_kernel_ir_rejects_rustflags_environment_overrides(monkeypatch, tmp_path, name, value):
    calls, expected_crates = _setup_stub_cargo_emit(monkeypatch, tmp_path)
    assert audit.emit_kernel_ir() == expected_crates
    assert len(calls) == 2
    monkeypatch.setenv(name, value)
    with pytest.raises(
        SystemExit, match=f"kernel rustflags are pinned in .cargo/config.toml; unset {name}"
    ):
        audit.emit_kernel_ir()
    assert len(calls) == 2  # An override is rejected before starting Cargo.


def test_cargo_config_has_no_smoltcp_overrides():
    assert "SMOLTCP_" not in (REPO_ROOT / ".cargo/config.toml").read_text()


@pytest.fixture
def vdso_image():
    """The same linked image make audit checks; make test-host builds it first."""
    path = REPO_ROOT / "build/vdso/lumen-vdso.so"
    data = path.read_bytes()
    dis = subprocess.check_output(
        [
            audit.llvm_tool("llvm-objdump"),
            "-d",
            "--no-show-raw-insn",
            "--x86-asm-syntax=att",
            str(path),
        ],
        text=True,
    )
    return data, dis


def test_vdso_shipped_image(vdso_image):
    assert audit.check_vdso(*vdso_image) == []


@pytest.mark.parametrize(
    "change,message",
    [
        ("type", "not x86-64 ET_DYN"),
        ("writable", "PT_LOAD must map headers at zero, R+X"),
        ("load_vaddr", "PT_LOAD must map headers at zero, R+X"),
        ("load_offset", "PT_LOAD must map headers at zero, R+X"),
        ("load_count", "expected one PT_LOAD"),
        ("hash", "missing hash/version/symbol dynamic tag"),
        ("gnu_hash", "missing hash/version/symbol dynamic tag"),
        ("version", "missing hash/version/symbol dynamic tag"),
        ("versym", "missing hash/version/symbol dynamic tag"),
        ("version_hash", "export version is not LINUX_2.6"),
        ("symbol_version", "export version is not LINUX_2.6"),
        ("version_flags", "export version is not LINUX_2.6"),
        ("undefined", "undefined dynamic symbol"),
        ("relocation", "relocation section"),
        ("rel_section", "relocation section"),
        ("size", "image exceeds two pages"),
        ("export", "missing vDSO export"),
        ("alias", "alias address differs"),
        ("rela_tag", "dynamic relocation tag"),
        ("rel_tag", "dynamic relocation tag"),
        ("jmprel_tag", "dynamic relocation tag"),
        ("textrel_tag", "dynamic relocation tag"),
        ("relr_tag", "dynamic relocation tag"),
        ("object", "export not a global/weak function"),
        ("notype", "export not a global/weak function"),
        ("local", "export not a global/weak function"),
        ("export_bounds", "export outside load"),
        ("export_zero", "export outside load"),
        ("dynamic_note", "expected PT_DYNAMIC"),
        ("load_bounds", "invalid PT_LOAD bounds"),
        ("memsz", "invalid PT_LOAD bounds"),
        ("filesz", "invalid PT_LOAD bounds"),
        ("dynamic_bounds", "dynamic table outside load"),
        ("nchain", "hash symbol count mismatch"),
        ("symtab_tag", "dynamic symbol address mismatch"),
        ("symtab_offset", "dynamic symbol address mismatch"),
        ("symtab_entsize", "missing dynamic symbols"),
        ("relasz", "dynamic relocations"),
        ("verdef_version", "bad version definition"),
        ("magic", "not little-endian ELF64"),
    ],
)
def test_vdso_rejects_bad_elf(vdso_image, change, message):
    import struct

    data, dis = vdso_image
    data = bytearray(data)
    phoff = struct.unpack_from("<Q", data, 32)[0]
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shnum = struct.unpack_from("<H", data, 60)[0]
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]
    sym = next(s for s in sections if s[1] == 11)
    dyn = next(s for s in sections if s[1] == 6)
    tags = dict(struct.unpack_from("<qQ", data, off) for off in range(dyn[4], dyn[4] + dyn[5], 16))
    if change in ("rela_tag", "rel_tag", "jmprel_tag", "textrel_tag", "relr_tag", "relasz"):
        off = next(
            off
            for off in range(dyn[4], dyn[4] + dyn[5], 16)
            if struct.unpack_from("<q", data, off)[0] == 0
        )
        tag = {
            "rela_tag": 7,
            "rel_tag": 17,
            "jmprel_tag": 23,
            "textrel_tag": 22,
            "relr_tag": 36,
            "relasz": 8,
        }[change]
        struct.pack_into("<qQ", data, off, tag, 1)
    elif change in ("object", "notype", "local"):
        data[sym[4] + 24 + 4] = {"object": 0x11, "notype": 0x10, "local": 2}[change]
    elif change in ("export_bounds", "export_zero"):
        value = struct.unpack_from("<Q", data, sym[4] + 24 + 8)[0]
        for off in range(sym[4], sym[4] + sym[5], 24):
            if struct.unpack_from("<Q", data, off + 8)[0] == value:
                struct.pack_into(
                    "<Q", data, off + 8, len(data) + 1 if change == "export_bounds" else 0
                )
    elif change == "magic":
        data[0] = 0
    elif change == "load_offset":
        struct.pack_into("<Q", data, phoff + 8, 1)
    elif change == "memsz":
        struct.pack_into("<Q", data, phoff + 40, 8193)
    elif change == "filesz":
        struct.pack_into("<Q", data, phoff + 32, len(data) + 1)
        struct.pack_into("<Q", data, phoff + 40, len(data) + 1)
    elif change == "symtab_tag":
        for off in range(dyn[4], dyn[4] + dyn[5], 16):
            if struct.unpack_from("<q", data, off)[0] == 6:
                struct.pack_into("<Q", data, off + 8, tags[6] + 24)
    elif change in ("symtab_entsize", "symtab_offset"):
        i = sections.index(sym)
        field, value = (56, 16) if change == "symtab_entsize" else (24, sym[4] + 24)
        struct.pack_into("<Q", data, shoff + 64 * i + field, value)
    elif change == "verdef_version":
        struct.pack_into("<H", data, tags[0x6FFFFFFC], 2)
    elif change == "dynamic_note":
        struct.pack_into("<I", data, phoff + 56, 4)
    elif change == "load_vaddr":
        struct.pack_into("<Q", data, phoff + 16, 0x1000)
    elif change == "load_bounds":
        memsz = struct.unpack_from("<Q", data, phoff + 40)[0]
        struct.pack_into("<Q", data, phoff + 32, memsz + 1)
    elif change == "dynamic_bounds":
        filesz = struct.unpack_from("<Q", data, phoff + 32)[0]
        assert filesz < len(data)
        struct.pack_into("<Q", data, phoff + 56 + 8, filesz)
    elif change == "nchain":
        struct.pack_into("<I", data, tags[4] + 4, sym[5] // 24 - 1)
    elif change == "version_flags":
        off = tags[0x6FFFFFFC]
        while struct.unpack_from("<H", data, off + 2)[0] & 1:
            off += struct.unpack_from("<I", data, off + 16)[0]
        struct.pack_into("<H", data, off + 2, 1)
    elif change == "type":
        struct.pack_into("<H", data, 16, 2)
    elif change == "writable":
        struct.pack_into("<I", data, phoff + 4, 7)
    elif change == "load_count":
        struct.pack_into("<I", data, phoff + 56, 1)
    elif change in ("hash", "gnu_hash", "version", "versym"):
        tag = {"hash": 4, "gnu_hash": 0x6FFFFEF5, "version": 0x6FFFFFFC, "versym": 0x6FFFFFF0}[
            change
        ]
        for off in range(dyn[4], dyn[4] + dyn[5], 16):
            if struct.unpack_from("<Q", data, off)[0] == tag:
                struct.pack_into("<Q", data, off, 0x70001234)
    elif change == "version_hash":
        tags = dict(
            struct.unpack_from("<qQ", data, off) for off in range(dyn[4], dyn[4] + dyn[5], 16)
        )
        off = tags[0x6FFFFFFC]
        while struct.unpack_from("<H", data, off + 2)[0] & 1:
            off += struct.unpack_from("<I", data, off + 16)[0]
        struct.pack_into("<I", data, off + 8, 0)
    elif change == "undefined":
        struct.pack_into("<H", data, sym[4] + 24 + 6, 0)
    elif change in ("relocation", "rel_section"):
        # Turn the existing SysV hash section into a nonempty RELA section.
        i = next(i for i, s in enumerate(sections) if s[1] == 5)
        struct.pack_into("<I", data, shoff + 64 * i + 4, 4 if change == "relocation" else 9)
    elif change == "size":
        data.extend(bytes(8193 - len(data)))
    else:
        strings = sections[sym[6]][4]
        for off in range(sym[4], sym[4] + sym[5], 24):
            name = strings + struct.unpack_from("<I", data, off)[0]
            if data[name : name + 5] == b"time\0":
                if change == "symbol_version":
                    tags = dict(
                        struct.unpack_from("<qQ", data, d)
                        for d in range(dyn[4], dyn[4] + dyn[5], 16)
                    )
                    index = (off - sym[4]) // 24
                    struct.pack_into("<H", data, tags[0x6FFFFFF0] + 2 * index, 1)
                elif change == "export":
                    data[name] = ord("z")
                else:
                    value = struct.unpack_from("<Q", data, off + 8)[0]
                    struct.pack_into("<Q", data, off + 8, value + 1)
                break
        else:
            pytest.fail("time alias missing from fixture")
    findings = audit.check_vdso(bytes(data), dis)
    assert any(f.check == "vdso-elf" and message in f.detail for f in findings), (change, findings)


@pytest.mark.parametrize(
    "instruction,check",
    [
        ("rdtsc", "vdso-fence"),
        ("rdtscp", "vdso-fence"),
        ("subq $0x108, %rsp", "vdso-stack"),
        ("movaps %xmm0, (%rdi)", "simd"),
    ],
)
def test_vdso_rejects_bad_instructions(vdso_image, instruction, check):
    data, dis = vdso_image
    dis += f"\n0000000000001000 <bad>:\n1000: {instruction}\n"
    assert any(f.check == check for f in audit.check_vdso(data, dis))


def test_vdso_accepts_fenced_reads_and_small_stack(vdso_image):
    data, _ = vdso_image
    dis = "1000: subq $0x100, %rsp\n1004: lfence\n1007: rdtsc\n1009: lfence\n100c: rdtscp\n"
    assert audit.check_vdso(data, dis) == []
    separated = dis.replace("1007: rdtsc", "1006: nop\n1007: rdtsc")
    assert any(f.check == "vdso-fence" for f in audit.check_vdso(data, separated))


@pytest.mark.parametrize(
    "instruction",
    [
        "leaq -0x2107(%rip), %rax # 0xffffffffffffe000",
        "leaq 0x3000(%rip), %rax # 0x3100",
        "movl -0x2107(%rip), %eax # 0xffffffffffffe000",
        "leaq -0x1107(%rip), %rax",
    ],
)
def test_vdso_rejects_wrong_vvar_reach(vdso_image, instruction):
    data, _ = vdso_image
    assert any(f.check == "vdso-vvar" for f in audit.check_vdso(data, f" 100: {instruction}"))


@pytest.mark.parametrize("target", ["0xfffffffffffff000", "0x100"])
def test_vdso_accepts_valid_rip_target(vdso_image, target):
    data, _ = vdso_image
    assert audit.check_vdso(data, f" 100: leaq -0x7(%rip), %rax # {target}") == []
