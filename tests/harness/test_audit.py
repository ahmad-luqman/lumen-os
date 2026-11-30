"""The flag audit must actually catch the problems it claims to catch."""

import json
import os
import subprocess
from pathlib import Path

import pytest
from lumen_harness import REPO_ROOT, audit
from lumen_harness.audit import (
    CrateIr,
    check_crate_irs,
    check_fixup_sections,
    check_image_bounds,
    check_ir,
    check_sections,
    check_smoltcp_ir,
    check_smoltcp_symbols,
    kernel_target_rustflags,
    parse_cargo_ir_artifacts,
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
    assert check_ir(IR_OK) == []


def test_ir_missing_noredzone_and_sse_disable():
    bad = IR_OK.replace("noredzone ", "").replace("-sse,-sse2,", "")
    assert sorted(f.check for f in check_ir(bad)) == ["red-zone", "simd"]


def test_ir_missing_stack_probes():
    # Without probes a big frame can jump over a stack's guard page.
    for bad in (
        IR_OK.replace('"probe-stack"="inline-asm" ', ""),
        IR_OK.replace("inline-asm", "__rust_probestack"),
    ):
        assert [f.check for f in check_ir(bad)] == ["stack-probe"]


def test_ir_wrong_code_model():
    bad = IR_OK.replace('"Code Model", i32 2', '"Code Model", i32 1')
    assert [f.check for f in check_ir(bad)] == ["code-model"]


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

    def output(command, *, text):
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


@pytest.mark.parametrize("missing", [None, "normal", "ktest", "ir", "smoltcp_dep"])
def test_audit_requires_smoltcp_in_each_elf_and_kernel_ir(monkeypatch, tmp_path, missing):
    # Exercise run_audit, so dropping any check from the actual audit fails
    # even if the parser's own tests still pass.
    monkeypatch.setattr(audit, "BUILD_DIR", tmp_path)
    visited = _stub_elf_tools(monkeypatch, missing_elf=missing)
    kernel_ll = tmp_path / "lumen_kernel.ll"
    kernel_ll.write_text(SMOLTCP_IR_OK if missing != "ir" else IR_OK)
    crates = [CrateIr("lumen-kernel@0.0.1", kernel_ll, is_kernel=True)]
    if missing != "smoltcp_dep":
        smoltcp_ll = tmp_path / "smoltcp.ll"
        smoltcp_ll.write_text(SMOLTCP_IR_OK)
        crates.append(CrateIr("smoltcp@0.14.0", smoltcp_ll))
    else:
        other_ll = tmp_path / "other.ll"
        other_ll.write_text(IR_OK)
        crates.append(CrateIr("other@0.1.0", other_ll))
    monkeypatch.setattr(audit, "emit_kernel_ir", lambda: crates)

    assert audit.run_audit([Path("normal"), Path("ktest")]) == (0 if missing is None else 1)
    assert visited == ["normal", "ktest"]
    assert json.loads((tmp_path / "test-results/audit.json").read_text()) == {
        "flags": missing is None
    }


@pytest.mark.parametrize(
    "bad_ir",
    [
        IR_OK.replace('"probe-stack"="inline-asm" ', ""),
        IR_OK.replace("inline-asm", "__rust_probestack"),
    ],
    ids=["missing", "wrong-kind"],
)
def test_dependency_ir_missing_stack_probe_fails_audit(monkeypatch, tmp_path, bad_ir):
    # Even when the kernel crate and smoltcp are clean, a dependency lacking
    # inline stack probes must fail both check_crate_irs and run_audit.
    monkeypatch.setattr(audit, "BUILD_DIR", tmp_path)
    _stub_elf_tools(monkeypatch)
    kernel_ll = tmp_path / "lumen_kernel.ll"
    smoltcp_ll = tmp_path / "smoltcp.ll"
    dep_ll = tmp_path / "wasmi.ll"
    kernel_ll.write_text(SMOLTCP_IR_OK)
    smoltcp_ll.write_text(SMOLTCP_IR_OK)
    dep_ll.write_text(bad_ir)
    crates = [
        CrateIr("lumen-kernel@0.0.1", kernel_ll, is_kernel=True),
        CrateIr("smoltcp@0.14.0", smoltcp_ll),
        CrateIr("wasmi@2.0.1", dep_ll),
    ]

    findings, crates_with_code, total_defs = check_crate_irs(crates)
    assert crates_with_code == 3
    assert total_defs == 3
    assert [f.check for f in findings] == ["stack-probe"]
    assert "wasmi@2.0.1" in findings[0].detail

    monkeypatch.setattr(audit, "emit_kernel_ir", lambda: crates)
    assert audit.run_audit([Path("normal")]) == 1
    assert json.loads((tmp_path / "test-results/audit.json").read_text()) == {"flags": False}


def test_dependency_ir_checks_all_flags_versions_and_data_only_crates(tmp_path):
    kernel_ll = tmp_path / "lumen_kernel.ll"
    smoltcp_ll = tmp_path / "smoltcp.ll"
    kernel_ll.write_text(SMOLTCP_IR_OK)
    smoltcp_ll.write_text(SMOLTCP_IR_OK)
    base = [
        CrateIr("lumen-kernel@0.0.1", kernel_ll, is_kernel=True),
        CrateIr("smoltcp@0.14.0", smoltcp_ll),
    ]

    # Macro-/generic-/data-only dependency crate with 0 defines passes if Code Model == 2.
    data_only_ok = '!1 = !{i32 1, !"Code Model", i32 2}\n'
    data_ll = tmp_path / "cfg_if.ll"
    data_ll.write_text(data_only_ok)
    findings, crates_with_code, _ = check_crate_irs([*base, CrateIr("cfg_if@1.0.5", data_ll)])
    assert findings == []
    assert crates_with_code == 2

    # Same 0-define dependency with wrong Code Model must fail.
    data_ll.write_text('!1 = !{i32 1, !"Code Model", i32 1}\n')
    findings, _, _ = check_crate_irs([*base, CrateIr("cfg_if@1.0.5", data_ll)])
    assert [f.check for f in findings] == ["code-model"]
    assert "cfg_if@1.0.5" in findings[0].detail

    # Each flag regression in a dependency fails with that crate named.
    bad_cases = {
        "red-zone": IR_OK.replace("noredzone ", ""),
        "frame-pointer": IR_OK.replace('"frame-pointer"="all" ', ""),
        "simd": IR_OK.replace("-sse,-sse2,", ""),
        "code-model": IR_OK.replace('"Code Model", i32 2', '"Code Model", i32 1'),
        "ir": IR_OK + "define void @unattributed() {\n}\n",
    }
    dep_ll = tmp_path / "rhai.ll"
    for expected_check, bad_ir in bad_cases.items():
        dep_ll.write_text(bad_ir)
        findings, _, _ = check_crate_irs([*base, CrateIr("rhai@1.27.0", dep_ll)])
        assert [f.check for f in findings] == [expected_check], expected_check
        assert "rhai@1.27.0" in findings[0].detail, expected_check

    # Two versions of the same crate are both checked (neither overwrites the other).
    hb_good = tmp_path / "hashbrown-15.ll"
    hb_bad = tmp_path / "hashbrown-16.ll"
    hb_good.write_text(IR_OK)
    hb_bad.write_text(IR_OK.replace('"probe-stack"="inline-asm" ', ""))
    findings, _, _ = check_crate_irs(
        [
            *base,
            CrateIr("hashbrown@0.15.5", hb_good),
            CrateIr("hashbrown@0.16.1", hb_bad),
        ]
    )
    assert [f.check for f in findings] == ["stack-probe"]
    assert "hashbrown@0.16.1" in findings[0].detail


def test_parse_cargo_ir_artifacts_filters_host_and_rejects_missing_or_stale_ll(tmp_path):
    target_dir = tmp_path / "audit-target"
    release_dir = target_dir / "x86_64-unknown-none/release"
    deps_dir = release_dir / "deps"
    host_deps = target_dir / "release/deps"
    deps_dir.mkdir(parents=True)
    host_deps.mkdir(parents=True)

    # Host proc-macro artifact (must be ignored even without a .ll file).
    host_macro = host_deps / "libserde_derive-1111.dylib"
    host_macro.write_bytes(b"host")

    # Target dependency .rlib + .ll.
    smoltcp_rlib = deps_dir / "libsmoltcp-2222.rlib"
    smoltcp_ll = deps_dir / "smoltcp-2222.ll"
    smoltcp_rlib.write_bytes(b"rlib")
    smoltcp_ll.write_text(SMOLTCP_IR_OK)

    # Target kernel binary + stale older binary/IR + current binary/IR.
    stale_bin = deps_dir / "lumen_kernel-old"
    stale_ll = deps_dir / "lumen_kernel-old.ll"
    stale_bin.write_bytes(b"OLD_KERNEL_ELF")
    stale_ll.write_text(IR_OK)

    cur_bin = deps_dir / "lumen_kernel-new"
    cur_ll = deps_dir / "lumen_kernel-new.ll"
    exe = release_dir / "lumen-kernel"
    cur_bin.write_bytes(b"NEW_KERNEL_ELF_BYTES")
    exe.write_bytes(b"NEW_KERNEL_ELF_BYTES")
    cur_ll.write_text(SMOLTCP_IR_OK)

    stdout = "\n".join(
        [
            _make_cargo_artifact(
                pkg_id="registry#serde_derive@1.0.229",
                name="serde_derive",
                kinds=["proc-macro"],
                filenames=[host_macro],
            ),
            _make_cargo_artifact(
                pkg_id="registry#smoltcp@0.14.0",
                name="smoltcp",
                kinds=["lib"],
                filenames=[smoltcp_rlib, deps_dir / "libsmoltcp-2222.rmeta"],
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

    parsed = parse_cargo_ir_artifacts(stdout, target_dir)
    assert parsed == [
        CrateIr("lumen-kernel@0.0.1", cur_ll, is_kernel=True),
        CrateIr("smoltcp@0.14.0", smoltcp_ll, is_kernel=False),
    ]

    # Removing the current binary's .ll must fail rather than fall back to stale_ll.
    cur_ll.unlink()
    with pytest.raises(SystemExit, match="missing LLVM IR for lumen_kernel"):
        parse_cargo_ir_artifacts(stdout, target_dir)
    cur_ll.write_text(SMOLTCP_IR_OK)

    # Removing a dependency's .ll must fail loudly.
    smoltcp_ll.unlink()
    with pytest.raises(SystemExit, match="missing LLVM IR for smoltcp@0.14.0"):
        parse_cargo_ir_artifacts(stdout, target_dir)


def test_kernel_target_rustflags_reads_cargo_config(tmp_path):
    # Real .cargo/config.toml sets kernel code model, static relocation and frame pointers.
    flags = kernel_target_rustflags()
    assert flags == [
        "-C",
        "code-model=kernel",
        "-C",
        "relocation-model=static",
        "-C",
        "force-frame-pointers=yes",
    ]
    # Changing the config changes the flags returned (not hardcoded in audit.py).
    custom = tmp_path / "config.toml"
    custom.write_text('[target.x86_64-unknown-none]\nrustflags = ["-C", "code-model=kernel"]\n')
    assert kernel_target_rustflags(custom) == ["-C", "code-model=kernel"]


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


@pytest.mark.parametrize(
    "name,value",
    [
        ("SMOLTCP_IFACE_MAX_ADDR_COUNT", "3"),
        ("SMOLTCP_IFACE_MAX_ROUTE_COUNT", ""),
        ("SMOLTCP_UNKNOWN_SETTING", "1"),
    ],
)
def test_emit_kernel_ir_rejects_smoltcp_environment_overrides(monkeypatch, tmp_path, name, value):
    for key in list(os.environ):
        if key.startswith("SMOLTCP_"):
            monkeypatch.delenv(key)
    monkeypatch.setattr(audit, "BUILD_DIR", tmp_path)
    release_dir = tmp_path / "audit-target/x86_64-unknown-none/release"
    deps_dir = release_dir / "deps"
    deps_dir.mkdir(parents=True)
    exe = release_dir / "lumen-kernel"
    dep_bin = deps_dir / "lumen_kernel-test"
    kernel_ll = deps_dir / "lumen_kernel-test.ll"
    smoltcp_rlib = deps_dir / "libsmoltcp-abc.rlib"
    smoltcp_ll = deps_dir / "smoltcp-abc.ll"
    exe.write_bytes(b"kernel-elf")
    dep_bin.write_bytes(b"kernel-elf")
    kernel_ll.write_text(SMOLTCP_IR_OK)
    smoltcp_rlib.write_bytes(b"smoltcp-rlib")
    smoltcp_ll.write_text(SMOLTCP_IR_OK)
    cargo_stdout = "\n".join(
        [
            _make_cargo_artifact(
                pkg_id="registry#smoltcp@0.14.0",
                name="smoltcp",
                kinds=["lib"],
                filenames=[smoltcp_rlib],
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
    calls = []

    def run(command, **kwargs):
        assert command[:2] == ["cargo", "build"]
        assert "--message-format=json" in command
        env = kwargs["env"]
        assert not any(key.startswith("SMOLTCP_") for key in env)
        assert env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f") == [
            *kernel_target_rustflags(),
            "--emit=llvm-ir,link",
        ]
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=cargo_stdout, stderr="")

    monkeypatch.setattr(audit.subprocess, "run", run)
    assert audit.emit_kernel_ir() == [
        CrateIr("lumen-kernel@0.0.1", kernel_ll, is_kernel=True),
        CrateIr("smoltcp@0.14.0", smoltcp_ll, is_kernel=False),
    ]  # Clean environment reaches Cargo.
    monkeypatch.setenv(name, value)
    with pytest.raises(
        SystemExit, match=f"smoltcp configuration is pinned in Cargo.toml; unset {name}"
    ):
        audit.emit_kernel_ir()
    assert len(calls) == 1  # An override is rejected before starting Cargo.


def test_cargo_config_has_no_smoltcp_overrides():
    assert "SMOLTCP_" not in (REPO_ROOT / ".cargo/config.toml").read_text()
