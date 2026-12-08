"""Standalone, stdlib-only x86-64 ELF metadata reader for build validation."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

_PT_DYNAMIC = 2
_PT_INTERP = 3
_PT_GNU_STACK = 0x6474E551
_EM_X86_64 = 62


@dataclass(frozen=True)
class Elf:
    # PT_INTERP's path; None for a static program.
    interp: str | None
    # PT_GNU_STACK's p_memsz (0 without one). musl takes a nonzero size as
    # the default thread stack size (capped at 8 MiB); GNU ld writes 0.
    stack_size: int
    # The section names, in order (none without a section header table).
    sections: tuple[str, ...] = ()
    # A PT_DYNAMIC segment, even in a file without PT_INTERP (e.g. a DSO).
    dynamic: bool = False


def read_elf(path: Path) -> Elf:
    """The program headers that matter here, and the section names, from an
    x86-64 ELF64 little-endian file. Raises ValueError for anything else."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path} is not a little-endian ELF64 file")
    (machine,) = struct.unpack_from("<H", data, 18)
    if machine != _EM_X86_64:
        raise ValueError(f"{path} is not x86-64 (e_machine {machine})")
    (phoff,) = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    interp, stack_size, dynamic = None, 0, False
    for i in range(phnum):
        p_type, _, p_offset, _, _, p_filesz, p_memsz = struct.unpack_from(
            "<IIQQQQQ", data, phoff + i * phentsize
        )
        if p_type == _PT_INTERP:
            interp = data[p_offset : p_offset + p_filesz].rstrip(b"\0").decode()
        elif p_type == _PT_GNU_STACK:
            stack_size = p_memsz
        elif p_type == _PT_DYNAMIC:
            dynamic = True
    (shoff,) = struct.unpack_from("<Q", data, 40)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    headers = [struct.unpack_from("<IIQQQQ", data, shoff + i * shentsize) for i in range(shnum)]
    sections: tuple[str, ...] = ()
    if headers:
        if shstrndx >= shnum:
            raise ValueError(f"{path}: e_shstrndx {shstrndx} is past its {shnum} sections")
        names = headers[shstrndx][4]
        sections = tuple(
            data[names + h[0] : data.index(b"\0", names + h[0])].decode() for h in headers
        )
    return Elf(interp, stack_size, sections, dynamic)
