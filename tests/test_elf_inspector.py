"""ELF/HEX 二进制解析与陈旧度校验测试。"""

from __future__ import annotations

import os
import struct
import time
from pathlib import Path

from src.analyzers.elf_inspector import inspect_artifact


def _make_minimal_elf32(path: Path, e_machine: int, paddr: int, memsz: int, entry: int) -> None:
    """构造一个真实符合 ELF32 小端规范（含 1 个 PT_LOAD 段）的最小二进制文件。"""
    # ELF32 Header: 52 bytes
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        2,          # ET_EXEC
        e_machine,  # 40=EM_ARM, 243=EM_RISCV
        1,          # EV_CURRENT
        entry,      # e_entry
        52,         # e_phoff
        0,          # e_shoff
        0,          # e_flags
        52,         # e_ehsize
        32,         # e_phentsize
        1,          # e_phnum
        40,         # e_shentsize
        0,          # e_shnum
        0,          # e_shstrndx
    )
    # Program Header (PT_LOAD = 1): 32 bytes
    phdr = struct.pack(
        "<IIIIIIII",
        1,      # PT_LOAD
        84,     # p_offset
        paddr,  # p_vaddr
        paddr,  # p_paddr
        16,     # p_filesz
        memsz,  # p_memsz
        5,      # PF_R | PF_X
        4,      # p_align
    )
    path.write_bytes(ehdr + phdr + b"\x00" * 16)


def test_elf_arm_and_riscv_inspection(tmp_path: Path) -> None:
    arm_elf = tmp_path / "stm32.elf"
    _make_minimal_elf32(arm_elf, e_machine=40, paddr=0x08000000, memsz=0x4000, entry=0x08000189)
    info = inspect_artifact(arm_elf)
    assert info.exists is True
    assert info.parse_error == ""
    assert info.machine == "EM_ARM"
    assert info.bits == 32
    assert info.entry_point == 0x08000189
    assert info.load_segments == [(0x08000000, 16)]

    rv_elf = tmp_path / "hpm6750.elf"
    _make_minimal_elf32(rv_elf, e_machine=243, paddr=0x80000000, memsz=0x8000, entry=0x80001000)
    rv_info = inspect_artifact(rv_elf)
    assert rv_info.machine == "EM_RISCV"
    assert rv_info.load_segments == [(0x80000000, 16)]


def test_stale_and_corrupt_and_hex(tmp_path: Path) -> None:
    arm_elf = tmp_path / "app.elf"
    _make_minimal_elf32(arm_elf, e_machine=40, paddr=0x08000000, memsz=0x1000, entry=0x08000000)
    old_t = time.time() - 600
    os.utime(arm_elf, (old_t, old_t))
    info_stale = inspect_artifact(arm_elf, newest_source_file=str(tmp_path / "main.c"), newest_source_mtime=time.time())
    assert info_stale.is_stale is True

    bad_elf = tmp_path / "broken.elf"
    bad_elf.write_bytes(b"NOT_AN_ELF_FILE")
    info_bad = inspect_artifact(bad_elf)
    assert info_bad.parse_error != ""

    hex_file = tmp_path / "app.hex"
    hex_file.write_text(":020000040800F2\n:040000001122334452\n:00000001FF\n", encoding="ascii")
    info_hex = inspect_artifact(hex_file)
    assert info_hex.load_segments == [(0x08000000, 4)]
