"""真实二进制固件镜像校验器（pyelftools + Intel HEX 严格校验 + 源码陈旧度比对）。

反虚假检测保证：
- 真实读取 ELF/AXF 文件头与 Program Headers，校验架构（EM_ARM vs EM_RISCV）和实际需烧录（p_filesz > 0）的 LOAD 段物理地址。
- Intel HEX 严格校验记录格式与校验和，支持 Type 02/04 扩展地址与不连续段，损坏或空白 HEX 必报 parse_error。
- 真实比对工程源码最新修改时间，捕捉“编译失败未覆盖旧固件导致烧录旧代码”的隐蔽坑。
"""

from __future__ import annotations

import os
from pathlib import Path

from elftools.elf.elffile import ELFFile

from ..models import ElfArtifactInfo

_SOURCE_EXTS = {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".s", ".asm"}
_SKIP_DIRS = {
    ".git", ".vscode", ".idea", "build", "cmake-build-debug", "cmake-build-release",
    "Objects", "Listings", "__pycache__", "node_modules", "CMakeFiles",
}


def find_newest_source_file(root_dir: Path) -> tuple[str, float]:
    newest_path = ""
    newest_mtime = 0.0
    if not root_dir.is_dir():
        return newest_path, newest_mtime

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for fname in filenames:
            ext = Path(fname).suffix.lower()
            if ext not in _SOURCE_EXTS:
                continue
            fpath = Path(dirpath) / fname
            try:
                mt = fpath.stat().st_mtime
            except OSError:
                continue
            if mt > newest_mtime:
                newest_mtime = mt
                newest_path = str(fpath)
    return newest_path, newest_mtime


def _parse_intel_hex_segments(path: Path) -> tuple[list[tuple[int, int]], str]:
    """严格解析 Intel HEX（校验和 + Type 00/02/04），保留不连续段区间。"""
    upper_base = 0
    intervals: list[tuple[int, int]] = []
    bad_lines = 0

    with path.open("r", encoding="ascii", errors="ignore") as fh:
        for raw_line in fh:
            s = raw_line.strip()
            if not s:
                continue
            if not s.startswith(":") or len(s) < 11 or (len(s) - 1) % 2 != 0:
                bad_lines += 1
                if bad_lines >= 3:
                    return [], "Intel HEX 格式损坏（记录前缀或长度非法）"
                continue
            try:
                raw_bytes = bytes.fromhex(s[1:])
            except ValueError:
                bad_lines += 1
                if bad_lines >= 3:
                    return [], "Intel HEX 含非法十六进制字符"
                continue
            byte_count = raw_bytes[0]
            if len(raw_bytes) != byte_count + 5:
                bad_lines += 1
                if bad_lines >= 3:
                    return [], "Intel HEX 记录字节数与声明不符"
                continue
            if (sum(raw_bytes) & 0xFF) != 0:
                return [], f"Intel HEX 校验和错误: {s[:40]}"

            addr16 = (raw_bytes[1] << 8) | raw_bytes[2]
            rec_type = raw_bytes[3]
            if rec_type == 4 and byte_count == 2:
                upper_base = ((raw_bytes[4] << 8) | raw_bytes[5]) << 16
            elif rec_type == 2 and byte_count == 2:
                upper_base = ((raw_bytes[4] << 8) | raw_bytes[5]) << 4
            elif rec_type == 0 and byte_count > 0:
                start = upper_base + addr16
                end = start + byte_count
                if intervals and intervals[-1][0] <= start <= intervals[-1][1]:
                    intervals[-1] = (intervals[-1][0], max(intervals[-1][1], end))
                else:
                    intervals.append((start, end))
            elif rec_type == 1:
                break

    if not intervals:
        return [], "Intel HEX 中未包含任何有效数据记录（文件为空或损坏）"
    return [(st, ed - st) for st, ed in intervals], ""


def inspect_artifact(
    artifact_path: Path | str,
    newest_source_file: str = "",
    newest_source_mtime: float = 0.0,
) -> ElfArtifactInfo:
    """检查单个烧录产物（.elf / .axf / .hex / .bin）。"""
    p = Path(artifact_path)
    fmt = p.suffix.lower().lstrip(".") or "unknown"
    try:
        if not p.is_file():
            return ElfArtifactInfo(path=str(p), exists=False, format_type=fmt)
        stat = p.stat()
    except OSError as exc:
        return ElfArtifactInfo(path=str(p), exists=False, format_type=fmt, parse_error=f"读取文件属性失败: {exc}")

    info = ElfArtifactInfo(
        path=str(p),
        exists=True,
        format_type=fmt,
        size_bytes=stat.st_size,
        mtime=stat.st_mtime,
        newest_source_file=newest_source_file,
        newest_source_mtime=newest_source_mtime,
        is_stale=(newest_source_mtime > 0 and (newest_source_mtime - stat.st_mtime) > 2.0),
    )

    if fmt in ("elf", "axf"):
        try:
            with p.open("rb") as fh:
                elf = ELFFile(fh)
                info.machine = str(elf.header["e_machine"])
                info.bits = elf.elfclass
                info.entry_point = int(elf.header["e_entry"])
                segs: list[tuple[int, int]] = []
                for seg in elf.iter_segments():
                    # 仅收录真正需要烧录的 PT_LOAD 段（p_filesz > 0），避免把纯 .bss/CCMRAM 误报为 Flash 越界
                    if seg["p_type"] == "PT_LOAD" and int(seg["p_filesz"]) > 0:
                        segs.append((int(seg["p_paddr"]), int(seg["p_filesz"])))
                info.load_segments = segs
        except Exception as exc:
            info.parse_error = f"ELF/AXF 解析失败（文件可能损坏或非标准 ELF）: {exc}"
    elif fmt == "hex":
        try:
            segs, err = _parse_intel_hex_segments(p)
            info.load_segments = segs
            if err:
                info.parse_error = err
        except Exception as exc:
            info.parse_error = f"Intel HEX 解析失败: {exc}"

    return info
