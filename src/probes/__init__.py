"""底层只读探针包（USB / 进程 / 工具链 / 只读硬件探针）。"""

from __future__ import annotations


def decode_console_bytes(data: bytes) -> str:
    """兼容 UTF-8 与中文 Windows GBK 输出，避免解码出现乱码或异常。"""
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("gbk", errors="replace")
