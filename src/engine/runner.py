"""托管烧录执行器：支持真实超时终止进程树、主动取消、UTF-8/GBK 双解码与 Windows 引号安全拆分。"""

from __future__ import annotations

import ctypes
import os
import shlex
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Callable

from ..probes import decode_console_bytes

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


@dataclass
class ManagedRunResult:
    command: str
    cwd: str
    return_code: int
    output: str
    timed_out: bool = False
    cancelled: bool = False


def kill_process_tree(proc: subprocess.Popen[bytes] | None) -> None:
    """跨平台终止子进程及其子进程树（Windows 用 taskkill /F /T 避免残留僵尸 openocd.exe）。"""
    if proc is None or proc.poll() is not None:
        return
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


def split_windows_command(cmd_str: str) -> list[str]:
    """安全解析 Windows 命令行，保留内层转义引号而不破坏 -c "..." OpenOCD 参数。"""
    if sys.platform == "win32":
        try:
            argc = ctypes.c_int()
            argv_p = ctypes.windll.shell32.CommandLineToArgvW(cmd_str, ctypes.byref(argc))
            if argv_p:
                try:
                    raw_args = [argv_p[i] for i in range(argc.value)]
                    # 兼容用户手工输入的单引号参数（如 -c 'program app.elf'）
                    cleaned: list[str] = []
                    for a in raw_args:
                        if len(a) >= 2 and a[0] == "'" and a[-1] == "'":
                            cleaned.append(a[1:-1])
                        else:
                            cleaned.append(a)
                    return cleaned
                finally:
                    ctypes.windll.kernel32.LocalFree(argv_p)
        except Exception:
            pass

    args = shlex.split(cmd_str, posix=False)
    cleaned = []
    for a in args:
        if len(a) >= 2 and ((a[0] == '"' and a[-1] == '"') or (a[0] == "'" and a[-1] == "'")):
            cleaned.append(a[1:-1])
        else:
            cleaned.append(a)
    return cleaned


def run_managed_flash_command(
    command: str,
    cwd: str = "",
    timeout_sec: float = 60.0,
    on_line: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    on_process_started: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> ManagedRunResult:
    """执行用户配置的烧录命令（如 OpenOCD / CMake --target flash），流式回传日志。"""
    cmd_str = command.strip()
    if not cmd_str:
        return ManagedRunResult(command="", cwd=cwd, return_code=-1, output="错误：未输入烧录命令。")

    work_dir = cwd if (cwd and os.path.isdir(cwd)) else None
    lines: list[str] = []

    try:
        args = split_windows_command(cmd_str)
        if not args:
            return ManagedRunResult(command=cmd_str, cwd=cwd, return_code=-1, output="错误：命令解析为空。")
        proc: subprocess.Popen[bytes] = subprocess.Popen(
            args,
            cwd=work_dir,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=_CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        msg = f"[启动失败] 找不到可执行程序: {cmd_str.split()[0]}（未加入 PATH 或路径有误）"
        if on_line:
            on_line(msg)
        return ManagedRunResult(command=cmd_str, cwd=cwd, return_code=127, output=msg)
    except Exception as exc:
        msg = f"[启动失败] 无法执行命令: {exc}"
        if on_line:
            on_line(msg)
        return ManagedRunResult(command=cmd_str, cwd=cwd, return_code=-1, output=msg)

    if on_process_started is not None:
        on_process_started(proc)

    timed_out = False
    cancelled = False

    def _on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        kill_process_tree(proc)

    timer = threading.Timer(timeout_sec, _on_timeout)
    timer.daemon = True
    timer.start()

    try:
        assert proc.stdout is not None
        for raw_line in iter(proc.stdout.readline, b""):
            clean = decode_console_bytes(raw_line).rstrip("\r\n")
            lines.append(clean)
            if on_line:
                on_line(clean)
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                kill_process_tree(proc)
                break
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        kill_process_tree(proc)
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass
    finally:
        timer.cancel()
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass

    if timed_out:
        msg = f"[超时终止] 烧录命令运行超过 {timeout_sec:.0f}s 仍未结束（常见于调试器卡死或等待目标复位）。"
        lines.append(msg)
        if on_line:
            on_line(msg)
    elif cancelled:
        msg = "[已取消] 用户中止了烧录命令。"
        lines.append(msg)
        if on_line:
            on_line(msg)

    rc = proc.returncode if proc.returncode is not None else -1
    if timed_out or cancelled:
        rc = -1 if rc == 0 else rc
    return ManagedRunResult(
        command=cmd_str,
        cwd=cwd,
        return_code=rc,
        output="\n".join(lines),
        timed_out=timed_out,
        cancelled=cancelled,
    )
