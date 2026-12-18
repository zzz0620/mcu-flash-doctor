r"""MCU Flash Doctor 启动入口（默认启动 GUI 窗口；支持 CLI 无头诊断与报告导出）。

用法：
  python main.py                                    # 启动桌面 GUI 窗口
  python main.py --project E:\path\to\project       # 启动 GUI 并自动加载指定工程
  python main.py --cli --project <dir> [--log <f>] [--hw-probe] [--export report.md]
"""

from __future__ import annotations

import argparse
import ctypes
import os
import sys
from pathlib import Path

from src.engine.diagnoser import run_full_diagnosis
from src.engine.report_exporter import export_report_to_file, render_markdown_report


def _ensure_safe_stdio(prefer_console: bool) -> None:
    """兼容 PyInstaller --windowed / pythonw.exe（sys.stdout/stderr 为 None）与 GBK 终端 Emoji 输出。"""
    if sys.platform == "win32" and prefer_console and (sys.stdout is None or sys.stderr is None):
        try:
            if ctypes.windll.kernel32.AttachConsole(-1):
                if sys.stdout is None:
                    sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
                if sys.stderr is None:
                    sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")
        except Exception:
            pass

    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(errors="replace")
        except Exception:
            pass


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="MCU Flash Doctor — STM32 / HPM6750 烧录故障多维诊断工具")
    p.add_argument("--project", "-p", default="", help="工程目录路径（Keil / CMake STM32 / HPM6750）")
    p.add_argument("--cli", action="store_true", help="使用命令行模式输出诊断报告（不弹出 GUI）")
    p.add_argument("--log", default="", help="报错日志文件路径（配合 --cli 使用）")
    p.add_argument("--hw-probe", action="store_true", help="启用只读低速硬件探针（SWD / JTAG）")
    p.add_argument(
        "--mode",
        default="AUTO",
        choices=["AUTO", "STM32_KEIL", "STM32_CMAKE", "HPM6750_CMAKE"],
        help="目标平台模式覆写",
    )
    p.add_argument("--export", default="", help="导出脱敏报告路径（.md 或 .json）")
    return p


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    wants_console = any(a in ("--cli", "-h", "--help") for a in raw_argv)
    _ensure_safe_stdio(prefer_console=wants_console)

    args = _build_parser().parse_args(raw_argv)
    if not args.cli:
        from src.gui.main_window import launch_gui

        return launch_gui(initial_project_dir=args.project)

    log_text = ""
    if args.log:
        lp = Path(args.log)
        if not lp.is_file():
            print(f"[错误] 指定的日志文件不存在或不可读: {lp}", file=sys.stderr)
            return 2
        try:
            log_text = lp.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"[错误] 读取日志文件失败: {exc}", file=sys.stderr)
            return 2

    report = run_full_diagnosis(
        project_dir=args.project,
        log_text=log_text,
        run_hw_probe=args.hw_probe,
        mode_override=args.mode,
    )
    md = render_markdown_report(report)
    print(md)
    if args.export:
        try:
            out = export_report_to_file(report, args.export)
            print(f"\n[已导出报告] {out}")
        except OSError as exc:
            print(f"\n[错误] 导出报告失败: {exc}", file=sys.stderr)
            return 2
    counts = report.counts()
    return 1 if counts["FAIL"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
