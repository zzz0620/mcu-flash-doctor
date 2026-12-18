"""调试器进程与本地调试端口占用探针（psutil 只读探测）。"""

from __future__ import annotations

import psutil

from ..models import OccupyingProcess, ProcessSnapshot

# 常见独占 USB 调试器或监听调试端口的进程名（小写匹配）
_TARGET_PROCESS_CATEGORIES: dict[str, str] = {
    "openocd.exe": "openocd",
    "openocd": "openocd",
    "uv4.exe": "keil",
    "stm32_programmer_cli.exe": "cubeprog",
    "stm32cubeprogrammer.exe": "cubeprog",
    "st-link_gdbserver.exe": "stlink_gdb",
    "st-linkutility.exe": "stlink_utility",
    "jlinkgdbserver.exe": "jlink",
    "jlinkgdbservercl.exe": "jlink",
    "jlink.exe": "jlink",
    "pyocd.exe": "pyocd",
    "arm-none-eabi-gdb.exe": "gdb",
    "riscv32-unknown-elf-gdb.exe": "gdb",
    "gdb-multiarch.exe": "gdb",
    "ozone.exe": "ozone",
}

_WATCHED_PORTS = {3333, 4444, 6666, 2331, 61234}


def probe_processes_and_ports() -> ProcessSnapshot:
    """扫描当前可能占用调试器 USB 接口或调试 TCP 端口的进程。"""
    processes: list[OccupyingProcess] = []
    ports_by_pid: dict[int, list[int]] = {}
    ports_in_use: dict[int, list[str]] = {}

    ports_check_ok = True
    ports_check_error = ""

    try:
        try:
            conns = psutil.net_connections(kind="tcp")
        except psutil.AccessDenied as exc:
            conns = []
            ports_check_ok = False
            ports_check_error = f"当前权限不足，无法扫描本地 TCP 监听端口: {exc}"
        for conn in conns:
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port in _WATCHED_PORTS:
                port = conn.laddr.port
                pid = conn.pid or 0
                ports_by_pid.setdefault(pid, []).append(port)
                proc_label = f"PID {pid}"
                if pid:
                    try:
                        proc_label = f"{psutil.Process(pid).name()} (PID {pid})"
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                ports_in_use.setdefault(port, []).append(proc_label)

        for proc in psutil.process_iter(attrs=["pid", "name", "cmdline"]):
            info = proc.info
            name = (info.get("name") or "").strip()
            name_l = name.lower()
            category = _TARGET_PROCESS_CATEGORIES.get(name_l)
            if not category and info.get("pid") in ports_by_pid:
                category = "port_holder"
            if not category:
                continue
            cmdline_parts = info.get("cmdline") or []
            cmdline = " ".join(cmdline_parts) if isinstance(cmdline_parts, list) else str(cmdline_parts)
            processes.append(
                OccupyingProcess(
                    pid=int(info["pid"]),
                    name=name,
                    cmdline=cmdline[:300],
                    category=category,
                    listening_ports=sorted(set(ports_by_pid.get(int(info["pid"]), []))),
                )
            )
    except Exception as exc:
        return ProcessSnapshot(probe_ok=False, probe_error=f"进程/端口扫描异常: {exc}")

    return ProcessSnapshot(
        probe_ok=True,
        ports_check_ok=ports_check_ok,
        ports_check_error=ports_check_error,
        processes=processes,
        debug_ports_in_use=ports_in_use,
    )
