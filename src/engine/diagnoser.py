"""跨维度交叉印证诊断引擎（核心反虚假检测与双向防漏逻辑）。"""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Callable

from ..analyzers.log_analyzer import analyze_flash_log
from ..analyzers.project_scanner import classify_target_family, scan_project
from ..models import (
    CheckStatus,
    ConfidenceLevel,
    DiagnosisReport,
    DiagnosticDomain,
    DiagnosticItem,
    EnvSnapshot,
    FlashVerdict,
    HardwareProbeResult,
    ProbeVendor,
    ProcessSnapshot,
    ProjectKind,
    ProjectSnapshot,
    TargetFamily,
    UsbSnapshot,
    VerdictLevel,
)
from ..probes.env_probe import probe_environment
from ..probes.hw_probe import run_readonly_hardware_probe
from ..probes.process_probe import probe_processes_and_ports
from ..probes.usb_probe import probe_usb_devices
from ..rules_loader import RulesDatabase, load_rules

_STATUS_SORT_ORDER = {
    CheckStatus.FAIL: 0,
    CheckStatus.WARN: 1,
    CheckStatus.UNKNOWN: 2,
    CheckStatus.PASS: 3,
    CheckStatus.SKIPPED: 4,
}


def _apply_mode_override(project: ProjectSnapshot | None, mode_override: str) -> tuple[ProjectKind, TargetFamily, str]:
    """合并自动识别与用户手动模式覆写（未明确具体 STM32 型号时用 STM32_OTHER，不硬猜 F4）。"""
    if mode_override == "STM32_KEIL":
        fam = project.target_family if (project and project.target_family.is_stm32) else TargetFamily.STM32_OTHER
        return ProjectKind.KEIL_STM32, fam, "SWD"
    if mode_override == "STM32_CMAKE":
        fam = project.target_family if (project and project.target_family.is_stm32) else TargetFamily.STM32_OTHER
        return ProjectKind.CMAKE_STM32, fam, "SWD"
    if mode_override == "HPM6750_CMAKE":
        return ProjectKind.CMAKE_HPM, TargetFamily.HPM6750, "JTAG"

    if not project or not project.exists:
        return ProjectKind.UNKNOWN, TargetFamily.UNKNOWN, "UNKNOWN"
    return project.project_kind, project.target_family, project.expected_protocol


def _check_host_and_paths(project: ProjectSnapshot | None, raw_project_dir: str, env: EnvSnapshot, items: list[DiagnosticItem]) -> None:
    if raw_project_dir.strip() and (not project or not project.exists):
        items.append(
            DiagnosticItem(
                rule_id="HOST_PROJECT_DIR_INVALID",
                domain=DiagnosticDomain.HOST_ENV,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="指定的工程目录不存在或无法访问",
                summary="输入的工程路径在磁盘上不存在或不是有效目录，无法执行工程静态配置与产物检查。",
                evidence=[f"输入路径: {raw_project_dir}"],
                fixes=["检查工程路径是否拼写错误、盘符是否断开，或点击「浏览...」重新选择有效目录。"],
                priority=10,
            )
        )
        return

    if not project or not project.exists:
        items.append(
            DiagnosticItem(
                rule_id="HOST_PROJECT_NOT_SELECTED",
                domain=DiagnosticDomain.HOST_ENV,
                status=CheckStatus.SKIPPED,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="未指定有效工程目录，跳过工程路径与静态配置检查",
                summary="仅执行了本机环境、USB/驱动、进程与日志检查；选择工程目录后可激活全量静态配置审计。",
                evidence=["输入路径: (空)"],
                priority=80,
            )
        )
        return

    path_issues: list[str] = []
    if project.path_has_non_ascii:
        path_issues.append(f"工程路径包含中文/非 ASCII 字符: {project.root_dir}")
    if project.path_has_spaces:
        path_issues.append(f"工程路径包含空格: {project.root_dir}")
    if project.path_too_long:
        path_issues.append(f"工程路径过长 ({len(project.root_dir)} 字符 > 180): {project.root_dir}")

    if project.path_has_non_ascii:
        items.append(
            DiagnosticItem(
                rule_id="HOST_PATH_NON_ASCII",
                domain=DiagnosticDomain.HOST_ENV,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="工程路径包含中文或非 ASCII 字符",
                summary="OpenOCD、GNU 工具链与 Keil 在中文路径下极易出现找不到脚本、无法打开 .elf/.axf 或编码错乱。",
                evidence=path_issues,
                fixes=["将工程移动到纯英文、无空格的短路径，例如 `E:\\Projects\\robot_ctrl`。"],
                priority=12,
            )
        )
    elif path_issues:
        items.append(
            DiagnosticItem(
                rule_id="HOST_PATH_SPACE_OR_LONG",
                domain=DiagnosticDomain.HOST_ENV,
                status=CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="工程路径包含空格或过长",
                summary="在 CMake / OpenOCD 命令行参数未严格加引号时，空格会导致文件切分错误；过长路径可能触发 Windows 260 字符限制。",
                evidence=path_issues,
                fixes=["建议迁移到无空格短路径（如 `E:\\Projects\\...`）。"],
                priority=35,
            )
        )
    else:
        items.append(
            DiagnosticItem(
                rule_id="HOST_PATH_OK",
                domain=DiagnosticDomain.HOST_ENV,
                status=CheckStatus.PASS,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="工程路径编码与长度正常",
                summary="工程路径为纯 ASCII 且无空格。",
                evidence=[f"工程路径: {project.root_dir}"],
                priority=70,
            )
        )

    if env.username_has_non_ascii:
        items.append(
            DiagnosticItem(
                rule_id="HOST_USERNAME_NON_ASCII",
                domain=DiagnosticDomain.HOST_ENV,
                status=CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="Windows 当前用户名包含非 ASCII 字符",
                summary="若 Keil Pack 安装在 `%LOCALAPPDATA%` 或构建缓存位于用户目录下，可能间接引发工具链路径编码问题。",
                evidence=[f"当前用户名: {env.username}"],
                fixes=["确保工程目录与 Keil RTEPATH 均放在纯英文根路径（如 `E:\\Keil_v5\\ARM\\PACK`）。"],
                priority=45,
            )
        )


def _check_usb_and_drivers(
    usb: UsbSnapshot,
    proj_kind: ProjectKind,
    target_family: TargetFamily,
    has_error_log: bool,
    items: list[DiagnosticItem],
) -> None:
    if not usb.probe_ok:
        items.append(
            DiagnosticItem(
                rule_id="USB_PROBE_ERROR",
                domain=DiagnosticDomain.USB_DRIVER,
                status=CheckStatus.UNKNOWN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="无法完成 USB 调试器自动枚举",
                summary="本机 USB 探针执行失败，无法确认当前是否插入调试器及驱动状态。",
                evidence=[usb.probe_error],
                fixes=["请手动打开 Windows 设备管理器核查通用串行总线设备与端口状态。"],
                priority=20,
            )
        )
        return

    if not usb.devices:
        status = CheckStatus.FAIL if has_error_log else CheckStatus.WARN
        items.append(
            DiagnosticItem(
                rule_id="USB_NO_DEBUGGER_FOUND",
                domain=DiagnosticDomain.USB_DRIVER,
                status=status,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="当前未检测到任何已接入的 USB 调试器",
                summary="系统 USB 总线已扫描完成，未发现 ST-Link、DAP-Link/CMSIS-DAP、FT2232 或 J-Link。",
                evidence=[f"已扫描在位 USB 设备节点数: {usb.raw_usb_count}，命中调试器: 0"],
                fixes=[
                    "确认调试器已插牢电脑 USB 口，指示灯已亮。",
                    "排查是否误用了「仅充电无数据线」的 Type-C/Micro-USB 线（极其常见）。",
                    "打开设备管理器查看「其他设备」下是否有未装驱动的未知 USB 设备。",
                ],
                priority=8 if has_error_log else 30,
            )
        )
        return

    # 1. 设备管理器错误码检查
    bad_devs = [d for d in usb.devices if d.problem_code != 0]
    for d in bad_devs:
        items.append(
            DiagnosticItem(
                rule_id=f"USB_PNP_ERROR_{d.vid}_{d.pid}",
                domain=DiagnosticDomain.USB_DRIVER,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title=f"调试器驱动/设备状态异常: {d.name}",
                summary=f"Windows 设备管理器报告错误 ({d.problem_desc})，烧录器无法与该设备通信。",
                evidence=[
                    f"设备: {d.name} (VID:{d.vid} PID:{d.pid})",
                    f"绑定驱动服务: {d.service}",
                    f"状态码: {d.problem_code} - {d.problem_desc}",
                    f"实例 ID: {d.instance_id}",
                ],
                fixes=[
                    "若为 Code 28（缺驱动）：ST-Link 请安装 STSW-LINK009；FT2232 请用 Zadig 为 Interface 0 安装 WinUSB；DAP-Link 检查系统 HID/WinUSB 驱动。",
                    "若为 Code 10 / 43：更换主板直连 USB 口，拔掉劣质 USB 扩展坞，或重新刷写调试器固件。",
                ],
                priority=10,
            )
        )

    # 2. 平台 ↔ 调试器协议与驱动双向校验
    healthy = [d for d in usb.devices if d.problem_code == 0]
    usb_domain_failed = bool(bad_devs)
    if target_family.is_hpm and healthy:
        jtag_devs = [d for d in healthy if d.supports_jtag]
        if not jtag_devs:
            usb_domain_failed = True
            items.append(
                DiagnosticItem(
                    rule_id="USB_HPM_INCOMPATIBLE_PROBE",
                    domain=DiagnosticDomain.USB_DRIVER,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="当前插入的调试器不支持 HPM6750（缺少 JTAG 能力）",
                    summary="先楫 HPM6750 为 RISC-V 架构，仅支持 JTAG 烧录；当前只检测到不支持 HPM JTAG 的设备（如 ST-Link）。",
                    evidence=[f"已接入设备: {d.name} (Vendor={d.vendor.value}, JTAG={d.supports_jtag})" for d in healthy],
                    fixes=[
                        "请更换 FT2232H/FT2232D（先楫官方推荐）或引出完整 JTAG (TMS/TCK/TDI/TDO/GND) 的 DAP-Link / J-Link。",
                        "ST-Link 仅可用于 STM32，无法用于 HPM6750。",
                    ],
                    priority=9,
                )
            )
        else:
            # FT2232 驱动检查（必须为 WinUSB 才能被 OpenOCD libusb 打开）
            for d in jtag_devs:
                svc_l = d.service.lower()
                if d.vendor == ProbeVendor.FTDI_JTAG and "winusb" not in svc_l:
                    usb_domain_failed = True
                    items.append(
                        DiagnosticItem(
                            rule_id="USB_FT2232_NOT_WINUSB",
                            domain=DiagnosticDomain.USB_DRIVER,
                            status=CheckStatus.FAIL,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="FT2232 JTAG 接口未绑定 WinUSB 驱动（OpenOCD 必报错）",
                            summary=f"检测到 FT2232 调试口当前驱动为 `{d.service}`，OpenOCD 通过 libusb 访问 HPM6750 要求其为 `WinUSB`。",
                            evidence=[f"设备: {d.name}", f"实例: {d.instance_id}", f"当前驱动服务: {d.service}"],
                            fixes=[
                                "打开 Zadig -> Options -> List All Devices。",
                                "选中 `Dual RS232-HS (Interface 0)`（注意不要改 Interface 1 串口），将驱动替换为 `WinUSB` 后点击 Replace Driver。",
                            ],
                            priority=11,
                        )
                    )
                elif d.vendor == ProbeVendor.CMSIS_DAP and d.jtag_uncertain:
                    items.append(
                        DiagnosticItem(
                            rule_id="USB_HPM_DAP_JTAG_PIN_WARN",
                            domain=DiagnosticDomain.USB_DRIVER,
                            status=CheckStatus.WARN,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="使用 DAP-Link 烧录 HPM6750 需确认物理 JTAG 引脚完整",
                            summary="部分廉价迷你 DAP-Link 仅引出 SWDIO/SWCLK 4 线而裁剪了 JTAG 的 TDI/TDO，接 HPM6750 会出现 JTAG 扫描链全 1/全 0。",
                            evidence=[f"设备: {d.name}", f"驱动服务: {d.service} ({d.interface_hint})"],
                            fixes=[
                                "核对 DAP-Link 排针是否具备 TMS、TCK、TDI、TDO、GND（5 线齐全）并正确连接 HPM6750 JTAG 口。",
                                "OpenOCD 探针脚本应使用 `probes/cmsis_dap.cfg` 而非 `probes/ft2232.cfg`。",
                            ],
                            priority=30,
                        )
                    )

    if target_family.is_stm32 and healthy:
        swd_devs = [d for d in healthy if d.supports_swd]
        if not swd_devs:
            items.append(
                DiagnosticItem(
                    rule_id="USB_STM32_ONLY_JTAG_PROBE",
                    domain=DiagnosticDomain.USB_DRIVER,
                    status=CheckStatus.WARN,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="当前仅检测到 FT2232/纯 JTAG 调试器，未见 ST-Link 或 DAP-Link",
                    summary="STM32 常规板卡主要使用 SWD 4 线接口，FT2232 无法直接用默认配置烧录常规 STM32 SWD 接口。",
                    evidence=[f"已接入设备: {d.name} (SWD={d.supports_swd})" for d in healthy],
                    fixes=["建议接入 ST-Link 或 DAP-Link (CMSIS-DAP) 烧录 STM32。"],
                    priority=28,
                )
            )
        # ST-Link 驱动与 Keil 冲突检测：
        # Win10/11 上 ST 官方新版 STSW-LINK009 驱动本身就是 driver_desc="STM32 STLink" + WINUSB，Keil/OpenOCD 全兼容，绝不误报！
        # 仅当被 Zadig 改刷成非官方通用驱动描述时才提示可能与 Keil 冲突。
        for d in swd_devs:
            if d.vendor == ProbeVendor.STLINK:
                svc_l = d.service.lower()
                desc_l = d.driver_desc.lower()
                is_official_winusb = "stm32 stlink" in desc_l or "stmicroelectronics" in desc_l
                if proj_kind == ProjectKind.KEIL_STM32 and "winusb" in svc_l and d.pid == "3748" and not is_official_winusb:
                    items.append(
                        DiagnosticItem(
                            rule_id="USB_STLINK_WINUSB_CONFLICT_KEIL",
                            domain=DiagnosticDomain.USB_DRIVER,
                            status=CheckStatus.WARN,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="ST-Link V2 当前绑定了非官方通用 WinUSB，可能与 Keil MDK 冲突",
                            summary="该 ST-Link V2 疑似被 Zadig 改刷为非官方通用 WinUSB，Keil MDK 可能报 `No ST-LINK detected`。",
                            evidence=[f"设备: {d.name} (VID:{d.vid} PID:{d.pid})", f"驱动描述: {d.driver_desc} | 服务: {d.service}"],
                            fixes=[
                                "若 Keil 无法识别该 ST-Link，请在设备管理器卸载驱动并安装 ST 官方 STSW-LINK009 驱动（兼容 Keil 与 OpenOCD）。",
                            ],
                            priority=24,
                        )
                    )

    if healthy and not usb_domain_failed:
        items.append(
            DiagnosticItem(
                rule_id="USB_DEBUGGER_READY",
                domain=DiagnosticDomain.USB_DRIVER,
                status=CheckStatus.PASS,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title=f"已检测到 {len(healthy)} 个正常在位 USB 调试器",
                summary="Windows 设备管理器报告设备工作正常（Code 0）且与目标协议无硬冲突。",
                evidence=[
                    f"{d.name} | VID:{d.vid} PID:{d.pid} | 驱动:{d.service} | 协议:{'SWD' if d.supports_swd else ''}{'/JTAG' if d.supports_jtag else ''}"
                    for d in healthy
                ],
                priority=65,
            )
        )


def _check_processes_and_ports(
    proc: ProcessSnapshot,
    proj_kind: ProjectKind,
    has_error_log: bool,
    items: list[DiagnosticItem],
) -> None:
    if not proc.probe_ok:
        items.append(
            DiagnosticItem(
                rule_id="PROC_PROBE_ERROR",
                domain=DiagnosticDomain.PROCESS_PORT,
                status=CheckStatus.UNKNOWN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="进程与端口占用扫描失败",
                summary="无法枚举本机进程或网络端口。",
                evidence=[proc.probe_error],
                priority=40,
            )
        )
        return

    hard_blockers = [p for p in proc.processes if p.category in ("openocd", "jlink", "cubeprog", "stlink_gdb", "pyocd", "port_holder")]
    keil_procs = [p for p in proc.processes if p.category == "keil"]

    if hard_blockers or proc.debug_ports_in_use:
        ev = [f"{p.name} (PID {p.pid}, 监听端口: {p.listening_ports or '无'}) {p.cmdline}" for p in hard_blockers]
        for port, owners in proc.debug_ports_in_use.items():
            ev.append(f"TCP 端口 {port} 正被占用: {', '.join(owners)}")
        kill_cmds = sorted({f"taskkill /F /IM {p.name}" for p in hard_blockers if p.name})
        items.append(
            DiagnosticItem(
                rule_id="PROC_DEBUGGER_OCCUPIED",
                domain=DiagnosticDomain.PROCESS_PORT,
                status=CheckStatus.FAIL if (proc.debug_ports_in_use or has_error_log) else CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="检测到后台烧录/调试进程正在占用调试器或调试端口",
                summary="残留的 OpenOCD、CubeProgrammer 或 GDB Server 会独占 USB 调试器接口或 3333/4444 端口，直接导致新烧录失败。",
                evidence=ev,
                fixes=["结束上述冲突的调试进程后重新烧录（若正在主动单步调试则先退出调试）。"],
                commands=kill_cmds,
                priority=11,
            )
        )
    elif keil_procs and proj_kind in (ProjectKind.CMAKE_STM32, ProjectKind.CMAKE_HPM):
        items.append(
            DiagnosticItem(
                rule_id="PROC_KEIL_OPEN_WHILE_CMAKE",
                domain=DiagnosticDomain.PROCESS_PORT,
                status=CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="检测到 Keil (UV4.exe) 正在运行，注意是否处于 Debug 占口状态",
                summary="若 Keil 停留在 Debug 调试会话未退出，会独占 ST-Link/DAP-Link，导致 CMake/OpenOCD 报无法打开设备。",
                evidence=[f"{p.name} (PID {p.pid})" for p in keil_procs],
                fixes=["如 OpenOCD 报 USB 访问被拒，请先在 Keil 中按 Ctrl+F5 退出调试模式或关闭 Keil。"],
                priority=38,
            )
        )
    elif not proc.ports_check_ok:
        items.append(
            DiagnosticItem(
                rule_id="PROC_PORTS_PERMISSION_DENIED",
                domain=DiagnosticDomain.PROCESS_PORT,
                status=CheckStatus.UNKNOWN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="已确认无冲突调试进程，但当前权限不足无法校验 TCP 调试端口",
                summary="受限权限下无法枚举 3333/4444/6666/2331 监听端口，拒绝伪报端口无占用。",
                evidence=[proc.ports_check_error],
                fixes=["如遇 `Address already in use`，请以管理员权限运行或手工检查 `netstat -ano | findstr 3333`。"],
                priority=39,
            )
        )
    else:
        items.append(
            DiagnosticItem(
                rule_id="PROC_NO_CONFLICT",
                domain=DiagnosticDomain.PROCESS_PORT,
                status=CheckStatus.PASS,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="未发现烧录进程或调试端口 (3333/4444/6666/2331) 冲突",
                summary="后台无残留 OpenOCD / CubeProg / J-Link GDB Server 占口。",
                evidence=["已扫描活动进程与监听端口，无冲突占用。"],
                priority=75,
            )
        )


def _check_toolchains(
    env: EnvSnapshot,
    project: ProjectSnapshot | None,
    proj_kind: ProjectKind,
    target_family: TargetFamily,
    items: list[DiagnosticItem],
) -> None:
    # 1. CMake + OpenOCD 变体双向检查（严格只统计本机用户安装的 OpenOCD，绝不用内置副本掩盖本机缺环境！）
    host_openocds = [o for o in env.openocd_installs if not o.is_bundled]
    has_bundled_stm32 = any(o.is_bundled and o.supports_stm32 for o in env.openocd_installs)
    need_stm32_openocd = proj_kind in (ProjectKind.CMAKE_STM32, ProjectKind.MIXED) or (
        proj_kind == ProjectKind.UNKNOWN and target_family.is_stm32
    )
    need_hpm_openocd = proj_kind == ProjectKind.CMAKE_HPM or target_family.is_hpm

    if need_stm32_openocd or proj_kind == ProjectKind.UNKNOWN:
        stm_ocds = [o for o in host_openocds if o.supports_stm32]
        path_first = next((o for o in host_openocds if o.in_path and o.path_priority == 0), None)
        if need_stm32_openocd and not stm_ocds:
            ev = [f"本机用户安装的 OpenOCD 数量: {len(host_openocds)}"]
            for o in host_openocds:
                ev.append(f"- {o.executable} (支持STM32={o.supports_stm32}, 支持HPM={o.supports_hpm}, scripts={o.scripts_dir or '无'})")
            if has_bundled_stm32:
                ev.append("提示：本工具已自带内置 STM32 OpenOCD（仍可直接运行「含硬件探针诊断」与「Tab 6 芯片救砖」）。")
            fixes_list = [
                "下载安装标准 xPack OpenOCD（如 `xpack-openocd-0.12.0`）到纯英文目录并加入 PATH，供 CMake/VSCode 调用。",
                "不要直接覆盖先楫 sdk_env 的 OpenOCD：在 STM32 工程的 CMake/任务脚本中显式指定标准 OpenOCD 路径，或按需切换 PATH 顺序。",
            ]
            if has_bundled_stm32:
                fixes_list.append("如只需快速救砖或硬件探针，可直接使用本工具内置 OpenOCD，无需额外安装。")
            items.append(
                DiagnosticItem(
                    rule_id="TC_MISSING_STM32_OPENOCD",
                    domain=DiagnosticDomain.TOOLCHAIN,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="本机缺少支持 STM32 的标准 OpenOCD（现有环境不含 target/stm32*.cfg）",
                    summary="STM32 CMake 烧录需要本机装有含 `scripts/target/stm32*.cfg` 的标准 OpenOCD；先楫 sdk_env 自带裁剪版没有 STM32 目标脚本！",
                    evidence=ev,
                    fixes=fixes_list,
                    priority=10,
                )
            )
        elif path_first and not path_first.supports_stm32 and (need_stm32_openocd or stm_ocds):
            items.append(
                DiagnosticItem(
                    rule_id="TC_OPENOCD_PATH_HIJACKED_BY_HPM",
                    domain=DiagnosticDomain.TOOLCHAIN,
                    status=CheckStatus.FAIL if need_stm32_openocd else CheckStatus.WARN,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="PATH 默认 `openocd` 被先楫裁剪版抢占（缺少 STM32 target 脚本）",
                    summary="直接执行 `openocd` 会优先命中不含 `target/stm32*.cfg` 的先楫 OpenOCD，烧录 STM32 时必然报 `Can't find target/stm32*.cfg`！",
                    evidence=[
                        f"PATH 第一顺位 openocd: {path_first.executable} (supports_stm32=False, supports_hpm={path_first.supports_hpm})",
                        *[f"本机可用 STM32 OpenOCD: {o.executable}" for o in stm_ocds],
                    ],
                    fixes=[
                        "烧录 STM32 时在 CMake/任务中显式指定标准 OpenOCD 完整路径，或调整系统 PATH 让标准 OpenOCD 位于先楫 OpenOCD 之前。",
                        "烧录 HPM6750 时通过 sdk_env 脚本启动环境（会自动临时置顶先楫工具链）。",
                    ],
                    priority=12 if need_stm32_openocd else 28,
                )
            )
        elif stm_ocds:
            in_path_stm = [o for o in stm_ocds if o.in_path]
            if need_stm32_openocd and not in_path_stm:
                items.append(
                    DiagnosticItem(
                        rule_id="TC_STM32_OPENOCD_NOT_IN_PATH",
                        domain=DiagnosticDomain.TOOLCHAIN,
                        status=CheckStatus.WARN,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="本机存在支持 STM32 的 OpenOCD，但尚未加入系统 PATH",
                        summary="在终端直接输入 `openocd` 会报找不到命令；请加入 PATH 或在烧录命令中写完整路径。",
                        evidence=[f"可用路径: {stm_ocds[0].executable}", f"scripts: {stm_ocds[0].scripts_dir}"],
                        fixes=[f"将 `{Path(stm_ocds[0].executable).parent}` 加入系统 PATH，或在 CMake/VSCode 任务中使用完整路径。"],
                        priority=29,
                    )
                )
            else:
                items.append(
                    DiagnosticItem(
                        rule_id="TC_STM32_OPENOCD_OK",
                        domain=DiagnosticDomain.TOOLCHAIN,
                        status=CheckStatus.PASS,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="已就绪支持 STM32 的 OpenOCD",
                        summary=f"脚本目录包含 {len(stm_ocds[0].stm32_targets)} 个 STM32 target 配置文件。",
                        evidence=[f"{stm_ocds[0].executable} ({stm_ocds[0].version_line})", f"scripts: {stm_ocds[0].scripts_dir}"],
                        priority=72,
                    )
                )

    if proj_kind == ProjectKind.UNKNOWN and not host_openocds and not env.keil_installs:
        items.append(
            DiagnosticItem(
                rule_id="TC_NO_FLASH_TOOL_FOUND",
                domain=DiagnosticDomain.TOOLCHAIN,
                status=CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="本机未检测到外部安装的 OpenOCD 或 Keil MDK",
                summary="扫描 PATH 与常用安装盘符均未发现 OpenOCD 或 Keil MDK（注：本工具仍可用内置 STM32 OpenOCD 进行只读硬件探针与救砖）。" if has_bundled_stm32 else "扫描 PATH 与常用安装盘符均未发现 OpenOCD 或 Keil MDK，无法执行烧录。",
                evidence=["host_openocd_installs = 0", "keil_installs = 0", f"bundled_stm32_openocd = {has_bundled_stm32}"],
                fixes=["安装 Keil MDK、标准 xPack OpenOCD（STM32）或先楫 sdk_env（HPM6750）。"],
                priority=20,
            )
        )

    if need_hpm_openocd:
        hpm_ocds = [o for o in host_openocds if o.supports_hpm]
        path_first = next((o for o in host_openocds if o.in_path and o.path_priority == 0), None)
        if not hpm_ocds:
            items.append(
                DiagnosticItem(
                    rule_id="TC_MISSING_HPM_OPENOCD",
                    domain=DiagnosticDomain.TOOLCHAIN,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="未检测到先楫 HPM 定制版 OpenOCD 或 boards/openocd 脚本",
                    summary="HPM6750 需要先楫 sdk_env 附带的定制 OpenOCD（支持 HPM RISC-V 与 XPI NOR Flash 驱动），普通上游 OpenOCD 无法烧录。",
                    evidence=[f"HPM_SDK_BASE: {env.hpm_sdk_base or '(未找到)'}"],
                    fixes=["安装先楫 `sdk_env` 并在其提供的 `start_cmd.cmd` 终端或配置好路径的 VSCode 环境中运行烧录。"],
                    priority=10,
                )
            )
        elif path_first and not path_first.supports_hpm:
            items.append(
                DiagnosticItem(
                    rule_id="TC_OPENOCD_PATH_HIJACKED_BY_STD",
                    domain=DiagnosticDomain.TOOLCHAIN,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="PATH 默认 `openocd` 不是先楫定制版（烧录 HPM6750 易失败）",
                    summary="直接调用 `openocd` 会命中非先楫版本，导致找不到先楫定制驱动或 XPI Flash 算法报错。",
                    evidence=[
                        f"PATH 第一顺位: {path_first.executable}",
                        f"本机先楫定制版: {hpm_ocds[0].executable}",
                        f"先楫脚本目录: {hpm_ocds[0].hpm_openocd_dir}",
                    ],
                    fixes=[f"烧录 HPM6750 请显式使用 `{hpm_ocds[0].executable}` 并附加 `-s {hpm_ocds[0].hpm_openocd_dir}`。"],
                    priority=12,
                )
            )
        else:
            in_path_hpm = [o for o in hpm_ocds if o.in_path]
            if not in_path_hpm:
                items.append(
                    DiagnosticItem(
                        rule_id="TC_HPM_OPENOCD_NOT_IN_PATH",
                        domain=DiagnosticDomain.TOOLCHAIN,
                        status=CheckStatus.WARN,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="已发现先楫定制版 OpenOCD，但当前不在系统 PATH 中",
                        summary="普通终端直接输入 `openocd` 无法命中，请通过 `sdk_env` 启动终端或使用完整路径。",
                        evidence=[f"{hpm_ocds[0].executable}", f"HPM 脚本: {hpm_ocds[0].hpm_openocd_dir}"],
                        fixes=[f"使用完整路径 `{hpm_ocds[0].executable}` 或从先楫 sdk_env 启动终端。"],
                        priority=29,
                    )
                )
            else:
                items.append(
                    DiagnosticItem(
                        rule_id="TC_HPM_OPENOCD_OK",
                        domain=DiagnosticDomain.TOOLCHAIN,
                        status=CheckStatus.PASS,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="先楫定制版 OpenOCD 与 boards/openocd 脚本就绪",
                        summary="已确认存在先楫定制 OpenOCD 及 HPM6750 探针/芯片配置目录。",
                        evidence=[f"{hpm_ocds[0].executable}", f"HPM OpenOCD 脚本: {hpm_ocds[0].hpm_openocd_dir}"],
                        priority=72,
                    )
                )

        # HPM_SDK_BASE 与 RISC-V GCC 检查
        if env.hpm_sdk_source != "ENV":
            items.append(
                DiagnosticItem(
                    rule_id="TC_HPM_SDK_ENV_MISSING",
                    domain=DiagnosticDomain.TOOLCHAIN,
                    status=CheckStatus.WARN if env.hpm_sdk_base else CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="系统环境变量未设置 `HPM_SDK_BASE`",
                    summary="先楫 CMake 工程依赖 `HPM_SDK_BASE` 定位 SDK 与 OpenOCD 脚本；若不是从 `sdk_env` 启动终端，CMake 会直接失败。",
                    evidence=[
                        f"环境变量 HPM_SDK_BASE: (未设置)",
                        f"本地旁路探测结果: {env.hpm_sdk_base or '未找到'}",
                    ],
                    fixes=[
                        f"通过 sdk_env 启动脚本进入环境，或将 `HPM_SDK_BASE` 设为 `{env.hpm_sdk_base or '<你的sdk_env>/hpm_sdk'}`。",
                    ],
                    priority=22 if env.hpm_sdk_base else 13,
                )
            )
        if not env.riscv_gcc_path:
            items.append(
                DiagnosticItem(
                    rule_id="TC_MISSING_RISCV_GCC",
                    domain=DiagnosticDomain.TOOLCHAIN,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="未检测到 RISC-V 交叉编译器 (riscv32-unknown-elf-gcc)",
                    summary="缺少先楫 RISC-V GCC 将无法编译产出 HPM6750 固件。",
                    evidence=["PATH 与 sdk_env/toolchains 下均未发现 riscv32-unknown-elf-gcc.exe"],
                    fixes=["安装先楫 sdk_env 工具链并将其 `toolchains/.../bin` 加入构建环境。"],
                    priority=14,
                )
            )

    if need_stm32_openocd and not env.arm_gcc_path:
        items.append(
            DiagnosticItem(
                rule_id="TC_MISSING_ARM_GCC",
                domain=DiagnosticDomain.TOOLCHAIN,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="未检测到 ARM 交叉编译器 (arm-none-eabi-gcc)",
                summary="PATH 中未找到 `arm-none-eabi-gcc`，CMake 工程无法编译生成最新 `.elf` 固件。",
                evidence=["shutil.which('arm-none-eabi-gcc') 返回空"],
                fixes=["安装 Arm GNU Toolchain 并将其 `bin` 目录加入系统 PATH。"],
                priority=15,
            )
        )

    if proj_kind in (ProjectKind.CMAKE_STM32, ProjectKind.CMAKE_HPM, ProjectKind.MIXED) and not env.cmake_path:
        items.append(
            DiagnosticItem(
                rule_id="TC_MISSING_CMAKE",
                domain=DiagnosticDomain.TOOLCHAIN,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="PATH 中未检测到 CMake",
                summary="未安装 CMake 或未加入 PATH，无法配置与构建工程。",
                evidence=["shutil.which('cmake') 返回空"],
                fixes=["安装 CMake 并勾选 Add to PATH。"],
                priority=15,
            )
        )

    # 2. Keil 工具链、编译器(AC5/AC6)与 Pack 审计
    if proj_kind in (ProjectKind.KEIL_STM32, ProjectKind.MIXED) and project and project.keil:
        if not env.keil_installs:
            items.append(
                DiagnosticItem(
                    rule_id="TC_KEIL_NOT_FOUND",
                    domain=DiagnosticDomain.TOOLCHAIN,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="本机未检测到 Keil MDK (UV4.exe) 安装目录",
                    summary="扫描常用盘符与 PATH 均未发现 Keil MDK，无法使用 Keil 编译或烧录 `.uvprojx` 工程。",
                    evidence=["已扫描各盘符 Keil_v5 / MDK / PATH"],
                    fixes=["安装 Keil MDK，或将工程切换至 CMake + OpenOCD。"],
                    priority=14,
                )
            )
        else:
            keil_env = env.keil_installs[0]
            kproj = project.keil
            # AC5 / AC6 实证核对
            if kproj.arm_compiler_version == "AC5" and not keil_env.has_ac5:
                items.append(
                    DiagnosticItem(
                        rule_id="TC_KEIL_MISSING_AC5",
                        domain=DiagnosticDomain.TOOLCHAIN,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="工程要求 ARM Compiler V5 (AC5)，但本机 Keil 未安装 ARMCC",
                        summary="Keil MDK 5.37+ 默认移除了 AC5；直接点编译会失败且不产出 `.axf`，导致后续烧录报找不到文件。",
                        evidence=[
                            f"工程 `.uvprojx` 中 uAC6=0 (AC5)",
                            f"本机 Keil: {keil_env.root_dir} (has_ac5={keil_env.has_ac5}, has_ac6={keil_env.has_ac6})",
                        ],
                        fixes=[
                            "下载 ARM Compiler 5.06 安装到 `<Keil>/ARM/ARMCC` 并在 Keil Manage Project Items 中添加。",
                            "或将工程 Target -> ARM Compiler 切换为 Version 6 (AC6)。",
                        ],
                        priority=13,
                    )
                )
            elif kproj.arm_compiler_version == "AC6" and not keil_env.has_ac6:
                items.append(
                    DiagnosticItem(
                        rule_id="TC_KEIL_MISSING_AC6",
                        domain=DiagnosticDomain.TOOLCHAIN,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="工程要求 ARM Compiler V6 (AC6)，但本机 Keil 未检测到 ARMCLANG",
                        summary="本机 Keil 版本过老缺少 AC6 编译器。",
                        evidence=[f"本机 Keil: {keil_env.root_dir} (has_ac6=False)"],
                        fixes=["升级 Keil MDK 版本以获取 ARM Compiler V6。"],
                        priority=13,
                    )
                )

            # mdk_lite 32KB 风险预警
            if "lite" in keil_env.tool_variant.lower():
                items.append(
                    DiagnosticItem(
                        rule_id="TC_KEIL_MDK_LITE_WARN",
                        domain=DiagnosticDomain.TOOLCHAIN,
                        status=CheckStatus.WARN,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="本机 Keil 标记为 mdk_lite（注意 32KB 代码上限）",
                        summary="TOOLS.INI 显示 `TOOL_VARIANT=mdk_lite`；若未激活正式/Community 授权，代码超过 32KB 将链接失败（L6050U）导致无 `.axf` 可烧。",
                        evidence=[f"TOOLS.INI: {keil_env.tools_ini} -> TOOL_VARIANT={keil_env.tool_variant}"],
                        fixes=["若出现 L6050U 报错，请申请免费的 Keil MDK Community Edition 或转用 CMake + arm-none-eabi-gcc。"],
                        priority=42,
                    )
                )

            # DFP Pack 缺失实证检查
            fam_pack_key = {
                TargetFamily.STM32F1: "stm32f1xx_dfp",
                TargetFamily.STM32F4: "stm32f4xx_dfp",
                TargetFamily.STM32G4: "stm32g4xx_dfp",
                TargetFamily.STM32H7: "stm32h7xx_dfp",
            }.get(target_family, "")
            if fam_pack_key:
                matched_packs = [p for p in keil_env.installed_packs if fam_pack_key in p.lower()]
                if not matched_packs:
                    items.append(
                        DiagnosticItem(
                            rule_id="TC_KEIL_MISSING_DFP_PACK",
                            domain=DiagnosticDomain.TOOLCHAIN,
                            status=CheckStatus.FAIL,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title=f"本机 Keil 缺少芯片支持包 ({fam_pack_key.upper()})",
                            summary="未在 Keil Pack 目录找到当前芯片对应的 DFP 支持包，会导致缺少器件定义与 Flash 烧录算法（No Algorithm found）。",
                            evidence=[
                                f"目标芯片: {kproj.device_name or target_family.value}",
                                f"扫描 Pack 目录 (RTEPATH): {keil_env.rte_path or '(未配置)'}",
                                f"已安装 STM32 Pack: {', '.join(keil_env.installed_packs) or '无'}",
                            ],
                            fixes=[f"安装对应的离线 `.pack`（Keil.{fam_pack_key.upper()}）或在 Pack Installer 中安装。"],
                            priority=12,
                        )
                    )
                else:
                    items.append(
                        DiagnosticItem(
                            rule_id="TC_KEIL_DFP_PACK_OK",
                            domain=DiagnosticDomain.TOOLCHAIN,
                            status=CheckStatus.PASS,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title=f"已安装对应 Keil 芯片支持包: {matched_packs[0]}",
                            summary="本地 Keil Pack 目录中已核实存在对应 DFP。",
                            evidence=[f"RTEPATH: {keil_env.rte_path}", *matched_packs],
                            priority=74,
                        )
                    )


def _check_project_configs(
    project: ProjectSnapshot | None,
    usb: UsbSnapshot,
    proj_kind: ProjectKind,
    target_family: TargetFamily,
    items: list[DiagnosticItem],
) -> None:
    if not project or not project.exists:
        return

    healthy_vendors = {d.vendor for d in usb.devices if d.problem_code == 0}

    # ---------- A. Keil 工程配置审计 ----------
    if project.keil:
        kp = project.keil
        if kp.parse_errors:
            items.append(
                DiagnosticItem(
                    rule_id="CFG_KEIL_PARSE_WARN",
                    domain=DiagnosticDomain.PROJECT_CONFIG,
                    status=CheckStatus.WARN,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="Keil 工程文件解析存在告警",
                    summary="部分 XML 节点格式异常，请核对 `.uvprojx`/`.uvoptx` 是否损坏。",
                    evidence=kp.parse_errors,
                    priority=35,
                )
            )
        if kp.use_simulator is True:
            items.append(
                DiagnosticItem(
                    rule_id="CFG_KEIL_USE_SIMULATOR",
                    domain=DiagnosticDomain.PROJECT_CONFIG,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="Keil 调试模式被误设为「软件仿真 (Use Simulator)」",
                    summary="当前 `.uvoptx` 启用了软件仿真器，点下载/调试不会连接实体硬件调试器。",
                    evidence=[f"文件: {kp.uvoptx_path}", "DebugOpt/uSim = 1"],
                    fixes=["打开 Options for Target -> Debug -> 勾选右侧硬件调试器（Use: ST-Link / CMSIS-DAP）。"],
                    priority=11,
                )
            )
        if not kp.flash_algorithms:
            items.append(
                DiagnosticItem(
                    rule_id="CFG_KEIL_NO_FLASH_ALGO",
                    domain=DiagnosticDomain.PROJECT_CONFIG,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="Keil 工程未配置任何 Flash 烧录算法",
                    summary="`.uvprojx` / `.uvoptx` 中未解析到 `-FF0...` Flash 算法，下载必报 `No Algorithm found`。",
                    evidence=[f"工程: {kp.uvprojx_path}", f"目标器件: {kp.device_name or '(未知)'}"],
                    fixes=["打开 Options for Target -> Debug -> Settings -> Flash Download -> Add，添加匹配容量的 STM32 片内 Flash 算法。"],
                    priority=12,
                )
            )
        else:
            # 校验 Flash 算法家族是否和芯片家族匹配（防止 F4 工程配 F1 算法等）
            algo_joined = " ".join(kp.flash_algorithms).upper()
            mismatch = (
                (target_family == TargetFamily.STM32F1 and any(k in algo_joined for k in ("STM32F4", "STM32G4", "STM32H7")))
                or (target_family == TargetFamily.STM32F4 and any(k in algo_joined for k in ("STM32F1", "STM32G4", "STM32H7")))
                or (target_family == TargetFamily.STM32G4 and any(k in algo_joined for k in ("STM32F1", "STM32F4", "STM32H7")))
                or (target_family == TargetFamily.STM32H7 and any(k in algo_joined for k in ("STM32F1", "STM32F4", "STM32G4")))
            )
            if mismatch:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_KEIL_ALGO_FAMILY_MISMATCH",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="Keil Flash 算法与目标芯片系列不匹配",
                        summary=f"目标芯片为 {kp.device_name or target_family.value}，但选用的 Flash 算法属于其他系列，烧录必然失败。",
                        evidence=[f"目标器件: {kp.device_name}", f"已配置算法: {', '.join(kp.flash_algorithms)}"],
                        fixes=["在 Flash Download 中删除错误算法，重新 Add 匹配当前芯片系列的片内 Flash 算法。"],
                        priority=12,
                    )
                )
            elif target_family == TargetFamily.STM32H7 and kp.flash_ram_start is not None:
                if kp.flash_ram_start not in (0x20000000, 0x24000000):
                    items.append(
                        DiagnosticItem(
                            rule_id="CFG_KEIL_H7_RAM_ALGO_WARN",
                            domain=DiagnosticDomain.PROJECT_CONFIG,
                            status=CheckStatus.WARN,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="STM32H7 Keil Flash 算法 RAM 起始地址异常",
                            summary=f"检测到 RAM for Algorithm 起始地址为 `0x{kp.flash_ram_start:08X}`，H7 推荐使用 DTCM (`0x20000000`) 或 AXI SRAM (`0x24000000`)。",
                            evidence=[f"RAM Start: 0x{kp.flash_ram_start:08X}, Size: 0x{(kp.flash_ram_size or 0):X}"],
                            fixes=["在 Flash Download -> RAM for Algorithm 中将 Start 设为 `0x20000000` 或 `0x24000000`，Size 设为 `0x10000`。"],
                            priority=30,
                        )
                    )

        # Keil 选定调试器 vs 实插 USB 调试器交叉核验
        if healthy_vendors and kp.debugger_driver:
            kd_l = kp.debugger_driver.lower()
            if "st-link" in kd_l and ProbeVendor.STLINK not in healthy_vendors:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_KEIL_PROBE_MISMATCH",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="Keil 工程配置了 ST-Link，但本机实际插入的是其他调试器",
                        summary="工程调试器选项与电脑实际连接的硬件不符，直接点烧录会报找不到 ST-Link。",
                        evidence=[
                            f"Keil 配置调试器: {kp.debugger_driver} ({kp.uvoptx_path})",
                            f"电脑实插调试器: {', '.join(v.value for v in healthy_vendors)}",
                        ],
                        fixes=["打开 Keil -> Options for Target -> Debug，将调试器切换为当前实插的调试器（如 CMSIS-DAP Debugger）。"],
                        priority=11,
                    )
                )
            elif "cmsis-dap" in kd_l and ProbeVendor.CMSIS_DAP not in healthy_vendors:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_KEIL_PROBE_MISMATCH",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="Keil 工程配置了 CMSIS-DAP，但本机实际插入的是其他调试器",
                        summary="工程调试器选项与电脑实际连接的硬件不符。",
                        evidence=[
                            f"Keil 配置调试器: {kp.debugger_driver}",
                            f"电脑实插调试器: {', '.join(v.value for v in healthy_vendors)}",
                        ],
                        fixes=["打开 Keil -> Options for Target -> Debug，切换为当前实插的调试器（如 ST-Link Debugger）。"],
                        priority=11,
                    )
                )
            elif "j-link" in kd_l and ProbeVendor.JLINK not in healthy_vendors:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_KEIL_PROBE_MISMATCH",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="Keil 工程配置了 J-Link，但本机实际插入的是其他调试器",
                        summary="工程调试器选项与电脑实际连接的硬件不符。",
                        evidence=[
                            f"Keil 配置调试器: {kp.debugger_driver}",
                            f"电脑实插调试器: {', '.join(v.value for v in healthy_vendors)}",
                        ],
                        fixes=["打开 Keil -> Options for Target -> Debug，切换为当前实插的调试器。"],
                        priority=11,
                    )
                )

        if kp.port_mode == "JTAG" and target_family.is_stm32:
            items.append(
                DiagnosticItem(
                    rule_id="CFG_KEIL_PORT_JTAG",
                    domain=DiagnosticDomain.PROJECT_CONFIG,
                    status=CheckStatus.WARN,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="Keil 调试端口设置为 JTAG（STM32 常规板卡一般仅接 SWD）",
                    summary="若底板只引出了 SWDIO/SWCLK 4 线，JTAG 模式必然连不上芯片。",
                    evidence=[f"文件: {kp.uvoptx_path}", "Port = JTAG"],
                    fixes=["打开 Options for Target -> Debug -> Settings -> Port 切换为 `SW`。"],
                    priority=25,
                )
            )
    else:
        items.append(
            DiagnosticItem(
                rule_id="CFG_KEIL_SKIPPED",
                domain=DiagnosticDomain.PROJECT_CONFIG,
                status=CheckStatus.SKIPPED,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="非 Keil 工程，跳过 `.uvprojx/.uvoptx` 检查",
                summary=f"当前识别工程类型为 `{proj_kind.value}`，未发现 `.uvprojx` 文件。",
                evidence=[f"工程目录: {project.root_dir}"],
                priority=85,
            )
        )

    # ---------- B. CubeMX .ioc 审计（仅 STM32 适用；HPM 明确 SKIPPED） ----------
    if target_family.is_hpm:
        items.append(
            DiagnosticItem(
                rule_id="CFG_IOC_SKIPPED_HPM",
                domain=DiagnosticDomain.PROJECT_CONFIG,
                status=CheckStatus.SKIPPED,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="HPM6750 工程不适用 STM32CubeMX (.ioc) 检查",
                summary="先楫 HPM6750 使用 HPM SDK / RISC-V JTAG 体系，自动跳过 STM32 CubeMX SWD 规则，避免误报。",
                evidence=[f"识别芯片家族: {target_family.value}"],
                priority=86,
            )
        )
    elif project.cubemx_iocs:
        for ioc in project.cubemx_iocs:
            if ioc.debug_swd_enabled is False:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_IOC_SWD_DISABLED",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="CubeMX (.ioc) 未开启 Debug Serial Wire (SWD)！",
                        summary="`.ioc` 中未启用 PA13/PA14 的 SWD 调试复用（默认 No Debug），该固件烧录一次后芯片会立刻关闭 SWD 引脚，第二次开始再也连不上！",
                        evidence=[f"文件: {ioc.path}", f"MCU: {ioc.mcu_name}", f"SYS.Mode: {ioc.debug_mode_raw or '(未开启)'}"],
                        fixes=[
                            "在 STM32CubeMX -> Pinout & Configuration -> System Core -> SYS -> Debug 选择 `Serial Wire` 并重新生成代码。",
                            "若当前板子已被烧入该固件而连不上：按住板子复位键不放点烧录，或将 BOOT0 拉高上电后擦除芯片。",
                        ],
                        priority=10,
                    )
                )
            elif ioc.debug_swd_enabled is True:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_IOC_SWD_OK",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.PASS,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="CubeMX (.ioc) 已正确开启 SWD 调试接口",
                        summary="PA13/PA14 已保留用于 SWD 调试，不会烧录一次后自锁。",
                        evidence=[f"文件: {ioc.path}", f"MCU: {ioc.mcu_name}", f"SYS.Mode: {ioc.debug_mode_raw or 'PA13/PA14 SWD'}"],
                        priority=76,
                    )
                )
            if target_family == TargetFamily.STM32H7 and ioc.pwr_supply_raw:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_IOC_H7_PWR_CHECK",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.WARN,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title=f"STM32H7 供电配置复核提示: {ioc.pwr_supply_raw}",
                        summary="STM32H7 的 LDO / SMPS 配置若与硬件原理图不符，首次烧录运行后会锁死供电域导致 SWD 无法连接。",
                        evidence=[f"文件: {ioc.path}", f"PWR.Supply = {ioc.pwr_supply_raw}"],
                        fixes=["确认硬件 VCAP/SMPS 外围电路与当前 `PWR.Supply` 一致；若已锁死请拉高 BOOT0 进 System Bootloader 擦除。"],
                        priority=45,
                    )
                )

    # ---------- C. CMake / OpenOCD 配置审计 ----------
    if project.cmake:
        cm = project.cmake
        # 1. 队友硬编码绝对路径检测
        missing_hardcoded = []
        existing_hardcoded = []
        for fpath, ln, hp in cm.hardcoded_paths:
            # 忽略当前工程自身目录内的路径（比如某些自动生成文件）
            if hp.lower().startswith(project.root_dir.lower()):
                continue
            if Path(hp).exists():
                existing_hardcoded.append(f"{Path(fpath).name}:{ln} -> {hp}")
            else:
                missing_hardcoded.append(f"{Path(fpath).name}:{ln} -> {hp} (本机不存在！)")

        if missing_hardcoded:
            items.append(
                DiagnosticItem(
                    rule_id="CFG_CMAKE_HARDCODED_PATH_MISSING",
                    domain=DiagnosticDomain.PROJECT_CONFIG,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="工程配置中存在其他电脑的硬编码绝对路径且本机不存在",
                    summary="Git 仓库中的 CMake/OpenOCD/VSCode 配置文件写死了队友本机路径，在本机必然找不到工具链或脚本。",
                    evidence=missing_hardcoded[:8],
                    fixes=[
                        "将硬编码绝对路径改为相对路径、环境变量 `$ENV{...}` 或放入不提交 Git 的 `CMakeUserPresets.json`。",
                    ],
                    priority=12,
                )
            )
        elif existing_hardcoded:
            items.append(
                DiagnosticItem(
                    rule_id="CFG_CMAKE_HARDCODED_PATH_WARN",
                    domain=DiagnosticDomain.PROJECT_CONFIG,
                    status=CheckStatus.WARN,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="工程配置中存在本机绝对路径（推给队友会失败）",
                    summary="这些路径在当前电脑恰好存在，但提交到战队 Git 仓库后，其他队友拉取时会直接报错。",
                    evidence=existing_hardcoded[:8],
                    fixes=["改用相对路径或环境变量，确保战队跨机协作零配置成本。"],
                    priority=44,
                )
            )

        # 2. 逐一审计 OpenOCD .cfg
        for cfg in cm.openocd_configs:
            if cfg.bin_without_address:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_OPENOCD_BIN_NO_OFFSET",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="OpenOCD 烧录 `.bin` 文件未指定 Flash 基址",
                        summary="`.bin` 文件不含地址信息，不加起始地址会默认写向 `0x00000000` 而失败。",
                        evidence=cfg.bin_without_address,
                        fixes=[
                            "推荐改为烧录 `.elf` 或 `.hex`。",
                            "若必须烧 `.bin`，STM32 加 `0x08000000`，HPM6750 XPI Flash 加 `0x80000000`。",
                        ],
                        priority=13,
                    )
                )

            # 传输协议冲突（HPM6750 误配 SWD）
            if target_family.is_hpm and cfg.transport == "swd":
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_HPM_WRONG_TRANSPORT_SWD",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.FAIL,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="HPM6750 OpenOCD 脚本错误配置了 `transport select swd`",
                        summary="HPM6750 仅支持 JTAG，配置为 SWD 必然连接失败。",
                        evidence=[f"文件: {cfg.path}", "transport select swd"],
                        fixes=["修改为 `transport select jtag`，并确认使用先楫 `probes/ft2232.cfg` 或 `probes/cmsis_dap.cfg`。"],
                        priority=11,
                    )
                )

            # OpenOCD interface 与实插 USB 硬件交叉比对
            if healthy_vendors and cfg.interfaces:
                if_joined = " ".join(cfg.interfaces).lower()
                if "stlink" in if_joined and ProbeVendor.STLINK not in healthy_vendors:
                    items.append(
                        DiagnosticItem(
                            rule_id="CFG_OPENOCD_IFACE_MISMATCH",
                            domain=DiagnosticDomain.PROJECT_CONFIG,
                            status=CheckStatus.FAIL,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="OpenOCD 配置了 ST-Link 接口，但电脑实际插的是其他调试器",
                            summary="`.cfg` 指定的 interface 脚本与当前实插硬件不符，OpenOCD 必然报 `open failed`。",
                            evidence=[
                                f"配置文件: {cfg.path} -> interfaces: {', '.join(cfg.interfaces)}",
                                f"电脑实插调试器: {', '.join(v.value for v in healthy_vendors)}",
                            ],
                            fixes=["将 `interface/stlink.cfg` 改为匹配实插调试器的脚本（如 `interface/cmsis-dap.cfg`）。"],
                            priority=11,
                        )
                    )
                elif ("cmsis-dap" in if_joined or "cmsis_dap" in if_joined) and ProbeVendor.CMSIS_DAP not in healthy_vendors:
                    items.append(
                        DiagnosticItem(
                            rule_id="CFG_OPENOCD_IFACE_MISMATCH",
                            domain=DiagnosticDomain.PROJECT_CONFIG,
                            status=CheckStatus.FAIL,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="OpenOCD 配置了 CMSIS-DAP 接口，但电脑实际插的是其他调试器",
                            summary="`.cfg` 指定的 interface 脚本与实插硬件不符。",
                            evidence=[
                                f"配置文件: {cfg.path} -> interfaces: {', '.join(cfg.interfaces)}",
                                f"电脑实插调试器: {', '.join(v.value for v in healthy_vendors)}",
                            ],
                            fixes=["根据实插调试器切换为 `interface/stlink.cfg`（STM32）或 `probes/ft2232.cfg`（HPM6750）。"],
                            priority=11,
                        )
                    )
                elif "ft2232" in if_joined and ProbeVendor.FTDI_JTAG not in healthy_vendors:
                    items.append(
                        DiagnosticItem(
                            rule_id="CFG_OPENOCD_IFACE_MISMATCH",
                            domain=DiagnosticDomain.PROJECT_CONFIG,
                            status=CheckStatus.FAIL,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="OpenOCD 配置了 FT2232 接口，但电脑未检测到 FTDI JTAG 调试器",
                            summary="若你改用了 DAP-Link 烧录 HPM6750，必须同步更换探针脚本。",
                            evidence=[
                                f"配置文件: {cfg.path} -> interfaces: {', '.join(cfg.interfaces)}",
                                f"电脑实插调试器: {', '.join(v.value for v in healthy_vendors)}",
                            ],
                            fixes=["若使用 DAP-Link，请将 `probes/ft2232.cfg` 替换为 `probes/cmsis_dap.cfg`。"],
                            priority=11,
                        )
                    )
                elif "jlink" in if_joined and ProbeVendor.JLINK not in healthy_vendors:
                    items.append(
                        DiagnosticItem(
                            rule_id="CFG_OPENOCD_IFACE_MISMATCH",
                            domain=DiagnosticDomain.PROJECT_CONFIG,
                            status=CheckStatus.FAIL,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title="OpenOCD 配置了 J-Link 接口，但电脑未检测到 J-Link 调试器",
                            summary="`.cfg` 指定的 interface 脚本与当前实插硬件不符。",
                            evidence=[
                                f"配置文件: {cfg.path} -> interfaces: {', '.join(cfg.interfaces)}",
                                f"电脑实插调试器: {', '.join(v.value for v in healthy_vendors)}",
                            ],
                            fixes=["将 `interface/jlink.cfg` 替换为与当前实插调试器匹配的接口脚本。"],
                            priority=11,
                        )
                    )

            # OpenOCD target 与工程芯片家族冲突检查
            if cfg.targets and target_family != TargetFamily.UNKNOWN:
                t_joined = " ".join(cfg.targets).lower()
                cfg_fam = classify_target_family(t_joined)
                if cfg_fam != TargetFamily.UNKNOWN and cfg_fam != target_family:
                    items.append(
                        DiagnosticItem(
                            rule_id="CFG_OPENOCD_TARGET_MISMATCH",
                            domain=DiagnosticDomain.PROJECT_CONFIG,
                            status=CheckStatus.FAIL,
                            confidence=ConfidenceLevel.VERIFIED_FACT,
                            title=f"OpenOCD target 脚本 ({cfg_fam.value}) 与工程芯片 ({target_family.value}) 冲突",
                            summary="选错 target 芯片脚本会导致 IDCODE 校验失败或 Flash 控制器驱动错误。",
                            evidence=[f"配置文件: {cfg.path} -> targets: {', '.join(cfg.targets)}", f"工程目标芯片: {project.target_mcu or target_family.value}"],
                            fixes=["将 target 脚本修改为与工程实际芯片系列一致的 `.cfg` 文件。"],
                            priority=12,
                        )
                    )

            # reset_config srst_only 风险提示
            if cfg.reset_config and "srst_only" in cfg.reset_config.lower():
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_OPENOCD_SRST_WARN",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.WARN,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title="OpenOCD 启用了硬件复位 `srst_only`，需确认 NRST 线已物理连接",
                        summary="如果板子只接了 4 线 SWD（3V3/GND/SWDIO/SWCLK）未接第 5 根 NRST 线，使用 `srst_only` 极易触发复位超时失败。",
                        evidence=[f"配置文件: {cfg.path}", f"reset_config {cfg.reset_config}"],
                        fixes=["若未接 NRST 线，改为 `reset_config none separate`（软件复位）；若芯片锁死需硬复位，请接上 NRST 线。"],
                        priority=32,
                    )
                )

            if cfg.adapter_speed_khz and cfg.adapter_speed_khz > 4000:
                items.append(
                    DiagnosticItem(
                        rule_id="CFG_OPENOCD_SPEED_HIGH",
                        domain=DiagnosticDomain.PROJECT_CONFIG,
                        status=CheckStatus.WARN,
                        confidence=ConfidenceLevel.VERIFIED_FACT,
                        title=f"OpenOCD 通信速率偏高 ({cfg.adapter_speed_khz} kHz)",
                        summary="使用较长杜邦线或干扰环境（电控车体旁）时，>4MHz 易出现 SWD/JTAG 掉线或校验失败。",
                        evidence=[f"配置文件: {cfg.path}", f"adapter speed {cfg.adapter_speed_khz}"],
                        fixes=["建议调试/烧录稳定性优先，先降至 `adapter speed 1000` 或 `2000` kHz。"],
                        priority=46,
                    )
                )

        # HPM6750 专属构建类型与启动拨码核查提示
        if cm.is_hpm_project or target_family.is_hpm:
            btype = cm.hpm_build_type or "(未在 CMake 文件显式固定)"
            items.append(
                DiagnosticItem(
                    rule_id="CFG_HPM_BOOT_AND_BUILD_INFO",
                    domain=DiagnosticDomain.PROJECT_CONFIG,
                    status=CheckStatus.PASS if cm.hpm_board else CheckStatus.WARN,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title=f"HPM6750 CMake 工程已识别 (BOARD={cm.hpm_board or '未显式指定'}, BUILD_TYPE={btype})",
                    summary="HPM6750 支持 RAM 调试与片外 XPI NOR Flash 启动；烧录 XPI Flash 时请确认包含板级 `boards/hpm6750evk*.cfg` 且拨码为 XPI 启动模式。",
                    evidence=[
                        f"CMakeLists: {cm.cmakelists_path or '无'}",
                        f"BOARD: {cm.hpm_board or '未检测到'}",
                        f"HPM_BUILD_TYPE: {btype}",
                    ],
                    fixes=[
                        "常规 XPI NOR Flash 烧录运行：BOOT0=0, BOOT1=0。",
                        "若固件跑飞导致无法 JTAG 挂起：可切至 ISP 拨码（BOOT0=0, BOOT1=1）复位后用 OpenOCD 擦除或重烧。",
                    ],
                    priority=60,
                )
            )


def _check_artifacts(
    project: ProjectSnapshot | None,
    target_family: TargetFamily,
    rules: RulesDatabase,
    items: list[DiagnosticItem],
) -> None:
    if not project or not project.exists:
        return

    existing = [a for a in project.artifacts if a.exists]
    missing_expected = [a for a in project.artifacts if not a.exists]

    # 工程配置显式指向的目标固件缺失时必须独立报 FAIL，不得被其他目录的无关残留产物掩盖
    if missing_expected:
        items.append(
            DiagnosticItem(
                rule_id="ART_EXPECTED_MISSING",
                domain=DiagnosticDomain.ARTIFACT_ELF,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="工程配置的烧录目标固件不存在（尚未编译成功或输出路径错配）",
                summary="配置显式指向的 `.elf/.axf/.hex` 文件在磁盘上不存在，直接烧录必报 `File not found`。",
                evidence=[f"缺失产物: {a.path}" for a in missing_expected[:6]],
                fixes=[
                    "先执行完整编译并确认 0 Error。",
                    "核对烧录脚本中的产物路径与实际输出目录（如 `build/Debug` vs `build/Release` vs `Objects/`）是否一致。",
                ],
                priority=14,
            )
        )
        if not existing:
            return

    if not existing:
        items.append(
            DiagnosticItem(
                rule_id="ART_NONE_FOUND",
                domain=DiagnosticDomain.ARTIFACT_ELF,
                status=CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="当前工程常见输出目录下未发现已编译固件 (.elf/.axf/.hex)",
                summary="可能尚未编译，或构建目录在非默认自定义路径。",
                evidence=[f"已检索工程目录: {project.root_dir}"],
                fixes=["先编译工程生成 `.elf`/`.axf` 后再烧录。"],
                priority=34,
            )
        )
        return

    # 优先校验最新修改的 ELF/AXF，其次 HEX
    existing.sort(key=lambda a: (0 if a.format_type in ("elf", "axf") else 1, -a.mtime))
    primary = existing[0]

    if primary.parse_error:
        items.append(
            DiagnosticItem(
                rule_id="ART_CORRUPT_ELF",
                domain=DiagnosticDomain.ARTIFACT_ELF,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="编译产物二进制解析失败（文件可能损坏或非有效镜像）",
                summary=primary.parse_error,
                evidence=[f"文件: {primary.path} ({primary.size_bytes} bytes)"],
                fixes=["执行 Clean 后重新完整编译生成产物。"],
                priority=15,
            )
        )
        return

    artifact_failed = bool(missing_expected)

    # 1. 架构双向校验（防拿 ARM 固件烧 HPM6750，或拿 RISC-V 固件烧 STM32！）
    fam_spec = rules.flash_ranges.get(target_family.value)
    if fam_spec and primary.machine:
        expected_arch = fam_spec.get("arch", "")
        if expected_arch and primary.machine != expected_arch:
            artifact_failed = True
            items.append(
                DiagnosticItem(
                    rule_id="ART_ARCH_MISMATCH",
                    domain=DiagnosticDomain.ARTIFACT_ELF,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title=f"固件 CPU 架构 ({primary.machine}) 与目标芯片 ({target_family.value} 需 {expected_arch}) 不符！",
                    summary="二进制 ELF 头实测架构与目标芯片完全冲突，烧入后无法运行或烧录器拒绝写入。",
                    evidence=[
                        f"产物文件: {primary.path}",
                        f"ELF e_machine: {primary.machine} ({primary.bits}-bit)",
                        f"目标芯片要求: {expected_arch}",
                    ],
                    fixes=["检查编译器配置是否错选（ARM 用 arm-none-eabi-gcc / Keil；HPM6750 用 riscv32-unknown-elf-gcc）并清理重新编译。"],
                    priority=10,
                )
            )

    # 2. LOAD 段地址合法性校验（含 CCMRAM / ITCM / DTCM / AXI / SRAM1-4 / QSPI / HPM XPI & RAM）
    if fam_spec and primary.load_segments:
        f_start = int(fam_spec["flash_start"])
        f_end = int(fam_spec["flash_end"])
        ram_ranges = [(int(r[0]), int(r[1])) for r in (fam_spec.get("ram_ranges") or [])]

        bad_segs: list[str] = []
        for paddr, memsz in primary.load_segments:
            end = paddr + memsz
            in_flash = (f_start <= paddr and end <= f_end)
            in_qspi = target_family.is_stm32 and (0x90000000 <= paddr < 0xA0000000)
            in_ram = any(rs <= paddr and end <= re_ for rs, re_ in ram_ranges)
            if not (in_flash or in_qspi or in_ram):
                bad_segs.append(f"0x{paddr:08X}..0x{end:08X} ({memsz} bytes)")

        if bad_segs:
            artifact_failed = True
            items.append(
                DiagnosticItem(
                    rule_id="ART_ADDRESS_OUT_OF_RANGE",
                    domain=DiagnosticDomain.ARTIFACT_ELF,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="固件加载地址超出目标芯片合法 Flash/RAM 区间",
                    summary="ELF/HEX 的物理加载段地址落在了目标芯片合法存储器之外，烧录会报越界、No Algorithm 或校验失败。",
                    evidence=[
                        f"产物: {primary.path}",
                        f"越界段: {', '.join(bad_segs)}",
                        f"芯片合法 Flash 区间: 0x{f_start:08X}..0x{f_end:08X}",
                    ],
                    fixes=["检查链接脚本 `.ld`、Keil `.sct` 或 Options for Target -> Target -> IROM1 起始地址与大小配置。"],
                    priority=13,
                )
            )

    # 3. 产物陈旧度校验
    if primary.is_stale:
        art_t = datetime.fromtimestamp(primary.mtime).strftime("%Y-%m-%d %H:%M:%S")
        src_t = datetime.fromtimestamp(primary.newest_source_mtime).strftime("%Y-%m-%d %H:%M:%S")
        items.append(
            DiagnosticItem(
                rule_id="ART_STALE_FIRMWARE",
                domain=DiagnosticDomain.ARTIFACT_ELF,
                status=CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="当前烧录产物已陈旧（早于最新修改的源码文件）",
                summary="最近修改源码后尚未成功重新编译生成新镜像，直接烧录会烧入旧版本固件！",
                evidence=[
                    f"产物: {primary.path} (修改时间: {art_t})",
                    f"最新源码: {primary.newest_source_file} (修改时间: {src_t})",
                ],
                fixes=["先执行编译并确认 0 Error，确认产物时间戳更新后再烧录。"],
                priority=26,
            )
        )

    if not artifact_failed:
        seg_desc = ", ".join(f"0x{a:08X}({sz}B)" for a, sz in primary.load_segments[:4]) or "无"
        items.append(
            DiagnosticItem(
                rule_id="ART_INSPECT_OK",
                domain=DiagnosticDomain.ARTIFACT_ELF,
                status=CheckStatus.PASS,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title=f"已实测校验主烧录产物: {Path(primary.path).name}",
                summary=f"格式 {primary.format_type.upper()}，架构 {primary.machine or 'N/A'}，大小 {primary.size_bytes} 字节。",
                evidence=[
                    f"路径: {primary.path}",
                    f"入口点: 0x{primary.entry_point:08X}" if primary.entry_point else "入口点: N/A",
                    f"LOAD 段: {seg_desc}",
                ],
                priority=73,
            )
        )


def _check_hardware_probe(
    hw: HardwareProbeResult | None,
    target_family: TargetFamily,
    items: list[DiagnosticItem],
) -> None:
    if hw is None:
        items.append(
            DiagnosticItem(
                rule_id="HW_PROBE_NOT_RUN",
                domain=DiagnosticDomain.TARGET_CHIP,
                status=CheckStatus.SKIPPED,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="尚未执行实时只读硬件探针",
                summary="本次仅完成静态与主机侧检测；如需实测芯片 IDCODE、目标电压、读保护与 SWD/JTAG 连通性，请点击「含硬件探针诊断」。",
                evidence=["硬件探针开关未启用"],
                priority=82,
            )
        )
        return

    if not hw.executed:
        items.append(
            DiagnosticItem(
                rule_id="HW_PROBE_SKIPPED_PREREQ",
                domain=DiagnosticDomain.TARGET_CHIP,
                status=CheckStatus.WARN,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="实时只读硬件探针因前置条件不足未执行",
                summary=hw.skipped_reason,
                evidence=[hw.skipped_reason],
                fixes=["先解决上方标红的 USB 调试器或 OpenOCD 工具链缺失问题后再运行硬件探针。"],
                priority=25,
            )
        )
        return

    hw_blocking_fail = False
    # 1. 目标电压过低实证
    if hw.target_voltage_v is not None and hw.target_voltage_v < 2.0:
        hw_blocking_fail = True
        items.append(
            DiagnosticItem(
                rule_id="HW_TARGET_VOLTAGE_LOW",
                domain=DiagnosticDomain.TARGET_CHIP,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title=f"硬件探针实测目标板电压过低 ({hw.target_voltage_v:.2f} V)",
                summary="调试器 VREF 引脚测得目标板未上电或严重欠压，芯片无法响应调试命令。",
                evidence=[f"实测目标电压: {hw.target_voltage_v:.2f} V", f"使用探针: {hw.probe_vendor_used}"],
                fixes=["给目标板上电，检查电源开关/稳压芯片 3.3V 输出及调试器 VREF 脚连线。"],
                priority=9,
            )
        )

    # 2. Normal 失败但 Under Reset 成功（黄金鉴别结果！）
    if not hw.normal_connect_ok and hw.under_reset_connect_ok is True:
        hw_blocking_fail = True
        items.append(
            DiagnosticItem(
                rule_id="HW_ONLY_UNDER_RESET_OK",
                domain=DiagnosticDomain.TARGET_CHIP,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="硬件实证：物理接线完好，但芯片必须 Under Reset 才能连接！",
                summary="普通 SWD 连接失败，但拉低硬件复位（connect_assert_srst）后立刻连通！这 100% 证明问题在目标固件（关闭了 SWD 引脚、进了低功耗模式、或 H7 供电域锁死），不是电脑或线缆故障。",
                evidence=[
                    f"Normal 连接: 失败",
                    f"Under Reset 连接: 成功 (DPIDR={hw.dpidr_hex or 'OK'}, 实测芯片={hw.detected_chip_family or '已响应'})",
                ],
                fixes=[
                    "Keil：Options for Target -> Debug -> Settings -> Connect 改为 `under Reset` 后烧录。",
                    "OpenOCD：增加 `-c \"reset_config srst_only connect_assert_srst\"`（或手工按住板子复位键点烧录，开始瞬间松手）。",
                    "同时检查代码/CubeMX 是否关闭了 `SYS -> Debug -> Serial Wire`，修复后重烧即可恢复正常连接。",
                ],
                priority=8,
            )
        )

    # 3. 实测芯片型号与工程目标芯片家族不匹配
    if hw.detected_chip_family and target_family not in (TargetFamily.UNKNOWN, TargetFamily.STM32_OTHER, TargetFamily.HPM_OTHER):
        det_fam = classify_target_family(hw.detected_chip_family)
        if det_fam != TargetFamily.UNKNOWN and det_fam != target_family:
            hw_blocking_fail = True
            items.append(
                DiagnosticItem(
                    rule_id="HW_CHIP_FAMILY_MISMATCH",
                    domain=DiagnosticDomain.TARGET_CHIP,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title=f"硬件实证：实际连接的芯片 ({hw.detected_chip_family}) 与工程目标 ({target_family.value}) 不符！",
                    summary="从目标板直接读出的芯片 ID 与当前工程配置不一致，可能插错了开发板或建错了工程芯片型号。",
                    evidence=[
                        f"实测 ID: {hw.dbgmcu_dev_id_hex or hw.jtag_idcode_hex} -> {hw.detected_chip_family}",
                        f"当前工程目标家族: {target_family.value}",
                    ],
                    fixes=["核对物理板卡上的丝印型号，切换对应工程或修正 Keil Device / OpenOCD target 脚本。"],
                    priority=9,
                )
            )

    # 4. 读保护实证
    if hw.rdp_level and ("Level 1" in hw.rdp_level or "Level 2" in hw.rdp_level):
        hw_blocking_fail = True
        is_l2 = "Level 2" in hw.rdp_level
        items.append(
            DiagnosticItem(
                rule_id="HW_RDP_PROTECTED",
                domain=DiagnosticDomain.TARGET_CHIP,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title=f"硬件实证：目标芯片已开启读保护 ({hw.rdp_level})",
                summary="芯片处于永久锁死状态（不可恢复）。" if is_l2 else "芯片开启了 RDP Level 1 读保护，常规 Flash 擦写会被拒绝。",
                evidence=[f"只读寄存器解析结果: {hw.rdp_level}", f"使用探针: {hw.probe_vendor_used}"],
                fixes=(
                    ["RDP Level 2 为 ST 硬件熔断级永久锁死，无法通过 SWD 恢复，需更换 MCU。"]
                    if is_l2
                    else [
                        "注意：解除 RDP Level 1 会自动触发全片擦除，请先确认板内无需保留标定参数。",
                        "可在「6. 芯片救砖 / 硬刷 Flash」选择解除 RDP Level 1，或在 STM32CubeProgrammer 中将 RDP 改为 AA。",
                    ]
                ),
                priority=10,
            )
        )

    # 5. 整体连通成功 vs 彻底无应答（仅在无芯片级阻断 FAIL 时才发绿灯 PASS，杜绝自相矛盾）
    if hw.normal_connect_ok and not hw_blocking_fail:
        ev = [
            f"协议: {hw.protocol_used} | 探针: {hw.probe_vendor_used}",
            f"OpenOCD: {hw.openocd_used}",
        ]
        if hw.target_voltage_v is not None:
            ev.append(f"实测目标电压: {hw.target_voltage_v:.2f} V")
        if hw.dpidr_hex:
            ev.append(f"SWD DPIDR: {hw.dpidr_hex}")
        if hw.jtag_idcode_hex:
            ev.append(f"JTAG IDCODE: {hw.jtag_idcode_hex}")
        if hw.detected_chip_family:
            ev.append(f"实测芯片识别: {hw.detected_chip_family} ({hw.dbgmcu_dev_id_hex or hw.jtag_idcode_hex})")
        if hw.rdp_level:
            ev.append(f"读保护状态: {hw.rdp_level}")
        items.append(
            DiagnosticItem(
                rule_id="HW_PROBE_CONNECT_OK",
                domain=DiagnosticDomain.TARGET_CHIP,
                status=CheckStatus.PASS,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title=f"只读硬件探针成功连通目标芯片 ({hw.protocol_used})",
                summary="调试器、驱动、线缆与芯片底层调试接口通信全部正常。",
                evidence=ev,
                priority=62,
            )
        )
    elif hw.under_reset_connect_ok is not True:
        # 区分 USB 侧错误 vs 物理目标无响应边界
        raw_l = (hw.raw_output or "").lower()
        if any(k in raw_l for k in ("libusb_error", "unable to open", "no device found", "open failed")):
            items.append(
                DiagnosticItem(
                    rule_id="HW_PROBE_USB_STAGE_FAIL",
                    domain=DiagnosticDomain.USB_DRIVER,
                    status=CheckStatus.FAIL,
                    confidence=ConfidenceLevel.VERIFIED_FACT,
                    title="硬件探针在打开 USB 调试器阶段即失败（尚未到达目标芯片）",
                    summary=hw.error_summary or "OpenOCD 无法打开本机调试器 USB 接口，问题在驱动或进程占用。",
                    evidence=[line.strip() for line in hw.raw_output.splitlines() if "error" in line.lower()][:5] or [hw.raw_output[:300]],
                    fixes=["优先排查本工具给出的 USB 驱动（WinUSB/STTub30）与后台进程占用告警。"],
                    priority=10,
                )
            )
        else:
            # 严格遵守反虚假检测铁律：明确标为 UNKNOWN + BOUNDARY_HINT，列出物理排查清单
            volt_ok = (hw.target_voltage_v is not None and hw.target_voltage_v >= 2.5)
            volt_note = f"、目标板供电 ({hw.target_voltage_v:.2f} V)" if volt_ok else ""
            checklist = (
                [
                    "1. 用万用表测目标板 3.3V 与 GND，确认芯片确实已供电且无短路。",
                    "2. 检查 JTAG 五线（TMS / TCK / TDI / TDO / GND）是否接反、虚焊或松动；确认未使用仅 4 线 SWD 的 DAP-Link。",
                    "3. 检查 HPM6750 BOOT0/BOOT1 拨码（常规 XPI 为 0/0，救砖可试 ISP 模式 0/1 复位后再连）。",
                    "4. 缩短调试杜邦线长度（建议 < 15cm），避免与大电流电机线并行。",
                ]
                if hw.protocol_used == "JTAG"
                else (
                    [
                        "1. 已排除电源问题（实测 3.3V 正常）：重点检查芯片是否被旧代码锁死 SWD（注意很多金属壳 ST-Link V2 的 RST 脚是 STM8 SWIM_RST 无法复位 STM32），请将 BOOT0=1、BOOT1=0 并「断电重新上电」后在 Tab 6 取消勾选 NRST 执行擦除。",
                        "2. 核对 SWDIO 与 SWCLK 是否接反、松动或杜邦线断芯（对调两线测试不会烧板）。",
                        "3. 检查板子 NRST/RES 脚是否被外部电路或复位键卡死在 0V，及芯片 VCAP 电压是否正常（F4 约 1.2V）。",
                        "4. 换一块已知好板交叉验证调试器本体，若好板正常则高度疑似本板芯片虚焊/击穿或误锁 RDP Level 2。",
                    ]
                    if volt_ok
                    else [
                        "1. 用万用表测目标板 MCU 的 3.3V 与 GND，确认已供电且共地（GND 必须与调试器相连）。",
                        "2. 检查 SWDIO 与 SWCLK 是否接反、虚焊或杜邦线内部断芯（换一组线交叉验证）。",
                        "3. 若未接 NRST 线或 ST-Link RST 脚无效，将 BOOT0 拉高至 3.3V（BOOT1=0）断电重上电后再连，可排除固件关 SWD / H7 供电锁死。",
                        "4. 检查 NRST 引脚电压是否被外部复位电路/按键持续拉低为 0V。",
                        "5. 换一块已知正常的开发板交叉验证调试器本体是否损坏。",
                    ]
                )
            )
            ev_lines = []
            if hw.target_voltage_v is not None:
                ev_lines.append(f"实测目标板电压: {hw.target_voltage_v:.2f} V")
            ev_lines.extend(
                [line.strip() for line in hw.raw_output.splitlines() if "error" in line.lower() or "warn" in line.lower()][:5]
            )
            items.append(
                DiagnosticItem(
                    rule_id="HW_TARGET_NO_RESPONSE_BOUNDARY",
                    domain=DiagnosticDomain.TARGET_CHIP,
                    status=CheckStatus.UNKNOWN,
                    confidence=ConfidenceLevel.BOUNDARY_HINT,
                    title=f"主机、调试器{volt_note}均正常，但目标芯片无 {hw.protocol_used} 电气响应",
                    summary=(
                        f"已尝试低速普通、Under Reset"
                        + ("及 ST-Link HLA 兼容" if "st-link" in hw.probe_vendor_used.lower() else "")
                        + "模式均无 SWD/JTAG ACK。"
                        + ("目标供电已实证正常，优先排查：固件锁死 SWD 且 BOOT0 未重上电生效 / SWDIO-SWCLK 接反断线 / 芯片损坏或 RDP2。" if volt_ok else "软硬件边界说明：无法仅靠软件区分未供电 / 线接反断线 / 固件锁 SWD / 芯片损坏，请按下方排查。")
                    ),
                    evidence=ev_lines or [hw.error_summary],
                    fixes=checklist,
                    priority=16,
                )
            )


def _merge_log_matches(report: DiagnosisReport, items: list[DiagnosticItem]) -> None:
    if not report.log_raw.strip():
        return

    verified_fail_ids = {i.rule_id for i in items if i.status == CheckStatus.FAIL and i.confidence == ConfidenceLevel.VERIFIED_FACT}

    if not report.log_matches:
        # 从原始日志里提取包含 error/fatal/failed 的关键行，绝不瞎编结论
        err_lines = [
            ln.strip()[:220]
            for ln in report.log_raw.splitlines()
            if any(k in ln.lower() for k in ("error", "fail", "fatal", "cannot", "denied", "timeout", "mismatch", "unable"))
        ][:8]
        items.append(
            DiagnosticItem(
                rule_id="LOG_UNMATCHED_ERROR",
                domain=DiagnosticDomain.LOG_ERROR,
                status=CheckStatus.UNKNOWN,
                confidence=ConfidenceLevel.LOG_INFERRED,
                title="粘贴的烧录日志未命中已知错误指纹（待补充规则或人工查看）",
                summary="工具拒绝在未命中确切特征时胡乱猜测根因。请结合其他实证面板或查看下方提取的原始错误行，并可将新错误加入 `rules/flash_rules.yaml`。",
                evidence=err_lines or ["(日志中未出现明显 error/fail 关键字，请确认是否粘贴了完整报错输出)"],
                fixes=[
                    "确认粘贴的是完整报错文本（包含 `Error:` 行及其上方 5 行上下文）。",
                    "可点击「导出排障报告」发给老队员，并把该报错指纹补充到 `rules/flash_rules.yaml`。",
                ],
                priority=22,
            )
        )
        return

    for m in report.log_matches:
        summary = m.summary
        priority = m.priority
        # 交叉印证：如果日志是泛化连接失败，而实证引擎已锁定具体原因，给出显式联动说明，消除矛盾
        if m.category_tag == "target_connect_fail" and any(
            rid in verified_fail_ids
            for rid in (
                "USB_NO_DEBUGGER_FOUND",
                "PROC_DEBUGGER_OCCUPIED",
                "CFG_OPENOCD_IFACE_MISMATCH",
                "CFG_KEIL_PROBE_MISMATCH",
                "HW_ONLY_UNDER_RESET_OK",
                "HW_TARGET_VOLTAGE_LOW",
            )
        ):
            summary = f"【已由上方实证检测锁定直接根因，优先处理上方标红实证项】{summary}"
            priority = max(priority, 35)

        items.append(
            DiagnosticItem(
                rule_id=m.rule_id,
                domain=m.domain,
                status=m.severity,
                confidence=ConfidenceLevel.LOG_INFERRED,
                title=f"[日志] {m.title}",
                summary=summary,
                evidence=[f"命中日志: {ln}" for ln in m.matched_lines],
                fixes=m.fixes,
                commands=m.commands,
                priority=priority,
            )
        )


def compute_flash_verdict(report: DiagnosisReport) -> FlashVerdict:
    """根据全部诊断条目严格生成「可以烧录 / 不能烧录 / 存在风险 / 无法确认」总判定。

    反虚假判定原则：
    - 有任何 FAIL -> 必然判定「不能烧录」，并直接点出最高优先级阻断原因。
    - 无 FAIL 但未接入任何 USB 调试器 -> 判定「暂不能烧录（未插调试器）」，绝不误报“可直接烧录”。
    - 无 FAIL 但有 UNKNOWN（如物理边界无应答/探针故障/未命中日志）-> 判定「无法确认能否烧录」。
    - 无 FAIL/UNKNOWN 但有 WARN -> 判定「预计可以烧录，但存在风险预警」。
    - 全无异常 -> 判定「可以烧录」，并明确区分是否经过只读硬件探针实板连通验证。
    """
    items = report.items
    fails = [i for i in items if i.status == CheckStatus.FAIL]
    unknowns = [i for i in items if i.status == CheckStatus.UNKNOWN]
    warns = [i for i in items if i.status == CheckStatus.WARN]
    by_id = {i.rule_id: i for i in items}

    hw_ok = "HW_PROBE_CONNECT_OK" in by_id
    hw_executed = bool(report.hw_probe and report.hw_probe.executed)
    proj_selected = bool(report.project and report.project.exists)
    base_scope = "已实证范围：本机工具链 + USB/驱动 + 进程占口" + (" + 工程静态配置" if proj_selected else "")
    if hw_ok:
        scope = base_scope + " + 只读硬件探针（板端芯片已响应）"
    elif hw_executed:
        v_str = (
            f"实测电压 {report.hw_probe.target_voltage_v:.2f}V，"
            if (report.hw_probe and report.hw_probe.target_voltage_v is not None)
            else ""
        )
        scope = base_scope + f" + 只读硬件探针（已执行，{v_str}目标芯片未正常响应）"
    else:
        scope = base_scope + "（板端物理接线未执行硬件探针）"

    if fails:
        top = fails[0]
        extra = f"（另有 {len(fails) - 1} 项阻断问题）" if len(fails) > 1 else ""
        return FlashVerdict(
            level=VerdictLevel.CANNOT_FLASH,
            badge="不能烧录",
            reason=f"首要阻断原因：{top.title}{extra}",
            evidence_scope=scope,
        )

    if unknowns:
        top = unknowns[0]
        return FlashVerdict(
            level=VerdictLevel.UNCERTAIN,
            badge="无法确认能否烧录（待核实）",
            reason=f"存在待排查项：{top.title}",
            evidence_scope=scope,
        )

    if "USB_NO_DEBUGGER_FOUND" in by_id:
        other_warns = [w for w in warns if w.rule_id != "USB_NO_DEBUGGER_FOUND"]
        extra = f"；同时有 {len(other_warns)} 项配置/环境预警" if other_warns else ""
        return FlashVerdict(
            level=VerdictLevel.CAN_FLASH_WARN,
            badge="暂不能烧录（未插调试器）",
            reason=f"电脑环境与已检配置未发现阻断错误，但当前未检测到 USB 调试器，插上调试器后方可烧录{extra}",
            evidence_scope=scope,
        )

    if warns:
        top = warns[0]
        extra = f"（共 {len(warns)} 项预警）" if len(warns) > 1 else ""
        return FlashVerdict(
            level=VerdictLevel.CAN_FLASH_WARN,
            badge="预计可以烧录（存在风险预警）",
            reason=f"未发现硬阻断，但需留意：{top.title}{extra}",
            evidence_scope=scope,
        )

    if hw_ok:
        return FlashVerdict(
            level=VerdictLevel.CAN_FLASH,
            badge="可以烧录（全链路实证通过）",
            reason="主机环境、调试器驱动、进程端口" + ("、工程配置" if proj_selected else "") + "与只读硬件探针（芯片响应）全部正常。",
            evidence_scope=scope,
        )

    # 反虚假检测红线：未选择有效工程且未跑硬件探针时，绝不亮绿灯宣称「可以烧录（工程静态配置全部通过）」
    if not proj_selected:
        return FlashVerdict(
            level=VerdictLevel.UNCERTAIN,
            badge="仅主机正常（未选工程/未测板端）",
            reason="本机调试器驱动与后台进程正常，但尚未选择工程目录也未运行硬件探针，无法确认具体工程配置与芯片状态能否烧录。",
            evidence_scope=scope,
        )

    return FlashVerdict(
        level=VerdictLevel.CAN_FLASH,
        badge="可以烧录（主机与配置就绪）",
        reason="主机工具链、在位调试器驱动、进程端口及工程静态配置全部通过；如需确认板端物理连线与芯片状态，可点「含硬件探针诊断」。",
        evidence_scope=scope,
    )


def run_full_diagnosis(
    project_dir: str = "",
    log_text: str = "",
    run_hw_probe: bool = False,
    mode_override: str = "AUTO",
    rules: RulesDatabase | None = None,
    progress_cb: Callable[[int, str], None] | None = None,
    # 允许单测注入快照以保证确定性测试
    _env_override: EnvSnapshot | None = None,
    _usb_override: UsbSnapshot | None = None,
    _proc_override: ProcessSnapshot | None = None,
    _hw_override: HardwareProbeResult | None = None,
) -> DiagnosisReport:
    """执行完整的多维交叉印证诊断，并通过 progress_cb 汇报真实分阶段进度。"""

    def _emit(pct: int, text: str) -> None:
        if progress_cb is not None:
            progress_cb(pct, text)

    _emit(5, "1/7 加载外部规则库与芯片知识库...")
    db = rules if rules is not None else load_rules()

    _emit(18, "2/7 扫描工程配置与二进制 ELF 镜像...")
    project = scan_project(project_dir) if project_dir else ProjectSnapshot(root_dir="", exists=False)
    proj_kind, target_family, effective_proto = _apply_mode_override(project, mode_override)

    # 提取工程里可能出现过的 openocd 路径作为环境探测补充线索
    extra_ocd_hints: list[str] = []
    if project.cmake:
        for _, _, hp in project.cmake.hardcoded_paths:
            if "openocd" in hp.lower():
                extra_ocd_hints.append(hp)

    _emit(35, "3/7 只读枚举本机 USB 调试器与真实驱动状态...")
    usb = _usb_override if _usb_override is not None else probe_usb_devices(db)

    _emit(50, "4/7 检测后台调试进程与 3333/4444/6666/2331 端口占用...")
    proc = _proc_override if _proc_override is not None else probe_processes_and_ports()

    _emit(65, "5/7 探测本机 OpenOCD 变体、Keil Pack 与交叉编译器...")
    env = _env_override if _env_override is not None else probe_environment(extra_ocd_hints)

    hw_result: HardwareProbeResult | None = _hw_override
    if run_hw_probe and hw_result is None:
        _emit(78, "6/7 正在执行只读低速硬件探针（SWD / JTAG）...")
        hw_result = run_readonly_hardware_probe(project, env, usb, db, force_family=target_family)
    else:
        _emit(78, "6/7 硬件探针未启用（纯静态与主机体检）...")

    _emit(90, "7/7 执行报错日志指纹匹配与跨维度交叉印证...")
    log_matches = analyze_flash_log(log_text, db, target_family=target_family)
    report = DiagnosisReport(
        project_dir=project.root_dir if project.exists else project_dir,
        mode_override=mode_override,
        effective_kind=proj_kind,
        effective_family=target_family,
        effective_protocol=effective_proto,
        project=project,
        env=env,
        usb=usb,
        process=proc,
        hw_probe=hw_result,
        log_raw=log_text,
        log_matches=log_matches,
    )

    items: list[DiagnosticItem] = []
    if db.load_error:
        items.append(
            DiagnosticItem(
                rule_id="RULES_LOAD_ERROR",
                domain=DiagnosticDomain.HOST_ENV,
                status=CheckStatus.FAIL,
                confidence=ConfidenceLevel.VERIFIED_FACT,
                title="外部规则库加载失败",
                summary=db.load_error,
                evidence=[str(db.rules_path)],
                fixes=["检查 `rules/flash_rules.yaml` 是否存在且 YAML 语法合法。"],
                priority=5,
            )
        )

    has_err_log = bool(log_text.strip())
    _check_host_and_paths(project, project_dir, env, items)
    _check_usb_and_drivers(usb, proj_kind, target_family, has_err_log, items)
    _check_processes_and_ports(proc, proj_kind, has_err_log, items)
    _check_toolchains(env, project, proj_kind, target_family, items)
    _check_project_configs(project, usb, proj_kind, target_family, items)
    _check_artifacts(project, target_family, db, items)
    _check_hardware_probe(hw_result, target_family, items)
    _merge_log_matches(report, items)

    items.sort(key=lambda it: (_STATUS_SORT_ORDER[it.status], it.priority, it.rule_id))
    report.items = items
    report.verdict = compute_flash_verdict(report)
    _emit(100, f"诊断完成：{report.verdict.badge}")
    return report
