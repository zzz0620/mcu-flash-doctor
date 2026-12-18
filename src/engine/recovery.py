"""芯片锁死救砖与强连硬写入 Flash 引擎（高危写操作，须经用户显式二次确认）。

安全防线：
1. 固件白名单 (.elf/.axf/.hex/.bin) + 禁止 0 字节 + ELF 架构核验 + ELF/HEX/BIN 地址区间核验。
2. OpenOCD Tcl 字符串完整转义（防方括号/美元符/引号引起崩溃或命令注入）。
3. HPM 板级 cfg 路径穿越校验（强制位于 hpm_openocd_dir 内部且文件实存）。
4. 真实超时杀进程树与主动取消，杜绝阻塞卡死和残留僵尸 openocd.exe。
"""

from __future__ import annotations

import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable

from ..analyzers.elf_inspector import inspect_artifact
from ..models import (
    EnvSnapshot,
    OpenOcdInstallation,
    ProbeVendor,
    TargetFamily,
    UsbDebugDevice,
    UsbSnapshot,
)
from ..probes import decode_console_bytes
from ..rules_loader import RulesDatabase
from .runner import kill_process_tree

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_ALLOWED_FW_FORMATS = {"elf", "axf", "hex", "bin"}


class RecoveryAction(str, Enum):
    MASS_ERASE = "MASS_ERASE"              # 强连全片擦除（HPM 为擦除 XPI 启动区）
    UNLOCK_RDP1 = "UNLOCK_RDP1"            # 解除 STM32 RDP Level 1 / WRP（自动触发全擦）
    FORCE_FLASH = "FORCE_FLASH"            # 强连 + 硬写入指定新固件 (.elf/.hex/.bin)


@dataclass
class RecoveryPlan:
    ready: bool
    block_reason: str = ""
    family: TargetFamily = TargetFamily.UNKNOWN
    action: RecoveryAction = RecoveryAction.MASS_ERASE
    openocd_exe: str = ""
    probe_name: str = ""
    command_args: list[str] = field(default_factory=list)
    command_preview: str = ""
    pre_steps: list[str] = field(default_factory=list)
    post_steps: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class RecoveryRunResult:
    plan: RecoveryPlan
    success: bool
    return_code: int
    output: str
    timed_out: bool = False
    cancelled: bool = False


_STM32_OPENOCD_MAP: dict[TargetFamily, tuple[str, str]] = {
    TargetFamily.STM32F1: ("target/stm32f1x.cfg", "stm32f1x"),
    TargetFamily.STM32F4: ("target/stm32f4x.cfg", "stm32f4x"),
    TargetFamily.STM32G4: ("target/stm32g4x.cfg", "stm32l4x"),
    TargetFamily.STM32H7: ("target/stm32h7x.cfg", "stm32h7x"),
}


def _escape_tcl_arg(value: str) -> str:
    """对嵌入 OpenOCD Tcl 双引号内的路径做安全转义，避免 [ ] $ " \\ ; 等触发求值或注入。"""
    out = value.replace("\\", "/")
    for ch in ("\\", '"', "$", "[", "]", "{", "}", ";"):
        out = out.replace(ch, f"\\{ch}")
    return out


def _pick_stm32_openocd(env: EnvSnapshot) -> OpenOcdInstallation | None:
    """优先选本机标准 STM32 OpenOCD，本机未装时自动兜底使用随工具内置的标准 STM32 OpenOCD。"""
    cands = [o for o in env.openocd_installs if o.supports_stm32 and o.scripts_dir]
    if not cands:
        return None
    cands.sort(
        key=lambda o: (
            1 if o.is_bundled else 0,
            0 if o.in_path else 1,
            o.path_priority if o.path_priority >= 0 else 999,
        )
    )
    return cands[0]


def _pick_hpm_openocd(env: EnvSnapshot) -> OpenOcdInstallation | None:
    cands = [o for o in env.openocd_installs if o.supports_hpm and o.hpm_openocd_dir]
    return cands[0] if cands else None


def _pick_probe(usb: UsbSnapshot, need_jtag: bool) -> UsbDebugDevice | None:
    healthy = [d for d in usb.devices if d.problem_code == 0]
    pool = healthy if healthy else usb.devices
    if need_jtag:
        for v in (ProbeVendor.FTDI_JTAG, ProbeVendor.JLINK, ProbeVendor.CMSIS_DAP):
            for d in pool:
                if d.vendor == v and d.supports_jtag:
                    return d
        return None
    for v in (ProbeVendor.STLINK, ProbeVendor.CMSIS_DAP, ProbeVendor.JLINK):
        for d in pool:
            if d.vendor == v and d.supports_swd:
                return d
    return None


def _format_cmd_preview(args: list[str]) -> str:
    return subprocess.list2cmdline(args)


def _segment_in_family_range(
    paddr: int, memsz: int, family: TargetFamily, fam_spec: dict
) -> bool:
    end = paddr + memsz
    f_start = int(fam_spec["flash_start"])
    f_end = int(fam_spec["flash_end"])
    ram_ranges = [(int(r[0]), int(r[1])) for r in (fam_spec.get("ram_ranges") or [])]
    in_flash = (f_start <= paddr and end <= f_end)
    in_qspi = family.is_stm32 and (0x90000000 <= paddr < 0xA0000000)
    in_ram = any(rs <= paddr and end <= re_ for rs, re_ in ram_ranges)
    return in_flash or in_qspi or in_ram


def build_recovery_plan(
    family: TargetFamily | str,
    action: RecoveryAction | str,
    env: EnvSnapshot,
    usb: UsbSnapshot,
    rules: RulesDatabase,
    firmware_path: str = "",
    bin_base_addr: str = "",
    use_hw_nrst: bool = True,
    hpm_board_cfg: str = "boards/hpm6750evk2.cfg",
    stlink_hla_mode: bool = False,
) -> RecoveryPlan:
    """构建并前置校验救砖/硬写入计划（含架构/地址防呆闸门、路径穿越与驱动兼容性拦截）。"""
    family = family if isinstance(family, TargetFamily) else TargetFamily(str(family))
    action = action if isinstance(action, RecoveryAction) else RecoveryAction(str(action))

    if family in (TargetFamily.UNKNOWN, TargetFamily.STM32_OTHER, TargetFamily.HPM_OTHER):
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason="高危救砖/硬写入必须明确指定具体芯片系列（STM32F1 / STM32F4 / STM32G4 / STM32H7 / HPM6750），拒绝模糊型号操作。",
        )

    if not usb.probe_ok:
        return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"USB 调试器枚举失败: {usb.probe_error}")
    if not usb.devices:
        return RecoveryPlan(ready=False, family=family, action=action, block_reason="当前未检测到任何已接入的 USB 调试器，请先插好调试器。")

    fw_escaped_path = ""
    bin_offset_token = ""
    if action == RecoveryAction.FORCE_FLASH:
        if not firmware_path.strip():
            return RecoveryPlan(ready=False, family=family, action=action, block_reason="硬写入模式必须先选择要刷入的新固件文件（.elf / .hex / .bin）。")
        fp = Path(firmware_path.strip())
        if not fp.is_file():
            return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"所选固件文件不存在: {fp}")

        art = inspect_artifact(fp)
        if art.format_type not in _ALLOWED_FW_FORMATS:
            return RecoveryPlan(
                ready=False,
                family=family,
                action=action,
                block_reason=f"不支持的固件后缀 `.{art.format_type}`，硬写入仅允许 .elf / .axf / .hex / .bin。",
            )
        if art.size_bytes <= 0:
            return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"固件文件为 0 字节，拒绝写入空文件: {fp.name}")
        if art.parse_error:
            return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"固件解析失败，拒绝写入损坏文件: {art.parse_error}")

        fam_spec = rules.flash_ranges.get(family.value)
        if fam_spec and art.machine:
            expected_arch = fam_spec.get("arch", "")
            if expected_arch and art.machine != expected_arch:
                return RecoveryPlan(
                    ready=False,
                    family=family,
                    action=action,
                    block_reason=f"架构防呆拦截！固件为 {art.machine}，但目标芯片 {family.value} 要求 {expected_arch}，已拒绝硬写入。",
                )

        # 对 ELF/AXF/HEX 校验所有烧录段均落在目标芯片合法区间（拦截 STM32 HEX 误刷 HPM6750 等跨平台事故）
        if fam_spec and art.format_type in ("elf", "axf", "hex"):
            if not art.load_segments:
                return RecoveryPlan(ready=False, family=family, action=action, block_reason="固件中未解析到任何可写入的数据段，已拒绝硬写入。")
            bad = [
                f"0x{pa:08X}..0x{pa + sz:08X}"
                for pa, sz in art.load_segments
                if not _segment_in_family_range(pa, sz, family, fam_spec)
            ]
            if bad:
                return RecoveryPlan(
                    ready=False,
                    family=family,
                    action=action,
                    block_reason=(
                        f"地址防呆拦截！固件数据段 {', '.join(bad[:3])} 超出 {family.value} 合法存储区间"
                        f"（Flash: 0x{int(fam_spec['flash_start']):08X}..0x{int(fam_spec['flash_end']):08X}），已拒绝硬写入。"
                    ),
                )

        if art.format_type == "bin":
            default_addr = "0x80000000" if family.is_hpm else "0x08000000"
            addr_str = (bin_base_addr.strip() or default_addr)
            if not re.fullmatch(r"0x[0-9a-fA-F]{6,8}", addr_str):
                return RecoveryPlan(
                    ready=False,
                    family=family,
                    action=action,
                    block_reason=f"`.bin` 烧录基址格式无效: `{addr_str}`（应为十六进制如 `0x08000000` 或 `0x80000000`）。",
                )
            addr_val = int(addr_str, 16)
            if fam_spec and not (int(fam_spec["flash_start"]) <= addr_val < int(fam_spec["flash_end"])):
                return RecoveryPlan(
                    ready=False,
                    family=family,
                    action=action,
                    block_reason=(
                        f"`.bin` 基址 `0x{addr_val:08X}` 不在 {family.value} 合法 Flash 区间 "
                        f"`0x{int(fam_spec['flash_start']):08X}..0x{int(fam_spec['flash_end']):08X}` 内，已拒绝硬写入。"
                    ),
                )
            bin_offset_token = f" 0x{addr_val:08X}"

        resolved_str = str(fp.resolve())
        if any(ord(c) < 32 for c in resolved_str):
            return RecoveryPlan(ready=False, family=family, action=action, block_reason="固件路径包含非法控制字符，拒绝执行。")
        fw_escaped_path = _escape_tcl_arg(resolved_str)

    if family.is_hpm:
        return _build_hpm_recovery_plan(family, action, env, usb, fw_escaped_path, bin_offset_token, hpm_board_cfg)
    return _build_stm32_recovery_plan(
        family, action, env, usb, fw_escaped_path, bin_offset_token, use_hw_nrst, stlink_hla_mode
    )


def _build_stm32_recovery_plan(
    family: TargetFamily,
    action: RecoveryAction,
    env: EnvSnapshot,
    usb: UsbSnapshot,
    fw_escaped_path: str,
    bin_offset_token: str,
    use_hw_nrst: bool,
    stlink_hla_mode: bool = False,
) -> RecoveryPlan:
    ocd = _pick_stm32_openocd(env)
    if not ocd:
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason="本机未找到包含 target/stm32*.cfg 的标准 OpenOCD（先楫裁剪版不可用于 STM32 救砖）。",
        )

    probe = _pick_probe(usb, need_jtag=False)
    if not probe:
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason="未找到支持 SWD 的调试器（需要 ST-Link / DAP-Link / J-Link）。",
        )
    if probe.problem_code != 0:
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason=f"调试器 {probe.name} 驱动状态异常 ({probe.problem_desc})，请先修复驱动。",
        )

    if probe.vendor == ProbeVendor.STLINK:
        if stlink_hla_mode and (Path(ocd.scripts_dir) / "interface/stlink-hla.cfg").is_file():
            iface_cfg = "interface/stlink-hla.cfg"
        else:
            iface_cfg = "interface/stlink.cfg"
        transport_args = ["-c", "transport select swd"]
    elif probe.vendor == ProbeVendor.CMSIS_DAP:
        iface_cfg = "interface/cmsis-dap.cfg"
        transport_args = ["-c", "transport select swd"]
    elif probe.vendor == ProbeVendor.JLINK:
        iface_cfg = "interface/jlink.cfg"
        transport_args = ["-c", "transport select swd"]
    else:
        return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"暂不支持通过 {probe.vendor.value} 执行 STM32 救砖。")

    target_cfg, drv = _STM32_OPENOCD_MAP[family]
    scripts_root = Path(ocd.scripts_dir)
    if not (scripts_root / iface_cfg).is_file():
        return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"OpenOCD 脚本目录缺少 `{iface_cfg}`。")
    if not (scripts_root / target_cfg).is_file():
        return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"OpenOCD 脚本目录缺少 `{target_cfg}`。")

    reset_cmd = "reset_config srst_only connect_assert_srst" if use_hw_nrst else "reset_config none separate"

    pre_steps: list[str] = []
    post_steps: list[str] = []
    warnings: list[str] = []

    if use_hw_nrst:
        pre_steps.append("请确认调试器的 NRST/RST 引脚已物理连接到目标板 NRST 脚（5 线连接）。")
        pre_steps.append("如果未接 NRST 线，请取消勾选「使用硬件复位 NRST」，并改用手动按住复位键或拉高 BOOT0。")
    else:
        pre_steps.append("无 NRST 线救砖方式 A（推荐）：将目标板 BOOT0 跳帽拉高至 3.3V 后重新上电，再点执行。")
        pre_steps.append("无 NRST 线救砖方式 B：左手按住板子复位按键不放，右手点击执行，约 0.5 秒后松开复位键。")

    if action == RecoveryAction.MASS_ERASE:
        tcl_ops = f"init; reset halt; {drv} mass_erase 0; reset run; shutdown"
        post_steps.append("全片擦除完成后，原锁死 SWD 的固件已被清除；若拉高了 BOOT0，请把 BOOT0 恢复拉低至 GND 后重新上电，即可正常烧录。")
    elif action == RecoveryAction.UNLOCK_RDP1:
        tcl_ops = f"init; reset halt; {drv} unlock 0; reset run; shutdown"
        warnings.append("解除 RDP Level 1 会触发芯片硬件自动全片擦除；注意：若芯片已被熔断为 RDP Level 2 (0xCC)，此操作无法生效。")
        post_steps.append("【关键】解除读保护后，必须对目标板「彻底断电再重新上电（冷重启）」，Option Bytes 才会生效！")
        post_steps.append("冷重启后即可正常刷入新固件。")
    else:  # FORCE_FLASH
        tcl_ops = f'init; reset halt; program "{fw_escaped_path}"{bin_offset_token} verify reset exit'
        warnings.append("若目标芯片开启了 RDP Level 1 读保护，请先执行「解除 RDP Level 1」并冷重启，再执行硬写入。")
        post_steps.append("硬写入校验通过！若刚才拉高了 BOOT0，请改回 BOOT0=0 后按复位键运行新固件。")
        post_steps.append("同时请确保你刷入的新固件在 CubeMX 中已开启 `SYS -> Debug -> Serial Wire`，避免再次自锁。")

    cmd_args = [
        ocd.executable,
        "-s", ocd.scripts_dir,
        "-f", iface_cfg,
        *transport_args,
        "-c", "set CPUTAPID 0",
        "-f", target_cfg,
        "-c", "adapter speed 200",
        "-c", reset_cmd,
        "-c", tcl_ops,
    ]
    return RecoveryPlan(
        ready=True,
        family=family,
        action=action,
        openocd_exe=ocd.executable,
        probe_name=probe.name,
        command_args=cmd_args,
        command_preview=_format_cmd_preview(cmd_args),
        pre_steps=pre_steps,
        post_steps=post_steps,
        warnings=warnings,
    )


def _build_hpm_recovery_plan(
    family: TargetFamily,
    action: RecoveryAction,
    env: EnvSnapshot,
    usb: UsbSnapshot,
    fw_escaped_path: str,
    bin_offset_token: str,
    hpm_board_cfg: str,
) -> RecoveryPlan:
    if action == RecoveryAction.UNLOCK_RDP1:
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason="「解除 RDP Level 1 读保护」仅适用于 STM32；先楫 HPM6750 请使用「ISP 拨码 + 擦除 XPI 启动区」或「硬写入新固件」。",
        )

    ocd = _pick_hpm_openocd(env)
    if not ocd:
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason="未找到先楫定制版 OpenOCD 及 `hpm_sdk/boards/openocd` 脚本目录，无法对 HPM6750 执行救砖。",
        )

    probe = _pick_probe(usb, need_jtag=True)
    if not probe:
        if any(d.vendor == ProbeVendor.STLINK for d in usb.devices):
            return RecoveryPlan(
                ready=False,
                family=family,
                action=action,
                block_reason="当前仅接入了 ST-Link；HPM6750 为 RISC-V JTAG 接口，不支持 ST-Link，请换用 FT2232 或支持完整 JTAG 的 DAP-Link/J-Link。",
            )
        return RecoveryPlan(ready=False, family=family, action=action, block_reason="未检测到支持 JTAG 的调试器（FT2232 / 完整 JTAG DAP-Link / J-Link）。")

    if probe.problem_code != 0:
        return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"调试器 {probe.name} 驱动状态异常 ({probe.problem_desc})。")

    warnings: list[str] = []
    if probe.vendor == ProbeVendor.FTDI_JTAG:
        probe_cfg = "probes/ft2232.cfg"
        if "winusb" not in probe.service.lower():
            return RecoveryPlan(
                ready=False,
                family=family,
                action=action,
                block_reason=f"FT2232 当前驱动为 `{probe.service}` 而非 `WinUSB`，请先用 Zadig 将 Interface 0 替换为 WinUSB。",
            )
    elif probe.vendor == ProbeVendor.CMSIS_DAP:
        probe_cfg = "probes/cmsis_dap.cfg"
        warnings.append("使用 DAP-Link 救砖 HPM6750 必须确认物理连接了完整 JTAG 五线（TMS/TCK/TDI/TDO/GND）。")
    elif probe.vendor == ProbeVendor.JLINK:
        probe_cfg = "probes/jlink.cfg"
    else:
        return RecoveryPlan(ready=False, family=family, action=action, block_reason=f"暂不支持通过 {probe.vendor.value} 救砖 HPM6750。")

    # 严格防路径穿越校验：禁止绝对路径、禁止 ..、必须以 .cfg 结尾且 resolve 后位于 hpm_openocd_dir 内部
    board_cfg = (hpm_board_cfg.strip() or "boards/hpm6750evk2.cfg").replace("\\", "/")
    board_rel = Path(board_cfg)
    if board_rel.is_absolute() or ".." in board_rel.parts or not board_cfg.lower().endswith(".cfg"):
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason=f"非法 HPM 板级配置路径 `{hpm_board_cfg}`：仅允许填写先楫脚本目录下的相对 `.cfg` 路径（如 `boards/hpm6750evk2.cfg`）。",
        )
    hpm_root = Path(ocd.hpm_openocd_dir).resolve()
    board_abs = (hpm_root / board_rel).resolve()
    try:
        inside = board_abs.is_relative_to(hpm_root)
    except AttributeError:
        inside = str(board_abs).lower().startswith(str(hpm_root).lower())
    if not inside or not board_abs.is_file():
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason=f"先楫脚本目录中找不到合法的板级文件 `{board_cfg}`（包含 XPI NOR Flash 定义）。",
        )

    soc_cfg = "soc/hpm6750-single-core.cfg"
    if not (hpm_root / probe_cfg).is_file() or not (hpm_root / soc_cfg).is_file():
        return RecoveryPlan(
            ready=False,
            family=family,
            action=action,
            block_reason=f"先楫脚本目录缺少 `{probe_cfg}` 或 `{soc_cfg}`。",
        )

    pre_steps = [
        "【关键】请先将 HPM6750 开发板拨码切至 ISP 模式（BOOT0=0, BOOT1=1），然后按一次板子 RESET 复位键阻止坏固件自启。",
        "确认 JTAG 连线牢固且目标板 3.3V 供电正常。",
    ]
    post_steps = [
        "操作完成后，将拨码切回正常 XPI NOR Flash 启动模式（BOOT0=0, BOOT1=0）并按复位键生效。",
    ]

    if action == RecoveryAction.MASS_ERASE:
        tcl_ops = "init; reset halt; flash probe 0; flash erase_sector 0 0 15; shutdown"
        warnings.append("为避免 16MB 片外 XPI NOR 全擦耗时过长，此处擦除前 16 个扇区以清除坏固件启动头，擦完即可恢复正常启动与烧录。")
    else:
        tcl_ops = f'init; reset halt; program "{fw_escaped_path}"{bin_offset_token} verify reset exit'

    cmd_args = [
        ocd.executable,
        "-s", ocd.hpm_openocd_dir,
        "-f", probe_cfg,
        "-f", soc_cfg,
        "-f", board_cfg,
        "-c", "adapter speed 500",
        "-c", tcl_ops,
    ]
    return RecoveryPlan(
        ready=True,
        family=family,
        action=action,
        openocd_exe=ocd.executable,
        probe_name=probe.name,
        command_args=cmd_args,
        command_preview=_format_cmd_preview(cmd_args),
        pre_steps=pre_steps,
        post_steps=post_steps,
        warnings=warnings,
    )


def execute_recovery_plan(
    plan: RecoveryPlan,
    timeout_sec: float = 45.0,
    on_line: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    on_process_started: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> RecoveryRunResult:
    """实际执行已确认的救砖/硬写入计划，支持真实超时杀进程树与主动取消。"""
    if not plan.ready or not plan.command_args:
        msg = f"[拒绝执行] 计划未就绪: {plan.block_reason}"
        if on_line:
            on_line(msg)
        return RecoveryRunResult(plan=plan, success=False, return_code=-1, output=msg)

    lines: list[str] = []
    try:
        proc: subprocess.Popen[bytes] = subprocess.Popen(
            plan.command_args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=_CREATE_NO_WINDOW,
        )
    except Exception as exc:
        msg = f"[启动失败] 无法启动 OpenOCD: {exc}"
        if on_line:
            on_line(msg)
        return RecoveryRunResult(plan=plan, success=False, return_code=-1, output=msg)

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
        msg = f"[超时终止] 救砖命令超过 {timeout_sec:.0f}s 未结束（常见于未接 NRST 线却启用了 srst_only，或芯片无响应）。"
        lines.append(msg)
        if on_line:
            on_line(msg)
    elif cancelled:
        msg = "[已取消] 用户中止了救砖/硬写入操作。"
        lines.append(msg)
        if on_line:
            on_line(msg)

    rc = proc.returncode if proc.returncode is not None else -1
    out_text = "\n".join(lines)
    success = (rc == 0 and not timed_out and not cancelled)
    # 对 FORCE_FLASH 额外校验：若退出码为 0 但出现显式 Error 或无写入/校验完成特征，不误报成功
    if success and plan.action == RecoveryAction.FORCE_FLASH:
        out_l = out_text.lower()
        if "error:" in out_l and "verified ok" not in out_l and "programming finished" not in out_l:
            success = False

    return RecoveryRunResult(
        plan=plan,
        success=success,
        return_code=(-1 if (timed_out or cancelled) and rc == 0 else rc),
        output=out_text,
        timed_out=timed_out,
        cancelled=cancelled,
    )
