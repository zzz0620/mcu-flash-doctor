"""只读硬件探针（STM32 SWD Normal+UnderReset 双阶段探测 / HPM6750 RISC-V JTAG 探测）。

安全铁律：
- 仅执行 init / mdw（只读寄存器）/ shutdown，绝不执行 erase / program / unlock / mass_erase。
- 严格根据目标平台（STM32 vs HPM6750）选择匹配的 OpenOCD 变体与调试器，绝不拿 HPM 裁剪版 OpenOCD 探测 STM32，
  也不拿 ST-Link 探测 HPM6750。
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from ..models import (
    EnvSnapshot,
    HardwareProbeResult,
    OpenOcdInstallation,
    ProbeVendor,
    ProjectSnapshot,
    TargetFamily,
    UsbDebugDevice,
    UsbSnapshot,
)
from ..rules_loader import RulesDatabase
from . import decode_console_bytes

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

_STM32_TARGET_CFG_MAP = {
    TargetFamily.STM32F1: "target/stm32f1x.cfg",
    TargetFamily.STM32F4: "target/stm32f4x.cfg",
    TargetFamily.STM32G4: "target/stm32g4x.cfg",
    TargetFamily.STM32H7: "target/stm32h7x.cfg",
    TargetFamily.STM32_OTHER: "target/stm32f4x.cfg",
}

_VOLTAGE_RE = re.compile(r"Target voltage:\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
_DPIDR_RE = re.compile(r"(?:SWD\s+)?DPIDR\s+(0x[0-9a-fA-F]+)", re.IGNORECASE)
_JTAG_ID_RE = re.compile(r"JTAG tap:.*?idcode\s+(0x[0-9a-fA-F]+)|expected 1 of .*?:\s+(0x[0-9a-fA-F]+)", re.IGNORECASE)
_MDW_RE = re.compile(r"0x[0-9a-fA-F]+:\s+([0-9a-fA-F]{8})")


def _run_openocd(cmd: list[str], timeout: float = 8.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = (decode_console_bytes(proc.stdout or b"") + "\n" + decode_console_bytes(proc.stderr or b"")).strip()
        return proc.returncode, out
    except subprocess.TimeoutExpired as exc:
        partial = ""
        if exc.stdout:
            partial += decode_console_bytes(exc.stdout) if isinstance(exc.stdout, bytes) else str(exc.stdout)
        if exc.stderr:
            partial += "\n" + (decode_console_bytes(exc.stderr) if isinstance(exc.stderr, bytes) else str(exc.stderr))
        return -1, f"[TIMEOUT after {timeout}s]\n{partial}".strip()
    except Exception as exc:
        return -2, f"[EXEC_ERROR] {exc}"


def _pick_stm32_openocd(env: EnvSnapshot) -> OpenOcdInstallation | None:
    """优先选本机已装的标准 STM32 OpenOCD，若本机未装则无缝兜底使用工具内置 OpenOCD。"""
    stm_list = [o for o in env.openocd_installs if o.supports_stm32 and o.scripts_dir]
    if not stm_list:
        return None
    stm_list.sort(
        key=lambda x: (
            1 if x.is_bundled else 0,
            0 if x.in_path else 1,
            x.path_priority if x.path_priority >= 0 else 999,
        )
    )
    return stm_list[0]


def _pick_hpm_openocd(env: EnvSnapshot) -> OpenOcdInstallation | None:
    hpm_list = [o for o in env.openocd_installs if o.supports_hpm and o.hpm_openocd_dir]
    if not hpm_list:
        return None
    return hpm_list[0]


def _pick_usb_probe(usb: UsbSnapshot, need_protocol: str) -> UsbDebugDevice | None:
    healthy = [d for d in usb.devices if d.problem_code == 0]
    pool = healthy if healthy else usb.devices
    if need_protocol == "JTAG":
        for v in (ProbeVendor.FTDI_JTAG, ProbeVendor.JLINK, ProbeVendor.CMSIS_DAP):
            for d in pool:
                if d.vendor == v and d.supports_jtag:
                    return d
        return None
    # SWD (STM32)
    for v in (ProbeVendor.STLINK, ProbeVendor.CMSIS_DAP, ProbeVendor.JLINK):
        for d in pool:
            if d.vendor == v and d.supports_swd:
                return d
    return None


def _parse_stm32_output(raw: str, rules: RulesDatabase, result: HardwareProbeResult, dbgmcu_addr: str) -> None:
    vm = _VOLTAGE_RE.search(raw)
    if vm:
        try:
            result.target_voltage_v = float(vm.group(1))
        except ValueError:
            pass
    dm = _DPIDR_RE.search(raw)
    if dm:
        result.dpidr_hex = dm.group(1).lower()

    # 解析 mdw 输出的 DBGMCU_IDCODE（低 12 位为 DEV_ID）
    addr_hex_body = dbgmcu_addr.lower().removeprefix("0x")
    for line in raw.splitlines():
        if addr_hex_body in line.lower():
            m = _MDW_RE.search(line)
            if m:
                val = int(m.group(1), 16)
                dev_id = val & 0x0FFF
                dev_hex = f"0x{dev_id:03x}"
                result.dbgmcu_dev_id_hex = dev_hex
                result.detected_chip_family = rules.stm32_dev_ids.get(dev_hex, f"未知 STM32 DEV_ID ({dev_hex})")
                break

    # 简单解析读保护状态（仅基于只读寄存器或 OpenOCD 显式输出）
    raw_l = raw.lower()
    if "device is protected" in raw_l or "readout protection" in raw_l or "rdp" in raw_l and "level 1" in raw_l:
        result.rdp_level = "Level 1 (受保护)"
    elif result.normal_connect_ok or result.under_reset_connect_ok:
        # 若成功读出 DBGMCU，进一步检查 Option Bytes 输出标记
        m_opt = re.search(r"OPT_RDP=0x([0-9a-fA-F]+)", raw)
        if m_opt:
            byte_val = int(m_opt.group(1), 16) & 0xFF
            if byte_val == 0xAA:
                result.rdp_level = "Level 0 (未保护)"
            elif byte_val == 0xCC:
                result.rdp_level = "Level 2 (永久锁死)"
            else:
                result.rdp_level = f"Level 1 (RDP=0x{byte_val:02X} 受保护)"


def run_readonly_hardware_probe(
    project: ProjectSnapshot | None,
    env: EnvSnapshot,
    usb: UsbSnapshot,
    rules: RulesDatabase,
    force_family: TargetFamily = TargetFamily.UNKNOWN,
) -> HardwareProbeResult:
    """执行只读低速硬件探针（绝不擦除或写入目标 Flash）。"""
    family = force_family if force_family != TargetFamily.UNKNOWN else (
        project.target_family if project else TargetFamily.UNKNOWN
    )

    if not usb.probe_ok:
        return HardwareProbeResult(executed=False, skipped_reason=f"USB 枚举失败，跳过硬件探针: {usb.probe_error}")
    if not usb.devices:
        return HardwareProbeResult(executed=False, skipped_reason="本机未检测到任何已接入的 USB 调试器，无法执行硬件探针。")

    # 自动判定协议
    is_hpm = family.is_hpm
    if family == TargetFamily.UNKNOWN:
        # 若只插了 FT2232 且本机装了 HPM OpenOCD，倾向按 HPM 探测；否则按 STM32
        if all(d.vendor == ProbeVendor.FTDI_JTAG for d in usb.devices):
            is_hpm = True
            family = TargetFamily.HPM6750

    if is_hpm:
        return _probe_hpm_jtag(env, usb, rules)
    return _probe_stm32_swd(family, env, usb, rules)


def _probe_stm32_swd(
    family: TargetFamily, env: EnvSnapshot, usb: UsbSnapshot, rules: RulesDatabase
) -> HardwareProbeResult:
    ocd = _pick_stm32_openocd(env)
    if not ocd:
        return HardwareProbeResult(
            executed=False,
            skipped_reason=(
                "本机未找到支持 STM32 的 OpenOCD（包含 target/stm32*.cfg）。"
                "注意：先楫 sdk_env 自带的 OpenOCD 裁剪了 STM32 target 脚本，不可用于 STM32 硬件探测。"
            ),
        )

    probe = _pick_usb_probe(usb, "SWD")
    if not probe:
        return HardwareProbeResult(
            executed=False,
            skipped_reason="当前接入的 USB 调试器均不支持 SWD（例如仅接入了 FT2232 JTAG），无法探测 STM32。",
        )

    if probe.vendor == ProbeVendor.STLINK:
        iface_cfg = "interface/stlink.cfg"
        transport_args = ["-c", "transport select swd"]
    elif probe.vendor == ProbeVendor.CMSIS_DAP:
        iface_cfg = "interface/cmsis-dap.cfg"
        transport_args = ["-c", "transport select swd"]
    elif probe.vendor == ProbeVendor.JLINK:
        iface_cfg = "interface/jlink.cfg"
        transport_args = ["-c", "transport select swd"]
    else:
        return HardwareProbeResult(executed=False, skipped_reason=f"暂不支持通过 {probe.vendor.value} 自动探测 STM32。")

    target_cfg = _STM32_TARGET_CFG_MAP.get(family, "target/stm32f4x.cfg")
    if not ocd.scripts_dir or not (Path(ocd.scripts_dir) / target_cfg).is_file():
        if not ocd.stm32_targets:
            return HardwareProbeResult(executed=False, skipped_reason="所选 OpenOCD 缺少 STM32 target 脚本，无法执行硬件探测。")
        target_cfg = f"target/{ocd.stm32_targets[0]}"

    # DBGMCU_IDCODE 地址：H7 在 0x5C001000，F1/F4/G4 在 0xE0042000
    dbgmcu_addr = "0x5C001000" if family == TargetFamily.STM32H7 else "0xE0042000"
    opt_tcl = ""
    if family == TargetFamily.STM32F4:
        opt_tcl = "catch { set v [mrw 0x40023C14]; echo [format \"OPT_RDP=0x%02X\" [expr {($v >> 8) & 0xFF}]] }; "
    elif family == TargetFamily.STM32G4:
        opt_tcl = "catch { set v [mrw 0x40022020]; echo [format \"OPT_RDP=0x%02X\" [expr {$v & 0xFF}]] }; "
    elif family == TargetFamily.STM32H7:
        opt_tcl = "catch { set v [mrw 0x5200201C]; echo [format \"OPT_RDP=0x%02X\" [expr {($v >> 8) & 0xFF}]] }; "
    elif family == TargetFamily.STM32F1:
        opt_tcl = "catch { set v [mrw 0x4002201C]; if {$v & 2} { echo \"OPT_RDP=0x00\" } else { echo \"OPT_RDP=0xAA\" } }; "

    def _build_base(iface: str) -> list[str]:
        return [
            ocd.executable,
            "-s", ocd.scripts_dir,
            "-f", iface,
            *transport_args,
            "-c", "set CPUTAPID 0",
            "-f", target_cfg,
            "-c", "adapter speed 400",
        ]

    base_cmd = _build_base(iface_cfg)

    # 阶段 1：Normal 连接（不依赖 NRST 线）
    cmd_normal = [
        *base_cmd,
        "-c", "reset_config none",
        "-c", f"init; catch {{ mdw {dbgmcu_addr} 1 }}; {opt_tcl} shutdown",
    ]
    rc1, out1 = _run_openocd(cmd_normal, timeout=7.0)

    result = HardwareProbeResult(
        executed=True,
        openocd_used=ocd.executable,
        probe_vendor_used=probe.name,
        protocol_used="SWD",
        command_line=" ".join(cmd_normal),
        normal_connect_ok=(rc1 == 0),
        raw_output=out1,
    )
    _parse_stm32_output(out1, rules, result, dbgmcu_addr)

    if rc1 == 0:
        return result

    # 若阶段 1 是 USB 打开失败/驱动错误/被占，直接返回，不无意义地重试
    out1_l = out1.lower()
    if any(k in out1_l for k in ("libusb_error", "open failed", "unable to find a matching", "unable to open")):
        result.error_summary = "调试器 USB 打开阶段失败（非目标芯片连接问题）"
        return result

    # 阶段 2：Under Reset 复测（鉴别“SWD 被代码禁用/进低功耗” vs “物理断连”）
    cmd_ur = [
        *base_cmd,
        "-c", "reset_config srst_only connect_assert_srst",
        "-c", f"init; catch {{ mdw {dbgmcu_addr} 1 }}; {opt_tcl} shutdown",
    ]
    rc2, out2 = _run_openocd(cmd_ur, timeout=7.0)
    result.under_reset_connect_ok = (rc2 == 0)
    result.under_reset_raw_output = out2
    if rc2 == 0:
        _parse_stm32_output(out2, rules, result, dbgmcu_addr)
        result.error_summary = "普通模式连接失败，但硬件复位（Under Reset）模式成功连上目标芯片！"
        return result

    # 阶段 3（ST-Link 专属自动兼容回退）：尝试老固件/山寨头兼容的 stlink-hla.cfg
    hla_cfg = "interface/stlink-hla.cfg"
    if probe.vendor == ProbeVendor.STLINK and (Path(ocd.scripts_dir) / hla_cfg).is_file():
        hla_base = _build_base(hla_cfg)
        rc3, out3 = _run_openocd(
            [*hla_base, "-c", "reset_config none", "-c", f"init; catch {{ mdw {dbgmcu_addr} 1 }}; {opt_tcl} shutdown"],
            timeout=7.0,
        )
        if rc3 == 0:
            result.normal_connect_ok = True
            result.protocol_used = "SWD (ST-Link HLA 兼容模式)"
            result.raw_output = out3
            _parse_stm32_output(out3, rules, result, dbgmcu_addr)
            result.error_summary = "已通过 ST-Link HLA 兼容模式成功连通！"
            return result
        rc4, out4 = _run_openocd(
            [*hla_base, "-c", "reset_config srst_only connect_assert_srst", "-c", f"init; catch {{ mdw {dbgmcu_addr} 1 }}; {opt_tcl} shutdown"],
            timeout=7.0,
        )
        if rc4 == 0:
            result.under_reset_connect_ok = True
            result.protocol_used = "SWD (ST-Link HLA 兼容模式)"
            result.under_reset_raw_output = out4
            _parse_stm32_output(out4, rules, result, dbgmcu_addr)
            result.error_summary = "普通模式连接失败，但通过 ST-Link HLA 兼容模式 + Under Reset 成功连上目标芯片！"
            return result

    result.error_summary = "普通模式、Under Reset 模式" + ("及 ST-Link HLA 兼容模式" if probe.vendor == ProbeVendor.STLINK else "") + "均未能连接到目标芯片。"
    return result


def _probe_hpm_jtag(env: EnvSnapshot, usb: UsbSnapshot, rules: RulesDatabase) -> HardwareProbeResult:
    # 先拦截只插了 ST-Link 的误用情况
    probe = _pick_usb_probe(usb, "JTAG")
    if not probe:
        if any(d.vendor == ProbeVendor.STLINK for d in usb.devices):
            return HardwareProbeResult(
                executed=False,
                skipped_reason=(
                    "检测到仅接入了 ST-Link。先楫 HPM6750 为 RISC-V 架构，仅支持 JTAG 接口，"
                    "ST-Link 无法连接或烧录 HPM6750！请更换 FT2232 或支持完整 JTAG 的 DAP-Link/J-Link。"
                ),
            )
        return HardwareProbeResult(
            executed=False,
            skipped_reason="本机未检测到支持 JTAG 的调试器（FT2232 / 支持 JTAG 的 DAP-Link / J-Link）。",
        )

    ocd = _pick_hpm_openocd(env)
    if not ocd:
        return HardwareProbeResult(
            executed=False,
            skipped_reason="未找到先楫定制版 OpenOCD 及 hpm_sdk/boards/openocd 脚本目录，无法探测 HPM6750。",
        )

    if probe.vendor == ProbeVendor.FTDI_JTAG:
        probe_cfg = "probes/ft2232.cfg"
    elif probe.vendor == ProbeVendor.CMSIS_DAP:
        probe_cfg = "probes/cmsis_dap.cfg"
    elif probe.vendor == ProbeVendor.JLINK:
        probe_cfg = "probes/jlink.cfg"
    else:
        return HardwareProbeResult(executed=False, skipped_reason=f"不支持使用 {probe.vendor.value} 探测 HPM6750。")

    soc_cfg = "soc/hpm6750-single-core.cfg"
    cmd = [
        ocd.executable,
        "-s", ocd.hpm_openocd_dir,
        "-f", probe_cfg,
        "-f", soc_cfg,
        "-c", "adapter speed 1000",
        "-c", "init; shutdown",
    ]
    rc, out = _run_openocd(cmd, timeout=8.0)

    result = HardwareProbeResult(
        executed=True,
        openocd_used=ocd.executable,
        probe_vendor_used=probe.name,
        protocol_used="JTAG",
        command_line=" ".join(cmd),
        normal_connect_ok=(rc == 0),
        raw_output=out,
    )

    jm = _JTAG_ID_RE.search(out)
    if jm:
        id_hex = (jm.group(1) or jm.group(2) or "").lower()
        result.jtag_idcode_hex = id_hex
        result.detected_chip_family = rules.hpm_jtag_idcodes.get(id_hex, f"JTAG IDCODE {id_hex}")

    if rc != 0:
        out_l = out.lower()
        if "all ones" in out_l or "all zeroes" in out_l:
            result.error_summary = "JTAG 扫描链全 1 或全 0：目标板未供电、JTAG 接线断路/接反，或 DAP-Link 未引出完整 JTAG 引脚。"
        elif "libusb_error" in out_l or "no device found" in out_l or "unable to open" in out_l:
            result.error_summary = "HPM JTAG 调试器 USB 打开失败（常见于 FT2232 Interface 0 未绑定 WinUSB 或探针脚本不匹配）。"
        else:
            result.error_summary = "HPM6750 JTAG 探测失败，请检查 BOOT0/BOOT1 拨码与 JTAG 连线。"
    return result
