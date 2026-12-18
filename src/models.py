"""核心数据结构：强类型定义五态诊断结论、置信度与各采集层快照。

反虚假检测约束：
1. 每条诊断必须明确 Status（PASS / FAIL / WARN / UNKNOWN / SKIPPED）。
2. 每条诊断必须明确 Confidence（VERIFIED_FACT / LOG_INFERRED / BOUNDARY_HINT）。
3. 严禁把未探测或物理不可判的项标记为 PASS 或绝对化 FAIL。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class CheckStatus(str, Enum):
    PASS = "PASS"          # 已实证通过
    FAIL = "FAIL"          # 已实证异常（确定会阻断烧录）
    WARN = "WARN"          # 已实证风险（高概率隐患或潜在冲突）
    UNKNOWN = "UNKNOWN"    # 证据不足或处于物理硬件边界，需人工复核
    SKIPPED = "SKIPPED"    # 不适用当前平台/工程或未启用该项检测


class ConfidenceLevel(str, Enum):
    VERIFIED_FACT = "VERIFIED_FACT"    # 工具直接读取系统/文件/USB/探针实证
    LOG_INFERRED = "LOG_INFERRED"      # 基于报错日志文本特征推断
    BOUNDARY_HINT = "BOUNDARY_HINT"    # 软硬件边界排查引导（主机侧已排除后给出）


class VerdictLevel(str, Enum):
    CAN_FLASH = "CAN_FLASH"                  # 可以烧录（无阻断、无预警、无未定项）
    CAN_FLASH_WARN = "CAN_FLASH_WARN"        # 存在预警（如未插调试器或存在风险项）
    UNCERTAIN = "UNCERTAIN"                  # 无法确定（处于物理边界或存在未知项）
    CANNOT_FLASH = "CANNOT_FLASH"            # 不能烧录（存在阻断性失败项）


@dataclass
class FlashVerdict:
    """面向用户的最终可读总判定结论（严格依据实测结果生成，不虚报）。"""

    level: VerdictLevel
    badge: str            # 如 "可以烧录" / "不能烧录" / "暂不能烧录（未插调试器）" / "存在风险，谨慎烧录" / "无法确认（待排查硬件）"
    reason: str           # 一句话核心原因（首要阻断项或实证范围说明）
    evidence_scope: str   # 明确说明已实证到哪一层（避免把静态通过误当成实板已通）

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "badge": self.badge,
            "reason": self.reason,
            "evidence_scope": self.evidence_scope,
        }


class DiagnosticDomain(str, Enum):
    HOST_ENV = "宿主环境与路径"
    USB_DRIVER = "USB调试器与驱动"
    PROCESS_PORT = "进程与端口占用"
    TOOLCHAIN = "工具链与OpenOCD"
    PROJECT_CONFIG = "工程与烧录配置"
    ARTIFACT_ELF = "编译产物与镜像"
    TARGET_CHIP = "芯片状态与物理连接"
    LOG_ERROR = "烧录日志归因"


class ProjectKind(str, Enum):
    KEIL_STM32 = "KEIL_STM32"
    CMAKE_STM32 = "CMAKE_STM32"
    CMAKE_HPM = "CMAKE_HPM"
    MIXED = "MIXED"
    UNKNOWN = "UNKNOWN"


class TargetFamily(str, Enum):
    STM32F1 = "STM32F1"
    STM32F4 = "STM32F4"
    STM32G4 = "STM32G4"
    STM32H7 = "STM32H7"
    STM32_OTHER = "STM32_OTHER"
    HPM6750 = "HPM6750"
    HPM_OTHER = "HPM_OTHER"
    UNKNOWN = "UNKNOWN"

    @property
    def is_stm32(self) -> bool:
        return self.value.startswith("STM32")

    @property
    def is_hpm(self) -> bool:
        return self.value.startswith("HPM")


class ProbeVendor(str, Enum):
    STLINK = "ST-Link"
    CMSIS_DAP = "DAP-Link / CMSIS-DAP"
    FTDI_JTAG = "FT2232 / FTDI JTAG"
    JLINK = "J-Link"
    WCH_LINK = "WCH-Link"
    UNKNOWN = "未知设备"


@dataclass
class DiagnosticItem:
    """单条诊断结果卡片。"""

    rule_id: str
    domain: DiagnosticDomain
    status: CheckStatus
    confidence: ConfidenceLevel
    title: str
    summary: str
    evidence: list[str] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    priority: int = 50  # 数值越小优先级越高

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "domain": self.domain.value,
            "status": self.status.value,
            "confidence": self.confidence.value,
            "title": self.title,
            "summary": self.summary,
            "evidence": self.evidence,
            "fixes": self.fixes,
            "commands": self.commands,
            "priority": self.priority,
        }


@dataclass
class UsbDebugDevice:
    """Windows 原生 SetupAPI 枚举到的真实调试器设备。"""

    instance_id: str
    name: str
    vendor: ProbeVendor
    vid: str
    pid: str
    service: str                  # 实际绑定的驱动服务，如 STTub30 / WinUSB / HidUsb / FTDIBUS
    driver_desc: str
    problem_code: int             # Windows CM_PROB_* 错误码，0 表示设备正常
    problem_desc: str
    is_present: bool = True
    supports_swd: bool = False
    supports_jtag: bool = False
    jtag_uncertain: bool = False  # 例如通用 DAP-Link，协议支持 JTAG 但廉价 4 线板可能未引出
    serial_ports: list[str] = field(default_factory=list)
    interface_hint: str = ""      # 如 cmsis-dap-v1(HID) / cmsis-dap-v2(WinUSB) / stlink-v2

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "name": self.name,
            "vendor": self.vendor.value,
            "vid": self.vid,
            "pid": self.pid,
            "service": self.service,
            "driver_desc": self.driver_desc,
            "problem_code": self.problem_code,
            "problem_desc": self.problem_desc,
            "supports_swd": self.supports_swd,
            "supports_jtag": self.supports_jtag,
            "jtag_uncertain": self.jtag_uncertain,
            "serial_ports": self.serial_ports,
            "interface_hint": self.interface_hint,
        }


@dataclass
class UsbSnapshot:
    probe_ok: bool
    probe_error: str = ""
    serial_probe_error: str = ""
    devices: list[UsbDebugDevice] = field(default_factory=list)
    raw_usb_count: int = 0


@dataclass
class OccupyingProcess:
    pid: int
    name: str
    cmdline: str
    category: str                 # openocd / keil / jlink / cubeprog / pyocd / gdb
    listening_ports: list[int] = field(default_factory=list)


@dataclass
class ProcessSnapshot:
    probe_ok: bool
    probe_error: str = ""
    ports_check_ok: bool = True
    ports_check_error: str = ""
    processes: list[OccupyingProcess] = field(default_factory=list)
    debug_ports_in_use: dict[int, list[str]] = field(default_factory=dict)


@dataclass
class OpenOcdInstallation:
    executable: str
    version_line: str
    in_path: bool
    path_priority: int            # 在 PATH 中的顺序，0 表示默认 `openocd` 会调用它，-1 表示不在 PATH
    scripts_dir: str              # 找到的 scripts 或 tcl 目录
    supports_stm32: bool          # 真实检测是否存在 target/stm32*.cfg
    stm32_targets: list[str] = field(default_factory=list)
    supports_hpm: bool = False    # 是否匹配先楫定制版或旁路 hpm_sdk/boards/openocd
    hpm_openocd_dir: str = ""
    has_cmsis_dap_cfg: bool = False
    has_stlink_cfg: bool = False
    is_bundled: bool = False      # 是否为随工具内置的便携 OpenOCD（仅用于探针/救砖兜底，不掩盖本机缺 OpenOCD）


@dataclass
class KeilInstallation:
    root_dir: str
    uv4_exe: str
    tools_ini: str
    rte_path: str
    tool_variant: str             # 如 mdk_std / mdk_pro / mdk_lite
    has_ac5: bool
    has_ac6: bool
    ac5_path: str = ""
    ac6_path: str = ""
    installed_packs: list[str] = field(default_factory=list)


@dataclass
class EnvSnapshot:
    os_info: str
    python_version: str
    username: str
    username_has_non_ascii: bool
    openocd_installs: list[OpenOcdInstallation] = field(default_factory=list)
    keil_installs: list[KeilInstallation] = field(default_factory=list)
    arm_gcc_path: str = ""
    arm_gcc_version: str = ""
    riscv_gcc_path: str = ""
    riscv_gcc_version: str = ""
    cmake_path: str = ""
    cmake_version: str = ""
    ninja_path: str = ""
    cubeprog_cli_path: str = ""
    jlink_exe_path: str = ""
    hpm_sdk_base: str = ""
    hpm_sdk_source: str = ""      # ENV / SIBLING_OF_OPENOCD / NOT_FOUND
    path_entries: list[str] = field(default_factory=list)


@dataclass
class ElfArtifactInfo:
    path: str
    exists: bool
    format_type: str              # elf / axf / hex / bin
    size_bytes: int = 0
    mtime: float = 0.0
    machine: str = ""             # EM_ARM / EM_RISCV / UNKNOWN
    bits: int = 0
    entry_point: int = 0
    load_segments: list[tuple[int, int]] = field(default_factory=list)  # (p_paddr, p_memsz)
    parse_error: str = ""
    is_stale: bool = False
    newest_source_file: str = ""
    newest_source_mtime: float = 0.0


@dataclass
class KeilProjectInfo:
    uvprojx_path: str
    uvoptx_path: str = ""
    target_name: str = ""
    device_name: str = ""
    vendor: str = ""
    pack_id: str = ""
    arm_compiler_version: str = ""  # AC5 / AC6 / UNKNOWN
    use_simulator: bool | None = None
    debugger_driver: str = ""       # 如 STLink / CMSIS-DAP / JLink / ULINK
    debugger_raw_dll: str = ""
    port_mode: str = ""             # SW / JTAG / UNKNOWN
    connect_mode: str = ""          # Normal / UnderReset / PreReset / UNKNOWN
    max_clock_khz: int | None = None
    flash_algorithms: list[str] = field(default_factory=list)
    flash_ram_start: int | None = None
    flash_ram_size: int | None = None
    irom1_start: int | None = None
    irom1_size: int | None = None
    scatter_file: str = ""
    output_dir: str = ""
    output_name: str = ""
    expected_axf_path: str = ""
    parse_errors: list[str] = field(default_factory=list)


@dataclass
class OpenOcdConfigInfo:
    path: str
    interfaces: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    boards: list[str] = field(default_factory=list)
    transport: str = ""             # swd / jtag / ""
    adapter_speed_khz: int | None = None
    reset_config: str = ""
    program_targets: list[str] = field(default_factory=list)
    bin_without_address: list[str] = field(default_factory=list)
    hardcoded_paths: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class CubeMxIocInfo:
    path: str
    mcu_name: str = ""
    debug_swd_enabled: bool | None = None  # False 表示 SYS.Debug=No Debug（重大隐患）
    debug_mode_raw: str = ""
    pwr_supply_raw: str = ""        # H7 关注 LDO vs SMPS


@dataclass
class CMakeProjectInfo:
    root_dir: str
    cmakelists_path: str = ""
    presets_paths: list[str] = field(default_factory=list)
    toolchain_files: list[str] = field(default_factory=list)
    openocd_configs: list[OpenOcdConfigInfo] = field(default_factory=list)
    linker_scripts: list[str] = field(default_factory=list)
    flash_origin: int | None = None
    flash_length: int | None = None
    detected_mcu: str = ""
    is_hpm_project: bool = False
    hpm_board: str = ""
    hpm_build_type: str = ""        # ram / flash_xip / flash_sdram_xip 等
    hardcoded_paths: list[tuple[str, int, str]] = field(default_factory=list)
    referenced_elf_paths: list[str] = field(default_factory=list)
    flash_commands: list[tuple[str, int, str]] = field(default_factory=list)


@dataclass
class ProjectSnapshot:
    root_dir: str
    exists: bool = False
    path_has_non_ascii: bool = False
    path_has_spaces: bool = False
    path_too_long: bool = False
    project_kind: ProjectKind = ProjectKind.UNKNOWN
    target_family: TargetFamily = TargetFamily.UNKNOWN
    target_mcu: str = ""
    expected_protocol: str = ""     # SWD / JTAG / UNKNOWN
    keil: KeilProjectInfo | None = None
    cmake: CMakeProjectInfo | None = None
    cubemx_iocs: list[CubeMxIocInfo] = field(default_factory=list)
    artifacts: list[ElfArtifactInfo] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class LogMatch:
    rule_id: str
    title: str
    domain: DiagnosticDomain
    severity: CheckStatus
    matched_lines: list[str]
    summary: str
    fixes: list[str]
    commands: list[str]
    applies_to: list[str] = field(default_factory=list)  # stm32 / hpm / all
    category_tag: str = ""          # 用于与交叉验证引擎联动的语义标签
    priority: int = 40


@dataclass
class HardwareProbeResult:
    executed: bool = False
    skipped_reason: str = ""
    openocd_used: str = ""
    probe_vendor_used: str = ""
    protocol_used: str = ""         # SWD / JTAG
    command_line: str = ""
    normal_connect_ok: bool = False
    under_reset_connect_ok: bool | None = None
    target_voltage_v: float | None = None
    dpidr_hex: str = ""
    jtag_idcode_hex: str = ""
    dbgmcu_dev_id_hex: str = ""
    detected_chip_family: str = ""
    rdp_level: str = ""             # Level 0 / Level 1 / Level 2 / UNKNOWN
    raw_output: str = ""
    under_reset_raw_output: str = ""
    error_summary: str = ""


@dataclass
class DiagnosisReport:
    generated_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    project_dir: str = ""
    mode_override: str = "AUTO"
    effective_kind: ProjectKind = ProjectKind.UNKNOWN
    effective_family: TargetFamily = TargetFamily.UNKNOWN
    effective_protocol: str = "UNKNOWN"
    project: ProjectSnapshot | None = None
    env: EnvSnapshot | None = None
    usb: UsbSnapshot | None = None
    process: ProcessSnapshot | None = None
    hw_probe: HardwareProbeResult | None = None
    log_raw: str = ""
    log_matches: list[LogMatch] = field(default_factory=list)
    items: list[DiagnosticItem] = field(default_factory=list)
    verdict: FlashVerdict | None = None

    def counts(self) -> dict[str, int]:
        res = {s.value: 0 for s in CheckStatus}
        for item in self.items:
            res[item.status.value] += 1
        return res
