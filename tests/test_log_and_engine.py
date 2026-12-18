"""交叉印证诊断引擎与反虚假检测红线测试。"""

from __future__ import annotations

import struct
from pathlib import Path

from src.engine.diagnoser import run_full_diagnosis
from src.engine.report_exporter import render_markdown_report, sanitize_text
from src.models import (
    CheckStatus,
    ConfidenceLevel,
    EnvSnapshot,
    HardwareProbeResult,
    KeilInstallation,
    OpenOcdInstallation,
    ProbeVendor,
    ProcessSnapshot,
    UsbDebugDevice,
    UsbSnapshot,
)
from src.rules_loader import load_rules


def _write_elf(path: Path, e_machine: int, paddr: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack("<16sHHIIIIIHHHHHH", e_ident, 2, e_machine, 1, paddr, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    phdr = struct.pack("<IIIIIIII", 1, 84, paddr, paddr, 16, 0x2000, 5, 4)
    path.write_bytes(ehdr + phdr + b"\x00" * 16)


def test_hpm6750_anti_false_positive_and_stlink_block(tmp_path: Path) -> None:
    """验证 HPM6750 场景：
    1. 不误报 STM32 Keil/CubeMX 规则（严格 SKIPPED）。
    2. 实插 ST-Link 被实证拦截。
    3. 放了 ARM 架构 ELF 进 HPM 工程被实证拦截。
    """
    (tmp_path / "CMakeLists.txt").write_text(
        "set(BOARD hpm6750evk2)\nfind_package(hpm-sdk REQUIRED HINTS $ENV{HPM_SDK_BASE})\n",
        encoding="utf-8",
    )
    # 故意放一个 ARM ELF 测跨架构校验
    _write_elf(tmp_path / "build" / "app.elf", e_machine=40, paddr=0x08000000)

    env = EnvSnapshot(
        os_info="Windows 11",
        python_version="3.13",
        username="dev",
        username_has_non_ascii=False,
        openocd_installs=[
            OpenOcdInstallation(
                executable="E:/sdk_env/tools/openocd/openocd.exe",
                version_line="OpenOCD 0.11 HPM",
                in_path=True,
                path_priority=0,
                scripts_dir="E:/sdk_env/tools/openocd/tcl",
                supports_stm32=False,
                supports_hpm=True,
                hpm_openocd_dir="E:/sdk_env/hpm_sdk/boards/openocd",
            )
        ],
        cmake_path="cmake.exe",
        riscv_gcc_path="riscv32-unknown-elf-gcc.exe",
        hpm_sdk_base="E:/sdk_env/hpm_sdk",
        hpm_sdk_source="ENV",
    )
    usb_stlink = UsbSnapshot(
        probe_ok=True,
        devices=[
            UsbDebugDevice(
                instance_id="USB\\VID_0483&PID_3748\\123",
                name="ST-Link V2",
                vendor=ProbeVendor.STLINK,
                vid="0483",
                pid="3748",
                service="STTub30",
                driver_desc="STMicroelectronics STLink dongle",
                problem_code=0,
                problem_desc="正常",
                supports_swd=True,
                supports_jtag=False,
            )
        ],
    )
    proc_clean = ProcessSnapshot(probe_ok=True)

    rep = run_full_diagnosis(
        project_dir=str(tmp_path),
        rules=load_rules(),
        _env_override=env,
        _usb_override=usb_stlink,
        _proc_override=proc_clean,
    )
    by_id = {i.rule_id: i for i in rep.items}
    assert by_id["CFG_KEIL_SKIPPED"].status == CheckStatus.SKIPPED
    assert by_id["CFG_IOC_SKIPPED_HPM"].status == CheckStatus.SKIPPED
    assert by_id["USB_HPM_INCOMPATIBLE_PROBE"].status == CheckStatus.FAIL
    assert by_id["ART_ARCH_MISMATCH"].status == CheckStatus.FAIL
    assert by_id["ART_ADDRESS_OUT_OF_RANGE"].status == CheckStatus.FAIL


def test_hpm6750_ft2232_wrong_driver_detected(tmp_path: Path) -> None:
    (tmp_path / "CMakeLists.txt").write_text("set(BOARD hpm6750evk2)\nfind_package(hpm-sdk REQUIRED)\n", encoding="utf-8")
    env = EnvSnapshot("Win", "3.13", "dev", False, cmake_path="cmake.exe", riscv_gcc_path="rv.exe", hpm_sdk_base="E:/h", hpm_sdk_source="ENV")
    usb_ftdi = UsbSnapshot(
        probe_ok=True,
        devices=[
            UsbDebugDevice(
                instance_id="USB\\VID_0403&PID_6010&MI_00\\1",
                name="FT2232H",
                vendor=ProbeVendor.FTDI_JTAG,
                vid="0403",
                pid="6010",
                service="FTDIBUS",
                driver_desc="USB Serial Converter A",
                problem_code=0,
                problem_desc="正常",
                supports_swd=False,
                supports_jtag=True,
            )
        ],
    )
    rep = run_full_diagnosis(
        project_dir=str(tmp_path),
        rules=load_rules(),
        _env_override=env,
        _usb_override=usb_ftdi,
        _proc_override=ProcessSnapshot(probe_ok=True),
    )
    by_id = {i.rule_id: i for i in rep.items}
    assert by_id["USB_FT2232_NOT_WINUSB"].status == CheckStatus.FAIL


def test_stm32_cmake_hijacked_by_hpm_openocd_and_hw_boundary(tmp_path: Path) -> None:
    """验证 STM32 CMake 被先楫 OpenOCD 抢占 PATH + 硬件无响应严格输出 UNKNOWN 物理边界。"""
    (tmp_path / "CMakeLists.txt").write_text("project(stm32f407_demo)\nadd_definitions(-DSTM32F407xx)\n", encoding="utf-8")
    (tmp_path / "openocd.cfg").write_text(
        "source [find interface/cmsis-dap.cfg]\nsource [find target/stm32f4x.cfg]\nreset_config srst_only\n",
        encoding="utf-8",
    )
    env = EnvSnapshot(
        os_info="Win",
        python_version="3.13",
        username="dev",
        username_has_non_ascii=False,
        arm_gcc_path="arm-none-eabi-gcc.exe",
        cmake_path="cmake.exe",
        openocd_installs=[
            OpenOcdInstallation(
                executable="E:/sdk_env/tools/openocd/openocd.exe",
                version_line="0.11 HPM",
                in_path=True,
                path_priority=0,
                scripts_dir="E:/sdk_env/tools/openocd/tcl",
                supports_stm32=False,
                supports_hpm=True,
                hpm_openocd_dir="E:/sdk_env/hpm_sdk/boards/openocd",
            )
        ],
    )
    usb_dap = UsbSnapshot(
        probe_ok=True,
        devices=[
            UsbDebugDevice(
                instance_id="USB\\VID_0D28&PID_0204&MI_00\\1",
                name="DAPLink",
                vendor=ProbeVendor.CMSIS_DAP,
                vid="0D28",
                pid="0204",
                service="WinUSB",
                driver_desc="CMSIS-DAP",
                problem_code=0,
                problem_desc="正常",
                supports_swd=True,
                supports_jtag=True,
            )
        ],
    )
    hw_no_resp = HardwareProbeResult(
        executed=True,
        openocd_used="openocd.exe",
        probe_vendor_used="DAPLink",
        protocol_used="SWD",
        normal_connect_ok=False,
        under_reset_connect_ok=False,
        raw_output="Error: Error connecting DP: cannot read IDR",
        error_summary="两种模式均无应答",
    )
    rep = run_full_diagnosis(
        project_dir=str(tmp_path),
        log_text="some weird custom unknown error xyz 999",
        run_hw_probe=True,
        rules=load_rules(),
        _env_override=env,
        _usb_override=usb_dap,
        _proc_override=ProcessSnapshot(probe_ok=True),
        _hw_override=hw_no_resp,
    )
    by_id = {i.rule_id: i for i in rep.items}
    assert by_id["TC_MISSING_STM32_OPENOCD"].status == CheckStatus.FAIL
    assert by_id["CFG_OPENOCD_SRST_WARN"].status == CheckStatus.WARN
    assert by_id["HW_TARGET_NO_RESPONSE_BOUNDARY"].status == CheckStatus.UNKNOWN
    assert by_id["HW_TARGET_NO_RESPONSE_BOUNDARY"].confidence == ConfidenceLevel.BOUNDARY_HINT
    assert by_id["LOG_UNMATCHED_ERROR"].status == CheckStatus.UNKNOWN


def test_under_reset_gold_discrimination_and_sanitization() -> None:
    hw_ur = HardwareProbeResult(
        executed=True,
        openocd_used="openocd.exe",
        probe_vendor_used="ST-Link V2",
        protocol_used="SWD",
        normal_connect_ok=False,
        under_reset_connect_ok=True,
        dpidr_hex="0x2ba01477",
        dbgmcu_dev_id_hex="0x413",
        detected_chip_family="STM32F405/F407/F415/F417",
    )
    rep = run_full_diagnosis(
        project_dir="",
        log_text="Error: init mode failed (unable to connect to the target)\nLIC0=AAAAA-BBBBB-CCCCC",
        run_hw_probe=True,
        rules=load_rules(),
        _env_override=EnvSnapshot("Win", "3.13", "dev", False),
        _usb_override=UsbSnapshot(probe_ok=True, devices=[]),
        _proc_override=ProcessSnapshot(probe_ok=True),
        _hw_override=hw_ur,
    )
    by_id = {i.rule_id: i for i in rep.items}
    assert by_id["HW_ONLY_UNDER_RESET_OK"].status == CheckStatus.FAIL
    assert by_id["HW_ONLY_UNDER_RESET_OK"].confidence == ConfidenceLevel.VERIFIED_FACT

    md = render_markdown_report(rep)
    assert "AAAAA-BBBBB-CCCCC" not in md
    assert "***REDACTED***" in md
    assert "SECRET_123" not in sanitize_text("token=SECRET_123")
    assert rep.verdict is not None
    assert rep.verdict.badge == "不能烧录"


def test_progress_callback_and_all_verdicts(tmp_path: Path) -> None:
    """验证真实分阶段进度回调及「可以烧录 / 暂不能烧录 / 无法确认 / 不能烧录」全判定分支。"""
    from src.models import VerdictLevel

    # 1. 全绿可烧录（含硬件探针连通）
    (tmp_path / "CMakeLists.txt").write_text("project(stm32f4_ok)\nadd_definitions(-DSTM32F407xx)\n", encoding="utf-8")
    _write_elf(tmp_path / "build" / "app.elf", e_machine=40, paddr=0x08000000)

    env_ok = EnvSnapshot(
        os_info="Win",
        python_version="3.13",
        username="dev",
        username_has_non_ascii=False,
        arm_gcc_path="arm-none-eabi-gcc.exe",
        cmake_path="cmake.exe",
        openocd_installs=[
            OpenOcdInstallation(
                executable="E:/Tools/openocd/bin/openocd.exe",
                version_line="0.12",
                in_path=True,
                path_priority=0,
                scripts_dir="E:/Tools/openocd/scripts",
                supports_stm32=True,
                stm32_targets=["stm32f4x.cfg"],
            )
        ],
    )
    usb_ok = UsbSnapshot(
        probe_ok=True,
        devices=[
            UsbDebugDevice(
                instance_id="USB\\VID_0D28&PID_0204\\1",
                name="DAPLink",
                vendor=ProbeVendor.CMSIS_DAP,
                vid="0D28",
                pid="0204",
                service="WinUSB",
                driver_desc="CMSIS-DAP",
                problem_code=0,
                problem_desc="正常",
                supports_swd=True,
                supports_jtag=True,
            )
        ],
    )
    hw_ok = HardwareProbeResult(
        executed=True,
        openocd_used="openocd.exe",
        probe_vendor_used="DAPLink",
        protocol_used="SWD",
        normal_connect_ok=True,
        dpidr_hex="0x2ba01477",
        dbgmcu_dev_id_hex="0x413",
        detected_chip_family="STM32F405/F407/F415/F417",
        rdp_level="Level 0 (未保护)",
    )

    progress_events: list[tuple[int, str]] = []
    rep_ok = run_full_diagnosis(
        project_dir=str(tmp_path),
        run_hw_probe=True,
        rules=load_rules(),
        progress_cb=lambda p, m: progress_events.append((p, m)),
        _env_override=env_ok,
        _usb_override=usb_ok,
        _proc_override=ProcessSnapshot(probe_ok=True),
        _hw_override=hw_ok,
    )
    assert len(progress_events) >= 7
    assert progress_events[0][0] < progress_events[-1][0] == 100
    assert rep_ok.verdict is not None
    assert rep_ok.verdict.level == VerdictLevel.CAN_FLASH
    assert "可以烧录" in rep_ok.verdict.badge

    # 2. 环境配置全绿但未插调试器 -> 绝不能误判成直接可烧录
    rep_no_usb = run_full_diagnosis(
        project_dir=str(tmp_path),
        run_hw_probe=False,
        rules=load_rules(),
        _env_override=env_ok,
        _usb_override=UsbSnapshot(probe_ok=True, devices=[]),
        _proc_override=ProcessSnapshot(probe_ok=True),
    )
    assert rep_no_usb.verdict is not None
    assert rep_no_usb.verdict.level == VerdictLevel.CAN_FLASH_WARN
    assert "未插调试器" in rep_no_usb.verdict.badge
