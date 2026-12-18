"""芯片救砖与强连硬写入引擎测试（覆盖防呆闸门、STM32 与 HPM6750 命令构建）。"""

from __future__ import annotations

import os
import struct
from pathlib import Path

from src.engine.recovery import RecoveryAction, build_recovery_plan
from src.models import (
    EnvSnapshot,
    OpenOcdInstallation,
    ProbeVendor,
    TargetFamily,
    UsbDebugDevice,
    UsbSnapshot,
)
from src.rules_loader import load_rules


def _make_elf(path: Path, e_machine: int, paddr: int) -> None:
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack("<16sHHIIIIIHHHHHH", e_ident, 2, e_machine, 1, paddr, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    phdr = struct.pack("<IIIIIIII", 1, 84, paddr, paddr, 16, 0x1000, 5, 4)
    path.write_bytes(ehdr + phdr + b"\x00" * 16)


def _mock_env(tmp_path: Path) -> EnvSnapshot:
    hpm_dir = tmp_path / "hpm_ocd"
    (hpm_dir / "boards").mkdir(parents=True)
    (hpm_dir / "probes").mkdir(parents=True)
    (hpm_dir / "soc").mkdir(parents=True)
    (hpm_dir / "boards" / "hpm6750evk2.cfg").write_text("# board", encoding="utf-8")
    (hpm_dir / "probes" / "ft2232.cfg").write_text("# ftdi", encoding="utf-8")
    (hpm_dir / "probes" / "cmsis_dap.cfg").write_text("# dap", encoding="utf-8")
    (hpm_dir / "soc" / "hpm6750-single-core.cfg").write_text("# soc", encoding="utf-8")

    stm_scripts = tmp_path / "stm_ocd_scripts"
    (stm_scripts / "interface").mkdir(parents=True)
    (stm_scripts / "target").mkdir(parents=True)
    for fn in ("cmsis-dap.cfg", "stlink.cfg", "stlink-hla.cfg", "jlink.cfg"):
        (stm_scripts / "interface" / fn).write_text("# iface", encoding="utf-8")
    for fn in ("stm32f1x.cfg", "stm32f4x.cfg", "stm32g4x.cfg", "stm32h7x.cfg"):
        (stm_scripts / "target" / fn).write_text("# target", encoding="utf-8")

    return EnvSnapshot(
        os_info="Win",
        python_version="3.13",
        username="dev",
        username_has_non_ascii=False,
        openocd_installs=[
            OpenOcdInstallation(
                executable="E:/sdk_env/tools/openocd/openocd.exe",
                version_line="0.11 HPM",
                in_path=True,
                path_priority=0,
                scripts_dir="E:/sdk_env/tools/openocd/tcl",
                supports_stm32=False,
                supports_hpm=True,
                hpm_openocd_dir=str(hpm_dir),
            ),
            OpenOcdInstallation(
                executable="E:/Tools/openocd/bin/openocd.exe",
                version_line="0.12 STD",
                in_path=False,
                path_priority=-1,
                scripts_dir=str(stm_scripts),
                supports_stm32=True,
                stm32_targets=["stm32f1x.cfg", "stm32f4x.cfg", "stm32g4x.cfg", "stm32h7x.cfg"],
            ),
        ],
    )


def _usb_with(vendor: ProbeVendor, service: str = "WinUSB", swd: bool = True, jtag: bool = True) -> UsbSnapshot:
    return UsbSnapshot(
        probe_ok=True,
        devices=[
            UsbDebugDevice(
                instance_id="USB\\TEST\\1",
                name=vendor.value,
                vendor=vendor,
                vid="0D28",
                pid="0204",
                service=service,
                driver_desc=vendor.value,
                problem_code=0,
                problem_desc="正常",
                supports_swd=swd,
                supports_jtag=jtag,
            )
        ],
    )


def test_stm32_recovery_plans_and_arch_guard(tmp_path: Path) -> None:
    rules = load_rules()
    env = _mock_env(tmp_path)
    usb_dap = _usb_with(ProbeVendor.CMSIS_DAP)

    # 1. STM32F4 硬件复位全片擦除（自动避开先楫 OpenOCD，选 E:/Tools/openocd）
    plan_erase = build_recovery_plan(
        TargetFamily.STM32F4, RecoveryAction.MASS_ERASE, env, usb_dap, rules, use_hw_nrst=True
    )
    assert plan_erase.ready is True
    assert "Tools/openocd" in plan_erase.openocd_exe
    assert "stm32f4x mass_erase 0" in plan_erase.command_preview
    assert "connect_assert_srst" in plan_erase.command_preview

    # 2. STM32G4 解除 RDP1 使用 stm32l4x unlock 0，且无 NRST 时切为 none separate
    plan_rdp = build_recovery_plan(
        TargetFamily.STM32G4, RecoveryAction.UNLOCK_RDP1, env, usb_dap, rules, use_hw_nrst=False
    )
    assert plan_rdp.ready is True
    assert "stm32l4x unlock 0" in plan_rdp.command_preview
    assert "reset_config none separate" in plan_rdp.command_preview

    # 3. 架构防呆：拿 RISC-V ELF 试图硬写入 STM32F1 必须被拒绝
    rv_elf = tmp_path / "hpm.elf"
    _make_elf(rv_elf, e_machine=243, paddr=0x80000000)
    plan_bad_arch = build_recovery_plan(
        TargetFamily.STM32F1, RecoveryAction.FORCE_FLASH, env, usb_dap, rules, firmware_path=str(rv_elf)
    )
    assert plan_bad_arch.ready is False
    assert "架构防呆拦截" in plan_bad_arch.block_reason

    # 4. 合法 ARM ELF 硬写入通过
    arm_elf = tmp_path / "f1.elf"
    _make_elf(arm_elf, e_machine=40, paddr=0x08000000)
    plan_ok_fw = build_recovery_plan(
        TargetFamily.STM32F1, RecoveryAction.FORCE_FLASH, env, usb_dap, rules, firmware_path=str(arm_elf)
    )
    assert plan_ok_fw.ready is True
    assert "program" in plan_ok_fw.command_preview
    assert "verify reset exit" in plan_ok_fw.command_preview

    # 5. .bin 基址非法拦截
    bin_fw = tmp_path / "app.bin"
    bin_fw.write_bytes(b"\x00" * 64)
    plan_bad_bin = build_recovery_plan(
        TargetFamily.STM32F1, RecoveryAction.FORCE_FLASH, env, usb_dap, rules, firmware_path=str(bin_fw), bin_base_addr="INVALID"
    )
    assert plan_bad_bin.ready is False
    assert "基址格式无效" in plan_bad_bin.block_reason


def test_hpm6750_recovery_guards_and_plan(tmp_path: Path) -> None:
    rules = load_rules()
    env = _mock_env(tmp_path)

    # 1. HPM6750 不允许选 RDP1 解锁
    p_rdp = build_recovery_plan(
        TargetFamily.HPM6750, RecoveryAction.UNLOCK_RDP1, env, _usb_with(ProbeVendor.FTDI_JTAG, "WinUSB", False, True), rules
    )
    assert p_rdp.ready is False

    # 2. HPM6750 仅接入 ST-Link 被拒绝
    p_st = build_recovery_plan(
        TargetFamily.HPM6750, RecoveryAction.MASS_ERASE, env, _usb_with(ProbeVendor.STLINK, "STTub30", True, False), rules
    )
    assert p_st.ready is False
    assert "ST-Link" in p_st.block_reason

    # 3. HPM6750 FT2232 绑着 FTDIBUS 非 WinUSB 被拒绝
    p_ftdi_bad = build_recovery_plan(
        TargetFamily.HPM6750, RecoveryAction.MASS_ERASE, env, _usb_with(ProbeVendor.FTDI_JTAG, "FTDIBUS", False, True), rules
    )
    assert p_ftdi_bad.ready is False
    assert "WinUSB" in p_ftdi_bad.block_reason

    # 4. HPM6750 FT2232 (WinUSB) 擦除 XPI 启动区就绪
    p_ok = build_recovery_plan(
        TargetFamily.HPM6750, RecoveryAction.MASS_ERASE, env, _usb_with(ProbeVendor.FTDI_JTAG, "WinUSB", False, True), rules
    )
    assert p_ok.ready is True
    assert "probes/ft2232.cfg" in p_ok.command_preview
    assert "flash erase_sector 0 0 15" in p_ok.command_preview


def test_gui_recovery_tab_smoke() -> None:
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from src.gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    if win._diag_worker is not None:
        win._diag_worker.wait(10000)
    app.processEvents()

    assert win.tabs.count() == 6
    assert "救砖" in win.tabs.tabText(5)
    plan = win._preview_recovery_plan()
    assert plan is not None
    assert win.rec_preview_box.toPlainText().strip() != ""
    win.close()


def test_audit_p0_regressions(tmp_path: Path) -> None:
    """针对独立审计报告中 P0/P1 关键缺陷的专项回归测试。"""
    import sys
    import time

    from src.analyzers.project_scanner import scan_project
    from src.engine.diagnoser import run_full_diagnosis
    from src.engine.runner import run_managed_flash_command
    from src.models import CheckStatus, ProcessSnapshot, VerdictLevel

    rules = load_rules()
    env = _mock_env(tmp_path)
    usb_dap = _usb_with(ProbeVendor.CMSIS_DAP)

    # 1. P0-01: 阻塞子进程必须真实触发超时并在几秒内回收，不卡死
    t0 = time.monotonic()
    res_to = run_managed_flash_command(
        f'"{sys.executable}" -c "import time; time.sleep(15)"',
        timeout_sec=0.8,
    )
    elapsed = time.monotonic() - t0
    assert res_to.timed_out is True
    assert res_to.return_code != 0
    assert elapsed < 5.0

    # 2. P0-02: 路径含 [ ] $ 特殊字符安全 Tcl 转义
    tricky_dir = tmp_path / "[2026]$demo"
    tricky_dir.mkdir()
    tricky_elf = tricky_dir / "app.elf"
    _make_elf(tricky_elf, e_machine=40, paddr=0x08000000)
    plan_tcl = build_recovery_plan(
        TargetFamily.STM32F4, RecoveryAction.FORCE_FLASH, env, usb_dap, rules, firmware_path=str(tricky_elf)
    )
    assert plan_tcl.ready is True
    assert r"\[2026\]\$demo" in plan_tcl.command_args[-1]

    # 3. P0-03: HPM 板级路径穿越必须被拦截
    p_trav = build_recovery_plan(
        TargetFamily.HPM6750,
        RecoveryAction.MASS_ERASE,
        env,
        _usb_with(ProbeVendor.FTDI_JTAG, "WinUSB", False, True),
        rules,
        hpm_board_cfg="../../../evil.cfg",
    )
    assert p_trav.ready is False
    assert "非法 HPM 板级配置路径" in p_trav.block_reason

    # 4. P0-04: 0 字节文件、损坏 HEX、STM32 HEX 刷 HPM6750、越界 .bin 均被拦截
    zero_bin = tmp_path / "empty.bin"
    zero_bin.write_bytes(b"")
    assert build_recovery_plan(TargetFamily.STM32F4, RecoveryAction.FORCE_FLASH, env, usb_dap, rules, firmware_path=str(zero_bin)).ready is False

    bad_hex = tmp_path / "bad.hex"
    bad_hex.write_text("NOT_A_HEX\n", encoding="ascii")
    assert build_recovery_plan(TargetFamily.STM32F4, RecoveryAction.FORCE_FLASH, env, usb_dap, rules, firmware_path=str(bad_hex)).ready is False

    stm_hex = tmp_path / "stm32.hex"
    stm_hex.write_text(":020000040800F2\n:040000001122334452\n:00000001FF\n", encoding="ascii")
    p_cross_hex = build_recovery_plan(
        TargetFamily.HPM6750,
        RecoveryAction.FORCE_FLASH,
        env,
        _usb_with(ProbeVendor.FTDI_JTAG, "WinUSB", False, True),
        rules,
        firmware_path=str(stm_hex),
    )
    assert p_cross_hex.ready is False
    assert "地址防呆拦截" in p_cross_hex.block_reason

    ok_bin = tmp_path / "ok.bin"
    ok_bin.write_bytes(b"\x01" * 32)
    p_bad_addr = build_recovery_plan(
        TargetFamily.STM32F4, RecoveryAction.FORCE_FLASH, env, usb_dap, rules, firmware_path=str(ok_bin), bin_base_addr="0x80000000"
    )
    assert p_bad_addr.ready is False

    # 5. P0-09: 损坏 YAML 不崩溃
    broken_yaml = tmp_path / "broken.yaml"
    broken_yaml.write_text("log_rules:\n  - id: [unclosed", encoding="utf-8")
    bad_db = load_rules(broken_yaml)
    assert bad_db.load_error != ""

    # 6. P0-10: 无工程无硬件探针且无任何 WARN/FAIL 时，绝不亮绿灯 CAN_FLASH，严格报 UNCERTAIN
    clean_env = EnvSnapshot(
        os_info="Win",
        python_version="3.13",
        username="dev",
        username_has_non_ascii=False,
        openocd_installs=[env.openocd_installs[1]],  # 无 PATH 冲突的标准 OpenOCD
    )
    rep_empty = run_full_diagnosis(
        project_dir="",
        rules=rules,
        _env_override=clean_env,
        _usb_override=usb_dap,
        _proc_override=ProcessSnapshot(probe_ok=True),
    )
    assert rep_empty.verdict is not None
    assert rep_empty.verdict.level == VerdictLevel.UNCERTAIN

    # 7. P1-07: 不存在的工程目录报 FAIL 而非 SKIPPED
    rep_bad_dir = run_full_diagnosis(
        project_dir=str(tmp_path / "does_not_exist_xyz"),
        rules=rules,
        _env_override=env,
        _usb_override=usb_dap,
        _proc_override=ProcessSnapshot(probe_ok=True),
    )
    by_id = {i.rule_id: i for i in rep_bad_dir.items}
    assert by_id["HOST_PROJECT_DIR_INVALID"].status == CheckStatus.FAIL

    # 8. P1-02: 损坏的 0 字节 .uvprojx 不崩溃
    corrupt_dir = tmp_path / "corrupt_keil"
    corrupt_dir.mkdir()
    (corrupt_dir / "broken.uvprojx").write_bytes(b"")
    snap_corrupt = scan_project(corrupt_dir)
    assert snap_corrupt.keil is not None
    assert len(snap_corrupt.keil.parse_errors) >= 1

    # 9. P1-03: STM32F4 含 CCMRAM (0x10000000) 段不误报越界
    f4_ccm_dir = tmp_path / "f4_ccm"
    f4_ccm_dir.mkdir()
    (f4_ccm_dir / "CMakeLists.txt").write_text("project(f4)\nadd_definitions(-DSTM32F407xx)\n", encoding="utf-8")
    (f4_ccm_dir / "build").mkdir()
    _make_elf(f4_ccm_dir / "build" / "app.elf", e_machine=40, paddr=0x10000000)
    rep_ccm = run_full_diagnosis(
        project_dir=str(f4_ccm_dir),
        rules=rules,
        _env_override=env,
        _usb_override=usb_dap,
        _proc_override=ProcessSnapshot(probe_ok=True),
    )
    assert "ART_ADDRESS_OUT_OF_RANGE" not in {i.rule_id for i in rep_ccm.items}

    # 10. 内置 STM32 OpenOCD 兜底测试：本机 0 OpenOCD 时，CMake 仍如实报缺本机 OpenOCD，但救砖自动命中内置版
    bundled_inst = OpenOcdInstallation(
        executable="bundled/openocd/bin/openocd.exe",
        version_line="0.12 Bundled",
        in_path=False,
        path_priority=-1,
        scripts_dir=env.openocd_installs[1].scripts_dir,
        supports_stm32=True,
        stm32_targets=["stm32f1x.cfg", "stm32f4x.cfg"],
        is_bundled=True,
    )
    env_bundled_only = EnvSnapshot(
        os_info="Win",
        python_version="3.13",
        username="dev",
        username_has_non_ascii=False,
        arm_gcc_path="arm-none-eabi-gcc.exe",
        cmake_path="cmake.exe",
        openocd_installs=[bundled_inst],
    )
    rep_cmake_no_host_ocd = run_full_diagnosis(
        project_dir=str(f4_ccm_dir),
        rules=rules,
        _env_override=env_bundled_only,
        _usb_override=usb_dap,
        _proc_override=ProcessSnapshot(probe_ok=True),
    )
    # 严守反虚假检测：CMake 工程绝不能把内置 OpenOCD 冒充成本机已装！
    assert "TC_MISSING_STM32_OPENOCD" in {i.rule_id for i in rep_cmake_no_host_ocd.items}
    # 但 Tab 6 救砖可自动兜底命中内置 OpenOCD 直接就绪！
    plan_bundled = build_recovery_plan(
        TargetFamily.STM32F4, RecoveryAction.MASS_ERASE, env_bundled_only, usb_dap, rules
    )
    assert plan_bundled.ready is True
    assert plan_bundled.openocd_exe == "bundled/openocd/bin/openocd.exe"
    assert "set CPUTAPID 0" in plan_bundled.command_preview

    # 11. ST-Link Win10/11 官方驱动 (STM32 STLink + WINUSB) 不应误报 Keil 冲突；且支持 stlink_hla_mode
    usb_official_stlink = UsbSnapshot(
        probe_ok=True,
        devices=[
            UsbDebugDevice(
                instance_id="USB\\VID_0483&PID_3748\\1",
                name="ST-Link V2 [STM32 STLink]",
                vendor=ProbeVendor.STLINK,
                vid="0483",
                pid="3748",
                service="WINUSB",
                driver_desc="STM32 STLink",
                problem_code=0,
                problem_desc="正常",
                supports_swd=True,
                supports_jtag=False,
            )
        ],
    )
    from src.models import HardwareProbeResult
    hw_fail_with_v = HardwareProbeResult(
        executed=True,
        openocd_used="openocd.exe",
        probe_vendor_used="ST-Link V2",
        protocol_used="SWD",
        normal_connect_ok=False,
        under_reset_connect_ok=False,
        target_voltage_v=3.26,
        raw_output="Error: init mode failed (unable to connect to the target)",
    )
    rep_st = run_full_diagnosis(
        project_dir="",
        mode_override="STM32_KEIL",
        run_hw_probe=True,
        rules=rules,
        _env_override=env_bundled_only,
        _usb_override=usb_official_stlink,
        _proc_override=ProcessSnapshot(probe_ok=True),
        _hw_override=hw_fail_with_v,
    )
    assert "USB_STLINK_WINUSB_CONFLICT_KEIL" not in {i.rule_id for i in rep_st.items}
    assert rep_st.verdict is not None
    assert "未执行硬件探针" not in rep_st.verdict.evidence_scope
    assert "3.26V" in rep_st.verdict.evidence_scope

    plan_hla = build_recovery_plan(
        TargetFamily.STM32F1, RecoveryAction.MASS_ERASE, env_bundled_only, usb_official_stlink, rules, stlink_hla_mode=True
    )
    assert plan_hla.ready is True
    assert "interface/stlink-hla.cfg" in plan_hla.command_preview
