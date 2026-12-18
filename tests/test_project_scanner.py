"""工程静态配置审计器测试：覆盖 Keil STM32、CMake STM32 与 HPM6750。"""

from __future__ import annotations

from pathlib import Path

from src.analyzers.project_scanner import scan_project
from src.models import ProjectKind, TargetFamily


def test_keil_stm32_project_scan(tmp_path: Path) -> None:
    mdk = tmp_path / "MDK-ARM"
    mdk.mkdir()
    (mdk / "demo.uvprojx").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
        <Project><Targets><Target>
          <TargetName>RobotF4</TargetName>
          <uAC6>0</uAC6>
          <TargetOption>
            <TargetCommonOption>
              <Device>STM32F407IGHx</Device>
              <Vendor>STMicroelectronics</Vendor>
              <OutputDirectory>.\\Objects\\</OutputDirectory>
              <OutputName>demo</OutputName>
              <FlashDriverDll>UL2CM3(-S0 -C0 -P0 -FD20000000 -FC1000 -FN1 -FF0STM32F10x_128 -FS08000000 -FL020000)</FlashDriverDll>
            </TargetCommonOption>
            <TargetArmAds><ArmAdsMisc><OnChipMemories>
              <OCR_RVCT4><StartAddress>0x8000000</StartAddress><Size>0x100000</Size></OCR_RVCT4>
            </OnChipMemories></ArmAdsMisc></TargetArmAds>
          </TargetOption>
        </Target></Targets></Project>""",
        encoding="utf-8",
    )
    (mdk / "demo.uvoptx").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
        <ProjectOpt><Target>
          <TargetOption>
            <DebugOpt><uSim>1</uSim><nTsel>6</nTsel><tDllName>STLink\\ST-LINKIII-KEIL_SWO.dll</tDllName></DebugOpt>
            <TargetDriverDllRegistry>
              <SetRegEntry><Key>ST-LINKIII-KEIL_SWO</Key><Name>-U1234 -O14 -S0 JTAG</Name></SetRegEntry>
            </TargetDriverDllRegistry>
          </TargetOption>
        </Target></ProjectOpt>""",
        encoding="utf-8",
    )
    # 构造一个漏开 SWD 的 CubeMX .ioc
    (tmp_path / "robot.ioc").write_text("Mcu.Name=STM32F407IGHx\nProjectManager.TargetToolchain=MDK-ARM\n", encoding="utf-8")

    snap = scan_project(tmp_path)
    assert snap.exists is True
    assert snap.project_kind == ProjectKind.KEIL_STM32
    assert snap.target_family == TargetFamily.STM32F4
    assert snap.keil is not None
    assert snap.keil.arm_compiler_version == "AC5"
    assert snap.keil.use_simulator is True
    assert snap.keil.port_mode == "JTAG"
    assert "STM32F10x_128" in snap.keil.flash_algorithms
    assert len(snap.cubemx_iocs) == 1
    assert snap.cubemx_iocs[0].debug_swd_enabled is False


def test_cmake_hpm6750_project_scan(tmp_path: Path) -> None:
    (tmp_path / "CMakeLists.txt").write_text(
        """cmake_minimum_required(VERSION 3.13)
        set(BOARD hpm6750evk2)
        set(HPM_BUILD_TYPE flash_xip)
        find_package(hpm-sdk REQUIRED HINTS $ENV{HPM_SDK_BASE})
        project(hpm_robot)
        """,
        encoding="utf-8",
    )
    (tmp_path / "openocd_hpm.cfg").write_text(
        """source [find probes/ft2232.cfg]
        transport select swd
        source [find soc/hpm6750-single-core.cfg]
        adapter speed 8000
        program build/output/demo.bin verify reset exit
        """,
        encoding="utf-8",
    )

    snap = scan_project(tmp_path)
    assert snap.project_kind == ProjectKind.CMAKE_HPM
    assert snap.target_family == TargetFamily.HPM6750
    assert snap.expected_protocol == "JTAG"
    assert snap.cmake is not None
    assert snap.cmake.hpm_board == "hpm6750evk2"
    assert snap.cmake.hpm_build_type == "flash_xip"
    assert snap.cmake.openocd_configs[0].transport == "swd"
    assert len(snap.cmake.openocd_configs[0].bin_without_address) == 1
