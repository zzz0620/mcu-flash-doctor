"""本机嵌入式工具链与环境探针（只读）。

核心反盲区能力：
1. 枚举 PATH 与常见路径下的**全部** OpenOCD，逐一鉴定其是否支持 STM32（真实检查 target/stm32*.cfg）
   以及是否属于先楫 HPM 定制环境（检查旁路 hpm_sdk/boards/openocd）。
2. 自动多盘符扫描 Keil MDK，读取 TOOLS.INI（严格屏蔽 LIC 字段，仅读取 RTEPATH / TOOL_VARIANT），
   实测已安装 DFP Pack 与 ARM Compiler V5/V6。
3. 探测 arm-none-eabi-gcc、riscv32-unknown-elf-gcc（含 sdk_env/toolchains 发现）、cmake、ninja、
   STM32_Programmer_CLI、JLink、HPM_SDK_BASE。
"""

from __future__ import annotations

import ctypes
import os
import platform
import re
import shutil
import string
import subprocess
import sys
from pathlib import Path

from ..models import EnvSnapshot, KeilInstallation, OpenOcdInstallation
from . import decode_console_bytes

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_DRIVE_FIXED = 3


def _run_version(exe: str, args: list[str], timeout: float = 3.0) -> str:
    try:
        proc = subprocess.run(
            [exe, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = decode_console_bytes(proc.stdout or b"") + "\n" + decode_console_bytes(proc.stderr or b"")
        for line in out.splitlines():
            s = line.strip()
            if s:
                return s[:180]
    except Exception:
        return ""
    return ""


def _inspect_openocd(exe_path: Path, in_path: bool, path_priority: int) -> OpenOcdInstallation:
    """鉴定单个 OpenOCD 安装的真实脚本能力（绝不假设它同时支持 STM32 和 HPM）。"""
    version_line = _run_version(str(exe_path), ["--version"])
    base = exe_path.parent
    # 标准 OpenOCD 布局：bin/openocd.exe -> ../scripts 或 ../share/openocd/scripts 或 ./scripts 或 ./tcl
    candidates = [
        base / "scripts",
        base / "tcl",
        base.parent / "scripts",
        base.parent / "share" / "openocd" / "scripts",
        base.parent / "openocd" / "scripts",
    ]
    scripts_dir = ""
    stm32_targets: list[str] = []
    has_cmsis_dap = False
    has_stlink = False
    for cand in candidates:
        if cand.is_dir():
            if not scripts_dir:
                scripts_dir = str(cand)
            target_dir = cand / "target"
            if target_dir.is_dir():
                found = sorted(p.name for p in target_dir.glob("stm32*.cfg"))
                if found:
                    scripts_dir = str(cand)
                    stm32_targets = found
            iface_dir = cand / "interface"
            if iface_dir.is_dir():
                if (iface_dir / "cmsis-dap.cfg").exists():
                    has_cmsis_dap = True
                if (iface_dir / "stlink.cfg").exists() or (iface_dir / "stlink-v2.cfg").exists():
                    has_stlink = True

    # 识别是否为先楫 sdk_env 下的定制 OpenOCD 或存在旁路 hpm_sdk/boards/openocd
    hpm_openocd_dir = ""
    for parent in [base.parent, base.parent.parent, base.parent.parent.parent]:
        cand_hpm = parent / "hpm_sdk" / "boards" / "openocd"
        if cand_hpm.is_dir():
            hpm_openocd_dir = str(cand_hpm)
            break
    env_hpm = os.environ.get("HPM_SDK_BASE", "")
    if not hpm_openocd_dir and env_hpm:
        cand_env = Path(env_hpm) / "boards" / "openocd"
        if cand_env.is_dir():
            hpm_openocd_dir = str(cand_env)

    # 判断是否具备 HPM 支持：属于 sdk_env 体系，或旁路存在 hpm_sdk 且其 openocd 具备先楫 tcl 布局
    supports_hpm = bool(
        hpm_openocd_dir
        and (
            "sdk_env" in str(exe_path).lower()
            or "hpm" in str(exe_path).lower()
            or (base / "tcl" / "interface" / "nds32-aice.cfg").exists()
        )
    )

    return OpenOcdInstallation(
        executable=str(exe_path),
        version_line=version_line or "(无法获取版本)",
        in_path=in_path,
        path_priority=path_priority,
        scripts_dir=scripts_dir,
        supports_stm32=len(stm32_targets) > 0,
        stm32_targets=stm32_targets,
        supports_hpm=supports_hpm,
        hpm_openocd_dir=hpm_openocd_dir,
        has_cmsis_dap_cfg=has_cmsis_dap,
        has_stlink_cfg=has_stlink,
    )


def find_bundled_openocd() -> OpenOcdInstallation | None:
    """定位随本工具内置的标准 STM32 OpenOCD（兼容源码运行与 PyInstaller frozen 打包）。"""
    roots: list[Path] = []
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        roots.append(exe_dir / "bundled" / "openocd")
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            roots.append(Path(meipass) / "bundled" / "openocd")
    else:
        roots.append(Path(__file__).resolve().parent.parent.parent / "bundled" / "openocd")

    for r in roots:
        exe = r / "bin" / "openocd.exe"
        if exe.is_file():
            inst = _inspect_openocd(exe.resolve(), in_path=False, path_priority=-1)
            inst.is_bundled = True
            return inst
    return None


def _discover_all_openocd(path_entries: list[str], extra_hints: list[str] | None = None) -> list[OpenOcdInstallation]:
    seen: set[str] = set()
    results: list[OpenOcdInstallation] = []

    # 1. 按 PATH 顺序扫描所有 openocd.exe（保留先后优先级，检测冲突！）
    priority = 0
    for entry in path_entries:
        if not entry:
            continue
        p = Path(entry) / "openocd.exe"
        if p.is_file():
            norm = str(p.resolve()).lower()
            if norm not in seen:
                seen.add(norm)
                results.append(_inspect_openocd(p.resolve(), in_path=True, path_priority=priority))
                priority += 1

    # 2. 扫描常见安装目录与额外提示路径（不盲目递归整盘，只扫常见根目录，保证毫秒级完成）
    common_candidates: list[Path] = []
    for drive in _existing_drives():
        for rel in (
            "OpenOCD/bin/openocd.exe",
            "openocd/bin/openocd.exe",
            "Tools/openocd/bin/openocd.exe",
            "xpack-openocd/bin/openocd.exe",
            "Program Files/OpenOCD/bin/openocd.exe",
            "Program Files (x86)/OpenOCD/bin/openocd.exe",
            "msys64/mingw64/bin/openocd.exe",
            "msys64/ucrt64/bin/openocd.exe",
        ):
            common_candidates.append(Path(f"{drive}:/{rel}"))
        # 扫描盘符根下 xpack-openocd-* 或 OpenOCD-*
        root = Path(f"{drive}:/")
        try:
            for child in root.iterdir():
                if child.is_dir() and "openocd" in child.name.lower():
                    for sub in ("bin/openocd.exe", "openocd.exe"):
                        common_candidates.append(child / sub)
        except OSError:
            pass

    if extra_hints:
        for h in extra_hints:
            hp = Path(h)
            if hp.is_file() and hp.name.lower() == "openocd.exe":
                common_candidates.append(hp)
            elif hp.is_dir():
                common_candidates.append(hp / "openocd.exe")
                common_candidates.append(hp / "bin" / "openocd.exe")

    for cand in common_candidates:
        if cand.is_file():
            norm = str(cand.resolve()).lower()
            if norm not in seen:
                seen.add(norm)
                results.append(_inspect_openocd(cand.resolve(), in_path=False, path_priority=-1))

    # 3. 追加工具内置便携 STM32 OpenOCD（单独标记 is_bundled=True，供裸机探针/救砖兜底）
    bundled = find_bundled_openocd()
    if bundled is not None:
        norm_b = str(Path(bundled.executable).resolve()).lower()
        if norm_b not in seen:
            seen.add(norm_b)
            results.append(bundled)

    return results


def _existing_drives() -> list[str]:
    """仅返回 Windows 本地固定磁盘盘符（跳过空光驱与断连网络盘以防阻塞）。"""
    if sys.platform != "win32":
        return []
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        drives: list[str] = []
        for idx, letter in enumerate(string.ascii_uppercase):
            if bitmask & (1 << idx):
                dtype = ctypes.windll.kernel32.GetDriveTypeW(f"{letter}:\\")
                if dtype == _DRIVE_FIXED:
                    drives.append(letter)
        return drives
    except Exception:
        return [d for d in string.ascii_uppercase if Path(f"{d}:/").exists()]


def _parse_keil_tools_ini(tools_ini: Path) -> tuple[str, str, str, bool]:
    """只读提取 Keil TOOLS.INI 中的 RTEPATH、TOOL_VARIANT、ARM PATH，严格不读取任何 LIC 密钥行。"""
    rte_path = ""
    variant = ""
    arm_path = ""
    has_arm_section = False
    current_section = ""
    try:
        text = tools_ini.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "", "", "", False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.upper().startswith("LIC"):
            continue
        if s.startswith("[") and s.endswith("]"):
            current_section = s[1:-1].strip().upper()
            if current_section in ("ARM", "ARMADS"):
                has_arm_section = True
            continue
        upper = s.upper()
        if upper.startswith("TOOL_VARIANT=") and not variant:
            variant = s.split("=", 1)[1].strip().strip('"')
        elif upper.startswith("RTEPATH=") and not rte_path:
            rte_path = s.split("=", 1)[1].strip().strip('"')
        elif upper.startswith("PATH=") and current_section in ("ARM", "ARMADS") and not arm_path:
            arm_path = s.split("=", 1)[1].strip().strip('"')
    return rte_path, variant, arm_path, has_arm_section


def _list_keil_packs(rte_path: Path) -> list[str]:
    packs: list[str] = []
    if not rte_path.is_dir():
        return packs
    try:
        for vendor_dir in rte_path.iterdir():
            if not vendor_dir.is_dir():
                continue
            for pack_dir in vendor_dir.iterdir():
                if not pack_dir.is_dir():
                    continue
                if "stm32" not in pack_dir.name.lower() and "cmsis" not in pack_dir.name.lower():
                    continue
                versions = sorted(v.name for v in pack_dir.iterdir() if v.is_dir())
                if versions:
                    packs.append(f"{vendor_dir.name}.{pack_dir.name} ({', '.join(versions)})")
                else:
                    packs.append(f"{vendor_dir.name}.{pack_dir.name}")
    except OSError:
        pass
    return sorted(packs)


def _find_keil_compilers(arm_roots: list[Path]) -> tuple[str, str]:
    """在 Keil ARM 目录下真实查找 armcc.exe (AC5) 与 armclang.exe (AC6)，兼容任意自定义 AC5 目录名。"""
    ac5_path = ""
    ac6_path = ""
    for arm_dir in arm_roots:
        if not arm_dir.is_dir():
            continue
        try:
            for sub in arm_dir.iterdir():
                if not sub.is_dir():
                    continue
                for bin_sub in ("bin", "bin64"):
                    if not ac5_path:
                        cand5 = sub / bin_sub / "armcc.exe"
                        if cand5.is_file():
                            ac5_path = str(cand5.resolve())
                    if not ac6_path:
                        cand6 = sub / bin_sub / "armclang.exe"
                        if cand6.is_file():
                            ac6_path = str(cand6.resolve())
        except OSError:
            continue
    return ac5_path, ac6_path


def _discover_keil_installs() -> list[KeilInstallation]:
    candidates: list[Path] = []
    uv4_in_path = shutil.which("UV4")
    if uv4_in_path:
        candidates.append(Path(uv4_in_path).resolve().parent.parent)

    for drive in _existing_drives():
        for rel in (
            "Keil_v5/MDK",
            "Keil_v5",
            "Keil/MDK",
            "Keil",
            "MDK",
            "MDK5",
            "Software/Keil_v5/MDK",
            "Software/Keil_v5",
            "Program Files/Keil_v5",
            "Program Files (x86)/Keil_v5",
        ):
            p = Path(f"{drive}:/{rel}")
            if p.is_dir():
                candidates.append(p)

    seen: set[str] = set()
    installs: list[KeilInstallation] = []
    for root in candidates:
        uv4 = root / "UV4" / "UV4.exe"
        tools_ini = root / "TOOLS.INI"
        if not uv4.is_file() and not tools_ini.is_file():
            continue
        norm = str(root.resolve()).lower()
        if norm in seen:
            continue

        rte_path_str, variant, arm_path_ini, has_arm_sec = (
            _parse_keil_tools_ini(tools_ini) if tools_ini.is_file() else ("", "", "", False)
        )
        arm_roots: list[Path] = []
        if arm_path_ini and Path(arm_path_ini).is_dir():
            arm_roots.append(Path(arm_path_ini))
        if (root / "ARM").is_dir():
            arm_roots.append(root / "ARM")

        ac5_path, ac6_path = _find_keil_compilers(arm_roots)
        # 过滤仅有 C51/C251 且无 ARM 编译器/无 [ARM] 配置的父目录（避免被 C251 的 mdk_lite 误导）
        if not has_arm_sec and not ac5_path and not ac6_path and (root / "MDK" / "TOOLS.INI").is_file():
            continue

        seen.add(norm)
        if not rte_path_str:
            default_pack = root / "ARM" / "PACK"
            if default_pack.is_dir():
                rte_path_str = str(default_pack)
            else:
                local_app = os.environ.get("LOCALAPPDATA", "").strip()
                if local_app:
                    local_pack = Path(local_app) / "Arm" / "Packs"
                    if local_pack.is_dir():
                        rte_path_str = str(local_pack)

        packs = _list_keil_packs(Path(rte_path_str)) if rte_path_str else []

        installs.append(
            KeilInstallation(
                root_dir=str(root.resolve()),
                uv4_exe=str(uv4) if uv4.is_file() else "",
                tools_ini=str(tools_ini) if tools_ini.is_file() else "",
                rte_path=rte_path_str,
                tool_variant=variant or "unknown",
                has_ac5=bool(ac5_path),
                has_ac6=bool(ac6_path),
                ac5_path=ac5_path,
                ac6_path=ac6_path,
                installed_packs=packs,
            )
        )
    return installs


def _find_riscv_gcc(hpm_sdk_base: str) -> tuple[str, str]:
    found = shutil.which("riscv32-unknown-elf-gcc") or shutil.which("riscv-none-elf-gcc")
    if found:
        return found, _run_version(found, ["--version"])
    if hpm_sdk_base:
        toolchains_dir = Path(hpm_sdk_base).parent / "toolchains"
        if toolchains_dir.is_dir():
            for exe in toolchains_dir.glob("*/bin/riscv32-unknown-elf-gcc.exe"):
                return str(exe), _run_version(str(exe), ["--version"])
    return "", ""


def probe_environment(extra_openocd_hints: list[str] | None = None) -> EnvSnapshot:
    """采集本机嵌入式工具链与环境快照（全只读）。"""
    path_raw = os.environ.get("PATH", "")
    path_entries = [p.strip().strip('"') for p in path_raw.split(os.pathsep) if p.strip()]

    username = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    username_non_ascii = any(ord(ch) > 127 for ch in username)

    openocd_installs = _discover_all_openocd(path_entries, extra_openocd_hints)
    keil_installs = _discover_keil_installs()

    # 发现 HPM_SDK_BASE（优先环境变量，其次从已发现的先楫 OpenOCD 旁路推断）
    hpm_sdk_base = os.environ.get("HPM_SDK_BASE", "").strip()
    hpm_sdk_source = "ENV" if hpm_sdk_base and Path(hpm_sdk_base).is_dir() else "NOT_FOUND"
    if hpm_sdk_source == "NOT_FOUND":
        for ocd in openocd_installs:
            if ocd.hpm_openocd_dir:
                cand_root = Path(ocd.hpm_openocd_dir).parent.parent
                if cand_root.is_dir():
                    hpm_sdk_base = str(cand_root)
                    hpm_sdk_source = "SIBLING_OF_OPENOCD"
                    break

    arm_gcc = shutil.which("arm-none-eabi-gcc") or ""
    arm_gcc_ver = _run_version(arm_gcc, ["--version"]) if arm_gcc else ""
    riscv_gcc, riscv_gcc_ver = _find_riscv_gcc(hpm_sdk_base)
    cmake_path = shutil.which("cmake") or ""
    cmake_ver = _run_version(cmake_path, ["--version"]) if cmake_path else ""
    ninja_path = shutil.which("ninja") or ""
    if not ninja_path and hpm_sdk_base:
        cand_ninja = Path(hpm_sdk_base).parent / "tools" / "ninja" / "ninja.exe"
        if cand_ninja.is_file():
            ninja_path = str(cand_ninja)

    cubeprog = shutil.which("STM32_Programmer_CLI") or ""
    if not cubeprog:
        for drive in _existing_drives():
            cand = Path(f"{drive}:/Program Files/STMicroelectronics/STM32Cube/STM32CubeProgrammer/bin/STM32_Programmer_CLI.exe")
            if cand.is_file():
                cubeprog = str(cand)
                break

    jlink_exe = shutil.which("JLink") or shutil.which("JLink.exe") or ""

    return EnvSnapshot(
        os_info=f"{platform.system()} {platform.release()} ({platform.machine()})",
        python_version=platform.python_version(),
        username=username,
        username_has_non_ascii=username_non_ascii,
        openocd_installs=openocd_installs,
        keil_installs=keil_installs,
        arm_gcc_path=arm_gcc,
        arm_gcc_version=arm_gcc_ver,
        riscv_gcc_path=riscv_gcc,
        riscv_gcc_version=riscv_gcc_ver,
        cmake_path=cmake_path,
        cmake_version=cmake_ver,
        ninja_path=ninja_path,
        cubeprog_cli_path=cubeprog,
        jlink_exe_path=jlink_exe,
        hpm_sdk_base=hpm_sdk_base,
        hpm_sdk_source=hpm_sdk_source,
        path_entries=path_entries,
    )
