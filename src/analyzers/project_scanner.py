"""工程静态配置审计器：覆盖 Keil MDK (.uvprojx/.uvoptx)、CubeMX (.ioc)、CMake STM32 与 HPM6750。"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from lxml import etree

from ..models import (
    CMakeProjectInfo,
    CubeMxIocInfo,
    ElfArtifactInfo,
    KeilProjectInfo,
    OpenOcdConfigInfo,
    ProjectKind,
    ProjectSnapshot,
    TargetFamily,
)
from .elf_inspector import find_newest_source_file, inspect_artifact

_SKIP_SCAN_DIRS = {".git", "__pycache__", "node_modules", ".cache", "Listings", "RTE", "CMakeFiles"}
# 仅在双引号/单引号包裹时允许路径含空格；无引号时在空白处截断，避免吞入 CMake 后续关键字
_WIN_ABS_PATH_QUOTED_RE = re.compile(r"""["']([A-Za-z]:[/\\][^"'<>|\r\n]+)["']""")
_WIN_ABS_PATH_BARE_RE = re.compile(r"""(?<![A-Za-z0-9_"'/\\])([A-Za-z]:[/\\][^"'<>|\r\n\s;()]+)""")
_OPENOCD_PROG_RE = re.compile(r"""program\s+(?:"([^"]+)"|'([^']+)'|\{([^}]+)\}|([^\s;]+))(.*)""", re.IGNORECASE)
_MCU_STM32_RE = re.compile(r"\b(STM32[FGHLMUW]\d[0-9A-Za-z]{2,7})\b", re.IGNORECASE)
_MCU_HPM_RE = re.compile(r"\b(HPM\d{4}[0-9A-Za-z_-]*)\b", re.IGNORECASE)
_LD_FLASH_RE = re.compile(
    r"(?:FLASH|XPI0|ROM)\s*(?:\([^)]*\))?\s*:\s*ORIGIN\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*,\s*LENGTH\s*=\s*([0-9A-Fa-fXx]+[KkMm]?)",
    re.IGNORECASE,
)


def classify_target_family(text: str) -> TargetFamily:
    u = text.upper()
    if "HPM6750" in u or "HPM6700" in u:
        return TargetFamily.HPM6750
    if re.search(r"\bHPM\d{4}", u):
        return TargetFamily.HPM_OTHER
    if re.search(r"STM32F1", u):
        return TargetFamily.STM32F1
    if re.search(r"STM32F4", u):
        return TargetFamily.STM32F4
    if re.search(r"STM32G4", u):
        return TargetFamily.STM32G4
    if re.search(r"STM32H7", u):
        return TargetFamily.STM32H7
    if "STM32" in u:
        return TargetFamily.STM32_OTHER
    return TargetFamily.UNKNOWN


def _parse_size_token(token: str) -> int | None:
    s = token.strip().upper()
    mult = 1
    if s.endswith("K"):
        mult = 1024
        s = s[:-1]
    elif s.endswith("M"):
        mult = 1024 * 1024
        s = s[:-1]
    try:
        base = 16 if s.startswith("0X") else 10
        return int(s, base) * mult
    except ValueError:
        return None


def _parse_flash_driver_dll(raw: str, info: KeilProjectInfo) -> None:
    """解析 Keil FlashDriverDll 字符串，提取算法名、RAM 起始地址与大小。"""
    if not raw:
        return
    for m in re.finditer(r"-FF\d+([^\s\)]+)", raw):
        algo = m.group(1).strip()
        if algo and algo not in info.flash_algorithms:
            info.flash_algorithms.append(algo)
    m_fd = re.search(r"-FD([0-9A-Fa-f]+)", raw)
    if m_fd:
        try:
            info.flash_ram_start = int(m_fd.group(1), 16)
        except ValueError:
            pass
    m_fc = re.search(r"-FC([0-9A-Fa-f]+)", raw)
    if m_fc:
        try:
            info.flash_ram_size = int(m_fc.group(1), 16)
        except ValueError:
            pass


def _identify_keil_debugger(dll_name: str, opt_str: str = "") -> str:
    combined = (dll_name + " " + opt_str).lower()
    if "st-link" in combined or "stlink" in combined:
        return "ST-Link"
    if "cmsis-dap" in combined or "cmsis_agdi" in combined or "daplink" in combined:
        return "CMSIS-DAP / DAP-Link"
    if "jl2cm3" in combined or "jlink" in combined:
        return "J-Link"
    if "ul2cm3" in combined or "ulink" in combined:
        return "ULINK"
    return dll_name or "未识别"


def _parse_keil_project(uvprojx_path: Path) -> KeilProjectInfo:
    info = KeilProjectInfo(uvprojx_path=str(uvprojx_path))
    parser = etree.XMLParser(recover=True, huge_tree=True)
    try:
        tree = etree.parse(str(uvprojx_path), parser)
        root = tree.getroot()
        if root is None:
            info.parse_errors.append(f"解析 {uvprojx_path.name} 失败: XML 内容为空或已损坏")
            return info
    except Exception as exc:
        info.parse_errors.append(f"解析 {uvprojx_path.name} 失败: {exc}")
        return info

    def _txt(xpath_expr: str) -> str:
        nodes = root.xpath(xpath_expr)
        if nodes and hasattr(nodes[0], "text") and nodes[0].text:
            return nodes[0].text.strip()
        return ""

    info.target_name = _txt(".//Targets/Target[1]/TargetName")
    info.device_name = _txt(".//Targets/Target[1]/TargetOption/TargetCommonOption/Device")
    info.vendor = _txt(".//Targets/Target[1]/TargetOption/TargetCommonOption/Vendor")
    info.pack_id = _txt(".//Targets/Target[1]/TargetOption/TargetCommonOption/PackID")
    uac6 = _txt(".//Targets/Target[1]/uAC6")
    if uac6 == "1":
        info.arm_compiler_version = "AC6"
    elif uac6 == "0":
        info.arm_compiler_version = "AC5"
    else:
        info.arm_compiler_version = "UNKNOWN"

    info.output_dir = _txt(".//Targets/Target[1]/TargetOption/TargetCommonOption/OutputDirectory")
    info.output_name = _txt(".//Targets/Target[1]/TargetOption/TargetCommonOption/OutputName")
    info.scatter_file = _txt(".//Targets/Target[1]/TargetOption/TargetArmAds/LDads/ScatterFile")
    flash_dll = _txt(".//Targets/Target[1]/TargetOption/TargetCommonOption/FlashDriverDll")
    _parse_flash_driver_dll(flash_dll, info)

    # IROM1 (OCR_RVCT4)
    irom_start = _txt(".//Targets/Target[1]/TargetOption/TargetArmAds/ArmAdsMisc/OnChipMemories/OCR_RVCT4/StartAddress")
    irom_size = _txt(".//Targets/Target[1]/TargetOption/TargetArmAds/ArmAdsMisc/OnChipMemories/OCR_RVCT4/Size")
    if irom_start:
        info.irom1_start = _parse_size_token(irom_start)
    if irom_size:
        info.irom1_size = _parse_size_token(irom_size)

    # 预期 .axf 路径
    if info.output_name:
        out_dir = Path(uvprojx_path.parent) / (info.output_dir or ".")
        axf_name = info.output_name if info.output_name.lower().endswith(".axf") else f"{info.output_name}.axf"
        info.expected_axf_path = str((out_dir / axf_name).resolve())

    # 尝试读取同名 .uvoptx（保存实际 Debug 选型、Simulator、Port、Clock、Reset）
    uvoptx = uvprojx_path.with_suffix(".uvoptx")
    if uvoptx.is_file():
        info.uvoptx_path = str(uvoptx)
        try:
            opt_tree = etree.parse(str(uvoptx), parser)
            opt_root = opt_tree.getroot()
            if opt_root is None:
                info.parse_errors.append(f"解析 {uvoptx.name} 失败: XML 内容为空或已损坏")
                return info

            def _otxt(xp: str) -> str:
                ns = opt_root.xpath(xp)
                if ns and hasattr(ns[0], "text") and ns[0].text:
                    return ns[0].text.strip()
                return ""

            use_sim = _otxt(".//Target[1]/TargetOption/DebugOpt/sRunDeb")
            use_sim_flag = _otxt(".//Target[1]/TargetOption/DebugOpt/nTsel")
            sim_tag = _otxt(".//Target[1]/TargetOption/DebugOpt/uSim")
            if sim_tag in ("0", "1"):
                info.use_simulator = (sim_tag == "1")
            t_dll = _otxt(".//Target[1]/TargetOption/DebugOpt/tDllName")
            t_driver = _otxt(".//Target[1]/TargetOption/DebugOpt/tIfile")
            info.debugger_raw_dll = t_dll or use_sim_flag or use_sim

            # 优先按显式 tDllName 匹配 TargetDriverDllRegistry，避免仅依赖随 TOOLS.INI 变化的 nTsel 索引
            reg_entries = opt_root.xpath(".//Target[1]/TargetOption/TargetDriverDllRegistry/SetRegEntry")
            chosen_key = ""
            chosen_name = ""
            tdll_l = t_dll.lower()
            expected_key = ""
            if "st-link" in tdll_l or "stlink" in tdll_l:
                expected_key = "ST-LINKIII-KEIL_SWO"
            elif "cmsis" in tdll_l or "dap" in tdll_l:
                expected_key = "CMSIS_AGDI"
            elif "jl2cm3" in tdll_l or "jlink" in tdll_l:
                expected_key = "JL2CM3"
            elif "ul2cm3" in tdll_l or "ulink" in tdll_l:
                expected_key = "UL2CM3"
            else:
                nsel_map = {
                    "6": "ST-LINKIII-KEIL_SWO",
                    "11": "ST-LINKIII-KEIL_SWO",
                    "12": "CMSIS_AGDI",
                    "13": "CMSIS_AGDI",
                    "4": "JL2CM3",
                    "0": "UL2CM3",
                }
                expected_key = nsel_map.get(use_sim_flag, "")

            for entry in reg_entries:
                key_el = entry.find("Key")
                name_el = entry.find("Name")
                if key_el is None or name_el is None or not key_el.text:
                    continue
                k = key_el.text.strip()
                v = (name_el.text or "").strip()
                if expected_key and k == expected_key:
                    chosen_key = k
                    chosen_name = v
                    break
                if not chosen_key and k in ("ST-LINKIII-KEIL_SWO", "CMSIS_AGDI", "JL2CM3", "UL2CM3"):
                    chosen_key = k
                    chosen_name = v

            info.debugger_driver = _identify_keil_debugger(t_dll or chosen_key, chosen_name + " " + t_driver)
            if chosen_name:
                # 若当前实选调试器在 .uvoptx 中携带了具体 Flash 算法，优先替换 .uvprojx 默认 UL2CM3 算法
                if re.search(r"-FF\d+[^\s\)]+", chosen_name):
                    info.flash_algorithms.clear()
                _parse_flash_driver_dll(chosen_name, info)
                if re.search(r"\bJTAG\b", chosen_name, re.IGNORECASE):
                    info.port_mode = "JTAG"
                elif re.search(r"\bSWD?\b|SWO", chosen_name, re.IGNORECASE):
                    info.port_mode = "SW"
                if re.search(r"UnderReset|CONNECT_UNDER_RESET|-R1", chosen_name, re.IGNORECASE):
                    info.connect_mode = "UnderReset"
                elif re.search(r"-R0", chosen_name):
                    info.connect_mode = "Normal"
        except Exception as exc:
            info.parse_errors.append(f"解析 {uvoptx.name} 失败: {exc}")

    return info


def _parse_cubemx_ioc(ioc_path: Path) -> CubeMxIocInfo:
    info = CubeMxIocInfo(path=str(ioc_path))
    try:
        lines = ioc_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return info

    has_sys_swd = False
    has_sys_pin = False
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("Mcu.Name="):
            info.mcu_name = s.split("=", 1)[1].strip()
        elif s.startswith("SYS.Mode="):
            info.debug_mode_raw = s.split("=", 1)[1].strip()
            if any(k in info.debug_mode_raw.lower() for k in ("serial_wire", "sw", "jtag", "trace")):
                has_sys_swd = True
        elif ("PA13.Signal=SYS_JTMS-SWDIO" in s) or ("PA14.Signal=SYS_JTCK-SWCLK" in s):
            has_sys_pin = True
        elif s.startswith("PWR.Supply="):
            info.pwr_supply_raw = s.split("=", 1)[1].strip()

    if info.mcu_name:
        info.debug_swd_enabled = bool(has_sys_swd or has_sys_pin)
    return info


def _parse_openocd_cfg(cfg_path: Path) -> OpenOcdConfigInfo:
    info = OpenOcdConfigInfo(path=str(cfg_path))
    try:
        lines = cfg_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return info

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        for m in re.finditer(r"find\s+([^\s\]\"']+\.cfg)", line):
            ref = m.group(1).replace("\\", "/")
            if ref.startswith(("interface/", "probes/")):
                info.interfaces.append(ref)
            elif ref.startswith(("target/", "soc/")):
                info.targets.append(ref)
            elif ref.startswith("board/") or ref.startswith("boards/"):
                info.boards.append(ref)
            else:
                if "hpm" in ref.lower() or "stm32" in ref.lower():
                    info.targets.append(ref)

        m_tr = re.search(r"transport\s+select\s+([A-Za-z0-9_-]+)", line)
        if m_tr:
            info.transport = m_tr.group(1).lower()

        m_spd = re.search(r"(?:adapter\s+speed|adapter_khz)\s+(\d+)", line)
        if m_spd:
            info.adapter_speed_khz = int(m_spd.group(1))

        m_rst = re.search(r"reset_config\s+(.+)$", line)
        if m_rst:
            info.reset_config = m_rst.group(1).strip()

        m_prog = _OPENOCD_PROG_RE.search(line)
        if m_prog:
            target_file = next(g for g in m_prog.groups()[:4] if g)
            rest = m_prog.group(5) or ""
            info.program_targets.append(target_file)
            if target_file.lower().endswith(".bin") and not re.search(r"0x[0-9a-fA-F]+", rest):
                info.bin_without_address.append(f"{cfg_path.name}:{lineno} -> {line}")

        for pstr in _extract_win_abs_paths(line):
            info.hardcoded_paths.append((lineno, pstr))

    return info


def _extract_win_abs_paths(line: str) -> list[str]:
    found: list[str] = []
    masked = line
    for m in _WIN_ABS_PATH_QUOTED_RE.finditer(line):
        cand = m.group(1).strip()
        if len(cand) >= 4 and "://" not in cand and "${" not in cand and "$ENV{" not in cand:
            found.append(cand)
        masked = masked.replace(m.group(0), " ")
    for m in _WIN_ABS_PATH_BARE_RE.finditer(masked):
        cand = m.group(1).strip().rstrip(",;)}]")
        if len(cand) >= 4 and "://" not in cand and "${" not in cand and "$ENV{" not in cand:
            found.append(cand)
    return found


def _scan_hardcoded_paths_in_text(fpath: Path, text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for cand in _extract_win_abs_paths(line):
            found.append((str(fpath), lineno, cand))
    return found


def _parse_cmake_project(root_dir: Path) -> CMakeProjectInfo | None:
    cmakelists = root_dir / "CMakeLists.txt"
    presets = [p for p in (root_dir / "CMakePresets.json", root_dir / "CMakeUserPresets.json") if p.is_file()]

    # 收集工程内相关的 cfg / ld / cmake / vscode 任务文件（限定深度 <= 4 防止误扫大型依赖库）
    cfg_files: list[Path] = []
    ld_files: list[Path] = []
    toolchain_files: list[Path] = []
    vscode_files: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        rel_depth = len(Path(dirpath).relative_to(root_dir).parts)
        dirnames[:] = [d for d in dirnames if d not in _SKIP_SCAN_DIRS and not d.startswith("build")]
        if rel_depth > 4:
            dirnames[:] = []
            continue
        for fn in filenames:
            fp = Path(dirpath) / fn
            fn_l = fn.lower()
            if fn_l.endswith(".cfg") and any(k in fn_l for k in ("openocd", "flash", "debug", "stm32", "hpm", "dap", "stlink", "ft2232")):
                cfg_files.append(fp)
            elif fn_l.endswith(".cfg") and rel_depth <= 2:
                cfg_files.append(fp)
            elif fn_l.endswith(".ld"):
                ld_files.append(fp)
            elif fn_l.endswith(".cmake") and ("toolchain" in fn_l or "gcc" in fn_l or "arm" in fn_l or "riscv" in fn_l):
                toolchain_files.append(fp)
            elif fn_l in ("launch.json", "tasks.json") and Path(dirpath).name == ".vscode":
                vscode_files.append(fp)

    if not cmakelists.is_file() and not presets and not cfg_files:
        return None

    info = CMakeProjectInfo(
        root_dir=str(root_dir),
        cmakelists_path=str(cmakelists) if cmakelists.is_file() else "",
        presets_paths=[str(p) for p in presets],
        toolchain_files=[str(p) for p in toolchain_files],
        linker_scripts=[str(p) for p in ld_files],
    )

    # 解析 OpenOCD .cfg
    for cfg in cfg_files:
        parsed_cfg = _parse_openocd_cfg(cfg)
        info.openocd_configs.append(parsed_cfg)
        for ln, hp in parsed_cfg.hardcoded_paths:
            info.hardcoded_paths.append((str(cfg), ln, hp))
        for pt in parsed_cfg.program_targets:
            info.referenced_elf_paths.append(pt)

    # 扫描 CMakeLists.txt、toolchain、presets、.vscode/tasks.json & launch.json
    text_sources: list[Path] = []
    if cmakelists.is_file():
        text_sources.append(cmakelists)
    text_sources.extend(presets)
    text_sources.extend(toolchain_files)
    text_sources.extend(vscode_files)

    for src in text_sources:
        try:
            content = src.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        # 去除注释行后再做 HPM 强特征判定，避免 STM32 注释中提及 hpm 导致误判
        non_comment_lines = [
            ln.split("#", 1)[0]
            for ln in content.splitlines()
            if not ln.lstrip().startswith(("#", "//"))
        ]
        active_text = "\n".join(non_comment_lines)

        # HPM SDK 工程识别
        if any(k in active_text for k in ("find_package(hpm-sdk", "HPM_SDK_BASE", "sdk_app_src")) or (
            src.name == "CMakeLists.txt" and re.search(r"\bhpm\d{4}\b", active_text, re.IGNORECASE)
        ):
            info.is_hpm_project = True
            m_board = re.search(r'set\(\s*BOARD\s+["\']?([A-Za-z0-9_-]+)', active_text, re.IGNORECASE)
            if m_board and not info.hpm_board:
                info.hpm_board = m_board.group(1)
            m_btype = re.search(r'(?:HPM_BUILD_TYPE|BUILD_TYPE)\s+["\']?([A-Za-z0-9_-]+)', active_text, re.IGNORECASE)
            if m_btype and not info.hpm_build_type:
                info.hpm_build_type = m_btype.group(1)

        # MCU 名称识别
        if not info.detected_mcu:
            mh = _MCU_HPM_RE.search(active_text)
            ms = _MCU_STM32_RE.search(active_text)
            if mh and info.is_hpm_project:
                info.detected_mcu = mh.group(1).upper()
            elif ms:
                info.detected_mcu = ms.group(1).upper()
            elif mh:
                info.detected_mcu = mh.group(1).upper()

        # OpenOCD 命令行提取
        for ln, line in enumerate(content.splitlines(), start=1):
            code_line = line.split("#", 1)[0]
            if "openocd" in code_line.lower():
                info.flash_commands.append((str(src), ln, code_line.strip()[:260]))
                m_p = _OPENOCD_PROG_RE.search(code_line)
                if m_p:
                    tf = next(g for g in m_p.groups()[:4] if g)
                    rest = m_p.group(5) or ""
                    info.referenced_elf_paths.append(tf)
                    if tf.lower().endswith(".bin") and not re.search(r"0x[0-9a-fA-F]+", rest):
                        if info.openocd_configs:
                            info.openocd_configs[0].bin_without_address.append(f"{src.name}:{ln} -> {code_line.strip()}")
                        else:
                            info.openocd_configs.append(
                                OpenOcdConfigInfo(path=str(src), bin_without_address=[f"{src.name}:{ln} -> {code_line.strip()}"])
                            )
                else:
                    for m_ref in re.finditer(r"([^\s\"']+\.(?:elf|hex|bin))", code_line, re.IGNORECASE):
                        info.referenced_elf_paths.append(m_ref.group(1))

        # 硬编码绝对路径检测（仅检测跨机共享文件：CMakeLists / CMakePresets / toolchain / tasks）
        if src.name != "CMakeUserPresets.json":
            info.hardcoded_paths.extend(_scan_hardcoded_paths_in_text(src, content))

        # 解析 CMakePresets.json 中的 cacheVariables（例如 HPM_BUILD_TYPE / BOARD）
        if src.name.endswith(".json"):
            try:
                jdata = json.loads(content)
                for preset in jdata.get("configurePresets", []) or []:
                    cv = preset.get("cacheVariables") or {}
                    if isinstance(cv, dict):
                        if "BOARD" in cv and not info.hpm_board:
                            info.hpm_board = str(cv["BOARD"])
                        if "HPM_BUILD_TYPE" in cv and not info.hpm_build_type:
                            info.hpm_build_type = str(cv["HPM_BUILD_TYPE"])
            except Exception:
                pass

    # 解析链接脚本 .ld 中的 FLASH / XPI0 区间
    for ld in ld_files:
        try:
            ld_text = ld.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        m_fl = _LD_FLASH_RE.search(ld_text)
        if m_fl:
            info.flash_origin = _parse_size_token(m_fl.group(1))
            info.flash_length = _parse_size_token(m_fl.group(2))
            break

    return info


def _collect_project_artifacts(
    root_dir: Path, keil: KeilProjectInfo | None, cmake: CMakeProjectInfo | None
) -> list[ElfArtifactInfo]:
    newest_src, newest_mtime = find_newest_source_file(root_dir)
    candidates: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p).lower()
        if key not in seen:
            seen.add(key)
            candidates.append(p)

    if keil and keil.expected_axf_path:
        _add(Path(keil.expected_axf_path))

    if cmake:
        for ref in cmake.referenced_elf_paths:
            if "${" in ref or "$<" in ref:
                continue
            rp = Path(ref)
            if not rp.is_absolute():
                rp = (root_dir / rp).resolve()
            _add(rp)

    # 扫描常见构建输出目录下的 .elf / .axf / .hex（排除 CMakeFiles 中间测试目录，限制总数量防过大）
    for sub in ("build", "build/Debug", "build/Release", "build/output", "cmake-build-debug", "cmake-build-release", "MDK-ARM", "Objects"):
        if len(candidates) >= 12:
            break
        d = root_dir / sub
        if not d.is_dir():
            continue
        for ext in ("*.elf", "*.axf", "*.hex"):
            if len(candidates) >= 12:
                break
            for f in d.rglob(ext):
                if "CMakeFiles" in f.parts:
                    continue
                _add(f)
                if len(candidates) >= 12:
                    break

    return [inspect_artifact(p, newest_src, newest_mtime) for p in candidates]


def scan_project(project_dir: str | Path) -> ProjectSnapshot:
    """全面扫描并识别工程类型（Keil STM32 / CMake STM32 / CMake HPM6750 / 混合工程）。"""
    if not project_dir:
        return ProjectSnapshot(root_dir="", exists=False)

    try:
        root = Path(project_dir).resolve()
        if not root.exists() or not root.is_dir():
            return ProjectSnapshot(root_dir=str(project_dir), exists=False)
    except (OSError, ValueError):
        return ProjectSnapshot(root_dir=str(project_dir), exists=False)

    root_str = str(root)
    snap = ProjectSnapshot(
        root_dir=root_str,
        exists=True,
        path_has_non_ascii=any(ord(c) > 127 for c in root_str),
        path_has_spaces=(" " in root_str),
        path_too_long=(len(root_str) > 180),
    )

    # 查找 Keil .uvprojx（最多向下 3 层，如 MDK-ARM/*.uvprojx）
    uvprojx_list: list[Path] = []
    ioc_list: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_depth = len(Path(dirpath).relative_to(root).parts)
        dirnames[:] = [d for d in dirnames if d not in _SKIP_SCAN_DIRS]
        if rel_depth > 3:
            dirnames[:] = []
            continue
        for fn in filenames:
            fn_l = fn.lower()
            if fn_l.endswith(".uvprojx"):
                uvprojx_list.append(Path(dirpath) / fn)
            elif fn_l.endswith(".ioc"):
                ioc_list.append(Path(dirpath) / fn)

    if uvprojx_list:
        snap.keil = _parse_keil_project(uvprojx_list[0])
        if len(uvprojx_list) > 1:
            snap.notes.append(f"目录下存在 {len(uvprojx_list)} 个 .uvprojx，当前主审计首个: {uvprojx_list[0].name}")

    for ioc in ioc_list[:3]:
        snap.cubemx_iocs.append(_parse_cubemx_ioc(ioc))

    snap.cmake = _parse_cmake_project(root)

    # 判定工程类型与目标芯片家族（严格依据实证，不乱猜）
    has_keil = snap.keil is not None
    has_cmake = snap.cmake is not None
    is_hpm = bool(snap.cmake and snap.cmake.is_hpm_project)

    # 收集所有芯片名称线索
    mcu_clues: list[str] = []
    if snap.keil and snap.keil.device_name:
        mcu_clues.append(snap.keil.device_name)
    for ioc in snap.cubemx_iocs:
        if ioc.mcu_name:
            mcu_clues.append(ioc.mcu_name)
    if snap.cmake:
        if snap.cmake.detected_mcu:
            mcu_clues.append(snap.cmake.detected_mcu)
        if snap.cmake.hpm_board:
            mcu_clues.append(snap.cmake.hpm_board)
        for cfg in snap.cmake.openocd_configs:
            mcu_clues.extend(cfg.targets)
            mcu_clues.extend(cfg.boards)

    joined_clues = " ".join(mcu_clues)
    snap.target_family = classify_target_family(joined_clues)
    snap.target_mcu = mcu_clues[0] if mcu_clues else ""

    if (is_hpm and not has_keil and not snap.cubemx_iocs) or snap.target_family.is_hpm:
        snap.project_kind = ProjectKind.CMAKE_HPM if not has_keil else ProjectKind.MIXED
        snap.expected_protocol = "JTAG"
        if snap.target_family == TargetFamily.UNKNOWN:
            snap.target_family = TargetFamily.HPM6750
    elif has_keil and has_cmake:
        snap.project_kind = ProjectKind.MIXED
        snap.expected_protocol = "SWD"
    elif has_keil:
        snap.project_kind = ProjectKind.KEIL_STM32
        snap.expected_protocol = "SWD"
    elif has_cmake:
        snap.project_kind = ProjectKind.CMAKE_STM32
        snap.expected_protocol = "SWD"
    else:
        snap.project_kind = ProjectKind.UNKNOWN
        snap.expected_protocol = "UNKNOWN"

    snap.artifacts = _collect_project_artifacts(root, snap.keil, snap.cmake)
    return snap
