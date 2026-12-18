"""外部 YAML 规则库与芯片知识库加载器（全面兼容源码运行与 PyInstaller frozen 打包）。"""

from __future__ import annotations

import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import CheckStatus, DiagnosticDomain, ProbeVendor


@dataclass
class CompiledLogRule:
    rule_id: str
    title: str
    domain: DiagnosticDomain
    severity: CheckStatus
    priority: int
    applies_to: list[str]
    category_tag: str
    patterns: list[re.Pattern[str]]
    raw_patterns: list[str]
    summary: str
    fixes: list[str]
    commands: list[str] = field(default_factory=list)


@dataclass
class UsbProbeSignature:
    vid: str
    pid: str
    vendor: ProbeVendor
    name: str
    supports_swd: bool
    supports_jtag: bool
    jtag_uncertain: bool
    interface_hint: str


@dataclass
class RulesDatabase:
    rules_path: Path
    stm32_dev_ids: dict[str, str]
    hpm_jtag_idcodes: dict[str, str]
    flash_ranges: dict[str, dict[str, Any]]
    usb_probes: list[UsbProbeSignature]
    log_rules: list[CompiledLogRule]
    load_error: str = ""


_DOMAIN_MAP = {d.value: d for d in DiagnosticDomain}
_VENDOR_MAP = {v.value: v for v in ProbeVendor}
_STATUS_MAP = {s.value: s for s in CheckStatus}


def default_rules_path() -> Path:
    """定位规则库路径：
    - 源码模式：<repo>/rules/flash_rules.yaml
    - PyInstaller frozen 模式：
      1) 优先使用 exe 同级目录 rules/flash_rules.yaml（支持战队直接编辑并持久化热重载）；
      2) 若首次运行旁路不存在，自动从内置 _MEIPASS 复制一份到 exe 同级 rules/；
      3) 若 exe 位于只读目录（如 Program Files），回退释放到 %LOCALAPPDATA%\\MCUFlashDoctor\\rules\\；
      4) 若全部不可写，最终回退只读 _MEIPASS 内置副本。
    """
    if not getattr(sys, "frozen", False):
        return Path(__file__).resolve().parent.parent / "rules" / "flash_rules.yaml"

    exe_dir = Path(sys.executable).resolve().parent
    external_rules = exe_dir / "rules" / "flash_rules.yaml"
    if external_rules.is_file():
        return external_rules

    bundled = Path(getattr(sys, "_MEIPASS", exe_dir)) / "rules" / "flash_rules.yaml"
    if bundled.is_file():
        # 优先释放至 exe 同级目录以便用户直接编辑
        for dest in (
            external_rules,
            Path(os.environ.get("LOCALAPPDATA", "")) / "MCUFlashDoctor" / "rules" / "flash_rules.yaml"
            if os.environ.get("LOCALAPPDATA")
            else None,
        ):
            if dest is None:
                continue
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(bundled, dest)
                return dest
            except OSError:
                continue
        return bundled
    return external_rules


def load_rules(path: Path | str | None = None) -> RulesDatabase:
    """加载并编译外部 YAML 规则库；入口处捕获格式/正则异常，避免误编辑导致崩溃。"""
    target_path = Path(path) if path else default_rules_path()
    if not target_path.exists():
        return RulesDatabase(
            rules_path=target_path,
            stm32_dev_ids={},
            hpm_jtag_idcodes={},
            flash_ranges={},
            usb_probes=[],
            log_rules=[],
            load_error=f"规则库文件不存在: {target_path}",
        )

    try:
        raw = yaml.safe_load(target_path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError("规则库顶层必须是 YAML 字典对象")

        chips = raw.get("chips", {}) or {}
        stm32_dev_ids = {str(k).lower(): str(v) for k, v in (chips.get("stm32_dev_ids") or {}).items()}
        hpm_jtag_idcodes = {str(k).lower(): str(v) for k, v in (chips.get("hpm_jtag_idcodes") or {}).items()}
        flash_ranges = chips.get("flash_ranges") or {}

        usb_probes: list[UsbProbeSignature] = []
        for entry in raw.get("usb_probes") or []:
            usb_probes.append(
                UsbProbeSignature(
                    vid=str(entry.get("vid", "")).upper(),
                    pid=str(entry.get("pid", "*")).upper(),
                    vendor=_VENDOR_MAP.get(str(entry.get("vendor", "")), ProbeVendor.UNKNOWN),
                    name=str(entry.get("name", "未知调试器")),
                    supports_swd=bool(entry.get("supports_swd", False)),
                    supports_jtag=bool(entry.get("supports_jtag", False)),
                    jtag_uncertain=bool(entry.get("jtag_uncertain", False)),
                    interface_hint=str(entry.get("interface_hint", "")),
                )
            )

        log_rules: list[CompiledLogRule] = []
        for idx, entry in enumerate(raw.get("log_rules") or []):
            if not isinstance(entry, dict) or "id" not in entry:
                raise KeyError(f"第 {idx + 1} 条 log_rules 缺少必填字段 `id`")
            raw_patterns = [str(p) for p in (entry.get("patterns") or [])]
            compiled = [re.compile(p, re.IGNORECASE) for p in raw_patterns]
            log_rules.append(
                CompiledLogRule(
                    rule_id=str(entry["id"]),
                    title=str(entry.get("title", entry["id"])),
                    domain=_DOMAIN_MAP.get(str(entry.get("domain", "")), DiagnosticDomain.LOG_ERROR),
                    severity=_STATUS_MAP.get(str(entry.get("severity", "FAIL")), CheckStatus.FAIL),
                    priority=int(entry.get("priority", 50)),
                    applies_to=[str(x).lower() for x in (entry.get("applies_to") or ["all"])],
                    category_tag=str(entry.get("category_tag", "")),
                    patterns=compiled,
                    raw_patterns=raw_patterns,
                    summary=str(entry.get("summary", "")),
                    fixes=[str(f) for f in (entry.get("fixes") or [])],
                    commands=[str(c) for c in (entry.get("commands") or [])],
                )
            )

        log_rules.sort(key=lambda r: r.priority)
        return RulesDatabase(
            rules_path=target_path,
            stm32_dev_ids=stm32_dev_ids,
            hpm_jtag_idcodes=hpm_jtag_idcodes,
            flash_ranges=flash_ranges,
            usb_probes=usb_probes,
            log_rules=log_rules,
        )
    except (OSError, yaml.YAMLError, re.error, KeyError, TypeError, ValueError) as exc:
        return RulesDatabase(
            rules_path=target_path,
            stm32_dev_ids={},
            hpm_jtag_idcodes={},
            flash_ranges={},
            usb_probes=[],
            log_rules=[],
            load_error=f"规则库解析失败 ({target_path.name}): {exc}",
        )
