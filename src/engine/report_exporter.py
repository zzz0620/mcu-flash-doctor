"""脱敏排障报告导出器（Markdown / JSON）：自动屏蔽 Keil LIC 密钥与敏感令牌。"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import CheckStatus, ConfidenceLevel, DiagnosisReport

_SENSITIVE_PATTERNS = [
    (re.compile(r"(LIC\d*\s*=\s*)[^\r\n]+", re.IGNORECASE), r"\1***REDACTED***"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE), r"\1***REDACTED***"),
    (re.compile(r"(token|password|secret|apikey|api_key)\s*[:=]\s*\S+", re.IGNORECASE), r"\1=***REDACTED***"),
    (re.compile(r"([A-Za-z]:[/\\]Users[/\\])([^/\\\r\n\"'`\s]+)", re.IGNORECASE), r"\1<USER>"),
]

_STATUS_LABEL = {
    CheckStatus.FAIL: "❌ FAIL (已实证失败)",
    CheckStatus.WARN: "⚠️ WARN (风险预警)",
    CheckStatus.UNKNOWN: "❓ UNKNOWN (物理边界/待核实)",
    CheckStatus.PASS: "✅ PASS (已实证通过)",
    CheckStatus.SKIPPED: "⏭️ SKIPPED (不适用/未运行)",
}

_CONF_LABEL = {
    ConfidenceLevel.VERIFIED_FACT: "已实证",
    ConfidenceLevel.LOG_INFERRED: "日志推断",
    ConfidenceLevel.BOUNDARY_HINT: "物理边界排查",
}


def sanitize_text(text: str) -> str:
    out = text
    for pat, repl in _SENSITIVE_PATTERNS:
        out = pat.sub(repl, out)
    return out


def render_markdown_report(report: DiagnosisReport) -> str:
    counts = report.counts()
    lines: list[str] = [
        "# MCU Flash Doctor 烧录故障诊断报告",
        "",
    ]
    if report.verdict:
        lines.append(f"- **最终判定**: **{report.verdict.badge}** — {report.verdict.reason}")
        lines.append(f"- **实证范围**: {report.verdict.evidence_scope}")
    lines.extend([
        f"- **生成时间**: {report.generated_at}",
        f"- **工程目录**: `{report.project_dir or '(未选择)'}`",
        f"- **模式**: `{report.mode_override}`",
        f"- **结论统计**: FAIL={counts['FAIL']} | WARN={counts['WARN']} | UNKNOWN={counts['UNKNOWN']} | PASS={counts['PASS']} | SKIPPED={counts['SKIPPED']}",
        "",
    ])

    if report.project and report.project.exists:
        p = report.project
        lines.extend([
            "## 一、工程识别摘要",
            f"- 工程类型: `{report.effective_kind.value}`",
            f"- 目标芯片家族: `{report.effective_family.value}` (`{p.target_mcu or '未显式识别'}`)",
            f"- 预期调试协议: `{report.effective_protocol}`",
            "",
        ])

    lines.append("## 二、诊断结论（按优先级排序）")
    lines.append("")
    for idx, it in enumerate(report.items, start=1):
        lines.append(f"### {idx}. [{_STATUS_LABEL[it.status]}] [{_CONF_LABEL[it.confidence]}] {it.title}")
        lines.append(f"- **归属域**: {it.domain.value} (`{it.rule_id}`)")
        lines.append(f"- **说明**: {it.summary}")
        if it.evidence:
            lines.append("- **证据链**:")
            for ev in it.evidence:
                lines.append(f"  - `{sanitize_text(ev)}`")
        if it.fixes:
            lines.append("- **修复建议**:")
            for fx in it.fixes:
                lines.append(f"  - {fx}")
        if it.commands:
            lines.append("- **参考命令**:")
            for cmd in it.commands:
                lines.append(f"  - `{cmd}`")
        lines.append("")

    if report.usb:
        lines.append("## 三、本机 USB 调试器快照")
        if report.usb.devices:
            for d in report.usb.devices:
                lines.append(
                    f"- `{d.name}` | VID:`{d.vid}` PID:`{d.pid}` | 驱动:`{d.service}` | 状态:`{d.problem_desc}` | 串口:`{', '.join(d.serial_ports) or '无'}`"
                )
        else:
            lines.append("- 未检测到在位 USB 调试器")
        lines.append("")

    if report.env:
        e = report.env
        lines.append("## 四、本机工具链快照")
        lines.append(f"- 系统: `{e.os_info}` | Python: `{e.python_version}`")
        lines.append(f"- arm-none-eabi-gcc: `{e.arm_gcc_path or '未找到'}`")
        lines.append(f"- riscv32-unknown-elf-gcc: `{e.riscv_gcc_path or '未找到'}`")
        lines.append(f"- cmake: `{e.cmake_path or '未找到'}` | ninja: `{e.ninja_path or '未找到'}`")
        lines.append(f"- HPM_SDK_BASE: `{e.hpm_sdk_base or '未找到'}` ({e.hpm_sdk_source})")
        lines.append(f"- 发现 OpenOCD ({len(e.openocd_installs)} 个):")
        for o in e.openocd_installs:
            tag = "工具内置" if o.is_bundled else f"PATH顺位:{o.path_priority}"
            lines.append(
                f"  - `{o.executable}` | {tag} | STM32:{o.supports_stm32} | HPM:{o.supports_hpm} | {o.version_line}"
            )
        lines.append(f"- 发现 Keil ({len(e.keil_installs)} 个):")
        for k in e.keil_installs:
            lines.append(
                f"  - `{k.root_dir}` | variant:`{k.tool_variant}` | AC5:{k.has_ac5} | AC6:{k.has_ac6} | Packs:{len(k.installed_packs)}"
            )
        lines.append("")

    if report.log_raw.strip():
        lines.extend([
            "## 五、原始烧录日志片段（已脱敏）",
            "```text",
            sanitize_text(report.log_raw.strip()[:4000]),
            "```",
            "",
        ])

    return sanitize_text("\n".join(lines))


def export_report_to_file(report: DiagnosisReport, output_path: Path | str) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.suffix.lower() == ".json":
        payload = {
            "generated_at": report.generated_at,
            "project_dir": report.project_dir,
            "mode_override": report.mode_override,
            "verdict": report.verdict.to_dict() if report.verdict else None,
            "counts": report.counts(),
            "items": [it.to_dict() for it in report.items],
            "usb_devices": [d.to_dict() for d in (report.usb.devices if report.usb else [])],
        }
        dest.write_text(sanitize_text(json.dumps(payload, ensure_ascii=False, indent=2)), encoding="utf-8")
    else:
        dest.write_text(render_markdown_report(report), encoding="utf-8")
    return dest
