"""多工具链烧录日志指纹归因分析器。"""

from __future__ import annotations

from ..models import LogMatch, TargetFamily
from ..rules_loader import RulesDatabase


def analyze_flash_log(
    log_text: str,
    rules: RulesDatabase,
    target_family: TargetFamily = TargetFamily.UNKNOWN,
) -> list[LogMatch]:
    """根据外部 YAML 规则库匹配报错日志，并按目标平台过滤不相关误报。"""
    if not log_text or not log_text.strip():
        return []

    lines = log_text.splitlines()
    matches: list[LogMatch] = []

    for rule in rules.log_rules:
        # 平台相关性过滤：如果已明确为 HPM6750，仅在日志确实显式出现关键词时才允许命中，跳过明显互斥的平台规则
        if target_family.is_hpm and "hpm" not in rule.applies_to and "all" not in rule.applies_to:
            # 若日志里根本没出现 STM32 / Keil / ST-LINK 字样，绝不误匹配 STM32 规则
            if not any(k in log_text.lower() for k in ("stm32", "keil", "st-link", "stlink", "uv4")):
                continue
        if target_family.is_stm32 and "stm32" not in rule.applies_to and "all" not in rule.applies_to:
            if not any(k in log_text.lower() for k in ("hpm", "xpi", "riscv")):
                continue

        matched_lines: list[str] = []
        for line in lines:
            s = line.strip()
            if not s:
                continue
            if any(pat.search(s) for pat in rule.patterns):
                short = s[:240]
                if short not in matched_lines:
                    matched_lines.append(short)
                    if len(matched_lines) >= 5:
                        break

        if matched_lines:
            matches.append(
                LogMatch(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    domain=rule.domain,
                    severity=rule.severity,
                    matched_lines=matched_lines,
                    summary=rule.summary,
                    fixes=list(rule.fixes),
                    commands=list(rule.commands),
                    applies_to=list(rule.applies_to),
                    category_tag=rule.category_tag,
                    priority=rule.priority,
                )
            )

    # 若同时命中了具体的 Keil 错误和泛化的 `LOG_KEIL_FLASH_DOWNLOAD_FAILED`，把泛化条优先级大幅后移避免干扰判断
    has_specific_keil = any(
        m.rule_id != "LOG_KEIL_FLASH_DOWNLOAD_FAILED" and m.rule_id.startswith("LOG_KEIL_")
        for m in matches
    ) or any(
        m.category_tag in ("target_connect_fail", "flash_protected", "verify_mismatch", "probe_not_found_stlink")
        for m in matches
    )
    if has_specific_keil:
        for m in matches:
            if m.rule_id == "LOG_KEIL_FLASH_DOWNLOAD_FAILED":
                m.priority = 90
                m.summary = "此为 Keil 汇总提示，具体根因请优先查看上方已定位的明细错误。"

    matches.sort(key=lambda m: m.priority)
    return matches
