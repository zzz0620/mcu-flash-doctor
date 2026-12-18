"""本机真实环境只读探针 + PySide6 GUI 冒烟实测。"""

from __future__ import annotations

import os
from pathlib import Path

from src.engine.diagnoser import run_full_diagnosis
from src.engine.report_exporter import render_markdown_report
from src.probes.env_probe import probe_environment
from src.probes.process_probe import probe_processes_and_ports
from src.probes.usb_probe import probe_usb_devices
from src.rules_loader import load_rules


def test_live_readonly_probes_on_host() -> None:
    rules = load_rules()
    assert rules.load_error == ""
    assert len(rules.log_rules) >= 20

    usb = probe_usb_devices(rules)
    assert usb.probe_ok is True
    assert usb.raw_usb_count > 0

    proc = probe_processes_and_ports()
    assert proc.probe_ok is True

    env = probe_environment()
    assert env.python_version != ""
    # 本机真实存在先楫 sdk_env 的 OpenOCD 且不含 STM32 target（验证真实变体鉴别）
    hpm_ocds = [o for o in env.openocd_installs if "sdk_env" in o.executable.lower()]
    if hpm_ocds:
        assert hpm_ocds[0].supports_hpm is True
        assert hpm_ocds[0].supports_stm32 is False

    # 若本机存在 MDK Keil，验证路径与编译器字段正常（不强绑定单一机器的授权变体，确保跨机可移植）
    mdk_keils = [k for k in env.keil_installs if "mdk" in k.root_dir.lower()]
    if mdk_keils:
        assert mdk_keils[0].root_dir != ""
        assert mdk_keils[0].has_ac5 or mdk_keils[0].has_ac6 or mdk_keils[0].tools_ini != ""

    # 若本机存在 Keil，验证不会在导出报告中泄露任何 LIC 行
    rep = run_full_diagnosis(project_dir="", run_hw_probe=False, rules=rules)
    md = render_markdown_report(rep)
    assert "LIC0=" not in md or "***REDACTED***" in md


def test_gui_headless_smoke() -> None:
    """在离屏模式下真实实例化 PySide6 MainWindow 并验证核心 UI 与数据绑定无异常。"""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    from src.gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    # 等待启动时的后台只读自检线程安全结束
    if win._diag_worker is not None:
        win._diag_worker.wait(10000)
    app.processEvents()

    assert win.tbl_rules.rowCount() >= 20
    assert win.current_report is not None
    assert win.item_list.count() > 0
    assert win.progress_bar.value() == 100
    assert win.current_report.verdict is not None
    assert win.current_report.verdict.badge in win.verdict_badge_lbl.text()

    # 测试粘贴报错日志联合分析 -> 总判定必须变为「不能烧录」
    win.log_input.setPlainText("Error: libusb_open() failed with LIBUSB_ERROR_NOT_SUPPORTED")
    win.start_diagnosis(run_hw_probe=False)
    if win._diag_worker is not None:
        win._diag_worker.wait(10000)
    app.processEvents()

    rule_ids = {it.rule_id for it in win.current_report.items}
    assert "LOG_USB_LIBUSB_NOT_SUPPORTED" in rule_ids
    assert win.progress_bar.value() == 100
    assert "不能烧录" in win.verdict_badge_lbl.text()
    win.close()
