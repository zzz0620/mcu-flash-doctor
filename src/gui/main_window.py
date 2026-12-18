"""MCU Flash Doctor PySide6 主窗口。"""

from __future__ import annotations

import html
import os
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QCloseEvent, QColor, QDesktopServices, QDragEnterEvent, QDropEvent, QFont
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ..engine.recovery import RecoveryAction, RecoveryPlan, RecoveryRunResult, build_recovery_plan
from ..engine.report_exporter import export_report_to_file, render_markdown_report
from ..engine.runner import ManagedRunResult
from ..models import CheckStatus, DiagnosisReport, DiagnosticItem, FlashVerdict, ProbeVendor, TargetFamily, VerdictLevel
from ..probes.process_probe import probe_processes_and_ports
from ..probes.usb_probe import probe_usb_devices
from ..rules_loader import RulesDatabase, load_rules
from .theme import CONFIDENCE_TEXT, DARK_THEME_QSS, STATUS_BADGE_TEXT, STATUS_COLORS, VERDICT_STYLES
from .workers import DiagnosisWorker, ManagedFlashWorker, RecoveryWorker


class MainWindow(QMainWindow):
    def __init__(self, initial_project_dir: str = "") -> None:
        super().__init__()
        self.setWindowTitle("MCU Flash Doctor — STM32 / HPM6750 烧录故障多维诊断仪")
        self.resize(1340, 840)
        self.setMinimumSize(1060, 680)
        self.setAcceptDrops(True)

        self.rules: RulesDatabase = load_rules()
        self.current_report: DiagnosisReport | None = None
        self.active_filter: str = "ALL"
        self._diag_worker: DiagnosisWorker | None = None
        self._flash_worker: ManagedFlashWorker | None = None
        self._recovery_worker: RecoveryWorker | None = None
        self._last_recovery_plan: RecoveryPlan | None = None
        self._last_synced_project_dir: str = ""
        self._filtered_items: list[DiagnosticItem] = []

        self._build_ui()
        self.setStyleSheet(DARK_THEME_QSS)
        self._populate_rules_table()
        self._on_recovery_option_changed()

        if initial_project_dir:
            self.project_edit.setText(initial_project_dir)

        # 启动后自动执行一次非侵入式本机体检（不含硬件探针）
        self.start_diagnosis(run_hw_probe=False)

    # ==================== UI 搭建 ====================
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(12, 12, 12, 8)
        root_layout.setSpacing(10)

        # 1. 顶部操作栏
        top_bar = QFrame()
        top_bar.setObjectName("TopBar")
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(12, 10, 12, 10)
        top_layout.setSpacing(8)

        lbl_proj = QLabel("工程目录:")
        lbl_proj.setStyleSheet("font-weight: 600; color: #CBD5E1;")
        self.project_edit = QLineEdit()
        self.project_edit.setPlaceholderText("选择或拖入 Keil / CMake (STM32 或 HPM6750) 工程目录（留空则仅体检本机环境与日志）")
        btn_browse = QPushButton("浏览...")
        btn_browse.clicked.connect(self._browse_project_dir)

        lbl_mode = QLabel("目标模式:")
        lbl_mode.setStyleSheet("font-weight: 600; color: #CBD5E1;")
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("自动识别 (AUTO)", "AUTO")
        self.mode_combo.addItem("STM32 - Keil MDK", "STM32_KEIL")
        self.mode_combo.addItem("STM32 - CMake+OpenOCD", "STM32_CMAKE")
        self.mode_combo.addItem("HPM6750 - CMake+OpenOCD", "HPM6750_CMAKE")
        self.mode_combo.setMinimumWidth(185)

        self.btn_diag = QPushButton("全面诊断 (静态+本机)")
        self.btn_diag.setObjectName("PrimaryBtn")
        self.btn_diag.clicked.connect(lambda: self.start_diagnosis(run_hw_probe=False))

        self.btn_hw_diag = QPushButton("含硬件探针诊断 (只读)")
        self.btn_hw_diag.setObjectName("ProbeBtn")
        self.btn_hw_diag.setToolTip("执行安全只读 SWD/JTAG 低速探针：实测 IDCODE、芯片真身、目标电压、读保护与 Under Reset 状态（绝不擦写 Flash）")
        self.btn_hw_diag.clicked.connect(lambda: self.start_diagnosis(run_hw_probe=True))

        self.btn_export = QPushButton("导出排障报告")
        self.btn_export.clicked.connect(self._export_report)

        self.btn_copy_md = QPushButton("复制报告发群")
        self.btn_copy_md.clicked.connect(self._copy_report_clipboard)

        top_layout.addWidget(lbl_proj)
        top_layout.addWidget(self.project_edit, 1)
        top_layout.addWidget(btn_browse)
        top_layout.addWidget(lbl_mode)
        top_layout.addWidget(self.mode_combo)
        top_layout.addWidget(self.btn_diag)
        top_layout.addWidget(self.btn_hw_diag)
        top_layout.addWidget(self.btn_export)
        top_layout.addWidget(self.btn_copy_md)
        root_layout.addWidget(top_bar)

        # 1.5 总判定大横幅 + 真实进度条面板
        self.verdict_card = QFrame()
        self.verdict_card.setObjectName("VerdictCard")
        self.verdict_card.setStyleSheet(
            "QFrame#VerdictCard { background-color: #131C26; border: 2px solid #2C3A4B; border-radius: 8px; }"
        )
        vc_layout = QVBoxLayout(self.verdict_card)
        vc_layout.setContentsMargins(14, 10, 14, 10)
        vc_layout.setSpacing(6)

        vc_top = QHBoxLayout()
        vc_top.setSpacing(12)
        self.verdict_badge_lbl = QLabel("⏳ 等待检测")
        self.verdict_badge_lbl.setStyleSheet(
            "background-color: #1E293B; color: #E2E8F0; font-size: 16px; font-weight: 800; "
            "padding: 6px 14px; border-radius: 6px;"
        )
        vc_text_col = QVBoxLayout()
        vc_text_col.setSpacing(2)
        self.verdict_reason_lbl = QLabel("点击上方「全面诊断」或「含硬件探针诊断」，将自动给出「可以烧录 / 不能烧录」明确判定。")
        self.verdict_reason_lbl.setStyleSheet("color: #F8FAFC; font-size: 14px; font-weight: 600;")
        self.verdict_reason_lbl.setWordWrap(True)
        self.verdict_scope_lbl = QLabel("实证范围：待检测")
        self.verdict_scope_lbl.setStyleSheet("color: #94A3B8; font-size: 12px;")
        self.verdict_scope_lbl.setWordWrap(True)
        vc_text_col.addWidget(self.verdict_reason_lbl)
        vc_text_col.addWidget(self.verdict_scope_lbl)

        vc_top.addWidget(self.verdict_badge_lbl, 0, Qt.AlignmentFlag.AlignTop)
        vc_top.addLayout(vc_text_col, 1)
        vc_layout.addLayout(vc_top)

        prog_row = QHBoxLayout()
        prog_row.setSpacing(10)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat("%p%")
        self.progress_bar.setFixedHeight(22)
        self.progress_step_lbl = QLabel("进度：就绪")
        self.progress_step_lbl.setStyleSheet("color: #94A3B8; font-size: 12px;")
        self.progress_step_lbl.setMinimumWidth(260)
        self.btn_cancel_task = QPushButton("中止任务")
        self.btn_cancel_task.setVisible(False)
        self.btn_cancel_task.clicked.connect(self._cancel_active_task)
        prog_row.addWidget(self.progress_bar, 1)
        prog_row.addWidget(self.progress_step_lbl)
        prog_row.addWidget(self.btn_cancel_task)
        vc_layout.addLayout(prog_row)

        root_layout.addWidget(self.verdict_card)

        # 2. 五态 KPI 过滤栏 + 实时设备状态条
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.kpi_buttons: dict[str, QPushButton] = {}
        kpi_defs = [
            ("ALL", "全部结论", "#CBD5E1"),
            (CheckStatus.FAIL.value, "已实证失败 (FAIL)", STATUS_COLORS[CheckStatus.FAIL]),
            (CheckStatus.WARN.value, "风险预警 (WARN)", STATUS_COLORS[CheckStatus.WARN]),
            (CheckStatus.UNKNOWN.value, "物理边界/待核 (UNKNOWN)", STATUS_COLORS[CheckStatus.UNKNOWN]),
            (CheckStatus.PASS.value, "已实证通过 (PASS)", STATUS_COLORS[CheckStatus.PASS]),
            (CheckStatus.SKIPPED.value, "不适用/跳过 (SKIP)", STATUS_COLORS[CheckStatus.SKIPPED]),
        ]
        for key, label, color in kpi_defs:
            btn = QPushButton(f"{label}\n0")
            btn.setObjectName("KpiBtn")
            btn.setProperty("selected", key == "ALL")
            btn.setStyleSheet(f"QPushButton#KpiBtn {{ color: {color}; font-size: 12px; }}")
            btn.clicked.connect(lambda _checked=False, k=key: self._set_filter(k))
            self.kpi_buttons[key] = btn
            kpi_row.addWidget(btn, 1)
        root_layout.addLayout(kpi_row)

        # 实时摘要条（显示识别的芯片/工程/USB/进程状态）
        self.live_banner = QLabel("就绪：支持直接将工程目录或烧录日志文件拖入窗口。")
        self.live_banner.setObjectName("SummaryPanel")
        self.live_banner.setStyleSheet(
            "QLabel#SummaryPanel { background-color: #131C26; border: 1px solid #263241; "
            "border-radius: 6px; padding: 7px 12px; color: #CBD5E1; }"
        )
        root_layout.addWidget(self.live_banner)

        # 3. 主内容左右分栏
        splitter = QSplitter(Qt.Orientation.Horizontal)
        root_layout.addWidget(splitter, 1)

        # 左侧：诊断项列表
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 4, 0)
        left_layout.setSpacing(6)

        lbl_list = QLabel("诊断条目（按严重度与实证优先级排序，点击查看证据与修复）")
        lbl_list.setStyleSheet("font-weight: 600; color: #94A3B8;")
        self.item_list = QListWidget()
        self.item_list.currentRowChanged.connect(self._on_item_selected)
        left_layout.addWidget(lbl_list)
        left_layout.addWidget(self.item_list, 1)
        splitter.addWidget(left_panel)

        # 右侧：多标签工作区
        self.tabs = QTabWidget()
        splitter.addWidget(self.tabs)
        splitter.setSizes([430, 880])

        self._build_tab_detail()
        self._build_tab_log()
        self._build_tab_runner()
        self._build_tab_snapshot()
        self._build_tab_rules()
        self._build_tab_recovery()

        # 状态栏
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("MCU Flash Doctor 已就绪 | 所有诊断默认只读，绝不修改注册表或自动擦除 Flash")

    def _build_tab_detail(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)

        bar = QHBoxLayout()
        self.btn_show_all_issues = QPushButton("汇总全部 FAIL / WARN 卡片")
        self.btn_show_all_issues.clicked.connect(self._render_all_issues_summary)
        self.btn_copy_cmd = QPushButton("复制本项修复命令")
        self.btn_copy_cmd.setEnabled(False)
        self.btn_copy_cmd.clicked.connect(self._copy_selected_commands)
        bar.addWidget(self.btn_show_all_issues)
        bar.addWidget(self.btn_copy_cmd)
        bar.addStretch()
        lay.addLayout(bar)

        self.detail_browser = QTextBrowser()
        self.detail_browser.setOpenExternalLinks(True)
        lay.addWidget(self.detail_browser, 1)
        self.tabs.addTab(tab, "1. 诊断详情与修复")

    def _build_tab_log(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)

        top = QHBoxLayout()
        tip = QLabel("将 Keil Build Output / OpenOCD / CMake / VSCode 完整报错文本粘贴在下方，点击分析即可联合本机硬件做交叉归因：")
        tip.setStyleSheet("color: #94A3B8;")
        btn_paste = QPushButton("从剪贴板粘贴")
        btn_paste.clicked.connect(self._paste_log_from_clipboard)
        btn_load_file = QPushButton("导入日志文件...")
        btn_load_file.clicked.connect(self._load_log_file)
        btn_clear = QPushButton("清空")
        btn_clear.clicked.connect(lambda: self.log_input.clear())
        self.btn_analyze = QPushButton("立即联合诊断日志")
        self.btn_analyze.setObjectName("PrimaryBtn")
        self.btn_analyze.clicked.connect(lambda: self.start_diagnosis(run_hw_probe=False))

        top.addWidget(tip, 1)
        top.addWidget(btn_paste)
        top.addWidget(btn_load_file)
        top.addWidget(btn_clear)
        top.addWidget(self.btn_analyze)
        lay.addLayout(top)

        self.log_input = QPlainTextEdit()
        self.log_input.setFont(QFont("Consolas", 10))
        self.log_input.setPlaceholderText(
            "示例：\n"
            "- OpenOCD: Error: libusb_open() failed with LIBUSB_ERROR_NOT_SUPPORTED\n"
            "- OpenOCD: Error: init mode failed (unable to connect to the target)\n"
            "- Keil: No Algorithm found for: 08000000H / Error: Flash Download failed - \"Cortex-M4\"\n"
            "- HPM6750: JTAG scan chain interrogation failed: all ones"
        )
        lay.addWidget(self.log_input, 1)
        self.tabs.addTab(tab, "2. 报错日志粘贴分析")

    def _build_tab_runner(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)

        hint = QLabel(
            "托管烧录模式：在此运行你的 OpenOCD / CMake 烧录命令。成功时原样输出；失败时自动截获完整日志并触发交叉归因！"
        )
        hint.setStyleSheet("color: #94A3B8;")
        lay.addWidget(hint)

        cmd_row = QHBoxLayout()
        self.cmd_edit = QLineEdit()
        self.cmd_edit.setFont(QFont("Consolas", 10))
        self.cmd_edit.setPlaceholderText('例: openocd -f interface/cmsis-dap.cfg -f target/stm32f4x.cfg -c "program build/app.elf verify reset exit"')
        btn_suggest = QPushButton("根据本机环境自动推荐命令")
        btn_suggest.clicked.connect(self._suggest_flash_command)
        self.btn_run_flash = QPushButton("执行并监控烧录")
        self.btn_run_flash.setObjectName("PrimaryBtn")
        self.btn_run_flash.clicked.connect(self._start_managed_flash)
        cmd_row.addWidget(self.cmd_edit, 1)
        cmd_row.addWidget(btn_suggest)
        cmd_row.addWidget(self.btn_run_flash)
        lay.addLayout(cmd_row)

        self.runner_output = QPlainTextEdit()
        self.runner_output.setReadOnly(True)
        self.runner_output.setFont(QFont("Consolas", 10))
        lay.addWidget(self.runner_output, 1)
        self.tabs.addTab(tab, "3. 托管烧录监控")

    def _build_tab_snapshot(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)

        sub_tabs = QTabWidget()
        lay.addWidget(sub_tabs, 1)

        # USB 表
        self.tbl_usb = self._make_table(["设备名称", "厂商/类型", "VID:PID", "绑定驱动", "设备管理器状态", "SWD/JTAG", "关联串口"])
        sub_tabs.addTab(self.tbl_usb, "USB 调试器与驱动")

        # 进程表
        self.tbl_proc = self._make_table(["PID", "进程名", "分类", "监听端口", "命令行"])
        sub_tabs.addTab(self.tbl_proc, "进程与端口占用")

        # OpenOCD 与工具链表
        self.tbl_ocd = self._make_table(["OpenOCD 路径", "PATH顺位", "支持STM32", "支持HPM", "脚本目录", "版本"])
        sub_tabs.addTab(self.tbl_ocd, "OpenOCD 变体检测")

        # 工程、Keil、ELF 综合文本快照
        self.env_text = QPlainTextEdit()
        self.env_text.setReadOnly(True)
        self.env_text.setFont(QFont("Consolas", 10))
        sub_tabs.addTab(self.env_text, "Keil / 编译器 / 工程与 ELF 实测明细")

        self.tabs.addTab(tab, "4. 本机环境与硬件快照")

    def _build_tab_rules(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)

        bar = QHBoxLayout()
        self.lbl_rules_path = QLabel(f"规则库路径: {self.rules.rules_path}")
        self.lbl_rules_path.setStyleSheet("color: #94A3B8;")
        btn_open_dir = QPushButton("打开规则库目录")
        btn_open_dir.clicked.connect(self._open_rules_dir)
        btn_reload = QPushButton("热重载规则库")
        btn_reload.clicked.connect(self._reload_rules)
        bar.addWidget(self.lbl_rules_path, 1)
        bar.addWidget(btn_open_dir)
        bar.addWidget(btn_reload)
        lay.addLayout(bar)

        self.tbl_rules = self._make_table(["规则 ID", "归属域", "适用平台", "严重度", "标题", "特征正则数"])
        lay.addWidget(self.tbl_rules, 1)
        self.tabs.addTab(tab, "5. 可扩展规则库")

    def _build_tab_recovery(self) -> None:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)

        warn_banner = QLabel(
            "⚠️ 高危写操作区：用于破除固件软锁死 SWD、STM32 RDP Level 1 读保护或 HPM6750 启动跑飞。"
            "执行将不可逆擦除芯片原 Flash 数据！注：STM32 RDP Level 2 熔断或芯片物理烧毁无法靠软件救活。"
        )
        warn_banner.setWordWrap(True)
        warn_banner.setStyleSheet(
            "background-color: #2E1216; border: 1px solid #EF4444; border-radius: 6px; "
            "padding: 8px 10px; color: #FCA5A5; font-weight: 600;"
        )
        lay.addWidget(warn_banner)

        form = QGridLayout()
        form.setSpacing(8)

        form.addWidget(QLabel("目标芯片系列:"), 0, 0)
        self.rec_family_combo = QComboBox()
        for fam in (TargetFamily.STM32F1, TargetFamily.STM32F4, TargetFamily.STM32G4, TargetFamily.STM32H7, TargetFamily.HPM6750):
            self.rec_family_combo.addItem(fam.value, fam)
        self.rec_family_combo.currentIndexChanged.connect(self._on_recovery_option_changed)
        form.addWidget(self.rec_family_combo, 0, 1)

        form.addWidget(QLabel("救砖 / 写入模式:"), 0, 2)
        self.rec_action_combo = QComboBox()
        self.rec_action_combo.addItem("1. 强连全片擦除（破除 SWD 锁死 / HPM 擦 XPI 启动区）", RecoveryAction.MASS_ERASE)
        self.rec_action_combo.addItem("2. 解除读保护 RDP Level 1 + 自动全擦（仅 STM32）", RecoveryAction.UNLOCK_RDP1)
        self.rec_action_combo.addItem("3. 强连 + 硬写入指定新固件 (.elf / .hex / .bin)", RecoveryAction.FORCE_FLASH)
        self.rec_action_combo.currentIndexChanged.connect(self._on_recovery_option_changed)
        form.addWidget(self.rec_action_combo, 0, 3)

        self.rec_nrst_chk = QCheckBox("STM32 硬件复位 NRST (connect_assert_srst，需确认 RST 线有效)")
        self.rec_nrst_chk.setChecked(True)
        self.rec_nrst_chk.stateChanged.connect(self._on_recovery_option_changed)
        form.addWidget(self.rec_nrst_chk, 1, 0, 1, 2)

        self.rec_hla_chk = QCheckBox("ST-Link 兼容模式 (stlink-hla，老固件/山寨头连不上时勾选)")
        self.rec_hla_chk.setChecked(False)
        form.addWidget(self.rec_hla_chk, 1, 2, 1, 2)

        form.addWidget(QLabel("新固件文件:"), 2, 0)
        fw_row = QHBoxLayout()
        self.rec_fw_edit = QLineEdit()
        self.rec_fw_edit.setPlaceholderText("硬写入模式必选：选择架构匹配的 .elf / .hex / .bin 固件")
        self.btn_rec_fw = QPushButton("选择固件...")
        self.btn_rec_fw.clicked.connect(self._browse_recovery_firmware)
        fw_row.addWidget(self.rec_fw_edit, 1)
        fw_row.addWidget(self.btn_rec_fw)
        form.addLayout(fw_row, 2, 1, 1, 2)

        bin_row = QHBoxLayout()
        bin_row.addWidget(QLabel(".bin 基址:"))
        self.rec_bin_addr_edit = QLineEdit("0x08000000")
        self.rec_bin_addr_edit.setMaximumWidth(115)
        bin_row.addWidget(self.rec_bin_addr_edit)
        form.addLayout(bin_row, 2, 3)

        form.addWidget(QLabel("HPM 板级 cfg:"), 3, 0)
        self.rec_hpm_board_combo = QComboBox()
        self.rec_hpm_board_combo.setEditable(True)
        self.rec_hpm_board_combo.addItems(["boards/hpm6750evk2.cfg", "boards/hpm6750evkmini.cfg"])
        form.addWidget(self.rec_hpm_board_combo, 3, 1, 1, 3)

        form_wrap = QWidget()
        form_wrap.setLayout(form)
        lay.addWidget(form_wrap, 0)

        btn_row = QHBoxLayout()
        self.btn_rec_preview = QPushButton("生成命令与前置操作预览")
        self.btn_rec_preview.clicked.connect(self._preview_recovery_plan)
        self.btn_rec_exec = QPushButton("执行芯片救砖 / 硬写入 (需二次确认)")
        self.btn_rec_exec.setObjectName("DangerBtn")
        self.btn_rec_exec.clicked.connect(self._execute_recovery_with_confirm)
        btn_row.addWidget(self.btn_rec_preview)
        btn_row.addWidget(self.btn_rec_exec)
        btn_row.addStretch()
        lay.addLayout(btn_row)

        rec_splitter = QSplitter(Qt.Orientation.Vertical)
        self.rec_preview_box = QPlainTextEdit()
        self.rec_preview_box.setReadOnly(True)
        self.rec_preview_box.setFont(QFont("Consolas", 10))
        self.rec_preview_box.setMinimumHeight(80)
        self.rec_preview_box.setPlaceholderText("点击「生成命令与前置操作预览」查看前置手工步骤（如 NRST / BOOT0 / ISP 拨码）与底层 OpenOCD 命令。")
        rec_splitter.addWidget(self.rec_preview_box)

        self.rec_output_box = QPlainTextEdit()
        self.rec_output_box.setReadOnly(True)
        self.rec_output_box.setFont(QFont("Consolas", 10))
        self.rec_output_box.setMinimumHeight(80)
        self.rec_output_box.setPlaceholderText("救砖 / 硬写入实时输出日志将显示在这里...")
        rec_splitter.addWidget(self.rec_output_box)
        rec_splitter.setSizes([130, 180])
        lay.addWidget(rec_splitter, 1)

        self.tabs.addTab(tab, "6. 芯片救砖 / 硬刷 Flash")

    @staticmethod
    def _make_table(headers: list[str]) -> QTableWidget:
        tbl = QTableWidget(0, len(headers))
        tbl.setHorizontalHeaderLabels(headers)
        tbl.setAlternatingRowColors(True)
        tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        tbl.horizontalHeader().setStretchLastSection(True)
        tbl.verticalHeader().setVisible(False)
        return tbl

    # ==================== 窗口安全关闭与拖放支持 ====================
    def _is_any_worker_running(self) -> bool:
        return any(
            w is not None and w.isRunning()
            for w in (self._diag_worker, self._flash_worker, self._recovery_worker)
        )

    def _cancel_active_task(self) -> None:
        if self._flash_worker is not None and self._flash_worker.isRunning():
            self._flash_worker.request_cancel()
            self.status_bar.showMessage("正在中止托管烧录命令...", 3000)
        if self._recovery_worker is not None and self._recovery_worker.isRunning():
            self._recovery_worker.request_cancel()
            self.status_bar.showMessage("正在中止救砖 / 硬写入命令...", 3000)

    def closeEvent(self, event: QCloseEvent) -> None:
        writing = (self._flash_worker is not None and self._flash_worker.isRunning()) or (
            self._recovery_worker is not None and self._recovery_worker.isRunning()
        )
        if writing:
            ans = QMessageBox.warning(
                self,
                "烧录/救砖正在执行",
                "当前正在执行芯片烧录或救砖写入，强制关闭会中止 OpenOCD 进程。\n确认关闭窗口吗？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self._cancel_active_task()

        for worker in (self._flash_worker, self._recovery_worker, self._diag_worker):
            if worker is not None and worker.isRunning():
                worker.wait(5000)
        event.accept()

    def _read_text_limited(self, path: Path, max_bytes: int = 2 * 1024 * 1024) -> str:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                raw = fh.read(max_bytes)
                return f"[日志超过 2MB，已自动截取末尾 2MB]\n" + raw.decode("utf-8", errors="replace")
            return fh.read().decode("utf-8", errors="replace")

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        if self._is_any_worker_running():
            self.status_bar.showMessage("当前已有后台任务在运行，请等待完成或中止后再拖入。", 4000)
            return
        urls = event.mimeData().urls()
        if not urls:
            return
        local = Path(urls[0].toLocalFile())
        if local.is_dir():
            self.project_edit.setText(str(local))
            self.start_diagnosis(run_hw_probe=False)
        elif local.is_file():
            name_l = local.name.lower()
            ext_l = local.suffix.lower()
            # 优先识别工程特征文件（避免 CMakeLists.txt 被当成普通 .txt 日志）
            if name_l == "cmakelists.txt" or ext_l in (".uvprojx", ".uvoptx", ".ioc", ".cfg"):
                self.project_edit.setText(str(local.parent))
                self.start_diagnosis(run_hw_probe=False)
            elif ext_l in (".log", ".txt", ".out"):
                try:
                    self.log_input.setPlainText(self._read_text_limited(local))
                except OSError as exc:
                    QMessageBox.warning(self, "读取日志失败", f"无法读取文件 {local}:\n{exc}")
                    return
                self.tabs.setCurrentIndex(1)
                self.start_diagnosis(run_hw_probe=False)

    # ==================== 诊断与交互逻辑 ====================
    def _browse_project_dir(self) -> None:
        start = self.project_edit.text().strip() or str(Path.home())
        folder = QFileDialog.getExistingDirectory(self, "选择 STM32 / HPM6750 工程目录", start)
        if folder:
            self.project_edit.setText(folder)
            self.start_diagnosis(run_hw_probe=False)

    def _set_busy(self, busy: bool, msg: str = "", cancellable: bool = False) -> None:
        self.btn_diag.setEnabled(not busy)
        self.btn_hw_diag.setEnabled(not busy)
        self.btn_run_flash.setEnabled(not busy)
        self.btn_analyze.setEnabled(not busy)
        if hasattr(self, "btn_rec_preview"):
            self.btn_rec_preview.setEnabled(not busy)
        if hasattr(self, "btn_rec_exec"):
            self.btn_rec_exec.setEnabled(not busy)
        self.btn_cancel_task.setVisible(busy and cancellable)
        if msg:
            self.status_bar.showMessage(msg)

    def start_diagnosis(self, run_hw_probe: bool = False) -> None:
        if self._is_any_worker_running():
            self.status_bar.showMessage("当前已有后台任务运行中，请稍候完成。", 3000)
            return
        proj_dir = self.project_edit.text().strip()
        log_text = self.log_input.toPlainText()
        mode = str(self.mode_combo.currentData() or "AUTO")
        label = "正在执行全面诊断（含只读低速硬件探针）..." if run_hw_probe else "正在执行多维环境与工程静态诊断..."
        self._set_busy(True, label)
        self._set_verdict_running(label)

        self._diag_worker = DiagnosisWorker(proj_dir, log_text, run_hw_probe, mode, self.rules)
        self._diag_worker.progress_changed.connect(self._on_progress_changed)
        self._diag_worker.finished_report.connect(self._on_diagnosis_finished)
        self._diag_worker.failed_error.connect(self._on_diagnosis_failed)
        self._diag_worker.start()

    def _set_verdict_running(self, step_text: str) -> None:
        self.verdict_card.setStyleSheet(
            "QFrame#VerdictCard { background-color: #131C26; border: 2px solid #3B82F6; border-radius: 8px; }"
        )
        self.verdict_badge_lbl.setText("⏳ 正在检测...")
        self.verdict_badge_lbl.setStyleSheet(
            "background-color: #1D4ED8; color: #FFFFFF; font-size: 16px; font-weight: 800; "
            "padding: 6px 14px; border-radius: 6px;"
        )
        self.verdict_reason_lbl.setText(step_text)
        self.verdict_scope_lbl.setText("正在逐层采集工程配置、USB/驱动、进程端口与工具链实证数据...")
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(2)
        self.progress_bar.setStyleSheet("")
        self.progress_step_lbl.setText(step_text)

    def _on_progress_changed(self, pct: int, step_text: str) -> None:
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(max(0, min(100, pct)))
        self.progress_step_lbl.setText(step_text)
        self.status_bar.showMessage(f"[{pct}%] {step_text}")

    def _apply_verdict(self, verdict: FlashVerdict | None) -> None:
        if verdict is None:
            return
        bg, border, fg, icon = VERDICT_STYLES[verdict.level]
        self.verdict_card.setStyleSheet(
            f"QFrame#VerdictCard {{ background-color: {bg}; border: 2px solid {border}; border-radius: 8px; }}"
        )
        self.verdict_badge_lbl.setText(f"{icon} {verdict.badge}")
        self.verdict_badge_lbl.setStyleSheet(
            f"background-color: {border}; color: #0B1015; font-size: 16px; font-weight: 800; "
            "padding: 6px 14px; border-radius: 6px;"
        )
        self.verdict_reason_lbl.setText(verdict.reason)
        self.verdict_reason_lbl.setStyleSheet(f"color: {fg}; font-size: 14px; font-weight: 700;")
        self.verdict_scope_lbl.setText(verdict.evidence_scope)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)
        self.progress_bar.setStyleSheet(f"QProgressBar::chunk {{ background-color: {border}; border-radius: 5px; }}")
        self.progress_step_lbl.setText(f"完成：{verdict.badge}")

    def _on_diagnosis_failed(self, err: str) -> None:
        self._set_busy(False, f"诊断异常: {err}")
        self._apply_verdict(
            FlashVerdict(
                level=VerdictLevel.UNCERTAIN,
                badge="检测过程异常（无法确认）",
                reason=f"诊断引擎执行出错：{err}",
                evidence_scope="请检查输入目录权限或规则文件格式后重试。",
            )
        )
        QMessageBox.critical(self, "诊断运行异常", f"执行诊断时发生错误：\n{err}")

    def _on_diagnosis_finished(self, report: DiagnosisReport) -> None:
        self.current_report = report
        self._set_busy(False, f"诊断完成 ({report.generated_at}) — {report.verdict.badge if report.verdict else ''}")
        self._apply_verdict(report.verdict)
        self._update_kpis(report)
        self._update_live_banner(report)
        self._refresh_item_list()
        self._populate_snapshots(report)
        self._render_all_issues_summary()
        self._sync_recovery_defaults(report)

    def _update_kpis(self, report: DiagnosisReport) -> None:
        counts = report.counts()
        total = len(report.items)
        mapping = {
            "ALL": ("全部结论", total),
            CheckStatus.FAIL.value: ("已实证失败 (FAIL)", counts["FAIL"]),
            CheckStatus.WARN.value: ("风险预警 (WARN)", counts["WARN"]),
            CheckStatus.UNKNOWN.value: ("物理边界/待核 (UNKNOWN)", counts["UNKNOWN"]),
            CheckStatus.PASS.value: ("已实证通过 (PASS)", counts["PASS"]),
            CheckStatus.SKIPPED.value: ("不适用/跳过 (SKIP)", counts["SKIPPED"]),
        }
        for key, (label, num) in mapping.items():
            self.kpi_buttons[key].setText(f"{label}\n{num}")

    def _update_live_banner(self, report: DiagnosisReport) -> None:
        proj = report.project
        if proj and proj.exists:
            proj_str = (
                f"{report.effective_kind.value} / {report.effective_family.value} "
                f"({proj.target_mcu or '未指定型号'}, 协议:{report.effective_protocol})"
            )
        elif report.mode_override != "AUTO":
            proj_str = f"未选工程（手动模式: {report.effective_kind.value} / {report.effective_family.value}）"
        else:
            proj_str = "未选择工程（本机环境与日志模式）"
        usb_cnt = len(report.usb.devices) if report.usb else 0
        usb_str = (
            ", ".join(f"{d.vendor.value}[{d.service}]" for d in report.usb.devices[:3])
            if (report.usb and report.usb.devices)
            else "无调试器"
        )
        ocd_list = report.env.openocd_installs if report.env else []
        ocd_stm = sum(1 for o in ocd_list if o.supports_stm32 and not o.is_bundled)
        ocd_hpm = sum(1 for o in ocd_list if o.supports_hpm and not o.is_bundled)
        has_bundled = any(o.supports_stm32 and o.is_bundled for o in ocd_list)
        bundled_txt = "内置STM32=就绪" if has_bundled else "内置STM32=无"
        self.live_banner.setText(
            f"工程: {proj_str}   |   USB调试器 ({usb_cnt}): {usb_str}   |   OpenOCD: 本机(STM32={ocd_stm}/HPM={ocd_hpm}) / {bundled_txt}"
        )

    def _set_filter(self, filter_key: str) -> None:
        self.active_filter = filter_key
        for k, btn in self.kpi_buttons.items():
            btn.setProperty("selected", k == filter_key)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._refresh_item_list()

    def _refresh_item_list(self) -> None:
        self.item_list.clear()
        self._filtered_items.clear()
        if not self.current_report:
            return
        for it in self.current_report.items:
            if self.active_filter != "ALL" and it.status.value != self.active_filter:
                continue
            self._filtered_items.append(it)
            badge = STATUS_BADGE_TEXT[it.status]
            conf = CONFIDENCE_TEXT[it.confidence]
            row_text = f"[{badge}] [{conf}] {it.title}\n    域: {it.domain.value}  |  ID: {it.rule_id}"
            lw_item = QListWidgetItem(row_text)
            lw_item.setForeground(QColor(STATUS_COLORS[it.status]))
            self.item_list.addItem(lw_item)

    def _on_item_selected(self, row: int) -> None:
        if row < 0 or row >= len(self._filtered_items):
            self.btn_copy_cmd.setEnabled(False)
            return
        item = self._filtered_items[row]
        self.btn_copy_cmd.setEnabled(bool(item.commands))
        self.detail_browser.setHtml(self._format_item_html(item))
        self.tabs.setCurrentIndex(0)

    def _format_item_html(self, item: DiagnosticItem) -> str:
        color = STATUS_COLORS[item.status]
        badge = html.escape(STATUS_BADGE_TEXT[item.status])
        conf = html.escape(CONFIDENCE_TEXT[item.confidence])
        ev_html = "".join(f"<li><code>{html.escape(e)}</code></li>" for e in item.evidence) or "<li>(无额外证据项)</li>"
        fix_html = "".join(f"<li>{html.escape(f)}</li>" for f in item.fixes) or "<li>无需额外修复操作。</li>"
        cmd_block = ""
        if item.commands:
            cmds = "\n".join(html.escape(c) for c in item.commands)
            cmd_block = f"<h3 style='color:#38BDF8;'>可直接复制执行的参考命令</h3><pre style='background:#0B1015;padding:10px;border:1px solid #263241;border-radius:6px;color:#E2E8F0;'>{cmds}</pre>"

        return f"""
        <div style="font-family:'Microsoft YaHei UI',sans-serif;line-height:1.65;">
            <div style="margin-bottom:8px;">
                <span style="background:{color};color:#0B1015;font-weight:700;padding:3px 9px;border-radius:4px;">{badge}</span>
                <span style="background:#1E293B;color:#93C5FD;font-weight:600;padding:3px 9px;border-radius:4px;margin-left:6px;">置信度: {conf}</span>
                <span style="color:#94A3B8;margin-left:8px;">域: {html.escape(item.domain.value)} ({html.escape(item.rule_id)})</span>
            </div>
            <h2 style="color:#F8FAFC;margin-top:6px;">{html.escape(item.title)}</h2>
            <p style="color:#CBD5E1;font-size:14px;">{html.escape(item.summary)}</p>
            <h3 style="color:#93C5FD;">实测证据链</h3>
            <ul style="color:#E2E8F0;">{ev_html}</ul>
            <h3 style="color:#34D399;">修复建议</h3>
            <ol style="color:#E2E8F0;">{fix_html}</ol>
            {cmd_block}
        </div>
        """

    def _render_all_issues_summary(self) -> None:
        if not self.current_report:
            self.status_bar.showMessage("尚无诊断结果，请先点击「全面诊断」。", 3000)
            return
        critical = [
            it for it in self.current_report.items
            if it.status in (CheckStatus.FAIL, CheckStatus.WARN, CheckStatus.UNKNOWN)
        ]
        if not critical:
            self.detail_browser.setHtml(
                "<h2 style='color:#22C55E;'>当前全部已启用检查项均已实证通过，未发现阻断性烧录故障！</h2>"
                "<p style='color:#CBD5E1;'>若实际烧录仍异常，请粘贴报错日志或点击「含硬件探针诊断 (只读)」进行底层 SWD/JTAG 实测。</p>"
            )
            return

        blocks = ["<h2 style='color:#F8FAFC;'>异常、预警与物理边界汇总（点击左侧条目可看单条完整详情）</h2>"]
        for it in critical:
            color = STATUS_COLORS[it.status]
            badge = html.escape(STATUS_BADGE_TEXT[it.status])
            conf = html.escape(CONFIDENCE_TEXT[it.confidence])
            top_fix = html.escape(it.fixes[0]) if it.fixes else "点击左侧查看详情"
            blocks.append(
                f"<div style='border-left:4px solid {color};background:#131B24;padding:8px 12px;margin-bottom:10px;border-radius:4px;'>"
                f"<b style='color:{color};'>[{badge}]</b> <span style='color:#93C5FD;'>[{conf}]</span> "
                f"<b style='color:#F8FAFC;'>{html.escape(it.title)}</b><br/>"
                f"<span style='color:#CBD5E1;'>{html.escape(it.summary)}</span><br/>"
                f"<span style='color:#34D399;'>首要建议: {top_fix}</span>"
                f"</div>"
            )
        self.detail_browser.setHtml("".join(blocks))

    def _copy_selected_commands(self) -> None:
        row = self.item_list.currentRow()
        if 0 <= row < len(self._filtered_items) and self._filtered_items[row].commands:
            QApplication.clipboard().setText("\n".join(self._filtered_items[row].commands))
            self.status_bar.showMessage("已复制参考命令到剪贴板", 4000)

    def _populate_snapshots(self, report: DiagnosisReport) -> None:
        # 1. USB 表
        self.tbl_usb.setRowCount(0)
        if report.usb:
            for d in report.usb.devices:
                r = self.tbl_usb.rowCount()
                self.tbl_usb.insertRow(r)
                proto = "/".join([p for p, ok in (("SWD", d.supports_swd), ("JTAG", d.supports_jtag)) if ok]) or "未知"
                vals = [d.name, d.vendor.value, f"{d.vid}:{d.pid}", d.service, d.problem_desc, proto, ", ".join(d.serial_ports) or "-"]
                for c, v in enumerate(vals):
                    cell = QTableWidgetItem(v)
                    if c == 4 and d.problem_code != 0:
                        cell.setForeground(QColor(STATUS_COLORS[CheckStatus.FAIL]))
                    self.tbl_usb.setItem(r, c, cell)
        self.tbl_usb.resizeColumnsToContents()

        # 2. 进程表
        self.tbl_proc.setRowCount(0)
        if report.process:
            for p in report.process.processes:
                r = self.tbl_proc.rowCount()
                self.tbl_proc.insertRow(r)
                vals = [str(p.pid), p.name, p.category, ", ".join(map(str, p.listening_ports)) or "-", p.cmdline]
                for c, v in enumerate(vals):
                    self.tbl_proc.setItem(r, c, QTableWidgetItem(v))
        self.tbl_proc.resizeColumnsToContents()

        # 3. OpenOCD 表
        self.tbl_ocd.setRowCount(0)
        if report.env:
            for o in report.env.openocd_installs:
                r = self.tbl_ocd.rowCount()
                self.tbl_ocd.insertRow(r)
                src_tag = "工具内置(兜底)" if o.is_bundled else (f"#{o.path_priority}" if o.in_path else "不在PATH")
                vals = [
                    o.executable,
                    src_tag,
                    f"是 ({len(o.stm32_targets)}个)" if o.supports_stm32 else "否 (无target/stm32*)",
                    "是" if o.supports_hpm else "否",
                    o.hpm_openocd_dir or o.scripts_dir or "-",
                    o.version_line,
                ]
                for c, v in enumerate(vals):
                    self.tbl_ocd.setItem(r, c, QTableWidgetItem(v))
        self.tbl_ocd.resizeColumnsToContents()

        # 4. 综合文本明细
        lines: list[str] = []
        if report.env:
            e = report.env
            lines.extend([
                "=== 工具链实测快照 ===",
                f"系统: {e.os_info} | Python: {e.python_version} | 用户: {e.username}",
                f"arm-none-eabi-gcc : {e.arm_gcc_path or '未找到'} ({e.arm_gcc_version})",
                f"riscv32-gcc       : {e.riscv_gcc_path or '未找到'} ({e.riscv_gcc_version})",
                f"cmake             : {e.cmake_path or '未找到'} ({e.cmake_version})",
                f"ninja             : {e.ninja_path or '未找到'}",
                f"HPM_SDK_BASE      : {e.hpm_sdk_base or '未找到'} [来源: {e.hpm_sdk_source}]",
                f"CubeProgrammerCLI : {e.cubeprog_cli_path or '未找到'}",
                f"JLink             : {e.jlink_exe_path or '未找到'}",
                "",
                f"=== Keil MDK ({len(e.keil_installs)} 处) ===",
            ])
            for k in e.keil_installs:
                lines.append(f"- 目录: {k.root_dir} | variant={k.tool_variant} | AC5={k.has_ac5} | AC6={k.has_ac6}")
                if k.ac5_path:
                    lines.append(f"  AC5 路径: {k.ac5_path}")
                if k.ac6_path:
                    lines.append(f"  AC6 路径: {k.ac6_path}")
                lines.append(f"  RTEPATH: {k.rte_path or '(未配置)'}")
                lines.append(f"  Packs: {', '.join(k.installed_packs) if k.installed_packs else '(无 STM32/CMSIS Pack)'}")
        if report.project and report.project.exists:
            p = report.project
            lines.extend([
                "",
                "=== 工程静态解析摘要 ===",
                f"目录: {p.root_dir}",
                f"类型: {p.project_kind.value} | 芯片家族: {p.target_family.value} | 器件: {p.target_mcu or '未显式识别'} | 协议: {p.expected_protocol}",
            ])
            if p.keil:
                kp = p.keil
                lines.append(
                    f"[Keil] Device={kp.device_name} | AC={kp.arm_compiler_version} | Sim={kp.use_simulator} "
                    f"| Debugger={kp.debugger_driver} | Port={kp.port_mode} | Algos={kp.flash_algorithms}"
                )
            if p.cmake:
                cm = p.cmake
                lines.append(
                    f"[CMake] HPM={cm.is_hpm_project} | BOARD={cm.hpm_board or '-'} | BUILD_TYPE={cm.hpm_build_type or '-'} "
                    f"| OpenOCD cfgs={len(cm.openocd_configs)} | 硬编码路径数={len(cm.hardcoded_paths)}"
                )
            lines.append(f"=== 二进制编译产物实测 ({len(p.artifacts)} 个) ===")
            for a in p.artifacts:
                segs = ", ".join(f"0x{ad:08X}({sz}B)" for ad, sz in a.load_segments[:4]) or "-"
                lines.append(
                    f"- {a.path} | 存在={a.exists} | 架构={a.machine or '-'} | 陈旧={a.is_stale} | 段={segs} | err={a.parse_error or '无'}"
                )
        if report.hw_probe and report.hw_probe.executed:
            hw = report.hw_probe
            lines.extend([
                "",
                "=== 只读硬件探针原始输出 ===",
                f"命令: {hw.command_line}",
                hw.raw_output,
            ])
            if hw.under_reset_raw_output:
                lines.extend(["--- Under Reset 复测输出 ---", hw.under_reset_raw_output])

        self.env_text.setPlainText("\n".join(lines))

    # ==================== 日志粘贴、托管烧录与导出 ====================
    def _paste_log_from_clipboard(self) -> None:
        text = QApplication.clipboard().text()
        if text:
            self.log_input.setPlainText(text)
            self.status_bar.showMessage("已从剪贴板导入报错日志，点击「立即联合诊断日志」即可分析", 4000)

    def _load_log_file(self) -> None:
        fpath, _ = QFileDialog.getOpenFileName(
            self, "导入烧录日志文件", str(Path.home()), "日志文件 (*.log *.txt *.out);;所有文件 (*.*)"
        )
        if fpath:
            try:
                self.log_input.setPlainText(self._read_text_limited(Path(fpath)))
            except OSError as exc:
                QMessageBox.warning(self, "读取失败", f"无法读取日志文件:\n{exc}")
                return
            self.start_diagnosis(run_hw_probe=False)

    def _suggest_flash_command(self) -> None:
        if not self.current_report or not self.current_report.env:
            QMessageBox.information(self, "提示", "请先运行一次诊断再生成推荐命令。")
            return
        rep = self.current_report
        env = rep.env
        usb = rep.usb
        proj = rep.project
        mode = str(self.mode_combo.currentData() or "AUTO")
        is_hpm = (mode == "HPM6750_CMAKE") or rep.effective_family.is_hpm

        existing_art = next((a for a in (proj.artifacts if proj else []) if a.exists and a.format_type in ("elf", "hex")), None)
        fw_path = existing_art.path.replace("\\", "/") if existing_art else "build/app.elf"
        # 用 OpenOCD Tcl 花括号包裹路径，防止路径含空格导致拆分失败
        fw_tcl = f"{{{fw_path}}}" if " " in fw_path else fw_path
        healthy_usb = [d for d in (usb.devices if usb else []) if d.problem_code == 0]

        if is_hpm:
            ocd = next((o for o in env.openocd_installs if o.supports_hpm and o.hpm_openocd_dir), None)
            if not ocd:
                QMessageBox.warning(self, "缺少先楫 OpenOCD", "本机未找到先楫定制版 OpenOCD 及 boards/openocd 目录。")
                return
            probe_cfg = "probes/ft2232.cfg"
            if healthy_usb and all(d.vendor == ProbeVendor.CMSIS_DAP for d in healthy_usb):
                probe_cfg = "probes/cmsis_dap.cfg"
            cmd = (
                f'"{ocd.executable}" -s "{ocd.hpm_openocd_dir}" '
                f'-f {probe_cfg} -f soc/hpm6750-single-core.cfg -f boards/hpm6750evk2.cfg '
                f'-c "program {fw_tcl} verify reset exit"'
            )
            self.cmd_edit.setText(cmd)
        else:
            stm_cands = [o for o in env.openocd_installs if o.supports_stm32 and o.scripts_dir]
            stm_cands.sort(key=lambda o: (1 if o.is_bundled else 0, 0 if o.in_path else 1))
            ocd = stm_cands[0] if stm_cands else None
            if not ocd:
                QMessageBox.warning(
                    self,
                    "缺少 STM32 OpenOCD",
                    "本机未找到包含 target/stm32*.cfg 的标准 OpenOCD（先楫裁剪版不可用于 STM32），请先安装标准 OpenOCD。",
                )
                return
            iface = "interface/cmsis-dap.cfg"
            if any(d.vendor == ProbeVendor.STLINK for d in healthy_usb):
                iface = "interface/stlink.cfg"
            fam_cfg = {
                TargetFamily.STM32F1: "target/stm32f1x.cfg",
                TargetFamily.STM32F4: "target/stm32f4x.cfg",
                TargetFamily.STM32G4: "target/stm32g4x.cfg",
                TargetFamily.STM32H7: "target/stm32h7x.cfg",
            }.get(rep.effective_family, "target/stm32f4x.cfg")
            cmd = (
                f'"{ocd.executable}" -s "{ocd.scripts_dir}" '
                f'-f {iface} -f {fam_cfg} '
                f'-c "program {fw_tcl} verify reset exit"'
            )
            self.cmd_edit.setText(cmd)

    def _start_managed_flash(self) -> None:
        if self._is_any_worker_running():
            self.status_bar.showMessage("当前已有后台任务运行中，请先等待完成或中止。", 3000)
            return
        cmd = self.cmd_edit.text().strip()
        if not cmd:
            QMessageBox.information(self, "提示", "请先输入烧录命令或点击「根据本机环境自动推荐命令」。")
            return
        self.runner_output.clear()
        self.runner_output.appendPlainText(f">>> 执行命令: {cmd}\n")
        self._set_busy(True, "正在托管执行烧录命令...", cancellable=True)
        self.progress_bar.setRange(0, 0)
        self.progress_step_lbl.setText("正在执行托管烧录命令，请稍候...")
        self.verdict_badge_lbl.setText("⏳ 烧录执行中...")
        self._flash_worker = ManagedFlashWorker(cmd, self.project_edit.text().strip())
        self._flash_worker.line_emitted.connect(self.runner_output.appendPlainText)
        self._flash_worker.finished_run.connect(self._on_managed_flash_finished)
        self._flash_worker.start()

    def _on_managed_flash_finished(self, result: ManagedRunResult) -> None:
        self._set_busy(False, f"烧录命令结束，退出码: {result.return_code}")
        self.runner_output.appendPlainText(f"\n>>> 退出码: {result.return_code}")
        if result.cancelled:
            self._apply_verdict(
                FlashVerdict(
                    level=VerdictLevel.UNCERTAIN,
                    badge="已手动中止烧录",
                    reason="烧录命令已由用户中止，目标芯片状态可能处于未写完状态。",
                    evidence_scope=f"命令：{result.command}",
                )
            )
            return
        if result.return_code == 0:
            verdict = FlashVerdict(
                level=VerdictLevel.CAN_FLASH,
                badge="可以烧录（本次托管烧录已成功）",
                reason="烧录命令正常退出（退出码 0），固件已写入目标设备。",
                evidence_scope=f"已实证执行命令：{result.command}",
            )
            if self.current_report is not None:
                self.current_report.verdict = verdict
            self._apply_verdict(verdict)
            self.status_bar.showMessage("托管烧录成功（退出码 0）！", 6000)
        else:
            self.log_input.setPlainText(result.output)
            self.tabs.setCurrentIndex(0)
            self.start_diagnosis(run_hw_probe=False)

    def _export_report(self) -> None:
        if not self.current_report:
            QMessageBox.information(self, "提示", "尚无诊断结果可导出。")
            return
        fpath, _ = QFileDialog.getSaveFileName(
            self, "导出脱敏排障报告", str(Path.home() / "flash_diagnosis_report.md"), "Markdown 报告 (*.md);;JSON 数据 (*.json)"
        )
        if fpath:
            try:
                out = export_report_to_file(self.current_report, fpath)
                self.status_bar.showMessage(f"已导出脱敏排障报告: {out}", 6000)
            except OSError as exc:
                QMessageBox.warning(self, "导出失败", f"无法写入报告文件:\n{exc}")

    def _copy_report_clipboard(self) -> None:
        if not self.current_report:
            self.status_bar.showMessage("尚无诊断结果可复制，请先运行一次诊断。", 3000)
            return
        md = render_markdown_report(self.current_report)
        QApplication.clipboard().setText(md)
        self.status_bar.showMessage("已复制脱敏 Markdown 排障报告到剪贴板，可直接发战队群求助", 5000)

    # ==================== 规则库面板 ====================
    def _populate_rules_table(self) -> None:
        self.tbl_rules.setRowCount(0)
        for r in self.rules.log_rules:
            row = self.tbl_rules.rowCount()
            self.tbl_rules.insertRow(row)
            vals = [r.rule_id, r.domain.value, ", ".join(r.applies_to), r.severity.value, r.title, str(len(r.raw_patterns))]
            for c, v in enumerate(vals):
                self.tbl_rules.setItem(row, c, QTableWidgetItem(v))
        self.tbl_rules.resizeColumnsToContents()

    def _open_rules_dir(self) -> None:
        folder = self.rules.rules_path.parent
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def _reload_rules(self) -> None:
        self.rules = load_rules()
        self.lbl_rules_path.setText(f"规则库路径: {self.rules.rules_path}")
        self._populate_rules_table()
        if self.rules.load_error:
            QMessageBox.warning(self, "规则库重载失败", self.rules.load_error)
        else:
            self.status_bar.showMessage(f"已重载规则库，共 {len(self.rules.log_rules)} 条日志指纹规则", 4000)

    # ==================== 芯片救砖 / 硬写入 Flash ====================
    def _sync_recovery_defaults(self, report: DiagnosisReport) -> None:
        if report.project and report.project.exists:
            fam = report.effective_family
            for i in range(self.rec_family_combo.count()):
                raw_d = self.rec_family_combo.itemData(i)
                item_fam = raw_d if isinstance(raw_d, TargetFamily) else TargetFamily(str(raw_d))
                if item_fam == fam:
                    self.rec_family_combo.setCurrentIndex(i)
                    break
            # 切换了不同工程目录时重置固件框，防止残留上一工程的固件导致误刷！
            proj_changed = report.project.root_dir != self._last_synced_project_dir
            if proj_changed:
                self._last_synced_project_dir = report.project.root_dir
                self.rec_fw_edit.clear()
            if not self.rec_fw_edit.text().strip():
                art = next((a for a in report.project.artifacts if a.exists and a.format_type in ("elf", "axf", "hex")), None)
                if art:
                    self.rec_fw_edit.setText(art.path)

    def _on_recovery_option_changed(self) -> None:
        raw_fam = self.rec_family_combo.currentData()
        raw_act = self.rec_action_combo.currentData()
        fam = raw_fam if isinstance(raw_fam, TargetFamily) else TargetFamily(str(raw_fam))
        act = raw_act if isinstance(raw_act, RecoveryAction) else RecoveryAction(str(raw_act))
        is_hpm = fam.is_hpm
        is_force = (act == RecoveryAction.FORCE_FLASH)
        self.rec_nrst_chk.setEnabled(not is_hpm)
        self.rec_hla_chk.setEnabled(not is_hpm)
        self.rec_hpm_board_combo.setEnabled(is_hpm)
        self.rec_fw_edit.setEnabled(is_force)
        self.btn_rec_fw.setEnabled(is_force)
        self.rec_bin_addr_edit.setEnabled(is_force)
        if is_hpm and self.rec_bin_addr_edit.text().strip() == "0x08000000":
            self.rec_bin_addr_edit.setText("0x80000000")
        elif not is_hpm and self.rec_bin_addr_edit.text().strip() == "0x80000000":
            self.rec_bin_addr_edit.setText("0x08000000")

    def _browse_recovery_firmware(self) -> None:
        start = self.project_edit.text().strip() or str(Path.home())
        fpath, _ = QFileDialog.getOpenFileName(
            self, "选择用于硬写入的新固件", start, "固件镜像 (*.elf *.axf *.hex *.bin);;所有文件 (*.*)"
        )
        if fpath:
            self.rec_fw_edit.setText(fpath)

    def _build_current_recovery_plan(self) -> RecoveryPlan | None:
        if not self.current_report or not self.current_report.env:
            QMessageBox.information(self, "提示", "请先运行一次「全面诊断」采集本机 OpenOCD 快照。")
            return None
        # 实时复检 USB 调试器与占口进程，避免使用过期的设备快照
        live_usb = probe_usb_devices(self.rules)
        live_proc = probe_processes_and_ports()
        raw_fam = self.rec_family_combo.currentData()
        raw_act = self.rec_action_combo.currentData()
        fam = raw_fam if isinstance(raw_fam, TargetFamily) else TargetFamily(str(raw_fam))
        action = raw_act if isinstance(raw_act, RecoveryAction) else RecoveryAction(str(raw_act))

        if live_proc.probe_ok:
            blockers = [p for p in live_proc.processes if p.category in ("openocd", "jlink", "cubeprog", "stlink_gdb", "pyocd", "port_holder")]
            if blockers:
                names = ", ".join(f"{p.name}(PID {p.pid})" for p in blockers[:4])
                return RecoveryPlan(
                    ready=False,
                    family=fam,
                    action=action,
                    block_reason=f"检测到正在占口的后台调试进程: {names}，请先结束它们再执行救砖/硬写入。",
                )

        return build_recovery_plan(
            family=fam,
            action=action,
            env=self.current_report.env,
            usb=live_usb,
            rules=self.rules,
            firmware_path=self.rec_fw_edit.text().strip(),
            bin_base_addr=self.rec_bin_addr_edit.text().strip(),
            use_hw_nrst=self.rec_nrst_chk.isChecked(),
            hpm_board_cfg=self.rec_hpm_board_combo.currentText().strip(),
            stlink_hla_mode=self.rec_hla_chk.isChecked(),
        )

    def _preview_recovery_plan(self) -> RecoveryPlan | None:
        plan = self._build_current_recovery_plan()
        if plan is None:
            return None
        self._last_recovery_plan = plan
        if not plan.ready:
            self.rec_preview_box.setPlainText(f"[前置校验拦截 — 无法执行]\n原因: {plan.block_reason}")
            return plan

        lines = [
            f"[计划就绪] 芯片={plan.family.value} | 模式={plan.action.value} | 调试器={plan.probe_name}",
            "--- 执行前人工核对步骤 ---",
            *[f"  * {s}" for s in plan.pre_steps],
        ]
        if plan.warnings:
            lines.append("--- 注意事项 ---")
            lines.extend(f"  ! {w}" for w in plan.warnings)
        lines.extend([
            "--- 即将执行的底层命令 ---",
            plan.command_preview,
        ])
        self.rec_preview_box.setPlainText("\n".join(lines))
        return plan

    def _execute_recovery_with_confirm(self) -> None:
        if self._is_any_worker_running():
            self.status_bar.showMessage("当前已有后台任务运行中，请先等待完成或中止。", 3000)
            return
        plan = self._preview_recovery_plan()
        if plan is None or not plan.ready:
            if plan and not plan.ready:
                QMessageBox.warning(self, "前置安全检查未通过", plan.block_reason)
            return

        pre_txt = "\n".join(f"- {s}" for s in plan.pre_steps)
        confirm_msg = (
            f"即将对目标芯片 [{plan.family.value}] 执行不可逆写操作：[{plan.action.value}]\n\n"
            f"【高危提醒】这会擦除目标芯片内原有的全部程序与标定数据！\n\n"
            f"请确认你已完成以下前置操作：\n{pre_txt}\n\n"
            f"将执行命令：\n{plan.command_preview}\n\n"
            "确认继续执行吗？"
        )
        ans = QMessageBox.warning(
            self,
            "高危操作二次确认 — 救砖 / 硬写入 Flash",
            confirm_msg,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self.rec_output_box.clear()
        self.rec_output_box.appendPlainText(f">>> 开始执行救砖/硬写入: {plan.command_preview}\n")
        self._set_busy(True, "正在执行芯片救砖 / 硬写入 Flash...", cancellable=True)
        self.progress_bar.setRange(0, 0)
        self.progress_step_lbl.setText(f"正在执行 {plan.family.value} 救砖/硬写入，请勿拔线断电...")
        self.verdict_badge_lbl.setText("⏳ 救砖/硬写入执行中...")

        self._recovery_worker = RecoveryWorker(plan)
        self._recovery_worker.line_emitted.connect(self.rec_output_box.appendPlainText)
        self._recovery_worker.finished_recovery.connect(self._on_recovery_finished)
        self._recovery_worker.start()

    def _on_recovery_finished(self, result: RecoveryRunResult) -> None:
        self._set_busy(False, f"救砖/硬写入结束，退出码: {result.return_code}")
        self.rec_output_box.appendPlainText(f"\n>>> 退出码: {result.return_code}")
        if result.cancelled:
            self._apply_verdict(
                FlashVerdict(
                    level=VerdictLevel.UNCERTAIN,
                    badge="已手动中止救砖 / 硬写入",
                    reason="操作已被用户中止，请重新确认芯片 Flash 状态后再烧录。",
                    evidence_scope=f"命令：{result.plan.command_preview}",
                )
            )
            return
        if result.success:
            post_hint = "；".join(result.plan.post_steps)
            self.rec_output_box.appendPlainText("\n=== 后续必做步骤 ===")
            for s in result.plan.post_steps:
                self.rec_output_box.appendPlainText(f"  * {s}")
            verdict = FlashVerdict(
                level=VerdictLevel.CAN_FLASH,
                badge="救砖 / 硬写入成功（可以正常烧录）",
                reason=post_hint or "已成功解除软锁死 / 写入新固件。",
                evidence_scope=f"已实证执行 {result.plan.family.value} [{result.plan.action.value}]，OpenOCD 退出码 0",
            )
            if self.current_report is not None:
                self.current_report.verdict = verdict
            self._apply_verdict(verdict)
        else:
            self.log_input.setPlainText(result.output)
            self.start_diagnosis(run_hw_probe=False)


def launch_gui(initial_project_dir: str = "") -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    win = MainWindow(initial_project_dir=initial_project_dir)
    win.show()
    return app.exec()
