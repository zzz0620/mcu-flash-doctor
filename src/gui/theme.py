"""专业嵌入式诊断仪风格暗色主题 QSS 与状态色常量。"""

from __future__ import annotations

from ..models import CheckStatus, ConfidenceLevel, VerdictLevel

STATUS_COLORS: dict[CheckStatus, str] = {
    CheckStatus.FAIL: "#EF4444",
    CheckStatus.WARN: "#F59E0B",
    CheckStatus.UNKNOWN: "#60A5FA",
    CheckStatus.PASS: "#22C55E",
    CheckStatus.SKIPPED: "#64748B",
}

# (背景色, 边框色, 主文字/徽章色, 图标字头)
VERDICT_STYLES: dict[VerdictLevel, tuple[str, str, str, str]] = {
    VerdictLevel.CAN_FLASH: ("#0D291C", "#22C55E", "#4ADE80", "✅"),
    VerdictLevel.CAN_FLASH_WARN: ("#2B210B", "#F59E0B", "#FBBF24", "⚠️"),
    VerdictLevel.UNCERTAIN: ("#11223A", "#60A5FA", "#93C5FD", "❓"),
    VerdictLevel.CANNOT_FLASH: ("#2E1216", "#EF4444", "#F87171", "❌"),
}

STATUS_BADGE_TEXT: dict[CheckStatus, str] = {
    CheckStatus.FAIL: "FAIL 失败",
    CheckStatus.WARN: "WARN 预警",
    CheckStatus.UNKNOWN: "UNKNOWN 边界",
    CheckStatus.PASS: "PASS 通过",
    CheckStatus.SKIPPED: "SKIP 跳过",
}

CONFIDENCE_TEXT: dict[ConfidenceLevel, str] = {
    ConfidenceLevel.VERIFIED_FACT: "已实证",
    ConfidenceLevel.LOG_INFERRED: "日志推断",
    ConfidenceLevel.BOUNDARY_HINT: "物理边界",
}

DARK_THEME_QSS = """
QMainWindow, QWidget {
    background-color: #0F1419;
    color: #E2E8F0;
    font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
    font-size: 13px;
}

QFrame#TopBar, QFrame#SummaryPanel, QFrame#Card {
    background-color: #161E27;
    border: 1px solid #263241;
    border-radius: 8px;
}

QLineEdit, QComboBox, QPlainTextEdit, QTextEdit {
    background-color: #0B1015;
    color: #E2E8F0;
    border: 1px solid #2C3A4B;
    border-radius: 6px;
    padding: 5px 8px;
    selection-background-color: #2563EB;
}

QLineEdit, QComboBox {
    min-height: 26px;
}

QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QTextEdit:focus {
    border: 1px solid #3B82F6;
}

QComboBox::drop-down {
    border: none;
    width: 22px;
}

QComboBox QAbstractItemView {
    background-color: #161E27;
    color: #E2E8F0;
    border: 1px solid #2C3A4B;
    selection-background-color: #1D4ED8;
}

QPushButton {
    background-color: #1E293B;
    color: #E2E8F0;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 7px 14px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #283548;
    border-color: #475569;
}

QPushButton:pressed {
    background-color: #172030;
}

QPushButton:disabled {
    background-color: #141B24;
    color: #64748B;
    border-color: #1E293B;
}

QPushButton#PrimaryBtn {
    background-color: #2563EB;
    color: #FFFFFF;
    border: 1px solid #3B82F6;
}

QPushButton#PrimaryBtn:hover {
    background-color: #1D4ED8;
}

QPushButton#ProbeBtn {
    background-color: #0D9488;
    color: #FFFFFF;
    border: 1px solid #14B8A6;
}

QPushButton#ProbeBtn:hover {
    background-color: #0F766E;
}

QPushButton#DangerBtn {
    background-color: #991B1B;
    color: #FFFFFF;
    border: 1px solid #DC2626;
}

QPushButton#KpiBtn {
    background-color: #161E27;
    border: 1px solid #263241;
    border-radius: 8px;
    padding: 8px 10px;
    text-align: left;
}

QPushButton#KpiBtn:hover {
    border-color: #475569;
    background-color: #1B2531;
}

QPushButton#KpiBtn[selected="true"] {
    border: 2px solid #3B82F6;
    background-color: #1B2738;
}

QListWidget {
    background-color: #121922;
    border: 1px solid #263241;
    border-radius: 8px;
    padding: 4px;
    outline: none;
}

QListWidget::item {
    background-color: #161E27;
    border: 1px solid #222E3C;
    border-radius: 6px;
    padding: 8px 10px;
    margin: 3px 2px;
}

QListWidget::item:hover {
    background-color: #1D2835;
    border-color: #3B4E66;
}

QListWidget::item:selected {
    background-color: #1E324B;
    border: 1px solid #3B82F6;
}

QTabWidget::pane {
    border: 1px solid #263241;
    border-radius: 8px;
    background-color: #161E27;
    top: -1px;
}

QTabBar::tab {
    background-color: #121922;
    color: #94A3B8;
    border: 1px solid #263241;
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    padding: 8px 15px;
    margin-right: 4px;
    font-weight: 600;
}

QTabBar::tab:selected {
    background-color: #161E27;
    color: #F8FAFC;
    border-top: 2px solid #3B82F6;
}

QTabBar::tab:hover:!selected {
    color: #E2E8F0;
    background-color: #1A232E;
}

QTableWidget {
    background-color: #0E141B;
    alternate-background-color: #131B24;
    border: 1px solid #263241;
    border-radius: 6px;
    gridline-color: #202C3A;
}

QHeaderView::section {
    background-color: #1B2430;
    color: #CBD5E1;
    border: none;
    border-right: 1px solid #263241;
    border-bottom: 1px solid #263241;
    padding: 6px 8px;
    font-weight: 600;
}

QTextBrowser {
    background-color: #0E141B;
    border: 1px solid #263241;
    border-radius: 6px;
    padding: 10px;
}

QStatusBar {
    background-color: #121922;
    color: #94A3B8;
    border-top: 1px solid #263241;
}

QSplitter::handle {
    background-color: #1E293B;
    width: 4px;
}

QProgressBar {
    background-color: #0B1015;
    border: 1px solid #2C3A4B;
    border-radius: 6px;
    text-align: center;
    color: #F8FAFC;
    font-weight: 700;
    min-height: 20px;
}

QProgressBar::chunk {
    background-color: #3B82F6;
    border-radius: 5px;
}
"""
