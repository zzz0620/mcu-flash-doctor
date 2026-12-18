"""后台异步工作线程（含异常兜底与主动取消进程树，防止卡死 UI 或残留僵尸 OpenOCD）。"""

from __future__ import annotations

import subprocess
import threading

from PySide6.QtCore import QThread, Signal

from ..engine.diagnoser import run_full_diagnosis
from ..engine.recovery import RecoveryPlan, RecoveryRunResult, execute_recovery_plan
from ..engine.runner import ManagedRunResult, kill_process_tree, run_managed_flash_command
from ..rules_loader import RulesDatabase


class DiagnosisWorker(QThread):
    progress_changed = Signal(int, str)
    finished_report = Signal(object)  # DiagnosisReport
    failed_error = Signal(str)

    def __init__(
        self,
        project_dir: str,
        log_text: str,
        run_hw_probe: bool,
        mode_override: str,
        rules: RulesDatabase,
    ) -> None:
        super().__init__()
        self.project_dir = project_dir
        self.log_text = log_text
        self.run_hw_probe = run_hw_probe
        self.mode_override = mode_override
        self.rules = rules

    def run(self) -> None:
        try:
            report = run_full_diagnosis(
                project_dir=self.project_dir,
                log_text=self.log_text,
                run_hw_probe=self.run_hw_probe,
                mode_override=self.mode_override,
                rules=self.rules,
                progress_cb=self.progress_changed.emit,
            )
            self.finished_report.emit(report)
        except Exception as exc:
            self.failed_error.emit(str(exc))


class ManagedFlashWorker(QThread):
    line_emitted = Signal(str)
    finished_run = Signal(object)  # ManagedRunResult

    def __init__(self, command: str, cwd: str, timeout_sec: float = 60.0) -> None:
        super().__init__()
        self.command = command
        self.cwd = cwd
        self.timeout_sec = timeout_sec
        self._cancel_event = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None

    def _on_proc(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        if self._cancel_event.is_set():
            kill_process_tree(proc)

    def request_cancel(self) -> None:
        self._cancel_event.set()
        kill_process_tree(self._proc)

    def run(self) -> None:
        try:
            result = run_managed_flash_command(
                command=self.command,
                cwd=self.cwd,
                timeout_sec=self.timeout_sec,
                on_line=self.line_emitted.emit,
                cancel_event=self._cancel_event,
                on_process_started=self._on_proc,
            )
        except Exception as exc:
            result = ManagedRunResult(
                command=self.command,
                cwd=self.cwd,
                return_code=-1,
                output=f"[运行异常] {exc}",
            )
        self.finished_run.emit(result)


class RecoveryWorker(QThread):
    line_emitted = Signal(str)
    finished_recovery = Signal(object)  # RecoveryRunResult

    def __init__(self, plan: RecoveryPlan, timeout_sec: float = 45.0) -> None:
        super().__init__()
        self.plan = plan
        self.timeout_sec = timeout_sec
        self._cancel_event = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None

    def _on_proc(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        if self._cancel_event.is_set():
            kill_process_tree(proc)

    def request_cancel(self) -> None:
        self._cancel_event.set()
        kill_process_tree(self._proc)

    def run(self) -> None:
        try:
            result = execute_recovery_plan(
                plan=self.plan,
                timeout_sec=self.timeout_sec,
                on_line=self.line_emitted.emit,
                cancel_event=self._cancel_event,
                on_process_started=self._on_proc,
            )
        except Exception as exc:
            result = RecoveryRunResult(
                plan=self.plan,
                success=False,
                return_code=-1,
                output=f"[执行异常] {exc}",
            )
        self.finished_recovery.emit(result)
