"""Khung Windows Service (LocalSystem + SCM Recovery) — Phần của Thành viên 1.

Thiết kế tách biệt (Pluggable):
- Mặc định chạy độc lập hạ tầng TV1 (InfraEngine: DNS Proxy 127.0.0.1:53 + ProcessGuard + DNS Lock).
- Khi nhóm gộp code: TV3 chỉ cần đặt hàm `run_agent_with_infra(engine, stop_event)` vào module
  `agent_side.tv3_runtime` (nếu có), Windows Service sẽ TỰ ĐỘNG phát hiện và chạy chung trong 1 Service duy nhất!
"""
from __future__ import annotations

import importlib
import sys
import threading

import servicemanager
import win32event
import win32service
import win32serviceutil

import sys
from pathlib import Path

_PARENT_DIR = str(Path(__file__).resolve().parent.parent)
if _PARENT_DIR not in sys.path:
    sys.path.insert(0, _PARENT_DIR)

from ogk_infra.engine import InfraEngine


class OGKAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKAgentService"
    _svc_display_name_ = "OGK Parental Companion Agent"
    _svc_description_ = (
        "Dịch vụ nền OGK (LocalSystem): DNS Proxy 127.0.0.1:53, kiểm soát tiến trình SHA-256 "
        "và kết nối đồng bộ chính sách."
    )

    def __init__(self, args):
        super().__init__(args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self._stop_evt = threading.Event()
        self._engine: InfraEngine | None = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self._stop_evt.set()
        win32event.SetEvent(self.hWaitStop)
        if self._engine is not None:
            self._engine.stop()

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ""),
        )
        # Kiểm tra xem TV3 đã cung cấp bộ điều phối tích hợp chưa
        tv3_runner = None
        try:
            mod = importlib.import_module("agent_side.tv3_runtime")
            tv3_runner = getattr(mod, "run_agent_with_infra", None)
        except Exception:
            tv3_runner = None

        if callable(tv3_runner):
            # Chế độ TÍCH HỢP: TV3 nhận InfraEngine (hoặc tự khởi tạo) và chạy chung vòng đời Service
            try:
                tv3_runner(self._stop_evt)
            except Exception as exc:
                servicemanager.LogErrorMsg(f"OGKAgentService TV3 runtime error: {exc}")
        else:
            # Chế độ ĐỘC LẬP TV1: Chạy DNS Proxy cổng 53 + ProcessGuard + DNS Lock
            self._engine = InfraEngine(dns_port=53, enable_dns_lock=True)
            try:
                self._engine.start()
                win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)
            finally:
                self._engine.stop()

        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STOPPED,
            (self._svc_name_, ""),
        )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OGKAgentService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OGKAgentService)
