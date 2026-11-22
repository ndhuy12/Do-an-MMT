import sys
import threading
import time
from pathlib import Path

# Đảm bảo Service tìm thấy các package trong thư mục src/ khi chạy dưới quyền SYSTEM
SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import servicemanager
import win32event
import win32service
import win32serviceutil

from ipc.ipc_pipe import AntiStalkerwareWatchdog, NamedPipeIPCServer
from storage.local_store import LocalCryptoManager, LocalStorage
from timekeeping.trusted_clock import LockDecision, ScreenTimeEngine, TimePolicy, TrustedClock
from timekeeping.win32_idle_session import is_console_session_active


DATA_DIR = Path(r"C:\ProgramData\OGK")
IPC_TOKEN_PATH = DATA_DIR / "ipc_token.txt"


class OGKAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKAgent"
    _svc_display_name_ = "OGK Parental Companion Agent"
    _svc_description_ = "Dich vu quan ly thoi gian va an toan mang minh bach cho tre em."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self._running = True
        self._latest_idle_sec = 0.0
        self._pending_notices: list[dict] = []
        self._state_lock = threading.Lock()
        self.ipc_server: NamedPipeIPCServer | None = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self._running = False
        if self.ipc_server:
            self.ipc_server.stop()
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("OGKAgent Service dang khoi dong...")
        self._main_loop()

    def _main_loop(self):
        crypto = LocalCryptoManager(DATA_DIR / "dek.dpapi")
        storage = LocalStorage(DATA_DIR / "agent.db", crypto)
        token = IPC_TOKEN_PATH.read_text(encoding="utf-8").strip()

        clock = TrustedClock()
        default_policy = TimePolicy(
            policy_id="default-local",
            weekday_quota_sec=5400,
            weekend_quota_sec=7200,
            schedule_matrix=[[True] * 48 for _ in range(7)],
        )
        engine = ScreenTimeEngine(clock, default_policy)
        watchdog = AntiStalkerwareWatchdog(timeout_sec=30.0)

        def handle_ipc(req: dict) -> dict:
            action = req.get("action")
            payload = req.get("payload", {})
            with self._state_lock:
                if action == "tray_heartbeat":
                    self._latest_idle_sec = float(payload.get("idle_sec", 0.0))
                    watchdog.record_tray_ack(bool(payload.get("icon_visible", False)))
                    notices = list(self._pending_notices)
                    self._pending_notices.clear()
                    remaining = max(0, int(engine._daily_quota_sec() - engine.used_today_sec))
                    return {"remaining_sec": remaining, "pending_notices": notices}

                if action == "unlock_request":
                    storage.enqueue_event(
                        ts=int(clock.now_trusted_utc()),
                        device_id="local-dev",
                        child_id="local-child",
                        event_type="unlock_request",
                        subject=f"+{payload.get('minutes', 15)}m:{payload.get('reason', '')[:60]}",
                        duration_sec=0,
                        policy_id=engine.policy.policy_id,
                    )
                    return {"queued": True}

                if action == "get_today_summary":
                    return {
                        "used_sec": int(engine.used_today_sec),
                        "remaining_sec": max(0, int(engine._daily_quota_sec() - engine.used_today_sec)),
                        "top_items": [],
                    }
            return {"error": "unknown_action"}

        self.ipc_server = NamedPipeIPCServer(local_token=token, on_request=handle_ipc)
        threading.Thread(target=self.ipc_server.serve_forever, daemon=True).start()

        while self._running:
            active_session = is_console_session_active()
            if watchdog.is_monitoring_permitted(has_active_user_session=active_session):
                with self._state_lock:
                    res = engine.tick(
                        is_screen_locked=not active_session,
                        user_idle_sec=self._latest_idle_sec,
                    )
                    if res.warning_minutes is not None:
                        self._pending_notices.append({
                            "title": "Sắp hết thời gian",
                            "subject": f"Còn {res.warning_minutes} phút",
                            "reason": "Em chuẩn bị lưu bài học nhé.",
                        })
                    if res.decision == LockDecision.GRACE_PERIOD:
                        self._pending_notices.append({
                            "title": "Hết thời gian hôm nay",
                            "subject": "Còn 60 giây ân hạn",
                            "reason": "Hãy lưu ngay công việc đang làm trước khi khóa màn hình.",
                        })
            else:
                servicemanager.LogWarningMsg(
                    "Anti-Stalkerware Watchdog: Khong nhan duoc xac nhan hien thi Tray UI -> Tam dung giam sat."
                )

            rc = win32event.WaitForSingleObject(self.stop_event, 1000)
            if rc == win32event.WAIT_OBJECT_0:
                break


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(OGKAgentService)