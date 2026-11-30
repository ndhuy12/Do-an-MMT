import json
import sys
import threading
import time
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
PARENT_APP_DIR = SRC_DIR.parent.parent / "parent-app"
for _p in (str(SRC_DIR), str(PARENT_APP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import httpx
import servicemanager
import win32event
import win32service
import win32serviceutil

from ipc.ipc_pipe import AntiStalkerwareWatchdog, NamedPipeIPCServer
from ogk_infra import InfraEngine
from storage.local_store import LocalCryptoManager, LocalStorage
from sync.sync_worker import SyncWorker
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
        self.infra_engine: InfraEngine | None = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self._running = False
        if self.ipc_server:
            self.ipc_server.stop()
        if self.infra_engine:
            try:
                self.infra_engine.stop()
            except Exception:
                pass
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("OGKAgent Service dang khoi dong...")
        try:
            self._main_loop()
        finally:
            if self.infra_engine:
                try:
                    self.infra_engine.stop()
                except Exception:
                    pass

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

        cfg_path = SRC_DIR / "agent_config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
        device_id_str = str(cfg.get("device_id", "local-dev"))

        def handle_infra_event(ev: dict, reason: str):
            try:
                storage.enqueue_event(
                    ts=int(ev.get("ts", clock.now_trusted_utc())),
                    device_id=device_id_str,
                    child_id="local-child",
                    event_type=str(ev.get("type", "blocked_domain")),
                    subject=str(ev.get("subject", "")),
                    duration_sec=int(ev.get("duration_sec", 0)),
                    policy_id=str(ev.get("policy_id") or engine.policy.policy_id),
                )
            except Exception:
                pass

        def get_runtime_state() -> tuple[int, int, bool]:
            with self._state_lock:
                used_sec = int(engine.used_today_sec)
            return (used_sec, 0, True)

        if cfg:
            storage.put_secret("access_token", cfg["access_token"])

        self.infra_engine = InfraEngine(
            dns_port=53,
            enable_dns_lock=True,
            on_event=handle_infra_event,
            get_runtime_state=get_runtime_state,
        )
        self.infra_engine.start()

        sync_worker: SyncWorker | None = None

        if cfg:

            def on_policy_updated(policy_body: dict):
                with self._state_lock:
                    if "weekday_quota_sec" in policy_body:
                        engine.policy.weekday_quota_sec = int(policy_body["weekday_quota_sec"])
                    if "weekend_quota_sec" in policy_body:
                        engine.policy.weekend_quota_sec = int(policy_body["weekend_quota_sec"])
                if self.infra_engine:
                    self.infra_engine.apply_policy(policy_body)

            sync_worker = SyncWorker(
                server_url=cfg["server_url"],
                device_id=device_id_str,
                hmac_secret=cfg.get("hmac_secret", "").encode("utf-8"),
                storage=storage,
                clock=clock,
                on_policy_updated=on_policy_updated,
                http_client=httpx.Client(timeout=10.0, verify=False),
            )
            sync_worker.access_token = cfg["access_token"]

            def _handle_ws_command(cmd_type: str, payload: dict):
                if cmd_type == "add_time":
                    mins = int(payload.get("minutes", 15))
                    engine.grant_bonus_minutes(mins)

            sync_worker.on_command = _handle_ws_command

            def sync_loop():
                while self._running:
                    with self._state_lock:
                        used_sec = int(engine.used_today_sec)
                    ok = sync_worker.run_heartbeat_cycle(used_quota_sec=used_sec, status="active")
                    wait_sec = 15.0 if ok else sync_worker.next_backoff_sec()
                    time.sleep(wait_sec)

            threading.Thread(target=sync_loop, daemon=True).start()

        def handle_ipc(req: dict) -> dict:
            action = req.get("action")
            payload = req.get("payload", {})

            if action == "unlock_request":
             minutes = int(payload.get("minutes", 15))
             reason = str(payload.get("reason", "")).strip()[:200]
             if sync_worker is None:
                 raise RuntimeError("Agent chưa ghép nối với server (thiếu agent_config.json).")
             ok, err = sync_worker.send_extra_time_request(minutes=minutes, reason=reason)
             if not ok:
                 raise RuntimeError(err)
             return {"sent": True, "minutes": minutes}

            with self._state_lock:
             if action == "tray_heartbeat":
                 self._latest_idle_sec = float(payload.get("idle_sec", 0.0))
                 watchdog.record_tray_ack(bool(payload.get("icon_visible", False)))
                 notices = list(self._pending_notices)
                 self._pending_notices.clear()
                 remaining = max(0, int(engine._daily_quota_sec() - engine.used_today_sec))
                 return {"remaining_sec": remaining, "pending_notices": notices}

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