import ctypes
import datetime as dt
import json
import os
import secrets
import shutil
import site
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
REPO_ROOT_DIR = SRC_DIR.parent.parent
PARENT_APP_DIR = REPO_ROOT_DIR / "parent-app"
for _venv_sp in (
    REPO_ROOT_DIR / ".venv" / "Lib" / "site-packages",
    SRC_DIR.parent / ".venv" / "Lib" / "site-packages",
):
    if _venv_sp.is_dir():
        site.addsitedir(str(_venv_sp))

for _p in (str(SRC_DIR), str(PARENT_APP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import httpx
import pywintypes
import servicemanager
import win32api
import win32event
import win32service
import win32serviceutil

from ipc.ipc_pipe import AntiStalkerwareWatchdog, NamedPipeIPCServer
from ogk_infra import InfraEngine
from storage.local_store import LocalCryptoManager, LocalStorage
from sync.sync_worker import SyncWorker
from timekeeping.trusted_clock import LockDecision, ScreenTimeEngine, TimePolicy, TrustedClock
from timekeeping.win32_idle_session import is_console_session_active


DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "OGK"
IPC_TOKEN_PATH = DATA_DIR / "ipc_token.txt"


def ensure_programdata_and_ipc_token() -> str:
    """Đảm bảo thư mục ProgramData\\OGK, tệp ipc_token.txt và quyền đọc ACL cho Tray UI luôn tồn tại."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    token = ""
    if IPC_TOKEN_PATH.exists():
        try:
            token = IPC_TOKEN_PATH.read_text(encoding="utf-8").strip()
        except OSError:
            token = ""

    if not token:
        token = secrets.token_hex(32)
        IPC_TOKEN_PATH.write_text(token, encoding="ascii")

    is_elevated = False
    if os.name == "nt":
        try:
            is_elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_elevated = False

    if os.name == "nt" and is_elevated:
        # Cấp quyền Read-Only trên ipc_token.txt cho Authenticated Users trước khi khóa thư mục cha
        subprocess.run(
            [
                "icacls",
                str(IPC_TOKEN_PATH),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
                "*S-1-5-11:R",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        # Khóa thư mục dữ liệu (SYSTEM & Administrators Full Control, Authenticated Users chỉ Traverse)
        subprocess.run(
            [
                "icacls",
                str(DATA_DIR),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-11:(X)",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    return token


def ensure_venv_service_dlls() -> None:
    """Sao chép python3XX.dll, vcruntime*.dll và pywintypes3XX.dll vào .venv cạnh pythonservice.exe."""
    if os.name != "nt":
        return
    exec_dir = Path(sys.exec_prefix)
    if not exec_dir.is_dir():
        return

    dll_candidates: list[Path] = []
    try:
        py_dll = Path(win32api.GetModuleFileName(sys.dllhandle))
        if py_dll.is_file():
            dll_candidates.append(py_dll)
            for pattern in ("python3.dll", "vcruntime*.dll"):
                dll_candidates.extend(py_dll.parent.glob(pattern))
    except Exception:
        pass

    try:
        pyw_dll = Path(pywintypes.__file__)
        if pyw_dll.is_file():
            dll_candidates.append(pyw_dll)
            dll_candidates.extend(pyw_dll.parent.glob("pythoncom*.dll"))
    except Exception:
        pass

    for src in dll_candidates:
        dst = exec_dir / src.name
        if src.resolve() == dst.resolve():
            continue
        if not dst.exists():
            try:
                shutil.copy2(src, dst)
            except OSError:
                pass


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
        except Exception:
            servicemanager.LogErrorMsg(f"OGKAgent Service crash:\n{traceback.format_exc()}")
            raise
        finally:
            if self.infra_engine:
                try:
                    self.infra_engine.stop()
                except Exception:
                    pass

    def _main_loop(self):
        token = ensure_programdata_and_ipc_token()
        crypto = LocalCryptoManager(DATA_DIR / "dek.dpapi")
        storage = LocalStorage(DATA_DIR / "agent.db", crypto)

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

        usage_day = dt.date.today()
        today_app_sec: dict[str, int] = {}
        today_domain_hits: dict[str, int] = {}

        def handle_infra_event(ev: dict, reason: str):
            ev_type = str(ev.get("type", "blocked_domain"))
            subject = str(ev.get("subject", "")).strip()
            if ev_type == "domain_query" and subject:
                with self._state_lock:
                    today_domain_hits[subject] = today_domain_hits.get(subject, 0) + 1
            try:
                storage.enqueue_event(
                    ts=int(ev.get("ts", clock.now_trusted_utc())),
                    device_id=device_id_str,
                    child_id="local-child",
                    event_type=ev_type,
                    subject=subject,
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
                if not hasattr(sync_worker, "send_extra_time_request"):
                    raise RuntimeError("sync_worker.py chưa có hàm send_extra_time_request.")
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
                    top_apps = [
                        {"subject": name, "duration_sec": sec}
                        for name, sec in sorted(
                            today_app_sec.items(), key=lambda kv: kv[1], reverse=True
                        )[:10]
                    ]
                    top_domains = [
                        {"subject": f"[Web] {dom} ({hits} lượt)", "duration_sec": 0}
                        for dom, hits in sorted(
                            today_domain_hits.items(), key=lambda kv: kv[1], reverse=True
                        )[:5]
                    ]
                    return {
                        "used_sec": int(engine.used_today_sec),
                        "remaining_sec": max(0, int(engine._daily_quota_sec() - engine.used_today_sec)),
                        "top_items": top_apps + top_domains,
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
                    today_now = dt.date.today()
                    if today_now != usage_day:
                        usage_day = today_now
                        today_app_sec.clear()
                        today_domain_hits.clear()
                    if active_session and self._latest_idle_sec < 60.0 and self.infra_engine:
                        try:
                            running_apps = {
                                name for name, _ in list(self.infra_engine.process_guard._active_procs.values())
                            }
                        except RuntimeError:
                            running_apps = set()
                        for app_name in running_apps:
                            today_app_sec[app_name] = today_app_sec.get(app_name, 0) + 1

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
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OGKAgentService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        if any(arg.lower() in ("install", "update") for arg in sys.argv[1:]):
            ensure_venv_service_dlls()
            try:
                ensure_programdata_and_ipc_token()
            except OSError:
                pass
        win32serviceutil.HandleCommandLine(OGKAgentService)