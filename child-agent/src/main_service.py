import datetime as dt
import json
import secrets
import sys
import threading
import time
import traceback
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
PARENT_APP_DIR = SRC_DIR.parent.parent / "parent-app"
for _p in (str(SRC_DIR), str(PARENT_APP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Service chay bang python.exe GOC (khong phai launcher cua .venv) -> tu nap site-packages cua .venv.
# site.addsitedir xu ly ca pywin32.pth (them pywin32_system32 vao DLL search path).
VENV_DIR = SRC_DIR.parent.parent / ".venv"
_VENV_SITE = VENV_DIR / "Lib" / "site-packages"
if _VENV_SITE.is_dir() and str(_VENV_SITE) not in sys.path:
    import site

    site.addsitedir(str(_VENV_SITE))


def _service_python_exe() -> str:
    """python.exe dung de SCM khoi chay service.

    Khong dung .venv\\pythonservice.exe (thieu python3xx.dll -> 0xC0000135, SCM timeout 7009) va
    khong dung .venv\\Scripts\\python.exe (la launcher, tien trinh con moi goi
    StartServiceCtrlDispatcher -> SCM khong ket noi duoc). Dung interpreter goc.
    """
    base = getattr(sys, "_base_executable", None) or sys.executable
    if VENV_DIR.is_dir():
        cfg = VENV_DIR / "pyvenv.cfg"
        try:
            for line in cfg.read_text(encoding="utf-8").splitlines():
                key, _, val = line.partition("=")
                if key.strip().lower() == "home":
                    cand = Path(val.strip()) / "python.exe"
                    if cand.is_file():
                        return str(cand)
        except OSError:
            pass
    return base

import httpx
import servicemanager
import win32event
import win32service
import win32serviceutil

from ipc.ipc_pipe import AntiStalkerwareWatchdog, NamedPipeIPCServer
from ogk_infra import InfraEngine
from storage.local_store import LocalCryptoManager, LocalStorage, enforce_windows_acl
from sync.sync_worker import SyncWorker
from sync.tls_pinning import find_default_ca_and_pin, make_tls_context
from timekeeping.trusted_clock import LockDecision, ScreenTimeEngine, TimePolicy, TrustedClock
from timekeeping.win32_idle_session import is_console_session_active, lock_active_user_session


DATA_DIR = Path(r"C:\ProgramData\OGK")
IPC_TOKEN_PATH = DATA_DIR / "ipc_token.txt"


class OGKAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OGKAgent"
    _svc_display_name_ = "OGK Parental Companion Agent"
    _svc_description_ = "Dich vu quan ly thoi gian va an toan mang minh bach cho tre em."
    _exe_name_ = _service_python_exe()
    _exe_args_ = f'"{Path(__file__).resolve()}"'

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self._running = True
        self._revoked = False
        self._manual_locked = False
        self._grace_notified = False
        self._lock_event_sent = False
        self._last_lock_attempt = 0.0
        self._latest_idle_sec = 0.0
        self._latest_fg_app = ""
        self._pending_notices: list[dict] = []
        self._domain_notice_ts: dict[str, float] = {}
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
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        self._log("OGKAgent Service dang khoi dong...")
        try:
            self._main_loop()
        except Exception:
            err = traceback.format_exc()
            self._log(f"OGKAgent Service crash:\n{err}")
            try:
                servicemanager.LogErrorMsg(f"OGKAgent Service crash:\n{err}")
            except Exception:
                pass
            raise
        finally:
            if self.infra_engine:
                try:
                    self.infra_engine.stop()
                except Exception:
                    pass

    def _log(self, msg: str) -> None:
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            with open(DATA_DIR / "agent.log", "a", encoding="utf-8") as f:
                f.write(f"[{dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
        except Exception:
            pass

    def _main_loop(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not IPC_TOKEN_PATH.exists():
            IPC_TOKEN_PATH.write_text(secrets.token_hex(32), encoding="utf-8")
        try:
            enforce_windows_acl(DATA_DIR, IPC_TOKEN_PATH)
        except Exception as exc:
            self._log(f"Canh bao ACL ProgramData: {exc}")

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

        # Đọc cấu hình và chuyển toàn bộ bí mật (access_token, refresh_token, hmac_secret) sang kho mã hóa AES-GCM+DPAPI
        cfg_path = SRC_DIR / "agent_config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
        fresh_pairing = False
        if cfg:
            scrubbed = False
            for secret_key in ("access_token", "refresh_token", "hmac_secret"):
                val = cfg.get(secret_key)
                if val:
                    storage.put_secret(secret_key, str(val))
                    cfg.pop(secret_key, None)
                    scrubbed = True
                    fresh_pairing = True
            if scrubbed:
                # Ghép đôi mới -> xóa cache chính sách cũ để không khóa nhầm theo chính sách cũ
                for stale_key in ("cache:policy", "cache:policy_ts"):
                    storage.delete_secret(stale_key)
                try:
                    cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
                except OSError:
                    pass

        raw_device_id = str(cfg.get("device_id") or "").strip()
        stored_access = storage.get_secret("access_token") or ""
        stored_refresh = storage.get_secret("refresh_token") or ""
        stored_hmac = storage.get_secret("hmac_secret") or ""
        is_paired = bool(
            cfg.get("server_url")
            and raw_device_id
            and raw_device_id != "local-dev"
            and (stored_access or stored_refresh)
        )
        device_id_str = raw_device_id or "local-dev"

        default_ca, default_pin = find_default_ca_and_pin()
        ca_cert_path = cfg.get("ca_cert") or default_ca
        cert_pin = cfg.get("cert_pin") or default_pin

        usage_day = dt.date.today()
        today_app_sec: dict[str, int] = {}
        today_domain_hits: dict[str, int] = {}

        def enqueue_safe(ev_type: str, subject: str = "", duration_sec: int = 0, policy_id: str | None = None):
            try:
                storage.enqueue_event(
                    ts=int(clock.now_trusted_utc()),
                    device_id=device_id_str,
                    child_id="local-child",
                    event_type=ev_type,
                    subject=subject[:255],
                    duration_sec=int(duration_sec),
                    policy_id=str(policy_id or engine.policy.policy_id),
                )
            except Exception:
                pass

        def handle_infra_event(ev: dict, reason: str):
            ev_type = str(ev.get("type", "blocked_domain"))
            subject = str(ev.get("subject", "")).strip()
            now_mono = time.monotonic()
            with self._state_lock:
                if ev_type == "domain_query" and subject:
                    today_domain_hits[subject] = today_domain_hits.get(subject, 0) + 1
                elif ev_type == "blocked_app":
                    self._pending_notices.append({
                        "title": "Ứng dụng đã bị chặn",
                        "subject": subject or "Ứng dụng không được phép",
                        "reason": reason or "Ứng dụng nằm trong danh sách chặn của phụ huynh.",
                    })
                elif ev_type == "blocked_domain" and subject:
                    last_ts = self._domain_notice_ts.get(subject, 0.0)
                    if now_mono - last_ts >= 15.0:
                        self._domain_notice_ts[subject] = now_mono
                        self._pending_notices.append({
                            "title": "Trang web đã bị chặn",
                            "subject": subject,
                            "reason": reason or "Tên miền nằm trong danh sách hạn chế của phụ huynh.",
                        })
            if ev_type == "app_stop" and self._latest_fg_app:
                # Đã ghi nhận thời lượng chính xác theo ứng dụng foreground mỗi 30 giây -> tránh cộng trùng
                return
            if not is_paired:
                return
            enqueue_safe(
                ev_type=ev_type,
                subject=subject,
                duration_sec=int(ev.get("duration_sec", 0)),
                policy_id=ev.get("policy_id"),
            )

        def get_runtime_state() -> tuple[int, int, bool]:
            active_session = is_console_session_active()
            monitoring_ok = watchdog.is_monitoring_permitted(has_active_user_session=active_session)
            with self._state_lock:
                used_sec = int(engine.used_today_sec)
                bonus_min = int(engine.bonus_sec // 60)
            return (used_sec, bonus_min, monitoring_ok)

        self._log(
            f"Khoi dong InfraEngine (port 53, dns_lock={is_paired}), "
            f"device_id={device_id_str}, is_paired={is_paired}"
        )
        self.infra_engine = InfraEngine(
            dns_port=53,
            enable_dns_lock=is_paired,
            on_event=handle_infra_event,
            get_runtime_state=get_runtime_state,
        )
        self.infra_engine.start()
        self._log(f"InfraEngine started. dns_lock_active={self.infra_engine._dns_lock_active}")

        def apply_policy_locally(policy_body: dict):
            with self._state_lock:
                if "policy_id" in policy_body and policy_body["policy_id"] is not None:
                    engine.policy.policy_id = str(policy_body["policy_id"])
                if "weekday_quota_sec" in policy_body:
                    engine.policy.weekday_quota_sec = int(policy_body["weekday_quota_sec"])
                if "weekend_quota_sec" in policy_body:
                    engine.policy.weekend_quota_sec = int(policy_body["weekend_quota_sec"])
                quota_min = policy_body.get("quota_min")
                if isinstance(quota_min, list) and len(quota_min) == 7:
                    engine.policy.daily_quotas_sec = [int(q) * 60 for q in quota_min]
                    engine.policy.weekday_quota_sec = int(quota_min[0]) * 60
                    engine.policy.weekend_quota_sec = int(quota_min[5]) * 60
                sched = policy_body.get("schedule")
                if isinstance(sched, list) and len(sched) == 7:
                    engine.policy.schedule_matrix = [
                        [ch == "1" for ch in str(row)] for row in sched
                    ]
            if self.infra_engine:
                self.infra_engine.apply_policy(policy_body)
                self._log(
                    f"Da ap dung policy v{policy_body.get('policy_version')} "
                    f"blocked_domains={policy_body.get('blocked_domains')}"
                )

        # Chỉ nạp chính sách lưu đệm khi thiết bị ĐÃ ghép đôi (không nạp khi chưa ghép nối hoặc vừa ghép mới)
        if is_paired and not fresh_pairing:
            try:
                cached_pol_raw = storage.get_secret("cache:policy")
                if cached_pol_raw:
                    apply_policy_locally(json.loads(cached_pol_raw))
            except Exception:
                pass

        startup_mono = time.monotonic()
        initial_sync_done = threading.Event()
        sync_worker: SyncWorker | None = None
        if is_paired:
            server_url = str(cfg["server_url"])
            verify_opt = make_tls_context(ca_cert_path) if server_url.startswith("https://") else True
            sync_worker = SyncWorker(
                server_url=server_url,
                device_id=device_id_str,
                hmac_secret=stored_hmac.encode("utf-8"),
                storage=storage,
                clock=clock,
                on_policy_updated=apply_policy_locally,
                http_client=httpx.Client(timeout=10.0, verify=verify_opt),
                cert_pin=cert_pin,
                ca_cert_path=ca_cert_path,
            )
            sync_worker.access_token = stored_access

            def _handle_ws_command(cmd_type: str, payload: dict):
                self._log(f"Nhan lenh tu xa: {cmd_type} payload={payload}")
                if cmd_type == "add_time":
                    mins = int(payload.get("minutes", 15))
                    with self._state_lock:
                        engine.grant_bonus_minutes(mins)
                        self._manual_locked = False
                        self._grace_notified = False
                        self._lock_event_sent = False
                        self._pending_notices.append({
                            "title": "Phụ huynh vừa cộng thêm giờ",
                            "subject": f"+{mins} phút sử dụng",
                            "reason": "Phụ huynh đã cấp thêm thời gian dùng máy cho em.",
                        })
                    enqueue_safe("override_granted", f"+{mins}m", mins * 60)
                elif cmd_type == "lock":
                    with self._state_lock:
                        self._manual_locked = True
                        self._pending_notices.append({
                            "title": "Máy đã được khóa từ xa",
                            "subject": "Lệnh khóa của phụ huynh",
                            "reason": "Phụ huynh vừa gửi lệnh khóa máy ngay lập tức.",
                        })
                    enqueue_safe("locked", "remote_lock")
                    lock_active_user_session()
                elif cmd_type == "unlock":
                    with self._state_lock:
                        self._manual_locked = False
                        self._lock_event_sent = False
                        self._pending_notices.append({
                            "title": "Máy đã được mở khóa",
                            "subject": "Lệnh mở khóa của phụ huynh",
                            "reason": "Phụ huynh đã mở lại quyền sử dụng máy.",
                        })
                    enqueue_safe("override_granted", "remote_unlock")
                elif cmd_type == "wipe_data":
                    storage.secure_wipe_all()
                    self._log("Da xoa sach du lieu cuc bo theo lenh wipe_data.")

            def _handle_device_revoked():
                self._log("Thiet bi da bi phu huynh go -> xoa thong tin ghep doi, khoi phuc DNS va tat Tray UI.")
                self._revoked = True
                self._manual_locked = False
                for sec_key in ("access_token", "refresh_token", "hmac_secret", "cache:policy", "cache:policy_ts"):
                    try:
                        storage.delete_secret(sec_key)
                    except Exception:
                        pass
                try:
                    clean_cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
                    for k in ("device_id", "pairing_code", "access_token", "refresh_token", "hmac_secret"):
                        clean_cfg.pop(k, None)
                    cfg_path.write_text(json.dumps(clean_cfg, indent=2, ensure_ascii=False), encoding="utf-8")
                except Exception:
                    pass
                if self.infra_engine:
                    try:
                        self.infra_engine.stop()
                    except Exception:
                        pass
                time.sleep(8.0)
                self._running = False
                if self.ipc_server:
                    try:
                        self.ipc_server.stop()
                    except Exception:
                        pass
                win32event.SetEvent(self.stop_event)

            sync_worker.on_command = _handle_ws_command
            sync_worker.on_revoked = _handle_device_revoked

            def sync_loop():
                while self._running and not self._revoked:
                    with self._state_lock:
                        used_sec = int(engine.used_today_sec)
                    ok = sync_worker.run_heartbeat_cycle(used_quota_sec=used_sec, status="active")
                    if sync_worker.revoked:
                        self._revoked = True
                        break
                    initial_sync_done.set()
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
                    raise RuntimeError("Agent chưa ghép nối với server (thiếu cấu hình ghép đôi).")
                ok, err = sync_worker.send_extra_time_request(minutes=minutes, reason=reason)
                if not ok:
                    raise RuntimeError(err)
                enqueue_safe("unlock_request", reason or f"{minutes}m", minutes * 60)
                return {"sent": True, "minutes": minutes}

            with self._state_lock:
                if action == "tray_heartbeat":
                    self._latest_idle_sec = float(payload.get("idle_sec", 0.0))
                    fg_app = str(payload.get("fg_app", "")).strip()
                    if fg_app:
                        self._latest_fg_app = fg_app
                    watchdog.record_tray_ack(bool(payload.get("icon_visible", False)))
                    notices = list(self._pending_notices)
                    self._pending_notices.clear()
                    remaining = max(0, int(engine._daily_quota_sec() - engine.used_today_sec))
                    return {
                        "used_sec": int(engine.used_today_sec),
                        "remaining_sec": remaining,
                        "pending_notices": notices,
                        "revoked": bool(getattr(self, "_revoked", False)),
                    }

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

        fg_ignore = {
            "explorer.exe", "lockapp.exe", "searchhost.exe", "shellexperiencehost.exe",
            "startmenuexperiencehost.exe", "textinputhost.exe", "applicationframehost.exe",
            "dwm.exe", "python.exe", "pythonw.exe", "idle", "system",
        }
        fg_slice_app = ""
        fg_slice_sec = 0
        fg_flush_interval_sec = 30

        def flush_fg_slice() -> None:
            nonlocal fg_slice_app, fg_slice_sec
            if fg_slice_app and fg_slice_sec > 0:
                enqueue_safe("app_stop", fg_slice_app, duration_sec=fg_slice_sec)
            fg_slice_app = ""
            fg_slice_sec = 0

        try:
            while self._running:
                active_session = is_console_session_active()
                if not is_paired or self._revoked:
                    # Chưa ghép đôi hoặc đã bị gỡ -> tuyệt đối không khóa máy hay cưỡng chế
                    flush_fg_slice()
                    rc = win32event.WaitForSingleObject(self.stop_event, 1000)
                    if rc == win32event.WAIT_OBJECT_0:
                        break
                    continue

                if watchdog.is_monitoring_permitted(has_active_user_session=active_session):
                    should_lock = False
                    lock_reason = ""
                    with self._state_lock:
                        res = engine.tick(
                            is_screen_locked=not active_session,
                            user_idle_sec=self._latest_idle_sec,
                        )
                        today_now = dt.date.today()
                        if today_now != usage_day:
                            flush_fg_slice()
                            usage_day = today_now
                            today_app_sec.clear()
                            today_domain_hits.clear()
                            self._grace_notified = False
                            self._lock_event_sent = False

                        if active_session and self._latest_idle_sec < 60.0:
                            cur_fg = self._latest_fg_app.strip()
                            if cur_fg and cur_fg.lower() not in fg_ignore:
                                today_app_sec[cur_fg] = today_app_sec.get(cur_fg, 0) + 1
                                if cur_fg == fg_slice_app:
                                    fg_slice_sec += 1
                                    if fg_slice_sec >= fg_flush_interval_sec:
                                        flush_fg_slice()
                                else:
                                    flush_fg_slice()
                                    fg_slice_app = cur_fg
                                    fg_slice_sec = 1
                            else:
                                flush_fg_slice()
                        else:
                            flush_fg_slice()

                        if res.clock_tampered:
                            enqueue_safe("clock_tamper", f"delta={int(res.tamper_delta_sec)}s")

                        if res.warning_minutes is not None:
                            self._pending_notices.append({
                                "title": "Sắp hết thời gian",
                                "subject": f"Còn {res.warning_minutes} phút",
                                "reason": "Em chuẩn bị lưu bài học nhé.",
                            })
                            enqueue_safe("quota_warning", f"{res.warning_minutes}m")

                        if res.decision == LockDecision.GRACE_PERIOD:
                            if not self._grace_notified:
                                self._grace_notified = True
                                self._pending_notices.append({
                                    "title": "Hết thời gian hôm nay",
                                    "subject": "Còn 60 giây ân hạn",
                                    "reason": "Hãy lưu ngay công việc đang làm trước khi máy tự khóa.",
                                })
                                enqueue_safe("quota_warning", "grace_60s")
                        elif res.decision == LockDecision.ALLOW and not self._manual_locked:
                            self._grace_notified = False
                            self._lock_event_sent = False

                        # Đợi nhịp đồng bộ đầu tiên (tối đa 15s) trước khi khóa tự động để kiểm tra
                        # thiết bị còn ghép đôi hay có chính sách mới từ phụ huynh không.
                        can_auto_lock = (
                            initial_sync_done.is_set()
                            or (time.monotonic() - startup_mono) >= 15.0
                        )
                        if self._manual_locked:
                            should_lock = True
                            lock_reason = "remote_lock"
                        elif can_auto_lock and res.decision == LockDecision.LOCK_QUOTA:
                            should_lock = True
                            lock_reason = "quota_exhausted"
                        elif can_auto_lock and res.decision == LockDecision.LOCK_SCHEDULE:
                            should_lock = True
                            lock_reason = "outside_schedule"

                    if should_lock:
                        if not self._lock_event_sent:
                            self._lock_event_sent = True
                            enqueue_safe("locked", lock_reason)
                            self._log(f"Thuc thi khoa phien nguoi dung: {lock_reason}")
                        now_mono = time.monotonic()
                        if active_session and (now_mono - self._last_lock_attempt) >= 5.0:
                            self._last_lock_attempt = now_mono
                            lock_active_user_session()
                else:
                    flush_fg_slice()
                    try:
                        servicemanager.LogWarningMsg(
                            "Anti-Stalkerware Watchdog: Khong nhan duoc xac nhan hien thi Tray UI -> Tam dung giam sat."
                        )
                    except Exception:
                        pass

                rc = win32event.WaitForSingleObject(self.stop_event, 1000)
                if rc == win32event.WAIT_OBJECT_0:
                    break
        finally:
            flush_fg_slice()


def _run_console() -> None:
    """Chạy trực tiếp trong tiến trình hiện tại (dùng khi debug hoặc fallback từ Start-OGK.bat)."""
    svc = object.__new__(OGKAgentService)
    svc.stop_event = win32event.CreateEvent(None, 0, 0, None)
    svc._running = True
    svc._revoked = False
    svc._manual_locked = False
    svc._grace_notified = False
    svc._lock_event_sent = False
    svc._last_lock_attempt = 0.0
    svc._latest_idle_sec = 0.0
    svc._latest_fg_app = ""
    svc._pending_notices = []
    svc._domain_notice_ts = {}
    svc._state_lock = threading.Lock()
    svc.ipc_server = None
    svc.infra_engine = None
    try:
        svc._log("OGKAgent dang chay o che do console...")
        svc._main_loop()
    except KeyboardInterrupt:
        svc._running = False
    finally:
        if svc.ipc_server:
            svc.ipc_server.stop()
        if svc.infra_engine:
            try:
                svc.infra_engine.stop()
            except Exception:
                pass


if __name__ == "__main__":
    if "--console" in sys.argv:
        _run_console()
    elif len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OGKAgentService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(OGKAgentService)
