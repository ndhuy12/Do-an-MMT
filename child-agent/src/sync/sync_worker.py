import asyncio
import hashlib
import hmac
import json
import random
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

import httpx
import websockets

from storage.local_store import LocalStorage
from sync.tls_pinning import (
    PinMismatchError,
    make_tls_context,
    verify_endpoint_pin,
    verify_ssl_object_pin,
)
from timekeeping.trusted_clock import TrustedClock

OFFLINE_POLICY_TTL_DAYS = 7


class SyncWorker:
    """Quản lý Heartbeat, cập nhật Policy có HMAC (chống replay), ghim chứng chỉ SPKI-SHA256 và đồng bộ lô."""

    def __init__(
        self,
        server_url: str,
        device_id: str,
        hmac_secret: bytes,
        storage: LocalStorage,
        clock: TrustedClock,
        on_policy_updated: Callable[[dict[str, Any]], None],
        http_client: Optional[httpx.Client] = None,
        cert_pin: Optional[str] = None,
        ca_cert_path: Optional[str] = None,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.device_id = device_id
        self.hmac_secret = hmac_secret
        self.storage = storage
        self.clock = clock
        self.on_policy_updated = on_policy_updated
        self.cert_pin = (cert_pin or "").strip() or None
        self.ca_cert_path = ca_cert_path
        if http_client is not None:
            self.client = http_client
        else:
            verify_opt: Any = make_tls_context(ca_cert_path) if self.server_url.startswith("https://") else True
            self.client = httpx.Client(timeout=10.0, verify=verify_opt)
        self.current_policy_version: int = 0
        self.consecutive_failures: int = 0
        self.revoked: bool = False
        self.on_revoked: Optional[Callable[[], None]] = None
        self.on_command: Optional[Callable[[str, dict[str, Any]], None]] = None
        self.on_pause_sync: Optional[Callable[[Optional[int]], None]] = None
        self._pin_verified_at: float = 0.0
        self._cmd_lock = threading.Lock()
        self._processed_cmd_ids: set[int] = set()
        self._pending_ack_ids: set[int] = set()
        threading.Thread(target=self._run_ws_loop, daemon=True).start()

    def _ensure_server_pin(self) -> None:
        """Kiểm tra ghim chứng chỉ SPKI-SHA256 của máy chủ (từ chối ngay nếu không khớp)."""
        if not self.cert_pin or not self.server_url.startswith("https://"):
            return
        now = time.monotonic()
        if now - self._pin_verified_at < 300.0:
            return
        verify_endpoint_pin(self.server_url, self.cert_pin, self.ca_cert_path)
        self._pin_verified_at = now

    def verify_policy_hmac(self, policy_body: dict[str, Any], signature_hex: str) -> bool:
        """Từ chối mọi bản chính sách bị sửa đổi trên đường truyền hoặc trong bộ đệm."""
        canonical = json.dumps(policy_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            key = bytes.fromhex(self.hmac_secret.decode("ascii"))
        except Exception:
            key = self.hmac_secret
        expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_hex)

    def _auth_headers(self) -> dict[str, str]:
        tok = getattr(self, "access_token", None) or self.storage.get_secret("access_token") or ""
        return {"Authorization": f"Bearer {tok}"}

    def _get_refresh_token(self) -> str:
        rt = self.storage.get_secret("refresh_token")
        if rt:
            return rt
        cfg_path = Path(__file__).resolve().parent.parent / "agent_config.json"
        if cfg_path.exists():
            try:
                return json.loads(cfg_path.read_text(encoding="utf-8")).get("refresh_token", "")
            except Exception:
                return ""
        return ""

    def _save_tokens(self, access_token: str, refresh_token: str) -> None:
        self.access_token = access_token
        self.storage.put_secret("access_token", access_token)
        self.storage.put_secret("refresh_token", refresh_token)

    def _trigger_revoked(self) -> None:
        if self.revoked:
            return
        self.revoked = True
        cb = getattr(self, "on_revoked", None)
        if callable(cb):
            threading.Thread(target=cb, daemon=True).start()

    def _refresh_tokens(self) -> bool:
        rt = self._get_refresh_token()
        if not rt:
            return False
        try:
            self._ensure_server_pin()
            r = self.client.post(
                f"{self.server_url}/token/refresh",
                json={"refresh_token": rt},
            )
            if r.status_code == 401:
                try:
                    detail = r.json().get("detail")
                    code = detail.get("code") if isinstance(detail, dict) else ""
                except Exception:
                    code = ""
                if code in ("device_revoked", "refresh_unknown"):
                    self._trigger_revoked()
                return False
            if r.status_code != 200:
                return False
            toks = r.json()
            self._save_tokens(toks["access_token"], toks["refresh_token"])
            return True
        except Exception:
            return False

    def is_offline_policy_expired(self) -> bool:
        """Kiểm tra chính sách đệm đã quá N ngày ngoại tuyến chưa (fail-closed giữ bản đệm nghiêm ngặt)."""
        raw = self.storage.get_secret("cache:policy_ts")
        if not raw:
            return False
        try:
            return (self.clock.now_trusted_utc() - float(raw)) > (OFFLINE_POLICY_TTL_DAYS * 86400)
        except ValueError:
            return False

    def _mark_and_check_cmd_once(self, cmd_id: Optional[int]) -> bool:
        """Chống thực thi trùng một lệnh nhận đồng thời qua WebSocket và Heartbeat."""
        if not cmd_id:
            return True
        cid = int(cmd_id)
        with self._cmd_lock:
            if cid in self._processed_cmd_ids:
                return False
            if len(self._processed_cmd_ids) > 500:
                self._processed_cmd_ids.clear()
            self._processed_cmd_ids.add(cid)
            return True

    def _ack_command_http(self, cmd_id: int) -> None:
        try:
            r = self.client.post(
                f"{self.server_url}/commands/{int(cmd_id)}/ack",
                headers=self._auth_headers(),
            )
            if r.status_code == 200:
                with self._cmd_lock:
                    self._pending_ack_ids.discard(int(cmd_id))
                return
        except Exception:
            pass
        with self._cmd_lock:
            self._pending_ack_ids.add(int(cmd_id))

    def run_heartbeat_cycle(self, used_quota_sec: int, status: str) -> bool:
        """Thực hiện 1 chu kỳ Heartbeat + đồng bộ Outbox."""
        try:
            self._ensure_server_pin()
            with self._cmd_lock:
                acked_ids = list(self._pending_ack_ids)
            hb_payload = {
                "policy_version": self.current_policy_version,
                "used_sec_today": max(0, min(86400, int(used_quota_sec))),
                "agent_ts": int(time.time()),
                "monotonic_ms": int(time.monotonic() * 1000),
                "status": status,
                "acked_cmd_ids": acked_ids,
            }
            resp = self.client.post(
                f"{self.server_url}/heartbeat",
                headers=self._auth_headers(),
                json=hb_payload,
            )
            if resp.status_code == 401 and self._refresh_tokens():
                resp = self.client.post(
                    f"{self.server_url}/heartbeat",
                    headers=self._auth_headers(),
                    json=hb_payload,
                )
            resp.raise_for_status()
            data = resp.json()
            if acked_ids:
                with self._cmd_lock:
                    for cid in acked_ids:
                        self._pending_ack_ids.discard(cid)

            # 1. Đối chiếu thời gian Server (M6)
            server_ts = data.get("server_ts", data.get("server_utc"))
            if server_ts is not None:
                self.clock.sync_with_server(float(server_ts))

            # Đồng bộ trạng thái tạm nghỉ của phụ huynh (nếu có)
            if callable(self.on_pause_sync) and "paused_until" in data:
                self.on_pause_sync(data.get("paused_until"))

            # 2. Thực thi các lệnh chờ nhận qua heartbeat (chống chạy lặp + gửi ACK lên Server)
            wiped = False
            for cmd in data.get("commands") or []:
                cmd_type = cmd.get("cmd")
                cmd_id = cmd.get("cmd_id")
                if not cmd_type:
                    continue
                if self._mark_and_check_cmd_once(cmd_id):
                    if cmd_type == "wipe_data":
                        wiped = True
                        if callable(self.on_command):
                            self.on_command(cmd_type, cmd)
                        else:
                            self.storage.secure_wipe_all()
                    elif callable(self.on_command):
                        self.on_command(cmd_type, cmd)
                if cmd_id:
                    self._ack_command_http(int(cmd_id))

            if data.get("wipe_required") is True and not wiped:
                self.storage.secure_wipe_all()

            # 3. Lệch phiên bản chính sách -> gọi GET /policy và xác thực HMAC + chống replay (4.3, F4)
            latest_ver = int(
                data.get("latest_policy_version", data.get("policy_version", self.current_policy_version))
            )
            if latest_ver > self.current_policy_version:
                self._pull_and_verify_policy()

            # 4. Đẩy lô sự kiện đang đệm trong SQLite (Offline Batch Sync)
            self.flush_outbox()
            self.consecutive_failures = 0
            return True

        except (httpx.HTTPError, ValueError, PinMismatchError, OSError):
            # Mất mạng, sai mã ghim chứng chỉ hoặc Server sập -> giữ chế độ ngoại tuyến (M5)
            self.consecutive_failures += 1
            return False

    def _pull_and_verify_policy(self) -> None:
        self._ensure_server_pin()
        resp = self.client.get(
            f"{self.server_url}/policy",
            headers=self._auth_headers(),
            params={"device_id": self.device_id},
        )
        if resp.status_code == 401 and self._refresh_tokens():
            resp = self.client.get(
                f"{self.server_url}/policy",
                headers=self._auth_headers(),
                params={"device_id": self.device_id},
            )
        resp.raise_for_status()
        envelope = resp.json()
        policy_body = envelope["policy"]
        signature = str(envelope.get("signature") or envelope.get("hmac_sha256") or "").strip()

        # Bắt buộc kiểm tra HMAC khi đã có khóa thiết bị — tuyệt đối KHÔNG bỏ qua nếu signature rỗng!
        if self.hmac_secret:
            if not signature or not self.verify_policy_hmac(policy_body, signature):
                raise ValueError("Chữ ký HMAC của chính sách thiếu hoặc không khớp — từ chối áp dụng!")

        new_ver = int(policy_body.get("policy_version", policy_body.get("version", 1)))
        if new_ver < self.current_policy_version:
            raise ValueError(f"Từ chối phát lại chính sách cũ (v{new_ver} < v{self.current_policy_version})")

        self.current_policy_version = new_ver
        self.on_policy_updated(policy_body)
        try:
            self.storage.put_secret("cache:policy", json.dumps(policy_body))
            self.storage.put_secret("cache:policy_ts", str(self.clock.now_trusted_utc()))
        except Exception:
            pass

    def flush_outbox(self, batch_size: int = 100) -> int:
        # Giữ nguyên chuẩn lược đồ sự kiện F3: {app_start, app_stop, domain_query, blocked_app,
        # blocked_domain, quota_warning, locked, unlock_request, override_granted, ...}
        server_types = {
            "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
            "screen_time", "lock", "unlock", "clock_tamper", "tray_hidden", "agent_stop",
            "quota_warning", "locked", "unlock_request", "override_granted",
        }
        total_synced = 0
        while True:
            batch = self.storage.fetch_unsynced_batch(limit=batch_size)
            if not batch:
                break
            formatted_events = []
            for e in batch:
                p = dict(e.payload)
                pid = p.get("policy_id")
                raw_type = str(p.get("type") or p.get("event_type") or "app_start")
                mapped_type = raw_type if raw_type in server_types else "app_start"
                formatted_events.append({
                    "ts": int(p.get("ts", time.time())),
                    "type": mapped_type,
                    "subject": str(p.get("subject", ""))[:255],
                    "duration_sec": max(0, min(86400, int(p.get("duration_sec", 0)))),
                    "policy_id": int(pid) if str(pid).isdigit() else None,
                    "idempotency_key": str(e.idempotency_key)[:64].ljust(8, "0"),
                })
            batch_id = f"batch-{int(time.time() * 1000)}-{random.randint(1000, 9999)}"
            payload = {"batch_id": batch_id, "events": formatted_events}
            resp = self.client.post(
                f"{self.server_url}/events",
                headers=self._auth_headers(),
                json=payload,
            )
            if resp.status_code == 401 and self._refresh_tokens():
                resp = self.client.post(
                    f"{self.server_url}/events",
                    headers=self._auth_headers(),
                    json=payload,
                )
            if resp.status_code == 422:
                # Nếu gặp bản ghi không tương thích từ bản cũ, đánh dấu bỏ qua để không kẹt toàn bộ outbox
                self.storage.mark_synced([e.idempotency_key for e in batch])
                continue
            resp.raise_for_status()
            self.storage.mark_synced([e.idempotency_key for e in batch])
            total_synced += len(batch)
        return total_synced

    def fetch_tasks(self) -> list[dict[str, Any]]:
        """Lấy danh sách nhiệm vụ thưởng giờ từ Server."""
        try:
            self._ensure_server_pin()
            resp = self.client.get(f"{self.server_url}/tasks", headers=self._auth_headers())
            if resp.status_code == 401 and self._refresh_tokens():
                resp = self.client.get(f"{self.server_url}/tasks", headers=self._auth_headers())
            if resp.status_code == 200:
                return list(resp.json().get("tasks") or [])
        except Exception:
            pass
        return []

    def complete_task(self, task_id: int) -> tuple[bool, str]:
        """Báo phụ huynh rằng trẻ đã hoàn thành nhiệm vụ thưởng giờ."""
        try:
            self._ensure_server_pin()
            url = f"{self.server_url}/tasks/{int(task_id)}/complete"
            resp = self.client.post(url, headers=self._auth_headers())
            if resp.status_code == 401 and self._refresh_tokens():
                resp = self.client.post(url, headers=self._auth_headers())
            resp.raise_for_status()
            return True, "Đã báo hoàn thành nhiệm vụ! Đang chờ phụ huynh duyệt thưởng."
        except Exception as exc:
            return False, f"Chưa gửi được: {exc}"

    def send_extra_time_request(self, minutes: int, reason: str) -> tuple[bool, str]:
        """Gửi yêu cầu xin thêm giờ trực tiếp lên POST /api/v1/extra-time-requests."""
        payload = {
            "minutes": max(5, min(60, int(minutes))),
            "reason": reason.strip()[:200],
        }
        url = f"{self.server_url}/extra-time-requests"
        try:
            self._ensure_server_pin()
            resp = self.client.post(url, headers=self._auth_headers(), json=payload)
            if resp.status_code == 401 and self._refresh_tokens():
                resp = self.client.post(url, headers=self._auth_headers(), json=payload)
            resp.raise_for_status()
            return True, "OK"
        except PinMismatchError as exc:
            return False, str(exc)
        except httpx.HTTPStatusError as exc:
            return False, f"HTTP {exc.response.status_code}: {exc.response.text[:150]}"
        except httpx.HTTPError as exc:
            return False, f"Không kết nối được server: {exc}"

    def _run_ws_loop(self):
        async def _connect():
            base = self.server_url.replace("https://", "wss://").replace("http://", "ws://")
            if base.endswith("/api/v1"):
                base = base[:-7]
            ssl_ctx = make_tls_context(self.ca_cert_path) if base.startswith("wss://") else None
            while not self.revoked:
                try:
                    tok = getattr(self, "access_token", None) or self.storage.get_secret("access_token") or ""
                    if not tok:
                        await asyncio.sleep(5)
                        continue
                    url = f"{base}/ws/agent?token={tok}"
                    async with websockets.connect(url, ssl=ssl_ctx) as ws:
                        if self.cert_pin and base.startswith("wss://"):
                            ssl_obj = ws.transport.get_extra_info("ssl_object")
                            verify_ssl_object_pin(ssl_obj, self.cert_pin)
                        async for raw_msg in ws:
                            try:
                                data = json.loads(raw_msg)
                                if data.get("type") == "command":
                                    cmd_id = data.get("cmd_id")
                                    cmd_type = data.get("cmd")
                                    if cmd_type and self._mark_and_check_cmd_once(cmd_id):
                                        cb = getattr(self, "on_command", None)
                                        if cb:
                                            cb(cmd_type, data)
                                        elif cmd_type == "wipe_data":
                                            self.storage.secure_wipe_all()
                                    if cmd_id:
                                        await ws.send(json.dumps({"type": "ack", "cmd_id": int(cmd_id)}))
                                elif data.get("type") == "policy_changed":
                                    threading.Thread(target=self._safe_pull_policy, daemon=True).start()
                            except Exception:
                                pass
                except PinMismatchError:
                    await asyncio.sleep(10)
                except Exception as exc:
                    close_code = getattr(exc, "code", None)
                    if close_code == 4001:
                        self._trigger_revoked()
                        break
                    self._refresh_tokens()
                    if self.revoked:
                        break
                    await asyncio.sleep(5)

        asyncio.run(_connect())

    def _safe_pull_policy(self) -> None:
        try:
            self._pull_and_verify_policy()
        except Exception:
            pass

    def next_backoff_sec(self, base_sec: float = 5.0, max_sec: float = 300.0) -> float:
        """Exponential Backoff with Full Jitter tránh bão kết nối khi Server phục hồi."""
        exp = min(max_sec, base_sec * (2 ** min(self.consecutive_failures, 8)))
        return exp * random.uniform(0.5, 1.0)
