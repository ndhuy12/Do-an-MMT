from email.mime import base
import hashlib
import hmac
import json
import random
import time
import token
from typing import Any, Callable, Optional

import httpx

from storage.local_store import LocalStorage
from timekeeping.trusted_clock import TrustedClock

import asyncio
import ssl
import threading
import websockets

from pathlib import Path


class SyncWorker:
    """Quản lý Heartbeat 60s, cập nhật Policy có HMAC và đồng bộ lô khi có mạng."""

    def __init__(
        self,
        server_url: str,
        device_id: str,
        hmac_secret: bytes,
        storage: LocalStorage,
        clock: TrustedClock,
        on_policy_updated: Callable[[dict[str, Any]], None],
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.device_id = device_id
        self.hmac_secret = hmac_secret
        self.storage = storage
        self.clock = clock
        self.on_policy_updated = on_policy_updated
        self.client = http_client or httpx.Client(timeout=10.0)
        self.current_policy_version: int = 0
        self.consecutive_failures: int = 0
        threading.Thread(target=self._run_ws_loop, daemon=True).start()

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
        token = getattr(self, "access_token", None) or self.storage.get_secret("access_token") or ""
        return {"Authorization": f"Bearer {token}"}

    def _refresh_tokens(self) -> bool:
        cfg_path = Path(__file__).resolve().parent.parent / "agent_config.json"
        if not cfg_path.exists():
            return False
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            rt = cfg.get("refresh_token", "")
            if not rt:
                return False
            r = self.client.post(
                f"{self.server_url}/token/refresh",
                json={"refresh_token": rt},
            )
            if r.status_code != 200:
                return False
            toks = r.json()
            self.access_token = toks["access_token"]
            cfg["access_token"] = toks["access_token"]
            cfg["refresh_token"] = toks["refresh_token"]
            cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            return True
        except Exception:
            return False

    def run_heartbeat_cycle(self, used_quota_sec: int, status: str) -> bool:
        """Thực hiện 1 chu kỳ Heartbeat 60s + đồng bộ Outbox."""
        try:
            resp = self.client.post(
                f"{self.server_url}/heartbeat",
                headers=self._auth_headers(),
                json={
                    "policy_version": self.current_policy_version,
                    "used_sec_today": max(0, min(86400, int(used_quota_sec))),
                    "agent_ts": int(time.time()),
                    "monotonic_ms": int(time.monotonic() * 1000),
                    "status": status,
                },
            )
            if resp.status_code == 401 and self._refresh_tokens():
                resp = self.client.post(
                    f"{self.server_url}/heartbeat",
                    headers=self._auth_headers(),
                    json={
                        "policy_version": self.current_policy_version,
                        "used_sec_today": max(0, min(86400, int(used_quota_sec))),
                        "agent_ts": int(time.time()),
                        "monotonic_ms": int(time.monotonic() * 1000),
                        "status": status,
                    },
                )
            resp.raise_for_status()
            data = resp.json()

        # 1. Đối chiếu thời gian Server (M6)
            server_ts = data.get("server_ts", data.get("server_utc"))
            if server_ts is not None:
             self.clock.sync_with_server(float(server_ts))

            # 2. Xử lý yêu cầu xóa sạch dữ liệu cục bộ (F3)
            if data.get("wipe_required") is True:
                self.storage.secure_wipe_all()
                return True

        # 3. Lệch phiên bản chính sách -> gọi GET /policy và xác thực HMAC (4.3, F4)
            latest_ver = int(
             data.get("latest_policy_version", data.get("policy_version", self.current_policy_version))
         )
            if latest_ver > self.current_policy_version:
             self._pull_and_verify_policy()

            # 4. Đẩy lô sự kiện đang đệm trong SQLite (Offline Batch Sync)
            self.flush_outbox()
            self.consecutive_failures = 0
            return True

        except (httpx.HTTPError, ValueError):
            # Mất mạng hoặc Server sập -> giữ nguyên chế độ ngoại tuyến (M5)
            self.consecutive_failures += 1
            return False

    def _pull_and_verify_policy(self) -> None:
        resp = self.client.get(
            f"{self.server_url}/policy",
            headers=self._auth_headers(),
            params={"device_id": self.device_id},
        )
        resp.raise_for_status()
        envelope = resp.json()
        policy_body = envelope["policy"]
        signature = envelope.get("signature") or envelope.get("hmac_sha256", "")

        if self.hmac_secret and signature and not self.verify_policy_hmac(policy_body, signature):
         raise ValueError("Chữ ký HMAC của chính sách không khớp — từ chối áp dụng!")

        self.current_policy_version = int(
         policy_body.get("policy_version", policy_body.get("version", 1))
     )
        self.on_policy_updated(policy_body)
        try:
            self.storage.put_secret("cache:policy", json.dumps(policy_body))
        except Exception:
            pass
    def flush_outbox(self, batch_size: int = 100) -> int:
        valid_types = {
            "app_start", "app_stop", "domain_query", "blocked_app",
            "blocked_domain", "screen_time", "lock", "unlock",
            "clock_tamper", "tray_hidden", "agent_stop",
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
                raw_type = p.get("type") or p.get("event_type") or "app_start"
                if raw_type == "unlock_request":
                    raw_type = "unlock"
                if raw_type not in valid_types:
                    raw_type = "app_start"
                formatted_events.append({
                    "ts": int(p.get("ts", time.time())),
                    "type": raw_type,
                    "subject": str(p.get("subject", ""))[:255],
                    "duration_sec": max(0, min(86400, int(p.get("duration_sec", 0)))),
                    "policy_id": int(pid) if str(pid).isdigit() else None,
                    "idempotency_key": str(e.idempotency_key)[:64].ljust(8, "0"),
                })
            batch_id = f"batch-{int(time.time() * 1000)}-{random.randint(1000, 9999)}"
            resp = self.client.post(
                f"{self.server_url}/events",
                headers=self._auth_headers(),
                json={"batch_id": batch_id, "events": formatted_events},
            )
            resp.raise_for_status()
            self.storage.mark_synced([e.idempotency_key for e in batch])
            total_synced += len(batch)
        return total_synced

    def send_extra_time_request(self, minutes: int, reason: str) -> tuple[bool, str]:
        """Gửi yêu cầu xin thêm giờ trực tiếp lên POST /api/v1/extra-time-requests."""
        payload = {
            "minutes": max(5, min(120, int(minutes))),
            "reason": reason.strip()[:200],
        }
        url = f"{self.server_url}/extra-time-requests"
        try:
            resp = self.client.post(url, headers=self._auth_headers(), json=payload)
            if resp.status_code == 401 and self._refresh_tokens():
                resp = self.client.post(url, headers=self._auth_headers(), json=payload)
            resp.raise_for_status()
            return True, "OK"
        except httpx.HTTPStatusError as exc:
            return False, f"HTTP {exc.response.status_code}: {exc.response.text[:150]}"
        except httpx.HTTPError as exc:
            return False, f"Không kết nối được server: {exc}"

    def _run_ws_loop(self):
        async def _connect():
            base = self.server_url.replace("https://", "wss://").replace("http://", "ws://")
            if base.endswith("/api/v1"):
                base = base[:-7]
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            while True:
                try:
                    token = getattr(self, "access_token", None) or self.storage.get_secret("access_token") or ""
                    url = f"{base}/ws/agent?token={token}"
                    async with websockets.connect(url, ssl=ssl_ctx) as ws:
                        async for raw_msg in ws:
                            try:
                                data = json.loads(raw_msg)
                                if data.get("type") == "command":
                                    cmd_id = data.get("cmd_id")
                                    cmd_type = data.get("cmd")
                                    cb = getattr(self, "on_command", None)
                                    if cb and cmd_type:
                                        cb(cmd_type, data)
                                    if cmd_id:
                                        await ws.send(json.dumps({"type": "ack", "cmd_id": int(cmd_id)}))
                            except Exception:
                                pass
                except Exception:
                    await asyncio.sleep(5)

        asyncio.run(_connect())

    def next_backoff_sec(self, base_sec: float = 5.0, max_sec: float = 300.0) -> float:
        """Exponential Backoff with Full Jitter tránh bão kết nối khi Server phục hồi."""
        exp = min(max_sec, base_sec * (2 ** min(self.consecutive_failures, 8)))
        return exp * random.uniform(0.5, 1.0)