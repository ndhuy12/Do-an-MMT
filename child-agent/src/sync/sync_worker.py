import hashlib
import hmac
import json
import random
import time
from typing import Any, Callable, Optional

import httpx

from storage.local_store import LocalStorage
from timekeeping.trusted_clock import TrustedClock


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

    def verify_policy_hmac(self, policy_body: dict[str, Any], signature_hex: str) -> bool:
        """Từ chối mọi bản chính sách bị sửa đổi trên đường truyền hoặc trong bộ đệm."""
        canonical = json.dumps(policy_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected = hmac.new(self.hmac_secret, canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_hex)

    def _auth_headers(self) -> dict[str, str]:
        token = self.storage.get_secret("access_token") or ""
        return {"Authorization": f"Bearer {token}"}

    def run_heartbeat_cycle(self, used_quota_sec: int, status: str) -> bool:
        """Thực hiện 1 chu kỳ Heartbeat 60s + đồng bộ Outbox."""
        try:
            resp = self.client.post(
                f"{self.server_url}/heartbeat",
                headers=self._auth_headers(),
                json={
                    "device_id": self.device_id,
                    "status": status,
                    "used_quota_sec": used_quota_sec,
                    "policy_version": self.current_policy_version,
                },
            )
            resp.raise_for_status()
            data = resp.json()

            # 1. Đối chiếu thời gian Server (M6)
            if "server_utc" in data:
                self.clock.sync_with_server(float(data["server_utc"]))

            # 2. Xử lý yêu cầu xóa sạch dữ liệu cục bộ (F3)
            if data.get("wipe_required") is True:
                self.storage.secure_wipe_all()
                return True

            # 3. Lệch phiên bản chính sách -> gọi GET /policy và xác thực HMAC (4.3, F4)
            latest_ver = int(data.get("policy_version", self.current_policy_version))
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
        signature = envelope["hmac_sha256"]

        if not self.verify_policy_hmac(policy_body, signature):
            raise ValueError("Chữ ký HMAC của chính sách không khớp — từ chối áp dụng!")

        self.storage.put_secret("cache:policy", json.dumps(policy_body))
        self.current_policy_version = int(policy_body["version"])
        self.on_policy_updated(policy_body)

    def flush_outbox(self, batch_size: int = 100) -> int:
        total_synced = 0
        while True:
            batch = self.storage.fetch_unsynced_batch(limit=batch_size)
            if not batch:
                break
            resp = self.client.post(
                f"{self.server_url}/events",
                headers=self._auth_headers(),
                json={"events": [e.payload for e in batch]},
            )
            resp.raise_for_status()
            self.storage.mark_synced([e.idempotency_key for e in batch])
            total_synced += len(batch)
        return total_synced

    def next_backoff_sec(self, base_sec: float = 5.0, max_sec: float = 300.0) -> float:
        """Exponential Backoff with Full Jitter tránh bão kết nối khi Server phục hồi."""
        exp = min(max_sec, base_sec * (2 ** min(self.consecutive_failures, 8)))
        return exp * random.uniform(0.5, 1.0)