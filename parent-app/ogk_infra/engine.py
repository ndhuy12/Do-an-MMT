"""InfraEngine — Điểm tích hợp DUY NHẤT của Thành viên 1 dành cho TV2 & TV3.

Cách TV3 tích hợp vào Agent tổng chỉ tốn 5 dòng code:
    from ogk_infra import InfraEngine

    engine = InfraEngine(
        dns_port=53,                                  # 53530 khi chạy quyền User
        on_event=tv3_handle_event,                    # Nhận dict sự kiện chuẩn Schema Server TV2
        get_runtime_state=tv3_get_usage_and_tray_ok,  # Trả về (used_sec, extra_min, is_tray_visible)
        enable_dns_lock=False,                        # Bật True khi chạy quyền LocalSystem/Admin
    )
    engine.apply_policy(verified_policy_dict)         # Gọi mỗi khi GET /api/v1/policy có bản mới
    engine.start()
"""
from __future__ import annotations

from .dns_lock import (
    disable_browser_doh,
    flush_dns_cache,
    lock_dns_to_localhost,
    restore_browser_doh,
    restore_dns_dhcp,
)

import threading
import time
import uuid
from typing import Callable

from .dns_lock import lock_dns_to_localhost, restore_dns_dhcp
from .dns_proxy import LocalDNSProxy, PolicySnapshot
from .process_guard import ProcessGuard


class InfraEngine:
    def __init__(
        self,
        dns_host: str = "127.0.0.1",
        dns_port: int = 53530,
        upstream_dns: tuple[str, int] = ("8.8.8.8", 53),
        scan_interval_sec: float = 3.0,
        dns_lock_interval_sec: float = 15.0,
        enable_dns_lock: bool = False,
        on_event: Callable[[dict, str], None] | None = None,
        get_runtime_state: Callable[[], tuple[int, int, bool]] | None = None,
    ) -> None:
        """
        on_event(event_payload: dict, reason: str):
            event_payload khớp 100% schema EventIn của OGK-Server (/api/v1/events):
            {
                "ts": int,
                "type": "blocked_domain" | "domain_query" | "app_start" | "app_stop" | "blocked_app",
                "subject": str,
                "duration_sec": int,
                "policy_id": int | None,
                "idempotency_key": str (UUIDv4)
            }
        get_runtime_state() -> (used_sec_today: int, extra_minutes_today: int, monitoring_active: bool):
            TV3 truyền hàm trả về số giây đã dùng hôm nay (Monotonic Clock), số phút thưởng,
            và cờ Anti-stalkerware (True nếu Tray UI đang hiển thị, False -> TV1 tự tạm dừng lọc).
        """
        self.policy = PolicySnapshot()
        self.on_event = on_event
        self.get_runtime_state = get_runtime_state or (lambda: (0, 0, True))
        self.scan_interval_sec = scan_interval_sec
        self.dns_lock_interval_sec = dns_lock_interval_sec
        self.enable_dns_lock = enable_dns_lock

        self.dns_proxy = LocalDNSProxy(
            policy=self.policy,
            bind_host=dns_host,
            bind_port=dns_port,
            upstream=upstream_dns,
            get_runtime_state_fn=self.get_runtime_state,
            on_event_fn=self._emit_dns_event,
        )
        self.process_guard = ProcessGuard(
            policy=self.policy,
            on_event_fn=self._emit_proc_event,
        )

        self._stop_evt = threading.Event()
        self._proc_thread: threading.Thread | None = None
        self._dns_lock_thread: threading.Thread | None = None

    def apply_policy(self, verified_policy_doc: dict) -> None:
     """Nạp nóng (Hot-Reload) chính sách mới đã qua verify_policy_response() của TV2."""
     self.policy.update(verified_policy_doc)
     if self.enable_dns_lock:
         flush_dns_cache()

    def _emit_event(self, ev_type: str, subject: str, duration_sec: int, reason: str) -> None:
        if not self.on_event:
            return
        payload = {
            "ts": int(time.time()),
            "type": ev_type,
            "subject": subject[:255],
            "duration_sec": max(0, int(duration_sec)),
            "policy_id": self.policy.policy_id,
            "idempotency_key": str(uuid.uuid4()),
        }
        try:
            self.on_event(payload, reason)
        except Exception:
            pass

    def _emit_dns_event(self, ev_type: str, domain: str, reason: str) -> None:
        self._emit_event(ev_type, domain, 0, reason)

    def _emit_proc_event(self, ev_type: str, app_name: str, duration_sec: int, reason: str) -> None:
        self._emit_event(ev_type, app_name, duration_sec, reason)

    def _proc_loop(self) -> None:
        while not self._stop_evt.is_set():
            _, _, monitoring_active = self.get_runtime_state()
            if monitoring_active:
                self.process_guard.scan_once()
            self._stop_evt.wait(self.scan_interval_sec)

    def _dns_lock_loop(self) -> None:
        while not self._stop_evt.is_set():
            lock_dns_to_localhost()
            self._stop_evt.wait(self.dns_lock_interval_sec)

    def start(self) -> None:
        """Khởi động toàn bộ hạ tầng TV1 (DNS Proxy + Process Guard + DNS Lock nếu bật)."""
        self._stop_evt.clear()
        self.dns_proxy.start()
        self._proc_thread = threading.Thread(
            target=self._proc_loop, name="OGK-ProcessGuard", daemon=True
        )
        self._proc_thread.start()
        if self.enable_dns_lock:
            disable_browser_doh()
        self._dns_lock_thread = threading.Thread(
           target=self._dns_lock_loop, name="OGK-DNSLock", daemon=True
       )
        self._dns_lock_thread.start()

    def stop(self) -> None:
        """Dừng sạch toàn bộ luồng, đóng socket UDP 53 và khôi phục DNS DHCP (chống treo Service)."""
        self._stop_evt.set()
        self.dns_proxy.stop()
        if self._proc_thread and self._proc_thread.is_alive():
            self._proc_thread.join(timeout=3.0)
        if self._dns_lock_thread and self._dns_lock_thread.is_alive():
            self._dns_lock_thread.join(timeout=3.0)
        if self.enable_dns_lock:
            restore_dns_dhcp()
            restore_browser_doh()
            flush_dns_cache()
