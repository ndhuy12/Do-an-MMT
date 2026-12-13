"""InfraEngine — Điểm tích hợp DUY NHẤT của Thành viên 1 dành cho TV2 & TV3."""
from __future__ import annotations

import logging
import socket
import threading
import time
import uuid
from typing import Callable

from .dns_lock import (
    block_dot_firewall,
    clear_hosts_blocklist,
    disable_browser_doh,
    flush_dns_cache,
    lock_dns_to_localhost,
    restore_browser_doh,
    restore_dns_dhcp,
    sync_hosts_blocklist,
    unblock_dot_firewall,
)
from .dns_proxy import LocalDNSProxy, PolicySnapshot
from .process_guard import ProcessGuard

logger = logging.getLogger(__name__)


class InfraEngine:
    def __init__(
        self,
        dns_host: str = "127.0.0.1",
        dns_port: int = 53530,
        upstream_dns: tuple[str, int] = ("8.8.8.8", 53),
        scan_interval_sec: float = 3.0,
        dns_lock_interval_sec: float = 5.0,
        enable_dns_lock: bool = False,
        on_event: Callable[[dict, str], None] | None = None,
        get_runtime_state: Callable[[], tuple[int, int, bool]] | None = None,
    ) -> None:
        self.policy = PolicySnapshot()
        self.on_event = on_event
        self.get_runtime_state = get_runtime_state or (lambda: (0, 0, True))
        self.scan_interval_sec = scan_interval_sec
        self.dns_lock_interval_sec = dns_lock_interval_sec
        self.enable_dns_lock = enable_dns_lock
        self.dns_host = dns_host
        self.dns_port = dns_port
        self._dns_lock_active = False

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
            sync_hosts_blocklist(self.policy.blocked_domains)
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

    def _is_dns_proxy_ready(self, timeout_sec: float = 1.5) -> bool:
        """Kiểm tra thực tế LocalDNSProxy có đang lắng nghe và trả lời trên cổng 53 hay không."""
        if self.dns_port != 53:
            return False
        # Gói truy vấn DNS chuẩn cho 'example.com' (Type A, Class IN)
        probe_pkt = (
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x13use-application-dns\x03net\x00\x00\x01\x00\x01"
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout_sec)
        try:
            sock.sendto(probe_pkt, (self.dns_host, self.dns_port))
            data, _ = sock.recvfrom(512)
            return len(data) >= 12
        except Exception as exc:
            logger.warning("DNS proxy health-check failed on %s:%s: %s", self.dns_host, self.dns_port, exc)
            return False
        finally:
            sock.close()

    def start(self) -> None:
        """Khởi động toàn bộ hạ tầng TV1 (chỉ khóa DNS nếu Proxy thực sự chạy ổn trên port 53)."""
        self._stop_evt.clear()
        self._dns_lock_active = False

        proxy_started = False
        try:
            self.dns_proxy.start()
            proxy_started = True
        except Exception as exc:
            logger.error("LocalDNSProxy failed to start: %s", exc)

        self._proc_thread = threading.Thread(
            target=self._proc_loop, name="OGK-ProcessGuard", daemon=True
        )
        self._proc_thread.start()

        if self.enable_dns_lock and proxy_started:
            time.sleep(0.3)
            if self._is_dns_proxy_ready():
                self._dns_lock_active = True
                disable_browser_doh()
                block_dot_firewall()
                self._dns_lock_thread = threading.Thread(
                    target=self._dns_lock_loop, name="OGK-DNSLock", daemon=True
                )
                self._dns_lock_thread.start()
            else:
                logger.error("Skipping DNS lock: LocalDNSProxy is not responding on port 53.")

    def stop(self) -> None:
        """Dừng sạch toàn bộ luồng, đóng socket UDP 53 và khôi phục DNS DHCP."""
        self._stop_evt.set()
        self.dns_proxy.stop()
        if self._proc_thread and self._proc_thread.is_alive():
            self._proc_thread.join(timeout=3.0)
        if self._dns_lock_thread and self._dns_lock_thread.is_alive():
            self._dns_lock_thread.join(timeout=3.0)
        if self._dns_lock_active or self.enable_dns_lock:
            clear_hosts_blocklist()
        if self._dns_lock_active:
            restore_dns_dhcp()
            restore_browser_doh()
            flush_dns_cache()
            self._dns_lock_active = False
            unblock_dot_firewall()