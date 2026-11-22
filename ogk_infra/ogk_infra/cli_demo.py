"""Chạy độc lập hạ tầng TV1 (không cần Server TV2 hay Tray UI TV3)
để kiểm thử nhanh DNS Proxy, bắt gói tin Wireshark (Mục M1) và test chặn tiến trình SHA-256.

Cách chạy:
    python -m ogk_infra.cli_demo --dns-port 53530 --block-domain roblox.com --block-app notepad.exe
"""
from __future__ import annotations

import argparse
import time

from .engine import InfraEngine


def main() -> None:
    ap = argparse.ArgumentParser(description="OGK TV1 Standalone Infrastructure Demo")
    ap.add_argument("--dns-port", type=int, default=53530, help="Cổng UDP (53 khi chạy Admin, 53530 khi chạy thường)")
    ap.add_argument("--block-domain", action="append", default=[], help="Thêm tên miền chặn (có thể truyền nhiều lần)")
    ap.add_argument("--block-app", action="append", default=[], help="Thêm tên app chặn, VD: notepad.exe")
    ap.add_argument("--block-sha256", action="append", default=[], help="Thêm mã SHA-256 .exe bị chặn")
    ap.add_argument("--lock-dns", action="store_true", help="Ép DNS card mạng Windows về 127.0.0.1 (cần Admin)")
    args = ap.parse_args()

    def on_event(ev: dict, reason: str) -> None:
        print(f"[EVENT] type={ev['type']:<14} subject={ev['subject']:<28} dur={ev['duration_sec']}s | {reason}")

    engine = InfraEngine(
        dns_port=args.dns_port,
        enable_dns_lock=args.lock_dns,
        on_event=on_event,
    )

    blocked_apps = [{"name": n, "sha256": ""} for n in args.block_app]
    blocked_apps += [{"name": "", "sha256": h} for h in args.block_sha256]

    engine.apply_policy({
        "policy_id": 1,
        "policy_version": 1,
        "schedule": ["1" * 48] * 7,
        "quota_min": [120] * 7,
        "categories": {
            "education": "allow",
            "entertainment": "allow",
            "social": "allow",
            "games": "block",
            "inappropriate": "block",
            "uncategorized": "allow",
        },
        "blocked_domains": args.block_domain,
        "blocked_apps": blocked_apps,
        "safesearch": True,
    })

    engine.start()
    print(f"[TV1 READY] DNS Proxy đang lắng nghe tại 127.0.0.1:{engine.dns_proxy.actual_port}")
    print("Thử test bằng lệnh (mở PowerShell khác):")
    print(f"  nslookup -port={engine.dns_proxy.actual_port} www.google.com 127.0.0.1")
    print(f"  nslookup -port={engine.dns_proxy.actual_port} use-application-dns.net 127.0.0.1")
    print(f"  nslookup -port={engine.dns_proxy.actual_port} play.roblox.com 127.0.0.1")
    print("Nhấn Ctrl+C để dừng sạch...")
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\nĐang dừng hạ tầng TV1...")
    finally:
        engine.stop()
        print("Đã dừng sạch.")


if __name__ == "__main__":
    main()
