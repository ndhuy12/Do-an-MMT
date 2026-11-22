"""Module khóa cấu hình DNS trên Windows (Mục M3 - Chống vượt rào đổi DNS sang 8.8.8.8).
Yêu cầu chạy dưới quyền Administrator hoặc LocalSystem (Windows Service).
"""
from __future__ import annotations

import os
import subprocess


def list_active_windows_interfaces() -> list[str]:
    """Liệt kê tên các card mạng đang ở trạng thái Connected trên Windows."""
    if os.name != "nt":
        return []
    try:
        res = subprocess.run(
            ["netsh", "interface", "show", "interface"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        names: list[str] = []
        for line in res.stdout.splitlines():
            if "Connected" in line:
                parts = line.split()
                if len(parts) >= 4:
                    names.append(" ".join(parts[3:]))
        return names
    except Exception:
        return []


def lock_dns_to_localhost(interface_name: str | None = None) -> list[str]:
    """Ép DNS của card mạng đang kết nối (hoặc interface_name) trỏ về 127.0.0.1.
    Trả về danh sách các interface đã áp dụng thành công.
    """
    if os.name != "nt":
        return []
    targets = [interface_name] if interface_name else list_active_windows_interfaces()
    applied: list[str] = []
    for iface in targets:
        try:
            r = subprocess.run(
                ["netsh", "interface", "ip", "set", "dns", f"name={iface}", "static", "127.0.0.1"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if r.returncode == 0:
                applied.append(iface)
        except Exception:
            continue
    return applied


def restore_dns_dhcp(interface_name: str | None = None) -> list[str]:
    """Khôi phục cấu hình DNS về tự động (DHCP) khi dừng Service hoặc gỡ cài đặt."""
    if os.name != "nt":
        return []
    targets = [interface_name] if interface_name else list_active_windows_interfaces()
    restored: list[str] = []
    for iface in targets:
        try:
            r = subprocess.run(
                ["netsh", "interface", "ip", "set", "dns", f"name={iface}", "dhcp"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if r.returncode == 0:
                restored.append(iface)
        except Exception:
            continue
    return restored


def install_dot_firewall_block() -> bool:
    """Chặn cổng TCP 853 (DNS-over-TLS / DoT) ra ngoài bằng Windows Firewall (Mục M3)."""
    if os.name != "nt":
        return False
    try:
        r = subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=OGK_Block_DoT_853", "dir=out", "action=block",
                "protocol=TCP", "remoteport=853",
            ],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


def remove_dot_firewall_block() -> bool:
    """Gỡ rule chặn DoT 853 khỏi Windows Firewall."""
    if os.name != "nt":
        return False
    try:
        r = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=OGK_Block_DoT_853"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return r.returncode == 0
    except Exception:
        return False
