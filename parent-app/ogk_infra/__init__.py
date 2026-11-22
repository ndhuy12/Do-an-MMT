"""OGK Infrastructure Package — Phần của Thành viên 1 (TV1).
Cung cấp:
- Reverse-Domain Trie & Dataset phân loại (>= 200 tên miền, 6 nhóm).
- DNS Proxy cục bộ (127.0.0.1:53): chặn tên miền/tên miền con, SafeSearch (CNAME+A), chặn DoH (NXDOMAIN).
- DNS Lock & Firewall helper (khóa cấu hình DNS Windows).
- ProcessGuard (psutil + SHA-256 cache chống đổi tên .exe).
- InfraEngine (Facade duy nhất để TV3 & TV2 tích hợp nhanh).
- Windows Service wrapper (pywin32 - LocalSystem + SCM Recovery).
"""
from .dns_proxy import LocalDNSProxy, PolicySnapshot
from .domain_trie import ReverseDomainTrie, build_default_trie, count_default_domains
from .engine import InfraEngine
from .process_guard import ProcessGuard

__all__ = [
    "InfraEngine",
    "LocalDNSProxy",
    "PolicySnapshot",
    "ProcessGuard",
    "ReverseDomainTrie",
    "build_default_trie",
    "count_default_domains",
]
