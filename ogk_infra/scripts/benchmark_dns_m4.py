"""Script đo đạc tự động cho Báo cáo TV1 (Mục M1, M4 & Yêu cầu độ chính xác lọc DNS):
1. Kiểm tra bộ dữ liệu >= 200 tên miền phân loại 6 nhóm.
2. Đo tỷ lệ chặn trên bộ 50 tên miền kiểm thử (yêu cầu >= 95%) và 20 tên miền giáo dục (yêu cầu 0% dương tính giả).
3. Bắn >= 50 truy vấn DNS UDP thật vào LocalDNSProxy để tính độ trễ p50 / p95 / max (ms) -> xuất file dns_benchmark_m4.csv.

Cách chạy:
    python scripts/benchmark_dns_m4.py
"""
from __future__ import annotations

import csv
import socket
import statistics
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ogk_infra.dns_proxy import LocalDNSProxy, PolicySnapshot, QTYPE_A, build_dns_query
from ogk_infra.domain_trie import (
    PUBLIC_TEST_20_EDU_DOMAINS,
    PUBLIC_TEST_50_BLOCK_DOMAINS,
    count_default_domains,
)


def pct(data: list[float], p: float) -> float:
    s = sorted(data)
    k = (len(s) - 1) * p / 100.0
    f, c = int(k), min(int(k) + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def main() -> None:
    total = count_default_domains()
    print(f"=== KIỂM TRA BỘ DỮ LIỆU PHÂN LOẠI (TV1) ===")
    print(f"Tổng số tên miền trong bộ dữ liệu tĩnh: {total} (Yêu cầu >= 200)")

    pol = PolicySnapshot({
        "schedule": ["1" * 48] * 7,
        "quota_min": [120] * 7,
        "categories": {
            "education": "allow",
            "entertainment": "allow",
            "social": "block",
            "games": "block",
            "inappropriate": "block",
            "uncategorized": "allow",
        },
        "blocked_domains": [],
        "safesearch": True,
    })

    # 1. Đo độ chính xác lọc trên 50 tên miền chặn & 20 tên miền giáo dục
    blocked_hits = sum(1 for d in PUBLIC_TEST_50_BLOCK_DOMAINS if pol.evaluate_domain("sub." + d)[0] == "BLOCK")
    edu_fp = sum(1 for d in PUBLIC_TEST_20_EDU_DOMAINS if pol.evaluate_domain(d)[0] == "BLOCK")
    print(f"Tỷ lệ chặn trên 50 tên miền kiểm thử (+subdomain): {blocked_hits}/50 ({blocked_hits * 2:.1f}%) [Yêu cầu >= 95%]")
    print(f"Dương tính giả trên 20 tên miền giáo dục:          {edu_fp}/20 ({edu_fp * 5:.1f}%) [Yêu cầu = 0%]")

    # 2. Đo độ trễ UDP DNS Proxy thực tế (Blocked, DoH Canary, SafeSearch)
    proxy = LocalDNSProxy(policy=pol, bind_host="127.0.0.1", bind_port=0)
    proxy.start()
    port = proxy.actual_port

    samples_ms: dict[str, list[float]] = {
        "dns_block_50": [],
        "dns_doh_canary_50": [],
        "dns_safesearch_50": [],
    }

    def query_once(domain: str) -> tuple[float, bytes]:
        pkt = build_dns_query(domain, QTYPE_A, txid=0x55AA)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            t0 = time.perf_counter()
            s.sendto(pkt, ("127.0.0.1", port))
            resp, _ = s.recvfrom(4096)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            return dt_ms, resp

    try:
        for d in PUBLIC_TEST_50_BLOCK_DOMAINS:
            dt_ms, resp = query_once("sub." + d)
            assert socket.inet_ntoa(resp[-4:]) == "0.0.0.0"
            samples_ms["dns_block_50"].append(dt_ms)

        for _ in range(50):
            dt_ms, resp = query_once("use-application-dns.net")
            _, flags, _, _, _, _ = struct.unpack("!HHHHHH", resp[:12])
            assert (flags & 0x000F) == 3  # NXDOMAIN
            samples_ms["dns_doh_canary_50"].append(dt_ms)

        for _ in range(50):
            dt_ms, resp = query_once("www.google.com")
            _, _, _, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
            assert ancount == 2  # CNAME + A
            assert socket.inet_ntoa(resp[-4:]) == "216.239.38.120"
            samples_ms["dns_safesearch_50"].append(dt_ms)
    finally:
        proxy.stop()

    print(f"\n{'Phép đo DNS Proxy':<22}{'n':>4}{'p50 (ms)':>11}{'p95 (ms)':>11}{'max (ms)':>11}{'mean':>9}")
    rows = []
    for k, v in samples_ms.items():
        row = (k, len(v), round(pct(v, 50), 3), round(pct(v, 95), 3), round(max(v), 3), round(statistics.mean(v), 3))
        rows.append(row)
        print(f"{row[0]:<22}{row[1]:>4}{row[2]:>11}{row[3]:>11}{row[4]:>11}{row[5]:>9}")

    out_csv = Path("dns_benchmark_m4.csv")
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["metric", "n", "p50_ms", "p95_ms", "max_ms", "mean_ms"])
        w.writerows(rows)
    print(f"\nĐã lưu kết quả đo M4 vào: {out_csv.resolve()}")


if __name__ == "__main__":
    main()
