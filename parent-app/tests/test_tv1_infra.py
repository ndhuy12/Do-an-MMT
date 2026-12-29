"""Bộ Unit Test chuyên biệt cho phần của Thành viên 1 (ogk_infra).
Chạy: pytest tests/test_tv1_infra.py -v
"""
import socket
import struct
from pathlib import Path

import pytest

from ogk_infra.dns_proxy import (
    LocalDNSProxy,
    PolicySnapshot,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_CNAME,
    build_dns_query,
)
from ogk_infra.domain_trie import (
    APPENDIX_60_TEST_DOMAINS,
    PUBLIC_TEST_20_EDU_DOMAINS,
    PUBLIC_TEST_50_BLOCK_DOMAINS,
    build_default_trie,
    count_default_domains,
    extract_second_level_domain,
)
from ogk_infra.engine import InfraEngine
from ogk_infra.process_guard import ProcessGuard


def test_dataset_meets_requirements():
    assert count_default_domains() >= 200
    assert len(PUBLIC_TEST_50_BLOCK_DOMAINS) == 50
    assert len(PUBLIC_TEST_20_EDU_DOMAINS) == 20


def test_accuracy_95_percent_block_and_zero_edu_false_positive():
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

    # 0 dương tính giả trên 20 tên miền giáo dục
    for d in PUBLIC_TEST_20_EDU_DOMAINS:
        action, cat, _ = pol.evaluate_domain(d)
        assert cat == "education"
        assert action == "ALLOW", f"Dương tính giả trên {d}"

    # >= 95% tỷ lệ chặn trên 50 tên miền kiểm thử (kể cả tên miền con)
    blocked = sum(1 for d in PUBLIC_TEST_50_BLOCK_DOMAINS if pol.evaluate_domain("sub." + d)[0] == "BLOCK")
    assert blocked / 50.0 >= 0.95


def test_reverse_domain_trie_subdomain_wildcard():
    trie = build_default_trie(["*.Custom-Site.TEST."])
    is_custom, cat = trie.lookup("a.b.c.custom-site.test")
    assert is_custom is True and cat == "uncategorized"

    is_custom2, cat2 = trie.lookup("cdn.play.roblox.com")
    assert is_custom2 is False and cat2 == "games"


def test_dns_proxy_udp_doh_safesearch_block_and_aaaa():
    pol = PolicySnapshot({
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
        "blocked_domains": ["my-blocked.test"],
        "safesearch": True,
    })
    captured = []
    proxy = LocalDNSProxy(
        policy=pol,
        bind_host="127.0.0.1",
        bind_port=0,
        on_event_fn=lambda t, d, r: captured.append((t, d, r)),
    )
    proxy.start()
    port = proxy.actual_port

    def ask(domain: str, qtype: int = QTYPE_A) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(build_dns_query(domain, qtype, txid=0xBEEF), ("127.0.0.1", port))
            resp, _ = s.recvfrom(4096)
            return resp

    try:
        # 1. DoH Canary -> NXDOMAIN (RCODE=3)
        r_doh = ask("use-application-dns.net", QTYPE_A)
        txid, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", r_doh[:12])
        assert txid == 0xBEEF and (flags & 0x000F) == 3 and ancount == 0

        # 2. SafeSearch -> CNAME + A (ANCOUNT=2, IP=216.239.38.120)
        r_ss = ask("www.google.com", QTYPE_A)
        _, flags_ss, _, ancount_ss, _, _ = struct.unpack("!HHHHHH", r_ss[:12])
        assert (flags_ss & 0x000F) == 0 and ancount_ss == 2
        assert b"forcesafesearch" in r_ss
        assert socket.inet_ntoa(r_ss[-4:]) == "216.239.38.120"

        # 3. Blocked A -> 0.0.0.0
        r_blk = ask("sub.my-blocked.test", QTYPE_A)
        assert socket.inet_ntoa(r_blk[-4:]) == "0.0.0.0"

        # 4. Blocked AAAA -> NXDOMAIN
        r_blk6 = ask("play.roblox.com", QTYPE_AAAA)
        _, flags6, _, _, _, _ = struct.unpack("!HHHHHH", r_blk6[:12])
        assert (flags6 & 0x000F) == 3

        assert any(e[0] == "blocked_domain" and e[1] == "sub.my-blocked.test" for e in captured)
    finally:
        proxy.stop()


def test_process_guard_sha256_anti_rename_and_cache(tmp_path: Path):
    exe1 = tmp_path / "game_original.exe"
    exe2 = tmp_path / "hoc_tap_gia_mao.exe"
    content = b"MZ-FAKE-GAME-BINARY-PAYLOAD-987654321"
    exe1.write_bytes(content)
    exe2.write_bytes(content)

    pg = ProcessGuard(PolicySnapshot())
    h1 = pg.compute_exe_sha256(str(exe1))
    h2 = pg.compute_exe_sha256(str(exe2))
    assert len(h1) == 64
    assert h1 == h2  # Đổi tên file nhưng SHA-256 trùng khớp 100%
    assert pg.compute_exe_sha256(str(exe1)) == h1
    assert len(pg._hash_cache) == 2


def test_infra_engine_facade_contract_for_tv2_tv3():
    events_received = []
    engine = InfraEngine(
        dns_port=0,
        enable_dns_lock=False,
        on_event=lambda ev, reason: events_received.append((ev, reason)),
        get_runtime_state=lambda: (0, 0, True),
    )
    # Áp dụng đúng cấu trúc policy trả về từ GET /api/v1/policy của TV2
    engine.apply_policy({
        "policy_id": 42,
        "policy_version": 3,
        "schedule": ["1" * 48] * 7,
        "quota_min": [90] * 7,
        "categories": {
            "education": "allow",
            "entertainment": "limit",
            "social": "limit",
            "games": "block",
            "inappropriate": "block",
            "uncategorized": "limit",
        },
        "blocked_domains": ["example-bad.test"],
        "blocked_apps": [{"name": "nonexistent_game.exe", "sha256": ""}],
        "safesearch": True,
    })
    engine.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(build_dns_query("sub.example-bad.test", QTYPE_A), ("127.0.0.1", engine.dns_proxy.actual_port))
            resp, _ = s.recvfrom(4096)
            assert socket.inet_ntoa(resp[-4:]) == "0.0.0.0"

        # Kiểm tra sự kiện bắn ra khớp 100% EventIn của Server TV2
        # (Lọc đúng sự kiện blocked_domain vì luồng nền ProcessGuard có thể bắn app_start song song)
        blocked_evs = [
            (ev, reason)
            for ev, reason in events_received
            if ev.get("type") == "blocked_domain" and ev.get("subject") == "sub.example-bad.test"
        ]
        assert len(blocked_evs) >= 1
        ev, _reason = blocked_evs[0]
        assert ev["type"] == "blocked_domain"
        assert ev["subject"] == "sub.example-bad.test"
        assert ev["policy_id"] == 42
        assert len(ev["idempotency_key"]) >= 8
        assert isinstance(ev["ts"], int)
    finally:
        engine.stop()


def test_appendix_60_domains_sld_normalization_cname_and_group_budget():
    # 1. Bộ 60 tên miền Phụ lục DoAn01.docx: 20 + 10 + 8 + 7 + 5 + 10 = 60
    assert len(APPENDIX_60_TEST_DOMAINS["education"]) == 20
    assert len(APPENDIX_60_TEST_DOMAINS["entertainment"]) == 10
    assert len(APPENDIX_60_TEST_DOMAINS["social"]) == 8
    assert len(APPENDIX_60_TEST_DOMAINS["games"]) == 7
    assert len(APPENDIX_60_TEST_DOMAINS["doh_endpoints"]) == 5
    assert len(APPENDIX_60_TEST_DOMAINS["simulated_block"]) == 10

    # 2. Chuẩn hóa tên miền cấp hai (F3)
    assert extract_second_level_domain("www.youtube.com") == "youtube.com"
    assert extract_second_level_domain("r3---sn.googlevideo.com") == "googlevideo.com"
    assert extract_second_level_domain("fit.hcmus.edu.vn") == "hcmus.edu.vn"

    # 3. Hết ngân sách riêng nhóm games -> chặn tên miền games dù còn hạn mức ngày
    pol = PolicySnapshot({
        "schedule": ["1" * 48] * 7,
        "quota_min": [120] * 7,
        "categories": {
            "education": "allow", "entertainment": "limit", "social": "block",
            "games": "limit", "inappropriate": "block", "uncategorized": "limit",
        },
        "safesearch": True,
    })
    assert pol.evaluate_domain("play.roblox.com", used_sec_today=60)[0] == "ALLOW"
    pol.set_exhausted_groups({"games"})
    assert pol.evaluate_domain("play.roblox.com", used_sec_today=60)[0] == "BLOCK"
    assert pol.evaluate_domain("hcmus.edu.vn", used_sec_today=60)[0] == "ALLOW"

    # 4. SafeSearch CNAME query trực tiếp (nslookup -type=CNAME www.google.com)
    proxy = LocalDNSProxy(policy=pol, bind_host="127.0.0.1", bind_port=0)
    proxy.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(build_dns_query("www.google.com", QTYPE_CNAME, txid=0xCAFE), ("127.0.0.1", proxy.actual_port))
            resp, _ = s.recvfrom(4096)
            assert b"forcesafesearch" in resp
    finally:
        proxy.stop()
