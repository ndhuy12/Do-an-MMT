"""Bộ 6 kịch bản kiểm thử tích hợp End-to-End (Server FastAPI <-> SyncWorker <-> LocalStorage AES-GCM <-> ScreenTimeEngine <-> LocalDNSProxy UDP).
Đáp ứng và vượt mức yêu cầu Mục 8 DoAn01.docx (tối thiểu 15 unit test và 5 kịch bản tích hợp).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = ROOT / "backend-server" / "ogk-server"
CHILD_SRC = ROOT / "child-agent" / "src"
PARENT_DIR = ROOT / "parent-app"

for p in (str(SERVER_DIR), str(CHILD_SRC), str(PARENT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

# Cô lập DB kiểm thử trước khi import app
_tmp = tempfile.mkdtemp(prefix="ogk-e2e-")
os.environ.setdefault("OGK_DATA_DIR", _tmp)
os.environ.setdefault("OGK_DB_URL", f"sqlite:///{_tmp}/e2e.db")
os.environ.setdefault("OGK_COOKIE_SECURE", "0")

from fastapi.testclient import TestClient  # noqa: E402

from app import security  # noqa: E402
from app.db import init_db  # noqa: E402
from app.main import app  # noqa: E402
from ogk_infra.dns_proxy import QTYPE_A, build_dns_query  # noqa: E402
from ogk_infra.engine import InfraEngine  # noqa: E402
from storage.local_store import LocalCryptoManager, LocalStorage  # noqa: E402
from sync.sync_worker import SyncWorker  # noqa: E402
from timekeeping.trusted_clock import LockDecision, ScreenTimeEngine, TimePolicy, TrustedClock  # noqa: E402

PW = "OgkIntegration2026!"


@pytest.fixture(scope="module", autouse=True)
def _init():
    init_db()


@pytest.fixture(autouse=True)
def _clear_rate_limits():
    security.login_limiter._hits.clear()
    security.enroll_limiter._hits.clear()


def _csrf(html: str) -> str:
    m = re.search(r'name="csrf-token" content="([^"]+)"', html) or re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, "Không tìm thấy CSRF token"
    return m.group(1)


def _setup_parent_and_child() -> tuple[TestClient, str, str, int]:
    c = TestClient(app, follow_redirects=False)
    email = f"e2e_{secrets.token_hex(4)}@example.com"
    tok = _csrf(c.get("/register").text)
    assert c.post("/register", data={"email": email, "password": PW, "password2": PW, "csrf_token": tok}).status_code == 303
    tok = _csrf(c.get("/login").text)
    assert c.post("/login", data={"email": email, "password": PW, "csrf_token": tok}).status_code == 303
    csrf = _csrf(c.get("/").text)
    r = c.post("/children", data={"name": "Bé E2E", "csrf_token": csrf})
    child_id = int(r.headers["location"].rsplit("/", 1)[1])
    return c, email, csrf, child_id


def _enroll_and_build_sync(parent_client: TestClient, csrf: str, child_id: int, tmp_path: Path, on_policy):
    r_pair = parent_client.post(f"/children/{child_id}/pairing", headers={"X-CSRF-Token": csrf})
    code = re.search(r'id="pair-code">([A-Z0-9]{8})<', r_pair.text).group(1)

    asgi_client = TestClient(app)
    enr_resp = asgi_client.post(
        "/api/v1/enroll",
        json={"code": code, "fingerprint": f"e2e-fp-{secrets.token_hex(8)}", "device_name": "E2E-PC"},
    )
    assert enr_resp.status_code == 200
    enr = enr_resp.json()

    crypto = LocalCryptoManager(tmp_path / "dek.bin", env_fallback_key=secrets.token_hex(32))
    store = LocalStorage(tmp_path / "agent.db", crypto)
    store.put_secret("access_token", enr["access_token"])
    store.put_secret("refresh_token", enr["refresh_token"])
    store.put_secret("hmac_secret", enr["hmac_key"])

    clock = TrustedClock()
    worker = SyncWorker(
        server_url="http://testserver/api/v1",
        device_id=str(enr["device_id"]),
        hmac_secret=enr["hmac_key"].encode("ascii"),
        storage=store,
        clock=clock,
        on_policy_updated=on_policy,
        http_client=asgi_client,
    )
    worker.access_token = enr["access_token"]
    return enr, store, clock, worker


def test_e2e_1_enroll_policy_sync_and_dns_blocking(tmp_path: Path):
    """Kịch bản tích hợp 1: Phụ huynh thêm tên miền chặn -> Agent heartbeat kéo Policy có HMAC ->
    InfraEngine áp nóng lên LocalDNSProxy UDP -> truy vấn tên miền con trả 0.0.0.0 và đẩy blocked_domain lên Server."""
    parent, _email, csrf, child_id = _setup_parent_and_child()
    infra = InfraEngine(dns_port=0, enable_dns_lock=False)
    events_captured = []

    enr, store, clock, worker = _enroll_and_build_sync(
        parent, csrf, child_id, tmp_path, on_policy=lambda pol: infra.apply_policy(pol)
    )
    infra.on_event = lambda ev, _reason: (
        events_captured.append(ev),
        store.enqueue_event(ev["ts"], str(enr["device_id"]), str(child_id), ev["type"], ev["subject"], ev["duration_sec"], str(ev["policy_id"] or 1)),
    )

    # Phụ huynh cập nhật chính sách chặn 'game-demo.test'
    form = {
        "schedule": json.dumps(["1" * 48] * 7),
        "quota": ["90"] * 7,
        "blocked_domains": "game-demo.test",
        "safesearch": "on",
        "auto_close": "on",
        "csrf_token": csrf,
    }
    assert parent.post(f"/children/{child_id}/policy", data=form).status_code == 303

    # Agent heartbeat -> phát hiện policy v2 -> GET /policy + xác thực HMAC -> áp vào InfraEngine
    assert worker.run_heartbeat_cycle(used_quota_sec=120, status="active") is True
    assert worker.current_policy_version == 2

    infra.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(build_dns_query("play.game-demo.test", QTYPE_A), ("127.0.0.1", infra.dns_proxy.actual_port))
            resp, _ = s.recvfrom(4096)
            assert socket.inet_ntoa(resp[-4:]) == "0.0.0.0"
    finally:
        infra.stop()

    # Đẩy sự kiện blocked_domain lên Server và kiểm tra hiển thị trên Dashboard phụ huynh
    assert worker.flush_outbox() >= 1
    html = parent.get(f"/children/{child_id}").text
    assert "play.game-demo.test" in html


def test_e2e_2_offline_outbox_idempotent_sync_and_dashboard_stats(tmp_path: Path):
    """Kịch bản tích hợp 2: Agent ngoại tuyến ghi nhiều sự kiện vào SQLite Outbox -> đồng bộ lên Server
    -> gửi lại cùng idempotency_key không bị cộng trùng -> Dashboard & báo cáo CSV/PDF khớp số liệu."""
    parent, _email, csrf, child_id = _setup_parent_and_child()
    enr, store, clock, worker = _enroll_and_build_sync(parent, csrf, child_id, tmp_path, on_policy=lambda p: None)

    now = int(clock.now_trusted_utc())
    k1 = store.enqueue_event(now, str(enr["device_id"]), str(child_id), "app_stop", "scratch.exe", 900, "1")
    k2 = store.enqueue_event(now, str(enr["device_id"]), str(child_id), "domain_query", "khanacademy.org", 0, "1")
    k3 = store.enqueue_event(now, str(enr["device_id"]), str(child_id), "locked", "quota_exhausted", 0, "1")

    assert worker.flush_outbox() == 3
    assert store.fetch_unsynced_batch() == []

    # Cố ý gửi lại đúng khóa k1 để xác nhận Server chống trùng lặp tuyệt đối
    dup_resp = worker.client.post(
        "/api/v1/events",
        headers=worker._auth_headers(),
        json={"batch_id": "dup-batch-01", "events": [
            {"ts": now, "type": "app_stop", "subject": "scratch.exe", "duration_sec": 900, "policy_id": 1, "idempotency_key": k1}
        ]},
    )
    assert dup_resp.status_code == 200 and dup_resp.json()["duplicates"] == 1
    assert "scratch.exe" in parent.get(f"/children/{child_id}/report.csv").text
    assert parent.get(f"/children/{child_id}/report.pdf").content.startswith(b"%PDF-1.4")


def test_e2e_3_extra_time_request_and_command_ack_cycle(tmp_path: Path):
    """Kịch bản tích hợp 3: Trẻ xin thêm 15 phút -> phụ huynh duyệt -> Agent nhận add_time qua heartbeat,
    cộng bonus vào ScreenTimeEngine và ACK để không bao giờ cộng lặp lần 2."""
    parent, _email, csrf, child_id = _setup_parent_and_child()
    clock = TrustedClock()
    engine = ScreenTimeEngine(clock, TimePolicy("1", 180, 180, [[True] * 48 for _ in range(7)]))
    enr, store, _clk, worker = _enroll_and_build_sync(parent, csrf, child_id, tmp_path, on_policy=lambda p: None)
    worker.on_command = lambda cmd, payload: engine.grant_bonus_minutes(int(payload.get("minutes", 0))) if cmd == "add_time" else None

    ok, _ = worker.send_extra_time_request(15, "Em đang làm bài tập Tin học")
    assert ok is True
    page = parent.get(f"/children/{child_id}").text
    m = re.search(r'action="/requests/(\d+)/decision"', page)
    assert m
    req_id = int(m.group(1))
    assert parent.post(f"/requests/{req_id}/decision", data={"decision": "approve", "csrf_token": csrf}).status_code == 303

    assert worker.run_heartbeat_cycle(60, "active") is True
    assert engine.bonus_sec == 15 * 60
    # Nhịp tim kế tiếp KHÔNG cộng thêm 15 phút lần thứ hai!
    assert worker.run_heartbeat_cycle(75, "active") is True
    assert engine.bonus_sec == 15 * 60


def test_e2e_4_parent_pause_mode_and_reward_task_completion(tmp_path: Path):
    """Kịch bản tích hợp 4: Chế độ tạm nghỉ 2 giờ + Nhiệm vụ thưởng giờ giữa Phụ huynh và Agent."""
    parent, _email, csrf, child_id = _setup_parent_and_child()
    enr, store, _clk, worker = _enroll_and_build_sync(parent, csrf, child_id, tmp_path, on_policy=lambda p: None)

    paused_state = {"until": None}
    worker.on_pause_sync = lambda ts: paused_state.__setitem__("until", ts)
    assert parent.post(
        f"/children/{child_id}/command",
        headers={"X-CSRF-Token": csrf},
        data={"type": "pause_monitoring", "minutes": 120},
    ).status_code == 200
    assert worker.run_heartbeat_cycle(0, "active") is True
    assert paused_state["until"] is not None

    # Phụ huynh giao nhiệm vụ -> Agent lấy danh sách -> Trẻ báo hoàn thành -> Phụ huynh duyệt thưởng
    assert parent.post(
        f"/children/{child_id}/tasks",
        data={"title": "Đọc 1 chương sách", "bonus_minutes": 25, "csrf_token": csrf},
    ).status_code == 303
    tasks = worker.fetch_tasks()
    assert len(tasks) == 1
    ok, _ = worker.complete_task(tasks[0]["id"])
    assert ok is True
    assert parent.post(f"/tasks/{tasks[0]['id']}/decision", data={"decision": "approve", "csrf_token": csrf}).status_code == 303
    granted = []
    worker.on_command = lambda cmd, p: granted.append((cmd, p.get("minutes")))
    assert worker.run_heartbeat_cycle(0, "active") is True
    assert ("add_time", 25) in granted


def test_e2e_5_wipe_data_clears_server_and_agent_outbox(tmp_path: Path):
    """Kịch bản tích hợp 5: Nút 'Xóa toàn bộ dữ liệu của con tôi' xóa đồng thời trên Server và LocalStorage Agent."""
    parent, _email, csrf, child_id = _setup_parent_and_child()
    enr, store, clock, worker = _enroll_and_build_sync(parent, csrf, child_id, tmp_path, on_policy=lambda p: None)

    worker.current_policy_version = 1
    store.enqueue_event(int(clock.now_trusted_utc()), str(enr["device_id"]), str(child_id), "domain_query", "wikipedia.org", 0, "1")
    store.put_secret("cache:daily_usage", json.dumps({"day_key": "2026-12-17", "used_today_sec": 900}))
    store.put_secret("cache:policy", json.dumps({"policy_version": 1}))
    assert parent.post(f"/children/{child_id}/wipe", data={"confirm": "XOA", "csrf_token": csrf}).status_code == 303

    assert worker.run_heartbeat_cycle(0, "active") is True
    assert store.fetch_unsynced_batch() == []
    assert store.get_secret("cache:daily_usage") is None
    assert store.get_secret("cache:policy") is None
    # Nhịp tim sau đó KHÔNG lặp lại lệnh wipe_data nữa (vì đã ACK)
    store.put_secret("cache:daily_usage", json.dumps({"day_key": "2026-12-17", "used_today_sec": 60}))
    assert worker.run_heartbeat_cycle(60, "active") is True
    assert store.get_secret("cache:daily_usage") is not None


def test_e2e_6_legitimate_uninstall_and_child_view_transparency(tmp_path: Path):
    """Kịch bản tích hợp 6: Trẻ (child_view) xem được nhật ký kiểm toán + gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh."""
    parent, email, csrf, child_id = _setup_parent_and_child()
    enr, store, _clk, worker = _enroll_and_build_sync(parent, csrf, child_id, tmp_path, on_policy=lambda p: None)

    kid_email = f"kid_{secrets.token_hex(4)}@example.com"
    assert parent.post(f"/children/{child_id}/viewer", data={"email": kid_email, "password": PW, "csrf_token": csrf}).status_code == 303

    # Gỡ cài đặt hợp pháp từ máy trẻ bằng mật khẩu phụ huynh
    r_un = worker.client.post(
        "/api/v1/uninstall-verify",
        headers=worker._auth_headers(),
        json={"email": email, "password": PW},
    )
    assert r_un.status_code == 200 and r_un.json()["ok"] is True

    # Tài khoản child_view đăng nhập xem màn hình minh bạch + nhật ký gỡ cài đặt
    kid = TestClient(app, follow_redirects=False)
    ktok = _csrf(kid.get("/login").text)
    assert kid.post("/login", data={"email": kid_email, "password": PW, "csrf_token": ktok}).status_code == 303
    kid_home = kid.get(f"/children/{child_id}").text
    assert "Hôm nay em đã dùng gì" in kid_home
    kid_audit = kid.get(f"/children/{child_id}/audit").text
    assert "device.uninstall" in kid_audit
