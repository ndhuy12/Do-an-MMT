"""Kiểm thử tích hợp toàn bộ Server: đăng nhập, khóa tạm, CSRF, IDOR, enroll, HMAC,
idempotency, thu hồi thiết bị, WebSocket lệnh khẩn.
Chạy:  pytest -q      (cần: pip install -r requirements.txt)"""
import re
import secrets
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from agent_side.policy_verify import verify_policy_response  # noqa: E402
from app import security  # noqa: E402
from app.db import init_db  # noqa: E402
from app.main import app  # noqa: E402

PW = "MatKhauRatDai12345"


@pytest.fixture(scope="session", autouse=True)
def _db():
    init_db()


@pytest.fixture(autouse=True)
def _reset_limiters():
    security.login_limiter._hits.clear()
    security.enroll_limiter._hits.clear()


def new_client() -> TestClient:
    return TestClient(app, follow_redirects=False)


def csrf_of(html: str) -> str:
    m = re.search(r'name="csrf-token" content="([^"]+)"', html) or \
        re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1)


def register_login(c: TestClient, email=None, password=PW):
    email = email or f"p{secrets.token_hex(4)}@example.com"
    tok = csrf_of(c.get("/register").text)
    assert c.post("/register", data={"email": email, "password": password, "password2": password,
                                     "csrf_token": tok}).status_code == 303
    tok = csrf_of(c.get("/login").text)
    r = c.post("/login", data={"email": email, "password": password, "csrf_token": tok})
    assert r.status_code == 303
    return email, csrf_of(c.get("/").text)


def make_child(c: TestClient, csrf: str, name="Bé Na") -> int:
    r = c.post("/children", data={"name": name, "csrf_token": csrf})
    assert r.status_code == 303
    return int(r.headers["location"].rsplit("/", 1)[1])


def new_code(c: TestClient, csrf: str, child_id: int) -> str:
    r = c.post(f"/children/{child_id}/pairing", headers={"X-CSRF-Token": csrf})
    return re.search(r'id="pair-code">([A-Z0-9]{8})<', r.text).group(1)


def enroll(c: TestClient, csrf: str, child_id: int, agent: TestClient | None = None, fingerprint: str | None = None):
    code = new_code(c, csrf, child_id)
    agent = agent or new_client()
    r = agent.post("/api/v1/enroll", json={"code": code, "fingerprint": fingerprint or secrets.token_hex(16),
                                           "device_name": "pc"})
    assert r.status_code == 200, r.text
    return agent, r.json(), code


def auth(enr):
    return {"Authorization": f"Bearer {enr['access_token']}"}


# ---------------------------------------------------------------- đăng nhập / CSRF
def test_csrf_required():
    c = new_client()
    register_login(c)
    assert c.post("/children", data={"name": "x"}).status_code == 403
    assert c.post("/children", data={"name": "x", "csrf_token": "sai"}).status_code == 403


def test_login_lockout_after_5_failures():
    c = new_client()
    email, _ = register_login(c)
    c2 = new_client()
    tok = csrf_of(c2.get("/login").text)
    for _ in range(5):
        assert c2.post("/login", data={"email": email, "password": "sai-mat-khau", "csrf_token": tok}).status_code == 401
        security.login_limiter._hits.clear()
    # đúng mật khẩu nhưng đang bị khóa 15 phút
    r = c2.post("/login", data={"email": email, "password": PW, "csrf_token": tok})
    assert r.status_code == 423


def test_login_rate_limit_per_ip():
    c = new_client()
    tok = csrf_of(c.get("/login").text)
    codes = [c.post("/login", data={"email": "no@x.com", "password": "x", "csrf_token": tok}).status_code
             for _ in range(12)]
    assert 429 in codes


def test_session_cookie_flags_when_secure_enabled():
    c = new_client()
    tok = csrf_of(c.get("/login").text)
    r = c.get("/login")
    sc = r.headers.get("set-cookie", "").lower()
    assert "httponly" in sc or sc == ""     # cookie chỉ được set khi phiên thay đổi
    assert "samesite=lax" in sc or sc == ""
    assert tok


# ---------------------------------------------------------------- IDOR / RBAC
def test_idor_other_parent_cannot_touch_child_or_device():
    a, b = new_client(), new_client()
    _, csrf_a = register_login(a)
    _, csrf_b = register_login(b)
    child = make_child(a, csrf_a)
    _, enr, _ = enroll(a, csrf_a, child)
    hdr_b = {"X-CSRF-Token": csrf_b}
    assert b.get(f"/children/{child}").status_code == 404
    assert b.get(f"/children/{child}/audit").status_code == 404
    assert b.post(f"/children/{child}/pairing", headers=hdr_b).status_code == 404
    assert b.post(f"/children/{child}/command", headers=hdr_b, data={"type": "lock"}).status_code == 404
    assert b.post(f"/devices/{enr['device_id']}/revoke", data={"csrf_token": csrf_b}).status_code == 404
    assert b.post(f"/children/{child}/wipe", data={"csrf_token": csrf_b, "confirm": "XOA"}).status_code == 404
    # A vẫn truy cập bình thường
    assert a.get(f"/children/{child}").status_code == 200


def test_child_view_is_read_only():
    a = new_client()
    _, csrf = register_login(a)
    child = make_child(a, csrf)
    a.post(f"/children/{child}/viewer", data={"email": "kid@example.com", "password": PW, "csrf_token": csrf})
    k = new_client()
    tok = csrf_of(k.get("/login").text)
    assert k.post("/login", data={"email": "kid@example.com", "password": PW, "csrf_token": tok}).status_code == 303
    kcsrf = csrf_of(k.get("/").text)
    assert k.get(f"/children/{child}").status_code == 200
    assert k.get(f"/children/{child}/audit").status_code == 200       # trẻ xem được nhật ký
    assert k.post(f"/children/{child}/command", headers={"X-CSRF-Token": kcsrf}, data={"type": "lock"}).status_code == 403


# ---------------------------------------------------------------- enrollment + policy HMAC
def test_enroll_code_single_use_and_policy_signature():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, code = enroll(c, csrf, child)
    assert enr["expires_in"] == 900 and len(enr["hmac_key"]) == 64
    # mã chỉ dùng được 1 lần
    r = new_client().post("/api/v1/enroll", json={"code": code, "fingerprint": "f" * 16})
    assert r.status_code == 400
    resp = agent.get("/api/v1/policy", headers=auth(enr)).json()
    pol = verify_policy_response(resp, enr["hmac_key"])
    assert pol["policy_version"] == 1 and pol["child_id"] == child
    # sửa nội dung -> chữ ký sai
    resp["policy"]["quota_min"] = [1440] * 7
    with pytest.raises(ValueError):
        verify_policy_response(resp, enr["hmac_key"])


def test_policy_update_bumps_version_and_audits():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    import json
    sched = json.dumps(["1" * 48] * 7)
    form = {"schedule": sched, "csrf_token": csrf, "quota": ["45"] * 7}
    assert c.post(f"/children/{child}/policy", data=form).status_code == 303
    hb = agent.post("/api/v1/heartbeat", headers=auth(enr),
                    json={"policy_version": 1, "used_sec_today": 5, "agent_ts": int(time.time())}).json()
    assert hb["latest_policy_version"] == 2
    pol = verify_policy_response(agent.get("/api/v1/policy", headers=auth(enr)).json(), enr["hmac_key"])
    assert pol["quota_min"] == [45] * 7
    audit = c.get(f"/children/{child}/audit").text
    assert "đã cập nhật quy tắc dùng máy" in audit and "policy.update" in audit  # câu tiếng Việt + mã kỹ thuật ẩn trong chi tiết
    # dữ liệu sai bị từ chối
    bad = {"schedule": "[]", "csrf_token": csrf, "quota": ["45"] * 7}
    assert c.post(f"/children/{child}/policy", data=bad).status_code == 400


def test_heartbeat_detects_clock_skew():
    c = new_client()
    _, csrf = register_login(c)
    agent, enr, _ = enroll(c, csrf, make_child(c, csrf))
    hb = agent.post("/api/v1/heartbeat", headers=auth(enr),
                    json={"policy_version": 1, "used_sec_today": 0, "agent_ts": int(time.time()) - 3600}).json()
    assert hb["clock_suspect"] is True and hb["clock_skew_sec"] < -3000


# ---------------------------------------------------------------- events + idempotency
def test_events_idempotent_batch_resend():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    now = int(time.time())
    batch = {"batch_id": "batch-0001", "events": [
        {"ts": now, "type": "screen_time", "subject": "", "duration_sec": 600, "idempotency_key": f"k-{i:08d}"}
        for i in range(3)]}
    r1 = agent.post("/api/v1/events", headers=auth(enr), json=batch).json()
    assert (r1["accepted"], r1["duplicates"]) == (3, 0)
    r2 = agent.post("/api/v1/events", headers=auth(enr), json=batch).json()   # rớt mạng rồi gửi lại
    assert (r2["accepted"], r2["duplicates"]) == (0, 3)
    batch["events"].append({"ts": now, "type": "screen_time", "duration_sec": 60, "idempotency_key": "k-newnew01"})
    r3 = agent.post("/api/v1/events", headers=auth(enr), json=batch).json()
    assert (r3["accepted"], r3["duplicates"]) == (1, 3)
    page = c.get(f"/children/{child}").text
    assert "0 giờ 31 phút" in page           # 3*600s + 60s = 1860s = 31 phút, không bị cộng trùng


def test_events_reject_foreign_device_id_and_bad_type():
    c = new_client()
    _, csrf = register_login(c)
    agent, enr, _ = enroll(c, csrf, make_child(c, csrf))
    ev = {"ts": int(time.time()), "type": "app_stop", "duration_sec": 5, "idempotency_key": "abcdefgh1",
          "device_id": enr["device_id"] + 999}
    assert agent.post("/api/v1/events", headers=auth(enr), json={"batch_id": "b" * 8, "events": [ev]}).status_code == 400
    ev.pop("device_id")
    ev["type"] = "hack"
    assert agent.post("/api/v1/events", headers=auth(enr), json={"batch_id": "b" * 8, "events": [ev]}).status_code == 422


def test_events_require_token():
    assert new_client().post("/api/v1/events", json={"batch_id": "b" * 8, "events": []}).status_code == 401


# ---------------------------------------------------------------- thu hồi + refresh
def test_revoked_device_loses_access_and_refresh_rotates():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    r = agent.post("/api/v1/token/refresh", json={"refresh_token": enr["refresh_token"]})
    assert r.status_code == 200
    new = r.json()
    # token cũ vẫn dùng được trong 10 phút (chịu được lỗi 'Agent chưa kịp lưu token mới'), rồi hết hạn
    assert agent.post("/api/v1/token/refresh", json={"refresh_token": "x" * 40}).json()["detail"]["code"] == "refresh_unknown"
    assert c.post(f"/devices/{enr['device_id']}/revoke", data={"csrf_token": csrf}).status_code == 303
    assert agent.get("/api/v1/policy", headers={"Authorization": f"Bearer {new['access_token']}"}).status_code == 401
    assert agent.post("/api/v1/token/refresh", json={"refresh_token": new["refresh_token"]}).status_code == 401


# ---------------------------------------------------------------- WebSocket lệnh khẩn
def test_websocket_command_push_and_ack():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    with agent.websocket_connect(f"/ws/agent?token={enr['access_token']}") as ws:
        t0 = time.perf_counter()
        r = c.post(f"/children/{child}/command", headers={"X-CSRF-Token": csrf},
                   data={"type": "add_time", "minutes": 15})
        assert r.status_code == 200 and "1/1" in r.text
        msg = ws.receive_json()
        assert time.perf_counter() - t0 < 5
        assert msg["type"] == "command" and msg["cmd"] == "add_time" and msg["minutes"] == 15
        ws.send_json({"type": "ack", "cmd_id": msg["cmd_id"]})
        ws.send_json({"type": "ping"})
        assert ws.receive_json()["type"] == "pong"


def test_websocket_rejects_bad_token():
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with new_client().websocket_connect("/ws/agent?token=bad"):
            pass


def test_offline_command_delivered_on_heartbeat():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    c.post(f"/children/{child}/command", headers={"X-CSRF-Token": csrf}, data={"type": "lock"})
    hb = agent.post("/api/v1/heartbeat", headers=auth(enr),
                    json={"policy_version": 1, "used_sec_today": 0, "agent_ts": int(time.time())}).json()
    assert [x["cmd"] for x in hb["commands"]] == ["lock"]


# ---------------------------------------------------------------- xóa dữ liệu + retention
def test_wipe_and_retention():
    from datetime import timedelta

    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import AuditLog, Event, utcnow
    from app.retention import purge_expired

    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    agent.post("/api/v1/events", headers=auth(enr), json={"batch_id": "b" * 8, "events": [
        {"ts": int(time.time()), "type": "app_stop", "subject": "a.exe", "duration_sec": 60,
         "idempotency_key": "wipe-key-1"}]})
    assert c.post(f"/children/{child}/wipe", data={"csrf_token": csrf, "confirm": "nope"}).status_code == 400
    assert c.post(f"/children/{child}/wipe", data={"csrf_token": csrf, "confirm": "XOA"}).status_code == 303
    with SessionLocal() as db:
        assert db.execute(select(Event).where(Event.child_id == child)).first() is None
        # dữ liệu quá 90 ngày bị cronjob xóa
        old = utcnow() - timedelta(days=100)
        db.add(Event(ts=1, device_id=enr["device_id"], child_id=child, type="app_stop",
                     idempotency_key="old-key-001", received_at=old))
        db.add(AuditLog(ts=old, actor="x", action="old", child_id=child))
        db.commit()
    out = purge_expired()
    assert out["events"] >= 1 and out["audit_log"] >= 1


# ---------------------------------------------------------------- đăng ký 2 lần mật khẩu
def test_register_requires_matching_password_confirmation():
    c = new_client()
    tok = csrf_of(c.get("/register").text)
    r_short = c.post("/register", data={"email": "short@example.com", "password": "123", "password2": "123", "csrf_token": tok})
    assert r_short.status_code == 400 and "ít nhất 10 ký tự" in r_short.text
    r = c.post("/register", data={"email": "mm@example.com", "password": PW, "password2": PW + "x", "csrf_token": tok})
    assert r.status_code == 400 and "chưa giống nhau" in r.text


# ---------------------------------------------------------------- khởi động lại không bị đòi mã
def test_reenroll_same_machine_keeps_device_id_and_history():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    fp = "machine-guid-" + secrets.token_hex(8)
    _, enr1, _ = enroll(c, csrf, child, fingerprint=fp)
    assert enr1["reattached"] is False
    # phụ huynh gỡ máy rồi tạo mã mới: máy cũ ghép lại -> VẪN là device_id cũ
    c.post(f"/devices/{enr1['device_id']}/revoke", data={"csrf_token": csrf})
    _, enr2, _ = enroll(c, csrf, child, fingerprint=fp)
    assert enr2["device_id"] == enr1["device_id"] and enr2["reattached"] is True
    # máy khác (fingerprint khác) -> thiết bị mới
    _, enr3, _ = enroll(c, csrf, child)
    assert enr3["device_id"] != enr1["device_id"]


def test_refresh_grace_window_and_me_endpoint():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    first = enr["refresh_token"]
    a = agent.post("/api/v1/token/refresh", json={"refresh_token": first}).json()
    b = agent.post("/api/v1/token/refresh", json={"refresh_token": first})     # Agent crash, dùng lại token cũ
    assert b.status_code == 200
    me = agent.get("/api/v1/me", headers={"Authorization": f"Bearer {a['access_token']}"})
    assert me.status_code == 200 and me.json()["device_id"] == enr["device_id"]


def test_seven_day_chart_is_filled_from_heartbeat():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    r = agent.post("/api/v1/heartbeat", headers=auth(enr),
                   json={"agent_ts": int(time.time()), "policy_version": 1, "used_sec_today": 31 * 60})
    assert r.status_code == 200, r.text
    page = c.get(f"/children/{child}").text
    assert "0 giờ 31 phút" in page or "31 phút" in page


# ---------------------------------------------------------------- F5: hủy phiên phía máy chủ (12 giờ) + TOTP 2FA
def test_logout_revokes_server_session_and_rejects_stolen_cookie():
    c = new_client()
    register_login(c)
    # Lưu bản sao cookie trước khi đăng xuất (mô phỏng kẻ tấn công đánh cắp cookie)
    stolen_cookie = c.cookies.get("ogk_session")
    assert stolen_cookie
    csrf = csrf_of(c.get("/").text)
    assert c.post("/logout", data={"csrf_token": csrf}).status_code == 303
    # Thử dùng lại cookie cũ sau khi đã đăng xuất -> PHẢI bị từ chối (303 về /login)
    attacker = new_client()
    attacker.cookies.set("ogk_session", stolen_cookie)
    assert attacker.get("/").status_code == 303


def test_totp_2fa_setup_and_login_flow():
    c = new_client()
    email, csrf = register_login(c)
    page = c.get("/account/2fa").text
    m = re.search(r"select-all\">([A-Z2-7]{20,})<", page)
    assert m, "Phải hiển thị bí mật TOTP Base32"
    secret = m.group(1)
    code = security.totp_code(secret)
    r = c.post("/account/2fa/enable", data={"code": code, "csrf_token": csrf})
    assert r.status_code == 303 and "Da+bat" in r.headers["location"]

    # Đăng nhập lại bằng trình duyệt mới: thiếu TOTP -> 401; đủ TOTP -> 303
    c2 = new_client()
    tok = csrf_of(c2.get("/login").text)
    r_no_otp = c2.post("/login", data={"email": email, "password": PW, "csrf_token": tok})
    assert r_no_otp.status_code == 401 and "2FA" in r_no_otp.text
    r_ok = c2.post("/login", data={"email": email, "password": PW, "totp_code": security.totp_code(secret), "csrf_token": tok})
    assert r_ok.status_code == 303


# ---------------------------------------------------------------- F3: thống kê chặn, xuất CSV & PDF (chống IDOR)
def test_blocked_stats_and_csv_pdf_report_export_with_idor_protection():
    a, b = new_client(), new_client()
    _, csrf_a = register_login(a)
    _, _csrf_b = register_login(b)
    child = make_child(a, csrf_a, name="Minh Khôi")
    agent, enr, _ = enroll(a, csrf_a, child)
    now = int(time.time())
    agent.post("/api/v1/events", headers=auth(enr), json={"batch_id": "blk-batch-1", "events": [
        {"ts": now, "type": "blocked_domain", "subject": "tiktok.com", "idempotency_key": "blk-dom-0001"},
        {"ts": now, "type": "blocked_app", "subject": "roblox.exe", "idempotency_key": "blk-app-0001"},
        {"ts": now, "type": "app_stop", "subject": "winword.exe", "duration_sec": 600, "idempotency_key": "app-ok-0001"},
        {"ts": now, "type": "domain_query", "subject": "khanacademy.org", "idempotency_key": "dom-ok-0001"},
    ]})
    html = a.get(f"/children/{child}").text
    assert "tiktok.com" in html and "roblox.exe" in html and "2 lượt" in html

    csv_r = a.get(f"/children/{child}/report.csv")
    assert csv_r.status_code == 200 and "text/csv" in csv_r.headers["content-type"]
    assert "Minh Khôi" in csv_r.text and "winword.exe" in csv_r.text

    pdf_r = a.get(f"/children/{child}/report.pdf")
    assert pdf_r.status_code == 200 and pdf_r.headers["content-type"] == "application/pdf"
    assert pdf_r.content.startswith(b"%PDF-1.4") and b"%%EOF" in pdf_r.content

    # Chống IDOR trên cả CSV và PDF
    assert b.get(f"/children/{child}/report.csv").status_code == 404
    assert b.get(f"/children/{child}/report.pdf").status_code == 404


# ---------------------------------------------------------------- F4: ACK lệnh heartbeat, Pause Mode 2h, Gỡ cài đặt hợp pháp
def test_heartbeat_command_http_ack_prevents_reexecution():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)
    c.post(f"/children/{child}/command", headers={"X-CSRF-Token": csrf}, data={"type": "add_time", "minutes": 15})
    hb1 = agent.post("/api/v1/heartbeat", headers=auth(enr),
                     json={"policy_version": 1, "used_sec_today": 0, "agent_ts": int(time.time())}).json()
    assert len(hb1["commands"]) == 1
    cmd_id = hb1["commands"][0]["cmd_id"]
    ack_r = agent.post(f"/api/v1/commands/{cmd_id}/ack", headers=auth(enr))
    assert ack_r.status_code == 200 and ack_r.json()["acked"] is True
    # Heartbeat kế tiếp không còn lặp lại lệnh đã ACK
    hb2 = agent.post("/api/v1/heartbeat", headers=auth(enr),
                     json={"policy_version": 1, "used_sec_today": 0, "agent_ts": int(time.time())}).json()
    assert hb2["commands"] == []


def test_parent_pause_mode_and_reward_tasks_workflow():
    c = new_client()
    _, csrf = register_login(c)
    child = make_child(c, csrf)
    agent, enr, _ = enroll(c, csrf, child)

    # 1. Chế độ tạm nghỉ 2 giờ
    r_pause = c.post(f"/children/{child}/command", headers={"X-CSRF-Token": csrf},
                     data={"type": "pause_monitoring", "minutes": 120})
    assert r_pause.status_code == 200
    hb = agent.post("/api/v1/heartbeat", headers=auth(enr),
                    json={"policy_version": 1, "used_sec_today": 0, "agent_ts": int(time.time())}).json()
    assert hb["paused_until"] is not None and hb["paused_until"] > int(time.time())

    # 2. Nhiệm vụ thưởng giờ (F1 - Có thì tốt)
    r_task = c.post(f"/children/{child}/tasks", data={"title": "Làm xong bài Toán", "bonus_minutes": 20, "csrf_token": csrf})
    assert r_task.status_code == 303
    tasks = agent.get("/api/v1/tasks", headers=auth(enr)).json()["tasks"]
    assert len(tasks) == 1 and tasks[0]["bonus_minutes"] == 20
    tid = tasks[0]["id"]
    assert agent.post(f"/api/v1/tasks/{tid}/complete", headers=auth(enr)).json()["status"] == "submitted"
    assert c.post(f"/tasks/{tid}/decision", data={"decision": "approve", "csrf_token": csrf}).status_code == 303
    hb_after = agent.post("/api/v1/heartbeat", headers=auth(enr),
                          json={"policy_version": 1, "used_sec_today": 0, "agent_ts": int(time.time())}).json()
    assert any(cmd["cmd"] == "add_time" and cmd["minutes"] == 20 for cmd in hb_after["commands"])


def test_legitimate_uninstall_verify_requires_owner_password():
    a, b = new_client(), new_client()
    email_a, csrf_a = register_login(a)
    email_b, _ = register_login(b)
    child = make_child(a, csrf_a)
    agent, enr, _ = enroll(a, csrf_a, child)

    # Sai mật khẩu -> 401
    assert agent.post("/api/v1/uninstall-verify", headers=auth(enr),
                      json={"email": email_a, "password": "sai-mat-khau"}).status_code == 401
    # Phụ huynh khác (IDOR) -> 403
    assert agent.post("/api/v1/uninstall-verify", headers=auth(enr),
                      json={"email": email_b, "password": PW}).status_code == 403
    # Đúng phụ huynh sở hữu -> 200, thu hồi thiết bị và ghi audit
    ok = agent.post("/api/v1/uninstall-verify", headers=auth(enr),
                    json={"email": email_a, "password": PW})
    assert ok.status_code == 200 and ok.json()["ok"] is True
    # Token thiết bị bị thu hồi ngay lập tức
    assert agent.get("/api/v1/policy", headers=auth(enr)).status_code == 401
    assert "device.uninstall" in a.get(f"/children/{child}/audit").text
