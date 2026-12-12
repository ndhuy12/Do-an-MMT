"""Kiểm thử vòng đời phiên của Agent với Server giả lập (không cần FastAPI)."""
import hashlib
import os
import time

from agent_side.ogk_client import CredentialStore, NetworkError, OGKClient


class FakeServer:
    """Mô phỏng đúng luật của Server thật: xoay refresh token + grace 10 phút, mã lỗi, tái ghép cùng fingerprint."""

    def __init__(self):
        self.dev = None
        self.cur = self.prev = ""
        self.prev_until = 0
        self.revoked = False
        self.down = False
        self.n = 0

    def tok(self):
        self.n += 1
        return f"refresh-{self.n}-" + "x" * 20

    def rotate(self):
        if self.cur:
            self.prev, self.prev_until = self.cur, time.time() + 600
        self.cur = self.tok()
        return {"access_token": f"access-{self.n}", "refresh_token": self.cur, "expires_in": 900}

    def __call__(self, method, path, body, headers):
        if self.down:
            raise NetworkError("mất mạng")
        if path == "/api/v1/enroll":
            self.revoked = False
            self.dev = self.dev or 7                      # cùng fingerprint => cùng device_id
            return 200, {"device_id": self.dev, "child_id": 1, "hmac_key": "ab" * 32, **self.rotate()}
        if path == "/api/v1/token/refresh":
            t = body["refresh_token"]
            ok = t == self.cur or (t == self.prev and time.time() < self.prev_until)
            if not ok:
                return 401, {"detail": {"code": "refresh_unknown"}}
            if self.revoked:
                return 401, {"detail": {"code": "device_revoked"}}
            return 200, self.rotate()
        if path == "/api/v1/me":
            good = headers.get("Authorization", "") == f"Bearer access-{self.n}"
            return (200, {"device_id": self.dev}) if good else (401, {"detail": "Token không hợp lệ"})
        return 404, {}


def make(tmp_path, server):
    store = CredentialStore(str(tmp_path / "creds.json"))
    return store, OGKClient(store, server, fingerprint="machine-guid-0001", device_name="PC")


def test_restart_does_not_ask_for_code_again(tmp_path):
    srv = FakeServer()
    store, c = make(tmp_path, srv)
    assert c.ensure_session() == OGKClient.NEED_PAIRING          # lần đầu chưa có gì
    c.enroll("abcd2345")
    # ---- "khởi động lại app": object mới, chỉ còn file trên đĩa
    for _ in range(3):
        c2 = OGKClient(store, srv, "machine-guid-0001")
        assert c2.ensure_session() == OGKClient.READY
        assert c2.creds["device_id"] == 7


def test_network_failure_keeps_credentials(tmp_path):
    srv = FakeServer()
    store, c = make(tmp_path, srv)
    c.enroll("abcd2345")
    srv.down = True
    c2 = OGKClient(store, srv, "machine-guid-0001")
    assert c2.ensure_session() == OGKClient.OFFLINE              # KHÔNG đòi nhập mã
    srv.down = False
    assert OGKClient(store, srv, "machine-guid-0001").ensure_session() == OGKClient.READY


def test_crash_before_saving_new_refresh_token_is_recovered_by_grace(tmp_path):
    srv = FakeServer()
    store, c = make(tmp_path, srv)
    c.enroll("abcd2345")
    # Agent gọi refresh, Server đã xoay token nhưng Agent crash trước khi lưu token mới
    status, _ = srv("POST", "/api/v1/token/refresh", {"refresh_token": c.creds["refresh_token"]}, {})
    assert status == 200
    c2 = OGKClient(store, srv, "machine-guid-0001")              # file trên đĩa vẫn giữ token CŨ
    assert c2.ensure_session() == OGKClient.READY                # nhờ grace 10 phút


def test_only_revoked_or_unknown_needs_pairing(tmp_path):
    srv = FakeServer()
    store, c = make(tmp_path, srv)
    c.enroll("abcd2345")
    srv.revoked = True
    assert OGKClient(store, srv, "machine-guid-0001").ensure_session() == OGKClient.NEED_PAIRING
    c3 = OGKClient(store, srv, "machine-guid-0001")
    c3.enroll("newcode99")                                        # ghép lại => vẫn device_id cũ
    assert c3.creds["device_id"] == 7


def test_credentials_written_atomically(tmp_path):
    store = CredentialStore(str(tmp_path / "c.json"))
    store.save({"a": 1})
    store.save({"a": 2})
    assert store.load() == {"a": 2}
    assert [f for f in os.listdir(tmp_path) if f.startswith(".creds-")] == []   # không để lại file tạm
    assert store.load() is not None and hashlib.sha256(b"x")      # file đọc lại được
