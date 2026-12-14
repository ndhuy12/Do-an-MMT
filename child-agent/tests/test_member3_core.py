import json
import secrets
from pathlib import Path

import httpx
import pytest

from storage.local_store import LocalCryptoManager, LocalStorage
from ipc.ipc_pipe import AntiStalkerwareWatchdog
from sync.sync_worker import SyncWorker
from timekeeping.trusted_clock import (
    LockDecision,
    ScreenTimeEngine,
    TimePolicy,
    TrustedClock,
)


class FakeClockSource:
    def __init__(self, start_wall: float = 1763600000.0, start_mono: float = 1000.0):
        self.wall = start_wall
        self.mono = start_mono

    def advance(self, sec: float):
        self.wall += sec
        self.mono += sec

    def rollback_wall_clock(self, hours: float):
        """Giả lập trẻ chỉnh lùi đồng hồ Windows 3 giờ."""
        self.wall -= hours * 3600


def _allow_all_matrix():
    return [[True] * 48 for _ in range(7)]


def test_clock_rollback_3_hours_does_not_increase_quota():
    """Tiêu chí nghiệm thu F1 & M6: Lùi đồng hồ 3 giờ -> quota không tăng, ghi nhận gian lận."""
    src = FakeClockSource()
    clock = TrustedClock(monotonic_fn=lambda: src.mono, wall_fn=lambda: src.wall)
    policy = TimePolicy("pol-1", weekday_quota_sec=180, weekend_quota_sec=180, schedule_matrix=_allow_all_matrix())
    engine = ScreenTimeEngine(clock, policy)

    # Dùng 60 giây hợp lệ
    for _ in range(60):
        src.advance(1.0)
        res = engine.tick(is_screen_locked=False, user_idle_sec=2.0)
    assert res.remaining_sec == 120

    # Trẻ chỉnh lùi đồng hồ Windows 3 giờ
    src.rollback_wall_clock(3.0)
    src.advance(1.0)
    res_after = engine.tick(is_screen_locked=False, user_idle_sec=1.0)

    assert res_after.clock_tampered is True
    assert res_after.tamper_delta_sec >= 10799.0
    assert res_after.remaining_sec == 119  # Quota tuyệt đối không được tăng


def test_idle_over_5_minutes_and_locked_screen_pause_counter():
    """Tiêu chí nghiệm thu F1: Không tính giờ khi máy khóa hoặc idle > 5 phút."""
    src = FakeClockSource()
    clock = TrustedClock(monotonic_fn=lambda: src.mono, wall_fn=lambda: src.wall)
    policy = TimePolicy("pol-1", weekday_quota_sec=600, weekend_quota_sec=600, schedule_matrix=_allow_all_matrix())
    engine = ScreenTimeEngine(clock, policy)

    # 30 giây thao tác bình thường
    for _ in range(30):
        src.advance(1.0)
        engine.tick(is_screen_locked=False, user_idle_sec=5.0)

    # 120 giây idle > 300s và 120 giây màn hình bị khóa
    for _ in range(120):
        src.advance(1.0)
        engine.tick(is_screen_locked=False, user_idle_sec=305.0)
    for _ in range(120):
        src.advance(1.0)
        res = engine.tick(is_screen_locked=True, user_idle_sec=0.0)

    assert res.remaining_sec == 570  # Chỉ bị trừ đúng 30 giây sử dụng thực


def test_grace_period_60s_after_quota_exhausted():
    """Tiêu chí nghiệm thu F1: Đặt quota 3 phút -> 60s ân hạn -> khóa cứng."""
    src = FakeClockSource()
    clock = TrustedClock(monotonic_fn=lambda: src.mono, wall_fn=lambda: src.wall)
    policy = TimePolicy("pol-1", weekday_quota_sec=180, weekend_quota_sec=180, schedule_matrix=_allow_all_matrix())
    engine = ScreenTimeEngine(clock, policy)

    for _ in range(180):
        src.advance(1.0)
        res = engine.tick(is_screen_locked=False, user_idle_sec=0.0)
    assert res.decision == LockDecision.GRACE_PERIOD

    # Trong 59 giây ân hạn vẫn chưa khóa
    for _ in range(59):
        src.advance(1.0)
        res = engine.tick(is_screen_locked=False, user_idle_sec=0.0)
    assert res.decision == LockDecision.GRACE_PERIOD

    # Giây thứ 60 -> khóa cứng
    src.advance(1.0)
    res = engine.tick(is_screen_locked=False, user_idle_sec=0.0)
    assert res.decision == LockDecision.LOCK_QUOTA


def test_offline_batch_sync_idempotency_and_hmac_rejection(tmp_path: Path):
    """Kiểm thử F4 & 4.3: Lỗi mạng giữa chừng gửi lại đúng idempotency_key; từ chối policy sai HMAC."""
    crypto = LocalCryptoManager(tmp_path / "k.bin", env_fallback_key=secrets.token_hex(32))
    store = LocalStorage(tmp_path / "agent.db", crypto)
    idem = store.enqueue_event(1763600000, "dev-1", "child-1", "app_start", "calc.exe", 120, "pol-1")

    seen_keys = []
    attempts = {"count": 0}

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/events":
            attempts["count"] += 1
            body = json.loads(request.content)
            for ev in body["events"]:
                seen_keys.append(ev["idempotency_key"])
            if attempts["count"] == 1:
                # Giả lập rớt mạng ngay sau khi Server nhận gói tin (trước khi trả 200 OK)
                raise httpx.ReadTimeout("Simulated network drop")
            return httpx.Response(200, json={"accepted": len(body["events"])})
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(mock_handler))
    worker = SyncWorker("https://lab.local", "dev-1", b"super-secret", store, TrustedClock(), lambda p: None, client)

    with pytest.raises(httpx.ReadTimeout):
        worker.flush_outbox()

    # Thử đồng bộ lại: phải gửi lại CHÍNH XÁC idempotency_key ban đầu
    synced = worker.flush_outbox()
    assert synced == 1
    assert seen_keys == [idem, idem]
    assert store.fetch_unsynced_batch() == []

    # Kiểm tra từ chối chính sách bị sửa đổi (sai HMAC)
    assert worker.verify_policy_hmac({"version": 2, "quota": 9999}, "00" * 32) is False


def test_aes_gcm_tamper_detection_and_anti_stalkerware_watchdog(tmp_path: Path):
    """Kiểm thử F5: Đảo 1 bit bản mã bị phát hiện; tắt Tray UI -> Agent tự dừng giám sát."""
    crypto = LocalCryptoManager(tmp_path / "k.bin", env_fallback_key=secrets.token_hex(32))
    blob = bytearray(crypto.encrypt_field("refresh_token_xyz", aad="kv_secrets:rt"))
    blob[-1] ^= 0x01  # Đảo 1 bit ở authentication tag
    with pytest.raises(Exception):
        crypto.decrypt_field(bytes(blob), aad="kv_secrets:rt")

    now = [100.0]
    wd = AntiStalkerwareWatchdog(timeout_sec=30.0, mono_fn=lambda: now[0])
    assert wd.is_monitoring_permitted(has_active_user_session=True) is True
    now[0] += 35.0  # Không có ack từ Tray UI sau 35s
    assert wd.is_monitoring_permitted(has_active_user_session=True) is False


def test_per_day_quota_and_policy_replay_and_pin_rejection(tmp_path: Path):
    """Kiểm thử F1 (quota theo từng thứ), F4 (chống replay policy cũ) và F5 (từ chối sai mã ghim SPKI)."""
    import hashlib
    import hmac as _hmac
    from sync.tls_pinning import PinMismatchError, verify_ssl_object_pin

    # 1. Quota riêng theo từng ngày trong tuần
    src = FakeClockSource()
    clock = TrustedClock(monotonic_fn=lambda: src.mono, wall_fn=lambda: src.wall)
    pol = TimePolicy(
        "pol-7d",
        weekday_quota_sec=3600,
        weekend_quota_sec=7200,
        schedule_matrix=_allow_all_matrix(),
        daily_quotas_sec=[600, 900, 1200, 1500, 1800, 2400, 3000],
    )
    eng = ScreenTimeEngine(clock, pol)
    wd = eng._local_dt().weekday()
    assert eng._daily_quota_sec() == pol.daily_quotas_sec[wd]

    # 2. Chống phát lại phiên bản chính sách cũ hơn (replay)
    crypto = LocalCryptoManager(tmp_path / "k2.bin", env_fallback_key=secrets.token_hex(32))
    store = LocalStorage(tmp_path / "agent2.db", crypto)
    secret_hex = "ab" * 32
    old_doc = {"policy_version": 2, "quota_min": [120] * 7}
    sig = _hmac.new(
        bytes.fromhex(secret_hex),
        json.dumps(old_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/policy":
            return httpx.Response(200, json={"policy": old_doc, "signature": sig})
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(mock_handler))
    worker = SyncWorker("https://lab.local", "dev-1", secret_hex.encode("ascii"), store, clock, lambda p: None, client)
    worker.current_policy_version = 5
    with pytest.raises(ValueError, match="phát lại"):
        worker._pull_and_verify_policy()

    # 3. Từ chối chứng chỉ sai mã ghim SPKI-SHA256
    class _FakeSSL:
        def getpeercert(self, binary_form=False):
            return b""

    with pytest.raises(PinMismatchError):
        verify_ssl_object_pin(_FakeSSL(), "expected-pin-base64")