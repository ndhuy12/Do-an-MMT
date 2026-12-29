"""Kiểm thử các hàm bảo mật thuần (chạy được không cần FastAPI)."""
import time

import pytest

from app import security as S


def test_password_hash_roundtrip():
    h = S.hash_password("MatKhau-Rat-Dai-123")
    assert h != "MatKhau-Rat-Dai-123"
    assert S.verify_password("MatKhau-Rat-Dai-123", h)
    assert not S.verify_password("sai-mat-khau", h)
    assert not S.verify_password("x", "garbage")


def test_access_token_valid_expired_tampered():
    tok, ttl = S.create_access_token(5, 2)
    assert ttl == 900
    p = S.verify_access_token(tok)
    assert p["sub"] == 5 and p["cid"] == 2
    expired, _ = S.create_access_token(5, 2, ttl=-1)
    assert S.verify_access_token(expired) is None
    body, sig = tok.split(".")
    forged = S.b64e(S.canonical_json({**p, "sub": 99})) + "." + sig
    assert S.verify_access_token(forged) is None
    assert S.verify_access_token("abc") is None


def test_policy_hmac():
    key = S.device_key(7)
    doc = {"policy_version": 3, "quota_min": [60] * 7, "blocked_domains": ["a.com"]}
    sig = S.sign_policy(doc, key)
    assert S.verify_policy(doc, sig, key)
    assert S.verify_policy(dict(reversed(list(doc.items()))), sig, key)   # thứ tự khóa không ảnh hưởng
    assert not S.verify_policy({**doc, "quota_min": [600] * 7}, sig, key)  # sửa nội dung -> sai chữ ký
    assert not S.verify_policy(doc, sig, S.device_key(8))                  # khóa thiết bị khác


def test_device_keys_differ():
    assert S.device_key(1) != S.device_key(2)


def test_pairing_code_format():
    codes = {S.new_pairing_code() for _ in range(200)}
    assert len(codes) > 190
    assert all(len(c) == 8 and set(c) <= set(S.PAIR_ALPHABET) for c in codes)


def test_rate_limiter():
    rl = S.RateLimiter(limit=3, window_sec=60)
    assert [rl.allow("ip") for _ in range(5)] == [True, True, True, False, False]
    assert rl.allow("other")


def test_agent_side_verify_matches_server():
    from agent_side.policy_verify import verify_policy_response
    key = S.device_key(11)
    doc = {"policy_version": 2, "x": [1, 2]}
    resp = {"policy": doc, "signature": S.sign_policy(doc, key)}
    assert verify_policy_response(resp, key.hex(), current_version=1) == doc
    with pytest.raises(ValueError):
        verify_policy_response(resp, key.hex(), current_version=5)        # replay bản cũ
    with pytest.raises(ValueError):
        verify_policy_response({**resp, "signature": "0" * 64}, key.hex())


def test_server_aes_gcm_roundtrip_and_tamper():
    ct = S.encrypt_sensitive("JBSWY3DPEHPK3PXP", aad="totp:42")
    assert ct != "JBSWY3DPEHPK3PXP"
    assert S.decrypt_sensitive(ct, aad="totp:42") == "JBSWY3DPEHPK3PXP"
    with pytest.raises(Exception):
        S.decrypt_sensitive(ct, aad="totp:99")  # sai AAD
    tampered = ct[:-1] + ("A" if ct[-1] != "A" else "B")
    with pytest.raises(Exception):
        S.decrypt_sensitive(tampered, aad="totp:42")


def test_totp_rfc6238_generation_and_verification():
    sec = S.generate_totp_secret()
    ts = 1763600000.0
    code = S.totp_code(sec, ts=ts)
    assert len(code) == 6 and code.isdigit()
    assert S.verify_totp(sec, code, ts=ts) is True
    assert S.verify_totp(sec, code, ts=ts + 29) is True
    assert S.verify_totp(sec, "000000", ts=ts) is False or code == "000000"
    assert "otpauth://totp/" in S.totp_uri(sec, "parent@example.com")
