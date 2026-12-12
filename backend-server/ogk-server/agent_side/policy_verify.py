"""Mẫu cho Agent (TV1/TV3): kiểm tra chữ ký HMAC-SHA256 của chính sách trước khi lưu cache.
Không phụ thuộc code Server - chỉ cần khóa hmac_key (hex) nhận được lúc enroll, lưu mã hóa bằng DPAPI."""
import hashlib
import hmac
import json


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def verify_policy_response(resp: dict, hmac_key_hex: str, current_version: int = 0) -> dict:
    """resp = JSON của GET /api/v1/policy. Trả về policy nếu hợp lệ, ngược lại ném ValueError.
    - Sai chữ ký  -> từ chối, giữ chính sách cũ trong cache.
    - Version thấp hơn bản đang dùng -> từ chối (chống replay bản chính sách cũ nới lỏng)."""
    policy, sig = resp["policy"], resp["signature"]
    good = hmac.new(bytes.fromhex(hmac_key_hex), canonical_json(policy), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(good, sig):
        raise ValueError("Chữ ký chính sách không hợp lệ")
    if policy["policy_version"] < current_version:
        raise ValueError("Phiên bản chính sách cũ hơn bản hiện tại (replay)")
    return policy
