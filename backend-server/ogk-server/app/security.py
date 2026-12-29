"""Các hàm bảo mật: băm mật khẩu, token truy cập, chữ ký HMAC chính sách, rate limit.
Chỉ dùng thư viện chuẩn (+ argon2-cffi nếu có) để dễ kiểm thử độc lập."""
import base64
import hashlib
import hmac
import json
import secrets
import struct
import threading
import time
from collections import defaultdict, deque
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import ACCESS_TOKEN_TTL, MASTER_KEY, PAIRING_LEN

try:  # Ưu tiên Argon2id nếu đã cài argon2-cffi
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError, InvalidHashError
    _ph = PasswordHasher()
except Exception:  # pragma: no cover
    _ph = None

# ---------------------------------------------------------------- tiện ích
def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical_json(obj) -> bytes:
    """JSON chuẩn hóa (khóa sắp xếp, không khoảng trắng) để ký/kiểm chữ ký nhất quán."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _derive(label: bytes) -> bytes:
    return hmac.new(MASTER_KEY, label, hashlib.sha256).digest()


# ---------------------------------------------------------------- mật khẩu
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1


def hash_password(password: str) -> str:
    if _ph is not None:
        return _ph.hash(password)  # định dạng $argon2id$...
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64e(salt)}${b64e(h)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        if stored.startswith("$argon2"):
            if _ph is None:
                return False
            try:
                return _ph.verify(stored, password)
            except (VerifyMismatchError, InvalidHashError):
                return False
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(password.encode(), salt=b64d(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, b64d(h))
    except Exception:
        return False


# ---------------------------------------------------------------- token
_TOKEN_KEY = _derive(b"access-token")


def create_access_token(device_id: int, child_id: int, ttl: int = ACCESS_TOKEN_TTL) -> tuple[str, int]:
    payload = {"sub": device_id, "cid": child_id, "exp": int(time.time()) + ttl,
               "jti": secrets.token_hex(8), "typ": "access"}
    body = b64e(canonical_json(payload))
    sig = b64e(hmac.new(_TOKEN_KEY, body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}", ttl


def verify_access_token(token: str) -> dict | None:
    try:
        body, sig = token.split(".")
        good = hmac.new(_TOKEN_KEY, body.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(good, b64d(sig)):
            return None
        payload = json.loads(b64d(body))
        if payload.get("typ") != "access" or payload["exp"] < time.time():
            return None
        return payload
    except Exception:
        return None


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


PAIR_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # bỏ ký tự dễ nhầm: 0 O 1 I


def new_pairing_code() -> str:
    return "".join(secrets.choice(PAIR_ALPHABET) for _ in range(PAIRING_LEN))


# ---------------------------------------------------------------- chữ ký chính sách (HMAC-SHA256)
def device_key(device_id: int) -> bytes:
    """Khóa HMAC riêng cho từng thiết bị = HMAC(MASTER_KEY, 'device|id'). Giao cho Agent lúc enroll."""
    return hmac.new(MASTER_KEY, f"device-hmac|{device_id}".encode(), hashlib.sha256).digest()


def sign_policy(policy: dict, key: bytes) -> str:
    return hmac.new(key, canonical_json(policy), hashlib.sha256).hexdigest()


def verify_policy(policy: dict, signature: str, key: bytes) -> bool:
    return hmac.compare_digest(sign_policy(policy, key), signature or "")


# ---------------------------------------------------------------- rate limit (cửa sổ trượt, theo khóa/IP)
class RateLimiter:
    def __init__(self, limit: int, window_sec: int):
        self.limit, self.window = limit, window_sec
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


login_limiter = RateLimiter(limit=10, window_sec=60)
enroll_limiter = RateLimiter(limit=10, window_sec=60)


# ---------------------------------------------------------------- mã hóa trường nhạy cảm AES-256-GCM (F5)
_DB_AES_KEY = _derive(b"db-aes-gcm-v1")  # 32 bytes dẫn xuất từ MASTER_KEY (biến môi trường / file 0600)
_AESGCM = AESGCM(_DB_AES_KEY)


def encrypt_sensitive(plaintext: str, aad: str = "") -> str:
    """Mã hóa trường nhạy cảm bằng AES-256-GCM (nonce 96-bit ngẫu nhiên + auth tag 128-bit)."""
    nonce = secrets.token_bytes(12)
    ct = _AESGCM.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8") if aad else None)
    return b64e(nonce + ct)


def decrypt_sensitive(token: str, aad: str = "") -> str:
    """Giải mã trường nhạy cảm AES-256-GCM; ném lỗi nếu bị sửa đổi."""
    raw = b64d(token)
    if len(raw) < 28:
        raise ValueError("Bản mã AES-GCM không hợp lệ")
    nonce, ct = raw[:12], raw[12:]
    return _AESGCM.decrypt(nonce, ct, aad.encode("utf-8") if aad else None).decode("utf-8")


# ---------------------------------------------------------------- TOTP hai yếu tố RFC 6238 (F5 - Điểm cộng)
def generate_totp_secret() -> str:
    """Sinh bí mật TOTP 160-bit dạng Base32 (tương thích Google Authenticator / Authy)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, ts: float | None = None, step: int = 30, digits: int = 6) -> str:
    padded = secret_b32.strip().upper().replace(" ", "")
    padded += "=" * (-len(padded) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((time.time() if ts is None else ts) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 1, ts: float | None = None) -> bool:
    cleaned = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(cleaned) != 6:
        return False
    now = time.time() if ts is None else ts
    for delta in range(-window, window + 1):
        try:
            if hmac.compare_digest(totp_code(secret_b32, ts=now + delta * 30), cleaned):
                return True
        except Exception:
            return False
    return False


def totp_uri(secret_b32: str, email: str, issuer: str = "OpenGuard Kids") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
