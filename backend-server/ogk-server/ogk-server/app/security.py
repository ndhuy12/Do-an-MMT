"""Các hàm bảo mật: băm mật khẩu, token truy cập, chữ ký HMAC chính sách, rate limit.
Chỉ dùng thư viện chuẩn (+ argon2-cffi nếu có) để dễ kiểm thử độc lập."""
import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import defaultdict, deque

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
