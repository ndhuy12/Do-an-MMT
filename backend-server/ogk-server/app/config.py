"""Cấu hình OGK-Server. Khóa bí mật KHÔNG hardcode: lấy từ biến môi trường,
nếu chưa có thì tự sinh ngẫu nhiên một lần và lưu vào data/ (quyền 600)."""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("OGK_DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_URL = os.getenv("OGK_DB_URL", f"sqlite:///{DATA_DIR / 'ogk.db'}")


def _load_secret(env_name: str, filename: str) -> bytes:
    val = os.getenv(env_name)
    if val:
        return val.encode()
    path = DATA_DIR / filename
    if path.exists():
        return path.read_text().strip().encode()
    val = secrets.token_hex(32)
    path.write_text(val)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return val.encode()


SECRET_KEY = _load_secret("OGK_SECRET_KEY", ".session_secret").decode()  # ký cookie phiên
MASTER_KEY = _load_secret("OGK_MASTER_KEY", ".master_key")               # dẫn xuất khóa HMAC/token

ACCESS_TOKEN_TTL = 15 * 60          # 15 phút
SESSION_MAX_AGE = 12 * 3600         # hạn phiên đăng nhập 12 giờ (F5)
PAIRING_TTL = 10 * 60               # mã ghép đôi sống 10 phút
PAIRING_LEN = 8
MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15
RETENTION_DAYS = 90
CLOCK_SKEW_WARN_SEC = 120           # lệch giờ Agent-Server quá ngưỡng này thì cảnh báo
TZ_OFFSET_MIN = int(os.getenv("OGK_TZ_OFFSET_MIN", "420"))  # UTC+7 cho biểu đồ ngày

# Cookie Secure: bật mặc định (chạy HTTPS). Chỉ đặt OGK_COOKIE_SECURE=0 khi dev bằng http.
COOKIE_SECURE = os.getenv("OGK_COOKIE_SECURE", "1") == "1"

CATEGORIES = ["education", "entertainment", "social", "games", "inappropriate", "uncategorized"]
CATEGORY_LABELS = {
    "education": "Giáo dục",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "games": "Trò chơi",
    "inappropriate": "Không phù hợp lứa tuổi",
    "uncategorized": "Chưa phân loại",
}
