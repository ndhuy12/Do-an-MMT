"""Tạo tài khoản nhanh (admin/parent) mà không cần mở trang đăng ký.
   python scripts/create_user.py parent@example.com "MatKhauDai12345" parent
   python scripts/create_user.py admin@example.com  "MatKhauDai12345" admin
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.db import SessionLocal, init_db          # noqa: E402
from app.models import User                        # noqa: E402
from app.security import hash_password             # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    email, pw = sys.argv[1].lower(), sys.argv[2]
    role = sys.argv[3] if len(sys.argv) > 3 else "parent"
    if role not in ("parent", "admin") or len(pw) < 10:
        sys.exit("role phải là parent|admin và mật khẩu >= 10 ký tự")
    init_db()
    with SessionLocal() as db:
        db.add(User(email=email, pw_hash=hash_password(pw), role=role))
        db.commit()
    print("Đã tạo", role, email)
