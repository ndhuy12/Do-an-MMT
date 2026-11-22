"""Đặt cấu hình thử nghiệm TRƯỚC khi import app (DB tạm, cookie không Secure)."""
import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="ogk-test-")
os.environ["OGK_DATA_DIR"] = _tmp
os.environ["OGK_DB_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["OGK_COOKIE_SECURE"] = "0"
