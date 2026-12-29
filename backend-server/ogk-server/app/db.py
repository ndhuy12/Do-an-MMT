"""Kết nối SQLite ở chế độ WAL (nhiều Agent ghi sự kiện đồng thời ít bị 'database is locked')."""
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from .config import DB_URL

engine = create_engine(
    DB_URL,
    connect_args={"check_same_thread": False, "timeout": 10},
    pool_pre_ping=True,
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_conn, _record):
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA synchronous=NORMAL")
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA busy_timeout=5000")
    cur.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    from .models import Base
    Base.metadata.create_all(engine)
    _migrate()


def _migrate():
    """create_all không thêm cột vào bảng đã có. Bổ sung nhẹ để DB cũ chạy được bản mới (không mất dữ liệu)."""
    from sqlalchemy import inspect, text
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    with engine.begin() as conn:
        if "devices" in tables:
            cols = {c["name"] for c in insp.get_columns("devices")}
            if "prev_refresh_hash" not in cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN prev_refresh_hash VARCHAR(64) DEFAULT ''"))
            if "prev_refresh_until" not in cols:
                conn.execute(text("ALTER TABLE devices ADD COLUMN prev_refresh_until DATETIME"))
        if "users" in tables:
            ucols = {c["name"] for c in insp.get_columns("users")}
            if "totp_secret_enc" not in ucols:
                conn.execute(text("ALTER TABLE users ADD COLUMN totp_secret_enc TEXT"))
            if "totp_enabled" not in ucols:
                conn.execute(text("ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN DEFAULT 0"))
        if "children" in tables:
            ccols = {c["name"] for c in insp.get_columns("children")}
            if "paused_until" not in ccols:
                conn.execute(text("ALTER TABLE children ADD COLUMN paused_until DATETIME"))
