"""Mô hình dữ liệu 1 phụ huynh : n trẻ : m thiết bị."""
from datetime import datetime, timezone

from sqlalchemy import (Boolean, DateTime, Float, ForeignKey, Index, Integer, String,
                        Text, UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    """UTC không tzinfo (SQLite không lưu múi giờ) - dùng thống nhất toàn dự án."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    """role: parent | child_view | admin.
    child_view: tài khoản chỉ-đọc của trẻ, gắn với parent_id (chủ) và child_id."""
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    pw_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(20), default="parent")
    parent_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    child_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)   # mã hóa AES-256-GCM
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class UserSession(Base):
    """Phiên đăng nhập phía máy chủ (hạn 12 giờ) — cho phép hủy phiên ngay lập tức khi đăng xuất (F5)."""
    __tablename__ = "user_sessions"
    sid: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Child(Base):
    __tablename__ = "children"
    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    paused_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # chế độ tạm nghỉ 2 giờ
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id"), index=True)
    name: Mapped[str] = mapped_column(String(120), default="")
    fingerprint: Mapped[str] = mapped_column(String(128))
    refresh_hash: Mapped[str] = mapped_column(String(64), index=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    policy_version: Mapped[int] = mapped_column(Integer, default=0)   # phiên bản Agent đang dùng
    used_sec_today: Mapped[int] = mapped_column(Integer, default=0)
    agent_status: Mapped[str] = mapped_column(String(40), default="")
    # refresh token xoay vòng: giữ băm của token liền trước thêm vài phút (phòng Agent mất điện/crash
    # trước khi kịp lưu token mới → khỏi phải ghép đôi lại)
    prev_refresh_hash: Mapped[str] = mapped_column(String(64), default="")
    prev_refresh_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class RevokedDevice(Base):
    """Danh sách thu hồi: thiết bị có trong bảng này bị từ chối mọi token."""
    __tablename__ = "revoked_devices"
    device_id: Mapped[int] = mapped_column(primary_key=True)
    revoked_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    reason: Mapped[str] = mapped_column(String(120), default="parent_removed")


class PairingCode(Base):
    __tablename__ = "pairing_codes"
    code: Mapped[str] = mapped_column(String(16), primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id"))
    created_by: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used: Mapped[bool] = mapped_column(Boolean, default=False)


class Policy(Base):
    """Mỗi lần phụ huynh lưu = 1 dòng mới với version tăng dần (không sửa bản cũ)."""
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("child_id", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    body: Mapped[str] = mapped_column(Text)          # JSON
    created_by: Mapped[str] = mapped_column(String(40), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("device_id", "idempotency_key", name="uq_event_idem"),
        Index("ix_events_child_ts", "child_id", "ts"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[int] = mapped_column(Integer)                   # epoch giây (do Agent gửi)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"))
    child_id: Mapped[int] = mapped_column(Integer)
    type: Mapped[str] = mapped_column(String(30))
    subject: Mapped[str] = mapped_column(String(255), default="")
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    policy_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(64))
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Command(Base):
    """Lệnh khẩn: lock | unlock | add_time | wipe_data."""
    __tablename__ = "commands"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), index=True)
    type: Mapped[str] = mapped_column(String(20))
    minutes: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    acked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)


class ExtraTimeRequest(Base):
    __tablename__ = "extra_time_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id"), index=True)
    device_id: Mapped[int] = mapped_column(Integer)
    minutes: Mapped[int] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(String(300), default="")
    status: Mapped[str] = mapped_column(String(12), default="pending")  # pending|approved|denied
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditLog(Base):
    """Ai - lúc nào - IP nào - làm gì - giá trị cũ/mới. Trẻ (child_view) được đọc."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(60))        # parent:3 | device:5 | system
    ip: Mapped[str] = mapped_column(String(64), default="")
    action: Mapped[str] = mapped_column(String(60))
    child_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    old_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value: Mapped[str | None] = mapped_column(Text, nullable=True)


class DailyUsage(Base):
    """Thời gian dùng máy mỗi ngày, lấy từ heartbeat (used_sec_today). Dùng cho biểu đồ 7 ngày,
    không phụ thuộc việc Agent có gửi sự kiện 'screen_time' hay không."""
    __tablename__ = "daily_usage"
    __table_args__ = (UniqueConstraint("device_id", "day", name="uq_daily_device_day"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(Integer, index=True)
    child_id: Mapped[int] = mapped_column(Integer, index=True)
    day: Mapped[str] = mapped_column(String(10))          # 'YYYY-MM-DD' theo giờ địa phương
    used_sec: Mapped[int] = mapped_column(Integer, default=0)


class RewardTask(Base):
    """Nhiệm vụ thưởng giờ do phụ huynh giao (F1 - Có thì tốt)."""
    __tablename__ = "reward_tasks"
    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id"), index=True)
    title: Mapped[str] = mapped_column(String(160))
    bonus_minutes: Mapped[int] = mapped_column(Integer, default=15)
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | submitted | approved | rejected
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
