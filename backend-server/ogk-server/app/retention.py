"""Tự động xóa dữ liệu quá hạn (mặc định 90 ngày). Chạy nền mỗi 24h khi server hoạt động,
hoặc chạy tay:  python -m app.retention"""
import asyncio
from datetime import timedelta

from sqlalchemy import delete
from starlette.concurrency import run_in_threadpool

from . import config
from .db import SessionLocal, init_db
from .models import AuditLog, Command, DailyUsage, Event, ExtraTimeRequest, PairingCode, UserSession, utcnow


def purge_expired(days: int = config.RETENTION_DAYS) -> dict:
    cutoff = utcnow() - timedelta(days=days)
    out = {}
    with SessionLocal() as db:
        out["events"] = db.execute(delete(Event).where(Event.received_at < cutoff)).rowcount
        out["commands"] = db.execute(delete(Command).where(Command.created_at < cutoff)).rowcount
        out["requests"] = db.execute(delete(ExtraTimeRequest).where(ExtraTimeRequest.created_at < cutoff)).rowcount
        out["audit_log"] = db.execute(delete(AuditLog).where(AuditLog.ts < cutoff)).rowcount
        out["daily_usage"] = db.execute(delete(DailyUsage).where(
            DailyUsage.day < (cutoff + timedelta(minutes=config.TZ_OFFSET_MIN)).strftime("%Y-%m-%d"))).rowcount
        out["pairing_codes"] = db.execute(
            delete(PairingCode).where(PairingCode.expires_at < utcnow() - timedelta(days=1))).rowcount
        out["user_sessions"] = db.execute(
            delete(UserSession).where(
                (UserSession.expires_at < utcnow() - timedelta(days=1)) | UserSession.revoked.is_(True)
            )).rowcount
        db.commit()
    return out


async def retention_loop(interval_sec: int = 24 * 3600):
    while True:
        try:
            await run_in_threadpool(purge_expired)
        except Exception as exc:  # không để cronjob làm sập server
            print("retention error:", exc)
        await asyncio.sleep(interval_sec)


if __name__ == "__main__":
    init_db()
    print(purge_expired())
