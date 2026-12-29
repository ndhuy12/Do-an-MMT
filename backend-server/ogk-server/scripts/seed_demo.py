"""Tạo dữ liệu mẫu (seed) cho buổi chấm đồ án / cài đặt máy sạch trong 15 phút (Mục 8 - DoAn01.docx).

Cách chạy:
    cd backend-server/ogk-server
    python scripts/seed_demo.py

Tài khoản demo (idempotent - chạy lại nhiều lần không lỗi):
  - Phụ huynh : phuhuynh@ogk.local   / OgkParent2026!
  - Trẻ (xem) : be.na@ogk.local      / OgkChild2026!
  - Quản trị  : admin@ogk.local      / OgkAdmin2026!
"""
import datetime as dt
import json
import sys
import time
from pathlib import Path

from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config, services  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import (Child, DailyUsage, Device, Event, ExtraTimeRequest, RewardTask, User, utcnow)  # noqa: E402
from app.security import hash_password, hash_token, new_refresh_token  # noqa: E402

DEMO_PARENT_EMAIL = "phuhuynh@ogk.local"
DEMO_PARENT_PW = "OgkParent2026!"
DEMO_CHILD_EMAIL = "be.na@ogk.local"
DEMO_CHILD_PW = "OgkChild2026!"
DEMO_ADMIN_EMAIL = "admin@ogk.local"
DEMO_ADMIN_PW = "OgkAdmin2026!"


def seed() -> None:
    init_db()
    with SessionLocal() as db:
        parent = db.execute(select(User).where(User.email == DEMO_PARENT_EMAIL)).scalar_one_or_none()
        if parent is None:
            parent = User(email=DEMO_PARENT_EMAIL, pw_hash=hash_password(DEMO_PARENT_PW), role="parent")
            db.add(parent)
            db.flush()
            services.audit(db, f"user:{parent.id}", "127.0.0.1", "user.register")

        admin = db.execute(select(User).where(User.email == DEMO_ADMIN_EMAIL)).scalar_one_or_none()
        if admin is None:
            admin = User(email=DEMO_ADMIN_EMAIL, pw_hash=hash_password(DEMO_ADMIN_PW), role="admin")
            db.add(admin)

        child = db.execute(
            select(Child).where(Child.parent_id == parent.id, Child.name == "Bé Na (8 tuổi)")
        ).scalar_one_or_none()
        if child is None:
            child = Child(parent_id=parent.id, name="Bé Na (8 tuổi)")
            db.add(child)
            db.flush()
            services.ensure_policy(db, child, f"user:{parent.id}")
            services.audit(db, f"user:{parent.id}", "127.0.0.1", "child.create", child.id, new={"name": child.name})

        viewer = db.execute(select(User).where(User.email == DEMO_CHILD_EMAIL)).scalar_one_or_none()
        if viewer is None:
            viewer = User(
                email=DEMO_CHILD_EMAIL,
                pw_hash=hash_password(DEMO_CHILD_PW),
                role="child_view",
                parent_id=parent.id,
                child_id=child.id,
            )
            db.add(viewer)
            services.audit(db, f"user:{parent.id}", "127.0.0.1", "viewer.create", child.id, new={"email": DEMO_CHILD_EMAIL})

        dev = db.execute(select(Device).where(Device.child_id == child.id, Device.fingerprint == "demo-pc-be-na-0001")).scalar_one_or_none()
        if dev is None:
            dev = Device(
                child_id=child.id,
                name="Máy học tập của Bé Na (Demo)",
                fingerprint="demo-pc-be-na-0001",
                refresh_hash=hash_token(new_refresh_token()),
                last_seen=utcnow(),
                policy_version=1,
                used_sec_today=42 * 60,
                agent_status="active",
            )
            db.add(dev)
            db.flush()
            services.audit(db, f"device:{dev.id}", "127.0.0.1", "device.enroll", child.id,
                           new={"device_id": dev.id, "name": dev.name})

        # Dữ liệu mẫu 7 ngày + sự kiện top ứng dụng / tên miền / lượt chặn
        off = dt.timedelta(minutes=config.TZ_OFFSET_MIN)
        today = (utcnow() + off).date()
        sample_minutes = [55, 72, 48, 85, 63, 110, 42]
        for idx, mins in enumerate(sample_minutes):
            day_str = (today - dt.timedelta(days=6 - idx)).strftime("%Y-%m-%d")
            exists = db.execute(
                select(DailyUsage).where(DailyUsage.device_id == dev.id, DailyUsage.day == day_str)
            ).scalar_one_or_none()
            if exists is None:
                db.add(DailyUsage(device_id=dev.id, child_id=child.id, day=day_str, used_sec=mins * 60))

        now_ts = int(time.time())
        sample_events = [
            ("seed-app-1", "app_stop", "chrome.exe", 1800),
            ("seed-app-2", "app_stop", "winword.exe", 1200),
            ("seed-app-3", "app_stop", "scratch.exe", 900),
            ("seed-dom-1", "domain_query", "khanacademy.org", 0),
            ("seed-dom-2", "domain_query", "khanacademy.org", 0),
            ("seed-dom-3", "domain_query", "wikipedia.org", 0),
            ("seed-dom-4", "domain_query", "olm.vn", 0),
            ("seed-blk-1", "blocked_domain", "tiktok.com", 0),
            ("seed-blk-2", "blocked_domain", "roblox.com", 0),
            ("seed-blk-3", "blocked_app", "robloxplayerbeta.exe", 0),
        ]
        for key, ev_type, subj, dur in sample_events:
            exists = db.execute(
                select(Event).where(Event.device_id == dev.id, Event.idempotency_key == key)
            ).scalar_one_or_none()
            if exists is None:
                db.add(Event(
                    ts=now_ts - 600, device_id=dev.id, child_id=child.id,
                    type=ev_type, subject=subj, duration_sec=dur,
                    policy_id=1, idempotency_key=key,
                ))

        req_exists = db.execute(
            select(ExtraTimeRequest).where(ExtraTimeRequest.child_id == child.id)
        ).first()
        if req_exists is None:
            db.add(ExtraTimeRequest(
                child_id=child.id, device_id=dev.id, minutes=15,
                reason="Em đang làm bài tập trên OLM.vn sắp xong rồi ạ", status="pending",
            ))

        task_exists = db.execute(
            select(RewardTask).where(RewardTask.child_id == child.id)
        ).first()
        if task_exists is None:
            db.add(RewardTask(
                child_id=child.id, title="Hoàn thành 2 bài tập Toán trên Khan Academy",
                bonus_minutes=15, status="open",
            ))

        db.commit()
    print("=== DA TAO DU LIEU MAU OPENGUARD KIDS THANH CONG ===")
    print(f"  Phu huynh : {DEMO_PARENT_EMAIL} / {DEMO_PARENT_PW}")
    print(f"  Tre (xem) : {DEMO_CHILD_EMAIL} / {DEMO_CHILD_PW}")
    print(f"  Quan tri  : {DEMO_ADMIN_EMAIL} / {DEMO_ADMIN_PW}")


if __name__ == "__main__":
    seed()
