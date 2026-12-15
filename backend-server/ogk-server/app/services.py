"""Nghiệp vụ: chính sách, lệnh, audit, thống kê. Mọi truy vấn theo trẻ/thiết bị
đều đi qua rbac.* để đảm bảo lọc theo chủ sở hữu ngay tại câu lệnh SQL (chống IDOR)."""
import json
import re
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import config
from .models import (AuditLog, Child, Command, Device, Event, Policy, utcnow)
from .ws_hub import hub

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
CAT_VALUES = {"allow", "limit", "block"}


# ------------------------------------------------------------------ audit
def audit(db: Session, actor: str, ip: str, action: str, child_id: int | None = None,
          old=None, new=None):
    db.add(AuditLog(actor=actor, ip=ip or "", action=action, child_id=child_id,
                    old_value=None if old is None else json.dumps(old, ensure_ascii=False, sort_keys=True),
                    new_value=None if new is None else json.dumps(new, ensure_ascii=False, sort_keys=True)))


# ------------------------------------------------------------------ chính sách
def default_policy_body() -> dict:
    row = "0" * 14 + "1" * 28 + "0" * 6      # cho phép 07:00-21:00
    return {
        "schedule": [row] * 7,               # 7 ngày (T2..CN) x 48 ô 30 phút
        "quota_min": [120] * 7,              # hạn mức phút/ngày
        "categories": {"education": "allow", "entertainment": "limit", "social": "limit",
                       "games": "limit", "inappropriate": "block", "uncategorized": "limit"},
        "blocked_domains": [],
        "blocked_apps": [],                  # [{"name": "game.exe", "sha256": "..."}]
        "safesearch": True,
        "auto_close": True,                  # hết giờ / ngoài lịch / app bị chặn -> Agent tự đóng app
        "warn_sec": 60,                      # báo trước bao nhiêu giây rồi mới đóng (0 = đóng ngay)
    }


def _warn(v) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 600:
        raise ValueError("Thời gian báo trước phải là số giây 0..600")
    return v


def validate_policy_body(b: dict) -> dict:
    """Kiểm tra & chuẩn hóa. Ném ValueError nếu sai."""
    sched = b.get("schedule")
    if not (isinstance(sched, list) and len(sched) == 7
            and all(isinstance(r, str) and len(r) == 48 and set(r) <= {"0", "1"} for r in sched)):
        raise ValueError("Lịch tuần phải gồm 7 dòng x 48 ký tự 0/1")
    quota = b.get("quota_min")
    if not (isinstance(quota, list) and len(quota) == 7
            and all(isinstance(q, int) and 0 <= q <= 1440 for q in quota)):
        raise ValueError("Hạn mức phải gồm 7 số nguyên 0..1440 phút")
    cats = b.get("categories") or {}
    if set(cats) != set(config.CATEGORIES) or not set(cats.values()) <= CAT_VALUES:
        raise ValueError("Phải có đủ 6 nhóm phân loại với giá trị allow/limit/block")
    domains = []
    for d in b.get("blocked_domains", []):
        d = str(d).strip().lower().lstrip("*.").rstrip(".")
        if not d:
            continue
        if not DOMAIN_RE.match(d):
            raise ValueError(f"Tên miền không hợp lệ: {d[:60]}")
        if d not in domains:
            domains.append(d)
    apps = []
    for a in b.get("blocked_apps", []):
        name = str(a.get("name", "")).strip()[:120]
        sha = str(a.get("sha256", "")).strip().lower()
        if sha and not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("SHA-256 ứng dụng không hợp lệ")
        if name or sha:
            apps.append({"name": name, "sha256": sha})
    return {"schedule": sched, "quota_min": quota, "categories": cats,
            "blocked_domains": domains[:2000], "blocked_apps": apps[:500],
            "safesearch": bool(b.get("safesearch", True)),
            "auto_close": bool(b.get("auto_close", True)),
            "warn_sec": _warn(b.get("warn_sec", 60))}


def latest_policy(db: Session, child_id: int) -> Policy | None:
    return db.execute(select(Policy).where(Policy.child_id == child_id)
                      .order_by(Policy.version.desc()).limit(1)).scalar_one_or_none()


def ensure_policy(db: Session, child: Child, actor: str = "system") -> Policy:
    p = latest_policy(db, child.id)
    if p is None:
        p = Policy(child_id=child.id, version=1, body=json.dumps(default_policy_body()), created_by=actor)
        db.add(p)
        db.flush()
    return p


def save_policy(db: Session, child: Child, new_body: dict, actor: str, ip: str) -> Policy:
    cur = ensure_policy(db, child)
    new_body = validate_policy_body(new_body)
    p = Policy(child_id=child.id, version=cur.version + 1, body=json.dumps(new_body, sort_keys=True),
               created_by=actor)
    db.add(p)
    audit(db, actor, ip, "policy.update", child.id, old=json.loads(cur.body), new=new_body)
    db.flush()
    return p


def policy_document(child_id: int, p: Policy) -> dict:
    """Bản chính sách phát hành cho Agent (phần được ký HMAC)."""
    doc = json.loads(p.body)
    doc.update({"child_id": child_id, "policy_id": p.id, "policy_version": p.version,
                "issued_at": int(p.created_at.timestamp())})
    return doc


def notify_policy_changed(db: Session, child_id: int, version: int):
    for dev in active_devices(db, child_id):
        hub.push(dev.id, {"type": "policy_changed", "version": version, "sent_at": _now_ms()})


# ------------------------------------------------------------------ thiết bị & lệnh
def active_devices(db: Session, child_id: int, device_id: int | None = None) -> list[Device]:
    q = select(Device).where(Device.child_id == child_id, Device.revoked.is_(False))
    if device_id is not None:
        q = q.where(Device.id == device_id)
    return list(db.execute(q).scalars())


def _now_ms() -> float:
    import time
    return time.time() * 1000


def create_commands(db: Session, child: Child, cmd_type: str, minutes: int, actor: str, ip: str,
                    device_id: int | None = None) -> list[Command]:
    """Tạo lệnh cho 1 hoặc mọi thiết bị của trẻ, rồi đẩy qua WebSocket (nếu đang online)."""
    if cmd_type not in {"lock", "unlock", "add_time", "wipe_data"}:
        raise ValueError("Loại lệnh không hợp lệ")
    if cmd_type == "add_time" and not (1 <= minutes <= 240):
        raise ValueError("Số phút cộng thêm phải 1..240")
    devs = active_devices(db, child.id, device_id)
    cmds = []
    for dev in devs:
        c = Command(device_id=dev.id, type=cmd_type, minutes=minutes if cmd_type == "add_time" else 0)
        db.add(c)
        cmds.append(c)
    audit(db, actor, ip, f"command.{cmd_type}", child.id, new={"minutes": minutes, "devices": [d.id for d in devs]})
    db.flush()
    return cmds


def dispatch_commands(db: Session, cmds: list[Command]):
    """Gọi SAU khi commit. Đẩy qua WS và đánh dấu delivered_at."""
    for c in cmds:
        msg = {"type": "command", "cmd": c.type, "cmd_id": c.id, "minutes": c.minutes,
               "sent_at": _now_ms()}
        if hub.push(c.device_id, msg):
            c.delivered_at = utcnow()
    db.commit()


def pending_commands(db: Session, device_id: int) -> list[dict]:
    cutoff = utcnow() - timedelta(hours=1)
    rows = db.execute(select(Command).where(Command.device_id == device_id, Command.acked_at.is_(None),
                                            Command.created_at >= cutoff).order_by(Command.id)).scalars()
    return [{"type": "command", "cmd": c.type, "cmd_id": c.id, "minutes": c.minutes} for c in rows]


def ack_command(db: Session, device_id: int, cmd_id: int) -> bool:
    c = db.execute(select(Command).where(Command.id == cmd_id, Command.device_id == device_id)).scalar_one_or_none()
    if not c or c.acked_at:
        return False
    c.acked_at = utcnow()
    c.latency_ms = (c.acked_at - c.created_at).total_seconds() * 1000
    db.commit()
    return True


# ------------------------------------------------------------------ thống kê cho Dashboard
def daily_usage(db: Session, child_id: int, days: int = 7) -> list[dict]:
    """Phút dùng máy mỗi ngày theo giờ địa phương. Nguồn dữ liệu (lấy số lớn hơn mỗi ngày):
    (1) heartbeat -> bảng daily_usage (cộng các máy của con), luôn có khi Agent đang chạy;
    (2) sự kiện type=screen_time nếu Agent có gửi."""
    import time
    from datetime import datetime, timezone

    from .models import DailyUsage
    off = timedelta(minutes=config.TZ_OFFSET_MIN)
    today = (utcnow() + off).date()
    start = today - timedelta(days=days - 1)
    since = int(time.time()) - (days + 1) * 86400
    hb = {start + timedelta(days=i): 0 for i in range(days)}
    ev = dict(hb)
    for day, used in db.execute(select(DailyUsage.day, func.sum(DailyUsage.used_sec)).where(
            DailyUsage.child_id == child_id, DailyUsage.day >= start.strftime("%Y-%m-%d"))
            .group_by(DailyUsage.day)).all():
        d = datetime.strptime(day, "%Y-%m-%d").date()
        if d in hb:
            hb[d] = int(used or 0)
    for ts, dur in db.execute(select(Event.ts, Event.duration_sec).where(
            Event.child_id == child_id, Event.type == "screen_time", Event.ts >= since)).all():
        d = (datetime.fromtimestamp(ts, timezone.utc).replace(tzinfo=None) + off).date()
        if d in ev:
            ev[d] += dur
    buckets = {d: max(hb[d], ev[d]) for d in hb}
    mx = max(list(buckets.values()) + [1])
    return [{"date": d.strftime("%d/%m"), "minutes": round(v / 60), "pct": round(v * 100 / mx)}
            for d, v in buckets.items()]


def top_subjects(db: Session, child_id: int, ev_type: str, limit: int = 10, days: int = 7) -> list[dict]:
    """Top 10 ứng dụng (app_stop, tổng thời lượng) hoặc tên miền (domain_query, số lượt)."""
    import time
    since = int(time.time()) - days * 86400
    metric = func.sum(Event.duration_sec) if ev_type == "app_stop" else func.count(Event.id)
    rows = db.execute(select(Event.subject, metric.label("v")).where(
        Event.child_id == child_id, Event.type == ev_type, Event.ts >= since, Event.subject != "")
        .group_by(Event.subject).order_by(metric.desc()).limit(limit)).all()
    mx = max([r.v or 0 for r in rows] + [1])
    return [{"subject": r.subject, "value": r.v or 0, "pct": round((r.v or 0) * 100 / mx),
             "is_time": ev_type == "app_stop"} for r in rows]
