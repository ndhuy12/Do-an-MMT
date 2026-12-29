"""Nghiệp vụ: chính sách, lệnh, audit, thống kê. Mọi truy vấn theo trẻ/thiết bị
đều đi qua rbac.* để đảm bảo lọc theo chủ sở hữu ngay tại câu lệnh SQL (chống IDOR)."""
import csv
import io
import json
import re
import unicodedata
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import config
from .models import (AuditLog, Child, Command, Device, Event, ExtraTimeRequest, Policy, RewardTask, utcnow)
from .ws_hub import hub

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
CAT_VALUES = {"allow", "limit", "block"}
BUDGET_GROUPS = ("education", "entertainment", "social", "games")


# ------------------------------------------------------------------ audit
def audit(db: Session, actor: str, ip: str, action: str, child_id: int | None = None,
          old=None, new=None):
    db.add(AuditLog(actor=actor, ip=ip or "", action=action, child_id=child_id,
                    old_value=None if old is None else json.dumps(old, ensure_ascii=False, sort_keys=True),
                    new_value=None if new is None else json.dumps(new, ensure_ascii=False, sort_keys=True)))


# ------------------------------------------------------------------ chính sách
def default_policy_body() -> dict:
    """Chính sách mặc định an toàn cho trẻ tiểu học 6-11 tuổi (F2)."""
    row = "0" * 14 + "1" * 28 + "0" * 6      # cho phép 07:00-21:00
    return {
        "schedule": [row] * 7,               # 7 ngày (T2..CN) x 48 ô 30 phút
        "quota_min": [90, 90, 90, 90, 90, 120, 120],  # ngày thường 90p, cuối tuần 120p (F1)
        "categories": {"education": "allow", "entertainment": "limit", "social": "block",
                       "games": "limit", "inappropriate": "block", "uncategorized": "limit"},
        "blocked_domains": [],
        "blocked_apps": [],                  # [{"name": "game.exe", "sha256": "..."}]
        "allowed_apps": [],                  # danh sách cho phép (ưu tiên trên blocked_apps)
        "app_group_budgets": {               # ngân sách phút/ngày theo nhóm ứng dụng (0 = không giới hạn)
            "education": 0,
            "entertainment": 60,
            "social": 30,
            "games": 45,
        },
        "safesearch": True,
        "auto_close": True,                  # hết giờ / ngoài lịch / app bị chặn -> Agent tự đóng app
        "warn_sec": 60,                      # báo trước bao nhiêu giây rồi mới đóng (0 = đóng ngay)
        "eye_break_20_20_20": True,          # gợi ý nghỉ mắt 20-20-20 (F3)
    }


def _warn(v) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 600:
        raise ValueError("Thời gian báo trước phải là số giây 0..600")
    return v


def _validate_app_list(raw_apps, max_items: int = 500) -> list[dict]:
    apps = []
    for a in raw_apps or []:
        if isinstance(a, str):
            name, sha = a.strip()[:120], ""
        elif isinstance(a, dict):
            name = str(a.get("name", "")).strip()[:120]
            sha = str(a.get("sha256", "")).strip().lower()
        else:
            continue
        if sha and not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("SHA-256 ứng dụng không hợp lệ")
        if name or sha:
            apps.append({"name": name, "sha256": sha})
    return apps[:max_items]


def _validate_budgets(raw_budgets) -> dict[str, int]:
    defaults = {"education": 0, "entertainment": 60, "social": 30, "games": 45}
    if not raw_budgets:
        return defaults
    if not isinstance(raw_budgets, dict):
        raise ValueError("Ngân sách theo nhóm ứng dụng không hợp lệ")
    out = dict(defaults)
    for k in BUDGET_GROUPS:
        if k in raw_budgets:
            v = raw_budgets[k]
            if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 1440:
                raise ValueError(f"Ngân sách nhóm '{k}' phải là số phút 0..1440")
            out[k] = v
    return out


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
    apps = _validate_app_list(b.get("blocked_apps", []))
    allowed = _validate_app_list(b.get("allowed_apps", []))
    budgets = _validate_budgets(b.get("app_group_budgets"))
    return {"schedule": sched, "quota_min": quota, "categories": cats,
            "blocked_domains": domains[:2000], "blocked_apps": apps,
            "allowed_apps": allowed, "app_group_budgets": budgets,
            "safesearch": bool(b.get("safesearch", True)),
            "auto_close": bool(b.get("auto_close", True)),
            "warn_sec": _warn(b.get("warn_sec", 60)),
            "eye_break_20_20_20": bool(b.get("eye_break_20_20_20", True))}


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
    if cmd_type not in {"lock", "unlock", "add_time", "wipe_data", "pause_monitoring", "resume_monitoring"}:
        raise ValueError("Loại lệnh không hợp lệ")
    if cmd_type == "add_time" and not (1 <= minutes <= 240):
        raise ValueError("Số phút cộng thêm phải 1..240")
    if cmd_type == "pause_monitoring":
        minutes = minutes or 120
        if not (1 <= minutes <= 240):
            raise ValueError("Thời gian tạm nghỉ phải 1..240 phút")
        child.paused_until = utcnow() + timedelta(minutes=minutes)
    elif cmd_type in {"resume_monitoring", "lock"}:
        child.paused_until = None
    devs = active_devices(db, child.id, device_id)
    cmds = []
    for dev in devs:
        cmd_mins = minutes if cmd_type in {"add_time", "pause_monitoring"} else 0
        c = Command(device_id=dev.id, type=cmd_type, minutes=cmd_mins)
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


def blocked_summary(db: Session, child_id: int, days: int = 7) -> dict:
    """Thống kê số lần bị chặn (website, ứng dụng, khóa máy, cảnh báo đồng hồ) cho Dashboard F3."""
    import time
    from datetime import datetime, timezone

    off = timedelta(minutes=config.TZ_OFFSET_MIN)
    today_local = (utcnow() + off).date()
    today_start_utc = datetime(today_local.year, today_local.month, today_local.day) - off
    today_ts = int(today_start_utc.replace(tzinfo=timezone.utc).timestamp())
    since_ts = int(time.time()) - days * 86400

    rows = db.execute(
        select(Event.type, Event.subject, Event.ts)
        .where(
            Event.child_id == child_id,
            Event.ts >= since_ts,
            Event.type.in_(["blocked_domain", "blocked_app", "locked", "lock", "clock_tamper"]),
        )
        .order_by(Event.ts.desc())
        .limit(500)
    ).all()

    blocked_domains = 0
    blocked_apps = 0
    locks = 0
    clock_tampers = 0
    today_blocked = 0
    recent = []
    for ev_type, subj, ts in rows:
        if ev_type == "blocked_domain":
            blocked_domains += 1
            if ts >= today_ts:
                today_blocked += 1
        elif ev_type == "blocked_app":
            blocked_apps += 1
            if ts >= today_ts:
                today_blocked += 1
        elif ev_type in ("locked", "lock"):
            locks += 1
        elif ev_type == "clock_tamper":
            clock_tampers += 1
        if len(recent) < 10 and ev_type in ("blocked_domain", "blocked_app"):
            dt_local = datetime.fromtimestamp(ts, timezone.utc).replace(tzinfo=None) + off
            recent.append({
                "type": ev_type,
                "label": "Trang web" if ev_type == "blocked_domain" else "Ứng dụng",
                "subject": subj or "Không rõ",
                "time": dt_local.strftime("%H:%M %d/%m"),
            })
    return {
        "today_total": today_blocked,
        "week_total": blocked_domains + blocked_apps,
        "blocked_domains": blocked_domains,
        "blocked_apps": blocked_apps,
        "locks": locks,
        "clock_tampers": clock_tampers,
        "recent": recent,
    }


def weekly_usage(db: Session, child_id: int, weeks: int = 4) -> list[dict]:
    """Biểu đồ thời lượng theo tuần (4 tuần gần nhất) bổ sung cho biểu đồ theo ngày (F3)."""
    days_data = daily_usage(db, child_id, days=weeks * 7)
    out = []
    for w in range(weeks):
        chunk = days_data[w * 7:(w + 1) * 7]
        total_min = sum(x["minutes"] for x in chunk)
        label = f"{chunk[0]['date']}–{chunk[-1]['date']}" if chunk else f"Tuần {w + 1}"
        out.append({"label": label, "minutes": total_min})
    mx = max([x["minutes"] for x in out] + [1])
    for x in out:
        x["pct"] = round(x["minutes"] * 100 / mx)
    return out


def recent_requests(db: Session, child_id: int, limit: int = 15) -> list[ExtraTimeRequest]:
    return list(db.execute(
        select(ExtraTimeRequest)
        .where(ExtraTimeRequest.child_id == child_id)
        .order_by(ExtraTimeRequest.id.desc())
        .limit(limit)
    ).scalars())


def generate_weekly_csv(db: Session, child: Child) -> bytes:
    """Xuất báo cáo tuần dạng CSV UTF-8-BOM (F3 - Nên có)."""
    buf = io.StringIO()
    w = csv.writer(buf)
    usage = daily_usage(db, child.id, days=7)
    blk = blocked_summary(db, child.id, days=7)
    apps = top_subjects(db, child.id, "app_stop", limit=10, days=7)
    doms = top_subjects(db, child.id, "domain_query", limit=10, days=7)
    reqs = recent_requests(db, child.id, limit=20)

    w.writerow(["Báo cáo tuần OpenGuard Kids", child.name])
    w.writerow(["Tổng phút 7 ngày", sum(u["minutes"] for u in usage)])
    w.writerow(["Tổng lượt chặn web (7 ngày)", blk["blocked_domains"]])
    w.writerow(["Tổng lượt chặn ứng dụng (7 ngày)", blk["blocked_apps"]])
    w.writerow(["Số lần khóa máy (7 ngày)", blk["locks"]])
    w.writerow([])

    w.writerow(["Ngày", "Thời lượng (phút)"])
    for u in usage:
        w.writerow([u["date"], u["minutes"]])
    w.writerow([])

    w.writerow(["Top 10 ứng dụng", "Thời lượng (phút)"])
    for a in apps:
        w.writerow([a["subject"], round(a["value"] / 60, 1)])
    w.writerow([])

    w.writerow(["Top 10 tên miền", "Số lượt truy vấn"])
    for d in doms:
        w.writerow([d["subject"], d["value"]])
    w.writerow([])

    w.writerow(["Yêu cầu xin thêm giờ (phút)", "Lý do", "Trạng thái"])
    for r in reqs:
        w.writerow([r.minutes, r.reason, r.status])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def _pdf_ascii(text: str) -> str:
    """Chuyển tiếng Việt sang ASCII an toàn cho phông Helvetica chuẩn của PDF 1.4."""
    s = str(text or "").replace("đ", "d").replace("Đ", "D")
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode("ascii")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def generate_weekly_pdf(db: Session, child: Child) -> bytes:
    """Xuất báo cáo tuần định dạng PDF 1.4 chuẩn (không cần thư viện ngoài, F3 - Nên có)."""
    usage = daily_usage(db, child.id, days=7)
    weeks = weekly_usage(db, child.id, weeks=4)
    blk = blocked_summary(db, child.id, days=7)
    apps = top_subjects(db, child.id, "app_stop", limit=10, days=7)
    doms = top_subjects(db, child.id, "domain_query", limit=10, days=7)
    off = timedelta(minutes=config.TZ_OFFSET_MIN)
    gen_at = (utcnow() + off).strftime("%H:%M %d/%m/%Y")

    lines: list[tuple[int, str]] = [
        (16, f"OPENGUARD KIDS - BAO CAO TUAN: {child.name}"),
        (10, f"Thoi diem xuat: {gen_at}  |  Thoi han luu tru du lieu: {config.RETENTION_DAYS} ngay"),
        (10, "-" * 78),
        (12, "1. TONG QUAN 7 NGAY QUA"),
        (10, f"   - Tong thoi luong su dung 7 ngay: {sum(u['minutes'] for u in usage)} phut"),
        (10, f"   - So lan bi chan: {blk['week_total']} (Web: {blk['blocked_domains']}, Ung dung: {blk['blocked_apps']})"),
        (10, f"   - So lan khoa may: {blk['locks']}  |  Canh bao chinh dong ho: {blk['clock_tampers']}"),
        (10, ""),
        (12, "2. THOI LUONG THEO NGAY (7 NGAY)"),
    ]
    for u in usage:
        bar = "#" * max(0, min(30, u["pct"] // 3))
        lines.append((10, f"   {u['date']:<8} : {u['minutes']:>4} phut  {bar}"))
    lines.append((10, ""))
    lines.append((12, "3. THOI LUONG THEO TUAN (4 TUAN)"))
    for w in weeks:
        lines.append((10, f"   {w['label']:<15} : {w['minutes']:>5} phut"))
    lines.append((10, ""))
    lines.append((12, "4. TOP 10 UNG DUNG"))
    if apps:
        for i, a in enumerate(apps, 1):
            lines.append((10, f"   {i:>2}. {a['subject']:<36} {round(a['value'] / 60, 1):>6} phut"))
    else:
        lines.append((10, "   (Chua co du lieu ung dung)"))
    lines.append((10, ""))
    lines.append((12, "5. TOP 10 TEN MIEN"))
    if doms:
        for i, d in enumerate(doms, 1):
            lines.append((10, f"   {i:>2}. {d['subject']:<36} {d['value']:>6} luot"))
    else:
        lines.append((10, "   (Chua co du lieu ten mien)"))

    # Dựng content stream (chia trang nếu vượt quá chiều cao trang A4)
    pages_streams: list[bytes] = []
    y = 800
    cur_ops: list[str] = ["BT"]
    for size, text in lines:
        if y < 60:
            cur_ops.append("ET")
            pages_streams.append("\n".join(cur_ops).encode("ascii"))
            cur_ops = ["BT"]
            y = 800
        font = "/F2" if size >= 12 else "/F1"
        cur_ops.append(f"{font} {size} Tf 1 0 0 1 42 {y} Tm ({_pdf_ascii(text)}) Tj")
        y -= size + 5
    cur_ops.append("ET")
    pages_streams.append("\n".join(cur_ops).encode("ascii"))

    # Lắp ghép đối tượng PDF 1.4 hợp lệ
    objs: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font Regular (Courier), 4: Font Bold (Helvetica-Bold)
    n_pages = len(pages_streams)
    page_ids = [5 + i * 2 for i in range(n_pages)]
    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {n_pages} >>".encode("ascii"))
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    for i, stream in enumerate(pages_streams):
        content_id = 6 + i * 2
        objs.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>".encode("ascii")
        )
        objs.append(
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for idx, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off_pos in offsets[1:]:
        out.extend(f"{off_pos:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)
