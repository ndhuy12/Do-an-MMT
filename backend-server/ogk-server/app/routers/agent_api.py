"""API cho OGK-Agent (HTTPS, Bearer access token 15 phút)."""
import json
import time
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from .. import config, services
from ..db import get_db
from ..deps import client_ip, current_device
from ..models import (Child, DailyUsage, Device, Event, ExtraTimeRequest, PairingCode,
                      RevokedDevice, RewardTask, User, utcnow)
from ..security import (create_access_token, device_key, enroll_limiter, hash_token,
                        login_limiter, new_refresh_token, sign_policy, verify_password)
from ..ws_hub import hub

router = APIRouter(prefix="/api/v1", tags=["agent"])

EVENT_TYPES = Literal["app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
                      "screen_time", "lock", "unlock", "clock_tamper", "tray_hidden", "agent_stop",
                      "quota_warning", "locked", "unlock_request", "override_granted"]


class EnrollIn(BaseModel):
    code: str = Field(min_length=8, max_length=8)
    fingerprint: str = Field(min_length=8, max_length=128)
    device_name: str = Field(default="", max_length=120)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=200)


class HeartbeatIn(BaseModel):
    policy_version: int = Field(ge=0)
    used_sec_today: int = Field(ge=0, le=86400)
    agent_ts: int                                  # epoch giây theo đồng hồ Windows
    monotonic_ms: int | None = None                # time.monotonic() của Agent
    status: str = Field(default="ok", max_length=40)
    acked_cmd_ids: list[int] = Field(default_factory=list, max_length=100)


class UninstallVerifyIn(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=255)


class EventIn(BaseModel):
    ts: int
    type: EVENT_TYPES
    subject: str = Field(default="", max_length=255)
    duration_sec: int = Field(default=0, ge=0, le=86400)
    policy_id: int | None = None
    idempotency_key: str = Field(min_length=8, max_length=64)
    device_id: int | None = None                   # nếu gửi phải khớp token
    child_id: int | None = None


class EventBatch(BaseModel):
    batch_id: str = Field(min_length=8, max_length=64)
    events: list[EventIn] = Field(max_length=500)


class ExtraTimeIn(BaseModel):
    minutes: int = Field(ge=1, le=60)
    reason: str = Field(default="", max_length=300)


REFRESH_GRACE = timedelta(minutes=10)


def _tokens(db: Session, dev: Device) -> dict:
    """Cấp access token mới + XOAY refresh token. Băm của refresh token liền trước vẫn dùng được thêm
    10 phút (grace): nếu Agent mất điện/crash trước khi kịp lưu token mới thì lần khởi động sau vẫn
    đăng nhập lại được bằng token cũ thay vì bắt nhập mã ghép đôi."""
    access, ttl = create_access_token(dev.id, dev.child_id)
    refresh = new_refresh_token()
    if dev.refresh_hash:
        dev.prev_refresh_hash, dev.prev_refresh_until = dev.refresh_hash, utcnow() + REFRESH_GRACE
    dev.refresh_hash = hash_token(refresh)
    return {"access_token": access, "refresh_token": refresh, "expires_in": ttl, "token_type": "Bearer"}


def _err(status: int, code: str, message: str):
    """Lỗi có 'code' để Agent phân biệt: chỉ cần ghép đôi lại khi code = device_revoked / refresh_unknown."""
    return HTTPException(status, {"code": code, "message": message})


@router.post("/enroll")
def enroll(body: EnrollIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not enroll_limiter.allow(ip):
        raise HTTPException(429, "Thử quá nhiều lần, vui lòng đợi")
    now = utcnow()
    code = body.code.strip().upper()
    row = db.get(PairingCode, code)
    if row is None or row.used or row.expires_at < now:
        raise HTTPException(400, "Mã ghép đôi không hợp lệ hoặc đã hết hạn")
    # Đánh dấu đã dùng NGUYÊN TỬ để hai Agent không thể dùng chung một mã
    res = db.execute(update(PairingCode).where(PairingCode.code == code, PairingCode.used.is_(False))
                     .values(used=True))
    if res.rowcount != 1:
        db.rollback()
        raise HTTPException(400, "Mã ghép đôi không hợp lệ hoặc đã hết hạn")
    # Máy này (cùng fingerprint, cùng con) đã từng ghép? -> DÙNG LẠI đúng thiết bị cũ (giữ nguyên device_id,
    # lịch sử, tên) thay vì tạo thiết bị mới. Phụ huynh không phải xóa máy cũ.
    dev = db.execute(select(Device).where(Device.child_id == row.child_id,
                                          Device.fingerprint == body.fingerprint)
                     .order_by(Device.id.desc()).limit(1)).scalar_one_or_none()
    reattached = dev is not None
    if reattached:
        if body.device_name:
            dev.name = body.device_name
        dev.last_seen = now
        dev.prev_refresh_hash, dev.prev_refresh_until = "", None
        if dev.revoked or db.get(RevokedDevice, dev.id):
            dev.revoked = False
            old = db.get(RevokedDevice, dev.id)
            if old:
                db.delete(old)
    else:
        dev = Device(child_id=row.child_id, name=body.device_name, fingerprint=body.fingerprint,
                     refresh_hash="", last_seen=now)
        db.add(dev)
        db.flush()
    toks = _tokens(db, dev)
    child = db.get(Child, row.child_id)
    pol = services.ensure_policy(db, child)
    services.audit(db, f"device:{dev.id}", ip, "device.reenroll" if reattached else "device.enroll", child.id,
                   new={"device_id": dev.id, "name": dev.name})
    db.commit()
    return {"device_id": dev.id, "child_id": child.id, "hmac_key": device_key(dev.id).hex(),
            "policy_version": pol.version, "reattached": reattached, **toks}


@router.post("/token/refresh")
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    h = hash_token(body.refresh_token)
    dev = db.execute(select(Device).where(Device.refresh_hash == h)).scalar_one_or_none()
    if dev is None:                      # có thể là token liền trước còn trong thời gian grace
        dev = db.execute(select(Device).where(Device.prev_refresh_hash == h,
                                              Device.prev_refresh_until > utcnow())).scalar_one_or_none()
    if dev is None:
        raise _err(401, "refresh_unknown", "Refresh token không hợp lệ hoặc đã bị thay thế. Cần ghép đôi lại.")
    if dev.revoked or db.get(RevokedDevice, dev.id):
        raise _err(401, "device_revoked", "Thiết bị đã bị phụ huynh gỡ. Cần ghép đôi lại bằng mã mới.")
    toks = _tokens(db, dev)
    db.commit()
    return toks


@router.get("/me")
def me(dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    """Agent gọi khi khởi động để biết 'mình còn được ghép đôi không?' thay vì tự đoán từ file cục bộ."""
    child = db.get(Child, dev.child_id)
    latest = services.latest_policy(db, dev.child_id)
    return {"device_id": dev.id, "child_id": dev.child_id, "child_name": child.name if child else "",
            "device_name": dev.name, "latest_policy_version": latest.version if latest else 0,
            "server_ts": int(time.time())}


@router.post("/heartbeat")
def heartbeat(body: HeartbeatIn, request: Request, dev: Device = Depends(current_device),
              db: Session = Depends(get_db)):
    now = time.time()
    skew = int(body.agent_ts - now)
    dev.last_seen = utcnow()
    dev.policy_version = body.policy_version
    dev.used_sec_today = body.used_sec_today
    dev.agent_status = body.status
    day = (utcnow() + timedelta(minutes=config.TZ_OFFSET_MIN)).strftime("%Y-%m-%d")
    ins = sqlite_insert(DailyUsage).values(device_id=dev.id, child_id=dev.child_id, day=day,
                                           used_sec=body.used_sec_today)
    db.execute(ins.on_conflict_do_update(index_elements=["device_id", "day"],
                                         set_={"used_sec": func.max(DailyUsage.used_sec, ins.excluded.used_sec)}))
    latest = services.latest_policy(db, dev.child_id)
    if abs(skew) > config.CLOCK_SKEW_WARN_SEC:
        services.audit(db, f"device:{dev.id}", client_ip(request), "clock.skew", dev.child_id,
                       new={"skew_sec": skew, "agent_ts": body.agent_ts, "monotonic_ms": body.monotonic_ms})
    for cid in body.acked_cmd_ids:
        services.ack_command(db, dev.id, int(cid))
    cmds = services.pending_commands(db, dev.id)
    child = db.get(Child, dev.child_id)
    paused_until_ts = None
    if child and child.paused_until and child.paused_until > utcnow():
        from datetime import timezone
        paused_until_ts = int(child.paused_until.replace(tzinfo=timezone.utc).timestamp())
    db.commit()
    return {"server_ts": int(now), "server_ts_ms": int(now * 1000), "clock_skew_sec": skew,
            "clock_suspect": abs(skew) > config.CLOCK_SKEW_WARN_SEC,
            "latest_policy_version": latest.version if latest else 0,
            "wipe_required": any(c["cmd"] == "wipe_data" for c in cmds),
            "paused_until": paused_until_ts,
            "commands": cmds}


@router.post("/commands/{cmd_id}/ack")
def ack_command_http(cmd_id: int, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    """Xác nhận đã thực thi lệnh nhận qua heartbeat (chống chạy lặp lệnh khi WebSocket gián đoạn)."""
    acked = services.ack_command(db, dev.id, cmd_id)
    return {"cmd_id": cmd_id, "acked": acked}


@router.post("/uninstall-verify")
def uninstall_verify(body: UninstallVerifyIn, request: Request, dev: Device = Depends(current_device),
                     db: Session = Depends(get_db)):
    """Quy trình gỡ cài đặt hợp pháp (F4 - Nên có): xác thực mật khẩu phụ huynh, ghi audit + sự kiện gỡ, thu hồi thiết bị."""
    ip = client_ip(request)
    if not login_limiter.allow(ip):
        raise HTTPException(429, "Thử quá nhiều lần, vui lòng đợi 1 phút")
    email = body.email.strip().lower()
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    now = utcnow()
    if user and user.locked_until and user.locked_until > now:
        raise HTTPException(423, "Tài khoản đang bị khóa tạm 15 phút do nhập sai nhiều lần")
    child = db.get(Child, dev.child_id)
    ok = bool(user and verify_password(body.password, user.pw_hash))
    if not ok:
        if user:
            user.failed_count += 1
            if user.failed_count >= config.MAX_FAILED_LOGINS:
                user.locked_until = now + timedelta(minutes=config.LOCK_MINUTES)
                user.failed_count = 0
                services.audit(db, f"user:{user.id}", ip, "login.locked")
            db.commit()
        raise HTTPException(401, "Email hoặc mật khẩu phụ huynh không đúng")
    if user.role not in ("parent", "admin") or (user.role == "parent" and (not child or child.parent_id != user.id)):
        raise HTTPException(403, "Tài khoản này không có quyền gỡ cài đặt thiết bị của trẻ")

    user.failed_count, user.locked_until = 0, None
    dev.revoked = True
    if db.get(RevokedDevice, dev.id) is None:
        db.add(RevokedDevice(device_id=dev.id, reason="legitimate_uninstall"))
    db.add(Event(
        ts=int(time.time()), device_id=dev.id, child_id=dev.child_id,
        type="agent_stop", subject="legitimate_uninstall", duration_sec=0,
        policy_id=None, idempotency_key=f"uninstall-{dev.id}-{int(time.time())}",
    ))
    services.audit(db, f"user:{user.id}", ip, "device.uninstall", dev.child_id,
                   new={"device_id": dev.id, "device_name": dev.name})
    db.commit()
    hub.close(dev.id)
    return {"ok": True, "device_id": dev.id, "message": "Đã xác thực phụ huynh và ghi nhận gỡ cài đặt hợp pháp."}


@router.get("/tasks")
def list_tasks_for_agent(dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    """Trả về danh sách nhiệm vụ thưởng giờ đang mở/chờ duyệt của trẻ (F1 - Có thì tốt)."""
    rows = list(db.execute(
        select(RewardTask)
        .where(RewardTask.child_id == dev.child_id, RewardTask.status.in_(["open", "submitted"]))
        .order_by(RewardTask.id.desc())
        .limit(20)
    ).scalars())
    return {"tasks": [
        {"id": t.id, "title": t.title, "bonus_minutes": t.bonus_minutes, "status": t.status}
        for t in rows
    ]}


@router.post("/tasks/{task_id}/complete")
def complete_task_from_agent(task_id: int, request: Request, dev: Device = Depends(current_device),
                             db: Session = Depends(get_db)):
    """Trẻ báo đã hoàn thành nhiệm vụ để phụ huynh duyệt thưởng giờ."""
    t = db.execute(
        select(RewardTask).where(RewardTask.id == task_id, RewardTask.child_id == dev.child_id)
    ).scalar_one_or_none()
    if t is None:
        raise HTTPException(404, "Không tìm thấy nhiệm vụ")
    if t.status != "open":
        return {"id": t.id, "status": t.status}
    t.status = "submitted"
    t.completed_at = utcnow()
    services.audit(db, f"device:{dev.id}", client_ip(request), "task.submitted", dev.child_id,
                   new={"task_id": t.id, "title": t.title, "bonus_minutes": t.bonus_minutes})
    db.commit()
    return {"id": t.id, "status": t.status}


@router.get("/policy")
def get_policy(dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    child = db.get(Child, dev.child_id)
    p = services.ensure_policy(db, child)
    db.commit()
    doc = services.policy_document(dev.child_id, p)
    return {"policy": doc, "signature": sign_policy(doc, device_key(dev.id)), "alg": "HMAC-SHA256"}


@router.post("/events")
def post_events(batch: EventBatch, dev: Device = Depends(current_device), db: Session = Depends(get_db)):
    rows = []
    for e in batch.events:
        if (e.device_id is not None and e.device_id != dev.id) or \
           (e.child_id is not None and e.child_id != dev.child_id):
            raise HTTPException(400, "device_id/child_id không khớp token")
        rows.append({"ts": e.ts, "device_id": dev.id, "child_id": dev.child_id, "type": e.type,
                     "subject": e.subject, "duration_sec": e.duration_sec, "policy_id": e.policy_id,
                     "idempotency_key": e.idempotency_key, "received_at": utcnow()})
    accepted = 0
    if rows:
        # INSERT ... ON CONFLICT DO NOTHING trên (device_id, idempotency_key):
        # gửi lại cùng lô nhiều lần vẫn KHÔNG cộng trùng duration_sec.
        res = db.execute(sqlite_insert(Event).values(rows)
                         .on_conflict_do_nothing(index_elements=["device_id", "idempotency_key"]))
        accepted = res.rowcount if res.rowcount is not None and res.rowcount >= 0 else len(rows)
    db.commit()
    return {"batch_id": batch.batch_id, "received": len(rows), "accepted": accepted,
            "duplicates": len(rows) - accepted}


@router.post("/extra-time-requests")
def extra_time(body: ExtraTimeIn, request: Request, dev: Device = Depends(current_device),
               db: Session = Depends(get_db)):
    r = ExtraTimeRequest(child_id=dev.child_id, device_id=dev.id, minutes=body.minutes, reason=body.reason)
    db.add(r)
    services.audit(db, f"device:{dev.id}", client_ip(request), "request.extra_time", dev.child_id,
                   new={"minutes": body.minutes, "reason": body.reason})
    db.commit()
    return {"request_id": r.id, "status": r.status}
