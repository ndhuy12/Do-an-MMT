"""API cho OGK-Agent (HTTPS, Bearer access token 15 phút)."""
import json
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from .. import config, services
from ..db import get_db
from ..deps import client_ip, current_device
from ..models import Child, Device, Event, ExtraTimeRequest, PairingCode, utcnow
from ..security import (create_access_token, device_key, enroll_limiter, hash_token,
                        new_refresh_token, sign_policy)

router = APIRouter(prefix="/api/v1", tags=["agent"])

EVENT_TYPES = Literal["app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
                      "screen_time", "lock", "unlock", "clock_tamper", "tray_hidden", "agent_stop"]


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


def _tokens(db: Session, dev: Device) -> dict:
    access, ttl = create_access_token(dev.id, dev.child_id)
    refresh = new_refresh_token()
    dev.refresh_hash = hash_token(refresh)
    return {"access_token": access, "refresh_token": refresh, "expires_in": ttl, "token_type": "Bearer"}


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
    dev = Device(child_id=row.child_id, name=body.device_name, fingerprint=body.fingerprint,
                 refresh_hash="", last_seen=now)
    db.add(dev)
    db.flush()
    toks = _tokens(db, dev)
    child = db.get(Child, row.child_id)
    pol = services.ensure_policy(db, child)
    services.audit(db, f"device:{dev.id}", ip, "device.enroll", child.id,
                   new={"device_id": dev.id, "name": body.device_name})
    db.commit()
    return {"device_id": dev.id, "child_id": child.id, "hmac_key": device_key(dev.id).hex(),
            "policy_version": pol.version, **toks}


@router.post("/token/refresh")
def refresh(body: RefreshIn, db: Session = Depends(get_db)):
    from ..models import RevokedDevice
    dev = db.execute(select(Device).where(Device.refresh_hash == hash_token(body.refresh_token))).scalar_one_or_none()
    if dev is None or dev.revoked or db.get(RevokedDevice, dev.id):
        raise HTTPException(401, "Refresh token không hợp lệ")
    toks = _tokens(db, dev)            # xoay vòng: refresh token cũ mất hiệu lực ngay
    db.commit()
    return toks


@router.post("/heartbeat")
def heartbeat(body: HeartbeatIn, request: Request, dev: Device = Depends(current_device),
              db: Session = Depends(get_db)):
    now = time.time()
    skew = int(body.agent_ts - now)
    dev.last_seen = utcnow()
    dev.policy_version = body.policy_version
    dev.used_sec_today = body.used_sec_today
    dev.agent_status = body.status
    latest = services.latest_policy(db, dev.child_id)
    if abs(skew) > config.CLOCK_SKEW_WARN_SEC:
        services.audit(db, f"device:{dev.id}", client_ip(request), "clock.skew", dev.child_id,
                       new={"skew_sec": skew, "agent_ts": body.agent_ts, "monotonic_ms": body.monotonic_ms})
    cmds = services.pending_commands(db, dev.id)
    db.commit()
    return {"server_ts": int(now), "server_ts_ms": int(now * 1000), "clock_skew_sec": skew,
            "clock_suspect": abs(skew) > config.CLOCK_SKEW_WARN_SEC,
            "latest_policy_version": latest.version if latest else 0, "commands": cmds}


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
