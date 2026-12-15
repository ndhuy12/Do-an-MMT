"""Dashboard phụ huynh (Jinja2 + HTMX, responsive trên điện thoại)."""
import json
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .. import config, services
from ..config import BASE_DIR
from ..humanize import actor_name, describe, schedule_summary
from ..db import get_db
from ..deps import (client_ip, csrf_protect, current_user, ensure_csrf, get_child_or_404,
                    get_device_or_404, require_writer, visible_children)
from ..models import (AuditLog, Child, Command, DailyUsage, Device, Event, ExtraTimeRequest, PairingCode,
                      RevokedDevice, User, utcnow)
from ..security import (hash_password, login_limiter, new_pairing_code, verify_password)
from ..ws_hub import hub

router = APIRouter()
templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))
DAYS = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "CN"]
_DUMMY_HASH = hash_password("dummy-password-for-timing")
TABS = {"tong-quan", "gio-dung", "loai-noi-dung", "chan", "thiet-bi", "hoat-dong", "cai-dat"}


def _local(dt):
    return dt + timedelta(minutes=config.TZ_OFFSET_MIN)


def _fmt_local(dt, fmt="%H:%M %d/%m"):
    return _local(dt).strftime(fmt) if dt else "—"


def _ago(dt):
    """'vừa xong', '5 phút trước', '2 giờ trước', hoặc ngày giờ."""
    if not dt:
        return "chưa bao giờ"
    sec = int((utcnow() - dt).total_seconds())
    if sec < 90:
        return "vừa xong"
    if sec < 3600:
        return f"{sec // 60} phút trước"
    if sec < 86400:
        return f"{sec // 3600} giờ trước"
    return _fmt_local(dt)


templates.env.filters["localtime"] = _fmt_local
templates.env.filters["ago"] = _ago


def render(request: Request, name: str, status_code: int = 200, **ctx):
    ctx.update(csrf=ensure_csrf(request), config=config, days=DAYS)
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


def redirect(url: str):
    return RedirectResponse(url, status_code=303)


def _snippet(msg: str, ok: bool = True) -> HTMLResponse:
    color = "text-emerald-800 bg-emerald-50 border-emerald-200" if ok else "text-rose-800 bg-rose-50 border-rose-200"
    from html import escape
    return HTMLResponse(f'<div class="{color} border rounded-xl px-3.5 py-2.5 text-sm font-medium">{escape(msg)}</div>')


CMD_LABELS = {
    "lock": "Khóa máy",
    "unlock": "Mở khóa máy",
    "add_time": "Cộng thêm thời gian",
    "wipe_data": "Xóa dữ liệu cục bộ",
}


# ------------------------------------------------------------------ đăng nhập
@router.get("/login")
def login_page(request: Request):
    return render(request, "login.html", error=None, mode="login")


@router.post("/login", dependencies=[Depends(csrf_protect)])
def login(request: Request, email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not login_limiter.allow(ip):
        return render(request, "login.html", status_code=429, mode="login",
                      error="Bạn thử quá nhiều lần. Vui lòng đợi 1 phút.")
    user = db.execute(select(User).where(User.email == email.strip().lower())).scalar_one_or_none()
    now = utcnow()
    if user and user.locked_until and user.locked_until > now:
        verify_password(password, _DUMMY_HASH)
        return render(request, "login.html", status_code=423, mode="login",
                      error="Tài khoản đang bị khóa tạm 15 phút do nhập sai nhiều lần.")
    ok = verify_password(password, user.pw_hash if user else _DUMMY_HASH)
    if not (user and ok):
        if user:
            user.failed_count += 1
            if user.failed_count >= config.MAX_FAILED_LOGINS:
                user.locked_until = now + timedelta(minutes=config.LOCK_MINUTES)
                user.failed_count = 0
                services.audit(db, f"user:{user.id}", ip, "login.locked")
            db.commit()
        return render(request, "login.html", status_code=401, mode="login",
                      error="Email hoặc mật khẩu không đúng.")
    user.failed_count, user.locked_until = 0, None
    services.audit(db, f"user:{user.id}", ip, "login.ok")
    db.commit()
    request.session.clear()                      # chống session fixation
    request.session["uid"] = user.id
    request.session["csrf"] = secrets.token_urlsafe(32)
    return redirect("/")


@router.get("/register")
def register_page(request: Request):
    return render(request, "login.html", error=None, mode="register")


@router.post("/register", dependencies=[Depends(csrf_protect)])
def register(request: Request, email: str = Form(...), password: str = Form(...),
             password2: str = Form(""), db: Session = Depends(get_db)):
    email = email.strip().lower()
    if "@" not in email or len(email) > 255:
        return render(request, "login.html", status_code=400, mode="register",
                      error="Địa chỉ email không hợp lệ.")
    if len(password) < 10:
        return render(request, "login.html", status_code=400, mode="register",
                      error="Mật khẩu quá ngắn — vui lòng nhập ít nhất 10 ký tự.")
    if password != password2:
        return render(request, "login.html", status_code=400, mode="register",
                      error="Hai lần nhập mật khẩu chưa giống nhau. Vui lòng kiểm tra lại.")
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none():
        return render(request, "login.html", status_code=400, mode="register", error="Địa chỉ email này đã được đăng ký.")
    user = User(email=email, pw_hash=hash_password(password), role="parent")
    db.add(user)
    db.flush()
    services.audit(db, f"user:{user.id}", client_ip(request), "user.register")
    db.commit()
    return redirect("/login")


@router.post("/logout", dependencies=[Depends(csrf_protect)])
def logout(request: Request):
    request.session.clear()
    return redirect("/login")


# ------------------------------------------------------------------ tổng quan
@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    children = list(db.execute(visible_children(user).order_by(Child.id)).scalars())
    ids = [c.id for c in children]
    devices = list(db.execute(select(Device).where(Device.child_id.in_(ids), Device.revoked.is_(False))).scalars()) if ids else []
    reqs = list(db.execute(select(ExtraTimeRequest).where(ExtraTimeRequest.child_id.in_(ids),
                ExtraTimeRequest.status == "pending")).scalars()) if ids else []
    by_child = {c.id: [d for d in devices if d.child_id == c.id] for c in children}
    return render(request, "dashboard.html", user=user, children=children, by_child=by_child,
                  reqs=reqs, child_names={c.id: c.name for c in children},
                  online={d.id: hub.is_online(d.id) for d in devices},
                  online_ids=[d.id for d in devices if hub.is_online(d.id)])


@router.post("/children", dependencies=[Depends(csrf_protect)])
def add_child(request: Request, name: str = Form(..., max_length=80),
              user: User = Depends(require_writer), db: Session = Depends(get_db)):
    child = Child(parent_id=user.id, name=name.strip())
    db.add(child)
    db.flush()
    services.ensure_policy(db, child, f"user:{user.id}")
    services.audit(db, f"user:{user.id}", client_ip(request), "child.create", child.id, new={"name": child.name})
    db.commit()
    return redirect(f"/children/{child.id}")


# ------------------------------------------------------------------ trang chi tiết trẻ
@router.get("/children/{child_id}", response_class=HTMLResponse)
def child_page(child_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    child = get_child_or_404(db, user, child_id)
    pol = services.ensure_policy(db, child)
    db.commit()
    body = json.loads(pol.body)
    devices = services.active_devices(db, child.id)
    reqs = list(db.execute(select(ExtraTimeRequest).where(ExtraTimeRequest.child_id == child.id,
                ExtraTimeRequest.status == "pending")).scalars())
    usage = services.daily_usage(db, child.id)
    today_min = max([d.used_sec_today for d in devices] + [0]) // 60
    quota_today = body["quota_min"][(_local(utcnow()).weekday())]
    return render(request, "child.html", user=user, child=child, policy=body, version=pol.version,
                  devices=devices, online={d.id: hub.is_online(d.id) for d in devices}, reqs=reqs,
                  usage=usage, week_minutes=sum(u["minutes"] for u in usage),
                  top_apps=services.top_subjects(db, child.id, "app_stop"),
                  top_domains=services.top_subjects(db, child.id, "domain_query"),
                  can_edit=user.role in ("parent", "admin"),
                  saved=request.query_params.get("saved"), today_min=today_min, quota_today=quota_today,
                  schedule_lines=schedule_summary(body["schedule"]))


@router.post("/children/{child_id}/policy", dependencies=[Depends(csrf_protect)])
def save_policy(child_id: int, request: Request,
                schedule: str = Form(...), quota: list[int] = Form(...),
                cat_education: str = Form("allow"), cat_entertainment: str = Form("limit"),
                cat_social: str = Form("limit"), cat_games: str = Form("limit"),
                cat_inappropriate: str = Form("block"), cat_uncategorized: str = Form("limit"),
                blocked_domains: str = Form(""), blocked_apps: str = Form(""),
                safesearch: str | None = Form(None), auto_close: str | None = Form(None),
                warn_sec: int = Form(60), tab: str = Form("tong-quan"),
                user: User = Depends(require_writer), db: Session = Depends(get_db)):
    child = get_child_or_404(db, user, child_id)
    tab = tab if tab in TABS else "tong-quan"
    try:
        apps = []
        for line in blocked_apps.splitlines():
            if line.strip():
                name, _, sha = line.partition(",")
                apps.append({"name": name.strip(), "sha256": sha.strip()})
        body = {
            "schedule": json.loads(schedule), "quota_min": quota,
            "categories": {"education": cat_education, "entertainment": cat_entertainment,
                           "social": cat_social, "games": cat_games,
                           "inappropriate": cat_inappropriate, "uncategorized": cat_uncategorized},
            "blocked_domains": [d for d in blocked_domains.replace(",", "\n").splitlines()],
            "blocked_apps": apps, "safesearch": safesearch is not None,
            "auto_close": auto_close is not None, "warn_sec": warn_sec,
        }
        p = services.save_policy(db, child, body, f"user:{user.id}", client_ip(request))
    except (ValueError, TypeError) as exc:
        db.rollback()
        raise HTTPException(400, str(exc))
    db.commit()
    services.notify_policy_changed(db, child.id, p.version)   # đẩy ngay qua WebSocket
    return redirect(f"/children/{child.id}?saved={p.version}#{tab}")


# ------------------------------------------------------------------ ghép đôi, lệnh, thu hồi
@router.post("/children/{child_id}/pairing", dependencies=[Depends(csrf_protect)])
def make_pairing_code(child_id: int, request: Request, user: User = Depends(require_writer),
                      db: Session = Depends(get_db)):
    child = get_child_or_404(db, user, child_id)
    code = new_pairing_code()
    db.add(PairingCode(code=code, child_id=child.id, created_by=user.id,
                       expires_at=utcnow() + timedelta(seconds=config.PAIRING_TTL)))
    services.audit(db, f"user:{user.id}", client_ip(request), "pairing.create", child.id)
    db.commit()
    return HTMLResponse(
        f'<div class="p-4 rounded-xl bg-brand-50/70 border border-brand-200">'
        f'<div class="flex flex-wrap items-center gap-3">'
        f'<div class="text-3xl font-mono tracking-widest font-bold text-brand-800" id="pair-code">{code}</div>'
        f'<button type="button" data-copy="{code}" onclick="copyText(this)" '
        f'class="interactive-opt px-3.5 py-1.5 rounded-xl border border-slate-300 bg-white hover:bg-slate-900 hover:text-white hover:border-slate-900 text-sm font-semibold text-slate-700">Sao chép mã</button></div>'
        f'<div class="text-xs text-slate-600 mt-2">Nhập mã này vào ứng dụng OGK trên máy của con. '
        f'Mã chỉ sử dụng 1 lần và tự động hết hạn sau {config.PAIRING_TTL // 60} phút.</div></div>')


@router.post("/children/{child_id}/command", dependencies=[Depends(csrf_protect)])
def send_command(child_id: int, request: Request, type: str = Form(...), minutes: int = Form(0),
                 device_id: int | None = Form(None),
                 user: User = Depends(require_writer), db: Session = Depends(get_db)):
    child = get_child_or_404(db, user, child_id)
    if device_id is not None:
        get_device_or_404(db, user, device_id)
    try:
        cmds = services.create_commands(db, child, type, minutes, f"user:{user.id}", client_ip(request), device_id)
    except ValueError as exc:
        db.rollback()
        return _snippet(str(exc), ok=False)
    db.commit()
    services.dispatch_commands(db, cmds)
    sent = sum(1 for c in cmds if c.delivered_at)
    label = CMD_LABELS.get(type, type)
    return _snippet(f"Đã gửi lệnh «{label}»: {sent}/{len(cmds)} thiết bị nhận ngay, thiết bị còn lại sẽ nhận khi trực tuyến.")


@router.post("/devices/{device_id}/revoke", dependencies=[Depends(csrf_protect)])
def revoke_device(device_id: int, request: Request, user: User = Depends(require_writer),
                  db: Session = Depends(get_db)):
    dev = get_device_or_404(db, user, device_id)
    dev.revoked = True
    if db.get(RevokedDevice, dev.id) is None:
        db.add(RevokedDevice(device_id=dev.id))
    services.audit(db, f"user:{user.id}", client_ip(request), "device.revoke", dev.child_id, new={"device_id": dev.id})
    db.commit()
    hub.close(dev.id)
    return redirect(f"/children/{dev.child_id}")


@router.post("/requests/{req_id}/decision", dependencies=[Depends(csrf_protect)])
def decide_request(req_id: int, request: Request, decision: str = Form(...),
                   user: User = Depends(require_writer), db: Session = Depends(get_db)):
    ids = visible_children(user).with_only_columns(Child.id)
    r = db.execute(select(ExtraTimeRequest).where(ExtraTimeRequest.id == req_id,
                   ExtraTimeRequest.child_id.in_(ids))).scalar_one_or_none()
    if r is None or r.status != "pending" or decision not in ("approve", "deny"):
        raise HTTPException(404, "Không tìm thấy yêu cầu")
    r.status = "approved" if decision == "approve" else "denied"
    cmds = []
    child = db.get(Child, r.child_id)
    if decision == "approve":
        cmds = services.create_commands(db, child, "add_time", r.minutes, f"user:{user.id}",
                                        client_ip(request), r.device_id)
    services.audit(db, f"user:{user.id}", client_ip(request), f"request.{r.status}", r.child_id,
                   new={"request_id": r.id, "minutes": r.minutes})
    db.commit()
    services.dispatch_commands(db, cmds)
    return redirect(f"/children/{r.child_id}")


@router.post("/children/{child_id}/wipe", dependencies=[Depends(csrf_protect)])
def wipe_child_data(child_id: int, request: Request, confirm: str = Form(""),
                    user: User = Depends(require_writer), db: Session = Depends(get_db)):
    """'Xóa toàn bộ dữ liệu của con tôi': xóa sự kiện + thống kê ngày trên Server + ra lệnh Agent xóa cache cục bộ."""
    child = get_child_or_404(db, user, child_id)
    if confirm != "XOA":
        raise HTTPException(400, "Vui lòng nhập chính xác chữ XOA để xác nhận")
    n = db.execute(delete(Event).where(Event.child_id == child.id)).rowcount
    db.execute(delete(DailyUsage).where(DailyUsage.child_id == child.id))
    for dev in db.execute(select(Device).where(Device.child_id == child.id)).scalars():
        dev.used_sec_today = 0
    cmds = services.create_commands(db, child, "wipe_data", 0, f"user:{user.id}", client_ip(request))
    services.audit(db, f"user:{user.id}", client_ip(request), "data.wipe", child.id, new={"events_deleted": n})
    db.commit()
    services.dispatch_commands(db, cmds)
    return redirect(f"/children/{child.id}")


@router.post("/children/{child_id}/viewer", dependencies=[Depends(csrf_protect)])
def create_viewer(child_id: int, request: Request, email: str = Form(...), password: str = Form(...),
                  user: User = Depends(require_writer), db: Session = Depends(get_db)):
    child = get_child_or_404(db, user, child_id)
    email = email.strip().lower()
    if "@" not in email or len(email) > 255:
        raise HTTPException(400, "Địa chỉ email không hợp lệ.")
    if len(password) < 10:
        raise HTTPException(400, "Mật khẩu quá ngắn — vui lòng nhập ít nhất 10 ký tự.")
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none():
        raise HTTPException(400, "Địa chỉ email này đã được đăng ký.")
    v = User(email=email, pw_hash=hash_password(password), role="child_view", parent_id=user.id, child_id=child.id)
    db.add(v)
    services.audit(db, f"user:{user.id}", client_ip(request), "viewer.create", child.id, new={"email": email})
    db.commit()
    return redirect(f"/children/{child.id}")


# ------------------------------------------------------------------ nhật ký (trẻ cũng xem được)
@router.get("/children/{child_id}/audit", response_class=HTMLResponse)
def audit_page(child_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    child = get_child_or_404(db, user, child_id)
    rows = list(db.execute(select(AuditLog).where(AuditLog.child_id == child.id)
                           .order_by(AuditLog.id.desc()).limit(200)).scalars())
    owner = child.parent_id
    users = {u.id: {"email": u.email, "role": u.role} for u in db.execute(
        select(User).where((User.id == owner) | (User.parent_id == owner))).scalars()}
    devices = {d.id: (d.name or f"#{d.id}") for d in db.execute(
        select(Device).where(Device.child_id == child.id)).scalars()}
    today = _local(utcnow()).date()
    groups: list[dict] = []
    for r in rows:
        info = describe(r.action, actor_name(r.actor, users, devices), child.name, r.old_value, r.new_value, devices)
        day = _local(r.ts).date()
        label = "Hôm nay" if day == today else "Hôm qua" if day == today - timedelta(days=1) else day.strftime("%d/%m/%Y")
        if not groups or groups[-1]["label"] != label:
            groups.append({"label": label, "items": []})
        groups[-1]["items"].append({**info, "time": _fmt_local(r.ts, "%H:%M"), "ip": r.ip, "code": r.action})
    return render(request, "audit.html", user=user, child=child, groups=groups, total=len(rows))


@router.get("/api/ui/state")
def ui_dashboard_state(response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Trả về chữ ký trạng thái trang chủ để tự động cập nhật khi có thiết bị ghép đôi / trực tuyến / xin thêm giờ."""
    import hashlib
    response.headers["Cache-Control"] = "no-store"
    children = list(db.execute(visible_children(user).order_by(Child.id)).scalars())
    ids = [c.id for c in children]
    devices = list(db.execute(select(Device).where(Device.child_id.in_(ids), Device.revoked.is_(False))
                              .order_by(Device.id)).scalars()) if ids else []
    reqs = list(db.execute(select(ExtraTimeRequest.id).where(
        ExtraTimeRequest.child_id.in_(ids), ExtraTimeRequest.status == "pending")
        .order_by(ExtraTimeRequest.id)).scalars()) if ids else []
    snapshot = {
        "children": ids,
        "devices": [
            [d.id, d.child_id, d.name, hub.is_online(d.id), d.policy_version, d.used_sec_today // 60]
            for d in devices
        ],
        "reqs": reqs,
    }
    sig = hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode("utf-8")).hexdigest()[:24]
    return {"sig": sig}


@router.get("/api/ui/children/{child_id}/state")
def ui_child_state(child_id: int, response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Trả về chữ ký trạng thái chi tiết của một hồ sơ con (tách phần chính & phần hoạt động)."""
    import hashlib
    response.headers["Cache-Control"] = "no-store"
    child = get_child_or_404(db, user, child_id)
    pol = services.latest_policy(db, child.id)
    devices = services.active_devices(db, child.id)
    reqs = list(db.execute(select(ExtraTimeRequest.id).where(
        ExtraTimeRequest.child_id == child.id, ExtraTimeRequest.status == "pending")
        .order_by(ExtraTimeRequest.id)).scalars())
    dev_sig_data = [
        [d.id, d.name, hub.is_online(d.id), d.policy_version, d.used_sec_today // 60]
        for d in sorted(devices, key=lambda x: x.id)
    ]
    core_data = {
        "policy_version": pol.version if pol else 0,
        "devices": dev_sig_data,
        "reqs": reqs,
    }
    top_apps = services.top_subjects(db, child.id, "app_stop")
    top_domains = services.top_subjects(db, child.id, "domain_query")
    activity_data = {
        "top_apps": [[a["subject"], a["value"]] for a in top_apps],
        "top_domains": [[a["subject"], a["value"]] for a in top_domains],
    }
    return {
        "devices": hashlib.sha256(json.dumps(dev_sig_data, sort_keys=True).encode("utf-8")).hexdigest()[:24],
        "core": hashlib.sha256(json.dumps(core_data, sort_keys=True).encode("utf-8")).hexdigest()[:24],
        "activity": hashlib.sha256(json.dumps(activity_data, sort_keys=True).encode("utf-8")).hexdigest()[:24],
    }


@router.get("/healthz")
def healthz():
    return {"ok": True}
