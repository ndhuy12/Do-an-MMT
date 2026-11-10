"""Phụ thuộc dùng chung: phiên đăng nhập, CSRF, RBAC chống IDOR, xác thực thiết bị."""
import hmac
import secrets

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from .db import get_db
from .models import Child, Device, RevokedDevice, User
from .security import verify_access_token


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# ------------------------------------------------------------------ CSRF
def ensure_csrf(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        request.session["csrf"] = tok
    return tok


async def csrf_protect(request: Request):
    """Mọi request thay đổi dữ liệu phải gửi token trùng với token trong phiên
    (header X-CSRF-Token cho HTMX/fetch, hoặc trường ẩn csrf_token cho form)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    expected = request.session.get("csrf")
    sent = request.headers.get("x-csrf-token")
    if not sent:
        form = await request.form()
        sent = form.get("csrf_token")
    if not expected or not sent or not hmac.compare_digest(expected, str(sent)):
        raise HTTPException(status_code=403, detail="CSRF token không hợp lệ")


# ------------------------------------------------------------------ người dùng + RBAC
def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if not user:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user


def owner_id(user: User) -> int:
    """Chủ sở hữu dữ liệu: parent/admin là chính họ, child_view thuộc về phụ huynh của trẻ."""
    return user.parent_id if user.role == "child_view" else user.id


def visible_children(user: User) -> Select:
    """TRUY VẤN GỐC cho mọi truy cập dữ liệu trẻ: đã lọc theo quyền sở hữu.
    Mọi bảng con (thiết bị, sự kiện, lệnh...) phải đi qua tập này."""
    q = select(Child)
    if user.role == "admin":
        return q
    q = q.where(Child.parent_id == owner_id(user))
    if user.role == "child_view":
        q = q.where(Child.id == user.child_id)
    return q


def get_child_or_404(db: Session, user: User, child_id: int) -> Child:
    child = db.execute(visible_children(user).where(Child.id == child_id)).scalar_one_or_none()
    if child is None:   # 404 chung cho cả 'không tồn tại' và 'không phải của bạn' -> không lộ ID
        raise HTTPException(status_code=404, detail="Không tìm thấy")
    return child


def get_device_or_404(db: Session, user: User, device_id: int) -> Device:
    ids = visible_children(user).with_only_columns(Child.id)
    dev = db.execute(select(Device).where(Device.id == device_id, Device.child_id.in_(ids))).scalar_one_or_none()
    if dev is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy")
    return dev


def require_writer(user: User = Depends(current_user)) -> User:
    if user.role not in ("parent", "admin"):
        raise HTTPException(status_code=403, detail="Tài khoản chỉ có quyền xem")
    return user


# ------------------------------------------------------------------ xác thực thiết bị (Agent)
def authenticate_token(db: Session, token: str | None) -> Device | None:
    payload = verify_access_token(token or "")
    if not payload:
        return None
    dev = db.get(Device, payload["sub"])
    if dev is None or dev.revoked or db.get(RevokedDevice, dev.id) is not None:
        return None
    return dev


def current_device(authorization: str | None = Header(default=None),
                   db: Session = Depends(get_db)) -> Device:
    token = authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None
    dev = authenticate_token(db, token)
    if dev is None:
        raise HTTPException(status_code=401, detail="Token không hợp lệ hoặc thiết bị đã bị thu hồi")
    return dev
