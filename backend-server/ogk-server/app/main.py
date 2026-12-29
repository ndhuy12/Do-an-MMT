import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from starlette.middleware.sessions import SessionMiddleware

from . import config
from .db import init_db
from .retention import retention_loop
from .routers import agent_api, web, ws


def _disable_windows_quick_edit() -> None:
    """Tắt QuickEdit Mode của cửa sổ cmd.exe trên Windows để tránh việc bấm nhầm vào
    cửa sổ terminal làm treo toàn bộ tiến trình uvicorn (gây lag/timeout khi truy cập web)."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-10)  # STD_INPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            ENABLE_QUICK_EDIT_MODE = 0x0040
            ENABLE_EXTENDED_FLAGS = 0x0080
            new_mode = (mode.value & ~ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS
            kernel32.SetConsoleMode(handle, new_mode)
    except Exception:
        pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _disable_windows_quick_edit()
    init_db()
    task = asyncio.create_task(retention_loop())      # xóa dữ liệu > 90 ngày mỗi 24h
    yield
    task.cancel()


app = FastAPI(title="OGK-Server", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

# Cookie phiên: HttpOnly (mặc định của Starlette), Secure, SameSite=Lax, hạn 12 giờ (F5)
app.add_middleware(SessionMiddleware, secret_key=config.SECRET_KEY, session_cookie="ogk_session",
                   same_site="lax", https_only=config.COOKIE_SECURE, max_age=config.SESSION_MAX_AGE)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if not request.url.path.startswith("/api"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


app.include_router(web.router)
app.include_router(agent_api.router)
app.include_router(ws.router)
