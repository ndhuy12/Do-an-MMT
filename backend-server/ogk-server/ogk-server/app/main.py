import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from starlette.middleware.sessions import SessionMiddleware

from . import config
from .db import init_db
from .retention import retention_loop
from .routers import agent_api, web, ws


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    task = asyncio.create_task(retention_loop())      # xóa dữ liệu > 90 ngày mỗi 24h
    yield
    task.cancel()


app = FastAPI(title="OGK-Server", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

# Cookie phiên: HttpOnly (mặc định của Starlette), Secure, SameSite=Lax
app.add_middleware(SessionMiddleware, secret_key=config.SECRET_KEY, session_cookie="ogk_session",
                   same_site="lax", https_only=config.COOKIE_SECURE, max_age=8 * 3600)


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
