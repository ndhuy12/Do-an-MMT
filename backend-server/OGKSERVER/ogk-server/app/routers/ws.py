"""Kênh WebSocket đẩy lệnh khẩn xuống Agent (mục tiêu < 5 giây).
Agent kết nối: wss://host/ws/agent  với header  Authorization: Bearer <access_token>
(hoặc ?token=... cho client không đặt được header)."""
import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool

from .. import services
from ..db import SessionLocal
from ..deps import authenticate_token
from ..ws_hub import hub

router = APIRouter()


def _auth(token):
    with SessionLocal() as db:
        dev = authenticate_token(db, token)
        return (dev.id, dev.child_id) if dev else None


def _pending(device_id):
    with SessionLocal() as db:
        return services.pending_commands(db, device_id)


def _ack(device_id, cmd_id):
    with SessionLocal() as db:
        return services.ack_command(db, device_id, cmd_id)


@router.websocket("/ws/agent")
async def agent_ws(ws: WebSocket):
    auth = ws.headers.get("authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ws.query_params.get("token")
    info = await run_in_threadpool(_auth, token)
    if info is None:
        await ws.close(code=4401)
        return
    device_id, _child_id = info
    await ws.accept()
    old = hub.register(device_id, ws, asyncio.get_running_loop())
    if old:                                   # chỉ giữ 1 kết nối / thiết bị
        try:
            await old[0].close(code=4000)
        except Exception:
            pass
    try:
        for cmd in await run_in_threadpool(_pending, device_id):   # lệnh tồn đọng khi vừa kết nối
            await ws.send_json(cmd)
        while True:
            msg = await ws.receive_json()
            kind = msg.get("type")
            if kind == "ack":
                await run_in_threadpool(_ack, device_id, int(msg.get("cmd_id", 0)))
            elif kind == "ping":
                await ws.send_json({"type": "pong"})
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        hub.unregister(device_id, ws)
