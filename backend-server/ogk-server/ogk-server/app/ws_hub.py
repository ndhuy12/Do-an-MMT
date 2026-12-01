"""Quản lý các kết nối WebSocket của Agent. Các endpoint HTTP đồng bộ (chạy trong threadpool)
gọi push() để đẩy lệnh xuống vòng lặp asyncio một cách an toàn giữa các luồng."""
import asyncio
import threading

from fastapi import WebSocket


class Hub:
    def __init__(self):
        self._conns: dict[int, tuple[WebSocket, asyncio.AbstractEventLoop]] = {}
        self._lock = threading.Lock()

    def register(self, device_id: int, ws: WebSocket, loop: asyncio.AbstractEventLoop):
        with self._lock:
            old = self._conns.get(device_id)
            self._conns[device_id] = (ws, loop)
        return old

    def unregister(self, device_id: int, ws: WebSocket):
        with self._lock:
            cur = self._conns.get(device_id)
            if cur and cur[0] is ws:
                del self._conns[device_id]

    def is_online(self, device_id: int) -> bool:
        return device_id in self._conns

    def push(self, device_id: int, message: dict, timeout: float = 2.0) -> bool:
        """Gọi từ luồng thường (threadpool). Trả về True nếu đã gửi xuống Agent."""
        with self._lock:
            entry = self._conns.get(device_id)
        if not entry:
            return False
        ws, loop = entry
        try:
            fut = asyncio.run_coroutine_threadsafe(ws.send_json(message), loop)
            fut.result(timeout)
            return True
        except Exception:
            return False

    def close(self, device_id: int, code: int = 4001):
        with self._lock:
            entry = self._conns.get(device_id)
        if entry:
            ws, loop = entry
            asyncio.run_coroutine_threadsafe(ws.close(code=code), loop)


hub = Hub()
