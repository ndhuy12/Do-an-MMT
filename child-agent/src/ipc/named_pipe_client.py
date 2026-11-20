import json
import struct
from typing import Any

import pywintypes
import win32file
import win32pipe

from ipc.ipc_pipe import MAX_MSG_BYTES, PIPE_NAME


class NamedPipeIPCClient:
    """Client IPC phía Tray UI dùng giao thức Framing 4-byte Big-Endian + JSON."""

    def __init__(self, local_token: str, pipe_name: str = PIPE_NAME, timeout_ms: int = 2000) -> None:
        self._token = local_token
        self._pipe_name = pipe_name
        self._timeout_ms = timeout_ms

    def send_request(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        req = {
            "token": self._token,
            "action": action,
            "payload": payload or {},
        }
        raw = json.dumps(req, separators=(",", ":")).encode("utf-8")
        if len(raw) > MAX_MSG_BYTES:
            raise ValueError("Payload vượt quá kích thước cho phép.")

        win32pipe.WaitNamedPipe(self._pipe_name, self._timeout_ms)
        handle = win32file.CreateFile(
            self._pipe_name,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0,
            None,
            win32file.OPEN_EXISTING,
            0,
            None,
        )
        try:
            frame = struct.pack(">I", len(raw)) + raw
            win32file.WriteFile(handle, frame)

            _, header = win32file.ReadFile(handle, 4)
            (length,) = struct.unpack(">I", header)
            if length == 0 or length > MAX_MSG_BYTES:
                raise ValueError(f"Độ dài phản hồi IPC không hợp lệ: {length}")

            _, body = win32file.ReadFile(handle, length)
            return json.loads(body.decode("utf-8"))
        finally:
            try:
                win32file.CloseHandle(handle)
            except pywintypes.error:
                pass