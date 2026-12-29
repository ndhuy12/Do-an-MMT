import hmac
import json
import struct
import threading
import time
from typing import Any, Callable, Optional

try:
    import win32con
    import win32file
    import win32pipe
    import win32security
    import pywintypes
except ImportError:
    win32con = win32file = win32pipe = win32security = pywintypes = None


PIPE_NAME = r"\\.\pipe\OGK_Agent_IPC_v1"
MAX_MSG_BYTES = 65536


def _build_pipe_security_attributes():
    """Tạo Security Descriptor: SYSTEM/Administrators Full Control, Authenticated Users chỉ Read/Write Pipe."""
    sd = win32security.SECURITY_DESCRIPTOR()
    dacl = win32security.ACL()

    sid_system = win32security.ConvertStringSidToSid("S-1-5-18")
    sid_admins = win32security.ConvertStringSidToSid("S-1-5-32-544")
    sid_auth_users = win32security.ConvertStringSidToSid("S-1-5-11")

    # SYSTEM và Administrators toàn quyền; User phiên đăng nhập chỉ được đọc/ghi dữ liệu trên pipe
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, sid_system)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, sid_admins)
    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        win32file.GENERIC_READ | win32file.GENERIC_WRITE,
        sid_auth_users,
    )
    sd.SetSecurityDescriptorDacl(1, dacl, 0)

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    return sa


class AntiStalkerwareWatchdog:
    """Đảm bảo nguyên tắc minh bạch: không thấy Tray UI -> Agent buộc phải tạm dừng."""

    def __init__(self, timeout_sec: float = 30.0, mono_fn=time.monotonic) -> None:
        self._timeout = timeout_sec
        self._mono = mono_fn
        self._last_visible_ack: float = self._mono()
        self._lock = threading.Lock()

    def record_tray_ack(self, icon_visible: bool) -> None:
        if icon_visible:
            with self._lock:
                self._last_visible_ack = self._mono()

    def is_monitoring_permitted(self, has_active_user_session: bool) -> bool:
        # Khi màn hình đang khóa hoặc không có user đăng nhập, không yêu cầu Tray UI
        if not has_active_user_session:
            with self._lock:
                self._last_visible_ack = self._mono()
            return True

        with self._lock:
            return (self._mono() - self._last_visible_ack) <= self._timeout


class NamedPipeIPCServer:
    """Server IPC chạy trong Windows Service giao tiếp với Tray UI bằng Framing 4-byte."""

    def __init__(
        self,
        local_token: str,
        on_request: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        self._token = local_token
        self._on_request = on_request
        self._stop_event = threading.Event()

    def _read_framed_json(self, handle) -> dict[str, Any]:
        _, header = win32file.ReadFile(handle, 4)
        (length,) = struct.unpack(">I", header)
        if length == 0 or length > MAX_MSG_BYTES:
            raise ValueError(f"Kích thước gói tin IPC bất thường: {length} bytes")
        _, body = win32file.ReadFile(handle, length)
        return json.loads(body.decode("utf-8"))

    def _write_framed_json(self, handle, payload: dict[str, Any]) -> None:
     raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
     frame = struct.pack(">I", len(raw)) + raw
     win32file.WriteFile(handle, frame)
     win32file.FlushFileBuffers(handle)

    def serve_forever(self) -> None:
     if win32pipe is None:
         raise RuntimeError("NamedPipeIPCServer chỉ chạy trên Windows với pywin32.")

     sa = _build_pipe_security_attributes()
     while not self._stop_event.is_set():
         try:
             handle = win32pipe.CreateNamedPipe(
                 PIPE_NAME,
                 win32pipe.PIPE_ACCESS_DUPLEX,
                 win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
                 win32pipe.PIPE_UNLIMITED_INSTANCES,
                 MAX_MSG_BYTES,
                 MAX_MSG_BYTES,
                 5000,
                 sa,
             )
         except Exception:
             # Không để luồng IPC chết hẳn (Tray sẽ mất kết nối vĩnh viễn) -> thử lại
             time.sleep(1.0)
             continue
         try:
             win32pipe.ConnectNamedPipe(handle, None)
         except pywintypes.error as exc:
             # 535 = ERROR_PIPE_CONNECTED (client đã nối trước khi gọi ConnectNamedPipe)
             if exc.winerror != 535:
                 try:
                     win32file.CloseHandle(handle)
                 except Exception:
                     pass
                 continue
         # Xử lý mỗi kết nối trên luồng riêng và tạo NGAY instance pipe kế tiếp:
         # - yêu cầu chậm (vd. 'unlock_request' gọi lên Server) không chặn nhịp tim của Tray;
         # - không còn khoảng trống "không có instance nào" khiến client nhận lỗi FILE_NOT_FOUND/PIPE_BUSY.
         threading.Thread(target=self._serve_one, args=(handle,), daemon=True).start()

    def _serve_one(self, handle) -> None:
        try:
            req = self._read_framed_json(handle)

            # Xác thực token cục bộ bằng constant-time comparison chống timing attack
            client_token = str(req.get("token", ""))
            if not hmac.compare_digest(client_token, self._token):
                self._write_framed_json(handle, {"ok": False, "error": "unauthorized"})
                return

            resp = self._on_request(req)
            self._write_framed_json(handle, {"ok": True, "data": resp})
        except Exception as exc:
            # Không để lỗi client hoặc lỗi xử lý nội bộ làm sập luồng IPC
            try:
                self._write_framed_json(handle, {"ok": False, "error": str(exc)})
            except Exception:
                pass
        finally:
            try:
                win32pipe.DisconnectNamedPipe(handle)
            except Exception:
                pass
            try:
                win32file.CloseHandle(handle)
            except Exception:
                pass

    def stop(self) -> None:
        self._stop_event.set()