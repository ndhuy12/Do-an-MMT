import ctypes
from ctypes import wintypes

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
wtsapi32 = ctypes.windll.wtsapi32


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("dwTime", wintypes.DWORD),
    ]


def get_user_idle_seconds() -> float:
    """
    Chạy ở phía Tray UI (User Session).
    Trả về số giây kể từ lần thao tác chuột/bàn phím cuối cùng.
    Xử lý tràn số 32-bit của GetTickCount sau 49.7 ngày bằng mặt nạ 0xFFFFFFFF.
    """
    lii = LASTINPUTINFO()
    lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
    if not user32.GetLastInputInfo(ctypes.byref(lii)):
        return 0.0

    current_tick = kernel32.GetTickCount()
    elapsed_ms = (current_tick - lii.dwTime) & 0xFFFFFFFF
    return elapsed_ms / 1000.0


def get_active_console_session_id() -> int:
    """Chạy ở phía Windows Service: trả về ID phiên console đang mở (0xFFFFFFFF nếu không có)."""
    return int(kernel32.WTSGetActiveConsoleSessionId())


def is_console_session_active() -> bool:
    """
    Kiểm tra có phiên người dùng đang hoạt động hay không (phân biệt màn hình chưa đăng nhập).
    Dùng WTSConnectState = 8; WTSActive = 0.
    """
    session_id = get_active_console_session_id()
    if session_id == 0xFFFFFFFF:
        return False

    pp_buffer = ctypes.c_void_p()
    bytes_returned = wintypes.DWORD()
    WTS_CONNECT_STATE = 8

    ok = wtsapi32.WTSQuerySessionInformationW(
        0,  # WTS_CURRENT_SERVER_HANDLE
        session_id,
        WTS_CONNECT_STATE,
        ctypes.byref(pp_buffer),
        ctypes.byref(bytes_returned),
    )
    if not ok:
        return False

    try:
        state = ctypes.cast(pp_buffer, ctypes.POINTER(ctypes.c_int)).contents.value
        return state == 0  # WTSActive
    finally:
        wtsapi32.WTSFreeMemory(pp_buffer)


def lock_active_user_session() -> bool:
    """Khóa màn hình phiên người dùng đang hoạt động (từ cả LocalSystem Service lẫn console).
    Dùng WTSDisconnectSession đưa phiên đang mở về màn hình khóa Windows mà không làm mất bài đang làm."""
    session_id = get_active_console_session_id()
    if session_id != 0xFFFFFFFF:
        try:
            if wtsapi32.WTSDisconnectSession(0, session_id, False):
                return True
        except Exception:
            pass
    try:
        return bool(user32.LockWorkStation())
    except Exception:
        return False


def get_foreground_process_name() -> str:
    """Chạy ở phía Tray UI (User Session): trả về tên tệp .exe của cửa sổ đang hoạt động."""
    try:
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return ""
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return ""
        import psutil
        return (psutil.Process(pid.value).name() or "").strip()
    except Exception:
        return ""