import ctypes
from ctypes import wintypes

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
wtsapi32 = ctypes.windll.wtsapi32

# Khai báo kiểu rõ ràng cho Win64 (tránh cắt cụt con trỏ/HANDLE 64-bit sang c_int 32-bit)
user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
user32.OpenInputDesktop.restype = wintypes.HANDLE
user32.CloseDesktop.argtypes = [wintypes.HANDLE]
user32.CloseDesktop.restype = wintypes.BOOL
user32.GetUserObjectInformationW.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
user32.GetUserObjectInformationW.restype = wintypes.BOOL
user32.GetForegroundWindow.restype = wintypes.HWND
wtsapi32.WTSQuerySessionInformationW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
    ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
]
wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
wtsapi32.WTSFreeMemory.restype = None
wtsapi32.WTSDisconnectSession.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL]
wtsapi32.WTSDisconnectSession.restype = wintypes.BOOL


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


def _is_session_locked_wts(session_id: int) -> bool:
    """Kiểm tra trạng thái khóa màn hình (Win+L) qua WTS_SESSION_INFO_EX (InfoClass=25).
    Trên Windows 8/10/11: SessionFlags == 0 (WTS_SESSIONSTATE_LOCK) là đang khóa, 1 là mở khóa."""
    pp_buffer = ctypes.c_void_p()
    bytes_returned = wintypes.DWORD()
    WTS_SESSION_INFO_EX = 25
    ok = wtsapi32.WTSQuerySessionInformationW(
        0,
        session_id,
        WTS_SESSION_INFO_EX,
        ctypes.byref(pp_buffer),
        ctypes.byref(bytes_returned),
    )
    if not ok or not pp_buffer.value:
        return False
    try:
        # Cấu trúc WTSINFOEXW trên Win64 (WTSINFOEX_LEVEL1_W có trường LARGE_INTEGER căn lề 8 byte):
        # offset 0: DWORD Level, offset 4: padding 4B, offset 8: ULONG SessionId,
        # offset 12: DWORD SessionState, offset 16: LONG SessionFlags (0=LOCKED, 1=UNLOCKED trên Win 8/10/11)
        if bytes_returned.value >= 20:
            level = ctypes.cast(pp_buffer, ctypes.POINTER(wintypes.DWORD)).contents.value
            if level == 1:
                sid_at_8 = ctypes.cast(pp_buffer.value + 8, ctypes.POINTER(wintypes.DWORD)).contents.value
                flags_offset = 16 if sid_at_8 == session_id else 12
                flags_ptr = ctypes.cast(pp_buffer.value + flags_offset, ctypes.POINTER(ctypes.c_long))
                session_flags = int(flags_ptr.contents.value)
                return session_flags == 0  # WTS_SESSIONSTATE_LOCK trên Win 8/10/11
        return False
    except Exception:
        return False
    finally:
        wtsapi32.WTSFreeMemory(pp_buffer)


def is_console_session_active() -> bool:
    """
    Kiểm tra có phiên người dùng đang hoạt động VÀ màn hình không bị khóa (kể cả Win+L).
    Dùng WTSConnectState = 8 (WTSActive = 0) kết hợp WTSSessionInfoEx = 25.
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
        if state != 0:  # WTSActive
            return False
    finally:
        wtsapi32.WTSFreeMemory(pp_buffer)

    return not _is_session_locked_wts(session_id)


def is_desktop_locked() -> bool:
    """Chạy ở phía Tray UI (User Session): chỉ trả về True khi chắc chắn đang ở màn hình khóa (Win+L).
    Tránh dương tính giả trên tài khoản Standard User bị hạn chế quyền DESKTOP_SWITCHDESKTOP."""
    try:
        fg = get_foreground_process_name().lower()
        if fg in ("lockapp.exe", "logonui.exe"):
            return True
        DESKTOP_READOBJECTS = 0x0001
        hdesk = user32.OpenInputDesktop(0, False, DESKTOP_READOBJECTS)
        if not hdesk:
            # Chỉ coi là đang khóa nếu WTS cũng xác nhận phiên không còn hoạt động/đã khóa
            return not is_console_session_active()
        try:
            buf = ctypes.create_unicode_buffer(256)
            needed = wintypes.DWORD(0)
            UOI_NAME = 2
            if user32.GetUserObjectInformationW(hdesk, UOI_NAME, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
                name = buf.value.strip().lower()
                if name and name != "default":
                    return True
        finally:
            user32.CloseDesktop(hdesk)
        return False
    except Exception:
        return False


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