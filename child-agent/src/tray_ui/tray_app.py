import ctypes
import io
import logging
import os
import queue
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

# Tự động thêm thư mục child-agent/src vào sys.path để chạy ổn định ở mọi thư mục làm việc / Startup
SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

# Khi chạy bằng pythonw.exe, sys.stdout / sys.stderr có thể là None gây lỗi ngầm khi thư viện ghi log
if sys.stdout is None:
    sys.stdout = io.StringIO()
if sys.stderr is None:
    sys.stderr = io.StringIO()

import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

import pystray
from PIL import Image, ImageDraw

from ipc.named_pipe_client import NamedPipeIPCClient
from timekeeping.win32_idle_session import get_user_idle_seconds


PROGRAM_DATA_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "OGK"
IPC_TOKEN_PATH = PROGRAM_DATA_DIR / "ipc_token.txt"
SINGLETON_MUTEX_NAME = r"Local\OGK_TrayApp_Singleton_v1"
ERROR_ALREADY_EXISTS = 183


def _get_log_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or str(Path.home()))
    log_dir = base / "OGK"
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        return log_dir / "tray_app.log"
    except OSError:
        return Path(os.environ.get("TEMP", ".")) / "ogk_tray_app.log"


logger = logging.getLogger("ogk.tray_app")
if not logger.handlers:
    try:
        _fh = logging.FileHandler(_get_log_path(), encoding="utf-8")
        _fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(_fh)
        logger.setLevel(logging.INFO)
    except OSError:
        logger.addHandler(logging.NullHandler())


def _acquire_singleton_mutex():
    """Đảm bảo chỉ có 1 tiến trình Tray App chạy trong mỗi phiên người dùng."""
    if os.name != "nt":
        return object()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, SINGLETON_MUTEX_NAME)
    if not handle:
        return object()
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return None
    return handle


def _create_tray_icon_image(color: str = "#2563EB") -> Image.Image:
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((6, 6, 58, 58), fill=color, outline="#FFFFFF", width=4)
    draw.rectangle((29, 18, 35, 36), fill="#FFFFFF")
    draw.rectangle((29, 32, 46, 38), fill="#FFFFFF")
    return img


def _format_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h} giờ {m:02d} phút"
    return f"{m} phút {s:02d} giây"


def load_local_ipc_token(strict: bool = False) -> str:
    """Đọc token IPC cục bộ. Khi strict=False, trả về chuỗi rỗng nếu dịch vụ chưa kịp tạo file."""
    try:
        if IPC_TOKEN_PATH.exists():
            return IPC_TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError as exc:
        logger.warning("Chưa đọc được tệp token IPC (%s): %s", IPC_TOKEN_PATH, exc)
        if strict:
            raise
        return ""

    if strict:
        raise FileNotFoundError(
            f"Không tìm thấy tệp token IPC tại {IPC_TOKEN_PATH}. Hãy chạy Setup-OGK.bat hoặc install_service.ps1 trước."
        )
    return ""


class OGKTrayApp:
    """Giao diện khay hệ thống chạy dưới quyền người dùng của trẻ."""

    def __init__(self, ipc_client: NamedPipeIPCClient) -> None:
        self.ipc = ipc_client
        self.ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.stop_event = threading.Event()
        self.remaining_sec: int = 0
        self.service_connected: bool = False

        self.root = tk.Tk()
        self.root.withdraw()  # Ẩn cửa sổ gốc, chỉ hiện cửa sổ con khi cần
        try:
            self.root.attributes("-topmost", True)
        except tk.TclError:
            pass

        self.icon = pystray.Icon(
            "OGK-Agent",
            _create_tray_icon_image(),
            title="OGK - Đang kết nối...",
            menu=pystray.Menu(
                pystray.MenuItem(
                    lambda item: (
                        f"Thời gian còn lại: {_format_duration(self.remaining_sec)}"
                        if self.service_connected
                        else "Đang chờ kết nối dịch vụ OGK..."
                    ),
                    None,
                    enabled=False,
                ),
                pystray.MenuItem("Hôm nay em đã dùng gì?", self._on_open_transparency),
                pystray.MenuItem("Xin thêm giờ", self._on_request_extra_time),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Trạng thái đồng hành (Minh bạch)", self._on_show_about),
            ),
        )

    def _refresh_ipc_token_if_needed(self, force: bool = False) -> bool:
        current = getattr(self.ipc, "_token", "")
        if current and not force:
            return True
        new_token = load_local_ipc_token(strict=False)
        if new_token:
            self.ipc._token = new_token
            return True
        return bool(current)

    def _send_ipc(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._refresh_ipc_token_if_needed(force=False):
            raise FileNotFoundError(f"Chưa tìm thấy token IPC tại {IPC_TOKEN_PATH}")
        resp = self.ipc.send_request(action, payload)
        if not resp.get("ok") and resp.get("error") == "unauthorized":
            if self._refresh_ipc_token_if_needed(force=True):
                resp = self.ipc.send_request(action, payload)
        return resp

    def _on_open_transparency(self, icon, item) -> None:
        self.ui_queue.put(("open_transparency", None))

    def _on_request_extra_time(self, icon, item) -> None:
        self.ui_queue.put(("request_extra_time", None))

    def _on_show_about(self, icon, item) -> None:
        self.ui_queue.put(("show_about", None))

    def _heartbeat_loop(self) -> None:
        """Gửi nhịp tim IPC mỗi 5 giây báo idle_sec và xác nhận icon_visible=True."""
        # Chờ ngắn để luồng pystray kịp đăng ký biểu tượng lên khay hệ thống Windows
        self.stop_event.wait(0.5)
        while not self.stop_event.is_set():
            if not self.icon.visible:
                try:
                    self.icon.visible = True
                except Exception:
                    pass

            idle_sec = get_user_idle_seconds()
            prev_state = (self.service_connected, self.remaining_sec)
            try:
                resp = self._send_ipc(
                    "tray_heartbeat",
                    {
                        "idle_sec": round(idle_sec, 1),
                        "icon_visible": bool(self.icon.visible),
                    },
                )
                if resp.get("ok"):
                    data = resp.get("data", {})
                    self.service_connected = True
                    self.remaining_sec = int(data.get("remaining_sec", 0))
                    self.icon.title = f"OGK - Còn lại: {_format_duration(self.remaining_sec)}"

                    # Nếu Service đẩy thông báo cảnh báo hoặc lý do chặn -> bật popup
                    for notice in data.get("pending_notices", []):
                        self.ui_queue.put(("block_notice", notice))
                else:
                    self.service_connected = False
                    self.icon.title = "OGK - Đang chờ xác thực dịch vụ..."
            except Exception:
                self.service_connected = False
                self.icon.title = "OGK - Đang chờ kết nối dịch vụ..."

            if (self.service_connected, self.remaining_sec) != prev_state:
                try:
                    self.icon.update_menu()
                except Exception:
                    pass

            self.stop_event.wait(5.0)

    def _poll_ui_queue(self) -> None:
        while not self.ui_queue.empty():
            kind, payload = self.ui_queue.get_nowait()
            if kind == "open_transparency":
                self._show_transparency_window()
            elif kind == "request_extra_time":
                self._show_extra_time_dialog()
            elif kind == "block_notice":
                self._show_block_notice(payload)
            elif kind == "show_about":
                messagebox.showinfo(
                    "OGK — Công cụ đồng hành",
                    "Ứng dụng đang hoạt động công khai để hỗ trợ em quản lý thời gian học tập "
                    "và lướt web an toàn. Em có thể xem toàn bộ nhật ký của mình bất cứ lúc nào.",
                    parent=self.root,
                )

        if not self.stop_event.is_set():
            self.root.after(200, self._poll_ui_queue)

    def _show_block_notice(self, notice: dict[str, Any]) -> None:
        """Cửa sổ giải thích lý do khi bị chặn ứng dụng/website (không chặn im lặng)."""
        title = notice.get("title", "Thông báo từ OGK")
        subject = notice.get("subject", "")
        reason = notice.get("reason", "Nội dung nằm ngoài danh sách cho phép hiện tại.")
        messagebox.showwarning(
            title,
            f"Mục bị tạm dừng: {subject}\n\nLý do: {reason}\n\n"
            "Nếu em cần dùng cho việc học, hãy bấm 'Xin thêm giờ' hoặc nhờ phụ huynh mở khóa.",
            parent=self.root,
        )

    def _show_extra_time_dialog(self) -> None:
        minutes = simpledialog.askinteger(
            "Xin thêm giờ",
            "Em muốn xin thêm bao nhiêu phút? (5 - 60 phút):",
            minvalue=5,
            maxvalue=60,
            initialvalue=15,
            parent=self.root,
        )
        if minutes is None:
            return
        reason = simpledialog.askstring(
            "Lý do xin thêm giờ",
            "Nhắn cho ba mẹ biết em cần thêm giờ để làm gì nhé:",
            parent=self.root,
        )
        if not reason:
            return

        try:
            resp = self._send_ipc(
                "unlock_request",
                {"minutes": minutes, "reason": reason.strip()[:200]},
            )
            if resp.get("ok"):
                messagebox.showinfo(
                    "Đã gửi yêu cầu",
                    f"Đã gửi yêu cầu xin thêm {minutes} phút tới phụ huynh.",
                    parent=self.root,
                )
            else:
                messagebox.showerror("Chưa gửi được", f"Lỗi: {resp.get('error')}", parent=self.root)
        except Exception as exc:
            messagebox.showerror(
                "Lỗi kết nối",
                f"Không kết nối được tới OGK Service: {exc}",
                parent=self.root,
            )

    def _show_transparency_window(self) -> None:
        """Màn hình 'Hôm nay em đã dùng gì' bằng ngôn ngữ đơn giản cho trẻ."""
        win = tk.Toplevel(self.root)
        win.title("Hôm nay em đã dùng gì?")
        win.geometry("460x360")
        win.attributes("-topmost", True)

        summary: dict[str, Any] = {"used_sec": 0, "remaining_sec": self.remaining_sec, "top_items": []}
        try:
            resp = self._send_ipc("get_today_summary")
            if resp.get("ok"):
                summary = resp.get("data", summary)
        except Exception:
            pass

        header = ttk.Label(
            win,
            text=f"Hôm nay em đã dùng: {_format_duration(summary.get('used_sec', 0))}\n"
                 f"Thời gian còn lại: {_format_duration(summary.get('remaining_sec', 0))}",
            font=("Segoe UI", 11, "bold"),
            justify="left",
        )
        header.pack(fill="x", padx=16, pady=(14, 10))

        ttk.Label(win, text="Các ứng dụng và trang web em dùng nhiều nhất hôm nay:").pack(anchor="w", padx=16)

        tree = ttk.Treeview(win, columns=("subject", "duration"), show="headings", height=9)
        tree.heading("subject", text="Ứng dụng / Tên miền")
        tree.heading("duration", text="Thời lượng")
        tree.column("subject", width=260)
        tree.column("duration", width=140, anchor="center")
        tree.pack(fill="both", expand=True, padx=16, pady=8)

        items = summary.get("top_items", [])
        if not items:
            tree.insert("", "end", values=("Chưa có dữ liệu hôm nay", "—"))
        else:
            for row in items:
                tree.insert(
                    "",
                    "end",
                    values=(row.get("subject", ""), _format_duration(row.get("duration_sec", 0))),
                )

        ttk.Button(win, text="Đóng", command=win.destroy).pack(pady=(0, 12))

    def run(self) -> None:
        logger.info("Đang khởi chạy OGKTrayApp (PID=%s)...", os.getpid())
        self.icon.run_detached()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()
        self.root.after(200, self._poll_ui_queue)
        try:
            self.root.mainloop()
        finally:
            self.stop_event.set()
            try:
                self.icon.stop()
            except Exception:
                pass


def main() -> int:
    mutex_handle = _acquire_singleton_mutex()
    if mutex_handle is None:
        logger.info("OGKTrayApp đã chạy sẵn trong phiên người dùng hiện tại, bỏ qua bản sao.")
        return 0

    try:
        client = NamedPipeIPCClient(local_token=load_local_ipc_token(strict=False))
        app = OGKTrayApp(client)
        # Giữ tham chiếu mutex_handle suốt vòng đời tiến trình
        app._singleton_mutex = mutex_handle  # type: ignore[attr-defined]
        app.run()
        return 0
    except Exception:
        logger.error("Lỗi nghiêm trọng khi khởi chạy OGKTrayApp:\n%s", traceback.format_exc())
        raise


if __name__ == "__main__":
    sys.exit(main())
