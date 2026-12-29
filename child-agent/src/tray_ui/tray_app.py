from __future__ import annotations

import ctypes
import logging
import os
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
from ctypes import wintypes
from dataclasses import dataclass
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path
from tkinter import font as tkfont
from tkinter import ttk
from typing import Any, Callable

import pystray
from PIL import Image, ImageDraw

from ipc.named_pipe_client import NamedPipeIPCClient
from timekeeping.win32_idle_session import (
    get_foreground_process_name,
    get_user_idle_seconds,
    is_desktop_locked,
)


IPC_TOKEN_PATH = Path(r"C:\ProgramData\OGK\ipc_token.txt")

WARNING_THRESHOLD_SEC = 15 * 60
MIN_EXTRA_MINUTES = 5
MAX_EXTRA_MINUTES = 60
MAX_REASON_LEN = 200
PRESET_MINUTES: tuple[int, ...] = (15, 30, 45, 60)
WEB_HITS_PATTERN = re.compile(r"^(.*)\s+\((\d+\s+lượt)\)$")


def _configure_logger() -> logging.Logger:
    log = logging.getLogger("ogk.tray")
    if log.handlers:
        return log
    log.setLevel(logging.INFO)
    try:
        base_dir = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "OGK"
        base_dir.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            base_dir / "tray_ui.log",
            maxBytes=256 * 1024,
            backupCount=2,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        log.addHandler(handler)
    except OSError:
        log.addHandler(logging.NullHandler())
    return log


logger = _configure_logger()


@dataclass(frozen=True)
class ThemePalette:
    deep_navy: str = "#0B132B"
    royal_blue: str = "#0B63D6"
    royal_blue_hover: str = "#094FB0"
    cyan_accent: str = "#06D6F0"
    pure_surface: str = "#FFFFFF"
    mist_tint: str = "#F0F7FF"
    mist_hover: str = "#E0F0FE"
    ink_primary: str = "#0F172A"
    ink_muted: str = "#64748B"
    placeholder: str = "#94A3B8"
    hairline: str = "#E2E8F0"
    input_border: str = "#CBD5E1"
    online_green: str = "#10B981"
    warn_amber: str = "#D97706"
    alert_bg: str = "#FEF2F2"
    alert_border: str = "#FECACA"
    alert_accent: str = "#DC2626"
    alert_text: str = "#991B1B"
    success_bg: str = "#ECFDF5"
    success_border: str = "#A7F3D0"
    success_accent: str = "#059669"
    success_text: str = "#065F46"
    info_bg: str = "#EFF8FF"
    info_border: str = "#BAE6FD"
    disabled_bg: str = "#94A3B8"


THEME = ThemePalette()


class IconState(Enum):
    NORMAL = "normal"
    WARNING = "warning"
    OFFLINE = "offline"


@dataclass(frozen=True)
class HeartbeatSnapshot:
    connected: bool
    remaining_sec: int
    used_sec: int | None = None
    paused_remaining_sec: int = 0
    blocked_today: int = 0


@dataclass(frozen=True)
class ExtraTimeResult:
    minutes: int
    ok: bool
    message: str


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _create_tray_icon_image(color: str = THEME.deep_navy) -> Image.Image:
    """Vẽ biểu tượng khiên OGK độ phân giải cao (128px downsample 64px) đồng bộ logo."""
    size = 128
    s = size / 100.0
    p = lambda pts: [(round(x * s), round(y * s)) for x, y in pts]

    if color == THEME.warn_amber:
        bg_rgb = (11, 19, 43)
        c_start, c_mid, c_end = (252, 211, 77), (245, 158, 11), (217, 119, 6)
    elif color == THEME.ink_muted:
        bg_rgb = (30, 41, 59)
        c_start, c_mid, c_end = (148, 163, 184), (100, 116, 139), (71, 85, 105)
    else:
        bg_rgb = (11, 19, 43)
        c_start, c_mid, c_end = (0, 242, 254), (14, 165, 233), (29, 78, 216)

    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    base_draw = ImageDraw.Draw(img)
    base_draw.rounded_rectangle((4, 4, size - 4, size - 4), radius=28, fill=(*bg_rgb, 255))

    # Mặt nạ hình khiên OGK (cánh trái, cánh phải, đáy V)
    mask = Image.new("L", (size, size), 0)
    md = ImageDraw.Draw(mask)
    left_outer = [(47, 15), (33, 23), (17, 28), (19, 49), (25, 63), (37, 56), (37, 43), (44, 38), (44, 31), (47, 29)]
    left_inner = [(41.5, 25.5), (32.5, 30), (24, 33), (25.5, 46), (29, 54.5), (32.5, 52), (32.5, 41), (41.5, 34.5)]
    right_outer = [(100 - x, y) for x, y in left_outer]
    right_inner = [(100 - x, y) for x, y in left_inner]
    bottom_v = [(27, 68), (36, 79), (50, 87), (64, 79), (73, 68), (66, 64), (58, 73), (50, 78.5), (42, 73), (34, 64)]

    md.polygon(p(left_outer), fill=255)
    md.polygon(p(left_inner), fill=0)
    md.polygon(p(right_outer), fill=255)
    md.polygon(p(right_inner), fill=0)
    md.polygon(p(bottom_v), fill=255)

    # Tô gradient chéo cyan -> sky -> royal blue theo mặt nạ khiên
    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    px_map = grad.load()
    if px_map is not None:
        denom = float((size - 1) * 2)
        for y in range(size):
            for x in range(size):
                t = (x + y) / denom
                if t <= 0.5:
                    k = t * 2.0
                    r = int(c_start[0] + (c_mid[0] - c_start[0]) * k)
                    g = int(c_start[1] + (c_mid[1] - c_start[1]) * k)
                    b = int(c_start[2] + (c_mid[2] - c_start[2]) * k)
                else:
                    k = (t - 0.5) * 2.0
                    r = int(c_mid[0] + (c_end[0] - c_mid[0]) * k)
                    g = int(c_mid[1] + (c_end[1] - c_mid[1]) * k)
                    b = int(c_mid[2] + (c_end[2] - c_mid[2]) * k)
                px_map[x, y] = (r, g, b, 255)
    img.paste(grad, (0, 0), mask)

    # Lục giác và trục khóa màu trắng ở trung tâm
    draw = ImageDraw.Draw(img)
    stroke_w = max(4, int(round(4.4 * s)))
    draw.line(p([(50, 32), (50, 41.5)]), fill=(255, 255, 255, 255), width=stroke_w)
    draw.line(p([(50, 58.5), (50, 73)]), fill=(255, 255, 255, 255), width=stroke_w)
    hex_pts = p([(50, 41), (57.8, 45.5), (57.8, 54.5), (50, 59), (42.2, 54.5), (42.2, 45.5), (50, 41)])
    draw.line(hex_pts, fill=(255, 255, 255, 255), width=stroke_w, joint="curve")

    resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.BICUBIC)
    return img.resize((64, 64), resample=resample)


def _draw_logo_badge(parent: tk.Misc, size: int, bg: str) -> tk.Canvas:
    """Vẽ biểu tượng khiên OGK sắc nét trên Tkinter Canvas đồng bộ logo."""
    cv = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
    s = size / 100.0
    r = max(4, int(round(22 * s)))
    # Nền bo góc Deep Navy (#0B132B)
    cv.create_oval(0, 0, r * 2, r * 2, fill=THEME.deep_navy, outline="")
    cv.create_oval(size - r * 2, 0, size, r * 2, fill=THEME.deep_navy, outline="")
    cv.create_oval(0, size - r * 2, r * 2, size, fill=THEME.deep_navy, outline="")
    cv.create_oval(size - r * 2, size - r * 2, size, size, fill=THEME.deep_navy, outline="")
    cv.create_rectangle(r, 0, size - r, size, fill=THEME.deep_navy, outline="")
    cv.create_rectangle(0, r, size, size - r, fill=THEME.deep_navy, outline="")

    flat = lambda pts: [v for x, y in pts for v in (x * s, y * s)]
    left_outer = [(47, 16), (33, 23.5), (18, 28), (19.5, 49), (25, 63), (37, 56), (37, 43), (44, 38), (44, 31), (47, 29)]
    left_inner = [(41.5, 25.5), (32.5, 30), (24, 33), (25.5, 46), (29, 54.5), (32.5, 52), (32.5, 41), (41.5, 34.5)]
    right_outer = [(100 - x, y) for x, y in left_outer]
    right_inner = [(100 - x, y) for x, y in left_inner]
    bottom_v = [(27, 68), (36, 79), (50, 86.5), (64, 79), (73, 68), (66, 64), (58, 73), (50, 78.5), (42, 73), (34, 64)]

    cv.create_polygon(flat(left_outer), fill="#06D6F0", outline="")
    cv.create_polygon(flat(left_inner), fill=THEME.deep_navy, outline="")
    cv.create_polygon(flat(right_outer), fill="#0EA5E9", outline="")
    cv.create_polygon(flat(right_inner), fill=THEME.deep_navy, outline="")
    cv.create_polygon(flat(bottom_v), fill="#1D4ED8", outline="")

    w = max(1.4, 4.0 * s)
    cv.create_line(50 * s, 32 * s, 50 * s, 41.5 * s, fill="#FFFFFF", width=w, capstyle=tk.ROUND)
    cv.create_line(50 * s, 58.5 * s, 50 * s, 72.5 * s, fill="#FFFFFF", width=w, capstyle=tk.ROUND)
    hex_pts = [(50, 41.5), (57.5, 45.8), (57.5, 54.2), (50, 58.5), (42.5, 54.2), (42.5, 45.8)]
    cv.create_polygon(flat(hex_pts), fill="", outline="#FFFFFF", width=max(1.3, 3.6 * s))
    return cv


def resolve_icon_state(
    connected: bool,
    remaining_sec: int,
    warn_threshold_sec: int = WARNING_THRESHOLD_SEC,
) -> IconState:
    if not connected:
        return IconState.OFFLINE
    if 0 <= remaining_sec <= warn_threshold_sec:
        return IconState.WARNING
    return IconState.NORMAL


def format_duration(seconds: int) -> str:
    seconds = max(0, _safe_int(seconds, 0))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours} giờ {minutes:02d} phút"
    return f"{minutes} phút {secs:02d} giây"


_format_duration = format_duration


def compute_usage_ratio(used_sec: int, remaining_sec: int) -> float:
    used = max(0, _safe_int(used_sec, 0))
    remaining = max(0, _safe_int(remaining_sec, 0))
    total = used + remaining
    if total <= 0:
        return 0.0
    return min(1.0, max(0.0, used / total))


def format_usage_row(subject: str, duration_sec: int) -> tuple[str, str]:
    clean_subject = str(subject or "").strip() or "Không xác định"
    sec = max(0, _safe_int(duration_sec, 0))
    if sec > 0:
        return clean_subject, format_duration(sec)
    match = WEB_HITS_PATTERN.match(clean_subject)
    if match:
        return match.group(1).strip(), match.group(2)
    return clean_subject, "—"


def validate_extra_time_input(minutes: int, reason: str) -> tuple[bool, str]:
    mins = _safe_int(minutes, -1)
    if mins < MIN_EXTRA_MINUTES or mins > MAX_EXTRA_MINUTES:
        return False, f"Thời lượng cần nằm trong khoảng {MIN_EXTRA_MINUTES} đến {MAX_EXTRA_MINUTES} phút."
    cleaned = str(reason or "").strip()
    if not cleaned:
        return False, "Hãy nhập ngắn gọn lý do để phụ huynh duyệt nhanh hơn."
    if len(cleaned) > MAX_REASON_LEN:
        return False, f"Lý do tối đa {MAX_REASON_LEN} ký tự."
    return True, cleaned


def compute_popover_position(
    work_area: tuple[int, int, int, int],
    width: int,
    height: int,
    margin: int = 12,
) -> tuple[int, int]:
    left, top, right, bottom = work_area
    x = max(left + margin, right - width - margin)
    y = max(top + margin, bottom - height - margin)
    return x, y


class NoticeDeduplicator:
    """Chặn lặp lại cùng một thông báo trong cửa sổ thời gian và giới hạn backlog."""

    def __init__(
        self,
        repeat_sec: float = 60.0,
        backlog_max: int = 5,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._repeat_sec = repeat_sec
        self._backlog_max = max(1, backlog_max)
        self._clock_fn = clock_fn
        self._backlog: list[dict[str, str]] = []
        self._last_shown: dict[tuple[str, str], float] = {}

    def push(self, notice: Any) -> bool:
        if not isinstance(notice, dict):
            return False
        title = str(notice.get("title", "Thông báo từ OGK")).strip() or "Thông báo từ OGK"
        subject = str(notice.get("subject", "")).strip()
        reason = str(
            notice.get("reason", "Nội dung nằm ngoài danh sách cho phép hiện tại.")
        ).strip()
        key = (title, subject)
        now = self._clock_fn()

        if len(self._last_shown) > 128:
            cutoff = now - self._repeat_sec
            self._last_shown = {k: ts for k, ts in self._last_shown.items() if ts >= cutoff}

        if now - self._last_shown.get(key, -1e9) < self._repeat_sec:
            return False
        if any((item["title"], item["subject"]) == key for item in self._backlog):
            return False

        self._last_shown[key] = now
        variant = str(notice.get("variant", "alert")).strip() or "alert"
        self._backlog.append({"title": title, "subject": subject, "reason": reason, "variant": variant})
        if len(self._backlog) > self._backlog_max:
            self._backlog.pop(0)
        return True

    def pop(self) -> dict[str, str] | None:
        if not self._backlog:
            return None
        return self._backlog.pop(0)

    def __len__(self) -> int:
        return len(self._backlog)


def _enable_windows_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        # Đặt DPI awareness trước khi tạo tk.Tk() để chữ không bị mờ ở màn hình 125%/150%.
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception as exc:
            logger.debug("Không đặt được DPI awareness: %s", exc)


def _get_work_area(root: tk.Tk) -> tuple[int, int, int, int]:
    if os.name == "nt":
        try:
            rect = wintypes.RECT()
            spi_getworkarea = 0x0030
            if ctypes.windll.user32.SystemParametersInfoW(
                spi_getworkarea, 0, ctypes.byref(rect), 0
            ):
                return int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)
        except Exception as exc:
            logger.debug("Không đọc được work area Windows: %s", exc)
    screen_w = root.winfo_screenwidth()
    screen_h = root.winfo_screenheight()
    return 0, 0, screen_w, max(200, screen_h - 48)


class OGKTrayApp:
    """Giao diện khay hệ thống dạng Popover thống nhất (Phương án A — đồng bộ OGK Server)."""

    BASE_WIDTH = 376
    BASE_HEIGHT = 532
    REASON_PLACEHOLDER = "Ví dụ: Em đang nộp bài tập toán"
    TOGGLE_DEBOUNCE_SEC = 0.25
    OPEN_FOCUS_GRACE_SEC = 0.35

    def __init__(self, ipc_client: NamedPipeIPCClient) -> None:
        _enable_windows_dpi_awareness()
        self.ipc = ipc_client
        self.ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.stop_event = threading.Event()

        self.remaining_sec: int = 0
        self.used_sec: int = 0
        self.paused_remaining_sec: int = 0
        self.blocked_today: int = 0
        self.service_connected: bool = False
        self._top_items: list[dict[str, Any]] = []
        self._tasks: list[dict[str, Any]] = []

        self._dedup = NoticeDeduplicator(repeat_sec=60.0, backlog_max=5)
        self._active_notice: dict[str, str] | None = None
        self._active_tab: str = "usage"
        self._selected_minutes: int = 15
        self._reason_has_placeholder: bool = True

        self._summary_fetching = threading.Event()
        self._extra_time_sending = threading.Event()
        self._last_shown_mono: float = 0.0
        self._last_hidden_mono: float = 0.0
        self._last_summary_refresh_mono: float = 0.0
        self._current_icon_state: IconState = IconState.OFFLINE

        self._icon_cache: dict[IconState, Image.Image] = {
            IconState.NORMAL: _create_tray_icon_image(THEME.deep_navy),
            IconState.WARNING: _create_tray_icon_image(THEME.warn_amber),
            IconState.OFFLINE: _create_tray_icon_image(THEME.ink_muted),
        }

        self.root = tk.Tk()
        self.root.withdraw()
        self._dpi_scale = self._detect_dpi_scale()
        self._font_family = self._resolve_font_family()
        self._configure_ttk_styles()

        self._popover: tk.Toplevel | None = None
        self._build_popover()

        self.icon = pystray.Icon(
            "OGK-Agent",
            self._icon_cache[IconState.OFFLINE],
            title="OGK - Đang kết nối...",
            menu=pystray.Menu(
                pystray.MenuItem(
                    lambda item: f"Thời gian còn lại: {format_duration(self.remaining_sec)}",
                    None,
                    enabled=False,
                ),
                pystray.MenuItem("Mở bảng OGK", self._on_toggle_popover, default=True),
                pystray.MenuItem("Xin thêm giờ", self._on_open_extra_time),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Gỡ cài đặt", self._on_launch_uninstall),
            ),
        )

    def _detect_dpi_scale(self) -> float:
        try:
            scale = float(self.root.winfo_fpixels("1i")) / 96.0
            return max(1.0, min(2.0, scale))
        except Exception:
            return 1.0

    def _px(self, value: int) -> int:
        return max(1, int(round(value * self._dpi_scale)))

    def _resolve_font_family(self) -> str:
        try:
            available = set(tkfont.families(self.root))
            for candidate in ("Segoe UI Variable Text", "Segoe UI Variable", "Segoe UI"):
                if candidate in available:
                    return candidate
        except Exception as exc:
            logger.debug("Không liệt kê được font hệ thống: %s", exc)
        return "Segoe UI"

    def _configure_ttk_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "OGK.Vertical.TScrollbar",
            gripcount=0,
            background=THEME.input_border,
            darkcolor=THEME.input_border,
            lightcolor=THEME.input_border,
            troughcolor=THEME.pure_surface,
            bordercolor=THEME.pure_surface,
            arrowcolor=THEME.ink_muted,
            width=self._px(8),
        )

    def _build_popover(self) -> None:
        win = tk.Toplevel(self.root)
        win.withdraw()
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        win.configure(bg=THEME.pure_surface)
        win.bind("<Escape>", lambda _e: self._hide_popover())
        win.bind("<FocusOut>", self._on_popover_focus_out)
        self._popover = win

        outer = tk.Frame(
            win,
            bg=THEME.pure_surface,
            highlightthickness=1,
            highlightbackground=THEME.input_border,
        )
        outer.pack(fill="both", expand=True)

        # Thanh nhấn 2 màu cyan -> deep navy đồng bộ logo OGK
        accent_bar = tk.Frame(outer, bg=THEME.deep_navy, height=self._px(4))
        accent_bar.pack(fill="x", side="top")
        accent_bar.pack_propagate(False)
        tk.Frame(accent_bar, bg=THEME.cyan_accent, width=self._px(120)).pack(side="left", fill="y")
        tk.Frame(accent_bar, bg=THEME.royal_blue, width=self._px(130)).pack(side="left", fill="y")

        # Header
        header = tk.Frame(outer, bg=THEME.mist_tint, padx=self._px(16), pady=self._px(11))
        header.pack(fill="x", side="top")

        header_left = tk.Frame(header, bg=THEME.mist_tint)
        header_left.pack(side="left")

        _draw_logo_badge(header_left, self._px(26), THEME.mist_tint).pack(side="left")

        tk.Label(
            header_left,
            text="OpenGuard Kids",
            bg=THEME.mist_tint,
            fg=THEME.ink_primary,
            font=(self._font_family, 10, "bold"),
            padx=self._px(8),
        ).pack(side="left")

        header_right = tk.Frame(header, bg=THEME.mist_tint)
        header_right.pack(side="right")

        dot_size = self._px(9)
        self._status_dot = tk.Canvas(
            header_right,
            width=dot_size,
            height=dot_size,
            bg=THEME.mist_tint,
            highlightthickness=0,
        )
        self._status_dot.pack(side="left", padx=(0, self._px(5)))
        self._status_dot_oval = self._status_dot.create_oval(
            1, 1, dot_size - 1, dot_size - 1, fill=THEME.ink_muted, outline=""
        )

        self._status_label = tk.Label(
            header_right,
            text="Đang kết nối...",
            bg=THEME.mist_tint,
            fg=THEME.ink_muted,
            font=(self._font_family, 9),
        )
        self._status_label.pack(side="left")

        tk.Frame(outer, bg=THEME.hairline, height=1).pack(fill="x", side="top")

        # Khối điểm nhấn thời gian còn lại
        hero = tk.Frame(outer, bg=THEME.pure_surface, padx=self._px(18), pady=self._px(14))
        hero.pack(fill="x", side="top")

        tk.Label(
            hero,
            text="Thời gian còn lại hôm nay",
            bg=THEME.pure_surface,
            fg=THEME.ink_muted,
            font=(self._font_family, 9),
            anchor="w",
        ).pack(fill="x")

        self._hero_remaining_label = tk.Label(
            hero,
            text="0 phút 00 giây",
            bg=THEME.pure_surface,
            fg=THEME.deep_navy,
            font=(self._font_family, 20, "bold"),
            anchor="w",
        )
        self._hero_remaining_label.pack(fill="x", pady=(self._px(2), self._px(8)))

        self._progress_canvas = tk.Canvas(
            hero,
            height=self._px(6),
            bg=THEME.hairline,
            highlightthickness=0,
        )
        self._progress_canvas.pack(fill="x")
        self._progress_canvas.bind("<Configure>", lambda _e: self._render_progress_bar())

        meta_row = tk.Frame(hero, bg=THEME.pure_surface)
        meta_row.pack(fill="x", pady=(self._px(6), 0))

        self._used_label = tk.Label(
            meta_row,
            text="Đã dùng: 0 phút 00 giây",
            bg=THEME.pure_surface,
            fg=THEME.ink_muted,
            font=(self._font_family, 9),
        )
        self._used_label.pack(side="left")

        self._percent_label = tk.Label(
            meta_row,
            text="",
            bg=THEME.pure_surface,
            fg=THEME.ink_muted,
            font=(self._font_family, 9),
        )
        self._percent_label.pack(side="right")

        # Vùng thông báo chặn / cảnh báo (chỉ hiện khi có thông báo)
        self._notice_container = tk.Frame(outer, bg=THEME.pure_surface, padx=self._px(16))
        self._build_notice_banner(self._notice_container)

        # Thanh 2 tab phẳng
        tab_bar = tk.Frame(outer, bg=THEME.pure_surface, padx=self._px(16))
        tab_bar.pack(fill="x", side="top")
        tab_bar.grid_columnconfigure(0, weight=1)
        tab_bar.grid_columnconfigure(1, weight=1)

        self._tab_buttons: dict[str, tuple[tk.Label, tk.Frame]] = {}
        for idx, (tab_key, label_text) in enumerate(
            (("usage", "Hôm nay đã dùng"), ("extra", "Xin thêm giờ"))
        ):
            tab_cell = tk.Frame(tab_bar, bg=THEME.pure_surface, cursor="hand2")
            tab_cell.grid(row=0, column=idx, sticky="ew")

            lbl = tk.Label(
                tab_cell,
                text=label_text,
                bg=THEME.pure_surface,
                fg=THEME.ink_muted,
                font=(self._font_family, 9, "bold"),
                pady=self._px(9),
                cursor="hand2",
            )
            lbl.pack(fill="x")

            underline = tk.Frame(tab_cell, bg=THEME.pure_surface, height=self._px(2))
            underline.pack(fill="x")
            underline.pack_propagate(False)

            for widget in (tab_cell, lbl):
                widget.bind("<Button-1>", lambda _e, k=tab_key: self._switch_tab(k))
                widget.bind("<Enter>", lambda _e, k=tab_key: self._on_tab_hover(k, True))
                widget.bind("<Leave>", lambda _e, k=tab_key: self._on_tab_hover(k, False))

            self._tab_buttons[tab_key] = (lbl, underline)

        tk.Frame(outer, bg=THEME.hairline, height=1).pack(fill="x", side="top")

        # Footer (đóng ghim ở đáy để vùng nội dung ở giữa co giãn sạch)
        footer_wrap = tk.Frame(outer, bg=THEME.pure_surface)
        footer_wrap.pack(fill="x", side="bottom")
        tk.Frame(footer_wrap, bg=THEME.hairline, height=1).pack(fill="x")

        footer = tk.Frame(footer_wrap, bg=THEME.pure_surface, padx=self._px(16), pady=self._px(9))
        footer.pack(fill="x")

        close_btn = tk.Label(
            footer,
            text="Đóng",
            bg=THEME.pure_surface,
            fg=THEME.ink_muted,
            font=(self._font_family, 9, "bold"),
            padx=self._px(8),
            pady=self._px(2),
            cursor="hand2",
        )
        close_btn.pack(side="right")
        close_btn.bind("<Button-1>", lambda _e: self._hide_popover())
        close_btn.bind("<Enter>", lambda _e: close_btn.configure(fg=THEME.ink_primary, bg=THEME.mist_tint))
        close_btn.bind("<Leave>", lambda _e: close_btn.configure(fg=THEME.ink_muted, bg=THEME.pure_surface))

        # Vùng nội dung chính chứa 2 tab
        self._body_container = tk.Frame(outer, bg=THEME.pure_surface)
        self._body_container.pack(fill="both", expand=True)

        self._usage_panel = tk.Frame(self._body_container, bg=THEME.pure_surface)
        self._build_usage_panel(self._usage_panel)

        self._extra_panel = tk.Frame(self._body_container, bg=THEME.pure_surface)
        self._build_extra_time_panel(self._extra_panel)

        self._switch_tab("usage")

    def _build_notice_banner(self, parent: tk.Frame) -> None:
        self._notice_box = tk.Frame(
            parent,
            bg=THEME.alert_bg,
            highlightthickness=1,
            highlightbackground=THEME.alert_border,
        )
        self._notice_box.pack(fill="x", pady=(0, self._px(10)))

        self._notice_stripe = tk.Frame(self._notice_box, bg=THEME.alert_accent, width=self._px(4))
        self._notice_stripe.pack(side="left", fill="y")
        self._notice_stripe.pack_propagate(False)

        self._notice_content = tk.Frame(self._notice_box, bg=THEME.alert_bg, padx=self._px(10), pady=self._px(8))
        self._notice_content.pack(side="left", fill="both", expand=True)

        self._notice_title_lbl = tk.Label(
            self._notice_content,
            text="",
            bg=THEME.alert_bg,
            fg=THEME.alert_text,
            font=(self._font_family, 9, "bold"),
            anchor="w",
            justify="left",
            wraplength=self._px(290),
        )
        self._notice_title_lbl.pack(fill="x")

        self._notice_body_lbl = tk.Label(
            self._notice_content,
            text="",
            bg=THEME.alert_bg,
            fg=THEME.alert_text,
            font=(self._font_family, 9),
            anchor="w",
            justify="left",
            wraplength=self._px(290),
        )
        self._notice_body_lbl.pack(fill="x", pady=(self._px(2), self._px(6)))

        self._notice_actions = tk.Frame(self._notice_content, bg=THEME.alert_bg)
        self._notice_actions.pack(fill="x")

        self._notice_ask_more = tk.Label(
            self._notice_actions,
            text="Xin thêm giờ",
            bg=THEME.alert_bg,
            fg=THEME.royal_blue,
            font=(self._font_family, 9, "bold"),
            cursor="hand2",
        )
        self._notice_ask_more.pack(side="left")
        self._notice_ask_more.bind("<Button-1>", lambda _e: self._open_extra_from_notice())

        self._notice_dismiss = tk.Label(
            self._notice_actions,
            text="Đã hiểu",
            bg=THEME.alert_bg,
            fg=THEME.alert_text,
            font=(self._font_family, 9),
            cursor="hand2",
            padx=self._px(10),
        )
        self._notice_dismiss.pack(side="right")
        self._notice_dismiss.bind("<Button-1>", lambda _e: self._dismiss_active_notice())

    def _build_usage_panel(self, parent: tk.Frame) -> None:
        sub_header = tk.Frame(parent, bg=THEME.pure_surface, padx=self._px(16), pady=self._px(8))
        sub_header.pack(fill="x")

        tk.Label(
            sub_header,
            text="Ứng dụng và trang web",
            bg=THEME.pure_surface,
            fg=THEME.ink_muted,
            font=(self._font_family, 9),
        ).pack(side="left")

        self._refresh_btn = tk.Label(
            sub_header,
            text="Làm mới",
            bg=THEME.pure_surface,
            fg=THEME.royal_blue,
            font=(self._font_family, 9, "bold"),
            cursor="hand2",
        )
        self._refresh_btn.pack(side="right")
        self._refresh_btn.bind("<Button-1>", lambda _e: self._request_summary_refresh())
        self._refresh_btn.bind(
            "<Enter>", lambda _e: self._refresh_btn.configure(fg=THEME.royal_blue_hover)
        )
        self._refresh_btn.bind(
            "<Leave>", lambda _e: self._refresh_btn.configure(fg=THEME.royal_blue)
        )

        list_wrap = tk.Frame(parent, bg=THEME.pure_surface, padx=self._px(10))
        list_wrap.pack(fill="both", expand=True, pady=(0, self._px(8)))

        self._usage_canvas = tk.Canvas(
            list_wrap,
            bg=THEME.pure_surface,
            highlightthickness=0,
            bd=0,
        )
        self._usage_scrollbar = ttk.Scrollbar(
            list_wrap,
            orient="vertical",
            command=self._usage_canvas.yview,
            style="OGK.Vertical.TScrollbar",
        )
        self._usage_canvas.configure(yscrollcommand=self._usage_scrollbar.set)

        self._usage_inner = tk.Frame(self._usage_canvas, bg=THEME.pure_surface)
        self._usage_window_id = self._usage_canvas.create_window(
            (0, 0), window=self._usage_inner, anchor="nw"
        )

        self._usage_canvas.pack(side="left", fill="both", expand=True)
        self._usage_inner.bind(
            "<Configure>",
            lambda _e: self._sync_usage_scrollregion(),
        )
        self._usage_canvas.bind(
            "<Configure>",
            lambda e: self._usage_canvas.itemconfigure(self._usage_window_id, width=e.width),
        )
        self._usage_canvas.bind("<Enter>", lambda _e: self._bind_mousewheel(True))
        self._usage_canvas.bind("<Leave>", lambda _e: self._bind_mousewheel(False))

        self._render_usage_list([])

    def _build_extra_time_panel(self, parent: tk.Frame) -> None:
        form = tk.Frame(parent, bg=THEME.pure_surface, padx=self._px(18), pady=self._px(14))
        form.pack(fill="both", expand=True)

        # 1. Đóng ghim nút CTA ở đáy TRƯỚC với chiều cao cố định 44px -> không bao giờ bị ép bẹp.
        self._submit_wrap = tk.Frame(
            form,
            bg=THEME.royal_blue,
            height=self._px(44),
            cursor="hand2",
        )
        self._submit_wrap.pack(fill="x", side="bottom", pady=(self._px(12), 0))
        self._submit_wrap.pack_propagate(False)

        self._submit_btn = tk.Label(
            self._submit_wrap,
            text="Gửi yêu cầu thêm giờ",
            bg=THEME.royal_blue,
            fg=THEME.pure_surface,
            font=(self._font_family, 10, "bold"),
            cursor="hand2",
        )
        self._submit_btn.pack(fill="both", expand=True)

        for widget in (self._submit_wrap, self._submit_btn):
            widget.bind("<Button-1>", lambda _e: self._submit_extra_time())
            widget.bind("<Enter>", lambda _e: self._on_submit_hover(True))
            widget.bind("<Leave>", lambda _e: self._on_submit_hover(False))

        # 2. Vùng phản hồi (ẩn mặc định, khi hiện sẽ nằm ngay phía trên nút CTA).
        self._feedback_frame = tk.Frame(form, bg=THEME.pure_surface)
        self._feedback_label = tk.Label(
            self._feedback_frame,
            text="",
            font=(self._font_family, 9),
            anchor="w",
            justify="left",
            wraplength=self._px(312),
            padx=self._px(10),
            pady=self._px(6),
        )
        self._feedback_label.pack(fill="x")

        # 3. Các thành phần đầu form (chọn thời lượng + nhãn lý do).
        tk.Label(
            form,
            text="Chọn thời lượng",
            bg=THEME.pure_surface,
            fg=THEME.ink_primary,
            font=(self._font_family, 9, "bold"),
            anchor="w",
        ).pack(fill="x", side="top", pady=(0, self._px(6)))

        pills_row = tk.Frame(form, bg=THEME.pure_surface)
        pills_row.pack(fill="x", side="top", pady=(0, self._px(12)))
        for idx in range(len(PRESET_MINUTES)):
            pills_row.grid_columnconfigure(idx, weight=1, uniform="pill")

        self._minute_pills: dict[int, tk.Label] = {}
        for idx, mins in enumerate(PRESET_MINUTES):
            pad_right = self._px(6) if idx < len(PRESET_MINUTES) - 1 else 0
            pill = tk.Label(
                pills_row,
                text=f"+{mins} phút",
                font=(self._font_family, 9, "bold"),
                pady=self._px(8),
                cursor="hand2",
                highlightthickness=1,
            )
            pill.grid(row=0, column=idx, sticky="ew", padx=(0, pad_right))
            pill.bind("<Button-1>", lambda _e, m=mins: self._select_minutes(m))
            self._minute_pills[mins] = pill
        self._select_minutes(self._selected_minutes)

        reason_hdr = tk.Frame(form, bg=THEME.pure_surface)
        reason_hdr.pack(fill="x", side="top", pady=(0, self._px(6)))
        tk.Label(
            reason_hdr,
            text="Lý do gửi phụ huynh",
            bg=THEME.pure_surface,
            fg=THEME.ink_primary,
            font=(self._font_family, 9, "bold"),
        ).pack(side="left")

        self._char_count_lbl = tk.Label(
            reason_hdr,
            text=f"0/{MAX_REASON_LEN}",
            bg=THEME.pure_surface,
            fg=THEME.ink_muted,
            font=(self._font_family, 8),
        )
        self._char_count_lbl.pack(side="right")

        # 4. Ô nhập lý do pack SAU CÙNG với expand=True để tự co giãn theo phần trống ở giữa.
        self._reason_border = tk.Frame(
            form,
            bg=THEME.pure_surface,
            highlightthickness=1,
            highlightbackground=THEME.input_border,
            padx=self._px(10),
            pady=self._px(8),
        )
        self._reason_border.pack(fill="both", expand=True, side="top")

        self._reason_text = tk.Text(
            self._reason_border,
            height=3,
            wrap="word",
            relief="flat",
            bd=0,
            bg=THEME.pure_surface,
            fg=THEME.placeholder,
            insertbackground=THEME.deep_navy,
            font=(self._font_family, 9),
        )
        self._reason_text.pack(fill="both", expand=True)
        self._reason_text.insert("1.0", self.REASON_PLACEHOLDER)
        self._reason_text.bind("<FocusIn>", self._on_reason_focus_in)
        self._reason_text.bind("<FocusOut>", self._on_reason_focus_out)
        self._reason_text.bind("<KeyRelease>", self._on_reason_key_release)
        self._reason_text.bind("<Control-Return>", lambda _e: self._submit_extra_time())

    def _switch_tab(self, tab_key: str) -> None:
        if tab_key not in ("usage", "extra"):
            tab_key = "usage"
        self._active_tab = tab_key
        for key, (lbl, underline) in self._tab_buttons.items():
            active = key == tab_key
            lbl.configure(fg=THEME.royal_blue if active else THEME.ink_muted)
            underline.configure(bg=THEME.royal_blue if active else THEME.pure_surface)

        if tab_key == "usage":
            self._extra_panel.pack_forget()
            if not self._usage_panel.winfo_ismapped():
                self._usage_panel.pack(fill="both", expand=True)
            self._sync_usage_scrollregion()
        else:
            self._usage_panel.pack_forget()
            if not self._extra_panel.winfo_ismapped():
                self._extra_panel.pack(fill="both", expand=True)

    def _on_tab_hover(self, tab_key: str, entering: bool) -> None:
        if tab_key == self._active_tab or tab_key not in self._tab_buttons:
            return
        lbl, _underline = self._tab_buttons[tab_key]
        lbl.configure(fg=THEME.ink_primary if entering else THEME.ink_muted)

    def _sync_usage_scrollregion(self) -> None:
        try:
            self._usage_canvas.update_idletasks()
            bbox = self._usage_canvas.bbox("all")
            if bbox is None:
                return
            self._usage_canvas.configure(scrollregion=bbox)
            content_h = bbox[3] - bbox[1]
            view_h = self._usage_canvas.winfo_height()
            if view_h > 1 and content_h > view_h:
                if not self._usage_scrollbar.winfo_ismapped():
                    self._usage_scrollbar.pack(side="right", fill="y")
            elif self._usage_scrollbar.winfo_ismapped():
                self._usage_scrollbar.pack_forget()
        except Exception:
            pass

    def _on_usage_mousewheel(self, event: tk.Event) -> None:
        try:
            delta = int(-1 * (event.delta / 120)) if event.delta else 0
            if delta:
                self._usage_canvas.yview_scroll(delta, "units")
        except Exception:
            pass

    def _bind_mousewheel(self, bind: bool) -> None:
        try:
            if bind:
                self.root.bind_all("<MouseWheel>", self._on_usage_mousewheel)
            else:
                self.root.unbind_all("<MouseWheel>")
        except Exception:
            pass

    def _select_minutes(self, minutes: int) -> None:
        self._selected_minutes = minutes
        for mins, pill in self._minute_pills.items():
            selected = mins == minutes
            pill.configure(
                bg=THEME.royal_blue if selected else THEME.mist_tint,
                fg=THEME.pure_surface if selected else THEME.ink_primary,
                highlightbackground=THEME.royal_blue if selected else THEME.input_border,
            )

    def _on_reason_focus_in(self, _event: tk.Event) -> None:
        if self._reason_has_placeholder:
            self._reason_text.delete("1.0", "end")
            self._reason_text.configure(fg=THEME.ink_primary)
            self._reason_has_placeholder = False
        self._reason_border.configure(highlightbackground=THEME.royal_blue)
        self._update_char_count()

    def _on_reason_focus_out(self, _event: tk.Event) -> None:
        self._reason_border.configure(highlightbackground=THEME.input_border)
        if not self._get_reason_value().strip():
            self._reason_text.delete("1.0", "end")
            self._reason_text.insert("1.0", self.REASON_PLACEHOLDER)
            self._reason_text.configure(fg=THEME.placeholder)
            self._reason_has_placeholder = True
            self._char_count_lbl.configure(text=f"0/{MAX_REASON_LEN}", fg=THEME.ink_muted)

    def _on_reason_key_release(self, _event: tk.Event) -> None:
        self._update_char_count()

    def _get_reason_value(self) -> str:
        if self._reason_has_placeholder:
            return ""
        return self._reason_text.get("1.0", "end-1c")

    def _update_char_count(self) -> None:
        n = len(self._get_reason_value().strip())
        self._char_count_lbl.configure(
            text=f"{n}/{MAX_REASON_LEN}",
            fg=THEME.alert_text if n > MAX_REASON_LEN else THEME.ink_muted,
        )

    def _set_feedback(self, message: str | None, is_error: bool = False) -> None:
        if not message:
            self._feedback_frame.pack_forget()
            return
        bg = THEME.alert_bg if is_error else THEME.success_bg
        fg = THEME.alert_text if is_error else THEME.success_text
        border = THEME.alert_border if is_error else THEME.success_border
        self._feedback_frame.configure(highlightthickness=1, highlightbackground=border, bg=bg)
        self._feedback_label.configure(text=message, bg=bg, fg=fg)
        if not self._feedback_frame.winfo_ismapped():
            self._feedback_frame.pack(
                fill="x",
                side="bottom",
                before=self._reason_border,
                pady=(self._px(8), 0),
            )

    def _set_submit_visual(self, text: str, bg: str, cursor: str) -> None:
        self._submit_wrap.configure(bg=bg, cursor=cursor)
        self._submit_btn.configure(text=text, bg=bg, cursor=cursor)

    def _on_submit_hover(self, entering: bool) -> None:
        if self._extra_time_sending.is_set():
            return
        color = THEME.royal_blue_hover if entering else THEME.royal_blue
        self._submit_wrap.configure(bg=color)
        self._submit_btn.configure(bg=color)

    def _submit_extra_time(self) -> None:
        if self._extra_time_sending.is_set():
            return
        reason_raw = self._get_reason_value()
        valid, result_or_err = validate_extra_time_input(self._selected_minutes, reason_raw)
        if not valid:
            self._set_feedback(result_or_err, is_error=True)
            return

        minutes = self._selected_minutes
        reason = result_or_err
        self._extra_time_sending.set()
        self._set_feedback(None)
        self._set_submit_visual("Đang gửi yêu cầu...", THEME.disabled_bg, "arrow")

        def _send_worker() -> None:
            try:
                resp = self.ipc.send_request(
                    "unlock_request",
                    {"minutes": minutes, "reason": reason},
                )
                if resp.get("ok"):
                    res = ExtraTimeResult(
                        minutes=minutes,
                        ok=True,
                        message=f"Đã gửi yêu cầu xin thêm {minutes} phút tới phụ huynh.",
                    )
                else:
                    err_text = str(resp.get("error") or "Dịch vụ từ chối yêu cầu.")
                    res = ExtraTimeResult(minutes=minutes, ok=False, message=f"Chưa gửi được: {err_text}")
            except Exception as exc:
                logger.warning("Gửi unlock_request thất bại: %s", exc)
                res = ExtraTimeResult(
                    minutes=minutes,
                    ok=False,
                    message="Không kết nối được tới OGK Service. Kiểm tra dịch vụ đang chạy.",
                )
            finally:
                self._extra_time_sending.clear()
            self.ui_queue.put(("extra_time_result", res))

        threading.Thread(target=_send_worker, daemon=True).start()

    def _apply_extra_time_result(self, result: ExtraTimeResult) -> None:
        self._set_submit_visual("Gửi yêu cầu thêm giờ", THEME.royal_blue, "hand2")
        self._set_feedback(result.message, is_error=not result.ok)
        if result.ok:
            self._reason_text.delete("1.0", "end")
            self._reason_text.insert("1.0", self.REASON_PLACEHOLDER)
            self._reason_text.configure(fg=THEME.placeholder)
            self._reason_has_placeholder = True
            self._char_count_lbl.configure(text=f"0/{MAX_REASON_LEN}", fg=THEME.ink_muted)

    def _render_header_and_hero(self) -> None:
        if self.paused_remaining_sec > 0 and self.service_connected:
            self._status_dot.itemconfigure(self._status_dot_oval, fill=THEME.warn_amber)
            mins = max(1, (self.paused_remaining_sec + 59) // 60)
            self._status_label.configure(text=f"Tạm nghỉ · {mins}p", fg=THEME.warn_amber)
        elif self.service_connected:
            self._status_dot.itemconfigure(self._status_dot_oval, fill=THEME.online_green)
            self._status_label.configure(text="Đang chạy", fg=THEME.ink_muted)
        else:
            self._status_dot.itemconfigure(self._status_dot_oval, fill=THEME.ink_muted)
            self._status_label.configure(text="Đang kết nối...", fg=THEME.ink_muted)

        is_low = self.service_connected and 0 <= self.remaining_sec <= WARNING_THRESHOLD_SEC
        self._hero_remaining_label.configure(
            text=format_duration(self.remaining_sec),
            fg=THEME.warn_amber if is_low else THEME.deep_navy,
        )
        shield_txt = f" · Đã chặn: {self.blocked_today}" if self.blocked_today > 0 else ""
        self._used_label.configure(text=f"Đã dùng: {format_duration(self.used_sec)}{shield_txt}")

        total = max(0, self.used_sec) + max(0, self.remaining_sec)
        if total > 0:
            pct = int(round(compute_usage_ratio(self.used_sec, self.remaining_sec) * 100))
            self._percent_label.configure(text=f"{pct}% hạn mức")
        else:
            self._percent_label.configure(text="")

        self._render_progress_bar()

    def _render_progress_bar(self) -> None:
        canvas = self._progress_canvas
        width = canvas.winfo_width()
        height = canvas.winfo_height()
        if width <= 1 or height <= 1:
            return
        canvas.delete("all")
        ratio = compute_usage_ratio(self.used_sec, self.remaining_sec)
        fill_width = int(round(width * ratio))
        if fill_width <= 0:
            return
        is_low = self.service_connected and 0 <= self.remaining_sec <= WARNING_THRESHOLD_SEC
        bar_color = THEME.warn_amber if is_low else THEME.royal_blue
        canvas.create_rectangle(0, 0, fill_width, height, fill=bar_color, outline="")

    def _draw_activity_icon(self, canvas: tk.Canvas, size: int, kind: str, group: str) -> None:
        """Vẽ biểu tượng minh họa trực quan cho trẻ (F3: ngôn ngữ đơn giản & hình ảnh minh họa)."""
        canvas.delete("all")
        if kind == "web":
            bg, fg = "#EFF6FF", "#2563EB"
        elif group == "education":
            bg, fg = "#ECFDF5", "#059669"
        elif group == "games":
            bg, fg = "#FEF3C7", "#D97706"
        else:
            bg, fg = "#EFF8FF", "#0B63D6"
        canvas.create_oval(1, 1, size - 1, size - 1, fill=bg, outline="")
        m = size / 2
        if kind == "web":
            r = size * 0.28
            canvas.create_oval(m - r, m - r, m + r, m + r, outline=fg, width=1.6)
            canvas.create_line(m - r, m, m + r, m, fill=fg, width=1.2)
            canvas.create_line(m, m - r, m, m + r, fill=fg, width=1.2)
        elif group == "education":
            canvas.create_rectangle(size * 0.25, size * 0.28, size * 0.75, size * 0.72, outline=fg, width=1.6)
            canvas.create_line(m, size * 0.28, m, size * 0.72, fill=fg, width=1.4)
        elif group == "games":
            canvas.create_rectangle(size * 0.22, size * 0.36, size * 0.78, size * 0.66, outline=fg, width=1.6)
            canvas.create_line(size * 0.36, size * 0.44, size * 0.36, size * 0.58, fill=fg, width=1.5)
            canvas.create_line(size * 0.29, size * 0.51, size * 0.43, size * 0.51, fill=fg, width=1.5)
            canvas.create_oval(size * 0.60, size * 0.46, size * 0.68, size * 0.54, fill=fg, outline="")
        else:
            canvas.create_rectangle(size * 0.26, size * 0.28, size * 0.74, size * 0.72, outline=fg, width=1.6)
            canvas.create_line(size * 0.26, size * 0.40, size * 0.74, size * 0.40, fill=fg, width=1.4)

    def _render_usage_list(self, items: list[dict[str, Any]]) -> None:
        for child in self._usage_inner.winfo_children():
            child.destroy()

        if self.blocked_today > 0:
            tip_box = tk.Frame(
                self._usage_inner,
                bg=THEME.info_bg,
                highlightthickness=1,
                highlightbackground=THEME.info_border,
                padx=self._px(9),
                pady=self._px(6),
            )
            tip_box.pack(fill="x", padx=self._px(6), pady=(self._px(2), self._px(8)))
            tk.Label(
                tip_box,
                text=f"Đã chặn {self.blocked_today} mục hôm nay",
                bg=THEME.info_bg,
                fg=THEME.deep_navy,
                font=(self._font_family, 8, "bold"),
                justify="left",
                anchor="w",
            ).pack(fill="x")

        valid_rows = [row for row in items if isinstance(row, dict)]
        if not valid_rows:
            tk.Label(
                self._usage_inner,
                text="Chưa ghi nhận ứng dụng nào. Dữ liệu sẽ tự cập nhật sau vài giây.",
                bg=THEME.pure_surface,
                fg=THEME.ink_muted,
                font=(self._font_family, 9),
                justify="left",
                anchor="w",
                wraplength=self._px(300),
                padx=self._px(8),
                pady=self._px(14),
            ).pack(fill="x")
            self._sync_usage_scrollregion()
            return

        icon_px = self._px(22)
        for row in valid_rows:
            subject, metric = format_usage_row(
                row.get("subject", ""),
                _safe_int(row.get("duration_sec", 0), 0),
            )
            kind = str(row.get("kind") or ("web" if subject.startswith("[Web]") else "app"))
            group = str(row.get("group") or "")
            display_subject = subject.replace("[Web] ", "")
            display_subject = display_subject if len(display_subject) <= 28 else f"{display_subject[:27]}…"

            row_frame = tk.Frame(
                self._usage_inner,
                bg=THEME.pure_surface,
                padx=self._px(8),
                pady=self._px(6),
            )
            row_frame.pack(fill="x")

            icon_cv = tk.Canvas(
                row_frame, width=icon_px, height=icon_px, bg=THEME.pure_surface, highlightthickness=0
            )
            icon_cv.pack(side="left", padx=(0, self._px(8)))
            self._draw_activity_icon(icon_cv, icon_px, kind, group)

            subj_lbl = tk.Label(
                row_frame,
                text=display_subject,
                bg=THEME.pure_surface,
                fg=THEME.ink_primary,
                font=(self._font_family, 9),
                anchor="w",
            )
            subj_lbl.pack(side="left", fill="x", expand=True)

            metric_lbl = tk.Label(
                row_frame,
                text=metric,
                bg=THEME.pure_surface,
                fg=THEME.ink_muted,
                font=(self._font_family, 9),
                anchor="e",
            )
            metric_lbl.pack(side="right", padx=(self._px(8), 0))

            def _bind_hover(container: tk.Frame, ic: tk.Canvas, a: tk.Label, b: tk.Label) -> None:
                for w in (container, ic, a, b):
                    w.bind(
                        "<Enter>",
                        lambda _e, c=container, iv=ic, l1=a, l2=b: (
                            c.configure(bg=THEME.mist_tint),
                            iv.configure(bg=THEME.mist_tint),
                            l1.configure(bg=THEME.mist_tint),
                            l2.configure(bg=THEME.mist_tint),
                        ),
                    )
                    w.bind(
                        "<Leave>",
                        lambda _e, c=container, iv=ic, l1=a, l2=b: (
                            c.configure(bg=THEME.pure_surface),
                            iv.configure(bg=THEME.pure_surface),
                            l1.configure(bg=THEME.pure_surface),
                            l2.configure(bg=THEME.pure_surface),
                        ),
                    )

            _bind_hover(row_frame, icon_cv, subj_lbl, metric_lbl)

        self._sync_usage_scrollregion()

    def _show_notice_in_popover(self, notice: dict[str, str]) -> None:
        self._active_notice = notice
        title = notice["title"]
        subject = notice["subject"]
        is_eye = notice.get("variant") == "eye_break"
        bg = THEME.success_bg if is_eye else THEME.alert_bg
        fg = THEME.success_text if is_eye else THEME.alert_text
        border = THEME.success_border if is_eye else THEME.alert_border
        accent = THEME.success_accent if is_eye else THEME.alert_accent

        self._notice_box.configure(bg=bg, highlightbackground=border)
        self._notice_stripe.configure(bg=accent)
        self._notice_content.configure(bg=bg)
        self._notice_title_lbl.configure(bg=bg, fg=fg)
        self._notice_body_lbl.configure(bg=bg, fg=fg)
        self._notice_actions.configure(bg=bg)
        self._notice_ask_more.configure(bg=bg)
        self._notice_dismiss.configure(bg=bg, fg=fg, text="Em đã nghỉ mắt" if is_eye else "Đã hiểu")
        if is_eye:
            self._notice_ask_more.pack_forget()
        elif not self._notice_ask_more.winfo_ismapped():
            self._notice_ask_more.pack(side="left")

        headline = f"{title}: {subject}" if subject else title
        self._notice_title_lbl.configure(text=headline)
        self._notice_body_lbl.configure(text=notice["reason"])
        if not self._notice_container.winfo_ismapped():
            self._notice_container.pack(fill="x", side="top", before=self._body_container)
        self._show_popover()

    def _dismiss_active_notice(self) -> None:
        next_notice = self._dedup.pop()
        if next_notice is not None:
            self._show_notice_in_popover(next_notice)
            return
        self._active_notice = None
        self._notice_container.pack_forget()

    def _open_extra_from_notice(self) -> None:
        subject = self._active_notice.get("subject", "") if self._active_notice else ""
        self._dismiss_active_notice()
        self._switch_tab("extra")
        if subject and self._reason_has_placeholder:
            self._reason_text.delete("1.0", "end")
            self._reason_text.configure(fg=THEME.ink_primary)
            self._reason_text.insert("1.0", f"Em cần dùng {subject} cho việc học")
            self._reason_has_placeholder = False
            self._update_char_count()

    def _show_popover(self, tab: str | None = None) -> None:
        if self._popover is None:
            return
        if tab is not None:
            self._switch_tab(tab)

        width = self._px(self.BASE_WIDTH)
        height = self._px(self.BASE_HEIGHT)
        work_area = _get_work_area(self.root)
        x, y = compute_popover_position(work_area, width, height, margin=self._px(12))

        self._render_header_and_hero()
        self._popover.geometry(f"{width}x{height}+{x}+{y}")
        self._popover.deiconify()
        self._popover.lift()
        self._popover.attributes("-topmost", True)
        self._popover.focus_force()
        self._last_shown_mono = time.monotonic()

    def _hide_popover(self) -> None:
        if self._popover is None:
            return
        self._bind_mousewheel(False)
        self._popover.withdraw()
        self._last_hidden_mono = time.monotonic()

    def _on_popover_focus_out(self, _event: tk.Event) -> None:
        if self._popover is None:
            return
        # Trì hoãn ngắn để tránh ẩn cửa sổ khi focus chỉ chuyển giữa các widget con bên trong.
        self._popover.after(120, self._maybe_hide_after_focus_out)

    def _maybe_hide_after_focus_out(self) -> None:
        if self._popover is None or not self._popover.winfo_viewable():
            return
        if time.monotonic() - self._last_shown_mono < self.OPEN_FOCUS_GRACE_SEC:
            return
        if self.root.focus_displayof() is None:
            self._hide_popover()

    def _on_toggle_popover(self, _icon: Any, _item: Any) -> None:
        self.ui_queue.put(("toggle_popover", None))

    def _on_open_extra_time(self, _icon: Any, _item: Any) -> None:
        self.ui_queue.put(("open_tab", "extra"))

    def _on_launch_uninstall(self, _icon: Any, _item: Any) -> None:
        """Mở quy trình gỡ cài đặt hợp pháp có xác thực mật khẩu phụ huynh (F4 - Nên có)."""
        try:
            root_dir = Path(__file__).resolve().parents[3]
            uninstall_bat = root_dir / "Uninstall-OGK.bat"
            uninstall_py = root_dir / "uninstall_helper.py"
            if uninstall_bat.is_file():
                subprocess.Popen(["cmd", "/c", str(uninstall_bat)], cwd=str(root_dir))
            elif uninstall_py.is_file():
                subprocess.Popen([sys.executable, str(uninstall_py)], cwd=str(root_dir))
        except Exception as exc:
            logger.warning("Không mở được trình gỡ cài đặt: %s", exc)

    def _request_summary_refresh(self) -> None:
        if self._summary_fetching.is_set():
            return
        self._summary_fetching.set()

        def _fetch_worker() -> None:
            summary: dict[str, Any] = {
                "used_sec": self.used_sec,
                "remaining_sec": self.remaining_sec,
                "top_items": [],
            }
            try:
                resp = self.ipc.send_request("get_today_summary")
                if resp.get("ok") and isinstance(resp.get("data"), dict):
                    summary = resp["data"]
            except Exception as exc:
                logger.warning("Không lấy được get_today_summary: %s", exc)
            finally:
                self._summary_fetching.clear()
            self.ui_queue.put(("summary_loaded", summary))

        threading.Thread(target=_fetch_worker, daemon=True).start()

    def _update_tray_icon_visual(self, connected: bool, remaining_sec: int) -> None:
        next_state = resolve_icon_state(connected, remaining_sec)
        if next_state != self._current_icon_state:
            self._current_icon_state = next_state
            try:
                self.icon.icon = self._icon_cache[next_state]
            except Exception as exc:
                logger.debug("Không đổi được ảnh tray icon: %s", exc)

    def _heartbeat_loop(self) -> None:
        """Gửi nhịp tim IPC mỗi 2.5 giây báo idle_sec, desktop_locked, fg_app và xác nhận icon_visible=True."""
        while not self.stop_event.is_set():
            idle_sec = get_user_idle_seconds()
            desktop_locked = is_desktop_locked()
            try:
                fg_app = get_foreground_process_name()
            except Exception as exc:
                logger.debug("Không đọc được foreground process: %s", exc)
                fg_app = ""

            try:
                resp = self.ipc.send_request(
                    "tray_heartbeat",
                    {
                        "idle_sec": round(idle_sec, 1),
                        "desktop_locked": desktop_locked,
                        "icon_visible": bool(self.icon.visible),
                        "fg_app": fg_app,
                    },
                )
                if resp.get("ok"):
                    data = resp.get("data", {})
                    if data.get("revoked"):
                        self.stop_event.set()
                        self.ui_queue.put(("device_revoked", None))
                        break

                    rem = _safe_int(data.get("remaining_sec", 0), 0)
                    used_raw = data.get("used_sec")
                    used_val = _safe_int(used_raw, 0) if used_raw is not None else None
                    paused_rem = _safe_int(data.get("paused_remaining_sec", 0), 0)
                    blk_today = _safe_int(data.get("blocked_today", 0), 0)

                    self._update_tray_icon_visual(True, rem)
                    self.icon.title = (
                        f"OGK - Tạm nghỉ · {max(1, (paused_rem + 59) // 60)} phút"
                        if paused_rem > 0
                        else f"OGK - Còn lại: {format_duration(rem)}"
                    )
                    self.ui_queue.put(
                        ("heartbeat_state", HeartbeatSnapshot(True, rem, used_val, paused_rem, blk_today))
                    )

                    for notice in data.get("pending_notices", []):
                        self.ui_queue.put(("block_notice", notice))
                else:
                    self._update_tray_icon_visual(False, self.remaining_sec)
                    self.icon.title = "OGK - Đang chờ kết nối dịch vụ..."
                    self.ui_queue.put(
                        ("heartbeat_state", HeartbeatSnapshot(False, self.remaining_sec, None))
                    )
            except Exception as exc:
                logger.debug("Heartbeat IPC lỗi: %s", exc)
                self._update_tray_icon_visual(False, self.remaining_sec)
                self.icon.title = "OGK - Đang chờ kết nối dịch vụ..."
                self.ui_queue.put(
                    ("heartbeat_state", HeartbeatSnapshot(False, self.remaining_sec, None))
                )

            self.stop_event.wait(2.5)

    def _poll_ui_queue(self) -> None:
        quit_now = False
        try:
            actions: list[tuple[str, Any]] = []
            while True:
                try:
                    kind, payload = self.ui_queue.get_nowait()
                except queue.Empty:
                    break
                if kind == "block_notice":
                    self._dedup.push(payload)
                else:
                    actions.append((kind, payload))

            for kind, payload in actions:
                if kind == "device_revoked":
                    quit_now = True
                    try:
                        self.icon.stop()
                    except Exception as exc:
                        logger.debug("Dừng icon khi revoked gặp lỗi: %s", exc)
                    self.root.quit()
                    return
                try:
                    self._handle_action(kind, payload)
                except Exception:
                    logger.exception("Lỗi xử lý sự kiện UI: %s", kind)

            if self._active_notice is None:
                next_notice = self._dedup.pop()
                if next_notice is not None:
                    self._show_notice_in_popover(next_notice)
        finally:
            if not quit_now and not self.stop_event.is_set():
                self.root.after(200, self._poll_ui_queue)

    def _handle_action(self, kind: str, payload: Any) -> None:
        if kind == "heartbeat_state" and isinstance(payload, HeartbeatSnapshot):
            was_connected = self.service_connected
            self.service_connected = payload.connected
            self.remaining_sec = max(0, payload.remaining_sec)
            self.paused_remaining_sec = max(0, payload.paused_remaining_sec)
            self.blocked_today = max(0, payload.blocked_today)
            if payload.used_sec is not None:
                self.used_sec = max(0, payload.used_sec)
            if not was_connected and self.service_connected:
                try:
                    self.icon.update_menu()
                except Exception as exc:
                    logger.debug("Không cập nhật được menu pystray: %s", exc)
            if self._popover is not None and self._popover.winfo_viewable():
                self._render_header_and_hero()

        elif kind == "toggle_popover":
            if self._popover is not None and self._popover.winfo_viewable():
                self._hide_popover()
            elif time.monotonic() - self._last_hidden_mono >= self.TOGGLE_DEBOUNCE_SEC:
                self._request_summary_refresh()
                self._show_popover(tab="usage")

        elif kind == "open_tab":
            target_tab = str(payload) if payload in ("usage", "extra") else "usage"
            if target_tab == "usage":
                self._request_summary_refresh()
            self._show_popover(tab=target_tab)

        elif kind == "summary_loaded" and isinstance(payload, dict):
            self._last_summary_refresh_mono = time.monotonic()
            self.used_sec = max(0, _safe_int(payload.get("used_sec", self.used_sec), 0))
            self.remaining_sec = max(
                0, _safe_int(payload.get("remaining_sec", self.remaining_sec), 0)
            )
            top_items = payload.get("top_items")
            self._top_items = top_items if isinstance(top_items, list) else []
            self._render_header_and_hero()
            self._render_usage_list(self._top_items)

        elif kind == "extra_time_result" and isinstance(payload, ExtraTimeResult):
            self._apply_extra_time_result(payload)

    def run(self) -> None:
        self.icon.run_detached()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()
        self.root.after(200, self._poll_ui_queue)
        try:
            self.root.mainloop()
        finally:
            self.stop_event.set()
            try:
                self._bind_mousewheel(False)
            except Exception:
                pass
            try:
                self.icon.stop()
            except Exception as exc:
                logger.debug("Lỗi khi dừng icon lúc thoát: %s", exc)


def load_local_ipc_token(wait_sec: float = 15.0) -> str:
    deadline = time.monotonic() + wait_sec
    while not IPC_TOKEN_PATH.exists():
        if time.monotonic() >= deadline:
            raise FileNotFoundError(
                f"Không tìm thấy tệp token IPC tại {IPC_TOKEN_PATH}. Hãy chạy Setup-OGK.bat trước."
            )
        time.sleep(0.5)
    return IPC_TOKEN_PATH.read_text(encoding="utf-8").strip()


if __name__ == "__main__":
    client = NamedPipeIPCClient(local_token=load_local_ipc_token())
    app = OGKTrayApp(client)
    app.run()