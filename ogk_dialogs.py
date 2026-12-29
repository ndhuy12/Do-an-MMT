from __future__ import annotations

import ctypes
import os
import re
import tkinter as tk
from ctypes import wintypes
from dataclasses import dataclass
from tkinter import font as tkfont
from typing import Literal

NoticeVariant = Literal["info", "success", "warning", "error"]

PAIRING_CODE_DEFAULT_LEN = 8
PAIRING_CODE_PATTERN = re.compile(r"^[A-Z0-9]+$")


@dataclass(frozen=True)
class DialogPalette:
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
    alert_bg: str = "#FEF2F2"
    alert_border: str = "#FECACA"
    alert_accent: str = "#DC2626"
    alert_text: str = "#991B1B"
    success_bg: str = "#ECFDF5"
    success_accent: str = "#059669"
    warn_bg: str = "#FFFBEB"
    warn_accent: str = "#D97706"
    info_bg: str = "#EFF8FF"
    info_accent: str = "#0B63D6"


PALETTE = DialogPalette()


@dataclass(frozen=True)
class VariantStyle:
    top_bar: str
    badge_bg: str
    badge_fg: str
    symbol: str


VARIANT_STYLES: dict[NoticeVariant, VariantStyle] = {
    "info": VariantStyle(
        top_bar=PALETTE.deep_navy,
        badge_bg=PALETTE.info_bg,
        badge_fg=PALETTE.info_accent,
        symbol="i",
    ),
    "success": VariantStyle(
        top_bar=PALETTE.deep_navy,
        badge_bg=PALETTE.success_bg,
        badge_fg=PALETTE.success_accent,
        symbol="check",
    ),
    "warning": VariantStyle(
        top_bar=PALETTE.warn_accent,
        badge_bg=PALETTE.warn_bg,
        badge_fg=PALETTE.warn_accent,
        symbol="!",
    ),
    "error": VariantStyle(
        top_bar=PALETTE.alert_accent,
        badge_bg=PALETTE.alert_bg,
        badge_fg=PALETTE.alert_accent,
        symbol="x",
    ),
}


def normalize_pairing_code(raw: str) -> str:
    return re.sub(r"[\s\-]+", "", str(raw or "")).upper()


def validate_pairing_code(
    raw: str,
    expected_length: int = PAIRING_CODE_DEFAULT_LEN,
) -> tuple[bool, str]:
    code = normalize_pairing_code(raw)
    if not code:
        return False, f"Vui lòng nhập mã ghép đôi gồm {expected_length} ký tự."
    if len(code) != expected_length:
        return False, f"Mã ghép đôi phải đủ đúng {expected_length} ký tự (hiện tại {len(code)}/{expected_length})."
    if not PAIRING_CODE_PATTERN.match(code):
        return False, "Mã ghép đôi chỉ gồm chữ cái không dấu (A-Z) và chữ số (0-9)."
    return True, code


def compute_centered_geometry(
    work_area: tuple[int, int, int, int],
    width: int,
    height: int,
    margin: int = 16,
) -> tuple[int, int]:
    left, top, right, bottom = work_area
    avail_w = max(1, right - left)
    avail_h = max(1, bottom - top)
    x = left + max(margin, (avail_w - width) // 2)
    y = top + max(margin, (avail_h - height) // 2)
    return x, y


def get_variant_style(variant: str) -> VariantStyle:
    key: NoticeVariant = variant if variant in VARIANT_STYLES else "info"  # type: ignore[assignment]
    return VARIANT_STYLES[key]


def _enable_windows_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _get_work_area(widget: tk.Misc) -> tuple[int, int, int, int]:
    if os.name == "nt":
        try:
            rect = wintypes.RECT()
            if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0):
                return int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)
        except Exception:
            pass
    return 0, 0, widget.winfo_screenwidth(), max(200, widget.winfo_screenheight() - 48)


def _detect_dpi_scale(widget: tk.Misc) -> float:
    try:
        return max(1.0, min(2.0, float(widget.winfo_fpixels("1i")) / 96.0))
    except Exception:
        return 1.0


def _resolve_fonts(widget: tk.Misc) -> tuple[str, str]:
    try:
        available = set(tkfont.families(widget))
    except Exception:
        available = set()
    ui_font = "Segoe UI"
    for candidate in ("Segoe UI Variable Text", "Segoe UI Variable", "Segoe UI"):
        if candidate in available:
            ui_font = candidate
            break
    mono_font = "Consolas"
    for candidate in ("Cascadia Mono", "Consolas", "Courier New"):
        if candidate in available:
            mono_font = candidate
            break
    return ui_font, mono_font


def _bind_window_drag(win: tk.Toplevel, handles: list[tk.Widget]) -> None:
    state = {"x": 0, "y": 0}

    def _start(event: tk.Event) -> None:
        state["x"] = event.x_root - win.winfo_x()
        state["y"] = event.y_root - win.winfo_y()

    def _move(event: tk.Event) -> None:
        win.geometry(f"+{event.x_root - state['x']}+{event.y_root - state['y']}")

    for widget in handles:
        widget.bind("<ButtonPress-1>", _start)
        widget.bind("<B1-Motion>", _move)


def _draw_status_badge(canvas: tk.Canvas, size: int, style: VariantStyle) -> None:
    canvas.delete("all")
    pad = 2
    canvas.create_oval(
        pad, pad, size - pad, size - pad,
        fill=style.badge_bg,
        outline="",
    )
    cx = size / 2
    cy = size / 2
    stroke = max(2, int(round(size * 0.08)))
    color = style.badge_fg

    if style.symbol == "check":
        canvas.create_line(
            size * 0.29, size * 0.52,
            size * 0.44, size * 0.67,
            size * 0.72, size * 0.35,
            fill=color, width=stroke, capstyle=tk.ROUND, joinstyle=tk.ROUND,
        )
    elif style.symbol == "i":
        r = max(2, size * 0.055)
        canvas.create_oval(cx - r, size * 0.27 - r, cx + r, size * 0.27 + r, fill=color, outline="")
        canvas.create_line(cx, size * 0.44, cx, size * 0.72, fill=color, width=stroke, capstyle=tk.ROUND)
    elif style.symbol == "!":
        r = max(2, size * 0.055)
        canvas.create_line(cx, size * 0.27, cx, size * 0.56, fill=color, width=stroke, capstyle=tk.ROUND)
        canvas.create_oval(cx - r, size * 0.70 - r, cx + r, size * 0.70 + r, fill=color, outline="")
    else:
        offset = size * 0.18
        canvas.create_line(
            cx - offset, cy - offset, cx + offset, cy + offset,
            fill=color, width=stroke, capstyle=tk.ROUND,
        )
        canvas.create_line(
            cx + offset, cy - offset, cx - offset, cy + offset,
            fill=color, width=stroke, capstyle=tk.ROUND,
        )


def _draw_logo_badge(parent: tk.Misc, size: int, bg: str) -> tk.Canvas:
    """Vẽ biểu tượng khiên OGK sắc nét đồng bộ logo."""
    cv = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
    s = size / 100.0
    r = max(4, int(round(22 * s)))
    cv.create_oval(0, 0, r * 2, r * 2, fill=PALETTE.deep_navy, outline="")
    cv.create_oval(size - r * 2, 0, size, r * 2, fill=PALETTE.deep_navy, outline="")
    cv.create_oval(0, size - r * 2, r * 2, size, fill=PALETTE.deep_navy, outline="")
    cv.create_oval(size - r * 2, size - r * 2, size, size, fill=PALETTE.deep_navy, outline="")
    cv.create_rectangle(r, 0, size - r, size, fill=PALETTE.deep_navy, outline="")
    cv.create_rectangle(0, r, size, size - r, fill=PALETTE.deep_navy, outline="")

    flat = lambda pts: [v for x, y in pts for v in (x * s, y * s)]
    left_outer = [(47, 16), (33, 23.5), (18, 28), (19.5, 49), (25, 63), (37, 56), (37, 43), (44, 38), (44, 31), (47, 29)]
    left_inner = [(41.5, 25.5), (32.5, 30), (24, 33), (25.5, 46), (29, 54.5), (32.5, 52), (32.5, 41), (41.5, 34.5)]
    right_outer = [(100 - x, y) for x, y in left_outer]
    right_inner = [(100 - x, y) for x, y in left_inner]
    bottom_v = [(27, 68), (36, 79), (50, 86.5), (64, 79), (73, 68), (66, 64), (58, 73), (50, 78.5), (42, 73), (34, 64)]

    cv.create_polygon(flat(left_outer), fill="#06D6F0", outline="")
    cv.create_polygon(flat(left_inner), fill=PALETTE.deep_navy, outline="")
    cv.create_polygon(flat(right_outer), fill="#0EA5E9", outline="")
    cv.create_polygon(flat(right_inner), fill=PALETTE.deep_navy, outline="")
    cv.create_polygon(flat(bottom_v), fill="#1D4ED8", outline="")

    w = max(1.4, 4.0 * s)
    cv.create_line(50 * s, 32 * s, 50 * s, 41.5 * s, fill="#FFFFFF", width=w, capstyle=tk.ROUND)
    cv.create_line(50 * s, 58.5 * s, 50 * s, 72.5 * s, fill="#FFFFFF", width=w, capstyle=tk.ROUND)
    hex_pts = [(50, 41.5), (57.5, 45.8), (57.5, 54.2), (50, 58.5), (42.5, 54.2), (42.5, 45.8)]
    cv.create_polygon(flat(hex_pts), fill="", outline="#FFFFFF", width=max(1.3, 3.6 * s))
    return cv


def _make_primary_button(
    parent: tk.Widget,
    text: str,
    font_family: str,
    height_px: int,
    on_click,
) -> tuple[tk.Frame, tk.Label]:
    wrap = tk.Frame(parent, bg=PALETTE.royal_blue, height=height_px, cursor="hand2")
    wrap.pack_propagate(False)
    lbl = tk.Label(
        wrap,
        text=text,
        bg=PALETTE.royal_blue,
        fg=PALETTE.pure_surface,
        font=(font_family, 10, "bold"),
        cursor="hand2",
    )
    lbl.pack(fill="both", expand=True)

    def _enter(_e: tk.Event) -> None:
        wrap.configure(bg=PALETTE.royal_blue_hover)
        lbl.configure(bg=PALETTE.royal_blue_hover)

    def _leave(_e: tk.Event) -> None:
        wrap.configure(bg=PALETTE.royal_blue)
        lbl.configure(bg=PALETTE.royal_blue)

    for w in (wrap, lbl):
        w.bind("<Button-1>", lambda _e: on_click())
        w.bind("<Enter>", _enter)
        w.bind("<Leave>", _leave)
    return wrap, lbl


def _make_secondary_button(
    parent: tk.Widget,
    text: str,
    font_family: str,
    height_px: int,
    on_click,
) -> tuple[tk.Frame, tk.Label]:
    wrap = tk.Frame(
        parent,
        bg=PALETTE.mist_tint,
        height=height_px,
        highlightthickness=1,
        highlightbackground=PALETTE.hairline,
        cursor="hand2",
    )
    wrap.pack_propagate(False)
    lbl = tk.Label(
        wrap,
        text=text,
        bg=PALETTE.mist_tint,
        fg=PALETTE.ink_primary,
        font=(font_family, 9, "bold"),
        cursor="hand2",
    )
    lbl.pack(fill="both", expand=True)

    def _enter(_e: tk.Event) -> None:
        wrap.configure(bg=PALETTE.mist_hover)
        lbl.configure(bg=PALETTE.mist_hover)

    def _leave(_e: tk.Event) -> None:
        wrap.configure(bg=PALETTE.mist_tint)
        lbl.configure(bg=PALETTE.mist_tint)

    for w in (wrap, lbl):
        w.bind("<Button-1>", lambda _e: on_click())
        w.bind("<Enter>", _enter)
        w.bind("<Leave>", _leave)
    return wrap, lbl


def ask_pairing_code(
    title: str = "Ghép đôi thiết bị",
    subtitle: str = "Nhập mã 8 ký tự để kết nối thiết bị.",
    initial_value: str = "",
    expected_length: int = PAIRING_CODE_DEFAULT_LEN,
    parent: tk.Misc | None = None,
    dashboard_url: str | None = None,
) -> str | None:
    """Hộp thoại nhập mã ghép đôi đồng bộ Phương án A. Trả về mã chuẩn hóa hoặc None nếu bỏ qua."""
    own_root: tk.Tk | None = None
    if parent is None:
        _enable_windows_dpi_awareness()
        own_root = tk.Tk()
        own_root.withdraw()
        master: tk.Misc = own_root
    else:
        master = parent

    scale = _detect_dpi_scale(master)
    px = lambda v: max(1, int(round(v * scale)))
    ui_font, mono_font = _resolve_fonts(master)

    result: list[str | None] = [None]
    win = tk.Toplevel(master)
    win.withdraw()
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    win.configure(bg=PALETTE.pure_surface)

    outer = tk.Frame(
        win,
        bg=PALETTE.pure_surface,
        highlightthickness=1,
        highlightbackground=PALETTE.input_border,
    )
    outer.pack(fill="both", expand=True)

    accent = tk.Frame(outer, bg=PALETTE.deep_navy, height=px(4))
    accent.pack(fill="x", side="top")
    accent.pack_propagate(False)
    tk.Frame(accent, bg=PALETTE.cyan_accent, width=px(140)).pack(side="left", fill="y")
    tk.Frame(accent, bg=PALETTE.royal_blue, width=px(145)).pack(side="left", fill="y")

    header = tk.Frame(outer, bg=PALETTE.mist_tint, padx=px(20), pady=px(14))
    header.pack(fill="x", side="top")

    hdr_top = tk.Frame(header, bg=PALETTE.mist_tint)
    hdr_top.pack(fill="x")

    badge = _draw_logo_badge(hdr_top, px(26), PALETTE.mist_tint)
    badge.pack(side="left")

    title_lbl = tk.Label(
        hdr_top,
        text=title,
        bg=PALETTE.mist_tint,
        fg=PALETTE.ink_primary,
        font=(ui_font, 11, "bold"),
        padx=px(8),
    )
    title_lbl.pack(side="left")

    def _cancel() -> None:
        result[0] = None
        win.destroy()
        if own_root is not None:
            own_root.quit()

    close_lbl = tk.Label(
        hdr_top,
        text="✕",
        bg=PALETTE.mist_tint,
        fg=PALETTE.ink_muted,
        font=(ui_font, 10, "bold"),
        padx=px(6),
        cursor="hand2",
    )
    close_lbl.pack(side="right")
    close_lbl.bind("<Button-1>", lambda _e: _cancel())
    close_lbl.bind("<Enter>", lambda _e: close_lbl.configure(fg=PALETTE.ink_primary))
    close_lbl.bind("<Leave>", lambda _e: close_lbl.configure(fg=PALETTE.ink_muted))

    subtitle_lbl = tk.Label(
        header,
        text=subtitle,
        bg=PALETTE.mist_tint,
        fg=PALETTE.ink_muted,
        font=(ui_font, 9),
        anchor="w",
        justify="left",
        wraplength=px(380),
    )
    subtitle_lbl.pack(fill="x", pady=(px(6), 0))

    _bind_window_drag(win, [header, hdr_top, badge, title_lbl, subtitle_lbl])

    tk.Frame(outer, bg=PALETTE.hairline, height=1).pack(fill="x", side="top")

    body = tk.Frame(outer, bg=PALETTE.pure_surface, padx=px(20), pady=px(16))
    body.pack(fill="both", expand=True)

    # Thanh lỗi inline (ẩn mặc định, chỉ hiện khi nhập thiếu/sai định dạng)
    err_box = tk.Frame(
        body,
        bg=PALETTE.alert_bg,
        highlightthickness=1,
        highlightbackground=PALETTE.alert_border,
    )
    err_stripe = tk.Frame(err_box, bg=PALETTE.alert_accent, width=px(4))
    err_stripe.pack(side="left", fill="y")
    err_stripe.pack_propagate(False)
    err_lbl = tk.Label(
        err_box,
        text="",
        bg=PALETTE.alert_bg,
        fg=PALETTE.alert_text,
        font=(ui_font, 9),
        anchor="w",
        justify="left",
        wraplength=px(355),
        padx=px(10),
        pady=px(7),
    )
    err_lbl.pack(side="left", fill="both", expand=True)

    field_hdr = tk.Frame(body, bg=PALETTE.pure_surface)
    field_hdr.pack(fill="x", pady=(0, px(6)))

    tk.Label(
        field_hdr,
        text=f"Mã ghép đôi · {expected_length} ký tự",
        bg=PALETTE.pure_surface,
        fg=PALETTE.ink_primary,
        font=(ui_font, 9, "bold"),
    ).pack(side="left")

    count_lbl = tk.Label(
        field_hdr,
        text=f"0/{expected_length}",
        bg=PALETTE.pure_surface,
        fg=PALETTE.ink_muted,
        font=(ui_font, 9),
    )
    count_lbl.pack(side="right")

    entry_border = tk.Frame(
        body,
        bg=PALETTE.pure_surface,
        highlightthickness=1,
        highlightbackground=PALETTE.input_border,
        padx=px(12),
        pady=px(9),
    )
    entry_border.pack(fill="x")

    code_var = tk.StringVar(value=normalize_pairing_code(initial_value)[:expected_length])
    entry = tk.Entry(
        entry_border,
        textvariable=code_var,
        relief="flat",
        bd=0,
        bg=PALETTE.pure_surface,
        fg=PALETTE.deep_navy,
        insertbackground=PALETTE.deep_navy,
        font=(mono_font, 15, "bold"),
        justify="center",
    )
    entry.pack(fill="x")

    def _update_counter(*_args) -> None:
        cleaned = normalize_pairing_code(code_var.get())
        if len(cleaned) > 64:
            cleaned = cleaned[:64]
            code_var.set(cleaned)
        length = len(cleaned)
        color = (
            PALETTE.success_accent
            if length == expected_length
            else PALETTE.alert_accent if length > expected_length else PALETTE.ink_muted
        )
        count_lbl.configure(text=f"{length}/{expected_length}", fg=color)
        if err_box.winfo_ismapped():
            err_box.pack_forget()
            _resize_and_center()

    code_var.trace_add("write", _update_counter)
    entry.bind("<FocusIn>", lambda _e: entry_border.configure(highlightbackground=PALETTE.royal_blue))
    entry.bind("<FocusOut>", lambda _e: entry_border.configure(highlightbackground=PALETTE.input_border))

    def _submit() -> None:
        ok, value_or_err = validate_pairing_code(code_var.get(), expected_length=expected_length)
        if not ok:
            err_lbl.configure(text=value_or_err)
            if not err_box.winfo_ismapped():
                err_box.pack(fill="x", before=field_hdr, pady=(0, px(12)))
                _resize_and_center()
            entry.focus_set()
            return
        result[0] = value_or_err
        win.destroy()
        if own_root is not None:
            own_root.quit()

    actions = tk.Frame(body, bg=PALETTE.pure_surface)
    actions.pack(fill="x", pady=(px(18), 0))

    primary_wrap, _ = _make_primary_button(
        actions,
        text="Kết nối thiết bị",
        font_family=ui_font,
        height_px=px(44),
        on_click=_submit,
    )
    primary_wrap.pack(fill="x")

    secondary_wrap, _ = _make_secondary_button(
        actions,
        text="Đã ghép đôi, bỏ qua",
        font_family=ui_font,
        height_px=px(38),
        on_click=_cancel,
    )
    secondary_wrap.pack(fill="x", pady=(px(8), 0))

    win.bind("<Return>", lambda _e: _submit())
    win.bind("<Escape>", lambda _e: _cancel())

    dialog_width = px(430)

    def _resize_and_center() -> None:
        win.update_idletasks()
        req_h = max(px(280), outer.winfo_reqheight() + px(4))
        x, y = compute_centered_geometry(_get_work_area(master), dialog_width, req_h)
        win.geometry(f"{dialog_width}x{req_h}+{x}+{y}")

    _update_counter()
    _resize_and_center()
    win.deiconify()
    win.lift()
    win.focus_force()
    entry.focus_set()
    entry.icursor("end")

    try:
        if parent is not None:
            win.grab_set()
            master.wait_window(win)
        elif own_root is not None:
            own_root.mainloop()
    finally:
        if own_root is not None:
            try:
                own_root.destroy()
            except tk.TclError:
                pass

    return result[0]


def show_ogk_notice(
    title: str,
    message: str,
    variant: NoticeVariant = "info",
    confirm_text: str = "Tiếp tục",
    auto_close_ms: int | None = None,
    parent: tk.Misc | None = None,
) -> None:
    """Hộp thoại thông báo đồng bộ Phương án A, thay thế messagebox mặc định của Windows."""
    own_root: tk.Tk | None = None
    if parent is None:
        _enable_windows_dpi_awareness()
        own_root = tk.Tk()
        own_root.withdraw()
        master: tk.Misc = own_root
    else:
        master = parent

    scale = _detect_dpi_scale(master)
    px = lambda v: max(1, int(round(v * scale)))
    ui_font, _ = _resolve_fonts(master)
    style = get_variant_style(variant)

    win = tk.Toplevel(master)
    win.withdraw()
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    win.configure(bg=PALETTE.pure_surface)

    closed = [False]

    def _close() -> None:
        if closed[0]:
            return
        closed[0] = True
        try:
            win.destroy()
        except tk.TclError:
            pass
        if own_root is not None:
            try:
                own_root.quit()
            except tk.TclError:
                pass

    outer = tk.Frame(
        win,
        bg=PALETTE.pure_surface,
        highlightthickness=1,
        highlightbackground=PALETTE.input_border,
    )
    outer.pack(fill="both", expand=True)

    accent = tk.Frame(outer, bg=style.top_bar, height=px(4))
    accent.pack(fill="x", side="top")
    accent.pack_propagate(False)

    header = tk.Frame(outer, bg=PALETTE.mist_tint, padx=px(18), pady=px(11))
    header.pack(fill="x", side="top")

    badge = _draw_logo_badge(header, px(24), PALETTE.mist_tint)
    badge.pack(side="left")

    hdr_title = tk.Label(
        header,
        text="Thông báo hệ thống",
        bg=PALETTE.mist_tint,
        fg=PALETTE.ink_muted,
        font=(ui_font, 9, "bold"),
        padx=px(8),
    )
    hdr_title.pack(side="left")

    close_lbl = tk.Label(
        header,
        text="✕",
        bg=PALETTE.mist_tint,
        fg=PALETTE.ink_muted,
        font=(ui_font, 10, "bold"),
        padx=px(4),
        cursor="hand2",
    )
    close_lbl.pack(side="right")
    close_lbl.bind("<Button-1>", lambda _e: _close())
    close_lbl.bind("<Enter>", lambda _e: close_lbl.configure(fg=PALETTE.ink_primary))
    close_lbl.bind("<Leave>", lambda _e: close_lbl.configure(fg=PALETTE.ink_muted))

    _bind_window_drag(win, [header, badge, hdr_title])

    tk.Frame(outer, bg=PALETTE.hairline, height=1).pack(fill="x", side="top")

    body = tk.Frame(outer, bg=PALETTE.pure_surface, padx=px(20), pady=px(18))
    body.pack(fill="both", expand=True)

    content_row = tk.Frame(body, bg=PALETTE.pure_surface)
    content_row.pack(fill="x")

    icon_size = px(40)
    icon_canvas = tk.Canvas(
        content_row,
        width=icon_size,
        height=icon_size,
        bg=PALETTE.pure_surface,
        highlightthickness=0,
    )
    icon_canvas.pack(side="left", anchor="n", padx=(0, px(14)))
    _draw_status_badge(icon_canvas, icon_size, style)

    text_col = tk.Frame(content_row, bg=PALETTE.pure_surface)
    text_col.pack(side="left", fill="both", expand=True)

    tk.Label(
        text_col,
        text=title,
        bg=PALETTE.pure_surface,
        fg=PALETTE.ink_primary,
        font=(ui_font, 11, "bold"),
        anchor="w",
        justify="left",
        wraplength=px(310),
    ).pack(fill="x")

    tk.Label(
        text_col,
        text=message,
        bg=PALETTE.pure_surface,
        fg=PALETTE.ink_muted,
        font=(ui_font, 9),
        anchor="w",
        justify="left",
        wraplength=px(310),
    ).pack(fill="x", pady=(px(5), 0))

    btn_wrap, _ = _make_primary_button(
        body,
        text=confirm_text,
        font_family=ui_font,
        height_px=px(42),
        on_click=_close,
    )
    btn_wrap.pack(fill="x", pady=(px(18), 0))

    win.bind("<Return>", lambda _e: _close())
    win.bind("<space>", lambda _e: _close())
    win.bind("<Escape>", lambda _e: _close())

    dialog_width = px(416)
    win.update_idletasks()
    req_h = max(px(210), outer.winfo_reqheight() + px(4))
    x, y = compute_centered_geometry(_get_work_area(master), dialog_width, req_h)
    win.geometry(f"{dialog_width}x{req_h}+{x}+{y}")

    win.deiconify()
    win.lift()
    win.focus_force()

    if auto_close_ms is not None and auto_close_ms > 0:
        win.after(int(auto_close_ms), _close)

    try:
        if parent is not None:
            win.grab_set()
            master.wait_window(win)
        elif own_root is not None:
            own_root.mainloop()
    finally:
        if own_root is not None:
            try:
                own_root.destroy()
            except tk.TclError:
                pass


def ask_parent_credentials(
    title: str = "Xác thực phụ huynh",
    subtitle: str = "Nhập email và mật khẩu phụ huynh để xác nhận gỡ cài đặt OGK.",
    parent: tk.Misc | None = None,
) -> tuple[str, str] | None:
    """Hộp thoại nhập thông tin phụ huynh đồng bộ Phương án A cho quy trình gỡ cài đặt hợp pháp (F4)."""
    own_root: tk.Tk | None = None
    if parent is None:
        _enable_windows_dpi_awareness()
        own_root = tk.Tk()
        own_root.withdraw()
        master: tk.Misc = own_root
    else:
        master = parent

    scale = _detect_dpi_scale(master)
    px = lambda v: max(1, int(round(v * scale)))
    ui_font, _ = _resolve_fonts(master)

    result: list[tuple[str, str] | None] = [None]
    win = tk.Toplevel(master)
    win.withdraw()
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    win.configure(bg=PALETTE.pure_surface)

    outer = tk.Frame(win, bg=PALETTE.pure_surface, highlightthickness=1, highlightbackground=PALETTE.input_border)
    outer.pack(fill="both", expand=True)

    tk.Frame(outer, bg=PALETTE.alert_accent, height=px(4)).pack(fill="x", side="top")
    header = tk.Frame(outer, bg=PALETTE.mist_tint, padx=px(20), pady=px(14))
    header.pack(fill="x", side="top")
    hdr_top = tk.Frame(header, bg=PALETTE.mist_tint)
    hdr_top.pack(fill="x")
    badge = _draw_logo_badge(hdr_top, px(24), PALETTE.mist_tint)
    badge.pack(side="left")
    title_lbl = tk.Label(hdr_top, text=title, bg=PALETTE.mist_tint, fg=PALETTE.ink_primary, font=(ui_font, 11, "bold"), padx=px(8))
    title_lbl.pack(side="left")

    def _cancel() -> None:
        result[0] = None
        win.destroy()
        if own_root is not None:
            own_root.quit()

    close_lbl = tk.Label(hdr_top, text="✕", bg=PALETTE.mist_tint, fg=PALETTE.ink_muted, font=(ui_font, 10, "bold"), padx=px(6), cursor="hand2")
    close_lbl.pack(side="right")
    close_lbl.bind("<Button-1>", lambda _e: _cancel())

    subtitle_lbl = tk.Label(header, text=subtitle, bg=PALETTE.mist_tint, fg=PALETTE.ink_muted, font=(ui_font, 9), anchor="w", justify="left", wraplength=px(380))
    subtitle_lbl.pack(fill="x", pady=(px(6), 0))
    _bind_window_drag(win, [header, hdr_top, badge, title_lbl, subtitle_lbl])

    tk.Frame(outer, bg=PALETTE.hairline, height=1).pack(fill="x", side="top")
    body = tk.Frame(outer, bg=PALETTE.pure_surface, padx=px(20), pady=px(16))
    body.pack(fill="both", expand=True)

    err_lbl = tk.Label(body, text="", bg=PALETTE.alert_bg, fg=PALETTE.alert_text, font=(ui_font, 9), anchor="w", justify="left", wraplength=px(370), padx=px(10), pady=px(6))

    tk.Label(body, text="Email phụ huynh", bg=PALETTE.pure_surface, fg=PALETTE.ink_primary, font=(ui_font, 9, "bold"), anchor="w").pack(fill="x")
    email_var = tk.StringVar()
    email_entry = tk.Entry(body, textvariable=email_var, relief="solid", bd=1, font=(ui_font, 10))
    email_entry.pack(fill="x", pady=(px(4), px(12)), ipady=px(5))

    tk.Label(body, text="Mật khẩu phụ huynh", bg=PALETTE.pure_surface, fg=PALETTE.ink_primary, font=(ui_font, 9, "bold"), anchor="w").pack(fill="x")
    pw_var = tk.StringVar()
    pw_entry = tk.Entry(body, textvariable=pw_var, show="•", relief="solid", bd=1, font=(ui_font, 10))
    pw_entry.pack(fill="x", pady=(px(4), px(14)), ipady=px(5))

    def _submit() -> None:
        em = email_var.get().strip().lower()
        pw = pw_var.get()
        if "@" not in em or not pw:
            err_lbl.configure(text="Vui lòng nhập đầy đủ email và mật khẩu phụ huynh.")
            if not err_lbl.winfo_ismapped():
                err_lbl.pack(fill="x", pady=(0, px(10)))
            return
        result[0] = (em, pw)
        win.destroy()
        if own_root is not None:
            own_root.quit()

    btn_ok, _ = _make_primary_button(body, text="Xác nhận gỡ cài đặt", font_family=ui_font, height_px=px(42), on_click=_submit)
    btn_ok.pack(fill="x")
    btn_cancel, _ = _make_secondary_button(body, text="Hủy bỏ", font_family=ui_font, height_px=px(36), on_click=_cancel)
    btn_cancel.pack(fill="x", pady=(px(8), 0))

    win.bind("<Return>", lambda _e: _submit())
    win.bind("<Escape>", lambda _e: _cancel())

    dialog_width = px(430)
    win.update_idletasks()
    req_h = max(px(330), outer.winfo_reqheight() + px(8))
    x, y = compute_centered_geometry(_get_work_area(master), dialog_width, req_h)
    win.geometry(f"{dialog_width}x{req_h}+{x}+{y}")
    win.deiconify()
    win.lift()
    win.focus_force()
    email_entry.focus_set()

    try:
        if parent is not None:
            win.grab_set()
            master.wait_window(win)
        elif own_root is not None:
            own_root.mainloop()
    finally:
        if own_root is not None:
            try:
                own_root.destroy()
            except tk.TclError:
                pass
    return result[0]