"""Biến bản ghi audit kỹ thuật (child.create, {"name": "Na"}) thành câu tiếng Việt tự nhiên.
Thuần Python, không phụ thuộc DB nên kiểm thử được độc lập."""
import json

DAYS = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "CN"]
CAT_LABELS = {"education": "Giáo dục", "entertainment": "Giải trí", "social": "Mạng xã hội",
              "games": "Trò chơi", "inappropriate": "Không phù hợp lứa tuổi", "uncategorized": "Chưa phân loại"}
CAT_ACTIONS = {"allow": "Cho phép", "limit": "Tính vào giờ dùng", "block": "Chặn"}


def fmt_minutes(m: int) -> str:
    if m >= 1440:
        return "không giới hạn"
    h, mm = divmod(int(m), 60)
    if h and mm:
        return f"{h} giờ {mm} phút"
    return f"{h} giờ" if h else f"{mm} phút"


def slot_time(i: int) -> str:
    return f"{i // 2:02d}:{'30' if i % 2 else '00'}"


def ranges(row: str) -> list[str]:
    """'0001110…' (48 ký tự) → ['07:00–21:00', …]"""
    out, start = [], None
    for i, ch in enumerate(row + "0"):
        if ch == "1" and start is None:
            start = i
        elif ch != "1" and start is not None:
            out.append(f"{slot_time(start)}–{slot_time(i) if i < 48 else '24:00'}")
            start = None
    return out


def schedule_summary(rows: list[str]) -> list[str]:
    """Gom các ngày giống nhau: ['Thứ 2 – Thứ 6: 17:00–21:00', 'Thứ 7 – CN: 08:00–21:00']"""
    groups, i = [], 0
    while i < 7:
        j = i
        while j + 1 < 7 and rows[j + 1] == rows[i]:
            j += 1
        label = DAYS[i] if i == j else f"{DAYS[i]} – {DAYS[j]}"
        r = ranges(rows[i])
        groups.append(f"{label}: " + (", ".join(r) if r else "không được dùng"))
        i = j + 1
    return groups


def _j(v):
    if not v:
        return {}
    try:
        return json.loads(v) if isinstance(v, str) else v
    except ValueError:
        return {}


def _list_names(items, limit=4):
    items = list(items)
    s = ", ".join(items[:limit])
    return s + (f" và {len(items) - limit} mục nữa" if len(items) > limit else "")


def diff_policy(old: dict, new: dict) -> list[str]:
    out = []
    if old.get("schedule") != new.get("schedule") and new.get("schedule"):
        o, n = old.get("schedule") or [""] * 7, new["schedule"]
        for i in range(7):
            if i < len(o) and o[i] != n[i]:
                a, b = ranges(o[i]), ranges(n[i])
                out.append(f"Giờ được dùng máy {DAYS[i]}: {', '.join(a) or 'không được dùng'} → {', '.join(b) or 'không được dùng'}")
    oq, nq = old.get("quota_min"), new.get("quota_min")
    if nq and oq != nq:
        if len(set(nq)) == 1 and oq and len(set(oq)) == 1:
            out.append(f"Giới hạn mỗi ngày: {fmt_minutes(oq[0])} → {fmt_minutes(nq[0])}")
        else:
            for i in range(7):
                if not oq or oq[i] != nq[i]:
                    out.append(f"Giới hạn {DAYS[i]}: {fmt_minutes(oq[i]) if oq else '—'} → {fmt_minutes(nq[i])}")
    oc, nc = old.get("categories") or {}, new.get("categories") or {}
    for k, v in nc.items():
        if oc.get(k) != v:
            out.append(f"Loại «{CAT_LABELS.get(k, k)}»: {CAT_ACTIONS.get(oc.get(k), '—')} → {CAT_ACTIONS.get(v, v)}")
    od, nd = set(old.get("blocked_domains") or []), set(new.get("blocked_domains") or [])
    if nd - od:
        out.append(f"Chặn thêm trang web: {_list_names(sorted(nd - od))}")
    if od - nd:
        out.append(f"Bỏ chặn trang web: {_list_names(sorted(od - nd))}")
    oa = {a.get("name") or a.get("sha256", "")[:8] for a in old.get("blocked_apps") or []}
    na = {a.get("name") or a.get("sha256", "")[:8] for a in new.get("blocked_apps") or []}
    if na - oa:
        out.append(f"Chặn thêm ứng dụng: {_list_names(sorted(na - oa))}")
    if oa - na:
        out.append(f"Bỏ chặn ứng dụng: {_list_names(sorted(oa - na))}")
    if old.get("safesearch") != new.get("safesearch") and "safesearch" in new:
        out.append("Tìm kiếm an toàn (SafeSearch): " + ("đã bật" if new["safesearch"] else "đã tắt"))
    if "auto_close" in new and old.get("auto_close", True) != new["auto_close"]:
        out.append("Tự đóng ứng dụng khi hết giờ: " + ("đã bật" if new["auto_close"] else "đã tắt"))
    if "warn_sec" in new and old.get("warn_sec", 60) != new["warn_sec"]:
        out.append(f"Báo trước khi đóng ứng dụng: {new['warn_sec']} giây" if new["warn_sec"] else "Đóng ứng dụng ngay, không báo trước")
    ob, nb = old.get("app_group_budgets") or {}, new.get("app_group_budgets") or {}
    for k, v in nb.items():
        if ob.get(k) != v:
            lbl = CAT_LABELS.get(k, k)
            old_str = "không giới hạn" if ob.get(k) == 0 else (fmt_minutes(ob[k]) if k in ob else "—")
            new_str = "không giới hạn" if v == 0 else fmt_minutes(v)
            out.append(f"Ngân sách nhóm «{lbl}»: {old_str} → {new_str}")
    oal = {a.get("name") or a.get("sha256", "")[:8] for a in old.get("allowed_apps") or []}
    nal = {a.get("name") or a.get("sha256", "")[:8] for a in new.get("allowed_apps") or []}
    if nal - oal:
        out.append(f"Thêm ứng dụng luôn cho phép: {_list_names(sorted(nal - oal))}")
    if oal - nal:
        out.append(f"Bỏ khỏi danh sách luôn cho phép: {_list_names(sorted(oal - nal))}")
    if "eye_break_20_20_20" in new and old.get("eye_break_20_20_20", True) != new["eye_break_20_20_20"]:
        out.append("Nhắc nghỉ mắt 20-20-20: " + ("đã bật" if new["eye_break_20_20_20"] else "đã tắt"))
    return out


def actor_name(actor: str, users: dict, devices: dict) -> str:
    kind, _, ident = actor.partition(":")
    if kind == "user" and ident.isdigit():
        u = users.get(int(ident))
        if u:
            who = "Con" if u["role"] == "child_view" else "Phụ huynh"
            return f"{who} ({u['email']})"
        return "Một tài khoản đã xóa"
    if kind == "device" and ident.isdigit():
        return f"Thiết bị {devices.get(int(ident), '#' + ident)}"
    return "Hệ thống"


def describe(action: str, actor: str, child: str, old, new, devices: dict) -> dict:
    """Trả về {icon, tone, text, details}. tone: info | good | warn | danger"""
    old, new = _j(old), _j(new)
    who = actor
    d: dict = {"icon": "Nhật ký", "tone": "info", "details": []}
    if action == "child.create":
        d.update(icon="Hồ sơ", tone="good", text=f"{who} vừa thêm hồ sơ cho con {new.get('name', child)}.")
    elif action == "policy.update":
        det = diff_policy(old, new)
        d.update(icon="Quy tắc", text=f"{who} đã cập nhật quy tắc dùng máy của {child}.", details=det or ["Không có thay đổi đáng kể."])
    elif action == "pairing.create":
        d.update(icon="Ghép đôi", text=f"{who} đã tạo mã ghép đôi để kết nối một thiết bị mới cho {child}.")
    elif action == "device.enroll":
        d.update(icon="Thiết bị", tone="good", text=f"Thiết bị «{new.get('name') or 'chưa đặt tên'}» vừa được kết nối với hồ sơ của {child}.")
    elif action == "device.reenroll":
        d.update(icon="Thiết bị", tone="good", text=f"Thiết bị «{new.get('name') or 'chưa đặt tên'}» của {child} đã kết nối lại bằng mã mới "
                 "(vẫn giữ nguyên hồ sơ thiết bị cũ, không tạo bản trùng).")
    elif action == "device.revoke":
        dev = devices.get(new.get("device_id"), f"#{new.get('device_id')}")
        d.update(icon="Thiết bị", tone="warn", text=f"{who} đã gỡ thiết bị «{dev}» khỏi hồ sơ của {child}.")
    elif action == "command.lock":
        d.update(icon="Lệnh", tone="warn", text=f"{who} đã khóa thiết bị của {child} ngay lập tức.")
    elif action == "command.unlock":
        d.update(icon="Lệnh", tone="good", text=f"{who} đã mở khóa thiết bị của {child}.")
    elif action == "command.add_time":
        d.update(icon="Lệnh", tone="good", text=f"{who} đã cấp thêm {fmt_minutes(new.get('minutes', 0))} cho {child}.")
    elif action == "command.wipe_data":
        d.update(icon="Dữ liệu", tone="danger", text=f"{who} đã yêu cầu thiết bị của {child} xóa sạch dữ liệu lưu cục bộ.")
    elif action == "command.pause_monitoring":
        d.update(icon="Tạm nghỉ", tone="warn", text=f"{who} đã bật chế độ tạm nghỉ kiểm soát cho {child} trong {fmt_minutes(new.get('minutes', 120))}.")
    elif action == "command.resume_monitoring":
        d.update(icon="Tạm nghỉ", tone="good", text=f"{who} đã kết thúc chế độ tạm nghỉ và bật lại giám sát cho {child}.")
    elif action == "device.uninstall":
        d.update(icon="Gỡ cài đặt", tone="warn", text=f"{who} đã xác thực gỡ cài đặt hợp pháp trên thiết bị của {child}.")
    elif action == "task.create":
        d.update(icon="Nhiệm vụ", tone="info", text=f"{who} đã giao nhiệm vụ «{new.get('title', '')}» (thưởng +{new.get('bonus_minutes', 15)} phút) cho {child}.")
    elif action == "task.submitted":
        d.update(icon="Nhiệm vụ", tone="info", text=f"{child} báo đã hoàn thành nhiệm vụ «{new.get('title', '')}» và chờ duyệt thưởng.")
    elif action == "task.approved":
        d.update(icon="Nhiệm vụ", tone="good", text=f"{who} đã duyệt nhiệm vụ «{new.get('title', '')}» và thưởng +{new.get('bonus_minutes', 15)} phút cho {child}.")
    elif action == "task.rejected":
        d.update(icon="Nhiệm vụ", tone="warn", text=f"{who} chưa duyệt nhiệm vụ «{new.get('title', '')}» của {child}.")
    elif action == "auth.2fa_enabled":
        d.update(icon="Bảo mật", tone="good", text=f"{who} đã bật xác thực hai yếu tố (TOTP 2FA).")
    elif action == "auth.2fa_disabled":
        d.update(icon="Bảo mật", tone="warn", text=f"{who} đã tắt xác thực hai yếu tố (TOTP 2FA).")
    elif action == "request.extra_time":
        reason = f" Lý do: «{new['reason']}»." if new.get("reason") else ""
        d.update(icon="Yêu cầu", text=f"{child} xin thêm {fmt_minutes(new.get('minutes', 0))}.{reason}")
    elif action == "request.approved":
        d.update(icon="Yêu cầu", tone="good", text=f"{who} đã đồng ý cho {child} thêm {fmt_minutes(new.get('minutes', 0))}.")
    elif action == "request.denied":
        d.update(icon="Yêu cầu", tone="warn", text=f"{who} đã từ chối yêu cầu xin thêm giờ của {child}.")
    elif action == "data.wipe":
        d.update(icon="Dữ liệu", tone="danger", text=f"{who} đã xóa toàn bộ dữ liệu hoạt động của {child} ({new.get('events_deleted', 0)} bản ghi).")
    elif action == "viewer.create":
        d.update(icon="Tài khoản", text=f"{who} đã tạo tài khoản chỉ-xem cho {child} ({new.get('email', '')}).")
    elif action == "clock.skew":
        s = new.get("skew_sec", 0)
        d.update(icon="Cảnh báo", tone="warn", text=f"Đồng hồ trên thiết bị của {child} lệch {abs(s) // 60} phút so với máy chủ"
                 f" ({'nhanh hơn' if s > 0 else 'chậm hơn'}). Hệ thống sẽ sử dụng giờ của máy chủ.")
    elif action == "login.ok":
        d.update(icon="Tài khoản", text=f"{who} đã đăng nhập.")
    elif action == "login.locked":
        d.update(icon="Bảo mật", tone="danger", text="Tài khoản bị khóa tạm 15 phút vì nhập sai mật khẩu nhiều lần.")
    elif action == "user.register":
        d.update(icon="Tài khoản", tone="good", text=f"{who} đã tạo tài khoản.")
    else:
        d.update(text=f"{who} đã thực hiện thao tác «{action}».")
    return d
