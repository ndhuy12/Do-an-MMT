"""Kiểm thử câu chữ tiếng Việt của nhật ký (thuần Python)."""
import json

from app.humanize import actor_name, describe, diff_policy, fmt_minutes, ranges, schedule_summary

ROW = "0" * 14 + "1" * 28 + "0" * 6


def test_ranges_and_summary():
    assert ranges(ROW) == ["07:00–21:00"]
    assert ranges("1" * 48) == ["00:00–24:00"]
    assert ranges("0" * 48) == []
    we = "0" * 16 + "1" * 26 + "0" * 6
    assert schedule_summary([ROW] * 5 + [we] * 2) == ["Thứ 2 – Thứ 6: 07:00–21:00", "Thứ 7 – CN: 08:00–21:00"]


def test_fmt_minutes():
    assert fmt_minutes(90) == "1 giờ 30 phút" and fmt_minutes(45) == "45 phút" and fmt_minutes(1440) == "không giới hạn"


def test_child_create_is_a_sentence_not_a_code():
    d = describe("child.create", "Phụ huynh (a@b.c)", "Na", None, json.dumps({"name": "Na"}), {})
    assert d["text"] == "Phụ huynh (a@b.c) vừa thêm hồ sơ cho con Na."
    assert "child.create" not in d["text"] and "name" not in d["text"]


def test_policy_diff_reads_naturally():
    old = {"quota_min": [120] * 7, "blocked_domains": ["a.com"], "categories": {"games": "limit"}}
    new = {"quota_min": [90] * 7, "blocked_domains": ["a.com", "tiktok.com"], "categories": {"games": "block"}}
    lines = diff_policy(old, new)
    assert "Giới hạn mỗi ngày: 2 giờ → 1 giờ 30 phút" in lines
    assert "Chặn thêm trang web: tiktok.com" in lines
    assert "Loại «Trò chơi»: Tính vào giờ dùng → Chặn" in lines


def test_actor_names():
    assert actor_name("device:2", {}, {2: "PC Na"}) == "Thiết bị PC Na"
    assert actor_name("system", {}, {}) == "Hệ thống"
    assert actor_name("user:1", {1: {"email": "m@x.vn", "role": "parent"}}, {}) == "Phụ huynh (m@x.vn)"


def test_auto_close_changes_are_described():
    from app.humanize import diff_policy
    out = diff_policy({"auto_close": True, "warn_sec": 60}, {"auto_close": False, "warn_sec": 0})
    assert any("Tự đóng ứng dụng" in s and "đã tắt" in s for s in out)
    assert any("không báo trước" in s for s in out)
