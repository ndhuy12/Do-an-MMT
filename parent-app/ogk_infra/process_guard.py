"""Kiểm soát ứng dụng theo thời gian thực (Mục F2 - Phần TV1).
- Quét tiến trình bằng psutil.
- Đối chiếu tên tiến trình KẾT HỢP mã băm SHA-256 của tệp .exe (chống đổi tên file để lách).
- Cache SHA-256 theo bộ ba (exe_path, st_mtime, st_size) để tối ưu CPU/RAM (Mục M4).
- Ghi nhận thời lượng ứng dụng (app_start / app_stop) và tín hiệu chặn (blocked_app).
"""
from __future__ import annotations

import hashlib
import os
import time
from typing import Callable

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore[assignment]

from .dns_proxy import PolicySnapshot

# Ánh xạ nhóm ứng dụng phổ biến để áp dụng ngân sách theo nhóm (F1 - Nên có)
APP_GROUP_MAP: dict[str, str] = {
    "robloxplayerbeta.exe": "games", "roblox.exe": "games", "steam.exe": "games",
    "epicgameslauncher.exe": "games", "leagueclient.exe": "games", "valorant.exe": "games",
    "minecraftlauncher.exe": "games", "genshinimpact.exe": "games", "garena.exe": "games",
    "discord.exe": "social", "zalo.exe": "social", "telegram.exe": "social",
    "spotify.exe": "entertainment", "netflix.exe": "entertainment",
}

# Danh sách trắng tiến trình hệ thống tối quan trọng của Windows
SYSTEM_WHITELIST: set[str] = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
    "explorer.exe", "dwm.exe", "taskhostw.exe", "sihost.exe",
    "fontdrvhost.exe", "spoolsv.exe", "python.exe", "pythonw.exe",
    "conhost.exe", "cmd.exe", "powershell.exe",
}


class ProcessGuard:
    def __init__(
        self,
        policy: PolicySnapshot,
        on_event_fn: Callable[[str, str, int, str], None] | None = None,
    ) -> None:
        """on_event_fn(event_type, app_name, duration_sec, reason)"""
        self.policy = policy
        self.on_event_fn = on_event_fn
        self._hash_cache: dict[tuple[str, float, int], str] = {}
        self._active_procs: dict[int, tuple[str, float]] = {}

    def compute_exe_sha256(self, exe_path: str | None) -> str:
        """Tính SHA-256 của tệp .exe (đọc theo chunk 64KB, có cache theo mtime/size)."""
        if not exe_path or not os.path.isfile(exe_path):
            return ""
        try:
            st = os.stat(exe_path)
            key = (exe_path.lower(), st.st_mtime, st.st_size)
            cached = self._hash_cache.get(key)
            if cached is not None:
                return cached
            h = hashlib.sha256()
            with open(exe_path, "rb") as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            digest = h.hexdigest().lower()
            if len(self._hash_cache) > 2000:
                self._hash_cache.clear()
            self._hash_cache[key] = digest
            return digest
        except (OSError, PermissionError):
            return ""

    def scan_once(self) -> list[dict[str, str]]:
        """Quét một vòng toàn bộ tiến trình đang chạy.
        Trả về danh sách các tiến trình vừa bị buộc dừng (terminated).
        """
        if psutil is None:
            return []

        with self.policy._lock:
            blocked_rules = list(self.policy.blocked_apps)
            allowed_rules = list(getattr(self.policy, "allowed_apps", []))
            auto_close = bool(getattr(self.policy, "auto_close", True))
            exhausted_groups = set(getattr(self.policy, "exhausted_groups", set()))

        blocked_names = {r["name"].lower() for r in blocked_rules if r.get("name")}
        blocked_hashes = {r["sha256"].lower() for r in blocked_rules if r.get("sha256")}
        allowed_names = {r["name"].lower() for r in allowed_rules if r.get("name")}
        allowed_hashes = {r["sha256"].lower() for r in allowed_rules if r.get("sha256")}

        now_mono = time.monotonic()
        current_pids: set[int] = set()
        killed: list[dict[str, str]] = []

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                pid = info["pid"]
                name = (info.get("name") or "").strip()
                if not name:
                    continue
                name_low = name.lower()
                current_pids.add(pid)

                if pid not in self._active_procs and name_low not in SYSTEM_WHITELIST:
                    self._active_procs[pid] = (name, now_mono)
                    if self.on_event_fn:
                        self.on_event_fn("app_start", name, 0, "Started")

                if name_low in SYSTEM_WHITELIST:
                    continue

                # Danh sách cho phép (Allowlist) ưu tiên hơn danh sách chặn (F2)
                if name_low in allowed_names:
                    continue
                exe_hash = ""
                if allowed_hashes or blocked_hashes:
                    exe_hash = self.compute_exe_sha256(info.get("exe"))
                if exe_hash and exe_hash in allowed_hashes:
                    continue

                matched_reason = ""
                if name_low in blocked_names:
                    matched_reason = f"Trùng tên ứng dụng bị chặn ({name})"
                elif exe_hash and exe_hash in blocked_hashes:
                    matched_reason = (
                        f"Trùng mã băm SHA-256 ({exe_hash[:12]}...) dù đổi tên thành {name}"
                    )
                elif exhausted_groups and APP_GROUP_MAP.get(name_low) in exhausted_groups:
                    grp = APP_GROUP_MAP[name_low]
                    matched_reason = f"Đã hết ngân sách thời gian riêng cho nhóm ứng dụng '{grp}'"

                if matched_reason:
                    if auto_close:
                        proc.terminate()
                        killed.append({"pid": str(pid), "name": name, "reason": matched_reason})
                    if self.on_event_fn:
                        self.on_event_fn("blocked_app", name, 0, matched_reason)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Ghi nhận app_stop kèm duration_sec (khớp Top 10 ứng dụng của Server TV2)
        closed_pids = set(self._active_procs.keys()) - current_pids
        for pid in closed_pids:
            app_name, t_start = self._active_procs.pop(pid)
            dur = max(1, int(now_mono - t_start))
            if self.on_event_fn:
                self.on_event_fn("app_stop", app_name, dur, "Stopped")

        return killed
