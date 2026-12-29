import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Callable, Optional


class LockDecision(Enum):
    ALLOW = "allow"
    GRACE_PERIOD = "grace_period"
    LOCK_QUOTA = "lock_quota"
    LOCK_SCHEDULE = "lock_schedule"


@dataclass
class TimePolicy:
    policy_id: str
    weekday_quota_sec: int           # Ví dụ: 5400 (90 phút)
    weekend_quota_sec: int
    # Ma trận 7x48 (0=Thứ 2..6=Chủ nhật; 48 khung 30 phút). True = cho phép
    schedule_matrix: list[list[bool]]
    timezone_offset_sec: int = 7 * 3600  # UTC+7 mặc định
    daily_quotas_sec: Optional[list[int]] = None  # Nếu đủ 7 ngày (T2..CN) thì ưu tiên theo đúng thứ trong tuần
    grace_period_sec: int = 60       # 60 giây ân hạn lưu bài (cấu hình được từ warn_sec)
    # Ngân sách theo nhóm ứng dụng (phút/ngày, 0 = không giới hạn) — F1 Nên có
    app_group_budgets_min: dict[str, int] = field(
        default_factory=lambda: {"education": 0, "entertainment": 60, "social": 30, "games": 45}
    )
    # Gợi ý nghỉ mắt theo quy tắc 20-20-20 (mỗi 20 phút = 1200 giây) — F3 Có thì tốt
    eye_break_enabled: bool = True
    eye_break_interval_sec: int = 20 * 60


@dataclass
class TickResult:
    decision: LockDecision
    remaining_sec: int
    warning_minutes: Optional[int] = None
    clock_tampered: bool = False
    tamper_delta_sec: float = 0.0
    eye_break_due: bool = False


class TrustedClock:
    """Đồng hồ tin cậy dựa trên Monotonic Clock, chống chỉnh lùi giờ hệ thống."""

    def __init__(
        self,
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_fn: Callable[[], float] = time.time,
        tamper_jump_threshold_sec: float = 60.0,
    ) -> None:
        self._mono = monotonic_fn
        self._wall = wall_fn
        self._threshold = tamper_jump_threshold_sec

        self._anchor_utc: float = self._wall()
        self._anchor_mono: float = self._mono()
        self._last_sys_wall: float = self._wall()
        self._last_mono: float = self._anchor_mono

    def sync_with_server(self, server_utc_ts: float) -> tuple[bool, float]:
        """Neo lại mốc thời gian chuẩn từ Server tại mỗi nhịp tim 60s."""
        now_mono = self._mono()
        now_wall = self._wall()
        drift = abs(now_wall - server_utc_ts)
        self._anchor_utc = server_utc_ts
        self._anchor_mono = now_mono
        self._last_sys_wall = now_wall
        self._last_mono = now_mono
        return (drift > self._threshold, drift)

    def now_trusted_utc(self) -> float:
        return self._anchor_utc + (self._mono() - self._anchor_mono)

    def detect_wall_tamper(self) -> tuple[bool, float]:
        """Phát hiện đột biến đồng hồ tường cục bộ so với bước tiến đơn điệu."""
        now_mono = self._mono()
        now_wall = self._wall()
        delta_mono = now_mono - self._last_mono
        delta_wall = now_wall - self._last_sys_wall
        jump = abs(delta_wall - delta_mono)

        self._last_mono = now_mono
        self._last_sys_wall = now_wall
        return (jump > self._threshold, jump)


class ScreenTimeEngine:
    """Bộ đếm thời gian thực, loại trừ lúc khóa máy / idle > 5 phút, xử lý 60s ân hạn."""

    IDLE_LIMIT_SEC = 300        # 5 phút không thao tác -> dừng đếm
    GRACE_PERIOD_SEC = 60       # 60 giây ân hạn lưu bài
    MAX_TICK_CLAMP_SEC = 10.0   # Chống cộng oan thời gian máy Sleep
    WARNING_MARKS = (600, 300, 60)  # Cảnh báo 10, 5, 1 phút

    def __init__(self, clock: TrustedClock, policy: TimePolicy) -> None:
        self.clock = clock
        self.policy = policy
        self.used_today_sec: float = 0.0
        self.bonus_sec: int = 0
        self.group_used_sec: dict[str, float] = {}
        self._current_day_key: str = self._local_day_key()
        self._last_tick_mono: float = clock._mono()
        self._grace_started_mono: Optional[float] = None
        self._fired_warnings: set[int] = set()
        self._continuous_active_sec: float = 0.0

    def export_daily_state(self) -> dict:
        """Xuất trạng thái bộ đếm trong ngày để lưu bền vững xuống LocalStorage (chống khởi động lại xóa quota)."""
        return {
            "day_key": self._current_day_key,
            "used_today_sec": round(self.used_today_sec, 2),
            "bonus_sec": int(self.bonus_sec),
            "group_used_sec": {k: round(v, 2) for k, v in self.group_used_sec.items()},
        }

    def restore_daily_state(self, state: dict) -> bool:
        """Khôi phục bộ đếm nếu vẫn cùng ngày tin cậy."""
        if not isinstance(state, dict) or state.get("day_key") != self._current_day_key:
            return False
        self.used_today_sec = max(0.0, float(state.get("used_today_sec", 0.0)))
        self.bonus_sec = max(0, int(state.get("bonus_sec", 0)))
        raw_groups = state.get("group_used_sec")
        if isinstance(raw_groups, dict):
            self.group_used_sec = {str(k): max(0.0, float(v)) for k, v in raw_groups.items()}
        return True

    def record_group_usage(self, group: str, elapsed_sec: float) -> float:
        """Bộ đếm độc lập cho từng nhóm ứng dụng (vd: education không giới hạn, games 45 phút)."""
        if not group or elapsed_sec <= 0:
            return self.group_used_sec.get(group, 0.0)
        g = group.strip().lower()
        self.group_used_sec[g] = self.group_used_sec.get(g, 0.0) + elapsed_sec
        return self.group_used_sec[g]

    def group_remaining_sec(self, group: str) -> Optional[int]:
        """Trả về số giây còn lại của nhóm; None nếu không giới hạn (budget = 0)."""
        g = group.strip().lower()
        budget_min = int(self.policy.app_group_budgets_min.get(g, 0))
        if budget_min <= 0:
            return None
        used = self.group_used_sec.get(g, 0.0)
        return int(max(0.0, budget_min * 60 - used))

    def is_group_budget_exhausted(self, group: str) -> bool:
        rem = self.group_remaining_sec(group)
        return rem is not None and rem <= 0

    def exhausted_groups(self) -> set[str]:
        return {
            g for g in self.policy.app_group_budgets_min
            if self.is_group_budget_exhausted(g)
        }

    def _local_dt(self) -> datetime:
        ts = self.clock.now_trusted_utc() + self.policy.timezone_offset_sec
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    def _local_day_key(self) -> str:
        return self._local_dt().strftime("%Y-%m-%d")

    def _daily_quota_sec(self) -> int:
        wd = self._local_dt().weekday()  # 0..4 ngày thường, 5..6 cuối tuần
        if self.policy.daily_quotas_sec and len(self.policy.daily_quotas_sec) == 7:
            base = int(self.policy.daily_quotas_sec[wd])
        else:
            base = self.policy.weekend_quota_sec if wd >= 5 else self.policy.weekday_quota_sec
        return base + self.bonus_sec

    def _is_in_allowed_schedule(self) -> bool:
        dt = self._local_dt()
        slot = dt.hour * 2 + (1 if dt.minute >= 30 else 0)
        return bool(self.policy.schedule_matrix[dt.weekday()][slot])

    def grant_bonus_minutes(self, minutes: int) -> None:
        """Hỗ trợ lệnh khẩn '+15 phút' từ phụ huynh."""
        self.bonus_sec += minutes * 60
        self._grace_started_mono = None  # Hủy trạng thái ân hạn nếu đang hết giờ
        rem = max(0.0, self._daily_quota_sec() - self.used_today_sec)
        for mark in list(self._fired_warnings):
            if rem > mark:
                self._fired_warnings.discard(mark)

    def tick(self, is_screen_locked: bool, user_idle_sec: float, active_group: Optional[str] = None) -> TickResult:
        now_mono = self.clock._mono()
        tampered, delta = self.clock.detect_wall_tamper()

        # Reset quota chỉ khi ngày tin cậy (dựa trên TrustedClock) sang ngày mới
        day_key = self._local_day_key()
        if day_key != self._current_day_key:
            self._current_day_key = day_key
            self.used_today_sec = 0.0
            self.bonus_sec = 0
            self.group_used_sec.clear()
            self._grace_started_mono = None
            self._fired_warnings.clear()
            self._continuous_active_sec = 0.0

        elapsed = max(0.0, now_mono - self._last_tick_mono)
        self._last_tick_mono = now_mono

        # Chặn trên bước tiến nếu máy vừa thức dậy sau Sleep/Hibernate
        if elapsed > self.MAX_TICK_CLAMP_SEC:
            elapsed = 0.0

        # Chỉ tính giờ khi máy KHÔNG khóa và người dùng thao tác trong 5 phút gần nhất
        eye_break_due = False
        if not is_screen_locked and user_idle_sec < self.IDLE_LIMIT_SEC:
            self.used_today_sec += elapsed
            if active_group:
                self.record_group_usage(active_group, elapsed)
            # Theo dõi quy tắc nghỉ mắt 20-20-20 (nhìn xa 20 giây sẽ tự reset)
            if user_idle_sec >= 20.0:
                self._continuous_active_sec = 0.0
            elif self.policy.eye_break_enabled and self.policy.eye_break_interval_sec > 0:
                self._continuous_active_sec += elapsed
                if self._continuous_active_sec >= self.policy.eye_break_interval_sec:
                    eye_break_due = True
                    self._continuous_active_sec = 0.0
        else:
            self._continuous_active_sec = 0.0

        total_quota = self._daily_quota_sec()
        remaining = int(max(0.0, total_quota - self.used_today_sec))

        # 1. Kiểm tra khung giờ lịch tuần 7x48 (khóa trong <= 5 giây nếu ngoài khung)
        if not self._is_in_allowed_schedule():
            return TickResult(LockDecision.LOCK_SCHEDULE, remaining, None, tampered, delta, False)

        # 2. Kiểm tra cảnh báo 10, 5, 1 phút (chỉ bắn mốc < tổng hạn mức để quota 3 phút không bắn cảnh báo 10 phút)
        warning_min: Optional[int] = None
        for mark in self.WARNING_MARKS:
            if total_quota <= mark:
                self._fired_warnings.add(mark)
                continue
            if remaining <= mark and mark not in self._fired_warnings and remaining > 0:
                self._fired_warnings.add(mark)
                warning_min = mark // 60
                break

        # 3. Hết hạn mức -> Kích hoạt khoảng ân hạn lưu bài (mặc định 60 giây) trước khi khóa cứng
        grace_sec = max(0, int(getattr(self.policy, "grace_period_sec", self.GRACE_PERIOD_SEC)))
        if remaining <= 0:
            if grace_sec == 0:
                return TickResult(LockDecision.LOCK_QUOTA, 0, None, tampered, delta, False)
            if self._grace_started_mono is None:
                self._grace_started_mono = now_mono
                return TickResult(LockDecision.GRACE_PERIOD, 0, None, tampered, delta, False)
            if (now_mono - self._grace_started_mono) < grace_sec:
                return TickResult(LockDecision.GRACE_PERIOD, 0, None, tampered, delta, False)
            return TickResult(LockDecision.LOCK_QUOTA, 0, None, tampered, delta, False)

        return TickResult(LockDecision.ALLOW, remaining, warning_min, tampered, delta, eye_break_due)