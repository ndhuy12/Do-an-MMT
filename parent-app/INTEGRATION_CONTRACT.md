# HỢP ĐỒNG TÍCH HỢP — PHẦN CỦA THÀNH VIÊN 1 (`ogk_infra/`)

Gói này chỉ chứa **đúng phạm vi của Thành viên 1**:
1. **DNS Proxy cục bộ (`127.0.0.1:53`)**: Reverse-Domain Trie, bộ 217 tên miền 6 nhóm, chặn tên miền/tên miền con, SafeSearch (`CNAME` + `A`), chặn DoH (`NXDOMAIN`).
2. **Kiểm soát tiến trình (`ProcessGuard`)**: Quét tiến trình thời gian thực bằng `psutil` + băm `SHA-256` (có cache chống tốn CPU, chống đổi tên `.exe`).
3. **Khóa cấu hình DNS Windows (`dns_lock.py`)**: Ép DNS card mạng về `127.0.0.1` + chặn DoT cổng `853` + khôi phục DHCP.
4. **Windows Service (`windows_service.py`)**: Chạy dưới quyền `LocalSystem` + cấu hình SCM Recovery tự khởi động lại.

> **Không chứa** code Server (TV2) và **không đè** lên phần IPC / Offline Sync / DPAPI / Monotonic Clock / Tray UI (TV3).

---

## 1. Cách gộp vào repo chung của nhóm
Copy nguyên thư mục `ogk_infra/`, `tests/test_tv1_infra.py`, `scripts/benchmark_dns_m4.py` vào thư mục gốc dự án (ngang hàng với `app/` và `agent_side/`):

```text
ogk-project/
├── app/                     # Phần TV2 (Server Core & Web UI)
├── agent_side/              # Phần TV3 (IPC, DPAPI, Heartbeat, Offline Sync, Tray UI)
├── ogk_infra/               # <-- PHẦN TV1 (Copy nguyên thư mục này vào)
│   ├── __init__.py
│   ├── domain_trie.py       # Reverse-Domain Trie + 217 domains + DoH + SafeSearch
│   ├── dns_proxy.py         # UDP RFC 1035 DNS Proxy
│   ├── dns_lock.py          # Khóa DNS card mạng & rule Firewall DoT 853
│   ├── process_guard.py     # Quét tiến trình psutil + SHA-256 cache
│   ├── engine.py            # Facade duy nhất để TV3 gọi (InfraEngine)
│   ├── windows_service.py   # Vỏ Windows Service LocalSystem + Hook cho TV3
│   └── cli_demo.py          # Chạy test độc lập TV1
├── scripts/
│   └── benchmark_dns_m4.py  # Script đo độ trễ p50/p95 & kiểm tra 50 domain chặn / 20 edu
└── tests/
    └── test_tv1_infra.py    # Bộ Unit Test tự động cho TV1
```

Cài thư viện cho TV1 (1 lần):
```powershell
.venv\Scripts\activate
pip install -r requirements_tv1.txt
```

---

## 2. Cách TV3 ghép code của mình vào `ogk_infra` (Chỉ đúng 3 điểm chạm!)

TV3 **không cần sửa bất kỳ dòng nào bên trong `ogk_infra/`**. Chỉ cần import `InfraEngine` và nối 3 hàm sau:

```python
from ogk_infra import InfraEngine

# Điểm chạm 1: Nhận sự kiện từ TV1 -> TV3 đẩy vào SQLite Offline Queue & báo Tray UI qua IPC
# Lưu ý: event_dict đã khớp 100% schema POST /api/v1/events của Server TV2!
def tv3_on_event(event_dict: dict, reason: str):
    # event_dict = {"ts": ..., "type": "blocked_domain"|"blocked_app"|"app_stop"|...,
    #               "subject": ..., "duration_sec": ..., "policy_id": ..., "idempotency_key": UUID}
    tv3_local_store.push_event(event_dict)
    if event_dict["type"] in ("blocked_domain", "blocked_app"):
        tv3_ipc.notify_tray_popup(event_dict["subject"], reason)

# Điểm chạm 2: Cung cấp trạng thái thời gian & cờ Anti-stalkerware từ TV3 cho TV1
def tv3_get_runtime_state() -> tuple[int, int, bool]:
    # Trả về: (used_sec_today, extra_minutes_today, is_tray_ui_visible)
    # Nếu is_tray_ui_visible == False -> DNS Proxy & ProcessGuard của TV1 TỰ ĐỘNG tạm dừng!
    return (tv3_counter.used_sec_today, tv3_counter.extra_min, tv3_ipc.is_tray_alive())

# Khởi tạo & chạy hạ tầng TV1
infra = InfraEngine(
    dns_port=53530,                  # Đổi thành 53 khi chạy quyền Administrator/LocalSystem
    enable_dns_lock=False,           # Đổi thành True khi chạy quyền Administrator/LocalSystem
    on_event=tv3_on_event,
    get_runtime_state=tv3_get_runtime_state,
)
infra.start()

# Điểm chạm 3: Mỗi khi TV3 tải Policy mới từ GET /api/v1/policy và xác thực xong HMAC (TV2)
infra.apply_policy(verified_policy_dict)
```

### Cách TV3 chạy chung bên trong Windows Service (`LocalSystem`) của TV1
Khi cần đóng gói chạy thành 1 Windows Service duy nhất, TV3 chỉ cần tạo file `agent_side/tv3_runtime.py` có 1 hàm duy nhất:
```python
def run_agent_with_infra(stop_event):
    # TV3 khởi tạo InfraEngine(dns_port=53, enable_dns_lock=True, ...)
    # chạy cùng vòng lặp Heartbeat / WebSocket / IPC cho đến khi stop_event.is_set()
    ...
```
File `ogk_infra/windows_service.py` đã viết sẵn cơ chế tự nhận diện `agent_side.tv3_runtime.run_agent_with_infra` — cài dịch vụ bằng `install_service_admin.bat` là chạy trọn gói cả 3 thành viên!

---

## 3. Kiểm thử độc lập phần TV1 (Trước khi ghép)
```powershell
# 1. Chạy toàn bộ Unit Test TV1
pytest tests/test_tv1_infra.py -v

# 2. Chạy đo hiệu năng M4 & xác nhận >= 95% chặn (50 domain) + 0% FP (20 edu)
python scripts/benchmark_dns_m4.py

# 3. Chạy thử DNS Proxy + chặn Notepad độc lập
python -m ogk_infra.cli_demo --dns-port 53530 --block-domain roblox.com --block-app notepad.exe
```
