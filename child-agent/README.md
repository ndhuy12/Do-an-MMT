# OGK Child-Agent (Windows Service + Tray UI + Timekeeping + Offline Sync)

Thư mục này chứa mã nguồn phía máy trẻ của hệ thống OpenGuard Kids:

- `src/main_service.py`: Windows Service (`OGKAgent`, chạy dưới `LocalSystem`), tích hợp `InfraEngine` (DNS Proxy + ProcessGuard + DNS Lock), `ScreenTimeEngine`, `SyncWorker`, `LocalStorage` và `NamedPipeIPCServer`.
- `src/timekeeping/trusted_clock.py`: Đồng hồ tin cậy dựa trên `time.monotonic()`, đối chiếu giờ Server mỗi nhịp tim, chống chỉnh lùi đồng hồ, hỗ trợ hạn mức theo từng ngày, ngân sách độc lập theo nhóm ứng dụng, cảnh báo 10/5/1 phút, khoảng ân hạn 60 giây, gợi ý nghỉ mắt 20-20-20 và lưu bền vững trạng thái ngày.
- `src/timekeeping/win32_idle_session.py`: Đo idle (`GetLastInputInfo` chống tràn 32-bit), phát hiện khóa màn hình (`WTSSessionInfoEx` + `OpenInputDesktop`), khóa phiên an toàn (`WTSDisconnectSession` / `LockWorkStation`).
- `src/storage/local_store.py`: SQLite WAL (`PRAGMA secure_delete=ON`), mã hóa trường nhạy cảm AES-256-GCM với khóa DEK bọc bằng Windows DPAPI, áp đặt Windows ACL (`C:\ProgramData\OGK` chỉ `SYSTEM` & `Administrators` được ghi), Outbox có `idempotency_key` UUID và `secure_wipe_all()` + `VACUUM`.
- `src/sync/sync_worker.py` & `src/sync/tls_pinning.py`: Heartbeat, WebSocket lệnh khẩn (`lock`, `unlock`, `add_time`, `wipe_data`, `pause_monitoring`, `resume_monitoring`), xác thực HMAC-SHA256 chính sách bắt buộc (chống replay & chữ ký rỗng), ACK lệnh chống lặp, ghim chứng chỉ SPKI-SHA256, Exponential Backoff + Full Jitter và chính sách hết hạn ngoại tuyến 7 ngày (fail-closed).
- `src/ipc/ipc_pipe.py` & `src/ipc/named_pipe_client.py`: Giao tiếp Named Pipe (`\\.\pipe\OGK_Agent_IPC_v1`) có ACL + framing 4-byte + token cục bộ constant-time + `AntiStalkerwareWatchdog`.
- `src/tray_ui/tray_app.py`: Giao diện khay hệ thống minh bạch cho trẻ (đồng hồ còn lại, màn hình *"Hôm nay em đã dùng gì"* có biểu tượng minh họa, popup giải thích lý do chặn, xin thêm giờ, nhắc nghỉ mắt 20-20-20, gỡ cài đặt có mật khẩu phụ huynh).

## Kiểm thử
```powershell
set PYTHONPATH=src
python -m pytest -v
```
