# THREATMODEL.md — Mô hình mối đe dọa STRIDE & OWASP ASVS (OpenGuard Kids)

> Phạm vi: Toàn hệ thống OpenGuard Kids (OGK-Server, Dashboard phụ huynh/trẻ, Kênh HTTPS/WSS, OGK-Agent Service, DNS Proxy, ProcessGuard, SQLite/DPAPI cục bộ và Tray UI).
> Trạng thái: ✅ Đã hiện thực & có kiểm thử tự động · ⚠️ Rủi ro tồn dư (ngoài phạm vi phần mềm thuần, được ghi nhận trung thực trong M3).

---

## 1. Tài sản cần bảo vệ

| Mã | Tài sản | Lý do trọng yếu |
|---|---|---|
| A1 | Chính sách (lịch 7×48, hạn mức, ngân sách nhóm, danh sách chặn/cho phép) | Trẻ sửa được ⇒ vô hiệu hóa toàn bộ kiểm soát |
| A2 | Bộ đếm thời gian & sự kiện sử dụng | Nếu xóa/lùi được đồng hồ hay reboot xóa bộ đếm ⇒ quota vô nghĩa |
| A3 | Token thiết bị (`access`/`refresh`), `hmac_key`, khóa AES/DPAPI, mật khẩu phụ huynh & bí mật TOTP | Lộ ⇒ giả mạo Agent, Server hoặc chiếm quyền phụ huynh |
| A4 | Dữ liệu hoạt động & hồ sơ của trẻ vị thành niên | Dữ liệu cá nhân nhạy cảm của trẻ em |
| A5 | Tính minh bạch (Tray UI luôn hiện, Audit Log trẻ đọc được) | Chống biến công cụ thành phần mềm theo dõi lén (stalkerware) |

---

## 2. Ranh giới tin cậy (Trust Boundaries)
Xem sơ đồ chi tiết tại [`backend-server/ogk-server/docs/diagrams/01_kien_truc_trust_boundaries.mmd`](../backend-server/ogk-server/docs/diagrams/01_kien_truc_trust_boundaries.mmd):
1. **Vùng 1 — Phiên người dùng của trẻ (User Session: Trình duyệt, Tray UI)**: *Không tin cậy* (Standard User).
2. **Vùng 2 — Dịch vụ LocalSystem trên máy trẻ (`OGKAgent`, `LocalDNSProxy`, `ProcessGuard`, `C:\ProgramData\OGK`)**: Tin cậy cục bộ, bảo vệ bằng Windows ACL + DPAPI + AES-256-GCM.
3. **Vùng 3 — OGK-Server (FastAPI + SQLite WAL)**: Tin cậy; luôn xác thực lại danh tính thiết bị từ Bearer Token và lọc chủ sở hữu ở tầng SQL.

---

## 3. Bảng phân tích STRIDE (14 mối đe dọa — vượt mức tối thiểu 8)

| # | STRIDE | Mối đe dọa & Kịch bản tấn công | Biện pháp đối phó kỹ thuật đã triển khai | Trạng thái |
|---|---|---|---|---|
| T1 | **S** Spoofing | **Trẻ giả mạo Server** (cài CA giả / proxy MITM để phát hành chính sách nới lỏng) | TLS ≥ 1.2 + **Certificate Pinning SPKI-SHA256** trên cả `pair_helper.py`, HTTPS (`SyncWorker`) và WSS (`/ws/agent`). Không khớp mã ghim ⇒ từ chối kết nối ngay (`PinMismatchError`). | ✅ |
| T2 | **S** Spoofing | **Giả mạo Agent hoặc đoạt mã ghép đôi** | Mã ghép 8 ký tự (`32⁸ ≈ 10¹²`), hạn 10 phút, đánh dấu đã dùng nguyên tử (`UPDATE ... WHERE used=0`), rate-limit 10/phút/IP; access token HMAC hạn 15 phút; refresh token xoay vòng (lưu SHA-256). | ✅ |
| T3 | **T** Tampering | **Sửa chính sách trên đường truyền / gửi chữ ký rỗng / phát lại bản chính sách cũ (replay)** | Chính sách ký **HMAC-SHA256** bằng khóa riêng từng thiết bị; Agent từ chối bắt buộc cả chữ ký sai LẪN chữ ký rỗng và từ chối `policy_version < current_version`; cache & config lưu trong `C:\ProgramData\OGK` khóa ACL chỉ `SYSTEM`/`Admin` được ghi. | ✅ |
| T4 | **T** Tampering | **Trẻ chỉnh lùi đồng hồ Windows hoặc khởi động lại PC để kéo dài thời gian** | Đếm giờ bằng `time.monotonic()` + neo giờ Server mỗi nhịp tim (`clock_skew > 120s` ghi audit `clock.skew`, nhảy cục bộ `> 60s` ghi `clock_tamper`); trạng thái sử dụng trong ngày được lưu bền vững mã hóa (`cache:daily_usage`) để reboot không xóa quota. | ✅ |
| T5 | **T** Tampering | **Nhân đôi sự kiện hoặc chạy lặp lệnh khi mạng chập chờn** | Sự kiện có `UNIQUE(device_id, idempotency_key)` + `ON CONFLICT DO NOTHING`; lệnh có deduplication theo `cmd_id` và ACK cả trên WebSocket lẫn HTTPS (`POST /api/v1/commands/{id}/ack`). | ✅ |
| T6 | **R** Repudiation | **Phụ huynh hoặc trẻ phủ nhận thay đổi quy tắc / lệnh / gỡ cài đặt** | `audit_log` lưu đầy đủ ai, lúc nào, IP, giá trị cũ và mới cho mọi thao tác (chính sách, lệnh, tạm nghỉ, gỡ cài đặt, duyệt thưởng); trẻ (`child_view`) có toàn quyền đọc `/children/{id}/audit`. | ✅ |
| T7 | **I** Info Disclosure | **IDOR**: Phụ huynh B truy cập hồ sơ, báo cáo CSV/PDF, lệnh, nhiệm vụ hoặc thiết bị của phụ huynh A | Mọi truy vấn đi qua `visible_children(user)` lọc `parent_id` ngay tại SQL; trả `404` thống nhất (không phân biệt không tồn tại hay không thuộc quyền sở hữu). Có test IDOR bao phủ mọi endpoint. | ✅ |
| T8 | **I** Info Disclosure | **Đọc trộm token, khóa HMAC hoặc bí mật TOTP trên đĩa** | Máy trẻ: AES-256-GCM với khóa DEK bọc bằng Windows DPAPI (`LocalSystem` scope) + ACL `C:\ProgramData\OGK`. Server: bí mật TOTP mã hóa AES-256-GCM (khóa dẫn xuất từ `MASTER_KEY` env/file `0600`), refresh token chỉ lưu SHA-256. | ✅ |
| T9 | **I** Info Disclosure | **Brute-force mật khẩu phụ huynh / dò email tồn tại** | Argon2id (dự phòng scrypt), tối thiểu 10 ký tự, khóa tạm 15 phút sau 5 lần sai, rate-limit 10 lần/phút/IP (áp dụng cho cả `/login` và `/api/v1/uninstall-verify`), so sánh thời gian hằng (dummy hash), tùy chọn **TOTP 2FA**. | ✅ |
| T10 | **I/E** | **Chiếm phiên / Replay cookie sau khi đăng xuất / XSS / CSRF** | Cookie `HttpOnly; Secure; SameSite=Lax`, hạn phiên **12 giờ**, bảng `user_sessions` **hủy phiên phía máy chủ** ngay khi `/logout` (replay cookie cũ bị từ chối); CSRF token bắt buộc cho mọi POST; Jinja2 autoescape; `X-Frame-Options: DENY`, `nosniff`, HSTS. | ✅ |
| T11 | **D** Denial of Service | **Trẻ giết tiến trình Agent, cắt mạng hoặc spam gói sự kiện** | Service chạy `LocalSystem` + **SCM Recovery** tự khởi động lại sau 5 giây (`Setup-OGK.bat`); chế độ ngoại tuyến giữ chính sách đệm (fail-closed sau 7 ngày cảnh báo); giới hạn 500 sự kiện/lô; SQLite WAL + `busy_timeout=5000`; Dashboard báo trạng thái ngoại tuyến & `last_seen`. | ✅ |
| T12 | **E** Elevation | **Lạm dụng `child_view` hoặc Agent token để gọi chức năng quản trị / gỡ máy trái phép** | RBAC: `child_view` chỉ đọc (`403` cho mọi POST); thiết bị bị thu hồi lưu vào `revoked_devices` và đóng WS ngay (`code 4001`); gỡ cài đặt hợp pháp bắt buộc xác thực mật khẩu phụ huynh chủ sở hữu qua `/api/v1/uninstall-verify`. | ✅ |
| T13 | **E** Elevation | **Trẻ có quyền Administrator / Safe Mode / Boot USB** | Yêu cầu tài khoản Windows của trẻ là Standard User, khuyến nghị bật BitLocker + mật khẩu UEFI. Server phát hiện qua gián đoạn heartbeat (`last_seen`) và sự kiện `agent_stop`. | ⚠️ (M3) |
| T14 | **T** Tampering | **Đổi tên tệp `.exe` hoặc đổi DNS / bật DoH / DoT để vượt lọc** | `ProcessGuard` đối chiếu cả tên lẫn **SHA-256** tệp thực thi; DNS Lock ép `127.0.0.1`/`::1` định kỳ 5 giây; trả `NXDOMAIN` cho DoH Canary/Endpoint; tắt DoH Chrome/Edge/Brave/Firefox bằng Group Policy; chặn Firewall DoT cổng `853` và IP DoH phổ biến cổng `443`. | ✅ |

---

## 4. Hai kịch bản bắt buộc (Mục F5)

### Kịch bản 1 — Chính đứa trẻ là kẻ tấn công
| Hướng vượt rào | Cơ chế chặn / phát hiện | Giới hạn tồn dư |
|---|---|---|
| Đổi tên `notepad.exe` → `game.exe` hoặc đổi tên game thành `word.exe` | `ProcessGuard` băm SHA-256 tệp `.exe` (có cache) và đối chiếu không phụ thuộc tên tệp | Không (trừ khi tự biên dịch lại mã nguồn tạo hash khác) |
| Đổi DNS card mạng sang `8.8.8.8` / bật DoH / DoT | `dns_lock.py` khôi phục `127.0.0.1` mỗi 5s; trả `NXDOMAIN` cho Canary + 21 endpoint DoH; tắt DoH qua HKLM Policy; tường lửa chặn TCP 853 & IP DoH 443 | VPN/proxy mã hóa cấp ứng dụng (cổng 443 đích bất kỳ) khó chặn tuyệt đối ở tầng DNS — ghi nhận trong M3 |
| Lùi đồng hồ Windows 3 giờ hoặc khởi động lại máy | `TrustedClock` (`time.monotonic()` + giờ Server) + lưu `cache:daily_usage` mã hóa xuống SQLite | Ngoại tuyến kéo dài > 7 ngày: duy trì fail-closed bản đệm gần nhất |
| Sửa file cấu hình / cache SQLite / sửa gói tin mạng | ACL `C:\ProgramData\OGK` (chỉ SYSTEM/Admin), AES-256-GCM + DPAPI, HMAC-SHA256 chính sách, TLS Pinning | Nếu trẻ có quyền Administrator/SYSTEM thì kiểm soát cục bộ bị vượt (T13) |
| Giết dịch vụ `OGKAgent` | Chạy `LocalSystem` (Standard User không có quyền kill) + SCM Recovery tự khởi động lại trong 5 giây | Quyền Admin / Safe Mode / USB Boot (T13) |

### Kịch bản 2 — Sản phẩm bị lạm dụng làm phần mềm theo dõi người lớn (*stalkerware*)
| Nguy cơ lạm dụng | Biện pháp kỹ thuật & chính sách ngăn chặn |
|---|---|
| Cài lén, chạy ẩn không để người dùng biết | **Cấm tuyệt đối chế độ ẩn**: Tray Icon luôn hiển thị; `AntiStalkerwareWatchdog` tạm dừng toàn bộ giám sát (DNS filter, ProcessGuard, đếm giờ) nếu không nhận xác nhận `icon_visible=True` quá 30 giây và ghi sự kiện `tray_hidden`. |
| Ghi lén nội dung riêng tư | Lược đồ sự kiện tối giản 7 trường F3; **tuyệt đối không** có keylogger, chụp màn hình, webcam, micro, hay lưu URL đầy đủ. |
| Theo dõi mà nạn nhân không biết ai đang cấu hình | Màn hình **"Hôm nay em đã dùng gì"** trên Tray UI và tài khoản `child_view` cho phép người dùng máy xem trực tiếp toàn bộ thống kê và **nhật ký mọi thay đổi chính sách/ghép đôi** (ai, lúc nào, IP nào). |
| Lưu trữ dữ liệu vô thời hạn | Tự xóa sau **90 ngày** (`retention.py`); nút xóa sạch đồng bộ cả Server lẫn `VACUUM` cục bộ. |
| Phạm vi pháp lý | `README.md` và `PRIVACY.md` nêu rõ chỉ được dùng cho trẻ vị thành niên dưới sự đồng ý của phụ huynh và sự biết của trẻ. |

---

## 5. Checklist đối chiếu OWASP ASVS 4.0 (Yêu cầu Mục 8)

| Mã ASVS | Yêu cầu chuẩn OWASP ASVS | Hiện thực trong OpenGuard Kids | Kiểm chứng |
|---|---|---|---|
| **V2.1.1** | Mật khẩu tối thiểu 12 (hoặc ≥ 10 theo đặc tả đồ án), không cắt ngắn vô lý | Bắt buộc mật khẩu ≥ 10 ký tự ở cả client & server (`web.py`, `create_user.py`) | `test_register_requires_matching_password_confirmation` |
| **V2.2.1** | Chống brute-force & credential stuffing | Rate-limit 10 lần/phút/IP (`login_limiter`) + khóa tạm 15 phút sau 5 lần sai + dummy hash chống timing attack | `test_login_lockout_after_5_failures`, `test_login_rate_limit_per_ip` |
| **V2.4.1** | Lưu mật khẩu bằng thuật toán băm kháng GPU có salt ngẫu nhiên | Argon2id (`argon2-cffi`) ưu tiên, dự phòng `scrypt` (N=16384, r=8, p=1) (`security.py`) | `test_password_hash_roundtrip` |
| **V2.8.1** | Hỗ trợ xác thực hai yếu tố TOTP (điểm cộng F5) | RFC 6238 TOTP (`/account/2fa`), bí mật mã hóa AES-256-GCM trong DB | `test_totp_2fa_setup_and_login_flow` |
| **V3.2.1** | Sinh session ID ngẫu nhiên có entropy cao, xoay sau đăng nhập | `secrets.token_urlsafe(32)` + `request.session.clear()` chống session fixation (`web.py`, `deps.py`) | `test_logout_revokes_server_session` |
| **V3.3.1** | Đăng xuất hủy phiên phía máy chủ; giới hạn thời gian sống phiên | Bảng `user_sessions` đánh dấu `revoked=True` khi `/logout`, hạn phiên tối đa **12 giờ** (`SESSION_MAX_AGE = 43200`) | `test_logout_revokes_server_session` |
| **V3.4.1–V3.4.3** | Cookie đặt `HttpOnly`, `Secure`, `SameSite=Lax` | Starlette `SessionMiddleware` với `https_only=COOKIE_SECURE`, `same_site="lax"`, `HttpOnly` mặc định | `test_session_cookie_flags_when_secure_enabled` |
| **V4.1.3 & V4.2.1** | Nguyên tắc đặc quyền tối thiểu & chống IDOR ở tầng truy vấn | 3 vai trò `parent`, `child_view`, `admin`; mọi truy vấn đi qua `visible_children(user)` lọc `parent_id` trong SQL | `test_idor_other_parent_cannot_touch_child_or_device`, `test_child_view_is_read_only` |
| **V4.2.2** | Chống CSRF cho mọi thao tác thay đổi trạng thái | `csrf_protect` kiểm tra `X-CSRF-Token` hoặc `csrf_token` bằng `hmac.compare_digest` trên mọi POST | `test_csrf_required` |
| **V5.1.3** | Kiểm tra hợp lệ đầu vào chặt chẽ bằng schema | Pydantic (`EnrollIn`, `HeartbeatIn`, `EventBatch`, `ExtraTimeIn`, `UninstallVerifyIn`) + `validate_policy_body()` | `test_invalid_rejected`, `test_events_reject_foreign_device_id_and_bad_type` |
| **V6.2.1 & V6.4.1** | Mã hóa trường nhạy cảm bằng AEAD (AES-GCM), không hardcode khóa | AES-256-GCM trên Server (`MASTER_KEY` env / file `0600`) và Agent (DEK bọc bằng Windows DPAPI) | `test_aes_gcm_tamper_detection_and_anti_stalkerware_watchdog`, `test_server_aes_gcm_roundtrip_and_tamper` |
| **V7.1.1 & V7.2.1** | Ghi nhật ký sự kiện bảo mật không chứa bí mật | `AuditLog` ghi đăng nhập, khóa tài khoản, đổi chính sách, lệnh, thu hồi, gỡ cài đặt, lệch đồng hồ — không ghi mật khẩu/token | `test_policy_update_bumps_version_and_audits`, `test_legitimate_uninstall_verify` |
| **V8.3.4** | Bảo vệ dữ liệu lưu cục bộ bằng quyền truy cập hệ điều hành | `enforce_windows_acl()` khóa `C:\ProgramData\OGK` chỉ `SYSTEM` và `Administrators` được ghi | `install_service.ps1`, `local_store.py` |
| **V9.1.1 & V9.2.1** | TLS ≥ 1.2 và xác thực chứng chỉ máy chủ chống MITM | Uvicorn TLS 1.2+ + `tls_pinning.py` / `cert_pinning.py` ghim SPKI-SHA256 trên cả HTTPS và WSS | `test_per_day_quota_and_policy_replay_and_pin_rejection` |
| **V13.2.1** | Xác thực và thu hồi token API thiết bị | Bearer access token 15 phút + refresh token xoay vòng + bảng `revoked_devices` từ chối tức thì | `test_revoked_device_loses_access_and_refresh_rotates` |
