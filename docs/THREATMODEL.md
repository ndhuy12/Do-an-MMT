# Mô hình mối đe dọa STRIDE và đối chiếu OWASP ASVS — OpenGuard Kids

Phạm vi đánh giá bao phủ toàn bộ hệ thống OpenGuard Kids gồm máy chủ FastAPI, giao diện web phụ huynh và trẻ, kênh truyền HTTPS/WSS, dịch vụ Windows `OGKAgent`, máy chủ DNS cục bộ, bộ kiểm soát tiến trình, kho SQLite/DPAPI cục bộ và giao diện khay hệ thống.

---

## 1. Tài sản cần bảo vệ

| Mã | Tài sản | Rủi ro nếu bị xâm phạm |
|---|---|---|
| A1 | Bộ chính sách gồm lịch 7×48, hạn mức, ngân sách nhóm, danh sách chặn và cho phép | Trẻ sửa được sẽ vô hiệu hóa toàn bộ quy tắc quản lý |
| A2 | Bộ đếm thời gian và hàng đợi sự kiện sử dụng | Chỉnh lùi đồng hồ hoặc khởi động lại xóa bộ đếm sẽ làm vô hiệu hạn mức ngày |
| A3 | Token thiết bị, `hmac_key`, khóa AES/DPAPI, mật khẩu phụ huynh và bí mật TOTP | Lộ khóa dẫn đến giả mạo Agent, giả mạo máy chủ hoặc chiếm tài khoản phụ huynh |
| A4 | Dữ liệu hoạt động và hồ sơ của trẻ vị thành niên | Dữ liệu cá nhân nhạy cảm cần bảo vệ theo Nghị định 13/2023/NĐ-CP |
| A5 | Tính minh bạch của hệ thống gồm biểu tượng luôn hiển thị và nhật ký kiểm toán trẻ đọc được | Mất minh bạch khiến sản phẩm có nguy cơ bị lạm dụng thành phần mềm theo dõi lén |

---

## 2. Ba ranh giới tin cậy

Sơ đồ chi tiết nằm tại [`backend-server/ogk-server/docs/diagrams_png/01_kien_truc_trust_boundaries.png`](../backend-server/ogk-server/docs/diagrams_png/01_kien_truc_trust_boundaries.png):
1. **Vùng 1 — Phiên người dùng của trẻ:** không tin cậy, chạy dưới tài khoản chuẩn Windows, gồm trình duyệt, ứng dụng người dùng và giao diện khay hệ thống.
2. **Vùng 2 — Dịch vụ đặc quyền trên máy trẻ:** tin cậy cục bộ, chạy dưới tài khoản `LocalSystem`, gồm `OGKAgent`, `LocalDNSProxy`, `ProcessGuard` và thư mục `C:\ProgramData\OGK` khóa quyền Windows ACL cùng mã hóa DPAPI/AES-256-GCM.
3. **Vùng 3 — Máy chủ quản trị:** tin cậy, chạy FastAPI và SQLite WAL, luôn xác thực danh tính thiết bị từ Bearer Token và kiểm tra quyền sở hữu ngay ở tầng truy vấn SQL.

---

## 3. Bảng phân tích 14 mối đe dọa theo mô hình STRIDE

| Mã | Nhóm | Mối đe dọa và kịch bản tấn công | Biện pháp đối phó kỹ thuật đã triển khai | Trạng thái |
|---|---|---|---|---|
| T1 | Spoofing | Trẻ giả mạo máy chủ bằng CA giả hoặc proxy MITM để phát chính sách nới lỏng | TLS 1.2 trở lên kèm ghim chứng chỉ SPKI-SHA256 trên `pair_helper.py`, HTTPS và WSS; sai mã ghim từ chối ngay với `PinMismatchError` | Đã chặn |
| T2 | Spoofing | Giả mạo Agent hoặc chiếm đoạt mã ghép đôi | Mã 8 ký tự không gian `32^8 ≈ 10^12`, hạn 10 phút, đánh dấu `used=1` nguyên tử, giới hạn 10 lượt/phút/IP; access token 15 phút; refresh xoay vòng chỉ lưu SHA-256 | Đã chặn |
| T3 | Tampering | Sửa chính sách trên đường truyền, gửi chữ ký rỗng hoặc phát lại bản cũ | Ký HMAC-SHA256 bằng khóa riêng thiết bị; từ chối cả chữ ký sai lẫn rỗng và từ chối `policy_version < current_version`; bộ đệm lưu trong `C:\ProgramData\OGK` có ACL | Đã chặn |
| T4 | Tampering | Chỉnh lùi đồng hồ Windows hoặc khởi động lại máy xóa bộ đếm | Đếm giờ bằng `time.monotonic()` kết hợp neo giờ máy chủ; lệch trên 120 giây ghi `clock.skew`, nhảy cục bộ trên 60 giây ghi `clock_tamper`; lưu `cache:daily_usage` qua reboot | Đã chặn |
| T5 | Tampering | Nhân đôi sự kiện hoặc chạy lặp lệnh khi mạng chập chờn | Ràng buộc `UNIQUE(device_id, idempotency_key)` kèm `ON CONFLICT DO NOTHING`; khử trùng lặp theo `cmd_id` và ACK trên cả WebSocket lẫn HTTP | Đã chặn |
| T6 | Repudiation | Phụ huynh hoặc trẻ phủ nhận thay đổi quy tắc, lệnh hoặc thao tác gỡ máy | Bảng `audit_log` lưu đầy đủ tác nhân, thời điểm, IP, giá trị cũ và mới; tài khoản `child_view` có toàn quyền đọc `/children/{id}/audit` | Đã chặn |
| T7 | Info Disclosure | Lỗi IDOR cho phép phụ huynh khác xem hồ sơ, báo cáo CSV/PDF, lệnh hoặc nhiệm vụ | Mọi truy vấn đi qua `visible_children(user)` lọc `parent_id` ngay tại SQL; trả mã `404` thống nhất; có bộ test IDOR bao phủ mọi endpoint | Đã chặn |
| T8 | Info Disclosure | Đọc trộm token, khóa HMAC hoặc bí mật TOTP trên đĩa | Máy trẻ dùng AES-256-GCM với khóa DEK bọc Windows DPAPI và khóa ACL. Máy chủ mã hóa TOTP bằng AES-256-GCM dùng `MASTER_KEY` quyền `0600`, lưu refresh dạng SHA-256 | Đã chặn |
| T9 | Info Disclosure | Thử sai mật khẩu phụ huynh hoặc dò email tồn tại | Argon2id tối thiểu 10 ký tự, khóa 15 phút sau 5 lần sai, giới hạn 10 lượt/phút/IP cho cả `/login` và `/api/v1/uninstall-verify`, dummy hash chống timing attack, hỗ trợ TOTP 2FA | Đã chặn |
| T10 | Info / Elevation | Chiếm phiên, phát lại cookie sau đăng xuất, XSS hoặc CSRF | Cookie `HttpOnly; Secure; SameSite=Lax`, hạn 12 giờ, bảng `user_sessions` hủy phiên phía máy chủ khi `/logout`; CSRF bắt buộc mọi POST; Jinja2 autoescape; HSTS | Đã chặn |
| T11 | DoS | Đóng tiến trình Agent, cắt mạng hoặc gửi dồn dập gói sự kiện | Service `LocalSystem` kèm SCM Recovery tự bật lại sau 5 giây; Fail-Closed 7 ngày khi ngoại tuyến; giới hạn 500 sự kiện mỗi lô; SQLite WAL với `busy_timeout=5000` | Đã chặn |
| T12 | Elevation | Lạm dụng `child_view` hoặc token thiết bị gọi chức năng quản trị hay gỡ máy | Vai trò `child_view` trả `403` cho mọi POST; thiết bị thu hồi ghi vào `revoked_devices` và đóng WS mã `4001`; gỡ máy bắt buộc xác thực mật khẩu phụ huynh | Đã chặn |
| T13 | Elevation | Trẻ có quyền Administrator, vào Safe Mode hoặc khởi động từ USB | Yêu cầu tách tài khoản chuẩn cho trẻ, khuyến nghị mật khẩu UEFI và BitLocker; máy chủ phát hiện qua gián đoạn `last_seen` và sự kiện `agent_stop` | Tồn dư (ghi nhận ở M3) |
| T14 | Tampering | Đổi tên tệp `.exe`, đổi DNS thủ công hoặc bật DoH/DoT | `ProcessGuard` đối chiếu SHA-256; `dns_lock.py` ép DNS mỗi 5 giây, chặn Canary và 21 endpoint DoH, Group Policy tắt DoH 4 trình duyệt, tường lửa chặn TCP 853 và IP DoH 443 | Đã chặn |

---

## 4. Phân tích hai kịch bản bắt buộc

### Kịch bản 1 — Chính đứa trẻ là kẻ tấn công

| Hướng vượt rào | Cơ chế chặn hoặc phát hiện | Giới hạn tồn dư |
|---|---|---|
| Đổi tên tệp `.exe` để lách lọc theo tên | `ProcessGuard` băm SHA-256 tệp thực thi có bộ đệm, đối chiếu không phụ thuộc tên tệp | Chỉ đổi hash nếu tự biên dịch lại tệp thực thi |
| Đổi DNS sang `8.8.8.8` hoặc bật DoH/DoT | `dns_lock.py` ép lại `127.0.0.1` mỗi 5 giây, trả `NXDOMAIN` cho Canary và 21 điểm cuối DoH, tắt DoH qua HKLM Policy, chặn tường lửa TCP 853 và IP DoH 443 | Tiện ích VPN chạy qua cổng 443 tới máy chủ lạ nằm ngoài phạm vi lọc DNS |
| Lùi đồng hồ Windows 3 giờ hoặc khởi động lại máy | `TrustedClock` dùng `time.monotonic()` kèm neo giờ máy chủ và lưu `cache:daily_usage` mã hóa xuống SQLite | Ngoại tuyến quá 7 ngày duy trì Fail-Closed theo bản đệm gần nhất |
| Sửa tệp cấu hình, cơ sở dữ liệu đệm hoặc gói tin mạng | Khóa ACL `C:\ProgramData\OGK`, mã hóa AES-256-GCM + DPAPI, ký HMAC-SHA256 và ghim TLS | Không thể bảo vệ cục bộ nếu trẻ nắm quyền Administrator |
| Kết thúc dịch vụ `OGKAgent` | Chạy dưới `LocalSystem` nên tài khoản chuẩn bị từ chối quyền; SCM Recovery tự khởi động lại sau 5 giây | Quyền Administrator, Safe Mode hoặc boot USB |

### Kịch bản 2 — Sản phẩm bị lạm dụng để theo dõi người lớn

| Nguy cơ lạm dụng | Biện pháp ngăn chặn kỹ thuật và quy định |
|---|---|
| Cài lén, chạy ẩn không để người dùng biết | Cấm tuyệt đối chế độ ẩn: biểu tượng khay hệ thống luôn hiện; `AntiStalkerwareWatchdog` tự tạm dừng toàn bộ bộ lọc và đếm giờ nếu không nhận tín hiệu `icon_visible=True` quá 30 giây, đồng thời ghi `tray_hidden` |
| Thu thập nội dung riêng tư | Lược đồ sự kiện chỉ có 7 trường chuẩn; mã nguồn không chứa chức năng chụp màn hình, ghi phím, bật camera hay micro, không lưu URL đầy đủ |
| Theo dõi mà nạn nhân không biết ai cấu hình | Màn hình *Hôm nay em đã dùng gì* trên ứng dụng cục bộ và tài khoản `child_view` cho phép xem toàn bộ thống kê lẫn nhật ký mọi thay đổi kèm địa chỉ IP |
| Lưu dữ liệu vô thời hạn | Tự xóa toàn bộ sự kiện và nhật ký sau 90 ngày; hỗ trợ nút xóa đồng bộ hai đầu kèm `VACUUM` |
| Phạm vi pháp lý | `README.md` và `PRIVACY.md` ghi rõ phạm vi hợp pháp chỉ dành cho phụ huynh quản lý thiết bị của trẻ em vị thành niên một cách công khai |

---

## 5. Đối chiếu tiêu chuẩn OWASP ASVS 4.0

| Mã ASVS | Yêu cầu chuẩn OWASP | Hiện thực trong OpenGuard Kids | Kiểm thử xác nhận |
|---|---|---|---|
| V2.1.1 | Độ dài mật khẩu tối thiểu 10 ký tự theo đặc tả | Bắt buộc từ 10 ký tự ở cả giao diện và máy chủ trong `web.py`, `create_user.py` | `test_register_requires_matching_password_confirmation` |
| V2.2.1 | Chống thử sai mật khẩu và nhồi thông tin đăng nhập | Giới hạn 10 lượt/phút/IP, khóa tạm 15 phút sau 5 lần sai và dummy hash chống đo thời gian | `test_login_lockout_after_5_failures`, `test_login_rate_limit_per_ip` |
| V2.4.1 | Băm mật khẩu kháng GPU có salt ngẫu nhiên | Argon2id qua `argon2-cffi`, dự phòng `scrypt` với `N=16384, r=8, p=1` | `test_password_hash_roundtrip` |
| V2.8.1 | Hỗ trợ xác thực hai yếu tố TOTP | RFC 6238 TOTP tại `/account/2fa`, bí mật mã hóa AES-256-GCM trong CSDL | `test_totp_2fa_setup_and_login_flow` |
| V3.2.1 | Mã phiên entropy cao, xoay vòng sau đăng nhập | `secrets.token_urlsafe(32)` kết hợp `request.session.clear()` chống session fixation | `test_logout_revokes_server_session` |
| V3.3.1 | Hủy phiên phía máy chủ khi đăng xuất, giới hạn thời gian phiên | Bảng `user_sessions` đặt `revoked=True` khi `/logout`, thời hạn tối đa 12 giờ | `test_logout_revokes_server_session` |
| V3.4.1–V3.4.3 | Cookie `HttpOnly`, `Secure`, `SameSite=Lax` | `SessionMiddleware` thiết lập `https_only=COOKIE_SECURE`, `same_site="lax"` | `test_session_cookie_flags_when_secure_enabled` |
| V4.1.3, V4.2.1 | Đặc quyền tối thiểu và chống IDOR ở tầng truy vấn | Ba vai trò `parent`, `child_view`, `admin`; lọc `parent_id` trực tiếp trong SQL qua `visible_children(user)` | `test_idor_other_parent_cannot_touch_child_or_device`, `test_child_view_is_read_only` |
| V4.2.2 | Chống CSRF cho mọi thao tác ghi | `csrf_protect` đối chiếu token bằng `hmac.compare_digest` trên mọi yêu cầu POST | `test_csrf_required` |
| V5.1.3 | Kiểm tra đầu vào chặt bằng schema | Schema Pydantic `EnrollIn`, `HeartbeatIn`, `EventBatch`, `ExtraTimeIn`, `UninstallVerifyIn` và `validate_policy_body()` | `test_invalid_rejected`, `test_events_reject_foreign_device_id_and_bad_type` |
| V6.2.1, V6.4.1 | Mã hóa AEAD AES-GCM, không ghi cứng khóa | AES-256-GCM trên Server với `MASTER_KEY` quyền `0600` và trên Agent bằng Windows DPAPI | `test_aes_gcm_tamper_detection_and_anti_stalkerware_watchdog`, `test_server_aes_gcm_roundtrip_and_tamper` |
| V7.1.1, V7.2.1 | Ghi nhật ký bảo mật không lộ bí mật | `AuditLog` ghi đăng nhập, khóa tài khoản, đổi chính sách, lệnh, thu hồi, gỡ máy và lệch giờ | `test_policy_update_bumps_version_and_audits`, `test_legitimate_uninstall_verify` |
| V8.3.4 | Bảo vệ dữ liệu cục bộ bằng ACL hệ điều hành | `enforce_windows_acl()` khóa `C:\ProgramData\OGK` chỉ cho `SYSTEM` và `Administrators` ghi | `install_service.ps1`, `local_store.py` |
| V9.1.1, V9.2.1 | TLS 1.2 trở lên và xác thực chứng chỉ chống MITM | Uvicorn TLS 1.2+ kèm ghim SPKI-SHA256 trên cả HTTPS và WSS | `test_per_day_quota_and_policy_replay_and_pin_rejection` |
| V13.2.1 | Xác thực và thu hồi token API thiết bị | Access token 15 phút, refresh xoay vòng và bảng `revoked_devices` từ chối tức thì | `test_revoked_device_loses_access_and_refresh_rotates` |
