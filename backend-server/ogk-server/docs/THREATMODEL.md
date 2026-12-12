# THREATMODEL.md — Mô hình mối đe dọa OGK (STRIDE)

> Phụ trách: Thành viên 2. Phạm vi: OGK-Server, kênh truyền Agent↔Server, Dashboard; các điểm tiếp giáp với Agent (TV1/TV3) được nêu để cả nhóm thống nhất.
> Cột **Trạng thái**: ✅ đã có trong code Server · 🔧 cần Agent (TV1/TV3) hiện thực · ⚠️ rủi ro còn lại, chấp nhận/ghi nhận trong báo cáo.

## 1. Tài sản cần bảo vệ

| Mã | Tài sản | Vì sao quan trọng |
|----|---------|-------------------|
| A1 | Chính sách (lịch, quota, danh sách chặn) | Trẻ sửa được = vượt rào hoàn toàn |
| A2 | Bộ đếm thời gian & sự kiện sử dụng | Nếu giả mạo được thì quota vô nghĩa |
| A3 | Token thiết bị, `hmac_key`, khóa AES cục bộ | Lộ = giả mạo Agent/Server |
| A4 | Tài khoản phụ huynh & dữ liệu của trẻ | Dữ liệu cá nhân của trẻ vị thành niên |
| A5 | Tính minh bạch (trẻ biết mình bị giám sát) | Chống biến công cụ thành stalkerware |

## 2. Ranh giới tin cậy (xem `diagrams/01_kien_truc_trust_boundaries.mmd`)

1. **User Session của trẻ** (Tray UI, trình duyệt): *không tin cậy* — trẻ là người có quyền thao tác trên máy.
2. **LocalSystem trên máy trẻ** (Agent Service, DNS Proxy, SQLite cache): tin cậy cục bộ, được bảo vệ bằng ACL + DPAPI.
3. **OGK-Server**: tin cậy; mọi dữ liệu từ Agent vẫn được xác thực lại (không tin `device_id`/`child_id` trong thân request).

## 3. Bảng STRIDE (12 mối đe dọa)

| # | STRIDE | Mối đe dọa & kịch bản | Biện pháp | Trạng thái |
|---|--------|------------------------|-----------|-----------|
| T1 | **S** Spoofing | **Trẻ giả mạo Server** (cài CA giả/proxy MITM để đưa chính sách nới lỏng cho Agent) | TLS ≥ 1.2 + **Certificate Pinning SPKI-SHA256** (`agent_side/cert_pinning.py`); Agent từ chối ngay khi lệch mã ghim | ✅ module / 🔧 Agent gọi module |
| T2 | **S** Spoofing | **Trẻ giả mạo thiết bị/Agent khác** để gửi sự kiện giả hoặc đoạt mã ghép đôi | Mã ghép 8 ký tự (32⁸ ≈ 10¹²) sống 10 phút, dùng 1 lần (UPDATE nguyên tử), rate limit enroll 10/phút/IP; access token ký HMAC, hạn 15 phút; refresh token xoay vòng, lưu dạng băm SHA-256 | ✅ |
| T3 | **T** Tampering | **Trẻ sửa chính sách** trên đường truyền hoặc trong cache SQLite | Mỗi bản chính sách ký **HMAC-SHA256** bằng khóa riêng từng thiết bị; Agent kiểm chữ ký + từ chối `policy_version` thấp hơn (chống replay bản cũ); cache nằm trong thư mục ProgramData với ACL chỉ SYSTEM/Admin được ghi | ✅ ký + mẫu verify / 🔧 ACL |
| T4 | **T** Tampering | **Trẻ chỉnh đồng hồ Windows lùi** để được thêm giờ | Heartbeat gửi `agent_ts` + `monotonic_ms`; Server tính `clock_skew_sec`, trả `clock_suspect` (> 120 s) và ghi audit `clock.skew`; Agent dùng `time.monotonic()` + giờ Server | ✅ phía Server / 🔧 Agent |
| T5 | **T** Tampering | **Gửi lại/nhân đôi lô sự kiện** làm sai lệch thời lượng (hoặc cố ý gửi trùng) | `UNIQUE(device_id, idempotency_key)` + `INSERT … ON CONFLICT DO NOTHING`; thiết bị luôn lấy từ token, từ chối `device_id` lạ (400) | ✅ (có test) |
| T6 | **R** Repudiation | Phụ huynh/Agent chối đã đổi chính sách/gửi lệnh; hoặc trẻ nghi ngờ bị đổi lén | **Audit log** (ai, lúc nào, IP, giá trị cũ/mới) cho mọi thay đổi chính sách, lệnh, thu hồi, xóa dữ liệu; **trẻ (child_view) xem được** trang `/children/{id}/audit` | ✅ |
| T7 | **I** Information disclosure | **IDOR**: phụ huynh B đọc/sửa dữ liệu trẻ của phụ huynh A bằng cách đổi ID trên URL | Mọi truy vấn đi qua `visible_children(user)` — lọc `parent_id` **ngay trong câu lệnh SQL**; trả 404 thống nhất (không phân biệt "không tồn tại" và "không phải của bạn"); có test IDOR | ✅ |
| T8 | **I** Information disclosure | **Rò rỉ token/khóa trên máy trẻ** (đọc file cấu hình, bộ nhớ) | Token + `hmac_key` + dữ liệu nhạy cảm mã hóa **AES-GCM**, khóa bọc bằng **Windows DPAPI** (không hardcode); ACL thư mục. Server không lưu refresh token gốc, chỉ lưu băm | ✅ phía Server / 🔧 Agent (TV3) |
| T9 | **I** Information disclosure | **Brute-force / đoán mật khẩu phụ huynh**; liệt kê tài khoản | Argon2id (hoặc scrypt) + khóa tạm 15 phút sau 5 lần sai + rate limit 10 lần/phút/IP; phản hồi lỗi chung, có băm giả để thời gian phản hồi không tiết lộ email tồn tại | ✅ (có test) |
| T10 | **I/E** | **XSS / CSRF / chiếm phiên** trên Dashboard | Jinja2 autoescape; cookie `HttpOnly; Secure; SameSite=Lax`; token CSRF bắt buộc cho mọi POST; đổi phiên + token sau đăng nhập (chống session fixation); header `X-Frame-Options: DENY`, `nosniff`, HSTS | ✅ |
| T11 | **D** Denial of service | **Trẻ chặn/giết Agent**, cắt mạng, hoặc làm Server quá tải bằng gói sự kiện lớn | Windows Service chạy LocalSystem + SCM Recovery tự khởi động lại (TV1); chế độ Offline dùng cache; giới hạn 500 sự kiện/lô, giới hạn độ dài trường; SQLite WAL + `busy_timeout`; Server **mất heartbeat** ⇒ Dashboard hiển thị offline/`last_seen` để phụ huynh biết | ✅ phía Server / 🔧 Agent |
| T12 | **E** Elevation of privilege | **Trẻ dùng tài khoản child_view hoặc Agent token để gọi API phụ huynh** | RBAC: `child_view` chỉ đọc (mọi POST trả 403); token thiết bị chỉ dùng được ở `/api/v1/*` và `/ws/agent`, không dùng được cho Dashboard; sau khi **thu hồi** thiết bị, token bị từ chối ngay (bảng `revoked_devices`) và WebSocket bị đóng | ✅ (có test) |
| T13 | **E** Elevation of privilege | **Trẻ có quyền Administrator** gỡ Service, tắt DNS, vào Safe Mode, boot USB | Ngoài khả năng của phần mềm thuần: yêu cầu tài khoản trẻ là *Standard User*, bật BitLocker + mật khẩu UEFI; Server phát hiện qua `last_seen` bị gián đoạn + sự kiện `agent_stop` | ⚠️ ghi nhận trong M3 |
| T14 | **T** | **Trẻ sửa lệnh khẩn** (giả lệnh `unlock` qua WebSocket) | Kênh WSS đã ghim chứng chỉ; xác thực bằng Bearer token; lệnh chỉ đẩy xuống đúng `device_id` theo token; mọi lệnh có `cmd_id` và được ghi audit | ✅ |

## 4. Hai kịch bản bắt buộc (F5)

### Kịch bản 1 — Chính đứa trẻ là kẻ tấn công
Mục tiêu của trẻ: vượt giới hạn giờ/nội dung, giả mạo số liệu, tự gỡ Agent.

| Hướng tấn công | Chặn bằng | Còn hở (⚠️) |
|---|---|---|
| Đổi DNS sang 8.8.8.8 / bật DoH / VPN | DNS lock + chặn endpoint DoH + canary NXDOMAIN (TV1) | VPN/proxy cấp ứng dụng khó chặn hoàn toàn — chỉ phát hiện & cảnh báo |
| Đổi giờ hệ thống | Monotonic clock + đối chiếu giờ Server (T4) | Offline kéo dài: chỉ tin monotonic |
| Sửa cache/chính sách | HMAC + ACL + AES-GCM (T3, T8) | Nếu trẻ có quyền SYSTEM thì mọi biện pháp cục bộ đều vô hiệu |
| Giả sự kiện để "xóa" thời gian đã dùng | Server dùng sự kiện đã ký token thiết bị, idempotency (T5); sai lệch lớn giữa `used_sec_today` (heartbeat) và tổng sự kiện có thể cảnh báo | Agent bị thay thế bằng bản sửa đổi ⇒ cần ký phần mềm (ngoài phạm vi) |
| Kill process / Safe Mode / USB boot | SCM Recovery, `agent_stop`, `last_seen` | Không ngăn được hoàn toàn (T13) |

### Kịch bản 2 — Bị lạm dụng làm **stalkerware** theo dõi người lớn
Mục tiêu của kẻ xấu: cài lén lên máy người lớn để theo dõi.

| Rủi ro | Biện pháp | Trạng thái |
|---|---|---|
| Chạy ẩn, không ai biết | **Tray UI bắt buộc hiển thị**; Service kiểm tra định kỳ trạng thái biểu tượng — nếu không hiển thị được thì **Agent tự dừng giám sát** | 🔧 TV3 |
| Giám sát nội dung (nhấn phím, ảnh chụp màn hình) | **Không thu thập**: chỉ tên miền/ứng dụng/thời lượng; không có nội dung trang, không keylogger | ✅ thiết kế |
| Người xem dữ liệu không phải phụ huynh hợp pháp | Mã ghép phải do chủ tài khoản tạo, 10 phút, dùng 1 lần; mọi lần ghép được ghi audit và **hiển thị trong nhật ký cho người dùng máy** | ✅ |
| Trẻ/người dùng không thể biết ai đang xem | Trang "Hôm nay em đã dùng gì" + nhật ký thay đổi (child_view) cho người dùng máy | ✅ / 🔧 TV3 |
| Giữ dữ liệu vô thời hạn | Tự xóa sau 90 ngày; nút "Xóa toàn bộ dữ liệu của con" xóa cả Server lẫn cache cục bộ | ✅ |
| Dùng cho người lớn | Điều khoản/README nêu rõ chỉ dành cho trẻ vị thành niên, cần sự đồng ý của người dùng máy | ⚠️ chính sách, không thể cưỡng chế kỹ thuật tuyệt đối |

## 5. Điểm cần ghi lên bản vẽ kiến trúc (kết quả Prompt 3)
ACL trên thư mục ProgramData · DPAPI bọc khóa AES · HMAC trên chính sách · Certificate Pinning trên cả HTTPS và WSS · Named Pipe có ACL + token cục bộ · kiểm tra hiển thị Tray Icon (anti-stalkerware) · revocation list trên Server.

### Ghi chú bổ sung về phiên thiết bị
- Refresh token xoay vòng nhưng token liền trước còn hiệu lực 10 phút (*grace*). Đánh đổi: nếu kẻ trộm lấy được token cũ thì có thêm tối đa 10 phút để dùng; bù lại token mới bị dùng thì token cũ hết hạn ngay, thu hồi thiết bị vô hiệu cả hai.
- Ghép lại cùng `fingerprint` dùng lại thiết bị cũ: `fingerprint` do máy con tự khai nên không phải bí mật. Mã ghép đôi (8 ký tự, 10 phút, dùng một lần) vẫn là yếu tố xác thực duy nhất.

## 6. Cải tiến đề xuất (có thể nêu trong báo cáo)
- Thay HMAC dùng khóa chung bằng **chữ ký số Ed25519** (Server giữ khóa riêng, Agent chỉ có khóa công khai) ⇒ kẻ lấy được khóa trên máy trẻ vẫn không giả được chính sách.
- Cho phép xoay vòng/ghim hai mã SPKI cùng lúc để thay chứng chỉ không làm Agent mất kết nối.
- Chuyển rate-limit từ bộ nhớ sang bảng DB/Redis khi chạy nhiều tiến trình.
