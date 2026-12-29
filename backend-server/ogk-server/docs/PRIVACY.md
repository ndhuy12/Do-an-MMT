# PRIVACY.md — Chính sách quyền riêng tư OpenGuard Kids (OGK)

Hệ thống OpenGuard Kids giúp phụ huynh đồng hành quản lý **thời gian và an toàn sử dụng máy tính** của con vị thành niên theo nguyên tắc **minh bạch tuyệt đối, tối thiểu dữ liệu, trẻ được biết và xem cùng dữ liệu với phụ huynh**.

---

## Phần A — Bảng minh bạch dữ liệu kỹ thuật (Bắt buộc — Mục F3 & Mục 8)

Mọi trường trong lược đồ sự kiện (7 trường chuẩn F3: `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`) và các bảng lưu trữ đều có mục đích rõ ràng. Không có trường dư thừa hay thu thập ngầm.

### 1. Lược đồ sự kiện hoạt động (`events`)

| Trường dữ liệu | Ví dụ | Mục đích thu thập | Nơi lưu trữ | Thời hạn lưu | Ai xem được (Người xem) |
|---|---|---|---|---|---|
| `ts` | `1763600000` (epoch giây) | Xác định thời điểm sự kiện để vẽ biểu đồ theo ngày/tuần | SQLite Server + Outbox cục bộ (đã mã hóa ACL) | 90 ngày (tự xóa) | Phụ huynh sở hữu, Trẻ (`child_view` của chính trẻ), Admin lab |
| `device_id` | `1` | Liên kết sự kiện với đúng thiết bị đã ghép đôi (lấy từ Bearer token, chống giả mạo) | Server + Outbox cục bộ | 90 ngày (hoặc khi gỡ máy) | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `child_id` | `1` | Tổng hợp thống kê theo đúng hồ sơ trẻ (lọc RBAC chống IDOR) | Server + Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `type` | `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`, `clock_tamper`, `tray_hidden`, `agent_stop` | Phân loại loại sự kiện để thống kê, giải thích lý do chặn và cảnh báo gian lận đồng hồ/tắt biểu tượng | Server + Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `subject` | `chrome.exe` hoặc `khanacademy.org` (**chỉ tên ứng dụng hoặc tên miền cấp hai**, KHÔNG lưu URL đầy đủ/đường dẫn) | Lập Top 10 ứng dụng, Top 10 tên miền và giải thích cho trẻ lý do mục bị chặn | Server + Tray UI | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view` & Tray UI), Admin lab |
| `duration_sec` | `1200` | Tính thời lượng sử dụng từng ứng dụng và tổng thời lượng ngày/tuần | Server + Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view` & Tray UI), Admin lab |
| `policy_id` | `3` | Đối chiếu phiên bản chính sách đã áp dụng tại thời điểm sự kiện xảy ra | Server + Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `idempotency_key` | UUID v4 | Khóa chống cộng trùng thời lượng khi đồng bộ lại lô ngoại tuyến (`UNIQUE(device_id, idempotency_key)`) | Server + Outbox cục bộ | 90 ngày | Hệ thống nội bộ (không hiển thị ngoài) |

### 2. Dữ liệu hệ thống, tài khoản và kiểm toán

| Hạng mục / Trường | Ví dụ | Mục đích | Nơi lưu trữ | Thời hạn lưu | Ai xem được (Người xem) |
|---|---|---|---|---|---|
| Tài khoản (`users`: email, `pw_hash`, `role`, `totp_secret_enc`) | `phuhuynh@ogk.local`, băm Argon2id/scrypt, bí mật TOTP mã hóa AES-256-GCM | Xác thực đăng nhập và phân quyền (`parent`, `child_view`, `admin`) | Server | Đến khi xóa tài khoản | Chỉ chủ tài khoản (mật khẩu & TOTP không ai xem được dạng rõ) |
| Phiên làm việc (`user_sessions`) | `sid`, `expires_at`, `revoked` | Quản lý phiên 12 giờ và hủy phiên tức thì phía máy chủ khi đăng xuất | Server | Tối đa 12 giờ (tự dọn sau 1 ngày) | Hệ thống nội bộ |
| Định danh thiết bị (`devices`: `fingerprint`, `name`, `refresh_hash`, `last_seen`, `used_sec_today`) | `MachineGuid` băm SHA-256, băm refresh token | Ghép đôi thiết bị, hiển thị trạng thái trực tuyến/ngoại tuyến, thu hồi tức thì | Server + DPAPI cục bộ | Đến khi phụ huynh gỡ thiết bị | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| Chính sách (`policies`) | Lịch 7×48, hạn mức ngày, 6 nhóm nội dung, ngân sách nhóm, danh sách chặn/cho phép, SafeSearch | Đồng bộ quy tắc có chữ ký HMAC-SHA256 xuống máy trẻ | Server + Cache AES-256-GCM cục bộ | Theo vòng đời hồ sơ | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| Yêu cầu xin thêm giờ & Nhiệm vụ thưởng giờ (`extra_time_requests`, `reward_tasks`) | `+15 phút — Em đang nộp bài Toán` | Trao đổi minh bạch giữa trẻ và phụ huynh | Server | 90 ngày (hoặc xóa ngay khi bấm Xóa dữ liệu) | Phụ huynh sở hữu, Trẻ (`child_view` & Tray UI) |
| Nhật ký kiểm toán (`audit_log`: `actor`, `ts`, `ip`, `action`, `old_value`, `new_value`) | Phụ huynh đổi hạn mức 120 → 90 phút từ IP LAN | Đảm bảo chống chối bỏ và minh bạch với trẻ (nguyên tắc NT5) | Server | 90 ngày (tự xóa) | Phụ huynh sở hữu, **Trẻ (`child_view`)**, Admin lab |

---

## Phần B — Dữ liệu KHÔNG BAO GIỜ thu thập
- Nội dung trang web, URL đầy đủ (đường dẫn, tham số tìm kiếm), lịch sử tìm kiếm chi tiết.
- Nội dung tin nhắn, email, thao tác bàn phím (keylogging), clipboard.
- Ảnh chụp màn hình, ghi hình webcam, ghi âm micro.
- Vị trí địa lý (GPS), danh bạ, tệp cá nhân trên máy tính.
- Mật khẩu hay cookie của trình duyệt.

---

## Phần C — Quyền riêng tư, Bảo mật & Quyền xóa dữ liệu
1. **Sự đồng ý của phụ huynh (Nghị định 13/2023/NĐ-CP)**: Quá trình ghép đôi bằng mã 8 ký tự dùng một lần (hạn 10 phút) trên Dashboard là điểm ghi nhận sự đồng ý rõ ràng của cha mẹ/người giám hộ và được lưu vết trong `audit_log`.
2. **Tự động xóa sau 90 ngày**: Tác vụ nền `app/retention.py` tự động xóa toàn bộ sự kiện, yêu cầu, lệnh và nhật ký quá 90 ngày mỗi 24 giờ.
3. **Nút *"Xóa toàn bộ dữ liệu của con tôi"***: Xóa đồng thời toàn bộ sự kiện, thống kê ngày và yêu cầu trên Server, đồng thời gửi lệnh `wipe_data` buộc Agent xóa sạch `event_outbox`, `cache:*` và chạy `PRAGMA secure_delete = ON; VACUUM;` trên SQLite cục bộ.
4. **Bảo vệ kỹ thuật**: Truyền tải TLS ≥ 1.2 + Certificate Pinning SPKI-SHA256; mã hóa dữ liệu nhạy cảm bằng AES-256-GCM (khóa từ biến môi trường trên Server và Windows DPAPI trên máy trẻ); thư mục `C:\ProgramData\OGK` khóa ACL chỉ `SYSTEM` và `Administrators` được ghi.
5. **Phạm vi sử dụng hợp pháp (Chống stalkerware)**: Sản phẩm chỉ dành cho việc phụ huynh đồng hành quản lý thiết bị của trẻ em vị thành niên một cách công khai. Biểu tượng khay hệ thống luôn hiện; nếu không hiển thị được, Agent tự dừng giám sát. Nghiêm cấm dùng để theo dõi người lớn.

---

## Phần D — Phiên bản dành cho trẻ đọc (Dành cho các bạn nhỏ 6–11 tuổi)

### Chào em! OpenGuard Kids là gì vậy?
**OpenGuard Kids (OGK)** là người bạn đồng hành giúp em học tập tập trung, bảo vệ đôi mắt và tránh các trang web không an toàn trên Internet. OGK **không phải phần mềm lén lút** — biểu tượng nhỏ ở góc dưới màn hình luôn bật sáng để em biết bạn ấy đang hoạt động.

### 1. OGK biết những gì về việc em dùng máy?
OGK chỉ ghi nhớ 4 điều rất đơn giản:
- **Em đã dùng máy bao nhiêu phút hôm nay** (để nhắc em trước 10 phút, 5 phút, 1 phút và cho em 60 giây lưu bài trước khi nghỉ).
- **Tên các ứng dụng em đã mở** (ví dụ: Word, Scratch, Chrome) và mở trong bao lâu.
- **Tên các trang web chính em đã vào** (ví dụ: `khanacademy.org` hay `olm.vn`) — chỉ tên trang chính thôi, **không ghi** em đọc bài nào hay gõ tìm kiếm chữ gì.
- **Lần nào có trang web/trò chơi bị chặn**, OGK luôn hiện khung giải thích rõ lý do cho em biết.

### 2. OGK KHÔNG BAO GIỜ làm gì?
- Không chụp ảnh màn hình máy tính của em.
- Không đọc tin nhắn, không ghi lại phím em gõ.
- Không mở camera hay micro để quay/nghe em.
- Không xem các tệp bài tập hay ảnh cá nhân của em.

### 3. Em có quyền gì?
- **Xem cùng dữ liệu với ba mẹ**: Em bấm vào biểu tượng OGK ở góc màn hình để mở mục **"Hôm nay em đã dùng gì"** hoặc đăng nhập tài khoản xem của em trên web để xem toàn bộ biểu đồ và **nhật ký mỗi lần ba mẹ thay đổi giờ giấc**.
- **Xin thêm giờ lịch sự**: Nếu em đang làm dở bài tập, em bấm nút **"Xin thêm giờ"**, viết lý do gửi ba mẹ duyệt nhé!
- **Nghỉ mắt 20-20-20**: Cứ 20 phút nhìn màn hình, OGK sẽ nhắc em nhìn ra xa 20 giây để mắt luôn sáng khỏe.
- **Dữ liệu tự biến mất**: Mọi thống kê cũ hơn **90 ngày** sẽ tự động bị xóa sạch, và ba mẹ cũng có thể bấm xóa ngay toàn bộ dữ liệu bất cứ lúc nào.
