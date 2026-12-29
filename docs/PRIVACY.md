# Chính sách quyền riêng tư — OpenGuard Kids

OpenGuard Kids hỗ trợ phụ huynh quản lý thời gian và an toàn sử dụng máy tính của trẻ em vị thành niên theo ba nguyên tắc cốt lõi: minh bạch hoàn toàn, thu thập dữ liệu tối thiểu và cho phép trẻ xem cùng dữ liệu với phụ huynh.

---

## Phần A — Bảng minh bạch dữ liệu kỹ thuật

Toàn bộ lược đồ sự kiện chỉ lưu đúng 7 trường chuẩn gồm `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id` cùng khóa chống trùng `idempotency_key`. Mọi bảng và trường dữ liệu đều gắn với một mục đích vận hành cụ thể.

### 1. Lược đồ sự kiện hoạt động (`events`)

| Trường dữ liệu | Ví dụ | Mục đích thu thập | Nơi lưu trữ | Thời hạn lưu | Ai xem được |
|---|---|---|---|---|---|
| `ts` | `1763600000` | Xác định thời điểm sự kiện để dựng biểu đồ theo ngày và tuần | SQLite Server và Outbox cục bộ | Tự xóa sau 90 ngày | Phụ huynh sở hữu, trẻ qua `child_view`, Admin lab |
| `device_id` | `1` | Gắn sự kiện với đúng thiết bị đã ghép đôi lấy từ Bearer Token | Server và Outbox cục bộ | 90 ngày hoặc khi gỡ máy | Phụ huynh sở hữu, trẻ qua `child_view`, Admin lab |
| `child_id` | `1` | Tổng hợp thống kê theo đúng hồ sơ trẻ và lọc quyền chống IDOR | Server và Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, trẻ qua `child_view`, Admin lab |
| `type` | `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`, `clock_tamper`, `tray_hidden`, `agent_stop` | Phân loại loại sự kiện để thống kê, giải thích lý do chặn và cảnh báo chỉnh giờ hoặc ẩn khay hệ thống | Server và Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, trẻ qua `child_view`, Admin lab |
| `subject` | `chrome.exe` hoặc `khanacademy.org` | Lập Top 10 ứng dụng, Top 10 tên miền và giải thích lý do chặn; chỉ lưu tên ứng dụng hoặc tên miền cấp hai, **không** lưu URL đầy đủ | Server và Tray UI | 90 ngày | Phụ huynh sở hữu, trẻ qua web và Tray UI, Admin lab |
| `duration_sec` | `1200` | Tính tổng thời lượng sử dụng từng ứng dụng theo ngày và tuần | Server và Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, trẻ qua web và Tray UI, Admin lab |
| `policy_id` | `3` | Đối chiếu phiên bản chính sách áp dụng tại thời điểm sự kiện phát sinh | Server và Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, trẻ qua `child_view`, Admin lab |
| `idempotency_key` | UUID v4 | Chống cộng trùng thời lượng khi đồng bộ lại lô ngoại tuyến qua ràng buộc `UNIQUE(device_id, idempotency_key)` | Server và Outbox cục bộ | 90 ngày | Hệ thống nội bộ |

### 2. Dữ liệu tài khoản, cấu hình và kiểm toán

| Hạng mục / Bảng | Ví dụ | Mục đích | Nơi lưu trữ | Thời hạn lưu | Ai xem được |
|---|---|---|---|---|---|
| `users` (`email`, `pw_hash`, `role`, `totp_secret_enc`) | `phuhuynh@ogk.local`, băm Argon2id, bí mật TOTP mã hóa AES-256-GCM | Xác thực đăng nhập và phân quyền 3 vai trò `parent`, `child_view`, `admin` | Server | Đến khi xóa tài khoản | Chỉ chủ tài khoản; mật khẩu và TOTP không ai xem dạng rõ |
| `user_sessions` | `sid`, `expires_at`, `revoked` | Quản lý phiên tối đa 12 giờ và hủy phiên tức thì khi đăng xuất | Server | Tối đa 12 giờ | Hệ thống nội bộ |
| `devices` (`fingerprint`, `name`, `refresh_hash`, `last_seen`, `used_sec_today`) | Mã băm SHA-256 từ `MachineGuid`, bản băm refresh token | Ghép đôi thiết bị, theo dõi trực tuyến và thu hồi ngay khi gỡ máy | Server và DPAPI cục bộ | Đến khi gỡ thiết bị | Phụ huynh sở hữu, trẻ qua `child_view`, Admin lab |
| `policies` | Lịch 7×48, hạn mức ngày, 6 nhóm nội dung, ngân sách nhóm, danh sách chặn/cho phép, SafeSearch | Đồng bộ bộ quy tắc có chữ ký HMAC-SHA256 xuống máy trẻ | Server và cache AES-256-GCM | Theo vòng đời hồ sơ | Phụ huynh sở hữu, trẻ qua `child_view`, Admin lab |
| `extra_time_requests`, `reward_tasks` | Xin thêm 15 phút để làm xong bài Toán | Trao đổi minh bạch yêu cầu xin thêm giờ và nhiệm vụ thưởng giờ | Server | 90 ngày hoặc khi xóa dữ liệu | Phụ huynh sở hữu, trẻ qua web và Tray UI |
| `audit_log` | Ai đổi hạn mức từ 120 xuống 90 phút, lúc nào, từ IP nào | Chống chối bỏ và đảm bảo minh bạch hai chiều với trẻ | Server | Tự xóa sau 90 ngày | Phụ huynh sở hữu, **trẻ qua `child_view`**, Admin lab |

---

## Phần B — Dữ liệu tuyệt đối không thu thập
- Nội dung trang web, đường dẫn URL đầy đủ, tham số tìm kiếm và lịch sử tìm kiếm chi tiết.
- Nội dung tin nhắn, email, thao tác bàn phím và dữ liệu bộ nhớ tạm clipboard.
- Ảnh chụp màn hình, hình ảnh từ webcam và âm thanh từ micro.
- Vị trí GPS, danh bạ, tệp cá nhân trên máy tính, mật khẩu hoặc cookie trình duyệt.

---

## Phần C — Cơ chế đồng ý, bảo vệ kỹ thuật và quyền xóa dữ liệu
1. **Ghi nhận sự đồng ý của phụ huynh theo Nghị định 13/2023/NĐ-CP:** Thao tác tạo mã ghép đôi 8 ký tự dùng một lần trên trang quản trị và nhập lên máy trẻ đóng vai trò điểm xác nhận đồng ý tường minh, được lưu vết trong `audit_log`.
2. **Tự động xóa sau 90 ngày:** Tác vụ nền `app/retention.py` chạy định kỳ mỗi 24 giờ xóa toàn bộ sự kiện, yêu cầu, lệnh và nhật ký kiểm toán quá 90 ngày.
3. **Xóa sạch đồng bộ hai đầu:** Khi phụ huynh bấm nút *Xóa toàn bộ dữ liệu của con tôi*, máy chủ xóa sạch dữ liệu trên cơ sở dữ liệu trung tâm đồng thời gửi lệnh `wipe_data` buộc Agent xóa `event_outbox`, `cache:*` và chạy `PRAGMA secure_delete = ON; VACUUM;` trên máy trẻ.
4. **Bảo vệ dữ liệu kỹ thuật:** Kênh truyền dùng TLS 1.2 trở lên kèm ghim chứng chỉ SPKI-SHA256; dữ liệu nhạy cảm mã hóa AES-256-GCM với khóa từ biến môi trường trên máy chủ và Windows DPAPI trên máy trẻ; thư mục `C:\ProgramData\OGK` khóa quyền Windows ACL chỉ cho `SYSTEM` và `Administrators` ghi.
5. **Phạm vi sử dụng hợp pháp:** Phần mềm chỉ dành cho phụ huynh quản lý thiết bị của trẻ em vị thành niên một cách công khai. Biểu tượng khay hệ thống luôn bật; nếu biểu tượng không hiển thị, dịch vụ tự dừng toàn bộ bộ lọc. Nghiêm cấm sử dụng để theo dõi người trưởng thành.

---

## Phần D — Phiên bản dành cho các bạn nhỏ từ 6 đến 11 tuổi

### Chào em! OpenGuard Kids là gì?
OpenGuard Kids là người bạn đồng hành giúp em học tập tập trung, bảo vệ đôi mắt và tránh các trang web không an toàn. Đây không phải phần mềm lén lút: biểu tượng chiếc khiên xanh ở góc dưới màn hình luôn bật sáng để em biết ứng dụng đang chạy.

### 1. Ứng dụng ghi nhớ những gì?
Ứng dụng chỉ ghi nhớ 4 thông tin rất đơn giản:
- **Số phút em đã dùng máy hôm nay** để nhắc trước 10 phút, 5 phút, 1 phút và cho em 60 giây lưu bài trước khi nghỉ.
- **Tên các ứng dụng em đã mở** như Word, Scratch hay trình duyệt và thời gian mở.
- **Tên trang web chính em vào** như `khanacademy.org` hay `olm.vn` — chỉ lưu tên trang chính, không ghi em đọc bài nào hay tìm kiếm từ khóa gì.
- **Mỗi khi có trang web hoặc trò chơi bị chặn**, ứng dụng luôn hiện khung giải thích rõ lý do cho em.

### 2. Ứng dụng tuyệt đối không làm gì?
- Không chụp màn hình máy tính của em.
- Không đọc tin nhắn và không ghi lại phím em gõ.
- Không bật camera hay micro để quay hoặc nghe em.
- Không xem tệp bài tập hay ảnh cá nhân của em.

### 3. Quyền của em khi sử dụng máy
- **Xem cùng số liệu với ba mẹ:** Em bấm vào biểu tượng chiếc khiên ở góc màn hình để mở mục *Hôm nay em đã dùng gì*, hoặc dùng tài khoản xem trên web để xem biểu đồ và toàn bộ nhật ký mỗi lần ba mẹ thay đổi giờ giấc.
- **Xin thêm giờ lịch sự:** Khi đang làm dở bài tập, em bấm nút *Xin thêm giờ*, ghi ngắn gọn lý do gửi ba mẹ duyệt.
- **Nhắc nghỉ mắt 20-20-20:** Sau mỗi 20 phút nhìn màn hình, ứng dụng nhắc em nhìn ra xa khoảng 6 mét trong 20 giây để bảo vệ mắt.
- **Dữ liệu tự xóa:** Mọi thống kê quá 90 ngày đều tự động biến mất, và ba mẹ cũng có thể xóa ngay toàn bộ dữ liệu bất cứ lúc nào.
