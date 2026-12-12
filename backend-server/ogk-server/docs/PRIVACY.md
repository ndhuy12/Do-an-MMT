# PRIVACY.md — Chính sách quyền riêng tư OGK

Hệ thống giúp phụ huynh quản lý **thời gian dùng máy** của con, theo nguyên tắc **minh bạch, tối thiểu dữ liệu, trẻ được biết**.

## 1. Dữ liệu thu thập và mục đích

| Dữ liệu | Ví dụ | Mục đích | Nơi lưu | Thời hạn |
|---|---|---|---|---|
| Thời lượng dùng máy | `screen_time`, `duration_sec` | Hạn mức ngày/tuần, biểu đồ | Server | 90 ngày |
| Tên ứng dụng + thời lượng | `app_stop`, `chrome.exe`, 1200 s | Top 10 ứng dụng, chặn ứng dụng | Server | 90 ngày |
| Tên miền được truy vấn (chỉ tên miền) | `domain_query`, `youtube.com` | Lọc nội dung, Top 10 tên miền | Server | 90 ngày |
| Sự kiện chặn | `blocked_app`, `blocked_domain` | Giải thích cho trẻ lý do bị chặn | Server + Tray UI | 90 ngày |
| Trạng thái thiết bị | `last_seen`, `used_sec_today`, `policy_version` | Hiển thị online/offline | Server | Đến khi gỡ thiết bị |
| Nhật ký thay đổi (audit) | ai, lúc nào, IP, giá trị cũ/mới | Minh bạch với trẻ, truy vết | Server | 90 ngày |
| Tài khoản phụ huynh | email, băm mật khẩu (Argon2id/scrypt) | Đăng nhập | Server | Đến khi xóa tài khoản |
| Định danh thiết bị | fingerprint, tên máy | Ghép đôi, thu hồi | Server | Đến khi gỡ thiết bị |

## 2. Dữ liệu KHÔNG bao giờ thu thập
- Nội dung trang web, URL đầy đủ/đường dẫn, lịch sử tìm kiếm.
- Nội dung tin nhắn, thao tác bàn phím (keylogging), ảnh chụp màn hình, camera, micro.
- Vị trí địa lý, danh bạ, tệp cá nhân.
- Mật khẩu hoặc cookie của trình duyệt.

## 3. Minh bạch với trẻ
- **Tray UI luôn hiển thị** khi Agent hoạt động; nếu không hiển thị được, Agent tự dừng giám sát.
- Màn hình **"Hôm nay em đã dùng gì"** cho trẻ xem chính dữ liệu đang được ghi.
- Khi bị chặn, trẻ thấy **lý do** (nhóm nội dung / lịch / hạn mức) và có nút **"Xin thêm giờ"**.
- Tài khoản **child_view** (chỉ-đọc) cho phép trẻ xem **nhật ký mọi thay đổi chính sách** của phụ huynh (ai, lúc nào, giá trị cũ → mới).

## 4. Quyền của phụ huynh & trẻ
- **Xóa dữ liệu:** nút "Xóa toàn bộ dữ liệu của con" xóa mọi sự kiện trên Server và ra lệnh Agent xóa cache cục bộ.
- **Gỡ thiết bị:** thu hồi token ngay lập tức, thiết bị không gửi thêm được dữ liệu.
- **Tự động xóa:** tác vụ nền xóa dữ liệu quá **90 ngày** mỗi 24 giờ (`python -m app.retention` để chạy tay).

## 5. Bảo mật dữ liệu
- Truyền tải: HTTPS/WSS TLS ≥ 1.2, ghim chứng chỉ phía Agent.
- Lưu trữ: mật khẩu băm Argon2id/scrypt; refresh token chỉ lưu băm; dữ liệu nhạy cảm trên máy trẻ mã hóa AES-GCM, khóa bọc bằng Windows DPAPI.
- Truy cập: phân quyền theo chủ sở hữu ở tầng truy vấn (chống IDOR); mọi thay đổi được ghi audit.
- Dữ liệu không chia sẻ cho bên thứ ba, không dùng để quảng cáo hay lập hồ sơ.

## 6. Giới hạn sử dụng (chống stalkerware)
Phần mềm **chỉ dành để phụ huynh quản lý thiết bị của con vị thành niên** với sự biết của trẻ. Không được cài lên thiết bị của người lớn khác khi họ không biết/không đồng ý. Thiết kế kỹ thuật (Tray UI bắt buộc, không thu nội dung, nhật ký minh bạch) nhằm làm việc lạm dụng này khó thực hiện, nhưng người dùng vẫn có trách nhiệm tuân thủ pháp luật về quyền riêng tư.

> Lưu ý: đây là sản phẩm học thuật/lab; chưa qua thẩm định pháp lý. Với triển khai thực tế cần đối chiếu quy định bảo vệ dữ liệu cá nhân tại nơi sử dụng.
