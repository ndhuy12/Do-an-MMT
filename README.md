# OpenGuard Kids — Ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén."**
> Đồ án môn Mạng Máy Tính — Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM.

OpenGuard Kids là hệ thống client–server giúp phụ huynh quản lý thời gian sử dụng và lọc nội dung an toàn trên máy tính Windows 10 và Windows 11 bản 64-bit của trẻ em theo nguyên tắc minh bạch, thu thập dữ liệu tối thiểu và chống lạm dụng theo dõi lén.

---

## 1. Cấu trúc thư mục

| Hạng mục trong đề bài | Vị trí trong mã nguồn | Mô tả kỹ thuật |
|---|---|---|
| `/server` | `backend-server/ogk-server/` | FastAPI, Uvicorn TLS 1.2+, SQLite WAL, SQLAlchemy 2.0, phân quyền chống IDOR, ký chính sách HMAC-SHA256, mã hóa AES-256-GCM, TOTP 2FA, WebSocket lệnh khẩn, tự xóa dữ liệu sau 90 ngày |
| `/dashboard` | `backend-server/ogk-server/app/templates/` | Giao diện phụ huynh và màn hình xem của trẻ dùng Jinja2, HTMX, Tailwind CSS; tương thích điện thoại, lịch tuần 7×48 kèm đồng hồ chọn giờ 24 giờ, xuất báo cáo CSV và PDF |
| `/agent` — Service và Tray UI | `child-agent/` | Dịch vụ Windows `OGKAgent` chạy dưới `LocalSystem` kèm SCM Recovery, đồng hồ đơn điệu chống lùi giờ, SQLite Outbox mã hóa AES-256-GCM và DPAPI, Named Pipe IPC, cơ chế tự dừng chống theo dõi lén, giao diện khay hệ thống dành riêng cho trẻ và nhắc nghỉ mắt 20-20-20 |
| `/agent` — Hạ tầng mạng và tiến trình | `parent-app/ogk_infra/` | Local DNS Proxy RFC 1035 tại `127.0.0.1:53` và `[::1]:53`, cây `ReverseDomainTrie` 217 tên miền thuộc 6 nhóm, cưỡng chế SafeSearch, chặn DoH và DoT ba lớp, khóa DNS mỗi 5 giây, `ProcessGuard` đối chiếu tên và mã băm SHA-256 |
| `/tests` | `tests/`, `backend-server/ogk-server/tests/`, `child-agent/tests/`, `parent-app/tests/` | 80 bài kiểm thử tự động gồm 58 kiểm thử Server, 9 kiểm thử Child-Agent, 7 kiểm thử Hạ tầng và 6 kịch bản tích hợp đầu cuối; chạy hợp nhất bằng `run_all_tests.py` |
| `/docs` | `docs/` | `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, `BaoCaoKyThuatMang.md`, `BaoCaoKyThuatMang.pdf`, `BaoCao.docx`, `domain_categories.csv`, `test_dataset_60.csv`, thư mục sơ đồ `diagrams_png/` và ảnh minh chứng `images/` |
| Kịch bản vận hành | `Setup-OGK.bat`, `Start-OGK.bat`, `Start-Server-LAN.bat`, `Start-Child-Agent.bat`, `Stop-OGK.bat`, `Uninstall-OGK.bat` | Cài đặt môi trường ảo, sinh chứng chỉ TLS và mã ghim SPKI-SHA256, nạp dữ liệu mẫu, khởi động 1 máy hoặc 2 máy qua LAN/VMware (`lan_helper.py`), và gỡ cài đặt có xác thực mật khẩu phụ huynh |

---

## 2. Hướng dẫn cài đặt trên máy Windows sạch trong 15 phút

### Yêu cầu môi trường
- Windows 10 hoặc Windows 11 bản 64-bit với quyền Administrator để cài dịch vụ `LocalSystem` và khóa DNS cổng 53.
- Python 3.11 trở lên, tích chọn **Add python.exe to PATH** khi cài đặt.

### Bước 1: Cài đặt một chạm
Bấm chuột phải vào **`Setup-OGK.bat`** chọn **Run as administrator** hoặc chạy từ PowerShell quyền Administrator:
```powershell
.\Setup-OGK.bat
```
Kịch bản tự động thực hiện 5 bước:
1. Kiểm tra và tạo môi trường ảo `.venv` ở thư mục gốc. Nếu phát hiện `.venv` bị sao chép từ máy khác sang hoặc lỗi, kịch bản tự xóa và tạo mới.
2. Cài đặt toàn bộ thư viện phụ thuộc của Server, Child-Agent và Infra, đồng thời tự chuyển SQLAlchemy sang chế độ thuần Python nếu Windows Smart App Control chặn tệp `.pyd`.
3. Sinh CA tự ký, chứng chỉ máy chủ TLS 1.2+ tại `backend-server/ogk-server/certs/` cùng mã ghim SPKI-SHA256 `pin.txt`, và nạp dữ liệu mẫu bằng `scripts/seed_demo.py`.
4. Cài đặt Windows Service `OGKAgent` chạy dưới `LocalSystem` với cấu hình SCM Service Recovery tự khởi động lại sau 5 giây.
5. Vô hiệu hóa dịch vụ cũ `OGKAgentService` để tránh tranh chấp cổng UDP 53.

### Bước 2: Khởi động và ghép đôi thiết bị
Chạy **`Start-OGK.bat`**:
1. Máy chủ khởi chạy tại **`https://127.0.0.1:8443`** và tự mở trên trình duyệt mặc định. Nếu trình duyệt cảnh báo chứng chỉ tự ký của phòng lab, chọn *Nâng cao* rồi *Tiếp tục*, hoặc nạp `backend-server/ogk-server/certs/ca.crt`.
2. Đăng nhập bằng tài khoản demo bên dưới, mở hồ sơ **Bé Na**, sang tab **Thiết bị của con** và bấm **Tạo mã ghép đôi** 8 ký tự có hiệu lực 10 phút.
3. Nhập mã 8 ký tự vào hộp thoại ghép đôi trên máy trẻ. Quá trình ghép đôi tự kiểm tra TLS và mã ghim chứng chỉ SPKI-SHA256.
4. Dịch vụ `OGKAgent` và biểu tượng khiên trên khay hệ thống tự khởi động.

### Bước 3: Dừng tạm thời hoặc gỡ cài đặt hợp pháp
- **Dừng hệ thống và khôi phục mạng:** chạy **`Stop-OGK.bat`** để tắt dịch vụ và trả lại DNS DHCP, khóa Registry DoH cùng tường lửa nguyên trạng.
- **Gỡ cài đặt hợp pháp:** chạy **`Uninstall-OGK.bat`** hoặc chọn *Gỡ cài đặt* từ menu chuột phải biểu tượng khay hệ thống, nhập email và mật khẩu phụ huynh để máy chủ xác thực qua `/api/v1/uninstall-verify`, ghi nhật ký `device.uninstall`, thu hồi token rồi gỡ dịch vụ.

---

## 3. Tài khoản demo

Dữ liệu mẫu được tạo sẵn khi chạy `Setup-OGK.bat`. Nếu cần nạp lại thủ công:
```powershell
cd backend-server\ogk-server
..\..\.venv\Scripts\python.exe scripts\seed_demo.py
```

| Vai trò | Email | Mật khẩu | Quyền hạn |
|---|---|---|---|
| Phụ huynh (`parent`) | `phuhuynh@ogk.local` | `OgkParent2026!` | Quản lý hồ sơ trẻ, chỉnh lịch 7×48 và đồng hồ 24 giờ, hạn mức, ngân sách nhóm, lệnh khẩn, duyệt yêu cầu và nhiệm vụ, xuất CSV/PDF, bật TOTP 2FA |
| Trẻ chỉ xem (`child_view`) | `be.na@ogk.local` | `OgkChild2026!` | Xem màn hình *Hôm nay em đã dùng gì*, biểu đồ thời lượng và toàn bộ nhật ký thay đổi của phụ huynh; mọi thao tác ghi trả về `403` |
| Quản trị (`admin`) | `admin@ogk.local` | `OgkAdmin2026!` | Toàn quyền quản trị hệ thống trong môi trường phòng lab |

---

## 4. Chạy kiểm thử tự động và đo hiệu năng M4

### Chạy toàn bộ 80 bài kiểm thử
```powershell
python run_all_tests.py
```
Tệp `run_all_tests.py` tự động ưu tiên `.venv\Scripts\python.exe` nếu tồn tại. Cũng có thể chạy riêng từng phân hệ bằng `python -m pytest -v`:
- Server và bảo mật: `cd backend-server\ogk-server && ..\..\.venv\Scripts\python.exe -m pytest -v`
- Child-Agent: `cd child-agent && set PYTHONPATH=src && ..\.venv\Scripts\python.exe -m pytest -v`
- Hạ tầng DNS và ProcessGuard: `cd parent-app && set PYTHONPATH=. && ..\.venv\Scripts\python.exe -m pytest -v`
- Tích hợp đầu cuối: `.\.venv\Scripts\python.exe -m pytest tests/test_e2e_integration.py -v`

### Chạy đo hiệu năng M4
```powershell
# Đo độ trễ DNS Proxy cục bộ 50 mẫu và kiểm định tỷ lệ chặn / dương tính giả
cd parent-app
..\.venv\Scripts\python.exe scripts\benchmark_dns_m4.py

# Đo độ trễ lệnh WebSocket, áp dụng chính sách và heartbeat 40 mẫu khi Server đang chạy
cd ..\backend-server\ogk-server
..\..\.venv\Scripts\python.exe scripts\benchmark_m4.py --base https://127.0.0.1:8443 --ca certs\ca.crt -n 40
```

---

## 5. Tài liệu nộp kèm trong `docs/`
- [`docs/PRIVACY.md`](docs/PRIVACY.md): Bảng minh bạch dữ liệu thu thập và phiên bản dành cho trẻ đọc.
- [`docs/THREATMODEL.md`](docs/THREATMODEL.md): Phân tích 14 mối đe dọa STRIDE, hai kịch bản bắt buộc và đối chiếu OWASP ASVS 4.0.
- [`docs/BaoCaoKyThuatMang.md`](docs/BaoCaoKyThuatMang.md): Phụ lục kỹ thuật hệ thống và mạng M1 đến M6 kèm kết quả đo thực nghiệm.
- [`docs/AI_USAGE.md`](docs/AI_USAGE.md): Khai báo công cụ AI đã tham khảo và phương pháp kiểm chứng.
- [`docs/domain_categories.csv`](docs/domain_categories.csv): Bảng phân loại 217 tên miền công khai an toàn thuộc 6 nhóm nội dung.
- [`docs/test_dataset_60.csv`](docs/test_dataset_60.csv): Bộ 60 tên miền kiểm thử theo Phụ lục đề bài, tuân thủ RFC 2606.

---

## 6. Phạm vi sử dụng hợp pháp và chống lạm dụng
OpenGuard Kids chỉ được thiết kế để phụ huynh đồng hành quản lý thiết bị của con vị thành niên một cách công khai, có sự đồng ý rõ ràng và sự thấu hiểu của trẻ theo tinh thần Nghị định 13/2023/NĐ-CP:
- **Không có chế độ ẩn:** biểu tượng khay hệ thống luôn hiển thị; nếu `AntiStalkerwareWatchdog` không nhận xác nhận hiển thị trong 30 giây, dịch vụ tự tạm dừng toàn bộ bộ lọc và ghi sự kiện `tray_hidden`.
- **Không theo dõi nội dung:** không chụp màn hình, không ghi phím, không mở camera hay micro, không lưu URL đầy đủ hoặc nội dung tin nhắn.
- **Nghiêm cấm** sử dụng sản phẩm để cài đặt lén hoặc theo dõi người trưởng thành khi chưa có sự đồng ý của họ.
