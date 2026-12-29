<div align="center">

**ĐẠI HỌC QUỐC GIA THÀNH PHỐ HỒ CHÍ MINH**
**TRƯỜNG ĐẠI HỌC KHOA HỌC TỰ NHIÊN**
**KHOA CÔNG NGHỆ THÔNG TIN**

<br>

![Logo Trường ĐH KHTN – ĐHQG-HCM](../1.Logo%20chinh.png)
*(Chèn logo trường `1.Logo chinh.png` vào vị trí này khi định dạng)*

<br>

### BÁO CÁO ĐỒ ÁN MÔN HỌC: MẠNG MÁY TÍNH

# OPENGUARD KIDS (OGK)

**XÂY DỰNG ỨNG DỤNG HỖ TRỢ QUẢN LÝ VIỆC SỬ DỤNG MÁY TÍNH CỦA TRẺ EM**
*“Công cụ đồng hành, không phải phần mềm theo dõi lén”*

<br>

| Hạng mục | Thông tin | MSSV |
| :--- | :--- | :--- |
| **Giảng viên hướng dẫn:** | [Điền họ tên Giảng viên 1]<br>[Điền họ tên Giảng viên 2 (nếu có)] | |
| **Nhóm thực hiện:** | [Điền tên nhóm] | |
| **Thành viên (03 SV):** | [Họ và tên Thành viên 1]<br>[Họ và tên Thành viên 2]<br>[Họ và tên Thành viên 3] | [MSSV 1]<br>[MSSV 2]<br>[MSSV 3] |
| **Lớp:** | [Điền mã lớp] | |

<br>

**THÀNH PHỐ HỒ CHÍ MINH, 2026**

</div>

---

## Lời cảm ơn

Nhóm chúng em xin gửi lời cảm ơn chân thành đến quý Thầy, Cô phụ trách môn **Mạng Máy Tính** tại **Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM**. Qua các bài giảng và hướng dẫn trong học kỳ, nhóm đã nắm vững hơn về cơ chế hoạt động của các giao thức mạng (DNS, HTTPS/TLS, WebSocket), quản trị dịch vụ trên Windows cũng như các nguyên tắc thiết kế hệ thống an toàn, bảo vệ quyền riêng tư khi xây dựng đồ án **OpenGuard Kids (OGK)**.

Nhóm cũng xin cảm ơn quý Thầy, Cô và các bạn cùng lớp đã góp ý trong quá trình kiểm thử và hoàn thiện sản phẩm. Do thời gian thực hiện và kinh nghiệm thực tế còn hạn chế, báo cáo và chương trình khó tránh khỏi những thiếu sót. Nhóm rất mong nhận được ý kiến nhận xét từ quý Thầy, Cô để rút kinh nghiệm và cải thiện tốt hơn.

Chúng em xin chân thành cảm ơn!

**Nhóm thực hiện đồ án OpenGuard Kids**
Thành phố Hồ Chí Minh, năm 2026.

---

## Phân công công việc và Tự đánh giá đóng góp

Đồ án được thực hiện theo mô hình nhóm gồm 03 sinh viên trong thời lượng 06 tuần. Nhằm bảo đảm tiến độ, khả năng tích hợp liên thông giữa các tầng hệ thống và chuẩn bị cho phần vấn đáp cá nhân, nhóm phân chia rõ ba phân hệ kỹ thuật chính song song với cơ chế rà soát chéo (code review) và kiểm thử tích hợp chung. Bảng 1 trình bày chi tiết phân công nhiệm vụ và tỷ lệ tự đánh giá đóng góp của từng thành viên (nhóm có thể cập nhật lại tên, MSSV và tỷ lệ trước khi xuất bản cuối cùng).

**Bảng 1: Bảng phân công công việc và tự đánh giá mức độ đóng góp của nhóm (03 thành viên)**

| Thành viên & MSSV | Phân hệ phụ trách | Các hạng mục công việc chính | Đóng góp (%) |
| :--- | :--- | :--- | :---: |
| **Thành viên 1**<br>[Họ tên TV1]<br>[MSSV 1] | Hạ tầng mạng & Kiểm soát tiến trình<br>(`parent-app/`) | • Xây dựng Local DNS Proxy RFC 1035 (`127.0.0.1:53`), cây `ReverseDomainTrie`, bảng phân loại 217 tên miền và bộ 60 miền kiểm thử.<br>• Cưỡng chế SafeSearch (`CNAME`+`A`), đối phó DoH/DoT 3 lớp và khóa DNS card mạng.<br>• Hiện thực `ProcessGuard` kiểm soát ứng dụng theo tên và mã băm SHA-256.<br>• Viết kiểm thử hạ tầng, đo benchmark DNS (M4) và biên soạn mục M1, M2, M3. | **33,3%** |
| **Thành viên 2**<br>[Họ tên TV2]<br>[MSSV 2] | Máy chủ OGK-Server, Dashboard & Bảo mật<br>(`backend-server/`) | • Xây dựng máy chủ FastAPI + Uvicorn TLS 1.2+, CSDL SQLite WAL (13 bảng) và kênh WebSocket Hub.<br>• Hiện thực xác thực (Argon2id, TOTP 2FA, phiên 12h), chống CSRF/IDOR, ký HMAC chính sách, Audit Log và tự xóa 90 ngày.<br>• Thiết kế Dashboard phụ huynh/trẻ (lịch 7 × 48, báo cáo CSV/PDF, Pause 2h, nhiệm vụ thưởng giờ).<br>• Viết bộ kiểm thử Server, đo benchmark Server/WS (M4) và biên soạn `PRIVACY.md`, `THREATMODEL.md`. | **33,3%** |
| **Thành viên 3**<br>[Họ tên TV3]<br>[MSSV 3] | Child-Agent Service, Tray UI & Tích hợp<br>(`child-agent/`, scripts) | • Hiện thực dịch vụ Windows `OGKAgent` (`LocalSystem` + SCM Recovery) và giao tiếp Named Pipe IPC.<br>• Xây dựng đồng hồ tin cậy chống lùi giờ (`TrustedClock`), đếm thời gian thực, nghỉ mắt 20-20-20 và lưu trữ SQLite mã hóa DPAPI/AES-GCM.<br>• Hiện thực đồng bộ ngoại tuyến (`SyncWorker`, TLS Pinning), Tray UI minh bạch và cơ chế chống stalkerware.<br>• Hoàn thiện kịch bản cài đặt/gỡ cài đặt 1 chạm, kiểm thử Agent + E2E và biên soạn mục M5, M6. | **33,4%** |
| **Tổng cộng mức độ đóng góp toàn nhóm** | | | **100,0%** |

---

## Tóm tắt

Trong bối cảnh học sinh tiểu học và trung học cơ sở (đặc biệt nhóm tuổi 6–11) ngày càng sử dụng máy tính nhiều cho học trực tuyến và giải trí, nhu cầu về một giải pháp quản lý thời gian và an toàn Internet trở nên cấp thiết. Tuy nhiên, phần lớn các công cụ giám sát thương mại hiện nay hoạt động khép kín, thu thập quá mức dữ liệu cá nhân (ảnh chụp màn hình, lịch sử tìm kiếm chi tiết, nhật ký bàn phím) hoặc tồn tại chế độ chạy ẩn, tiềm ẩn nguy cơ bị lạm dụng thành phần mềm theo dõi lén (*stalkerware*) và làm rạn nứt niềm tin giữa cha mẹ và con cái.

Đồ án **OpenGuard Kids (OGK)** xây dựng một hệ thống client–server hoàn chỉnh trên nền tảng Windows 10/11 (x64) theo triết lý *“Công cụ đồng hành, không phải phần mềm theo dõi lén”*. Hệ thống bao gồm ba tầng chính: (1) **OGK-Agent** chạy dưới dịch vụ Windows `LocalSystem` tích hợp cơ chế tự phục hồi SCM Recovery, bộ lọc tên miền **Local DNS Proxy chuẩn RFC 1035** (`127.0.0.1:53`) với cây tiền tố đảo ngược `ReverseDomainTrie` (O(k)) cho 217 tên miền thuộc 6 nhóm, cưỡng chế SafeSearch, đối phó DoH/DoT 3 lớp, bộ kiểm soát tiến trình `ProcessGuard` đối chiếu mã băm SHA-256, đồng hồ tin cậy `TrustedClock` chống chỉnh giờ và kho dữ liệu SQLite mã hóa AES-256-GCM/DPAPI; (2) **OGK-Tray UI** luôn hiển thị công khai trong phiên người dùng của trẻ kèm màn hình *“Hôm nay em đã dùng gì”*, cảnh báo trước 10–5–1 phút, khoảng ân hạn 60 giây, gợi ý nghỉ mắt 20-20-20 và cơ chế tự dừng giám sát chống stalkerware; và (3) **OGK-Server & Dashboard** xây dựng trên FastAPI, Uvicorn TLS 1.2+, SQLite WAL, WebSocket lệnh khẩn, chữ ký toàn vẹn HMAC-SHA256, phân quyền RBAC chống IDOR, xác thực Argon2id kèm TOTP 2FA và tự động xóa dữ liệu sau 90 ngày.

Kết quả kiểm chứng cho thấy toàn bộ **80/80 bài kiểm thử tự động** (58 kiểm thử Server, 9 kiểm thử Child-Agent, 7 kiểm thử Hạ tầng DNS/ProcessGuard và 6 kịch bản tích hợp End-to-End) đều đạt. Trong các phép đo thực nghiệm M4, bộ lọc DNS đạt tỷ lệ chặn **50/50 (100,0%)** trên tập kiểm thử với **0/20 (0,0%)** dương tính giả trên tên miền giáo dục; độ trễ xử lý chặn DNS cục bộ đạt **1,101 ms** (p₅₀) và **1,441 ms** (p₉₅); độ trễ lệnh khẩn WebSocket đạt **71,65 ms** (p₅₀) và **83,97 ms** (p₉₅), đáp ứng ngưỡng dưới 5.000 ms của đề bài; và độ trễ áp dụng chính sách đạt **120,19 ms** (p₅₀) và **148,31 ms** (p₉₅), đáp ứng ngưỡng dưới 60.000 ms.

---

## Mục lục

*(Gợi ý: Khi đưa vào Word / Google Docs, bạn có thể xóa danh sách tĩnh dưới đây và chèn Mục lục tự động từ các thẻ Heading.)*

- Lời cảm ơn
- Phân công công việc và Tự đánh giá đóng góp
- Tóm tắt
- Danh mục hình vẽ
- Danh mục bảng biểu
- **1. Giới thiệu đề tài và Phạm vi hệ thống**
  - 1.1. Đặt vấn đề và Bối cảnh thực tiễn
  - 1.2. Triết lý thiết kế và Năm nguyên tắc cốt lõi
  - 1.3. Nền tảng, Công nghệ và Phạm vi triển khai
  - 1.4. Tổng hợp mức độ đáp ứng yêu cầu đề bài
- **2. Kiến trúc hệ thống và Giao thức mạng**
  - 2.1. Sơ đồ kiến trúc tổng thể và Ranh giới tin cậy
  - 2.2. Thành phần hệ thống và Trách nhiệm kỹ thuật
  - 2.3. Mô hình dữ liệu quan hệ (1 : n : m)
  - 2.4. Đặc tả vòng đời và Giao thức truyền thông
    - 2.4.1. Giao thức ghép đôi thiết bị (Enrollment)
    - 2.4.2. Nhịp tim 60 giây, Đồng bộ chính sách và Xác thực HMAC-SHA256
    - 2.4.3. Kênh lệnh khẩn thời gian thực qua WebSocket và Cơ chế ACK hai lớp
    - 2.4.4. Chế độ ngoại tuyến, Hàng đợi Outbox và Xoay vòng Refresh Token chịu lỗi
    - 2.4.5. Cấu trúc bản tin và Giao tiếp nội bộ Named Pipe IPC
    - 2.4.6. Chính sách hết hạn ngoại tuyến: Bảo vệ lựa chọn Fail-Closed sau 7 ngày
  - 2.5. Tổng hợp Hợp đồng API Máy chủ – Agent
- **3. Thiết kế và Hiện thực các chức năng cốt lõi (F1–F4)**
  - 3.1. F1 – Quản lý thời gian sử dụng
  - 3.2. F2 – Lọc và Kiểm soát ứng dụng, website theo độ tuổi
  - 3.3. F3 – Ghi nhận, Báo cáo hoạt động và Tính minh bạch
  - 3.4. F4 – Dịch vụ Agent, Quản trị từ xa và Vận hành hợp pháp
- **4. Bảo mật, Quyền riêng tư và Chống lạm dụng (F5)**
  - 4.1. Kiến trúc phòng thủ đa lớp
  - 4.2. Chính sách quyền riêng tư (`PRIVACY.md`)
    - 4.2.1. Bảng minh bạch dữ liệu kỹ thuật
    - 4.2.2. Phiên bản Quyền riêng tư dành cho trẻ đọc (6–11 tuổi)
  - 4.3. Mô hình mối đe dọa STRIDE và Hai kịch bản bắt buộc
    - 4.3.1. Phân tích hai kịch bản bắt buộc (Mục F5)
  - 4.4. Checklist đối chiếu tiêu chuẩn OWASP ASVS 4.0
- **5. Báo cáo Kỹ thuật Hệ thống và Mạng (Phụ lục M1–M6)**
  - 5.1. M1 – Sơ đồ luồng gói tin khi trẻ mở trang web bị chặn
    - 5.1.1. Đường đi đầy đủ của gói tin từ Trình duyệt đến Phản hồi DNS
    - 5.1.2. Giải phẫu cấu trúc gói tin RFC 1035 và Kiểm chứng Wireshark / `nslookup`
  - 5.2. M2 – So sánh bốn phương án chặn website theo năm tiêu chí
  - 5.3. M3 – Phân tích đường vòng (Bypass Analysis – 9 kỹ thuật vượt rào)
  - 5.4. M4 – Đo đạc hiệu năng hệ thống (Performance Benchmarks)
    - 5.4.1. Phương pháp đo và Môi trường thử nghiệm
    - 5.4.2. Kết quả đo Độ chính xác và Độ trễ DNS Proxy cục bộ (n = 50)
    - 5.4.3. Kết quả đo Độ trễ Lệnh WebSocket, Áp dụng chính sách và Heartbeat (n = 40)
    - 5.4.4. Đánh giá tiêu thụ tài nguyên RAM và CPU
  - 5.5. M5 – Khả năng chịu lỗi (Fault Tolerance – 3 kịch bản)
  - 5.6. M6 – Đồng bộ thời gian và Chống chỉnh đồng hồ
- **6. Kiểm thử tự động, Bộ dữ liệu kiểm thử và Triển khai thực tế**
  - 6.1. Kết quả kiểm thử tự động (80/80 PASS)
  - 6.2. Bộ dữ liệu kiểm thử chuẩn Phụ lục (60 tên miền an toàn)
  - 6.3. Quy trình cài đặt trên máy Windows 10/11 sạch trong 15 phút
- **7. Khai báo sử dụng AI, Hạn chế tồn dư và Kết luận**
  - 7.1. Khai báo minh bạch việc sử dụng công cụ AI (`AI_USAGE.md`)
  - 7.2. Hạn chế tồn dư và Hướng phát triển
  - 7.3. Kết luận
- **Tài liệu tham khảo**

### Danh mục hình vẽ

- **Hình 1:** Kiến trúc tổng thể hệ thống OpenGuard Kids và ba ranh giới tin cậy
- **Hình 2:** Biểu đồ tuần tự quy trình ghép đôi thiết bị (Enrollment)
- **Hình 3:** Biểu đồ tuần tự nhịp tim (Heartbeat) 60 giây và đồng bộ chính sách
- **Hình 4:** Biểu đồ tuần tự lệnh khẩn qua WebSocket và xác nhận ACK
- **Hình 5:** Biểu đồ tuần tự chế độ ngoại tuyến và đồng bộ lô chống trùng
- **Hình 6:** Cấu trúc các bản tin giao thức chính trong hệ thống OpenGuard Kids
- **Hình 7:** Sơ đồ luồng xử lý gói tin DNS từ trình duyệt qua LocalDNSProxy
- **Hình 8:** Cấu trúc byte của gói tin phản hồi DNS chặn (`0.0.0.0`, TTL 10 giây) chuẩn RFC 1035
- **Hình 9:** Minh họa bắt gói tin truy vấn và phản hồi DNS trên Wireshark
- **Hình 10:** Biểu đồ tổng hợp độ trễ thực nghiệm M4 (phân vị p₅₀, p₉₅ và giá trị cực đại)
- **Hình 11:** Máy trạng thái chịu lỗi ONLINE/OFFLINE và bảo vệ đồng hồ của OGK-Agent
- **Hình 12:** Minh chứng kết quả thực thi bộ kiểm thử tự động

### Danh mục bảng biểu

- **Bảng 1:** Bảng phân công công việc và tự đánh giá mức độ đóng góp của nhóm (03 thành viên)
- **Bảng 2:** Bảng đối chiếu mức độ hoàn thành các yêu cầu chức năng và phi chức năng
- **Bảng 3:** Phân rã năm thành phần kiến trúc và trách nhiệm kỹ thuật trong hệ thống OGK
- **Bảng 4:** Hợp đồng giao tiếp REST API và WebSocket giữa OGK-Agent và OGK-Server
- **Bảng 5:** Bảng minh bạch dữ liệu: Trường dữ liệu – Mục đích – Nơi lưu – Thời hạn – Người xem
- **Bảng 6:** Bảng phân tích mô hình mối đe dọa STRIDE (14 mối đe dọa) của OpenGuard Kids
- **Bảng 7:** Checklist đối chiếu tiêu chuẩn OWASP ASVS 4.0 và kiểm chứng tự động
- **Bảng 8:** So sánh bốn phương án chặn website trên Windows theo năm tiêu chí (M2)
- **Bảng 9:** Phân tích 9 kỹ thuật vượt rào, kết quả thử nghiệm và biện pháp đối phó (M3)
- **Bảng 10:** Kết quả đo độ trễ DNS Proxy cục bộ chuẩn RFC 1035 (n = 50 mẫu/kịch bản)
- **Bảng 11:** Kết quả đo độ trễ Server ↔ Agent qua HTTPS TLS 1.2+ / WSS (n = 40 mẫu/kịch bản)
- **Bảng 12:** Đánh giá khả năng chịu lỗi trên ba kịch bản sự cố thực tế (M5)
- **Bảng 13:** Tổng hợp kết quả chạy bộ kiểm thử tự động hợp nhất (`python run_all_tests.py`)
- **Bảng 14:** Danh sách 6 kịch bản kiểm thử tích hợp End-to-End đã vượt qua 100%
- **Bảng 15:** Phân bố bộ 60 tên miền kiểm thử chuẩn Phụ lục (`docs/test_dataset_60.csv`)
- **Bảng 16:** Khai báo phạm vi sử dụng công cụ AI và quy trình kiểm chứng của nhóm

---

# 1. Giới thiệu đề tài và Phạm vi hệ thống

## 1.1. Đặt vấn đề và Bối cảnh thực tiễn

Sự phổ cập của máy tính cá nhân và học tập trực tuyến đã mang lại nhiều cơ hội tiếp cận tri thức cho học sinh lứa tuổi 6–11, nhưng đồng thời đặt ra những thách thức lớn đối với gia đình: tình trạng sử dụng thiết bị quá giờ ảnh hưởng đến thị lực và giấc ngủ, nguy cơ tiếp xúc với mạng xã hội hoặc nội dung không phù hợp lứa tuổi, và sự phân tâm bởi trò chơi trực tuyến trong giờ học.

Trong thực tế, nhiều phần mềm kiểm soát phụ huynh hiện có tiếp cận bài toán theo hướng giám sát áp đặt: cài đặt ẩn, chụp màn hình định kỳ, lưu toàn bộ lịch sử tìm kiếm hoặc ghi nhận phím gõ. Cách tiếp cận này gây ra hai hệ quả nghiêm trọng: thứ nhất, xâm phạm dữ liệu cá nhân nhạy cảm của trẻ em và vi phạm nguyên tắc thu thập tối thiểu theo **Nghị định 13/2023/NĐ-CP** [8] về bảo vệ dữ liệu cá nhân; thứ hai, chính kiến trúc chạy ẩn và thu thập nội dung sâu có thể bị lạm dụng để theo dõi trái phép người trưởng thành (*stalkerware*).

Xuất phát từ bài toán kỹ thuật hệ thống và mạng máy tính kết hợp yêu cầu đạo đức công nghệ, đồ án xây dựng hệ thống **OpenGuard Kids (OGK)** nhằm chứng minh rằng một ứng dụng quản lý thời gian và lọc nội dung vẫn có thể hoạt động hiệu quả, vững chắc trước các kỹ thuật vượt rào phổ biến mà vẫn đảm bảo **minh bạch hoàn toàn** và **bảo vệ tối đa quyền riêng tư** của trẻ.

## 1.2. Triết lý thiết kế và Năm nguyên tắc cốt lõi

Toàn bộ kiến trúc của OpenGuard Kids được dẫn dắt bởi khẩu hiệu *“Công cụ đồng hành, không phải phần mềm theo dõi lén”*, cụ thể hóa thành năm nguyên tắc bắt buộc xuyên suốt từ tầng giao thức đến giao diện người dùng:

- **NT1. Minh bạch tuyệt đối (Không có chế độ ẩn):** Biểu tượng `OGK-Agent` luôn hiển thị rõ ràng trên khay hệ thống (System Tray) và mọi hành vi chặn ứng dụng hoặc trang web đều phải kèm thông báo giải thích lý do rõ ràng. Nếu cơ chế giám sát phát hiện biểu tượng khay hệ thống không còn hiển thị quá 30 giây, dịch vụ tự động tạm dừng mọi bộ lọc thay vì tiếp tục chạy ngầm.
- **NT2. Tối thiểu hóa dữ liệu (Data Minimization):** Lược đồ sự kiện chỉ lưu đúng 7 trường chuẩn định nghĩa tại mục F3. Hệ thống chỉ ghi tên tiến trình hoặc tên miền cấp hai (*second-level domain*, ví dụ `khanacademy.org`), tuyệt đối không lưu đường dẫn URL đầy đủ, từ khóa tìm kiếm, nội dung tin nhắn, bàn phím, ảnh chụp màn hình, webcam hay micro.
- **NT3. Sự đồng ý hợp pháp và quyền xóa dữ liệu:** Quá trình ghép đôi thiết bị bằng mã 8 ký tự dùng một lần trên bảng điều khiển phụ huynh đóng vai trò điểm ghi nhận sự đồng ý tường minh của cha mẹ/người giám hộ theo tinh thần Nghị định 13/2023/NĐ-CP. Mọi dữ liệu tự động bị xóa sau 90 ngày và phụ huynh có nút xóa sạch tức thì trên cả máy chủ lẫn máy trẻ.
- **NT4. Bảo vệ kỹ thuật theo chiều sâu (Defense in Depth):** Mọi luồng truyền tải đều mã hóa TLS 1.2+ kèm ghim chứng chỉ SPKI-SHA256; chính sách được ký HMAC-SHA256 chống giả mạo; dữ liệu nhạy cảm trên đĩa mã hóa AES-256-GCM với khóa bảo vệ bằng Windows DPAPI và phân quyền ACL hệ điều hành.
- **NT5. Trẻ em có quyền xem cùng dữ liệu và nhật ký kiểm toán:** Thông qua màn hình *“Hôm nay em đã dùng gì”* trên Tray UI và tài khoản chỉ-đọc `child_view` trên web, trẻ được xem cùng thống kê thời lượng, cùng danh sách ứng dụng/tên miền và đặc biệt là toàn bộ **nhật ký kiểm toán** (`audit_log`) ghi lại mọi lần phụ huynh thay đổi quy tắc, cấp/thu hồi quyền hay gửi lệnh.

## 1.3. Nền tảng, Công nghệ và Phạm vi triển khai

Hệ thống được thiết kế để cài đặt hoàn chỉnh trên một máy Windows sạch trong vòng dưới 15 phút theo đúng cấu hình kỹ thuật của đề bài:

- **Nền tảng đích phía Agent:** Windows 10/11 (x64), chạy Windows Service dưới tài khoản `LocalSystem` và giao diện người dùng dưới tài khoản chuẩn (*Standard User*).
- **Ngôn ngữ và thư viện Backend:** Python 3.11+ (kiểm thử thực tế trên Python 3.14), FastAPI, Uvicorn (TLS 1.2+), SQLAlchemy 2.0, SQLite chế độ WAL (*Write-Ahead Logging*), Jinja2, HTMX, Tailwind CSS, `argon2-cffi`, `cryptography`, `websockets`.
- **Thư viện hệ thống phía Agent:** `pywin32` (Windows Service, Named Pipe, DPAPI, Win32 ACL, WTS Session), `psutil`, `pystray`, `Pillow`, `tkinter`, `httpx`, `ctypes` (Win32 API thuần cho đồng hồ idle và khóa phiên).
- **Kiểm thử và đo đạc:** `pytest`, `httpx` TestClient, kịch bản đo hiệu năng M4 tự động (`benchmark_dns_m4.py` và `benchmark_m4.py`).

## 1.4. Tổng hợp mức độ đáp ứng yêu cầu đề bài

Hệ thống không chỉ hoàn thành 100% toàn bộ yêu cầu mức **BẮT BUỘC** mà còn hiện thực đầy đủ các hạng mục **NÊN CÓ** và phần lớn hạng mục điểm thưởng **CÓ THÌ TỐT** trong đặc tả đồ án, được tóm tắt trong Bảng 2.

**Bảng 2: Bảng đối chiếu mức độ hoàn thành các yêu cầu chức năng và phi chức năng**

| Nhóm | Mức độ | Yêu cầu trong đặc tả đồ án | Trạng thái |
| :---: | :---: | :--- | :---: |
| F1 | Bắt buộc | Hạn mức ngày (ngày thường/cuối tuần), lịch tuần 7 × 48, đếm thời gian thực bỏ qua khóa máy & idle > 5 phút, cảnh báo 10–5–1 phút + ân hạn 60s, chống lùi đồng hồ 3 giờ | **Đạt 100%** |
| F1 | Nên có | Ngân sách thời gian độc lập theo nhóm ứng dụng (học tập, trò chơi, video, MXH) | **Đạt 100%** |
| F1 | Có thì tốt | Cơ chế thưởng giờ dùng máy khi hoàn thành nhiệm vụ phụ huynh giao (`RewardTask`) | **Đạt 100%** |
| F2 | Bắt buộc | Chặn ứng dụng theo tên + mã băm SHA-256 chống đổi tên `.exe` kèm popup giải thích; DNS Proxy cục bộ `127.0.0.1:53` chặn wildcard (≥ 95% chặn, 0% FP giáo dục); phân loại 6 nhóm (≥ 200 miền, mặc định 6–11 tuổi); cưỡng chế SafeSearch | **Đạt 100%** |
| F2 | Nên có | Đối phó DoH (Canary + 21 endpoint + Policy trình duyệt + Firewall IP DoH) và DoT (chặn TCP 853); khóa cấu hình DNS tự động định kỳ 5s | **Đạt 100%** |
| F3 | Bắt buộc | Lược đồ sự kiện đúng 7 trường chuẩn, chuẩn hóa tên miền cấp 2; Dashboard phụ huynh đủ biểu đồ/Top 10/lượt chặn/yêu cầu; màn hình minh bạch cho trẻ; tự xóa sau 90 ngày + nút xóa đồng bộ 2 đầu; `PRIVACY.md` kèm bản cho trẻ đọc | **Đạt 100%** |
| F3 | Nên có | Xuất báo cáo tuần ra định dạng CSV (UTF-8 BOM) và PDF 1.4 | **Đạt 100%** |
| F3 | Có thì tốt | Nhắc nghỉ mắt theo quy tắc 20-20-20 dành cho học sinh tiểu học | **Đạt 100%** |
| F4 | Bắt buộc | Mô hình 1 phụ huynh : n trẻ : m thiết bị; cập nhật chính sách < 60s, lệnh khẩn WS < 5s; đánh số phiên bản + ký HMAC-SHA256; nhật ký kiểm toán trẻ xem được | **Đạt 100%** |
| F4 | Nên có | Gỡ cài đặt hợp pháp trên máy trẻ cần xác thực mật khẩu phụ huynh và ghi sự kiện kiểm toán | **Đạt 100%** |
| F4 | Có thì tốt | Chế độ *“Tạm nghỉ của phụ huynh”* tạm dừng kiểm soát 2 giờ có ghi log | **Đạt 100%** |
| F5 | Bắt buộc & Nên có | Argon2id/scrypt (≥ 10 ký tự, khóa 15p sau 5 lần sai, rate-limit IP) + TOTP 2FA; phiên 12h hủy phía server + Cookie an toàn + CSRF; TLS 1.2+ Pinning; Access 15p + Refresh xoay vòng + Revocation; AES-256-GCM + DPAPI + ACL; RBAC chống IDOR; STRIDE 14 mối đe dọa + OWASP ASVS; Anti-Stalkerware | **Đạt 100%** |
| M1–M6 | Bắt buộc | Đầy đủ 6 mục kỹ thuật hệ thống & mạng kèm số liệu đo thực tế (n ≥ 40) và 80/80 bài kiểm thử tự động | **Đạt 100%** |

---

# 2. Kiến trúc hệ thống và Giao thức mạng

## 2.1. Sơ đồ kiến trúc tổng thể và Ranh giới tin cậy

Hệ thống OpenGuard Kids được tổ chức theo mô hình client–server phân tách rõ ba **ranh giới tin cậy** (*Trust Boundaries*) nhằm ngăn ngừa leo thang đặc quyền và bảo vệ tính toàn vẹn của chính sách cũng như bộ đếm thời gian, như minh họa trong Hình 1.

![Hình 1: Kiến trúc tổng thể hệ thống OpenGuard Kids và ba ranh giới tin cậy](../backend-server/ogk-server/docs/diagrams_png/01_kien_truc_trust_boundaries.png)

*Hình 1: Kiến trúc tổng thể hệ thống OpenGuard Kids và ba ranh giới tin cậy (`backend-server/ogk-server/docs/diagrams_png/01_kien_truc_trust_boundaries.png`)*

Ba vùng tin cậy được phân định cụ thể như sau:

1. **Vùng 1 – Phiên người dùng của trẻ (Không tin cậy):** Chạy dưới tài khoản Windows *Standard User*, bao gồm trình duyệt web, ứng dụng học tập/giải trí và giao diện khay hệ thống `OGK-Tray UI`. Mọi yêu cầu từ Vùng 1 (truy vấn DNS, thông điệp IPC xin thêm giờ hoặc báo trạng thái idle) đều không được tin cậy mặc định mà phải được kiểm tra hợp lệ tại Vùng 2.
2. **Vùng 2 – Dịch vụ đặc quyền `LocalSystem` trên máy trẻ (Tin cậy cục bộ):** Bao gồm dịch vụ Windows `OGKAgent` nhúng trực tiếp `InfraEngine` (DNS Proxy `127.0.0.1:53`, `ProcessGuard`, `DNSLock`), bộ đếm `ScreenTimeEngine`, `SyncWorker` và kho lưu trữ cục bộ tại `C:\ProgramData\OGK`. Toàn bộ cấu hình bí mật và cơ sở dữ liệu đệm được bảo vệ đồng thời bởi quyền truy cập hệ thống tệp Windows ACL (chỉ `SYSTEM` và `Administrators` được ghi) và mã hóa AES-256-GCM với khóa bọc bởi Windows DPAPI.
3. **Vùng 3 – Máy chủ `OGK-Server` và Bảng điều khiển Web (Tin cậy):** Chạy FastAPI + Uvicorn TLS 1.2+ trong mạng LAN hoặc VPS lab, lưu trữ dữ liệu trên SQLite chế độ WAL. Mọi truy vấn dữ liệu trẻ và thiết bị đều được kiểm tra quyền sở hữu ở tầng SQL và mọi yêu cầu từ Agent đều lấy `device_id`, `child_id` trực tiếp từ Bearer Token đã xác thực (không tin trường tự khai báo trong phần thân JSON).

## 2.2. Thành phần hệ thống và Trách nhiệm kỹ thuật

Bảng 3 tổng hợp năm thành phần kiến trúc cùng ánh xạ vị trí mã nguồn thực tế trong dự án.

**Bảng 3: Phân rã năm thành phần kiến trúc và trách nhiệm kỹ thuật trong hệ thống OGK**

| Thành phần | Vị trí mã nguồn | Trách nhiệm chính và Đặc điểm kỹ thuật |
| :--- | :--- | :--- |
| **OGK-Agent Service** | `child-agent/src/` &<br>`parent-app/ogk_infra/` | Dịch vụ Windows `OGKAgent` (`LocalSystem`, tự khởi động lại bằng SCM Recovery sau 5s). Điều phối bộ lọc DNS RFC 1035 (`127.0.0.1:53` & `[::1]:53`), chặn tiến trình theo tên/SHA-256, đếm thời gian thực (`TrustedClock`), đồng bộ REST/WebSocket, giám sát chống stalkerware. |
| **OGK-Agent Tray UI** | `child-agent/src/tray_ui/tray_app.py` | Chạy trong phiên người dùng của trẻ (`pystray` + `tkinter`). Hiển thị thời gian còn lại, màn hình minh bạch *“Hôm nay em đã dùng gì”* có hình vẽ minh họa, popup giải thích lý do chặn, gửi yêu cầu xin thêm giờ, nhắc nghỉ mắt 20-20-20, báo nhịp tim `icon_visible=True` mỗi 2,5 giây qua Named Pipe. |
| **OGK-Server** | `backend-server/ogk-server/app/` | Máy chủ FastAPI + Uvicorn (HTTPS TLS 1.2+), SQLite WAL (`busy_timeout=5000`). Xử lý xác thực phụ huynh (Argon2id, TOTP 2FA, phiên 12h), ghép đôi thiết bị, phát hành chính sách ký HMAC-SHA256, WebSocket Hub, nhận sự kiện theo lô idempotent, ghi Audit Log và cronjob tự xóa 90 ngày. |
| **Dashboard Phụ huynh & Trẻ** | `backend-server/ogk-server/app/templates/` | Giao diện web dựng bằng Jinja2 + HTMX + Tailwind CSS, tương thích màn hình điện thoại (responsive). Hỗ trợ cấu hình lịch 7 × 48, hạn mức, ngân sách nhóm, kéo-thả tệp `.exe` tính SHA-256 ngay trên trình duyệt, lệnh khẩn, chế độ tạm nghỉ 2 giờ, duyệt nhiệm vụ thưởng giờ, xuất CSV/PDF và màn hình `child_view`. |
| **Kho dữ liệu cục bộ** | `C:\ProgramData\OGK\`<br>(`local_store.py`) | Lưu `agent.db` (SQLite WAL, `PRAGMA secure_delete=ON`) chứa bản sao chính sách gần nhất, trạng thái sử dụng ngày (`cache:daily_usage`) và hàng đợi `event_outbox`, cùng tệp cấu hình `agent_config.json`. Khóa ACL chỉ `SYSTEM`/`Administrators` được ghi; trường bí mật mã hóa AES-256-GCM + DPAPI. |

## 2.3. Mô hình dữ liệu quan hệ (1 : n : m)

Cơ sở dữ liệu phía máy chủ được thiết kế theo chuẩn mô hình **1 phụ huynh : n trẻ : m thiết bị** công nghệ FastAPI, SQLAlchemy 2.0 và SQLite chế độ WAL [10] với 13 bảng dữ liệu chuẩn hóa (`backend-server/ogk-server/app/models.py`):

- **Nhóm định danh & phiên làm việc:** `users` (lưu `email`, `pw_hash`, `role` ∈ {`parent`, `child_view`, `admin`}, `parent_id`, `child_id`, `failed_count`, `locked_until`, `totp_secret_enc`, `totp_enabled`); `user_sessions` (lưu `sid`, `user_id`, `expires_at`, `revoked` cho phép hủy phiên tức thì phía máy chủ khi đăng xuất).
- **Nhóm hồ sơ trẻ & thiết bị:** `children` (`parent_id`, `name`, `paused_until`); `devices` (`child_id`, `name`, `fingerprint`, `refresh_hash`, `prev_refresh_hash`, `prev_refresh_until`, `last_seen`, `policy_version`, `used_sec_today`, `agent_status`, `revoked`); `revoked_devices` (danh sách thu hồi từ chối tức thì); `pairing_codes` (mã 8 ký tự, hạn 10 phút, cờ `used`).
- **Nhóm chính sách & lệnh điều khiển:** `policies` (ràng buộc `UNIQUE(child_id, version)`, mỗi lần cập nhật tạo dòng mới bất biến với `version` tăng dần); `commands` (lưu `type` ∈ {`lock`, `unlock`, `add_time`, `wipe_data`, `pause_monitoring`, `resume_monitoring`}, `delivered_at`, `acked_at`, `latency_ms`).
- **Nhóm thống kê, tương tác & kiểm toán:** `events` (7 trường chuẩn F3 + `idempotency_key` với ràng buộc `UNIQUE(device_id, idempotency_key)` và chỉ mục `ix_events_child_ts`); `daily_usage` (tổng hợp theo ngày địa phương UTC+7); `extra_time_requests` (yêu cầu xin thêm giờ); `reward_tasks` (nhiệm vụ thưởng giờ); `audit_log` (`ts`, `actor`, `ip`, `action`, `child_id`, `old_value`, `new_value`).

Nhằm tránh lỗi tranh chấp khóa ghi (*database is locked*) khi nhiều Agent gửi nhịp tim và lô sự kiện đồng thời, tầng kết nối `app/db.py` cấu hình trực tiếp các tham số SQLite: `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=5000` và `PRAGMA foreign_keys=ON`.

## 2.4. Đặc tả vòng đời và Giao thức truyền thông

Toàn bộ kênh giao tiếp giữa máy trẻ và máy chủ vận hành trên HTTPS (TLS ≥ 1.2) và WebSocket bảo mật (WSS) có xác thực CA kết hợp ghim khóa công khai **SPKI-SHA256**. Dưới đây là đặc tả chi tiết năm chu trình vòng đời cốt lõi.

### 2.4.1. Giao thức ghép đôi thiết bị (Enrollment)

Phụ huynh tạo mã ghép đôi 8 ký tự trên Dashboard (chọn từ tập 32 ký tự chữ hoa và số, loại bỏ bốn ký tự dễ nhầm là số `0`, chữ `O`, số `1` và chữ `I`, cho không gian khóa 32⁸ ≈ 1,1 × 10¹², thời hạn 10 phút). Trên máy trẻ, `pair_helper.py` tính dấu vân tay phần cứng ổn định từ `MachineGuid` của Windows (băm SHA-256) và gửi `POST /api/v1/enroll`. Máy chủ kiểm tra và đánh dấu đã sử dụng mã bằng câu lệnh cập nhật nguyên tử (`UPDATE pairing_codes SET used=1 WHERE code=? AND used=0`) nhằm ngăn tấn công chạy đua (*race condition*). Khi thành công, máy chủ ghi nhận `device.enroll` vào `audit_log` (điểm xác nhận đồng ý theo Nghị định 13/2023/NĐ-CP) và cấp phát `device_id`, `access_token` (hạn 15 phút), `refresh_token` (chỉ lưu mã băm SHA-256 trên máy chủ) và khóa bí mật `hmac_key` dẫn xuất riêng cho thiết bị bằng HMAC-SHA256 từ `MASTER_KEY`. Luồng thông điệp được thể hiện trong Hình 2.

![Hình 2: Biểu đồ tuần tự quy trình ghép đôi thiết bị (Enrollment)](../backend-server/ogk-server/docs/diagrams_png/02a_sequence_enrollment.png)

*Hình 2: Biểu đồ tuần tự quy trình ghép đôi thiết bị (Enrollment) (`backend-server/ogk-server/docs/diagrams_png/02a_sequence_enrollment.png`)*

Để tránh trường hợp cài lại hoặc ghép đôi lại cùng một máy tính làm sinh thiết bị trùng lặp, nếu cùng `fingerprint` đăng ký lại cho cùng hồ sơ trẻ, máy chủ tự động tái sử dụng `device_id` cũ, giữ nguyên lịch sử hoạt động và làm mới cặp token.

### 2.4.2. Nhịp tim 60 giây, Đồng bộ chính sách và Xác thực HMAC-SHA256

Định kỳ mỗi 60 giây (tải nhẹ, phù hợp môi trường nhiều thiết bị), Agent gửi `POST /api/v1/heartbeat` mang theo `policy_version`, `used_sec_today`, `agent_ts`, `monotonic_ms`, `status` và danh sách `acked_cmd_ids`. Máy chủ cập nhật bảng `daily_usage`, tính độ lệch đồng hồ `clock_skew_sec`, trả về `server_ts`, `latest_policy_version`, `paused_until` và danh sách lệnh đang chờ xử lý (Hình 3).

Nếu `latest_policy_version > current_policy_version`, Agent gọi `GET /api/v1/policy`. Máy chủ tuần tự hóa thân chính sách bằng JSON chuẩn hóa (`sort_keys=True`, không khoảng trắng thừa) và ký `HMAC-SHA256(canonical_json, device_hmac_key)`. Phía Agent (`sync_worker.py`) thực hiện kiểm tra chặt ba điều kiện: (1) chữ ký không được rỗng và phải khớp theo hàm so sánh thời gian hằng (`hmac.compare_digest`); (2) số phiên bản mới phải lớn hơn hoặc bằng phiên bản hiện tại (chống tấn công phát lại hạ cấp *replay/downgrade*); (3) nếu hợp lệ mới lưu đè vào bộ nhớ đệm mã hóa AES-256-GCM và nạp ngay vào `InfraEngine` và `ScreenTimeEngine`.

![Hình 3: Biểu đồ tuần tự nhịp tim (Heartbeat) 60 giây và đồng bộ chính sách](../backend-server/ogk-server/docs/diagrams_png/02b_sequence_heartbeat_policy.png)

*Hình 3: Biểu đồ tuần tự nhịp tim (Heartbeat) 60 giây và đồng bộ chính sách (`backend-server/ogk-server/docs/diagrams_png/02b_sequence_heartbeat_policy.png`)*

### 2.4.3. Kênh lệnh khẩn thời gian thực qua WebSocket và Cơ chế ACK hai lớp

Để đáp ứng tiêu chí độ trễ lệnh khẩn (khóa máy ngay, mở khóa tạm thời, cộng thêm 15 phút, xóa sạch dữ liệu, bật/tắt chế độ tạm nghỉ 2 giờ) dưới 5 giây, Agent duy trì kết nối bền vững `WSS /ws/agent` theo chuẩn WebSocket RFC 6455 [4] xác thực bằng Bearer Token (Hình 4). Khi phụ huynh nhấn nút trên Dashboard, `ws_hub.py` đẩy khung JSON xuống thiết bị tức thì; Agent thực thi lệnh và phản hồi `{"type":"ack","cmd_id":...}` để máy chủ ghi nhận `acked_at` và tính độ trễ `latency_ms`.

Trong trường hợp kết nối WebSocket tạm gián đoạn, lệnh chưa được ACK sẽ tự động được trả về trong gói phản hồi Heartbeat tiếp theo. Để loại bỏ triệt để lỗi thực thi lặp lệnh vô hạn trên đường dự phòng HTTPS, hệ thống áp dụng **cơ chế chống lặp hai lớp**: Agent lưu tập `_processed_cmd_ids` trong bộ nhớ và gửi xác nhận ngay qua `POST /api/v1/commands/{cmd_id}/ack` (đồng thời đính kèm `acked_cmd_ids` ở chu kỳ Heartbeat kế tiếp).

![Hình 4: Biểu đồ tuần tự lệnh khẩn qua WebSocket và xác nhận ACK](../backend-server/ogk-server/docs/diagrams_png/02c_sequence_websocket_command.png)

*Hình 4: Biểu đồ tuần tự lệnh khẩn qua WebSocket và xác nhận ACK (gợi ý đặt khổ ngang trong Word để đảm bảo độ rõ chữ — tệp `backend-server/ogk-server/docs/diagrams_png/02c_sequence_websocket_command.png`)*

### 2.4.4. Chế độ ngoại tuyến, Hàng đợi Outbox và Xoay vòng Refresh Token chịu lỗi

Khi mất mạng hoặc máy chủ tạm ngừng, Agent tiếp tục áp dụng bản chính sách đệm mới nhất trong SQLite cục bộ, đếm thời lượng sử dụng bằng `time.monotonic()` và ghi toàn bộ sự kiện vào bảng `event_outbox` kèm khóa `idempotency_key` (UUID v4 sinh duy nhất một lần lúc tạo sự kiện). Tác vụ đồng bộ chuyển sang thuật toán **Exponential Backoff + Full Jitter** (`t_wait ∈ [0, min(300, 5 · 2^k)]`) để tránh tạo bão kết nối khi mạng hồi phục. Lúc kết nối trở lại, Agent gửi lô tối đa 500 sự kiện qua `POST /api/v1/events`; máy chủ chèn bằng cơ chế `ON CONFLICT(device_id, idempotency_key) DO NOTHING` đảm bảo gửi lại nhiều lần vẫn tuyệt đối không cộng trùng thời lượng (Hình 5).

![Hình 5: Biểu đồ tuần tự chế độ ngoại tuyến và đồng bộ lô chống trùng](../backend-server/ogk-server/docs/diagrams_png/02d_sequence_offline_sync.png)

*Hình 5: Biểu đồ tuần tự chế độ ngoại tuyến và đồng bộ lô chống trùng (`backend-server/ogk-server/docs/diagrams_png/02d_sequence_offline_sync.png`)*

Bên cạnh đó, để ngăn lỗi mất trạng thái ghép đôi khi máy trẻ sập nguồn đột ngột đúng lúc xoay vòng token, giao thức `POST /api/v1/token/refresh` triển khai **cửa sổ ân hạn 10 phút** (`prev_refresh_hash` và `prev_refresh_until`): token cũ vẫn được chấp nhận trong 10 phút nếu Agent bị tắt trước khi kịp ghi nguyên tử (*atomic replace*) token mới xuống đĩa. Agent chỉ yêu cầu ghép đôi lại khi máy chủ trả mã lỗi tường minh `device_revoked` hoặc `refresh_unknown`, không bao giờ xóa thông tin xác thực khi gặp lỗi mạng hay lỗi 5xx.

### 2.4.5. Cấu trúc bản tin và Giao tiếp nội bộ Named Pipe IPC

Giữa tiến trình dịch vụ `OGKAgent` (`LocalSystem`) và `OGK-Tray UI` (phiên Standard User), hệ thống sử dụng kênh **Windows Named Pipe** (`\\.\pipe\OGK_Agent_IPC_v1`) thay vì mở cổng TCP cục bộ công khai. Mỗi gói tin sử dụng khung định dạng nhị phân `4-byte big-endian length prefix` nối tiếp bởi payload JSON mã hóa UTF-8 kèm trường `local_token` ngẫu nhiên 32 byte sinh mới mỗi phiên khởi động dịch vụ (so sánh constant-time). Hình 6 minh họa cấu trúc thống nhất của các bản tin trong toàn hệ thống.

![Hình 6: Cấu trúc các bản tin giao thức chính trong hệ thống OpenGuard Kids](../backend-server/ogk-server/docs/diagrams_png/04a_cau_truc_ban_tin.png)

| Bản tin | Các trường dữ liệu chính |
| :--- | :--- |
| **`Heartbeat_POST_heartbeat`** | `+int policy_version`<br>`+int used_sec_today`<br>`+int agent_ts (epoch s)`<br>`+int monotonic_ms`<br>`+str status`<br>`+int[] acked_cmd_ids` |
| **`Heartbeat_Response`** | `+int server_ts, server_ts_ms`<br>`+int clock_skew_sec`<br>`+bool clock_suspect`<br>`+int latest_policy_version`<br>`+str paused_until`<br>`+Command[] commands` |
| **`Policy_Signed` (`GET /policy`)** | `+str alg = "HMAC-SHA256"`<br>`+str signature (hex HMAC)`<br>`+object policy`: `child_id`, `policy_version`, `schedule[7]` (7×48 bit), `quota_min[7]`, `categories`, `blocked_domains/apps`, `allowed_apps`, `safesearch` |
| **`Event_Batch` (`POST /events`)** | `+str batch_id`<br>`+Event[] events` (tối đa 500): `int ts`, `duration_sec`, `int device_id`, `child_id`, `str type`, `subject (eTLD+1)`, `int policy_id`, `str idempotency_key (UUID)` |
| **`WS_Message` (`/ws/agent`)** | `+str type`: `command` \| `policy_changed` \| `ack` \| `ping` \| `pong`<br>`+str cmd`: `lock` \| `unlock` \| `add_time` \| `wipe_data` \| `pause/resume`<br>`+int cmd_id, minutes` |
| **`IPC_NamedPipe_Frame`** | `+uint32 length (big-endian)`<br>`+uint8 version`<br>`+uint8 msg_type`<br>`+bytes local_token (32B)`<br>`+bytes json_payload (UTF-8)`<br>*Kênh:* `\\.\pipe\OGK_Agent_IPC_v1` |

*Hình 6: Cấu trúc các bản tin giao thức chính trong hệ thống OpenGuard Kids (`backend-server/ogk-server/docs/diagrams_png/04a_cau_truc_ban_tin.png`)*

### 2.4.6. Chính sách hết hạn ngoại tuyến: Bảo vệ lựa chọn Fail-Closed sau 7 ngày

Theo mục 4.3 của đặc tả đồ án, nhóm phải tự quyết định hành vi của Agent khi mất kết nối máy chủ kéo dài quá N ngày và bảo vệ lựa chọn này khi vấn đáp. Nhóm chọn cấu hình `OFFLINE_POLICY_TTL_DAYS = 7` theo cơ chế **Fail-Closed duy trì chính sách đệm nghiêm ngặt kết hợp cảnh báo đồng bộ**, dựa trên phân tích đánh đổi sau:

- **Loại trừ phương án Fail-Open (tự nới lỏng sau N ngày):** Nếu hệ thống tự tắt bộ lọc và bỏ giới hạn thời gian khi quá hạn ngoại tuyến, trẻ có thể dễ dàng vô hiệu hóa hoàn toàn kiểm soát chỉ bằng cách tắt kết nối tới máy chủ (hoặc chặn IP/cổng 8443 của máy chủ) và chờ đủ N ngày.
- **Loại trừ phương án Fail-Closed cứng (khóa chết toàn bộ máy tính):** Nếu khóa trắng màn hình hoàn toàn sau 7 ngày mất mạng, trẻ sẽ mất khả năng làm bài tập ngoại tuyến (Word, Scratch, đọc tài liệu PDF) trong tình huống gia đình đi du lịch hoặc mạng nội bộ gặp sự cố kéo dài – đi ngược triết lý *đồng hành* của sản phẩm.
- **Ưu điểm của phương án đã chọn:** Sau 7 ngày ngoại tuyến, Agent tiếp tục duy trì nghiêm ngặt bản chính sách đã ký HMAC-SHA256 gần nhất (hạn mức ngày, lịch 7 × 48, lọc DNS và ứng dụng vẫn có hiệu lực đầy đủ), đồng thời hiển thị thông báo trên Tray UI nhắc trẻ/phụ huynh kết nối mạng để đồng bộ chính sách mới nhất.

## 2.5. Tổng hợp Hợp đồng API Máy chủ – Agent

Bảng 4 liệt kê đầy đủ các điểm cuối API chính thức đang vận hành trong `app/routers/agent_api.py` và `app/routers/ws.py`.

**Bảng 4: Hợp đồng giao tiếp REST API và WebSocket giữa OGK-Agent và OGK-Server**

| Method & Endpoint | Xác thực | Chức năng & Dữ liệu trao đổi chính |
| :--- | :--- | :--- |
| `POST /api/v1/enroll` | Mã ghép 8 ký tự | Gửi `{code, fingerprint, device_name}`; nhận `device_id`, `child_id`, `access_token` (15p), `refresh_token`, `hmac_key`, `policy_version`. |
| `POST /api/v1/token/refresh` | Refresh token | Xoay vòng token; hỗ trợ cửa sổ ân hạn 10 phút cho token cũ; từ chối tức thì nếu thiết bị nằm trong `revoked_devices`. |
| `GET /api/v1/me` | Bearer Token | Kiểm tra tình trạng ghép đôi khi khởi động Agent; trả về `device_id`, `child_name`, `latest_policy_version`, `server_ts`. |
| `POST /api/v1/heartbeat` | Bearer Token | Nhịp tim 60s gửi trạng thái, `used_sec_today`, `agent_ts`, `monotonic_ms`, `acked_cmd_ids`; nhận `server_ts`, `clock_skew_sec`, `paused_until`, `commands[]`. |
| `GET /api/v1/policy` | Bearer Token | Tải bản chính sách mới nhất kèm chữ ký `HMAC-SHA256` theo khóa riêng thiết bị. |
| `POST /api/v1/events` | Bearer Token | Đồng bộ lô tối đa 500 sự kiện (7 trường F3 + `idempotency_key`); trả về `{accepted, duplicates}`. |
| `POST /api/v1/commands/{id}/ack` | Bearer Token | Xác nhận hoàn tất lệnh nhận qua Heartbeat (chống lặp lệnh). |
| `POST /api/v1/extra-time-requests` | Bearer Token | Trẻ gửi yêu cầu xin thêm 1–60 phút kèm lý do từ Tray UI. |
| `GET /api/v1/tasks` &<br>`POST /api/v1/tasks/{id}/complete` | Bearer Token | Lấy danh sách nhiệm vụ thưởng giờ đang mở và báo cáo hoàn thành chờ phụ huynh duyệt. |
| `POST /api/v1/uninstall-verify` | Bearer Token + Mật khẩu PH | Xác thực mật khẩu phụ huynh chủ sở hữu trước khi gỡ cài đặt hợp pháp (F4); kiểm tra IDOR, rate-limit, thu hồi thiết bị và ghi `device.uninstall`. |
| `WSS /ws/agent` | Bearer Token | Kênh song công đẩy lệnh khẩn (< 5s) và thông báo `policy_changed`; Agent trả gói `ack`. |

---

# 3. Thiết kế và Hiện thực các chức năng cốt lõi (F1–F4)

## 3.1. F1 – Quản lý thời gian sử dụng

Phân hệ quản lý thời gian được hiện thực trong `child-agent/src/timekeeping/trusted_clock.py` và `win32_idle_session.py`, phối hợp chặt với cấu hình chính sách trên Dashboard phụ huynh:

- **Hạn mức ngày linh hoạt và Ma trận lịch tuần 7 × 48:** Mỗi hồ sơ trẻ có mảng 7 phần tử `quota_min[0..6]` cho từng ngày từ Thứ Hai đến Chủ Nhật (mặc định cho trẻ 6–11 tuổi là 90 phút ngày thường và 120 phút cuối tuần) cùng ma trận 7 chuỗi 48 ký tự `0/1` tương ứng 48 khung 30 phút/ngày. Khi chuyển sang khung giờ `0`, vòng lặp kiểm tra 1 giây của `main_service.py` kích hoạt khóa trong vòng dưới 5 giây.
- **Đếm thời gian sử dụng thực chính xác:** Mỗi chu kỳ, Tray UI đọc thời gian không thao tác qua Win32 API `GetLastInputInfo` (xử lý tràn số nguyên 32-bit `(now_tick - last_input) & 0xFFFFFFFF`) và trạng thái khóa màn hình (`Win+L`) qua cấu trúc `WTSINFOEXW` căn chỉnh chuẩn 64-bit kết hợp `OpenInputDesktop`. Khi `idle_sec > 300` giây (5 phút) hoặc màn hình đang khóa, `ScreenTimeEngine` tạm dừng tích lũy thời lượng. Mọi bước nhảy thời gian đều được chặn trên `MAX_TICK_CLAMP_SEC = 10,0` giây để không cộng oan thời gian máy ngủ (Sleep/Hibernate).
- **Cảnh báo 10–5–1 phút, Ân hạn 60 giây và Bền vững qua khởi động lại:** Bộ đếm phát thông báo trước 10 phút, 5 phút và 1 phút trước khi hết hạn mức; đặc biệt, các mốc cảnh báo lớn hơn hạn mức ban đầu được tự động bỏ qua (ví dụ khi kiểm thử quota 3 phút, hệ thống chỉ phát cảnh báo mốc 1 phút thay vì bắn sai mốc 10 phút và 5 phút). Khi quota chạm 0, hệ thống mở khoảng **ân hạn 60 giây** (`grace_period_sec`) để trẻ kịp lưu bài học trước khi thực thi khóa phiên (`WTSDisconnectSession` / `LockWorkStation`) hoặc đóng ứng dụng. Khi được phụ huynh cộng thêm giờ, các mốc cảnh báo đã bắn tự động đặt lại để nhắc lại chính xác ở chu kỳ mới. Trạng thái sử dụng ngày (`cache:daily_usage`) được lưu bền vững vào SQLite mã hóa AES-GCM mỗi 10 giây, đảm bảo khởi động lại máy không làm mất bộ đếm.
- **Ngân sách theo nhóm ứng dụng (Nên có) và Nhiệm vụ thưởng giờ (Có thì tốt):** `ScreenTimeEngine` duy trì đồng thời các bộ đếm độc lập `group_used_sec` theo nhóm `game`, `video`, `social` (trong khi nhóm `education` không giới hạn). Khi một nhóm hết ngân sách riêng (ví dụ trò chơi đạt 45 phút), chỉ các ứng dụng và tên miền thuộc nhóm đó bị chặn, máy vẫn dùng bình thường cho học tập. Ngoài ra, phụ huynh có thể tạo **Nhiệm vụ thưởng giờ** (`RewardTask`); khi trẻ đánh dấu hoàn thành và phụ huynh duyệt trên web, hệ thống tự động đẩy lệnh `add_time` cộng phút thưởng tức thì.

## 3.2. F2 – Lọc và Kiểm soát ứng dụng, website theo độ tuổi

Phân hệ F2 được đóng gói thành mô-đun `InfraEngine` trong `parent-app/ogk_infra/` và nhúng trực tiếp vào dịch vụ `OGKAgent`:

- **Kiểm soát ứng dụng chống đổi tên tệp `.exe` (`process_guard.py`):** Vòng quét tiến trình định kỳ sử dụng `psutil` đối chiếu tiến trình đang chạy theo thứ tự ưu tiên: (1) Danh sách cho phép (`allowed_apps`) được ưu tiên tuyệt đối; (2) Danh sách chặn theo tên tiến trình và **mã băm SHA-256** của tệp thực thi; (3) Nhóm ứng dụng đã hết ngân sách riêng (`APP_GROUP_MAP`). Nhờ đối chiếu SHA-256 kết hợp bộ nhớ đệm theo bộ ba `(exe_path, st_mtime, st_size)`, ngay cả khi trẻ sao chép và đổi tên `notepad.exe` thành `game.exe` hoặc ngược lại, hệ thống vẫn nhận diện chính xác 100% với chi phí CPU tối thiểu. Khi chặn, tiến trình bị kết thúc sạch (`terminate` → `kill`) và gửi ngay thông báo IPC mở popup giải thích lý do trên màn hình trẻ. Trên Dashboard phụ huynh, tính năng kéo-thả tệp `.exe` dùng Web Crypto API (`crypto.subtle.digest("SHA-256")`) tính mã băm ngay phía trình duyệt mà không tải tệp lên máy chủ.
- **Local DNS Proxy RFC 1035 và Reverse-Domain Trie (`dns_proxy.py`, `domain_trie.py`):** Dịch vụ lắng nghe trên cổng UDP `127.0.0.1:53` và `[::1]:53` với cờ `SO_EXCLUSIVEADDRUSE` (chống tiến trình khác chiếm dụng chung cổng). Các tên miền được lưu trong cấu trúc **Reverse-Domain Trie** (đảo nhãn: `play.roblox.com` → `com → roblox → play`), cho thời gian tra cứu O(k) với k là số nhãn của tên miền và tự động chặn wildcard toàn bộ tên miền con mà không làm ảnh hưởng các miền khác.
- **Phân loại 217 tên miền theo 6 nhóm và Chính sách mặc định 6–11 tuổi:** Bảng phân loại tĩnh (`docs/domain_categories.csv`) gồm **217 tên miền** công khai, an toàn chia thành 6 nhóm: *Giáo dục*, *Giải trí*, *Mạng xã hội*, *Trò chơi*, *Không phù hợp lứa tuổi* (sử dụng hoàn toàn tên miền thử nghiệm trung tính theo RFC 2606), và *Chưa phân loại*. Chính sách mặc định cho trẻ 6–11 tuổi tự động đặt nhóm `social = "block"`, `inappropriate = "block"`, `education = "allow"`, hạn mức 90p/120p và bật `safesearch = true`.
- **Cưỡng chế SafeSearch bằng bản ghi DNS:** Với các công cụ tìm kiếm phổ biến (Google, Bing, DuckDuckGo, YouTube), DNS Proxy không cần giải mã HTTPS mà trực tiếp trả bản ghi chuẩn RFC 1035: `CNAME` tới miền SafeSearch chính thức (như `forcesafesearch.google.com`, `strict.bing.com`, `safe.duckduckgo.com`, `restrictmoderate.youtube.com`) kèm bản ghi `A` IPv4 tương ứng; đồng thời trả `NODATA` cho truy vấn `AAAA`, `HTTPS` (type 65) và `SVCB` (type 64) để trình duyệt không lách qua IPv6/HTTP3.
- **Đối phó DNS-over-HTTPS (DoH), DNS-over-TLS (DoT) và Khóa DNS (`dns_lock.py`):** Triển khai phòng thủ 3 lớp đồng bộ: (1) Trả `NXDOMAIN` cho các tên miền Canary (`use-application-dns.net`, `_dns.resolver.arpa`) và 21 điểm cuối DoH phổ biến; (2) Thiết lập khóa Group Policy Registry tắt DoH cho Chrome, Edge, Brave (`DnsOverHttpsMode=off`) và Firefox (`DNSOverHTTPS\Enabled=0`); (3) Tạo quy tắc Windows Firewall chặn outbound DoT cổng TCP `853` (`OGK_Block_DoT_853`) và TCP `443` tới các địa chỉ IP DoH công cộng (`OGK_Block_DoH_IPs`), kết hợp vòng lặp kiểm tra khóa DNS card mạng về `127.0.0.1`/`::1` mỗi 5 giây. Mọi cấu hình đều được khôi phục nguyên trạng sạch sẽ khi chạy `Stop-OGK.bat` hoặc gỡ cài đặt.

## 3.3. F3 – Ghi nhận, Báo cáo hoạt động và Tính minh bạch

Mọi sự kiện hoạt động đều tuân thủ chặt lược đồ 7 trường bắt buộc (`ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`). Trước khi ghi nhận truy vấn tên miền, hàm `extract_second_level_domain()` tự động rút gọn về tên miền cấp hai (ví dụ `vi.m.wikipedia.org` → `wikipedia.org`, xử lý đúng hậu tố hai cấp như `.edu.vn`, `.gov.vn`, `.co.uk`).

Trên **Dashboard phụ huynh** (`app/templates/child.html`), dữ liệu được tổng hợp trực quan gồm: biểu đồ cột thời lượng 7 ngày gần nhất và 4 tuần gần nhất, Top 10 ứng dụng sử dụng nhiều nhất, Top 10 tên miền truy cập, bảng thống kê lượt chặn phân nhóm (tên miền bị chặn vs ứng dụng bị chặn), lịch sử yêu cầu xin thêm giờ và danh sách nhiệm vụ thưởng giờ. Phụ huynh có thể xuất báo cáo tuần bằng một cú nhấp ra định dạng **CSV (UTF-8 BOM)** mở trực tiếp bằng Excel hoặc **PDF 1.4** sinh thuần Python (không phụ thuộc thư viện nặng bên ngoài).

Về phía trẻ em, mục **“Hôm nay em đã dùng gì”** được cung cấp đồng bộ cả trên cửa sổ Popover của Tray UI (kèm biểu tượng minh họa Canvas sinh động cho từng loại ứng dụng/web và lời khuyên thân thiện) lẫn trên giao diện web khi đăng nhập tài khoản `child_view`. Trong quá trình trẻ sử dụng máy liên tục, sau mỗi 20 phút, `TrustedClock` kích hoạt biểu ngữ dịu mắt nhắc **quy tắc nghỉ mắt 20-20-20** (nhìn xa 20 feet / 6 mét trong 20 giây).

Về vòng đời dữ liệu, tác vụ nền `app/retention.py` chạy định kỳ mỗi 24 giờ tự động xóa mọi bản ghi sự kiện, yêu cầu, lệnh và nhật ký kiểm toán quá **90 ngày**. Khi phụ huynh nhấn nút *“Xóa toàn bộ dữ liệu của con tôi”*, máy chủ xóa đồng thời `Event`, `DailyUsage`, `ExtraTimeRequest` của trẻ và phát ngay lệnh `wipe_data` xuống Agent để xóa sạch hàng đợi `event_outbox`, xóa bộ đệm `cache:*`, đặt lại bộ đếm trong RAM và chạy `PRAGMA secure_delete=ON; VACUUM;` nhằm ghi đè vùng đĩa đã xóa.

## 3.4. F4 – Dịch vụ Agent, Quản trị từ xa và Vận hành hợp pháp

- **Quản lý đa thiết bị và triển khai một chạm:** Hỗ trợ đầy đủ cấu trúc 1 phụ huynh : n trẻ : m thiết bị. Tệp `Setup-OGK.bat` tự động tạo môi trường ảo `.venv`, cài đặt thư viện, tự động chuyển đổi SQLAlchemy sang chế độ pure-Python nếu Windows Smart App Control chặn tệp `.pyd`, sinh chứng chỉ TLS + mã ghim SPKI-SHA256, nạp dữ liệu mẫu `seed_demo.py` và cài đặt dịch vụ `OGKAgent` kèm **SCM Service Recovery** (`sc failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000`). Tệp `Start-OGK.bat` kiểm tra cổng `8443` sẵn sàng rồi tự mở sẵn bảng điều khiển `https://127.0.0.1:8443` trên trình duyệt.
- **Nhật ký kiểm toán minh bạch:** Mọi thay đổi chính sách, phát lệnh, duyệt thêm giờ, bật tạm nghỉ 2 giờ, lệch đồng hồ hay gỡ cài đặt đều ghi rõ `actor`, `ts`, địa chỉ `ip`, `old_value` và `new_value` vào `audit_log`. Mô-đun `app/humanize.py` chuyển hóa nhật ký sang câu tiếng Việt dễ hiểu (kèm tùy chọn mở xem giá trị JSON gốc cũ/mới) và mở toàn quyền đọc cho tài khoản `child_view`.
- **Gỡ cài đặt hợp pháp (Nên có):** Khi chạy `Uninstall-OGK.bat` (hoặc chọn trực tiếp từ menu chuột phải Tray Icon), `uninstall_helper.py` yêu cầu nhập email và mật khẩu phụ huynh, gửi qua TLS Pinning tới `POST /api/v1/uninstall-verify`. Máy chủ kiểm tra đúng phụ huynh sở hữu thiết bị (chống IDOR), áp dụng rate-limit/lockout, ghi nhật ký `device.uninstall` và sự kiện `agent_stop`, thu hồi token rồi mới cho phép dừng dịch vụ, gỡ `OGKAgent` và khôi phục hoàn toàn DNS/DoH/Firewall.
- **Chế độ Tạm nghỉ của phụ huynh 2 giờ (Có thì tốt):** Phụ huynh có thể bấm nút tạm dừng giám sát trong 2 giờ trên Dashboard (ví dụ khi phụ huynh mượn máy tính của con làm việc). Máy chủ đặt mốc `paused_until`, ghi `audit_log` và đẩy lệnh `pause_monitoring` qua WebSocket; Agent tạm bỏ qua lọc DNS/ứng dụng và dừng đếm quota trong khoảng thời gian đó, hiển thị trạng thái *“Tạm nghỉ”* trên Tray UI và tự động bật giám sát lại khi hết 2 giờ hoặc khi phụ huynh bấm *“Tiếp tục giám sát”*.

---

# 4. Bảo mật, Quyền riêng tư và Chống lạm dụng (F5)

## 4.1. Kiến trúc phòng thủ đa lớp

Hệ thống triển khai đầy đủ chín nhóm biện pháp bảo mật bắt buộc và nâng cao theo mục F5 của đề bài:

1. **Xác thực phụ huynh & TOTP 2FA:** Mật khẩu yêu cầu tối thiểu 10 ký tự, băm bằng **Argon2id** (`argon2-cffi`, dự phòng `scrypt` với N=16384, r=8, p=1), so sánh chống dò email bằng dummy hash thời gian hằng. Cơ chế khóa tạm 15 phút sau 5 lần đăng nhập sai liên tiếp kết hợp giới hạn tần suất 10 lượt/phút/IP (`login_limiter`) áp dụng cho cả `/login` và `/api/v1/uninstall-verify`. Hệ thống hỗ trợ thêm **xác thực hai yếu tố TOTP chuẩn RFC 6238** [3] (`/account/2fa`) với khóa bí mật mã hóa AES-256-GCM trong cơ sở dữ liệu.
2. **Quản lý phiên làm việc an toàn:** Cookie phiên thiết lập đầy đủ cờ `HttpOnly`, `Secure` (khi chạy HTTPS), `SameSite=Lax` với thời hạn tối đa **12 giờ** (`SESSION_MAX_AGE = 43200`). Khác với cơ chế cookie stateless thông thường, mọi phiên đều ghi vào bảng `user_sessions` và bị đánh dấu `revoked=True` ngay khi gọi `/logout`, vô hiệu hóa tức thì hành vi đánh cắp và phát lại cookie cũ. Mọi yêu cầu `POST` trên giao diện web bắt buộc đính kèm mã **CSRF token** kiểm tra bằng `hmac.compare_digest`.
3. **Bảo mật kênh truyền TLS 1.2+ và Certificate Pinning:** Máy chủ bắt buộc chạy HTTPS/WSS với chứng chỉ ECDSA P-256 (CA tự ký phòng lab sinh bởi `scripts/gen_cert.py`). Cả `pair_helper.py`, `uninstall_helper.py`, HTTPS client lẫn WebSocket client trên Agent đều thực hiện **ghim chứng chỉ SPKI-SHA256** (`tls_pinning.py`) và ngắt kết nối ngay lập tức (`PinMismatchError`) nếu gặp chứng chỉ không khớp.
4. **Định danh và thu hồi thiết bị:** Access token ký HMAC có hạn ngắn 15 phút; refresh token xoay vòng chỉ lưu mã băm SHA-256 trên máy chủ. Khi phụ huynh gỡ thiết bị hoặc thực hiện gỡ cài đặt hợp pháp, `device_id` được thêm ngay vào bảng `revoked_devices` và kết nối WebSocket hiện hữu bị đóng lập tức với mã `4001`.
5. **Mã hóa dữ liệu lưu trữ và Đặc quyền cục bộ:** Phía máy chủ, các khóa bí mật sinh ngẫu nhiên một lần vào tệp quyền `0600` hoặc đọc từ biến môi trường (`OGK_SECRET_KEY`, `OGK_MASTER_KEY`), tuyệt đối không hardcode; bí mật TOTP mã hóa **AES-256-GCM**. Phía máy trẻ, mọi giá trị nhạy cảm trong SQLite được mã hóa **AES-256-GCM** bằng khóa DEK bảo vệ bởi **Windows DPAPI** [9] (`LocalSystem` scope), và thư mục `C:\ProgramData\OGK` được áp đặt **Windows ACL** chỉ cho phép `SYSTEM` và `Administrators` ghi.
6. **Phân quyền RBAC chống IDOR ở tầng truy vấn:** Ba vai trò `parent`, `child_view` và `admin` được kiểm soát chặt. Mọi thao tác đọc/ghi hồ sơ trẻ, báo cáo CSV/PDF, lệnh, nhiệm vụ hay thiết bị đều lọc trực tiếp theo `parent_id` ở tầng SQL qua hàm `visible_children(user)`, trả về mã `404` thống nhất để không tiết lộ sự tồn tại của tài nguyên thuộc gia đình khác; vai trò `child_view` nhận `403 Forbidden` với mọi thao tác thay đổi trạng thái.

## 4.2. Chính sách quyền riêng tư (`PRIVACY.md`)

### 4.2.1. Bảng minh bạch dữ liệu kỹ thuật

Toàn bộ các trường dữ liệu được hệ thống thu thập và lưu trữ đều giải trình rõ mục đích, thời hạn lưu và đối tượng có quyền xem trong Bảng 5.

**Bảng 5: Bảng minh bạch dữ liệu: Trường dữ liệu – Mục đích – Nơi lưu – Thời hạn – Người xem**

| Trường / Bảng | Mục đích thu thập | Nơi lưu trữ | Thời hạn | Ai xem được |
| :--- | :--- | :--- | :---: | :--- |
| `events.ts` | Xác định thời điểm sự kiện để dựng biểu đồ ngày/tuần | Server + Outbox cục bộ (ACL) | 90 ngày (tự xóa) | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `events.device_id`,<br>`child_id` | Gắn sự kiện đúng thiết bị (lấy từ Bearer Token) và hồ sơ trẻ (lọc RBAC chống IDOR) | Server + Outbox cục bộ | 90 ngày (hoặc khi gỡ máy) | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `events.type` | Phân loại sự kiện (`app_start/stop`, `domain_query`, `blocked_*`, `quota_warning`, `locked`, `unlock_request`, `override_granted`, `clock_tamper`, `tray_hidden`, `agent_stop`) | Server + Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `events.subject` | Lập Top 10 ứng dụng, Top 10 tên miền và giải thích lý do chặn (chỉ lưu tên app hoặc tên miền cấp 2, **không** lưu URL đầy đủ) | Server + Tray UI | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view` & Tray UI), Admin lab |
| `events.duration_sec`,<br>`policy_id` | Tính tổng thời lượng dùng từng app và đối chiếu phiên bản chính sách áp dụng | Server + Outbox cục bộ | 90 ngày | Phụ huynh sở hữu, Trẻ (`child_view` & Tray UI), Admin lab |
| `events.idempotency_key` | Khóa UUID chống cộng trùng khi đồng bộ lại lô ngoại tuyến | Server + Outbox cục bộ | 90 ngày | Hệ thống nội bộ (không hiển thị ngoài) |
| `users` (`email`, `pw_hash`, `totp_secret_enc`) | Xác thực đăng nhập và phân quyền 3 vai trò (mật khẩu băm Argon2id, TOTP mã hóa AES-256-GCM) | Server | Đến khi xóa tài khoản | Chỉ chủ tài khoản (mật khẩu & TOTP không ai xem được dạng rõ) |
| `user_sessions` | Quản lý phiên 12 giờ và hủy phiên tức thì khi đăng xuất | Server | Tối đa 12 giờ | Hệ thống nội bộ |
| `devices` (`fingerprint`, `refresh_hash`, `last_seen`) | Ghép đôi thiết bị, theo dõi trạng thái trực tuyến/ngoại tuyến và thu hồi tức thì | Server + DPAPI cục bộ | Đến khi gỡ thiết bị | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `policies` | Đồng bộ lịch 7 × 48, hạn mức, 6 nhóm nội dung, ngân sách nhóm, danh sách chặn/cho phép, SafeSearch | Server + Cache AES-256-GCM | Theo vòng đời hồ sơ | Phụ huynh sở hữu, Trẻ (`child_view`), Admin lab |
| `extra_time_requests`,<br>`reward_tasks` | Trao đổi minh bạch yêu cầu xin thêm giờ và nhiệm vụ thưởng giờ giữa trẻ và phụ huynh | Server | 90 ngày (hoặc xóa khi Wipe) | Phụ huynh sở hữu, Trẻ (`child_view` & Tray UI) |
| `audit_log` | Ghi nhận ai, lúc nào, IP nào, giá trị cũ/mới để chống chối bỏ và đảm bảo minh bạch (NT5) | Server | 90 ngày (tự xóa) | Phụ huynh sở hữu, **Trẻ (`child_view`)**, Admin lab |

**Danh mục dữ liệu tuyệt đối không bao giờ thu thập:** Nội dung trang web, URL đầy đủ (đường dẫn, tham số truy vấn), lịch sử tìm kiếm chi tiết; nội dung tin nhắn, email, thao tác bàn phím (keylogging), clipboard; ảnh chụp màn hình, webcam, micro; vị trí GPS, danh bạ, tệp cá nhân, mật khẩu hoặc cookie trình duyệt.

### 4.2.2. Phiên bản Quyền riêng tư dành cho trẻ đọc (6–11 tuổi)

Nhằm giúp trẻ em thực sự hiểu công cụ đang đồng hành cùng mình, tệp `docs/PRIVACY.md` cung cấp một phần giải thích riêng bằng ngôn ngữ gần gũi:

> *“Chào em! OpenGuard Kids (OGK) là người bạn đồng hành giúp em học tập tập trung, bảo vệ đôi mắt và tránh các trang web không an toàn. Biểu tượng OGK ở góc dưới màn hình luôn bật sáng để em biết bạn ấy đang hoạt động. OGK chỉ ghi nhớ 4 điều đơn giản: (1) em đã dùng máy bao nhiêu phút hôm nay để nhắc trước 10–5–1 phút và cho em 60 giây lưu bài; (2) tên các ứng dụng em đã mở; (3) tên trang web chính (như `khanacademy.org`), không ghi em đọc bài nào hay tìm kiếm chữ gì; và (4) khi có trang bị chặn sẽ hiện khung giải thích rõ lý do. OGK tuyệt đối không chụp màn hình, không đọc tin nhắn, không ghi phím em gõ và không bật camera/micro. Em có quyền bấm vào biểu tượng OGK để xem ‘Hôm nay em đã dùng gì’, xem nhật ký mỗi lần ba mẹ đổi giờ giấc, gửi lời nhắn ‘Xin thêm giờ’ lịch sự khi đang làm dở bài tập và được nhắc nghỉ mắt 20-20-20 mỗi 20 phút. Mọi dữ liệu cũ hơn 90 ngày sẽ tự động biến mất.”*

## 4.3. Mô hình mối đe dọa STRIDE và Hai kịch bản bắt buộc

Nhóm phân tích **14 mối đe dọa theo mô hình STRIDE** (đáp ứng yêu cầu tối thiểu 8 mối đe dọa) trên 5 tài sản trọng yếu (chính sách, bộ đếm thời gian, khóa/token, dữ liệu trẻ vị thành niên, tính minh bạch chống stalkerware), được trình bày chi tiết trong Bảng 6.

**Bảng 6: Bảng phân tích mô hình mối đe dọa STRIDE (14 mối đe dọa) của OpenGuard Kids**

| Mã | Nhóm | Mối đe dọa & Kịch bản tấn công | Biện pháp đối phó kỹ thuật đã triển khai | Trạng thái |
| :---: | :---: | :--- | :--- | :---: |
| T1 | Spoofing | Trẻ giả mạo Server (cài CA giả / proxy MITM phát hành chính sách nới lỏng) | TLS ≥ 1.2 + Certificate Pinning SPKI-SHA256 trên cả `pair_helper.py`, HTTPS và WSS; sai mã ghim từ chối ngay (`PinMismatchError`). | Đã chặn |
| T2 | Spoofing | Giả mạo Agent hoặc chiếm đoạt mã ghép đôi | Mã 8 ký tự (32⁸ ≈ 10¹²), hạn 10p, cập nhật `used=1` nguyên tử, rate-limit 10/phút/IP; access token 15p; refresh token xoay vòng lưu SHA-256. | Đã chặn |
| T3 | Tampering | Sửa chính sách trên đường truyền, gửi chữ ký rỗng hoặc phát lại bản cũ (replay) | Chính sách ký HMAC-SHA256 khóa riêng thiết bị; từ chối cả chữ ký sai lẫn rỗng và từ chối `version < current`; cache lưu trong `ProgramData` có ACL. | Đã chặn |
| T4 | Tampering | Chỉnh lùi đồng hồ Windows hoặc khởi động lại máy xóa bộ đếm | Đếm bằng `time.monotonic()` + neo giờ Server (`clock_skew > 120s` ghi audit, nhảy cục bộ > 60s ghi `clock_tamper`); lưu `cache:daily_usage` qua reboot. | Đã chặn |
| T5 | Tampering | Nhân đôi sự kiện hoặc chạy lặp lệnh khi mạng chập chờn | `UNIQUE(device_id, idempotency_key)` + `ON CONFLICT DO NOTHING`; khử trùng lặp `cmd_id` + ACK cả WS lẫn HTTP. | Đã chặn |
| T6 | Repudiation | Phụ huynh hoặc trẻ phủ nhận thay đổi quy tắc, lệnh hoặc thao tác gỡ máy | `audit_log` lưu đủ ai, lúc nào, IP, giá trị cũ/mới cho mọi thao tác; tài khoản `child_view` có toàn quyền đọc `/children/{id}/audit`. | Đã chặn |
| T7 | Info Discl. | IDOR: Phụ huynh B truy cập hồ sơ, CSV/PDF, lệnh, nhiệm vụ của phụ huynh A | Lọc `parent_id` ngay tại SQL qua `visible_children(user)`; trả `404` thống nhất; có bộ test IDOR tự động bao phủ mọi endpoint. | Đã chặn |
| T8 | Info Discl. | Đọc trộm token, khóa HMAC hoặc bí mật TOTP trên đĩa cứng | Máy trẻ: AES-256-GCM + khóa DEK bọc Windows DPAPI + ACL. Server: TOTP mã hóa AES-256-GCM (`MASTER_KEY` quyền `0600`), refresh lưu SHA-256. | Đã chặn |
| T9 | Info Discl. | Brute-force mật khẩu phụ huynh hoặc dò email tồn tại | Argon2id/scrypt, tối thiểu 10 ký tự, khóa 15p sau 5 lần sai, rate-limit 10/phút/IP (cả login & uninstall), dummy hash thời gian hằng, tùy chọn TOTP 2FA. | Đã chặn |
| T10 | Info/Elev. | Chiếm phiên, replay cookie sau khi đăng xuất, XSS hoặc CSRF | Cookie `HttpOnly; Secure; SameSite=Lax`, hạn 12h, bảng `user_sessions` hủy phiên phía server khi logout; CSRF token bắt buộc mọi POST; Jinja2 autoescape; HSTS. | Đã chặn |
| T11 | DoS | Giết tiến trình Agent, cắt mạng hoặc spam gói sự kiện | Service `LocalSystem` + SCM Recovery tự khởi động lại sau 5s; Fail-Closed 7 ngày khi ngoại tuyến; giới hạn 500 sự kiện/lô; SQLite WAL + `busy_timeout=5000`. | Đã chặn |
| T12 | Elevation | Lạm dụng `child_view` hoặc token thiết bị gọi chức năng quản trị / gỡ máy | RBAC `child_view` trả `403` mọi POST; thiết bị thu hồi bị chặn ở `revoked_devices` và đóng WS (`4001`); gỡ máy bắt buộc xác thực mật khẩu chủ sở hữu. | Đã chặn |
| T13 | Elevation | Trẻ có quyền Administrator, vào Safe Mode hoặc khởi động từ USB | Yêu cầu tài khoản trẻ là Standard User, khuyến nghị mật khẩu UEFI + BitLocker; Server phát hiện qua gián đoạn `last_seen` và sự kiện `agent_stop`. | Tồn dư (M3) |
| T14 | Tampering | Đổi tên tệp `.exe`, đổi DNS card mạng hoặc bật DoH/DoT vượt lọc | `ProcessGuard` băm SHA-256; `dns_lock.py` ép DNS 5s, chặn Canary + 21 endpoint DoH, Group Policy tắt DoH 4 trình duyệt, Firewall chặn TCP 853 & IP DoH 443. | Đã chặn |

### 4.3.1. Phân tích hai kịch bản bắt buộc (Mục F5)

1. **Kịch bản 1 – Chính đứa trẻ là kẻ tấn công:** Trẻ có quyền truy cập vật lý trực tiếp vào máy tính và có thể thử mọi kỹ thuật phổ biến: đổi tên tệp `.exe` (bị chặn bởi đối chiếu SHA-256), đổi DNS thủ công hoặc bật DoH/DoT (bị chặn bởi 3 lớp phòng thủ DNS Lock + Policy + Firewall), chỉnh lùi đồng hồ 3 giờ hoặc khởi động lại PC (bị chặn bởi `time.monotonic()` + neo giờ Server + `cache:daily_usage`), chỉnh sửa tệp cấu hình/CSDL cục bộ (bị chặn bởi Windows ACL + DPAPI + AES-256-GCM + HMAC-SHA256) hoặc giết tiến trình từ Task Manager (Standard User bị `Access Denied`; nếu dừng bất thường, SCM tự khởi động lại sau 5 giây). Các giới hạn vật lý như trẻ nắm quyền Administrator, vào Safe Mode hay boot USB được ghi nhận trung thực tại mục M3.
2. **Kịch bản 2 – Sản phẩm bị lạm dụng để theo dõi người lớn (*stalkerware*):** Hệ thống tích hợp sẵn các chốt chặn kỹ thuật không thể tắt để chống lạm dụng: (a) **Cấm tuyệt đối chế độ ẩn:** `AntiStalkerwareWatchdog` trong `ipc_pipe.py` buộc Tray UI gửi nhịp tim xác nhận `icon_visible=True` mỗi 2,5 giây; nếu quá 30 giây không nhận được xác nhận hiển thị, dịch vụ tự động tạm dừng toàn bộ lọc DNS, chặn ứng dụng và đếm giờ, đồng thời ghi sự kiện `tray_hidden`; (b) **Không có tính năng do thám nội dung:** mã nguồn hoàn toàn không chứa module chụp màn hình, keylogger, camera hay micro; (c) **Minh bạch hai chiều:** người sử dụng máy luôn nhìn thấy biểu tượng khay hệ thống, toàn bộ thống kê và nhật ký `audit_log` biết rõ ai đang cấu hình từ địa chỉ IP nào; (d) **Tuyên bố phạm vi pháp lý:** `README.md` và `PRIVACY.md` nêu rõ sản phẩm chỉ dùng hợp pháp cho trẻ em vị thành niên có sự đồng ý công khai của cha mẹ và sự thấu hiểu của trẻ.

## 4.4. Checklist đối chiếu tiêu chuẩn OWASP ASVS 4.0

Bảng 7 đối chiếu 15 hạng mục bảo mật trọng yếu của chuẩn OWASP ASVS 4.0 [7] với hiện thực và bài kiểm thử tự động tương ứng trong đồ án.

**Bảng 7: Checklist đối chiếu tiêu chuẩn OWASP ASVS 4.0 và kiểm chứng tự động**

| Mã ASVS | Yêu cầu chuẩn OWASP | Hiện thực trong OpenGuard Kids | Kiểm thử xác nhận |
| :---: | :--- | :--- | :--- |
| V2.1.1 | Độ dài mật khẩu tối thiểu (≥ 10 ký tự theo đề bài) | Bắt buộc ≥ 10 ký tự ở cả giao diện lẫn máy chủ (`web.py`, `create_user.py`) | `test_register_...` |
| V2.2.1 | Chống brute-force & credential stuffing | Rate-limit 10/phút/IP + khóa 15p sau 5 lần sai + dummy hash chống timing attack | `test_login_lockout...`,<br>`test_login_rate_limit...` |
| V2.4.1 | Băm mật khẩu kháng GPU có salt ngẫu nhiên | Argon2id (`argon2-cffi`), dự phòng `scrypt` (N=16384, r=8, p=1) | `test_password_hash_...` |
| V2.8.1 | Xác thực hai yếu tố TOTP | RFC 6238 TOTP (`/account/2fa`), bí mật mã hóa AES-256-GCM | `test_totp_2fa_...` |
| V3.2.1 | Session ID entropy cao, xoay vòng sau đăng nhập | `secrets.token_urlsafe(32)` + `session.clear()` chống session fixation | `test_logout_revokes_...` |
| V3.3.1 | Hủy phiên phía máy chủ khi đăng xuất; hạn phiên | Bảng `user_sessions` đặt `revoked=True` khi `/logout`; hạn tối đa 12 giờ | `test_logout_revokes_...` |
| V3.4.1–V3.4.3 | Cookie `HttpOnly`, `Secure`, `SameSite=Lax` | `SessionMiddleware` đặt `https_only=COOKIE_SECURE`, `same_site="lax"` | `test_session_cookie_...` |
| V4.1.3, V4.2.1 | Đặc quyền tối thiểu & chống IDOR ở tầng truy vấn | 3 vai trò `parent`/`child_view`/`admin`; `visible_children(user)` lọc SQL | `test_idor_...`,<br>`test_child_view_...` |
| V4.2.2 | Chống CSRF cho mọi thao tác ghi | `csrf_protect` kiểm tra token bằng `hmac.compare_digest` trên mọi POST | `test_csrf_required` |
| V5.1.3 | Kiểm tra đầu vào chặt bằng schema | Pydantic (`EnrollIn`, `HeartbeatIn`, `EventBatch`, `UninstallVerifyIn`) + `validate_policy_body` | `test_invalid_rejected`,<br>`test_events_reject_...` |
| V6.2.1, V6.4.1 | Mã hóa AEAD (AES-GCM), không hardcode khóa | AES-256-GCM trên Server (`MASTER_KEY` env/file `0600`) và Agent (DPAPI) | `test_aes_gcm_...`,<br>`test_server_aes_gcm_...` |
| V7.1.1, V7.2.1 | Ghi nhật ký bảo mật không chứa bí mật | `AuditLog` ghi đăng nhập, khóa tài khoản, đổi chính sách, lệnh, gỡ máy, lệch giờ | `test_policy_update_...`,<br>`test_legitimate_uninstall` |
| V8.3.4 | Bảo vệ tệp cục bộ bằng ACL hệ điều hành | `enforce_windows_acl()` khóa `C:\ProgramData\OGK` chỉ SYSTEM/Admin | `install_service.ps1`,<br>`local_store.py` |
| V9.1.1, V9.2.1 | TLS ≥ 1.2 và xác thực chứng chỉ chống MITM | Uvicorn TLS 1.2+ + ghim SPKI-SHA256 trên cả HTTPS và WSS | `test_..._pin_rejection` |
| V13.2.1 | Xác thực và thu hồi token API thiết bị | Access token 15p + Refresh xoay vòng + bảng `revoked_devices` từ chối tức thì | `test_revoked_device_...` |

---

# 5. Báo cáo Kỹ thuật Hệ thống và Mạng (Phụ lục M1–M6)

Phần này trình bày chi tiết sáu hạng mục kỹ thuật cốt lõi về mạng máy tính và hệ điều hành theo mục 6 của đặc tả đồ án, đóng vai trò phụ lục trọng tâm chấm điểm (`BaoCaoKyThuatMang`).

## 5.1. M1 – Sơ đồ luồng gói tin khi trẻ mở trang web bị chặn

### 5.1.1. Đường đi đầy đủ của gói tin từ Trình duyệt đến Phản hồi DNS

Khi trẻ nhập địa chỉ một trang web bị chặn (ví dụ `play.roblox.com`) trên trình duyệt, gói tin đi qua năm bước tuần tự như sơ đồ trong Hình 7:

1. **Trình duyệt gọi hàm phân giải tên miền hệ thống:** Trình duyệt gọi `getaddrinfo("play.roblox.com")` (do DoH của trình duyệt đã bị vô hiệu hóa bằng Group Policy Registry và DNS Canary).
2. **Windows DNS Stub Resolver (`dnscache`):** Kiểm tra bộ nhớ đệm cục bộ; nếu chưa có hoặc đã hết TTL (10 giây), dịch vụ `dnscache` gửi gói truy vấn UDP chuẩn RFC 1035 tới địa chỉ máy chủ DNS đã bị `OGK-DNSLock` khóa cứng là `127.0.0.1:53` (hoặc `[::1]:53` cho IPv6).
3. **Tiếp nhận tại `LocalDNSProxy` (`parent-app/ogk_infra/dns_proxy.py`):** Tiến trình giải mã header 12 byte và phần Question (QNAME, QTYPE, QCLASS). Trước tiên kiểm tra trạng thái `AntiStalkerwareWatchdog` và `Parent Pause Mode`; nếu đang tạm dừng thì chuyển tiếp thẳng ra Upstream DNS (`8.8.8.8` / `1.1.1.1`).
4. **Chuỗi kiểm tra lọc O(k) theo thứ tự ưu tiên:**
   - *Lớp 1 (Chặn DoH):* Nếu `QNAME` là DoH Canary (`use-application-dns.net`, `_dns.resolver.arpa`) hoặc thuộc 21 điểm cuối DoH → trả ngay `NXDOMAIN` (`RCODE=3`, `Flags=0x8183`).
   - *Lớp 2 (Tra cứu `ReverseDomainTrie`):* Tách nhãn tên miền theo chiều ngược (`com → roblox → play`) tra cứu với độ phức tạp O(k) trong bảng 217 tên miền + danh sách chặn tùy chỉnh + trạng thái lịch 7 × 48 + nhóm ứng dụng hết ngân sách. Nếu vi phạm: trả `0.0.0.0` (`TTL=10s`) cho `QTYPE=A` và `NXDOMAIN` cho `QTYPE=AAAA`/`HTTPS`.
   - *Lớp 3 (Cưỡng chế SafeSearch):* Nếu khớp công cụ tìm kiếm (Google, Bing, DuckDuckGo, YouTube) khi `safesearch=true`: trả bản ghi `CNAME` + `A` cho `QTYPE=A`, bản ghi `CNAME` cho `QTYPE=CNAME` và `NODATA` cho `AAAA`/`HTTPS`/`SVCB`.
   - *Lớp 4 (Cho phép):* Chuyển tiếp gói UDP ra Upstream `8.8.8.8:53` (dự phòng `1.1.1.1:53`) và ghi sự kiện `domain_query` đã chuẩn hóa tên miền cấp hai.
5. **Phản hồi đồng thời tới Trình duyệt, Tray UI và Outbox:** Khi tên miền bị chặn, ngay trước khi gửi gói UDP phản hồi về `dnscache`, callback ghi sự kiện `blocked_domain` vào SQLite Outbox (kèm `idempotency_key`) và gửi thông báo qua Named Pipe IPC để Tray UI mở khung Popover giải thích rõ lý do chặn kèm nút *“Xin thêm giờ”*. Trình duyệt nhận `0.0.0.0` nên ngắt ngay việc thiết lập kết nối TCP/TLS/QUIC.

![Hình 7: Sơ đồ luồng xử lý gói tin DNS từ trình duyệt qua LocalDNSProxy](../backend-server/ogk-server/docs/diagrams_png/03_dns_proxy_packet_flow.png)

*Hình 7: Sơ đồ luồng xử lý gói tin DNS từ trình duyệt qua LocalDNSProxy (`backend-server/ogk-server/docs/diagrams_png/03_dns_proxy_packet_flow.png`)*

### 5.1.2. Giải phẫu cấu trúc gói tin RFC 1035 và Kiểm chứng Wireshark / `nslookup`

Hình 8 minh họa chi tiết bố cục từng trường byte trong gói tin phản hồi chặn chuẩn RFC 1035 do `dns_proxy.py` tự đóng gói cho truy vấn `play.roblox.com` (`QTYPE=A`).

**Cấu trúc gói phản hồi DNS chặn chuẩn RFC 1035 (`QTYPE = A → 0.0.0.0`, `TTL = 10s`):**

| Phần | Trường 1 | Trường 2 | Trường 3 | Trường 4 |
| :--- | :---: | :---: | :---: | :---: |
| **Header (12B)** | `TXID (2B): 0xBEEF` | `Flags (2B): 0x8180` | `QDCOUNT (2B): 1` | `ANCOUNT (2B): 1` |
| **Header + Question** | `NSCOUNT (2B): 0` | `ARCOUNT (2B): 0` | **Question QNAME:** `\x04play\x06roblox\x03com\x00` *(2 cột)* | ← |
| **Question + Answer** | `QTYPE (2B): 1 (A)` | `QCLASS (2B): 1 (IN)` | `Name Ptr: 0xC00C` | `TYPE: 1 \| CLASS: 1` |
| **Answer RDATA** | `TTL (4B): 0x0000000A (10s)` | `RDLENGTH (2B): 4` | **`RDATA (4B): 0.0.0.0`** *(2 cột)* | ← |

*Hình 8: Cấu trúc byte của gói tin phản hồi DNS chặn (`0.0.0.0`, TTL 10 giây) chuẩn RFC 1035*

Ba điểm thiết kế quan trọng trong gói phản hồi RFC 1035 gồm: (1) sao chép nguyên vẹn `TXID` 2 byte và dùng con trỏ nén tên `0xC00C` trỏ về byte thứ 12; (2) đặt `TTL = 10` giây rất ngắn để ngay khi phụ huynh gỡ chặn hoặc cộng thêm giờ, máy trẻ vào lại được trang web gần như tức thì mà không bị kẹt cache cũ; và (3) trả `RCODE = 3 (NXDOMAIN)` cho `AAAA` nhằm chặn triệt để kịch bản trình duyệt bỏ qua IPv4 để kết nối qua IPv6.

Các câu lệnh `nslookup` và bộ lọc Wireshark trên `Npcap Loopback Adapter` dùng để kiểm chứng trực tiếp khi demo (xem khung minh họa tại Hình 9, tuân thủ chuẩn gói tin DNS RFC 1035 [1]):

```powershell
# Wireshark Display Filter on Npcap Loopback Adapter:
udp.port == 53 && (ip.addr == 127.0.0.1 || ipv6.addr == ::1)

# Quick verification via Windows nslookup:
nslookup play.roblox.com 127.0.0.1            # Expect: 0.0.0.0 (Blocked)
nslookup use-application-dns.net 127.0.0.1    # Expect: NXDOMAIN (DoH Canary)
nslookup www.google.com 127.0.0.1             # Expect: forcesafesearch.google.com + 216.239.38.120
nslookup -type=CNAME www.google.com 127.0.0.1 # Expect: CNAME forcesafesearch.google.com
```

> **[Khung chèn ảnh minh họa – Hình 9]**
> Ảnh chụp màn hình Wireshark bắt gói UDP/53 trên Npcap Loopback Adapter (`Query play.roblox.com → Response 0.0.0.0, TTL=10s` và `SafeSearch CNAME+A`).
> *Tệp gợi ý:* `docs/wireshark_dns_capture.png`

*Hình 9: Minh họa bắt gói tin truy vấn và phản hồi DNS trên Wireshark*

## 5.2. M2 – So sánh bốn phương án chặn website theo năm tiêu chí

Bảng 8 đánh giá khách quan bốn kiến trúc lọc nội dung phổ biến trên Windows theo đúng năm tiêu chí của đề bài.

**Bảng 8: So sánh bốn phương án chặn website trên Windows theo năm tiêu chí (M2)**

| Tiêu chí | 1. Tệp `hosts` | 2. DNS Proxy cục bộ (`127.0.0.1:53`) **[Chọn]** | 3. Proxy HTTP(S) (MITM TLS) | 4. Bộ lọc WFP (Kernel Callout) |
| :--- | :--- | :--- | :--- | :--- |
| **1. Độ chính xác** | Thấp – chỉ khớp từng hostname tĩnh, **không hỗ trợ wildcard tên miền con** (`*.roblox.com`). | **Cao** – `ReverseDomainTrie` O(k) khớp tên miền gốc và mọi tên miền con, hỗ trợ SafeSearch CNAME và 6 nhóm nội dung. | Rất cao – lọc chi tiết đến từng đường dẫn URL (`/watch?v=...`) và nội dung HTML. | Cao ở tầng IP/Port/Process; lọc tên miền cần phân tích SNI/DNS ở tầng kernel. |
| **2. Khả năng chặn HTTPS** | Có (chặn trước bước bắt tay TLS ở tầng phân giải tên miền). | **Có hoàn toàn** (chặn trước khi tạo kết nối TCP/TLS/QUIC mà **không** cần giải mã HTTPS). | Có, nhưng **bắt buộc cài Root CA giả** để giải mã TLS (MITM) – vi phạm quyền riêng tư và dễ hỏng HSTS/Pinning. | Có (chặn IP/Port hoặc đọc TLS ClientHello SNI), không cần giải mã payload. |
| **3. Chi phí hiện thực** | Rất thấp (chỉ ghi tệp văn bản trong `System32\drivers\etc`). | **Thấp – Trung bình** (thuần Python socket UDP RFC 1035, ~400 dòng mã, dễ bảo trì và kiểm thử tự động). | Cao (quản lý chứng chỉ động, tương thích HTTP/2, QUIC/HTTP3, dễ lỗi ứng dụng ngân hàng/học trực tuyến). | Rất cao (C/C++ WDK kernel driver, yêu cầu chứng chỉ EV Code Signing của Microsoft, rủi ro BSOD). |
| **4. Khả năng bị vượt** | Rất dễ vượt (bật DoH, đổi tên miền con `m.facebook.com`, đổi proxy). | Trung bình – tăng cường mạnh nhờ khóa DNS 5s, tắt DoH qua Policy, chặn Canary/Endpoint và tường lửa chặn DoT 853 + IP DoH 443. | Trung bình (ứng dụng không tuân thủ system proxy hoặc chạy QUIC UDP/443 sẽ lọt qua). | Rất khó vượt ở tầng mạng (chỉ vượt được khi có quyền Admin hoặc vào Safe Mode). |
| **5. Ảnh hưởng hiệu năng** | Thấp (nhưng tệp `hosts` lớn > 10.000 dòng làm chậm dịch vụ `Dnscache`). | **Rất thấp** – chỉ xử lý gói DNS (~100 byte), độ trễ chặn cục bộ ≈ 1,1 ms, không chạm luồng dữ liệu video/học tập. | Cao – toàn bộ băng thông video/tải tệp đều phải giải mã rồi mã hóa lại qua proxy. | Rất thấp về độ trễ, nhưng lỗi ở kernel ảnh hưởng độ ổn định toàn hệ điều hành. |

**Lý do chọn DNS Proxy cục bộ (`127.0.0.1:53`) làm phương án chính:** (1) Phù hợp tuyệt đối với triết lý quyền riêng tư F3/F5 vì không cài Root CA giải mã lưu lượng HTTPS cá nhân của người dùng; (2) Hiệu năng gần như không gây trễ cho học trực tuyến (chỉ tốn ~1,1 ms lúc phân giải DNS khởi tạo, không đứng giữa luồng video Zoom/Meet/YouTube); và (3) Đáp ứng trọn vẹn mọi yêu cầu F2 gồm chặn wildcard tên miền con, cưỡng chế SafeSearch CNAME+A và đối phó DoH/DoT sạch sẽ mà không phát sinh rủi ro kernel driver.

## 5.3. M3 – Phân tích đường vòng (Bypass Analysis – 9 kỹ thuật vượt rào)

Đề bài yêu cầu phân tích tối thiểu 7 kỹ thuật vượt rào. Nhóm đã thử nghiệm và tổng hợp đầy đủ **9 kỹ thuật vượt rào thực tế** trong Bảng 9, nêu rõ biện pháp đã triển khai cũng như các giới hạn vật lý được chấp nhận có kiểm soát.

**Bảng 9: Phân tích 9 kỹ thuật vượt rào, kết quả thử nghiệm và biện pháp đối phó (M3)**

| # | Kỹ thuật vượt rào | Cách trẻ thực hiện | Kết quả thử nghiệm thực tế | Đối phó đã triển khai / Lý do chấp nhận rủi ro |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **Đổi DNS thủ công** (`8.8.8.8` / `1.1.1.1`) | Vào *Adapter Settings* đổi IPv4/IPv6 DNS sang máy chủ công cộng. | Với tài khoản Standard User: Windows chặn chỉnh sửa. Khi thử đổi bằng quyền cao: `OGK-DNSLock` tự ép lại về `127.0.0.1` và `::1` sau tối đa **5 giây**. | **Đối phó chủ động:** Vòng lặp `lock_dns_to_localhost()` trong `dns_lock.py` + tách tài khoản trẻ là Standard User. |
| 2 | **DNS-over-HTTPS (DoH)** [6] | Bật *Use Secure DNS* trong Chrome, Edge, Brave hoặc Firefox để gửi DNS qua cổng 443. | Khi chưa bật đối phó: Chrome lách qua `dns.google`. Sau khi kích hoạt 3 lớp đối phó: trình duyệt tự tắt Secure DNS, 100% truy vấn quay về `127.0.0.1:53` và bị chặn. | **Đối phó 3 lớp:** (1) Trả `NXDOMAIN` cho Canary + 21 endpoint DoH; (2) Group Policy Registry tắt DoH 4 trình duyệt; (3) Firewall `OGK_Block_DoH_IPs` chặn TCP 443 tới IP DoH phổ biến. |
| 3 | **DNS-over-TLS (DoT)** [5] | Cấu hình DNS mã hóa chuẩn RFC 7858 qua cổng TCP `853`. | Kết nối outbound tới cổng `853` bị Windows Firewall thả gói ngay lập tức (`timeout`), buộc quay về DNS hệ thống `127.0.0.1:53`. | **Đối phó chủ động:** Quy tắc tường lửa `OGK_Block_DoT_853` trong `dns_lock.py`. |
| 4 | **VPN / Proxy công cộng** | Cài ứng dụng VPN (WARP, ProtonVPN) hoặc tiện ích mở rộng VPN trên trình duyệt. | Ứng dụng VPN trong danh sách chặn bị `ProcessGuard` đóng ngay theo tên/SHA-256; tuy nhiên tiện ích trình duyệt kết nối HTTPS 443 tới máy chủ proxy lạ ngoài danh sách miền có thể vượt qua lọc DNS. | **Đối phó một phần + Chấp nhận rủi ro:** Chặn tên miền VPN phổ biến & tệp cài đặt theo SHA-256; chặn tiện ích trình duyệt sâu nằm ngoài phạm vi DNS Proxy (cần chính sách doanh nghiệp/WFP). |
| 5 | **Truy cập trực tiếp bằng địa chỉ IP** | Gõ thẳng địa chỉ IP (vd. `https://157.240.x.x`) bỏ qua bước DNS. | Các dịch vụ lớn (Cloudflare, Facebook, TikTok) báo lỗi TLS SNI/Virtual Host khi vào bằng IP trần, song vẫn có thể kết nối tới máy chủ IP tĩnh đơn lẻ. | **Chấp nhận rủi ro ở tầng DNS:** Chặn IP diện rộng gây dương tính giả nghiêm trọng do CDN dùng chung IP; chỉ chặn IP chọn lọc cho máy chủ DoH. |
| 6 | **Đổi tên tệp `.exe`** | Sao chép `notepad.exe` (hoặc tệp game) sang tên `bai_tap_toan.exe`. | `ProcessGuard` đối chiếu mã băm **SHA-256** (có cache), nhận diện chính xác 100%, kết thúc tiến trình và bật popup giải thích lý do. | **Đối phó triệt để:** So khớp SHA-256 tại `process_guard.py` + công cụ kéo-thả tính SHA-256 ngay trên Dashboard. |
| 7 | **Kết thúc tiến trình Agent** (`Task Manager` / `taskkill`) | Trẻ mở Task Manager cố gắng `End Task` tiến trình `OGKAgent`. | Tài khoản Standard User nhận `Access Denied` do dịch vụ chạy dưới `LocalSystem`. Khi thử kill bằng Admin: Windows SCM tự khởi động lại sau **5 giây**. | **Đối phó chủ động:** Windows Service `LocalSystem` + cấu hình SCM Recovery (`restart/5000`) trong `Setup-OGK.bat`. |
| 8 | **Chỉnh lùi đồng hồ / Khởi động lại PC** | Lùi giờ Windows 3 giờ để tăng quota, hoặc reboot máy xóa bộ đếm. | Lùi 3 giờ: `TrustedClock` giữ nguyên quota, ghi `clock_tamper` và `audit_log: clock.skew`. Reboot máy: `cache:daily_usage` khôi phục nguyên trạng. | **Đối phó triệt để:** Kết hợp `time.monotonic()` + neo giờ Server + lưu trạng thái ngày mã hóa AES-GCM mỗi 10 giây. |
| 9 | **Safe Mode / Boot USB / Tài khoản Windows khác** | Vào Safe Mode, khởi động Linux Live USB hoặc đăng nhập tài khoản Admin khác. | Dịch vụ bên thứ ba không chạy ngoài OS chính; trên Dashboard thiết bị chuyển **Ngoại tuyến** và hiển thị gián đoạn `last_seen`. | **Chấp nhận rủi ro vật lý + Khuyến nghị:** Giới hạn vốn có của mọi phần mềm tầng OS. Khuyến nghị đặt mật khẩu UEFI/BIOS, tắt USB Boot, bật BitLocker và tách tài khoản chuẩn cho trẻ. |

## 5.4. M4 – Đo đạc hiệu năng hệ thống (Performance Benchmarks)

### 5.4.1. Phương pháp đo và Môi trường thử nghiệm

Toàn bộ số liệu hiệu năng đều được đo tự động trên môi trường thật: **Windows 11 x64, Python 3.14, SQLite WAL, Uvicorn TLS 1.2+ (ECDSA P-256)**, sử dụng bộ đếm độ phân giải cao `time.perf_counter()` với số mẫu n ≥ 40 cho mỗi kịch bản (đáp ứng yêu cầu tối thiểu 30 mẫu/phép đo):

- **Đo DNS Proxy (`parent-app/scripts/benchmark_dns_m4.py`, n = 50):** Gửi 50 truy vấn UDP RFC 1035 thực tế cho ba kịch bản: chặn tên miền con (`dns_block_50`), chặn DoH Canary (`dns_doh_canary_50`) và cưỡng chế SafeSearch (`dns_safesearch_50`); đồng thời kiểm định độ chính xác trên 50 tên miền chặn và 20 tên miền giáo dục. Kết quả xuất ra tệp `parent-app/dns_benchmark_m4.csv`.
- **Đo Server & WebSocket (`backend-server/ogk-server/scripts/benchmark_m4.py`, n = 40):** Đo toàn trình qua HTTPS/WSS thực tế gồm: (1) `ws_command` (từ `POST /children/{id}/command` → WS → Agent nhận & gửi `ack`); (2) `policy_apply` (lưu chính sách → tăng version & audit → WS báo `policy_changed` → `GET /api/v1/policy` → kiểm tra HMAC-SHA256); và (3) `heartbeat_api` (`POST /api/v1/heartbeat` + cập nhật SQLite WAL). Kết quả lưu tại `backend-server/ogk-server/benchmark_results.csv`.
- **Đo tài nguyên RAM & CPU:** Đo chỉ số Working Set (RSS) thông qua Win32 API `GetProcessMemoryInfo` lúc rảnh (Idle), lúc tải cao điểm 120 request TLS + WebSocket + Argon2id liên tục (Peak) và trạng thái ổn định sau tải (Steady).

### 5.4.2. Kết quả đo Độ chính xác và Độ trễ DNS Proxy cục bộ (n = 50)

Kiểm định độ chính xác trên tập dữ liệu thử nghiệm đạt:

- **Quy mô bảng phân loại tĩnh:** **217 tên miền** thuộc 6 nhóm (đáp ứng yêu cầu ≥ 200 mục).
- **Tỷ lệ chặn trên 50 tên miền kiểm thử (+ wildcard `sub.*`):** **50/50 (100,0%)** (đáp ứng ngưỡng ≥ 95%).
- **Tỷ lệ dương tính giả trên 20 tên miền giáo dục:** **0/20 (0,0%)** (đạt yêu cầu = 0%).

Bảng 10 và Bảng 11 trình bày chi tiết các phân vị độ trễ đo được.

**Bảng 10: Kết quả đo độ trễ DNS Proxy cục bộ chuẩn RFC 1035 (n = 50 mẫu/kịch bản)**

| Kịch bản đo DNS Proxy | n | p₅₀ (ms) | p₉₅ (ms) | Max (ms) | Mean (ms) | Đánh giá |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `dns_block_50` (Chặn 50 miền + subdomain → `0.0.0.0`) | 50 | **1,101** | **1,441** | 2,298 | 1,148 | Rất nhanh (< 2 ms) |
| `dns_doh_canary_50` (Chặn DoH Canary → `NXDOMAIN`) | 50 | **1,047** | **1,412** | 1,669 | 1,082 | Rất nhanh (< 2 ms) |
| `dns_safesearch_50` (SafeSearch `CNAME`+`A`) | 50 | **1,120** | **1,294** | 1,748 | 1,065 | Rất nhanh (< 2 ms) |

*So sánh có và không có Agent:* Với các tên miền hợp lệ cần chuyển tiếp ra máy chủ DNS ngược dòng (`8.8.8.8` / `1.1.1.1`, thường có RTT mạng Internet từ 15–35 ms), chi phí xử lý nội bộ của `LocalDNSProxy` và tra cứu `ReverseDomainTrie` chỉ bổ sung xấp xỉ **1,1 ms** ở mức p₅₀ (dưới 5% tổng thời gian phân giải), hoàn toàn không gây cảm giác chậm trễ khi người dùng duyệt web.

### 5.4.3. Kết quả đo Độ trễ Lệnh WebSocket, Áp dụng chính sách và Heartbeat (n = 40)

**Bảng 11: Kết quả đo độ trễ Server ↔ Agent qua HTTPS TLS 1.2+ / WSS (n = 40 mẫu/kịch bản)**

| Phép đo toàn trình | n | p₅₀ (ms) | p₉₅ (ms) | Max (ms) | Mean (ms) | Ngưỡng đề bài | Kết quả |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ws_command` (Lệnh khẩn WS + ACK) | 40 | **71,65** | **83,97** | 110,23 | 72,46 | < 5.000 ms | **Đạt (< 5s)** |
| `policy_apply` (Lưu → WS → GET → HMAC) | 40 | **120,19** | **148,31** | 158,21 | 123,33 | < 60.000 ms | **Đạt (< 60s)** |
| `heartbeat_api` (Heartbeat + SQLite WAL) | 40 | **65,08** | **75,59** | 80,44 | 64,71 | Chu kỳ 60s | **Đạt** |

Hình 10 trực quan hóa phân bố độ trễ (p₅₀, p₉₅, Max) của hai nhóm phép đo DNS Proxy và giao tiếp HTTPS/WSS *(gợi ý: trong Word/Google Docs có thể bấm Insert → Chart → Column và nhập trực tiếp số liệu từ Bảng 10 & Bảng 11 để dựng biểu đồ cột màu).*

```text
(a) Độ trễ DNS Proxy cục bộ (n = 50, đơn vị: ms)
------------------------------------------------------------------
Block 50    | p50: ███████████             1.10 ms
            | p95: ██████████████          1.44 ms
            | Max: ███████████████████████ 2.30 ms
DoH Canary  | p50: ██████████              1.05 ms
            | p95: ██████████████          1.41 ms
            | Max: █████████████████       1.67 ms
SafeSearch  | p50: ███████████             1.12 ms
            | p95: █████████████           1.29 ms
            | Max: █████████████████       1.75 ms

(b) Độ trễ HTTPS/WSS Server <-> Agent (n = 40, đơn vị: ms)
------------------------------------------------------------------
WS Cmd      | p50: ███████████              71.7 ms  (Ngưỡng < 5.000 ms)
            | p95: █████████████            84.0 ms
            | Max: █████████████████       110.2 ms
Policy Apply| p50: ██████████████████      120.2 ms  (Ngưỡng < 60.000 ms)
            | p95: ██████████████████████  148.3 ms
            | Max: ████████████████████████158.2 ms
Heartbeat   | p50: ██████████               65.1 ms
            | p95: ███████████              75.6 ms
            | Max: ████████████             80.4 ms
```

*Hình 10: Biểu đồ tổng hợp độ trễ thực nghiệm M4 (phân vị p₅₀, p₉₅ và giá trị cực đại)*

### 5.4.4. Đánh giá tiêu thụ tài nguyên RAM và CPU

- **Bộ nhớ RAM (Working Set / RSS):** Tổ hợp OGK-Server (Python 3.14 + FastAPI + Uvicorn TLS + SQLAlchemy) tiêu thụ **96,4 MB** lúc rảnh (Idle), tăng lên cực đại **165,0 MB** trong bài kiểm tra chịu tải 120 request TLS + WebSocket + Argon2id liên tiếp, và tự thu hồi ổn định về **104,0 MB** sau tải. Mức tiêu thụ này hoàn toàn nhẹ trên mọi máy tính Windows 10/11 hiện nay.
- **Tối ưu tải CPU phía Agent:** Thay vì đọc đĩa tính lại SHA-256 cho toàn bộ tiến trình mỗi 3 giây, `ProcessGuard` sử dụng bộ nhớ đệm ánh xạ khóa `(exe_path, st_mtime, st_size) → sha256`, giúp chỉ băm các tệp thực thi mới xuất hiện hoặc vừa thay đổi, giữ tải CPU nền của dịch vụ `OGKAgent` ở mức rất thấp (< 1% ở trạng thái bình thường).

## 5.5. M5 – Khả năng chịu lỗi (Fault Tolerance – 3 kịch bản)

Hình 11 mô tả máy trạng thái chuyển đổi giữa `ONLINE` và `OFFLINE` của OGK-Agent, và Bảng 12 tổng hợp đầy đủ hành vi mong đợi, hành vi thực tế cùng thời gian phục hồi cho ba kịch bản sự cố bắt buộc.

![Hình 11: Máy trạng thái chịu lỗi ONLINE/OFFLINE và bảo vệ đồng hồ của OGK-Agent](../backend-server/ogk-server/docs/diagrams_png/04b_state_offline_online_monotonic.png)

*Hình 11: Máy trạng thái chịu lỗi ONLINE/OFFLINE và bảo vệ đồng hồ của OGK-Agent (`backend-server/ogk-server/docs/diagrams_png/04b_state_offline_online_monotonic.png`)*

**Bảng 12: Đánh giá khả năng chịu lỗi trên ba kịch bản sự cố thực tế (M5)**

| Kịch bản sự cố | Hành vi mong đợi | Hành vi thực tế đã hiện thực & kiểm chứng | Thời gian phục hồi |
| :--- | :--- | :--- | :---: |
| **1. Mất mạng Internet / LAN** | Agent không crash, không đòi nhập lại mã ghép đôi; tiếp tục áp chính sách đệm, đếm giờ và đệm sự kiện; khi có mạng tự đồng bộ lô không cộng trùng. | `SyncWorker` bắt ngoại lệ `HTTPError/OSError`, giữ nguyên thông tin trong DPAPI, chuyển backoff có jitter (5s → 300s). Mọi sự kiện lưu vào `event_outbox` với `idempotency_key` UUID. Khi mạng thông, `flush_outbox()` đẩy lô và `ON CONFLICT DO NOTHING` bảo đảm 0 trùng lặp (kiểm chứng bởi `test_e2e_2`). | **5–15 giây** sau khi mạng thông |
| **2. Máy chủ OGK-Server ngừng / khởi động lại** | Không mất trạng thái ghép đôi; WebSocket tự nối lại; chính sách đệm tiếp tục có hiệu lực (Fail-Closed sau 7 ngày kèm cảnh báo). | Vòng lặp `_run_ws_loop` tự động kết nối lại sau 5 giây; lỗi 5xx/timeout không bao giờ xóa token; refresh token cũ có cửa sổ **ân hạn 10 phút** phòng crash đúng lúc xoay token (`test_crash_before_saving_new_refresh_token`). | **≤ 5 giây** cho kênh WebSocket |
| **3. Agent bị kết thúc đột ngột (Kill / Crash)** | Windows SCM tự khởi động lại dịch vụ; không mất thời lượng đã dùng trong ngày; cổng DNS 53 không bị xung đột. | `Setup-OGK.bat` cấu hình `sc failure OGKAgent actions= restart/5000/...` + `failureflag 1`. Khi khởi động lại, `main_service.py` khôi phục `cache:daily_usage` và `cache:policy` từ SQLite mã hóa DPAPI; cờ `SO_EXCLUSIVEADDRUSE` giữ ổn định cổng 53. | **5–7 giây** (5s SCM + 1–2s nạp dịch vụ) |

## 5.6. M6 – Đồng bộ thời gian và Chống chỉnh đồng hồ

Để vô hiệu hóa triệt để hành vi chỉnh lùi đồng hồ Windows nhằm kéo dài thời gian dùng máy hoặc lách khung giờ ma trận 7 × 48, mô-đun `TrustedClock` (`child-agent/src/timekeeping/trusted_clock.py`) kết hợp cơ chế **hai đồng hồ** và **hai ngưỡng cảnh báo**:

1. **Tích lũy thời lượng hoàn toàn bằng đồng hồ đơn điệu (`time.monotonic()`):** Thời lượng trôi qua giữa hai chu kỳ được tính bằng Δm = m_now − m_prev (luôn tăng đơn điệu từ lúc khởi động nhân Windows, không chịu tác động của `SetSystemTime`). Giá trị được chặn trên Δm ≤ 10,0 s để không tính thời gian máy ngủ (Sleep).
2. **Neo thời gian tin cậy theo đồng hồ máy chủ:** Mỗi chu kỳ Heartbeat 60 giây, Agent gửi `{agent_ts, monotonic_ms}` và nhận lại mốc giờ chuẩn `server_ts` của máy chủ. Agent thiết lập cặp neo `(t_anchor, m_anchor)` và suy ra thời gian UTC tin cậy tại mọi thời điểm theo công thức (1):

   > **t_trusted = t_anchor,server + (m_now − m_anchor)** &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; (1)

   Nhờ đó, ngay cả khi đồng hồ Windows bị trẻ chỉnh lùi 3 giờ, việc kiểm tra khung giờ trên ma trận lịch tuần 7 × 48 và xác định mốc chuyển ngày `YYYY-MM-DD` vẫn tuân theo `t_trusted` chuẩn của máy chủ.
3. **Hai lớp ngưỡng phát hiện và ghi nhận kiểm toán:**
   - *Phát hiện tức thì phía Agent:* So sánh độ biến thiên đồng hồ tường `Δt_wall` với đồng hồ đơn điệu `Δm`; nếu `|Δt_wall − Δm| > 60 giây`, Agent phát hiện gian lận ngay trong vòng 1 giây, giữ nguyên quota và ghi sự kiện `clock_tamper` kèm số giây bị chỉnh.
   - *Đối chiếu tập trung phía Server:* Nếu độ lệch `|t_agent − t_server| > 120 giây` (`CLOCK_SKEW_WARN_SEC`), máy chủ bật cờ `clock_suspect = true` và tự động ghi bản ghi `clock.skew` vào `audit_log` hiển thị trên Dashboard.

Cơ chế đã được kiểm chứng tự động qua hai kịch bản: `test_clock_rollback_3_hours_does_not_increase_quota` (mô phỏng lùi 3 giờ = 10.800 giây → hạn mức không đổi, kích hoạt `clock_tamper`) và `test_heartbeat_detects_clock_skew` (lệch 3.600 giây → `clock_suspect=True` + ghi `audit_log`).

---

# 6. Kiểm thử tự động, Bộ dữ liệu kiểm thử và Triển khai thực tế

## 6.1. Kết quả kiểm thử tự động (80/80 PASS)

Nhằm đáp ứng yêu cầu kiểm thử tự động của đề bài (tối thiểu 15 unit test và 5 kịch bản tích hợp), nhóm xây dựng bộ kiểm thử hợp nhất chạy bằng một lệnh `python run_all_tests.py`, bao phủ bốn phân hệ với tổng cộng **80/80 bài kiểm thử đạt (100% PASS)**, tóm tắt trong Bảng 13.

**Bảng 13: Tổng hợp kết quả chạy bộ kiểm thử tự động hợp nhất (`python run_all_tests.py`)**

| STT | Phân hệ kiểm thử | Phạm vi kiểm chứng chính | Số test | Kết quả |
| :---: | :--- | :--- | :---: | :---: |
| 1 | **OGK-Server**<br>(`backend-server/ogk-server/tests/`) | Băm Argon2id/scrypt, Access/Refresh Token (cửa sổ ân hạn 10p), HMAC-SHA256, AES-256-GCM server, TOTP 2FA, CSRF, Lockout 5 lần, Rate-limit IP, hủy phiên 12h phía server, IDOR, `child_view` chỉ đọc, WebSocket push/ACK, HTTP command ACK, xuất CSV/PDF, Pause 2h, RewardTask, Uninstall verify, Retention 90 ngày, Humanize tiếng Việt. | **58** | **58/58 PASS** |
| 2 | **OGK Child-Agent**<br>(`child-agent/tests/`) | Lùi đồng hồ 3 giờ không tăng quota, Idle > 5 phút & khóa màn hình dừng đếm, cảnh báo chuẩn cho quota 3 phút + ân hạn 60s, ngân sách nhóm độc lập, nghỉ mắt 20-20-20, bền vững trạng thái ngày, AES-GCM chống sửa bit, Anti-Stalkerware Watchdog, từ chối HMAC rỗng/sai/replay, từ chối sai SPKI pin, khử lặp lệnh Heartbeat. | **9** | **9/9 PASS** |
| 3 | **OGK Infra**<br>(`parent-app/tests/`) | Bảng 217 tên miền / 6 nhóm, kiểm định 100% chặn trên 50 miền & 0% dương tính giả trên 20 miền giáo dục, `ReverseDomainTrie` wildcard, UDP RFC 1035 (`0.0.0.0`, `AAAA NXDOMAIN`, DoH Canary, SafeSearch `CNAME`+`A`), `ProcessGuard` SHA-256 chống đổi tên `.exe`, bộ 60 tên miền Phụ lục, chuẩn hóa tên miền cấp 2. | **7** | **7/7 PASS** |
| 4 | **End-to-End Integration**<br>(`tests/test_e2e_integration.py`) | 6 kịch bản tích hợp liên thông trực tiếp giữa FastAPI Server, `SyncWorker`, `LocalStorage`, `ScreenTimeEngine` và `LocalDNSProxy` (chi tiết tại Bảng 14). | **6** | **6/6 PASS** |
| | **Tổng cộng toàn bộ hệ thống** | | **80** | **100% PASS** |

Bảng 14 liệt kê cụ thể 6 kịch bản kiểm thử tích hợp đầu-cuối (*End-to-End*) trong `tests/test_e2e_integration.py` (kết quả chạy trực tiếp minh họa tại Hình 12).

**Bảng 14: Danh sách 6 kịch bản kiểm thử tích hợp End-to-End đã vượt qua 100%**

| Tên kịch bản tích hợp | Luồng kiểm chứng liên thông Server ↔ Agent ↔ DNS |
| :--- | :--- |
| `test_e2e_1_enroll_policy_sync_and_dns_blocking` | Tạo mã ghép đôi → Enroll → Heartbeat kéo chính sách v1 → Xác thực HMAC-SHA256 → Nạp vào `LocalDNSProxy` → Chặn thực tế tên miền qua UDP/53 và cho phép miền giáo dục. |
| `test_e2e_2_offline_outbox_idempotent_sync_and_dashboard_stats` | Mô phỏng mất mạng, ghi sự kiện vào SQLite Outbox → Đồng bộ lô 2 lần liên tiếp chứng minh 0 trùng lặp (`duplicates`) → Kiểm tra hiển thị đúng trên Dashboard và xuất CSV/PDF. |
| `test_e2e_3_extra_time_request_and_command_ack_cycle` | Trẻ gửi xin thêm 15 phút → Phụ huynh duyệt → Agent nhận lệnh `add_time` qua Heartbeat, cộng 900s vào `ScreenTimeEngine` và ACK HTTP → Heartbeat kế tiếp không chạy lặp lệnh. |
| `test_e2e_4_parent_pause_mode_and_reward_task_completion` | Phụ huynh bật tạm nghỉ 2 giờ → Agent nhận trạng thái Pause → Phụ huynh giao nhiệm vụ thưởng 15 phút → Trẻ báo hoàn thành → Phụ huynh duyệt và tự động phát lệnh cộng giờ. |
| `test_e2e_5_wipe_data_clears_server_and_agent_outbox` | Phụ huynh bấm *“Xóa toàn bộ dữ liệu của con tôi”* → Xóa sạch sự kiện/yêu cầu trên Server → Agent nhận `wipe_data`, xóa sạch Outbox + `cache:daily_usage` và ACK hoàn tất. |
| `test_e2e_6_legitimate_uninstall_and_child_view_transparency` | Kiểm tra `child_view` xem được thống kê & Audit Log nhưng bị `403` mọi POST; kiểm tra `/api/v1/uninstall-verify` từ chối sai mật khẩu/sai chủ sở hữu và thu hồi thiết bị + ghi `device.uninstall` khi đúng mật khẩu. |

![Hình 12(a): Kết quả kiểm thử Child-Agent](../child-agent/test_unit.png)

*Hình 12(a): Kết quả kiểm thử đơn vị phân hệ Child-Agent (`child-agent/test_unit.png`)*

> **[Khung chèn ảnh minh họa – Hình 12(b)]**
> Ảnh chụp màn hình kết quả chạy lệnh `python run_all_tests.py` (80/80 PASS).
> *Tệp gợi ý:* `docs/run_all_tests_screenshot.png`

*Hình 12: Minh chứng kết quả thực thi bộ kiểm thử tự động*

## 6.2. Bộ dữ liệu kiểm thử chuẩn Phụ lục (60 tên miền an toàn)

Tuân thủ tuyệt đối quy định của đề bài về an toàn dữ liệu kiểm thử (tuyệt đối không sử dụng hay truy cập nội dung người lớn thật), nhóm xây dựng đầy đủ hai bộ dữ liệu nộp kèm trong thư mục `/docs`: `docs/domain_categories.csv` gồm **217 tên miền** thuộc 6 nhóm nội dung và `docs/test_dataset_60.csv` gồm đúng **60 tên miền kiểm thử** phân bố theo Phụ lục đề bài (Bảng 15).

**Bảng 15: Phân bố bộ 60 tên miền kiểm thử chuẩn Phụ lục (`docs/test_dataset_60.csv`)**

| STT | Nhóm nội dung | Số lượng | Hành vi kỳ vọng | Tên miền đại diện an toàn |
| :---: | :--- | :---: | :--- | :--- |
| 1 | Giáo dục | **20** | `ALLOW` (0% dương tính giả) | `hcmus.edu.vn`, `fit.hcmus.edu.vn`, `vnuhcm.edu.vn`, `moet.gov.vn`, `wikipedia.org`, `khanacademy.org`, `coursera.org`, `edx.org`, `duolingo.com`, `mit.edu`, `geogebra.org`, `desmos.com`... |
| 2 | Giải trí phù hợp lứa tuổi | **10** | `LIMIT` / SafeSearch | `youtube.com`, `youtu.be`, `ytimg.com`, `netflix.com`, `spotify.com`, `soundcloud.com`, `zingmp3.vn`, `nhaccuatui.com`... |
| 3 | Mạng xã hội | **8** | `BLOCK` (mặc định 6–11 tuổi) | `facebook.com`, `fb.com`, `fbcdn.net`, `messenger.com`, `instagram.com`, `threads.net`, `tiktok.com`, `tiktokv.com` |
| 4 | Trò chơi trực tuyến | **7** | `LIMIT` (ngân sách nhóm) | `roblox.com`, `rbxcdn.com`, `steampowered.com`, `steamcommunity.com`, `steamstatic.com`, `epicgames.com`, `unrealengine.com` |
| 5 | Điểm cuối DoH | **5** | `NXDOMAIN` (tắt DoH) | `use-application-dns.net`, `dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, `mozilla.cloudflare-dns.com` |
| 6 | Tên miền mô phỏng cần chặn (RFC 2606 [2]) | **10** | `BLOCK` (`0.0.0.0` / `NXDOMAIN`) | `adult-test-block.example`, `gambling-test-block.example`, `violence-test-block.example`, `phishing-test-block.example`, `malware-test-block.example`, `betting-demo.test`, `casino-demo.test`, `nsfw-canary.test`, `restricted-content.test`, `darkweb-gateway.test` |
| | **Tổng cộng** | **60** | **100% tên miền công khai an toàn & chuẩn RFC 2606** | |

## 6.3. Quy trình cài đặt trên máy Windows 10/11 sạch trong 15 phút

Nhằm giúp giảng viên kiểm chứng thuận lợi trên máy Windows sạch theo đúng yêu cầu Mục 8, toàn bộ quy trình triển khai được tự động hóa thông qua bốn tệp kịch bản ở thư mục gốc và hướng dẫn chi tiết trong `README.md`:

1. **Cài đặt một chạm (`Setup-OGK.bat` – quyền Administrator):** Tự động tạo môi trường ảo `.venv`, cài toàn bộ thư viện phụ thuộc (tự chuyển SQLAlchemy sang chế độ pure-Python nếu gặp Windows Smart App Control), sinh cặp chứng chỉ CA/Server TLS 1.2+ kèm mã ghim `pin.txt`, nạp dữ liệu demo (`scripts/seed_demo.py`) và đăng ký dịch vụ `OGKAgent` với SCM Recovery.
2. **Khởi động và ghép đôi (`Start-OGK.bat`):** Khởi chạy OGK-Server tại `https://127.0.0.1:8443`, kiểm tra cổng 8443 sẵn sàng và tự mở trình duyệt vào bảng điều khiển phụ huynh. Đăng nhập bằng tài khoản demo tạo sẵn (`phuhuynh@ogk.local` / `OgkParent2026!`; trẻ xem: `be.na@ogk.local` / `OgkChild2026!`; quản trị: `admin@ogk.local` / `OgkAdmin2026!`), tạo mã ghép đôi 8 ký tự và nhập vào hộp thoại ghép đôi (hỗ trợ ghim chứng chỉ SPKI-SHA256). Sau khi ghép đôi, dịch vụ `OGKAgent` và biểu tượng `OGK-Tray UI` tự động vận hành.
3. **Dừng tạm thời hoặc Gỡ cài đặt hợp pháp:** Chạy `Stop-OGK.bat` để dừng hệ thống và khôi phục sạch DNS DHCP, Registry DoH và Windows Firewall; hoặc chạy `Uninstall-OGK.bat` (cũng có sẵn trong menu chuột phải Tray Icon) để xác thực mật khẩu phụ huynh qua `/api/v1/uninstall-verify` trước khi gỡ bỏ dịch vụ.

---

# 7. Khai báo sử dụng AI, Hạn chế tồn dư và Kết luận

## 7.1. Khai báo minh bạch việc sử dụng công cụ AI (`AI_USAGE.md`)

Nhóm tuân thủ nghiêm túc nguyên tắc trung thực học thuật: mọi hỗ trợ từ công cụ AI đều được khai báo rõ ràng theo từng hạng mục, được các thành viên đọc hiểu tường tận cơ chế mạng/hệ điều hành và kiểm chứng bằng bài kiểm thử tự động cũng như chạy thực nghiệm thật (Bảng 16).

**Bảng 16: Khai báo phạm vi sử dụng công cụ AI và quy trình kiểm chứng của nhóm**

| STT | Hạng mục / Tệp | Công cụ AI | Vai trò hỗ trợ của AI | Cách nhóm đã kiểm chứng |
| :---: | :--- | :--- | :--- | :--- |
| 1 | Backend Server, API, RBAC, Session & TOTP (`backend-server/`) | Google Gemini (Antigravity IDE), ChatGPT | Gợi ý cấu trúc FastAPI + SQLAlchemy 2.0, rà soát lỗi IDOR/CSRF/Session revocation, hỗ trợ AES-256-GCM và RFC 6238 TOTP. | Tự chạy 58 kiểm thử tự động (`test_api.py`, `test_security.py`, ...), kiểm chứng thủ công replay cookie sau logout và tấn công IDOR chéo. |
| 2 | DNS Proxy RFC 1035, Trie & ProcessGuard (`parent-app/`) | Google Gemini (Antigravity IDE), ChatGPT | Hỗ trợ tối ưu đóng gói RFC 1035 (`CNAME`+`A`, `NODATA`), rà soát thread-safety và đối phó DoH/DoT 3 lớp. | Chạy `test_tv1_infra.py` và `benchmark_dns_m4.py` (n=50, 100% chặn, 0% FP giáo dục), kiểm chứng bằng `nslookup` và Wireshark. |
| 3 | Agent Service, TrustedClock, DPAPI, Sync & Tray UI (`child-agent/`) | Google Gemini (Antigravity IDE), ChatGPT | Rà soát chống lùi giờ `time.monotonic()`, căn chỉnh struct Win64 `WTSSessionInfoEx`, ACK lệnh chống lặp và thiết kế Tray UI minh bạch. | Chạy `test_member3_core.py` và 6 kịch bản `test_e2e_integration.py` (lùi giờ 3h, idle > 5p, mất mạng, sửa bit AES-GCM, tắt Tray). |
| 4 | Kịch bản vận hành (`*.bat`, `pair_helper.py`, `uninstall_helper.py`) | Google Gemini (Antigravity IDE) | Rà soát cú pháp batch Windows, bổ sung SCM Recovery, gắn TLS Pinning khi pair và hoàn thiện luồng gỡ cài đặt hợp pháp. | Kiểm thử chạy thật trên Windows 11 x64, xác minh tự phục hồi SQLAlchemy pure-Python, khôi phục DNS/Firewall và test `/uninstall-verify`. |
| 5 | Tài liệu kỹ thuật (`PRIVACY.md`, `THREATMODEL.md`, báo cáo M1–M6) | Google Gemini (Antigravity IDE), ChatGPT | Hỗ trợ đối chiếu đặc tả đề bài, chuẩn hóa bảng OWASP ASVS 4.0 và biên tập trình bày báo cáo. | Đối chiếu từng mục với mã nguồn thực tế; toàn bộ số liệu M4 lấy trực tiếp từ kết quả chạy benchmark CSV. |

## 7.2. Hạn chế tồn dư và Hướng phát triển

Trong phạm vi triển khai thực nghiệm phòng lab, nhóm ghi nhận một số giới hạn hiện tại và hướng cải thiện như sau:

- **Hạn chế hiện tại:**
  1. Bộ giới hạn tần suất (`login_limiter`) lưu trong bộ nhớ tiến trình, phù hợp triển khai Uvicorn đơn tiến trình quy mô gia đình/lab; khi mở rộng đa tiến trình cần chuyển sang bộ nhớ chia sẻ như Redis.
  2. Giao diện Dashboard đang tải Tailwind CSS và HTMX từ CDN (cần Internet cho trình duyệt phụ huynh); muốn vận hành hoàn toàn tách mạng LAN nội bộ có thể lưu cục bộ hai tệp tĩnh vào `app/static/`.
  3. Các kỹ thuật vượt rào tầng ứng dụng hoặc tầng vật lý như tiện ích VPN chạy qua cổng HTTPS 443 tới IP lạ, trẻ có quyền Administrator, vào Safe Mode hoặc khởi động từ USB nằm ngoài phạm vi kiểm soát thuần túy của DNS Proxy ở không gian người dùng (đã phân tích rõ tại M3 và T13).
- **Hướng phát triển trong tương lai:**
  1. Nâng cấp cơ chế ký toàn vẹn chính sách từ khóa đối xứng `HMAC-SHA256` theo từng thiết bị sang **chữ ký số bất đối xứng Ed25519** (khóa riêng chỉ nằm trên máy chủ, Agent chỉ giữ khóa công khai) để đạt tính chống chối bỏ mạnh hơn.
  2. Nghiên cứu tích hợp bộ lọc **Windows Filtering Platform (WFP)** kiểm tra TLS ClientHello SNI ở tầng nhân nhằm đối phó truy cập bằng IP trực tiếp mà vẫn không cần giải mã HTTPS (MITM).
  3. Mở rộng Agent đa nền tảng cho macOS và Linux (Ubuntu) sử dụng `systemd-resolved` và tích hợp ứng dụng di động thông báo đẩy cho phụ huynh khi trẻ gửi yêu cầu xin thêm giờ.

## 7.3. Kết luận

Đồ án **OpenGuard Kids (OGK)** đã hoàn thiện một hệ thống quản lý thời gian và lọc nội dung an toàn cho trẻ em trên Windows 10/11 (x64) theo hướng minh bạch, tối thiểu dữ liệu và chống lạm dụng stalkerware. Các yêu cầu chức năng (F1–F4), bảo mật và quyền riêng tư (F5), sáu nội dung kỹ thuật hệ thống và mạng (M1–M6) cùng các tính năng mở rộng (TOTP 2FA, ngân sách nhóm ứng dụng, nhiệm vụ thưởng giờ, xuất báo cáo CSV/PDF, nhắc nghỉ mắt 20-20-20, chế độ tạm nghỉ 2 giờ và gỡ cài đặt xác thực mật khẩu phụ huynh) đều đã được cài đặt và kiểm chứng. Kết quả chạy **80/80 bài kiểm thử tự động** đạt 100% và các chỉ số đo hiệu năng M4 đều đáp ứng tốt các ngưỡng yêu cầu của đề bài.

---

# Tài liệu tham khảo

1. P. Mockapetris, *RFC 1035: Domain Names – Implementation and Specification*, Internet Engineering Task Force (IETF), Nov. 1987.
2. D. Eastlake and A. Panitz, *RFC 2606: Reserved Top Level DNS Names*, IETF, June 1999.
3. D. M'Raihi, S. Machani, M. Pei, and J. Rydell, *RFC 6238: TOTP: Time-Based One-Time Password Algorithm*, IETF, May 2011.
4. I. Fette and A. Melnikov, *RFC 6455: The WebSocket Protocol*, IETF, Dec. 2011.
5. Z. Hu, L. Zhu, J. Heidemann, A. Mankin, D. Wessels, and P. Hoffman, *RFC 7858: Specification for DNS over Transport Layer Security (DoT)*, IETF, May 2016.
6. P. Hoffman and P. McManus, *RFC 8484: DNS Queries over HTTPS (DoH)*, IETF, Oct. 2018.
7. OWASP Foundation, *OWASP Application Security Verification Standard (ASVS) 4.0.3*, 2021.
8. Chính phủ nước Cộng hòa xã hội chủ nghĩa Việt Nam, *Nghị định số 13/2023/NĐ-CP ngày 17/4/2023 về bảo vệ dữ liệu cá nhân*, Hà Nội, 2023.
9. Microsoft Learn, *Windows Service Control Manager (SCM), Service Recovery Options, Named Pipes, Windows ACL and Data Protection API (DPAPI) Documentation*, Microsoft Corporation, 2025.
10. S. Ramírez, *FastAPI Framework Documentation*; M. Bayer, *SQLAlchemy 2.0 Documentation*; SQLite Consortium, *Write-Ahead Logging (WAL) in SQLite*, 2025.
