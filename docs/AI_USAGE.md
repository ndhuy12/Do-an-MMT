# Khai báo sử dụng công cụ AI — OpenGuard Kids

Nhóm khai báo minh bạch phạm vi tham khảo công cụ AI trong quá trình xây dựng đồ án OpenGuard Kids. Mọi mã nguồn, cấu hình và tài liệu đều được các thành viên đọc hiểu, chỉnh sửa, kiểm thử tự động và chạy kiểm chứng trực tiếp trước khi nộp.

---

## 1. Bảng khai báo chi tiết theo hạng mục

| STT | Hạng mục và vị trí tệp | Công cụ AI | Vai trò hỗ trợ | Cách nhóm đã kiểm chứng |
|---|---|---|---|---|
| 1 | Máy chủ, REST/WebSocket API, RBAC, phiên đăng nhập, TOTP và Dashboard web tại `backend-server/ogk-server/` | Google Gemini trên Antigravity IDE, ChatGPT | Gợi ý cấu trúc FastAPI và SQLAlchemy 2.0, rà soát lỗi IDOR, CSRF, hủy phiên, hỗ trợ AES-256-GCM, RFC 6238 TOTP, đồng hồ chọn giờ 24 giờ và đồng bộ bộ nhận diện logo | Tự chạy 58 bài kiểm thử tự động trong `backend-server/ogk-server/tests/`, thử thủ công phát lại cookie sau đăng xuất, kiểm tra truy cập chéo IDOR và kiểm tra trực tiếp trên trình duyệt |
| 2 | Hạ tầng DNS Proxy RFC 1035, Reverse-Domain Trie và ProcessGuard tại `parent-app/ogk_infra/` | Google Gemini trên Antigravity IDE, ChatGPT | Hỗ trợ tối ưu đóng gói gói tin UDP RFC 1035 cho `CNAME`, `A`, `NODATA`, `NXDOMAIN`, rà soát an toàn đa luồng và đối phó DoH/DoT ba lớp | Chạy 7 bài kiểm thử trong `test_tv1_infra.py`, chạy `benchmark_dns_m4.py` 50 mẫu đạt 100% chặn và 0% dương tính giả giáo dục, kiểm chứng trực tiếp bằng `nslookup` và Wireshark |
| 3 | Dịch vụ Agent, TrustedClock, DPAPI/AES-GCM, Outbox và Tray UI tại `child-agent/src/` | Google Gemini trên Antigravity IDE, ChatGPT | Rà soát cơ chế chống lùi giờ `time.monotonic()`, căn chỉnh cấu trúc Win64 `WTSINFOEXW`, chống lặp lệnh Heartbeat và tinh gọn giao diện cục bộ cho trẻ | Chạy 9 bài kiểm thử trong `test_member3_core.py` và 6 kịch bản tích hợp `tests/test_e2e_integration.py` cho lùi giờ 3 giờ, nhàn rỗi quá 5 phút, mất mạng, đảo bit AES-GCM và ẩn khay hệ thống |
| 4 | Kịch bản vận hành `Setup-OGK.bat`, `Start-OGK.bat`, `Stop-OGK.bat`, `Uninstall-OGK.bat`, `pair_helper.py`, `uninstall_helper.py` | Google Gemini trên Antigravity IDE | Rà soát cú pháp batch Windows trên đường dẫn có dấu cách/ngoặc, bổ sung SCM Recovery, ghim TLS khi ghép đôi và luồng gỡ cài đặt xác thực mật khẩu phụ huynh | Chạy thử thực tế trên Windows 11 64-bit trên nhiều máy, kiểm tra chế độ thuần Python SQLAlchemy, khôi phục DNS và tường lửa, kiểm thử `/api/v1/uninstall-verify` |
| 5 | Tài liệu kỹ thuật `PRIVACY.md`, `THREATMODEL.md`, `BaoCaoKyThuatMang.md`, `BaoCao_OGK.tex`, `README.md` | Google Gemini trên Antigravity IDE, ChatGPT | Đối chiếu chéo với yêu cầu đặc tả, chuẩn hóa bảng OWASP ASVS 4.0, biên soạn phiên bản quyền riêng tư cho trẻ và định dạng LaTeX | Đối chiếu từng phần với mã nguồn thật; toàn bộ số liệu hiệu năng M4 lấy trực tiếp từ kết quả chạy benchmark CSV |

---

## 2. Nguyên tắc kiểm chứng của nhóm
1. **Hiểu rõ toàn bộ mã nguồn:** Thành viên phụ trách từng phân hệ trực tiếp nắm cơ chế mạng, giao thức và hệ điều hành để phục vụ vấn đáp cá nhân.
2. **Kiểm chứng thực nghiệm:** Toàn bộ 80 bài kiểm thử tự động trong `run_all_tests.py` đều đạt 100%, cùng bằng chứng bắt gói tin Wireshark thực tế trên loopback `127.0.0.1:53`.
3. **An toàn dữ liệu kiểm thử:** Toàn bộ 217 tên miền phân loại và 60 tên miền kiểm thử đều là tên miền công khai an toàn hoặc tên miền mô phỏng chuẩn RFC 2606.
