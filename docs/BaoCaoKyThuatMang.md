# Báo cáo kỹ thuật hệ thống và mạng — Phụ lục M1 đến M6

> Đồ án môn Mạng Máy Tính: **OpenGuard Kids** — Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM.

---

## M1. Sơ đồ luồng gói tin khi trẻ mở trang web bị chặn

### 1.1. Đường đi đầy đủ của gói tin

Khi trẻ truy cập một trang web bị chặn như `facebook.com` hoặc `play.roblox.com`, gói tin đi qua năm bước tuần tự:
1. Trình duyệt gọi hàm phân giải tên miền hệ thống `getaddrinfo()` do tính năng DoH của trình duyệt đã bị tắt qua Group Policy Registry và DNS Canary.
2. Dịch vụ Windows DNS Stub Resolver `dnscache` gửi gói truy vấn UDP chuẩn RFC 1035 tới `127.0.0.1:53` hoặc `[::1]:53` đã bị `OGK-DNSLock` khóa cứng.
3. Mô-đun `LocalDNSProxy` trong `parent-app/ogk_infra/dns_proxy.py` giải mã 12 byte tiêu đề và phần Question, kiểm tra trạng thái `AntiStalkerwareWatchdog` cùng chế độ tạm nghỉ 2 giờ.
4. Nếu đang giám sát, bộ lọc kiểm tra theo bốn lớp ưu tiên trong thời gian O(k):
   - **Lớp 1 — Chặn DoH:** trả `NXDOMAIN` với `RCODE=3` và `Flags=0x8183` cho tên miền Canary như `use-application-dns.net`, `_dns.resolver.arpa` và 21 điểm cuối DoH.
   - **Lớp 2 — Tra cứu `ReverseDomainTrie`:** khớp bảng 217 tên miền, danh sách chặn tùy chỉnh, lịch tuần 7×48 và ngân sách nhóm. Khi chặn, trả `0.0.0.0` với `TTL=10s` cho bản ghi `A` và trả `NXDOMAIN` cho `AAAA` và `HTTPS`.
   - **Lớp 3 — Cưỡng chế SafeSearch:** với Google, Bing, DuckDuckGo và YouTube, trả `CNAME` kèm `A` cho truy vấn `A`, trả `CNAME` cho truy vấn `CNAME` và trả `NODATA` cho `AAAA`, `HTTPS`, `SVCB`.
   - **Lớp 4 — Cho phép:** chuyển tiếp gói UDP ra DNS ngược dòng `8.8.8.8:53` hoặc `1.1.1.1:53` và ghi sự kiện `domain_query` đã rút gọn tên miền cấp hai.
5. Ngay khi chặn, hệ thống ghi `blocked_domain` vào SQLite Outbox kèm `idempotency_key` và gửi thông báo qua Named Pipe IPC mở khung giải thích lý do trên giao diện khay hệ thống.

Sơ đồ luồng gói tin: [`diagrams_png/03_dns_proxy_packet_flow.png`](../backend-server/ogk-server/docs/diagrams_png/03_dns_proxy_packet_flow.png)

### 1.2. Cấu trúc gói tin RFC 1035 và kiểm chứng Wireshark

| Phần gói tin | Trường 1 | Trường 2 | Trường 3 | Trường 4 |
|---|---|---|---|---|
| Header 12 byte | `TXID` 2B: `0x0002` | `Flags` 2B: `0x8180` | `QDCOUNT` 2B: `1` | `ANCOUNT` 2B: `1` |
| Header và Question | `NSCOUNT` 2B: `0` | `ARCOUNT` 2B: `0` | `QNAME`: `\x08facebook\x03com\x00` | — |
| Question và Answer | `QTYPE` 2B: `1` kiểu A | `QCLASS` 2B: `1` kiểu IN | `Name Ptr`: `0xC00C` | `TYPE: 1`, `CLASS: 1` |
| Dữ liệu Answer | `TTL` 4B: `0x0000000a` — 10 giây | `RDLENGTH` 2B: `4` | `RDATA` 4B: **`0.0.0.0`** | — |

Ảnh bắt gói tin thực tế trên `Npcap Loopback Adapter` với bộ lọc `dns`: [`images/wireshark_dns.png`](images/wireshark_dns.png) — ghi nhận thực tế `Standard query response 0x0002 A facebook.com A 0.0.0.0` với `Flags: 0x8180`, `TTL: 10s`, thời gian phản hồi `1.109 ms`, `AAAA facebook.com → No such name`, cùng SafeSearch `www.bing.com → CNAME strict.bing.com A 204.79.197.220`.

Các lệnh kiểm chứng nhanh bằng `nslookup`:
```powershell
nslookup facebook.com. 127.0.0.1
nslookup use-application-dns.net. 127.0.0.1
nslookup www.google.com. 127.0.0.1
nslookup -type=CNAME www.google.com. 127.0.0.1
```

---

## M2. So sánh bốn phương án chặn website theo năm tiêu chí

| Tiêu chí | 1. Tệp `hosts` | 2. DNS Proxy cục bộ — Phương án chọn | 3. Proxy HTTP/HTTPS giải mã TLS | 4. Bộ lọc WFP tầng nhân |
|---|---|---|---|---|
| **1. Độ chính xác** | Thấp; chỉ khớp hostname tĩnh, không hỗ trợ wildcard tên miền con | **Cao**; `ReverseDomainTrie` O(k) khớp miền gốc và mọi miền con, hỗ trợ SafeSearch và 6 nhóm nội dung | Rất cao; lọc đến từng đường dẫn URL và nội dung HTML | Cao ở tầng IP, cổng và tiến trình; lọc tên miền cần đọc SNI và DNS ở tầng nhân |
| **2. Khả năng chặn HTTPS** | Có, chặn ở bước phân giải tên miền | **Có hoàn toàn**, chặn trước khi thiết lập TCP, TLS hoặc QUIC mà không giải mã HTTPS | Có nhưng buộc cài Root CA giả để giải mã TLS, xâm phạm riêng tư và dễ hỏng HSTS | Có, chặn theo IP, cổng hoặc đọc TLS ClientHello SNI mà không giải mã nội dung |
| **3. Chi phí hiện thực** | Rất thấp, chỉ chỉnh tệp văn bản hệ thống | **Thấp đến trung bình**; thuần Python UDP RFC 1035 khoảng 400 dòng, dễ bảo trì và kiểm thử | Cao; xử lý chứng chỉ động, HTTP/2, QUIC và dễ gây lỗi ứng dụng học trực tuyến | Rất cao; viết driver C/C++ WDK, cần chứng chỉ EV Code Signing của Microsoft và rủi ro lỗi màn hình xanh |
| **4. Khả năng bị vượt** | Rất dễ vượt bằng DoH, đổi miền con hoặc proxy | Trung bình; được gia cố bằng khóa DNS 5 giây, tắt DoH qua Policy, chặn Canary và tường lửa chặn DoT 853 cùng IP DoH 443 | Trung bình; ứng dụng bỏ qua proxy hệ thống hoặc dùng QUIC UDP/443 vẫn vượt qua | Rất khó vượt ở tầng mạng trừ khi có quyền quản trị viên hoặc vào Safe Mode |
| **5. Ảnh hưởng hiệu năng** | Thấp, nhưng tệp trên 10.000 dòng làm chậm dịch vụ `Dnscache` | **Rất thấp**; chỉ xử lý gói DNS khoảng 100 byte với độ trễ khoảng 1,1 ms, không chạm luồng dữ liệu video | Cao; toàn bộ băng thông video và tải tệp phải giải mã rồi mã hóa lại | Rất thấp về độ trễ, nhưng lỗi tầng nhân ảnh hưởng ổn định toàn hệ điều hành |

**Lý do chọn DNS Proxy cục bộ tại `127.0.0.1:53`:** giữ nguyên cam kết quyền riêng tư khi không giải mã lưu lượng HTTPS cá nhân, chỉ cộng thêm khoảng 1,1 ms lúc phân giải DNS mà không ảnh hưởng băng thông học trực tuyến, đồng thời đáp ứng đầy đủ chặn wildcard, SafeSearch và đối phó DoH/DoT.

---

## M3. Phân tích chín kỹ thuật vượt rào

| # | Kỹ thuật vượt rào | Cách trẻ thực hiện | Kết quả thử nghiệm thực tế | Đối phó đã triển khai hoặc giới hạn chấp nhận |
|---|---|---|---|---|
| 1 | **Đổi DNS thủ công** | Đổi IPv4/IPv6 DNS card mạng sang `8.8.8.8` hoặc `1.1.1.1` | Tài khoản chuẩn bị Windows chặn chỉnh sửa. Khi thử đổi bằng quyền cao, `OGK-DNSLock` tự ép lại về `127.0.0.1` và `::1` sau tối đa 5 giây | Vòng lặp `lock_dns_to_localhost()` trong `dns_lock.py` kết hợp tách tài khoản chuẩn cho trẻ |
| 2 | **DNS-over-HTTPS** | Bật Secure DNS trên Chrome, Edge, Brave hoặc Firefox qua cổng 443 | Trước khi bật đối phó, trình duyệt lách qua `dns.google`. Sau khi kích hoạt ba lớp đối phó, trình duyệt tắt Secure DNS và 100% truy vấn quay về `127.0.0.1:53` | Trả `NXDOMAIN` cho Canary và 21 endpoint DoH, tắt DoH qua Group Policy Registry và chặn IP DoH bằng Windows Firewall |
| 3 | **DNS-over-TLS** | Cấu hình DNS mã hóa chuẩn RFC 7858 qua cổng TCP 853 | Kết nối ra cổng 853 bị tường lửa thả gói ngay lập tức, buộc quay về DNS hệ thống `127.0.0.1:53` | Quy tắc tường lửa outbound `OGK_Block_DoT_853` trong `dns_lock.py` |
| 4 | **VPN và Proxy công cộng** | Cài ứng dụng VPN hoặc tiện ích mở rộng VPN trên trình duyệt | Ứng dụng VPN nằm trong danh sách chặn bị `ProcessGuard` đóng ngay theo tên và SHA-256; tiện ích trình duyệt nối cổng 443 tới máy chủ lạ có thể vượt lọc DNS | Chặn tên miền VPN phổ biến và tệp cài đặt theo SHA-256; quản lý tiện ích trình duyệt sâu nằm ngoài phạm vi DNS Proxy |
| 5 | **Truy cập thẳng bằng địa chỉ IP** | Gõ trực tiếp IP như `https://157.240.x.x` bỏ qua DNS | Dịch vụ lớn báo lỗi TLS SNI khi vào bằng IP trần, nhưng máy chủ IP tĩnh đơn lẻ vẫn nối được | Chấp nhận giới hạn ở tầng DNS vì chặn IP diện rộng gây chặn nhầm dịch vụ dùng chung CDN; chỉ chặn IP chọn lọc cho máy chủ DoH |
| 6 | **Đổi tên tệp `.exe`** | Sao chép tệp game hoặc `notepad.exe` sang tên khác như `bai_tap_toan.exe` | `ProcessGuard` đối chiếu mã băm SHA-256 có bộ đệm, nhận diện chính xác 100%, đóng tiến trình và hiện hộp thoại giải thích | So khớp SHA-256 tại `process_guard.py` kèm công cụ kéo-thả tính SHA-256 trên Dashboard |
| 7 | **Đóng tiến trình Agent** | Mở Task Manager hoặc chạy `taskkill` để tắt `OGKAgent` | Tài khoản chuẩn nhận lỗi từ chối quyền. Khi thử dừng bằng quyền quản trị, Windows SCM tự bật lại sau 5 giây | Dịch vụ Windows `LocalSystem` kết hợp SCM Recovery cấu hình trong `Setup-OGK.bat` |
| 8 | **Chỉnh lùi đồng hồ hoặc khởi động lại máy** | Lùi giờ Windows 3 giờ để kéo dài hạn mức hoặc reboot xóa bộ đếm | Lùi 3 giờ: `TrustedClock` giữ nguyên hạn mức, ghi `clock_tamper` và `clock.skew`. Reboot máy: `cache:daily_usage` khôi phục nguyên trạng | Dùng `time.monotonic()`, neo giờ máy chủ và lưu bộ đệm mã hóa AES-GCM mỗi 10 giây |
| 9 | **Safe Mode, Boot USB hoặc tài khoản khác** | Vào Safe Mode, khởi động Linux từ USB hoặc đăng nhập tài khoản quản trị khác | Dịch vụ không chạy ngoài hệ điều hành chính; trên Dashboard thiết bị chuyển ngoại tuyến và thể hiện gián đoạn `last_seen` | Giới hạn vật lý vốn có của phần mềm tầng hệ điều hành; khuyến nghị đặt mật khẩu UEFI, khóa USB Boot và bật BitLocker |

---

## M4. Đo hiệu năng hệ thống

### 4.1. Phương pháp và môi trường đo
- Môi trường thử nghiệm: Windows 11 64-bit, Python 3.14, SQLite WAL, Uvicorn TLS 1.2+ chứng chỉ ECDSA P-256, dùng bộ đếm `time.perf_counter()`.
- **DNS Proxy:** chạy `parent-app/scripts/benchmark_dns_m4.py` với `n = 50` mẫu cho ba kịch bản `dns_block_50`, `dns_doh_canary_50`, `dns_safesearch_50` và xuất dữ liệu ra `parent-app/dns_benchmark_m4.csv`.
- **Server và WebSocket:** chạy `backend-server/ogk-server/scripts/benchmark_m4.py -n 40` đo toàn trình qua HTTPS/WSS cho `ws_command`, `policy_apply` và `heartbeat_api`, lưu tại `backend-server/ogk-server/benchmark_results.csv`.
- **RAM và CPU:** đo Working Set qua Win32 API `GetProcessMemoryInfo` lúc rảnh, lúc cao điểm 120 yêu cầu liên tiếp và trạng thái ổn định sau tải.

### 4.2. Độ chính xác và độ trễ DNS Proxy cục bộ

- Bảng phân loại tĩnh gồm **217 tên miền** thuộc 6 nhóm.
- Tỷ lệ chặn trên 50 tên miền kiểm thử kèm tên miền con đạt **50/50**, tức **100,0%**.
- Tỷ lệ dương tính giả trên 20 tên miền giáo dục đạt **0/20**, tức **0,0%**.

| Kịch bản đo DNS Proxy | n | p50 (ms) | p95 (ms) | Max (ms) | Mean (ms) | Đánh giá |
|---|---:|---:|---:|---:|---:|---|
| `dns_block_50` — Chặn 50 miền và miền con về `0.0.0.0` | 50 | **1,101** | **1,441** | 2,298 | 1,148 | Dưới 2 ms |
| `dns_doh_canary_50` — Chặn DoH Canary trả `NXDOMAIN` | 50 | **1,047** | **1,412** | 1,669 | 1,082 | Dưới 2 ms |
| `dns_safesearch_50` — SafeSearch trả `CNAME` và `A` | 50 | **1,120** | **1,294** | 1,748 | 1,065 | Dưới 2 ms |

Với tên miền hợp lệ chuyển tiếp ra DNS ngược dòng có thời gian khứ hồi mạng 15 đến 35 ms, chi phí xử lý của `LocalDNSProxy` chỉ cộng thêm khoảng **1,1 ms** ở mức p50.

### 4.3. Độ trễ lệnh WebSocket, áp dụng chính sách và Heartbeat

| Phép đo toàn trình | n | p50 (ms) | p95 (ms) | Max (ms) | Mean (ms) | Ngưỡng đề bài | Kết quả |
|---|---:|---:|---:|---:|---:|---|---|
| `ws_command` — Lệnh khẩn WebSocket và nhận ACK | 40 | **71,65** | **83,97** | 110,23 | 72,46 | Dưới 5.000 ms | **Đạt** |
| `policy_apply` — Lưu, đẩy WS, tải và kiểm HMAC | 40 | **120,19** | **148,31** | 158,21 | 123,33 | Dưới 60.000 ms | **Đạt** |
| `heartbeat_api` — Nhịp tim và ghi SQLite WAL | 40 | **65,08** | **75,59** | 80,44 | 64,71 | Chu kỳ 60 giây | **Đạt** |

### 4.4. Tài nguyên RAM, CPU và tổng kết kiểm thử
- **RAM của OGK-Server:** lúc rảnh **96,4 MB**, cao điểm 120 yêu cầu TLS/WebSocket/Argon2id đạt **165,0 MB**, ổn định lại ở **104,0 MB** sau tải.
- **CPU của `ProcessGuard`:** nhờ bộ đệm SHA-256 theo `(exe_path, st_mtime, st_size)`, tải CPU nền duy trì dưới 1% trong quá trình hoạt động bình thường.
- **Kết quả kiểm thử tự động `python run_all_tests.py`:** **80/80 PASS** gồm 58 kiểm thử Server, 9 kiểm thử Child-Agent, 7 kiểm thử Hạ tầng và 6 kịch bản tích hợp đầu cuối. Ảnh chụp kết quả chạy: [`images/test_results.png`](images/test_results.png).

---

## M5. Khả năng chịu lỗi trên ba kịch bản sự cố

Sơ đồ máy trạng thái: [`diagrams_png/04b_state_offline_online_monotonic.png`](../backend-server/ogk-server/docs/diagrams_png/04b_state_offline_online_monotonic.png)

| Kịch bản sự cố | Hành vi mong đợi | Hành vi thực tế đã hiện thực và kiểm chứng | Thời gian phục hồi |
|---|---|---|---|
| **1. Mất mạng Internet hoặc LAN** | Agent không văng lỗi, không đòi ghép đôi lại; duy trì chính sách đệm, đếm giờ và gom sự kiện; khi có mạng đồng bộ lô không cộng trùng | `SyncWorker` bắt lỗi mạng, giữ nguyên thông tin trong DPAPI và dùng backoff có jitter từ 5 đến 300 giây. Mọi sự kiện lưu vào `event_outbox` kèm `idempotency_key` UUID; khi có mạng, `ON CONFLICT DO NOTHING` đảm bảo không cộng trùng | **5–15 giây** sau khi có mạng |
| **2. Máy chủ ngừng hoặc khởi động lại** | Không mất trạng thái ghép đôi; WebSocket tự nối lại; chính sách đệm tiếp tục có hiệu lực theo cơ chế Fail-Closed sau 7 ngày | Vòng lặp `_run_ws_loop` tự kết nối lại sau 5 giây; lỗi 5xx hay hết thời gian chờ không xóa token; refresh token cũ có cửa sổ ân hạn 10 phút khi tắt máy đúng lúc xoay token | **Tối đa 5 giây** cho kênh WebSocket |
| **3. Agent bị dừng đột ngột** | Windows SCM tự khởi động lại dịch vụ; không mất thời lượng đã dùng trong ngày; cổng DNS 53 ổn định | `Setup-OGK.bat` cấu hình `sc failure OGKAgent actions= restart/5000/...` và `failureflag 1`. Khi bật lại, `main_service.py` khôi phục `cache:daily_usage` và `cache:policy` từ SQLite mã hóa DPAPI; cờ `SO_EXCLUSIVEADDRUSE` tránh xung đột cổng 53 | **5–7 giây** |

**Bảo vệ lựa chọn Fail-Closed sau 7 ngày ngoại tuyến:** Không chọn Fail-Open vì trẻ chỉ cần ngắt mạng đủ N ngày là vô hiệu hóa hoàn toàn quy tắc; cũng không khóa trắng toàn bộ máy vì trẻ vẫn cần làm bài tập ngoại tuyến khi gia đình đi xa. Duy trì nguyên bản chính sách đã ký HMAC gần nhất kết hợp cảnh báo đồng bộ vừa chống vượt rào vừa hợp lý trong thực tế.

---

## M6. Đồng bộ thời gian và chống chỉnh đồng hồ

1. **Tích lũy thời lượng bằng đồng hồ đơn điệu:** Khoảng thời gian giữa hai chu kỳ đo bằng `elapsed = now_mono - prev_mono` từ `time.monotonic()`, không bị tác động bởi lệnh đổi giờ hệ thống Windows. Mỗi bước nhảy bị giới hạn tối đa `10,0` giây để không cộng nhầm thời gian máy ngủ.
2. **Neo thời gian theo đồng hồ máy chủ:** Mỗi nhịp tim 60 giây, Agent gửi `agent_ts` và `monotonic_ms` rồi nhận `server_ts` từ máy chủ, cập nhật neo `t_trusted = t_anchor_server + (m_now - m_anchor)`. Nhờ đó ma trận lịch 7×48 và mốc chuyển ngày vẫn tính theo giờ chuẩn của máy chủ ngay cả khi đồng hồ Windows bị chỉnh lùi 3 giờ.
3. **Hai ngưỡng cảnh báo và ghi nhận kiểm toán:**
   - **Phía Agent:** chênh lệch cục bộ giữa đồng hồ tường và đồng hồ đơn điệu vượt **60 giây** sẽ phát hiện ngay trong 1 giây, giữ nguyên hạn mức và ghi sự kiện `clock_tamper`.
   - **Phía Server:** độ lệch giữa đồng hồ Agent và máy chủ vượt **120 giây** sẽ bật cờ `clock_suspect = true` và ghi `clock.skew` vào `audit_log`.
4. **Kiểm chứng tự động:** Đã xác minh qua `test_clock_rollback_3_hours_does_not_increase_quota` và `test_heartbeat_detects_clock_skew`.
