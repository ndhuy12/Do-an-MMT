# OGK-Server — phần của Thành viên 2

Server FastAPI + SQLite (WAL) + Dashboard phụ huynh (Jinja2 + HTMX, responsive điện thoại), kèm giao thức Enrollment, WebSocket lệnh khẩn, chữ ký HMAC chính sách, Certificate Pinning (mẫu cho Agent), Audit log, tự xóa 90 ngày, script đo M4, THREATMODEL/PRIVACY và mã 4 bản vẽ.

## 1. Cấu trúc thư mục

```
ogk-server/
├─ app/
│  ├─ main.py            Khởi tạo app, cookie phiên, header bảo mật, cronjob xóa 90 ngày
│  ├─ config.py          Cấu hình; khóa bí mật tự sinh vào data/ (không hardcode)
│  ├─ db.py              SQLite WAL + busy_timeout
│  ├─ models.py          1 phụ huynh : n trẻ : m thiết bị (SQLAlchemy 2.0)
│  ├─ security.py        Argon2id/scrypt, access token, HMAC chính sách, rate limit
│  ├─ deps.py            Phiên, CSRF, RBAC chống IDOR (visible_children), xác thực thiết bị
│  ├─ services.py        Chính sách (kiểm tra/phiên bản), lệnh, audit, thống kê
│  ├─ ws_hub.py          Quản lý kết nối WebSocket của Agent
│  ├─ retention.py       Xóa dữ liệu > 90 ngày
│  ├─ routers/agent_api.py   /api/v1/*  (enroll, refresh, heartbeat, policy, events, extra-time)
│  ├─ routers/ws.py          /ws/agent
│  ├─ routers/web.py         Dashboard phụ huynh
│  └─ templates/             login, dashboard, child (lịch 7x48), audit
├─ agent_side/           Mẫu để giao cho TV1/TV3 dùng trong Agent
│  ├─ cert_pinning.py    Ghim SPKI-SHA256 cho HTTPS và WebSocket
│  └─ policy_verify.py   Kiểm chữ ký HMAC chính sách phía Agent
├─ scripts/
│  ├─ gen_cert.py        Sinh CA + chứng chỉ server + mã ghim (pin)
│  ├─ create_user.py     Tạo tài khoản parent/admin
│  └─ benchmark_m4.py    Đo p50/p95 độ trễ lệnh WebSocket, đổi chính sách, heartbeat
├─ tests/                pytest (bảo mật, chính sách, API tích hợp)
├─ docs/
│  ├─ THREATMODEL.md     STRIDE 14 mối đe dọa + 2 kịch bản bắt buộc
│  ├─ PRIVACY.md
│  ├─ diagrams/*.mmd     Mã Mermaid của 4 bản vẽ (xem mục 6)
│  └─ diagrams_png/*.png Ảnh đã dựng sẵn để xem nhanh
├─ run_server.bat / run_server.sh
└─ requirements.txt
```

## 2. Cài đặt (làm một lần)

Cần Python 3.11+ (khuyến nghị 3.12).

```bash
cd ogk-server
python -m venv .venv
.venv\Scripts\activate          # Windows      (Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
python scripts/gen_cert.py      # thêm IP LAN nếu Agent ở máy khác:  python scripts/gen_cert.py 192.168.1.10
```

`gen_cert.py` in ra **mã ghim SPKI-SHA256** (cũng lưu ở `certs/pin.txt`) — gửi mã này và file `certs/ca.crt` cho TV1/TV3 để cấu hình Agent.

## 3. Chạy Server

```bash
run_server.bat      # Windows
./run_server.sh     # Linux/Mac
```

Mở trình duyệt: **https://127.0.0.1:8443** (trình duyệt sẽ cảnh báo chứng chỉ tự ký — chọn tiếp tục, hoặc nhập `certs/ca.crt` vào danh sách tin cậy).

Chạy thử bằng HTTP khi dev (không khuyến nghị): đặt `OGK_COOKIE_SECURE=0` và chạy `python -m uvicorn app.main:app --port 8000`.

Các biến môi trường tùy chọn: `OGK_DATA_DIR`, `OGK_DB_URL`, `OGK_SECRET_KEY`, `OGK_MASTER_KEY`, `OGK_TZ_OFFSET_MIN` (mặc định 420 = UTC+7). **Không commit thư mục `data/` và `certs/server.key` lên Git** (thêm vào `.gitignore`).

## 4. Dùng thử luồng đầy đủ

1. Vào `/register` tạo tài khoản phụ huynh (mật khẩu ≥ 10 ký tự) → đăng nhập.
2. **Thêm trẻ** → vào trang trẻ → **Tạo mã ghép đôi** (8 ký tự, 10 phút, dùng 1 lần).
3. Agent (hoặc `curl`) gọi enroll:
   ```bash
   curl --cacert certs/ca.crt -X POST https://127.0.0.1:8443/api/v1/enroll \
     -H "Content-Type: application/json" \
     -d '{"code":"ABCD2345","fingerprint":"my-pc-0123456789","device_name":"PC của Na"}'
   ```
   Kết quả: `device_id`, `access_token` (15 phút), `refresh_token`, `hmac_key`, `policy_version`.
4. Chỉnh **lịch tuần 7×48** (chạm/kéo), hạn mức, nhóm nội dung, tên miền chặn → **Lưu chính sách** (phiên bản tăng, Agent online nhận thông báo `policy_changed` ngay).
5. Bấm **Khóa ngay / Mở khóa / +15 phút** — lệnh đẩy qua WebSocket.
6. Tạo **tài khoản chỉ-xem** cho con để con xem nhật ký thay đổi.

### Giao diện trang của bé (đã chia mục)
Các mục: **Tổng quan · Giờ dùng máy · Loại nội dung · Chặn web & ứng dụng · Máy của bé · Hoạt động · Cài đặt khác** (chuyển qua lại không tải lại trang; có thể mở thẳng bằng `/children/1#chan`).
- Chỉnh bằng **bấm**: mẫu nhanh (Đi học / Vừa phải / Thoải mái / Tạm khóa), chip hạn mức, nút “Chặn nhanh” cho web/app phổ biến.
- Chỉnh bằng **gõ**: chọn ngày + nhập giờ “Từ – Đến”, gõ số phút hạn mức, gõ/dán nhiều tên miền rồi Enter.
- **Kéo thả file .exe** vào khung “Ứng dụng bị chặn”: trình duyệt tự tính SHA-256 (cần mở trang bằng HTTPS hoặc localhost), nên đổi tên file vẫn bị chặn. File lối tắt `.lnk` sẽ bị từ chối kèm hướng dẫn.
- Danh sách chặn hiển thị **rút gọn 8 mục mới nhất**; bấm “Xem tất cả” để mở cửa sổ nhỏ có ô tìm kiếm và nút bỏ chặn.
- Nhật ký (`/children/{id}/audit`) viết bằng câu tiếng Việt, gom theo ngày; mã kỹ thuật và IP nằm trong “Chi tiết kỹ thuật”.

## 5. Hợp đồng API cho Agent (đưa cho TV1/TV3)

Tất cả dùng HTTPS + header `Authorization: Bearer <access_token>` (trừ enroll/refresh).

| Method & URI | Gửi | Nhận |
|---|---|---|
| `POST /api/v1/enroll` | `{code, fingerprint, device_name}` | `{device_id, child_id, access_token, refresh_token, expires_in, hmac_key, policy_version}` |
| `POST /api/v1/token/refresh` | `{refresh_token}` | token mới. Refresh cũ vẫn dùng được thêm **10 phút** (phòng Agent chưa kịp lưu token mới thì bị tắt). Lỗi 401 kèm `detail.code` = `refresh_unknown` hoặc `device_revoked` |
| `GET /api/v1/me` | — | `{device_id, child_id, child_name, device_name, latest_policy_version, server_ts}` — Agent gọi lúc khởi động để biết còn được ghép đôi không |
| `POST /api/v1/heartbeat` (mỗi 60 s) | `{policy_version, used_sec_today, agent_ts, monotonic_ms, status}` | `{server_ts, clock_skew_sec, clock_suspect, latest_policy_version, commands[]}` |
| `GET /api/v1/policy` | — | `{policy:{…}, signature, alg:"HMAC-SHA256"}` |
| `POST /api/v1/events` | `{batch_id, events:[{ts,type,subject,duration_sec,policy_id,idempotency_key}]}` (≤ 500) | `{accepted, duplicates}` |
| `POST /api/v1/extra-time-requests` | `{minutes(1–60), reason}` | `{request_id, status}` |
| `WSS /ws/agent` | header Bearer (hoặc `?token=`) | `{type:"command",cmd,cmd_id,minutes}` · `{type:"policy_changed",version}` · Agent trả `{type:"ack",cmd_id}` |

- `type` của sự kiện: `app_start, app_stop, domain_query, blocked_app, blocked_domain, screen_time, lock, unlock, clock_tamper, tray_hidden, agent_stop`.
- Biểu đồ 7 ngày lấy `max(` tổng `used_sec_today` trong heartbeat, tổng `screen_time` `)` mỗi ngày — nên chỉ cần Agent gửi heartbeat là biểu đồ có số liệu; Top ứng dụng dùng `app_stop`; Top tên miền đếm `domain_query`.
- `idempotency_key`: UUID sinh **một lần lúc ghi vào hàng đợi**, gửi lại lô nhiều lần vẫn không bị cộng trùng.
- Kiểm chữ ký: dùng `agent_side/policy_verify.py`. Ghim chứng chỉ: `agent_side/cert_pinning.py`.
- Chính sách có thêm `auto_close` (bool) và `warn_sec` (0–600): khi `true`, hết giờ / ngoài lịch / mở app bị chặn thì Agent **tự đóng app** sau khi báo bé `warn_sec` giây. Chính sách cũ thiếu 2 trường này thì coi như `auto_close=true, warn_sec=60`. Việc đóng app do Agent thực hiện (`ProcessGuard`), Server chỉ lưu cài đặt.
- Lệnh `wipe_data` = xóa sạch cache cục bộ; `add_time` = cộng `minutes`.

## 6. Bản vẽ: nhập mã Mermaid vào draw.io

File trong `docs/diagrams/`:

| File | Bản vẽ báo cáo |
|---|---|
| `01_kien_truc_trust_boundaries.mmd` | Bản vẽ 1 — kiến trúc & trust boundaries |
| `02a…02d_sequence_*.mmd` | Bản vẽ 2 — 4 sequence diagrams (enrollment, heartbeat+policy, WebSocket, offline sync) |
| `03_dns_proxy_packet_flow.mmd` | Bản vẽ 3 — luồng DNS (khung khởi đầu cho TV1) |
| `04a_cau_truc_ban_tin.mmd`, `04b_state_…mmd` | Bản vẽ 4 — cấu trúc bản tin + máy trạng thái (khung khởi đầu cho TV3) |

Cách làm: mở draw.io → menu **Arrange → Insert → Advanced → Mermaid** → dán nội dung file `.mmd` → Insert → chỉnh màu/ký hiệu → lưu `.drawio` vào Git → **File → Export as → PDF/PNG**. Ảnh dựng sẵn ở `docs/diagrams_png/` chỉ để xem nhanh.

## 7. Kiểm thử

```bash
pytest -q                    # toàn bộ (cần đã pip install -r requirements.txt)
pytest tests/test_security.py -q
```

Gồm: băm mật khẩu, token (hết hạn/giả mạo), HMAC chính sách, khóa tạm sau 5 lần sai, rate limit, CSRF, **IDOR** (phụ huynh B không đụng được dữ liệu của A), child_view chỉ-đọc, mã ghép dùng 1 lần, **idempotency** (gửi lại lô không cộng trùng), phát hiện lệch đồng hồ, thu hồi thiết bị, WebSocket lệnh khẩn < 5 s, xóa dữ liệu + retention 90 ngày.

## 8. Đo hiệu năng M4 (độ trễ, p50/p95)

Server đang chạy, mở terminal khác:

```bash
python scripts/benchmark_m4.py --base https://127.0.0.1:8443 --ca certs/ca.crt -n 40
```

In bảng p50/p95/max và lưu `benchmark_results.csv`. Chụp bảng này đưa vào báo cáo M4. Đo CPU/RAM của tiến trình uvicorn bằng Task Manager hoặc `psutil` trong lúc chạy. (DNS p50/p95 là của TV1.)

## 9. Dùng AI để rà soát phần của bạn (từ tài liệu phân công)

- **Pentest IDOR/race:** dán `app/deps.py`, `app/routers/web.py`, `app/routers/agent_api.py` cho AI với prompt: *"Đóng vai chuyên gia pentest, tìm endpoint nào quên lọc theo parent_id (IDOR) hoặc có nguy cơ 'database is locked' khi nhiều Agent đẩy sự kiện đồng thời."*
- **STRIDE chéo:** dán `01_kien_truc_trust_boundaries.mmd` cùng Prompt 3 trong tài liệu để đối chiếu với `THREATMODEL.md`.

## 10. Giới hạn đã biết (nên nói trung thực trong báo cáo)

- Rate-limit lưu trong bộ nhớ: chỉ đúng khi chạy **một tiến trình** uvicorn.
- HMAC dùng khóa riêng từng thiết bị (khớp yêu cầu đề); nâng cấp lên chữ ký số Ed25519 được nêu trong `THREATMODEL.md` §6.
- Tailwind/HTMX nạp từ CDN: trình duyệt phụ huynh cần Internet. Muốn chạy offline hoàn toàn, tải hai file về thư mục `app/static` và đổi thẻ `<script>` trong `base.html`.
- Trẻ có quyền Administrator/SYSTEM thì không phần mềm nào chặn tuyệt đối (xem T13).

## 11. Vì sao máy con từng đòi nhập lại mã, và cách tránh

Server **không** có chỗ nào tự bắt ghép đôi lại; chỉ khi phụ huynh bấm gỡ máy thì refresh token mới bị thu hồi. Nên lỗi nằm ở **Agent** (thường là: chỉ lưu `access_token` 15 phút, lưu refresh token xoay vòng không kịp, hoặc coi mất mạng/lỗi 5xx là "chưa ghép đôi"). Server đã làm thêm 3 việc để chịu lỗi:

1. Refresh token cũ còn dùng được 10 phút sau khi xoay.
2. `/enroll` với cùng `fingerprint` + cùng bé thì **dùng lại đúng thiết bị cũ** (giữ `device_id`, lịch sử); phụ huynh không phải xóa máy cũ.
3. `GET /api/v1/me` và mã lỗi rõ ràng (`refresh_unknown`, `device_revoked`).

Phía Agent hãy dùng `agent_side/ogk_client.py` (đã có test `tests/test_agent_session.py`): lưu `{device_id, refresh_token, hmac_key}` ngay sau khi ghép đôi (ghi nguyên tử, mã hóa DPAPI), lưu token mới **trước** khi dùng, chỉ đòi mã khi gặp `refresh_unknown`/`device_revoked`, và dùng `fingerprint` ổn định (vd `MachineGuid`). Nếu Agent chạy dưới tài khoản SYSTEM (service) nhưng giao diện đọc file ở thư mục của người dùng thì sẽ không thấy thông tin — hãy lưu ở `C:\ProgramData\OGK\`.
