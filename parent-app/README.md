# OGK Infrastructure (`ogk_infra`) — DNS Proxy, ProcessGuard & DNS Lock

Thư mục này chứa hạ tầng mạng và kiểm soát tiến trình cấp hệ thống được nhúng trực tiếp vào `OGKAgent`:

- `ogk_infra/domain_trie.py`: Cấu trúc `ReverseDomainTrie` độ phức tạp O(k) theo số nhãn tên miền, bộ **217 tên miền** phân loại 6 nhóm, bộ **60 tên miền** Phụ lục, danh sách DoH canary/endpoint, ánh xạ SafeSearch và chuẩn hóa tên miền cấp hai (`extract_second_level_domain`).
- `ogk_infra/dns_proxy.py`: UDP RFC 1035 DNS Proxy tại `127.0.0.1:53` & `[::1]:53` (`SO_EXCLUSIVEADDRUSE`), chặn tên miền + toàn bộ tên miền con, cưỡng chế SafeSearch (`CNAME` + `A`, NODATA cho `AAAA`/`HTTPS`/`SVCB`), trả `NXDOMAIN` cho DoH Canary/Endpoint, hỗ trợ giới hạn ngân sách theo nhóm.
- `ogk_infra/dns_lock.py`: Khóa cấu hình DNS Windows về `127.0.0.1`/`::1`, tắt DoH trên Chrome/Edge/Brave/Firefox qua Group Policy Registry, chặn tường lửa DoT (`TCP 853`) và IP DoH phổ biến (`TCP 443`), khôi phục nguyên trạng khi dừng.
- `ogk_infra/process_guard.py`: Quét tiến trình thời gian thực bằng `psutil`, đối chiếu tên tiến trình kết hợp mã băm `SHA-256` (có cache theo `(path, mtime, size)`), hỗ trợ danh sách cho phép (allowlist), danh sách chặn (blocklist) và ngân sách theo nhóm ứng dụng.
- `ogk_infra/engine.py`: Facade `InfraEngine` thống nhất cho `OGKAgent`.

Xem chi tiết hợp đồng tích hợp tại [`INTEGRATION_CONTRACT.md`](INTEGRATION_CONTRACT.md).

## Kiểm thử & Đo hiệu năng M4
```powershell
set PYTHONPATH=.
python -m pytest tests/test_tv1_infra.py -v
python scripts/benchmark_dns_m4.py
```
