"""Đo độ trễ M4: từ lúc phụ huynh thao tác trên Server đến lúc Agent (giả lập) ghi nhận.

  (A) Lệnh khẩn WebSocket:  POST /children/{id}/command  ->  Agent nhận message qua WS
  (B) Đổi chính sách:       POST /children/{id}/policy    ->  Agent nhận 'policy_changed',
                            GET /api/v1/policy, kiểm HMAC, thấy version mới
  (C) Độ trễ API:           GET /api/v1/heartbeat-like (POST /heartbeat) tách riêng

Chạy (Server đang chạy HTTPS):
   python scripts/benchmark_m4.py --base https://127.0.0.1:8443 --ca certs/ca.crt -n 40
Kết quả: bảng p50/p95/max in ra màn hình + file benchmark_results.csv (đưa vào báo cáo M4).
Cần: pip install httpx websockets
"""
import argparse
import asyncio
import csv
import json
import re
import secrets
import ssl
import statistics
import sys
import time
from pathlib import Path

import httpx
import websockets

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent_side.policy_verify import verify_policy_response  # noqa: E402


def pct(data, p):
    data = sorted(data)
    k = (len(data) - 1) * p / 100
    f, c = int(k), min(int(k) + 1, len(data) - 1)
    return data[f] + (data[c] - data[f]) * (k - f)


async def main(a):
    verify = a.ca if a.ca else False
    async with httpx.AsyncClient(base_url=a.base, verify=verify, follow_redirects=False, timeout=10) as http:
        # --- đăng ký + đăng nhập phụ huynh
        email, pw = f"bench{secrets.token_hex(3)}@example.com", "BenchPassword123!"
        r = await http.get("/register")
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)
        await http.post("/register", data={"email": email, "password": pw, "csrf_token": csrf})
        r = await http.get("/login")
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)
        r = await http.post("/login", data={"email": email, "password": pw, "csrf_token": csrf})
        assert r.status_code == 303, f"Đăng nhập thất bại: {r.status_code}"
        page = await http.get("/")
        csrf = re.search(r'name="csrf-token" content="([^"]+)"', page.text).group(1)
        H = {"X-CSRF-Token": csrf}

        # --- tạo trẻ + mã ghép + enroll thiết bị giả lập
        r = await http.post("/children", data={"name": "Bench", "csrf_token": csrf})
        child_id = int(r.headers["location"].rsplit("/", 1)[1])
        r = await http.post(f"/children/{child_id}/pairing", headers=H)
        code = re.search(r'tracking-widest font-bold">([A-Z0-9]{8})<', r.text).group(1)
        agent = httpx.AsyncClient(base_url=a.base, verify=verify, timeout=10)
        r = await agent.post("/api/v1/enroll", json={"code": code, "fingerprint": secrets.token_hex(16),
                                                      "device_name": "bench-pc"})
        r.raise_for_status()
        enr = r.json()
        auth = {"Authorization": f"Bearer {enr['access_token']}"}

        ws_url = a.base.replace("https", "wss").replace("http", "ws") + "/ws/agent?token=" + enr["access_token"]
        ssl_ctx = ssl.create_default_context(cafile=a.ca) if a.ca else None
        results = {"ws_command": [], "policy_apply": [], "heartbeat_api": []}

        async with websockets.connect(ws_url, ssl=ssl_ctx) as ws:
            # (A) lệnh khẩn
            for i in range(a.n):
                t0 = time.perf_counter()
                await http.post(f"/children/{child_id}/command", headers=H,
                                data={"type": "add_time", "minutes": 15})
                msg = json.loads(await asyncio.wait_for(ws.recv(), 10))
                results["ws_command"].append((time.perf_counter() - t0) * 1000)
                await ws.send(json.dumps({"type": "ack", "cmd_id": msg["cmd_id"]}))

            # (B) đổi chính sách -> Agent nhận thông báo -> GET /policy -> verify HMAC
            pol = (await agent.get("/api/v1/policy", headers=auth)).json()["policy"]
            for i in range(a.n):
                quota = [60 + (i % 50)] * 7
                form = [("schedule", json.dumps(pol["schedule"])), ("csrf_token", csrf), ("safesearch", "on")]
                form += [("quota", str(q)) for q in quota]
                t0 = time.perf_counter()
                await http.post(f"/children/{child_id}/policy", data=form)
                msg = json.loads(await asyncio.wait_for(ws.recv(), 10))
                assert msg["type"] == "policy_changed"
                resp = (await agent.get("/api/v1/policy", headers=auth)).json()
                verify_policy_response(resp, enr["hmac_key"])
                results["policy_apply"].append((time.perf_counter() - t0) * 1000)

        # (C) heartbeat
        for i in range(a.n):
            t0 = time.perf_counter()
            r = await agent.post("/api/v1/heartbeat", headers=auth,
                                 json={"policy_version": 1, "used_sec_today": 10, "agent_ts": int(time.time())})
            r.raise_for_status()
            results["heartbeat_api"].append((time.perf_counter() - t0) * 1000)
        await agent.aclose()

    print(f"\n{'Phép đo':<16}{'n':>4}{'p50 (ms)':>11}{'p95 (ms)':>11}{'max (ms)':>11}{'mean':>9}")
    rows = []
    for k, v in results.items():
        row = (k, len(v), round(pct(v, 50), 1), round(pct(v, 95), 1), round(max(v), 1), round(statistics.mean(v), 1))
        rows.append(row)
        print(f"{row[0]:<16}{row[1]:>4}{row[2]:>11}{row[3]:>11}{row[4]:>11}{row[5]:>9}")
    with open("benchmark_results.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metric", "n", "p50_ms", "p95_ms", "max_ms", "mean_ms"])
        w.writerows(rows)
        w.writerow([])
        w.writerow(["metric", "sample_index", "latency_ms"])
        for k, v in results.items():
            for i, x in enumerate(v):
                w.writerow([k, i, round(x, 2)])
    print("\nĐã lưu benchmark_results.csv. Yêu cầu: lệnh khẩn p95 < 5000 ms.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://127.0.0.1:8443")
    ap.add_argument("--ca", default="certs/ca.crt", help="CA tự ký của lab ('' để bỏ qua xác minh khi dev)")
    ap.add_argument("-n", type=int, default=40, help="số mẫu mỗi phép đo (>= 30)")
    asyncio.run(main(ap.parse_args()))
