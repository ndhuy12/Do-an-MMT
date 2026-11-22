#!/usr/bin/env bash
# Chạy OGK-Server qua HTTPS (TLS 1.2+). Tự sinh chứng chỉ lab nếu chưa có.
cd "$(dirname "$0")"
[ -f certs/server.crt ] || python3 scripts/gen_cert.py
exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8443 \
  --ssl-keyfile certs/server.key --ssl-certfile certs/server.crt
