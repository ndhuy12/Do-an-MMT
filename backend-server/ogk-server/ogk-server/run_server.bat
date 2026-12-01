@echo off
REM Chạy OGK-Server qua HTTPS (TLS 1.2+). Cần chạy:  python scripts\gen_cert.py  trước (1 lần).
if not exist certs\server.crt (
  echo Chua co chung chi. Dang tao...
  python scripts\gen_cert.py
)
python -m uvicorn app.main:app --host 0.0.0.0 --port 8443 --ssl-keyfile certs\server.key --ssl-certfile certs\server.crt
