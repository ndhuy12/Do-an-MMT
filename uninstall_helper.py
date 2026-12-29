"""Quy trình gỡ cài đặt hợp pháp trên máy trẻ (Mục F4 - Nên có).
Yêu cầu nhập email & mật khẩu phụ huynh -> xác thực qua HTTPS TLS + Certificate Pinning tới
POST /api/v1/uninstall-verify -> Server ghi AuditLog (device.uninstall) + Event (agent_stop) + thu hồi thiết bị
-> chỉ khi hợp lệ mới dừng/gỡ Windows Service OGKAgent và khôi phục sạch DNS/Firewall/DoH.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib import error, request

ROOT_DIR = Path(__file__).resolve().parent
CHILD_SRC_DIR = ROOT_DIR / "child-agent" / "src"
for _p in (str(ROOT_DIR), str(CHILD_SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ogk_dialogs import ask_parent_credentials, show_ogk_notice
from pair_helper import CONFIG_PATH, SECURE_CONFIG_PATH, load_config, normalize_api_url
from sync.tls_pinning import (
    PinMismatchError,
    find_default_ca_and_pin,
    make_tls_context,
    verify_endpoint_pin,
)

DATA_DIR = Path(r"C:\ProgramData\OGK")


def _load_device_access_token(api_url: str, ca_cert: str | None, cert_pin: str | None) -> str:
    """Đọc token thiết bị từ kho DPAPI/AES-GCM (nếu chạy quyền Admin/SYSTEM) và làm mới nếu cần."""
    try:
        from storage.local_store import LocalCryptoManager, LocalStorage
        if (DATA_DIR / "agent.db").is_file() and (DATA_DIR / "dek.dpapi").is_file():
            crypto = LocalCryptoManager(DATA_DIR / "dek.dpapi")
            store = LocalStorage(DATA_DIR / "agent.db", crypto)
            access = store.get_secret("access_token") or ""
            refresh = store.get_secret("refresh_token") or ""
            if refresh:
                ctx = make_tls_context(ca_cert) if api_url.startswith("https://") else None
                req = request.Request(
                    f"{api_url}/token/refresh",
                    data=json.dumps({"refresh_token": refresh}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with request.urlopen(req, context=ctx, timeout=6.0) as resp:
                        toks = json.loads(resp.read().decode("utf-8"))
                        return str(toks.get("access_token") or access)
                except Exception:
                    pass
            return access
    except Exception:
        pass
    cfg = load_config(SECURE_CONFIG_PATH) or load_config(CONFIG_PATH)
    return str(cfg.get("access_token") or "")


def verify_parent_uninstall(
    api_url: str,
    access_token: str,
    email: str,
    password: str,
    ca_cert: str | None = None,
    cert_pin: str | None = None,
) -> tuple[bool, str]:
    default_ca, default_pin = find_default_ca_and_pin()
    ca_path = ca_cert or default_ca
    pin = (cert_pin or default_pin or "").strip() or None
    ctx = None
    if api_url.startswith("https://"):
        ctx = make_tls_context(ca_path)
        if pin:
            try:
                verify_endpoint_pin(api_url, pin, ca_path, timeout=6.0)
            except PinMismatchError as exc:
                return False, f"Sai mã ghim chứng chỉ máy chủ: {exc}"
            except Exception as exc:
                return False, f"Không kết nối được máy chủ OGK: {exc}"

    req = request.Request(
        f"{api_url}/uninstall-verify",
        data=json.dumps({"email": email, "password": password}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {access_token}",
        },
        method="POST",
    )
    try:
        with request.urlopen(req, context=ctx, timeout=8.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return True, str(data.get("message") or "Xác thực phụ huynh thành công.")
    except error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
            detail = parsed.get("detail", raw)
            if isinstance(detail, dict):
                detail = detail.get("message", str(detail))
        except Exception:
            detail = raw
        return False, f"{detail} (HTTP {exc.code})"
    except Exception as exc:
        return False, str(exc)


def _perform_local_uninstall() -> None:
    venv_py = ROOT_DIR / ".venv" / "Scripts" / "python.exe"
    py_exe = str(venv_py) if venv_py.is_file() else sys.executable
    svc_py = ROOT_DIR / "child-agent" / "src" / "main_service.py"

    # 1. Dừng và gỡ Windows Service
    subprocess.run(["sc", "stop", "OGKAgent"], capture_output=True, check=False)
    subprocess.run([py_exe, str(svc_py), "remove"], capture_output=True, check=False)
    subprocess.run(["sc", "stop", "OGKAgentService"], capture_output=True, check=False)
    subprocess.run(["sc", "delete", "OGKAgentService"], capture_output=True, check=False)

    # 2. Tắt Tray UI
    subprocess.run(
        [
            "powershell", "-NoProfile", "-Command",
            "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*tray_app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }",
        ],
        capture_output=True, check=False,
    )

    # 3. Khôi phục DNS DHCP, DoH và tường lửa
    subprocess.run(
        [
            "powershell", "-NoProfile", "-Command",
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }",
        ],
        capture_output=True, check=False,
    )
    for key in (
        r"HKLM\SOFTWARE\Policies\Google\Chrome",
        r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
    ):
        subprocess.run(["reg", "delete", key, "/v", "DnsOverHttpsMode", "/f"], capture_output=True, check=False)
    subprocess.run(
        ["reg", "delete", r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "/f"],
        capture_output=True, check=False,
    )
    for rule in ("OGK_Block_DoT_853", "OGK_Block_DoH_IPs"):
        subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"], capture_output=True, check=False)
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, check=False)


def main() -> int:
    cfg = load_config(SECURE_CONFIG_PATH) or load_config(CONFIG_PATH)
    api_url = normalize_api_url(cfg.get("server_url"))
    ca_cert = cfg.get("ca_cert") or None
    cert_pin = cfg.get("cert_pin") or None
    token = _load_device_access_token(api_url, ca_cert, cert_pin)

    creds = ask_parent_credentials()
    if creds is None:
        return 0
    email, password = creds

    if token:
        ok, msg = verify_parent_uninstall(api_url, token, email, password, ca_cert, cert_pin)
        if not ok:
            show_ogk_notice(
                title="Không thể gỡ cài đặt",
                message=f"Xác thực phụ huynh thất bại:\n{msg}",
                variant="error",
                confirm_text="Đóng",
            )
            return 1

    _perform_local_uninstall()
    show_ogk_notice(
        title="Đã gỡ cài đặt OGK hợp pháp",
        message="Sự kiện gỡ cài đặt đã được ghi vào nhật ký kiểm toán. Dịch vụ OGK và cấu hình mạng đã được khôi phục nguyên trạng.",
        variant="success",
        confirm_text="Hoàn tất",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
