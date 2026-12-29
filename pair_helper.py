from __future__ import annotations

import hashlib
import json
import os
import socket
import ssl
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any
from urllib import error, request

ROOT_DIR = Path(__file__).resolve().parent
CHILD_SRC_DIR = ROOT_DIR / "child-agent" / "src"
for _p in (str(ROOT_DIR), str(CHILD_SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ogk_dialogs import ask_pairing_code, show_ogk_notice
from sync.tls_pinning import (
    PinMismatchError,
    find_default_ca_and_pin,
    make_tls_context,
    verify_endpoint_pin,
)

CONFIG_PATH = ROOT_DIR / "child-agent" / "src" / "agent_config.json"
SECURE_CONFIG_PATH = Path(r"C:\ProgramData\OGK\agent_config.json")
DEFAULT_API_URL = "https://127.0.0.1:8443/api/v1"
ENROLL_TIMEOUT_SEC = 5.0


def load_config(config_path: Path = CONFIG_PATH) -> dict[str, Any]:
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def save_config(data: dict[str, Any], config_path: Path = CONFIG_PATH) -> None:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".agent_config_",
        suffix=".tmp",
        dir=str(config_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, config_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def normalize_api_url(url: str | None) -> str:
    cleaned = str(url or "").strip().rstrip("/")
    if not cleaned:
        return DEFAULT_API_URL
    if not cleaned.endswith("/api/v1"):
        cleaned += "/api/v1"
    return cleaned


def get_fingerprint() -> str:
    """Ưu tiên MachineGuid ổn định của Windows (tránh đổi mã khi bật/tắt WiFi/VPN), dự phòng hostname+MAC."""
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                guid, _ = winreg.QueryValueEx(key, "MachineGuid")
                if guid:
                    raw = f"win-machine-guid:{str(guid).strip().lower()}".encode("utf-8")
                    return hashlib.sha256(raw).hexdigest()[:32]
        except Exception:
            pass
    raw = f"{socket.gethostname()}-{uuid.getnode()}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def format_enroll_error(raw_error: Any) -> str:
    text = str(raw_error or "").strip()
    if not text:
        return "Không thể ghép đôi với máy chủ OGK."

    if text.startswith("HTTP "):
        parts = text.split(":", 1)
        prefix = parts[0].strip()
        body = parts[1].strip() if len(parts) > 1 else ""
        if body:
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict) and parsed.get("detail"):
                    return f"{parsed['detail']} ({prefix})"
            except json.JSONDecodeError:
                pass
        return text

    lowered = text.lower()
    if "10061" in lowered or "refused" in lowered or "timed out" in lowered:
        return "Không kết nối được tới OGK Server (127.0.0.1:8443). Kiểm tra máy chủ đã khởi động chưa."
    return text


def enroll_device(
    api_url: str,
    code: str,
    ca_cert_path: str | None = None,
    cert_pin: str | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """Ghép đôi qua HTTPS TLS >= 1.2 có xác thực CA và ghim chứng chỉ SPKI-SHA256 (F5)."""
    default_ca, default_pin = find_default_ca_and_pin()
    ca_path = ca_cert_path or default_ca
    pin = (cert_pin or default_pin or "").strip() or None

    ctx: ssl.SSLContext | None = None
    if api_url.startswith("https://"):
        ctx = make_tls_context(ca_path)
        if pin:
            try:
                verify_endpoint_pin(api_url, pin, ca_path, timeout=ENROLL_TIMEOUT_SEC)
            except PinMismatchError as exc:
                return False, f"Từ chối kết nối (Certificate Pinning): {exc}"
            except Exception as exc:
                return False, str(exc)

    url = f"{api_url}/enroll"
    payload = json.dumps(
        {
            "code": code.strip().upper(),
            "fingerprint": get_fingerprint(),
            "device_name": socket.gethostname(),
        }
    ).encode("utf-8")

    req = request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with request.urlopen(req, context=ctx, timeout=ENROLL_TIMEOUT_SEC) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            data = json.loads(body)
            if not isinstance(data, dict):
                return False, "Phản hồi từ máy chủ không đúng định dạng JSON."
            return True, data
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return False, f"HTTP {exc.code}: {detail}"
    except json.JSONDecodeError:
        return False, "Máy chủ trả về dữ liệu không hợp lệ."
    except Exception as exc:
        return False, str(exc)


def main() -> int:
    cfg = load_config(SECURE_CONFIG_PATH) or load_config(CONFIG_PATH)
    api_url = normalize_api_url(cfg.get("server_url"))
    default_ca, default_pin = find_default_ca_and_pin()
    ca_cert = cfg.get("ca_cert") or default_ca
    cert_pin = cfg.get("cert_pin") or default_pin
    last_code = ""

    while True:
        code = ask_pairing_code(
            title="Ghép đôi thiết bị",
            subtitle="Nhập mã 8 ký tự để kết nối thiết bị, hoặc bỏ qua nếu máy đã ghép đôi.",
            initial_value=last_code,
        )

        if code is None:
            return 0

        last_code = code
        ok, result = enroll_device(api_url, code, ca_cert_path=ca_cert, cert_pin=cert_pin)

        if ok and isinstance(result, dict):
            new_cfg = {
                "server_url": api_url,
                "device_id": str(result.get("device_id", "")),
                "child_id": str(result.get("child_id", "")),
                "access_token": str(result.get("access_token", "")),
                "refresh_token": str(result.get("refresh_token", "")),
                "hmac_secret": str(result.get("hmac_key", "")),
                "ca_cert": ca_cert or "",
                "cert_pin": cert_pin or "",
                "pairing_code": code,
            }
            try:
                # Lưu vào ProgramData (được khóa ACL chỉ SYSTEM/Admin) khi có quyền, đồng thời ghi fallback cho service nhận
                saved_secure = False
                try:
                    save_config(new_cfg, SECURE_CONFIG_PATH)
                    saved_secure = True
                except OSError:
                    pass
                if not saved_secure:
                    save_config(new_cfg, CONFIG_PATH)
                else:
                    # Chỉ lưu thông tin công khai (không có bí mật) vào repo config
                    safe_cfg = {k: new_cfg[k] for k in ("server_url", "device_id", "child_id", "ca_cert", "cert_pin")}
                    try:
                        save_config(safe_cfg, CONFIG_PATH)
                    except OSError:
                        pass
            except OSError as exc:
                show_ogk_notice(
                    title="Không lưu được tệp cấu hình",
                    message=f"Đã ghép đôi nhưng không ghi được agent_config.json:\n{exc}",
                    variant="error",
                    confirm_text="Đóng",
                )
                return 1

            show_ogk_notice(
                title=f"Ghép đôi thành công (Device ID: {new_cfg['device_id']})",
                message="Đang khởi động dịch vụ nền và giao diện khay hệ thống OGK...",
                variant="success",
                confirm_text="Bắt đầu ngay",
            )
            return 0

        err_msg = format_enroll_error(result)
        show_ogk_notice(
            title="Ghép đôi chưa thành công",
            message=(
                f"{err_msg}\n\n"
                "Nhấn 'Nhập lại mã' để sửa mã ghép đôi, hoặc chọn 'Đã ghép đôi, bỏ qua' ở bước tiếp theo."
            ),
            variant="error",
            confirm_text="Nhập lại mã",
        )


if __name__ == "__main__":
    sys.exit(main())