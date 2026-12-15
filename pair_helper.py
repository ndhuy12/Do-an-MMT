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
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ogk_dialogs import ask_pairing_code, show_ogk_notice

CONFIG_PATH = ROOT_DIR / "child-agent" / "src" / "agent_config.json"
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


def enroll_device(api_url: str, code: str) -> tuple[bool, dict[str, Any] | str]:
    # Server cục bộ dùng chứng chỉ self-signed mặc định khi chạy localhost.
    ctx = ssl._create_unverified_context()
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
    cfg = load_config()
    api_url = normalize_api_url(cfg.get("server_url"))
    last_code = ""

    while True:
        code = ask_pairing_code(
            title="Ghép đôi thiết bị",
            subtitle=(
                "Server đã khởi động. Nhập mã 8 ký tự từ bảng điều khiển phụ huynh "
                "(hoặc chọn bỏ qua nếu máy đã ghép đôi)."
            ),
            initial_value=last_code,
        )

        if code is None:
            return 0

        last_code = code
        ok, result = enroll_device(api_url, code)

        if ok and isinstance(result, dict):
            new_cfg = {
                "server_url": api_url,
                "device_id": str(result.get("device_id", "")),
                "access_token": str(result.get("access_token", "")),
                "refresh_token": str(result.get("refresh_token", "")),
                "hmac_secret": str(result.get("hmac_key", "")),
                "pairing_code": code,
            }
            try:
                save_config(new_cfg)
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