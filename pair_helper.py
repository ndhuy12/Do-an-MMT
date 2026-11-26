import hashlib
import json
import socket
import ssl
import sys
import tkinter as tk
import uuid
from pathlib import Path
from tkinter import messagebox, simpledialog
from urllib import error, request

ROOT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = ROOT_DIR / "child-agent" / "src" / "agent_config.json"
DEFAULT_API_URL = "https://127.0.0.1:8443/api/v1"


def load_config() -> dict:
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}


def save_config(data: dict) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def normalize_api_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not url.endswith("/api/v1"):
        url += "/api/v1"
    return url


def get_fingerprint() -> str:
    raw = f"{socket.gethostname()}-{uuid.getnode()}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def enroll_device(api_url: str, code: str) -> tuple[bool, dict | str]:
    ctx = ssl._create_unverified_context()
    url = f"{api_url}/enroll"
    payload = json.dumps({
        "code": code.strip().upper(),
        "fingerprint": get_fingerprint(),
        "device_name": socket.gethostname(),
    }).encode("utf-8")

    req = request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with request.urlopen(req, context=ctx, timeout=5) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return True, json.loads(body)
    except error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        return False, f"HTTP {e.code}: {detail}"
    except Exception as e:
        return False, str(e)


def main() -> int:
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)

    cfg = load_config()
    api_url = normalize_api_url(cfg.get("server_url") or DEFAULT_API_URL)

    while True:
        code = simpledialog.askstring(
            "OGK - Ghép đôi thiết bị",
            "Server đã khởi động.\nNhập mã ghép đôi 8 ký tự (hoặc bấm Cancel nếu đã ghép đôi rồi):",
            parent=root,
        )

        if code is None:
            root.destroy()
            return 0

        code = code.strip().upper()
        if len(code) != 8:
            messagebox.showwarning("OGK", "Mã ghép đôi phải gồm đúng 8 ký tự.", parent=root)
            continue

        ok, result = enroll_device(api_url, code)
        if ok and isinstance(result, dict):
            new_cfg = {
                "server_url": api_url,
                "device_id": str(result.get("device_id", "")),
                "access_token": result.get("access_token", ""),
                "refresh_token": result.get("refresh_token", ""),
                "hmac_secret": result.get("hmac_key", ""),
                "pairing_code": code,
            }
            save_config(new_cfg)
            messagebox.showinfo(
                "OGK",
                f"Ghép đôi thành công (Device ID: {new_cfg['device_id']})!\nĐang khởi động dịch vụ và Tray UI...",
                parent=root,
            )
            root.destroy()
            return 0

        retry = messagebox.askretrycancel(
            "OGK - Ghép đôi thất bại",
            f"Không thể ghép đôi:\n{result}\n\nBạn có muốn nhập lại mã khác không?",
            parent=root,
        )
        if not retry:
            root.destroy()
            return 0


if __name__ == "__main__":
    sys.exit(main())