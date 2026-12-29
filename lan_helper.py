"""Trợ lý rút gọn kết nối 2 máy (Máy Cha Server <-> Máy Con Agent) qua mạng LAN / VMware.

Dùng bởi Start-Server-LAN.bat (Máy Cha) và Start-Child-Agent.bat (Máy Con):
  - ensure-cert [--regen] : Tự nhận diện IP LAN/VMnet và sinh chứng chỉ TLS nếu chưa có IP mạng.
  - show-info             : In danh sách địa chỉ Dashboard https://<IP>:8443 và mã ghim SPKI-SHA256.
  - status                : Kiểm tra Máy Con đã ghép đôi với Server LAN nào chưa.
  - configure-child <ip>  : Kiểm tra cổng 8443, tự đồng bộ ca.crt + pin.txt (từ cổng 8000 hoặc thư mục dự án),
                            xác thực bắt tay TLS + Certificate Pinning, và ghi agent_config.json chuẩn UTF-8 (không BOM).
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib import request
from urllib.parse import urlsplit

ROOT_DIR = Path(__file__).resolve().parent
SERVER_DIR = ROOT_DIR / "backend-server" / "ogk-server"
SERVER_CERTS_DIR = SERVER_DIR / "certs"
CHILD_SRC_DIR = ROOT_DIR / "child-agent" / "src"
PROGRAM_DATA_DIR = Path(r"C:\ProgramData\OGK")
PROGRAM_DATA_CERTS = PROGRAM_DATA_DIR / "certs"

for _p in (str(ROOT_DIR), str(CHILD_SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def detect_host_lan_ips() -> list[str]:
    """Liệt kê tất cả IPv4 LAN/VMnet/VPN hiện có của máy (loại bỏ 127.x và 169.254.x)."""
    ips: list[str] = []
    if os.name == "nt":
        try:
            ps = (
                "Get-NetIPAddress -AddressFamily IPv4 | "
                "Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | "
                "Select-Object -ExpandProperty IPAddress"
            )
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", ps],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=8,
            )
            for line in out.splitlines():
                ip = line.strip()
                if ip and ip not in ips:
                    ips.append(ip)
        except Exception:
            pass
    if not ips:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if not ip.startswith(("127.", "169.254.")) and ip not in ips:
                    ips.append(ip)
        except OSError:
            pass
    return ips


def read_cert_san_ips(cert_path: Path) -> list[str]:
    if not cert_path.is_file():
        return []
    try:
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    except Exception:
        return []


def cmd_ensure_cert(regen: bool = False) -> int:
    ips = detect_host_lan_ips()
    crt_path = SERVER_CERTS_DIR / "server.crt"
    existing_ips = read_cert_san_ips(crt_path)
    lan_in_cert = [ip for ip in existing_ips if not ip.startswith("127.")]

    if regen or not crt_path.is_file() or not lan_in_cert:
        print(f"  -> Dang sinh chung chi TLS cho cac IP: {', '.join(ips) if ips else 'localhost'}")
        gen_script = SERVER_DIR / "scripts" / "gen_cert.py"
        res = subprocess.run([sys.executable, str(gen_script), *ips], cwd=str(SERVER_DIR))
        return int(res.returncode)

    print(f"  -> Giu nguyen chung chi TLS hien co (IP trong chung chi: {', '.join(lan_in_cert)}).")
    missing = [ip for ip in ips if ip not in existing_ips]
    if missing:
        print(f"  -> Luu y: may co them IP chua co trong chung chi ({', '.join(missing)}).")
        print("     Neu muon dung IP do, chay: Start-Server-LAN.bat --regen")
    return 0


def cmd_show_info() -> int:
    crt_path = SERVER_CERTS_DIR / "server.crt"
    pin_path = SERVER_CERTS_DIR / "pin.txt"
    ips = read_cert_san_ips(crt_path)
    lan_ips = [ip for ip in ips if not ip.startswith("127.")]
    print("  Dia chi Dashboard (mo tren trinh duyet May Cha / dien thoai):")
    for ip in lan_ips or ["127.0.0.1"]:
        print(f"    - https://{ip}:8443")
    if "127.0.0.1" not in lan_ips:
        print("    - https://127.0.0.1:8443")
    if pin_path.is_file():
        pin = pin_path.read_text(encoding="utf-8-sig").strip()
        print(f"  Ma ghim SPKI-SHA256 : {pin}")
    return 0


def _load_json_safe(path: Path) -> dict:
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            return data if isinstance(data, dict) else {}
    except Exception:
        pass
    return {}


def cmd_status() -> int:
    cfg = _load_json_safe(PROGRAM_DATA_DIR / "agent_config.json") or _load_json_safe(
        CHILD_SRC_DIR / "agent_config.json"
    )
    url = str(cfg.get("server_url") or "").strip()
    dev_id = str(cfg.get("device_id") or "").strip()
    host = (urlsplit(url).hostname or "") if url else ""
    is_remote_paired = bool(url and dev_id and dev_id != "local-dev" and host not in ("", "127.0.0.1", "localhost"))
    default_ip = host if host not in ("", "127.0.0.1", "localhost") else "192.168.234.1"
    print(f"URL={url}")
    print(f"PAIRED={'1' if is_remote_paired else '0'}")
    print(f"DEFAULT_IP={default_ip}")
    return 0


def _check_tcp(host: str, port: int, timeout: float = 4.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def cmd_configure_child(server_host: str) -> int:
    host = server_host.strip()
    if "://" in host:
        host = urlsplit(host).hostname or host
    host = host.split(":")[0].strip()
    if not host:
        print("[LOI] Dia chi IP May Cha khong hop le.")
        return 1

    print(f"[1/4] Dang kiem tra ket noi toi {host}:8443...")
    if not _check_tcp(host, 8443, timeout=4.0):
        print(f"[LOI] Khong ket noi duoc toi {host}:8443!")
        print("Hay kiem tra:")
        print("  1. May Cha da chay Start-Server-LAN.bat chua?")
        print("  2. Hai may da chung WiFi/LAN (hoac VM dang o che do NAT/Bridged) chua?")
        print("  3. Firewall cong 8443 tren May Cha da mo chua?")
        return 1
    print(f"  -> Ket noi TCP toi {host}:8443 thanh cong.")

    print("[2/4] Dang dong bo chung chi (ca.crt, pin.txt) va xac thuc TLS...")
    PROGRAM_DATA_CERTS.mkdir(parents=True, exist_ok=True)
    ca_dst = PROGRAM_DATA_CERTS / "ca.crt"
    pin_dst = PROGRAM_DATA_CERTS / "pin.txt"

    fetched = False
    try:
        with request.urlopen(f"http://{host}:8000/ca.crt", timeout=2.5) as r1, request.urlopen(
            f"http://{host}:8000/pin.txt", timeout=2.5
        ) as r2:
            ca_bytes = r1.read()
            pin_bytes = r2.read()
            if b"BEGIN CERTIFICATE" in ca_bytes and pin_bytes.strip():
                ca_dst.write_bytes(ca_bytes)
                pin_dst.write_bytes(pin_bytes)
                fetched = True
                print("  -> Da tu dong tai ca.crt va pin.txt tu May Cha (cong 8000).")
    except Exception:
        pass

    if not fetched and not (ca_dst.is_file() and pin_dst.is_file()):
        if (SERVER_CERTS_DIR / "ca.crt").is_file() and (SERVER_CERTS_DIR / "pin.txt").is_file():
            shutil.copy2(SERVER_CERTS_DIR / "ca.crt", ca_dst)
            shutil.copy2(SERVER_CERTS_DIR / "pin.txt", pin_dst)
            print("  -> Da dung ca.crt va pin.txt co san trong thu muc du an.")

    if not (ca_dst.is_file() and pin_dst.is_file()):
        print("[LOI] Chua co ca.crt va pin.txt tai C:\\ProgramData\\OGK\\certs\\!")
        print("      Tren May Cha, hay chon [1] trong Start-Server-LAN.bat de mo cong 8000, roi chay lai.")
        return 1

    pin = pin_dst.read_text(encoding="utf-8-sig").strip()
    server_url = f"https://{host}:8443/api/v1"

    try:
        from sync.tls_pinning import verify_endpoint_pin

        verify_endpoint_pin(server_url, pin, str(ca_dst), timeout=5.0)
        print("  -> Xac thuc TLS + Certificate Pinning thanh cong!")
    except Exception as exc:
        print(f"[LOI] Chung chi ca.crt / pin.txt hien tai KHONG khop voi Server {host}:8443!")
        print(f"      Chi tiet: {exc}")
        print("      Cach xu ly: Tren May Cha, chon [1] trong Start-Server-LAN.bat de bat cong 8000,")
        print("                  sau do chay lai Start-Child-Agent.bat de tu dong tai chung chi moi.")
        return 1

    cfg = {
        "server_url": server_url,
        "ca_cert": str(ca_dst),
        "cert_pin": pin,
    }
    text = json.dumps(cfg, indent=2, ensure_ascii=False)
    PROGRAM_DATA_DIR.mkdir(parents=True, exist_ok=True)
    (PROGRAM_DATA_DIR / "agent_config.json").write_text(text, encoding="utf-8")
    (CHILD_SRC_DIR / "agent_config.json").write_text(text, encoding="utf-8")
    print(f"  -> Da ghi cau hinh tro ve: {server_url}")
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        print("Usage: lan_helper.py <ensure-cert|show-info|status|configure-child> [args]")
        return 2
    cmd = argv[0].lower()
    if cmd == "ensure-cert":
        regen = any(a.lower() in ("--regen", "-r", "regen") for a in argv[1:])
        return cmd_ensure_cert(regen=regen)
    if cmd == "show-info":
        return cmd_show_info()
    if cmd == "status":
        return cmd_status()
    if cmd == "configure-child":
        if len(argv) < 2:
            print("[LOI] Thieu dia chi IP May Cha.")
            return 2
        return cmd_configure_child(argv[1])
    print(f"[LOI] Khong ho tro lenh: {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
