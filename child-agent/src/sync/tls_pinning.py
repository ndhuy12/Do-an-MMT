"""Xác thực TLS >= 1.2 và ghim chứng chỉ SPKI-SHA256 cho OGK-Agent (HTTPS & WSS)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import socket
import ssl
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class PinMismatchError(ssl.SSLError):
    """Chứng chỉ máy chủ không khớp mã ghim SPKI-SHA256 đã cấu hình."""


def spki_pin_from_der(der_cert: bytes) -> str:
    cert = x509.load_der_x509_certificate(der_cert)
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")


def make_tls_context(ca_cert_path: Optional[str] = None) -> ssl.SSLContext:
    if ca_cert_path and Path(ca_cert_path).is_file():
        ctx = ssl.create_default_context(cafile=str(ca_cert_path))
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def verify_ssl_object_pin(ssl_obj, expected_pin: str) -> None:
    der = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
    if not der or not hmac.compare_digest(spki_pin_from_der(der), expected_pin.strip()):
        raise PinMismatchError("Certificate pinning thất bại: khóa công khai máy chủ không khớp mã ghim SPKI-SHA256")


def verify_endpoint_pin(
    url: str,
    expected_pin: str,
    ca_cert_path: Optional[str] = None,
    timeout: float = 6.0,
) -> None:
    """Kiểm tra bắt tay TLS >= 1.2 + mã ghim SPKI-SHA256 của máy chủ trước khi trao đổi token."""
    u = urlsplit(url)
    if u.scheme not in ("https", "wss"):
        return
    host = u.hostname or "127.0.0.1"
    port = u.port or 443
    ctx = make_tls_context(ca_cert_path)
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            verify_ssl_object_pin(tls_sock, expected_pin)


def find_default_ca_and_pin() -> tuple[Optional[str], Optional[str]]:
    """Tự tìm certs/ca.crt và certs/pin.txt mặc định của lab (trong ProgramData hoặc repo)."""
    here = Path(__file__).resolve()
    candidates = [
        Path(r"C:\ProgramData\OGK\certs"),
        here.parents[3] / "backend-server" / "ogk-server" / "certs",
    ]
    for folder in candidates:
        ca_file = folder / "ca.crt"
        pin_file = folder / "pin.txt"
        ca = str(ca_file) if ca_file.is_file() else None
        pin = pin_file.read_text(encoding="utf-8").strip() if pin_file.is_file() else None
        if ca or pin:
            return ca, pin
    return None, None
