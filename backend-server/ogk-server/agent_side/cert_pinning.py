"""Certificate Pinning phía OGK-Agent (TLS >= 1.2, ghim SPKI-SHA256).

Agent từ chối kết nối NGAY nếu khóa công khai của chứng chỉ máy chủ không khớp mã ghim,
kể cả khi chứng chỉ đó do một CA hợp lệ nào khác ký (chống MITM bằng CA giả cài trên máy trẻ).

Cần: pip install cryptography   (Agent vốn đã cần cho AES-GCM)
"""
import base64
import hashlib
import hmac
import http.client
import ssl
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class PinMismatch(ssl.SSLError):
    """Chứng chỉ máy chủ không khớp mã ghim."""


def spki_pin_from_der(der_cert: bytes) -> str:
    cert = x509.load_der_x509_certificate(der_cert)
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def verify_pin(ssl_sock: ssl.SSLSocket, expected_pin: str) -> None:
    der = ssl_sock.getpeercert(binary_form=True)
    if not der or not hmac.compare_digest(spki_pin_from_der(der), expected_pin.strip()):
        try:
            ssl_sock.close()
        finally:
            raise PinMismatch("Certificate pinning: chứng chỉ máy chủ KHÔNG khớp mã ghim")


def make_ssl_context(cafile: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cafile)   # vẫn kiểm tra chuỗi tin cậy + hostname
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, *, pin: str, cafile: str | None = None, **kw):
        super().__init__(host, port, context=make_ssl_context(cafile), **kw)
        self._pin = pin

    def connect(self):
        super().connect()
        verify_pin(self.sock, self._pin)


def pinned_request(url: str, pin: str, method="GET", headers=None, body: bytes | None = None,
                   cafile: str | None = None, timeout: float = 10) -> tuple[int, bytes]:
    u = urlsplit(url)
    conn = PinnedHTTPSConnection(u.hostname, u.port or 443, pin=pin, cafile=cafile, timeout=timeout)
    try:
        conn.request(method, (u.path or "/") + (f"?{u.query}" if u.query else ""), body=body, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


def verify_ws_pin(ws_transport, expected_pin: str) -> None:
    """Dùng với thư viện 'websockets' (asyncio): sau khi connect gọi
        verify_ws_pin(ws.transport, PIN)
    Nếu lệch mã ghim sẽ ném PinMismatch -> đóng kết nối ngay."""
    sslobj = ws_transport.get_extra_info("ssl_object")
    der = sslobj.getpeercert(binary_form=True) if sslobj else None
    if not der or not hmac.compare_digest(spki_pin_from_der(der), expected_pin.strip()):
        ws_transport.close()
        raise PinMismatch("Certificate pinning (WebSocket): không khớp mã ghim")
