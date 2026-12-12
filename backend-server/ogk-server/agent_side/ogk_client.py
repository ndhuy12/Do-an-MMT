"""Mẫu vòng đời phiên của Agent: KHÔNG bao giờ bắt nhập lại mã ghép đôi trừ khi Server nói rõ là cần.

Nguyên tắc (đây là chỗ hay gây lỗi 'khởi động lại là đòi nhập mã'):
  1. Sau khi ghép đôi, LƯU NGAY {device_id, refresh_token, hmac_key} xuống đĩa (ghi nguyên tử, mã hóa bằng DPAPI).
     access_token chỉ sống 15 phút nên không thể là thứ duy nhất được lưu.
  2. Mỗi lần xoay refresh_token phải LƯU token mới TRƯỚC khi dùng access_token mới.
  3. Chỉ coi là 'cần ghép đôi lại' khi Server trả 401 với code = refresh_unknown hoặc device_revoked.
     Mất mạng, Server sập, 5xx, timeout  =>  GIỮ NGUYÊN thông tin đăng nhập, chạy chế độ offline.
  4. Fingerprint máy phải ỔN ĐỊNH (vd MachineGuid trong registry) để Server nhận ra đây là máy cũ.
"""
import json
import os
import tempfile


class NetworkError(Exception):
    """Không nói chuyện được với Server (mạng, TLS, timeout, 5xx). KHÔNG xóa thông tin đăng nhập."""


class CredentialStore:
    """Lưu thông tin ghép đôi. protect/unprotect: móc DPAPI (win32crypt.CryptProtectData) do TV3 cắm vào."""

    def __init__(self, path: str, protect=None, unprotect=None):
        self.path = path
        self._protect = protect or (lambda b: b)
        self._unprotect = unprotect or (lambda b: b)

    def load(self) -> dict | None:
        try:
            with open(self.path, "rb") as f:
                return json.loads(self._unprotect(f.read()).decode("utf-8"))
        except (OSError, ValueError):
            return None

    def save(self, creds: dict) -> None:
        """Ghi nguyên tử: ghi file tạm -> fsync -> os.replace. Mất điện giữa chừng vẫn còn bản cũ nguyên vẹn."""
        data = self._protect(json.dumps(creds).encode("utf-8"))
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".creds-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def clear(self) -> None:
        try:
            os.unlink(self.path)
        except OSError:
            pass


class OGKClient:
    """transport(method, path, json_body, headers) -> (status:int, body:dict). Ném NetworkError nếu lỗi mạng.
    Bản chạy thật dùng agent_side.cert_pinning.pinned_request để ghim chứng chỉ."""

    READY, OFFLINE, NEED_PAIRING = "ready", "offline", "need_pairing"

    def __init__(self, store: CredentialStore, transport, fingerprint: str, device_name: str = ""):
        self.store, self.transport = store, transport
        self.fingerprint, self.device_name = fingerprint, device_name
        self.creds: dict | None = store.load()
        self.access_token = ""

    # -- gọi API
    def _call(self, method, path, body=None, auth=True):
        headers = {"Authorization": f"Bearer {self.access_token}"} if auth and self.access_token else {}
        status, data = self.transport(method, path, body, headers)
        if status >= 500:
            raise NetworkError(f"Server lỗi {status}")
        return status, data

    @staticmethod
    def _code(data: dict) -> str:
        d = data.get("detail") if isinstance(data, dict) else None
        return d.get("code", "") if isinstance(d, dict) else ""

    # -- ghép đôi lần đầu (hoặc ghép lại khi bị gỡ)
    def enroll(self, pairing_code: str) -> dict:
        status, data = self._call("POST", "/api/v1/enroll", {
            "code": pairing_code.strip().upper(), "fingerprint": self.fingerprint,
            "device_name": self.device_name or "Máy của con"}, auth=False)
        if status != 200:
            raise ValueError(data.get("detail", "Ghép đôi thất bại"))
        self.creds = {"device_id": data["device_id"], "child_id": data["child_id"],
                      "refresh_token": data["refresh_token"], "hmac_key": data["hmac_key"]}
        self.store.save(self.creds)                      # LƯU NGAY, trước mọi việc khác
        self.access_token = data["access_token"]
        return data

    # -- gọi MỖI LẦN khởi động (và khi gặp 401)
    def ensure_session(self) -> str:
        if not self.creds:
            return self.NEED_PAIRING
        try:
            if self.access_token:
                status, _ = self._call("GET", "/api/v1/me")
                if status == 200:
                    return self.READY
            return self._refresh()
        except NetworkError:
            return self.OFFLINE                          # giữ nguyên creds, dùng chính sách trong cache

    def _refresh(self) -> str:
        status, data = self._call("POST", "/api/v1/token/refresh",
                                  {"refresh_token": self.creds["refresh_token"]}, auth=False)
        if status == 200:
            self.creds["refresh_token"] = data["refresh_token"]
            self.store.save(self.creds)                  # lưu token MỚI trước khi dùng
            self.access_token = data["access_token"]
            return self.READY
        if status == 401 and self._code(data) in ("refresh_unknown", "device_revoked"):
            return self.NEED_PAIRING                     # chỉ trường hợp này mới đòi nhập mã
        raise NetworkError(f"Phản hồi bất thường {status}")   # còn lại: coi như tạm thời, thử lại sau
