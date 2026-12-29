import json
import os
import secrets
import sqlite3
import subprocess
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    import win32crypt  # pywin32 trên Windows
except ImportError:
    win32crypt = None


APP_ENTROPY = b"OGK-Agent-DPAPI-Entropy-v1"


class LocalCryptoManager:
    """Quản lý khóa DEK bằng Windows DPAPI (user/SYSTEM-scoped) và mã hóa AES-256-GCM."""

    def __init__(self, key_path: Path, env_fallback_key: Optional[str] = None) -> None:
        self.key_path = key_path
        self._dek = self._load_or_create_dek(env_fallback_key)
        self._aesgcm = AESGCM(self._dek)

    def _load_or_create_dek(self, env_fallback_key: Optional[str]) -> bytes:
        # Ưu tiên biến môi trường khi chạy unit test CI/CD (không hardcode)
        if env_fallback_key:
            key = bytes.fromhex(env_fallback_key)
            if len(key) != 32:
                raise ValueError("AES-256 key phải có độ dài đúng 32 bytes (64 hex chars).")
            return key

        if win32crypt is None:
            raise RuntimeError("Môi trường Windows yêu cầu pywin32 (win32crypt) cho DPAPI.")

        if self.key_path.exists():
            try:
                protected_blob = self.key_path.read_bytes()
                _, dek = win32crypt.CryptUnprotectData(
                    protected_blob, APP_ENTROPY, None, None, 0
                )
                return dek
            except Exception:
                # Khóa DPAPI cũ thuộc tài khoản Windows khác hoặc bị hỏng -> tạo khóa mới
                try:
                    self.key_path.unlink(missing_ok=True)
                except OSError:
                    pass

        # Sinh khóa mới và bảo vệ bằng DPAPI flags=0 (gắn với ngữ cảnh tài khoản SYSTEM)
        dek = secrets.token_bytes(32)
        protected_blob = win32crypt.CryptProtectData(
            dek, "OGK-DEK", APP_ENTROPY, None, None, 0
        )
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_path.write_bytes(protected_blob)
        return dek

    def encrypt_field(self, plaintext: str, aad: str) -> bytes:
        nonce = secrets.token_bytes(12)  # 96-bit chuẩn NIST cho AES-GCM
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
        return nonce + ciphertext

    def decrypt_field(self, blob: bytes, aad: str) -> str:
        if len(blob) < 28:  # 12B nonce + tối thiểu 16B GCM auth tag
            raise ValueError("Dữ liệu mã hóa không hợp lệ hoặc bị cắt ngắn.")
        nonce, ciphertext = blob[:12], blob[12:]
        plaintext = self._aesgcm.decrypt(nonce, ciphertext, aad.encode("utf-8"))
        return plaintext.decode("utf-8")


def enforce_windows_acl(target_dir: Path, token_file: Optional[Path] = None) -> None:
    """Thiết lập ACL trên ProgramData: chỉ SYSTEM và Administrators được quyền ghi.
    Nếu truyền token_file (ipc_token.txt), giữ quyền chỉ-đọc (R) cho Authenticated Users để Tray UI kết nối IPC."""
    target_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "icacls",
        str(target_dir),
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",   # NT AUTHORITY\SYSTEM
        "*S-1-5-32-544:(OI)(CI)F",  # BUILTIN\Administrators
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise PermissionError(f"Không thể áp đặt Windows ACL: {res.stderr.strip()}")
    if token_file and token_file.exists():
        subprocess.run(
            ["icacls", str(target_dir), "/grant", "*S-1-5-11:(X)"],
            capture_output=True, text=True, check=False,
        )
        subprocess.run(
            [
                "icacls", str(token_file), "/inheritance:r", "/grant:r",
                "*S-1-5-18:F", "*S-1-5-32-544:F", "*S-1-5-11:R",
            ],
            capture_output=True, text=True, check=False,
        )


@dataclass(frozen=True)
class QueuedEvent:
    idempotency_key: str
    payload: dict[str, Any]


class LocalStorage:
    """SQLite WAL + Outbox chống trùng lặp + Secure Wipe."""

    VALID_EVENT_TYPES = {
        "app_start", "app_stop", "domain_query", "blocked_app",
        "blocked_domain", "quota_warning", "locked",
        "unlock_request", "override_granted",
        "clock_tamper", "screen_time", "tray_hidden", "agent_stop",
    }

    def __init__(self, db_path: Path, crypto: LocalCryptoManager) -> None:
        self.db_path = db_path
        self.crypto = crypto
        self.conn = sqlite3.connect(str(db_path), timeout=10.0, check_same_thread=False)
        # Một kết nối dùng chung cho nhiều luồng (sync, DNS/ProcessGuard, IPC, vòng lặp chính):
        # tuần tự hóa để các transaction không lồng/cắt ngang nhau.
        self._lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        with self.conn:
            self.conn.execute("PRAGMA journal_mode = WAL;")
            self.conn.execute("PRAGMA synchronous = NORMAL;")
            self.conn.execute("PRAGMA busy_timeout = 5000;")
            self.conn.execute("PRAGMA secure_delete = ON;")

            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS kv_secrets (
                    key TEXT PRIMARY KEY,
                    enc_value BLOB NOT NULL
                );
            """)
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS event_outbox (
                    idempotency_key TEXT PRIMARY KEY,
                    ts INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    child_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0,
                    policy_id TEXT NOT NULL,
                    synced INTEGER NOT NULL DEFAULT 0
                );
            """)
            self.conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_outbox_unsynced
                ON event_outbox(synced, ts);
            """)

    def put_secret(self, key: str, value: str) -> None:
        enc = self.crypto.encrypt_field(value, aad=f"kv_secrets:{key}")
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO kv_secrets (key, enc_value) VALUES (?, ?)",
                (key, enc),
            )

    def delete_secret(self, key: str) -> None:
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM kv_secrets WHERE key = ?", (key,))

    def get_secret(self, key: str) -> Optional[str]:
        with self._lock:
            row = self.conn.execute(
                "SELECT enc_value FROM kv_secrets WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return None
        return self.crypto.decrypt_field(row[0], aad=f"kv_secrets:{key}")

    def enqueue_event(
        self,
        ts: int,
        device_id: str,
        child_id: str,
        event_type: str,
        subject: str,
        duration_sec: int,
        policy_id: str,
    ) -> str:
        """Tuân thủ nghiêm ngặt lược đồ sự kiện 7 trường của mục F3 + idempotency_key."""
        if event_type not in self.VALID_EVENT_TYPES:
            raise ValueError(f"Loại sự kiện không hợp lệ: {event_type}")

        idem_key = str(uuid.uuid4())
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO event_outbox
                (idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id, synced)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (idem_key, ts, device_id, child_id, event_type, subject, duration_sec, policy_id),
            )
        return idem_key

    def fetch_unsynced_batch(self, limit: int = 100) -> list[QueuedEvent]:
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id
                FROM event_outbox
                WHERE synced = 0
                ORDER BY ts ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            QueuedEvent(
                idempotency_key=r[0],
                payload={
                    "idempotency_key": r[0],
                    "ts": r[1],
                    "device_id": r[2],
                    "child_id": r[3],
                    "type": r[4],
                    "subject": r[5],
                    "duration_sec": r[6],
                    "policy_id": r[7],
                },
            )
            for r in rows
        ]

    def mark_synced(self, keys: list[str]) -> None:
        if not keys:
            return
        placeholders = ",".join("?" for _ in keys)
        with self._lock, self.conn:
            self.conn.execute(
                f"UPDATE event_outbox SET synced = 1 WHERE idempotency_key IN ({placeholders})",
                keys,
            )

    def secure_wipe_all(self) -> None:
        """Thực thi yêu cầu 'Xóa toàn bộ dữ liệu của con tôi' ở bộ đệm Agent."""
        with self._lock:
            with self.conn:
                self.conn.execute("DELETE FROM event_outbox;")
                self.conn.execute("DELETE FROM kv_secrets WHERE key LIKE 'cache:%';")
            # VACUUM phải chạy ngoài transaction để ghi đè trang nhớ vật lý
            self.conn.execute("VACUUM;")