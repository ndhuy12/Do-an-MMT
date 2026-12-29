"""DNS Proxy cục bộ lắng nghe trên 127.0.0.1:53 và [::1]:53 (UDP).
Xử lý trực tiếp gói tin DNS theo RFC 1035:
- Bỏ qua hậu tố nội bộ (.lan, .local...) -> trả NXDOMAIN.
- Chặn DoH Canary / Endpoint -> trả NXDOMAIN (RCODE=3).
- Cưỡng chế SafeSearch -> trả CNAME + A cho IPv4 và NODATA cho AAAA/HTTPS.
- Lọc tên miền & tên miền con bằng Reverse-Domain Trie (6 nhóm + danh sách chặn).
- Chuyển tiếp truy vấn hợp lệ lên Upstream DNS (8.8.8.8:53, dự phòng 1.1.1.1:53).
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import socket
import struct
import threading
import time
from typing import Callable

from .domain_trie import (
    DOH_CANARY_AND_ENDPOINTS,
    SAFESEARCH_MAP,
    ReverseDomainTrie,
    build_default_trie,
    extract_second_level_domain,
)

QTYPE_A = 1
QTYPE_CNAME = 5
QTYPE_AAAA = 28
QTYPE_SVCB = 64
QTYPE_HTTPS = 65
QCLASS_IN = 1


def encode_qname(domain: str) -> bytes:
    parts = [p for p in domain.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts) + b"\x00"


def parse_qname(packet: bytes, offset: int = 12) -> tuple[str, int]:
    labels: list[str] = []
    idx = offset
    length = len(packet)
    while idx < length:
        lab_len = packet[idx]
        if lab_len == 0:
            idx += 1
            break
        if (lab_len & 0xC0) == 0xC0:
            idx += 2
            break
        idx += 1
        labels.append(packet[idx : idx + lab_len].decode("ascii", errors="ignore"))
        idx += lab_len
    return ".".join(labels).lower(), idx


def parse_dns_question(packet: bytes) -> tuple[int, str, int, int, int] | None:
    if len(packet) < 17:
        return None
    txid, _flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        return None
    qname, idx = parse_qname(packet, 12)
    if idx + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[idx : idx + 4])
    return txid, qname, qtype, qclass, idx + 4


def build_dns_query(domain: str, qtype: int = QTYPE_A, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = encode_qname(domain) + struct.pack("!HH", qtype, QCLASS_IN)
    return header + question


def build_nxdomain_response(query: bytes, question_end: int) -> bytes:
    txid = query[:2]
    header = txid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
    return header + query[12:question_end]


def build_nodata_response(query: bytes, question_end: int) -> bytes:
    txid = query[:2]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
    return header + query[12:question_end]


def build_a_response(query: bytes, question_end: int, ipv4_str: str, ttl: int = 60) -> bytes:
    txid = query[:2]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    question = query[12:question_end]
    rdata = socket.inet_aton(ipv4_str)
    answer = struct.pack("!HHHLH", 0xC00C, QTYPE_A, QCLASS_IN, ttl, 4) + rdata
    return header + question + answer


def build_safesearch_cname_a_response(
    query: bytes, question_end: int, cname_target: str, ipv4_str: str, ttl: int = 60
) -> bytes:
    txid = query[:2]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 2, 0, 0)
    question = query[12:question_end]

    cname_wire = encode_qname(cname_target)
    ans_cname = struct.pack("!HHHLH", 0xC00C, QTYPE_CNAME, QCLASS_IN, ttl, len(cname_wire)) + cname_wire

    rdata_ip = socket.inet_aton(ipv4_str)
    ans_a = cname_wire + struct.pack("!HHLH", QTYPE_A, QCLASS_IN, ttl, 4) + rdata_ip

    return header + question + ans_cname + ans_a


def build_cname_response(query: bytes, question_end: int, cname_target: str, ttl: int = 60) -> bytes:
    txid = query[:2]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    question = query[12:question_end]
    cname_wire = encode_qname(cname_target)
    ans_cname = struct.pack("!HHHLH", 0xC00C, QTYPE_CNAME, QCLASS_IN, ttl, len(cname_wire)) + cname_wire
    return header + question + ans_cname


def _normalize_domain_entry(raw: str) -> str:
    d = str(raw).strip().lower()
    for prefix in ("https://", "http://"):
        if d.startswith(prefix):
            d = d[len(prefix):]
    d = d.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
    return d.lstrip("*.").strip(".")


class PolicySnapshot:
    def __init__(self, policy_doc: dict | None = None) -> None:
        self._lock = threading.RLock()
        self.trie: ReverseDomainTrie = build_default_trie()
        self.categories: dict[str, str] = {
            "education": "allow",
            "entertainment": "limit",
            "social": "limit",
            "games": "limit",
            "inappropriate": "block",
            "uncategorized": "allow",
        }
        self.schedule: list[str] = ["0" * 14 + "1" * 28 + "0" * 6] * 7
        self.quota_min: list[int] = [120] * 7
        self.safesearch: bool = True
        self.auto_close: bool = True
        self.policy_id: int | None = None
        self.policy_version: int = 0
        self.blocked_apps: list[dict[str, str]] = []
        self.allowed_apps: list[dict[str, str]] = []
        self.exhausted_groups: set[str] = set()
        if policy_doc:
            self.update(policy_doc)

    def update(self, doc: dict) -> None:
        cleaned_blocked = [
            d for raw in (doc.get("blocked_domains") or [])
            if (d := _normalize_domain_entry(raw))
        ]
        with self._lock:
            self.categories = dict(doc.get("categories") or self.categories)
            self.schedule = list(doc.get("schedule") or self.schedule)
            self.quota_min = list(doc.get("quota_min") or self.quota_min)
            self.safesearch = bool(doc.get("safesearch", True))
            self.auto_close = bool(doc.get("auto_close", True))
            self.policy_id = doc.get("policy_id")
            self.policy_version = int(doc.get("policy_version", 0))
            self.blocked_apps = list(doc.get("blocked_apps") or [])
            self.allowed_apps = list(doc.get("allowed_apps") or [])
            self.trie = build_default_trie(cleaned_blocked)

    def set_exhausted_groups(self, groups: set[str]) -> None:
        with self._lock:
            self.exhausted_groups = {g.strip().lower() for g in groups if g}

    def is_time_allowed_now(
        self, used_sec_today: int, extra_minutes_today: int = 0, now_dt: dt.datetime | None = None
    ) -> tuple[bool, str]:
        now = now_dt or dt.datetime.now()
        weekday = now.weekday()
        slot = now.hour * 2 + (1 if now.minute >= 30 else 0)
        with self._lock:
            sched_row = self.schedule[weekday] if weekday < len(self.schedule) else ("1" * 48)
            quota_m = (self.quota_min[weekday] if weekday < len(self.quota_min) else 120) + extra_minutes_today
        if slot < len(sched_row) and sched_row[slot] == "0":
            return False, "Ngoài khung giờ được phép sử dụng trong lịch tuần"
        if used_sec_today >= quota_m * 60:
            return False, f"Đã hết hạn mức thời gian trong ngày ({quota_m} phút)"
        return True, "OK"

    def evaluate_domain(
        self, qname: str, used_sec_today: int = 0, extra_minutes_today: int = 0
    ) -> tuple[str, str, str]:
        q = qname.strip().lower().rstrip(".")
        local_suffixes = (".lan", ".local", ".home", ".home.arpa", ".internal")
        if not q or "." not in q or q.endswith(local_suffixes):
            return "LOCAL_NXDOMAIN", "system", "Bỏ qua hậu tố DNS nội bộ"

        if q in DOH_CANARY_AND_ENDPOINTS or any(q.endswith("." + d) for d in DOH_CANARY_AND_ENDPOINTS):
            return "DOH_BLOCK", "system", "Chặn DNS-over-HTTPS (DoH) để đảm bảo bộ lọc an toàn"

        with self._lock:
            is_custom, cat = self.trie.lookup(q)
            cat_rule = self.categories.get(cat, "allow")
            ss_enabled = self.safesearch
            exhausted = cat in self.exhausted_groups

        if is_custom:
            return "BLOCK", cat, f"Tên miền '{q}' nằm trong danh sách chặn của phụ huynh"

        if ss_enabled and q in SAFESEARCH_MAP and cat == "uncategorized":
            cname, ip = SAFESEARCH_MAP[q]
            return "SAFESEARCH", cat, f"{cname}|{ip}"

        if cat_rule == "block":
            return "BLOCK", cat, f"Nhóm nội dung '{cat}' đang bị khóa hoàn toàn"

        if exhausted and cat_rule != "allow":
            return "BLOCK", cat, f"Đã hết ngân sách thời gian riêng của nhóm '{cat}'"

        if cat_rule == "limit":
            ok, reason = self.is_time_allowed_now(used_sec_today, extra_minutes_today)
            if not ok:
                return "BLOCK", cat, f"Nhóm '{cat}' bị giới hạn: {reason}"

        if ss_enabled and q in SAFESEARCH_MAP:
            cname, ip = SAFESEARCH_MAP[q]
            return "SAFESEARCH", cat, f"{cname}|{ip}"

        return "ALLOW", cat, "Hợp lệ"


def _disable_udp_connreset(sock: socket.socket) -> None:
    try:
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass


def _set_exclusive_bind(sock: socket.socket) -> None:
    """Chiem cong DNS doc quyen.

    Tren Windows, SO_REUSEADDR cho phep tien trinh KHAC bind de len cung 127.0.0.1:53 va
    "cuop" goi tin (vd. 2 service OGKAgent + OGKAgentService cung chay) -> chinh sach chan
    web ap dung khong on dinh. Dung SO_EXCLUSIVEADDRUSE de instance thu hai bind that bai ro rang.
    """
    excl = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
    if excl is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, excl, 1)
            return
        except OSError:
            pass
    if not hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)


class LocalDNSProxy:
    def __init__(
        self,
        policy: PolicySnapshot,
        bind_host: str = "127.0.0.1",
        bind_port: int = 53,
        upstream: tuple[str, int] = ("8.8.8.8", 53),
        fallback_upstream: tuple[str, int] = ("1.1.1.1", 53),
        get_runtime_state_fn: Callable[[], tuple[int, int, bool]] | None = None,
        on_event_fn: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.policy = policy
        self.bind_addr = (bind_host, bind_port)
        self.upstream = upstream
        self.fallback_upstream = fallback_upstream
        self.get_runtime_state_fn = get_runtime_state_fn or (lambda: (0, 0, True))
        self.on_event_fn = on_event_fn
        self._sock: socket.socket | None = None
        self._sock6: socket.socket | None = None
        self._running = False
        self._thread: threading.Thread | None = None
        self._thread6: threading.Thread | None = None
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        self.latencies_ms: list[float] = []

    @property
    def actual_port(self) -> int:
        if self._sock:
            return int(self._sock.getsockname()[1])
        return self.bind_addr[1]

    @property
    def has_ipv6(self) -> bool:
        return self._sock6 is not None

    def start(self) -> None:
        if self._running:
            return
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _set_exclusive_bind(self._sock)
        _disable_udp_connreset(self._sock)
        self._sock.bind(self.bind_addr)
        self._sock.settimeout(0.5)

        if self.bind_addr[0] in ("127.0.0.1", "0.0.0.0"):
            try:
                sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                _set_exclusive_bind(sock6)
                _disable_udp_connreset(sock6)
                sock6.bind(("::1", self.actual_port))
                sock6.settimeout(0.5)
                self._sock6 = sock6
            except OSError:
                self._sock6 = None

        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=16, thread_name_prefix="OGK-DNSWorker"
        )
        self._running = True
        self._thread = threading.Thread(
            target=self._serve_loop, args=(self._sock,), name="OGK-DNSProxy-v4", daemon=True
        )
        self._thread.start()

        if self._sock6 is not None:
            self._thread6 = threading.Thread(
                target=self._serve_loop, args=(self._sock6,), name="OGK-DNSProxy-v6", daemon=True
            )
            self._thread6.start()

    def stop(self) -> None:
        self._running = False
        for s in (self._sock, self._sock6):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        self._sock = None
        self._sock6 = None
        for t in (self._thread, self._thread6):
            if t and t.is_alive():
                t.join(timeout=2.0)
        self._thread = None
        self._thread6 = None
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def _serve_loop(self, sock: socket.socket | None = None) -> None:
        target_sock = sock or self._sock
        while self._running and target_sock is not None:
            try:
                data, client_addr = target_sock.recvfrom(4096)
            except (socket.timeout, ConnectionResetError):
                continue
            except OSError:
                if not self._running:
                    break
                continue

            if self._executor is not None:
                try:
                    self._executor.submit(self._handle_packet, data, client_addr, target_sock)
                except RuntimeError:
                    break
            else:
                self._handle_packet(data, client_addr, target_sock)

    def _forward_upstream(self, data: bytes) -> bytes:
        last_err: OSError | None = None
        for target in (self.upstream, self.fallback_upstream):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                    up.settimeout(2.5)
                    up.sendto(data, target)
                    up_resp, _ = up.recvfrom(4096)
                    return up_resp
            except OSError as exc:
                last_err = exc
        raise last_err or OSError("Upstream DNS unreachable")

    def _handle_packet(
        self,
        data: bytes,
        client_addr: tuple,
        reply_sock: socket.socket | None = None,
    ) -> None:
        t0 = time.perf_counter()
        parsed = parse_dns_question(data)
        sock = reply_sock or self._sock
        if not parsed or not sock:
            return
        _txid, qname, qtype, _qclass, q_end = parsed
        used_sec, extra_min, monitoring_active = self.get_runtime_state_fn()

        try:
            if not monitoring_active:
                sock.sendto(self._forward_upstream(data), client_addr)
                return

            action, _cat, info = self.policy.evaluate_domain(qname, used_sec, extra_min)

            if action in ("DOH_BLOCK", "LOCAL_NXDOMAIN"):
                sock.sendto(build_nxdomain_response(data, q_end), client_addr)
            elif action == "BLOCK":
                if qtype == QTYPE_A:
                    resp = build_a_response(data, q_end, "0.0.0.0", ttl=10)
                else:
                    resp = build_nxdomain_response(data, q_end)
                if self.on_event_fn:
                    try:
                        self.on_event_fn("blocked_domain", qname, info)
                    except Exception:
                        pass
                sock.sendto(resp, client_addr)
            elif action == "SAFESEARCH":
                cname, ip = info.split("|", 1)
                if qtype == QTYPE_A:
                    resp = build_safesearch_cname_a_response(data, q_end, cname, ip, ttl=60)
                    sock.sendto(resp, client_addr)
                    if self.on_event_fn:
                        self.on_event_fn("domain_query", extract_second_level_domain(qname), f"SafeSearch -> {cname}")
                elif qtype == QTYPE_CNAME:
                    sock.sendto(build_cname_response(data, q_end, cname, ttl=60), client_addr)
                elif qtype in (QTYPE_AAAA, QTYPE_HTTPS, QTYPE_SVCB):
                    sock.sendto(build_nodata_response(data, q_end), client_addr)
                else:
                    sock.sendto(self._forward_upstream(data), client_addr)
            else:
                sock.sendto(self._forward_upstream(data), client_addr)
                if self.on_event_fn and qtype == QTYPE_A:
                    self.on_event_fn("domain_query", extract_second_level_domain(qname), "Allowed")
        except Exception as exc:
            print(f"[DNSProxy ERROR] {qname}: {exc}", flush=True)
        finally:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if len(self.latencies_ms) < 5000:
                self.latencies_ms.append(dt_ms)