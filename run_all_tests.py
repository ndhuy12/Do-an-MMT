"""Chạy toàn bộ bộ kiểm thử tự động OpenGuard Kids (Server + Child-Agent + DNS/ProcessGuard + E2E Integration).
Cách chạy:
    python run_all_tests.py
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

SUITES = [
    ("1/4 OGK-Server (Unit, Security, RBAC, API, WebSocket, 2FA, CSV/PDF)", ROOT / "backend-server" / "ogk-server", ["tests"], {}),
    ("2/4 OGK Child-Agent (TrustedClock, AES-GCM, Outbox, Sync, Watchdog)", ROOT / "child-agent", ["tests"], {"PYTHONPATH": str(ROOT / "child-agent" / "src")}),
    ("3/4 OGK Infra (DNS Proxy RFC 1035, 217-Domain Trie, SafeSearch, SHA-256)", ROOT / "parent-app", ["tests"], {"PYTHONPATH": str(ROOT / "parent-app")}),
    ("4/4 End-to-End Integration (6 Kịch bản tích hợp đầy đủ)", ROOT, ["tests/test_e2e_integration.py"], {}),
]


def _pick_python() -> str:
    venv_py = ROOT / ".venv" / "Scripts" / "python.exe"
    if venv_py.is_file():
        probe = subprocess.run(
            [str(venv_py), "-m", "pytest", "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if probe.returncode == 0:
            return str(venv_py)
    return sys.executable


def main() -> int:
    py_exe = _pick_python()
    failed = []
    for title, cwd, args, extra_env in SUITES:
        print(f"\n{'=' * 74}\n  {title}\n{'=' * 74}", flush=True)
        env = os.environ.copy()
        env.update(extra_env)
        res = subprocess.run([py_exe, "-m", "pytest", "-v", *args], cwd=str(cwd), env=env)
        if res.returncode != 0:
            failed.append(title)
    print("\n" + "=" * 74)
    if failed:
        print("KET QUA: CO SUITE THAT BAI:", failed)
        return 1
    print("KET QUA: 100% TAT CA BO KIEM THU DEU DAT (PASS)!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
