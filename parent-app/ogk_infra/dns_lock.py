from __future__ import annotations

import os
import subprocess

if os.name == "nt":
    import winreg


_DOH_POLICY_KEYS = [
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\Microsoft\Edge",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
]


def list_active_windows_interfaces() -> list[str]:
    if os.name != "nt":
        return []
    try:
        res = subprocess.run(
            ["netsh", "interface", "show", "interface"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        names: list[str] = []
        for line in res.stdout.splitlines():
            if "Connected" in line:
                parts = line.split(None, 3)
                if len(parts) == 4:
                    names.append(parts[3].strip())
        return names
    except Exception:
        return []


def flush_dns_cache() -> None:
    if os.name != "nt":
        return
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except Exception:
        pass


def disable_browser_doh() -> None:
    """Tắt DNS-over-HTTPS (Secure DNS) trên Chrome, Edge, Brave bằng Group Policy Registry."""
    if os.name != "nt":
        return
    for subkey in _DOH_POLICY_KEYS:
        try:
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
        except Exception:
            pass


def restore_browser_doh() -> None:
    """Gỡ cấu hình ép tắt DoH khi dừng dịch vụ."""
    if os.name != "nt":
        return
    for subkey in _DOH_POLICY_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, "DnsOverHttpsMode")
        except Exception:
            pass


def lock_dns_to_localhost(interface_name: str | None = None) -> list[str]:
    if os.name != "nt":
        return []
    targets = [interface_name] if interface_name else list_active_windows_interfaces()
    applied: list[str] = []
    for iface in targets:
        try:
            ps_cmd = (
                f"Set-DnsClientServerAddress -InterfaceAlias '{iface.replace(chr(39), chr(39)*2)}' "
                f"-ServerAddresses @('127.0.0.1', '::1')"
            )
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=8, check=False,
            )
            if r.returncode == 0:
                applied.append(iface)
        except Exception:
            pass
    return applied


def restore_dns_dhcp(interface_name: str | None = None) -> list[str]:
    if os.name != "nt":
        return []
    targets = [interface_name] if interface_name else list_active_windows_interfaces()
    restored: list[str] = []
    for iface in targets:
        try:
            ps_cmd = (
                f"Set-DnsClientServerAddress -InterfaceAlias '{iface.replace(chr(39), chr(39)*2)}' "
                f"-ResetServerAddresses"
            )
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=8, check=False,
            )
            if r.returncode == 0:
                restored.append(iface)
        except Exception:
            pass
    return restored


def block_dot_firewall() -> bool:
    if os.name != "nt":
        return False
    try:
        r = subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=OGK_Block_DoT_853", "dir=out", "action=block",
                "protocol=TCP", "remoteport=853",
            ],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


def unblock_dot_firewall() -> bool:
    if os.name != "nt":
        return False
    try:
        r = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=OGK_Block_DoT_853"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return r.returncode == 0
    except Exception:
        return False


_HOSTS_PATH = r"C:\Windows\System32\drivers\etc\hosts"
_HOSTS_BEGIN = "# BEGIN OGK BLOCKLIST"
_HOSTS_END = "# END OGK BLOCKLIST"


def _strip_ogk_hosts(content: str) -> str:
    lines = content.splitlines()
    out: list[str] = []
    skip = False
    for line in lines:
        if line.strip() == _HOSTS_BEGIN:
            skip = True
            continue
        if line.strip() == _HOSTS_END:
            skip = False
            continue
        if not skip:
            out.append(line)
    while out and out[-1].strip() == "":
        out.pop()
    return "\n".join(out) + ("\n" if out else "")


def sync_hosts_blocklist(domains: list[str]) -> bool:
    """Đồng bộ danh sách tên miền bị chặn vào tệp hosts của Windows (bổ trợ cho DNS Proxy 127.0.0.1:53)."""
    if os.name != "nt":
        return False
    try:
        try:
            with open(_HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                base = _strip_ogk_hosts(f.read())
        except FileNotFoundError:
            base = ""
        entries: list[str] = []
        seen: set[str] = set()
        for raw in domains:
            d = str(raw).strip().lower().lstrip("*.").rstrip(".")
            if not d or "." not in d or " " in d:
                continue
            variants = [d]
            if not d.startswith("www."):
                variants.append("www." + d)
            if not d.startswith("m."):
                variants.append("m." + d)
            for host in variants:
                if host not in seen:
                    seen.add(host)
                    entries.append(f"0.0.0.0 {host}")
                    entries.append(f":: {host}")
        if entries:
            block = "\n" + _HOSTS_BEGIN + "\n" + "\n".join(entries) + "\n" + _HOSTS_END + "\n"
            new_content = base + block
        else:
            new_content = base
        with open(_HOSTS_PATH, "w", encoding="utf-8") as f:
            f.write(new_content)
        return True
    except Exception:
        return False


def clear_hosts_blocklist() -> bool:
    """Xóa sạch khối chặn của OGK khỏi tệp hosts khi dừng dịch vụ."""
    return sync_hosts_blocklist([])