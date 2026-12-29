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
_FIREFOX_DOH_KEY = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
_KNOWN_DOH_IPS = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112"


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
    """Tắt DNS-over-HTTPS (Secure DNS) trên Chrome, Edge, Brave và Firefox bằng Group Policy Registry."""
    if os.name != "nt":
        return
    for subkey in _DOH_POLICY_KEYS:
        try:
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
        except Exception:
            pass
    try:
        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, _FIREFOX_DOH_KEY) as key:
            winreg.SetValueEx(key, "Enabled", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(key, "Locked", 0, winreg.REG_DWORD, 1)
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
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _FIREFOX_DOH_KEY, 0, winreg.KEY_SET_VALUE) as key:
            for val in ("Enabled", "Locked"):
                try:
                    winreg.DeleteValue(key, val)
                except Exception:
                    pass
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
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=OGK_Block_DoT_853"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        r = subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=OGK_Block_DoT_853", "dir=out", "action=block",
                "protocol=TCP", "remoteport=853",
            ],
            capture_output=True, text=True, timeout=5, check=False,
        )
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=OGK_Block_DoH_IPs"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=OGK_Block_DoH_IPs", "dir=out", "action=block",
                "protocol=TCP", "remoteport=443", f"remoteip={_KNOWN_DOH_IPS}",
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
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=OGK_Block_DoH_IPs"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return r.returncode == 0
    except Exception:
        return False