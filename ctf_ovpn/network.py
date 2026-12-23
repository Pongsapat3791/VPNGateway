"""Cross-platform network inspection, overlap detection, OpenVPN discovery, and ping helper."""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

VIRTUAL_IFACE_HINTS = (
    "tun",
    "tap",
    "wintun",
    "openvpn",
    "wireguard",
    "wg",
    "tailscale",
    "zerotier",
    "docker",
    "veth",
    "br-",
    "virbr",
    "vbox",
    "virtualbox",
    "vmware",
    "vmnet",
    "hyper-v",
    "vethernet",
    "wsl",
    "loopback",
    "lo",
)

SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")


@dataclass
class NetworkInterface:
    name: str
    ip: str
    prefix_len: int
    gateway: Optional[str] = None
    description: str = ""
    is_virtual: bool = False

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.ip}/{self.prefix_len}", strict=False)


@dataclass
class NetworkSnapshot:
    platform: str
    interfaces: List[NetworkInterface] = field(default_factory=list)
    default_gateway: Optional[str] = None
    default_interface: Optional[str] = None
    is_wsl: bool = False

    @property
    def physical_interfaces(self) -> List[NetworkInterface]:
        return [iface for iface in self.interfaces if not iface.is_virtual]

    @property
    def lan_subnets(self) -> List[ipaddress.IPv4Network]:
        seen = set()
        nets: List[ipaddress.IPv4Network] = []
        for iface in self.physical_interfaces:
            net = iface.network
            if net not in seen:
                seen.add(net)
                nets.append(net)
        return nets


@dataclass
class PingResult:
    host: str
    ok: bool
    sent: int
    received: int
    loss_pct: Optional[float]
    avg_ms: Optional[float]
    raw_output: str


@dataclass
class OverlapFinding:
    vpn_cidr: str
    lan_cidr: str
    interface: str
    kind: str  # "exact", "vpn_contains_lan", "lan_contains_vpn", "partial"


def is_admin() -> bool:
    """Return True if the current process has Administrator/root privileges."""
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def is_wsl() -> bool:
    """Return True if running inside Windows Subsystem for Linux."""
    if not sys.platform.startswith("linux"):
        return False
    for probe in ("/proc/sys/kernel/osrelease", "/proc/version"):
        try:
            text = Path(probe).read_text(encoding="utf-8", errors="ignore").lower()
            if "microsoft" in text or "wsl" in text:
                return True
        except OSError:
            continue
    return False


def has_tun_device() -> bool:
    """Return True if /dev/net/tun exists (Linux)."""
    if sys.platform == "win32":
        return False
    return os.path.exists("/dev/net/tun")


def is_virtual_name(name: str, description: str = "") -> bool:
    """Heuristically classify virtual/VPN/container interfaces."""
    combined = f"{name} {description}".lower()
    tokens = re.split(r"[^a-z0-9-]+", combined)
    if name.lower() == "lo":
        return True
    for hint in VIRTUAL_IFACE_HINTS:
        if hint in ("lo", "wg"):
            if any(t == hint or re.match(rf"^{hint}\d+$", t) for t in tokens):
                return True
        elif hint in ("tun", "tap"):
            if any(t == hint or re.match(rf"^{hint}\d+$", t) or t.startswith(f"{hint}-") for t in tokens):
                return True
        elif hint in ("br-", "veth"):
            if name.lower().startswith(hint):
                return True
        elif hint in combined:
            return True
    return False


def parse_ipv4_cidr(cidr_str: str) -> ipaddress.IPv4Network:
    """Strictly parse an IPv4 CIDR string (e.g. 10.10.0.0/16)."""
    net = ipaddress.IPv4Network(cidr_str.strip(), strict=False)
    if net.prefixlen < 0 or net.prefixlen > 32:
        raise ValueError(f"Invalid IPv4 prefix length: {cidr_str}")
    return net


def cidr_to_netmask(cidr_str: str) -> Tuple[str, str]:
    """Convert CIDR (e.g. 10.10.0.0/16) to (network_address, netmask)."""
    net = parse_ipv4_cidr(cidr_str)
    return str(net.network_address), str(net.netmask)


def validate_host(host: str) -> str:
    """Validate an IPv4/IPv6 address or safe hostname."""
    cleaned = host.strip()
    if not cleaned or not SAFE_HOST_RE.match(cleaned):
        raise ValueError(f"Invalid host or IP address: {host!r}")
    return cleaned


def find_openvpn_binary() -> Optional[str]:
    """Locate the openvpn executable on Windows or Linux."""
    found = shutil.which("openvpn")
    if found:
        return found
    candidates: List[Path]
    if sys.platform == "win32":
        candidates = [
            Path(r"C:\Program Files\OpenVPN\bin\openvpn.exe"),
            Path(r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe"),
        ]
    else:
        candidates = [
            Path("/usr/sbin/openvpn"),
            Path("/sbin/openvpn"),
            Path("/usr/local/sbin/openvpn"),
            Path("/usr/bin/openvpn"),
        ]
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def find_windows_openvpn_guis() -> List[str]:
    """Locate optional OpenVPN GUI / Connect installs on Windows."""
    if sys.platform != "win32":
        return []
    paths = [
        Path(r"C:\Program Files\OpenVPN\bin\openvpn-gui.exe"),
        Path(r"C:\Program Files\OpenVPN Connect\OpenVPNConnect.exe"),
        Path(r"C:\Program Files (x86)\OpenVPN Connect\OpenVPNConnect.exe"),
    ]
    return [str(p) for p in paths if p.is_file()]


def hidden_subprocess_kwargs() -> dict:
    """Return subprocess kwargs that suppress flashing console windows on Windows."""
    if sys.platform != "win32":
        return {}
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0  # SW_HIDE
    return {
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        "startupinfo": si,
    }


_OVPN_VER_CACHE: dict = {}


def get_openvpn_version(openvpn_bin: Optional[str] = None) -> Optional[str]:
    """Return the first line of `openvpn --version`, or None (cached by path + mtime)."""
    binary = openvpn_bin or find_openvpn_binary()
    if not binary:
        return None
    try:
        mtime = os.path.getmtime(binary)
    except OSError:
        mtime = 0.0
    cache_key = (binary, mtime)
    if cache_key in _OVPN_VER_CACHE:
        return _OVPN_VER_CACHE[cache_key]
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        for line in combined.splitlines():
            line = line.strip()
            if line:
                _OVPN_VER_CACHE[cache_key] = line
                return line
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _run_text(cmd: List[str], timeout: int = 10) -> Tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            **hidden_subprocess_kwargs(),
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, str(exc)


def parse_linux_ip_json(addr_json: str, route_json: str) -> NetworkSnapshot:
    """Parse outputs of `ip -j addr show` and `ip -j route show`."""
    snap = NetworkSnapshot(platform="linux", is_wsl=is_wsl())
    routes = []
    try:
        routes = json.loads(route_json) if route_json.strip() else []
    except json.JSONDecodeError:
        routes = []

    default_gw_by_dev = {}
    for rt in routes:
        if rt.get("dst") == "default" and rt.get("gateway"):
            dev = rt.get("dev")
            if dev and dev not in default_gw_by_dev:
                default_gw_by_dev[dev] = rt["gateway"]
            if snap.default_gateway is None:
                snap.default_gateway = rt["gateway"]
                snap.default_interface = dev

    addrs = []
    try:
        addrs = json.loads(addr_json) if addr_json.strip() else []
    except json.JSONDecodeError:
        addrs = []

    for iface in addrs:
        name = iface.get("ifname", "")
        if not name or name == "lo":
            continue
        oper = (iface.get("operstate") or "").upper()
        flags = set(iface.get("flags") or [])
        if oper == "DOWN" and "UP" not in flags:
            continue
        virt = is_virtual_name(name, iface.get("linkinfo", {}).get("info_kind", ""))
        for ainfo in iface.get("addr_info") or []:
            if ainfo.get("family") != "inet":
                continue
            local_ip = ainfo.get("local")
            prefix = ainfo.get("prefixlen")
            if not local_ip or prefix is None:
                continue
            if local_ip.startswith("127.") or local_ip.startswith("169.254."):
                continue
            snap.interfaces.append(
                NetworkInterface(
                    name=name,
                    ip=local_ip,
                    prefix_len=int(prefix),
                    gateway=default_gw_by_dev.get(name),
                    is_virtual=virt,
                )
            )
    return snap


def parse_windows_netinfo_json(raw_json: str) -> NetworkSnapshot:
    """Parse PowerShell JSON snapshot of Windows IPv4 interfaces and default routes."""
    snap = NetworkSnapshot(platform="win32", is_wsl=False)
    if not raw_json.strip():
        return snap
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return snap
    if isinstance(data, dict):
        data = [data]

    for item in data:
        alias = str(item.get("InterfaceAlias") or "")
        desc = str(item.get("InterfaceDescription") or "")
        ip = str(item.get("IPAddress") or "")
        prefix = item.get("PrefixLength")
        gw = item.get("NextHop") or None
        if not ip or prefix is None:
            continue
        if ip.startswith("127.") or ip.startswith("169.254."):
            continue
        virt = is_virtual_name(alias, desc)
        snap.interfaces.append(
            NetworkInterface(
                name=alias,
                ip=ip,
                prefix_len=int(prefix),
                gateway=str(gw) if gw else None,
                description=desc,
                is_virtual=virt,
            )
        )
        if gw and snap.default_gateway is None and not virt:
            snap.default_gateway = str(gw)
            snap.default_interface = alias

    if snap.default_gateway is None:
        for iface in snap.interfaces:
            if iface.gateway:
                snap.default_gateway = iface.gateway
                snap.default_interface = iface.name
                break
    return snap


def collect_network_snapshot() -> NetworkSnapshot:
    """Collect active IPv4 interfaces, LAN subnets, and default gateway."""
    if sys.platform == "win32":
        ps_cmd = (
            "$routes = @{}; "
            "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue "
            "| Sort-Object RouteMetric,InterfaceMetric "
            "| ForEach-Object { if (-not $routes.ContainsKey($_.InterfaceIndex)) { $routes[$_.InterfaceIndex] = $_.NextHop } }; "
            "$out = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue "
            "| Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } "
            "| ForEach-Object { "
            "  $ad = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue; "
            "  [PSCustomObject]@{ "
            "    InterfaceAlias = $_.InterfaceAlias; "
            "    InterfaceDescription = if ($ad) { $ad.InterfaceDescription } else { '' }; "
            "    IPAddress = $_.IPAddress; "
            "    PrefixLength = $_.PrefixLength; "
            "    NextHop = $routes[$_.InterfaceIndex] "
            "  } "
            "}; "
            "$out | ConvertTo-Json -Compress"
        )
        rc, out = _run_text(["powershell", "-NoProfile", "-Command", ps_cmd], timeout=15)
        if rc == 0:
            return parse_windows_netinfo_json(out)
        return NetworkSnapshot(platform="win32", is_wsl=False)

    rc_a, addr_out = _run_text(["ip", "-j", "addr", "show"])
    rc_r, route_out = _run_text(["ip", "-j", "route", "show"])
    if rc_a == 0 and rc_r == 0:
        return parse_linux_ip_json(addr_out, route_out)
    return _fallback_linux_text_snapshot()


def _fallback_linux_text_snapshot() -> NetworkSnapshot:
    snap = NetworkSnapshot(platform="linux", is_wsl=is_wsl())
    rc_r, route_out = _run_text(["ip", "route", "show"])
    gw_by_dev = {}
    if rc_r == 0:
        for line in route_out.splitlines():
            m = re.match(r"^default\s+via\s+(\S+)\s+dev\s+(\S+)", line.strip())
            if m:
                gw, dev = m.group(1), m.group(2)
                gw_by_dev.setdefault(dev, gw)
                if snap.default_gateway is None:
                    snap.default_gateway = gw
                    snap.default_interface = dev
    rc_a, addr_out = _run_text(["ip", "-4", "-o", "addr", "show"])
    if rc_a == 0:
        for line in addr_out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            name = parts[1]
            if name == "lo":
                continue
            if "inet" in parts:
                idx = parts.index("inet")
                if idx + 1 < len(parts) and "/" in parts[idx + 1]:
                    ip_s, pref_s = parts[idx + 1].split("/", 1)
                    if ip_s.startswith("127.") or ip_s.startswith("169.254."):
                        continue
                    snap.interfaces.append(
                        NetworkInterface(
                            name=name,
                            ip=ip_s,
                            prefix_len=int(pref_s),
                            gateway=gw_by_dev.get(name),
                            is_virtual=is_virtual_name(name),
                        )
                    )
    return snap


def detect_subnet_overlaps(
    vpn_cidrs: Iterable[str],
    interfaces: Iterable[NetworkInterface],
    include_virtual: bool = False,
) -> List[OverlapFinding]:
    """Detect overlaps between VPN/lab CIDRs and local interface subnets."""
    findings: List[OverlapFinding] = []
    seen = set()
    for cidr in vpn_cidrs:
        vpn_net = parse_ipv4_cidr(cidr)
        for iface in interfaces:
            if iface.is_virtual and not include_virtual:
                continue
            lan_net = iface.network
            if not vpn_net.overlaps(lan_net):
                continue
            if vpn_net == lan_net:
                kind = "exact"
            elif vpn_net.supernet_of(lan_net):
                kind = "vpn_contains_lan"
            elif lan_net.supernet_of(vpn_net):
                kind = "lan_contains_vpn"
            else:
                kind = "partial"
            key = (str(vpn_net), str(lan_net), iface.name, kind)
            if key not in seen:
                seen.add(key)
                findings.append(
                    OverlapFinding(
                        vpn_cidr=str(vpn_net),
                        lan_cidr=str(lan_net),
                        interface=iface.name,
                        kind=kind,
                    )
                )
    return findings


def parse_ping_output(host: str, returncode: int, output: str, count: int) -> PingResult:
    """Parse Windows or Linux ping output in a locale-resilient manner."""
    rtts = [
        float(m)
        for m in re.findall(r"time\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms", output, flags=re.IGNORECASE)
    ]
    if not rtts:
        non_summary_lines = [
            ln
            for ln in output.splitlines()
            if not re.search(r"minimum|maximum|average|min/avg/max|rtt\s+", ln, flags=re.IGNORECASE)
        ]
        rtts = [
            float(m)
            for m in re.findall(
                r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", "\n".join(non_summary_lines), flags=re.IGNORECASE
            )
        ]
    loss_match = re.search(r"(\d+(?:\.\d+)?)\s*%", output)
    loss_pct = float(loss_match.group(1)) if loss_match else None

    if rtts:
        received = min(count, len(rtts))
        avg_ms: Optional[float] = round(sum(rtts) / len(rtts), 2)
    else:
        received = 0
        avg_ms = None

    ok = returncode == 0 and (received > 0 or (loss_pct is not None and loss_pct < 100.0))
    if loss_pct is None:
        loss_pct = 0.0 if ok else 100.0
    return PingResult(
        host=host,
        ok=ok,
        sent=count,
        received=received,
        loss_pct=loss_pct,
        avg_ms=avg_ms,
        raw_output=output,
    )


def ping_host(host: str, count: int = 2, timeout_sec: int = 2) -> PingResult:
    """Send ICMP echo requests cross-platform."""
    safe_host = validate_host(host)
    cnt = max(1, min(10, int(count)))
    tmo = max(1, min(15, int(timeout_sec)))
    if sys.platform == "win32":
        cmd = ["ping", "-n", str(cnt), "-w", str(tmo * 1000), safe_host]
    else:
        cmd = ["ping", "-c", str(cnt), "-W", str(tmo), safe_host]
    rc, out = _run_text(cmd, timeout=(cnt * tmo) + 5)
    return parse_ping_output(safe_host, rc, out, cnt)


def get_linux_sysctl(key: str) -> Optional[str]:
    """Read a Linux sysctl value via /proc/sys, returning None if unavailable."""
    if sys.platform == "win32":
        return None
    proc_path = Path("/proc/sys") / key.replace(".", "/")
    try:
        return proc_path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
