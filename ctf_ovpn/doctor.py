"""Cross-platform environment, split-tunnel, server PKI, and ping diagnostics."""

from __future__ import annotations

import datetime
import platform
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .client import SanitizeOptions, sanitize_ovpn_file
from .network import (
    collect_network_snapshot,
    detect_subnet_overlaps,
    find_openvpn_binary,
    find_windows_openvpn_guis,
    get_linux_sysctl,
    get_openvpn_version,
    has_tun_device,
    is_admin,
    is_wsl,
    ping_host,
)
from .server import ServerManager


def collect_doctor_report(
    ovpn_path: Optional[Path] = None,
    server_dir: Optional[Path] = None,
    ping_targets: Optional[List[str]] = None,
) -> Dict:
    """Collect structured diagnostic checks for CLI and GUI."""
    checks: List[Dict[str, str]] = []

    def emit(section: str, level: str, msg: str, hint: str = "") -> None:
        item = {"section": section, "level": level, "message": msg}
        if hint:
            item["hint"] = hint
        checks.append(item)

    emit("system", "OK", f"Python {sys.version.split()[0]} on {platform.system()} ({platform.release()})")

    try:
        import cryptography

        emit("system", "OK", f"cryptography {cryptography.__version__} installed")
    except ImportError:
        emit("system", "FAIL", "cryptography missing", "pip install cryptography")

    admin = is_admin()
    emit(
        "system",
        "OK" if admin else "WARN",
        f"Privileges: {'Administrator/root' if admin else 'standard user (needed for connect/server start)'}",
        "" if admin else ("Open terminal/app as Administrator" if sys.platform == "win32" else "Run with sudo"),
    )

    if is_wsl():
        emit("system", "INFO", "Running inside WSL2")

    ovpn_bin = find_openvpn_binary()
    if ovpn_bin:
        ver = get_openvpn_version(ovpn_bin) or "unknown version"
        emit("openvpn", "OK", f"OpenVPN binary: {ovpn_bin} ({ver})")
    else:
        emit("openvpn", "WARN", "OpenVPN CLI binary not found in PATH or standard install locations")
        if sys.platform == "win32":
            guis = find_windows_openvpn_guis()
            if guis:
                emit("openvpn", "INFO", f"Windows OpenVPN GUI/Connect detected: {', '.join(guis)}")
            else:
                emit(
                    "openvpn",
                    "INFO",
                    "Install OpenVPN Community Edition or OpenVPN Connect to connect .ovpn files.",
                    "winget install OpenVPNTechnologies.OpenVPN",
                )
        else:
            emit(
                "openvpn",
                "INFO",
                "Install OpenVPN package to connect or host VPN tunnels.",
                "sudo apt update && sudo apt install -y openvpn",
            )

    if sys.platform != "win32":
        tun_ok = has_tun_device()
        emit(
            "os",
            "OK" if tun_ok else "WARN",
            f"/dev/net/tun: {'present' if tun_ok else 'missing'}",
            "" if tun_ok else "sudo modprobe tun",
        )
        ip_fwd = get_linux_sysctl("net.ipv4.ip_forward")
        if ip_fwd is not None:
            emit(
                "os",
                "OK" if ip_fwd == "1" else "INFO",
                f"net.ipv4.ip_forward = {ip_fwd}"
                + ("" if ip_fwd == "1" else " (enabled automatically by server firewall script)"),
            )
        rp_all = get_linux_sysctl("net.ipv4.conf.all.rp_filter")
        if rp_all is not None:
            emit(
                "os",
                "OK" if rp_all != "1" else "WARN",
                f"net.ipv4.conf.all.rp_filter = {rp_all}"
                + (" (strict mode can drop asymmetric CTF replies)" if rp_all == "1" else ""),
            )
        iptables = shutil.which("iptables")
        nft = shutil.which("nft")
        emit(
            "os",
            "OK" if (iptables or nft) else "WARN",
            f"Firewall tools: iptables={iptables or 'missing'}, nft={nft or 'missing'}",
        )
    else:
        emit(
            "os",
            "INFO",
            "Windows note: if pings fail over VPN, allow ICMPv4 Echo on the VPN adapter.",
            'New-NetFirewallRule -DisplayName "CTF-OVPN ICMPv4" -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -RemoteAddress "10.8.0.0/24","10.10.0.0/16"',
        )

    snap = collect_network_snapshot()
    if snap.default_gateway:
        emit("network", "OK", f"Default gateway: {snap.default_gateway} via {snap.default_interface}")
    else:
        emit("network", "WARN", "Could not detect default IPv4 gateway")

    if snap.physical_interfaces:
        for iface in snap.physical_interfaces:
            emit(
                "network",
                "INFO",
                f"LAN interface '{iface.name}': {iface.ip}/{iface.prefix_len} (network {iface.network})",
            )
    else:
        emit("network", "WARN", "No active physical IPv4 LAN interface detected")

    if ovpn_path is not None:
        try:
            res, _ = sanitize_ovpn_file(ovpn_path, options=SanitizeOptions(), snapshot=snap)
            emit(
                "ovpn",
                "OK",
                f"Parsed .ovpn (remotes={res.remote_endpoints or ['none']}, proto={res.proto or 'udp'})",
            )
            if res.removed:
                emit(
                    "ovpn",
                    "WARN",
                    f"Would strip {len(res.removed)} directive(s) for split-tunnel/safety: {', '.join(res.removed)}",
                )
            else:
                emit("ovpn", "OK", "No redirect-gateway / unsafe script directives found in file")
            for warn in res.warnings:
                emit("ovpn", "WARN", warn)
        except Exception as exc:
            emit("ovpn", "FAIL", f"Failed to inspect .ovpn: {exc}")

    if server_dir is not None:
        mgr = ServerManager(server_dir)
        if not mgr.exists():
            emit("server", "FAIL", f"Server directory is not initialized: {server_dir}")
        else:
            try:
                cfg = mgr.load_config()
                emit(
                    "server",
                    "OK",
                    f"Server config: {cfg.public_host}:{cfg.port}/{cfg.proto}, VPN={cfg.vpn_subnet}, NAT={cfg.nat}",
                )
                now = datetime.datetime.now(datetime.timezone.utc)
                for label, path in (("CA", mgr.pki.ca_cert_path), ("Server", mgr.pki.server_cert_path)):
                    exp = mgr.pki.get_cert_expiry(path)
                    days_left = (exp - now).days
                    lvl = "OK" if days_left > 30 else ("WARN" if days_left > 0 else "FAIL")
                    emit("server", lvl, f"{label} certificate expires in {days_left} day(s) ({exp.date().isoformat()})")
                emit(
                    "server",
                    "OK" if mgr.pki.crl_path.is_file() else "FAIL",
                    f"CRL file: {'present' if mgr.pki.crl_path.is_file() else 'missing'}",
                )
                overlaps = detect_subnet_overlaps([cfg.vpn_subnet], snap.interfaces, include_virtual=True)
                for ov in overlaps:
                    emit(
                        "server",
                        "WARN",
                        f"Server VPN subnet {ov.vpn_cidr} overlaps local {ov.lan_cidr} ({ov.interface}, {ov.kind})",
                    )
                if not overlaps:
                    emit("server", "OK", "Server VPN subnet does not overlap detected local interfaces")
            except Exception as exc:
                emit("server", "FAIL", f"Failed to inspect server dir: {exc}")

    if ping_targets:
        for host in ping_targets:
            try:
                pr = ping_host(host, count=2, timeout_sec=2)
                rtt = f"{pr.avg_ms} ms" if pr.avg_ms is not None else "n/a"
                emit("ping", "OK" if pr.ok else "FAIL", f"ping {pr.host}: {pr.received}/{pr.sent} received (avg {rtt})")
            except ValueError as exc:
                emit("ping", "FAIL", str(exc))

    failures = sum(1 for c in checks if c["level"] == "FAIL")
    warnings = sum(1 for c in checks if c["level"] == "WARN")
    return {"checks": checks, "failures": failures, "warnings": warnings}


def run_doctor(
    ovpn_path: Optional[Path] = None,
    server_dir: Optional[Path] = None,
    ping_targets: Optional[List[str]] = None,
) -> int:
    """Print diagnostic report and return 0 if no [FAIL] checks occurred."""
    report = collect_doctor_report(ovpn_path=ovpn_path, server_dir=server_dir, ping_targets=ping_targets)
    print("=== ctf-ovpn doctor ===")
    current_section = None
    headers = {
        "ovpn": f"\n--- Checking .ovpn: {ovpn_path} ---",
        "server": f"\n--- Checking server dir: {server_dir} ---",
        "ping": "\n--- Ping checks ---",
    }
    for item in report["checks"]:
        sec = item["section"]
        if sec in headers and sec != current_section:
            print(headers[sec])
        current_section = sec
        print(f"[{item['level']}] {item['message']}")
    print(f"\nSummary: {report['failures']} failure(s).")
    return 0 if report["failures"] == 0 else 1
