"""OpenVPN client .ovpn sanitizer (split-tunnel, LAN preservation, hook stripping) & connector."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from .network import (
    NetworkSnapshot,
    OverlapFinding,
    cidr_to_netmask,
    collect_network_snapshot,
    detect_subnet_overlaps,
    find_openvpn_binary,
    has_tun_device,
    is_admin,
    parse_ipv4_cidr,
    ping_host,
)
from .pki import write_secret_text

BLOCK_TAG_RE = re.compile(r"^<([A-Za-z0-9_-]+)>$")
SCRIPT_HOOK_DIRECTIVES = {
    "script-security",
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "tls-verify",
    "learn-address",
    "client-connect",
    "client-disconnect",
    "plugin",
    "auth-user-pass-verify",
}
REDIRECT_DIRECTIVES = {
    "redirect-gateway",
    "redirect-private",
    "block-outside-dns",
}
PATH_DIRECTIVES = {
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "auth-user-pass",
}
DEFAULT_PULL_FILTERS = [
    'pull-filter ignore "redirect-gateway"',
    'pull-filter ignore "redirect-private"',
    'pull-filter ignore "block-outside-dns"',
]
DNS_PULL_FILTERS = [
    'pull-filter ignore "dhcp-option DNS"',
    'pull-filter ignore "dhcp-option DOMAIN"',
    'pull-filter ignore "dhcp-option DOMAIN-SEARCH"',
]


@dataclass
class SanitizeOptions:
    keep_local_dns: bool = True
    allow_scripts: bool = False
    no_pull_routes: bool = False
    lab_cidrs: List[str] = field(default_factory=list)
    keep_lan_cidrs: List[str] = field(default_factory=list)
    resolve_relative_paths: bool = True


@dataclass
class SanitizeResult:
    output_text: str
    removed: List[str] = field(default_factory=list)
    added: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    static_routes: List[str] = field(default_factory=list)
    remote_endpoints: List[str] = field(default_factory=list)
    proto: Optional[str] = None
    needs_auth_user_pass: bool = False
    inline_auth_user_pass: bool = False
    overlaps: List[OverlapFinding] = field(default_factory=list)


def _split_directive(line: str) -> Tuple[str, str]:
    parts = line.split(None, 1)
    if not parts:
        return "", ""
    if len(parts) == 1:
        return parts[0].lower(), ""
    return parts[0].lower(), parts[1].strip()


def _parse_route_args_to_cidr(args: str) -> Optional[str]:
    tokens = args.split()
    if not tokens:
        return None
    target = tokens[0]
    try:
        if "/" in target:
            return str(parse_ipv4_cidr(target))
        net_ip = ipaddress.IPv4Address(target)
        if len(tokens) >= 2:
            try:
                mask = ipaddress.IPv4Address(tokens[1])
                return str(ipaddress.IPv4Network(f"{net_ip}/{mask}", strict=False))
            except ValueError:
                pass
        return str(ipaddress.IPv4Network(f"{net_ip}/32", strict=False))
    except ValueError:
        return None


def _is_dns_dhcp_option(args: str) -> bool:
    tokens = args.split()
    if not tokens:
        return False
    return tokens[0].upper() in {"DNS", "DNS6", "DOMAIN", "DOMAIN-SEARCH"}


def _resolve_relative_directive_path(
    directive: str, args: str, source_dir: Optional[Path]
) -> Tuple[str, Optional[str]]:
    if not source_dir or not args:
        return args, None
    tokens = args.split()
    first = tokens[0].strip('"').strip("'")
    # auth-user-pass can be bare with no filename (prompts interactively)
    if not first or first.startswith("["):
        return args, None
    candidate = Path(first)
    if candidate.is_absolute():
        return args, None
    resolved = (source_dir / candidate).resolve()
    if resolved.is_file():
        rest = (" " + " ".join(tokens[1:])) if len(tokens) > 1 else ""
        posix_path = resolved.as_posix()
        return f'"{posix_path}"{rest}', f"Resolved relative {directive} path -> {posix_path}"
    return args, None


def sanitize_ovpn_text(
    raw_text: str,
    options: Optional[SanitizeOptions] = None,
    source_dir: Optional[Path] = None,
    snapshot: Optional[NetworkSnapshot] = None,
) -> SanitizeResult:
    """Sanitize an OpenVPN client profile for CTF split-tunneling and LAN safety."""
    opts = options or SanitizeOptions()
    res = SanitizeResult(output_text="")

    # Validate user-specified CIDRs upfront
    extra_lab_cidrs = [str(parse_ipv4_cidr(c)) for c in opts.lab_cidrs]
    keep_lan_cidrs = [str(parse_ipv4_cidr(c)) for c in opts.keep_lan_cidrs]
    for lab in extra_lab_cidrs:
        lab_net = parse_ipv4_cidr(lab)
        for keep in keep_lan_cidrs:
            if lab_net.overlaps(parse_ipv4_cidr(keep)):
                raise ValueError(
                    f"--lab-cidr {lab} overlaps --keep-lan-cidr {keep}. Pick non-overlapping routes."
                )

    out_lines: List[str] = []
    in_tag: Optional[str] = None
    seen_client = False
    seen_auth_user_pass = False
    seen_inline_auth = False
    existing_pull_filters = set()

    for raw_line in raw_text.splitlines():
        stripped = raw_line.strip()

        if in_tag is not None:
            out_lines.append(raw_line)
            if stripped == f"</{in_tag}>":
                in_tag = None
            continue

        open_match = BLOCK_TAG_RE.match(stripped)
        if open_match:
            in_tag = open_match.group(1)
            if in_tag.lower() == "auth-user-pass":
                seen_inline_auth = True
            out_lines.append(raw_line)
            continue

        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            out_lines.append(raw_line)
            continue

        directive, args = _split_directive(stripped)

        if directive == "client":
            seen_client = True
        elif directive == "remote" and args:
            res.remote_endpoints.append(args)
        elif directive == "proto" and args:
            res.proto = args.lower()
        elif directive == "auth-user-pass":
            seen_auth_user_pass = True
        elif directive in ("comp-lzo", "compress"):
            res.warnings.append(
                f"Legacy compression directive detected (`{stripped}`). Some OpenVPN 2.6 servers reject it."
            )
        elif directive == "route-nopull" and not opts.no_pull_routes:
            res.warnings.append(
                "Profile already contains `route-nopull`: server-pushed CTF lab routes will NOT apply unless added via --lab-cidr."
            )

        if directive in REDIRECT_DIRECTIVES:
            res.removed.append(stripped)
            out_lines.append(f"# [ctf-ovpn removed] {stripped}")
            continue

        if directive == "dhcp-option" and opts.keep_local_dns and _is_dns_dhcp_option(args):
            res.removed.append(stripped)
            out_lines.append(f"# [ctf-ovpn removed] {stripped}")
            continue

        if directive in SCRIPT_HOOK_DIRECTIVES and not opts.allow_scripts:
            res.removed.append(stripped)
            res.warnings.append(
                f"Stripped potentially unsafe directive `{stripped}` (use --allow-scripts to keep)."
            )
            out_lines.append(f"# [ctf-ovpn removed] {stripped}")
            continue

        if directive == "pull-filter":
            normalized = " ".join(stripped.split())
            existing_pull_filters.add(normalized)

        if directive == "route" and args:
            if "net_gateway" not in args.split():
                parsed_cidr = _parse_route_args_to_cidr(args)
                if parsed_cidr:
                    res.static_routes.append(parsed_cidr)

        if directive in PATH_DIRECTIVES and opts.resolve_relative_paths and args:
            new_args, note = _resolve_relative_directive_path(directive, args, source_dir)
            if note:
                out_lines.append(f"{directive} {new_args}")
                res.warnings.append(note)
                continue

        out_lines.append(raw_line)

    res.inline_auth_user_pass = seen_inline_auth
    res.needs_auth_user_pass = seen_auth_user_pass and not seen_inline_auth

    if not seen_client:
        res.warnings.append("Input file does not contain a `client` directive.")
    if not res.remote_endpoints:
        res.warnings.append("Input file does not contain a `remote` directive.")

    inject_lines: List[str] = ["", "# --- ctf-ovpn split-tunnel overrides ---"]
    desired_filters = list(DEFAULT_PULL_FILTERS)
    if opts.keep_local_dns:
        desired_filters.extend(DNS_PULL_FILTERS)

    for flt in desired_filters:
        norm = " ".join(flt.split())
        if norm not in existing_pull_filters:
            inject_lines.append(flt)
            res.added.append(flt)

    if opts.no_pull_routes:
        inject_lines.append("route-nopull")
        res.added.append("route-nopull")

    for cidr in extra_lab_cidrs:
        net, mask = cidr_to_netmask(cidr)
        line = f"route {net} {mask} vpn_gateway"
        inject_lines.append(line)
        res.added.append(line)

    for cidr in keep_lan_cidrs:
        net, mask = cidr_to_netmask(cidr)
        line = f"route {net} {mask} net_gateway"
        inject_lines.append(line)
        res.added.append(line)

    if len(inject_lines) > 2:
        out_lines.extend(inject_lines)

    res.output_text = "\n".join(out_lines) + "\n"

    # Overlap checks against active physical LAN subnets
    if snapshot is not None:
        all_vpn_routes = list(dict.fromkeys(res.static_routes + extra_lab_cidrs))
        res.overlaps = detect_subnet_overlaps(all_vpn_routes, snapshot.interfaces, include_virtual=False)
        for ov in res.overlaps:
            res.warnings.append(
                f"SUBNET OVERLAP ({ov.kind}): VPN route {ov.vpn_cidr} overlaps local LAN "
                f"{ov.lan_cidr} on '{ov.interface}'. LAN traffic may conflict!"
            )

    return res


def sanitize_ovpn_file(
    input_path: Path,
    output_path: Optional[Path] = None,
    options: Optional[SanitizeOptions] = None,
    snapshot: Optional[NetworkSnapshot] = None,
) -> Tuple[SanitizeResult, Optional[Path]]:
    """Read an .ovpn file, sanitize it, and optionally write to output_path (never modifies input)."""
    src = Path(input_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"OVPN file not found: {src}")
    raw = src.read_text(encoding="utf-8", errors="replace")
    snap = snapshot if snapshot is not None else collect_network_snapshot()
    result = sanitize_ovpn_text(raw, options=options, source_dir=src.parent, snapshot=snap)
    written: Optional[Path] = None
    if output_path is not None:
        dst = Path(output_path).resolve()
        if dst == src:
            raise ValueError("Refusing to overwrite the original .ovpn file. Choose a different output path.")
        write_secret_text(dst, result.output_text)
        written = dst
    return result, written


def extract_pushed_routes_from_line(line: str) -> List[str]:
    """Extract pushed route CIDRs from an OpenVPN PUSH_REPLY log line."""
    if "PUSH_REPLY" not in line:
        return []
    routes: List[str] = []
    for match in re.finditer(r"route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", line):
        cidr = _parse_route_args_to_cidr(f"{match.group(1)} {match.group(2)}")
        if cidr and cidr not in routes:
            routes.append(cidr)
    return routes


def extract_tunnel_ip_from_line(line: str) -> Optional[str]:
    """Extract assigned tunnel IPv4 from PUSH_REPLY `ifconfig <ip> <mask>`."""
    m = re.search(r"ifconfig\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", line)
    if m:
        return m.group(1)
    return None


def _run_post_connect_checks(
    pre_snap: NetworkSnapshot,
    pushed_routes: Iterable[str],
    ping_targets: Iterable[str],
    ping_lan: bool = True,
) -> None:
    print("\n--- Post-connect verification ---")
    post_snap = collect_network_snapshot()

    if pre_snap.default_gateway:
        if post_snap.default_gateway == pre_snap.default_gateway:
            print(
                f"[OK] Default gateway preserved: {post_snap.default_gateway} ({post_snap.default_interface})"
            )
        else:
            print(
                f"[WARN] Default gateway changed! Before: {pre_snap.default_gateway} ({pre_snap.default_interface}) "
                f"-> After: {post_snap.default_gateway} ({post_snap.default_interface})"
            )
    else:
        print(f"[INFO] Current default gateway: {post_snap.default_gateway} ({post_snap.default_interface})")

    route_list = list(dict.fromkeys(pushed_routes))
    if route_list:
        print(f"[INFO] Server-pushed routes: {', '.join(route_list)}")
        overlaps = detect_subnet_overlaps(route_list, pre_snap.interfaces, include_virtual=False)
        for ov in overlaps:
            print(
                f"[WARN] Pushed route {ov.vpn_cidr} overlaps local LAN {ov.lan_cidr} on '{ov.interface}' ({ov.kind})!"
            )

    if ping_lan and pre_snap.default_gateway:
        pr = ping_host(pre_snap.default_gateway, count=2, timeout_sec=2)
        status = "OK" if pr.ok else "FAIL"
        rtt = f"{pr.avg_ms} ms" if pr.avg_ms is not None else "n/a"
        print(f"[{status}] LAN gateway ping {pr.host}: {pr.received}/{pr.sent} received (avg {rtt})")

    for target in ping_targets:
        pr = ping_host(target, count=2, timeout_sec=2)
        status = "OK" if pr.ok else "FAIL"
        rtt = f"{pr.avg_ms} ms" if pr.avg_ms is not None else "n/a"
        print(f"[{status}] CTF target ping {pr.host}: {pr.received}/{pr.sent} received (avg {rtt})")
    print("---------------------------------\n")


def print_sanitize_summary(res: SanitizeResult) -> None:
    if res.remote_endpoints:
        print(f"[INFO] Remote endpoint(s): {', '.join(res.remote_endpoints)} ({res.proto or 'udp'})")
    if res.removed:
        print(f"[INFO] Removed {len(res.removed)} directive(s):")
        for item in res.removed:
            print(f"       - {item}")
    if res.added:
        print(f"[INFO] Added {len(res.added)} split-tunnel directive(s):")
        for item in res.added:
            print(f"       + {item}")
    for warn in res.warnings:
        print(f"[WARN] {warn}")


def connect_ovpn(
    ovpn_path: Path,
    options: Optional[SanitizeOptions] = None,
    ping_targets: Optional[List[str]] = None,
    ping_lan: bool = True,
    dry_run: bool = False,
    auth_file: Optional[Path] = None,
    verb: Optional[int] = None,
) -> int:
    """Sanitize an .ovpn file to a secure temp file, launch OpenVPN, and verify LAN + CTF ping."""
    pre_snap = collect_network_snapshot()
    res, _ = sanitize_ovpn_file(ovpn_path, output_path=None, options=options, snapshot=pre_snap)
    print_sanitize_summary(res)

    ovpn_bin = find_openvpn_binary()
    extra_args: List[str] = []
    if auth_file is not None:
        extra_args.extend(["--auth-user-pass", str(Path(auth_file).resolve())])
    if verb is not None:
        extra_args.extend(["--verb", str(int(verb))])

    if dry_run:
        display_bin = ovpn_bin or "openvpn"
        print(f"\n[DRY-RUN] Local LAN subnets detected: {', '.join(str(n) for n in pre_snap.lan_subnets) or 'none'}")
        print(f"[DRY-RUN] Default gateway: {pre_snap.default_gateway} ({pre_snap.default_interface})")
        print(f"[DRY-RUN] Would run: {display_bin} --config <sanitized.ovpn> {' '.join(extra_args)}".strip())
        return 0

    if not ovpn_bin:
        print("[FAIL] OpenVPN binary not found.")
        if sys.platform == "win32":
            print("       Install OpenVPN Community Edition or import the file from `ctf-ovpn client prepare` into OpenVPN Connect/GUI.")
        else:
            print("       Install OpenVPN (e.g. `sudo apt install openvpn`).")
        return 1

    if sys.platform != "win32" and not has_tun_device():
        print("[FAIL] /dev/net/tun is missing. Load the tun module (`sudo modprobe tun`) or check WSL2 kernel.")
        return 1

    if not is_admin():
        if sys.platform == "win32":
            print("[FAIL] Connecting via openvpn.exe on Windows requires an Administrator terminal.")
        else:
            print("[FAIL] Connecting via openvpn on Linux requires root privileges (run with sudo).")
        return 1

    fd, tmp_name = tempfile.mkstemp(prefix="ctf-ovpn-", suffix=".ovpn")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        write_secret_text(tmp_path, res.output_text)
        cmd = [ovpn_bin, "--config", str(tmp_path), *extra_args]
        print(f"[INFO] Launching OpenVPN (Ctrl+C to disconnect)...")
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        pushed_routes: List[str] = []
        tunnel_ip: Optional[str] = None
        verified = False

        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                line_s = line.rstrip("\r\n")
                print(line_s, flush=True)
                if "PUSH_REPLY" in line_s:
                    for rt in extract_pushed_routes_from_line(line_s):
                        if rt not in pushed_routes:
                            pushed_routes.append(rt)
                    tip = extract_tunnel_ip_from_line(line_s)
                    if tip:
                        tunnel_ip = tip
                if not verified and "Initialization Sequence Completed" in line_s:
                    verified = True
                    if tunnel_ip:
                        print(f"[OK] Tunnel established! Assigned VPN IP: {tunnel_ip}")
                    _run_post_connect_checks(
                        pre_snap=pre_snap,
                        pushed_routes=pushed_routes,
                        ping_targets=ping_targets or [],
                        ping_lan=ping_lan,
                    )
            return proc.wait()
        except KeyboardInterrupt:
            print("\n[INFO] Disconnecting OpenVPN...")
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
            return 0
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass
