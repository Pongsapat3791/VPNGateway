"""CLI entrypoint for ctf-ovpn."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .client import SanitizeOptions, connect_ovpn, print_sanitize_summary, sanitize_ovpn_file
from .doctor import run_doctor
from .network import collect_network_snapshot, ping_host
from .server import ServerConfig, ServerManager


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _cmd_server_init(args: argparse.Namespace) -> int:
    cfg = ServerConfig(
        public_host=args.host,
        port=args.port,
        proto=args.proto,
        vpn_subnet=args.vpn_subnet,
        lab_cidrs=args.lab_cidr or [],
        interface=args.interface,
        nat=not args.no_nat,
        client_to_client=args.client_to_client,
        push_dns=args.push_dns or [],
        mtu=args.mtu,
        mssfix=args.mssfix,
        key_type=args.key_type,
    )
    mgr = ServerManager(Path(args.dir))
    overlaps = mgr.init_server(cfg, force=args.force)
    print(f"[OK] Initialized OpenVPN CTF server at: {mgr.server_dir}")
    print(f"     Endpoint : {cfg.public_host}:{cfg.port}/{cfg.proto}")
    print(f"     VPN pool : {cfg.vpn_subnet} (gateway {cfg.vpn_gateway_ip()})")
    print(f"     Lab CIDR : {', '.join(cfg.lab_cidrs) if cfg.lab_cidrs else '(none - gateway ping only)'}")
    print(f"     NAT      : {'enabled (MASQUERADE)' if cfg.nat else 'disabled (static return route required)'}")
    print(f"     Config   : {mgr.conf_path}")
    print(f"     FW Linux : {mgr.scripts_dir / 'apply-firewall.sh'}")
    print(f"     Win Help : {mgr.scripts_dir / 'setup-windows-server.ps1'}")
    for ov in overlaps:
        print(
            f"[WARN] VPN subnet {ov.vpn_cidr} overlaps local interface '{ov.interface}' ({ov.lan_cidr}, {ov.kind})."
        )
    return 0


def _cmd_server_add_client(args: argparse.Namespace) -> int:
    mgr = ServerManager(Path(args.dir))
    out = mgr.add_client(
        name=args.name,
        days=args.days,
        static_ip=args.ip,
        overwrite=args.overwrite,
    )
    print(f"[OK] Created client profile: {out}")
    if args.ip:
        print(f"     Static VPN IP: {args.ip}")
    print("     Split-tunnel is embedded (keeps client LAN & default gateway intact).")
    return 0


def _cmd_server_revoke(args: argparse.Namespace) -> int:
    mgr = ServerManager(Path(args.dir))
    count = mgr.revoke_client(args.name)
    print(f"[OK] Revoked {count} certificate(s) for '{args.name}' and updated crl.pem.")
    return 0


def _cmd_server_list(args: argparse.Namespace) -> int:
    mgr = ServerManager(Path(args.dir))
    certs = mgr.list_clients()
    if not certs:
        print("No client certificates issued yet.")
        return 0
    print(f"{'NAME':<24} {'STATUS':<10} {'SERIAL':<20} EXPIRES")
    for c in certs:
        print(f"{c['name']:<24} {c['status']:<10} {c['serial'][:18]:<20} {c['expires_at'][:10]}")
    return 0


def _cmd_server_start(args: argparse.Namespace) -> int:
    mgr = ServerManager(Path(args.dir))
    return mgr.start(daemon=args.daemon, apply_fw=not args.no_firewall)


def _cmd_server_stop(args: argparse.Namespace) -> int:
    mgr = ServerManager(Path(args.dir))
    return mgr.stop()


def _cmd_server_status(args: argparse.Namespace) -> int:
    mgr = ServerManager(Path(args.dir))
    st = mgr.status()
    print(f"Running: {st['running']} (pid={st['pid']})")
    if not st["clients"]:
        print("Connected clients: 0")
        return 0
    print(f"Connected clients: {len(st['clients'])}")
    for cl in st["clients"]:
        print(f"  - {cl['name']}  vpn_ip={cl['virtual_ip'] or '-'}  from={cl['real_address']}")
    return 0


def _cmd_server_firewall(args: argparse.Namespace) -> int:
    mgr = ServerManager(Path(args.dir))
    if args.fw_action == "apply":
        return mgr.apply_firewall()
    return mgr.remove_firewall()


def _cmd_client_prepare(args: argparse.Namespace) -> int:
    src = Path(args.ovpn)
    out_path = Path(args.output) if args.output else src.with_name(f"{src.stem}-split.ovpn")
    opts = SanitizeOptions(
        keep_local_dns=not args.use_vpn_dns,
        allow_scripts=args.allow_scripts,
        no_pull_routes=args.no_pull_routes,
        lab_cidrs=args.lab_cidr or [],
        keep_lan_cidrs=args.keep_lan_cidr or [],
    )
    res, written = sanitize_ovpn_file(src, output_path=out_path, options=opts)
    print_sanitize_summary(res)
    print(f"[OK] Wrote split-tunnel profile: {written}")
    print("     You can pass this file to `ctf-ovpn client connect`, OpenVPN GUI, or OpenVPN Connect.")
    return 0


def _cmd_client_connect(args: argparse.Namespace) -> int:
    opts = SanitizeOptions(
        keep_local_dns=not args.use_vpn_dns,
        allow_scripts=args.allow_scripts,
        no_pull_routes=args.no_pull_routes,
        lab_cidrs=args.lab_cidr or [],
        keep_lan_cidrs=args.keep_lan_cidr or [],
    )
    return connect_ovpn(
        ovpn_path=Path(args.ovpn),
        options=opts,
        ping_targets=args.ping_target or [],
        ping_lan=not args.no_ping_lan,
        dry_run=args.dry_run,
        auth_file=Path(args.auth_file) if args.auth_file else None,
        verb=args.verb,
    )


def _cmd_doctor(args: argparse.Namespace) -> int:
    return run_doctor(
        ovpn_path=Path(args.ovpn) if args.ovpn else None,
        server_dir=Path(args.server_dir) if args.server_dir else None,
        ping_targets=args.ping or [],
    )


def _cmd_ping(args: argparse.Namespace) -> int:
    snap = collect_network_snapshot()
    targets = list(args.targets)
    if args.lan and snap.default_gateway and snap.default_gateway not in targets:
        targets.insert(0, snap.default_gateway)
    if not targets:
        print("[FAIL] No ping target provided and no default gateway detected.")
        return 1
    rc = 0
    for host in targets:
        pr = ping_host(host, count=args.count, timeout_sec=args.timeout)
        rtt = f"{pr.avg_ms} ms" if pr.avg_ms is not None else "n/a"
        label = "OK" if pr.ok else "FAIL"
        print(f"[{label}] {pr.host}: {pr.received}/{pr.sent} received, loss {pr.loss_pct}%, avg {rtt}")
        if not pr.ok:
            rc = 1
    return rc


def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui

    return launch_gui(port=args.port, no_browser=args.no_browser)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctf-ovpn",
        description="Cross-platform split-tunnel OpenVPN server & client helper for CTF labs (keeps LAN reachable).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # server subcommands
    srv = sub.add_parser("server", help="Create and manage a split-tunnel OpenVPN CTF server.")
    srv_sub = srv.add_subparsers(dest="server_cmd", required=True)

    s_init = srv_sub.add_parser("init", help="Initialize PKI, server.conf, and firewall scripts.")
    s_init.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_init.add_argument("--host", required=True, help="Public IP or DNS hostname clients connect to")
    s_init.add_argument("--port", type=int, default=1194, help="Listening port (default: 1194)")
    s_init.add_argument("--proto", choices=("udp", "tcp"), default="udp", help="Protocol (default: udp)")
    s_init.add_argument("--vpn-subnet", default="10.8.0.0/24", help="Tunnel IPv4 CIDR (default: 10.8.0.0/24)")
    s_init.add_argument("--lab-cidr", action="append", help="CTF lab IPv4 CIDR to push/route (repeatable)")
    s_init.add_argument("--interface", help="Optional LAN/lab network interface name (e.g. eth0)")
    s_init.add_argument("--no-nat", action="store_true", help="Disable MASQUERADE NAT (requires static return route on lab)")
    s_init.add_argument("--client-to-client", action="store_true", help="Allow VPN clients to ping/reach each other")
    s_init.add_argument("--push-dns", action="append", help="Optional DNS IPv4 to push to clients (repeatable)")
    s_init.add_argument("--mtu", type=int, default=1500, help="tun-mtu (default: 1500)")
    s_init.add_argument("--mssfix", type=int, default=1420, help="mssfix (default: 1420)")
    s_init.add_argument("--key-type", choices=("ec", "rsa"), default="ec", help="PKI key type (default: ec)")
    s_init.add_argument("--force", action="store_true", help="Overwrite an existing server directory")
    s_init.set_defaults(func=_cmd_server_init)

    s_add = srv_sub.add_parser("add-client", help="Issue a standalone split-tunnel .ovpn client file.")
    s_add.add_argument("name", help="Client identifier (e.g. player1)")
    s_add.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_add.add_argument("--days", type=int, default=365, help="Certificate validity in days (default: 365)")
    s_add.add_argument("--ip", help="Optional static VPN IPv4 inside vpn-subnet")
    s_add.add_argument("--overwrite", action="store_true", help="Revoke and reissue if name already exists")
    s_add.set_defaults(func=_cmd_server_add_client)

    s_rev = srv_sub.add_parser("revoke", help="Revoke a client certificate and rebuild crl.pem.")
    s_rev.add_argument("name", help="Client identifier")
    s_rev.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_rev.set_defaults(func=_cmd_server_revoke)

    s_ls = srv_sub.add_parser("list-clients", help="List issued client certificates.")
    s_ls.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_ls.set_defaults(func=_cmd_server_list)

    s_start = srv_sub.add_parser("start", help="Start the OpenVPN server (applies Linux firewall rules by default).")
    s_start.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_start.add_argument("--daemon", action="store_true", help="Run in background daemon mode (Linux)")
    s_start.add_argument("--no-firewall", action="store_true", help="Skip applying iptables/sysctl rules")
    s_start.set_defaults(func=_cmd_server_start)

    s_stop = srv_sub.add_parser("stop", help="Stop a daemonized OpenVPN server using its pidfile.")
    s_stop.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_stop.set_defaults(func=_cmd_server_stop)

    s_st = srv_sub.add_parser("status", help="Show server PID and connected clients.")
    s_st.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_st.set_defaults(func=_cmd_server_status)

    s_fw = srv_sub.add_parser("firewall", help="Apply or remove Linux iptables forwarding/ICMP/NAT rules.")
    s_fw.add_argument("fw_action", choices=("apply", "remove"), help="Action")
    s_fw.add_argument("--dir", default="vpn-server", help="Server directory (default: ./vpn-server)")
    s_fw.set_defaults(func=_cmd_server_firewall)

    # client subcommands
    cli_p = sub.add_parser("client", help="Sanitize and connect any .ovpn file with split-tunnel LAN safety.")
    cli_sub = cli_p.add_subparsers(dest="client_cmd", required=True)

    c_prep = cli_sub.add_parser("prepare", help="Create a split-tunnel .ovpn copy (safe for CLI or GUI import).")
    c_prep.add_argument("ovpn", help="Input .ovpn file path")
    c_prep.add_argument("-o", "--output", help="Output .ovpn path (default: <name>-split.ovpn)")
    c_prep.add_argument("--lab-cidr", action="append", help="Extra CTF lab CIDR to route via VPN (repeatable)")
    c_prep.add_argument("--keep-lan-cidr", action="append", help="Extra LAN/office CIDR to route via local gateway (repeatable)")
    c_prep.add_argument("--no-pull-routes", action="store_true", help="Ignore all server-pushed routes (use with --lab-cidr)")
    c_prep.add_argument("--use-vpn-dns", action="store_true", help="Allow VPN-pushed DNS servers")
    c_prep.add_argument("--allow-scripts", action="store_true", help="Keep script/plugin hook directives from input .ovpn")
    c_prep.set_defaults(func=_cmd_client_prepare)

    c_conn = cli_sub.add_parser("connect", help="Connect a .ovpn file in split-tunnel mode and verify LAN + CTF pings.")
    c_conn.add_argument("ovpn", help="Input .ovpn file path")
    c_conn.add_argument("--lab-cidr", action="append", help="Extra CTF lab CIDR to route via VPN (repeatable)")
    c_conn.add_argument("--keep-lan-cidr", action="append", help="Extra LAN/office CIDR to route via local gateway (repeatable)")
    c_conn.add_argument("--no-pull-routes", action="store_true", help="Ignore all server-pushed routes (use with --lab-cidr)")
    c_conn.add_argument("--use-vpn-dns", action="store_true", help="Allow VPN-pushed DNS servers")
    c_conn.add_argument("--allow-scripts", action="store_true", help="Keep script/plugin hook directives from input .ovpn")
    c_conn.add_argument("--ping-target", action="append", help="Target IP/host to ping after connecting (repeatable)")
    c_conn.add_argument("--no-ping-lan", action="store_true", help="Skip pinging the detected LAN gateway")
    c_conn.add_argument("--auth-file", help="Optional credentials file for auth-user-pass")
    c_conn.add_argument("--verb", type=int, help="Override OpenVPN verbosity")
    c_conn.add_argument("--dry-run", action="store_true", help="Validate & print summary without launching OpenVPN")
    c_conn.set_defaults(func=_cmd_client_connect)

    # doctor
    doc = sub.add_parser("doctor", help="Diagnose OpenVPN, TUN, routing, overlaps, PKI, and ping.")
    doc.add_argument("--ovpn", help="Inspect an .ovpn client file")
    doc.add_argument("--server-dir", help="Inspect a ctf-ovpn server directory")
    doc.add_argument("--ping", action="append", help="Ping IP/host (repeatable)")
    doc.set_defaults(func=_cmd_doctor)

    # ping
    png = sub.add_parser("ping", help="Quick ICMP reachability check for LAN gateway and CTF targets.")
    png.add_argument("targets", nargs="*", help="Target IPs or hostnames")
    png.add_argument("--lan", action="store_true", help="Also ping detected LAN default gateway")
    png.add_argument("-c", "--count", type=int, default=2, help="Echo count (default: 2)")
    png.add_argument("-t", "--timeout", type=int, default=2, help="Per-packet timeout seconds (default: 2)")
    png.set_defaults(func=_cmd_ping)

    # gui
    gui_p = sub.add_parser("gui", help="Launch the modern desktop GUI window.")
    gui_p.add_argument("--port", type=int, default=0, help="Localhost port (default: auto ephemeral)")
    gui_p.add_argument("--no-browser", action="store_true", help="Start local UI server without opening a window")
    gui_p.set_defaults(func=_cmd_gui)

    return parser


def _prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        raw = input(f"{label}{suffix}: ").strip()
    except EOFError:
        return default
    if not raw:
        return default
    # Strip quotes from drag-and-drop paths in Windows terminal
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
        raw = raw[1:-1]
    return raw


def _interactive_menu() -> int:
    print(f"=== ctf-ovpn v{__version__} (Split-Tunnel OpenVPN for CTF Labs) ===")
    print("Run `ctf-ovpn --help` in PowerShell/CMD for full CLI flags.")
    while True:
        print(
            "\nSelect an action:\n"
            "  1) Doctor (check OpenVPN, LAN, gateway, overlaps)\n"
            "  2) Client: prepare split-tunnel .ovpn copy (safe for GUI/CLI)\n"
            "  3) Client: connect .ovpn (split-tunnel + LAN/CTF ping check)\n"
            "  4) Server: init (create PKI, server.conf, firewall scripts)\n"
            "  5) Server: add-client (export standalone .ovpn)\n"
            "  6) Server: list-clients / revoke\n"
            "  7) Ping LAN gateway & CTF target(s)\n"
            "  0) Exit"
        )
        choice = _prompt("Choice", "0")
        try:
            if choice == "0":
                return 0
            if choice == "1":
                ovpn = _prompt("Optional .ovpn path to inspect (Enter to skip)")
                srv = _prompt("Optional server dir to inspect (Enter to skip)")
                run_doctor(
                    ovpn_path=Path(ovpn) if ovpn else None,
                    server_dir=Path(srv) if srv else None,
                )
            elif choice == "2":
                ovpn = _prompt("Input .ovpn file path")
                if not ovpn:
                    continue
                src = Path(ovpn)
                out = _prompt("Output path", str(src.with_name(f"{src.stem}-split.ovpn")))
                labs = [c.strip() for c in _prompt("Extra CTF lab CIDRs (comma-separated, optional)").split(",") if c.strip()]
                keep = [c.strip() for c in _prompt("Extra LAN CIDRs via net_gateway (comma-separated, optional)").split(",") if c.strip()]
                opts = SanitizeOptions(lab_cidrs=labs, keep_lan_cidrs=keep)
                res, written = sanitize_ovpn_file(src, output_path=Path(out), options=opts)
                print_sanitize_summary(res)
                print(f"[OK] Wrote split-tunnel profile: {written}")
            elif choice == "3":
                ovpn = _prompt("Input .ovpn file path")
                if not ovpn:
                    continue
                targets = [t.strip() for t in _prompt("CTF target IP(s) to ping after connect (comma-separated, optional)").split(",") if t.strip()]
                dry = _prompt("Dry-run only? (y/N)", "n").lower().startswith("y")
                connect_ovpn(Path(ovpn), options=SanitizeOptions(), ping_targets=targets, dry_run=dry)
            elif choice == "4":
                sdir = _prompt("Server directory", "vpn-server")
                host = _prompt("Public/LAN IP or DNS hostname clients connect to")
                if not host:
                    continue
                port = int(_prompt("Port", "1194"))
                proto = _prompt("Protocol (udp/tcp)", "udp").lower()
                vpn_sub = _prompt("VPN subnet CIDR", "10.8.0.0/24")
                labs = [c.strip() for c in _prompt("CTF lab CIDRs to push (comma-separated, e.g. 10.10.0.0/16)").split(",") if c.strip()]
                cfg = ServerConfig(
                    public_host=host,
                    port=port,
                    proto=proto,
                    vpn_subnet=vpn_sub,
                    lab_cidrs=labs,
                )
                mgr = ServerManager(Path(sdir))
                overlaps = mgr.init_server(cfg)
                print(f"[OK] Initialized server at: {mgr.server_dir}")
                for ov in overlaps:
                    print(f"[WARN] VPN subnet {ov.vpn_cidr} overlaps '{ov.interface}' ({ov.lan_cidr}).")
            elif choice == "5":
                sdir = _prompt("Server directory", "vpn-server")
                name = _prompt("Client name (e.g. player1)")
                if not name:
                    continue
                ip = _prompt("Optional static VPN IP (Enter for auto)")
                out = ServerManager(Path(sdir)).add_client(name, static_ip=ip or None)
                print(f"[OK] Created client profile: {out}")
            elif choice == "6":
                sdir = _prompt("Server directory", "vpn-server")
                mgr = ServerManager(Path(sdir))
                certs = mgr.list_clients()
                if not certs:
                    print("No client certificates issued yet.")
                else:
                    for c in certs:
                        print(f"  {c['name']:<24} {c['status']:<10} expires={c['expires_at'][:10]}")
                rev = _prompt("Client name to revoke (Enter to skip)")
                if rev:
                    cnt = mgr.revoke_client(rev)
                    print(f"[OK] Revoked {cnt} cert(s) for '{rev}' and updated crl.pem.")
            elif choice == "7":
                targets = [t.strip() for t in _prompt("Target IP(s) (comma-separated, Enter for LAN gateway only)").split(",") if t.strip()]
                snap = collect_network_snapshot()
                if snap.default_gateway and snap.default_gateway not in targets:
                    targets.insert(0, snap.default_gateway)
                for t in targets:
                    pr = ping_host(t, count=2, timeout_sec=2)
                    rtt = f"{pr.avg_ms} ms" if pr.avg_ms is not None else "n/a"
                    print(f"[{'OK' if pr.ok else 'FAIL'}] {pr.host}: {pr.received}/{pr.sent} received (avg {rtt})")
            else:
                print("[WARN] Unknown choice.")
        except (ValueError, FileNotFoundError, FileExistsError, KeyError) as exc:
            print(f"[ERROR] {exc}")


def main(argv: Optional[List[str]] = None) -> int:
    _configure_stdio()
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    if not raw_argv and argv is None and sys.stdin is not None and sys.stdin.isatty():
        return _interactive_menu()
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    try:
        return int(args.func(args))
    except (ValueError, FileNotFoundError, FileExistsError, KeyError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
