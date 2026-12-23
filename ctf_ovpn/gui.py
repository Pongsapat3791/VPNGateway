"""Local-only modern GUI server (Edge/Chrome app window + zero external deps)."""

from __future__ import annotations

import collections
import concurrent.futures
import datetime
import hmac
import http.server
import json
import os
import platform
import queue
import secrets
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import asdict
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from . import __version__
from .client import (
    SanitizeOptions,
    extract_pushed_routes_from_line,
    extract_tunnel_ip_from_line,
    sanitize_ovpn_text,
)
from .doctor import collect_doctor_report
from .network import (
    collect_network_snapshot,
    detect_subnet_overlaps,
    find_openvpn_binary,
    find_windows_openvpn_guis,
    get_openvpn_version,
    has_tun_device,
    hidden_subprocess_kwargs,
    is_admin,
    is_wsl,
    ping_host,
)
from .pki import validate_name, write_secret_text
from .server import (
    ServerConfig,
    ServerManager,
    render_linux_firewall_scripts,
)

MAX_BODY_BYTES = 2 * 1024 * 1024
STATIC_ALLOWLIST = {
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}


def get_static_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = Path(meipass) / "ctf_ovpn" / "gui_static"
        if candidate.is_dir():
            return candidate
    return Path(__file__).resolve().parent / "gui_static"


def _find_winget_binary() -> Optional[str]:
    found = shutil.which("winget")
    if found:
        return found
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            cand = Path(local_app) / "Microsoft" / "WindowsApps" / "winget.exe"
            if cand.is_file():
                return str(cand)
    return None


def _relaunch_as_admin() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Run this app with sudo on Linux."
    import ctypes

    exe = sys.executable
    if getattr(sys, "frozen", False):
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        script = str(Path(sys.argv[0]).resolve())
        extra = " ".join(f'"{a}"' for a in sys.argv[1:])
        params = f'"{script}" {extra}'.strip()
    try:
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
    except Exception as exc:
        _write_gui_log(f"ShellExecuteW failed: {exc}")
        return False, f"Failed to request Administrator prompt: {exc}"
    if ret <= 32:
        _write_gui_log(f"ShellExecuteW declined/error: ret={ret}")
        return False, "UAC elevation was cancelled or denied."
    _write_gui_log(f"ShellExecuteW runas launched: exe={exe}, ret={ret}")
    return True, "Relaunching as Administrator..."


def _launch_openvpn_installer() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Install OpenVPN via your package manager: sudo apt update && sudo apt install -y openvpn"
    winget = _find_winget_binary()
    if not winget:
        return (
            False,
            "winget not found. Download OpenVPN Community Edition from https://openvpn.net/community-downloads/",
        )
    ps_script = (
        f'& "{winget}" install --id OpenVPNTechnologies.OpenVPN --exact '
        "--accept-source-agreements --accept-package-agreements; "
        'Write-Host ""; Write-Host "Done. Return to VPNGateway and click Re-check."; Pause'
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
    except OSError as exc:
        return False, f"Failed to open installer window: {exc}"
    return True, "Opened OpenVPN installer window (winget). Follow the UAC prompt, then click Re-check."


def _find_app_browser() -> Optional[str]:
    if sys.platform == "win32":
        candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ]
        for path in candidates:
            if Path(path).is_file():
                return path
        return None
    for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _snapshot_to_dict(snap) -> Dict[str, Any]:
    return {
        "platform": snap.platform,
        "default_gateway": snap.default_gateway,
        "default_interface": snap.default_interface,
        "is_wsl": snap.is_wsl,
        "lan_subnets": [str(n) for n in snap.lan_subnets],
        "interfaces": [
            {
                "name": i.name,
                "ip": i.ip,
                "prefix_len": i.prefix_len,
                "network": str(i.network),
                "gateway": i.gateway,
                "description": i.description,
                "is_virtual": i.is_virtual,
            }
            for i in snap.interfaces
        ],
    }


def _overlap_to_dict(ov) -> Dict[str, str]:
    return {
        "vpn_cidr": ov.vpn_cidr,
        "lan_cidr": ov.lan_cidr,
        "interface": ov.interface,
        "kind": ov.kind,
    }


class GUIState:
    """Thread-safe backend state managing OpenVPN subprocess and SSE event subscribers."""

    def __init__(self) -> None:
        self.token = secrets.token_urlsafe(24)
        self.lock = threading.Lock()
        self.logs: Deque[Dict[str, str]] = collections.deque(maxlen=400)
        self.subscribers: List[queue.Queue] = []

        self.vpn_status = "disconnected"  # disconnected | connecting | connected | dry-run | error
        self.vpn_ip: Optional[str] = None
        self.vpn_profile_name: Optional[str] = None
        self.pushed_routes: List[str] = []
        self.verification: List[Dict[str, Any]] = []
        self.client_proc: Optional[subprocess.Popen] = None
        self.client_tmp_path: Optional[Path] = None
        self.client_auth_tmp_path: Optional[Path] = None
        self.shutdown_event = threading.Event()

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self.lock:
            self.subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    def broadcast(self, event_type: str, payload: Any) -> None:
        msg = {"type": event_type, "data": payload}
        with self.lock:
            dead = []
            for q in self.subscribers:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self.subscribers.remove(q)

    def log(self, level: str, text: str) -> None:
        entry = {
            "ts": datetime.datetime.now().strftime("%H:%M:%S"),
            "level": level,
            "text": text,
        }
        with self.lock:
            self.logs.append(entry)
        self.broadcast("log", entry)

    def client_state(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "status": self.vpn_status,
                "vpn_ip": self.vpn_ip,
                "profile_name": self.vpn_profile_name,
                "pushed_routes": list(self.pushed_routes),
                "verification": list(self.verification),
                "logs": list(self.logs)[-120:],
            }

    def _emit_state(self) -> None:
        self.broadcast("state", self.client_state())

    def start_client_connect(
        self,
        ovpn_text: str,
        profile_name: str,
        options: SanitizeOptions,
        ping_targets: List[str],
        ping_lan: bool = True,
        dry_run: bool = False,
        source_dir: Optional[str] = None,
        auth_username: str = "",
        auth_password: str = "",
    ) -> Tuple[int, Dict[str, Any]]:
        pre_snap = collect_network_snapshot()
        src_path = Path(source_dir) if source_dir and Path(source_dir).is_dir() else None
        res = sanitize_ovpn_text(ovpn_text, options=options, source_dir=src_path, snapshot=pre_snap)

        if dry_run:
            ovpn_bin = find_openvpn_binary() or "openvpn"
            with self.lock:
                self.vpn_status = "dry-run"
                self.vpn_profile_name = profile_name
                self.pushed_routes = list(res.static_routes)
                self.verification = []
            self.log("INFO", f"[DRY-RUN] Prepared '{profile_name}' ({len(res.removed)} removed, {len(res.added)} added)")
            self.log("INFO", f"[DRY-RUN] Command: {ovpn_bin} --config <sanitized.ovpn>")
            for ov in res.overlaps:
                self.log("WARN", f"Overlap ({ov.kind}): {ov.vpn_cidr} <-> {ov.lan_cidr} ({ov.interface})")
            self._emit_state()
            return 200, {
                "ok": True,
                "dry_run": True,
                "removed": res.removed,
                "added": res.added,
                "warnings": res.warnings,
                "overlaps": [_overlap_to_dict(o) for o in res.overlaps],
                "command": f"{ovpn_bin} --config <sanitized.ovpn>",
            }

        with self.lock:
            if self.client_proc is not None and self.client_proc.poll() is None:
                return 409, {"ok": False, "error": "OpenVPN client is already running. Disconnect first."}

        ovpn_bin = find_openvpn_binary()
        if not ovpn_bin:
            msg = (
                "ยังไม่พบ OpenVPN (openvpn.exe) — กรุณากดปุ่ม 'ติดตั้ง OpenVPN (winget)' ด้านบน "
                "หรือบันทึกไฟล์ *-split.ovpn ไปใช้กับ OpenVPN GUI / Connect"
            )
            self.log("ERROR", msg)
            return 400, {"ok": False, "error": msg}

        if sys.platform != "win32" and not has_tun_device():
            msg = "/dev/net/tun is missing. Load tun module (`sudo modprobe tun`)."
            self.log("ERROR", msg)
            return 400, {"ok": False, "error": msg}

        if not is_admin():
            msg = (
                "ต้องเปิดโปรแกรมแบบ Administrator เพื่อสร้างอุโมงค์ VPN — "
                "กดปุ่ม 'เปิดใหม่แบบ Administrator' ด้านบนได้เลยครับ"
            )
            self.log("ERROR", msg)
            return 403, {"ok": False, "error": msg}

        fd, tmp_name = tempfile.mkstemp(prefix="ctf-ovpn-gui-", suffix=".ovpn")
        os.close(fd)
        tmp_path = Path(tmp_name)
        write_secret_text(tmp_path, res.output_text)

        cmd = [ovpn_bin, "--config", str(tmp_path)]
        auth_tmp_path: Optional[Path] = None
        if res.needs_auth_user_pass and (auth_username or auth_password):
            afd, aname = tempfile.mkstemp(prefix="ctf-ovpn-auth-", suffix=".txt")
            os.close(afd)
            auth_tmp_path = Path(aname)
            write_secret_text(auth_tmp_path, f"{auth_username}\n{auth_password}\n")
            cmd.extend(["--auth-user-pass", str(auth_tmp_path)])

        popen_kwargs: Dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
            **hidden_subprocess_kwargs(),
        }

        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            if auth_tmp_path is not None:
                auth_tmp_path.unlink(missing_ok=True)
            return 500, {"ok": False, "error": f"Failed to start OpenVPN: {exc}"}

        with self.lock:
            self.client_proc = proc
            self.client_tmp_path = tmp_path
            self.client_auth_tmp_path = auth_tmp_path
            self.vpn_status = "connecting"
            self.vpn_ip = None
            self.vpn_profile_name = profile_name
            self.pushed_routes = []
            self.verification = []
        self.log("INFO", f"Starting OpenVPN for '{profile_name}'...")
        self._emit_state()

        t = threading.Thread(
            target=self._watch_client_proc,
            args=(proc, tmp_path, auth_tmp_path, pre_snap, ping_targets, ping_lan),
            daemon=True,
        )
        t.start()
        return 200, {"ok": True, "status": "connecting"}

    def _watch_client_proc(
        self,
        proc: subprocess.Popen,
        tmp_path: Path,
        auth_tmp_path: Optional[Path],
        pre_snap,
        ping_targets: List[str],
        ping_lan: bool,
    ) -> None:
        verified = False
        try:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                lvl = "INFO"
                low = line.lower()
                if "error" in low or "auth_failed" in low or "fatal" in low:
                    lvl = "ERROR"
                elif "warn" in low:
                    lvl = "WARN"
                self.log(lvl, line)

                if "PUSH_REPLY" in line:
                    new_routes = extract_pushed_routes_from_line(line)
                    tip = extract_tunnel_ip_from_line(line)
                    with self.lock:
                        for rt in new_routes:
                            if rt not in self.pushed_routes:
                                self.pushed_routes.append(rt)
                        if tip:
                            self.vpn_ip = tip
                    self._emit_state()

                if not verified and "Initialization Sequence Completed" in line:
                    verified = True
                    with self.lock:
                        self.vpn_status = "connected"
                    self.log("OK", "Tunnel established! Running gateway & ping verification...")
                    self._emit_state()
                    threading.Thread(
                        target=self._verify_post_connect,
                        args=(pre_snap, ping_targets, ping_lan),
                        daemon=True,
                    ).start()

            rc = proc.wait()
            with self.lock:
                if self.client_proc is proc:
                    self.client_proc = None
                    self.vpn_status = "disconnected" if rc in (0, -15, 1) else "error"
            self.log("INFO" if rc == 0 else "WARN", f"OpenVPN exited (code {rc}).")
            self._emit_state()
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            if auth_tmp_path is not None:
                try:
                    auth_tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            with self.lock:
                if self.client_tmp_path == tmp_path:
                    self.client_tmp_path = None
                if auth_tmp_path is not None and self.client_auth_tmp_path == auth_tmp_path:
                    self.client_auth_tmp_path = None

    def _verify_post_connect(self, pre_snap, ping_targets: List[str], ping_lan: bool) -> None:
        checks: List[Dict[str, Any]] = []
        post_snap = collect_network_snapshot()
        if pre_snap.default_gateway:
            same = post_snap.default_gateway == pre_snap.default_gateway
            checks.append(
                {
                    "label": "Default Gateway",
                    "target": post_snap.default_gateway or "unknown",
                    "ok": same,
                    "detail": (
                        f"Preserved ({post_snap.default_interface})"
                        if same
                        else f"Changed from {pre_snap.default_gateway} to {post_snap.default_gateway}"
                    ),
                }
            )
            self.log("OK" if same else "WARN", f"Default gateway check: {checks[-1]['detail']}")

        targets: List[Tuple[str, str]] = []
        if ping_lan and pre_snap.default_gateway:
            targets.append(("LAN Gateway", pre_snap.default_gateway))
        for t in ping_targets:
            if t.strip():
                targets.append(("CTF Target", t.strip()))

        for label, host in targets:
            try:
                pr = ping_host(host, count=2, timeout_sec=2)
                rtt = f"{pr.avg_ms} ms" if pr.avg_ms is not None else "timeout"
                checks.append(
                    {
                        "label": label,
                        "target": pr.host,
                        "ok": pr.ok,
                        "detail": f"{pr.received}/{pr.sent} • {rtt}",
                    }
                )
                self.log("OK" if pr.ok else "WARN", f"{label} ping {pr.host}: {pr.received}/{pr.sent} ({rtt})")
            except ValueError as exc:
                checks.append({"label": label, "target": host, "ok": False, "detail": str(exc)})

        with self.lock:
            self.verification = checks
        self._emit_state()

    def stop_client(self) -> Dict[str, Any]:
        with self.lock:
            proc = self.client_proc
        if proc is None or proc.poll() is not None:
            with self.lock:
                self.vpn_status = "disconnected"
                self.client_proc = None
            self._emit_state()
            return {"ok": True, "message": "Not running"}
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
        with self.lock:
            self.client_proc = None
            self.vpn_status = "disconnected"
        self.log("INFO", "Disconnected OpenVPN tunnel.")
        self._emit_state()
        return {"ok": True, "message": "Disconnected"}

    def cleanup(self) -> None:
        self.stop_client()
        with self.lock:
            tmp = self.client_tmp_path
            auth_tmp = self.client_auth_tmp_path
            self.client_tmp_path = None
            self.client_auth_tmp_path = None
        for p in (tmp, auth_tmp):
            if p is not None:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass


class _ThreadingLoopbackServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler_cls, state: GUIState) -> None:
        super().__init__(addr, handler_cls)
        self.state = state
        self.expected_host = f"127.0.0.1:{self.server_port}"


def _make_handler(state: GUIState):
    static_dir = get_static_dir()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _check_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            expected = self.server.expected_host.lower()
            return host == expected

        def _check_token(self, parsed_qs: Dict[str, List[str]]) -> bool:
            header_tok = self.headers.get("X-CTF-Token") or ""
            query_tok = (parsed_qs.get("token") or [""])[0]
            provided = header_tok or query_tok
            return bool(provided) and hmac.compare_digest(provided, state.token)

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
            )

        def _send_json(self, code: int, payload: Any) -> None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> Dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                raise ValueError("Invalid Content-Length header")
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("Payload too large (max 2 MB)")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_host():
                self.send_error(403, "Forbidden host")
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/":
                index_file = static_dir / "index.html"
                html = index_file.read_text(encoding="utf-8").replace("__CTF_TOKEN__", state.token)
                data = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(data)
                return

            if parsed.path.startswith("/static/"):
                rel = parsed.path[len("/static/") :]
                ctype = STATIC_ALLOWLIST.get(rel)
                if not ctype:
                    self.send_error(404)
                    return
                target = static_dir / rel
                data = target.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self._send_security_headers()
                self.end_headers()
                self.wfile.write(data)
                return

            if not parsed.path.startswith("/api/"):
                self.send_error(404)
                return
            if not self._check_token(qs):
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return

            if parsed.path == "/api/bootstrap":
                snap = collect_network_snapshot()
                ovpn_bin = find_openvpn_binary()
                self._send_json(
                    200,
                    {
                        "version": __version__,
                        "os": platform.system(),
                        "os_release": platform.release(),
                        "python": sys.version.split()[0],
                        "is_admin": is_admin(),
                        "is_wsl": is_wsl(),
                        "has_tun": has_tun_device() if sys.platform != "win32" else None,
                        "openvpn_bin": ovpn_bin,
                        "openvpn_version": get_openvpn_version(ovpn_bin) if ovpn_bin else None,
                        "has_winget": bool(_find_winget_binary()),
                        "windows_guis": find_windows_openvpn_guis(),
                        "default_server_dir": str((Path.cwd() / "vpn-server").resolve()),
                        "network": _snapshot_to_dict(snap),
                        "client": state.client_state(),
                    },
                )
                return

            if parsed.path == "/api/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self._send_security_headers()
                self.end_headers()
                q = state.subscribe()
                try:
                    init_payload = json.dumps({"type": "state", "data": state.client_state()}, ensure_ascii=False)
                    self.wfile.write(f"data: {init_payload}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while not state.shutdown_event.is_set():
                        try:
                            msg = q.get(timeout=10)
                            encoded = json.dumps(msg, ensure_ascii=False)
                            self.wfile.write(f"data: {encoded}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    state.unsubscribe(q)
                return

            if parsed.path == "/api/server/client-ovpn":
                try:
                    sdir = Path((qs.get("dir") or [""])[0]).resolve()
                    name = validate_name((qs.get("name") or [""])[0], "client name")
                    mgr = ServerManager(sdir)
                    file_path = mgr.clients_ovpn_dir / f"{name}.ovpn"
                    if not file_path.is_file():
                        self._send_json(404, {"ok": False, "error": f"Profile not found: {name}.ovpn"})
                        return
                    data = file_path.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-openvpn-profile; charset=utf-8")
                    self.send_header("Content-Disposition", f'attachment; filename="{name}.ovpn"')
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-store")
                    self._send_security_headers()
                    self.end_headers()
                    self.wfile.write(data)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            self._send_json(404, {"ok": False, "error": "Unknown API endpoint"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_host():
                self.send_error(403, "Forbidden host")
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if not parsed.path.startswith("/api/"):
                self.send_error(404)
                return
            if not self._check_token(qs):
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return

            try:
                body = self._read_json()
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return

            try:
                if parsed.path == "/api/client/inspect":
                    raw_text = str(body.get("content") or "")
                    source_dir = body.get("source_dir")
                    if not raw_text and body.get("path"):
                        p = Path(str(body["path"])).resolve()
                        if not p.is_file():
                            raise FileNotFoundError(f".ovpn file not found: {p}")
                        raw_text = p.read_text(encoding="utf-8", errors="replace")
                        source_dir = str(p.parent)
                    opts = SanitizeOptions(
                        keep_local_dns=bool(body.get("keep_local_dns", True)),
                        allow_scripts=bool(body.get("allow_scripts", False)),
                        no_pull_routes=bool(body.get("no_pull_routes", False)),
                        lab_cidrs=[str(x) for x in (body.get("lab_cidrs") or []) if str(x).strip()],
                        keep_lan_cidrs=[str(x) for x in (body.get("keep_lan_cidrs") or []) if str(x).strip()],
                    )
                    snap = collect_network_snapshot()
                    src_p = Path(str(source_dir)) if source_dir and Path(str(source_dir)).is_dir() else None
                    res = sanitize_ovpn_text(raw_text, options=opts, source_dir=src_p, snapshot=snap)
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "output_text": res.output_text,
                            "removed": res.removed,
                            "added": res.added,
                            "warnings": res.warnings,
                            "static_routes": res.static_routes,
                            "remote_endpoints": res.remote_endpoints,
                            "proto": res.proto or "udp",
                            "needs_auth_user_pass": res.needs_auth_user_pass,
                            "inline_auth_user_pass": res.inline_auth_user_pass,
                            "overlaps": [_overlap_to_dict(o) for o in res.overlaps],
                            "network": _snapshot_to_dict(snap),
                        },
                    )
                    return

                if parsed.path == "/api/client/connect":
                    raw_text = str(body.get("content") or "")
                    if not raw_text and body.get("path"):
                        p = Path(str(body["path"])).resolve()
                        raw_text = p.read_text(encoding="utf-8", errors="replace")
                    if not raw_text.strip():
                        raise ValueError("Please load or drop an .ovpn file first.")
                    opts = SanitizeOptions(
                        keep_local_dns=bool(body.get("keep_local_dns", True)),
                        allow_scripts=bool(body.get("allow_scripts", False)),
                        no_pull_routes=bool(body.get("no_pull_routes", False)),
                        lab_cidrs=[str(x) for x in (body.get("lab_cidrs") or []) if str(x).strip()],
                        keep_lan_cidrs=[str(x) for x in (body.get("keep_lan_cidrs") or []) if str(x).strip()],
                    )
                    targets = [str(x).strip() for x in (body.get("ping_targets") or []) if str(x).strip()]
                    code, payload = state.start_client_connect(
                        ovpn_text=raw_text,
                        profile_name=str(body.get("profile_name") or "profile.ovpn"),
                        options=opts,
                        ping_targets=targets,
                        ping_lan=bool(body.get("ping_lan", True)),
                        dry_run=bool(body.get("dry_run", False)),
                        source_dir=body.get("source_dir"),
                        auth_username=str(body.get("auth_username") or ""),
                        auth_password=str(body.get("auth_password") or ""),
                    )
                    self._send_json(code, payload)
                    return

                if parsed.path == "/api/client/disconnect":
                    self._send_json(200, state.stop_client())
                    return

                if parsed.path == "/api/server/load":
                    sdir = Path(str(body.get("dir") or "vpn-server")).resolve()
                    mgr = ServerManager(sdir)
                    if not mgr.exists():
                        self._send_json(200, {"ok": True, "exists": False, "dir": str(sdir)})
                        return
                    cfg = mgr.load_config()
                    now = datetime.datetime.now(datetime.timezone.utc)
                    ca_days = (mgr.pki.get_cert_expiry(mgr.pki.ca_cert_path) - now).days
                    srv_days = (mgr.pki.get_cert_expiry(mgr.pki.server_cert_path) - now).days
                    apply_sh, _ = render_linux_firewall_scripts(cfg)
                    snap = collect_network_snapshot()
                    overlaps = detect_subnet_overlaps([cfg.vpn_subnet], snap.interfaces, include_virtual=True)
                    clients = mgr.list_clients()
                    for cl in clients:
                        cl["has_ovpn"] = (mgr.clients_ovpn_dir / f"{cl['name']}.ovpn").is_file()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "exists": True,
                            "dir": str(sdir),
                            "config": asdict(cfg),
                            "gateway_ip": cfg.vpn_gateway_ip(),
                            "ca_days_left": ca_days,
                            "server_days_left": srv_days,
                            "crl_exists": mgr.pki.crl_path.is_file(),
                            "clients": clients,
                            "status": mgr.status(),
                            "overlaps": [_overlap_to_dict(o) for o in overlaps],
                            "server_conf": mgr.conf_path.read_text(encoding="utf-8") if mgr.conf_path.is_file() else "",
                            "firewall_script": apply_sh,
                        },
                    )
                    return

                if parsed.path == "/api/server/init":
                    sdir = Path(str(body.get("dir") or "vpn-server")).resolve()
                    cfg = ServerConfig(
                        public_host=str(body.get("public_host") or "").strip(),
                        port=int(body.get("port") or 1194),
                        proto=str(body.get("proto") or "udp").strip().lower(),
                        vpn_subnet=str(body.get("vpn_subnet") or "10.8.0.0/24").strip(),
                        lab_cidrs=[str(x).strip() for x in (body.get("lab_cidrs") or []) if str(x).strip()],
                        interface=(str(body.get("interface")).strip() or None) if body.get("interface") else None,
                        nat=bool(body.get("nat", True)),
                        client_to_client=bool(body.get("client_to_client", False)),
                        push_dns=[str(x).strip() for x in (body.get("push_dns") or []) if str(x).strip()],
                        key_type=str(body.get("key_type") or "ec").strip().lower(),
                    )
                    mgr = ServerManager(sdir)
                    overlaps = mgr.init_server(cfg, force=bool(body.get("force", False)))
                    state.log("OK", f"Initialized OpenVPN server at {sdir} ({cfg.public_host}:{cfg.port}/{cfg.proto})")
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "dir": str(sdir),
                            "overlaps": [_overlap_to_dict(o) for o in overlaps],
                        },
                    )
                    return

                if parsed.path == "/api/server/add-client":
                    sdir = Path(str(body.get("dir") or "vpn-server")).resolve()
                    name = str(body.get("name") or "").strip()
                    days = int(body.get("days") or 365)
                    ip = str(body.get("ip") or "").strip() or None
                    overwrite = bool(body.get("overwrite", False))
                    mgr = ServerManager(sdir)
                    out = mgr.add_client(name=name, days=days, static_ip=ip, overwrite=overwrite)
                    state.log("OK", f"Issued client profile: {out.name}")
                    self._send_json(200, {"ok": True, "path": str(out), "name": validate_name(name, "client name")})
                    return

                if parsed.path == "/api/server/revoke":
                    sdir = Path(str(body.get("dir") or "vpn-server")).resolve()
                    name = str(body.get("name") or "").strip()
                    mgr = ServerManager(sdir)
                    cnt = mgr.revoke_client(name)
                    state.log("WARN", f"Revoked {cnt} certificate(s) for '{name}' and rebuilt crl.pem.")
                    self._send_json(200, {"ok": True, "revoked": cnt})
                    return

                if parsed.path == "/api/ping":
                    raw_targets = [str(t).strip() for t in (body.get("targets") or []) if str(t).strip()]
                    include_lan = bool(body.get("include_lan", True))
                    snap = collect_network_snapshot()
                    targets: List[str] = []
                    if include_lan and snap.default_gateway:
                        targets.append(snap.default_gateway)
                    for t in raw_targets:
                        if t not in targets:
                            targets.append(t)
                    targets = targets[:10]
                    count = max(1, min(4, int(body.get("count") or 2)))
                    results: List[Dict[str, Any]] = []
                    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, max(1, len(targets)))) as pool:
                        futs = {pool.submit(ping_host, h, count, 2): h for h in targets}
                        for fut in concurrent.futures.as_completed(futs):
                            host = futs[fut]
                            try:
                                pr = fut.result()
                                results.append(
                                    {
                                        "host": pr.host,
                                        "is_lan_gw": pr.host == snap.default_gateway,
                                        "ok": pr.ok,
                                        "sent": pr.sent,
                                        "received": pr.received,
                                        "loss_pct": pr.loss_pct,
                                        "avg_ms": pr.avg_ms,
                                    }
                                )
                            except ValueError as exc:
                                results.append(
                                    {
                                        "host": host,
                                        "is_lan_gw": False,
                                        "ok": False,
                                        "sent": count,
                                        "received": 0,
                                        "loss_pct": 100.0,
                                        "avg_ms": None,
                                        "error": str(exc),
                                    }
                                )
                    results.sort(key=lambda r: (0 if r["is_lan_gw"] else 1, r["host"]))
                    self._send_json(200, {"ok": True, "results": results, "network": _snapshot_to_dict(snap)})
                    return

                if parsed.path == "/api/doctor":
                    ovpn_p = Path(str(body["ovpn_path"])) if body.get("ovpn_path") else None
                    srv_p = Path(str(body["server_dir"])) if body.get("server_dir") else None
                    report = collect_doctor_report(ovpn_path=ovpn_p, server_dir=srv_p)
                    self._send_json(200, {"ok": True, **report})
                    return

                if parsed.path == "/api/open-folder":
                    folder = Path(str(body.get("path") or "")).resolve()
                    if not folder.is_dir():
                        raise FileNotFoundError(f"Folder not found: {folder}")
                    if sys.platform == "win32":
                        os.startfile(str(folder))  # type: ignore[attr-defined]
                    elif sys.platform == "darwin":
                        subprocess.Popen(["open", str(folder)])
                    else:
                        subprocess.Popen(["xdg-open", str(folder)])
                    self._send_json(200, {"ok": True})
                    return

                if parsed.path == "/api/system/install-openvpn":
                    ok, msg = _launch_openvpn_installer()
                    if ok:
                        state.log("INFO", msg)
                    else:
                        state.log("WARN", msg)
                    self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "error": "" if ok else msg})
                    return

                if parsed.path == "/api/system/relaunch-admin":
                    ok, msg = _relaunch_as_admin()
                    if not ok:
                        self._send_json(400, {"ok": False, "error": msg})
                        return
                    self._send_json(200, {"ok": True, "message": msg})
                    state.shutdown_event.set()
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                    return

                if parsed.path == "/api/shutdown":
                    self._send_json(200, {"ok": True})
                    state.shutdown_event.set()
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                    return

                self._send_json(404, {"ok": False, "error": "Unknown API endpoint"})
            except (ValueError, FileNotFoundError, FileExistsError, KeyError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": f"Internal error: {exc}"})

    return Handler


def start_gui_server(port: int = 0) -> Tuple[_ThreadingLoopbackServer, GUIState, str]:
    state = GUIState()
    handler = _make_handler(state)
    server = _ThreadingLoopbackServer(("127.0.0.1", port), handler, state)
    url = f"http://127.0.0.1:{server.server_port}/"
    return server, state, url


def _write_gui_log(msg: str) -> None:
    try:
        log_path = Path(tempfile.gettempdir()) / "ctf-ovpn-gui.log"
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] {msg}\n")
    except OSError:
        pass


def _open_url_de_elevated(url: str) -> bool:
    """Open URL using the normal desktop shell on Windows so the browser never runs elevated."""
    if sys.platform == "win32":
        try:
            subprocess.Popen(["explorer.exe", url])
            return True
        except OSError as exc:
            _write_gui_log(f"explorer.exe failed: {exc}")
    try:
        return bool(webbrowser.open(url))
    except Exception as exc:
        _write_gui_log(f"webbrowser.open failed: {exc}")
        return False


def _clean_child_env() -> Dict[str, str]:
    env = dict(os.environ)
    for key in list(env.keys()):
        if key.startswith("_PYI_") or key.startswith("_MEIPASS"):
            env.pop(key, None)
    return env


def launch_gui(port: int = 0, no_browser: bool = False) -> int:
    """Launch the local GUI server and open a standalone app window (or de-elevated browser when Admin)."""
    server, state, url = start_gui_server(port=port)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    elevated = is_admin()
    _write_gui_log(f"GUI server started: url={url}, is_admin={elevated}, frozen={getattr(sys, 'frozen', False)}")

    if sys.stdout is not None:
        print(f"[OK] ctf-ovpn GUI running at {url} (close app window or press Ctrl+C to exit)")

    browser_proc: Optional[subprocess.Popen] = None
    browser_started_at = 0.0
    tmp_profile: Optional[Path] = None
    try:
        if not no_browser:
            if sys.platform == "win32" and elevated:
                # Edge/Chrome app mode often fails or exits silently when launched elevated with --user-data-dir.
                # explorer.exe opens the URL cleanly under the user's non-elevated desktop session.
                _write_gui_log("Admin mode on Windows: opening UI via explorer.exe (de-elevated)")
                _open_url_de_elevated(url)
            else:
                app_browser = _find_app_browser()
                if app_browser:
                    tmp_profile = Path(tempfile.mkdtemp(prefix="ctf-ovpn-ui-"))
                    cmd = [
                        app_browser,
                        f"--app={url}",
                        "--window-size=1280,840",
                        f"--user-data-dir={tmp_profile}",
                        "--no-first-run",
                        "--no-default-browser-check",
                    ]
                    try:
                        browser_proc = subprocess.Popen(cmd, env=_clean_child_env())
                        browser_started_at = time.monotonic()
                        _write_gui_log(f"Launched app browser: {app_browser} (pid={browser_proc.pid})")
                    except OSError as exc:
                        _write_gui_log(f"App browser failed: {exc}; falling back")
                        _open_url_de_elevated(url)
                else:
                    _open_url_de_elevated(url)

        while not state.shutdown_event.is_set():
            if browser_proc is not None:
                ret = browser_proc.poll()
                if ret is not None:
                    if time.monotonic() - browser_started_at > 3.0:
                        break
                    # Browser exited quickly (likely delegated or blocked); ensure user sees the UI.
                    _write_gui_log(f"App browser exited early (rc={ret}); falling back to default browser")
                    browser_proc = None
                    _open_url_de_elevated(url)
            time.sleep(0.35)
        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        _write_gui_log("GUI server shutting down")
        state.shutdown_event.set()
        state.cleanup()
        server.shutdown()
        server.server_close()
        if tmp_profile is not None:
            shutil.rmtree(tmp_profile, ignore_errors=True)
