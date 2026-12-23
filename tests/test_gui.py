import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from ctf_ovpn.gui import start_gui_server

SAMPLE_OVPN = """client
dev tun
proto udp
remote 198.51.100.10 1194
redirect-gateway def1
dhcp-option DNS 1.1.1.1
up /tmp/evil.sh
route 10.10.0.0 255.255.0.0
"""


class TestGUIAPI(unittest.TestCase):
    def setUp(self):
        self.server, self.state, self.url = start_gui_server(port=0)
        self.token = self.state.token
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.state.shutdown_event.set()
        self.state.cleanup()
        self.server.shutdown()
        self.server.server_close()

    def _req(self, path, method="GET", body=None, token=None, headers=None):
        hdrs = dict(headers or {})
        if token is not None:
            hdrs["X-CTF-Token"] = token
        data = json.dumps(body).encode("utf-8") if body is not None else None
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.url.rstrip('/')}{path}", data=data, headers=hdrs, method=method)
        return urllib.request.urlopen(req, timeout=10)

    def test_index_and_static_assets(self):
        with self._req("/") as resp:
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn(self.token, html)
            self.assertNotIn("__CTF_TOKEN__", html)
        with self._req("/static/styles.css") as resp:
            self.assertEqual(resp.status, 200)
        with self._req("/static/app.js") as resp:
            self.assertEqual(resp.status, 200)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("/static/../gui.py")
        self.assertEqual(ctx.exception.code, 404)

    def test_auth_and_host_header_security(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._req("/api/bootstrap")
        self.assertEqual(ctx.exception.code, 401)

        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            self._req("/api/bootstrap", token=self.token, headers={"Host": "evil.example"})
        self.assertEqual(ctx2.exception.code, 403)

    def test_client_inspect_and_dry_run(self):
        with self._req(
            "/api/client/inspect",
            method="POST",
            token=self.token,
            body={"content": SAMPLE_OVPN, "lab_cidrs": ["10.20.0.0/16"]},
        ) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["ok"])
            self.assertIn("redirect-gateway def1", data["removed"])
            self.assertIn("up /tmp/evil.sh", data["removed"])
            self.assertIn("route 10.20.0.0 255.255.0.0 vpn_gateway", data["output_text"])

        with self._req(
            "/api/client/connect",
            method="POST",
            token=self.token,
            body={"content": SAMPLE_OVPN, "profile_name": "test.ovpn", "dry_run": True},
        ) as resp:
            dr = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(dr["dry_run"])

    def test_server_lifecycle_download_and_doctor(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = str(Path(tmp) / "srv")
            with self._req(
                "/api/server/init",
                method="POST",
                token=self.token,
                body={
                    "dir": sdir,
                    "public_host": "10.99.0.1",
                    "port": 1194,
                    "proto": "udp",
                    "vpn_subnet": "10.8.0.0/24",
                    "lab_cidrs": ["10.10.0.0/16"],
                },
            ) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            with self._req(
                "/api/server/add-client",
                method="POST",
                token=self.token,
                body={"dir": sdir, "name": "alice", "ip": "10.8.0.10"},
            ) as resp:
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            q = urllib.parse.urlencode({"dir": sdir, "name": "alice", "token": self.token})
            with self._req(f"/api/server/client-ovpn?{q}") as resp:
                ovpn = resp.read().decode("utf-8")
                self.assertIn("<tls-crypt>", ovpn)
                self.assertIn('pull-filter ignore "redirect-gateway"', ovpn)

            q_bad = urllib.parse.urlencode({"dir": sdir, "name": "../evil", "token": self.token})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._req(f"/api/server/client-ovpn?{q_bad}")
            self.assertEqual(ctx.exception.code, 400)

            with self._req(
                "/api/doctor",
                method="POST",
                token=self.token,
                body={"server_dir": sdir},
            ) as resp:
                doc = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(doc["failures"], 0)

            with self._req(
                "/api/server/revoke",
                method="POST",
                token=self.token,
                body={"dir": sdir, "name": "alice"},
            ) as resp:
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["revoked"], 1)


if __name__ == "__main__":
    unittest.main()
