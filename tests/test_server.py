import tempfile
import unittest
from pathlib import Path

from ctf_ovpn.server import (
    ServerConfig,
    ServerManager,
    parse_openvpn_status_log,
    render_linux_firewall_scripts,
    validate_server_config,
)


class TestServer(unittest.TestCase):
    def test_validate_rejects_overlapping_lab_cidr(self):
        cfg = ServerConfig(
            public_host="vpn.ctf.local",
            vpn_subnet="10.8.0.0/24",
            lab_cidrs=["10.8.0.128/25"],
        )
        with self.assertRaises(ValueError):
            validate_server_config(cfg)

    def test_init_add_client_ccd_and_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ServerManager(Path(tmp) / "srv")
            cfg = ServerConfig(
                public_host="192.168.100.10",
                port=1194,
                proto="udp",
                vpn_subnet="10.8.0.0/24",
                lab_cidrs=["10.10.0.0/16", "172.20.0.0/24"],
                interface="eth0",
                nat=True,
                client_to_client=False,
            )
            mgr.init_server(cfg)

            conf_text = mgr.conf_path.read_text(encoding="utf-8")
            self.assertIn("topology subnet", conf_text)
            self.assertIn('push "route 10.10.0.0 255.255.0.0"', conf_text)
            self.assertIn('push "route 172.20.0.0 255.255.255.0"', conf_text)
            self.assertNotIn('push "redirect-gateway', conf_text)
            self.assertIn("explicit-exit-notify 1", conf_text)
            self.assertIn("crl-verify", conf_text)
            self.assertIn("tls-crypt", conf_text)
            self.assertNotIn("\nclient-to-client", conf_text)

            ovpn_path = mgr.add_client("player1", static_ip="10.8.0.10")
            ovpn_text = ovpn_path.read_text(encoding="utf-8")
            for block in ("<ca>", "<cert>", "<key>", "<tls-crypt>"):
                self.assertIn(block, ovpn_text)
            self.assertIn('pull-filter ignore "redirect-gateway"', ovpn_text)
            self.assertNotIn("key-direction", ovpn_text)
            self.assertEqual(
                (mgr.ccd_dir / "player1").read_text(encoding="utf-8").strip(),
                "ifconfig-push 10.8.0.10 255.255.255.0",
            )

            with self.assertRaises(ValueError):
                mgr.add_client("badip", static_ip="10.8.0.1")

            self.assertEqual(mgr.revoke_client("player1"), 1)
            self.assertFalse(ovpn_path.exists())
            self.assertFalse((mgr.ccd_dir / "player1").exists())

    def test_tcp_omits_explicit_exit_notify_and_firewall_rules(self):
        cfg = ServerConfig(
            public_host="ctf.example.com",
            port=443,
            proto="tcp",
            vpn_subnet="10.9.0.0/24",
            lab_cidrs=["10.10.10.0/24"],
            interface="eth0",
            nat=True,
            client_to_client=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ServerManager(Path(tmp) / "srv")
            mgr.init_server(cfg)
            conf_text = mgr.conf_path.read_text(encoding="utf-8")
            self.assertIn("proto tcp-server", conf_text)
            self.assertNotIn("explicit-exit-notify", conf_text)
            self.assertIn("\nclient-to-client", conf_text)

        apply_sh, remove_sh = render_linux_firewall_scripts(cfg)
        self.assertIn("net.ipv4.ip_forward=1", apply_sh)
        self.assertIn("echo-request -j ACCEPT", apply_sh)
        self.assertIn("-o eth0 -s 10.9.0.0/24 -d 10.10.10.0/24 -j MASQUERADE", apply_sh)
        self.assertIn("CTF_OVPN_FWD -i tun+ -o tun+", apply_sh)
        self.assertIn("iptables -t nat -X CTF_OVPN_NAT", remove_sh)

    def test_status_log_parsers(self):
        v2 = (
            "TITLE,OpenVPN 2.6\n"
            "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address\n"
            "CLIENT_LIST,alice,203.0.113.5:51234,10.8.0.2,100,200\n"
        )
        v1 = (
            "OpenVPN CLIENT LIST\n"
            "Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n"
            "bob,198.51.100.8:44321,123,456,Tue\n"
            "ROUTING TABLE\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p2 = Path(tmp) / "v2.log"
            p2.write_text(v2, encoding="utf-8")
            self.assertEqual(
                parse_openvpn_status_log(p2),
                [{"name": "alice", "real_address": "203.0.113.5:51234", "virtual_ip": "10.8.0.2"}],
            )
            p1 = Path(tmp) / "v1.log"
            p1.write_text(v1, encoding="utf-8")
            self.assertEqual(
                parse_openvpn_status_log(p1),
                [{"name": "bob", "real_address": "198.51.100.8:44321", "virtual_ip": ""}],
            )


if __name__ == "__main__":
    unittest.main()
