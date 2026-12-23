import tempfile
import unittest
from pathlib import Path

from ctf_ovpn.client import (
    SanitizeOptions,
    extract_pushed_routes_from_line,
    extract_tunnel_ip_from_line,
    sanitize_ovpn_file,
    sanitize_ovpn_text,
)
from ctf_ovpn.network import NetworkInterface, NetworkSnapshot

SAMPLE_OVPN = """client
dev tun
proto udp
remote 198.51.100.20 1194
redirect-gateway def1 bypass-dhcp
block-outside-dns
dhcp-option DNS 1.1.1.1
script-security 2
up /tmp/evil.sh
route 10.10.0.0 255.255.0.0
route 192.168.1.0 255.255.255.0
route 192.168.1.0 255.255.255.0 net_gateway
<ca>
-----BEGIN CERTIFICATE-----
FAKE
redirect-gateway def1
-----END CERTIFICATE-----
</ca>
"""


class TestClient(unittest.TestCase):
    def test_sanitize_strips_hijack_and_scripts_preserves_inline_blocks(self):
        snap = NetworkSnapshot(
            platform="win32",
            default_gateway="192.168.1.1",
            default_interface="Wi-Fi",
            interfaces=[
                NetworkInterface(
                    name="Wi-Fi",
                    ip="192.168.1.42",
                    prefix_len=24,
                    gateway="192.168.1.1",
                )
            ],
        )
        res = sanitize_ovpn_text(
            SAMPLE_OVPN,
            options=SanitizeOptions(
                lab_cidrs=["10.20.0.0/16"],
                keep_lan_cidrs=["172.16.0.0/16"],
            ),
            snapshot=snap,
        )
        self.assertIn("redirect-gateway def1 bypass-dhcp", res.removed)
        self.assertIn("dhcp-option DNS 1.1.1.1", res.removed)
        self.assertIn("up /tmp/evil.sh", res.removed)
        self.assertIn('pull-filter ignore "redirect-gateway"', res.output_text)
        self.assertIn('pull-filter ignore "dhcp-option DNS"', res.output_text)
        self.assertIn("route 10.20.0.0 255.255.0.0 vpn_gateway", res.output_text)
        self.assertIn("route 172.16.0.0 255.255.0.0 net_gateway", res.output_text)
        # Ensure inline block contents were untouched
        self.assertIn("<ca>\n-----BEGIN CERTIFICATE-----\nFAKE\nredirect-gateway def1\n-----END CERTIFICATE-----\n</ca>", res.output_text)
        # Overlap should trigger once for the VPN route (not for the net_gateway route)
        self.assertEqual(len(res.overlaps), 1)
        self.assertEqual(res.overlaps[0].kind, "exact")

    def test_sanitize_file_refuses_overwrite_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "lab.ovpn"
            src.write_text(SAMPLE_OVPN, encoding="utf-8")
            with self.assertRaises(ValueError):
                sanitize_ovpn_file(src, output_path=src)

    def test_inline_auth_user_pass_detection(self):
        thm_ovpn = """client
dev tun
proto udp
remote ap-south-1-vpn.vm.tryhackme.com 1194
auth-user-pass
<auth-user-pass>
user
pass
</auth-user-pass>
"""
        res_inline = sanitize_ovpn_text(thm_ovpn)
        self.assertTrue(res_inline.inline_auth_user_pass)
        self.assertFalse(res_inline.needs_auth_user_pass)
        self.assertIn("<auth-user-pass>\nuser\npass\n</auth-user-pass>", res_inline.output_text)

        bare_ovpn = "client\ndev tun\nproto udp\nremote 198.51.100.1 1194\nauth-user-pass\n"
        res_bare = sanitize_ovpn_text(bare_ovpn)
        self.assertFalse(res_bare.inline_auth_user_pass)
        self.assertTrue(res_bare.needs_auth_user_pass)

    def test_parse_push_reply_helpers(self):
        line = "PUSH: Received control message: 'PUSH_REPLY,route 10.10.0.0 255.255.0.0,route 172.16.5.0 255.255.255.0,ifconfig 10.8.0.6 255.255.255.0'"
        self.assertEqual(
            extract_pushed_routes_from_line(line),
            ["10.10.0.0/16", "172.16.5.0/24"],
        )
        self.assertEqual(extract_tunnel_ip_from_line(line), "10.8.0.6")


if __name__ == "__main__":
    unittest.main()
