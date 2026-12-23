import json
import unittest

from ctf_ovpn.network import (
    NetworkInterface,
    detect_subnet_overlaps,
    hidden_subprocess_kwargs,
    is_virtual_name,
    parse_linux_ip_json,
    parse_ping_output,
    parse_windows_netinfo_json,
)


class TestNetwork(unittest.TestCase):
    def test_virtual_interface_classification(self):
        self.assertTrue(is_virtual_name("tun0"))
        self.assertTrue(is_virtual_name("tap-windows"))
        self.assertTrue(is_virtual_name("vEthernet (WSL)"))
        self.assertTrue(is_virtual_name("Ethernet 3", "TAP-Windows Adapter V9"))
        self.assertFalse(is_virtual_name("Wi-Fi", "Intel(R) Wi-Fi 6 AX201"))
        self.assertFalse(is_virtual_name("eth0"))

    def test_parse_linux_ip_json(self):
        addr = json.dumps(
            [
                {
                    "ifname": "lo",
                    "operstate": "UNKNOWN",
                    "flags": ["UP"],
                    "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}],
                },
                {
                    "ifname": "eth0",
                    "operstate": "UP",
                    "flags": ["UP"],
                    "addr_info": [{"family": "inet", "local": "192.168.1.50", "prefixlen": 24}],
                },
                {
                    "ifname": "tun0",
                    "operstate": "UNKNOWN",
                    "flags": ["UP"],
                    "addr_info": [{"family": "inet", "local": "10.8.0.6", "prefixlen": 24}],
                },
            ]
        )
        route = json.dumps([{"dst": "default", "gateway": "192.168.1.1", "dev": "eth0"}])
        snap = parse_linux_ip_json(addr, route)
        self.assertEqual(snap.default_gateway, "192.168.1.1")
        self.assertEqual([str(n) for n in snap.lan_subnets], ["192.168.1.0/24"])

    def test_parse_windows_netinfo_json(self):
        raw = json.dumps(
            [
                {
                    "InterfaceAlias": "vEthernet (WSL)",
                    "InterfaceDescription": "Hyper-V Virtual Ethernet Adapter",
                    "IPAddress": "172.24.80.1",
                    "PrefixLength": 20,
                    "NextHop": None,
                },
                {
                    "InterfaceAlias": "Wi-Fi",
                    "InterfaceDescription": "Intel(R) Wi-Fi 6 AX201",
                    "IPAddress": "192.168.1.25",
                    "PrefixLength": 24,
                    "NextHop": "192.168.1.1",
                },
            ]
        )
        snap = parse_windows_netinfo_json(raw)
        self.assertEqual(snap.default_gateway, "192.168.1.1")
        self.assertEqual(snap.default_interface, "Wi-Fi")
        self.assertEqual([str(n) for n in snap.lan_subnets], ["192.168.1.0/24"])

    def test_detect_subnet_overlaps(self):
        ifaces = [
            NetworkInterface(name="Wi-Fi", ip="192.168.1.10", prefix_len=24, is_virtual=False),
            NetworkInterface(name="docker0", ip="172.17.0.1", prefix_len=16, is_virtual=True),
        ]
        found = detect_subnet_overlaps(["192.168.0.0/16", "172.17.0.0/24", "10.10.0.0/16"], ifaces)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].kind, "vpn_contains_lan")

        found_virt = detect_subnet_overlaps(["172.17.0.0/24"], ifaces, include_virtual=True)
        self.assertEqual(len(found_virt), 1)
        self.assertEqual(found_virt[0].kind, "lan_contains_vpn")

    def test_parse_ping_output_windows_and_linux(self):
        win_out = (
            "Reply from 192.168.1.1: bytes=32 time=2ms TTL=64\n"
            "Reply from 192.168.1.1: bytes=32 time=4ms TTL=64\n"
            "    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),\n"
            "    Minimum = 2ms, Maximum = 4ms, Average = 3ms\n"
        )
        res_win = parse_ping_output("192.168.1.1", 0, win_out, 2)
        self.assertTrue(res_win.ok)
        self.assertEqual(res_win.received, 2)
        self.assertEqual(res_win.avg_ms, 3.0)

        lin_out = (
            "64 bytes from 10.10.10.10: icmp_seq=1 ttl=63 time=12.4 ms\n"
            "64 bytes from 10.10.10.10: icmp_seq=2 ttl=63 time=14.6 ms\n"
            "2 packets transmitted, 2 received, 0% packet loss, time 1001ms\n"
        )
        res_lin = parse_ping_output("10.10.10.10", 0, lin_out, 2)
        self.assertTrue(res_lin.ok)
        self.assertEqual(res_lin.received, 2)
        self.assertEqual(res_lin.avg_ms, 13.5)

        fail_out = "2 packets transmitted, 0 received, 100% packet loss, time 1000ms\n"
        res_fail = parse_ping_output("10.10.10.99", 1, fail_out, 2)
        self.assertFalse(res_fail.ok)
        self.assertEqual(res_fail.received, 0)
        self.assertEqual(res_fail.loss_pct, 100.0)

    def test_hidden_subprocess_kwargs(self):
        import sys

        kw = hidden_subprocess_kwargs()
        if sys.platform == "win32":
            self.assertIn("creationflags", kw)
            self.assertIn("startupinfo", kw)
        else:
            self.assertEqual(kw, {})


if __name__ == "__main__":
    unittest.main()
