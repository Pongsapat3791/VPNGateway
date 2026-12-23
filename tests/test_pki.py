import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from ctf_ovpn.pki import PKIManager, generate_tls_crypt_key, validate_name


class TestPKI(unittest.TestCase):
    def test_validate_name(self):
        self.assertEqual(validate_name("player-01_a.b"), "player-01_a.b")
        for bad in ("", "../evil", "a/b", "a b", "foo\nbar", "-bad"):
            with self.assertRaises(ValueError):
                validate_name(bad)

    def test_tls_crypt_static_key_format(self):
        key = generate_tls_crypt_key()
        lines = [ln.strip() for ln in key.strip().splitlines()]
        self.assertIn("-----BEGIN OpenVPN Static key V1-----", lines)
        self.assertIn("-----END OpenVPN Static key V1-----", lines)
        hex_lines = [
            ln
            for ln in lines
            if ln and not ln.startswith("#") and not ln.startswith("-----")
        ]
        self.assertEqual(len(hex_lines), 16)
        for ln in hex_lines:
            self.assertEqual(len(ln), 32)
            int(ln, 16)

    def test_init_issue_and_revoke_ec_and_rsa(self):
        for kt in ("ec", "rsa"):
            with tempfile.TemporaryDirectory() as tmp:
                pki = PKIManager(Path(tmp) / "pki")
                pki.init_pki(server_host="203.0.113.10", key_type=kt)
                self.assertTrue(pki.exists())
                self.assertTrue(pki.crl_path.is_file())

                ca = x509.load_pem_x509_certificate(pki.ca_cert_path.read_bytes())
                srv = x509.load_pem_x509_certificate(pki.server_cert_path.read_bytes())
                self.assertTrue(
                    ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                )
                self.assertFalse(
                    srv.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                )
                srv_eku = srv.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH, list(srv_eku))

                cert_pem, key_pem = pki.issue_client("alice", key_type=kt)
                self.assertIn("BEGIN CERTIFICATE", cert_pem)
                self.assertIn("BEGIN PRIVATE KEY", key_pem)
                cli = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
                cli_eku = cli.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, list(cli_eku))

                with self.assertRaises(FileExistsError):
                    pki.issue_client("alice")

                revoked = pki.revoke_client("alice")
                self.assertEqual(revoked, 1)
                crl = x509.load_pem_x509_crl(pki.crl_path.read_bytes())
                revoked_serials = {r.serial_number for r in crl}
                self.assertIn(cli.serial_number, revoked_serials)


if __name__ == "__main__":
    unittest.main()
