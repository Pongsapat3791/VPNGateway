"""Pure-Python OpenVPN PKI manager (CA, server/client certs, CRL, tls-crypt static key)."""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import re
import secrets
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "Missing dependency 'cryptography'. Install it with:\n"
        "  pip install cryptography"
    ) from exc

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


def validate_name(name: str, label: str = "name") -> str:
    cleaned = name.strip()
    if not NAME_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(
            f"Invalid {label} {name!r}. Use 1-63 chars: letters, digits, '.', '_', '-'."
        )
    return cleaned


def chmod_private(path: Path, is_dir: bool = False) -> None:
    """Apply restrictive POSIX permissions (no-op on Windows)."""
    if sys.platform == "win32":
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def write_secret_text(path: Path, content: str) -> None:
    """Write sensitive text file with restrictive POSIX permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        chmod_private(path)
    else:
        path.write_text(content, encoding="utf-8", newline="\n")


def write_secret_bytes(path: Path, data: bytes) -> None:
    """Write sensitive binary file with restrictive POSIX permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        chmod_private(path)
    else:
        path.write_bytes(data)


def generate_private_key(key_type: str = "ec"):
    """Generate an ECDSA P-256 (default) or RSA-2048 private key."""
    if key_type == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    if key_type == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raise ValueError(f"Unsupported key_type: {key_type!r}. Choose 'ec' or 'rsa'.")


def _key_to_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _load_key(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def _load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def generate_tls_crypt_key() -> str:
    """Generate a 2048-bit OpenVPN Static key V1 block for tls-crypt."""
    raw_hex = secrets.token_bytes(256).hex()
    lines = [raw_hex[i : i + 32] for i in range(0, len(raw_hex), 32)]
    return (
        "#\n"
        "# 2048 bit OpenVPN static key\n"
        "#\n"
        "-----BEGIN OpenVPN Static key V1-----\n"
        + "\n".join(lines)
        + "\n-----END OpenVPN Static key V1-----\n"
    )


def _is_rsa(key) -> bool:
    return isinstance(key, rsa.RSAPrivateKey)


def _build_san(host: str) -> x509.SubjectAlternativeName:
    try:
        ip = ipaddress.ip_address(host)
        return x509.SubjectAlternativeName([x509.IPAddress(ip)])
    except ValueError:
        return x509.SubjectAlternativeName([x509.DNSName(host)])


class PKIManager:
    """Manages an OpenVPN PKI tree stored inside `pki_dir`."""

    def __init__(self, pki_dir: Path) -> None:
        self.pki_dir = Path(pki_dir)
        self.ca_cert_path = self.pki_dir / "ca.crt"
        self.ca_key_path = self.pki_dir / "ca.key"
        self.server_cert_path = self.pki_dir / "server.crt"
        self.server_key_path = self.pki_dir / "server.key"
        self.ta_key_path = self.pki_dir / "ta.key"
        self.crl_path = self.pki_dir / "crl.pem"
        self.clients_dir = self.pki_dir / "clients"
        self.index_path = self.pki_dir / "index.json"

    def exists(self) -> bool:
        return (
            self.ca_cert_path.is_file()
            and self.ca_key_path.is_file()
            and self.server_cert_path.is_file()
            and self.server_key_path.is_file()
            and self.ta_key_path.is_file()
            and self.index_path.is_file()
        )

    def _read_index(self) -> Dict:
        if not self.index_path.is_file():
            return {"key_type": "ec", "ca_cn": "", "certs": []}
        return json.loads(self.index_path.read_text(encoding="utf-8"))

    def _write_index(self, index: Dict) -> None:
        write_secret_text(self.index_path, json.dumps(index, indent=2) + "\n")

    def init_pki(
        self,
        server_host: str,
        ca_cn: str = "CTF-Lab-VPN-CA",
        server_cn: str = "ctf-vpn-server",
        key_type: str = "ec",
        ca_days: int = 3650,
        server_days: int = 825,
        force: bool = False,
    ) -> None:
        """Create a fresh CA, server certificate, tls-crypt key, and empty CRL."""
        if self.exists() and not force:
            raise FileExistsError(
                f"PKI already exists at {self.pki_dir}. Pass --force to overwrite."
            )
        ca_cn = validate_name(ca_cn, "CA common name")
        server_cn = validate_name(server_cn, "server common name")

        self.pki_dir.mkdir(parents=True, exist_ok=True)
        self.clients_dir.mkdir(parents=True, exist_ok=True)
        chmod_private(self.pki_dir, is_dir=True)
        chmod_private(self.clients_dir, is_dir=True)

        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = now - datetime.timedelta(minutes=5)

        # CA
        ca_key = generate_private_key(key_type)
        ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_cn)])
        ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(now + datetime.timedelta(days=ca_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(ca_ski, critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        # Server certificate
        server_key = generate_private_key(key_type)
        server_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_cn)])
        server_builder = (
            x509.CertificateBuilder()
            .subject_name(server_subject)
            .issuer_name(ca_cert.subject)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(now + datetime.timedelta(days=server_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=_is_rsa(server_key),
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(_build_san(server_host), critical=False)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                critical=False,
            )
        )
        server_cert = server_builder.sign(ca_key, hashes.SHA256())

        write_secret_bytes(self.ca_key_path, _key_to_pem(ca_key))
        self.ca_cert_path.write_bytes(_cert_to_pem(ca_cert))
        write_secret_bytes(self.server_key_path, _key_to_pem(server_key))
        self.server_cert_path.write_bytes(_cert_to_pem(server_cert))
        write_secret_text(self.ta_key_path, generate_tls_crypt_key())

        index = {
            "key_type": key_type,
            "ca_cn": ca_cn,
            "certs": [
                {
                    "name": server_cn,
                    "role": "server",
                    "serial": format(server_cert.serial_number, "x"),
                    "status": "valid",
                    "created_at": now.isoformat(),
                    "expires_at": server_cert.not_valid_after_utc.isoformat(),
                    "revoked_at": None,
                }
            ],
        }
        self._write_index(index)
        self.rebuild_crl()

    def issue_client(
        self,
        name: str,
        days: int = 365,
        key_type: Optional[str] = None,
        overwrite: bool = False,
    ) -> Tuple[str, str]:
        """Issue a client cert + key and return (cert_pem, key_pem)."""
        if not self.exists():
            raise FileNotFoundError(f"PKI not initialized at {self.pki_dir}.")
        client_name = validate_name(name, "client name")
        index = self._read_index()

        existing = [
            c for c in index["certs"] if c["role"] == "client" and c["name"] == client_name and c["status"] == "valid"
        ]
        if existing and not overwrite:
            raise FileExistsError(
                f"Active client '{client_name}' already exists. Revoke it first or pass --overwrite."
            )

        ca_key = _load_key(self.ca_key_path)
        ca_cert = _load_cert(self.ca_cert_path)
        ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value

        kt = key_type or index.get("key_type") or "ec"
        client_key = generate_private_key(kt)
        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = now - datetime.timedelta(minutes=5)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, client_name)])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(client_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=_is_rsa(client_key),
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(client_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        # Mark previous valid cert for same name as revoked when overwriting
        for entry in existing:
            entry["status"] = "revoked"
            entry["revoked_at"] = now.isoformat()

        cert_pem = _cert_to_pem(cert)
        key_pem = _key_to_pem(client_key)
        self.clients_dir.mkdir(parents=True, exist_ok=True)
        (self.clients_dir / f"{client_name}.crt").write_bytes(cert_pem)
        write_secret_bytes(self.clients_dir / f"{client_name}.key", key_pem)

        index["certs"].append(
            {
                "name": client_name,
                "role": "client",
                "serial": format(cert.serial_number, "x"),
                "status": "valid",
                "created_at": now.isoformat(),
                "expires_at": cert.not_valid_after_utc.isoformat(),
                "revoked_at": None,
            }
        )
        self._write_index(index)
        if existing:
            self.rebuild_crl()

        return cert_pem.decode("utf-8"), key_pem.decode("utf-8")

    def revoke_client(self, name: str) -> int:
        """Revoke all active certificates for `name` and rebuild crl.pem. Returns revoked count."""
        client_name = validate_name(name, "client name")
        index = self._read_index()
        now = datetime.datetime.now(datetime.timezone.utc)
        count = 0
        for entry in index["certs"]:
            if entry["role"] == "client" and entry["name"] == client_name and entry["status"] == "valid":
                entry["status"] = "revoked"
                entry["revoked_at"] = now.isoformat()
                count += 1
        if count == 0:
            raise KeyError(f"No active client certificate found for '{client_name}'.")
        self._write_index(index)
        self.rebuild_crl()
        return count

    def rebuild_crl(self) -> Path:
        """Rebuild and sign crl.pem from index.json."""
        ca_key = _load_key(self.ca_key_path)
        ca_cert = _load_cert(self.ca_cert_path)
        index = self._read_index()
        now = datetime.datetime.now(datetime.timezone.utc)

        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(ca_cert.subject)
            .last_update(now - datetime.timedelta(minutes=5))
            .next_update(now + datetime.timedelta(days=3650))
        )
        for entry in index["certs"]:
            if entry["status"] != "revoked":
                continue
            revoked_at = (
                datetime.datetime.fromisoformat(entry["revoked_at"])
                if entry.get("revoked_at")
                else now
            )
            if revoked_at.tzinfo is None:
                revoked_at = revoked_at.replace(tzinfo=datetime.timezone.utc)
            revoked_cert = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(entry["serial"], 16))
                .revocation_date(revoked_at)
                .build()
            )
            builder = builder.add_revoked_certificate(revoked_cert)

        crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
        self.crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        return self.crl_path

    def list_certs(self, role: Optional[str] = None) -> List[Dict]:
        index = self._read_index()
        certs = index.get("certs", [])
        if role:
            certs = [c for c in certs if c.get("role") == role]
        return certs

    def read_ca_pem(self) -> str:
        return self.ca_cert_path.read_text(encoding="utf-8")

    def read_ta_key(self) -> str:
        return self.ta_key_path.read_text(encoding="utf-8")

    def read_client_material(self, name: str) -> Tuple[str, str]:
        client_name = validate_name(name, "client name")
        cert_path = self.clients_dir / f"{client_name}.crt"
        key_path = self.clients_dir / f"{client_name}.key"
        if not cert_path.is_file() or not key_path.is_file():
            raise FileNotFoundError(f"Client material not found for '{client_name}'.")
        return cert_path.read_text(encoding="utf-8"), key_path.read_text(encoding="utf-8")

    def get_cert_expiry(self, cert_path: Path) -> datetime.datetime:
        cert = _load_cert(cert_path)
        return cert.not_valid_after_utc
