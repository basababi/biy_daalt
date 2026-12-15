"""TLS certificate and runtime secret management."""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import secrets
from pathlib import Path

def ensure_tls_certs(cert_path: Path, key_path: Path) -> tuple[Path, Path]:
    """Generate a self-signed X.509 certificate with localhost/Docker SANs if missing."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "MN"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Ulaanbaatar"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecFileGuard Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )

    now = dt.datetime.now(dt.timezone.utc)
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.DNSName("server"),
            x509.DNSName("secmon-server"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            x509.IPAddress(ipaddress.ip_address("::1")),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)

    key_path.write_bytes(key_bytes)
    cert_path.write_bytes(cert_bytes)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass

    return cert_path, key_path


def get_or_create_secret(
    env_name: str,
    file_path: Path,
    byte_length: int = 32,
    required: bool = False,
) -> str:
    """Read a secret from environment or generate & store one in a restricted runtime file."""
    env_val = os.environ.get(env_name, "").strip()
    if env_val:
        return env_val
    if required:
        raise RuntimeError(f"{env_name} must be configured as a persistent environment variable.")

    file_path.parent.mkdir(parents=True, exist_ok=True)
    if file_path.exists():
        stored = file_path.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    generated = secrets.token_urlsafe(byte_length)
    file_path.write_text(generated, encoding="utf-8")
    try:
        os.chmod(file_path, 0o600)
    except OSError:
        pass
    return generated
