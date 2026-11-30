from __future__ import annotations

import hashlib
import io
import ipaddress
import os
import re
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy.orm import Session, joinedload

from server.auth import decrypt_token, encrypt_token
from server.config import settings
from server.models import Host, ManagedCertificate, utcnow


class PKIError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _cert_fingerprint_sha256(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().lower()


def _serialize_key_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _serialize_cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _load_ca(db: Session) -> tuple[ManagedCertificate, x509.Certificate, ec.EllipticCurvePrivateKey]:
    ca_row = (
        db.query(ManagedCertificate)
        .filter(ManagedCertificate.kind == "ca", ManagedCertificate.is_active.is_(True))
        .order_by(ManagedCertificate.created_at.desc())
        .first()
    )
    if not ca_row:
        raise PKIError("Root CA is not initialized yet", status_code=400)
    ca_cert = x509.load_pem_x509_certificate(ca_row.cert_pem.encode("ascii"))
    ca_key_pem = decrypt_token(ca_row.key_pem_enc)
    ca_key = serialization.load_pem_private_key(ca_key_pem.encode("ascii"), password=None)
    if not isinstance(ca_key, ec.EllipticCurvePrivateKey):
        raise PKIError("Unsupported CA private key type", status_code=500)
    return ca_row, ca_cert, ca_key


def _parse_san_entries(common_name: str, raw_sans: list[str]) -> tuple[list[str], list[x509.GeneralName]]:
    ordered: list[str] = []
    seen: set[str] = set()
    for item in [common_name, *raw_sans]:
        val = item.strip()
        if not val or val in seen:
            continue
        if any(ch in val for ch in ("\r", "\n", "\x00")):
            raise PKIError(f"Invalid SAN entry: {val!r}", status_code=400)
        seen.add(val)
        ordered.append(val)

    gn_list: list[x509.GeneralName] = []
    for entry in ordered:
        try:
            ip = ipaddress.ip_address(entry)
            gn_list.append(x509.IPAddress(ip))
        except ValueError:
            gn_list.append(x509.DNSName(entry))
    return ordered, gn_list


def _write_secure_file(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, content.encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, mode)


def sync_runtime_files(db: Session) -> None:
    """Sync active CA and client mTLS files to settings.pki_path for AgentClient."""
    pki_dir = settings.pki_path
    ca_row = get_active_ca(db)
    client_row = get_active_client_cert(db)

    ca_file = pki_dir / "ca.crt"
    client_crt_file = pki_dir / "client.crt"
    client_key_file = pki_dir / "client.key"

    if ca_row:
        _write_secure_file(ca_file, ca_row.cert_pem, 0o644)
    elif ca_file.exists():
        ca_file.unlink()

    if client_row:
        client_key_pem = decrypt_token(client_row.key_pem_enc)
        _write_secure_file(client_crt_file, client_row.cert_pem, 0o644)
        _write_secure_file(client_key_file, client_key_pem, 0o600)
    else:
        if client_crt_file.exists():
            client_crt_file.unlink()
        if client_key_file.exists():
            client_key_file.unlink()


def get_active_ca(db: Session) -> ManagedCertificate | None:
    return (
        db.query(ManagedCertificate)
        .filter(ManagedCertificate.kind == "ca", ManagedCertificate.is_active.is_(True))
        .order_by(ManagedCertificate.created_at.desc())
        .first()
    )


def get_active_client_cert(db: Session) -> ManagedCertificate | None:
    return (
        db.query(ManagedCertificate)
        .filter(ManagedCertificate.kind == "client", ManagedCertificate.is_active.is_(True))
        .order_by(ManagedCertificate.created_at.desc())
        .first()
    )


def list_agent_certs(db: Session) -> list[ManagedCertificate]:
    return (
        db.query(ManagedCertificate)
        .options(joinedload(ManagedCertificate.host))
        .filter(ManagedCertificate.kind == "agent")
        .order_by(ManagedCertificate.created_at.desc())
        .all()
    )


def init_ca(
    db: Session,
    common_name: str = "HostOps Internal CA",
    valid_days: int = 3650,
    issue_client: bool = True,
) -> tuple[ManagedCertificate, ManagedCertificate | None]:
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=5)
    not_after = now + timedelta(days=valid_days)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HostOps"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name.strip()),
        ]
    )
    serial = x509.random_serial_number()
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    db.query(ManagedCertificate).filter(
        ManagedCertificate.kind == "ca", ManagedCertificate.is_active.is_(True)
    ).update({"is_active": False})

    ca_row = ManagedCertificate(
        id=uuid.uuid4().hex[:12],
        kind="ca",
        name=common_name.strip(),
        host_id=None,
        common_name=common_name.strip(),
        sans_json=[],
        serial_number=format(serial, "x"),
        fingerprint_sha256=_cert_fingerprint_sha256(ca_cert),
        cert_pem=_serialize_cert_pem(ca_cert),
        key_pem_enc=encrypt_token(_serialize_key_pem(ca_key)),
        is_active=True,
        not_before=_naive_utc(not_before),
        not_after=_naive_utc(not_after),
    )
    db.add(ca_row)
    db.commit()
    db.refresh(ca_row)

    client_row: ManagedCertificate | None = None
    if issue_client:
        client_row = issue_client_cert(db, common_name="hostops-server")
    else:
        sync_runtime_files(db)
    return ca_row, client_row


def issue_client_cert(
    db: Session,
    common_name: str = "hostops-server",
    valid_days: int = 825,
) -> ManagedCertificate:
    _, ca_cert, ca_key = _load_ca(db)
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=5)
    not_after = now + timedelta(days=valid_days)

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HostOps"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name.strip()),
        ]
    )
    serial = x509.random_serial_number()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    db.query(ManagedCertificate).filter(
        ManagedCertificate.kind == "client", ManagedCertificate.is_active.is_(True)
    ).update({"is_active": False})

    row = ManagedCertificate(
        id=uuid.uuid4().hex[:12],
        kind="client",
        name=common_name.strip(),
        host_id=None,
        common_name=common_name.strip(),
        sans_json=[],
        serial_number=format(serial, "x"),
        fingerprint_sha256=_cert_fingerprint_sha256(cert),
        cert_pem=_serialize_cert_pem(cert),
        key_pem_enc=encrypt_token(_serialize_key_pem(key)),
        is_active=True,
        not_before=_naive_utc(not_before),
        not_after=_naive_utc(not_after),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    sync_runtime_files(db)
    return row


def issue_agent_cert(
    db: Session,
    name: str,
    common_name: str,
    sans: list[str] | None = None,
    host_id: str | None = None,
    valid_days: int = 825,
    replace_existing_for_host: bool = False,
) -> ManagedCertificate:
    _, ca_cert, ca_key = _load_ca(db)
    if host_id:
        host = db.get(Host, host_id)
        if not host:
            raise PKIError("Linked host not found", status_code=404)
        if replace_existing_for_host:
            db.query(ManagedCertificate).filter(
                ManagedCertificate.kind == "agent",
                ManagedCertificate.host_id == host_id,
                ManagedCertificate.is_active.is_(True),
            ).update({"is_active": False, "revoked_at": utcnow()})

    san_strings, san_names = _parse_san_entries(common_name, sans or [])
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=5)
    not_after = now + timedelta(days=valid_days)

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HostOps Agent"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name.strip()),
        ]
    )
    serial = x509.random_serial_number()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    row = ManagedCertificate(
        id=uuid.uuid4().hex[:12],
        kind="agent",
        name=name.strip(),
        host_id=host_id or None,
        common_name=common_name.strip(),
        sans_json=san_strings,
        serial_number=format(serial, "x"),
        fingerprint_sha256=_cert_fingerprint_sha256(cert),
        cert_pem=_serialize_cert_pem(cert),
        key_pem_enc=encrypt_token(_serialize_key_pem(key)),
        is_active=True,
        not_before=_naive_utc(not_before),
        not_after=_naive_utc(not_after),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def ensure_client_cert_if_ca_active(db: Session) -> ManagedCertificate | None:
    """Ensure management server client certificate exists when Root CA is active."""
    ca = get_active_ca(db)
    if not ca:
        return None
    client = get_active_client_cert(db)
    if client:
        sync_runtime_files(db)
        return client
    return issue_client_cert(db, common_name="hostops-server")


def revoke_cert(db: Session, cert_id: str) -> ManagedCertificate:
    row = db.get(ManagedCertificate, cert_id)
    if not row:
        raise PKIError("Certificate not found", status_code=404)
    row.is_active = False
    row.revoked_at = utcnow()
    db.commit()
    db.refresh(row)
    if row.kind in ("ca", "client"):
        sync_runtime_files(db)
    return row


def safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-.")
    return cleaned or "agent"


def build_agent_bundle_zip(db: Session, cert: ManagedCertificate) -> bytes:
    ca_row = get_active_ca(db)
    if not ca_row:
        raise PKIError("Root CA is not initialized yet", status_code=400)
    key_pem = decrypt_token(cert.key_pem_enc)
    base = safe_filename(cert.name)

    instructions = (
        "# 1. Place ca.crt, agent.crt, agent.key under /etc/hostops-agent/ (chmod 0600 on agent.key)\n"
        f"#    cp ca.crt /etc/hostops-agent/ca.crt\n"
        f"#    cp {base}.crt /etc/hostops-agent/agent.crt\n"
        f"#    install -m 0600 {base}.key /etc/hostops-agent/agent.key\n\n"
        "# 2. Generate config.yaml with mTLS enabled:\n"
        "sudo hostops-agent --gen-config \\\n"
        "  --listen 0.0.0.0:9094 \\\n"
        "  --allowed-ips 127.0.0.1/32,<SERVER_IP>/32 \\\n"
        "  --tls --auto-self-signed=false \\\n"
        "  --tls-cert /etc/hostops-agent/agent.crt \\\n"
        "  --tls-key /etc/hostops-agent/agent.key \\\n"
        "  --tls-ca /etc/hostops-agent/ca.crt \\\n"
        "  --require-client-cert \\\n"
        "  -o /etc/hostops-agent/config.yaml\n\n"
        "# 3. Generate systemd service and start:\n"
        "sudo hostops-agent --gen-service -o /etc/systemd/system/hostops-agent.service\n"
        "sudo systemctl daemon-reload && sudo systemctl enable --now hostops-agent\n"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ca.crt", ca_row.cert_pem)
        zf.writestr(f"{base}.crt", cert.cert_pem)
        zf.writestr(f"{base}.key", key_pem)
        zf.writestr("README-mtls.txt", instructions)
    return buf.getvalue()
