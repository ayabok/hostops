from __future__ import annotations

import hashlib
import io
import re
import secrets
import shlex
import tarfile
import uuid
from datetime import timedelta
from urllib.parse import urlparse, urlunparse

from fastapi import Request
from sqlalchemy.orm import Session

from server.auth import decrypt_token
from server.config import settings
from server.models import Host, HostEnrollmentToken, utcnow
from server.services import pki as pki_service

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]+$")


class EnrollmentError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def generate_agent_api_token() -> str:
    return "ho_" + secrets.token_hex(32)


def generate_enrollment_token() -> str:
    return "hoe_" + secrets.token_hex(32)


def hash_enrollment_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def mask_proxy_url(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    parsed = urlparse(val)
    if not parsed.hostname:
        return val
    host_part = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    if parsed.port:
        host_part = f"{host_part}:{parsed.port}"
    if parsed.username is not None or parsed.password is not None:
        user_part = parsed.username or ""
        if parsed.password is not None:
            auth = f"{user_part}:***" if user_part else "***"
        else:
            auth = f"{user_part}:***"
        netloc = f"{auth}@{host_part}"
    else:
        netloc = host_part
    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))


def decrypt_proxy_url(proxy_url_enc: str) -> str:
    if not proxy_url_enc:
        return ""
    try:
        return decrypt_token(proxy_url_enc)
    except ValueError:
        return ""


def resolve_reverse_server_url(request: Request | None = None) -> str:
    if settings.public_url.strip():
        return settings.public_url.strip().rstrip("/")
    if request is not None:
        return build_public_base_url(request)
    return ""


def infer_listen_addr(endpoint_url: str, requested: str = "") -> str:
    if requested.strip():
        return requested.strip()
    parsed = urlparse(endpoint_url)
    port = parsed.port or 9094
    host = (parsed.hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        return f"127.0.0.1:{port}"
    return f"0.0.0.0:{port}"


def normalize_allowed_ips(allowed_ips: list[str] | None) -> list[str]:
    entries: list[str] = ["127.0.0.1/32"]
    raw_items = list(allowed_ips or [])
    if not raw_items and settings.default_allowed_ips.strip():
        raw_items = [x.strip() for x in settings.default_allowed_ips.split(",")]
    for item in raw_items:
        val = item.strip()
        if val and val not in entries:
            entries.append(val)
    return entries


def create_enrollment_token(
    db: Session,
    host: Host,
    *,
    connection_mode: str | None = None,
    server_url: str = "",
    proxy_url: str | None = None,
    clear_proxy_url: bool = False,
    listen_addr: str = "",
    allowed_ips: list[str] | None = None,
    console_user: str = "",
    ttl_hours: int | None = None,
) -> tuple[HostEnrollmentToken, str]:
    from server.auth import encrypt_token

    now = utcnow()
    # Invalidate previous unused enrollment tokens for this host.
    db.query(HostEnrollmentToken).filter(
        HostEnrollmentToken.host_id == host.id,
        HostEnrollmentToken.used_at.is_(None),
    ).update({"used_at": now})

    mode = (connection_mode or host.connection_mode or "direct").strip().lower()
    if mode not in ("direct", "reverse"):
        mode = "direct"

    if clear_proxy_url:
        proxy_enc = ""
    elif proxy_url is not None:
        proxy_enc = encrypt_token(proxy_url) if proxy_url.strip() else ""
    else:
        proxy_enc = host.proxy_url_enc or ""

    explicit_console_user = (console_user or "").strip()
    effective_console_user = explicit_console_user or (host.console_user or "").strip()
    if not effective_console_user:
        prev_tok = (
            db.query(HostEnrollmentToken.console_user)
            .filter(
                HostEnrollmentToken.host_id == host.id,
                HostEnrollmentToken.console_user != "",
            )
            .order_by(HostEnrollmentToken.created_at.desc(), HostEnrollmentToken.id.desc())
            .first()
        )
        if prev_tok and prev_tok[0]:
            effective_console_user = prev_tok[0].strip()
    if effective_console_user and host.console_user != effective_console_user:
        host.console_user = effective_console_user

    raw_token = generate_enrollment_token()
    ttl = ttl_hours or settings.enrollment_token_ttl_hours
    row = HostEnrollmentToken(
        id=uuid.uuid4().hex[:12],
        host_id=host.id,
        token_hash=hash_enrollment_token(raw_token),
        connection_mode=mode,
        server_url=server_url.strip().rstrip("/"),
        proxy_url_enc=proxy_enc,
        listen_addr="" if mode == "reverse" else infer_listen_addr(host.endpoint_url, listen_addr),
        allowed_ips_json=[] if mode == "reverse" else normalize_allowed_ips(allowed_ips),
        console_user=effective_console_user,
        expires_at=now + timedelta(hours=ttl),
        used_at=None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row, raw_token


def verify_enrollment_token(db: Session, raw_token: str) -> HostEnrollmentToken:
    token = raw_token.strip()
    if not token:
        raise EnrollmentError("Missing enrollment token", status_code=401)
    token_hash = hash_enrollment_token(token)
    row = (
        db.query(HostEnrollmentToken)
        .filter(HostEnrollmentToken.token_hash == token_hash)
        .first()
    )
    if not row:
        raise EnrollmentError("Invalid enrollment token", status_code=401)
    if row.used_at is not None:
        raise EnrollmentError("Enrollment token has already been used", status_code=401)
    if row.expires_at < utcnow():
        raise EnrollmentError("Enrollment token has expired", status_code=401)
    if not row.host:
        raise EnrollmentError("Target host not found", status_code=404)
    return row


def has_active_enrollment_token(db: Session, host_id: str) -> bool:
    now = utcnow()
    return (
        db.query(HostEnrollmentToken.id)
        .filter(
            HostEnrollmentToken.host_id == host_id,
            HostEnrollmentToken.used_at.is_(None),
            HostEnrollmentToken.expires_at >= now,
        )
        .first()
        is not None
    )


def build_public_base_url(request: Request) -> str:
    if settings.public_url.strip():
        return settings.public_url.strip().rstrip("/")
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip() or request.url.scheme
    host = request.headers.get("x-forwarded-host", "").split(",")[0].strip() or request.headers.get("host", "")
    if host:
        return f"{proto}://{host}".rstrip("/")
    return str(request.base_url).rstrip("/")


def get_enrollment_host_options() -> list[dict[str, str]]:
    """Return configured enrollment host options as [{"host": ..., "url": ...}]."""
    options: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    for raw_entry in settings.enrollment_hosts.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        if entry.startswith("http://") or entry.startswith("https://"):
            parsed = urlparse(entry)
            host = parsed.netloc.strip()
            url = f"{parsed.scheme}://{host}".rstrip("/")
        else:
            host = entry.rstrip("/")
            url = f"https://{host}"
        if not host or not _SAFE_HOST_RE.fullmatch(host):
            continue
        try:
            parsed_url = urlparse(url)
            if not parsed_url.hostname:
                continue
            _ = parsed_url.port
        except ValueError:
            continue
        norm_url = url.lower()
        if norm_url in seen_urls:
            continue
        seen_urls.add(norm_url)
        options.append({"host": host, "url": url})
    return options


def build_request_base_url(request: Request) -> str:
    """Resolve base URL from forwarded/host headers if safe, else fallback to public base URL."""
    raw_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() or (
        request.url.scheme or ""
    ).lower()
    proto = raw_proto if raw_proto in ("http", "https") else ""
    raw_host = request.headers.get("x-forwarded-host", "").split(",")[0].strip() or request.headers.get(
        "host", ""
    ).strip()
    if proto and raw_host and _SAFE_HOST_RE.fullmatch(raw_host):
        candidate = f"{proto}://{raw_host}"
        try:
            parsed = urlparse(candidate)
            if parsed.hostname:
                _ = parsed.port
                return candidate.rstrip("/")
        except ValueError:
            pass
    return build_public_base_url(request)


def resolve_enrollment_request_base_url(request: Request) -> str:
    """Return request base URL if its netloc matches a configured enrollment host."""
    req_url = build_request_base_url(request)
    req_netloc = (urlparse(req_url).netloc or "").lower()
    allowed_netlocs = {(urlparse(opt["url"]).netloc or "").lower() for opt in get_enrollment_host_options()}
    if req_netloc and req_netloc in allowed_netlocs:
        return req_url
    return ""


def build_install_command(base_url: str, raw_token: str) -> str:
    return f"curl -fsSL {base_url.rstrip('/')}/install-agent.sh | sudo bash -s -- --token {raw_token}"


def _upgrade_endpoint_to_https(host: Host) -> bool:
    parsed = urlparse(host.endpoint_url)
    changed = False
    if parsed.scheme == "http":
        host.endpoint_url = urlunparse(("https", parsed.netloc, parsed.path, "", "", ""))
        changed = True
    if not host.tls_verify:
        host.tls_verify = True
        changed = True
    if host.tls_fingerprint:
        host.tls_fingerprint = ""
        changed = True
    return changed


def _add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    tf.addfile(info, io.BytesIO(data))


def build_enrollment_bundle_tar_gz(
    db: Session,
    token_row: HostEnrollmentToken,
    *,
    reported_hostname: str = "",
    reported_ips: list[str] | None = None,
    server_url_override: str = "",
) -> tuple[bytes, bool]:
    host = token_row.host
    api_token = decrypt_token(host.api_token_enc)
    mode = (token_row.connection_mode or host.connection_mode or "direct").strip().lower()
    proxy_url = decrypt_proxy_url(token_row.proxy_url_enc or host.proxy_url_enc)

    if mode == "reverse":
        srv_url = (server_url_override or token_row.server_url or settings.public_url).strip().rstrip("/")
        env_lines = [
            "HOSTOPS_CONNECTION_MODE='reverse'",
            f"HOSTOPS_HOST_ID={shlex.quote(host.id)}",
            f"HOSTOPS_SERVER_URL={shlex.quote(srv_url)}",
            f"HOSTOPS_API_TOKEN={shlex.quote(api_token)}",
            f"HOSTOPS_PROXY_URL={shlex.quote(proxy_url)}",
            f"HOSTOPS_CONSOLE_USER={shlex.quote(token_row.console_user or '')}",
        ]
        env_bytes = ("\n".join(env_lines) + "\n").encode("utf-8")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            _add_tar_bytes(tf, "install.env", env_bytes, 0o600)
        return buf.getvalue(), False

    ca_row = pki_service.get_active_ca(db)
    ca_enabled = ca_row is not None

    cert_pem = ""
    key_pem = ""
    ca_pem = ""

    if ca_enabled and ca_row is not None:
        pki_service.ensure_client_cert_if_ca_active(db)
        _upgrade_endpoint_to_https(host)
        db.commit()
        db.refresh(host)

        parsed = urlparse(host.endpoint_url)
        ep_host = (parsed.hostname or "").strip()
        cn = ep_host or reported_hostname.strip() or host.name
        sans: list[str] = []
        for candidate in [ep_host, reported_hostname.strip(), *(reported_ips or []), "127.0.0.1"]:
            val = candidate.strip()
            if val and not any(ch in val for ch in ("\r", "\n", "\x00")) and val not in sans:
                sans.append(val)

        agent_cert = pki_service.issue_agent_cert(
            db,
            name=host.name,
            common_name=cn,
            sans=sans,
            host_id=host.id,
            replace_existing_for_host=True,
        )
        ca_pem = ca_row.cert_pem
        cert_pem = agent_cert.cert_pem
        key_pem = decrypt_token(agent_cert.key_pem_enc)

    listen_addr = token_row.listen_addr or infer_listen_addr(host.endpoint_url)
    is_loopback = listen_addr.startswith("127.0.0.1:") or listen_addr.startswith("localhost:")
    tls_enabled = ca_enabled or urlparse(host.endpoint_url).scheme == "https" or not is_loopback
    auto_self_signed = (not ca_enabled) and tls_enabled
    require_client_cert = ca_enabled

    allowed_ips = ",".join(token_row.allowed_ips_json or ["127.0.0.1/32"])
    env_lines = [
        "HOSTOPS_CONNECTION_MODE='direct'",
        f"HOSTOPS_API_TOKEN={shlex.quote(api_token)}",
        f"HOSTOPS_LISTEN_ADDR={shlex.quote(listen_addr)}",
        f"HOSTOPS_ALLOWED_IPS={shlex.quote(allowed_ips)}",
        f"HOSTOPS_TLS_ENABLED={'true' if tls_enabled else 'false'}",
        f"HOSTOPS_AUTO_SELF_SIGNED={'true' if auto_self_signed else 'false'}",
        f"HOSTOPS_REQUIRE_CLIENT_CERT={'true' if require_client_cert else 'false'}",
        f"HOSTOPS_CONSOLE_USER={shlex.quote(token_row.console_user or '')}",
    ]
    env_bytes = ("\n".join(env_lines) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        _add_tar_bytes(tf, "install.env", env_bytes, 0o600)
        if ca_enabled:
            _add_tar_bytes(tf, "ca.crt", ca_pem.encode("ascii"), 0o644)
            _add_tar_bytes(tf, "agent.crt", cert_pem.encode("ascii"), 0o644)
            _add_tar_bytes(tf, "agent.key", key_pem.encode("ascii"), 0o600)

    return buf.getvalue(), ca_enabled
