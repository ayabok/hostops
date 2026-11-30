from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import fnmatch
import hashlib
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlparse, urlunparse

from cryptography import x509
from cryptography.x509.oid import NameOID
import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from server.auth import decrypt_token
from server.models import (
    Host,
    HostVulnerability,
    SbomComponent,
    Vulnerability,
    WebsiteMonitor,
)
from server.services import metric_store
from server.services import website_check_store

MAX_PROBE_BODY_BYTES = 65536
_STATUS_TOKEN_RE = re.compile(r"^(\d{3})(?:-(\d{3}))?$")
_PRODUCT_VER_RE = re.compile(r"([A-Za-z0-9._-]+)(?:/([A-Za-z0-9.+:~_-]+))?")

# Ordered by display importance; matched case-insensitively with fnmatch.
MIDDLEWARE_CATALOG: list[tuple[str, tuple[str, ...]]] = [
    (
        "web_server",
        (
            "nginx",
            "nginx-core",
            "nginx-full",
            "nginx-light",
            "nginx-extras",
            "nginx-common",
            "apache2",
            "apache2-bin",
            "httpd",
            "caddy",
            "haproxy",
            "traefik",
            "envoy",
            "lighttpd",
            "varnish",
            "squid",
            "openresty",
        ),
    ),
    (
        "tls_crypto",
        (
            "openssl",
            "libssl*",
            "libgnutls*",
            "certbot",
            "certbot-*",
            "ca-certificates",
            "pyopenssl",
        ),
    ),
    (
        "app_runtime",
        (
            "gunicorn",
            "uvicorn",
            "hypercorn",
            "fastapi",
            "django",
            "flask",
            "starlette",
            "nodejs",
            "node",
            "express",
            "next",
            "php",
            "php*-fpm",
            "php*-cli",
            "libapache2-mod-php*",
            "ruby",
            "puma",
            "passenger",
            "tomcat*",
            "jetty*",
            "openjdk-*",
            "python3",
        ),
    ),
    (
        "datastore",
        (
            "postgresql",
            "postgresql-*",
            "mysql-server*",
            "mariadb-server*",
            "redis-server",
            "memcached",
            "mongodb*",
        ),
    ),
    (
        "container_proc",
        (
            "docker-ce",
            "docker.io",
            "containerd.io",
            "podman",
            "supervisor",
        ),
    ),
]

_NOISE_SUFFIXES = ("-doc", "-dev", "-dbg", "-dbgsym", "-man", "-examples", "-data")
_CATEGORY_ORDER = {
    "custom": 0,
    "web_server": 1,
    "tls_crypto": 2,
    "app_runtime": 3,
    "datastore": 4,
    "container_proc": 5,
}
_SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "UNKNOWN": 1, "NONE": 0}
_HEADER_PRODUCT_PREFIXES = {
    "apache": ("apache2", "httpd"),
    "nginx": ("nginx",),
    "openresty": ("openresty", "nginx"),
    "caddy": ("caddy",),
    "gunicorn": ("gunicorn",),
    "uvicorn": ("uvicorn",),
    "php": ("php",),
    "express": ("express", "nodejs"),
    "envoy": ("envoy",),
    "traefik": ("traefik",),
    "haproxy": ("haproxy",),
    "lighttpd": ("lighttpd",),
    "varnish": ("varnish",),
    "jetty": ("jetty",),
    "tomcat": ("tomcat",),
    "iis": ("iis",),
}


class WebsiteMonitorError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


@dataclass
class TlsInspectResult:
    tls_status: str = "unknown"
    tls_verified: bool | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    days_remaining: int | None = None
    subject_cn: str = ""
    issuer: str = ""
    sans: list[str] = field(default_factory=list)
    serial: str = ""
    fingerprint_sha256: str = ""
    protocol: str = ""
    cipher: str = ""
    resolved_ip: str = ""
    error: str = ""


@dataclass
class HttpProbeResult:
    http_status: int | None = None
    response_time_ms: float | None = None
    final_url: str = ""
    server_header: str = ""
    powered_by: str = ""
    keyword_matched: bool = True
    error: str = ""


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def validate_website_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url or any(ch.isspace() or ch == "\x00" for ch in url):
        raise WebsiteMonitorError("URL must not be empty or contain whitespace")
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise WebsiteMonitorError("URL scheme must be http:// or https://")
    if parsed.username is not None or parsed.password is not None:
        raise WebsiteMonitorError("Do not embed credentials in URL; use Basic Auth fields instead")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise WebsiteMonitorError(f"Invalid port in URL: {exc}") from exc
    if not parsed.hostname:
        raise WebsiteMonitorError("URL must include a valid hostname")
    return urlunparse((scheme, parsed.netloc, parsed.path or "", parsed.params, parsed.query, ""))


def validate_expected_status_spec(spec: str) -> str:
    cleaned = (spec or "").strip()
    if not cleaned:
        return "200-399"
    normalized: list[str] = []
    for raw_tok in cleaned.split(","):
        tok = raw_tok.strip()
        if not tok:
            continue
        m = _STATUS_TOKEN_RE.match(tok)
        if not m:
            raise WebsiteMonitorError(
                f"Invalid expected_status token {tok!r}; use codes like '200', '200,301', or '200-399'"
            )
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) else start
        if not (100 <= start <= 599 and 100 <= end <= 599 and start <= end):
            raise WebsiteMonitorError(f"Invalid HTTP status range {tok!r}")
        normalized.append(tok)
    if not normalized:
        return "200-399"
    return ",".join(normalized)


def matches_expected_status(code: int, spec: str) -> bool:
    cleaned = (spec or "").strip() or "200-399"
    for raw_tok in cleaned.split(","):
        tok = raw_tok.strip()
        if not tok:
            continue
        m = _STATUS_TOKEN_RE.match(tok)
        if not m:
            continue
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) else start
        if start <= code <= end:
            return True
    return False


def _extract_name_summary(name: x509.Name) -> tuple[str, str]:
    cns = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    orgs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    cn = str(cns[0].value) if cns else ""
    org = str(orgs[0].value) if orgs else ""
    if cn and org and cn.lower() != org.lower():
        return cn, f"{cn} ({org})"
    if cn:
        return cn, cn
    if org:
        return "", org
    return "", name.rfc4514_string()


def _extract_sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    sans: list[str] = []
    seen: set[str] = set()
    for gn in ext.value:
        val = str(gn.value) if isinstance(gn, (x509.DNSName, x509.IPAddress)) else str(gn)
        if val and val not in seen:
            seen.add(val)
            sans.append(val)
            if len(sans) >= 50:
                break
    return sans


def inspect_tls_certificate(
    hostname: str,
    port: int = 443,
    timeout_sec: float = 10.0,
    verify: bool = True,
    warn_days: int = 30,
    critical_days: int = 14,
    cafile: str | None = None,
) -> TlsInspectResult:
    """Perform a direct TLS handshake and extract X.509 metadata using cryptography."""
    res = TlsInspectResult()
    der: bytes | None = None
    verify_err = ""

    def _connect_tls(do_verify: bool) -> tuple[bytes | None, str, str, str]:
        ctx = ssl.create_default_context(cafile=cafile if do_verify else None)
        if not do_verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout_sec) as sock:
            peer_ip = ""
            try:
                peer_ip = str(sock.getpeername()[0])
            except Exception:
                pass
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                proto = ssock.version() or ""
                cipher_tuple = ssock.cipher()
                cipher_name = str(cipher_tuple[0]) if cipher_tuple else ""
                return cert_der, proto, cipher_name, peer_ip

    if verify:
        try:
            der, res.protocol, res.cipher, res.resolved_ip = _connect_tls(True)
            res.tls_verified = True
        except ssl.SSLCertVerificationError as exc:
            res.tls_verified = False
            verify_err = (exc.verify_message or str(exc))[:500]
        except ssl.SSLError as exc:
            res.tls_verified = False
            verify_err = str(exc)[:500]
        except OSError as exc:
            res.tls_status = "invalid"
            res.tls_verified = False
            res.error = f"TLS connection failed: {exc}"[:500]
            return res

        if der is None:
            try:
                der, proto_fb, cipher_fb, ip_fb = _connect_tls(False)
                if not res.protocol:
                    res.protocol = proto_fb
                if not res.cipher:
                    res.cipher = cipher_fb
                if not res.resolved_ip:
                    res.resolved_ip = ip_fb
            except Exception as fb_exc:
                res.tls_status = "invalid"
                res.error = verify_err or f"TLS handshake failed: {fb_exc}"[:500]
                return res
    else:
        try:
            der, res.protocol, res.cipher, res.resolved_ip = _connect_tls(False)
            res.tls_verified = None
        except Exception as exc:
            res.tls_status = "invalid"
            res.tls_verified = False
            res.error = f"TLS connection failed: {exc}"[:500]
            return res

    if not der:
        res.tls_status = "invalid"
        res.error = verify_err or "Server did not present a TLS certificate"
        return res

    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as exc:
        res.tls_status = "invalid"
        res.error = f"Failed to parse X.509 certificate: {exc}"[:500]
        return res

    now_utc = datetime.now(timezone.utc)
    nb_utc = cert.not_valid_before_utc
    na_utc = cert.not_valid_after_utc
    days_rem = int((na_utc - now_utc).total_seconds() // 86400)

    subj_cn, _ = _extract_name_summary(cert.subject)
    _, issuer_summary = _extract_name_summary(cert.issuer)
    sans = _extract_sans(cert)
    if not subj_cn and sans:
        subj_cn = sans[0]

    res.not_before = nb_utc.replace(tzinfo=None)
    res.not_after = na_utc.replace(tzinfo=None)
    res.days_remaining = days_rem
    res.subject_cn = subj_cn[:255]
    res.issuer = issuer_summary[:255]
    res.sans = sans
    res.serial = format(cert.serial_number, "x")[:64]
    res.fingerprint_sha256 = hashlib.sha256(der).hexdigest().lower()

    if na_utc <= now_utc:
        res.tls_status = "expired"
        res.error = verify_err or f"Certificate expired on {na_utc.strftime('%Y-%m-%d %H:%M UTC')}"
    elif verify and res.tls_verified is False:
        res.tls_status = "invalid"
        res.error = verify_err or "TLS certificate verification failed"
    elif days_rem <= critical_days:
        res.tls_status = "critical"
        res.error = verify_err
    elif days_rem <= warn_days:
        res.tls_status = "warning"
        res.error = verify_err
    else:
        res.tls_status = "ok"
        res.error = verify_err

    return res


async def inspect_tls_certificate_async(
    hostname: str,
    port: int = 443,
    timeout_sec: float = 10.0,
    verify: bool = True,
    warn_days: int = 30,
    critical_days: int = 14,
    cafile: str | None = None,
) -> TlsInspectResult:
    return await asyncio.to_thread(
        inspect_tls_certificate,
        hostname,
        port,
        timeout_sec,
        verify,
        warn_days,
        critical_days,
        cafile,
    )


def _resolve_first_ip(hostname: str) -> str:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            if addr:
                return str(addr)
    except OSError:
        pass
    return ""


def _resolve_all_ips(hostname: str) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        for info in infos:
            addr = str(info[4][0])
            if addr and addr not in seen:
                seen.add(addr)
                ips.append(addr)
    except OSError:
        pass
    return ips


async def probe_website_http(
    site: WebsiteMonitor,
    force_insecure: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> HttpProbeResult:
    res = HttpProbeResult()
    auth: httpx.BasicAuth | None = None
    if site.basic_auth_username:
        password = ""
        if site.basic_auth_password_enc:
            try:
                password = decrypt_token(site.basic_auth_password_enc)
            except ValueError as exc:
                res.error = f"Basic Auth decryption failed: {exc}"[:500]
                return res
        auth = httpx.BasicAuth(site.basic_auth_username, password)

    close_client = False
    client = http_client
    if client is None:
        verify_opt: bool = False if force_insecure else bool(site.tls_verify)
        client = httpx.AsyncClient(
            verify=verify_opt,
            follow_redirects=bool(site.follow_redirects),
            max_redirects=5,
            timeout=httpx.Timeout(float(site.timeout_sec)),
        )
        close_client = True

    t0 = time.perf_counter()
    try:
        async with client.stream(
            site.method or "GET",
            site.url,
            headers={"User-Agent": "HostOps-WebsiteMonitor/0.1"},
            auth=auth,
        ) as resp:
            res.http_status = int(resp.status_code)
            res.final_url = str(resp.url)[:512]
            res.server_header = str(resp.headers.get("server", ""))[:256]
            res.powered_by = str(resp.headers.get("x-powered-by", ""))[:256]

            if (site.method or "GET").upper() == "GET" and site.expected_keyword:
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    remain = MAX_PROBE_BODY_BYTES - len(buf)
                    if remain <= 0:
                        break
                    buf.extend(chunk[:remain])
                    if len(buf) >= MAX_PROBE_BODY_BYTES:
                        break
                body_text = buf.decode("utf-8", errors="replace")
                res.keyword_matched = site.expected_keyword in body_text
            else:
                res.keyword_matched = True
            res.response_time_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    except httpx.HTTPError as exc:
        res.response_time_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        res.error = f"HTTP request failed: {exc}"[:500]
    finally:
        if close_client:
            await client.aclose()
    return res


def _apply_no_tls(site: WebsiteMonitor) -> None:
    site.tls_status = "none"
    site.tls_verified = None
    site.tls_not_before = None
    site.tls_not_after = None
    site.tls_days_remaining = None
    site.tls_subject_cn = ""
    site.tls_issuer = ""
    site.tls_sans_json = []
    site.tls_serial = ""
    site.tls_fingerprint_sha256 = ""
    site.tls_protocol = ""
    site.tls_cipher = ""
    site.tls_error = ""


def _apply_tls_result(site: WebsiteMonitor, tls_res: TlsInspectResult) -> None:
    site.tls_status = tls_res.tls_status
    site.tls_verified = tls_res.tls_verified
    site.tls_not_before = tls_res.not_before
    site.tls_not_after = tls_res.not_after
    site.tls_days_remaining = tls_res.days_remaining
    site.tls_subject_cn = tls_res.subject_cn
    site.tls_issuer = tls_res.issuer
    site.tls_sans_json = tls_res.sans
    site.tls_serial = tls_res.serial
    site.tls_fingerprint_sha256 = tls_res.fingerprint_sha256
    site.tls_protocol = tls_res.protocol
    site.tls_cipher = tls_res.cipher
    site.tls_error = tls_res.error


async def check_website_once(
    db: Session,
    site: WebsiteMonitor,
    http_client: httpx.AsyncClient | None = None,
    tls_cafile: str | None = None,
) -> website_check_store.WebsiteCheckRecord:
    """Run TLS inspection (if HTTPS) + HTTP availability probe and persist latest state & sample."""
    parsed = urlparse(site.url)
    hostname = parsed.hostname or ""
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)

    tls_res: TlsInspectResult | None = None
    if scheme == "https" and hostname:
        tls_res = await inspect_tls_certificate_async(
            hostname,
            port,
            timeout_sec=float(site.timeout_sec),
            verify=bool(site.tls_verify),
            warn_days=int(site.tls_warn_days),
            critical_days=int(site.tls_critical_days),
            cafile=tls_cafile,
        )

    force_insecure = bool(
        tls_res is not None
        and tls_res.tls_status in ("expired", "invalid")
        and site.tls_verify
    )
    http_res = await probe_website_http(site, force_insecure=force_insecure, http_client=http_client)

    # If HTTP site redirected to HTTPS, inspect the target TLS certificate as well
    if tls_res is None and http_res.final_url.lower().startswith("https://"):
        fp = urlparse(http_res.final_url)
        if fp.hostname:
            tls_res = await inspect_tls_certificate_async(
                fp.hostname,
                fp.port or 443,
                timeout_sec=float(site.timeout_sec),
                verify=bool(site.tls_verify),
                warn_days=int(site.tls_warn_days),
                critical_days=int(site.tls_critical_days),
                cafile=tls_cafile,
            )

    resolved_ip = tls_res.resolved_ip if (tls_res and tls_res.resolved_ip) else ""
    if not resolved_ip and hostname:
        resolved_ip = await asyncio.to_thread(_resolve_first_ip, hostname)

    if tls_res is not None:
        _apply_tls_result(site, tls_res)
    else:
        _apply_no_tls(site)

    status = "up"
    err_msg = ""
    if http_res.error or http_res.http_status is None:
        status = "down"
        err_msg = http_res.error or "No HTTP response"
    elif not matches_expected_status(http_res.http_status, site.expected_status):
        status = "down"
        err_msg = f"Unexpected HTTP status {http_res.http_status} (expected {site.expected_status})"
    elif site.expected_keyword and not http_res.keyword_matched:
        status = "down"
        err_msg = f"Expected keyword not found: {site.expected_keyword}"
    elif tls_res is not None and tls_res.tls_status in ("expired", "invalid", "critical"):
        status = "degraded"
        err_msg = tls_res.error or f"TLS certificate {tls_res.tls_status} ({tls_res.days_remaining}d remaining)"

    checked_at = utcnow()
    site.status = status
    site.last_http_status = http_res.http_status
    site.last_response_time_ms = http_res.response_time_ms
    site.last_final_url = http_res.final_url or site.url
    site.last_resolved_ip = resolved_ip[:64]
    site.last_server_header = http_res.server_header
    site.last_powered_by = http_res.powered_by
    site.last_error = err_msg[:500]
    site.last_checked_at = checked_at
    site.updated_at = checked_at

    sample = website_check_store.record_website_check(
        db,
        website_id=site.id,
        checked_at=checked_at,
        status=status,
        http_status=http_res.http_status,
        response_time_ms=http_res.response_time_ms,
        tls_status=site.tls_status,
        tls_days_remaining=site.tls_days_remaining,
        resolved_ip=site.last_resolved_ip,
        error_message=err_msg[:500],
        commit=False,
    )
    db.commit()
    db.refresh(site)
    return sample


def _parse_http_server_products(server_hdr: str, powered_by_hdr: str) -> dict[str, str]:
    products: dict[str, str] = {}
    combined = " ".join(x for x in (server_hdr, powered_by_hdr) if x).strip()
    if not combined:
        return products
    for m in _PRODUCT_VER_RE.finditer(combined):
        raw_name = m.group(1).lower()
        ver = m.group(2) or ""
        if raw_name in ("ubuntu", "debian", "linux", "centos", "alpine", "red", "hat", "win64", "x64"):
            continue
        products[raw_name] = ver
    return products


def _infer_catalog_category(pkg_name_lower: str) -> str | None:
    for cat, patterns in MIDDLEWARE_CATALOG:
        for pat in patterns:
            if fnmatch.fnmatch(pkg_name_lower, pat):
                return cat
    return None


def _is_noise_package(pkg_name_lower: str) -> bool:
    if pkg_name_lower.startswith("node-"):
        return True
    return pkg_name_lower.endswith(_NOISE_SUFFIXES)


def _strip_version_epoch(ver: str) -> str:
    if ":" in ver:
        head, tail = ver.split(":", 1)
        if head.isdigit():
            return tail
    return ver


def _find_matching_header_product(pkg_name_lower: str, header_products: dict[str, str]) -> tuple[str, str] | None:
    for prod, adv_ver in header_products.items():
        if pkg_name_lower == prod:
            return prod, adv_ver
        mapped = _HEADER_PRODUCT_PREFIXES.get(prod, (prod,))
        for alias in mapped:
            if pkg_name_lower == alias or pkg_name_lower.startswith(alias + "-"):
                return prod, adv_ver
    return None


def resolve_middleware_for_site(
    site: WebsiteMonitor,
    host_components: list[SbomComponent],
    vulns_by_comp_id: dict[int, list[dict[str, Any]]],
    host_last_sbom_at: datetime | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Correlate HTTP detected middleware headers with host SBOM components and OSV vulnerabilities."""
    header_products = _parse_http_server_products(site.last_server_header, site.last_powered_by)
    custom_patterns = [p.strip() for p in (site.middleware_patterns_json or []) if p and p.strip()]

    matched_rows: list[dict[str, Any]] = []
    for comp in host_components:
        cname_l = comp.name.lower()
        category: str | None = None
        matched_by = ""

        if custom_patterns:
            matched_custom = any(
                cname_l == pat.lower() or fnmatch.fnmatch(cname_l, pat.lower())
                for pat in custom_patterns
            )
            if not matched_custom:
                continue
            matched_by = "custom"
            category = _infer_catalog_category(cname_l) or "custom"
        else:
            if _is_noise_package(cname_l):
                continue
            hdr_hit = _find_matching_header_product(cname_l, header_products)
            cat_hit = _infer_catalog_category(cname_l)
            if hdr_hit is not None:
                matched_by = "header"
                category = cat_hit or "web_server"
            elif cat_hit is not None:
                matched_by = "catalog"
                category = cat_hit
            else:
                continue

        hdr_match = _find_matching_header_product(cname_l, header_products)
        header_version_mismatch = False
        if hdr_match is not None and hdr_match[1]:
            adv_ver = hdr_match[1]
            comp_ver = _strip_version_epoch(comp.version or "")
            if comp_ver and not comp_ver.startswith(adv_ver):
                header_version_mismatch = True

        comp_vulns = vulns_by_comp_id.get(comp.id, [])
        matched_rows.append(
            {
                "component_id": comp.id,
                "name": comp.name,
                "version": comp.version,
                "pkg_type": comp.pkg_type,
                "ecosystem": comp.ecosystem,
                "category": category or "custom",
                "purl": comp.purl,
                "location": comp.location,
                "matched_by": matched_by,
                "header_version_mismatch": header_version_mismatch,
                "vulnerabilities": comp_vulns,
            }
        )

    matched_rows.sort(
        key=lambda r: (
            0 if r["matched_by"] == "header" else (1 if r["matched_by"] == "custom" else 2),
            _CATEGORY_ORDER.get(r["category"], 99),
            -len(r["vulnerabilities"]),
            r["name"].lower(),
        )
    )

    vuln_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "total": 0}
    seen_vulns: set[tuple[int, str]] = set()
    for r in matched_rows:
        for v in r["vulnerabilities"]:
            key = (r["component_id"], v["id"])
            if key in seen_vulns:
                continue
            seen_vulns.add(key)
            sev = str(v.get("severity") or "UNKNOWN").upper()
            if sev not in vuln_counts:
                sev = "UNKNOWN"
            vuln_counts[sev] += 1
            vuln_counts["total"] += 1

    # Deduplicate summary pills by (name.lower(), version), keeping highest vuln count
    pills_map: dict[tuple[str, str], dict[str, Any]] = {}
    for r in matched_rows:
        pkey = (r["name"].lower(), r["version"])
        max_sev = "NONE"
        for v in r["vulnerabilities"]:
            sev = str(v.get("severity") or "UNKNOWN").upper()
            if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(max_sev, 0):
                max_sev = sev
        existing = pills_map.get(pkey)
        if existing is None or len(r["vulnerabilities"]) > existing["vuln_count"]:
            pills_map[pkey] = {
                "name": r["name"],
                "version": r["version"],
                "category": r["category"],
                "pkg_type": r["pkg_type"],
                "vuln_count": len(r["vulnerabilities"]),
                "max_severity": max_sev,
                "matched_by": r["matched_by"],
                "header_version_mismatch": r["header_version_mismatch"],
            }

    top_components = list(pills_map.values())[:6]
    summary = {
        "detected_server": site.last_server_header,
        "detected_powered_by": site.last_powered_by,
        "total_matched": len(matched_rows),
        "top_components": top_components,
        "vuln_counts": vuln_counts,
        "sbom_collected_at": host_last_sbom_at,
    }
    return summary, matched_rows


def _build_host_metrics_summary(
    host: Host | None, latest_metric: metric_store.MetricRecord | None
) -> dict[str, Any] | None:
    if host is None:
        return None
    cpu = round(latest_metric.cpu_percent, 1) if latest_metric else None
    mem = (
        round((latest_metric.mem_used_bytes / latest_metric.mem_total_bytes) * 100.0, 1)
        if latest_metric and latest_metric.mem_total_bytes > 0
        else None
    )
    disk = (
        round((latest_metric.disk_used_bytes / latest_metric.disk_total_bytes) * 100.0, 1)
        if latest_metric and latest_metric.disk_total_bytes > 0
        else None
    )
    load1 = round(latest_metric.load1, 2) if latest_metric else None
    return {
        "id": host.id,
        "name": host.name,
        "hostname": host.hostname,
        "status": host.status,
        "os_name": host.os_name,
        "os_version": host.os_version,
        "cpu_percent": cpu,
        "mem_percent": mem,
        "disk_percent": disk,
        "load1": load1,
        "last_seen_at": host.last_seen_at,
        "last_sbom_at": host.last_sbom_at,
    }


def _site_to_dict(
    site: WebsiteMonitor,
    host_summary: dict[str, Any] | None,
    mw_summary: dict[str, Any],
    uptime_24h: float | None,
    checks_24h: int,
) -> dict[str, Any]:
    return {
        "id": site.id,
        "name": site.name,
        "url": site.url,
        "host_id": site.host_id,
        "method": site.method,
        "expected_status": site.expected_status,
        "expected_keyword": site.expected_keyword,
        "check_interval_sec": site.check_interval_sec,
        "timeout_sec": site.timeout_sec,
        "follow_redirects": site.follow_redirects,
        "tls_verify": site.tls_verify,
        "tls_warn_days": site.tls_warn_days,
        "tls_critical_days": site.tls_critical_days,
        "basic_auth_username": site.basic_auth_username,
        "basic_auth_configured": bool(site.basic_auth_username),
        "basic_auth_has_password": bool(site.basic_auth_password_enc),
        "middleware_patterns": list(site.middleware_patterns_json or []),
        "tags": list(site.tags_json or []),
        "notes": site.notes,
        "is_enabled": site.is_enabled,
        "status": "paused" if not site.is_enabled else site.status,
        "last_http_status": site.last_http_status,
        "last_response_time_ms": site.last_response_time_ms,
        "last_final_url": site.last_final_url,
        "last_resolved_ip": site.last_resolved_ip,
        "last_server_header": site.last_server_header,
        "last_powered_by": site.last_powered_by,
        "last_error": site.last_error,
        "last_checked_at": site.last_checked_at,
        "uptime_24h_percent": uptime_24h,
        "checks_24h_count": checks_24h,
        "tls": {
            "status": site.tls_status,
            "verified": site.tls_verified,
            "not_before": site.tls_not_before,
            "not_after": site.tls_not_after,
            "days_remaining": site.tls_days_remaining,
            "subject_cn": site.tls_subject_cn,
            "issuer": site.tls_issuer,
            "sans": list(site.tls_sans_json or []),
            "serial": site.tls_serial,
            "fingerprint_sha256": site.tls_fingerprint_sha256,
            "protocol": site.tls_protocol,
            "cipher": site.tls_cipher,
            "error": site.tls_error,
        },
        "host": host_summary,
        "middleware": mw_summary,
        "created_at": site.created_at,
        "updated_at": site.updated_at,
    }


def _load_vulns_for_components(db: Session, comp_ids: list[int]) -> dict[int, list[dict[str, Any]]]:
    vulns_by_comp: dict[int, list[dict[str, Any]]] = {}
    if not comp_ids:
        return vulns_by_comp
    for idx in range(0, len(comp_ids), 500):
        chunk = comp_ids[idx : idx + 500]
        rows = (
            db.query(HostVulnerability, Vulnerability)
            .join(Vulnerability, Vulnerability.id == HostVulnerability.vulnerability_id)
            .filter(HostVulnerability.component_id.in_(chunk))
            .all()
        )
        for hv, v in rows:
            vulns_by_comp.setdefault(hv.component_id, []).append(
                {
                    "id": v.id,
                    "severity": v.severity,
                    "cvss_score": v.cvss_score,
                    "summary": v.summary,
                    "fixed_version": hv.fixed_version,
                    "aliases": list(v.aliases_json or []),
                }
            )
    for lst in vulns_by_comp.values():
        lst.sort(key=lambda item: -_SEV_RANK.get(str(item["severity"]).upper(), 0))
    return vulns_by_comp


def _load_batch_host_context(
    db: Session, host_ids: list[str]
) -> tuple[dict[str, Host], dict[str, metric_store.MetricRecord], dict[str, list[SbomComponent]], dict[int, list[dict[str, Any]]]]:
    if not host_ids:
        return {}, {}, {}, {}

    hosts_by_id = {h.id: h for h in db.query(Host).filter(Host.id.in_(host_ids)).all()}
    latest_metric_by_host = metric_store.get_latest_metrics_batch(db, host_ids)

    comps_by_host: dict[str, list[SbomComponent]] = {}
    all_comps = (
        db.query(SbomComponent)
        .filter(SbomComponent.host_id.in_(host_ids), SbomComponent.is_latest.is_(True))
        .all()
    )
    candidate_comp_ids: list[int] = []
    for c in all_comps:
        comps_by_host.setdefault(c.host_id, []).append(c)
        candidate_comp_ids.append(c.id)

    vulns_by_comp = _load_vulns_for_components(db, candidate_comp_ids)
    return hosts_by_id, latest_metric_by_host, comps_by_host, vulns_by_comp


def build_single_website_out(db: Session, site: WebsiteMonitor) -> dict[str, Any]:
    host_ids = [site.host_id] if site.host_id else []
    hosts_by_id, metrics_by_host, comps_by_host, vulns_by_comp = _load_batch_host_context(db, host_ids)

    since_24h = utcnow() - timedelta(hours=24)
    counts_map = website_check_store.get_uptime_counts_batch(db, [site.id], since_24h)
    total_24h, up_24h = counts_map.get(site.id, (0, 0))
    uptime_24h = round((up_24h / total_24h) * 100.0, 1) if total_24h > 0 else None

    host = hosts_by_id.get(site.host_id) if site.host_id else None
    host_summary = _build_host_metrics_summary(host, metrics_by_host.get(host.id) if host else None)
    mw_summary, _ = resolve_middleware_for_site(
        site,
        comps_by_host.get(site.host_id, []) if site.host_id else [],
        vulns_by_comp,
        host.last_sbom_at if host else None,
    )
    return _site_to_dict(site, host_summary, mw_summary, uptime_24h, total_24h)


def build_website_list_response(db: Session) -> dict[str, Any]:
    sites = db.query(WebsiteMonitor).order_by(WebsiteMonitor.name.asc()).all()
    host_ids = sorted({s.host_id for s in sites if s.host_id})
    hosts_by_id, metrics_by_host, comps_by_host, vulns_by_comp = _load_batch_host_context(db, host_ids)

    since_24h = utcnow() - timedelta(hours=24)
    site_ids = [s.id for s in sites]
    counts_24h = website_check_store.get_uptime_counts_batch(db, site_ids, since_24h)

    items: list[dict[str, Any]] = []
    summary = {
        "total": len(sites),
        "up": 0,
        "degraded": 0,
        "down": 0,
        "pending": 0,
        "paused": 0,
        "tls_expiring": 0,
        "tls_expired_or_invalid": 0,
        "middleware_crit_high_cves": 0,
        "linked_hosts_total": len(host_ids),
        "linked_hosts_online": sum(1 for hid in host_ids if hosts_by_id.get(hid) and hosts_by_id[hid].status == "online"),
        "avg_response_time_ms": None,
    }
    latencies: list[float] = []

    for site in sites:
        host = hosts_by_id.get(site.host_id) if site.host_id else None
        host_summary = _build_host_metrics_summary(host, metrics_by_host.get(host.id) if host else None)
        mw_summary, _ = resolve_middleware_for_site(
            site,
            comps_by_host.get(site.host_id, []) if site.host_id else [],
            vulns_by_comp,
            host.last_sbom_at if host else None,
        )
        tot_24h, up_24h = counts_24h.get(site.id, (0, 0))
        uptime_24h = round((up_24h / tot_24h) * 100.0, 1) if tot_24h > 0 else None
        item = _site_to_dict(site, host_summary, mw_summary, uptime_24h, tot_24h)
        items.append(item)

        eff_status = item["status"]
        if eff_status in summary:
            summary[eff_status] += 1
        if site.is_enabled:
            if site.tls_status in ("warning", "critical"):
                summary["tls_expiring"] += 1
            elif site.tls_status in ("expired", "invalid"):
                summary["tls_expired_or_invalid"] += 1
            if site.last_response_time_ms is not None:
                latencies.append(float(site.last_response_time_ms))
        vc = mw_summary["vuln_counts"]
        summary["middleware_crit_high_cves"] += vc.get("CRITICAL", 0) + vc.get("HIGH", 0)

    if latencies:
        summary["avg_response_time_ms"] = round(sum(latencies) / len(latencies), 1)
    return {"summary": summary, "items": items}


def build_website_detail_response(
    db: Session,
    site: WebsiteMonitor,
    range_str: str = "24h",
) -> dict[str, Any]:
    delta_map = {
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
    }
    delta = delta_map.get(range_str, timedelta(hours=24))
    now = utcnow()
    since_range = now - delta
    since_7d = now - timedelta(days=7)

    host_ids = [site.host_id] if site.host_id else []
    hosts_by_id, metrics_by_host, comps_by_host, vulns_by_comp = _load_batch_host_context(db, host_ids)
    host = hosts_by_id.get(site.host_id) if site.host_id else None
    host_summary = _build_host_metrics_summary(host, metrics_by_host.get(host.id) if host else None)
    mw_summary, mw_components = resolve_middleware_for_site(
        site,
        comps_by_host.get(site.host_id, []) if site.host_id else [],
        vulns_by_comp,
        host.last_sbom_at if host else None,
    )

    since_24h = now - timedelta(hours=24)
    samples_7d = website_check_store.get_status_timestamps_since(db, site.id, since_7d)
    tot_7d = len(samples_7d)
    up_7d = sum(1 for st, _ in samples_7d if st == "up")
    uptime_7d = round((up_7d / tot_7d) * 100.0, 1) if tot_7d > 0 else None

    samples_24h = [st for st, ts in samples_7d if ts >= since_24h]
    tot_24h = len(samples_24h)
    up_24h = sum(1 for st in samples_24h if st == "up")
    uptime_24h = round((up_24h / tot_24h) * 100.0, 1) if tot_24h > 0 else None

    site_out = _site_to_dict(site, host_summary, mw_summary, uptime_24h, tot_24h)

    recent_checks = website_check_store.get_recent_checks(db, site.id, limit=40)
    check_series = website_check_store.get_check_series(db, site.id, since_range, limit=500)

    host_metric_series: list[dict[str, Any]] = []
    if host:
        m_rows = metric_store.get_metric_series(db, host.id, since_range, limit=500)
        host_metric_series = [
            {
                "collected_at": m.collected_at.isoformat() + "Z",
                "cpu_percent": round(m.cpu_percent, 2),
                "mem_percent": round((m.mem_used_bytes / m.mem_total_bytes) * 100.0, 2)
                if m.mem_total_bytes > 0
                else 0.0,
                "load1": round(m.load1, 2),
            }
            for m in m_rows
        ]

    def _sample_dict(s: website_check_store.WebsiteCheckRecord) -> dict[str, Any]:
        return {
            "id": s.id,
            "checked_at": s.checked_at,
            "status": s.status,
            "http_status": s.http_status,
            "response_time_ms": s.response_time_ms,
            "tls_status": s.tls_status,
            "tls_days_remaining": s.tls_days_remaining,
            "resolved_ip": s.resolved_ip,
            "error_message": s.error_message,
        }

    return {
        "website": site_out,
        "uptime_7d_percent": uptime_7d,
        "middleware_components": mw_components,
        "recent_checks": [_sample_dict(c) for c in recent_checks],
        "check_series": [_sample_dict(c) for c in check_series],
        "host_metric_series": host_metric_series,
        "range": range_str,
    }


async def suggest_host_for_url(db: Session, raw_url: str) -> dict[str, Any]:
    url = validate_website_url(raw_url)
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    resolved_ips = await asyncio.to_thread(_resolve_all_ips, hostname)

    hosts = db.query(Host).order_by(Host.name.asc()).all()
    candidates: list[dict[str, Any]] = []
    for h in hosts:
        ep_host = (urlparse(h.endpoint_url).hostname or "").lower()
        ep_ips = await asyncio.to_thread(_resolve_all_ips, ep_host) if ep_host else []
        score = 0
        reasons: list[str] = []

        if hostname and (
            hostname == h.name.lower()
            or hostname == h.hostname.lower()
            or hostname == ep_host
        ):
            score += 100
            reasons.append("hostname match")
        if ep_host in resolved_ips or any(ip in ep_ips for ip in resolved_ips):
            score += 90
            reasons.append("resolved IP match")
        if ep_host in ("127.0.0.1", "localhost", "::1") and any(
            ip in ("127.0.0.1", "::1") for ip in resolved_ips
        ):
            score += 80
            reasons.append("loopback match")
        if hostname and h.hostname and (
            hostname.startswith(h.hostname.lower() + ".") or h.hostname.lower().startswith(hostname.split(".")[0])
        ):
            score += 40
            reasons.append("prefix match")

        if score > 0:
            candidates.append(
                {
                    "host_id": h.id,
                    "host_name": h.name,
                    "hostname": h.hostname,
                    "endpoint_url": h.endpoint_url,
                    "score": score,
                    "reason": ", ".join(reasons),
                }
            )

    candidates.sort(key=lambda c: (-c["score"], c["host_name"]))
    top = candidates[0] if candidates else None
    return {
        "url": url,
        "resolved_ips": resolved_ips,
        "suggested_host_id": top["host_id"] if top else None,
        "suggested_host_name": top["host_name"] if top else None,
        "reason": top["reason"] if top else "",
        "candidates": candidates[:5],
    }


def get_websites_dashboard_summary(db: Session) -> dict[str, int]:
    sites = db.query(WebsiteMonitor).all()
    total = len(sites)
    up = sum(1 for s in sites if s.is_enabled and s.status == "up")
    degraded = sum(1 for s in sites if s.is_enabled and s.status == "degraded")
    down = sum(1 for s in sites if s.is_enabled and s.status == "down")
    tls_issues = sum(
        1 for s in sites if s.is_enabled and s.tls_status in ("warning", "critical", "expired", "invalid")
    )
    return {
        "total": total,
        "up": up,
        "degraded": degraded,
        "down": down,
        "tls_issues": tls_issues,
    }


def get_host_linked_websites(db: Session, host_id: str) -> list[WebsiteMonitor]:
    return (
        db.query(WebsiteMonitor)
        .filter(WebsiteMonitor.host_id == host_id)
        .order_by(WebsiteMonitor.name.asc())
        .all()
    )
