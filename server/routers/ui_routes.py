from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from server.agent_tunnel import tunnel_manager
from server.auth import get_optional_user, sanitize_next_path
from server.config import settings
from server.database import get_db
from server.routers.host_api import resolve_ssh_console_host
from server.services import agent_update as update_service
from server.services import asm as asm_service
from server.services import dashboard as dashboard_service
from server.services import enrollment as enroll_service
from server.services import gemini as gemini_service
from server.services import host_groups as group_service
from server.services import metric_store
from server.services import passkey as passkey_service
from server.services import pki as pki_service
from server.services import website_monitor as website_service
from server.models import (
    AgentUpdateJob,
    AuditLog,
    Host,
    HostOsUpdateState,
    HostVulnerability,
    SbomComponent,
    SbomSnapshot,
    User,
    Vulnerability,
    utcnow,
)

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))


def _format_uptime(seconds: int | None) -> str:
    if seconds is None or seconds < 0:
        return "-"
    total = int(seconds)
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h"
    if hours > 0:
        return f"{hours}h {mins}m"
    if mins > 0:
        return f"{mins}m"
    return f"{secs}s"


def _format_duration_since(since: datetime | None, now: datetime | None = None) -> str:
    if since is None:
        return ""
    ref = now or utcnow()
    elapsed = max(0, int((ref - since).total_seconds()))
    return _format_uptime(elapsed)


templates.env.filters["format_uptime"] = _format_uptime
templates.env.filters["format_duration_since"] = _format_duration_since
router = APIRouter(tags=["ui"])


def _require_ui_user(user: User | None) -> User | RedirectResponse:
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    return user


def _get_latest_metric(db: Session, host_id: str) -> metric_store.MetricRecord | None:
    return metric_store.get_latest_metric(db, host_id)


def _latest_metrics_map(db: Session, hosts: list[Host]) -> dict[str, metric_store.MetricRecord]:
    return dashboard_service.get_latest_metrics_batch(db, [h.id for h in hosts])


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    next_path = sanitize_next_path(request.query_params.get("next"))
    if user:
        return RedirectResponse(url=next_path, status_code=303)
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "error": request.query_params.get("error"),
            "passkey_error": request.query_params.get("passkey_error"),
            "passkey_callback_url": passkey_service.resolve_callback_base_url(request),
            "next_path": next_path,
        },
    )


@router.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": guard,
        },
    )


def _parse_initial_hosts_filter(query_params: Any) -> dict[str, Any] | None:
    """Parse and validate chart-driven host filter query parameters for /hosts."""
    excludes = [v.strip() for v in query_params.getlist("exclude") if isinstance(v, str) and v.strip()]

    status_val = (query_params.get("status") or "").strip().lower()
    if status_val in dashboard_service.HOST_STATUS_FILTER_KEYS:
        return {"type": "status", "value": status_val, "exclude": []}

    for key in ("os", "arch", "ecosystem"):
        val = (query_params.get(key) or "").strip()
        if val:
            return {"type": key, "value": val, "exclude": excludes if val == "__other__" else []}

    cpu_band = (query_params.get("cpu_band") or "").strip().lower()
    if cpu_band in dashboard_service.CPU_BAND_LABELS:
        return {"type": "cpu_band", "value": cpu_band, "exclude": []}

    cve_sev = (query_params.get("cve_severity") or "").strip().upper()
    if cve_sev in dashboard_service.CVE_SEVERITY_KEYS:
        return {"type": "cve_severity", "value": cve_sev, "exclude": []}

    host_id = (query_params.get("host_id") or "").strip()
    if host_id:
        return {"type": "host_id", "value": host_id, "exclude": []}

    for key in ("sbom", "cve"):
        if (query_params.get(key) or "").strip().lower() == "has":
            return {"type": key, "value": "has", "exclude": excludes}

    os_updates = (query_params.get("os_updates") or "").strip().lower()
    if os_updates in ("pending", "security", "reboot"):
        return {"type": "os_updates", "value": os_updates, "exclude": []}

    return None


@router.get("/hosts", response_class=HTMLResponse)
def hosts_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    ca_initialized = pki_service.get_active_ca(db) is not None
    public_base_url = enroll_service.build_public_base_url(request)
    reverse_server_url = enroll_service.resolve_reverse_server_url(request) or public_base_url
    raw_attention = (request.query_params.get("attention") or "").strip().lower()
    initial_attention = (
        raw_attention if raw_attention in dashboard_service.ATTENTION_FILTER_KEYS else ""
    )
    initial_filter = None if initial_attention else _parse_initial_hosts_filter(request.query_params)

    return templates.TemplateResponse(
        request,
        "hosts.html",
        {
            "user": guard,
            "ca_initialized": ca_initialized,
            "public_base_url": public_base_url,
            "reverse_server_url": reverse_server_url,
            "enrollment_host_options": enroll_service.get_enrollment_host_options(),
            "default_allowed_ips": settings.default_allowed_ips,
            "attention_labels": dashboard_service.ATTENTION_FILTER_LABELS,
            "initial_attention": initial_attention,
            "initial_filter": initial_filter,
            "cpu_band_labels": dashboard_service.CPU_BAND_LABELS,
        },
    )


@router.get("/hosts/{host_id}", response_class=HTMLResponse)
def host_detail_page(
    host_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    host = (
        db.query(Host)
        .options(joinedload(Host.groups))
        .filter(Host.id == host_id)
        .first()
    )
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    snapshots = (
        db.query(SbomSnapshot)
        .filter(SbomSnapshot.host_id == host.id)
        .order_by(SbomSnapshot.id.desc())
        .limit(30)
        .all()
    )
    latest_metric = _get_latest_metric(db, host.id)
    vuln_count = (
        db.query(func.count(HostVulnerability.id))
        .join(SbomComponent, SbomComponent.id == HostVulnerability.component_id)
        .filter(HostVulnerability.host_id == host.id, SbomComponent.is_latest.is_(True))
        .scalar()
        or 0
    )
    gemini_cfg = gemini_service.get_gemini_config(db)
    host_arch = update_service.normalize_arch(host.arch) or "amd64"
    agent_bin_info = update_service.get_local_agent_binary_info(host_arch)
    host_websites = website_service.get_host_linked_websites(db, host.id)
    host_proxy_masked = (
        enroll_service.mask_proxy_url(enroll_service.decrypt_proxy_url(host.proxy_url_enc))
        if host.proxy_url_enc
        else ""
    )
    extra_json = (latest_metric.extra_json or {}) if latest_metric else {}
    raw_docker = extra_json.get("docker") if isinstance(extra_json, dict) else None
    docker_summary = raw_docker if isinstance(raw_docker, dict) and raw_docker.get("running") else None
    raw_storage = extra_json.get("storage") if isinstance(extra_json, dict) else None
    storage_summary = raw_storage if isinstance(raw_storage, dict) else None
    raw_proxmox = extra_json.get("proxmox") if isinstance(extra_json, dict) else None
    proxmox_summary = raw_proxmox if isinstance(raw_proxmox, dict) and raw_proxmox.get("available") else None
    raw_ceph = extra_json.get("ceph") if isinstance(extra_json, dict) else None
    ceph_summary = raw_ceph if isinstance(raw_ceph, dict) and raw_ceph.get("available") else None
    raw_hw_storage = extra_json.get("hardware_storage") if isinstance(extra_json, dict) else None
    hardware_storage_summary = (
        raw_hw_storage
        if isinstance(raw_hw_storage, dict) and raw_hw_storage.get("available")
        else None
    )
    ou_state = db.get(HostOsUpdateState, host.id)
    os_update_summary = {
        "total_updates": int(ou_state.total_updates or 0) if ou_state else 0,
        "security_updates": int(ou_state.security_updates or 0) if ou_state else 0,
        "reboot_required": bool(ou_state.reboot_required) if ou_state else False,
    }
    return templates.TemplateResponse(
        request,
        "host_detail.html",
        {
            "user": guard,
            "host": host,
            "tunnel_connected": tunnel_manager.is_connected(host.id),
            "host_proxy_masked": host_proxy_masked,
            "reverse_server_url": enroll_service.resolve_reverse_server_url(request)
            or enroll_service.build_public_base_url(request),
            "snapshots": snapshots,
            "latest_metric": latest_metric,
            "docker_summary": docker_summary,
            "storage_summary": storage_summary,
            "proxmox_summary": proxmox_summary,
            "ceph_summary": ceph_summary,
            "hardware_storage_summary": hardware_storage_summary,
            "vuln_count": int(vuln_count),
            "os_update_summary": os_update_summary,
            "gemini_configured": bool(gemini_cfg.api_key),
            "gemini_model": gemini_cfg.model,
            "agent_bin_info": agent_bin_info,
            "host_websites": host_websites,
        },
    )


@router.get("/websites", response_class=HTMLResponse)
def websites_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    hosts = db.query(Host).order_by(Host.name.asc()).all()
    return templates.TemplateResponse(
        request,
        "websites.html",
        {
            "user": guard,
            "hosts": hosts,
            "initial_host_id": request.query_params.get("host_id", ""),
            "settings": settings,
        },
    )


@router.get("/asm", response_class=HTMLResponse)
def asm_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    return templates.TemplateResponse(
        request,
        "asm.html",
        {
            "user": guard,
            "settings": settings,
            "presets": asm_service.ASM_PORT_PRESETS,
            "status_labels": asm_service.ASM_STATUS_LABELS,
            "contact_methods": asm_service.ASM_CONTACT_METHOD_LABELS,
        },
    )


@router.get("/sbom", response_class=HTMLResponse)
def sbom_global_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    hosts = db.query(Host).order_by(Host.name.asc()).all()
    return templates.TemplateResponse(
        request,
        "sbom_global.html",
        {"user": guard, "hosts": hosts},
    )


@router.get("/audit", response_class=HTMLResponse)
def audit_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(200).all()
    return templates.TemplateResponse(
        request,
        "audit.html",
        {"user": guard, "logs": logs},
    )


@router.get("/console", response_class=HTMLResponse)
def console_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard
    if guard.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    host = resolve_ssh_console_host(db)
    return templates.TemplateResponse(
        request,
        "console.html",
        {
            "user": guard,
            "host": host,
            "console_host_name": settings.ssh_console_host,
            "console_user": settings.ssh_console_user,
        },
    )


@router.get("/users", response_class=HTMLResponse)
def users_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard
    if guard.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    users = db.query(User).order_by(User.id.asc()).all()
    user_summary = {
        "total": len(users),
        "active": sum(1 for u in users if u.is_active),
        "inactive": sum(1 for u in users if not u.is_active),
        "admins": sum(1 for u in users if u.role == "admin" and u.is_active),
    }
    return templates.TemplateResponse(
        request,
        "users.html",
        {
            "user": guard,
            "users": users,
            "user_summary": user_summary,
            "user_passkey_counts": passkey_service.count_passkeys_by_user(db),
        },
    )


@router.get("/settings", response_class=HTMLResponse)
def settings_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_ui_user(user)
    if isinstance(guard, RedirectResponse):
        return guard

    ca_cert = pki_service.get_active_ca(db)
    client_cert = pki_service.get_active_client_cert(db)
    agent_certs = pki_service.list_agent_certs(db) if guard.role == "admin" else []
    hosts = db.query(Host).order_by(Host.name.asc()).all() if guard.role == "admin" else []
    gemini_cfg = gemini_service.get_gemini_config(db) if guard.role == "admin" else None
    my_passkeys = passkey_service.list_user_passkeys(db, guard.id)
    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "user": guard,
            "settings": settings,
            "ca_cert": ca_cert,
            "client_cert": client_cert,
            "agent_certs": agent_certs,
            "hosts": hosts,
            "gemini_cfg": gemini_cfg,
            "gemini_masked_key": gemini_service.mask_api_key(gemini_cfg.api_key) if gemini_cfg else "",
            "my_passkeys": my_passkeys,
            "passkey_notice": request.query_params.get("passkey", ""),
            "passkey_callback_url": passkey_service.resolve_callback_base_url(request),
            "passkey_rp_id": passkey_service.resolve_rp_id(request),
        },
    )


@router.get("/downloads/hostops-agent-linux-{arch}")
async def download_agent_binary(arch: str, user: User | None = Depends(get_optional_user)):
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        norm_arch = update_service.require_supported_arch(arch)
    except update_service.AgentUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    bin_path = update_service.get_agent_binary_path(norm_arch)
    if not bin_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Agent binary for '{norm_arch}' not built yet (build from Hosts UI or make build-agent-{norm_arch})",
        )
    return FileResponse(
        path=bin_path,
        filename=bin_path.name,
        media_type="application/octet-stream",
    )
