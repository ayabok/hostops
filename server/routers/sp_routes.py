from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from server.agent_tunnel import tunnel_manager
from server.auth import get_optional_user, sanitize_next_path
from server.database import get_db
from server.models import (
    AuditLog,
    Host,
    HostVulnerability,
    SbomComponent,
    SbomSnapshot,
    User,
    Vulnerability,
)
from server.routers.ui_routes import _format_duration_since, _format_uptime
from server.services import dashboard as dashboard_service
from server.services import enrollment as enroll_service
from server.services import host_groups as group_service
from server.services import metric_store
from server.services import website_monitor as website_service

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))
templates.env.filters["format_uptime"] = _format_uptime
templates.env.filters["format_duration_since"] = _format_duration_since

router = APIRouter(tags=["sp"])

_SEV_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "UNKNOWN": 4,
}


def _require_sp_user(user: User | None, request: Request) -> User | RedirectResponse:
    if user is None:
        raw_target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        safe_target = sanitize_next_path(raw_target, default="/sp")
        return RedirectResponse(
            url=f"/login?next={quote(safe_target, safe='/?=&')}",
            status_code=303,
        )
    return user


def _latest_metrics_map(db: Session, hosts: list[Host]) -> dict[str, metric_store.MetricRecord]:
    return dashboard_service.get_latest_metrics_batch(db, [h.id for h in hosts])


@router.get("/sp/manifest.webmanifest")
async def sp_manifest():
    manifest = {
        "name": "HostOps Mobile",
        "short_name": "HostOps",
        "start_url": "/sp",
        "scope": "/sp",
        "display": "standalone",
        "background_color": "#0f172a",
        "theme_color": "#0f172a",
        "icons": [
            {
                "src": "/static/sp-icon.svg",
                "sizes": "any",
                "type": "image/svg+xml",
                "purpose": "any maskable",
            }
        ],
    }
    return JSONResponse(content=manifest, media_type="application/manifest+json")


@router.get("/sp", response_class=HTMLResponse)
def sp_dashboard(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    guard = _require_sp_user(user, request)
    if isinstance(guard, RedirectResponse):
        return guard

    return templates.TemplateResponse(
        request,
        "sp/dashboard.html",
        {
            "user": guard,
            "active_tab": "home",
        },
    )


@router.get("/sp/hosts", response_class=HTMLResponse)
def sp_hosts_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    guard = _require_sp_user(user, request)
    if isinstance(guard, RedirectResponse):
        return guard

    return templates.TemplateResponse(
        request,
        "sp/hosts.html",
        {
            "user": guard,
            "active_tab": "hosts",
        },
    )


@router.get("/sp/hosts/{host_id}", response_class=HTMLResponse)
def sp_host_detail_page(
    host_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    guard = _require_sp_user(user, request)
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

    latest_metric = metric_store.get_latest_metric(db, host.id)
    latest_snapshot = (
        db.query(SbomSnapshot)
        .filter(SbomSnapshot.host_id == host.id)
        .order_by(SbomSnapshot.id.desc())
        .first()
    )
    vuln_count = (
        db.query(func.count(HostVulnerability.id))
        .join(SbomComponent, SbomComponent.id == HostVulnerability.component_id)
        .filter(HostVulnerability.host_id == host.id, SbomComponent.is_latest.is_(True))
        .scalar()
        or 0
    )

    extra_json = (latest_metric.extra_json or {}) if latest_metric else {}
    raw_docker = extra_json.get("docker") if isinstance(extra_json, dict) else None
    docker_summary = raw_docker if isinstance(raw_docker, dict) and raw_docker.get("running") else None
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

    host_websites = website_service.get_host_linked_websites(db, host.id)
    host_proxy_masked = (
        enroll_service.mask_proxy_url(enroll_service.decrypt_proxy_url(host.proxy_url_enc))
        if host.proxy_url_enc
        else ""
    )

    return templates.TemplateResponse(
        request,
        "sp/host_detail.html",
        {
            "user": guard,
            "active_tab": "hosts",
            "host": host,
            "tunnel_connected": tunnel_manager.is_connected(host.id),
            "host_proxy_masked": host_proxy_masked,
            "latest_metric": latest_metric,
            "latest_snapshot": latest_snapshot,
            "docker_summary": docker_summary,
            "proxmox_summary": proxmox_summary,
            "ceph_summary": ceph_summary,
            "hardware_storage_summary": hardware_storage_summary,
            "vuln_count": int(vuln_count),
            "host_websites": host_websites,
        },
    )


@router.get("/sp/more", response_class=HTMLResponse)
async def sp_more_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    guard = _require_sp_user(user, request)
    if isinstance(guard, RedirectResponse):
        return guard

    return templates.TemplateResponse(
        request,
        "sp/more.html",
        {
            "user": guard,
            "active_tab": "more",
        },
    )
