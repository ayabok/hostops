from __future__ import annotations

import asyncio
import uuid
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from server.agent_client import AgentError, agent_client
from server.auth import client_ip, encrypt_token, record_audit, require_admin, require_operator, require_viewer
from server.database import SessionLocal, get_db
from server.models import Host, User, WebsiteMonitor
from server.schemas import WebsiteCreate, WebsiteDetailOut, WebsiteListResponse, WebsiteOut, WebsiteUpdate
from server.services import website_check_store
from server.services import website_monitor as web_service

router = APIRouter(tags=["websites"])

_WEB_COMMON_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8094, 8443, 9000}
_WEB_PROCESS_PREFIXES = (
    "nginx",
    "apache",
    "httpd",
    "caddy",
    "haproxy",
    "traefik",
    "envoy",
    "gunicorn",
    "uvicorn",
    "node",
    "python",
    "php",
    "docker-proxy",
    "lighttpd",
    "varnish",
)


def _get_website_or_404(db: Session, website_id: str) -> WebsiteMonitor:
    site = db.get(WebsiteMonitor, website_id)
    if not site:
        raise HTTPException(status_code=404, detail="Website not found")
    return site


@router.get("/api/v1/websites", response_model=WebsiteListResponse)
def list_websites(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    return web_service.build_website_list_response(db)


@router.get("/api/v1/websites/suggest-host")
async def suggest_website_host(
    url: str = Query(..., min_length=1, max_length=512),
    db: Session = Depends(get_db),
    _: User = Depends(require_operator),
):
    try:
        return await web_service.suggest_host_for_url(db, url)
    except web_service.WebsiteMonitorError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/api/v1/websites/check-all")
async def check_all_websites(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    site_ids = [
        row[0]
        for row in db.query(WebsiteMonitor.id).filter(WebsiteMonitor.is_enabled.is_(True)).all()
    ]
    sem = asyncio.Semaphore(6)

    async def _run(wid: str) -> int:
        async with sem:
            with SessionLocal() as s:
                site = s.get(WebsiteMonitor, wid)
                if not site or not site.is_enabled:
                    return 0
                await web_service.check_website_once(s, site)
                return 1

    checked = sum(await asyncio.gather(*(_run(wid) for wid in site_ids))) if site_ids else 0
    res = web_service.build_website_list_response(db)
    record_audit(
        db,
        user,
        "website.check_all",
        target="websites",
        detail=f"checked={checked}",
        ip_address=client_ip(request),
    )
    return {"checked": checked, "summary": res["summary"]}


@router.post("/api/v1/websites", response_model=WebsiteOut, status_code=status.HTTP_201_CREATED)
async def create_website(
    payload: WebsiteCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Website name must not be empty")
    if db.query(WebsiteMonitor).filter(WebsiteMonitor.name == name).first():
        raise HTTPException(status_code=409, detail="Website name already exists")

    try:
        url = web_service.validate_website_url(payload.url)
        expected_status = web_service.validate_expected_status_spec(payload.expected_status)
    except web_service.WebsiteMonitorError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    host_id = (payload.host_id or "").strip() or None
    if host_id and not db.get(Host, host_id):
        raise HTTPException(status_code=404, detail="Linked host not found")

    basic_user = payload.basic_auth_username.strip()
    basic_pass_enc = encrypt_token(payload.basic_auth_password) if (basic_user and payload.basic_auth_password) else ""

    site = WebsiteMonitor(
        id=uuid.uuid4().hex[:12],
        name=name,
        url=url,
        host_id=host_id,
        method=payload.method,
        expected_status=expected_status,
        expected_keyword=payload.expected_keyword.strip(),
        check_interval_sec=payload.check_interval_sec,
        timeout_sec=payload.timeout_sec,
        follow_redirects=payload.follow_redirects,
        tls_verify=payload.tls_verify,
        tls_warn_days=payload.tls_warn_days,
        tls_critical_days=payload.tls_critical_days,
        basic_auth_username=basic_user,
        basic_auth_password_enc=basic_pass_enc,
        middleware_patterns_json=[p.strip() for p in payload.middleware_patterns if p and p.strip()],
        tags_json=[t.strip() for t in payload.tags if t and t.strip()],
        notes=payload.notes.strip(),
        is_enabled=payload.is_enabled,
        status="pending" if payload.is_enabled else "paused",
        tls_status="none" if url.startswith("http://") else "unknown",
    )
    db.add(site)
    db.commit()
    db.refresh(site)

    if site.is_enabled:
        await web_service.check_website_once(db, site)

    record_audit(
        db,
        admin,
        "website.create",
        host_id=site.host_id or "",
        target=site.name,
        detail=f"url={site.url} status={site.status} tls={site.tls_status} basic_auth={bool(site.basic_auth_username)}",
        ip_address=client_ip(request),
    )
    return web_service.build_single_website_out(db, site)


@router.patch("/api/v1/websites/{website_id}", response_model=WebsiteOut)
async def update_website(
    website_id: str,
    payload: WebsiteUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    site = _get_website_or_404(db, website_id)
    fields_set = payload.model_fields_set

    if "name" in fields_set and payload.name is not None:
        new_name = payload.name.strip()
        if not new_name:
            raise HTTPException(status_code=400, detail="Website name must not be empty")
        dup = (
            db.query(WebsiteMonitor)
            .filter(WebsiteMonitor.name == new_name, WebsiteMonitor.id != site.id)
            .first()
        )
        if dup:
            raise HTTPException(status_code=409, detail="Website name already exists")
        site.name = new_name

    if "url" in fields_set and payload.url is not None:
        try:
            site.url = web_service.validate_website_url(payload.url)
        except web_service.WebsiteMonitorError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    if "host_id" in fields_set:
        new_host_id = (payload.host_id or "").strip() or None
        if new_host_id and not db.get(Host, new_host_id):
            raise HTTPException(status_code=404, detail="Linked host not found")
        site.host_id = new_host_id

    if "method" in fields_set and payload.method is not None:
        site.method = payload.method
    if "expected_status" in fields_set and payload.expected_status is not None:
        try:
            site.expected_status = web_service.validate_expected_status_spec(payload.expected_status)
        except web_service.WebsiteMonitorError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    if "expected_keyword" in fields_set and payload.expected_keyword is not None:
        site.expected_keyword = payload.expected_keyword.strip()
    if "check_interval_sec" in fields_set and payload.check_interval_sec is not None:
        site.check_interval_sec = payload.check_interval_sec
    if "timeout_sec" in fields_set and payload.timeout_sec is not None:
        site.timeout_sec = payload.timeout_sec
    if "follow_redirects" in fields_set and payload.follow_redirects is not None:
        site.follow_redirects = payload.follow_redirects
    if "tls_verify" in fields_set and payload.tls_verify is not None:
        site.tls_verify = payload.tls_verify

    new_warn = payload.tls_warn_days if ("tls_warn_days" in fields_set and payload.tls_warn_days is not None) else site.tls_warn_days
    new_crit = payload.tls_critical_days if ("tls_critical_days" in fields_set and payload.tls_critical_days is not None) else site.tls_critical_days
    if new_crit > new_warn:
        raise HTTPException(
            status_code=400,
            detail="tls_critical_days must be less than or equal to tls_warn_days",
        )
    site.tls_warn_days = new_warn
    site.tls_critical_days = new_crit

    if payload.clear_basic_auth:
        site.basic_auth_username = ""
        site.basic_auth_password_enc = ""
    else:
        if "basic_auth_username" in fields_set and payload.basic_auth_username is not None:
            new_basic_user = payload.basic_auth_username.strip()
            if ":" in new_basic_user:
                raise HTTPException(status_code=400, detail="basic_auth_username must not contain ':'")
            site.basic_auth_username = new_basic_user
            if not new_basic_user:
                site.basic_auth_password_enc = ""
        if "basic_auth_password" in fields_set and payload.basic_auth_password is not None and payload.basic_auth_password != "":
            if not site.basic_auth_username:
                raise HTTPException(
                    status_code=400,
                    detail="basic_auth_username is required when basic_auth_password is set",
                )
            site.basic_auth_password_enc = encrypt_token(payload.basic_auth_password)

    if "middleware_patterns" in fields_set and payload.middleware_patterns is not None:
        site.middleware_patterns_json = [p.strip() for p in payload.middleware_patterns if p and p.strip()]
    if "tags" in fields_set and payload.tags is not None:
        site.tags_json = [t.strip() for t in payload.tags if t and t.strip()]
    if "notes" in fields_set and payload.notes is not None:
        site.notes = payload.notes.strip()
    was_enabled = site.is_enabled
    if "is_enabled" in fields_set and payload.is_enabled is not None:
        site.is_enabled = payload.is_enabled
        if not site.is_enabled:
            site.status = "paused"
        elif site.status == "paused":
            site.status = "pending"

    site.updated_at = web_service.utcnow()
    db.commit()
    db.refresh(site)

    probe_affecting_fields = {
        "url",
        "method",
        "expected_status",
        "expected_keyword",
        "follow_redirects",
        "tls_verify",
        "tls_warn_days",
        "tls_critical_days",
        "basic_auth_username",
        "basic_auth_password",
        "clear_basic_auth",
    }
    should_reprobe = site.is_enabled and (
        bool(fields_set & probe_affecting_fields) or (not was_enabled and site.is_enabled)
    )
    if should_reprobe:
        await web_service.check_website_once(db, site)

    record_audit(
        db,
        admin,
        "website.update",
        host_id=site.host_id or "",
        target=site.name,
        detail=f"url={site.url} enabled={site.is_enabled} basic_auth={bool(site.basic_auth_username)}",
        ip_address=client_ip(request),
    )
    return web_service.build_single_website_out(db, site)


@router.delete("/api/v1/websites/{website_id}")
def delete_website(
    website_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    site = _get_website_or_404(db, website_id)
    name = site.name
    host_id = site.host_id or ""
    db.delete(site)
    db.commit()
    website_check_store.delete_website_checks(website_id)
    record_audit(
        db,
        admin,
        "website.delete",
        host_id=host_id,
        target=name,
        ip_address=client_ip(request),
    )
    return {"deleted": website_id}


@router.post("/api/v1/websites/{website_id}/check", response_model=WebsiteOut)
async def check_website_now(
    website_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    site = _get_website_or_404(db, website_id)
    await web_service.check_website_once(db, site)
    record_audit(
        db,
        user,
        "website.check",
        host_id=site.host_id or "",
        target=site.name,
        detail=f"status={site.status} http={site.last_http_status} tls={site.tls_status}",
        ip_address=client_ip(request),
    )
    return web_service.build_single_website_out(db, site)


@router.get("/api/v1/websites/{website_id}/detail", response_model=WebsiteDetailOut)
def get_website_detail(
    website_id: str,
    range_str: str = Query(default="24h", alias="range", pattern="^(1h|6h|24h|7d)$"),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    site = _get_website_or_404(db, website_id)
    return web_service.build_website_detail_response(db, site, range_str=range_str)


@router.get("/api/v1/websites/{website_id}/runtime")
async def get_website_runtime(
    website_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    site = _get_website_or_404(db, website_id)
    if not site.host_id:
        raise HTTPException(status_code=400, detail="Website is not linked to a host")
    host = db.get(Host, site.host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Linked host not found")

    try:
        net_data = await agent_client.get_network(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    parsed = urlparse(site.url)
    target_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    interesting_ports = _WEB_COMMON_PORTS | {target_port}

    listening = net_data.get("listening") or []
    web_listening = [
        sock
        for sock in listening
        if sock.get("local_port") in interesting_ports
        or str(sock.get("process", "")).lower().startswith(_WEB_PROCESS_PREFIXES)
    ]
    return {
        "host_id": host.id,
        "host_name": host.name,
        "target_port": target_port,
        "total_listening_count": len(listening),
        "web_listening": web_listening,
    }
