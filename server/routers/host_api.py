from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, status
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from server.agent_client import AgentError, agent_client
from server.agent_tunnel import tunnel_manager
from server.auth import (
    SESSION_COOKIE_NAME,
    client_ip,
    decode_session_token,
    encrypt_token,
    is_same_origin_request,
    record_audit,
    require_admin,
    require_operator,
    require_viewer,
    ws_client_ip,
)
from server.config import settings
from server.database import SessionLocal, TrafficLogSessionLocal, get_db
from server.models import Host, HostGroup, User, utcnow
from server.poller import poll_host_once
from server.schemas import (
    EnrollmentTokenCreateRequest,
    EnrollmentTokenOut,
    HostCreate,
    HostCreateOut,
    HostGroupBriefOut,
    HostGroupCreate,
    HostGroupOut,
    HostGroupUpdate,
    HostOut,
    HostUpdate,
    SignalRequest,
)
from server.services import dashboard as dashboard_service
from server.services import enrollment as enroll_service
from server.services import host_groups as group_service
from server.services import metric_store
from server.services import pki as pki_service
from server.services.sbom import delete_host_sbom_files
from server.services.traffic_monitor import delete_host_traffic_logs

router = APIRouter(tags=["hosts"])


def _host_to_out(h: Host) -> HostOut:
    raw_proxy = enroll_service.decrypt_proxy_url(h.proxy_url_enc) if h.proxy_url_enc else ""
    status_duration_sec: int | None = None
    if h.status in ("online", "offline") and h.status_changed_at is not None:
        status_duration_sec = max(0, int((utcnow() - h.status_changed_at).total_seconds()))
    return HostOut(
        id=h.id,
        name=h.name,
        hostname=h.hostname,
        machine_id=h.machine_id,
        connection_mode=h.connection_mode or "direct",
        endpoint_url=h.endpoint_url,
        proxy_url=enroll_service.mask_proxy_url(raw_proxy) if raw_proxy else "",
        proxy_configured=bool(h.proxy_url_enc),
        last_connected_ip=h.last_connected_ip or "",
        tunnel_connected=tunnel_manager.is_connected(h.id),
        tls_verify=h.tls_verify,
        tls_fingerprint=h.tls_fingerprint,
        poll_interval_sec=h.poll_interval_sec,
        tags=list(h.tags_json or []),
        groups=[
            HostGroupBriefOut(id=g.id, name=g.name, is_system=g.is_system)
            for g in (h.groups or [])
        ],
        os_name=h.os_name,
        os_version=h.os_version,
        kernel=h.kernel,
        arch=h.arch,
        agent_version=h.agent_version,
        agent_sha256=h.agent_sha256,
        console_enabled=h.console_enabled,
        console_user=h.console_user or "",
        status=h.status,
        status_changed_at=h.status_changed_at,
        status_duration_sec=status_duration_sec,
        last_error=h.last_error,
        uptime_sec=h.uptime_sec,
        last_seen_at=h.last_seen_at,
        last_sbom_at=h.last_sbom_at,
    )


def _group_to_out(g: HostGroup, host_count: int) -> HostGroupOut:
    return HostGroupOut(
        id=g.id,
        name=g.name,
        description=g.description,
        is_system=g.is_system,
        host_count=host_count,
        created_at=g.created_at,
    )


def _get_host_or_404(db: Session, host_id: str) -> Host:
    host = (
        db.query(Host)
        .options(joinedload(Host.groups))
        .filter(Host.id == host_id)
        .first()
    )
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    return host


def resolve_ssh_console_host(db: Session) -> Host | None:
    """Resolve the configured Host record for the dedicated SSH jump console."""
    target = settings.ssh_console_host.strip()
    if not target:
        return None
    return (
        db.query(Host)
        .filter(or_(Host.name == target, Host.hostname == target))
        .order_by(Host.id.asc())
        .first()
    )


@router.get("/api/v1/host-groups", response_model=list[HostGroupOut])
def list_host_groups(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    rows = group_service.list_host_groups_with_counts(db)
    db.commit()
    return [_group_to_out(g, cnt) for g, cnt in rows]


@router.post("/api/v1/host-groups", response_model=HostGroupOut, status_code=status.HTTP_201_CREATED)
def create_host_group(
    payload: HostGroupCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Group name is required")
    if db.query(HostGroup).filter(HostGroup.name == name).first():
        raise HTTPException(status_code=409, detail="Host group name already exists")

    group = HostGroup(
        id=uuid.uuid4().hex[:12],
        name=name,
        description=payload.description.strip(),
        is_system=False,
    )
    db.add(group)
    db.commit()
    db.refresh(group)
    record_audit(
        db,
        admin,
        "host_group.create",
        target=group.name,
        detail=f"group_id={group.id}",
        ip_address=client_ip(request),
    )
    return _group_to_out(group, 0)


@router.patch("/api/v1/host-groups/{group_id}", response_model=HostGroupOut)
def update_host_group(
    group_id: str,
    payload: HostGroupUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    group = db.get(HostGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Host group not found")
    if group.is_system or group.id == group_service.UNASSIGNED_GROUP_ID:
        raise HTTPException(status_code=400, detail="System group cannot be modified")

    if payload.name is not None:
        new_name = payload.name.strip()
        if not new_name:
            raise HTTPException(status_code=400, detail="Group name is required")
        dup = (
            db.query(HostGroup)
            .filter(HostGroup.name == new_name, HostGroup.id != group.id)
            .first()
        )
        if dup:
            raise HTTPException(status_code=409, detail="Host group name already exists")
        group.name = new_name
    if payload.description is not None:
        group.description = payload.description.strip()

    db.commit()
    db.refresh(group)
    host_count = len(group.hosts)
    record_audit(
        db,
        admin,
        "host_group.update",
        target=group.name,
        detail=f"group_id={group.id}",
        ip_address=client_ip(request),
    )
    return _group_to_out(group, host_count)


@router.delete("/api/v1/host-groups/{group_id}")
def delete_host_group(
    group_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    group = db.get(HostGroup, group_id)
    if not group:
        raise HTTPException(status_code=404, detail="Host group not found")
    name = group.name
    try:
        reassigned = group_service.delete_host_group(db, group)
    except group_service.HostGroupError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    db.commit()
    record_audit(
        db,
        admin,
        "host_group.delete",
        target=name,
        detail=f"group_id={group_id} reassigned_to_unassigned={reassigned}",
        ip_address=client_ip(request),
    )
    return {"deleted": group_id, "reassigned_to_unassigned": reassigned}


@router.get("/api/v1/hosts/overview")
def get_hosts_overview(
    include_cve: bool = Query(default=True),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    return dashboard_service.build_hosts_overview(db, include_cve=include_cve)


@router.get("/api/v1/dashboard/summary")
def get_dashboard_summary(
    include_sbom_cve: bool = Query(default=True),
    include_audits: bool = Query(default=True),
    audit_limit: int = Query(default=15, ge=0, le=50),
    include_sp_hosts: bool = Query(default=False),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    return dashboard_service.build_dashboard_summary(
        db,
        include_sbom_cve=include_sbom_cve,
        include_audits=include_audits,
        audit_limit=audit_limit,
        include_sp_hosts=include_sp_hosts,
    )


@router.get("/api/v1/hosts", response_model=list[HostOut])
def list_hosts(
    group_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    query = db.query(Host).options(joinedload(Host.groups))
    if group_id:
        query = query.filter(Host.groups.any(HostGroup.id == group_id))
    hosts = query.order_by(Host.name.asc()).all()
    return [_host_to_out(h) for h in hosts]


@router.post("/api/v1/hosts", response_model=HostCreateOut, status_code=status.HTTP_201_CREATED)
async def create_host(
    payload: HostCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if db.query(Host).filter(Host.name == payload.name).first():
        raise HTTPException(status_code=409, detail="Host name already exists")

    manual_token = bool(payload.api_token.strip())
    api_token = payload.api_token.strip() or enroll_service.generate_agent_api_token()
    ca_enabled = (pki_service.get_active_ca(db) is not None) if payload.connection_mode == "direct" else False
    endpoint_url = "" if payload.connection_mode == "reverse" else payload.endpoint_url.strip().rstrip("/")
    proxy_enc = encrypt_token(payload.proxy_url) if payload.proxy_url else ""

    host = Host(
        id=uuid.uuid4().hex[:12],
        name=payload.name.strip(),
        connection_mode=payload.connection_mode,
        endpoint_url=endpoint_url,
        api_token_enc=encrypt_token(api_token),
        proxy_url_enc=proxy_enc,
        tls_verify=payload.tls_verify,
        tls_fingerprint=payload.tls_fingerprint.strip(),
        poll_interval_sec=payload.poll_interval_sec,
        console_user=payload.console_user.strip(),
        tags_json=payload.tags,
        status="pending",
    )
    try:
        group_service.resolve_and_assign_host_groups(db, host, payload.group_ids)
    except group_service.HostGroupError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    db.add(host)
    db.commit()
    db.refresh(host)

    enrollment_token: str | None = None
    enrollment_expires_at: datetime | None = None
    install_command: str | None = None

    if manual_token and payload.connection_mode == "direct":
        await poll_host_once(db, host, include_info=True)
    elif payload.issue_enrollment_token:
        rev_server_url = enroll_service.resolve_reverse_server_url(request)
        tok_row, raw_tok = enroll_service.create_enrollment_token(
            db,
            host,
            connection_mode=payload.connection_mode,
            server_url=rev_server_url,
            listen_addr=payload.listen_addr,
            allowed_ips=payload.allowed_ips,
            console_user=payload.console_user,
        )
        base_url = enroll_service.build_public_base_url(request)
        enrollment_token = raw_tok
        enrollment_expires_at = tok_row.expires_at
        install_command = enroll_service.build_install_command(base_url, raw_tok)

    record_audit(
        db,
        admin,
        "host.create",
        host_id=host.id,
        target=host.name,
        detail=f"mode={host.connection_mode} endpoint={host.endpoint_url or '-'} status={host.status} enroll_token={enrollment_token is not None}",
        ip_address=client_ip(request),
    )
    out = _host_to_out(host)
    return HostCreateOut(
        **out.model_dump(),
        enrollment_token=enrollment_token,
        enrollment_expires_at=enrollment_expires_at,
        install_command=install_command,
        ca_enabled=ca_enabled,
    )


@router.post("/api/v1/hosts/{host_id}/enrollment-token", response_model=EnrollmentTokenOut)
async def issue_host_enrollment_token(
    host_id: str,
    payload: EnrollmentTokenCreateRequest | None = None,
    request: Request = None,  # type: ignore[assignment]
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    req_body = payload or EnrollmentTokenCreateRequest()
    rev_server_url = enroll_service.resolve_reverse_server_url(request)
    tok_row, raw_tok = enroll_service.create_enrollment_token(
        db,
        host,
        connection_mode=req_body.connection_mode,
        server_url=rev_server_url,
        proxy_url=req_body.proxy_url,
        clear_proxy_url=req_body.clear_proxy_url,
        listen_addr=req_body.listen_addr,
        allowed_ips=req_body.allowed_ips,
        console_user=req_body.console_user,
        ttl_hours=req_body.ttl_hours,
    )
    base_url = enroll_service.build_public_base_url(request)
    install_command = enroll_service.build_install_command(base_url, raw_tok)
    ca_enabled = (pki_service.get_active_ca(db) is not None) if tok_row.connection_mode == "direct" else False
    record_audit(
        db,
        admin,
        "host.enrollment_token",
        host_id=host.id,
        target=host.name,
        detail=f"mode={tok_row.connection_mode} expires_at={tok_row.expires_at.isoformat()} ca_enabled={ca_enabled}",
        ip_address=client_ip(request),
    )
    return EnrollmentTokenOut(
        host_id=host.id,
        connection_mode=tok_row.connection_mode,
        proxy_configured=bool(tok_row.proxy_url_enc),
        enrollment_token=raw_tok,
        expires_at=tok_row.expires_at,
        install_command=install_command,
        ca_enabled=ca_enabled,
    )


@router.patch("/api/v1/hosts/{host_id}", response_model=HostOut)
async def update_host(
    host_id: str,
    payload: HostUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    prev_mode = host.connection_mode
    token_rotated = False

    if payload.name is not None:
        host.name = payload.name.strip()
    if payload.connection_mode is not None:
        host.connection_mode = payload.connection_mode
    if host.connection_mode == "reverse":
        host.endpoint_url = ""
    elif payload.endpoint_url is not None:
        host.endpoint_url = payload.endpoint_url.strip().rstrip("/")

    if host.connection_mode == "direct" and not host.endpoint_url:
        raise HTTPException(status_code=400, detail="endpoint_url is required when connection_mode is direct")

    if payload.api_token is not None and payload.api_token != "":
        host.api_token_enc = encrypt_token(payload.api_token)
        token_rotated = True
    if payload.clear_proxy_url:
        host.proxy_url_enc = ""
    elif payload.proxy_url is not None:
        host.proxy_url_enc = encrypt_token(payload.proxy_url) if payload.proxy_url else ""
    if payload.tls_verify is not None:
        host.tls_verify = payload.tls_verify
    if payload.tls_fingerprint is not None:
        host.tls_fingerprint = payload.tls_fingerprint.strip()
    if payload.poll_interval_sec is not None:
        host.poll_interval_sec = payload.poll_interval_sec
    if payload.console_user is not None:
        host.console_user = payload.console_user.strip()
    if payload.tags is not None:
        host.tags_json = payload.tags
    if payload.group_ids is not None:
        try:
            group_service.resolve_and_assign_host_groups(db, host, payload.group_ids)
        except group_service.HostGroupError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    if prev_mode != host.connection_mode and host.connection_mode == "reverse":
        host.set_status("pending")
        host.last_error = ""
        host.last_connected_ip = ""

    db.commit()
    db.refresh(host)

    if (prev_mode == "reverse" and host.connection_mode == "direct") or token_rotated:
        await tunnel_manager.disconnect(host.id, reason="host connection settings updated")

    record_audit(
        db,
        admin,
        "host.update",
        host_id=host.id,
        target=host.name,
        detail=f"mode={host.connection_mode} endpoint={host.endpoint_url or '-'}",
        ip_address=client_ip(request),
    )
    return _host_to_out(host)


@router.delete("/api/v1/hosts/{host_id}")
async def delete_host(
    host_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    name = host.name
    await tunnel_manager.disconnect(host_id, reason="host deleted")
    db.delete(host)
    db.commit()
    from server.services.dashboard import invalidate_fleet_summary_cache

    invalidate_fleet_summary_cache()
    metric_store.delete_host_metrics(host_id)
    delete_host_sbom_files(host_id)
    with TrafficLogSessionLocal() as log_db:
        delete_host_traffic_logs(log_db, host_id)
    record_audit(db, admin, "host.delete", host_id=host_id, target=name, ip_address=client_ip(request))
    return {"deleted": host_id}


@router.post("/api/v1/hosts/{host_id}/test", response_model=HostOut)
async def test_host(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    await poll_host_once(db, host, include_info=True)
    db.refresh(host)
    return _host_to_out(host)


@router.get("/api/v1/hosts/{host_id}/metrics")
def get_host_metrics(
    host_id: str,
    range_str: str = Query(default="1h", alias="range", pattern="^(15m|1h|6h|24h|7d)$"),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    _get_host_or_404(db, host_id)
    delta_map = {
        "15m": timedelta(minutes=15),
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
    }
    since = datetime.now(timezone.utc).replace(tzinfo=None) - delta_map[range_str]
    samples = metric_store.get_metric_series(db, host_id, since, limit=1000)
    return [
        {
            "collected_at": s.collected_at.isoformat() + "Z",
            "cpu_percent": round(s.cpu_percent, 2),
            "load1": s.load1,
            "load5": s.load5,
            "load15": s.load15,
            "mem_total_bytes": s.mem_total_bytes,
            "mem_used_bytes": s.mem_used_bytes,
            "swap_total_bytes": s.swap_total_bytes,
            "swap_used_bytes": s.swap_used_bytes,
            "disk_total_bytes": s.disk_total_bytes,
            "disk_used_bytes": s.disk_used_bytes,
            "disk_read_bps": round(s.disk_read_bps, 1),
            "disk_write_bps": round(s.disk_write_bps, 1),
            "net_rx_bps": round(s.net_rx_bps, 1),
            "net_tx_bps": round(s.net_tx_bps, 1),
            "agent_cpu_percent": round(s.agent_cpu_percent, 2) if s.agent_cpu_percent is not None else None,
            "agent_mem_rss_bytes": s.agent_mem_rss_bytes,
            "extra": s.extra_json,
        }
        for s in samples
    ]


@router.get("/api/v1/hosts/{host_id}/processes")
async def get_host_processes(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_processes(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/api/v1/hosts/{host_id}/processes/{pid}/signal")
async def signal_host_process(
    host_id: str,
    pid: int,
    payload: SignalRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    try:
        res = await agent_client.send_signal(host, pid, payload.signal)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        admin,
        "process.signal",
        host_id=host.id,
        target=f"pid={pid}",
        detail=f"signal={payload.signal}",
        ip_address=client_ip(request),
    )
    return res


@router.get("/api/v1/hosts/{host_id}/network")
async def get_host_network(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_network(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


_DOCKER_CID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_DOCKER_EXEC_SHELLS = {"auto", "/bin/bash", "/bin/sh", "/bin/ash", "/bin/zsh"}
_DOCKER_EXEC_USER_RE = re.compile(r"^[a-zA-Z0-9_.:-]{0,64}$")
_PVE_LXC_SHELLS = {"auto", "/bin/bash", "/bin/sh"}
_PVE_SERIAL_IFACES = {"serial0", "serial1", "serial2", "serial3"}
_CONSOLE_SESSION_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def _validate_mosh_params(protocol: str, session_id: str, last_seq: int) -> dict[str, Any] | None:
    proto = (protocol or "").strip().lower()
    sid = (session_id or "").strip()
    if last_seq < 0:
        return None
    if proto == "":
        if sid or last_seq != 0:
            return None
        return {}
    if proto != "mosh":
        return None
    if sid and not _CONSOLE_SESSION_ID_RE.match(sid):
        return None
    out: dict[str, Any] = {"protocol": "mosh", "last_seq": last_seq}
    if sid:
        out["session_id"] = sid
    return out


@router.get("/api/v1/hosts/{host_id}/docker")
async def get_host_docker(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_docker(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/docker/containers/{container_id}")
async def get_host_docker_container(
    host_id: str,
    container_id: str,
    logs: bool = Query(default=False),
    tail: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    if not _DOCKER_CID_RE.match(container_id):
        raise HTTPException(status_code=400, detail="Invalid container ID")
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_docker_container(
            host, container_id, include_logs=logs, tail=tail
        )
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/storage")
async def get_host_storage(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_storage(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/proxmox")
async def get_host_proxmox(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_proxmox(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/proxmox/guests/{guest_type}/{vmid}")
async def get_host_proxmox_guest(
    host_id: str,
    guest_type: str,
    vmid: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    gt = guest_type.strip().lower()
    if gt not in ("qemu", "lxc"):
        raise HTTPException(status_code=400, detail="Invalid Proxmox guest type (must be qemu or lxc)")
    if vmid < 1 or vmid > 999999999:
        raise HTTPException(status_code=400, detail="Invalid VMID")
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_proxmox_guest(host, gt, vmid)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/ceph")
async def get_host_ceph(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_ceph(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/hardware-storage")
async def get_host_hardware_storage(
    host_id: str,
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_hardware_storage(host, refresh=refresh)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/file-events")
async def get_host_file_events(
    host_id: str,
    scope: str = Query(default="all", pattern="^(all|host|docker)$"),
    container_id: str = Query(default=""),
    op: str = Query(default="", pattern="^(|all|create|write|read|delete|attrib)$"),
    query: str = Query(default=""),
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    _: User = Depends(require_operator),
):
    if container_id and not _DOCKER_CID_RE.match(container_id):
        raise HTTPException(status_code=400, detail="Invalid container ID")
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.get_file_events(
            host,
            scope=scope,
            container_id=container_id,
            op="" if op == "all" else op,
            query=query,
            limit=limit,
        )
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/logs/search")
async def search_host_logs(
    host_id: str,
    source: str = Query(default="journald", pattern="^(journald|file)$"),
    unit: str = "",
    priority: str = "",
    query: str = "",
    since: str = "",
    until: str = "",
    path: str = "",
    limit: int = Query(default=200, ge=1, le=2000),
    db: Session = Depends(get_db),
    _: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.search_logs(
            host,
            source=source,
            unit=unit,
            priority=priority,
            query=query,
            since=since,
            until=until,
            path=path,
            limit=limit,
        )
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


def _verify_ws_origin(websocket: WebSocket) -> bool:
    peer = websocket.client.host if websocket.client else ""
    return is_same_origin_request(websocket.headers, peer, fallback_host=websocket.url.netloc)


def _ws_auth_user(websocket: WebSocket, min_role: str) -> User | None:
    token = websocket.cookies.get(SESSION_COOKIE_NAME)
    data = decode_session_token(token)
    if not data:
        return None
    from server.auth import ROLE_LEVELS

    with SessionLocal() as db:
        user = db.get(User, data.get("uid"))
        if not user or not user.is_active:
            return None
        if ROLE_LEVELS.get(user.role, 0) < ROLE_LEVELS[min_role]:
            return None
        return user


@router.websocket("/ws/hosts/{host_id}/logs/tail")
async def ws_log_tail(
    websocket: WebSocket,
    host_id: str,
    source: str = "journald",
    unit: str = "",
    priority: str = "",
    path: str = "",
):
    if not _verify_ws_origin(websocket):
        await websocket.close(code=4403)
        return

    user = _ws_auth_user(websocket, "operator")
    if not user:
        await websocket.close(code=4403)
        return

    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if not host:
            await websocket.close(code=4404)
            return

    await websocket.accept()
    try:
        await agent_client.relay_websocket(
            websocket,
            host,
            "/api/v1/logs/tail",
            params={"source": source, "unit": unit, "priority": priority, "path": path},
        )
    except Exception as exc:
        try:
            await websocket.send_json({"error": str(exc)})
            await websocket.close(code=1011)
        except Exception:
            pass


@router.websocket("/ws/hosts/{host_id}/file-events/tail")
async def ws_file_events_tail(
    websocket: WebSocket,
    host_id: str,
    scope: str = "all",
    container_id: str = "",
    op: str = "",
    query: str = "",
):
    if not _verify_ws_origin(websocket):
        await websocket.close(code=4403)
        return

    user = _ws_auth_user(websocket, "operator")
    if not user:
        await websocket.close(code=4403)
        return

    if scope not in ("all", "host", "docker"):
        await websocket.close(code=4400)
        return
    if op not in ("", "all", "create", "write", "read", "delete", "attrib"):
        await websocket.close(code=4400)
        return
    if container_id and not _DOCKER_CID_RE.match(container_id):
        await websocket.close(code=4400)
        return

    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if not host:
            await websocket.close(code=4404)
            return

    await websocket.accept()
    try:
        await agent_client.relay_websocket(
            websocket,
            host,
            "/api/v1/file-events/tail",
            params={
                "scope": scope,
                "container_id": container_id,
                "op": "" if op == "all" else op,
                "query": query,
            },
        )
    except Exception as exc:
        try:
            await websocket.send_json({"error": str(exc)})
            await websocket.close(code=1011)
        except Exception:
            pass


@router.get("/api/v1/hosts/{host_id}/console/sessions")
async def list_host_console_sessions(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    try:
        return await agent_client.request_json(host, "GET", "/api/v1/console/sessions", timeout=10.0)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.delete("/api/v1/hosts/{host_id}/console/sessions/{session_id}")
async def terminate_host_console_session(
    host_id: str,
    session_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if not _CONSOLE_SESSION_ID_RE.match(session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id")
    host = _get_host_or_404(db, host_id)
    try:
        res = await agent_client.request_json(
            host,
            "DELETE",
            f"/api/v1/console/sessions/{session_id}",
            timeout=10.0,
        )
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    record_audit(
        db,
        admin,
        "console.terminate",
        host_id=host.id,
        target=host.name,
        detail=f"session_id={session_id}",
        ip_address=client_ip(request),
    )
    return res


@router.get("/api/v1/console/sessions")
async def list_ssh_console_sessions(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    host = resolve_ssh_console_host(db)
    if not host:
        raise HTTPException(status_code=404, detail="SSH console host not configured or not registered")
    try:
        return await agent_client.request_json(host, "GET", "/api/v1/console/sessions", timeout=10.0)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.delete("/api/v1/console/sessions/{session_id}")
async def terminate_ssh_console_session(
    session_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if not _CONSOLE_SESSION_ID_RE.match(session_id):
        raise HTTPException(status_code=400, detail="Invalid session_id")
    host = resolve_ssh_console_host(db)
    if not host:
        raise HTTPException(status_code=404, detail="SSH console host not configured or not registered")
    try:
        res = await agent_client.request_json(
            host,
            "DELETE",
            f"/api/v1/console/sessions/{session_id}",
            timeout=10.0,
        )
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    record_audit(
        db,
        admin,
        "ssh_console.terminate",
        host_id=host.id,
        target=host.name,
        detail=f"session_id={session_id}",
        ip_address=client_ip(request),
    )
    return res


@router.websocket("/ws/hosts/{host_id}/console")
async def ws_console(
    websocket: WebSocket,
    host_id: str,
    cols: int = 120,
    rows: int = 36,
    protocol: str = "",
    session_id: str = "",
    last_seq: int = 0,
):
    if not _verify_ws_origin(websocket):
        await websocket.close(code=4403)
        return

    user = _ws_auth_user(websocket, "admin")
    if not user:
        await websocket.close(code=4403)
        return

    mosh_params = _validate_mosh_params(protocol, session_id, last_seq)
    if mosh_params is None:
        await websocket.close(code=4400)
        return

    detail_parts = []
    if mosh_params:
        detail_parts.append("protocol=mosh")
        if "session_id" in mosh_params:
            detail_parts.append(f"session_id={mosh_params['session_id']}")
    detail_str = " ".join(detail_parts)

    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if not host:
            await websocket.close(code=4404)
            return
        ip = ws_client_ip(websocket)
        record_audit(db, user, "console.open", host_id=host.id, target=host.name, detail=detail_str, ip_address=ip)

    await websocket.accept()
    params: dict[str, Any] = {"cols": cols, "rows": rows}
    if mosh_params:
        params.update(mosh_params)
    try:
        await agent_client.relay_websocket(
            websocket,
            host,
            "/api/v1/console",
            params=params,
        )
    except Exception as exc:
        try:
            await websocket.send_text(f"\r\n[HostOps Console Error: {exc}]\r\n")
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        with SessionLocal() as db:
            ip = ws_client_ip(websocket)
            record_audit(db, user, "console.close", host_id=host_id, target=host.name, detail=detail_str, ip_address=ip)


@router.websocket("/ws/console")
async def ws_ssh_console(
    websocket: WebSocket,
    cols: int = 120,
    rows: int = 36,
    protocol: str = "",
    session_id: str = "",
    last_seq: int = 0,
):
    if not _verify_ws_origin(websocket):
        await websocket.close(code=4403)
        return

    user = _ws_auth_user(websocket, "admin")
    if not user:
        await websocket.close(code=4403)
        return

    console_user = settings.ssh_console_user.strip()
    if not console_user:
        await websocket.close(code=4400)
        return

    mosh_params = _validate_mosh_params(protocol, session_id, last_seq)
    if mosh_params is None:
        await websocket.close(code=4400)
        return

    detail_parts = [f"user={console_user}"]
    if mosh_params:
        detail_parts.append("protocol=mosh")
        if "session_id" in mosh_params:
            detail_parts.append(f"session_id={mosh_params['session_id']}")
    detail_str = " ".join(detail_parts)

    with SessionLocal() as db:
        host = resolve_ssh_console_host(db)
        if not host:
            await websocket.close(code=4404)
            return
        host_id = host.id
        host_name = host.name
        db.expunge(host)
        ip = ws_client_ip(websocket)
        record_audit(
            db,
            user,
            "ssh_console.open",
            host_id=host_id,
            target=f"{host_name} ({console_user})",
            detail=detail_str,
            ip_address=ip,
        )

    await websocket.accept()
    params: dict[str, Any] = {"cols": cols, "rows": rows, "user": console_user}
    if mosh_params:
        params.update(mosh_params)
    try:
        await agent_client.relay_websocket(
            websocket,
            host,
            "/api/v1/console",
            params=params,
        )
    except Exception as exc:
        try:
            await websocket.send_text(f"\r\n[HostOps SSH Console Error: {exc}]\r\n")
            await websocket.close(code=1011)
        except Exception:
            pass
    finally:
        with SessionLocal() as db:
            ip = ws_client_ip(websocket)
            record_audit(
                db,
                user,
                "ssh_console.close",
                host_id=host_id,
                target=f"{host_name} ({console_user})",
                detail=detail_str,
                ip_address=ip,
            )


@router.websocket("/ws/hosts/{host_id}/docker/containers/{container_id}/console")
async def ws_docker_console(
    websocket: WebSocket,
    host_id: str,
    container_id: str,
    cols: int = 120,
    rows: int = 36,
    shell: str = "auto",
    user: str = "",
    protocol: str = "",
    session_id: str = "",
    last_seq: int = 0,
):
    if not _verify_ws_origin(websocket):
        await websocket.close(code=4403)
        return

    auth_user = _ws_auth_user(websocket, "admin")
    if not auth_user:
        await websocket.close(code=4403)
        return

    norm_shell = (shell or "auto").strip()
    norm_user = (user or "").strip()
    mosh_params = _validate_mosh_params(protocol, session_id, last_seq)
    if (
        not _DOCKER_CID_RE.match(container_id)
        or norm_shell not in _DOCKER_EXEC_SHELLS
        or not _DOCKER_EXEC_USER_RE.match(norm_user)
        or mosh_params is None
    ):
        await websocket.close(code=4400)
        return

    safe_cols = max(20, min(500, int(cols or 120)))
    safe_rows = max(5, min(200, int(rows or 36)))
    detail_str = f"container={container_id} shell={norm_shell} user={norm_user or '-'}"
    if mosh_params:
        detail_str += " protocol=mosh"
        if "session_id" in mosh_params:
            detail_str += f" session_id={mosh_params['session_id']}"

    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if not host:
            await websocket.close(code=4404)
            return
        host_name = host.name
        db.expunge(host)
        ip = ws_client_ip(websocket)
        record_audit(
            db,
            auth_user,
            "docker_console.open",
            host_id=host.id,
            target=f"{host_name}/{container_id[:12]}",
            detail=detail_str,
            ip_address=ip,
        )

    await websocket.accept()
    params: dict[str, Any] = {
        "container_id": container_id,
        "shell": norm_shell,
        "user": norm_user,
        "cols": safe_cols,
        "rows": safe_rows,
    }
    if mosh_params:
        params.update(mosh_params)
    try:
        await agent_client.relay_websocket(
            websocket,
            host,
            "/api/v1/docker/console",
            params=params,
        )
    except Exception as exc:
        try:
            await websocket.send_text(f"\r\n[HostOps Docker Console Error: {exc}]\r\n")
            await websocket.close(code=1011, reason=str(exc)[:120])
        except Exception:
            pass
    finally:
        with SessionLocal() as db:
            ip = ws_client_ip(websocket)
            record_audit(
                db,
                auth_user,
                "docker_console.close",
                host_id=host_id,
                target=f"{host_name}/{container_id[:12]}",
                detail=detail_str,
                ip_address=ip,
            )


@router.websocket("/ws/hosts/{host_id}/proxmox/guests/{guest_type}/{vmid}/console")
async def ws_proxmox_console(
    websocket: WebSocket,
    host_id: str,
    guest_type: str,
    vmid: int,
    mode: str = "",
    shell: str = "auto",
    iface: str = "serial0",
    cols: int = 120,
    rows: int = 36,
    protocol: str = "",
    session_id: str = "",
    last_seq: int = 0,
):
    if not _verify_ws_origin(websocket):
        await websocket.close(code=4403)
        return

    auth_user = _ws_auth_user(websocket, "admin")
    if not auth_user:
        await websocket.close(code=4403)
        return

    gt = (guest_type or "").strip().lower()
    if gt not in ("qemu", "lxc") or vmid < 1 or vmid > 999999999:
        await websocket.close(code=4400)
        return

    norm_mode = (mode or ("pty" if gt == "lxc" else "vnc")).strip().lower()
    norm_shell = (shell or "auto").strip()
    norm_iface = (iface or "serial0").strip().lower()

    if gt == "lxc":
        if norm_mode != "pty" or norm_shell not in _PVE_LXC_SHELLS:
            await websocket.close(code=4400)
            return
        detail_str = f"type={gt} vmid={vmid} mode={norm_mode} shell={norm_shell}"
    else:
        if norm_mode not in ("vnc", "serial"):
            await websocket.close(code=4400)
            return
        if norm_mode == "serial" and norm_iface not in _PVE_SERIAL_IFACES:
            await websocket.close(code=4400)
            return
        detail_str = f"type={gt} vmid={vmid} mode={norm_mode} iface={norm_iface if norm_mode == 'serial' else '-'}"

    mosh_params = _validate_mosh_params(protocol, session_id, last_seq)
    if mosh_params is None:
        await websocket.close(code=4400)
        return
    if norm_mode == "vnc":
        mosh_params = {}
    elif mosh_params:
        detail_str += " protocol=mosh"
        if "session_id" in mosh_params:
            detail_str += f" session_id={mosh_params['session_id']}"

    safe_cols = max(20, min(500, int(cols or 120)))
    safe_rows = max(5, min(200, int(rows or 36)))

    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if not host:
            await websocket.close(code=4404)
            return
        host_name = host.name
        db.expunge(host)
        ip = ws_client_ip(websocket)
        record_audit(
            db,
            auth_user,
            "proxmox_console.open",
            host_id=host.id,
            target=f"{host_name}/{gt}/{vmid}",
            detail=detail_str,
            ip_address=ip,
        )

    if norm_mode == "vnc":
        raw_protos = websocket.headers.get("sec-websocket-protocol", "")
        offered = [p.strip().lower() for p in raw_protos.split(",") if p.strip()]
        if "binary" in offered:
            await websocket.accept(subprotocol="binary")
        else:
            await websocket.accept()
    else:
        await websocket.accept()

    params: dict[str, Any] = {
        "type": gt,
        "vmid": vmid,
        "mode": norm_mode,
        "shell": norm_shell if gt == "lxc" else "",
        "iface": norm_iface if (gt == "qemu" and norm_mode == "serial") else "",
        "cols": safe_cols,
        "rows": safe_rows,
    }
    if mosh_params:
        params.update(mosh_params)

    try:
        await agent_client.relay_websocket(
            websocket,
            host,
            "/api/v1/proxmox/console",
            params=params,
        )
    except Exception as exc:
        try:
            if norm_mode != "vnc":
                await websocket.send_text(f"\r\n[HostOps Proxmox Console Error: {exc}]\r\n")
            await websocket.close(code=1011, reason=str(exc)[:120])
        except Exception:
            pass
    finally:
        with SessionLocal() as db:
            ip = ws_client_ip(websocket)
            record_audit(
                db,
                auth_user,
                "proxmox_console.close",
                host_id=host_id,
                target=f"{host_name}/{gt}/{vmid}",
                detail=detail_str,
                ip_address=ip,
            )
