from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from server.agent_client import AgentError, agent_client
from server.auth import client_ip, record_audit, require_admin, require_operator
from server.config import settings
from server.database import SessionLocal, get_db, get_traffic_log_db
from server.models import Host, HostTrafficRule, HostTrafficState, User, utcnow
from server.routers.host_api import _get_host_or_404, _verify_ws_origin, _ws_auth_user
from server.schemas import (
    TrafficCollectOut,
    TrafficLogEntryOut,
    TrafficLogListOut,
    TrafficRuleCreate,
    TrafficRuleListOut,
    TrafficRuleOut,
    TrafficRuleUpdate,
    TrafficStateOut,
)
from server.services import traffic_log_store
from server.services import traffic_monitor as traffic_svc

router = APIRouter(tags=["traffic"])


def _rule_to_out(r: HostTrafficRule) -> TrafficRuleOut:
    src_ips = list(r.src_ips_json or [])
    dst_ips = list(r.dst_ips_json or [])
    ex_src_ips = list(getattr(r, "exclude_src_ips_json", None) or [])
    ex_dst_ips = list(getattr(r, "exclude_dst_ips_json", None) or [])
    bidir = bool(r.bidirectional)
    if not src_ips and not dst_ips and not ex_src_ips and not ex_dst_ips and (r.ip_address or "").strip():
        ip_val = r.ip_address.strip()
        d = (r.direction or "both").strip().lower()
        if d == "src":
            src_ips = [ip_val]
        elif d == "dst":
            dst_ips = [ip_val]
        else:
            dst_ips = [ip_val]
            bidir = True
    return TrafficRuleOut(
        id=r.id,
        host_id=r.host_id,
        name=r.name,
        enabled=bool(r.enabled),
        chain=r.chain,
        src_ips=src_ips,
        dst_ips=dst_ips,
        exclude_src_ips=ex_src_ips,
        exclude_dst_ips=ex_dst_ips,
        bidirectional=bidir,
        direction=r.direction,
        ip_address=r.ip_address,
        ip_version=int(r.ip_version),
        protocol=r.protocol,
        src_port=r.src_port,
        dst_port=r.dst_port,
        track_mode=r.track_mode,
        rate_limit_per_sec=int(r.rate_limit_per_sec),
        rate_limit_burst=int(r.rate_limit_burst),
        notes=r.notes,
        sync_status=r.sync_status,
        sync_error=r.sync_error,
        last_synced_at=r.last_synced_at,
        created_by=r.created_by,
        created_at=r.created_at,
        updated_at=r.updated_at,
    )


def _state_to_out(
    host_id: str,
    state: HostTrafficState | None,
    *,
    agent_supported: bool = True,
    agent_status: dict | None = None,
) -> TrafficStateOut:
    if state is None:
        return TrafficStateOut(
            host_id=host_id,
            agent_supported=agent_supported,
            agent_status=agent_status,
        )
    return TrafficStateOut(
        host_id=state.host_id,
        last_seq=int(state.last_seq or 0),
        agent_rules_hash=state.agent_rules_hash or "",
        expected_rules_hash=state.expected_rules_hash or "",
        last_collected_at=state.last_collected_at,
        last_synced_at=state.last_synced_at,
        last_error=state.last_error or "",
        agent_supported=agent_supported,
        agent_status=agent_status,
    )


def _log_to_out(item: traffic_log_store.TrafficLogRecord) -> TrafficLogEntryOut:
    return TrafficLogEntryOut(
        id=item.id,
        host_id=item.host_id,
        rule_id=item.rule_id,
        rule_name=item.rule_name,
        agent_seq=item.agent_seq,
        observed_at=item.observed_at,
        chain=item.chain,
        in_iface=item.in_iface,
        out_iface=item.out_iface,
        src_ip=item.src_ip,
        dst_ip=item.dst_ip,
        proto=item.proto,
        src_port=item.src_port,
        dst_port=item.dst_port,
        length=item.length,
        tcp_flags=item.tcp_flags,
        raw_line=item.raw_line,
    )


def _parse_iso_dt(raw: str, field_name: str) -> datetime | None:
    val = (raw or "").strip()
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            return dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {field_name} datetime") from exc


@router.get("/api/v1/hosts/{host_id}/traffic/rules", response_model=TrafficRuleListOut)
async def list_traffic_rules(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    rules = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id)
        .order_by(HostTrafficRule.created_at.asc())
        .all()
    )
    state = db.get(HostTrafficState, host.id)
    agent_status = None
    agent_supported = True
    try:
        resp = await agent_client.get_traffic_monitor_status(host)
        if isinstance(resp, dict):
            agent_status = resp.get("status")
    except AgentError as exc:
        if exc.status_code == 404:
            agent_supported = False
    return TrafficRuleListOut(
        rules=[_rule_to_out(r) for r in rules],
        state=_state_to_out(
            host.id, state, agent_supported=agent_supported, agent_status=agent_status
        ),
    )


@router.post(
    "/api/v1/hosts/{host_id}/traffic/rules",
    response_model=TrafficRuleListOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_traffic_rule(
    host_id: str,
    payload: TrafficRuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    existing_count = (
        db.query(HostTrafficRule).filter(HostTrafficRule.host_id == host.id).count()
    )
    if existing_count >= settings.traffic_max_rules_per_host:
        raise HTTPException(
            status_code=400,
            detail=f"Maximum {settings.traffic_max_rules_per_host} traffic rules per host reached",
        )
    try:
        cleaned = traffic_svc.validate_and_normalize_rule_fields(
            name=payload.name,
            enabled=payload.enabled,
            chain=payload.chain,
            src_ips=payload.src_ips,
            dst_ips=payload.dst_ips,
            exclude_src_ips=payload.exclude_src_ips,
            exclude_dst_ips=payload.exclude_dst_ips,
            bidirectional=payload.bidirectional,
            direction=payload.direction,
            ip_address=payload.ip_address,
            protocol=payload.protocol,
            src_port=payload.src_port,
            dst_port=payload.dst_port,
            track_mode=payload.track_mode,
            rate_limit_per_sec=payload.rate_limit_per_sec,
            rate_limit_burst=payload.rate_limit_burst,
            notes=payload.notes,
        )
    except traffic_svc.TrafficRuleValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utcnow()
    rule = HostTrafficRule(
        id=uuid.uuid4().hex[:12],
        host_id=host.id,
        created_by=admin.username,
        created_at=now,
        updated_at=now,
        sync_status="pending",
        **cleaned,
    )
    db.add(rule)
    db.commit()

    sync_res = await traffic_svc.sync_host_traffic_rules(db, host)
    record_audit(
        db,
        admin,
        "traffic_rule.create",
        host_id=host.id,
        target=f"{host.name}:{rule.name}",
        detail=(
            f"rule_id={rule.id} chain={rule.chain} src_ips={rule.src_ips_json} "
            f"dst_ips={rule.dst_ips_json} ex_src={rule.exclude_src_ips_json} "
            f"ex_dst={rule.exclude_dst_ips_json} bidir={rule.bidirectional} "
            f"proto={rule.protocol} synced={sync_res.get('synced')}"
        ),
        ip_address=client_ip(request),
    )

    rules = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id)
        .order_by(HostTrafficRule.created_at.asc())
        .all()
    )
    state = db.get(HostTrafficState, host.id)
    return TrafficRuleListOut(
        rules=[_rule_to_out(r) for r in rules],
        state=_state_to_out(
            host.id,
            state,
            agent_supported=bool(sync_res.get("agent_supported", True)),
            agent_status=sync_res.get("agent_status"),
        ),
    )


@router.patch(
    "/api/v1/hosts/{host_id}/traffic/rules/{rule_id}",
    response_model=TrafficRuleListOut,
)
async def update_traffic_rule(
    host_id: str,
    rule_id: str,
    payload: TrafficRuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    rule = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id, HostTrafficRule.id == rule_id)
        .first()
    )
    if not rule:
        raise HTTPException(status_code=404, detail="Traffic rule not found")

    eff_ex_src = (
        payload.exclude_src_ips
        if payload.exclude_src_ips is not None
        else list(getattr(rule, "exclude_src_ips_json", None) or [])
    )
    eff_ex_dst = (
        payload.exclude_dst_ips
        if payload.exclude_dst_ips is not None
        else list(getattr(rule, "exclude_dst_ips_json", None) or [])
    )
    if (
        payload.src_ips is not None
        or payload.dst_ips is not None
        or payload.exclude_src_ips is not None
        or payload.exclude_dst_ips is not None
    ):
        eff_src = payload.src_ips if payload.src_ips is not None else list(rule.src_ips_json or [])
        eff_dst = payload.dst_ips if payload.dst_ips is not None else list(rule.dst_ips_json or [])
        eff_bidir = (
            payload.bidirectional
            if payload.bidirectional is not None
            else bool(rule.bidirectional)
        )
        eff_ip = ""
        eff_dir = None
    elif payload.ip_address is not None:
        eff_src = []
        eff_dst = []
        eff_bidir = payload.bidirectional if payload.bidirectional is not None else False
        eff_ip = payload.ip_address
        eff_dir = payload.direction if payload.direction is not None else rule.direction
    else:
        eff_src = list(rule.src_ips_json or [])
        eff_dst = list(rule.dst_ips_json or [])
        eff_bidir = (
            payload.bidirectional
            if payload.bidirectional is not None
            else bool(rule.bidirectional)
        )
        eff_ip = (
            rule.ip_address
            if (not eff_src and not eff_dst and not eff_ex_src and not eff_ex_dst)
            else ""
        )
        eff_dir = payload.direction if payload.direction is not None else rule.direction

    try:
        cleaned = traffic_svc.validate_and_normalize_rule_fields(
            name=payload.name if payload.name is not None else rule.name,
            enabled=payload.enabled if payload.enabled is not None else rule.enabled,
            chain=payload.chain if payload.chain is not None else rule.chain,
            src_ips=eff_src,
            dst_ips=eff_dst,
            exclude_src_ips=eff_ex_src,
            exclude_dst_ips=eff_ex_dst,
            bidirectional=eff_bidir,
            direction=eff_dir,
            ip_address=eff_ip,
            protocol=payload.protocol if payload.protocol is not None else rule.protocol,
            src_port=payload.src_port if payload.src_port is not None else rule.src_port,
            dst_port=payload.dst_port if payload.dst_port is not None else rule.dst_port,
            track_mode=payload.track_mode if payload.track_mode is not None else rule.track_mode,
            rate_limit_per_sec=(
                payload.rate_limit_per_sec
                if payload.rate_limit_per_sec is not None
                else rule.rate_limit_per_sec
            ),
            rate_limit_burst=(
                payload.rate_limit_burst
                if payload.rate_limit_burst is not None
                else rule.rate_limit_burst
            ),
            notes=payload.notes if payload.notes is not None else rule.notes,
        )
    except traffic_svc.TrafficRuleValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    for key, val in cleaned.items():
        setattr(rule, key, val)
    rule.sync_status = "pending"
    rule.updated_at = utcnow()
    db.commit()

    sync_res = await traffic_svc.sync_host_traffic_rules(db, host)
    record_audit(
        db,
        admin,
        "traffic_rule.update",
        host_id=host.id,
        target=f"{host.name}:{rule.name}",
        detail=(
            f"rule_id={rule.id} enabled={rule.enabled} chain={rule.chain} "
            f"src_ips={rule.src_ips_json} dst_ips={rule.dst_ips_json} "
            f"ex_src={rule.exclude_src_ips_json} ex_dst={rule.exclude_dst_ips_json} "
            f"bidir={rule.bidirectional} proto={rule.protocol} synced={sync_res.get('synced')}"
        ),
        ip_address=client_ip(request),
    )

    rules = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id)
        .order_by(HostTrafficRule.created_at.asc())
        .all()
    )
    state = db.get(HostTrafficState, host.id)
    return TrafficRuleListOut(
        rules=[_rule_to_out(r) for r in rules],
        state=_state_to_out(
            host.id,
            state,
            agent_supported=bool(sync_res.get("agent_supported", True)),
            agent_status=sync_res.get("agent_status"),
        ),
    )


@router.delete(
    "/api/v1/hosts/{host_id}/traffic/rules/{rule_id}",
    response_model=TrafficRuleListOut,
)
async def delete_traffic_rule(
    host_id: str,
    rule_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    rule = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id, HostTrafficRule.id == rule_id)
        .first()
    )
    if not rule:
        raise HTTPException(status_code=404, detail="Traffic rule not found")

    rule_name = rule.name
    db.delete(rule)
    db.commit()

    sync_res = await traffic_svc.sync_host_traffic_rules(db, host)
    record_audit(
        db,
        admin,
        "traffic_rule.delete",
        host_id=host.id,
        target=f"{host.name}:{rule_name}",
        detail=f"rule_id={rule_id} synced={sync_res.get('synced')}",
        ip_address=client_ip(request),
    )

    rules = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id)
        .order_by(HostTrafficRule.created_at.asc())
        .all()
    )
    state = db.get(HostTrafficState, host.id)
    return TrafficRuleListOut(
        rules=[_rule_to_out(r) for r in rules],
        state=_state_to_out(
            host.id,
            state,
            agent_supported=bool(sync_res.get("agent_supported", True)),
            agent_status=sync_res.get("agent_status"),
        ),
    )


@router.post("/api/v1/hosts/{host_id}/traffic/sync", response_model=TrafficRuleListOut)
async def sync_traffic_rules(
    host_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    sync_res = await traffic_svc.sync_host_traffic_rules(db, host)
    record_audit(
        db,
        admin,
        "traffic_rule.sync",
        host_id=host.id,
        target=host.name,
        detail=f"synced={sync_res.get('synced')} error={sync_res.get('error', '')}",
        ip_address=client_ip(request),
    )

    rules = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id)
        .order_by(HostTrafficRule.created_at.asc())
        .all()
    )
    state = db.get(HostTrafficState, host.id)
    return TrafficRuleListOut(
        rules=[_rule_to_out(r) for r in rules],
        state=_state_to_out(
            host.id,
            state,
            agent_supported=bool(sync_res.get("agent_supported", True)),
            agent_status=sync_res.get("agent_status"),
        ),
    )


@router.get("/api/v1/hosts/{host_id}/traffic/logs", response_model=TrafficLogListOut)
def list_traffic_logs(
    host_id: str,
    rule_id: str = Query(default=""),
    chain: str = Query(default=""),
    proto: str = Query(default=""),
    ip: str = Query(default=""),
    port: int | None = Query(default=None, ge=1, le=65535),
    since: str = Query(default=""),
    until: str = Query(default=""),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    log_db: Session = Depends(get_traffic_log_db),
    _: User = Depends(require_operator),
):
    _get_host_or_404(db, host_id)
    since_dt = _parse_iso_dt(since, "since")
    until_dt = _parse_iso_dt(until, "until")
    total, items = traffic_log_store.query_traffic_logs(
        log_db,
        host_id=host_id,
        rule_id=rule_id,
        chain=chain,
        proto=proto,
        ip=ip,
        port=port,
        since=since_dt,
        until=until_dt,
        limit=limit,
        offset=offset,
    )
    return TrafficLogListOut(total=total, items=[_log_to_out(item) for item in items])


@router.post("/api/v1/hosts/{host_id}/traffic/logs/collect", response_model=TrafficCollectOut)
async def collect_traffic_logs_now(
    host_id: str,
    db: Session = Depends(get_db),
    log_db: Session = Depends(get_traffic_log_db),
    _: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    res = await traffic_svc.collect_host_traffic_logs(db, log_db, host)
    return TrafficCollectOut(
        inserted=int(res.get("inserted", 0)),
        last_seq=int(res.get("last_seq", 0)),
        resynced=bool(res.get("resynced", False)),
        error=str(res.get("error", "") or ""),
    )


@router.get("/api/v1/hosts/{host_id}/traffic/logs/export")
def export_traffic_logs(
    host_id: str,
    fmt: str = Query(default="csv", alias="format", pattern="^(csv|json)$"),
    rule_id: str = Query(default=""),
    chain: str = Query(default=""),
    proto: str = Query(default=""),
    ip: str = Query(default=""),
    port: int | None = Query(default=None, ge=1, le=65535),
    since: str = Query(default=""),
    until: str = Query(default=""),
    limit: int = Query(default=5000, ge=1, le=20000),
    db: Session = Depends(get_db),
    log_db: Session = Depends(get_traffic_log_db),
    _: User = Depends(require_operator),
):
    _get_host_or_404(db, host_id)
    since_dt = _parse_iso_dt(since, "since")
    until_dt = _parse_iso_dt(until, "until")
    _, items = traffic_log_store.query_traffic_logs(
        log_db,
        host_id=host_id,
        rule_id=rule_id,
        chain=chain,
        proto=proto,
        ip=ip,
        port=port,
        since=since_dt,
        until=until_dt,
        limit=limit,
        offset=0,
    )

    if fmt == "json":
        payload = json.dumps(
            [_log_to_out(item).model_dump(mode="json") for item in items],
            ensure_ascii=False,
            indent=2,
        )
        return Response(
            content=payload,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="traffic-logs-{host_id}.json"'
            },
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "observed_at",
            "rule_id",
            "rule_name",
            "chain",
            "in_iface",
            "out_iface",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "proto",
            "length",
            "tcp_flags",
            "raw_line",
        ]
    )
    for item in items:
        writer.writerow(
            [
                item.observed_at.isoformat() + "Z",
                item.rule_id,
                item.rule_name,
                item.chain,
                item.in_iface,
                item.out_iface,
                item.src_ip,
                item.src_port if item.src_port is not None else "",
                item.dst_ip,
                item.dst_port if item.dst_port is not None else "",
                item.proto,
                item.length if item.length is not None else "",
                item.tcp_flags,
                item.raw_line,
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="traffic-logs-{host_id}.csv"'
        },
    )


@router.delete("/api/v1/hosts/{host_id}/traffic/logs")
def clear_traffic_logs(
    host_id: str,
    request: Request,
    rule_id: str = Query(default=""),
    db: Session = Depends(get_db),
    log_db: Session = Depends(get_traffic_log_db),
    admin: User = Depends(require_admin),
):
    host = _get_host_or_404(db, host_id)
    rid = rule_id.strip() or None
    deleted = traffic_svc.delete_host_traffic_logs(log_db, host.id, rule_id=rid)
    record_audit(
        db,
        admin,
        "traffic_log.clear",
        host_id=host.id,
        target=host.name,
        detail=f"rule_id={rid or 'all'} deleted={deleted}",
        ip_address=client_ip(request),
    )
    return {"deleted": deleted}


@router.websocket("/ws/hosts/{host_id}/traffic/tail")
async def ws_traffic_tail(
    websocket: WebSocket,
    host_id: str,
    rule_id: str = "",
    chain: str = "",
    proto: str = "",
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
        db.expunge(host)

    await websocket.accept()
    try:
        await agent_client.relay_websocket(
            websocket,
            host,
            "/api/v1/traffic-monitor/tail",
            params={"rule_id": rule_id, "chain": chain, "proto": proto},
        )
    except Exception as exc:
        try:
            await websocket.send_json({"error": str(exc)})
            await websocket.close(code=1011)
        except Exception:
            pass
