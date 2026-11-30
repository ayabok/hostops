from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from redis.exceptions import RedisError
from sqlalchemy import or_
from sqlalchemy.orm import Session

from server.config import settings
from server.models import TrafficLogEntry, utcnow
from server.redis_client import (
    get_redis,
    redis_key,
    scan_keys,
    stream_xadd_with_trim,
    stream_xtrim_minid,
)

logger = logging.getLogger("hostops.traffic_log_store")


@dataclass
class TrafficLogRecord:
    id: int
    host_id: str
    rule_id: str
    rule_name: str
    agent_seq: int
    observed_at: datetime
    chain: str
    in_iface: str
    out_iface: str
    src_ip: str
    dst_ip: str
    proto: str
    src_port: int | None
    dst_port: int | None
    length: int | None
    tcp_flags: str
    raw_line: str


def _dt_to_ms(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return max(0, int(dt.timestamp() * 1000))


def _ms_to_dt(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).replace(tzinfo=None)


def _stream_key(host_id: str) -> str:
    return redis_key("traffic", "stream", host_id)


def _seq_key(host_id: str) -> str:
    return redis_key("traffic", "seq", host_id)


def _retention_cutoff_ms() -> int:
    days = max(1, int(settings.traffic_log_retention_days))
    return _dt_to_ms(utcnow() - timedelta(days=days))


def _from_orm(row: TrafficLogEntry) -> TrafficLogRecord:
    return TrafficLogRecord(
        id=int(row.id),
        host_id=str(row.host_id),
        rule_id=str(row.rule_id or ""),
        rule_name=str(row.rule_name or ""),
        agent_seq=int(row.agent_seq or 0),
        observed_at=row.observed_at,
        chain=str(row.chain or ""),
        in_iface=str(row.in_iface or ""),
        out_iface=str(row.out_iface or ""),
        src_ip=str(row.src_ip or ""),
        dst_ip=str(row.dst_ip or ""),
        proto=str(row.proto or ""),
        src_port=int(row.src_port) if row.src_port is not None else None,
        dst_port=int(row.dst_port) if row.dst_port is not None else None,
        length=int(row.length) if row.length is not None else None,
        tcp_flags=str(row.tcp_flags or ""),
        raw_line=str(row.raw_line or ""),
    )


def record_to_stream_fields(rec: TrafficLogRecord) -> dict[str, str]:
    fields: dict[str, str] = {
        "id": str(rec.id),
        "ts": str(_dt_to_ms(rec.observed_at)),
        "rid": rec.rule_id,
        "rn": rec.rule_name,
        "aseq": str(rec.agent_seq),
        "ch": rec.chain,
        "ii": rec.in_iface,
        "oi": rec.out_iface,
        "sip": rec.src_ip,
        "dip": rec.dst_ip,
        "pr": rec.proto,
        "tf": rec.tcp_flags,
        "raw": rec.raw_line,
    }
    if rec.src_port is not None:
        fields["sp"] = str(rec.src_port)
    if rec.dst_port is not None:
        fields["dp"] = str(rec.dst_port)
    if rec.length is not None:
        fields["ln"] = str(rec.length)
    return fields


def _stream_fields_to_record(
    host_id: str, entry_id: str, fields: dict[str, str]
) -> TrafficLogRecord:
    ts_raw = fields.get("ts")
    ts_ms = int(ts_raw) if ts_raw is not None else int(entry_id.split("-", 1)[0])
    sp_raw = fields.get("sp")
    dp_raw = fields.get("dp")
    ln_raw = fields.get("ln")
    return TrafficLogRecord(
        id=int(fields.get("id") or 0),
        host_id=host_id,
        rule_id=str(fields.get("rid") or ""),
        rule_name=str(fields.get("rn") or ""),
        agent_seq=int(fields.get("aseq") or 0),
        observed_at=_ms_to_dt(ts_ms),
        chain=str(fields.get("ch") or ""),
        in_iface=str(fields.get("ii") or ""),
        out_iface=str(fields.get("oi") or ""),
        src_ip=str(fields.get("sip") or ""),
        dst_ip=str(fields.get("dip") or ""),
        proto=str(fields.get("pr") or ""),
        src_port=int(sp_raw) if sp_raw not in (None, "") else None,
        dst_port=int(dp_raw) if dp_raw not in (None, "") else None,
        length=int(ln_raw) if ln_raw not in (None, "") else None,
        tcp_flags=str(fields.get("tf") or ""),
        raw_line=str(fields.get("raw") or ""),
    )


def append_traffic_logs(
    log_db: Session | None,
    host_id: str,
    records: list[TrafficLogRecord],
) -> int:
    if not records:
        return 0
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None

    if r is not None:
        try:
            end_id = int(r.incrby(_seq_key(host_id), len(records)))
            start_id = end_id - len(records) + 1
            cutoff_ms = _retention_cutoff_ms()
            for idx, rec in enumerate(records):
                if rec.id <= 0:
                    rec.id = start_id + idx
                stream_xadd_with_trim(
                    r,
                    _stream_key(host_id),
                    record_to_stream_fields(rec),
                    ts_ms=_dt_to_ms(rec.observed_at),
                    cutoff_ms=cutoff_ms,
                )
        except RedisError as exc:
            logger.warning("Redis write failed in append_traffic_logs(%s): %s", host_id, exc)

    if backend in ("sqlite", "dual") and log_db is not None:
        orm_rows = [
            TrafficLogEntry(
                host_id=host_id,
                rule_id=rec.rule_id,
                rule_name=rec.rule_name,
                agent_seq=rec.agent_seq,
                observed_at=rec.observed_at,
                chain=rec.chain,
                in_iface=rec.in_iface,
                out_iface=rec.out_iface,
                src_ip=rec.src_ip,
                dst_ip=rec.dst_ip,
                proto=rec.proto,
                src_port=rec.src_port,
                dst_port=rec.dst_port,
                length=rec.length,
                tcp_flags=rec.tcp_flags,
                raw_line=rec.raw_line,
            )
            for rec in records
        ]
        log_db.add_all(orm_rows)
        log_db.commit()

    return len(records)


def _matches_filters(
    rec: TrafficLogRecord,
    *,
    rule_id: str,
    chain: str,
    proto: str,
    ip_lower: str,
    port: int | None,
    since: datetime | None,
    until: datetime | None,
) -> bool:
    if rule_id and rec.rule_id != rule_id:
        return False
    if chain and rec.chain.upper() != chain:
        return False
    if proto and rec.proto.upper() != proto:
        return False
    if ip_lower and ip_lower not in rec.src_ip.lower() and ip_lower not in rec.dst_ip.lower():
        return False
    if port is not None and rec.src_port != port and rec.dst_port != port:
        return False
    if since is not None and rec.observed_at < since:
        return False
    if until is not None and rec.observed_at > until:
        return False
    return True


def query_traffic_logs(
    log_db: Session | None,
    *,
    host_id: str,
    rule_id: str = "",
    chain: str = "",
    proto: str = "",
    ip: str = "",
    port: int | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 200,
    offset: int = 0,
) -> tuple[int, list[TrafficLogRecord]]:
    rule_f = rule_id.strip()
    chain_f = chain.strip().upper()
    if chain_f == "ALL":
        chain_f = ""
    proto_f = proto.strip().upper()
    if proto_f == "ALL":
        proto_f = ""
    ip_f = ip.strip().lower()

    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None

    if r is not None:
        try:
            entries = r.xrevrange(_stream_key(host_id), max="+", min="-")
            if entries or backend == "redis":
                matched: list[TrafficLogRecord] = []
                for eid, f in entries:
                    rec = _stream_fields_to_record(host_id, eid, f)
                    if _matches_filters(
                        rec,
                        rule_id=rule_f,
                        chain=chain_f,
                        proto=proto_f,
                        ip_lower=ip_f,
                        port=port,
                        since=since,
                        until=until,
                    ):
                        matched.append(rec)
                matched.sort(key=lambda item: (item.observed_at, item.id), reverse=True)
                total = len(matched)
                return total, matched[offset : offset + limit]
        except RedisError as exc:
            logger.warning("Redis query failed in query_traffic_logs(%s): %s", host_id, exc)
            if backend == "redis" and log_db is None:
                return 0, []

    if log_db is not None and (backend in ("sqlite", "dual") or r is None):
        q = log_db.query(TrafficLogEntry).filter(TrafficLogEntry.host_id == host_id)
        if rule_f:
            q = q.filter(TrafficLogEntry.rule_id == rule_f)
        if chain_f:
            q = q.filter(TrafficLogEntry.chain == chain_f)
        if proto_f:
            q = q.filter(TrafficLogEntry.proto == proto_f)
        if ip.strip():
            like = f"%{ip.strip()}%"
            q = q.filter(or_(TrafficLogEntry.src_ip.ilike(like), TrafficLogEntry.dst_ip.ilike(like)))
        if port is not None:
            q = q.filter(or_(TrafficLogEntry.src_port == port, TrafficLogEntry.dst_port == port))
        if since is not None:
            q = q.filter(TrafficLogEntry.observed_at >= since)
        if until is not None:
            q = q.filter(TrafficLogEntry.observed_at <= until)
        total = q.count()
        items = (
            q.order_by(TrafficLogEntry.observed_at.desc(), TrafficLogEntry.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        return total, [_from_orm(row) for row in items]

    return 0, []


def delete_host_traffic_logs(
    log_db: Session | None, host_id: str, rule_id: str | None = None
) -> int:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    redis_deleted = 0

    if r is not None:
        skey = _stream_key(host_id)
        try:
            if not rule_id:
                redis_deleted = int(r.xlen(skey) or 0)
                r.delete(skey, _seq_key(host_id))
            else:
                target_ids = [
                    eid
                    for eid, fields in r.xrange(skey, min="-", max="+")
                    if fields.get("rid") == rule_id
                ]
                for i in range(0, len(target_ids), 500):
                    chunk = target_ids[i : i + 500]
                    redis_deleted += int(r.xdel(skey, *chunk) or 0)
        except RedisError as exc:
            logger.warning("Redis delete_host_traffic_logs failed for %s: %s", host_id, exc)

    sql_deleted = 0
    if log_db is not None and backend in ("sqlite", "dual"):
        q = log_db.query(TrafficLogEntry).filter(TrafficLogEntry.host_id == host_id)
        if rule_id:
            q = q.filter(TrafficLogEntry.rule_id == rule_id)
        sql_deleted = int(q.delete(synchronize_session=False) or 0)
        log_db.commit()

    return redis_deleted if (r is not None and backend == "redis") else max(redis_deleted, sql_deleted)


def prune_old_traffic_logs(log_db: Session | None) -> int:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    total_removed = 0

    if r is not None:
        cutoff_ms = _retention_cutoff_ms()
        try:
            for key in scan_keys(r, redis_key("traffic", "stream", "*")):
                total_removed += stream_xtrim_minid(r, key, cutoff_ms, approximate=False)
        except RedisError as exc:
            logger.warning("Redis prune_old_traffic_logs failed: %s", exc)

    if log_db is not None and backend in ("sqlite", "dual"):
        cutoff = utcnow() - timedelta(days=max(1, int(settings.traffic_log_retention_days)))
        deleted = (
            log_db.query(TrafficLogEntry)
            .filter(TrafficLogEntry.observed_at < cutoff)
            .delete(synchronize_session=False)
        )
        log_db.commit()
        total_removed += int(deleted or 0)

    return total_removed
