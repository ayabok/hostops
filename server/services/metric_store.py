from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from redis.exceptions import RedisError
from sqlalchemy.orm import Session

from server.config import settings
from server.models import MetricSample, utcnow
from server.redis_client import (
    get_redis,
    redis_key,
    scan_keys,
    stream_xadd_with_trim,
    stream_xtrim_minid,
)

logger = logging.getLogger("hostops.metric_store")


@dataclass
class MetricRecord:
    host_id: str
    collected_at: datetime
    cpu_percent: float = 0.0
    load1: float = 0.0
    load5: float = 0.0
    load15: float = 0.0
    mem_total_bytes: int = 0
    mem_used_bytes: int = 0
    swap_total_bytes: int = 0
    swap_used_bytes: int = 0
    disk_total_bytes: int = 0
    disk_used_bytes: int = 0
    disk_read_bps: float = 0.0
    disk_write_bps: float = 0.0
    net_rx_bps: float = 0.0
    net_tx_bps: float = 0.0
    agent_cpu_percent: float | None = None
    agent_mem_rss_bytes: int | None = None
    extra_json: dict[str, Any] = field(default_factory=dict)


def _dt_to_ms(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return max(0, int(dt.timestamp() * 1000))


def _ms_to_dt(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).replace(tzinfo=None)


def _latest_key(host_id: str) -> str:
    return redis_key("metric", "latest", host_id)


def _stream_key(host_id: str) -> str:
    return redis_key("metric", "stream", host_id)


def _from_orm(row: MetricSample) -> MetricRecord:
    return MetricRecord(
        host_id=row.host_id,
        collected_at=row.collected_at,
        cpu_percent=float(row.cpu_percent),
        load1=float(row.load1),
        load5=float(row.load5),
        load15=float(row.load15),
        mem_total_bytes=int(row.mem_total_bytes),
        mem_used_bytes=int(row.mem_used_bytes),
        swap_total_bytes=int(row.swap_total_bytes),
        swap_used_bytes=int(row.swap_used_bytes),
        disk_total_bytes=int(row.disk_total_bytes),
        disk_used_bytes=int(row.disk_used_bytes),
        disk_read_bps=float(row.disk_read_bps),
        disk_write_bps=float(row.disk_write_bps),
        net_rx_bps=float(row.net_rx_bps),
        net_tx_bps=float(row.net_tx_bps),
        agent_cpu_percent=float(row.agent_cpu_percent) if row.agent_cpu_percent is not None else None,
        agent_mem_rss_bytes=int(row.agent_mem_rss_bytes) if row.agent_mem_rss_bytes is not None else None,
        extra_json=dict(row.extra_json) if isinstance(row.extra_json, dict) else {},
    )


def _record_to_latest_json(rec: MetricRecord) -> str:
    payload = {
        "host_id": rec.host_id,
        "ts": _dt_to_ms(rec.collected_at),
        "cpu_percent": rec.cpu_percent,
        "load1": rec.load1,
        "load5": rec.load5,
        "load15": rec.load15,
        "mem_total_bytes": rec.mem_total_bytes,
        "mem_used_bytes": rec.mem_used_bytes,
        "swap_total_bytes": rec.swap_total_bytes,
        "swap_used_bytes": rec.swap_used_bytes,
        "disk_total_bytes": rec.disk_total_bytes,
        "disk_used_bytes": rec.disk_used_bytes,
        "disk_read_bps": rec.disk_read_bps,
        "disk_write_bps": rec.disk_write_bps,
        "net_rx_bps": rec.net_rx_bps,
        "net_tx_bps": rec.net_tx_bps,
        "agent_cpu_percent": rec.agent_cpu_percent,
        "agent_mem_rss_bytes": rec.agent_mem_rss_bytes,
        "extra_json": rec.extra_json,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _latest_json_to_record(raw: str) -> MetricRecord | None:
    try:
        d = json.loads(raw)
        if not isinstance(d, dict):
            return None
        extra = d.get("extra_json")
        return MetricRecord(
            host_id=str(d["host_id"]),
            collected_at=_ms_to_dt(int(d["ts"])),
            cpu_percent=float(d.get("cpu_percent", 0.0)),
            load1=float(d.get("load1", 0.0)),
            load5=float(d.get("load5", 0.0)),
            load15=float(d.get("load15", 0.0)),
            mem_total_bytes=int(d.get("mem_total_bytes", 0)),
            mem_used_bytes=int(d.get("mem_used_bytes", 0)),
            swap_total_bytes=int(d.get("swap_total_bytes", 0)),
            swap_used_bytes=int(d.get("swap_used_bytes", 0)),
            disk_total_bytes=int(d.get("disk_total_bytes", 0)),
            disk_used_bytes=int(d.get("disk_used_bytes", 0)),
            disk_read_bps=float(d.get("disk_read_bps", 0.0)),
            disk_write_bps=float(d.get("disk_write_bps", 0.0)),
            net_rx_bps=float(d.get("net_rx_bps", 0.0)),
            net_tx_bps=float(d.get("net_tx_bps", 0.0)),
            agent_cpu_percent=(
                float(d["agent_cpu_percent"]) if d.get("agent_cpu_percent") is not None else None
            ),
            agent_mem_rss_bytes=(
                int(d["agent_mem_rss_bytes"]) if d.get("agent_mem_rss_bytes") is not None else None
            ),
            extra_json=dict(extra) if isinstance(extra, dict) else {},
        )
    except (ValueError, KeyError, TypeError):
        return None


def record_to_stream_fields(rec: MetricRecord) -> dict[str, str]:
    """Encode numeric fields compactly for Redis Streams (omits extra_json)."""
    fields = {
        "ts": str(_dt_to_ms(rec.collected_at)),
        "c": f"{rec.cpu_percent:.4f}",
        "l1": f"{rec.load1:.4f}",
        "l5": f"{rec.load5:.4f}",
        "l15": f"{rec.load15:.4f}",
        "mt": str(rec.mem_total_bytes),
        "mu": str(rec.mem_used_bytes),
        "st": str(rec.swap_total_bytes),
        "su": str(rec.swap_used_bytes),
        "dt": str(rec.disk_total_bytes),
        "du": str(rec.disk_used_bytes),
        "dr": f"{rec.disk_read_bps:.2f}",
        "dw": f"{rec.disk_write_bps:.2f}",
        "nr": f"{rec.net_rx_bps:.2f}",
        "nt": f"{rec.net_tx_bps:.2f}",
    }
    if rec.agent_cpu_percent is not None:
        fields["ac"] = f"{rec.agent_cpu_percent:.4f}"
    if rec.agent_mem_rss_bytes is not None:
        fields["am"] = str(rec.agent_mem_rss_bytes)
    return fields


def _stream_fields_to_record(host_id: str, entry_id: str, fields: dict[str, str]) -> MetricRecord:
    ts_raw = fields.get("ts")
    if ts_raw is not None:
        ts_ms = int(ts_raw)
    else:
        ts_ms = int(entry_id.split("-", 1)[0])
    ac_raw = fields.get("ac")
    am_raw = fields.get("am")
    return MetricRecord(
        host_id=host_id,
        collected_at=_ms_to_dt(ts_ms),
        cpu_percent=float(fields.get("c", 0.0)),
        load1=float(fields.get("l1", 0.0)),
        load5=float(fields.get("l5", 0.0)),
        load15=float(fields.get("l15", 0.0)),
        mem_total_bytes=int(fields.get("mt", 0)),
        mem_used_bytes=int(fields.get("mu", 0)),
        swap_total_bytes=int(fields.get("st", 0)),
        swap_used_bytes=int(fields.get("su", 0)),
        disk_total_bytes=int(fields.get("dt", 0)),
        disk_used_bytes=int(fields.get("du", 0)),
        disk_read_bps=float(fields.get("dr", 0.0)),
        disk_write_bps=float(fields.get("dw", 0.0)),
        net_rx_bps=float(fields.get("nr", 0.0)),
        net_tx_bps=float(fields.get("nt", 0.0)),
        agent_cpu_percent=float(ac_raw) if ac_raw not in (None, "") else None,
        agent_mem_rss_bytes=int(am_raw) if am_raw not in (None, "") else None,
        extra_json={},
    )


def _retention_cutoff_ms() -> int:
    days = max(1, int(settings.metric_retention_days))
    cutoff_dt = utcnow() - timedelta(days=days)
    return _dt_to_ms(cutoff_dt)


def record_metric_sample(
    db: Session | None,
    *,
    host_id: str,
    collected_at: datetime | None = None,
    cpu_percent: float = 0.0,
    load1: float = 0.0,
    load5: float = 0.0,
    load15: float = 0.0,
    mem_total_bytes: int = 0,
    mem_used_bytes: int = 0,
    swap_total_bytes: int = 0,
    swap_used_bytes: int = 0,
    disk_total_bytes: int = 0,
    disk_used_bytes: int = 0,
    disk_read_bps: float = 0.0,
    disk_write_bps: float = 0.0,
    net_rx_bps: float = 0.0,
    net_tx_bps: float = 0.0,
    agent_cpu_percent: float | None = None,
    agent_mem_rss_bytes: int | None = None,
    extra_json: dict[str, Any] | None = None,
    commit: bool = False,
) -> MetricRecord:
    ts = collected_at or utcnow()
    rec = MetricRecord(
        host_id=host_id,
        collected_at=ts,
        cpu_percent=float(cpu_percent),
        load1=float(load1),
        load5=float(load5),
        load15=float(load15),
        mem_total_bytes=int(mem_total_bytes),
        mem_used_bytes=int(mem_used_bytes),
        swap_total_bytes=int(swap_total_bytes),
        swap_used_bytes=int(swap_used_bytes),
        disk_total_bytes=int(disk_total_bytes),
        disk_used_bytes=int(disk_used_bytes),
        disk_read_bps=float(disk_read_bps),
        disk_write_bps=float(disk_write_bps),
        net_rx_bps=float(net_rx_bps),
        net_tx_bps=float(net_tx_bps),
        agent_cpu_percent=float(agent_cpu_percent) if agent_cpu_percent is not None else None,
        agent_mem_rss_bytes=int(agent_mem_rss_bytes) if agent_mem_rss_bytes is not None else None,
        extra_json=dict(extra_json) if isinstance(extra_json, dict) else {},
    )

    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    if r is not None:
        try:
            ts_ms = _dt_to_ms(ts)
            cutoff_ms = _retention_cutoff_ms()
            lkey = _latest_key(host_id)
            should_update_latest = True
            existing_raw = r.get(lkey)
            if existing_raw:
                existing_rec = _latest_json_to_record(existing_raw)
                if existing_rec is not None and _dt_to_ms(existing_rec.collected_at) > ts_ms:
                    should_update_latest = False
            if should_update_latest:
                r.set(lkey, _record_to_latest_json(rec))
            stream_xadd_with_trim(
                r,
                _stream_key(host_id),
                record_to_stream_fields(rec),
                ts_ms=ts_ms,
                cutoff_ms=cutoff_ms,
            )
        except RedisError as exc:
            logger.warning("Redis write failed in record_metric_sample(%s): %s", host_id, exc)
            if backend == "redis" and db is not None:
                # Avoid losing telemetry completely if Redis briefly fails while SQLite session exists
                pass

    if backend in ("sqlite", "dual") and db is not None:
        sample = MetricSample(
            host_id=rec.host_id,
            collected_at=rec.collected_at,
            cpu_percent=rec.cpu_percent,
            load1=rec.load1,
            load5=rec.load5,
            load15=rec.load15,
            mem_total_bytes=rec.mem_total_bytes,
            mem_used_bytes=rec.mem_used_bytes,
            swap_total_bytes=rec.swap_total_bytes,
            swap_used_bytes=rec.swap_used_bytes,
            disk_total_bytes=rec.disk_total_bytes,
            disk_used_bytes=rec.disk_used_bytes,
            disk_read_bps=rec.disk_read_bps,
            disk_write_bps=rec.disk_write_bps,
            net_rx_bps=rec.net_rx_bps,
            net_tx_bps=rec.net_tx_bps,
            agent_cpu_percent=rec.agent_cpu_percent,
            agent_mem_rss_bytes=rec.agent_mem_rss_bytes,
            extra_json=rec.extra_json,
        )
        db.add(sample)
        if commit:
            db.commit()

    return rec


def get_latest_metric(db: Session | None, host_id: str) -> MetricRecord | None:
    if not host_id:
        return None
    return get_latest_metrics_batch(db, [host_id]).get(host_id)


def get_latest_metrics_batch(db: Session | None, host_ids: list[str]) -> dict[str, MetricRecord]:
    if not host_ids:
        return {}
    unique_ids = list(dict.fromkeys(host_ids))
    result: dict[str, MetricRecord] = {}
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None

    if r is not None:
        try:
            raw_values = r.mget([_latest_key(hid) for hid in unique_ids])
            for hid, raw in zip(unique_ids, raw_values):
                if raw:
                    rec = _latest_json_to_record(raw)
                    if rec is not None:
                        result[hid] = rec
        except RedisError as exc:
            logger.warning("Redis MGET failed in get_latest_metrics_batch: %s", exc)

    missing_ids = [hid for hid in unique_ids if hid not in result]
    if missing_ids and db is not None and (backend in ("sqlite", "dual") or r is None):
        for hid in missing_ids:
            row = (
                db.query(MetricSample)
                .filter(MetricSample.host_id == hid)
                .order_by(MetricSample.collected_at.desc(), MetricSample.id.desc())
                .first()
            )
            if row is not None:
                result[hid] = _from_orm(row)

    return result


def _stride_sample(records: list[MetricRecord], limit: int) -> list[MetricRecord]:
    if limit <= 0 or len(records) <= limit:
        return records
    if limit == 1:
        return [records[-1]]
    step = (len(records) - 1) / float(limit - 1)
    indices = [int(round(i * step)) for i in range(limit - 1)]
    indices.append(len(records) - 1)
    # Deduplicate while preserving monotonic order
    seen: set[int] = set()
    sampled: list[MetricRecord] = []
    for idx in indices:
        if idx not in seen:
            seen.add(idx)
            sampled.append(records[idx])
    return sampled


def get_metric_series(
    db: Session | None,
    host_id: str,
    since: datetime,
    *,
    limit: int = 1000,
) -> list[MetricRecord]:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    since_ms = _dt_to_ms(since)

    if r is not None:
        try:
            entries = r.xrange(_stream_key(host_id), min=f"{since_ms}-0", max="+")
            records: list[MetricRecord] = []
            for entry_id, fields in entries:
                rec = _stream_fields_to_record(host_id, entry_id, fields)
                if rec.collected_at >= since:
                    records.append(rec)
            if records:
                records.sort(key=lambda item: item.collected_at)
                records = _stride_sample(records, limit)
                latest_raw = r.get(_latest_key(host_id))
                if latest_raw:
                    latest_rec = _latest_json_to_record(latest_raw)
                    if latest_rec is not None:
                        records[-1].extra_json = dict(latest_rec.extra_json)
                return records
            if backend == "redis":
                return []
        except RedisError as exc:
            logger.warning("Redis XRANGE failed in get_metric_series(%s): %s", host_id, exc)
            if backend == "redis" and db is None:
                return []

    if db is not None and (backend in ("sqlite", "dual") or r is None):
        rows = (
            db.query(MetricSample)
            .filter(MetricSample.host_id == host_id, MetricSample.collected_at >= since)
            .order_by(MetricSample.collected_at.asc())
            .limit(limit)
            .all()
        )
        return [_from_orm(row) for row in rows]

    return []


def delete_host_metrics(host_id: str) -> None:
    r = get_redis()
    if r is None:
        return
    try:
        r.delete(_latest_key(host_id), _stream_key(host_id))
    except RedisError as exc:
        logger.warning("Redis delete_host_metrics failed for %s: %s", host_id, exc)


def prune_old_metrics(db: Session | None) -> int:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    total_removed = 0

    if r is not None:
        cutoff_ms = _retention_cutoff_ms()
        try:
            for key in scan_keys(r, redis_key("metric", "stream", "*")):
                total_removed += stream_xtrim_minid(r, key, cutoff_ms, approximate=False)
        except RedisError as exc:
            logger.warning("Redis prune_old_metrics failed: %s", exc)

    if db is not None and backend in ("sqlite", "dual"):
        cutoff = utcnow() - timedelta(days=max(1, int(settings.metric_retention_days)))
        deleted = db.query(MetricSample).filter(MetricSample.collected_at < cutoff).delete()
        db.commit()
        total_removed += int(deleted or 0)

    return total_removed
