from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from redis.exceptions import RedisError
from sqlalchemy.orm import Session

from server.config import settings
from server.models import WebsiteCheckSample, utcnow
from server.redis_client import (
    get_redis,
    redis_key,
    scan_keys,
    stream_xadd_with_trim,
    stream_xtrim_minid,
)

logger = logging.getLogger("hostops.website_check_store")


@dataclass
class WebsiteCheckRecord:
    id: int
    website_id: str
    checked_at: datetime
    status: str
    http_status: int | None
    response_time_ms: float | None
    tls_status: str
    tls_days_remaining: int | None
    resolved_ip: str
    error_message: str


def _dt_to_ms(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return max(0, int(dt.timestamp() * 1000))


def _ms_to_dt(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).replace(tzinfo=None)


def _stream_key(website_id: str) -> str:
    return redis_key("webcheck", "stream", website_id)


def _seq_key(website_id: str) -> str:
    return redis_key("webcheck", "seq", website_id)


def _retention_cutoff_ms() -> int:
    days = max(1, int(settings.website_check_retention_days))
    return _dt_to_ms(utcnow() - timedelta(days=days))


def _from_orm(row: WebsiteCheckSample) -> WebsiteCheckRecord:
    return WebsiteCheckRecord(
        id=int(row.id),
        website_id=str(row.website_id),
        checked_at=row.checked_at,
        status=str(row.status),
        http_status=int(row.http_status) if row.http_status is not None else None,
        response_time_ms=float(row.response_time_ms) if row.response_time_ms is not None else None,
        tls_status=str(row.tls_status or "none"),
        tls_days_remaining=int(row.tls_days_remaining) if row.tls_days_remaining is not None else None,
        resolved_ip=str(row.resolved_ip or ""),
        error_message=str(row.error_message or ""),
    )


def record_to_stream_fields(rec: WebsiteCheckRecord) -> dict[str, str]:
    fields: dict[str, str] = {
        "id": str(rec.id),
        "ts": str(_dt_to_ms(rec.checked_at)),
        "st": rec.status,
        "ts_st": rec.tls_status,
        "ip": rec.resolved_ip,
        "err": rec.error_message,
    }
    if rec.http_status is not None:
        fields["hs"] = str(rec.http_status)
    if rec.response_time_ms is not None:
        fields["rt"] = f"{rec.response_time_ms:.2f}"
    if rec.tls_days_remaining is not None:
        fields["td"] = str(rec.tls_days_remaining)
    return fields


def _stream_fields_to_record(
    website_id: str,
    entry_id: str,
    fields: dict[str, str],
) -> WebsiteCheckRecord:
    ts_raw = fields.get("ts")
    ts_ms = int(ts_raw) if ts_raw is not None else int(entry_id.split("-", 1)[0])
    hs_raw = fields.get("hs")
    rt_raw = fields.get("rt")
    td_raw = fields.get("td")
    return WebsiteCheckRecord(
        id=int(fields.get("id") or 0),
        website_id=website_id,
        checked_at=_ms_to_dt(ts_ms),
        status=str(fields.get("st") or ""),
        http_status=int(hs_raw) if hs_raw not in (None, "") else None,
        response_time_ms=float(rt_raw) if rt_raw not in (None, "") else None,
        tls_status=str(fields.get("ts_st") or "none"),
        tls_days_remaining=int(td_raw) if td_raw not in (None, "") else None,
        resolved_ip=str(fields.get("ip") or ""),
        error_message=str(fields.get("err") or ""),
    )


def record_website_check(
    db: Session | None,
    *,
    website_id: str,
    checked_at: datetime | None = None,
    status: str,
    http_status: int | None = None,
    response_time_ms: float | None = None,
    tls_status: str = "none",
    tls_days_remaining: int | None = None,
    resolved_ip: str = "",
    error_message: str = "",
    commit: bool = False,
) -> WebsiteCheckRecord:
    ts = checked_at or utcnow()
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None

    assigned_id = 0
    if r is not None:
        try:
            assigned_id = int(r.incr(_seq_key(website_id)))
        except RedisError as exc:
            logger.warning("Redis INCR failed in record_website_check(%s): %s", website_id, exc)

    rec = WebsiteCheckRecord(
        id=assigned_id,
        website_id=website_id,
        checked_at=ts,
        status=status,
        http_status=http_status,
        response_time_ms=response_time_ms,
        tls_status=tls_status or "none",
        tls_days_remaining=tls_days_remaining,
        resolved_ip=resolved_ip,
        error_message=error_message,
    )

    if r is not None:
        try:
            stream_xadd_with_trim(
                r,
                _stream_key(website_id),
                record_to_stream_fields(rec),
                ts_ms=_dt_to_ms(ts),
                cutoff_ms=_retention_cutoff_ms(),
            )
        except RedisError as exc:
            logger.warning("Redis XADD failed in record_website_check(%s): %s", website_id, exc)

    if backend in ("sqlite", "dual") and db is not None:
        sample = WebsiteCheckSample(
            website_id=website_id,
            checked_at=ts,
            status=status,
            http_status=http_status,
            response_time_ms=response_time_ms,
            tls_status=tls_status or "none",
            tls_days_remaining=tls_days_remaining,
            resolved_ip=resolved_ip,
            error_message=error_message,
        )
        db.add(sample)
        if commit:
            db.commit()
            db.refresh(sample)
            if rec.id == 0:
                rec.id = int(sample.id)

    return rec


def get_uptime_counts_batch(
    db: Session | None,
    site_ids: list[str],
    since: datetime,
) -> dict[str, tuple[int, int]]:
    if not site_ids:
        return {}
    unique_ids = list(dict.fromkeys(site_ids))
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    since_ms = _dt_to_ms(since)

    if r is not None:
        try:
            with r.pipeline() as pipe:
                for sid in unique_ids:
                    pipe.xrange(_stream_key(sid), min=f"{since_ms}-0", max="+")
                results = pipe.execute()

            counts: dict[str, tuple[int, int]] = {}
            missing: list[str] = []
            for sid, entries in zip(unique_ids, results):
                tot = 0
                up = 0
                for entry_id, fields in entries:
                    ts_raw = fields.get("ts")
                    ts_ms = int(ts_raw) if ts_raw is not None else int(entry_id.split("-", 1)[0])
                    if ts_ms < since_ms:
                        continue
                    tot += 1
                    if fields.get("st") == "up":
                        up += 1
                if tot > 0 or backend == "redis":
                    if tot > 0:
                        counts[sid] = (tot, up)
                else:
                    missing.append(sid)

            if backend == "dual" and missing and db is not None:
                counts.update(_query_uptime_counts_sqlite(db, missing, since))
            return counts
        except RedisError as exc:
            logger.warning("Redis pipeline failed in get_uptime_counts_batch: %s", exc)
            if backend == "redis" and db is None:
                return {}

    if db is not None:
        return _query_uptime_counts_sqlite(db, unique_ids, since)
    return {}


def _query_uptime_counts_sqlite(
    db: Session, site_ids: list[str], since: datetime
) -> dict[str, tuple[int, int]]:
    if not site_ids:
        return {}
    rows = (
        db.query(WebsiteCheckSample.website_id, WebsiteCheckSample.status)
        .filter(
            WebsiteCheckSample.website_id.in_(site_ids),
            WebsiteCheckSample.checked_at >= since,
        )
        .all()
    )
    agg: dict[str, list[int]] = {}
    for wid, st in rows:
        pair = agg.setdefault(wid, [0, 0])
        pair[0] += 1
        if st == "up":
            pair[1] += 1
    return {wid: (pair[0], pair[1]) for wid, pair in agg.items()}


def get_status_timestamps_since(
    db: Session | None,
    website_id: str,
    since: datetime,
) -> list[tuple[str, datetime]]:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    since_ms = _dt_to_ms(since)

    if r is not None:
        try:
            entries = r.xrange(_stream_key(website_id), min=f"{since_ms}-0", max="+")
            out: list[tuple[str, datetime]] = []
            for entry_id, fields in entries:
                ts_raw = fields.get("ts")
                ts_ms = int(ts_raw) if ts_raw is not None else int(entry_id.split("-", 1)[0])
                dt = _ms_to_dt(ts_ms)
                if dt >= since:
                    out.append((str(fields.get("st") or ""), dt))
            if out or backend == "redis":
                return out
        except RedisError as exc:
            logger.warning("Redis failed in get_status_timestamps_since(%s): %s", website_id, exc)
            if backend == "redis" and db is None:
                return []

    if db is not None and (backend in ("sqlite", "dual") or r is None):
        rows = (
            db.query(WebsiteCheckSample.status, WebsiteCheckSample.checked_at)
            .filter(
                WebsiteCheckSample.website_id == website_id,
                WebsiteCheckSample.checked_at >= since,
            )
            .all()
        )
        return [(str(st), ts) for st, ts in rows]
    return []


def get_recent_checks(
    db: Session | None,
    website_id: str,
    *,
    limit: int = 40,
) -> list[WebsiteCheckRecord]:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None

    if r is not None:
        try:
            entries = r.xrevrange(_stream_key(website_id), max="+", min="-", count=limit)
            records = [_stream_fields_to_record(website_id, eid, f) for eid, f in entries]
            if records or backend == "redis":
                records.sort(key=lambda item: (item.checked_at, item.id), reverse=True)
                return records[:limit]
        except RedisError as exc:
            logger.warning("Redis failed in get_recent_checks(%s): %s", website_id, exc)
            if backend == "redis" and db is None:
                return []

    if db is not None and (backend in ("sqlite", "dual") or r is None):
        rows = (
            db.query(WebsiteCheckSample)
            .filter(WebsiteCheckSample.website_id == website_id)
            .order_by(WebsiteCheckSample.checked_at.desc(), WebsiteCheckSample.id.desc())
            .limit(limit)
            .all()
        )
        return [_from_orm(row) for row in rows]
    return []


def _stride_sample(records: list[WebsiteCheckRecord], limit: int) -> list[WebsiteCheckRecord]:
    if limit <= 0 or len(records) <= limit:
        return records
    if limit == 1:
        return [records[-1]]
    step = (len(records) - 1) / float(limit - 1)
    indices = [int(round(i * step)) for i in range(limit - 1)]
    indices.append(len(records) - 1)
    seen: set[int] = set()
    sampled: list[WebsiteCheckRecord] = []
    for idx in indices:
        if idx not in seen:
            seen.add(idx)
            sampled.append(records[idx])
    return sampled


def get_check_series(
    db: Session | None,
    website_id: str,
    since: datetime,
    *,
    limit: int = 500,
) -> list[WebsiteCheckRecord]:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    since_ms = _dt_to_ms(since)

    if r is not None:
        try:
            entries = r.xrange(_stream_key(website_id), min=f"{since_ms}-0", max="+")
            records: list[WebsiteCheckRecord] = []
            for eid, f in entries:
                rec = _stream_fields_to_record(website_id, eid, f)
                if rec.checked_at >= since:
                    records.append(rec)
            if records or backend == "redis":
                records.sort(key=lambda item: (item.checked_at, item.id))
                return _stride_sample(records, limit)
        except RedisError as exc:
            logger.warning("Redis failed in get_check_series(%s): %s", website_id, exc)
            if backend == "redis" and db is None:
                return []

    if db is not None and (backend in ("sqlite", "dual") or r is None):
        rows = (
            db.query(WebsiteCheckSample)
            .filter(WebsiteCheckSample.website_id == website_id, WebsiteCheckSample.checked_at >= since)
            .order_by(WebsiteCheckSample.checked_at.asc())
            .limit(limit)
            .all()
        )
        return [_from_orm(row) for row in rows]
    return []


def delete_website_checks(website_id: str) -> None:
    r = get_redis()
    if r is None:
        return
    try:
        r.delete(_stream_key(website_id), _seq_key(website_id))
    except RedisError as exc:
        logger.warning("Redis delete_website_checks failed for %s: %s", website_id, exc)


def prune_old_website_checks(db: Session | None) -> int:
    backend = settings.effective_timeseries_backend
    r = get_redis() if backend in ("redis", "dual") else None
    total_removed = 0

    if r is not None:
        cutoff_ms = _retention_cutoff_ms()
        try:
            for key in scan_keys(r, redis_key("webcheck", "stream", "*")):
                total_removed += stream_xtrim_minid(r, key, cutoff_ms, approximate=False)
        except RedisError as exc:
            logger.warning("Redis prune_old_website_checks failed: %s", exc)

    if db is not None and backend in ("sqlite", "dual"):
        cutoff = utcnow() - timedelta(days=max(1, int(settings.website_check_retention_days)))
        deleted = db.query(WebsiteCheckSample).filter(WebsiteCheckSample.checked_at < cutoff).delete()
        db.commit()
        total_removed += int(deleted or 0)

    return total_removed
