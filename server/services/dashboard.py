from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import Counter
from typing import Any
from urllib.parse import urlencode

from redis.exceptions import RedisError
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from server.agent_tunnel import tunnel_manager
from server.models import (
    AgentUpdateJob,
    AsmTicket,
    AuditLog,
    Host,
    HostOsUpdateState,
    HostVulnerability,
    SbomComponent,
    Vulnerability,
    WebsiteMonitor,
    utcnow,
)
from server.redis_client import get_redis, redis_key, scan_keys
from server.services import agent_update as update_service
from server.services import enrollment as enroll_service
from server.services import host_groups as group_service
from server.services import metric_store
from server.services import website_monitor as website_service

logger = logging.getLogger("hostops.dashboard")

_PALETTE = [
    "#38bdf8",
    "#818cf8",
    "#34d399",
    "#fbbf24",
    "#f472b6",
    "#fb923c",
    "#a78bfa",
    "#2dd4bf",
]
_MUTED_COLOR = "#64748b"

_SEVERITY_SPECS: list[tuple[str, str]] = [
    ("CRITICAL", "#dc2626"),
    ("HIGH", "#ef4444"),
    ("MEDIUM", "#f59e0b"),
    ("LOW", "#38bdf8"),
    ("UNKNOWN", "#94a3b8"),
]

HOST_STATUS_FILTER_KEYS = ("online", "offline", "pending")
CVE_SEVERITY_KEYS = tuple(sev for sev, _ in _SEVERITY_SPECS)

CPU_BAND_SPECS: list[tuple[str, str, str]] = [
    ("low", "Low (<30%)", "#22c55e"),
    ("moderate", "Moderate (30-70%)", "#38bdf8"),
    ("high", "High (70-90%)", "#f59e0b"),
    ("critical", "Critical (>=90%)", "#ef4444"),
    ("no_data", "No Data", "#64748b"),
]
CPU_BAND_LABELS: dict[str, str] = {key: label for key, label, _ in CPU_BAND_SPECS}

_CEPH_HEALTH_RANK = {
    "HEALTH_ERR": 3,
    "HEALTH_WARN": 2,
    "HEALTH_OK": 1,
}

ATTENTION_FILTER_KEYS = (
    "any",
    "offline",
    "raid_smart",
    "ceph",
    "docker_unhealthy",
    "critical_cve",
    "outdated_agent",
)

ATTENTION_FILTER_LABELS = {
    "any": "Attention Required",
    "offline": "Offline Hosts",
    "raid_smart": "RAID / S.M.A.R.T. Alert",
    "ceph": "Ceph Health Alert",
    "docker_unhealthy": "Unhealthy Docker Containers",
    "critical_cve": "Critical CVEs",
    "outdated_agent": "Outdated Agents",
}


_SUMMARY_CACHE_TTL_SEC = 60.0
_CACHE_LOCK = threading.Lock()
_SBOM_STATS_CACHE: dict[int, tuple[float, dict[str, Any]]] = {}
_CVE_STATS_CACHE: dict[int, tuple[float, dict[str, Any]]] = {}


def invalidate_fleet_summary_cache() -> None:
    """Clear cached SBOM and CVE fleet aggregation stats."""
    r = get_redis()
    if r is not None:
        try:
            keys = scan_keys(r, redis_key("cache", "fleet", "*"))
            if keys:
                r.delete(*keys)
        except RedisError as exc:
            logger.warning("Failed to clear Redis fleet summary cache: %s", exc)
    with _CACHE_LOCK:
        _SBOM_STATS_CACHE.clear()
        _CVE_STATS_CACHE.clear()


def _db_bind_key(db: Session) -> int:
    try:
        return id(db.get_bind())
    except Exception:
        return 0


def _db_cache_sig(db: Session) -> str:
    try:
        url_str = str(db.get_bind().url)
        return hashlib.sha256(url_str.encode("utf-8")).hexdigest()[:10]
    except Exception:
        return "default"


def _read_fleet_cache_redis(kind: str, db_sig: str) -> dict[str, Any] | None:
    r = get_redis()
    if r is None:
        return None
    try:
        raw = r.get(redis_key("cache", "fleet", kind, db_sig))
        if raw:
            data = json.loads(raw)
            if isinstance(data, dict):
                return data
    except (RedisError, ValueError) as exc:
        logger.warning("Redis fleet cache read error (%s): %s", kind, exc)
    return None


def _write_fleet_cache_redis(kind: str, db_sig: str, payload: dict[str, Any]) -> None:
    r = get_redis()
    if r is None:
        return
    try:
        r.setex(
            redis_key("cache", "fleet", kind, db_sig),
            int(_SUMMARY_CACHE_TTL_SEC),
            json.dumps(payload, separators=(",", ":")),
        )
    except RedisError as exc:
        logger.warning("Redis fleet cache write error (%s): %s", kind, exc)


def get_sbom_component_stats(db: Session) -> dict[str, Any]:
    """Return cached latest SBOM component counts by host, scope, and ecosystem."""
    db_sig = _db_cache_sig(db)
    cached_redis = _read_fleet_cache_redis("sbom", db_sig)
    if cached_redis is not None and "ecosystems_by_host" in cached_redis:
        return {
            "by_host": dict(cached_redis.get("by_host", {})),
            "by_scope": dict(cached_redis.get("by_scope", {})),
            "by_ecosystem": dict(cached_redis.get("by_ecosystem", {})),
            "ecosystems_by_host": {
                str(k): list(v) for k, v in cached_redis.get("ecosystems_by_host", {}).items()
            },
        }

    bind_key = _db_bind_key(db)
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _SBOM_STATS_CACHE.get(bind_key)
        if entry is not None and (now - entry[0]) < _SUMMARY_CACHE_TTL_SEC and "ecosystems_by_host" in entry[1]:
            cached = entry[1]
            return {
                "by_host": dict(cached["by_host"]),
                "by_scope": dict(cached["by_scope"]),
                "by_ecosystem": dict(cached["by_ecosystem"]),
                "ecosystems_by_host": {
                    str(k): list(v) for k, v in cached["ecosystems_by_host"].items()
                },
            }

    comp_by_host_rows = (
        db.query(SbomComponent.host_id, func.count(SbomComponent.id))
        .filter(SbomComponent.is_latest.is_(True))
        .group_by(SbomComponent.host_id)
        .all()
    )
    comp_by_scope_rows = (
        db.query(SbomComponent.scope, func.count(SbomComponent.id))
        .filter(SbomComponent.is_latest.is_(True))
        .group_by(SbomComponent.scope)
        .all()
    )
    comp_by_eco_rows = (
        db.query(SbomComponent.ecosystem, func.count(SbomComponent.id))
        .filter(SbomComponent.is_latest.is_(True))
        .group_by(SbomComponent.ecosystem)
        .all()
    )
    host_eco_rows = (
        db.query(SbomComponent.host_id, SbomComponent.ecosystem)
        .filter(SbomComponent.is_latest.is_(True))
        .distinct()
        .all()
    )

    by_host = {str(hid): int(cnt) for hid, cnt in comp_by_host_rows}
    by_scope = {str(scope or "host"): int(cnt) for scope, cnt in comp_by_scope_rows}
    by_ecosystem: dict[str, int] = {}
    for eco, cnt in comp_by_eco_rows:
        key = (eco or "").strip() or "other"
        by_ecosystem[key] = by_ecosystem.get(key, 0) + int(cnt)

    eco_sets_by_host: dict[str, set[str]] = {}
    for hid, eco in host_eco_rows:
        key = (eco or "").strip() or "other"
        eco_sets_by_host.setdefault(str(hid), set()).add(key)
    ecosystems_by_host = {hid: sorted(ecos) for hid, ecos in eco_sets_by_host.items()}

    payload = {
        "by_host": by_host,
        "by_scope": by_scope,
        "by_ecosystem": by_ecosystem,
        "ecosystems_by_host": ecosystems_by_host,
    }
    _write_fleet_cache_redis("sbom", db_sig, payload)
    with _CACHE_LOCK:
        _SBOM_STATS_CACHE[bind_key] = (time.monotonic(), payload)
    return {
        "by_host": dict(by_host),
        "by_scope": dict(by_scope),
        "by_ecosystem": dict(by_ecosystem),
        "ecosystems_by_host": {hid: list(ecos) for hid, ecos in ecosystems_by_host.items()},
    }


def get_fleet_cve_stats(db: Session) -> dict[str, Any]:
    """Return cached CVE counts aggregated across all latest SBOM components in one query."""
    db_sig = _db_cache_sig(db)
    cached_redis = _read_fleet_cache_redis("cve", db_sig)
    if cached_redis is not None and "severities_by_host" in cached_redis:
        return {
            "sev_counts": dict(cached_redis.get("sev_counts", {})),
            "by_host": dict(cached_redis.get("by_host", {})),
            "crit_by_host": dict(cached_redis.get("crit_by_host", {})),
            "crit_high_hosts_count": int(cached_redis.get("crit_high_hosts_count", 0)),
            "severities_by_host": {
                str(k): list(v) for k, v in cached_redis.get("severities_by_host", {}).items()
            },
        }

    bind_key = _db_bind_key(db)
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _CVE_STATS_CACHE.get(bind_key)
        if entry is not None and (now - entry[0]) < _SUMMARY_CACHE_TTL_SEC and "severities_by_host" in entry[1]:
            cached = entry[1]
            return {
                "sev_counts": dict(cached["sev_counts"]),
                "by_host": dict(cached["by_host"]),
                "crit_by_host": dict(cached["crit_by_host"]),
                "crit_high_hosts_count": int(cached["crit_high_hosts_count"]),
                "severities_by_host": {
                    str(k): list(v) for k, v in cached["severities_by_host"].items()
                },
            }

    rows = (
        db.query(HostVulnerability.host_id, Vulnerability.severity, func.count(HostVulnerability.id))
        .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
        .join(SbomComponent, SbomComponent.id == HostVulnerability.component_id)
        .filter(SbomComponent.is_latest.is_(True))
        .group_by(HostVulnerability.host_id, Vulnerability.severity)
        .all()
    )

    sev_counts: dict[str, int] = {}
    by_host: dict[str, int] = {}
    crit_by_host: dict[str, int] = {}
    crit_high_hosts: set[str] = set()
    sev_sets_by_host: dict[str, set[str]] = {}

    for hid, raw_sev, raw_cnt in rows:
        cnt = int(raw_cnt)
        if cnt <= 0:
            continue
        host_id = str(hid)
        sev = str(raw_sev or "UNKNOWN").upper()
        norm_sev = sev if sev in CVE_SEVERITY_KEYS else "UNKNOWN"
        sev_counts[sev] = sev_counts.get(sev, 0) + cnt
        by_host[host_id] = by_host.get(host_id, 0) + cnt
        sev_sets_by_host.setdefault(host_id, set()).add(norm_sev)
        if sev == "CRITICAL":
            crit_by_host[host_id] = crit_by_host.get(host_id, 0) + cnt
            crit_high_hosts.add(host_id)
        elif sev == "HIGH":
            crit_high_hosts.add(host_id)

    severities_by_host = {
        hid: sorted(sevs, key=lambda s: CVE_SEVERITY_KEYS.index(s) if s in CVE_SEVERITY_KEYS else len(CVE_SEVERITY_KEYS))
        for hid, sevs in sev_sets_by_host.items()
    }

    payload = {
        "sev_counts": sev_counts,
        "by_host": by_host,
        "crit_by_host": crit_by_host,
        "crit_high_hosts_count": len(crit_high_hosts),
        "severities_by_host": severities_by_host,
    }
    _write_fleet_cache_redis("cve", db_sig, payload)
    with _CACHE_LOCK:
        _CVE_STATS_CACHE[bind_key] = (time.monotonic(), payload)
    return {
        "sev_counts": dict(sev_counts),
        "by_host": dict(by_host),
        "crit_by_host": dict(crit_by_host),
        "crit_high_hosts_count": len(crit_high_hosts),
        "severities_by_host": {hid: list(sevs) for hid, sevs in severities_by_host.items()},
    }


def get_latest_metrics_batch(db: Session, host_ids: list[str]) -> dict[str, Any]:
    """Fetch the latest metric record per host_id using the configured backend."""
    return metric_store.get_latest_metrics_batch(db, host_ids)


def _top_n_with_other(items: list[tuple[str, int]], limit: int = 6) -> list[tuple[str, int]]:
    """Keep top `limit` positive items sorted by count desc, label asc; fold rest into Other."""
    positive = [(label, int(cnt)) for label, cnt in items if cnt and cnt > 0]
    positive.sort(key=lambda pair: (-pair[1], pair[0].lower()))
    if len(positive) <= limit:
        return positive
    head = positive[:limit]
    other_sum = sum(cnt for _, cnt in positive[limit:])
    if other_sum > 0:
        head.append(("Other", other_sum))
    return head


def _normalize_os_label(os_name: str | None, os_version: str | None) -> str:
    """Normalize OS name and version into a concise display label."""
    name = (os_name or "").strip()
    ver = (os_version or "").strip()
    if not name:
        return "Unknown"
    if ver and ver.lower() not in name.lower():
        return f"{name} {ver}"
    return name


def _normalize_arch_label(arch: str | None) -> str:
    """Normalize CPU architecture label for dashboard charts and host filters."""
    return (arch or "").strip() or "Unknown"


def _classify_cpu_band(metric: Any) -> str:
    """Classify a host's latest metric sample into a CPU usage band key."""
    if metric is None:
        return "no_data"
    cpu = max(0.0, float(metric.cpu_percent or 0.0))
    if cpu < 30.0:
        return "low"
    if cpu < 70.0:
        return "moderate"
    if cpu < 90.0:
        return "high"
    return "critical"


def _build_hosts_filter_href(params: list[tuple[str, str]]) -> str:
    """Build a safe /hosts URL with filter query parameters."""
    return f"/hosts?{urlencode(params, doseq=True)}"


def _build_category_hrefs(items: list[tuple[str, int]], param_name: str) -> list[str]:
    """Build /hosts filter hrefs for top-N category slices including an Other bucket."""
    top_values = [lbl for lbl, _ in items if lbl != "Other"]
    hrefs: list[str] = []
    for lbl, _ in items:
        if lbl == "Other":
            params = [(param_name, "__other__")] + [("exclude", val) for val in top_values]
        else:
            params = [(param_name, lbl)]
        hrefs.append(_build_hosts_filter_href(params))
    return hrefs


def _build_host_slice_hrefs(
    top_host_ids: list[str],
    has_other: bool,
    other_filter_param: str,
) -> list[str]:
    """Build /hosts filter hrefs for per-host top-N slices and their Other bucket."""
    hrefs = [_build_hosts_filter_href([("host_id", hid)]) for hid in top_host_ids]
    if has_other:
        params = [(other_filter_param, "has")] + [("exclude", hid) for hid in top_host_ids]
        hrefs.append(_build_hosts_filter_href(params))
    return hrefs


def _top_n_hosts_with_other(
    items: list[tuple[str, str, int]],
    limit: int = 6,
) -> tuple[list[tuple[str, int]], list[str], bool]:
    """Keep top `limit` host items sorted by count desc, label asc; fold rest into Other."""
    positive = [(str(hid), label, int(cnt)) for hid, label, cnt in items if cnt and cnt > 0]
    positive.sort(key=lambda item: (-item[2], item[1].lower(), item[0]))
    if len(positive) <= limit:
        return (
            [(label, cnt) for _, label, cnt in positive],
            [hid for hid, _, _ in positive],
            False,
        )
    head = positive[:limit]
    other_sum = sum(cnt for _, _, cnt in positive[limit:])
    chart_items = [(label, cnt) for _, label, cnt in head]
    if other_sum > 0:
        chart_items.append(("Other", other_sum))
    return chart_items, [hid for hid, _, _ in head], other_sum > 0


def _build_palette_chart(
    items: list[tuple[str, int]],
    *,
    center_value: str,
    center_label: str,
    hrefs: list[str] | None = None,
) -> dict[str, Any]:
    """Convert (label, count) pairs into a Chart.js-ready doughnut payload."""
    labels: list[str] = []
    values: list[int] = []
    colors: list[str] = []
    color_idx = 0
    for label, count in items:
        labels.append(label)
        values.append(int(count))
        if label in ("Other", "Unknown", "No Data"):
            colors.append(_MUTED_COLOR)
        else:
            colors.append(_PALETTE[color_idx % len(_PALETTE)])
            color_idx += 1
    payload: dict[str, Any] = {
        "labels": labels,
        "values": values,
        "colors": colors,
        "total": sum(values),
        "center_value": center_value,
        "center_label": center_label,
    }
    if hrefs is not None:
        payload["hrefs"] = list(hrefs)
    return payload


def _safe_int(val: Any) -> int:
    try:
        return max(0, int(val or 0))
    except (TypeError, ValueError):
        return 0


def evaluate_host_attentions(
    db: Session,
    hosts: list[Host],
    latest_metrics: dict[str, Any],
    agent_bins_by_arch: dict[str, Any],
    *,
    include_cve: bool = True,
) -> tuple[dict[str, list[dict[str, str]]], dict[str, int]]:
    """Evaluate per-host attention statuses and return per-host items plus counts by type."""
    crit_cve_by_host = get_fleet_cve_stats(db)["crit_by_host"] if include_cve else {}

    host_attentions: dict[str, list[dict[str, str]]] = {}
    attention_counts: dict[str, int] = {k: 0 for k in ATTENTION_FILTER_KEYS}

    for h in hosts:
        items: list[dict[str, str]] = []
        if h.status == "offline":
            items.append(
                {
                    "key": "offline",
                    "severity": "critical",
                    "label": "Offline",
                    "detail": (h.last_error or "Host is offline")[:160],
                }
            )

        m = latest_metrics.get(h.id)
        extra = m.extra_json if (m and isinstance(m.extra_json, dict)) else {}

        raw_hw = extra.get("hardware_storage")
        if isinstance(raw_hw, dict) and raw_hw.get("available"):
            hw_state = str(raw_hw.get("health") or "UNKNOWN").upper()
            has_unhealthy_drives = (
                _safe_int(raw_hw.get("logical_drives_unhealthy")) > 0
                or _safe_int(raw_hw.get("physical_drives_unhealthy")) > 0
                or _safe_int(raw_hw.get("smart_disks_unhealthy")) > 0
            )
            if hw_state != "OK" or has_unhealthy_drives:
                items.append(
                    {
                        "key": "raid_smart",
                        "severity": "critical",
                        "label": f"RAID/SMART ({hw_state})" if hw_state != "OK" else "RAID/SMART",
                        "detail": "Hardware disk warning or degraded",
                    }
                )

        raw_ceph = extra.get("ceph")
        if isinstance(raw_ceph, dict) and raw_ceph.get("available"):
            c_state = str(raw_ceph.get("health") or "UNKNOWN").upper()
            if c_state != "HEALTH_OK":
                short_lbl = (
                    "Ceph ERR"
                    if c_state == "HEALTH_ERR"
                    else ("Ceph WARN" if c_state == "HEALTH_WARN" else f"Ceph {c_state}")
                )
                items.append(
                    {
                        "key": "ceph",
                        "severity": "critical" if c_state == "HEALTH_ERR" else "warning",
                        "label": short_lbl,
                        "detail": f"Ceph {c_state}",
                    }
                )

        raw_docker = extra.get("docker")
        if isinstance(raw_docker, dict) and raw_docker.get("running"):
            unhealthy = _safe_int(raw_docker.get("containers_unhealthy"))
            if unhealthy > 0:
                items.append(
                    {
                        "key": "docker_unhealthy",
                        "severity": "warning",
                        "label": f"Docker ({unhealthy} unhealthy)",
                        "detail": f"{unhealthy} unhealthy container(s)",
                    }
                )

        crit_cnt = int(crit_cve_by_host.get(h.id, 0))
        if crit_cnt > 0:
            items.append(
                {
                    "key": "critical_cve",
                    "severity": "critical",
                    "label": f"Crit CVE ({crit_cnt})",
                    "detail": f"{crit_cnt} critical CVE(s)",
                }
            )

        if h.status == "online":
            h_arch = update_service.normalize_arch(h.arch) or "amd64"
            h_bin = agent_bins_by_arch.get(h_arch)
            if h_bin and h_bin.exists and (not h.agent_sha256 or h.agent_sha256 != h_bin.sha256):
                items.append(
                    {
                        "key": "outdated_agent",
                        "severity": "warning",
                        "label": "Outdated Agent",
                        "detail": "Agent update available",
                    }
                )

        host_attentions[h.id] = items
        if items:
            attention_counts["any"] += 1
            for item in items:
                attention_counts[item["key"]] += 1

    return host_attentions, attention_counts


def _iso_utc(dt: Any) -> str:
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_hosts_overview(db: Session, *, include_cve: bool = True) -> dict[str, Any]:
    """Build aggregated hosts overview payload for PC and Mobile Hosts UI."""
    hosts = db.query(Host).options(joinedload(Host.groups)).order_by(Host.name.asc()).all()
    group_rows = group_service.list_host_groups_with_counts(db)
    db.commit()
    host_groups = [
        {
            "id": g.id,
            "name": g.name,
            "description": g.description,
            "is_system": bool(g.is_system),
            "host_count": int(cnt),
        }
        for g, cnt in group_rows
    ]
    assignable_groups = [g for g in host_groups if not g["is_system"]]

    agent_bins = update_service.list_local_agent_binaries()
    agent_bins_by_arch = {b.arch: b for b in agent_bins}
    latest_update_job = db.query(AgentUpdateJob).order_by(AgentUpdateJob.created_at.desc()).first()

    latest_metrics = get_latest_metrics_batch(db, [h.id for h in hosts])
    os_update_states = {
        s.host_id: s for s in db.query(HostOsUpdateState).all()
    }
    host_attentions, attention_counts = evaluate_host_attentions(
        db, hosts, latest_metrics, agent_bins_by_arch, include_cve=include_cve
    )

    if include_cve:
        sbom_stats = get_sbom_component_stats(db)
        sbom_by_host = sbom_stats["by_host"]
        ecosystems_by_host = sbom_stats["ecosystems_by_host"]
        cve_stats = get_fleet_cve_stats(db)
        sev_counts = cve_stats["sev_counts"]
        crit_cves = sev_counts.get("CRITICAL", 0)
        high_cves = sev_counts.get("HIGH", 0)
        crit_high_cves = crit_cves + high_cves
        vuln_hosts_count = cve_stats["crit_high_hosts_count"]
        host_vuln_counts = cve_stats["by_host"]
        severities_by_host = cve_stats["severities_by_host"]
    else:
        sbom_by_host = {}
        ecosystems_by_host = {}
        crit_cves = None
        high_cves = None
        crit_high_cves = None
        vuln_hosts_count = None
        host_vuln_counts = {}
        severities_by_host = {}

    online_count = sum(1 for h in hosts if h.status == "online")
    offline_count = sum(1 for h in hosts if h.status == "offline")
    pending_count = len(hosts) - online_count - offline_count

    agent_latest = 0
    agent_outdated = 0
    built_bins_count = sum(1 for b in agent_bins if b.exists)
    unassigned_count = next((g["host_count"] for g in host_groups if g["is_system"]), 0)
    console_enabled_count = sum(1 for h in hosts if h.console_enabled)
    os_updates_pending_hosts = 0
    os_updates_security_hosts = 0
    os_updates_reboot_hosts = 0
    os_updates_total_packages = 0
    os_updates_security_packages = 0

    hosts_payload: list[dict[str, Any]] = []
    for h in hosts:
        card_status = h.status if h.status in ("online", "offline") else "pending"
        h_arch = update_service.normalize_arch(h.arch) or "amd64"
        h_bin = agent_bins_by_arch.get(h_arch)
        server_bin_sha = h_bin.sha256 if (h_bin and h_bin.exists) else ""

        if h.status == "online":
            if h_bin and h_bin.exists:
                if h.agent_sha256 and h.agent_sha256 == h_bin.sha256:
                    agent_latest += 1
                    agent_update_status = "latest"
                elif not h.agent_sha256:
                    agent_outdated += 1
                    agent_update_status = "legacy"
                else:
                    agent_outdated += 1
                    agent_update_status = "outdated"
            else:
                agent_update_status = "no_bin"
        else:
            if h_bin and h_bin.exists and h.agent_sha256:
                agent_update_status = "latest" if h.agent_sha256 == h_bin.sha256 else "outdated"
            else:
                agent_update_status = "unknown"

        attns = host_attentions.get(h.id) or []
        if h.status == "offline":
            card_rank = 0
        elif h.status != "online":
            card_rank = 1
        elif any(a["severity"] == "critical" for a in attns):
            card_rank = 2
        elif attns:
            card_rank = 3
        else:
            card_rank = 4

        m = latest_metrics.get(h.id)
        metric_payload = None
        if m is not None:
            mem_pct = (
                round((m.mem_used_bytes / m.mem_total_bytes) * 100.0, 1)
                if m.mem_total_bytes
                else None
            )
            metric_payload = {
                "cpu_percent": round(float(m.cpu_percent), 1) if m.cpu_percent is not None else None,
                "mem_percent": mem_pct,
                "mem_used_bytes": int(m.mem_used_bytes or 0),
                "mem_total_bytes": int(m.mem_total_bytes or 0),
                "collected_at": _iso_utc(m.collected_at),
            }

        proxy_masked = (
            enroll_service.mask_proxy_url(enroll_service.decrypt_proxy_url(h.proxy_url_enc))
            if h.proxy_url_enc
            else ""
        )
        ou = os_update_states.get(h.id)
        ou_total = int(ou.total_updates or 0) if ou else 0
        ou_sec = int(ou.security_updates or 0) if ou else 0
        ou_reboot = bool(ou.reboot_required) if ou else False
        if ou_total > 0:
            os_updates_pending_hosts += 1
            os_updates_total_packages += ou_total
        if ou_sec > 0:
            os_updates_security_hosts += 1
            os_updates_security_packages += ou_sec
        if ou_reboot:
            os_updates_reboot_hosts += 1

        hosts_payload.append(
            {
                "id": h.id,
                "name": h.name,
                "hostname": h.hostname or "",
                "connection_mode": h.connection_mode or "direct",
                "endpoint_url": h.endpoint_url or "",
                "proxy_configured": bool(h.proxy_url_enc),
                "proxy_masked": proxy_masked,
                "tunnel_connected": tunnel_manager.is_connected(h.id),
                "last_connected_ip": h.last_connected_ip or "",
                "status": h.status,
                "card_status": card_status,
                "status_changed_at": _iso_utc(h.status_changed_at),
                "last_seen_at": _iso_utc(h.last_seen_at),
                "last_error": h.last_error or "",
                "uptime_sec": h.uptime_sec,
                "os_name": h.os_name or "",
                "os_version": h.os_version or "",
                "os_label": _normalize_os_label(h.os_name, h.os_version),
                "kernel": h.kernel or "",
                "arch": h.arch or "",
                "arch_norm": h_arch,
                "arch_label": _normalize_arch_label(h.arch),
                "cpu_band": _classify_cpu_band(m),
                "agent_version": h.agent_version or "",
                "agent_sha256": h.agent_sha256 or "",
                "agent_update_status": agent_update_status,
                "server_bin_sha256": server_bin_sha,
                "console_enabled": bool(h.console_enabled),
                "console_user": h.console_user or "",
                "groups": [
                    {"id": g.id, "name": g.name, "is_system": bool(g.is_system)}
                    for g in (h.groups or [])
                ],
                "metric": metric_payload,
                "sbom_count": int(sbom_by_host.get(h.id, 0)) if include_cve else None,
                "sbom_ecosystems": list(ecosystems_by_host.get(h.id, [])) if include_cve else None,
                "cve_count": int(host_vuln_counts.get(h.id, 0)) if include_cve else None,
                "cve_severities": list(severities_by_host.get(h.id, [])) if include_cve else None,
                "os_updates": {
                    "supported": bool(ou.supported) if ou else True,
                    "package_manager": (ou.package_manager or "") if ou else "",
                    "total_updates": ou_total,
                    "security_updates": ou_sec,
                    "reboot_required": ou_reboot,
                    "check_enabled": bool(ou.check_enabled) if ou else True,
                    "auto_apply_mode": (ou.auto_apply_mode or "check_only") if ou else "check_only",
                    "auto_reboot": bool(ou.auto_reboot) if ou else False,
                    "last_checked_at": _iso_utc(ou.last_checked_at) if ou else None,
                    "last_check_status": (ou.last_check_status or "") if ou else "",
                    "active_run_id": (ou.active_run_id or "") if ou else "",
                },
                "attentions": attns,
                "status_card_rank": card_rank,
            }
        )

    bins_payload = [
        {
            "arch": b.arch,
            "label": getattr(b, "label", "") or b.arch,
            "filename": getattr(b, "filename", ""),
            "exists": bool(b.exists),
            "version": getattr(b, "version", "") or "",
            "sha256": getattr(b, "sha256", "") or "",
            "size_bytes": int(getattr(b, "size_bytes", 0) or 0),
            "modified_at": _iso_utc(getattr(b, "modified_at", None)),
        }
        for b in agent_bins
    ]

    now = utcnow()
    return {
        "generated_at": _iso_utc(now),
        "cve_loaded": bool(include_cve),
        "host_summary": {
            "total": len(hosts),
            "online": online_count,
            "offline": offline_count,
            "pending": pending_count,
            "agent_latest": agent_latest,
            "agent_outdated": agent_outdated,
            "built_bins": built_bins_count,
            "total_bins": len(agent_bins),
            "crit_cves": crit_cves,
            "high_cves": high_cves,
            "crit_high_cves": crit_high_cves,
            "vuln_hosts": vuln_hosts_count,
            "total_groups": len(host_groups),
            "custom_groups": len(assignable_groups),
            "unassigned_hosts": unassigned_count,
            "console_enabled": console_enabled_count,
            "os_updates_pending_hosts": os_updates_pending_hosts,
            "os_updates_security_hosts": os_updates_security_hosts,
            "os_updates_reboot_hosts": os_updates_reboot_hosts,
            "os_updates_total_packages": os_updates_total_packages,
            "os_updates_security_packages": os_updates_security_packages,
        },
        "attention_counts": attention_counts,
        "host_groups": host_groups,
        "agent_bin_exists": any(b.exists for b in agent_bins),
        "agent_bins": bins_payload,
        "latest_update_job": (
            {"id": latest_update_job.id, "status": latest_update_job.status}
            if latest_update_job
            else None
        ),
        "hosts": hosts_payload,
    }


def build_dashboard_summary(
    db: Session,
    *,
    include_sbom_cve: bool = True,
    include_audits: bool = False,
    audit_limit: int = 15,
    include_sp_hosts: bool = False,
) -> dict[str, Any]:
    """Build aggregated fleet, chart, operational status, and alert data for the dashboard."""
    hosts = db.query(Host).order_by(Host.name.asc()).all()
    host_name_map = {h.id: h.name for h in hosts}
    latest_metrics = get_latest_metrics_batch(db, [h.id for h in hosts])

    total_hosts = len(hosts)
    online_hosts = sum(1 for h in hosts if h.status == "online")
    offline_hosts = sum(1 for h in hosts if h.status == "offline")
    pending_hosts = total_hosts - online_hosts - offline_hosts
    online_rate = round((online_hosts / total_hosts) * 100, 1) if total_hosts else 0.0

    direct_hosts = sum(1 for h in hosts if h.connection_mode != "reverse")
    reverse_hosts = sum(1 for h in hosts if h.connection_mode == "reverse")
    tunnel_connected = sum(1 for h in hosts if tunnel_manager.is_connected(h.id))

    os_counter: Counter[str] = Counter()
    arch_counter: Counter[str] = Counter()
    cpu_band_counts = {key: 0 for key, _, _ in CPU_BAND_SPECS}

    cpu_vals: list[float] = []
    peak_cpu: float | None = None
    peak_cpu_host = ""
    mem_used_bytes = 0
    mem_total_bytes = 0
    disk_used_bytes = 0
    disk_total_bytes = 0

    docker_hosts = 0
    containers_running = 0
    containers_total = 0
    containers_unhealthy = 0

    proxmox_hosts = 0
    guests_running = 0
    guests_total = 0

    ceph_hosts = 0
    ceph_health: str | None = None

    hw_hosts = 0
    hw_healthy_hosts = 0
    hw_unhealthy_hosts = 0

    for h in hosts:
        os_counter[_normalize_os_label(h.os_name, h.os_version)] += 1
        arch_counter[_normalize_arch_label(h.arch)] += 1

        m = latest_metrics.get(h.id)
        cpu_band_counts[_classify_cpu_band(m)] += 1
        if m is None:
            continue

        cpu = max(0.0, float(m.cpu_percent or 0.0))
        cpu_vals.append(cpu)
        if peak_cpu is None or cpu > peak_cpu:
            peak_cpu = round(cpu, 1)
            peak_cpu_host = h.name

        mem_total_bytes += max(0, int(m.mem_total_bytes or 0))
        mem_used_bytes += max(0, int(m.mem_used_bytes or 0))
        disk_total_bytes += max(0, int(m.disk_total_bytes or 0))
        disk_used_bytes += max(0, int(m.disk_used_bytes or 0))

        extra = m.extra_json if isinstance(m.extra_json, dict) else {}

        raw_docker = extra.get("docker")
        if isinstance(raw_docker, dict) and raw_docker.get("running"):
            docker_hosts += 1
            containers_running += _safe_int(raw_docker.get("containers_running"))
            containers_total += _safe_int(raw_docker.get("containers_total"))
            containers_unhealthy += _safe_int(raw_docker.get("containers_unhealthy"))

        raw_proxmox = extra.get("proxmox")
        if isinstance(raw_proxmox, dict) and raw_proxmox.get("available"):
            proxmox_hosts += 1
            guests_running += _safe_int(raw_proxmox.get("qemu_running")) + _safe_int(raw_proxmox.get("lxc_running"))
            guests_total += _safe_int(raw_proxmox.get("qemu_total")) + _safe_int(raw_proxmox.get("lxc_total"))

        raw_ceph = extra.get("ceph")
        if isinstance(raw_ceph, dict) and raw_ceph.get("available"):
            ceph_hosts += 1
            h_state = str(raw_ceph.get("health") or "UNKNOWN").upper()
            if ceph_health is None or _CEPH_HEALTH_RANK.get(h_state, 0) > _CEPH_HEALTH_RANK.get(ceph_health, 0):
                ceph_health = h_state

        raw_hw = extra.get("hardware_storage")
        if isinstance(raw_hw, dict) and raw_hw.get("available"):
            hw_hosts += 1
            hw_state = str(raw_hw.get("health") or "UNKNOWN").upper()
            has_unhealthy_drives = (
                _safe_int(raw_hw.get("logical_drives_unhealthy")) > 0
                or _safe_int(raw_hw.get("physical_drives_unhealthy")) > 0
                or _safe_int(raw_hw.get("smart_disks_unhealthy")) > 0
            )
            if hw_state == "OK" and not has_unhealthy_drives:
                hw_healthy_hosts += 1
            else:
                hw_unhealthy_hosts += 1

    avg_cpu = round(sum(cpu_vals) / len(cpu_vals), 1) if cpu_vals else None
    mem_percent = round((mem_used_bytes / mem_total_bytes) * 100, 1) if mem_total_bytes > 0 else None
    disk_percent = round((disk_used_bytes / disk_total_bytes) * 100, 1) if disk_total_bytes > 0 else None

    # SBOM packages
    if include_sbom_cve:
        sbom_stats = get_sbom_component_stats(db)
        comp_by_host: dict[str, int] = sbom_stats["by_host"]
        scope_counts: dict[str, int] = sbom_stats["by_scope"]
        eco_counter: Counter[str] = Counter(sbom_stats["by_ecosystem"])
    else:
        comp_by_host = {}
        scope_counts = {}
        eco_counter = Counter()

    host_pkg_items = [(hid, host_name_map.get(hid, hid), cnt) for hid, cnt in comp_by_host.items()]

    host_components = scope_counts.get("host", 0)
    container_components = sum(cnt for scope, cnt in scope_counts.items() if scope != "host")
    total_components = sum(comp_by_host.values())

    # Vulnerabilities / CVEs
    if include_sbom_cve:
        cve_stats = get_fleet_cve_stats(db)
        sev_counts: dict[str, int] = cve_stats["sev_counts"]
        vuln_by_host: dict[str, int] = cve_stats["by_host"]
    else:
        sev_counts = {}
        vuln_by_host = {}

    crit_cves = sev_counts.get("CRITICAL", 0)
    high_cves = sev_counts.get("HIGH", 0)
    med_cves = sev_counts.get("MEDIUM", 0)
    low_cves = sev_counts.get("LOW", 0)
    unknown_cves = sev_counts.get("UNKNOWN", 0)
    other_cves = sum(
        cnt for sev, cnt in sev_counts.items() if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    )
    unknown_cves += other_cves
    total_cves = sum(sev_counts.values())
    crit_high_cves = crit_cves + high_cves
    affected_hosts = len(vuln_by_host)

    # Websites
    website_summary = website_service.get_websites_dashboard_summary(db)
    paused_websites = (
        db.query(func.count(WebsiteMonitor.id))
        .filter(WebsiteMonitor.is_enabled.is_(False))
        .scalar()
        or 0
    )
    websites = {
        **website_summary,
        "paused": int(paused_websites),
    }

    # ASM Tickets
    asm_rows = (
        db.query(AsmTicket.status, func.count(AsmTicket.id))
        .group_by(AsmTicket.status)
        .all()
    )
    asm_counts = {str(status): int(cnt) for status, cnt in asm_rows}
    asm_investigating = asm_counts.get("investigating", 0)
    asm_notified = asm_counts.get("notified", 0)
    asm_replied = asm_counts.get("replied", 0)
    asm_resolved = asm_counts.get("resolved", 0)
    asm_open_total = asm_investigating + asm_notified + asm_replied
    asm_total = asm_open_total + asm_resolved

    # OS Package Updates
    os_update_states = db.query(HostOsUpdateState).all()
    ou_checked_hosts = sum(1 for s in os_update_states if s.last_checked_at is not None)
    ou_hosts_with_updates = sum(1 for s in os_update_states if int(s.total_updates or 0) > 0)
    ou_hosts_with_security = sum(1 for s in os_update_states if int(s.security_updates or 0) > 0)
    ou_hosts_reboot = sum(1 for s in os_update_states if bool(s.reboot_required))
    ou_total_pending = sum(int(s.total_updates or 0) for s in os_update_states)
    ou_total_security = sum(int(s.security_updates or 0) for s in os_update_states)

    # Agent Fleet version status
    agent_bins = update_service.list_local_agent_binaries()
    agent_bins_by_arch = {b.arch: b for b in agent_bins}
    built_bins = sum(1 for b in agent_bins if b.exists)
    agent_latest = 0
    agent_outdated = 0
    for h in hosts:
        if h.status != "online":
            continue
        h_arch = update_service.normalize_arch(h.arch) or "amd64"
        h_bin = agent_bins_by_arch.get(h_arch)
        if h_bin and h_bin.exists:
            if h.agent_sha256 and h.agent_sha256 == h_bin.sha256:
                agent_latest += 1
            else:
                agent_outdated += 1
    latest_update_job = db.query(AgentUpdateJob).order_by(AgentUpdateJob.created_at.desc()).first()

    # Charts payloads
    status_items = [
        ("Online", online_hosts, "#22c55e"),
        ("Offline", offline_hosts, "#ef4444"),
        ("Pending", pending_hosts, "#f59e0b"),
    ]
    status_filtered = [(lbl, cnt, col) for lbl, cnt, col in status_items if cnt > 0]
    status_chart = {
        "labels": [x[0] for x in status_filtered],
        "values": [x[1] for x in status_filtered],
        "colors": [x[2] for x in status_filtered],
        "hrefs": [_build_hosts_filter_href([("status", x[0].lower())]) for x in status_filtered],
        "total": total_hosts,
        "center_value": f"{online_rate:.0f}%" if total_hosts else "-",
        "center_label": "Online",
    }

    os_items = _top_n_with_other(list(os_counter.items()), limit=7)
    os_chart = _build_palette_chart(
        os_items,
        center_value=str(len(os_counter)),
        center_label="Distros" if len(os_counter) != 1 else "Distro",
        hrefs=_build_category_hrefs(os_items, "os"),
    )

    arch_items = _top_n_with_other(list(arch_counter.items()), limit=6)
    arch_chart = _build_palette_chart(
        arch_items,
        center_value=str(total_hosts),
        center_label="Hosts" if total_hosts != 1 else "Host",
        hrefs=_build_category_hrefs(arch_items, "arch"),
    )

    cpu_filtered = [
        (key, lbl, cpu_band_counts[key], col)
        for key, lbl, col in CPU_BAND_SPECS
        if cpu_band_counts[key] > 0
    ]
    cpu_chart = {
        "labels": [x[1] for x in cpu_filtered],
        "values": [x[2] for x in cpu_filtered],
        "colors": [x[3] for x in cpu_filtered],
        "hrefs": [_build_hosts_filter_href([("cpu_band", x[0])]) for x in cpu_filtered],
        "total": total_hosts,
        "center_value": f"{avg_cpu:.1f}%" if avg_cpu is not None else "-",
        "center_label": "Avg CPU",
    }

    pkg_by_host_items, pkg_top_host_ids, pkg_has_other = _top_n_hosts_with_other(host_pkg_items, limit=6)
    pkg_by_eco_items = _top_n_with_other(list(eco_counter.items()), limit=6)
    packages_chart = {
        "by_host": _build_palette_chart(
            pkg_by_host_items,
            center_value=f"{total_components:,}",
            center_label="Packages",
            hrefs=_build_host_slice_hrefs(pkg_top_host_ids, pkg_has_other, "sbom"),
        ),
        "by_ecosystem": _build_palette_chart(
            pkg_by_eco_items,
            center_value=f"{total_components:,}",
            center_label="Packages",
            hrefs=_build_category_hrefs(pkg_by_eco_items, "ecosystem"),
        ),
    }

    cve_sev_values = {
        "CRITICAL": crit_cves,
        "HIGH": high_cves,
        "MEDIUM": med_cves,
        "LOW": low_cves,
        "UNKNOWN": unknown_cves,
    }
    cve_sev_filtered = [(lbl, cve_sev_values[lbl], col) for lbl, col in _SEVERITY_SPECS if cve_sev_values[lbl] > 0]
    cve_by_sev_chart = {
        "labels": [x[0] for x in cve_sev_filtered],
        "values": [x[1] for x in cve_sev_filtered],
        "colors": [x[2] for x in cve_sev_filtered],
        "hrefs": [_build_hosts_filter_href([("cve_severity", x[0])]) for x in cve_sev_filtered],
        "total": total_cves,
        "center_value": f"{total_cves:,}",
        "center_label": "CVEs",
    }
    cve_by_host_items, cve_top_host_ids, cve_has_other = _top_n_hosts_with_other(
        [(hid, host_name_map.get(hid, hid), cnt) for hid, cnt in vuln_by_host.items()],
        limit=6,
    )
    cve_by_host_chart = _build_palette_chart(
        cve_by_host_items,
        center_value=f"{total_cves:,}",
        center_label="CVEs",
        hrefs=_build_host_slice_hrefs(cve_top_host_ids, cve_has_other, "cve"),
    )

    # Attention required alerts
    _, attention_counts = evaluate_host_attentions(
        db, hosts, latest_metrics, agent_bins_by_arch, include_cve=include_sbom_cve
    )
    alerts: list[dict[str, str]] = []
    if offline_hosts > 0:
        alerts.append(
            {
                "severity": "critical",
                "title": f"{offline_hosts} Host{'s' if offline_hosts > 1 else ''} Offline",
                "detail": "Check agent connectivity",
                "href": "/hosts?attention=offline",
            }
        )
    if websites["down"] > 0:
        alerts.append(
            {
                "severity": "critical",
                "title": f"{websites['down']} Website{'s' if websites['down'] > 1 else ''} Down",
                "detail": "Endpoint check failing",
                "href": "/websites",
            }
        )
    if hw_unhealthy_hosts > 0:
        alerts.append(
            {
                "severity": "critical",
                "title": f"{hw_unhealthy_hosts} Host{'s' if hw_unhealthy_hosts > 1 else ''} RAID / S.M.A.R.T. Alert",
                "detail": "Hardware disk warning or degraded",
                "href": "/hosts?attention=raid_smart",
            }
        )
    if ceph_health and ceph_health != "HEALTH_OK":
        alerts.append(
            {
                "severity": "critical" if ceph_health == "HEALTH_ERR" else "warning",
                "title": f"Ceph {ceph_health}",
                "detail": f"{ceph_hosts} cluster host(s)",
                "href": "/hosts?attention=ceph",
            }
        )
    if containers_unhealthy > 0:
        alerts.append(
            {
                "severity": "warning",
                "title": f"{containers_unhealthy} Unhealthy Container{'s' if containers_unhealthy > 1 else ''}",
                "detail": "Docker healthcheck failing",
                "href": "/hosts?attention=docker_unhealthy",
            }
        )
    if websites["tls_issues"] > 0:
        alerts.append(
            {
                "severity": "warning",
                "title": f"{websites['tls_issues']} TLS Certificate Issue{'s' if websites['tls_issues'] > 1 else ''}",
                "detail": "Expiring or invalid cert",
                "href": "/websites",
            }
        )
    if websites["degraded"] > 0:
        alerts.append(
            {
                "severity": "warning",
                "title": f"{websites['degraded']} Website{'s' if websites['degraded'] > 1 else ''} Degraded",
                "detail": "Slow or partial errors",
                "href": "/websites",
            }
        )
    if crit_cves > 0:
        crit_hosts_cnt = attention_counts.get("critical_cve", affected_hosts)
        alerts.append(
            {
                "severity": "critical",
                "title": f"{crit_cves} Critical CVE{'s' if crit_cves > 1 else ''}",
                "detail": f"Across {crit_hosts_cnt} host(s)",
                "href": "/hosts?attention=critical_cve",
            }
        )
    if agent_outdated > 0:
        alerts.append(
            {
                "severity": "warning",
                "title": f"{agent_outdated} Outdated Agent{'s' if agent_outdated > 1 else ''}",
                "detail": "Fleet update available",
                "href": "/hosts?attention=outdated_agent",
            }
        )
    if asm_investigating > 0:
        alerts.append(
            {
                "severity": "warning",
                "title": f"{asm_investigating} ASM Ticket{'s' if asm_investigating > 1 else ''} Investigating",
                "detail": "Pending contact / review",
                "href": "/asm",
            }
        )
    if ou_hosts_with_security > 0:
        alerts.append(
            {
                "severity": "warning",
                "title": f"{ou_total_security} Security OS Update{'s' if ou_total_security > 1 else ''}",
                "detail": f"Across {ou_hosts_with_security} host(s)",
                "href": "/hosts?os_updates=security",
            }
        )
    if ou_hosts_reboot > 0:
        alerts.append(
            {
                "severity": "warning",
                "title": f"{ou_hosts_reboot} Host{'s' if ou_hosts_reboot > 1 else ''} Reboot Required",
                "detail": "OS update reboot pending",
                "href": "/hosts?os_updates=reboot",
            }
        )

    now = utcnow()
    result: dict[str, Any] = {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "sbom_cve_loaded": bool(include_sbom_cve),
        "hosts": {
            "total": total_hosts,
            "online": online_hosts,
            "offline": offline_hosts,
            "pending": pending_hosts,
            "online_rate": online_rate,
            "direct": direct_hosts,
            "reverse": reverse_hosts,
            "tunnel_connected": tunnel_connected,
        },
        "resources": {
            "avg_cpu": avg_cpu,
            "peak_cpu": peak_cpu,
            "peak_cpu_host": peak_cpu_host,
            "mem_used_bytes": mem_used_bytes,
            "mem_total_bytes": mem_total_bytes,
            "mem_percent": mem_percent,
            "disk_used_bytes": disk_used_bytes,
            "disk_total_bytes": disk_total_bytes,
            "disk_percent": disk_percent,
            "metrics_hosts": len(cpu_vals),
        },
        "sbom": {
            "total_components": total_components,
            "host_components": host_components,
            "container_components": container_components,
            "hosts_with_sbom": len(comp_by_host),
        },
        "cves": {
            "total": total_cves,
            "critical": crit_cves,
            "high": high_cves,
            "medium": med_cves,
            "low": low_cves,
            "unknown": unknown_cves,
            "crit_high": crit_high_cves,
            "affected_hosts": affected_hosts,
        },
        "websites": websites,
        "asm": {
            "investigating": asm_investigating,
            "notified": asm_notified,
            "replied": asm_replied,
            "resolved": asm_resolved,
            "open_total": asm_open_total,
            "total": asm_total,
        },
        "os_updates": {
            "checked_hosts": ou_checked_hosts,
            "hosts_with_updates": ou_hosts_with_updates,
            "hosts_with_security_updates": ou_hosts_with_security,
            "hosts_reboot_required": ou_hosts_reboot,
            "total_pending_updates": ou_total_pending,
            "total_security_updates": ou_total_security,
        },
        "fleet_health": {
            "agent_latest": agent_latest,
            "agent_outdated": agent_outdated,
            "built_bins": built_bins,
            "total_bins": len(agent_bins),
            "latest_update_job_status": latest_update_job.status if latest_update_job else "",
            "docker_hosts": docker_hosts,
            "containers_running": containers_running,
            "containers_total": containers_total,
            "containers_unhealthy": containers_unhealthy,
            "proxmox_hosts": proxmox_hosts,
            "guests_running": guests_running,
            "guests_total": guests_total,
            "ceph_hosts": ceph_hosts,
            "ceph_health": ceph_health,
            "hw_hosts": hw_hosts,
            "hw_healthy_hosts": hw_healthy_hosts,
            "hw_unhealthy_hosts": hw_unhealthy_hosts,
        },
        "charts": {
            "status": status_chart,
            "os": os_chart,
            "arch": arch_chart,
            "cpu": cpu_chart,
            "packages": packages_chart,
            "cves": {
                "by_severity": cve_by_sev_chart,
                "by_host": cve_by_host_chart,
            },
        },
        "alerts": alerts,
    }

    if include_audits:
        audits = (
            db.query(AuditLog)
            .order_by(AuditLog.id.desc())
            .limit(max(0, min(int(audit_limit), 50)))
            .all()
        )
        result["recent_audits"] = [
            {
                "id": a.id,
                "created_at": a.created_at.strftime("%Y-%m-%d %H:%M:%S") if a.created_at else "",
                "username": a.username or "",
                "action": a.action or "",
                "host_id": a.host_id or "",
                "target": a.target or "",
                "detail": a.detail or "",
            }
            for a in audits
        ]

    if include_sp_hosts:
        def _sp_host_sort_key(h: Host) -> tuple[int, float, str]:
            status_rank = 0 if h.status == "offline" else (1 if h.status != "online" else 2)
            m = latest_metrics.get(h.id)
            cpu = -(m.cpu_percent if (m and m.cpu_percent is not None) else -1.0)
            return (status_rank, cpu, h.name.lower())

        sorted_hosts = sorted(hosts, key=_sp_host_sort_key)
        alert_hosts = [
            {
                "id": h.id,
                "name": h.name,
                "hostname": h.hostname or "",
                "last_connected_ip": h.last_connected_ip or "",
                "status": h.status,
            }
            for h in sorted_hosts
            if h.status != "online"
        ]
        sp_hosts = []
        for h in sorted_hosts[:8]:
            m = latest_metrics.get(h.id)
            cpu_pct = round(float(m.cpu_percent), 1) if (m and m.cpu_percent is not None) else None
            mem_pct = (
                round((m.mem_used_bytes / m.mem_total_bytes) * 100.0, 1)
                if (m and m.mem_total_bytes)
                else None
            )
            sp_hosts.append(
                {
                    "id": h.id,
                    "name": h.name,
                    "hostname": h.hostname or "",
                    "endpoint_url": h.endpoint_url or "",
                    "connection_mode": h.connection_mode or "direct",
                    "last_connected_ip": h.last_connected_ip or "",
                    "status": h.status,
                    "os_name": h.os_name or "",
                    "os_version": h.os_version or "",
                    "arch": h.arch or "",
                    "cpu_percent": cpu_pct,
                    "mem_percent": mem_pct,
                    "cve_count": int(vuln_by_host.get(h.id, 0)) if include_sbom_cve else None,
                }
            )
        result["alert_hosts"] = alert_hosts
        result["sp_hosts"] = sp_hosts

    return result
