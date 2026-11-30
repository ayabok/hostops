from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from server.agent_client import AgentError, agent_client
from server.agent_tunnel import tunnel_manager
from server.config import settings
from server.database import SessionLocal, TrafficLogSessionLocal
from server.models import (
    Host,
    HostTrafficRule,
    HostTrafficState,
    HostVulnerability,
    SbomComponent,
    WebsiteMonitor,
)
from server.services import metric_store
from server.services import website_check_store
from server.services.discord_notifier import (
    NotificationEvent,
    dispatch_notification_events,
    evaluate_host_status_transitions,
    prune_old_notification_logs,
)
from server.services.enrollment import has_active_enrollment_token
from server.services.os_updates import (
    poll_due_os_updates,
    poll_running_os_update_runs,
    prune_old_os_update_runs,
)
from server.services.osv import scan_host_vulnerabilities
from server.services.sbom import ingest_sbom, prune_old_sbom_snapshots, prune_orphaned_sbom_dirs
from server.services.traffic_monitor import collect_host_traffic_logs, prune_old_traffic_logs
from server.services.website_monitor import check_website_once

logger = logging.getLogger("hostops.poller")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _optional_non_negative_float(val: object) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
        return float(val)
    return None


def _optional_non_negative_int(val: object) -> int | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
        return int(val)
    return None


async def poll_host_once(db: Session, host: Host, include_info: bool = False) -> bool:
    """Poll telemetry (and optionally info) from a single host."""
    try:
        if include_info or not host.hostname:
            info = await agent_client.get_info(host)
            host.hostname = str(info.get("hostname", host.hostname))
            host.machine_id = str(info.get("machine_id", host.machine_id))
            host.os_name = str(info.get("os_name", host.os_name))
            host.os_version = str(info.get("os_version", host.os_version))
            host.kernel = str(info.get("kernel", host.kernel))
            host.arch = str(info.get("arch", host.arch))
            host.agent_version = str(info.get("agent_version", host.agent_version))
            host.agent_sha256 = str(info.get("binary_sha256", host.agent_sha256))
            host.console_enabled = bool(info.get("console_enabled", host.console_enabled))

        tel = await agent_client.get_telemetry(host)
        collected_at = _utcnow()
        extra = tel.get("extra", {}) if isinstance(tel.get("extra"), dict) else {}
        metric_store.record_metric_sample(
            db,
            host_id=host.id,
            collected_at=collected_at,
            cpu_percent=float(tel.get("cpu_percent", 0.0)),
            load1=float(tel.get("load1", 0.0)),
            load5=float(tel.get("load5", 0.0)),
            load15=float(tel.get("load15", 0.0)),
            mem_total_bytes=int(tel.get("mem_total_bytes", 0)),
            mem_used_bytes=int(tel.get("mem_used_bytes", 0)),
            swap_total_bytes=int(tel.get("swap_total_bytes", 0)),
            swap_used_bytes=int(tel.get("swap_used_bytes", 0)),
            disk_total_bytes=int(tel.get("disk_total_bytes", 0)),
            disk_used_bytes=int(tel.get("disk_used_bytes", 0)),
            disk_read_bps=float(tel.get("disk_read_bps", 0.0)),
            disk_write_bps=float(tel.get("disk_write_bps", 0.0)),
            net_rx_bps=float(tel.get("net_rx_bps", 0.0)),
            net_tx_bps=float(tel.get("net_tx_bps", 0.0)),
            agent_cpu_percent=_optional_non_negative_float(tel.get("agent_cpu_percent")),
            agent_mem_rss_bytes=_optional_non_negative_int(tel.get("agent_mem_rss_bytes")),
            extra_json=extra,
        )
        raw_uptime = tel.get("uptime_sec")
        if isinstance(raw_uptime, (int, float)) and not isinstance(raw_uptime, bool) and raw_uptime >= 0:
            host.uptime_sec = int(raw_uptime)
        prev_status = host.status
        host.set_status("online", changed_at=collected_at)
        host.last_error = ""
        host.last_seen_at = collected_at
        events = evaluate_host_status_transitions(
            db,
            host,
            prev_host_status=prev_status,
            new_host_status="online",
            extra_json=extra,
            observed_at=collected_at,
        )
        db.commit()
        if events:
            await dispatch_notification_events(events)
        return True
    except AgentError as exc:
        now = _utcnow()
        prev_status = host.status
        host.set_status("offline", changed_at=now)
        host.last_error = str(exc)[:500]
        events = evaluate_host_status_transitions(
            db,
            host,
            prev_host_status=prev_status,
            new_host_status="offline",
            last_error=host.last_error,
            observed_at=now,
        )
        db.commit()
        if events:
            await dispatch_notification_events(events)
        return False
    except Exception as exc:
        logger.exception("Unexpected error polling host %s", host.id)
        now = _utcnow()
        prev_status = host.status
        host.set_status("offline", changed_at=now)
        host.last_error = str(exc)[:500]
        events = evaluate_host_status_transitions(
            db,
            host,
            prev_host_status=prev_status,
            new_host_status="offline",
            last_error=host.last_error,
            observed_at=now,
        )
        db.commit()
        if events:
            await dispatch_notification_events(events)
        return False


async def collect_host_sbom(db: Session, host: Host, run_osv: bool = True) -> dict:
    doc = await agent_client.get_sbom(host, refresh=True)
    snap, changed = ingest_sbom(db, host, doc, source="agent", skip_if_unchanged=True)
    osv_res = None
    if run_osv and settings.osv_enabled:
        needs_osv = changed
        if not needs_osv:
            has_stale_vulns = (
                db.query(HostVulnerability.id)
                .join(SbomComponent, SbomComponent.id == HostVulnerability.component_id)
                .filter(
                    HostVulnerability.host_id == host.id,
                    SbomComponent.is_latest.is_(False),
                )
                .first()
                is not None
            )
            if has_stale_vulns:
                needs_osv = True
        if needs_osv:
            osv_res = await scan_host_vulnerabilities(db, host)
    return {"snapshot_id": snap.id, "changed": changed, "component_count": snap.component_count, "osv": osv_res}


def prune_old_metrics(db: Session) -> int:
    return metric_store.prune_old_metrics(db)


def prune_old_website_checks(db: Session) -> int:
    return website_check_store.prune_old_website_checks(db)


def _run_periodic_prune() -> tuple[int, int, int, int, int]:
    with SessionLocal() as db:
        metrics_deleted = prune_old_metrics(db)
        checks_deleted = prune_old_website_checks(db)
        sbom_pruned = prune_old_sbom_snapshots(db)
        orphan_dirs_deleted = prune_orphaned_sbom_dirs(db)
        notif_deleted = prune_old_notification_logs(db)
        os_update_runs_deleted = prune_old_os_update_runs(db)
    with TrafficLogSessionLocal() as log_db:
        traffic_deleted = prune_old_traffic_logs(log_db)
    if (
        sbom_pruned["snapshots_deleted"]
        or orphan_dirs_deleted
        or traffic_deleted
        or notif_deleted
        or os_update_runs_deleted
    ):
        logger.info(
            "Pruned data: sbom_snapshots=%d sbom_components=%d sbom_files=%d orphan_dirs=%d traffic_logs=%d notif_logs=%d os_update_runs=%d",
            sbom_pruned["snapshots_deleted"],
            sbom_pruned["components_deleted"],
            sbom_pruned["files_deleted"],
            orphan_dirs_deleted,
            traffic_deleted,
            notif_deleted,
            os_update_runs_deleted,
        )
    return (
        metrics_deleted,
        checks_deleted,
        sbom_pruned["snapshots_deleted"],
        orphan_dirs_deleted,
        traffic_deleted,
    )


def _collect_due_website_ids_sync(now: datetime) -> list[str]:
    with SessionLocal() as db:
        sites = db.query(WebsiteMonitor).filter(WebsiteMonitor.is_enabled.is_(True)).all()
        return [
            s.id
            for s in sites
            if s.last_checked_at is None
            or (now - s.last_checked_at).total_seconds() >= max(15, s.check_interval_sec)
        ]


async def poll_due_websites(sem: asyncio.Semaphore | None = None) -> int:
    """Poll enabled websites whose check interval has elapsed."""
    web_sem = sem or asyncio.Semaphore(6)
    now = _utcnow()
    site_ids = await asyncio.to_thread(_collect_due_website_ids_sync, now)

    if not site_ids:
        return 0

    async def _check(wid: str) -> int:
        async with web_sem:
            with SessionLocal() as s:
                site = s.get(WebsiteMonitor, wid)
                if not site or not site.is_enabled:
                    return 0
                try:
                    await check_website_once(s, site)
                    return 1
                except Exception as exc:
                    logger.warning("Periodic website check failed for %s: %s", wid, exc)
                    return 0

    results = await asyncio.gather(*(_check(wid) for wid in site_ids))
    return sum(results)


def _collect_due_hosts_sync(now: datetime) -> tuple[list[str], list[NotificationEvent]]:
    with SessionLocal() as db:
        hosts = db.query(Host).all()
        disconnected_changed = False
        disconnect_events: list[NotificationEvent] = []
        host_ids: list[str] = []
        for h in hosts:
            if h.connection_mode == "reverse" and not tunnel_manager.is_connected(h.id):
                if h.status == "online":
                    h.set_status("offline", changed_at=now)
                    h.last_error = "Reverse agent disconnected"
                    disconnected_changed = True
                    disconnect_events.extend(
                        evaluate_host_status_transitions(
                            db,
                            h,
                            prev_host_status="online",
                            new_host_status="offline",
                            last_error=h.last_error,
                            observed_at=now,
                        )
                    )
                continue
            due = (
                h.last_seen_at is None
                or (now - h.last_seen_at).total_seconds() >= max(5, h.poll_interval_sec)
                or h.status == "pending"
            )
            if not due:
                continue
            if (
                h.status == "pending"
                and h.last_seen_at is None
                and has_active_enrollment_token(db, h.id)
            ):
                continue
            host_ids.append(h.id)
        if disconnected_changed:
            db.commit()
        return host_ids, disconnect_events


def _load_host_snapshot_sync(hid: str) -> tuple[Host | None, bool]:
    with SessionLocal() as s:
        h = s.get(Host, hid)
        if h is None:
            return None, False
        needs_info = not bool(h.hostname)
        s.expunge(h)
        return h, needs_info


def _save_poll_success_sync(hid: str, info: dict | None, tel: dict) -> tuple[bool, list[NotificationEvent]]:
    """Persist host info and telemetry metric sample; return (sbom_due, notification_events)."""
    with SessionLocal() as s:
        host = s.get(Host, hid)
        if host is None:
            return False, []
        if info is not None:
            host.hostname = str(info.get("hostname", host.hostname))
            host.machine_id = str(info.get("machine_id", host.machine_id))
            host.os_name = str(info.get("os_name", host.os_name))
            host.os_version = str(info.get("os_version", host.os_version))
            host.kernel = str(info.get("kernel", host.kernel))
            host.arch = str(info.get("arch", host.arch))
            host.agent_version = str(info.get("agent_version", host.agent_version))
            host.agent_sha256 = str(info.get("binary_sha256", host.agent_sha256))
            host.console_enabled = bool(info.get("console_enabled", host.console_enabled))

        collected_at = _utcnow()
        extra = tel.get("extra", {}) if isinstance(tel.get("extra"), dict) else {}
        metric_store.record_metric_sample(
            s,
            host_id=host.id,
            collected_at=collected_at,
            cpu_percent=float(tel.get("cpu_percent", 0.0)),
            load1=float(tel.get("load1", 0.0)),
            load5=float(tel.get("load5", 0.0)),
            load15=float(tel.get("load15", 0.0)),
            mem_total_bytes=int(tel.get("mem_total_bytes", 0)),
            mem_used_bytes=int(tel.get("mem_used_bytes", 0)),
            swap_total_bytes=int(tel.get("swap_total_bytes", 0)),
            swap_used_bytes=int(tel.get("swap_used_bytes", 0)),
            disk_total_bytes=int(tel.get("disk_total_bytes", 0)),
            disk_used_bytes=int(tel.get("disk_used_bytes", 0)),
            disk_read_bps=float(tel.get("disk_read_bps", 0.0)),
            disk_write_bps=float(tel.get("disk_write_bps", 0.0)),
            net_rx_bps=float(tel.get("net_rx_bps", 0.0)),
            net_tx_bps=float(tel.get("net_tx_bps", 0.0)),
            agent_cpu_percent=_optional_non_negative_float(tel.get("agent_cpu_percent")),
            agent_mem_rss_bytes=_optional_non_negative_int(tel.get("agent_mem_rss_bytes")),
            extra_json=extra,
        )
        raw_uptime = tel.get("uptime_sec")
        if isinstance(raw_uptime, (int, float)) and not isinstance(raw_uptime, bool) and raw_uptime >= 0:
            host.uptime_sec = int(raw_uptime)
        prev_status = host.status
        host.set_status("online", changed_at=collected_at)
        host.last_error = ""
        host.last_seen_at = collected_at
        events = evaluate_host_status_transitions(
            s,
            host,
            prev_host_status=prev_status,
            new_host_status="online",
            extra_json=extra,
            observed_at=collected_at,
        )
        s.commit()

        sbom_due = (
            host.last_sbom_at is None
            or (_utcnow() - host.last_sbom_at).total_seconds() >= settings.sbom_interval_hours * 3600
        )
        return sbom_due, events


def _save_poll_error_sync(hid: str, err_msg: str) -> list[NotificationEvent]:
    with SessionLocal() as s:
        host = s.get(Host, hid)
        if host is None:
            return []
        now = _utcnow()
        prev_status = host.status
        host.set_status("offline", changed_at=now)
        host.last_error = err_msg[:500]
        events = evaluate_host_status_transitions(
            s,
            host,
            prev_host_status=prev_status,
            new_host_status="offline",
            last_error=host.last_error,
            observed_at=now,
        )
        s.commit()
        return events


def _ingest_sbom_and_check_osv_sync(hid: str, doc: dict, run_osv: bool) -> bool:
    with SessionLocal() as s:
        host = s.get(Host, hid)
        if host is None:
            return False
        _, changed = ingest_sbom(s, host, doc, source="agent", skip_if_unchanged=True)
        if not (run_osv and settings.osv_enabled):
            return False
        if changed:
            return True
        has_stale_vulns = (
            s.query(HostVulnerability.id)
            .join(SbomComponent, SbomComponent.id == HostVulnerability.component_id)
            .filter(
                HostVulnerability.host_id == host.id,
                SbomComponent.is_latest.is_(False),
            )
            .first()
            is not None
        )
        return has_stale_vulns


def _check_traffic_due_sync(hid: str) -> bool:
    with SessionLocal() as s:
        has_rules = (
            s.query(HostTrafficRule.id)
            .filter(HostTrafficRule.host_id == hid)
            .first()
            is not None
        )
        t_state = s.get(HostTrafficState, hid)
        needs_sync = bool(
            t_state is not None
            and t_state.expected_rules_hash != t_state.agent_rules_hash
        )
        if not (has_rules or needs_sync):
            return False
        return (
            t_state is None
            or t_state.last_collected_at is None
            or (_utcnow() - t_state.last_collected_at).total_seconds()
            >= max(10, settings.traffic_poll_interval_sec)
        )


async def poll_host_detached(
    host_id: str,
    *,
    include_info: bool = False,
    require_reverse: bool = False,
) -> tuple[bool, bool, Host | None]:
    """Poll a host without holding a SQLAlchemy Session open across network/tunnel awaits."""
    host_snap, missing_hostname = await asyncio.to_thread(_load_host_snapshot_sync, host_id)
    if host_snap is None:
        return False, False, None
    if require_reverse and host_snap.connection_mode != "reverse":
        return False, False, None

    info: dict | None = None
    try:
        if include_info or missing_hostname:
            info = await agent_client.get_info(host_snap)
        tel = await agent_client.get_telemetry(host_snap)
    except AgentError as exc:
        events = await asyncio.to_thread(_save_poll_error_sync, host_id, str(exc))
        if events:
            await dispatch_notification_events(events)
        return False, False, host_snap
    except Exception as exc:
        logger.exception("Unexpected error polling host %s", host_id)
        events = await asyncio.to_thread(_save_poll_error_sync, host_id, str(exc))
        if events:
            await dispatch_notification_events(events)
        return False, False, host_snap

    sbom_due, events = await asyncio.to_thread(_save_poll_success_sync, host_id, info, tel)
    if events:
        await dispatch_notification_events(events)
    return True, sbom_due, host_snap


async def background_poller_loop(stop_event: asyncio.Event) -> None:
    """Periodic loop that polls metrics, SBOM, and websites."""
    sem = asyncio.Semaphore(8)
    web_sem = asyncio.Semaphore(6)
    last_prune = _utcnow()
    tick = 0

    while not stop_event.is_set():
        now = _utcnow()
        try:
            host_ids, disconnect_events = await asyncio.to_thread(_collect_due_hosts_sync, now)
            if disconnect_events:
                await dispatch_notification_events(disconnect_events)

            async def _poll(hid: str) -> None:
                async with sem:
                    ok, sbom_due, host_snap = await poll_host_detached(
                        hid, include_info=(tick % 20 == 0)
                    )
                    if not ok or host_snap is None:
                        return

                    if sbom_due:
                        try:
                            doc = await agent_client.get_sbom(host_snap, refresh=True)
                            needs_osv = await asyncio.to_thread(
                                _ingest_sbom_and_check_osv_sync,
                                hid,
                                doc,
                                settings.osv_enabled,
                            )
                            if needs_osv:
                                with SessionLocal() as s:
                                    h = s.get(Host, hid)
                                    if h is not None:
                                        await scan_host_vulnerabilities(s, h)
                        except Exception as exc:
                            logger.warning("Periodic SBOM collection failed for %s: %s", hid, exc)

                    if await asyncio.to_thread(_check_traffic_due_sync, hid):
                        try:
                            with SessionLocal() as s:
                                h = s.get(Host, hid)
                                if h is not None:
                                    with TrafficLogSessionLocal() as log_db:
                                        await collect_host_traffic_logs(s, log_db, h)
                        except Exception as exc:
                            logger.warning(
                                "Periodic traffic log collection failed for %s: %s",
                                hid,
                                exc,
                            )

            if host_ids:
                await asyncio.gather(*(_poll(hid) for hid in host_ids))

            if settings.website_poller_enabled:
                try:
                    await poll_due_websites(web_sem)
                except Exception:
                    logger.exception("Error polling due websites")

            if tick % 3 == 0:
                try:
                    await poll_running_os_update_runs()
                except Exception:
                    logger.exception("Error polling running OS update runs")

            if tick % 12 == 1:
                try:
                    await poll_due_os_updates()
                except Exception:
                    logger.exception("Error polling due OS updates")

            if (now - last_prune).total_seconds() >= 3600:
                await asyncio.to_thread(_run_periodic_prune)
                last_prune = now
        except Exception:
            logger.exception("Error in background poller loop")

        tick += 1
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            pass
