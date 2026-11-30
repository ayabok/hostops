from __future__ import annotations

import asyncio
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy.orm import Session

from server.agent_client import AgentError, agent_client
from server.auth import record_audit
from server.config import settings
from server.database import SessionLocal
from server.models import AppSetting, Host, HostOsUpdateRun, HostOsUpdateState, User, utcnow
from server.services.osv import scan_host_vulnerabilities
from server.services.sbom import ingest_sbom

logger = logging.getLogger("hostops.os_updates")

JST = timezone(timedelta(hours=9))
AUTO_REBOOT_COOLDOWN_HOURS = 6
STALE_RUN_TIMEOUT_MINUTES = 30
MAX_EXCLUDE_PACKAGES = 200
MAX_PACKAGE_NAME_LEN = 128

_PKG_NAME_RE = re.compile(r"^[a-zA-Z0-9.+:~_-]+$")
_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")

SETTING_ENABLED = "os_update.enabled"
SETTING_INTERVAL_HOURS = "os_update.interval_hours"
SETTING_WINDOW_START_JST = "os_update.window_start_jst"
SETTING_WINDOW_END_JST = "os_update.window_end_jst"
SETTING_CONCURRENCY = "os_update.concurrency"

DEFAULT_ENABLED = True
DEFAULT_INTERVAL_HOURS = 12
DEFAULT_WINDOW_START_JST = ""
DEFAULT_WINDOW_END_JST = ""
DEFAULT_CONCURRENCY = 3


class OsUpdateError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def validate_hhmm(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if not _HHMM_RE.match(val):
        raise OsUpdateError(f"Invalid HH:MM time format: '{raw}' (expected 00:00..23:59)", 400)
    return val


def normalize_exclude_packages(raw_list: list[str] | None) -> list[str]:
    if not raw_list:
        return []
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in raw_list:
        pkg = (item or "").strip()
        if not pkg:
            continue
        if len(pkg) > MAX_PACKAGE_NAME_LEN or pkg.startswith("-") or not _PKG_NAME_RE.match(pkg):
            raise OsUpdateError(f"Invalid package name in exclude_packages: '{item}'", 400)
        if pkg not in seen:
            seen.add(pkg)
            cleaned.append(pkg)
    if len(cleaned) > MAX_EXCLUDE_PACKAGES:
        raise OsUpdateError(f"Too many excluded packages (max {MAX_EXCLUDE_PACKAGES})", 400)
    return cleaned


def _parse_hhmm_minutes(val: str) -> int:
    hh, mm = val.split(":")
    return int(hh) * 60 + int(mm)


def is_within_maintenance_window(now_utc: datetime, start_jst: str, end_jst: str) -> bool:
    s_str = (start_jst or "").strip()
    e_str = (end_jst or "").strip()
    if not s_str and not e_str:
        return True
    if not s_str or not e_str:
        return False
    start_min = _parse_hhmm_minutes(s_str)
    end_min = _parse_hhmm_minutes(e_str)
    if start_min == end_min:
        return True
    if now_utc.tzinfo is None:
        utc_aware = now_utc.replace(tzinfo=timezone.utc)
    else:
        utc_aware = now_utc.astimezone(timezone.utc)
    jst_dt = utc_aware.astimezone(JST)
    cur_min = jst_dt.hour * 60 + jst_dt.minute
    if start_min < end_min:
        return start_min <= cur_min < end_min
    return cur_min >= start_min or cur_min < end_min


def _parse_bool_str(val: str | None, default: bool) -> bool:
    if val is None:
        return default
    norm = val.strip().lower()
    if norm in ("1", "true", "yes", "on"):
        return True
    if norm in ("0", "false", "no", "off"):
        return False
    return default


def _parse_int_str(val: str | None, default: int, min_v: int, max_v: int) -> int:
    if val is None or not val.strip():
        return default
    try:
        parsed = int(val.strip())
    except ValueError:
        return default
    return max(min_v, min(max_v, parsed))


def get_global_settings(db: Session) -> dict[str, Any]:
    keys = (
        SETTING_ENABLED,
        SETTING_INTERVAL_HOURS,
        SETTING_WINDOW_START_JST,
        SETTING_WINDOW_END_JST,
        SETTING_CONCURRENCY,
    )
    rows = {r.key: r for r in db.query(AppSetting).filter(AppSetting.key.in_(keys)).all()}

    enabled = _parse_bool_str(
        rows[SETTING_ENABLED].value_enc if SETTING_ENABLED in rows else None, DEFAULT_ENABLED
    )
    interval_hours = _parse_int_str(
        rows[SETTING_INTERVAL_HOURS].value_enc if SETTING_INTERVAL_HOURS in rows else None,
        DEFAULT_INTERVAL_HOURS,
        1,
        168,
    )
    window_start = (
        rows[SETTING_WINDOW_START_JST].value_enc.strip()
        if SETTING_WINDOW_START_JST in rows
        else DEFAULT_WINDOW_START_JST
    )
    window_end = (
        rows[SETTING_WINDOW_END_JST].value_enc.strip()
        if SETTING_WINDOW_END_JST in rows
        else DEFAULT_WINDOW_END_JST
    )
    concurrency = _parse_int_str(
        rows[SETTING_CONCURRENCY].value_enc if SETTING_CONCURRENCY in rows else None,
        DEFAULT_CONCURRENCY,
        1,
        10,
    )

    updated_at: datetime | None = None
    updated_by = ""
    for row in rows.values():
        if updated_at is None or (row.updated_at and row.updated_at > updated_at):
            updated_at = row.updated_at
            updated_by = row.updated_by

    now = utcnow()
    return {
        "enabled": enabled,
        "interval_hours": interval_hours,
        "window_start_jst": window_start,
        "window_end_jst": window_end,
        "concurrency": concurrency,
        "in_maintenance_window": is_within_maintenance_window(now, window_start, window_end),
        "updated_at": updated_at,
        "updated_by": updated_by,
    }


def _upsert_setting(db: Session, key: str, value: str, *, now: datetime, username: str) -> None:
    row = db.get(AppSetting, key)
    if row is None:
        row = AppSetting(key=key, is_secret=False)
        db.add(row)
    row.value_enc = value
    row.is_secret = False
    row.updated_at = now
    row.updated_by = username


def save_global_settings(
    db: Session,
    *,
    enabled: bool,
    interval_hours: int,
    window_start_jst: str,
    window_end_jst: str,
    concurrency: int,
    user: User,
    ip_address: str = "",
) -> dict[str, Any]:
    start_clean = validate_hhmm(window_start_jst)
    end_clean = validate_hhmm(window_end_jst)
    if bool(start_clean) != bool(end_clean):
        raise OsUpdateError(
            "Maintenance window start and end must both be set or both be empty", 400
        )
    if interval_hours < 1 or interval_hours > 168:
        raise OsUpdateError("interval_hours must be between 1 and 168", 400)
    if concurrency < 1 or concurrency > 10:
        raise OsUpdateError("concurrency must be between 1 and 10", 400)

    now = utcnow()
    uname = user.username
    _upsert_setting(db, SETTING_ENABLED, "true" if enabled else "false", now=now, username=uname)
    _upsert_setting(db, SETTING_INTERVAL_HOURS, str(int(interval_hours)), now=now, username=uname)
    _upsert_setting(db, SETTING_WINDOW_START_JST, start_clean, now=now, username=uname)
    _upsert_setting(db, SETTING_WINDOW_END_JST, end_clean, now=now, username=uname)
    _upsert_setting(db, SETTING_CONCURRENCY, str(int(concurrency)), now=now, username=uname)

    record_audit(
        db,
        user,
        "os_update.settings.update",
        target="global",
        detail=(
            f"enabled={enabled} interval_hours={interval_hours} "
            f"window={start_clean or '-'}-{end_clean or '-'} concurrency={concurrency}"
        ),
        ip_address=ip_address,
    )
    db.commit()
    return get_global_settings(db)


def get_or_create_host_state(db: Session, host_id: str) -> HostOsUpdateState:
    state = db.get(HostOsUpdateState, host_id)
    if state is None:
        state = HostOsUpdateState(host_id=host_id)
        db.add(state)
        db.flush()
    return state


def update_host_policy(
    db: Session,
    host: Host,
    *,
    check_enabled: bool,
    auto_apply_mode: str,
    auto_reboot: bool,
    exclude_packages: list[str],
    user: User,
    ip_address: str = "",
) -> HostOsUpdateState:
    mode = (auto_apply_mode or "").strip().lower()
    if mode not in ("check_only", "security", "all"):
        raise OsUpdateError("auto_apply_mode must be 'check_only', 'security', or 'all'", 400)
    cleaned_excludes = normalize_exclude_packages(exclude_packages)

    state = get_or_create_host_state(db, host.id)
    state.check_enabled = bool(check_enabled)
    state.auto_apply_mode = mode
    state.auto_reboot = bool(auto_reboot)
    state.exclude_packages_json = cleaned_excludes
    state.updated_at = utcnow()

    record_audit(
        db,
        user,
        "os_update.policy.update",
        host_id=host.id,
        target=host.name,
        detail=(
            f"check_enabled={state.check_enabled} auto_apply_mode={mode} "
            f"auto_reboot={state.auto_reboot} excludes={len(cleaned_excludes)}"
        ),
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(state)
    return state


def can_auto_reboot(
    state: HostOsUpdateState, now_utc: datetime, global_cfg: dict[str, Any]
) -> bool:
    if not state.auto_reboot or not state.reboot_required:
        return False
    if not is_within_maintenance_window(
        now_utc,
        global_cfg.get("window_start_jst", ""),
        global_cfg.get("window_end_jst", ""),
    ):
        return False
    if state.last_auto_reboot_at is not None:
        elapsed_hours = (now_utc - state.last_auto_reboot_at).total_seconds() / 3600.0
        if elapsed_hours < AUTO_REBOOT_COOLDOWN_HOURS:
            return False
    return True


def _apply_check_payload_to_state(
    state: HostOsUpdateState, payload: dict[str, Any], *, now: datetime
) -> None:
    supported = bool(payload.get("supported", False))
    pkgs = payload.get("packages")
    if not isinstance(pkgs, list):
        pkgs = []
    norm_pkgs: list[dict[str, Any]] = []
    for p in pkgs:
        if not isinstance(p, dict):
            continue
        norm_pkgs.append(
            {
                "name": str(p.get("name", "")),
                "current_version": str(p.get("current_version", "")),
                "candidate_version": str(p.get("candidate_version", "")),
                "arch": str(p.get("arch", "")),
                "repository": str(p.get("repository", "")),
                "is_security": bool(p.get("is_security", False)),
            }
        )
    reboot_pkgs = payload.get("reboot_packages")
    if not isinstance(reboot_pkgs, list):
        reboot_pkgs = []

    state.supported = supported
    state.package_manager = str(payload.get("package_manager", "") or "")
    state.total_updates = int(payload.get("total_count", len(norm_pkgs)) or 0)
    state.security_updates = int(
        payload.get("security_count", sum(1 for p in norm_pkgs if p["is_security"])) or 0
    )
    state.reboot_required = bool(payload.get("reboot_required", False))
    state.reboot_packages_json = [str(x) for x in reboot_pkgs if str(x).strip()]
    state.packages_json = norm_pkgs
    state.last_checked_at = now
    state.last_check_status = "ok" if supported else "unsupported"
    state.last_check_error = str(payload.get("error", "") or "")[:500]
    state.updated_at = now


async def check_host_os_updates(
    db: Session,
    host: Host,
    *,
    refresh: bool = True,
    trigger: str = "manual",
    user: User | None = None,
    ip_address: str = "",
    raise_on_error: bool = True,
) -> HostOsUpdateState:
    host_id = host.id
    host_name = host.name

    try:
        payload = await agent_client.check_os_updates(host, refresh=refresh)
    except AgentError as exc:
        now = utcnow()
        state = get_or_create_host_state(db, host_id)
        state.last_checked_at = now
        state.last_check_status = "error"
        state.last_check_error = str(exc)[:500]
        state.updated_at = now
        db.commit()
        if raise_on_error:
            raise OsUpdateError(str(exc), status_code=exc.status_code) from exc
        return state

    now = utcnow()
    state = get_or_create_host_state(db, host_id)
    _apply_check_payload_to_state(state, payload, now=now)
    if trigger == "manual" and user is not None:
        record_audit(
            db,
            user,
            "os_update.check",
            host_id=host_id,
            target=host_name,
            detail=(
                f"pm={state.package_manager or '-'} total={state.total_updates} "
                f"security={state.security_updates} reboot={state.reboot_required}"
            ),
            ip_address=ip_address,
        )
    db.commit()
    db.refresh(state)
    return state


async def start_host_os_update_apply(
    db: Session,
    host: Host,
    *,
    mode: str,
    trigger: str = "manual",
    user: User | None = None,
    ip_address: str = "",
) -> HostOsUpdateRun:
    mode_norm = (mode or "").strip().lower()
    if mode_norm not in ("security", "all"):
        raise OsUpdateError("mode must be 'security' or 'all'", 400)

    state = db.get(HostOsUpdateState, host.id)
    existing_running = (
        db.query(HostOsUpdateRun)
        .filter(HostOsUpdateRun.host_id == host.id, HostOsUpdateRun.status == "running")
        .first()
    )
    if existing_running is not None:
        raise OsUpdateError("An OS update job is already running on this host", 409)

    excludes = list(state.exclude_packages_json or []) if state is not None else []
    host_id = host.id
    host_name = host.name

    try:
        job_data = await agent_client.start_os_update_apply(
            host,
            mode=mode_norm,
            exclude_packages=excludes,
        )
    except AgentError as exc:
        raise OsUpdateError(str(exc), status_code=exc.status_code) from exc

    now = utcnow()
    run_id = str(uuid.uuid4())
    agent_job_id = str(job_data.get("job_id", "") or "")
    if not agent_job_id:
        raise OsUpdateError("Agent did not return a valid job_id", 502)

    run = HostOsUpdateRun(
        id=run_id,
        host_id=host_id,
        trigger=trigger,
        triggered_by=user.username if user else "system",
        action="apply",
        mode=mode_norm,
        agent_job_id=agent_job_id,
        status="running",
        started_at=now,
    )
    db.add(run)

    state = get_or_create_host_state(db, host_id)
    state.active_run_id = run_id
    state.updated_at = now

    record_audit(
        db,
        user,
        "os_update.apply.start",
        host_id=host_id,
        target=host_name,
        detail=f"trigger={trigger} mode={mode_norm} run_id={run_id} agent_job_id={agent_job_id}",
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(run)
    return run


async def trigger_host_os_reboot(
    db: Session,
    host: Host,
    *,
    trigger: str = "manual",
    user: User | None = None,
    ip_address: str = "",
    delay_sec: int = 15,
    reason: str = "HostOps scheduled OS update reboot",
) -> HostOsUpdateRun:
    host_id = host.id
    host_name = host.name

    try:
        res = await agent_client.schedule_os_reboot(
            host, delay_sec=delay_sec, reason=reason
        )
    except AgentError as exc:
        raise OsUpdateError(str(exc), status_code=exc.status_code) from exc

    now = utcnow()
    run = HostOsUpdateRun(
        id=str(uuid.uuid4()),
        host_id=host_id,
        trigger=trigger,
        triggered_by=user.username if user else "system",
        action="reboot",
        mode="reboot",
        status="succeeded",
        reboot_required=True,
        reboot_triggered=True,
        output_tail=f"Reboot scheduled (delay={res.get('delay_sec', delay_sec)}s, method={res.get('method', '')})",
        started_at=now,
        finished_at=now,
    )
    db.add(run)

    state = get_or_create_host_state(db, host_id)
    if trigger == "auto":
        state.last_auto_reboot_at = now
    state.updated_at = now

    record_audit(
        db,
        user,
        "os_update.reboot",
        host_id=host_id,
        target=host_name,
        detail=f"trigger={trigger} delay_sec={res.get('delay_sec', delay_sec)} reason={reason[:80]}",
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(run)
    return run


async def evaluate_and_trigger_auto_actions(
    db: Session,
    host: Host,
    state: HostOsUpdateState,
    global_cfg: dict[str, Any],
) -> str | None:
    """Evaluate host auto-apply and auto-reboot policies after a periodic check.

    Returns the action taken ('apply', 'reboot', or None).
    """
    if not state.supported or host.status != "online":
        return None
    if state.active_run_id:
        return None
    now = utcnow()
    if not is_within_maintenance_window(
        now,
        global_cfg.get("window_start_jst", ""),
        global_cfg.get("window_end_jst", ""),
    ):
        return None

    mode = (state.auto_apply_mode or "check_only").lower()
    excludes = set(state.exclude_packages_json or [])
    pkgs = state.packages_json or []

    applicable_sec = sum(
        1 for p in pkgs if p.get("is_security") and p.get("name") not in excludes
    )
    applicable_all = sum(1 for p in pkgs if p.get("name") not in excludes)

    should_apply = (mode == "security" and applicable_sec > 0) or (
        mode == "all" and applicable_all > 0
    )
    if should_apply:
        try:
            await start_host_os_update_apply(db, host, mode=mode, trigger="auto", user=None)
            return "apply"
        except OsUpdateError as exc:
            logger.warning("Auto-apply skipped/failed for host %s: %s", host.id, exc)
            return None

    if can_auto_reboot(state, now, global_cfg):
        try:
            await trigger_host_os_reboot(
                db,
                host,
                trigger="auto",
                user=None,
                delay_sec=15,
                reason="HostOps auto-reboot in maintenance window",
            )
            return "reboot"
        except OsUpdateError as exc:
            logger.warning("Auto-reboot failed for host %s: %s", host.id, exc)
            return None

    return None


def _load_running_runs_sync(
    session_factory: Callable[[], Session] = SessionLocal,
) -> list[tuple[str, str, str, datetime, Host]]:
    with session_factory() as db:
        runs = (
            db.query(HostOsUpdateRun)
            .filter(HostOsUpdateRun.status == "running")
            .all()
        )
        items: list[tuple[str, str, str, datetime, Host]] = []
        for r in runs:
            h = db.get(Host, r.host_id)
            if h is None:
                continue
            db.expunge(h)
            items.append((r.id, r.host_id, r.agent_job_id, r.started_at, h))
        return items


def _mark_run_failed_sync(
    run_id: str,
    host_id: str,
    error_msg: str,
    session_factory: Callable[[], Session] = SessionLocal,
) -> None:
    with session_factory() as db:
        run = db.get(HostOsUpdateRun, run_id)
        if run and run.status == "running":
            now = utcnow()
            run.status = "failed"
            run.error_message = error_msg[:500]
            run.finished_at = now
        state = db.get(HostOsUpdateState, host_id)
        if state and state.active_run_id == run_id:
            state.active_run_id = ""
            state.updated_at = utcnow()
        db.commit()


def _finalize_run_sync(
    run_id: str,
    host_id: str,
    job_payload: dict[str, Any],
    fresh_check_payload: dict[str, Any] | None,
    session_factory: Callable[[], Session] = SessionLocal,
) -> tuple[bool, bool, str, bool]:
    """Persist finished job status. Returns (succeeded, should_refresh_sbom, trigger, auto_reboot_eligible)."""
    with session_factory() as db:
        run = db.get(HostOsUpdateRun, run_id)
        if run is None or run.status != "running":
            return False, False, "", False

        now = utcnow()
        job_status = str(job_payload.get("status", "failed") or "failed")
        if job_status not in ("succeeded", "failed"):
            job_status = "failed"
        upgraded_pkgs = job_payload.get("upgraded_packages")
        if not isinstance(upgraded_pkgs, list):
            upgraded_pkgs = []

        run.status = job_status
        run.upgraded_count = int(job_payload.get("upgraded_count", len(upgraded_pkgs)) or 0)
        run.upgraded_packages_json = [str(p) for p in upgraded_pkgs]
        run.reboot_required = bool(job_payload.get("reboot_required", False))
        run.output_tail = str(job_payload.get("output_tail", "") or "")[-32768:]
        run.error_message = str(job_payload.get("error", "") or "")[:500]
        run.finished_at = now

        state = get_or_create_host_state(db, host_id)
        if state.active_run_id == run_id:
            state.active_run_id = ""
        if job_status == "succeeded":
            state.last_applied_at = now
        if fresh_check_payload is not None:
            _apply_check_payload_to_state(state, fresh_check_payload, now=now)
        else:
            state.reboot_required = run.reboot_required
            state.updated_at = now

        host = db.get(Host, host_id)
        record_audit(
            db,
            None,
            f"os_update.apply.{job_status}",
            host_id=host_id,
            target=host.name if host else host_id,
            detail=(
                f"run_id={run_id} trigger={run.trigger} mode={run.mode} "
                f"upgraded={run.upgraded_count} reboot_required={state.reboot_required}"
            ),
        )

        global_cfg = get_global_settings(db)
        auto_reboot_eligible = (
            job_status == "succeeded"
            and run.trigger == "auto"
            and can_auto_reboot(state, now, global_cfg)
        )
        should_refresh_sbom = job_status == "succeeded" and run.upgraded_count > 0
        trigger = run.trigger
        db.commit()
        return job_status == "succeeded", should_refresh_sbom, trigger, auto_reboot_eligible


def _mark_run_reboot_triggered_sync(
    run_id: str,
    host_id: str,
    delay_sec: int,
    session_factory: Callable[[], Session] = SessionLocal,
) -> None:
    with session_factory() as db:
        now = utcnow()
        run = db.get(HostOsUpdateRun, run_id)
        if run is not None:
            run.reboot_triggered = True
        state = db.get(HostOsUpdateState, host_id)
        if state is not None:
            state.last_auto_reboot_at = now
            state.updated_at = now
        host = db.get(Host, host_id)
        record_audit(
            db,
            None,
            "os_update.reboot",
            host_id=host_id,
            target=host.name if host else host_id,
            detail=f"trigger=auto run_id={run_id} delay_sec={delay_sec}",
        )
        db.commit()


async def poll_running_os_update_runs(
    session_factory: Callable[[], Session] = SessionLocal,
) -> int:
    """Poll active OS update runs on agents and finalize completed ones."""
    items = await asyncio.to_thread(_load_running_runs_sync, session_factory)
    if not items:
        return 0

    completed = 0
    now = utcnow()
    for run_id, host_id, agent_job_id, started_at, host_snap in items:
        if not agent_job_id:
            await asyncio.to_thread(
                _mark_run_failed_sync, run_id, host_id, "Missing agent_job_id", session_factory
            )
            completed += 1
            continue

        try:
            job_payload = await agent_client.get_os_update_job(host_snap, agent_job_id)
        except AgentError as exc:
            if exc.status_code == 404:
                await asyncio.to_thread(
                    _mark_run_failed_sync,
                    run_id,
                    host_id,
                    "Agent job no longer found (agent may have restarted)",
                    session_factory,
                )
                completed += 1
                continue
            if (now - started_at).total_seconds() >= STALE_RUN_TIMEOUT_MINUTES * 60:
                await asyncio.to_thread(
                    _mark_run_failed_sync,
                    run_id,
                    host_id,
                    f"Timed out polling agent job: {exc}",
                    session_factory,
                )
                completed += 1
            continue

        if str(job_payload.get("status", "")) == "running":
            if (now - started_at).total_seconds() >= STALE_RUN_TIMEOUT_MINUTES * 60:
                await asyncio.to_thread(
                    _mark_run_failed_sync,
                    run_id,
                    host_id,
                    f"OS update run exceeded {STALE_RUN_TIMEOUT_MINUTES} minute timeout",
                    session_factory,
                )
                completed += 1
            continue

        fresh_check: dict[str, Any] | None = None
        try:
            fresh_check = await agent_client.check_os_updates(host_snap, refresh=False, timeout=60.0)
        except AgentError as exc:
            logger.debug("Post-apply refresh check failed for host %s: %s", host_id, exc)

        succeeded, should_refresh_sbom, _, auto_reboot_eligible = await asyncio.to_thread(
            _finalize_run_sync, run_id, host_id, job_payload, fresh_check, session_factory
        )
        completed += 1

        if should_refresh_sbom:
            try:
                doc = await agent_client.get_sbom(host_snap, refresh=True)
                with session_factory() as s:
                    h = s.get(Host, host_id)
                    if h is not None:
                        _, changed = ingest_sbom(s, h, doc, source="agent", skip_if_unchanged=True)
                        if changed and settings.osv_enabled:
                            await scan_host_vulnerabilities(s, h)
            except Exception as exc:
                logger.warning("Post-update SBOM refresh failed for %s: %s", host_id, exc)

        if succeeded and auto_reboot_eligible:
            try:
                res = await agent_client.schedule_os_reboot(
                    host_snap,
                    delay_sec=15,
                    reason="HostOps auto-reboot after OS package upgrade",
                )
                delay = int(res.get("delay_sec", 15) or 15)
                await asyncio.to_thread(
                    _mark_run_reboot_triggered_sync, run_id, host_id, delay, session_factory
                )
            except AgentError as exc:
                logger.warning("Auto-reboot failed for host %s: %s", host_id, exc)

    return completed


def _collect_due_os_update_targets_sync(
    now: datetime,
    session_factory: Callable[[], Session] = SessionLocal,
) -> tuple[dict[str, Any], list[str], list[str]]:
    with session_factory() as db:
        global_cfg = get_global_settings(db)
        if not global_cfg["enabled"]:
            return global_cfg, [], []
        interval_sec = int(global_cfg["interval_hours"]) * 3600
        in_window = is_within_maintenance_window(
            now, global_cfg.get("window_start_jst", ""), global_cfg.get("window_end_jst", "")
        )

        hosts = db.query(Host).filter(Host.status == "online").all()
        states = {
            s.host_id: s
            for s in db.query(HostOsUpdateState).all()
        }
        due_check: list[str] = []
        due_action: list[str] = []
        for h in hosts:
            st = states.get(h.id)
            if st is None:
                due_check.append(h.id)
                continue
            if not st.check_enabled or st.active_run_id:
                continue
            if st.last_checked_at is None or (now - st.last_checked_at).total_seconds() >= interval_sec:
                due_check.append(h.id)
                continue
            if in_window and st.supported:
                mode = (st.auto_apply_mode or "check_only").lower()
                excludes = set(st.exclude_packages_json or [])
                pkgs = st.packages_json or []
                has_eligible = (
                    (mode == "security" and any(p.get("is_security") and p.get("name") not in excludes for p in pkgs))
                    or (mode == "all" and any(p.get("name") not in excludes for p in pkgs))
                )
                if has_eligible or can_auto_reboot(st, now, global_cfg):
                    due_action.append(h.id)

        return global_cfg, due_check, due_action


async def poll_due_os_updates(
    session_factory: Callable[[], Session] = SessionLocal,
) -> int:
    """Periodically check online hosts for OS updates and trigger eligible auto actions."""
    now = utcnow()
    global_cfg, due_check, due_action = await asyncio.to_thread(
        _collect_due_os_update_targets_sync, now, session_factory
    )
    if not due_check and not due_action:
        return 0

    concurrency = max(1, min(10, int(global_cfg.get("concurrency", 3) or 3)))
    sem = asyncio.Semaphore(concurrency)

    async def _run_check(hid: str) -> int:
        async with sem:
            with session_factory() as s:
                host = s.get(Host, hid)
                if host is None or host.status != "online":
                    return 0
                state = await check_host_os_updates(
                    s, host, refresh=True, trigger="auto", raise_on_error=False
                )
                if state.last_check_status == "ok":
                    await evaluate_and_trigger_auto_actions(s, host, state, global_cfg)
                return 1

    async def _run_action(hid: str) -> int:
        async with sem:
            with session_factory() as s:
                host = s.get(Host, hid)
                if host is None or host.status != "online":
                    return 0
                state = get_or_create_host_state(s, hid)
                await evaluate_and_trigger_auto_actions(s, host, state, global_cfg)
                return 1

    tasks = [_run_check(hid) for hid in due_check] + [_run_action(hid) for hid in due_action]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    done = 0
    for r in results:
        if isinstance(r, int):
            done += r
        elif isinstance(r, Exception):
            logger.warning("Periodic OS update task failed: %s", r)
    return done


def build_host_os_update_detail(db: Session, host: Host) -> dict[str, Any]:
    state = get_or_create_host_state(db, host.id)
    db.commit()
    runs = (
        db.query(HostOsUpdateRun)
        .filter(HostOsUpdateRun.host_id == host.id)
        .order_by(HostOsUpdateRun.started_at.desc())
        .limit(30)
        .all()
    )
    global_cfg = get_global_settings(db)
    return {
        "host_id": host.id,
        "check_enabled": bool(state.check_enabled),
        "auto_apply_mode": state.auto_apply_mode or "check_only",
        "auto_reboot": bool(state.auto_reboot),
        "exclude_packages": list(state.exclude_packages_json or []),
        "package_manager": state.package_manager or "",
        "supported": bool(state.supported),
        "total_updates": int(state.total_updates or 0),
        "security_updates": int(state.security_updates or 0),
        "reboot_required": bool(state.reboot_required),
        "reboot_packages": list(state.reboot_packages_json or []),
        "packages": list(state.packages_json or []),
        "last_checked_at": state.last_checked_at,
        "last_check_status": state.last_check_status or "",
        "last_check_error": state.last_check_error or "",
        "last_applied_at": state.last_applied_at,
        "last_auto_reboot_at": state.last_auto_reboot_at,
        "active_run_id": state.active_run_id or "",
        "runs": [
            {
                "id": r.id,
                "host_id": r.host_id,
                "trigger": r.trigger,
                "triggered_by": r.triggered_by,
                "action": r.action,
                "mode": r.mode,
                "agent_job_id": r.agent_job_id,
                "status": r.status,
                "upgraded_count": int(r.upgraded_count or 0),
                "upgraded_packages": list(r.upgraded_packages_json or []),
                "reboot_required": bool(r.reboot_required),
                "reboot_triggered": bool(r.reboot_triggered),
                "output_tail": r.output_tail or "",
                "error_message": r.error_message or "",
                "started_at": r.started_at,
                "finished_at": r.finished_at,
            }
            for r in runs
        ],
        "global_settings": global_cfg,
        "in_maintenance_window": bool(global_cfg["in_maintenance_window"]),
    }


def recover_stale_os_update_runs(db: Session) -> int:
    cutoff = utcnow() - timedelta(minutes=STALE_RUN_TIMEOUT_MINUTES)
    stale_runs = (
        db.query(HostOsUpdateRun)
        .filter(HostOsUpdateRun.status == "running", HostOsUpdateRun.started_at < cutoff)
        .all()
    )
    now = utcnow()
    count = 0
    for run in stale_runs:
        run.status = "failed"
        run.error_message = "Interrupted or timed out across server restart"
        run.finished_at = now
        state = db.get(HostOsUpdateState, run.host_id)
        if state and state.active_run_id == run.id:
            state.active_run_id = ""
            state.updated_at = now
        count += 1
    if count:
        db.commit()
    return count


def prune_old_os_update_runs(db: Session, retention_days: int = 90) -> int:
    cutoff = utcnow() - timedelta(days=max(1, retention_days))
    deleted = (
        db.query(HostOsUpdateRun)
        .filter(
            HostOsUpdateRun.status != "running",
            HostOsUpdateRun.started_at < cutoff,
        )
        .delete(synchronize_session=False)
    )
    if deleted:
        db.commit()
    return int(deleted or 0)
