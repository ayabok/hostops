from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from server.auth import client_ip, require_admin, require_viewer
from server.database import get_db
from server.models import Host, HostOsUpdateRun, User
from server.schemas import (
    HostOsUpdateApplyRequest,
    HostOsUpdateDetailOut,
    HostOsUpdatePolicyUpdate,
    HostOsUpdateRebootRequest,
    HostOsUpdateRunOut,
    OsUpdateGlobalSettingsOut,
    OsUpdateGlobalSettingsUpdate,
)
from server.services import os_updates as os_update_service

router = APIRouter(tags=["os-updates"])


def _run_to_out(run: HostOsUpdateRun) -> HostOsUpdateRunOut:
    return HostOsUpdateRunOut(
        id=run.id,
        host_id=run.host_id,
        trigger=run.trigger,
        triggered_by=run.triggered_by,
        action=run.action,
        mode=run.mode,
        agent_job_id=run.agent_job_id,
        status=run.status,
        upgraded_count=int(run.upgraded_count or 0),
        upgraded_packages=list(run.upgraded_packages_json or []),
        reboot_required=bool(run.reboot_required),
        reboot_triggered=bool(run.reboot_triggered),
        output_tail=run.output_tail or "",
        error_message=run.error_message or "",
        started_at=run.started_at,
        finished_at=run.finished_at,
    )


@router.get("/api/v1/os-updates/settings", response_model=OsUpdateGlobalSettingsOut)
async def get_os_update_settings(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    return os_update_service.get_global_settings(db)


@router.put("/api/v1/os-updates/settings", response_model=OsUpdateGlobalSettingsOut)
async def update_os_update_settings(
    payload: OsUpdateGlobalSettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    try:
        return os_update_service.save_global_settings(
            db,
            enabled=payload.enabled,
            interval_hours=payload.interval_hours,
            window_start_jst=payload.window_start_jst,
            window_end_jst=payload.window_end_jst,
            concurrency=payload.concurrency,
            user=admin,
            ip_address=client_ip(request),
        )
    except os_update_service.OsUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/hosts/{host_id}/os-updates", response_model=HostOsUpdateDetailOut)
async def get_host_os_updates(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    return os_update_service.build_host_os_update_detail(db, host)


@router.put(
    "/api/v1/hosts/{host_id}/os-updates/policy",
    response_model=HostOsUpdateDetailOut,
)
async def update_host_os_update_policy(
    host_id: str,
    payload: HostOsUpdatePolicyUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    try:
        os_update_service.update_host_policy(
            db,
            host,
            check_enabled=payload.check_enabled,
            auto_apply_mode=payload.auto_apply_mode,
            auto_reboot=payload.auto_reboot,
            exclude_packages=payload.exclude_packages,
            user=admin,
            ip_address=client_ip(request),
        )
    except os_update_service.OsUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return os_update_service.build_host_os_update_detail(db, host)


@router.post(
    "/api/v1/hosts/{host_id}/os-updates/check",
    response_model=HostOsUpdateDetailOut,
)
async def check_host_os_updates_now(
    host_id: str,
    request: Request,
    refresh: bool = Query(default=True),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    try:
        await os_update_service.check_host_os_updates(
            db,
            host,
            refresh=refresh,
            trigger="manual",
            user=admin,
            ip_address=client_ip(request),
            raise_on_error=True,
        )
    except os_update_service.OsUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return os_update_service.build_host_os_update_detail(db, host)


@router.post(
    "/api/v1/hosts/{host_id}/os-updates/apply",
    response_model=HostOsUpdateRunOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def apply_host_os_updates(
    host_id: str,
    payload: HostOsUpdateApplyRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    try:
        run = await os_update_service.start_host_os_update_apply(
            db,
            host,
            mode=payload.mode,
            trigger="manual",
            user=admin,
            ip_address=client_ip(request),
        )
    except os_update_service.OsUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _run_to_out(run)


@router.post(
    "/api/v1/hosts/{host_id}/os-updates/reboot",
    response_model=HostOsUpdateRunOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def reboot_host_for_os_updates(
    host_id: str,
    payload: HostOsUpdateRebootRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    try:
        run = await os_update_service.trigger_host_os_reboot(
            db,
            host,
            trigger="manual",
            user=admin,
            ip_address=client_ip(request),
            delay_sec=payload.delay_sec,
            reason=payload.reason,
        )
    except os_update_service.OsUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _run_to_out(run)
