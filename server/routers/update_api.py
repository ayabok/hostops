from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session, joinedload

from server.agent_client import AgentError, agent_client
from server.auth import client_ip, require_admin, require_viewer
from server.database import get_db
from server.models import AgentUpdateJob, Host, User
from server.schemas import (
    AgentBinaryBuildRequest,
    AgentBinaryBuildResultOut,
    AgentBinaryInfoOut,
    AgentUpdateHostResultOut,
    AgentUpdateJobOut,
    BulkAgentUpdateRequest,
)
from server.services import agent_update as update_service

router = APIRouter(tags=["agent-updates"])


def _job_to_out(job: AgentUpdateJob) -> AgentUpdateJobOut:
    return AgentUpdateJobOut(
        id=job.id,
        created_by=job.created_by,
        status=job.status,
        target_version=job.target_version,
        target_sha256=job.target_sha256,
        target_arch=job.target_arch,
        force=job.force,
        apply_config=bool(getattr(job, "apply_config", False)),
        skip_binary=bool(getattr(job, "skip_binary", False)),
        concurrency=job.concurrency,
        total_count=job.total_count,
        success_count=job.success_count,
        failed_count=job.failed_count,
        skipped_count=job.skipped_count,
        created_at=job.created_at,
        finished_at=job.finished_at,
        results=[
            AgentUpdateHostResultOut(
                id=r.id,
                host_id=r.host_id,
                host_name=r.host_name,
                status=r.status,
                previous_version=r.previous_version,
                new_version=r.new_version,
                previous_sha256=r.previous_sha256,
                new_sha256=r.new_sha256,
                message=r.message,
                started_at=r.started_at,
                finished_at=r.finished_at,
            )
            for r in job.results
        ],
    )


@router.get("/api/v1/agent-updates/binary", response_model=AgentBinaryInfoOut)
async def get_agent_binary_info(
    arch: str = Query(default="amd64"),
    _: User = Depends(require_viewer),
):
    try:
        return update_service.get_local_agent_binary_info(arch)
    except update_service.AgentUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/api/v1/agent-updates/binaries", response_model=list[AgentBinaryInfoOut])
async def list_agent_binaries(_: User = Depends(require_viewer)):
    return update_service.list_local_agent_binaries()


@router.post("/api/v1/agent-updates/build", response_model=AgentBinaryBuildResultOut)
async def build_agent_binaries(
    payload: AgentBinaryBuildRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    try:
        built = await update_service.build_agent_binaries(
            db,
            user=admin,
            arches=list(payload.arches),
            version=payload.version,
            ip_address=client_ip(request),
        )
    except update_service.AgentUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return AgentBinaryBuildResultOut(version=payload.version, built=built)


@router.get("/api/v1/hosts/{host_id}/agent-config")
async def get_host_agent_config(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    try:
        return await agent_client.get_agent_config(host)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post(
    "/api/v1/agent-updates/jobs",
    response_model=AgentUpdateJobOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_agent_update_job(
    payload: BulkAgentUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    try:
        job = update_service.start_bulk_update_job(
            db,
            user=admin,
            scope=payload.scope,
            host_ids=payload.host_ids,
            force=payload.force,
            concurrency=payload.concurrency,
            skip_binary=payload.skip_binary,
            sync_host_config=payload.sync_host_config,
            config_override=payload.config_override,
            ip_address=client_ip(request),
        )
    except update_service.AgentUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _job_to_out(job)


@router.get("/api/v1/agent-updates/jobs", response_model=list[AgentUpdateJobOut])
async def list_agent_update_jobs(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    jobs = (
        db.query(AgentUpdateJob)
        .options(joinedload(AgentUpdateJob.results))
        .order_by(AgentUpdateJob.created_at.desc())
        .limit(20)
        .all()
    )
    return [_job_to_out(j) for j in jobs]


@router.get("/api/v1/agent-updates/jobs/{job_id}", response_model=AgentUpdateJobOut)
async def get_agent_update_job(
    job_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    job = (
        db.query(AgentUpdateJob)
        .options(joinedload(AgentUpdateJob.results))
        .filter(AgentUpdateJob.id == job_id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Agent update job not found")
    return _job_to_out(job)
