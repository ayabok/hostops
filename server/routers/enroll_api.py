from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from server.agent_tunnel import tunnel_manager
from server.auth import client_ip, record_audit
from server.config import settings
from server.database import get_db
from server.models import HostEnrollmentToken, utcnow
from server.poller import poll_host_once
from server.schemas import EnrollBundleRequest
from server.services import agent_update as update_service
from server.services import enrollment as enroll_service

router = APIRouter(tags=["enroll"])

_INSTALLER_PATH = Path(__file__).resolve().parent.parent.parent / "deploy" / "install-agent.sh"
_DEFAULT_SERVER_PLACEHOLDER = "__HOSTOPS_DEFAULT_SERVER_URL__"


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="Invalid Authorization header")
    return token.strip()


def _verify_bearer(db: Session, authorization: str | None) -> HostEnrollmentToken:
    raw = _extract_bearer_token(authorization)
    try:
        return enroll_service.verify_enrollment_token(db, raw)
    except enroll_service.EnrollmentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/install-agent.sh")
async def get_installer_script(request: Request):
    if not _INSTALLER_PATH.exists():
        raise HTTPException(status_code=404, detail="Installer script not found")
    script = _INSTALLER_PATH.read_text(encoding="utf-8")
    base_url = enroll_service.build_request_base_url(request)
    script = script.replace(_DEFAULT_SERVER_PLACEHOLDER, base_url)
    return Response(
        content=script,
        media_type="text/x-shellscript; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/api/v1/enroll/binary")
async def download_enroll_binary(
    arch: str = Query(default="amd64"),
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    _verify_bearer(db, authorization)
    try:
        norm_arch = update_service.require_supported_arch(arch)
    except update_service.AgentUpdateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    bin_path = update_service.get_agent_binary_path(norm_arch)
    if not bin_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Agent binary for '{norm_arch}' not built yet (build it from Hosts UI or make build-agent-{norm_arch})",
        )
    return FileResponse(
        path=bin_path,
        filename=bin_path.name,
        media_type="application/octet-stream",
    )


@router.post("/api/v1/enroll/bundle.tar.gz")
async def create_enroll_bundle(
    request: Request,
    payload: EnrollBundleRequest | None = None,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    token_row = _verify_bearer(db, authorization)
    body = payload or EnrollBundleRequest()
    tar_bytes, ca_enabled = enroll_service.build_enrollment_bundle_tar_gz(
        db,
        token_row,
        reported_hostname=body.hostname,
        reported_ips=body.ips,
        server_url_override=enroll_service.resolve_enrollment_request_base_url(request),
    )
    record_audit(
        db,
        None,
        "host.enroll_bootstrap",
        host_id=token_row.host_id,
        target=token_row.host.name,
        detail=f"ca_enabled={ca_enabled} hostname={body.hostname or '-'}",
        ip_address=client_ip(request),
    )
    return Response(
        content=tar_bytes,
        media_type="application/gzip",
        headers={"Content-Disposition": 'attachment; filename="hostops-enroll-bundle.tar.gz"'},
    )


@router.post("/api/v1/enroll/complete")
async def complete_enrollment(
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    token_row = _verify_bearer(db, authorization)
    token_row.used_at = utcnow()
    db.commit()

    host = token_row.host
    if host.connection_mode == "reverse":
        await tunnel_manager.wait_for_connection(host.id, timeout=15.0)
    ok = await poll_host_once(db, host, include_info=True)
    db.refresh(host)
    record_audit(
        db,
        None,
        "host.enroll_complete",
        host_id=host.id,
        target=host.name,
        detail=f"status={host.status} ok={ok}",
        ip_address=client_ip(request),
    )
    return {
        "host_id": host.id,
        "name": host.name,
        "endpoint_url": host.endpoint_url,
        "status": host.status,
        "last_error": host.last_error,
    }
