from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from server.auth import client_ip, decrypt_token, record_audit, require_admin, require_viewer
from server.database import get_db
from server.models import ManagedCertificate, User
from server.schemas import (
    AgentCertIssueRequest,
    CAInitRequest,
    CertificateOut,
    ClientCertIssueRequest,
    PKIStatusOut,
)
from server.services import pki as pki_service

router = APIRouter(tags=["pki"])


def _cert_to_out(cert: ManagedCertificate) -> CertificateOut:
    last_seen_at = (
        cert.host.last_seen_at
        if cert.kind == "agent" and cert.is_active and cert.host is not None
        else None
    )
    return CertificateOut(
        id=cert.id,
        kind=cert.kind,
        name=cert.name,
        host_id=cert.host_id,
        common_name=cert.common_name,
        sans=list(cert.sans_json or []),
        serial_number=cert.serial_number,
        fingerprint_sha256=cert.fingerprint_sha256,
        is_active=cert.is_active,
        not_before=cert.not_before,
        not_after=cert.not_after,
        revoked_at=cert.revoked_at,
        last_seen_at=last_seen_at,
        created_at=cert.created_at,
    )


@router.get("/api/v1/pki/status", response_model=PKIStatusOut)
async def get_pki_status(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    ca = pki_service.get_active_ca(db)
    client = pki_service.get_active_client_cert(db)
    agents = pki_service.list_agent_certs(db)
    return PKIStatusOut(
        ca=_cert_to_out(ca) if ca else None,
        client=_cert_to_out(client) if client else None,
        agent_certs=[_cert_to_out(a) for a in agents],
    )


@router.post("/api/v1/pki/ca/init", response_model=PKIStatusOut)
async def init_ca(
    payload: CAInitRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    try:
        ca, client = pki_service.init_ca(
            db,
            common_name=payload.common_name,
            valid_days=payload.valid_days,
            issue_client=payload.issue_client,
        )
    except pki_service.PKIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        admin,
        "pki.ca_init",
        target=ca.common_name,
        detail=f"fingerprint={ca.fingerprint_sha256[:16]} issue_client={payload.issue_client}",
        ip_address=client_ip(request),
    )
    active_client = client or pki_service.get_active_client_cert(db)
    return PKIStatusOut(
        ca=_cert_to_out(ca),
        client=_cert_to_out(active_client) if active_client else None,
        agent_certs=[_cert_to_out(a) for a in pki_service.list_agent_certs(db)],
    )


@router.post("/api/v1/pki/client/issue", response_model=CertificateOut)
async def issue_client(
    payload: ClientCertIssueRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    try:
        cert = pki_service.issue_client_cert(
            db, common_name=payload.common_name, valid_days=payload.valid_days
        )
    except pki_service.PKIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        admin,
        "pki.client_issue",
        target=cert.common_name,
        detail=f"fingerprint={cert.fingerprint_sha256[:16]}",
        ip_address=client_ip(request),
    )
    return _cert_to_out(cert)


@router.post("/api/v1/pki/agents/issue", response_model=CertificateOut)
async def issue_agent(
    payload: AgentCertIssueRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    try:
        cert = pki_service.issue_agent_cert(
            db,
            name=payload.name,
            common_name=payload.common_name,
            sans=payload.sans,
            host_id=payload.host_id,
            valid_days=payload.valid_days,
        )
    except pki_service.PKIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        admin,
        "pki.agent_issue",
        host_id=cert.host_id or "",
        target=cert.name,
        detail=f"cn={cert.common_name} sans={','.join(cert.sans_json or [])}",
        ip_address=client_ip(request),
    )
    return _cert_to_out(cert)


@router.post("/api/v1/pki/certs/{cert_id}/revoke", response_model=CertificateOut)
async def revoke_cert(
    cert_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    try:
        cert = pki_service.revoke_cert(db, cert_id)
    except pki_service.PKIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        admin,
        "pki.cert_revoke",
        host_id=cert.host_id or "",
        target=cert.name,
        detail=f"kind={cert.kind} id={cert.id}",
        ip_address=client_ip(request),
    )
    return _cert_to_out(cert)


@router.get("/api/v1/pki/ca.crt")
async def download_ca_cert(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    ca = pki_service.get_active_ca(db)
    if not ca:
        raise HTTPException(status_code=404, detail="Root CA not initialized")
    return Response(
        content=ca.cert_pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="ca.crt"'},
    )


@router.get("/api/v1/pki/certs/{cert_id}/cert.pem")
async def download_cert_pem(
    cert_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    cert = db.get(ManagedCertificate, cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")
    fname = f"{pki_service.safe_filename(cert.name)}.crt"
    return Response(
        content=cert.cert_pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/api/v1/pki/certs/{cert_id}/key.pem")
async def download_key_pem(
    cert_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    cert = db.get(ManagedCertificate, cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")
    key_pem = decrypt_token(cert.key_pem_enc)
    record_audit(
        db,
        admin,
        "pki.key_download",
        host_id=cert.host_id or "",
        target=cert.name,
        detail=f"kind={cert.kind} id={cert.id}",
        ip_address=client_ip(request),
    )
    fname = f"{pki_service.safe_filename(cert.name)}.key"
    return Response(
        content=key_pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/api/v1/pki/certs/{cert_id}/bundle.zip")
async def download_agent_bundle(
    cert_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    cert = db.get(ManagedCertificate, cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")
    try:
        zip_bytes = pki_service.build_agent_bundle_zip(db, cert)
    except pki_service.PKIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        admin,
        "pki.bundle_download",
        host_id=cert.host_id or "",
        target=cert.name,
        detail=f"id={cert.id}",
        ip_address=client_ip(request),
    )
    fname = f"hostops-pki-{pki_service.safe_filename(cert.name)}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )
