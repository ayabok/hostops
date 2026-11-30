from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from server.agent_tunnel import tunnel_manager
from server.auth import client_ip, record_audit, require_admin, require_operator, require_viewer
from server.config import settings
from server.database import get_db
from server.models import (
    AsmContact,
    AsmIpAsset,
    AsmScanRun,
    AsmTemplate,
    AsmTicket,
    AsmTicketNote,
    User,
    utcnow,
)
from server.schemas import (
    AsmContactBrief,
    AsmContactCreate,
    AsmContactOut,
    AsmContactUpdate,
    AsmIpAssetBulkAssignRequest,
    AsmIpAssetCreate,
    AsmIpAssetOut,
    AsmIpAssetUpdate,
    AsmScanCreateRequest,
    AsmScanRunOut,
    AsmScannerCandidateOut,
    AsmScannerInfoOut,
    AsmTemplateCreate,
    AsmTemplateOut,
    AsmTemplateRenderOut,
    AsmTemplateRenderRequest,
    AsmTemplateUpdate,
    AsmTicketCreate,
    AsmTicketDetailOut,
    AsmTicketListResponse,
    AsmTicketNoteCreate,
    AsmTicketNoteOut,
    AsmTicketOut,
    AsmTicketStatusUpdate,
    AsmTicketSummaryCounts,
    AsmTicketUpdate,
)
from server.services import asm as asm_service

router = APIRouter(tags=["asm"])


def _contact_brief(c: AsmContact | None) -> AsmContactBrief | None:
    if not c:
        return None
    return AsmContactBrief(
        id=c.id,
        name=c.name,
        organization=c.organization,
        contact_method=c.contact_method,
        contact_value=c.contact_value,
    )


def _contact_out(c: AsmContact) -> AsmContactOut:
    ips = [a.ip_address for a in (c.ip_assets or [])]
    return AsmContactOut(
        id=c.id,
        name=c.name,
        organization=c.organization,
        contact_method=c.contact_method,
        contact_value=c.contact_value,
        notes=c.notes,
        ip_count=len(ips),
        ip_addresses=ips,
        created_at=c.created_at,
        updated_at=c.updated_at,
    )


def _scan_out(run: AsmScanRun) -> AsmScanRunOut:
    return AsmScanRunOut(
        id=run.id,
        ip_asset_id=run.ip_asset_id,
        ip_address=run.ip_address,
        scanner_host_id=run.scanner_host_id,
        scanner_host_name=run.scanner_host_name,
        scanner_ip=run.scanner_ip,
        port_specs=list(run.port_specs_json or []),
        status=run.status,
        results=list(run.results_json or []),
        error_message=run.error_message,
        duration_ms=run.duration_ms,
        created_by=run.created_by,
        scanned_at=run.scanned_at,
    )


def _template_out(t: AsmTemplate) -> AsmTemplateOut:
    return AsmTemplateOut(
        id=t.id,
        name=t.name,
        category=t.category,
        subject_template=t.subject_template,
        body_template=t.body_template,
        is_default=t.is_default,
        created_at=t.created_at,
        updated_at=t.updated_at,
    )


def _note_out(n: AsmTicketNote) -> AsmTicketNoteOut:
    return AsmTicketNoteOut(
        id=n.id,
        ticket_id=n.ticket_id,
        note_type=n.note_type,
        content=n.content,
        author=n.author,
        created_at=n.created_at,
    )


def _ticket_out(t: AsmTicket, note_count: int | None = None) -> AsmTicketOut:
    resolved_contact = t.contact or (t.ip_asset.contact if t.ip_asset else None)
    cnt = note_count if note_count is not None else len(t.notes or [])
    return AsmTicketOut(
        id=t.id,
        ticket_key=t.ticket_key,
        ip_asset_id=t.ip_asset_id,
        ip_address=t.ip_address,
        ip_label=t.ip_asset.label if t.ip_asset else "",
        contact_id=t.contact_id,
        contact=_contact_brief(resolved_contact),
        latest_scan_id=t.latest_scan_id,
        title=t.title,
        asm_portal_ref=t.asm_portal_ref,
        finding_summary=t.finding_summary,
        severity=t.severity,
        status=t.status,
        status_label=asm_service.ASM_STATUS_LABELS.get(t.status, t.status),
        last_template_id=t.last_template_id,
        draft_subject=t.draft_subject,
        draft_body=t.draft_body,
        notified_at=t.notified_at,
        replied_at=t.replied_at,
        resolved_at=t.resolved_at,
        note_count=cnt,
        created_by=t.created_by,
        created_at=t.created_at,
        updated_at=t.updated_at,
    )


def _scanner_candidate_out(host: Any, default_id: str | None) -> AsmScannerCandidateOut:
    return AsmScannerCandidateOut(
        id=host.id,
        name=host.name,
        hostname=host.hostname or "",
        ip=host.last_connected_ip or "",
        status=host.status,
        connection_mode=host.connection_mode or "direct",
        tunnel_connected=tunnel_manager.is_connected(host.id) if host.connection_mode == "reverse" else False,
        is_default=(host.id == default_id),
    )


# ---------------------------------------------------------------------------
# Screen 1: Scanner & Port Banner Scan
# ---------------------------------------------------------------------------


@router.get("/api/v1/asm/scanner-info", response_model=AsmScannerInfoOut)
def get_scanner_info(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    default_host, all_hosts = asm_service.list_scanner_candidates(db)
    def_id = default_host.id if default_host else None
    return AsmScannerInfoOut(
        default_scanner=_scanner_candidate_out(default_host, def_id) if default_host else None,
        configured_target=settings.asm_scanner_host,
        scanners=[_scanner_candidate_out(h, def_id) for h in all_hosts],
    )


@router.post("/api/v1/asm/scans", response_model=AsmScanRunOut, status_code=status.HTTP_201_CREATED)
async def create_asm_scan(
    payload: AsmScanCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    try:
        run = await asm_service.execute_banner_scan(
            db,
            ip_address=payload.ip_address,
            raw_port_specs=payload.port_specs,
            scanner_host_id=payload.scanner_host_id,
            timeout_sec=payload.timeout_sec,
            ticket_id=payload.ticket_id,
            actor=user.username,
        )
    except asm_service.AsmServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        user,
        "asm.scan",
        target=run.ip_address,
        detail=f"scanner={run.scanner_ip} ports={','.join(run.port_specs_json or [])} status={run.status}",
        ip_address=client_ip(request),
    )
    return _scan_out(run)


@router.get("/api/v1/asm/scans", response_model=list[AsmScanRunOut])
def list_asm_scans(
    ip_address: str = Query(default="", max_length=64),
    limit: int = Query(default=40, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    q = db.query(AsmScanRun)
    if ip_address.strip():
        q = q.filter(AsmScanRun.ip_address == ip_address.strip())
    runs = q.order_by(AsmScanRun.scanned_at.desc(), AsmScanRun.id.desc()).limit(limit).all()
    return [_scan_out(r) for r in runs]


@router.get("/api/v1/asm/scans/{scan_id}", response_model=AsmScanRunOut)
def get_asm_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    run = db.get(AsmScanRun, scan_id)
    if not run:
        raise HTTPException(status_code=404, detail="Scan run not found")
    return _scan_out(run)


# ---------------------------------------------------------------------------
# Screen 2: Contacts & IP Asset N:1 Assignment
# ---------------------------------------------------------------------------


@router.get("/api/v1/asm/contacts", response_model=list[AsmContactOut])
def list_asm_contacts(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    contacts = (
        db.query(AsmContact)
        .options(joinedload(AsmContact.ip_assets))
        .order_by(AsmContact.name.asc())
        .all()
    )
    return [_contact_out(c) for c in contacts]


@router.post("/api/v1/asm/contacts", response_model=AsmContactOut, status_code=status.HTTP_201_CREATED)
def create_asm_contact(
    payload: AsmContactCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    name = payload.name.strip()
    contact_value = payload.contact_value.strip()
    if not name or not contact_value:
        raise HTTPException(status_code=400, detail="担当者名と連絡先は必須です")

    now = utcnow()
    contact = AsmContact(
        id=uuid.uuid4().hex[:16],
        name=name,
        organization=payload.organization.strip(),
        contact_method=payload.contact_method,
        contact_value=contact_value,
        notes=payload.notes.strip(),
        created_at=now,
        updated_at=now,
    )
    db.add(contact)
    db.commit()
    db.refresh(contact)
    record_audit(
        db,
        user,
        "asm.contact.create",
        target=contact.id,
        detail=f"name={contact.name} method={contact.contact_method}",
        ip_address=client_ip(request),
    )
    return _contact_out(contact)


@router.put("/api/v1/asm/contacts/{contact_id}", response_model=AsmContactOut)
def update_asm_contact(
    contact_id: str,
    payload: AsmContactUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    contact = (
        db.query(AsmContact)
        .options(joinedload(AsmContact.ip_assets))
        .filter(AsmContact.id == contact_id)
        .first()
    )
    if not contact:
        raise HTTPException(status_code=404, detail="Contact not found")

    if payload.name is not None:
        trimmed = payload.name.strip()
        if not trimmed:
            raise HTTPException(status_code=400, detail="担当者名は空にできません")
        contact.name = trimmed
    if payload.organization is not None:
        contact.organization = payload.organization.strip()
    if payload.contact_method is not None:
        contact.contact_method = payload.contact_method
    if payload.contact_value is not None:
        trimmed_val = payload.contact_value.strip()
        if not trimmed_val:
            raise HTTPException(status_code=400, detail="連絡先は空にできません")
        contact.contact_value = trimmed_val
    if payload.notes is not None:
        contact.notes = payload.notes.strip()

    contact.updated_at = utcnow()
    db.commit()
    db.refresh(contact)
    record_audit(
        db,
        user,
        "asm.contact.update",
        target=contact.id,
        detail=f"name={contact.name}",
        ip_address=client_ip(request),
    )
    return _contact_out(contact)


@router.delete("/api/v1/asm/contacts/{contact_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asm_contact(
    contact_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    contact = db.get(AsmContact, contact_id)
    if not contact:
        raise HTTPException(status_code=404, detail="Contact not found")
    name = contact.name
    # Explicitly clear FK references for SQLite compatibility even if cascade pragma varies.
    db.query(AsmIpAsset).filter(AsmIpAsset.contact_id == contact_id).update(
        {AsmIpAsset.contact_id: None}, synchronize_session=False
    )
    db.query(AsmTicket).filter(AsmTicket.contact_id == contact_id).update(
        {AsmTicket.contact_id: None}, synchronize_session=False
    )
    db.delete(contact)
    db.commit()
    record_audit(
        db,
        admin,
        "asm.contact.delete",
        target=contact_id,
        detail=f"name={name}",
        ip_address=client_ip(request),
    )
    return None


@router.get("/api/v1/asm/ip-assets", response_model=list[AsmIpAssetOut])
def list_asm_ip_assets(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    assets = (
        db.query(AsmIpAsset)
        .options(joinedload(AsmIpAsset.contact))
        .order_by(AsmIpAsset.ip_address.asc())
        .all()
    )
    latest_scans: dict[str, tuple[str, datetime]] = {}
    scan_rows = (
        db.query(AsmScanRun.ip_address, AsmScanRun.id, AsmScanRun.scanned_at)
        .order_by(AsmScanRun.scanned_at.desc(), AsmScanRun.id.desc())
        .all()
    )
    for ip_addr, sid, sat in scan_rows:
        if ip_addr not in latest_scans:
            latest_scans[ip_addr] = (sid, sat)

    open_counts = dict(
        db.query(AsmTicket.ip_address, func.count(AsmTicket.id))
        .filter(AsmTicket.status != "resolved")
        .group_by(AsmTicket.ip_address)
        .all()
    )

    out: list[AsmIpAssetOut] = []
    for a in assets:
        scan_pair = latest_scans.get(a.ip_address)
        out.append(
            AsmIpAssetOut(
                id=a.id,
                ip_address=a.ip_address,
                label=a.label,
                contact_id=a.contact_id,
                contact=_contact_brief(a.contact),
                notes=a.notes,
                latest_scan_id=scan_pair[0] if scan_pair else None,
                latest_scan_at=scan_pair[1] if scan_pair else None,
                open_ticket_count=int(open_counts.get(a.ip_address, 0)),
                created_at=a.created_at,
                updated_at=a.updated_at,
            )
        )
    return out


def _ip_asset_out(db: Session, a: AsmIpAsset) -> AsmIpAssetOut:
    latest_scan = (
        db.query(AsmScanRun)
        .filter(AsmScanRun.ip_address == a.ip_address)
        .order_by(AsmScanRun.scanned_at.desc(), AsmScanRun.id.desc())
        .first()
    )
    open_cnt = (
        db.query(func.count(AsmTicket.id))
        .filter(AsmTicket.ip_address == a.ip_address, AsmTicket.status != "resolved")
        .scalar()
        or 0
    )
    return AsmIpAssetOut(
        id=a.id,
        ip_address=a.ip_address,
        label=a.label,
        contact_id=a.contact_id,
        contact=_contact_brief(a.contact),
        notes=a.notes,
        latest_scan_id=latest_scan.id if latest_scan else None,
        latest_scan_at=latest_scan.scanned_at if latest_scan else None,
        open_ticket_count=int(open_cnt),
        created_at=a.created_at,
        updated_at=a.updated_at,
    )


@router.post("/api/v1/asm/ip-assets", response_model=AsmIpAssetOut, status_code=status.HTTP_201_CREATED)
def create_asm_ip_asset(
    payload: AsmIpAssetCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    try:
        norm_ip = asm_service.validate_ip_address(payload.ip_address)
    except asm_service.AsmServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    if db.query(AsmIpAsset).filter(AsmIpAsset.ip_address == norm_ip).first():
        raise HTTPException(status_code=409, detail=f"IPアドレス {norm_ip} はすでに登録されています")

    contact_id = (payload.contact_id or "").strip() or None
    if contact_id and not db.get(AsmContact, contact_id):
        raise HTTPException(status_code=404, detail="指定された担当者が見つかりません")

    now = utcnow()
    asset = AsmIpAsset(
        id=uuid.uuid4().hex[:16],
        ip_address=norm_ip,
        label=payload.label.strip(),
        contact_id=contact_id,
        notes=payload.notes.strip(),
        created_at=now,
        updated_at=now,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    record_audit(
        db,
        user,
        "asm.ip_asset.create",
        target=asset.ip_address,
        detail=f"contact_id={contact_id or ''}",
        ip_address=client_ip(request),
    )
    return _ip_asset_out(db, asset)


@router.put("/api/v1/asm/ip-assets/{asset_id}", response_model=AsmIpAssetOut)
def update_asm_ip_asset(
    asset_id: str,
    payload: AsmIpAssetUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    asset = db.get(AsmIpAsset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="IP asset not found")

    if payload.label is not None:
        asset.label = payload.label.strip()
    if payload.notes is not None:
        asset.notes = payload.notes.strip()
    if "contact_id" in payload.model_fields_set:
        cid = (payload.contact_id or "").strip() or None
        if cid and not db.get(AsmContact, cid):
            raise HTTPException(status_code=404, detail="指定された担当者が見つかりません")
        asset.contact_id = cid

    asset.updated_at = utcnow()
    db.commit()
    db.refresh(asset)
    record_audit(
        db,
        user,
        "asm.ip_asset.update",
        target=asset.ip_address,
        detail=f"contact_id={asset.contact_id or ''}",
        ip_address=client_ip(request),
    )
    return _ip_asset_out(db, asset)


@router.post("/api/v1/asm/ip-assets/bulk-assign")
def bulk_assign_ip_assets(
    payload: AsmIpAssetBulkAssignRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    cid = (payload.contact_id or "").strip() or None
    if cid and not db.get(AsmContact, cid):
        raise HTTPException(status_code=404, detail="指定された担当者が見つかりません")

    now = utcnow()
    updated = (
        db.query(AsmIpAsset)
        .filter(AsmIpAsset.id.in_(payload.asset_ids))
        .update({AsmIpAsset.contact_id: cid, AsmIpAsset.updated_at: now}, synchronize_session=False)
    )
    db.commit()
    record_audit(
        db,
        user,
        "asm.ip_asset.bulk_assign",
        target=cid or "unassigned",
        detail=f"updated={updated}",
        ip_address=client_ip(request),
    )
    return {"updated": int(updated), "contact_id": cid}


@router.delete("/api/v1/asm/ip-assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asm_ip_asset(
    asset_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    asset = db.get(AsmIpAsset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="IP asset not found")
    ip_addr = asset.ip_address
    db.query(AsmScanRun).filter(AsmScanRun.ip_asset_id == asset_id).update(
        {AsmScanRun.ip_asset_id: None}, synchronize_session=False
    )
    db.query(AsmTicket).filter(AsmTicket.ip_asset_id == asset_id).update(
        {AsmTicket.ip_asset_id: None}, synchronize_session=False
    )
    db.delete(asset)
    db.commit()
    record_audit(
        db,
        admin,
        "asm.ip_asset.delete",
        target=ip_addr,
        ip_address=client_ip(request),
    )
    return None


# ---------------------------------------------------------------------------
# Screen 3: Templates & Notification Draft Rendering
# ---------------------------------------------------------------------------


@router.get("/api/v1/asm/templates", response_model=list[AsmTemplateOut])
def list_asm_templates(
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    asm_service.ensure_default_templates(db)
    rows = db.query(AsmTemplate).order_by(AsmTemplate.is_default.desc(), AsmTemplate.name.asc()).all()
    return [_template_out(t) for t in rows]


@router.post("/api/v1/asm/templates", response_model=AsmTemplateOut, status_code=status.HTTP_201_CREATED)
def create_asm_template(
    payload: AsmTemplateCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="テンプレート名は必須です")
    if db.query(AsmTemplate).filter(AsmTemplate.name == name).first():
        raise HTTPException(status_code=409, detail="同名のテンプレートが既に存在します")

    now = utcnow()
    if payload.is_default:
        db.query(AsmTemplate).update({AsmTemplate.is_default: False}, synchronize_session=False)

    tmpl = AsmTemplate(
        id=uuid.uuid4().hex[:16],
        name=name,
        category=(payload.category or "general").strip() or "general",
        subject_template=payload.subject_template.strip(),
        body_template=payload.body_template,
        is_default=payload.is_default,
        created_at=now,
        updated_at=now,
    )
    db.add(tmpl)
    db.commit()
    db.refresh(tmpl)
    record_audit(
        db,
        user,
        "asm.template.create",
        target=tmpl.id,
        detail=f"name={tmpl.name}",
        ip_address=client_ip(request),
    )
    return _template_out(tmpl)


@router.put("/api/v1/asm/templates/{template_id}", response_model=AsmTemplateOut)
def update_asm_template(
    template_id: str,
    payload: AsmTemplateUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    tmpl = db.get(AsmTemplate, template_id)
    if not tmpl:
        raise HTTPException(status_code=404, detail="Template not found")

    if payload.name is not None:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="テンプレート名は空にできません")
        dup = db.query(AsmTemplate).filter(AsmTemplate.name == name, AsmTemplate.id != template_id).first()
        if dup:
            raise HTTPException(status_code=409, detail="同名のテンプレートが既に存在します")
        tmpl.name = name
    if payload.category is not None:
        tmpl.category = payload.category.strip() or "general"
    if payload.subject_template is not None:
        tmpl.subject_template = payload.subject_template.strip()
    if payload.body_template is not None:
        tmpl.body_template = payload.body_template
    if payload.is_default is not None:
        if payload.is_default:
            db.query(AsmTemplate).filter(AsmTemplate.id != template_id).update(
                {AsmTemplate.is_default: False}, synchronize_session=False
            )
        tmpl.is_default = payload.is_default

    tmpl.updated_at = utcnow()
    db.commit()
    db.refresh(tmpl)
    record_audit(
        db,
        user,
        "asm.template.update",
        target=tmpl.id,
        detail=f"name={tmpl.name}",
        ip_address=client_ip(request),
    )
    return _template_out(tmpl)


@router.delete("/api/v1/asm/templates/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asm_template(
    template_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    tmpl = db.get(AsmTemplate, template_id)
    if not tmpl:
        raise HTTPException(status_code=404, detail="Template not found")
    name = tmpl.name
    db.query(AsmTicket).filter(AsmTicket.last_template_id == template_id).update(
        {AsmTicket.last_template_id: None}, synchronize_session=False
    )
    db.delete(tmpl)
    db.commit()
    record_audit(
        db,
        admin,
        "asm.template.delete",
        target=template_id,
        detail=f"name={name}",
        ip_address=client_ip(request),
    )
    return None


@router.post("/api/v1/asm/templates/render", response_model=AsmTemplateRenderOut)
def render_asm_template(
    payload: AsmTemplateRenderRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    subj_tmpl = payload.subject_template
    body_tmpl = payload.body_template
    if payload.template_id:
        tmpl = db.get(AsmTemplate, payload.template_id)
        if not tmpl:
            raise HTTPException(status_code=404, detail="Template not found")
        if subj_tmpl is None:
            subj_tmpl = tmpl.subject_template
        if body_tmpl is None:
            body_tmpl = tmpl.body_template
    if body_tmpl is None:
        raise HTTPException(status_code=400, detail="template_id または body_template を指定してください")

    ticket: AsmTicket | None = db.get(AsmTicket, payload.ticket_id) if payload.ticket_id else None
    ip_addr = (payload.ip_address or (ticket.ip_address if ticket else "") or "").strip()
    asset = db.query(AsmIpAsset).filter(AsmIpAsset.ip_address == ip_addr).first() if ip_addr else None

    contact: AsmContact | None = None
    if payload.contact_id:
        contact = db.get(AsmContact, payload.contact_id)
    elif ticket and ticket.contact_id:
        contact = db.get(AsmContact, ticket.contact_id)
    elif asset and asset.contact_id:
        contact = db.get(AsmContact, asset.contact_id)

    scan: AsmScanRun | None = None
    if payload.scan_id:
        scan = db.get(AsmScanRun, payload.scan_id)
    elif ticket and ticket.latest_scan_id:
        scan = db.get(AsmScanRun, ticket.latest_scan_id)
    elif ip_addr:
        scan = (
            db.query(AsmScanRun)
            .filter(AsmScanRun.ip_address == ip_addr, AsmScanRun.status == "completed")
            .order_by(AsmScanRun.scanned_at.desc(), AsmScanRun.id.desc())
            .first()
        )

    open_csv, scan_summary, ssl_summary = asm_service.build_scan_summary_texts(scan)
    scan_date_str = scan.scanned_at.strftime("%Y-%m-%d %H:%M UTC") if scan else "-"

    context = {
        "ticket_key": ticket.ticket_key if ticket else "(新規)",
        "asm_portal_ref": (
            payload.asm_portal_ref
            if payload.asm_portal_ref is not None
            else (ticket.asm_portal_ref if ticket else "")
        )
        or "-",
        "ip_address": ip_addr or "-",
        "ip_label": (asset.label if asset and asset.label else "-"),
        "finding_summary": (
            payload.finding_summary
            if payload.finding_summary is not None
            else (ticket.finding_summary if ticket else "")
        )
        or "(検知内容を入力してください)",
        "severity": (
            payload.severity
            if payload.severity is not None
            else (ticket.severity if ticket else "medium")
        ).upper(),
        "contact_name": contact.name if contact else "ご担当者",
        "contact_org": contact.organization if contact else "",
        "contact_method": asm_service.ASM_CONTACT_METHOD_LABELS.get(
            contact.contact_method if contact else "", contact.contact_method if contact else "-"
        ),
        "contact_value": contact.contact_value if contact else "-",
        "scan_date": scan_date_str,
        "scanner_ip": (scan.scanner_ip if scan and scan.scanner_ip else settings.asm_scanner_host),
        "open_ports": open_csv,
        "scan_summary": scan_summary,
        "ssl_summary": ssl_summary,
        "today": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }

    subject, body = asm_service.render_template_text(subj_tmpl or "", body_tmpl, context)
    return AsmTemplateRenderOut(subject=subject, body=body, context=context)


# ---------------------------------------------------------------------------
# Screen 4: Tickets, 4-Stage Status Management & Reply Notes
# ---------------------------------------------------------------------------


@router.get("/api/v1/asm/tickets", response_model=AsmTicketListResponse)
def list_asm_tickets(
    status_filter: str = Query(default="", alias="status"),
    q: str = Query(default="", max_length=128),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    all_rows = (
        db.query(AsmTicket)
        .options(
            joinedload(AsmTicket.contact),
            joinedload(AsmTicket.ip_asset).joinedload(AsmIpAsset.contact),
        )
        .order_by(AsmTicket.updated_at.desc(), AsmTicket.created_at.desc())
        .all()
    )

    counts = AsmTicketSummaryCounts(total=len(all_rows))
    for row in all_rows:
        if row.status == "investigating":
            counts.investigating += 1
        elif row.status == "notified":
            counts.notified += 1
        elif row.status == "replied":
            counts.replied += 1
        elif row.status == "resolved":
            counts.resolved += 1

    note_counts = dict(
        db.query(AsmTicketNote.ticket_id, func.count(AsmTicketNote.id))
        .group_by(AsmTicketNote.ticket_id)
        .all()
    )

    kw = q.strip().lower()
    sf = status_filter.strip().lower()
    filtered: list[AsmTicketOut] = []
    for row in all_rows:
        if sf and row.status != sf:
            continue
        if kw:
            resolved_contact = row.contact or (row.ip_asset.contact if row.ip_asset else None)
            haystack = " ".join(
                [
                    row.ticket_key,
                    row.ip_address,
                    row.title,
                    row.asm_portal_ref,
                    row.finding_summary,
                    resolved_contact.name if resolved_contact else "",
                    resolved_contact.organization if resolved_contact else "",
                ]
            ).lower()
            if kw not in haystack:
                continue
        filtered.append(_ticket_out(row, note_count=int(note_counts.get(row.id, 0))))

    return AsmTicketListResponse(summary=counts, items=filtered)


@router.post("/api/v1/asm/tickets", response_model=AsmTicketDetailOut, status_code=status.HTTP_201_CREATED)
def create_asm_ticket(
    payload: AsmTicketCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    try:
        norm_ip = asm_service.validate_ip_address(payload.ip_address)
    except asm_service.AsmServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    title = payload.title.strip()
    if not title:
        raise HTTPException(status_code=400, detail="チケットタイトルは必須です")

    asset = asm_service.get_or_create_ip_asset(db, norm_ip)
    contact_id = (payload.contact_id or "").strip() or asset.contact_id
    if contact_id and not db.get(AsmContact, contact_id):
        raise HTTPException(status_code=404, detail="指定された担当者が見つかりません")

    latest_scan_id = (payload.latest_scan_id or "").strip() or None
    if latest_scan_id:
        if not db.get(AsmScanRun, latest_scan_id):
            raise HTTPException(status_code=404, detail="指定されたスキャン履歴が見つかりません")
    else:
        latest_scan = (
            db.query(AsmScanRun)
            .filter(AsmScanRun.ip_address == norm_ip, AsmScanRun.status == "completed")
            .order_by(AsmScanRun.scanned_at.desc(), AsmScanRun.id.desc())
            .first()
        )
        if latest_scan:
            latest_scan_id = latest_scan.id

    now = utcnow()
    ticket = AsmTicket(
        id=uuid.uuid4().hex[:16],
        ticket_key=asm_service.next_ticket_key(db),
        ip_asset_id=asset.id,
        ip_address=norm_ip,
        contact_id=contact_id,
        latest_scan_id=latest_scan_id,
        title=title,
        asm_portal_ref=payload.asm_portal_ref.strip(),
        finding_summary=payload.finding_summary.strip(),
        severity=payload.severity,
        status=payload.status,
        notified_at=now if payload.status == "notified" else None,
        replied_at=now if payload.status == "replied" else None,
        resolved_at=now if payload.status == "resolved" else None,
        created_by=user.username,
        created_at=now,
        updated_at=now,
    )
    db.add(ticket)
    db.flush()

    init_note = payload.initial_note.strip()
    status_lbl = asm_service.ASM_STATUS_LABELS.get(ticket.status, ticket.status)
    db.add(
        AsmTicketNote(
            ticket_id=ticket.id,
            note_type="status_change",
            content=f"チケット起票 ({status_lbl})" + (f": {init_note}" if init_note else ""),
            author=user.username,
            created_at=now,
        )
    )
    db.commit()
    record_audit(
        db,
        user,
        "asm.ticket.create",
        target=ticket.ticket_key,
        detail=f"ip={norm_ip} status={ticket.status}",
        ip_address=client_ip(request),
    )
    return get_asm_ticket_detail(ticket.id, db=db)


@router.get("/api/v1/asm/tickets/{ticket_id}", response_model=AsmTicketDetailOut)
def get_asm_ticket_detail(
    ticket_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    ticket = (
        db.query(AsmTicket)
        .options(
            joinedload(AsmTicket.contact),
            joinedload(AsmTicket.ip_asset).joinedload(AsmIpAsset.contact),
            joinedload(AsmTicket.latest_scan),
            joinedload(AsmTicket.notes),
        )
        .filter(AsmTicket.id == ticket_id)
        .first()
    )
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    base = _ticket_out(ticket)
    return AsmTicketDetailOut(
        **base.model_dump(),
        latest_scan=_scan_out(ticket.latest_scan) if ticket.latest_scan else None,
        notes=[_note_out(n) for n in (ticket.notes or [])],
    )


@router.put("/api/v1/asm/tickets/{ticket_id}", response_model=AsmTicketDetailOut)
def update_asm_ticket(
    ticket_id: str,
    payload: AsmTicketUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    ticket = db.get(AsmTicket, ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    if payload.title is not None:
        title = payload.title.strip()
        if not title:
            raise HTTPException(status_code=400, detail="タイトルは空にできません")
        ticket.title = title
    if payload.asm_portal_ref is not None:
        ticket.asm_portal_ref = payload.asm_portal_ref.strip()
    if payload.finding_summary is not None:
        ticket.finding_summary = payload.finding_summary.strip()
    if payload.severity is not None:
        ticket.severity = payload.severity
    if "contact_id" in payload.model_fields_set:
        cid = (payload.contact_id or "").strip() or None
        if cid and not db.get(AsmContact, cid):
            raise HTTPException(status_code=404, detail="指定された担当者が見つかりません")
        ticket.contact_id = cid
    if "latest_scan_id" in payload.model_fields_set:
        sid = (payload.latest_scan_id or "").strip() or None
        if sid and not db.get(AsmScanRun, sid):
            raise HTTPException(status_code=404, detail="指定されたスキャン履歴が見つかりません")
        ticket.latest_scan_id = sid
    if "last_template_id" in payload.model_fields_set:
        tid = (payload.last_template_id or "").strip() or None
        if tid and not db.get(AsmTemplate, tid):
            raise HTTPException(status_code=404, detail="指定されたテンプレートが見つかりません")
        ticket.last_template_id = tid
    if payload.draft_subject is not None:
        ticket.draft_subject = payload.draft_subject
    if payload.draft_body is not None:
        ticket.draft_body = payload.draft_body

    ticket.updated_at = utcnow()
    db.commit()
    record_audit(
        db,
        user,
        "asm.ticket.update",
        target=ticket.ticket_key,
        ip_address=client_ip(request),
    )
    return get_asm_ticket_detail(ticket.id, db=db)


@router.post("/api/v1/asm/tickets/{ticket_id}/status", response_model=AsmTicketDetailOut)
def update_asm_ticket_status(
    ticket_id: str,
    payload: AsmTicketStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    ticket = db.get(AsmTicket, ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    old_status = ticket.status
    try:
        asm_service.transition_ticket_status(
            db,
            ticket,
            new_status=payload.status,
            actor=user.username,
            note_content=payload.note_content,
            note_type=payload.note_type,
        )
    except asm_service.AsmServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    db.commit()
    record_audit(
        db,
        user,
        "asm.ticket.status",
        target=ticket.ticket_key,
        detail=f"{old_status}->{ticket.status}",
        ip_address=client_ip(request),
    )
    return get_asm_ticket_detail(ticket.id, db=db)


@router.post("/api/v1/asm/tickets/{ticket_id}/notes", response_model=AsmTicketDetailOut, status_code=status.HTTP_201_CREATED)
def add_asm_ticket_note(
    ticket_id: str,
    payload: AsmTicketNoteCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    ticket = db.get(AsmTicket, ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="メモ内容は必須です")

    now = utcnow()
    if payload.update_status_replied and ticket.status in ("investigating", "notified"):
        asm_service.transition_ticket_status(
            db,
            ticket,
            new_status="replied",
            actor=user.username,
            note_content=content,
            note_type=payload.note_type,
        )
    else:
        db.add(
            AsmTicketNote(
                ticket_id=ticket.id,
                note_type=payload.note_type,
                content=content,
                author=user.username,
                created_at=now,
            )
        )
        ticket.updated_at = now

    db.commit()
    record_audit(
        db,
        user,
        "asm.ticket.note",
        target=ticket.ticket_key,
        detail=f"type={payload.note_type} status={ticket.status}",
        ip_address=client_ip(request),
    )
    return get_asm_ticket_detail(ticket.id, db=db)


@router.delete("/api/v1/asm/tickets/{ticket_id}/notes/{note_id}", response_model=AsmTicketDetailOut)
def delete_asm_ticket_note(
    ticket_id: str,
    note_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    note = (
        db.query(AsmTicketNote)
        .filter(AsmTicketNote.id == note_id, AsmTicketNote.ticket_id == ticket_id)
        .first()
    )
    if not note:
        raise HTTPException(status_code=404, detail="Ticket note not found")
    ticket = db.get(AsmTicket, ticket_id)
    db.delete(note)
    if ticket:
        ticket.updated_at = utcnow()
    db.commit()
    record_audit(
        db,
        admin,
        "asm.ticket.note.delete",
        target=ticket.ticket_key if ticket else ticket_id,
        detail=f"note_id={note_id}",
        ip_address=client_ip(request),
    )
    return get_asm_ticket_detail(ticket_id, db=db)


@router.delete("/api/v1/asm/tickets/{ticket_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asm_ticket(
    ticket_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    ticket = db.get(AsmTicket, ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")
    key = ticket.ticket_key
    db.delete(ticket)
    db.commit()
    record_audit(
        db,
        admin,
        "asm.ticket.delete",
        target=key,
        ip_address=client_ip(request),
    )
    return None
