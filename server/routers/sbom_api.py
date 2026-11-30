from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from server.agent_client import AgentError
from server.auth import client_ip, record_audit, require_operator, require_viewer
from server.database import get_db
from server.models import Host, HostVulnerability, SbomComponent, SbomSnapshot, User, Vulnerability
from server.poller import collect_host_sbom
from server.services import pki as pki_service
from server.services.osv import scan_host_vulnerabilities
from server.services.sbom import diff_snapshots, export_spdx, ingest_sbom, load_raw_cyclonedx

MAX_SBOM_UPLOAD_BYTES = 32 * 1024 * 1024

router = APIRouter(tags=["sbom"])


@router.post("/api/v1/hosts/{host_id}/sbom/collect")
async def collect_sbom_now(
    host_id: str,
    request: Request,
    scan_cve: bool = Query(default=True),
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    try:
        res = await collect_host_sbom(db, host, run_osv=scan_cve)
    except AgentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        user,
        "sbom.collect",
        host_id=host.id,
        target=host.name,
        detail=f"snapshot={res['snapshot_id']} count={res['component_count']}",
        ip_address=client_ip(request),
    )
    return res


@router.post("/api/v1/hosts/{host_id}/sbom/upload")
async def upload_sbom(
    host_id: str,
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > MAX_SBOM_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="SBOM upload exceeds maximum allowed size (32 MiB)",
            )
        chunks.append(chunk)
    raw_bytes = b"".join(chunks)
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON SBOM file: {exc}") from exc

    snap, _ = ingest_sbom(db, host, doc, source="upload", skip_if_unchanged=False)
    record_audit(
        db,
        user,
        "sbom.upload",
        host_id=host.id,
        target=file.filename or "upload.json",
        detail=f"snapshot={snap.id} count={snap.component_count}",
        ip_address=client_ip(request),
    )
    return {"snapshot_id": snap.id, "format": snap.format, "component_count": snap.component_count}


@router.post("/api/v1/hosts/{host_id}/sbom/scan-cve")
async def scan_host_cve(
    host_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    res = await scan_host_vulnerabilities(db, host)
    record_audit(
        db,
        user,
        "sbom.scan_cve",
        host_id=host.id,
        target=host.name,
        detail=f"matched={res.get('matched_vulns', 0)} status={res.get('status')}",
        ip_address=client_ip(request),
    )
    return res


@router.get("/api/v1/hosts/{host_id}/sbom/snapshots")
def list_snapshots(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    snaps = (
        db.query(SbomSnapshot)
        .filter(SbomSnapshot.host_id == host_id)
        .order_by(SbomSnapshot.id.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": s.id,
            "format": s.format,
            "source": s.source,
            "collected_at": s.collected_at.isoformat() + "Z",
            "component_count": s.component_count,
            "sha256": s.sha256,
        }
        for s in snaps
    ]


@router.get("/api/v1/hosts/{host_id}/sbom/diff")
def get_sbom_diff(
    host_id: str,
    from_id: int = Query(...),
    to_id: int = Query(...),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    sa = db.get(SbomSnapshot, from_id)
    sb = db.get(SbomSnapshot, to_id)
    if not sa or not sb or sa.host_id != host_id or sb.host_id != host_id:
        raise HTTPException(status_code=404, detail="Snapshot not found for host")
    return diff_snapshots(db, from_id, to_id)


@router.get("/api/v1/hosts/{host_id}/sbom/export")
def export_sbom(
    host_id: str,
    format: str = Query(default="cyclonedx", pattern="^(cyclonedx|spdx)$"),
    snapshot_id: int | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    q = db.query(SbomSnapshot).filter(SbomSnapshot.host_id == host_id)
    if snapshot_id is not None:
        snap = q.filter(SbomSnapshot.id == snapshot_id).first()
    else:
        snap = q.order_by(SbomSnapshot.id.desc()).first()
    if not snap:
        raise HTTPException(status_code=404, detail="No SBOM snapshot found")

    if format == "spdx":
        data = export_spdx(db, host, snap)
        ext = "spdx.json"
    else:
        try:
            data = load_raw_cyclonedx(snap)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        ext = "cdx.json"

    safe_name = pki_service.safe_filename(host.name)
    filename = f"{safe_name}-sbom-{snap.id}.{ext}"

    return JSONResponse(
        content=data,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/v1/hosts/{host_id}/sbom/containers")
def list_sbom_containers(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    comp_rows = (
        db.query(
            SbomComponent.container_id,
            SbomComponent.container_name,
            SbomComponent.container_image,
            func.count(SbomComponent.id),
        )
        .filter(
            SbomComponent.host_id == host_id,
            SbomComponent.is_latest.is_(True),
            SbomComponent.scope == "container",
        )
        .group_by(
            SbomComponent.container_id,
            SbomComponent.container_name,
            SbomComponent.container_image,
        )
        .order_by(SbomComponent.container_name.asc(), SbomComponent.container_id.asc())
        .all()
    )

    vuln_rows = (
        db.query(
            SbomComponent.container_id,
            SbomComponent.container_name,
            func.count(HostVulnerability.id),
        )
        .join(HostVulnerability, HostVulnerability.component_id == SbomComponent.id)
        .filter(
            SbomComponent.host_id == host_id,
            SbomComponent.is_latest.is_(True),
            SbomComponent.scope == "container",
        )
        .group_by(SbomComponent.container_id, SbomComponent.container_name)
        .all()
    )
    vuln_map = {(cid, cname): int(cnt) for cid, cname, cnt in vuln_rows}

    return [
        {
            "container_id": cid,
            "container_name": cname,
            "container_image": cimg,
            "component_count": int(cnt),
            "vuln_count": vuln_map.get((cid, cname), 0),
        }
        for cid, cname, cimg, cnt in comp_rows
    ]


@router.get("/api/v1/sbom/search")
def search_sbom_global(
    q: str = "",
    pkg_type: str = "",
    host_id: str = "",
    scope: str = "",
    container: str = "",
    vulnerable_only: bool = False,
    fix_status: str = Query(default="", pattern="^(|fix_available|no_fix)$"),
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    query = (
        db.query(SbomComponent, Host.name)
        .join(Host, Host.id == SbomComponent.host_id)
        .filter(SbomComponent.is_latest.is_(True))
    )
    if host_id:
        query = query.filter(SbomComponent.host_id == host_id)
    if pkg_type:
        query = query.filter(SbomComponent.pkg_type == pkg_type)
    scope_norm = scope.strip().lower()
    if scope_norm in ("host", "container"):
        query = query.filter(SbomComponent.scope == scope_norm)
    container_q = container.strip()
    if container_q:
        clike = f"%{container_q}%"
        query = query.filter(
            (SbomComponent.container_name.ilike(clike))
            | (SbomComponent.container_id.ilike(clike))
            | (SbomComponent.container_image.ilike(clike))
        )
    if q:
        like = f"%{q}%"
        query = query.filter(
            (SbomComponent.name.ilike(like))
            | (SbomComponent.purl.ilike(like))
            | (SbomComponent.version.ilike(like))
        )
    fix_norm = fix_status.strip().lower()
    if fix_norm == "fix_available":
        query = (
            query.join(HostVulnerability, HostVulnerability.component_id == SbomComponent.id)
            .filter(func.trim(HostVulnerability.fixed_version) != "")
            .distinct()
        )
    elif fix_norm == "no_fix":
        query = (
            query.join(HostVulnerability, HostVulnerability.component_id == SbomComponent.id)
            .filter(func.trim(HostVulnerability.fixed_version) == "")
            .distinct()
        )
    elif vulnerable_only:
        query = query.join(HostVulnerability, HostVulnerability.component_id == SbomComponent.id).distinct()

    rows = query.order_by(SbomComponent.name.asc(), Host.name.asc()).limit(limit).all()

    comp_ids = [c.id for c, _ in rows]
    vulns_by_comp: dict[int, list[dict[str, Any]]] = {}
    fix_avail_counts: dict[int, int] = {}
    no_fix_counts: dict[int, int] = {}
    if comp_ids:
        vrows = (
            db.query(HostVulnerability, Vulnerability)
            .join(Vulnerability, Vulnerability.id == HostVulnerability.vulnerability_id)
            .filter(HostVulnerability.component_id.in_(comp_ids))
            .all()
        )
        vrows_sorted = sorted(
            vrows,
            key=lambda row: (
                _VULN_SEV_RANK.get((row[1].severity or "UNKNOWN").upper(), 4),
                row[1].id,
            ),
        )
        for hv, v in vrows_sorted:
            fixed_str = (hv.fixed_version or "").strip()
            is_fix_avail = bool(fixed_str)
            if is_fix_avail:
                fix_avail_counts[hv.component_id] = fix_avail_counts.get(hv.component_id, 0) + 1
            else:
                no_fix_counts[hv.component_id] = no_fix_counts.get(hv.component_id, 0) + 1
            vulns_by_comp.setdefault(hv.component_id, []).append(
                {
                    "id": v.id,
                    "severity": v.severity,
                    "summary": v.summary,
                    "fixed_version": hv.fixed_version,
                    "fix_available": is_fix_avail,
                    "aliases": v.aliases_json,
                }
            )

    return [
        {
            "id": c.id,
            "host_id": c.host_id,
            "host_name": hname,
            "name": c.name,
            "version": c.version,
            "pkg_type": c.pkg_type,
            "ecosystem": c.ecosystem,
            "purl": c.purl,
            "license": c.license,
            "location": c.location,
            "scope": c.scope,
            "container_id": c.container_id,
            "container_name": c.container_name,
            "container_image": c.container_image,
            "source_name": c.source_name,
            "distro_id": c.distro_id,
            "distro_version": c.distro_version,
            "os_managed": bool(c.os_managed),
            "fix_available_vuln_count": fix_avail_counts.get(c.id, 0),
            "no_fix_vuln_count": no_fix_counts.get(c.id, 0),
            "vulnerabilities": vulns_by_comp.get(c.id, []),
        }
        for c, hname in rows
    ]


_VULN_SEV_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "UNKNOWN": 4,
}


@router.get("/api/v1/hosts/{host_id}/vulnerabilities")
def list_host_vulnerabilities(
    host_id: str,
    fix_status: str = Query(default="", pattern="^(|fix_available|no_fix)$"),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    rows_raw = (
        db.query(HostVulnerability, Vulnerability, SbomComponent)
        .join(Vulnerability, Vulnerability.id == HostVulnerability.vulnerability_id)
        .join(SbomComponent, SbomComponent.id == HostVulnerability.component_id)
        .filter(HostVulnerability.host_id == host.id, SbomComponent.is_latest.is_(True))
        .all()
    )
    rows_sorted = sorted(
        rows_raw,
        key=lambda row: (
            _VULN_SEV_RANK.get((row[1].severity or "UNKNOWN").upper(), 4),
            row[1].id,
        ),
    )
    fix_norm = fix_status.strip().lower()
    fix_counts = {"fix_available": 0, "no_fix": 0}
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    items: list[dict[str, Any]] = []
    for hv, v, comp in rows_sorted:
        fixed_str = (hv.fixed_version or "").strip()
        is_fix_avail = bool(fixed_str)
        if is_fix_avail:
            fix_counts["fix_available"] += 1
        else:
            fix_counts["no_fix"] += 1

        if fix_norm == "fix_available" and not is_fix_avail:
            continue
        if fix_norm == "no_fix" and is_fix_avail:
            continue

        sev = (v.severity or "UNKNOWN").upper()
        if sev not in sev_counts:
            sev = "UNKNOWN"
        sev_counts[sev] += 1
        items.append(
            {
                "id": v.id,
                "severity": sev,
                "summary": v.summary or "",
                "fixed_version": hv.fixed_version or "",
                "fix_available": is_fix_avail,
                "component_name": comp.name,
                "component_version": comp.version or "",
                "pkg_type": comp.pkg_type or "",
                "scope": comp.scope or "host",
                "container_name": comp.container_name or "",
                "container_image": comp.container_image or "",
            }
        )
    return {
        "host_id": host.id,
        "total": len(items),
        "fix_counts": fix_counts,
        "sev_counts": sev_counts,
        "items": items,
    }
