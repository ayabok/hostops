from __future__ import annotations

import gzip
import hashlib
import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from sqlalchemy.orm import Session

from server.config import settings
from server.models import Host, HostVulnerability, SbomComponent, SbomSnapshot

logger = logging.getLogger("hostops.sbom")

MAX_RAW_SBOM_BYTES = 64 * 1024 * 1024


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


_RPM_DISTRO_ECOSYSTEM = {
    "rocky": "Rocky Linux",
    "almalinux": "AlmaLinux",
    "alma": "AlmaLinux",
    "centos": "CentOS",
    "fedora": "Fedora",
    "ol": "Oracle Linux",
    "oracle": "Oracle Linux",
    "opensuse": "openSUSE",
    "opensuse-leap": "openSUSE",
    "opensuse-tumbleweed": "openSUSE",
    "sles": "SUSE",
}


def _comp_props(comp: dict[str, Any]) -> dict[str, str]:
    return {
        str(p.get("name")): str(p.get("value", ""))
        for p in comp.get("properties", [])
        if isinstance(p, dict) and p.get("name")
    }


def _infer_pkg_type_and_ecosystem(comp: dict[str, Any]) -> tuple[str, str]:
    props = _comp_props(comp)
    prop_eco = props.get("hostops:ecosystem", "").strip()
    purl = (comp.get("purl") or "").lower()
    if purl.startswith("pkg:deb/"):
        if prop_eco:
            return "deb", prop_eco[:32]
        return "deb", "Debian" if "debian" in purl else "Ubuntu"
    if purl.startswith("pkg:rpm/"):
        if prop_eco:
            return "rpm", prop_eco[:32]
        ns = purl[len("pkg:rpm/") :].split("/", 1)[0]
        return "rpm", _RPM_DISTRO_ECOSYSTEM.get(ns, "RedHat")[:32]
    if purl.startswith("pkg:apk/"):
        return "apk", (prop_eco or "Alpine")[:32]
    if purl.startswith("pkg:pypi/"):
        return "pypi", "PyPI"
    if purl.startswith("pkg:npm/"):
        return "npm", "npm"
    if purl.startswith("pkg:golang/"):
        return "golang", "Go"
    if purl.startswith("pkg:cargo/"):
        return "cargo", "crates.io"

    pkg_type = props.get("hostops:pkg_type", comp.get("type", "library"))
    return str(pkg_type)[:32], str(prop_eco)[:32]


def _extract_location(comp: dict[str, Any]) -> str:
    for prop in comp.get("properties", []):
        if isinstance(prop, dict) and prop.get("name") == "hostops:location":
            return str(prop.get("value", ""))[:512]
    return ""


def _extract_container_meta(comp: dict[str, Any]) -> tuple[str, str, str, str]:
    props = _comp_props(comp)
    raw_scope = props.get("hostops:scope", "").strip().lower()
    container_id = props.get("hostops:container_id", "").strip()[:64]
    container_name = props.get("hostops:container_name", "").strip()[:128]
    container_image = props.get("hostops:container_image", "").strip()[:256]
    if raw_scope == "container" or container_id or container_name:
        scope = "container"
    else:
        scope = "host"
    return scope, container_id, container_name, container_image


def _parse_distro_from_purl(purl: str) -> tuple[str, str]:
    if not purl or not purl.lower().startswith(("pkg:deb/", "pkg:rpm/", "pkg:apk/")):
        return "", ""
    parts = urlsplit(purl)
    qs = parse_qs(parts.query)
    distro_vals = qs.get("distro") or []
    distro_id = ""
    distro_ver = ""
    if distro_vals:
        raw_distro = unquote(distro_vals[0]).strip().lower()
        if "-" in raw_distro:
            d_id, d_ver = raw_distro.rsplit("-", 1)
            distro_id = d_id.strip()
            distro_ver = d_ver.strip()
        else:
            distro_id = raw_distro
    if not distro_id:
        # pkg:<type>/<namespace>/<name>@<ver>
        path_parts = parts.path.split("/")
        if len(path_parts) >= 2:
            distro_id = unquote(path_parts[1]).strip().lower()
    return distro_id[:32], distro_ver[:32]


def _extract_backport_meta(comp: dict[str, Any]) -> tuple[str, str, str, str, bool]:
    props = _comp_props(comp)
    source_name = props.get("hostops:source_pkg", "").strip()[:256]
    source_version = props.get("hostops:source_version", "").strip()[:128]
    distro_id = props.get("hostops:distro_id", "").strip().lower()[:32]
    distro_version = props.get("hostops:distro_version", "").strip()[:32]
    os_managed_raw = props.get("hostops:os_managed", "").strip().lower()
    os_managed = os_managed_raw in ("true", "1", "yes")

    if not distro_id or not distro_version:
        p_id, p_ver = _parse_distro_from_purl(str(comp.get("purl", "")).strip())
        if not distro_id and p_id:
            distro_id = p_id
        if not distro_version and p_ver:
            distro_version = p_ver

    return source_name, source_version, distro_id, distro_version, os_managed


def _extract_license(comp: dict[str, Any]) -> str:
    licenses = comp.get("licenses") or []
    names: list[str] = []
    for item in licenses:
        if not isinstance(item, dict):
            continue
        lic = item.get("license")
        if isinstance(lic, dict):
            val = lic.get("id") or lic.get("name")
            if val:
                names.append(str(val))
        elif item.get("expression"):
            names.append(str(item["expression"]))
    return ", ".join(names)[:128]


def _normalize_spdx_to_cyclonedx(spdx_doc: dict[str, Any]) -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    for pkg in spdx_doc.get("packages", []):
        if not isinstance(pkg, dict):
            continue
        purl = ""
        for ref in pkg.get("externalRefs", []):
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                purl = str(ref.get("referenceLocator", ""))
                break
        lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or ""
        licenses = [{"license": {"id": lic}}] if lic and lic not in ("NOASSERTION", "NONE") else []
        components.append(
            {
                "type": "library",
                "name": str(pkg.get("name", "unknown")),
                "version": str(pkg.get("versionInfo", "")),
                "purl": purl,
                "licenses": licenses,
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"name": "hostops-spdx-importer"}],
        },
        "components": components,
    }


def parse_sbom_payload(raw_doc: dict[str, Any]) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    """Normalize CycloneDX or SPDX JSON into CycloneDX dict + parsed component dicts."""
    if "spdxVersion" in raw_doc or "packages" in raw_doc and "bomFormat" not in raw_doc:
        cdx = _normalize_spdx_to_cyclonedx(raw_doc)
        fmt = "spdx-converted"
    else:
        cdx = raw_doc
        fmt = "cyclonedx"

    comps: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str, str]] = set()
    for comp in cdx.get("components", []):
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name", "")).strip()
        if not name:
            continue
        version = str(comp.get("version", "")).strip()
        purl = str(comp.get("purl", "")).strip()
        pkg_type, ecosystem = _infer_pkg_type_and_ecosystem(comp)
        location = _extract_location(comp)
        license_str = _extract_license(comp)
        scope, container_id, container_name, container_image = _extract_container_meta(comp)
        source_name, source_version, distro_id, distro_version, os_managed = _extract_backport_meta(comp)
        key = (scope, container_id, pkg_type, name, version, location)
        if key in seen:
            continue
        seen.add(key)
        comps.append(
            {
                "purl": purl[:512],
                "name": name[:256],
                "version": version[:128],
                "pkg_type": pkg_type,
                "ecosystem": ecosystem,
                "license": license_str,
                "location": location,
                "scope": scope,
                "container_id": container_id,
                "container_name": container_name,
                "container_image": container_image,
                "source_name": source_name,
                "source_version": source_version,
                "distro_id": distro_id,
                "distro_version": distro_version,
                "os_managed": os_managed,
            }
        )
    return fmt, cdx, comps


def compute_components_digest(components: list[dict[str, Any]]) -> str:
    """Compute a deterministic SHA-256 digest over normalized SBOM components."""
    canonical_items = sorted(
        (
            c["scope"],
            c["container_id"],
            c["container_name"],
            c["container_image"],
            c["pkg_type"],
            c["ecosystem"],
            c["name"],
            c["version"],
            c["purl"],
            c["license"],
            c["location"],
            c["source_name"],
            c["source_version"],
            c["distro_id"],
            c["distro_version"],
            bool(c["os_managed"]),
        )
        for c in components
    )
    canonical_bytes = json.dumps(
        canonical_items, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def ingest_sbom(
    db: Session,
    host: Host,
    raw_doc: dict[str, Any],
    source: str = "agent",
    skip_if_unchanged: bool = False,
) -> tuple[SbomSnapshot, bool]:
    fmt, cdx_doc, components = parse_sbom_payload(raw_doc)
    digest = compute_components_digest(components)

    latest_snap = (
        db.query(SbomSnapshot)
        .filter(SbomSnapshot.host_id == host.id)
        .order_by(SbomSnapshot.id.desc())
        .first()
    )
    if skip_if_unchanged and latest_snap and latest_snap.sha256 == digest:
        host.last_sbom_at = _utcnow()
        db.commit()
        return latest_snap, False

    # Mark previous latest components as historical
    db.query(SbomComponent).filter(
        SbomComponent.host_id == host.id,
        SbomComponent.is_latest.is_(True),
    ).update({"is_latest": False})

    snap = SbomSnapshot(
        host_id=host.id,
        format=fmt,
        source=source,
        collected_at=_utcnow(),
        component_count=len(components),
        sha256=digest,
        raw_path="",
        metadata_json=cdx_doc.get("metadata", {}) if isinstance(cdx_doc.get("metadata"), dict) else {},
    )
    db.add(snap)
    db.flush()

    host_dir = settings.sbom_path / host.id
    host_dir.mkdir(parents=True, exist_ok=True)
    raw_file = host_dir / f"{snap.id}.cdx.json.gz"
    with gzip.open(raw_file, "wb") as gz:
        gz.write(json.dumps(cdx_doc, indent=2).encode("utf-8"))
    snap.raw_path = str(raw_file)

    objs = [
        SbomComponent(
            snapshot_id=snap.id,
            host_id=host.id,
            purl=c["purl"],
            name=c["name"],
            version=c["version"],
            pkg_type=c["pkg_type"],
            ecosystem=c["ecosystem"],
            license=c["license"],
            location=c["location"],
            scope=c["scope"],
            container_id=c["container_id"],
            container_name=c["container_name"],
            container_image=c["container_image"],
            source_name=c["source_name"],
            source_version=c["source_version"],
            distro_id=c["distro_id"],
            distro_version=c["distro_version"],
            os_managed=bool(c["os_managed"]),
            is_latest=True,
        )
        for c in components
    ]
    if objs:
        db.bulk_save_objects(objs)

    host.last_sbom_at = snap.collected_at
    db.commit()
    db.refresh(snap)
    from server.services.dashboard import invalidate_fleet_summary_cache

    invalidate_fleet_summary_cache()
    return snap, True


def load_raw_cyclonedx(snap: SbomSnapshot) -> dict[str, Any]:
    if not snap.raw_path:
        return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    base_dir = settings.sbom_path.resolve()
    path = Path(snap.raw_path).resolve()
    if not path.is_relative_to(base_dir):
        raise ValueError("SBOM snapshot path is outside configured SBOM directory")
    if path.exists():
        with gzip.open(path, "rb") as gz:
            raw = gz.read(MAX_RAW_SBOM_BYTES + 1)
        if len(raw) > MAX_RAW_SBOM_BYTES:
            raise ValueError("SBOM snapshot exceeds maximum uncompressed size")
        return json.loads(raw.decode("utf-8"))
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}


def export_spdx(db: Session, host: Host, snap: SbomSnapshot) -> dict[str, Any]:
    comps = db.query(SbomComponent).filter(SbomComponent.snapshot_id == snap.id).all()
    packages = []
    for idx, c in enumerate(comps, start=1):
        pkg: dict[str, Any] = {
            "SPDXID": f"SPDXRef-Package-{idx}",
            "name": c.name,
            "versionInfo": c.version or "0.0.0",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": c.license or "NOASSERTION",
            "licenseDeclared": c.license or "NOASSERTION",
        }
        if c.purl:
            pkg["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": c.purl,
                }
            ]
        if c.scope == "container" and (c.container_name or c.container_image):
            img_txt = f" ({c.container_image})" if c.container_image else ""
            pkg["comment"] = f"Container: {c.container_name or c.container_id}{img_txt}"
        packages.append(pkg)

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{host.name}-sbom-{snap.id}",
        "documentNamespace": f"https://hostops.local/spdx/{host.id}/{snap.id}",
        "creationInfo": {
            "created": snap.collected_at.replace(tzinfo=timezone.utc).isoformat(),
            "creators": ["Tool: HostOps-0.1.0"],
        },
        "packages": packages,
    }


def diff_snapshots(db: Session, snap_a_id: int, snap_b_id: int) -> dict[str, Any]:
    """Compare snap_a (older) -> snap_b (newer)."""
    comps_a = db.query(SbomComponent).filter(SbomComponent.snapshot_id == snap_a_id).all()
    comps_b = db.query(SbomComponent).filter(SbomComponent.snapshot_id == snap_b_id).all()

    map_a = {(c.scope, c.container_name, c.pkg_type, c.name, c.location): c for c in comps_a}
    map_b = {(c.scope, c.container_name, c.pkg_type, c.name, c.location): c for c in comps_b}

    added: list[dict[str, str]] = []
    removed: list[dict[str, str]] = []
    changed: list[dict[str, str]] = []

    for key, cb in map_b.items():
        if key not in map_a:
            added.append(
                {
                    "name": cb.name,
                    "version": cb.version,
                    "pkg_type": cb.pkg_type,
                    "purl": cb.purl,
                    "location": cb.location,
                    "scope": cb.scope,
                    "container_name": cb.container_name,
                    "container_image": cb.container_image,
                }
            )
        else:
            ca = map_a[key]
            if ca.version != cb.version:
                changed.append(
                    {
                        "name": cb.name,
                        "old_version": ca.version,
                        "new_version": cb.version,
                        "pkg_type": cb.pkg_type,
                        "purl": cb.purl,
                        "location": cb.location,
                        "scope": cb.scope,
                        "container_name": cb.container_name,
                        "container_image": cb.container_image,
                    }
                )

    for key, ca in map_a.items():
        if key not in map_b:
            removed.append(
                {
                    "name": ca.name,
                    "version": ca.version,
                    "pkg_type": ca.pkg_type,
                    "purl": ca.purl,
                    "location": ca.location,
                    "scope": ca.scope,
                    "container_name": ca.container_name,
                    "container_image": ca.container_image,
                }
            )

    return {
        "from_snapshot_id": snap_a_id,
        "to_snapshot_id": snap_b_id,
        "added": sorted(added, key=lambda x: x["name"]),
        "removed": sorted(removed, key=lambda x: x["name"]),
        "changed": sorted(changed, key=lambda x: x["name"]),
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
        },
    }


def _safe_unlink_sbom_file(raw_path: str) -> bool:
    """Safely unlink an SBOM snapshot file under the configured SBOM directory."""
    if not raw_path:
        return False
    base_dir = settings.sbom_path.resolve()
    try:
        target = Path(raw_path).resolve()
    except OSError:
        return False
    if not target.is_relative_to(base_dir) or target == base_dir:
        logger.warning("Refusing to delete SBOM file outside sbom_path: %s", raw_path)
        return False
    if not target.exists() or target.is_dir():
        return False
    try:
        target.unlink()
        return True
    except OSError as exc:
        logger.warning("Failed to unlink SBOM file %s: %s", target, exc)
        return False


def delete_host_sbom_files(host_id: str) -> bool:
    """Delete the on-disk SBOM directory for a host if safely inside sbom_path."""
    if not host_id or "/" in host_id or "\\" in host_id or host_id in (".", ".."):
        return False
    base_dir = settings.sbom_path.resolve()
    target = (base_dir / host_id).resolve()
    if target.parent != base_dir or not target.exists() or not target.is_dir() or target.is_symlink():
        return False
    shutil.rmtree(target, ignore_errors=True)
    return True


def prune_old_sbom_snapshots(db: Session, keep_per_host: int | None = None) -> dict[str, int]:
    """Keep only the newest N SBOM snapshots per host and delete older DB/file artifacts."""
    keep = max(1, int(keep_per_host if keep_per_host is not None else settings.sbom_snapshot_retention_count))
    rows = (
        db.query(SbomSnapshot.id, SbomSnapshot.host_id, SbomSnapshot.raw_path)
        .order_by(SbomSnapshot.host_id.asc(), SbomSnapshot.id.desc())
        .all()
    )

    to_delete: list[tuple[int, str]] = []
    seen_counts: dict[str, int] = {}
    for snap_id, hid, raw_path in rows:
        cnt = seen_counts.get(hid, 0) + 1
        seen_counts[hid] = cnt
        if cnt > keep:
            to_delete.append((snap_id, raw_path or ""))

    snapshots_deleted = 0
    components_deleted = 0
    files_deleted = 0

    batch_size = 200
    for i in range(0, len(to_delete), batch_size):
        batch = to_delete[i : i + batch_size]
        batch_ids = [sid for sid, _ in batch]
        comp_id_subq = db.query(SbomComponent.id).filter(SbomComponent.snapshot_id.in_(batch_ids))
        db.query(HostVulnerability).filter(
            HostVulnerability.component_id.in_(comp_id_subq)
        ).delete(synchronize_session=False)
        components_deleted += (
            db.query(SbomComponent)
            .filter(SbomComponent.snapshot_id.in_(batch_ids))
            .delete(synchronize_session=False)
        )
        snapshots_deleted += (
            db.query(SbomSnapshot)
            .filter(SbomSnapshot.id.in_(batch_ids))
            .delete(synchronize_session=False)
        )
        db.commit()

        for _, raw_path in batch:
            if _safe_unlink_sbom_file(raw_path):
                files_deleted += 1

    return {
        "snapshots_deleted": snapshots_deleted,
        "components_deleted": components_deleted,
        "files_deleted": files_deleted,
    }


def prune_orphaned_sbom_dirs(db: Session) -> int:
    """Remove on-disk SBOM directories whose host_id no longer exists in hosts."""
    valid_host_ids = {row[0] for row in db.query(Host.id).all()}
    base_dir = settings.sbom_path.resolve()
    removed = 0
    for entry in base_dir.iterdir():
        if entry.is_dir() and not entry.is_symlink() and entry.name not in valid_host_ids:
            shutil.rmtree(entry, ignore_errors=True)
            removed += 1
    return removed
