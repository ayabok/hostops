from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
from sqlalchemy.orm import Session

from server.models import Host, HostVulnerability, SbomComponent, Vulnerability


OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"

_OS_DIST_PACKAGES_RE = re.compile(r"^/usr/lib/python3(?:\.\d+)?/dist-packages/")
_UBUNTU_VER_RE = re.compile(r"^(\d{2})\.(\d{2})$")

_CVSS_V3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS_V3_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_V3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

_QUALITATIVE_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
    "NEGLIGIBLE": "LOW",
    "UNIMPORTANT": "LOW",
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _roundup_cvss(val: float) -> float:
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _score_cvss_v3(vector: str) -> float | None:
    """Compute CVSS v3.0 / v3.1 Base Score from a vector string."""
    s = vector.strip()
    if not s.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for part in s.split("/")[1:]:
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        metrics[k.upper()] = v.upper()

    scope = metrics.get("S")
    if scope not in ("U", "C"):
        return None
    try:
        av = _CVSS_V3_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS_V3_WEIGHTS["AC"][metrics["AC"]]
        pr = (_CVSS_V3_PR_CHANGED if scope == "C" else _CVSS_V3_PR_UNCHANGED)[metrics["PR"]]
        ui = _CVSS_V3_WEIGHTS["UI"][metrics["UI"]]
        c = _CVSS_V3_WEIGHTS["C"][metrics["C"]]
        i = _CVSS_V3_WEIGHTS["I"][metrics["I"]]
        a = _CVSS_V3_WEIGHTS["A"][metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        raw = min(impact + exploitability, 10.0)
    else:
        raw = min(1.08 * (impact + exploitability), 10.0)
    return _roundup_cvss(raw)


def _is_os_managed_lang_component(comp: SbomComponent) -> bool:
    if getattr(comp, "os_managed", False):
        return True
    if comp.pkg_type == "pypi":
        loc = (comp.location or "").strip()
        if _OS_DIST_PACKAGES_RE.match(loc):
            return True
    return False


def _is_security_advisory(vuln_id: str) -> bool:
    upper = vuln_id.strip().upper()
    if upper.startswith(("RHBA-", "RHEA-")):
        return False
    return True


def _normalize_host_distro_id(os_name: str) -> str:
    low = (os_name or "").strip().lower()
    if not low:
        return ""
    if "ubuntu" in low:
        return "ubuntu"
    if "debian" in low:
        return "debian"
    if "alpine" in low:
        return "alpine"
    if "rocky" in low:
        return "rocky"
    if "alma" in low:
        return "almalinux"
    if "centos" in low:
        return "centos"
    if "red hat" in low or "rhel" in low or "redhat" in low:
        return "rhel"
    if "fedora" in low:
        return "fedora"
    if "oracle" in low:
        return "ol"
    return ""


def _parse_distro_from_purl(purl: str) -> tuple[str, str]:
    if not purl or not purl.lower().startswith(("pkg:deb/", "pkg:rpm/", "pkg:apk/")):
        return "", ""
    parts = urlsplit(purl)
    qs = parse_qs(parts.query)
    distro_vals = qs.get("distro") or []
    distro_id = ""
    distro_ver = ""
    if distro_vals:
        raw = unquote(distro_vals[0]).strip().lower()
        if "-" in raw:
            d_id, d_ver = raw.rsplit("-", 1)
            distro_id = d_id.strip()
            distro_ver = d_ver.strip()
        else:
            distro_id = raw
    if not distro_id:
        path_parts = parts.path.split("/")
        if len(path_parts) >= 2:
            distro_id = unquote(path_parts[1]).strip().lower()
    return distro_id, distro_ver


def _extract_major(ver: str) -> str:
    v = ver.strip()
    if not v:
        return ""
    m = re.match(r"^(\d+)", v)
    return m.group(1) if m else ""


def _extract_major_minor(ver: str) -> str:
    v = ver.strip()
    if not v:
        return ""
    m = re.match(r"^(\d+\.\d+)", v)
    return m.group(1) if m else ""


def _resolve_osv_ecosystem(comp: SbomComponent, host: Host | None = None) -> str | None:
    """Resolve precise OSV.dev ecosystem string (with release) for OS packages."""
    pkg_type = (comp.pkg_type or "").strip().lower()
    if pkg_type not in ("deb", "rpm", "apk"):
        return None

    distro_id = (getattr(comp, "distro_id", "") or "").strip().lower()
    distro_ver = (getattr(comp, "distro_version", "") or "").strip()

    if (not distro_id or not distro_ver) and comp.purl:
        p_id, p_ver = _parse_distro_from_purl(comp.purl)
        if not distro_id and p_id:
            distro_id = p_id
        if not distro_ver and p_ver:
            distro_ver = p_ver

    # Fallback to Host OS metadata for host-scoped components from older agents
    if (not distro_id or not distro_ver) and host is not None and (comp.scope or "host") == "host":
        h_id = _normalize_host_distro_id(host.os_name or "")
        h_ver = (host.os_version or "").strip()
        if not distro_id and h_id:
            distro_id = h_id
        if not distro_ver and h_ver and (not h_id or not distro_id or h_id == distro_id):
            distro_ver = h_ver

    if not distro_id and comp.ecosystem:
        distro_id = _normalize_host_distro_id(comp.ecosystem)

    if pkg_type == "deb":
        if distro_id == "debian":
            major = _extract_major(distro_ver)
            return f"Debian:{major}" if major else None
        if distro_id == "ubuntu":
            mm = _extract_major_minor(distro_ver)
            if not mm:
                return None
            m = _UBUNTU_VER_RE.match(mm)
            if m and int(m.group(1)) % 2 == 0 and m.group(2) == "04":
                return f"Ubuntu:{mm}:LTS"
            return f"Ubuntu:{mm}"
        return None

    if pkg_type == "apk":
        if distro_id in ("alpine", ""):
            mm = _extract_major_minor(distro_ver)
            return f"Alpine:v{mm}" if mm else None
        return None

    if pkg_type == "rpm":
        if distro_id == "rocky":
            major = _extract_major(distro_ver)
            return f"Rocky Linux:{major}" if major else None
        if distro_id in ("almalinux", "alma"):
            major = _extract_major(distro_ver)
            return f"AlmaLinux:{major}" if major else None
        if distro_id == "fedora":
            major = _extract_major(distro_ver)
            return f"Fedora:{major}" if major else None
        if distro_id in ("ol", "oracle"):
            major = _extract_major(distro_ver)
            return f"Oracle Linux:{major}" if major else None
        if distro_id in ("rhel", "redhat", "centos"):
            return "Red Hat"
        return None

    return None


def _component_to_osv_query(comp: SbomComponent, host: Host | None = None) -> dict[str, Any] | None:
    if _is_os_managed_lang_component(comp):
        return None

    osv_eco = _resolve_osv_ecosystem(comp, host)
    if osv_eco:
        query_name = (getattr(comp, "source_name", "") or "").strip() or comp.name
        query_ver = (getattr(comp, "source_version", "") or "").strip() or comp.version
        if not query_name or not query_ver:
            return None
        return {"package": {"name": query_name, "ecosystem": osv_eco}, "version": query_ver}

    if comp.purl:
        # OSV accepts purl directly for PyPI, npm, Go, crates.io, etc.
        base_purl = comp.purl.split("?")[0].split("#")[0]
        # OSV rejects queries that specify both @version inside purl and top-level version.
        if "@" in base_purl.rsplit("/", 1)[-1]:
            return {"package": {"purl": base_purl}}
        if not comp.version:
            return None
        return {"package": {"purl": base_purl}, "version": comp.version}
    if not comp.version:
        return None
    if comp.ecosystem:
        return {"package": {"name": comp.name, "ecosystem": comp.ecosystem}, "version": comp.version}
    return None


def _extract_severity(vuln_data: dict[str, Any]) -> tuple[str, float | None]:
    db_spec = vuln_data.get("database_specific") or {}
    sev_candidates: list[str] = []
    if isinstance(db_spec, dict):
        for key in ("severity", "ubuntu_priority", "urgency"):
            val = str(db_spec.get(key, "")).strip().upper()
            if val in _QUALITATIVE_SEVERITY_MAP:
                sev_candidates.append(_QUALITATIVE_SEVERITY_MAP[val])

    best_score: float | None = None
    for item in vuln_data.get("severity", []):
        if not isinstance(item, dict) or not item.get("score"):
            continue
        s = str(item["score"]).strip()
        try:
            num = float(s)
            if best_score is None or num > best_score:
                best_score = num
            continue
        except ValueError:
            pass

        cvss = _score_cvss_v3(s)
        if cvss is not None:
            if best_score is None or cvss > best_score:
                best_score = cvss
            continue

        mapped = _QUALITATIVE_SEVERITY_MAP.get(s.upper())
        if mapped:
            sev_candidates.append(mapped)

    if best_score is not None:
        if best_score >= 9.0:
            return "CRITICAL", best_score
        if best_score >= 7.0:
            return "HIGH", best_score
        if best_score >= 4.0:
            return "MEDIUM", best_score
        return "LOW", best_score

    if sev_candidates:
        order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        best_qual = max(sev_candidates, key=lambda x: order.get(x, 0))
        return best_qual, None

    return "UNKNOWN", None


def _extract_fixed_versions(vuln_data: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for aff in vuln_data.get("affected", []):
        if not isinstance(aff, dict):
            continue
        for r in aff.get("ranges", []):
            if not isinstance(r, dict):
                continue
            for ev in r.get("events", []):
                if isinstance(ev, dict) and ev.get("fixed"):
                    val = str(ev["fixed"])
                    if val not in fixed:
                        fixed.append(val)
    return fixed[:20]


def _extract_affected_fixed_map(vuln_data: dict[str, Any]) -> dict[str, list[str]]:
    """Build {'<ecosystem>|<pkg_name>': [fixed_versions...]} from OSV affected entries."""
    out: dict[str, list[str]] = {}
    for aff in vuln_data.get("affected", []):
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if not isinstance(pkg, dict):
            continue
        eco = str(pkg.get("ecosystem") or "").strip()
        name = str(pkg.get("name") or "").strip()
        if not eco or not name:
            continue
        key = f"{eco}|{name}"
        bucket = out.setdefault(key, [])
        for r in aff.get("ranges", []):
            if not isinstance(r, dict):
                continue
            for ev in r.get("events", []):
                if isinstance(ev, dict) and ev.get("fixed"):
                    val = str(ev["fixed"])
                    if val not in bucket and len(bucket) < 10:
                        bucket.append(val)
    return {k: v for k, v in out.items() if v}


def _lookup_fixed_version(
    vuln: Vulnerability,
    osv_eco: str | None,
    query_name: str,
) -> str:
    aff_map = vuln.affected_fixed_json if isinstance(vuln.affected_fixed_json, dict) else {}
    if osv_eco and query_name:
        exact = aff_map.get(f"{osv_eco}|{query_name}")
        if exact:
            return ", ".join(exact[:3])
        # Case-insensitive or Ubuntu LTS suffix tolerance (e.g. Ubuntu:24.04:LTS vs Ubuntu:24.04)
        eco_low = osv_eco.lower()
        eco_alt = eco_low[:-4] if eco_low.endswith(":lts") else f"{eco_low}:lts"
        name_low = query_name.lower()
        for k, vals in aff_map.items():
            if "|" not in k or not vals:
                continue
            k_eco, k_name = k.split("|", 1)
            if k_name.lower() == name_low and k_eco.lower() in (eco_low, eco_alt):
                return ", ".join(vals[:3])
        # Do not leak fixed versions from other distributions/releases
        return ""

    if query_name and aff_map:
        name_low = query_name.lower()
        for k, vals in aff_map.items():
            if "|" in k and vals and k.split("|", 1)[1].lower() == name_low:
                return ", ".join(vals[:3])
    if vuln.fixed_versions_json:
        return ", ".join(vuln.fixed_versions_json[:3])
    return ""


def _pick_representative_component(comps: list[SbomComponent], query_name: str) -> SbomComponent:
    """Select the canonical component for a source-package group (prefer exact name match)."""
    q_low = query_name.lower()
    for c in comps:
        if c.name.lower() == q_low:
            return c
    return min(comps, key=lambda c: (c.name.lower(), c.id or 0))


async def scan_host_vulnerabilities(
    db: Session,
    host: Host,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Scan the host's latest SBOM components against OSV.dev batch API."""
    comps = (
        db.query(SbomComponent)
        .filter(SbomComponent.host_id == host.id, SbomComponent.is_latest.is_(True))
        .all()
    )
    if not comps:
        return {"scanned": 0, "matched_vulns": 0, "status": "no_sbom"}

    # Deduplicate OS packages by (scope, container_id, osv_ecosystem, source_name, source_version)
    os_groups: dict[tuple[str, str, str, str, str], tuple[dict[str, Any], list[SbomComponent]]] = {}
    lang_entries: list[tuple[SbomComponent, dict[str, Any], str | None, str]] = []

    for c in comps:
        q = _component_to_osv_query(c, host)
        if not q:
            continue
        pkg_obj = q.get("package") or {}
        osv_eco = pkg_obj.get("ecosystem")
        if osv_eco and c.pkg_type in ("deb", "rpm", "apk"):
            q_name = str(pkg_obj.get("name") or c.name)
            q_ver = str(q.get("version") or c.version)
            gkey = (c.scope or "host", c.container_id or "", str(osv_eco), q_name, q_ver)
            if gkey not in os_groups:
                os_groups[gkey] = (q, [c])
            else:
                os_groups[gkey][1].append(c)
        else:
            lang_entries.append((c, q, osv_eco, str(pkg_obj.get("name") or c.name)))

    # Build final deduplicated query list: (representative_comp, query_dict, osv_eco, query_name)
    query_entries: list[tuple[SbomComponent, dict[str, Any], str | None, str]] = []
    for (_, _, osv_eco, q_name, _), (q, group_comps) in os_groups.items():
        rep = _pick_representative_component(group_comps, q_name)
        query_entries.append((rep, q, osv_eco, q_name))
    query_entries.extend(lang_entries)

    if not query_entries:
        return {"scanned": 0, "matched_vulns": 0, "status": "no_queryable_components"}

    close_client = False
    if http_client is None:
        http_client = httpx.AsyncClient(timeout=30.0)
        close_client = True

    matches: list[tuple[SbomComponent, str, str | None, str]] = []
    vuln_ids_needed: set[str] = set()

    try:
        # OSV querybatch accepts up to 1000 queries per request
        for i in range(0, len(query_entries), 1000):
            chunk = query_entries[i : i + 1000]
            payload = {"queries": [q for _, q, _, _ in chunk]}
            resp = await http_client.post(OSV_QUERYBATCH_URL, json=payload)
            resp.raise_for_status()
            results = resp.json().get("results", [])
            for (comp, _, osv_eco, q_name), res in zip(chunk, results):
                for v in res.get("vulns", []):
                    vid = v.get("id")
                    if vid and _is_security_advisory(str(vid)):
                        matches.append((comp, str(vid), osv_eco, q_name))
                        vuln_ids_needed.add(str(vid))

        # Fetch missing, stale (>24h), or legacy-cached vulnerability metadata
        cutoff = _utcnow() - timedelta(hours=24)
        for vid in vuln_ids_needed:
            existing = db.get(Vulnerability, vid)
            needs_refresh = (
                existing is None
                or existing.updated_at < cutoff
                or existing.severity == "UNKNOWN"
                or (not existing.affected_fixed_json and bool(existing.fixed_versions_json))
            )
            if not needs_refresh:
                continue
            v_resp = await http_client.get(f"{OSV_VULN_URL}/{vid}")
            if v_resp.status_code != 200:
                continue
            v_data = v_resp.json()
            severity, cvss = _extract_severity(v_data)
            fixed_vers = _extract_fixed_versions(v_data)
            affected_fixed = _extract_affected_fixed_map(v_data)
            refs = [
                str(r.get("url"))
                for r in v_data.get("references", [])
                if isinstance(r, dict) and r.get("url")
            ][:10]

            if existing is None:
                existing = Vulnerability(id=vid)
                db.add(existing)
            existing.summary = str(v_data.get("summary") or v_data.get("details") or vid)[:1000]
            existing.details = str(v_data.get("details") or "")[:4000]
            existing.severity = severity
            existing.cvss_score = cvss
            existing.aliases_json = [str(a) for a in v_data.get("aliases", [])[:15]]
            existing.fixed_versions_json = fixed_vers
            existing.affected_fixed_json = affected_fixed
            existing.references_json = refs
            existing.updated_at = _utcnow()

        db.flush()

        # Replace HostVulnerability rows for this host
        db.query(HostVulnerability).filter(HostVulnerability.host_id == host.id).delete()
        seen_pairs: set[tuple[int, str]] = set()
        inserted = 0
        for comp, vid, osv_eco, q_name in matches:
            if (comp.id, vid) in seen_pairs:
                continue
            vuln = db.get(Vulnerability, vid)
            if not vuln:
                continue
            seen_pairs.add((comp.id, vid))
            fixed_str = _lookup_fixed_version(vuln, osv_eco, q_name)
            db.add(
                HostVulnerability(
                    host_id=host.id,
                    component_id=comp.id,
                    vulnerability_id=vid,
                    fixed_version=fixed_str[:128],
                    detected_at=_utcnow(),
                )
            )
            inserted += 1

        db.commit()
        from server.services.dashboard import invalidate_fleet_summary_cache

        invalidate_fleet_summary_cache()
        return {"scanned": len(query_entries), "matched_vulns": inserted, "status": "ok"}
    except httpx.HTTPError as exc:
        db.rollback()
        return {"scanned": len(query_entries), "matched_vulns": 0, "status": "error", "error": str(exc)}
    finally:
        if close_client:
            await http_client.aclose()
