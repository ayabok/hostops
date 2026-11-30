from __future__ import annotations

from sqlalchemy import func
from sqlalchemy.orm import Session

from server.models import Host, HostGroup, host_group_memberships

UNASSIGNED_GROUP_ID = "unassigned"
UNASSIGNED_GROUP_NAME = "Unassigned Group"
UNASSIGNED_GROUP_DESCRIPTION = "Default group for hosts without any assigned group"


class HostGroupError(Exception):
    def __init__(self, detail: str, status_code: int = 400) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


def ensure_unassigned_group(db: Session) -> HostGroup:
    group = db.get(HostGroup, UNASSIGNED_GROUP_ID)
    if group is None:
        group = HostGroup(
            id=UNASSIGNED_GROUP_ID,
            name=UNASSIGNED_GROUP_NAME,
            description=UNASSIGNED_GROUP_DESCRIPTION,
            is_system=True,
        )
        db.add(group)
        db.flush()
    return group


def resolve_and_assign_host_groups(
    db: Session,
    host: Host,
    group_ids: list[str] | None,
) -> list[HostGroup]:
    """Resolve group IDs and assign them to host.

    Invariant:
    - If one or more non-system groups are provided, assign those groups (excluding Unassigned Group).
    - If none (or only Unassigned Group) are provided, assign Unassigned Group automatically.
    """
    unassigned = ensure_unassigned_group(db)

    seen: set[str] = set()
    cleaned_ids: list[str] = []
    for raw_gid in group_ids or []:
        gid = raw_gid.strip()
        if not gid or gid in seen:
            continue
        seen.add(gid)
        cleaned_ids.append(gid)

    non_system_ids = [gid for gid in cleaned_ids if gid != UNASSIGNED_GROUP_ID]
    if not non_system_ids:
        host.groups = [unassigned]
        return host.groups

    found = (
        db.query(HostGroup)
        .filter(HostGroup.id.in_(non_system_ids))
        .order_by(HostGroup.is_system.asc(), HostGroup.name.asc())
        .all()
    )
    found_by_id = {g.id: g for g in found}
    missing = [gid for gid in non_system_ids if gid not in found_by_id]
    if missing:
        raise HostGroupError(f"Host group not found: {', '.join(missing)}", status_code=404)

    resolved = [g for g in found if not g.is_system]
    host.groups = resolved if resolved else [unassigned]
    return host.groups


def delete_host_group(db: Session, group: HostGroup) -> int:
    """Delete a non-system group and move any orphaned hosts to Unassigned Group."""
    if group.is_system or group.id == UNASSIGNED_GROUP_ID:
        raise HostGroupError("System group cannot be deleted", status_code=400)

    unassigned = ensure_unassigned_group(db)
    affected_hosts = list(group.hosts)

    db.delete(group)
    db.flush()

    reassigned = 0
    for host in affected_hosts:
        db.refresh(host)
        if not host.groups:
            host.groups = [unassigned]
            reassigned += 1

    return reassigned


def list_host_groups_with_counts(db: Session) -> list[tuple[HostGroup, int]]:
    ensure_unassigned_group(db)
    rows = (
        db.query(
            HostGroup,
            func.count(host_group_memberships.c.host_id).label("host_count"),
        )
        .outerjoin(
            host_group_memberships,
            HostGroup.id == host_group_memberships.c.group_id,
        )
        .group_by(HostGroup.id)
        .order_by(HostGroup.is_system.asc(), HostGroup.name.asc())
        .all()
    )
    return [(g, int(cnt)) for g, cnt in rows]
