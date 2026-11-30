from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from server.agent_client import AgentError, agent_client
from server.config import settings
from server.models import Host, HostTrafficRule, HostTrafficState, utcnow
from server.services import traffic_log_store
from server.services.discord_notifier import dispatch_traffic_log_events

logger = logging.getLogger("hostops.traffic_monitor")

_VALID_CHAINS = {"FORWARD", "OUTPUT", "BOTH"}
_VALID_DIRECTIONS = {"src", "dst", "both"}
_VALID_PROTOCOLS = {"all", "tcp", "udp", "icmp", "icmpv6"}
_VALID_TRACK_MODES = {"new_only", "all_packets"}
_PORT_SPEC_RE = re.compile(r"^\d{1,5}(:\d{1,5})?$")
MAX_IPS_PER_SIDE = 20
MAX_EXPANDED_RULES = 64


class TrafficRuleValidationError(ValueError):
    """Raised when traffic rule fields fail validation."""


def normalize_ip_or_cidr(raw: str) -> tuple[str, int]:
    val = (raw or "").strip()
    if not val:
        raise TrafficRuleValidationError("ip_address is required")
    try:
        net = ipaddress.ip_network(val, strict=False)
    except ValueError as exc:
        raise TrafficRuleValidationError(f"Invalid IP address or CIDR: {val}") from exc

    ip_version = net.version
    if (ip_version == 4 and net.prefixlen == 32) or (ip_version == 6 and net.prefixlen == 128):
        return str(net.network_address), ip_version
    return str(net), ip_version


def normalize_ip_list(
    raw_list: list[str] | None, field_name: str
) -> tuple[list[str], list[str], list[str]]:
    seen: set[str] = set()
    all_ips: list[str] = []
    v4_ips: list[str] = []
    v6_ips: list[str] = []
    for raw in raw_list or []:
        val = (raw or "").strip()
        if not val:
            continue
        norm, ver = normalize_ip_or_cidr(val)
        if norm in seen:
            continue
        seen.add(norm)
        all_ips.append(norm)
        if ver == 4:
            v4_ips.append(norm)
        else:
            v6_ips.append(norm)
    if len(all_ips) > MAX_IPS_PER_SIDE:
        raise TrafficRuleValidationError(
            f"{field_name} supports at most {MAX_IPS_PER_SIDE} IP/CIDR entries"
        )
    all_ips.sort()
    v4_ips.sort()
    v6_ips.sort()
    return all_ips, v4_ips, v6_ips


def _build_family_direction_specs(
    inc_src_fam: list[str],
    inc_dst_fam: list[str],
    *,
    has_any_inc_src: bool,
    has_any_inc_dst: bool,
    src_port: str,
    dst_port: str,
) -> list[tuple[str, str, str, str]]:
    if (
        (has_any_inc_src and not inc_src_fam)
        or (has_any_inc_dst and not inc_dst_fam)
        or (not inc_src_fam and not inc_dst_fam)
    ):
        return []
    srcs = inc_src_fam or [""]
    dsts = inc_dst_fam or [""]
    return [(s, d, src_port, dst_port) for s in srcs for d in dsts]


def _count_family_specs(
    inc_src_fam: list[str],
    inc_dst_fam: list[str],
    ex_src_fam: list[str],
    ex_dst_fam: list[str],
    *,
    has_any_inc_src: bool,
    has_any_inc_dst: bool,
    src_port: str,
    dst_port: str,
    bidirectional: bool,
) -> int:
    fwd_specs: list[tuple[str, str, str, str]] = []
    rev_specs: list[tuple[str, str, str, str]] = []
    if has_any_inc_src or has_any_inc_dst:
        fwd_specs = _build_family_direction_specs(
            inc_src_fam,
            inc_dst_fam,
            has_any_inc_src=has_any_inc_src,
            has_any_inc_dst=has_any_inc_dst,
            src_port=src_port,
            dst_port=dst_port,
        )
        if bidirectional and fwd_specs:
            rev_specs = _build_family_direction_specs(
                inc_dst_fam,
                inc_src_fam,
                has_any_inc_src=has_any_inc_dst,
                has_any_inc_dst=has_any_inc_src,
                src_port=dst_port,
                dst_port=src_port,
            )
    elif ex_src_fam or ex_dst_fam:
        fwd_specs = [("", "", src_port, dst_port)]
        if bidirectional:
            rev_specs = [("", "", dst_port, src_port)]

    seen: set[tuple[str, str, str, str, str, str]] = set()
    ex_src_key = ",".join(ex_src_fam)
    ex_dst_key = ",".join(ex_dst_fam)
    for sp in fwd_specs:
        seen.add((*sp, ex_src_key, ex_dst_key))
    for sp in rev_specs:
        seen.add((*sp, ex_dst_key, ex_src_key))
    return len(seen)


def count_expanded_specs(
    src_v4: list[str],
    src_v6: list[str],
    dst_v4: list[str],
    dst_v6: list[str],
    ex_src_v4: list[str] | None = None,
    ex_src_v6: list[str] | None = None,
    ex_dst_v4: list[str] | None = None,
    ex_dst_v6: list[str] | None = None,
    *,
    protocol: str,
    src_port: str,
    dst_port: str,
    bidirectional: bool,
) -> int:
    ex_s_v4 = ex_src_v4 or []
    ex_s_v6 = ex_src_v6 or []
    ex_d_v4 = ex_dst_v4 or []
    ex_d_v6 = ex_dst_v6 or []

    has_inc_src = bool(src_v4 or src_v6)
    has_inc_dst = bool(dst_v4 or dst_v6)
    if protocol == "icmp" and (src_v6 or dst_v6 or ex_s_v6 or ex_d_v6):
        raise TrafficRuleValidationError("icmp protocol requires IPv4 addresses only")
    if protocol == "icmpv6" and (src_v4 or dst_v4 or ex_s_v4 or ex_d_v4):
        raise TrafficRuleValidationError("icmpv6 protocol requires IPv6 addresses only")

    total = 0
    if protocol != "icmpv6":
        total += _count_family_specs(
            src_v4,
            dst_v4,
            ex_s_v4,
            ex_d_v4,
            has_any_inc_src=has_inc_src,
            has_any_inc_dst=has_inc_dst,
            src_port=src_port,
            dst_port=dst_port,
            bidirectional=bidirectional,
        )
    if protocol != "icmp":
        total += _count_family_specs(
            src_v6,
            dst_v6,
            ex_s_v6,
            ex_d_v6,
            has_any_inc_src=has_inc_src,
            has_any_inc_dst=has_inc_dst,
            src_port=src_port,
            dst_port=dst_port,
            bidirectional=bidirectional,
        )
    if total == 0:
        raise TrafficRuleValidationError(
            "Rule produces no valid IPv4/IPv6 match pairs (check IP version alignment)"
        )
    if total > MAX_EXPANDED_RULES:
        raise TrafficRuleValidationError(
            f"Rule expands to {total} iptables entries, exceeding maximum {MAX_EXPANDED_RULES}"
        )
    return total


def validate_port_spec(raw: str | None, field_name: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if not _PORT_SPEC_RE.match(val):
        raise TrafficRuleValidationError(
            f"{field_name} must be a port (1-65535) or range (start:end)"
        )
    parts = val.split(":")
    start = int(parts[0])
    if start < 1 or start > 65535:
        raise TrafficRuleValidationError(f"{field_name} port must be between 1 and 65535")
    if len(parts) == 2:
        end = int(parts[1])
        if end < 1 or end > 65535 or start > end:
            raise TrafficRuleValidationError(f"{field_name} has invalid port range: {val}")
        return f"{start}:{end}"
    return str(start)


def validate_and_normalize_rule_fields(
    *,
    name: str,
    enabled: bool,
    chain: str,
    src_ips: list[str] | None = None,
    dst_ips: list[str] | None = None,
    exclude_src_ips: list[str] | None = None,
    exclude_dst_ips: list[str] | None = None,
    bidirectional: bool = False,
    direction: str | None = None,
    ip_address: str = "",
    protocol: str = "all",
    src_port: str = "",
    dst_port: str = "",
    track_mode: str = "new_only",
    rate_limit_per_sec: int = 10,
    rate_limit_burst: int = 20,
    notes: str = "",
) -> dict[str, Any]:
    clean_name = (name or "").strip()
    if not clean_name or len(clean_name) > 128 or any(ch in clean_name for ch in "\r\n\x00"):
        raise TrafficRuleValidationError("Rule name must be 1..128 chars without control characters")

    norm_chain = (chain or "").strip().upper()
    if norm_chain not in _VALID_CHAINS:
        raise TrafficRuleValidationError(f"Invalid chain: {chain}")

    raw_src = list(src_ips or [])
    raw_dst = list(dst_ips or [])
    raw_ex_src = list(exclude_src_ips or [])
    raw_ex_dst = list(exclude_dst_ips or [])
    norm_bidir = bool(bidirectional)
    legacy_ip = (ip_address or "").strip()
    legacy_dir = (direction or "").strip().lower()

    if not raw_src and not raw_dst and legacy_ip:
        if legacy_dir == "src":
            raw_src = [legacy_ip]
        elif legacy_dir == "dst":
            raw_dst = [legacy_ip]
        elif legacy_dir in ("", "both"):
            raw_dst = [legacy_ip]
            norm_bidir = True
        else:
            raise TrafficRuleValidationError(f"Invalid direction: {direction}")

    norm_src, src_v4, src_v6 = normalize_ip_list(raw_src, "src_ips")
    norm_dst, dst_v4, dst_v6 = normalize_ip_list(raw_dst, "dst_ips")
    norm_ex_src, ex_src_v4, ex_src_v6 = normalize_ip_list(raw_ex_src, "exclude_src_ips")
    norm_ex_dst, ex_dst_v4, ex_dst_v6 = normalize_ip_list(raw_ex_dst, "exclude_dst_ips")
    if not norm_src and not norm_dst and not norm_ex_src and not norm_ex_dst:
        raise TrafficRuleValidationError(
            "At least one IP/CIDR must be specified in src_ips, dst_ips, exclude_src_ips, or exclude_dst_ips"
        )

    norm_proto = (protocol or "all").strip().lower()
    if norm_proto not in _VALID_PROTOCOLS:
        raise TrafficRuleValidationError(f"Invalid protocol: {protocol}")

    norm_sport = validate_port_spec(src_port, "src_port")
    norm_dport = validate_port_spec(dst_port, "dst_port")
    if (norm_sport or norm_dport) and norm_proto not in ("tcp", "udp"):
        raise TrafficRuleValidationError("src_port and dst_port can only be specified for tcp or udp")

    count_expanded_specs(
        src_v4,
        src_v6,
        dst_v4,
        dst_v6,
        ex_src_v4,
        ex_src_v6,
        ex_dst_v4,
        ex_dst_v6,
        protocol=norm_proto,
        src_port=norm_sport,
        dst_port=norm_dport,
        bidirectional=norm_bidir,
    )

    norm_track = (track_mode or "new_only").strip().lower()
    if norm_track not in _VALID_TRACK_MODES:
        raise TrafficRuleValidationError(f"Invalid track_mode: {track_mode}")

    if rate_limit_per_sec < 1 or rate_limit_per_sec > 1000:
        raise TrafficRuleValidationError("rate_limit_per_sec must be between 1 and 1000")
    if rate_limit_burst < 1 or rate_limit_burst > 5000:
        raise TrafficRuleValidationError("rate_limit_burst must be between 1 and 5000")

    if norm_dst:
        summary_ip = norm_dst[0]
    elif norm_src:
        summary_ip = norm_src[0]
    elif norm_ex_dst:
        summary_ip = norm_ex_dst[0]
    else:
        summary_ip = norm_ex_src[0]
    has_v4 = bool(src_v4 or dst_v4 or ex_src_v4 or ex_dst_v4)
    has_v6 = bool(src_v6 or dst_v6 or ex_src_v6 or ex_dst_v6)
    summary_ver = 6 if (has_v6 and not has_v4) else 4
    if norm_bidir:
        summary_dir = "both"
    elif norm_src and not norm_dst:
        summary_dir = "src"
    elif norm_dst and not norm_src:
        summary_dir = "dst"
    else:
        summary_dir = "both"

    return {
        "name": clean_name,
        "enabled": bool(enabled),
        "chain": norm_chain,
        "src_ips_json": norm_src,
        "dst_ips_json": norm_dst,
        "exclude_src_ips_json": norm_ex_src,
        "exclude_dst_ips_json": norm_ex_dst,
        "bidirectional": norm_bidir,
        "direction": summary_dir,
        "ip_address": summary_ip,
        "ip_version": summary_ver,
        "protocol": norm_proto,
        "src_port": norm_sport,
        "dst_port": norm_dport,
        "track_mode": norm_track,
        "rate_limit_per_sec": int(rate_limit_per_sec),
        "rate_limit_burst": int(rate_limit_burst),
        "notes": (notes or "").strip(),
    }


def _effective_rule_ips(r: HostTrafficRule) -> tuple[list[str], list[str], list[str], list[str], bool]:
    src = sorted(str(x) for x in (r.src_ips_json or []) if str(x).strip())
    dst = sorted(str(x) for x in (r.dst_ips_json or []) if str(x).strip())
    ex_src = sorted(str(x) for x in (getattr(r, "exclude_src_ips_json", None) or []) if str(x).strip())
    ex_dst = sorted(str(x) for x in (getattr(r, "exclude_dst_ips_json", None) or []) if str(x).strip())
    bidir = bool(r.bidirectional)
    if not src and not dst and not ex_src and not ex_dst and (r.ip_address or "").strip():
        ip_val = r.ip_address.strip()
        d = (r.direction or "both").strip().lower()
        if d == "src":
            src = [ip_val]
        elif d == "dst":
            dst = [ip_val]
        else:
            dst = [ip_val]
            bidir = True
    return src, dst, ex_src, ex_dst, bidir


def _rule_to_agent_dict(r: HostTrafficRule) -> dict[str, Any]:
    src, dst, ex_src, ex_dst, bidir = _effective_rule_ips(r)
    return {
        "id": r.id,
        "name": r.name,
        "enabled": bool(r.enabled),
        "chain": r.chain,
        "src_ips": src,
        "dst_ips": dst,
        "exclude_src_ips": ex_src,
        "exclude_dst_ips": ex_dst,
        "bidirectional": bidir,
        "protocol": r.protocol,
        "src_port": r.src_port,
        "dst_port": r.dst_port,
        "track_mode": r.track_mode,
        "rate_limit_per_sec": int(r.rate_limit_per_sec),
        "rate_limit_burst": int(r.rate_limit_burst),
    }


def serialize_rules_for_agent(rules: list[HostTrafficRule]) -> list[dict[str, Any]]:
    return [_rule_to_agent_dict(r) for r in sorted(rules, key=lambda x: x.id)]


def compute_rules_hash(rules: list[HostTrafficRule]) -> str:
    items = serialize_rules_for_agent(rules)
    raw = json.dumps(items, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def get_or_create_host_traffic_state(db: Session, host_id: str) -> HostTrafficState:
    state = db.get(HostTrafficState, host_id)
    if state is None:
        state = HostTrafficState(host_id=host_id)
        db.add(state)
        db.flush()
    return state


def _format_agent_sync_error(exc: AgentError) -> tuple[str, bool]:
    if exc.status_code == 404:
        return "Agent does not support traffic monitoring yet (update agent)", False
    return str(exc)[:500], True


async def sync_host_traffic_rules(db: Session, host: Host) -> dict[str, Any]:
    rules = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id)
        .order_by(HostTrafficRule.created_at.asc())
        .all()
    )
    expected_hash = compute_rules_hash(rules)
    state = get_or_create_host_traffic_state(db, host.id)
    state.expected_rules_hash = expected_hash
    now = utcnow()

    try:
        resp = await agent_client.sync_traffic_rules(host, serialize_rules_for_agent(rules))
    except AgentError as exc:
        err_msg, supported = _format_agent_sync_error(exc)
        for r in rules:
            r.sync_status = "error"
            r.sync_error = err_msg
        state.last_error = err_msg
        db.commit()
        return {
            "synced": False,
            "agent_supported": supported,
            "error": err_msg,
            "expected_rules_hash": expected_hash,
            "agent_status": None,
        }

    agent_status = resp.get("status") if isinstance(resp, dict) else None
    agent_hash = (
        str(agent_status.get("rules_hash", expected_hash))
        if isinstance(agent_status, dict)
        else expected_hash
    )
    agent_err = str(agent_status.get("last_error", "") or "") if isinstance(agent_status, dict) else ""

    if agent_err:
        for r in rules:
            r.sync_status = "error"
            r.sync_error = agent_err[:500]
        state.agent_rules_hash = agent_hash
        state.last_error = agent_err[:500]
        state.last_synced_at = now
        db.commit()
        return {
            "synced": False,
            "agent_supported": True,
            "error": agent_err,
            "expected_rules_hash": expected_hash,
            "agent_status": agent_status,
        }

    for r in rules:
        r.sync_status = "synced"
        r.sync_error = ""
        r.last_synced_at = now
    state.agent_rules_hash = agent_hash
    state.last_synced_at = now
    state.last_error = ""
    db.commit()
    return {
        "synced": True,
        "agent_supported": True,
        "error": "",
        "expected_rules_hash": expected_hash,
        "agent_status": agent_status,
    }


def _parse_observed_at(raw: Any) -> datetime:
    if isinstance(raw, str) and raw.strip():
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except ValueError:
            pass
    return utcnow()


def _opt_int(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val > 0:
        return val
    return None


async def collect_host_traffic_logs(
    db: Session,
    log_db: Session,
    host: Host,
    limit: int = 500,
) -> dict[str, Any]:
    rules = (
        db.query(HostTrafficRule)
        .filter(HostTrafficRule.host_id == host.id)
        .order_by(HostTrafficRule.created_at.asc())
        .all()
    )
    expected_hash = compute_rules_hash(rules)
    rule_name_map = {r.id: r.name for r in rules}
    state = get_or_create_host_traffic_state(db, host.id)
    state.expected_rules_hash = expected_hash

    try:
        resp = await agent_client.get_traffic_events(host, since_seq=state.last_seq, limit=limit)
    except AgentError as exc:
        err_msg, _ = _format_agent_sync_error(exc)
        state.last_error = err_msg
        db.commit()
        return {"inserted": 0, "last_seq": state.last_seq, "resynced": False, "error": err_msg}

    status = resp.get("status") if isinstance(resp, dict) else {}
    if not isinstance(status, dict):
        status = {}

    agent_last_seq = int(status.get("last_seq") or 0)
    if agent_last_seq < state.last_seq:
        # Agent restarted and its in-memory seq counter reset; re-read from 0.
        try:
            resp = await agent_client.get_traffic_events(host, since_seq=0, limit=limit)
            status = resp.get("status") if isinstance(resp, dict) else {}
            if not isinstance(status, dict):
                status = {}
        except AgentError as exc:
            err_msg, _ = _format_agent_sync_error(exc)
            state.last_error = err_msg
            db.commit()
            return {"inserted": 0, "last_seq": state.last_seq, "resynced": False, "error": err_msg}
        state.last_seq = 0

    raw_events = resp.get("events") if isinstance(resp, dict) else []
    if not isinstance(raw_events, list):
        raw_events = []

    inserted = 0
    max_seq = state.last_seq
    entries: list[traffic_log_store.TrafficLogRecord] = []
    for ev in raw_events:
        if not isinstance(ev, dict):
            continue
        seq_val = int(ev.get("seq") or 0)
        if seq_val > max_seq:
            max_seq = seq_val
        rid = str(ev.get("rule_id") or "")[:64]
        rname = str(ev.get("rule_name") or rule_name_map.get(rid, ""))[:128]
        entries.append(
            traffic_log_store.TrafficLogRecord(
                id=0,
                host_id=host.id,
                rule_id=rid,
                rule_name=rname,
                agent_seq=seq_val,
                observed_at=_parse_observed_at(ev.get("timestamp")),
                chain=str(ev.get("chain") or "")[:16],
                in_iface=str(ev.get("in_iface") or "")[:32],
                out_iface=str(ev.get("out_iface") or "")[:32],
                src_ip=str(ev.get("src_ip") or "")[:64],
                dst_ip=str(ev.get("dst_ip") or "")[:64],
                proto=str(ev.get("proto") or "")[:16],
                src_port=_opt_int(ev.get("src_port")),
                dst_port=_opt_int(ev.get("dst_port")),
                length=_opt_int(ev.get("length")),
                tcp_flags=str(ev.get("tcp_flags") or "")[:64],
                raw_line=str(ev.get("raw_line") or ""),
            )
        )

    if entries:
        inserted = traffic_log_store.append_traffic_logs(log_db, host.id, entries)

    agent_hash = str(status.get("rules_hash") or "")
    state.last_seq = max_seq
    state.agent_rules_hash = agent_hash
    state.last_collected_at = utcnow()
    state.last_error = str(status.get("last_error") or "")[:500]
    db.commit()

    if entries:
        try:
            await dispatch_traffic_log_events(db, host, entries)
        except Exception:
            logger.exception("Failed to dispatch traffic log notifications for host %s", host.id)

    resynced = False
    if agent_hash != expected_hash:
        sync_res = await sync_host_traffic_rules(db, host)
        resynced = bool(sync_res.get("synced"))

    return {
        "inserted": inserted,
        "last_seq": state.last_seq,
        "resynced": resynced,
        "error": state.last_error,
    }


def delete_host_traffic_logs(log_db: Session, host_id: str, rule_id: str | None = None) -> int:
    return traffic_log_store.delete_host_traffic_logs(log_db, host_id, rule_id=rule_id)


def prune_old_traffic_logs(log_db: Session) -> int:
    return traffic_log_store.prune_old_traffic_logs(log_db)
