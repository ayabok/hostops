from __future__ import annotations

import asyncio
import logging
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session, joinedload

from server.auth import decrypt_token
from server.config import settings
from server.database import SessionLocal
from server.models import (
    DiscordBot,
    Host,
    HostNotificationRule,
    HostNotificationState,
    NotificationDeliveryLog,
    utcnow,
)

logger = logging.getLogger("hostops.notifications")

VALID_BOT_TYPES = ("bot", "webhook", "secota_webhook")
VALID_EVENT_TYPES = (
    "host_status",
    "raid_smart",
    "ceph_health",
    "storage_ro",
    "docker_unhealthy",
    "traffic_log",
)

EVENT_TYPE_LABELS: dict[str, str] = {
    "host_status": "Host Online / Offline",
    "raid_smart": "RAID / S.M.A.R.T.",
    "ceph_health": "Ceph Health",
    "storage_ro": "Storage Read-Only",
    "docker_unhealthy": "Docker Unhealthy",
    "traffic_log": "Recorded Traffic Logs",
}

SEVERITY_COLORS: dict[str, int] = {
    "critical": 0xEF4444,
    "warning": 0xF59E0B,
    "recovery": 0x22C55E,
    "info": 0x38BDF8,
}

DISCORD_API_BASE = "https://discord.com/api/v10"
JST = timezone(timedelta(hours=9))
_SNOWFLAKE_RE = re.compile(r"^\d{17,20}$")
_WEBHOOK_URL_RE = re.compile(
    r"^https://(?:ptb\.|canary\.)?(?:discord\.com|discordapp\.com)/api/(?:v\d+/)?webhooks/(\d{17,20})/([A-Za-z0-9._-]+)(?:\?.*)?$"
)
_SECOTA_PATH_RE = re.compile(
    r"^/api/webhooks/incoming/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:/([A-Za-z0-9._~-]+))?$"
)
_SECOTA_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
_SECOTA_SEVERITY_TAGS: dict[str, str] = {
    "critical": "[CRITICAL]",
    "warning": "[WARNING]",
    "recovery": "[RECOVERY]",
    "info": "[INFO]",
}


class NotificationValidationError(ValueError):
    """Raised when Discord bot or notification rule input fails validation."""


@dataclass
class NotificationEvent:
    host_id: str
    host_name: str
    event_type: str
    severity: str
    title: str
    description: str = ""
    fields: list[dict[str, Any]] = field(default_factory=list)
    occurred_at: datetime = field(default_factory=utcnow)


def _safe_int(val: Any) -> int:
    try:
        return max(0, int(val or 0))
    except (TypeError, ValueError):
        return 0


def validate_channel_id(raw: str | None, *, required: bool = False) -> str:
    val = (raw or "").strip()
    if not val:
        if required:
            raise NotificationValidationError("Channel ID is required for Discord Bot mode")
        return ""
    if not _SNOWFLAKE_RE.match(val):
        raise NotificationValidationError("Channel ID must be a 17-20 digit Discord Snowflake ID")
    return val


def validate_webhook_url(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val:
        raise NotificationValidationError("Webhook URL is required for Webhook mode")
    if any(ch in val for ch in "\r\n\x00 \t"):
        raise NotificationValidationError("Webhook URL contains invalid whitespace or control characters")
    if not _WEBHOOK_URL_RE.match(val):
        raise NotificationValidationError(
            "Webhook URL must be a valid https://discord.com/api/webhooks/<id>/<token> URL"
        )
    return val


def _allowed_secota_hosts() -> set[str]:
    raw = getattr(settings, "secota_webhook_allowed_hosts", "") or ""
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def validate_secota_webhook_url(raw: str | None) -> tuple[str, bool]:
    """Validate a Secota Manor Incoming Webhook URL and return (url, has_url_token)."""
    val = (raw or "").strip()
    if not val:
        raise NotificationValidationError("Webhook URL is required for Secota Manor Webhook mode")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in val):
        raise NotificationValidationError("Secota Webhook URL contains invalid whitespace or control characters")
    try:
        parsed = urlsplit(val)
        port = parsed.port
    except ValueError as exc:
        raise NotificationValidationError("Secota Webhook URL is malformed") from exc

    if parsed.scheme.lower() != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise NotificationValidationError(
            "Secota Webhook URL must use https:// without credentials, query parameters, or fragments"
        )
    if port not in (None, 443):
        raise NotificationValidationError("Secota Webhook URL must use standard HTTPS port 443")

    host = (parsed.hostname or "").lower()
    allowed = _allowed_secota_hosts()
    if not host or host not in allowed:
        raise NotificationValidationError(
            f"Secota Webhook host '{host or '-'}' is not in allowed hosts ({', '.join(sorted(allowed))})"
        )

    m = _SECOTA_PATH_RE.match(parsed.path or "")
    if not m:
        raise NotificationValidationError(
            "Secota Webhook URL path must be /api/webhooks/incoming/<uuid> or /api/webhooks/incoming/<uuid>/<token>"
        )
    has_url_token = bool(m.group(2))
    if has_url_token and not _SECOTA_TOKEN_RE.match(m.group(2)):
        raise NotificationValidationError("Secota Webhook URL token is invalid or exceeds 128 characters")
    return val, has_url_token


def validate_secota_bearer_token(raw: str | None, *, required: bool = False) -> str:
    """Validate an optional or required Secota Manor Bearer webhook token."""
    val = (raw or "").strip()
    if not val:
        if required:
            raise NotificationValidationError(
                "Bearer token is required when Secota Webhook URL does not include a token"
            )
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in val) or not _SECOTA_TOKEN_RE.match(val):
        raise NotificationValidationError(
            "Secota Bearer token must be 1..128 URL-safe characters without whitespace or control characters"
        )
    return val


def validate_secota_username(raw: str | None) -> str:
    """Validate optional Secota Manor display username override (1..32 chars, no control chars)."""
    val = (raw or "").strip()
    if not val:
        return ""
    if len(val) > 32 or any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
        raise NotificationValidationError(
            "Secota username override must be 1..32 characters without control characters"
        )
    return val


def validate_event_types(events: Sequence[str] | None) -> list[str]:
    if not events:
        raise NotificationValidationError("Select at least one notification event type")
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in events:
        ev = str(raw or "").strip().lower()
        if ev not in VALID_EVENT_TYPES:
            raise NotificationValidationError(f"Invalid notification event type: {raw}")
        if ev not in seen:
            seen.add(ev)
            cleaned.append(ev)
    ordered = [ev for ev in VALID_EVENT_TYPES if ev in seen]
    return ordered or cleaned


def mask_bot_token(token: str) -> str:
    val = (token or "").strip()
    if not val:
        return ""
    if len(val) <= 10:
        return "****"
    return f"{val[:4]}...{val[-4:]}"


def mask_webhook_url(url: str) -> str:
    val = (url or "").strip()
    if not val:
        return ""
    m = _WEBHOOK_URL_RE.match(val)
    if not m:
        return "****"
    wh_id, wh_tok = m.group(1), m.group(2)
    tail = wh_tok[-4:] if len(wh_tok) > 6 else ""
    masked_tok = f"****{tail}" if tail else "****"
    return f"https://discord.com/api/webhooks/{wh_id}/{masked_tok}"


def mask_secota_webhook_url(url: str, bearer_token: str = "") -> str:
    val = (url or "").strip()
    if not val:
        return ""
    try:
        parsed = urlsplit(val)
    except ValueError:
        return "****"
    m = _SECOTA_PATH_RE.match(parsed.path or "")
    if not m or not parsed.hostname:
        return "****"
    wh_id, wh_tok = m.group(1), m.group(2)
    base = f"https://{parsed.hostname}/api/webhooks/incoming/{wh_id}"
    if wh_tok:
        tail = wh_tok[-4:] if len(wh_tok) > 6 else ""
        masked_tok = f"****{tail}" if tail else "****"
        return f"{base}/{masked_tok}"
    if bearer_token:
        return f"{base} (Bearer: {mask_bot_token(bearer_token)})"
    return base


def get_bot_masked_secret(bot: DiscordBot) -> str:
    try:
        if bot.bot_type == "webhook":
            if not bot.webhook_url_enc:
                return ""
            return mask_webhook_url(decrypt_token(bot.webhook_url_enc))
        if bot.bot_type == "secota_webhook":
            if not bot.webhook_url_enc:
                return ""
            url = decrypt_token(bot.webhook_url_enc)
            bearer = decrypt_token(bot.bot_token_enc) if bot.bot_token_enc else ""
            return mask_secota_webhook_url(url, bearer)
        if not bot.bot_token_enc:
            return ""
        return mask_bot_token(decrypt_token(bot.bot_token_enc))
    except Exception:
        return "(decrypt error)"


def get_or_create_notification_state(db: Session, host_id: str) -> HostNotificationState:
    state = db.get(HostNotificationState, host_id)
    if state is None:
        state = HostNotificationState(host_id=host_id, cooldowns_json={})
        db.add(state)
        db.flush()
    return state


def evaluate_host_status_transitions(
    db: Session,
    host: Host,
    *,
    prev_host_status: str,
    new_host_status: str,
    extra_json: dict[str, Any] | None = None,
    last_error: str = "",
    observed_at: datetime | None = None,
) -> list[NotificationEvent]:
    """Detect per-host status changes against persisted HostNotificationState."""
    ts = observed_at or utcnow()
    state = get_or_create_notification_state(db, host.id)
    events: list[NotificationEvent] = []

    effective_prev = state.last_host_status or prev_host_status
    state.last_host_status = new_host_status

    if effective_prev == "online" and new_host_status == "offline":
        fields = [
            {"name": "Host", "value": host.name, "inline": True},
            {"name": "Transition", "value": "online -> offline", "inline": True},
        ]
        if last_error:
            fields.append({"name": "Error", "value": last_error[:300], "inline": False})
        events.append(
            NotificationEvent(
                host_id=host.id,
                host_name=host.name,
                event_type="host_status",
                severity="critical",
                title=f"[{host.name}] Host Offline",
                description="Host became unreachable during polling.",
                fields=fields,
                occurred_at=ts,
            )
        )
    elif effective_prev == "offline" and new_host_status == "online":
        events.append(
            NotificationEvent(
                host_id=host.id,
                host_name=host.name,
                event_type="host_status",
                severity="recovery",
                title=f"[{host.name}] Host Recovered (Online)",
                description="Host is back online.",
                fields=[
                    {"name": "Host", "value": host.name, "inline": True},
                    {"name": "Transition", "value": "offline -> online", "inline": True},
                ],
                occurred_at=ts,
            )
        )

    if new_host_status == "online" and isinstance(extra_json, dict):
        # 2. RAID / S.M.A.R.T.
        raw_hw = extra_json.get("hardware_storage")
        if isinstance(raw_hw, dict) and raw_hw.get("available"):
            hw_health = str(raw_hw.get("health") or "UNKNOWN").upper()
            ld_bad = _safe_int(raw_hw.get("logical_drives_unhealthy"))
            pd_bad = _safe_int(raw_hw.get("physical_drives_unhealthy"))
            smart_bad = _safe_int(raw_hw.get("smart_disks_unhealthy"))
            if hw_health == "OK" and ld_bad == 0 and pd_bad == 0 and smart_bad == 0:
                curr_hw = "OK"
            else:
                tag = hw_health if hw_health != "OK" else "DEGRADED"
                curr_hw = f"{tag}(ld={ld_bad},pd={pd_bad},smart={smart_bad})"

            if state.last_raid_smart_state == "":
                state.last_raid_smart_state = curr_hw
            elif curr_hw != state.last_raid_smart_state:
                prev_hw = state.last_raid_smart_state
                state.last_raid_smart_state = curr_hw
                if curr_hw == "OK":
                    sev = "recovery"
                    title = f"[{host.name}] RAID / S.M.A.R.T. Recovered"
                    desc = "Hardware storage and S.M.A.R.T. health returned to OK."
                else:
                    sev = "warning" if (hw_health == "WARN" and ld_bad == 0 and pd_bad == 0) else "critical"
                    title = f"[{host.name}] RAID / S.M.A.R.T. Alert ({hw_health})"
                    desc = "Hardware RAID or S.M.A.R.T. issue detected."
                events.append(
                    NotificationEvent(
                        host_id=host.id,
                        host_name=host.name,
                        event_type="raid_smart",
                        severity=sev,
                        title=title,
                        description=desc,
                        fields=[
                            {"name": "Previous", "value": prev_hw, "inline": True},
                            {"name": "Current", "value": curr_hw, "inline": True},
                            {
                                "name": "Unhealthy Counts",
                                "value": f"Logical={ld_bad}, Physical={pd_bad}, SMART={smart_bad}",
                                "inline": False,
                            },
                        ],
                        occurred_at=ts,
                    )
                )

        # 3. Ceph Health
        raw_ceph = extra_json.get("ceph")
        if isinstance(raw_ceph, dict) and raw_ceph.get("available"):
            curr_ceph = str(raw_ceph.get("health") or "UNKNOWN").upper()
            if state.last_ceph_health == "":
                state.last_ceph_health = curr_ceph
            elif curr_ceph != state.last_ceph_health:
                prev_ceph = state.last_ceph_health
                state.last_ceph_health = curr_ceph
                if curr_ceph == "HEALTH_OK":
                    sev = "recovery"
                    title = f"[{host.name}] Ceph Health Recovered (HEALTH_OK)"
                elif curr_ceph == "HEALTH_ERR":
                    sev = "critical"
                    title = f"[{host.name}] Ceph Health Error ({curr_ceph})"
                else:
                    sev = "warning"
                    title = f"[{host.name}] Ceph Health Changed ({curr_ceph})"
                osds_up = _safe_int(raw_ceph.get("osds_up"))
                osds_total = _safe_int(raw_ceph.get("osds_total"))
                checks_cnt = _safe_int(raw_ceph.get("checks_count"))
                events.append(
                    NotificationEvent(
                        host_id=host.id,
                        host_name=host.name,
                        event_type="ceph_health",
                        severity=sev,
                        title=title,
                        description=f"Ceph cluster health transitioned from {prev_ceph} to {curr_ceph}.",
                        fields=[
                            {"name": "Transition", "value": f"{prev_ceph} -> {curr_ceph}", "inline": True},
                            {"name": "OSDs Up", "value": f"{osds_up}/{osds_total}", "inline": True},
                            {"name": "Checks", "value": str(checks_cnt), "inline": True},
                        ],
                        occurred_at=ts,
                    )
                )

        # 4. Storage Read-Only Mounts
        raw_storage = extra_json.get("storage")
        if isinstance(raw_storage, dict):
            ro_mounts = sorted(
                {str(m).strip() for m in (raw_storage.get("read_only_mounts") or []) if str(m).strip()}
            )
            ro_cnt = max(_safe_int(raw_storage.get("read_only_count")), len(ro_mounts))
            if ro_cnt == 0:
                curr_ro = "OK"
            elif ro_mounts:
                curr_ro = "RO:" + ",".join(ro_mounts)
            else:
                curr_ro = f"RO:{ro_cnt}"

            if state.last_storage_ro_state == "":
                state.last_storage_ro_state = curr_ro
            elif curr_ro != state.last_storage_ro_state:
                prev_ro = state.last_storage_ro_state
                state.last_storage_ro_state = curr_ro
                if curr_ro == "OK":
                    sev = "recovery"
                    title = f"[{host.name}] Storage Read-Only Recovered"
                    desc = "All monitored filesystems are writable again."
                else:
                    sev = "critical"
                    title = f"[{host.name}] Read-Only Filesystem Detected"
                    desc = "One or more filesystems are mounted read-only."
                mount_list = ", ".join(ro_mounts) if ro_mounts else ("(none)" if curr_ro == "OK" else f"{ro_cnt} mount(s)")
                events.append(
                    NotificationEvent(
                        host_id=host.id,
                        host_name=host.name,
                        event_type="storage_ro",
                        severity=sev,
                        title=title,
                        description=desc,
                        fields=[
                            {"name": "Previous", "value": prev_ro[:200], "inline": True},
                            {"name": "Current", "value": curr_ro[:200], "inline": True},
                            {"name": "Read-Only Mounts", "value": mount_list[:400], "inline": False},
                        ],
                        occurred_at=ts,
                    )
                )

        # 5. Docker Unhealthy Containers
        raw_docker = extra_json.get("docker")
        if isinstance(raw_docker, dict) and raw_docker.get("running"):
            curr_unhealthy = _safe_int(raw_docker.get("containers_unhealthy"))
            if state.last_docker_unhealthy_count is None:
                state.last_docker_unhealthy_count = curr_unhealthy
            elif curr_unhealthy != state.last_docker_unhealthy_count:
                prev_unhealthy = state.last_docker_unhealthy_count
                state.last_docker_unhealthy_count = curr_unhealthy
                running_cnt = _safe_int(raw_docker.get("containers_running"))
                total_cnt = _safe_int(raw_docker.get("containers_total"))
                if curr_unhealthy == 0:
                    events.append(
                        NotificationEvent(
                            host_id=host.id,
                            host_name=host.name,
                            event_type="docker_unhealthy",
                            severity="recovery",
                            title=f"[{host.name}] Docker Containers Recovered",
                            description="All running Docker containers are healthy.",
                            fields=[
                                {"name": "Unhealthy", "value": f"{prev_unhealthy} -> 0", "inline": True},
                                {"name": "Running", "value": f"{running_cnt}/{total_cnt}", "inline": True},
                            ],
                            occurred_at=ts,
                        )
                    )
                elif prev_unhealthy == 0 or curr_unhealthy > prev_unhealthy:
                    events.append(
                        NotificationEvent(
                            host_id=host.id,
                            host_name=host.name,
                            event_type="docker_unhealthy",
                            severity="warning",
                            title=f"[{host.name}] Docker Unhealthy Containers ({curr_unhealthy})",
                            description="Unhealthy Docker container(s) detected.",
                            fields=[
                                {"name": "Unhealthy", "value": f"{prev_unhealthy} -> {curr_unhealthy}", "inline": True},
                                {"name": "Running", "value": f"{running_cnt}/{total_cnt}", "inline": True},
                            ],
                            occurred_at=ts,
                        )
                    )

    state.updated_at = ts
    return events


def _to_jst(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(JST)


def build_event_embed(event: NotificationEvent) -> dict[str, Any]:
    ts_jst = _to_jst(event.occurred_at)
    embed: dict[str, Any] = {
        "title": event.title[:256],
        "description": event.description[:2048] if event.description else "",
        "color": SEVERITY_COLORS.get(event.severity, SEVERITY_COLORS["info"]),
        "timestamp": ts_jst.isoformat(),
        "footer": {
            "text": f"HostOps • {EVENT_TYPE_LABELS.get(event.event_type, event.event_type)}",
        },
    }
    if event.fields:
        embed["fields"] = [
            {
                "name": str(f.get("name", ""))[:256],
                "value": str(f.get("value", "-"))[:1024] or "-",
                "inline": bool(f.get("inline", False)),
            }
            for f in event.fields[:25]
        ]
    pub = (settings.public_url or "").strip().rstrip("/")
    if pub and event.host_id:
        embed["url"] = f"{pub}/hosts/{event.host_id}"
    return embed


def build_secota_message(event: NotificationEvent, *, mention: str = "") -> str:
    """Format a NotificationEvent into plain/Markdown text (1..4000 chars) for Secota Manor."""
    ts_jst = _to_jst(event.occurred_at)
    sev_tag = _SECOTA_SEVERITY_TAGS.get(event.severity, "[INFO]")
    lines: list[str] = []
    if mention.strip():
        lines.append(mention.strip())
    lines.append(f"{sev_tag} **{event.title}**")
    if event.description and event.description.strip():
        lines.append(event.description.strip())
    for f in event.fields[:25]:
        name = str(f.get("name", "")).strip()
        value = str(f.get("value", "-")).strip() or "-"
        if name:
            lines.append(f"- **{name}**: {value}")
    pub = (settings.public_url or "").strip().rstrip("/")
    if pub and event.host_id:
        lines.append(f"URL: {pub}/hosts/{event.host_id}")
    ev_label = EVENT_TYPE_LABELS.get(event.event_type, event.event_type)
    lines.append(f"HostOps • {ev_label} | {ts_jst.strftime('%Y-%m-%d %H:%M:%S JST')}")
    text = "\n".join(lines).strip()
    if len(text) > 4000:
        text = text[:3997].rstrip() + "..."
    return text or "[HostOps Notification]"


def _build_secota_fallback_message(embed: dict[str, Any], *, mention: str = "") -> str:
    lines: list[str] = []
    if mention.strip():
        lines.append(mention.strip())
    title = str(embed.get("title") or "").strip()
    desc = str(embed.get("description") or "").strip()
    if title:
        lines.append(f"**{title}**")
    if desc:
        lines.append(desc)
    for f in (embed.get("fields") or [])[:25]:
        if isinstance(f, dict):
            name = str(f.get("name") or "").strip()
            value = str(f.get("value") or "-").strip() or "-"
            if name:
                lines.append(f"- **{name}**: {value}")
    url = str(embed.get("url") or "").strip()
    if url:
        lines.append(f"URL: {url}")
    text = "\n".join(lines).strip() or "[HostOps Notification]"
    if len(text) > 4000:
        text = text[:3997].rstrip() + "..."
    return text


def _extract_retry_after(resp: httpx.Response) -> float:
    try:
        data = resp.json()
        if isinstance(data, dict) and data.get("retry_after") is not None:
            return float(data["retry_after"])
    except Exception:
        pass
    raw_hdr = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
    if raw_hdr:
        try:
            return float(str(raw_hdr).strip())
        except ValueError:
            return 0.0
    return 0.0


def _extract_discord_error(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            msg = data.get("message") or data.get("detail") or ""
            code = data.get("code")
            if msg and code is not None:
                return f"HTTP {resp.status_code} (code {code}): {msg}"
            if msg:
                return f"HTTP {resp.status_code}: {msg}"
    except Exception:
        pass
    text = (resp.text or "").strip()
    return f"HTTP {resp.status_code}: {text[:300]}" if text else f"HTTP {resp.status_code}"


async def send_discord_payload(
    *,
    bot_type: str,
    bot_token_enc: str = "",
    default_channel_id: str = "",
    webhook_url_enc: str = "",
    username_override: str = "",
    embed: dict[str, Any],
    content: str = "",
    channel_id_override: str = "",
    event: NotificationEvent | None = None,
) -> tuple[bool, int | None, str]:
    """Send a notification message via Discord Bot API, Discord Webhook, or Secota Manor Webhook."""
    payload: dict[str, Any] = {}
    headers = {"Content-Type": "application/json"}
    try:
        if bot_type == "bot":
            if not bot_token_enc:
                return False, None, "Bot token is not configured"
            token = decrypt_token(bot_token_enc)
            target_channel = (channel_id_override or default_channel_id or "").strip()
            if not target_channel:
                return False, None, "Target Discord Channel ID is empty"
            url = f"{DISCORD_API_BASE}/channels/{target_channel}/messages"
            headers["Authorization"] = f"Bot {token}"
            payload = {"embeds": [embed]}
            if content.strip():
                payload["content"] = content.strip()[:2000]
        elif bot_type == "webhook":
            if not webhook_url_enc:
                return False, None, "Webhook URL is not configured"
            url = decrypt_token(webhook_url_enc)
            payload = {"embeds": [embed]}
            if content.strip():
                payload["content"] = content.strip()[:2000]
            if username_override.strip():
                payload["username"] = username_override.strip()[:80]
        elif bot_type == "secota_webhook":
            if not webhook_url_enc:
                return False, None, "Secota Webhook URL is not configured"
            url = decrypt_token(webhook_url_enc)
            parsed = urlsplit(url)
            m = _SECOTA_PATH_RE.match(parsed.path or "")
            has_url_token = bool(m and m.group(2))
            if not has_url_token:
                if not bot_token_enc:
                    return False, None, "Secota Bearer token is not configured"
                bearer = decrypt_token(bot_token_enc)
                headers["Authorization"] = f"Bearer {bearer}"
            msg_text = (
                build_secota_message(event, mention=content)
                if event is not None
                else _build_secota_fallback_message(embed, mention=content)
            )
            payload = {"content": msg_text}
            if username_override.strip():
                payload["username"] = username_override.strip()[:32]
        else:
            return False, None, f"Unsupported bot_type: {bot_type}"
    except Exception as exc:
        return False, None, str(exc)[:500]

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code == 429:
                retry_after = _extract_retry_after(resp)
                if 0.0 < retry_after <= 5.0:
                    await asyncio.sleep(retry_after)
                    resp = await client.post(url, json=payload, headers=headers)
        if 200 <= resp.status_code < 300:
            return True, resp.status_code, ""
        return False, resp.status_code, _extract_discord_error(resp)[:500]
    except httpx.HTTPError as exc:
        return False, None, f"HTTP error: {exc}"[:500]
    except Exception as exc:
        return False, None, str(exc)[:500]


def _cooldown_key(rule_id: str, event_type: str, severity: str) -> str:
    if event_type == "traffic_log":
        return f"{rule_id}:traffic_log"
    return f"{rule_id}:{event_type}:{severity}"


def _is_in_cooldown(
    cooldowns: dict[str, Any],
    key: str,
    cooldown_sec: int,
    now: datetime,
) -> bool:
    if cooldown_sec <= 0:
        return False
    raw_ts = cooldowns.get(key)
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return False
    try:
        prev = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
        if prev.tzinfo is not None:
            prev = prev.astimezone(timezone.utc).replace(tzinfo=None)
        return (now - prev).total_seconds() < cooldown_sec
    except ValueError:
        return False


@dataclass
class _PreparedDelivery:
    host_id: str
    bot_id: str
    rule_id: str
    bot_type: str
    bot_token_enc: str
    default_channel_id: str
    webhook_url_enc: str
    username_override: str
    channel_id_override: str
    cooldown_sec: int
    cd_key: str
    event: NotificationEvent
    embed: dict[str, Any]
    content: str


async def _execute_deliveries(deliveries: list[_PreparedDelivery]) -> int:
    if not deliveries:
        return 0
    results: list[tuple[_PreparedDelivery, bool, int | None, str]] = []
    for item in deliveries:
        ok, http_status, err = await send_discord_payload(
            bot_type=item.bot_type,
            bot_token_enc=item.bot_token_enc,
            default_channel_id=item.default_channel_id,
            webhook_url_enc=item.webhook_url_enc,
            username_override=item.username_override,
            embed=item.embed,
            content=item.content,
            channel_id_override=item.channel_id_override,
            event=item.event,
        )
        results.append((item, ok, http_status, err))

    sent_count = 0
    now = utcnow()
    with SessionLocal() as db:
        states_cache: dict[str, HostNotificationState] = {}
        for item, ok, http_status, err in results:
            db.add(
                NotificationDeliveryLog(
                    host_id=item.host_id,
                    bot_id=item.bot_id,
                    rule_id=item.rule_id,
                    event_type=item.event.event_type,
                    severity=item.event.severity,
                    title=item.event.title[:255],
                    summary=item.event.description[:500],
                    status="sent" if ok else "failed",
                    http_status=http_status,
                    error_message=err[:500] if err else "",
                    created_at=now,
                )
            )
            rule = db.get(HostNotificationRule, item.rule_id)
            if rule is not None:
                if ok:
                    rule.last_notified_at = now
                    rule.last_error = ""
                else:
                    rule.last_error = err[:500]
            if ok:
                sent_count += 1
                state = states_cache.get(item.host_id)
                if state is None:
                    state = get_or_create_notification_state(db, item.host_id)
                    states_cache[item.host_id] = state
                cooldowns = dict(state.cooldowns_json or {})
                cooldowns[item.cd_key] = now.replace(tzinfo=timezone.utc).isoformat()
                state.cooldowns_json = cooldowns
                state.updated_at = now
        db.commit()
    return sent_count


async def dispatch_notification_events(events: list[NotificationEvent]) -> int:
    """Dispatch host status transition events to matching Discord notification rules."""
    if not events:
        return 0
    try:
        now = utcnow()
        host_ids = sorted({e.host_id for e in events})
        deliveries: list[_PreparedDelivery] = []
        with SessionLocal() as db:
            rules = (
                db.query(HostNotificationRule)
                .options(joinedload(HostNotificationRule.bot))
                .filter(
                    HostNotificationRule.host_id.in_(host_ids),
                    HostNotificationRule.enabled.is_(True),
                )
                .order_by(HostNotificationRule.created_at.asc())
                .all()
            )
            states = {
                s.host_id: s
                for s in db.query(HostNotificationState)
                .filter(HostNotificationState.host_id.in_(host_ids))
                .all()
            }
            rules_by_host: dict[str, list[HostNotificationRule]] = {}
            for r in rules:
                if r.bot is not None and r.bot.is_enabled:
                    rules_by_host.setdefault(r.host_id, []).append(r)

            for ev in events:
                host_rules = rules_by_host.get(ev.host_id, [])
                if not host_rules:
                    continue
                state = states.get(ev.host_id)
                cooldowns = dict(state.cooldowns_json or {}) if state else {}
                embed = build_event_embed(ev)
                for r in host_rules:
                    allowed_events = r.events_json if isinstance(r.events_json, list) else []
                    if ev.event_type not in allowed_events:
                        continue
                    cd_key = _cooldown_key(r.id, ev.event_type, ev.severity)
                    if _is_in_cooldown(cooldowns, cd_key, int(r.cooldown_sec or 0), now):
                        continue
                    bot = r.bot
                    deliveries.append(
                        _PreparedDelivery(
                            host_id=ev.host_id,
                            bot_id=bot.id,
                            rule_id=r.id,
                            bot_type=bot.bot_type,
                            bot_token_enc=bot.bot_token_enc,
                            default_channel_id=bot.default_channel_id,
                            webhook_url_enc=bot.webhook_url_enc,
                            username_override=bot.username_override,
                            channel_id_override=r.channel_id_override,
                            cooldown_sec=int(r.cooldown_sec or 0),
                            cd_key=cd_key,
                            event=ev,
                            embed=embed,
                            content=(r.mention or "").strip(),
                        )
                    )
        return await _execute_deliveries(deliveries)
    except Exception:
        logger.exception("Unexpected error dispatching Discord notification events")
        return 0


def _format_traffic_flow_line(entry: Any) -> str:
    obs = getattr(entry, "observed_at", None)
    ts_str = _to_jst(obs).strftime("%H:%M:%S") if isinstance(obs, datetime) else "--:--:--"
    chain = str(getattr(entry, "chain", "") or "-")
    proto = str(getattr(entry, "proto", "") or "-").upper()
    src_ip = str(getattr(entry, "src_ip", "") or "-")
    dst_ip = str(getattr(entry, "dst_ip", "") or "-")
    sport = getattr(entry, "src_port", None)
    dport = getattr(entry, "dst_port", None)
    src = f"{src_ip}:{sport}" if sport else src_ip
    dst = f"{dst_ip}:{dport}" if dport else dst_ip
    rname = str(getattr(entry, "rule_name", "") or getattr(entry, "rule_id", "") or "-")
    return f"`{ts_str}` **{chain}** {proto} `{src}` -> `{dst}` ({rname})"


async def dispatch_traffic_log_events(
    db: Session,
    host: Host,
    entries: Sequence[Any],
) -> int:
    """Batch-summarize newly recorded traffic logs and notify matching rules."""
    if not entries:
        return 0
    try:
        now = utcnow()
        rules = (
            db.query(HostNotificationRule)
            .options(joinedload(HostNotificationRule.bot))
            .filter(
                HostNotificationRule.host_id == host.id,
                HostNotificationRule.enabled.is_(True),
            )
            .order_by(HostNotificationRule.created_at.asc())
            .all()
        )
        if not rules:
            return 0

        state = db.get(HostNotificationState, host.id)
        cooldowns = dict(state.cooldowns_json or {}) if state else {}
        deliveries: list[_PreparedDelivery] = []

        for r in rules:
            if r.bot is None or not r.bot.is_enabled:
                continue
            allowed_events = r.events_json if isinstance(r.events_json, list) else []
            if "traffic_log" not in allowed_events:
                continue

            filter_ids = {
                str(x).strip()
                for x in (r.traffic_rule_ids_json if isinstance(r.traffic_rule_ids_json, list) else [])
                if str(x).strip()
            }
            if filter_ids:
                matched = [e for e in entries if str(getattr(e, "rule_id", "") or "") in filter_ids]
            else:
                matched = list(entries)
            if not matched:
                continue

            cd_key = _cooldown_key(r.id, "traffic_log", "info")
            if _is_in_cooldown(cooldowns, cd_key, int(r.cooldown_sec or 0), now):
                continue

            cnt = len(matched)
            rule_counter: Counter[str] = Counter()
            for e in matched:
                lbl = str(getattr(e, "rule_name", "") or getattr(e, "rule_id", "") or "unknown")
                rule_counter[lbl] += 1
            breakdown = ", ".join(f"{name} ({c})" for name, c in rule_counter.most_common(5))
            if len(rule_counter) > 5:
                breakdown += f" (+{len(rule_counter) - 5} rules)"

            sample_lines = [_format_traffic_flow_line(e) for e in matched[:8]]
            if cnt > 8:
                sample_lines.append(f"... and {cnt - 8} more event(s)")

            last_obs = getattr(matched[-1], "observed_at", None)
            occurred_at = last_obs if isinstance(last_obs, datetime) else now
            ev = NotificationEvent(
                host_id=host.id,
                host_name=host.name,
                event_type="traffic_log",
                severity="info",
                title=f"[{host.name}] Recorded Traffic Detected ({cnt} event{'s' if cnt != 1 else ''})",
                description=f"Matched {cnt} recorded traffic log event(s) on {host.name}.",
                fields=[
                    {"name": "Traffic Rules", "value": breakdown[:1024] or "-", "inline": False},
                    {"name": "Sample Flows (JST)", "value": "\n".join(sample_lines)[:1024] or "-", "inline": False},
                ],
                occurred_at=occurred_at,
            )
            bot = r.bot
            deliveries.append(
                _PreparedDelivery(
                    host_id=host.id,
                    bot_id=bot.id,
                    rule_id=r.id,
                    bot_type=bot.bot_type,
                    bot_token_enc=bot.bot_token_enc,
                    default_channel_id=bot.default_channel_id,
                    webhook_url_enc=bot.webhook_url_enc,
                    username_override=bot.username_override,
                    channel_id_override=r.channel_id_override,
                    cooldown_sec=int(r.cooldown_sec or 0),
                    cd_key=cd_key,
                    event=ev,
                    embed=build_event_embed(ev),
                    content=(r.mention or "").strip(),
                )
            )

        return await _execute_deliveries(deliveries)
    except Exception:
        logger.exception("Unexpected error dispatching traffic log notifications for host %s", host.id)
        return 0


async def send_bot_test_message(
    db: Session,
    bot: DiscordBot,
    *,
    channel_id_override: str = "",
    host: Host | None = None,
    rule: HostNotificationRule | None = None,
) -> tuple[bool, int | None, str]:
    """Send a test Embed via the given DiscordBot and record test/delivery status."""
    now = utcnow()
    if host and rule:
        scope_desc = f"Test notification for host **{host.name}** (rule: `{rule.name}`)."
    elif bot.bot_type == "secota_webhook":
        scope_desc = f"Test notification from HostOps Secota Manor Webhook **{bot.name}**."
    else:
        scope_desc = f"Test notification from HostOps Discord Bot **{bot.name}**."
    fields = [
        {"name": "Bot", "value": f"{bot.name} ({bot.bot_type})", "inline": True},
    ]
    if host is not None:
        fields.append({"name": "Host", "value": host.name, "inline": True})
    if rule is not None:
        ev_labels = ", ".join(rule.events_json or []) or "-"
        fields.append({"name": "Events", "value": ev_labels[:512], "inline": False})

    test_title = (
        "[HostOps] Secota Manor Notification Test"
        if bot.bot_type == "secota_webhook"
        else "[HostOps] Discord Notification Test"
    )
    ev = NotificationEvent(
        host_id=host.id if host else "",
        host_name=host.name if host else "",
        event_type="test",
        severity="info",
        title=test_title,
        description=scope_desc,
        fields=fields,
        occurred_at=now,
    )
    embed = build_event_embed(ev)
    content = (rule.mention or "").strip() if rule else ""

    # Snapshot fields before awaiting network call
    bot_id = bot.id
    bot_type = bot.bot_type
    bot_token_enc = bot.bot_token_enc
    default_channel_id = bot.default_channel_id
    webhook_url_enc = bot.webhook_url_enc
    username_override = bot.username_override
    host_id = host.id if host else None
    rule_id = rule.id if rule else None

    ok, http_status, err = await send_discord_payload(
        bot_type=bot_type,
        bot_token_enc=bot_token_enc,
        default_channel_id=default_channel_id,
        webhook_url_enc=webhook_url_enc,
        username_override=username_override,
        embed=embed,
        content=content,
        channel_id_override=channel_id_override,
        event=ev,
    )

    bot_row = db.get(DiscordBot, bot_id)
    if bot_row is not None:
        bot_row.last_test_at = now
        bot_row.last_test_ok = ok
        bot_row.last_error = "" if ok else err[:500]

    if rule_id is not None:
        rule_row = db.get(HostNotificationRule, rule_id)
        if rule_row is not None:
            if ok:
                rule_row.last_notified_at = now
                rule_row.last_error = ""
            else:
                rule_row.last_error = err[:500]

    db.add(
        NotificationDeliveryLog(
            host_id=host_id,
            bot_id=bot_id,
            rule_id=rule_id,
            event_type="test",
            severity="info",
            title=ev.title,
            summary=scope_desc[:500],
            status="sent" if ok else "failed",
            http_status=http_status,
            error_message=err[:500] if err else "",
            created_at=now,
        )
    )
    db.commit()
    return ok, http_status, err


def prune_old_notification_logs(db: Session) -> int:
    cutoff = utcnow() - timedelta(days=max(1, int(settings.notification_log_retention_days)))
    deleted = (
        db.query(NotificationDeliveryLog)
        .filter(NotificationDeliveryLog.created_at < cutoff)
        .delete(synchronize_session=False)
    )
    db.commit()
    return int(deleted or 0)
