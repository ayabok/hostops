from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from server.auth import (
    client_ip,
    decrypt_token,
    encrypt_token,
    record_audit,
    require_admin,
    require_operator,
    require_viewer,
)
from server.database import get_db
from server.models import (
    DiscordBot,
    Host,
    HostNotificationRule,
    HostTrafficRule,
    NotificationDeliveryLog,
    User,
    utcnow,
)
from server.routers.host_api import _get_host_or_404
from server.schemas import (
    DiscordBotCreate,
    DiscordBotOut,
    DiscordBotTestOut,
    DiscordBotTestRequest,
    DiscordBotUpdate,
    HostNotificationOverviewOut,
    HostNotificationRuleCreate,
    HostNotificationRuleOut,
    HostNotificationRuleUpdate,
    NotificationDeliveryLogOut,
)
from server.services import discord_notifier as notif_svc

router = APIRouter(tags=["notifications"])


def _clean_name(raw: str, label: str = "Name") -> str:
    val = (raw or "").strip()
    if not val or len(val) > 128 or any(ch in val for ch in "\r\n\x00"):
        raise HTTPException(
            status_code=400,
            detail=f"{label} must be 1..128 chars without control characters",
        )
    return val


def _bot_to_out(bot: DiscordBot, *, rule_count: int = 0) -> DiscordBotOut:
    return DiscordBotOut(
        id=bot.id,
        name=bot.name,
        bot_type=bot.bot_type,
        masked_secret=notif_svc.get_bot_masked_secret(bot),
        default_channel_id=bot.default_channel_id or "",
        username_override=bot.username_override or "",
        description=bot.description or "",
        is_enabled=bool(bot.is_enabled),
        rule_count=int(rule_count),
        last_test_at=bot.last_test_at,
        last_test_ok=bot.last_test_ok,
        last_error=bot.last_error or "",
        created_by=bot.created_by or "",
        created_at=bot.created_at,
        updated_at=bot.updated_at,
    )


def _rule_to_out(rule: HostNotificationRule, bot: DiscordBot | None = None) -> HostNotificationRuleOut:
    b = bot or rule.bot
    bot_type = b.bot_type if b is not None else "bot"
    eff_ch = ""
    if bot_type == "bot":
        eff_ch = (rule.channel_id_override or (b.default_channel_id if b is not None else "") or "").strip()
    return HostNotificationRuleOut(
        id=rule.id,
        host_id=rule.host_id,
        bot_id=rule.bot_id,
        bot_name=b.name if b is not None else rule.bot_id,
        bot_type=bot_type,
        bot_enabled=bool(b.is_enabled) if b is not None else False,
        effective_channel_id=eff_ch,
        name=rule.name,
        enabled=bool(rule.enabled),
        events=list(rule.events_json) if isinstance(rule.events_json, list) else [],
        channel_id_override=rule.channel_id_override or "",
        traffic_rule_ids=(
            list(rule.traffic_rule_ids_json) if isinstance(rule.traffic_rule_ids_json, list) else []
        ),
        cooldown_sec=int(rule.cooldown_sec or 0),
        mention=rule.mention or "",
        last_notified_at=rule.last_notified_at,
        last_error=rule.last_error or "",
        created_by=rule.created_by or "",
        created_at=rule.created_at,
        updated_at=rule.updated_at,
    )


def _logs_to_out(db: Session, rows: list[NotificationDeliveryLog]) -> list[NotificationDeliveryLogOut]:
    host_ids = {r.host_id for r in rows if r.host_id}
    bot_ids = {r.bot_id for r in rows if r.bot_id}
    host_names = (
        {hid: name for hid, name in db.query(Host.id, Host.name).filter(Host.id.in_(host_ids)).all()}
        if host_ids
        else {}
    )
    bot_names = (
        {
            bid: name
            for bid, name in db.query(DiscordBot.id, DiscordBot.name)
            .filter(DiscordBot.id.in_(bot_ids))
            .all()
        }
        if bot_ids
        else {}
    )
    return [
        NotificationDeliveryLogOut(
            id=r.id,
            host_id=r.host_id,
            host_name=host_names.get(r.host_id or "", ""),
            bot_id=r.bot_id,
            bot_name=bot_names.get(r.bot_id or "", ""),
            rule_id=r.rule_id,
            event_type=r.event_type,
            severity=r.severity,
            title=r.title,
            summary=r.summary,
            status=r.status,
            http_status=r.http_status,
            error_message=r.error_message,
            created_at=r.created_at,
        )
        for r in rows
    ]


def _bot_rule_counts(db: Session) -> dict[str, int]:
    rows = (
        db.query(HostNotificationRule.bot_id, func.count(HostNotificationRule.id))
        .group_by(HostNotificationRule.bot_id)
        .all()
    )
    return {str(bid): int(cnt) for bid, cnt in rows}


def _get_bot_or_404(db: Session, bot_id: str) -> DiscordBot:
    bot = db.get(DiscordBot, bot_id)
    if bot is None:
        raise HTTPException(status_code=404, detail="Discord bot not found")
    return bot


def _validate_rule_traffic_ids(db: Session, host_id: str, raw_ids: list[str] | None) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_ids or []:
        rid = str(item or "").strip()
        if rid and rid not in seen:
            seen.add(rid)
            cleaned.append(rid)
    if not cleaned:
        return []
    valid_ids = {
        row[0]
        for row in db.query(HostTrafficRule.id)
        .filter(HostTrafficRule.host_id == host_id, HostTrafficRule.id.in_(cleaned))
        .all()
    }
    unknown = [rid for rid in cleaned if rid not in valid_ids]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown traffic rule ID(s) for this host: {', '.join(unknown)}",
        )
    return cleaned


@router.get("/api/v1/discord/bots", response_model=list[DiscordBotOut])
def list_discord_bots(
    db: Session = Depends(get_db),
    _: User = Depends(require_operator),
):
    bots = db.query(DiscordBot).order_by(DiscordBot.created_at.asc()).all()
    counts = _bot_rule_counts(db)
    return [_bot_to_out(b, rule_count=counts.get(b.id, 0)) for b in bots]


@router.post(
    "/api/v1/discord/bots",
    response_model=DiscordBotOut,
    status_code=status.HTTP_201_CREATED,
)
def create_discord_bot(
    payload: DiscordBotCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    clean_name = _clean_name(payload.name, "Bot name")
    dup = db.query(DiscordBot.id).filter(DiscordBot.name == clean_name).first()
    if dup is not None:
        raise HTTPException(status_code=409, detail="A Discord bot with this name already exists")

    bot_type = payload.bot_type.strip().lower()
    token_enc = ""
    webhook_enc = ""
    channel_id = ""
    username_override = ""

    try:
        if bot_type == "bot":
            raw_token = (payload.bot_token or "").strip()
            if not raw_token or any(ch in raw_token for ch in "\r\n\x00"):
                raise notif_svc.NotificationValidationError("Bot token is required for Discord Bot mode")
            channel_id = notif_svc.validate_channel_id(payload.default_channel_id, required=True)
            token_enc = encrypt_token(raw_token)
        elif bot_type == "webhook":
            clean_url = notif_svc.validate_webhook_url(payload.webhook_url)
            webhook_enc = encrypt_token(clean_url)
            username_override = (payload.username_override or "").strip()[:80]
        elif bot_type == "secota_webhook":
            clean_url, has_url_token = notif_svc.validate_secota_webhook_url(payload.webhook_url)
            webhook_enc = encrypt_token(clean_url)
            if not has_url_token:
                raw_bearer = notif_svc.validate_secota_bearer_token(payload.bot_token, required=True)
                token_enc = encrypt_token(raw_bearer)
            username_override = notif_svc.validate_secota_username(payload.username_override)
        else:
            raise notif_svc.NotificationValidationError(f"Unsupported bot_type: {bot_type}")
    except notif_svc.NotificationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utcnow()
    bot = DiscordBot(
        id=f"bot-{uuid.uuid4().hex[:12]}",
        name=clean_name,
        bot_type=bot_type,
        bot_token_enc=token_enc,
        default_channel_id=channel_id,
        webhook_url_enc=webhook_enc,
        username_override=username_override,
        description=(payload.description or "").strip(),
        is_enabled=bool(payload.is_enabled),
        created_by=admin.username,
        created_at=now,
        updated_at=now,
    )
    db.add(bot)
    db.commit()
    db.refresh(bot)

    record_audit(
        db,
        admin,
        "discord_bot.create",
        target=bot.name,
        detail=f"bot_id={bot.id} type={bot.bot_type} enabled={bot.is_enabled}",
        ip_address=client_ip(request),
    )
    return _bot_to_out(bot, rule_count=0)


@router.patch("/api/v1/discord/bots/{bot_id}", response_model=DiscordBotOut)
def update_discord_bot(
    bot_id: str,
    payload: DiscordBotUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    bot = _get_bot_or_404(db, bot_id)

    if payload.name is not None:
        clean_name = _clean_name(payload.name, "Bot name")
        dup = (
            db.query(DiscordBot.id)
            .filter(DiscordBot.name == clean_name, DiscordBot.id != bot.id)
            .first()
        )
        if dup is not None:
            raise HTTPException(status_code=409, detail="A Discord bot with this name already exists")
        bot.name = clean_name

    next_type = payload.bot_type.strip().lower() if payload.bot_type is not None else bot.bot_type

    try:
        if next_type == "bot":
            if payload.bot_token is not None and payload.bot_token.strip():
                raw_token = payload.bot_token.strip()
                if any(ch in raw_token for ch in "\r\n\x00"):
                    raise notif_svc.NotificationValidationError("Bot token contains invalid characters")
                bot.bot_token_enc = encrypt_token(raw_token)
            elif bot.bot_type != "bot" or not bot.bot_token_enc:
                raise notif_svc.NotificationValidationError("Bot token is required for Discord Bot mode")

            next_channel = (
                payload.default_channel_id
                if payload.default_channel_id is not None
                else bot.default_channel_id
            )
            bot.default_channel_id = notif_svc.validate_channel_id(next_channel, required=True)
            if bot.bot_type != "bot":
                bot.webhook_url_enc = ""
                bot.username_override = ""
        elif next_type == "webhook":
            if payload.webhook_url is not None and payload.webhook_url.strip():
                clean_url = notif_svc.validate_webhook_url(payload.webhook_url)
                bot.webhook_url_enc = encrypt_token(clean_url)
            elif bot.bot_type != "webhook" or not bot.webhook_url_enc:
                raise notif_svc.NotificationValidationError("Webhook URL is required for Webhook mode")

            if payload.username_override is not None:
                bot.username_override = payload.username_override.strip()[:80]
            if bot.bot_type != "webhook":
                bot.bot_token_enc = ""
                bot.default_channel_id = ""
        elif next_type == "secota_webhook":
            if payload.webhook_url is not None and payload.webhook_url.strip():
                clean_url, has_url_token = notif_svc.validate_secota_webhook_url(payload.webhook_url)
                bot.webhook_url_enc = encrypt_token(clean_url)
            elif bot.bot_type == "secota_webhook" and bot.webhook_url_enc:
                _, has_url_token = notif_svc.validate_secota_webhook_url(
                    decrypt_token(bot.webhook_url_enc)
                )
            else:
                raise notif_svc.NotificationValidationError(
                    "Webhook URL is required for Secota Manor Webhook mode"
                )

            if has_url_token:
                bot.bot_token_enc = ""
            elif payload.bot_token is not None and payload.bot_token.strip():
                raw_bearer = notif_svc.validate_secota_bearer_token(payload.bot_token, required=True)
                bot.bot_token_enc = encrypt_token(raw_bearer)
            elif bot.bot_type == "secota_webhook" and bot.bot_token_enc:
                pass
            else:
                raise notif_svc.NotificationValidationError(
                    "Bearer token is required when Secota Webhook URL does not include a token"
                )

            if payload.username_override is not None:
                bot.username_override = notif_svc.validate_secota_username(payload.username_override)
            elif bot.bot_type != "secota_webhook":
                bot.username_override = notif_svc.validate_secota_username(bot.username_override)
            bot.default_channel_id = ""
        else:
            raise notif_svc.NotificationValidationError(f"Unsupported bot_type: {next_type}")
    except notif_svc.NotificationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    bot.bot_type = next_type
    if payload.description is not None:
        bot.description = payload.description.strip()
    if payload.is_enabled is not None:
        bot.is_enabled = bool(payload.is_enabled)
    bot.updated_at = utcnow()
    db.commit()
    db.refresh(bot)

    counts = _bot_rule_counts(db)
    record_audit(
        db,
        admin,
        "discord_bot.update",
        target=bot.name,
        detail=f"bot_id={bot.id} type={bot.bot_type} enabled={bot.is_enabled}",
        ip_address=client_ip(request),
    )
    return _bot_to_out(bot, rule_count=counts.get(bot.id, 0))


@router.delete("/api/v1/discord/bots/{bot_id}")
def delete_discord_bot(
    bot_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    bot = _get_bot_or_404(db, bot_id)
    name = bot.name
    db.delete(bot)
    db.commit()
    record_audit(
        db,
        admin,
        "discord_bot.delete",
        target=name,
        detail=f"bot_id={bot_id}",
        ip_address=client_ip(request),
    )
    return {"deleted": True, "id": bot_id}


@router.post("/api/v1/discord/bots/{bot_id}/test", response_model=DiscordBotTestOut)
async def test_discord_bot(
    bot_id: str,
    request: Request,
    payload: DiscordBotTestRequest | None = None,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    bot = _get_bot_or_404(db, bot_id)
    ch_override = ""
    if payload and payload.channel_id.strip():
        if bot.bot_type != "bot":
            raise HTTPException(
                status_code=400,
                detail="Channel ID override is only supported for Discord Bot mode",
            )
        try:
            ch_override = notif_svc.validate_channel_id(payload.channel_id, required=True)
        except notif_svc.NotificationValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    ok, http_status, err = await notif_svc.send_bot_test_message(
        db, bot, channel_id_override=ch_override
    )
    record_audit(
        db,
        admin,
        "discord_bot.test",
        target=bot.name,
        detail=f"bot_id={bot.id} ok={ok} status={http_status}",
        ip_address=client_ip(request),
    )
    return DiscordBotTestOut(ok=ok, http_status=http_status, error=err)


@router.get("/api/v1/discord/logs", response_model=list[NotificationDeliveryLogOut])
def list_all_notification_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    rows = (
        db.query(NotificationDeliveryLog)
        .order_by(NotificationDeliveryLog.created_at.desc(), NotificationDeliveryLog.id.desc())
        .limit(limit)
        .all()
    )
    return _logs_to_out(db, rows)


@router.get(
    "/api/v1/hosts/{host_id}/notifications/rules",
    response_model=HostNotificationOverviewOut,
)
def list_host_notification_rules(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    rules = (
        db.query(HostNotificationRule)
        .options(joinedload(HostNotificationRule.bot))
        .filter(HostNotificationRule.host_id == host.id)
        .order_by(HostNotificationRule.created_at.asc())
        .all()
    )
    bots = db.query(DiscordBot).order_by(DiscordBot.created_at.asc()).all()
    counts = _bot_rule_counts(db)
    logs = (
        db.query(NotificationDeliveryLog)
        .filter(NotificationDeliveryLog.host_id == host.id)
        .order_by(NotificationDeliveryLog.created_at.desc(), NotificationDeliveryLog.id.desc())
        .limit(30)
        .all()
    )
    return HostNotificationOverviewOut(
        rules=[_rule_to_out(r) for r in rules],
        bots=[_bot_to_out(b, rule_count=counts.get(b.id, 0)) for b in bots],
        logs=_logs_to_out(db, logs),
    )


@router.post(
    "/api/v1/hosts/{host_id}/notifications/rules",
    response_model=HostNotificationRuleOut,
    status_code=status.HTTP_201_CREATED,
)
def create_host_notification_rule(
    host_id: str,
    payload: HostNotificationRuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    operator: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    bot = _get_bot_or_404(db, payload.bot_id)
    clean_name = _clean_name(payload.name, "Rule name")

    try:
        events = notif_svc.validate_event_types(payload.events)
        ch_override = notif_svc.validate_channel_id(payload.channel_id_override, required=False)
    except notif_svc.NotificationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if ch_override and bot.bot_type != "bot":
        raise HTTPException(
            status_code=400,
            detail="Channel ID override is only supported for Discord Bot mode",
        )

    traffic_ids = _validate_rule_traffic_ids(db, host.id, payload.traffic_rule_ids)
    now = utcnow()
    rule = HostNotificationRule(
        id=f"nrule-{uuid.uuid4().hex[:12]}",
        host_id=host.id,
        bot_id=bot.id,
        name=clean_name,
        enabled=bool(payload.enabled),
        events_json=events,
        channel_id_override=ch_override,
        traffic_rule_ids_json=traffic_ids,
        cooldown_sec=int(payload.cooldown_sec),
        mention=(payload.mention or "").strip()[:128],
        created_by=operator.username,
        created_at=now,
        updated_at=now,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    record_audit(
        db,
        operator,
        "host_notification_rule.create",
        host_id=host.id,
        target=f"{host.name}:{rule.name}",
        detail=f"rule_id={rule.id} bot_id={bot.id} events={','.join(events)}",
        ip_address=client_ip(request),
    )
    return _rule_to_out(rule, bot)


@router.patch(
    "/api/v1/hosts/{host_id}/notifications/rules/{rule_id}",
    response_model=HostNotificationRuleOut,
)
def update_host_notification_rule(
    host_id: str,
    rule_id: str,
    payload: HostNotificationRuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    operator: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    rule = (
        db.query(HostNotificationRule)
        .filter(HostNotificationRule.id == rule_id, HostNotificationRule.host_id == host.id)
        .first()
    )
    if rule is None:
        raise HTTPException(status_code=404, detail="Notification rule not found")

    target_bot = _get_bot_or_404(db, payload.bot_id) if payload.bot_id is not None else _get_bot_or_404(db, rule.bot_id)

    if payload.name is not None:
        rule.name = _clean_name(payload.name, "Rule name")
    if payload.events is not None:
        try:
            rule.events_json = notif_svc.validate_event_types(payload.events)
        except notif_svc.NotificationValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    next_ch = (
        payload.channel_id_override
        if payload.channel_id_override is not None
        else rule.channel_id_override
    )
    try:
        clean_ch = notif_svc.validate_channel_id(next_ch, required=False)
    except notif_svc.NotificationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if clean_ch and target_bot.bot_type != "bot":
        raise HTTPException(
            status_code=400,
            detail="Channel ID override is only supported for Discord Bot mode",
        )

    if payload.traffic_rule_ids is not None:
        rule.traffic_rule_ids_json = _validate_rule_traffic_ids(db, host.id, payload.traffic_rule_ids)

    rule.bot_id = target_bot.id
    rule.channel_id_override = clean_ch
    if payload.enabled is not None:
        rule.enabled = bool(payload.enabled)
    if payload.cooldown_sec is not None:
        rule.cooldown_sec = int(payload.cooldown_sec)
    if payload.mention is not None:
        rule.mention = payload.mention.strip()[:128]
    rule.updated_at = utcnow()
    db.commit()
    db.refresh(rule)

    record_audit(
        db,
        operator,
        "host_notification_rule.update",
        host_id=host.id,
        target=f"{host.name}:{rule.name}",
        detail=f"rule_id={rule.id} bot_id={target_bot.id} enabled={rule.enabled}",
        ip_address=client_ip(request),
    )
    return _rule_to_out(rule, target_bot)


@router.delete("/api/v1/hosts/{host_id}/notifications/rules/{rule_id}")
def delete_host_notification_rule(
    host_id: str,
    rule_id: str,
    request: Request,
    db: Session = Depends(get_db),
    operator: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    rule = (
        db.query(HostNotificationRule)
        .filter(HostNotificationRule.id == rule_id, HostNotificationRule.host_id == host.id)
        .first()
    )
    if rule is None:
        raise HTTPException(status_code=404, detail="Notification rule not found")
    rname = rule.name
    db.delete(rule)
    db.commit()

    record_audit(
        db,
        operator,
        "host_notification_rule.delete",
        host_id=host.id,
        target=f"{host.name}:{rname}",
        detail=f"rule_id={rule_id}",
        ip_address=client_ip(request),
    )
    return {"deleted": True, "id": rule_id}


@router.post(
    "/api/v1/hosts/{host_id}/notifications/rules/{rule_id}/test",
    response_model=DiscordBotTestOut,
)
async def test_host_notification_rule(
    host_id: str,
    rule_id: str,
    request: Request,
    db: Session = Depends(get_db),
    operator: User = Depends(require_operator),
):
    host = _get_host_or_404(db, host_id)
    rule = (
        db.query(HostNotificationRule)
        .filter(HostNotificationRule.id == rule_id, HostNotificationRule.host_id == host.id)
        .first()
    )
    if rule is None:
        raise HTTPException(status_code=404, detail="Notification rule not found")
    bot = _get_bot_or_404(db, rule.bot_id)
    ok, http_status, err = await notif_svc.send_bot_test_message(
        db,
        bot,
        channel_id_override=rule.channel_id_override,
        host=host,
        rule=rule,
    )
    record_audit(
        db,
        operator,
        "host_notification_rule.test",
        host_id=host.id,
        target=f"{host.name}:{rule.name}",
        detail=f"rule_id={rule.id} ok={ok} status={http_status}",
        ip_address=client_ip(request),
    )
    return DiscordBotTestOut(ok=ok, http_status=http_status, error=err)


@router.get(
    "/api/v1/hosts/{host_id}/notifications/logs",
    response_model=list[NotificationDeliveryLogOut],
)
def list_host_notification_logs(
    host_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = _get_host_or_404(db, host_id)
    rows = (
        db.query(NotificationDeliveryLog)
        .filter(NotificationDeliveryLog.host_id == host.id)
        .order_by(NotificationDeliveryLog.created_at.desc(), NotificationDeliveryLog.id.desc())
        .limit(limit)
        .all()
    )
    return _logs_to_out(db, rows)
