from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from server.auth import client_ip, record_audit, require_admin, require_operator, require_viewer
from server.config import settings
from server.database import SessionLocal, get_db
from server.models import AiChatMessage, AiChatSession, AiConsoleTurn, Host, User, utcnow
from server.schemas import (
    AiChatMessageOut,
    AiChatRequest,
    AiChatSessionCreate,
    AiChatSessionOut,
    AiChatSessionUpdate,
    AiConsoleAbortRequest,
    AiConsoleActionOut,
    AiConsoleStepRequest,
    AiConsoleStepResponse,
    GeminiSettingsOut,
    GeminiSettingsTestRequest,
    GeminiSettingsUpdate,
)
from server.services import console_guard
from server.services import gemini as gemini_service

router = APIRouter(tags=["ai"])


def _config_to_out(cfg: gemini_service.GeminiConfig) -> GeminiSettingsOut:
    return GeminiSettingsOut(
        configured=bool(cfg.api_key),
        source=cfg.source,
        masked_key=gemini_service.mask_api_key(cfg.api_key),
        model=cfg.model,
        updated_at=cfg.updated_at,
        updated_by=cfg.updated_by,
    )


DEFAULT_SESSION_TITLE = "新しいセッション"


def _derive_session_title(text: str) -> str:
    collapsed = " ".join((text or "").split()).strip()
    if not collapsed:
        return DEFAULT_SESSION_TITLE
    if len(collapsed) <= 36:
        return collapsed
    return collapsed[:35].rstrip() + "…"


def _session_to_out(sess: AiChatSession, message_count: int = 0) -> AiChatSessionOut:
    return AiChatSessionOut(
        id=sess.id,
        title=sess.title,
        last_tab=sess.last_tab,
        message_count=message_count,
        created_at=sess.created_at,
        updated_at=sess.updated_at,
    )


def _get_owned_session_or_404(db: Session, host_id: str, user_id: int, session_id: str) -> AiChatSession:
    sess = db.get(AiChatSession, session_id)
    if not sess or sess.host_id != host_id or sess.user_id != user_id:
        raise HTTPException(status_code=404, detail="Chat session not found")
    return sess


def _resolve_or_create_session(
    db: Session,
    host: Host,
    user: User,
    session_id: str | None,
    tab: str,
) -> AiChatSession:
    if session_id:
        return _get_owned_session_or_404(db, host.id, user.id, session_id)
    latest = (
        db.query(AiChatSession)
        .filter(AiChatSession.host_id == host.id, AiChatSession.user_id == user.id)
        .order_by(AiChatSession.updated_at.desc(), AiChatSession.created_at.desc(), AiChatSession.id.desc())
        .first()
    )
    if latest is not None:
        return latest
    now = utcnow()
    sess = AiChatSession(
        id=uuid.uuid4().hex[:16],
        host_id=host.id,
        user_id=user.id,
        title=DEFAULT_SESSION_TITLE,
        is_auto_titled=True,
        last_tab=tab,
        created_at=now,
        updated_at=now,
    )
    db.add(sess)
    db.flush()
    return sess


def _touch_session_on_user_message(sess: AiChatSession, user_msg_text: str, tab: str) -> None:
    if sess.is_auto_titled:
        sess.title = _derive_session_title(user_msg_text)
        sess.is_auto_titled = False
    sess.last_tab = tab
    sess.updated_at = utcnow()


def _msg_to_out(msg: AiChatMessage) -> AiChatMessageOut:
    return AiChatMessageOut(
        id=msg.id,
        session_id=msg.session_id,
        tab=msg.tab,
        role=msg.role,
        content=msg.content,
        context_summary=msg.context_summary,
        created_at=msg.created_at,
    )


def _sse_event(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@router.get("/api/v1/settings/gemini", response_model=GeminiSettingsOut)
async def get_gemini_settings(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    cfg = gemini_service.get_gemini_config(db)
    return _config_to_out(cfg)


@router.put("/api/v1/settings/gemini", response_model=GeminiSettingsOut)
async def update_gemini_settings(
    payload: GeminiSettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    cfg = gemini_service.save_gemini_settings(
        db,
        api_key=payload.api_key,
        model=payload.model,
        username=admin.username,
    )
    record_audit(
        db,
        admin,
        "ai.config.update",
        target="gemini",
        detail=f"model={cfg.model} configured={bool(cfg.api_key)} source={cfg.source}",
        ip_address=client_ip(request),
    )
    return _config_to_out(cfg)


@router.delete("/api/v1/settings/gemini", response_model=GeminiSettingsOut)
async def delete_gemini_settings(
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    cfg = gemini_service.clear_gemini_api_key(db)
    record_audit(
        db,
        admin,
        "ai.config.delete",
        target="gemini",
        detail=f"remaining_source={cfg.source}",
        ip_address=client_ip(request),
    )
    return _config_to_out(cfg)


@router.post("/api/v1/settings/gemini/test")
async def test_gemini_settings(
    payload: GeminiSettingsTestRequest | None = None,
    request: Request = None,  # type: ignore[assignment]
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    cfg = gemini_service.get_gemini_config(db)
    req_key = payload.api_key.strip() if payload and payload.api_key else ""
    req_model = payload.model.strip() if payload and payload.model else ""

    api_key = req_key or cfg.api_key
    model = req_model or cfg.model

    try:
        res = await gemini_service.test_gemini_connection(api_key, model)
    except gemini_service.GeminiError as exc:
        record_audit(
            db,
            admin,
            "ai.config.test",
            target="gemini",
            detail=f"status=error model={model} detail={str(exc)[:200]}",
            ip_address=client_ip(request),
        )
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        admin,
        "ai.config.test",
        target="gemini",
        detail=f"status=ok model={model}",
        ip_address=client_ip(request),
    )
    return res


@router.get("/api/v1/hosts/{host_id}/ai/status")
async def get_host_ai_status(
    host_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_viewer),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    cfg = gemini_service.get_gemini_config(db)
    return {
        "configured": bool(cfg.api_key),
        "model": cfg.model,
        "source": cfg.source,
    }


@router.get("/api/v1/hosts/{host_id}/ai/sessions", response_model=list[AiChatSessionOut])
async def list_host_ai_sessions(
    host_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    sessions = (
        db.query(AiChatSession)
        .filter(AiChatSession.host_id == host.id, AiChatSession.user_id == user.id)
        .order_by(AiChatSession.updated_at.desc(), AiChatSession.created_at.desc(), AiChatSession.id.desc())
        .limit(100)
        .all()
    )
    counts_rows = (
        db.query(AiChatMessage.session_id, func.count(AiChatMessage.id))
        .filter(
            AiChatMessage.host_id == host.id,
            AiChatMessage.user_id == user.id,
            AiChatMessage.session_id.is_not(None),
        )
        .group_by(AiChatMessage.session_id)
        .all()
    )
    counts = {str(sid): int(cnt) for sid, cnt in counts_rows if sid}
    return [_session_to_out(s, counts.get(s.id, 0)) for s in sessions]


@router.post(
    "/api/v1/hosts/{host_id}/ai/sessions",
    response_model=AiChatSessionOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_host_ai_session(
    host_id: str,
    payload: AiChatSessionCreate | None = None,
    request: Request = None,  # type: ignore[assignment]
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    raw_title = (payload.title if payload and payload.title else "").strip()
    is_auto = not bool(raw_title)
    title = raw_title[:120] if raw_title else DEFAULT_SESSION_TITLE
    tab = payload.tab if payload else "resources"
    now = utcnow()
    sess = AiChatSession(
        id=uuid.uuid4().hex[:16],
        host_id=host.id,
        user_id=user.id,
        title=title,
        is_auto_titled=is_auto,
        last_tab=tab,
        created_at=now,
        updated_at=now,
    )
    db.add(sess)
    db.commit()
    db.refresh(sess)

    record_audit(
        db,
        user,
        "ai.session.create",
        host_id=host.id,
        target=host.name,
        detail=f"session={sess.id} title={sess.title[:80]}",
        ip_address=client_ip(request),
    )
    return _session_to_out(sess, 0)


@router.patch("/api/v1/hosts/{host_id}/ai/sessions/{session_id}", response_model=AiChatSessionOut)
async def rename_host_ai_session(
    host_id: str,
    session_id: str,
    payload: AiChatSessionUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    sess = _get_owned_session_or_404(db, host.id, user.id, session_id)
    new_title = payload.title.strip()
    if not new_title:
        raise HTTPException(status_code=400, detail="Session title must not be empty")
    sess.title = new_title[:120]
    sess.is_auto_titled = False
    sess.updated_at = utcnow()
    db.commit()
    db.refresh(sess)

    msg_count = (
        db.query(func.count(AiChatMessage.id))
        .filter(AiChatMessage.session_id == sess.id)
        .scalar()
        or 0
    )
    record_audit(
        db,
        user,
        "ai.session.rename",
        host_id=host.id,
        target=host.name,
        detail=f"session={sess.id} title={sess.title[:80]}",
        ip_address=client_ip(request),
    )
    return _session_to_out(sess, int(msg_count))


@router.delete("/api/v1/hosts/{host_id}/ai/sessions/{session_id}")
async def delete_host_ai_session(
    host_id: str,
    session_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    sess = _get_owned_session_or_404(db, host.id, user.id, session_id)
    title_snapshot = sess.title

    deleted_msgs = db.query(AiChatMessage).filter(AiChatMessage.session_id == sess.id).delete()
    db.query(AiConsoleTurn).filter(AiConsoleTurn.session_id == sess.id).delete()
    db.delete(sess)
    db.commit()

    record_audit(
        db,
        user,
        "ai.session.delete",
        host_id=host.id,
        target=host.name,
        detail=f"session={session_id} title={title_snapshot[:80]} deleted_messages={deleted_msgs}",
        ip_address=client_ip(request),
    )
    return {"deleted": True, "session_id": session_id, "deleted_messages": deleted_msgs}


@router.get("/api/v1/hosts/{host_id}/ai/messages", response_model=list[AiChatMessageOut])
async def list_host_ai_messages(
    host_id: str,
    session_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    if session_id:
        sess = _get_owned_session_or_404(db, host.id, user.id, session_id)
    else:
        sess = (
            db.query(AiChatSession)
            .filter(AiChatSession.host_id == host.id, AiChatSession.user_id == user.id)
            .order_by(AiChatSession.updated_at.desc(), AiChatSession.created_at.desc(), AiChatSession.id.desc())
            .first()
        )
        if not sess:
            return []

    rows = (
        db.query(AiChatMessage)
        .filter(
            AiChatMessage.host_id == host.id,
            AiChatMessage.user_id == user.id,
            AiChatMessage.session_id == sess.id,
        )
        .order_by(AiChatMessage.id.asc())
        .limit(200)
        .all()
    )
    return [_msg_to_out(r) for r in rows]


@router.delete("/api/v1/hosts/{host_id}/ai/messages")
async def clear_host_ai_messages(
    host_id: str,
    session_id: str | None = Query(default=None),
    request: Request = None,  # type: ignore[assignment]
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    if session_id:
        sess = _get_owned_session_or_404(db, host.id, user.id, session_id)
        deleted = db.query(AiChatMessage).filter(AiChatMessage.session_id == sess.id).delete()
        db.query(AiConsoleTurn).filter(AiConsoleTurn.session_id == sess.id).delete()
        sess.updated_at = utcnow()
        db.commit()
        audit_detail = f"session={sess.id} deleted={deleted}"
    else:
        deleted = (
            db.query(AiChatMessage)
            .filter(AiChatMessage.host_id == host.id, AiChatMessage.user_id == user.id)
            .delete()
        )
        db.query(AiConsoleTurn).filter(
            AiConsoleTurn.host_id == host.id, AiConsoleTurn.user_id == user.id
        ).delete()
        db.query(AiChatSession).filter(
            AiChatSession.host_id == host.id, AiChatSession.user_id == user.id
        ).delete()
        db.commit()
        audit_detail = f"deleted={deleted}"

    record_audit(
        db,
        user,
        "ai.chat.clear",
        host_id=host.id,
        target=host.name,
        detail=audit_detail,
        ip_address=client_ip(request),
    )
    return {"deleted": deleted}


@router.post("/api/v1/hosts/{host_id}/ai/chat")
async def chat_with_host_ai(
    host_id: str,
    payload: AiChatRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_operator),
):
    if payload.tab == "console" and user.role != "admin":
        raise HTTPException(status_code=403, detail="Console tab AI context requires admin role")

    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    cfg = gemini_service.get_gemini_config(db)
    if not cfg.api_key:
        raise HTTPException(
            status_code=400,
            detail="Gemini API key is not configured. Please configure it in Settings.",
        )

    session = _resolve_or_create_session(db, host, user, payload.session_id, payload.tab)
    db.commit()
    db.refresh(session)
    session_id = session.id

    history = (
        db.query(AiChatMessage)
        .filter(
            AiChatMessage.host_id == host.id,
            AiChatMessage.user_id == user.id,
            AiChatMessage.session_id == session_id,
        )
        .order_by(AiChatMessage.id.asc())
        .all()
    )

    context_text: str | None = None
    context_summary = f"Tab: {payload.tab} (context disabled)"
    if payload.include_context:
        context_text, context_summary = await gemini_service.build_host_context(
            db, host, payload.tab, payload.client_context
        )

    user_msg_text = payload.message.strip()
    ip_addr = client_ip(request)
    preview_title = _derive_session_title(user_msg_text) if session.is_auto_titled else session.title

    if not payload.stream:
        try:
            reply_text = await gemini_service.generate_chat_reply(
                api_key=cfg.api_key,
                model=cfg.model,
                history=history,
                user_message=user_msg_text,
                context_text=context_text,
            )
        except gemini_service.GeminiError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

        u_row = AiChatMessage(
            session_id=session_id,
            host_id=host.id,
            user_id=user.id,
            tab=payload.tab,
            role="user",
            content=user_msg_text,
            context_summary=context_summary,
        )
        m_row = AiChatMessage(
            session_id=session_id,
            host_id=host.id,
            user_id=user.id,
            tab=payload.tab,
            role="model",
            content=reply_text,
            context_summary=context_summary,
        )
        _touch_session_on_user_message(session, user_msg_text, payload.tab)
        db.add_all([u_row, m_row])
        db.commit()
        db.refresh(u_row)
        db.refresh(m_row)
        db.refresh(session)

        record_audit(
            db,
            user,
            "ai.chat",
            host_id=host.id,
            target=host.name,
            detail=f"session={session_id} tab={payload.tab} model={cfg.model} ctx={context_summary}",
            ip_address=ip_addr,
        )
        return {
            "session_id": session_id,
            "session_title": session.title,
            "model": cfg.model,
            "context_summary": context_summary,
            "user_message": _msg_to_out(u_row).model_dump(mode="json"),
            "model_message": _msg_to_out(m_row).model_dump(mode="json"),
        }

    async def event_stream() -> AsyncIterator[str]:
        yield _sse_event(
            "meta",
            {
                "session_id": session_id,
                "session_title": preview_title,
                "model": cfg.model,
                "context_summary": context_summary,
            },
        )
        chunks: list[str] = []
        try:
            async for chunk in gemini_service.stream_chat_reply(
                api_key=cfg.api_key,
                model=cfg.model,
                history=history,
                user_message=user_msg_text,
                context_text=context_text,
            ):
                chunks.append(chunk)
                yield _sse_event("chunk", {"text": chunk})
        except gemini_service.GeminiError as exc:
            yield _sse_event("error", {"detail": str(exc)})
            return

        full_reply = "".join(chunks).strip() or "(Empty response from Gemini)"
        with SessionLocal() as write_db:
            u_row = AiChatMessage(
                session_id=session_id,
                host_id=host.id,
                user_id=user.id,
                tab=payload.tab,
                role="user",
                content=user_msg_text,
                context_summary=context_summary,
            )
            m_row = AiChatMessage(
                session_id=session_id,
                host_id=host.id,
                user_id=user.id,
                tab=payload.tab,
                role="model",
                content=full_reply,
                context_summary=context_summary,
            )
            sess_w = write_db.get(AiChatSession, session_id)
            final_title = preview_title
            if sess_w is not None:
                _touch_session_on_user_message(sess_w, user_msg_text, payload.tab)
                final_title = sess_w.title
            write_db.add_all([u_row, m_row])
            write_db.commit()
            write_db.refresh(u_row)
            write_db.refresh(m_row)
            record_audit(
                write_db,
                user,
                "ai.chat",
                host_id=host.id,
                target=host.name,
                detail=f"session={session_id} tab={payload.tab} model={cfg.model} ctx={context_summary}",
                ip_address=ip_addr,
            )
            yield _sse_event(
                "done",
                {
                    "session_id": session_id,
                    "session_title": final_title,
                    "user_message_id": u_row.id,
                    "model_message_id": m_row.id,
                    "context_summary": context_summary,
                    "model": cfg.model,
                },
            )

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


def _clamp_int(val: Any, default: int, min_val: int, max_val: int) -> int:
    try:
        num = int(val)
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, num))


def _append_transcript(turn: AiConsoleTurn, block: str) -> None:
    cleaned = (block or "").strip()
    if not cleaned:
        return
    if turn.transcript_md:
        turn.transcript_md = f"{turn.transcript_md.rstrip()}\n\n{cleaned}"
    else:
        turn.transcript_md = cleaned


def _upsert_console_model_message(
    db: Session,
    turn: AiConsoleTurn,
    host: Host,
    user: User,
    content: str,
) -> AiChatMessage:
    msg = db.get(AiChatMessage, turn.model_message_id) if turn.model_message_id else None
    if msg is not None:
        msg.content = content
        msg.context_summary = turn.context_summary
        return msg
    msg = AiChatMessage(
        session_id=turn.session_id,
        host_id=host.id,
        user_id=user.id,
        tab="console",
        role="model",
        content=content,
        context_summary=turn.context_summary,
    )
    db.add(msg)
    db.flush()
    turn.model_message_id = msg.id
    return msg


def _normalize_console_action(fc: dict[str, Any]) -> tuple[AiConsoleActionOut, dict[str, Any]] | None:
    name = str(fc.get("name") or "")
    args = fc.get("args") if isinstance(fc.get("args"), dict) else {}
    call_id = fc.get("call_id")
    action_id = uuid.uuid4().hex[:12]

    if name == "run_console_command":
        command = str(args.get("command") or "").strip()
        if not command:
            return None
        reason = str(args.get("reason") or "").strip()
        model_risk_raw = str(args.get("risk_level") or "caution").lower()
        model_risk: console_guard.RiskLevel = (
            model_risk_raw if model_risk_raw in ("safe", "caution", "destructive") else "caution"  # type: ignore[assignment]
        )
        server_risk, risk_reasons = console_guard.classify_command_risk(command)
        risk_level = console_guard.merge_risk_level(model_risk, server_risk)
        timeout_sec = _clamp_int(args.get("timeout_sec"), 30, 5, 120)
        action_out = AiConsoleActionOut(
            action_id=action_id,
            tool="run_console_command",
            command=command,
            reason=reason,
            timeout_sec=timeout_sec,
            model_risk_level=model_risk,
            risk_level=risk_level,
            risk_reasons=risk_reasons,
        )
    elif name == "read_console_output":
        lines = _clamp_int(args.get("lines"), 80, 10, 200)
        reason = str(args.get("reason") or "").strip()
        action_out = AiConsoleActionOut(
            action_id=action_id,
            tool="read_console_output",
            lines=lines,
            reason=reason,
            model_risk_level="safe",
            risk_level="safe",
            risk_reasons=[],
        )
    elif name == "send_console_control":
        key_raw = str(args.get("key") or "ctrl_c").strip()
        key = key_raw if key_raw in ("ctrl_c", "ctrl_d", "enter", "q") else "ctrl_c"
        reason = str(args.get("reason") or "").strip()
        action_out = AiConsoleActionOut(
            action_id=action_id,
            tool="send_console_control",
            control_key=key,
            reason=reason,
            model_risk_level="caution",
            risk_level="caution",
            risk_reasons=["Control key sequence sent to PTY"],
        )
    else:
        return None

    pending_entry = {
        "action_id": action_out.action_id,
        "call_id": call_id,
        "tool": action_out.tool,
        "command": action_out.command,
        "control_key": action_out.control_key,
        "lines": action_out.lines,
        "risk_level": action_out.risk_level,
    }
    return action_out, pending_entry


@router.post("/api/v1/hosts/{host_id}/ai/console/step", response_model=AiConsoleStepResponse)
async def step_host_console_ai(
    host_id: str,
    payload: AiConsoleStepRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    cfg = gemini_service.get_gemini_config(db)
    if not cfg.api_key:
        raise HTTPException(
            status_code=400,
            detail="Gemini API key is not configured. Please configure it in Settings.",
        )

    ip_addr = client_ip(request)
    max_steps = settings.ai_console_max_steps
    session: AiChatSession | None = None

    if payload.turn_id is None:
        user_msg_text = (payload.message or "").strip()
        if not user_msg_text:
            raise HTTPException(status_code=400, detail="message is required when starting a console turn")

        session = _resolve_or_create_session(db, host, admin, payload.session_id, "console")
        history = (
            db.query(AiChatMessage)
            .filter(
                AiChatMessage.host_id == host.id,
                AiChatMessage.user_id == admin.id,
                AiChatMessage.session_id == session.id,
            )
            .order_by(AiChatMessage.id.asc())
            .all()
        )
        context_text: str | None = None
        context_summary = "Tab: console (context disabled)"
        if payload.include_context:
            context_text, context_summary = await gemini_service.build_host_context(
                db, host, "console", payload.client_context
            )

        prompt = user_msg_text
        if context_text:
            prompt = f"[HostOps Context]\n{context_text}\n\n[User Question]\n{user_msg_text}"
        contents = gemini_service._build_contents(history, prompt)

        _touch_session_on_user_message(session, user_msg_text, "console")

        u_row = AiChatMessage(
            session_id=session.id,
            host_id=host.id,
            user_id=admin.id,
            tab="console",
            role="user",
            content=user_msg_text,
            context_summary=context_summary,
        )
        db.add(u_row)
        db.flush()

        turn = AiConsoleTurn(
            id=uuid.uuid4().hex[:16],
            session_id=session.id,
            host_id=host.id,
            user_id=admin.id,
            mode=payload.mode,
            status="active",
            step_count=0,
            context_summary=context_summary,
            contents_json=contents,
            pending_actions_json=[],
            transcript_md="",
            user_message_id=u_row.id,
        )
        db.add(turn)
        db.commit()
        db.refresh(turn)

        record_audit(
            db,
            admin,
            "ai.console.start",
            host_id=host.id,
            target=host.name,
            detail=f"session={session.id} turn={turn.id} mode={turn.mode} model={cfg.model}",
            ip_address=ip_addr,
        )
    else:
        turn = db.get(AiConsoleTurn, payload.turn_id)
        if not turn or turn.host_id != host.id or turn.user_id != admin.id:
            raise HTTPException(status_code=404, detail="Console agent turn not found")
        if turn.status != "active":
            raise HTTPException(status_code=409, detail=f"Console agent turn is already {turn.status}")

        session = db.get(AiChatSession, turn.session_id) if turn.session_id else None
        turn.mode = payload.mode
        pending_map = {
            a["action_id"]: a for a in (turn.pending_actions_json or []) if isinstance(a, dict) and "action_id" in a
        }
        if not payload.tool_results:
            raise HTTPException(status_code=400, detail="tool_results is required for continuation")

        seen_ids: set[str] = set()
        fn_response_parts: list[dict[str, Any]] = []
        for res in payload.tool_results:
            if res.action_id in seen_ids:
                raise HTTPException(status_code=400, detail=f"Duplicate action_id: {res.action_id}")
            seen_ids.add(res.action_id)
            act = pending_map.get(res.action_id)
            if not act:
                raise HTTPException(status_code=400, detail=f"Unknown or expired action_id: {res.action_id}")

            clean_output = console_guard.sanitize_console_output(res.output)
            orig_cmd = str(act.get("command") or "").strip()
            actual_cmd = (res.executed_command if res.executed_command is not None else orig_cmd).strip()
            was_edited = bool(act["tool"] == "run_console_command" and actual_cmd != orig_cmd)

            if res.decision == "approved":
                record_audit(
                    db,
                    admin,
                    "ai.console.exec",
                    host_id=host.id,
                    target=host.name,
                    detail=(
                        f"turn={turn.id} mode={turn.mode} approval={res.approval_type} tool={act['tool']} "
                        f"risk={act['risk_level']} edited={was_edited} exit_code={res.exit_code} "
                        f"status={res.status} cmd={actual_cmd[:300]}"
                    ),
                    ip_address=ip_addr,
                )
                if act["tool"] == "run_console_command":
                    exit_label = res.exit_code if res.exit_code is not None else "-"
                    _append_transcript(
                        turn,
                        f"```bash\n# [{res.approval_type}, exit={exit_label}, status={res.status}]\n{actual_cmd}\n```",
                    )
                elif act["tool"] == "read_console_output":
                    _append_transcript(turn, f"*[コンソール出力を読み取りました ({act.get('lines', 80)}行)]*")
                else:
                    _append_transcript(turn, f"*[制御キー送信: {act.get('control_key')}]*")

                resp_obj: dict[str, Any] = {
                    "status": res.status,
                    "exit_code": res.exit_code,
                    "output": clean_output,
                    "duration_ms": res.duration_ms,
                }
                if was_edited:
                    resp_obj["executed_command"] = actual_cmd
            elif res.decision == "denied":
                record_audit(
                    db,
                    admin,
                    "ai.console.deny",
                    host_id=host.id,
                    target=host.name,
                    detail=(
                        f"turn={turn.id} mode={turn.mode} tool={act['tool']} risk={act['risk_level']} "
                        f"reason={res.deny_reason[:120]} cmd={orig_cmd[:300]}"
                    ),
                    ip_address=ip_addr,
                )
                label = orig_cmd or str(act.get("control_key") or act["tool"])
                _append_transcript(turn, f"> 実行を拒否: `{label}`")
                resp_obj = {
                    "status": "denied",
                    "denied_by_operator": True,
                    "reason": res.deny_reason or "Operator denied execution",
                }
            else:
                record_audit(
                    db,
                    admin,
                    "ai.console.abort",
                    host_id=host.id,
                    target=host.name,
                    detail=f"turn={turn.id} mode={turn.mode} tool={act['tool']} reason={res.deny_reason[:120]}",
                    ip_address=ip_addr,
                )
                resp_obj = {
                    "status": "aborted",
                    "reason": res.deny_reason or "Aborted by operator",
                }

            fn_resp: dict[str, Any] = {"name": act["tool"], "response": resp_obj}
            if act.get("call_id"):
                fn_resp["id"] = act["call_id"]
            fn_response_parts.append({"functionResponse": fn_resp})

        turn.contents_json = [*(turn.contents_json or []), {"role": "user", "parts": fn_response_parts}]
        turn.pending_actions_json = []
        turn.updated_at = utcnow()
        db.commit()

    hit_limit = turn.step_count >= max_steps
    call_contents = list(turn.contents_json or [])
    if hit_limit:
        call_contents.append(
            {
                "role": "user",
                "parts": [
                    {
                        "text": (
                            f"最大ステップ数（{max_steps}）に到達しました。"
                            "追加のツール呼び出しは行わず、ここまでの調査・実行結果をもとに日本語で簡潔に最終まとめと次の推奨事項を回答してください。"
                        )
                    }
                ],
            }
        )

    try:
        step_res = await gemini_service.generate_console_agent_step(
            api_key=cfg.api_key,
            model=cfg.model,
            contents=call_contents,
            include_tools=not hit_limit,
        )
    except gemini_service.GeminiError as exc:
        turn.status = "error"
        turn.updated_at = utcnow()
        db.commit()
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    if step_res.assistant_text:
        _append_transcript(turn, step_res.assistant_text)

    actions_out: list[AiConsoleActionOut] = []
    pending_actions: list[dict[str, Any]] = []
    if step_res.function_calls and not hit_limit:
        for fc in step_res.function_calls:
            normalized = _normalize_console_action(fc)
            if normalized:
                a_out, p_entry = normalized
                actions_out.append(a_out)
                pending_actions.append(p_entry)

    if actions_out:
        turn.contents_json = [*(turn.contents_json or []), {"role": "model", "parts": step_res.raw_model_parts}]
        turn.pending_actions_json = pending_actions
        turn.step_count += 1
        turn.updated_at = utcnow()

        summary_md = turn.transcript_md.strip() or f"コンソール操作を実行中 (Step {turn.step_count})..."
        _upsert_console_model_message(db, turn, host, admin, summary_md)
        if session is not None:
            session.updated_at = utcnow()
        db.commit()

        propose_summary = "; ".join(
            f"{a.tool}:{a.risk_level}:{(a.command or a.control_key)[:120]}" for a in actions_out
        )
        record_audit(
            db,
            admin,
            "ai.console.propose",
            host_id=host.id,
            target=host.name,
            detail=f"turn={turn.id} step={turn.step_count} mode={turn.mode} {propose_summary[:400]}",
            ip_address=ip_addr,
        )
        return AiConsoleStepResponse(
            turn_id=turn.id,
            session_id=turn.session_id,
            session_title=session.title if session else "",
            status="awaiting_actions",
            mode=turn.mode,  # type: ignore[arg-type]
            model=cfg.model,
            context_summary=turn.context_summary,
            step=turn.step_count,
            max_steps=max_steps,
            assistant_text=step_res.assistant_text,
            actions=actions_out,
            user_message_id=turn.user_message_id,
            model_message_id=turn.model_message_id,
        )

    final_text = step_res.assistant_text or "(Empty response from Gemini)"
    if not step_res.assistant_text:
        _append_transcript(turn, final_text)

    turn.status = "completed"
    turn.pending_actions_json = []
    turn.updated_at = utcnow()
    full_md = turn.transcript_md.strip() or final_text
    _upsert_console_model_message(db, turn, host, admin, full_md)
    if session is not None:
        session.updated_at = utcnow()
    db.commit()

    record_audit(
        db,
        admin,
        "ai.chat",
        host_id=host.id,
        target=host.name,
        detail=f"session={turn.session_id} tab=console mode={turn.mode} steps={turn.step_count} model={cfg.model}",
        ip_address=ip_addr,
    )
    return AiConsoleStepResponse(
        turn_id=turn.id,
        session_id=turn.session_id,
        session_title=session.title if session else "",
        status="max_steps_reached" if hit_limit else "completed",
        mode=turn.mode,  # type: ignore[arg-type]
        model=cfg.model,
        context_summary=turn.context_summary,
        step=turn.step_count,
        max_steps=max_steps,
        assistant_text=final_text,
        actions=[],
        user_message_id=turn.user_message_id,
        model_message_id=turn.model_message_id,
    )


@router.post("/api/v1/hosts/{host_id}/ai/console/abort")
async def abort_host_console_ai(
    host_id: str,
    payload: AiConsoleAbortRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")

    turn = db.get(AiConsoleTurn, payload.turn_id)
    if not turn or turn.host_id != host.id or turn.user_id != admin.id:
        raise HTTPException(status_code=404, detail="Console agent turn not found")

    turn.status = "aborted"
    turn.pending_actions_json = []
    turn.updated_at = utcnow()
    _append_transcript(turn, f"> 管理者により中断されました: {payload.reason}")
    _upsert_console_model_message(db, turn, host, admin, turn.transcript_md.strip())
    db.commit()

    record_audit(
        db,
        admin,
        "ai.console.abort",
        host_id=host.id,
        target=host.name,
        detail=f"turn={turn.id} reason={payload.reason[:200]}",
        ip_address=client_ip(request),
    )
    return {"turn_id": turn.id, "status": "aborted"}
