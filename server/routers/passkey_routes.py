from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from server.auth import (
    client_ip,
    login_rate_limiter,
    record_audit,
    require_admin,
    require_viewer,
    set_session_cookie,
)
from server.config import settings
from server.database import get_db
from server.models import User, UserPasskey
from server.schemas import (
    PasskeyFlowTokenRequest,
    PasskeyLoginStartRequest,
    PasskeyRegisterStartRequest,
    PasskeyRenameRequest,
    PasskeyVerifyRequest,
)
from server.services import passkey as passkey_service

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))
router = APIRouter(tags=["passkey"])


def _no_store_json(payload: dict, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        content=payload,
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )


def _render_ceremony(
    request: Request,
    db: Session,
    mode: str,
    flow_type: str,
    fallback_path: str,
) -> HTMLResponse:
    token = request.query_params.get("token", "").strip()
    token_valid = False
    return_url = ""
    error_message = ""
    if token:
        try:
            row = passkey_service.get_active_flow_token(db, token, flow_type)
            return_origin = passkey_service.validate_return_origin(row.return_origin)
            return_url = f"{return_origin}{fallback_path}"
            token_valid = True
        except passkey_service.PasskeyError as exc:
            error_message = str(exc)
    else:
        error_message = "Missing passkey session token"

    resp = templates.TemplateResponse(
        request,
        "passkey_ceremony.html",
        {
            "mode": mode,
            "token": token if token_valid else "",
            "token_valid": token_valid,
            "return_url": return_url,
            "error_message": error_message,
            "rp_name": settings.passkey_rp_name,
            "rp_id": passkey_service.resolve_rp_id(request),
        },
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


@router.post("/api/v1/auth/passkey/register/start")
async def passkey_register_start(
    payload: PasskeyRegisterStartRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
):
    try:
        return_origin = passkey_service.validate_return_origin(
            passkey_service.resolve_request_origin(request)
        )
        callback_base = passkey_service.resolve_callback_base_url(request)
    except passkey_service.PasskeyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    raw_token, _ = passkey_service.create_flow_token(
        db,
        "register_handoff",
        settings.passkey_challenge_ttl_sec,
        user_id=user.id,
        passkey_name=payload.name.strip() or "Passkey",
        return_origin=return_origin,
        return_path="/settings",
    )
    return _no_store_json({"redirect_url": f"{callback_base}/passkey/register?token={raw_token}"})


@router.post("/api/v1/auth/passkey/login/start")
async def passkey_login_start(
    payload: PasskeyLoginStartRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    target_user_id: int | None = None
    username = payload.username.strip()
    if username:
        user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
        if user:
            target_user_id = user.id

    try:
        redirect_url = passkey_service.start_login_redirect_url(
            db,
            request,
            user_id=target_user_id,
            return_path=payload.next,
        )
    except passkey_service.PasskeyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    return _no_store_json({"redirect_url": redirect_url})


@router.get("/passkey/register", response_class=HTMLResponse)
async def passkey_register_page(request: Request, db: Session = Depends(get_db)):
    return _render_ceremony(request, db, mode="register", flow_type="register_handoff", fallback_path="/settings")


@router.get("/passkey/login", response_class=HTMLResponse)
async def passkey_login_page(request: Request, db: Session = Depends(get_db)):
    return _render_ceremony(request, db, mode="login", flow_type="login_handoff", fallback_path="/login")


@router.post("/api/v1/auth/passkey/register/options")
async def passkey_register_options(
    payload: PasskeyFlowTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        data = passkey_service.build_registration_options(db, payload.token, request)
    except passkey_service.PasskeyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _no_store_json(data)


@router.post("/api/v1/auth/passkey/register/verify")
async def passkey_register_verify(
    payload: PasskeyVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        user, pk, redirect_url = passkey_service.verify_and_store_registration(
            db, payload.token, payload.credential, request
        )
    except passkey_service.PasskeyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    record_audit(
        db,
        user,
        "passkey.register",
        target=user.username,
        detail=f"passkey={pk.name} id={pk.id}",
        ip_address=client_ip(request),
    )
    return _no_store_json(
        {
            "status": "ok",
            "passkey": passkey_service.serialize_passkey(pk),
            "redirect_url": redirect_url,
        }
    )


@router.post("/api/v1/auth/passkey/login/options")
async def passkey_login_options(
    payload: PasskeyFlowTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    try:
        data = passkey_service.build_authentication_options(db, payload.token, request)
    except passkey_service.PasskeyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _no_store_json(data)


@router.post("/api/v1/auth/passkey/login/verify")
async def passkey_login_verify(
    payload: PasskeyVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    limited, retry_after = login_rate_limiter.is_limited(ip)
    if limited:
        record_audit(
            db,
            None,
            "auth.login_rate_limited",
            target=str(payload.credential.get("id", ""))[:128],
            detail=f"passkey retry_after={retry_after}s",
            ip_address=ip,
        )
        return JSONResponse(
            content={"detail": "Too many failed login attempts. Please try again later."},
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
        )

    try:
        _, _, redirect_url = passkey_service.verify_authentication_and_issue_ticket(
            db, payload.token, payload.credential, request
        )
    except passkey_service.PasskeyError as exc:
        login_rate_limiter.record_failure(ip)
        record_audit(
            db,
            None,
            "auth.passkey_login_failed",
            target=str(payload.credential.get("id", ""))[:128],
            detail=str(exc),
            ip_address=ip,
        )
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    login_rate_limiter.reset(ip)
    return _no_store_json({"status": "ok", "redirect_url": redirect_url})


@router.get("/auth/passkey/complete")
async def passkey_login_complete(
    request: Request,
    code: str = "",
    db: Session = Depends(get_db),
):
    try:
        user, return_path = passkey_service.redeem_login_ticket_with_path(db, code)
    except passkey_service.PasskeyError as exc:
        record_audit(
            db,
            None,
            "auth.passkey_login_failed",
            detail=str(exc),
            ip_address=client_ip(request),
        )
        return RedirectResponse(url="/login?passkey_error=1", status_code=status.HTTP_303_SEE_OTHER)

    record_audit(db, user, "auth.passkey_login", target=user.username, ip_address=client_ip(request))
    resp = RedirectResponse(url=return_path, status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(resp, user)
    return resp


@router.get("/api/v1/auth/passkey/me")
async def list_my_passkeys(
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
):
    rows = passkey_service.list_user_passkeys(db, user.id)
    return [passkey_service.serialize_passkey(pk) for pk in rows]


@router.patch("/api/v1/auth/passkey/{passkey_id}")
async def rename_passkey(
    passkey_id: str,
    payload: PasskeyRenameRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
):
    pk = db.get(UserPasskey, passkey_id)
    if not pk:
        raise HTTPException(status_code=404, detail="Passkey not found")
    if pk.user_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Not permitted to modify this passkey")

    new_name = payload.name.strip()
    if not new_name:
        raise HTTPException(status_code=400, detail="Passkey name cannot be empty")
    old_name = pk.name
    pk.name = new_name[:128]
    db.commit()
    db.refresh(pk)

    owner = db.get(User, pk.user_id)
    record_audit(
        db,
        user,
        "passkey.rename",
        target=owner.username if owner else str(pk.user_id),
        detail=f"id={pk.id} {old_name} -> {pk.name}",
        ip_address=client_ip(request),
    )
    return passkey_service.serialize_passkey(pk)


@router.delete("/api/v1/auth/passkey/{passkey_id}")
async def delete_passkey(
    passkey_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
):
    pk = db.get(UserPasskey, passkey_id)
    if not pk:
        raise HTTPException(status_code=404, detail="Passkey not found")
    if pk.user_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Not permitted to delete this passkey")

    owner = db.get(User, pk.user_id)
    pk_name = pk.name
    db.delete(pk)
    db.commit()

    record_audit(
        db,
        user,
        "passkey.delete",
        target=owner.username if owner else str(pk.user_id),
        detail=f"passkey={pk_name} id={passkey_id}",
        ip_address=client_ip(request),
    )
    return {"deleted": passkey_id}


@router.get("/api/v1/users/{user_id}/passkeys")
async def list_user_passkeys_admin(
    user_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")
    rows = passkey_service.list_user_passkeys(db, user_id)
    return {
        "user": {
            "id": target_user.id,
            "username": target_user.username,
            "role": target_user.role,
        },
        "passkeys": [passkey_service.serialize_passkey(pk) for pk in rows],
    }
