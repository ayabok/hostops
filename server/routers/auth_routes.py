from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import PlainTextResponse, RedirectResponse
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from server.auth import (
    SESSION_COOKIE_NAME,
    client_ip,
    hash_password_async,
    login_rate_limiter,
    record_audit,
    require_admin,
    require_viewer,
    sanitize_next_path,
    set_session_cookie,
    verify_password_async,
    verify_user_password_constant_time_async,
)
from server.database import get_db
from server.models import User
from server.schemas import (
    AdminPasswordResetRequest,
    SelfPasswordChangeRequest,
    SelfUsernameChangeRequest,
    UserCreate,
    UserUpdate,
)
from server.services import passkey as passkey_service

router = APIRouter(tags=["auth"])


def _serialize_user(u: User, passkey_count: int = 0) -> dict:
    return {
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "is_active": u.is_active,
        "passkey_count": passkey_count,
        "created_at": u.created_at.isoformat(),
    }


def _username_exists(db: Session, username: str, exclude_user_id: int | None = None) -> bool:
    q = db.query(User).filter(func.lower(User.username) == username.lower())
    if exclude_user_id is not None:
        q = q.filter(User.id != exclude_user_id)
    return q.first() is not None


def _other_active_admin_count(db: Session, exclude_user_id: int) -> int:
    return (
        db.query(User)
        .filter(
            User.role == "admin",
            User.is_active.is_(True),
            User.id != exclude_user_id,
        )
        .count()
    )


def _login_error_url(param: str, next_path: str) -> str:
    if next_path == "/":
        return f"/login?{param}=1"
    return f"/login?{param}=1&next={quote(next_path, safe='/?=&')}"


@router.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next_url: str = Form(default="/", alias="next"),
    db: Session = Depends(get_db),
):
    next_path = sanitize_next_path(next_url)
    ip = client_ip(request)
    limited, retry_after = login_rate_limiter.is_limited(ip)
    if limited:
        record_audit(
            db,
            None,
            "auth.login_rate_limited",
            target=username,
            detail=f"retry_after={retry_after}s",
            ip_address=ip,
        )
        return PlainTextResponse(
            "Too many failed login attempts. Please try again later.",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
        )

    user = db.query(User).filter(User.username == username).first()
    if not await verify_user_password_constant_time_async(password, user):
        login_rate_limiter.record_failure(ip)
        record_audit(db, None, "auth.login_failed", target=username, ip_address=ip)
        return RedirectResponse(url=_login_error_url("error", next_path), status_code=status.HTTP_303_SEE_OTHER)

    assert user is not None
    login_rate_limiter.reset(ip)

    if passkey_service.user_has_passkeys(db, user.id):
        try:
            redirect_url = passkey_service.start_login_redirect_url(
                db, request, user_id=user.id, return_path=next_path
            )
        except passkey_service.PasskeyError as exc:
            record_audit(
                db,
                user,
                "auth.passkey_redirect_failed",
                target=user.username,
                detail=str(exc),
                ip_address=ip,
            )
            return RedirectResponse(
                url=_login_error_url("passkey_error", next_path),
                status_code=status.HTTP_303_SEE_OTHER,
            )

        record_audit(
            db,
            user,
            "auth.login_passkey_required",
            target=user.username,
            detail="password verified; redirecting to passkey",
            ip_address=ip,
        )
        return RedirectResponse(
            url=redirect_url,
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Cache-Control": "no-store"},
        )

    record_audit(db, user, "auth.login", target=user.username, ip_address=ip)
    resp = RedirectResponse(url=next_path, status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(resp, user)
    return resp


@router.post("/logout")
async def logout(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
):
    record_audit(db, user, "auth.logout", target=user.username, ip_address=client_ip(request))
    resp = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@router.put("/api/v1/auth/me/password")
async def change_my_password(
    payload: SelfPasswordChangeRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
):
    if not await verify_password_async(payload.current_password, user.password_hash):
        record_audit(
            db,
            user,
            "auth.password_change_failed",
            target=user.username,
            detail="invalid current password",
            ip_address=client_ip(request),
        )
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if payload.current_password == payload.new_password:
        raise HTTPException(status_code=400, detail="New password must be different from current password")

    user.password_hash = await hash_password_async(payload.new_password)
    user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
    db.commit()
    db.refresh(user)
    set_session_cookie(response, user)
    record_audit(
        db,
        user,
        "auth.password_change",
        target=user.username,
        ip_address=client_ip(request),
    )
    return {"updated": True, "username": user.username}


@router.put("/api/v1/auth/me/username")
async def change_my_username(
    payload: SelfUsernameChangeRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(require_viewer),
):
    if not await verify_password_async(payload.current_password, user.password_hash):
        record_audit(
            db,
            user,
            "auth.username_change_failed",
            target=user.username,
            detail="invalid current password",
            ip_address=client_ip(request),
        )
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if payload.new_username == user.username:
        raise HTTPException(status_code=400, detail="New username must be different from current username")
    if _username_exists(db, payload.new_username, exclude_user_id=user.id):
        raise HTTPException(status_code=409, detail="Username already exists")

    old_username = user.username
    user.username = payload.new_username
    user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Username already exists") from exc
    db.refresh(user)
    set_session_cookie(response, user)
    record_audit(
        db,
        user,
        "auth.username_change",
        target=user.username,
        detail=f"username:{old_username}->{user.username}",
        ip_address=client_ip(request),
    )
    return {"updated": True, "id": user.id, "username": user.username}


@router.get("/api/v1/users")
async def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    users = db.query(User).order_by(User.id.asc()).all()
    pk_counts = passkey_service.count_passkeys_by_user(db)
    return [_serialize_user(u, pk_counts.get(u.id, 0)) for u in users]


@router.post("/api/v1/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if _username_exists(db, payload.username):
        raise HTTPException(status_code=409, detail="Username already exists")
    u = User(
        username=payload.username,
        password_hash=await hash_password_async(payload.password),
        role=payload.role,
        is_active=payload.is_active,
    )
    db.add(u)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Username already exists") from exc
    db.refresh(u)
    record_audit(
        db,
        admin,
        "user.create",
        target=u.username,
        detail=f"role={u.role}, is_active={u.is_active}",
        ip_address=client_ip(request),
    )
    return _serialize_user(u)


@router.patch("/api/v1/users/{user_id}")
async def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if payload.username is None and payload.role is None and payload.is_active is None:
        raise HTTPException(status_code=400, detail="No fields to update")
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")

    if u.id == admin.id:
        if payload.is_active is False:
            raise HTTPException(status_code=400, detail="Cannot deactivate yourself")
        if payload.role is not None and payload.role != "admin":
            raise HTTPException(status_code=400, detail="Cannot change your own admin role")

    new_role = payload.role if payload.role is not None else u.role
    new_active = payload.is_active if payload.is_active is not None else u.is_active
    if u.role == "admin" and u.is_active and (new_role != "admin" or not new_active):
        if _other_active_admin_count(db, u.id) == 0:
            raise HTTPException(status_code=400, detail="Cannot remove or demote the last active admin")

    changes: list[str] = []
    invalidate_sessions = False
    if payload.username is not None and payload.username != u.username:
        if _username_exists(db, payload.username, exclude_user_id=u.id):
            raise HTTPException(status_code=409, detail="Username already exists")
        old_username = u.username
        u.username = payload.username
        changes.append(f"username:{old_username}->{payload.username}")
        invalidate_sessions = True
    if payload.role is not None and payload.role != u.role:
        changes.append(f"role:{u.role}->{payload.role}")
        u.role = payload.role
        invalidate_sessions = True
    if payload.is_active is not None and payload.is_active != u.is_active:
        changes.append(f"is_active:{u.is_active}->{payload.is_active}")
        u.is_active = payload.is_active
        if not payload.is_active:
            invalidate_sessions = True

    if invalidate_sessions:
        u.token_version = int(getattr(u, "token_version", 1) or 1) + 1

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Username already exists") from exc
    db.refresh(u)

    if invalidate_sessions and u.id == admin.id:
        set_session_cookie(response, u)

    if changes:
        record_audit(
            db,
            admin,
            "user.update",
            target=u.username,
            detail=", ".join(changes),
            ip_address=client_ip(request),
        )
    return _serialize_user(u)


@router.put("/api/v1/users/{user_id}/password")
async def reset_user_password(
    user_id: int,
    payload: AdminPasswordResetRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")

    u.password_hash = await hash_password_async(payload.new_password)
    u.token_version = int(getattr(u, "token_version", 1) or 1) + 1
    db.commit()
    db.refresh(u)

    if u.id == admin.id:
        set_session_cookie(response, u)
        record_audit(
            db,
            admin,
            "auth.password_change",
            target=u.username,
            detail="via user management",
            ip_address=client_ip(request),
        )
    else:
        record_audit(
            db,
            admin,
            "user.password_reset",
            target=u.username,
            detail="admin password reset",
            ip_address=client_ip(request),
        )
    return {"updated": True, "id": u.id, "username": u.username}


@router.delete("/api/v1/users/{user_id}")
async def delete_user(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if admin.id == user_id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    if u.role == "admin" and u.is_active and _other_active_admin_count(db, u.id) == 0:
        raise HTTPException(status_code=400, detail="Cannot delete the last active admin")
    username = u.username
    db.delete(u)
    db.commit()
    record_audit(db, admin, "user.delete", target=username, ip_address=client_ip(request))
    return {"deleted": username}
