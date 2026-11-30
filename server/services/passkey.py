from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from fastapi import Request
from redis.exceptions import WatchError
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from server.auth import sanitize_next_path
from server.config import settings
from server.models import PasskeyFlowToken, User, UserPasskey, utcnow
from server.redis_client import get_redis, redis_key


@dataclass
class PasskeyFlowTokenData:
    token_hash: str
    flow_type: str
    user_id: int | None
    passkey_name: str
    challenge_b64: str
    return_origin: str
    return_path: str
    used_at: datetime | None
    expires_at: datetime
    created_at: datetime


class PasskeyError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _allowed_return_hosts() -> set[str]:
    return {
        item.strip().lower()
        for item in settings.passkey_allowed_return_hosts.split(",")
        if item.strip()
    }


def resolve_request_origin(request: Request) -> str:
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",")[0].strip().lower()
    host = (
        request.headers.get("x-forwarded-host")
        or request.headers.get("host")
        or request.url.netloc
        or ""
    ).split(",")[0].strip()
    if not host:
        raise PasskeyError("Unable to determine request host", 400)
    return f"{proto}://{host}"


def resolve_callback_base_url(request: Request | None = None) -> str:
    raw = settings.passkey_callback_url.strip().rstrip("/") or settings.public_url.strip().rstrip("/")
    if not raw:
        if request is None:
            raise PasskeyError("Passkey callback URL is not configured", 500)
        raw = resolve_request_origin(request)
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise PasskeyError("Invalid passkey callback URL configuration", 500)
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def resolve_expected_origin(request: Request | None = None) -> str:
    return resolve_callback_base_url(request)


def resolve_rp_id(request: Request | None = None) -> str:
    configured = settings.passkey_rp_id.strip().lower()
    if configured:
        return configured
    parsed = urlparse(resolve_callback_base_url(request))
    if not parsed.hostname:
        raise PasskeyError("Unable to resolve WebAuthn RP ID", 500)
    return parsed.hostname.lower()


def validate_return_origin(origin: str) -> str:
    parsed = urlparse(origin.strip())
    scheme = parsed.scheme.lower()
    if (
        scheme not in ("http", "https")
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        raise PasskeyError("Invalid return origin", 400)
    hostname = (parsed.hostname or "").lower()
    if hostname not in _allowed_return_hosts():
        raise PasskeyError(f"Disallowed return host: {hostname}", 400)
    return f"{scheme}://{parsed.netloc.lower()}"


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _flow_redis_key(token_hash: str) -> str:
    return redis_key("passkey", "flow", token_hash)


def _flow_data_from_mapping(token_hash: str, data: dict[str, str]) -> PasskeyFlowTokenData | None:
    if not data:
        return None
    try:
        uid_raw = data.get("user_id", "")
        user_id = int(uid_raw) if uid_raw != "" else None
        expires_at = datetime.fromisoformat(data["expires_at"])
        created_at = datetime.fromisoformat(data["created_at"])
        used_raw = data.get("used_at", "")
        used_at = datetime.fromisoformat(used_raw) if used_raw else None
        return PasskeyFlowTokenData(
            token_hash=token_hash,
            flow_type=data["flow_type"],
            user_id=user_id,
            passkey_name=data.get("passkey_name", ""),
            challenge_b64=data.get("challenge_b64", ""),
            return_origin=data.get("return_origin", ""),
            return_path=data.get("return_path", "/"),
            used_at=used_at,
            expires_at=expires_at,
            created_at=created_at,
        )
    except (KeyError, ValueError):
        return None


def cleanup_expired_tokens(db: Session) -> None:
    if get_redis() is not None:
        return
    now = utcnow()
    stale_used = now - timedelta(hours=1)
    db.query(PasskeyFlowToken).filter(
        or_(
            PasskeyFlowToken.expires_at < now,
            and_(
                PasskeyFlowToken.used_at.is_not(None),
                PasskeyFlowToken.used_at < stale_used,
            ),
        )
    ).delete(synchronize_session=False)


def create_flow_token(
    db: Session,
    flow_type: str,
    ttl_sec: int,
    *,
    user_id: int | None = None,
    passkey_name: str = "",
    return_origin: str = "",
    return_path: str = "/",
) -> tuple[str, PasskeyFlowToken | PasskeyFlowTokenData]:
    raw = secrets.token_urlsafe(32)
    token_hash = _hash_token(raw)
    now = utcnow()
    expires_at = now + timedelta(seconds=ttl_sec)
    clean_name = passkey_name.strip()[:128]

    r = get_redis()
    if r is not None:
        rkey = _flow_redis_key(token_hash)
        mapping = {
            "flow_type": flow_type,
            "user_id": str(user_id) if user_id is not None else "",
            "passkey_name": clean_name,
            "challenge_b64": "",
            "return_origin": return_origin,
            "return_path": return_path,
            "used_at": "",
            "expires_at": expires_at.isoformat(),
            "created_at": now.isoformat(),
        }
        with r.pipeline() as pipe:
            pipe.hset(rkey, mapping=mapping)
            pipe.expire(rkey, max(1, int(ttl_sec)))
            pipe.execute()
        return raw, PasskeyFlowTokenData(
            token_hash=token_hash,
            flow_type=flow_type,
            user_id=user_id,
            passkey_name=clean_name,
            challenge_b64="",
            return_origin=return_origin,
            return_path=return_path,
            used_at=None,
            expires_at=expires_at,
            created_at=now,
        )

    cleanup_expired_tokens(db)
    row = PasskeyFlowToken(
        token_hash=token_hash,
        flow_type=flow_type,
        user_id=user_id,
        passkey_name=clean_name,
        challenge_b64="",
        return_origin=return_origin,
        return_path=return_path,
        expires_at=expires_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return raw, row


def get_active_flow_token(
    db: Session, raw_token: str, flow_type: str
) -> PasskeyFlowToken | PasskeyFlowTokenData:
    if not raw_token or len(raw_token) < 16:
        raise PasskeyError("Invalid passkey session token", 400)
    token_hash = _hash_token(raw_token)
    now = utcnow()

    r = get_redis()
    if r is not None:
        data = r.hgetall(_flow_redis_key(token_hash))
        row = _flow_data_from_mapping(token_hash, data)
        if not row or row.flow_type != flow_type or row.used_at is not None or row.expires_at <= now:
            raise PasskeyError("Invalid or expired passkey session", 400)
        return row

    row = (
        db.query(PasskeyFlowToken)
        .filter(
            PasskeyFlowToken.token_hash == token_hash,
            PasskeyFlowToken.flow_type == flow_type,
            PasskeyFlowToken.used_at.is_(None),
            PasskeyFlowToken.expires_at > now,
        )
        .first()
    )
    if not row:
        raise PasskeyError("Invalid or expired passkey session", 400)
    return row


def set_flow_token_challenge(
    db: Session,
    token_row: PasskeyFlowToken | PasskeyFlowTokenData,
    challenge_b64: str,
) -> None:
    token_row.challenge_b64 = challenge_b64
    r = get_redis()
    if r is not None and isinstance(token_row, PasskeyFlowTokenData):
        r.hset(_flow_redis_key(token_row.token_hash), "challenge_b64", challenge_b64)
        return
    db.commit()


def consume_flow_token(
    db: Session,
    raw_token: str,
    flow_type: str,
    *,
    require_challenge: bool = False,
) -> PasskeyFlowToken | PasskeyFlowTokenData:
    if not raw_token or len(raw_token) < 16:
        raise PasskeyError("Invalid passkey token", 400)
    token_hash = _hash_token(raw_token)
    now = utcnow()

    r = get_redis()
    if r is not None:
        rkey = _flow_redis_key(token_hash)
        for _ in range(5):
            try:
                with r.pipeline() as pipe:
                    pipe.watch(rkey)
                    data = pipe.hgetall(rkey)
                    row = _flow_data_from_mapping(token_hash, data)
                    if (
                        not row
                        or row.flow_type != flow_type
                        or row.used_at is not None
                        or row.expires_at <= now
                    ):
                        pipe.unwatch()
                        raise PasskeyError("Invalid, expired, or already used passkey token", 400)
                    if require_challenge and not row.challenge_b64:
                        pipe.unwatch()
                        raise PasskeyError("Passkey challenge has not been initialized", 400)
                    pipe.multi()
                    pipe.delete(rkey)
                    pipe.execute()
                    row.used_at = now
                    return row
            except WatchError:
                continue
        raise PasskeyError("Invalid, expired, or already used passkey token", 400)

    row = (
        db.query(PasskeyFlowToken)
        .filter(
            PasskeyFlowToken.token_hash == token_hash,
            PasskeyFlowToken.flow_type == flow_type,
            PasskeyFlowToken.used_at.is_(None),
            PasskeyFlowToken.expires_at > now,
        )
        .first()
    )
    if not row:
        raise PasskeyError("Invalid, expired, or already used passkey token", 400)
    if require_challenge and not row.challenge_b64:
        raise PasskeyError("Passkey challenge has not been initialized", 400)

    filters = [
        PasskeyFlowToken.token_hash == token_hash,
        PasskeyFlowToken.flow_type == flow_type,
        PasskeyFlowToken.used_at.is_(None),
        PasskeyFlowToken.expires_at > now,
    ]
    if require_challenge:
        filters.append(PasskeyFlowToken.challenge_b64 != "")

    updated = (
        db.query(PasskeyFlowToken)
        .filter(*filters)
        .update({"used_at": now}, synchronize_session=False)
    )
    db.commit()
    if updated != 1:
        raise PasskeyError("Invalid, expired, or already used passkey token", 400)
    db.refresh(row)
    return row


def _parse_transports(values: list[str] | None) -> list[AuthenticatorTransport]:
    out: list[AuthenticatorTransport] = []
    for item in values or []:
        try:
            out.append(AuthenticatorTransport(item))
        except ValueError:
            continue
    return out


def _sanitize_transports(credential: dict[str, Any]) -> list[str]:
    resp = credential.get("response")
    raw = resp.get("transports") if isinstance(resp, dict) else None
    if not isinstance(raw, list):
        raw = credential.get("transports")
    if not isinstance(raw, list):
        return []
    cleaned: list[str] = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            val = item.strip()[:32]
            if val not in cleaned:
                cleaned.append(val)
    return cleaned


def list_user_passkeys(db: Session, user_id: int) -> list[UserPasskey]:
    return (
        db.query(UserPasskey)
        .filter(UserPasskey.user_id == user_id)
        .order_by(UserPasskey.created_at.desc(), UserPasskey.id.asc())
        .all()
    )


def count_passkeys_by_user(db: Session) -> dict[int, int]:
    rows = (
        db.query(UserPasskey.user_id, func.count(UserPasskey.id))
        .group_by(UserPasskey.user_id)
        .all()
    )
    return {int(uid): int(cnt) for uid, cnt in rows}


def user_has_passkeys(db: Session, user_id: int) -> bool:
    return (
        db.query(UserPasskey.id)
        .filter(UserPasskey.user_id == user_id)
        .first()
        is not None
    )


def start_login_redirect_url(
    db: Session,
    request: Request,
    *,
    user_id: int | None = None,
    return_path: str = "/",
) -> str:
    return_origin = validate_return_origin(resolve_request_origin(request))
    callback_base = resolve_callback_base_url(request)
    raw_token, _ = create_flow_token(
        db,
        "login_handoff",
        settings.passkey_challenge_ttl_sec,
        user_id=user_id,
        return_origin=return_origin,
        return_path=sanitize_next_path(return_path),
    )
    return f"{callback_base}/passkey/login?token={raw_token}"


def serialize_passkey(pk: UserPasskey) -> dict[str, Any]:
    return {
        "id": pk.id,
        "user_id": pk.user_id,
        "name": pk.name,
        "transports": list(pk.transports_json or []),
        "backup_eligible": bool(pk.backup_eligible),
        "backup_state": bool(pk.backup_state),
        "created_at": pk.created_at.isoformat(),
        "last_used_at": pk.last_used_at.isoformat() if pk.last_used_at else None,
    }


def build_registration_options(
    db: Session,
    raw_token: str,
    request: Request | None = None,
) -> dict[str, Any]:
    token_row = get_active_flow_token(db, raw_token, "register_handoff")
    user = db.get(User, token_row.user_id) if token_row.user_id is not None else None
    if not user or not user.is_active:
        raise PasskeyError("User account is not active", 400)

    existing = list_user_passkeys(db, user.id)
    exclude_creds = [
        PublicKeyCredentialDescriptor(
            id=base64url_to_bytes(pk.credential_id),
            transports=_parse_transports(pk.transports_json) or None,
        )
        for pk in existing
    ]

    options = generate_registration_options(
        rp_id=resolve_rp_id(request),
        rp_name=settings.passkey_rp_name,
        user_id=f"hostops-user-{user.id}".encode("utf-8"),
        user_name=user.username,
        user_display_name=user.username,
        exclude_credentials=exclude_creds,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    set_flow_token_challenge(db, token_row, bytes_to_base64url(options.challenge))

    return {
        "options": json.loads(options_to_json(options)),
        "username": user.username,
        "passkey_name": token_row.passkey_name or "Passkey",
        "return_origin": token_row.return_origin,
    }


def verify_and_store_registration(
    db: Session,
    raw_token: str,
    credential: dict[str, Any],
    request: Request | None = None,
) -> tuple[User, UserPasskey, str]:
    token_row = consume_flow_token(db, raw_token, "register_handoff", require_challenge=True)
    user = db.get(User, token_row.user_id) if token_row.user_id is not None else None
    if not user or not user.is_active:
        raise PasskeyError("User account is not active", 400)

    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(token_row.challenge_b64),
            expected_origin=resolve_expected_origin(request),
            expected_rp_id=resolve_rp_id(request),
            require_user_verification=False,
        )
    except (WebAuthnException, ValueError, TypeError) as exc:
        raise PasskeyError(f"Passkey registration verification failed: {exc}", 400) from exc

    cred_id_b64 = bytes_to_base64url(verified.credential_id)
    if db.query(UserPasskey).filter(UserPasskey.credential_id == cred_id_b64).first():
        raise PasskeyError("This passkey is already registered", 409)

    pk = UserPasskey(
        id=uuid.uuid4().hex[:16],
        user_id=user.id,
        credential_id=cred_id_b64,
        public_key_b64=bytes_to_base64url(verified.credential_public_key),
        sign_count=int(verified.sign_count),
        name=(token_row.passkey_name or "Passkey").strip()[:128] or "Passkey",
        aaguid=str(verified.aaguid or "")[:64],
        transports_json=_sanitize_transports(credential),
        backup_eligible=(verified.credential_device_type == CredentialDeviceType.MULTI_DEVICE),
        backup_state=bool(verified.credential_backed_up),
    )
    db.add(pk)
    db.commit()
    db.refresh(pk)

    return_origin = validate_return_origin(token_row.return_origin)
    return user, pk, f"{return_origin}/settings?passkey=registered"


def build_authentication_options(
    db: Session,
    raw_token: str,
    request: Request | None = None,
) -> dict[str, Any]:
    token_row = get_active_flow_token(db, raw_token, "login_handoff")
    allow_creds: list[PublicKeyCredentialDescriptor] = []
    if token_row.user_id is not None:
        user = db.get(User, token_row.user_id)
        if user and user.is_active:
            for pk in list_user_passkeys(db, user.id):
                allow_creds.append(
                    PublicKeyCredentialDescriptor(
                        id=base64url_to_bytes(pk.credential_id),
                        transports=_parse_transports(pk.transports_json) or None,
                    )
                )

    options = generate_authentication_options(
        rp_id=resolve_rp_id(request),
        allow_credentials=allow_creds or None,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    set_flow_token_challenge(db, token_row, bytes_to_base64url(options.challenge))

    return {
        "options": json.loads(options_to_json(options)),
        "return_origin": token_row.return_origin,
    }


def verify_authentication_and_issue_ticket(
    db: Session,
    raw_token: str,
    credential: dict[str, Any],
    request: Request | None = None,
) -> tuple[User, UserPasskey, str]:
    token_row = consume_flow_token(db, raw_token, "login_handoff", require_challenge=True)
    cred_id = credential.get("id") or credential.get("rawId")
    if not isinstance(cred_id, str) or not cred_id.strip():
        raise PasskeyError("Missing credential id", 400)

    pk = db.query(UserPasskey).filter(UserPasskey.credential_id == cred_id.strip()).first()
    if not pk:
        raise PasskeyError("Passkey not recognized", 401)

    user = db.get(User, pk.user_id)
    if not user or not user.is_active:
        raise PasskeyError("User account is disabled or missing", 401)
    if token_row.user_id is not None and user.id != token_row.user_id:
        raise PasskeyError("Passkey does not belong to the requested user", 401)

    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(token_row.challenge_b64),
            expected_origin=resolve_expected_origin(request),
            expected_rp_id=resolve_rp_id(request),
            credential_public_key=base64url_to_bytes(pk.public_key_b64),
            credential_current_sign_count=pk.sign_count,
            require_user_verification=False,
        )
    except (WebAuthnException, ValueError, TypeError) as exc:
        raise PasskeyError(f"Passkey authentication failed: {exc}", 401) from exc

    pk.sign_count = int(verified.new_sign_count)
    pk.last_used_at = utcnow()
    pk.backup_state = bool(verified.credential_backed_up)
    db.commit()

    return_origin = validate_return_origin(token_row.return_origin)
    safe_return_path = sanitize_next_path(token_row.return_path)
    raw_ticket, _ = create_flow_token(
        db,
        "login_ticket",
        settings.passkey_ticket_ttl_sec,
        user_id=user.id,
        return_origin=return_origin,
        return_path=safe_return_path,
    )
    return user, pk, f"{return_origin}/auth/passkey/complete?code={raw_ticket}"


def redeem_login_ticket_with_path(db: Session, code: str) -> tuple[User, str]:
    token_row = consume_flow_token(db, code, "login_ticket")
    user = db.get(User, token_row.user_id) if token_row.user_id is not None else None
    if not user or not user.is_active:
        raise PasskeyError("User account is disabled or missing", 401)
    return user, sanitize_next_path(token_row.return_path)


def redeem_login_ticket(db: Session, code: str) -> User:
    user, _ = redeem_login_ticket_with_path(db, code)
    return user
