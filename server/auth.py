from __future__ import annotations

import asyncio
import base64
import collections
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import threading
import time
import weakref
from collections.abc import Callable, Mapping
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Cookie, Depends, HTTPException, Request, Response, status
from redis.exceptions import RedisError
from sqlalchemy.orm import Session
from starlette.websockets import WebSocket

from server.config import settings
from server.database import get_db
from server.models import AuditLog, User
from server.redis_client import get_redis, redis_key, scan_keys

logger = logging.getLogger("hostops.auth")

SESSION_COOKIE_NAME = "hostops_session"
ROLE_LEVELS = {"viewer": 1, "operator": 2, "admin": 3}

_SCRYPT_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def _get_scrypt_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _SCRYPT_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(4)
        _SCRYPT_SEMAPHORES[loop] = sem
    return sem


def _fernet() -> Fernet:
    digest = hashlib.sha256(settings.secret_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_token(plain: str) -> str:
    return _fernet().encrypt(plain.encode("utf-8")).decode("ascii")


def decrypt_token(cipher: str) -> str:
    try:
        return _fernet().decrypt(cipher.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Failed to decrypt agent token; check HOSTOPS_SECRET_KEY") from exc


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


_DUMMY_PASSWORD_HASH: str = hash_password("hostops-dummy-constant-time-verification-padding")


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_b64, dk_b64 = stored.split("$", 2)
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


async def hash_password_async(password: str) -> str:
    async with _get_scrypt_semaphore():
        return await asyncio.to_thread(hash_password, password)


async def verify_password_async(password: str, stored: str) -> bool:
    async with _get_scrypt_semaphore():
        return await asyncio.to_thread(verify_password, password, stored)


async def verify_user_password_constant_time_async(password: str, user: User | None) -> bool:
    target_hash = user.password_hash if (user is not None and user.password_hash) else _DUMMY_PASSWORD_HASH
    ok = await verify_password_async(password, target_hash)
    return bool(user is not None and user.is_active and ok)


class SlidingWindowRateLimiter:
    """Sliding-window failure limiter backed by Redis ZSET with in-memory fallback."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, collections.deque[float]] = {}

    def _window_params(
        self,
        max_failures: int | None,
        window_sec: int | None,
    ) -> tuple[int, int]:
        limit = int(settings.login_rate_limit_max_failures if max_failures is None else max_failures)
        win = int(settings.login_rate_limit_window_sec if window_sec is None else window_sec)
        return limit, win

    def _redis_key(self, key: str) -> str:
        return redis_key("ratelimit", "login", key)

    def is_limited(
        self,
        key: str,
        *,
        max_failures: int | None = None,
        window_sec: int | None = None,
    ) -> tuple[bool, int]:
        limit, win = self._window_params(max_failures, window_sec)
        if limit <= 0 or win <= 0 or not key:
            return False, 0

        r = get_redis()
        if r is not None:
            rkey = self._redis_key(key)
            now_ms = int(time.time() * 1000)
            cutoff_ms = now_ms - win * 1000
            try:
                with r.pipeline() as pipe:
                    pipe.zremrangebyscore(rkey, "-inf", cutoff_ms)
                    pipe.zcard(rkey)
                    pipe.zrange(rkey, 0, 0, withscores=True)
                    _, count, oldest = pipe.execute()
                if int(count) >= limit and oldest:
                    oldest_ms = int(float(oldest[0][1]))
                    remaining_sec = win - ((now_ms - oldest_ms) / 1000.0)
                    retry_after = max(1, int(remaining_sec) + 1)
                    return True, retry_after
                return False, 0
            except RedisError as exc:
                logger.warning("Redis rate limiter is_limited failed, falling back to memory: %s", exc)

        now = time.monotonic()
        cutoff = now - win
        with self._lock:
            q = self._buckets.get(key)
            if not q:
                return False, 0
            while q and q[0] <= cutoff:
                q.popleft()
            if not q:
                self._buckets.pop(key, None)
                return False, 0
            if len(q) >= limit:
                retry_after = max(1, int(win - (now - q[0])) + 1)
                return True, retry_after
            return False, 0

    def record_failure(
        self,
        key: str,
        *,
        window_sec: int | None = None,
    ) -> None:
        if not key:
            return
        _, win = self._window_params(None, window_sec)
        if win <= 0:
            return

        r = get_redis()
        if r is not None:
            rkey = self._redis_key(key)
            now_ms = int(time.time() * 1000)
            cutoff_ms = now_ms - win * 1000
            member = f"{now_ms}:{secrets.token_hex(4)}"
            try:
                with r.pipeline() as pipe:
                    pipe.zremrangebyscore(rkey, "-inf", cutoff_ms)
                    pipe.zadd(rkey, {member: now_ms})
                    pipe.expire(rkey, win + 10)
                    pipe.execute()
                return
            except RedisError as exc:
                logger.warning("Redis rate limiter record_failure failed, falling back to memory: %s", exc)

        now = time.monotonic()
        cutoff = now - win
        with self._lock:
            q = self._buckets.get(key)
            if q is None:
                if len(self._buckets) > 10000:
                    stale = [
                        k
                        for k, dq in self._buckets.items()
                        if not dq or dq[-1] <= cutoff
                    ]
                    for k in stale:
                        self._buckets.pop(k, None)
                    while len(self._buckets) > 10000:
                        oldest_key = next(iter(self._buckets))
                        self._buckets.pop(oldest_key, None)
                q = collections.deque()
                self._buckets[key] = q
            while q and q[0] <= cutoff:
                q.popleft()
            q.append(now)

    def reset(self, key: str | None = None) -> None:
        r = get_redis()
        if r is not None:
            try:
                if key is not None:
                    r.delete(self._redis_key(key))
                else:
                    keys = scan_keys(r, self._redis_key("*"))
                    if keys:
                        r.delete(*keys)
            except RedisError as exc:
                logger.warning("Redis rate limiter reset failed: %s", exc)

        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


login_rate_limiter = SlidingWindowRateLimiter()


def create_session_token(user: User) -> str:
    payload = {
        "uid": user.id,
        "usr": user.username,
        "role": user.role,
        "ver": int(getattr(user, "token_version", 1) or 1),
        "exp": int(time.time()) + settings.session_ttl_hours * 3600,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii")
    sig = hmac.new(settings.secret_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def set_session_cookie(response: Response, user: User) -> str:
    token = create_session_token(user)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
    )
    return token


def decode_session_token(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(
            settings.secret_key.encode("utf-8"), b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return data
    except Exception:
        return None


def ensure_default_admin(db: Session) -> User:
    existing = db.query(User).filter(User.username == settings.admin_username).first()
    if existing:
        return existing
    user_count = db.query(User).count()
    if user_count == 0:
        admin = User(
            username=settings.admin_username,
            password_hash=hash_password(settings.admin_password),
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)
        return admin
    return db.query(User).first()  # type: ignore[return-value]


def get_optional_user(
    request: Request,
    db: Session = Depends(get_db),
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> User | None:
    token = session_cookie or request.cookies.get(SESSION_COOKIE_NAME)
    data = decode_session_token(token)
    if not data:
        return None
    user = db.get(User, data.get("uid"))
    if not user or not user.is_active:
        return None
    try:
        token_ver = int(data.get("ver", 1))
    except (TypeError, ValueError):
        return None
    if token_ver != int(getattr(user, "token_version", 1) or 1):
        return None
    return user


def require_role(min_role: str) -> Callable[..., User]:
    min_level = ROLE_LEVELS[min_role]

    def _dep(user: User | None = Depends(get_optional_user)) -> User:
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )
        if ROLE_LEVELS.get(user.role, 0) < min_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {min_role} role or higher",
            )
        return user

    return _dep


require_viewer = require_role("viewer")
require_operator = require_role("operator")
require_admin = require_role("admin")


def _is_trusted_proxy(ip_str: str) -> bool:
    ip_val = (ip_str or "").strip()
    if not ip_val:
        return False
    raw_list = getattr(settings, "trusted_proxies", "") or ""
    entries = [item.strip() for item in raw_list.split(",") if item.strip()]
    if not entries:
        return False

    parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        parsed_ip = ipaddress.ip_address(ip_val)
    except ValueError:
        parsed_ip = None

    for entry in entries:
        if ip_val == entry:
            return True
        if parsed_ip is not None:
            try:
                if parsed_ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
    return False


def extract_client_ip(headers: Mapping[str, str], peer_ip: str | None) -> str:
    peer = (peer_ip or "").strip()
    if not peer or not _is_trusted_proxy(peer):
        return peer

    fwd = headers.get("x-forwarded-for")
    if fwd:
        chain = [part.strip() for part in fwd.split(",") if part.strip()]
        if chain:
            for hop in reversed(chain):
                if not _is_trusted_proxy(hop):
                    return hop
            return chain[0]

    real_ip = (headers.get("x-real-ip") or "").strip()
    if real_ip:
        return real_ip
    return peer


def _normalize_host_port(host: str, scheme: str = "") -> str:
    val = (host or "").strip().lower()
    if not val:
        return ""
    s = (scheme or "").strip().lower()
    if s == "http" and val.endswith(":80") and not val.endswith("]:"):
        val = val[:-3]
    elif s == "https" and val.endswith(":443") and not val.endswith("]:"):
        val = val[:-4]
    return val


def _effective_request_host(
    headers: Mapping[str, str],
    peer_ip: str | None,
    fallback_host: str = "",
) -> tuple[str, str]:
    peer = (peer_ip or "").strip()
    trusted = _is_trusted_proxy(peer)
    eff_host = ""
    if trusted:
        xfh = (headers.get("x-forwarded-host") or "").strip()
        if xfh:
            eff_host = xfh.split(",")[0].strip()
    if not eff_host:
        eff_host = (headers.get("host") or fallback_host or "").strip()

    eff_proto = ""
    if trusted:
        xfp = (headers.get("x-forwarded-proto") or "").strip()
        if xfp:
            eff_proto = xfp.split(",")[0].strip().lower()
    return eff_host, eff_proto


def is_same_origin_request(
    headers: Mapping[str, str],
    peer_ip: str | None,
    *,
    fallback_host: str = "",
    check_referer: bool = False,
) -> bool:
    sec_fetch_site = (headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
        return False

    eff_host, eff_proto = _effective_request_host(headers, peer_ip, fallback_host=fallback_host)

    origin = (headers.get("origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            return False
        parsed = urlparse(origin)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.netloc:
            return False
        norm_origin = _normalize_host_port(parsed.netloc, scheme)
        norm_host = _normalize_host_port(eff_host, eff_proto or scheme)
        return bool(norm_origin and norm_host and norm_origin == norm_host)

    if check_referer and not sec_fetch_site:
        referer = (headers.get("referer") or "").strip()
        if referer:
            parsed = urlparse(referer)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https") or not parsed.netloc:
                return False
            norm_ref = _normalize_host_port(parsed.netloc, scheme)
            norm_host = _normalize_host_port(eff_host, eff_proto or scheme)
            return bool(norm_ref and norm_host and norm_ref == norm_host)

    return True


def sanitize_next_path(raw: str | None, default: str = "/") -> str:
    """Validate and normalize an internal post-login redirect path."""
    if not raw:
        return default
    val = raw.strip()
    if not val or len(val) > 512:
        return default
    if any(ch in val for ch in ("\r", "\n", "\x00", "\t")):
        return default
    if not val.startswith("/") or val.startswith("//") or val.startswith("/\\"):
        return default
    parsed = urlparse(val)
    if parsed.scheme or parsed.netloc:
        return default
    if parsed.path in ("/login", "/logout", "/auth/passkey/complete") or parsed.path.startswith("/passkey/"):
        return default
    return val


def client_ip(request: Request | None) -> str:
    if request is None:
        return ""
    peer = request.client.host if request.client else ""
    return extract_client_ip(request.headers, peer)


def ws_client_ip(websocket: WebSocket | None) -> str:
    if websocket is None:
        return ""
    peer = websocket.client.host if websocket.client else ""
    return extract_client_ip(websocket.headers, peer)


def record_audit(
    db: Session,
    user: User | None,
    action: str,
    host_id: str = "",
    target: str = "",
    detail: str = "",
    ip_address: str = "",
) -> AuditLog:
    entry = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else "system",
        action=action,
        host_id=host_id,
        target=target,
        detail=detail[:2000],
        ip_address=ip_address,
    )
    db.add(entry)
    db.commit()
    return entry
