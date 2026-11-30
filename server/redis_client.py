from __future__ import annotations

import logging
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import redis
from redis.exceptions import RedisError, ResponseError, WatchError

from server.config import settings

logger = logging.getLogger("hostops.redis")

_CLIENT_LOCK = threading.Lock()
_REDIS_CLIENT: Any | None = None
_LAST_URL: str | None = None


def redis_key(*parts: str) -> str:
    prefix = (settings.redis_key_prefix or "hostops").strip(":") or "hostops"
    cleaned = [str(p).strip(":") for p in parts if str(p) != ""]
    return ":".join([prefix, *cleaned])


def get_redis() -> Any | None:
    """Return the configured Redis client, or None when Redis is disabled."""
    global _REDIS_CLIENT, _LAST_URL
    if not settings.redis_enabled:
        return None
    with _CLIENT_LOCK:
        if _REDIS_CLIENT is not None:
            return _REDIS_CLIENT
        url = (settings.redis_url or "redis://127.0.0.1:6379/0").strip()
        client = redis.Redis.from_url(
            url,
            decode_responses=True,
            socket_timeout=float(settings.redis_socket_timeout_sec),
            socket_connect_timeout=float(settings.redis_connect_timeout_sec),
            health_check_interval=30,
        )
        _REDIS_CLIENT = client
        _LAST_URL = url
        return _REDIS_CLIENT


def set_redis_client(client: Any | None) -> None:
    """Override the singleton Redis client (intended for testing)."""
    global _REDIS_CLIENT, _LAST_URL
    with _CLIENT_LOCK:
        _REDIS_CLIENT = client
        _LAST_URL = "__override__" if client is not None else None


def reset_redis_client() -> None:
    """Clear and close the cached Redis client so it re-initializes on next access."""
    global _REDIS_CLIENT, _LAST_URL
    with _CLIENT_LOCK:
        client = _REDIS_CLIENT
        _REDIS_CLIENT = None
        _LAST_URL = None
    if client is not None and hasattr(client, "close"):
        try:
            client.close()
        except Exception:
            pass


def close_redis_client() -> None:
    reset_redis_client()


def ping_redis() -> bool:
    client = get_redis()
    if client is None:
        return False
    try:
        return bool(client.ping())
    except RedisError as exc:
        logger.warning("Redis ping failed: %s", exc)
        return False


def scan_keys(client: Any, pattern: str) -> list[str]:
    """Safely collect all keys matching pattern via SCAN."""
    keys: list[str] = []
    cursor: int | str = 0
    while True:
        cursor, batch = client.scan(cursor=cursor, match=pattern, count=500)
        if batch:
            keys.extend(str(k) for k in batch)
        if cursor == 0 or cursor == "0":
            break
    return keys


def stream_xadd_with_trim(
    client: Any,
    key: str,
    fields: dict[str, str],
    *,
    ts_ms: int,
    cutoff_ms: int,
) -> str:
    """Append an entry to a Redis Stream and trim entries older than cutoff_ms."""
    safe_ts = max(0, int(ts_ms))
    safe_cutoff = max(0, int(cutoff_ms))
    minid_str = f"{safe_cutoff}-0" if safe_cutoff > 0 else None
    entry_id = f"{safe_ts}-*"

    try:
        if minid_str:
            return str(
                client.xadd(
                    key,
                    fields,
                    id=entry_id,
                    minid=minid_str,
                    approximate=True,
                )
            )
        return str(client.xadd(key, fields, id=entry_id))
    except ResponseError as exc:
        msg = str(exc).lower()
        # Handle out-of-order / clock-skew ID rejection by letting Redis assign '*'
        if "equal or smaller" in msg or "id specified in xadd" in msg:
            if minid_str:
                try:
                    return str(
                        client.xadd(
                            key,
                            fields,
                            id="*",
                            minid=minid_str,
                            approximate=True,
                        )
                    )
                except (TypeError, ResponseError):
                    pass
            res = str(client.xadd(key, fields, id="*"))
            if minid_str:
                try:
                    client.xtrim(key, minid=minid_str, approximate=True)
                except (TypeError, ResponseError):
                    pass
            return res
        # Handle clients/versions where minid inside XADD is rejected
        res = str(client.xadd(key, fields, id=entry_id))
        if minid_str:
            try:
                client.xtrim(key, minid=minid_str, approximate=True)
            except (TypeError, ResponseError):
                pass
        return res
    except TypeError:
        res = str(client.xadd(key, fields, id=entry_id))
        if minid_str:
            try:
                client.xtrim(key, minid=minid_str, approximate=True)
            except (TypeError, ResponseError):
                pass
        return res


def stream_xtrim_minid(client: Any, key: str, cutoff_ms: int, *, approximate: bool = True) -> int:
    """Trim entries older than cutoff_ms from a Redis Stream."""
    safe_cutoff = max(0, int(cutoff_ms))
    if safe_cutoff <= 0:
        return 0
    minid_str = f"{safe_cutoff}-0"
    try:
        return int(client.xtrim(key, minid=minid_str, approximate=approximate) or 0)
    except (TypeError, ResponseError):
        return 0


@contextmanager
def redis_lock(
    name: str,
    ttl_ms: int = 10000,
    *,
    wait_timeout_sec: float = 0.0,
    retry_interval_sec: float = 0.05,
) -> Iterator[bool]:
    """Distributed lock using SET NX PX and atomic WATCH/MULTI/EXEC release.

    Yields True if the lock was acquired (or Redis is disabled, so single-process
    callers can proceed), False if already held by another owner.
    """
    client = get_redis()
    if client is None:
        yield True
        return

    lock_key = redis_key("lock", name)
    token = secrets.token_hex(16)
    acquired = False
    deadline = time.monotonic() + max(0.0, float(wait_timeout_sec))

    while True:
        try:
            acquired = bool(client.set(lock_key, token, nx=True, px=max(100, int(ttl_ms))))
        except RedisError as exc:
            logger.warning("Redis lock acquire error for %s: %s", name, exc)
            yield False
            return
        if acquired or time.monotonic() >= deadline:
            break
        time.sleep(retry_interval_sec)

    try:
        yield acquired
    finally:
        if acquired:
            for _ in range(5):
                try:
                    with client.pipeline() as pipe:
                        pipe.watch(lock_key)
                        current = pipe.get(lock_key)
                        if current != token:
                            pipe.unwatch()
                            break
                        pipe.multi()
                        pipe.delete(lock_key)
                        pipe.execute()
                        break
                except WatchError:
                    continue
                except RedisError as exc:
                    logger.warning("Redis lock release error for %s: %s", name, exc)
                    break
