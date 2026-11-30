from __future__ import annotations

import asyncio
import hmac
import logging

from fastapi import APIRouter, WebSocket

from server.agent_tunnel import tunnel_manager
from server.auth import decrypt_token, ws_client_ip
from server.database import SessionLocal
from server.models import Host, utcnow
from server.poller import poll_host_detached

logger = logging.getLogger("hostops.agent_tunnel_api")

router = APIRouter(tags=["agent-tunnel"])
_INITIAL_SYNC_SEM = asyncio.Semaphore(8)


def _extract_bearer(auth_header: str | None) -> str:
    if not auth_header:
        return ""
    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer":
        return ""
    return token.strip()


def _verify_reverse_agent_sync(host_id: str, raw_token: str) -> int | None:
    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if not host:
            return 4401
        if host.connection_mode != "reverse":
            return 4403
        try:
            expected_token = decrypt_token(host.api_token_enc)
        except ValueError:
            return 4401
        if not hmac.compare_digest(raw_token, expected_token):
            return 4401
        return None


def _mark_reverse_connected_sync(host_id: str, remote_ip: str) -> None:
    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if host:
            now = utcnow()
            host.set_status("online", changed_at=now)
            host.last_error = ""
            host.last_connected_ip = remote_ip
            host.last_seen_at = now
            db.commit()


def _mark_reverse_disconnected_sync(host_id: str) -> None:
    with SessionLocal() as db:
        host = db.get(Host, host_id)
        if host and host.connection_mode == "reverse":
            host.set_status("offline", changed_at=utcnow())
            host.last_error = "Reverse agent disconnected"
            db.commit()


async def _sync_initial_host_info(host_id: str) -> None:
    try:
        async with _INITIAL_SYNC_SEM:
            await poll_host_detached(host_id, include_info=True, require_reverse=True)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.debug("Initial reverse info poll failed for %s: %s", host_id, exc)


@router.websocket("/api/v1/agent/connect")
async def agent_connect(websocket: WebSocket):
    host_id = (websocket.headers.get("x-hostops-host-id") or "").strip()
    raw_token = _extract_bearer(websocket.headers.get("authorization"))
    if not host_id or not raw_token:
        await websocket.close(code=4401)
        return

    err_code = await asyncio.to_thread(_verify_reverse_agent_sync, host_id, raw_token)
    if err_code is not None:
        await websocket.close(code=err_code)
        return

    remote_ip = ws_client_ip(websocket)
    await websocket.accept()
    tunnel = await tunnel_manager.register(host_id, websocket, remote_ip=remote_ip)

    await asyncio.to_thread(_mark_reverse_connected_sync, host_id, remote_ip)

    logger.info("Reverse agent connected: host_id=%s remote_ip=%s", host_id, remote_ip or "-")
    init_task = asyncio.create_task(_sync_initial_host_info(host_id))
    try:
        await tunnel.run()
    finally:
        if not init_task.done():
            init_task.cancel()
            try:
                await init_task
            except (asyncio.CancelledError, Exception):
                pass

        was_active = tunnel_manager.unregister(host_id, tunnel)
        if was_active:
            await asyncio.to_thread(_mark_reverse_disconnected_sync, host_id)
            logger.info("Reverse agent disconnected: host_id=%s", host_id)
