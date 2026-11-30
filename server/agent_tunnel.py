from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import WebSocket

logger = logging.getLogger("hostops.agent_tunnel")

TUNNEL_CHUNK_SIZE = 256 * 1024
HEARTBEAT_INTERVAL_SEC = 25.0
HEARTBEAT_TIMEOUT_SEC = 15.0
MAX_TUNNEL_HTTP_RESP_BYTES = 64 * 1024 * 1024


class TunnelError(Exception):
    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.status_code = status_code


class TunnelDisconnectedError(TunnelError):
    def __init__(self, message: str = "Reverse agent tunnel disconnected"):
        super().__init__(message, status_code=503)


@dataclass
class _PendingHTTPRequest:
    future: asyncio.Future[tuple[int, dict[str, str], bytes]]
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    chunks: list[bytes] = field(default_factory=list)
    total_bytes: int = 0


class TunnelWSStream:
    """Virtual multiplexed WebSocket stream carried over an AgentTunnel."""

    def __init__(self, tunnel: AgentTunnel, stream_id: str):
        self._tunnel = tunnel
        self.stream_id = stream_id
        loop = asyncio.get_running_loop()
        self.open_future: asyncio.Future[None] = loop.create_future()
        self._rx_queue: asyncio.Queue[tuple[str, str | bytes] | None] = asyncio.Queue()
        self._closed = False

    def _mark_opened(self) -> None:
        if not self.open_future.done():
            self.open_future.set_result(None)

    def _mark_error(self, message: str, status_code: int = 502) -> None:
        err = TunnelError(message, status_code=status_code)
        if not self.open_future.done():
            self.open_future.set_exception(err)
        self._push_eof()

    def _push_data(self, msg_type: str, payload: str | bytes) -> None:
        if not self._closed:
            self._rx_queue.put_nowait((msg_type, payload))

    def _push_eof(self) -> None:
        if not self._closed:
            self._closed = True
            self._rx_queue.put_nowait(None)

    async def send_text(self, data: str) -> None:
        if self._closed:
            raise TunnelDisconnectedError("Tunnel stream is closed")
        await self._tunnel.send_json(
            {
                "type": "ws_data",
                "id": self.stream_id,
                "msg_type": "text",
                "data": data,
            }
        )

    async def send_bytes(self, data: bytes) -> None:
        if self._closed:
            raise TunnelDisconnectedError("Tunnel stream is closed")
        await self._tunnel.send_json(
            {
                "type": "ws_data",
                "id": self.stream_id,
                "msg_type": "binary",
                "data_b64": base64.b64encode(data).decode("ascii"),
            }
        )

    async def receive(self) -> tuple[str, str | bytes] | None:
        return await self._rx_queue.get()

    async def close(self, code: int = 1000, reason: str = "") -> None:
        was_closed = self._closed
        self._push_eof()
        self._tunnel._ws_streams.pop(self.stream_id, None)
        if not was_closed:
            try:
                await self._tunnel.send_json(
                    {
                        "type": "ws_close",
                        "id": self.stream_id,
                        "code": code,
                        "reason": reason,
                    }
                )
            except Exception:
                pass


class AgentTunnel:
    """Single reverse WebSocket tunnel session from one agent host."""

    def __init__(
        self,
        host_id: str,
        websocket: WebSocket,
        remote_ip: str = "",
        *,
        heartbeat_interval: float = HEARTBEAT_INTERVAL_SEC,
        heartbeat_timeout: float = HEARTBEAT_TIMEOUT_SEC,
    ):
        self.host_id = host_id
        self.websocket = websocket
        self.remote_ip = remote_ip
        self.connected_at = time.time()
        self.heartbeat_interval = heartbeat_interval
        self.heartbeat_timeout = heartbeat_timeout

        self._send_lock = asyncio.Lock()
        self._pending_http: dict[str, _PendingHTTPRequest] = {}
        self._ws_streams: dict[str, TunnelWSStream] = {}
        self._pong_event = asyncio.Event()
        self._closed = False
        self._hb_task: asyncio.Task[None] | None = None

    @property
    def is_closed(self) -> bool:
        return self._closed

    async def send_json(self, payload: dict[str, Any]) -> None:
        if self._closed:
            raise TunnelDisconnectedError()
        raw = json.dumps(payload, separators=(",", ":"))
        async with self._send_lock:
            if self._closed:
                raise TunnelDisconnectedError()
            try:
                await self.websocket.send_text(raw)
            except Exception as exc:
                raise TunnelDisconnectedError(f"Tunnel send failed: {exc}") from exc

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self._closed:
            return
        self._closed = True
        if self._hb_task and not self._hb_task.done():
            self._hb_task.cancel()
        self._fail_all_pending(reason or "Reverse agent disconnected")
        try:
            await self.websocket.close(code=code, reason=reason[:120])
        except Exception:
            pass

    def _fail_all_pending(self, message: str) -> None:
        exc = TunnelDisconnectedError(message)
        for req_id, pending in list(self._pending_http.items()):
            self._pending_http.pop(req_id, None)
            if not pending.future.done():
                pending.future.set_exception(exc)
        for sid, stream in list(self._ws_streams.items()):
            self._ws_streams.pop(sid, None)
            stream._mark_error(message, status_code=503)

    async def _heartbeat_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(self.heartbeat_interval)
                if self._closed:
                    break
                self._pong_event.clear()
                try:
                    await self.send_json({"type": "ping", "ts": int(time.time() * 1000)})
                    await asyncio.wait_for(self._pong_event.wait(), timeout=self.heartbeat_timeout)
                except asyncio.TimeoutError:
                    logger.warning("Heartbeat timeout for reverse host %s", self.host_id)
                    await self.close(code=1001, reason="heartbeat timeout")
                    break
                except TunnelDisconnectedError:
                    break
        except asyncio.CancelledError:
            pass

    def _handle_message(self, msg: dict[str, Any]) -> None:
        mtype = msg.get("type")
        if mtype == "pong":
            self._pong_event.set()
            return
        if mtype == "ping":
            asyncio.create_task(self._safe_send_pong(msg.get("ts")))
            return

        if mtype == "http_resp_start":
            req_id = str(msg.get("id") or "")
            pending = self._pending_http.get(req_id)
            if pending:
                pending.status = int(msg.get("status") or 200)
                raw_hdrs = msg.get("headers") or {}
                if isinstance(raw_hdrs, dict):
                    pending.headers = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
            return

        if mtype == "http_resp_chunk":
            req_id = str(msg.get("id") or "")
            pending = self._pending_http.get(req_id)
            if pending:
                data_b64 = msg.get("data_b64") or ""
                if data_b64:
                    try:
                        chunk = base64.b64decode(data_b64)
                    except ValueError:
                        self._pending_http.pop(req_id, None)
                        pending.chunks.clear()
                        if not pending.future.done():
                            pending.future.set_exception(TunnelError("Invalid base64 chunk from agent", status_code=502))
                        return
                    if pending.total_bytes + len(chunk) > MAX_TUNNEL_HTTP_RESP_BYTES:
                        self._pending_http.pop(req_id, None)
                        pending.chunks.clear()
                        if not pending.future.done():
                            pending.future.set_exception(
                                TunnelError("Agent tunnel HTTP response exceeded 64 MiB limit", status_code=502)
                            )
                        return
                    pending.total_bytes += len(chunk)
                    pending.chunks.append(chunk)
            return

        if mtype == "http_resp_end":
            req_id = str(msg.get("id") or "")
            pending = self._pending_http.pop(req_id, None)
            if pending and not pending.future.done():
                body = b"".join(pending.chunks)
                pending.future.set_result((pending.status or 200, pending.headers, body))
            return

        if mtype == "ws_opened":
            sid = str(msg.get("id") or "")
            stream = self._ws_streams.get(sid)
            if stream:
                stream._mark_opened()
            return

        if mtype == "ws_error":
            sid = str(msg.get("id") or "")
            stream = self._ws_streams.pop(sid, None)
            if stream:
                status_code = int(msg.get("status") or 502)
                err_msg = str(msg.get("error") or "Agent WebSocket error")
                stream._mark_error(err_msg, status_code=status_code)
            return

        if mtype == "ws_data":
            sid = str(msg.get("id") or "")
            stream = self._ws_streams.get(sid)
            if stream:
                ws_msg_type = str(msg.get("msg_type") or "text")
                if ws_msg_type == "binary":
                    try:
                        raw_bytes = base64.b64decode(msg.get("data_b64") or "")
                    except ValueError:
                        logger.warning("Ignoring invalid base64 ws_data frame from host %s", self.host_id)
                        return
                    stream._push_data("binary", raw_bytes)
                else:
                    stream._push_data("text", str(msg.get("data") or ""))
            return

        if mtype == "ws_close":
            sid = str(msg.get("id") or "")
            stream = self._ws_streams.pop(sid, None)
            if stream:
                stream._push_eof()
            return

    async def _safe_send_pong(self, ts: Any) -> None:
        try:
            await self.send_json({"type": "pong", "ts": ts})
        except Exception:
            pass

    async def run(self) -> None:
        self._hb_task = asyncio.create_task(self._heartbeat_loop())
        try:
            while not self._closed:
                raw_msg = await self.websocket.receive()
                ev_type = raw_msg.get("type")
                if ev_type == "websocket.disconnect":
                    break
                text_data = raw_msg.get("text")
                if text_data is None and raw_msg.get("bytes") is not None:
                    text_data = raw_msg["bytes"].decode("utf-8", errors="replace")
                if not text_data:
                    continue
                try:
                    parsed = json.loads(text_data)
                except ValueError:
                    logger.warning("Ignoring invalid JSON frame from host %s", self.host_id)
                    continue
                if isinstance(parsed, dict):
                    self._handle_message(parsed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("Reverse tunnel read loop ended for %s: %s", self.host_id, exc)
        finally:
            await self.close(code=1000, reason="tunnel ended")

    async def request_http(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, dict[str, str], bytes]:
        if self._closed:
            raise TunnelDisconnectedError()

        req_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[int, dict[str, str], bytes]] = loop.create_future()
        self._pending_http[req_id] = _PendingHTTPRequest(future=fut)

        req_headers = dict(headers or {})
        body_b64 = ""
        if json_body is not None:
            raw_body = json.dumps(json_body).encode("utf-8")
            body_b64 = base64.b64encode(raw_body).decode("ascii")
            req_headers.setdefault("Content-Type", "application/json")

        query_str = urlencode({k: v for k, v in (params or {}).items() if v is not None and v != ""})
        try:
            await self.send_json(
                {
                    "type": "http_req",
                    "id": req_id,
                    "method": method,
                    "path": path,
                    "query": query_str,
                    "headers": req_headers,
                    "body_b64": body_b64,
                    "stream_body": False,
                }
            )
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError as exc:
            self._pending_http.pop(req_id, None)
            raise TunnelError(f"Agent tunnel request timed out after {timeout:.1f}s", status_code=504) from exc
        except Exception:
            self._pending_http.pop(req_id, None)
            raise

    async def push_file(
        self,
        path: str,
        binary_path: Path,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 120.0,
    ) -> tuple[int, dict[str, str], bytes]:
        if self._closed:
            raise TunnelDisconnectedError()

        req_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[int, dict[str, str], bytes]] = loop.create_future()
        self._pending_http[req_id] = _PendingHTTPRequest(future=fut)

        async def _stream_upload() -> tuple[int, dict[str, str], bytes]:
            await self.send_json(
                {
                    "type": "http_req",
                    "id": req_id,
                    "method": "POST",
                    "path": path,
                    "query": "",
                    "headers": dict(headers or {}),
                    "stream_body": True,
                }
            )
            with binary_path.open("rb") as fh:
                while not fut.done():
                    chunk = await asyncio.to_thread(fh.read, TUNNEL_CHUNK_SIZE)
                    if not chunk:
                        break
                    await self.send_json(
                        {
                            "type": "http_req_chunk",
                            "id": req_id,
                            "data_b64": base64.b64encode(chunk).decode("ascii"),
                        }
                    )
            if not fut.done():
                await self.send_json({"type": "http_req_end", "id": req_id})
            return await fut

        try:
            return await asyncio.wait_for(_stream_upload(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            self._pending_http.pop(req_id, None)
            raise TunnelError(f"Agent tunnel upload timed out after {timeout:.1f}s", status_code=504) from exc
        except Exception:
            self._pending_http.pop(req_id, None)
            raise

    async def open_ws_stream(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> TunnelWSStream:
        if self._closed:
            raise TunnelDisconnectedError()

        sid = uuid.uuid4().hex
        stream = TunnelWSStream(self, sid)
        self._ws_streams[sid] = stream

        query_str = urlencode({k: v for k, v in (params or {}).items() if v is not None and v != ""})
        try:
            await self.send_json(
                {
                    "type": "ws_open",
                    "id": sid,
                    "path": path,
                    "query": query_str,
                }
            )
            await asyncio.wait_for(stream.open_future, timeout=timeout)
            return stream
        except asyncio.TimeoutError as exc:
            self._ws_streams.pop(sid, None)
            await stream.close(code=1001, reason="open timeout")
            raise TunnelError("Timed out opening reverse WebSocket stream", status_code=504) from exc
        except Exception:
            self._ws_streams.pop(sid, None)
            raise


class AgentTunnelManager:
    """In-memory registry of active reverse agent tunnels."""

    def __init__(self) -> None:
        self._tunnels: dict[str, AgentTunnel] = {}
        self._waiters: dict[str, list[asyncio.Event]] = {}

    def get(self, host_id: str) -> AgentTunnel | None:
        tunnel = self._tunnels.get(host_id)
        if tunnel and not tunnel.is_closed:
            return tunnel
        return None

    def is_connected(self, host_id: str) -> bool:
        return self.get(host_id) is not None

    async def register(
        self,
        host_id: str,
        websocket: WebSocket,
        remote_ip: str = "",
        *,
        heartbeat_interval: float = HEARTBEAT_INTERVAL_SEC,
        heartbeat_timeout: float = HEARTBEAT_TIMEOUT_SEC,
    ) -> AgentTunnel:
        old = self._tunnels.get(host_id)
        tunnel = AgentTunnel(
            host_id,
            websocket,
            remote_ip=remote_ip,
            heartbeat_interval=heartbeat_interval,
            heartbeat_timeout=heartbeat_timeout,
        )
        self._tunnels[host_id] = tunnel
        if old is not None and old is not tunnel:
            await old.close(code=4000, reason="replaced by new connection")

        for ev in self._waiters.pop(host_id, []):
            ev.set()
        return tunnel

    def unregister(self, host_id: str, tunnel: AgentTunnel) -> bool:
        if self._tunnels.get(host_id) is tunnel:
            self._tunnels.pop(host_id, None)
            return True
        return False

    async def disconnect(self, host_id: str, code: int = 1000, reason: str = "disconnected by server") -> None:
        tunnel = self._tunnels.pop(host_id, None)
        if tunnel is not None:
            await tunnel.close(code=code, reason=reason)

    async def wait_for_connection(self, host_id: str, timeout: float = 15.0) -> bool:
        if self.is_connected(host_id):
            return True
        ev = asyncio.Event()
        self._waiters.setdefault(host_id, []).append(ev)
        try:
            await asyncio.wait_for(ev.wait(), timeout=timeout)
            return self.is_connected(host_id)
        except asyncio.TimeoutError:
            return False
        finally:
            waiters = self._waiters.get(host_id)
            if waiters and ev in waiters:
                waiters.remove(ev)
                if not waiters:
                    self._waiters.pop(host_id, None)

    async def close_all(self) -> None:
        tunnels = list(self._tunnels.values())
        self._tunnels.clear()
        for t in tunnels:
            await t.close(code=1001, reason="server shutting down")


tunnel_manager = AgentTunnelManager()
