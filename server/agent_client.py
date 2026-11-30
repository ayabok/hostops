from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse, urlunparse

import httpx
import websockets
from fastapi import WebSocket, WebSocketDisconnect

from server.agent_tunnel import TunnelError, tunnel_manager
from server.auth import decrypt_token
from server.config import settings
from server.models import Host


class AgentError(Exception):
    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.status_code = status_code


def _normalize_fingerprint(fp: str) -> str:
    return fp.replace(":", "").replace(" ", "").lower()


def _runtime_pki_paths() -> tuple[Path, Path, Path]:
    pki_dir = settings.pki_path
    return pki_dir / "ca.crt", pki_dir / "client.crt", pki_dir / "client.key"


def _build_ssl_context(host: Host) -> ssl.SSLContext | bool:
    parsed = urlparse(host.endpoint_url)
    if parsed.scheme != "https":
        return False

    ca_path, client_crt, client_key = _runtime_pki_paths()
    ctx = ssl.create_default_context()
    if not host.tls_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif ca_path.exists():
        ctx.load_verify_locations(cafile=str(ca_path))

    if client_crt.exists() and client_key.exists():
        ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
    return ctx


def _ws_url(endpoint_url: str, path: str, params: dict[str, Any] | None = None) -> str:
    parsed = urlparse(endpoint_url.rstrip("/"))
    scheme = "wss" if parsed.scheme == "https" else "ws"
    base_path = parsed.path.rstrip("/")
    query = urlencode({k: v for k, v in (params or {}).items() if v is not None and v != ""})
    return urlunparse((scheme, parsed.netloc, f"{base_path}{path}", "", query, ""))


class AgentClient:
    """Server-to-Agent HTTPS/WSS client."""

    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout

    def _headers(self, host: Host) -> dict[str, str]:
        token = decrypt_token(host.api_token_enc)
        return {"Authorization": f"Bearer {token}"}

    def _verify_fingerprint_if_needed(self, host: Host) -> None:
        # Optional certificate pinning check using raw TLS handshake when fingerprint is configured.
        if not host.tls_fingerprint:
            return
        parsed = urlparse(host.endpoint_url)
        if parsed.scheme != "https":
            return
        hostname = parsed.hostname or ""
        port = parsed.port or 443
        import socket

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        _, client_crt, client_key = _runtime_pki_paths()
        if client_crt.exists() and client_key.exists():
            ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                actual = hashlib.sha256(der).hexdigest().lower()
                expected = _normalize_fingerprint(host.tls_fingerprint)
                if actual != expected:
                    raise AgentError(
                        f"TLS fingerprint mismatch: expected {expected[:16]}..., got {actual[:16]}...",
                        status_code=502,
                    )

    async def request_json(
        self,
        host: Host,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if getattr(host, "connection_mode", "direct") == "reverse":
            tunnel = tunnel_manager.get(host.id)
            if tunnel is None:
                raise AgentError("Reverse agent is not connected", status_code=503)
            try:
                status_code, _, body = await tunnel.request_http(
                    method,
                    path,
                    params=params,
                    headers=self._headers(host),
                    json_body=json_body,
                    timeout=timeout or self.timeout,
                )
            except TunnelError as exc:
                raise AgentError(str(exc), status_code=exc.status_code) from exc
            if status_code >= 400:
                detail = body.decode("utf-8", errors="replace")[:300]
                raise AgentError(f"Agent returned HTTP {status_code}: {detail}", status_code=status_code)
            try:
                return json.loads(body.decode("utf-8"))
            except ValueError as exc:
                raise AgentError(f"Invalid JSON from reverse agent: {exc}", status_code=502) from exc

        base = host.endpoint_url.rstrip("/")
        verify = _build_ssl_context(host)
        if host.tls_fingerprint:
            await asyncio.to_thread(self._verify_fingerprint_if_needed, host)

        try:
            async with httpx.AsyncClient(
                base_url=base,
                verify=verify,
                timeout=timeout or self.timeout,
                headers=self._headers(host),
            ) as client:
                resp = await client.request(method, path, params=params, json=json_body)
        except httpx.HTTPError as exc:
            raise AgentError(f"Agent connection failed: {exc}", status_code=502) from exc

        if resp.status_code >= 400:
            detail = resp.text[:300]
            raise AgentError(f"Agent returned HTTP {resp.status_code}: {detail}", status_code=resp.status_code)
        return resp.json()

    async def get_info(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/info", timeout=10.0)

    async def get_agent_config(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/agent/config", timeout=10.0)

    async def push_agent_config(
        self, host: Host, patch: dict[str, Any], timeout: float = 30.0
    ) -> dict[str, Any]:
        return await self.request_json(
            host, "POST", "/api/v1/agent/config", json_body=patch, timeout=timeout
        )

    async def push_agent_update(
        self,
        host: Host,
        binary_path: Path,
        expected_sha256: str,
        expected_version: str = "",
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        headers = self._headers(host)
        headers["Content-Type"] = "application/octet-stream"
        headers["X-HostOps-SHA256"] = expected_sha256
        if expected_version:
            headers["X-HostOps-Version"] = expected_version

        if getattr(host, "connection_mode", "direct") == "reverse":
            tunnel = tunnel_manager.get(host.id)
            if tunnel is None:
                raise AgentError("Reverse agent is not connected", status_code=503)
            try:
                status_code, _, body = await tunnel.push_file(
                    "/api/v1/agent/update",
                    binary_path,
                    headers=headers,
                    timeout=timeout,
                )
            except TunnelError as exc:
                raise AgentError(str(exc), status_code=exc.status_code) from exc
            if status_code >= 400:
                detail = body.decode("utf-8", errors="replace")[:300]
                raise AgentError(f"Agent returned HTTP {status_code}: {detail}", status_code=status_code)
            try:
                return json.loads(body.decode("utf-8"))
            except ValueError as exc:
                raise AgentError(f"Invalid JSON from reverse agent: {exc}", status_code=502) from exc

        base = host.endpoint_url.rstrip("/")
        verify = _build_ssl_context(host)
        if host.tls_fingerprint:
            await asyncio.to_thread(self._verify_fingerprint_if_needed, host)

        async def _file_chunks():
            with binary_path.open("rb") as fh:
                while True:
                    chunk = await asyncio.to_thread(fh.read, 65536)
                    if not chunk:
                        break
                    yield chunk

        try:
            async with httpx.AsyncClient(
                base_url=base,
                verify=verify,
                timeout=timeout,
                headers=headers,
            ) as client:
                resp = await client.post("/api/v1/agent/update", content=_file_chunks())
        except httpx.HTTPError as exc:
            raise AgentError(f"Agent connection failed: {exc}", status_code=502) from exc

        if resp.status_code >= 400:
            detail = resp.text[:300]
            raise AgentError(f"Agent returned HTTP {resp.status_code}: {detail}", status_code=resp.status_code)
        return resp.json()

    async def get_telemetry(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/telemetry", timeout=10.0)

    async def get_sbom(self, host: Host, refresh: bool = True) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            "/api/v1/sbom",
            params={"refresh": "true" if refresh else "false"},
            timeout=120.0,
        )

    async def get_processes(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/processes", timeout=15.0)

    async def send_signal(self, host: Host, pid: int, signal_name: str) -> dict[str, Any]:
        return await self.request_json(
            host,
            "POST",
            f"/api/v1/processes/{pid}/signal",
            json_body={"signal": signal_name},
            timeout=10.0,
        )

    async def get_network(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/network", timeout=15.0)

    async def get_docker(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/docker", timeout=20.0)

    async def get_docker_container(
        self,
        host: Host,
        container_id: str,
        include_logs: bool = False,
        tail: int = 100,
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            f"/api/v1/docker/containers/{container_id}",
            params={
                "logs": "true" if include_logs else "false",
                "tail": tail,
            },
            timeout=15.0,
        )

    async def get_storage(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/storage", timeout=15.0)

    async def get_proxmox(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/proxmox", timeout=20.0)

    async def get_proxmox_guest(
        self, host: Host, guest_type: str, vmid: int
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            f"/api/v1/proxmox/guests/{guest_type}/{vmid}",
            timeout=20.0,
        )

    async def get_ceph(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/ceph", timeout=20.0)

    async def get_hardware_storage(
        self, host: Host, refresh: bool = False
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            "/api/v1/hardware-storage",
            params={"refresh": "true"} if refresh else None,
            timeout=25.0,
        )

    async def get_file_events(
        self,
        host: Host,
        scope: str = "all",
        container_id: str = "",
        op: str = "",
        query: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            "/api/v1/file-events",
            params={
                "scope": scope,
                "container_id": container_id,
                "op": op,
                "query": query,
                "limit": limit,
            },
            timeout=15.0,
        )

    async def search_logs(
        self,
        host: Host,
        source: str = "journald",
        unit: str = "",
        priority: str = "",
        query: str = "",
        since: str = "",
        until: str = "",
        path: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            "/api/v1/logs/search",
            params={
                "source": source,
                "unit": unit,
                "priority": priority,
                "query": query,
                "since": since,
                "until": until,
                "path": path,
                "limit": limit,
            },
            timeout=45.0,
        )

    async def get_traffic_monitor_status(self, host: Host) -> dict[str, Any]:
        return await self.request_json(host, "GET", "/api/v1/traffic-monitor/status", timeout=15.0)

    async def sync_traffic_rules(
        self, host: Host, rules: list[dict[str, Any]]
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "PUT",
            "/api/v1/traffic-monitor/rules",
            json_body={"rules": rules},
            timeout=20.0,
        )

    async def get_traffic_events(
        self, host: Host, since_seq: int = 0, limit: int = 500
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            "/api/v1/traffic-monitor/events",
            params={"since_seq": since_seq, "limit": limit},
            timeout=20.0,
        )

    async def check_os_updates(
        self, host: Host, *, refresh: bool = True, timeout: float = 120.0
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "POST",
            "/api/v1/os-updates/check",
            params={"refresh": "true" if refresh else "false"},
            timeout=timeout,
        )

    async def start_os_update_apply(
        self,
        host: Host,
        *,
        mode: str,
        exclude_packages: list[str] | None = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "POST",
            "/api/v1/os-updates/apply",
            json_body={
                "mode": mode,
                "exclude_packages": list(exclude_packages or []),
            },
            timeout=timeout,
        )

    async def get_os_update_job(
        self, host: Host, job_id: str, *, timeout: float = 15.0
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "GET",
            f"/api/v1/os-updates/jobs/{job_id}",
            timeout=timeout,
        )

    async def schedule_os_reboot(
        self,
        host: Host,
        *,
        delay_sec: int = 15,
        reason: str = "HostOps scheduled OS update reboot",
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        return await self.request_json(
            host,
            "POST",
            "/api/v1/os-updates/reboot",
            json_body={"delay_sec": int(delay_sec), "reason": reason},
            timeout=timeout,
        )

    async def relay_websocket(
        self,
        browser_ws: WebSocket,
        host: Host,
        agent_path: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        if getattr(host, "connection_mode", "direct") == "reverse":
            tunnel = tunnel_manager.get(host.id)
            if tunnel is None:
                raise AgentError("Reverse agent is not connected", status_code=503)
            stream = await tunnel.open_ws_stream(agent_path, params=params, timeout=10.0)
            try:
                async def browser_to_tunnel() -> None:
                    try:
                        while True:
                            msg = await browser_ws.receive()
                            if msg.get("type") == "websocket.disconnect":
                                break
                            if "bytes" in msg and msg["bytes"] is not None:
                                await stream.send_bytes(msg["bytes"])
                            elif "text" in msg and msg["text"] is not None:
                                await stream.send_text(msg["text"])
                    except WebSocketDisconnect:
                        pass

                async def tunnel_to_browser() -> None:
                    while True:
                        item = await stream.receive()
                        if item is None:
                            break
                        msg_type, payload = item
                        if msg_type == "binary" and isinstance(payload, (bytes, bytearray)):
                            await browser_ws.send_bytes(bytes(payload))
                        elif isinstance(payload, str):
                            await browser_ws.send_text(payload)

                t1 = asyncio.create_task(browser_to_tunnel())
                t2 = asyncio.create_task(tunnel_to_browser())
                done, pending = await asyncio.wait(
                    [t1, t2], return_when=asyncio.FIRST_COMPLETED
                )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for task in done:
                    task.result()
            finally:
                await stream.close()
            return

        if host.tls_fingerprint:
            await asyncio.to_thread(self._verify_fingerprint_if_needed, host)

        url = _ws_url(host.endpoint_url, agent_path, params)
        ssl_ctx = _build_ssl_context(host)
        ws_ssl = ssl_ctx if isinstance(ssl_ctx, ssl.SSLContext) else None
        headers = self._headers(host)

        async with websockets.connect(
            url,
            additional_headers=headers,
            ssl=ws_ssl,
            open_timeout=10,
            max_size=4 * 1024 * 1024,
        ) as agent_ws:
            async def browser_to_agent() -> None:
                try:
                    while True:
                        msg = await browser_ws.receive()
                        if msg.get("type") == "websocket.disconnect":
                            break
                        if "bytes" in msg and msg["bytes"] is not None:
                            await agent_ws.send(msg["bytes"])
                        elif "text" in msg and msg["text"] is not None:
                            await agent_ws.send(msg["text"])
                except WebSocketDisconnect:
                    pass

            async def agent_to_browser() -> None:
                try:
                    async for data in agent_ws:
                        if isinstance(data, bytes):
                            await browser_ws.send_bytes(data)
                        else:
                            await browser_ws.send_text(data)
                except websockets.ConnectionClosed:
                    pass

            t1 = asyncio.create_task(browser_to_agent())
            t2 = asyncio.create_task(agent_to_browser())
            done, pending = await asyncio.wait(
                [t1, t2], return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                task.result()


agent_client = AgentClient()
