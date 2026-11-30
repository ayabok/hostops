from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from server.agent_tunnel import tunnel_manager
from server.auth import (
    SESSION_COOKIE_NAME,
    ensure_default_admin,
    is_same_origin_request,
)
from server.config import DEFAULT_SECRET_KEY, settings
from server.database import SessionLocal, init_db
from server.poller import background_poller_loop
from server.redis_client import close_redis_client, ping_redis
from server.routers import (
    agent_tunnel_api,
    ai_api,
    asm_api,
    auth_routes,
    enroll_api,
    host_api,
    notification_api,
    os_update_api,
    passkey_routes,
    pki_api,
    sbom_api,
    sp_routes,
    traffic_api,
    ui_routes,
    update_api,
    website_api,
)
from server.services import agent_update as update_service
from server.services import asm as asm_service
from server.services import os_updates as os_update_service
from server.services import pki as pki_service


logger = logging.getLogger("hostops.main")

_CSRF_EXEMPT_PREFIXES = ("/api/v1/enroll/",)
_CSRF_EXEMPT_EXACT = {
    "/api/v1/auth/passkey/register/options",
    "/api/v1/auth/passkey/register/verify",
    "/api/v1/auth/passkey/login/options",
    "/api/v1/auth/passkey/login/verify",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.secret_key == DEFAULT_SECRET_KEY:
        logger.warning(
            "HOSTOPS_SECRET_KEY is using the built-in default insecure key; configure a random secret via HOSTOPS_SECRET_KEY"
        )
    init_db()
    if settings.redis_enabled:
        if ping_redis():
            logger.info("Redis connected (%s, backend=%s)", settings.redis_url, settings.effective_timeseries_backend)
        else:
            logger.warning("Redis ping failed during startup (%s)", settings.redis_url)
    with SessionLocal() as db:
        ensure_default_admin(db)
        pki_service.sync_runtime_files(db)
        update_service.recover_interrupted_jobs(db)
        os_update_service.recover_stale_os_update_runs(db)
        asm_service.ensure_default_templates(db)

    stop_event = asyncio.Event()
    poller_task = None
    if settings.poller_enabled:
        poller_task = asyncio.create_task(background_poller_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        await tunnel_manager.close_all()
        await update_service.shutdown_active_update_jobs()
        if poller_task:
            try:
                await asyncio.wait_for(poller_task, timeout=5.0)
            except asyncio.TimeoutError:
                poller_task.cancel()
        close_redis_client()


def create_app() -> FastAPI:
    app = FastAPI(title="HostOps", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next):
        response = None
        if (
            request.method in ("POST", "PUT", "PATCH", "DELETE")
            and request.cookies.get(SESSION_COOKIE_NAME)
        ):
            path = request.url.path
            exempt = path in _CSRF_EXEMPT_EXACT or any(
                path.startswith(prefix) for prefix in _CSRF_EXEMPT_PREFIXES
            )
            if not exempt:
                peer = request.client.host if request.client else ""
                if not is_same_origin_request(
                    request.headers,
                    peer,
                    fallback_host=request.url.netloc,
                    check_referer=True,
                ):
                    response = JSONResponse(
                        {"detail": "Cross-origin state-changing request rejected"},
                        status_code=403,
                    )

        if response is None:
            response = await call_next(request)

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    static_dir = Path(__file__).resolve().parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.include_router(auth_routes.router)
    app.include_router(passkey_routes.router)
    app.include_router(agent_tunnel_api.router)
    app.include_router(ai_api.router)
    app.include_router(asm_api.router)
    app.include_router(enroll_api.router)
    app.include_router(host_api.router)
    app.include_router(notification_api.router)
    app.include_router(os_update_api.router)
    app.include_router(pki_api.router)
    app.include_router(sbom_api.router)
    app.include_router(traffic_api.router)
    app.include_router(update_api.router)
    app.include_router(website_api.router)
    app.include_router(sp_routes.router)
    app.include_router(ui_routes.router)

    @app.get("/healthz")
    async def healthz():
        if not settings.redis_enabled:
            redis_status = "disabled"
        elif ping_redis():
            redis_status = "ok"
        else:
            redis_status = "error"
        return {
            "status": "ok",
            "redis": redis_status,
            "timeseries_backend": settings.effective_timeseries_backend,
        }

    return app


app = create_app()
