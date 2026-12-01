"""FastAPI application factory.

Run: uvicorn --factory sentinel_api.main:create_app   (see `pnpm dev:api`)
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import PackageNotFoundError, version

import structlog
from fastapi import APIRouter, FastAPI

from sentinel_api.api.v1 import (
    audit,
    auth,
    config_routes,
    engine_routes,
    health,
    mac_allowlist,
    ops_routes,
    tools_routes,
    users,
    ws,
)
from sentinel_api.core.config import Settings, load_settings
from sentinel_api.core.errors import install_error_handlers
from sentinel_api.core.logging import configure_logging
from sentinel_api.core.middleware import SecurityMiddleware
from sentinel_api.db import migrate
from sentinel_api.db.session import create_engine, create_sessionmaker
from sentinel_api.schemas.common import ErrorResponse
from sentinel_api.services.adaptive_analyzer import AdaptiveAnalyzer
from sentinel_api.services.hub import Hub
from sentinel_api.services.jobs import JobRunner, mark_interrupted
from sentinel_api.services.scheduler import Scheduler
from sentinel_api.web import mount_web

API_PREFIX = "/api/v1"
# Upload routes allowed above the global body limit (50 MB file + multipart overhead).
LARGE_BODY_ROUTES = (
    (rf"{API_PREFIX}/blocklists/sources/\d+/import", 51 * 1024 * 1024),
    (rf"{API_PREFIX}/engine/events", 5 * 1024 * 1024),  # engine event batches (gzip allowed)
)
log = structlog.get_logger("sentinel_api")

try:
    __version__ = version("sentinel-api")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"

_ERROR_RESPONSES: dict[int | str, dict[str, object]] = {
    code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 413, 422, 429)
}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    configure_logging(settings.log_level, json=settings.log_json)

    engine = create_engine(settings.resolved_database_url)
    sessionmaker = create_sessionmaker(engine)
    job_runner = JobRunner()
    hub = Hub()
    scheduler = Scheduler(settings=settings, sessionmaker=sessionmaker, hub=hub, runner=job_runner)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.auto_migrate:
            log.info("auto_migrate", database=settings.resolved_database_url.split("///")[-1])
            await asyncio.to_thread(migrate.upgrade, settings.resolved_database_url)
        await mark_interrupted(sessionmaker)
        scheduler.start()  # no-op when SCHEDULER_ENABLED=false
        yield
        await scheduler.stop()
        await job_runner.shutdown()
        await engine.dispose()

    app = FastAPI(
        title="SentinelProxy API",
        version=__version__,
        summary="Control plane for SentinelProxy: configuration, engine contract, events, users, audit",
        lifespan=lifespan,
        docs_url="/api/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url=f"{API_PREFIX}/openapi.json" if settings.docs_enabled else None,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.sessionmaker = sessionmaker
    app.state.job_runner = job_runner
    app.state.hub = hub
    app.state.analyzer = AdaptiveAnalyzer()
    app.state.scheduler = scheduler

    install_error_handlers(app)
    app.add_middleware(
        SecurityMiddleware,
        max_body_bytes=settings.max_body_bytes,
        hsts=settings.cookie_secure,
        large_body_routes=LARGE_BODY_ROUTES,
    )

    v1 = APIRouter(prefix=API_PREFIX, responses=_ERROR_RESPONSES)
    for module in (health, auth, users, mac_allowlist, audit):
        v1.include_router(module.router)
    v1.include_router(tools_routes.router)  # before config routes: /dns/upstreams/reorder, /blocklists/check
    for router in config_routes.ROUTERS:
        v1.include_router(router)
    v1.include_router(engine_routes.router)
    v1.include_router(engine_routes.status_router)
    for router in (ops_routes.logs_router, ops_routes.stats_router, ops_routes.self_audit_router):
        v1.include_router(router)
    v1.include_router(ws.router)
    app.include_router(v1)
    engine_routes.install_openapi_components(app)
    # Last: the dashboard catch-all must never shadow an API route.
    app.state.web_mounted = mount_web(app, settings.web_dist_dir)
    return app
