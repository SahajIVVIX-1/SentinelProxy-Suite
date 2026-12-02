"""Engine <-> API contract (docs/engine-contract.md).

/engine/* (except /engine/status) is for the engine only: `Authorization: Bearer <ENGINE_API_TOKEN>`
AND a peer IP in ENGINE_ALLOWED_IPS. Session cookies are never accepted here, and the engine token is
never accepted on any other route. /engine/status is the one UI-facing route (viewer session).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import zlib
from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.api.deps import AdminDep, CtxDep, DbDep, SettingsDep, UserDep
from sentinel_api.core import security
from sentinel_api.core.config import Settings
from sentinel_api.core.errors import AppError
from sentinel_api.models.config import AppliesTo, BlocklistEntry, BlocklistSource
from sentinel_api.schemas.config import ConfigSnapshot
from sentinel_api.schemas.engine import (
    MAX_EVENTS_PER_BATCH,
    EngineStatusOut,
    EventBatch,
    Heartbeat,
    HeartbeatAck,
    HostTrialConfirm,
    IngestResult,
)
from sentinel_api.services import engine_service, ingest_service, snapshot_service
from sentinel_api.services.config_service import get_versions
from sentinel_api.services.hub import ENGINE_CHANNEL, Hub

MAX_EVENTS_DECOMPRESSED = 5 * 1024 * 1024
EXPORT_CHUNK = 5000


def require_engine(request: Request, settings: SettingsDep) -> None:
    """Peer IP allowlist (403) first, then the bearer token (401). Cookies are ignored."""
    if settings.engine_api_token is None:
        raise AppError(503, "engine_not_configured", "ENGINE_API_TOKEN is not configured on the API")
    peer = request.client.host if request.client else ""
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        peer_ip = None
    if peer_ip is not None and isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped is not None:
        peer_ip = peer_ip.ipv4_mapped
    if peer_ip is None or not any(peer_ip in net for net in settings.engine_allowed_networks):
        raise AppError(403, "engine_ip_forbidden", "This address may not call engine endpoints")
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    expected = settings.engine_api_token.get_secret_value()
    if scheme.lower() != "bearer" or not security.constant_time_equals(token.strip(), expected):
        raise AppError(
            401,
            "engine_unauthenticated",
            "Missing or invalid engine token",
            headers={"WWW-Authenticate": "Bearer"},
        )


EngineDep = Annotated[None, Depends(require_engine)]
router = APIRouter(prefix="/engine", tags=["engine"])


def _hub(request: Request) -> Hub:
    hub: Hub = request.app.state.hub
    return hub


def _etag_matches(request: Request, etag: str) -> bool:
    candidates = {t.strip() for t in request.headers.get("if-none-match", "").split(",")}
    return etag in candidates or "*" in candidates


# ------------------------------------------------------------------ a. config


@router.get(
    "/config",
    response_model=ConfigSnapshot,
    summary="Full config snapshot. ETag = config_version; send If-None-Match to get 304 when unchanged",
    responses={304: {"description": "Unchanged"}},
)
async def engine_config(_: EngineDep, request: Request, db: DbDep) -> Response:
    config_version, bl_dns, bl_proxy = await get_versions(db)
    etag = f'"{config_version}"'
    headers = {
        "ETag": etag,
        "X-Config-Version": str(config_version),
        "X-Blocklist-Versions": f"dns={bl_dns},proxy={bl_proxy}",
    }
    if _etag_matches(request, etag):
        return Response(status_code=304, headers=headers)
    snapshot = await snapshot_service.build_snapshot(db)
    headers["ETag"] = f'"{snapshot.version}"'
    headers["X-Config-Version"] = str(snapshot.version)
    return Response(content=snapshot.model_dump_json(), media_type="application/json", headers=headers)


# ------------------------------------------------------------------ b. blocklist export


async def _export_domains(
    sessionmaker: async_sessionmaker[AsyncSession], target: str
) -> AsyncIterator[bytes]:
    """gzip stream of distinct domains (custom entries + entries of enabled sources), sorted."""
    compressor = zlib.compressobj(6, zlib.DEFLATED, 31)  # wbits 31 = gzip container
    last = ""
    async with sessionmaker() as db:
        while True:
            stmt = (
                select(BlocklistEntry.domain)
                .outerjoin(BlocklistSource, BlocklistSource.id == BlocklistEntry.source_id)
                .where(
                    BlocklistEntry.applies_to.in_([AppliesTo(target), AppliesTo.BOTH]),
                    (BlocklistEntry.source_id.is_(None)) | (BlocklistSource.enabled.is_(True)),
                    BlocklistEntry.domain > last,
                )
                .distinct()
                .order_by(BlocklistEntry.domain)
                .limit(EXPORT_CHUNK)
            )
            domains = list((await db.scalars(stmt)).all())
            if not domains:
                break
            last = domains[-1]
            chunk = compressor.compress(("\n".join(domains) + "\n").encode("ascii"))
            if chunk:
                yield chunk
    yield compressor.flush()


@router.get(
    "/blocklist/export",
    summary="gzip-streamed newline-delimited domains (each blocks itself and its subdomains)",
    responses={
        200: {"content": {"text/plain": {}}, "description": "gzip-encoded domain list"},
        304: {"description": "Unchanged"},
    },
)
async def blocklist_export(
    _: EngineDep, request: Request, db: DbDep, applies_to: Annotated[Literal["dns", "proxy"], Query()]
) -> Response:
    _config_version, bl_dns, bl_proxy = await get_versions(db)
    version = bl_dns if applies_to == "dns" else bl_proxy
    etag = f'"bl-{applies_to}-{version}"'
    headers = {"ETag": etag, "X-Blocklist-Version": str(version), "X-Blocklist-Target": applies_to}
    if _etag_matches(request, etag):
        return Response(status_code=304, headers=headers)
    maker: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    return StreamingResponse(
        _export_domains(maker, applies_to),
        media_type="text/plain; charset=utf-8",
        headers={**headers, "Content-Encoding": "gzip"},
    )


# ------------------------------------------------------------------ c. SSE stream


def sse_format(event: str, data: dict[str, Any]) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()


async def sse_events(
    request: Request, hub: Hub, settings: Settings, hello: dict[str, Any]
) -> AsyncIterator[bytes]:
    """config_changed / blocklist_changed as they happen, keepalive every ENGINE_SSE_KEEPALIVE_SECONDS."""
    sub = hub.subscribe({ENGINE_CHANNEL})
    try:
        yield sse_format("hello", hello)
        while not await request.is_disconnected():
            try:
                message = await asyncio.wait_for(
                    sub.queue.get(), timeout=settings.engine_sse_keepalive_seconds
                )
            except TimeoutError:
                yield sse_format("keepalive", {})
                continue
            data = dict(message["data"])
            yield sse_format(str(data.pop("event", "message")), data)
    finally:
        hub.unsubscribe(sub)


@router.get(
    "/stream",
    summary="Server-Sent Events: config_changed, blocklist_changed, keepalive (15 s)",
    responses={200: {"content": {"text/event-stream": {}}}},
)
async def engine_stream(
    _: EngineDep, request: Request, db: DbDep, settings: SettingsDep
) -> StreamingResponse:
    config_version, bl_dns, bl_proxy = await get_versions(db)
    hello = {"config_version": config_version, "blocklist_versions": {"dns": bl_dns, "proxy": bl_proxy}}
    return StreamingResponse(
        sse_events(request, _hub(request), settings, hello),
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no"},
    )


# ------------------------------------------------------------------ d. events


async def _read_events_body(request: Request) -> list[Any]:
    body = await request.body()
    if request.headers.get("content-encoding", "").lower() == "gzip":
        decompressor = zlib.decompressobj(47)  # gzip or zlib
        try:
            body = decompressor.decompress(body, MAX_EVENTS_DECOMPRESSED + 1)
        except zlib.error as exc:
            raise AppError(400, "bad_request", "Invalid gzip body") from exc
        if len(body) > MAX_EVENTS_DECOMPRESSED or decompressor.unconsumed_tail:
            raise AppError(413, "payload_too_large", "Decompressed body exceeds 5 MB")
    if len(body) > MAX_EVENTS_DECOMPRESSED:
        raise AppError(413, "payload_too_large", "Body exceeds 5 MB")
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AppError(422, "validation_error", "Body is not valid JSON") from exc
    events = payload.get("events") if isinstance(payload, dict) else None
    if not isinstance(events, list):
        raise AppError(422, "validation_error", 'Body must be {"events": [...]}')
    if len(events) > MAX_EVENTS_PER_BATCH:
        raise AppError(413, "too_many_events", f"At most {MAX_EVENTS_PER_BATCH} events per batch")
    return events


_EVENT_BATCH_SCHEMA = EventBatch.model_json_schema(ref_template="#/components/schemas/{model}")
# Nested models ($defs) are published under components.schemas by install_openapi_components() so every
# $ref resolves (openapi-typescript and other strict tools reject dangling refs).
EVENT_SCHEMA_COMPONENTS: dict[str, Any] = _EVENT_BATCH_SCHEMA.pop("$defs", {})


def install_openapi_components(app: Any) -> None:
    original = app.openapi

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            schema = original()
            schemas = schema.setdefault("components", {}).setdefault("schemas", {})
            for name, definition in EVENT_SCHEMA_COMPONENTS.items():
                schemas.setdefault(name, definition)
            schemas.setdefault("EventBatch", _EVENT_BATCH_SCHEMA)
        return dict(app.openapi_schema)

    app.openapi = openapi


@router.post(
    "/events",
    response_model=IngestResult,
    summary="Ingest a batch of events (max 5000; gzip allowed; 5 MB decompressed). Idempotent by uuid",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EventBatch"}}},
        }
    },
)
async def engine_events(_: EngineDep, request: Request, db: DbDep) -> IngestResult:
    events = await _read_events_body(request)
    return await ingest_service.ingest(db, events, analyzer=request.app.state.analyzer, hub=_hub(request))


# ------------------------------------------------------------------ e. heartbeat


@router.post("/heartbeat", response_model=HeartbeatAck, summary="Engine liveness + applied state")
async def engine_heartbeat(
    _: EngineDep, body: Heartbeat, request: Request, db: DbDep, settings: SettingsDep
) -> HeartbeatAck:
    peer = request.client.host if request.client else None
    return await engine_service.record_heartbeat(db, body, peer_ip=peer, settings=settings, hub=_hub(request))


# ------------------------------------------------------------------ f. status (UI, session auth)

status_router = APIRouter(prefix="/engine", tags=["engine"])


@status_router.get(
    "/status",
    response_model=EngineStatusOut,
    summary="(UI, viewer session) last heartbeat, online flag and desired-vs-actual drift",
)
async def engine_status(_: UserDep, db: DbDep, settings: SettingsDep) -> EngineStatusOut:
    return await engine_service.build_status(db, settings)


@status_router.post(
    "/host-trial/confirm",
    response_model=EngineStatusOut,
    summary="(UI, admin) keep the host changes the engine applied on trial (else undone at the deadline)",
    responses={409: {"description": "no pending trial with this id, or it already expired"}},
)
async def confirm_host_trial(
    principal: AdminDep,
    body: HostTrialConfirm,
    request: Request,
    db: DbDep,
    ctx: CtxDep,
    settings: SettingsDep,
) -> EngineStatusOut:
    return await engine_service.confirm_trial(
        db, body.id, actor=principal.user, ctx=ctx, settings=settings, hub=_hub(request)
    )
