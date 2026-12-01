"""Logs, statistics and self-audit (session auth). Viewers read; export and self-audit are admin-only."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.api.deps import AdminDep, CtxDep, DbDep, SettingsDep, UserDep
from sentinel_api.core.errors import AppError
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.events import CertEvent, DnsQuery, EngineLog, ProxyRequest
from sentinel_api.schemas.engine import (
    CertEventOut,
    ClientList,
    DnsQueryOut,
    EngineLogOut,
    LogPage,
    ProxyRequestOut,
    SelfAuditReport,
    StatsOverview,
)
from sentinel_api.services import audit_service, logs_service, self_audit_service, stats_service
from sentinel_api.services.logs_service import LogFilters

RangeParam = Annotated[Literal["1h", "24h", "7d", "30d"], Query(alias="range")]


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _filters(
    from_: datetime | None,
    to: datetime | None,
    client_ip: str | None = None,
    client_mac: str | None = None,
    domain: str | None = None,
    action: str | None = None,
    kind: str | None = None,
    reason: str | None = None,
) -> LogFilters:
    if client_ip:
        try:
            client_ip = str(ipaddress.ip_address(client_ip))
        except ValueError as exc:
            raise AppError(422, "validation_error", "client_ip must be an IP address") from exc
    return LogFilters(
        start=_utc(from_),
        end=_utc(to),
        client_ip=client_ip,
        client_mac=client_mac,
        domain=domain,
        action=action,
        kind=kind,
        reason=reason,
    )


From = Annotated[datetime | None, Query(alias="from", description="ISO 8601 (UTC if no offset)")]
To = Annotated[datetime | None, Query(description="ISO 8601 (UTC if no offset)")]
Limit = Annotated[int, Query(ge=1, description="Page size, capped at 500")]
Cursor = Annotated[str | None, Query(max_length=200)]
Str64 = Annotated[str | None, Query(max_length=64)]
Str253 = Annotated[str | None, Query(max_length=253)]

logs_router = APIRouter(prefix="/logs", tags=["logs"])


@logs_router.get(
    "/dns", response_model=LogPage[DnsQueryOut], summary="DNS queries, newest first (cursor paging)"
)
async def dns_logs(
    _: UserDep,
    db: DbDep,
    from_: From = None,
    to: To = None,
    client_ip: Str64 = None,
    client_mac: Str64 = None,
    domain: Str253 = None,
    action: Str64 = None,
    qtype: Str64 = None,
    reason: Str64 = None,
    cursor: Cursor = None,
    limit: Limit = 50,
) -> LogPage[DnsQueryOut]:
    rows, nxt = await logs_service.query(
        db,
        DnsQuery,
        _filters(from_, to, client_ip, client_mac, domain, action, qtype, reason),
        limit=limit,
        cursor=cursor,
    )
    return LogPage(
        items=[DnsQueryOut.model_validate(r) for r in rows], next_cursor=nxt, limit=min(limit, 500)
    )


@logs_router.get("/proxy", response_model=LogPage[ProxyRequestOut])
async def proxy_logs(
    _: UserDep,
    db: DbDep,
    from_: From = None,
    to: To = None,
    client_ip: Str64 = None,
    client_mac: Str64 = None,
    domain: Str253 = None,
    action: Str64 = None,
    method: Str64 = None,
    reason: Str64 = None,
    cursor: Cursor = None,
    limit: Limit = 50,
) -> LogPage[ProxyRequestOut]:
    rows, nxt = await logs_service.query(
        db,
        ProxyRequest,
        _filters(from_, to, client_ip, client_mac, domain, action, method, reason),
        limit=limit,
        cursor=cursor,
    )
    return LogPage(
        items=[ProxyRequestOut.model_validate(r) for r in rows], next_cursor=nxt, limit=min(limit, 500)
    )


@logs_router.get(
    "/certs", response_model=LogPage[CertEventOut], summary="Leaf certificates issued by the engine"
)
async def cert_logs(
    _: UserDep,
    db: DbDep,
    from_: From = None,
    to: To = None,
    domain: Str253 = None,
    cursor: Cursor = None,
    limit: Limit = 50,
) -> LogPage[CertEventOut]:
    rows, nxt = await logs_service.query(
        db, CertEvent, _filters(from_, to, domain=domain), limit=limit, cursor=cursor
    )
    return LogPage(
        items=[CertEventOut.model_validate(r) for r in rows], next_cursor=nxt, limit=min(limit, 500)
    )


@logs_router.get("/engine", response_model=LogPage[EngineLogOut], summary="Engine warnings/errors")
async def engine_logs(
    _: UserDep,
    db: DbDep,
    from_: From = None,
    to: To = None,
    level: Str64 = None,
    component: Str64 = None,
    q: Annotated[str | None, Query(max_length=200, description="Message contains")] = None,
    cursor: Cursor = None,
    limit: Limit = 50,
) -> LogPage[EngineLogOut]:
    rows, nxt = await logs_service.query(
        db, EngineLog, _filters(from_, to, domain=q, kind=level, reason=component), limit=limit, cursor=cursor
    )
    return LogPage(
        items=[EngineLogOut.model_validate(r) for r in rows], next_cursor=nxt, limit=min(limit, 500)
    )


@logs_router.get(
    "/export",
    summary="(admin) Streamed CSV / NDJSON export, same filters as /logs/dns|proxy; max 1M rows; audited",
    responses={200: {"content": {"text/csv": {}, "application/x-ndjson": {}}}},
)
async def export_logs(
    principal: AdminDep,
    db: DbDep,
    ctx: CtxDep,
    request: Request,
    kind: Annotated[Literal["dns", "proxy"], Query()],
    format_: Annotated[Literal["csv", "ndjson"], Query(alias="format")] = "csv",
    from_: From = None,
    to: To = None,
    client_ip: Str64 = None,
    client_mac: Str64 = None,
    domain: Str253 = None,
    action: Str64 = None,
    qtype: Annotated[str | None, Query(max_length=64, description="DNS only")] = None,
    method: Annotated[str | None, Query(max_length=64, description="Proxy only")] = None,
    reason: Str64 = None,
) -> StreamingResponse:
    filters = _filters(
        from_, to, client_ip, client_mac, domain, action, qtype if kind == "dns" else method, reason
    )
    applied = {
        k: v
        for k, v in {
            "client_ip": filters.client_ip,
            "client_mac": client_mac,
            "domain": domain,
            "action": action,
            "qtype" if kind == "dns" else "method": filters.kind,
            "reason": reason,
        }.items()
        if v
    }
    audit_service.record(
        db,
        action="logs.export",
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=ctx,
        target_type="logs",
        target_id=kind,
        details={
            "kind": kind,
            "format": format_,
            "from": from_.isoformat() if from_ else None,
            "to": to.isoformat() if to else None,
            "filters": applied,
            "max_rows": logs_service.MAX_EXPORT_ROWS,
        },
    )
    await db.commit()
    maker: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    media = "text/csv; charset=utf-8" if format_ == "csv" else "application/x-ndjson"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return StreamingResponse(
        logs_service.export_rows(maker, kind, format_, filters),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="sentinel-{kind}-{stamp}.{format_}"'},
    )


stats_router = APIRouter(prefix="/stats", tags=["stats"])


@stats_router.get("/overview", response_model=StatsOverview, response_model_by_alias=True)
async def stats_overview(_: UserDep, db: DbDep, range_: RangeParam = "24h") -> StatsOverview:
    return await stats_service.overview(db, range_)


@stats_router.get("/clients", response_model=ClientList, summary="Per-client DNS activity in the range")
async def stats_clients(
    _: UserDep, db: DbDep, range_: RangeParam = "24h", limit: Annotated[int, Query(ge=1, le=500)] = 500
) -> ClientList:
    return await stats_service.clients(db, range_, limit=limit)


@stats_router.get("/clients/{client_ip}", response_model=StatsOverview, response_model_by_alias=True)
async def stats_client(client_ip: str, _: UserDep, db: DbDep, range_: RangeParam = "24h") -> StatsOverview:
    try:
        normalized = str(ipaddress.ip_address(client_ip))
    except ValueError as exc:
        raise AppError(422, "validation_error", "client_ip must be an IP address") from exc
    return await stats_service.overview(db, range_, client_ip=normalized)


self_audit_router = APIRouter(prefix="/system", tags=["system"])


@self_audit_router.get(
    "/self-audit", response_model=SelfAuditReport, summary="(admin) Security + health checks"
)
async def self_audit(_: AdminDep, db: DbDep, settings: SettingsDep) -> SelfAuditReport:
    return await self_audit_service.run(db, settings)
