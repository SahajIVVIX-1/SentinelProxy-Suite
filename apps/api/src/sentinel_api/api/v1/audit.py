from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.api.deps import AdminDep, CtxDep, DbDep
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.schemas.audit import AuditEventOut
from sentinel_api.schemas.common import Page, PageParams, page_params
from sentinel_api.services import audit_service

router = APIRouter(prefix="/audit", tags=["audit (admin)"])

ActorQ = Annotated[str | None, Query(max_length=32, description="Actor username (exact)")]
ActionQ = Annotated[
    str | None, Query(max_length=64, description="Exact action, or a prefix ending in * (config.*)")
]
TargetQ = Annotated[
    str | None, Query(max_length=128, description="target_type or target_id; 'type:id' matches both")
]
FromQ = Annotated[datetime | None, Query(alias="from", description="ISO 8601, inclusive")]
ToQ = Annotated[datetime | None, Query(description="ISO 8601, inclusive")]


def _as_utc(value: datetime | None) -> datetime | None:
    """Query datetimes without an offset are interpreted as UTC."""
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@router.get("/events", response_model=Page[AuditEventOut], summary="Audit events, newest first")
async def list_events(
    _: AdminDep,
    db: DbDep,
    page: Annotated[PageParams, Depends(page_params)],
    actor: ActorQ = None,
    action: ActionQ = None,
    target: TargetQ = None,
    from_: FromQ = None,
    to: ToQ = None,
    result: AuditResult | None = None,
) -> Page[AuditEventOut]:
    items, total = await audit_service.list_events(
        db,
        limit=page.limit,
        offset=page.offset,
        actor=actor,
        action=action,
        start=_as_utc(from_),
        end=_as_utc(to),
        result=result,
        target=target,
    )
    return Page(
        items=[AuditEventOut.model_validate(e) for e in items],
        total=total,
        limit=page.limit,
        offset=page.offset,
    )


@router.get(
    "/events/export",
    summary="Export the filtered audit events (CSV / NDJSON, newest first, max 100,000); audited",
    responses={200: {"content": {"text/csv": {}, "application/x-ndjson": {}}}},
)
async def export_events(
    principal: AdminDep,
    db: DbDep,
    ctx: CtxDep,
    request: Request,
    format_: Annotated[Literal["csv", "ndjson"], Query(alias="format")] = "csv",
    actor: ActorQ = None,
    action: ActionQ = None,
    target: TargetQ = None,
    from_: FromQ = None,
    to: ToQ = None,
    result: AuditResult | None = None,
) -> StreamingResponse:
    filters = {
        "actor": actor,
        "action": action,
        "start": _as_utc(from_),
        "end": _as_utc(to),
        "result": result,
        "target": target,
    }
    audit_service.record(
        db,
        action="audit.export",
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=ctx,
        target_type="audit",
        details={"format": format_, "filters": {k: str(v) for k, v in filters.items() if v}},
    )
    await db.commit()
    maker: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return StreamingResponse(
        audit_service.export_events(maker, format_, filters),
        media_type="text/csv; charset=utf-8" if format_ == "csv" else "application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="sentinel-audit-{stamp}.{format_}"'},
    )
