from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from sentinel_api.api.deps import AdminDep, DbDep
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.schemas.audit import AuditEventOut
from sentinel_api.schemas.common import Page, PageParams, page_params
from sentinel_api.services import audit_service

router = APIRouter(prefix="/audit", tags=["audit (admin)"])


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
    actor: Annotated[str | None, Query(max_length=32, description="Actor username (exact)")] = None,
    action: Annotated[str | None, Query(max_length=64)] = None,
    from_: Annotated[datetime | None, Query(alias="from", description="ISO 8601, inclusive")] = None,
    to: Annotated[datetime | None, Query(description="ISO 8601, inclusive")] = None,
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
    )
    return Page(
        items=[AuditEventOut.model_validate(e) for e in items],
        total=total,
        limit=page.limit,
        offset=page.offset,
    )
