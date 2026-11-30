"""Audit trail: write events (actor always from the server-side session) and query them."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.models.audit_event import AuditEvent, AuditResult
from sentinel_api.models.user import User
from sentinel_api.services.context import RequestContext


def record(
    db: AsyncSession,
    *,
    action: str,
    result: AuditResult,
    actor: User | None,
    ctx: RequestContext | None,
    target_type: str | None = None,
    target_id: str | int | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Stage an audit event in the current transaction (the caller commits)."""
    event = AuditEvent(
        actor_user_id=actor.id if actor is not None else None,
        actor_username=actor.username if actor is not None else None,
        action=action,
        result=result,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        ip=ctx.ip if ctx else None,
        user_agent=(ctx.user_agent or "")[:512] or None if ctx else None,
        request_id=ctx.request_id if ctx else None,
        details=details,
    )
    db.add(event)
    return event


def _filtered(
    stmt: Select[Any],
    *,
    actor: str | None,
    action: str | None,
    start: datetime | None,
    end: datetime | None,
    result: AuditResult | None,
) -> Select[Any]:
    if actor:
        stmt = stmt.where(AuditEvent.actor_username == actor)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    if start:
        stmt = stmt.where(AuditEvent.timestamp >= start)
    if end:
        stmt = stmt.where(AuditEvent.timestamp <= end)
    if result:
        stmt = stmt.where(AuditEvent.result == result)
    return stmt


async def list_events(
    db: AsyncSession,
    *,
    limit: int,
    offset: int,
    actor: str | None = None,
    action: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    result: AuditResult | None = None,
) -> tuple[list[AuditEvent], int]:
    filters: dict[str, Any] = {"actor": actor, "action": action, "start": start, "end": end, "result": result}
    total = await db.scalar(_filtered(select(func.count(AuditEvent.id)), **filters)) or 0
    stmt = _filtered(select(AuditEvent), **filters).order_by(AuditEvent.id.desc()).limit(limit).offset(offset)
    items = list((await db.scalars(stmt)).all())
    return items, int(total)
