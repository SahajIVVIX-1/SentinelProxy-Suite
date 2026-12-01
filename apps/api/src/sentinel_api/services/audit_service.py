"""Audit trail: write events (actor always from the server-side session) and query them."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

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
    target: str | None = None,
) -> Select[Any]:
    if actor:
        stmt = stmt.where(AuditEvent.actor_username == actor)
    if action:
        # "config.*" matches every config action; otherwise exact.
        if action.endswith("*"):
            prefix = action[:-1].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            stmt = stmt.where(AuditEvent.action.like(f"{prefix}%", escape="\\"))
        else:
            stmt = stmt.where(AuditEvent.action == action)
    if target:
        # "user:5" matches type + id; otherwise either field exactly.
        kind, sep, ident = target.partition(":")
        if sep:
            stmt = stmt.where(AuditEvent.target_type == kind, AuditEvent.target_id == ident)
        else:
            stmt = stmt.where((AuditEvent.target_type == target) | (AuditEvent.target_id == target))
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
    target: str | None = None,
) -> tuple[list[AuditEvent], int]:
    filters: dict[str, Any] = {
        "actor": actor,
        "action": action,
        "start": start,
        "end": end,
        "result": result,
        "target": target,
    }
    total = await db.scalar(_filtered(select(func.count(AuditEvent.id)), **filters)) or 0
    stmt = _filtered(select(AuditEvent), **filters).order_by(AuditEvent.id.desc()).limit(limit).offset(offset)
    items = list((await db.scalars(stmt)).all())
    return items, int(total)


EXPORT_COLUMNS = (
    "id",
    "timestamp",
    "actor_username",
    "action",
    "result",
    "target_type",
    "target_id",
    "ip",
    "user_agent",
    "request_id",
    "details",
)
MAX_EXPORT_EVENTS = 100_000


async def export_events(
    sessionmaker: async_sessionmaker[AsyncSession], fmt: str, filters: dict[str, Any]
) -> AsyncIterator[bytes]:
    """CSV / NDJSON of the filtered events, newest first, at most MAX_EXPORT_EVENTS (own session)."""
    if fmt == "csv":
        buf = io.StringIO()
        csv.writer(buf).writerow(EXPORT_COLUMNS)
        yield buf.getvalue().encode()
    sent = 0
    before: int | None = None
    async with sessionmaker() as db:
        while sent < MAX_EXPORT_EVENTS:
            stmt = _filtered(select(AuditEvent), **filters)
            if before is not None:
                stmt = stmt.where(AuditEvent.id < before)
            rows = list((await db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(2000))).all())
            if not rows:
                break
            before = rows[-1].id
            sent += len(rows)
            out = io.StringIO()
            writer = csv.writer(out) if fmt == "csv" else None
            for row in rows:
                record = {c: getattr(row, c) for c in EXPORT_COLUMNS}
                record["timestamp"] = row.timestamp.isoformat()
                record["result"] = row.result.value
                if writer is not None:
                    record["details"] = json.dumps(row.details, separators=(",", ":")) if row.details else ""
                    writer.writerow([record[c] for c in EXPORT_COLUMNS])
                else:
                    out.write(json.dumps(record, separators=(",", ":"), default=str) + "\n")
            yield out.getvalue().encode()
