from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.models.audit_event import AuditEvent


async def version(client: Any) -> int:
    res = await client.get("/api/v1/config/version")
    assert res.status_code == 200, res.text
    return int(res.json()["version"])


async def last_event(db: AsyncSession, action: str) -> AuditEvent:
    event = await db.scalar(
        select(AuditEvent)
        .where(AuditEvent.action == action)
        .order_by(AuditEvent.id.desc())
        .execution_options(populate_existing=True)
    )
    assert event is not None, f"no audit event {action}"
    return event


async def count_events(db: AsyncSession, action: str) -> int:
    return len((await db.scalars(select(AuditEvent.id).where(AuditEvent.action == action))).all())
