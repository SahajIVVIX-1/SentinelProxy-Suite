"""Adaptive blocking suggestions: list, accept (-> custom blocklist entry), dismiss (-> ignored)."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.errors import AppError
from sentinel_api.models.config import AdaptiveSuggestion, AppliesTo, SuggestionStatus
from sentinel_api.models.user import User
from sentinel_api.schemas.config import EntriesAdd
from sentinel_api.services import blocklist_service
from sentinel_api.services.config_service import record_change
from sentinel_api.services.context import RequestContext


async def list_suggestions(
    db: AsyncSession, *, limit: int, offset: int, status: SuggestionStatus | None = None
) -> tuple[list[AdaptiveSuggestion], int]:
    conds = [AdaptiveSuggestion.status == status] if status is not None else []
    total = await db.scalar(select(func.count(AdaptiveSuggestion.id)).where(*conds)) or 0
    items = (
        await db.scalars(
            select(AdaptiveSuggestion)
            .where(*conds)
            .order_by(AdaptiveSuggestion.score.desc(), AdaptiveSuggestion.last_seen.desc())
            .limit(limit)
            .offset(offset)
        )
    ).all()
    return list(items), int(total)


async def ignored_domains(db: AsyncSession) -> list[str]:
    return list(
        (
            await db.scalars(
                select(AdaptiveSuggestion.domain)
                .where(AdaptiveSuggestion.status == SuggestionStatus.DISMISSED)
                .order_by(AdaptiveSuggestion.domain)
            )
        ).all()
    )


async def _pending(db: AsyncSession, suggestion_id: int) -> AdaptiveSuggestion:
    suggestion = await db.get(AdaptiveSuggestion, suggestion_id)
    if suggestion is None:
        raise AppError(404, "not_found", "Suggestion not found")
    if suggestion.status is not SuggestionStatus.PENDING:
        raise AppError(409, "already_decided", f"Suggestion is already {suggestion.status.value}")
    return suggestion


async def accept(
    db: AsyncSession, suggestion_id: int, applies_to: AppliesTo, *, actor: User, ctx: RequestContext
) -> AdaptiveSuggestion:
    suggestion = await _pending(db, suggestion_id)
    domain = suggestion.domain
    # Stage the entry without its own audit/version bump: accepting is ONE change.
    result = await blocklist_service.add_custom_entries(
        db,
        EntriesAdd(domains=[domain], applies_to=applies_to, comment="adaptive suggestion"),
        actor=actor,
        ctx=ctx,
        audit=False,
        commit=False,
    )
    suggestion.status, suggestion.decided_at, suggestion.decided_by_user_id = (
        SuggestionStatus.ACCEPTED,
        clock.now(),
        actor.id,
    )
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.adaptive.accept",
        target_type="adaptive_suggestion",
        target_id=suggestion_id,
        details={"domain": domain, "applies_to": applies_to.value, "entry_added": bool(result.added)},
    )
    await db.commit()
    return suggestion


async def dismiss(
    db: AsyncSession, suggestion_id: int, *, actor: User, ctx: RequestContext
) -> AdaptiveSuggestion:
    suggestion = await _pending(db, suggestion_id)
    suggestion.status, suggestion.decided_at, suggestion.decided_by_user_id = (
        SuggestionStatus.DISMISSED,
        clock.now(),
        actor.id,
    )
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.adaptive.dismiss",
        target_type="adaptive_suggestion",
        target_id=suggestion_id,
        details={"domain": suggestion.domain},
    )
    await db.commit()
    return suggestion
