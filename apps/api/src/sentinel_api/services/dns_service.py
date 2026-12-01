"""DNS upstreams and SafeSearch host rewrites."""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.errors import AppError
from sentinel_api.models.config import DnsUpstream, SafeSearchRewrite
from sentinel_api.models.user import User
from sentinel_api.schemas.config import RewriteCreate, RewriteUpdate, UpstreamCreate, UpstreamUpdate
from sentinel_api.services.config_service import diff, record_change
from sentinel_api.services.context import RequestContext


def _snapshot(obj: object, fields: Sequence[str]) -> dict[str, object]:
    return {f: getattr(obj, f) for f in fields}


_UPSTREAM_FIELDS = ("name", "address", "port", "protocol", "priority", "enabled", "selected")
_REWRITE_FIELDS = ("host", "target", "enabled", "comment")


# ------------------------------------------------------------------ upstreams


async def list_upstreams(db: AsyncSession) -> list[DnsUpstream]:
    """Failover order: lower priority first, then oldest."""
    return list((await db.scalars(select(DnsUpstream).order_by(DnsUpstream.priority, DnsUpstream.id))).all())


async def _get_upstream(db: AsyncSession, upstream_id: int) -> DnsUpstream:
    up = await db.get(DnsUpstream, upstream_id)
    if up is None:
        raise AppError(404, "not_found", "Upstream not found")
    return up


async def _flush_unique(db: AsyncSession, code: str, message: str) -> None:
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(409, code, message) from exc


async def create_upstream(
    db: AsyncSession, data: UpstreamCreate, *, actor: User, ctx: RequestContext
) -> DnsUpstream:
    up = DnsUpstream(**data.model_dump(), created_at=clock.now(), updated_at=clock.now())
    db.add(up)
    await _flush_unique(db, "upstream_exists", "An upstream with this address, port and protocol exists")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.dns.upstream.create",
        target_type="dns_upstream",
        target_id=up.id,
        details=data.model_dump(mode="json"),
    )
    await db.commit()
    return up


async def update_upstream(
    db: AsyncSession, upstream_id: int, data: UpstreamUpdate, *, actor: User, ctx: RequestContext
) -> DnsUpstream:
    up = await _get_upstream(db, upstream_id)
    before = _snapshot(up, _UPSTREAM_FIELDS)
    for key, value in data.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(up, key, value)
    changes = diff(before, _snapshot(up, _UPSTREAM_FIELDS))
    if not changes:
        return up
    up.updated_at = clock.now()
    await _flush_unique(db, "upstream_exists", "An upstream with this address, port and protocol exists")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.dns.upstream.update",
        target_type="dns_upstream",
        target_id=up.id,
        details={"changes": {k: [str(a), str(b)] for k, (a, b) in changes.items()}},
    )
    await db.commit()
    return up


async def delete_upstream(db: AsyncSession, upstream_id: int, *, actor: User, ctx: RequestContext) -> None:
    up = await _get_upstream(db, upstream_id)
    details = {"name": up.name, "address": up.address, "port": up.port}
    await db.delete(up)
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.dns.upstream.delete",
        target_type="dns_upstream",
        target_id=upstream_id,
        details=details,
    )
    await db.commit()


# ------------------------------------------------------------------ SafeSearch rewrites


async def list_rewrites(db: AsyncSession) -> list[SafeSearchRewrite]:
    return list(
        (
            await db.scalars(
                select(SafeSearchRewrite).order_by(SafeSearchRewrite.target, SafeSearchRewrite.host)
            )
        ).all()
    )


async def _get_rewrite(db: AsyncSession, rewrite_id: int) -> SafeSearchRewrite:
    rw = await db.get(SafeSearchRewrite, rewrite_id)
    if rw is None:
        raise AppError(404, "not_found", "Rewrite not found")
    return rw


async def create_rewrite(
    db: AsyncSession, data: RewriteCreate, *, actor: User, ctx: RequestContext
) -> SafeSearchRewrite:
    if data.host == data.target:
        raise AppError(422, "validation_error", "host and target must differ")
    rw = SafeSearchRewrite(**data.model_dump(), builtin=False)
    db.add(rw)
    await _flush_unique(db, "rewrite_exists", "A rewrite for this host exists")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.safesearch.rewrite.create",
        target_type="safesearch_rewrite",
        target_id=rw.id,
        details=data.model_dump(mode="json"),
    )
    await db.commit()
    return rw


async def update_rewrite(
    db: AsyncSession, rewrite_id: int, data: RewriteUpdate, *, actor: User, ctx: RequestContext
) -> SafeSearchRewrite:
    rw = await _get_rewrite(db, rewrite_id)
    before = _snapshot(rw, _REWRITE_FIELDS)
    for key, value in data.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(rw, key, value)
    if rw.host == rw.target:
        await db.rollback()
        raise AppError(422, "validation_error", "host and target must differ")
    changes = diff(before, _snapshot(rw, _REWRITE_FIELDS))
    if not changes:
        return rw
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.safesearch.rewrite.update",
        target_type="safesearch_rewrite",
        target_id=rw.id,
        details={"changes": changes},
    )
    await db.commit()
    return rw


async def delete_rewrite(db: AsyncSession, rewrite_id: int, *, actor: User, ctx: RequestContext) -> None:
    rw = await _get_rewrite(db, rewrite_id)
    if rw.builtin:
        raise AppError(409, "builtin", "Built-in rewrites cannot be deleted; disable them instead")
    details = {"host": rw.host, "target": rw.target}
    await db.delete(rw)
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.safesearch.rewrite.delete",
        target_type="safesearch_rewrite",
        target_id=rewrite_id,
        details=details,
    )
    await db.commit()
