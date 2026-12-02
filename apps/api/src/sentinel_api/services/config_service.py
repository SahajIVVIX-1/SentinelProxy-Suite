"""Config versioning, singleton settings documents, and the shared 'record a change' rule.

Every configuration change goes through `record_change`, which (1) writes an audit event with the
actor from the session and (2) bumps the global monotonic config_version exactly once. Callers stage
their changes, call `record_change`, then commit: all of it lands in a single transaction.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final

from pydantic import BaseModel, ValidationError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.errors import AppError
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.config import ConfigMeta, SettingsDocument
from sentinel_api.models.user import User
from sentinel_api.schemas.config import (
    AdaptiveSettings,
    BlockResponse,
    DnsSettings,
    GatewaySettings,
    ProxySettings,
    SafeSearchSettings,
    SystemSettings,
)
from sentinel_api.services import audit_service
from sentinel_api.services.context import RequestContext

SETTINGS_MODELS: Final[dict[str, type[BaseModel]]] = {
    "dns": DnsSettings,
    "safesearch": SafeSearchSettings,
    "proxy": ProxySettings,
    "gateway": GatewaySettings,
    "adaptive": AdaptiveSettings,
    "system": SystemSettings,
}


async def get_version(db: AsyncSession) -> tuple[int, datetime]:
    meta = await db.get(ConfigMeta, 1)
    if meta is None:  # pragma: no cover - seeded by migration 0002 / ensure_meta
        return 0, clock.now()
    return meta.version, meta.updated_at


async def ensure_meta(db: AsyncSession) -> None:
    """Create the config_meta row if missing (tests build schemas with create_all, not Alembic)."""
    if await db.get(ConfigMeta, 1) is None:
        db.add(ConfigMeta(id=1, version=0, updated_at=clock.now()))  # first bump -> 1
        await db.flush()


async def bump_version(db: AsyncSession) -> None:
    """Atomic increment inside the caller's transaction (SQLite serializes writers)."""
    await ensure_meta(db)
    await db.execute(
        update(ConfigMeta)
        .where(ConfigMeta.id == 1)
        .values(version=ConfigMeta.version + 1, updated_at=clock.now())
    )


BLOCKLIST_TARGETS: Final = ("dns", "proxy")


def targets_for(applies_to: str) -> set[str]:
    """Which exports an entry with this applies_to appears in."""
    return {"dns", "proxy"} if applies_to == "both" else {applies_to}


async def bump_blocklist(db: AsyncSession, targets: set[str]) -> None:
    """Bump the per-target blocklist version(s) inside the caller's transaction."""
    await ensure_meta(db)
    values: dict[str, Any] = {}
    if "dns" in targets:
        values["blocklist_version_dns"] = ConfigMeta.blocklist_version_dns + 1
    if "proxy" in targets:
        values["blocklist_version_proxy"] = ConfigMeta.blocklist_version_proxy + 1
    if values:
        await db.execute(update(ConfigMeta).where(ConfigMeta.id == 1).values(**values))


async def get_versions(db: AsyncSession) -> tuple[int, int, int]:
    """(config_version, blocklist_version_dns, blocklist_version_proxy)."""
    meta = await db.get(ConfigMeta, 1, populate_existing=True)
    if meta is None:
        return 0, 0, 0
    return meta.version, meta.blocklist_version_dns, meta.blocklist_version_proxy


async def record_change(
    db: AsyncSession,
    *,
    actor: User | None,
    ctx: RequestContext | None,
    action: str,
    target_type: str,
    target_id: str | int | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    audit_service.record(
        db,
        action=action,
        result=AuditResult.SUCCESS,
        actor=actor,
        ctx=ctx,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )
    await bump_version(db)


def diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[Any]]:
    return {k: [before.get(k), v] for k, v in after.items() if before.get(k) != v}


async def get_settings[M: BaseModel](db: AsyncSession, key: str, model: type[M]) -> M:
    row = await db.get(SettingsDocument, key)
    if row is None:
        return model()
    return model.model_validate(row.value)


BLOCK_PAGE_NEEDS_STANDARD_PORTS: Final = (
    "The block page only works when the dashboard gateway also listens on the standard ports 80/443 "
    "(System -> Dashboard gateway -> use standard ports): browsers sent to a blocked name only connect to "
    "80/443. Turn that on first, or use null_ip / nxdomain."
)


async def _cross_check(db: AsyncSession, key: str, updated: BaseModel) -> None:
    """Rules that span settings documents (each document validates itself in its model)."""
    if key == "dns" and isinstance(updated, DnsSettings):
        block_page = updated.block_response == BlockResponse.BLOCK_PAGE
        gateway = await get_settings(db, "gateway", GatewaySettings)
        standard = gateway.use_standard_ports
        field = "block_response"
    elif key == "gateway" and isinstance(updated, GatewaySettings):
        dns = await get_settings(db, "dns", DnsSettings)
        block_page = dns.block_response == BlockResponse.BLOCK_PAGE
        standard = updated.use_standard_ports
        field = "use_standard_ports"
    else:
        return
    if block_page and not standard:
        raise AppError(
            422,
            "validation_error",
            "Invalid settings",
            [{"loc": ["body", field], "msg": BLOCK_PAGE_NEEDS_STANDARD_PORTS, "type": "block_page_ports"}],
        )


async def update_settings[M: BaseModel](
    db: AsyncSession,
    key: str,
    model: type[M],
    patch: BaseModel,
    *,
    actor: User,
    ctx: RequestContext,
) -> M:
    """Merge a partial update into the stored document, re-validate the whole document, persist.
    A patch that changes nothing is a no-op (no audit event, no version bump)."""
    current = await get_settings(db, key, model)
    before = current.model_dump(mode="json")
    merged = {**before, **patch.model_dump(mode="json", exclude_unset=True)}
    try:
        updated = model.model_validate(merged)
    except ValidationError as exc:
        raise AppError(
            422,
            "validation_error",
            "Invalid settings",
            [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()],
        ) from exc
    after = updated.model_dump(mode="json")
    changes = diff(before, after)
    if not changes:
        return current
    await _cross_check(db, key, updated)

    row = await db.get(SettingsDocument, key)
    if row is None:
        db.add(SettingsDocument(key=key, value=after, updated_at=clock.now(), updated_by_user_id=actor.id))
    else:
        row.value = after
        row.updated_at = clock.now()
        row.updated_by_user_id = actor.id
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action=f"config.{key}.update",
        target_type="settings",
        target_id=key,
        details={"changes": changes},
    )
    await db.commit()
    return updated


async def settings_documents(db: AsyncSession) -> dict[str, BaseModel]:
    rows = {r.key: r.value for r in (await db.scalars(select(SettingsDocument))).all()}
    return {
        key: model.model_validate(rows[key]) if key in rows else model()
        for key, model in SETTINGS_MODELS.items()
    }
