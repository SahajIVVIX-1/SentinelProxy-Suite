"""MAC allowlist: per-user devices allowed to log in to the engine. MACs are validated and normalized."""

from __future__ import annotations

import re

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.errors import AppError
from sentinel_api.models.mac_allowlist import MacAllowlistEntry
from sentinel_api.models.user import User
from sentinel_api.services.context import RequestContext

_MAC_FORMATS = (
    re.compile(r"^[0-9a-f]{2}([:-])[0-9a-f]{2}(\1[0-9a-f]{2}){4}$"),  # aa:bb:.. or aa-bb-..
    re.compile(r"^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$"),  # aabb.ccdd.eeff (Cisco)
    re.compile(r"^[0-9a-f]{12}$"),  # aabbccddeeff
)


class InvalidMacError(ValueError):
    pass


def normalize_mac(raw: str) -> str:
    """Return 'aa:bb:cc:dd:ee:ff'. Rejects malformed, all-zero, broadcast and multicast addresses."""
    value = raw.strip().lower()
    if not any(fmt.fullmatch(value) for fmt in _MAC_FORMATS):
        raise InvalidMacError(
            "MAC must look like aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff or aabbccddeeff"
        )
    hexdigits = re.sub(r"[^0-9a-f]", "", value)
    if hexdigits == "0" * 12:
        raise InvalidMacError("MAC 00:00:00:00:00:00 is not a device address")
    if int(hexdigits[:2], 16) & 0x01:
        raise InvalidMacError("Multicast/broadcast MAC addresses are not device addresses")
    return ":".join(hexdigits[i : i + 2] for i in range(0, 12, 2))


async def list_entries(
    db: AsyncSession, *, limit: int, offset: int, user_id: int | None = None
) -> tuple[list[tuple[MacAllowlistEntry, str]], int]:
    conds = [MacAllowlistEntry.user_id == user_id] if user_id is not None else []
    total = await db.scalar(select(func.count(MacAllowlistEntry.id)).where(*conds)) or 0
    rows = (
        await db.execute(
            select(MacAllowlistEntry, User.username)
            .join(User, User.id == MacAllowlistEntry.user_id)
            .where(*conds)
            .order_by(MacAllowlistEntry.id)
            .limit(limit)
            .offset(offset)
        )
    ).all()
    return [(entry, username) for entry, username in rows], int(total)


async def add_entry(
    db: AsyncSession,
    *,
    actor: User,
    user_id: int,
    mac: str,
    description: str,
    ctx: RequestContext,
) -> tuple[MacAllowlistEntry, str]:
    user = await db.get(User, user_id)
    if user is None:
        raise AppError(404, "not_found", "User not found")
    try:
        normalized = normalize_mac(mac)
    except InvalidMacError as exc:
        raise AppError(422, "invalid_mac", str(exc)) from exc
    exists = await db.scalar(
        select(MacAllowlistEntry.id).where(
            MacAllowlistEntry.user_id == user_id, MacAllowlistEntry.mac == normalized
        )
    )
    if exists is not None:
        raise AppError(409, "mac_exists", "This MAC is already allowed for this user")

    entry = MacAllowlistEntry(
        user_id=user_id, mac=normalized, description=description.strip(), created_by_user_id=actor.id
    )
    db.add(entry)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(409, "mac_exists", "This MAC is already allowed for this user") from exc
    # Bumps config_version: the engine's allowlist access mode reads these MACs.
    from sentinel_api.services.config_service import record_change

    await record_change(
        db,
        action="mac.add",
        actor=actor,
        ctx=ctx,
        target_type="mac_allowlist",
        target_id=entry.id,
        details={"user_id": user_id, "mac": normalized},
    )
    await db.commit()
    return entry, user.username


async def delete_entry(db: AsyncSession, *, actor: User, entry_id: int, ctx: RequestContext) -> None:
    entry = await db.get(MacAllowlistEntry, entry_id)
    if entry is None:
        raise AppError(404, "not_found", "MAC allowlist entry not found")
    details = {"user_id": entry.user_id, "mac": entry.mac}
    await db.delete(entry)
    # Bumps config_version: the engine's allowlist access mode reads these MACs.
    from sentinel_api.services.config_service import record_change

    await record_change(
        db,
        action="mac.delete",
        actor=actor,
        ctx=ctx,
        target_type="mac_allowlist",
        target_id=entry_id,
        details=details,
    )
    await db.commit()
