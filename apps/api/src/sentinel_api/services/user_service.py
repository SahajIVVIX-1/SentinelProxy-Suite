"""User administration with self-protection and last-admin rules."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core import security
from sentinel_api.core.clock import clock
from sentinel_api.core.config import Settings
from sentinel_api.core.errors import AppError
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.session import UserSession
from sentinel_api.models.user import Role, User
from sentinel_api.schemas.user import UserAdminOut
from sentinel_api.services import audit_service
from sentinel_api.services.auth_service import Principal, revoke_user_sessions
from sentinel_api.services.context import RequestContext

# Serializes admin-count checks with the change that depends on them (single-process API).
_admin_mutation_lock = asyncio.Lock()


def _policy(exc: security.PolicyError, code: str) -> AppError:
    return AppError(422, code, str(exc))


async def count_active_admins(db: AsyncSession) -> int:
    return int(
        await db.scalar(select(func.count(User.id)).where(User.role == Role.ADMIN, User.disabled.is_(False)))
        or 0
    )


async def list_users(
    db: AsyncSession, *, limit: int, offset: int, role: Role | None = None, q: str | None = None
) -> tuple[list[User], int]:
    conds = []
    if role is not None:
        conds.append(User.role == role)
    if q:
        conds.append(User.username.contains(q, autoescape=True))
    total = await db.scalar(select(func.count(User.id)).where(*conds)) or 0
    items = (await db.scalars(select(User).where(*conds).order_by(User.id).limit(limit).offset(offset))).all()
    return list(items), int(total)


async def get_user(db: AsyncSession, user_id: int) -> User:
    user = await db.get(User, user_id)
    if user is None:
        raise AppError(404, "not_found", "User not found")
    return user


async def create_user(
    db: AsyncSession,
    *,
    actor: User | None,
    username: str,
    password: str,
    role: Role,
    ctx: RequestContext,
) -> User:
    try:
        security.validate_username(username)
    except security.PolicyError as exc:
        raise _policy(exc, "username_policy") from exc
    try:
        security.validate_password(password, username=username)
    except security.PolicyError as exc:
        raise _policy(exc, "password_policy") from exc

    if await db.scalar(select(User.id).where(User.username == username)) is not None:
        raise AppError(409, "username_taken", "Username already exists")

    now = clock.now()
    user = User(
        username=username,
        password_hash=security.hash_password(password),
        role=role,
        disabled=False,
        created_at=now,
        updated_at=now,
        password_changed_at=now,
    )
    db.add(user)
    try:
        await db.flush()
    except IntegrityError as exc:  # concurrent create with the same name
        await db.rollback()
        raise AppError(409, "username_taken", "Username already exists") from exc
    audit_service.record(
        db,
        action="user.create",
        result=AuditResult.SUCCESS,
        actor=actor,
        ctx=ctx,
        target_type="user",
        target_id=user.id,
        details={"username": user.username, "role": role.value},
    )
    await db.commit()
    return user


async def update_user(
    db: AsyncSession,
    principal: Principal,
    user_id: int,
    *,
    role: Role | None,
    disabled: bool | None,
    ctx: RequestContext,
) -> User:
    async with _admin_mutation_lock:
        user = await get_user(db, user_id)
        new_role = role if role is not None else user.role
        new_disabled = disabled if disabled is not None else user.disabled
        changes: dict[str, list[object]] = {}
        if new_role != user.role:
            changes["role"] = [user.role.value, new_role.value]
        if new_disabled != user.disabled:
            changes["disabled"] = [user.disabled, new_disabled]
        if not changes:
            return user

        if user.id == principal.user.id:
            raise AppError(409, "cannot_modify_self", "You cannot change your own role or disable yourself")
        loses_admin = user.is_active_admin and (new_role != Role.ADMIN or new_disabled)
        if loses_admin and await count_active_admins(db) <= 1:
            raise AppError(409, "last_admin", "The last active admin cannot be demoted or disabled")

        user.role = new_role
        user.disabled = new_disabled
        user.updated_at = clock.now()
        revoked = await revoke_user_sessions(db, user.id, reason="role_or_status_changed")
        audit_service.record(
            db,
            action="user.update",
            result=AuditResult.SUCCESS,
            actor=principal.user,
            ctx=ctx,
            target_type="user",
            target_id=user.id,
            details={"changes": changes, "sessions_revoked": revoked},
        )
        await db.commit()
        return user


async def reset_password(
    db: AsyncSession, principal: Principal, user_id: int, *, new_password: str, ctx: RequestContext
) -> int:
    user = await get_user(db, user_id)
    try:
        security.validate_password(new_password, username=user.username)
    except security.PolicyError as exc:
        raise _policy(exc, "password_policy") from exc
    now = clock.now()
    user.password_hash = security.hash_password(new_password)
    user.password_changed_at = now
    user.updated_at = now
    keep = principal.session.id if user.id == principal.user.id else None
    revoked = await revoke_user_sessions(db, user.id, reason="password_reset", except_session_id=keep)
    audit_service.record(
        db,
        action="user.password.reset",
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=ctx,
        target_type="user",
        target_id=user.id,
        details={"sessions_revoked": revoked},
    )
    await db.commit()
    return revoked


async def delete_user(db: AsyncSession, principal: Principal, user_id: int, *, ctx: RequestContext) -> None:
    async with _admin_mutation_lock:
        user = await get_user(db, user_id)
        if user.id == principal.user.id:
            raise AppError(409, "cannot_modify_self", "You cannot delete your own account")
        if user.is_active_admin and await count_active_admins(db) <= 1:
            raise AppError(409, "last_admin", "The last active admin cannot be deleted")
        username = user.username
        await db.delete(user)  # sessions and MAC entries cascade (foreign_keys=ON)
        audit_service.record(
            db,
            action="user.delete",
            result=AuditResult.SUCCESS,
            actor=principal.user,
            ctx=ctx,
            target_type="user",
            target_id=user_id,
            details={"username": username},
        )
        await db.commit()


async def revoke_all_sessions(
    db: AsyncSession, principal: Principal, user_id: int, *, ctx: RequestContext
) -> int:
    user = await get_user(db, user_id)
    keep = principal.session.id if user.id == principal.user.id else None
    revoked = await revoke_user_sessions(db, user.id, reason="revoked_by_admin", except_session_id=keep)
    audit_service.record(
        db,
        action="user.sessions.revoke_all",
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=ctx,
        target_type="user",
        target_id=user.id,
        details={"sessions_revoked": revoked},
    )
    await db.commit()
    return revoked


async def admin_views(db: AsyncSession, settings: Settings, users: Sequence[User]) -> list[UserAdminOut]:
    """UserAdminOut for each user: active (unrevoked, unexpired, not idle) session counts in one query."""
    now = clock.now()
    idle_cutoff = now - timedelta(minutes=settings.session_idle_minutes)
    ids = [u.id for u in users]
    counts: dict[int, int] = {}
    if ids:
        rows = await db.execute(
            select(UserSession.user_id, func.count(UserSession.id))
            .where(
                UserSession.user_id.in_(ids),
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
                UserSession.last_seen_at > idle_cutoff,
            )
            .group_by(UserSession.user_id)
        )
        counts = {int(uid): int(n) for uid, n in rows.all()}
    return [
        UserAdminOut.model_validate(u).model_copy(
            update={
                "active_sessions": counts.get(u.id, 0),
                "legacy_bcrypt": bool(u.password_hash and u.password_hash.startswith("$2")),
            }
        )
        for u in users
    ]
