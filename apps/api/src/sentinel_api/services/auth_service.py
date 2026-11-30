"""Authentication: login with rate limiting, session lifecycle, password change."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core import security
from sentinel_api.core.clock import clock
from sentinel_api.core.config import Settings
from sentinel_api.core.errors import AppError
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.login_attempt import LoginAttempt
from sentinel_api.models.session import UserSession
from sentinel_api.models.user import User
from sentinel_api.services import audit_service
from sentinel_api.services.context import RequestContext

INVALID_CREDENTIALS = "Invalid credentials"
LAST_SEEN_WRITE_INTERVAL = timedelta(seconds=60)
LOGIN_ATTEMPT_RETENTION = timedelta(days=1)


@dataclass(frozen=True)
class Principal:
    """The authenticated caller, resolved from the session cookie."""

    session: UserSession
    user: User


@dataclass(frozen=True)
class LoginResult:
    user: User
    session: UserSession
    token: str  # raw session token: goes into the cookie only, never stored


def idle_expires_at(session: UserSession, settings: Settings) -> datetime:
    return min(session.last_seen_at + timedelta(minutes=settings.session_idle_minutes), session.expires_at)


def _username_key(username: str) -> str:
    return username.strip().lower()[:64]


async def _check_rate_limit(db: AsyncSession, settings: Settings, ip: str, key: str, now: datetime) -> None:
    window = timedelta(minutes=settings.login_window_minutes)
    since = now - window
    checks = (
        (LoginAttempt.username == key, settings.login_max_failures_per_user_ip),
        (None, settings.login_max_failures_per_ip),
    )
    for extra, limit in checks:
        stmt = select(func.count(LoginAttempt.id), func.min(LoginAttempt.created_at)).where(
            LoginAttempt.ip == ip, LoginAttempt.success.is_(False), LoginAttempt.created_at >= since
        )
        if extra is not None:
            stmt = stmt.where(extra)
        count, oldest = (await db.execute(stmt)).one()
        if count >= limit and oldest is not None:
            retry_after = max(1, int((oldest + window - now).total_seconds()) + 1)
            raise AppError(
                429,
                "rate_limited",
                "Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )


async def _revoke_by_token(db: AsyncSession, token: str | None, reason: str, now: datetime) -> None:
    if not token:
        return
    await db.execute(
        update(UserSession)
        .where(UserSession.token_hash == security.hash_token(token), UserSession.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason=reason)
    )


async def login(
    db: AsyncSession,
    settings: Settings,
    *,
    username: str,
    password: str,
    ctx: RequestContext,
    previous_token: str | None = None,
) -> LoginResult:
    now = clock.now()
    ip = ctx.ip or "unknown"
    key = _username_key(username)

    try:
        await _check_rate_limit(db, settings, ip, key, now)
    except AppError:
        audit_service.record(
            db,
            action="auth.login",
            result=AuditResult.DENIED,
            actor=None,
            ctx=ctx,
            details={"username": key, "reason": "rate_limited"},
        )
        await db.commit()
        raise

    user = await db.scalar(select(User).where(User.username == username.strip()))
    if user is None:
        security.burn_verify_time(password)
        verified = security.VerifyResult(valid=False)
    else:
        verified = security.verify_password(password, user.password_hash)

    if user is None or not verified.valid or user.disabled:
        db.add(LoginAttempt(ip=ip, username=key, success=False, created_at=now))
        audit_service.record(
            db,
            action="auth.login",
            result=AuditResult.FAILURE,
            actor=None,
            ctx=ctx,
            target_type="user" if user else None,
            target_id=user.id if user else None,
            details={"username": key},
        )
        await db.commit()
        # One generic message for unknown user, wrong password and disabled account.
        raise AppError(401, "invalid_credentials", INVALID_CREDENTIALS)

    if verified.new_hash:  # legacy bcrypt (or outdated argon2 params) -> argon2id
        user.password_hash = verified.new_hash
    user.last_login_at = now

    # Rotate: a session cookie presented at login is revoked and replaced.
    await _revoke_by_token(db, previous_token, "rotated_on_login", now)

    token = security.new_session_token()
    session = UserSession(
        user_id=user.id,
        token_hash=security.hash_token(token),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_hours),
        ip=ctx.ip,
        user_agent=(ctx.user_agent or "")[:512] or None,
    )
    db.add(session)
    await db.execute(delete(LoginAttempt).where(LoginAttempt.ip == ip, LoginAttempt.username == key))
    await db.execute(delete(LoginAttempt).where(LoginAttempt.created_at < now - LOGIN_ATTEMPT_RETENTION))
    db.add(LoginAttempt(ip=ip, username=key, success=True, created_at=now))
    audit_service.record(
        db,
        action="auth.login",
        result=AuditResult.SUCCESS,
        actor=user,
        ctx=ctx,
        target_type="user",
        target_id=user.id,
        details={"rehashed": bool(verified.new_hash)},
    )
    await db.commit()
    return LoginResult(user=user, session=session, token=token)


async def authenticate(db: AsyncSession, settings: Settings, token: str | None) -> Principal | None:
    """Resolve a session token. Returns None if unknown, revoked, idle/absolutely expired or user disabled."""
    if not token or len(token) > 256:
        return None
    row = (
        await db.execute(
            select(UserSession, User)
            .join(User, User.id == UserSession.user_id)
            .where(UserSession.token_hash == security.hash_token(token))
        )
    ).one_or_none()
    if row is None:
        return None
    session, user = row
    now = clock.now()
    if session.revoked_at is not None or user.disabled:
        return None
    if now >= session.expires_at or now >= idle_expires_at(session, settings):
        return None
    if now - session.last_seen_at >= LAST_SEEN_WRITE_INTERVAL:
        session.last_seen_at = now
        await db.commit()
    return Principal(session=session, user=user)


async def revoke_user_sessions(
    db: AsyncSession, user_id: int, *, reason: str, except_session_id: str | None = None
) -> int:
    stmt = (
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=clock.now(), revoked_reason=reason)
    )
    if except_session_id is not None:
        stmt = stmt.where(UserSession.id != except_session_id)
    result = await db.execute(stmt)
    return int(getattr(result, "rowcount", 0) or 0)


async def logout(db: AsyncSession, principal: Principal, ctx: RequestContext) -> None:
    principal.session.revoked_at = clock.now()
    principal.session.revoked_reason = "logout"
    audit_service.record(
        db,
        action="auth.logout",
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=ctx,
        target_type="session",
        target_id=principal.session.id,
    )
    await db.commit()


async def list_active_sessions(
    db: AsyncSession, settings: Settings, user_id: int, *, limit: int, offset: int
) -> tuple[list[UserSession], int]:
    now = clock.now()
    idle_cutoff = now - timedelta(minutes=settings.session_idle_minutes)
    cond = (
        (UserSession.user_id == user_id)
        & UserSession.revoked_at.is_(None)
        & (UserSession.expires_at > now)
        & (UserSession.last_seen_at > idle_cutoff)
    )
    total = await db.scalar(select(func.count(UserSession.id)).where(cond)) or 0
    items = (
        await db.scalars(
            select(UserSession)
            .where(cond)
            .order_by(UserSession.last_seen_at.desc())
            .limit(limit)
            .offset(offset)
        )
    ).all()
    return list(items), int(total)


async def revoke_own_session(
    db: AsyncSession, principal: Principal, session_id: str, ctx: RequestContext
) -> None:
    target = await db.scalar(
        select(UserSession).where(UserSession.id == session_id, UserSession.user_id == principal.user.id)
    )
    if target is None or target.revoked_at is not None:
        raise AppError(404, "not_found", "Session not found")
    target.revoked_at = clock.now()
    target.revoked_reason = "revoked_by_user"
    audit_service.record(
        db,
        action="auth.session.revoke",
        result=AuditResult.SUCCESS,
        actor=principal.user,
        ctx=ctx,
        target_type="session",
        target_id=session_id,
    )
    await db.commit()


async def change_password(
    db: AsyncSession, principal: Principal, *, current_password: str, new_password: str, ctx: RequestContext
) -> int:
    user = principal.user
    if not security.verify_password(current_password, user.password_hash).valid:
        audit_service.record(
            db,
            action="auth.password.change",
            result=AuditResult.FAILURE,
            actor=user,
            ctx=ctx,
            target_type="user",
            target_id=user.id,
            details={"reason": "wrong_current_password"},
        )
        await db.commit()
        raise AppError(403, "invalid_credentials", "Current password is incorrect")
    try:
        security.validate_password(new_password, username=user.username)
    except security.PolicyError as exc:
        raise AppError(422, "password_policy", str(exc)) from exc
    if security.verify_password(new_password, user.password_hash).valid:
        raise AppError(422, "password_policy", "New password must differ from the current password")

    user.password_hash = security.hash_password(new_password)
    user.password_changed_at = clock.now()
    revoked = await revoke_user_sessions(
        db, user.id, reason="password_changed", except_session_id=principal.session.id
    )
    audit_service.record(
        db,
        action="auth.password.change",
        result=AuditResult.SUCCESS,
        actor=user,
        ctx=ctx,
        target_type="user",
        target_id=user.id,
        details={"sessions_revoked": revoked},
    )
    await db.commit()
    return revoked
