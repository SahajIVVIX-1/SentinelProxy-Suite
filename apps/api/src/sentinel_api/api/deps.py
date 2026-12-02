"""FastAPI dependencies: settings, DB session, client IP, authentication, CSRF, roles."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.core import security
from sentinel_api.core.config import Settings
from sentinel_api.core.errors import AppError
from sentinel_api.core.net import forwarded_https, resolve_client_ip
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.user import Role
from sentinel_api.services import audit_service, auth_service
from sentinel_api.services.auth_service import Principal
from sentinel_api.services.context import RequestContext

SESSION_COOKIE = "sp_session"
CSRF_COOKIE = "sp_csrf"
CSRF_HEADER = "X-CSRF-Token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    maker: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    async with maker() as session:
        yield session


SettingsDep = Annotated[Settings, Depends(get_settings)]
DbDep = Annotated[AsyncSession, Depends(get_db)]


def client_ip(request: Request, settings: SettingsDep) -> str:
    """request.client.host; X-Forwarded-For only when the direct peer is in TRUSTED_PROXIES."""
    peer = request.client.host if request.client else None
    return resolve_client_ip(peer, request.headers.get("x-forwarded-for"), settings.trusted_proxy_networks)


def request_context(request: Request, ip: Annotated[str, Depends(client_ip)]) -> RequestContext:
    state = request.scope.get("state", {})
    return RequestContext(
        ip=ip,
        user_agent=(request.headers.get("user-agent") or "")[:512] or None,
        request_id=state.get("request_id"),
    )


CtxDep = Annotated[RequestContext, Depends(request_context)]


async def get_current_session(request: Request, db: DbDep, settings: SettingsDep) -> Principal | None:
    return await auth_service.authenticate(db, settings, request.cookies.get(SESSION_COOKIE))


def csrf_protect(request: Request, principal: Principal, settings: Settings) -> None:
    """Double-submit check bound to the session: header == cookie == HMAC(secret, session hash)."""
    if request.method not in UNSAFE_METHODS:
        return
    expected = security.csrf_token_for(
        principal.session.token_hash, settings.session_secret.get_secret_value()
    )
    header = request.headers.get(CSRF_HEADER)
    cookie = request.cookies.get(CSRF_COOKIE)
    if not (
        security.constant_time_equals(header, expected) and security.constant_time_equals(cookie, expected)
    ):
        raise AppError(403, "csrf_failed", f"Missing or invalid {CSRF_HEADER} header")


async def require_user(
    request: Request,
    settings: SettingsDep,
    principal: Annotated[Principal | None, Depends(get_current_session)],
) -> Principal:
    if principal is None:
        raise AppError(401, "unauthenticated", "Authentication required")
    csrf_protect(request, principal, settings)
    return principal


async def require_admin(
    principal: Annotated[Principal, Depends(require_user)], db: DbDep, ctx: CtxDep, request: Request
) -> Principal:
    if principal.user.role != Role.ADMIN:
        audit_service.record(
            db,
            action="access.denied",
            result=AuditResult.DENIED,
            actor=principal.user,
            ctx=ctx,
            details={"method": request.method, "path": request.url.path, "required_role": "admin"},
        )
        await db.commit()
        raise AppError(403, "forbidden", "Admin role required")
    return principal


UserDep = Annotated[Principal, Depends(require_user)]
AdminDep = Annotated[Principal, Depends(require_admin)]


# ---------------------------------------------------------------- cookies


def cookies_secure(request: Request, settings: Settings) -> bool:
    """Secure flag for cookies: COOKIE_SECURE, or HTTPS as reported by a trusted proxy (the gateway)."""
    if settings.cookie_secure:
        return True
    peer = request.client.host if request.client else None
    return forwarded_https(peer, request.headers.get("x-forwarded-proto"), settings.trusted_proxy_networks)


def set_session_cookies(request: Request, response: Response, settings: Settings, token: str) -> str:
    csrf = security.csrf_token_for(security.hash_token(token), settings.session_secret.get_secret_value())
    max_age = settings.session_absolute_hours * 3600
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max_age,
        path="/",
        httponly=True,
        samesite="strict",
        secure=cookies_secure(request, settings),
    )
    set_csrf_cookie(request, response, settings, csrf, max_age=max_age)
    return csrf


def set_csrf_cookie(
    request: Request, response: Response, settings: Settings, csrf: str, *, max_age: int
) -> None:
    response.set_cookie(
        CSRF_COOKIE,
        csrf,
        max_age=max_age,
        path="/",
        httponly=False,
        samesite="strict",
        secure=cookies_secure(request, settings),
    )


def clear_session_cookies(request: Request, response: Response, settings: Settings) -> None:
    secure = cookies_secure(request, settings)
    for name, httponly in ((SESSION_COOKIE, True), (CSRF_COOKIE, False)):
        response.delete_cookie(name, path="/", httponly=httponly, samesite="strict", secure=secure)
