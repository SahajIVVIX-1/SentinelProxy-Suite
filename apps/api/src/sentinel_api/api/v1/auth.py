from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status

from sentinel_api.api.deps import (
    SESSION_COOKIE,
    CtxDep,
    DbDep,
    SettingsDep,
    UserDep,
    clear_session_cookies,
    get_current_session,
    set_csrf_cookie,
    set_session_cookies,
)
from sentinel_api.core import security
from sentinel_api.core.config import Settings
from sentinel_api.models.session import UserSession
from sentinel_api.schemas.auth import (
    ChangePasswordRequest,
    CsrfResponse,
    LoginRequest,
    LoginResponse,
    MeResponse,
    SessionOut,
)
from sentinel_api.schemas.common import Page, PageParams, page_params
from sentinel_api.schemas.user import UserOut
from sentinel_api.services import auth_service
from sentinel_api.services.auth_service import Principal

router = APIRouter(prefix="/auth", tags=["auth"])


def session_out(session: UserSession, settings: Settings, current_id: str | None) -> SessionOut:
    return SessionOut(
        id=session.id,
        created_at=session.created_at,
        last_seen_at=session.last_seen_at,
        expires_at=session.expires_at,
        idle_expires_at=auth_service.idle_expires_at(session, settings),
        ip=session.ip,
        user_agent=session.user_agent,
        current=session.id == current_id,
    )


@router.post("/login", response_model=LoginResponse, summary="Log in (sets sp_session + sp_csrf cookies)")
async def login(
    body: LoginRequest, request: Request, response: Response, db: DbDep, settings: SettingsDep, ctx: CtxDep
) -> LoginResponse:
    result = await auth_service.login(
        db,
        settings,
        username=body.username,
        password=body.password,
        ctx=ctx,
        previous_token=request.cookies.get(SESSION_COOKIE),
    )
    csrf = set_session_cookies(request, response, settings, result.token)
    return LoginResponse(
        user=UserOut.model_validate(result.user),
        session=session_out(result.session, settings, result.session.id),
        csrf_token=csrf,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Log out (revokes this session)")
async def logout(
    request: Request, principal: UserDep, db: DbDep, settings: SettingsDep, ctx: CtxDep
) -> Response:
    await auth_service.logout(db, principal, ctx)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    clear_session_cookies(request, response, settings)
    return response


@router.get("/me", response_model=MeResponse)
async def me(principal: UserDep, settings: SettingsDep) -> MeResponse:
    return MeResponse(
        user=UserOut.model_validate(principal.user),
        session=session_out(principal.session, settings, principal.session.id),
    )


@router.get(
    "/csrf", response_model=CsrfResponse, summary="Current CSRF token (public; null when not logged in)"
)
async def csrf(
    request: Request,
    response: Response,
    settings: SettingsDep,
    principal: Annotated[Principal | None, Depends(get_current_session)],
) -> CsrfResponse:
    if principal is None:
        return CsrfResponse(authenticated=False, csrf_token=None)
    token = security.csrf_token_for(principal.session.token_hash, settings.session_secret.get_secret_value())
    set_csrf_cookie(request, response, settings, token, max_age=settings.session_absolute_hours * 3600)
    return CsrfResponse(authenticated=True, csrf_token=token)


@router.get("/sessions", response_model=Page[SessionOut], summary="My active sessions")
async def my_sessions(
    principal: UserDep, db: DbDep, settings: SettingsDep, page: Annotated[PageParams, Depends(page_params)]
) -> Page[SessionOut]:
    items, total = await auth_service.list_active_sessions(
        db, settings, principal.user.id, limit=page.limit, offset=page.offset
    )
    return Page(
        items=[session_out(s, settings, principal.session.id) for s in items],
        total=total,
        limit=page.limit,
        offset=page.offset,
    )


@router.delete(
    "/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke one of my sessions"
)
async def revoke_my_session(session_id: str, principal: UserDep, db: DbDep, ctx: CtxDep) -> Response:
    await auth_service.revoke_own_session(db, principal, session_id, ctx)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Change my password (revokes my other sessions)",
)
async def change_password(
    body: ChangePasswordRequest, principal: UserDep, db: DbDep, ctx: CtxDep
) -> Response:
    await auth_service.change_password(
        db, principal, current_password=body.current_password, new_password=body.new_password, ctx=ctx
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
