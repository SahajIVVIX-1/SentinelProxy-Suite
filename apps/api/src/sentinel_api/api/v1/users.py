from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response, status

from sentinel_api.api.deps import AdminDep, CtxDep, DbDep, SettingsDep
from sentinel_api.api.v1.auth import session_out
from sentinel_api.models.user import Role
from sentinel_api.schemas.auth import SessionOut
from sentinel_api.schemas.common import Page, PageParams, page_params
from sentinel_api.schemas.user import PasswordReset, UserAdminOut, UserCreate, UserOut, UserUpdate
from sentinel_api.services import auth_service, user_service

router = APIRouter(prefix="/users", tags=["users (admin)"])

PageDep = Annotated[PageParams, Depends(page_params)]


@router.get("", response_model=Page[UserAdminOut])
async def list_users(
    _: AdminDep,
    db: DbDep,
    settings: SettingsDep,
    page: PageDep,
    role: Role | None = None,
    q: Annotated[str | None, Query(max_length=32, description="Username contains")] = None,
) -> Page[UserAdminOut]:
    items, total = await user_service.list_users(db, limit=page.limit, offset=page.offset, role=role, q=q)
    return Page(
        items=await user_service.admin_views(db, settings, items),
        total=total,
        limit=page.limit,
        offset=page.offset,
    )


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(body: UserCreate, principal: AdminDep, db: DbDep, ctx: CtxDep) -> UserOut:
    user = await user_service.create_user(
        db, actor=principal.user, username=body.username, password=body.password, role=body.role, ctx=ctx
    )
    return UserOut.model_validate(user)


@router.get("/{user_id}", response_model=UserAdminOut)
async def get_user(user_id: int, _: AdminDep, db: DbDep, settings: SettingsDep) -> UserAdminOut:
    return (await user_service.admin_views(db, settings, [await user_service.get_user(db, user_id)]))[0]


@router.patch(
    "/{user_id}", response_model=UserOut, summary="Change role and/or disabled (revokes the user's sessions)"
)
async def update_user(user_id: int, body: UserUpdate, principal: AdminDep, db: DbDep, ctx: CtxDep) -> UserOut:
    user = await user_service.update_user(
        db, principal, user_id, role=body.role, disabled=body.disabled, ctx=ctx
    )
    return UserOut.model_validate(user)


@router.post(
    "/{user_id}/reset-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Set a new password (revokes the user's sessions)",
)
async def reset_password(
    user_id: int, body: PasswordReset, principal: AdminDep, db: DbDep, ctx: CtxDep
) -> Response:
    await user_service.reset_password(db, principal, user_id, new_password=body.new_password, ctx=ctx)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(user_id: int, principal: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    await user_service.delete_user(db, principal, user_id, ctx=ctx)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{user_id}/sessions", response_model=Page[SessionOut])
async def user_sessions(
    user_id: int, principal: AdminDep, db: DbDep, settings: SettingsDep, page: PageDep
) -> Page[SessionOut]:
    await user_service.get_user(db, user_id)
    items, total = await auth_service.list_active_sessions(
        db, settings, user_id, limit=page.limit, offset=page.offset
    )
    return Page(
        items=[session_out(s, settings, principal.session.id) for s in items],
        total=total,
        limit=page.limit,
        offset=page.offset,
    )


@router.delete("/{user_id}/sessions", summary="Revoke all of the user's sessions (except the caller's own)")
async def revoke_user_sessions(user_id: int, principal: AdminDep, db: DbDep, ctx: CtxDep) -> dict[str, int]:
    revoked = await user_service.revoke_all_sessions(db, principal, user_id, ctx=ctx)
    return {"revoked": revoked}
