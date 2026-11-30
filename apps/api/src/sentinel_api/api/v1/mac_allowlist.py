from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response, status

from sentinel_api.api.deps import AdminDep, CtxDep, DbDep
from sentinel_api.models.mac_allowlist import MacAllowlistEntry
from sentinel_api.schemas.common import Page, PageParams, page_params
from sentinel_api.schemas.mac_allowlist import MacEntryCreate, MacEntryOut
from sentinel_api.services import mac_service

router = APIRouter(prefix="/mac-allowlist", tags=["mac allowlist (admin)"])


def _out(entry: MacAllowlistEntry, username: str) -> MacEntryOut:
    return MacEntryOut(
        id=entry.id,
        user_id=entry.user_id,
        username=username,
        mac=entry.mac,
        description=entry.description,
        created_by_user_id=entry.created_by_user_id,
        created_at=entry.created_at,
    )


@router.get("", response_model=Page[MacEntryOut])
async def list_entries(
    _: AdminDep,
    db: DbDep,
    page: Annotated[PageParams, Depends(page_params)],
    user_id: Annotated[int | None, Query(ge=1)] = None,
) -> Page[MacEntryOut]:
    rows, total = await mac_service.list_entries(db, limit=page.limit, offset=page.offset, user_id=user_id)
    return Page(items=[_out(e, u) for e, u in rows], total=total, limit=page.limit, offset=page.offset)


@router.post("", response_model=MacEntryOut, status_code=status.HTTP_201_CREATED)
async def add_entry(body: MacEntryCreate, principal: AdminDep, db: DbDep, ctx: CtxDep) -> MacEntryOut:
    entry, username = await mac_service.add_entry(
        db, actor=principal.user, user_id=body.user_id, mac=body.mac, description=body.description, ctx=ctx
    )
    return _out(entry, username)


@router.delete("/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_entry(entry_id: int, principal: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    await mac_service.delete_entry(db, actor=principal.user, entry_id=entry_id, ctx=ctx)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
