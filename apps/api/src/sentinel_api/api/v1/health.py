from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text

from sentinel_api.api.deps import DbDep, UserDep
from sentinel_api.core.errors import AppError

router = APIRouter(prefix="/health", tags=["health"])


@router.get("", summary="Liveness (public, minimal)")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", summary="Readiness: database reachable (requires a session)")
async def ready(db: DbDep, _: UserDep) -> dict[str, str]:
    try:
        await db.execute(text("SELECT 1"))
    except Exception as exc:
        raise AppError(503, "not_ready", "Database unavailable") from exc
    return {"status": "ready", "database": "ok"}
