from __future__ import annotations

from typing import Any

from fastapi import Query
from pydantic import BaseModel, ConfigDict

DEFAULT_LIMIT = 50
MAX_LIMIT = 500


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


class PageParams(BaseModel):
    limit: int
    offset: int


def page_params(
    limit: int = Query(DEFAULT_LIMIT, ge=1, description=f"Page size (capped at {MAX_LIMIT})"),
    offset: int = Query(0, ge=0, le=1_000_000),
) -> PageParams:
    """Pagination for every list endpoint. Larger limits are silently capped at MAX_LIMIT."""
    return PageParams(limit=min(limit, MAX_LIMIT), offset=offset)


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Any = None


class ErrorResponse(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={"example": {"error": {"code": "forbidden", "message": "...", "details": None}}}
    )

    error: ErrorDetail
