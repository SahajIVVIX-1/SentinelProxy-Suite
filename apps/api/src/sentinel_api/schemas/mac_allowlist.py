from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class MacEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    username: str
    mac: str = Field(description="Normalized lower-case aa:bb:cc:dd:ee:ff")
    description: str
    created_by_user_id: int | None
    created_at: datetime


class MacEntryCreate(BaseModel):
    user_id: int = Field(ge=1)
    mac: str = Field(
        min_length=12,
        max_length=32,
        description="aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff or aabbccddeeff",
    )
    description: str = Field(default="", max_length=200)
