from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from sentinel_api.models.audit_event import AuditResult


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    actor_user_id: int | None
    actor_username: str | None
    action: str
    target_type: str | None
    target_id: str | None
    result: AuditResult
    ip: str | None
    user_agent: str | None
    request_id: str | None
    details: dict[str, Any] | None
