from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RequestContext:
    """Request facts the services need for auditing, resolved server-side (never from client claims)."""

    ip: str | None = None
    user_agent: str | None = None
    request_id: str | None = None


CLI_CONTEXT = RequestContext(ip=None, user_agent="sentinel-api-cli", request_id=None)
