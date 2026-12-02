"""Live WebSocket for the UI: /api/v1/ws (AUDIT #6: v1's socket.io had no auth and CORS '*').

Handshake: the Origin header must be in ALLOWED_ORIGINS (or be https://<dashboard_hostname>, any
port: the engine's HTTPS gateway) and a valid session cookie must be present; otherwise the
connection is closed with 1008 before it is accepted.

Protocol (JSON text frames):
  client -> {"action": "subscribe", "channels": ["live.dns", "engine.status", ...]}
  client -> {"action": "unsubscribe", "channels": [...]}
  server -> {"type": "subscribed", "channels": [...]}
  server -> {"type": "batch", "events": [{channel, ts, data}, ...], "dropped": n}   (every 500 ms)
  server -> {"type": "error", "message": "..."}
At most 200 events per batch per client: when more arrived, an even sample is sent and the rest
counted in "dropped". A client whose bounded queue fills (too slow) is closed with 1013. The
session is re-checked every 30 s; a revoked/expired session closes the socket with 4401.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from typing import Any, Final
from urllib.parse import urlsplit

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState

from sentinel_api.api.deps import SESSION_COOKIE
from sentinel_api.core.config import Settings
from sentinel_api.schemas.config import SystemSettings
from sentinel_api.services import auth_service
from sentinel_api.services.config_service import get_settings
from sentinel_api.services.hub import CHANNELS, Hub, Subscriber

router = APIRouter(tags=["live"])

BATCH_INTERVAL: Final = 0.5
MAX_BATCH: Final = 200
SESSION_RECHECK_SECONDS: Final = 30.0
CLOSE_POLICY: Final = 1008
CLOSE_TRY_AGAIN: Final = 1013
CLOSE_UNAUTHENTICATED: Final = 4401


def sample(events: list[dict[str, Any]], limit: int = MAX_BATCH) -> tuple[list[dict[str, Any]], int]:
    """Evenly spaced sample of at most `limit` events (keeps first and last); returns (kept, dropped)."""
    if len(events) <= limit:
        return events, 0
    step = (len(events) - 1) / (limit - 1)
    kept = [events[round(i * step)] for i in range(limit)]
    return kept, len(events) - limit


def dashboard_origin(origin: str, hostname: str) -> bool:
    """https://<dashboard_hostname>[:port], as served by the engine's HTTPS gateway."""
    try:
        parts = urlsplit(origin)
        _ = parts.port  # raises on a malformed port
    except ValueError:
        return False
    return parts.scheme == "https" and (parts.hostname or "") == hostname.lower().rstrip(".")


async def _origin_allowed(ws: WebSocket, settings: Settings, origin: str) -> bool:
    if not origin:
        return False
    if origin in settings.allowed_origin_set:
        return True
    async with ws.app.state.sessionmaker() as db:
        system = await get_settings(db, "system", SystemSettings)
    return dashboard_origin(origin, system.dashboard_hostname)


async def _authenticate(ws: WebSocket, settings: Settings) -> bool:
    maker = ws.app.state.sessionmaker
    async with maker() as db:
        return await auth_service.authenticate(db, settings, ws.cookies.get(SESSION_COOKIE)) is not None


async def _reader(ws: WebSocket, sub: Subscriber) -> None:
    while True:
        raw = await ws.receive_text()
        try:
            message = json.loads(raw)
            action = message.get("action")
            channels = {str(c) for c in message.get("channels", [])}
        except (ValueError, AttributeError, TypeError):
            await ws.send_json({"type": "error", "message": "invalid JSON message"})
            continue
        unknown = channels - CHANNELS
        if unknown:
            await ws.send_json(
                {"type": "error", "message": f"unknown channel(s): {', '.join(sorted(unknown))}"}
            )
            channels -= unknown
        if action == "subscribe":
            sub.channels |= channels
        elif action == "unsubscribe":
            sub.channels -= channels
        else:
            await ws.send_json({"type": "error", "message": "action must be subscribe or unsubscribe"})
            continue
        await ws.send_json({"type": "subscribed", "channels": sorted(sub.channels)})


async def _writer(ws: WebSocket, sub: Subscriber, settings: Settings) -> None:
    last_check = time.monotonic()
    while True:
        await asyncio.sleep(BATCH_INTERVAL)
        if sub.overflowed:
            await ws.close(code=CLOSE_TRY_AGAIN, reason="client too slow")
            return
        if time.monotonic() - last_check >= SESSION_RECHECK_SECONDS:
            last_check = time.monotonic()
            if not await _authenticate(ws, settings):
                await ws.close(code=CLOSE_UNAUTHENTICATED, reason="session expired")
                return
        pending: list[dict[str, Any]] = []
        while not sub.queue.empty():
            pending.append(sub.queue.get_nowait())
        if not pending:
            continue
        kept, dropped = sample(pending)
        sub.delivered += len(kept)
        await ws.send_json({"type": "batch", "events": kept, "dropped": dropped})


@router.websocket("/ws")
async def live(ws: WebSocket) -> None:
    settings: Settings = ws.app.state.settings
    origin = (ws.headers.get("origin") or "").rstrip("/").lower()
    if not await _origin_allowed(ws, settings, origin):
        await ws.close(code=CLOSE_POLICY, reason="origin not allowed")
        return
    if not await _authenticate(ws, settings):
        await ws.close(code=CLOSE_POLICY, reason="authentication required")
        return
    await ws.accept()
    hub: Hub = ws.app.state.hub
    sub = hub.subscribe(set())
    reader = asyncio.create_task(_reader(ws, sub))
    writer = asyncio.create_task(_writer(ws, sub, settings))
    try:
        done, _ = await asyncio.wait({reader, writer}, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            with contextlib.suppress(WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
                task.result()
    finally:
        hub.unsubscribe(sub)
        for task in (reader, writer):
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, WebSocketDisconnect, RuntimeError):
                await task
        if ws.client_state is WebSocketState.CONNECTED:
            with contextlib.suppress(RuntimeError):
                await ws.close()
