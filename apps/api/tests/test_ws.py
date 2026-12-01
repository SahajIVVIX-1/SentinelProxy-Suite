"""UI WebSocket /api/v1/ws: origin + session checks, subscriptions, batching, sampling, backpressure."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_api.api.v1.ws import MAX_BATCH, sample
from sentinel_api.db.base import Base
from sentinel_api.main import create_app
from sentinel_api.models.user import Role
from sentinel_api.services.seed import seed_defaults
from tests.conftest import ADMIN_PW, create, make_settings

ORIGIN = {"origin": "http://localhost:5173"}


def _prepare(app: FastAPI) -> None:
    async def setup() -> None:
        async with app.state.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with app.state.sessionmaker() as db:
            await seed_defaults(db)
            await create(db, "admin", ADMIN_PW, Role.ADMIN)
        await app.state.engine.dispose()  # connections belong to this temporary loop

    asyncio.run(setup())


@pytest.fixture
def tc(tmp_path: Path) -> Iterator[TestClient]:
    app = create_app(make_settings(tmp_path))
    _prepare(app)
    with TestClient(app, base_url="http://testserver") as client:
        yield client


def _login(tc: TestClient) -> None:
    res = tc.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert res.status_code == 200


def _publish(tc: TestClient, channel: str, data: dict[str, Any], times: int = 1) -> None:
    hub = tc.app.state.hub  # type: ignore[attr-defined]

    def go() -> None:
        for i in range(times):
            hub.publish(channel, {**data, "i": i})

    tc.portal.call(go)  # type: ignore[union-attr]  # run on the app's event loop thread


def test_sample_keeps_bounds() -> None:
    events = [{"n": i} for i in range(500)]
    kept, dropped = sample(events)
    assert len(kept) == MAX_BATCH and dropped == 300
    assert kept[0] == {"n": 0} and kept[-1] == {"n": 499}
    assert sample(events[:10]) == (events[:10], 0)


def test_rejects_without_session(tc: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as exc, tc.websocket_connect("/api/v1/ws", headers=ORIGIN) as ws:
        ws.receive_json()
    assert exc.value.code == 1008


def test_rejects_bad_or_missing_origin(tc: TestClient) -> None:
    _login(tc)
    for headers in ({"origin": "https://evil.example"}, {}):
        with (
            pytest.raises(WebSocketDisconnect) as exc,
            tc.websocket_connect("/api/v1/ws", headers=headers) as ws,
        ):
            ws.receive_json()
        assert exc.value.code == 1008


def test_subscribe_and_receive_batches(tc: TestClient) -> None:
    _login(tc)
    with tc.websocket_connect("/api/v1/ws", headers=ORIGIN) as ws:
        ws.send_json({"action": "subscribe", "channels": ["live.dns", "nope"]})
        assert ws.receive_json() == {"type": "error", "message": "unknown channel(s): nope"}
        assert ws.receive_json() == {"type": "subscribed", "channels": ["live.dns"]}
        _publish(tc, "live.proxy", {"x": 1})  # not subscribed: never delivered
        _publish(tc, "live.dns", {"qname": "example.com"}, times=3)
        batch = ws.receive_json()
        assert batch["type"] == "batch" and batch["dropped"] == 0
        assert [e["data"]["i"] for e in batch["events"]] == [0, 1, 2]
        assert {e["channel"] for e in batch["events"]} == {"live.dns"}
        # Over 200 events in one interval: an even sample is sent and the rest counted as dropped
        _publish(tc, "live.dns", {"qname": "flood.example"}, times=350)
        batch = ws.receive_json()
        assert len(batch["events"]) == MAX_BATCH and batch["dropped"] == 150
        ws.send_json({"action": "unsubscribe", "channels": ["live.dns"]})
        assert ws.receive_json() == {"type": "subscribed", "channels": []}
        ws.send_text("not json")
        assert ws.receive_json()["type"] == "error"
        ws.send_json({"action": "dance"})
        assert ws.receive_json()["type"] == "error"


def test_slow_client_is_disconnected_without_blocking_publishers(tc: TestClient) -> None:
    _login(tc)
    tc.app.state.hub.queue_size = 5  # type: ignore[attr-defined]
    with tc.websocket_connect("/api/v1/ws", headers=ORIGIN) as ws:
        ws.send_json({"action": "subscribe", "channels": ["engine.status"]})
        ws.receive_json()
        _publish(tc, "engine.status", {"online": True}, times=50)  # returns at once: never blocks
        with pytest.raises(WebSocketDisconnect) as exc:  # noqa: PT012 - drain until close
            while True:
                ws.receive_json()
        assert exc.value.code == 1013
    assert tc.app.state.hub.subscriber_count == 0  # type: ignore[attr-defined]


def test_session_revocation_closes_socket(tc: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from sentinel_api.api.v1 import ws as ws_module

    monkeypatch.setattr(ws_module, "SESSION_RECHECK_SECONDS", 0.0)
    _login(tc)
    with tc.websocket_connect("/api/v1/ws", headers=ORIGIN) as ws:
        csrf = tc.cookies.get("sp_csrf")
        assert tc.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf or ""}).status_code == 204
        with pytest.raises(WebSocketDisconnect) as exc:  # noqa: PT012 - drain until close
            while True:
                ws.receive_json()
        assert exc.value.code == 4401
