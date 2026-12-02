"""Engine contract: auth, config/ETag, blocklist export, events, heartbeat/status, SSE."""

from __future__ import annotations

import gzip
import json
import uuid
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.api.v1.engine_routes import sse_events
from sentinel_api.core.clock import clock
from sentinel_api.models.audit_event import AuditEvent
from sentinel_api.models.events import CertEvent, DnsQuery, EngineLog, ProxyRequest, StatsHourly
from sentinel_api.services.hub import ENGINE_CHANNEL
from tests.conftest import ENGINE_TOKEN, ClientFactory

ENGINE_ROUTES = [
    ("GET", "/api/v1/engine/config"),
    ("GET", "/api/v1/engine/stream"),
    ("GET", "/api/v1/engine/blocklist/export?applies_to=dns"),
    ("POST", "/api/v1/engine/events"),
    ("POST", "/api/v1/engine/heartbeat"),
]


def dns_event(**overrides: Any) -> dict[str, Any]:
    event = {
        "type": "dns_query",
        "uuid": str(uuid.uuid4()),
        "ts": datetime.now(UTC).isoformat(),
        "client_ip": "192.168.1.5",
        "client_mac": "02-00-00-00-00-05",
        "qname": "Example.ORG.",
        "qtype": "a",
        "action": "allowed",
        "upstream": "1.1.1.1:53",
        "rcode": "noerror",
        "latency_ms": 12.5,
    }
    event.update(overrides)
    return event


def proxy_event(**overrides: Any) -> dict[str, Any]:
    event = {
        "type": "proxy_request",
        "uuid": str(uuid.uuid4()),
        "ts": datetime.now(UTC).isoformat(),
        "client_ip": "192.168.1.5",
        "method": "get",
        "host": "example.org",
        "port": 443,
        "path": "/secret?token=abc",
        "status": 200,
        "bytes_in": 10,
        "bytes_out": 20,
        "intercepted": True,
        "action": "allowed",
        "latency_ms": 30.0,
    }
    event.update(overrides)
    return event


# ------------------------------------------------------------------ 1. engine authentication


@pytest.mark.parametrize(("method", "path"), ENGINE_ROUTES)
async def test_engine_routes_require_token(make_client: ClientFactory, method: str, path: str) -> None:
    anon = make_client("127.0.0.1")
    res = await anon.request(method, path, json={})
    assert res.status_code == 401 and res.json()["error"]["code"] == "engine_unauthenticated"
    wrong = make_client("127.0.0.1")
    wrong.headers["Authorization"] = "Bearer " + "x" * 50
    assert (await wrong.request(method, path, json={})).status_code == 401
    basic = make_client("127.0.0.1")
    basic.headers["Authorization"] = f"Basic {ENGINE_TOKEN}"
    assert (await basic.request(method, path, json={})).status_code == 401


@pytest.mark.parametrize(("method", "path"), ENGINE_ROUTES)
async def test_engine_routes_require_allowed_ip(make_client: ClientFactory, method: str, path: str) -> None:
    remote = make_client("192.168.1.50")
    remote.headers["Authorization"] = f"Bearer {ENGINE_TOKEN}"
    res = await remote.request(method, path, json={})
    assert res.status_code == 403 and res.json()["error"]["code"] == "engine_ip_forbidden"
    spoof = make_client("192.168.1.50")
    spoof.headers.update({"Authorization": f"Bearer {ENGINE_TOKEN}", "X-Forwarded-For": "127.0.0.1"})
    assert (await spoof.request(method, path, json={})).status_code == 403  # XFF never trusted here


async def test_session_cookie_rejected_on_engine_routes(admin_client: Any) -> None:
    # admin_client connects from 10.0.0.1; move it to localhost to isolate the cookie check
    res = await admin_client.get("/api/v1/engine/config")
    assert res.status_code == 403  # wrong IP first
    admin_client._transport.client = ("127.0.0.1", 50000)  # type: ignore[attr-defined]
    res = await admin_client.get("/api/v1/engine/config")
    assert res.status_code == 401 and res.json()["error"]["code"] == "engine_unauthenticated"


async def test_engine_token_rejected_on_normal_routes(engine_client: Any) -> None:
    for path in ("/api/v1/auth/me", "/api/v1/config/snapshot", "/api/v1/engine/status", "/api/v1/logs/dns"):
        res = await engine_client.get(path)
        assert res.status_code == 401 and res.json()["error"]["code"] == "unauthenticated", path


async def test_engine_not_configured(make_client: ClientFactory, app: FastAPI) -> None:
    app.state.settings.engine_api_token = None
    c = make_client("127.0.0.1")
    c.headers["Authorization"] = f"Bearer {ENGINE_TOKEN}"
    assert (await c.get("/api/v1/engine/config")).status_code == 503


# ------------------------------------------------------------------ 2a. config + ETag


async def test_engine_config_etag(engine_client: Any, admin_client: Any) -> None:
    res = await engine_client.get("/api/v1/engine/config")
    assert res.status_code == 200
    version = res.json()["version"]
    assert res.headers["etag"] == f'"{version}"' and res.headers["x-config-version"] == str(version)
    assert res.headers["x-blocklist-versions"] == "dns=0,proxy=0"
    not_modified = await engine_client.get("/api/v1/engine/config", headers={"If-None-Match": f'"{version}"'})
    assert not_modified.status_code == 304 and not_modified.content == b""
    await admin_client.patch("/api/v1/proxy/settings", json={"port": 5310})
    changed = await engine_client.get("/api/v1/engine/config", headers={"If-None-Match": f'"{version}"'})
    assert changed.status_code == 200 and changed.json()["version"] == version + 1
    assert changed.json()["proxy"]["port"] == 5310


# ------------------------------------------------------------------ 2b. blocklist export


async def test_blocklist_export(engine_client: Any, admin_client: Any) -> None:
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["b.example", "a.example"], "applies_to": "dns"}
    )
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["both.example"], "applies_to": "both"}
    )
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["proxy.example"], "applies_to": "proxy"}
    )
    src = (
        await admin_client.post("/api/v1/blocklists/sources", json={"name": "off", "applies_to": "dns"})
    ).json()

    res = await engine_client.get("/api/v1/engine/blocklist/export", params={"applies_to": "dns"})
    assert res.status_code == 200
    assert res.headers["content-encoding"] == "gzip"
    assert res.text.splitlines() == ["a.example", "b.example", "both.example"]  # httpx decodes gzip
    version = res.headers["x-blocklist-version"]
    assert version == "2"  # dns bumped by the dns add and by the 'both' add
    etag = res.headers["etag"]
    assert etag == f'"bl-dns-{version}"'
    assert (
        await engine_client.get(
            "/api/v1/engine/blocklist/export", params={"applies_to": "dns"}, headers={"If-None-Match": etag}
        )
    ).status_code == 304
    proxy = await engine_client.get("/api/v1/engine/blocklist/export", params={"applies_to": "proxy"})
    assert (
        proxy.text.splitlines() == ["both.example", "proxy.example"]
        and proxy.headers["x-blocklist-version"] == "2"
    )
    # Disabled sources do not export, and toggling one bumps the version
    await admin_client.patch(f"/api/v1/blocklists/sources/{src['id']}", json={"enabled": False})
    res2 = await engine_client.get("/api/v1/engine/blocklist/export", params={"applies_to": "dns"})
    assert int(res2.headers["x-blocklist-version"]) == int(version) + 1
    assert (
        await engine_client.get("/api/v1/engine/blocklist/export", params={"applies_to": "both"})
    ).status_code == 422


async def test_blocklist_version_bumps_on_every_entry_change(
    engine_client: Any, admin_client: Any, db: AsyncSession
) -> None:
    async def versions() -> tuple[int, int]:
        h = (await engine_client.get("/api/v1/engine/config")).headers["x-blocklist-versions"]
        dns, proxy = (int(p.split("=")[1]) for p in h.split(","))
        return dns, proxy

    assert await versions() == (0, 0)
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["x.example"], "applies_to": "proxy"}
    )
    assert await versions() == (0, 1)
    await admin_client.post("/api/v1/blocklists/entries/remove", json={"domains": ["x.example"]})
    assert await versions() == (1, 2)
    from sentinel_api.models.config import AdaptiveSuggestion

    db.add(AdaptiveSuggestion(domain="sugg.example", reasons=["trackerPattern"], score=1, count=1))
    await db.commit()
    sid = (await admin_client.get("/api/v1/adaptive/suggestions")).json()["items"][0]["id"]
    await admin_client.post(f"/api/v1/adaptive/suggestions/{sid}/accept", json={"applies_to": "dns"})
    assert await versions() == (2, 2)


# ------------------------------------------------------------------ 2d. events


async def test_ingest_and_idempotency(engine_client: Any, db: AsyncSession) -> None:
    events = [
        dns_event(),
        dns_event(action="blocked", reason="blocklist", rule="ads.example", qname="ads.example"),
        proxy_event(),
        {
            "type": "cert_issued",
            "uuid": str(uuid.uuid4()),
            "ts": datetime.now(UTC).isoformat(),
            "host": "Example.org",
            "serial": "abc123",
            "not_after": "2027-12-01T00:00:00Z",
        },
        {
            "type": "engine_log",
            "uuid": str(uuid.uuid4()),
            "ts": datetime.now(UTC).isoformat(),
            "level": "warn",
            "component": "dns",
            "message": "upstream slow",
        },
    ]
    res = await engine_client.post("/api/v1/engine/events", json={"events": events})
    assert res.status_code == 200, res.text
    assert res.json() == {"accepted": 5, "duplicate": 0, "rejected": 0, "errors": []}
    again = await engine_client.post("/api/v1/engine/events", json={"events": [*events, events[0]]})
    assert again.json()["accepted"] == 0 and again.json()["duplicate"] == 6

    row = await db.scalar(select(DnsQuery).where(DnsQuery.action == "allowed"))
    assert row is not None and row.qname == "example.org" and row.qtype == "A" and row.rcode == "NOERROR"
    assert row.client_mac == "02:00:00:00:00:05"
    proxy = await db.scalar(select(ProxyRequest))
    assert (
        proxy is not None and proxy.path is None and proxy.method == "GET"
    )  # host_only: path dropped (AUDIT #26)
    assert await db.scalar(select(func.count(CertEvent.id))) == 1
    assert await db.scalar(select(func.count(EngineLog.id))) == 1
    rollup = {(r.kind, r.action): r.count for r in (await db.scalars(select(StatsHourly))).all()}
    assert rollup == {
        ("dns", "allowed"): 1,
        ("dns", "blocked"): 1,
        ("proxy", "allowed"): 1,
    }  # duplicates not counted


async def test_full_url_mode_keeps_path(engine_client: Any, admin_client: Any, db: AsyncSession) -> None:
    await admin_client.patch("/api/v1/proxy/settings", json={"log_mode": "full_url"})
    await engine_client.post("/api/v1/engine/events", json={"events": [proxy_event()]})
    row = await db.scalar(select(ProxyRequest))
    assert row is not None and row.path == "/secret?token=REDACTED"  # kept, sensitive values redacted


async def test_ingest_rejects_invalid_items_individually(engine_client: Any) -> None:
    good = dns_event()
    bad = [
        dns_event(client_ip="not-an-ip"),
        dns_event(action="maybe"),
        {
            "type": "cert_issued",
            "uuid": str(uuid.uuid4()),
            "ts": datetime.now(UTC).isoformat(),
            "host": "x.example",
            "serial": "1",
            "not_after": "2027-01-01T00:00:00Z",
            "cache_hit": True,
        },  # AUDIT #43
        {"type": "unknown"},
        "not an object",
        dns_event(ts="2026-12-01T00:00:00"),  # naive timestamp
        dns_event(uuid="nope"),
        {**dns_event(), "extra": 1},
    ]
    res = await engine_client.post("/api/v1/engine/events", json={"events": [good, *bad]})
    body = res.json()
    assert body["accepted"] == 1 and body["rejected"] == len(bad)
    assert [e["index"] for e in body["errors"]] == list(range(1, len(bad) + 1))
    assert body["errors"][0]["uuid"] == bad[0]["uuid"]


async def test_ingest_gzip_and_limits(engine_client: Any) -> None:
    events = [dns_event() for _ in range(50)]
    body = gzip.compress(json.dumps({"events": events}).encode())
    res = await engine_client.post(
        "/api/v1/engine/events",
        content=body,
        headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
    )
    assert res.json()["accepted"] == 50
    bomb = zlib.compress(b"{" + b" " * (6 * 1024 * 1024) + b"}")  # tiny compressed, > 5 MB inflated
    gz = gzip.compress(zlib.decompress(bomb))
    res = await engine_client.post("/api/v1/engine/events", content=gz, headers={"Content-Encoding": "gzip"})
    assert res.status_code == 413
    assert (
        await engine_client.post(
            "/api/v1/engine/events", content=b"\x1f\x8bnot gzip", headers={"Content-Encoding": "gzip"}
        )
    ).status_code == 400
    assert (await engine_client.post("/api/v1/engine/events", content=b"{bad json")).status_code == 422
    assert (await engine_client.post("/api/v1/engine/events", json={"nope": []})).status_code == 422
    too_many = {"events": [{"type": "engine_log"}] * 5001}
    assert (await engine_client.post("/api/v1/engine/events", json=too_many)).status_code == 413


# ------------------------------------------------------------------ 2e/f. heartbeat + status


HEARTBEAT = {
    "engine_version": "5.0.0",
    "applied_config_version": 1,
    "applied_blocklist_versions": {"dns": 0, "proxy": 0},
    "uptime_seconds": 42,
    "components": {
        "dns_listening": True,
        "proxy_listening": True,
        "system_dns_applied": True,
        "system_proxy_applied": True,
        "kill_switch_active": False,
    },
    "counters": {"queries": 10},
    "last_errors": [],
}


async def test_heartbeat_status_and_drift(
    engine_client: Any, viewer_client: Any, admin_client: Any, db: AsyncSession
) -> None:
    status = (await viewer_client.get("/api/v1/engine/status")).json()
    assert status["online"] is False and status["drift"][0]["actual"] == "never seen"

    ack = await engine_client.post("/api/v1/engine/heartbeat", json=HEARTBEAT)
    assert ack.status_code == 200
    assert ack.json()["desired"] == {"config_version": 1, "blocklist_versions": {"dns": 0, "proxy": 0}}
    status = (await viewer_client.get("/api/v1/engine/status")).json()
    assert status["online"] is True and status["drift"] == [] and status["engine_version"] == "5.0.0"
    assert (
        await db.scalar(select(func.count(AuditEvent.id)).where(AuditEvent.action == "engine.online"))
    ) == 1

    await admin_client.patch("/api/v1/system/settings", json={"set_system_proxy_on_start": False})
    await engine_client.post(
        "/api/v1/engine/heartbeat",
        json={
            **HEARTBEAT,
            "components": {**HEARTBEAT["components"], "dns_listening": False, "kill_switch_active": True},
        },
    )
    fields = {d["field"] for d in (await viewer_client.get("/api/v1/engine/status")).json()["drift"]}
    assert fields == {"config_version", "system_proxy_applied", "dns_listening", "kill_switch_active"}

    clock.advance(timedelta(seconds=31))
    status = (await viewer_client.get("/api/v1/engine/status")).json()
    assert status["online"] is False and status["drift"][0]["field"] == "engine"
    bad = await engine_client.post("/api/v1/engine/heartbeat", json={**HEARTBEAT, "uptime_seconds": -1})
    assert bad.status_code == 422


async def test_offline_transition_audited_once(app: FastAPI, engine_client: Any, db: AsyncSession) -> None:
    from sentinel_api.services import engine_service

    sub = app.state.hub.subscribe({"engine.status"})
    await engine_client.post("/api/v1/engine/heartbeat", json=HEARTBEAT)
    clock.advance(timedelta(seconds=40))
    async with app.state.sessionmaker() as session:
        assert await engine_service.check_offline(session, app.state.settings, app.state.hub) is True
        assert await engine_service.check_offline(session, app.state.settings, app.state.hub) is False
    assert (
        await db.scalar(select(func.count(AuditEvent.id)).where(AuditEvent.action == "engine.offline"))
    ) == 1
    messages = [sub.queue.get_nowait() for _ in range(sub.queue.qsize())]
    assert [m["data"]["online"] for m in messages] == [True, False]


async def test_host_trial_confirm_round_trip(
    engine_client: Any, viewer_client: Any, admin_client: Any, db: AsyncSession
) -> None:
    deadline = (clock.now() + timedelta(seconds=180)).isoformat()
    trial = {"id": "t-1", "deadline": deadline, "parts": ["dns"]}
    confirm = {"id": "t-1"}
    # no trial reported yet
    assert (await admin_client.post("/api/v1/engine/host-trial/confirm", json=confirm)).status_code == 409

    ack = await engine_client.post("/api/v1/engine/heartbeat", json={**HEARTBEAT, "host_trial": trial})
    assert ack.json()["confirm_host_trial"] is None
    status = (await viewer_client.get("/api/v1/engine/status")).json()
    assert status["host_trial"] == {
        "id": "t-1",
        "deadline": status["host_trial"]["deadline"],
        "seconds_left": 180,
        "parts": ["dns"],
        "confirm_requested": False,
    }
    # viewers may not confirm; a wrong id is refused
    assert (await viewer_client.post("/api/v1/engine/host-trial/confirm", json=confirm)).status_code == 403
    wrong = await admin_client.post("/api/v1/engine/host-trial/confirm", json={"id": "t-0"})
    assert wrong.status_code == 409 and wrong.json()["error"]["code"] == "no_pending_trial"

    ok = await admin_client.post("/api/v1/engine/host-trial/confirm", json=confirm)
    assert ok.status_code == 200 and ok.json()["host_trial"]["confirm_requested"] is True
    assert (
        await db.scalar(
            select(func.count(AuditEvent.id)).where(AuditEvent.action == "engine.host_trial.confirm")
        )
    ) == 1
    # the next heartbeat hands the confirmation to the engine ...
    ack = await engine_client.post("/api/v1/engine/heartbeat", json={**HEARTBEAT, "host_trial": trial})
    assert ack.json()["confirm_host_trial"] == "t-1"
    # ... and once the engine reports no trial, it is forgotten
    ack = await engine_client.post("/api/v1/engine/heartbeat", json=HEARTBEAT)
    assert ack.json()["confirm_host_trial"] is None
    assert (await viewer_client.get("/api/v1/engine/status")).json()["host_trial"] is None
    # a new trial does not inherit the old confirmation
    ack = await engine_client.post(
        "/api/v1/engine/heartbeat", json={**HEARTBEAT, "host_trial": {**trial, "id": "t-2"}}
    )
    assert ack.json()["confirm_host_trial"] is None

    clock.advance(timedelta(seconds=181))
    await engine_client.post(
        "/api/v1/engine/heartbeat", json={**HEARTBEAT, "host_trial": {**trial, "id": "t-2"}}
    )
    late = await admin_client.post("/api/v1/engine/host-trial/confirm", json={"id": "t-2"})
    assert late.status_code == 409 and late.json()["error"]["code"] == "trial_expired"
    bad = {**trial, "parts": ["firewall"]}
    assert (
        await engine_client.post("/api/v1/engine/heartbeat", json={**HEARTBEAT, "host_trial": bad})
    ).status_code == 422


# ------------------------------------------------------------------ 2c. SSE


class _FakeRequest:
    def __init__(self, polls: int) -> None:
        self.polls = polls

    async def is_disconnected(self) -> bool:
        self.polls -= 1
        return self.polls < 0


async def test_sse_events_and_keepalive(app: FastAPI) -> None:
    app.state.settings.engine_sse_keepalive_seconds = 0.05
    hub = app.state.hub
    gen = sse_events(_FakeRequest(polls=3), hub, app.state.settings, {"config_version": 1})  # type: ignore[arg-type]
    assert await gen.__anext__() == b'event: hello\ndata: {"config_version":1}\n\n'
    hub.publish(ENGINE_CHANNEL, {"event": "config_changed", "version": 2})
    assert await gen.__anext__() == b'event: config_changed\ndata: {"version":2}\n\n'
    assert await gen.__anext__() == b"event: keepalive\ndata: {}\n\n"
    hub.publish(ENGINE_CHANNEL, {"event": "blocklist_changed", "applies_to": "dns", "version": 3})
    assert await gen.__anext__() == b'event: blocklist_changed\ndata: {"applies_to":"dns","version":3}\n\n'
    with pytest.raises(StopAsyncIteration):
        await gen.__anext__()
    assert hub.subscriber_count == 0


async def test_version_watcher_publishes_changes(app: FastAPI, admin_client: Any) -> None:
    scheduler = app.state.scheduler
    sub = app.state.hub.subscribe({ENGINE_CHANNEL, "config"})
    assert await scheduler.check_versions() == []  # first run only records versions
    await admin_client.patch("/api/v1/dns/settings", json={"listen_port": 5300})
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["w.example"], "applies_to": "both"}
    )
    published = await scheduler.check_versions()
    assert published == ["config_changed", "blocklist_changed:dns", "blocklist_changed:proxy"]
    assert await scheduler.check_versions() == []
    channels = [sub.queue.get_nowait()["channel"] for _ in range(sub.queue.qsize())]
    assert channels.count(ENGINE_CHANNEL) == 3 and channels.count("config") == 3


async def test_sse_route_returns_event_stream(app: FastAPI, db: AsyncSession) -> None:
    """httpx's ASGI transport buffers whole responses, so call the endpoint and read the real stream."""
    from types import SimpleNamespace

    from sentinel_api.api.v1.engine_routes import engine_stream

    request = SimpleNamespace(app=app, is_disconnected=_FakeRequest(polls=0).is_disconnected)
    response = await engine_stream(None, request, db, app.state.settings)  # type: ignore[arg-type]
    assert response.media_type == "text/event-stream"
    assert response.headers["x-accel-buffering"] == "no"
    chunks = [chunk async for chunk in response.body_iterator]
    hello = b'event: hello\ndata: {"config_version":1,"blocklist_versions":{"dns":0,"proxy":0}}\n\n'
    assert chunks == [hello]
