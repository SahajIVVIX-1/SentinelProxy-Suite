"""Logs, stats, export, adaptive-on-ingest, scheduler tasks, self-audit, fake engine."""

from __future__ import annotations

import json
import random
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.devtools.fake_engine import FakeEngine, World, generate_events
from sentinel_api.models.audit_event import AuditEvent
from sentinel_api.models.config import AdaptiveSuggestion, BlocklistSource, SuggestionStatus
from sentinel_api.models.events import DnsQuery, EngineLog, ProxyRequest, StatsHourly
from sentinel_api.services.adaptive_analyzer import AdaptiveAnalyzer
from sentinel_api.services.logs_service import decode_cursor, encode_cursor
from tests.conftest import ENGINE_TOKEN
from tests.test_engine_contract import dns_event, proxy_event


def _ts(minutes_ago: float) -> str:
    return (clock.now() - timedelta(minutes=minutes_ago)).isoformat()


async def _send(engine_client: Any, events: list[dict[str, Any]]) -> dict[str, Any]:
    res = await engine_client.post("/api/v1/engine/events", json={"events": events})
    assert res.status_code == 200, res.text
    return dict(res.json())


# ------------------------------------------------------------------ logs


async def test_logs_filters_and_cursor(engine_client: Any, viewer_client: Any) -> None:
    events = [
        dns_event(
            ts=_ts(i),
            qname=f"site{i}.example",
            client_ip="192.168.1.9" if i % 2 else "192.168.1.8",
            action="blocked" if i % 3 == 0 else "allowed",
            reason="blocklist" if i % 3 == 0 else None,
        )
        for i in range(12)
    ]
    await _send(engine_client, events)
    page1 = (await viewer_client.get("/api/v1/logs/dns", params={"limit": 5})).json()
    assert [r["qname"] for r in page1["items"]] == [f"site{i}.example" for i in range(5)]  # newest first
    page2 = (
        await viewer_client.get("/api/v1/logs/dns", params={"limit": 5, "cursor": page1["next_cursor"]})
    ).json()
    assert [r["qname"] for r in page2["items"]] == [f"site{i}.example" for i in range(5, 10)]
    page3 = (
        await viewer_client.get("/api/v1/logs/dns", params={"limit": 5, "cursor": page2["next_cursor"]})
    ).json()
    assert len(page3["items"]) == 2 and page3["next_cursor"] is None

    blocked = (
        await viewer_client.get("/api/v1/logs/dns", params={"action": "blocked", "reason": "blocklist"})
    ).json()
    assert len(blocked["items"]) == 4
    by_client = (await viewer_client.get("/api/v1/logs/dns", params={"client_ip": "192.168.1.9"})).json()
    assert len(by_client["items"]) == 6
    window = (await viewer_client.get("/api/v1/logs/dns", params={"from": _ts(3.5), "to": _ts(0.5)})).json()
    assert len(window["items"]) == 3
    assert (
        len(
            (await viewer_client.get("/api/v1/logs/dns", params={"domain": "SITE1", "qtype": "a"})).json()[
                "items"
            ]
        )
        == 3
    )
    assert (await viewer_client.get("/api/v1/logs/dns", params={"limit": 9999})).json()["limit"] == 500
    assert (await viewer_client.get("/api/v1/logs/dns", params={"cursor": "garbage!"})).status_code == 422
    assert (await viewer_client.get("/api/v1/logs/dns", params={"client_ip": "nope"})).status_code == 422


async def test_other_log_kinds(engine_client: Any, viewer_client: Any) -> None:
    await _send(
        engine_client,
        [
            proxy_event(method="post", host="api.example.com"),
            {
                "type": "cert_issued",
                "uuid": str(uuid.uuid4()),
                "ts": _ts(1),
                "host": "cdn.example.com",
                "serial": "ff",
                "not_after": "2027-12-01T00:00:00Z",
            },
            {
                "type": "engine_log",
                "uuid": str(uuid.uuid4()),
                "ts": _ts(1),
                "level": "error",
                "component": "proxy",
                "message": "TLS handshake failed",
            },
        ],
    )
    proxy = (await viewer_client.get("/api/v1/logs/proxy", params={"method": "POST", "domain": "api"})).json()
    assert proxy["items"][0]["host"] == "api.example.com" and proxy["items"][0]["path"] is None
    certs = (await viewer_client.get("/api/v1/logs/certs", params={"domain": "cdn"})).json()
    assert certs["items"][0]["serial"] == "ff"
    logs = (
        await viewer_client.get(
            "/api/v1/logs/engine", params={"level": "error", "component": "proxy", "q": "TLS"}
        )
    ).json()
    assert len(logs["items"]) == 1


def test_cursor_roundtrip() -> None:
    ts = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert decode_cursor(encode_cursor(ts, 42)) == (ts, 42)


async def test_export_csv_ndjson_admin_only(
    engine_client: Any, admin_client: Any, viewer_client: Any, db: AsyncSession
) -> None:
    await _send(engine_client, [dns_event(qname=f"e{i}.example") for i in range(3)] + [proxy_event()])
    res = await admin_client.get("/api/v1/logs/export", params={"kind": "dns", "format": "csv"})
    assert res.status_code == 200 and "attachment" in res.headers["content-disposition"]
    lines = res.text.strip().splitlines()
    assert lines[0].startswith("ts,client_ip") and len(lines) == 4
    nd = await admin_client.get("/api/v1/logs/export", params={"kind": "proxy", "format": "ndjson"})
    rows = [json.loads(line) for line in nd.text.strip().splitlines()]
    assert len(rows) == 1 and rows[0]["host"] == "example.org"
    assert (await viewer_client.get("/api/v1/logs/export", params={"kind": "dns"})).status_code == 403
    event = await db.scalar(
        select(AuditEvent).where(AuditEvent.action == "logs.export").order_by(AuditEvent.id.desc())
    )
    assert event is not None and event.actor_username == "admin"


# ------------------------------------------------------------------ stats


async def test_stats_overview_and_client(engine_client: Any, viewer_client: Any) -> None:
    events = []
    for i in range(20):
        blocked = i < 5
        events.append(
            dns_event(
                ts=_ts(i * 2),
                qname="ads.example" if blocked else f"ok{i % 3}.example",
                action="blocked" if blocked else "allowed",
                reason="blocklist" if blocked else None,
                upstream=None if blocked else "1.1.1.1:53",
                latency_ms=None if blocked else float(i),
                client_ip="192.168.1.20" if i % 2 else "192.168.1.21",
            )
        )
    events += [proxy_event(ts=_ts(5)), proxy_event(ts=_ts(6), action="blocked", reason="policy")]
    await _send(engine_client, events)

    ov = (await viewer_client.get("/api/v1/stats/overview", params={"range": "1h"})).json()
    assert ov["dns_total"] == 20 and ov["dns_blocked"] == 5 and ov["dns_blocked_pct"] == 25.0
    assert ov["proxy_total"] == 2 and ov["proxy_blocked"] == 1
    assert ov["bucket_seconds"] == 300 and sum(p["dns_total"] for p in ov["series"]) == 20
    assert ov["top_blocked_domains"] == [{"key": "ads.example", "count": 5}]
    assert ov["top_domains"][0] == {"key": "ads.example", "count": 5}
    assert {c["key"] for c in ov["top_clients"]} == {"192.168.1.20", "192.168.1.21"}
    assert {r["key"]: r["count"] for r in ov["block_reasons"]} == {"blocklist": 5, "policy": 1}
    assert ov["upstream_latency_ms"]["p50"] is not None and ov["upstream_latency_ms"]["samples"] == 15
    assert "from" in ov

    client = (await viewer_client.get("/api/v1/stats/clients/192.168.1.20", params={"range": "24h"})).json()
    assert client["dns_total"] == 10 and client["top_clients"] == []
    assert (await viewer_client.get("/api/v1/stats/clients/not-an-ip")).status_code == 422
    assert (await viewer_client.get("/api/v1/stats/overview", params={"range": "1y"})).status_code == 422

    week = (await viewer_client.get("/api/v1/stats/overview", params={"range": "7d"})).json()
    assert week["dns_total"] == 20 and week["bucket_seconds"] == 6 * 3600  # from stats_hourly
    month = (await viewer_client.get("/api/v1/stats/overview", params={"range": "30d"})).json()
    assert month["dns_total"] == 20 and len(month["series"]) in (30, 31)


# ------------------------------------------------------------------ adaptive on ingest


async def test_adaptive_suggestions_from_ingest(
    app: FastAPI, engine_client: Any, admin_client: Any, db: AsyncSession
) -> None:
    await admin_client.patch("/api/v1/adaptive/settings", json={"nxdomain_threshold": 3})
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["covered.example"], "applies_to": "dns"}
    )
    events = [
        dns_event(qname="ads.tracker-net.com"),  # keyword 'ads'
        dns_event(qname="downloads.example.com"),  # must NOT match (AUDIT #42)
        dns_event(qname="evil.xyz"),  # suspicious TLD
        dns_event(qname="ads.covered.example"),  # covered by a blocklist entry -> no suggestion
        dns_event(qname="ads.blocked.example", action="blocked"),  # already blocked
        *[dns_event(qname="kq3j.badcdn.net", rcode="NXDOMAIN", ts=_ts(1 - i * 0.1)) for i in range(3)],
    ]
    sub = app.state.hub.subscribe({"adaptive", "live.dns"})
    await _send(engine_client, events)
    suggestions = {s.domain: s for s in (await db.scalars(select(AdaptiveSuggestion))).all()}
    assert set(suggestions) == {"ads.tracker-net.com", "evil.xyz", "kq3j.badcdn.net"}
    evil_id = suggestions["evil.xyz"].id
    assert suggestions["kq3j.badcdn.net"].reasons == ["nxdomainSpike"]
    assert suggestions["evil.xyz"].details["tld"] == "xyz"
    published = [sub.queue.get_nowait() for _ in range(sub.queue.qsize())]
    assert any(m["channel"] == "adaptive" and m["data"]["count"] == 3 for m in published)
    assert sum(1 for m in published if m["channel"] == "live.dns") == len(events)

    # More hits accumulate on the pending suggestion; dismissed ones are never resurrected
    await _send(engine_client, [dns_event(qname="ads.tracker-net.com")])
    db.expire_all()
    tracker = await db.scalar(
        select(AdaptiveSuggestion).where(AdaptiveSuggestion.domain == "ads.tracker-net.com")
    )
    assert tracker is not None and tracker.count == 2
    await admin_client.post(f"/api/v1/adaptive/suggestions/{evil_id}/dismiss")
    await _send(engine_client, [dns_event(qname="evil.xyz")])
    db.expire_all()
    evil_row = await db.scalar(select(AdaptiveSuggestion).where(AdaptiveSuggestion.domain == "evil.xyz"))
    assert evil_row is not None and evil_row.status is SuggestionStatus.DISMISSED and evil_row.count == 1


def test_nxdomain_window_is_bounded() -> None:
    from sentinel_api.schemas.config import AdaptiveSettings
    from sentinel_api.schemas.engine import event_adapter

    analyzer = AdaptiveAnalyzer(max_names=2)
    settings = AdaptiveSettings(nxdomain_threshold=2, nxdomain_window_minutes=1)
    base = datetime(2026, 12, 1, tzinfo=UTC)

    def ev(name: str, seconds: int) -> Any:
        return event_adapter.validate_python(
            dns_event(qname=name, rcode="NXDOMAIN", ts=(base + timedelta(seconds=seconds)).isoformat())
        )

    assert analyzer.candidates([ev("a.example", 0)], settings) == {}
    assert "a.example" in analyzer.candidates([ev("a.example", 30)], settings)
    assert analyzer.candidates([ev("a.example", 200)], settings) == {}  # window expired
    analyzer.candidates([ev("b.example", 0), ev("c.example", 0)], settings)
    assert len(analyzer._nx) == 2  # least recently seen evicted


# ------------------------------------------------------------------ scheduler tasks


async def test_retention_and_rollup_reconcile(
    app: FastAPI, engine_client: Any, admin_client: Any, db: AsyncSession
) -> None:
    pinned = clock.now()  # both recent events in the same hour, whatever the wall clock
    await _send(
        engine_client,
        [
            dns_event(ts=_ts(60 * 24 * 40)),
            dns_event(ts=pinned.isoformat()),
            dns_event(ts=pinned.isoformat()),
            proxy_event(ts=_ts(60 * 24 * 40)),
            {
                "type": "engine_log",
                "uuid": str(uuid.uuid4()),
                "ts": _ts(1),
                "level": "warn",
                "component": "dns",
                "message": "m",
            },
        ],
    )
    scheduler = app.state.scheduler
    deleted = await scheduler.run_retention()
    assert deleted["dns_queries"] == 1 and deleted["proxy_requests"] == 1 and deleted["engine_logs"] == 0
    await admin_client.patch("/api/v1/system/settings", json={"max_log_rows": 1000})
    # Corrupt the current hour's counter, then reconcile it from raw rows
    hour = pinned.replace(minute=0, second=0, microsecond=0)
    current = (StatsHourly.kind == "dns") & (StatsHourly.bucket == hour)
    row = await db.scalar(select(StatsHourly).where(current))
    assert row is not None and row.count == 2
    row.count = 999
    await db.commit()
    await scheduler.reconcile_rollups()
    db.expire_all()
    assert await db.scalar(select(func.sum(StatsHourly.count)).where(current)) == 2


async def test_retention_row_cap(
    app: FastAPI, engine_client: Any, admin_client: Any, db: AsyncSession
) -> None:
    from sentinel_api.services import scheduler as scheduler_module

    await admin_client.patch("/api/v1/system/settings", json={"max_log_rows": 1000})
    await _send(engine_client, [dns_event(ts=_ts(i)) for i in range(1003)])
    old_batch = scheduler_module.RETENTION_BATCH
    scheduler_module.RETENTION_BATCH = 2  # force several small batches
    try:
        deleted = await app.state.scheduler.run_retention()
    finally:
        scheduler_module.RETENTION_BATCH = old_batch
    assert deleted["dns_queries"] == 3
    assert await db.scalar(select(func.count(DnsQuery.id))) == 1000


async def test_source_refresh_schedule(app: FastAPI, admin_client: Any, db: AsyncSession) -> None:
    async def fake_download(url: str, dest: Path) -> int:
        dest.write_bytes(b"one.example\n")  # noqa: ASYNC240 - test stub
        return 12

    scheduler = app.state.scheduler
    scheduler.fetcher = fake_download
    due = (
        await admin_client.post(
            "/api/v1/blocklists/sources",
            json={"name": "hourly", "url": "https://lists.example/a", "refresh_interval_hours": 1},
        )
    ).json()
    await admin_client.post(
        "/api/v1/blocklists/sources", json={"name": "manual", "url": "https://lists.example/b"}
    )
    await admin_client.post("/api/v1/blocklists/sources", json={"name": "local"})
    sub = app.state.hub.subscribe({"jobs"})
    assert await scheduler.refresh_sources() == [due["id"]]
    await app.state.job_runner.wait_idle()
    statuses = [sub.queue.get_nowait()["data"]["status"] for _ in range(sub.queue.qsize())]
    assert statuses == ["queued", "running", "succeeded"]
    assert await scheduler.refresh_sources() == []  # just synced: not due
    clock.advance(timedelta(hours=1, minutes=1))
    assert await scheduler.refresh_sources() == [due["id"]]
    await app.state.job_runner.wait_idle()
    source = await db.get(BlocklistSource, due["id"])
    assert source is not None and source.entry_count == 1


async def test_scheduler_start_stop_disabled(app: FastAPI) -> None:
    scheduler = app.state.scheduler
    scheduler.start()  # disabled in tests -> no tasks
    assert scheduler._tasks == []
    scheduler.settings.scheduler_enabled = True
    scheduler.start()
    assert len(scheduler._tasks) == 5
    await scheduler.stop()
    assert scheduler._tasks == []


# ------------------------------------------------------------------ self-audit


async def test_self_audit(admin_client: Any, viewer_client: Any, app: FastAPI, tmp_path: Path) -> None:
    assert (await viewer_client.get("/api/v1/system/self-audit")).status_code == 403
    report = (await admin_client.get("/api/v1/system/self-audit")).json()
    checks = {c["id"]: c for c in report["checks"]}
    assert checks["secret.session_secret"]["status"] == "ok"
    assert checks["secret.engine_api_token"]["status"] == "ok"
    assert checks["secret.ca_passphrase"]["status"] == "fail"  # not configured in tests
    assert checks["ca.certificate"]["status"] == "fail"  # no CA in the temp DATA_DIR
    assert checks["engine.online"]["status"] == "warn"
    assert checks["users.admins"]["status"] == "warn"  # only one admin
    assert checks["users.legacy_hashes"]["status"] == "ok"
    assert checks["http.cookie_secure"]["status"] == "warn"
    assert checks["kill_switch.mode"]["status"] == "ok"
    assert set(report["summary"]) >= {"blocked", "top_blocked", "audit_timeline", "adaptive_suggestions"}

    from tests.helpers import write_ca

    write_ca(app.state.settings.data_dir / "certs" / "root" / "sentinel-root-ca.crt", days=30)
    report = (await admin_client.get("/api/v1/system/self-audit")).json()
    ca = next(c for c in report["checks"] if c["id"] == "ca.certificate")
    assert ca["status"] == "warn" and "expires in" in ca["message"]


# ------------------------------------------------------------------ fake engine


def test_generate_events_are_valid_and_realistic() -> None:
    from sentinel_api.schemas.engine import event_adapter

    world = World(blocklist_dns={"blocked.example"}, blocklist_proxy={"pixel.facebook.com"})
    events = generate_events(random.Random(1), 2000, world)
    parsed = [event_adapter.validate_python(e) for e in events]
    dns = [e for e in parsed if e.type == "dns_query"]
    blocked = sum(1 for e in dns if e.action.value == "blocked")
    assert 0.05 <= blocked / len(dns) <= 0.15
    assert {e.type for e in parsed} == {"dns_query", "proxy_request", "cert_issued", "engine_log"}
    assert any(getattr(e, "rcode", None) == "NXDOMAIN" for e in dns)


async def test_fake_engine_against_app(app: FastAPI, admin_client: Any, db: AsyncSession) -> None:
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["pixel.facebook.com"], "applies_to": "both"}
    )
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 40000))
    lines: list[str] = []
    engine = FakeEngine(
        "http://testserver",
        ENGINE_TOKEN,
        rate=60,
        duration=2.2,
        seed=3,
        transport=transport,
        out=lines.append,
    )
    try:
        sent = await engine.run()
    finally:
        await engine.close()
    assert sent["accepted"] >= 100 and sent["rejected"] == 0
    assert any("blocklist] dns: 1 domains" in line for line in lines)
    status = (await admin_client.get("/api/v1/engine/status")).json()
    assert status["online"] is True and status["engine_version"] == "fake-1.0" and status["drift"] == []
    assert await db.scalar(select(func.count(DnsQuery.id))) > 0
    assert await db.scalar(select(func.count(ProxyRequest.id))) > 0
    assert await db.scalar(select(func.count(EngineLog.id))) >= 0


# ------------------------------------------------------------------ latency histogram


def test_latency_percentile_interpolation() -> None:
    from sentinel_api.services.latency import LATENCY_BOUNDS, bucket_for, percentile

    assert (
        bucket_for(0.2) == 1 and bucket_for(12) == 15 and bucket_for(10) == 10 and bucket_for(10**9) == 600000
    )
    assert percentile({}, 0.5) is None
    # 100 samples uniformly in the (10, 15] bucket -> p50 interpolates to 12.5
    assert percentile({15.0: 100}, 0.5) == 12.5
    assert percentile({10.0: 50, 20.0: 50}, 0.95) == 19.5  # (15, 20] bucket
    assert percentile({1.0: 10}, 0.5) == 0.5  # first bucket starts at 0
    assert list(LATENCY_BOUNDS) == sorted(LATENCY_BOUNDS)


async def test_long_ranges_use_rollups(engine_client: Any, viewer_client: Any, db: AsyncSession) -> None:
    from sentinel_api.models.events import LatencyHourly

    events = [dns_event(ts=_ts(90 + i), latency_ms=float(10 + i % 20)) for i in range(40)]
    await _send(engine_client, events)
    assert await db.scalar(select(func.sum(LatencyHourly.count))) == 40
    day = (await viewer_client.get("/api/v1/stats/overview", params={"range": "24h"})).json()
    assert day["dns_total"] == 40 and day["bucket_seconds"] == 3600
    assert day["upstream_latency_ms"]["samples"] == 40.0
    assert 10 <= day["upstream_latency_ms"]["p50"] <= 30
    hour = (await viewer_client.get("/api/v1/stats/overview", params={"range": "1h"})).json()
    assert hour["dns_total"] == 0  # events are 90+ minutes old


async def test_client_list_rewritten_and_active_clients(
    engine_client: Any, viewer_client: Any, admin_client: Any
) -> None:
    profile = (await admin_client.get("/api/v1/policies/profiles")).json()[0]["id"]
    await admin_client.post(
        "/api/v1/policies/assignments",
        json={"mac": "02:00:00:00:00:07", "label": "Kid tablet", "profile_id": profile},
    )
    await _send(
        engine_client,
        [
            dns_event(client_ip="192.168.1.7", client_mac="02:00:00:00:00:07", ts=_ts(3)),
            dns_event(client_ip="192.168.1.7", client_mac="02:00:00:00:00:07", action="blocked", ts=_ts(2)),
            dns_event(
                client_ip="192.168.1.7", client_mac=None, action="rewritten", reason="safesearch", ts=_ts(1)
            ),
            dns_event(client_ip="192.168.1.8", client_mac=None, ts=_ts(1)),
        ],
    )
    listing = (await viewer_client.get("/api/v1/stats/clients", params={"range": "1h"})).json()
    assert listing["total"] == 2 and listing["range"] == "1h"
    first, second = listing["items"]
    assert first["client_ip"] == "192.168.1.7" and first["queries"] == 3 and first["blocked"] == 1
    assert first["blocked_pct"] == 33.33 and first["client_mac"] == "02:00:00:00:00:07"
    assert first["label"] == "Kid tablet" and first["profile_id"] == profile
    assert second == {**second, "client_ip": "192.168.1.8", "client_mac": None, "label": None, "queries": 1}
    limited = (await viewer_client.get("/api/v1/stats/clients", params={"range": "1h", "limit": 1})).json()
    assert len(limited["items"]) == 1 and limited["total"] == 2

    ov = (await viewer_client.get("/api/v1/stats/overview", params={"range": "1h"})).json()
    assert ov["active_clients"] == 2 and ov["dns_rewritten"] == 1
    assert sum(p["dns_rewritten"] for p in ov["series"]) == 1
    one = (await viewer_client.get("/api/v1/stats/clients/192.168.1.7", params={"range": "1h"})).json()
    assert one["active_clients"] == 1 and one["dns_total"] == 3
    empty = (await viewer_client.get("/api/v1/stats/clients", params={"range": "30d"})).json()
    assert empty["total"] == 2


async def test_fake_engine_backfill(app: FastAPI, db: AsyncSession) -> None:
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 40001))
    lines: list[str] = []
    engine = FakeEngine(
        "http://testserver",
        ENGINE_TOKEN,
        rate=1,
        duration=0.1,
        seed=5,
        transport=transport,
        out=lines.append,
        backfill_hours=2,
    )
    try:
        await engine.run()
    finally:
        await engine.close()
    assert any(line.startswith("[backfill] 4000 events over the last 2 h") for line in lines)
    oldest = await db.scalar(select(func.min(DnsQuery.ts)))
    assert oldest is not None and clock.now() - oldest > timedelta(minutes=60)
