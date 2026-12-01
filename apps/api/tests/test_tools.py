"""Step 5b API additions: check-a-domain, adaptive evaluate, upstream test/reorder, CA certificate,
filtered log export, audit target filter + export, admin user view, config-change actor."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import dns.message
import dns.rcode
import dns.rrset
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.api.v1 import tools_routes
from sentinel_api.core.clock import clock
from sentinel_api.models.config import AdaptiveSuggestion
from tests.helpers import write_ca
from tests.test_engine_contract import dns_event, proxy_event

# ------------------------------------------------------------------ check a domain


async def test_check_domain(admin_client: Any, viewer_client: Any) -> None:
    await admin_client.post(
        "/api/v1/blocklists/entries", json={"domains": ["ads.example"], "applies_to": "dns"}
    )
    src = (
        await admin_client.post("/api/v1/blocklists/sources", json={"name": "list", "applies_to": "both"})
    ).json()
    files = {"file": ("l.txt", b"tracker.example\n", "text/plain")}
    job = (await admin_client.post(f"/api/v1/blocklists/sources/{src['id']}/import", files=files)).json()
    for _ in range(50):
        if (await admin_client.get(f"/api/v1/jobs/{job['id']}")).json()["status"] in ("succeeded", "failed"):
            break
        await __import__("asyncio").sleep(0.05)

    res = (await viewer_client.get("/api/v1/blocklists/check", params={"domain": "X.Ads.Example."})).json()
    assert res["domain"] == "x.ads.example" and res["blocked_dns"] and not res["blocked_proxy"]
    assert res["matches"][0]["domain"] == "ads.example" and res["matches"][0]["source_name"] is None

    res = (
        await viewer_client.get("/api/v1/blocklists/check", params={"domain": "cdn.tracker.example"})
    ).json()
    assert res["blocked_dns"] and res["blocked_proxy"] and res["matches"][0]["source_name"] == "list"
    await admin_client.patch(f"/api/v1/blocklists/sources/{src['id']}", json={"enabled": False})
    res = (
        await viewer_client.get("/api/v1/blocklists/check", params={"domain": "cdn.tracker.example"})
    ).json()
    assert not res["blocked_dns"] and res["matches"][0]["effective"] is False  # disabled source

    assert (await viewer_client.get("/api/v1/blocklists/check", params={"domain": "clean.example"})).json()[
        "matches"
    ] == []
    assert (
        await viewer_client.get("/api/v1/blocklists/check", params={"domain": "not a domain"})
    ).status_code == 422


# ------------------------------------------------------------------ adaptive evaluate


async def test_adaptive_evaluate(admin_client: Any, viewer_client: Any, db: AsyncSession) -> None:
    res = (await viewer_client.post("/api/v1/adaptive/evaluate", json={"domain": "ads.evil.xyz"})).json()
    rules = {r["rule"]: r for r in res["rules"]}
    assert rules["suspiciousTld"]["matched"] and "xyz" in rules["suspiciousTld"]["detail"]
    assert rules["trackerPattern"]["matched"] and "'ads'" in rules["trackerPattern"]["detail"]
    assert rules["nxdomainSpike"]["matched"] is None
    assert res["would_suggest"] and not res["already_blocked"] and res["suggestion_status"] is None

    clean = (
        await viewer_client.post("/api/v1/adaptive/evaluate", json={"domain": "downloads.example.com"})
    ).json()
    assert not clean["would_suggest"] and not any(r["matched"] for r in clean["rules"])

    await admin_client.post("/api/v1/blocklists/entries", json={"domains": ["evil.xyz"]})
    db.add(AdaptiveSuggestion(domain="ads.evil.xyz", reasons=["suspiciousTld"], score=1, count=1))
    await db.commit()
    blocked = (await viewer_client.post("/api/v1/adaptive/evaluate", json={"domain": "ads.evil.xyz"})).json()
    assert (
        blocked["already_blocked"]
        and not blocked["would_suggest"]
        and blocked["suggestion_status"] == "pending"
    )
    assert (
        await viewer_client.post("/api/v1/adaptive/evaluate", json={"domain": "a", "x": 1})
    ).status_code == 422


# ------------------------------------------------------------------ upstreams


async def test_reorder_upstreams(admin_client: Any, viewer_client: Any) -> None:
    ids = []
    for i, addr in enumerate(["1.1.1.1", "8.8.8.8", "9.9.9.9"]):
        res = await admin_client.post(
            "/api/v1/dns/upstreams", json={"name": f"u{i}", "address": addr, "priority": i}
        )
        ids.append(res.json()["id"])
    existing = [u["id"] for u in (await admin_client.get("/api/v1/dns/upstreams")).json()]
    order = [ids[2], *[i for i in existing if i != ids[2]]]
    v0 = (await admin_client.get("/api/v1/config/version")).json()["version"]
    res = await admin_client.post("/api/v1/dns/upstreams/reorder", json={"ids": order})
    assert res.status_code == 200 and [u["id"] for u in res.json()] == order
    assert [u["id"] for u in (await viewer_client.get("/api/v1/dns/upstreams")).json()] == order
    assert (await admin_client.get("/api/v1/config/version")).json()["version"] == v0 + 1  # one change
    await admin_client.post("/api/v1/dns/upstreams/reorder", json={"ids": order})
    assert (await admin_client.get("/api/v1/config/version")).json()["version"] == v0 + 1  # no-op
    for bad in ([order[0]], [*order, order[0]], [*order[:-1], 9999]):
        assert (
            await admin_client.post("/api/v1/dns/upstreams/reorder", json={"ids": bad})
        ).status_code == 422
    assert (await viewer_client.post("/api/v1/dns/upstreams/reorder", json={"ids": order})).status_code == 403


async def test_upstream_test(admin_client: Any, viewer_client: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    up = (
        await admin_client.post("/api/v1/dns/upstreams", json={"name": "t", "address": "192.0.2.53"})
    ).json()
    calls: list[tuple[str, int]] = []

    async def fake_udp(
        query: dns.message.Message,
        where: str,
        *,
        port: int,
        timeout: float,  # noqa: ASYNC109 - mirrors dnspython's signature
    ) -> dns.message.Message:
        calls.append((where, port))
        assert timeout == 2.0
        response = dns.message.make_response(query)
        response.answer.append(dns.rrset.from_text("example.com.", 60, "IN", "A", "93.184.215.14"))
        return response

    monkeypatch.setattr(tools_routes.dns.asyncquery, "udp", fake_udp)
    tools_routes.upstream_test_limiter._hits.clear()
    res = (await admin_client.post(f"/api/v1/dns/upstreams/{up['id']}/test")).json()
    assert res["ok"] and res["rcode"] == "NOERROR" and res["answers"] == ["93.184.215.14"]
    assert res["latency_ms"] is not None and calls == [("192.0.2.53", 53)]

    async def timeout_udp(*_: Any, **__: Any) -> None:
        raise dns.exception.Timeout

    monkeypatch.setattr(tools_routes.dns.asyncquery, "udp", timeout_udp)
    res = (
        await admin_client.post(
            f"/api/v1/dns/upstreams/{up['id']}/test", json={"qname": "a.example", "qtype": "AAAA"}
        )
    ).json()
    assert not res["ok"] and "2 s" in res["error"] and res["qtype"] == "AAAA"

    async def refused_udp(*_: Any, **__: Any) -> None:
        raise OSError("unreachable")

    monkeypatch.setattr(tools_routes.dns.asyncquery, "udp", refused_udp)
    res = (await admin_client.post(f"/api/v1/dns/upstreams/{up['id']}/test")).json()
    assert not res["ok"] and "unreachable" in res["error"]

    assert (await viewer_client.post(f"/api/v1/dns/upstreams/{up['id']}/test")).status_code == 403
    assert (await admin_client.post("/api/v1/dns/upstreams/9999/test")).status_code == 404
    assert (
        await admin_client.post(f"/api/v1/dns/upstreams/{up['id']}/test", json={"qtype": "ANY"})
    ).status_code == 422
    for _ in range(10):
        last = await admin_client.post(f"/api/v1/dns/upstreams/{up['id']}/test")
    assert last.status_code == 429 and int(last.headers["retry-after"]) >= 1
    clock.advance(timedelta(minutes=1, seconds=1))
    assert (await admin_client.post(f"/api/v1/dns/upstreams/{up['id']}/test")).status_code == 200


# ------------------------------------------------------------------ CA certificate


async def test_ca_certificate(viewer_client: Any, app: FastAPI, make_client: Any) -> None:
    missing = await viewer_client.get("/api/v1/system/ca-certificate")
    assert missing.status_code == 200 and missing.json()["present"] is False
    assert (
        await viewer_client.get("/api/v1/system/ca-certificate", params={"format": "pem"})
    ).status_code == 404
    path: Path = app.state.settings.data_dir / "certs" / "root" / "sentinel-root-ca.crt"
    write_ca(path, days=45)
    # A key accidentally in the same file must never be served
    path.write_bytes(path.read_bytes() + b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")  # noqa: ASYNC240 - test setup
    info = (await viewer_client.get("/api/v1/system/ca-certificate")).json()
    assert info["present"] is True and info["subject"] == "CN=Test CA" and 43 <= info["days_remaining"] <= 45
    assert len(info["fingerprint_sha256"].split(":")) == 32 and "PRIVATE" not in info["pem"]
    pem = await viewer_client.get("/api/v1/system/ca-certificate", params={"format": "pem"})
    assert pem.text.startswith("-----BEGIN CERTIFICATE-----") and "PRIVATE" not in pem.text
    assert "attachment" in pem.headers["content-disposition"]
    der = await viewer_client.get("/api/v1/system/ca-certificate", params={"format": "der"})
    assert der.content[:1] == b"\x30" and der.headers["content-type"] == "application/x-x509-ca-cert"
    assert (await make_client("10.0.0.9").get("/api/v1/system/ca-certificate")).status_code == 401
    path.write_text("garbage")  # noqa: ASYNC240 - test setup
    assert (await viewer_client.get("/api/v1/system/ca-certificate")).status_code == 500


# ------------------------------------------------------------------ exports


async def test_log_export_applies_filters(engine_client: Any, admin_client: Any) -> None:
    await engine_client.post(
        "/api/v1/engine/events",
        json={
            "events": [
                dns_event(qname="ads.example", action="blocked", reason="blocklist", client_ip="192.168.1.9"),
                dns_event(qname="news.example", client_ip="192.168.1.9"),
                dns_event(
                    qname="ads.example",
                    action="blocked",
                    reason="blocklist",
                    client_ip="192.168.1.8",
                    qtype="AAAA",
                ),
                proxy_event(method="post", host="api.example.com"),
                proxy_event(host="cdn.example.com"),
            ]
        },
    )
    rows = (
        await admin_client.get(
            "/api/v1/logs/export",
            params={"kind": "dns", "format": "ndjson", "action": "blocked", "client_ip": "192.168.1.9"},
        )
    ).text.splitlines()
    assert [json.loads(r)["qname"] for r in rows] == ["ads.example"]
    rows = (
        await admin_client.get(
            "/api/v1/logs/export",
            params={"kind": "dns", "format": "ndjson", "qtype": "AAAA", "domain": "ads"},
        )
    ).text.splitlines()
    assert [json.loads(r)["client_ip"] for r in rows] == ["192.168.1.8"]
    rows = (
        await admin_client.get(
            "/api/v1/logs/export", params={"kind": "proxy", "format": "ndjson", "method": "POST"}
        )
    ).text.splitlines()
    assert [json.loads(r)["host"] for r in rows] == ["api.example.com"]
    events = (await admin_client.get("/api/v1/audit/events", params={"action": "logs.export"})).json()[
        "items"
    ]
    assert events[0]["details"]["filters"] == {"method": "POST"}


async def test_audit_filters_and_export(admin_client: Any, viewer_client: Any, accounts: Any) -> None:
    await admin_client.patch("/api/v1/dns/settings", json={"listen_port": 5353})
    await admin_client.patch("/api/v1/proxy/settings", json={"port": 5310})
    prefix = (await admin_client.get("/api/v1/audit/events", params={"action": "config.*"})).json()
    assert prefix["total"] >= 2 and all(e["action"].startswith("config.") for e in prefix["items"])
    target = (await admin_client.get("/api/v1/audit/events", params={"target": "settings:proxy"})).json()
    assert target["total"] >= 1 and {(e["target_type"], e["target_id"]) for e in target["items"]} == {
        ("settings", "proxy")
    }
    by_id = (
        await admin_client.get("/api/v1/audit/events", params={"target": f"user:{accounts.viewer.id}"})
    ).json()
    assert all(e["target_id"] == str(accounts.viewer.id) for e in by_id["items"])
    weird = (await admin_client.get("/api/v1/audit/events", params={"action": "config_%*"})).json()
    assert weird["total"] == 0  # LIKE wildcards are escaped

    csv_rows = (
        await admin_client.get("/api/v1/audit/events/export", params={"action": "config.*"})
    ).text.splitlines()
    assert (
        csv_rows[0].startswith("id,timestamp,actor_username,action") and len(csv_rows) == prefix["total"] + 1
    )
    nd = (
        await admin_client.get(
            "/api/v1/audit/events/export", params={"format": "ndjson", "target": "settings:proxy"}
        )
    ).text
    record = json.loads(nd.splitlines()[0])
    assert record["target_id"] == "proxy" and isinstance(record["details"], dict)
    assert (await viewer_client.get("/api/v1/audit/events/export")).status_code == 403
    exports = (await admin_client.get("/api/v1/audit/events", params={"action": "audit.export"})).json()
    assert exports["total"] == 2


# ------------------------------------------------------------------ users admin view


async def test_users_admin_view(admin_client: Any, db: AsyncSession, accounts: Any, make_client: Any) -> None:
    from tests.conftest import ADMIN_PW, VIEWER_PW

    second = make_client("10.0.0.7")
    assert (
        await second.post("/api/v1/auth/login", json={"username": "viewer", "password": VIEWER_PW})
    ).status_code == 200
    accounts.viewer.password_hash = "$2b$12$" + "x" * 53  # pretend a v1 bcrypt hash
    await db.commit()
    users = {u["username"]: u for u in (await admin_client.get("/api/v1/users")).json()["items"]}
    assert users["viewer"]["active_sessions"] == 1 and users["viewer"]["legacy_bcrypt"] is True
    assert users["admin"]["active_sessions"] == 1 and users["admin"]["legacy_bcrypt"] is False
    one = (await admin_client.get(f"/api/v1/users/{accounts.viewer.id}")).json()
    assert one["active_sessions"] == 1 and "password_hash" not in one
    clock.advance(timedelta(minutes=31))  # idle sessions no longer count (the admin's included)
    fresh = make_client("10.0.0.8")
    assert (
        await fresh.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PW})
    ).status_code == 200
    fresh.headers["X-CSRF-Token"] = fresh.cookies.get("sp_csrf") or ""
    users = {u["username"]: u for u in (await fresh.get("/api/v1/users")).json()["items"]}
    assert users["viewer"]["active_sessions"] == 0


# ------------------------------------------------------------------ live config events carry the actor


async def test_config_event_includes_actor(app: FastAPI, admin_client: Any) -> None:
    scheduler = app.state.scheduler
    await scheduler.check_versions()
    sub = app.state.hub.subscribe({"config"})
    await admin_client.patch("/api/v1/dns/settings", json={"listen_port": 5354})
    await scheduler.check_versions()
    message = sub.queue.get_nowait()["data"]
    assert message["event"] == "config_changed"
    assert message["actor"] == "admin" and message["action"] == "config.dns.update"


async def test_about(viewer_client: Any, engine_client: Any, make_client: Any) -> None:
    info = (await viewer_client.get("/api/v1/system/about")).json()
    assert info["api_version"] and info["python_version"].startswith("3.") and info["engine_version"] is None
    assert info["config_version"] >= 1 and info["environment"] == "test"
    await engine_client.post(
        "/api/v1/engine/heartbeat",
        json={"engine_version": "5.0.1", "applied_config_version": 1, "uptime_seconds": 1},
    )
    assert (await viewer_client.get("/api/v1/system/about")).json()["engine_version"] == "5.0.1"
    assert (await make_client("10.0.0.9").get("/api/v1/system/about")).status_code == 401
