"""Singleton settings documents: dns, safesearch, proxy, adaptive, system."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from tests.conftest import Accounts
from tests.helpers import count_events, last_event, version

# (GET/PATCH path, audit key, a valid change, invalid payloads)
DOCS = [
    (
        "/api/v1/dns/settings",
        "dns",
        {"listen_port": 5353, "block_response": "nxdomain"},
        [
            {"listen_port": 0},
            {"listen_port": 70000},
            {"block_response": "drop"},
            {"cache_min_ttl_seconds": 500, "cache_max_ttl_seconds": 100},
        ],
    ),
    ("/api/v1/safesearch", "safesearch", {"enabled": False}, [{"enabled": "maybe"}]),
    (
        "/api/v1/gateway/settings",
        "gateway",
        {"https_port": 5975, "use_standard_ports": True},
        [
            {"https_port": 0},
            {"https_port": 5956},
            {"https_port": 443, "use_standard_ports": True},  # check-ports: allow (invalid value)
        ],
    ),
    (
        "/api/v1/proxy/settings",
        "proxy",
        {"allowed_connect_ports": [443, 80, 443], "log_mode": "full_url"},
        [
            {"allowed_connect_ports": []},
            {"allowed_connect_ports": [0]},
            {"log_mode": "everything"},
            {"no_intercept_hosts": ["not a host"]},
            {"port": "x"},
        ],
    ),
    (
        "/api/v1/adaptive/settings",
        "adaptive",
        {"tracker_keywords": ["ads", "beacon"], "suspicious_tlds": [".ZIP", "top"]},
        [
            {"tracker_keywords": ["a"]},
            {"tracker_keywords": ["has space"]},
            {"nxdomain_threshold": 0},
            {"suspicious_tlds": ["-bad"]},
        ],
    ),
    (
        "/api/v1/system/settings",
        "system",
        {"kill_switch_mode": "full", "log_retention_days": 7},
        [
            {"kill_switch_mode": "half"},
            {"log_retention_days": 0},
            {"dashboard_hostname": "bad host"},
            {"max_log_rows": 10},
        ],
    ),
]
IDS = [d[1] for d in DOCS]


@pytest.mark.parametrize(("path", "key", "change", "invalid"), DOCS, ids=IDS)
async def test_settings_change_is_audited_and_bumps_version_once(
    admin_client: Any,
    db: AsyncSession,
    accounts: Accounts,
    path: str,
    key: str,
    change: dict[str, Any],
    invalid: Any,
) -> None:
    before = (await admin_client.get(path)).json()
    v0 = await version(admin_client)
    res = await admin_client.patch(path, json=change)
    assert res.status_code == 200, res.text
    assert res.json() != before
    assert await version(admin_client) == v0 + 1
    event = await last_event(db, f"config.{key}.update")
    assert event.actor_user_id == accounts.admin.id and event.actor_username == "admin"
    assert event.details is not None and event.details["changes"]

    # Same patch again changes nothing: no version bump, no new audit event.
    events = await count_events(db, f"config.{key}.update")
    assert (await admin_client.patch(path, json=change)).status_code == 200
    assert await version(admin_client) == v0 + 1
    assert await count_events(db, f"config.{key}.update") == events


@pytest.mark.parametrize(("path", "key", "change", "invalid"), DOCS, ids=IDS)
async def test_settings_validation_errors(
    admin_client: Any, path: str, key: str, change: Any, invalid: list[dict[str, Any]]
) -> None:
    v0 = await version(admin_client)
    for payload in [*invalid, {"no_such_field": 1}]:
        res = await admin_client.patch(path, json=payload)
        assert res.status_code == 422, (payload, res.text)
        assert res.json()["error"]["code"] == "validation_error"
    assert await version(admin_client) == v0


@pytest.mark.parametrize(("path", "key", "change", "invalid"), DOCS, ids=IDS)
async def test_settings_viewer_can_read_not_write(
    viewer_client: Any, path: str, key: str, change: dict[str, Any], invalid: Any
) -> None:
    assert (await viewer_client.get(path)).status_code == 200
    res = await viewer_client.patch(path, json=change)
    assert res.status_code == 403
    assert res.json()["error"]["code"] == "forbidden"


@pytest.mark.parametrize(("path", "key", "change", "invalid"), DOCS, ids=IDS)
async def test_settings_require_csrf(
    admin_client: Any, path: str, key: str, change: dict[str, Any], invalid: Any
) -> None:
    token = admin_client.headers.pop("X-CSRF-Token")
    res = await admin_client.patch(path, json=change)
    assert res.status_code == 403 and res.json()["error"]["code"] == "csrf_failed"
    admin_client.headers["X-CSRF-Token"] = token


async def test_defaults(admin_client: Any) -> None:
    dns = (await admin_client.get("/api/v1/dns/settings")).json()
    assert dns["block_response"] == "null_ip" and dns["listen_port"] == 53
    assert "load_balancing" not in dns  # dropped (AUDIT #40)
    proxy = (await admin_client.get("/api/v1/proxy/settings")).json()
    assert proxy["allowed_connect_ports"] == [80, 443, 8443]
    assert proxy["port"] == 5954  # shared/ports.json
    gateway = (await admin_client.get("/api/v1/gateway/settings")).json()
    assert gateway == {
        "https_port": 5955,
        "http_port": 5956,
        "use_standard_ports": False,
        "dashboard_url": "https://sentinel.local:5955/",
    }
    assert proxy["block_private_destinations"] is True and proxy["log_mode"] == "host_only"
    system = (await admin_client.get("/api/v1/system/settings")).json()
    assert system["kill_switch_mode"] == "off" and system["kill_switch_enabled"] is False
    assert system["log_retention_days"] == 30 and system["dashboard_hostname"] == "sentinel.local"
    adaptive = (await admin_client.get("/api/v1/adaptive/settings")).json()
    assert adaptive["tracker_keywords"] == ["ads", "track", "pixel", "analytics", "telemetry"]


async def test_normalization_on_write(admin_client: Any) -> None:
    proxy = (
        await admin_client.patch(
            "/api/v1/proxy/settings", json={"no_intercept_hosts": ["*.Bank.Example.", "bank.example.com"]}
        )
    ).json()
    assert proxy["no_intercept_hosts"] == ["bank.example"] or proxy["no_intercept_hosts"] == [
        "bank.example",
        "bank.example.com",
    ]
    adaptive = (
        await admin_client.patch(
            "/api/v1/adaptive/settings", json={"suspicious_tlds": [".ZIP", "zip", "top"]}
        )
    ).json()
    assert adaptive["suspicious_tlds"] == ["zip", "top"]
    system = (await admin_client.patch("/api/v1/system/settings", json={"kill_switch_mode": "full"})).json()
    assert system["kill_switch_enabled"] is True


async def test_block_page_needs_standard_ports(admin_client: Any) -> None:
    res = await admin_client.patch("/api/v1/dns/settings", json={"block_response": "block_page"})
    assert res.status_code == 422
    detail = res.json()["error"]["details"][0]
    assert detail["loc"] == ["body", "block_response"] and "80/443" in detail["msg"]

    res = await admin_client.patch("/api/v1/gateway/settings", json={"use_standard_ports": True})
    assert res.json()["dashboard_url"] == "https://sentinel.local/"
    res = await admin_client.patch("/api/v1/dns/settings", json={"block_response": "block_page"})
    assert res.status_code == 200 and res.json()["block_response"] == "block_page"

    # turning the standard ports off while the block page depends on them is refused
    res = await admin_client.patch("/api/v1/gateway/settings", json={"use_standard_ports": False})
    assert res.status_code == 422
    assert res.json()["error"]["details"][0]["loc"] == ["body", "use_standard_ports"]
    snap = (await admin_client.get("/api/v1/config/snapshot")).json()
    assert snap["gateway"]["use_standard_ports"] is True
