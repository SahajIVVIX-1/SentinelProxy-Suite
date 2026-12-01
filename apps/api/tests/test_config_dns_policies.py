from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from tests.conftest import Accounts
from tests.helpers import last_event, version

UP = "/api/v1/dns/upstreams"
SS = "/api/v1/safesearch"
PROFILES = "/api/v1/policies/profiles"
DEVICES = "/api/v1/policies/assignments"


# ------------------------------------------------------------------ upstreams


async def test_upstream_crud_and_failover_order(
    admin_client: Any, db: AsyncSession, accounts: Accounts
) -> None:
    v0 = await version(admin_client)
    a = (await admin_client.post(UP, json={"name": "Quad9", "address": "9.9.9.9", "priority": 20})).json()
    b = (
        await admin_client.post(UP, json={"name": "CF v6", "address": "2606:4700:4700::1111", "priority": 10})
    ).json()
    assert b["address"] == "2606:4700:4700::1111" and a["port"] == 53 and a["protocol"] == "udp"
    assert [u["name"] for u in (await admin_client.get(UP)).json()] == ["CF v6", "Quad9"]  # by priority
    assert await version(admin_client) == v0 + 2
    event = await last_event(db, "config.dns.upstream.create")
    assert event.actor_username == "admin"

    res = await admin_client.patch(f"{UP}/{a['id']}", json={"priority": 5, "selected": False})
    assert res.json()["priority"] == 5 and res.json()["selected"] is False
    assert [u["name"] for u in (await admin_client.get(UP)).json()] == ["Quad9", "CF v6"]
    assert await version(admin_client) == v0 + 3
    assert (await admin_client.patch(f"{UP}/{a['id']}", json={"priority": 5})).status_code == 200  # no-op
    assert await version(admin_client) == v0 + 3

    dup = await admin_client.post(UP, json={"name": "again", "address": "9.9.9.9"})
    assert dup.status_code == 409 and dup.json()["error"]["code"] == "upstream_exists"
    assert (await admin_client.delete(f"{UP}/{a['id']}")).status_code == 204
    assert (await admin_client.delete(f"{UP}/{a['id']}")).status_code == 404
    assert await version(admin_client) == v0 + 4


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "x", "address": "not-an-ip"},
        {"name": "x", "address": "1.2.3.4", "port": 0},
        {"name": "x", "address": "1.2.3.4", "port": 65536},
        {"name": "x", "address": "0.0.0.0"},  # noqa: S104 - rejected input, not a bind
        {"name": "x", "address": "224.0.0.1"},
        {"name": "x", "address": "1.2.3.4", "protocol": "doh"},
        {"name": "x", "address": "1.2.3.4", "protocol": "tcp"},
        {"name": "", "address": "1.2.3.4"},
        {"name": "x", "address": "1.2.3.4", "extra": True},
    ],
)
async def test_upstream_validation(admin_client: Any, payload: dict[str, Any]) -> None:
    res = await admin_client.post(UP, json=payload)
    assert res.status_code == 422


async def test_upstream_viewer_and_csrf(viewer_client: Any, admin_client: Any) -> None:
    assert (await viewer_client.get(UP)).status_code == 200
    assert (await viewer_client.post(UP, json={"name": "x", "address": "1.1.1.1"})).status_code == 403
    admin_client.headers.pop("X-CSRF-Token")
    assert (await admin_client.post(UP, json={"name": "x", "address": "1.1.1.1"})).status_code == 403


# ------------------------------------------------------------------ SafeSearch


async def test_safesearch_seeded_mappings(admin_client: Any) -> None:
    data = (await admin_client.get(SS)).json()
    assert data["enabled"] is True
    rewrites = {r["host"]: r["target"] for r in data["rewrites"]}
    for host in ("google.com", "www.google.com", "google.co.in", "www.google.co.uk"):
        assert rewrites[host] == "forcesafesearch.google.com"
    for host in ("youtube.com", "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com"):
        assert rewrites[host] == "restrict.youtube.com"
    assert rewrites["www.bing.com"] == "strict.bing.com"
    assert rewrites["duckduckgo.com"] == "safe.duckduckgo.com"
    assert all(r["builtin"] for r in data["rewrites"])


async def test_safesearch_rewrite_crud(admin_client: Any) -> None:
    v0 = await version(admin_client)
    created = await admin_client.post(
        f"{SS}/rewrites", json={"host": "Google.Example", "target": "safe.example"}
    )
    assert created.status_code == 201 and created.json()["host"] == "google.example"
    rid = created.json()["id"]
    assert (
        await admin_client.post(f"{SS}/rewrites", json={"host": "google.example", "target": "x.example"})
    ).status_code == 409
    assert (
        await admin_client.post(f"{SS}/rewrites", json={"host": "a.example", "target": "a.example"})
    ).status_code == 422
    assert (
        await admin_client.post(f"{SS}/rewrites", json={"host": "bad host", "target": "a.example"})
    ).status_code == 422
    assert (
        await admin_client.patch(f"{SS}/rewrites/{rid}", json={"target": "google.example"})
    ).status_code == 422
    assert (await admin_client.patch(f"{SS}/rewrites/{rid}", json={"enabled": False})).json()[
        "enabled"
    ] is False
    assert (await admin_client.delete(f"{SS}/rewrites/{rid}")).status_code == 204
    assert await version(admin_client) == v0 + 3
    builtin = (await admin_client.get(SS)).json()["rewrites"][0]
    res = await admin_client.delete(f"{SS}/rewrites/{builtin['id']}")
    assert res.status_code == 409 and res.json()["error"]["code"] == "builtin"
    assert (
        await admin_client.patch(f"{SS}/rewrites/{builtin['id']}", json={"enabled": False})
    ).status_code == 200
    assert (await admin_client.patch(f"{SS}/rewrites/9999", json={"enabled": False})).status_code == 404


# ------------------------------------------------------------------ profiles


async def test_builtin_profiles(admin_client: Any) -> None:
    profiles = {p["name"]: p for p in (await admin_client.get(PROFILES)).json()}
    assert set(profiles) == {"kids", "guest", "work"}
    assert profiles["kids"]["safe_search"] and profiles["kids"]["block_trackers"]
    assert profiles["work"]["block_trackers"] is False
    assert (
        profiles["kids"]["timezone"] == "Asia/Kolkata"
        and profiles["kids"]["out_of_schedule_action"] == "block"
    )
    kid = profiles["kids"]["id"]
    assert (await admin_client.patch(f"{PROFILES}/{kid}", json={"name": "children"})).status_code == 409
    assert (await admin_client.delete(f"{PROFILES}/{kid}")).status_code == 409
    res = await admin_client.patch(
        f"{PROFILES}/{kid}", json={"blocked_domains": ["Games.Example", "*.games.example"]}
    )
    assert res.status_code == 200 and res.json()["blocked_domains"] == ["games.example"]


async def test_custom_profile_with_schedule(admin_client: Any, db: AsyncSession) -> None:
    v0 = await version(admin_client)
    body = {
        "name": "Homework",
        "block_trackers": True,
        "blocked_categories": ["social", "games"],
        "schedule": {
            "mon": [{"start": "16:00", "end": "18:00"}, {"start": "08:00", "end": "12:00"}],
            "sun": [{"start": "00:00", "end": "24:00"}],
        },
        "timezone": "Europe/London",
        "out_of_schedule_action": "allow",
    }
    res = await admin_client.post(PROFILES, json=body)
    assert res.status_code == 201, res.text
    profile = res.json()
    assert profile["schedule"]["mon"][0]["start"] == "08:00"  # sorted
    assert (await admin_client.get(f"{PROFILES}/{profile['id']}")).json()["name"] == "Homework"
    assert (await admin_client.post(PROFILES, json={"name": "homework"})).status_code == 409
    assert await version(admin_client) == v0 + 1
    assert (await last_event(db, "config.policy.profile.create")).actor_username == "admin"
    assert (await admin_client.delete(f"{PROFILES}/{profile['id']}")).status_code == 204
    assert (await admin_client.get(f"{PROFILES}/{profile['id']}")).status_code == 404


@pytest.mark.parametrize(
    "schedule",
    [
        {"mon": [{"start": "08:00", "end": "12:00"}, {"start": "11:00", "end": "13:00"}]},  # overlap
        {"mon": [{"start": "12:00", "end": "08:00"}]},  # end before start
        {"mon": [{"start": "08:00", "end": "08:00"}]},  # empty window
        {"mon": [{"start": "8:00", "end": "12:00"}]},  # not HH:MM
        {"mon": [{"start": "08:00", "end": "25:00"}]},
        {"mon": [{"start": "24:00", "end": "24:00"}]},
        {"funday": [{"start": "08:00", "end": "12:00"}]},
        {"mon": [{"start": "08:00"}]},
    ],
)
async def test_schedule_validation(admin_client: Any, schedule: dict[str, Any]) -> None:
    res = await admin_client.post(PROFILES, json={"name": "bad", "schedule": schedule})
    assert res.status_code == 422, res.text


async def test_touching_windows_allowed_and_timezone_checked(admin_client: Any) -> None:
    ok = await admin_client.post(
        PROFILES,
        json={
            "name": "touch",
            "schedule": {"tue": [{"start": "08:00", "end": "12:00"}, {"start": "12:00", "end": "13:00"}]},
        },
    )
    assert ok.status_code == 201
    assert (
        await admin_client.post(PROFILES, json={"name": "tz", "timezone": "Mars/Base"})
    ).status_code == 422
    assert (
        await admin_client.post(PROFILES, json={"name": "cat", "blocked_categories": ["Bad Cat"]})
    ).status_code == 422


# ------------------------------------------------------------------ device assignments


async def test_device_assignments(admin_client: Any, db: AsyncSession) -> None:
    profiles = {p["name"]: p["id"] for p in (await admin_client.get(PROFILES)).json()}
    v0 = await version(admin_client)
    res = await admin_client.post(
        DEVICES,
        json={
            "mac": "AA-BB-CC-00-11-22",
            "label": "tablet",
            "profile_id": profiles["kids"],
            "privacy_shield": True,
        },
    )
    assert res.status_code == 201
    device = res.json()
    assert device["mac"] == "aa:bb:cc:00:11:22" and device["privacy_shield"] is True
    by_ip = await admin_client.post(DEVICES, json={"ip": "192.168.1.50", "profile_id": profiles["guest"]})
    assert by_ip.status_code == 201
    assert (
        await admin_client.post(DEVICES, json={"mac": "aabb.cc00.1122", "profile_id": profiles["work"]})
    ).status_code == 409
    assert (await admin_client.post(DEVICES, json={"profile_id": profiles["work"]})).status_code == 422
    assert (
        await admin_client.post(DEVICES, json={"mac": "zz", "profile_id": profiles["work"]})
    ).status_code == 422
    assert (await admin_client.post(DEVICES, json={"ip": "1.2.3.4", "profile_id": 999})).status_code == 404
    res = await admin_client.patch(
        f"{DEVICES}/{device['id']}", json={"profile_id": profiles["work"], "label": "old tablet"}
    )
    assert res.json()["profile_id"] == profiles["work"]
    assert (await admin_client.patch(f"{DEVICES}/{device['id']}", json={"mac": None})).status_code == 422
    assert await version(admin_client) == v0 + 3
    assert len((await admin_client.get(DEVICES)).json()) == 2

    custom = (await admin_client.post(PROFILES, json={"name": "inuse"})).json()
    await admin_client.patch(f"{DEVICES}/{by_ip.json()['id']}", json={"profile_id": custom["id"]})
    res = await admin_client.delete(f"{PROFILES}/{custom['id']}")
    assert res.status_code == 409 and res.json()["error"]["code"] == "profile_in_use"
    assert (await admin_client.delete(f"{DEVICES}/{by_ip.json()['id']}")).status_code == 204
    assert (await admin_client.delete(f"{PROFILES}/{custom['id']}")).status_code == 204
    assert (await last_event(db, "config.policy.assignment.delete")).actor_username == "admin"
