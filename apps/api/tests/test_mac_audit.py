from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.models.audit_event import AuditEvent
from sentinel_api.services.mac_service import InvalidMacError, normalize_mac
from tests.conftest import Accounts

MAC = "/api/v1/mac-allowlist"
AUDIT = "/api/v1/audit/events"


@pytest.mark.parametrize(
    "raw",
    ["02:1A:2b:3c:4d:5e", "02-1a-2b-3c-4d-5e", "021a.2b3c.4d5e", "021A2B3C4D5E", "  02:1a:2b:3c:4d:5e  "],
)
def test_normalize_mac_formats(raw: str) -> None:
    assert normalize_mac(raw) == "02:1a:2b:3c:4d:5e"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "02:1a:2b:3c:4d",
        "02:1a-2b:3c:4d:5e",
        "zz:1a:2b:3c:4d:5e",
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
        "01:00:5e:00:00:01",
    ],
)
def test_normalize_mac_rejects(raw: str) -> None:
    with pytest.raises(InvalidMacError):
        normalize_mac(raw)


async def test_mac_crud(admin_client: Any, accounts: Accounts) -> None:
    uid = accounts.viewer.id
    res = await admin_client.post(
        MAC, json={"user_id": uid, "mac": "AA-BB-CC-DD-EE-FF".replace("AA", "AC"), "description": " laptop "}
    )
    assert res.status_code == 201
    entry = res.json()
    assert (
        entry["mac"] == "ac:bb:cc:dd:ee:ff"
        and entry["username"] == "viewer"
        and entry["description"] == "laptop"
    )
    assert entry["created_by_user_id"] == accounts.admin.id

    dup = await admin_client.post(MAC, json={"user_id": uid, "mac": "acbb.ccdd.eeff"})
    assert dup.status_code == 409 and dup.json()["error"]["code"] == "mac_exists"
    bad = await admin_client.post(MAC, json={"user_id": uid, "mac": "not-a-mac-address"})
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_mac"
    missing = await admin_client.post(MAC, json={"user_id": 999, "mac": "02:00:00:00:00:09"})
    assert missing.status_code == 404

    await admin_client.post(MAC, json={"user_id": accounts.admin.id, "mac": "02:00:00:00:00:02"})
    assert (await admin_client.get(MAC)).json()["total"] == 2
    only_viewer = (await admin_client.get(MAC, params={"user_id": uid})).json()
    assert [e["mac"] for e in only_viewer["items"]] == ["ac:bb:cc:dd:ee:ff"]

    assert (await admin_client.delete(f"{MAC}/{entry['id']}")).status_code == 204
    assert (await admin_client.delete(f"{MAC}/{entry['id']}")).status_code == 404


async def test_audit_actor_comes_from_session_not_headers(
    admin_client: Any, accounts: Accounts, db: AsyncSession
) -> None:
    res = await admin_client.post(
        "/api/v1/users",
        json={"username": "dave", "password": "dave-password-12"},
        headers={"X-User": "evil", "X-Session-Id": "forged", "X-Forwarded-For": "6.6.6.6"},
    )
    assert res.status_code == 201
    event = await db.scalar(
        select(AuditEvent).where(AuditEvent.action == "user.create").order_by(AuditEvent.id.desc())
    )
    assert event is not None
    assert event.actor_username == "admin" and event.actor_user_id == accounts.admin.id
    assert event.ip == "10.0.0.1"  # peer address; untrusted X-Forwarded-For ignored
    assert event.result == "success" and event.target_type == "user"
    assert event.request_id and event.user_agent


async def test_audit_listing_filters_and_pagination(admin_client: Any, viewer_client: Any) -> None:
    await viewer_client.get("/api/v1/users")  # denied -> recorded
    all_events = (await admin_client.get(AUDIT)).json()
    assert all_events["total"] >= 3
    actions = [e["action"] for e in all_events["items"]]
    assert "access.denied" in actions and "auth.login" in actions
    ids = [e["id"] for e in all_events["items"]]
    assert ids == sorted(ids, reverse=True)  # newest first

    denied = (await admin_client.get(AUDIT, params={"result": "denied"})).json()
    assert denied["total"] == 1 and denied["items"][0]["actor_username"] == "viewer"
    assert (await admin_client.get(AUDIT, params={"actor": "viewer", "action": "auth.login"})).json()[
        "total"
    ] == 1
    assert (await admin_client.get(AUDIT, params={"limit": 1})).json()["limit"] == 1
    assert (await admin_client.get(AUDIT, params={"limit": 9999})).json()["limit"] == 500
    future = (await admin_client.get(AUDIT, params={"from": "2999-01-01T00:00:00"})).json()
    assert future["total"] == 0
    past = (await admin_client.get(AUDIT, params={"to": "2000-01-01T00:00:00Z"})).json()
    assert past["total"] == 0
    assert (await admin_client.get(AUDIT, params={"result": "bogus"})).status_code == 422
