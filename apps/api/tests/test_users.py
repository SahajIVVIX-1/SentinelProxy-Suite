from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.errors import AppError
from sentinel_api.models.mac_allowlist import MacAllowlistEntry
from sentinel_api.models.session import UserSession
from sentinel_api.models.user import Role, User
from sentinel_api.services import user_service
from sentinel_api.services.auth_service import Principal
from sentinel_api.services.context import RequestContext
from tests.conftest import ADMIN_PW, VIEWER_PW, Accounts, ClientFactory, create, do_login

USERS = "/api/v1/users"


async def test_create_and_get_user(admin_client: Any) -> None:
    res = await admin_client.post(
        USERS, json={"username": "alice", "password": "alice-password-1", "role": "viewer"}
    )
    assert res.status_code == 201
    body = res.json()
    assert body["username"] == "alice" and body["role"] == "viewer" and body["has_password"] is True
    assert "password_hash" not in body
    got = await admin_client.get(f"{USERS}/{body['id']}")
    assert got.json()["username"] == "alice"
    assert (await admin_client.get(f"{USERS}/9999")).status_code == 404


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ({"username": "ab", "password": "long-enough-pass"}, "username_policy"),
        ({"username": "bad name!", "password": "long-enough-pass"}, "username_policy"),
        ({"username": "x" * 33, "password": "long-enough-pass"}, "username_policy"),
        ({"username": "bob@Chakhdi.local", "password": "long-enough-pass"}, "username_policy"),
        ({"username": "bob", "password": "short"}, "password_policy"),
        ({"username": "bob", "password": "p" * 129}, "password_policy"),
        ({"username": "bob", "password": "p" * 300}, "validation_error"),
        ({"username": "longusername1", "password": "LongUsername1"}, "password_policy"),
        ({"username": "bob", "password": "long-enough-pass", "role": "superuser"}, "validation_error"),
    ],
)
async def test_create_user_policy(admin_client: Any, payload: dict[str, str], code: str) -> None:
    res = await admin_client.post(USERS, json=payload)
    assert res.status_code == 422
    assert res.json()["error"]["code"] == code


async def test_no_special_case_usernames(admin_client: Any) -> None:
    # v1 allowed the literal 'Chakhdi' and *@Chakhdi.local; now only the generic pattern applies.
    assert (
        await admin_client.post(USERS, json={"username": "Chakhdi", "password": "chakhdi-pass-123"})
    ).status_code == 201


async def test_duplicate_username_is_case_insensitive(admin_client: Any) -> None:
    assert (
        await admin_client.post(USERS, json={"username": "carol", "password": "carol-password-1"})
    ).status_code == 201
    res = await admin_client.post(USERS, json={"username": "CAROL", "password": "carol-password-1"})
    assert res.status_code == 409
    assert res.json()["error"]["code"] == "username_taken"


async def test_list_users_pagination_capped(admin_client: Any, db: AsyncSession) -> None:
    for i in range(3):
        await create(db, f"user{i}", "some-password-1", Role.VIEWER)
    res = (await admin_client.get(USERS, params={"limit": 2, "offset": 1})).json()
    assert res["total"] == 5 and res["limit"] == 2 and res["offset"] == 1 and len(res["items"]) == 2
    capped = (await admin_client.get(USERS, params={"limit": 100000})).json()
    assert capped["limit"] == 500
    assert (await admin_client.get(USERS, params={"limit": 0})).status_code == 422
    filtered = (await admin_client.get(USERS, params={"role": "admin"})).json()
    assert [u["username"] for u in filtered["items"]] == ["admin"]
    assert (await admin_client.get(USERS, params={"q": "user"})).json()["total"] == 3


async def test_admin_cannot_demote_disable_or_delete_self(admin_client: Any, accounts: Accounts) -> None:
    me = accounts.admin.id
    for payload in ({"role": "viewer"}, {"disabled": True}):
        res = await admin_client.patch(f"{USERS}/{me}", json=payload)
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "cannot_modify_self"
    res = await admin_client.delete(f"{USERS}/{me}")
    assert res.status_code == 409 and res.json()["error"]["code"] == "cannot_modify_self"
    # No-op patch on self is fine
    assert (await admin_client.patch(f"{USERS}/{me}", json={"role": "admin"})).status_code == 200


async def test_last_admin_cannot_be_removed(db: AsyncSession, accounts: Accounts) -> None:
    """Via the API the caller is always another active admin, so this guards CLI/races: test the service."""
    dummy_session = UserSession(id="s", user_id=accounts.viewer.id, token_hash="0" * 64)
    principal = Principal(session=dummy_session, user=accounts.viewer)
    with pytest.raises(AppError) as exc:
        await user_service.delete_user(db, principal, accounts.admin.id, ctx=RequestContext())
    assert exc.value.code == "last_admin"
    for kwargs in ({"role": Role.VIEWER, "disabled": None}, {"role": None, "disabled": True}):
        with pytest.raises(AppError) as exc:
            await user_service.update_user(db, principal, accounts.admin.id, ctx=RequestContext(), **kwargs)
        assert exc.value.code == "last_admin"


async def test_demoting_another_admin_is_allowed_and_revokes_sessions(
    admin_client: Any, make_client: ClientFactory, db: AsyncSession
) -> None:
    other = await create(db, "admin2", "admin2-password-1", Role.ADMIN)
    c = make_client("10.9.0.1")
    await do_login(c, "admin2", "admin2-password-1")
    res = await admin_client.patch(f"{USERS}/{other.id}", json={"role": "viewer"})
    assert res.status_code == 200 and res.json()["role"] == "viewer"
    assert (await c.get("/api/v1/auth/me")).status_code == 401  # role change revoked their sessions


async def test_reset_password_revokes_sessions(
    admin_client: Any, viewer_client: Any, make_client: ClientFactory, accounts: Accounts
) -> None:
    url = f"{USERS}/{accounts.viewer.id}/reset-password"
    assert (await admin_client.post(url, json={"new_password": "viewer"})).status_code == 422
    assert (await admin_client.post(url, json={"new_password": "reset-password-12"})).status_code == 204
    assert (await viewer_client.get("/api/v1/auth/me")).status_code == 401
    c = make_client("10.9.0.2")
    await do_login(c, "viewer", "reset-password-12")


async def test_admin_reset_own_password_keeps_current_session(
    admin_client: Any, make_client: ClientFactory, accounts: Accounts
) -> None:
    other = make_client("10.9.0.3")
    await do_login(other, "admin", ADMIN_PW)
    res = await admin_client.post(
        f"{USERS}/{accounts.admin.id}/reset-password", json={"new_password": "new-admin-pass-1"}
    )
    assert res.status_code == 204
    assert (await admin_client.get("/api/v1/auth/me")).status_code == 200
    assert (await other.get("/api/v1/auth/me")).status_code == 401


async def test_delete_user_cascades(
    admin_client: Any, viewer_client: Any, accounts: Accounts, db: AsyncSession
) -> None:
    await admin_client.post(
        "/api/v1/mac-allowlist", json={"user_id": accounts.viewer.id, "mac": "02:00:00:00:00:01"}
    )
    assert (await admin_client.delete(f"{USERS}/{accounts.viewer.id}")).status_code == 204
    assert (await admin_client.delete(f"{USERS}/{accounts.viewer.id}")).status_code == 404
    assert (await viewer_client.get("/api/v1/auth/me")).status_code == 401
    assert await db.scalar(select(func.count()).select_from(MacAllowlistEntry)) == 0
    assert (
        await db.scalar(
            select(func.count()).select_from(UserSession).where(UserSession.user_id == accounts.viewer.id)
        )
        == 0
    )


async def test_user_sessions_admin_view_and_revoke_all(
    admin_client: Any, make_client: ClientFactory, accounts: Accounts
) -> None:
    clients = [make_client(f"10.9.1.{i}") for i in range(2)]
    for c in clients:
        await do_login(c, "viewer", VIEWER_PW)
    url = f"{USERS}/{accounts.viewer.id}/sessions"
    assert (await admin_client.get(url)).json()["total"] == 2
    res = await admin_client.delete(url)
    assert res.json() == {"revoked": 2}
    for c in clients:
        assert (await c.get("/api/v1/auth/me")).status_code == 401
    assert (await admin_client.get(f"{USERS}/999/sessions")).status_code == 404
    # Revoking all of my own sessions keeps the one I'm using
    assert (await admin_client.delete(f"{USERS}/{accounts.admin.id}/sessions")).status_code == 200
    assert (await admin_client.get("/api/v1/auth/me")).status_code == 200


async def test_enable_disabled_user(admin_client: Any, accounts: Accounts, db: AsyncSession) -> None:
    uid = accounts.viewer.id
    assert (await admin_client.patch(f"{USERS}/{uid}", json={"disabled": True})).json()["disabled"] is True
    assert (await admin_client.patch(f"{USERS}/{uid}", json={"disabled": False})).json()["disabled"] is False
    user = await db.get(User, uid)
    assert user is not None
