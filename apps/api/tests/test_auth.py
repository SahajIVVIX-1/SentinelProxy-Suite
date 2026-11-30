from __future__ import annotations

from datetime import timedelta
from typing import Any

import bcrypt
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.models.audit_event import AuditEvent
from sentinel_api.models.session import UserSession
from sentinel_api.models.user import Role, User
from tests.conftest import ADMIN_PW, VIEWER_PW, Accounts, ClientFactory, do_login

LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"
LOGOUT = "/api/v1/auth/logout"


async def test_login_ok_sets_secure_cookies(client: Any, accounts: Accounts) -> None:
    res = await client.post(LOGIN, json={"username": "admin", "password": ADMIN_PW})
    assert res.status_code == 200
    body = res.json()
    assert body["user"]["username"] == "admin"
    assert body["user"]["role"] == "admin"
    assert "password_hash" not in body["user"]  # no hash field...
    assert "$argon2" not in res.text and "$2b$" not in res.text  # ...and no hash value anywhere
    cookies = {c.split("=", 1)[0]: c for c in res.headers.get_list("set-cookie")}
    assert "HttpOnly" in cookies["sp_session"]
    assert "SameSite=strict" in cookies["sp_session"] or "SameSite=Strict" in cookies["sp_session"]
    assert "Path=/" in cookies["sp_session"]
    assert "HttpOnly" not in cookies["sp_csrf"]
    assert "Secure" not in cookies["sp_session"]  # COOKIE_SECURE defaults to false
    me = await client.get(ME)
    assert me.status_code == 200
    assert me.json()["session"]["current"] is True


@pytest.mark.parametrize("settings_overrides", [{"cookie_secure": True}])
async def test_cookie_secure_flag(client: Any, accounts: Accounts) -> None:
    res = await client.post(LOGIN, json={"username": "admin", "password": ADMIN_PW})
    assert res.status_code == 200
    assert all("Secure" in c for c in res.headers.get_list("set-cookie"))
    assert "strict-transport-security" in res.headers


async def test_login_fail_is_generic(
    make_client: ClientFactory, accounts: Accounts, db: AsyncSession
) -> None:
    accounts.viewer.disabled = True
    await db.commit()
    bodies = []
    for i, (user, pw) in enumerate(
        [("admin", "wrong-password-xx"), ("ghost", "whatever-password"), ("viewer", VIEWER_PW)]
    ):
        c = make_client(f"10.1.0.{i}")
        res = await c.post(LOGIN, json={"username": user, "password": pw})
        assert res.status_code == 401
        bodies.append(res.json())
    assert bodies[0] == bodies[1] == bodies[2]
    assert bodies[0]["error"] == {
        "code": "invalid_credentials",
        "message": "Invalid credentials",
        "details": None,
    }


async def test_validation_error_never_echoes_password(client: Any) -> None:
    res = await client.post(LOGIN, json={"username": "", "password": "super-secret-value"})
    assert res.status_code == 422
    assert res.json()["error"]["code"] == "validation_error"
    assert "super-secret-value" not in res.text


async def test_rate_limit_per_user_ip(make_client: ClientFactory, accounts: Accounts) -> None:
    c = make_client("10.2.0.1")
    for _ in range(5):
        assert (
            await c.post(LOGIN, json={"username": "admin", "password": "wrong-password-xx"})
        ).status_code == 401
    res = await c.post(LOGIN, json={"username": "admin", "password": ADMIN_PW})  # even the right password
    assert res.status_code == 429
    assert int(res.headers["retry-after"]) > 0
    assert res.json()["error"]["code"] == "rate_limited"
    # Another IP is not affected...
    assert (
        await make_client("10.2.0.2").post(LOGIN, json={"username": "admin", "password": ADMIN_PW})
    ).status_code == 200
    # ...and the window expires.
    clock.advance(timedelta(minutes=16))
    assert (await c.post(LOGIN, json={"username": "admin", "password": ADMIN_PW})).status_code == 200


async def test_rate_limit_per_ip(make_client: ClientFactory, accounts: Accounts) -> None:
    c = make_client("10.3.0.1")
    for i in range(20):
        res = await c.post(LOGIN, json={"username": f"user{i}", "password": "wrong-password-xx"})
        assert res.status_code == 401
    assert (await c.post(LOGIN, json={"username": "admin", "password": ADMIN_PW})).status_code == 429


async def test_spoofed_xff_does_not_bypass_rate_limit(make_client: ClientFactory, accounts: Accounts) -> None:
    c = make_client("10.4.0.1")
    for i in range(5):
        res = await c.post(
            LOGIN,
            json={"username": "admin", "password": "wrong-password-xx"},
            headers={"X-Forwarded-For": f"9.9.9.{i}"},
        )
        assert res.status_code == 401
    res = await c.post(
        LOGIN, json={"username": "admin", "password": ADMIN_PW}, headers={"X-Forwarded-For": "8.8.8.8"}
    )
    assert res.status_code == 429


@pytest.mark.parametrize("settings_overrides", [{"session_absolute_hours": 1}])
async def test_session_idle_and_absolute_expiry(client: Any, accounts: Accounts) -> None:
    await do_login(client, "admin", ADMIN_PW)
    clock.advance(timedelta(minutes=25))
    assert (await client.get(ME)).status_code == 200  # activity resets the idle timer
    clock.advance(timedelta(minutes=25))
    assert (await client.get(ME)).status_code == 200
    clock.advance(timedelta(minutes=25))  # 75 min total > 1 h absolute
    assert (await client.get(ME)).status_code == 401


async def test_session_idle_timeout(client: Any, accounts: Accounts) -> None:
    await do_login(client, "admin", ADMIN_PW)
    clock.advance(timedelta(minutes=31))
    res = await client.get(ME)
    assert res.status_code == 401
    assert res.json()["error"]["code"] == "unauthenticated"


async def test_logout_revokes_session(client: Any, accounts: Accounts) -> None:
    await do_login(client, "admin", ADMIN_PW)
    token = client.cookies.get("sp_session")
    res = await client.post(LOGOUT)
    assert res.status_code == 204
    assert (await client.get(ME)).status_code == 401
    client.cookies.set("sp_session", token)  # replaying the old cookie does not work
    assert (await client.get(ME)).status_code == 401


async def test_login_rotates_existing_session(client: Any, accounts: Accounts) -> None:
    await do_login(client, "admin", ADMIN_PW)
    first = client.cookies.get("sp_session")
    await do_login(client, "admin", ADMIN_PW)
    second = client.cookies.get("sp_session")
    assert first != second
    client.cookies.set("sp_session", first)
    assert (await client.get(ME)).status_code == 401


@pytest.mark.parametrize(
    ("header", "drop_cookie"),
    [(None, False), ("wrong-token", False), ("use-real", True)],
    ids=["missing", "wrong", "no-cookie"],
)
async def test_csrf_required_on_unsafe_methods(
    client: Any, accounts: Accounts, header: str | None, drop_cookie: bool
) -> None:
    token = await do_login(client, "admin", ADMIN_PW)
    del client.headers["X-CSRF-Token"]
    if drop_cookie:
        client.cookies.delete("sp_csrf")
    headers = {} if header is None else {"X-CSRF-Token": token if header == "use-real" else header}
    res = await client.post(LOGOUT, headers=headers)
    assert res.status_code == 403
    assert res.json()["error"]["code"] == "csrf_failed"
    assert (await client.get(ME)).status_code == 200  # GET needs no CSRF token; session still valid


async def test_csrf_endpoint(client: Any, accounts: Accounts) -> None:
    res = await client.get("/api/v1/auth/csrf")
    assert res.json() == {"authenticated": False, "csrf_token": None}
    token = await do_login(client, "admin", ADMIN_PW)
    res = await client.get("/api/v1/auth/csrf")
    assert res.json() == {"authenticated": True, "csrf_token": token}


async def test_change_password_revokes_other_sessions(make_client: ClientFactory, accounts: Accounts) -> None:
    a, b = make_client("10.5.0.1"), make_client("10.5.0.2")
    await do_login(a, "viewer", VIEWER_PW)
    await do_login(b, "viewer", VIEWER_PW)
    bad = await a.post(
        "/api/v1/auth/change-password", json={"current_password": "nope-nope-nope", "new_password": "x" * 20}
    )
    assert bad.status_code == 403
    weak = await a.post(
        "/api/v1/auth/change-password", json={"current_password": VIEWER_PW, "new_password": "short"}
    )
    assert weak.status_code == 422
    assert weak.json()["error"]["code"] == "password_policy"
    same = await a.post(
        "/api/v1/auth/change-password", json={"current_password": VIEWER_PW, "new_password": VIEWER_PW}
    )
    assert same.status_code == 422
    ok = await a.post(
        "/api/v1/auth/change-password",
        json={"current_password": VIEWER_PW, "new_password": "brand-new-password-1"},
    )
    assert ok.status_code == 204
    assert (await a.get(ME)).status_code == 200
    assert (await b.get(ME)).status_code == 401
    fresh = make_client("10.5.0.3")
    assert (await fresh.post(LOGIN, json={"username": "viewer", "password": VIEWER_PW})).status_code == 401
    await do_login(fresh, "viewer", "brand-new-password-1")


async def test_my_sessions_list_and_revoke(make_client: ClientFactory, accounts: Accounts) -> None:
    a, b = make_client("10.6.0.1"), make_client("10.6.0.2")
    await do_login(a, "viewer", VIEWER_PW)
    await do_login(b, "viewer", VIEWER_PW)
    listing = (await a.get("/api/v1/auth/sessions")).json()
    assert listing["total"] == 2
    other = next(s for s in listing["items"] if not s["current"])
    assert (await a.delete(f"/api/v1/auth/sessions/{other['id']}")).status_code == 204
    assert (await b.get(ME)).status_code == 401
    assert (await a.delete(f"/api/v1/auth/sessions/{other['id']}")).status_code == 404
    # Cannot revoke someone else's session
    admin = make_client("10.6.0.3")
    await do_login(admin, "admin", ADMIN_PW)
    admin_session = (await admin.get(ME)).json()["session"]["id"]
    assert (await a.delete(f"/api/v1/auth/sessions/{admin_session}")).status_code == 404


async def test_legacy_bcrypt_login_rehashes_to_argon2(client: Any, db: AsyncSession) -> None:
    legacy = bcrypt.hashpw(b"legacy-password-1", bcrypt.gensalt(rounds=4)).decode()
    db.add(User(username="oldtimer", password_hash=legacy, role=Role.VIEWER))
    await db.commit()
    await do_login(client, "oldtimer", "legacy-password-1")
    db.expire_all()
    user = await db.scalar(select(User).where(User.username == "oldtimer"))
    assert user is not None and user.password_hash is not None
    assert user.password_hash.startswith("$argon2id$")
    event = await db.scalar(
        select(AuditEvent).where(AuditEvent.action == "auth.login").order_by(AuditEvent.id.desc())
    )
    assert event is not None and event.details == {"rehashed": True}


async def test_user_without_password_cannot_log_in(client: Any, db: AsyncSession) -> None:
    db.add(User(username="nopass", password_hash=None, role=Role.VIEWER))
    await db.commit()
    res = await client.post(LOGIN, json={"username": "nopass", "password": "anything-at-all"})
    assert res.status_code == 401


async def test_session_token_stored_hashed(client: Any, accounts: Accounts, db: AsyncSession) -> None:
    await do_login(client, "admin", ADMIN_PW)
    raw = client.cookies.get("sp_session")
    stored = (await db.scalars(select(UserSession.token_hash))).all()
    assert raw not in stored
    assert all(len(h) == 64 for h in stored)


async def test_username_lookup_is_case_insensitive(client: Any, accounts: Accounts) -> None:
    await do_login(client, "ADMIN", ADMIN_PW)


async def test_disabled_user_session_is_rejected(
    admin_client: Any, viewer_client: Any, accounts: Accounts
) -> None:
    res = await admin_client.patch(f"/api/v1/users/{accounts.viewer.id}", json={"disabled": True})
    assert res.status_code == 200
    assert (await viewer_client.get(ME)).status_code == 401
