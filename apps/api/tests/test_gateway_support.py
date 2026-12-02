"""Step 6b API side: the engine's HTTPS gateway (trusted proxy, Secure cookies, dashboard origin),
path redaction, the proxy_only kill switch, host drift from the reconciler, allowlist validation."""

from __future__ import annotations

from typing import Any

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_api.api.v1.ws import dashboard_origin
from sentinel_api.core.config import Settings
from sentinel_api.core.net import forwarded_https, is_trusted_peer
from sentinel_api.core.redact import redact_path
from sentinel_api.main import create_app
from tests.conftest import ADMIN_PW, make_settings
from tests.test_engine_contract import HEARTBEAT
from tests.test_ws import _prepare

LOGIN = "/api/v1/auth/login"
GATEWAY = {"x-forwarded-proto": "https", "x-forwarded-for": "192.168.1.50"}


def test_trusted_proxies_default_is_loopback(tmp_path: Any) -> None:
    s: Settings = make_settings(tmp_path)
    assert s.trusted_proxies == "127.0.0.1,::1"
    nets = s.trusted_proxy_networks
    assert is_trusted_peer("127.0.0.1", nets) and is_trusted_peer("::1", nets)
    assert not is_trusted_peer("10.0.0.5", nets) and not is_trusted_peer(None, nets)
    assert forwarded_https("127.0.0.1", "https", nets)
    assert forwarded_https("127.0.0.1", "http, https", nets)  # the closest proxy's value counts
    assert not forwarded_https("127.0.0.1", "http", nets)
    assert not forwarded_https("10.0.0.5", "https", nets)  # a client cannot claim HTTPS
    assert not forwarded_https("127.0.0.1", None, nets)


async def _login_cookies(client: Any, headers: dict[str, str] | None = None) -> list[str]:
    res = await client.post(LOGIN, json={"username": "admin", "password": ADMIN_PW}, headers=headers or {})
    assert res.status_code == 200, res.text
    return list(res.headers.get_list("set-cookie"))


async def test_secure_cookie_through_gateway(make_client: Any, accounts: Any) -> None:
    # via the gateway (loopback peer + X-Forwarded-Proto: https): Secure
    cookies = await _login_cookies(make_client("127.0.0.1"), GATEWAY)
    assert len(cookies) == 2 and all("Secure" in c for c in cookies)
    # plain http (Vite dev, COOKIE_SECURE=false): not Secure, so the dev login keeps working
    assert not any("Secure" in c for c in await _login_cookies(make_client("127.0.0.1")))
    # an untrusted client claiming https changes nothing
    spoofed = await _login_cookies(make_client("10.0.0.9"), {"x-forwarded-proto": "https"})
    assert not any("Secure" in c for c in spoofed)


async def test_gateway_client_ip_is_recorded(make_client: Any, accounts: Any) -> None:
    res = await make_client("127.0.0.1").post(
        LOGIN, json={"username": "admin", "password": ADMIN_PW}, headers=GATEWAY
    )
    assert res.json()["session"]["ip"] == "192.168.1.50"


async def test_logout_clears_secure_cookies_via_gateway(make_client: Any, accounts: Any) -> None:
    c = make_client("127.0.0.1")
    login = await c.post(LOGIN, json={"username": "admin", "password": ADMIN_PW}, headers=GATEWAY)
    # the test client talks plain http and would not send Secure cookies back, so send them by hand
    jar = "; ".join(h.split(";")[0] for h in login.headers.get_list("set-cookie"))
    res = await c.post(
        "/api/v1/auth/logout",
        headers={**GATEWAY, "cookie": jar, "X-CSRF-Token": login.json()["csrf_token"]},
    )
    assert res.status_code == 204
    assert all("Secure" in h for h in res.headers.get_list("set-cookie"))


def test_dashboard_origin_matching() -> None:
    assert dashboard_origin("https://sentinel.local", "sentinel.local")
    assert dashboard_origin("https://sentinel.local:18443", "sentinel.local")
    assert dashboard_origin("https://SENTINEL.local", "sentinel.local.")
    assert not dashboard_origin("http://sentinel.local", "sentinel.local")
    assert not dashboard_origin("https://evil.sentinel.local", "sentinel.local")
    assert not dashboard_origin("https://sentinel.local:99999", "sentinel.local")
    assert not dashboard_origin("not a url", "sentinel.local")


def test_ws_accepts_dashboard_origin(tmp_path: Any) -> None:
    app = create_app(make_settings(tmp_path, allowed_origins="http://localhost:5173"))
    _prepare(app)
    with TestClient(app, base_url="http://testserver") as tc:
        assert tc.post(LOGIN, json={"username": "admin", "password": ADMIN_PW}).status_code == 200
        with tc.websocket_connect("/api/v1/ws", headers={"origin": "https://sentinel.local:18443"}) as ws:
            ws.send_json({"action": "subscribe", "channels": ["live.dns"]})
            assert ws.receive_json()["type"] == "subscribed"
        csrf = tc.cookies.get("sp_csrf") or ""
        res = tc.patch(
            "/api/v1/system/settings",
            json={"dashboard_hostname": "filter.home"},
            headers={"X-CSRF-Token": csrf},
        )
        assert res.status_code == 200, res.text
        with (
            pytest.raises(WebSocketDisconnect) as exc,
            tc.websocket_connect("/api/v1/ws", headers={"origin": "https://sentinel.local"}) as ws,
        ):
            ws.receive_json()
        assert exc.value.code == 1008
        with tc.websocket_connect("/api/v1/ws", headers={"origin": "https://filter.home"}) as ws:
            ws.send_json({"action": "subscribe", "channels": ["live.dns"]})
            assert ws.receive_json()["type"] == "subscribed"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (None, None),
        ("/a/b", "/a/b"),
        ("/s?q=cats&page=2", "/s?q=cats&page=2"),
        ("/cb?code=abc123&state=x", "/cb?code=REDACTED&state=x"),
        (
            "/x?TOKEN=1&Access_Token=2&apikey=3&key=4",
            "/x?TOKEN=REDACTED&Access_Token=REDACTED&apikey=REDACTED&key=REDACTED",
        ),
        (
            "/l?user=bob&password=hunter2&pass=x&sid=9&session=s&auth=a",
            "/l?user=bob&password=REDACTED&pass=REDACTED&sid=REDACTED&session=REDACTED&auth=REDACTED",
        ),
        ("/p?keyboard=1&monkey=2", "/p?keyboard=1&monkey=2"),
        ("/f?a=1#token=frag", "/f?a=1"),
        ("/e?token=&x", "/e?token=REDACTED&x"),
    ],
)
def test_redact_path(path: str | None, expected: str | None) -> None:
    assert redact_path(path) == expected


async def test_stored_proxy_path_is_redacted(admin_client: Any, engine_client: Any) -> None:
    res = await admin_client.patch("/api/v1/proxy/settings", json={"log_mode": "full_url"})
    assert res.status_code == 200, res.text
    event = {
        "type": "proxy_request",
        "uuid": "01890000-0000-7000-8000-00000000abcd",
        "ts": "2026-12-02T10:00:00Z",
        "client_ip": "192.168.1.20",
        "method": "GET",
        "host": "example.com",
        "port": 443,
        "path": "/login?user=a&token=secret-value",
        "action": "allowed",
    }
    res = await engine_client.post("/api/v1/engine/events", json={"events": [event]})
    assert res.status_code == 200 and res.json()["accepted"] == 1, res.text
    items = (await admin_client.get("/api/v1/logs/proxy")).json()["items"]
    assert items[0]["path"] == "/login?user=a&token=REDACTED"
    assert "secret-value" not in str(items)


async def test_kill_switch_proxy_only_and_drift(
    admin_client: Any, viewer_client: Any, engine_client: Any
) -> None:
    res = await admin_client.patch("/api/v1/system/settings", json={"kill_switch_mode": "proxy_only"})
    assert res.status_code == 200 and res.json()["kill_switch_enabled"] is True
    await engine_client.post("/api/v1/engine/heartbeat", json={**HEARTBEAT, "applied_config_version": 2})
    drift = (await viewer_client.get("/api/v1/engine/status")).json()["drift"]
    assert {d["field"]: d["actual"] for d in drift} == {"kill_switch_active": False}
    checks = {c["id"]: c for c in (await admin_client.get("/api/v1/system/self-audit")).json()["checks"]}
    assert checks["kill_switch.mode"]["status"] == "ok"
    assert "proxy_only" in checks["kill_switch.mode"]["message"]

    beat = {
        **HEARTBEAT,
        "applied_config_version": 2,
        "components": {**HEARTBEAT["components"], "kill_switch_active": True},
        "host_drift": [
            {
                "field": "system_dns",
                "desired": "127.0.0.1",
                "actual": "dhcp",
                "message": "Wi-Fi: DNS was changed outside SentinelProxy; re-applied",
            }
        ],
    }
    assert (await engine_client.post("/api/v1/engine/heartbeat", json=beat)).status_code == 200
    drift = (await viewer_client.get("/api/v1/engine/status")).json()["drift"]
    assert [d["field"] for d in drift] == ["host.system_dns"]
    assert drift[0]["message"].startswith("Wi-Fi") and drift[0]["actual"] == "dhcp"

    too_many = {**beat, "host_drift": beat["host_drift"] * 21}
    assert (await engine_client.post("/api/v1/engine/heartbeat", json=too_many)).status_code == 422


async def test_allowed_ranges_cannot_be_empty(admin_client: Any) -> None:
    res = await admin_client.patch("/api/v1/system/settings", json={"allowed_client_cidrs": []})
    assert res.status_code == 422
    assert "at least one address range" in res.text
