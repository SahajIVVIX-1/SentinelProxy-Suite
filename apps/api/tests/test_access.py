"""Route-level access control, enumerated from the app's own route table."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from sentinel_api.main import create_app
from tests.conftest import make_settings

PUBLIC = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/health/ready"),
    ("POST", "/api/v1/auth/login"),
    ("GET", "/api/v1/auth/csrf"),
}
ADMIN_PREFIXES = (
    "/api/v1/users",
    "/api/v1/mac-allowlist",
    "/api/v1/audit",
    "/api/v1/logs/export",
    "/api/v1/system/self-audit",
    "/api/v1/engine/host-trial",
)
# Engine contract routes use the engine guard (bearer token + IP), tested in test_engine_contract.py.
ENGINE_CONTRACT = {
    ("GET", "/api/v1/engine/config"),
    ("GET", "/api/v1/engine/blocklist/export"),
    ("GET", "/api/v1/engine/stream"),
    ("POST", "/api/v1/engine/events"),
    ("POST", "/api/v1/engine/heartbeat"),
}
CONFIG_PREFIXES = tuple(
    f"/api/v1/{p}"
    for p in ("config", "dns", "safesearch", "proxy", "policies", "blocklists", "jobs", "adaptive", "system")
)
_PARAM_VALUES = {
    "user_id": "1",
    "entry_id": "1",
    "session_id": "abc",
    "profile_id": "1",
    "job_id": "nope",
    "client_ip": "192.168.1.1",
}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def _all_routes() -> list[tuple[str, str]]:
    """Every (method, path) the app serves, taken from its OpenAPI schema.

    (This FastAPI version mounts included routers lazily, so app.routes has no flat APIRoute list;
    the schema is the public, complete enumeration.)
    """
    app = create_app(make_settings(Path("."), database_url="sqlite+aiosqlite:///:memory:"))
    routes = []
    for path, operations in app.openapi()["paths"].items():
        routes.extend((method.upper(), path) for method in operations if method in _HTTP_METHODS)
    return sorted(routes)


ALL_ROUTES = _all_routes()
PROTECTED = [r for r in ALL_ROUTES if r not in PUBLIC and r not in ENGINE_CONTRACT]
SESSION_READS = [
    r
    for r in ALL_ROUTES
    if r[0] == "GET"
    and r[1].startswith(("/api/v1/logs", "/api/v1/stats", "/api/v1/engine/status"))
    and r[1] != "/api/v1/logs/export"
]
CONFIG_READS = [
    r
    for r in ALL_ROUTES
    if r[1].startswith(CONFIG_PREFIXES) and r[0] == "GET" and not r[1].startswith(ADMIN_PREFIXES)
]
# POSTs that only compute something (no change): any logged-in user may call them.
VIEWER_POSTS = {("POST", "/api/v1/adaptive/evaluate")}
CONFIG_WRITES = [
    r for r in ALL_ROUTES if r[1].startswith(CONFIG_PREFIXES) and r[0] != "GET" and r not in VIEWER_POSTS
]
# Admin-only: everything under users/mac-allowlist/audit, and every config mutation.
ADMIN_ROUTES = [r for r in ALL_ROUTES if r[1].startswith(ADMIN_PREFIXES)] + CONFIG_WRITES


_REQUIRED_QUERY = {"/api/v1/blocklists/check": "?domain=example.com"}


def _concrete(path: str) -> str:
    concrete = re.sub(r"\{(\w+)\}", lambda m: _PARAM_VALUES.get(m.group(1), "1"), path)
    return concrete + _REQUIRED_QUERY.get(path, "")


def test_route_table_is_what_we_expect() -> None:
    # 4a: 21; 4b: +45 config; 4c: +5 engine contract, +1 engine status, +5 logs, +2 stats, +1 self-audit
    # 5a: + GET /stats/clients; 5b: + blocklists/check, adaptive/evaluate, upstreams reorder + test,
    # system/ca-certificate, system/about, audit/events/export; 6c-pre: + GET/PATCH gateway/settings;
    # 6c: + POST engine/host-trial/confirm
    assert len(ALL_ROUTES) == 91
    assert set(PUBLIC) <= set(ALL_ROUTES) and set(ALL_ROUTES) >= ENGINE_CONTRACT
    assert len(PROTECTED) == 82
    assert len(CONFIG_READS) == 21
    assert len(CONFIG_WRITES) == 29
    assert len(ADMIN_ROUTES) == 45
    assert len(SESSION_READS) == 8


@pytest.mark.parametrize(("method", "path"), PROTECTED, ids=[f"{m} {p}" for m, p in PROTECTED])
async def test_unauthenticated_gets_401(client: Any, method: str, path: str) -> None:
    res = await client.request(method, _concrete(path))
    assert res.status_code == 401, res.text
    assert res.json()["error"]["code"] == "unauthenticated"


@pytest.mark.parametrize(("method", "path"), ADMIN_ROUTES, ids=[f"{m} {p}" for m, p in ADMIN_ROUTES])
async def test_viewer_gets_403_on_admin_routes(viewer_client: Any, method: str, path: str) -> None:
    res = await viewer_client.request(method, _concrete(path), json={})
    assert res.status_code == 403, res.text
    assert res.json()["error"]["code"] == "forbidden"


@pytest.mark.parametrize(("method", "path"), CONFIG_READS, ids=[f"{m} {p}" for m, p in CONFIG_READS])
async def test_viewer_can_read_all_config(viewer_client: Any, method: str, path: str) -> None:
    res = await viewer_client.request(method, _concrete(path))
    assert res.status_code in (200, 404), res.text  # 404 only for ids that do not exist


@pytest.mark.parametrize(("method", "path"), SESSION_READS, ids=[f"{m} {p}" for m, p in SESSION_READS])
async def test_viewer_can_read_logs_stats_status(viewer_client: Any, method: str, path: str) -> None:
    res = await viewer_client.request(method, _concrete(path))
    assert res.status_code == 200, res.text


@pytest.mark.parametrize(("method", "path"), sorted(PUBLIC))
async def test_public_routes_need_no_session(client: Any, method: str, path: str) -> None:
    res = await client.request(
        method, path, json={"username": "x", "password": "y"} if method == "POST" else None
    )
    assert res.status_code in (200, 401)
    if res.status_code == 401:  # login with bad credentials, not "unauthenticated"
        assert res.json()["error"]["code"] == "invalid_credentials"


async def test_security_headers_on_api_responses(client: Any) -> None:
    res = await client.get("/api/v1/health")
    for header in (
        "x-content-type-options",
        "x-frame-options",
        "content-security-policy",
        "referrer-policy",
        "x-request-id",
    ):
        assert header in res.headers
    assert res.headers["cache-control"] == "no-store"


async def test_request_id_is_echoed_when_valid(client: Any) -> None:
    res = await client.get("/api/v1/health", headers={"X-Request-ID": "req-12345678"})
    assert res.headers["x-request-id"] == "req-12345678"
    res = await client.get("/api/v1/health", headers={"X-Request-ID": "bad id!"})
    assert res.headers["x-request-id"] != "bad id!"


async def test_body_size_limit_declared(client: Any) -> None:
    res = await client.post(
        "/api/v1/auth/login", content=b"x" * (1_048_576 + 1), headers={"content-type": "application/json"}
    )
    assert res.status_code == 413
    assert res.json()["error"]["code"] == "payload_too_large"


async def test_body_size_limit_streamed(client: Any) -> None:
    async def chunks() -> Any:
        for _ in range(20):
            yield b"x" * 100_000

    res = await client.post(
        "/api/v1/auth/login", content=chunks(), headers={"content-type": "application/json"}
    )
    assert res.status_code == 413


async def test_malformed_json_is_422_not_500(client: Any) -> None:
    res = await client.post(
        "/api/v1/auth/login", content=b"{not json", headers={"content-type": "application/json"}
    )
    assert res.status_code == 422


async def test_ready_is_public_and_checks_db(client: Any) -> None:
    res = await client.get("/api/v1/health/ready")
    assert res.status_code == 200
    assert res.json() == {"status": "ready", "database": "ok"}


async def test_unknown_route_is_structured_404(client: Any) -> None:
    res = await client.get("/api/v1/nope")
    assert res.status_code == 404
    assert res.json()["error"]["code"] == "not_found"


async def test_viewer_may_call_compute_only_posts(viewer_client: Any) -> None:
    res = await viewer_client.post("/api/v1/adaptive/evaluate", json={"domain": "example.com"})
    assert res.status_code == 200, res.text
