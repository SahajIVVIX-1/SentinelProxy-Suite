"""Production serving of the built dashboard (apps/web/dist) and related contract fixes."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from sentinel_api.devtools.fake_engine import demo_guard_error
from sentinel_api.main import create_app
from tests.conftest import make_settings


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<!doctype html><div id=root></div>", encoding="utf-8")
    (root / "assets" / "index-abc123.js").write_text("console.log(1)", encoding="utf-8")
    (root / "favicon.svg").write_text("<svg/>", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside dist", encoding="utf-8")
    return root


@pytest.fixture
def web_app(tmp_path: Path, dist: Path) -> FastAPI:
    return create_app(make_settings(tmp_path, web_dist_dir=dist))


@pytest.fixture
async def web(web_app: FastAPI) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=web_app, client=("127.0.0.1", 50000))
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


async def test_index_and_spa_fallback(web: httpx.AsyncClient, web_app: FastAPI) -> None:
    assert web_app.state.web_mounted is True
    for path in ("/", "/logs/dns", "/clients/192.168.1.5?range=24h", "/account"):
        res = await web.get(path)
        assert res.status_code == 200, path
        assert res.text.startswith("<!doctype html>")
        assert res.headers["cache-control"] == "no-cache"
        csp = res.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "'unsafe-eval'" not in csp and "frame-ancestors 'none'" in csp


async def test_hashed_assets_are_immutable(web: httpx.AsyncClient) -> None:
    res = await web.get("/assets/index-abc123.js")
    assert res.status_code == 200 and res.text == "console.log(1)"
    assert res.headers["cache-control"] == "public, max-age=31536000, immutable"
    icon = await web.get("/favicon.svg")
    assert icon.status_code == 200 and icon.headers["cache-control"] == "no-cache"


async def test_missing_files_are_404_not_index(web: httpx.AsyncClient) -> None:
    assert (await web.get("/assets/missing-123.js")).status_code == 404
    assert (await web.get("/robots.txt")).status_code == 404


async def test_never_shadows_the_api(web: httpx.AsyncClient) -> None:
    assert (await web.get("/api/v1/health")).json()["status"] == "ok"
    for method in ("GET", "POST", "DELETE"):
        res = await web.request(method, "/api/v1/does-not-exist")
        assert res.status_code == 404, method
        assert res.json()["error"]["code"] == "not_found"
        assert res.headers["cache-control"] == "no-store"  # API headers, not web ones
    assert (await web.get("/api")).status_code == 404
    assert (await web.get("/api/v1/auth/me")).status_code == 401
    assert (await web.post("/logs")).status_code == 405


async def test_path_traversal_rejected(web: httpx.AsyncClient) -> None:
    for path in ("/..%2Fsecret.txt", "/assets/..%2F..%2Fsecret.txt", "/%2E%2E/secret.txt"):
        res = await web.get(path)
        assert "outside dist" not in res.text, path


async def test_not_mounted_without_build(tmp_path: Path) -> None:
    app = create_app(make_settings(tmp_path))
    assert app.state.web_mounted is False
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        assert (await c.get("/")).status_code == 404


def test_openapi_refs_all_resolve(tmp_path: Path) -> None:
    spec = create_app(make_settings(tmp_path)).openapi()
    schemas = spec["components"]["schemas"]
    import json

    refs = {r.split("/")[-1] for r in _refs(json.dumps(spec))}
    assert refs <= set(schemas), refs - set(schemas)
    assert {"EventBatch", "DnsQueryEvent", "ProxyRequestEvent"} <= set(schemas)


def _refs(text: str) -> list[str]:
    import re

    return re.findall(r'"\$ref": "(#/components/schemas/[^"]+)"', text)


def test_default_allowed_origins_cover_dev_and_prod(tmp_path: Path) -> None:
    from sentinel_api.core.config import default_allowed_origins
    from sentinel_api.core.ports import ports

    origins = default_allowed_origins().split(",")
    for origin in (
        "http://localhost:5957",
        "http://127.0.0.1:5957",
        "http://127.0.0.1:5953",
        "https://sentinel.local:5955",
    ):
        assert origin in origins
    settings = make_settings(tmp_path)
    assert settings.allowed_origin_set >= {"http://127.0.0.1:5957", "https://sentinel.local:5955"}
    assert (settings.api_host, settings.api_port) == ("127.0.0.1", ports().api)


def test_port_map_is_5953_and_up_except_dns() -> None:
    from sentinel_api.core.ports import ports

    p = ports()
    assert p.dns_production == 53
    values = [getattr(p, f) for f in p.__dataclass_fields__ if f != "dns_production"]
    assert all(v >= 5953 for v in values) and len(set(values)) == len(values)
    assert (p.api, p.proxy, p.gateway_https, p.gateway_http) == (5953, 5954, 5955, 5956)


def test_fake_engine_demo_guard(tmp_path: Path) -> None:
    real = make_settings(tmp_path, data_dir=tmp_path / "data")
    assert "Refusing to run" in (demo_guard_error(real, force=False) or "")
    assert demo_guard_error(real, force=True) is None
    demo = make_settings(tmp_path, data_dir=tmp_path / "demo", database_url=None)
    assert demo_guard_error(demo, force=False) is None
    elsewhere = make_settings(
        tmp_path,
        data_dir=tmp_path / "demo",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'real.db').as_posix()}",
    )
    assert "DATABASE_URL" in (demo_guard_error(elsewhere, force=False) or "")


async def test_demo_users_created_once_and_guarded(tmp_path: Path) -> None:
    from sentinel_api.db.base import Base
    from sentinel_api.db.session import create_engine
    from sentinel_api.devtools.demo import ensure_demo_users, parse_credentials

    demo_dir = tmp_path / "demo"
    demo_dir.mkdir()
    settings = make_settings(
        tmp_path, data_dir=demo_dir, database_url=f"sqlite+aiosqlite:///{(demo_dir / 'd.db').as_posix()}"
    )
    engine = create_engine(settings.resolved_database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await engine.dispose()

    first = await ensure_demo_users(settings)
    assert first.generated and first.created == ["demo-admin", "demo-viewer"]
    saved = parse_credentials((demo_dir / "credentials.txt").read_text(encoding="utf-8"))
    assert saved == first.credentials and all(len(p) >= 20 for p in saved.values())
    second = await ensure_demo_users(settings)
    assert not second.generated and second.created == [] and second.reset == []
    assert second.credentials == first.credentials
    # Editing the file resets the user to the file's password
    (demo_dir / "credentials.txt").write_text(
        "demo-admin: another-password-123\ndemo-viewer: " + saved["demo-viewer"] + "\n"
    )
    third = await ensure_demo_users(settings)
    assert third.reset == ["demo-admin"] and not third.generated

    with pytest.raises(RuntimeError, match="Refusing"):
        await ensure_demo_users(make_settings(tmp_path, data_dir=tmp_path / "data"))


def test_cli_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from sentinel_api import cli

    monkeypatch.setattr(cli, "_settings", lambda: make_settings(tmp_path, data_dir=tmp_path / "real"))
    runner = CliRunner()
    result = runner.invoke(cli.app, ["fake-engine", "--duration", "1"])
    assert result.exit_code == 2 and "Refusing to run" in result.output
    result = runner.invoke(cli.app, ["demo-users"])
    assert result.exit_code == 2 and "Refusing" in result.output


def test_demo_ca_is_certificate_only(tmp_path: Path) -> None:
    from cryptography import x509

    from sentinel_api.devtools.demo import ensure_demo_ca

    demo = make_settings(tmp_path, data_dir=tmp_path / "demo", database_url=None)
    assert ensure_demo_ca(demo) is True and ensure_demo_ca(demo) is False
    files = list((tmp_path / "demo").rglob("*"))
    data = (tmp_path / "demo" / "certs" / "root" / "sentinel-root-ca.crt").read_bytes()
    assert b"PRIVATE KEY" not in data and [f.name for f in files if f.is_file()] == ["sentinel-root-ca.crt"]
    assert "Demo" in x509.load_pem_x509_certificate(data).subject.rfc4514_string()
    with pytest.raises(RuntimeError):
        ensure_demo_ca(make_settings(tmp_path, data_dir=tmp_path / "real"))


def test_blank_allowed_origins_mean_defaults(tmp_path: Path) -> None:
    from sentinel_api.core.config import default_allowed_origins

    assert make_settings(tmp_path, allowed_origins="  ").allowed_origins == default_allowed_origins()
    assert make_settings(tmp_path, allowed_origins="http://x.test").allowed_origin_set == {"http://x.test"}
