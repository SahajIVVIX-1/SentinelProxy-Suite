from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core import security
from sentinel_api.core.clock import clock
from sentinel_api.core.config import Settings
from sentinel_api.db.base import Base
from sentinel_api.main import create_app
from sentinel_api.models.user import Role, User
from sentinel_api.services import user_service
from sentinel_api.services.context import RequestContext
from sentinel_api.services.seed import seed_defaults

# Tests only: cheap Argon2id parameters (production uses pwdlib's defaults, 64 MiB / t=3). Still real
# Argon2id + bcrypt, so hashing, verification and legacy re-hash behaviour are exercised unchanged.
security._hasher = PasswordHash((Argon2Hasher(time_cost=1, memory_cost=1024, parallelism=1), BcryptHasher()))
security._DUMMY_HASH = security._hasher.hash("dummy-password-for-timing")

TEST_SECRET = "test-session-secret-" + "x" * 32
ENGINE_TOKEN = "test-engine-token-" + "e" * 32
ADMIN_PW = "admin-password-123"
VIEWER_PW = "viewer-password-123"


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "session_secret": TEST_SECRET,
        "engine_api_token": ENGINE_TOKEN,
        "scheduler_enabled": False,  # tests drive scheduler tasks explicitly
        "web_dist_dir": tmp_path / "no-web-build",  # the dashboard is mounted only in test_web.py
        "database_url": f"sqlite+aiosqlite:///{(tmp_path / 'test.db').as_posix()}",
        "data_dir": tmp_path,
        "environment": "test",
        "log_level": "WARNING",
        "_env_file": None,  # never read the developer's real .env in tests
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture(autouse=True)
def _reset_clock() -> None:
    clock.reset()


@pytest.fixture
def settings_overrides() -> dict[str, Any]:
    """Override in a test module/class to customise settings."""
    return {}


@pytest.fixture
async def app(tmp_path: Path, settings_overrides: dict[str, Any]) -> AsyncIterator[FastAPI]:
    application = create_app(make_settings(tmp_path, **settings_overrides))
    async with application.state.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with application.state.sessionmaker() as session:
        await seed_defaults(session)  # what migration 0002 seeds (built-in profiles, rewrites, config_meta)
    yield application
    await application.state.job_runner.wait_idle()
    await application.state.engine.dispose()


@pytest.fixture
async def db(app: FastAPI) -> AsyncIterator[AsyncSession]:
    async with app.state.sessionmaker() as session:
        yield session


ClientFactory = Callable[..., httpx.AsyncClient]


@pytest.fixture
async def make_client(app: FastAPI) -> AsyncIterator[ClientFactory]:
    clients: list[httpx.AsyncClient] = []

    def factory(ip: str = "10.0.0.1") -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=app, client=(ip, 50000))
        c = httpx.AsyncClient(transport=transport, base_url="http://testserver")
        clients.append(c)
        return c

    yield factory
    for c in clients:
        await c.aclose()


@pytest.fixture
async def client(make_client: ClientFactory) -> httpx.AsyncClient:
    return make_client()


@dataclass
class Accounts:
    admin: User
    viewer: User


async def create(db: AsyncSession, username: str, password: str, role: Role) -> User:
    return await user_service.create_user(
        db, actor=None, username=username, password=password, role=role, ctx=RequestContext()
    )


@pytest.fixture
async def accounts(db: AsyncSession) -> Accounts:
    admin = await create(db, "admin", ADMIN_PW, Role.ADMIN)
    viewer = await create(db, "viewer", VIEWER_PW, Role.VIEWER)
    return Accounts(admin=admin, viewer=viewer)


LoginFn = Callable[..., Awaitable[str]]


async def do_login(client: httpx.AsyncClient, username: str, password: str) -> str:
    """Log in and configure the client to send the CSRF header. Returns the CSRF token."""
    res = await client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    token = res.json()["csrf_token"]
    assert client.cookies.get("sp_csrf") == token
    client.headers["X-CSRF-Token"] = token
    return str(token)


@pytest.fixture
async def admin_client(make_client: ClientFactory, accounts: Accounts) -> httpx.AsyncClient:
    c = make_client()
    await do_login(c, "admin", ADMIN_PW)
    return c


@pytest.fixture
async def viewer_client(make_client: ClientFactory, accounts: Accounts) -> httpx.AsyncClient:
    c = make_client("10.0.0.2")
    await do_login(c, "viewer", VIEWER_PW)
    return c


@pytest.fixture
async def engine_client(make_client: ClientFactory) -> httpx.AsyncClient:
    """The engine: calls from 127.0.0.1 with the bearer token (no cookies)."""
    c = make_client("127.0.0.1")
    c.headers["Authorization"] = f"Bearer {ENGINE_TOKEN}"
    return c
