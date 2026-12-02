"""import-legacy against a copy of the v1 schema, the CLI commands, and the Alembic migration."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

import bcrypt
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from typer.testing import CliRunner

from sentinel_api.cli import app as cli_app
from sentinel_api.db import migrate
from sentinel_api.db.base import Base
from sentinel_api.db.session import create_engine
from sentinel_api.models.mac_allowlist import MacAllowlistEntry
from sentinel_api.models.user import Role, User
from sentinel_api.services.legacy_import import import_legacy, map_role
from tests.conftest import TEST_SECRET, ClientFactory, do_login

# Exact v1 schema from apps/engine/src/storage/database.js
V1_SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_users_username ON users(username);
CREATE TABLE mac_allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    mac_address TEXT NOT NULL,
    description TEXT,
    added_by TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(username, mac_address),
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
);
"""
LEGACY_PW = "legacy-admin-pw"


def _bcrypt(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=4)).decode()


@pytest.fixture
def legacy_dir(tmp_path: Path) -> Path:
    folder = tmp_path / "legacy"
    folder.mkdir()
    conn = sqlite3.connect(folder / "users.db")
    conn.executescript(V1_SCHEMA)
    conn.executemany(
        "INSERT INTO users (id, username, password, role, created_at) VALUES (?, ?, ?, ?, ?)",
        [
            (1, "Chakhdi", _bcrypt(LEGACY_PW), "admin", "2026-07-09 09:15:58"),
            (2, "staff1", _bcrypt("staff-password"), "user", None),
            (3, "plainuser", "plaintext-password", "user", "2026-07-10 10:00:00"),
            (4, "bob@Chakhdi.local", _bcrypt("bob-password"), "user", None),  # invalid under new policy
            (5, "weird", _bcrypt("weird-password"), "superuser", None),  # unknown role -> viewer
        ],
    )
    conn.executemany(
        "INSERT INTO mac_allowlist (username, mac_address, description, added_by) VALUES (?, ?, ?, ?)",
        [
            ("staff1", "aa:bb:cc:dd:ee:f0", "laptop", "Chakhdi"),
            ("staff1", "AA-BB-CC-DD-EE-F2", None, "Chakhdi"),
            ("bob@Chakhdi.local", "aa:bb:cc:dd:ee:f4", "phone", "Chakhdi"),  # owner skipped
            ("staff1", "zz:zz:zz:zz:zz:zz", "broken", "Chakhdi"),  # invalid MAC
            ("deleted@Chakhdi.local", "aa:bb:cc:dd:ee:f6", "orphan", "Chakhdi"),  # v1 never cascaded deletes
        ],
    )
    conn.commit()
    conn.close()
    return folder


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_map_role() -> None:
    assert map_role("admin") == Role.ADMIN and map_role(" Admin ") == Role.ADMIN
    assert (
        map_role("user") == Role.VIEWER and map_role(None) == Role.VIEWER and map_role("root") == Role.VIEWER
    )


async def test_import_legacy_is_readonly_and_idempotent(
    db: AsyncSession, legacy_dir: Path, make_client: ClientFactory
) -> None:
    before = _digest(legacy_dir / "users.db")
    report = await import_legacy(db, legacy_dir)
    assert report.users_found == 5
    assert report.users_imported == 4
    assert report.users_without_usable_password == 1
    assert report.roles_mapped == {"admin -> admin": 1, "user -> viewer": 2, "superuser -> viewer": 1}
    assert report.macs_found == 5 and report.macs_imported == 2
    assert len(report.skipped) == 4  # invalid username, its MAC, invalid MAC, orphan MAC
    assert any("owner user was skipped" in s for s in report.skipped)
    assert any("orphan" in s for s in report.skipped)
    assert all("$2" not in s for s in report.skipped)  # never leak hashes

    users = {u.username: u for u in (await db.scalars(select(User))).all()}
    assert users["Chakhdi"].role == Role.ADMIN and users["Chakhdi"].legacy_id == 1
    assert users["Chakhdi"].created_at.year == 2026
    assert users["plainuser"].password_hash is None and not users["plainuser"].has_password
    assert users["weird"].role == Role.VIEWER
    macs = sorted(m.mac for m in (await db.scalars(select(MacAllowlistEntry))).all())
    assert macs == ["aa:bb:cc:dd:ee:f0", "aa:bb:cc:dd:ee:f2"]

    again = await import_legacy(db, legacy_dir)
    assert again.users_imported == 0 and again.users_already_present == 4
    assert again.macs_imported == 0 and again.macs_already_present == 2
    assert _digest(legacy_dir / "users.db") == before  # opened read-only, never modified

    # The imported bcrypt admin can log in, and gets re-hashed to Argon2id.
    c = make_client()
    await do_login(c, "Chakhdi", LEGACY_PW)
    db.expire_all()
    admin = await db.scalar(select(User).where(User.username == "Chakhdi"))
    assert (
        admin is not None and admin.password_hash is not None and admin.password_hash.startswith("$argon2id$")
    )


async def test_import_legacy_errors(db: AsyncSession, tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        await import_legacy(db, tmp_path / "missing")
    other = tmp_path / "other"
    other.mkdir()
    sqlite3.connect(other / "users.db").close()
    with pytest.raises(ValueError, match="no 'users' table"):
        await import_legacy(db, other)


# ------------------------------------------------------------------ CLI


@pytest.fixture
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path = tmp_path / "cli" / "sentinel.db"
    monkeypatch.setenv("SESSION_SECRET", TEST_SECRET)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "cli"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    return db_path


def _run(*args: str, stdin: str | None = None) -> Any:
    return CliRunner().invoke(cli_app, list(args), input=stdin)


def test_cli_db_upgrade_import_and_create_admin(cli_env: Path, legacy_dir: Path) -> None:
    res = _run("db", "upgrade")
    assert res.exit_code == 0, res.output
    assert "revision 0005" in res.output and cli_env.exists()

    res = _run("import-legacy", "--data-dir", str(legacy_dir))
    assert res.exit_code == 0, res.output
    assert "Users imported:                  4" in res.output
    assert "$2" not in res.output

    weak = _run("create-admin", "--username", "boss", stdin="short\nshort\n" * 3)
    assert weak.exit_code == 1
    res = _run("create-admin", "--username", "boss", stdin="boss-password-12\nboss-password-12\n")
    assert res.exit_code == 0, res.output
    assert "created" in res.output
    dup = _run("create-admin", "--username", "boss", stdin="boss-password-34\nboss-password-34\n")
    assert dup.exit_code == 1 and "already exists" in dup.output
    upd = _run("create-admin", "--username", "boss", "--update", stdin="boss-password-34\nboss-password-34\n")
    assert upd.exit_code == 0 and "updated" in upd.output
    assert _run("create-admin", "--username", "x").exit_code == 1  # bad username

    async def check() -> tuple[Role, bool]:
        engine = create_engine(f"sqlite+aiosqlite:///{cli_env.as_posix()}")
        async with engine.connect() as conn:
            row = (
                await conn.execute(select(User.role, User.password_hash).where(User.username == "boss"))
            ).one()
        await engine.dispose()
        return Role(row[0]), str(row[1]).startswith("$argon2id$")

    role, argon = asyncio.run(check())
    assert role == Role.ADMIN and argon


def test_cli_import_missing_folder(cli_env: Path, tmp_path: Path) -> None:
    assert _run("db", "upgrade").exit_code == 0
    res = _run("import-legacy", "--data-dir", str(tmp_path / "nope"))
    assert res.exit_code == 1


def test_cli_config_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SESSION_SECRET", "short")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{(tmp_path / 'x.db').as_posix()}")
    res = _run("db", "upgrade")
    assert res.exit_code == 2


def test_cli_export_openapi(cli_env: Path, tmp_path: Path) -> None:
    out = tmp_path / "openapi.json"
    res = _run("export-openapi", "--output", str(out))
    assert res.exit_code == 0, res.output
    spec = json.loads(out.read_text(encoding="utf-8"))
    assert spec["info"]["title"] == "SentinelProxy API"
    assert "/api/v1/auth/login" in spec["paths"]
    assert "password_hash" not in out.read_text(encoding="utf-8")


# ------------------------------------------------------------------ migrations


def test_migration_matches_models(tmp_path: Path) -> None:
    """alembic upgrade head produces exactly the schema the ORM models describe."""
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    url = f"sqlite+aiosqlite:///{(tmp_path / 'm.db').as_posix()}"
    migrate.upgrade(url)

    async def diff() -> list[Any]:
        engine = create_engine(url)
        async with engine.connect() as conn:
            result = await conn.run_sync(
                lambda sync: compare_metadata(
                    MigrationContext.configure(sync, opts={"compare_type": True}), Base.metadata
                )
            )
        await engine.dispose()
        return list(result)

    assert asyncio.run(diff()) == []
    assert migrate.current_head() == "0005"


async def test_auto_migrate_on_startup(tmp_path: Path) -> None:
    from sqlalchemy import text

    from sentinel_api.main import create_app
    from tests.conftest import make_settings

    app = create_app(make_settings(tmp_path / "auto", auto_migrate=True))
    # The lifespan runs alembic upgrade head in a worker thread.
    async with app.router.lifespan_context(app), app.state.engine.connect() as conn:
        version = (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()
    assert version == "0005"
