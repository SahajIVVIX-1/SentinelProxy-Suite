"""Run Alembic migrations programmatically (used by the CLI and by AUTO_MIGRATE)."""

from __future__ import annotations

from alembic import command
from alembic.config import Config

from sentinel_api.core.config import API_ROOT


def alembic_config(database_url: str) -> Config:
    cfg = Config(str(API_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(API_ROOT / "alembic"))
    cfg.attributes["database_url"] = database_url
    return cfg


def upgrade(database_url: str, revision: str = "head") -> None:
    """Blocking; must not be called from a running event loop (use asyncio.to_thread)."""
    command.upgrade(alembic_config(database_url), revision)


def current_head() -> str | None:
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(alembic_config("sqlite://"))
    return script.get_current_head()
