"""Application settings, loaded from the environment and <repo>/.env (pydantic-settings)."""

from __future__ import annotations

import ipaddress
from functools import cached_property
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# apps/api/src/sentinel_api/core/config.py -> parents[5] is the repo root
REPO_ROOT = Path(__file__).resolve().parents[5]
API_ROOT = REPO_ROOT / "apps" / "api"

MIN_SECRET_LENGTH = 32
PLACEHOLDERS = frozenset(
    {
        "your-session-secret-here",
        "your-engine-api-token-here",
        "change-this-secret",
    }
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _check_secret(name: str, value: SecretStr | None, *, required: bool) -> None:
    if value is None:
        if required:
            raise ValueError(f"{name} is required (run `pnpm secrets:generate`)")
        return
    raw = value.get_secret_value()
    if raw.strip() in PLACEHOLDERS:
        raise ValueError(f"{name} is still a placeholder from .env.example (run `pnpm secrets:generate`)")
    if len(raw) < MIN_SECRET_LENGTH:
        raise ValueError(f"{name} must be at least {MIN_SECRET_LENGTH} characters (got {len(raw)})")


class Settings(BaseSettings):
    """All runtime configuration. Field names map to upper-case environment variables."""

    model_config = SettingsConfigDict(
        env_file=REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: Literal["development", "production", "test"] = "development"
    log_level: str = "INFO"
    log_json: bool = False

    data_dir: Path = Field(default=Path("data"))
    database_url: str | None = None

    # Secrets
    session_secret: SecretStr
    engine_api_token: SecretStr | None = None

    # Cookies / sessions
    cookie_secure: bool = False
    session_idle_minutes: int = Field(default=30, ge=1, le=24 * 60)
    session_absolute_hours: int = Field(default=12, ge=1, le=24 * 30)

    # Networking
    trusted_proxies: str = ""  # comma-separated IPs/CIDRs whose X-Forwarded-For is honored

    # Login rate limiting
    login_window_minutes: int = Field(default=15, ge=1)
    login_max_failures_per_user_ip: int = Field(default=5, ge=1)
    login_max_failures_per_ip: int = Field(default=20, ge=1)

    # HTTP
    max_body_bytes: int = Field(default=1_048_576, ge=1024)
    docs_enabled: bool = True

    # Database migrations on startup (otherwise: `sentinel-api db upgrade`)
    auto_migrate: bool = False

    @field_validator("data_dir")
    @classmethod
    def _resolve_data_dir(cls, value: Path) -> Path:
        return value if value.is_absolute() else (REPO_ROOT / value).resolve()

    @model_validator(mode="after")
    def _validate(self) -> Settings:
        _check_secret("SESSION_SECRET", self.session_secret, required=True)
        _check_secret("ENGINE_API_TOKEN", self.engine_api_token, required=False)
        # Parse eagerly so bad values fail at startup, not on the first request.
        _ = self.trusted_proxy_networks
        return self

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite+aiosqlite:///{(self.data_dir / 'sentinel.db').as_posix()}"

    @cached_property
    def trusted_proxy_networks(self) -> tuple[IPNetwork, ...]:
        networks: list[IPNetwork] = []
        for item in self.trusted_proxies.split(","):
            item = item.strip()
            if item:
                try:
                    networks.append(ipaddress.ip_network(item, strict=False))
                except ValueError as exc:
                    raise ValueError(f"TRUSTED_PROXIES contains an invalid IP/CIDR: {item!r}") from exc
        return tuple(networks)


def load_settings(**overrides: object) -> Settings:
    """Build settings from env/.env, with optional explicit overrides (used by tests and the CLI)."""
    return Settings(**overrides)  # type: ignore[arg-type]
