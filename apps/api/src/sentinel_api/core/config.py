"""Application settings, loaded from the environment and <repo>/.env (pydantic-settings)."""

from __future__ import annotations

import ipaddress
from functools import cached_property
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from sentinel_api.core.ports import ports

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


def default_allowed_origins() -> str:
    p = ports()
    return ",".join(
        [
            "https://sentinel.local",
            f"https://sentinel.local:{p.gateway_https}",
            f"http://localhost:{p.web_dev}",
            f"http://127.0.0.1:{p.web_dev}",
            f"http://localhost:{p.api}",
            f"http://127.0.0.1:{p.api}",
        ]
    )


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
    # Read only so the self-audit can check their strength (they belong to the engine).
    ca_passphrase: SecretStr | None = None
    jwt_secret: SecretStr | None = None

    # Cookies / sessions
    # Always mark cookies Secure. Without it, cookies are still Secure on requests that arrive through a
    # trusted proxy with X-Forwarded-Proto: https (the engine's HTTPS gateway), so Vite on http works.
    cookie_secure: bool = False
    session_idle_minutes: int = Field(default=30, ge=1, le=24 * 60)
    session_absolute_hours: int = Field(default=12, ge=1, le=24 * 30)

    # Networking
    # Comma-separated IPs/CIDRs whose X-Forwarded-For / X-Forwarded-Proto are honored. The default is this
    # host (the engine's HTTPS gateway reverse-proxies the dashboard from loopback). Empty = trust no one.
    trusted_proxies: str = "127.0.0.1,::1"
    # Engine <-> API: peers allowed to call /api/v1/engine/* (plus the bearer ENGINE_API_TOKEN).
    engine_allowed_ips: str = "127.0.0.1,::1"
    # Origins allowed to open the UI WebSocket (/api/v1/ws). Comma-separated, exact match.
    # Defaults (shared/ports.json): the HTTPS gateway, the Vite dev server and the API serving the
    # built UI. The current https://<dashboard_hostname> from System settings (any port) is always
    # allowed in addition.
    allowed_origins: str = Field(default_factory=lambda: default_allowed_origins())
    # Where `sentinel-api serve` binds. Loopback only: the engine's HTTPS gateway is the way in.
    api_host: str = "127.0.0.1"
    api_port: int = Field(default_factory=lambda: ports().api, ge=1, le=65535)
    # Built dashboard served at / when it contains index.html (pnpm build:web). Relative to the repo root.
    web_dist_dir: Path = Field(default=Path("apps/web/dist"))

    # Engine liveness and streams
    engine_online_seconds: int = Field(default=30, ge=5, le=3600)
    engine_sse_keepalive_seconds: float = Field(default=15.0, gt=0, le=300)
    # In-process scheduler (source refresh, retention, rollups, engine offline detection).
    scheduler_enabled: bool = True

    # Login rate limiting
    login_window_minutes: int = Field(default=15, ge=1)
    login_max_failures_per_user_ip: int = Field(default=5, ge=1)
    login_max_failures_per_ip: int = Field(default=20, ge=1)

    # HTTP
    max_body_bytes: int = Field(default=1_048_576, ge=1024)
    docs_enabled: bool = True

    # Database migrations on startup (otherwise: `sentinel-api db upgrade`)
    auto_migrate: bool = False

    @field_validator("allowed_origins")
    @classmethod
    def _blank_origins_mean_defaults(cls, value: str) -> str:
        return value if value.strip() else default_allowed_origins()

    @field_validator("data_dir", "web_dist_dir")
    @classmethod
    def _resolve_data_dir(cls, value: Path) -> Path:
        return value if value.is_absolute() else (REPO_ROOT / value).resolve()

    @model_validator(mode="after")
    def _validate(self) -> Settings:
        _check_secret("SESSION_SECRET", self.session_secret, required=True)
        _check_secret("ENGINE_API_TOKEN", self.engine_api_token, required=False)
        # Parse eagerly so bad values fail at startup, not on the first request.
        _ = self.trusted_proxy_networks
        _ = self.engine_allowed_networks
        return self

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite+aiosqlite:///{(self.data_dir / 'sentinel.db').as_posix()}"

    @cached_property
    def engine_allowed_networks(self) -> tuple[IPNetwork, ...]:
        return _parse_networks(self.engine_allowed_ips, "ENGINE_ALLOWED_IPS")

    @cached_property
    def allowed_origin_set(self) -> frozenset[str]:
        return frozenset(o.strip().rstrip("/").lower() for o in self.allowed_origins.split(",") if o.strip())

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


def _parse_networks(raw: str, name: str) -> tuple[IPNetwork, ...]:
    networks: list[IPNetwork] = []
    for item in raw.split(","):
        item = item.strip()
        if item:
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError as exc:
                raise ValueError(f"{name} contains an invalid IP/CIDR: {item!r}") from exc
    return tuple(networks)


def load_settings(**overrides: object) -> Settings:
    """Build settings from env/.env, with optional explicit overrides (used by tests and the CLI)."""
    return Settings(**overrides)  # type: ignore[arg-type]
