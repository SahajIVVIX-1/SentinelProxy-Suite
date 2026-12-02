"""System self-audit: v1 /api/self-audit parity (24h summary) plus security/configuration checks.

Reads the root CA *certificate* from DATA_DIR to report its expiry; the private key is never read.
"""

from __future__ import annotations

from datetime import UTC, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.config import MIN_SECRET_LENGTH, PLACEHOLDERS, Settings
from sentinel_api.models.audit_event import AuditEvent
from sentinel_api.models.config import AdaptiveSuggestion, SuggestionStatus
from sentinel_api.models.events import DnsQuery, ProxyRequest
from sentinel_api.models.user import Role, User
from sentinel_api.schemas.config import KillSwitchMode, SystemSettings
from sentinel_api.schemas.engine import AuditCheck, CheckStatus, SelfAuditReport
from sentinel_api.services.config_service import get_settings
from sentinel_api.services.engine_service import build_status

CA_CERT_RELATIVE = Path("certs") / "root" / "sentinel-root-ca.crt"
CA_WARN_DAYS = 60
EXTRA_PLACEHOLDERS = frozenset({"your-ca-passphrase-here", "your-jwt-secret-here"})


def _secret_check(name: str, value: str | None, *, required: bool) -> AuditCheck:
    cid = f"secret.{name.lower()}"
    if not value:
        status = CheckStatus.FAIL if required else CheckStatus.WARN
        return AuditCheck(
            id=cid, status=status, message=f"{name} is not set", fix="Run `pnpm secrets:generate`"
        )
    if value.strip() in PLACEHOLDERS | EXTRA_PLACEHOLDERS or len(value) < MIN_SECRET_LENGTH:
        return AuditCheck(
            id=cid,
            status=CheckStatus.FAIL,
            message=f"{name} is a placeholder or shorter than {MIN_SECRET_LENGTH} characters",
            fix=f"Run `pnpm secrets:generate --rotate={name}`",
        )
    return AuditCheck(id=cid, status=CheckStatus.OK, message=f"{name} is set ({len(value)} characters)")


def _ca_check(settings: Settings) -> AuditCheck:
    path = settings.data_dir / CA_CERT_RELATIVE
    if not path.is_file():
        return AuditCheck(
            id="ca.certificate",
            status=CheckStatus.FAIL,
            message=f"Root CA certificate not found at {path}",
            fix="Run `pnpm ca:generate` and install it on clients (docs/certificates.md)",
        )
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
    except ValueError:
        return AuditCheck(
            id="ca.certificate",
            status=CheckStatus.FAIL,
            message="Root CA certificate is unreadable",
            fix="Regenerate with `pnpm ca:generate --force`",
        )
    days = (cert.not_valid_after_utc - clock.now().astimezone(UTC)).days
    if days < 0:
        return AuditCheck(
            id="ca.certificate",
            status=CheckStatus.FAIL,
            message=f"Root CA expired {-days} days ago",
            fix="Rotate the CA (docs/certificates.md section 5)",
        )
    status = CheckStatus.WARN if days < CA_WARN_DAYS else CheckStatus.OK
    return AuditCheck(
        id="ca.certificate",
        status=status,
        message=f"Root CA present, expires in {days} days",
        fix="Rotate the CA soon (docs/certificates.md section 5)" if status is CheckStatus.WARN else None,
    )


async def run(db: AsyncSession, settings: Settings) -> SelfAuditReport:
    now = clock.now()
    since = now - timedelta(hours=24)
    checks: list[AuditCheck] = [
        _secret_check("SESSION_SECRET", settings.session_secret.get_secret_value(), required=True),
        _secret_check(
            "ENGINE_API_TOKEN",
            settings.engine_api_token.get_secret_value() if settings.engine_api_token else None,
            required=True,
        ),
        _secret_check(
            "CA_PASSPHRASE",
            settings.ca_passphrase.get_secret_value() if settings.ca_passphrase else None,
            required=True,
        ),
        _secret_check(
            "JWT_SECRET",
            settings.jwt_secret.get_secret_value() if settings.jwt_secret else None,
            required=False,
        ),
        _ca_check(settings),
    ]

    status = await build_status(db, settings)
    checks.append(
        AuditCheck(
            id="engine.online",
            status=CheckStatus.OK if status.online else CheckStatus.WARN,
            message="Engine is online" if status.online else "Engine is offline or has never reported",
            fix=None if status.online else "Start the engine (or `sentinel-api fake-engine` for development)",
        )
    )
    real_drift = [d for d in status.drift if d.field != "engine"]
    checks.append(
        AuditCheck(
            id="engine.drift",
            status=CheckStatus.OK if not real_drift else CheckStatus.WARN,
            message="Engine matches the desired state"
            if not real_drift
            else f"{len(real_drift)} drift item(s): " + "; ".join(d.message for d in real_drift[:5]),
            fix=None if not real_drift else "See GET /api/v1/engine/status",
        )
    )

    system = await get_settings(db, "system", SystemSettings)
    mode = system.kill_switch_mode
    checks.append(
        AuditCheck(
            id="kill_switch.mode",
            status=CheckStatus.WARN if mode is KillSwitchMode.FULL else CheckStatus.OK,
            message={
                KillSwitchMode.OFF: "Kill switch is off",
                KillSwitchMode.PROXY_ONLY: "Kill switch 'proxy_only': web traffic can only leave "
                "through the engine",
                KillSwitchMode.FULL: "Kill switch 'full' blocks all outbound traffic except the engine, "
                "loopback and the LAN",
            }[mode],
            fix="Use 'proxy_only' unless every other program must be cut off"
            if mode is KillSwitchMode.FULL
            else None,
        )
    )

    admins = int(
        await db.scalar(select(func.count(User.id)).where(User.role == Role.ADMIN, User.disabled.is_(False)))
        or 0
    )
    checks.append(
        AuditCheck(
            id="users.admins",
            status=CheckStatus.FAIL if admins == 0 else (CheckStatus.WARN if admins == 1 else CheckStatus.OK),
            message=f"{admins} active admin account(s)",
            fix="Create an admin: `uv run sentinel-api create-admin`"
            if admins == 0
            else ("Consider a second admin as a recovery account" if admins == 1 else None),
        )
    )
    legacy = list((await db.scalars(select(User.username).where(User.password_hash.like("$2%")))).all())
    no_password = int(await db.scalar(select(func.count(User.id)).where(User.password_hash.is_(None))) or 0)
    checks.append(
        AuditCheck(
            id="users.legacy_hashes",
            status=CheckStatus.WARN if legacy else CheckStatus.OK,
            message=f"{len(legacy)} user(s) still on a legacy bcrypt hash: {', '.join(legacy[:10])}"
            if legacy
            else "All password hashes are Argon2id",
            fix="Reset: `uv run sentinel-api create-admin --username <name> --update` (or log in once)"
            if legacy
            else None,
        )
    )
    if no_password:
        checks.append(
            AuditCheck(
                id="users.no_password",
                status=CheckStatus.WARN,
                message=f"{no_password} user(s) have no usable password",
                fix="POST /api/v1/users/{id}/reset-password",
            )
        )
    checks.append(
        AuditCheck(
            id="http.cookie_secure",
            status=CheckStatus.OK if settings.cookie_secure else CheckStatus.WARN,
            message="Session cookies are Secure"
            if settings.cookie_secure
            else "COOKIE_SECURE=false: cookies also travel over HTTP",
            fix=None if settings.cookie_secure else "Serve over HTTPS and set COOKIE_SECURE=true",
        )
    )
    long_retention = system.log_retention_days > 365
    checks.append(
        AuditCheck(
            id="logs.retention",
            status=CheckStatus.WARN if long_retention else CheckStatus.OK,
            message=f"Traffic logs kept {system.log_retention_days} days, at most {system.max_log_rows:,} rows per table",  # noqa: E501
            fix="Lower log_retention_days (privacy, disk)" if long_retention else None,
        )
    )

    # v1 parity: 24h blocked counts, top blocked, recent audit timeline, adaptive suggestions
    async def blocked(model: type[DnsQuery] | type[ProxyRequest]) -> int:
        return int(
            await db.scalar(select(func.count(model.id)).where(model.ts >= since, model.action == "blocked"))
            or 0
        )

    async def top_blocked(column: Any, model: type[DnsQuery] | type[ProxyRequest]) -> list[dict[str, object]]:
        rows = (
            await db.execute(
                select(column, func.count())
                .where(model.ts >= since, model.action == "blocked")
                .group_by(column)
                .order_by(func.count().desc())
                .limit(8)
            )
        ).all()
        return [{"key": k, "count": int(n)} for k, n in rows]

    timeline = (
        await db.scalars(
            select(AuditEvent).where(AuditEvent.timestamp >= since).order_by(AuditEvent.id.desc()).limit(20)
        )
    ).all()
    pending = (
        await db.scalars(
            select(AdaptiveSuggestion)
            .where(AdaptiveSuggestion.status == SuggestionStatus.PENDING)
            .order_by(AdaptiveSuggestion.score.desc())
            .limit(10)
        )
    ).all()
    summary = {
        "window": "24h",
        "blocked": {"dns": await blocked(DnsQuery), "proxy": await blocked(ProxyRequest)},
        "top_blocked": {
            "dns": await top_blocked(DnsQuery.qname, DnsQuery),
            "proxy": await top_blocked(ProxyRequest.host, ProxyRequest),
        },
        "audit_timeline": [
            {
                "timestamp": e.timestamp.isoformat(),
                "actor": e.actor_username,
                "action": e.action,
                "result": e.result.value,
            }
            for e in timeline
        ],
        "adaptive_suggestions": [
            {"domain": s.domain, "score": s.score, "reasons": s.reasons} for s in pending
        ],
        "engine_online": status.online,
        "counts": {c.value: sum(1 for x in checks if x.status is c) for c in CheckStatus},
    }
    return SelfAuditReport(generated_at=now, summary=summary, checks=checks)
