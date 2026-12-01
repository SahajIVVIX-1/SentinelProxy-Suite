"""Import users and the MAC allowlist from the v1 engine's data/users.db (opened READ-ONLY).

Idempotent: users are matched by legacy id or username, MAC entries by (user, mac). Existing rows
are never modified. bcrypt hashes are kept as-is (they verify and are re-hashed to Argon2id on the
user's next login). Hashes are never printed or logged.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core import security
from sentinel_api.core.clock import clock
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.mac_allowlist import MacAllowlistEntry
from sentinel_api.models.user import Role, User
from sentinel_api.services import audit_service
from sentinel_api.services.config_service import bump_blocklist, bump_version
from sentinel_api.services.context import CLI_CONTEXT
from sentinel_api.services.legacy_config_import import ConfigImportReport, import_config
from sentinel_api.services.mac_service import InvalidMacError, normalize_mac

LEGACY_DB_NAME = "users.db"
BCRYPT_PREFIXES = ("$2a$", "$2b$", "$2y$")


@dataclass
class LegacyImportReport:
    users_found: int = 0
    users_imported: int = 0
    users_already_present: int = 0
    users_without_usable_password: int = 0
    roles_mapped: Counter[str] = field(default_factory=Counter)  # "legacy -> new"
    macs_found: int = 0
    macs_imported: int = 0
    macs_already_present: int = 0
    skipped: list[str] = field(default_factory=list)  # human-readable reasons, no secrets
    config: ConfigImportReport | None = None
    skipped_report: Path | None = None  # file listing every skipped item (users, MACs, config, domains)


def map_role(legacy_role: str | None) -> Role:
    return Role.ADMIN if (legacy_role or "").strip().lower() == "admin" else Role.VIEWER


def _parse_ts(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace(" ", "T"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.is_file():
        raise FileNotFoundError(f"Legacy database not found: {db_path}")
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _read_legacy(db_path: Path) -> tuple[list[sqlite3.Row], list[sqlite3.Row]]:
    conn = _open_readonly(db_path)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "users" not in tables:
            raise ValueError(f"{db_path} has no 'users' table; is this the v1 users.db?")
        users = conn.execute(
            "SELECT id, username, password, role, created_at FROM users ORDER BY id"
        ).fetchall()
        macs: list[sqlite3.Row] = []
        if "mac_allowlist" in tables:
            macs = conn.execute(
                "SELECT id, username, mac_address, description, created_at FROM mac_allowlist ORDER BY id"
            ).fetchall()
        return users, macs
    finally:
        conn.close()


async def import_legacy(
    db: AsyncSession, data_dir: Path, report_dir: Path | None = None
) -> LegacyImportReport:
    """Import users + MAC allowlist, then v1 configuration. `report_dir` receives the skipped-items file."""
    report = LegacyImportReport()
    legacy_users, legacy_macs = _read_legacy(data_dir / LEGACY_DB_NAME)
    report.users_found = len(legacy_users)
    report.macs_found = len(legacy_macs)

    by_legacy_name: dict[str, User] = {}
    legacy_names = {str(r["username"] or "").lower() for r in legacy_users}
    for row in legacy_users:
        username = str(row["username"] or "")
        try:
            security.validate_username(username)
        except security.PolicyError:
            report.skipped.append(
                f"user legacy_id={row['id']}: username does not meet the new policy (3-32 [A-Za-z0-9_.-])"
            )
            continue

        existing = await db.scalar(
            select(User).where((User.legacy_id == row["id"]) | (User.username == username))
        )
        if existing is not None:
            report.users_already_present += 1
            by_legacy_name[username.lower()] = existing
            continue

        legacy_hash = str(row["password"] or "")
        usable = legacy_hash.startswith(BCRYPT_PREFIXES)
        if not usable:
            report.users_without_usable_password += 1  # plaintext/unknown: must be reset
        role = map_role(row["role"])
        report.roles_mapped[f"{row['role']} -> {role.value}"] += 1
        created = _parse_ts(row["created_at"]) or clock.now()
        user = User(
            username=username,
            password_hash=legacy_hash if usable else None,
            role=role,
            disabled=False,
            created_at=created,
            updated_at=clock.now(),
            legacy_id=int(row["id"]),
        )
        db.add(user)
        await db.flush()
        by_legacy_name[username.lower()] = user
        report.users_imported += 1

    for mac_row in legacy_macs:
        owner_name = str(mac_row["username"] or "").lower()
        owner = by_legacy_name.get(owner_name)
        if owner is None:
            reason = (
                "owner user was skipped (see above)"
                if owner_name in legacy_names
                else "orphan: owner no longer exists in the legacy users table"
            )
            report.skipped.append(f"mac legacy_id={mac_row['id']}: {reason}")
            continue
        try:
            mac = normalize_mac(str(mac_row["mac_address"] or ""))
        except InvalidMacError as exc:
            report.skipped.append(f"mac legacy_id={mac_row['id']}: {exc}")
            continue
        exists = await db.scalar(
            select(MacAllowlistEntry.id).where(
                MacAllowlistEntry.user_id == owner.id, MacAllowlistEntry.mac == mac
            )
        )
        if exists is not None:
            report.macs_already_present += 1
            continue
        db.add(
            MacAllowlistEntry(
                user_id=owner.id,
                mac=mac,
                description=str(mac_row["description"] or "")[:200],
                created_at=_parse_ts(mac_row["created_at"]) or clock.now(),
            )
        )
        report.macs_imported += 1

    config_report = await import_config(db, data_dir)
    report.config = config_report
    if config_report.changed:
        await bump_version(db)  # the whole legacy import is ONE configuration change
        if config_report.blocklist_imported:
            await bump_blocklist(db, {"dns", "proxy"})

    audit_service.record(
        db,
        action="legacy.import",
        result=AuditResult.SUCCESS,
        actor=None,
        ctx=CLI_CONTEXT,
        details={
            "users_found": report.users_found,
            "users_imported": report.users_imported,
            "users_already_present": report.users_already_present,
            "users_without_usable_password": report.users_without_usable_password,
            "macs_imported": report.macs_imported,
            "macs_already_present": report.macs_already_present,
            "skipped": len(report.skipped) + len(config_report.skipped),
            "config": config_report.counts(),
        },
    )
    await db.commit()
    report.skipped_report = _write_skipped_report(report, report_dir)
    return report


def _write_skipped_report(report: LegacyImportReport, report_dir: Path | None) -> Path | None:
    lines = list(report.skipped) + (list(report.config.skipped) if report.config else [])
    if not lines or report_dir is None:
        return None
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"legacy-import-{clock.now().strftime('%Y%m%dT%H%M%SZ')}.txt"
    header = f"# sentinel-api import-legacy: {len(lines)} skipped item(s). Hashes/secrets are never listed.\n"
    path.write_bytes((header + "\n".join(lines) + "\n").encode("utf-8"))
    return path
