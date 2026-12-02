"""Port map 5953+ (data-only)

check-ports: allow-file (the migration must name the old default it replaces)

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-02

Every port SentinelProxy opens by default now comes from shared/ports.json (5953 and up; DNS stays 53).

1. proxy.port: a stored 5309 that no admin ever chose (no audit event changing `port`, same rule as
   migration 0005) is the old default merged in when some other proxy field was saved: it becomes the
   new default 5954. A port an admin chose is kept.
2. The new `gateway` settings document (https_port 5955, http_port 5956, use_standard_ports false) is
   not stored: its defaults apply until an admin saves it.
3. dns.block_response "block_page" needs the gateway on 80/443 (browsers only connect there). A stored
   block_page with use_standard_ports off is switched to null_ip, and an audit event says why.
   (A database that never stored DNS settings reads the new default, null_ip.)

The config version is bumped so the engine re-pulls its configuration (the snapshot has a new `gateway`
section). The downgrade is a no-op.
"""

import json
from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_PROXY_PORT = 5309
NEW_PROXY_PORT = 5954  # shared/ports.json "proxy" (fixed here: a migration must not change later)

BLOCK_PAGE_REASON = (
    "block_page needs the dashboard gateway on the standard ports 80/443 (browsers only connect there), "
    "and gateway.use_standard_ports is off: switched to null_ip. Turn on use_standard_ports first to use "
    "the block page again."
)

audit_events = sa.table(
    "audit_events",
    sa.column("timestamp", sa.DateTime),
    sa.column("actor_username", sa.String),
    sa.column("action", sa.String),
    sa.column("target_type", sa.String),
    sa.column("target_id", sa.String),
    sa.column("result", sa.String),
    sa.column("details", sa.JSON),
)


def _as_dict(value: object) -> dict[str, object] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str | bytes):
        try:
            parsed = json.loads(value)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _load(conn: sa.Connection, key: str) -> dict[str, object] | None:
    row = conn.execute(sa.text("SELECT value FROM settings WHERE key = :k"), {"k": key}).first()
    return None if row is None else _as_dict(row[0])


def _save(conn: sa.Connection, key: str, doc: dict[str, object]) -> None:
    conn.execute(sa.text("UPDATE settings SET value = :v WHERE key = :k"), {"v": json.dumps(doc), "k": key})


def field_was_chosen(conn: sa.Connection, key: str, field: str) -> bool:
    """True if any admin change of settings `key` touched `field` (audit history)."""
    rows = conn.execute(
        sa.text(
            "SELECT details FROM audit_events WHERE target_type = 'settings' AND target_id = :k "
            "AND action = :a"
        ),
        {"k": key, "a": f"config.{key}.update"},
    ).all()
    for (details,) in rows:
        changes = (_as_dict(details) or {}).get("changes")
        if isinstance(changes, dict) and field in changes:
            return True
    return False


def _audit(conn: sa.Connection, key: str, field: str, before: object, after: object, reason: str) -> None:
    conn.execute(
        audit_events.insert().values(
            timestamp=datetime.now(UTC).replace(tzinfo=None),
            actor_username=None,
            action=f"config.{key}.migrate",
            target_type="settings",
            target_id=key,
            result="success",
            details={"migration": revision, "changes": {field: [before, after]}, "reason": reason},
        )
    )


def upgrade() -> None:
    conn = op.get_bind()

    proxy = _load(conn, "proxy")
    if (
        proxy is not None
        and proxy.get("port") == OLD_PROXY_PORT
        and not field_was_chosen(conn, "proxy", "port")
    ):
        proxy["port"] = NEW_PROXY_PORT
        _save(conn, "proxy", proxy)
        _audit(
            conn,
            "proxy",
            "port",
            OLD_PROXY_PORT,
            NEW_PROXY_PORT,
            "old default 5309 replaced by the new default from shared/ports.json (never chosen by an admin)",
        )

    gateway = _load(conn, "gateway") or {}
    dns = _load(conn, "dns")
    if dns is not None and dns.get("block_response") == "block_page" and not gateway.get("use_standard_ports"):
        dns["block_response"] = "null_ip"
        _save(conn, "dns", dns)
        _audit(conn, "dns", "block_response", "block_page", "null_ip", BLOCK_PAGE_REASON)

    # New snapshot section (gateway) and possibly changed values: the engine must re-pull.
    conn.execute(sa.text("UPDATE config_meta SET version = version + 1 WHERE id = 1"))


def downgrade() -> None:
    pass
