"""TLS interception off by default (data-only)

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-02

Step 6a makes `proxy.tls_interception` default to False. Settings documents are only stored once an
admin saves them, so a database without a `proxy` row simply reads the new default (off).

A stored `proxy` document may still hold `tls_interception: true` only because the old default was
merged in when an admin saved some *other* proxy field. That value was never chosen, so it is reset to
false here. If any audit event shows an admin actually changing `tls_interception`, the document is
left exactly as it is. Nothing else in the document is touched, and the downgrade is a no-op.
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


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


def interception_was_chosen(conn: sa.Connection) -> bool:
    rows = conn.execute(
        sa.text(
            "SELECT details FROM audit_events WHERE target_type = 'settings' AND target_id = 'proxy' "
            "AND action = 'config.proxy.update'"
        )
    ).all()
    for (details,) in rows:
        parsed = _as_dict(details) or {}
        changes = parsed.get("changes")
        if isinstance(changes, dict) and "tls_interception" in changes:
            return True
    return False


def upgrade() -> None:
    conn = op.get_bind()
    row = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'proxy'")).first()
    if row is None:
        return  # never saved: the new model default (off) applies
    doc = _as_dict(row[0])
    if doc is None or doc.get("tls_interception") is not True:
        return
    if interception_was_chosen(conn):
        return  # an admin turned it on deliberately: keep it
    doc["tls_interception"] = False
    conn.execute(sa.text("UPDATE settings SET value = :v WHERE key = 'proxy'"), {"v": json.dumps(doc)})
    # The engine's configuration changed, so the engine must re-pull it.
    conn.execute(sa.text("UPDATE config_meta SET version = version + 1 WHERE id = 1"))


def downgrade() -> None:
    pass
