"""engine_status.host_drift (Step 6b host reconciler)

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-02

The engine's host reconciler reports where this computer differs from the desired state (system DNS,
system proxy, kill switch rules). The last report is kept with the heartbeat row.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("engine_status") as batch:
        batch.add_column(sa.Column("host_drift", sa.JSON(), nullable=False, server_default="[]"))


def downgrade() -> None:
    with op.batch_alter_table("engine_status") as batch:
        batch.drop_column("host_drift")
