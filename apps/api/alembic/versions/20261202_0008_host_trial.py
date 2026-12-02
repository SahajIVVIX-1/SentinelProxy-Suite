"""engine_status.host_trial (Step 6c trial mode)

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-02

The engine reports host changes that wait for confirmation (trial mode) in its heartbeat; the dashboard's
"Keep these changes" button stores the confirmation here and the next heartbeat ack hands it to the engine.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("engine_status") as batch:
        batch.add_column(sa.Column("host_trial", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("host_trial_confirm", sa.String(64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("engine_status") as batch:
        batch.drop_column("host_trial_confirm")
        batch.drop_column("host_trial")
