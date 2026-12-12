"""Store encrypted input alongside the task that owns it."""

import sqlalchemy as sa
from alembic import op

revision = "0007_task_inputs"
down_revision = "0006_rebind_reused_results"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tasks", sa.Column("handoff_key_id", sa.String(64)))
    op.create_table(
        "task_inputs",
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["task_id"], ["tasks.id"], ondelete="CASCADE", deferrable=True, initially="DEFERRED",
        ),
        sa.PrimaryKeyConstraint("task_id", "kind", "position"),
    )


def downgrade() -> None:
    op.drop_table("task_inputs")
    op.drop_column("tasks", "handoff_key_id")
