"""Record whether a task may share results with other submissions."""

import sqlalchemy as sa
from alembic import op

revision = "0005_task_result_reuse"
down_revision = "0004_quality_results"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "tasks",
        sa.Column("allow_result_reuse", sa.Boolean(), nullable=False, server_default=sa.true()),
    )


def downgrade() -> None:
    op.drop_column("tasks", "allow_result_reuse")
