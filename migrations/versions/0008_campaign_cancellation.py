"""Track cancelled campaign jobs.

Revision ID: 0008
Revises: 0007
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in inspect(bind).get_columns("scan_campaigns")}
    if "cancelled_jobs" not in columns:
        op.add_column(
            "scan_campaigns",
            sa.Column("cancelled_jobs", sa.Integer(), nullable=False, server_default="0"),
        )


def downgrade() -> None:
    # Campaign cancellation counts are operational evidence; preserve them.
    pass
