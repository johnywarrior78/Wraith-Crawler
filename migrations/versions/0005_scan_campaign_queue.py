"""Add durable campaigns and lease-based scan jobs.

Revision ID: 0005
Revises: 0004
"""
from __future__ import annotations

from alembic import op

from wraith_crawler.persistence.models import ScanCampaign, ScanJob

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    ScanCampaign.__table__.create(bind, checkfirst=True)
    ScanJob.__table__.create(bind, checkfirst=True)


def downgrade() -> None:
    # Campaign history and assessment links are operational evidence. Preserve
    # them during application rollback rather than silently dropping the queue.
    pass
