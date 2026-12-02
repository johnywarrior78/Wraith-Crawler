"""Track explicit handoffs to a separate ARTEX service.

Revision ID: 0006
Revises: 0005
"""
from __future__ import annotations

from alembic import op

from wraith_crawler.persistence.models import ArtexTask

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    ArtexTask.__table__.create(op.get_bind(), checkfirst=True)


def downgrade() -> None:
    # External task provenance is assessment evidence and must survive rollback.
    pass
