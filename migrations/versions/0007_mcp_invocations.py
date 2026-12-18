"""Track explicit, allowlisted MCP tool invocations.

Revision ID: 0007
Revises: 0006
"""
from __future__ import annotations

from alembic import op

from wraith_crawler.persistence.models import MCPInvocation

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    MCPInvocation.__table__.create(op.get_bind(), checkfirst=True)


def downgrade() -> None:
    # Invocation provenance is assessment evidence and must survive rollback.
    pass
