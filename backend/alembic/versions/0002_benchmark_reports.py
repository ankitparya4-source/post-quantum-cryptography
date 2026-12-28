"""Add benchmark_reports table for persistent server benchmarks (INFRA-02).

Revision ID: 0002_benchmark_reports
Revises: 0001_initial_schema
Create Date: 2026-12-28
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002_benchmark_reports"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "benchmark_reports",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="queued"),
        sa.Column("payload", JSONType, nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_benchmark_reports_user_id", "benchmark_reports", ["user_id"])
    op.create_index("ix_benchmark_reports_status", "benchmark_reports", ["status"])


def downgrade() -> None:
    op.drop_index("ix_benchmark_reports_status", table_name="benchmark_reports")
    op.drop_index("ix_benchmark_reports_user_id", table_name="benchmark_reports")
    op.drop_table("benchmark_reports")
