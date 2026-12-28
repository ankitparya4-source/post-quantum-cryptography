"""Add MFA columns, file_access.user_id index, and PostgreSQL RLS policies (INFRA-04, PERF-01).

Revision ID: 0003_prod_hardening_rls_mfa_idx
Revises: 0002_benchmark_reports
Create Date: 2026-12-28
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_prod_hardening_rls_mfa_idx"
down_revision = "0002_benchmark_reports"
branch_labels = None
depends_on = None

_RLS_TABLES = (
    "user_keys",
    "files",
    "file_access",
    "scans",
    "findings",
    "cboms",
)


def upgrade() -> None:
    op.add_column("users", sa.Column("mfa_secret", sa.String(64), nullable=True))
    op.add_column(
        "users",
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index("ix_file_access_user_id", "file_access", ["user_id"])

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in _RLS_TABLES:
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")

        op.execute(
            """
            CREATE POLICY user_keys_tenant_isolation ON user_keys
            USING (
                current_setting('app.bypass_rls', true) = '1'
                OR user_id = current_setting('app.current_user_id', true)
            )
            """
        )
        op.execute(
            """
            CREATE POLICY files_tenant_isolation ON files
            USING (
                current_setting('app.bypass_rls', true) = '1'
                OR owner_id = current_setting('app.current_user_id', true)
                OR EXISTS (
                    SELECT 1 FROM file_access fa
                    WHERE fa.file_id = files.id
                      AND fa.user_id = current_setting('app.current_user_id', true)
                      AND fa.revoked_at IS NULL
                )
            )
            """
        )
        op.execute(
            """
            CREATE POLICY file_access_tenant_isolation ON file_access
            USING (
                current_setting('app.bypass_rls', true) = '1'
                OR user_id = current_setting('app.current_user_id', true)
                OR EXISTS (
                    SELECT 1 FROM files f
                    WHERE f.id = file_access.file_id
                      AND f.owner_id = current_setting('app.current_user_id', true)
                )
            )
            """
        )
        op.execute(
            """
            CREATE POLICY scans_tenant_isolation ON scans
            USING (
                current_setting('app.bypass_rls', true) = '1'
                OR user_id = current_setting('app.current_user_id', true)
            )
            """
        )
        op.execute(
            """
            CREATE POLICY findings_tenant_isolation ON findings
            USING (
                current_setting('app.bypass_rls', true) = '1'
                OR EXISTS (
                    SELECT 1 FROM scans s
                    WHERE s.id = findings.scan_id
                      AND s.user_id = current_setting('app.current_user_id', true)
                )
            )
            """
        )
        op.execute(
            """
            CREATE POLICY cboms_tenant_isolation ON cboms
            USING (
                current_setting('app.bypass_rls', true) = '1'
                OR EXISTS (
                    SELECT 1 FROM scans s
                    WHERE s.id = cboms.scan_id
                      AND s.user_id = current_setting('app.current_user_id', true)
                )
            )
            """
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in _RLS_TABLES:
            op.execute(f"DROP POLICY IF EXISTS {table}_tenant_isolation ON {table}")
            op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

    op.drop_index("ix_file_access_user_id", table_name="file_access")
    op.drop_column("users", "mfa_enabled")
    op.drop_column("users", "mfa_secret")
