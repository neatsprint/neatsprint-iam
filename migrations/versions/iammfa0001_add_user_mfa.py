"""Add account-level TOTP MFA (FR-IAM-10 / IMP-T22).

Revision ID: iammfa0001
Revises: iamearas0001
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "iammfa0001"
down_revision = "iamearas0001"
branch_labels = None
depends_on = None

POLICY = (
    "(nullif(current_setting('app.tenant_id', true), '') IS NULL OR "
    "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)"
)


def upgrade() -> None:
    op.create_table(
        "user_mfa",
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("secret_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("secret_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_step", sa.BigInteger(), nullable=True),
        sa.Column(
            "recovery_hashes",
            sa.ARRAY(sa.String(length=255)),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.PrimaryKeyConstraint("user_id", name="pk_user_mfa"),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_user_mfa_user_id_users",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "confirmed_at IS NULL OR last_used_step IS NOT NULL",
            name="ck_user_mfa_confirmed_step",
        ),
    )
    op.create_index("ix_user_mfa_tenant_id", "user_mfa", ["tenant_id"])
    op.execute("ALTER TABLE user_mfa ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_mfa FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON user_mfa " f"USING ({POLICY}) WITH CHECK ({POLICY})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON user_mfa")
    op.execute("ALTER TABLE user_mfa NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_mfa DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_user_mfa_tenant_id", table_name="user_mfa")
    op.drop_table("user_mfa")
