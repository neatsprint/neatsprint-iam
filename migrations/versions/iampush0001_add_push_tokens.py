"""Add the push-token registry for notifications (P2-T07).

Revision ID: iampush0001
Revises: iammfa0001
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "iampush0001"
down_revision = "iammfa0001"
branch_labels = None
depends_on = None

POLICY = (
    "(nullif(current_setting('app.tenant_id', true), '') IS NULL OR "
    "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)"
)


def upgrade() -> None:
    op.create_table(
        "push_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token", sa.String(length=512), nullable=False),
        sa.Column("provider", sa.String(length=16), nullable=False),
        sa.Column("platform", sa.String(length=16), nullable=False),
        sa.Column("device_name", sa.String(length=120), nullable=True),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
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
        sa.PrimaryKeyConstraint("id", name="pk_push_tokens"),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_push_tokens_user_id_users",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("user_id", "token", name="uq_push_tokens_user_token"),
        sa.CheckConstraint("provider IN ('FCM','APNS','WEB')", name="provider"),
    )
    op.create_index("ix_push_tokens_tenant_id", "push_tokens", ["tenant_id"])
    op.create_index("ix_push_tokens_user", "push_tokens", ["user_id"])
    op.execute("ALTER TABLE push_tokens ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE push_tokens FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON push_tokens "
        f"USING ({POLICY}) WITH CHECK ({POLICY})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON push_tokens")
    op.execute("ALTER TABLE push_tokens NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE push_tokens DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_push_tokens_user", table_name="push_tokens")
    op.drop_index("ix_push_tokens_tenant_id", table_name="push_tokens")
    op.drop_table("push_tokens")
