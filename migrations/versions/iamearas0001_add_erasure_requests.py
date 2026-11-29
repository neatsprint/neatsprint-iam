"""add erasure requests for self-service GDPR erasure

Revision ID: iamearas0001
Revises: iamdevice0001
Create Date: 2026-11-29 20:05:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "iamearas0001"
down_revision: str | None = "iamdevice0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "erasure_requests",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "status IN ('PENDING','RUNNING','COMPLETED','FAILED')", name="status"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_erasure_requests")),
    )
    op.create_index(
        "ix_erasure_requests_tenant_id",
        "erasure_requests",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_erasure_requests_user",
        "erasure_requests",
        ["tenant_id", "user_id", "requested_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_erasure_requests_user", table_name="erasure_requests")
    op.drop_index("ix_erasure_requests_tenant_id", table_name="erasure_requests")
    op.drop_table("erasure_requests")
