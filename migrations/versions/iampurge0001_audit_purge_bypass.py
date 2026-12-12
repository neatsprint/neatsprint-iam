"""Allow a tenant purge to remove its audit rows.

Revision ID: iampurge0001
Revises: iamnotifpref0001

`audit_log` is append-only, which is right for normal operation and wrong for a tenant purge: the
rows contain tenant PII and would otherwise outlive the tenant. The trigger now permits DELETE only
when the purging connection sets ``app.allow_audit_purge``; that is set exclusively by the internal
tenant purge endpoint, which is reachable only with the service token.
"""

from __future__ import annotations

from alembic import op

revision = "iampurge0001"
down_revision = "iamnotifpref0001"
branch_labels = None
depends_on = None

ALLOW_PURGE = """
CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('app.allow_audit_purge', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql
"""

STRICT = """
CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql
"""


def upgrade() -> None:
    op.execute(ALLOW_PURGE)


def downgrade() -> None:
    op.execute(STRICT)
