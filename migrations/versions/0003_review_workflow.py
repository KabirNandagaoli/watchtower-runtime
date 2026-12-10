"""Persist exact-operation review workflow state.

Revision ID: 0003_review_workflow
Revises: 0002_auth_context
"""
from alembic import op
import sqlalchemy as sa

revision = "0003_review_workflow"
down_revision = "0002_auth_context"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "review_requests",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("review_event_id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("policy_version_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("operation", sa.String(16), nullable=False),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("decided_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("operation IN ('read','write')", name="ck_review_requests_operation"),
        sa.CheckConstraint("status IN ('pending','approved','rejected','consumed','expired')", name="ck_review_requests_status"),
        sa.CheckConstraint("length(request_digest) = 64", name="ck_review_requests_digest"),
        sa.ForeignKeyConstraint(["requested_by_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["decided_by_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["workspace_id", "review_event_id"], ["audit_events.workspace_id", "audit_events.id"], ondelete="RESTRICT", name="fk_review_requests_event"),
        sa.ForeignKeyConstraint(["workspace_id", "agent_id", "task_id"], ["tasks.workspace_id", "tasks.agent_id", "tasks.id"], ondelete="RESTRICT", name="fk_review_requests_task_context"),
        sa.ForeignKeyConstraint(["workspace_id", "policy_id"], ["policies.workspace_id", "policies.id"], ondelete="RESTRICT", name="fk_review_requests_policy"),
        sa.ForeignKeyConstraint(["workspace_id", "policy_id", "policy_version_id"], ["policy_versions.workspace_id", "policy_versions.policy_id", "policy_versions.id"], ondelete="RESTRICT", name="fk_review_requests_policy_version"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("review_event_id", name="uq_review_requests_review_event"),
    )
    op.create_index("ix_review_requests_workspace_id", "review_requests", ["workspace_id"])
    op.create_index("ix_review_requests_workspace_status_created", "review_requests", ["workspace_id", "status", "created_at"])
    op.execute("ALTER TABLE review_requests ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE review_requests FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_workspace_isolation ON review_requests USING (workspace_id = NULLIF(current_setting('watchtower.workspace_id', true), '')::uuid) WITH CHECK (workspace_id = NULLIF(current_setting('watchtower.workspace_id', true), '')::uuid)")
    op.execute("""
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'watchtower_app') THEN
        GRANT SELECT, INSERT, UPDATE ON review_requests TO watchtower_app;
        REVOKE DELETE ON review_requests FROM watchtower_app;
      END IF;
    END $$;
    """)


def downgrade() -> None:
    op.drop_table("review_requests")
