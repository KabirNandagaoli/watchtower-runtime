"""Bind agent credentials to a task and attribute SDK review requests.

Revision ID: 0004_agent_credentials
Revises: 0003_review_workflow
"""
from alembic import op
import sqlalchemy as sa

revision = "0004_agent_credentials"
down_revision = "0003_review_workflow"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agent_credentials", sa.Column("task_id", sa.Uuid(), nullable=True))
    op.create_foreign_key("fk_agent_credentials_task_context", "agent_credentials", "tasks",
        ["workspace_id", "agent_id", "task_id"], ["workspace_id", "agent_id", "id"], ondelete="CASCADE")
    op.alter_column("agent_credentials", "task_id", nullable=False)
    op.alter_column("review_requests", "requested_by_user_id", nullable=True)
    op.add_column("review_requests", sa.Column("requested_by_credential_id", sa.Uuid(), nullable=True))
    op.create_foreign_key("fk_review_requests_requesting_credential", "review_requests", "agent_credentials",
        ["workspace_id", "requested_by_credential_id"], ["workspace_id", "id"])
    op.create_check_constraint("ck_review_requests_single_requester", "review_requests",
        "(requested_by_user_id IS NOT NULL) <> (requested_by_credential_id IS NOT NULL)")


def downgrade() -> None:
    op.drop_constraint("ck_review_requests_single_requester", "review_requests", type_="check")
    op.drop_constraint("fk_review_requests_requesting_credential", "review_requests", type_="foreignkey")
    op.drop_column("review_requests", "requested_by_credential_id")
    op.alter_column("review_requests", "requested_by_user_id", nullable=False)
    op.drop_constraint("fk_agent_credentials_task_context", "agent_credentials", type_="foreignkey")
    op.drop_column("agent_credentials", "task_id")
