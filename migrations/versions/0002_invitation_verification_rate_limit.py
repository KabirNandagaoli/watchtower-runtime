"""Tie email verification to invitations and add persistent login throttling.

Revision ID: 0002_auth_context
Revises: 0001_identity_workspace
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_auth_context"
down_revision = "0001_identity_workspace"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("email_action_tokens", sa.Column("workspace_id", sa.Uuid(), nullable=True))
    op.add_column("email_action_tokens", sa.Column("workspace_invitation_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_email_action_tokens_invitation_workspace", "email_action_tokens", "workspace_invitations",
        ["workspace_id", "workspace_invitation_id"], ["workspace_id", "id"], ondelete="SET NULL",
    )
    op.create_table(
        "auth_rate_limits",
        sa.Column("key_hash", sa.String(length=64), primary_key=True),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("attempts >= 0", name="ck_auth_rate_limits_attempts"),
    )


def downgrade() -> None:
    op.drop_table("auth_rate_limits")
    op.drop_constraint("fk_email_action_tokens_invitation_workspace", "email_action_tokens", type_="foreignkey")
    op.drop_column("email_action_tokens", "workspace_invitation_id")
    op.drop_column("email_action_tokens", "workspace_id")
