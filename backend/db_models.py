"""Persistent domain entities; API/Pydantic schemas remain in models.py."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID, uuid4

from sqlalchemy import (CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint,
                        Index, Integer, JSON, String, Text, UniqueConstraint, Uuid, func)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base

JSON_VALUE = JSON().with_variant(JSONB(), "postgresql")


class User(Base):
    __tablename__ = "users"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    email: Mapped[str] = mapped_column(String(254), nullable=False, unique=True)
    email_normalized: Mapped[str] = mapped_column(String(254), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending_verification")
    email_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    __table_args__ = (CheckConstraint("status IN ('pending_verification','active','disabled')", name="ck_users_status"),)


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class EmailActionToken(Base):
    __tablename__ = "email_action_tokens"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    workspace_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    workspace_invitation_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    __table_args__ = (
        CheckConstraint("purpose IN ('verify_email','password_reset')", name="ck_email_action_purpose"),
        ForeignKeyConstraint(["workspace_id", "workspace_invitation_id"], ["workspace_invitations.workspace_id", "workspace_invitations.id"], ondelete="SET NULL", name="fk_email_action_tokens_invitation_workspace"),
    )


class AuthRateLimit(Base):
    __tablename__ = "auth_rate_limits"
    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    __table_args__ = (CheckConstraint("attempts >= 0", name="ck_auth_rate_limits_attempts"),)


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False, unique=True)
    created_by_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    __table_args__ = (CheckConstraint("status IN ('active','disabled')", name="ck_workspaces_status"),)


class WorkspaceMember(Base):
    __tablename__ = "workspace_members"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    invited_by_user_id: Mapped[Optional[UUID]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    joined_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    __table_args__ = (
        UniqueConstraint("workspace_id", "user_id", name="uq_workspace_members_workspace_user"),
        UniqueConstraint("workspace_id", "id", name="uq_workspace_members_workspace_id"),
        CheckConstraint("role IN ('owner','admin','member','viewer')", name="ck_workspace_members_role"),
        CheckConstraint("status IN ('invited','active','suspended')", name="ck_workspace_members_status"),
    )


class WorkspaceInvitation(Base):
    __tablename__ = "workspace_invitations"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    email_normalized: Mapped[str] = mapped_column(String(254), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    invited_by_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    __table_args__ = (CheckConstraint("role IN ('admin','member','viewer')", name="ck_workspace_invitations_role"), UniqueConstraint("workspace_id", "id", name="uq_workspace_invitations_workspace_id"))


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    model: Mapped[str] = mapped_column(String(120), nullable=False, default="GPT-4.1")
    framework: Mapped[str] = mapped_column(String(120), nullable=False, default="Custom")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    metadata_json: Mapped[dict[str, Any]] = mapped_column("metadata", JSON_VALUE, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    __table_args__ = (UniqueConstraint("workspace_id", "id", name="uq_agents_workspace_id"),)


class AgentCredential(Base):
    """Independent, revocable credential bound to one task in one workspace."""
    __tablename__ = "agent_credentials"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    agent_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    task_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    scopes: Mapped[list[str]] = mapped_column(JSON_VALUE, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "agent_id"], ["agents.workspace_id", "agents.id"], ondelete="CASCADE", name="fk_agent_credentials_agent_workspace"),
        ForeignKeyConstraint(["workspace_id", "agent_id", "task_id"], ["tasks.workspace_id", "tasks.agent_id", "tasks.id"], ondelete="CASCADE", name="fk_agent_credentials_task_context"),
        UniqueConstraint("workspace_id", "id", name="uq_agent_credentials_workspace_id"),
    )


class Task(Base):
    __tablename__ = "tasks"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    agent_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    created_by_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    authority_context: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "agent_id"], ["agents.workspace_id", "agents.id"], ondelete="CASCADE", name="fk_tasks_agent_workspace"),
        UniqueConstraint("workspace_id", "id", name="uq_tasks_workspace_id"),
        UniqueConstraint("workspace_id", "agent_id", "id", name="uq_tasks_workspace_agent_id"),
        CheckConstraint("status IN ('draft','active','completed','cancelled','disabled')", name="ck_tasks_status"),
    )


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    agent_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    task_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    current_version_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    created_by_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "agent_id"], ["agents.workspace_id", "agents.id"], name="fk_policies_agent_workspace"),
        ForeignKeyConstraint(["workspace_id", "task_id"], ["tasks.workspace_id", "tasks.id"], name="fk_policies_task_workspace"),
        ForeignKeyConstraint(["workspace_id", "agent_id", "task_id"], ["tasks.workspace_id", "tasks.agent_id", "tasks.id"], name="fk_policies_task_agent_context"),
        ForeignKeyConstraint(["workspace_id", "id", "current_version_id"], ["policy_versions.workspace_id", "policy_versions.policy_id", "policy_versions.id"], name="fk_policies_current_version", deferrable=True, initially="DEFERRED"),
        UniqueConstraint("workspace_id", "id", name="uq_policies_workspace_id"),
        CheckConstraint("status IN ('draft','active','archived')", name="ck_policies_status"),
    )


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    policy_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    agent_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    task_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    document: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, nullable=False)
    checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "policy_id"], ["policies.workspace_id", "policies.id"], ondelete="CASCADE", name="fk_policy_versions_policy_workspace"),
        ForeignKeyConstraint(["workspace_id", "agent_id"], ["agents.workspace_id", "agents.id"], name="fk_policy_versions_agent_workspace"),
        ForeignKeyConstraint(["workspace_id", "task_id"], ["tasks.workspace_id", "tasks.id"], name="fk_policy_versions_task_workspace"),
        ForeignKeyConstraint(["workspace_id", "agent_id", "task_id"], ["tasks.workspace_id", "tasks.agent_id", "tasks.id"], name="fk_policy_versions_task_agent_context"),
        UniqueConstraint("policy_id", "version", name="uq_policy_versions_policy_version"),
        UniqueConstraint("workspace_id", "policy_id", "id", name="uq_policy_versions_policy_context"),
        UniqueConstraint("workspace_id", "id", name="uq_policy_versions_workspace_id"),
        CheckConstraint("version > 0", name="ck_policy_versions_positive_version"),
    )


class ReviewRequest(Base):
    """Mutable workflow state for an immutable, exact-operation review event."""
    __tablename__ = "review_requests"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    review_event_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, unique=True)
    agent_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    task_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    policy_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    policy_version_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    requested_by_user_id: Mapped[Optional[UUID]] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    requested_by_credential_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    operation: Mapped[str] = mapped_column(String(16), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    decided_by_user_id: Mapped[Optional[UUID]] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    decision_reason: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "review_event_id"], ["audit_events.workspace_id", "audit_events.id"], ondelete="RESTRICT", name="fk_review_requests_event"),
        ForeignKeyConstraint(["workspace_id", "agent_id", "task_id"], ["tasks.workspace_id", "tasks.agent_id", "tasks.id"], ondelete="RESTRICT", name="fk_review_requests_task_context"),
        ForeignKeyConstraint(["workspace_id", "policy_id"], ["policies.workspace_id", "policies.id"], ondelete="RESTRICT", name="fk_review_requests_policy"),
        ForeignKeyConstraint(["workspace_id", "policy_id", "policy_version_id"], ["policy_versions.workspace_id", "policy_versions.policy_id", "policy_versions.id"], ondelete="RESTRICT", name="fk_review_requests_policy_version"),
        ForeignKeyConstraint(["workspace_id", "requested_by_credential_id"], ["agent_credentials.workspace_id", "agent_credentials.id"], name="fk_review_requests_requesting_credential"),
        CheckConstraint("(requested_by_user_id IS NOT NULL) <> (requested_by_credential_id IS NOT NULL)", name="ck_review_requests_single_requester"),
        CheckConstraint("operation IN ('read','write')", name="ck_review_requests_operation"),
        CheckConstraint("status IN ('pending','approved','rejected','consumed','expired')", name="ck_review_requests_status"),
        CheckConstraint("length(request_digest) = 64", name="ck_review_requests_digest"),
        Index("ix_review_requests_workspace_status_created", "workspace_id", "status", "created_at"),
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, index=True)
    actor_user_id: Mapped[Optional[UUID]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_credential_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    agent_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    delegated_by_agent_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    task_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    parent_event_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    policy_version_id: Mapped[Optional[UUID]] = mapped_column(Uuid(as_uuid=True))
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False, default="")
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    enforcement_status: Mapped[str] = mapped_column(String(48), nullable=False)
    actual_result: Mapped[Optional[str]] = mapped_column(String(48))
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    rule_id: Mapped[Optional[str]] = mapped_column(String(120))
    correlation_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, default=uuid4)
    details: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, nullable=False, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "actor_credential_id"], ["agent_credentials.workspace_id", "agent_credentials.id"], name="fk_audit_events_actor_credential_workspace"),
        ForeignKeyConstraint(["workspace_id", "agent_id"], ["agents.workspace_id", "agents.id"], name="fk_audit_events_agent_workspace"),
        ForeignKeyConstraint(["workspace_id", "delegated_by_agent_id"], ["agents.workspace_id", "agents.id"], name="fk_audit_events_delegated_agent_workspace"),
        ForeignKeyConstraint(["workspace_id", "task_id"], ["tasks.workspace_id", "tasks.id"], name="fk_audit_events_task_workspace"),
        ForeignKeyConstraint(["workspace_id", "agent_id", "task_id"], ["tasks.workspace_id", "tasks.agent_id", "tasks.id"], name="fk_audit_events_task_agent_context"),
        ForeignKeyConstraint(["workspace_id", "parent_event_id"], ["audit_events.workspace_id", "audit_events.id"], name="fk_audit_events_parent_workspace"),
        ForeignKeyConstraint(["workspace_id", "policy_version_id"], ["policy_versions.workspace_id", "policy_versions.id"], name="fk_audit_events_policy_version_workspace"),
        CheckConstraint("decision IN ('ALLOW','REVIEW','BLOCK')", name="ck_audit_events_decision"),
        CheckConstraint("actor_type IN ('human','agent','system')", name="ck_audit_events_actor_type"),
        UniqueConstraint("workspace_id", "id", name="uq_audit_events_workspace_id"),
        Index("ix_audit_events_workspace_time", "workspace_id", "occurred_at"),
        Index("ix_audit_events_workspace_agent_time", "workspace_id", "agent_id", "occurred_at"),
        Index("ix_audit_events_correlation", "correlation_id"),
        Index("ix_audit_events_parent", "workspace_id", "parent_event_id"),
    )
