"""Fail-closed, task-specific authorization over persisted policy versions."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal, Optional
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth_service import AgentPrincipal, Principal
from .db import set_security_context
from .db_models import Agent, AgentCredential, AuditEvent, Policy, PolicyVersion, ReviewRequest, Task, Workspace, WorkspaceMember
from .permissions import has_permission
from runtime.linux_runtime import normalize_relative_path


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["read", "write", "execute"]
    path: str = Field(min_length=1, max_length=2000)
    decision: Literal["ALLOW", "REVIEW", "BLOCK"]


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1]
    rules: list[PolicyRule] = Field(min_length=1, max_length=500)
    expires_at: Optional[datetime] = None


class TaskAuthority(BaseModel):
    model_config = ConfigDict(extra="allow")
    permissions: list[str] = Field(default_factory=list, max_length=100)
    allowed_paths: list[str] = Field(default_factory=list, max_length=500)
    expires_at: Optional[datetime] = None


AGENT_RUNTIME_SCOPES = frozenset({"runtime:read", "runtime:write"})


def _credential_scope_allows(scopes: Any, operation: str) -> bool:
    """Validate persisted credential scope data and apply its operation cap.

    Empty and malformed scope documents are disabled. Reject the whole list if
    any entry is unknown, rather than silently accepting a partially understood
    credential.
    """
    if not isinstance(scopes, list) or not scopes:
        return False
    if any(not isinstance(scope, str) or scope not in AGENT_RUNTIME_SCOPES for scope in scopes):
        return False
    if len(scopes) != len(set(scopes)):
        return False
    required_scope = {"read": "runtime:read", "write": "runtime:write"}.get(operation)
    return required_scope is not None and required_scope in scopes


@dataclass(frozen=True)
class AuthorizationResult:
    decision: str
    reason: str
    rule_id: str | None
    policy_version_id: UUID | None
    policy_id: UUID | None = None
    approved_review_request_id: UUID | None = None


def runtime_request_digest(operation: str, target: str, content: str = "",
                           command: list[str] | None = None) -> str:
    payload = json.dumps({"operation": operation, "target": target, "content": content,
                          "command": command or []}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validate_policy_document(document: dict[str, Any]) -> PolicyDocument:
    """Shared strict validation for policy creation and runtime evaluation."""
    parsed = PolicyDocument.model_validate(document)
    for rule in parsed.rules:
        if normalize_relative_path(rule.path) != rule.path:
            raise ValueError("Policy paths must be canonical task-relative paths")
    return parsed


def _not_allowed(reason: str, version_id: UUID | None = None, rule_id: str | None = None) -> AuthorizationResult:
    return AuthorizationResult("BLOCK", reason, rule_id, version_id)


def _is_expired(value: datetime | None, now: datetime) -> bool:
    if value is None:
        return False
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Authority expiration must include a timezone")
    return value.astimezone(timezone.utc) <= now


def authorize_runtime_operation(
    db: Session,
    principal: Principal | AgentPrincipal,
    workspace_id: UUID,
    agent_id: UUID,
    task_id: UUID,
    operation: str,
    target: str,
    expected_policy_version_id: UUID | None = None,
    request_digest: str | None = None,
    approval_request_id: UUID | None = None,
    current_attempt_id: UUID | None = None,
) -> AuthorizationResult:
    """Lock current authority records, validate them, and return a decision.

    Callers keep this transaction open through the short synchronous file dispatch
    and audit commit. Policy writers and revocation routes lock the same policy,
    task, agent, or membership row, so a concurrent change is ordered before or
    after a dispatch rather than silently reusing stale authority.
    """
    user_id = principal.user.id if isinstance(principal, Principal) else None
    set_security_context(db, user_id=user_id, workspace_id=workspace_id)
    if isinstance(principal, AgentPrincipal):
        credential = db.scalar(select(AgentCredential).where(
            AgentCredential.id == principal.credential_id,
            AgentCredential.workspace_id == workspace_id,
            AgentCredential.agent_id == agent_id,
            AgentCredential.task_id == task_id,
        ).with_for_update())
        if (credential is None or credential.revoked_at is not None
                or (credential.expires_at is not None and credential.expires_at <= datetime.now(timezone.utc))):
            raise HTTPException(status_code=403, detail="Agent credential was revoked or expired")
        if not _credential_scope_allows(credential.scopes, operation):
            return _not_allowed("Agent credential does not grant this operation")
        membership = None
    else:
        membership = db.scalar(select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
            WorkspaceMember.status == "active",
        ).with_for_update())
    workspace = db.scalar(select(Workspace).where(
        Workspace.id == workspace_id, Workspace.status == "active",
    ).with_for_update())
    if workspace is None or (isinstance(principal, Principal) and membership is None):
        raise HTTPException(status_code=404, detail="Workspace not found")
    if isinstance(principal, Principal) and not has_permission(membership.role, "agent:use"):
        raise HTTPException(status_code=403, detail="Workspace permission denied")

    agent = db.scalar(select(Agent).where(
        Agent.workspace_id == workspace_id, Agent.id == agent_id,
    ).with_for_update())
    task = db.scalar(select(Task).where(
        Task.workspace_id == workspace_id, Task.agent_id == agent_id, Task.id == task_id,
    ).with_for_update())
    if agent is None or task is None:
        raise HTTPException(status_code=404, detail="Agent or task not found")
    if agent.status != "active" or task.status != "active":
        return _not_allowed("Agent or task authority has been revoked")

    policies = db.scalars(select(Policy).where(
        Policy.workspace_id == workspace_id,
        Policy.agent_id == agent_id,
        Policy.task_id == task_id,
        Policy.status == "active",
    ).with_for_update()).all()
    if len(policies) != 1:
        return _not_allowed("A single active task-specific policy is required")
    policy = policies[0]
    if policy.current_version_id is None:
        return _not_allowed("The active policy has no current immutable version")
    version = db.scalar(select(PolicyVersion).where(
        PolicyVersion.workspace_id == workspace_id,
        PolicyVersion.policy_id == policy.id,
        PolicyVersion.id == policy.current_version_id,
        PolicyVersion.agent_id == agent_id,
        PolicyVersion.task_id == task_id,
    ))
    if version is None:
        return _not_allowed("The active policy version is unavailable or has the wrong context")
    if expected_policy_version_id is not None and version.id != expected_policy_version_id:
        return _not_allowed("The supplied policy version is stale", version.id)

    canonical = json.dumps(version.document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if not hashlib.sha256(canonical.encode("utf-8")).hexdigest() == version.checksum:
        return _not_allowed("The immutable policy version checksum is invalid", version.id)
    try:
        policy_document = validate_policy_document(version.document)
        authority = TaskAuthority.model_validate(task.authority_context)
        now = datetime.now(timezone.utc)
        if _is_expired(policy_document.expires_at, now) or _is_expired(authority.expires_at, now):
            return _not_allowed("Task or policy authority has expired", version.id)
        normalized_target = normalize_relative_path(target) if operation in {"read", "write"} else target
        if operation in {"read", "write"} and normalized_target is None:
            return _not_allowed("Requested path is outside the task workspace", version.id)
        if operation not in {"read", "write", "execute"}:
            return _not_allowed("Unsupported runtime operation", version.id)
        required_permission = {"read": "workspace:read", "write": "workspace:write"}.get(operation)
        if required_permission and required_permission not in authority.permissions:
            return _not_allowed("Task authority does not grant this operation", version.id)
        allowed_paths = [normalize_relative_path(path) for path in authority.allowed_paths]
        if any(path is None for path in allowed_paths):
            return _not_allowed("Task path authority is invalid", version.id)
        if operation in {"read", "write"} and normalized_target not in allowed_paths:
            return _not_allowed("Requested path is outside task-specific authority", version.id)

        if operation == "execute":
            return _not_allowed("Process execution is disabled pending a separately tested isolation boundary", version.id)

        matches = [rule for rule in policy_document.rules
                   if rule.operation == operation and rule.path == normalized_target]
        if len(matches) != 1:
            return _not_allowed("Policy has no unique rule for this operation and path", version.id)
        rule = matches[0]
        rule_id = f"policy:{policy.id}:v{version.version}:{operation}:{rule.path}"
        if rule.decision == "BLOCK":
            return _not_allowed("The current policy blocks this operation", version.id, rule_id)
        if approval_request_id is not None and rule.decision != "REVIEW":
            return _not_allowed("Human approval applies only to an operation currently requiring review", version.id, rule_id)
        if rule.decision == "REVIEW" or approval_request_id is not None:
            if approval_request_id is None:
                return AuthorizationResult("REVIEW", "Human review is required before this operation", rule_id, version.id, policy.id)
            approval = db.scalar(select(ReviewRequest).where(
                ReviewRequest.workspace_id == workspace_id,
                ReviewRequest.id == approval_request_id,
            ).with_for_update())
            if (approval is None or approval.status != "approved" or approval.expires_at <= now
                    or approval.agent_id != agent_id or approval.task_id != task_id
                    or approval.policy_id != policy.id or approval.policy_version_id != version.id
                    or approval.operation != operation or approval.target != normalized_target
                    or request_digest is None or approval.request_digest != request_digest):
                return _not_allowed("The approval is missing, expired, stale, or bound to a different operation", version.id, rule_id)
            prior_attempt_query = select(AuditEvent.id).where(
                AuditEvent.workspace_id == workspace_id,
                AuditEvent.event_type == "runtime.execution_attempt",
                AuditEvent.details["approved_review_request_id"].as_string() == str(approval_request_id),
            )
            if current_attempt_id is not None:
                prior_attempt_query = prior_attempt_query.where(AuditEvent.id != current_attempt_id)
            if db.scalar(prior_attempt_query.limit(1)) is not None:
                return _not_allowed("This approval has already been used or reserved by an execution attempt", version.id, rule_id)
            return AuthorizationResult("ALLOW", "Exact operation approved by an authorized workspace member",
                                       rule_id + ":human-approved", version.id, policy.id, approval.id)
        if rule.decision == "BLOCK":
            return _not_allowed("The current policy blocks this operation", version.id, rule_id)
        return AuthorizationResult("ALLOW", "Task authority and current policy allow this operation", rule_id, version.id, policy.id)
    except (ValidationError, ValueError, TypeError, AttributeError):
        return _not_allowed("Task authority or policy document is invalid", version.id)
