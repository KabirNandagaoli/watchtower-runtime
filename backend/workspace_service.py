"""Workspace-scoped queries and role checks shared by API routers."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth_service import Principal
from .db import set_security_context
from .db_models import AuditEvent, Workspace, WorkspaceMember
from .permissions import has_permission


@dataclass(frozen=True)
class WorkspaceAccess:
    workspace: Workspace
    membership: WorkspaceMember


def require_workspace(db: Session, principal: Principal, workspace_id: UUID, permission: str = "workspace:read") -> WorkspaceAccess:
    set_security_context(db, user_id=principal.user.id, workspace_id=workspace_id)
    workspace = db.scalar(select(Workspace).where(Workspace.id == workspace_id, Workspace.status == "active"))
    membership = db.scalar(select(WorkspaceMember).where(
        WorkspaceMember.workspace_id == workspace_id,
        WorkspaceMember.user_id == principal.user.id,
        WorkspaceMember.status == "active",
    ))
    if workspace is None or membership is None:
        raise HTTPException(status_code=404, detail="Workspace not found")
    if not has_permission(membership.role, permission):
        raise HTTPException(status_code=403, detail="Workspace permission denied")
    return WorkspaceAccess(workspace=workspace, membership=membership)


def add_human_audit(db: Session, *, workspace_id: UUID, user_id: UUID, action: str,
                    target: str, reason: str, result: str, event_type: str) -> None:
    db.add(AuditEvent(
        id=uuid4(), workspace_id=workspace_id, actor_user_id=user_id, actor_type="human",
        event_type=event_type, action=action, target=target, decision="ALLOW",
        enforcement_status="CONTROL_PLANE", actual_result=result, reason=reason,
        correlation_id=uuid4(), details={}, occurred_at=datetime.now(timezone.utc),
    ))
