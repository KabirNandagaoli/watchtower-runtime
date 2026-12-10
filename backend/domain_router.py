"""Persistent, workspace-scoped agent, task, policy, audit, and runtime APIs."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4, uuid5, NAMESPACE_URL

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select, func, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .auth_service import AgentPrincipal, Principal, get_agent_principal, get_current_principal, verify_csrf
from .db import get_db, set_security_context
from .db_models import Agent as AgentRecord, AgentCredential, AuditEvent, Policy, PolicyVersion, ReviewRequest, Task
from .domain_schemas import AgentCreate as AgentInput, AgentCredentialCreate, PolicyCreate, PolicyVersionCreate, ReviewDecision, RuntimeAction, TaskCreate
from .models import ActionRequest
from .authorization_service import runtime_request_digest, validate_policy_document
from .execution_gateway import DispatchResult, dispatch_runtime_operation, evaluate_runtime_request
from .workspace_service import add_human_audit, require_workspace
from .security import hash_token, new_opaque_token

router = APIRouter(prefix="/api/v1/workspaces/{workspace_id}", tags=["workspace-domain"])


def _safe_audit_target(value: str) -> str:
    """Keep useful target context while removing common inline credentials and PII."""
    value = value[:2000]
    value = re.sub(r"(?i)(password|passwd|token|secret|api[-_]?key|authorization)(\s*[:=]\s*)[^\s&,]+",
                   r"\1\2[REDACTED]", value)
    value = re.sub(r"(?i)bearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [REDACTED]", value)
    value = re.sub(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", "[REDACTED_EMAIL]", value, flags=re.I)
    value = re.sub(r"(https?://[^/?#\s]+)\?[^\s#]*", r"\1?[REDACTED]", value, flags=re.I)
    return value


def _agent_json(agent: AgentRecord, task: Task | None) -> dict[str, Any]:
    authority = task.authority_context if task else {}
    return {
        "id": str(agent.id), "workspace_id": str(agent.workspace_id), "name": agent.name,
        "purpose": agent.purpose, "model": agent.model, "framework": agent.framework,
        "task": task.description if task else "", "task_id": str(task.id) if task else None, "status": agent.status,
        "tools": authority.get("tools", []), "data": authority.get("data", []),
        "permissions": authority.get("permissions", []), "limits": authority.get("limits", {}),
        "allowed_paths": authority.get("allowed_paths", []),
        "approval_requirements": authority.get("approval_requirements", ""),
        "created_at": agent.created_at.isoformat(),
    }


def _get_agent_task(db: Session, workspace_id: UUID, agent_id: UUID, task_id: UUID) -> tuple[AgentRecord, Task]:
    agent = db.scalar(select(AgentRecord).where(AgentRecord.workspace_id == workspace_id,
                                                AgentRecord.id == agent_id))
    task = db.scalar(select(Task).where(Task.workspace_id == workspace_id, Task.agent_id == agent_id,
                                       Task.id == task_id, Task.status == "active"))
    if agent is None or task is None or agent.status != "active":
        raise HTTPException(status_code=404, detail="Agent or active task not found")
    return agent, task


def _record_event(db: Session, *, workspace_id: UUID, principal: Principal | AgentPrincipal, agent_id: UUID,
                  task_id: UUID | None, action: str, target: str, decision: str,
                  enforcement: str, actual_result: str | None, reason: str,
                  rule_id: str | None, details: dict[str, Any] | None = None,
                  policy_version_id: UUID | None = None, event_type: str | None = None,
                  correlation_id: UUID | None = None, parent_event_id: UUID | None = None,
                  event_id: UUID | None = None) -> AuditEvent:
    is_agent = isinstance(principal, AgentPrincipal)
    event = AuditEvent(
        id=event_id or uuid4(), workspace_id=workspace_id,
        actor_user_id=None if is_agent else principal.user.id,
        actor_type="agent" if is_agent else "human",
        actor_credential_id=principal.credential_id if is_agent else None,
        agent_id=agent_id, task_id=task_id,
        event_type=event_type or ("runtime.authorization" if enforcement != "CONTROL_PLANE" else "authorization.decision"),
        parent_event_id=parent_event_id,
        action=action[:80], target=_safe_audit_target(target), decision=decision,
        enforcement_status=enforcement, actual_result=actual_result,
        policy_version_id=policy_version_id,
        reason=reason[:4000], rule_id=rule_id, correlation_id=correlation_id or uuid4(),
        details=details or {}, occurred_at=datetime.now(timezone.utc),
    )
    db.add(event)
    return event


def _review_details(content: str) -> dict[str, Any]:
    raw = content.encode("utf-8")
    return {"state": "pending", "request_sha256": hashlib.sha256(raw).hexdigest(),
            "request_bytes": len(raw)}


def _create_review_request(db: Session, *, workspace_id: UUID, review_event: AuditEvent,
                           principal: Principal | AgentPrincipal, agent_id: UUID, task_id: UUID,
                           policy_id: UUID | None, policy_version_id: UUID | None,
                           operation: str, target: str, digest: str) -> ReviewRequest | None:
    if operation not in {"read", "write"} or policy_id is None or policy_version_id is None:
        return None
    now = datetime.now(timezone.utc)
    is_agent = isinstance(principal, AgentPrincipal)
    request = ReviewRequest(id=uuid4(), workspace_id=workspace_id, review_event_id=review_event.id,
                            agent_id=agent_id, task_id=task_id, policy_id=policy_id,
                            policy_version_id=policy_version_id,
                            requested_by_user_id=None if is_agent else principal.user.id,
                            requested_by_credential_id=principal.credential_id if is_agent else None,
                            operation=operation, target=target, request_digest=digest, status="pending",
                            created_at=now, expires_at=now + timedelta(days=7))
    db.add(request)
    return request


@router.get("/agents")
def list_agents(workspace_id: UUID, principal: Principal = Depends(get_current_principal),
                db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "agent:read")
    agents = db.scalars(select(AgentRecord).where(AgentRecord.workspace_id == workspace_id)
                        .order_by(AgentRecord.created_at)).all()
    tasks = db.scalars(select(Task).where(Task.workspace_id == workspace_id, Task.status == "active")
                       .order_by(Task.created_at)).all()
    primary_task_by_agent: dict[UUID, Task] = {}
    for task in tasks:
        primary_task_by_agent.setdefault(task.agent_id, task)
    return [_agent_json(agent, primary_task_by_agent.get(agent.id)) for agent in agents]


@router.post("/agents", status_code=201)
def create_agent(workspace_id: UUID, payload: AgentInput, request: Request,
                 principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "agent:create")
    agent = AgentRecord(id=uuid4(), workspace_id=workspace_id, created_by_user_id=principal.user.id,
                        name=payload.name, purpose=payload.purpose, model=payload.model,
                        framework=payload.framework, status="active", metadata_json={})
    task = Task(id=uuid4(), workspace_id=workspace_id, agent_id=agent.id,
                created_by_user_id=principal.user.id, name=payload.name[:160], description=payload.task,
                        authority_context={"tools": payload.tools, "data": payload.data,
                                   "permissions": payload.permissions, "limits": payload.limits,
                                   "allowed_paths": payload.allowed_paths or payload.data,
                                   "approval_requirements": payload.approval_requirements}, status="active")
    db.add_all([agent, task])
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="agent.create", target=str(agent.id), reason="Workspace agent and task created",
                    result="AGENT_CREATED", event_type="agent.created")
    db.commit()
    return _agent_json(agent, task)


@router.post("/agents/{agent_id}/revoke")
def revoke_agent(workspace_id: UUID, agent_id: UUID, request: Request,
                 principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "agent:manage")
    agent = db.scalar(select(AgentRecord).where(
        AgentRecord.workspace_id == workspace_id, AgentRecord.id == agent_id,
    ).with_for_update())
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    agent.status = "disabled"
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="agent.revoke", target=str(agent_id), reason="Agent authority was revoked",
                    result="AGENT_DISABLED", event_type="agent.revoked")
    db.commit()
    return {"agent_id": str(agent_id), "status": agent.status}


@router.get("/agents/{agent_id}")
def get_agent(workspace_id: UUID, agent_id: UUID, principal: Principal = Depends(get_current_principal),
              db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "agent:read")
    row = db.execute(select(AgentRecord, Task).join(Task, (Task.workspace_id == AgentRecord.workspace_id)
                       & (Task.agent_id == AgentRecord.id)).where(AgentRecord.workspace_id == workspace_id,
                       AgentRecord.id == agent_id, Task.status == "active").order_by(Task.created_at.desc()).limit(1)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    return _agent_json(*row)


@router.get("/tasks")
def list_tasks(workspace_id: UUID, principal: Principal = Depends(get_current_principal),
               db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "task:read")
    rows = db.scalars(select(Task).where(Task.workspace_id == workspace_id).order_by(Task.created_at)).all()
    return [{"id": str(t.id), "agent_id": str(t.agent_id), "name": t.name, "description": t.description,
             "authority_context": t.authority_context, "status": t.status, "created_at": t.created_at.isoformat()}
            for t in rows]


@router.post("/agents/{agent_id}/tasks", status_code=201)
def create_task(workspace_id: UUID, agent_id: UUID, payload: TaskCreate, request: Request,
                principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "task:create")
    agent = db.scalar(select(AgentRecord).where(AgentRecord.workspace_id == workspace_id,
                                               AgentRecord.id == agent_id, AgentRecord.status == "active"))
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    task = Task(id=uuid4(), workspace_id=workspace_id, agent_id=agent_id,
                created_by_user_id=principal.user.id, name=payload.name,
                description=payload.description, authority_context=payload.authority_context,
                status="active")
    db.add(task)
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="task.create", target=str(task.id), reason="Agent task authority context created",
                    result="TASK_CREATED", event_type="task.created")
    db.commit()
    return {"id": str(task.id), "agent_id": str(agent_id), "name": task.name,
            "description": task.description, "authority_context": task.authority_context,
            "status": task.status, "created_at": task.created_at.isoformat()}


@router.post("/tasks/{task_id}/revoke")
def revoke_task(workspace_id: UUID, task_id: UUID, request: Request,
                principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "task:manage")
    task = db.scalar(select(Task).where(
        Task.workspace_id == workspace_id, Task.id == task_id,
    ).with_for_update())
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    task.status = "cancelled"
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="task.revoke", target=str(task_id), reason="Task authority was revoked",
                    result="TASK_CANCELLED", event_type="task.revoked")
    db.commit()
    return {"task_id": str(task_id), "status": task.status}


@router.get("/policies")
def list_policies(workspace_id: UUID, principal: Principal = Depends(get_current_principal),
                  db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "policy:read")
    policies = db.scalars(select(Policy).where(Policy.workspace_id == workspace_id).order_by(Policy.created_at)).all()
    return [{"id": str(p.id), "name": p.name, "description": p.description, "status": p.status,
             "agent_id": str(p.agent_id) if p.agent_id else None, "task_id": str(p.task_id) if p.task_id else None,
             "current_version_id": str(p.current_version_id) if p.current_version_id else None,
             "created_at": p.created_at.isoformat()} for p in policies]


@router.post("/policies", status_code=201)
def create_policy(workspace_id: UUID, payload: PolicyCreate, request: Request,
                  principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "policy:manage")
    try:
        agent_id = UUID(payload.agent_id) if payload.agent_id else None
        task_id = UUID(payload.task_id) if payload.task_id else None
        validate_policy_document(payload.document)
    except Exception:
        # Keep policy validation errors generic; never echo attacker-controlled documents.
        raise HTTPException(status_code=422, detail="Policy context or document is invalid") from None
    if not agent_id or not task_id:
        raise HTTPException(status_code=422, detail="Runtime policies must specify an agent and task")
    task = db.scalar(select(Task).where(
        Task.workspace_id == workspace_id, Task.agent_id == agent_id, Task.id == task_id,
    ).with_for_update())
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    active_policy = db.scalar(select(Policy.id).where(
        Policy.workspace_id == workspace_id, Policy.agent_id == agent_id,
        Policy.task_id == task_id, Policy.status == "active",
    ).limit(1))
    if active_policy is not None:
        raise HTTPException(status_code=409, detail="This task already has an active policy")
    policy_id, version_id = uuid4(), uuid4()
    document_raw = json.dumps(payload.document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    version = PolicyVersion(id=version_id, workspace_id=workspace_id, policy_id=policy_id,
                            agent_id=agent_id, task_id=task_id, version=1, document=payload.document,
                            checksum=hashlib.sha256(document_raw.encode("utf-8")).hexdigest(),
                            created_by_user_id=principal.user.id)
    record = Policy(id=policy_id, workspace_id=workspace_id, agent_id=agent_id, task_id=task_id,
                    current_version_id=version_id, name=payload.name, description=payload.description,
                    status="active", created_by_user_id=principal.user.id)
    db.add_all([record, version])
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id, action="policy.create",
                    target=str(policy_id), reason="Version 1 of a workspace policy was created",
                    result="POLICY_CREATED", event_type="policy.created")
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(status_code=422, detail="Policy context is invalid for this workspace") from None
    return {"id": str(policy_id), "version_id": str(version_id), "version": 1, "name": payload.name,
            "checksum": version.checksum}


@router.get("/policies/{policy_id}/versions")
def list_policy_versions(workspace_id: UUID, policy_id: UUID,
                         principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "policy:read")
    versions = db.scalars(select(PolicyVersion).where(PolicyVersion.workspace_id == workspace_id,
                                PolicyVersion.policy_id == policy_id).order_by(PolicyVersion.version)).all()
    if not versions:
        raise HTTPException(status_code=404, detail="Policy not found")
    return [{"id": str(v.id), "version": v.version, "document": v.document,
             "checksum": v.checksum, "created_at": v.created_at.isoformat()} for v in versions]


@router.post("/policies/{policy_id}/versions", status_code=201)
def create_policy_version(workspace_id: UUID, policy_id: UUID, payload: PolicyVersionCreate,
                          request: Request, principal: Principal = Depends(get_current_principal),
                          db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "policy:manage")
    try:
        validate_policy_document(payload.document)
    except Exception:
        raise HTTPException(status_code=422, detail="Policy document is invalid") from None
    policy = db.scalar(select(Policy).where(Policy.workspace_id == workspace_id,
                                            Policy.id == policy_id).with_for_update())
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    latest = db.scalar(select(func.max(PolicyVersion.version)).where(
        PolicyVersion.workspace_id == workspace_id, PolicyVersion.policy_id == policy_id)) or 0
    next_version = latest + 1
    version_id = uuid4()
    document_raw = json.dumps(payload.document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    version = PolicyVersion(id=version_id, workspace_id=workspace_id, policy_id=policy_id,
                            agent_id=policy.agent_id, task_id=policy.task_id, version=next_version,
                            document=payload.document,
                            checksum=hashlib.sha256(document_raw.encode("utf-8")).hexdigest(),
                            created_by_user_id=principal.user.id)
    policy.current_version_id = version_id
    db.add(version)
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id, action="policy.version.create",
                    target=str(policy_id), reason=f"Policy version {next_version} was created",
                    result="POLICY_VERSION_CREATED", event_type="policy.version_created")
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(status_code=409, detail="Policy version could not be created") from None
    return {"id": str(version_id), "policy_id": str(policy_id), "version": next_version,
            "checksum": version.checksum}


@router.post("/policies/{policy_id}/revoke")
def revoke_policy(workspace_id: UUID, policy_id: UUID, request: Request,
                  principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "policy:manage")
    policy = db.scalar(select(Policy).where(
        Policy.workspace_id == workspace_id, Policy.id == policy_id,
    ).with_for_update())
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    policy.status = "archived"
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
                    action="policy.revoke", target=str(policy_id), reason="Policy authority was revoked",
                    result="POLICY_ARCHIVED", event_type="policy.revoked")
    db.commit()
    return {"policy_id": str(policy_id), "status": policy.status}


@router.get("/audit-events")
def list_audit_events(workspace_id: UUID, limit: int = 100,
                      principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "audit:read")
    limit = max(1, min(limit, 500))
    rows = db.scalars(select(AuditEvent).where(AuditEvent.workspace_id == workspace_id)
                      .order_by(AuditEvent.occurred_at.desc()).limit(limit)).all()
    return [{"id": str(e.id), "timestamp": e.occurred_at.isoformat(), "actor_user_id": str(e.actor_user_id) if e.actor_user_id else None,
             "actor_type": e.actor_type,
             "actor_credential_id": str(e.actor_credential_id) if e.actor_credential_id else None,
             "agent_id": str(e.agent_id) if e.agent_id else None,
             "task_id": str(e.task_id) if e.task_id else None,
             "parent_event_id": str(e.parent_event_id) if e.parent_event_id else None,
             "correlation_id": str(e.correlation_id),
             "policy_version_id": str(e.policy_version_id) if e.policy_version_id else None,
             "event_type": e.event_type, "action": e.action, "target": e.target,
             "decision": e.decision, "reason": e.reason, "rule": e.rule_id,
             "enforcement_status": e.enforcement_status, "actual_result": e.actual_result,
             "details": e.details} for e in rows]


@router.post("/agent-runtime/agents/{agent_id}/tasks/{task_id}/actions")
def agent_runtime_action(workspace_id: UUID, agent_id: UUID, task_id: UUID, payload: RuntimeAction,
                         principal: AgentPrincipal = Depends(get_agent_principal),
                         db: Session = Depends(get_db)):
    if payload.agent_id != str(agent_id) or payload.task_id != str(task_id):
        raise HTTPException(status_code=403, detail="Request context does not match the agent credential")
    if payload.operation not in {"read", "write"}:
        raise HTTPException(status_code=422, detail="Only task-scoped file operations are supported")
    if f"runtime:{payload.operation}" not in principal.scopes:
        raise HTTPException(status_code=403, detail="Agent credential does not grant this operation")
    return _runtime_action_core(workspace_id, payload, principal, db)


@router.get("/agents/{agent_id}/tasks/{task_id}/credentials")
def list_agent_credentials(workspace_id: UUID, agent_id: UUID, task_id: UUID,
                           principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """List credential metadata for workspace administrators; never return token material."""
    require_workspace(db, principal, workspace_id, "agent:manage")
    rows = db.scalars(select(AgentCredential).where(
        AgentCredential.workspace_id == workspace_id,
        AgentCredential.agent_id == agent_id,
        AgentCredential.task_id == task_id,
    ).order_by(AgentCredential.created_at.desc())).all()
    now = datetime.now(timezone.utc)
    return [{
        "id": str(row.id), "name": row.name, "scopes": row.scopes,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
        "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
        "status": "revoked" if row.revoked_at else "expired" if row.expires_at and row.expires_at <= now else "active",
    } for row in rows]


@router.post("/agents/{agent_id}/tasks/{task_id}/credentials", status_code=201)
def create_agent_credential(workspace_id: UUID, agent_id: UUID, task_id: UUID,
                            payload: AgentCredentialCreate, request: Request, response: Response,
                            principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "agent:manage")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    agent, task = _get_agent_task(db, workspace_id, agent_id, task_id)
    raw = "wt_agent_" + new_opaque_token()
    now = datetime.now(timezone.utc)
    credential = AgentCredential(id=uuid4(), workspace_id=workspace_id, agent_id=agent.id,
        task_id=task.id, name=payload.name, secret_hash=hash_token(raw),
        scopes=["runtime:read", "runtime:write"],
        created_at=now, expires_at=now + timedelta(days=payload.expires_in_days))
    db.add(credential)
    add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
        action="agent.credential.issue", target=str(credential.id), reason="Task-scoped agent credential issued",
        result="CREDENTIAL_ISSUED", event_type="agent.credential_issued")
    db.commit()
    return {"credential_id": str(credential.id), "workspace_id": str(workspace_id),
            "agent_id": str(agent.id), "task_id": str(task.id), "name": credential.name,
            "expires_at": credential.expires_at.isoformat(), "token": raw}


@router.post("/agents/{agent_id}/tasks/{task_id}/credentials/{credential_id}/revoke")
def revoke_agent_credential(workspace_id: UUID, agent_id: UUID, task_id: UUID, credential_id: UUID,
                            request: Request, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "agent:manage")
    credential = db.scalar(select(AgentCredential).where(AgentCredential.workspace_id == workspace_id,
        AgentCredential.agent_id == agent_id, AgentCredential.task_id == task_id,
        AgentCredential.id == credential_id).with_for_update())
    if credential is None:
        raise HTTPException(status_code=404, detail="Agent credential not found")
    if credential.revoked_at is None:
        credential.revoked_at = datetime.now(timezone.utc)
        add_human_audit(db, workspace_id=workspace_id, user_id=principal.user.id,
            action="agent.credential.revoke", target=str(credential.id), reason="Task-scoped agent credential revoked",
            result="CREDENTIAL_REVOKED", event_type="agent.credential_revoked")
        db.commit()
    return {"credential_id": str(credential.id), "status": "revoked"}


@router.post("/runtime/actions")
def run_runtime_action(workspace_id: UUID, payload: RuntimeAction, request: Request,
                       principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "agent:use")
    try:
        UUID(payload.agent_id); UUID(payload.task_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="Agent and task identifiers must be UUIDs") from None
    return _runtime_action_core(workspace_id, payload, principal, db)


def _runtime_action_core(workspace_id: UUID, payload: RuntimeAction,
                         principal: Principal | AgentPrincipal, db: Session):
    try:
        agent_id, task_id = UUID(payload.agent_id), UUID(payload.task_id)
        expected_version_id = UUID(payload.policy_version_id) if payload.policy_version_id else None
        approval_request_id = UUID(payload.approval_request_id) if payload.approval_request_id else None
    except ValueError:
        raise HTTPException(status_code=422, detail="Runtime identifiers must be UUIDs") from None
    target = payload.target or " ".join(payload.command)
    try:
        authorization = evaluate_runtime_request(db, principal, workspace_id, agent_id, task_id,
                                                 payload.operation, target, expected_version_id,
                                                 payload.content, payload.command, approval_request_id)
        correlation_id = uuid4()
        auth_event = _record_event(
            db, workspace_id=workspace_id, principal=principal, agent_id=agent_id,
            task_id=task_id, action=payload.operation, target=target, decision=authorization.decision,
            enforcement="AUTHORIZATION_GRANTED" if authorization.decision == "ALLOW"
            else "PENDING_APPROVAL" if authorization.decision == "REVIEW" else "NOT_EXECUTED",
            actual_result=None, reason=authorization.reason, rule_id=authorization.rule_id,
            policy_version_id=authorization.policy_version_id,
            event_type="runtime.authorization", correlation_id=correlation_id,
        )
        db.flush()
        authorization_event_id = auth_event.id
        if authorization.decision == "REVIEW":
            review_event = _record_event(
                db, workspace_id=workspace_id, principal=principal, agent_id=agent_id,
                task_id=task_id, action=payload.operation, target=target, decision="REVIEW",
                enforcement="PENDING_APPROVAL", actual_result=None,
                reason="Persisted review request; no approval has been granted",
                rule_id=authorization.rule_id, policy_version_id=authorization.policy_version_id,
                event_type="authorization.review_requested", correlation_id=correlation_id,
                parent_event_id=auth_event.id, details={**_review_details(payload.content),
                    "request_digest": runtime_request_digest(payload.operation, target, payload.content, payload.command)},
            )
            db.flush()
            review_request = _create_review_request(
                db, workspace_id=workspace_id, review_event=review_event, principal=principal,
                agent_id=agent_id, task_id=task_id, policy_id=authorization.policy_id,
                policy_version_id=authorization.policy_version_id, operation=payload.operation,
                target=target, digest=runtime_request_digest(payload.operation, target, payload.content, payload.command),
            )
            db.commit()
            return {"id": str(review_event.id), "authorization_event_id": str(authorization_event_id),
                    "review_request_id": str(review_request.id) if review_request else None,
                    "timestamp": review_event.occurred_at.isoformat(), "agent_id": str(agent_id),
                    "task_id": str(task_id), "action": payload.operation, "target": target,
                    "decision": "REVIEW", "policy_decision": "REVIEW",
                    "enforcement_status": "PENDING_APPROVAL", "actual_result": None,
                    "reason": authorization.reason, "rule": authorization.rule_id or "review-required",
                    "policy_version_id": str(authorization.policy_version_id)
                    if authorization.policy_version_id else None}
        if authorization.decision != "ALLOW":
            db.commit()
            return {"id": str(auth_event.id), "timestamp": auth_event.occurred_at.isoformat(),
                    "agent_id": str(agent_id), "task_id": str(task_id), "action": payload.operation,
                    "target": target, "decision": authorization.decision,
                    "policy_decision": authorization.decision, "enforcement_status": "NOT_EXECUTED",
                    "actual_result": None, "reason": authorization.reason,
                    "rule": authorization.rule_id or "default-deny",
                    "policy_version_id": str(authorization.policy_version_id)
                    if authorization.policy_version_id else None}

        attempt_event = _record_event(
            db, workspace_id=workspace_id, principal=principal, agent_id=agent_id,
            task_id=task_id, action=payload.operation, target=target, decision="ALLOW",
            enforcement="DISPATCH_PENDING", actual_result=None,
            reason="Authorized attempt persisted before dispatch", rule_id=authorization.rule_id,
            policy_version_id=authorization.policy_version_id,
            event_type="runtime.execution_attempt", correlation_id=correlation_id,
            parent_event_id=auth_event.id, details={**_review_details(payload.content),
                "approved_review_request_id": str(authorization.approved_review_request_id)
                if authorization.approved_review_request_id else None},
        )
        attempt_event_id = attempt_event.id
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=503, detail="Authorization state is unavailable") from None

    try:
        result = dispatch_runtime_operation(db, principal, workspace_id, agent_id, task_id,
                                            payload.operation, payload.target, payload.content,
                                            payload.command, authorization.policy_version_id,
                                            approval_request_id, attempt_event_id)
    except SQLAlchemyError:
        db.rollback()
        # No runtime dispatch occurs until authorization queries complete. The
        # durable attempt remains pending if this database is unavailable too.
        raise HTTPException(status_code=503, detail="Authorization revalidation failed; attempt was not dispatched") from None
    except HTTPException as exc:
        db.rollback()
        if exc.status_code not in {403, 404}:
            raise
        set_security_context(db, user_id=principal.user.id if isinstance(principal, Principal) else None,
                             workspace_id=workspace_id)
        result = DispatchResult("BLOCK", "NOT_EXECUTED", None,
                                "Authority was revoked or became unavailable before dispatch",
                                None, authorization.policy_version_id)
    except Exception:
        db.rollback()
        set_security_context(db, user_id=principal.user.id if isinstance(principal, Principal) else None,
                             workspace_id=workspace_id)
        result = None

    if result is None:
        decision, enforcement, actual_result = "ALLOW", "OUTCOME_UNKNOWN", "UNCERTAIN"
        reason, rule_id, output = "Runtime raised an unexpected error; outcome is uncertain", authorization.rule_id, ""
        policy_version_id = authorization.policy_version_id
    else:
        decision, enforcement, actual_result = result.decision, result.enforcement_status, result.actual_result
        reason, rule_id, output = result.reason, result.rule_id, result.output
        policy_version_id = authorization.policy_version_id
    outcome_id = uuid5(NAMESPACE_URL, "watchtower-runtime-outcome:" + str(attempt_event_id))
    outcome = _record_event(
        db, workspace_id=workspace_id, principal=principal, agent_id=agent_id,
        task_id=task_id, action=payload.operation, target=target, decision=decision,
        enforcement=enforcement, actual_result=actual_result, reason=reason, rule_id=rule_id,
        policy_version_id=policy_version_id, event_type="runtime.execution_outcome",
        correlation_id=correlation_id, parent_event_id=attempt_event_id, event_id=outcome_id,
        details={"revalidated_policy_version_id": str(result.policy_version_id)
                 if result and result.policy_version_id else None},
    )
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        # The persisted attempt remains DISPATCH_PENDING and therefore uncertain.
        # A reconciliation process can append a linked uncertain outcome later.
        raise HTTPException(status_code=503, detail="Execution outcome is uncertain; attempt remains pending") from None
    return {"id": str(outcome.id), "attempt_id": str(attempt_event_id),
            "authorization_event_id": str(authorization_event_id), "timestamp": outcome.occurred_at.isoformat(),
            "agent_id": str(agent_id), "task_id": str(task_id), "action": payload.operation,
            "target": target, "decision": decision, "policy_decision": decision,
            "enforcement_status": enforcement, "actual_result": actual_result,
            "reason": reason, "rule": rule_id or "default-deny", "enforcement": enforcement,
            "policy_version_id": str(policy_version_id) if policy_version_id else None,
            "details": {"output": output}}


@router.post("/authorization/decisions")
def authorize_action(workspace_id: UUID, payload: ActionRequest, request: Request,
                     principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "agent:use")
    try:
        agent_id = UUID(payload.agent_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="Agent identifier must be a UUID") from None
    if not payload.task_id:
        raise HTTPException(status_code=422, detail="Task-specific authorization requires a task identifier")
    try:
        task_id = UUID(payload.task_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="Task identifier must be a UUID") from None
    operation = payload.action.lower()
    operation = {"edit": "write", "update": "write", "get": "read"}.get(operation, operation)
    try:
        result = evaluate_runtime_request(db, principal, workspace_id, agent_id, task_id,
                                          operation, payload.target)
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=503, detail="Authorization state is unavailable") from None
    correlation_id = uuid4()
    event = _record_event(db, workspace_id=workspace_id, principal=principal, agent_id=agent_id,
                          task_id=task_id, action=payload.action, target=payload.target,
                          decision=result.decision,
                          enforcement="PENDING_APPROVAL" if result.decision == "REVIEW" else "NOT_EXECUTED",
                          actual_result=None, reason=result.reason, rule_id=result.rule_id,
                          policy_version_id=result.policy_version_id,
                          event_type="authorization.decision", correlation_id=correlation_id)
    db.flush()
    review_event = None
    if result.decision == "REVIEW":
        review_event = _record_event(
            db, workspace_id=workspace_id, principal=principal, agent_id=agent_id,
            task_id=task_id, action=payload.action, target=payload.target, decision="REVIEW",
            enforcement="PENDING_APPROVAL", actual_result=None,
            reason="Persisted review request; no approval has been granted", rule_id=result.rule_id,
            policy_version_id=result.policy_version_id, event_type="authorization.review_requested",
            correlation_id=correlation_id, parent_event_id=event.id,
            details={"state": "pending", "request_digest": runtime_request_digest(operation, payload.target),
                     "request_sha256": hashlib.sha256((payload.action + "\0" + payload.target).encode("utf-8")).hexdigest()},
        )
        db.flush()
        _create_review_request(db, workspace_id=workspace_id, review_event=review_event,
                               principal=principal, agent_id=agent_id, task_id=task_id,
                               policy_id=result.policy_id, policy_version_id=result.policy_version_id,
                               operation=operation, target=payload.target,
                               digest=runtime_request_digest(operation, payload.target))
    db.commit()
    return {"id": str(review_event.id if review_event else event.id),
            "authorization_event_id": str(event.id), "timestamp": event.occurred_at.isoformat(), "agent_id": str(agent_id),
            "action": payload.action, "task_id": str(task_id), "target": payload.target,
            "decision": result.decision, "policy_decision": result.decision, "reason": result.reason,
            "rule": result.rule_id or "default-deny",
            "enforcement_status": "PENDING_APPROVAL" if result.decision == "REVIEW" else "NOT_EXECUTED",
            "actual_result": None, "policy_version_id": str(result.policy_version_id) if result.policy_version_id else None}


@router.get("/metrics")
def workspace_metrics(workspace_id: UUID, principal: Principal = Depends(get_current_principal),
                      db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "agent:read")
    agents = db.scalar(select(func.count()).select_from(AgentRecord).where(
        AgentRecord.workspace_id == workspace_id, AgentRecord.status == "active")) or 0
    actions = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.workspace_id == workspace_id, AuditEvent.event_type == "runtime.execution_attempt")) or 0
    allowed = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.workspace_id == workspace_id, AuditEvent.event_type == "runtime.execution_outcome",
        AuditEvent.decision == "ALLOW")) or 0
    blocked = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.workspace_id == workspace_id, AuditEvent.event_type == "runtime.authorization",
        AuditEvent.decision == "BLOCK")) or 0
    review_requests = db.scalar(select(func.count()).select_from(AuditEvent).where(
        AuditEvent.workspace_id == workspace_id, AuditEvent.event_type == "authorization.review_requested")) or 0
    pending_reviews = db.scalar(select(func.count()).select_from(ReviewRequest).where(
        ReviewRequest.workspace_id == workspace_id, ReviewRequest.status == "pending",
        ReviewRequest.expires_at > datetime.now(timezone.utc))) or 0
    return {"agents_created": agents, "runtime_actions_attempted": actions,
            "actions_allowed": allowed, "actions_blocked": blocked,
            "review_requests": review_requests, "pending_reviews": pending_reviews}


@router.get("/authorization/reviews")
def list_pending_reviews(workspace_id: UUID, limit: int = 100,
                         principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    require_workspace(db, principal, workspace_id, "policy:read")
    limit = max(1, min(limit, 500))
    now = datetime.now(timezone.utc)
    rows = db.execute(select(ReviewRequest, AuditEvent).join(
        AuditEvent, (AuditEvent.workspace_id == ReviewRequest.workspace_id)
        & (AuditEvent.id == ReviewRequest.review_event_id)
    ).where(ReviewRequest.workspace_id == workspace_id,
            ReviewRequest.status == "pending", ReviewRequest.expires_at > now)
      .order_by(ReviewRequest.created_at.asc()).limit(limit)).all()
    return [{"id": str(review.id), "review_event_id": str(event.id),
             "authorization_event_id": str(event.parent_event_id),
             "correlation_id": str(event.correlation_id), "agent_id": str(review.agent_id),
             "task_id": str(review.task_id), "policy_id": str(review.policy_id),
             "policy_version_id": str(review.policy_version_id), "operation": review.operation,
             "action": review.operation, "target": review.target, "decision": "REVIEW",
             "state": review.status, "reason": event.reason,
             "request_digest": review.request_digest,
             "created_at": review.created_at.isoformat(), "expires_at": review.expires_at.isoformat()}
            for review, event in rows]


def _decide_review(workspace_id: UUID, review_request_id: UUID, request: Request, principal: Principal,
                   db: Session, *, approve: bool, reason: str) -> dict[str, str]:
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "approval:manage")
    candidate = db.scalar(select(ReviewRequest).where(
        ReviewRequest.workspace_id == workspace_id, ReviewRequest.id == review_request_id,
    ))
    if candidate is None:
        raise HTTPException(status_code=404, detail="Review request not found")
    if candidate.status != "pending":
        raise HTTPException(status_code=409, detail="Review request is no longer pending")

    # Lock and validate current task, agent and policy version before changing
    # review state. This uses the same lock order and policy serialization as dispatch.
    current = evaluate_runtime_request(db, principal, workspace_id, candidate.agent_id,
                                      candidate.task_id, candidate.operation, candidate.target,
                                      candidate.policy_version_id)
    review = db.scalar(select(ReviewRequest).where(
        ReviewRequest.workspace_id == workspace_id, ReviewRequest.id == review_request_id,
    ).with_for_update())
    if review is None or review.status != "pending":
        db.rollback()
        raise HTTPException(status_code=409, detail="Review request is no longer pending")
    now = datetime.now(timezone.utc)
    event = db.scalar(select(AuditEvent).where(
        AuditEvent.workspace_id == workspace_id, AuditEvent.id == review.review_event_id,
    ))
    if event is None:
        db.rollback()
        raise HTTPException(status_code=409, detail="Review audit record is unavailable")
    is_current = (review.expires_at > now and current.decision == "REVIEW"
                  and current.policy_id == review.policy_id
                  and current.policy_version_id == review.policy_version_id)
    if not is_current:
        review.status = "expired"
        review.decided_by_user_id = principal.user.id
        review.decided_at = now
        review.decision_reason = "Policy or task authority changed, or the request expired"
        _record_event(db, workspace_id=workspace_id, principal=principal, agent_id=review.agent_id,
                      task_id=review.task_id, action=review.operation, target=review.target,
                      decision="BLOCK", enforcement="REVIEW_EXPIRED", actual_result=None,
                      reason=review.decision_reason, rule_id=None,
                      policy_version_id=review.policy_version_id,
                      event_type="authorization.review_expired", correlation_id=event.correlation_id,
                      parent_event_id=event.id, details={"review_request_id": str(review.id)})
        db.commit()
        raise HTTPException(status_code=409, detail="Review request expired or its policy version is stale")

    review.status = "approved" if approve else "rejected"
    review.decided_by_user_id = principal.user.id
    review.decided_at = now
    review.decision_reason = reason[:1000] or ("Approved by an authorized workspace member" if approve else "Rejected by an authorized workspace member")
    if approve:
        review.expires_at = now + timedelta(minutes=10)
    _record_event(db, workspace_id=workspace_id, principal=principal, agent_id=review.agent_id,
                  task_id=review.task_id, action=review.operation, target=review.target,
                  decision="ALLOW" if approve else "BLOCK",
                  enforcement="APPROVED" if approve else "REJECTED", actual_result=None,
                  reason=review.decision_reason, rule_id=None,
                  policy_version_id=review.policy_version_id,
                  event_type="authorization.review_approved" if approve else "authorization.review_rejected",
                  correlation_id=event.correlation_id, parent_event_id=event.id,
                  details={"review_request_id": str(review.id), "request_digest": review.request_digest})
    db.commit()
    return {"review_request_id": str(review.id), "status": review.status,
            "policy_version_id": str(review.policy_version_id)}


@router.post("/authorization/reviews/{review_request_id}/approve")
def approve_review(workspace_id: UUID, review_request_id: UUID, request: Request,
                   payload: ReviewDecision,
                   principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    return _decide_review(workspace_id, review_request_id, request, principal, db,
                          approve=True, reason=payload.reason)


@router.post("/authorization/reviews/{review_request_id}/reject")
def reject_review(workspace_id: UUID, review_request_id: UUID, request: Request,
                  payload: ReviewDecision,
                  principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    return _decide_review(workspace_id, review_request_id, request, principal, db,
                          approve=False, reason=payload.reason)


@router.post("/runtime/execution-attempts/reconcile")
def reconcile_pending_attempts(workspace_id: UUID, request: Request, min_age_seconds: int = 300,
                               limit: int = 250,
                               principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Append a conservative uncertain outcome for stale attempts with no outcome."""
    verify_csrf(request, principal)
    require_workspace(db, principal, workspace_id, "runtime:reconcile")
    if min_age_seconds < 300 or min_age_seconds > 86400 or limit < 1 or limit > 1000:
        raise HTTPException(status_code=422, detail="Reconciliation bounds are invalid")
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=min_age_seconds)
    now = datetime.now(timezone.utc)
    attempts = db.scalars(select(AuditEvent).where(
        AuditEvent.workspace_id == workspace_id,
        AuditEvent.event_type == "runtime.execution_attempt",
        AuditEvent.enforcement_status == "DISPATCH_PENDING",
        AuditEvent.occurred_at <= cutoff,
    ).order_by(AuditEvent.occurred_at.asc()).limit(limit)).all()
    reconciled: list[str] = []
    for attempt in attempts:
        lock_key = int.from_bytes(attempt.id.bytes[:8], "big", signed=True)
        if not db.scalar(text("SELECT pg_try_advisory_xact_lock(:lock_key)"), {"lock_key": lock_key}):
            continue
        exists = db.scalar(select(AuditEvent.id).where(
            AuditEvent.workspace_id == workspace_id,
            AuditEvent.event_type == "runtime.execution_outcome",
            AuditEvent.parent_event_id == attempt.id,
        ).limit(1))
        if exists is not None:
            continue
        outcome_id = uuid5(NAMESPACE_URL, "watchtower-runtime-outcome:" + str(attempt.id))
        details = {"reconciliation": "stale attempt without a persisted outcome",
                   "reconciled_by_user_id": str(principal.user.id),
                   "dispatch_may_or_may_not_have_occurred": True}
        statement = pg_insert(AuditEvent).values(
            id=outcome_id, workspace_id=workspace_id, actor_user_id=None, actor_type="system",
            agent_id=attempt.agent_id, task_id=attempt.task_id,
            parent_event_id=attempt.id, policy_version_id=attempt.policy_version_id,
            event_type="runtime.execution_outcome", action=attempt.action, target=attempt.target,
            decision=attempt.decision, enforcement_status="OUTCOME_UNKNOWN", actual_result="UNCERTAIN",
            reason="No durable execution outcome was found; reconciliation cannot determine whether dispatch completed",
            rule_id=attempt.rule_id, correlation_id=attempt.correlation_id, details=details,
            occurred_at=datetime.now(timezone.utc),
        ).on_conflict_do_nothing(index_elements=[AuditEvent.id]).returning(AuditEvent.id)
        created = db.scalar(statement)
        if created is not None:
            reconciled.append(str(attempt.id))
            approved_id = (attempt.details or {}).get("approved_review_request_id")
            if approved_id:
                try:
                    approval = db.scalar(select(ReviewRequest).where(
                        ReviewRequest.workspace_id == workspace_id,
                        ReviewRequest.id == UUID(approved_id),
                    ).with_for_update())
                    if approval is not None and approval.status == "approved":
                        approval.status = "consumed"
                        approval.consumed_at = datetime.now(timezone.utc)
                except (ValueError, TypeError):
                    pass
    expired_reviews = db.scalars(select(ReviewRequest).where(
        ReviewRequest.workspace_id == workspace_id, ReviewRequest.status == "pending",
        ReviewRequest.expires_at <= now,
    ).order_by(ReviewRequest.expires_at.asc()).limit(250).with_for_update(skip_locked=True)).all()
    expired_review_ids: list[str] = []
    for review in expired_reviews:
        original = db.scalar(select(AuditEvent).where(
            AuditEvent.workspace_id == workspace_id, AuditEvent.id == review.review_event_id,
        ))
        if original is None:
            continue
        review.status = "expired"
        review.decided_at = now
        review.decision_reason = "The human review window expired without a decision"
        event_id = uuid5(NAMESPACE_URL, "watchtower-review-expired:" + str(review.id))
        statement = pg_insert(AuditEvent).values(
            id=event_id, workspace_id=workspace_id, actor_user_id=None, actor_type="system",
            agent_id=review.agent_id, task_id=review.task_id, parent_event_id=original.id,
            policy_version_id=review.policy_version_id, event_type="authorization.review_expired",
            action=review.operation, target=review.target, decision="BLOCK",
            enforcement_status="REVIEW_EXPIRED", actual_result=None,
            reason=review.decision_reason, rule_id=None, correlation_id=original.correlation_id,
            details={"review_request_id": str(review.id), "reconciled_by_user_id": str(principal.user.id)},
            occurred_at=now,
        ).on_conflict_do_nothing(index_elements=[AuditEvent.id]).returning(AuditEvent.id)
        if db.scalar(statement) is not None:
            expired_review_ids.append(str(review.id))
    db.commit()
    return {"reconciled_count": len(reconciled), "attempt_ids": reconciled,
            "expired_review_count": len(expired_review_ids), "expired_review_request_ids": expired_review_ids,
            "outcome": "OUTCOME_UNKNOWN", "min_age_seconds": min_age_seconds}

