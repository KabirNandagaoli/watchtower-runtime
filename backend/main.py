from __future__ import annotations

from pathlib import Path
from typing import Optional
from uuid import UUID, uuid4
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from .compiler import compile_task
from .auth_router import router as auth_router, invitations_router
from .workspace_router import router as workspace_router
from .domain_router import router as domain_router
from .auth_service import Principal, get_current_principal, verify_csrf
from .db import get_db, set_security_context
from .db_models import Agent as AgentRecord, AuditEvent, Task, WorkspaceMember
from .domain_schemas import AgentCreate as AgentInput, RuntimeAction
from .domain_router import (_agent_json, _record_event, create_agent as persistent_create_agent,
                            get_agent as persistent_get_agent, run_runtime_action as persistent_runtime_action,
                            authorize_action as persistent_authorize_action)
from .models import ActionRequest, Agent, AgentCreate, SecurityEvent, RuntimeActionRequest, EarlyAccessSignup
from .policy import evaluate
from attacks.scenarios import SCENARIOS
from sqlalchemy import select, text
from sqlalchemy.orm import Session

ROOT = Path(__file__).resolve().parent.parent
app = FastAPI(title="Watchtower MVP", version="0.1.0")
app.mount("/static", StaticFiles(directory=ROOT / "frontend"), name="static")
app.include_router(auth_router)
app.include_router(invitations_router)
app.include_router(workspace_router)
app.include_router(domain_router)

early_access_signups: list[EarlyAccessSignup] = []


def _legacy_workspace(db: Session, principal: Principal, workspace_header: Optional[str], permission: str):
    from .workspace_service import require_workspace
    if workspace_header:
        try:
            workspace_id = UUID(workspace_header)
        except ValueError:
            raise HTTPException(status_code=400, detail="Workspace header must contain a UUID") from None
    else:
        set_security_context(db, user_id=principal.user.id, workspace_id=None)
        memberships = db.scalars(select(WorkspaceMember).where(
            WorkspaceMember.user_id == principal.user.id, WorkspaceMember.status == "active"
        )).all()
        if len(memberships) != 1:
            raise HTTPException(status_code=400, detail="Select a workspace with X-Watchtower-Workspace")
        workspace_id = memberships[0].workspace_id
    access = require_workspace(db, principal, workspace_id, permission)
    return workspace_id, access

@app.get("/")
def index():
    return FileResponse(ROOT / "frontend" / "index.html")


@app.get("/healthz")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok"}

@app.get("/api/agents")
def list_agents(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
                workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:read")
    rows = db.execute(select(AgentRecord, Task).join(Task, (Task.workspace_id == AgentRecord.workspace_id)
                    & (Task.agent_id == AgentRecord.id)).where(AgentRecord.workspace_id == workspace_id,
                    Task.status == "active").order_by(AgentRecord.created_at)).all()
    return [_agent_json(agent, task) for agent, task in rows]

@app.post("/api/agents", response_model=Agent)
def create_agent(payload: AgentCreate, request: Request, principal: Principal = Depends(get_current_principal),
                 db: Session = Depends(get_db), workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:create")
    mapped = AgentInput(**payload.model_dump())
    return persistent_create_agent(workspace_id, mapped, request, principal, db)

@app.get("/api/agents/{agent_id}")
def get_agent(agent_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
              workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:read")
    try:
        return persistent_get_agent(workspace_id, UUID(agent_id), principal, db)
    except ValueError:
        raise HTTPException(status_code=404, detail="Agent not found") from None

@app.get("/api/agents/{agent_id}/boundary")
def get_boundary(agent_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
                 workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:read")
    try:
        agent = db.scalar(select(AgentRecord).where(AgentRecord.workspace_id == workspace_id, AgentRecord.id == UUID(agent_id)))
    except ValueError:
        agent = None
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    task = db.scalar(select(Task).where(Task.workspace_id == workspace_id, Task.agent_id == agent.id,
                                       Task.status == "active").order_by(Task.created_at.desc()))
    if task is None:
        raise HTTPException(status_code=404, detail="Active task not found")
    return compile_task(task.description, task.authority_context.get("tools", []))

@app.post("/api/actions", response_model=SecurityEvent)
def run_action(payload: ActionRequest, request: Request, principal: Principal = Depends(get_current_principal),
               db: Session = Depends(get_db), workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    verify_csrf(request, principal)
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:use")
    return persistent_authorize_action(workspace_id, payload, request, principal, db)


@app.post("/api/simulate", response_model=SecurityEvent)
def simulate_policy_action(payload: ActionRequest, request: Request,
                           principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
                           workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    """Run the explicitly labeled in-memory Policy Simulation Lab only."""
    verify_csrf(request, principal)
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:use")
    if not payload.task_id:
        raise HTTPException(status_code=422, detail="Simulation requires an explicit task identifier")
    try:
        agent_id, task_id = UUID(payload.agent_id), UUID(payload.task_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="Agent and task identifiers must be UUIDs") from None
    # The selected agent/task must exist in this workspace, but the simulation
    # deliberately does not use or alter persisted authorization state.
    agent_row = db.scalar(select(AgentRecord).where(
        AgentRecord.workspace_id == workspace_id, AgentRecord.id == agent_id,
    ))
    task_row = db.scalar(select(Task).where(
        Task.workspace_id == workspace_id, Task.agent_id == agent_id, Task.id == task_id,
        Task.status == "active",
    ))
    if agent_row is None or agent_row.status != "active" or task_row is None:
        raise HTTPException(status_code=404, detail="Agent or task not found")
    decision, reason, rule = evaluate(payload)
    return {"id": str(uuid4()), "agent_id": str(agent_id), "action": payload.action,
            "target": payload.target, "decision": decision, "policy_decision": decision,
            "reason": reason, "rule": rule,
            "enforcement": "POLICY SIMULATION — no runtime operation was executed",
            "enforcement_status": "NOT_EXECUTED", "actual_result": None,
            "details": {"simulation": True, "task_id": str(task_id)}}

@app.post("/api/runtime/actions", response_model=SecurityEvent)
def run_runtime_action(payload: RuntimeActionRequest, request: Request,
                       principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
                       workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:use")
    try:
        agent_id = UUID(payload.agent_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Agent not found") from None
    try:
        task_id = UUID(payload.task_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="Task identifier must be a UUID") from None
    mapped = RuntimeAction(agent_id=str(agent_id), task_id=str(task_id), operation=payload.operation,
                           target=payload.target, content=payload.content, command=payload.command,
                           policy_version_id=payload.policy_version_id,
                           approval_request_id=payload.approval_request_id)
    return persistent_runtime_action(workspace_id, mapped, request, principal, db)

@app.get("/api/product-metrics")
def product_metrics(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
                    workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:read")
    from .domain_router import workspace_metrics
    return workspace_metrics(workspace_id, principal, db)

@app.post("/api/early-access")
def join_early_access(payload: EarlyAccessSignup):
    if "@" not in payload.email or "." not in payload.email.rsplit("@", 1)[-1]: raise HTTPException(422, "Enter a valid work email.")
    early_access_signups.append(payload)
    return {"status": "received"}

@app.get("/api/events")
def list_events(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
                workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "audit:read")
    rows = db.scalars(select(AuditEvent).where(AuditEvent.workspace_id == workspace_id)
                      .order_by(AuditEvent.occurred_at.desc()).limit(500)).all()
    return [{"id": str(e.id), "timestamp": e.occurred_at, "agent_id": str(e.agent_id or ""),
             "action": e.action, "target": e.target, "decision": e.decision, "reason": e.reason,
             "rule": e.rule_id or "", "enforcement": e.enforcement_status,
             "policy_decision": e.decision, "enforcement_status": e.enforcement_status,
             "actual_result": e.actual_result, "details": e.details} for e in rows]

@app.get("/api/events/{event_id}")
def get_event(event_id: str, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
              workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "audit:read")
    try:
        event = db.scalar(select(AuditEvent).where(AuditEvent.workspace_id == workspace_id,
                                                   AuditEvent.id == UUID(event_id)))
    except ValueError:
        event = None
    if event is not None:
        return {"id": str(event.id), "timestamp": event.occurred_at, "agent_id": str(event.agent_id or ""),
                "action": event.action, "target": event.target, "decision": event.decision,
                "reason": event.reason, "rule": event.rule_id or "", "enforcement": event.enforcement_status,
                "policy_decision": event.decision, "enforcement_status": event.enforcement_status,
                "actual_result": event.actual_result, "details": event.details}
    raise HTTPException(404, "Security event not found")

@app.get("/api/scenarios")
def scenarios(): return SCENARIOS

@app.get("/api/dashboard")
def dashboard(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db),
              workspace_header: Optional[str] = Header(default=None, alias="X-Watchtower-Workspace")):
    workspace_id, _ = _legacy_workspace(db, principal, workspace_header, "agent:read")
    rows = db.scalars(select(AuditEvent).where(AuditEvent.workspace_id == workspace_id)).all()
    metrics = product_metrics(principal, db, str(workspace_id))
    blocked = sum(row.decision == "BLOCK" for row in rows)
    review = sum(row.decision == "REVIEW" for row in rows)
    return {"active_agents": metrics["agents_created"], "actions_today": len(rows), "blocked": blocked,
            "human_review": review, "high_risk": blocked + review,
            "enforcement_notice": "Mediated runtime actions are enforced by ControlledRuntime; authorization-only decisions do not execute actions."}
