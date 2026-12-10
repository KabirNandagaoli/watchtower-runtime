"""Single dispatch gateway for all API runtime operations."""
from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

from .auth_service import AgentPrincipal, Principal
from .authorization_service import AuthorizationResult, authorize_runtime_operation, runtime_request_digest
from .runtime_service import task_runtime


@dataclass(frozen=True)
class DispatchResult:
    decision: str
    enforcement_status: str
    actual_result: str | None
    reason: str
    rule_id: str | None
    policy_version_id: UUID | None
    output: str = ""


def _not_dispatched(authorization: AuthorizationResult) -> DispatchResult:
    status = "PENDING_APPROVAL" if authorization.decision == "REVIEW" else "NOT_EXECUTED"
    return DispatchResult(authorization.decision, status, None, authorization.reason,
                          authorization.rule_id, authorization.policy_version_id)


def evaluate_runtime_request(
    db: Session, principal: Principal | AgentPrincipal, workspace_id: UUID, agent_id: UUID, task_id: UUID,
    operation: str, target: str, expected_policy_version_id: UUID | None = None,
    content: str = "", command: list[str] | None = None,
    approval_request_id: UUID | None = None,
) -> AuthorizationResult:
    return authorize_runtime_operation(db, principal, workspace_id, agent_id, task_id,
                                       operation, target, expected_policy_version_id,
                                       runtime_request_digest(operation, target, content, command),
                                       approval_request_id)


def dispatch_runtime_operation(
    db: Session,
    principal: Principal | AgentPrincipal,
    workspace_id: UUID,
    agent_id: UUID,
    task_id: UUID,
    operation: str,
    target: str,
    content: str,
    command: list[str],
    expected_policy_version_id: UUID | None = None,
    approval_request_id: UUID | None = None,
    attempt_id: UUID | None = None,
) -> DispatchResult:
    """Dispatch supported file operations through the task runtime adapter.

    The database row locks acquired during authorization remain held until the
    caller commits the audit result. The second authorization read is the final
    pre-dispatch revalidation; policy and revocation writers use the same locks.
    """
    request_target = target or " ".join(command)
    request_hash = runtime_request_digest(operation, request_target, content, command)
    if attempt_id is not None:
        attempt_lock_key = int.from_bytes(attempt_id.bytes[:8], "big", signed=True)
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": attempt_lock_key})
    authorization = authorize_runtime_operation(
        db, principal, workspace_id, agent_id, task_id, operation, request_target,
        expected_policy_version_id, request_hash, approval_request_id, attempt_id,
    )
    if authorization.decision != "ALLOW":
        return _not_dispatched(authorization)

    # Refresh ORM rows under their still-held locks immediately before dispatch.
    db.expire_all()
    authorization = authorize_runtime_operation(
        db, principal, workspace_id, agent_id, task_id, operation, request_target,
        expected_policy_version_id, request_hash, approval_request_id, attempt_id,
    )
    if authorization.decision != "ALLOW":
        return _not_dispatched(authorization)

    if authorization.approved_review_request_id is not None:
        from datetime import datetime, timezone
        from sqlalchemy import select
        from .db_models import ReviewRequest
        approved = db.scalar(select(ReviewRequest).where(
            ReviewRequest.workspace_id == workspace_id,
            ReviewRequest.id == authorization.approved_review_request_id,
        ).with_for_update())
        if approved is None or approved.status != "approved":
            return DispatchResult("BLOCK", "NOT_EXECUTED", None,
                                  "Approval was already consumed or revoked",
                                  authorization.rule_id, authorization.policy_version_id)
        approved.status = "consumed"
        approved.consumed_at = datetime.now(timezone.utc)

    try:
        runtime = task_runtime(workspace_id, agent_id, task_id)
    except (OSError, RuntimeError):
        return DispatchResult("ALLOW", "FAILED_AT_RUNTIME", "FAILED",
                              "Task runtime directory could not be opened safely",
                              authorization.rule_id, authorization.policy_version_id)
    try:
        if operation == "read":
            result = runtime.read(target)
        elif operation == "write":
            result = runtime.write(target, content)
        elif operation == "execute":
            result = runtime.execute(command)
        else:
            raise HTTPException(status_code=422, detail="Unsupported runtime operation")
    finally:
        close = getattr(runtime, "close", None)
        if close is not None:
            close()
    # The policy decision and runtime adapter outcome are separate facts: an
    # ALLOW can still be denied by the adapter's filesystem safety checks.
    return DispatchResult(authorization.decision, result.enforcement_status, result.actual_result,
                          result.reason if result.policy_decision == "BLOCK" else authorization.reason,
                          authorization.rule_id, authorization.policy_version_id, result.output)
