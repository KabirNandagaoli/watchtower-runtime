"""Single dispatch gateway for all API runtime operations."""
from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy.orm import Session

from .auth_service import Principal
from .authorization_service import AuthorizationResult, authorize_runtime_operation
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
    db: Session, principal: Principal, workspace_id: UUID, agent_id: UUID, task_id: UUID,
    operation: str, target: str, expected_policy_version_id: UUID | None = None,
) -> AuthorizationResult:
    return authorize_runtime_operation(db, principal, workspace_id, agent_id, task_id,
                                       operation, target, expected_policy_version_id)


def dispatch_runtime_operation(
    db: Session,
    principal: Principal,
    workspace_id: UUID,
    agent_id: UUID,
    task_id: UUID,
    operation: str,
    target: str,
    content: str,
    command: list[str],
    expected_policy_version_id: UUID | None = None,
) -> DispatchResult:
    """Dispatch supported file operations through the task runtime adapter.

    The database row locks acquired during authorization remain held until the
    caller commits the audit result. The second authorization read is the final
    pre-dispatch revalidation; policy and revocation writers use the same locks.
    """
    request_target = target or " ".join(command)
    authorization = authorize_runtime_operation(
        db, principal, workspace_id, agent_id, task_id, operation, request_target,
        expected_policy_version_id,
    )
    if authorization.decision != "ALLOW":
        return _not_dispatched(authorization)

    # Refresh ORM rows under their still-held locks immediately before dispatch.
    db.expire_all()
    authorization = authorize_runtime_operation(
        db, principal, workspace_id, agent_id, task_id, operation, request_target,
        expected_policy_version_id,
    )
    if authorization.decision != "ALLOW":
        return _not_dispatched(authorization)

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
