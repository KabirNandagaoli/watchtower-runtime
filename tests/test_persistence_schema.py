from backend.db import Base
from backend import db_models  # noqa: F401


def test_phase_one_schema_keeps_identity_and_authority_separate():
    expected = {
        "users", "auth_sessions", "workspace_members", "workspaces",
        "agents", "agent_credentials", "tasks", "policies",
        "policy_versions", "audit_events", "review_requests", "workspace_invitations",
    }
    assert expected.issubset(Base.metadata.tables)
    assert "user_id" not in Base.metadata.tables["agents"].c
    assert "workspace_id" in Base.metadata.tables["agents"].c
    assert "agent_id" in Base.metadata.tables["tasks"].c
    assert "task_id" in Base.metadata.tables["policy_versions"].c
    assert "current_version_id" in Base.metadata.tables["policies"].c
    assert {"secret_hash", "task_id", "scopes", "revoked_at", "expires_at"}.issubset(
        Base.metadata.tables["agent_credentials"].c.keys())
    assert "requested_by_credential_id" in Base.metadata.tables["review_requests"].c
    assert "parent_event_id" in Base.metadata.tables["audit_events"].c
    assert "delegated_by_agent_id" in Base.metadata.tables["audit_events"].c


def test_audit_events_keep_runtime_outcome_fields_distinct():
    columns = Base.metadata.tables["audit_events"].c
    assert {"decision", "enforcement_status", "actual_result", "policy_version_id", "correlation_id"}.issubset(columns.keys())
