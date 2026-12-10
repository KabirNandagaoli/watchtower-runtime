import os
import json
import secrets
from urllib.parse import urlsplit
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.config import get_settings
from backend.db import clear_cached_database_resources
from backend.security import hash_token
from sqlalchemy import create_engine, text


def _require_disposable_test_database(url: str, setting_name: str, expected_role: str) -> None:
    try:
        parsed = urlsplit(url)
        safe_target = (
            parsed.scheme == "postgresql+psycopg"
            and parsed.hostname == "127.0.0.1"
            and parsed.port == 55439
            and parsed.path == "/watchtower_test"
            and parsed.username == expected_role
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        safe_target = False
    if not safe_target:
        pytest.fail(f"{setting_name} must target role {expected_role} on 127.0.0.1:55439/watchtower_test")


def test_public_landing_and_existing_styles_are_served_without_authentication():
    with TestClient(app) as public_client:
        page = public_client.get("/")
        stylesheet = public_client.get("/static/style.css")
    assert page.status_code == 200
    assert 'href="/static/style.css"' in page.text
    assert '/static/auth.js' in page.text
    assert stylesheet.status_code == 200
    assert "--" in stylesheet.text


@pytest.fixture
def client(monkeypatch, tmp_path):
    test_url = os.getenv("WATCHTOWER_TEST_DATABASE_URL")
    admin_url = os.getenv("WATCHTOWER_TEST_ADMIN_DATABASE_URL")
    if not test_url or not admin_url:
        pytest.skip("PostgreSQL test database URLs are required for authenticated API coverage")
    _require_disposable_test_database(test_url, "WATCHTOWER_TEST_DATABASE_URL", "watchtower_app")
    _require_disposable_test_database(admin_url, "WATCHTOWER_TEST_ADMIN_DATABASE_URL", "watchtower_admin")
    bootstrap_secret = "api-test-" + secrets.token_urlsafe(24)
    monkeypatch.setenv("DATABASE_URL", test_url)
    monkeypatch.setenv("WATCHTOWER_ENV", "test")
    monkeypatch.setenv("OWNER_BOOTSTRAP_TOKEN_HASH", hash_token(bootstrap_secret))
    monkeypatch.setenv("RATE_LIMIT_HMAC_KEY", secrets.token_hex(32))
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("WATCHTOWER_RUNTIME_DATA_DIR", str(tmp_path / "runtime"))
    admin = create_engine(admin_url)
    try:
        with admin.begin() as connection:
            connection.execute(text("TRUNCATE TABLE auth_rate_limits, email_action_tokens, auth_sessions, review_requests, audit_events, policy_versions, policies, tasks, agent_credentials, agents, workspace_invitations, workspace_members, workspaces, users CASCADE"))
    finally:
        admin.dispose()
    get_settings.cache_clear()
    clear_cached_database_resources()
    with TestClient(app) as test_client:
        bootstrap = test_client.post("/api/v1/auth/bootstrap", json={
            "bootstrap_token": bootstrap_secret, "email": "api-owner@example.com",
            "password": "api-owner-password-long-enough", "workspace_name": "API Tests",
        })
        assert bootstrap.status_code == 201
        test_client.workspace_id = bootstrap.json()["workspace"]["id"]
        test_client.csrf = test_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        yield test_client
    clear_cached_database_resources()
    get_settings.cache_clear()

def test_dashboard_and_frontend_load(client):
    assert client.get("/").status_code == 200
    assert client.get("/static/auth.js").status_code == 200
    assert client.get("/healthz").json() == {"status": "ok"}
    dashboard = client.get("/api/dashboard", headers={"X-Watchtower-Workspace": client.workspace_id})
    assert dashboard.status_code == 200
    assert "enforcement_notice" in dashboard.json()

def test_create_agent_compile_and_log_action(client):
    headers = {"X-Watchtower-Workspace": client.workspace_id, "X-CSRF-Token": client.csrf}
    created = client.post("/api/agents", headers=headers, json={"name":"Test Agent", "purpose":"Test",
        "task":"Fix authentication bug", "permissions":["workspace:write"], "allowed_paths":["app.py"]})
    assert created.status_code == 200
    agent_id = created.json()["id"]
    boundary = client.get(f"/api/agents/{agent_id}/boundary", headers=headers).json()
    assert boundary["network"] == "deny-all"
    policy = client.post(f"/api/v1/workspaces/{client.workspace_id}/policies", headers={"X-CSRF-Token":client.csrf},
        json={"name":"Test task policy", "agent_id":agent_id, "task_id":created.json()["task_id"],
              "document":{"version":1,"rules":[{"operation":"write","path":"app.py","decision":"ALLOW"}]}})
    assert policy.status_code == 201, policy.json()
    action = client.post("/api/actions", headers=headers, json={"agent_id":agent_id,"task_id":created.json()["task_id"],"action":"edit","target":"/workspace/app.py"})
    assert action.status_code == 200
    assert action.json()["decision"] == "ALLOW"
    assert action.json()["enforcement_status"] == "NOT_EXECUTED"
    simulation = client.post("/api/simulate", headers=headers,
        json={"agent_id":agent_id,"task_id":created.json()["task_id"],"action":"edit","target":"/workspace/app.py"})
    assert simulation.status_code == 200
    assert simulation.json()["details"]["simulation"] is True
    assert simulation.json()["enforcement_status"] == "NOT_EXECUTED"


def test_agent_listing_deduplicates_agents_with_multiple_tasks(client):
    headers = {"X-Watchtower-Workspace": client.workspace_id, "X-CSRF-Token": client.csrf}
    agent = client.post("/api/agents", headers=headers, json={
        "name": "Multi Task Agent", "purpose": "Verify one row per agent", "task": "First task",
    }).json()
    second = client.post(
        f"/api/v1/workspaces/{client.workspace_id}/agents/{agent['id']}/tasks",
        headers=headers,
        json={"name": "Second task", "description": "Separate authority", "authority_context": {
            "permissions": ["workspace:read"], "allowed_paths": ["readme.md"],
        }},
    )
    assert second.status_code == 201
    listed = client.get(f"/api/v1/workspaces/{client.workspace_id}/agents", headers=headers)
    assert listed.status_code == 200
    rows = [row for row in listed.json() if row["id"] == agent["id"]]
    assert len(rows) == 1
    assert rows[0]["task_id"] == agent["task_id"]


def test_runtime_action_is_honestly_audited(client):
    headers = {"X-Watchtower-Workspace": client.workspace_id, "X-CSRF-Token": client.csrf}
    agent = client.post("/api/agents", headers=headers, json={"name":"Runtime Agent", "purpose":"Test runtime", "task":"Test boundary"}).json()
    denied=client.post("/api/runtime/actions",headers=headers,json={"agent_id":agent["id"],"task_id":agent["task_id"],"operation":"read","target":"../../credential"})
    assert denied.status_code==200
    body=denied.json()
    assert body["decision"]=="BLOCK" and body["enforcement_status"]=="NOT_EXECUTED" and body["actual_result"] is None


def test_task_scoped_agent_credential_runs_through_gateway_and_is_revocable(client):
    human_headers = {"X-Watchtower-Workspace": client.workspace_id, "X-CSRF-Token": client.csrf}
    agent = client.post("/api/agents", headers=human_headers, json={
        "name": "SDK Agent", "purpose": "Integration test", "task": "Use the scoped runtime",
        "permissions": ["workspace:read", "workspace:write"],
        "allowed_paths": ["allowed.txt", "blocked.txt", "review.txt"],
    }).json()
    workspace = client.workspace_id
    task_id = agent["task_id"]
    policy = client.post(f"/api/v1/workspaces/{workspace}/policies", headers={"X-CSRF-Token": client.csrf}, json={
        "name": "SDK scoped policy", "agent_id": agent["id"], "task_id": task_id,
        "document": {"version": 1, "rules": [
            {"operation": "read", "path": "allowed.txt", "decision": "ALLOW"},
            {"operation": "write", "path": "allowed.txt", "decision": "ALLOW"},
            {"operation": "write", "path": "blocked.txt", "decision": "BLOCK"},
            {"operation": "write", "path": "review.txt", "decision": "REVIEW"},
        ]},
    })
    assert policy.status_code == 201, policy.text
    issue = client.post(f"/api/v1/workspaces/{workspace}/agents/{agent['id']}/tasks/{task_id}/credentials",
        headers={"X-CSRF-Token": client.csrf}, json={"name": "pytest SDK", "expires_in_days": 10})
    assert issue.status_code == 201, issue.text
    assert issue.headers.get("cache-control") == "no-store"
    body = issue.json()
    assert body["token"].startswith("wt_agent_")
    credential_list = client.get(
        f"/api/v1/workspaces/{workspace}/agents/{agent['id']}/tasks/{task_id}/credentials",
        headers={"X-Watchtower-Workspace": workspace})
    assert credential_list.status_code == 200
    assert credential_list.json()[0]["status"] == "active"
    assert "token" not in credential_list.json()[0] and "secret_hash" not in credential_list.json()[0]
    token = body.pop("token")
    agent_headers = {"Authorization": f"Bearer {token}"}
    endpoint = f"/api/v1/workspaces/{workspace}/agent-runtime/agents/{agent['id']}/tasks/{task_id}/actions"

    def action(operation, target, content="", approval_request_id=None):
        return client.post(endpoint, headers=agent_headers, json={"agent_id": agent["id"],
            "task_id": task_id, "operation": operation, "target": target, "content": content,
            "approval_request_id": approval_request_id})

    allowed = action("write", "allowed.txt", "from SDK")
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["decision"] == "ALLOW"
    assert allowed.json()["actual_result"] == "WRITTEN"
    readback = client.post(endpoint, headers=agent_headers, json={"agent_id": agent["id"],
        "task_id": task_id, "operation": "read", "target": "allowed.txt"})
    assert readback.status_code == 200 and readback.json()["decision"] == "ALLOW"
    assert readback.json()["details"]["output"] == "from SDK"
    blocked = action("write", "blocked.txt", "must not run")
    assert blocked.status_code == 200
    assert blocked.json()["decision"] == "BLOCK"
    assert blocked.json()["enforcement_status"] == "NOT_EXECUTED"
    assert blocked.json()["actual_result"] is None
    review = action("write", "review.txt", "wait for a human")
    assert review.status_code == 200
    assert review.json()["decision"] == "REVIEW"
    assert review.json()["enforcement_status"] == "PENDING_APPROVAL"
    queue = client.get(f"/api/v1/workspaces/{workspace}/authorization/reviews").json()
    pending = next(row for row in queue if row["id"] == review.json()["review_request_id"])
    approved = client.post(f"/api/v1/workspaces/{workspace}/authorization/reviews/{pending['id']}/approve",
        headers={"X-CSRF-Token": client.csrf}, json={"reason": "Approve exact SDK integration-test write"})
    assert approved.status_code == 200 and approved.json()["status"] == "approved"
    resumed = action("write", "review.txt", "wait for a human", review.json()["review_request_id"])
    assert resumed.status_code == 200 and resumed.json()["decision"] == "ALLOW"
    assert resumed.json()["actual_result"] == "WRITTEN"

    audit = client.get(f"/api/v1/workspaces/{workspace}/audit-events").json()
    sdk_review = next(row for row in audit if row["id"] == review.json()["id"])
    assert sdk_review["actor_type"] == "agent"
    assert sdk_review["actor_credential_id"] == body["credential_id"]

    # Dispose and recreate the DB engine/client to prove credentials, policies,
    # and task identity were persisted rather than held in process memory.
    clear_cached_database_resources()
    with TestClient(app) as restarted_client:
        persisted = restarted_client.post(endpoint, headers=agent_headers, json={"agent_id": agent["id"],
            "task_id": task_id, "operation": "write", "target": "allowed.txt", "content": "after app restart"})
    assert persisted.status_code == 200
    assert persisted.json()["actual_result"] == "WRITTEN"

    other_agent = client.post("/api/agents", headers=human_headers, json={
        "name": "Different SDK Agent", "purpose": "Isolation check", "task": "Different identity",
        "permissions": ["workspace:write"], "allowed_paths": ["allowed.txt"],
    }).json()
    other_credential = client.post(
        f"/api/v1/workspaces/{workspace}/agents/{other_agent['id']}/tasks/{other_agent['task_id']}/credentials",
        headers={"X-CSRF-Token": client.csrf}, json={"name": "Policy-scope isolation", "expires_in_days": 10})
    assert other_credential.status_code == 201, other_credential.text
    other_endpoint = f"/api/v1/workspaces/{workspace}/agent-runtime/agents/{other_agent['id']}/tasks/{other_agent['task_id']}/actions"
    wrong_policy_scope = client.post(other_endpoint,
        headers={"Authorization": f"Bearer {other_credential.json()['token']}"},
        json={"agent_id": other_agent["id"], "task_id": other_agent["task_id"],
              "operation": "write", "target": "allowed.txt", "content": "another agent's policy must not apply"})
    assert wrong_policy_scope.status_code == 200
    assert wrong_policy_scope.json()["decision"] == "BLOCK"
    assert wrong_policy_scope.json()["enforcement_status"] == "NOT_EXECUTED"
    assert wrong_policy_scope.json()["actual_result"] is None

    other_task = client.post(f"/api/v1/workspaces/{workspace}/agents/{agent['id']}/tasks",
        headers={"X-CSRF-Token": client.csrf}, json={"name": "Uncredentialed task",
        "description": "Task isolation check", "authority_context": {
            "permissions": ["workspace:write"], "allowed_paths": ["allowed.txt"]}}).json()
    other_task_endpoint = f"/api/v1/workspaces/{workspace}/agent-runtime/agents/{agent['id']}/tasks/{other_task['id']}/actions"
    assert client.post(other_task_endpoint, headers=agent_headers, json={"agent_id": agent["id"],
        "task_id": other_task["id"], "operation": "write", "target": "allowed.txt", "content": "x"}).status_code == 401
    mismatch = client.post(endpoint, headers=agent_headers, json={"agent_id": agent["id"],
        "task_id": str(__import__("uuid").uuid4()), "operation": "write", "target": "allowed.txt", "content": "x"})
    assert mismatch.status_code == 403
    assert client.post(other_endpoint, headers=agent_headers, json={"agent_id": other_agent["id"],
        "task_id": other_agent["task_id"], "operation": "write", "target": "allowed.txt", "content": "x"}).status_code == 401
    wrong_workspace = endpoint.replace(workspace, str(__import__("uuid").uuid4()))
    assert client.post(wrong_workspace, headers=agent_headers, json={"agent_id": agent["id"],
        "task_id": task_id, "operation": "write", "target": "allowed.txt", "content": "x"}).status_code == 401
    unauthenticated = TestClient(app).post(f"/api/v1/workspaces/{workspace}/runtime/actions",
        headers=agent_headers, json={"agent_id": agent["id"], "task_id": task_id,
        "operation": "write", "target": "allowed.txt", "content": "x"})
    assert unauthenticated.status_code == 401
    assert client.post(endpoint, headers=agent_headers, json={"agent_id": agent["id"],
        "task_id": task_id, "operation": "execute", "target": "process", "command": ["id"]}).status_code == 422
    revocation = client.post(f"/api/v1/workspaces/{workspace}/agents/{agent['id']}/tasks/{task_id}/credentials/{body['credential_id']}/revoke",
        headers={"X-CSRF-Token": client.csrf})
    assert revocation.status_code == 200 and revocation.json()["status"] == "revoked"
    credential_list = client.get(
        f"/api/v1/workspaces/{workspace}/agents/{agent['id']}/tasks/{task_id}/credentials",
        headers={"X-Watchtower-Workspace": workspace})
    assert credential_list.status_code == 200 and credential_list.json()[0]["status"] == "revoked"
    assert action("write", "allowed.txt", "after revocation").status_code == 401

    expiring = client.post(f"/api/v1/workspaces/{workspace}/agents/{agent['id']}/tasks/{task_id}/credentials",
        headers={"X-CSRF-Token": client.csrf}, json={"name": "expiring SDK credential", "expires_in_days": 1})
    assert expiring.status_code == 201
    admin = create_engine(os.environ["WATCHTOWER_TEST_ADMIN_DATABASE_URL"])
    try:
        with admin.begin() as connection:
            connection.execute(text("UPDATE agent_credentials SET expires_at=now()-interval '1 second' WHERE id=:id"),
                               {"id": expiring.json()["credential_id"]})
    finally:
        admin.dispose()
    expired_response = client.post(endpoint, headers={"Authorization": f"Bearer {expiring.json()['token']}"},
        json={"agent_id": agent["id"], "task_id": task_id, "operation": "write",
              "target": "allowed.txt", "content": "expired authority"})
    assert expired_response.status_code == 401


def test_agent_credential_scopes_are_enforced_by_gateway_and_dispatch(client):
    from uuid import UUID
    from backend.auth_service import AgentPrincipal
    from backend.db import get_session_factory
    from backend.execution_gateway import dispatch_runtime_operation, evaluate_runtime_request
    from backend.authorization_service import authorize_runtime_operation

    human_headers = {"X-Watchtower-Workspace": client.workspace_id, "X-CSRF-Token": client.csrf}
    agent = client.post("/api/agents", headers=human_headers, json={
        "name": "Scope Boundary Agent", "purpose": "Credential scope regression",
        "task": "Check individual credential caps", "permissions": ["workspace:read", "workspace:write"],
        "allowed_paths": ["read.txt", "write.txt"],
    }).json()
    workspace_id, agent_id, task_id = client.workspace_id, agent["id"], agent["task_id"]
    policy = client.post(f"/api/v1/workspaces/{workspace_id}/policies", headers={"X-CSRF-Token": client.csrf}, json={
        "name": "Scope boundary policy", "agent_id": agent_id, "task_id": task_id,
        "document": {"version": 1, "rules": [
            {"operation": "read", "path": "read.txt", "decision": "ALLOW"},
            {"operation": "write", "path": "write.txt", "decision": "ALLOW"},
        ]},
    })
    assert policy.status_code == 201, policy.text
    issued = client.post(f"/api/v1/workspaces/{workspace_id}/agents/{agent_id}/tasks/{task_id}/credentials",
        headers={"X-CSRF-Token": client.csrf}, json={"name": "scope regression credential"})
    assert issued.status_code == 201, issued.text
    credential_id = UUID(issued.json()["credential_id"])
    principal = AgentPrincipal(credential_id, UUID(workspace_id), UUID(agent_id), UUID(task_id),
                               ("runtime:read", "runtime:write"))
    endpoint = f"/api/v1/workspaces/{workspace_id}/agent-runtime/agents/{agent_id}/tasks/{task_id}/actions"
    headers = {"Authorization": f"Bearer {issued.json()['token']}"}
    admin = create_engine(os.environ["WATCHTOWER_TEST_ADMIN_DATABASE_URL"])

    def set_scopes(value):
        with admin.begin() as connection:
            updated = connection.execute(
                text("UPDATE agent_credentials SET scopes=CAST(:scopes AS jsonb) WHERE id=:id"),
                {"scopes": json.dumps(value), "id": str(credential_id)},
            )
            assert updated.rowcount == 1

    def runtime_request(operation, target):
        return client.post(endpoint, headers=headers, json={"agent_id": agent_id, "task_id": task_id,
            "operation": operation, "target": target, "content": "scope checked"})

    try:
        set_scopes(["runtime:read"])
        assert runtime_request("read", "read.txt").json()["decision"] == "ALLOW"
        assert runtime_request("write", "write.txt").status_code == 403

        set_scopes(["runtime:write"])
        assert runtime_request("write", "write.txt").json()["decision"] == "ALLOW"
        assert runtime_request("read", "read.txt").status_code == 403

        # A direct gateway call must apply the persisted scope even when its
        # caller supplies a stale AgentPrincipal with broader cached scopes.
        for invalid_scopes in (None, [], {}, "runtime:write", 7,
                               ["runtime:write", "runtime:write"],
                               ["runtime:admin"], ["runtime:write", "runtime:admin"]):
            set_scopes(invalid_scopes)
            with get_session_factory()() as db:
                result = authorize_runtime_operation(db, principal, UUID(workspace_id), UUID(agent_id),
                    UUID(task_id), "write", "write.txt")
                assert result.decision == "BLOCK", repr(invalid_scopes)

        # Simulate a scope narrowing after authentication and initial evaluation,
        # but before dispatch. Dispatch must reload the persisted scope and deny.
        set_scopes(["runtime:write"])
        with get_session_factory()() as db:
            evaluated = evaluate_runtime_request(db, principal, UUID(workspace_id), UUID(agent_id),
                UUID(task_id), "write", "write.txt", content="must not dispatch")
            assert evaluated.decision == "ALLOW"
            db.commit()
        set_scopes(["runtime:read"])
        with get_session_factory()() as db:
            result = dispatch_runtime_operation(db, principal, UUID(workspace_id), UUID(agent_id), UUID(task_id),
                "write", "write.txt", "must not dispatch", [])
            assert result.decision == "BLOCK"
            assert result.enforcement_status == "NOT_EXECUTED"
            db.rollback()
    finally:
        admin.dispose()

def test_metrics_and_early_access_are_private_api_only(client):
    headers = {"X-Watchtower-Workspace": client.workspace_id}
    metrics = client.get(f"/api/v1/workspaces/{client.workspace_id}/metrics", headers=headers)
    assert metrics.status_code == 200
    assert metrics.json()["pending_reviews"] == 0
    assert metrics.json()["review_requests"] == 0
    before=client.get("/api/product-metrics", headers=headers).json()["runtime_actions_attempted"]
    response=client.post("/api/early-access",json={"name":"Ada", "email":"ada@example.com", "company":"Example", "ai_use_case":"Testing AI agents"})
    assert response.status_code==200 and response.json()["status"]=="received"
    assert client.post("/api/early-access",json={"name":"Ada", "email":"invalid", "company":"Example", "ai_use_case":"Testing AI agents"}).status_code==422
    assert client.get("/api/product-metrics", headers=headers).json()["runtime_actions_attempted"]==before
