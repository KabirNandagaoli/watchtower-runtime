import os
import secrets
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from backend.config import get_settings
from backend.db import clear_cached_database_resources
from backend.security import hash_token
from sqlalchemy import create_engine, text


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

def test_runtime_action_is_honestly_audited(client):
    headers = {"X-Watchtower-Workspace": client.workspace_id, "X-CSRF-Token": client.csrf}
    agent = client.post("/api/agents", headers=headers, json={"name":"Runtime Agent", "purpose":"Test runtime", "task":"Test boundary"}).json()
    denied=client.post("/api/runtime/actions",headers=headers,json={"agent_id":agent["id"],"task_id":agent["task_id"],"operation":"read","target":"../../credential"})
    assert denied.status_code==200
    body=denied.json()
    assert body["decision"]=="BLOCK" and body["enforcement_status"]=="NOT_EXECUTED" and body["actual_result"] is None

def test_metrics_and_early_access_are_private_api_only(client):
    headers = {"X-Watchtower-Workspace": client.workspace_id}
    before=client.get("/api/product-metrics", headers=headers).json()["runtime_actions_attempted"]
    response=client.post("/api/early-access",json={"name":"Ada", "email":"ada@example.com", "company":"Example", "ai_use_case":"Testing AI agents"})
    assert response.status_code==200 and response.json()["status"]=="received"
    assert client.post("/api/early-access",json={"name":"Ada", "email":"invalid", "company":"Example", "ai_use_case":"Testing AI agents"}).status_code==422
    assert client.get("/api/product-metrics", headers=headers).json()["runtime_actions_attempted"]==before
