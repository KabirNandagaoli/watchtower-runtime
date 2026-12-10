"""End-to-end auth/workspace flow using PostgreSQL and a local SMTP protocol sink."""
from __future__ import annotations

import re
import os
import subprocess
import hashlib
import json
import socketserver
import threading
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
from email import policy
from email.parser import BytesParser
from urllib.parse import urlsplit

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

import backend.execution_gateway as execution_gateway
from backend.config import get_settings
from backend.db import clear_cached_database_resources
from backend.main import app
from backend.security import hash_token


class _MailHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 localhost test mail sink\r\n")
        data_mode = False
        message = []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            if data_mode:
                if line in (b".\r\n", b".\n"):
                    parsed_message = BytesParser(policy=policy.default).parsebytes(b"".join(message))
                    body = parsed_message.get_body(preferencelist=("plain",))
                    text_body = body.get_content() if body else ""
                    token_match = re.search(r"#(invite|verify|reset-password)\?token=([A-Za-z0-9_-]+)", text_body)
                    if token_match:
                        self.server.tokens.append({"route": token_match.group(1), "token": token_match.group(2)})
                    message = []
                    data_mode = False
                    self.wfile.write(b"250 accepted\r\n")
                else:
                    message.append(line[1:] if line.startswith(b"..") else line)
                continue
            command = line.upper()
            if command.startswith((b"EHLO", b"HELO")):
                self.wfile.write(b"250-localhost\r\n250 HELP\r\n")
            elif command.startswith((b"MAIL FROM", b"RCPT TO")):
                self.wfile.write(b"250 accepted\r\n")
            elif command.startswith(b"DATA"):
                data_mode = True
                self.wfile.write(b"354 send message\r\n")
            elif command.startswith(b"QUIT"):
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 accepted\r\n")


class _MailServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _take_mail_token(server: _MailServer, expected_route: str) -> str:
    item = server.tokens.pop(0)
    if item["route"] != expected_route:
        raise AssertionError("expected email action was not delivered")
    return item["token"]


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
        raise RuntimeError(f"{setting_name} must target role {expected_role} on 127.0.0.1:55439/watchtower_test")


def test_bootstrap_invite_verify_login_csrf_and_role_access(monkeypatch, tmp_path):
    test_db_url = os.getenv("WATCHTOWER_TEST_DATABASE_URL")
    admin_db_url = os.getenv("WATCHTOWER_TEST_ADMIN_DATABASE_URL")
    if not test_db_url or not admin_db_url:
        raise RuntimeError("Set WATCHTOWER_TEST_DATABASE_URL and WATCHTOWER_TEST_ADMIN_DATABASE_URL to a disposable database")
    _require_disposable_test_database(test_db_url, "WATCHTOWER_TEST_DATABASE_URL", "watchtower_app")
    _require_disposable_test_database(admin_db_url, "WATCHTOWER_TEST_ADMIN_DATABASE_URL", "watchtower_admin")
    bootstrap_secret = "local-test-only-" + hash_token("generated-for-this-test-run")
    monkeypatch.setenv("DATABASE_URL", test_db_url)
    monkeypatch.setenv("WATCHTOWER_ENV", "test")
    monkeypatch.setenv("OWNER_BOOTSTRAP_TOKEN_HASH", hash_token(bootstrap_secret))
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("RATE_LIMIT_HMAC_KEY", secrets.token_hex(32))
    monkeypatch.setenv("APP_BASE_URL", "http://testserver")
    monkeypatch.setenv("MAIL_FROM", "no-reply@example.com")
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("SMTP_USE_STARTTLS", "false")
    runtime_data_dir = tmp_path / "runtime-data"
    monkeypatch.setenv("WATCHTOWER_RUNTIME_DATA_DIR", str(runtime_data_dir))

    admin = create_engine(admin_db_url)
    try:
        with admin.begin() as conn:
            conn.execute(text("TRUNCATE TABLE auth_rate_limits, email_action_tokens, auth_sessions, review_requests, audit_events, policy_versions, policies, tasks, agent_credentials, agents, workspace_invitations, workspace_members, workspaces, users CASCADE"))
    finally:
        admin.dispose()

    server = _MailServer(("127.0.0.1", 0), _MailHandler)
    server.tokens = []
    monkeypatch.setenv("SMTP_PORT", str(server.server_address[1]))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    get_settings.cache_clear()
    clear_cached_database_resources()

    owner_email = "phase1-owner@example.com"
    owner_password = "owner-password-long-enough"
    invited_email = "phase1-viewer@example.com"
    invited_password = "viewer-password-long-enough"
    try:
        with TestClient(app) as client:
            assert client.get("/api/agents").status_code == 401
            assert client.post("/api/runtime/actions", json={"agent_id": str(uuid4()), "task_id": str(uuid4()),
                "operation": "read", "target": "file.txt"}).status_code == 401
            boot = client.post("/api/v1/auth/bootstrap", json={
                "bootstrap_token": bootstrap_secret, "email": owner_email,
                "password": owner_password, "workspace_name": "Phase One",
            })
            assert boot.status_code == 201
            workspace_id = boot.json()["workspace"]["id"]
            owner_user_id = boot.json()["user"]["id"]
            cookie = boot.cookies.get("watchtower_session")
            assert cookie and "httponly" in boot.headers.get("set-cookie", "").lower()
            assert client.get("/api/v1/auth/me").status_code == 200
            assert client.post("/api/v1/auth/bootstrap", json={
                "bootstrap_token": bootstrap_secret, "email": "another@example.com",
                "password": owner_password, "workspace_name": "Second",
            }).status_code == 409

            csrf = client.get("/api/v1/auth/csrf").json()["csrf_token"]
            agent_response = client.post(f"/api/v1/workspaces/{workspace_id}/agents", headers={"X-CSRF-Token": csrf}, json={
                "name": "Workspace Agent", "purpose": "Test tenant persistence", "task": "Write only inside its task workspace",
                "tools": ["pytest"], "permissions": ["workspace:read", "workspace:write"],
                "allowed_paths": ["artifact.txt", "blocked.txt", "review.txt", "demo.txt"],
                "limits": {"commands": ["pytest"]},
            })
            assert agent_response.status_code == 201, agent_response.json()
            agent = agent_response.json()
            policy_response = client.post(f"/api/v1/workspaces/{workspace_id}/policies", headers={"X-CSRF-Token": csrf}, json={
                "name": "Task policy", "agent_id": agent["id"], "task_id": agent["task_id"],
                "document": {"version": 1, "rules": [
                    {"operation": "write", "path": "artifact.txt", "decision": "ALLOW"},
                    {"operation": "read", "path": "artifact.txt", "decision": "ALLOW"},
                    {"operation": "write", "path": "blocked.txt", "decision": "BLOCK"},
                    {"operation": "write", "path": "review.txt", "decision": "REVIEW"},
                    {"operation": "write", "path": "demo.txt", "decision": "ALLOW"},
                ]},
            })
            assert policy_response.status_code == 201, policy_response.json()
            real_task_runtime = execution_gateway.task_runtime

            class AttemptVisibleRuntime:
                def write(self, target, content):
                    observer = create_engine(admin_db_url)
                    try:
                        with observer.connect() as connection:
                            attempt = connection.execute(text(
                                "SELECT enforcement_status FROM audit_events WHERE workspace_id=:workspace "
                                "AND task_id=:task AND event_type='runtime.execution_attempt' "
                                "AND target=:target ORDER BY occurred_at DESC LIMIT 1"), {
                                "workspace": workspace_id, "task": agent["task_id"], "target": target,
                            }).scalar_one()
                            assert attempt == "DISPATCH_PENDING"
                    finally:
                        observer.dispose()
                    return real_task_runtime(UUID(workspace_id), UUID(agent["id"]),
                                             UUID(agent["task_id"])).write(target, content)

            with monkeypatch.context() as dispatch_guard:
                dispatch_guard.setattr(execution_gateway, "task_runtime",
                                      lambda *_args: AttemptVisibleRuntime())
                run = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions", headers={"X-CSRF-Token": csrf}, json={
                    "agent_id": agent["id"], "task_id": agent["task_id"], "operation": "write",
                    "target": "artifact.txt", "content": "persisted-runtime-proof",
                })
            assert run.status_code == 200, run.json()
            assert run.json()["enforcement_status"] == "EXECUTED"
            assert run.json()["policy_version_id"] == policy_response.json()["version_id"]
            recorded = client.get(f"/api/v1/workspaces/{workspace_id}/audit-events").json()
            attempt_event = next(e for e in recorded if e["id"] == run.json()["attempt_id"])
            outcome_event = next(e for e in recorded if e["id"] == run.json()["id"])
            authorization_event = next(e for e in recorded if e["id"] == run.json()["authorization_event_id"])
            assert attempt_event["event_type"] == "runtime.execution_attempt"
            assert outcome_event["event_type"] == "runtime.execution_outcome"
            assert outcome_event["parent_event_id"] == attempt_event["id"]
            assert attempt_event["parent_event_id"] == authorization_event["id"]
            assert len({attempt_event["correlation_id"], outcome_event["correlation_id"],
                        authorization_event["correlation_id"]}) == 1
            assert outcome_event["policy_version_id"] == policy_response.json()["version_id"]

            dispatch_entered, allow_dispatch, policy_update_done = threading.Event(), threading.Event(), threading.Event()
            concurrent_result = {}

            class PausingRuntime:
                def write(self, target, content):
                    dispatch_entered.set()
                    if not allow_dispatch.wait(5):
                        raise TimeoutError("test dispatch was not released")
                    return real_task_runtime(UUID(workspace_id), UUID(agent["id"]),
                                             UUID(agent["task_id"])).write(target, content)

            def update_policy_version():
                next_id = uuid4()
                document = {"version": 1, "rules": [
                    {"operation": "write", "path": "artifact.txt", "decision": "ALLOW"},
                    {"operation": "read", "path": "artifact.txt", "decision": "ALLOW"},
                    {"operation": "write", "path": "blocked.txt", "decision": "BLOCK"},
                    {"operation": "write", "path": "review.txt", "decision": "REVIEW"},
                    {"operation": "write", "path": "demo.txt", "decision": "ALLOW"},
                ]}
                canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                updater = create_engine(admin_db_url)
                try:
                    with updater.begin() as connection:
                        connection.execute(text("INSERT INTO policy_versions "
                            "(id,workspace_id,policy_id,agent_id,task_id,version,document,checksum,created_by_user_id) "
                            "VALUES (:id,:workspace,:policy,:agent,:task,2,CAST(:document AS jsonb),:checksum,:creator)"), {
                            "id": next_id, "workspace": workspace_id, "policy": policy_response.json()["id"],
                            "agent": agent["id"], "task": agent["task_id"], "document": canonical,
                            "checksum": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                            "creator": owner_user_id})
                        connection.execute(text("UPDATE policies SET current_version_id=:version WHERE id=:policy"), {
                            "version": next_id, "policy": policy_response.json()["id"]})
                    concurrent_result["version_id"] = str(next_id)
                finally:
                    updater.dispose()
                    policy_update_done.set()

            def dispatch_request():
                concurrent_result["response"] = client.post(
                    f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                    headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"],
                    "task_id":agent["task_id"], "operation":"write", "target":"demo.txt",
                    "content":"serialized-write"})

            with monkeypatch.context() as concurrency_guard:
                concurrency_guard.setattr(execution_gateway, "task_runtime",
                                          lambda *_args: PausingRuntime())
                dispatch_thread = threading.Thread(target=dispatch_request, daemon=True)
                dispatch_thread.start()
                assert dispatch_entered.wait(3), "runtime did not reach the locked dispatch section"
                policy_thread = threading.Thread(target=update_policy_version, daemon=True)
                policy_thread.start()
                assert not policy_update_done.wait(0.2), "policy update was not serialized against dispatch"
                allow_dispatch.set()
                dispatch_thread.join(timeout=5)
                policy_thread.join(timeout=5)
            assert not dispatch_thread.is_alive() and not policy_thread.is_alive()
            assert concurrent_result["response"].json()["actual_result"] == "WRITTEN"
            assert policy_update_done.is_set()
            class UnexpectedRuntimeFailure:
                def write(self, target, content):
                    raise OSError("simulated runtime interruption")

            with monkeypatch.context() as uncertainty_guard:
                uncertainty_guard.setattr(execution_gateway, "task_runtime",
                                          lambda *_args: UnexpectedRuntimeFailure())
                uncertain_response = client.post(
                    f"/api/v1/workspaces/{workspace_id}/runtime/actions", headers={"X-CSRF-Token":csrf},
                    json={"agent_id":agent["id"], "task_id":agent["task_id"], "operation":"write",
                          "target":"demo.txt", "content":"uncertain-outcome"})
            assert uncertain_response.json()["actual_result"] == "UNCERTAIN"
            assert uncertain_response.json()["enforcement_status"] == "OUTCOME_UNKNOWN"
            uncertain_event = next(e for e in client.get(
                f"/api/v1/workspaces/{workspace_id}/audit-events").json()
                if e["id"] == uncertain_response.json()["id"])
            assert uncertain_event["event_type"] == "runtime.execution_outcome"
            assert uncertain_event["actual_result"] == "UNCERTAIN"
            outside_task_scope = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id": agent["id"], "task_id": agent["task_id"],
                "operation": "write", "target": "not-authorized.txt", "content": "must-not-write"})
            assert outside_task_scope.json()["decision"] == "BLOCK"
            assert not (runtime_data_dir / workspace_id / agent["id"] / agent["task_id"]
                        / "not-authorized.txt").exists()
            explicitly_blocked = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id": agent["id"], "task_id": agent["task_id"],
                "operation": "write", "target": "blocked.txt", "content": "must-not-write"})
            assert explicitly_blocked.json()["decision"] == "BLOCK"
            assert not (runtime_data_dir / workspace_id / agent["id"] / agent["task_id"]
                        / "blocked.txt").exists()
            awaiting_review = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id": agent["id"], "task_id": agent["task_id"],
                "operation": "write", "target": "review.txt", "content": "must-not-write"})
            assert awaiting_review.json()["decision"] == "REVIEW"
            assert awaiting_review.json()["actual_result"] is None
            review_event = next(e for e in client.get(
                f"/api/v1/workspaces/{workspace_id}/audit-events").json()
                if e["id"] == awaiting_review.json()["id"])
            assert review_event["event_type"] == "authorization.review_requested"
            assert review_event["enforcement_status"] == "PENDING_APPROVAL"
            pending_queue = client.get(f"/api/v1/workspaces/{workspace_id}/authorization/reviews").json()
            review_request_id = awaiting_review.json()["review_request_id"]
            assert any(item["id"] == review_request_id and item["state"] == "pending"
                       for item in pending_queue)
            assert not any(e["event_type"] == "runtime.execution_attempt"
                           and e["correlation_id"] == review_event["correlation_id"]
                           for e in client.get(f"/api/v1/workspaces/{workspace_id}/audit-events").json())

            second_review = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"review.txt", "content":"reject-this-exact-content"}).json()
            rejected = client.post(
                f"/api/v1/workspaces/{workspace_id}/authorization/reviews/{second_review['review_request_id']}/reject",
                headers={"X-CSRF-Token": csrf}, json={"reason":"Scope was not approved"})
            assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
            assert not (runtime_data_dir / workspace_id / agent["id"] / agent["task_id"] / "review.txt").exists()

            approved = client.post(
                f"/api/v1/workspaces/{workspace_id}/authorization/reviews/{review_request_id}/approve",
                headers={"X-CSRF-Token": csrf}, json={"reason":"Approved for this exact file write"})
            assert approved.status_code == 200 and approved.json()["status"] == "approved"
            approval_id = approved.json()["review_request_id"]
            mismatched = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"review.txt", "content":"different-content",
                "approval_request_id":approval_id})
            assert mismatched.status_code == 200 and mismatched.json()["decision"] == "BLOCK"
            assert not (runtime_data_dir / workspace_id / agent["id"] / agent["task_id"] / "review.txt").exists()
            exact_approved_action = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"review.txt", "content":"must-not-write",
                "approval_request_id":approval_id})
            assert exact_approved_action.status_code == 200
            assert exact_approved_action.json()["decision"] == "ALLOW"
            assert exact_approved_action.json()["actual_result"] == "WRITTEN"
            replay = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"review.txt", "content":"must-not-write",
                "approval_request_id":approval_id})
            assert replay.status_code == 200 and replay.json()["decision"] == "BLOCK"
            review_audit = client.get(f"/api/v1/workspaces/{workspace_id}/audit-events").json()
            approval_event = next(row for row in review_audit if row["event_type"] == "authorization.review_approved"
                                  and row["details"].get("review_request_id") == approval_id)
            assert approval_event["actor_user_id"] == owner_user_id
            assert any(row["event_type"] == "authorization.review_rejected"
                       and row["details"].get("review_request_id") == second_review["review_request_id"]
                       for row in review_audit)

            expiring_review = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token":csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"review.txt", "content":"expire-this-review"}).json()
            with admin.begin() as conn:
                conn.execute(text("UPDATE review_requests SET expires_at=now()-interval '1 hour' WHERE id=:id"),
                             {"id":expiring_review["review_request_id"]})

            reconciliation_attempt_id, reconciliation_auth_id, reconciliation_correlation = uuid4(), uuid4(), uuid4()
            with admin.begin() as conn:
                conn.execute(text("INSERT INTO audit_events (id,workspace_id,actor_user_id,actor_type,agent_id,task_id,"
                    "policy_version_id,event_type,action,target,decision,enforcement_status,reason,correlation_id,details) "
                    "VALUES (:id,:workspace,:actor,'human',:agent,:task,:version,'runtime.authorization','write',"
                    "'demo.txt','ALLOW','AUTHORIZATION_GRANTED','test auth decision',:correlation,'{}'::jsonb)"), {
                    "id":reconciliation_auth_id, "workspace":workspace_id, "actor":owner_user_id,
                    "agent":agent["id"], "task":agent["task_id"], "version":policy_response.json()["version_id"],
                    "correlation":reconciliation_correlation})
                conn.execute(text("INSERT INTO audit_events (id,workspace_id,actor_user_id,actor_type,agent_id,task_id,"
                    "parent_event_id,policy_version_id,event_type,action,target,decision,enforcement_status,reason,"
                    "correlation_id,details,occurred_at) VALUES (:id,:workspace,:actor,'human',:agent,:task,:parent,"
                    ":version,'runtime.execution_attempt','write','demo.txt','ALLOW','DISPATCH_PENDING','test stale attempt',"
                    ":correlation,'{}'::jsonb,now()-interval '1 hour')"), {
                    "id":reconciliation_attempt_id, "workspace":workspace_id, "actor":owner_user_id,
                    "agent":agent["id"], "task":agent["task_id"], "parent":reconciliation_auth_id,
                    "version":policy_response.json()["version_id"], "correlation":reconciliation_correlation})
            reconciled = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/execution-attempts/reconcile",
                                     headers={"X-CSRF-Token":csrf})
            assert reconciled.status_code == 200, reconciled.text
            assert str(reconciliation_attempt_id) in reconciled.json()["attempt_ids"]
            assert expiring_review["review_request_id"] in reconciled.json()["expired_review_request_ids"]
            reconciled_events = client.get(f"/api/v1/workspaces/{workspace_id}/audit-events").json()
            uncertain_reconciliation = next(row for row in reconciled_events
                if row["parent_event_id"] == str(reconciliation_attempt_id))
            assert uncertain_reconciliation["actor_type"] == "system"
            assert uncertain_reconciliation["actual_result"] == "UNCERTAIN"
            assert uncertain_reconciliation["enforcement_status"] == "OUTCOME_UNKNOWN"
            assert uncertain_reconciliation["details"]["reconciled_by_user_id"] == owner_user_id
            assert any(row["event_type"] == "authorization.review_expired"
                       and row["parent_event_id"] == expiring_review["id"]
                       for row in reconciled_events)
            repeated_reconciliation = client.post(
                f"/api/v1/workspaces/{workspace_id}/runtime/execution-attempts/reconcile",
                headers={"X-CSRF-Token":csrf})
            assert repeated_reconciliation.status_code == 200
            assert str(reconciliation_attempt_id) not in repeated_reconciliation.json()["attempt_ids"]
            def forbidden_process(*args, **kwargs):
                raise AssertionError("An API route attempted to launch a process")

            command = ["git", "-c", "alias.wtproof=!touch /tmp/watchtower-api-git-alias-escape", "wtproof"]
            with monkeypatch.context() as process_guard:
                process_guard.setattr(subprocess, "run", forbidden_process)
                v1_process = client.post(
                    f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                    headers={"X-CSRF-Token": csrf},
                    json={"agent_id": agent["id"], "task_id": agent["task_id"],
                          "operation": "execute", "command": command},
                )
                assert v1_process.status_code == 200, v1_process.json()
                assert v1_process.json()["decision"] == "BLOCK"
                assert v1_process.json()["enforcement_status"] == "NOT_EXECUTED"
                legacy_process = client.post(
                    "/api/runtime/actions",
                    headers={"X-CSRF-Token": csrf, "X-Watchtower-Workspace": workspace_id},
                    json={"agent_id": agent["id"], "task_id": agent["task_id"],
                          "operation": "execute", "command": command},
                )
                assert legacy_process.status_code == 200, legacy_process.json()
                assert legacy_process.json()["decision"] == "BLOCK"
                assert legacy_process.json()["enforcement_status"] == "NOT_EXECUTED"
            decision = client.post(f"/api/v1/workspaces/{workspace_id}/authorization/decisions",
                                   headers={"X-CSRF-Token": csrf}, json={"agent_id": agent["id"],
                                   "task_id": agent["task_id"], "action": "edit",
                                   "target": "https://example.com/data?access_token=must-not-enter-audit",
                                   "context": {"credential": "must-not-enter-audit"}})
            assert decision.status_code == 200 and decision.json()["task_id"] == agent["task_id"]
            assert decision.json()["enforcement_status"] == "NOT_EXECUTED"
            assert "must-not-enter-audit" not in str(client.get(
                f"/api/v1/workspaces/{workspace_id}/audit-events").json())
            assert client.get(f"/api/v1/workspaces/{workspace_id}/policies/{policy_response.json()['id']}/versions").json()[0]["version"] == 1
            stale_review = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token":csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"review.txt", "content":"version-bound-review"}).json()
            version_2 = client.post(f"/api/v1/workspaces/{workspace_id}/policies/{policy_response.json()['id']}/versions",
                                    headers={"X-CSRF-Token": csrf}, json={"document": {"version": 1, "rules": [
                                        {"operation": "write", "path": "artifact.txt", "decision": "ALLOW"},
                                        {"operation": "read", "path": "artifact.txt", "decision": "ALLOW"},
                                    ]}})
            assert version_2.status_code == 201 and version_2.json()["version"] == 3
            stale_approval = client.post(
                f"/api/v1/workspaces/{workspace_id}/authorization/reviews/{stale_review['review_request_id']}/approve",
                headers={"X-CSRF-Token":csrf}, json={"reason":"Must reject stale policy version"})
            assert stale_approval.status_code == 409
            assert any(row["event_type"] == "authorization.review_expired"
                       and row["parent_event_id"] == stale_review["id"]
                       for row in client.get(f"/api/v1/workspaces/{workspace_id}/audit-events").json())
            assert len(client.get(f"/api/v1/workspaces/{workspace_id}/policies/{policy_response.json()['id']}/versions").json()) == 3
            stale = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions", headers={"X-CSRF-Token": csrf}, json={
                "agent_id": agent["id"], "task_id": agent["task_id"], "operation": "write", "target": "artifact.txt",
                "content": "stale-policy-must-not-write", "policy_version_id": policy_response.json()["version_id"],
            })
            assert stale.json()["decision"] == "BLOCK" and stale.json()["actual_result"] is None
            assert "stale-policy-must-not-write" not in (runtime_data_dir / workspace_id
                / agent["id"] / agent["task_id"] / "artifact.txt").read_text()
            assert (runtime_data_dir / workspace_id / agent["id"] / agent["task_id"] / "review.txt").read_text() == "must-not-write"

            no_policy_agent = client.post(f"/api/v1/workspaces/{workspace_id}/agents",
                headers={"X-CSRF-Token": csrf}, json={"name":"No Policy Agent", "purpose":"Fail closed",
                "task":"Must have a persisted policy", "permissions":["workspace:write"],
                "allowed_paths":["missing-policy.txt"]}).json()
            invalid_policy = client.post(f"/api/v1/workspaces/{workspace_id}/policies",
                headers={"X-CSRF-Token": csrf}, json={"name":"Invalid", "agent_id":no_policy_agent["id"],
                "task_id":no_policy_agent["task_id"], "document":{"decision":"ALLOW"}})
            assert invalid_policy.status_code == 422
            missing_policy = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":no_policy_agent["id"],
                "task_id":no_policy_agent["task_id"], "operation":"write", "target":"missing-policy.txt",
                "content":"must-not-write"})
            assert missing_policy.json()["decision"] == "BLOCK"
            assert not (runtime_data_dir / workspace_id / no_policy_agent["id"]
                        / no_policy_agent["task_id"] / "missing-policy.txt").exists()
            invalid_document = {"version": 77, "rules": []}
            invalid_policy_id, invalid_version_id = uuid4(), uuid4()
            canonical_invalid = json.dumps(invalid_document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            with admin.begin() as conn:
                conn.execute(text("INSERT INTO policies (id,workspace_id,agent_id,task_id,current_version_id,name,description,status,created_by_user_id) "
                                  "VALUES (:id,:workspace,:agent,:task,NULL,'Invalid persisted policy','', 'active',:creator)"), {
                    "id": invalid_policy_id, "workspace": workspace_id, "agent": no_policy_agent["id"],
                    "task": no_policy_agent["task_id"], "creator": owner_user_id})
                conn.execute(text("INSERT INTO policy_versions (id,workspace_id,policy_id,agent_id,task_id,version,document,checksum,created_by_user_id) "
                                  "VALUES (:id,:workspace,:policy,:agent,:task,1,CAST(:document AS jsonb),:checksum,:creator)"), {
                    "id": invalid_version_id, "workspace": workspace_id, "policy": invalid_policy_id,
                    "agent": no_policy_agent["id"], "task": no_policy_agent["task_id"],
                    "document": canonical_invalid,
                    "checksum": hashlib.sha256(canonical_invalid.encode("utf-8")).hexdigest(),
                    "creator": owner_user_id})
                conn.execute(text("UPDATE policies SET current_version_id=:version WHERE id=:policy"), {
                    "version": invalid_version_id, "policy": invalid_policy_id})
            invalid_persisted_policy = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":no_policy_agent["id"],
                "task_id":no_policy_agent["task_id"], "operation":"write", "target":"missing-policy.txt",
                "content":"must-not-write"})
            assert invalid_persisted_policy.json()["decision"] == "BLOCK"
            assert not (runtime_data_dir / workspace_id / no_policy_agent["id"]
                        / no_policy_agent["task_id"] / "missing-policy.txt").exists()

            expired_task = client.post(f"/api/v1/workspaces/{workspace_id}/agents/{agent['id']}/tasks",
                headers={"X-CSRF-Token": csrf}, json={"name":"Expired", "description":"Expired authority",
                "authority_context":{"permissions":["workspace:write"], "allowed_paths":["expired.txt"],
                "expires_at":(datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat()}}).json()
            expired_policy = client.post(f"/api/v1/workspaces/{workspace_id}/policies",
                headers={"X-CSRF-Token": csrf}, json={"name":"Expired task policy", "agent_id":agent["id"],
                "task_id":expired_task["id"], "document":{"version":1,"rules":[
                {"operation":"write","path":"expired.txt","decision":"ALLOW"}]}})
            assert expired_policy.status_code == 201, expired_policy.json()
            expired_result = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"], "task_id":expired_task["id"],
                "operation":"write", "target":"expired.txt", "content":"must-not-write"})
            assert expired_result.json()["decision"] == "BLOCK"
            assert not (runtime_data_dir / workspace_id / agent["id"] / expired_task["id"] / "expired.txt").exists()
            task_response = client.post(f"/api/v1/workspaces/{workspace_id}/agents/{agent['id']}/tasks",
                                        headers={"X-CSRF-Token": csrf}, json={"name": "Follow-up", "description": "Read a scoped file",
                                        "authority_context": {"permissions": ["workspace:read"]}})
            assert task_response.status_code == 201
            assert len(client.get(f"/api/v1/workspaces/{workspace_id}/tasks").json()) == 4
            assert any(event["actual_result"] == "WRITTEN" and event["actor_user_id"] for event in client.get(
                f"/api/v1/workspaces/{workspace_id}/audit-events").json())
            second_workspace = client.post("/api/v1/workspaces", headers={"X-CSRF-Token": csrf}, json={"name": "Second workspace"})
            assert second_workspace.status_code == 201
            second_id = second_workspace.json()["id"]
            assert client.get(f"/api/v1/workspaces/{second_id}/agents/{agent['id']}").status_code == 404
            assert client.get(f"/api/v1/workspaces/{second_id}/agents").json() == []
            cross_workspace_runtime = client.post(f"/api/v1/workspaces/{second_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"artifact.txt", "content":"cross-tenant"})
            assert cross_workspace_runtime.status_code == 404
            task_revoked = client.post(f"/api/v1/workspaces/{workspace_id}/tasks/{agent['task_id']}/revoke",
                                       headers={"X-CSRF-Token": csrf})
            assert task_revoked.status_code == 200 and task_revoked.json()["status"] == "cancelled"
            after_task_revoke = client.post(f"/api/v1/workspaces/{workspace_id}/runtime/actions",
                headers={"X-CSRF-Token": csrf}, json={"agent_id":agent["id"], "task_id":agent["task_id"],
                "operation":"write", "target":"artifact.txt", "content":"revoked"})
            assert after_task_revoke.json()["decision"] == "BLOCK"

            revoke_task = client.post(f"/api/v1/workspaces/{workspace_id}/agents/{agent['id']}/tasks",
                headers={"X-CSRF-Token": csrf}, json={"name":"Concurrent revoke", "description":"Lock ordering",
                "authority_context":{"permissions":["workspace:write"], "allowed_paths":["locked.txt"]}}).json()
            revoke_policy = client.post(f"/api/v1/workspaces/{workspace_id}/policies",
                headers={"X-CSRF-Token": csrf}, json={"name":"Concurrent policy", "agent_id":agent["id"],
                "task_id":revoke_task["id"], "document":{"version":1,"rules":[
                {"operation":"write","path":"locked.txt","decision":"ALLOW"}]}})
            assert revoke_policy.status_code == 201
            revoke_entered, release_revoke, revoke_done = threading.Event(), threading.Event(), threading.Event()
            revoke_result = {}

            class RevokePausingRuntime:
                def write(self, target, content):
                    revoke_entered.set()
                    if not release_revoke.wait(5):
                        raise TimeoutError("test revoke dispatch was not released")
                    return real_task_runtime(UUID(workspace_id), UUID(agent["id"]),
                                             UUID(revoke_task["id"])).write(target, content)

            def locked_request():
                revoke_result["runtime"] = client.post(
                    f"/api/v1/workspaces/{workspace_id}/runtime/actions", headers={"X-CSRF-Token":csrf},
                    json={"agent_id":agent["id"], "task_id":revoke_task["id"], "operation":"write",
                          "target":"locked.txt", "content":"finished-before-revoke"})

            def revoke_during_dispatch():
                revoke_result["revoke"] = client.post(
                    f"/api/v1/workspaces/{workspace_id}/tasks/{revoke_task['id']}/revoke",
                    headers={"X-CSRF-Token":csrf})
                revoke_done.set()

            with monkeypatch.context() as revoke_guard:
                revoke_guard.setattr(execution_gateway, "task_runtime",
                                     lambda *_args: RevokePausingRuntime())
                runtime_thread = threading.Thread(target=locked_request, daemon=True)
                runtime_thread.start()
                assert revoke_entered.wait(3), "runtime did not reach dispatch while holding task authority"
                revoke_thread = threading.Thread(target=revoke_during_dispatch, daemon=True)
                revoke_thread.start()
                assert not revoke_done.wait(0.2), "task revocation was not serialized against dispatch"
                release_revoke.set()
                runtime_thread.join(timeout=5)
                revoke_thread.join(timeout=5)
            assert not runtime_thread.is_alive() and not revoke_thread.is_alive()
            assert revoke_result["runtime"].json()["actual_result"] == "WRITTEN"
            assert revoke_result["revoke"].status_code == 200
            after_concurrent_revoke = client.post(
                f"/api/v1/workspaces/{workspace_id}/runtime/actions", headers={"X-CSRF-Token":csrf},
                json={"agent_id":agent["id"], "task_id":revoke_task["id"], "operation":"write",
                      "target":"locked.txt", "content":"must-not-overwrite"})
            assert after_concurrent_revoke.json()["decision"] == "BLOCK"
            assert (runtime_data_dir / workspace_id / agent["id"] / revoke_task["id"] / "locked.txt").read_text() == "finished-before-revoke"

            agent_revoked = client.post(f"/api/v1/workspaces/{workspace_id}/agents/{agent['id']}/revoke",
                                       headers={"X-CSRF-Token": csrf})
            assert agent_revoked.status_code == 200
            policy_revoked = client.post(f"/api/v1/workspaces/{workspace_id}/policies/{policy_response.json()['id']}/revoke",
                                         headers={"X-CSRF-Token": csrf})
            assert policy_revoked.status_code == 200

            invite_payload = {"email": invited_email, "role": "viewer"}
            invite_path = f"/api/v1/workspaces/{workspace_id}/invitations"
            assert client.post(invite_path, json=invite_payload).status_code == 403
            created_invite = client.post(invite_path, json=invite_payload, headers={"X-CSRF-Token": csrf})
            assert created_invite.status_code == 201
            invitation_audit = client.get(f"/api/v1/workspaces/{workspace_id}/audit-events").json()
            assert invited_email not in str(invitation_audit)
            invite_token = _take_mail_token(server, "invite")

            registered = client.post("/api/v1/auth/register", json={
                "email": invited_email, "password": invited_password, "invitation_token": invite_token,
            })
            assert registered.status_code == 202
            verify_token = _take_mail_token(server, "verify")
            verified = client.post("/api/v1/auth/verify-email", json={"token": verify_token})
            assert verified.status_code == 200
            assert verified.json()["workspace_id"] == workspace_id
            assert len(client.get("/api/v1/workspaces").json()) == 1
            assert client.get(f"/api/v1/workspaces/{workspace_id}/members").status_code == 200

            viewer_csrf = client.get("/api/v1/auth/csrf").json()["csrf_token"]
            denied_invite = client.post(invite_path, json={"email": "third@example.com", "role": "member"},
                                        headers={"X-CSRF-Token": viewer_csrf})
            assert denied_invite.status_code == 403
            denied_policy = client.post(f"/api/v1/workspaces/{workspace_id}/policies",
                                        headers={"X-CSRF-Token": viewer_csrf}, json={"name": "forbidden",
                                        "document": {"decision": "ALLOW"}})
            assert denied_policy.status_code == 403
            denied_review_decision = client.post(
                f"/api/v1/workspaces/{workspace_id}/authorization/reviews/{second_review['review_request_id']}/approve",
                headers={"X-CSRF-Token":viewer_csrf}, json={"reason":"Viewer must not approve"})
            assert denied_review_decision.status_code == 403

            session_hash = hash_token(client.cookies.get("watchtower_session"))
            admin = create_engine(admin_db_url)
            try:
                with admin.connect() as conn:
                    assert conn.execute(text("SELECT 1 FROM auth_sessions WHERE token_hash=:hash"), {"hash": session_hash}).first() is not None
                    assert conn.execute(text("SELECT 1 FROM auth_sessions WHERE token_hash=:raw"), {"raw": client.cookies.get("watchtower_session")}).first() is None
            finally:
                admin.dispose()

            logged_out = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": viewer_csrf})
            assert logged_out.status_code == 200
            assert client.get("/api/v1/auth/me").status_code == 401
            login = client.post("/api/v1/auth/login", json={"email": invited_email, "password": invited_password})
            assert login.status_code == 200
            assert client.get("/api/v1/auth/me").status_code == 200

            forgot = client.post("/api/v1/auth/password/forgot", json={"email": invited_email})
            assert forgot.status_code == 202
            stale_reset_token = _take_mail_token(server, "reset-password")
            replacement_forgot = client.post("/api/v1/auth/password/forgot", json={"email": invited_email})
            assert replacement_forgot.status_code == 202
            reset_token = _take_mail_token(server, "reset-password")
            assert client.post("/api/v1/auth/password/reset", json={
                "token": stale_reset_token, "password": "viewer-password-stale-reset-long-enough",
            }).status_code == 400
            admin = create_engine(admin_db_url)
            try:
                with admin.connect() as conn:
                    action_rows = conn.execute(text("SELECT purpose, token_hash FROM email_action_tokens")).all()
                    matching_purposes = [row.purpose for row in action_rows if row.token_hash == hash_token(reset_token)]
                    assert matching_purposes == ["password_reset"], "reset email token did not match its persisted action"
            finally:
                admin.dispose()
            reset = client.post("/api/v1/auth/password/reset", json={
                "token": reset_token, "password": "viewer-password-reset-long-enough",
            })
            assert reset.status_code == 200, reset.json()
            assert client.post("/api/v1/auth/password/reset", json={
                "token": reset_token, "password": "viewer-password-reset-long-enough",
            }).status_code == 400
            assert client.get("/api/v1/auth/me").status_code == 401
            assert client.post("/api/v1/auth/login", json={"email": invited_email, "password": invited_password}).status_code == 401
            assert client.post("/api/v1/auth/login", json={"email": invited_email, "password": "viewer-password-reset-long-enough"}).status_code == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        get_settings.cache_clear()
        clear_cached_database_resources()
