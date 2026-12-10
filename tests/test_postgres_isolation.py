"""PostgreSQL RLS integration tests; use a disposable test database and app role.

Provision/migrate with DATABASE_URL set to the migration owner, then set
WATCHTOWER_TEST_DATABASE_URL to a distinct non-owner, non-superuser application
role URL and WATCHTOWER_TEST_ADMIN_DATABASE_URL to the test database owner URL.
Never point these variables at production data.
"""
import os
from uuid import uuid4
from urllib.parse import urlsplit

import pytest
from sqlalchemy import create_engine, text

APP_URL = os.getenv("WATCHTOWER_TEST_DATABASE_URL")
ADMIN_URL = os.getenv("WATCHTOWER_TEST_ADMIN_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not APP_URL or not ADMIN_URL,
    reason="requires disposable PostgreSQL DB plus separate app and admin roles",
)


def _assert_test_database(url: str, expected_role: str) -> None:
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
        pytest.fail(f"PostgreSQL integration URL must target role {expected_role} on 127.0.0.1:55439/watchtower_test")


def test_workspace_rls_denies_cross_workspace_reads_and_writes():
    _assert_test_database(APP_URL, "watchtower_app")
    _assert_test_database(ADMIN_URL, "watchtower_admin")
    admin = create_engine(ADMIN_URL, pool_pre_ping=True)
    app = create_engine(APP_URL, pool_pre_ping=True)
    user_id, workspace_a, workspace_b = uuid4(), uuid4(), uuid4()
    other_user = uuid4()
    agent_a, agent_b = uuid4(), uuid4()
    try:
        with admin.begin() as conn:
            conn.execute(text("INSERT INTO users (id,email,email_normalized,password_hash,status) VALUES (:id,:email,:email,'not-used','active')"), {"id": user_id, "email": f"{user_id}@test.invalid"})
            conn.execute(text("INSERT INTO workspaces (id,name,slug,created_by_user_id,status) VALUES (:id,'A',:slug,:user,'active')"), {"id": workspace_a, "slug": f"test-{workspace_a}", "user": user_id})
            conn.execute(text("INSERT INTO users (id,email,email_normalized,password_hash,status) VALUES (:id,:email,:email,'not-used','active')"), {"id": other_user, "email": f"{other_user}@test.invalid"})
            conn.execute(text("INSERT INTO workspaces (id,name,slug,created_by_user_id,status) VALUES (:id,'B',:slug,:user,'active')"), {"id": workspace_b, "slug": f"test-{workspace_b}", "user": other_user})
            conn.execute(text("INSERT INTO workspace_members (id,workspace_id,user_id,role,status) VALUES (:id,:workspace,:user,'owner','active')"), {"id": uuid4(), "workspace": workspace_a, "user": user_id})
            conn.execute(text("INSERT INTO workspace_members (id,workspace_id,user_id,role,status) VALUES (:id,:workspace,:user,'owner','active')"), {"id": uuid4(), "workspace": workspace_b, "user": other_user})
            for agent_id, workspace_id, creator in ((agent_a, workspace_a, user_id), (agent_b, workspace_b, other_user)):
                conn.execute(text("INSERT INTO agents (id,workspace_id,created_by_user_id,name,purpose,model,framework,status) VALUES (:id,:workspace,:creator,'test','isolation','test','test','active')"), {"id": agent_id, "workspace": workspace_id, "creator": creator})
        with app.connect() as conn:
            role = conn.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")).one()
            assert role.rolsuper is False and role.rolbypassrls is False
            owner = conn.execute(text("SELECT tableowner FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'agents'")).scalar_one()
            assert owner != conn.execute(text("SELECT current_user")).scalar_one()
            conn.execute(text("SELECT set_config('watchtower.user_id', :user, true), set_config('watchtower.workspace_id', :workspace, true)"), {"user": str(user_id), "workspace": str(workspace_a)})
            assert conn.execute(text("SELECT id FROM agents WHERE id=:id"), {"id": agent_a}).scalar_one() == agent_a
            assert conn.execute(text("SELECT id FROM agents WHERE id=:id"), {"id": agent_b}).first() is None
            visible_workspaces = set(conn.execute(text("SELECT id FROM workspaces")).scalars())
            assert visible_workspaces == {workspace_a}
            visible_memberships = set(conn.execute(text("SELECT workspace_id FROM workspace_members")).scalars())
            assert visible_memberships == {workspace_a}
            changed = conn.execute(text("UPDATE agents SET name='cross-tenant-write' WHERE id=:id"), {"id": agent_b})
            assert changed.rowcount == 0
            conn.commit()
            conn.execute(text("SELECT set_config('watchtower.user_id', :user, true), set_config('watchtower.workspace_id', '', true)"), {"user": str(user_id)})
            assert conn.execute(text("SELECT id FROM agents WHERE id=:id"), {"id": agent_a}).first() is None
            conn.commit()
    finally:
        with admin.begin() as conn:
            conn.execute(text("DELETE FROM workspaces WHERE id IN (:a,:b)"), {"a": workspace_a, "b": workspace_b})
            conn.execute(text("DELETE FROM users WHERE id IN (:a,:b)"), {"a": user_id, "b": other_user})
        admin.dispose()
        app.dispose()
