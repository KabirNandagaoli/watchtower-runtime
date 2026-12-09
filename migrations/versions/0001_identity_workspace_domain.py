"""Identity, workspace and authorization record foundation.

Revision ID: 0001_identity_workspace
Revises:
"""
from alembic import op

revision = "0001_identity_workspace"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE users (
        id uuid PRIMARY KEY, email varchar(254) NOT NULL UNIQUE,
        email_normalized varchar(254) NOT NULL UNIQUE, password_hash text NOT NULL,
        status varchar(32) NOT NULL CHECK (status IN ('pending_verification','active','disabled')),
        email_verified_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX ix_users_email_normalized ON users(email_normalized);
    CREATE TABLE workspaces (
        id uuid PRIMARY KEY, name varchar(120) NOT NULL, slug varchar(80) NOT NULL UNIQUE,
        created_by_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        status varchar(24) NOT NULL CHECK (status IN ('active','disabled')),
        created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE workspace_members (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role varchar(24) NOT NULL CHECK (role IN ('owner','admin','member','viewer')),
        status varchar(24) NOT NULL CHECK (status IN ('invited','active','suspended')),
        invited_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
        joined_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT uq_workspace_members_workspace_user UNIQUE(workspace_id,user_id),
        CONSTRAINT uq_workspace_members_workspace_id UNIQUE(workspace_id,id)
    );
    CREATE TABLE auth_sessions (
        id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash varchar(64) NOT NULL UNIQUE, csrf_token_hash varchar(64) NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
        last_seen_at timestamptz, revoked_at timestamptz
    );
    CREATE INDEX ix_auth_sessions_user_id ON auth_sessions(user_id);
    CREATE INDEX ix_auth_sessions_expires_at ON auth_sessions(expires_at);
    CREATE TABLE email_action_tokens (
        id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash varchar(64) NOT NULL UNIQUE,
        purpose varchar(32) NOT NULL CHECK (purpose IN ('verify_email','password_reset')),
        expires_at timestamptz NOT NULL, consumed_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX ix_email_action_tokens_user_id ON email_action_tokens(user_id);
    CREATE INDEX ix_email_action_tokens_expires_at ON email_action_tokens(expires_at);
    CREATE TABLE workspace_invitations (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        email_normalized varchar(254) NOT NULL,
        role varchar(24) NOT NULL CHECK (role IN ('admin','member','viewer')),
        token_hash varchar(64) NOT NULL UNIQUE,
        invited_by_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        expires_at timestamptz NOT NULL, accepted_at timestamptz, revoked_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT uq_workspace_invitations_workspace_id UNIQUE(workspace_id,id)
    );
    CREATE INDEX ix_workspace_invitations_workspace_id ON workspace_invitations(workspace_id);
    CREATE TABLE agents (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        created_by_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        name varchar(80) NOT NULL, purpose text NOT NULL, model varchar(120) NOT NULL,
        framework varchar(120) NOT NULL, status varchar(24) NOT NULL,
        metadata jsonb NOT NULL DEFAULT '{}'::jsonb, created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT uq_agents_workspace_id UNIQUE(workspace_id,id)
    );
    CREATE INDEX ix_agents_workspace_id ON agents(workspace_id);
    CREATE TABLE agent_credentials (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL, agent_id uuid NOT NULL,
        name varchar(100) NOT NULL, secret_hash varchar(64) NOT NULL UNIQUE,
        scopes jsonb NOT NULL DEFAULT '[]'::jsonb, created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz, revoked_at timestamptz, last_used_at timestamptz,
        CONSTRAINT fk_agent_credentials_agent_workspace FOREIGN KEY(workspace_id,agent_id)
            REFERENCES agents(workspace_id,id) ON DELETE CASCADE,
        CONSTRAINT uq_agent_credentials_workspace_id UNIQUE(workspace_id,id)
    );
    CREATE TABLE tasks (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL, agent_id uuid NOT NULL,
        created_by_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        name varchar(160) NOT NULL, description text NOT NULL,
        authority_context jsonb NOT NULL DEFAULT '{}'::jsonb,
        status varchar(24) NOT NULL CHECK (status IN ('draft','active','completed','cancelled','disabled')),
        created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT fk_tasks_agent_workspace FOREIGN KEY(workspace_id,agent_id)
            REFERENCES agents(workspace_id,id) ON DELETE CASCADE,
        CONSTRAINT uq_tasks_workspace_id UNIQUE(workspace_id,id),
        CONSTRAINT uq_tasks_workspace_agent_id UNIQUE(workspace_id,agent_id,id)
    );
    CREATE INDEX ix_tasks_workspace_id ON tasks(workspace_id);
    CREATE TABLE policies (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL, agent_id uuid, task_id uuid, current_version_id uuid,
        name varchar(160) NOT NULL, description text NOT NULL DEFAULT '',
        status varchar(24) NOT NULL CHECK (status IN ('draft','active','archived')),
        created_by_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT fk_policies_agent_workspace FOREIGN KEY(workspace_id,agent_id) REFERENCES agents(workspace_id,id),
        CONSTRAINT fk_policies_task_workspace FOREIGN KEY(workspace_id,task_id) REFERENCES tasks(workspace_id,id),
        CONSTRAINT fk_policies_task_agent_context FOREIGN KEY(workspace_id,agent_id,task_id) REFERENCES tasks(workspace_id,agent_id,id),
        CONSTRAINT uq_policies_workspace_id UNIQUE(workspace_id,id)
    );
    CREATE INDEX ix_policies_workspace_id ON policies(workspace_id);
    CREATE TABLE policy_versions (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL, policy_id uuid NOT NULL,
        agent_id uuid, task_id uuid, version integer NOT NULL CHECK (version > 0),
        document jsonb NOT NULL, checksum varchar(64) NOT NULL,
        created_by_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        created_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT fk_policy_versions_policy_workspace FOREIGN KEY(workspace_id,policy_id)
            REFERENCES policies(workspace_id,id) ON DELETE CASCADE,
        CONSTRAINT fk_policy_versions_agent_workspace FOREIGN KEY(workspace_id,agent_id) REFERENCES agents(workspace_id,id),
        CONSTRAINT fk_policy_versions_task_workspace FOREIGN KEY(workspace_id,task_id) REFERENCES tasks(workspace_id,id),
        CONSTRAINT fk_policy_versions_task_agent_context FOREIGN KEY(workspace_id,agent_id,task_id) REFERENCES tasks(workspace_id,agent_id,id),
        CONSTRAINT uq_policy_versions_policy_version UNIQUE(policy_id,version),
        CONSTRAINT uq_policy_versions_policy_context UNIQUE(workspace_id,policy_id,id),
        CONSTRAINT uq_policy_versions_workspace_id UNIQUE(workspace_id,id)
    );
    ALTER TABLE policies ADD CONSTRAINT fk_policies_current_version FOREIGN KEY(workspace_id,id,current_version_id)
        REFERENCES policy_versions(workspace_id,policy_id,id) DEFERRABLE INITIALLY DEFERRED;
    CREATE INDEX ix_policy_versions_workspace_id ON policy_versions(workspace_id);
    CREATE TABLE audit_events (
        id uuid PRIMARY KEY, workspace_id uuid NOT NULL,
        actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
        actor_type varchar(32) NOT NULL CHECK (actor_type IN ('human','agent','system')),
        actor_credential_id uuid, agent_id uuid, delegated_by_agent_id uuid, task_id uuid,
        parent_event_id uuid, policy_version_id uuid, event_type varchar(48) NOT NULL, action varchar(80) NOT NULL,
        target text NOT NULL DEFAULT '', decision varchar(16) NOT NULL CHECK (decision IN ('ALLOW','REVIEW','BLOCK')),
        enforcement_status varchar(48) NOT NULL, actual_result varchar(48), reason text NOT NULL,
        rule_id varchar(120), correlation_id uuid NOT NULL,
        details jsonb NOT NULL DEFAULT '{}'::jsonb, occurred_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT fk_audit_events_actor_credential_workspace FOREIGN KEY(workspace_id,actor_credential_id) REFERENCES agent_credentials(workspace_id,id),
        CONSTRAINT fk_audit_events_agent_workspace FOREIGN KEY(workspace_id,agent_id) REFERENCES agents(workspace_id,id),
        CONSTRAINT fk_audit_events_delegated_agent_workspace FOREIGN KEY(workspace_id,delegated_by_agent_id) REFERENCES agents(workspace_id,id),
        CONSTRAINT fk_audit_events_task_workspace FOREIGN KEY(workspace_id,task_id) REFERENCES tasks(workspace_id,id),
        CONSTRAINT fk_audit_events_task_agent_context FOREIGN KEY(workspace_id,agent_id,task_id) REFERENCES tasks(workspace_id,agent_id,id),
        CONSTRAINT fk_audit_events_parent_workspace FOREIGN KEY(workspace_id,parent_event_id) REFERENCES audit_events(workspace_id,id),
        CONSTRAINT fk_audit_events_policy_version_workspace FOREIGN KEY(workspace_id,policy_version_id) REFERENCES policy_versions(workspace_id,id),
        CONSTRAINT uq_audit_events_workspace_id UNIQUE(workspace_id,id)
    );
    CREATE INDEX ix_audit_events_workspace_id ON audit_events(workspace_id);
    CREATE INDEX ix_audit_events_workspace_time ON audit_events(workspace_id,occurred_at DESC);
    CREATE INDEX ix_audit_events_workspace_agent_time ON audit_events(workspace_id,agent_id,occurred_at DESC);
    CREATE INDEX ix_audit_events_correlation ON audit_events(correlation_id);
    CREATE INDEX ix_audit_events_parent ON audit_events(workspace_id,parent_event_id);

    CREATE FUNCTION watchtower_reject_immutable_change() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN RAISE EXCEPTION 'immutable security record'; END; $$;
    CREATE TRIGGER audit_events_immutable BEFORE UPDATE OR DELETE ON audit_events
      FOR EACH ROW EXECUTE FUNCTION watchtower_reject_immutable_change();
    CREATE TRIGGER policy_versions_immutable BEFORE UPDATE OR DELETE ON policy_versions
      FOR EACH ROW EXECUTE FUNCTION watchtower_reject_immutable_change();

    ALTER TABLE workspaces ENABLE ROW LEVEL SECURITY;
    ALTER TABLE workspaces FORCE ROW LEVEL SECURITY;
    CREATE POLICY workspace_membership_isolation ON workspaces USING (
        id = NULLIF(current_setting('watchtower.workspace_id', true), '')::uuid OR EXISTS (
            SELECT 1 FROM workspace_members m WHERE m.workspace_id = workspaces.id
              AND m.user_id = NULLIF(current_setting('watchtower.user_id', true), '')::uuid
              AND m.status = 'active'
        )
    );
    ALTER TABLE workspace_members ENABLE ROW LEVEL SECURITY;
    ALTER TABLE workspace_members FORCE ROW LEVEL SECURITY;
    CREATE POLICY member_self_or_workspace_isolation ON workspace_members
      USING (user_id = NULLIF(current_setting('watchtower.user_id', true), '')::uuid
             OR workspace_id = NULLIF(current_setting('watchtower.workspace_id', true), '')::uuid)
      WITH CHECK (workspace_id = NULLIF(current_setting('watchtower.workspace_id', true), '')::uuid);
    DO $$ DECLARE t text; BEGIN
      FOREACH t IN ARRAY ARRAY['agents','agent_credentials','tasks','policies','policy_versions','audit_events'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_workspace_isolation ON %I USING (workspace_id = NULLIF(current_setting(''watchtower.workspace_id'', true), '''')::uuid) WITH CHECK (workspace_id = NULLIF(current_setting(''watchtower.workspace_id'', true), '''')::uuid)', t);
      END LOOP;
    END $$;
    ALTER TABLE workspace_invitations ENABLE ROW LEVEL SECURITY;
    ALTER TABLE workspace_invitations FORCE ROW LEVEL SECURITY;
    CREATE POLICY invitation_workspace_or_token_isolation ON workspace_invitations
      USING (workspace_id = NULLIF(current_setting('watchtower.workspace_id', true), '')::uuid
             OR token_hash = NULLIF(current_setting('watchtower.invitation_token_hash', true), ''))
      WITH CHECK (workspace_id = NULLIF(current_setting('watchtower.workspace_id', true), '')::uuid);
    REVOKE UPDATE, DELETE ON audit_events FROM PUBLIC;
    """)


def downgrade() -> None:
    op.execute("""
    DROP TABLE audit_events, policy_versions, policies, tasks, agent_credentials,
      agents, workspace_invitations, workspace_members, workspaces,
      email_action_tokens, auth_sessions, users CASCADE;
    DROP FUNCTION watchtower_reject_immutable_change();
    """)
