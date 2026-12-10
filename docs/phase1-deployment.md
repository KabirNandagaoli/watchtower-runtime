# Phase 1 deployment and operations

## Runtime configuration

Copy `.env.example` to a private environment file and provide the values through a secrets manager in deployed environments. The application does not load `.env` automatically. For local development, export its values in the shell before starting Watchtower.

Required application settings:

- `DATABASE_URL`: PostgreSQL connection string for the restricted runtime role.
- `WATCHTOWER_ENV`: use `production` for a deployed service.
- `SESSION_COOKIE_SECURE=true` is enforced for production cookies.
- `ALLOWED_ORIGINS`: exact browser origin(s), including scheme and port where applicable.
- `APP_BASE_URL`: public HTTPS base URL used in verification and reset links.
- `RATE_LIMIT_HMAC_KEY`: random high-entropy secret used to pseudonymize login throttle keys.
- `OWNER_BOOTSTRAP_TOKEN_HASH`: SHA-256 hash of the one-time owner bootstrap token.
- `SMTP_HOST`, `SMTP_PORT`, `MAIL_FROM`, and STARTTLS settings for invitations and account email.

Production startup fails when the database, rate-limit key, owner bootstrap hash, allowed origins, HTTPS base URL, or SMTP delivery settings are missing. SMTP provider passwords and all keys belong in deployment secret storage. Never put raw bootstrap tokens, session tokens, SMTP credentials, or reset/invitation links in logs.

## Database roles and migrations

Use PostgreSQL with two roles:

1. A migration role that owns the application schema and can create/alter tables, indexes, functions, triggers, and RLS policies.
2. A runtime role named for the application that is not a superuser, does not own tenant tables, has `NOBYPASSRLS`, and receives only application table privileges.

Set `MIGRATION_DATABASE_URL` to the migration-role connection string and `DATABASE_URL` to the restricted runtime-role connection string. Both values must be available while Alembic loads application settings. Keep credentials in a secret manager and require TLS (`sslmode=require` or the provider's stronger equivalent) for remote PostgreSQL connections.

After applying migrations, provision runtime privileges from the migration role. Adapt the schema and role names to the deployment:

```sql
GRANT CONNECT ON DATABASE watchtower TO watchtower_app;
GRANT USAGE ON SCHEMA public TO watchtower_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO watchtower_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO watchtower_app;
REVOKE UPDATE, DELETE ON TABLE audit_events, policy_versions FROM watchtower_app;
GRANT SELECT, INSERT, UPDATE ON TABLE review_requests TO watchtower_app;
REVOKE DELETE ON TABLE review_requests FROM watchtower_app;
```

Set corresponding `ALTER DEFAULT PRIVILEGES` for the migration role so newly created tables receive the required runtime grants, then explicitly revoke update/delete on immutable security tables after every migration. Do not grant `BYPASSRLS`, table ownership, or superuser privileges to the application role. RLS is defense in depth; application services must continue to set the authenticated user and selected workspace context before tenant queries.

Apply migrations as a release operation before starting new application code:

```bash
MIGRATION_DATABASE_URL='…' DATABASE_URL='…' python3 -m alembic upgrade head
```

Do not run schema migrations automatically in each web worker. Back up PostgreSQL and rehearse rollback/restore procedures before production upgrades. Schema downgrade is not a substitute for restoring a production backup.

## First owner bootstrap

Generate a long random one-time bootstrap token in a trusted operator environment. Configure only its SHA-256 hash as `OWNER_BOOTSTRAP_TOKEN_HASH`; retain the raw token in the operator's secret manager for the single bootstrap request. Send the token to `POST /api/v1/auth/bootstrap` over localhost or HTTPS from a trusted admin environment together with the initial owner's email, password, and workspace name. The password must satisfy the API's minimum-length validation. The first successful call creates the verified owner, initial workspace, owner membership, session, and audit event. The database serializes bootstrap attempts and rejects all later calls after the first user exists.

After initial setup, remove the raw token from the operator environment and secret manager. The configured hash cannot create another owner after bootstrap, because the database check is authoritative. Normal account creation is invitation-only and requires the invited address to verify email.

Email delivery is required for verified invitations, verification, and password reset. Configure a real SMTP service with STARTTLS before enabling those flows. A local test mail sink is permitted only for automated tests.

## Local development

1. Start PostgreSQL and create a disposable database.
2. Configure `DATABASE_URL` for a non-superuser, non-`BYPASSRLS` app role. For schema setup, use a migration role through `MIGRATION_DATABASE_URL`.
3. Copy `.env.example`, provide local secrets, then apply `python3 -m alembic upgrade head`.
4. Start with `python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`.
5. Run `python3 -m pytest -q`. The PostgreSQL integration suite requires `WATCHTOWER_TEST_DATABASE_URL` and `WATCHTOWER_TEST_ADMIN_DATABASE_URL` for a disposable test database; tests truncate it and must never target production data.

The normal web API does not expose unauthenticated agent, runtime, metric, or audit access. The first owner must be bootstrapped before the existing UI can sign in. Invitation-only registration and all mutating browser requests use CSRF protection.

## Release scope and limitations

### Task-scoped agent credentials and SDK

After migration `0004_agent_credentials`, an owner/admin with `agent:manage` may issue a credential for one workspace, agent, and task using `POST /api/v1/workspaces/{workspace_id}/agents/{agent_id}/tasks/{task_id}/credentials`. The generated opaque token is returned once; only its SHA-256 hash is stored. Tokens expire within 90 days and can be revoked through the corresponding credential revocation endpoint. Human browser sessions and CSRF cookies are never accepted as agent credentials.

Agent requests use `Authorization: Bearer wt_agent_…` at `/api/v1/workspaces/{workspace_id}/agent-runtime/agents/{agent_id}/tasks/{task_id}/actions`. The route requires the credential's exact workspace/agent/task context and operation scope. The shared gateway locks and revalidates the credential together with current workspace, agent, task, and policy before dispatch. Audit events attribute SDK-originated requests to the credential ID. Requests support task-scoped file reads/writes only; arbitrary process execution remains disabled.

The minimal TypeScript client is in `sdk/`. Until registry publication, install it from a repository checkout with `npm install /path/to/watchtower-runtime/sdk`. `sdk/README.md` documents credential issuance, secure environment configuration, ALLOW/BLOCK/REVIEW behavior, and exact approval resubmission. Keep an SDK timeout classified as uncertain; inspect its audit attempt before retrying.

Migration `0004_agent_credentials` adds task binding to credentials and permits agent credentials to be attributable as REVIEW requesters. Apply it through the same separate migration role process as other schema changes.

Runtime policy documents use version 1 with exact file paths and explicit `read`/`write` rules. Each runtime request must identify its agent and task. The API requires one active policy for that exact context, a valid current immutable version checksum, an active unexpired task and agent, and matching task permission/path authority. Missing or inconsistent authorization state denies dispatch.

All runtime routes use the same execution gateway. An ALLOW decision and `DISPATCH_PENDING` attempt are persisted before dispatch. The gateway then revalidates under PostgreSQL row locks and holds workspace, membership, agent, task, and policy locks through only the bounded local file operation and outcome commit. Policy version updates lock the policy row; task-policy creation locks the task row; revocation locks the affected record. If a change wins before revalidation, dispatch is denied. If dispatch already holds the lock, the change waits until that local operation commits. No database lock is held across process execution, network calls, or a long-running worker.

This guarantee assumes all policy mutations and revocation paths use the application service locking protocol and the configured PostgreSQL primary. Direct privileged database changes are outside that application-level serialization guarantee. A failure to revalidate or a missing database fails closed. If an operation finishes but its outcome cannot be committed, its durable attempt remains `DISPATCH_PENDING` and must be treated as uncertain until reconciled.

REVIEW requests are persisted in the workspace-isolated `review_requests` table and as immutable `authorization.review_requested` audit events with a parent authorization decision, policy version, correlation ID, target, and a digest of the exact request. `GET /api/v1/workspaces/{workspace_id}/authorization/reviews` lists valid pending requests. Owner/admin-only `POST .../authorization/reviews/{id}/approve` and `/reject` record an attributed immutable audit event. Approval is single-use, expires after ten minutes, and is bound to exact agent, task, operation, target, content/command digest, and current policy version. It does not change the standing policy or execute. The caller must explicitly resubmit the exact request with `approval_request_id`; the execution gateway revalidates current authority immediately before dispatch.

Owner/admins can run `POST /api/v1/workspaces/{workspace_id}/runtime/execution-attempts/reconcile` with CSRF protection. It appends an idempotent system-attributed `OUTCOME_UNKNOWN` event for `DISPATCH_PENDING` attempts at least five minutes old that have no linked outcome. Reconciliation never retries the operation and never claims that it succeeded. It is manually triggered; schedule it through an operator-controlled job only after defining monitoring and retention expectations.

`ControlledRuntime` process execution is disabled. Its file operations use directory descriptors, `O_NOFOLLOW`, and atomic replacement; paths are restricted to exact task-authorized paths and payloads are bounded. This is a race-resistant application file boundary, not OS-level isolation. Do not run untrusted code in the web process. Re-enabling process execution requires a separately provisioned and tested sandbox with filesystem, network, environment, identity, and resource restrictions.

The current approval is a one-time exact-operation decision; it does not implement durable permission expansion. The TypeScript SDK and task-scoped agent credential issuance are implemented, but the SDK is distributed only from a repository checkout and is not a separate tool gateway. Automated reconciliation scheduling, delegated-agent authorization, dynamic execution graphs, durable permission expansion, and a process sandbox remain future work.
