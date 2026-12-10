# Watchtower

Watchtower is a task-scoped authorization control plane for AI agent actions. The FastAPI service checks each supported request against the current workspace, agent, task, and immutable policy version before dispatching it to the existing `ControlledRuntime`.

## What works

- Invitation-based human accounts, verified email, secure server-side sessions, CSRF validation, logout, and password recovery (when SMTP is configured).
- Workspace creation and switching, membership roles, agents, task-specific authority, policy versions, and persistent audit events in PostgreSQL.
- Independent agent credentials bound to one workspace, agent, and task; credentials are stored hashed, shown once, expire, and can be revoked.
- `ALLOW`, `BLOCK`, and pending `REVIEW` outcomes through the actual execution gateway. Human approval is attributable, one-time, tied to the exact request and current policy version, and requires explicit resubmission.
- Task-scoped file reads and writes through race-resistant descriptor-based file operations.
- TypeScript SDK with no direct runtime execution method. See [the SDK quickstart](sdk/README.md).

The Security Lab sends real authenticated API requests through the gateway. Arbitrary process execution is disabled. File mediation is not an OS sandbox; do not execute untrusted code in the Watchtower process.

## Run locally

Use PostgreSQL and a restricted non-superuser runtime role. Configure the app and migration database URLs, local session/security settings, and a one-time bootstrap token hash. The application does not load `.env` automatically; export its values in the shell. Details for roles, grants, bootstrap, email, and isolation tests are in [Phase 1 deployment and operations](docs/phase1-deployment.md).

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
# Set the real local PostgreSQL URLs and private keys in .env, then:
set -a
source .env
set +a
python -m alembic upgrade head
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Use the configured one-time owner bootstrap flow before signing in. Do not use a test database or production credentials for local product data.

## Tests

The PostgreSQL-backed backend suite uses explicit test database URLs and truncates only that configured test database:

```bash
WATCHTOWER_TEST_DATABASE_URL='postgresql+psycopg://watchtower_app@127.0.0.1:5432/watchtower_test' \
WATCHTOWER_TEST_ADMIN_DATABASE_URL='postgresql+psycopg://watchtower_admin@127.0.0.1:5432/watchtower_test' \
python -m pytest -q
```

See [the browser regression instructions](tests/e2e/README.md) for the isolated local service and Playwright setup. The SDK has its own Node tests and TypeScript compiler configuration under `sdk/`.

## Current limits

Watchtower currently mediates task-scoped file reads and writes only. It does not provide process execution, OS sandboxing, dynamic delegation, advanced execution graphs, permission expansion, public SDK registry distribution, or production hosting. Agent credential rotation is manual. Production SMTP, provider selection, backups, restore drills, external security testing, monitoring, and deployment remain release blockers. See the [production readiness checklist](docs/production-readiness-checklist.md).
