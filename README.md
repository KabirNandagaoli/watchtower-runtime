# Watchtower

Watchtower is an experimental control plane for autonomous-agent actions. It makes task-scoped authority visible and includes a narrow, real local-runtime prototype alongside a clearly separate policy simulation lab.

## What works now

`ControlledRuntime` mediates bounded file operations in a task directory. Runtime requests pass through one authorization gateway that requires an active task-scoped policy version and explicit task permission for the exact file path. Directory-descriptor traversal with `O_NOFOLLOW` and atomic file replacement prevent symlink traversal during file operations. All process execution is disabled until a separately provisioned and tested sandbox exists.

The runtime UI calls the authenticated API. The **Policy Simulation Lab** remains separate and is not host-level enforcement.

## Run locally

Use PostgreSQL and configure the database, email delivery, bootstrap, and application secrets from `.env.example`. See [Phase 1 deployment and operations](docs/phase1-deployment.md) for runtime and migration roles, grants, first-owner bootstrap, and the PostgreSQL test database setup.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m alembic upgrade head
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Run tests with `python -m pytest -q`.

## Runtime proof

Runtime actions now require a verified human session, workspace membership, CSRF validation, and an active agent/task. The UI uses the authenticated API after the first workspace owner has been bootstrapped.

An allowed file operation is executed through the task-scoped runtime adapter. A denied request is stopped before dispatch and records `NOT_EXECUTED`. A review request is durably recorded as `PENDING_APPROVAL`; no approval or execution is simulated.

## Free and Cloud

Human users, sessions, workspaces, memberships, agents, tasks, policies, policy versions, and audit events are stored in PostgreSQL. Cloud Early Access remains an existing in-memory signup flow and is not part of the Phase 1 identity/persistence foundation.

Watchtower Cloud is planned, not available. Planned capabilities include centralized policies, persistent audit history, fleet management, team/RBAC, analytics, integrations, private deployment, and SSO/compliance.

## Limitations

This is not a complete OS sandbox or production endpoint-security product. Process execution is disabled. Filesystem enforcement applies only to API operations mediated through the Watchtower gateway and does not constrain code running elsewhere on the host. The runtime uses exact allowed paths and a strict versioned policy document. Review requests are pending audit records; a human approval workflow, permission expansion, dynamic execution graphs, delegation, and agent credential issuance remain future work.
