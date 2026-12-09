# Developer Beta readiness assessment

Assessment date: 2026-12-09

This assessment uses `docs/WATCHTOWER_PRODUCT_SPECIFICATION.md` as product authority and `docs/architecture.md` plus `docs/phase1-deployment.md` as the technical description. It covers the initial Developer Beta definition of done: onboarding, isolated workspaces, agent/task/policy setup, real ALLOW/BLOCK/REVIEW enforcement, attributable audit, and a developer connection path.

## Status

The core server-side workflow is functional: a public landing page, invitation-verified account registration, login/logout, workspace creation and selection, persistent agent/task/policy versions, task-scoped file runtime, review request with owner/admin decision, exact single-use approval, and audit records. A manually exercised browser journey covered sign-in, workspace creation, agent/task/policy configuration, allowed execution, denied traversal, review pause, approval, explicit resubmission, invitation verification, and return login. The public page and static stylesheet were checked; `frontend/style.css` has no changes from checkpoint `40649d9`.

PostgreSQL integration suite: **22 passed**. Alembic reports `0003_review_workflow (head)` on the local disposable test database. JavaScript syntax checks and `git diff --check` pass. Process execution remains disabled. No OS sandbox is provided or claimed.

The workflow is not yet a production-ready external beta. The exact remaining work is below.

## Remaining work and estimate

| Priority | Work | Estimate | Dependency / exit evidence |
| --- | --- | ---: | --- |
| P0 | Provision a staging/production PostgreSQL instance, separate migration and restricted runtime roles, TLS, network rules, secret storage, and apply migrations in a rehearsal | 0.5–1.5 engineering days plus provider setup | Operator chooses hosting/provider and supplies access; demonstrate `NOBYPASSRLS`, non-owner runtime role, `alembic current`, migration/rollback plan |
| P0 | Configure a real SMTP sender/domain, STARTTLS credentials, deliverability records, and verify invite/reset links on the public HTTPS origin | 0.5–1 day plus DNS/provider propagation | SMTP account and DNS access; verify delivery and link host without logging tokens |
| P0 | Define PostgreSQL backup retention, encryption, RPO/RTO, alerting, and execute a restore drill | 1–2 days plus database provider | Provisioned DB and backup destination; attach restore evidence and access-control policy |
| P1 | Add automated browser regression coverage for public landing, invitation registration, login/logout, workspace selection, agent/task/policy setup, ALLOW/BLOCK/REVIEW, and audit visibility | 1–2 days | Browser automation dependency and stable test-mail capture; retain current UI design |
| P1 | Ship an external developer quickstart and supported TypeScript SDK/tool-gateway integration for one real agent | 2–4 days | Define supported agent calling contract and credentials; agent credentials/SDK/tool gateway are not implemented today |
| P1 | Operate reconciliation and pending-review expiry jobs with alerts, retention, and runbook; rehearse ambiguous outcomes | 0.5–1 day | Scheduler/operations platform; endpoint currently requires authorized manual invocation and conservatively never retries |
| P1 | Run staging security/release exercise and publish final release report | 0.5–1 day | Completion of staging, mail, browser automation, and restore drill |

Estimated engineering effort is **6–12 days**, plus external provider provisioning and any DNS approval delays. The TypeScript SDK/tool gateway is the main product gap for a developer who wants to connect their own agent; current UI can drive the real runtime, but there is no supported SDK/credential issuance path.

## Product-scope boundaries

- REVIEW now persists pending requests and supports owner/admin approval or rejection. Approval is attributed, exact-operation-bound, policy-version-checked, single-use, and requires explicit resubmission. It is not durable policy expansion; the approved action does not silently execute.
- Stale pending attempts are reconciled to `OUTCOME_UNKNOWN`, without retry or inferred success. This is a manual operation pending an operational scheduler and alerting.
- Runtime supports task-scoped file operations. Process execution remains disabled pending a separately provisioned sandbox.
- Dynamic execution graphs, delegation, independent agent credentials, permission expansion, and process sandboxing are not part of this milestone.
- The browser test was manual, not a repeatable automated end-to-end suite. The complete automated test suite currently contains 22 tests, all passing against local PostgreSQL.

## Production blockers

`render.yaml` defines a free web-service plan and declares deployment secrets as unsynchronized values. It does not provision a database, managed backup policy, mail provider, custom domain, or recovery procedure. `/healthz` verifies database connectivity only (`SELECT 1`); it does not check SMTP delivery or external dependencies. No production environment, credentials, domain, SMTP account, or backup target were provided, and no deployment was performed.

Before inviting external users, the release owner must select the hosting/database/mail providers, configure production secrets out of band, verify the runtime database role cannot bypass RLS, apply Alembic migrations as a separate migration identity, and pass the restore and email-delivery rehearsals. Keep the public landing route unauthenticated and retain the current stylesheet and design.

## Release recommendation

Proceed next with staging infrastructure and external developer connection documentation/SDK, while adding automated browser regression coverage. Do not describe Watchtower as an OS sandbox or as protecting operations that execute outside its gateway. The current database-backed approval and enforcement paths are test-verified, but production availability, mail delivery, operational recovery, and third-party developer integration remain unverified.
