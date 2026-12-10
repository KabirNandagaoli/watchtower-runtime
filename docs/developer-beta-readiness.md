# Developer Beta readiness assessment

Assessment date: 2026-12-10

This assessment uses `docs/WATCHTOWER_PRODUCT_SPECIFICATION.md` as product authority and `docs/architecture.md` plus `docs/phase1-deployment.md` as the technical description. It covers invitation onboarding, isolated workspaces, agent/task/policy setup, real ALLOW/BLOCK/REVIEW enforcement, attributable audit, and the external developer connection path.

## Status

The local Developer Beta product experience is implemented across the public site and authenticated app. The public landing page links to functional invitation-based sign-in, authentication errors/loading states, password recovery, and verified invitation flows. The app includes overview, workspace, member, agent, task, policy, Security Lab, approval, audit, credential, developer documentation, and settings views. Dashboard decision totals come from persisted workspace metrics. Credential issuance uses a styled dialog and shows the raw secret once; listing and revocation use real APIs. The Security Lab uses the live execution gateway; it does not simulate decisions.

The server-side workflow remains FastAPI, PostgreSQL, and `ControlledRuntime`. Task-scoped file operations use current persisted policy versions and are revalidated before dispatch. Independent agent credentials are scoped to one workspace/agent/task. Human approval is attributed, one-time, exact-operation-bound, policy-version-checked, and requires explicit resubmission. Arbitrary process execution stays disabled.

## Verification

- PostgreSQL-backed Python suite: **24 passed, 1 skipped**. The optional Python invitation-mail/browser module was skipped because its separate Python Playwright/mail environment is not configured.
- Node Playwright browser regression: **1 passed** on a disposable local PostgreSQL clone, exercising invalid/successful login, browser back/forward, workspace create/cancel/switch, agent/task/policy setup, live ALLOW/BLOCK/REVIEW, approval and exact resubmission, audit search, credential issuance and post-revocation denial, logout, logo navigation, and mobile navigation.
- SDK tests: **3 passed**.
- TypeScript compilation, Python compilation, frontend JavaScript syntax, and `git diff --check`: passed.
- Alembic current: `0004_agent_credentials (head)`.
- Screenshots were captured for the public homepage, dashboard, Agents, Policies, and Security Lab in the local review artifact folder.

Test data was created in separately cloned databases. The existing `watchtower_phase1_test` database was not used as a destructive target. No deployment or SDK publication occurred.

## Remaining work and estimate

| Priority | Work | Estimate | Dependency / exit evidence |
| --- | --- | ---: | --- |
| P0 | Provision staging/production PostgreSQL, separate migration and restricted runtime roles, TLS, network controls, secret storage, and rehearse migrations | 0.5–1.5 engineering days plus provider setup | Provider selection; demonstrate `NOBYPASSRLS`, non-owner runtime role, migration status, and recovery plan |
| P0 | Configure verified SMTP sender/domain and test invitation, verification, and reset links on the public HTTPS origin | 0.5–1 day plus DNS/provider propagation | SMTP account and DNS access; confirm delivery without logging tokens |
| P0 | Define backup retention, encryption, RPO/RTO, alerting, and perform a restore drill | 1–2 days plus database provider | Backup target and database; record restore evidence |
| P1 | Add automated browser invitation acceptance and email verification against a dedicated test mail sink | 0.5–1 day | Test mail sink and one-time link extraction; existing Python auth tests cover the mail protocol flow |
| P1 | Publish and provenance the TypeScript SDK, then consume it from a separate external agent project | 0.5–1.5 days | Registry, signing/provenance process, and external integration project |
| P1 | Schedule reconciliation and pending-review expiry with alerts and an operator runbook | 0.5–1 day | Scheduler/operations platform; current reconciliation endpoint is deliberately manual and never retries uncertain work |
| P1 | Complete staging security review and release exercise | 0.5–1 day | Staging, mail, backup restore, production-equivalent role tests, and release owner sign-off |

Estimated remaining engineering effort is **4–9 days**, plus external provider provisioning and DNS delays.

## Product-scope boundaries

- REVIEW creates durable pending requests. An authorized human may approve or reject an exact operation; approval alone never executes it.
- Pending dispatches reconcile to `OUTCOME_UNKNOWN` without retry or inferred success. Reconciliation is not scheduled automatically.
- Runtime supports task-scoped file reads and writes. Process execution remains disabled; file mediation is not OS-level isolation.
- Dynamic execution graphs, delegated agents, durable permission expansion, and process sandboxing are outside this milestone.
- Credential rotation is currently manual. The raw credential is not recoverable after issuance.

## Production blockers

`render.yaml` defines a free web-service plan and unsynchronized deployment secrets. It does not provision a database, managed backups, mail provider, custom domain, or recovery procedure. `/healthz` verifies database connectivity only; it does not check SMTP or scheduler health. No production environment, credentials, domain, SMTP account, or backup target were provided, and no deployment was performed.

Before external invitations, select the hosting/database/mail providers, configure production secrets out of band, verify the runtime role cannot bypass RLS, apply Alembic migrations using a separate migration identity, and pass mail-delivery and restore rehearsals. Keep arbitrary process execution disabled until a separately provisioned sandbox is implemented and tested.

## Release recommendation

The local Developer Beta experience and core integration are ready for a controlled staging exercise. External production release remains blocked on production infrastructure, verified mail, security-role validation, backup/restore evidence, operational monitoring, and release-owner approval.
