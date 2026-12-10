# Watchtower Developer Beta production-readiness checklist

This is an execution checklist, not evidence that a production environment exists. Do not mark a control complete until the evidence is linked. No deployment is authorized by this checklist.

## Control status summary (2026-12-10)

| Control | Status | Evidence / remaining gap |
| --- | --- | --- |
| Human authentication | **Implemented; locally tested** | Argon2 password hashes, invitation verification, revocable server-side sessions, CSRF, one-time owner bootstrap, login throttling. Production mail/provider config remains unverified. |
| Agent credential lifecycle | **Partially implemented** | Independent hash-only bearer credentials, one workspace/agent/task binding, expiry up to 90 days, owner/admin revocation, audit attribution. Credential rotation is manual: issue a replacement, update the agent secret, verify, then revoke the old token; no overlap/rotation endpoint or list UI exists. |
| Agent credential rate limiting | **Missing** | Login is throttled; agent bearer requests do not have per-credential/IP quotas or abuse alerts. The tokens have high entropy, but that does not replace operational rate limits. |
| Workspace isolation | **Implemented in application; production configuration unverified** | Scoped queries and PostgreSQL RLS are tested locally. Production role grants, provider topology and equivalent role tests remain a release gate. |
| Policy enforcement | **Implemented for task-scoped file operations** | Current immutable policy version and task/agent/credential status are revalidated through the gateway before dispatch. Execute/process is blocked. |
| Audit integrity | **Partially implemented** | App runtime role cannot update/delete protected records and records include actor credential IDs. Database owners/superusers remain able to alter data; external tamper-evident export/retention is absent. |
| Secrets management | **Configuration supported; production not configured** | No production secret manager, domain, SMTP credentials or owner bootstrap operation was provided or tested. |
| Migrations | **Implemented locally through 0004; production not applied** | `0004_agent_credentials` adds task-bound credentials. Production rehearsal and rollback/restore evidence are missing. |
| Backups and recovery | **Missing evidence** | No production backup target, retention, RPO/RTO, or restore drill exists. |
| Monitoring and logging | **Partial** | Health endpoint checks PostgreSQL only. No configured SMTP/runtime/reconciliation alerts or production log retention/redaction review. |
| API security | **Partially implemented** | Human and agent authentication are separate; runtime routes use the gateway. Agent API quotas, production ingress controls, and external penetration testing remain. |
| Automated browser regression | **Implemented; local suite run passed** | Node Playwright suite exercised landing, login/logout, workspace creation/selection, agent/policy setup, Security Lab, ALLOW/BLOCK/REVIEW, approval, and audit. Invitation verification still needs a dedicated test mail flow. |
| Production deployment | **Missing** | No hosting/database/mail provider, production credentials/domain, migration execution, deployment approval, or deployment has occurred. |

## Hosting, transport, and secrets

- [ ] Select production hosting plan and region; confirm service sleep/availability characteristics are suitable for an external beta. `render.yaml` currently uses a free web plan.
- [ ] Configure the custom domain, HTTPS, certificate renewal, exact `ALLOWED_ORIGINS`, and public `APP_BASE_URL`.
- [ ] Store `DATABASE_URL`, `MIGRATION_DATABASE_URL`, `RATE_LIMIT_HMAC_KEY`, `OWNER_BOOTSTRAP_TOKEN_HASH`, SMTP credentials, and any operational alert credentials in the hosting secret manager. Confirm no secrets in logs or source control.
- [ ] Generate and securely deliver the one-time owner bootstrap token; remove it from operator storage after initial bootstrap.
- [ ] Confirm cookies are Secure, HttpOnly where applicable, SameSite=Lax, and are only served over HTTPS.

## PostgreSQL and migrations

- [ ] Provision managed PostgreSQL with TLS, private networking/firewall rules, automated encrypted backups, PITR if available, and alerting.
- [ ] Create separate migration and runtime roles. The runtime role must be non-superuser, `NOBYPASSRLS`, not a table owner, and receive only required grants. Validate grants against the actual migrations and RLS policies.
- [ ] Apply Alembic through a release operation using `MIGRATION_DATABASE_URL`; confirm `alembic current` reports `0004_agent_credentials (head)`.
- [ ] Validate a runtime role cannot read another workspace by omitting workspace context and by supplying a different workspace ID. Run `tests/test_postgres_isolation.py` against the production-equivalent role configuration.
- [ ] Verify audit and policy-version immutability grants and review-request update/delete constraints.
- [ ] Document migration rollback limits and the recovery procedure; do not treat downgrade as data recovery.

## Email and onboarding

- [ ] Configure a real SMTP provider with STARTTLS and verified sender/domain records (SPF, DKIM, DMARC as appropriate).
- [ ] Verify invitation, email verification, and password reset delivery from the deployed HTTPS origin. Check expiry, single-use behavior, and that tokens are not logged.
- [ ] Test authorized owner bootstrap and remove its raw secret after use.

## Runtime security and agent integration

- [ ] Confirm arbitrary process execution remains disabled; do not advertise OS sandboxing.
- [ ] Confirm all agent runtime requests require a bearer credential bound to exactly one workspace, agent, and task, and use the shared execution gateway.
- [x] Confirm credentials are shown once, stored only as hashes, expire within 90 days, are task-scoped, and can be revoked by an authorized owner/admin (verified by PostgreSQL integration test).
- [ ] Define and rehearse manual credential rotation (issue replacement, configure agent, verify, revoke old credential); add overlap/replacement controls before wider beta use.
- [ ] Add per-credential and ingress rate limits for agent runtime requests and monitor denials.
- [ ] Confirm real SDK ALLOW, BLOCK, REVIEW, exact human approval/resubmission, credential revocation, stale policy, and cross-workspace tests pass on staging PostgreSQL.
- [ ] Decide how the SDK is distributed to beta developers. It currently installs from a Watchtower checkout; npm registry publication and package provenance/signing are not complete.
- [ ] Define the authorized developer mechanism for creating policies and issuing credentials. Do not provide an admin token or human browser session to an agent.

## Browser and observability

- [x] Run `node --test tests/e2e/browser-regression.test.mjs` against the disposable local service; outcome: 1 passed.
- [ ] Run the optional invitation registration browser test with a dedicated test mail sink/provider.
- [x] Test public landing, login/logout, workspace creation/selection, agent/task/policy setup, Security Lab, ALLOW/BLOCK/REVIEW, approval/resubmission, and audit visibility in browser automation.
- [ ] Confirm no visual stylesheet/design changes relative to the approved Developer Beta design.
- [ ] Configure alerts for API/database errors, SMTP failure, stale pending reviews, `DISPATCH_PENDING` attempts, uncertain outcomes, and repeated authentication failures.
- [ ] Assign and test an operator-controlled job for review expiry and pending-attempt reconciliation; verify it never retries or reports uncertain work as success.
- [ ] Ensure logs exclude authorization headers, bearer credentials, session cookies, invitation/reset URLs, and sensitive request content.

## Backup, recovery, and release gate

- [ ] Set backup retention and encryption; record owners and restore access controls.
- [ ] Define approved RPO/RTO and complete a restore drill into an isolated database. Record duration, row counts, migration state, and app verification.
- [ ] Run the complete PostgreSQL regression suite and browser suite using production-equivalent roles/configuration; attach exact output and commit SHA.
- [ ] Review `docs/developer-beta-readiness.md`, resolve every P0, assign remaining P1 work, and publish a dated security/release-readiness report.
- [ ] Obtain explicit release-owner approval before any deployment or invitation to external users.

## Current evidence and blockers

The local PostgreSQL suite verifies the application role and policy/runtime behavior, and the SDK backend integration has PostgreSQL coverage. The Node browser regression suite passed against a disposable local service; production provider selection, credentials, domain, SMTP, backup destination, restore drill, and release approval are not present. Invitation registration via a browser test still requires a dedicated test mail flow. `/healthz` only verifies a database query; SMTP health and operational scheduler health are not covered. No production deployment has been performed.
