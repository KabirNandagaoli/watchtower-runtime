# Architecture

The existing frontend and FastAPI service use PostgreSQL-backed identity, workspace, agent, task, policy-version, and audit records. Runtime authorization now consumes the active immutable task policy version through a centralized authorization service and execution gateway. The legacy Policy Simulation Lab remains separate from runtime enforcement.

`ControlledRuntime` remains the real file-operation adapter. Each task has a distinct runtime directory, but this directory is not an operating-system sandbox. Process execution is disabled until a separately provisioned and tested sandbox exists.

## Phase 1 architecture decision (approved 2026-12-08)

### Decision

Phase 1 retains the existing FastAPI application and `ControlledRuntime`. It adds PostgreSQL persistence through SQLAlchemy 2.x and Alembic, with opaque, server-side, revocable browser sessions. The existing Developer Beta UI and visual design remain intact; only necessary authenticated and workspace states may be added using the same design system.

This is an intentional implementation choice. The Product Specification's mention of Next.js/TypeScript and Supabase Auth records a previously discussed stack, not a mandatory product requirement. Keeping FastAPI avoids rebuilding the existing application and runtime while preserving the product's task-specific runtime-authorization vision.

### Identity and authority boundaries

Human users, workspace memberships, agents, tasks, and agent credentials are separate identities and records. A human user's browser session does not authenticate an agent. Agent credentials are independently identifiable, hash-only at rest, expire within 90 days, are revocable, and are bound to a single workspace/agent/task. The initial TypeScript SDK uses bearer authentication and cannot call arbitrary process execution.

Policies are versioned, immutable once published, and associated with a workspace. A policy version must be linkable to the applicable agent and task context at evaluation time. Authorization records preserve the decision (`ALLOW`, `REVIEW`, or `BLOCK`), policy version and context used, reason, and correlation identity. This foundation must allow later human approval, permission-expansion requests, dynamic execution graphs, and independently authorized delegated-agent actions without treating inherited authority as implicit.

### Runtime and audit boundaries

The existing `ControlledRuntime` remains the real execution adapter. Human identity, workspace membership, agent identity, task authority, policy evaluation, and runtime execution remain distinct service responsibilities. Runtime integration must provide a boundary where current authority can be revalidated immediately before dispatch to `ControlledRuntime`; persisted policy versions and decision records must make that revalidation attributable and reproducible. Phase 1 does not implement permission expansion, approval execution, dynamic graphs, delegation, or a new runtime sandbox.

Audit records are persistent and attributable to the human/service actor, workspace, agent, task, policy version, and correlated execution attempt where applicable. They distinguish authorization decision from enforcement status and actual execution outcome, so a denial is not represented as an execution and an approval request is not represented as permission granted.

### Product compatibility

The Product Specification at `docs/WATCHTOWER_PRODUCT_SPECIFICATION.md` is the authoritative product vision. This decision and the Phase 1 Implementation Plan are complementary: the specification defines expected product behavior and non-negotiable execution-path enforcement; the plan defines the phased technical foundation. The API and service boundaries should remain usable by a future TypeScript SDK/tool gateway. Phase 1 establishes prerequisites and must not claim features it has not implemented.

### Phase 1 implementation status and boundaries

Phase 1 provides opaque revocable human sessions, invitation-bound verified-email registration, one-time protected owner bootstrap, workspace membership/roles, mandatory workspace-scoped application queries, PostgreSQL RLS, persistent agent/task/policy/policy-version/audit models, and workspace-scoped APIs. The existing Developer Beta layout and stylesheet remain unchanged; authentication and workspace selection are added to the existing page.

Runtime policies use a strict version 1 document with exact `read`/`write` operations, exact task-relative paths, and `ALLOW`, `REVIEW`, or `BLOCK` decisions. A request is allowed only when exactly one active policy is bound to that workspace, agent, and task, its current immutable version checksum is valid, the task is active and unexpired, and the task explicitly grants the operation and exact path. Missing, ambiguous, invalid, stale, expired, or revoked authority fails closed. New active policies for a task serialize through the task row; policy version changes serialize through the policy row.

All API runtime routes require explicit agent and task IDs and pass through `backend/execution_gateway.py`. Authorization is performed once to persist a decision and, for ALLOW, a `DISPATCH_PENDING` attempt before dispatch. The gateway then starts a new transaction, revalidates the current membership, workspace, agent, task, and policy version, and holds their row locks through the short synchronous local file operation and outcome commit. Policy version writers lock the policy row; agent, task, workspace, and membership revocation paths lock the corresponding rows. A concurrent change therefore commits before revalidation and denies dispatch, or waits until the already-authorized local file operation completes. No database lock is held over subprocess, network, or other long-running external work; those operations are not supported.

Files are opened relative to directory descriptors with `O_NOFOLLOW`; each parent component is opened as a directory without following symlinks. Writes use a random exclusive temporary file, `fsync`, and atomic rename within the already-open parent directory. Runtime paths are exact task-relative file paths. This resists symlink and path replacement attacks for mediated file operations but does not constrain a process that runs outside Watchtower.

Audit events are append-only and link authorization, execution attempt, review request, approval/rejection, and outcome with parent-event IDs, a shared correlation ID, and policy-version ID. The attempt is committed before dispatch. REVIEW state is held in a workspace-isolated `review_requests` row; its original request event and every human decision are immutable audit events.

Only workspace owners and administrators may approve or reject a request. Approval is a single-use grant bound to the exact workspace, agent, task, operation, target, content/command digest, and policy version. The request is re-evaluated while locking current task and policy records. A stale policy or changed request blocks. Approval does not mutate the standing policy or execute by itself; the agent must resubmit the exact request with its approval ID, and the runtime performs the normal immediate pre-dispatch revalidation before the human-facing UI offers an explicit run action. A rejected, expired, consumed, mismatched, or already-reserved approval cannot authorize execution.

The workspace owner/admin reconciliation endpoint appends a system-attributed `OUTCOME_UNKNOWN` event for stale `DISPATCH_PENDING` attempts with no linked outcome (default minimum age five minutes). It does not retry an operation or infer whether it ran. A deterministic outcome ID and conflict-safe insert make repeated reconciliation idempotent. If an outcome commit fails after a file operation, the durable attempt remains pending until reconciled. This is a manual operation; no background scheduler or external side-effect reconciliation exists.

Persistent approval/rejection and conservative pending-attempt reconciliation are implemented. Approval currently grants only the exact operation once and does not expand the standing policy. The task-scoped agent runtime endpoint is authenticated separately from human sessions and calls the same execution gateway; authorization and outcome records attribute the agent credential. The TypeScript SDK includes read/write operations and explicit REVIEW resubmission after human approval. Package registry distribution, permission expansion, delegated-agent authorization, dynamic execution graphs, and process isolation remain unimplemented.

The frontend consumes the existing `/api` URLs through an authenticated compatibility layer and workspace-scoped `/api/v1` APIs. Every tenant operation must establish both the authenticated human and selected workspace before querying tenant tables. The app database role must have `NOBYPASSRLS` and must not own tenant tables; migrations should use a separate migration role.
