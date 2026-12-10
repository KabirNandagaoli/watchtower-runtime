# Watchtower TypeScript SDK

This minimal Node.js SDK submits task-scoped `read` and `write` requests to Watchtower's authenticated agent runtime route. It does not expose shell/process execution or direct filesystem access. Every request is re-authorized against the current task and policy version by the existing execution gateway.

## Install from a Watchtower source checkout

Until the package is published to a registry, install the local package from the repository checkout:

```bash
npm install /path/to/watchtower-runtime/sdk
```

Node.js 18 or later is required. The package uses the built-in `fetch` implementation and has no runtime dependencies.

## Configure credentials

An authorized workspace owner/admin issues a credential for one agent and one task from the authenticated Watchtower API:

```http
POST /api/v1/workspaces/{workspace_id}/agents/{agent_id}/tasks/{task_id}/credentials
Content-Type: application/json
X-CSRF-Token: <human-session-csrf-token>
Cookie: <human-session-cookies>

{"name":"orders-worker","expires_in_days":30}
```

The response contains the `wt_agent_...` bearer token once. Store it in a secret manager or protected environment variable. Watchtower stores only its SHA-256 hash. Never put it in source control, browser code, URLs, or logs. The credential is independent of human sessions, bound to this workspace/agent/task, expires within 90 days, and can be revoked by an owner/admin through the matching `/credentials/{credential_id}/revoke` endpoint. Revocation is checked in the gateway immediately before dispatch.

Set `WATCHTOWER_BASE_URL`, `WATCHTOWER_WORKSPACE_ID`, `WATCHTOWER_AGENT_ID`, `WATCHTOWER_TASK_ID`, and `WATCHTOWER_AGENT_CREDENTIAL` in the agent's protected environment. Use HTTPS outside localhost.

## Use

```ts
import { WatchtowerClient } from "@watchtower/runtime";

const watchtower = new WatchtowerClient({
  baseUrl: process.env.WATCHTOWER_BASE_URL!,
  workspaceId: process.env.WATCHTOWER_WORKSPACE_ID!,
  agentId: process.env.WATCHTOWER_AGENT_ID!,
  taskId: process.env.WATCHTOWER_TASK_ID!,
  credential: process.env.WATCHTOWER_AGENT_CREDENTIAL!,
});

const result = await watchtower.write("reports/result.txt", "Authorized output");
if (result.decision === "ALLOW" && result.actual_result === "WRITTEN") {
  console.log("Write completed");
} else if (result.decision === "REVIEW") {
  // Stop this action. A human must approve the exact request in Watchtower.
  // After approval, explicitly resubmit the same content with approvalRequestId.
  console.log("Awaiting human review:", result.review_request_id);
} else {
  console.log("Blocked before execution:", result.reason);
}
```

`read(path)` and `write(path, content)` return the persisted decision and outcome. A `REVIEW` result is pending and did not execute. After an owner/admin approves it in Watchtower, an agent may explicitly resubmit the same operation and payload using `{ approvalRequestId: result.review_request_id }`. The server verifies the exact request digest, current policy version, task and credential again. Do not retry automatically after `WatchtowerError` with code `transport_uncertain`; check the attempt/audit record first.

## Example

First configure three exact workspace policy rules for this agent/task and ensure task authority permits write access to each path:

| Path | Decision |
| --- | --- |
| `sdk-allowed.txt` | `ALLOW` |
| `sdk-blocked.txt` | `BLOCK` |
| `sdk-review.txt` | `REVIEW` |

Copy the one-time-issued credential and its workspace/agent/task IDs into the protected `WATCHTOWER_*` environment variables. From the repository checkout, run:

```bash
node sdk/examples/quickstart.mjs
```

Expected response summary (the IDs and rule text are intentionally omitted):

```text
authorized: ALLOW / EXECUTED / WRITTEN
unauthorized: BLOCK / NOT_EXECUTED / no execution
review-required: REVIEW / PENDING_APPROVAL / no execution
review request: <persisted review request id>
No operation ran. A workspace owner/admin must approve before exact resubmission.
```

The example stops after REVIEW; it does not simulate approval. An owner/admin revokes the credential in a separate human-authenticated control-plane operation. Keep the owner's session and CSRF values in the operator environment only; never give them to the agent process:

```bash
curl --fail-with-body -X POST \
  "$WATCHTOWER_BASE_URL/api/v1/workspaces/$WATCHTOWER_WORKSPACE_ID/agents/$WATCHTOWER_AGENT_ID/tasks/$WATCHTOWER_TASK_ID/credentials/$WATCHTOWER_CREDENTIAL_ID/revoke" \
  -H "Cookie: watchtower_session=$WATCHTOWER_SESSION_COOKIE" \
  -H "X-CSRF-Token: $WATCHTOWER_CSRF_TOKEN"
```

Then, in the agent environment which has only the `wt_agent_...` credential, run:

```bash
node sdk/examples/revocation-check.mjs
```

It performs a real API write request and succeeds only when Watchtower rejects it with HTTP 401. Do not use a human session cookie as `WATCHTOWER_AGENT_CREDENTIAL`.

The TypeScript typed example is [`examples/quickstart.ts`](examples/quickstart.ts); the `.mjs` examples run with Node 18+ without a TS runner.

The SDK currently supports only the task-scoped file API. Human approval remains in the Watchtower web/API control plane. Package registry publication, richer framework adapters, streaming, and agent-side credential rotation remain future integration work.
