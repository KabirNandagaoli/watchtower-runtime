import { WatchtowerClient } from "../dist/index.js";

const client = new WatchtowerClient({
  baseUrl: required("WATCHTOWER_BASE_URL"), workspaceId: required("WATCHTOWER_WORKSPACE_ID"),
  agentId: required("WATCHTOWER_AGENT_ID"), taskId: required("WATCHTOWER_TASK_ID"),
  credential: required("WATCHTOWER_AGENT_CREDENTIAL"),
});

const allowed = await client.write("sdk-allowed.txt", "real task-scoped write");
console.log("authorized operation:", allowed.decision, allowed.enforcement_status, allowed.actual_result);

const blocked = await client.write("sdk-blocked.txt", "this rule must be BLOCK");
console.log("blocked operation:", blocked.decision, blocked.enforcement_status, blocked.reason);

const review = await client.write("sdk-review.txt", "this rule must be REVIEW");
console.log("review request:", review.decision, review.enforcement_status, review.review_request_id);
console.log("Execution stops here until a human approves; the example never self-approves.");

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable ${name}`);
  return value;
}
