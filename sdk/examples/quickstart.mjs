import { WatchtowerClient } from "../dist/index.js";

const client = new WatchtowerClient({
  baseUrl: required("WATCHTOWER_BASE_URL"), workspaceId: required("WATCHTOWER_WORKSPACE_ID"),
  agentId: required("WATCHTOWER_AGENT_ID"), taskId: required("WATCHTOWER_TASK_ID"),
  credential: required("WATCHTOWER_AGENT_CREDENTIAL"),
});

for (const [label, path, content] of [
  ["authorized", "sdk-allowed.txt", "allowed by current task policy"],
  ["unauthorized", "sdk-blocked.txt", "blocked by current task policy"],
  ["review-required", "sdk-review.txt", "pause for a human decision"],
]) {
  const result = await client.write(path, content);
  console.log(`${label}: ${result.decision} / ${result.enforcement_status} / ${result.actual_result ?? "no execution"}`);
  if (result.decision === "REVIEW") {
    console.log(`review request: ${result.review_request_id}`);
    console.log("No operation ran. A workspace owner/admin must approve before exact resubmission.");
  }
}

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable ${name}`);
  return value;
}
