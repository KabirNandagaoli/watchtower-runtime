import { WatchtowerClient, WatchtowerError } from "../dist/index.js";

const client = new WatchtowerClient({
  baseUrl: required("WATCHTOWER_BASE_URL"), workspaceId: required("WATCHTOWER_WORKSPACE_ID"),
  agentId: required("WATCHTOWER_AGENT_ID"), taskId: required("WATCHTOWER_TASK_ID"),
  credential: required("WATCHTOWER_AGENT_CREDENTIAL"),
});

try {
  await client.write("sdk-allowed.txt", "this must fail after revocation");
  console.error("FAIL: the revoked credential was accepted");
  process.exitCode = 1;
} catch (error) {
  if (error instanceof WatchtowerError && error.status === 401) {
    console.log("revoked credential rejected: HTTP 401");
  } else {
    throw error;
  }
}

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable ${name}`);
  return value;
}
