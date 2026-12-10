import test from "node:test";
import assert from "node:assert/strict";
import { WatchtowerClient, WatchtowerError } from "../dist/index.js";

const config = { baseUrl: "https://watchtower.example", workspaceId: "ws-a", agentId: "agent-a",
  taskId: "task-a", credential: "wt_agent_secret" };

test("requires TLS outside localhost and requires a scoped credential", () => {
  assert.throws(() => new WatchtowerClient({ ...config, baseUrl: "http://watchtower.example" }), /HTTPS/);
  assert.throws(() => new WatchtowerClient({ ...config, baseUrl: "https://user:pass@watchtower.example/path" }), /origin/);
  assert.throws(() => new WatchtowerClient({ ...config, credential: "" }), /required/);
  const client = new WatchtowerClient({ ...config, baseUrl: "http://localhost:8000" });
  assert.equal(client.credential, undefined, "credential is held in a JavaScript private field");
  assert.equal(client.request, undefined, "call construction is not exposed as an SDK bypass");
});

test("sends task-scoped bearer requests and returns ALLOW, BLOCK, and REVIEW decisions", async () => {
  const client = new WatchtowerClient(config);
  const original = globalThis.fetch;
  const observed = [];
  const replies = [
    { decision: "ALLOW", enforcement_status: "EXECUTED", actual_result: "WRITTEN" },
    { decision: "BLOCK", enforcement_status: "NOT_EXECUTED", actual_result: null },
    { decision: "REVIEW", enforcement_status: "PENDING_APPROVAL", actual_result: null, review_request_id: "review-1" },
  ];
  globalThis.fetch = async (url, init) => {
    observed.push({ url: String(url), init });
    return new Response(JSON.stringify(replies.shift()), { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    const allowed = await client.write("ok.txt", "write");
    const blocked = await client.write("blocked.txt", "blocked");
    const review = await client.write("review.txt", "pause");
    assert.equal(allowed.decision, "ALLOW");
    assert.equal(blocked.enforcement_status, "NOT_EXECUTED");
    assert.equal(review.review_request_id, "review-1");
    assert.equal(observed.length, 3);
    const call = observed[0];
    assert.equal(call.init.headers.authorization, `Bearer ${config.credential}`);
    assert.equal(call.init.method, "POST");
    assert.equal(call.init.redirect, "error");
    assert.match(call.url, /workspaces\/ws-a\/agent-runtime\/agents\/agent-a\/tasks\/task-a\/actions$/);
    assert.equal(call.url.includes(config.credential), false);
    assert.equal(JSON.parse(call.init.body).task_id, config.taskId);
  } finally {
    globalThis.fetch = original;
  }
});

test("does not hide uncertain transport errors or retry them", async () => {
  const client = new WatchtowerClient(config);
  const original = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async () => { requests += 1; throw new Error("network disconnected"); };
  try {
    await assert.rejects(client.write("maybe.txt", "value"), (error) =>
      error instanceof WatchtowerError && error.code === "transport_uncertain");
    assert.equal(requests, 1);
  } finally {
    globalThis.fetch = original;
  }
});
