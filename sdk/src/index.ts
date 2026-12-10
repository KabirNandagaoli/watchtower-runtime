export type RuntimeOperation = "read" | "write";
export type PolicyDecision = "ALLOW" | "REVIEW" | "BLOCK";
export interface RuntimeResult {
  id: string; attempt_id?: string; review_request_id?: string | null; authorization_event_id?: string;
  agent_id: string; task_id: string; action: RuntimeOperation; target: string;
  decision: PolicyDecision; policy_decision: PolicyDecision; enforcement_status: string;
  actual_result: string | null; reason: string; rule?: string; policy_version_id?: string | null;
  details?: { output?: string };
}
export interface WatchtowerConfig {
  baseUrl: string; workspaceId: string; agentId: string; taskId: string; credential: string; timeoutMs?: number;
}

export class WatchtowerError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, message: string, code = "watchtower_error") {
    super(message);
    this.status = status;
    this.code = code;
    this.name = "WatchtowerError";
  }
}

export class WatchtowerClient {
  readonly #baseUrl: string;
  readonly #workspaceId: string;
  readonly #agentId: string;
  readonly #taskId: string;
  readonly #credential: string;
  readonly #timeoutMs: number;

  constructor(config: WatchtowerConfig) {
    if (!config?.baseUrl || !config.workspaceId || !config.agentId || !config.taskId || !config.credential) {
      throw new TypeError("baseUrl, workspaceId, agentId, taskId, and credential are required");
    }
    const parsed = new URL(config.baseUrl);
    if (parsed.protocol !== "https:" && !["localhost", "127.0.0.1", "::1"].includes(parsed.hostname)) {
      throw new TypeError("Watchtower credentials may only be sent over HTTPS (HTTP is allowed for localhost)");
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== "/") {
      throw new TypeError("baseUrl must be an origin without credentials, path, query, or fragment");
    }
    this.#baseUrl = parsed.toString().replace(/\/$/, "");
    this.#workspaceId = config.workspaceId;
    this.#agentId = config.agentId;
    this.#taskId = config.taskId;
    this.#credential = config.credential;
    this.#timeoutMs = config.timeoutMs ?? 15000;
  }

  read(path: string, options: { policyVersionId?: string } = {}): Promise<RuntimeResult> {
    return this.#request("read", path, "", options);
  }

  write(path: string, content: string,
        options: { policyVersionId?: string; approvalRequestId?: string } = {}): Promise<RuntimeResult> {
    return this.#request("write", path, content, options);
  }

  async #request(operation: RuntimeOperation, target: string, content: string,
                        options: { policyVersionId?: string; approvalRequestId?: string }): Promise<RuntimeResult> {
    if (typeof target !== "string" || !target || target.length > 2000) {
      throw new TypeError("target must be a non-empty task-relative path of at most 2000 characters");
    }
    if (operation === "write" && (typeof content !== "string" || new TextEncoder().encode(content).length > 100000)) {
      throw new TypeError("content must be a string of at most 100000 UTF-8 bytes");
    }
    const endpoint = `${this.#baseUrl}/api/v1/workspaces/${encodeURIComponent(this.#workspaceId)}` +
      `/agent-runtime/agents/${encodeURIComponent(this.#agentId)}/tasks/${encodeURIComponent(this.#taskId)}/actions`;
    let response: Response;
    try {
      response = await fetch(endpoint, {
        method: "POST",
        headers: { authorization: `Bearer ${this.#credential}`, "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ agent_id: this.#agentId, task_id: this.#taskId, operation, target, content,
          policy_version_id: options.policyVersionId, approval_request_id: options.approvalRequestId }),
        signal: AbortSignal.timeout(this.#timeoutMs),
        redirect: "error",
      });
    } catch {
      throw new WatchtowerError(0, "Watchtower request failed or timed out; inspect the execution attempt before retrying",
        "transport_uncertain");
    }
    const body: unknown = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = body && typeof body === "object" && "detail" in body && typeof body.detail === "string"
        ? body.detail : "Watchtower request failed";
      throw new WatchtowerError(response.status, detail, "http_error");
    }
    if (!body || typeof body !== "object" || !("decision" in body)
        || !["ALLOW", "BLOCK", "REVIEW"].includes(String(body.decision))) {
      throw new WatchtowerError(response.status, "Watchtower returned an invalid runtime response", "invalid_response");
    }
    return body as RuntimeResult;
  }
}
