export class WatchtowerError extends Error {
    status;
    code;
    constructor(status, message, code = "watchtower_error") {
        super(message);
        this.status = status;
        this.code = code;
        this.name = "WatchtowerError";
    }
}
export class WatchtowerClient {
    #baseUrl;
    #workspaceId;
    #agentId;
    #taskId;
    #credential;
    #timeoutMs;
    constructor(config) {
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
    read(path, options = {}) {
        return this.#request("read", path, "", options);
    }
    write(path, content, options = {}) {
        return this.#request("write", path, content, options);
    }
    async #request(operation, target, content, options) {
        if (typeof target !== "string" || !target || target.length > 2000) {
            throw new TypeError("target must be a non-empty task-relative path of at most 2000 characters");
        }
        if (operation === "write" && (typeof content !== "string" || new TextEncoder().encode(content).length > 100000)) {
            throw new TypeError("content must be a string of at most 100000 UTF-8 bytes");
        }
        const endpoint = `${this.#baseUrl}/api/v1/workspaces/${encodeURIComponent(this.#workspaceId)}` +
            `/agent-runtime/agents/${encodeURIComponent(this.#agentId)}/tasks/${encodeURIComponent(this.#taskId)}/actions`;
        let response;
        try {
            response = await fetch(endpoint, {
                method: "POST",
                headers: { authorization: `Bearer ${this.#credential}`, "content-type": "application/json", accept: "application/json" },
                body: JSON.stringify({ agent_id: this.#agentId, task_id: this.#taskId, operation, target, content,
                    policy_version_id: options.policyVersionId, approval_request_id: options.approvalRequestId }),
                signal: AbortSignal.timeout(this.#timeoutMs),
                redirect: "error",
            });
        }
        catch {
            throw new WatchtowerError(0, "Watchtower request failed or timed out; inspect the execution attempt before retrying", "transport_uncertain");
        }
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            const detail = body && typeof body === "object" && "detail" in body && typeof body.detail === "string"
                ? body.detail : "Watchtower request failed";
            throw new WatchtowerError(response.status, detail, "http_error");
        }
        if (!body || typeof body !== "object" || !("decision" in body)
            || !["ALLOW", "BLOCK", "REVIEW"].includes(String(body.decision))) {
            throw new WatchtowerError(response.status, "Watchtower returned an invalid runtime response", "invalid_response");
        }
        return body;
    }
}
