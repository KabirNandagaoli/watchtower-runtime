export type RuntimeOperation = "read" | "write";
export type PolicyDecision = "ALLOW" | "REVIEW" | "BLOCK";
export interface RuntimeResult {
    id: string;
    attempt_id?: string;
    review_request_id?: string | null;
    authorization_event_id?: string;
    agent_id: string;
    task_id: string;
    action: RuntimeOperation;
    target: string;
    decision: PolicyDecision;
    policy_decision: PolicyDecision;
    enforcement_status: string;
    actual_result: string | null;
    reason: string;
    rule?: string;
    policy_version_id?: string | null;
    details?: {
        output?: string;
    };
}
export interface WatchtowerConfig {
    baseUrl: string;
    workspaceId: string;
    agentId: string;
    taskId: string;
    credential: string;
    timeoutMs?: number;
}
export declare class WatchtowerError extends Error {
    readonly status: number;
    readonly code: string;
    constructor(status: number, message: string, code?: string);
}
export declare class WatchtowerClient {
    #private;
    constructor(config: WatchtowerConfig);
    read(path: string, options?: {
        policyVersionId?: string;
    }): Promise<RuntimeResult>;
    write(path: string, content: string, options?: {
        policyVersionId?: string;
        approvalRequestId?: string;
    }): Promise<RuntimeResult>;
}
