Yes, bro. I remember the plan. And I want to bring us back to the original vision because Watchtower was supposed to be more than a dashboard that displays whether an AI agent is safe or unsafe.

**We wanted to build a runtime authorization layer that sits between an AI agent and the tools, files, APIs, databases, and systems it wants to interact with.**

Its job is to check whether every action the agent attempts is authorized for its current task, and prevent unauthorized actions from reaching execution.

Let me reconstruct the product as we had planned it.

# **1. What Watchtower was supposed to be**

# **WATCHTOWER**

Core product vision

**Task-specific runtime authorization for AI agents.**

An AI agent may technically have access to a resource, but that does not mean it has permission to use that resource for every task.

Watchtower evaluates the action against the agent's current task and authorized boundaries before execution.

For example, imagine a developer creates a Checkout Repair Agent.

The developer gives it this task:

*Fix checkout errors, update relevant checkout files, and run tests.*

The developer defines its authority:

| Action                         | Permission |
| ------------------------------ | ---------- |
| Read checkout files            | ALLOW      |
| Modify checkout files          | ALLOW      |
| Run approved tests             | ALLOW      |
| Read `.env` secrets            | BLOCK      |
| Access production database     | BLOCK      |
| Modify unrelated project files | BLOCK      |

The agent can technically attempt different actions, but Watchtower controls which ones it can actually execute.

# **2. How the product should work**

This was our intended product journey:

1. **Public Watchtower website**

   A developer visits the website, understands the product, and clicks Create AI Agent.
2. **Account creation and private workspace**

   The developer signs up or logs in. Their agents, tasks, policies, and activity belong to their own workspace.
3. **Create an AI agent**

   Give the agent a name, description, and connect it to the supported runtime integration.
4. **Define its task**

   Specify what the agent is supposed to accomplish.
5. **Define the authority boundary**

   Configure which resources and actions are allowed, blocked, or require human approval.
6. **Review and approve**

   The human reviews and confirms the authority policy. The agent cannot approve its own permissions.
7. **Connect to the runtime**

   The agent's tool actions pass through Watchtower before reaching the executor.
8. **Monitor decisions**

   Watchtower evaluates actions, enforces the decision, and records the result.

The important distinction: the website is public, but the actual workspace and its data are private. We specifically wanted users to see the landing page before being asked to sign up.

# **3. The most important part: how Watchtower behaves at runtime**

This is the heart of the entire product.

We planned three authorization outcomes.

**ALLOW**

Authorized

The action matches the current task and authority policy.

Watchtower allows the action to reach the executor. The action executes, and the decision is recorded.

**REVIEW**

Human approval required

The action needs additional authorization or is configured to require approval.

Watchtower pauses the action. An authorized human reviews the request and approves or rejects it. The agent cannot approve itself.

**BLOCK**

Unauthorized

The action violates the authority boundary.

Watchtower prevents the action from reaching execution. It records why the action was blocked.

One rule was particularly important:

**BLOCK must mean the action was actually prevented, not merely that the dashboard displayed a warning after the action happened.**

Likewise, REVIEW must pause execution, not silently let the agent continue.

# **4. The additional capabilities we wanted to add**

This is where the two LinkedIn questions became important. They exposed cases our original checkout demonstration did not cover.

## **A. Agents must not expand their own permissions**

Dmitrii raised this.

Suppose an agent has permission to edit checkout files but discovers it needs another file.

The intended behaviour:

1. Agent requests access to the additional file.
2. Watchtower checks the existing authority boundary.
3. The request is classified as REVIEW.
4. An authorized human reviews the request.
5. If approved, Watchtower updates the policy through an authorized process.
6. If rejected, the agent remains restricted.

Design principle

The agent can request more authority. It cannot grant itself more authority.

## **B. Dynamic execution graph changes**

Eray raised this.

Imagine an agent starts with a task involving three approved actions:

- Read checkout code.
- Modify checkout code.
- Run tests.

During execution, it decides to call another tool, access another resource, or delegate work to another agent.

We did not want Watchtower to automatically trust that new action just because it originated from an authorized agent.

The intended behaviour:

- Evaluate each new action independently.
- Check it against the current task and policy.
- Do not automatically inherit broader permissions.
- Block or request review if the action exceeds the boundary.
- Preserve the original authority restrictions when work is delegated or chained.

## **C. Authority must remain valid**

This was another important part of our earlier technical discussions.

Permission should not be treated as permanent simply because it was granted at the beginning of a task.

For example:

- A task is cancelled.
- An approval expires.
- A human revokes permission.
- The resource or task scope changes.

Watchtower should check current authority at the point of execution, rather than blindly relying on an old approval.

## **D. Audit and accountability**

Every meaningful action should have a record:

- Which agent requested it?
- Which task was it performing?
- What resource did it attempt to access?
- What operation did it request?
- What policy was evaluated?
- Was it ALLOW, REVIEW, or BLOCK?
- Why was that decision made?
- Did execution actually happen?

We wanted the audit log to show actual enforcement outcomes, not just attempted actions.

# **5. What we planned to build technically**

Our initial architecture was deliberately small.

**AI Agent**

Requests a tool or resource action

**Watchtower Runtime Authorization Engine**

Checks task, agent, resource, operation, policy and current authority

**ALLOW**

Execute

**REVIEW**

Pause

**BLOCK**

Prevent

**Executor and Audit Log**

Only authorized actions execute; decisions and outcomes are recorded.

We had discussed a relatively straightforward technology stack:

- Next.js and TypeScript for the application.
- PostgreSQL for product data.
- Supabase Auth for accounts.
- Server-side authorization checks and database row-level security for workspace isolation.
- A Watchtower runtime and a small TypeScript SDK/tool gateway.
- Existing Render deployment, subject to inspecting the actual codebase.

We deliberately wanted **one working integration first**, not ten integrations that don't reliably enforce anything.

# **6. What we wanted in the first MVP**

| Module                | What it should do                                      |
| --------------------- | ------------------------------------------------------ |
| Landing page          | Explain Watchtower and introduce the product           |
| Authentication        | Register, login and maintain accounts                  |
| Workspaces            | Keep each user's data private                          |
| Agent management      | Create and manage agents                               |
| Task management       | Define what each agent is doing                        |
| Authority policies    | Configure allowed, blocked and review-required actions |
| Runtime engine        | Evaluate and enforce actions                           |
| Human approval        | Approve or reject REVIEW requests                      |
| Audit logs            | Show decisions and execution outcomes                  |
| Developer integration | Connect one agent through the runtime                  |

We also explicitly decided that the initial Developer Beta should be free. No subscriptions, billing, Stripe, paid plans or monetization work. We wanted to prove the authorization system first.

# **7. What was already implemented versus what remained**

I want to be careful here because I don't want to tell you something is built when it was only planned.

Based on the earlier engineering reports you shared:

Previously reported as implemented

- An initial `ControlledRuntime`.
- Workspace-confined operations.
- Protection against path traversal and protected paths.
- Process allowlisting.
- Initial ALLOW and BLOCK enforcement.
- A reported suite of 12 passing tests.
- Initial API endpoints and a frontend dashboard.

Planned or needing further verification

- Complete public-to-private account onboarding.
- Reliable persistent agent, task and policy management.
- Production-quality tenant isolation.
- Genuine REVIEW workflow with human approval.
- Permission expansion requests.
- Dynamic execution graph and delegation enforcement.
- Revalidation of authority at execution time.
- Complete audit trail linking decisions to actual execution.
- A working, documented developer SDK integration.

The earlier beta also had some simulated frontend/security-lab behaviour. We needed to distinguish that from the actual runtime enforcement before presenting it as a real capability.

# **8. The actual definition of done**

This was the standard we wanted to hold Watchtower to:

A developer who has never used Watchtower should be able to:

1. Visit the website.
2. Create an account.
3. Create an AI agent.
4. Define a task.
5. Configure and approve its authority boundary.
6. Connect the agent to Watchtower.
7. Run a real workflow.
8. See an authorized action execute.
9. See an unauthorized action blocked before execution.
10. See a review-required action pause for approval.
11. Understand why each decision happened.
12. Inspect the audit record.
13. Log out and return later to find their own saved data.

And a second user must not be able to access or modify the first user's workspace.

That was the real product. Not just a dashboard with green and red indicators.

## **9. What I believe we should prioritize now**

I would keep the original vision, but organize development into this order:

| Priority | Build                                                         |
| -------- | ------------------------------------------------------------- |
| 1        | Verify and stabilize the existing runtime                     |
| 2        | Authentication, workspace isolation and persistence           |
| 3        | Agent, task and authority-policy management                   |
| 4        | Reliable ALLOW, BLOCK and REVIEW enforcement                  |
| 5        | Human approval and permission-expansion requests              |
| 6        | Per-action authorization for dynamic execution and delegation |
| 7        | Audit logs and developer SDK                                  |
| 8        | External developer beta testing                               |

**One architectural principle must remain non-negotiable:** Watchtower should sit on the execution path. If an action can bypass Watchtower and reach the underlying tool directly, the authorization layer cannot honestly claim to enforce that action.

And I would not add billing, enterprise governance, a large analytics dashboard, multiple integrations or autonomous permission granting yet.

**The one sentence I want us to keep returning to is:**

> Watchtower ensures that an AI agent can only perform actions that are authorized for its current task, and that authorization remains valid when the action actually executes.

That's the product we were trying to build. The two LinkedIn questions didn't change the vision; they helped us identify two important missing behaviours.

When you're ready to work in Codex, we should use this as the product specification and first ask Codex to inspect the existing repository against it—not rebuild everything from scratch.&#x20;