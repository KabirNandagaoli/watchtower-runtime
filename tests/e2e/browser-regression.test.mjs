import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set for an isolated disposable Watchtower test environment`);
  return value;
};
const captureScreenshot = async (page, variable) => {
  const path = process.env[variable];
  if (path) await page.screenshot({ path, fullPage: true });
};

test("public, authentication, workspace, authorization, audit, credentials, and responsive navigation", async () => {
  const base = need("WATCHTOWER_E2E_BASE_URL").replace(/\/$/, "");
  const bootstrapToken = process.env.WATCHTOWER_E2E_BOOTSTRAP_TOKEN;
  const email = need("WATCHTOWER_E2E_OWNER_EMAIL");
  const password = need("WATCHTOWER_E2E_OWNER_PASSWORD");
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH || undefined });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  page.setDefaultTimeout(8000);
  const pageErrors = [];
  const consoleErrors = [];
  const failedRequests = [];
  page.on("pageerror", error => pageErrors.push(error.message));
  page.on("console", message => {
    // Invalid-login and post-revocation checks intentionally exercise HTTP 401.
    if (message.type() === "error" && !message.text().includes("status of 401")) consoleErrors.push(message.text());
  });
  page.on("requestfailed", request => failedRequests.push(`${request.method()} ${request.url()}: ${request.failure()?.errorText}`));
  try {
    await page.goto(base, { waitUntil: "networkidle" });
    await page.getByRole("heading", { name: /Autonomy without/ }).waitFor();
    assert.equal(await page.locator("#app-shell").isVisible(), false, "landing page is public");
    assert.equal(await page.locator("link[rel=stylesheet][href='/static/style.css']").count(), 1);
    assert.match(await page.locator("#public-page").innerText(), /ALLOW/);
    await captureScreenshot(page, "WATCHTOWER_E2E_SCREENSHOT_HOME");
    await page.locator(".marketing-header .brand").click();
    await page.getByRole("heading", { name: /Autonomy without/ }).waitFor();

    let bootBody = null;
    if (bootstrapToken) {
      const boot = await page.request.post(`${base}/api/v1/auth/bootstrap`, { data: {
        bootstrap_token: bootstrapToken, email, password, workspace_name: `Browser Beta ${Date.now()}`,
      } });
      assert.ok([201, 409].includes(boot.status()), await boot.text());
      bootBody = boot.status() === 201 ? await boot.json() : null;
    }
    await page.context().clearCookies();

    await page.getByRole("link", { name: "Sign in", exact: true }).first().click();
    await page.waitForFunction(() => location.hash === "#/signin" && !!document.querySelector("#wt-login"));
    await page.waitForTimeout(100);
    await page.locator("#wt-login input[name=email]").fill(email);
    await page.locator("#wt-login input[name=password]").fill("wrong-password");
    await page.locator("#wt-login button[type=submit]").click();
    await page.getByText("Sign in failed.").waitFor();
    assert.equal(await page.locator("#wt-login button").isDisabled(), false, "failed sign in recovers the submit control");
    await page.locator("#wt-login input[name=password]").fill(password);
    await page.locator("#wt-login button[type=submit]").click();
    await page.locator("#wt-workspace").waitFor();
    await page.getByRole("heading", { name: "Authority at a glance." }).waitFor();
    await captureScreenshot(page, "WATCHTOWER_E2E_SCREENSHOT_DASHBOARD");
    const originalWorkspace = await page.locator("#wt-workspace").inputValue();
    await page.locator(".app-nav [data-route=agents]").click();
    await page.getByRole("heading", { name: "Agents", exact: true }).waitFor();
    await page.goBack();
    await page.getByRole("heading", { name: "Authority at a glance." }).waitFor();
    await page.goForward();
    await page.getByRole("heading", { name: "Agents", exact: true }).waitFor();

    await page.locator(".app-nav [data-route=workspaces]").click();
    await page.getByRole("heading", { name: "Workspaces", exact: true }).waitFor();
    await page.getByRole("button", { name: /Create workspace/ }).click();
    await page.locator("#workspace-dialog").getByRole("button", { name: "Cancel" }).click();
    await page.locator("#workspace-dialog").waitFor({ state: "hidden" });
    await page.getByRole("button", { name: /Create workspace/ }).click();
    await page.locator("#workspace-form input[name=name]").fill(`Secondary ${Date.now()}`);
    await page.locator("#workspace-form button[type=submit]").click();
    await page.locator("#workspace-dialog").waitFor({ state: "hidden" });
    await page.getByRole("heading", { name: "Workspaces", exact: true }).waitFor();
    const createdWorkspace = await page.locator("#wt-workspace").inputValue();
    assert.notEqual(createdWorkspace, originalWorkspace, "the newly created workspace becomes selected");
    await page.locator("#wt-workspace").selectOption(originalWorkspace);
    await page.waitForFunction(id => window.watchtower.state.workspaceId === id, originalWorkspace);
    await page.locator("#wt-workspace").selectOption(createdWorkspace);
    await page.waitForFunction(id => window.watchtower.state.workspaceId === id, createdWorkspace);

    await page.locator(".app-nav [data-route=agents]").click();
    await page.getByRole("heading", { name: "Agents", exact: true }).waitFor();
    await page.getByRole("button", { name: /Create agent/ }).click();
    const agentForm = page.locator("#agent-form");
    await agentForm.locator("input[name=name]").fill("Browser Agent");
    await agentForm.locator("input[name=purpose]").fill("Exercise actual task scoped runtime decisions");
    await agentForm.locator("textarea[name=task]").fill("Write authorized files and request review for a separate file");
    await agentForm.locator("input[name=allowed_paths]").fill("allowed.txt, review.txt");
    await agentForm.locator("input[name=permissions]").fill("workspace:read, workspace:write");
    await agentForm.getByRole("button", { name: "Create agent and task" }).click();
    await page.getByRole("heading", { name: "Browser Agent", exact: true }).waitFor();
    await captureScreenshot(page, "WATCHTOWER_E2E_SCREENSHOT_AGENTS");

    await page.locator(".app-nav [data-route=tasks]").click();
    await page.getByRole("heading", { name: "Tasks", exact: true }).waitFor();
    await page.getByRole("cell", { name: "Browser Agent", exact: true }).waitFor();
    const taskForm = page.locator("#task-form");
    await taskForm.locator("input[name=name]").fill("Browser secondary task");
    await taskForm.locator("textarea[name=description]").fill("Verify independent task creation and scope");
    await taskForm.locator("input[name=permissions]").fill("workspace:read");
    await taskForm.locator("input[name=allowed_paths]").fill("readme.md");
    await taskForm.locator("button[type=submit]").click();
    await page.getByRole("cell", { name: /Browser secondary task/ }).waitFor();

    await page.locator(".app-nav [data-route=policies]").click();
    const policy = page.locator("#policy-form");
    await policy.locator("select[name=operation]").selectOption("write");
    assert.equal(await policy.locator("select[name=operation]").inputValue(), "write");
    await policy.locator("input[name=path]").fill("allowed.txt");
    await policy.locator("select[name=decision]").selectOption("ALLOW");
    await policy.locator("button[type=submit]").click();
    await page.locator(".policy-card").filter({ hasText: "Browser Agent" }).waitFor();
    await page.locator(".policy-card summary").first().click();
    await policy.locator("select[name=operation]").selectOption("write");
    await policy.locator("input[name=path]").fill("review.txt");
    await policy.locator("select[name=decision]").selectOption("REVIEW");
    await policy.locator("button[type=submit]").click();
    await page.locator(".policy-card").filter({ hasText: "Browser Agent" }).waitFor();
    await page.locator(".policy-card summary").first().click();
    await captureScreenshot(page, "WATCHTOWER_E2E_SCREENSHOT_POLICIES");

    await page.locator(".app-nav [data-route=lab]").click();
    await page.getByRole("heading", { name: "Security Lab" }).waitFor();
    const lab = page.locator("#runtime-form");
    await lab.locator("select[name=operation]").selectOption("write");
    await lab.locator("input[name=target]").fill("allowed.txt");
    await lab.locator("textarea[name=content]").fill("browser authorized write");
    await lab.locator("button[type=submit]").click();
    await page.locator("#runtime-result h3").getByText("ALLOW").waitFor();
    assert.match(await page.locator("#runtime-result").innerText(), /WRITTEN|SUCCESS/i);
    await lab.locator("input[name=target]").fill("outside.txt");
    await lab.locator("textarea[name=content]").fill("must not execute");
    await lab.locator("button[type=submit]").click();
    await page.locator("#runtime-result h3").getByText("BLOCK").waitFor();
    assert.match(await page.locator("#runtime-result").innerText(), /NOT_EXECUTED|No operation executed/i);
    await lab.locator("input[name=target]").fill("review.txt");
    await lab.locator("textarea[name=content]").fill("human must approve");
    await lab.locator("button[type=submit]").click();
    await page.locator("#runtime-result h3").getByText("REVIEW").waitFor();
    assert.match(await page.locator("#runtime-result").innerText(), /pending/i);
    await captureScreenshot(page, "WATCHTOWER_E2E_SCREENSHOT_LAB");

    await page.locator(".app-nav [data-route=approvals]").click();
    const review = page.locator(".review-card").filter({ hasText: "review.txt" });
    await review.waitFor();
    await review.getByRole("button", { name: "Approve exact request" }).click();
    await page.locator("#confirm-dialog").getByRole("button", { name: "Resubmit exact request" }).click();
    await page.locator("#runtime-result h3").getByText("ALLOW").waitFor();

    await page.locator(".app-nav [data-route=audit]").click();
    await page.getByRole("heading", { name: "Audit logs" }).waitFor();
    await page.locator("#audit-search").fill("allowed.txt");
    assert.ok(Number(await page.locator("#audit-visible-count").innerText()) > 0);

    await page.locator(".app-nav [data-route=credentials]").click();
    await page.locator("#issue-credential").click();
    const credentialLabel = `browser-e2e-${Date.now()}`;
    await page.locator("#credential-name-form input[name=name]").fill(credentialLabel);
    await page.locator("#credential-name-form button[type=submit]").click();
    await page.locator("#credential-once").waitFor();
    const rawCredential = await page.locator("#credential-once").innerText();
    assert.match(rawCredential, /^wt_agent_/);
    const context = await page.locator("#credential-context").inputValue();
    const [agentId, taskId] = context.split("|");
    const workspaceId = await page.locator("#wt-workspace").inputValue();
    const agentEndpoint = `${base}/api/v1/workspaces/${workspaceId}/agent-runtime/agents/${agentId}/tasks/${taskId}/actions`;
    const revokedRequest = await page.request.post(agentEndpoint, {
      headers: { Authorization: `Bearer ${rawCredential}` },
      data: { agent_id: agentId, task_id: taskId, operation: "write", target: "allowed.txt", content: "credential test" },
    });
    assert.equal(revokedRequest.status(), 200, await revokedRequest.text());
    await page.getByRole("button", { name: "Done" }).click();
    const confirmDialog = page.locator("#confirm-dialog");
    await page.locator(".app-nav [data-route=credentials]").click();
    await page.locator(".data-table tbody tr").filter({ hasText: credentialLabel }).getByRole("button", { name: "Revoke", exact: true }).click();
    await confirmDialog.getByRole("button", { name: "Revoke credential" }).click();
    await page.getByText("Credential revoked.").waitFor();
    const deniedAfterRevoke = await page.request.post(agentEndpoint, {
      headers: { Authorization: `Bearer ${rawCredential}` },
      data: { agent_id: agentId, task_id: taskId, operation: "write", target: "allowed.txt", content: "must fail after revocation" },
    });
    assert.equal(deniedAfterRevoke.status(), 401);
    assert.equal(await page.locator("#credential-once").innerText(), "", "closing the one-time credential dialog clears the secret");

    for (const [selector, title] of [[".app-nav [data-route=developers]", "Developer docs"], [".sidebar-bottom [data-route=settings]", "Settings"], [".app-nav [data-route=agents]", "Agents"], [".app-nav [data-route=workspaces]", "Workspaces"]]) {
      await page.locator(selector).click();
      await page.getByRole("heading", { name: title, exact: true }).waitFor();
    }
    await page.locator(".app-nav [data-route=agents]").click();
    const agentCard = page.locator(".agent-card").filter({ hasText: "Browser Agent" });
    await agentCard.getByRole("button", { name: "Disable" }).click();
    await page.locator("#confirm-dialog").getByRole("button", { name: "Disable agent" }).click();
    await page.locator(".agent-card").filter({ hasText: "disabled" }).waitFor();
    await page.locator(".app-brand").click();
    await page.getByRole("heading", { name: /Autonomy without/ }).waitFor();
    await page.goto(`${base}/#/app/overview`, { waitUntil: "networkidle" });
    await page.getByRole("heading", { name: "Authority at a glance." }).waitFor();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator("#app-menu-toggle").click();
    assert.equal(await page.locator("#app-sidebar").evaluate(el => el.classList.contains("is-open")), true);
    await page.locator("#app-backdrop").click();
    assert.equal(await page.locator("#app-sidebar").evaluate(el => el.classList.contains("is-open")), false);
    await page.locator("#profile-trigger").click();
    await page.locator("#signout").click();
    await page.getByRole("link", { name: "Sign in", exact: true }).waitFor();
    await page.locator(".marketing-header .brand").click();
    await page.getByRole("heading", { name: /Autonomy without/ }).waitFor();
    assert.deepEqual(pageErrors, [], `browser JavaScript errors: ${pageErrors.join("; ")}`);
    assert.deepEqual(consoleErrors, [], `browser console errors: ${consoleErrors.join("; ")}`);
    assert.deepEqual(failedRequests, [], `failed browser requests: ${failedRequests.join("; ")}`);
    process.stdout.write(`E2E completed; ${bootBody ? `created workspace ${bootBody.workspace.id}` : "used the isolated seeded owner"}; credential value withheld.\n`);
  } finally {
    await browser.close();
  }
});
