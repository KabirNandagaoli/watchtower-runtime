import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must point at a disposable, seeded Watchtower test environment`);
  return value;
};

test("public landing, authentication, workspaces, agents, policy, lab, runtime, and audit", async () => {
  const base = need("WATCHTOWER_E2E_BASE_URL").replace(/\/$/, "");
  const email = need("WATCHTOWER_E2E_OWNER_EMAIL");
  const password = need("WATCHTOWER_E2E_OWNER_PASSWORD");
  const initialWorkspace = need("WATCHTOWER_E2E_INITIAL_WORKSPACE_ID");
  const browser = await chromium.launch({ headless: true,
    executablePath: process.env.CHROME_PATH || undefined });
  const page = await browser.newPage();
  if (initialWorkspace) {
    await page.addInitScript(id => localStorage.setItem("watchtower-workspace", id), initialWorkspace);
  }
  page.on("pageerror", error => process.stdout.write(`page error: ${error.message}\n`));
  try {
    await page.goto(base, { waitUntil: "networkidle" });
    await page.getByRole("heading", { name: "Autonomy with clear boundaries." }).waitFor();
    assert.equal(await page.locator("nav").isVisible(), false, "public landing is unauthenticated");
    assert.equal(await page.locator("link[rel=stylesheet][href='/static/style.css']").count(), 1);

    await page.getByRole("button", { name: "Sign in" }).click();
    await page.locator("#wt-login input[name=email]").fill(email);
    await page.locator("#wt-login input[name=password]").fill(password);
    await page.locator("#wt-login button").click();
    await page.locator("#wt-workspace-control").waitFor();

    const initialWorkspace = await page.locator("#wt-workspace").inputValue();
    await page.locator("#wt-workspace").selectOption("__new_workspace");
    await page.locator("#wt-workspace-form input[name=name]").fill(`E2E ${Date.now()}`);
    await page.locator("#wt-workspace-form button").click();
    await page.getByRole("heading", { name: "No agents yet." }).waitFor();
    const newWorkspace = await page.locator("#wt-workspace").inputValue();
    assert.ok(newWorkspace, "new workspace is selected after creation");
    await page.locator("#wt-workspace").selectOption(initialWorkspace);
    await page.getByRole("heading", { name: "No agents yet." }).waitFor();
    await page.locator("#wt-workspace").selectOption(newWorkspace);
    await page.getByRole("heading", { name: "No agents yet." }).waitFor();

    await page.locator("#new-agent").click();
    const dialog = page.locator("#agent-dialog");
    await dialog.locator("input[name=name]").fill("Browser Regression Agent");
    await dialog.locator("input[name=purpose]").fill("Exercise the guarded runtime");
    await dialog.locator("textarea[name=task]").fill("Write only the configured files");
    await dialog.locator("input[name=allowed_paths]").fill("demo.txt, review.txt");
    await dialog.locator("input[name=permissions]").fill("workspace:write");
    await dialog.getByRole("button", { name: "Create sandboxed agent" }).click();
    await page.getByRole("heading", { name: "Authority, made visible." }).waitFor();
    await page.locator("nav button[data-page=agents]").click();
    await page.getByText("Browser Regression Agent").waitFor();

    await page.locator("nav button[data-page=policies]").click();
    const policy = page.locator("#wt-policy");
    await policy.locator("select[name=operation]").selectOption("write");
    await policy.locator("input[name=path]").fill("demo.txt");
    await policy.locator("select[name=decision]").selectOption("ALLOW");
    let policyResponse = page.waitForResponse(response => response.request().method() === "POST" && response.url().includes("/policies"));
    await policy.locator("button").click();
    assert.equal((await policyResponse).status(), 201);
    await page.getByText(/v1 · 1 rules/).waitFor();
    const reviewPolicy = page.locator("#wt-policy");
    await reviewPolicy.locator("select[name=operation]").selectOption("write");
    await reviewPolicy.locator("input[name=path]").fill("review.txt");
    await reviewPolicy.locator("select[name=decision]").selectOption("REVIEW");
    policyResponse = page.waitForResponse(response => response.request().method() === "POST" && response.url().includes("/policies"));
    await reviewPolicy.locator("button").click();
    assert.equal((await policyResponse).status(), 201);
    await page.getByText(/v2 · 2 rules/).waitFor();
    assert.ok(await page.locator("#wt-policy").count());

    await page.locator("nav button[data-page=lab]").click();
    await page.getByRole("heading", { name: "Test the policy, not the host." }).waitFor();
    assert.ok(await page.getByText("These scenarios exercise the policy engine in-memory.").isVisible());
    await page.locator("nav button[data-page=overview]").click();

    await page.getByRole("button", { name: "Safe workspace action" }).click();
    await page.waitForFunction(() => document.querySelector("#result")?.textContent.includes("WRITTEN"));
    await page.getByRole("button", { name: "Unauthorized path action" }).click();
    await page.waitForFunction(() => document.querySelector("#result")?.textContent.includes("BLOCK"));
    await page.getByRole("button", { name: "Request human review" }).click();
    await page.waitForFunction(() => document.querySelector("#result")?.textContent.includes("PENDING_APPROVAL"));

    await page.locator("nav button[data-page=approvals]").click();
    const pending = page.locator("section.runtime").filter({ hasText: "review.txt" });
    await pending.getByRole("button", { name: "Approve this exact request" }).click();
    await page.locator("#wt-run-approved").click();
    await page.waitForFunction(() => document.querySelector("#app")?.textContent.includes("WRITTEN"));
    await page.locator("nav button[data-page=logs]").click();
    await page.getByRole("heading", { name: "Authorization history." }).waitFor();
    assert.ok(await page.getByText("review.txt").count());

    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("button", { name: "Sign in" }).waitFor();
    await page.evaluate(id => localStorage.setItem("watchtower-workspace", id), newWorkspace);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.locator("#wt-login input[name=email]").fill(email);
    await page.locator("#wt-login input[name=password]").fill(password);
    await page.locator("#wt-login button").click();
    await page.locator("#wt-workspace-control").waitFor();
  } finally {
    await browser.close();
  }
});

