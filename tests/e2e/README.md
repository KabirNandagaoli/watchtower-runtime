# Browser regression suite

The Node Playwright suite covers public landing/authentication, dashboard rendering, workspace create/select, agent creation, policy versions, Security Lab navigation, ALLOW/BLOCK/REVIEW runtime paths, human approval/resubmission, activity logs, logout and return login.

Run only against a disposable local/staging-like instance and account. The test creates a workspace, agent, task, policies, and runtime files.

```bash
npm ci --prefix tests/e2e
npm --prefix tests/e2e exec -- playwright install chromium
WATCHTOWER_E2E_BASE_URL=http://127.0.0.1:8000 \
WATCHTOWER_E2E_OWNER_EMAIL=beta-test-owner@example.com \
WATCHTOWER_E2E_OWNER_PASSWORD='provided-through-a-private-test-environment' \
WATCHTOWER_E2E_INITIAL_WORKSPACE_ID='<seeded-test-workspace-id>' \
node --test tests/e2e/browser-regression.test.mjs
```

`WATCHTOWER_E2E_INITIAL_WORKSPACE_ID` must be an active workspace the test owner can select; Playwright seeds it into browser local storage before authentication. The browser flow then creates and switches to another workspace. Keep test credentials in a private test environment, never source control or CI logs. The suite does not use or require production credentials.

An optional Python invitation-registration test remains in `test_beta_browser.py`; it requires `requirements-browser.txt`, Chromium, and a dedicated test mailbox with one-time invitation and verification URLs. It is not part of the Node suite and must not be represented as run unless those inputs are configured.
