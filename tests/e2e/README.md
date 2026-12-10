# Browser regression suite

The Node Playwright suite exercises the real Watchtower UI against an isolated local PostgreSQL-backed service. It covers public logo and sign-in routes, invalid and successful authentication, dashboard data, browser history, workspace create/cancel/switch, agent and task creation, immutable policy versions, live gateway ALLOW/BLOCK/REVIEW results, human approval and exact resubmission, audit search, credential issuance and revocation, logout, and the mobile navigation drawer.

Use a disposable PostgreSQL clone and a seeded owner account. The complete backend test suite creates `phase1-owner@example.com` / `owner-password-long-enough` in its configured test database. Never point this suite at production or a database containing user data. The browser test creates workspaces, agents, tasks, policies, credentials, audit rows, and runtime files.

```bash
export WATCHTOWER_E2E_BASE_URL=http://127.0.0.1:8001
export WATCHTOWER_E2E_OWNER_EMAIL=phase1-owner@example.com
export WATCHTOWER_E2E_OWNER_PASSWORD='owner-password-long-enough'
# Optional if the disposable database has not yet completed owner bootstrap:
export WATCHTOWER_E2E_BOOTSTRAP_TOKEN='private-local-test-token'
export CHROME_PATH='/path/to/chromium'
export WATCHTOWER_E2E_SCREENSHOT_HOME=/tmp/watchtower-home.png
export WATCHTOWER_E2E_SCREENSHOT_DASHBOARD=/tmp/watchtower-dashboard.png
export WATCHTOWER_E2E_SCREENSHOT_AGENTS=/tmp/watchtower-agents.png
export WATCHTOWER_E2E_SCREENSHOT_POLICIES=/tmp/watchtower-policies.png
export WATCHTOWER_E2E_SCREENSHOT_LAB=/tmp/watchtower-security-lab.png
NODE_PATH=/path/to/playwright/node_modules node --test tests/e2e/browser-regression.test.mjs
```

The optional bootstrap token must match the hash configured on the isolated test service. Once bootstrap has been completed, it returns the expected conflict and the test proceeds to sign in. Keep test credentials in a private environment, never source control or CI logs. Invitation registration via SMTP is covered separately and still needs a dedicated test-mail browser flow.
