"""Optional browser regression suite for a disposable, production-like environment.

Set WATCHTOWER_E2E_BASE_URL and owner credentials. The invitation test additionally
requires a one-time invitation URL delivered to a dedicated test mailbox. Do not
point this suite at production: it creates workspaces, agents, and runtime files.
"""
from __future__ import annotations

import os
import pytest

playwright = pytest.importorskip("playwright.sync_api", reason="install requirements-browser.txt for browser E2E")
from playwright.sync_api import sync_playwright


def _required(name: str) -> str:
    value = os.getenv(name)
    if not value:
        pytest.skip(f"{name} is required for the disposable browser environment")
    return value


def _new_page():
    manager = sync_playwright().start()
    browser = manager.chromium.launch(headless=True)
    page = browser.new_page()
    return manager, browser, page


def test_public_landing_and_full_owner_runtime_workflow():
    base = _required("WATCHTOWER_E2E_BASE_URL").rstrip("/")
    email = _required("WATCHTOWER_E2E_OWNER_EMAIL")
    password = _required("WATCHTOWER_E2E_OWNER_PASSWORD")
    manager, browser, page = _new_page()
    try:
        page.goto(base, wait_until="networkidle")
        assert page.get_by_role("heading", name="Autonomy with clear boundaries.").is_visible()
        assert page.locator("nav").is_hidden()
        assert page.locator("link[rel=stylesheet][href='/static/style.css']").count() == 1

        page.get_by_role("button", name="Sign in").click()
        page.locator("#wt-login input[name=email]").fill(email)
        page.locator("#wt-login input[name=password]").fill(password)
        page.locator("#wt-login button").click()
        page.wait_for_selector("#wt-workspace-control")

        page.locator("#wt-workspace").select_option("__new_workspace")
        page.locator("#wt-workspace-form input[name=name]").fill("E2E " + os.urandom(4).hex())
        page.locator("#wt-workspace-form button").click()
        page.get_by_role("heading", name="No agents yet.").wait_for()

        page.locator("#new-agent").click()
        dialog = page.locator("#agent-dialog")
        dialog.locator("input[name=name]").fill("Browser Test Agent")
        dialog.locator("input[name=purpose]").fill("Exercise Watchtower runtime from a browser")
        dialog.locator("textarea[name=task]").fill("Only write task-scoped files")
        dialog.locator("input[name=allowed_paths]").fill("demo.txt, review.txt")
        dialog.locator("input[name=permissions]").fill("workspace:write")
        dialog.get_by_role("button", name="Create sandboxed agent").click()
        page.get_by_role("heading", name="Authority, made visible.").wait_for()

        page.locator("nav button[data-page='policies']").click()
        policy_form = page.locator("#wt-policy")
        policy_form.locator("select[name=operation]").select_option("write")
        policy_form.locator("input[name=path]").fill("demo.txt")
        policy_form.locator("select[name=decision]").select_option("ALLOW")
        policy_form.locator("button").click()
        page.get_by_text("Policy saved as an immutable version.").wait_for()
        policy_form = page.locator("#wt-policy")
        policy_form.locator("select[name=operation]").select_option("write")
        policy_form.locator("input[name=path]").fill("review.txt")
        policy_form.locator("select[name=decision]").select_option("REVIEW")
        policy_form.locator("button").click()
        page.get_by_text("Policy saved as an immutable version.").wait_for()

        page.locator("nav button[data-page='overview']").click()
        page.get_by_role("button", name="Safe workspace action").click()
        page.wait_for_function("document.querySelector('#result').textContent.includes('WRITTEN')")
        page.get_by_role("button", name="Unauthorized path action").click()
        page.wait_for_function("document.querySelector('#result').textContent.includes('BLOCK')")
        page.get_by_role("button", name="Request human review").click()
        page.wait_for_function("document.querySelector('#result').textContent.includes('PENDING_APPROVAL')")

        page.locator("nav button[data-page='approvals']").click()
        pending = page.locator("section.runtime").filter(has_text="review.txt")
        pending.get_by_role("button", name="Approve this exact request").click()
        page.locator("#wt-run-approved").click()
        page.wait_for_function("document.querySelector('#app').textContent.includes('WRITTEN')")
        page.locator("nav button[data-page='logs']").click()
        assert page.get_by_role("heading", name="Authorization history.").is_visible()
        assert page.get_by_text("review.txt").count() > 0

        page.get_by_role("button", name="Sign out").click()
        page.get_by_role("button", name="Sign in").wait_for()
        page.get_by_role("button", name="Sign in").click()
        page.locator("#wt-login input[name=email]").fill(email)
        page.locator("#wt-login input[name=password]").fill(password)
        page.locator("#wt-login button").click()
        page.wait_for_selector("#wt-workspace-control")
    finally:
        browser.close()
        manager.stop()


def test_invitation_registration_requires_verified_email():
    base = _required("WATCHTOWER_E2E_BASE_URL").rstrip("/")
    invite_url = _required("WATCHTOWER_E2E_INVITATION_URL")
    invite_email = _required("WATCHTOWER_E2E_INVITED_EMAIL")
    new_password = _required("WATCHTOWER_E2E_INVITED_PASSWORD")
    manager, browser, page = _new_page()
    try:
        page.goto(invite_url, wait_until="networkidle")
        page.locator("#wt-register input[name=email]").fill(invite_email)
        page.locator("#wt-register input[name=password]").fill(new_password)
        page.locator("#wt-register button").click()
        page.get_by_text("Check your email for the verification link.").wait_for()
        # The dedicated test mailbox operator supplies the one-time link out of band.
        verification_url = _required("WATCHTOWER_E2E_VERIFICATION_URL")
        page.goto(verification_url, wait_until="networkidle")
        page.wait_for_selector("#wt-workspace-control")
        page.get_by_role("button", name="Sign out").click()
        page.get_by_role("button", name="Sign in").wait_for()
    finally:
        browser.close()
        manager.stop()
