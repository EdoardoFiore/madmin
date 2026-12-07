"""Playwright tests of the SPA served by an installed MADMIN (e2e.yml).

Every page collects uncaught errors, console errors and CSP violations: a
test fails if any appear (the strict CSP forbids inline scripts, a view
that breaks it shows up here).
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "e2e"))

from madmin_client import BASE, PASSWORD, USER, confirm_pending, login, request  # noqa: E402

IGNORED_CONSOLE = ("favicon",)


@pytest.fixture(scope="session")
def browser_context_args(browser_context_args):
    return {**browser_context_args, "ignore_https_errors": True,
            "viewport": {"width": 1400, "height": 1000}, "locale": "it-IT"}


@pytest.fixture
def errors(page):
    found = []
    page.on("pageerror", lambda e: found.append(f"pageerror: {e}"))

    def on_console(msg):
        if msg.type == "error" and not any(i in msg.text for i in IGNORED_CONSOLE):
            found.append(f"console: {msg.text}")
    page.on("console", on_console)
    return found


@pytest.fixture
def app(page, errors):
    """A logged-in page on the dashboard."""
    page.goto(BASE + "/login")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("#login-btn")
    page.wait_for_url(lambda u: "login" not in u, timeout=20000)
    page.wait_for_selector("#sidebar-menu a.nav-link[href='#dashboard']")
    return page


@pytest.fixture
def api_token():
    return login()


@pytest.fixture
def cleanup_objects(api_token):
    """Address objects whose name starts with 'ui-' are removed after the test."""
    yield
    status, objs = request("GET", "/api/firewall/addresses", token=api_token)
    for o in objs or []:
        if o["name"].startswith("ui-"):
            request("DELETE", f"/api/firewall/addresses/{o['id']}", token=api_token)


@pytest.fixture(autouse=True)
def _confirm_firewall_trial():
    """A firewall change to management access goes on trial (banner): confirmed
    after each test, so the next one starts from a confirmed firewall."""
    yield
    try:
        confirm_pending()
    except Exception:
        pass
