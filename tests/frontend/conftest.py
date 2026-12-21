"""Playwright tests of the SPA served by an installed MADMIN (e2e.yml).

Every page collects uncaught errors, console errors and CSP violations: a
test fails if any appear (the strict CSP forbids inline scripts, a view
that breaks it shows up here).
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "e2e"))

from madmin_client import BASE, confirm_pending, login, request  # noqa: E402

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
    # an API call refused as unauthenticated sends the SPA back to the login
    page.on("response", lambda r: found.append(f"http {r.status}: {r.url}") if r.status == 401 else None)
    return found


@pytest.fixture(scope="session")
def api_token():
    """One login for the whole run: nginx allows 10 logins a minute (burst
    10), fewer than a login per test."""
    return login()


@pytest.fixture
def app(page, errors, api_token):
    """A logged-in page on the dashboard (the token placed where login.js
    puts it; test_login_form covers the form itself)."""
    page.context.add_init_script(f"localStorage.setItem('madmin_token', {json.dumps(api_token)});")
    page.goto(BASE + "/#dashboard")
    page.wait_for_selector("#sidebar-menu a.nav-link[href='#dashboard']")
    return page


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
