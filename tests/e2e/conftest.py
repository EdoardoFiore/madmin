"""Shared for the e2e tests: a firewall change to management access made by
a test (INPUT, prerouting, address sets) is loaded on trial (commit-confirm,
2.12.0); it is confirmed after each test, so the next one starts from a
confirmed firewall. test_commit.py checks the trial itself."""
import pytest

from madmin_client import confirm_pending


@pytest.fixture(autouse=True)
def _confirm_firewall_trial():
    yield
    try:
        confirm_pending()
    except Exception:
        pass  # the test itself reports an unreachable panel
