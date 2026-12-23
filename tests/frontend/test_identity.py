"""Users: the people and directories tabs, and the picker when there is nothing to pick from."""
from madmin_client import BASE, request


def _remove(token, login):
    for a in request("GET", "/api/identity/accounts", token=token)[1] or []:
        if a["login"] == login and not a["provider_id"]:
            request("DELETE", f"/api/identity/accounts/{a['id']}", token=token)


def test_local_person(app, errors, api_token):
    _remove(api_token, "ui-person")
    try:
        app.goto(BASE + "/#users")
        app.click("#tab-people")
        app.click("[data-action=identityNewLocal]")
        app.fill("#person-login", "ui-person")
        app.fill("#person-name", "Ui <b>Person</b>")
        app.fill("#person-password", "Ui-Person-2026!")
        app.click("#person-modal button[type=submit]")
        app.wait_for_selector("#person-modal", state="detached")
        row = app.locator("#people-body tr", has_text="ui-person")
        row.wait_for()
        assert "Ui <b>Person</b>" in row.inner_text()

        row.locator("[data-action=identityTotp]").click()
        app.click("#totp-modal button[type=submit]")
        app.wait_for_selector("#totp-shown-modal.show #totp-secret")
        app.click("#totp-shown-modal button[type=submit]")
        app.wait_for_selector("#totp-shown-modal", state="detached")
        row.locator(".badge", has_text="2FA").wait_for()

        row.locator("[data-action=identityBlock]").click()
        app.locator("[id^=confirm-modal].show [id$=-confirm]").click()
        row.locator("[data-action=identityUnblock]").wait_for()
    finally:
        _remove(api_token, "ui-person")
    assert not errors, errors


def test_access_profiles_empty(app, errors):
    """No directory: the list is there, a new profile says what is missing."""
    app.goto(BASE + "/#users")
    app.click("#tab-access")
    app.wait_for_selector("#access-body .empty-state")
    app.click("[data-action=accessNew]")
    app.wait_for_selector(".toast")
    assert app.locator("#access-modal").count() == 0
    assert not errors, errors


def test_directory_form(app, errors):
    app.goto(BASE + "/#users")
    app.click("#tab-directories")
    app.click("[data-action=identityNewProvider]")
    app.wait_for_selector("#provider-modal.show")
    assert app.locator("#pv-discover").is_visible() and app.locator("#pv-test").is_visible()
    assert not errors, errors
