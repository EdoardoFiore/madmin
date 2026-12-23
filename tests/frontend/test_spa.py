"""SPA smoke and firewall editor flows (Tabler 1.8 Combobox, stacked modal, code block)."""
import re
import time

from madmin_client import BASE, PASSWORD, USER


def test_login_page_has_logo(page, errors):
    page.goto(BASE + "/login")
    page.wait_for_selector(".login-brand-logo")
    assert page.locator(".login-brand-logo").evaluate("img => img.complete && img.naturalWidth > 0")
    assert not errors, errors


def test_login_form(page, errors):
    """The only test that logs in through the form (the others reuse one token)."""
    page.goto(BASE + "/login")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("#login-btn")
    page.wait_for_url(lambda u: "login" not in u, timeout=20000)
    page.wait_for_selector("#sidebar-menu a.nav-link[href='#dashboard']")
    assert not errors, errors


def test_icon_fonts_load(app, errors):
    app.evaluate("document.fonts.ready.then(() => true)")
    loaded = app.evaluate(
        "[...document.fonts].filter(f => f.family.includes('tabler-icons') && f.status === 'loaded').length")
    assert loaded > 0
    assert not errors, errors


def test_every_menu_route(app, errors):
    # the menu comes from /api/ui/menu after the shell loads
    # (wait_for_function would need 'unsafe-eval', which the CSP refuses)
    app.wait_for_selector("#sidebar-menu a[href^='#firewall']")
    routes = app.eval_on_selector_all(
        "#sidebar-menu a[href^='#']",
        "links => [...new Set(links.map(a => a.getAttribute('href')).filter(h => h.length > 1))]")
    assert len(routes) >= 5, routes
    for route in routes:
        app.goto(BASE + "/" + route)
        app.wait_for_load_state("networkidle")
        time.sleep(0.3)
        assert not errors, f"{route}: {errors}"


def test_page_left_open_during_an_update(app, errors):
    """The next section comes from the new version: the whole page is loaded again."""
    app.goto(BASE + "/#network")
    app.wait_for_load_state("networkidle")
    app.evaluate("window.samepage = true")
    app.goto(BASE + "/#logs")
    app.wait_for_load_state("networkidle")
    assert app.evaluate("window.samepage") is True

    app.route("**/static/js/app.js", lambda r: r.fulfill(headers={"ETag": '"new"'}) if r.request.method == "HEAD"
              else r.continue_())
    with app.expect_navigation(wait_until="load"):
        app.evaluate("window.location.hash = '#users'")
    app.wait_for_selector("#btn-new")
    assert app.evaluate("window.samepage === undefined")
    assert not errors, errors


def test_modal_closed_while_appearing(app, errors):
    """Bootstrap alone ignores hide() during the fade in."""
    app.evaluate("""() => {
        const el = document.createElement('div');
        el.id = 'quick-modal';
        el.className = 'modal fade';
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content">x</div></div>';
        document.body.append(el);
        el.addEventListener('hidden.bs.modal', () => el.remove());
        const modal = new bootstrap.Modal(el);
        modal.show();
        modal.hide();
    }""")
    app.wait_for_selector("#quick-modal", state="detached", timeout=5000)
    assert app.locator(".modal-backdrop").count() == 0
    assert not errors, errors


def test_policy_object_created_from_editor(app, errors, cleanup_objects):
    app.goto(BASE + "/#firewall/standard")
    app.click("#btn-new-policy")
    src = ".fw-editor-oc.show .ed-addr-picker[data-field=source]"
    app.wait_for_selector(f"{src} .combobox-toggle")

    app.click(f"{src} .addr-picker-new")
    app.wait_for_selector("#oc-new-form", state="visible")
    app.fill("#oc-new-name", "ui-host")
    app.fill("#oc-new-value", "10.77.0.5")
    app.click("#oc-new-save")
    app.wait_for_selector("#oc-new-form", state="detached")

    # the editor is still open, the object selected in Source and listed in Destination
    assert app.is_visible(".fw-editor-oc.show")
    picked = app.eval_on_selector_all(f"{src} select option:checked", "os => os.map(o => o.textContent)")
    assert picked == ["ui-host"]
    dst = app.eval_on_selector_all(
        ".fw-editor-oc.show .ed-addr-picker[data-field=destination] select option",
        "os => os.map(o => o.textContent)")
    assert "ui-host" in dst
    assert not errors, errors


def test_fqdn_hint_shows_resolution(app, errors, api_token, cleanup_objects):
    from madmin_client import request
    status, _ = request("POST", "/api/firewall/addresses",
                        {"name": "ui-fqdn", "type": "fqdn", "value": "example.com"}, token=api_token)
    assert status in (200, 201)
    app.goto(BASE + "/#firewall/standard")
    app.click("#btn-new-policy")
    src = ".fw-editor-oc.show .ed-addr-picker[data-field=source]"
    app.click(f"{src} .combobox-toggle")
    hint = app.locator(f"{src} .dropdown-item:has-text('ui-fqdn') .dropdown-item-hint")
    assert "example.com →" in hint.text_content()
    assert not errors, errors


def test_advanced_preview_is_code_block(app, errors):
    app.goto(BASE + "/#firewall/advanced")
    app.click("#btn-add-rule")
    app.wait_for_selector("#rule-modal.show")
    block = app.locator("#rule-modal .code-block")
    assert block.locator(".code-block-copy").count() == 1
    assert "add rule inet madmin input" in app.text_content("#rule-preview")
    # objects only: no IP / CIDR mode for a new rule
    assert not app.is_visible("#rule-source-mode")
    assert not errors, errors


def test_advanced_only_managed_tables(app, errors):
    """2.7.0: filter (INPUT, FORWARD) and nat (PREROUTING, POSTROUTING) only."""
    app.goto(BASE + "/#firewall/advanced")
    app.wait_for_selector("#table-filter")
    tables = app.eval_on_selector_all("input[name='fw-table']", "els => els.map(e => e.value)")
    assert tables == ["filter", "nat"], tables
    app.click("#btn-add-rule")
    app.wait_for_selector("#rule-modal.show")
    chains = app.eval_on_selector_all("#rule-chain option", "els => els.map(e => e.value)")
    assert "OUTPUT" not in chains, chains
    assert not errors, errors


def test_commit_banner_confirm(app, errors, api_token):
    """2.12.0: an INPUT change goes on trial; the banner counts down on every
    page and Confirm keeps it."""
    from madmin_client import request
    status, rule = request("POST", "/api/firewall/rules", {
        "table_name": "filter", "chain": "INPUT", "action": "ACCEPT", "protocol": "tcp",
        "port": "9411", "comment": "ui-commit", "enabled": True,
    }, token=api_token)
    assert status in (200, 201), rule
    try:
        app.goto(BASE + "/#dashboard")
        app.wait_for_selector("#commit-banner .alert", timeout=20000)
        text = app.text_content("#commit-banner")
        assert re.search(r"\d+:\d\d", text), text
        app.click("#commit-confirm-btn")
        app.wait_for_selector("#commit-banner.d-none", state="attached", timeout=20000)
        status, state = request("GET", "/api/firewall/commit", token=api_token)
        assert status == 200 and not state["pending"], state
        status, rules = request("GET", "/api/firewall/rules?chain=INPUT", token=api_token)
        assert any(r.get("comment") == "ui-commit" for r in rules), rules
    finally:
        request("DELETE", f"/api/firewall/rules/{rule['id']}", token=api_token)
    assert not errors, errors


def test_versions_diff_is_nft(app, errors, api_token):
    """The versions panel shows a change as an nft line diff, not JSON."""
    from madmin_client import confirm_pending, request
    status, rule = request("POST", "/api/firewall/rules", {
        "table_name": "filter", "chain": "INPUT", "action": "ACCEPT", "protocol": "tcp",
        "port": "9412", "comment": "ui-diff", "enabled": True,
    }, token=api_token)
    assert status in (200, 201), rule
    confirm_pending()
    try:
        app.goto(BASE + "/#firewall/advanced")
        app.click("#fw-tools-menu")
        app.click("#fw-open-versions")
        app.wait_for_selector("#ver-list .ver-diff-btn")
        app.locator("#ver-list .ver-diff-btn").first.click()
        app.wait_for_selector(".fw-diff tr.add")
        added = app.text_content(".fw-diff")
        assert 'add rule inet madmin input tcp dport 9412 accept comment "ui-diff"' in added, added
        assert "@@ " in added and '"comment":' not in added
    finally:
        request("DELETE", f"/api/firewall/rules/{rule['id']}", token=api_token)
    assert not errors, errors


def test_advanced_actions_in_menus(app, errors):
    """Advanced keeps New rule and Edit visible; the rest is in the ⋮ menus."""
    app.goto(BASE + "/#firewall/advanced")
    app.wait_for_selector("#table-filter")
    assert app.is_visible("#btn-add-rule")
    for hidden in ("#btn-export", "#btn-import", "#btn-gw-access", "#fw-open-trace", "#fw-open-versions"):
        assert not app.is_visible(hidden), hidden
    app.click("#btn-rules-menu")
    assert app.is_visible("#btn-export") and app.is_visible("#btn-gw-access")
    app.keyboard.press("Escape")
    app.click("#fw-tools-menu")
    assert app.is_visible("#fw-open-trace") and app.is_visible("#fw-open-preview")
    app.keyboard.press("Escape")
    row = app.locator("tr.draggable-row").first
    if row.count():
        assert row.locator(".btn-edit").is_visible()
        assert not row.locator(".btn-delete").is_visible()
    assert not errors, errors


def test_slow_dashboard_does_not_cover_next_page(app, errors):
    """2.18.2: the dashboard still waiting for its widgets when the user
    moves on used to write itself over the next page."""
    held, seen = [], []
    app.on("request", lambda r: seen.append(r.url) if "/api/" in r.url else None)
    app.route(lambda url: "/api/modules/widgets" in url, lambda route: held.append(route))
    app.goto(BASE + "/?slow#dashboard")
    for _ in range(100):
        if held:
            break
        app.wait_for_timeout(100)
    assert held, f"the dashboard did not ask for its widgets: {seen}"
    # the dashboard is waiting for its widgets: move on, then let them arrive
    app.goto(BASE + "/?slow#firewall/advanced")
    app.wait_for_selector("#fw-hub")
    for route in held:
        route.continue_()
    app.wait_for_timeout(2000)
    assert app.is_visible("#fw-hub") and not app.locator("#dashboard-widgets").count()
    assert not errors, errors


def test_tracer_panel(app, errors):
    """2.18.0: Simula pacchetto runs madmind's evaluation (loopback here)."""
    app.goto(BASE + "/#firewall/advanced")
    app.click("#fw-tools-menu")
    app.click("#fw-open-trace")
    app.wait_for_selector("#tr-form")
    app.fill("#tr-src", "127.0.0.1")
    app.fill("#tr-dst", "127.0.0.1")
    app.fill("#tr-port", "5432")
    app.click("#tr-form button[type=submit]")
    app.wait_for_selector("#tr-result .alert", timeout=20000)
    assert app.is_visible("#tr-result .alert-success"), app.text_content("#tr-result")
    assert "ACCEPT" in app.text_content("#tr-result .alert")
    assert not errors, errors


def test_sessions_panel(app, errors):
    """2.15.0: the open connections, judged by madmind (the panel's own one
    among them, marked as the client's and without a close button)."""
    app.goto(BASE + "/#firewall/advanced")
    app.click("#fw-tools-menu")
    app.click("#fw-open-sessions")
    app.wait_for_selector("#ses-count:not(:empty)", timeout=20000)
    # the browser runs on the machine: its connections are local, hidden by default
    assert "127.0.0.1" not in app.text_content("#ses-rows")
    app.check("#ses-local")
    app.wait_for_selector("#ses-rows tr[data-idx]", timeout=20000)
    assert re.search(r"\d+", app.text_content("#ses-count"))
    badges = app.eval_on_selector_all("#ses-rows .badge", "els => els.map(e => e.textContent.trim())")
    assert badges, badges
    app.select_option("#ses-decision", "denied")
    app.fill("#ses-filter", "127.0.0.1")
    assert app.is_visible("#ses-count")
    assert not errors, errors
