"""Regression tests for default-route-driven WAN and Gateway Access behavior."""

import pytest

from madmin_client import BASE


@pytest.fixture(autouse=True)
def _confirm_firewall_trial():
    """These tests are read-only and must not confirm firewall changes."""
    yield


def _stub_network_apis(page, interfaces, wan_protection=True):
    page.route("**/api/network/interfaces", lambda route: route.fulfill(
        status=200, json={"interfaces": interfaces}))
    page.route("**/api/provisioning/managed-lan", lambda route: route.fulfill(
        status=200, json={"enabled": False, "interface": None, "locked_interfaces": []}))
    page.route("**/api/settings/system", lambda route: route.fulfill(
        status=200, json={"wan_protection_enabled": wan_protection}))


def _interface(name, ipv4: str | None = "192.0.2.10/24", default_route=False):
    return {"name": name, "ipv4": ipv4, "default_route": default_route,
            "is_up": True, "netplan": {}, "bytes_recv": 0, "bytes_sent": 0,
            "packets_recv": 0, "packets_sent": 0}


def test_non_eth0_default_route_is_labeled_and_protected(app, errors):
    _stub_network_apis(app, [_interface("ens3", ipv4="198.51.100.10/24", default_route=True)])
    app.goto(BASE + "/#network")
    card = app.locator("#interfaces-container .card").filter(has_text="ens3")
    app.wait_for_selector("#interfaces-container .card")

    assert card.locator(".badge", has_text="WAN").count() == 1
    assert card.locator("[data-configure-iface]").count() == 0
    assert card.locator(".iface-row .badge.bg-secondary-lt").count() == 1
    assert not errors, errors


def test_eth0_without_default_route_is_configurable(app, errors):
    _stub_network_apis(app, [_interface("eth0", ipv4="192.0.2.10/24", default_route=False)])
    app.goto(BASE + "/#network")
    card = app.locator("#interfaces-container .card").filter(has_text="eth0")
    app.wait_for_selector("#interfaces-container .card")

    assert card.locator(".badge", has_text="WAN").count() == 0
    assert card.locator('[data-configure-iface="eth0"]').count() == 1
    assert not errors, errors


def _open_gateway_matrix(app, interfaces):
    app.route("**/api/network/interfaces", lambda route: route.fulfill(
        status=200, json={"interfaces": interfaces}))

    def stub_gateway_exceptions(route):
        if "chain=GW_EXCEPTIONS" in route.request.url:
            route.fulfill(status=200, json=[])
        else:
            route.continue_()

    app.route("**/api/firewall/rules*", stub_gateway_exceptions)
    app.goto(BASE + "/#firewall/advanced")
    app.click("#btn-rules-menu")
    app.click("#btn-gw-access")
    app.wait_for_selector("#gw-matrix-content .gw-badge, #gw-matrix-content .empty-title")


def test_gateway_access_excludes_only_marked_default_route(app, errors):
    _open_gateway_matrix(app, [
        _interface("ens3", ipv4="198.51.100.10/24", default_route=True),
        _interface("eth0", ipv4="192.0.2.10/24", default_route=False),
        _interface("enp2s0", ipv4="203.0.113.10/24"),
        _interface("wg0", ipv4="10.77.0.1/24"),
        _interface("enp3s0", ipv4=None),
    ])

    sources = app.eval_on_selector_all(
        "#gw-matrix-content tbody tr strong", "els => els.map(el => el.textContent.trim())")
    assert sources == ["eth0", "enp2s0"], sources
    assert app.locator('.gw-badge[data-src="eth0"][data-dst="203.0.113.10/24"]').count() == 1
    assert not errors, errors


def test_gateway_access_without_default_route_keeps_all_eligible_candidates(app, errors):
    _open_gateway_matrix(app, [
        _interface("eth0", ipv4="192.0.2.10/24", default_route=False),
        _interface("enp2s0", ipv4="203.0.113.10/24"),
        _interface("br-lan", ipv4="198.51.100.20/24"),
        _interface("enp3s0", ipv4=None),
    ])

    sources = app.eval_on_selector_all(
        "#gw-matrix-content tbody tr strong", "els => els.map(el => el.textContent.trim())")
    assert sources == ["eth0", "enp2s0"], sources
    assert not errors, errors


def test_gateway_access_warns_when_only_one_lan_candidate_remains(app, errors):
    _open_gateway_matrix(app, [
        _interface("ens3", ipv4="198.51.100.10/24", default_route=True),
        _interface("enp2s0", ipv4="203.0.113.10/24"),
        _interface("wg0", ipv4="10.77.0.1/24"),
    ])

    assert app.locator("#gw-matrix-content .empty-title").count() == 1
    assert app.locator("#gw-matrix-content tbody tr").count() == 0
    assert not errors, errors
