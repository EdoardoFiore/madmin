"""Regression tests for the values written to VPN configs (1.5.3): a restored
row must not add directives to files run as root."""
import pytest

from modules.wireguard.service import (
    WireGuardService, check_wg_interface, check_wg_key, check_wg_allowed_ips,
)
from modules.openvpn.service import check_instance_id, check_interface

KEY = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="


def test_wg_interface():
    assert check_wg_interface("wg0") == "wg0"
    for bad in ("wg+", "", "../x", "..", "a b", "wg0\nPostUp = id", "x" * 16):
        with pytest.raises(ValueError):
            check_wg_interface(bad)


def test_wg_key():
    assert check_wg_key(KEY) == KEY
    for bad in ("", KEY[:-1], KEY + "\nPostUp = id", "A" * 44):
        with pytest.raises(ValueError):
            check_wg_key(bad)


def test_wg_allowed_ips():
    assert check_wg_allowed_ips("10.0.0.2/32") == "10.0.0.2/32"
    with pytest.raises(ValueError):
        check_wg_allowed_ips("10.0.0.2/32\nPostUp = id")


def test_peer_block_refuses_injection():
    block = WireGuardService.peer_block(KEY, None, "10.0.0.2/32", "alice")
    assert "PublicKey = " + KEY in block and "PresharedKey" not in block
    with pytest.raises(ValueError):
        WireGuardService.peer_block(KEY, None, "10.0.0.2/32", "alice\nPostUp = id")


def test_server_config_refuses_injection():
    WireGuardService.create_server_config("wg0", 51820, KEY, "10.0.0.1/24")
    with pytest.raises(ValueError):
        WireGuardService.create_server_config("wg0", 51820, KEY + "\nPostUp = id", "10.0.0.1/24")
    with pytest.raises(ValueError):
        WireGuardService.create_server_config("wg0", 70000, KEY, "10.0.0.1/24")


def test_openvpn_ids():
    assert check_instance_id("office_1") == "office_1"
    for bad in ("", "../etc", "Upper", "a" * 25, "a\nb"):
        with pytest.raises(ValueError):
            check_instance_id(bad)
    assert check_interface("tun0") == "tun0"
    for bad in ("tun+", "..", "a b"):
        with pytest.raises(ValueError):
            check_interface(bad)
