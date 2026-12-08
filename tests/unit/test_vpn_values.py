"""Regression tests for the values written to VPN configs (1.5.3): a restored
row must not add directives to files run as root (WireGuard: to what madmind
is sent, 2.20.0)."""
import pytest

from modules.wireguard.service import check_wg_interface, check_wg_key, check_wg_allowed_ips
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


def test_server_spec_refuses_bad_rows():
    """2.20.0: no config file any more; a restored row still goes through the
    checks before it reaches madmind (which checks again)."""
    from types import SimpleNamespace as NS
    from core.madmind.client import MOCK_KEY_ID, mock_seal
    from modules.wireguard.sync import server_spec
    inst = NS(interface="wg0", port=51820, subnet="10.0.0.0/24", private_key=mock_seal("wg_private", KEY))
    good = NS(name="alice", public_key=KEY, preshared_key=None, allocated_ip="10.0.0.2/32", remote_lans=[])
    bad = NS(name="eve", public_key=KEY + "\nPostUp = id", preshared_key=None, allocated_ip="10.0.0.3/32",
             remote_lans=[])
    spec = server_spec(inst, [good, bad], MOCK_KEY_ID)
    assert [p["allowed_ips"] for p in spec["peers"]] == [["10.0.0.2/32"]]
    for field, value in (("private_key", KEY + "\nPostUp = id"), ("port", 70000), ("interface", "wg+")):
        with pytest.raises(ValueError):
            server_spec(NS(**{**vars(inst), field: value}), [], MOCK_KEY_ID)


def test_openvpn_ids():
    assert check_instance_id("office_1") == "office_1"
    for bad in ("", "../etc", "Upper", "a" * 25, "a\nb"):
        with pytest.raises(ValueError):
            check_instance_id(bad)
    assert check_interface("tun0") == "tun0"
    for bad in ("tun+", "..", "a b"):
        with pytest.raises(ValueError):
            check_interface(bad)
