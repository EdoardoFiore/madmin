import pytest

from core.validation import iface_name, iface_list, valid_ifaces, _check_routes


@pytest.mark.parametrize("name", ["eth0", "ens18", "br-lan", "wg0", "vlan.10", "a_b", "x" * 15])
def test_iface_name_accepts(name):
    assert iface_name(name) == name


@pytest.mark.parametrize("name", ["eth+", "", " ", "x" * 16, "a/b", "a b", "eth0\n-j ACCEPT", ".", "..", "eth0;"])
def test_iface_name_refuses(name):
    with pytest.raises(ValueError):
        iface_name(name)


def test_iface_list_drops_empty_and_checks_rest():
    assert iface_list(["eth1", "", None, "eth2"]) == ["eth1", "eth2"]
    with pytest.raises(ValueError):
        iface_list(["eth1", "eth+"])
    with pytest.raises(ValueError):
        iface_list("eth1")


def test_valid_ifaces_skips_bad_stored_values():
    assert valid_ifaces(["eth1", "eth+", "a\nb", None, "br0"]) == ["eth1", "br0"]
    assert valid_ifaces(None) == []


def test_routes_check_interface():
    _check_routes([{"network": "10.0.0.0/24", "interface": "eth1"}, "192.168.1.0/24"])
    with pytest.raises(ValueError):
        _check_routes([{"network": "10.0.0.0/24", "interface": "eth+"}])
    with pytest.raises(ValueError):
        _check_routes([{"network": "not-a-net"}])
