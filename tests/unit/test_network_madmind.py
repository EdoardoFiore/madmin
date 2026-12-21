"""Netplan, the IP pools' addresses and MADMIN's restart through madmind (2.33.0)."""
import asyncio
from types import SimpleNamespace as NS

import pytest

import config
from core.firewall import natpool
from core.madmind import client as madmind
from core.network.service import netplan_service
from core.services import service as services


@pytest.fixture
def mock(monkeypatch):
    c = madmind.MockMadmindClient()
    calls = []
    real = c.call

    async def call(method, params=None, timeout=None):
        calls.append((method, params))
        return await real(method, params, timeout)
    c.call = call
    c.calls = calls
    monkeypatch.setattr("core.network.service.get_client", lambda: c)
    monkeypatch.setattr("core.services.service.get_client", lambda: c)
    monkeypatch.setattr(madmind, "get_client", lambda: c)
    return c


def test_netplan_round_trip(mock):
    async def run():
        ok, msg = await netplan_service.set_interface_config(
            "eth1", dhcp4=False, addresses=["192.168.5.1/24"], gateway="192.168.5.254", dns_servers=["1.1.1.1"],
            mtu=1400)
        assert ok and "99-madmin-eth1.yaml" in msg
        conf = await netplan_service.get_interface_config("eth1")
        assert conf["addresses"] == ["192.168.5.1/24"] and conf["gateway4"] == "192.168.5.254"
        assert conf["dns_servers"] == ["1.1.1.1"] and conf["mtu"] == 1400 and conf["dhcp4"] is False
        # DHCP: nothing left from the static form reaches madmind (it refuses it)
        assert (await netplan_service.set_interface_config("eth1", dhcp4=True, gateway="192.168.5.254"))[0]
        assert mock.calls[-1] == ("netplan_set", {"interface": "eth1", "dhcp4": True})
        assert (await netplan_service.apply_netplan())[0]
        assert (await netplan_service.delete_interface_config("eth1"))[0]
        assert (await netplan_service.delete_interface_config("eth1"))[0] is False
    asyncio.run(run())


def test_netplan_files_merged_and_bad_ones_skipped(mock):
    mock.netplan = {
        "50-cloud-init.yaml": "network:\n  ethernets:\n    eth0: {dhcp4: true}\n    eth1: {dhcp4: true}\n",
        "60-broken.yaml": "network: [",
        "70-null.yaml": "",
        "99-madmin-eth1.yaml": "network: {ethernets: {eth1: {dhcp4: false, addresses: [10.0.0.1/24]}}}",
    }
    configs = asyncio.run(netplan_service.get_all_interface_configs())
    assert configs["eth0"]["dhcp4"] is True
    assert configs["eth1"]["dhcp4"] is False and configs["eth1"]["addresses"] == ["10.0.0.1/24"]


def test_netplan_refused(mock, monkeypatch):
    async def refuse(method, params=None, timeout=None):
        raise madmind.MadmindError("failed", "netplan generate: bad")
    mock.call = refuse
    assert asyncio.run(netplan_service.set_interface_config("eth1")) == (False, "netplan generate: bad")
    assert asyncio.run(netplan_service.get_all_interface_configs()) == {}


def test_pool_addresses(mock, monkeypatch, tmp_path):
    """Only what madmind really added is remembered as MADMIN's; an address it
    could not remove stays so."""
    monkeypatch.setattr(config, "get_settings", lambda: NS(mock_iptables=False, data_dir=str(tmp_path)))
    system = [{"dev": "eth0", "ip": "203.0.113.2", "prefixlen": 24}, {"dev": "eth0", "ip": "203.0.113.50", "prefixlen": 32}]
    monkeypatch.setattr(natpool, "_system_addresses", lambda: system)
    natpool._write_state([{"ip": "203.0.113.50", "dev": "eth0"}])
    monkeypatch.setattr(natpool, "pool_addresses", lambda pool: ["203.0.113.8", "203.0.113.9"])
    sent = []

    async def call(method, params=None, timeout=None):
        sent.append((method, params))
        return {"failed": [{"ip": "203.0.113.9", "dev": "eth0"}, {"ip": "203.0.113.50", "dev": "eth0"}]}
    mock.call = call
    asyncio.run(natpool.reconcile([NS(arp_reply=True)]))
    assert sent == [("pool_addresses", {
        "add": [{"ip": "203.0.113.8", "dev": "eth0"}, {"ip": "203.0.113.9", "dev": "eth0"}],
        "remove": [{"ip": "203.0.113.50", "dev": "eth0"}]})]
    assert natpool.managed_ips() == {"203.0.113.8", "203.0.113.50"}


def test_restart_only_madmin(mock):
    assert services.is_allowed("madmin") and services.is_allowed("madmin.service")
    for other in ("ssh", "madmind.service", "nginx-revproxy", "madmin.service.d"):
        assert not services.is_allowed(other)
    asyncio.run(services.restart_madmin())
    assert mock.calls == [("madmin_restart", None)]
