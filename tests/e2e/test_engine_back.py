"""Back from nftables to iptables (2.10.0, while both engines exist): the
table and its boot copy go, iptables has MADMIN's chains again. The
workflow runs test_traffic.py on iptables after it."""
import os

import pytest

from madmin_client import login, request, set_engine, sh

pytestmark = pytest.mark.skipif(os.environ.get("MADMIN_E2E_ENGINE") != "iptables-again",
                                reason="engine switch-back step only")


def test_back_to_iptables():
    set_engine("iptables")
    code, out = request("GET", "/api/firewall/engine", token=login())
    assert code == 200 and out["engine"] == "iptables", out
    assert sh("nft", "list", "table", "inet", "madmin", check=False).returncode != 0
    assert sh("test", "-e", "/var/lib/madmind/firewall.nft", check=False).returncode != 0
    assert "MADMIN_INPUT_IMPLICIT_DENY" in sh("iptables", "-S", "MADMIN_INPUT").stdout
