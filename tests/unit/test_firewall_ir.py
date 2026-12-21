"""MADMIN 2 phase 2: rules as the typed IR madmind compiles to nftables
(core/firewall/ir.py; the Rust side re-checks every value)."""
import uuid
from types import SimpleNamespace

import pytest

from core.firewall import ir
from core.madmind.client import MockMadmindClient


def row(**kw):
    base = dict(id=uuid.uuid4(), table_name="filter", chain="INPUT", action="ACCEPT", protocol=None,
                source=None, destination=None, port=None, in_interface=None, out_interface=None,
                state=None, limit_rate=None, limit_burst=None, to_destination=None, to_source=None,
                to_ports=None, log_prefix=None, log_level=None, reject_with=None, nat_pool_id=None)
    base.update(kw)
    return SimpleNamespace(**base)


def test_ident():
    assert ir.ident("MFWD_ens19_wg0_a1b2") == "mfwd_ens19_wg0_a1b2"
    assert ir.ident("gw_eth0.10") == "gw_eth0_10"
    assert ir.ident("1abc").startswith("x_")
    assert len(ir.ident("a" * 100)) == 64


def test_set_ident():
    assert ir.set_ident("MADMIN_AO_1a2b3c4d") == "ao_1a2b3c4d"
    assert ir.set_ident("MADMIN_AG_5e6f7a8b") == "ag_5e6f7a8b"
    assert ir.set_ident("MADMIN_RS_0b5c1d2e0000") == "rs_0b5c1d2e0000"
    assert ir.set_ident("MADMIN_RD_0b5c1d2e0000") == "rd_0b5c1d2e0000"


def test_addr_match():
    assert ir.addr_match("set:MADMIN_AO_1a2b3c4d") == {"set": "ao_1a2b3c4d"}
    assert ir.addr_match("!10.0.0.0/24") == {"addr": "10.0.0.0/24", "not": True}
    assert ir.addr_match("10.0.0.5/24") == {"addr": "10.0.0.0/24"}
    assert ir.addr_match("10.0.0.1-10.0.0.9") == {"addr": "10.0.0.1-10.0.0.9"}
    assert ir.addr_match(None) is None
    for bad in ("10.0.0.9-10.0.0.1", "fe80::1", "example.com"):
        with pytest.raises(ValueError):
            ir.addr_match(bad)


def test_text_drops_unsafe_characters():
    assert ir.text('a"b;c\n{d}') == "abcd"
    assert ir.text('";') is None
    assert ir.text("[FW] DROP x" * 20, 64) == ("[FW] DROP x" * 20)[:64]


def test_rule_basic_fields():
    out = ir.rule(action={"type": "accept"}, protocol="TCP", port="80,8000:8080", in_interface="eth+",
                  state="NEW,ESTABLISHED", limit_rate="10/min", limit_burst=5, comment="ID_x")
    assert out == {
        "iif": "eth+", "proto": "tcp", "dport": ["80", "8000-8080"], "ct_state": ["new", "established"],
        "limit": {"rate": 10, "per": "minute", "burst": 5}, "counter": True, "comment": "ID_x",
        "action": {"type": "accept"},
    }


def test_rule_port_without_tcp_udp_ignored():
    # a port only with tcp/udp (the API refuses one without)
    assert "dport" not in ir.rule(action={"type": "accept"}, protocol="icmp", port="80")
    assert "dport" not in ir.rule(action={"type": "accept"}, port="80")


def test_rule_protocols():
    assert ir.rule(action={"type": "accept"}, protocol="all").get("proto") is None
    assert ir.rule(action={"type": "accept"}, protocol="gre")["proto"] == "47"
    assert ir.rule(action={"type": "accept"}, protocol="esp")["proto"] == "50"
    assert ir.rule(action={"type": "accept"}, protocol="132")["proto"] == "132"
    with pytest.raises(ValueError):
        ir.rule(action={"type": "accept"}, protocol="bogus")


def test_rule_nat_port_needs_tcp_udp():
    with pytest.raises(ValueError):
        ir.rule(action={"type": "redirect", "port": "443"})
    with pytest.raises(ValueError):
        ir.rule(action={"type": "reject", "with": "tcp_reset"}, protocol="udp")


def test_actions():
    assert ir.action_of(row(action="DROP")) == {"type": "drop"}
    assert ir.action_of(row(action="REJECT", reject_with="icmp-host-prohibited")) == \
        {"type": "reject", "with": "host_prohibited"}
    assert ir.action_of(row(action="REJECT", reject_with="tcp-reset")) == {"type": "reject", "with": "tcp_reset"}
    assert ir.action_of(row(action="LOG", log_prefix="[FW] in ", log_level="4")) == \
        {"type": "log", "prefix": "[FW] in ", "level": "warn"}
    assert ir.action_of(row(action="DNAT", to_destination="192.168.1.10:8000-8010")) == \
        {"type": "dnat", "addr": "192.168.1.10", "port": "8000-8010"}
    # the resolved object target wins over the column
    assert ir.action_of(row(action="DNAT", to_destination="1.1.1.1"), None, "10.0.0.2") == \
        {"type": "dnat", "addr": "10.0.0.2"}
    assert ir.action_of(row(action="REDIRECT", to_ports="8443")) == {"type": "redirect", "port": "8443"}
    assert ir.action_of(row(action="MASQUERADE")) == {"type": "masquerade"}
    assert ir.action_of(row(action="SNAT", to_source="198.51.100.7")) == {"type": "snat", "addr": "198.51.100.7"}
    for bad in (row(action="DNAT"), row(action="SNAT"), row(action="MARK"),
                row(action="REJECT", reject_with="icmp-weird")):
        with pytest.raises(ValueError):
            ir.action_of(bad)


def test_pool_targets():
    assert ir.nat_target_action(("SNAT", {"to_source": "198.51.100.8-198.51.100.20", "persistent": True})) == \
        {"type": "snat", "addr": "198.51.100.8", "to": "198.51.100.20", "persistent": True}
    assert ir.nat_target_action(("NETMAP", {"netmap_to": "198.51.100.0/24"})) == \
        {"type": "netmap", "net": "198.51.100.0/24"}
    assert ir.nat_target_action(("MASQUERADE", {})) == {"type": "masquerade"}


async def test_mock_compile_counts():
    out = await MockMadmindClient("/nonexistent").firewall_compile({
        "sets": [{"name": "ao_1", "elements": ["10.0.0.0/24", "10.0.1.1"]}],
        "chains": [{"name": "input", "hook": "input", "rules": [{"action": {"type": "accept"}}]}],
    })
    assert out["chains"] == 1 and out["rules"] == 1 and out["sets"] == 1 and out["elements"] == 2


def test_port_forward_to_a_port_range_gets_its_companions():
    """Regression: DNAT to ip:9000-9010 produced --dport 9000-9010, refused,
    so the FORWARD accept of the port forward was never loaded."""
    from core.firewall.orchestrator import dnat_forward_fields, dnat_input_fields, hairpin_masq_fields
    r = row(table_name="nat", chain="PREROUTING", action="DNAT", protocol="tcp", port="9000:9010",
            in_interface="ens18", to_destination="192.168.50.11:9000-9010")
    for fields in (dnat_forward_fields(r), dnat_input_fields(r), hairpin_masq_fields(r)):
        assert fields["port"] == "9000:9010"
        assert ir.rule(action={"type": "accept"}, **fields)["dport"] == ["9000-9010"]
    assert dnat_forward_fields(row(action="DNAT", protocol="tcp", port="80", to_destination="10.0.0.1"))["port"] == "80"


# -- 2.9.0: modules -----------------------------------------------------------

def chain_row(module_id, name, parent, table="filter", priority=50):
    return SimpleNamespace(module_id=module_id, chain_name=name, parent_chain=parent, table_name=table,
                           priority=priority)


def test_interface_negation():
    out = ir.rule(action={"type": "masquerade"}, out_interface="wg0", out_not=True, counter=False)
    assert out == {"oif": "wg0", "oif_not": True, "action": {"type": "masquerade"}}
    # without an interface there is nothing to negate
    assert "iif_not" not in ir.rule(action={"type": "accept"}, in_not=True)


def test_verdict_and_jump():
    assert ir.verdict("accept") == {"type": "accept"}
    assert ir.jump("WG_office_FWD", source="10.9.0.2") == \
        {"saddr": {"addr": "10.9.0.2"}, "action": {"type": "jump", "chain": "wg_office_fwd"}}
    with pytest.raises(ValueError):
        ir.verdict("MASQUERADE")


def test_module_port():
    from core.firewall.ir_vpn import module_port
    assert module_port("22") == "22"
    assert module_port("22:22") == "22"
    assert module_port("8000:8100") == "8000:8100"
    assert module_port("8000-8100") == "8000:8100"
    assert module_port(None) is None


def test_module_part_jumps_in_priority_order():
    fragments = {
        "dns": {"chains": {"MOD_DNS_INPUT": [ir.rule(action={"type": "accept"}, protocol="udp", port="53")]}},
        "wireguard": {"chains": {
            "MOD_WG_INPUT": [ir.jump("WG_a_INPUT")],
            "WG_a_INPUT": [ir.rule(action={"type": "accept"}, in_interface="wg0")],
            "MOD_WG_NAT": [],
            "WG_orphan": [ir.rule(action={"type": "drop"})],
        }},
    }
    registered = [chain_row("dns", "MOD_DNS_INPUT", "INPUT", priority=45),
                  chain_row("wireguard", "MOD_WG_INPUT", "INPUT", priority=55),
                  chain_row("wireguard", "MOD_WG_NAT", "POSTROUTING", table="nat", priority=55),
                  chain_row("openvpn", "MOD_OVPN_INPUT", "INPUT")]   # no fragment: no jump
    jumps, chains = ir.module_part(fragments, registered)
    assert [j["action"]["chain"] for j in jumps["input"]] == ["mod_dns_input", "mod_wg_input"]
    assert [j["action"]["chain"] for j in jumps["postrouting"]] == ["mod_wg_nat"]
    assert jumps["forward"] == [] and jumps["prerouting"] == []
    names = {c["name"] for c in chains}
    # a chain nothing jumps to is not loaded (madmind refuses it)
    assert names == {"mod_dns_input", "mod_wg_input", "wg_a_input", "mod_wg_nat"}


@pytest.mark.parametrize("fragment", [
    {"chains": {"MOD_X_INPUT": [ir.jump("ELSEWHERE")]}},                      # jump outside the module
    {"chains": {"MOD_X_INPUT": [], "forward": []}},                           # a core chain's name
    {"chains": {"MOD_X_INPUT": [], "MFWD_any_any_1234": []}},                 # a FORWARD group's name
    {"chains": {"MOD_X_INPUT": [ir.rule(action={"type": "accept"}, source="set:MADMIN_AO_1")]}},  # a set
    {"chains": {"MOD_X_INPUT": [], "mod_x_input": []}},                       # same name twice
])
def test_module_part_leaves_out_a_module_that_is_not_self_contained(fragment):
    ok = {"chains": {"MOD_Y_INPUT": [ir.rule(action={"type": "accept"}, protocol="tcp", port="80")]}}
    registered = [chain_row("x", "MOD_X_INPUT", "INPUT"), chain_row("y", "MOD_Y_INPUT", "INPUT")]
    jumps, chains = ir.module_part({"x": fragment, "y": ok}, registered)
    assert [c["name"] for c in chains] == ["mod_y_input"]
    assert [j["action"]["chain"] for j in jumps["input"]] == ["mod_y_input"]


def test_module_part_names_taken_by_another_module():
    a = {"chains": {"MOD_A_INPUT": [ir.jump("SHARED")], "SHARED": []}}
    b = {"chains": {"MOD_B_INPUT": [ir.jump("SHARED")], "SHARED": []}}
    registered = [chain_row("a", "MOD_A_INPUT", "INPUT"), chain_row("b", "MOD_B_INPUT", "INPUT")]
    _, chains = ir.module_part({"a": a, "b": b}, registered)
    assert {c["name"] for c in chains} == {"mod_a_input", "shared"}
