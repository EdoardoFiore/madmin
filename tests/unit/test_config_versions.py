"""Configuration versions: hash, diff and summary of state documents."""
from core.versions.service import canonical, diff, state_hash, summarize


def state(rules=(), objects=()):
    return {"firewall": {"rules": list(rules), "objects": list(objects), "groups": [],
                         "sections": [], "nat_pools": []}}


RULE = {"chain": "INPUT", "action": "ACCEPT", "port": "22", "comment": "ssh"}
OBJ = {"name": "lan", "type": "cidr", "value": "10.0.0.0/24"}


def test_hash_ignores_key_order():
    a = {"x": 1, "y": {"b": 2, "a": 1}}
    b = {"y": {"a": 1, "b": 2}, "x": 1}
    assert canonical(a) == canonical(b)
    assert state_hash(a) == state_hash(b)
    assert state_hash(a) != state_hash({"x": 2, "y": {"a": 1, "b": 2}})


def test_first_version_is_all_added():
    changes = diff(None, state([RULE], [OBJ]))
    assert changes["firewall.rules"] == {"added": [RULE], "removed": []}
    assert changes["firewall.objects"]["added"] == [OBJ]
    assert "firewall.groups" not in changes


def test_equal_states_have_no_diff():
    assert diff(state([RULE]), state([RULE])) == {}


def test_edit_is_removed_plus_added():
    edited = {**RULE, "port": "2222"}
    changes = diff(state([RULE]), state([edited]))
    assert changes == {"firewall.rules": {"added": [edited], "removed": [RULE]}}


def test_duplicates_are_counted():
    changes = diff(state([RULE]), state([RULE, RULE]))
    assert changes["firewall.rules"] == {"added": [RULE], "removed": []}


def test_summary_counts_and_names():
    summary = summarize(diff(state([RULE]), state([], [OBJ])))
    assert summary["firewall.rules"] == {"added": 0, "removed": 1, "names": ["INPUT ACCEPT ssh"]}
    assert summary["firewall.objects"] == {"added": 1, "removed": 0, "names": ["lan"]}


def test_malformed_state_is_empty_not_an_error():
    assert diff({"firewall": "x"}, {"firewall": {"rules": "nope"}}) == {}


def test_versions_kept_default_and_bounds():
    import pytest
    from pydantic import ValidationError

    from config import Settings
    from core.versions.service import keep
    assert keep() == Settings().config_versions_keep == 100
    with pytest.raises(ValidationError):
        Settings(config_versions_keep=5)
