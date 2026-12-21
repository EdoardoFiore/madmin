"""Sessions (2.15.0): madmind's replies as the panel and the dialogs show them."""
from core.firewall.router import _describe_session
from core.madmind.client import MockMadmindClient


def test_describe_plain_and_dnat():
    plain = {"proto": 6, "orig": {"src": "10.0.0.5", "dst": "10.0.0.1", "sport": 40000, "dport": 22},
             "reply": {"src": "10.0.0.1", "dst": "10.0.0.5", "sport": 22, "dport": 40000}}
    assert _describe_session(plain) == {"proto": "tcp", "src": "10.0.0.5", "dst": "10.0.0.1",
                                        "sport": 40000, "dport": 22}
    dnat = {"proto": 17, "orig": {"src": "203.0.113.9", "dst": "198.51.100.1", "sport": 5000, "dport": 53},
            "reply": {"src": "10.0.0.10", "dst": "203.0.113.9", "sport": 53, "dport": 5000}}
    assert _describe_session(dnat)["to"] == "10.0.0.10"
    icmp = {"proto": 1, "orig": {"src": "10.0.0.5", "dst": "10.0.0.1", "icmp_type": 8},
            "reply": {"src": "10.0.0.1", "dst": "10.0.0.5"}}
    assert _describe_session(icmp)["proto"] == "icmp"
    assert _describe_session({"proto": 47, "orig": {}, "reply": {}})["proto"] == "47"


async def test_mock_sessions():
    m = MockMadmindClient()
    assert (await m.call("sessions_list", {"verdicts": True}))["sessions"] == []
    sel = await m.call("sessions_select", {"decision": "denied", "close": True})
    assert sel["selected"] == 0 and sel["closed"] == 0
    assert (await m.call("sessions_close", {"sessions": [{"id": 1}]}))["gone"] == 1
