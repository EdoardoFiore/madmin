"""
The firewall tracer's model of a chain (POST /firewall/trace): which rule
of INPUT, FORWARD or the nat chains a packet described by the user meets
first, on the DB rules, with the routing table for the interfaces.

Open connections are judged by madmind on the loaded ruleset instead
(sessions_list / sessions_select, MADMIN 2.15): module chains included.
"""
import ipaddress
import json
import logging
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Sequence, Set, Tuple

from .ports import port_in_spec

logger = logging.getLogger(__name__)

TERMINAL = {"ACCEPT", "DROP", "REJECT"}
PROTO_NUM = {"icmp": 1, "tcp": 6, "udp": 17}
Net = ipaddress.IPv4Network


@dataclass
class Flow:
    proto: str                 # tcp | udp | icmp | <number>
    src: str                   # original direction
    dst: str
    sport: Optional[int]
    dport: Optional[int]
    reply_src: str             # != dst when the connection was DNATed
    icmp: Optional[Tuple[int, int, int]] = None   # type, code, id

    @property
    def dnat(self) -> bool:
        return self.reply_src != self.dst

    def describe(self) -> dict:
        d = {"proto": self.proto, "src": self.src, "dst": self.dst,
             "sport": self.sport, "dport": self.dport}
        if self.dnat:
            d["to"] = self.reply_src
        return d


class Topology:
    """Routes and local addresses, to infer a flow's interfaces and chain."""

    def __init__(self, routes: Sequence[Tuple[Net, str]], local_ips: Set[str], default_dev: Optional[str]):
        # longest prefix first
        self.routes = sorted(routes, key=lambda r: r[0].prefixlen, reverse=True)
        self.local_ips = local_ips
        self.default_dev = default_dev

    def dev_for(self, ip: str) -> Optional[str]:
        addr = ipaddress.ip_address(ip)
        for net, dev in self.routes:
            if addr in net:
                return dev
        return self.default_dev

    @classmethod
    def from_system(cls) -> "Topology":
        routes: List[Tuple[Net, str]] = []
        default_dev = None
        out = subprocess.run(["ip", "-j", "-4", "route", "show", "table", "main"],
                             capture_output=True, text=True, timeout=10, check=True).stdout
        for r in json.loads(out or "[]"):
            if r.get("dst") == "default":
                default_dev = default_dev or r.get("dev")
                continue
            try:
                routes.append((ipaddress.ip_network(r["dst"], strict=False), r.get("dev")))
            except (KeyError, ValueError):
                continue
        out = subprocess.run(["ip", "-j", "-4", "addr", "show"],
                             capture_output=True, text=True, timeout=10, check=True).stdout
        local = {a["local"] for i in json.loads(out or "[]") for a in i.get("addr_info", []) if a.get("local")}
        local.add("127.0.0.1")
        return cls(routes, local, default_dev)


def _iface_match(pattern: Optional[str], dev: Optional[str]) -> Optional[bool]:
    """True/False, or None when the interface of the flow is unknown."""
    if not pattern:
        return True
    if dev is None:
        return None
    if pattern.endswith("+"):
        return dev.startswith(pattern[:-1])
    return dev == pattern


def _in_nets(ip: str, nets: Optional[List[Net]]) -> Optional[bool]:
    """nets None = any; [] = matches nothing; UNKNOWN sentinel handled by caller."""
    if nets is None:
        return True
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


@dataclass
class RuleView:
    """What the matcher needs from a rule; nets resolved, None = any, 'unknown' = could not resolve."""
    id: str
    action: str
    protocol: Optional[str]
    port: Optional[str]
    in_interface: Optional[str]
    out_interface: Optional[str]
    src: object        # None | List[Net] | "unknown"
    dst: object
    state: Optional[str] = None
    limited: bool = False


def match(rule: RuleView, flow: Flow, chain: str, topo: Topology) -> Optional[bool]:
    """
    Does the rule match the flow's next packet (evaluated as NEW after a
    flush)? True, False, or None when it depends on something unknown.
    """
    if rule.state and "NEW" not in rule.state.upper().split(","):
        return False
    if rule.protocol:
        p = rule.protocol.lower()
        if p not in (flow.proto, str(PROTO_NUM.get(flow.proto, ""))):
            return False
    if rule.port:
        if flow.proto not in ("tcp", "udp") or flow.dport is None:
            return False
        dport = flow.dport
        if not port_in_spec(dport, rule.port):
            return False

    # FORWARD and POSTROUTING see the packet after DNAT (destination = the real target)
    after_dnat = chain in ("FORWARD", "POSTROUTING")
    dst = flow.reply_src if after_dnat else flow.dst
    results = []
    for nets, ip in ((rule.src, flow.src), (rule.dst, dst)):
        if nets == "unknown":
            results.append(None)
        else:
            results.append(_in_nets(ip, nets))
    in_dev = topo.dev_for(flow.src)
    out_dev = topo.dev_for(dst) if after_dnat else None
    results.append(_iface_match(rule.in_interface, in_dev))
    if after_dnat:
        results.append(_iface_match(rule.out_interface, out_dev))
    if any(r is False for r in results):
        return False
    if any(r is None for r in results):
        return None
    return True


def is_local_source(flow: Flow, topo: Topology) -> bool:
    """Sent by this machine to itself: it arrives on lo, which the built-in
    loopback accept of MADMIN_INPUT takes before any rule."""
    try:
        if ipaddress.ip_address(flow.src).is_loopback:
            return True
    except ValueError:
        return False
    return flow.src in topo.local_ips


def chain_of(flow: Flow, topo: Topology) -> str:
    """INPUT for connections to this machine (not DNATed elsewhere), else FORWARD."""
    if flow.dst in topo.local_ips and not flow.dnat:
        return "INPUT"
    return "FORWARD"
