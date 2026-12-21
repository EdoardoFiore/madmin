"""
Names and values shared by the firewall builders (core/firewall/ir.py, the
modules' hooks/firewall_ir.py).

The chain names keep the form they had under iptables (MADMIN 1.x and 2.x
until 2.11.0): ir.ident() turns them into nft names, and the module tables
store some of them, so they must not change.
"""
import hashlib
import re
from typing import Optional, Tuple


class FirewallError(Exception):
    """The ruleset could not be loaded (madmind refused it or is not there);
    the previous ruleset stays loaded."""


# Per-interface-pair FORWARD subchains: one per (in_interface, out_interface)
FORWARD_SUBCHAIN_PREFIX = "MFWD_"

# Conntrack-mark region reserved for policy NAT (bits 16-23, up to 255
# policies): set on the connection before the FORWARD accept, matched in
# postrouting. Never copied to the packet mark, so it cannot collide with
# WireGuard's fwmark or a routing decision.
POLICY_NAT_MARK_MASK = 0x00FF0000

# Longest chain name the builders produce (the old iptables limit, kept so
# names stay what the databases already hold)
MAX_CHAIN_LEN = 28

# An address object/group reference in a rule direction: set:<name>
_SET_TOKEN_RE = re.compile(r'^set:([A-Za-z0-9_]+)$')


def forward_subchain_name(in_if: str, out_if: str) -> str:
    """
    Deterministic subchain name for a (in_interface, out_interface) pair.

    Either side may be empty (wildcard); it renders as "any" in the readable
    part while the hash is taken over the raw pair, so wildcard groups stay
    distinct (""|eth0 vs ens19|eth0). Each side is cut to 6 chars and told
    apart by 4 hex of a hash of the full pair (vlan100/vlan101). At most 23.
    """
    pair_hash = hashlib.sha1(f"{in_if}|{out_if}".encode()).hexdigest()[:4]

    def san(name: str) -> str:
        if not name:
            return "any"
        return re.sub(r'[^A-Za-z0-9_.]', '_', name)[:6]

    return f"{FORWARD_SUBCHAIN_PREFIX}{san(in_if)}_{san(out_if)}_{pair_hash}"


def hashed_chain_name(prefix: str, scope: str, name: str) -> str:
    """A chain name from user-chosen strings (a VPN client, a group) that
    does not collide: "nicoletta_personale" and "nicoletta_ufficio" share
    their first characters, so each side is cut to 6 chars and told apart by
    4 hex of a sha1 over the untruncated pair.

    Length: len(prefix) + 6 + 1 + 6 + 1 + 4.
    """
    pair_hash = hashlib.sha1(f"{scope}|{name}".encode()).hexdigest()[:4]

    def san(value: str) -> str:
        return re.sub(r'[^A-Za-z0-9]', '_', value)[:6]

    return f"{prefix}{san(scope)}_{san(name)}_{pair_hash}"


def split_ip_port(value: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """An IP[:port] target (a DNAT to-destination) as (ip, port). Splits on
    the last ':'; the port may be a range ("8000-8080"), returned verbatim."""
    if not value:
        return None, None
    if ":" in value:
        ip, _, port = value.rpartition(":")
        return ip, (port or None)
    return value, None


def parse_set(value: Optional[str]) -> Optional[str]:
    """The set name of a 'set:<name>' token, else None."""
    if not value:
        return None
    m = _SET_TOKEN_RE.match(value.strip())
    return m.group(1) if m else None
