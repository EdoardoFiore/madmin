"""
The devices of the fast path (nft flowtable, MADMIN 2.17).

Forwarded TCP/UDP connections, once established, skip the chains when both
their devices are in the flowtable. Only devices that carry plain IP:
physical NICs, VLANs, bonds and veth. Left out: loopback, bridges (the
ingress device is the port, not the bridge), tunnels and VPN devices
(WireGuard, OpenVPN tun/tap, xfrm/vti, GRE/IPIP), dummies. IPsec traffic on
a kept device stays on the normal path (the rule checks `ipsec missing`).

The list is part of the IR, so a new interface reaches the fast path at the
next reconcile (within a minute).
"""
import json
import logging
import subprocess
from typing import List

logger = logging.getLogger(__name__)

# linkinfo.info_kind of the devices kept; None = a physical NIC
KINDS = {None, "vlan", "bond", "veth"}


def devices_from_ip_json(text: str) -> List[str]:
    """Device names from `ip -j -d link show`, sorted."""
    out = []
    for link in json.loads(text or "[]"):
        name = link.get("ifname")
        if not name or link.get("link_type") != "ether":
            continue
        kind = (link.get("linkinfo") or {}).get("info_kind")
        # a bond's slaves go through the bond
        if kind not in KINDS or (link.get("linkinfo") or {}).get("info_slave_kind"):
            continue
        out.append(name)
    return sorted(set(out))


def devices() -> List[str]:
    """The devices of this machine that go in the flowtable ([] on error)."""
    try:
        r = subprocess.run(["ip", "-j", "-d", "link", "show"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning(f"fast path: interfaces not read: {e}")
        return []
    if r.returncode != 0:
        logger.warning(f"fast path: ip link failed: {r.stderr.strip()}")
        return []
    try:
        return devices_from_ip_json(r.stdout)
    except (ValueError, AttributeError) as e:
        logger.warning(f"fast path: ip link output not understood: {e}")
        return []
