"""
MADMIN address objects: naming and resolution.

Address objects, groups and per-rule aggregates become nft sets of table
inet madmin (ir.py turns the names below into set names; madmind loads them
with the ruleset).

Uniform naming (all object types share the same scheme):
- object (cidr/range/fqdn/geo) -> MADMIN_AO_<ref_key>
- group                         -> MADMIN_AG_<ref_key>  (members = leaf object sets)
- per-rule aggregate (>1 ref)   -> MADMIN_RS_<rid> / MADMIN_RD_<rid>

Resolution per type (IPv4 only in v1):
- cidr  -> the CIDR as-is (a /32 host is allowed)
- range -> CIDRs covering the range (ipaddress.summarize_address_range)
- fqdn  -> A records (socket.getaddrinfo), fail-soft via last-good resolved_ips
- geo   -> country CIDR list from core.firewall.geoip (disk-cached, fail-soft)
"""
import ipaddress
import logging
import re
import secrets
import socket
from typing import Dict, List, Iterable

from . import geoip

logger = logging.getLogger(__name__)

AO_PREFIX = "MADMIN_AO_"
AG_PREFIX = "MADMIN_AG_"
RULE_SRC_PREFIX = "MADMIN_RS_"
RULE_DST_PREFIX = "MADMIN_RD_"

# RFC-1123 hostname (at least two labels), used to validate fqdn objects.
_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)'
    r'(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$'
)


# =============================================================================
# NAMING
# =============================================================================

def object_leaf_set_name(ref_key: str) -> str:
    return f"{AO_PREFIX}{ref_key}"


def group_set_name(ref_key: str) -> str:
    return f"{AG_PREFIX}{ref_key}"


def rule_set_name(rule_id, direction: str) -> str:
    """Per-rule aggregate set name for a direction with >1 references."""
    rid = str(rule_id).replace("-", "")[:12]
    prefix = RULE_SRC_PREFIX if direction == "source" else RULE_DST_PREFIX
    return f"{prefix}{rid}"


def new_ref_key() -> str:
    """8-char hex key used to name an object/group set (short set names)."""
    return secrets.token_hex(4)


# =============================================================================
# VALIDATION / RESOLUTION (shared with the router)
# =============================================================================

def normalize_cidr(value: str) -> str:
    """Validate an IPv4 CIDR/host and return its canonical form. Raises ValueError."""
    net = ipaddress.ip_network(value.strip(), strict=False)
    if net.version != 4:
        raise ValueError("Solo IPv4 supportato")
    return str(net)


def range_to_cidrs(value: str) -> List[str]:
    """Convert 'a-b' IPv4 range into covering CIDRs. Raises ValueError."""
    a, sep, b = value.strip().partition("-")
    if not sep:
        raise ValueError("Range non valido: usa il formato 'start-end'")
    start = ipaddress.IPv4Address(a.strip())
    end = ipaddress.IPv4Address(b.strip())
    if int(end) < int(start):
        raise ValueError("Range non valido: l'indirizzo finale precede quello iniziale")
    return [str(n) for n in ipaddress.summarize_address_range(start, end)]


def is_valid_fqdn(value: str) -> bool:
    return bool(_HOSTNAME_RE.match(value.strip()))


def _resolve_fqdn(value: str) -> List[str]:
    """Resolve A records for an FQDN. Returns [] on failure (fail-soft)."""
    try:
        infos = socket.getaddrinfo(value.strip(), None, family=socket.AF_INET)
    except (socket.gaierror, OSError, UnicodeError) as e:
        logger.warning(f"Address: FQDN resolution failed for {value}: {e}")
        return []
    return sorted({info[4][0] for info in infos})


def resolve_entries(obj_type: str, value: str) -> List[str]:
    """Resolve the IPv4 entries for an object by type (network for fqdn/geo)."""
    if obj_type == "cidr":
        return [normalize_cidr(value)]
    if obj_type == "range":
        return range_to_cidrs(value)
    if obj_type == "fqdn":
        return _resolve_fqdn(value)
    if obj_type == "geo":
        return geoip.country_cidrs(value)
    return []


# =============================================================================
# SET CONTENTS
# =============================================================================

def _object_entries(obj: dict) -> List[str]:
    """Entries to load into an object's leaf set, fail-soft for dynamic types.

    obj keys: type, value, enabled, resolved_ips (list|None for last-good cache).
    """
    if not obj.get("enabled", True):
        return []
    t, v = obj["type"], obj["value"]
    try:
        if t == "cidr":
            return [normalize_cidr(v)]
        if t == "range":
            return range_to_cidrs(v)
        if t == "fqdn":
            # Prefer last-good resolution (set by router/daily task) to avoid
            # re-resolving on every apply; fall back to a fresh lookup.
            return list(obj.get("resolved_ips") or []) or _resolve_fqdn(v)
        if t == "geo":
            return geoip.country_cidrs(v)
    except ValueError:
        return []
    return []


def refresh_dynamic(objects: Iterable[dict]) -> Dict[str, List[str]]:
    """
    Re-resolve fqdn objects and re-download geo objects (the geoip disk
    cache). Returns {ref_key: fresh_ips} for fqdn objects whose resolution
    succeeded, so the caller (which holds the DB session) can persist
    resolved_ips and have the ruleset loaded again. Never raises per object.
    """
    fresh: Dict[str, List[str]] = {}
    for obj in objects:
        t = obj["type"]
        ref_key = obj["ref_key"]
        if not obj.get("enabled", True):
            continue
        try:
            if t == "fqdn":
                ips = _resolve_fqdn(obj["value"])
                if ips:
                    fresh[ref_key] = ips
            elif t == "geo":
                geoip.country_cidrs(obj["value"], force_reload=True)
        except Exception as e:
            logger.error(f"Address: refresh failed for {ref_key} ({t}): {e}")
    return fresh
