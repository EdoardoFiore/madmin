"""
MADMIN Iptables Manager

Low-level wrapper for iptables commands.
Handles chain creation, rule application, and command execution.
Supports all standard iptables tables: filter, nat, mangle, raw.
"""
import hashlib
import ipaddress
import subprocess
import logging
import os
import re
from typing import List, Optional, Tuple, Dict
from config import get_settings
from core.fsutil import atomic_write
from .ports import parse_port_spec

logger = logging.getLogger(__name__)
settings = get_settings()

# =============================================================================
# CHAIN CONSTANTS
# =============================================================================

# Filter table chains
MADMIN_INPUT_CHAIN = "MADMIN_INPUT"
MADMIN_OUTPUT_CHAIN = "MADMIN_OUTPUT"
MADMIN_FORWARD_CHAIN = "MADMIN_FORWARD"

# Gateway protection chains (filter only, not jumped from built-in INPUT directly)
MADMIN_GW_EXCEPTS_CHAIN = "MADMIN_GW_EXCEPTS"   # user-managed ACCEPT exceptions
MADMIN_GW_PROTECT_CHAIN = "MADMIN_GW_PROTECT"   # auto-generated ipset DROP

# NAT table chains
MADMIN_PREROUTING_NAT_CHAIN = "MADMIN_PREROUTING"
MADMIN_POSTROUTING_NAT_CHAIN = "MADMIN_POSTROUTING"
MADMIN_OUTPUT_NAT_CHAIN = "MADMIN_OUTPUT_NAT"

# Conntrack-mark region reserved for policy-NAT (bits 16-23, up to 255
# concurrent NAT policies). This is a CONNTRACK mark (ctmark, set via
# CONNMARK --set-xmark / matched via -m connmark), not a packet mark
# (fwmark, set via MARK / matched via -m mark) — different netfilter
# namespaces entirely. WireGuard's fwmark 51820 (0xCA6C, bits 2-15) can
# never collide even numerically: 0xCA6C & 0x00FF0000 == 0. MADMIN never
# emits `CONNMARK --restore-mark`, so this ctmark never leaks into a
# packet mark or a routing decision.
POLICY_NAT_MARK_MASK = 0x00FF0000

# Mangle table chains
MADMIN_PREROUTING_MANGLE_CHAIN = "MADMIN_PREROUTING_MANGLE"
MADMIN_INPUT_MANGLE_CHAIN = "MADMIN_INPUT_MANGLE"
MADMIN_FORWARD_MANGLE_CHAIN = "MADMIN_FORWARD_MANGLE"
MADMIN_OUTPUT_MANGLE_CHAIN = "MADMIN_OUTPUT_MANGLE"
MADMIN_POSTROUTING_MANGLE_CHAIN = "MADMIN_POSTROUTING_MANGLE"

# Raw table chains
MADMIN_PREROUTING_RAW_CHAIN = "MADMIN_PREROUTING_RAW"
MADMIN_OUTPUT_RAW_CHAIN = "MADMIN_OUTPUT_RAW"

# Per-interface-pair FORWARD subchains (filter table). One subchain per fully
# specified (in_interface, out_interface) pair, dispatched from MADMIN_FORWARD.
FORWARD_SUBCHAIN_PREFIX = "MFWD_"


def forward_subchain_name(in_if: str, out_if: str) -> str:
    """
    Deterministic subchain name for a (in_interface, out_interface) pair.

    Either side may be empty (wildcard); it renders as "any" in the readable
    part while the hash is still taken over the raw pair so wildcard groups stay
    distinct (e.g. ""|eth0 vs ens19|eth0). iptables chain names are limited to
    28 chars while interface names can be up to 15, so each side is truncated to
    6 chars and disambiguated with a 4-hex-char hash of the full pair
    (vlan100/vlan101 share the prefix but get different hashes). Max length:
    5 + 6 + 1 + 6 + 1 + 4 = 23.
    """
    pair_hash = hashlib.sha1(f"{in_if}|{out_if}".encode()).hexdigest()[:4]

    def san(name: str) -> str:
        if not name:
            return "any"
        return re.sub(r'[^A-Za-z0-9_.]', '_', name)[:6]

    return f"{FORWARD_SUBCHAIN_PREFIX}{san(in_if)}_{san(out_if)}_{pair_hash}"


def list_forward_subchains() -> List[str]:
    """List the MFWD_* pair subchains currently present in the filter table."""
    if _inert():
        return []
    try:
        result = subprocess.run(
            ["iptables-save", "-t", "filter"],
            capture_output=True,
            text=True,
            check=True, timeout=30
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as e:
        logger.warning(f"Could not list forward subchains: {e}")
        return []
    chains = []
    for line in result.stdout.splitlines():
        if line.startswith(f":{FORWARD_SUBCHAIN_PREFIX}"):
            chains.append(line[1:].split(" ")[0])
    return chains


# =============================================================================
# COUNTERS
# =============================================================================

# A saved rule line looks like: [123:45678] -A MADMIN_FORWARD -s 10.0.0.0/24
# -j ACCEPT -m comment --comment "ID_a1b2c3d4-e5f6-7890-abcd-ef1234567890"
# (iptables-save quotes the comment match value regardless of content).
_COUNTER_LINE_RE = re.compile(r'^\[(\d+):(\d+)\]\s+-A\s+\S+\s+(.*)$')
_COUNTER_COMMENT_RE = re.compile(
    r'--comment\s+"?(?:ID_|MADMIN_AUTO_[A-Z]+_|MADMIN_NATMARK_)'
    r'([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"?'
)


def read_rule_counters() -> Dict[str, Tuple[int, int]]:
    """
    Read current kernel packet/byte counters for every MADMIN-managed rule,
    summed per rule UUID.

    Every user rule carries a comment tag with its DB id — `ID_<uuid>`
    (rule_to_restore_line) — and auto-generated companions carry
    `MADMIN_AUTO_<TYPE>_<uuid>` / `MADMIN_NATMARK_<uuid>` (orchestrator.py). A
    single DB rule can expand into several kernel lines (e.g. a policy_nat
    FORWARD rule -> ACCEPT + MASQUERADE + CONNMARK companions); their counters
    are summed here so callers see one total per rule id.

    Returns {} in mock mode or if iptables-save fails — the caller
    (orchestrator.snapshot_counters) treats that as "nothing to accumulate
    this round", never as a reset to zero.
    """
    if _inert():
        return {}
    try:
        result = subprocess.run(
            ["iptables-save", "-c"],
            capture_output=True,
            text=True,
            check=True, timeout=30
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as e:
        logger.warning(f"Could not read rule counters: {e}")
        return {}

    totals: Dict[str, Tuple[int, int]] = {}
    for line in result.stdout.splitlines():
        m = _COUNTER_LINE_RE.match(line)
        if not m:
            continue
        cm = _COUNTER_COMMENT_RE.search(m.group(3))
        if not cm:
            continue
        packets, byte_count = int(m.group(1)), int(m.group(2))
        rule_id = cm.group(1)
        prev_p, prev_b = totals.get(rule_id, (0, 0))
        totals[rule_id] = (prev_p + packets, prev_b + byte_count)
    return totals


# =============================================================================
# CHAIN MAPPING
# =============================================================================

# Extended mapping: (logical_chain, table) -> MADMIN chain name
# This allows rules to specify table_name and chain, and we route to correct MADMIN chain
# Managed chains only (core.firewall.surface.MANAGED_CHAINS).
CHAIN_MAP: Dict[str, Dict[str, str]] = {
    "filter": {
        "INPUT": MADMIN_INPUT_CHAIN,
        "FORWARD": MADMIN_FORWARD_CHAIN,
        # GW_EXCEPTIONS is a virtual key (not a real iptables parent chain).
        # Rules with chain="GW_EXCEPTIONS" are routed to MADMIN_GW_EXCEPTS by apply_rules().
        # The jump from INPUT is managed by rebuild_chain_jumps(), not initialize_core_chains().
        "GW_EXCEPTIONS": MADMIN_GW_EXCEPTS_CHAIN,
    },
    "nat": {
        "PREROUTING": MADMIN_PREROUTING_NAT_CHAIN,
        "POSTROUTING": MADMIN_POSTROUTING_NAT_CHAIN,
    },
}

# Retired in 2.7.0: their jumps and chains are removed at startup
# (retire_chains), their rules are disabled (schema step 0003).
RETIRED_CHAIN_MAP: Dict[str, Dict[str, str]] = {
    "filter": {"OUTPUT": MADMIN_OUTPUT_CHAIN},
    "nat": {"OUTPUT": MADMIN_OUTPUT_NAT_CHAIN},
    "mangle": {
        "PREROUTING": MADMIN_PREROUTING_MANGLE_CHAIN,
        "INPUT": MADMIN_INPUT_MANGLE_CHAIN,
        "FORWARD": MADMIN_FORWARD_MANGLE_CHAIN,
        "OUTPUT": MADMIN_OUTPUT_MANGLE_CHAIN,
        "POSTROUTING": MADMIN_POSTROUTING_MANGLE_CHAIN,
    },
    "raw": {
        "PREROUTING": MADMIN_PREROUTING_RAW_CHAIN,
        "OUTPUT": MADMIN_OUTPUT_RAW_CHAIN,
    },
}

# Helper function to get MADMIN chain for a given table and parent
def get_madmin_chain(table: str, parent_chain: str) -> Optional[str]:
    """Get the MADMIN chain name for a given table and parent chain."""
    table_map = CHAIN_MAP.get(table, {})
    return table_map.get(parent_chain)


# =============================================================================
# IPSET MATCH HELPERS
# =============================================================================

# A firewall rule's source/destination may carry a "set:<ipset_name>" token
# instead of a literal IP/CIDR. The orchestrator resolves a rule direction's
# address object/group references to a concrete ipset (a leaf hash:net, a group
# list:set, or a per-rule aggregate list:set) and passes this token to
# build_rule_args, which translates it into `-m set --match-set <name> src|dst`.
# This keeps the rule-build path free of any DB access.
_SET_TOKEN_RE = re.compile(r'^set:([A-Za-z0-9_]+)$')


def parse_set(value: Optional[str]) -> Optional[str]:
    """Return the ipset name if value is a 'set:<name>' token, else None."""
    if not value:
        return None
    m = _SET_TOKEN_RE.match(value.strip())
    return m.group(1) if m else None


# =============================================================================
# LOW-LEVEL IPTABLES OPERATIONS
# =============================================================================

def _inert() -> bool:
    """True when no iptables/ipset command may run: the development mock, or
    the nftables engine (FIREWALL_ENGINE=nftables, until 2.11.0 removes this
    file). With nftables the ruleset is built from the database as IR and
    loaded by madmind (core.firewall.nft_engine): a module's iptables or
    ipset call only asks for it to be built and loaded again."""
    if settings.mock_iptables:
        return True
    if settings.firewall_engine == "nftables":
        from . import nft_engine
        nft_engine.request_reconcile()
        return True
    return False


class IptablesError(Exception):
    """Custom exception for iptables errors."""
    pass


def parse_iptables_error(stderr: str) -> str:
    """
    Parse iptables/nftables error messages into user-friendly text.
    """
    err = stderr.lower()
    
    # Common nftables/iptables-nft errors
    if "rule_append failed (invalid argument)" in err:
        if "dnat" in err and "output" in err:
            return "DNAT not allowed in OUTPUT chain (use NAT/OUTPUT)"
        return "Parametri non validi per questa chain/tabella. Controlla la compatibilità (es. DNAT solo in NAT)."
    
    if "no chain/target/match by that name" in err:
        return "Chain, target o modulo non trovato. Verifica che la chain esista."
        
    if "bad rule (does a matching rule exist in that chain?)" in err:
        return "Regola non trovata (impossibile eliminare/modificare)."
        
    if "permission denied" in err:
        return "Permesso negato (richiede privilegi di root)."
        
    if "resource temporarily unavailable" in err:
        return "Risorsa non disponibile (lock di iptables attivo? Riprova)."

    # Fallback: clean up the system error
    return f"Errore iptables: {stderr.strip()}"


def _run_iptables(table: str, args: List[str], suppress_errors: bool = False) -> Tuple[bool, str]:
    """
    Execute an iptables command.
    
    Args:
        table: iptables table (filter, nat, mangle, raw)
        args: Command arguments (without 'iptables -t table')
        suppress_errors: If True, don't log errors and don't raise exceptions
    
    Returns:
        Tuple of (success: bool, output: str)
        
    Raises:
        IptablesError: If command fails and suppress_errors is False
    """
    if _inert():
        cmd_str = f"iptables -t {table} {' '.join(args)}"
        logger.debug(f"[MOCK] Would execute: {cmd_str}")
        return True, ""
    
    cmd = ["iptables", "-w", "-t", table] + args
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True, timeout=30
        )
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        if not suppress_errors:
            logger.error(f"iptables command failed: {' '.join(cmd)}")
            logger.error(f"Error: {e.stderr}")
            
            # Parse and raise user-friendly error
            friendly_msg = parse_iptables_error(e.stderr)
            raise IptablesError(friendly_msg)
            
        return False, e.stderr
    except subprocess.TimeoutExpired as e:
        logger.error(f"Command timed out after {e.timeout}s: {e.cmd}")
        if not suppress_errors:
            raise IptablesError(f"Comando scaduto dopo {e.timeout}s")
        return False, "timeout"
    except FileNotFoundError:
        logger.error("iptables command not found")
        if not suppress_errors:
            raise IptablesError("Comando iptables non trovato sul sistema")
        return False, "iptables not found"


def chain_exists(chain_name: str, table: str = "filter") -> bool:
    """Check if an iptables chain exists."""
    success, _ = _run_iptables(table, ["-L", chain_name, "-n"], suppress_errors=True)
    return success


def create_chain(chain_name: str, table: str = "filter") -> bool:
    """Create an iptables chain if it doesn't exist."""
    if chain_exists(chain_name, table):
        return True
    
    success, _ = _run_iptables(table, ["-N", chain_name])
    if success:
        logger.info(f"Created chain {chain_name} in table {table}")
    return success


def flush_chain(chain_name: str, table: str = "filter") -> bool:
    """Flush all rules from a chain."""
    success, _ = _run_iptables(table, ["-F", chain_name])
    if success:
        logger.debug(f"Flushed chain {chain_name}")
    return success


def delete_chain(chain_name: str, table: str = "filter") -> bool:
    """Delete a chain (flush first, tolerant of non-existent chains)."""
    # Flush and delete — both suppress errors for cleanup tolerance
    _run_iptables(table, ["-F", chain_name], suppress_errors=True)
    success, _ = _run_iptables(table, ["-X", chain_name], suppress_errors=True)
    return success


# iptables rejects a chain name whose length REACHES XT_EXTENSION_MAXNAMELEN
# (29, the buffer size including the NUL), so 28 is the longest it accepts. The
# limit used to be written as 29, which let a 28+1-char name through the guard
# and fail at the iptables call instead — silently, wherever the caller
# suppressed errors.
IPTABLES_MAX_CHAIN_LEN = 28


def hashed_chain_name(prefix: str, scope: str, name: str) -> str:
    """Build a chain name that fits IPTABLES_MAX_CHAIN_LEN without colliding.

    For the module chains named after user-chosen strings (a VPN client, a
    firewall group). Truncating those alone collides — "nicoletta_personale" and
    "nicoletta_ufficio" share their first characters and would land in one
    chain, the second apply flushing the first one's rules — so each side is cut
    to 6 chars and disambiguated with 4 hex of a sha1 over the untruncated pair.

    Length: len(prefix) + 6 + 1 + 6 + 1 + 4.
    """
    pair_hash = hashlib.sha1(f"{scope}|{name}".encode()).hexdigest()[:4]

    def san(value: str) -> str:
        return re.sub(r'[^A-Za-z0-9]', '_', value)[:6]

    return f"{prefix}{san(scope)}_{san(name)}_{pair_hash}"


def create_or_flush_chain(chain_name: str, table: str = "filter") -> bool:
    """Create a chain if it doesn't exist, or flush it if it does."""
    if len(chain_name) > IPTABLES_MAX_CHAIN_LEN:
        raise ValueError(
            f"Chain name too long: '{chain_name}' ({len(chain_name)} chars, "
            f"max {IPTABLES_MAX_CHAIN_LEN})"
        )
    if chain_exists(chain_name, table):
        return flush_chain(chain_name, table)
    else:
        return create_chain(chain_name, table)


def split_ip_port(value: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """
    Split an iptables IP[:port] target (e.g. DNAT to-destination) into (ip, port).

    Splits on the last ':' so it tolerates plain IPs ("10.0.0.1" -> ("10.0.0.1", None))
    and IP:port ("10.0.0.1:8080" -> ("10.0.0.1", "8080")). The port part may be a
    range ("8000-8080"); it is returned verbatim.
    """
    if not value:
        return None, None
    if ":" in value:
        ip, _, port = value.rpartition(":")
        return ip, (port or None)
    return value, None


_UNSET = object()


def rule_to_restore_line(madmin_chain: str, rule, source=_UNSET, destination=_UNSET,
                          to_destination=_UNSET, nat_target=None) -> str:
    """Convert a MachineFirewallRule to an iptables-restore format line (-A ...).

    `source`/`destination` may be overridden with an effective value (e.g. a
    'set:<ipset>' token resolved from the rule's address-object references)
    without mutating the ORM object; if omitted, the rule's own columns are
    used. `to_destination` may likewise be overridden with the DNAT target
    resolved from an address-object reference (see orchestrator
    effective_to_destination) — a DNAT with to_destination_object_id set
    carries no literal to_destination column, so the caller must resolve and
    pass one for the rule to rewrite to anything at all.
    `nat_target` (action, kwargs) replaces the rule's own action and
    to_source: an SNAT rule that NATs through an IP pool (natpool.pool_target).
    """
    nat_action, nat_args = nat_target or (rule.action, {"to_source": rule.to_source})
    args = build_rule_args(
        chain=madmin_chain,
        action=nat_action,
        protocol=rule.protocol,
        source=rule.source if source is _UNSET else source,
        destination=rule.destination if destination is _UNSET else destination,
        port=rule.port,
        in_interface=rule.in_interface,
        out_interface=rule.out_interface,
        state=rule.state,
        comment=f"ID_{rule.id}",
        limit_rate=rule.limit_rate,
        limit_burst=rule.limit_burst,
        to_destination=rule.to_destination if to_destination is _UNSET else to_destination,
        to_ports=rule.to_ports,
        log_prefix=rule.log_prefix,
        log_level=rule.log_level,
        reject_with=rule.reject_with,
        operation="-A",
        **nat_args,
    )
    return restore_line(args)


def restore_line(args: List[str]) -> str:
    """Join rule arguments into one iptables-restore line (see _restore_arg)."""
    return " ".join(_restore_arg(a) for a in args)


def _restore_arg(arg: str) -> str:
    """
    One argument of an iptables-restore line.

    The line is split on whitespace and read line by line, so an argument with
    a newline adds rules of its own and one with a space adds arguments. The
    API validates every field; this refuses what slips through anyway (a
    restored archive, an old row) and quotes the spaces that are legitimate
    (a log prefix such as "[FW] DROP ").
    """
    if any(ord(c) < 32 or ord(c) == 127 for c in arg) or '"' in arg:
        raise ValueError(f"Invalid character in iptables argument: {arg!r}")
    return f'"{arg}"' if " " in arg or arg == "" else arg


def restore_chains(table: str, chain_rules: Dict[str, List[str]]) -> bool:
    """
    Atomically flush and repopulate specific chains using iptables-restore --noflush.

    chain_rules: {chain_name: [list of restore-format rule lines ("-A chain ...")]}

    The -F and -A directives are committed as a single atomic kernel transaction,
    eliminating any window where chains are empty and traffic is unprotected.
    Does not touch built-in chains (INPUT, FORWARD, OUTPUT) or module chains.
    """
    if _inert():
        logger.debug(f"[MOCK] Would restore {len(chain_rules)} chains in table {table}")
        return True

    lines = [f"*{table}"]
    for chain in chain_rules:
        lines.append(f":{chain} - [0:0]")
    for chain, rules in chain_rules.items():
        lines.append(f"-F {chain}")
        lines.extend(rules)
    lines.append("COMMIT")
    restore_input = "\n".join(lines) + "\n"

    try:
        subprocess.run(
            ["iptables-restore", "-w", "--noflush"],
            input=restore_input,
            capture_output=True,
            text=True,
            check=True, timeout=60
        )
        logger.debug(f"Atomically restored chains in table {table}: {list(chain_rules.keys())}")
        return True
    except subprocess.CalledProcessError as e:
        logger.error(f"iptables-restore failed for table {table}: {e.stderr}")
        raise IptablesError(parse_iptables_error(e.stderr))
    except subprocess.TimeoutExpired as e:
        logger.error(f"Command timed out after {e.timeout}s: {e.cmd}")
        raise IptablesError(f"Comando scaduto dopo {e.timeout}s")
    except FileNotFoundError:
        logger.error("iptables-restore not found")
        raise IptablesError("Comando iptables-restore non trovato sul sistema")


# Kernel table application order: filter last so the packet-filtering table is
# only touched if raw/mangle/nat succeeded (relevant with legacy iptables where
# each COMMIT is a separate kernel transaction; iptables-nft applies the whole
# file atomically).
_RESTORE_TABLE_ORDER = ("raw", "mangle", "nat", "filter")


def _validate_restore_payload(tables: Dict[str, Dict[str, List[str]]]) -> None:
    """
    Sanity-check a restore payload before touching the kernel.

    Catches programming errors that iptables-restore would reject wholesale:
    over-long chain names and interface flags invalid for the hook
    (-i in POSTROUTING, -o in PREROUTING).
    """
    for table, chains in tables.items():
        for chain, lines in chains.items():
            if len(chain) > IPTABLES_MAX_CHAIN_LEN:
                raise IptablesError(
                    f"Nome chain troppo lungo: '{chain}' ({len(chain)} caratteri, max {IPTABLES_MAX_CHAIN_LEN})"
                )
            for line in lines:
                # One rule per line: a newline would append commands of its own
                # to the restore file (COMMIT, -F, -A of another chain)
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in line):
                    raise IptablesError(f"Carattere di controllo in una regola di '{chain}'")
                if "POSTROUTING" in chain and re.search(r'(^|\s)-i\s', line):
                    raise IptablesError(
                        f"Flag -i non valido in POSTROUTING: {line}"
                    )
                if "PREROUTING" in chain and re.search(r'(^|\s)-o\s', line):
                    raise IptablesError(
                        f"Flag -o non valido in PREROUTING: {line}"
                    )


def restore_all(
    tables: Dict[str, Dict[str, List[str]]],
    delete_chains: Optional[Dict[str, List[str]]] = None
) -> None:
    """
    Atomically flush and repopulate MADMIN chains across all tables with a
    single iptables-restore --noflush invocation.

    tables: {table: {chain_name: [restore-format rule lines ("-A chain ...")]}}
    delete_chains: {table: [chain names]} — stale chains flushed and deleted in
    the same transaction. Their -X lines are emitted after all -A lines: the
    jumps referencing them disappear when their parent is flushed/rebuilt in
    the same batch, so the delete succeeds at commit time.

    With iptables-nft (deployment target) the whole file is one kernel
    transaction — all-or-nothing across tables. With legacy iptables each
    COMMIT is per-table; filter is ordered last so filtering is only touched
    once raw/mangle/nat succeeded.

    Raises IptablesError on failure, including the offending payload line when
    iptables-restore reports one.
    """
    _validate_restore_payload(tables)
    delete_chains = delete_chains or {}

    if _inert():
        total = sum(len(chains) for chains in tables.values())
        logger.debug(f"[MOCK] Would restore {total} chains across {len(tables)} tables")
        return

    lines: List[str] = []
    for table in _RESTORE_TABLE_ORDER:
        if table not in tables and table not in delete_chains:
            continue
        chains = tables.get(table, {})
        stale = delete_chains.get(table, [])
        lines.append(f"*{table}")
        for chain in chains:
            lines.append(f":{chain} - [0:0]")
        for chain in list(chains) + list(stale):
            lines.append(f"-F {chain}")
        for rules in chains.values():
            lines.extend(rules)
        for chain in stale:
            lines.append(f"-X {chain}")
        lines.append("COMMIT")
    restore_input = "\n".join(lines) + "\n"

    try:
        subprocess.run(
            ["iptables-restore", "-w", "--noflush"],
            input=restore_input,
            capture_output=True,
            text=True,
            check=True, timeout=60
        )
        logger.debug(f"Atomically restored {sum(len(c) for c in tables.values())} chains across tables")
    except subprocess.CalledProcessError as e:
        logger.error(f"iptables-restore failed: {e.stderr}")
        logger.debug(f"iptables-restore payload:\n{restore_input}")
        detail = parse_iptables_error(e.stderr)
        # iptables-restore reports "Error occurred at line: N" — surface the
        # offending payload line to make failures diagnosable from the API.
        m = re.search(r'line:?\s+(\d+)', e.stderr or "")
        if m:
            n = int(m.group(1))
            if 1 <= n <= len(lines):
                detail = f"{detail} (riga {n}: {lines[n - 1]})"
        raise IptablesError(detail)
    except subprocess.TimeoutExpired as e:
        logger.error(f"Command timed out after {e.timeout}s: {e.cmd}")
        raise IptablesError(f"Comando scaduto dopo {e.timeout}s")
    except FileNotFoundError:
        logger.error("iptables-restore not found")
        raise IptablesError("Comando iptables-restore non trovato sul sistema")


def restore_parent_chain_jumps(
    table: str,
    parent_chain: str,
    target_chains: List[str]
) -> bool:
    """
    Atomically rebuild jump rules in a built-in chain (INPUT, FORWARD, etc.)
    using iptables-restore --noflush.

    Flushes parent_chain and re-adds jump rules to target_chains in order.
    All target_chains must already exist in iptables before calling this.
    Old jump rules are replaced atomically — no window where the chain is empty.
    """
    if _inert():
        logger.debug(f"[MOCK] Would restore jumps in {parent_chain} ({table}): {target_chains}")
        return True

    lines = [f"*{table}"]
    lines.append(f":{parent_chain} ACCEPT [0:0]")
    lines.append(f"-F {parent_chain}")
    for target in target_chains:
        lines.append(f"-A {parent_chain} -j {target}")
    lines.append("COMMIT")
    restore_input = "\n".join(lines) + "\n"

    try:
        subprocess.run(
            ["iptables-restore", "-w", "--noflush"],
            input=restore_input,
            capture_output=True,
            text=True,
            check=True, timeout=60
        )
        logger.debug(f"Atomically rebuilt jumps in {parent_chain} ({table}): {target_chains}")
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        logger.error(f"iptables-restore failed for {parent_chain} ({table}): {e.stderr}")
        return False
    except FileNotFoundError:
        logger.error("iptables-restore not found")
        return False


def get_chain_rules(chain_name: str, table: str = "filter") -> List[str]:
    """Get all rules in a chain."""
    success, output = _run_iptables(table, ["-L", chain_name, "-n", "--line-numbers"])
    if not success:
        return []
    return output.strip().split("\n")


def ensure_jump_rule(
    source_chain: str,
    target_chain: str,
    table: str = "filter",
    position: Optional[int] = None
) -> bool:
    """
    Ensure a jump rule exists from source_chain to target_chain.
    If position is specified, insert at that position (1-indexed).
    Otherwise, insert before RETURN rule if present, or append.
    """
    if _inert():
        logger.debug(f"[MOCK] ensure jump {source_chain} -> {target_chain}")
        return True

    # Check if already exists using -C (exact match)
    result = subprocess.run(
        ["iptables", "-w", "-t", table, "-C", source_chain, "-j", target_chain],
        capture_output=True, timeout=30
    )
    if result.returncode == 0:
        logger.debug(f"Jump to {target_chain} already exists in {source_chain}")
        return True

    # Add the jump rule
    if position is not None:
        success = run_safe(table, ["-I", source_chain, str(position), "-j", target_chain])
    else:
        # Insert before RETURN if present
        return_pos = _find_return_position(table, source_chain)
        if return_pos is not None:
            success = run_safe(table, ["-I", source_chain, str(return_pos), "-j", target_chain])
        else:
            success = run_safe(table, ["-A", source_chain, "-j", target_chain])

    if success:
        logger.info(f"Added jump from {source_chain} to {target_chain} in table {table}")
    return success


def remove_jump_rule(source_chain: str, target_chain: str, table: str = "filter") -> bool:
    """Remove a jump rule from source_chain to target_chain."""
    success, _ = _run_iptables(table, ["-D", source_chain, "-j", target_chain], suppress_errors=True)
    return success


def purge_jumps_to(source_chain: str, target_chain: str, table: str = "filter") -> int:
    """
    Remove every rule in source_chain that jumps to target_chain, whatever its
    match is.

    remove_jump_rule only deletes the bare `-j target` form, so a jump carrying
    matches (e.g. `-s 10.8.0.5/32 -j WG_CNAT_x`) survives it — and survives a
    change to those matches, leaving a stale duplicate behind. This reads the
    chain with -S and deletes each jump by its own spec instead.

    Returns the number of rules deleted.
    """
    if _inert():
        logger.debug(f"[MOCK] purge jumps {source_chain} -> {target_chain}")
        return 0

    success, output = _run_iptables(table, ["-S", source_chain], suppress_errors=True)
    if not success or not output:
        return 0

    removed = 0
    for line in output.strip().split("\n"):
        parts = line.split()
        # Only rule lines ("-A chain ... -j target"), not the -N declaration
        if len(parts) < 4 or parts[0] != "-A" or parts[-2:] != ["-j", target_chain]:
            continue
        ok, _ = _run_iptables(table, ["-D"] + parts[1:], suppress_errors=True)
        if ok:
            removed += 1
    if removed:
        logger.debug(f"Purged {removed} jump(s) {source_chain} -> {target_chain} ({table})")
    return removed


# =============================================================================
# SAFE WRAPPERS (bool return, never raise — for module use)
# =============================================================================

def run_safe(table: str, args: List[str], suppress_errors: bool = False) -> bool:
    """Execute iptables command, return bool. Never raises."""
    try:
        success, _ = _run_iptables(table, args, suppress_errors=suppress_errors)
        return success
    except IptablesError:
        return False
    except Exception as e:
        if not suppress_errors:
            logger.error(f"Unexpected iptables error: {e}")
        return False


def run_safe_with_output(
    table: str, args: List[str], suppress_errors: bool = False
) -> Tuple[bool, str]:
    """Execute iptables command, return (success, output). Never raises."""
    try:
        return _run_iptables(table, args, suppress_errors=suppress_errors)
    except IptablesError:
        return False, ""
    except Exception:
        return False, ""


# =============================================================================
# INTERFACE-FILTERED RULES (used by VPN modules)
# =============================================================================

def _find_return_position(table: str, chain: str) -> Optional[int]:
    """Find position of RETURN rule in chain (for inserting before it).

    Returns the iptables rule position (1-indexed offset from -S output,
    where line 0 is the -N/-P declaration).
    """
    if _inert():
        return None
    result = subprocess.run(
        ["iptables", "-w", "-t", table, "-S", chain],
        capture_output=True, text=True, timeout=30
    )
    if result.returncode != 0:
        return None
    lines = result.stdout.strip().split('\n')
    for i, line in enumerate(lines):
        if '-j RETURN' in line:
            return i
    return None


def ensure_interface_jump_rule(
    source_chain: str,
    target_chain: str,
    table: str = "filter",
    input_interface: Optional[str] = None,
    output_interface: Optional[str] = None
) -> bool:
    """Ensure interface-filtered jump rule exists. Inserts before RETURN."""
    if _inert():
        logger.debug(f"[MOCK] ensure interface jump {source_chain} -> {target_chain}")
        return True

    rule_args = []
    if input_interface:
        rule_args.extend(["-i", input_interface])
    if output_interface:
        rule_args.extend(["-o", output_interface])
    rule_args.extend(["-j", target_chain])

    # Check if already exists
    result = subprocess.run(
        ["iptables", "-w", "-t", table, "-C", source_chain] + rule_args,
        capture_output=True, timeout=30
    )
    if result.returncode == 0:
        return True

    # Insert before RETURN
    return_pos = _find_return_position(table, source_chain)
    if return_pos is not None:
        return run_safe(table, ["-I", source_chain, str(return_pos)] + rule_args)
    return run_safe(table, ["-A", source_chain] + rule_args)


def ensure_interface_rule(
    chain: str,
    action: str,
    table: str = "filter",
    input_interface: Optional[str] = None,
    output_interface: Optional[str] = None
) -> bool:
    """Ensure interface-filtered rule exists (e.g. -o wg0 -j ACCEPT). Inserts before RETURN."""
    if _inert():
        logger.debug(f"[MOCK] ensure interface rule {chain} -> {action}")
        return True

    rule_args = []
    if input_interface:
        rule_args.extend(["-i", input_interface])
    if output_interface:
        rule_args.extend(["-o", output_interface])
    rule_args.extend(["-j", action])

    result = subprocess.run(
        ["iptables", "-w", "-t", table, "-C", chain] + rule_args,
        capture_output=True, timeout=30
    )
    if result.returncode == 0:
        return True

    return_pos = _find_return_position(table, chain)
    if return_pos is not None:
        return run_safe(table, ["-I", chain, str(return_pos)] + rule_args)
    return run_safe(table, ["-A", chain] + rule_args)


def remove_interface_jump_rule(
    source_chain: str,
    target_chain: str,
    table: str = "filter",
    input_interface: Optional[str] = None,
    output_interface: Optional[str] = None
) -> bool:
    """Remove an interface-filtered jump rule."""
    rule_args = ["-D", source_chain]
    if input_interface:
        rule_args.extend(["-i", input_interface])
    if output_interface:
        rule_args.extend(["-o", output_interface])
    rule_args.extend(["-j", target_chain])
    return run_safe(table, rule_args, suppress_errors=True)


# =============================================================================
# RULE BUILDING
# =============================================================================

def build_rule_args(
    chain: str,
    action: str,
    protocol: Optional[str] = None,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    port: Optional[str] = None,
    in_interface: Optional[str] = None,
    out_interface: Optional[str] = None,
    state: Optional[str] = None,
    comment: Optional[str] = None,
    limit_rate: Optional[str] = None,
    limit_burst: Optional[int] = None,
    to_destination: Optional[str] = None,
    to_source: Optional[str] = None,
    to_ports: Optional[str] = None,
    log_prefix: Optional[str] = None,
    log_level: Optional[str] = None,
    reject_with: Optional[str] = None,
    connmark_match: Optional[str] = None,
    set_xmark: Optional[str] = None,
    persistent: bool = False,
    netmap_to: Optional[str] = None,
    operation: str = "-A"
) -> List[str]:
    """
    Build iptables command arguments for a rule.

    Args:
        chain: Target chain name
        action: Rule action (ACCEPT, DROP, REJECT, MASQUERADE, CONNMARK, etc.)
        protocol: Protocol (tcp, udp, icmp, all)
        source: Source IP/CIDR
        destination: Destination IP/CIDR
        port: Port or port range (e.g., "80" or "80:443")
        in_interface: Input interface
        out_interface: Output interface
        state: Connection state (NEW, ESTABLISHED, etc.)
        comment: Rule comment
        limit_rate: Rate limit (e.g., "10/second", "100/minute")
        to_destination: DNAT target
        to_source: SNAT target
        to_ports: REDIRECT/MASQUERADE target ports
        log_prefix: Log prefix
        log_level: Log level
        reject_with: Reject type (e.g. icmp-port-unreachable)
        connmark_match: "-m connmark --mark <value>[/<mask>]" match (policy-NAT scoping)
        set_xmark: "--set-xmark <value>[/<mask>]" for action=CONNMARK
        persistent: SNAT --persistent (a client keeps the same pool address)
        netmap_to: NETMAP --to <cidr> (one-to-one pool)
        operation: -A (append), -I (insert), -D (delete)

    Returns:
        List of command arguments
    """
    args = [operation, chain]

    if protocol:
        args.extend(["-p", protocol])

    # Source/destination may be a literal IP/CIDR or a "set:<name>" token. The
    # token translates to an ipset match against the resolved set (address
    # object/group, or per-rule aggregate) instead of a plain -s/-d.
    src_set = parse_set(source)
    if src_set:
        args.extend(["-m", "set", "--match-set", src_set, "src"])
    elif source:
        args.extend(["-s", source])

    dst_set = parse_set(destination)
    if dst_set:
        args.extend(["-m", "set", "--match-set", dst_set, "dst"])
    elif destination:
        args.extend(["-d", destination])
    
    if in_interface:
        args.extend(["-i", in_interface])
    
    if out_interface:
        args.extend(["-o", out_interface])
    
    if state:
        args.extend(["-m", "state", "--state", state])

    if connmark_match:
        args.extend(["-m", "connmark", "--mark", connmark_match])

    if port and protocol in ("tcp", "udp"):
        # Rows that bypassed the API (restored archives) are checked here too:
        # iptables-restore would reject the whole ruleset for one bad spec
        parse_port_spec(port)
        if "," in str(port):
            args.extend(["-m", "multiport", "--dports", str(port)])
        else:
            args.extend(["--dport", str(port)])
    
    if limit_rate:
        # Rate limiting: -m limit --limit <rate> [--limit-burst <burst>]
        args.extend(["-m", "limit", "--limit", limit_rate])
        if limit_burst:
            args.extend(["--limit-burst", str(limit_burst)])

    if comment:
        safe_comment = re.sub(r'[^a-zA-Z0-9_\-\. ]', '', comment)[:255]
        args.extend(["-m", "comment", "--comment", safe_comment])
    
    # Targets that need a value the rule model cannot carry: iptables-restore
    # rejects them bare, and with them the whole ruleset (rows from before the
    # API refused them, or from an archive, are skipped on their own instead)
    if action in ("MARK", "TOS", "TTL"):
        raise ValueError(f"azione {action} senza valore (non supportata)")

    args.extend(["-j", action])

    if action == "CONNMARK" and set_xmark:
        args.extend(["--set-xmark", set_xmark])

    if action == "DNAT":
        # iptables-restore rejects a bare -j DNAT, and with it the whole
        # ruleset (a restored archive whose target object was not found)
        if not to_destination:
            raise ValueError("DNAT senza destinazione interna")
        args.extend(["--to-destination", to_destination])
    
    if action == "SNAT":
        # iptables-restore rejects a bare -j SNAT, and with it the whole ruleset
        if not to_source:
            raise ValueError("SNAT senza indirizzo di uscita")
        args.extend(["--to-source", to_source])
        if persistent:
            args.append("--persistent")

    if action == "NETMAP":
        if not netmap_to:
            raise ValueError("NETMAP senza subnet di destinazione")
        args.extend(["--to", str(ipaddress.IPv4Network(netmap_to, strict=True))])
        
    if action in ("REDIRECT", "MASQUERADE") and to_ports:
        args.extend(["--to-ports", to_ports])
        
    if action == "LOG":
        if log_prefix:
            # Sanitize log prefix (max 29 chars provided by user, but checks needed)
            safe_prefix = re.sub(r'[^a-zA-Z0-9_\-\. \[\]]', '', log_prefix)[:29]
            args.extend(["--log-prefix", safe_prefix])
        if log_level:
             args.extend(["--log-level", log_level])

    if action == "REJECT" and reject_with:
        args.extend(["--reject-with", reject_with])
    
    return args


def add_rule(
    table: str,
    chain: str,
    action: str,
    protocol: Optional[str] = None,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    port: Optional[str] = None,
    in_interface: Optional[str] = None,
    out_interface: Optional[str] = None,
    state: Optional[str] = None,
    comment: Optional[str] = None,
    limit_rate: Optional[str] = None,
    limit_burst: Optional[int] = None,
    to_destination: Optional[str] = None,
    to_source: Optional[str] = None,
    to_ports: Optional[str] = None,
    log_prefix: Optional[str] = None,
    log_level: Optional[str] = None,
    reject_with: Optional[str] = None
) -> bool:
    """Add a firewall rule to a chain."""
    args = build_rule_args(
        chain=chain,
        action=action,
        protocol=protocol,
        source=source,
        destination=destination,
        port=port,
        in_interface=in_interface,
        out_interface=out_interface,
        state=state,
        comment=comment,
        limit_rate=limit_rate,
        limit_burst=limit_burst,
        to_destination=to_destination,
        to_source=to_source,
        to_ports=to_ports,
        log_prefix=log_prefix,
        log_level=log_level,
        reject_with=reject_with,
        operation="-A"
    )
    
    success, _ = _run_iptables(table, args)
    return success


def delete_rule_by_spec(
    table: str,
    chain: str,
    action: str,
    protocol: Optional[str] = None,
    source: Optional[str] = None,
    destination: Optional[str] = None,
    port: Optional[str] = None,
    in_interface: Optional[str] = None,
    out_interface: Optional[str] = None,
    state: Optional[str] = None,
    comment: Optional[str] = None,
    to_destination: Optional[str] = None,
    to_source: Optional[str] = None,
    to_ports: Optional[str] = None,
    log_prefix: Optional[str] = None,
    log_level: Optional[str] = None,
    reject_with: Optional[str] = None
) -> bool:
    """Delete a firewall rule by its specification."""
    args = build_rule_args(
        chain=chain,
        action=action,
        protocol=protocol,
        source=source,
        destination=destination,
        port=port,
        in_interface=in_interface,
        out_interface=out_interface,
        state=state,
        comment=comment,
        to_destination=to_destination,
        to_source=to_source,
        to_ports=to_ports,
        log_prefix=log_prefix,
        log_level=log_level,
        reject_with=reject_with,
        operation="-D"
    )
    
    success, _ = _run_iptables(table, args, suppress_errors=True)
    return success


# =============================================================================
# CONNTRACK SESSION TERMINATION
# =============================================================================


# =============================================================================
# PERSISTENCE
# =============================================================================

def save_rules(force: bool = False) -> bool:
    """
    Persist the current firewall state (iptables rules + ipsets) to /etc/iptables
    so it can be restored after a reboot. The iptables rules reference ipsets via
    --match-set, so the sets MUST be saved alongside the rules — otherwise the
    boot-time restore aborts on a missing set. The fail-closed boot guard
    (scripts/madmin-firewall-boot.sh) restores ipsets.conf; netfilter-persistent
    restores rules.v4.
    """
    if settings.mock_iptables or (_inert() and not force):
        logger.debug("[MOCK] Would save iptables rules + ipsets")
        return True

    try:
        os.makedirs("/etc/iptables", exist_ok=True)
        rules = subprocess.run(["iptables-save"], capture_output=True, text=True, timeout=30)
        if rules.returncode != 0:
            logger.error(f"iptables-save failed: {rules.stderr}")
            return False
        atomic_write("/etc/iptables/rules.v4", rules.stdout, mode=0o640)
        # ipset save must accompany the rules (best-effort)
        try:
            sets = subprocess.run(["ipset", "save"], capture_output=True, text=True, timeout=30)
            if sets.returncode == 0:
                atomic_write("/etc/iptables/ipsets.conf", sets.stdout, mode=0o640)
        except FileNotFoundError:
            logger.warning("ipset binary not found; ipsets not persisted")
        logger.info("Iptables rules + ipsets saved to /etc/iptables/")
        return True
    except Exception as e:
        logger.error(f"Failed to save rules: {e}")
        return False


# =============================================================================
# INITIALIZATION
# =============================================================================

# =============================================================================
# IPSET MANAGEMENT (used by gateway protection)
# =============================================================================

def ipset_name_for_iface(iface_name: str) -> str:
    """
    Build a deterministic ipset name for an interface.
    Example: eth1 → MADMIN_GW_ETH1, eth1.100 → MADMIN_GW_ETH1_100
    Max ipset name length is 31 chars; prefix is 10 chars, leaving 21 for iface.
    """
    sanitized = iface_name.upper().replace(".", "_").replace("-", "_")[:21]
    return f"MADMIN_GW_{sanitized}"


def _run_ipset(args: List[str], suppress_errors: bool = False) -> bool:
    """Execute an ipset command. Returns bool. Never raises."""
    if _inert():
        logger.debug(f"[MOCK ipset] Would execute: ipset {' '.join(args)}")
        return True
    try:
        subprocess.run(
            ["ipset"] + args,
            capture_output=True,
            text=True,
            check=True, timeout=30
        )
        return True
    except subprocess.CalledProcessError as e:
        if not suppress_errors:
            logger.error(f"ipset command failed: ipset {' '.join(args)}: {e.stderr.strip()}")
        return False
    except subprocess.TimeoutExpired as e:
        logger.error(f"Command timed out after {e.timeout}s: {e.cmd}")
        return False
    except FileNotFoundError:
        logger.error("ipset command not found — install ipset package")
        return False


def ipset_exists(setname: str) -> bool:
    """Check if an ipset exists."""
    return _run_ipset(["list", setname, "-name"], suppress_errors=True)


def ipset_create(setname: str) -> bool:
    """Create an ipset of type hash:ip."""
    success = _run_ipset(["create", setname, "hash:ip"])
    if success:
        logger.debug(f"Created ipset {setname}")
    return success


def ipset_create_net(setname: str, maxelem: int = 131072) -> bool:
    """Create an ipset of type hash:net (CIDR ranges), used for geo-IP country sets."""
    success = _run_ipset(["create", setname, "hash:net", "maxelem", str(maxelem)])
    if success:
        logger.debug(f"Created ipset {setname} (hash:net)")
    return success


def ipset_flush(setname: str) -> bool:
    """Flush all entries from an ipset."""
    return _run_ipset(["flush", setname])


def ipset_restore_net(setname: str, cidrs: List[str]) -> bool:
    """
    Atomically (re)create a hash:net ipset and load all CIDRs in a single
    `ipset restore` transaction. Far faster than one `ipset add` subprocess per
    entry (which made loading a country list of thousands of CIDRs very slow).

    Creates the set if missing, flushes it, then adds every CIDR.
    """
    if _inert():
        logger.debug(f"[MOCK ipset] Would restore {len(cidrs)} CIDRs into {setname}")
        return True

    lines = [
        f"create {setname} hash:net maxelem 131072 -exist",
        f"flush {setname}",
    ]
    lines.extend(f"add {setname} {cidr}" for cidr in cidrs)
    restore_input = "\n".join(lines) + "\n"

    try:
        subprocess.run(
            ["ipset", "restore"],
            input=restore_input,
            capture_output=True,
            text=True,
            check=True, timeout=120
        )
        logger.debug(f"ipset restore loaded {len(cidrs)} CIDRs into {setname}")
        return True
    except subprocess.CalledProcessError as e:
        logger.error(f"ipset restore failed for {setname}: {e.stderr.strip()}")
        return False
    except subprocess.TimeoutExpired as e:
        logger.error(f"Command timed out after {e.timeout}s: {e.cmd}")
        return False
    except FileNotFoundError:
        logger.error("ipset command not found — install ipset package")
        return False


def ipset_create_list(setname: str, size: int = 1024) -> bool:
    """Create an ipset of type list:set (a set whose members are other ipsets)."""
    success = _run_ipset(["create", setname, "list:set", "size", str(size)])
    if success:
        logger.debug(f"Created ipset {setname} (list:set)")
    return success


def ipset_restore_list(setname: str, member_sets: List[str]) -> bool:
    """
    Atomically (re)create a list:set ipset and load all member set names in a
    single `ipset restore` transaction. Used for address groups and per-rule
    aggregates. The member sets MUST already exist (the restore fails otherwise),
    so callers build the leaf hash:net sets before the list:sets that reference
    them.

    Creates the set if missing, flushes it, then adds every member set.
    """
    if _inert():
        logger.debug(f"[MOCK ipset] Would restore {len(member_sets)} members into {setname}")
        return True

    lines = [
        f"create {setname} list:set size 1024 -exist",
        f"flush {setname}",
    ]
    lines.extend(f"add {setname} {m}" for m in member_sets)
    restore_input = "\n".join(lines) + "\n"

    try:
        subprocess.run(
            ["ipset", "restore"],
            input=restore_input,
            capture_output=True,
            text=True,
            check=True, timeout=120
        )
        logger.debug(f"ipset restore loaded {len(member_sets)} members into {setname}")
        return True
    except subprocess.CalledProcessError as e:
        logger.error(f"ipset restore (list:set) failed for {setname}: {e.stderr.strip()}")
        return False
    except subprocess.TimeoutExpired as e:
        logger.error(f"Command timed out after {e.timeout}s: {e.cmd}")
        return False
    except FileNotFoundError:
        logger.error("ipset command not found — install ipset package")
        return False


def ipset_add(setname: str, ip: str) -> bool:
    """Add an IP to an ipset (idempotent via --exist)."""
    return _run_ipset(["add", setname, ip, "--exist"])


def ipset_destroy(setname: str) -> bool:
    """Destroy an ipset."""
    return _run_ipset(["destroy", setname], suppress_errors=True)


def build_gateway_protect_lines(
    lan_interfaces: List[Tuple[str, List[str]]]
) -> List[str]:
    """
    Build iptables-restore format lines for MADMIN_GW_PROTECT.

    For each LAN interface, drops traffic that:
    - arrives on that interface (-i ethX)
    - is destined for a LOCAL address (-m addrtype --dst-type LOCAL)
    - but the destination is NOT in the interface's own ipset (! --match-set)

    This blocks cross-gateway access while allowing each client to reach
    its own gateway. Requires ipsets to be populated via _rebuild_gateway_ipsets().

    lan_interfaces: list of (iface_name, [ip, ...]) for each LAN interface.
    """
    chain = MADMIN_GW_PROTECT_CHAIN
    lines = []
    for iface_name, ips in lan_interfaces:
        if not ips:
            continue
        setname = ipset_name_for_iface(iface_name)
        if not ipset_exists(setname):
            logger.warning(
                f"Ipset {setname} for interface {iface_name} does not exist "
                f"(ipset not installed?); skipping gateway protection rule for this interface"
            )
            continue
        lines.append(
            f"-A {chain} -i {iface_name}"
            f" -m set ! --match-set {setname} dst"
            f" -m addrtype --dst-type LOCAL"
            f" -j DROP"
        )
    # If no LAN interfaces (or no ipsets ready): chain is empty, all traffic passes (safe default)
    return lines


def retire_chains() -> int:
    """Remove the retired MADMIN chains and every jump to them (idempotent).
    Returns how many chains were removed."""
    if _inert():
        return 0
    removed = 0
    for table, chains in RETIRED_CHAIN_MAP.items():
        for parent_chain, madmin_chain in chains.items():
            if not chain_exists(madmin_chain, table):
                continue
            purge_jumps_to(parent_chain, madmin_chain, table)
            if delete_chain(madmin_chain, table):
                removed += 1
                logger.info(f"Retired chain {madmin_chain} removed from {table}/{parent_chain}")
            else:
                logger.warning(f"Retired chain {madmin_chain} ({table}) could not be removed")
    return removed


def initialize_core_chains() -> bool:
    """
    Initialize all MADMIN core chains across all tables.
    
    Creates chains for:
    - filter: MADMIN_INPUT, MADMIN_FORWARD
    - nat: MADMIN_PREROUTING, MADMIN_POSTROUTING
    (the retired ones are removed first: retire_chains)
    
    And sets up jump rules from each parent chain to its MADMIN chain.
    """
    logger.info("Initializing MADMIN core firewall chains for all tables...")
    retire_chains()
    success = True

    # Built-in iptables parent chains — only these have real jump rules from parent
    _BUILTIN_PARENTS = {"INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING"}

    for table, chains in CHAIN_MAP.items():
        for parent_chain, madmin_chain in chains.items():
            # Create the MADMIN chain only if it doesn't exist — do NOT flush.
            # On restart, existing rules stay in place until apply_rules() replaces
            # them atomically via restore_chains(), which eliminates the flush window.
            if not create_chain(madmin_chain, table):
                logger.error(f"Failed to create chain {madmin_chain} in table {table}")
                success = False
                continue

            # Skip jump rule for virtual CHAIN_MAP keys (e.g. GW_EXCEPTIONS) —
            # these are not real iptables parent chains. Their jumps are managed
            # by rebuild_chain_jumps() in the orchestrator.
            if parent_chain not in _BUILTIN_PARENTS:
                continue

            # Ensure jump rule exists from parent to MADMIN chain
            # Try position 1 first (highest priority), fallback to append
            if not ensure_jump_rule(parent_chain, madmin_chain, table, position=1):
                logger.warning(f"Insert at position 1 failed for {madmin_chain}, trying append")
                if not ensure_jump_rule(parent_chain, madmin_chain, table, position=None):
                    logger.error(f"Failed to add jump from {parent_chain} to {madmin_chain} in table {table}")
                    success = False

    # Create gateway protection chains (not in CHAIN_MAP as they need no direct parent jump)
    for gw_chain in (MADMIN_GW_EXCEPTS_CHAIN, MADMIN_GW_PROTECT_CHAIN):
        if not create_chain(gw_chain, "filter"):
            logger.error(f"Failed to create gateway chain {gw_chain}")
            success = False
    
    if success:
        logger.info("All MADMIN core chains initialized successfully")
        logger.info(f"  filter: {list(CHAIN_MAP['filter'].values())}")
        logger.info(f"  nat: {list(CHAIN_MAP['nat'].values())}")
    else:
        logger.warning("Some MADMIN chains failed to initialize")
    
    return success

