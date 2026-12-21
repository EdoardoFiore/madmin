"""
MADMIN Firewall Orchestrator

High-level firewall management that coordinates:
- Core MADMIN chains (MADMIN_INPUT, MADMIN_FORWARD, nat PREROUTING/POSTROUTING; see surface.py)
- Module chains with priority-based ordering
- Rule application from database
"""
import asyncio
import ipaddress
import logging
from typing import List, Dict, Optional, Tuple
from datetime import datetime, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, delete, or_, func
import uuid

import json

from .editlock import lock_counters, lock_edits
from .literals import literals_to_objects
from .models import (
    MachineFirewallRule, ModuleChain,
    AddressObject, AddressGroup, AddressGroupMember, FirewallRuleAddress,
    RuleCounter, ForwardSection, RuleTrafficSample, NatPool,
)
from . import addresses, naming, natpool, nft_engine
from core.concurrency import resource_lock
from core.timeutil import utcnow

logger = logging.getLogger(__name__)

# Comment marking the always-last implicit deny appended to MADMIN_FORWARD by
# apply_rules(). The FORWARD catch-all is no longer a DB rule: new policies are
# always reachable by construction, FortiGate-style.
IMPLICIT_DENY_COMMENT = "MADMIN_IMPLICIT_DENY"
# INPUT drop of new connections to the /32s of ARP-answered IP pools
NAT_POOL_GUARD_COMMENT = "MADMIN_NAT_POOL_GUARD"
# Evaluation order of the rules of a chain. `order` alone can tie (positions
# restored from an archive, or left by older versions): creation time and id
# make every query — engine, listings, shadow analysis, reorder — agree.
RULE_ORDER = (MachineFirewallRule.order, MachineFirewallRule.created_at, MachineFirewallRule.id)


def effective_to_destination(rule, obj_value: Optional[str] = None) -> Optional[str]:
    """
    The literal ip[:port] this DNAT rule actually rewrites to. When the rule
    references an address object (to_destination_object_id), obj_value is
    that object's resolved value — router.py only accepts /32 cidr objects
    here (a single host), never a range or wider CIDR: a DNAT rewrites to
    one address, and every companion below embeds the target as a plain
    destination match (a wider CIDR isn't a single rewrite target). Otherwise the rule's own literal to_destination
    column is used unchanged.

    Every apply-time and display-time consumer of a DNAT target — the
    restore line itself, the FORWARD/INPUT/hairpin companions, and the
    protected-port guard — must resolve through this (or receive its result
    via the `to_destination` kwarg the *_fields helpers below accept),
    never read rule.to_destination directly, so switching a rule between a
    literal and an object target can never leave one consumer stale.
    """
    if obj_value:
        base = obj_value[:-3] if obj_value.endswith("/32") else obj_value
        return f"{base}:{rule.to_destination_port}" if rule.to_destination_port else base
    return rule.to_destination


def translated_port(dest_port: Optional[str]) -> Optional[str]:
    """A DNAT target's port ("80" or "8000-8010") as a match port spec: a
    range is written 8000:8010 in --dport (and in ports.parse_port_spec)."""
    return dest_port.replace("-", ":") if dest_port else dest_port


def dnat_forward_fields(rule, to_destination: Optional[str] = None) -> Dict[str, Optional[str]]:
    """
    Compute the FORWARD ACCEPT match for a DNAT rule's companion forward.

    The DNAT rewrites the destination to an internal host; the forwarded packet
    must be accepted toward that translated destination. Refined by the DNAT's
    incoming interface and source when present. Shared by the ruleset (ir.py)
    and the API listing (read-only synthetic row) so they stay in sync.

    to_destination: pre-resolved via effective_to_destination() by the caller
    (falls back to the rule's literal column when the caller has nothing else
    to resolve, e.g. a plain literal-target rule).
    """
    dest_ip, dest_port = naming.split_ip_port(to_destination if to_destination is not None else rule.to_destination)
    return {
        "protocol": rule.protocol,
        "source": rule.source,
        "destination": dest_ip,
        "port": translated_port(dest_port) or rule.port,
        "in_interface": rule.in_interface,
    }


def redirect_input_fields(rule) -> Dict[str, Optional[str]]:
    """
    Compute the INPUT ACCEPT match for a nat/PREROUTING REDIRECT companion.

    REDIRECT always delivers to the host itself, so the packet traverses INPUT
    (not FORWARD) after the rewrite — without a companion it dies on the
    default INPUT catch-all. Shared by apply_rules and the API listing so they
    stay in sync (dnat_forward_fields/policy_nat_fields pattern).
    """
    dport = rule.to_ports or rule.port
    # to_ports is validated as \d+(-\d+)? (a range) but --dport wants ':'.
    if dport and "-" in dport:
        dport = dport.replace("-", ":")
    return {
        "protocol": rule.protocol,
        "port": dport,
        "source": rule.source,
        "in_interface": rule.in_interface,
    }


def dnat_input_fields(rule, to_destination: Optional[str] = None) -> Dict[str, Optional[str]]:
    """
    Compute the INPUT ACCEPT match for a DNAT whose target is a local address.

    DNAT rewrites the destination before the routing decision, so by the time
    the packet reaches INPUT it already carries the translated (local)
    destination — matching -d dest_ip here is correct post-NAT state.

    to_destination: pre-resolved via effective_to_destination() by the caller.
    """
    dest_ip, dest_port = naming.split_ip_port(to_destination if to_destination is not None else rule.to_destination)
    return {
        "protocol": rule.protocol,
        "port": translated_port(dest_port) or rule.port,
        "source": rule.source,
        "destination": dest_ip,
        "in_interface": rule.in_interface,
    }


def policy_nat_fields(rule) -> Dict[str, Optional[str]]:
    """
    Compute the effective fields for a forward policy's POSTROUTING NAT
    companion.

    A filter/FORWARD policy with policy_nat=True owns its outbound masquerade.
    The companion no longer matches by flow (protocol/port/source/destination):
    it matches by conntrack mark (see apply_rules' nat_marks and
    _connmark_restore_line), which is set on the connection by a CONNMARK line
    that shares the policy's exact match — so the masquerade can never fire for
    traffic accepted by a *different*, non-NAT policy, even one with an
    overlapping match (the old flow-based companion could leak this way).
    out_interface may be topologically defaulted at apply time when the policy
    doesn't set one (see apply_rules) — this function returns the rule's own
    value only; the caller resolves the fallback.
    Shared by the ruleset (ir.py) and the API listing (read-only synthetic
    row) so they stay in sync.
    """
    return {
        "out_interface": rule.out_interface,
    }


def policy_nat_target(rule, pools: Optional[Dict] = None) -> Tuple[str, Dict]:
    """
    Target of a forward policy's NAT companion: (action, extra build_rule_args).

    Nothing set: MASQUERADE, the address of the outgoing interface. to_source:
    SNAT toward that address of the machine (primary or secondary). An IP
    pool: SNAT over its range (--persistent) or NETMAP onto its subnet
    (natpool.pool_target). pools: {pool id: NatPool}; a pool missing from it
    raises ValueError, so the companion is skipped rather than silently
    turned into a MASQUERADE.
    Shared by apply_rules, the synthetic auto-nat row of GET /rules and the
    tracer, like policy_nat_fields.
    """
    pool_id = getattr(rule, "nat_pool_id", None)
    if pool_id:
        pool = (pools or {}).get(pool_id)
        if pool is None:
            raise ValueError(f"IP pool {pool_id} non trovato")
        return natpool.pool_target(pool)
    if rule.to_source:
        return "SNAT", {"to_source": rule.to_source}
    return "MASQUERADE", {}


def rule_nat_target(rule, pools: Optional[Dict]) -> Optional[Tuple[str, Dict]]:
    """An SNAT rule (Advanced) that NATs through an IP pool: its pool target, else None."""
    if getattr(rule, "nat_pool_id", None) and rule.table_name == "nat":
        return policy_nat_target(rule, pools)
    return None


def forward_groups(
    forward_rules: List,
    section_order: Optional[List[Tuple[str, str]]] = None,
) -> Dict[Tuple[str, str], List]:
    """
    Forward rules by interface pair, in evaluation order: groups in
    section_order (ForwardSection.position), rules in the order they come
    (callers pass them sorted by `order`). Groups with no rule stay empty.
    """
    groups: Dict[Tuple[str, str], List] = {key: [] for key in (section_order or [])}
    for rule in forward_rules:
        groups.setdefault(section_key(rule), []).append(rule)
    return groups


def hairpin_masq_fields(rule, to_destination: Optional[str] = None) -> Dict[str, Optional[str]]:
    """
    Compute the POSTROUTING MASQUERADE match for a hairpin-NAT DNAT companion.

    Lets a LAN client reach a port forward via the WAN IP: without this, the
    internal server would reply to the LAN client directly (with its own IP),
    which the client's connection doesn't expect. Scoping (source subnet,
    -d/--dport) is topology-dependent and filled in by the caller — this only
    computes the destination-side match shared with apply_rules' hairpin DNAT
    line, so the two stay in sync the same way dnat_forward_fields/policy_nat_fields do.

    to_destination: pre-resolved via effective_to_destination() by the caller.
    """
    dest_ip, dest_port = naming.split_ip_port(to_destination if to_destination is not None else rule.to_destination)
    return {
        "protocol": rule.protocol,
        "destination": dest_ip,
        "port": translated_port(dest_port) or rule.port,
    }


def section_key(rule) -> Tuple[str, str]:
    """Interface-pair group of a forward rule; "" = any."""
    return (rule.in_interface or "", rule.out_interface or "")


def section_rank(key: Tuple[str, str]) -> int:
    """Specificity of a pair: both interfaces 0, one 1, none 2."""
    return 2 - sum(1 for side in key if side)


def _log_until(rule_data: Dict):
    """When a traffic log asked for `log_traffic_hours` (1-24) turns itself off."""
    hours = rule_data.get("log_traffic_hours")
    return utcnow() + timedelta(hours=int(hours)) if hours else None

class FirewallOrchestrator:
    """
    Orchestrates firewall chain management and rule application.
    
    Provides a high-level interface for:
    - Managing core chains
    - Registering/unregistering module chains
    - CRUD operations on firewall rules
    - Applying rules from database
    """
    
    def __init__(self):
        self._initialized = False
    
    async def initialize(self) -> bool:
        """Startup: nothing to create, the ruleset is one nftables table
        loaded by apply_rules() (madmind keeps the boot copy)."""
        self._initialized = True
        return True
    
    # --- Module Chain Management ---
    
    async def register_module_chain(
        self,
        session: AsyncSession,
        module_id: str,
        chain_name: str,
        parent_chain: str,
        priority: int = 50,
        table_name: str = "filter"
    ) -> Optional[ModuleChain]:
        """
        Register a new chain for a module.
        
        Args:
            session: Database session
            module_id: Module identifier
            chain_name: Unique chain name (e.g., MOD_WIREGUARD_FWD)
            parent_chain: Parent chain (INPUT, OUTPUT, FORWARD)
            priority: Lower = processed first
            table_name: filter or nat
        
        Returns:
            Created ModuleChain or None on failure
        """
        # Check if chain already exists
        result = await session.execute(
            select(ModuleChain).where(ModuleChain.chain_name == chain_name)
        )
        existing = result.scalar_one_or_none()
        
        if existing:
            # Update DB record if fields changed (e.g. table fix or priority change)
            if (existing.table_name != table_name or 
                existing.parent_chain != parent_chain or 
                existing.priority != priority):
                
                existing.table_name = table_name
                existing.parent_chain = parent_chain
                existing.priority = priority
                session.add(existing)
                await session.flush()
                logger.info(f"Updated module chain {chain_name} configuration")
        else:
            # The chain itself is the module's firewall_ir hook output, jumped
            # to from the parent by priority on the next apply
            chain = ModuleChain(
                module_id=module_id,
                chain_name=chain_name,
                parent_chain=parent_chain,
                priority=priority,
                table_name=table_name
            )
            session.add(chain)
            await session.flush()

        if not existing:
            logger.info(f"Registered module chain {chain_name} for module {module_id}")
        return existing or chain
    
    async def unregister_module_chain(
        self,
        session: AsyncSession,
        chain_name: str
    ) -> bool:
        """
        Unregister a module chain (the next apply drops it from the ruleset).
        """
        result = await session.execute(
            select(ModuleChain).where(ModuleChain.chain_name == chain_name)
        )
        chain = result.scalar_one_or_none()
        
        if not chain:
            return False
        
        await session.delete(chain)
        
        logger.info(f"Unregistered module chain {chain_name}")
        return True
    
    # --- Rule Management ---
    
    async def get_all_rules(
        self,
        session: AsyncSession,
        chain: Optional[str] = None
    ) -> List[MachineFirewallRule]:
        """Get all firewall rules, optionally filtered by chain."""
        query = select(MachineFirewallRule).order_by(MachineFirewallRule.chain, *RULE_ORDER)
        
        if chain:
            query = query.where(MachineFirewallRule.chain == chain)
        
        result = await session.execute(query)
        return result.scalars().all()

    async def resolve_dnat_targets(
        self,
        session: AsyncSession,
        rules,
    ) -> Dict[uuid.UUID, Optional[str]]:
        """
        Effective to_destination (see effective_to_destination) for every DNAT
        rule in `rules`: literal-target rules resolve to their own column
        unchanged, object-target rules resolve through the referenced
        AddressObject's value — one batched query for every object referenced,
        regardless of how many rules share it. Shared by apply_rules and the
        API layer (router.py) so a DNAT's target is always computed the same
        way no matter which one is asking.
        """
        dnat_rules = [r for r in rules if r.action == "DNAT"]
        obj_ids = {r.to_destination_object_id for r in dnat_rules if r.to_destination_object_id}
        obj_values: Dict[uuid.UUID, str] = {}
        if obj_ids:
            ores = await session.execute(select(AddressObject).where(AddressObject.id.in_(obj_ids)))
            obj_values = {o.id: o.value for o in ores.scalars().all()}
        return {
            r.id: effective_to_destination(
                r, obj_values.get(r.to_destination_object_id) if r.to_destination_object_id else None
            )
            for r in dnat_rules
        }

    async def get_enabled_dnat_rules(
        self,
        session: AsyncSession
    ) -> List[MachineFirewallRule]:
        """Get enabled DNAT rules — source of the auto-generated FORWARD companions."""
        result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.table_name == "nat")
            .where(MachineFirewallRule.action == "DNAT")
            .where(MachineFirewallRule.enabled == True)
            .where(or_(
                MachineFirewallRule.to_destination.is_not(None),
                MachineFirewallRule.to_destination_object_id.is_not(None),
            ))
            .order_by(*RULE_ORDER)
        )
        return result.scalars().all()

    async def get_enabled_policy_nat_rules(
        self,
        session: AsyncSession
    ) -> List[MachineFirewallRule]:
        """Get enabled forward policies with policy_nat — source of the POSTROUTING masquerade companions."""
        result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.table_name == "filter")
            .where(MachineFirewallRule.chain == "FORWARD")
            .where(MachineFirewallRule.policy_nat == True)
            .where(MachineFirewallRule.enabled == True)
            .order_by(*RULE_ORDER)
        )
        return result.scalars().all()

    async def get_enabled_hairpin_rules(
        self,
        session: AsyncSession
    ) -> List[MachineFirewallRule]:
        """Get enabled DNAT rules with hairpin=True — source of the hairpin-NAT companions."""
        result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.table_name == "nat")
            .where(MachineFirewallRule.action == "DNAT")
            .where(MachineFirewallRule.hairpin == True)
            .where(MachineFirewallRule.enabled == True)
            .where(or_(
                MachineFirewallRule.to_destination.is_not(None),
                MachineFirewallRule.to_destination_object_id.is_not(None),
            ))
            .order_by(*RULE_ORDER)
        )
        return result.scalars().all()

    async def get_enabled_input_companion_rules(
        self,
        session: AsyncSession
    ) -> Dict[str, List[MachineFirewallRule]]:
        """
        Enabled nat/PREROUTING REDIRECT rules and DNAT rules whose target is a
        local address — source of the INPUT ACCEPT companions (both deliver to
        the gateway itself, so they traverse INPUT rather than FORWARD).
        """
        redirect_result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.table_name == "nat")
            .where(MachineFirewallRule.chain == "PREROUTING")
            .where(MachineFirewallRule.action == "REDIRECT")
            .where(MachineFirewallRule.enabled == True)
            .order_by(*RULE_ORDER)
        )
        redirect_rules = list(redirect_result.scalars().all())

        dnat_result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.table_name == "nat")
            .where(MachineFirewallRule.action == "DNAT")
            .where(MachineFirewallRule.enabled == True)
            .where(or_(
                MachineFirewallRule.to_destination.is_not(None),
                MachineFirewallRule.to_destination_object_id.is_not(None),
            ))
            .order_by(*RULE_ORDER)
        )
        dnat_candidates = list(dnat_result.scalars().all())
        dnat_targets = await self.resolve_dnat_targets(session, dnat_candidates)
        topo = await self._get_interface_topology()
        dnat_self_rules = []
        for rule in dnat_candidates:
            dest_ip, _ = naming.split_ip_port(dnat_targets.get(rule.id))
            if dest_ip and dest_ip in topo["local_ips"]:
                dnat_self_rules.append(rule)

        return {"redirect": redirect_rules, "dnat_self": dnat_self_rules}

    async def get_rule_by_id(
        self,
        session: AsyncSession,
        rule_id: uuid.UUID
    ) -> Optional[MachineFirewallRule]:
        """Get a specific rule by ID."""
        result = await session.execute(
            select(MachineFirewallRule).where(MachineFirewallRule.id == rule_id)
        )
        return result.scalar_one_or_none()

    async def _set_rule_addresses(
        self,
        session: AsyncSession,
        rule_id: uuid.UUID,
        refs: Optional[List[Dict]],
        direction: str,
    ) -> bool:
        """
        Replace the object/group references for a rule direction.

        `refs` is a list of {"object_id"|"group_id"} dicts (None = leave as is).
        Returns True if at least one non-empty reference was written (so the
        caller can null the literal source/destination column for that direction).
        """
        if refs is None:
            return False
        await session.execute(
            delete(FirewallRuleAddress).where(
                FirewallRuleAddress.rule_id == rule_id,
                FirewallRuleAddress.direction == direction,
            )
        )
        wrote = False
        for i, ref in enumerate(refs):
            obj_id = ref.get("object_id")
            grp_id = ref.get("group_id")
            if not obj_id and not grp_id:
                continue
            session.add(FirewallRuleAddress(
                rule_id=rule_id,
                direction=direction,
                object_id=uuid.UUID(obj_id) if obj_id else None,
                group_id=uuid.UUID(grp_id) if grp_id else None,
                order=i,
            ))
            wrote = True
        await session.flush()
        return wrote
    
    async def create_rule(
        self,
        session: AsyncSession,
        rule_data: Dict,
        apply: bool = True,
    ) -> MachineFirewallRule:
        """
        Create a new firewall rule.
        Automatically assigns order (appends to end of chain).
        """
        await lock_edits(session)
        chain = rule_data.get("chain", "INPUT")
        table_name = rule_data.get("table_name", "filter")

        # Get max order for this (table, chain) — chains like FORWARD exist in
        # multiple tables and must not share numbering
        result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.chain == chain)
            .where(MachineFirewallRule.table_name == table_name)
            .order_by(MachineFirewallRule.order.desc())
            .limit(1)
        )
        last_rule = result.scalar_one_or_none()
        max_order = last_rule.order if last_rule else -1
        
        rule = MachineFirewallRule(
            chain=chain,
            action=rule_data.get("action", "ACCEPT"),
            protocol=rule_data.get("protocol"),
            source=rule_data.get("source"),
            destination=rule_data.get("destination"),
            port=rule_data.get("port"),
            in_interface=rule_data.get("in_interface"),
            out_interface=rule_data.get("out_interface"),
            state=rule_data.get("state"),
            limit_rate=rule_data.get("limit_rate"),
            limit_burst=rule_data.get("limit_burst"),
            to_destination=rule_data.get("to_destination"),
            to_destination_object_id=(
                uuid.UUID(rule_data["to_destination_object_id"])
                if rule_data.get("to_destination_object_id") else None
            ),
            to_destination_port=rule_data.get("to_destination_port"),
            to_source=rule_data.get("to_source"),
            nat_pool_id=uuid.UUID(rule_data["nat_pool_id"]) if rule_data.get("nat_pool_id") else None,
            to_ports=rule_data.get("to_ports"),
            log_prefix=rule_data.get("log_prefix"),
            log_level=rule_data.get("log_level"),
            reject_with=rule_data.get("reject_with"),
            comment=rule_data.get("comment"),
            table_name=table_name,
            order=max_order + 1,
            enabled=rule_data.get("enabled", True),
            policy_nat=rule_data.get("policy_nat", False),
            # NOTE: was missing entirely before this fix — every hairpin-enabled
            # DNAT created via POST /firewall/rules silently persisted as
            # hairpin=False regardless of what the client sent.
            hairpin=rule_data.get("hairpin", False),
            log_blocked=bool(rule_data.get("log_blocked", False)),
            log_traffic=bool(rule_data.get("log_traffic", False)),
            log_traffic_until=_log_until(rule_data) if rule_data.get("log_traffic") else None,
        )
        
        session.add(rule)
        await session.flush()
        await session.refresh(rule)

        # Object/group references (multi-select). When present they take
        # precedence over the literal source/destination column.
        if await self._set_rule_addresses(session, rule.id, rule_data.get("source_refs"), "source"):
            rule.source = None
        if await self._set_rule_addresses(session, rule.id, rule_data.get("destination_refs"), "destination"):
            rule.destination = None
        session.add(rule)
        await session.flush()
        # Addresses are objects: a written one (rule import, internal caller)
        # becomes an object reference
        await literals_to_objects(session, rule)

        # Apply rules (callers creating several at once apply once at the end)
        if apply:
            await self.apply_rules(session)

        logger.info(f"Created firewall rule {rule.id}")
        return rule
    
    async def update_rule(
        self,
        session: AsyncSession,
        rule_id: uuid.UUID,
        rule_data: Dict
    ) -> Optional[MachineFirewallRule]:
        """Update an existing firewall rule."""
        await lock_edits(session)
        rule = await self.get_rule_by_id(session, rule_id)
        if not rule:
            return None

        old_place = (rule.table_name, rule.chain)
        old_pair = section_key(rule)

        # Update fields (source_refs/destination_refs are not model columns and
        # are handled separately below). `order` is never taken from the
        # payload: positions change only through the reorder endpoints.
        for key, value in rule_data.items():
            if key == "order":
                continue
            # to_destination_object_id is a UUID column; the API layer only
            # ever hands this loop a plain str (see MachineFirewallRuleUpdate).
            if key in ("to_destination_object_id", "nat_pool_id") and isinstance(value, str):
                value = uuid.UUID(value)
            if hasattr(rule, key):
                setattr(rule, key, value)

        # A rule that changes chain (or table), or a forward policy that
        # changes interface pair, lands in a new list: it goes to its end, as
        # a new rule would. Keeping the old `order` collided with a rule of
        # the new chain (duplicate positions, ambiguous evaluation order) and
        # put a moved policy at an arbitrary place inside its new group,
        # possibly above or below a DROP the admin never looked at.
        new_place = (rule.table_name, rule.chain)
        moved = new_place != old_place or (
            new_place == ("filter", "FORWARD") and section_key(rule) != old_pair
        )
        if moved:
            last = (await session.execute(
                select(func.max(MachineFirewallRule.order))
                .where(MachineFirewallRule.table_name == rule.table_name)
                .where(MachineFirewallRule.chain == rule.chain)
                .where(MachineFirewallRule.id != rule.id)
            )).scalar()
            rule.order = (last if last is not None else -1) + 1

        # Traffic log end: from the hours sent; gone with the log
        if "log_traffic_hours" in rule_data:
            rule.log_traffic_until = _log_until(rule_data)
        if not rule.log_traffic:
            rule.log_traffic_until = None

        rule.updated_at = utcnow()
        session.add(rule)
        await session.flush()
        if moved:
            await self.renumber_chain(session, *old_place)
            await self.renumber_chain(session, *new_place)

        # Object/group references: replace when explicitly provided
        if "source_refs" in rule_data:
            if await self._set_rule_addresses(session, rule.id, rule_data.get("source_refs"), "source"):
                rule.source = None
        if "destination_refs" in rule_data:
            if await self._set_rule_addresses(session, rule.id, rule_data.get("destination_refs"), "destination"):
                rule.destination = None
        session.add(rule)
        await session.flush()
        await literals_to_objects(session, rule)
        await session.refresh(rule)

        # Apply rules
        await self.apply_rules(session)

        logger.info(f"Updated firewall rule {rule.id}")
        return rule
    
    async def delete_rule(
        self,
        session: AsyncSession,
        rule_id: uuid.UUID
    ) -> bool:
        """Delete a firewall rule."""
        await lock_edits(session)
        rule = await self.get_rule_by_id(session, rule_id)
        if not rule:
            return False
        
        chain = rule.chain
        table_name = rule.table_name
        if not await self.lock_rules(session, [rule_id]):
            return False  # deleted by someone else meanwhile
        # Remove the rule's object/group references and counter row first
        # (no DB-level cascade)
        await session.execute(
            delete(FirewallRuleAddress).where(FirewallRuleAddress.rule_id == rule_id)
        )
        await session.execute(
            delete(RuleCounter).where(RuleCounter.rule_id == rule_id)
        )
        await session.delete(rule)
        await session.flush()

        # Reorder remaining rules in the same (table, chain)
        await self.renumber_chain(session, table_name, chain)

        # Apply rules
        return await self.apply_rules(session)
        
    @staticmethod
    async def lock_rules(session: AsyncSession, rule_ids=None) -> list:
        """
        Lock rules (all of them without `rule_ids`) about to be deleted, before
        their counter rows are: a counters snapshot running meanwhile (every 5
        minutes, or the firewall page open) would otherwise add the counter
        row again in between, and the rule could not be deleted. Their ids.
        """
        await lock_edits(session)
        query = select(MachineFirewallRule.id).order_by(MachineFirewallRule.id).with_for_update()
        if rule_ids is not None:
            query = query.where(MachineFirewallRule.id.in_(rule_ids))
        return list((await session.execute(query)).scalars().all())

    async def chain_rules_ordered(
        self, session: AsyncSession, table_name: str, chain: str
    ) -> List[MachineFirewallRule]:
        """
        The rules of one (table, chain) in position order. Ties (positions
        restored from an archive, or left by older versions) are broken by
        creation time and id, the same way every evaluation-order query does,
        so the engine, the views and a reorder never disagree on them.
        """
        result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.chain == chain)
            .where(MachineFirewallRule.table_name == table_name)
            .order_by(*RULE_ORDER)
        )
        return list(result.scalars().all())

    async def renumber_chain(self, session: AsyncSession, table_name: str, chain: str) -> List[MachineFirewallRule]:
        """Make the positions of one (table, chain) contiguous (0..n-1), keeping their order."""
        rules = await self.chain_rules_ordered(session, table_name, chain)
        for i, r in enumerate(rules):
            if r.order != i:
                r.order = i
                session.add(r)
        await session.flush()
        return rules

    async def delete_all_rules(self, session: AsyncSession) -> bool:
        """
        Delete ALL firewall rules.
        Used for full config restore/replace.
        """
        await self.lock_rules(session)
        await session.execute(delete(FirewallRuleAddress))
        await session.execute(delete(RuleCounter))
        await session.execute(delete(MachineFirewallRule))
        await session.flush()

        # Apply (clear) rules
        await self.apply_rules(session)
        
        logger.info("Deleted ALL firewall rules")
        return True

    
    async def reorder_rules(
        self,
        session: AsyncSession,
        orders: List[Dict]
    ) -> bool:
        """
        Update rule ordering.
        
        Args:
            orders: List of {"id": str, "order": int}
        """
        await lock_edits(session)
        for item in orders:
            rule_id = uuid.UUID(item["id"]) if isinstance(item["id"], str) else item["id"]
            await session.execute(
                update(MachineFirewallRule)
                .where(MachineFirewallRule.id == rule_id)
                .values(order=item["order"], updated_at=utcnow())
            )
        
        await session.flush()
        
        # Apply rules
        await self.apply_rules(session)
        
        return True
    
    async def _get_lan_interfaces(self) -> List[Tuple[str, List[str]]]:
        """
        Return list of (iface_name, [ip, ...]) for all physical LAN interfaces.
        Excludes WAN (default route interface) and loopback.
        """
        return (await self._get_interface_topology())["lan_interfaces"]

    async def _get_interface_topology(self) -> Dict:
        """
        Resolve live network topology once per apply: LAN interfaces/subnets, WAN
        IPs, and every IPv4 address owned by a physical interface. Backs the
        hairpin-NAT companions (need each LAN subnet + which one contains a given
        target) and the DNAT/REDIRECT-to-self INPUT companions (need "is this
        address one of ours"). NetworkService already excludes loopback/virtual
        interfaces, so local_ips never includes 127.0.0.1 — that's fine, a DNAT
        to loopback is rejected outright by protected_ports.py Guard B.
        NetworkService.get_interfaces() is synchronous — runs in executor.
        """
        from core.network.service import NetworkService
        from core.network.utils import get_default_interface

        wan_iface = get_default_interface()
        loop = asyncio.get_event_loop()
        all_ifaces = await loop.run_in_executor(None, NetworkService().get_interfaces)

        lan_interfaces: List[Tuple[str, List[str]]] = []
        lan_networks: List[ipaddress.IPv4Network] = []
        wan_ips: List[str] = []
        local_ips: set = set()

        for iface in all_ifaces:
            name = iface.get("name", "")
            if not name:
                continue
            ips = iface.get("addresses", [])
            local_ips.update(ips)

            is_wan = name == wan_iface
            if is_wan:
                wan_ips.extend(ips)
            elif ips:
                lan_interfaces.append((name, ips))

            # Subnets are only meaningful for the LAN side (hairpin scoping).
            if is_wan:
                continue
            for entry in iface.get("addr_info", []):
                ip, netmask = entry.get("address"), entry.get("netmask")
                if not ip or not netmask:
                    continue  # e.g. point-to-point links report no netmask
                try:
                    net = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                except ValueError:
                    continue
                if net not in lan_networks:
                    lan_networks.append(net)

        return {
            "lan_interfaces": lan_interfaces,
            "lan_networks": lan_networks,
            "wan_ips": wan_ips,
            "local_ips": local_ips,
            "wan_interface": wan_iface,
        }

    async def _build_address_plan(self, session: AsyncSession, rules):
        """
        Assemble the address sets and resolve each rule direction's address
        references into an effective 'set:<name>' token (ir.py turns both into
        nft sets).

        Every address object and group is materialized for as long as it exists
        (independent of rule references), so its set is visible/populated even
        before any policy uses it. Per-rule aggregate list:sets are added only
        for directions with >1 reference.

        Returns (eff_map, plan):
          eff_map: {rule_id: (eff_source|None, eff_destination|None)}
          plan:    {"objects": {ref_key: {...}}, "groups": {...}, "rule_sets": {...}}
        """
        # --- All objects and groups (so every set is materialized) ---
        ores = await session.execute(select(AddressObject))
        obj_by_id: Dict[uuid.UUID, AddressObject] = {o.id: o for o in ores.scalars().all()}

        gres = await session.execute(select(AddressGroup))
        group_objs: Dict[uuid.UUID, AddressGroup] = {g.id: g for g in gres.scalars().all()}

        group_members: Dict[uuid.UUID, List[uuid.UUID]] = {}
        if group_objs:
            mres = await session.execute(select(AddressGroupMember))
            for m in mres.scalars().all():
                if m.member_object_id:
                    group_members.setdefault(m.group_id, []).append(m.member_object_id)

        def _obj_dict(o: AddressObject) -> dict:
            ips = None
            if o.resolved_ips:
                try:
                    ips = json.loads(o.resolved_ips)
                except Exception:
                    ips = None
            return {"ref_key": o.ref_key, "type": o.type, "value": o.value,
                    "enabled": o.enabled, "resolved_ips": ips}

        plan_objects = {o.ref_key: _obj_dict(o) for o in obj_by_id.values()}
        plan_groups = {
            g.ref_key: {
                "enabled": g.enabled,
                "member_object_keys": [
                    obj_by_id[mid].ref_key for mid in group_members.get(gid, [])
                    if mid in obj_by_id
                ],
            }
            for gid, g in group_objs.items()
        }
        plan_rule_sets: Dict[str, list] = {}
        eff: Dict[uuid.UUID, list] = {}

        # --- Effective per-direction tokens from rule references ---
        rule_ids = [r.id for r in rules]
        if rule_ids:
            ra_result = await session.execute(
                select(FirewallRuleAddress)
                .where(FirewallRuleAddress.rule_id.in_(rule_ids))
                .order_by(FirewallRuleAddress.order)
            )
            by_dir: Dict[tuple, list] = {}
            for ra in ra_result.scalars().all():
                by_dir.setdefault((ra.rule_id, ra.direction), []).append(ra)

            for (rid, direction), ra_list in by_dir.items():
                valid = [
                    ra for ra in ra_list
                    if (ra.object_id in obj_by_id) or (ra.group_id in group_objs)
                ]
                if not valid:
                    continue
                if len(valid) == 1:
                    ra = valid[0]
                    if ra.object_id:
                        set_name = addresses.object_leaf_set_name(obj_by_id[ra.object_id].ref_key)
                    else:
                        set_name = addresses.group_set_name(group_objs[ra.group_id].ref_key)
                else:
                    # per-rule aggregate: flatten everything to leaf object sets
                    set_name = addresses.rule_set_name(rid, direction)
                    leaf_names, seen = [], set()
                    for ra in valid:
                        # A disabled group is empty, as when it is referenced alone
                        # (sync_referenced); a disabled object's leaf set is empty too
                        if ra.object_id:
                            member_ids = [ra.object_id]
                        elif group_objs[ra.group_id].enabled:
                            member_ids = group_members.get(ra.group_id, [])
                        else:
                            member_ids = []
                        for mid in member_ids:
                            if mid in obj_by_id:
                                nm = addresses.object_leaf_set_name(obj_by_id[mid].ref_key)
                                if nm not in seen:
                                    seen.add(nm)
                                    leaf_names.append(nm)
                    plan_rule_sets[set_name] = leaf_names
                slot = eff.setdefault(rid, [None, None])
                slot[0 if direction == "source" else 1] = f"set:{set_name}"

        eff_map = {rid: (s, d) for rid, (s, d) in eff.items()}
        plan = {"objects": plan_objects, "groups": plan_groups, "rule_sets": plan_rule_sets}
        return eff_map, plan

    async def sync_forward_sections(self, session: AsyncSession) -> List[Tuple[str, str]]:
        """
        Make ForwardSection match the filter/FORWARD rules (disabled ones
        included, so a group keeps its place while its rules are off) and
        return the pairs in evaluation order.

        - A pair without a section is inserted by specificity: before the first
          less specific group, so a broad group never shadows a new narrow one.
          When there are no sections at all (fresh install, restored archive)
          the pairs keep the order of their first rule instead — the order the
          engine used before groups had their own position.
        - A section without rules is removed.
        Runs inside the apply lock; the caller commits.
        """
        result = await session.execute(
            select(MachineFirewallRule)
            .where(MachineFirewallRule.table_name == "filter", MachineFirewallRule.chain == "FORWARD")
            .order_by(*RULE_ORDER)
        )
        used: List[Tuple[str, str]] = []
        for rule in result.scalars().all():
            key = section_key(rule)
            if key not in used:
                used.append(key)

        # Sorted here, not by the query: positions changed in this session
        # (PUT /sections/order) are not flushed yet (no autoflush)
        rows = sorted(
            (await session.execute(select(ForwardSection))).scalars().all(),
            key=lambda r: r.position,
        )
        seeding = not rows
        ordered: List[ForwardSection] = []
        for row in rows:
            if (row.in_interface, row.out_interface) in used:
                ordered.append(row)
            else:
                await session.delete(row)
        known = {(r.in_interface, r.out_interface) for r in ordered}
        for key in used:
            if key in known:
                continue
            row = ForwardSection(in_interface=key[0], out_interface=key[1])
            session.add(row)
            if seeding:
                ordered.append(row)
            else:
                rank = section_rank(key)
                idx = next(
                    (i for i, r in enumerate(ordered)
                     if section_rank((r.in_interface, r.out_interface)) > rank),
                    len(ordered),
                )
                ordered.insert(idx, row)
        for i, row in enumerate(ordered):
            row.position = i
        await session.flush()
        return [(r.in_interface, r.out_interface) for r in ordered]

    async def apply_rules(self, session: AsyncSession, version_kind: str = "apply",
                          confirm: Optional[bool] = None, message: Optional[str] = None) -> bool:
        """
        Serialized: two rebuilds interleaving at an await would each restore
        chains computed from a different snapshot of the DB, and the last
        writer could be the older one.

        A successful apply records a configuration version (core.versions)
        when the state changed since the last one.

        Commit-confirm (core.firewall.commit): a change made by a person
        (version_kind apply or rollback, an actor that is not a manager or the
        system) that touches how the machine is reached is loaded pending:
        it goes back by itself unless confirmed. confirm=False forces a
        confirmed load, True asks for a pending one when it applies.
        """
        from . import commit
        from core.versions.service import record_quietly
        if confirm is None:
            confirm = commit.wants_confirm(version_kind)
        await lock_edits(session)
        async with resource_lock("firewall:apply"):
            reply = await self._apply_rules(session, confirm=confirm)
            pending_until = commit.deadline(reply)
            await record_quietly(session, version_kind, pending_until=pending_until, message=message)
            if pending_until is not None:
                await commit.pending_started(pending_until)
            return True

    async def _apply_rules(self, session: AsyncSession, confirm: bool = False) -> dict:
        """
        Load the ruleset built from the database: the IP pool addresses on
        the interfaces (ARP replies) and the FORWARD groups in step with the
        rules first, then the whole table inet madmin through madmind in one
        nft transaction (nft_engine.apply). Raises FirewallError on failure;
        the previous ruleset stays in place. Returns madmind's reply.
        """
        pools = (await session.execute(select(NatPool))).scalars().all()
        await natpool.reconcile(pools)
        await self.sync_forward_sections(session)
        # traffic log: every logging rule has its mark before the ruleset is built
        from core.traffic.service import ensure_traffic_ids
        await ensure_traffic_ids(session)
        return await nft_engine.apply(session, self, confirm=confirm)

    async def snapshot_counters(self, session: AsyncSession, zero_baseline: bool = False, wait: bool = False) -> None:
        """
        Accumulate live kernel packet/byte counters into the durable
        RuleCounter table (see models.RuleCounter for why this exists —
        kernel counters are zeroed every time the table is loaded again).

        Called from two places:
        - nft_engine.apply(), just before madmind replaces the table: captures
          the counts the reload is about to discard (then rebaseline_counters).
        - GET /firewall/counters (zero_baseline=False): a plain delta-accumulate
          against current kernel state, so the UI sees fresh totals on page
          load without waiting for the next apply.

        No-ops (does not touch window_start/updated_at) when
        nft_engine.read_counters() returns nothing — mock mode, or madmind
        not answering — never misreadable as "traffic
        stopped", just "nothing new to accumulate this round". The same while
        another transaction has a snapshot not committed yet, unless `wait`
        (an apply: the counts would be lost with the table it replaces).
        """
        # Serialized: the GET endpoint and an apply would otherwise both read the
        # same baseline and add the same delta twice
        async with resource_lock("firewall:counters"):
            if await lock_counters(session, wait):
                await self._snapshot_counters(session, zero_baseline)

    async def rebaseline_counters(self, session: AsyncSession) -> None:
        """The kernel counters were just zeroed (nftables table replaced):
        the next snapshot counts from 0."""
        async with resource_lock("firewall:counters"):
            # A row locked belongs to a rule being deleted by a request, which
            # may wait for this apply to end: never waited for
            rows = await session.execute(
                select(RuleCounter).order_by(RuleCounter.rule_id).with_for_update(skip_locked=True))
            for counter in rows.scalars().all():
                counter.last_packets = 0
                counter.last_bytes = 0
            await session.flush()

    async def _snapshot_counters(self, session: AsyncSession, zero_baseline: bool) -> None:
        live = await nft_engine.read_counters()
        if not live:
            return

        # Rows locked by someone else are left to the next round (a rule being
        # deleted, see rebaseline_counters), never waited for
        result = await session.execute(
            select(RuleCounter).order_by(RuleCounter.rule_id).with_for_update(skip_locked=True))
        existing = {c.rule_id: c for c in result.scalars().all()}
        counted = set((await session.execute(select(RuleCounter.rule_id))).scalars().all())

        # A rule_id read from the (pre-flush) kernel may no longer have a
        # MachineFirewallRule: this runs from apply_rules() *after* delete_rule()
        # already removed both the DB row and its RuleCounter, but *before* the
        # flush that would drop the tag from the kernel too — the deleted
        # rule's old comment tag is still live in this read. Only rules that
        # still exist may get a fresh counter row (the FK would reject one
        # for a vanished rule_id); a delta for a since-deleted rule is simply
        # dropped, which is correct — nothing left in the UI to show it on.
        # The key share lock is the one the FK takes: a rule being deleted is
        # skipped, and none can be deleted before this row is committed.
        valid_ids = set((await session.execute(
            select(MachineFirewallRule.id).where(MachineFirewallRule.id.not_in(counted))
            .with_for_update(read=True, key_share=True, skip_locked=True)
        )).scalars().all())

        now = utcnow()
        for rule_id_str, (pkts, byte_count) in live.items():
            try:
                rule_id = uuid.UUID(rule_id_str)
            except ValueError:
                continue
            counter = existing.get(rule_id)
            if counter is None:
                if rule_id not in valid_ids:
                    continue
                counter = RuleCounter(rule_id=rule_id, window_start=now)
                session.add(counter)
                existing[rule_id] = counter

            if pkts < counter.last_packets or byte_count < counter.last_bytes:
                # Kernel counters were reset by something other than our own
                # flush (the table loaded by someone else, reboot before this ran, ...) —
                # the live values themselves are the delta.
                delta_p, delta_b = pkts, byte_count
            else:
                delta_p = pkts - counter.last_packets
                delta_b = byte_count - counter.last_bytes

            counter.packets += delta_p
            counter.bytes += delta_b
            counter.last_packets = pkts
            counter.last_bytes = byte_count
            # updated_at is "last used", not "last polled" — only advance it
            # when this round actually saw new traffic, so a rule with zero
            # hits since the previous snapshot doesn't look freshly active.
            if delta_p or delta_b:
                counter.updated_at = now
                session.add(RuleTrafficSample(rule_id=rule_id, ts=now, packets=delta_p, bytes=delta_b))

        if zero_baseline:
            # The imminent restore_all() flush is about to zero every kernel
            # counter; rebaseline last_* to 0 now so it stays truthful (the
            # reset-detection branch above would also handle a stale nonzero
            # baseline correctly, but this keeps the row consistent with what
            # the kernel will actually read as immediately after the flush).
            for counter in existing.values():
                counter.last_packets = 0
                counter.last_bytes = 0

        await session.flush()

    async def resync_addresses(self, session: AsyncSession) -> bool:
        """After address object/group changes: the sets are part of the
        nftables table, so it is loaded again like any other change (a
        version recorded, confirmation when the panel's reachability moves)."""
        return await self.apply_rules(session)


# Singleton instance
firewall_orchestrator = FirewallOrchestrator()
