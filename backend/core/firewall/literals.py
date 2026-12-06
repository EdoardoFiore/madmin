"""
Rule addresses are address objects (FortiGate style).

The API refuses a written source/destination on a rule (router), except in
the chains MADMIN fills itself (SYSTEM_CHAINS). What still
carries one is converted here: archives and rule exports from older versions,
rules stored before 2.4.0 (core schema step 0002) and internal callers. A
written address becomes an enabled cidr object with the same value (reused
if one exists, created otherwise) referenced by the rule, and the rule's
literal column is cleared. The ruleset is the same: one address, one set.
"""
import logging

from sqlalchemy import select
from sqlmodel.ext.asyncio.session import AsyncSession

from . import addresses
from .models import AddressObject, FirewallRuleAddress, MachineFirewallRule

logger = logging.getLogger(__name__)

DIRECTIONS = ("source", "destination")
# Chains whose addresses MADMIN writes itself from the topology, not user
# addresses: the LAN isolation matrix (destination = a LAN's gateway address)
SYSTEM_CHAINS = frozenset({"GW_EXCEPTIONS"})
CREATED_DESCRIPTION = "Creato da un indirizzo scritto in una regola"


async def _unique_ref_key(session: AsyncSession) -> str:
    for _ in range(32):
        key = addresses.new_ref_key()
        if (await session.execute(select(AddressObject.id).where(AddressObject.ref_key == key))).first() is None:
            return key
    raise RuntimeError("no free address object ref_key")


async def object_for_literal(session: AsyncSession, value: str) -> AddressObject:
    """The enabled cidr object for a written address, created if missing. Raises ValueError."""
    norm = addresses.normalize_cidr(value)
    existing = (await session.execute(
        select(AddressObject)
        .where(AddressObject.type == "cidr", AddressObject.value == norm, AddressObject.enabled == True)  # noqa: E712
        .order_by(AddressObject.created_at)
    )).scalars().first()
    if existing:
        return existing

    base = norm[:-3] if norm.endswith("/32") else norm
    name, n = base, 2
    while (await session.execute(select(AddressObject.id).where(AddressObject.name == name))).first():
        name = f"{base} ({n})"
        n += 1
    obj = AddressObject(
        ref_key=await _unique_ref_key(session), name=name, type="cidr", value=norm,
        description=CREATED_DESCRIPTION, enabled=True,
    )
    session.add(obj)
    await session.flush()
    logger.info(f"Address object '{name}' created for a written rule address ({norm})")
    return obj


async def literals_to_objects(session: AsyncSession, rule: MachineFirewallRule) -> bool:
    """
    Move the rule's written source/destination into object references.
    A direction that already has references keeps them (they won over the
    literal anyway). Returns True when the rule changed; the caller commits.
    """
    if rule.chain in SYSTEM_CHAINS:
        return False
    changed = False
    for direction in DIRECTIONS:
        value = getattr(rule, direction)
        if not value:
            continue
        has_refs = (await session.execute(
            select(FirewallRuleAddress.id).where(
                FirewallRuleAddress.rule_id == rule.id, FirewallRuleAddress.direction == direction,
            ).limit(1)
        )).first() is not None
        if not has_refs:
            obj = await object_for_literal(session, value)
            session.add(FirewallRuleAddress(rule_id=rule.id, direction=direction, object_id=obj.id, order=0))
        setattr(rule, direction, None)
        session.add(rule)
        changed = True
    if changed:
        await session.flush()
    return changed


async def convert_all(session: AsyncSession) -> int:
    """Every stored rule with a written address. Returns how many changed."""
    rules = (await session.execute(
        select(MachineFirewallRule).where(
            MachineFirewallRule.chain.not_in(SYSTEM_CHAINS),
            (MachineFirewallRule.source.is_not(None) & (MachineFirewallRule.source != ""))
            | (MachineFirewallRule.destination.is_not(None) & (MachineFirewallRule.destination != "")),
        )
    )).scalars().all()
    count = 0
    for rule in rules:
        try:
            if await literals_to_objects(session, rule):
                count += 1
        except ValueError as e:
            # not an IPv4 address/CIDR (never accepted by the API): the rule
            # is disabled rather than left matching something else
            logger.warning(f"Rule {rule.id}: written address not convertible ({e}), rule disabled")
            rule.source = rule.destination = None
            rule.enabled = False
            session.add(rule)
            count += 1
    await session.flush()
    return count
