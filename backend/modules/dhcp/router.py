"""
DHCP Module - API Router

FastAPI endpoints for DHCP server management.
"""
import asyncio
import logging
from typing import List, Optional
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from core.database import get_session
from core.auth.models import User
from core.auth.dependencies import require_permission

from .models import (
    DhcpSubnet, DhcpHost, DhcpOption,
    DhcpSubnetCreate, DhcpSubnetRead, DhcpSubnetUpdate,
    DhcpHostCreate, DhcpHostRead, DhcpHostUpdate,
    DhcpOptionCreate, DhcpOptionRead,
    DhcpLeaseInfo, DhcpServiceStatus
)
from .service import dhcp_service
from . import sync as dhcpsync
from core.network.service import NetworkService
from core.network.utils import get_default_interface

logger = logging.getLogger(__name__)
router = APIRouter()


# ============================================================
#  SYSTEM / SERVICE
# ============================================================

async def _apply(session: AsyncSession, what: str) -> None:
    """The configuration to madmind after a change already committed (Kea
    reloads when it runs). Not applied: logged, shown by /status, and the
    next apply (or madmind's start) carries it."""
    try:
        reply = await dhcpsync.apply(session)
    except dhcpsync.DhcpSyncError as e:
        logger.error(f"DHCP: configuration not applied after {what}: {e}")
        return
    ok, msg = dhcpsync.message(reply)
    if not ok:
        logger.error(f"DHCP: configuration not applied after {what}: {msg}")


async def _run(session: AsyncSession, ok: str, restart: bool = False) -> dict:
    """Kea running on the current configuration; the desired state kept
    (madmind starts it again at boot)."""
    result = await session.execute(
        select(DhcpSubnet).where(DhcpSubnet.enabled == True)  # noqa: E712
    )
    enabled = result.scalars().all()
    if not enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Impossibile avviare: nessuna subnet abilitata configurata"
        )
    valid, msg = dhcp_service.validate_subnet_interface_match(enabled, NetworkService.get_interfaces())
    if not valid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Errore configurazione: {msg}")
    try:
        reply = await dhcpsync.apply(session, running=True, restart=restart)
    except dhcpsync.DhcpSyncError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"madmind: {e}")
    success, msg = dhcpsync.message(reply, ok)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
    settings = await dhcp_service.get_or_create_settings(session)
    settings.service_enabled = True
    await session.commit()
    return {"message": msg}


@router.get("/status", response_model=DhcpServiceStatus)
async def get_status(
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.view"))
):
    """Get DHCP service status and statistics."""
    live = await dhcpsync.status()
    settings = await dhcp_service.get_or_create_settings(session)

    result = await session.execute(select(func.count(DhcpSubnet.id)))
    total_subnets = result.scalar() or 0
    result = await session.execute(select(func.count(DhcpHost.id)))
    total_hosts = result.scalar() or 0
    leases = await dhcpsync.leases()

    uptime = live.get("uptime")
    return DhcpServiceStatus(
        running=bool(live.get("active")),
        enabled=settings.service_enabled,
        uptime=f"{uptime} s" if uptime is not None else None,
        total_subnets=total_subnets,
        total_hosts=total_hosts,
        total_leases=len(leases),
        config_valid=None if live.get("state") == "unknown" else not live.get("error"),
        error=live.get("error"),
    )


@router.get("/interfaces")
async def get_interfaces(
    _user: User = Depends(require_permission("dhcp.view"))
):
    """List available network interfaces, the WAN (default-route interface)
    marked with `default_route` as /api/network/interfaces does: the views
    leave it out of the subnet's interface choice."""
    interfaces = await asyncio.to_thread(NetworkService.get_interfaces)
    default_if = await asyncio.to_thread(get_default_interface)
    for iface in interfaces:
        iface["default_route"] = iface.get("name") == default_if
    return {"interfaces": interfaces}


@router.post("/apply")
async def apply_config(
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Configuration to madmind and Kea restarted on it."""
    return await _run(session, "Configurazione applicata e servizio riavviato", restart=True)


@router.post("/start")
async def start_service(
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Start the DHCP server (configuration written and tested first)."""
    return await _run(session, "Servizio DHCP avviato")


@router.post("/stop")
async def stop_service(
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Stop DHCP service."""
    # Block stopping while a managed LAN subnet is active (VMs rely on it)
    managed_count = (await session.execute(
        select(func.count(DhcpSubnet.id)).where(
            DhcpSubnet.managed == True,  # noqa: E712
            DhcpSubnet.enabled == True   # noqa: E712
        )
    )).scalar() or 0
    if managed_count > 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DHCP non arrestabile: una LAN gestita è attiva e dipende dal servizio"
        )

    try:
        reply = await dhcpsync.apply(session, running=False)
    except dhcpsync.DhcpSyncError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"madmind: {e}")
    if reply.get("error") and (await dhcpsync.status()).get("active"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reply["error"])
    # Persist desired state: must stay DOWN across restarts
    settings = await dhcp_service.get_or_create_settings(session)
    settings.service_enabled = False
    await session.commit()
    return {"message": "Servizio DHCP arrestato"}


@router.post("/restart")
async def restart_service(
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Restart the DHCP server (configuration written again)."""
    return await _run(session, "Servizio DHCP riavviato", restart=True)


@router.get("/config/preview")
async def preview_config(
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """kea-dhcp4.conf as madmind would write it, without applying."""
    try:
        return {"config": await dhcpsync.render(session)}
    except dhcpsync.DhcpSyncError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"madmind: {e}")


@router.get("/config/validate")
async def validate_config(
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Whether Kea took the last configuration."""
    live = await dhcpsync.status()
    if live.get("state") == "unknown":
        return {"valid": False, "message": "madmind non raggiungibile"}
    if live.get("error"):
        return {"valid": False, "message": live["error"]}
    return {"valid": True, "message": "Configurazione accettata da Kea"}


# ============================================================
#  SUBNETS
# ============================================================

@router.get("/subnets", response_model=List[DhcpSubnetRead])
async def list_subnets(
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.view"))
):
    """List all DHCP subnets."""
    result = await session.execute(select(DhcpSubnet))
    subnets = result.scalars().all()
    leases = await dhcpsync.leases()

    response = []
    for subnet in subnets:
        # Count hosts
        host_result = await session.execute(
            select(func.count(DhcpHost.id)).where(
                DhcpHost.subnet_id == subnet.id
            )
        )
        host_count = host_result.scalar() or 0

        active_leases = len(dhcpsync.in_network(leases, subnet.network))

        response.append(DhcpSubnetRead(
            id=subnet.id,
            name=subnet.name,
            network=subnet.network,
            range_start=subnet.range_start,
            range_end=subnet.range_end,
            gateway=subnet.gateway,
            dns_servers=subnet.dns_servers,
            domain_name=subnet.domain_name,
            interface=subnet.interface,
            lease_time=subnet.lease_time,
            max_lease_time=subnet.max_lease_time,
            enabled=subnet.enabled,
            managed=subnet.managed,
            created_at=subnet.created_at,
            host_count=host_count,
            active_leases=active_leases
        ))

    return response


@router.post("/subnets", response_model=DhcpSubnetRead,
             status_code=status.HTTP_201_CREATED)
async def create_subnet(
    data: DhcpSubnetCreate,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Create a new DHCP subnet."""
    # Validate IP range
    valid, msg = dhcp_service.validate_ip_range(
        data.range_start, data.range_end, data.network
    )
    if not valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=msg
        )

    # Validate gateway in subnet
    if not dhcp_service.validate_ip_in_subnet(data.gateway, data.network):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Gateway {data.gateway} is not in subnet {data.network}"
        )

    subnet = DhcpSubnet(**data.dict())
    session.add(subnet)
    await session.commit()
    await session.refresh(subnet)
    await _apply(session, "subnet create")

    return DhcpSubnetRead(
        **subnet.dict(),
        host_count=0,
        active_leases=0
    )


@router.get("/subnets/{subnet_id}", response_model=DhcpSubnetRead)
async def get_subnet(
    subnet_id: UUID,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.view"))
):
    """Get a single subnet by ID."""
    result = await session.execute(
        select(DhcpSubnet).where(DhcpSubnet.id == subnet_id)
    )
    subnet = result.scalar_one_or_none()
    if not subnet:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Subnet not found"
        )

    # Count hosts
    host_result = await session.execute(
        select(func.count(DhcpHost.id)).where(
            DhcpHost.subnet_id == subnet.id
        )
    )
    host_count = host_result.scalar() or 0

    subnet_leases = dhcpsync.in_network(await dhcpsync.leases(), subnet.network)

    return DhcpSubnetRead(
        **subnet.dict(),
        host_count=host_count,
        active_leases=len(subnet_leases)
    )


@router.patch("/subnets/{subnet_id}", response_model=DhcpSubnetRead)
async def update_subnet(
    subnet_id: UUID,
    data: DhcpSubnetUpdate,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Update a subnet."""
    result = await session.execute(
        select(DhcpSubnet).where(DhcpSubnet.id == subnet_id)
    )
    subnet = result.scalar_one_or_none()
    if not subnet:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Subnet not found"
        )

    update_data = data.dict(exclude_unset=True)

    # Managed subnet: editable but not tamperable
    if subnet.managed:
        if update_data.get("enabled") is False:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Subnet LAN gestita: non può essere disabilitata"
            )
        locked = {"gateway", "network", "interface"} & set(update_data.keys())
        if locked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Subnet LAN gestita: gateway/network/interfaccia non modificabili "
                    "da qui. Cambia l'IP dell'interfaccia dalla pagina Rete: il DHCP si "
                    "aggiorna di conseguenza."
                )
            )

    # If range or network changed, validate
    new_network = update_data.get("network", subnet.network)
    new_start = update_data.get("range_start", subnet.range_start)
    new_end = update_data.get("range_end", subnet.range_end)

    if "range_start" in update_data or "range_end" in update_data:
        valid, msg = dhcp_service.validate_ip_range(
            new_start, new_end, new_network
        )
        if not valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=msg
            )

    if "gateway" in update_data:
        if not dhcp_service.validate_ip_in_subnet(
            update_data["gateway"], new_network
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Gateway is not in subnet"
            )

    for key, value in update_data.items():
        setattr(subnet, key, value)

    session.add(subnet)
    await session.commit()
    await session.refresh(subnet)
    await _apply(session, "subnet update")

    host_result = await session.execute(
        select(func.count(DhcpHost.id)).where(
            DhcpHost.subnet_id == subnet.id
        )
    )
    host_count = host_result.scalar() or 0
    subnet_leases = dhcpsync.in_network(await dhcpsync.leases(), subnet.network)

    return DhcpSubnetRead(
        **subnet.dict(),
        host_count=host_count,
        active_leases=len(subnet_leases)
    )


@router.delete("/subnets/{subnet_id}",
               status_code=status.HTTP_204_NO_CONTENT)
async def delete_subnet(
    subnet_id: UUID,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Delete a subnet and its hosts/options."""
    result = await session.execute(
        select(DhcpSubnet).where(DhcpSubnet.id == subnet_id)
    )
    subnet = result.scalar_one_or_none()
    if not subnet:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Subnet not found"
        )

    if subnet.managed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Subnet LAN gestita: non può essere eliminata"
        )

    await session.delete(subnet)
    await session.commit()
    await _apply(session, "subnet delete")


# ============================================================
#  HOSTS (RESERVATIONS)
# ============================================================

@router.get("/subnets/{subnet_id}/hosts", response_model=List[DhcpHostRead])
async def list_hosts(
    subnet_id: UUID,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.view"))
):
    """List static reservations for a subnet."""
    # Verify subnet exists
    result = await session.execute(
        select(DhcpSubnet).where(DhcpSubnet.id == subnet_id)
    )
    if not result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Subnet not found"
        )

    result = await session.execute(
        select(DhcpHost).where(DhcpHost.subnet_id == subnet_id)
    )
    return result.scalars().all()


@router.post("/subnets/{subnet_id}/hosts", response_model=DhcpHostRead,
             status_code=status.HTTP_201_CREATED)
async def create_host(
    subnet_id: UUID,
    data: DhcpHostCreate,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.reservations"))
):
    """Create a static reservation."""
    # Verify subnet exists
    result = await session.execute(
        select(DhcpSubnet).where(DhcpSubnet.id == subnet_id)
    )
    subnet = result.scalar_one_or_none()
    if not subnet:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Subnet not found"
        )

    # Validate MAC format
    if not dhcp_service.validate_mac_address(data.mac_address):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid MAC address format (expected AA:BB:CC:DD:EE:FF)"
        )

    # Validate IP in subnet
    if not dhcp_service.validate_ip_in_subnet(
        data.ip_address, subnet.network
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"IP {data.ip_address} is not in subnet {subnet.network}"
        )

    # Check for duplicate MAC or IP in this subnet
    result = await session.execute(
        select(DhcpHost).where(
            DhcpHost.subnet_id == subnet_id,
            DhcpHost.mac_address == data.mac_address.lower()
        )
    )
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="MAC address already reserved in this subnet"
        )

    result = await session.execute(
        select(DhcpHost).where(
            DhcpHost.subnet_id == subnet_id,
            DhcpHost.ip_address == data.ip_address
        )
    )
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="IP address already reserved in this subnet"
        )

    host = DhcpHost(
        subnet_id=subnet_id,
        hostname=data.hostname,
        mac_address=data.mac_address.lower(),
        ip_address=data.ip_address,
        description=data.description
    )
    session.add(host)
    await session.commit()
    await session.refresh(host)
    await _apply(session, "reservation create")

    return host


@router.patch("/subnets/{subnet_id}/hosts/{host_id}",
              response_model=DhcpHostRead)
async def update_host(
    subnet_id: UUID,
    host_id: UUID,
    data: DhcpHostUpdate,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.reservations"))
):
    """Update a static reservation."""
    result = await session.execute(
        select(DhcpHost).where(
            DhcpHost.id == host_id,
            DhcpHost.subnet_id == subnet_id
        )
    )
    host = result.scalar_one_or_none()
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Host not found"
        )

    update_data = data.dict(exclude_unset=True)

    # Validate MAC if changed
    if "mac_address" in update_data:
        if not dhcp_service.validate_mac_address(update_data["mac_address"]):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid MAC address format"
            )
        update_data["mac_address"] = update_data["mac_address"].lower()

    # Validate IP if changed
    if "ip_address" in update_data:
        result = await session.execute(
            select(DhcpSubnet).where(DhcpSubnet.id == subnet_id)
        )
        subnet = result.scalar_one_or_none()
        if subnet and not dhcp_service.validate_ip_in_subnet(
            update_data["ip_address"], subnet.network
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="IP is not in subnet"
            )

    for key, value in update_data.items():
        setattr(host, key, value)

    session.add(host)
    await session.commit()
    await session.refresh(host)
    await _apply(session, "reservation update")

    return host


@router.delete("/subnets/{subnet_id}/hosts/{host_id}",
               status_code=status.HTTP_204_NO_CONTENT)
async def delete_host(
    subnet_id: UUID,
    host_id: UUID,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.reservations"))
):
    """Delete a static reservation."""
    result = await session.execute(
        select(DhcpHost).where(
            DhcpHost.id == host_id,
            DhcpHost.subnet_id == subnet_id
        )
    )
    host = result.scalar_one_or_none()
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Host not found"
        )

    await session.delete(host)
    await session.commit()
    await _apply(session, "reservation delete")


# ============================================================
#  LEASES
# ============================================================

@router.get("/leases", response_model=List[DhcpLeaseInfo])
async def list_leases(
    _user: User = Depends(require_permission("dhcp.view"))
):
    """List all active DHCP leases."""
    return await dhcpsync.leases()


@router.get("/subnets/{subnet_id}/leases",
            response_model=List[DhcpLeaseInfo])
async def list_subnet_leases(
    subnet_id: UUID,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.view"))
):
    """List active leases for a specific subnet."""
    result = await session.execute(
        select(DhcpSubnet).where(DhcpSubnet.id == subnet_id)
    )
    subnet = result.scalar_one_or_none()
    if not subnet:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Subnet not found"
        )

    return dhcpsync.in_network(await dhcpsync.leases(), subnet.network)


# ============================================================
#  OPTIONS
# ============================================================

@router.get("/options", response_model=List[DhcpOptionRead])
async def list_options(
    subnet_id: Optional[UUID] = None,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.view"))
):
    """
    List DHCP options.
    If subnet_id is provided, returns options for that subnet.
    If not, returns global options.
    """
    if subnet_id:
        result = await session.execute(
            select(DhcpOption).where(DhcpOption.subnet_id == subnet_id)
        )
    else:
        result = await session.execute(
            select(DhcpOption).where(DhcpOption.subnet_id == None)
        )
    return result.scalars().all()


@router.post("/options", response_model=DhcpOptionRead,
             status_code=status.HTTP_201_CREATED)
async def create_option(
    data: DhcpOptionCreate,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Create a DHCP option (global or per-subnet)."""
    if data.subnet_id:
        result = await session.execute(
            select(DhcpSubnet).where(DhcpSubnet.id == data.subnet_id)
        )
        if not result.scalar_one_or_none():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Subnet not found"
            )

    option = DhcpOption(**data.dict())
    session.add(option)
    await session.commit()
    await session.refresh(option)
    await _apply(session, "option create")

    return option


@router.delete("/options/{option_id}",
               status_code=status.HTTP_204_NO_CONTENT)
async def delete_option(
    option_id: UUID,
    session: AsyncSession = Depends(get_session),
    _user: User = Depends(require_permission("dhcp.manage"))
):
    """Delete a DHCP option."""
    result = await session.execute(
        select(DhcpOption).where(DhcpOption.id == option_id)
    )
    option = result.scalar_one_or_none()
    if not option:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Option not found"
        )

    await session.delete(option)
    await session.commit()
    await _apply(session, "option delete")
