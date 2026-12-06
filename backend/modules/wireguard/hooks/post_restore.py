"""
WireGuard post_restore hook.

Regenerates all WireGuard .conf files from DB data.
Uses existing WireGuardService functions — no code duplication.
"""
import logging
from pathlib import Path
from ipaddress import ip_network
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from core.fsutil import atomic_write

logger = logging.getLogger("hook_post_restore")

WG_CONFIG_DIR = Path("/etc/wireguard")


async def run(session: AsyncSession):
    """Regenerate WireGuard configs from imported DB data."""
    from modules.wireguard.models import WgInstance, WgClient
    from modules.wireguard.service import WireGuardService, check_wg_interface
    
    logger.info("Running WireGuard post_restore hook")
    
    WG_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    
    # Get all instances
    result = await session.execute(select(WgInstance))
    instances = result.scalars().all()
    
    written = 0
    for instance in instances:
        # Rows come from the archive as they are, without the API validators:
        # everything that reaches the file is checked again here, and a row
        # that fails is skipped rather than written
        try:
            interface = check_wg_interface(instance.interface)
            network = ip_network(instance.subnet, strict=False)
            server_ip = str(next(network.hosts()))
            config = WireGuardService.create_server_config(
                interface=interface,
                port=instance.port,
                private_key=instance.private_key,
                address=f"{server_ip}/{network.prefixlen}",
            )
        except (ValueError, TypeError, StopIteration) as e:
            logger.error(f"WireGuard instance {instance.id!r} not restored: {e}")
            continue

        clients_result = await session.execute(
            select(WgClient).where(WgClient.instance_id == instance.id)
        )
        clients = clients_result.scalars().all()

        peers = 0
        for client in clients:
            try:
                # AllowedIPs on the server side is always the client's own IP
                config += WireGuardService.peer_block(
                    client.public_key, client.preshared_key, client.allocated_ip, client.name
                )
                peers += 1
            except (ValueError, TypeError) as e:
                logger.error(f"WireGuard client {client.name!r} of {interface} not restored: {e}")

        atomic_write(WG_CONFIG_DIR / f"{interface}.conf", config, mode=0o600)
        written += 1
        logger.info(f"Regenerated {interface}.conf with {peers}/{len(clients)} peers")

    logger.info(f"WireGuard post_restore complete: {written}/{len(instances)} instances regenerated")
