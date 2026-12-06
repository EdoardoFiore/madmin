"""
OpenVPN post_restore hook.

Regenerates all server.conf files and CCD entries from DB data.
Uses existing OpenVPNService functions — no code duplication.
"""
import logging
import asyncio
from pathlib import Path
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from core.fsutil import atomic_write

logger = logging.getLogger("hook_post_restore")


async def run(session: AsyncSession):
    """Regenerate OpenVPN configs from imported DB data.

    Rows come from the archive as they are, without the API validators. The
    writers check every value again (id, interface, port, CCD name and IP), and
    an instance or client that fails is skipped and logged, never written.
    """
    from modules.openvpn.models import OvpnInstance, OvpnClient
    from modules.openvpn.service import OpenVPNService, OPENVPN_BASE_DIR

    logger.info("Running OpenVPN post_restore hook")

    result = await session.execute(select(OvpnInstance))
    instances = result.scalars().all()

    restored = 0
    for instance in instances:
        try:
            if getattr(instance, "direction", "server") == "client":
                # Client mode: rebuilt from the stored .ovpn through the same
                # whitelist parser as an import
                if not instance.imported_config:
                    raise ValueError("no stored .ovpn")
                parsed = OpenVPNService.parse_imported_ovpn(instance.imported_config)
                if not (parsed.get("remote_host") and parsed.get("ca")):
                    raise ValueError("stored .ovpn without remote or CA")
                OpenVPNService.materialize_client_instance(instance, parsed)
            else:
                instance_dir = OpenVPNService.get_instance_dir(instance.id)
                config_content = OpenVPNService.create_server_config(instance)
                instance_dir.mkdir(parents=True, exist_ok=True)
                (instance_dir / "ccd").mkdir(exist_ok=True)
                atomic_write(OPENVPN_BASE_DIR / f"{instance.id}.conf", config_content, mode=0o600)

                clients_result = await session.execute(
                    select(OvpnClient).where(OvpnClient.instance_id == instance.id)
                )
                for client in clients_result.scalars().all():
                    if client.allocated_ip and not OpenVPNService.create_ccd_file(
                            instance.id, client.name, client.allocated_ip):
                        logger.error(f"OpenVPN client {client.name!r} of {instance.id} not restored")
        except Exception as e:
            logger.error(f"OpenVPN instance {instance.id!r} not restored: {e}")
            continue
        restored += 1
        logger.info(f"Regenerated OpenVPN instance {instance.id} ({instance.name})")

    logger.info(f"OpenVPN post_restore complete: {restored}/{len(instances)} instances regenerated")
