"""
Reverse Proxy Module - Post Install Hook

- Removes vhosts left in the system nginx by the old shared layout.
- Verifies that no other service/rule occupies ports 80/443.
- Installs the dedicated nginx instance (systemd unit, logrotate, renewal
  hook).
- Whitelists the instance for systemd control.
- Idempotent: sends every DB-tracked host and access list to madmind on
  re-enable (sync.apply), which writes the configuration and starts the
  instance. On a first activation madmind may not write it yet (its sandbox
  sees /etc/nginx-revproxy once restarted with MADMIN): on_startup applies it.
Note: firewall rules (80/443) are applied by router.py at import time.
"""
import asyncio
import logging

logger = logging.getLogger(__name__)


async def run():
    logger.info("Reverse Proxy post-install: start")

    from modules.reverseproxy import service as svc
    from core.database import async_session_maker
    from core.services.service import SystemdService

    # 1) Legacy layout: vhosts in the system nginx would hold ports 80/443
    if await asyncio.to_thread(svc.migrate_legacy_layout):
        logger.info("Reverse Proxy post-install: legacy vhosts removed from system nginx")

    # 2) Preflight: port conflicts
    async with async_session_maker() as session:
        preflight = await svc.preflight_check(session)

    if not preflight["ok"]:
        details = "; ".join(c["detail"] for c in preflight["conflicts"])
        reason = f"Porte 80/443 in conflitto: {details}"
        logger.error("Reverse Proxy post-install: %s", reason)
        svc.write_sentinel(reason)
        return False

    svc.clear_sentinel()

    # 3) Dedicated nginx instance: directories, systemd unit (enabled at
    #    boot), logrotate policy and certbot deploy hook (reloads the
    #    instance after every renewal)
    try:
        await asyncio.to_thread(svc.install_instance)
    except Exception as e:
        logger.error("Reverse Proxy post-install: instance setup failed: %s", e)
        return False
    logger.info("Reverse Proxy post-install: instance %s installed", svc.SERVICE_NAME)

    # 4) Whitelist the instance for systemd control
    unit = f"{svc.SERVICE_NAME}.service"
    if unit not in SystemdService.ALLOWED_SERVICES:
        SystemdService.ALLOWED_SERVICES.append(unit)

    # 5) Ports 80/443: hooks/firewall_ir.py, part of the ruleset while the
    #    module is active

    # 6) Every DB-tracked vhost/ACL (re-enable case) through madmind, instance started
    from modules.reverseproxy import sync
    try:
        async with async_session_maker() as session:
            ok, msg = sync.message(await sync.apply(session))
    except sync.ProxySyncError as e:
        ok, msg = False, f"madmind: {e}"
    if not ok:
        logger.warning("Reverse Proxy post-install: %s (applied again at startup)", msg)

    logger.info("Reverse Proxy post-install: complete (%s)", msg)
    return True
