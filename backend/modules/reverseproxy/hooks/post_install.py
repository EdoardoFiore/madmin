"""
Reverse Proxy Module - Post Install Hook

- Verifies that no other service/rule occupies ports 80/443 (a conflict blocks
  the module: sentinel, instance not started).
- madmind (module_task) sets the dedicated nginx instance up: directories,
  systemd unit enabled at boot, log rotation, certbot's hook.
- Sends every host and access list of the database to madmind (re-enable
  case), which writes the configuration and starts the instance. On a first
  activation madmind may not write it yet (its sandbox sees
  /etc/nginx-revproxy once restarted with MADMIN): on_startup applies it.
Ports 80/443: hooks/firewall_ir.py, part of the ruleset while the module is
active.
"""
import logging

logger = logging.getLogger(__name__)


async def run():
    from core.database import async_session_maker
    from core.madmind.modules import module_task
    from modules.reverseproxy import service as svc
    from modules.reverseproxy import sync

    logger.info("Reverse Proxy post-install: start")
    async with async_session_maker() as session:
        preflight = await svc.preflight_check(session)
    if not preflight["ok"]:
        details = "; ".join(c["detail"] for c in preflight["conflicts"])
        reason = f"Porte 80/443 in conflitto: {details}"
        logger.error("Reverse Proxy post-install: %s", reason)
        svc.write_sentinel(reason)
        return False
    svc.clear_sentinel()

    if not await module_task("reverseproxy", "setup"):
        return False

    try:
        async with async_session_maker() as session:
            ok, msg = sync.message(await sync.apply(session))
    except sync.ProxySyncError as e:
        ok, msg = False, f"madmind: {e}"
    if not ok:
        logger.warning("Reverse Proxy post-install: %s (applied again at startup)", msg)
    logger.info("Reverse Proxy post-install: complete (%s)", msg)
    return True
