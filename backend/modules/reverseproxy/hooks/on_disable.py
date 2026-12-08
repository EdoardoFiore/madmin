"""
Reverse Proxy Module - on_disable Hook

Sends madmind an empty set (instance stopped, vhosts, snippets and htpasswd
files removed), then removes the dedicated nginx instance (systemd unit, logrotate policy,
/etc/nginx-revproxy with vhosts, snippets and htpasswd files), removes any
leftover of the old shared layout from the system nginx, the renewal-hook
script and the conflict sentinel. Logs in /var/log/nginx-revproxy are kept.
Does NOT touch /etc/letsencrypt/live/* (irrecoverable, see manifest).
"""
import asyncio
import logging

logger = logging.getLogger(__name__)


async def run():
    logger.info("Reverse Proxy on_disable: start")

    from modules.reverseproxy import service as svc
    from modules.reverseproxy import sync

    # 0) madmind: instance stopped, its configuration removed
    try:
        await sync.apply_empty()
    except Exception as e:
        logger.warning("Reverse Proxy on_disable: madmind: %s", e)

    # 1) Dedicated instance
    try:
        await asyncio.to_thread(svc.uninstall_instance)
        logger.info("Reverse Proxy on_disable: instance %s removed", svc.SERVICE_NAME)
    except Exception as e:
        logger.warning("Reverse Proxy on_disable: instance removal error: %s", e)

    # 2) Old shared layout (system nginx), if still present
    try:
        await asyncio.to_thread(svc.migrate_legacy_layout)
    except Exception as e:
        logger.warning("Reverse Proxy on_disable: legacy cleanup error: %s", e)

    # 3) Renewal hook
    try:
        svc.RENEWAL_HOOK.unlink()
    except FileNotFoundError:
        pass
    except Exception as e:
        logger.warning("Failed to remove renewal hook: %s", e)

    # 4) Sentinel
    try:
        for f in svc.SENTINEL_DIR.glob(".*"):
            f.unlink()
    except Exception as e:
        logger.warning("Failed to clean sentinel: %s", e)

    logger.info("Reverse Proxy on_disable: complete")
    return True
