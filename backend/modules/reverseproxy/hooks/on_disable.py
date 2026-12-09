"""
Reverse Proxy Module - on_disable Hook

Sends madmind an empty set (instance stopped, vhosts, snippets and htpasswd
files removed), then madmind (module_task) removes the dedicated nginx
instance: unit, log rotation, /etc/nginx-revproxy, certbot's hook. The logs in
/var/log/nginx-revproxy and the certificates are kept.
"""
import logging

logger = logging.getLogger(__name__)


async def run():
    from core.madmind.modules import module_task
    from modules.reverseproxy import service as svc
    from modules.reverseproxy import sync

    logger.info("Reverse Proxy on_disable: start")
    try:
        await sync.apply_empty()
    except sync.ProxySyncError as e:
        logger.warning("Reverse Proxy on_disable: madmind: %s", e)
    done = await module_task("reverseproxy", "purge")
    svc.clear_sentinel()
    logger.info("Reverse Proxy on_disable: complete")
    return done
