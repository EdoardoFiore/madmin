"""
Reverse Proxy Module - post_restore Hook

After a config backup is restored the DB rows are back: madmind rewrites
the vhosts, snippets and htpasswd files from them (sync.apply).
"""
import logging

logger = logging.getLogger(__name__)


async def run(session):
    logger.info("Reverse Proxy post_restore: start")

    from modules.reverseproxy import sync

    # _execute_restore_hook passes the import's session, as to every module
    try:
        ok, msg = sync.message(await sync.apply(session))
    except sync.ProxySyncError as e:
        ok, msg = False, f"madmind: {e}"
    if not ok:
        logger.warning("Reverse Proxy post_restore: %s", msg)

    logger.info("Reverse Proxy post_restore: complete")
    return True
