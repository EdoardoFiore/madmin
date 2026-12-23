"""
OpenVPN Module - on_disable Hook

Deactivating the module removes everything OpenVPN on this machine, as if
the module had never been activated (by design: the module owns OpenVPN):
1. An empty set to madmind (it stops MADMIN's instances and forgets them, so
   it does not start them again at boot)
2. madmind purges the rest (module_task): every openvpn-server@,
   openvpn-client@ and openvpn@ unit, the content of /etc/openvpn/server and
   /etc/openvpn/client (configs, CCD, PKI, easy-rsa), /etc/openvpn/*.conf,
   logs, status files, management sockets and the sysctl file versions before
   2.31.0 wrote

The deactivation exports the whole configuration (PKI included) first and
stops if that export fails, so the archive is the way back.

Kept: the directories and scripts owned by the openvpn package
(/etc/openvpn/update-resolv-conf...), net.ipv4.ip_forward (MADMIN's own
sysctl, needed by the firewall), apt packages.
"""
import logging

logger = logging.getLogger(__name__)


async def run():
    """on_disable hook for OpenVPN module."""
    from core.madmind.client import MadmindError, get_client
    from core.madmind.modules import module_task

    logger.info("Running OpenVPN on_disable hook")
    from modules.openvpn import sync
    sync.logins_wanted.clear()
    try:
        await get_client().call("ovpn_apply", {"instances": []}, timeout=300.0)
        logger.info("OpenVPN instances removed from madmind")
    except MadmindError as e:
        logger.warning(f"OpenVPN instances not removed from madmind: {e}")
    done = await module_task("openvpn", "purge")
    logger.info("OpenVPN on_disable complete")
    return done
