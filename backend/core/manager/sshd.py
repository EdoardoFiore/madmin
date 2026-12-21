"""
OpenSSH configuration for manager support access.

Support SSH uses certificates signed by the manager's SSH user CA, never keys
written to authorized_keys. Two things must hold for a login:
- the manager signed the operator's key for principal madmin-support-<instance_id>,
  valid only for the grant duration and only from 127.0.0.1 (the tunnel end);
- the instance lists that principal for root, which it does only while a
  grant is open (the line also carries expiry-time and from="127.0.0.1").

madmind writes the files (host_task ssh_*, madmind/src/host.rs) and puts them
back when sshd refuses them:
    /etc/ssh/madmin_manager_ca.pub                  manager SSH user CA
    /etc/ssh/madmin_principals/root             principals accepted for root
    /etc/ssh/sshd_config.d/20-madmin-manager.conf   TrustedUserCAKeys + AuthorizedPrincipalsFile

AuthorizedPrincipalsFile applies to certificate logins only: password and
authorized_keys logins are not affected.
"""
import logging
import os
from datetime import datetime

from core.madmind import host
from core.madmind.client import MadmindError

from . import identity as ident

logger = logging.getLogger(__name__)

SUPPORT_USER = "root"
DROPIN = "/etc/ssh/sshd_config.d/20-madmin-manager.conf"


def principal(instance_id: str) -> str:
    return f"madmin-support-{instance_id}"


async def _task(action: str, **values) -> bool:
    try:
        return (await host.task(action, **values))["changed"]
    except MadmindError as e:
        raise RuntimeError(f"configurazione sshd: {e.message}") from e


async def ensure_configured() -> None:
    """Pin the manager's SSH CA in sshd. Setting the trust anchor needs the
    root-only authorization that the manager CLI drops (audit lead 1), so this
    is called from the root enroll flow, NOT from the running backend on a grant.
    """
    ca = ident.read_file("ssh_ca.pub")
    if not ca:
        raise RuntimeError("CA SSH del manager assente: ripetere l'enrollment")
    if await _task("ssh_trust", ca=" ".join(ca.decode().split())):
        logger.info("Manager: sshd configured for support certificates")


async def grant(instance_id: str, expires_at: datetime) -> None:
    """Accept the support principal for root until expires_at (UTC).

    The CA is pinned once at enrollment (a root action); the running backend
    cannot change it. ssh_grant only opens the principal window for the already
    trusted CA, which is harmless on its own (no CA private key here)."""
    await _task("ssh_grant", instance_id=instance_id, expires_at=int(expires_at.timestamp()))


async def revoke() -> None:
    await _task("ssh_revoke")


def installed() -> bool:
    """sshd trusts the manager's CA (the drop-in madmind writes is there)."""
    return os.path.exists(DROPIN)


async def remove_all() -> None:
    """Undo everything (unenroll, revocation). Unlike ssh_trust it needs no
    root authorization: it only takes trust away."""
    await _task("ssh_forget")
