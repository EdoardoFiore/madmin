"""
Logins of the servers with user name and password (2.57.0).

OpenVPN asks madmind, madmind hands every login over here (`ovpn_auth_wait`)
and takes the answer back (`ovpn_auth_decide`). A client gets in when

- its certificate is one of the server's clients, not revoked,
- the client belongs to an account and the name typed is that account's,
- it is not suspended (the person left the directory's group, access.py),
- the password is right (core.identity: local or directory), and so is the
  one-time code when the server asks for it. The profile's `static-challenge`
  makes the client send both in the password: `SCRV1:<password>:<code>`.

The certificate comes first, so without one nobody can try passwords. After
the first login OpenVPN gives the client a token: renewals and reconnections
with it come here too, and are refused when the account is no longer valid or
its sessions were closed after that login (`login_key`).

Nobody answering means nobody gets in: madmind refuses after 45 seconds. The
sessions already open are not touched. The password is never logged.
"""
import asyncio
import base64
import binascii
import hashlib
import logging
import re

from sqlalchemy import select

from core.concurrency import spawn_background
from core.identity import api as identity
from core.madmind.client import MadmindError, get_client

from . import sync
from .models import OvpnClient, OvpnInstance

logger = logging.getLogger(__name__)

WAIT = 50  # seconds a call to madmind waits for a login
MAX_AT_ONCE = 32

# What OpenVPN clients understand before a reason: TEMP = try again with the
# same password, SESSION = the token is over, ask for the password
TEMP, SESSION = "TEMP:", "SESSION:"
UNAVAILABLE = TEMP + identity.MESSAGES["unreachable"]

_loop_started = False


def split_code(password: str) -> tuple[str, str]:
    """(password, one-time code or ""). Whatever the server asks: a profile
    downloaded before the codes were turned off still sends both."""
    m = re.fullmatch(r"SCRV1:([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]*)", password)
    if not m:
        return password, ""
    try:
        return tuple(base64.b64decode(v, validate=True).decode() for v in m.groups())
    except (binascii.Error, UnicodeDecodeError):
        return password, ""


def login_key(req: dict) -> str:
    """Which login a token comes from: OpenVPN's session id, the same from the
    login to the last renewal, on this server and for this client. "" = not said."""
    if not req.get("session_id"):
        return ""
    return hashlib.sha256("\n".join((req["instance"], req["common_name"], req["session_id"])).encode()).hexdigest()


async def decide(session, req: dict) -> tuple[bool, str, str]:
    """(allowed, reason for the client, reason for the log)."""
    row = (await session.execute(
        select(OvpnClient.account_id, OvpnClient.suspended, OvpnInstance.require_totp)
        .join(OvpnInstance, OvpnInstance.id == OvpnClient.instance_id)
        .where(OvpnClient.instance_id == req["instance"], OvpnClient.name == req["common_name"],
               OvpnClient.revoked == False, OvpnInstance.auth_mode == "cert_password"))).first()  # noqa: E712
    if row is None:
        return False, "unknown client", "unknown client"
    if row[0] is None:
        return False, "no account for this client: ask the administrator", "client without account"
    if row[1]:
        return False, "access to this VPN removed: ask the administrator", "suspended"
    account = await session.get(identity.IdentityAccount, row[0])
    if account is None:
        return False, "account disabled", "account removed"
    if not identity.matches(account, req["username"]):
        return False, identity.MESSAGES["credentials"], "not the account of this client"
    state = req.get("state")
    if state == "token" and row[2] and not identity.totp_ready(account):
        # connected before the codes were asked for
        return False, SESSION + "one-time code required", "one-time codes not set up"
    if state == "token":
        verdict = await identity.still_valid(session, account.id, login_key(req))
        # the token is no use any more: the client asks for the password
        prefix = SESSION if verdict.code == "credentials" else ""
    elif state == "password":
        password, code = split_code(req.get("password") or "")
        verdict = await identity.verify_password(session, account.id, password, use="vpn",
                                                 second_factor=row[2], code=code, login_key=login_key(req))
        prefix = ""
        if row[2] and verdict.code == "credentials":
            return False, identity.MESSAGES["code"], verdict.code
    else:
        return False, SESSION + "session expired", "session expired"
    if verdict.ok:
        return True, "", ""
    return False, (TEMP if verdict.temporary else prefix) + verdict.message, verdict.code


def _record(req: dict, allowed: bool, why: str) -> None:
    """An event for each login and each refusal; not for accepted renewals."""
    from core.events import service as events
    if allowed and req.get("state") == "token":
        return
    who = str(req.get("username") or "")[:100]
    data = {"instance": req["instance"], "client": req["common_name"]}
    if allowed:
        events.user("openvpn.login", f"{who} connected to {req['instance']} as {req['common_name']}",
                    module="openvpn", obj=req["common_name"], actor=who, client_ip=req.get("address"), data=data)
    else:
        events.user("openvpn.login_refused", f"{who} refused by {req['instance']}: {why}", level="warning",
                    module="openvpn", obj=req["common_name"], actor=who, client_ip=req.get("address"),
                    data={**data, "reason": why})


async def handle(req: dict) -> None:
    """Decide one login and tell madmind."""
    from core.database import async_session_maker
    try:
        async with async_session_maker() as session:
            allowed, reason, why = await decide(session, req)
    except Exception as e:
        # the type only: a driver's message may carry the statement's values
        logger.error(f"OpenVPN login on {req.get('instance')!r} not decided: {type(e).__name__}")
        allowed, reason, why = False, UNAVAILABLE, "error"
    finally:
        req.pop("password", None)
    try:
        reply = await get_client().call("ovpn_auth_decide", {"id": req["id"], "allow": allowed, "reason": reason},
                                        timeout=15)
    except MadmindError as e:
        logger.warning(f"OpenVPN login on {req['instance']!r}: answer not delivered: {e}")
        return
    if reply.get("delivered"):
        _record(req, allowed, why)


async def _loop() -> None:
    slots = asyncio.Semaphore(MAX_AT_ONCE)

    async def one(req: dict) -> None:
        async with slots:
            await handle(req)

    while True:
        # asked only while a server wants it: never on an install without
        await sync.logins_wanted.wait()
        try:
            reply = await get_client().call("ovpn_auth_wait", {"timeout_s": WAIT}, timeout=WAIT + 15)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.warning(f"OpenVPN logins: {type(e).__name__}")
            await asyncio.sleep(2)
            continue
        for req in reply.get("requests", []):
            spawn_background(one(req), "openvpn-login")


def start() -> None:
    """The loop, once per process."""
    global _loop_started
    if not _loop_started:
        _loop_started = True
        spawn_background(_loop(), "openvpn-logins")
