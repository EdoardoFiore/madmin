"""
madmin.update: install a signed release the manager holds.

The manager names a release and its sha256, never a URL: the agent
downloads it from /agent/releases/<id> of its own manager (mutual TLS) into
DATA_DIR/downloads. madmind takes it from there by its id, checks the hash and
the signature (madmin-update verify, the check the updater repeats) on a copy
of its own and starts `madmin-update install` in a transient systemd unit,
which outlives the restart of MADMIN. The command's result
only says the update started; its outcome is the updater's journal,
reported in every report's state.update.

When the manager publishes a signed release index (GET /agent/index.json),
it goes next to the release (updates.fetch_for_install) and madmind passes it
to madmin-update, which checks the release against it before opening it;
once an index was accepted, a release from the manager needs one.

The updater's health gate waits for the manager: after the restart the
report carries state.update {result: "verifying"}, the manager answers with
update_confirm = <release id>, and the agent has madmind write it
to state/update-confirm. A release that starts but cannot reach the manager
is rolled back.
"""
import asyncio
import hashlib
import logging
import os
from typing import Optional
from urllib.parse import quote

import httpx
from pydantic import Field

from config import build_info, get_settings
from core.madmind import host
from core.madmind.client import MadmindError

from . import protocol, updates
from .commands import CommandArgs, CommandContext, CommandError, command, host_task

logger = logging.getLogger(__name__)

_STATE_KEYS = ("update_id", "release_id", "from_release", "step", "result", "detail", "updated_at")


def downloads_dir() -> str:
    return os.path.join(get_settings().data_dir, "downloads")


def update_summary(journal: Optional[dict]) -> Optional[dict]:
    """The updater's journal, as reported to the manager (None: no update yet)."""
    if not isinstance(journal, dict):
        return None
    state = {k: journal.get(k) for k in _STATE_KEYS}
    if journal.get("result") in ("rolled_back", "failed") and journal.get("log_tail"):
        state["log_tail"] = str(journal["log_tail"])[-3000:]
    return state


async def update_state() -> Optional[dict]:
    try:
        return update_summary((await host.state())["update"])
    except MadmindError as e:
        logger.warning("Manager: update state not read: %s", e)
        return None


async def confirm(release_id: str) -> bool:
    """answer.update_confirm: lets the updater's health gate pass when it
    is the release being verified."""
    try:
        return (await host.task("update_confirm", release_id=release_id))["changed"]
    except MadmindError as e:
        logger.warning("Manager: update to %s not confirmed: %s", release_id, e)
        return False


class UpdateArgs(CommandArgs):
    release_id: str = Field(pattern=r"^[0-9A-Za-z.+_-]{1,80}$")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    # Health gate of the updater (seconds)
    deadline: Optional[int] = Field(default=None, ge=60, le=3600)


def _download(identity, release_id: str, sha256: str, dest: str, report) -> None:
    os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
    part = dest + ".part"
    h = hashlib.sha256()
    with httpx.Client(verify=identity.ssl_context(), timeout=httpx.Timeout(60, read=300)) as client:
        with client.stream("GET", f"{identity.manager_url}/agent/releases/{quote(release_id, safe='')}") as r:
            if r.status_code != 200:
                raise CommandError(f"download rifiutato dal manager (HTTP {r.status_code})")
            total = int(r.headers.get("content-length") or 0)
            done, last = 0, -1
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                for chunk in r.iter_bytes(1 << 20):
                    f.write(chunk)
                    h.update(chunk)
                    done += len(chunk)
                    pct = done * 100 // total if total else None
                    if pct is not None and pct // 10 != last:
                        last = pct // 10
                        report(pct)
    if h.hexdigest() != sha256:
        os.unlink(part)
        raise CommandError("file scaricato diverso da quello annunciato dal manager (sha256)")
    os.replace(part, dest)


# Persistent result: MADMIN restarts during the update, and the command
# re-sent after it must not start a second one
@command(protocol.CMD_UPDATE, UpdateArgs, timeout=1800, persist_result=True, progress=True)
async def _update(args: UpdateArgs, ctx: CommandContext) -> dict:
    from .client import manager_agent
    identity = manager_agent.identity
    if identity is None:
        raise CommandError("istanza non registrata", protocol.ERR_PRECONDITION)
    if build_info()["layout"] < 1:
        raise CommandError("installazione senza updater (layout precedente): reinstallare l'istanza",
                           protocol.ERR_PRECONDITION)
    if (await update_state() or {}).get("result") in ("running", "verifying"):
        raise CommandError("un aggiornamento è già in corso", protocol.ERR_BUSY)
    if build_info()["release_id"] == args.release_id:
        raise CommandError("questa release è già installata", protocol.ERR_PRECONDITION)

    dest = os.path.join(downloads_dir(), f"{args.release_id}.release")
    ctx.report("download", 0)
    await asyncio.to_thread(_download, identity, args.release_id, args.sha256, dest,
                            lambda pct: ctx.report("download", pct))
    ctx.report("verify")
    try:
        try:
            indexed = await updates.fetch_for_install(downloads_dir())
        except (updates.RepositoryError, protocol.ReleaseIndexError, httpx.HTTPError) as e:
            raise CommandError(f"indice delle release non valido: {e}")
        extra = {"index": True} if indexed else {}
        reply = await host_task("release rifiutata o updater non avviato", "update", release_id=args.release_id,
                                sha256=args.sha256, command_id=ctx.cmd_id, deadline=args.deadline, **extra)
    finally:
        os.unlink(dest)     # madmind installs its own copy
        updates.remove_installed_index(downloads_dir())
    ctx.report("started", message=reply["unit"])
    return {"release_id": args.release_id, "unit": reply["unit"], "started": True}
