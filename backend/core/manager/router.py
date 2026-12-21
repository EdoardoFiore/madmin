"""
The manager as this instance's administrators see it (/api/manager): the
connection and what it shares (link mode), leaving it, the support access
they allow, the backups kept there.

Superusers only, never the manager's own support accounts: what an operator
may do on this instance is the customer's to decide. Giving access (a consent,
the standing "sempre consentita") and restoring ask for the password again,
and the 2FA code (core.auth.reauth): a stolen session is not enough. Taking
access back (withdraw, refuse a request, standing off, presence only) does
not: it must be one click away. Leaving the manager asks for it too (licensed
modules and the security updates depend on it).
"""
import asyncio
import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth.dependencies import require_superuser
from core.auth.models import User
from core.auth.reauth import Reauth, require_reauth
from core.database import get_session
from core.http import get_client_ip

from . import identity as ident, policy, protocol

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/manager", tags=["Manager"])


def _admin(user: User = Depends(require_superuser())) -> User:
    if user.is_manager_support:
        raise HTTPException(403, "Non disponibile agli account di assistenza del manager")
    return user


def _event(name: str, message: str, user: User, request: Request, data: Optional[dict] = None) -> None:
    from core.events import service as events
    events.user(name, message, level="warning", actor=user.username, client_ip=get_client_ip(request),
                data=data or {})


async def _status() -> dict:
    from .client import manager_agent
    from .support import support_state
    identity = manager_agent.identity
    if identity is None:
        try:
            identity = await asyncio.to_thread(ident.load_identity)
        except ident.ManagerIdentityError:
            identity = None
    raw = await asyncio.to_thread(ident.read_file, "status.json")
    try:
        status = json.loads(raw) if raw else {}
    except ValueError:
        status = {}
    support = await support_state()
    from .licenses import licensed_features
    features = await asyncio.to_thread(licensed_features)
    from .autoupdate import banner
    try:
        autoupdate = await asyncio.to_thread(banner)
    except Exception:      # the page must not break over it
        logger.exception("automatic update state not readable")
        autoupdate = None
    return {
        # the automatic update planned soon, the end of support near
        "autoupdate": autoupdate,
        "mode": await asyncio.to_thread(policy.mode),
        "repo": await asyncio.to_thread(ident.load_repo),
        # a standalone instance's own repository (kind custom)
        "custom_repo": None if identity is not None else await asyncio.to_thread(ident.load_custom_repo),
        # {feature: exp}: the banner warns LICENSE_WARN_DAYS before a token ends
        "licenses": features,
        "enrolled": identity is not None and not identity.revoked,
        "revoked": bool(identity and identity.revoked),
        "pending": identity is None and await asyncio.to_thread(ident.load_pending) is not None,
        "instance_id": identity.instance_id if identity else None,
        "manager_url": identity.manager_url if identity else None,
        "enrolled_at": identity.enrolled_at if identity else None,
        "connected": bool(manager_agent.connected),
        "status_at": status.get("at"),
        "error": status.get("error"),
        "support": {
            "consent": await asyncio.to_thread(policy.consent),
            "standing": await asyncio.to_thread(policy.standing),
            "request": manager_agent.support_request,
            "open": {"ui": support["ui"], "ssh": support["ssh"]},
            "consent_hours_max": protocol.SUPPORT_CONSENT_HOURS_MAX,
        },
    }


@router.get("")
async def status(_user: User = Depends(_admin)) -> dict:
    return await _status()


class ConsentIn(Reauth):
    ui: bool = False
    ssh: bool = False
    hours: int = Field(ge=1, le=protocol.SUPPORT_CONSENT_HOURS_MAX)
    # The request this consent answers (shown by the manager to its operator)
    request_id: Optional[str] = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9-]{1,64}$")
    # Why (the request's reason by default): the operators see it and do not
    # have to write one again when they open access
    reason: str = Field(default="", max_length=protocol.SUPPORT_REASON_MAX)


def _enrolled():
    from .client import manager_agent
    if manager_agent.identity is None:
        raise HTTPException(409, "Istanza non collegata a un manager")
    return manager_agent


@router.post("/support/consent")
async def give_consent(data: ConsentIn, request: Request, user: User = Depends(_admin),
                       session: AsyncSession = Depends(get_session)) -> dict:
    """Allows the manager's operators UI and/or SSH support access for
    `hours` (1-24); replaces a consent in force."""
    agent = _enrolled()
    if not (data.ui or data.ssh):
        raise HTTPException(400, "Scegliere l'accesso al pannello, SSH o entrambi")
    await require_reauth(session, request, user, data)
    before = await asyncio.to_thread(policy.consent)
    c = await asyncio.to_thread(policy.give_consent, data.ui, data.ssh, data.hours, user.username, data.request_id,
                                None, data.reason)
    # Narrowed (SSH no longer allowed, say): what it no longer covers ends now
    if before:
        from .support import end_support, not_standing
        dropped = [k for k in protocol.SUPPORT_KINDS if before[k] and not c[k]]
        if dropped:
            await end_support(not_standing(dropped))
    current = agent.support_request
    if current and current["id"] == data.request_id:
        agent.support_request = None     # answered: the banner goes now, not at the next report
    kinds = "+".join(k for k in protocol.SUPPORT_KINDS if c[k])
    _event("manager.support_consent", f"manager support ({kinds}) allowed by {user.username} for {data.hours} h",
           user, request, {"ui": c["ui"], "ssh": c["ssh"], "until": c["until"], "request_id": data.request_id,
                           "reason": c["reason"]})
    agent.wake()
    return await _status()


@router.post("/support/consent/withdraw")
async def withdraw_consent(request: Request, user: User = Depends(_admin)) -> dict:
    """Ends the consent now, and the support access open under it."""
    from .support import end_support, not_standing
    previous = await asyncio.to_thread(policy.withdraw_consent)
    closed = await end_support(not_standing(protocol.SUPPORT_KINDS))
    if previous:
        _event("manager.support_consent_withdrawn", f"manager support consent withdrawn by {user.username}",
               user, request, {"closed": closed})
    return await _status()


class StandingIn(BaseModel):
    ui: bool = False
    ssh: bool = False
    # Needed only to allow more than now
    password: Optional[str] = Field(default=None, max_length=256)
    otp: Optional[str] = Field(default=None, max_length=20)


@router.put("/support/standing")
async def set_standing(data: StandingIn, request: Request, user: User = Depends(_admin),
                       session: AsyncSession = Depends(get_session)) -> dict:
    """"Sempre consentita": the manager's operators open support access
    without asking, until this is turned off."""
    _enrolled()
    before = await asyncio.to_thread(policy.standing)
    widened = (data.ui and not before["ui"]) or (data.ssh and not before["ssh"])
    if widened:
        if not data.password:
            raise HTTPException(400, "Confermare con la password")
        await require_reauth(session, request, user, Reauth(password=data.password, otp=data.otp))
    after = await asyncio.to_thread(policy.set_standing, data.ui, data.ssh, user.username)
    dropped = [k for k in protocol.SUPPORT_KINDS if before[k] and not after[k]]
    if dropped:
        from .support import end_support
        consent = await asyncio.to_thread(policy.consent)
        await end_support([k for k in dropped if not (consent and consent[k])])
    if widened or dropped:
        _event("manager.support_standing", f"standing manager support set by {user.username}: "
               f"UI {'on' if after['ui'] else 'off'}, SSH {'on' if after['ssh'] else 'off'}",
               user, request, {"ui": after["ui"], "ssh": after["ssh"]})
    from .client import manager_agent
    manager_agent.wake()
    return await _status()


@router.post("/support/requests/{request_id}/reject")
async def reject_request(request_id: str, request: Request, user: User = Depends(_admin)) -> dict:
    if not 1 <= len(request_id) <= 64:
        raise HTTPException(400, "Richiesta non valida")
    from .client import manager_agent
    await asyncio.to_thread(policy.reject, request_id)
    current = manager_agent.support_request
    if current and current["id"] == request_id:
        manager_agent.support_request = None
    _event("manager.support_rejected", f"manager support request refused by {user.username}",
           user, request, {"request_id": request_id, "operator": (current or {}).get("operator")})
    manager_agent.wake()
    return await _status()


# --- Link mode, leaving ---

class ModeIn(BaseModel):
    mode: str = Field(pattern="^(managed|presence)$")
    # Needed only to share more (back to managed)
    password: Optional[str] = Field(default=None, max_length=256)
    otp: Optional[str] = Field(default=None, max_length=20)


@router.put("/mode")
async def set_mode(data: ModeIn, request: Request, user: User = Depends(_admin),
                   session: AsyncSession = Depends(get_session)) -> dict:
    """managed: the manager sees and manages the instance (support with
    consent, backups, updates). presence: it sees only name, version and
    address, and installs licenses."""
    agent = _enrolled()
    before = await asyncio.to_thread(policy.mode)
    if data.mode == before:
        return await _status()
    if data.mode == protocol.MODE_MANAGED:
        if not data.password:
            raise HTTPException(400, "Confermare con la password")
        await require_reauth(session, request, user, Reauth(password=data.password, otp=data.otp))
    await asyncio.to_thread(policy.set_mode, data.mode, user.username)
    if data.mode == protocol.MODE_PRESENCE:
        from .support import end_support
        await end_support(list(protocol.SUPPORT_KINDS))
        agent.support_request = None
        await agent.session.close()
    _event("manager.mode", f"manager link set to {data.mode} by {user.username}", user, request,
           {"mode": data.mode, "before": before})
    agent.wake()
    return await _status()


class DisconnectIn(Reauth):
    # Keep the manager as the release repository (security updates)
    keep_repo: bool = True


@router.post("/disconnect")
async def disconnect(data: DisconnectIn, request: Request, user: User = Depends(_admin),
                     session: AsyncSession = Depends(get_session)) -> dict:
    """Leave the manager: keeping it as the release repository (disconnected)
    or not at all (standalone). Refused (409) while a license is active."""
    from .client import manager_agent
    from .enroll import LicensesActive, check_no_licenses, disconnect_keep_repo, unenroll
    agent = _enrolled()
    try:
        await asyncio.to_thread(check_no_licenses)
    except LicensesActive as e:
        raise HTTPException(409, str(e))
    await require_reauth(session, request, user, data)
    url = agent.identity.manager_url
    try:
        if data.keep_repo:
            await disconnect_keep_repo()
        else:
            await unenroll(notify=True, force=False)
    except LicensesActive as e:
        raise HTTPException(409, str(e))
    except ident.ManagerIdentityError as e:
        raise HTTPException(502, str(e))
    except Exception as e:
        raise HTTPException(502, f"Manager non raggiungibile ({type(e).__name__})")
    # The agent notices within 30 s: the page must not show the old link meanwhile
    manager_agent.identity = None
    manager_agent.connected = False
    manager_agent.support_request = None
    await manager_agent.session.close()
    _event("manager.left",
           f"instance left the manager {url} ({'keeping its release repository' if data.keep_repo else 'standalone'}) "
           f"by {user.username}", user, request, {"url": url, "keep_repo": data.keep_repo})
    return await _status()


@router.post("/repo/forget")
async def forget_repo(data: Reauth, request: Request, user: User = Depends(_admin),
                      session: AsyncSession = Depends(get_session)) -> dict:
    """Drop the repository kept after leaving: the instance is standalone."""
    repo = await asyncio.to_thread(ident.load_repo)
    if repo is None:
        raise HTTPException(409, "Nessun repository del manager")
    await require_reauth(session, request, user, data)
    await asyncio.to_thread(ident.remove_repo)
    _event("manager.repo_forgotten", f"release repository {repo['url']} dropped by {user.username}",
           user, request, {"url": repo["url"]})
    return await _status()


# --- Repository of a standalone instance (kind custom) ---

class RepositoryIn(Reauth):
    url: str = Field(max_length=ident.CUSTOM_URL_MAX)
    # PEM; empty = the system's CAs
    ca_pem: str = Field(default="", max_length=ident.CUSTOM_CA_MAX)
    check: str = Field(pattern="^(off|notify|security_auto)$")


def _standalone() -> None:
    """Only an instance with no manager chooses its repository: an enrolled
    or disconnected one takes releases from its manager."""
    try:
        identity = ident.load_identity()
    except ident.ManagerIdentityError:
        identity = True
    if identity is not None or ident.load_pending() is not None or ident.load_repo() is not None:
        raise HTTPException(409, "Solo per un'istanza indipendente: questa riceve le release dal suo manager")


@router.put("/repository")
async def set_repository(data: RepositoryIn, request: Request, user: User = Depends(_admin),
                         session: AsyncSession = Depends(get_session)) -> dict:
    """The release repository of a standalone instance: tried first (reachable,
    an index signed by a release key root installed), then kept. Integrity
    comes from the signatures only; the URL decides who learns about this
    instance (its address), so it is audited and shown on every page."""
    import httpx
    from . import autoupdate, updates
    await asyncio.to_thread(_standalone)
    try:
        url = ident.check_custom_url(data.url)
        ca = ident.check_custom_ca(data.ca_pem) if data.ca_pem.strip() else None
    except ValueError as e:
        raise HTTPException(400, str(e))
    await require_reauth(session, request, user, data)
    try:
        got = await updates.fetch({"kind": "custom", "url": url}, ident.custom_repo_ssl_context(ca))
        if got is None:
            raise updates.RepositoryError("il repository non pubblica un indice delle release (index.json)")
        index = await asyncio.to_thread(updates.verify, *got)
    except (updates.RepositoryError, protocol.ReleaseIndexError) as e:
        raise HTTPException(400, f"Repository non utilizzabile: {e}")
    except httpx.HTTPError as e:
        raise HTTPException(400, f"Repository non raggiungibile: {e.__class__.__name__}")
    before = await asyncio.to_thread(ident.load_custom_repo)
    await asyncio.to_thread(ident.save_custom_repo, url, data.check, ca, user.username)
    try:
        await asyncio.to_thread(updates.save, *got, index)
    except updates.RepositoryError as e:     # older than the index already known: kept, not used
        logger.warning("custom repository: %s", e)
    _event("manager.repository", f"release repository set to {url} (check {data.check}) by {user.username}",
           user, request, {"url": url, "check": data.check, "ca": ca is not None,
                           "before": before["url"] if before else None, "index_serial": index["serial"]})
    await updates.refresh()
    await autoupdate.tick()
    return await _status()


@router.post("/repository/remove")
async def remove_repository(data: Reauth, request: Request, user: User = Depends(_admin),
                            session: AsyncSession = Depends(get_session)) -> dict:
    """No repository: updates only by uploading a .release."""
    repo = await asyncio.to_thread(ident.load_custom_repo)
    if repo is None:
        raise HTTPException(409, "Nessun repository personalizzato")
    await require_reauth(session, request, user, data)
    await asyncio.to_thread(ident.remove_repo)
    _event("manager.repository_removed", f"release repository {repo['url']} removed by {user.username}",
           user, request, {"url": repo["url"]})
    from . import autoupdate
    await autoupdate.tick()
    return await _status()


# --- Release index (updates.py), automatic updates (autoupdate.py) and
# updates started here: from the repository, or a .release uploaded in
# chunks (nginx takes at most 4 MB a request) ---

_CHECK_GAP = 30.0
_last_check = [0.0]
_RELEASE_ID = r"^[0-9A-Za-z.+_-]{1,80}$"
UPLOAD_MAX = 1 << 30
UPLOAD_CHUNK = 3 << 20
UPLOAD_TTL = 3600
_job: dict = {}         # the update started here: {release_id, step, pct, error, by, at}
_upload: dict = {}      # the upload in progress: {id, size, received, by, at, path}


def _updates_status() -> dict:
    from . import autoupdate, updates
    return {**updates.summary(), "auto": autoupdate.status(), "local": dict(_job) or None,
            "upload": {k: _upload[k] for k in ("id", "size", "received")} if _upload else None}


@router.get("/updates")
async def updates_status(_user: User = Depends(_admin)) -> dict:
    """The repository's signed index as it concerns this installation, the
    automatic update planned, and an update started here."""
    return await asyncio.to_thread(_updates_status)


@router.post("/updates/check")
async def updates_check(_user: User = Depends(_admin)) -> dict:
    """Fetch the repository's index now (at most every _CHECK_GAP seconds)."""
    import time
    from . import autoupdate, updates
    now = time.monotonic()
    if now - _last_check[0] < _CHECK_GAP:
        raise HTTPException(429, "Controllo appena eseguito: riprovare tra qualche secondo")
    _last_check[0] = now
    await updates.refresh()
    await autoupdate.tick()
    return await asyncio.to_thread(_updates_status)


class PostponeIn(Reauth):
    pass


@router.post("/updates/postpone")
async def updates_postpone(data: PostponeIn, request: Request, user: User = Depends(_admin),
                           session: AsyncSession = Depends(get_session)) -> dict:
    """Postpone the forced end-of-support update by protocol.EOL_POSTPONE_DAYS,
    once per release."""
    from . import autoupdate
    await require_reauth(session, request, user, data)
    try:
        p = await asyncio.to_thread(autoupdate.postpone, user.username)
    except ValueError as e:
        raise HTTPException(409, str(e))
    _event("manager.eol_postponed", f"end-of-support update postponed by {user.username}", user, request,
           {"until": p["until"]})
    await autoupdate.tick()
    return await asyncio.to_thread(_updates_status)


def _busy() -> bool:
    return bool(_job) and _job.get("step") not in ("started", "error")


async def _run_install(release_id: str, sha256: str, src: Optional[dict], uploaded: bool) -> None:
    import uuid
    from .commands import CommandError
    from .update import install

    def report(step, pct=None, message=None):
        _job.update(step=step, pct=pct)

    try:
        await install(release_id, sha256, uuid.uuid4().hex[:12], report=report, src=src, uploaded=uploaded)
    except CommandError as e:
        _job.update(step="error", error=str(e))
    except Exception as e:     # shown, not lost in a background task
        logger.exception("update to %s not started", release_id)
        _job.update(step="error", error=f"errore interno: {e.__class__.__name__}")


def _start(release_id: str, sha256: str, src: Optional[dict], uploaded: bool, user: User) -> None:
    import time
    from core.concurrency import spawn_background
    _job.clear()
    _job.update(release_id=release_id, step="queued", pct=None, error=None, by=user.username,
                at=int(time.time()), uploaded=uploaded)
    spawn_background(_run_install(release_id, sha256, src, uploaded), f"manager-update-{release_id}")


class InstallIn(Reauth):
    release_id: str = Field(pattern=_RELEASE_ID)


@router.post("/updates/install")
async def updates_install(data: InstallIn, request: Request, user: User = Depends(_admin),
                          session: AsyncSession = Depends(get_session)) -> dict:
    """Install now a newer release the repository's index lists (as the
    automatic updates would, without waiting for the night)."""
    from . import updates
    if _busy():
        raise HTTPException(409, "Un aggiornamento è già in corso")
    src = updates.source()
    if src is None:
        raise HTTPException(409, "Nessun repository delle release: caricare un file .release")
    summary = await asyncio.to_thread(updates.summary)
    if summary["index"] is None or summary["index"]["expired"]:
        raise HTTPException(409, "Indice delle release assente o scaduto: aggiornarlo prima")
    if data.release_id not in {e["release_id"] for e in summary["newer"]}:
        raise HTTPException(409, "Release non installabile: non è tra le più recenti dell'indice")
    index = await asyncio.to_thread(updates.cached)
    entry = protocol.index_entry(index, data.release_id) if index else None
    if entry is None:
        raise HTTPException(409, "Release non presente nell'indice")
    await require_reauth(session, request, user, data)
    _event("manager.update", f"update to {data.release_id} started by {user.username}", user, request,
           {"release_id": data.release_id, "source": src["url"]})
    _start(data.release_id, entry["file_sha256"], src, False, user)
    return await asyncio.to_thread(_updates_status)


class UploadIn(Reauth):
    size: int = Field(ge=1, le=UPLOAD_MAX)


def _upload_dir() -> str:
    import os
    from .update import downloads_dir
    path = os.path.join(downloads_dir(), "upload")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def _drop_upload() -> None:
    import os
    if _upload.get("path"):
        try:
            os.unlink(_upload["path"])
        except FileNotFoundError:
            pass
    _upload.clear()


def _current_upload(upload_id: str, user: User) -> dict:
    import time
    if _upload and time.time() - _upload["at"] > UPLOAD_TTL:
        _drop_upload()
    if not _upload or _upload["id"] != upload_id or _upload["by"] != user.username:
        raise HTTPException(404, "Caricamento non trovato o scaduto")
    return _upload


@router.post("/updates/upload")
async def upload_start(data: UploadIn, request: Request, user: User = Depends(_admin),
                       session: AsyncSession = Depends(get_session)) -> dict:
    """Start uploading a signed .release (replaces an upload in progress)."""
    import os
    import secrets
    import time
    if _busy():
        raise HTTPException(409, "Un aggiornamento è già in corso")
    await require_reauth(session, request, user, data)
    await asyncio.to_thread(_drop_upload)
    upload_id = secrets.token_hex(12)
    path = os.path.join(await asyncio.to_thread(_upload_dir), f"{upload_id}.part")
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    _upload.update(id=upload_id, size=data.size, received=0, by=user.username, at=time.time(), path=path)
    return {"upload_id": upload_id, "chunk": UPLOAD_CHUNK}


@router.put("/updates/upload/{upload_id}")
async def upload_chunk(upload_id: str, offset: int = Form(..., ge=0), chunk: UploadFile = File(...),
                       user: User = Depends(_admin)) -> dict:
    """One chunk, at the offset where the previous one ended."""
    up = _current_upload(upload_id, user)
    if offset != up["received"]:
        raise HTTPException(409, f"Blocco fuori sequenza: atteso l'offset {up['received']}")
    body = await chunk.read(UPLOAD_CHUNK + 1)
    if not body or len(body) > UPLOAD_CHUNK or up["received"] + len(body) > up["size"]:
        raise HTTPException(400, "Blocco non valido")

    def append():
        with open(up["path"], "ab") as f:
            f.write(body)
    await asyncio.to_thread(append)
    up["received"] += len(body)
    return {"received": up["received"], "size": up["size"]}


def _release_of(path: str) -> tuple[str, str]:
    """(release_id, sha256) of an uploaded .release: the id from its manifest
    (only read, never extracted: madmind and the updater check the file as
    root, signature first)."""
    import hashlib
    import re
    import tarfile
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    try:
        with tarfile.open(path, "r:") as tar:
            for _ in range(3):
                member = tar.next()
                if member is None:
                    break
                if member.name == "manifest.json" and member.isfile() and member.size <= 65536:
                    manifest = json.loads(tar.extractfile(member).read())
                    rid = manifest.get("release_id") if isinstance(manifest, dict) else None
                    if isinstance(rid, str) and re.match(_RELEASE_ID, rid):
                        return rid, h.hexdigest()
                    break
    except (tarfile.TarError, ValueError, OSError):
        pass
    raise ValueError("file non riconosciuto: non è una release di MADMIN")


@router.post("/updates/upload/{upload_id}/install")
async def upload_install(upload_id: str, request: Request, user: User = Depends(_admin)) -> dict:
    """The upload is complete: madmind checks the release (signature,
    downgrade, operating system) and starts the updater."""
    import os
    from .update import downloads_dir
    up = _current_upload(upload_id, user)
    if up["received"] != up["size"]:
        raise HTTPException(409, "Caricamento incompleto")
    if _busy():
        raise HTTPException(409, "Un aggiornamento è già in corso")
    try:
        release_id, sha256 = await asyncio.to_thread(_release_of, up["path"])
    except ValueError as e:
        await asyncio.to_thread(_drop_upload)
        raise HTTPException(400, str(e))
    os.replace(up["path"], os.path.join(downloads_dir(), f"{release_id}.release"))
    _upload.clear()
    _event("manager.update", f"update to {release_id} (uploaded file) started by {user.username}", user, request,
           {"release_id": release_id, "sha256": sha256, "uploaded": True})
    _start(release_id, sha256, None, True, user)
    return await asyncio.to_thread(_updates_status)


@router.delete("/updates/upload/{upload_id}")
async def upload_cancel(upload_id: str, user: User = Depends(_admin)) -> dict:
    _current_upload(upload_id, user)
    await asyncio.to_thread(_drop_upload)
    return {"ok": True}


# --- Backups kept by the manager ---

@router.get("/backups")
async def backups(_user: User = Depends(_admin)) -> list:
    """This instance's backups on the manager; none without a manager."""
    from .backups import remote_backups
    from .client import manager_agent
    from .commands import CommandError
    if manager_agent.identity is None:
        return []
    try:
        return await remote_backups()
    except CommandError as e:
        raise HTTPException(502, str(e))


@router.post("/backups/{backup_id}/restore")
async def restore(backup_id: str, data: Reauth, request: Request, user: User = Depends(_admin),
                  session: AsyncSession = Depends(get_session)) -> dict:
    """Restores the configuration from one of this instance's backups on the
    manager; MADMIN restarts afterwards."""
    from .backups import restore as do_restore
    from .commands import CommandError
    _enrolled()
    await require_reauth(session, request, user, data)
    try:
        return await do_restore(backup_id, user.username)
    except CommandError as e:
        raise HTTPException(409 if e.code == protocol.ERR_PRECONDITION else 400, str(e))
