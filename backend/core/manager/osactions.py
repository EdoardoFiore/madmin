"""
OS actions (ROADMAP 9.1): os.refresh, os.upgrade, os.reboot, os.reboot.cancel.

The manager names a category, never a package or a command line. madmind
(core/madmind/host.py) has the work done by the updater
(/opt/madmin/updater/madmin-update, standard library only), the upgrade in a
transient systemd unit: a package upgrade may restart MADMIN (needrestart),
and must not die with it. The command follows the unit through its job file
(state/os-<command id>.json); a command re-sent after MADMIN restarted
attaches to the job already running instead of starting a second one.

A reboot with a newer kernel installed boots it once on trial; the running
kernel stays the default until the manager confirms the new one
(kernel_confirm in the answer to the first report after the boot), or, on an
instance without a manager, until local_kernel_confirm sees it healthy. Not
confirmed within 15 minutes of the boot, madmin-boot-check.timer reboots into
the previous kernel. The trial is reported in every report's state.kernel.
"""
import asyncio
import json
import logging
import os
import re
import time
from typing import List, Optional

from pydantic import Field, field_validator

from config import build_info, get_settings
from core.madmind import host
from core.madmind.client import MadmindError

from . import protocol
from .commands import CommandArgs, CommandContext, CommandError, command, host_task

logger = logging.getLogger(__name__)

JOB_POLL = 3
UPGRADE_TIMEOUT = 5400


def _read_json(path: str):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def kernel_summary(trial: Optional[dict]) -> Optional[dict]:
    """The kernel trial, as reported to the manager (None: never one)."""
    if not trial:
        return None
    return {k: trial.get(k) for k in ("kernel", "previous", "result", "detail", "started_at", "confirmed_at",
                                      "failed_at", "reason")}


async def kernel_state() -> Optional[dict]:
    try:
        return kernel_summary((await host.state())["kernel"])
    except MadmindError as e:
        logger.warning("Manager: kernel trial not read: %s", e)
        return None


async def kernel_confirm(kernel: str) -> bool:
    """answer.kernel_confirm: the trial kernel came up and reached the manager."""
    st = await kernel_state() or {}
    if st.get("result") != "pending" or st.get("kernel") != kernel or os.uname().release != kernel:
        return False
    try:
        await host.task("kernel_confirm", kernel=kernel)
    except MadmindError as e:
        logger.warning("Manager: kernel %s not confirmed: %s", kernel, e)
        return False
    return True


def _require_updater() -> None:
    if build_info()["layout"] < 1:
        raise CommandError("installazione senza updater (layout precedente): reinstallare l'istanza",
                           protocol.ERR_PRECONDITION)


async def _busy() -> Optional[str]:
    """Why an OS action cannot start now (an update, a restore), or None."""
    from .update import update_state
    if (await update_state() or {}).get("result") in ("running", "verifying"):
        return "aggiornamento di MADMIN in corso"
    from core.concurrency import is_locked
    if is_locked("manager-backup"):
        return "backup o ripristino in corso"
    return None


def _reboots_dir() -> str:
    return os.path.join(get_settings().data_dir, "manager", "reboots")


def _prune_markers(days: int = 30) -> None:
    """Markers of old reboots (the manager re-sends a command for a day at most)."""
    limit = time.time() - days * 86400
    for name in os.listdir(_reboots_dir()):
        path = os.path.join(_reboots_dir(), name)
        try:
            if os.path.getmtime(path) < limit:
                os.unlink(path)
        except OSError:
            pass


# --- Reboot (os.reboot from the manager, "Riavvia firewall" in the panel) ---

# Physical interfaces up when the reboot was asked: a new kernel whose driver
# does not bring one of them back is not confirmed (local_kernel_confirm)
REBOOT_INTERFACES = "reboot-interfaces.json"
KERNEL_CONFIRM_AFTER = 300
_CONFIRM_POLL = 30


def physical_up() -> List[str]:
    """Physical network interfaces (with a device) that are up now."""
    names = []
    try:
        entries = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return names
    for name in entries:
        base = os.path.join("/sys/class/net", name)
        if not os.path.exists(os.path.join(base, "device")):
            continue
        try:
            with open(os.path.join(base, "operstate")) as f:
                if f.read().strip() == "up":
                    names.append(name)
        except OSError:
            pass
    return names


async def check_reboot() -> None:
    """CommandError (precondition) when a reboot cannot start now."""
    _require_updater()
    busy = await _busy()
    if busy:
        raise CommandError(busy, protocol.ERR_PRECONDITION)


async def reboot(delay_minutes: int, reason: str) -> dict:
    """Reboot through madmind, the newest kernel on trial. Raises CommandError
    (precondition: an update or a restore is running; busy: another job)."""
    await check_reboot()
    # One printable line: it ends up in the wall message
    text = "".join(c for c in " ".join(reason.split()) if c.isprintable())[:400]
    try:
        from . import identity as ident
        ident.write_private(REBOOT_INTERFACES, json.dumps(await asyncio.to_thread(physical_up)).encode())
    except OSError as e:
        logger.warning("Interfaces before the reboot not recorded: %s", e)
    return await host_task("riavvio rifiutato", "reboot", delay_minutes=delay_minutes, reason=text)


def _managed() -> bool:
    """Connected to a manager, which confirms a kernel on trial itself."""
    from . import identity as ident
    try:
        identity = ident.load_identity()
    except Exception:
        return False
    return identity is not None and not identity.revoked


def _interfaces_back() -> bool:
    from . import identity as ident
    raw = ident.read_file(REBOOT_INTERFACES)
    try:
        before = set(json.loads(raw)) if raw else set()
    except (ValueError, TypeError):
        before = set()
    return before <= set(physical_up())


async def local_kernel_confirm() -> None:
    """A kernel on trial on an instance without a manager: confirmed here once
    MADMIN and madmind stay healthy and the physical interfaces that were up
    before the reboot are up again, for KERNEL_CONFIRM_AFTER seconds.
    Otherwise madmin-boot-check reboots into the previous kernel (15 minutes)."""
    from core.madmind.client import get_client
    healthy_since = None
    while True:
        try:
            st = kernel_summary((await host.state())["kernel"]) or {}
        except MadmindError:
            # madmind not answering yet (early in the boot): try again
            await asyncio.sleep(_CONFIRM_POLL or 0)
            continue
        if st.get("result") != "pending" or st.get("kernel") != os.uname().release:
            return
        if _managed():
            return      # the manager confirms it when the instance reaches it
        try:
            await get_client().health()
            ok = await asyncio.to_thread(_interfaces_back)
        except MadmindError:
            ok = False
        now = time.monotonic()
        if not ok:
            healthy_since = None
        elif healthy_since is None:
            healthy_since = now
        elif now - healthy_since >= KERNEL_CONFIRM_AFTER:
            if await kernel_confirm(st["kernel"]):
                logger.info("Kernel %s confirmed locally (no manager)", st["kernel"])
            return
        await asyncio.sleep(_CONFIRM_POLL)


# --- os.refresh ---

@command(protocol.CMD_OS_REFRESH, timeout=900, progress=True)
async def _os_refresh(args: CommandArgs, ctx: CommandContext) -> dict:
    ctx.report("apt-update")
    await host_task("apt-get update fallito", "refresh")
    from .inventory import os_status
    from .client import manager_agent
    manager_agent.facts_changed()
    return {"os_status": await os_status()}


# --- os.upgrade ---

class UpgradeArgs(CommandArgs):
    scope: str = Field(pattern="^(security|all)$")


@command(protocol.CMD_OS_UPGRADE, UpgradeArgs, timeout=UPGRADE_TIMEOUT, persist_result=True, progress=True)
async def _os_upgrade(args: UpgradeArgs, ctx: CommandContext) -> dict:
    _require_updater()
    try:
        job = (await host.state(ctx.cmd_id))["job"]
    except MadmindError as e:
        raise CommandError(f"upgrade non avviato: {e.message}")
    if job is None:
        reason = await _busy()
        if reason:
            raise CommandError(reason, protocol.ERR_BUSY)
        await host_task("upgrade non avviato", "upgrade", command_id=ctx.cmd_id, scope=args.scope)
    # Follows the job (also after a restart of MADMIN in the middle)
    last_step = None
    loop = asyncio.get_running_loop()
    started = loop.time()
    while True:
        try:
            job = (await host.state(ctx.cmd_id))["job"] or {}
        except MadmindError:
            job = {}        # madmind is starting again (the upgrade restarted it)
        if job.get("state") in ("done", "failed"):
            break
        if job.get("step") != last_step:
            last_step = job.get("step")
            ctx.report(last_step or "start")
        if loop.time() - started > UPGRADE_TIMEOUT:
            raise CommandError("upgrade ancora in corso dopo il tempo massimo", protocol.ERR_TIMEOUT)
        await asyncio.sleep(JOB_POLL)
    from .client import manager_agent
    manager_agent.facts_changed()
    if job["state"] == "failed":
        raise CommandError(f"upgrade fallito: {job.get('detail', '')}"[:900],
                           protocol.ERR_BUSY if job.get("code") == "busy" else protocol.ERR_FAILED)
    return {k: job.get(k) for k in ("scope", "changed", "changes", "new_kernels", "reboot_required",
                                    "reboot_packages", "started_at", "finished_at")}


# --- os.reboot ---

class RebootArgs(CommandArgs):
    delay_minutes: int = Field(default=0, ge=0, le=protocol.REBOOT_DELAY_MAX)
    reason: str = Field(min_length=3, max_length=200)


@command(protocol.CMD_OS_REBOOT, RebootArgs, timeout=120, persist_result=True)
async def _os_reboot(args: RebootArgs, ctx: CommandContext) -> dict:
    _require_updater()
    # The reboot may come before the result is stored and sent: the command
    # re-sent after the boot must find it done, never reboot a second time
    marker = os.path.join(_reboots_dir(), f"{ctx.cmd_id}.json")
    done = _read_json(marker)
    if done is not None:
        return {**done, "kernel": os.uname().release, "rebooted": True}
    reason = await _busy()
    if reason:
        raise CommandError(reason, protocol.ERR_PRECONDITION)
    os.makedirs(_reboots_dir(), mode=0o700, exist_ok=True)
    _prune_markers()
    with open(marker, "w") as f:
        json.dump({"delay_minutes": args.delay_minutes, "at": None, "kernel_trial": None}, f)
    try:
        data = await reboot(args.delay_minutes, f"{args.reason} ({ctx.operator})")
    except CommandError as e:
        os.unlink(marker)
        raise CommandError(str(e), protocol.ERR_BUSY if e.code == protocol.ERR_BUSY else protocol.ERR_PRECONDITION)
    result = {"delay_minutes": args.delay_minutes, "at": data["reboot_at"], "kernel_trial": data["kernel_trial"]}
    with open(marker, "w") as f:
        json.dump(result, f)
    return {**result, "kernel": os.uname().release}


@command(protocol.CMD_OS_REBOOT_CANCEL, timeout=60)
async def _os_reboot_cancel(args: CommandArgs, ctx: CommandContext) -> dict:
    _require_updater()
    await host_task("annullamento fallito", "reboot_cancel")
    return {"cancelled": True}


# --- Services running with outdated libraries (needrestart) ---

_SERVICE_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,200}\.service$")


def parse_needrestart(out: str) -> dict:
    """needrestart -b (list only): services running old libraries, kernel and
    microcode status. The automatic updates restart services themselves (at
    their nightly time); what is left here needs a restart by hand."""
    services, data = [], {}
    for line in out.splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        if key == "NEEDRESTART-SVC" and _SERVICE_RE.match(value):
            services.append(value)
        elif key == "NEEDRESTART-UCSTA":
            data["microcode_outdated"] = value == "2"
        elif key == "NEEDRESTART-KSTA":
            # 1 current, 2 ABI compatible upgrade pending, 3 version upgrade pending
            data["kernel_outdated"] = value in ("2", "3")
    data["restart_services"] = sorted(set(services))
    return data


async def needrestart_state() -> dict:
    try:
        reply = await host.query("needrestart")
    except MadmindError as e:
        logger.warning("Manager: needrestart not read: %s", e)
        return {}
    return parse_needrestart(reply["output"]) if reply["installed"] else {}


class ServicesRestartArgs(CommandArgs):
    # None = every service needrestart lists now
    services: Optional[List[str]] = Field(default=None, max_length=100)

    @field_validator("services")
    @classmethod
    def _names(cls, v):
        if v is not None and any(not _SERVICE_RE.match(s) for s in v):
            raise ValueError("service names: <name>.service")
        return v


@command(protocol.CMD_OS_SERVICES_RESTART, ServicesRestartArgs, timeout=300, persist_result=True)
async def _os_services_restart(args: ServicesRestartArgs, ctx: CommandContext) -> dict:
    """Restarts services needrestart lists (only those: madmind checks them, the
    manager cannot name any other unit). In a transient unit, MADMIN last:
    restarting madmin.service ends this process, the result is persisted
    before."""
    _require_updater()
    reason = await _busy()
    if reason:
        raise CommandError(reason, protocol.ERR_PRECONDITION)
    reply = await host_task("riavvio dei servizi non avviato", "restart_services", command_id=ctx.cmd_id,
                            services=args.services)
    restarted = reply["services"]
    result = {"restarted": restarted, "skipped": sorted(set(args.services or []) - set(restarted))}
    if not restarted:
        return result
    from .client import manager_agent
    manager_agent.facts_changed()
    return {**result, "unit": reply["unit"]}


# --- Time of the automatic security updates (unattended-upgrades) ---

AUTOUPDATE_DROPIN = "/etc/systemd/system/apt-daily-upgrade.timer.d/50-madmin.conf"


def autoupdate_window() -> dict:
    """The time set by the manager (drop-in): {time, tz, randomize_minutes},
    None where there is no drop-in. Reads one file."""
    state = {"time": None, "tz": None, "randomize_minutes": None}
    try:
        text = open(AUTOUPDATE_DROPIN).read()
        m = re.search(r"^OnCalendar=\*-\*-\* (\d\d:\d\d)(?::00)? (\S+)$", text, re.M)
        if m:
            state.update(time=m.group(1), tz=m.group(2))
        m = re.search(r"^RandomizedDelaySec=(\d+)m$", text, re.M)
        if m:
            state["randomize_minutes"] = int(m.group(1))
    except OSError:
        pass
    return state


def autoupdate_state() -> dict:
    """The time set by the manager (drop-in) and the next run."""
    import subprocess
    state = autoupdate_window()
    state["next_run"] = None
    try:
        out = subprocess.run(["systemctl", "list-timers", "apt-daily-upgrade.timer", "--all", "--output=json"],
                             capture_output=True, text=True, timeout=10).stdout
        timers = json.loads(out or "[]")
        if timers and timers[0].get("next"):
            state["next_run"] = int(timers[0]["next"]) // 1_000_000
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return state


class AutoupdateArgs(CommandArgs):
    time: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    tz: str = Field(pattern=r"^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$|^UTC$", max_length=60)
    randomize_minutes: int = Field(default=30, ge=0, le=180)


@command(protocol.CMD_OS_AUTOUPDATE_SET, AutoupdateArgs, timeout=60)
async def _os_autoupdate_set(args: AutoupdateArgs, ctx: CommandContext) -> dict:
    """When unattended-upgrades installs the security updates (and needrestart
    restarts the services that use them): a daily time in a time zone. The
    reboot is never automatic (apt.conf.d/99madmin-unattended-upgrades)."""
    await host_task("orario non impostato", "autoupdate", time=args.time, tz=args.tz,
                    randomize_minutes=args.randomize_minutes)
    from .client import manager_agent
    manager_agent.facts_changed()
    return await asyncio.to_thread(autoupdate_state)
