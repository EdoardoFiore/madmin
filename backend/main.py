"""
MADMIN - Modular Admin System

Main FastAPI application entry point.
Handles:
- Application initialization
- Router registration
- Database setup
- Module loading
- Startup/shutdown events
"""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from sqlalchemy import select
from config import MADMIN_VERSION
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
import os

from config import get_settings
from core.timeutil import utcnow

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class _RedactDownloadTokens(logging.Filter):
    """
    uvicorn's access log writes every path to the journal, which logs.view
    reads: mask the VPN config-download token (the credential itself).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        from core.audit.middleware import redact_text
        if isinstance(record.args, tuple):
            record.args = tuple(redact_text(a) if isinstance(a, str) else a for a in record.args)
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactDownloadTokens())

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan handler.
    Runs on startup and shutdown.
    """
    logger.info("MADMIN starting up...")

    # First, so systemd sees pings while the rest of startup runs
    import asyncio
    from core import sdnotify
    sdnotify.init()
    watchdog_task = asyncio.create_task(sdnotify.watchdog_loop(), name="systemd-watchdog")
    
    # Import here to avoid circular imports
    from core.database import init_db, async_session_maker
    from core.auth.service import init_core_permissions
    from core.auth.rate_limiter import login_rate_limiter
    from core.firewall.orchestrator import firewall_orchestrator
    from core.modules.loader import module_loader

    # Initialize database
    logger.info("Initializing database...")
    await init_db()

    # Initialize core permissions
    async with async_session_maker() as session:
        await init_core_permissions(session)

    # Restore rate limiter state from DB (survives restarts). Session revocation
    # needs no warm-up: it is a column on the user, read on every request.
    logger.info("Restoring rate limiter state from DB...")
    async with async_session_maker() as session:
        await login_rate_limiter.load_from_db(session)
    
    # madmind (MADMIN 2): nothing depends on it yet, its absence is logged
    from core.madmind import MadmindError, get_client as get_madmind
    try:
        md = await get_madmind().call("hello", {"client": f"madmin {MADMIN_VERSION}", "protocol": 1})
        logger.info(f"madmind {md.get('daemon')} connected (protocol {md.get('protocol')})")
    except MadmindError as e:
        logger.warning(f"madmind not available: {e.message}")

    # Initialize firewall chains
    logger.info("Initializing firewall chains...")
    await firewall_orchestrator.initialize()

    # Managed LAN reconcile (self-heal) — MUST run before load_all_modules so the
    # DHCP module (if activated here) gets its router mounted in this same boot.
    from core.provisioning.service import provisioning_service
    async with async_session_maker() as session:
        try:
            await provisioning_service.reconcile(session)
            await session.commit()
        except Exception as e:
            logger.error(f"Managed LAN reconcile failed on startup: {e}", exc_info=True)

    # Load installed modules
    logger.info("Loading modules...")
    async with async_session_maker() as session:
        await module_loader.load_all_modules(app, session)
        await session.commit()
    
    # One-shot migration (idempotent): convert legacy inline geo:<cc> rule tokens
    # into geo address objects + rule references, so the uniform address-object
    # path fully replaces the old inline geo path.
    async with async_session_maker() as session:
        try:
            import re as _geo_re_mod
            from core.firewall.models import (
                MachineFirewallRule, AddressObject, FirewallRuleAddress,
            )
            from core.firewall import addresses as fw_addresses
            geo_re = _geo_re_mod.compile(r'^geo:([a-z]{2})$', _geo_re_mod.IGNORECASE)
            migrated = 0
            rows = (await session.execute(select(MachineFirewallRule))).scalars().all()
            for rule in rows:
                for direction in ("source", "destination"):
                    m = geo_re.match(getattr(rule, direction) or "")
                    if not m:
                        continue
                    cc = m.group(1).lower()
                    obj = (await session.execute(
                        select(AddressObject).where(
                            AddressObject.type == "geo", AddressObject.value == cc
                        )
                    )).scalars().first()
                    if not obj:
                        ref_key = None
                        for _ in range(12):
                            k = fw_addresses.new_ref_key()
                            if (await session.execute(
                                select(AddressObject).where(AddressObject.ref_key == k)
                            )).scalar_one_or_none() is None:
                                ref_key = k
                                break
                        name, base, n = f"Geo {cc.upper()}", f"Geo {cc.upper()}", 2
                        while (await session.execute(
                            select(AddressObject).where(AddressObject.name == name)
                        )).scalar_one_or_none() is not None:
                            name, n = f"{base} ({n})", n + 1
                        obj = AddressObject(ref_key=ref_key, name=name, type="geo",
                                            value=cc, enabled=True)
                        session.add(obj)
                        await session.flush()
                    has_ref = (await session.execute(
                        select(FirewallRuleAddress).where(
                            FirewallRuleAddress.rule_id == rule.id,
                            FirewallRuleAddress.direction == direction,
                            FirewallRuleAddress.object_id == obj.id,
                        )
                    )).scalar_one_or_none()
                    if has_ref is None:
                        session.add(FirewallRuleAddress(
                            rule_id=rule.id, direction=direction, object_id=obj.id, order=0))
                    setattr(rule, direction, None)
                    session.add(rule)
                    migrated += 1
            if migrated:
                await session.commit()
                logger.info(f"Migrated {migrated} legacy geo: rule tokens to geo address objects")
        except Exception as e:
            await session.rollback()
            logger.error(f"Legacy geo: migration failed: {e}", exc_info=True)

    # Commit-confirm: a change still unconfirmed when MADMIN stopped. If
    # madmind went back to the confirmed ruleset meanwhile, the database
    # goes back too before anything is loaded from it.
    from core.firewall import commit as fw_commit
    async with async_session_maker() as session:
        try:
            outcome = await fw_commit.recover(session)
            if outcome:
                logger.info(f"Firewall commit at startup: {outcome}")
        except Exception as e:
            logger.error(f"Firewall commit recovery failed on startup: {e}", exc_info=True)

    # Apply firewall rules from database
    async with async_session_maker() as session:
        try:
            await firewall_orchestrator.apply_rules(session, version_kind="boot")
            # apply_rules keeps the forward section table in sync with the rules
            await session.commit()
        except Exception as e:
            logger.error(f"Firewall apply_rules failed on startup: {e}", exc_info=True)

    # Reconcile worker: commits to module tables (core.firewall.triggers) and
    # every minute rebuild the ruleset from the database; started before the
    # modules' startup hooks
    from core.firewall import nft_engine
    nft_engine.start()
    fw_commit.start()

    # Restore services that were UP before the last restart (non-blocking).
    # Runs each module's on_startup hook after firewall rules are applied, so
    # module start logic can layer its dynamic chains on top of the base ruleset.
    async def restore_services():
        try:
            async with async_session_maker() as session:
                await module_loader.run_startup_hooks(session)
            logger.info("Service auto-restore (on_startup hooks) completed")
        except Exception as e:
            logger.error(f"Service auto-restore failed: {e}", exc_info=True)

    restore_task = asyncio.create_task(restore_services())
    logger.info("Service auto-restore started in background")

    # Start background stats collection task
    from core.system.service import system_service, save_stats_to_history, save_network_traffic
    
    stats_task_running = True
    
    async def collect_stats_periodically():
        """Background task to collect system stats every 60 seconds."""
        while stats_task_running:
            try:
                async with async_session_maker() as session:
                    # Collect system stats
                    stats = await asyncio.to_thread(system_service.get_stats)
                    if stats.get("available"):
                        await save_stats_to_history(
                            session,
                            cpu=stats["cpu"]["percent"],
                            ram=stats["memory"]["percent"],
                            disk=stats["disk"]["percent"],
                            ram_used=stats["memory"]["used"],
                            ram_total=stats["memory"]["total"],
                            disk_used=stats["disk"]["used"],
                            disk_total=stats["disk"]["total"]
                        )
                        from core.events import service as events
                        events.check_usage("disk", stats["disk"]["percent"])
                        events.check_usage("ram", stats["memory"]["percent"])
                    
                    # Collect network traffic
                    await save_network_traffic(session)
                    # Firewall activity (dashboard)
                    from core.system.service import save_firewall_stats
                    await save_firewall_stats(session)
            except Exception:
                logger.exception("Background stats collection error")
            
            await asyncio.sleep(60)  # Collect every 60 seconds
    
    # Start the background task
    stats_task = asyncio.create_task(collect_stats_periodically())
    logger.info("Background stats collection started (every 60s)")
    
    # Start scheduled backup task
    from core.settings.models import BackupSettings
    from core.backup.service import backup_due, run_backup
    from datetime import datetime, timedelta

    backup_task_running = True

    async def scheduled_backup_task():
        """Background task to run scheduled backups."""
        while backup_task_running:
            try:
                async with async_session_maker() as session:
                    result = await session.execute(
                        select(BackupSettings).where(BackupSettings.id == 1)
                    )
                    settings = result.scalar_one_or_none()

                    if settings and settings.enabled and backup_due(settings, datetime.now()):
                        logger.info(f"Starting scheduled backup (frequency: {settings.frequency})")
                        # Marked before running: a backup that crashes the task
                        # must not be retried every minute
                        settings.last_run_time = utcnow()
                        settings.last_run_status = "running"
                        session.add(settings)
                        await session.commit()

                        backup_result = await run_backup(
                            session=session,
                            retention_days=settings.retention_days
                        )

                        if backup_result.get("success"):
                            settings.last_run_status = "success"
                        elif backup_result.get("archive"):
                            # Archive created locally, but upload failed
                            settings.last_run_status = "upload_failed"
                        else:
                            settings.last_run_status = "failed"
                        session.add(settings)
                        await session.commit()

                        from core.events import service as events
                        if backup_result.get("success"):
                            logger.info(f"Scheduled backup completed: {backup_result.get('archive')}")
                            events.system("backup.scheduled_done", "scheduled backup completed",
                                          data={"archive": backup_result.get("archive")})
                        else:
                            logger.error(f"Scheduled backup failed: {backup_result.get('errors')}")
                            events.system("backup.scheduled_failed", "scheduled backup failed", level="error",
                                          data={"status": settings.last_run_status,
                                                "errors": "; ".join(map(str, backup_result.get("errors") or []))})

            except Exception:
                logger.exception("Scheduled backup task error")

            await asyncio.sleep(60)  # Check every minute

    backup_task = asyncio.create_task(scheduled_backup_task())
    logger.info("Scheduled backup task started")
    
    # Start audit log cleanup task
    from core.audit.service import cleanup_old_logs
    from core.auth.rate_limiter import login_rate_limiter
    
    audit_cleanup_running = True
    
    async def audit_cleanup_task():
        """
        Prune old audit entries and stale login-limiter rows. First run shortly
        after startup (a VM rebooted daily would otherwise never reach the
        24h mark), then every 24h.
        """
        delay = 300
        while audit_cleanup_running:
            try:
                await asyncio.sleep(delay)
                delay = 86400
                async with async_session_maker() as session:
                    await cleanup_old_logs(session)
                    await login_rate_limiter.cleanup_stale(session)
                async with async_session_maker() as session:
                    await events_service.cleanup(session)
                    await events_service.check_expiring(session)
                async with async_session_maker() as session:
                    await blocked_service.cleanup(session)
                async with async_session_maker() as session:
                    await traffic_service.cleanup(session)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Audit log cleanup error")
    
    audit_task = asyncio.create_task(audit_cleanup_task())
    logger.info("Audit log cleanup task started (every 24h)")

    # Events (2.28.0): madmind's read every few seconds; MADMIN's start
    # recorded, with the version change when there was one (update, rollback)
    from core.blocked import service as blocked_service
    from core.traffic import service as traffic_service
    from core.events import service as events_service
    events_running = True
    events_task = asyncio.create_task(events_service.ingest_loop(lambda: not events_running), name="events-ingest")
    # Blocked packets (2.29.0): madmind's NFLOG reader, read the same way
    blocked_task = asyncio.create_task(blocked_service.ingest_loop(lambda: not events_running),
                                       name="blocked-ingest")
    # Traffic log (2.30.0): connections of logging rules, when they end
    traffic_ingest_task = asyncio.create_task(traffic_service.ingest_loop(lambda: not events_running),
                                              name="traffic-ingest")
    # Size cap of the traffic + blocked logs (oldest days dropped first)
    logs_cap_task = asyncio.create_task(traffic_service.cap_loop(lambda: not events_running), name="logs-cap")
    try:
        async with async_session_maker() as session:
            await events_service.record_start(session, MADMIN_VERSION)
    except Exception:
        logger.exception("Start event not recorded")

    # Start address-object dynamic refresh task (daily at midnight): re-resolve
    # fqdn objects and re-download geo country lists, then reload the ruleset.
    import json as _json
    from core.firewall import addresses as fw_addresses
    from core.firewall.models import AddressObject

    address_refresh_running = True

    def _seconds_until_midnight() -> float:
        now = datetime.now()
        next_midnight = (now + timedelta(days=1)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        return (next_midnight - now).total_seconds()

    async def address_refresh_task():
        """Refresh fqdn/geo address objects every day at midnight."""
        while address_refresh_running:
            try:
                await asyncio.sleep(_seconds_until_midnight())
                async with async_session_maker() as session:
                    result = await session.execute(
                        select(AddressObject).where(
                            AddressObject.enabled == True,
                            AddressObject.type.in_(("fqdn", "geo")),
                        )
                    )
                    objs = result.scalars().all()
                    if not objs:
                        continue
                    obj_dicts = []
                    for o in objs:
                        ips = None
                        if o.resolved_ips:
                            try:
                                ips = _json.loads(o.resolved_ips)
                            except Exception:
                                ips = None
                        obj_dicts.append({
                            "ref_key": o.ref_key, "type": o.type, "value": o.value,
                            "enabled": o.enabled, "resolved_ips": ips,
                        })
                    fresh = await asyncio.to_thread(fw_addresses.refresh_dynamic, obj_dicts)
                    if fresh:
                        now = utcnow()
                        for o in objs:
                            if o.ref_key in fresh:
                                o.resolved_ips = _json.dumps(fresh[o.ref_key])
                                o.resolved_at = now
                                session.add(o)
                        await session.commit()
                    nft_engine.request_reconcile()
                    logger.info(f"Address: refreshed {len(objs)} dynamic objects (fqdn/geo)")
                    from core.events import service as events
                    events.system("firewall.addresses_refreshed", f"{len(objs)} fqdn/geo address object(s) refreshed",
                                  data={"objects": len(objs), "changed": len(fresh or {})})
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Address refresh task error")

    address_task = asyncio.create_task(address_refresh_task())

    # Per-rule traffic history (firewall sparklines): snapshot the kernel
    # counters every 5 minutes, keep 7 days of samples
    from core.firewall.models import RuleTrafficSample
    from sqlalchemy import delete as sa_delete
    from core.concurrency import spawn_background

    async def traffic_sample_task():
        while True:
            try:
                await asyncio.sleep(300)
                async with async_session_maker() as session:
                    await firewall_orchestrator.snapshot_counters(session)
                    await session.execute(sa_delete(RuleTrafficSample).where(
                        RuleTrafficSample.ts < utcnow() - timedelta(days=7)))
                    await session.commit()
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Firewall traffic sampling error")

    traffic_task = spawn_background(traffic_sample_task(), "firewall-traffic-sampling")

    # The panel's certificate where madmind keeps it (once, after the update)
    from core.settings.service import network_service
    spawn_background(network_service.setup(), "panel-setup")

    # Traffic captures: none survives a restart; the pcap of an ended one is
    # removed once its download window is over
    from core.firewall import capture as fw_capture
    await asyncio.to_thread(fw_capture.purge_dir)

    async def capture_cleanup_task():
        while True:
            try:
                await asyncio.sleep(300)
                await fw_capture.cleanup_expired()
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Capture cleanup error")

    capture_task = spawn_background(capture_cleanup_task(), "capture-cleanup")
    logger.info("Address dynamic refresh task started (daily at midnight)")

    # Start external syslog forwarder (audit log -> external collector).
    from core.audit.syslog import syslog_forwarder
    await syslog_forwarder.load_config()
    syslog_task = spawn_background(syslog_forwarder.run(), "syslog-forwarder")
    logger.info("Syslog forwarder task started")

    # MADMIN Manager agent (idle until the instance is enrolled) and the expiry of
    # manager support accesses
    from core.manager.client import manager_agent, load_command_handlers
    from core.manager.support import sweeper as manager_support_sweeper
    load_command_handlers()
    manager_task = spawn_background(manager_agent.run(), "manager-agent")
    manager_sweeper_task = spawn_background(manager_support_sweeper(), "manager-support-sweeper")
    from core.manager import updates as manager_updates
    manager_updates_task = spawn_background(manager_updates.run(), "manager-release-index")
    from core.manager import autoupdate as manager_autoupdate
    manager_autoupdate_task = spawn_background(manager_autoupdate.run(), "manager-autoupdate")
    # A kernel on trial on an instance without a manager is confirmed here
    from core.manager.osactions import local_kernel_confirm
    kernel_confirm_task = spawn_background(local_kernel_confirm(), "kernel-local-confirm")
    # Accounts of the directories: still valid? (2.57.0)
    from core.identity.service import run_checks as identity_checks
    identity_task = spawn_background(identity_checks(), "identity-checks")

    logger.info("MADMIN ready!")
    sdnotify.notify("READY=1")
    
    yield
    
    # Shutdown
    logger.info("MADMIN shutting down...")
    events_running = False
    events_service.system("madmin.stopping", f"MADMIN {MADMIN_VERSION} stopping", data={"version": MADMIN_VERSION})
    try:
        from core.audit.writer import event_writer
        await asyncio.wait_for(event_writer.stop(), timeout=5)
    except Exception:
        pass
    events_task.cancel()
    blocked_task.cancel()
    traffic_ingest_task.cancel()
    logs_cap_task.cancel()
    sdnotify.notify("STOPPING=1")
    watchdog_task.cancel()
    stats_task_running = False
    backup_task_running = False
    audit_cleanup_running = False
    address_refresh_running = False
    stats_task.cancel()
    backup_task.cancel()
    audit_task.cancel()
    address_task.cancel()
    syslog_task.cancel()
    manager_task.cancel()
    manager_sweeper_task.cancel()
    manager_updates_task.cancel()
    manager_autoupdate_task.cancel()
    kernel_confirm_task.cancel()
    identity_task.cancel()
    traffic_task.cancel()
    capture_task.cancel()
    restore_task.cancel()
    await nft_engine.stop()
    await fw_commit.stop()
    await fw_capture.stop_all()
    try:
        await restore_task
    except asyncio.CancelledError:
        pass
    try:
        await stats_task
    except asyncio.CancelledError:
        pass
    try:
        await backup_task
    except asyncio.CancelledError:
        pass
    try:
        await audit_task
    except asyncio.CancelledError:
        pass
    try:
        await address_task
    except asyncio.CancelledError:
        pass
    try:
        await syslog_task
    except asyncio.CancelledError:
        pass
    for task in (manager_task, manager_sweeper_task, manager_updates_task, manager_autoupdate_task,
                 kernel_confirm_task):
        try:
            await task
        except asyncio.CancelledError:
            pass

    # Write the audit entries still queued
    from core.audit.writer import audit_writer
    await audit_writer.stop()


class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


def create_app() -> FastAPI:
    """
    Application factory.
    Creates and configures the FastAPI application.
    """
    from core.openapi import CORE_TAGS, setup_openapi
    from core.system import warmup  # noqa: F401  the 5 minutes count from here, not from the first health check

    app = FastAPI(
        title="MADMIN",
        description="Modular Admin System — Manage your Ubuntu server with ease.\n\n"
                    "Provides core system management (firewall, network, services, cron) "
                    "and a dynamic module system (DHCP, DNS, OpenVPN, WireGuard, IPsec).",
        version=MADMIN_VERSION,
        lifespan=lifespan,
        openapi_tags=list(CORE_TAGS),
        docs_url="/api/docs" if settings.debug else None,
        redoc_url="/api/redoc" if settings.debug else None,
        openapi_url="/api/openapi.json" if settings.debug else None,
        contact={"name": "MADMIN", "url": "https://github.com/edoardo-f/madmin"},
    )

    # Custom OpenAPI schema with JWT security
    setup_openapi(app)

    @app.exception_handler(Exception)
    async def unhandled_exception(request: Request, exc: Exception):
        # Full traceback in the journal; the client gets no internals (paths,
        # SQL, command lines), whatever DEBUG says
        logger.error(f"Unhandled error on {request.method} {request.url.path}", exc_info=exc)
        return JSONResponse(status_code=500, content={"detail": "Errore interno del server"})
    
    # CORS middleware — no allow_credentials; auth uses Bearer token in localStorage
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.add_middleware(_SecurityHeadersMiddleware)
    
    # Audit log middleware (logs API calls with user identity)
    from core.audit.middleware import AuditLogMiddleware
    app.add_middleware(AuditLogMiddleware)
    
    # Register core routers
    from core.auth.router import router as auth_router
    from core.firewall.router import router as firewall_router
    from core.firewall.capture_router import router as capture_router
    from core.modules.router import router as modules_router
    from core.settings.router import router as settings_router
    from core.files.router import router as files_router
    from core.backup.router import router as backup_router
    from core.system.router import router as system_router
    from core.versions.router import router as versions_router
    from core.services.router import router as services_router
    from core.network.router import router as network_router
    from core.cron.router import router as cron_router
    from core.audit.router import router as audit_router
    from core.events.router import router as events_router
    from core.blocked.router import router as blocked_router
    from core.traffic.router import router as traffic_router
    from core.provisioning.router import router as provisioning_router
    from core.manager.router import router as manager_router
    from core.identity.router import router as identity_router
    
    app.include_router(auth_router)
    app.include_router(firewall_router)
    app.include_router(capture_router)
    app.include_router(modules_router)
    app.include_router(settings_router)
    app.include_router(files_router)
    app.include_router(backup_router)
    app.include_router(system_router)
    app.include_router(versions_router)
    app.include_router(services_router)
    app.include_router(network_router)
    app.include_router(cron_router)
    app.include_router(audit_router)
    app.include_router(events_router)
    app.include_router(blocked_router)
    app.include_router(traffic_router)
    app.include_router(provisioning_router)
    app.include_router(manager_router)
    app.include_router(identity_router)
    
    # UI Router for frontend
    from core.auth.dependencies import get_current_user
    from core.auth.models import User

    @app.get("/api/ui/menu", tags=["System"], include_in_schema=False)
    async def get_full_menu(current_user: User = Depends(get_current_user)):
        """Get complete menu structure for frontend sidebar."""
        from core.modules.loader import module_loader
        
        # Core menu items (labels are i18n keys, resolved by the frontend).
        # "permission" is either a slug, null (always visible), or a list meaning
        # "any of these" — the Settings page hosts several independently-gated
        # sections, so holding any one of them is enough to reach it.
        core_menu = [
            {"label": "menu.dashboard", "icon": "home", "route": "#dashboard", "permission": None},
            {"label": "menu.users", "icon": "users", "route": "#users", "permission": "users.view"},
            {"label": "menu.firewall", "icon": "shield", "route": "#firewall", "permission": "firewall.view"},
            {"label": "menu.network", "icon": "network", "route": "#network", "permission": "network.view"},
            {"label": "menu.crontab", "icon": "clock", "route": "#crontab", "permission": "cron.view"},
            {"label": "menu.logs", "icon": "file-text", "route": "#logs", "permission": "logs.view"},
            {"label": "menu.settings", "icon": "settings", "route": "#settings",
             "permission": ["settings.view", "smtp.view", "backup.view", "services.manage"]},
            {"label": "menu.modules", "icon": "puzzle", "route": "#modules", "permission": "modules.view"},
        ]
        
        # Add module menu items
        module_menu = module_loader.get_menu_items()
        
        return {
            "core": core_menu,
            "modules": module_menu
        }
    
    # Health check endpoint
    @app.get("/api/health", tags=["System"])
    async def health_check():
        """
        Health check endpoint, unauthenticated (installer, monitoring). 503
        when the database is unreachable, so a probe reading only the status
        code sees the outage. The version is not disclosed here.

        `status` is `warmup` for the first 5 minutes after MADMIN or madmind
        started, with the seconds left in `warmup_remaining_s`. The code stays
        200: the updater and the installer take it as "it started".
        """
        from core.database import check_db_connection
        from core.system.warmup import warmup_remaining

        if not await check_db_connection():
            return JSONResponse(status_code=503, content={"status": "degraded", "database": "disconnected"})
        remaining = await warmup_remaining()
        if remaining:
            return {"status": "warmup", "database": "connected", "warmup_remaining_s": remaining}
        return {"status": "healthy", "database": "connected"}
    
    # Mount static frontend files
    # This should be done after all API routes
    frontend_dir = os.path.join(os.path.dirname(__file__), "..", "frontend")
    uploads_dir = os.environ.get("MADMIN_UPLOAD_DIR", "/opt/madmin/uploads")
    
    # Mount uploads directory
    if os.path.exists(uploads_dir) or True:  # Create if needed when accessed
        os.makedirs(uploads_dir, exist_ok=True)
        app.mount("/uploads", StaticFiles(directory=uploads_dir), name="uploads")
    
    if os.path.exists(frontend_dir):
        # Note: Static assets (/static/*) are served directly by Nginx
        # Module static files are mounted at /static/modules/{module_id} by module_loader
        
        @app.get("/", include_in_schema=False)
        async def serve_index():
            return FileResponse(os.path.join(frontend_dir, "index.html"))

        @app.get("/login", include_in_schema=False)
        async def serve_login():
            return FileResponse(os.path.join(frontend_dir, "login.html"))
    
    return app


# Create the application instance
app = create_app()



