"""
MADMIN Module Loader

Handles discovery, loading, and activation of bundled modules.
All modules are pre-installed in backend/modules/. This loader handles:
- Discovery of available modules from the modules directory
- Loading enabled modules (router, static, permissions, chains)
- Activate/deactivate lifecycle (migrations on first activation)
"""
import os
import re
import json
import logging
import importlib.util
import inspect
import asyncio
from pathlib import Path
from typing import List, Optional, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import FastAPI, APIRouter
from fastapi.staticfiles import StaticFiles

from config import get_settings
from .models import InstalledModule, ModuleManifest, ModulePermission

logger = logging.getLogger(__name__)
settings = get_settings()

MODULE_ID_RE = re.compile(r'^[a-z0-9_-]+$')

# Image types a manifest icon may point to, relative to the module's static dir
ICON_MEDIA_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp"}


def is_icon_file(icon: Optional[str]) -> bool:
    """True when a manifest icon names a bundled image rather than a Tabler icon or a URL."""
    if not icon or icon.startswith(("http://", "https://", "/")):
        return False
    return Path(icon).suffix.lower() in ICON_MEDIA_TYPES


def resolve_icon(module_id: str, icon: Optional[str]) -> Optional[str]:
    """
    Map a manifest icon to what the frontend renders.

    A bundled image becomes the public icon endpoint: the module's own
    /static/modules/<id> mount exists only while the module is active, but the
    Modules page shows inactive modules too.
    """
    if is_icon_file(icon):
        return f"/api/modules/{module_id}/icon"
    return icon


class ModuleLoader:
    """
    Discovers and loads bundled modules.
    
    Modules are pre-installed in the modules directory and can provide:
    - FastAPI router for backend endpoints
    - Static files for frontend
    - Permissions for access control
    - Firewall chain definitions
    """
    
    def __init__(self):
        self.loaded_modules: Dict[str, Dict[str, Any]] = {}
        self.modules_dir = Path(settings.modules_dir)
    
    @staticmethod
    async def _license_missing(manifest: ModuleManifest) -> bool:
        """True if the module needs a manager license that is not valid now."""
        if manifest.license is None:
            return False
        from core.manager.licenses import is_licensed
        return not await asyncio.to_thread(is_licensed, manifest.license.feature)

    def _parse_manifest(self, manifest_path: Path) -> Optional[ModuleManifest]:
        """Parse and validate a module's manifest.json."""
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return ModuleManifest(**data)
        except FileNotFoundError:
            logger.error(f"Manifest not found: {manifest_path}")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in manifest {manifest_path}: {e}")
            return None
        except Exception as e:
            logger.error(f"Failed to parse manifest {manifest_path}: {e}")
            return None
    
    def discover_modules(self) -> List[str]:
        """
        Discover all available modules by scanning the modules directory.
        Returns list of module IDs.
        """
        modules = []
        
        if not self.modules_dir.exists():
            logger.warning(f"Modules directory does not exist: {self.modules_dir}")
            return modules
        
        for item in self.modules_dir.iterdir():
            if item.is_dir() and MODULE_ID_RE.match(item.name):
                manifest_path = item / "manifest.json"
                if manifest_path.exists():
                    modules.append(item.name)

        return modules
    
    def load_module_router(self, module_id: str, manifest: ModuleManifest) -> Optional[APIRouter]:
        """
        Load a module's FastAPI router.
        
        Args:
            module_id: Module identifier
            manifest: Parsed module manifest
        
        Returns:
            FastAPI APIRouter or None if loading fails
        """
        if not MODULE_ID_RE.match(module_id):
            logger.error(f"Module ID non valido: {module_id}")
            return None
        module_path = self.modules_dir / module_id
        router_file = module_path / manifest.backend_router
        
        if not router_file.exists():
            logger.warning(f"Router file not found for module {module_id}: {router_file}")
            return None
        
        try:
            # Dynamic import of module router
            spec = importlib.util.spec_from_file_location(
                f"modules.{module_id}.router",
                router_file
            )
            if spec is None or spec.loader is None:
                return None
            
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            
            if hasattr(module, "router"):
                return module.router
            else:
                logger.warning(f"Module {module_id} router.py has no 'router' attribute")
                return None
                
        except Exception as e:
            logger.error(f"Failed to load router for module {module_id}: {e}")
            return None
    
    async def register_module_permissions(
        self,
        session: AsyncSession,
        module_id: str,
        permissions: List[ModulePermission]
    ) -> None:
        """
        Register a module's permissions in the database.

        A slug that is new here is new to the whole system, so this is the one
        moment where the per-user module default policy can be applied: those
        accounts were configured before this module existed.
        """
        from core.auth.models import Permission

        new_slugs = []
        for perm in permissions:
            result = await session.execute(
                select(Permission).where(Permission.slug == perm.slug)
            )
            existing = result.scalar_one_or_none()

            if not existing:
                permission = Permission(
                    slug=perm.slug,
                    description=perm.description,
                    module_id=module_id
                )
                session.add(permission)
                new_slugs.append(perm.slug)
                logger.info(f"Registered permission {perm.slug} for module {module_id}")

        if new_slugs:
            # The Permission rows must exist before the FK on user_permission
            await session.flush()
            await self._apply_module_defaults(session, module_id, new_slugs)

    async def _apply_module_defaults(
        self,
        session: AsyncSession,
        module_id: str,
        new_slugs: List[str]
    ) -> None:
        """
        Grant a newly registered module's slugs per each user's default policy.

        Runs once per slug and user, the first time the module is registered.
        From then on they are ordinary grants an admin can revoke from the user
        editor; ModuleDefaultGrant keeps a deactivate/activate cycle from
        granting a revoked one again (deactivation drops the marker of the
        grants still held, so those come back).
        """
        from core.auth.models import User, UserPermission
        from core.modules.models import ModuleDefaultGrant

        # The slug prefix is not always the module id — strongswan declares
        # ipsec.* — so read it off the slugs themselves. A module may in
        # principle declare more than one.
        prefixes = {slug.split(".", 1)[0] for slug in new_slugs}
        generic = {f"{p}.{lvl}" for p in prefixes for lvl in ("view", "manage")}
        # Anything that is not a view/manage pair is a capability
        capabilities = [slug for slug in new_slugs if slug not in generic]

        users = (await session.execute(
            select(User).where(User.module_default_level != "none")
        )).scalars().all()
        already = {
            (row.user_id, row.permission_slug)
            for row in (await session.execute(
                select(ModuleDefaultGrant).where(ModuleDefaultGrant.permission_slug.in_(new_slugs))
            )).scalars().all()
        }

        granted = 0
        for user in users:
            if user.is_superuser:
                continue  # already bypasses every check

            wanted = [
                f"{prefix}.{user.module_default_level}"
                for prefix in prefixes
                if f"{prefix}.{user.module_default_level}" in new_slugs
            ]
            # Capabilities are powers on top of managing the module
            if user.module_default_capabilities and user.module_default_level == "manage":
                wanted.extend(capabilities)

            for slug in wanted:
                if (user.id, slug) in already:
                    continue
                session.add(UserPermission(user_id=user.id, permission_slug=slug))
                session.add(ModuleDefaultGrant(user_id=user.id, permission_slug=slug, module_id=module_id))
                granted += 1

        if granted:
            await session.flush()
            logger.info(
                f"Applied module default policy for {module_id}: "
                f"{granted} grant(s) across {len(users)} user(s)"
            )
    
    async def register_module_chains(
        self,
        session: AsyncSession,
        module_id: str,
        manifest: ModuleManifest
    ) -> None:
        """Register a module's firewall chains."""
        from core.firewall.orchestrator import firewall_orchestrator
        
        for chain_def in manifest.firewall_chains:
            await firewall_orchestrator.register_module_chain(
                session=session,
                module_id=module_id,
                chain_name=chain_def.name,
                parent_chain=chain_def.parent,
                priority=chain_def.priority,
                table_name=chain_def.table
            )
    
    async def run_database_migrations(
        self,
        manifest: ModuleManifest,
        module_path: Path,
        session: AsyncSession
    ) -> bool:
        """
        Execute database migration scripts for a module.
        Migration files are Python scripts with an 'upgrade(session)' function.
        
        Returns True if all migrations ran successfully.
        """
        if not manifest.database_migrations:
            return True
        
        for migration_file in manifest.database_migrations:
            migration_path = module_path / migration_file
            
            if not migration_path.exists():
                logger.warning(f"Migration file not found: {migration_path}")
                continue
            
            try:
                # Dynamic import of migration module
                spec = importlib.util.spec_from_file_location(
                    f"migration_{migration_path.stem}",
                    migration_path
                )
                if spec is None or spec.loader is None:
                    logger.error(f"Failed to load migration spec: {migration_path}")
                    return False
                
                migration_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(migration_module)
                
                # Execute upgrade function
                if hasattr(migration_module, "upgrade"):
                    await migration_module.upgrade(session)
                    logger.info(f"Executed migration: {migration_file}")
                else:
                    logger.warning(f"Migration {migration_file} has no 'upgrade' function")
                    
            except Exception as e:
                logger.error(f"Migration {migration_file} failed: {e}")
                return False
        
        return True
    
    async def execute_hook(
        self,
        hook_path: Optional[str],
        module_path: Path,
        hook_name: str,
        session: Optional[AsyncSession] = None
    ) -> bool:
        """
        Execute a module lifecycle hook script.
        Hook files are Python scripts with a 'run()' async function.

        Hooks come in two flavours: 'run()' (post_install — no DB access) and
        'run(session)' (on_startup, post_restore, on_disable when it declares it).
        When the hook's run() declares parameters and a session is provided, the
        session is passed through; otherwise run() is called with no arguments.

        Returns True if hook executed successfully (or no hook defined).
        """
        if not hook_path:
            return True
        
        full_path = module_path / hook_path
        
        if not full_path.exists():
            logger.warning(f"Hook file not found: {full_path}")
            return True  # Not a failure, just missing optional hook
        
        try:
            spec = importlib.util.spec_from_file_location(
                f"hook_{hook_name}",
                full_path
            )
            if spec is None or spec.loader is None:
                logger.error(f"Failed to load hook spec: {full_path}")
                return False
            
            hook_module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(hook_module)
            
            if hasattr(hook_module, "run"):
                run_fn = hook_module.run
                # Pass the session only to hooks that declare a parameter for it
                # (on_startup, on_disable); no-arg hooks call run().
                args = (session,) if session is not None and len(inspect.signature(run_fn).parameters) >= 1 else ()
                # Sync hooks run subprocesses (systemctl, sysctl) and
                # sleeps: off the event loop, so activation doesn't freeze the API
                if inspect.iscoroutinefunction(run_fn):
                    await run_fn(*args)
                else:
                    result = await asyncio.to_thread(run_fn, *args)
                    if asyncio.iscoroutine(result):
                        await result
                logger.info(f"Executed {hook_name} hook for module")
                return True
            else:
                logger.warning(f"Hook {hook_path} has no 'run' function")
                return True
                
        except Exception:
            logger.exception(f"Hook {hook_name} failed")
            return False

    async def load_module(
        self,
        app: FastAPI,
        session: AsyncSession,
        module_id: str
    ) -> bool:
        """
        Load a single module and register its components.
        
        Args:
            app: FastAPI application instance
            session: Database session
            module_id: Module identifier
        
        Returns:
            True if loaded successfully
        """
        if not MODULE_ID_RE.match(module_id):
            logger.error(f"Module ID non valido: {module_id}")
            return False
        module_path = self.modules_dir / module_id
        manifest_path = module_path / "manifest.json"

        manifest = self._parse_manifest(manifest_path)
        if not manifest:
            return False

        # Load router
        router = self.load_module_router(module_id, manifest)
        if router:
            # Mount router under /api/modules/{module_id}/
            app.include_router(
                router,
                prefix=f"/api/modules/{module_id}",
                tags=[manifest.name]
            )
            logger.info(f"Mounted router for module {module_id}")

            # Register OpenAPI tag description from manifest
            tag_desc = manifest.openapi_tag_description or manifest.description
            if tag_desc and hasattr(app, "openapi_tags") and app.openapi_tags is not None:
                app.openapi_tags.append({
                    "name": manifest.name,
                    "description": tag_desc,
                })
                # Reset cached schema so new tags are picked up
                app.openapi_schema = None
        
        # Mount static files
        static_path = module_path / manifest.static_dir
        if static_path.exists():
            app.mount(
                f"/static/modules/{module_id}",
                StaticFiles(directory=str(static_path)),
                name=f"static_{module_id}"
            )
            logger.info(f"Mounted static files for module {module_id}")
        
        # Register permissions
        await self.register_module_permissions(session, module_id, manifest.permissions)
        
        # Register firewall chains
        await self.register_module_chains(session, module_id, manifest)

        # Store in loaded modules
        self.loaded_modules[module_id] = {
            "manifest": manifest,
            "router": router,
            "path": str(module_path)
        }
        
        logger.info(f"Successfully loaded module: {module_id} v{manifest.version}")
        return True
    
    async def load_all_modules(self, app: FastAPI, session: AsyncSession) -> int:
        """
        Discover and load all enabled modules.
        
        Returns:
            Number of modules loaded
        """
        module_ids = self.discover_modules()
        loaded_count = 0
        
        for module_id in module_ids:
            # Check if module is enabled in DB
            result = await session.execute(
                select(InstalledModule).where(InstalledModule.id == module_id)
            )
            db_module = result.scalar_one_or_none()
            
            if db_module and not db_module.enabled:
                logger.info(f"Skipping disabled module: {module_id}")
                continue
            
            # Skip non-active modules (no DB record = available)
            if not db_module:
                logger.info(f"Skipping non-active module: {module_id}")
                continue

            # Schema steps of this release for the module's existing tables (a
            # failure stops the startup: an update is then rolled back)
            from core import migrations
            from core.database import engine
            await migrations.run_module(engine, module_id, self.modules_dir / module_id)

            # License expired or revoked: not loaded, but left active (its data
            # stays; deactivating would drop the tables)
            manifest = self._parse_manifest(self.modules_dir / module_id / "manifest.json")
            if manifest and await self._license_missing(manifest):
                logger.warning(f"Skipping module without a valid license: {module_id}")
                continue
            
            if await self.load_module(app, session, module_id):
                loaded_count += 1
        
        logger.info(f"Loaded {loaded_count}/{len(module_ids)} modules")
        return loaded_count

    async def run_startup_hooks(self, session: AsyncSession) -> None:
        """
        Run the 'on_startup' hook for every loaded module.

        Lets a module restore services that were UP before the last restart
        (desired-state reconciliation). Each hook is isolated: a failure in one
        module does not prevent the others from running.

        Must be called after firewall rules are applied, so module start logic
        can layer its dynamic chains on top of the base ruleset.
        """
        for module_id, info in self.loaded_modules.items():
            manifest: ModuleManifest = info["manifest"]
            hook_path = manifest.install_hooks.on_startup
            if not hook_path:
                continue
            try:
                logger.info(f"Running on_startup hook for {module_id}")
                await self.execute_hook(
                    hook_path,
                    Path(info["path"]),
                    "on_startup",
                    session=session
                )
            except Exception as e:
                logger.error(f"on_startup hook for {module_id} failed: {e}", exc_info=True)

    async def collect_service_ports(self, session: AsyncSession) -> List[tuple]:
        """
        Aggregate the live listening ports declared by loaded modules.

        Two complementary sources, both gated on the module being active (only
        active modules live in loaded_modules):

        1. Manifest 'service_ports' — fixed, protocol-standard ports known at
           design time (DNS 53, DHCP 67/68, IPsec 500/4500, proxy 80/443).
        2. Manifest 'service_ports_hook' — path to a script exposing
           'async def run(session) -> list[dict]' of {"proto","port","name"} —
           for dynamic, per-instance ports read from the module's own tables
           (e.g. user-chosen WireGuard/OpenVPN ports).

        Consumed by the firewall protected-port guard so a port-forwarding rule
        can never hijack an active module service. A new module only needs a
        manifest entry (fixed port) or to declare 'service_ports_hook' (dynamic)
        — no core change. Failures are isolated per module so one bad source
        never suppresses the others.
        """
        collected: List[tuple] = []
        for module_id, info in self.loaded_modules.items():
            # 1. Static ports declared in the manifest
            manifest: ModuleManifest = info["manifest"]
            for sp in getattr(manifest, "service_ports", None) or []:
                try:
                    proto = (sp.proto or "tcp").lower()
                    if proto not in ("tcp", "udp"):
                        proto = "tcp"
                    if 1 <= sp.port <= 65535:
                        collected.append((proto, sp.port, sp.name or manifest.name))
                except Exception as e:
                    logger.error(f"service_ports manifest entry for {module_id} invalid: {e}")

            # 2. Dynamic ports from the manifest-declared hook
            hook_rel = getattr(manifest, "service_ports_hook", None)
            if not hook_rel:
                continue
            hook_file = Path(info["path"]) / hook_rel
            if not hook_file.exists():
                logger.warning(f"service_ports_hook declared but missing for {module_id}: {hook_file}")
                continue
            try:
                spec = importlib.util.spec_from_file_location(
                    f"service_ports_{module_id}", hook_file
                )
                if spec is None or spec.loader is None:
                    continue
                hook_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(hook_module)
                run_fn = getattr(hook_module, "run", None)
                if run_fn is None:
                    continue
                result = run_fn(session)
                if asyncio.iscoroutine(result):
                    result = await result
                for entry in (result or []):
                    proto = str(entry.get("proto", "tcp")).lower()
                    if proto not in ("tcp", "udp"):
                        proto = "tcp"
                    port = int(entry["port"])
                    if 1 <= port <= 65535:
                        collected.append((proto, port, str(entry.get("name", module_id))))
            except Exception as e:
                logger.error(f"service_ports hook for {module_id} failed: {e}", exc_info=True)
        return collected

    async def collect_firewall_ir(self, session: AsyncSession) -> Dict[str, dict]:
        """
        The firewall part of every active module, as typed IR: {module_id:
        {"chains": {name: [rules]}}}, from the manifest's 'firewall_ir_hook'.
        Active modules are read from the database rather than from
        loaded_modules, so the ruleset is the same in the web process, at
        boot and in a preview. A failing hook leaves its module out (logged),
        never the others.
        """
        result = await session.execute(
            select(InstalledModule).where(InstalledModule.enabled == True)  # noqa: E712
        )
        out: Dict[str, dict] = {}
        for db_module in sorted(result.scalars().all(), key=lambda m: m.id):
            module_id = db_module.id
            if not MODULE_ID_RE.match(module_id):
                continue
            module_path = self.modules_dir / module_id
            manifest = self._parse_manifest(module_path / "manifest.json")
            hook_rel = getattr(manifest, "firewall_ir_hook", None) if manifest else None
            if not hook_rel:
                continue
            hook_file = (module_path / hook_rel).resolve()
            if module_path.resolve() not in hook_file.parents or not hook_file.is_file():
                logger.error(f"firewall_ir_hook of {module_id} not found: {hook_rel}")
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"firewall_ir_{module_id}", hook_file)
                if spec is None or spec.loader is None:
                    continue
                hook_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(hook_module)
                fragment = await hook_module.run(session)
                if not isinstance(fragment, dict) or not isinstance(fragment.get("chains"), dict):
                    raise ValueError("the hook must return {'chains': {name: [rules]}}")
                out[module_id] = fragment
            except Exception as e:
                logger.error(f"firewall_ir hook of {module_id} failed: {e}", exc_info=True)
        return out

    async def run_identity_hooks(self, session: AsyncSession, account_ids: list) -> List[str]:
        """
        Tell every active module that these identity accounts are no longer
        valid ('identity_hook' of the manifest). Returns the modules that
        could not close what they had open: the caller tries again.
        """
        result = await session.execute(
            select(InstalledModule.id).where(InstalledModule.enabled == True)  # noqa: E712
        )
        failed: List[str] = []
        for module_id in sorted(result.scalars().all()):
            if not MODULE_ID_RE.match(module_id):
                continue
            module_path = (self.modules_dir / module_id).resolve()
            manifest = self._parse_manifest(module_path / "manifest.json")
            if manifest is None:
                failed.append(module_id)  # cannot tell whether it has something open
                continue
            if not manifest.identity_hook:
                continue
            hook_file = (module_path / manifest.identity_hook).resolve()
            try:
                if module_path not in hook_file.parents or not hook_file.is_file():
                    raise FileNotFoundError(manifest.identity_hook)
                spec = importlib.util.spec_from_file_location(f"identity_{module_id}", hook_file)
                hook_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(hook_module)
                await hook_module.run(session, list(account_ids))
            except Exception as e:
                logger.error(f"identity hook of {module_id} failed: {e}")
                failed.append(module_id)
        return failed

    async def _access_hooks(self, session: AsyncSession) -> Dict[str, object]:
        """The 'identity_access_hook' of every active module that has one:
        {module_id: the loaded script, or None when it does not load}."""
        result = await session.execute(
            select(InstalledModule.id).where(InstalledModule.enabled == True)  # noqa: E712
        )
        out: Dict[str, object] = {}
        for module_id in sorted(result.scalars().all()):
            if not MODULE_ID_RE.match(module_id):
                continue
            module_path = (self.modules_dir / module_id).resolve()
            manifest = self._parse_manifest(module_path / "manifest.json")
            if manifest is None or not manifest.identity_access_hook:
                continue
            hook_file = (module_path / manifest.identity_access_hook).resolve()
            try:
                if module_path not in hook_file.parents or not hook_file.is_file():
                    raise FileNotFoundError(manifest.identity_access_hook)
                spec = importlib.util.spec_from_file_location(f"identity_access_{module_id}", hook_file)
                hook_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(hook_module)
                out[module_id] = hook_module
            except Exception as e:
                logger.error(f"identity access hook of {module_id} not loaded: {e}")
                out[module_id] = None
        return out

    async def collect_access_resources(self, session: AsyncSession) -> List[dict]:
        """What access profiles can give, by module. A failing one is left out."""
        out = []
        for module_id, hook in (await self._access_hooks(session)).items():
            try:
                if hook is not None:
                    out.append({**await hook.resources(session), "module": module_id})
            except Exception as e:
                logger.error(f"identity access resources of {module_id} failed: {e}", exc_info=True)
        return out

    async def run_access_hooks(self, session: AsyncSession, grants: Dict[str, list]) -> Dict[str, Optional[dict]]:
        """
        Tell every active module who has what through the access profiles, also
        when it is nobody. {module_id: {resource: error}}, None for a module
        that has to be told again. Each one works in a session of its own.
        """
        from core.database import async_session_maker
        out: Dict[str, Optional[dict]] = {}
        for module_id, hook in (await self._access_hooks(session)).items():
            out[module_id] = None
            if hook is None:
                continue
            try:
                async with async_session_maker() as own:
                    out[module_id] = await hook.sync(own, grants.get(module_id, [])) or {}
            except Exception as e:
                logger.error(f"identity access of {module_id} failed: {e}", exc_info=True)
        return out

    def get_icon_path(self, module_id: str) -> Optional[Path]:
        """
        Resolve the bundled icon file of a module, active or not.

        Returns None unless the manifest's first menu icon is an image inside
        the module's static dir.
        """
        if not MODULE_ID_RE.match(module_id):
            return None
        module_path = self.modules_dir / module_id
        manifest_path = module_path / "manifest.json"
        # Unauthenticated callers reach this: an unknown id must not log an error
        if not manifest_path.is_file():
            return None
        manifest = self._parse_manifest(manifest_path)
        if not manifest or not manifest.menu or not is_icon_file(manifest.menu[0].icon):
            return None

        static_root = (module_path / manifest.static_dir).resolve()
        icon_path = (static_root / manifest.menu[0].icon).resolve()
        if not icon_path.is_relative_to(static_root) or not icon_path.is_file():
            return None
        return icon_path

    def get_menu_items(self) -> List[Dict]:
        """
        Get all menu items from loaded modules.
        Used by frontend to build dynamic sidebar.
        Includes the module's '.view' permission for frontend filtering.
        """
        items = []
        for module_id, data in self.loaded_modules.items():
            manifest: ModuleManifest = data["manifest"]
            # Derive the view permission: first permission with '.view' suffix,
            # or fallback to '{module_id}.view'
            view_perm = f"{module_id}.view"
            for perm in manifest.permissions:
                if perm.slug.endswith(".view"):
                    view_perm = perm.slug
                    break
            for menu_item in manifest.menu:
                items.append({
                    "module_id": module_id,
                    "label": menu_item.label,
                    "icon": resolve_icon(module_id, menu_item.icon),
                    "route": menu_item.route,
                    "permission": view_perm,
                })
        return items
    
    def get_dashboard_widgets(self) -> List[Dict]:
        """
        Get all dashboard widgets from loaded modules.
        Widget IDs are prefixed with module_id to avoid collisions.
        """
        widgets = []
        for module_id, data in self.loaded_modules.items():
            manifest: ModuleManifest = data["manifest"]
            for widget in manifest.dashboard_widgets:
                widgets.append({
                    "module_id": module_id,
                    "widget_id": f"{module_id}_{widget.id}",
                    "title": widget.title,
                    "col": widget.col,
                    "permission": widget.permission,
                })
        return widgets
    
    async def activate_module(
        self,
        session: AsyncSession,
        module_id: str
    ) -> dict:
        """
        Activate a module (clean slate — always treated as first activation).
        
        1. Run database migrations
        2. Execute post_install hook
        3. Create DB record
        4. Register permissions + chains
        
        Returns dict with status info.
        """
        if not MODULE_ID_RE.match(module_id):
            return {"success": False, "error": f"Module ID non valido: {module_id}"}
        module_path = self.modules_dir / module_id
        manifest_path = module_path / "manifest.json"

        if not manifest_path.exists():
            return {"success": False, "error": f"Modulo '{module_id}' non trovato"}
        
        manifest = self._parse_manifest(manifest_path)
        if not manifest:
            return {"success": False, "error": f"Manifest del modulo '{module_id}' non valido o corrotto"}
        if await self._license_missing(manifest):
            return {"success": False, "error": f"Il modulo '{module_id}' richiede una licenza valida"}
        
        try:
            # Check if already active
            result = await session.execute(
                select(InstalledModule).where(InstalledModule.id == module_id)
            )
            db_module = result.scalar_one_or_none()
            
            if db_module and db_module.enabled:
                return {"success": True, "message": "Modulo già attivo"}
            
            # Run database migrations
            logger.info(f"Activating {module_id} — running migrations")
            if not await self.run_database_migrations(manifest, module_path, session):
                return {"success": False, "error": f"Migrazione database fallita per il modulo '{manifest.name}'"}
            
            # Execute post_install hook
            if manifest.install_hooks.post_install:
                hook_ok = await self.execute_hook(
                    manifest.install_hooks.post_install,
                    module_path,
                    "post_install"
                )
                if not hook_ok:
                    logger.warning(f"post_install hook for {module_id} returned failure, continuing")
            
            # Create DB record
            db_module = InstalledModule(
                id=manifest.id,
                name=manifest.name,
                version=manifest.version,
                description=manifest.description or "",
                author=manifest.author or "",
                install_path=str(module_path),
                manifest_json=json.dumps(manifest.model_dump()),
                enabled=True
            )
            session.add(db_module)
            await session.flush()  # Flush so FK constraints are satisfied
            
            # Register permissions
            await self.register_module_permissions(session, module_id, manifest.permissions)
            
            # Register firewall chains
            await self.register_module_chains(session, module_id, manifest)
            
            await session.commit()

            # The initial migrations created the current tables
            from core import migrations
            from core.database import engine
            await migrations.mark_module_current(engine, module_id, module_path)
            
            logger.info(f"Activated module: {module_id} v{manifest.version}")
            return {
                "success": True,
                "message": f"Modulo {manifest.name} attivato.",
                # Router and static files are mounted at startup: the UI offers
                # the "Refresh MADMIN" action (Settings > System management)
                "restart_required": True,
            }
        
        except Exception as e:
            logger.error(f"Error activating module {module_id}: {e}", exc_info=True)
            try:
                await session.rollback()
            except Exception:
                pass
            return {
                "success": False,
                "error": f"Errore durante l'attivazione del modulo '{module_id}': {str(e)}"
            }
    
    async def deactivate_module(
        self,
        session: AsyncSession,
        module_id: str
    ) -> dict:
        """
        Deactivate a module (clean slate):
        0. Export the whole configuration to BACKUP_DIR (the tables are dropped
           below: this archive is the only way back)
        1. Call on_disable hook (module handles its own system cleanup)
        2. Remove firewall chain records
        3. Remove permission records
        4. Drop module DB tables
        5. Delete InstalledModule record
        
        Returns dict with status info.
        """
        if not MODULE_ID_RE.match(module_id):
            return {"success": False, "error": f"Module ID non valido: {module_id}"}

        from sqlalchemy import text, delete
        from core.firewall.models import ModuleChain
        from core.auth.models import Permission

        result = await session.execute(
            select(InstalledModule).where(InstalledModule.id == module_id)
        )
        db_module = result.scalar_one_or_none()
        
        if not db_module:
            return {"success": False, "error": f"Modulo '{module_id}' non trovato nel database"}
        
        module_name = db_module.name
        module_path = self.modules_dir / module_id
        errors = []  # Track non-fatal errors during cleanup

        # 0. Safety copy. Without it the module's data is gone for good, so a
        #    failed export stops the deactivation.
        try:
            from core.backup.service import export_config
            safety_archive = await export_config(session)
            logger.info(f"Configuration exported before deactivating {module_id}: {safety_archive}")
        except Exception:
            logger.exception(f"Export before deactivating {module_id} failed")
            return {
                "success": False,
                "error": "Export di sicurezza della configurazione fallito: disattivazione annullata "
                         "(i dati del modulo verrebbero eliminati). Controlla lo spazio su disco e i log.",
            }

        try:
            # 1. Execute on_disable hook FIRST — module cleans its own system resources
            manifest_path = module_path / "manifest.json"
            manifest = self._parse_manifest(manifest_path)
            if manifest and manifest.install_hooks.on_disable:
                logger.info(f"Running on_disable hook for {module_id}")
                # The session lets the hook read its own rows (still there:
                # tables are dropped below) and remove only what they name
                hook_ok = await self.execute_hook(
                    manifest.install_hooks.on_disable,
                    module_path,
                    "on_disable",
                    session=session,
                )
                if not hook_ok:
                    errors.append("Hook on_disable ha riportato errori (pulizia di sistema potenzialmente incompleta)")
            
            # 2. Remove firewall chain records
            try:
                # The module's chains leave the ruleset at the reconcile that
                # follows the commit (core.firewall.triggers)
                async with session.begin_nested():
                    await session.execute(
                        delete(ModuleChain).where(ModuleChain.module_id == module_id)
                    )

                logger.info(f"Removed firewall chain records for {module_id}")
            except Exception as e:
                logger.error(f"Failed to remove chain records for {module_id}: {e}")
                errors.append(f"Rimozione chain firewall fallita: {e}")
            
            # 3. Remove permission records
            try:
                # user_permission has no ON DELETE CASCADE, so a permission still
                # granted to someone would fail the foreign key here — and on
                # PostgreSQL that aborts the transaction, taking the table drop
                # below down with it.
                from core.auth.models import UserPermission
                from core.modules.models import ModuleDefaultGrant
                from sqlalchemy import tuple_

                module_slugs = select(Permission.slug).where(Permission.module_id == module_id)
                async with session.begin_nested():
                    # A default grant the user still holds comes back on the
                    # next activation; one an admin revoked keeps its marker
                    # and stays revoked.
                    await session.execute(
                        delete(ModuleDefaultGrant).where(
                            tuple_(ModuleDefaultGrant.user_id, ModuleDefaultGrant.permission_slug).in_(
                                select(UserPermission.user_id, UserPermission.permission_slug)
                                .where(UserPermission.permission_slug.in_(module_slugs))
                            )
                        )
                    )
                    await session.execute(
                        delete(UserPermission).where(UserPermission.permission_slug.in_(module_slugs))
                    )
                    await session.execute(
                        delete(Permission).where(Permission.module_id == module_id)
                    )
                logger.info(f"Removed permission records for {module_id}")
            except Exception as e:
                logger.error(f"Failed to remove permissions for {module_id}: {e}")
                errors.append(f"Rimozione permessi fallita: {e}")
            
            # 4. Drop module tables (parse models.py as text to avoid MetaData conflicts)
            if manifest:
                try:
                    import re
                    models_file = module_path / "models.py"
                    if models_file.exists():
                        models_text = models_file.read_text()
                        tables_to_drop = re.findall(
                            r'__tablename__\s*=\s*["\'](\w+)["\']', models_text
                        )
                        
                        logger.info(f"Tables to drop for {module_id}: {tables_to_drop}")
                        
                        for table_name in reversed(tables_to_drop):
                            try:
                                # Savepoint: on PostgreSQL a failed DROP would abort the
                                # transaction and every later statement with it
                                async with session.begin_nested():
                                    await session.execute(text(f'DROP TABLE IF EXISTS "{table_name}" CASCADE'))
                                logger.info(f"Dropped table: {table_name}")
                            except Exception as e:
                                logger.warning(f"Failed to drop table {table_name}: {e}")
                                errors.append(f"Drop tabella '{table_name}' fallito: {e}")
                except Exception as e:
                    logger.warning(f"Error cleaning up tables for {module_id}: {e}")
                    errors.append(f"Errore pulizia tabelle: {e}")
            
            # 5. Delete DB record (and the schema version of the dropped tables)
            await session.delete(db_module)
            await session.commit()
            from core import migrations
            from core.database import engine
            await migrations.forget_module(engine, module_id)
            try:
                # what is made after a new activation is not for the old profiles
                from core.identity.access import forget
                await forget(session, module_id)
            except Exception as e:
                logger.error(f"Access profiles of {module_id} not cleaned: {e}")
                errors.append(f"Profili di accesso non aggiornati: {e}")
            
            logger.info(f"Fully deactivated module: {module_id}")
            
            message = (
                f"Modulo {module_name} disattivato e dati rimossi. "
                f"Configurazione precedente salvata in {os.path.basename(safety_archive)}."
            )
            if errors:
                message += f" Attenzione: {len(errors)} avviso/i durante la pulizia."
                logger.warning(f"Deactivation warnings for {module_id}: {errors}")
            
            return {
                "success": True,
                "message": message,
                "warnings": errors if errors else None,
                "backup": os.path.basename(safety_archive),
                "restart_required": True,
            }
        
        except Exception as e:
            logger.error(f"Error deactivating module {module_id}: {e}", exc_info=True)
            try:
                await session.rollback()
            except Exception:
                pass
            return {
                "success": False,
                "error": f"Errore durante la disattivazione del modulo '{module_id}': {str(e)}"
            }
    
    async def discover_available_modules(
        self,
        session: AsyncSession
    ) -> List[Dict[str, Any]]:
        """
        List all modules in the modules directory with their status.
        Includes detailed info for the frontend card/detail view.
        """
        available = []
        
        if not self.modules_dir.exists():
            return available
        
        for item in self.modules_dir.iterdir():
            if not item.is_dir() or not MODULE_ID_RE.match(item.name):
                continue
            manifest_path = item / "manifest.json"
            if not manifest_path.exists():
                continue
            
            manifest = self._parse_manifest(manifest_path)
            if not manifest:
                continue
            
            # Check DB status
            result = await session.execute(
                select(InstalledModule).where(InstalledModule.id == manifest.id)
            )
            db_module = result.scalar_one_or_none()
            
            # Check for README
            has_readme = (item / "README.md").exists()
            
            # Build chain details
            chain_details = [
                {
                    "name": c.name,
                    "parent": c.parent,
                    "table": c.table,
                    "priority": c.priority
                }
                for c in manifest.firewall_chains
            ]
            
            # Build permission details
            perm_details = [
                {"slug": p.slug, "description": p.description}
                for p in manifest.permissions
            ]
            
            available.append({
                "id": manifest.id,
                "name": manifest.name,
                "version": manifest.version,
                "description": manifest.description or "",
                "author": manifest.author or "",
                "icon": resolve_icon(manifest.id, manifest.menu[0].icon) if manifest.menu else "puzzle",
                "enabled": db_module.enabled if db_module else False,
                "has_readme": has_readme,
                "permissions": perm_details,
                "firewall_chains": chain_details,
                "dependencies": manifest.dependencies,
                "system_dependencies": {
                    "apt": manifest.system_dependencies.apt,
                    "pip": manifest.system_dependencies.pip
                },
                "license_required": manifest.license is not None,
                "licensed": not await self._license_missing(manifest),
            })
        
        return available


# Singleton instance
module_loader = ModuleLoader()
