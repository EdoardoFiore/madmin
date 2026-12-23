"""
MADMIN Module Models

Database models and schemas for installed modules.
"""
from sqlmodel import SQLModel, Field, Relationship
from typing import Optional, List, Dict
from datetime import datetime
import uuid
from core.timeutil import utcnow


class InstalledModule(SQLModel, table=True):
    """
    Tracks installed modules and their metadata.
    """
    __tablename__ = "installed_module"
    
    id: str = Field(primary_key=True, max_length=50)  # e.g., "wireguard"
    name: str = Field(max_length=100)  # Human-readable name
    version: str = Field(max_length=20)
    description: Optional[str] = Field(default=None, max_length=500)
    author: Optional[str] = Field(default=None, max_length=100)
    
    # Installation info
    installed_at: datetime = Field(default_factory=utcnow)
    enabled: bool = Field(default=True)
    
    # Path to module directory
    install_path: str = Field(max_length=255)
    
    # Cached manifest (JSON string)
    manifest_json: Optional[str] = Field(default=None)


class ModuleDefaultGrant(SQLModel, table=True):
    """
    Slugs the module default policy has already granted to a user.

    Deactivation deletes a module's permission rows, so on reactivation every
    slug looks new again; this record outlives it, or a modules.manage holder
    could hand back grants an admin revoked by cycling the module. No foreign
    key: a deleted user's rows are harmless and must not block the delete.
    """
    __tablename__ = "module_default_grant"

    user_id: uuid.UUID = Field(primary_key=True)
    permission_slug: str = Field(primary_key=True, max_length=100)
    module_id: str = Field(max_length=50)
    granted_at: datetime = Field(default_factory=utcnow)


# --- Pydantic Schemas ---

class ModulePermission(SQLModel):
    """Permission defined by a module."""
    slug: str
    description: str


class ModuleMenuItem(SQLModel):
    """Menu item defined by a module."""
    label: str
    icon: Optional[str] = None
    route: str  # e.g., "#wireguard"


class ModuleFirewallChain(SQLModel):
    """Firewall chain definition from a module."""
    name: str  # e.g., "MOD_WG_FORWARD"
    parent: str  # INPUT, OUTPUT, FORWARD, or MADMIN_ chains
    table: str = "filter"  # filter, nat, mangle
    priority: int = 50


class ModuleServicePort(SQLModel):
    """
    A fixed port a module listens on while active.

    Declared here only for protocol-standard, design-time-known ports
    (e.g. DNS 53, DHCP 67/68, IPsec 500/4500, reverse-proxy 80/443). The
    firewall protected-port guard blocks DNAT/REDIRECT rules that would hijack
    these ports whenever the module is active. Dynamic, per-instance ports
    (e.g. user-chosen WireGuard/OpenVPN ports) are reported at runtime via the
    optional 'hooks/service_ports.py' instead.
    """
    proto: str = "tcp"                # "tcp" or "udp"
    port: int                         # 1..65535
    name: Optional[str] = None        # human-readable label for the deny message


class ModuleSystemDependencies(SQLModel):
    """System package dependencies for a module."""
    apt: List[str] = []  # e.g., ["wireguard", "wireguard-tools"]
    pip: List[str] = []  # Additional Python packages


class ModuleInstallHooks(SQLModel):
    """Lifecycle hooks for module activation/deactivation."""
    post_install: Optional[str] = None  # e.g., "hooks/post_install.py" — runs on activation
    on_disable: Optional[str] = None    # e.g., "hooks/on_disable.py" — runs on deactivation
    on_startup: Optional[str] = None    # e.g., "hooks/on_startup.py" — runs on app startup (restore UP services)


class ModuleConfigExport(SQLModel):
    """Config export settings for a module."""
    tables: List[str] = []                    # DB tables to export (FK order)
    files: bool = False                       # Has certificates/keys madmind reads and writes (module_files_*)
    post_restore: Optional[str] = None        # Hook to regenerate config from DB


class ModuleDashboardWidget(SQLModel):
    """Dashboard widget declared by a module."""
    id: str                           # e.g. "active_clients" (prefixed with module_id at runtime)
    title: str                        # e.g. "Client VPN Attivi"
    col: int = 6                      # Bootstrap column width (6 = half, 12 = full)
    permission: Optional[str] = None  # Permission required to see this widget


class ModuleLicense(SQLModel):
    """License a module needs (issued by the MADMIN Manager, core/manager/licenses.py)."""
    feature: str


class ModuleManifest(SQLModel):
    """
    Module manifest schema (manifest.json).
    Defines module metadata, permissions, routes, and integrations.
    """
    id: str
    name: str
    version: str
    description: Optional[str] = None
    author: Optional[str] = None
    
    # Permissions this module provides
    permissions: List[ModulePermission] = []
    
    # Menu items to add to sidebar
    menu: List[ModuleMenuItem] = []
    
    # Firewall chains to create
    firewall_chains: List[ModuleFirewallChain] = []

    # Fixed listen ports to protect from port-forward hijack while module is active
    service_ports: List[ModuleServicePort] = []

    # Optional script reporting DYNAMIC listen ports (e.g. user-chosen per-instance
    # ports). Path relative to module dir; exposes 'async def run(session) -> list[dict]'
    # of {"proto","port","name"}. Use this instead of 'service_ports' when ports are
    # only known at runtime (read from the module's own tables).
    service_ports_hook: Optional[str] = None

    # Optional script giving the module's part of the firewall as typed IR
    # (core/firewall/ir.py, nftables): 'async def run(session) -> dict' of
    # {"chains": {<chain name>: [ir rules]}}, built from the module's own
    # tables with no side effect. The core jumps to the chains declared in
    # 'firewall_chains' at the same place as today.
    firewall_ir_hook: Optional[str] = None

    # Optional script closing what people have open in the module (OpenVPN
    # sessions) when their account stops being valid (core/identity):
    # 'async def run(session, account_ids)'. Raises when it could not: it is
    # called again until it does.
    identity_hook: Optional[str] = None

    # Optional script letting access profiles (core/identity/access.py) give
    # something of the module to the members of a directory's groups:
    # 'async def resources(session) -> dict' (what can be given) and
    # 'async def sync(session, grants) -> dict' (make it so; {resource: error}).
    identity_access_hook: Optional[str] = None
    
    # Dependencies (other module IDs)
    dependencies: List[str] = []
    
    # Entry point for backend router (relative to module dir)
    backend_router: str = "router.py"
    
    # Static files directory (relative to module dir)
    static_dir: str = "static"
    
    # System-level dependencies (apt, pip)
    system_dependencies: ModuleSystemDependencies = ModuleSystemDependencies()
    
    # Database migration scripts (relative paths)
    database_migrations: List[str] = []
    
    # Install lifecycle hooks
    install_hooks: ModuleInstallHooks = ModuleInstallHooks()
    
    # Frontend view entry point (relative to static/)
    frontend_entry: Optional[str] = None
    
    # Config export settings (tables, irrecoverable files, post_restore hook)
    config_export: Optional[ModuleConfigExport] = None
    
    # Dashboard widgets this module provides
    dashboard_widgets: List[ModuleDashboardWidget] = []

    # OpenAPI tag description (shown in Swagger UI under the module tag)
    openapi_tag_description: Optional[str] = None

    # Activated and loaded only with a valid manager license for this feature
    license: Optional[ModuleLicense] = None




