"""
MADMIN Modules Router

API endpoints for module management.
Modules are pre-installed (monolithic). Only activation/deactivation is supported.
"""
import logging
from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel

from core.database import get_session
from core.auth.dependencies import require_permission, get_current_user
from core.auth.models import User
from config import get_settings
from .models import InstalledModule
from .loader import module_loader, MODULE_ID_RE, ICON_MEDIA_TYPES

logger = logging.getLogger(__name__)
settings = get_settings()

router = APIRouter(prefix="/api/modules", tags=["Modules"])


# ── Response Models ────────────────────────────────────────────────────

class ModuleActionResponse(BaseModel):
    success: bool
    error: Optional[str] = None
    message: Optional[str] = None


class ModuleReadmeResponse(BaseModel):
    content: str


class ChainPriorityItem(BaseModel):
    chain_name: str
    priority: int


class ChainPriorityResponse(BaseModel):
    chain_name: str
    module_id: str
    parent_chain: str
    priority: int
    table_name: Optional[str] = None


class ChainPriorityUpdate(BaseModel):
    chains: List[ChainPriorityItem]


class ChainPriorityUpdateResponse(BaseModel):
    status: str
    message: str
    restart_required: bool = False


# ============== MODULE MANAGEMENT ==============


@router.get("/available")
async def list_available_modules(
    current_user: User = Depends(require_permission("modules.view")),
    session: AsyncSession = Depends(get_session)
):
    """
    List all available modules with their status and details.
    """
    return await module_loader.discover_available_modules(session)


@router.get("/menu")
async def get_menu_items(
    current_user: User = Depends(require_permission("modules.view"))
):
    """Get all menu items from loaded modules for sidebar."""
    return module_loader.get_menu_items()


@router.get("/widgets")
async def get_module_widgets(
    current_user: User = Depends(get_current_user)
):
    """Get all dashboard widgets from active modules, filtered by user permissions."""
    all_widgets = module_loader.get_dashboard_widgets()
    
    # Filter by user permissions
    result = []
    for w in all_widgets:
        perm = w.get("permission")
        if perm and not current_user.has_permission(perm):
            continue
        result.append({
            "module_id": w["module_id"],
            "widget_id": w["widget_id"],
            "title": w["title"],
            "col": w["col"],
        })

    return result


@router.get("/{module_id}/icon", include_in_schema=False)
async def get_module_icon(module_id: str):
    """
    Serve a module's bundled icon.

    Unauthenticated on purpose: it is loaded by <img> tags, which cannot carry
    the bearer token. Only the file the manifest names is reachable.
    """
    icon_path = module_loader.get_icon_path(module_id)
    if icon_path is None:
        raise HTTPException(status_code=404, detail="Icona non trovata")

    return FileResponse(
        icon_path,
        media_type=ICON_MEDIA_TYPES[icon_path.suffix.lower()],
        headers={
            "Cache-Control": "public, max-age=86400",
            # An SVG opened directly is a document: keep it from running scripts
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{module_id}/activate")
async def activate_module(
    module_id: str,
    current_user: User = Depends(require_permission("modules.manage")),
    session: AsyncSession = Depends(get_session)
):
    """
    Activate a module.
    Runs database migrations and post_install hook.
    """
    try:
        result = await module_loader.activate_module(session, module_id)
        
        if not result.get("success"):
            raise HTTPException(status_code=400, detail=result.get("error", "Attivazione fallita"))
        from core.events import service as events
        events.user("modules.activated", f"module {module_id} activated", obj=module_id, module=module_id)
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error activating module {module_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Errore interno del server")


@router.post("/{module_id}/deactivate")
async def deactivate_module(
    module_id: str,
    current_user: User = Depends(require_permission("modules.manage")),
    session: AsyncSession = Depends(get_session)
):
    """
    Deactivate a module with full cleanup.
    Removes chains, permissions, and drops module tables.
    """
    # Block deactivating DHCP while a managed LAN subnet depends on it
    if module_id == "dhcp":
        from sqlalchemy import text
        try:
            # Savepoint: a failed SELECT must not abort the deactivation's transaction
            async with session.begin_nested():
                managed = (await session.execute(
                    text("SELECT COUNT(*) FROM dhcp_subnet WHERE managed = true")
                )).scalar() or 0
        except Exception:
            managed = 0
        if managed > 0:
            raise HTTPException(
                status_code=403,
                detail="Modulo DHCP non disattivabile: una LAN gestita ne dipende"
            )

    try:
        result = await module_loader.deactivate_module(session, module_id)
        
        if not result.get("success"):
            raise HTTPException(status_code=400, detail=result.get("error", "Disattivazione fallita"))
        from core.events import service as events
        events.user("modules.deactivated", f"module {module_id} deactivated", obj=module_id, module=module_id,
                    level="warning")
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error deactivating module {module_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Errore interno del server")


@router.get("/{module_id}/readme", response_model=ModuleReadmeResponse)
async def get_module_readme(
    module_id: str,
    current_user: User = Depends(require_permission("modules.view"))
):
    """Get a module's README.md content."""
    # Validate before building a path from it, as activate_module already does
    if not MODULE_ID_RE.match(module_id):
        raise HTTPException(status_code=400, detail=f"Module ID non valido: {module_id}")

    module_path = Path(settings.modules_dir) / module_id / "README.md"
    
    if not module_path.exists():
        raise HTTPException(status_code=404, detail="README non trovato")
    
    try:
        content = module_path.read_text(encoding="utf-8")
        return {"content": content}
    except Exception as e:
        logger.error(f"Error reading README for module {module_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Errore interno del server")


# ============== FIREWALL CHAIN PRIORITY ==============


@router.get("/chains/priority", response_model=List[ChainPriorityResponse])
async def get_chain_priorities(
    current_user: User = Depends(require_permission("modules.view")),
    session: AsyncSession = Depends(get_session)
):
    """Get all module firewall chain priorities."""
    from core.firewall.models import ModuleChain
    
    result = await session.execute(
        select(ModuleChain).order_by(ModuleChain.priority)
    )
    chains = result.scalars().all()
    
    return [
        {
            "chain_name": c.chain_name,
            "module_id": c.module_id,
            "parent_chain": c.parent_chain,
            "priority": c.priority,
            "table_name": c.table_name
        }
        for c in chains
    ]


@router.put("/chains/priority", response_model=ChainPriorityUpdateResponse)
async def update_chain_priorities(
    update: ChainPriorityUpdate,
    current_user: User = Depends(require_permission("modules.manage")),
    session: AsyncSession = Depends(get_session)
):
    """Update firewall chain priorities."""
    from core.firewall.models import ModuleChain
    
    for item in update.chains:
        result = await session.execute(
            select(ModuleChain).where(ModuleChain.chain_name == item.chain_name)
        )
        chain = result.scalar_one_or_none()
        
        if chain:
            chain.priority = item.priority
    
    await session.commit()
    
    # Chain jumps are rebuilt at startup: the UI offers "Refresh MADMIN"
    return {"status": "ok", "message": "Priorità aggiornate.", "restart_required": True}

