"""
IPsec VPN Module - Service Layer

Tunnel status, traffic statistics, the reconnect watchdog and logs. The
connections themselves reach charon through madmind (sync.py, MADMIN 2.21.0).
"""
import hashlib
import subprocess
import logging
from typing import List, Dict, Any
import uuid
from core.firewall import naming
from core.timeutil import utcnow

logger = logging.getLogger(__name__)

# --- Stable identities -------------------------------------------------------
#
# Every name strongSwan and the firewall see is derived from a DB primary key,
# never from the user-visible tunnel/Child SA name. Renaming is therefore
# purely cosmetic, and nothing is ever orphaned by an edit. The keys are short
# digests: IPSEC_<8>_<8>_OUT lands on 27 characters (naming.MAX_CHAIN_LEN).

CONN_PREFIX = "madmin_"
CHAIN_PREFIX = "IPSEC_"


def key_of(value) -> str:
    """Short, stable digest of a primary key (8 hex chars)."""
    return hashlib.sha256(str(value).encode()).hexdigest()[:8]


def conn_name(tunnel_id) -> str:
    """charon connection name for a tunnel."""
    return f"{CONN_PREFIX}{key_of(tunnel_id)}"


def rule_token(tunnel_id, child_id) -> str:
    """Comment identifying the firewall rules of one Child SA.

    Built with the shared chain-name builder the VPN modules use, so the whole
    project has one naming scheme. It is fed the primary keys rather than the
    user-facing names: the readable fragments it keeps would otherwise go stale
    (or orphan every chain) the moment a tunnel or Child SA is renamed.
    """
    return naming.hashed_chain_name(CHAIN_PREFIX, str(tunnel_id), str(child_id))


def chain_name(tunnel_id, child_id, direction: str) -> str:
    """Per-Child-SA filter chain (direction: 'IN' or 'OUT'). 28 chars."""
    return f"{rule_token(tunnel_id, child_id)}_{direction}"


class StrongSwanService:
    """
    Tunnel status, traffic statistics, watchdog and logs. Loading,
    initiating and terminating: sync.py (madmind).
    (the firewall: hooks/firewall_ir.py)
    """

    # Human-readable reason of the last failed bring_tunnel_up(), surfaced to
    # the API so the user sees the real cause.
    last_initiate_error: str = ""

    # Tunnels already reported as childless by the watchdog, so the warning is
    # logged once per tunnel instead of once per reconciliation cycle.
    _childless_warned: set = set()

    async def get_tunnel_status(self, tunnel_id) -> Dict[str, Any]:
        """Live status of a tunnel (DISCONNECTED when it has no IKE SA or
        charon does not answer)."""
        from . import sync
        return sync.tunnel_status(await sync.status(), tunnel_id)

    def get_tunnel_logs(self, tunnel_id, lines: int = 100, remote_address: str = None) -> Dict:
        """
        Get StrongSwan logs filtered by tunnel name with error detection.
        
        Args:
            tunnel_id: Tunnel primary key (the connection name is derived from it)
            lines: Number of log lines to fetch
            remote_address: Optional remote peer address to filter by (IP or FQDN)
            
        Returns:
            Dict with logs list and detected errors
        """
        conn = conn_name(tunnel_id)
        
        # Valid remote address for filtering (ignore empty or %any)
        filter_remote = remote_address if remote_address and remote_address not in ['%any', '0.0.0.0/0'] else None
        
        # Known error patterns and their user-friendly descriptions
        error_patterns = [
            ("received AUTH_FAILED", "Autenticazione fallita - PSK errata o mismatch"),
            ("no matching peer config found", "Configurazione peer non trovata - Controlla ID locale/remoto"),
            ("received NO_PROPOSAL_CHOSEN", "Nessuna proposal accettata - Algoritmi non compatibili"),
            ("establishing IKE_SA.*failed", "Connessione IKE fallita - Endpoint non raggiungibile"),
            ("unable to resolve", "Impossibile risolvere hostname - Problema DNS"),
            ("peer didn't accept", "Peer ha rifiutato - Verifica configurazione remota"),
            ("connection timeout", "Timeout connessione - Endpoint non risponde"),
            ("AUTHENTICATION_FAILED", "Autenticazione rifiutata dal peer"),
            ("INVALID_KE_PAYLOAD", "Payload DH non valido - Gruppo DH non supportato"),
            ("INVALID_SYNTAX", "Errore di sintassi nel messaggio IKE"),
            ("TS_UNACCEPTABLE", "Traffic Selector rifiutato - Subnet non corrispondenti"),
        ]
        
        logs = []
        errors = []
        
        try:
            # Fetch logs from journalctl for charon/strongswan
            result = subprocess.run(
                ['journalctl', '-u', 'strongswan', '-n', str(lines), '--no-pager', '-o', 'short-iso'],
                capture_output=True,
                text=True, timeout=30
            )
            
            all_lines = result.stdout.strip().split('\n') if result.stdout else []
            
            # Filter lines containing our connection name or general charon messages
            import re
            for line in all_lines:
                # Include lines mentioning our connection or general IKE messages
                # Also include remote address matches if available (for initial negotiation)
                # charon only ever prints the connection name, never the
                # user-facing tunnel name, so match on that and on the peer.
                if (conn in line) or (filter_remote and filter_remote in line):
                    logs.append(line)
                    
                    # Check for error patterns
                    for pattern, description in error_patterns:
                        if re.search(pattern, line, re.IGNORECASE):
                            error_entry = {
                                "pattern": pattern,
                                "description": description,
                                "log_line": line[:200]  # Truncate long lines
                            }
                            # Avoid duplicates
                            if error_entry not in errors:
                                errors.append(error_entry)
            
            # If no filtered logs, include last N general charon lines
            if not logs and all_lines:
                for line in all_lines[-20:]:
                    if 'charon' in line.lower() or 'ike' in line.lower():
                        logs.append(line)
            
            return {
                "logs": logs[-50:],  # Return last 50 relevant lines
                "errors": errors,
                "total_lines": len(logs)
            }
            
        except FileNotFoundError:
            logger.warning("journalctl not found")
            return {"logs": [], "errors": [], "total_lines": 0}
        except Exception as e:
            logger.error(f"Failed to get tunnel logs: {e}")
            return {"logs": [], "errors": [{"description": str(e)}], "total_lines": 0}
    
    # --- Traffic Statistics Collection ---
    
    async def collect_traffic_stats(self, db) -> int:
        """
        Collect current traffic stats from all active tunnels.
        Called periodically by background task.
        
        Returns:
            Number of stats records collected
        """
        from sqlalchemy import select
        from modules.strongswan.models import IpsecTunnel, IpsecTrafficStats
        
        collected = 0
        
        try:
            # Get all enabled tunnels
            result = await db.execute(
                select(IpsecTunnel).where(IpsecTunnel.enabled == True)
            )
            tunnels = result.scalars().all()
            
            from . import sync
            live = await sync.status() if tunnels else {}
            for tunnel in tunnels:
                status = sync.tunnel_status(live, tunnel.id)
                # only established tunnels carry traffic
                if status.get("ike_state") != "ESTABLISHED":
                    continue

                # Aggregate traffic from all child SAs
                total_bytes_in = 0
                total_bytes_out = 0
                total_packets_in = 0
                total_packets_out = 0
                
                # child_sas can be either a list or dict depending on context
                child_sas = status.get("child_sas", [])
                if isinstance(child_sas, dict):
                    # Dict format: {child_name: child_data}
                    for child_name, child_data in child_sas.items():
                        total_bytes_in += child_data.get("bytes_in", 0)
                        total_bytes_out += child_data.get("bytes_out", 0)
                        total_packets_in += child_data.get("packets_in", 0)
                        total_packets_out += child_data.get("packets_out", 0)
                elif isinstance(child_sas, list):
                    # List format: [{name, bytes_in, ...}, ...]
                    for child_data in child_sas:
                        total_bytes_in += child_data.get("bytes_in", 0)
                        total_bytes_out += child_data.get("bytes_out", 0)
                        total_packets_in += child_data.get("packets_in", 0)
                        total_packets_out += child_data.get("packets_out", 0)
                
                # Get previous stats for delta calculation
                prev_result = await db.execute(
                    select(IpsecTrafficStats)
                    .where(IpsecTrafficStats.tunnel_id == tunnel.id)
                    .order_by(IpsecTrafficStats.timestamp.desc())
                    .limit(1)
                )
                prev_stats = prev_result.scalar_one_or_none()
                
                # Calculate deltas (handle counter resets)
                if prev_stats:
                    bytes_in_delta = max(0, total_bytes_in - prev_stats.bytes_in)
                    bytes_out_delta = max(0, total_bytes_out - prev_stats.bytes_out)
                    # If tunnel reconnected, counters reset - use current value
                    if bytes_in_delta > total_bytes_in:
                        bytes_in_delta = total_bytes_in
                    if bytes_out_delta > total_bytes_out:
                        bytes_out_delta = total_bytes_out
                else:
                    bytes_in_delta = 0
                    bytes_out_delta = 0
                
                # Create new stats record
                stats = IpsecTrafficStats(
                    tunnel_id=tunnel.id,
                    bytes_in=total_bytes_in,
                    bytes_out=total_bytes_out,
                    packets_in=total_packets_in,
                    packets_out=total_packets_out,
                    bytes_in_delta=bytes_in_delta,
                    bytes_out_delta=bytes_out_delta,
                    timestamp=utcnow()
                )
                db.add(stats)
                collected += 1
            
            if collected > 0:
                await db.commit()
                logger.debug(f"Collected traffic stats for {collected} tunnels")
                
        except Exception as e:
            logger.error(f"Traffic stats collection failed: {e}")
            await db.rollback()
        
        return collected

    async def reconcile_tunnel_states(self, db) -> int:
        """
        Watchdog: force tunnels whose desired state is UP back to ESTABLISHED
        when charon has silently dropped them (peer flap, DPD timeout without
        auto-recovery, charon restart losing an in-memory SA, ...).

        Runs alongside the traffic collector (COLLECTION_INTERVAL) so a tunnel
        found down overnight is re-initiated within ~1 minute instead of
        staying down until the next MADMIN/app restart (previously the only
        reconciliation point — see hooks/on_startup.py). Idempotent and
        errors are isolated per tunnel so one bad peer doesn't block the rest.

        Returns:
            Number of tunnels successfully forced back to ESTABLISHED/connecting.
        """
        from sqlalchemy import select
        from modules.strongswan.models import IpsecTunnel
        from . import sync

        recovered = 0
        try:
            result = await db.execute(
                select(IpsecTunnel).where(IpsecTunnel.enabled == True)  # noqa: E712
            )
            tunnels = result.scalars().all()
            live = await sync.status() if tunnels else {}
            if tunnels and not live.get("charon"):
                # charon down: madmind loads the set when it is back
                return 0

            for tunnel in tunnels:
                try:
                    status = sync.tunnel_status(live, tunnel.id)
                    ike_state = status.get("ike_state")

                    if ike_state == "ESTABLISHED":
                        if tunnel.status != "established":
                            tunnel.status = "established"
                        await self._reconcile_child_sas(tunnel, status, db)
                        continue
                    if ike_state == "CONNECTING":
                        # Negotiation already in flight — don't pile on another initiate.
                        continue

                    # A tunnel with no enabled Child SA can never come up. Retrying
                    # it every minute would only rewrite a childless connection and
                    # flood the log, so warn once and leave it alone.
                    if not await self._has_enabled_child_sa(tunnel, db):
                        if tunnel.id not in self._childless_warned:
                            self._childless_warned.add(tunnel.id)
                            logger.warning(
                                f"IPsec tunnel {tunnel.name} is enabled but has no Child SA; "
                                f"skipping reconnect until one is added"
                            )
                        continue
                    self._childless_warned.discard(tunnel.id)

                    logger.warning(
                        f"IPsec tunnel {tunnel.name} desired UP but found {ike_state}; "
                        f"forcing reconnect"
                    )
                    if await self.bring_tunnel_up(tunnel, db):
                        recovered += 1
                        logger.info(f"Reconnected IPsec tunnel {tunnel.name} after state drift")
                    else:
                        logger.error(f"Failed to force-reconnect IPsec tunnel {tunnel.name}")
                except Exception as e:
                    logger.error(f"Reconciliation failed for tunnel {tunnel.name}: {e}")

            await db.commit()
        except Exception as e:
            logger.error(f"Tunnel state reconciliation failed: {e}")
            await db.rollback()

        return recovered

    async def _has_enabled_child_sa(self, tunnel, db) -> bool:
        """Whether the tunnel has at least one Child SA to negotiate."""
        from sqlalchemy import select, func
        from modules.strongswan.models import IpsecChildSa

        result = await db.execute(
            select(func.count()).select_from(IpsecChildSa).where(
                IpsecChildSa.tunnel_id == tunnel.id,
                IpsecChildSa.enabled == True,  # noqa: E712
            )
        )
        return (result.scalar() or 0) > 0

    async def _reconcile_child_sas(self, tunnel, status: Dict[str, Any], db) -> None:
        """
        For an ESTABLISHED tunnel, force-reinitiate any enabled Child SA that
        isn't INSTALLED.

        A parent IKE SA staying up does NOT guarantee its Child SAs are —
        with start_action=start a child is expected to be up immediately and
        does not wait for traffic (unlike trap), so a lost child after a link
        flap can go unnoticed by an IKE-level-only check. dpd_action/close_action
        normally get charon to redo this itself, but this is a defense-in-depth
        watchdog for when that doesn't happen.
        """
        from sqlalchemy import select
        from modules.strongswan.models import IpsecChildSa
        from . import sync

        result = await db.execute(
            select(IpsecChildSa).where(
                IpsecChildSa.tunnel_id == tunnel.id, IpsecChildSa.enabled == True  # noqa: E712
            )
        )
        children = result.scalars().all()
        if not children:
            return

        child_states = {c.get("name"): c.get("state") for c in status.get("child_sas", [])}
        for child in children:
            state = child_states.get(child.name)
            if state == "INSTALLED":
                continue
            logger.warning(
                f"Child SA {child.name} of tunnel {tunnel.name} is {state or 'MISSING'} "
                f"while IKE SA is ESTABLISHED; forcing reinitiate"
            )
            try:
                ok, _reason = await sync.initiate(tunnel.id, child.name)
                if ok:
                    logger.info(f"Reinitiated Child SA {child.name}")
                else:
                    logger.error(f"Failed to reinitiate Child SA {child.name}")
            except Exception as e:
                logger.error(f"Error reinitiating Child SA {child.name}: {e}")

    async def get_traffic_history(
        self, 
        tunnel_id: uuid.UUID, 
        period: str,
        db
    ) -> List[Dict]:
        """
        Get historical traffic data for charting.
        
        Args:
            tunnel_id: UUID of the tunnel
            period: Time period - "1h", "6h", "24h", "7d"
            db: Database session
            
        Returns:
            List of {timestamp, bytes_in_delta, bytes_out_delta} points
        """
        from sqlalchemy import select
        from modules.strongswan.models import IpsecTrafficStats
        from datetime import timedelta
        
        # Calculate time range
        period_map = {
            "1h": timedelta(hours=1),
            "6h": timedelta(hours=6),
            "24h": timedelta(hours=24),
            "7d": timedelta(days=7)
        }
        
        delta = period_map.get(period, timedelta(hours=24))
        since = utcnow() - delta
        
        try:
            result = await db.execute(
                select(IpsecTrafficStats)
                .where(IpsecTrafficStats.tunnel_id == tunnel_id)
                .where(IpsecTrafficStats.timestamp >= since)
                .order_by(IpsecTrafficStats.timestamp.asc())
            )
            stats = result.scalars().all()
            
            return [
                {
                    "timestamp": s.timestamp.isoformat(),
                    "bytes_in": s.bytes_in_delta,
                    "bytes_out": s.bytes_out_delta,
                    "total_in": s.bytes_in,
                    "total_out": s.bytes_out
                }
                for s in stats
            ]
            
        except Exception as e:
            logger.error(f"Failed to get traffic history: {e}")
            return []
    
    async def cleanup_old_stats(self, db, days: int = 30) -> int:
        """
        Remove traffic stats older than X days.
        
        Returns:
            Number of records deleted
        """
        from sqlalchemy import delete
        from modules.strongswan.models import IpsecTrafficStats
        from datetime import timedelta
        
        cutoff = utcnow() - timedelta(days=days)
        
        try:
            result = await db.execute(
                delete(IpsecTrafficStats)
                .where(IpsecTrafficStats.timestamp < cutoff)
            )
            await db.commit()
            deleted = result.rowcount
            if deleted > 0:
                logger.info(f"Cleaned up {deleted} old traffic stats records")
            return deleted
            
        except Exception as e:
            logger.error(f"Failed to cleanup old stats: {e}")
            await db.rollback()
            return 0


    # --- Firewall: built from the database by hooks/firewall_ir.py ---

    @staticmethod
    def _split_ts(ts: str) -> list:
        """Split a traffic-selector string into individual subnets (comma/space separated)."""
        if not ts:
            return []
        return [p for p in ts.replace(',', ' ').split() if p]


    async def bring_tunnel_up(self, tunnel, db) -> bool:
        """
        Load the tunnel's connection (the whole set, through madmind) and
        initiate it. Shared by /start, the watchdog and on_startup. Updates
        tunnel.status (does NOT commit, nor set tunnel.enabled — the caller
        persists the desired state). True when initiation started.
        """
        from . import sync

        self.last_initiate_error = ""
        # A connection without children negotiates an IKE_SA and nothing else
        if not await self._has_enabled_child_sa(tunnel, db):
            self.last_initiate_error = "Nessuna Child SA abilitata: il tunnel non trasporterebbe traffico"
            logger.error(f"Refusing to start tunnel {tunnel.name}: no enabled Child SA")
            return False
        try:
            reply = await sync.apply(db, up=tunnel.id)
        except sync.IpsecSyncError as e:
            self.last_initiate_error = f"madmind: {e}"
            return False
        why = sync.failed(reply, tunnel.id)
        if why:
            self.last_initiate_error = f"Connessione non caricata in strongSwan: {why}"
            return False

        ok, reason = await sync.initiate(tunnel.id)
        if not ok:
            self.last_initiate_error = reason
            return False

        real_status = await self.get_tunnel_status(tunnel.id)
        tunnel.status = "established" if real_status["ike_state"] == "ESTABLISHED" else "connecting"
        return True


# Singleton instance
strongswan_service = StrongSwanService()