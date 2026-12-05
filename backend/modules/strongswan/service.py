"""
IPsec VPN Module - Service Layer

Business logic for IPsec operations: VICI API communication,
config file generation, tunnel management, and firewall rules.
"""
import hashlib
import subprocess
import logging
from pathlib import Path
from typing import List, Dict, Optional, Any
from datetime import datetime
import uuid
from core.firewall import iptables as core_iptables
from core.fsutil import atomic_write

logger = logging.getLogger(__name__)

SWANCTL_CONF_DIR = Path("/etc/swanctl/conf.d")
VICI_SOCKET = "/var/run/charon.vici"

# --- Stable identities -------------------------------------------------------
#
# Every name strongSwan and iptables see is derived from a DB primary key, never
# from the user-visible tunnel/Child SA name. Renaming is therefore purely
# cosmetic, and nothing is ever orphaned by an edit. The keys are short digests
# so the chain names stay inside the iptables limit: a chain name whose length
# reaches XT_EXTENSION_MAXNAMELEN (29) is rejected, so 28 characters is the most
# iptables accepts and IPSEC_<8>_<8>_OUT lands on 27.

CONN_PREFIX = "madmin_"
CHAIN_PREFIX = "IPSEC_"
SECRETS_FILENAME = "madmin_secrets.conf"


def key_of(value) -> str:
    """Short, stable digest of a primary key (8 hex chars)."""
    return hashlib.sha256(str(value).encode()).hexdigest()[:8]


_UNSAFE_CONF_CHARS = set('{}"#\\')


def _conf_value(value, field: str) -> str:
    """
    A value written into swanctl.conf. A newline, brace, quote or '#' would
    close the block, start a directive or turn the rest into a comment.
    """
    s = "" if value is None else str(value)
    if any(ord(c) < 32 or ord(c) == 127 or c in _UNSAFE_CONF_CHARS for c in s):
        raise ValueError(f"{field}: character not allowed in swanctl.conf")
    return s


def _conf_id(value, field: str) -> str:
    """An IKE identity: quoted when it has spaces or commas (a DN), as swanctl expects."""
    s = _conf_value(value, field)
    return f'"{s}"' if (" " in s or "," in s) else s


def conn_name(tunnel_id) -> str:
    """charon connection name for a tunnel."""
    return f"{CONN_PREFIX}{key_of(tunnel_id)}"


def config_path(tunnel_id) -> Path:
    """swanctl.conf fragment holding a tunnel's connection."""
    return SWANCTL_CONF_DIR / f"{conn_name(tunnel_id)}.conf"


def secret_label(tunnel_id) -> str:
    """Label of a tunnel's PSK entry in the shared secrets file."""
    return f"ike-{CONN_PREFIX}{key_of(tunnel_id)}"


def rule_token(tunnel_id, child_id) -> str:
    """iptables comment identifying the rules of one Child SA.

    Built with the shared chain-name builder the VPN modules use, so the whole
    project has one naming scheme. It is fed the primary keys rather than the
    user-facing names: the readable fragments it keeps would otherwise go stale
    (or orphan every chain) the moment a tunnel or Child SA is renamed.

    Matched by exact equality — never as a substring, which would let one
    tunnel's cleanup delete another's rules.
    """
    return core_iptables.hashed_chain_name(CHAIN_PREFIX, str(tunnel_id), str(child_id))


def chain_name(tunnel_id, child_id, direction: str) -> str:
    """Per-Child-SA filter chain (direction: 'IN' or 'OUT'). 28 chars."""
    return f"{rule_token(tunnel_id, child_id)}_{direction}"


class StrongSwanService:
    """
    Service class for strongSwan IPsec operations.
    
    Handles:
    - VICI API connection for tunnel control
    - Configuration file generation
    - Firewall rule management
    """
    
    # Firewall chain names (must match manifest.json)
    IPSEC_INPUT_CHAIN = "MOD_IPSEC_INPUT"
    IPSEC_FORWARD_CHAIN = "MOD_IPSEC_FORWARD"
    IPSEC_NAT_CHAIN = "MOD_IPSEC_NAT"

    # Human-readable reason of the last failed initiate_tunnel(), surfaced to the
    # API so the user sees the real cause instead of generic plugin noise.
    last_initiate_error: str = ""

    # Parse errors of the last `swanctl --load-all` ("" when it read the
    # configuration): with them charon holds no connection at all.
    last_load_error: str = ""

    # Tunnels already reported as childless by the watchdog, so the warning is
    # logged once per tunnel instead of once per reconciliation cycle.
    _childless_warned: set = set()
    
    def _get_vici_session(self):
        """
        Get a VICI session connected to charon daemon.
        
        Returns:
            vici.Session or None if connection fails
        """
        try:
            import vici
            return vici.Session()
        except ImportError:
            logger.error("vici module not installed")
            return None
        except Exception as e:
            logger.error(f"Failed to connect to VICI: {e}")
            return None
    
    def _run_swanctl(self, args: List[str], check: bool = False) -> subprocess.CompletedProcess:
        """Execute a swanctl command."""
        try:
            result = subprocess.run(
                ['swanctl'] + args,
                capture_output=True,
                text=True, timeout=30
            )
            if check and result.returncode != 0:
                logger.warning(f"swanctl {args} failed: {result.stderr}")
            return result
        except FileNotFoundError:
            logger.error("swanctl not found")
            raise

    @staticmethod
    def _clean_swanctl_output(text: str) -> str:
        """Strip the harmless 'plugin ...: failed to load' lines swanctl prints
        on every invocation when optional plugins aren't installed. They bury
        the real negotiation result in the logs."""
        if not text:
            return ""
        kept = []
        for ln in text.splitlines():
            stripped = ln.strip()
            if stripped.startswith("plugin '") and "failed to load" in stripped:
                continue
            if stripped:
                kept.append(stripped)
        return "\n".join(kept)

    @staticmethod
    def _extract_initiate_reason(output: str) -> str:
        """Map swanctl/charon output to a concise, actionable failure cause.

        swanctl --initiate streams charon's negotiation log to stdout, where the
        real reason lives (the generic 'establishing IKE_SA failed' on stderr
        does not say why)."""
        markers = [
            ("AUTHENTICATION_FAILED", "Authentication failed — check PSK and that Local/Remote ID match the peer (behind NAT a Local ID is required)"),
            ("INVALID_ID_INFORMATION", "Peer rejected the ID — Local/Remote ID do not match the peer config"),
            ("NO_PROPOSAL_CHOSEN", "No matching proposal — IKE/ESP algorithms differ from the peer"),
            ("proposals inacceptable", "No matching proposal — IKE/ESP algorithms differ from the peer"),
            ("TS_UNACCEPTABLE", "Traffic selectors rejected — local/remote subnets do not match the peer"),
            # Before "retransmit": a peer that answers INVALID_SYNTAX to a valid
            # IKE_SA_INIT is almost always an IKEv1-only gateway saying it does
            # not speak IKEv2 (RFC would ask for INVALID_MAJOR_VERSION instead).
            ("invalid_syntax", "Peer rejected IKE_SA_INIT as malformed (INVALID_SYNTAX) — the peer most likely does not support IKEv2 at all; try setting IKE version to 1"),
            ("retransmit", "No response from peer — unreachable / wrong remote address / UDP 500/4500 blocked"),
        ]
        low = output.lower()
        for marker, msg in markers:
            if marker.lower() in low:
                return msg
        for ln in reversed(output.splitlines()):
            if ln.strip():
                return ln.strip()
        return "unknown error (see charon log: journalctl -u strongswan)"

    @staticmethod
    def _is_aggressive(ike_version: str, mode: Optional[str]) -> bool:
        """Whether the connection must negotiate in Aggressive Mode.

        Aggressive Mode only exists in IKEv1: IKEv2 replaced the Main/Aggressive
        distinction with a single fixed exchange and charon ignores the key
        there. Shared by the swanctl.conf and VICI generators so the two can
        never disagree on it.
        """
        return str(ike_version) == "1" and (mode or "").lower() == "aggressive"

    @staticmethod
    def _resolve_remote_id(remote_id: Optional[str], remote_address: str) -> str:
        """Peer identity used for BOTH the connection's remote { id } and the PSK
        secret's id.

        Defaults to the tunnel's remote IP/host. An explicit Remote ID overrides
        it — and since the same resolved value feeds both the conf and the secret,
        the override is applied in both places at once. Keying every secret by the
        (unique) remote identity prevents the empty-id wildcard collisions that
        made charon pick the wrong PSK across tunnels.
        """
        rid = (remote_id or "").strip()
        return rid if rid else (remote_address or "").strip()

    # --- Config File Generation ---
    
    def generate_tunnel_config(
        self,
        tunnel_id: uuid.UUID,
        name: str,
        ike_version: str,
        mode: str,
        local_address: str,
        remote_address: str,
        local_id: Optional[str],
        remote_id: Optional[str],
        auth_method: str,
        ike_proposal: str,
        ike_lifetime: int,
        dpd_action: str,
        dpd_delay: int,
        nat_traversal: bool,
        child_sas: List[Dict]
    ) -> str:
        """
        Generate swanctl.conf content for a tunnel.
        
        Args:
            All tunnel parameters
            child_sas: List of Child SA configurations
        
        Returns:
            swanctl.conf file content
        """
        # The API validates every field; rows restored from an archive or
        # written before that did not go through it, and charon runs as root
        for field, value in (
            ("name", name), ("ike_version", ike_version), ("local_address", local_address),
            ("remote_address", remote_address), ("auth_method", auth_method),
            ("ike_proposal", ike_proposal), ("dpd_action", dpd_action),
        ):
            _conf_value(value, field)
        for child in child_sas:
            for field in ("name", "local_ts", "remote_ts", "esp_proposal", "start_action", "close_action"):
                _conf_value(child.get(field, ""), f"child.{field}")

        # Connection name: derived from the tunnel id, so a rename never
        # invalidates it. The readable name stays in the header comment below.
        conn = conn_name(tunnel_id)
        
        # Build children section.
        # esp_lifetime maps to rekey_time, not life_time: life_time is the hard
        # expiry cap, while rekey_time (default 1h) is what actually drives
        # renegotiation. Setting only life_time left every Child SA rekeying
        # hourly regardless of the configured lifetime. swanctl derives
        # life_time as rekey_time + 10% on its own.
        children_conf = ""
        for child in child_sas:
            child_name = child.get("name", "child1")
            children_conf += f"""
            {child_name} {{
                local_ts = {child.get("local_ts", "0.0.0.0/0")}
                remote_ts = {child.get("remote_ts", "0.0.0.0/0")}
                esp_proposals = {child.get("esp_proposal", "aes256-sha256-modp2048")}
                rekey_time = {child.get("esp_lifetime", 3600)}s
                start_action = {child.get("start_action", "trap")}
                close_action = {child.get("close_action", "restart")}
                dpd_action = {dpd_action}
            }}"""
        
        # Build local/remote auth sections
        local_auth = f"""
        local {{
            auth = {auth_method}"""
        if local_id:
            local_auth += f"""
            id = {_conf_id(local_id, "local_id")}"""
        local_auth += """
        }"""
        
        # Peer identity: explicit Remote ID, else the tunnel's remote address.
        effective_remote_id = self._resolve_remote_id(remote_id, remote_address)
        remote_auth = f"""
        remote {{
            auth = {auth_method}"""
        if effective_remote_id:
            remote_auth += f"""
            id = {_conf_id(effective_remote_id, "remote_id")}"""
        remote_auth += """
        }"""

        # Emitted only when active: Main-mode files keep the exact same keys as
        # before (the one blank line below simply lost its trailing spaces).
        aggressive_conf = "\n        aggressive = yes" if self._is_aggressive(ike_version, mode) else ""

        # Build main connection config
        config = f"""# MADMIN IPsec VPN - {name}
# Tunnel ID: {tunnel_id}
# Generated: {datetime.utcnow().isoformat()}

connections {{
    {conn} {{
        version = {ike_version}
        local_addrs = {local_address if local_address else '%any'}
        remote_addrs = {remote_address}
        proposals = {ike_proposal}
        rekey_time = {ike_lifetime}s
        dpd_delay = {dpd_delay}s
        encap = {"yes" if nat_traversal else "no"}{aggressive_conf}

{local_auth}
{remote_auth}
        
        children {{{children_conf}
        }}
    }}
}}
"""
        return config
    
    def generate_secrets_entry(
        self,
        tunnel_id,
        remote_id: Optional[str],
        remote_address: str,
        psk: str
    ) -> str:
        """
        Generate secrets entry for PSK authentication.

        The secret is keyed by the peer identity (explicit Remote ID, else the
        tunnel's remote IP). This mirrors the conn's remote { id } and guarantees
        each PSK is bound to a unique identity — no empty-id wildcard that would
        collide across tunnels.

        Returns:
            Secret configuration snippet
        """
        label = secret_label(tunnel_id)
        secret_id = self._resolve_remote_id(remote_id, remote_address)
        if not psk:
            raise ValueError("empty PSK")

        # Written in hex (swanctl's 0x prefix): any character of the key, quotes
        # and backslashes included, reaches charon unchanged and none of them can
        # end the value. A raw "..." string would let one bad key break the
        # syntax of the whole swanctl configuration (every tunnel down).
        return f"""
    {label} {{
        id = {_conf_id(secret_id, "remote_id")}
        secret = 0x{psk.encode("utf-8").hex()}
    }}
"""
    
    def secrets_entries_for(self, tunnels) -> List[str]:
        """
        Secrets entries for the PSK tunnels among `tunnels`. The file holds every
        tunnel's key: a row that cannot be written safely is skipped and logged,
        so it does not take the other tunnels' keys down with it.
        """
        entries = []
        for tunnel in tunnels:
            if tunnel.auth_method != "psk" or not tunnel.psk:
                continue
            try:
                entries.append(self.generate_secrets_entry(
                    tunnel_id=tunnel.id,
                    remote_id=tunnel.remote_id,
                    remote_address=tunnel.remote_address,
                    psk=tunnel.psk,
                ))
            except ValueError as e:
                logger.error(f"PSK of tunnel {tunnel.name} not written: {e}")
        return entries

    def save_tunnel_config(self, tunnel_id, config: str) -> bool:
        """Save tunnel configuration to file."""
        config_file = config_path(tunnel_id)
        try:
            SWANCTL_CONF_DIR.mkdir(parents=True, exist_ok=True)
            atomic_write(config_file, config)
            logger.info(f"Saved tunnel config: {config_file}")
            return True
        except Exception as e:
            logger.error(f"Failed to save tunnel config: {e}")
            return False
    
    def update_secrets_file(self, secrets_entries: List[str]) -> bool:
        """
        Update the MADMIN secrets file with all PSK entries.
        
        Args:
            secrets_entries: List of secret configuration snippets
        """
        secrets_file = SWANCTL_CONF_DIR / SECRETS_FILENAME
        try:
            content = "# MADMIN IPsec VPN secrets - managed by MADMIN\nsecrets {"
            for entry in secrets_entries:
                content += entry
            content += "\n}\n"
            
            atomic_write(secrets_file, content)
            import os
            os.chmod(secrets_file, 0o600)
            logger.info("Updated secrets file")
            return True
        except Exception as e:
            logger.error(f"Failed to update secrets file: {e}")
            return False
    
    def sync_tunnel_config(self, tunnel, config: str) -> bool:
        """Write the tunnel's swanctl fragment, or remove it when the tunnel is
        stopped.

        A fragment left on disk is reloaded by charon at every `--load-all`, so a
        stopped tunnel that still has one keeps answering its peer — which is why
        /stop deletes it. Every edit path goes through here so that the file
        always mirrors the desired state instead of resurrecting it.
        """
        if getattr(tunnel, "enabled", True):
            return self.save_tunnel_config(tunnel.id, config)
        return self.delete_tunnel_config(tunnel.id)

    def delete_tunnel_config(self, tunnel_id) -> bool:
        """Delete tunnel configuration file."""
        config_file = config_path(tunnel_id)
        try:
            if config_file.exists():
                config_file.unlink()
                logger.info(f"Deleted tunnel config: {config_file}")
            return True
        except Exception as e:
            logger.error(f"Failed to delete tunnel config: {e}")
            return False
    
    # --- Tunnel Control via VICI ---
    
    def load_all_connections(self) -> bool:
        """Reload all swanctl connections and credentials.

        swanctl --load-all does NOT flush already-loaded shared secrets: a
        changed or removed PSK lingers in charon memory and causes
        AUTHENTICATION_FAILED (or the wrong PSK being picked when several
        tunnels exist with overlapping/empty IDs) until a full daemon restart.
        '--load-creds --clear' first wipes all loaded credentials and reloads
        them from disk, eliminating stale/duplicate PSKs. Then --load-all
        re-syncs connections/pools.
        """
        self._run_swanctl(['--load-creds', '--clear'])
        result = self._run_swanctl(['--load-all'])
        output = self._clean_swanctl_output(f"{result.stdout}\n{result.stderr}")
        # A file swanctl cannot parse invalidates the whole configuration (it
        # reads swanctl.conf and conf.d/*.conf as one): it then loads nothing
        # and may still exit 0, so the output is what tells.
        self.last_load_error = self._extract_config_error(output)
        if self.last_load_error:
            logger.error(f"swanctl configuration not loaded: {self.last_load_error}")
            return False
        if result.returncode != 0:
            logger.warning(f"swanctl --load-all exited {result.returncode}: {output}")
            return False
        return True

    @staticmethod
    def _extract_config_error(output: str) -> str:
        """The parse errors in swanctl output (file:line: message), or "" when
        the configuration was read."""
        markers = ("invalid config file", "syntax error", "unterminated", "parsing")
        lines = [
            ln for ln in (output or "").splitlines()
            if any(m in ln.lower() for m in markers)
            and ("error" in ln.lower() or "invalid" in ln.lower()
                 or "unterminated" in ln.lower() or "failed" in ln.lower())
        ]
        return "; ".join(lines)

    def build_vici_conn(
        self,
        tunnel_id,
        ike_version: str,
        mode: str,
        local_address: str,
        remote_address: str,
        local_id: Optional[str],
        remote_id: Optional[str],
        auth_method: str,
        ike_proposal: str,
        ike_lifetime: int,
        dpd_action: str,
        dpd_delay: int,
        nat_traversal: bool,
        child_sas: List[Dict],
    ) -> Dict[str, Any]:
        """
        Build the VICI connection message for a single tunnel.

        Mirrors generate_tunnel_config() but produces the dict structure that
        vici's load_conn expects, so we can load just this connection without
        a global `swanctl --load-all` (which would re-evaluate start_action for
        every other tunnel too).
        """
        conn = conn_name(tunnel_id)

        children: Dict[str, Any] = {}
        for child in child_sas:
            child_name = child.get("name", "child1")
            children[child_name] = {
                "local_ts": self._split_ts(child.get("local_ts", "0.0.0.0/0")),
                "remote_ts": self._split_ts(child.get("remote_ts", "0.0.0.0/0")),
                "esp_proposals": [p.strip() for p in child.get("esp_proposal", "aes256-sha256-modp2048").split(",") if p.strip()],
                "rekey_time": f"{child.get('esp_lifetime', 3600)}s",
                "start_action": child.get("start_action", "trap"),
                "close_action": child.get("close_action", "restart"),
                "dpd_action": dpd_action,
            }

        local = {"auth": auth_method}
        if local_id:
            local["id"] = local_id
        remote = {"auth": auth_method}
        effective_remote_id = self._resolve_remote_id(remote_id, remote_address)
        if effective_remote_id:
            remote["id"] = effective_remote_id

        conn_body: Dict[str, Any] = {
            "version": str(ike_version),
            "local_addrs": [local_address if local_address else "%any"],
            "remote_addrs": [remote_address],
            "proposals": [p.strip() for p in ike_proposal.split(",") if p.strip()],
            "rekey_time": f"{ike_lifetime}s",
            "dpd_delay": f"{dpd_delay}s",
            "encap": "yes" if nat_traversal else "no",
            "local": local,
            "remote": remote,
            "children": children,
        }
        # Set only when active, mirroring generate_tunnel_config().
        if self._is_aggressive(ike_version, mode):
            conn_body["aggressive"] = "yes"

        return {conn: conn_body}

    def load_single_connection(self, tunnel_id, **conn_kwargs) -> bool:
        """
        Load a single tunnel into charon via VICI, leaving all other connections
        untouched. Falls back gracefully when VICI is unavailable — the config
        file is already on disk and will be picked up by the next full reload /
        on_startup. Accepts the same keyword args as build_vici_conn().
        """
        conn = conn_name(tunnel_id)
        session = self._get_vici_session()
        if not session:
            logger.warning(
                f"VICI unavailable; connection {conn} saved to disk only "
                f"(will load on next reload)"
            )
            return False
        try:
            session.load_conn(self.build_vici_conn(tunnel_id, **conn_kwargs))
            logger.info(f"Loaded single connection {conn} via VICI")
            return True
        except Exception as e:
            logger.error(f"Failed to load connection {conn} via VICI: {e}")
            return False

    def initiate_tunnel(self, tunnel_id, child_name: Optional[str] = None) -> bool:
        """
        Initiate an IPsec tunnel.
        
        Args:
            tunnel_id: Tunnel primary key (the connection name is derived from it)
            child_name: Optional specific Child SA to initiate
        """
        conn = conn_name(tunnel_id)
        args = ['--initiate', '--ike', conn, '--timeout', '5']
        if child_name:
            args.extend(['--child', child_name])
        
        # We don't check return code strictly because timeout (which is expected if peer is down) causes non-zero exit
        # Yet the initiation has started in background.
        result = self._run_swanctl(args)
        # The real negotiation log (AUTHENTICATION_FAILED, NO_PROPOSAL_CHOSEN,
        # TS_UNACCEPTABLE...) is on stdout; stderr only carries plugin noise plus
        # a generic line. Combine + strip the noise before deciding/logging.
        combined = self._clean_swanctl_output(f"{result.stdout}\n{result.stderr}")
        self.last_initiate_error = ""

        if result.returncode == 0:
            logger.info(f"Initiated tunnel {conn}")
            return True
        elif any(x in combined.lower() for x in ["timeout", "not established after"]):
            logger.warning(f"Initiate tunnel {conn} timed out waiting for peer (background retry active)")
            return True
        else:
            reason = self._extract_initiate_reason(combined)
            self.last_initiate_error = reason
            logger.error(f"Failed to initiate tunnel {conn}: {reason}")
            return False
            
    def initiate_child_sa(self, tunnel_id, child_name: str) -> bool:
        """
        Initiate a specific Child SA (Phase 2).

        Scoped with --ike: Child SA names are only unique within their
        connection, so targeting by --child alone would hit another tunnel's
        child of the same name.

        Args:
            tunnel_id: Parent tunnel primary key
            child_name: Child SA name
        """
        result = self._run_swanctl([
            '--initiate', '--ike', conn_name(tunnel_id),
            '--child', child_name, '--timeout', '5'
        ])
        
        if result.returncode == 0:
            logger.info(f"Initiated child SA {child_name}")
            return True
        elif "timeout" in (result.stderr + result.stdout).lower():
            logger.info(f"Initiate child {child_name} backgrounded (timeout)")
            return True
        else:
            logger.error(f"Failed to initiate child {child_name}: {result.stderr}")
            return False
    
    def terminate_tunnel(self, tunnel_id) -> bool:
        """Terminate an IPsec tunnel."""
        conn = conn_name(tunnel_id)
        result = self._run_swanctl(['--terminate', '--ike', conn])
        if result.returncode == 0:
            logger.info(f"Terminated tunnel {conn}")
            return True
        else:
            # Tunnel may not be active, which is fine
            logger.info(f"Tunnel {conn} termination result: {result.stderr.strip()}")
            return True
            
    def terminate_child_sa(self, tunnel_id, child_name: str) -> bool:
        """
        Terminate a specific Child SA, scoped to its parent connection (see
        initiate_child_sa for why --ike is required).
        """
        result = self._run_swanctl([
            '--terminate', '--ike', conn_name(tunnel_id), '--child', child_name
        ])
        
        if result.returncode == 0:
            logger.info(f"Terminated child SA {child_name}")
            return True
        else:
            logger.info(f"Child SA {child_name} termination result: {result.stderr.strip()}")
            return True

    def get_active_child_sas(self) -> set[str]:
        """Get names of all active Child SAs from VICI."""
        active = set()
        session = self._get_vici_session()
        if not session:
            return active
            
        try:
            # List all SAs
            for sas in session.list_sas():
                for ike_sa in sas.values():
                    children = ike_sa.get('child-sas', {})
                    for child_key, child_data in children.items():
                        c_name = child_data.get('name', child_key)
                        if isinstance(c_name, bytes):
                            c_name = c_name.decode('utf-8', errors='ignore')
                        active.add(c_name)
        except Exception as e:
            logger.error(f"Failed to list active SAs: {e}")
            
        return active
    
    def list_active_conn_names(self) -> set:
        """Names of the connections that currently hold an IKE_SA.

        Used by the startup migration: charon keeps an SA alive after its
        connection has been unloaded, and such an orphan still holds the kernel
        policies for its traffic selectors — which then block the replacement
        connection from installing its own.
        """
        names = set()
        session = self._get_vici_session()
        if not session:
            return names
        try:
            for sa in session.list_sas():
                for ike_name in sa.keys():
                    if isinstance(ike_name, bytes):
                        ike_name = ike_name.decode('utf-8', errors='ignore')
                    names.add(ike_name)
        except Exception as e:
            logger.error(f"Failed to list active SAs: {e}")
        return names

    def terminate_connection_by_name(self, conn: str) -> bool:
        """Terminate an IKE_SA by raw connection name.

        Only for connections MADMIN can no longer address by tunnel id, i.e.
        leftovers from the versions that named connections after the tunnel.
        """
        result = self._run_swanctl(['--terminate', '--ike', conn])
        logger.info(f"Terminated stale connection {conn}: rc={result.returncode}")
        return result.returncode == 0

    def unload_connection(self, tunnel_id) -> bool:
        """Unload connection from StrongSwan runtime."""
        session = self._get_vici_session()
        if not session:
            return False
            
        conn = conn_name(tunnel_id)
        try:
            # unload_conn expects request dict with connection name
            session.unload_conn({"name": conn})
            logger.info(f"Unloaded connection {conn}")
            return True
        except Exception as e:
            logger.error(f"Failed to unload connection {conn}: {e}")
            return False

    @staticmethod
    def _disconnected_status() -> Dict[str, Any]:
        """Status dict for a tunnel with no active SA (normal DOWN state)."""
        return {
            "ike_state": "DISCONNECTED",
            "local_host": None,
            "remote_host": None,
            "initiator": False,
            "established_time": None,
            "rekey_time": None,
            "child_sas": []
        }

    def get_tunnel_status(self, tunnel_id) -> Dict[str, Any]:
        """
        Get real-time status of a tunnel via VICI.

        Always returns a status dict. When no active SA exists (tunnel down),
        VICI is unreachable, or an error occurs, returns a DISCONNECTED status
        so callers (e.g. the status-polling endpoint) never see a hard failure
        for the normal "tunnel not up" case.
        """
        session = self._get_vici_session()
        if not session:
            return self._disconnected_status()

        conn = conn_name(tunnel_id)

        try:
            # List Security Associations
            sas = list(session.list_sas())

            # Find all matching SAs
            matches = []

            for sa in sas:
                for ike_name, ike_data in sa.items():
                    name_str = ike_name.decode('utf-8', errors='ignore') if isinstance(ike_name, bytes) else ike_name

                    if name_str == conn:
                        matches.append(ike_data)

            if not matches:
                # No active SA — tunnel is simply down
                return self._disconnected_status()

            # Pick the best match (ESTABLISHED preferred, then CONNECTING)
            # Also prefer the one with children if states are equal
            best_sa = None
            
            # established value is "seconds since established" (duration). We want SMALLEST duration (newest).
            # To sort Descending, we negate the time.
            def sa_score(sa_data):
                state = sa_data.get('state', b'').decode('utf-8', errors='ignore')
                est_time = int(sa_data.get('established', 0))
                child_count = len(sa_data.get('child-sas', {}))
                
                # Established = 2, Connecting = 1, Other = 0
                state_score = 2 if state == 'ESTABLISHED' else (1 if state == 'CONNECTING' else 0)
                
                # Prioritize: 1. State, 2. Has Children, 3. Newest
                has_children = 1 if child_count > 0 else 0
                
                return (state_score, has_children, -est_time)

            matches.sort(key=sa_score, reverse=True)
            best_sa = matches[0]
            ike_data = best_sa
            
            # Now parse the best match
            state = ike_data.get('state', b'').decode('utf-8', errors='ignore')
            local_host = ike_data.get('local-host', b'').decode('utf-8', errors='ignore')
            remote_host = ike_data.get('remote-host', b'').decode('utf-8', errors='ignore')
            initiator = ike_data.get('initiator', b'no') == b'yes'
            established = int(ike_data.get('established', 0))
            rekey_time = int(ike_data.get('rekey-time', 0))
            
            # Get Child SAs
            child_sas = []
            children_sas = ike_data.get('child-sas', {})
            for sa_key, child_data in children_sas.items():
                # The key might have a suffix (e.g., -1, -2). The real config name is in 'name'.
                # If 'name' is missing, fallback to key.
                c_name_val = child_data.get('name', sa_key)
                child_name_str = c_name_val.decode('utf-8', errors='ignore') if isinstance(c_name_val, bytes) else c_name_val
                
                child_sas.append({
                    "name": child_name_str,
                    "state": child_data.get('state', b'').decode('utf-8', errors='ignore'),
                    "bytes_in": int(child_data.get('bytes-in', 0)),
                    "bytes_out": int(child_data.get('bytes-out', 0)),
                    "packets_in": int(child_data.get('packets-in', 0)),
                    "packets_out": int(child_data.get('packets-out', 0)),
                })
            
            return {
                "ike_state": state,
                "local_host": local_host,
                "remote_host": remote_host,
                "initiator": initiator,
                "established_time": established,
                "rekey_time": rekey_time,
                "child_sas": child_sas
            }

        except Exception as e:
            logger.error(f"Failed to get tunnel status via VICI: {e}")
            return self._disconnected_status()
    
    def list_all_sas(self) -> List[Dict]:
        """List all active Security Associations."""
        session = self._get_vici_session()
        if not session:
            return []
        
        try:
            sas = list(session.list_sas())
            result = []
            
            for sa in sas:
                for ike_name, ike_data in sa.items():
                    name_str = ike_name.decode('utf-8', errors='ignore') if isinstance(ike_name, bytes) else ike_name
                    state = ike_data.get('state', b'').decode('utf-8', errors='ignore')
                    
                    result.append({
                        "name": name_str,
                        "state": state
                    })
            
            return result
        except Exception as e:
            logger.error(f"Failed to list SAs: {e}")
            return []
    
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
    
    # --- Firewall Rules ---
    
    def setup_ipsec_input_rules(self) -> bool:
        """
        Setup INPUT rules for IPsec traffic.
        
        Allows:
        - UDP 500 (IKE)
        - UDP 4500 (NAT-T)
        - ESP protocol (50)
        """
        success = True
        
        # Allow IKE (UDP 500)
        if not core_iptables.run_safe('filter', [
            '-C', self.IPSEC_INPUT_CHAIN, '-p', 'udp', '--dport', '500', '-j', 'ACCEPT'
        ], suppress_errors=True):
            success &= core_iptables.run_safe('filter', [
                '-A', self.IPSEC_INPUT_CHAIN, '-p', 'udp', '--dport', '500', '-j', 'ACCEPT'
            ])
        
        # Allow NAT-T (UDP 4500)
        if not core_iptables.run_safe('filter', [
            '-C', self.IPSEC_INPUT_CHAIN, '-p', 'udp', '--dport', '4500', '-j', 'ACCEPT'
        ], suppress_errors=True):
            success &= core_iptables.run_safe('filter', [
                '-A', self.IPSEC_INPUT_CHAIN, '-p', 'udp', '--dport', '4500', '-j', 'ACCEPT'
            ])
        
        # Allow ESP
        if not core_iptables.run_safe('filter', [
            '-C', self.IPSEC_INPUT_CHAIN, '-p', 'esp', '-j', 'ACCEPT'
        ], suppress_errors=True):
            success &= core_iptables.run_safe('filter', [
                '-A', self.IPSEC_INPUT_CHAIN, '-p', 'esp', '-j', 'ACCEPT'
            ])
        
        if success:
            logger.info("IPsec INPUT rules configured")
        return success
    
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
            
            for tunnel in tunnels:
                # Get current traffic from VICI
                status = self.get_tunnel_status(tunnel.id)
                # get_tunnel_status now always returns a dict; only record stats
                # for established tunnels (skip DISCONNECTED/CONNECTING — no traffic).
                if not status or status.get("ike_state") != "ESTABLISHED":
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
                    timestamp=datetime.utcnow()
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
        import asyncio
        from sqlalchemy import select
        from modules.strongswan.models import IpsecTunnel

        recovered = 0
        try:
            result = await db.execute(
                select(IpsecTunnel).where(IpsecTunnel.enabled == True)  # noqa: E712
            )
            tunnels = result.scalars().all()

            for tunnel in tunnels:
                try:
                    status = await asyncio.to_thread(self.get_tunnel_status, tunnel.id)
                    ike_state = status.get("ike_state") if status else "DISCONNECTED"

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
        import asyncio
        from sqlalchemy import select
        from modules.strongswan.models import IpsecChildSa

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
                if await asyncio.to_thread(self.initiate_child_sa, tunnel.id, child.name):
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
        since = datetime.utcnow() - delta
        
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
        
        cutoff = datetime.utcnow() - timedelta(days=days)
        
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


    # --- Firewall Chain Management ---
    
    async def setup_tunnel_firewall_chains(self, tunnel, child_sas, db) -> bool:
        """Create firewall chains for all Child SAs of a tunnel."""
        from sqlalchemy import select
        from sqlalchemy.orm import selectinload
        from modules.strongswan.models import IpsecChildSa
        
        success = True

        # The module chains survive a restart but are recreated empty on a box
        # that never had them (a fresh deploy, a restored archive), and only
        # POST /tunnels used to fill MOD_IPSEC_INPUT. Without it the peer cannot
        # reach UDP 500/4500: the tunnel still comes up while we initiate, on
        # conntrack alone, then dies whenever the peer has to start an exchange.
        # Idempotent, so every path that (re)builds the chains can assert it.
        success &= self.setup_ipsec_input_rules()
        
        for child_sa in child_sas:
            if not child_sa.enabled:
                logger.debug(f"Skipping disabled Child SA: {child_sa.name}")
                continue
            
            chain_out = chain_name(tunnel.id, child_sa.id, "OUT")
            chain_in = chain_name(tunnel.id, child_sa.id, "IN")
            
            logger.info(f"Setting up firewall chains: {chain_out}, {chain_in}")
            
            core_iptables.run_safe('filter', ['-N', chain_out], suppress_errors=True)
            core_iptables.run_safe('filter', ['-N', chain_in], suppress_errors=True)

            # -N is allowed to fail (chain already there), so confirm both chains
            # really exist: without them the jump rules below are silently skipped
            # and the tunnel comes up with no forwarding at all.
            missing = [
                c for c in (chain_out, chain_in)
                if not core_iptables.run_safe('filter', ['-S', c], suppress_errors=True)
            ]
            if missing:
                logger.error(
                    f"Cannot create firewall chains {missing} for Child SA "
                    f"{child_sa.name}: traffic for this tunnel will not be forwarded"
                )
                success = False
                continue

            core_iptables.run_safe('filter', ['-F', chain_out])
            core_iptables.run_safe('filter', ['-F', chain_in])
            
            comment = rule_token(tunnel.id, child_sa.id)
            
            # Check and add OUT jump rule
            rule_out_args = [
                '-s', child_sa.local_ts, '-d', child_sa.remote_ts,
                '-m', 'comment', '--comment', comment + "_OUT",
                '-j', chain_out
            ]
            if not core_iptables.run_safe('filter', ['-C', self.IPSEC_FORWARD_CHAIN] + rule_out_args, suppress_errors=True):
                core_iptables.run_safe('filter', ['-A', self.IPSEC_FORWARD_CHAIN] + rule_out_args)
            
            # Check and add IN jump rule
            rule_in_args = [
                '-s', child_sa.remote_ts, '-d', child_sa.local_ts,
                '-m', 'comment', '--comment', comment + "_IN",
                '-j', chain_in
            ]
            if not core_iptables.run_safe('filter', ['-C', self.IPSEC_FORWARD_CHAIN] + rule_in_args, suppress_errors=True):
                core_iptables.run_safe('filter', ['-A', self.IPSEC_FORWARD_CHAIN] + rule_in_args)

            # NAT exemption: keep the original LAN source for tunnel traffic so it
            # matches the IPsec traffic selector instead of being SNAT/MASQUERADE'd
            # by the host POSTROUTING rules (MOD_IPSEC_NAT runs before them).
            success &= self._setup_nat_exemption(comment, child_sa.local_ts, child_sa.remote_ts)

            result = await db.execute(
                select(IpsecChildSa)
                .where(IpsecChildSa.id == child_sa.id)
                .options(selectinload(IpsecChildSa.firewall_rules))
            )
            child_sa_with_rules = result.scalar_one()
            
            success &= self._populate_child_sa_firewall_rules(
                child_sa_with_rules, chain_out, chain_in
            )
        
        return success
    
    def _populate_child_sa_firewall_rules(self, child_sa, chain_out: str, chain_in: str) -> bool:
        """Populate firewall rules within Child SA chains."""
        success = True
        
        rules_out = [r for r in child_sa.firewall_rules if r.enabled and r.direction in ["out", "both"]]
        for rule in sorted(rules_out, key=lambda x: x.order):
            iptables_cmd = self._build_iptables_rule(rule, chain_out)
            if iptables_cmd:
                success &= core_iptables.run_safe('filter', iptables_cmd)
        
        core_iptables.run_safe('filter', ['-A', chain_out, '-j', child_sa.firewall_policy_out])
        
        rules_in = [r for r in child_sa.firewall_rules if r.enabled and r.direction in ["in", "both"]]
        for rule in sorted(rules_in, key=lambda x: x.order):
            iptables_cmd = self._build_iptables_rule(rule, chain_in)
            if iptables_cmd:
                success &= core_iptables.run_safe('filter', iptables_cmd)
        
        core_iptables.run_safe('filter', ['-A', chain_in, '-j', child_sa.firewall_policy_in])
        
        return success
    
    def _build_iptables_rule(self, rule, chain: str):
        """Convert firewall rule model to iptables command arguments."""
        cmd = ['-A', chain]
        
        if rule.protocol and rule.protocol != "all":
            cmd.extend(['-p', rule.protocol])
        if rule.source:
            cmd.extend(['-s', rule.source])
        if rule.destination:
            cmd.extend(['-d', rule.destination])
        if rule.port and rule.protocol in ["tcp", "udp"]:
            cmd.extend(['--dport', rule.port])
        if rule.description:
            cmd.extend(['-m', 'comment', '--comment', rule.description[:255]])
        
        cmd.extend(['-j', rule.action])
        return cmd

    @staticmethod
    def _split_ts(ts: str) -> list:
        """Split a traffic-selector string into individual subnets (comma/space separated)."""
        if not ts:
            return []
        return [p for p in ts.replace(',', ' ').split() if p]

    def _setup_nat_exemption(self, comment: str, local_ts: str, remote_ts: str) -> bool:
        """
        Add NAT-exemption ACCEPT rules in MOD_IPSEC_NAT for every local/remote
        subnet pair, in BOTH directions. ACCEPT is terminating in the nat table,
        so it short-circuits the host SNAT/MASQUERADE in MADMIN_POSTROUTING and
        preserves the original source IP.

        Both directions are required because the host MASQUERADE catches
        tunnel-selected traffic whichever way it is routed out:
        - local -> remote: a LAN host reaching the peer must keep its real source
          so the packet matches the IPsec traffic selector (else it isn't tunneled).
        - remote -> local: a device on the peer side reaching a LAN service (e.g. a
          branch printer hitting the HQ print/auth server) must not be collapsed
          onto the gateway IP, or the service sees every branch as one source and
          per-source auth/authorization breaks.
        When no MASQUERADE would match, the ACCEPT is a harmless no-op.
        """
        success = True
        subnets_local = self._split_ts(local_ts)
        subnets_remote = self._split_ts(remote_ts)
        # (src, dst) pairs for both directions of every subnet combination
        pairs = [(l, r) for l in subnets_local for r in subnets_remote]
        pairs += [(r, l) for l in subnets_local for r in subnets_remote]
        for src, dst in pairs:
            args = [
                '-s', src, '-d', dst,
                '-m', 'comment', '--comment', comment,
                '-j', 'ACCEPT'
            ]
            if not core_iptables.run_safe('nat', ['-C', self.IPSEC_NAT_CHAIN] + args, suppress_errors=True):
                success &= core_iptables.run_safe('nat', ['-A', self.IPSEC_NAT_CHAIN] + args)
        return success

    # --- Rule/chain scanning primitives ---
    #
    # Everything below keys off rule_token()/chain_name(), matched by exact
    # equality or by an explicit "<token>_" prefix. Never by substring: comments
    # of different tunnels used to share prefixes, so a substring match let one
    # tunnel's cleanup delete another tunnel's rules.

    @staticmethod
    def _rule_comment(rule: str) -> Optional[str]:
        """The --comment value of an `iptables -S` line, or None."""
        tokens = rule.split()
        if tokens[:1] != ['-A'] or '--comment' not in tokens:
            return None
        ci = tokens.index('--comment')
        return tokens[ci + 1] if ci + 1 < len(tokens) else None

    def _delete_commented_rules(self, table: str, chain: str, matches) -> int:
        """Delete every rule of `chain` whose comment satisfies matches(comment).

        Deletes by rule text rather than by line number, so removing one rule
        cannot shift the position of the next one still to be removed.
        """
        removed = 0
        try:
            result = subprocess.run(
                ['iptables', "-w", '-t', table, '-S', chain], capture_output=True, text=True, timeout=30
            )
            if result.returncode != 0:
                return 0
            for rule in result.stdout.strip().splitlines():
                comment = self._rule_comment(rule)
                if comment and matches(comment):
                    core_iptables.run_safe(
                        table, rule.replace('-A ', '-D ', 1).split(), suppress_errors=True
                    )
                    removed += 1
        except Exception as e:
            logger.error(f"Failed to scan {table} chain {chain}: {e}")
        return removed

    def _existing_child_chains(self) -> List[str]:
        """Per-Child-SA chains present in the filter table.

        Only IPSEC_* — the module chains (MOD_IPSEC_*) are declared in
        manifest.json and owned by the core orchestrator, never by this code.
        """
        chains = []
        try:
            result = subprocess.run(
                ['iptables', "-w", '-t', 'filter', '-S'], capture_output=True, text=True, timeout=30
            )
            if result.returncode != 0:
                return chains
            for line in result.stdout.strip().splitlines():
                tokens = line.split()
                if tokens[:1] == ['-N'] and len(tokens) > 1 and tokens[1].startswith(CHAIN_PREFIX):
                    chains.append(tokens[1])
        except Exception as e:
            logger.error(f"Failed to list IPsec chains: {e}")
        return chains

    def _drop_chain(self, name: str) -> None:
        """Flush and delete one chain, ignoring "already gone"."""
        core_iptables.run_safe('filter', ['-F', name], suppress_errors=True)
        core_iptables.run_safe('filter', ['-X', name], suppress_errors=True)

    def _purge_firewall_objects(self, matches) -> int:
        """Remove every jump, NAT exemption and chain whose token satisfies
        matches(). The single entry point behind both the targeted removals and
        the orphan collector, so they can never drift apart.
        """
        removed = self._delete_commented_rules('filter', self.IPSEC_FORWARD_CHAIN, matches)
        removed += self._delete_commented_rules('nat', self.IPSEC_NAT_CHAIN, matches)

        for chain in self._existing_child_chains():
            if matches(chain):
                self._drop_chain(chain)
                removed += 1
        return removed

    async def remove_tunnel_firewall_chains(self, tunnel_id, child_ids) -> bool:
        """Remove the firewall objects of a tunnel's Child SAs.

        Keyed on the ids, so it does not depend on the order of the Child SA
        list the way the old index-based naming did. Whatever predates this list
        — a Child SA row already gone, a chain from an older build — is left to
        prune_orphan_firewall_objects, which decides from the database rather
        than from a name prefix.
        """
        tokens = {rule_token(tunnel_id, child_id) for child_id in child_ids}
        if not tokens:
            return True
        removed = self._purge_firewall_objects(
            lambda t: any(t == token or t.startswith(f"{token}_") for token in tokens)
        )
        logger.info(f"Removed {removed} firewall object(s) for tunnel {conn_name(tunnel_id)}")
        return True

    async def remove_child_firewall_chain(self, tunnel_id, child_id) -> bool:
        """Remove the firewall objects of a single Child SA, leaving its
        siblings untouched."""
        token = rule_token(tunnel_id, child_id)
        removed = self._purge_firewall_objects(
            lambda t: t == token or t.startswith(f"{token}_")
        )
        logger.info(f"Removed {removed} firewall object(s) for Child SA {token}")
        return True

    async def prune_orphan_firewall_objects(self, db) -> int:
        """Garbage-collect every IPsec firewall object and swanctl config file
        that the database no longer accounts for.

        The expected set is exactly what setup_tunnel_firewall_chains would
        create right now (enabled Child SAs of existing tunnels), so this also
        clears leftovers from earlier versions, which named chains after the
        mutable tunnel name and orphaned them on every rename.
        """
        from sqlalchemy import select
        from modules.strongswan.models import IpsecTunnel, IpsecChildSa

        result = await db.execute(select(IpsecTunnel))
        tunnels = {t.id: t for t in result.scalars().all()}

        result = await db.execute(select(IpsecChildSa))
        children = result.scalars().all()

        expected: set[str] = set()
        for child in children:
            if not child.enabled or child.tunnel_id not in tunnels:
                continue
            token = rule_token(child.tunnel_id, child.id)
            expected.update({token, f"{token}_IN", f"{token}_OUT"})

        removed = self._purge_firewall_objects(
            lambda token: token.startswith(CHAIN_PREFIX) and token not in expected
        )

        # Same treatment for the config files: a fragment charon still loads
        # would resurrect a connection that no longer exists in the DB.
        # A fragment belongs on disk only for a tunnel whose desired state is up
        # (see sync_tunnel_config); anything else would be reloaded into charon.
        keep = {SECRETS_FILENAME} | {
            config_path(t.id).name for t in tunnels.values() if t.enabled
        }
        for conf_file in SWANCTL_CONF_DIR.glob(f"{CONN_PREFIX}*.conf"):
            if conf_file.name in keep:
                continue
            try:
                conf_file.unlink()
                removed += 1
                logger.info(f"Removed orphan swanctl config: {conf_file}")
            except Exception as e:
                logger.error(f"Failed to remove orphan config {conf_file}: {e}")

        if removed:
            logger.info(f"Pruned {removed} orphan IPsec object(s)")
        return removed

    async def apply_tunnel_firewall(self, tunnel, db) -> bool:
        """(Re)create a tunnel's firewall chains + NAT exemptions from its
        persisted child SAs. Idempotent.

        Used by the on_startup reconcile hook for tunnels that charon already
        brought up (ESTABLISHED) before we run: their SAs are up but the iptables
        rules — notably the bidirectional MOD_IPSEC_NAT exemptions — are not
        persisted, so they must be rebuilt from code. bring_tunnel_up handles the
        same for tunnels it initiates itself.
        """
        from sqlalchemy import select
        from modules.strongswan.models import IpsecChildSa

        result = await db.execute(
            select(IpsecChildSa).where(IpsecChildSa.tunnel_id == tunnel.id)
        )
        children = result.scalars().all()
        return await self.setup_tunnel_firewall_chains(tunnel, children, db)

    async def bring_tunnel_up(self, tunnel, db) -> bool:
        """
        Generate the tunnel config, load it and initiate the IPsec tunnel.
        Shared by the /start endpoint and the on_startup restore hook so both
        paths behave identically. Updates tunnel.status (does NOT commit, nor
        set tunnel.enabled — the caller persists desired state).
        Returns True if initiation succeeded.
        """
        import asyncio
        from sqlalchemy import select
        from modules.strongswan.models import IpsecChildSa

        result_children = await db.execute(
            select(IpsecChildSa).where(IpsecChildSa.tunnel_id == tunnel.id)
        )
        children = result_children.scalars().all()

        child_sas_data = [
            {
                "name": c.name,
                "local_ts": c.local_ts,
                "remote_ts": c.remote_ts,
                "esp_proposal": c.esp_proposal,
                "esp_lifetime": c.esp_lifetime,
                "pfs_group": c.pfs_group,
                "start_action": c.start_action,
                "close_action": c.close_action,
            }
            for c in children if c.enabled
        ]

        # A connection without children negotiates an IKE_SA and nothing else:
        # no policy is installed, no traffic flows, and the watchdog would keep
        # republishing it every minute. Fail loudly instead.
        if not child_sas_data:
            self.last_initiate_error = (
                "Nessuna Child SA abilitata: il tunnel non trasporterebbe traffico"
            )
            logger.error(
                f"Refusing to start tunnel {tunnel.name}: no enabled Child SA"
            )
            return False

        config = self.generate_tunnel_config(
            tunnel_id=tunnel.id,
            name=tunnel.name,
            ike_version=tunnel.ike_version,
            mode=tunnel.mode,
            local_address=tunnel.local_address,
            remote_address=tunnel.remote_address,
            local_id=tunnel.local_id,
            remote_id=tunnel.remote_id,
            auth_method=tunnel.auth_method,
            ike_proposal=tunnel.ike_proposal,
            ike_lifetime=tunnel.ike_lifetime,
            dpd_action=tunnel.dpd_action,
            dpd_delay=tunnel.dpd_delay,
            nat_traversal=tunnel.nat_traversal,
            child_sas=child_sas_data,
        )

        await asyncio.to_thread(self.save_tunnel_config, tunnel.id, config)
        await asyncio.to_thread(self.load_all_connections)
        if self.last_load_error:
            # Initiating now would only report "IKE_SA config not found".
            self.last_initiate_error = (
                f"Configurazione strongSwan non valida, nessuna connessione "
                f"caricata: {self.last_load_error}"
            )
            return False

        # Rebuild firewall chains + (bidirectional) NAT exemptions from code on
        # every start/boot, so they never depend on iptables persistence.
        # Idempotent; a firewall failure must not block tunnel initiation.
        try:
            await self.setup_tunnel_firewall_chains(tunnel, children, db)
        except Exception as e:
            logger.error(f"Firewall setup for tunnel {tunnel.name} failed: {e}")

        success = await asyncio.to_thread(self.initiate_tunnel, tunnel.id)
        if not success:
            return False

        real_status = await asyncio.to_thread(self.get_tunnel_status, tunnel.id)
        if real_status and real_status["ike_state"] == "ESTABLISHED":
            tunnel.status = "established"
        else:
            tunnel.status = "connecting"
        return True


# Singleton instance
strongswan_service = StrongSwanService()