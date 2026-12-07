"""
OpenVPN Module - Service Layer

Business logic for OpenVPN operations: PKI management (easy-rsa), client
profiles, the .ovpn import parser and IP allocation. The configurations and
the units are madmind's (sync.py, since 2.22.0).
"""
import subprocess
import logging
import re
import shutil
import urllib.request
from pathlib import Path
from typing import Dict, Optional, Tuple
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Network
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from .models import OvpnInstance, OvpnClient
from core.validation import check_client_name, check_endpoint
from core.network.utils import get_public_ip, get_default_interface
from core.firewall import naming
from core.timeutil import as_utc, utcnow

logger = logging.getLogger(__name__)


# Instance ids become directory and file names under /etc/openvpn and
# /var/log/openvpn ("<name>" reduced to [a-z0-9], or "cli_<name>").
_OVPN_ID_RE = re.compile(r"[a-z0-9_-]{1,24}")
# Interface names: what the kernel accepts, without '+' (a firewall interface wildcard)
_OVPN_IFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")


def check_instance_id(instance_id: str) -> str:
    """An instance id safe as a path component, or ValueError."""
    if not isinstance(instance_id, str) or not _OVPN_ID_RE.fullmatch(instance_id):
        raise ValueError(f"Invalid OpenVPN instance id {instance_id!r}")
    return instance_id


def check_interface(name: str) -> str:
    """A tun interface name, or ValueError."""
    if not isinstance(name, str) or not _OVPN_IFACE_RE.fullmatch(name) or name in (".", ".."):
        raise ValueError(f"Invalid OpenVPN interface name {name!r}")
    return name


def _check_directive_values(instance) -> None:
    """
    Values of the instance written as OpenVPN directives. The API validates
    them; rows restored from an archive or older data did not go through it.
    OpenVPN runs as root while it reads the file: a newline in a value would
    add directives (script-security 2 + up = a root command).
    """
    check_instance_id(instance.id)
    check_interface(instance.interface)
    if getattr(instance, "port", None) is not None and not 1 <= int(instance.port) <= 65535:
        raise ValueError(f"Invalid OpenVPN port {instance.port!r}")
    if getattr(instance, "subnet", None):
        IPv4Network(instance.subnet, strict=False)
    values = [instance.name, instance.protocol, instance.cipher,
              getattr(instance, "auth", ""), getattr(instance, "tls_version_min", ""),
              *(instance.dns_servers or [])]
    for v in values:
        if v is not None and any(ord(c) < 32 or ord(c) == 127 or c == '"' for c in str(v)):
            raise ValueError(f"Invalid character in OpenVPN setting {v!r}")

# Paths
OPENVPN_BASE_DIR = Path("/etc/openvpn/server")
OPENVPN_CLIENT_DIR = Path("/etc/openvpn/client")
EASYRSA_SOURCE = Path("/usr/share/easy-rsa")


class OpenVPNService:
    """Service class for OpenVPN operations."""
    
    # Firewall chain names
    OVPN_INPUT_CHAIN = "MOD_OVPN_INPUT"
    OVPN_FORWARD_CHAIN = "MOD_OVPN_FORWARD"
    OVPN_NAT_CHAIN = "MOD_OVPN_NAT"
    
    # =========================================================================
    # PKI MANAGEMENT
    # =========================================================================
    
    @staticmethod
    def get_instance_dir(instance_id: str) -> Path:
        """Get the directory for an instance (the id is checked: it is a path)."""
        return OPENVPN_BASE_DIR / check_instance_id(instance_id)
    
    @staticmethod
    def get_easyrsa_dir(instance_id: str) -> Path:
        """Get the easy-rsa directory for an instance."""
        return OpenVPNService.get_instance_dir(instance_id) / "easy-rsa"
    
    @staticmethod
    def get_ccd_dir(instance_id: str) -> Path:
        """Get the CCD directory for an instance."""
        return OpenVPNService.get_instance_dir(instance_id) / "ccd"
    
    @staticmethod
    def init_pki(instance_id: str) -> bool:
        """Initialize PKI for a new instance."""
        instance_dir = OpenVPNService.get_instance_dir(instance_id)
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        ccd_dir = OpenVPNService.get_ccd_dir(instance_id)
        
        try:
            # Create directories
            instance_dir.mkdir(parents=True, exist_ok=True)
            ccd_dir.mkdir(parents=True, exist_ok=True)
            
            # Copy easy-rsa
            if easyrsa_dir.exists():
                shutil.rmtree(easyrsa_dir)
            shutil.copytree(EASYRSA_SOURCE, easyrsa_dir)
            
            # Initialize PKI
            subprocess.run(
                ["./easyrsa", "init-pki"],
                cwd=easyrsa_dir,
                check=True,
                capture_output=True, timeout=120
            )
            
            logger.info(f"PKI initialized for instance {instance_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to init PKI for {instance_id}: {e}")
            return False
    
    @staticmethod
    def build_ca(instance_id: str, cn: str = "MADMIN OpenVPN CA", days: int = 3650) -> Dict:
        """Build Certificate Authority."""
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        
        try:
            # Set environment for non-interactive
            env = {
                "EASYRSA_BATCH": "1",
                "EASYRSA_REQ_CN": cn,
                "EASYRSA_CA_EXPIRE": str(days),
            }
            
            subprocess.run(
                ["./easyrsa", "--batch", f"--days={days}", "build-ca", "nopass"],
                cwd=easyrsa_dir,
                env={**subprocess.os.environ, **env},
                check=True,
                capture_output=True, timeout=120
            )
            
            # Read CA cert
            ca_cert_path = easyrsa_dir / "pki" / "ca.crt"
            expiry = OpenVPNService._parse_cert_expiry(ca_cert_path)
            
            logger.info(f"CA built for instance {instance_id}")
            return {
                "success": True,
                "ca_cert": ca_cert_path.read_text(),
                "expiry": expiry
            }
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to build CA: {e.stderr.decode()}")
            return {"success": False, "error": str(e)}
        except subprocess.TimeoutExpired as e:
            logger.error(f"Command timed out after {e.timeout}s: {e.cmd}")
            return {"success": False, "error": f"timeout after {e.timeout}s"}
    
    @staticmethod
    def generate_server_cert(instance_id: str, days: int = 3650) -> Dict:
        """Generate server certificate."""
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        server_name = f"server_{instance_id}"
        
        try:
            # Generate server keypair and cert
            subprocess.run(
                ["./easyrsa", "--batch", f"--days={days}", 
                 "build-server-full", server_name, "nopass"],
                cwd=easyrsa_dir,
                check=True,
                capture_output=True, timeout=120
            )
            
            # Read cert and key
            cert_path = easyrsa_dir / "pki" / "issued" / f"{server_name}.crt"
            key_path = easyrsa_dir / "pki" / "private" / f"{server_name}.key"
            
            # Copy to instance directory
            instance_dir = OpenVPNService.get_instance_dir(instance_id)
            shutil.copy(cert_path, instance_dir / "server.crt")
            shutil.copy(key_path, instance_dir / "server.key")
            shutil.copy(easyrsa_dir / "pki" / "ca.crt", instance_dir / "ca.crt")
            
            # Generate DH params (or use ECDH)
            # For modern setup, use ecdh-curve instead
            
            # Generate tls-crypt-v2 key
            tls_key_path = instance_dir / "tls-crypt-v2.key"
            subprocess.run(
                ["openvpn", "--genkey", "tls-crypt-v2-server", str(tls_key_path)],
                check=True,
                capture_output=True, timeout=30
            )
            
            expiry = OpenVPNService._parse_cert_expiry(cert_path)
            
            logger.info(f"Server certificate generated for {instance_id}")
            return {
                "success": True,
                "expiry": expiry
            }
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            logger.error(f"Failed to generate server cert: {e}")
            return {"success": False, "error": str(e)}
    
    @staticmethod
    def generate_client_cert(instance_id: str, client_name: str, days: int = 3650) -> Dict:
        """Generate client certificate."""
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        
        try:
            subprocess.run(
                ["./easyrsa", "--batch", f"--days={days}",
                 "build-client-full", client_name, "nopass"],
                cwd=easyrsa_dir,
                check=True,
                capture_output=True, timeout=120
            )
            
            cert_path = easyrsa_dir / "pki" / "issued" / f"{client_name}.crt"
            key_path = easyrsa_dir / "pki" / "private" / f"{client_name}.key"
            
            expiry = OpenVPNService._parse_cert_expiry(cert_path)
            fingerprint = OpenVPNService._get_cert_fingerprint(cert_path)
            
            logger.info(f"Client certificate generated: {client_name}")
            return {
                "success": True,
                "cert": cert_path.read_text(),
                "key": key_path.read_text(),
                "expiry": expiry,
                "fingerprint": fingerprint
            }
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            logger.error(f"Failed to generate client cert: {e}")
            return {"success": False, "error": str(e)}
    
    @staticmethod
    def revoke_client_cert(instance_id: str, client_name: str) -> bool:
        """Revoke a client certificate and regenerate CRL."""
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        
        try:
            # Revoke certificate
            subprocess.run(
                ["./easyrsa", "--batch", "revoke", client_name],
                cwd=easyrsa_dir,
                check=True,
                capture_output=True, timeout=120
            )
            
            # Regenerate CRL (the router then disconnects the client through madmind)
            OpenVPNService.regenerate_crl(instance_id)
            
            # Remove cert files
            for ext in [".crt", ".key", ".req"]:
                cert_file = easyrsa_dir / "pki" / "issued" / f"{client_name}{ext}"
                if cert_file.exists():
                    cert_file.unlink()
                key_file = easyrsa_dir / "pki" / "private" / f"{client_name}{ext}"
                if key_file.exists():
                    key_file.unlink()
            
            logger.info(f"Client certificate revoked: {client_name}")
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            logger.error(f"Failed to revoke cert: {e}")
            return False
    
    # CRL validity window. easy-rsa default is 180 days; the server config uses
    # `crl-verify`, so an expired CRL makes OpenVPN reject every TLS handshake
    # ("CRL has expired") — the daemon stays up but no client can connect. We
    # mint long-lived CRLs and refresh them well before expiry (see
    # renew_crl_if_needed + the background loop in the on_startup hook).
    CRL_VALIDITY_DAYS = 3650
    CRL_RENEW_THRESHOLD_DAYS = 30

    @staticmethod
    def regenerate_crl(instance_id: str) -> bool:
        """Regenerate Certificate Revocation List with a long validity window."""
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        instance_dir = OpenVPNService.get_instance_dir(instance_id)

        try:
            env = {
                **subprocess.os.environ,
                "EASYRSA_CRL_DAYS": str(OpenVPNService.CRL_VALIDITY_DAYS),
            }
            subprocess.run(
                ["./easyrsa", "gen-crl"],
                cwd=easyrsa_dir,
                env=env,
                check=True,
                capture_output=True, timeout=120
            )

            # Copy CRL to instance directory
            crl_src = easyrsa_dir / "pki" / "crl.pem"
            crl_dst = instance_dir / "crl.pem"
            shutil.copy(crl_src, crl_dst)
            crl_dst.chmod(0o644)

            logger.info(f"CRL regenerated for {instance_id}")
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            logger.error(f"Failed to regenerate CRL: {e}")
            return False

    @staticmethod
    def get_crl_days_remaining(instance_id: str) -> Optional[int]:
        """Days until the instance CRL nextUpdate. None if no CRL / parse error."""
        crl_path = OpenVPNService.get_instance_dir(instance_id) / "crl.pem"
        if not crl_path.exists():
            return None
        try:
            result = subprocess.run(
                ["openssl", "crl", "-nextupdate", "-noout", "-in", str(crl_path)],
                capture_output=True,
                text=True, timeout=30
            )
            # Output: nextUpdate=Jan  7 12:00:00 2036 GMT
            match = re.search(r'nextUpdate=(.+)', result.stdout)
            if not match:
                return None
            next_update = as_utc(datetime.strptime(match.group(1).strip(), "%b %d %H:%M:%S %Y %Z"))
            return (next_update - utcnow()).days
        except Exception as e:
            logger.error(f"Failed to parse CRL nextUpdate for {instance_id}: {e}")
            return None

    @staticmethod
    def renew_crl_if_needed(instance_id: str, threshold_days: int = None) -> bool:
        """Regenerate the CRL if missing or close to expiry.

        Returns True if the CRL was regenerated. OpenVPN reloads the
        `crl-verify` file when it changes (at the next TLS handshake): no
        restart.
        """
        if threshold_days is None:
            threshold_days = OpenVPNService.CRL_RENEW_THRESHOLD_DAYS

        days = OpenVPNService.get_crl_days_remaining(instance_id)
        if days is not None and days > threshold_days:
            return False

        logger.info(
            f"CRL for {instance_id} needs renewal "
            f"(days remaining: {days}, threshold: {threshold_days})"
        )
        return OpenVPNService.regenerate_crl(instance_id)

    @staticmethod
    def renew_server_cert(instance_id: str, days: int = 3650) -> Dict:
        """Renew server certificate."""
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        server_name = f"server_{instance_id}"
        
        try:
            # Revoke old cert
            subprocess.run(
                ["./easyrsa", "--batch", "revoke", server_name],
                cwd=easyrsa_dir,
                capture_output=True, timeout=120
            )
            
            # Remove old files
            for subdir in ["issued", "private", "reqs"]:
                for ext in [".crt", ".key", ".req"]:
                    old_file = easyrsa_dir / "pki" / subdir / f"{server_name}{ext}"
                    if old_file.exists():
                        old_file.unlink()
            
            # Generate new certificate
            return OpenVPNService.generate_server_cert(instance_id, days)
        except Exception as e:
            logger.error(f"Failed to renew server cert: {e}")
            return {"success": False, "error": str(e)}
    
    @staticmethod
    def renew_client_cert(instance_id: str, client_name: str, days: int = 3650) -> Dict:
        """Renew client certificate (revoke old + generate new)."""
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance_id)
        
        try:
            # Revoke old cert
            subprocess.run(
                ["./easyrsa", "--batch", "revoke", client_name],
                cwd=easyrsa_dir,
                capture_output=True, timeout=120
            )
            
            # Remove old files
            for subdir in ["issued", "private", "reqs"]:
                for ext in [".crt", ".key", ".req"]:
                    old_file = easyrsa_dir / "pki" / subdir / f"{client_name}{ext}"
                    if old_file.exists():
                        old_file.unlink()
            
            # Regenerate CRL
            OpenVPNService.regenerate_crl(instance_id)
            
            # Generate new certificate
            return OpenVPNService.generate_client_cert(instance_id, client_name, days)
        except Exception as e:
            logger.error(f"Failed to renew client cert: {e}")
            return {"success": False, "error": str(e)}
    
    @staticmethod
    def _parse_cert_expiry(cert_path: Path) -> Optional[datetime]:
        """Parse certificate expiry date."""
        try:
            result = subprocess.run(
                ["openssl", "x509", "-enddate", "-noout", "-in", str(cert_path)],
                capture_output=True,
                text=True, timeout=30
            )
            # Output: notAfter=Jan  7 12:00:00 2036 GMT
            match = re.search(r'notAfter=(.+)', result.stdout)
            if match:
                date_str = match.group(1).strip()
                return as_utc(datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z"))
        except Exception as e:
            logger.error(f"Failed to parse cert expiry: {e}")
        return None
    
    @staticmethod
    def _get_cert_fingerprint(cert_path: Path) -> Optional[str]:
        """Get SHA256 fingerprint of certificate."""
        try:
            result = subprocess.run(
                ["openssl", "x509", "-fingerprint", "-sha256", "-noout", "-in", str(cert_path)],
                capture_output=True,
                text=True, timeout=30
            )
            match = re.search(r'sha256 Fingerprint=(.+)', result.stdout, re.IGNORECASE)
            if match:
                return match.group(1).strip()
        except Exception as e:
            logger.error(f"Failed to get fingerprint: {e}")
        return None
    
    @staticmethod
    def get_cert_days_remaining(expiry: datetime) -> int:
        """Calculate days remaining until expiry."""
        if not expiry:
            return -1
        delta = expiry - utcnow()
        return max(0, delta.days)
    
    # =========================================================================
    # CLIENT PROFILE (the server configuration and its CCD files are
    # written by madmind from sync.server_spec since 2.22.0)
    # =========================================================================

    @staticmethod
    def generate_client_config(instance: OvpnInstance, client: OvpnClient, endpoint: str) -> str:
        """Generate unified client .ovpn configuration."""
        # The profile runs on whoever imports it: a directive smuggled in here
        # (script-security + up) executes on their machine
        _check_directive_values(instance)
        check_client_name(client.name)
        check_endpoint(endpoint)
        instance_dir = OpenVPNService.get_instance_dir(instance.id)
        easyrsa_dir = OpenVPNService.get_easyrsa_dir(instance.id)
        
        # Read certificates and keys
        ca_cert = (instance_dir / "ca.crt").read_text()
        client_cert_path = easyrsa_dir / "pki" / "issued" / f"{client.name}.crt"
        client_key_path = easyrsa_dir / "pki" / "private" / f"{client.name}.key"
        
        # Extract only the certificate part (between BEGIN and END)
        client_cert_full = client_cert_path.read_text()
        cert_match = re.search(r'(-----BEGIN CERTIFICATE-----.*-----END CERTIFICATE-----)', 
                               client_cert_full, re.DOTALL)
        client_cert = cert_match.group(1) if cert_match else client_cert_full
        
        client_key = client_key_path.read_text()
        
        config_lines = [
            "# OpenVPN Client Config",
            f"# Instance: {instance.name}",
            f"# Client: {client.name}",
            f"# Generated: {utcnow().isoformat()}",
            "",
            "client",
            "dev tun",
            f"proto {instance.protocol}",
            f"remote {endpoint} {instance.port}",
            "resolv-retry infinite",
            "nobind",
            "",
            "persist-key",
            "persist-tun",
            "",
            "remote-cert-tls server",
            f"cipher {instance.cipher}",
            f"auth {instance.auth}",
            "auth-nocache",
            f"tls-version-min {instance.tls_version_min}",
            "",
            "verb 3",
            "",
        ]
        
        # Add inline certificates
        config_lines.extend([
            "<ca>",
            ca_cert.strip(),
            "</ca>",
            "",
            "<cert>",
            client_cert.strip(),
            "</cert>",
            "",
            "<key>",
            client_key.strip(),
            "</key>",
            "",
        ])
        
        # Add tls-crypt-v2 client key
        tls_server_key = instance_dir / "tls-crypt-v2.key"
        if tls_server_key.exists():
            # Generate per-client tls-crypt-v2 key
            # Use temp file for output to avoid issues with /dev/stdout
            import tempfile
            import os
            
            with tempfile.NamedTemporaryFile(mode='w+', delete=False) as tmp:
                tmp_path = tmp.name
            
            try:
                result = subprocess.run(
                    ["openvpn", "--tls-crypt-v2", str(tls_server_key),
                     "--genkey", "tls-crypt-v2-client", tmp_path],
                    capture_output=True,
                    text=True, timeout=30
                )
                
                if result.returncode == 0:
                    # Read generated key
                    with open(tmp_path, 'r') as f:
                        key_content = f.read()
                        
                    config_lines.extend([
                        "<tls-crypt-v2>",
                        key_content.strip(),
                        "</tls-crypt-v2>",
                    ])
                else:
                    raise RuntimeError(f"OpenVPN key gen failed (code {result.returncode}). Stdout: {result.stdout}, Stderr: {result.stderr}")

            except Exception as e:
                logger.error(f"Could not generate tls-crypt-v2 client key. Command output: {e.stderr if hasattr(e, 'stderr') else str(e)}")
                # This is critical for connection, so we shouldn't fail silently
                # If we return partial config, connection will fail with "TLS Error: could not determine wrapping"
                raise RuntimeError(f"Failed to generate tls-crypt-v2 key: {e}")
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
        
        return "\n".join(config_lines)
    
    # =========================================================================
    # CLIENT MODE — the imported .ovpn (written and run by madmind from
    # sync.client_spec since 2.22.0)
    # =========================================================================

    @staticmethod
    def parse_imported_ovpn(text: str) -> dict:
        """Parse a .ovpn client config. Returns dict + warnings list.

        Supports inline certificate blocks (<ca>, <cert>, <key>,
        <tls-crypt>, <tls-crypt-v2>, <tls-auth>).
        """
        result: dict = {
            "remote_host": None,
            "remote_port": 1194,
            "proto": "udp",
            "dev": "tun",
            "auth_user_pass_required": False,
            "ca": None,
            "cert": None,
            "key": None,
            "tls_crypt": None,
            "tls_crypt_v2": None,
            "tls_auth": None,
            "tls_auth_direction": None,
            "warnings": [],
        }

        # Extract inline blocks
        inline_re = re.compile(
            r'<(ca|cert|key|tls-crypt|tls-crypt-v2|tls-auth)>\s*(.*?)\s*</\1>',
            re.DOTALL | re.IGNORECASE,
        )
        for m in inline_re.finditer(text):
            tag = m.group(1).lower().replace("-", "_")
            content = m.group(2).strip()
            result[tag] = content

        stripped = inline_re.sub("", text)

        for line in stripped.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            parts = line.split()
            d = parts[0].lower()

            if d == "remote" and len(parts) >= 2 and result["remote_host"] is None:
                result["remote_host"] = parts[1]
                if len(parts) >= 3:
                    try:
                        result["remote_port"] = int(parts[2])
                    except ValueError:
                        pass
            elif d == "proto" and len(parts) >= 2:
                proto = parts[1].lower()
                # normalise tcp4/tcp6 → tcp, udp4/udp6 → udp
                result["proto"] = proto.rstrip("46")
            elif d == "dev" and len(parts) >= 2:
                result["dev"] = parts[1]
            elif d == "auth-user-pass":
                result["auth_user_pass_required"] = True
            elif d == "key-direction" and len(parts) >= 2:
                result["tls_auth_direction"] = parts[1]
            elif d == "tls-auth" and len(parts) >= 3:
                result["tls_auth_direction"] = parts[2]

        # Warnings
        if not result["remote_host"]:
            result["warnings"].append("'remote' directive not found")
        if not result["ca"]:
            result["warnings"].append("CA certificate missing (inline <ca> block required)")
        if not result["cert"]:
            result["warnings"].append("Client certificate missing (inline <cert> block required)")
        if not result["key"]:
            result["warnings"].append("Client key missing (inline <key> block required)")
        if not (result["tls_crypt"] or result["tls_crypt_v2"] or result["tls_auth"]):
            result["warnings"].append("No TLS auth/crypt key found (connection less secure)")
        if result["auth_user_pass_required"]:
            result["warnings"].append("Server requires username/password authentication")

        return result

    @staticmethod
    def parse_connected_since(conn_info: Dict) -> Optional[datetime]:
        """Connect time of a connected client (sync.connected_clients), or None.

        Prefers the epoch field, which only status-version 2+ provides. The
        human-readable fallback differs across versions — v1 emits ctime
        ("Thu Aug  3 09:00:00 2026"), v2 an ISO-like form — and assuming a
        single format silently blanked the column for every v1 status file.
        """
        epoch = conn_info.get('connected_since_epoch')
        if epoch:
            return datetime.fromtimestamp(epoch, timezone.utc)

        raw = (conn_info.get('connected_since') or "").strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%a %b %d %H:%M:%S %Y"):
            try:
                # OpenVPN prints local time
                return datetime.strptime(raw, fmt).astimezone(timezone.utc)
            except ValueError:
                continue
        return None

    
    # =========================================================================
    # IP ALLOCATION
    # =========================================================================
    
    @staticmethod
    async def allocate_client_ip(session: AsyncSession, instance: OvpnInstance) -> str:
        """Allocate next available IP for client."""
        network = IPv4Network(instance.subnet, strict=False)
        
        # Get all allocated IPs
        result = await session.execute(
            select(OvpnClient.allocated_ip).where(
                OvpnClient.instance_id == instance.id
            )
        )
        used_ips = {row[0].split('/')[0] for row in result.all()}
        
        # Server uses .1
        used_ips.add(str(network.network_address + 1))
        
        # Find first available
        for i, ip in enumerate(network.hosts()):
            if i == 0:  # Skip .1 (server)
                continue
            if str(ip) not in used_ips:
                return f"{ip}/32"
        
        raise ValueError("No available IPs in subnet")
    
    # =========================================================================
    # FIREWALL: built from the database by hooks/firewall_ir.py (no firewall
    # code runs here since 2.11.0); the names of its chains
    # =========================================================================
    
    @staticmethod
    def _get_default_interface() -> str:
        """Detect the default network interface."""
        return get_default_interface() or "eth0"

    @staticmethod
    def _get_group_chain_name(chain_id: str, group_name: str) -> str:
        """Group chain name — OVPN_GRP_{inst_6}_{group_6}_{hash_4}, 27 chars.

        The hash is what keeps two groups sharing their first characters apart:
        plain truncation put them in the same chain, and applying one flushed
        the other's rules.
        """
        return naming.hashed_chain_name("OVPN_GRP_", chain_id, group_name)


# Module instance
openvpn_service = OpenVPNService()

