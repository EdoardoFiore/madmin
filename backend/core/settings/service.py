"""
MADMIN Settings Service

The panel's own nginx: management port, public download port, certificate.
madmind writes its files and reloads it (`panel`); here the values are checked
and the configuration is read.
"""
import asyncio
import logging
import re
from datetime import timedelta
from typing import List, Optional
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.madmind.client import MadmindError, get_client
from .models import CertificateInfo, NetworkSettingsResponse
from core.timeutil import utcnow

logger = logging.getLogger(__name__)

NGINX_CONF_PATH = "/etc/nginx/sites-available/madmin.conf"
# nginx -t and a reload, in a unit of their own
PANEL_TIMEOUT = 100.0

# Porte fisse dei servizi dei moduli (DNS, reverse proxy HTTP, IPsec), non usabili
# come porta admin o download pubblico. 443 è escluso deliberatamente: è
# un'alternativa valida per il download pubblico. SSH, database e backend non
# sono qui: si leggono dalla configurazione reale (reserved_ports).
FIXED_RESERVED_PORTS = {53, 80, 500, 4500}


def reserved_ports(ssh_ports=(), extra_reserved_ports: set = None) -> set:
    """Ports neither the management port nor the public download may take:
    the fixed ones, the localhost services (backend, PostgreSQL from
    DATABASE_URL), the given SSH ports and the caller's extras (VPN instances)."""
    from core.firewall.protected_ports import localhost_ports
    ports = set(FIXED_RESERVED_PORTS)
    ports.update(p for _proto, p, _name in localhost_ports())
    ports.update(ssh_ports)
    ports.update(extra_reserved_ports or ())
    return ports


async def _panel(task: dict) -> bool:
    """One change of the panel's nginx; whether it changed anything."""
    return bool((await get_client().call("panel", task, timeout=PANEL_TIMEOUT) or {}).get("changed"))


def _public_der(key) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def check_certificate(crt: bytes, key: bytes, ca: Optional[bytes] = None) -> tuple:
    """(chain, key) in PEM: the certificate first, then its chain. ValueError
    when one cannot be read or the key is not the certificate's."""
    try:
        chain: List[x509.Certificate] = []
        for cert in x509.load_pem_x509_certificates(crt) + (x509.load_pem_x509_certificates(ca) if ca else []):
            if cert not in chain:
                chain.append(cert)
    except ValueError:
        raise ValueError("Il certificato non è un file PEM valido")
    try:
        private = serialization.load_pem_private_key(key, password=None)
    except TypeError:
        raise ValueError("La chiave privata è protetta da password: caricarla senza")
    except Exception:
        raise ValueError("La chiave privata non è un file PEM valido")
    if _public_der(private.public_key()) != _public_der(chain[0].public_key()):
        raise ValueError("Il certificato non corrisponde alla chiave privata")
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in chain), _key_pem(private)


def _key_pem(private) -> str:
    return private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()


def self_signed() -> tuple:
    """A new certificate for madmin.local (10 years) and its key, PEM."""
    from cryptography.x509.oid import NameOID
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MADMIN"),
                      x509.NameAttribute(NameOID.COMMON_NAME, "madmin.local")])
    now = utcnow()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("madmin.local")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(private, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), _key_pem(private)


class NetworkService:
    """Service for managing network configuration (Nginx & SSL)."""

    async def get_network_settings(self) -> NetworkSettingsResponse:
        """Get current network configuration."""
        port = await self._get_current_port()
        ssl_enabled = await self._is_ssl_enabled()
        cert_info = await self._get_certificate_info()
        
        return NetworkSettingsResponse(
            management_port=port,
            ssl_enabled=ssl_enabled,
            certificate=cert_info
        )

    def validate_new_port(self, new_port: int, extra_reserved_ports: set = None) -> None:
        """Raise ValueError when the port cannot be the management port.
        `extra_reserved_ports` comes from the router and includes the SSH ports."""
        if not 1 <= new_port <= 65535:
            raise ValueError("Invalid port (1-65535)")
        if new_port in reserved_ports(extra_reserved_ports=extra_reserved_ports):
            raise ValueError(f"Port {new_port} is already in use by another service")

    async def update_port(self, new_port: int, extra_reserved_ports: set = None) -> bool:
        """
        Move the panel to another port. MadmindError when nginx refuses it
        (the previous configuration is then back).
        """
        self.validate_new_port(new_port, extra_reserved_ports)
        await _panel({"change": "port", "port": new_port})
        return True

    def get_public_download_port(self, url: str) -> int:
        """
        Estrae la porta da un URL. Se non esplicita, restituisce 443 per https.
        """
        parsed = urlparse(url)
        if parsed.port:
            return parsed.port
        return 443 if parsed.scheme == 'https' else 80

    async def update_public_download_block(
        self,
        url: Optional[str],
        extra_reserved_ports: set = None
    ) -> None:
        """
        Crea, aggiorna o rimuove il blocco nginx per il download pubblico dei moduli.
        extra_reserved_ports: porte aggiuntive in uso (istanze VPN, etc.) passate dal router.
        """
        if not url or not url.strip():
            await _panel({"change": "public", "port": None})
            return

        # --- Valida porta ---
        port = self.get_public_download_port(url)

        if not (1 <= port <= 65535):
            raise ValueError("Invalid port (1-65535)")

        from core.system.ssh import ssh_ports
        if port in reserved_ports(await ssh_ports(), extra_reserved_ports):
            raise ValueError(f"Port {port} is already in use by another service")

        admin_port = await self._get_current_port()
        if port == admin_port:
            raise ValueError(f"Port {port} is already used by the administration panel")

        try:
            await _panel({"change": "public", "port": port})
        except MadmindError as e:
            logger.error(f"Public download port {port}: {e}")
            raise RuntimeError(f"Porta per i download pubblici non applicata: {e.message}")

    async def setup(self) -> None:
        """At startup: the certificate in madmind's directory (before 2.34.0
        it was under the data directory). Changes nothing once done."""
        try:
            if await _panel({"change": "setup"}):
                logger.info("The panel's certificate is now kept by madmind")
        except MadmindError as e:
            logger.error(f"The panel's certificate stays where it is: {e}")

    async def renew_self_signed_cert(self) -> Optional[CertificateInfo]:
        """Replace the certificate with a new self-signed one."""
        certificate, key = await asyncio.to_thread(self_signed)
        await _panel({"change": "certificate", "certificate": certificate, "key": key})
        return await self._get_certificate_info()

    async def upload_custom_cert(self, crt_content: bytes, key_content: bytes,
                                 ca_content: Optional[bytes] = None) -> Optional[CertificateInfo]:
        """A certificate (with its chain, if given) and its key. ValueError
        when they cannot be read or do not belong together."""
        certificate, key = check_certificate(crt_content, key_content, ca_content)
        await _panel({"change": "certificate", "certificate": certificate, "key": key})
        return await self._get_certificate_info()

    # --- Private Helpers ---

    async def _read_nginx_conf(self) -> str:
        try:
            with open(NGINX_CONF_PATH, "r") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    async def _get_current_port(self) -> int:
        content = await self._read_nginx_conf()
        match = re.search(r"listen\s+(\d+)", content)
        return int(match.group(1)) if match else 80

    async def _is_ssl_enabled(self) -> bool:
        content = await self._read_nginx_conf()
        return "ssl" in content and "listen" in content

    async def _get_certificate_info(self) -> Optional[CertificateInfo]:
        """The certificate nginx serves."""
        match = re.search(r"^\s*ssl_certificate\s+([^;]+);", await self._read_nginx_conf(), re.M)
        if not match:
            return None
        try:
            with open(match.group(1).strip(), "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
        except (OSError, ValueError) as e:
            logger.error(f"Certificate of the panel not readable: {e}")
            return None
        return CertificateInfo(
            issuer=cert.issuer.rfc4514_string(),
            subject=cert.subject.rfc4514_string(),
            valid_from=cert.not_valid_before_utc,
            valid_to=cert.not_valid_after_utc,
            days_remaining=(cert.not_valid_after_utc - utcnow()).days,
            is_self_signed=cert.issuer == cert.subject,
        )


network_service = NetworkService()
