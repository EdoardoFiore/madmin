"""
DNS Module - Service Layer

Settings, validation of zone names and records, the test query and the
statistics. The BIND9 configuration and named itself are madmind's
(sync.py, since 2.23.0): nothing here writes a file under /etc/bind or
runs systemctl.
"""
import logging
import re
import subprocess
from typing import Tuple

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.exc import IntegrityError
from sqlmodel import select, func

from core import validation

from .models import DnsSettings, DnsZone, DnsRecord

logger = logging.getLogger(__name__)

# Valid record types
VALID_RECORD_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "NS", "PTR"}

# Owner names: labels of letters, digits, '-' and '_' (SRV: _sip._tcp), an
# optional leading '*' wildcard label, optionally absolute
_RECORD_NAME_RE = re.compile(r'(\*|[A-Za-z0-9_][A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_][A-Za-z0-9_-]{0,62})*\.?')


class DnsService:
    """Service class for DNS operations."""

    # =========================================================
    #  SETTINGS
    # =========================================================

    async def get_or_create_settings(self, session: AsyncSession) -> DnsSettings:
        """Get global settings (create default row if none exists)."""
        result = await session.execute(select(DnsSettings).limit(1))
        settings = result.scalars().first()
        if not settings:
            try:
                settings = DnsSettings()
                session.add(settings)
                await session.commit()
                await session.refresh(settings)
            except IntegrityError:
                await session.rollback()
                result = await session.execute(select(DnsSettings).limit(1))
                settings = result.scalars().first()
        return settings

    async def update_settings(self, session: AsyncSession, data: dict, commit: bool = True) -> DnsSettings:
        """Update global DNS settings (commit=False: flushed only, the caller
        commits or rolls back)."""
        settings = await self.get_or_create_settings(session)
        for key, value in data.items():
            if hasattr(settings, key) and value is not None:
                setattr(settings, key, value)
        session.add(settings)
        if not commit:
            await session.flush()
            return settings
        await session.commit()
        await session.refresh(settings)
        return settings

    # =========================================================
    #  DNS QUERY TEST
    # =========================================================

    def test_query(self, domain: str, record_type: str = "A") -> dict:
        """
        Test a DNS query against the local server using dig.
        
        Returns dict with query result or error.
        """
        try:
            result = subprocess.run(
                ["dig", f"@127.0.0.1", domain, record_type, "+short", "+time=3", "+tries=1"],
                capture_output=True, text=True, timeout=10
            )
            
            output = result.stdout.strip()
            return {
                "success": result.returncode == 0 and bool(output),
                "query": f"{domain} {record_type}",
                "result": output if output else "Nessun risultato",
                "error": result.stderr.strip() if result.returncode != 0 else None,
            }
        except FileNotFoundError:
            return {"success": False, "query": f"{domain} {record_type}",
                    "result": "", "error": "dig non trovato. dnsutils è installato?"}
        except subprocess.TimeoutExpired:
            return {"success": False, "query": f"{domain} {record_type}",
                    "result": "", "error": "Query timeout"}
        except Exception as e:
            return {"success": False, "query": f"{domain} {record_type}",
                    "result": "", "error": str(e)}

    # =========================================================
    #  VALIDATION HELPERS
    # =========================================================

    @staticmethod
    def validate_zone_name(name: str) -> Tuple[bool, str]:
        """Validate a DNS zone name."""
        if not name or len(name) > 253:
            return False, "Nome zona non valido (1-253 caratteri)"
        
        # Must be a valid domain name (fullmatch: '$' let a trailing newline
        # through, straight into named.conf.local and the zone file path)
        label = r'[A-Za-z0-9_][A-Za-z0-9_-]{0,62}'
        pattern = rf'{label}(\.{label})*'
        if not re.fullmatch(pattern, name):
            return False, "Nome zona contiene caratteri non validi"

        return True, ""

    @staticmethod
    def validate_record(record_type: str, name: str, value: str) -> Tuple[bool, str]:
        """
        Validate a DNS record for the zone file. The value's grammar depends on
        the type: anything looser let a newline or quote add records (or a
        $INCLUDE) that named-checkzone then accepted as well-formed.
        """
        if record_type not in VALID_RECORD_TYPES:
            return False, f"Tipo record non valido. Validi: {', '.join(sorted(VALID_RECORD_TYPES))}"

        if not name:
            return False, "Il nome del record è obbligatorio"

        if not value:
            return False, "Il valore del record è obbligatorio"

        if name != "@" and not _RECORD_NAME_RE.fullmatch(name):
            return False, "Nome record non valido (es. www, @, *.app, _sip._tcp)"

        try:
            if record_type == "A":
                validation.ip_address(value, "valore", version=4)
            elif record_type == "AAAA":
                validation.ip_address(value, "valore", version=6)
            elif record_type == "TXT":
                validation.no_control_chars(value, "valore", 1000)
            else:  # CNAME, MX, NS, PTR, SRV: a target host name
                validation.hostname(value, "valore")
        except ValueError as e:
            return False, str(e)

        return True, ""

    # =========================================================
    #  STATISTICS
    # =========================================================

    async def get_statistics(self, session: AsyncSession) -> dict:
        """Get DNS module statistics."""
        zones_count = (await session.execute(
            select(func.count()).select_from(DnsZone)
        )).scalar() or 0
        
        records_count = (await session.execute(
            select(func.count()).select_from(DnsRecord)
        )).scalar() or 0
        
        return {
            "total_zones": zones_count,
            "total_records": records_count,
        }

# Singleton instance
dns_service = DnsService()
