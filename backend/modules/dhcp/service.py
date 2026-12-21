"""
DHCP Module - Service Layer

Settings, the checks of a subnet against its interface and the validation
helpers. The configuration of Kea is built in sync.py and applied by madmind:
the backend writes no DHCP file and runs no systemctl.
"""
import ipaddress
import logging
from typing import Dict, List

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from .models import DhcpSettings, MAC_RE

logger = logging.getLogger(__name__)


class DhcpService:
    """Service class for DHCP operations."""

    async def get_or_create_settings(self, session: AsyncSession) -> DhcpSettings:
        """Fetch the DHCP settings singleton, creating it on first access."""
        result = await session.execute(select(DhcpSettings).limit(1))
        settings = result.scalar_one_or_none()
        if settings is None:
            settings = DhcpSettings()
            session.add(settings)
            await session.commit()
            result = await session.execute(select(DhcpSettings).limit(1))
            settings = result.scalar_one()
        return settings

    @staticmethod
    def validate_subnet_interface_match(subnets: list, interfaces: List[Dict]) -> tuple:
        """
        Pre-flight check of a start: each subnet's network must contain an
        IPv4 address of its interface (Kea answers from it).
        Returns (is_valid, error_message).
        """
        iface_networks = {}
        for iface in interfaces:
            for addr_cidr in iface.get("addresses", []):
                try:
                    iface_net = ipaddress.IPv4Network(addr_cidr, strict=False)
                    iface_networks.setdefault(iface["name"], []).append(iface_net)
                except ValueError:
                    continue

        errors = []
        for subnet in subnets:
            if subnet.interface not in iface_networks:
                errors.append(
                    f"Subnet '{subnet.name}': interfaccia '{subnet.interface}' "
                    f"non trovata o senza indirizzo IPv4"
                )
                continue
            try:
                subnet_net = ipaddress.IPv4Network(subnet.network, strict=False)
            except ValueError:
                errors.append(f"Subnet '{subnet.name}': network '{subnet.network}' non valido")
                continue
            if not any(subnet_net.overlaps(n) for n in iface_networks[subnet.interface]):
                iface_ips = ", ".join(str(n) for n in iface_networks[subnet.interface])
                errors.append(
                    f"Subnet '{subnet.name}' ({subnet.network}) non corrisponde "
                    f"all'indirizzo di {subnet.interface} ({iface_ips}). "
                    f"La subnet deve contenere l'IP dell'interfaccia."
                )

        if errors:
            return False, " | ".join(errors)
        return True, "OK"

    # --- Validation Helpers ---

    def validate_ip_in_subnet(self, ip: str, network_cidr: str) -> bool:
        """Check if an IP address belongs to a subnet."""
        try:
            network = ipaddress.IPv4Network(network_cidr, strict=False)
            return ipaddress.IPv4Address(ip) in network
        except ValueError:
            return False

    def validate_mac_address(self, mac: str) -> bool:
        """Validate MAC address format (fullmatch: '$' let a trailing newline through)."""
        return bool(MAC_RE.fullmatch(mac or ""))

    def validate_ip_range(self, start: str, end: str, network_cidr: str) -> tuple:
        """
        Validate IP range is within subnet.
        Returns (is_valid, error_message).
        """
        try:
            network = ipaddress.IPv4Network(network_cidr, strict=False)
            start_ip = ipaddress.IPv4Address(start)
            end_ip = ipaddress.IPv4Address(end)

            if start_ip not in network:
                return False, f"Range start {start} not in subnet {network_cidr}"
            if end_ip not in network:
                return False, f"Range end {end} not in subnet {network_cidr}"
            if start_ip >= end_ip:
                return False, "Range start must be less than range end"

            return True, "Valid"
        except ValueError as e:
            return False, str(e)


# Singleton instance
dhcp_service = DhcpService()
