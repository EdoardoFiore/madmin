import asyncio
import subprocess
import logging
import time
import urllib.request
import re
from typing import Optional

logger = logging.getLogger(__name__)

# Cache the detected public IP: get_public_ip() blocks (4 services x 3 s) and is
# called from public, unauthenticated, unthrottled VPN download handlers in the
# single-worker backend. Without this a magic-link holder could stall the panel.
_PUBLIC_IP_TTL = 3600.0
_public_ip_cache = {"ip": None, "at": 0.0}


async def get_public_ip_cached() -> Optional[str]:
    """Async, cached public-IP lookup: never blocks the event loop and never
    hammers the external services. Safe to call from request handlers."""
    now = time.monotonic()
    cached = _public_ip_cache.get("ip")
    if cached and now - _public_ip_cache.get("at", 0.0) < _PUBLIC_IP_TTL:
        return cached
    ip = await asyncio.to_thread(get_public_ip)
    if ip:
        _public_ip_cache["ip"] = ip
        _public_ip_cache["at"] = now
    return ip

def get_public_ip() -> Optional[str]:
    """
    Get the server's public IP address.
    Tries multiple services for reliability.
    """
    services = [
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://ifconfig.me/ip",
        "https://ipecho.net/plain"
    ]
    
    for url in services:
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                ip = response.read().decode('utf-8').strip()
                # Basic validation
                if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
                    return ip
        except Exception as e:
            logger.debug(f"Failed to get IP from {url}: {e}")
            continue
            
    return None

def get_default_interface() -> Optional[str]:
    """
    Get the default network interface name.
    Parses 'ip route show default'.
    """
    try:
        result = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True, timeout=30
        )
        if result.returncode == 0 and result.stdout:
            # Output format: "default via 1.2.3.4 dev eth0 ..."
            parts = result.stdout.strip().split()
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
        return None
    except Exception as e:
        logger.error(f"Failed to get default interface: {e}")
        return None
