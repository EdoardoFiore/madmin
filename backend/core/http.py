"""
MADMIN HTTP Helpers

Shared request-level utilities. Kept out of any one subsystem so that audit
logging and rate limiting agree on who the caller is.
"""
from starlette.requests import Request


def get_client_ip(request: Request) -> str:
    """
    Real client IP behind the Nginx reverse proxy.

    Nginx sets X-Real-IP (and X-Forwarded-For) on every proxied request; the
    peer of MADMIN's socket is nginx, not the caller. Without the header every
    request would look like it came from the same place, which turns per-IP
    rate limiting into a single shared bucket that any unauthenticated caller
    can fill to lock out the whole instance.

    The headers cannot be spoofed: Nginx overwrites X-Real-IP, and only nginx
    and root can reach the backend's socket (serve.py).

    Falls back to request.client.host for direct connections (development).
    """
    return (
        request.headers.get("x-real-ip")
        or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        or (request.client.host if request.client else "unknown")
    )
