"""TLS certificates of the proxy hosts close to their end (core.events, daily)."""
from sqlalchemy import select


async def run(session) -> list:
    from modules.reverseproxy import sync
    from modules.reverseproxy.models import RevproxyCertificate

    await sync.refresh_expiry(session)      # certbot renews them on its own
    rows = (await session.execute(select(RevproxyCertificate))).scalars().all()
    return [{"object": c.domain, "what": f"certificate {c.domain}", "expires_at": c.expires_at,
             "auto_renew": c.auto_renew} for c in rows if c.expires_at]
