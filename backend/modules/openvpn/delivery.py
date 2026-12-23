"""
The link to download a client's profile: made here, sent by email or shown as
a QR code. The page it opens is in router.py (`/download/{token}`).
"""
import html
import secrets
from datetime import timedelta
from typing import Optional

from sqlalchemy import delete, select

from core.secrets import decrypt_setting
from core.timeutil import utcnow

from .models import OvpnClient, OvpnInstance, OvpnMagicToken

# How long a config-sharing link stays valid. The link is not single-use (the
# landing page is opened, then the .ovpn fetched, and a re-open must still
# work), so the window is the only thing limiting exposure of a client's
# credentials if the mail is forwarded or intercepted.
TTL_HOURS = 12
# Sent without anybody waiting for it, at any hour (access profiles)
AUTOMATIC_TTL_HOURS = 72
# After the first open (router.MAGIC_TOKEN_GRACE_MINUTES)
GRACE_MINUTES = 30


class NotConfigured(Exception):
    """No mail server or public address in the settings."""


class NotSent(Exception):
    """The mail server refused or did not answer."""


async def new_link(session, client: OvpnClient, public_url: str, hours: int = TTL_HOURS) -> str:
    """A new link; the earlier ones of this client stop working, or every
    re-send would leave another live token behind. Commits."""
    await session.execute(delete(OvpnMagicToken).where(
        (OvpnMagicToken.client_id == client.id)
        | (OvpnMagicToken.expires_at < utcnow())  # opportunistic purge
    ))
    token = secrets.token_urlsafe(32)
    session.add(OvpnMagicToken(token=token, client_id=client.id, expires_at=utcnow() + timedelta(hours=hours)))
    await session.commit()
    return f"{public_url.rstrip('/')}/api/modules/openvpn/download/{token}"


async def send_link(session, instance: OvpnInstance, client: OvpnClient, email: str, hours: int = TTL_HOURS) -> None:
    """Email a new link. NotConfigured or NotSent when it did not go."""
    from core.email import send_email
    from core.settings.models import SMTPSettings

    smtp = (await session.execute(select(SMTPSettings).where(SMTPSettings.id == 1))).scalar_one_or_none()
    if not smtp or not smtp.smtp_host:
        raise NotConfigured("SMTP non configurato. Configura prima le impostazioni email.")
    if not smtp.public_download_url:
        raise NotConfigured("URL pubblico non configurato nelle impostazioni SMTP.")
    download_url = await new_link(session, client, smtp.public_download_url, hours)
    expires = (utcnow() + timedelta(hours=hours)).strftime("%d/%m/%Y alle %H:%M UTC")
    result = await send_email(
        smtp_host=smtp.smtp_host, smtp_port=smtp.smtp_port, smtp_encryption=smtp.smtp_encryption,
        smtp_username=smtp.smtp_username, smtp_password=decrypt_setting(smtp.smtp_password),
        sender_email=smtp.sender_email, sender_name=smtp.sender_name, recipient_email=email,
        subject=f"VPN Config - {client.name}", body_html=_body(instance.name, client.name, download_url, expires))
    if not result.get("success"):
        raise NotSent(result.get("message", "Errore invio email"))


async def try_send(session, instance: OvpnInstance, client: OvpnClient, email: str, hours: int) -> Optional[str]:
    """send_link for a list of people: why it did not go, or None."""
    try:
        await send_link(session, instance, client, email, hours)
    except (NotConfigured, NotSent) as e:
        return str(e) or type(e).__name__
    return None


def _body(instance: str, client: str, download_url: str, expires: str) -> str:
    return f"""
    <html>
    <body style="font-family: Arial, sans-serif; padding: 20px; background-color: #f5f5f5;">
        <div style="max-width: 600px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px;">
            <h2 style="color: #ea580c;">🔐 Configurazione VPN OpenVPN</h2>
            <p>Ciao,</p>
            <p>Ecco il link per scaricare la tua configurazione VPN:</p>
            <p style="text-align: center; margin: 30px 0;">
                <a href="{download_url}"
                   style="background: #ea580c; color: white; padding: 12px 24px;
                          text-decoration: none; border-radius: 6px; font-weight: bold;">
                    📥 Scarica Configurazione
                </a>
            </p>
            <p><strong>Client:</strong> {html.escape(client)}</p>
            <p><strong>Istanza:</strong> {html.escape(instance)}</p>
            <hr style="border: none; border-top: 1px solid #e0e0e0; margin: 20px 0;">
            <p style="color: #666; font-size: 12px;">
                ⚠️ Questo link scade il <strong>{expires}</strong>, oppure {GRACE_MINUTES} minuti dopo la prima apertura.<br>
                Non condividerlo: chiunque lo apra può scaricare la tua configurazione VPN.
            </p>
        </div>
    </body>
    </html>
    """
