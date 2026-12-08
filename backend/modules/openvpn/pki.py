"""
The PKI of OpenVPN server instances, kept by madmind (MADMIN 2.27.0).

madmind makes the CA, the server and client certificates, the CRL and the
tls-crypt-v2 server key (`pki_*`); the rows keep the certificates and the
CRL as PEM and every key only sealed (core.vault): the CA key as
`ovpn_ca_key`, which madmind never returns open. A client's profile is
composed by madmind (`ovpn_profile`), the only place a key leaves open, and
only the client's own. No easy-rsa, no openssl, no key file written here.

Instances made before 2.27.0 are taken over from their easy-rsa files once
(`migrate_from_files`); the files stay on disk for a rollback.
"""
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core import vault
from core.timeutil import utcnow

logger = logging.getLogger(__name__)

# Long-lived CRLs, renewed well before nextUpdate: the server uses
# `crl-verify`, and an expired CRL refuses every client
CRL_VALIDITY_DAYS = 3650
CRL_RENEW_THRESHOLD_DAYS = 30


class PkiError(Exception):
    """madmind did not make the certificate, key or CRL."""


def _ts(seconds) -> Optional[datetime]:
    return datetime.fromtimestamp(int(seconds), tz=timezone.utc) if seconds else None


async def _call(method: str, params: Optional[dict] = None) -> dict:
    try:
        return await vault._call(method, params)
    except vault.VaultError as e:
        raise PkiError(str(e)) from e


def has_pki(instance) -> bool:
    return bool(instance.ca_cert and instance.ca_key and instance.server_cert and instance.server_key
                and instance.tls_server_key and instance.crl)


async def regenerate_crl(instance) -> None:
    """A new CRL of the instance's revoked serials (number raised)."""
    number = int(instance.crl_number or 0) + 1
    reply = await _call("pki_crl", {"ca_cert": instance.ca_cert, "ca_key": instance.ca_key,
                                    "revoked": list(instance.revoked_serials or []),
                                    "days": CRL_VALIDITY_DAYS, "number": number})
    instance.crl = reply["crl"]
    instance.crl_next_update = _ts(reply["next_update"])
    instance.crl_number = number


async def create(instance, ca_name: str, days: int) -> None:
    """CA, server certificate, tls-crypt-v2 key and an empty CRL for a new
    server instance (fields set on the row, not committed)."""
    ca = await _call("pki_create_ca", {"cn": ca_name[:64], "days": days})
    instance.ca_cert, instance.ca_key = ca["cert"], ca["key"]
    instance.ca_cert_expiry = _ts(ca["not_after"])
    await renew_server(instance, days, revoke_old=False)
    instance.tls_server_key = (await _call("pki_tls_server"))["sealed"]
    instance.revoked_serials = []
    await regenerate_crl(instance)


async def renew_server(instance, days: int, revoke_old: bool = True) -> None:
    """A new server certificate; the old one revoked (CRL renewed)."""
    reply = await _call("pki_issue", {"ca_cert": instance.ca_cert, "ca_key": instance.ca_key,
                                      "cn": f"server_{instance.id}", "days": days, "usage": "server"})
    old = instance.server_serial
    instance.server_cert, instance.server_key = reply["cert"], reply["key"]
    instance.server_serial = reply["serial"]
    instance.server_cert_expiry = _ts(reply["not_after"])
    if revoke_old and old:
        await revoke(instance, old)


async def issue_client(instance, client, days: int) -> None:
    """A new certificate and key for a client (fields set, not committed)."""
    reply = await _call("pki_issue", {"ca_cert": instance.ca_cert, "ca_key": instance.ca_key,
                                      "cn": client.name, "days": days, "usage": "client"})
    client.cert, client.key = reply["cert"], reply["key"]
    client.cert_serial = reply["serial"]
    client.cert_expiry = _ts(reply["not_after"])
    client.cert_fingerprint = reply["fingerprint"]


async def revoke(instance, serial: Optional[str]) -> None:
    """Put a serial in the instance's CRL (a new list is made)."""
    if not serial:
        return
    listed = list(instance.revoked_serials or [])
    if not any(r.get("serial") == serial for r in listed):
        listed.append({"serial": serial, "revoked_at": int(utcnow().timestamp())})
    instance.revoked_serials = listed
    await regenerate_crl(instance)


async def revoke_client(instance, client) -> None:
    """The client's certificate revoked and its key dropped."""
    await revoke(instance, client.cert_serial)
    client.key = None


def crl_days_remaining(instance) -> Optional[int]:
    if not instance.crl_next_update:
        return None
    return (instance.crl_next_update - utcnow()).days


async def renew_crl_if_needed(instance, threshold_days: int = CRL_RENEW_THRESHOLD_DAYS) -> bool:
    """A new CRL when the current one is missing or close to its nextUpdate."""
    if not instance.ca_key:
        return False
    days = crl_days_remaining(instance)
    if days is not None and days > threshold_days and instance.crl:
        return False
    await regenerate_crl(instance)
    return True


async def client_profile(instance, client, endpoint: str) -> str:
    """The client's .ovpn, composed by madmind."""
    if not (client.cert and client.key and has_pki(instance)):
        raise PkiError("certificato del client non disponibile: rigenerarlo")
    reply = await _call("ovpn_profile", {
        "name": client.name, "proto": instance.protocol, "remote": endpoint, "port": int(instance.port),
        "cipher": instance.cipher, "auth": instance.auth, "tls_version_min": instance.tls_version_min,
        "ca": instance.ca_cert, "cert": client.cert, "key": client.key, "tls_crypt_v2": instance.tls_server_key,
    })
    return reply["config"]


# --- Instances from before 2.27.0 (easy-rsa) -----------------------------------------

def _cert_info(pem: str) -> tuple[str, Optional[datetime], str]:
    """(serial hex, notAfter, SHA-256 fingerprint) of a public certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(pem.encode())
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    return (format(cert.serial_number, "X"), cert.not_valid_after_utc,
            ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)))


def _first_cert(text: str) -> str:
    """The PEM block of an easy-rsa .crt (which starts with a text dump)."""
    start = text.find("-----BEGIN CERTIFICATE-----")
    end = text.find("-----END CERTIFICATE-----")
    if start < 0 or end < 0:
        raise ValueError("no certificate")
    return text[start:end + len("-----END CERTIFICATE-----")] + "\n"


def _revoked_from_index(index: Path) -> list[dict]:
    """Revoked serials of easy-rsa's index.txt (`R` lines)."""
    out = []
    if not index.is_file():
        return out
    for line in index.read_text(errors="replace").splitlines():
        f = line.split("\t")
        if len(f) >= 4 and f[0] == "R":
            try:
                at = datetime.strptime(f[2].split(",")[0], "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
            except ValueError:
                at = utcnow()
            out.append({"serial": f[3].upper(), "revoked_at": int(at.timestamp())})
    return out


async def migrate_from_files(session: AsyncSession) -> int:
    """Server instances without a PKI in the database take it from their
    easy-rsa files (keys sealed by madmind on the way in); their clients too.
    The files stay for a rollback. Returns the instances taken over; commits."""
    from .models import OvpnClient, OvpnInstance
    from .service import OPENVPN_BASE_DIR

    done = 0
    rows = (await session.execute(select(OvpnInstance).where(OvpnInstance.direction == "server"))).scalars().all()
    for inst in rows:
        if inst.ca_key:
            continue
        base = OPENVPN_BASE_DIR / inst.id
        pki_dir = base / "easy-rsa" / "pki"
        try:
            server_name = f"server_{inst.id}"
            ca_cert = _first_cert((pki_dir / "ca.crt").read_text())
            server_cert = _first_cert((pki_dir / "issued" / f"{server_name}.crt").read_text())
            ca_key = await vault.seal("ovpn_ca_key", (pki_dir / "private" / "ca.key").read_text().strip())
            server_key = await vault.seal("ovpn_server_key",
                                          (pki_dir / "private" / f"{server_name}.key").read_text().strip())
            tls_key = await vault.seal("ovpn_tls_server", (base / "tls-crypt-v2.key").read_text().strip())
            revoked = _revoked_from_index(pki_dir / "index.txt")
            crl = await _call("pki_crl", {"ca_cert": ca_cert, "ca_key": ca_key, "revoked": revoked,
                                          "days": CRL_VALIDITY_DAYS, "number": 1})
            server_serial, server_expiry, _ = _cert_info(server_cert)
            ca_expiry = _cert_info(ca_cert)[1]
        except (OSError, ValueError, vault.VaultError, PkiError) as e:
            # left without PKI: sync leaves it out, the error says why
            logger.error(f"OpenVPN {inst.id}: PKI not taken over from easy-rsa: {e}")
            continue
        inst.ca_cert, inst.ca_key, inst.ca_cert_expiry = ca_cert, ca_key, ca_expiry
        inst.server_cert, inst.server_key = server_cert, server_key
        inst.server_serial, inst.server_cert_expiry = server_serial, server_expiry
        inst.tls_server_key, inst.revoked_serials = tls_key, revoked
        inst.crl, inst.crl_next_update, inst.crl_number = crl["crl"], _ts(crl["next_update"]), 1
        clients = (await session.execute(select(OvpnClient).where(OvpnClient.instance_id == inst.id))).scalars().all()
        for c in clients:
            crt, key = pki_dir / "issued" / f"{c.name}.crt", pki_dir / "private" / f"{c.name}.key"
            if c.revoked or not crt.is_file() or not key.is_file():
                continue
            try:
                c.cert = _first_cert(crt.read_text())
                c.key = await vault.seal("ovpn_client_key", key.read_text().strip())
                c.cert_serial, c.cert_expiry, c.cert_fingerprint = _cert_info(c.cert)
            except (OSError, ValueError, vault.VaultError) as e:
                logger.error(f"OpenVPN {inst.id}/{c.name}: certificate not taken over: {e}")
        await session.commit()
        done += 1
        logger.info(f"OpenVPN {inst.id}: PKI taken over from easy-rsa ({len(clients)} client(s))")
    return done
