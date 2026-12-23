"""
The PKI of OpenVPN server instances, kept by madmind (MADMIN 2.27.0).

madmind makes the CA, the server and client certificates, the CRL and the
tls-crypt-v2 server key (`pki_*`); the rows keep the certificates and the
CRL as PEM and every key only sealed (core.vault): the CA key as
`ovpn_ca_key`, which madmind never returns open. A client's profile is
composed by madmind (`ovpn_profile`), the only place a key leaves open, and
only the client's own. No easy-rsa, no openssl, no key file written here.

Instances made before 2.27.0 are taken over from their easy-rsa files once
(`migrate_from_files`): those on disk, which madmind reads and seals, or those
of the archive being restored. The folders on disk are removed later
(`cleanup_files`).
"""
import json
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
        "auth_user_pass": getattr(instance, "auth_mode", "cert") != "cert",
        "static_challenge": bool(getattr(instance, "require_totp", False)),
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


def _revoked_from_index(index: Optional[str]) -> list[dict]:
    """Revoked serials of easy-rsa's index.txt (`R` lines)."""
    out = []
    for line in (index or "").splitlines():
        f = line.split("\t")
        if len(f) >= 4 and f[0] == "R":
            try:
                at = datetime.strptime(f[2].split(",")[0], "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
            except ValueError:
                at = utcnow()
            out.append({"serial": f[3].upper(), "revoked_at": int(at.timestamp())})
    return out


async def _from_archive(files_dir: str, instance_id: str) -> Optional[dict]:
    """An instance's easy-rsa files in an unpacked archive, as `ovpn_legacy`
    returns those on disk: the keys sealed. None when the archive has none."""
    base = Path(files_dir) / "etc" / "openvpn" / "server" / instance_id
    pki_dir = base / "easy-rsa" / "pki"
    if not pki_dir.is_dir():
        return None

    def read(path: Path) -> Optional[str]:
        # a link would read a file of this machine, not of the archive
        return path.read_text(errors="replace") if path.is_file() and not path.is_symlink() else None

    async def sealed(kind: str, path: Path) -> Optional[str]:
        text = read(path)
        return await vault.seal(kind, text.strip()) if text else None

    server = f"server_{instance_id}"
    clients = []
    for crt in sorted((pki_dir / "issued").glob("*.crt")):
        if crt.stem == server:
            continue
        try:
            cert = read(crt)
            key = await sealed("ovpn_client_key", pki_dir / "private" / f"{crt.stem}.key")
        except vault.VaultError as e:
            if not e.refused:
                raise
            logger.error(f"OpenVPN {instance_id}/{crt.stem}: key not taken over: {e}")
            continue
        if cert and key:
            clients.append({"name": crt.stem, "cert": cert, "key": key})
    return {
        "ca": read(pki_dir / "ca.crt"),
        "cert": read(pki_dir / "issued" / f"{server}.crt"),
        "index": read(pki_dir / "index.txt"),
        "ca_key": await sealed("ovpn_ca_key", pki_dir / "private" / "ca.key"),
        "key": await sealed("ovpn_server_key", pki_dir / "private" / f"{server}.key"),
        "tls_crypt_v2": await sealed("ovpn_tls_server", base / "tls-crypt-v2.key"),
        "clients": clients,
    }


async def migrate_from_files(session: AsyncSession, files_dir: Optional[str] = None) -> int:
    """Server instances without a PKI in the database take it from their
    easy-rsa files, and their clients too: those of the archive being restored
    (`files_dir`), or those on disk, read by madmind, which returns the keys
    sealed. Returns the instances taken over; commits."""
    from .models import OvpnClient, OvpnInstance
    from .service import check_instance_id

    done = 0
    rows = (await session.execute(select(OvpnInstance).where(OvpnInstance.direction == "server"))).scalars().all()
    for inst in rows:
        if inst.ca_key:
            continue
        on_disk = False
        try:
            iid = check_instance_id(inst.id)
            old = await _from_archive(files_dir, iid) if files_dir else None
            if old is None:
                old = await _call("ovpn_legacy", {"id": iid, "action": "read"})
                on_disk = True
            missing = [k for k in ("ca", "cert", "ca_key", "key", "tls_crypt_v2") if not old.get(k)]
            if missing:
                raise ValueError(f"missing {', '.join(missing)}")
            ca_cert, server_cert = _first_cert(old["ca"]), _first_cert(old["cert"])
            revoked = _revoked_from_index(old.get("index"))
            crl = await _call("pki_crl", {"ca_cert": ca_cert, "ca_key": old["ca_key"], "revoked": revoked,
                                          "days": CRL_VALIDITY_DAYS, "number": 1})
            server_serial, server_expiry, _ = _cert_info(server_cert)
            ca_expiry = _cert_info(ca_cert)[1]
        except (OSError, ValueError, vault.VaultError, PkiError) as e:
            # left without PKI: sync leaves it out, the error says why
            logger.error(f"OpenVPN {inst.id}: PKI not taken over from easy-rsa: {e}")
            continue
        inst.ca_cert, inst.ca_key, inst.ca_cert_expiry = ca_cert, old["ca_key"], ca_expiry
        inst.server_cert, inst.server_key = server_cert, old["key"]
        inst.server_serial, inst.server_cert_expiry = server_serial, server_expiry
        inst.tls_server_key, inst.revoked_serials = old["tls_crypt_v2"], revoked
        inst.crl, inst.crl_next_update, inst.crl_number = crl["crl"], _ts(crl["next_update"]), 1
        clients = (await session.execute(select(OvpnClient).where(OvpnClient.instance_id == inst.id))).scalars().all()
        found = {c["name"]: c for c in old["clients"]}
        for c in clients:
            f = found.get(c.name)
            if c.revoked or f is None:
                continue
            try:
                cert = _first_cert(f["cert"])
                c.cert_serial, c.cert_expiry, c.cert_fingerprint = _cert_info(cert)
                c.cert, c.key = cert, f["key"]
            except ValueError as e:
                logger.error(f"OpenVPN {iid}/{c.name}: certificate not taken over: {e}")
        await session.commit()
        if on_disk:
            _note_taken(iid)
        done += 1
        logger.info(f"OpenVPN {iid}: PKI taken over from easy-rsa ({len(clients)} client(s))")
    return done


# The folders on disk are not read any more once taken over. They stay for a
# while: a rollback to a version before 2.27.0 needs them.
KEEP_FILES_DAYS = 30


def _taken_file() -> Path:
    from config import get_settings
    return Path(get_settings().data_dir) / "openvpn" / "easyrsa.json"


def _taken() -> dict[str, float]:
    try:
        data = json.loads(_taken_file().read_text())
        return {str(k): float(v) for k, v in data.items()}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def _write_taken(data: dict[str, float]) -> None:
    path = _taken_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    except OSError as e:
        logger.warning(f"{path}: {e}")


def _note_taken(instance_id: str) -> None:
    _write_taken({**_taken(), instance_id: utcnow().timestamp()})


async def drop_files(instance_id: str, purge: bool = False) -> bool:
    """Remove an instance's easy-rsa folder, or (`purge`) the whole directory
    of one that was deleted. True when there was one."""
    return bool((await _call("ovpn_legacy", {"id": instance_id, "action": "purge" if purge else "remove"}))["removed"])


async def cleanup_files(session: AsyncSession) -> int:
    """The easy-rsa folders whose PKI is in the database go: at once when an
    earlier release took them over, after KEEP_FILES_DAYS otherwise."""
    from .models import OvpnInstance

    taken, removed = _taken(), 0
    rows = (await session.execute(select(OvpnInstance).where(OvpnInstance.direction == "server"))).scalars().all()
    for inst in rows:
        if not has_pki(inst) or utcnow().timestamp() - taken.get(inst.id, 0) < KEEP_FILES_DAYS * 86400:
            continue
        try:
            if await drop_files(inst.id):
                removed += 1
                logger.info(f"OpenVPN {inst.id}: old easy-rsa folder removed")
        except PkiError as e:
            logger.warning(f"OpenVPN {inst.id}: old easy-rsa folder not removed: {e}")
            continue
        if taken.pop(inst.id, None) is not None:
            _write_taken(taken)
    return removed
