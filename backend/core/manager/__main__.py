"""
Manager agent CLI (root only, run from the backend directory with the venv):

    python -m core.manager enroll --token-file FILE [--force]   (or MADMIN_MANAGER_TOKEN)
    python -m core.manager register --url https://manager:8443 [--ca-sha256 FP] [--force]
                                (or MADMIN_MANAGER_URL / MADMIN_MANAGER_CA_SHA256)
    python -m core.manager status
    python -m core.manager unenroll [--keep-repo] [--force] [--no-notify]
                                --keep-repo: keep the manager as the release repository
                                (security updates); refused with active licenses unless --force
    python -m core.manager repo-forget                   drop the release repository (kept by unenroll --keep-repo, or custom)
    python -m core.manager ssh-refresh                   make sshd trust the manager's SSH CA (after register, or if enroll could not)
    python -m core.manager backups                       this instance's backups on the manager
    python -m core.manager restore (--latest | --id ID) [--yes]   restore one, then MADMIN restarts

Started as root (the instance's identity is root's to give), it works as the
user MADMIN runs as, so what it writes in the data directory stays MADMIN's.
The running service notices an enroll/unenroll within 30 s: no restart.
"""
import argparse
import asyncio
import json
import logging
import os
import sys


SERVICE_USER = "madmin"


SSH_AUTHZ = "/opt/madmin/state/ssh_authz"


def _arm_ssh_authz() -> None:
    """Create the root-only one-time authorization madmind checks before it
    accepts ssh_trust. Root-owned 0600 in a directory the backend
    cannot write; madmind verifies owner/mode/freshness and consumes it."""
    try:
        os.makedirs(os.path.dirname(SSH_AUTHZ), mode=0o755, exist_ok=True)
        fd = os.open(SSH_AUTHZ, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, b"ssh-trust-authorized\n")
        os.close(fd)
        os.chmod(SSH_AUTHZ, 0o600)  # in case it pre-existed with another mode
    except OSError as e:
        sys.exit(f"Impossibile autorizzare la configurazione SSH: {e}")


def _become_madmin() -> None:
    """From root to the service's user, for good (a development machine
    without it stays root)."""
    import pwd
    try:
        user = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return
    os.umask(0o027)
    os.initgroups(SERVICE_USER, user.pw_gid)
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)
    os.environ["HOME"] = user.pw_dir


def _token(args) -> str:
    if args.token:
        return args.token.strip()
    token = os.environ.get("MADMIN_MANAGER_TOKEN", "").strip()
    if not token:
        sys.exit("Token mancante: --token-file FILE, --token o MADMIN_MANAGER_TOKEN")
    return token


async def _enroll(args) -> int:
    from .enroll import enroll
    from .identity import ManagerIdentityError
    try:
        identity = await enroll(_token(args), force=args.force)
    except ManagerIdentityError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"ERRORE: manager non raggiungibile o risposta non valida ({type(e).__name__}: {e})", file=sys.stderr)
        return 1
    print(f"Registrata sul manager {identity.manager_url} come {identity.instance_id}")
    return 0


async def _register(args) -> int:
    from .enroll import register
    from .identity import ManagerIdentityError
    url = args.url or os.environ.get("MADMIN_MANAGER_URL", "")
    fp = args.ca_sha256 or os.environ.get("MADMIN_MANAGER_CA_SHA256") or None
    if not url:
        sys.exit("URL manager mancante: --url o MADMIN_MANAGER_URL")
    try:
        p = await register(url, fp, force=args.force)
    except ManagerIdentityError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"ERRORE: manager non raggiungibile o risposta non valida ({type(e).__name__}: {e})", file=sys.stderr)
        return 1
    print(f"Richiesta di registrazione inviata a {p['manager_url']} (in attesa di approvazione)")
    print(f"  Richiesta:          {p['request_id']}")
    print(f"  Fingerprint chiave: {p['key_fingerprint']}")
    print(f"  Fingerprint CA manager: {p['ca_fingerprint']}")
    if not p["ca_pinned"]:
        print("  ATTENZIONE: CA del manager accettata al primo contatto (nessun --ca-sha256):")
        print("  confrontare il fingerprint CA con quello mostrato dal manager prima di approvare.")
    print("Il servizio MADMIN si collega da solo appena la richiesta viene approvata.")
    return 0


async def _status(args) -> int:
    from . import identity as ident
    try:
        identity = ident.load_identity()
    except ident.ManagerIdentityError as e:
        print(f"Identità non leggibile: {e}")
        return 1
    if identity is None:
        repo = ident.load_repo()
        if repo:
            print(f"Scollegata dal manager {repo['url']} (dal {repo['at']}): usato solo come repository delle release")
            return 0
        pending = ident.load_pending()
        if pending:
            print(f"Registrazione verso {pending.get('manager_url')}: {pending.get('status')}")
            print(f"Richiesta:          {pending.get('request_id')} ({pending.get('requested_at')})")
            print(f"Fingerprint chiave: {pending.get('key_fingerprint')}")
            print(f"Fingerprint CA manager: {pending.get('ca_fingerprint')}"
                  f"{'' if pending.get('ca_pinned') else ' (non verificato)'}")
            return 0
        print("Non registrata su un manager")
        custom = ident.load_custom_repo()
        if custom:
            print(f"Repository delle release: {custom['url']} (controllo {custom['check']}, "
                  f"impostato da {custom['by']} il {custom['at']})")
        return 1
    _, not_after = identity.cert_validity()
    print(f"Manager:      {identity.manager_url}")
    print(f"Instance ID:  {identity.instance_id}")
    print(f"Registrata:   {identity.enrolled_at}")
    print(f"Certificato:  valido fino a {not_after.isoformat()}")
    print(f"Revocata:     {'sì' if identity.revoked else 'no'}")
    raw = ident.read_file("status.json")
    if raw:
        s = json.loads(raw)
        print(f"Connessione:  {'connessa' if s.get('connected') else 'non connessa'} (agg. {s.get('at')})")
        if s.get("error"):
            print(f"Ultimo errore: {s['error']}")
    return 0


async def _unenroll(args) -> int:
    from .enroll import disconnect_keep_repo, unenroll
    from .identity import ManagerIdentityError
    try:
        if args.keep_repo:
            repo = await disconnect_keep_repo(force=args.force)
            print(f"Scollegata: il manager {repo.get('url')} resta solo il repository delle release")
            return 0
        await unenroll(notify=not args.no_notify, force=args.force)
    except ManagerIdentityError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"ERRORE: manager non raggiungibile o risposta non valida ({type(e).__name__}: {e})", file=sys.stderr)
        return 1
    print("Registrazione rimossa: istanza indipendente")
    return 0


async def _repo_forget(args) -> int:
    from . import identity as ident
    ident.remove_repo()
    print("Repository del manager rimosso: istanza indipendente")
    return 0


async def _ssh_refresh(args) -> int:
    """Re-pin the manager's SSH CA in sshd (audit lead 1): for an instance
    enrolled via register/approve, or enrolled before this change. Uses the
    root authorization armed above. The CA is the one received at enrollment:
    the manager only makes a new one with its whole PKI, which needs a new
    enrollment anyway."""
    from . import identity as ident, sshd
    try:
        identity = ident.load_identity()
    except ident.ManagerIdentityError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        return 1
    if identity is None or identity.revoked:
        print("ERRORE: istanza non iscritta a un manager", file=sys.stderr)
        return 1
    if not ident.read_file("ssh_ca.pub"):
        print("ERRORE: CA SSH del manager assente", file=sys.stderr)
        return 1
    try:
        await sshd.ensure_configured()
    except RuntimeError as e:
        print(f"ERRORE: CA SSH del manager non installata: {e}", file=sys.stderr)
        return 1
    print("CA SSH del manager installata in sshd")
    return 0


async def _backups(args) -> int:
    from .backups import remote_backups
    from .commands import CommandError
    try:
        rows = await remote_backups()
    except CommandError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        return 1
    if not rows:
        print("Nessun backup sul manager")
    for b in rows:
        print(f"{b['id']}  {b['created_at'][:19]}  {b['size'] or '':>10}  {b['label'] or b['origin']}")
    return 0


async def _restore(args) -> int:
    from .backups import remote_backups, restore
    from .commands import CommandError
    try:
        backup_id = args.id
        if args.latest:
            rows = await remote_backups()
            if not rows:
                print("Nessun backup sul manager", file=sys.stderr)
                return 1
            backup_id = rows[0]["id"]
            print(f"Backup più recente: {backup_id} del {rows[0]['created_at'][:19]}")
        if not args.yes:
            answer = input("La configurazione attuale viene sostituita e MADMIN si riavvia. Procedere? [s/N] ")
            if answer.strip().lower() not in ("s", "si", "sì", "y", "yes"):
                print("Annullato")
                return 1
        result = await restore(backup_id, "root-cli")
    except CommandError as e:
        print(f"ERRORE: {e}", file=sys.stderr)
        return 1
    for w in result.get("warnings") or []:
        print(f"Avviso: {w}")
    print("Configurazione ripristinata: MADMIN si riavvia")
    # import_config queued the restart (after 3 s): let it go before the loop ends
    await asyncio.sleep(5)
    return 0


def main() -> None:
    if os.geteuid() != 0:
        sys.exit("Da eseguire come root")
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="python -m core.manager")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("enroll")
    p.add_argument("--token-file")
    p.add_argument("--token", help="sconsigliato: resta visibile in ps e nella history")
    p.add_argument("--force", action="store_true", help="sostituisce una registrazione esistente")
    p = sub.add_parser("register")
    p.add_argument("--url", help="https://host:porta del manager (endpoint agent)")
    p.add_argument("--ca-sha256", help="fingerprint sha256 della CA del manager (consigliato)")
    p.add_argument("--force", action="store_true", help="sostituisce una registrazione esistente")
    sub.add_parser("status")
    p = sub.add_parser("unenroll")
    p.add_argument("--keep-repo", action="store_true",
                   help="tiene il manager come repository delle release (aggiornamenti di sicurezza)")
    p.add_argument("--force", action="store_true", help="anche con licenze attive (i moduli con licenza si fermano)")
    p.add_argument("--no-notify", action="store_true", help="non avvisare il manager")
    sub.add_parser("repo-forget")
    sub.add_parser("ssh-refresh")
    sub.add_parser("backups")
    p = sub.add_parser("restore")
    which = p.add_mutually_exclusive_group(required=True)
    which.add_argument("--latest", action="store_true", help="il backup più recente")
    which.add_argument("--id", help="id del backup (python -m core.manager backups)")
    p.add_argument("--yes", action="store_true", help="senza conferma")
    args = parser.parse_args()
    if getattr(args, "token_file", None):
        # Root's file: read before giving root up
        try:
            with open(args.token_file) as f:
                args.token = f.read().strip()
        except OSError as e:
            sys.exit(f"Token non leggibile: {e}")
    # Setting the SSH trust anchor is a root action: drop a one-time,
    # root-only authorization that madmind requires for ssh_trust, so
    # the running backend (uid madmin) cannot make sshd trust a CA of its own
    # choosing (audit lead 1). Written while still root, consumed within minutes.
    if args.cmd in ("enroll", "ssh-refresh"):
        _arm_ssh_authz()
    _become_madmin()

    handler = {"enroll": _enroll, "register": _register, "status": _status,
               "unenroll": _unenroll, "repo-forget": _repo_forget, "ssh-refresh": _ssh_refresh,
               "backups": _backups, "restore": _restore}[args.cmd]

    async def run() -> int:
        try:
            return await handler(args)
        finally:
            from core.database import engine
            await engine.dispose()

    sys.exit(asyncio.run(run()))


if __name__ == "__main__":
    main()
