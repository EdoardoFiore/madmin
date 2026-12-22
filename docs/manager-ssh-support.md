# Manager SSH support: the SSH CA

MADMIN Manager operators log in over SSH with a certificate signed by the manager's SSH CA. For this
to work, the instance's `sshd` must trust that CA **and** there must be an open access, with the
customer's consent, for at most 24 hours.

Since 2.56.0 only root can install the CA. The panel cannot: a compromised backend therefore cannot
make `sshd` accept a CA chosen by someone else. As a consequence, in some cases a root command is
needed.

## When a command is needed

| Situation | What to do |
|---|---|
| Enrollment with a token (`enroll`, `--manager-token-file`) | Nothing: the CA is installed at once |
| Enrollment by request and approval (`register`, `--manager-url`) | `ssh-refresh`, after the approval |
| The CA was not installed during the enrollment | `ssh-refresh` |
| Manager PKI made again | New enrollment, see [below](#manager-pki-made-again) |
| Instance unlinked or revoked | Nothing: the CA is removed, see [below](#after-unlinking) |

Commands are run like this:

```bash
cd /opt/madmin/current/backend
sudo ../venv/bin/python -m core.manager ssh-refresh
```

When it fails, `ssh-refresh` prints `ERRORE: CA SSH del manager non installata` with the reason and
exits with code 1. Before 2.56.4 it always reported success: there, [check](#checking) by hand.

## Checking

```bash
ls -l /etc/ssh/madmin_manager_ca.pub /etc/ssh/sshd_config.d/20-madmin-manager.conf
ssh-keygen -lf /etc/ssh/madmin_manager_ca.pub          # fingerprint, to compare with the manager
sudo sshd -T | grep -iE 'trustedusercakeys|authorizedprincipalsfile'
cat /etc/ssh/madmin_principals/root                    # exists only while an access is open
```

Without the CA, opening the access from the manager fails with
`OpenSSH does not trust the manager's CA yet`.

## Manager PKI made again

The manager's SSH CA does not rotate by itself (`rotate-ca` is about the agents' CA): it changes only
when the manager's PKI is made again from scratch, and then every instance must be enrolled again.
`ssh-refresh` is not enough, because it installs again the CA received at enrollment. With a token
created on the manager:

```bash
sudo ../venv/bin/python -m core.manager enroll --token-file <file> --force
```

## After unlinking

When the instance leaves the manager (from the panel or with `unenroll`) or is revoked, the open
access is closed and the CA is removed from `sshd`. If the removal fails, the reason is in MADMIN's
log (`journalctl -u madmin | grep -i sshd`) and MADMIN tries again at the next start.

From 2.56.0 to 2.56.3, unlinking from the panel and revocation did **not** remove the CA. Nothing
needs to be done: after the update MADMIN removes it at the first start.
