# MADMIN (Modular Admin System)

<p align="center">
  <img src="docs/banner.png" alt="MADMIN Banner" width="100%">
</p>

> **MADMIN** turns an Ubuntu 26.04 server into a gateway managed from the browser: firewall, NAT, VPN, DNS, DHCP and reverse proxy, with users, permissions, backups and signed updates.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![OS](https://img.shields.io/badge/ubuntu-26.04-E95420)
![Backend](https://img.shields.io/badge/backend-Python%203.14%20%2B%20FastAPI-blue)
![Daemon](https://img.shields.io/badge/privileged%20daemon-Rust-orange)
![Firewall](https://img.shields.io/badge/firewall-nftables-green)

This is **MADMIN 2** (2.x). What changed in each version: [CHANGELOG.md](CHANGELOG.md).
MADMIN 1.x runs on Ubuntu 24.04 and is not updated in place: see [Coming from 1.x](#coming-from-1x).

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [After the installation](#after-the-installation)
- [Operations](#operations)
- [Updates and releases](#updates-and-releases)
- [MADMIN Manager](#madmin-manager)
- [Modules](#modules)
- [Permissions](#permissions)
- [API](#api)
- [Development](#development)
- [Documentation](#documentation)

---

## Features

**Firewall**
- Policies per interface pair, port forwards, outbound NAT and IP pools; address objects (networks, FQDN, countries) and groups.
- One nftables table (`table inet madmin`), loaded in a single transaction. Changes made from outside are detected and repaired.
- **Commit-confirm**: a change that can affect access to the machine goes back by itself after 120 seconds without a confirmation.
- Numbered configuration versions with diff and restore.
- Session list, closing of the sessions a rule no longer allows, packet simulator, shadowed-rule detection, packet capture.
- Fast path (nftables flowtable) for established connections.

**Services, as [modules](#modules)**
- WireGuard, OpenVPN, IPsec, DNS, DHCP, reverse proxy.

**System**
- Network interfaces (Netplan), scheduled jobs, dashboard with CPU, RAM, disk, traffic and firewall activity.
- Logs: events, traffic, blocked packets, audit and system log; forwarding to an external syslog.
- Configuration backup, manual or scheduled, encrypted with a passphrase, local or on SFTP/FTPS.

**Security**
- The web backend has no privileges; only `madmind` changes the system (see [Architecture](#architecture)).
- 2FA (TOTP) with backup codes, granular permissions, login limits per address and per account.
- VPN keys, PSKs and the OpenVPN PKI are sealed in the database with a key only `madmind` has.
- Updates are installed only from signed releases.

**Limits to know**
- **IPv6 is not supported**: it is blocked, both towards the machine and through it.
- One MADMIN per machine, without high availability. A firewall of another program on the same machine (for example Docker's) also filters the traffic.

---

## Architecture

```
browser ──HTTPS :7443──> nginx ──unix socket──> madmin ──typed API, unix socket──> madmind ──> nftables, WireGuard,
                                                  │                                             strongSwan, OpenVPN,
                                              PostgreSQL                                        BIND, Kea, nginx, netplan
```

| Process | Language | Runs as | Role |
|---|---|---|---|
| `madmin` | Python, FastAPI | user `madmin`, no capabilities | UI and API, database, users and permissions, agent of the manager |
| `madmind` | Rust | root, systemd sandbox, no network port | The only one that changes the system. Checks every value it receives again and keeps the last applied state |
| `madmin-prepare` | Python | root, before every start | User, directories, nginx's way to the backend, ARP settings |
| `madmin-firewall-boot` | shell, madmind | root, before the network | Loads the last confirmed ruleset, or one that drops all inbound and forwarded traffic |

The backend asks for a desired state ("these WireGuard interfaces", "this ruleset"); `madmind` writes
the files, has the service validate them and puts the previous ones back if they are refused. It
applies the last state again when it starts, so services come back after a reboot.

The frontend is plain JavaScript (ES modules) with Tabler, ApexCharts and SortableJS stored in the
repository: no build step and no CDN.

Design details, subsystem by subsystem: [docs/madmin2/architecture.md](docs/madmin2/architecture.md).

```
backend/     FastAPI application: core/ (subsystems) and modules/ (WireGuard, DNS, ...)
frontend/    single page application, served by nginx
madmind/     privileged daemon (Rust): madmind, madmind-api (typed API), madmind-nft (nft compiler)
scripts/     installer, updater, rescue, release signing, systemd units
tests/       unit, frontend and e2e tests, run in GitHub Actions
docs/        manual, procedures, architecture
```

---

## Installation

**Requirements**: a clean Ubuntu 26.04 machine, root access, internet connectivity. The installer
compiles `madmind`, so the first installation takes some minutes more than a package install.

```bash
git clone -b feat/madmin-2 https://github.com/EdoardoFiore/madmin.git
cd madmin
sudo bash scripts/setup-madmin.sh -u <username> -p '<password>'
```

Keep the password in single quotes, so the shell does not expand `!`, `$` or `*`. To keep it out of
the process list, use the environment instead of `-p`:
`sudo MADMIN_ADMIN_PASSWORD='<password>' bash scripts/setup-madmin.sh -u <username>`.

| Field | Rule |
|---|---|
| Username | 3-50 characters: letters, digits, `.`, `_`, `-`. Default `admin` |
| Password | At least 12 characters, with an uppercase letter, a digit and one of `!@#$%^&*()-_=+[]{}\|;:,.<>?`. No default |

Credentials are checked before anything is installed.

### Options

| Option | Effect |
|---|---|
| `-f`, `--force-password-change` | The administrator must change the password at the first login |
| `-l`, `--provision-lan [ifaces]` | Managed LAN: DHCP and outbound NAT on the first interface of the list (`eth1,eth2`), all of them read-only in the panel. The address is **not** set by MADMIN: it must be assigned from outside. Without a list, `eth1` or `ens19`. Skipped with a warning if an interface is missing |
| `-w`, `--protect-wan` | The WAN (the interface of the default route) becomes read-only in the panel. It cannot be turned off from the UI or the API |
| `--manager-token-file <file>` | Enrolls the instance in a MADMIN Manager with a token |
| `--manager-url <url>` `[--manager-ca-sha256 <fp>]` | Asks a manager for enrollment; an operator approves it there |
| `--manager-restore latest\|<id>` | With a token: restores a backup kept by the manager |
| `--channel stable\|candidate` | Releases accepted from a repository. `candidate` only for test instances |

An automation that goes on after the install can wait until MADMIN has been up for 5 minutes without a
restart (update, reboot): until then `/api/health` answers `"status": "warmup"`, with HTTP 200.

```bash
until curl -sk https://<address>:7443/api/health | grep -q '"status":"healthy"'; do sleep 10; done
```

### Coming from 1.x

Replace the machine: export the configuration from 1.x, install MADMIN 2 on a clean Ubuntu 26.04,
restore the archive, then enroll the instance in the manager again if it had one.

---

## After the installation

The panel is at `https://<server>:7443`, with a self-signed certificate.

> **SSH moves to port 22123 and new connections are refused.** Port 22 stays free for a port forward
> to an internal server, and the default firewall opens only the panel on the WAN. The session you
> install from stays open: **open port 22123 before closing it**, or the server can be reached only
> from its console.

From the panel: *Firewall → Advanced → Filter → INPUT*, `ACCEPT tcp 22123`, limited to your
administration network, then confirm the change in the banner. From a script:
[docs/ssh-access-api.md](docs/ssh-access-api.md). On a cloud VM, open the port in the provider's
firewall too. If the port could not be changed, the installer's summary says which one SSH uses.

Checklist:

- [ ] SSH reachable on 22123 from the administration network only
- [ ] 2FA enabled for every administrator
- [ ] Backup scheduled to a remote server, with a passphrase kept outside the machine
- [ ] Trusted certificate uploaded in Settings
- [ ] Panel port limited to the addresses that need it

The default firewall lets the LANs out to the internet with NAT, blocks traffic between LANs and
drops everything else.

---

## Operations

| Path | Content |
|---|---|
| `/opt/madmin/current` | Running release (link to `releases/<id>`) |
| `/opt/madmin/etc/madmin.env` | Settings |
| `/opt/madmin/data`, `backups`, `uploads` | The only directories the backend can write |
| `/opt/madmin/cron-scripts` | Scripts that scheduled jobs may run: added over SSH, never by MADMIN |
| `/var/lib/madmind` | Last applied state, boot copy of the firewall, key of the secrets |

```bash
systemctl status madmin madmind        # state
systemctl restart madmin               # restart (madmind restarts with it)
journalctl -u madmin -u madmind -f     # logs
nft list table inet madmin             # loaded firewall
```

Settings in `madmin.env` that may need a change (then restart `madmin`):

| Variable | Default | Meaning |
|---|---|---|
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `720` | Length of a session |
| `FIREWALL_CONFIRM_TIMEOUT` | `120` | Seconds to confirm a firewall change (10-3600) |
| `CONFIG_VERSIONS_KEEP` | `100` | Configuration versions kept (10-1000) |
| `FIREWALL_FLOWTABLE` | `true` | Fast path for established connections |
| `DEBUG` | `false` | Turns on Swagger at `/api/docs`; keep it off in production |

> Do not change `SECRET_KEY`: it signs the sessions and encrypts 2FA secrets and the SMTP and backup
> passwords, which would no longer be readable.

Locked out, failed update, service that does not start: [docs/recovery-and-diagnosis.md](docs/recovery-and-diagnosis.md).
To remove MADMIN: `sudo bash scripts/uninstall-madmin.sh` (deletes the database too, unless `--keep-db`).

---

## Updates and releases

An installed instance is updated with a **signed release**, never by running the installer again.

- With a manager, or a release repository: from *Settings → Manager → Aggiornamenti*. Security
  releases install by themselves at night.
- Without: upload the `.release` file on the same page, or as root
  `python3 /opt/madmin/updater/madmin-update install <file.release>`.

The updater checks signature and content, takes a snapshot of the database and settings, switches
release and waits for MADMIN to be healthy. Otherwise it goes back to the previous release.

- Publish a release, step by step: [docs/publishing-a-release.md](docs/publishing-a-release.md)
- Formats, keys and checks: [docs/RELEASING.md](docs/RELEASING.md)
- Try an update on a test VM first: [docs/test-update.md](docs/test-update.md)

---

## MADMIN Manager

An instance can work alone or be linked to a MADMIN Manager, which collects its state, keeps its
backups and distributes releases. The instance always starts the connection. The customer decides:

- **what the manager sees**: managed, or presence only;
- **support access** to the panel or over SSH: only with a consent that expires, unless it is set as always allowed;
- **restores**: only from the instance, never from the manager.

From a root shell, `status`, `enroll`, `unenroll`, `backups`, `restore`, `ssh-refresh`:

```bash
cd /opt/madmin/current/backend && sudo ../venv/bin/python -m core.manager status
```

Support over SSH needs the manager's SSH CA, which only root can install:
[docs/manager-ssh-support.md](docs/manager-ssh-support.md).

---

## Modules

Modules ship with MADMIN and are turned on from the *Modules* page. Turning one off exports a backup
of the configuration, then deletes the module's data.

| Module | What it does | Permissions |
|---|---|---|
| [WireGuard](backend/modules/wireguard/README.md) | Servers and imported client profiles, site to site, QR codes, firewall per group | `wireguard.view` `.manage` `.clients` `.groups` |
| [OpenVPN](backend/modules/openvpn/README.md) | As WireGuard, with its own PKI and certificate renewal | `openvpn.view` `.manage` `.clients` `.groups` |
| [IPsec](backend/modules/strongswan/README.md) | Site to site with strongSwan, IKEv1/IKEv2, optional post-quantum exchange (ML-KEM), firewall per Child SA | `ipsec.view` `.manage` |
| [DNS](backend/modules/dns/README.md) | BIND9: master, forward, stub and reverse zones, listening on chosen interfaces | `dns.view` `.manage` `.zones` `.records` |
| [DHCP](backend/modules/dhcp/README.md) | Kea DHCPv4: subnets, reservations, options, leases | `dhcp.view` `.manage` `.reservations` |
| Reverse proxy | Separate nginx instance, Let's Encrypt, access lists, logs per host | `reverseproxy.view` `.manage` `.access_lists` `.certs` `.logs` |

A client's remote LANs open traffic in the firewall, so adding a client with them needs
`<vpn>.manage`, not just `<vpn>.clients`.

### Writing a module

```
backend/modules/<id>/
├── manifest.json        metadata, permissions, menu, packages, firewall chains, hooks
├── models.py            SQLModel tables
├── router.py            API, mounted on /api/modules/<id>/
├── service.py           logic
├── sync.py              builds the desired state from the database and sends it to madmind
├── migrations/          tables, on activation: async def upgrade(session)
├── upgrades/            later schema changes: NNNN_<name>.py, async def upgrade(conn)
├── hooks/               post_install, on_startup, on_disable, post_restore, firewall_ir, service_ports, ...
└── static/views/main.js export async function render(container, params)
```

- A module never runs a privileged command, writes a system file or calls the firewall: it goes
  through `madmind` and returns its rules from `hooks/firewall_ir.py`.
- Every endpoint declares its permission: `Depends(require_permission("<id>.<action>"))`.
- Ports the service listens on go in `service_ports` (fixed) or `service_ports_hook` (chosen at
  runtime), so that a port forward cannot take them over.
- The interface runs under a strict Content-Security-Policy: no inline scripts or handlers.

---

## Permissions

```
users.view  users.manage  permissions.manage      firewall.view  firewall.manage
network.view  network.manage                      settings.view  settings.manage
smtp.view  smtp.manage                            backup.view  backup.manage  backup.restore
modules.view  modules.manage                      services.manage  cron.view  logs.view
```

- `<area>.manage` includes `<area>.view`. A superuser has every permission.
- `permissions.manage` works only together with `users.manage`.
- Nobody can grant a permission they do not have, or act on a user with more permissions than theirs.
  Only a superuser creates superusers.

**Equivalent to full control of the machine**, to be given accordingly:

- `backup.restore`: an archive holds users, password hashes and VPN keys. It covers restore, download
  of the archives, remote destination and passphrase.
- Scheduled jobs run as root: only a superuser can create them, and only from scripts already in
  `/opt/madmin/cron-scripts`. `cron.view` just reads them.

---

## API

Everything the interface does goes through `/api`, with `Authorization: Bearer <token>`.

`POST /api/auth/token` (form: `username`, `password`) returns a session, or a temporary token with
the step still missing in `token_type`:

| `token_type` | Next call |
|---|---|
| `bearer` | None: this is the session |
| `2fa_required` | `POST /api/auth/token/2fa`, body `{"code": "..."}` (TOTP or backup code) |
| `2fa_setup_required` | `POST /api/auth/me/2fa/setup`, then `POST /api/auth/token/2fa-setup` |
| `password_change_required` | `POST /api/auth/token/password-change` |

| Prefix | Area |
|---|---|
| `/api/auth` | Login, users, permissions, 2FA |
| `/api/firewall`, `/api/config/versions` | Rules, objects, NAT, sessions, capture; versions |
| `/api/network`, `/api/services`, `/api/cron`, `/api/system` | Machine |
| `/api/logs` | Audit, `events`, `blocked`, `traffic` |
| `/api/settings`, `/api/backup`, `/api/files` | Settings, backups, uploads |
| `/api/manager`, `/api/provisioning` | Manager, managed LAN |
| `/api/modules`, `/api/modules/<id>/...` | Module lifecycle, API of each module |
| `/api/health` | 200, or 503 without the database; no login. `status` is `warmup` for the first 5 minutes after a start, then `healthy` |

The full list is in Swagger, at `/api/docs` with `DEBUG=true`. Remember that firewall changes made
through the API must be confirmed too: `POST /api/firewall/commit/confirm`.

---

## Development

The backend starts without `madmind` when `MOCK_IPTABLES=true`: calls to it are answered by a mock.

```bash
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt -c requirements.lock "qrcode>=7.3" "pillow>=9.0"   # the last two: VPN modules
cp .env.example .env      # set DATABASE_URL, SECRET_KEY, DEBUG=true, MOCK_IPTABLES=true
createdb madmin
uvicorn main:app --reload --port 8000
```

This serves the API (`http://localhost:8000/api/docs`). The interface needs nginx for its files under
`/static`: to work on it, use an installed test VM.

- `madmind`: `cargo test` and `cargo clippy --all-targets -- -D warnings` in `madmind/`, on Ubuntu 26.04.
- Tests run in GitHub Actions: [tests/README.md](tests/README.md). What they cannot cover is checked
  by hand on test VMs: [docs/README.md](docs/README.md).
- A change to an existing table needs a schema step in `backend/core/migrations/` or in the module's `upgrades/`.
- Every pushed block of work bumps `MADMIN_VERSION` in `backend/config.py`, adds an entry to
  [CHANGELOG.md](CHANGELOG.md) and gets a tag.
- Translations are in `frontend/assets/locales/` (`en`, `it`). A new language needs a file there and
  its code in `_supportedLangs` of `frontend/assets/js/i18n.js`.

---

## Documentation

Everything is listed in [docs/README.md](docs/README.md).

| For | Document |
|---|---|
| Users of the panel | [User manual](docs/user-manual.md) |
| Who runs an instance | [Recovery and diagnosis](docs/recovery-and-diagnosis.md), [SSH through the API](docs/ssh-access-api.md), [VPN notes](docs/vpn-operational-notes.md), [overlapping remote LANs](docs/vpn-overlapping-lans.md) |
| Who tests | [Reboot](docs/test-reboot.md), [update](docs/test-update.md), [VPN between two VMs](docs/test-vpn-two-vms.md) |
| Who releases | [Publishing a release](docs/publishing-a-release.md), [reference](docs/RELEASING.md) |
| Who develops | [Architecture](docs/madmin2/architecture.md) |

## License

[Apache License 2.0](LICENSE), the modules and `madmind` included. Third-party software in
`frontend/assets/vendor/` keeps its own license: see [NOTICE](NOTICE).
