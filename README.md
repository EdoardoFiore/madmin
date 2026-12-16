# MADMIN (Modular Admin System)

<p align="center">
  <img src="docs/banner.png" alt="MADMIN Banner" width="100%">
</p>

> **MADMIN** is a high-performance, modular administrative dashboard designed for Linux servers (Ubuntu 24.04). It provides a unified interface to manage system services, networks, VPN, firewall, and specialized components via a powerful plugin architecture.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Frontend](https://img.shields.io/badge/frontend-Vanilla%20JS%20%2B%20Tabler-orange)
![Database](https://img.shields.io/badge/database-PostgreSQL%2015%2B-green)
![Version](https://img.shields.io/badge/version-2.1.1-brightgreen)

---

## Table of Contents

- [Key Features](#key-features)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Configuration](#configuration)
- [Production Operations](#production-operations)
- [Releases](#releases)
- [Security Hardening (Post-Install Checklist)](#security-hardening-post-install-checklist)
- [Authentication Flow](#authentication-flow)
- [API Reference](#api-reference)
- [Module System](#module-system)
- [Firewall Architecture](#firewall-architecture)
- [Core Permissions Reference](#core-permissions-reference)
- [Internationalization](#internationalization)
- [Development Setup](#development-setup)
- [Background Tasks](#background-tasks)
- [Contributing](#contributing)
- [License](#license)

---

## Key Features

### Core System
- **Modular Architecture** — Lightweight core; all optional features are independent modules
- **Module Lifecycle** — Install, update, enable, disable, and remove modules from the dashboard
- **System Monitoring** — Real-time CPU, RAM, disk, and network stats with interactive ApexCharts
- **Service Management** — Start/stop/restart/enable/disable systemd services from the UI
- **Network Management** — Netplan-based interface configuration (IP, gateway, DNS, VLAN)
- **Crontab Management** — Create, edit, toggle, and delete scheduled tasks via UI
- **Configuration Backup** — Automated (daily/weekly) and manual backup/restore, local and remote

### Security
- **JWT Authentication** — Bearer tokens with configurable expiration (default 12h)
- **TOTP Two-Factor Authentication** — Optional per-user, enforceable globally; includes one-time backup codes for account recovery
- **RBAC** — Granular slug-based permissions per module and per user; superuser bypasses all
- **Login Rate Limiting** — 5 failed attempts triggers 15-minute lockout (in-memory)
- **Token Revocation** — Instant blacklisting on logout, user disable, or delete
- **Audit Logging** — Full API request trail with user identity, IP, method, and status codes; CSV export

### Firewall
- **Firewall engine** — The whole ruleset (core, modules, instance chains) as typed IR, compiled and loaded by madmind as one nftables table (`table inet madmin`) in a single transaction
- **Gateway Protection** — Per-interface set-based DROP rules (`gw_protect`) to protect gateway interfaces from unauthorized traffic
- **Active Session Termination** — conntrack flush on new DROP rules: kills existing connections matching newly created rules immediately
- **LAN Isolation** — Inter-LAN traffic blocked by default (`FORWARD` chain default policy)
- **Dashboard Access Restriction** — Port 7443 accessible only from the WAN (default-route) interface by default; the interface is detected dynamically at install, not hardcoded

### Frontend
- **Internationalization (i18n)** — Multi-language UI with English (`en`) and Italian (`it`) locale files; auto-detect from user preferences or system default; dot-namespaced keys with `{placeholder}` interpolation
- **Dark Mode** — Full dark theme, saved per-user in preferences
- **Customizable Primary Color** — CSS variable `--madmin-primary` configurable from Settings

### API
- **OpenAPI / Swagger UI** — Available at `/api/docs` (ReDoc at `/api/redoc`) when `DEBUG=true`; JWT Bearer security scheme injected globally; endpoints tagged by subsystem

---

## Technology Stack

### Backend
| Component | Technology |
|-----------|-----------|
| Framework | FastAPI + Uvicorn (async) |
| Language | Python 3.12+ |
| ORM | SQLModel / SQLAlchemy (async) |
| Database driver | AsyncPG |
| Validation | Pydantic v2 |
| Auth | PyJWT (HS256), pyotp (TOTP) |

### Frontend
| Component | Technology |
|-----------|-----------|
| Language | Vanilla JavaScript (ES Modules) |
| UI Kit | Tabler UI 1.6.0 (Bootstrap 5), vendored |
| Charts | ApexCharts 4.7.0, vendored |
| Drag-drop | SortableJS 1.15.7, vendored |
| Icons | Tabler Icons (webfont) |
| Build step | None |

### Infrastructure
| Component | Technology |
|-----------|-----------|
| Database | PostgreSQL 15+ |
| Reverse proxy | Nginx (HTTPS :7443, self-signed cert, 10yr) |
| Process manager | systemd (`madmin.service`) |
| Network config | Netplan |
| Firewall | nftables (madmind) + conntrack |

---

## Project Structure

```
madmin/
├── backend/
│   ├── main.py                 # FastAPI entry point, lifespan, router registration
│   ├── config.py               # Settings from .env (Pydantic Settings), MADMIN_VERSION
│   ├── requirements.txt
│   ├── core/
│   │   ├── auth/               # JWT, RBAC, 2FA/TOTP, backup codes, rate limiting, token blacklist
│   │   ├── audit/              # Request logging middleware + CSV export
│   │   ├── backup/             # Config export/import, scheduled backups (local + remote)
│   │   ├── cron/               # Crontab CRUD
│   │   ├── database.py         # AsyncSession factory, init_db()
│   │   ├── files/              # File upload/download
│   │   ├── firewall/           # ruleset IR (nftables via madmind), conntrack, chain orchestrator
│   │   ├── modules/            # Dynamic module loader (loader.py), lifecycle manager
│   │   ├── network/            # Netplan interface management
│   │   ├── openapi.py          # OpenAPI tags, JWT security scheme, Swagger setup
│   │   ├── services/           # systemctl wrapper
│   │   ├── settings/           # System settings CRUD (DB-stored)
│   │   └── system/             # CPU/RAM/disk/network stats + history
│   └── modules/
│       ├── dhcp/               # DHCP Server, Kea via madmind (multi-subnet, reservations, leases)
│       ├── dns/                # BIND9 (zones, records, conditional forwarding, via madmind)
│       ├── openvpn/            # OpenVPN multi-instance, PKI, groups, split tunnel (via madmind)
│       ├── reverseproxy/       # Nginx reverse proxy via madmind (SSL/TLS, Let's Encrypt, access lists)
│       ├── strongswan/         # IPsec site-to-site (strongSwan, VICI via madmind)
│       └── wireguard/          # WireGuard multi-instance, QR codes, groups, split tunnel
├── frontend/
│   ├── index.html              # Main SPA shell
│   ├── login.html              # Standalone login page
│   └── assets/
│       ├── css/app.css
│       ├── locales/
│       │   ├── en.json         # English translations
│       │   └── it.json         # Italian translations
│       └── js/
│           ├── app.js          # Hash router, init, menu, i18n bootstrap
│           ├── api.js          # fetch wrapper with JWT auto-inject
│           ├── i18n.js         # Lightweight i18n engine
│           ├── utils.js        # Toast, spinner, UI helpers
│           └── views/          # dashboard, users, firewall, network, crontab,
│                               # settings, modules, logs, services, backup, files
└── scripts/
    └── setup-madmin.sh         # Automated installer for Ubuntu 24.04
```

---

## Installation

### Requirements
- Ubuntu 24.04 LTS (fresh install recommended)
- Root access
- Internet connectivity (for apt/pip packages)

### Automated Install

```bash
git clone https://github.com/EdoardoFiore/madmin.git
cd madmin
sudo bash scripts/setup-madmin.sh -u <admin-username> -p '<admin-password>'
```

| Argument | Description |
|----------|-------------|
| `-u`, `--username` | Admin account username to create. **Required** |
| `-p`, `--password` | Admin account password. **Required** |

There are no default credentials: without both arguments the install aborts.

#### Credential requirements

The installer validates username and password **before** touching the system, and aborts
with nothing installed if they do not match. These are the same rules the backend enforces
on `POST /api/auth/init`, on user creation and on password change; they are fixed and not
configurable from Settings.

| Field | Rule |
|-------|------|
| Username | 3-50 characters, only letters, digits, `.`, `_` and `-` (`^[a-zA-Z0-9._-]{3,50}$`) |
| Password | At least 12 characters, and at least one uppercase letter, one digit and one special character from `!@#$%^&*()-_=+[]{}\|;:,.<>?` |

Wrap the password in single quotes, so the shell does not expand `!`, `$` or `*`:
`-p 'Str0ng!pass'`.

#### Auto-provisioning flags

These optional, opt-in flags make MADMIN **auto-provisionable on multiple levels**: an external orchestrator (e.g. cloud-init or a VM provisioner) can pass them at install time to deliver a hardened, ready-to-use instance with no manual post-install steps. Each flag enables one independent capability; all default to off.

| Flag | Effect |
|------|--------|
| `-f`, `--force-password-change` | Forces the admin to change the password at first login. The account is created with the provided password, then flagged so the login flow gates on a mandatory password change. |
| `-l`, `--provision-lan [ifaces]` | Auto-provisions a managed LAN for special setups where the LAN must stay **editable only externally** (e.g. its IP assigned via cloud-init). Accepts an optional comma-separated interface list (e.g. `--provision-lan eth1,eth2`): **all listed interfaces are locked read-only** in the Network section, and the **first** one is the managed LAN that gets DHCP + LAN→WAN NAT (MASQUERADE). Without a value, the managed interface is auto-detected by name (`eth1`/`ens19`) and only it is locked. MADMIN does **not** set the IP — it is assigned externally; the bound DHCP derives its subnet/gateway from the interface's live IP. If a required interface is not present, provisioning is skipped (warning printed at the end of setup), as if the flag had not been passed. Self-heals on every boot. |
| `-w`, `--protect-wan` | Enables WAN edit protection: the WAN interface (`eth0`, managed externally via cloud-init) becomes read-only via UI/API. Without this flag the WAN config is freely editable. **One-way:** once enabled it cannot be disabled from the UI or API — preventing an operator from reassigning the WAN IP on the host infrastructure. |

State set by these flags is persisted in the database and applied/reconciled on subsequent boots.

**The installer handles:**
1. System dependencies (PostgreSQL, Python, Nginx, nftables, conntrack)
2. PostgreSQL database and user with random password
3. Python virtualenv + `pip install -r requirements.txt`
4. Frontend deployment to `/opt/madmin/frontend/`
5. Nginx reverse proxy on HTTPS port **7443** (self-signed certificate, 10 years)
6. `madmin.service` systemd unit — enabled and started
7. Module apt/pip dependencies from each `manifest.json`
8. Default firewall ruleset applied (LAN isolation, WAN-only dashboard access) — interfaces detected dynamically (WAN = default route, LAN = other physical NICs)
9. **SSH moved to port `22123`** (last step, see below)

### SSH port: 22123

MADMIN turns the machine into a gateway, and a gateway that keeps its own services on the
common ports cannot forward those ports to internal hosts. The installer therefore moves the
OpenSSH server from **22 to 22123** (drop-in `/etc/ssh/sshd_config.d/10-madmin-port.conf`; an
active `Port` line in `sshd_config` is commented out, since `Port` lines add up). Port 22 is
then free for a port forward to an internal server, while the firewall refuses any
DNAT/REDIRECT on the port sshd really listens on (read from `sshd -T`, so a port changed by
hand later is protected too).

- **The session you install from is not closed**: sshd restarts without dropping open
  sessions, and the firewall keeps accepting established connections.
- **New SSH connections are refused by the default firewall** (only the dashboard port is
  open). Before closing the installer session, open the port from the dashboard:
  *Firewall → Advanced → Filter → INPUT*, `ACCEPT tcp 22123` (optionally limited to an
  interface or source), above the final `DROP`. Otherwise the server is reachable only from
  its console.
- Scripted installs: [docs/accesso-ssh-api.md](docs/accesso-ssh-api.md) (rules through the API).
- On a **cloud VM**, open 22123 in the provider's security group / firewall as well.
- Connect with `ssh -p 22123 <user>@<server>`.
- If 22123 is already taken by another service, or sshd rejects the new configuration, SSH
  stays where it was and the previous configuration is restored. The end-of-install summary
  always states the port SSH is on.

On Ubuntu 24.04 sshd is started by `ssh.socket`, whose ports are generated from
`sshd_config`: to change the port again by hand, edit the drop-in, then
`sshd -t && systemctl daemon-reload && systemctl restart ssh.socket`.

### Post-Install Access
- **URL**: `https://<your-server-ip>:7443`
- **Credentials**: as specified via `-u` / `-p` during installation
- **SSH**: port `22123`, closed by the default firewall (see above)

> **Security**: Enable 2FA for admin accounts. Review firewall default rules before exposing to production networks.

---

## Configuration

File: `backend/.env` for development; on an installed VM: `/opt/madmin/etc/madmin.env`

```env
DATABASE_URL=postgresql+asyncpg://madmin:<password>@localhost:5432/madmin
SECRET_KEY=<hex-64>
DEBUG=false
ALLOWED_ORIGINS=*
DATA_DIR=/opt/madmin/data
MODULES_DIR=/opt/madmin/backend/modules
MOCK_IPTABLES=false
ACCESS_TOKEN_EXPIRE_MINUTES=720
```

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | — | AsyncPG PostgreSQL connection string |
| `SECRET_KEY` | — | 64-char hex secret for JWT signing |
| `DEBUG` | `false` | Enables `/api/docs`, `/api/redoc`, verbose errors |
| `MOCK_IPTABLES` | `false` | Skip real firewall/conntrack calls (dev only) |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `720` | JWT token lifetime (12h default) |
| `DATA_DIR` | `/opt/madmin/data` | Storage for backups, certs, uploads |

---

## Production Operations

```bash
# Service management
systemctl status madmin
systemctl restart madmin
systemctl stop madmin

# Real-time logs
journalctl -u madmin -f

# Configuration reload (no restart)
# Not applicable — restart required for env/config changes

# Log location
journalctl -u madmin --since "1 hour ago"
```

---

## Releases

Instances are updated from signed releases distributed by the MADMIN Manager.
Step by step, from the signing keys to the rollout:
[docs/PUBBLICARE-RELEASE.md](docs/PUBBLICARE-RELEASE.md); technical
reference (formats, updater checks): [docs/RELEASING.md](docs/RELEASING.md).

VPN in operation: [docs/vpn-note-operative.md](docs/vpn-note-operative.md),
[docs/vpn-lan-sovrapposte.md](docs/vpn-lan-sovrapposte.md); two-machine check:
[docs/test-vpn-due-vm.md](docs/test-vpn-due-vm.md).

## Security Hardening (Post-Install Checklist)

- [ ] Change default `admin` password
- [ ] Enable TOTP 2FA for all admin accounts
- [ ] Review and rotate `SECRET_KEY` in `/opt/madmin/etc/madmin.env`
- [ ] Confirm `DEBUG=false` in `/opt/madmin/etc/madmin.env` (disables Swagger UI in production)
- [ ] Review default firewall rules (auto-applied on install via `POST /api/firewall/apply-defaults`)
- [ ] If SSH is needed, open port `22123` in INPUT, limited to the admin networks
- [ ] Restrict `ALLOWED_ORIGINS` if not using wildcard
- [ ] Replace self-signed TLS certificate with a trusted CA cert in Nginx config
- [ ] Ensure `/opt/madmin/etc/madmin.env` has restricted permissions
- [ ] Set up remote backup destination in Settings → Backup

---

## Authentication Flow

```
POST /api/auth/token  (form-data: username, password)
  └─ if 2FA not enabled  → { access_token, token_type: "bearer" }
  └─ if 2FA enabled      → { token_type: "2fa_required", temp_token }
       └─ POST /api/auth/token/2fa?code=<TOTP or backup_code>
            └─ { access_token, token_type: "bearer" }
```

Token stored in `localStorage` as `madmin_token`. All subsequent requests include `Authorization: Bearer <token>`. On 401, auto-redirect to `/login`.

### 2FA Backup Codes
Generated at 2FA setup time. Each code is single-use. Codes can be regenerated from profile settings (invalidates all previous codes). Used in place of TOTP when authenticator app is unavailable.

---

## API Reference

Swagger UI is available at `/api/docs` when `DEBUG=true`. The installer scopes the CSP exception needed by Swagger/ReDoc to their documentation routes; the global policy stays strict. On an installed VM, temporarily enable it with:

```bash
sudoedit /opt/madmin/etc/madmin.env
# Set DEBUG=true, save, then restart MADMIN:
sudo systemctl restart madmin
```

Open `https://<your-server-ip>:7443/api/docs`. Set `DEBUG=false` and restart MADMIN again when finished; Swagger and ReDoc are disabled by default.

### Core Endpoints

| Prefix | Description |
|--------|-------------|
| `POST /api/auth/token` | Login (OAuth2 password flow) |
| `POST /api/auth/token/2fa` | Complete 2FA login |
| `GET /api/auth/me` | Current user profile |
| `/api/auth/users` | User management (CRUD, permissions) |
| `/api/auth/2fa` | 2FA setup, backup codes |
| `/api/firewall` | firewall rules, gateway protection, session drop |
| `/api/network` | Interface config (Netplan) |
| `/api/services` | Systemd service control |
| `/api/cron` | Crontab CRUD |
| `/api/modules` | Module lifecycle (activate/deactivate) |
| `/api/settings` | System settings, SMTP, backup schedule, UI prefs |
| `/api/backup` | Manual backup/restore, scheduled backup config |
| `/api/system` | CPU/RAM/disk stats, uptime, alerts |
| `/api/audit` | Audit log search + CSV export |
| `/api/files` | File upload/download |
| `/api/health` | Health check (DB connectivity) |
| `/api/modules/<id>/...` | Module-specific endpoints |

---

## Module System

### Available Modules

| ID | Name | Version | Description |
|----|------|---------|-------------|
| `dhcp` | DHCP Server | 1.2.0 | ISC DHCP — multi-interface subnets, static reservations, active leases view |
| `dns` | DNS Server | 1.7.0 | BIND9 through madmind — master/forward/stub zones, configurable SOA/NS, reverse zones, query ACLs, listening on chosen interfaces (tunnels included) |
| `openvpn` | OpenVPN Manager | 1.4.0 | Multi-instance OpenVPN with PKI (easy-rsa), client/group management, per-group firewall, split tunnel |
| `reverseproxy` | Reverse Proxy | 1.9.0 | Reverse proxy on a dedicated nginx instance (isolated from the dashboard, configuration written by madmind) — multiple hosts, per-host access/error logs, Let's Encrypt SSL/TLS, HTTP basic auth, IP access lists, exploit blocking |
| `wireguard` | WireGuard VPN | 1.6.0 | Multi-instance WireGuard with QR code export, client/group management, per-group firewall, split tunnel |
| `strongswan` | IPsec VPN Manager | 1.2.0 | strongSwan site-to-site IKEv2/IPsec with per-Child-SA firewall chains |

### Module Permissions

| Module | Permissions |
|--------|-------------|
| DHCP | `dhcp.view`, `dhcp.manage`, `dhcp.reservations` |
| DNS | `dns.view`, `dns.manage`, `dns.zones`, `dns.records` |
| OpenVPN | `openvpn.view`, `openvpn.manage`, `openvpn.clients`, `openvpn.groups` |
| Reverse Proxy | `reverseproxy.view`, `reverseproxy.manage`, `reverseproxy.access_lists`, `reverseproxy.certs`, `reverseproxy.logs` |
| WireGuard | `wireguard.view`, `wireguard.manage`, `wireguard.clients`, `wireguard.groups` |
| IPsec | `ipsec.view`, `ipsec.manage` |

### Module Structure

```
<module_id>/
├── manifest.json          # REQUIRED: metadata, permissions, dependencies, hooks
├── models.py              # SQLModel DB models + Pydantic schemas
├── router.py              # FastAPI APIRouter (mounted at /api/modules/<id>/)
├── service.py             # Business logic
├── migrations/
│   └── 001_initial.py     # async def upgrade(session: AsyncSession)
├── hooks/
│   ├── post_install.py    # async def run(session: AsyncSession)
│   ├── on_disable.py      # async def run(session: AsyncSession)
│   ├── on_startup.py      # async def run(session: AsyncSession) — restore UP services at boot
│   └── post_restore.py    # async def run(session: AsyncSession) — optional, after config restore
└── static/views/
    ├── main.js            # export async function render(container, params)
    └── widgets.js         # Dashboard widgets (optional)
```

### Module Lifecycle

1. **Activate** (`POST /api/modules/<id>/activate`):
   - Runs migration scripts
   - Runs `post_install` hook
   - Registers permissions and firewall chains in DB
   - Creates `InstalledModule` record

2. **Deactivate** (`POST /api/modules/<id>/deactivate`):
   - Runs `on_disable` hook
   - Removes chains and permissions from DB
   - Drops module DB tables
   - Removes `InstalledModule` record

3. **Load** (app startup via `lifespan`):
   - Scans `backend/modules/` filesystem
   - Loads only modules with `enabled=True` in DB
   - Mounts FastAPI router + static files

4. **Startup reconciliation** (after firewall `apply_rules`, non-blocking):
   - Runs each loaded module's `on_startup` hook (if present)
   - Restarts services/instances whose persisted desired state is UP and reapplies their firewall rules (idempotent, errors isolated per module)

---

## Firewall Architecture

```
INPUT
  └── MADMIN_GW_EXCEPTS   (whitelist — bypass gateway protection)
  └── MADMIN_GW_PROTECT   (per-interface set DROP)
  └── MOD_*_INPUT         (module chains, e.g. MOD_WG_INPUT)
  └── MADMIN_INPUT        (host firewall rules)

FORWARD
  └── MOD_*_FORWARD       (module chains, e.g. MOD_WG_FORWARD)
  └── MADMIN_FORWARD      (inter-LAN isolation, LAN→WAN policy)

OUTPUT
  └── MADMIN_OUTPUT       (outbound host rules)
```

- Module chains use `MOD_` prefix; priority controls jump order from parent chain
- `MADMIN_GW_PROTECT`: per-interface set that blocks packets from unauthorized source IPs hitting the gateway
- Active session termination: when a DROP rule is added, existing conntrack entries matching that rule are flushed immediately
- `MOCK_IPTABLES=true` in `.env` for development — no real firewall/conntrack commands executed

---

## Core Permissions Reference

Defined in `CORE_PERMISSIONS` (`backend/core/auth/models.py`), seeded at startup:

```
users.view / users.manage
permissions.manage
firewall.view / firewall.manage
network.view / network.manage
settings.view / settings.manage      <- branding, management port, SSL, password policy
smtp.view / smtp.manage
backup.view / backup.manage / backup.restore   <- restore is root-equivalent, see below
cron.view                            <- writing requires superuser, see below
services.manage
modules.view / modules.manage
logs.view
```

One slug per subsystem: `settings.*` used to govern six unrelated areas at once, so delegating SMTP
configuration also handed over backups, systemd services and the crontab — that is, the machine.

### Privileged operations

Two actions confer root-equivalent access. They are not ordinary permissions to hand out — granting
either one is the decision to trust the holder as much as a superuser.

- **Writing the crontab** (`POST/DELETE/PATCH /api/cron/entries`) — **superuser only**, no slug. A
  scheduled job runs a command as root, so this cannot be delegated at all. Beyond
  `require_superuser()`, the command is not free text: it must be a script that already exists in
  `cron_scripts_dir` (default `/opt/madmin/cron-scripts`), a directory MADMIN **never writes to** —
  scripts are added over SSH. The path and every argument are quoted for `/bin/sh`, and `%` is
  rejected (cron reads it as a newline). `cron.view` covers reads only.
- **Restoring a configuration archive** (`backup.restore`) — **delegable, deliberately**. A restore
  is all-or-nothing and includes `core/users.json`, which carries `hashed_password` and
  `is_superuser`: a crafted archive can overwrite any account's password or mint a new superuser.
  Treat `backup.restore` as equivalent to the superuser flag. `backup.manage` (export, download,
  scheduling) does **not** imply it.
- **Creating or promoting superusers** (`POST` and `PATCH /api/auth/users`) is superuser-only.
- **The module default policy** (`module_default_level` / `module_default_capabilities` on a user) is
  superuser-only. It grants permissions on modules that do not exist yet, so `_assert_can_grant` has
  nothing to compare against at the time the decision is made. The grants are applied once, when a
  module's slugs are first registered, and are ordinary revocable rows afterwards.

### Cross-cutting authorization rules

- **`permissions.manage` is a modifier of `users.manage`, not a standalone grant.** Permission
  editing lives inside the Users screen, and the endpoints require both
  (`require_all_permissions`): `PUT /api/auth/users/{u}/permissions` needs `users.manage` +
  `permissions.manage`; `GET /api/auth/permissions` needs `users.view` + `permissions.manage`.
- **No promotion above your own level.** A non-superuser can only grant permissions they hold
  (`_assert_can_grant`) and can only act on users whose permission set is a subset of their own
  (`_assert_can_manage_target`, applied to user PATCH/DELETE, 2FA reset and permission assignment).
  Only a superuser can create or promote superusers.
- **Superusers bypass** every check (`User.has_permission`); `/auth/me` serializes their permissions
  as `["*"]`.
- **`<area>.manage` implies `<area>.view`** (`User.effective_permission_slugs`). Managing an area
  necessarily means seeing it, so the two are one control in the permission editor — a level, not a
  pair of checkboxes. The stored grant is only `<area>.manage`; the editor reads the raw set so
  saving never persists the implied slug.
- The frontend mirrors these rules for UI consistency only — the backend remains the authority.
  `handleRoute` refuses a hand-typed route using the route→permission map built from `/api/ui/menu`,
  whose `permission` field also accepts a list (meaning "any of these").
- `/api/system/*` (stats, network, services, alerts, uptime) requires **authentication only**, by
  design: the dashboard widgets serve every user.

---

## Internationalization

Locale files: `frontend/assets/locales/{lang}.json`

Supported languages: `en` (English), `it` (Italian)

Language resolution order:
1. User preference (stored in `user.preferences.language`)
2. System default (configured in Settings → General)
3. Fallback: `en`

To add a language: create `frontend/assets/locales/<lang>.json` with the same key structure as `en.json`, then add the language code to `_supportedLangs` in `frontend/assets/js/i18n.js`.

---

## Development Setup

```bash
git clone https://github.com/EdoardoFiore/madmin.git
cd madmin

# Backend
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Create .env from example
cp .env.example .env
# Edit .env: set DATABASE_URL, SECRET_KEY, DEBUG=true, MOCK_IPTABLES=true

# Create PostgreSQL DB
createdb madmin

# Start backend (hot reload)
uvicorn main:app --reload --port 8000
```

- Frontend served by FastAPI at `http://localhost:8000`
- Swagger UI: `http://localhost:8000/api/docs` (only when `DEBUG=true`)
- No build step — JS/CSS changes are immediate
- `MOCK_IPTABLES=true` prevents real firewall/conntrack calls

---

## Background Tasks

| Task | Interval | Description |
|------|----------|-------------|
| Stats collection | 60s | CPU/RAM/disk/network → `SystemStatsHistory` |
| Scheduled backups | Daily/Weekly | Local + remote backup |
| Audit log cleanup | 24h | Prune old entries per retention policy |

---

## Contributing

See individual module READMEs in `backend/modules/<id>/README.md` for module-specific documentation.

When writing a new module, follow the standard structure above. Key rules:
- Migration signature: `async def upgrade(session: AsyncSession)`
- Hook signature: `async def run(session: AsyncSession)`
- Frontend entry: `export async function render(container, params)`
- Modules never call the firewall: they declare chains in the manifest and build their rules in `hooks/firewall_ir.py` (rebuilt after every commit to their tables)
- Use `Depends(require_permission("mod.slug"))` for RBAC on all endpoints

---

## License

MIT License — see [LICENSE](LICENSE) for details.
