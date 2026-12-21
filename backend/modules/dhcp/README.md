# DHCP Server Module for MADMIN

DHCP server (Kea DHCPv4, through madmind) with multi-interface subnets, static reservations, and live lease monitoring.

## 🌟 Features

- **Multi-Interface Subnets** — Bind each subnet to a specific NIC
- **Static Reservations** — Map MAC addresses to fixed IPs
- **Live Lease Monitoring** — Kea's leases, read over its control socket
- **Applied on every change** — Database as source of truth; a running Kea reloads without dropping leases
- **Custom Options** — Global or per-subnet DHCP options (Kea's names, values checked against Kea's type)
- **Service Control** — Start/stop/restart from the UI

## 🔧 How It Works (2.24.0)

The backend writes no DHCP file and runs no systemctl. `sync.py` builds the desired configuration from the database
(enabled subnets with pool, gateway, DNS, domain, lease times, options and reservations; global options; `running` =
`service_enabled`) and sends it to madmind (`dhcp_apply`). madmind writes `/etc/kea/kea-dhcp4.conf` as serialized JSON,
has the running Kea test it on its control socket (`config-test`) before replacing the file, then reloads it
(`config-reload`), or starts or stops `kea-dhcp4-server.service`. When Kea refuses it the previous file is put back.

- Every value is checked again in `sync.py` (rows may come from a restored archive or an older version): a bad subnet
  is left out, a bad reservation or option is left out of its subnet, all logged.
- Kea subnet ids are derived from the subnet's UUID: they stay the same when other subnets come and go (leases refer
  to them).
- Interfaces not present are left out (Kea refuses a configuration naming one); madmind adds them when they appear
  (checked every 15 s) and starts Kea again if it stopped.
- The last configuration is kept in `/var/lib/madmind/dhcp.json` and applied again when madmind starts: Kea comes up
  at boot without the backend (Kea's own start at boot is disabled).
- Leases and state come from Kea's control socket through madmind (`dhcp_leases`, `dhcp_status`).
- Upgrade from isc-dhcp-server (before 2.24.0): it is stopped and disabled once; clients renewing keep their address
  when it is free in the pool.

## 📁 Module Structure

```
dhcp/
├── manifest.json
├── models.py            # Database models, validators, Kea option table
├── router.py            # FastAPI routes
├── service.py           # Settings, subnet/interface pre-flight, validation helpers
├── sync.py              # Desired configuration → madmind (dhcp_apply/render/status/leases)
├── migrations/
│   └── 001_initial.py   # Creates dhcp_* tables
├── hooks/
│   ├── post_install.py  # Kea's and isc-dhcp-server's own start disabled
│   ├── on_startup.py    # Configuration to madmind at start
│   ├── post_restore.py  # Configuration to madmind after a restore
│   └── on_disable.py    # Empty configuration to madmind, Kea stopped
└── static/
    └── views/
        └── main.js      # Management UI
```

## 📡 API Endpoints

### System
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/status` | Service status + stats (`error`: why Kea refused the last configuration) |
| GET | `/interfaces` | Available network interfaces |
| POST | `/apply` | Configuration to madmind + Kea restarted |
| POST | `/start` | Start service |
| POST | `/stop` | Stop service |
| POST | `/restart` | Restart service |
| GET | `/config/preview` | kea-dhcp4.conf as madmind would write it |
| GET | `/config/validate` | Whether Kea took the last configuration |

### Subnets
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/subnets` | List all subnets |
| POST | `/subnets` | Create subnet |
| GET | `/subnets/{id}` | Get subnet detail |
| PATCH | `/subnets/{id}` | Update subnet |
| DELETE | `/subnets/{id}` | Delete subnet |

### Reservations (Hosts)
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/subnets/{id}/hosts` | List reservations |
| POST | `/subnets/{id}/hosts` | Create reservation |
| PATCH | `/subnets/{id}/hosts/{hid}` | Update reservation |
| DELETE | `/subnets/{id}/hosts/{hid}` | Delete reservation |

### Leases
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/leases` | All active leases |
| GET | `/subnets/{id}/leases` | Leases for a subnet |

### Options
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/options` | List options (global or per-subnet) |
| POST | `/options` | Create option |
| DELETE | `/options/{id}` | Delete option |

## 🔐 Permissions

| Permission | Description |
|------------|-------------|
| `dhcp.view` | View configuration and leases |
| `dhcp.manage` | Create/modify subnets, apply config |
| `dhcp.reservations` | Manage static reservations |

## 📋 Requirements

- `kea-dhcp4-server` package (Ubuntu 26.04: Kea 3.0), with its `lease_cmds` hook
- madmind
