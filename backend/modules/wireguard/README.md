# WireGuard Module for MADMIN

A comprehensive WireGuard VPN management module with per-client firewall groups and granular access control.

## 🌟 Features

- **Multi-Instance Support** - Run multiple WireGuard VPN servers on different ports
- **Client Management** - Create, revoke clients with QR code and config download
- **Firewall Groups** - Group clients and apply specific firewall rules
- **Firewall Group Priority** - Drag-and-drop ordering to define rule precedence
- **Default Policy** - ACCEPT or DROP policy for non-grouped clients
- **Automatic IP Allocation** - Sequential IP assignment from instance subnet
- **Live Status** - Real-time instance running/stopped status

## 📁 Module Structure

```
wireguard/
├── models.py       # Database models (WgInstance, WgClient, WgGroup, etc.)
├── router.py       # FastAPI routes
├── service.py      # Business logic, .conf import parser
├── sync.py         # Desired interfaces → madmind (wg_apply)
├── hooks/          # firewall_ir, service_ports, on_startup, post_restore, ...
├── migrations/     # Tables, on activation
├── upgrades/       # Schema changes between versions
└── static/views/   # UI and dashboard widgets
```

## 🔥 Firewall Architecture

Built by `hooks/firewall_ir.py` into the core's nftables ruleset, for running
instances only. The module's chains are evaluated **before** the machine rules
of *Firewall*: what they accept or drop never reaches those.

```
forward
├── MOD_WG_FORWARD (module chain)
│   ├── -i <tun> → WG_{instance}_FWD
│   └── -o <tun>, ESTABLISHED,RELATED → accept (replies to the clients)
└── machine rules (Firewall), then the implicit deny
```

`WG_{instance}_FWD`: group chains in their order (`WG_GRP_*`), clients with
their own AllowedIPs, site-to-site networks, then the instance's default policy
(ACCEPT/DROP). A group chain ends
by returning, so a client in several groups goes through all of them.

## 🛠️ Installation

Part of MADMIN: *Modules* → **WireGuard VPN** → activate. The packages are
installed by `setup-madmin.sh`.

## 📡 API Endpoints

### Instances

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/instances` | List all instances |
| POST | `/instances` | Create new instance |
| GET | `/instances/{id}` | Get instance details |
| DELETE | `/instances/{id}` | Delete instance |
| POST | `/instances/{id}/start` | Start instance |
| POST | `/instances/{id}/stop` | Stop instance |

### Clients

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/instances/{id}/clients` | List clients |
| POST | `/instances/{id}/clients` | Create client |
| DELETE | `/instances/{id}/clients/{name}` | Revoke client |
| GET | `/instances/{id}/clients/{name}/config` | Download config |
| GET | `/instances/{id}/clients/{name}/qr` | Get QR code |

### Groups & Rules

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/instances/{id}/groups` | List groups |
| POST | `/instances/{id}/groups` | Create group |
| DELETE | `/instances/{id}/groups/{gid}` | Delete group |
| GET | `/instances/{id}/groups/{gid}/members` | List members |
| POST | `/instances/{id}/groups/{gid}/members?client_id={cid}` | Add member |
| DELETE | `/instances/{id}/groups/{gid}/members/{cid}` | Remove member |
| GET | `/instances/{id}/groups/{gid}/rules` | List rules |
| POST | `/instances/{id}/groups/{gid}/rules` | Create rule |
| PATCH | `/instances/{id}/groups/{gid}/rules/{rid}` | Update rule |
| DELETE | `/instances/{id}/groups/{gid}/rules/{rid}` | Delete rule |
| PUT | `/instances/{id}/groups/{gid}/rules/order` | Reorder rules |

## 💡 Usage Examples

### Create an Instance

```bash
curl -X POST /api/modules/wireguard/instances \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "name": "office",
    "port": 51820,
    "subnet": "10.8.0.0/24",
    "dns_servers": ["1.1.1.1", "8.8.8.8"],
    "tunnel_mode": "full"
  }'
```

### Create a Client

```bash
curl -X POST /api/modules/wireguard/instances/wg_office/clients \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"name": "john-laptop"}'
```

### Create a Firewall Group

```bash
# Create group
curl -X POST /api/modules/wireguard/instances/wg_office/groups \
  -d '{"name": "restricted", "description": "Limited internet access"}'

# Add rule to block social media
curl -X POST /api/modules/wireguard/instances/wg_office/groups/wg_office_restricted/rules \
  -d '{"action": "DROP", "protocol": "all", "destination": "157.240.0.0/16", "description": "Block Facebook"}'

# Add client to group (its id, from GET /instances/wg_office/clients)
curl -X POST /api/modules/wireguard/instances/wg_office/groups/wg_office_restricted/members?client_id=$CLIENT_ID
```

## ⚙️ Configuration

### Instance Options

| Field | Type | Description | Default |
|-------|------|-------------|---------|
| `name` | string | Instance identifier | required |
| `port` | int | UDP listening port | required |
| `subnet` | string | VPN subnet CIDR | required |
| `dns_servers` | list | DNS for clients | 8.8.8.8, 1.1.1.1 |
| `tunnel_mode` | enum | `full` or `split` | full |
| `nat_lan` | bool | Masquerade towards private LANs | false |
| `firewall_default_policy` | enum | `ACCEPT` or `DROP` (`PATCH .../firewall-policy`) | ACCEPT |

Endpoint of the profiles and DNS in client mode: [docs/vpn-operational-notes.md](../../../docs/vpn-operational-notes.md).

### Rule Options

| Field | Type | Description |
|-------|------|-------------|
| `action` | enum | `ACCEPT`, `DROP`, `REJECT` |
| `protocol` | enum | `all`, `tcp`, `udp`, `icmp` |
| `destination` | string | IP/CIDR (e.g., `8.8.8.8/32`) |
| `port` | string | Port number (tcp/udp only) |
| `description` | string | Rule description |

## 🔐 Permissions

| Permission | Description |
|------------|-------------|
| `wireguard.view` | View instances and clients |
| `wireguard.manage` | Create/delete instances, clients with remote LANs |
| `wireguard.clients` | Create/revoke clients |
| `wireguard.groups` | Manage firewall groups |

## 📋 Requirements

- Linux with WireGuard kernel module
- madmind (MADMIN 2.20.0+): interfaces, keys and peers go through it over
  netlink (`wg_apply`); no wg-quick, no file under /etc/wireguard
- `wireguard-tools` stays installed for troubleshooting (`wg show`)

## 🔧 Troubleshooting

### Interface won't start
```bash
# Check if WireGuard module is loaded
lsmod | grep wireguard

# What madmind keeps and what it reported
wg show wg_instance
journalctl -u madmind | grep -i wireguard
```

### Firewall rules not applied
```bash
# View the loaded ruleset (table inet madmin)
nft list table inet madmin

# Check the module chain
nft list chain inet madmin mod_wg_forward
```

### Client can't connect
1. Verify port is open: `ss -ulnp | grep 51820`
2. Check client config has correct endpoint
3. Towards a private LAN: NAT is off by default (`nat_lan`), so the LAN needs a route back to the VPN subnet

## 🔗 Core Integration

- Uses `core.auth.dependencies.require_permission()` for API access control
- Uses `core.database.get_session` for async database sessions

---

Made with ❤️ for the MADMIN project.
