# OpenVPN Module for MADMIN

A comprehensive OpenVPN server management module with PKI, certificate renewal, and per-client firewall groups.

## 🌟 Features

- **Multi-Instance Support** - Run multiple OpenVPN servers on different ports
- **Full PKI Management** - CA, server certificates, client certificates, CRL
- **Certificate Renewal** - Renew server and client certificates via UI
- **TCP & UDP Support** - Choose protocol per instance
- **User Logins** - User name and password besides the certificate, local or Active Directory accounts
- **One-Time Codes** - Optional TOTP besides the password, set up from the download page
- **Access by Directory Group** - Clients made and suspended following the groups (core access profiles)
- **Client Management** - Create, revoke clients with QR code and config download
- **Firewall Groups** - Group clients and apply specific firewall rules
- **Firewall Group Priority** - Drag-and-drop ordering to define rule precedence
- **Static IP via CCD** - Automatic IP assignment for firewall rules
- **Full/Split Tunnel** - Route all traffic or specific networks

## 📁 Module Structure

```
openvpn/
├── models.py       # Database models (OvpnInstance, OvpnClient, OvpnGroup, etc.)
├── router.py       # FastAPI routes
├── service.py      # Business logic, .ovpn import parser
├── pki.py          # Certificates and keys, made and sealed by madmind
├── auth.py         # User logins: decided here, asked by madmind
├── access.py       # Clients that follow the core's access profiles
├── delivery.py     # Download link of a client's profile
├── sync.py         # Desired instances → madmind (ovpn_apply/status/kill)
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
├── MOD_OVPN_FORWARD (module chain)
│   ├── -o <tun>, ESTABLISHED,RELATED → accept (replies to the clients)
│   └── -i <tun> → OVPN_{instance}_FWD
└── machine rules (Firewall), then the implicit deny
```

`OVPN_{instance}_FWD`: group chains in their order (`OVPN_GRP_*`), the clients'
remote LANs, site-to-site networks, then the instance's default policy
(ACCEPT/DROP). A group chain ends
by returning, so a client in several groups goes through all of them.

## 🛠️ Installation

Part of MADMIN: *Modules* → **OpenVPN Manager** → activate. The `openvpn`
package is installed by `setup-madmin.sh`.

## 📡 API Endpoints

### Instances

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/instances` | List all instances |
| POST | `/instances` | Create new instance (init PKI) |
| GET | `/instances/{id}` | Get instance details |
| DELETE | `/instances/{id}` | Delete instance |
| POST | `/instances/{id}/start` | Start instance |
| POST | `/instances/{id}/stop` | Stop instance |
| PATCH | `/instances/{id}/routing` | Change tunnel mode |

### PKI / Certificates

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/instances/{id}/pki/status` | PKI status & expiry info |
| POST | `/instances/{id}/pki/renew-server` | Renew server certificate |

### Clients

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/instances/{id}/clients` | List clients with cert status |
| POST | `/instances/{id}/clients` | Create client (gen cert) |
| DELETE | `/instances/{id}/clients/{name}` | Revoke client |
| GET | `/instances/{id}/clients/{name}/config` | Download .ovpn |
| GET | `/instances/{id}/clients/{name}/qr` | Get QR code (magic link) |
| POST | `/instances/{id}/clients/{name}/renew` | Renew client certificate |
| POST | `/instances/{id}/clients/{name}/keep` | Keep a suspended client by hand |

### Groups & Rules

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/instances/{id}/groups` | List groups |
| POST | `/instances/{id}/groups` | Create group |
| DELETE | `/instances/{id}/groups/{gid}` | Delete group |
| POST | `/instances/{id}/groups/{gid}/members` | Add member |
| DELETE | `/instances/{id}/groups/{gid}/members/{cid}` | Remove member |
| POST | `/instances/{id}/groups/{gid}/rules` | Create rule |
| PUT | `/instances/{id}/groups/{gid}/rules/order` | Reorder rules |

## 💡 Usage Examples

### Create an Instance

```bash
curl -X POST /api/modules/openvpn/instances \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "name": "office",
    "port": 1194,
    "protocol": "udp",
    "subnet": "10.8.0.0/24",
    "tunnel_mode": "full",
    "cert_duration_days": 3650
  }'
```

### Create a Client

```bash
curl -X POST /api/modules/openvpn/instances/office/clients \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"name": "john-laptop"}'
```

### Renew a Client Certificate

```bash
curl -X POST /api/modules/openvpn/instances/office/clients/john-laptop/renew \
  -H "Authorization: Bearer $TOKEN"
```

## ⚙️ Configuration

### Instance Options

| Field | Type | Description | Default |
|-------|------|-------------|---------|
| `name` | string | Instance identifier | required |
| `port` | int | Listening port | required |
| `protocol` | enum | `udp` or `tcp` | udp |
| `subnet` | string | VPN subnet CIDR | required |
| `tunnel_mode` | enum | `full` or `split` | full |
| `cipher` | string | Encryption cipher | AES-256-GCM |
| `cert_duration_days` | int | Certificate validity | 3650 (10 years) |
| `nat_lan` | bool | Masquerade towards private LANs | false |

## 🔐 Permissions

| Permission | Description |
|------------|-------------|
| `openvpn.view` | View instances and clients |
| `openvpn.manage` | Create/delete instances, clients with remote LANs |
| `openvpn.clients` | Create/revoke clients |
| `openvpn.groups` | Manage firewall groups |

## 🔧 Notes

Client mode DNS, reconnection after a server reboot, post-quantum control channel: [docs/vpn-operational-notes.md](../../../docs/vpn-operational-notes.md).

## 🔧 Troubleshooting

### Instance won't start
```bash
# Check systemd service
systemctl status openvpn-server@instance_id

# Check logs
journalctl -u openvpn-server@instance_id -f
```

### Certificate issues

Expiry of the CA, server and client certificates: in the instance's page, or
`GET /instances/{id}/pki/status`. No certificate folder to look into: the PKI
is in the database, the keys sealed by madmind.

### Client can't connect
1. Verify port is open: `ss -ulnp | grep 1194`
2. Check client config has correct endpoint
3. Towards a private LAN: NAT is off by default (`nat_lan`), so the LAN needs a route back to the VPN subnet
4. Client may need to re-download config after cert renewal

## 🧩 Through madmind (2.22.0)

The backend writes no OpenVPN configuration and runs no systemctl. `sync.py`
builds every instance from the database (servers with their clients' CCD
entries, imported client profiles) and sends the whole set to madmind
(`ovpn_apply`). madmind writes `/etc/openvpn/server/<id>.conf` and its
`ccd/`, or `/etc/openvpn/client/<id>.conf` and `client/<id>/`, from typed
values, then starts, restarts (configuration changed) or stops the
`openvpn-server@` / `openvpn-client@` unit, and removes instances no longer
in the set. It keeps the last set (`/var/lib/madmind/openvpn.json`, 0600)
and applies it again when it starts. Connected clients, upstream state and
disconnection go through each instance's management socket
(`/run/openvpn/mgmt_<id>.sock`). madmind also makes
the PKI (since 2.27.0, no easy-rsa); the database keeps certificates and
sealed keys.

## 🔗 Core Integration

- Uses `core.auth.dependencies.require_permission()` for API access control
- Uses `core.database.get_session` for async database sessions

---

Made with ❤️ for the MADMIN project.
